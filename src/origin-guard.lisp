;;;; middleware-cors 0.4.0: ORIGIN-GUARD-HANDLER, the Host / Origin guard
;;;; against DNS rebinding and cross-site requests to local servers (#18).
;;;; Moved from mcp-backend-streamable-http 0.5.0 (%REQUEST-REFUSAL), same
;;;; behaviour and test table; the allow / deny decision goes through
;;;; policy-protocol (rule rules-and-logic). Parsing Host and Origin stays
;;;; plain Lisp.
;;;;
;;;; ORIGIN-GUARD-HANDLER (a mixin, subclass of HANDLER)
;;;;
;;;;   Initargs, accessors and defaults:
;;;;     :ORIGIN-GUARD-ALLOWED-HOSTS   ORIGIN-GUARD-HANDLER-ALLOWED-HOSTS   NIL
;;;;     :ORIGIN-GUARD-ALLOWED-ORIGINS ORIGIN-GUARD-HANDLER-ALLOWED-ORIGINS NIL
;;;;     :ORIGIN-GUARD-POLICY          ORIGIN-GUARD-HANDLER-POLICY          NIL
;;;;   A request passes when its Host header names the server and its Origin,
;;;;   when there is one, does too.
;;;;   * Names: "localhost", "127.0.0.1" and "[::1]", plus ALLOWED-HOSTS, a
;;;;     list of "name" or "name:port" strings. An entry without a port
;;;;     matches the port the server is bound to (the env's :SERVER-PORT; any
;;;;     port when the env has none). A Host without a port means the
;;;;     scheme's default (:URL-SCHEME, http when absent). Names and ports
;;;;     compare exactly (no prefixes, no subdomains), case-insensitively. A
;;;;     missing or malformed Host is refused, always.
;;;;   * ALLOWED-HOSTS :ANY turns the Host name check off (a proxy in front
;;;;     checks it); an Origin must then name the request's Host and port.
;;;;   * Origin: "http[s]://name[:port]" naming one of the names above, the
;;;;     port defaulted by its scheme; for an entry without a port, the
;;;;     server port (or, with no :SERVER-PORT, the Host's port). "null",
;;;;     another scheme or a path is refused. ALLOWED-ORIGINS, a list of
;;;;     origin strings, replaces this rule: the Origin must be one of them
;;;;     (case-insensitive). No Origin, or an empty one (not a browser),
;;;;     passes the Origin rule.
;;;;   * POLICY: NIL, a POLICY-PROTOCOL:POLICY or LAYERED-POLICY, or a symbol
;;;;     naming one: an INNER layer that can only tighten.
;;;;   A value of the wrong type signals ORIGIN-GUARD-OPTION-ERROR (a
;;;;   TYPE-ERROR; reader ORIGIN-GUARD-OPTION-ERROR-OPTION) at MAKE-INSTANCE,
;;;;   with restart STORE-VALUE (value), checked again.
;;;;
;;;; THE POLICY
;;;;
;;;;   (ORIGIN-GUARD-POLICY handler request) → the LAYERED-POLICY the request
;;;;   is decided with: one POLICY "origin-guard-options" (:FORBID-OVERRIDES,
;;;;   built from the options and the ports, cached), plus the
;;;;   :ORIGIN-GUARD-POLICY layer. Vocabulary:
;;;;     action "host"    resource "name:port" (lowercased, port filled in),
;;;;                      or the Host as sent when malformed
;;;;     action "origin"  resource "name:port" of an http(s) Origin, else the
;;;;                      Origin lowercased; with ALLOWED-ORIGINS always the
;;;;                      Origin lowercased
;;;;     context facts    (malformed-host), (malformed-origin), and
;;;;                      (origin-is-host) when the Origin's name and port
;;;;                      are the Host's
;;;;   Rule ids: "host-malformed", "host-any", "host-<i>", default
;;;;   "host-not-allowed"; "origin-malformed", "origin-same-as-host",
;;;;   "origin-<i>", default "origin-not-allowed".
;;;;
;;;; THE DECISION
;;;;
;;;;   (ORIGIN-GUARD-DECISION handler request) → an ORIGIN-GUARD-DECISION
;;;;   (the one HANDLE made, when it ran on REQUEST): readers
;;;;     ORIGIN-GUARD-DECISION-ALLOWED-P         true when every check passed
;;;;     ORIGIN-GUARD-DECISION-REFUSAL           NIL, :HOST or :ORIGIN
;;;;     ORIGIN-GUARD-DECISION-REASON            NIL, or the 403 body:
;;;;                                             "missing or malformed Host",
;;;;                                             "forbidden host", "forbidden origin"
;;;;     ORIGIN-GUARD-DECISION-POLICY-DECISIONS  alist (CHECK . POLICY-PROTOCOL:DECISION)
;;;;
;;;; HANDLE :AROUND on (ORIGIN-GUARD-HANDLER CLACK-REQUEST)
;;;;
;;;;   Allowed: (call-next-method). Refused: SIGNALs ORIGIN-GUARD-REFUSED (a
;;;;   CONDITION, reader ORIGIN-GUARD-REFUSED-DECISION; its report names the
;;;;   refused value, the rule and its feedback), then answers
;;;;   (403 (:content-type "text/plain; charset=utf-8") (reason)). Inner
;;;;   layers and the app do not run.
;;;;
;;;; (WRAP-ORIGIN-GUARD app &key allowed-hosts allowed-origins policy) → a
;;;; Clack app: APP behind an ORIGIN-GUARD-HANDLER with these options.

(in-package #:middleware-cors)

(defparameter +origin-guard-loopback-hosts+ '("localhost" "127.0.0.1" "[::1]")
  "Host names every guard accepts.")

(defclass origin-guard-handler (handler)
  ((%allowed-hosts :initarg :origin-guard-allowed-hosts :initform nil
                   :accessor origin-guard-handler-allowed-hosts)
   (%allowed-origins :initarg :origin-guard-allowed-origins :initform nil
                     :accessor origin-guard-handler-allowed-origins)
   (%guard-policy :initarg :origin-guard-policy :initform nil
                  :accessor origin-guard-handler-policy)
   ;; (key . layered-policy); the cell is never changed, the lock guards
   ;; only reading and replacing it.
   (%guard-cache :initform nil)
   (%guard-cache-lock :initform (bt:make-lock "middleware-cors origin guard")))
  (:documentation "Mixin refusing (403) a request whose Host or Origin is not allowed (file header of origin-guard.lisp)."))

(defgeneric origin-guard-policy (handler request)
  (:documentation "The policy-protocol policy REQUEST's Host and Origin are decided with."))

;;; Parsing (plain Lisp)

(defun %guard-parse-port (string)
  (and (<= 1 (length string) 5)
       (every #'%ascii-digit-p string)
       (let ((n (parse-integer string)))
         (and (<= 1 n 65535) n))))

(defun %guard-name-char-p (c)
  (or (char<= #\a c #\z) (char<= #\0 c #\9) (member c '(#\. #\- #\_))))

(defun %guard-split-host-port (string)
  "\"name[:port]\" or \"[v6][:port]\" → (values NAME PORT-or-NIL), NAME lowercased;
NIL when STRING is not one."
  (when (and (stringp string) (plusp (length string)))
    (let* ((s (string-downcase string))
           (bracket (char= (char s 0) #\[))
           (close (and bracket (position #\] s)))
           (end (cond (close (1+ close))
                      (bracket nil)
                      (t (or (position #\: s) (length s)))))
           (name (and end (subseq s 0 end)))
           (rest (and end (subseq s end))))
      (when (and name
                 (if bracket
                     (and (> (length name) 2)
                          (every (lambda (c) (or (digit-char-p c 16) (member c '(#\: #\.))))
                                 (subseq name 1 (1- (length name)))))
                     (and (plusp (length name)) (every #'%guard-name-char-p name))))
        (cond ((zerop (length rest)) (values name nil))
              ((char= (char rest 0) #\:)
               (let ((port (%guard-parse-port (subseq rest 1))))
                 (and port (values name port)))))))))

(defun %guard-scheme-port (scheme)
  (if (string-equal scheme "https") 443 80))

(defun %guard-parse-origin (origin)
  "\"http[s]://name[:port]\" → (values NAME PORT), PORT defaulted by the scheme;
NIL otherwise (\"null\", a path, another scheme)."
  (let ((sep (search "://" origin)))
    (when sep
      (let ((scheme (subseq origin 0 sep)))
        (when (member scheme '("http" "https") :test #'string-equal)
          (multiple-value-bind (name port) (%guard-split-host-port (subseq origin (+ sep 3)))
            (and name (values name (or port (%guard-scheme-port scheme))))))))))

;;; Options

(define-condition origin-guard-option-error (type-error)
  ((option :initarg :option :reader origin-guard-option-error-option
           :documentation "The initarg, e.g. :ORIGIN-GUARD-ALLOWED-HOSTS.")
   (words :initarg :words :initform nil :reader %origin-guard-option-error-words))
  (:report (lambda (c s)
             (let ((*print-circle* t))
               (format s "Origin guard option ~S: ~S is not ~A"
                       (origin-guard-option-error-option c) (type-error-datum c)
                       (%origin-guard-option-error-words c)))))
  (:documentation "An origin guard option value of the wrong type (file header)."))

(defun %guard-hosts-p (x)
  (or (eq x :any)
      (and (%proper-list-p x)
           (every (lambda (e) (and (stringp e) (%guard-split-host-port e) t)) x))))

(defun %guard-origins-p (x)
  (and (%proper-list-p x) (every #'stringp x)))

(defparameter +origin-guard-options+
  '((%allowed-hosts :origin-guard-allowed-hosts (or (eql :any) list) %guard-hosts-p
     "the keyword :ANY or a proper list of \"name\" / \"name:port\" strings")
    (%allowed-origins :origin-guard-allowed-origins list %guard-origins-p
     "a proper list of origin strings")
    (%guard-policy :origin-guard-policy
     (or null symbol policy-protocol:policy policy-protocol:layered-policy)
     %cors-policy-value-p
     "NIL, a policy-protocol POLICY or LAYERED-POLICY, or a symbol naming one"))
  "(slot initarg expected-type predicate words) per option.")

(defmethod initialize-instance :after ((handler origin-guard-handler) &key)
  "Check the option values (STORE-VALUE)."
  (loop for (slot initarg type predicate words) in +origin-guard-options+
        do (loop until (funcall predicate (slot-value handler slot))
                 do (restart-case (error 'origin-guard-option-error
                                         :option initarg :datum (slot-value handler slot)
                                         :expected-type type :words words)
                      (store-value (new)
                        :report (lambda (s) (format s "Store a new value in the option ~S." initarg))
                        :interactive %cors-read-value
                        (setf (slot-value handler slot) new))))))

;;; The policy

(defparameter +guard-malformed-host-rule+
  '(forbid :id "host-malformed" :action "host" :when (malformed-host)
    :feedback "The Host header is missing or is not name[:port]."))

(defparameter +guard-malformed-origin-rule+
  '(forbid :id "origin-malformed" :action "origin" :when (malformed-origin)
    :feedback "The Origin is not http[s]://name[:port]."))

(defun %guard-host-rules (allowed-hosts server-port)
  (cons +guard-malformed-host-rule+
        (if (eq allowed-hosts :any)
            '((permit :id "host-any" :action "host" :resource "*"))
            (loop for entry in (append +origin-guard-loopback-hosts+ allowed-hosts)
                  for i from 0
                  collect (multiple-value-bind (name port) (%guard-split-host-port entry)
                            `(permit :id ,(format nil "host-~D" i) :action "host"
                                     :resource ,(if (or port server-port)
                                                    `(:exact ,(format nil "~A:~D" name
                                                                      (or port server-port)))
                                                    `(:prefix ,(format nil "~A:" name)))))))))

(defun %guard-origin-rules (allowed-hosts allowed-origins origin-port)
  (cond
    (allowed-origins
     (loop for origin in allowed-origins
           for i from 0
           collect `(permit :id ,(format nil "origin-~D" i) :action "origin"
                            :resource (:exact ,(string-downcase origin)))))
    ((eq allowed-hosts :any)
     (list +guard-malformed-origin-rule+
           '(permit :id "origin-same-as-host" :action "origin" :resource "*"
             :when (origin-is-host))))
    (t
     (cons +guard-malformed-origin-rule+
           (loop for entry in (append +origin-guard-loopback-hosts+ allowed-hosts)
                 for i from 0
                 when origin-port
                   collect (multiple-value-bind (name port) (%guard-split-host-port entry)
                             `(permit :id ,(format nil "origin-~D" i) :action "origin"
                                      :resource (:exact ,(format nil "~A:~D" name
                                                                 (or port origin-port))))))))))

(defun %guard-options-policy (allowed-hosts allowed-origins server-port origin-port)
  "The options policy: :FORBID-OVERRIDES over the host and origin rules, with a
named default forbid per action (file header, THE POLICY)."
  (policy-protocol:make-policy
   :name "origin-guard-options"
   :combining :forbid-overrides
   :default (append
             (unless (eq allowed-hosts :any)
               (list `(forbid :id "host-not-allowed" :for-action "host"
                              :feedback ,(format nil "The Host is not one of the server's names (~A)~@[ at port ~D~]."
                                                 (%cors-join (append +origin-guard-loopback-hosts+
                                                                     allowed-hosts))
                                                 server-port))))
             (list `(forbid :id "origin-not-allowed" :for-action "origin"
                            :feedback ,(if allowed-origins
                                           (format nil "The Origin is not in the allowed origins (~A)."
                                                   (%cors-join allowed-origins))
                                           "The Origin does not name this server."))))
   :rules (append (%guard-host-rules allowed-hosts server-port)
                  (%guard-origin-rules allowed-hosts allowed-origins origin-port))))

(defun %guard-request-facts (request)
  "REQUEST's Host and Origin: (values HOST-NAME HOST-PORT SERVER-PORT ORIGIN), HOST-NAME
NIL for a missing or malformed Host, HOST-PORT the scheme's default when the Host
names none, ORIGIN NIL when absent or empty."
  (let ((env (clack-request-env request))
        (origin (%cors-request-header request "origin")))
    (multiple-value-bind (name port) (%guard-split-host-port (%cors-request-header request "host"))
      (values name
              (and name (or port (%guard-scheme-port (string (or (getf env :url-scheme) "http")))))
              (let ((p (getf env :server-port))) (and (integerp p) p))
              (and origin (not (equal origin "")) origin)))))

(defmethod origin-guard-policy ((handler origin-guard-handler) request)
  "The options policy for REQUEST's ports, plus :ORIGIN-GUARD-POLICY as an INNER layer."
  (multiple-value-bind (name host-port server-port) (%guard-request-facts request)
    (declare (ignore name))
    (let* ((hosts (slot-value handler '%allowed-hosts))
           (origins (slot-value handler '%allowed-origins))
           (named (slot-value handler '%guard-policy))
           (layer (if (symbolp named)
                      (and named (or (policy-protocol:find-policy named) named))
                      named))
           (origin-port (or server-port host-port))
           (key (list (copy-tree hosts) (copy-tree origins) server-port origin-port layer))
           (cell (bt:with-lock-held ((slot-value handler '%guard-cache-lock))
                   (slot-value handler '%guard-cache))))
      (if (and cell (equal key (car cell)))
          (cdr cell)
          (let ((policy (apply #'policy-protocol:make-layered-policy
                               (%guard-options-policy hosts origins server-port origin-port)
                               (and layer (list layer)))))
            (bt:with-lock-held ((slot-value handler '%guard-cache-lock))
              (setf (slot-value handler '%guard-cache) (cons key policy)))
            policy)))))

;;; The decision

(defclass origin-guard-decision ()
  ((allowed-p :initarg :allowed-p :initform nil :reader origin-guard-decision-allowed-p)
   (refusal :initarg :refusal :initform nil :reader origin-guard-decision-refusal)
   (reason :initarg :reason :initform nil :reader origin-guard-decision-reason)
   (policy-decisions :initarg :policy-decisions :initform '()
                     :reader origin-guard-decision-policy-decisions)
   (%subjects :initarg :subjects :initform '() :reader %guard-decision-subjects))
  (:documentation "How a request's Host and Origin were decided (file header)."))

(defun %guard-decide (handler request)
  "The ORIGIN-GUARD-DECISION for REQUEST: the checks :HOST then :ORIGIN (when there
is an Origin), stopping at the first that is not a permit."
  (multiple-value-bind (name host-port server-port origin) (%guard-request-facts request)
    (declare (ignore server-port))
    (let* ((host (%cors-request-header request "host"))
           (listed (slot-value handler '%allowed-origins))
           (origin-text (and origin (string-downcase (princ-to-string origin))))
           (parsed (and (stringp origin) (multiple-value-list (%guard-parse-origin origin))))
           (host-resource (if name
                              (format nil "~A:~D" name host-port)
                              (princ-to-string (or host ""))))
           (origin-resource (if (or listed (null (first parsed)))
                                origin-text
                                (format nil "~A:~D" (first parsed) (second parsed))))
           (context (append (and (null name) '((malformed-host)))
                            (and origin (null (first parsed)) '((malformed-origin)))
                            (and name (first parsed)
                                 (string= name (first parsed))
                                 (eql host-port (second parsed))
                                 '((origin-is-host)))))
           (policy (origin-guard-policy handler request))
           (checks (cons (list :host "host" host-resource)
                         (and origin (list (list :origin "origin" origin-resource)))))
           (decisions (loop for (check action resource) in checks
                            for d = (policy-protocol:evaluate-policy
                                     policy (list :action action :resources (list resource)
                                                  :context context))
                            collect (cons check d)
                            until (not (%permit-p d))))
           (refusal (car (find-if-not #'%permit-p decisions :key #'cdr))))
      (make-instance 'origin-guard-decision
                     :allowed-p (null refusal)
                     :refusal refusal
                     :reason (case refusal
                               (:host (if name "forbidden host" "missing or malformed Host"))
                               (:origin "forbidden origin"))
                     :policy-decisions decisions
                     :subjects (list (cons :host host) (cons :origin origin))))))

(defun origin-guard-decision (handler request)
  "The ORIGIN-GUARD-DECISION for REQUEST (file header, THE DECISION)."
  (or (request-property request 'origin-guard-decision)
      (%guard-decide handler request)))

(define-condition origin-guard-refused (condition)
  ((decision :initarg :decision :reader origin-guard-refused-decision
             :documentation "The ORIGIN-GUARD-DECISION."))
  (:report (lambda (c s)
             (let* ((d (origin-guard-refused-decision c))
                    (check (origin-guard-decision-refusal d))
                    (pd (cdr (assoc check (origin-guard-decision-policy-decisions d))))
                    (rule (and pd (policy-protocol:decision-rule pd))))
               (format s "Origin guard refused the request: ~(~A~) ~S (~:[no rule decides~;rule ~:*~A~]).~@[ ~A~]"
                       check (cdr (assoc check (%guard-decision-subjects d)))
                       (and rule (policy-protocol:policy-rule-id rule))
                       (and pd (policy-protocol:decision-feedback pd))))))
  (:documentation "Signalled (not an error) before a refused request is answered 403."))

(defmethod handle :around ((handler origin-guard-handler) (request clack-request))
  "Refuse (403) a request whose Host or Origin is not allowed (file header)."
  (let ((d (%guard-decide handler request)))
    (setf (request-property request 'origin-guard-decision) d)
    (cond ((origin-guard-decision-allowed-p d) (call-next-method))
          (t (signal 'origin-guard-refused :decision d)
             (list 403 (list :content-type "text/plain; charset=utf-8")
                   (list (origin-guard-decision-reason d)))))))

(defun wrap-origin-guard (app &key allowed-hosts allowed-origins policy)
  "A Clack app: APP behind an ORIGIN-GUARD-HANDLER (file header)."
  (clack-app (make-handler '(origin-guard-handler clack-handler)
                           :app app
                           :origin-guard-allowed-hosts allowed-hosts
                           :origin-guard-allowed-origins allowed-origins
                           :origin-guard-policy policy)))
