;;;; middleware-cors 0.2.2: CORS-HANDLER, the CORS mixin of middleware-protocol,
;;;; conformant to the WHATWG Fetch Standard (https://fetch.spec.whatwg.org/:
;;;; 3.3 CORS protocol, 4.8 CORS-preflight fetch, 4.10 CORS check, and "CORS
;;;; protocol and HTTP caches"). The allow / deny decisions go through
;;;; policy-protocol (rule rules-and-logic; brief: cl-stack
;;;; docs/capabilities/middleware.md, M3). Header formatting, list splitting,
;;;; Vary merging and the option type checks stay plain Lisp.
;;;; Spec evidence: the cl-stack-demos harness/middleware oracle and checklist.
;;;;
;;;; CORS-HANDLER (a mixin, subclass of HANDLER)
;;;;
;;;;   Initargs, accessors and defaults (D4: keywords named after the mixin):
;;;;     :CORS-ORIGINS        CORS-HANDLER-ORIGINS        :ALL
;;;;     :CORS-METHODS        CORS-HANDLER-METHODS        ("GET" "HEAD" "POST" "OPTIONS"
;;;;                                                       "PUT" "PATCH" "DELETE")
;;;;     :CORS-ALLOW-HEADERS  CORS-HANDLER-ALLOW-HEADERS  :ALL
;;;;     :CORS-EXPOSE-HEADERS CORS-HANDLER-EXPOSE-HEADERS NIL
;;;;     :CORS-CREDENTIALS    CORS-HANDLER-CREDENTIALS    NIL
;;;;     :CORS-MAX-AGE        CORS-HANDLER-MAX-AGE        NIL
;;;;     :CORS-SEND-WILDCARD  CORS-HANDLER-SEND-WILDCARD  NIL
;;;;     :CORS-POLICY         CORS-HANDLER-POLICY         NIL
;;;;   * ORIGINS: :ALL, a string, or a list of strings. An origin is allowed
;;;;     when, with its scheme and host lowercased, it equals one of them
;;;;     (likewise lowercased); any well-formed origin for :ALL. "null" is an
;;;;     origin like any other (RFC 6454 6.1). Configured values are not
;;;;     checked for being serialized origins ("https://a.example/" matches
;;;;     nothing).
;;;;   * METHODS: a list of method names, strings or keywords (a keyword
;;;;     stands for its SYMBOL-NAME). Compared byte for byte (STRING=) with
;;;;     the requested method (4.8 step 7.5; methods are case-sensitive,
;;;;     2.2.1). GET, HEAD and POST (the CORS-safelisted methods) pass without
;;;;     being listed. "*" allows every method when credentials are off, and
;;;;     is a plain name when they are on (3.3.4, 3.3.5).
;;;;   * ALLOW-HEADERS: :ALL or a list of header names (strings or keywords),
;;;;     compared case-insensitively. :ALL allows every name, Authorization
;;;;     too. "*" allows every name but Authorization when credentials are off
;;;;     (Authorization must be listed by name, 2.2.2 "CORS non-wildcard
;;;;     request-header name"), and is a plain name when they are on.
;;;;   * EXPOSE-HEADERS: a list of header names, sent as written ("*" too).
;;;;   * CREDENTIALS, SEND-WILDCARD: generalized booleans.
;;;;   * MAX-AGE: NIL or a non-negative integer, seconds.
;;;;   * POLICY: NIL, a POLICY-PROTOCOL:POLICY, a POLICY-PROTOCOL:LAYERED-POLICY,
;;;;     or a symbol naming one (DEFPOLICY): an extra INNER layer (below).
;;;;   Any of these values may instead be a FUNCTION of one argument, the
;;;;   request, called per request (only for requests with an Origin header);
;;;;   its value is then read as above.
;;;;
;;;; OPTION ERRORS
;;;;
;;;;   A value of the wrong type signals CORS-OPTION-ERROR, a TYPE-ERROR:
;;;;     CORS-OPTION-ERROR-OPTION      the initarg, e.g. :CORS-MAX-AGE
;;;;     CORS-OPTION-ERROR-FUNCTION-P  true when the value came from a function
;;;;     TYPE-ERROR-DATUM              the value
;;;;     TYPE-ERROR-EXPECTED-TYPE      a readable type built from CL types only,
;;;;                                   e.g. (OR NULL (INTEGER 0)); never a
;;;;                                   symbol of this package
;;;;   Its report names the option and says what is wanted, e.g.
;;;;     CORS option :CORS-MAX-AGE: "600" is not NIL or a non-negative integer
;;;;   (plus "(the value of its function)" for a function's value).
;;;;   * At MAKE-INSTANCE, for a plain value: restart STORE-VALUE (value):
;;;;     store VALUE in the option instead; it is checked again.
;;;;   * When a request is handled, for a function's value: restart USE-VALUE
;;;;     (value): use VALUE for this request only; it is checked again.
;;;;   A circular or dotted list is of the wrong type: CORS-OPTION-ERROR, never
;;;;   a hang. (SETF CORS-HANDLER-…) does not check; the next request does.
;;;;
;;;; THE POLICY (policy-protocol 0.1.0, on logic-protocol's default Datalog
;;;; backend, which loading logic-backend-datalog installs)
;;;;
;;;;   (CORS-POLICY handler request) → the POLICY-PROTOCOL policy (a POLICY or
;;;;   a LAYERED-POLICY) the request is decided with. The default method builds
;;;;   the outer layer from the option values (cached while they are plain
;;;;   values) and, when :CORS-POLICY is given, adds it as an INNER layer: it
;;;;   can only tighten (a forbid refuses; its permits change nothing). The
;;;;   vocabulary, shared with policies loaded from data (POLICY-PROTOCOL:
;;;;   LOAD-POLICY; JSON / TOML through the policy-protocol/settings system):
;;;;     action "origin"  resource: the Origin value, scheme and host
;;;;                      lowercased
;;;;     action "method"  resource: Access-Control-Request-Method as sent
;;;;     action "header"  resources: the Access-Control-Request-Headers
;;;;                      names, lowercased
;;;;     context facts    (credentials) when credentials are on,
;;;;                      (preflight) on a preflight
;;;;   A check passes when its decision's effect is :PERMIT. The Allow-Origin
;;;;   form ("*", the origin echoed, or none) is decided by the policy too
;;;;   (e.g. an obligation of the origin permit); "*" never with credentials.
;;;;   The options layer ("cors-options") combines :LAST-MATCH: first one
;;;;   fallback forbid per action that names what is allowed ("origin-not-
;;;;   allowed", "method-not-allowed", "header-not-allowed"; none for :ALL),
;;;;   then the permits, then the hard forbids (malformed origin, non-token
;;;;   names, Authorization under "*"). So a hard forbid beats any permit and
;;;;   every refusal by this layer names a rule and its :FEEDBACK.
;;;;   POLICY-PROTOCOL and LOGIC-PROTOCOL conditions pass through unwrapped.
;;;;
;;;; THE DECISION
;;;;
;;;;   (CORS-DECISION handler request) → a CORS-DECISION:
;;;;     CORS-DECISION-ORIGIN          the Origin header as sent, or NIL
;;;;     CORS-DECISION-PREFLIGHT-P     true for a preflight
;;;;     CORS-DECISION-ALLOWED-P       true when every check passed
;;;;     CORS-DECISION-REFUSAL         NIL, or the first check that failed:
;;;;                                   :ORIGIN (absent, malformed, or not
;;;;                                   allowed), :METHOD, :HEADERS
;;;;     CORS-DECISION-ALLOW-ORIGIN    "*", the origin as sent, or NIL
;;;;     CORS-DECISION-VARY-ORIGIN-P   true when responses carry Vary: Origin
;;;;     CORS-DECISION-POLICY          the policy evaluated (CORS-POLICY)
;;;;     CORS-DECISION-POLICY-DECISIONS  alist (CHECK . POLICY-PROTOCOL:DECISION),
;;;;                                   CHECK :ORIGIN, :METHOD or :HEADERS, for
;;;;                                   the checks that ran, in that order
;;;;   (EXPLAIN-CORS handler request &optional stream) → the explanation as
;;;;   text (a string; with STREAM, written there and NIL returned): one line
;;;;   saying whether the request is allowed; for a refusal, the check that
;;;;   failed, the refused origin, method or header names (only the refused
;;;;   ones), the deciding rule and layer, and the rule's feedback (what is
;;;;   allowed), e.g.
;;;;     CORS request refused: origin "https://evil.example" (rule
;;;;     origin-not-allowed, layer cors-options). The origin is not in the
;;;;     allowed origins (https://a.example).
;;;;   For a header refusal a line "Allowed request headers: ..." follows when
;;;;   some were allowed. Then the POLICY-PROTOCOL:POLICY-EXPLAIN text of that
;;;;   check's decision.
;;;;
;;;; HANDLE :AROUND on (CORS-HANDLER CLACK-REQUEST)
;;;;
;;;;   ORIGIN is the request's "origin" header (the env's :HEADERS hash table,
;;;;   lowercase keys). Well-formed: "null", or scheme "://" host [":" port]
;;;;   (RFC 6454 7.1, 3.3.4 origin-or-null): anything else (two values joined
;;;;   by commas, a space-separated origin list, a path) is refused (RFC 6454
;;;;   7.3) and never echoed. A PREFLIGHT is an :OPTIONS request with ORIGIN
;;;;   and an "access-control-request-method" header (3.3.2); OPTIONS without
;;;;   it reaches the app.
;;;;   STATIC "*": ORIGINS is the plain value :ALL, SEND-WILDCARD a plain true
;;;;   value, CREDENTIALS a plain false value and POLICY NIL (no :CORS-POLICY
;;;;   layer). Then every response that is not a preflight answer gets
;;;;   Access-Control-Allow-Origin: * and no Vary, Origin or not. Otherwise
;;;;   (a layer included) each request is decided by the policy (allowed: the
;;;;   obligation's form, "*" too; refused: no Allow-Origin), and every such
;;;;   response gets Vary: Origin: allowed, refused and no-Origin ones alike
;;;;   ("CORS protocol and HTTP caches").
;;;;   * No ORIGIN: (call-next-method), plus Vary: Origin or the static "*".
;;;;     No option function is called.
;;;;   * Preflight: answered at once; inner layers and the primary do not run.
;;;;     The response is (200 headers ()), HEADERS being (cors-headers handler
;;;;     request origin t): empty for a refused origin.
;;;;   * Otherwise: (map-response (call-next-method) f), F adding
;;;;     (cors-headers handler request origin nil) to the immediate response or
;;;;     the streamed head, in a NEW list (the response's own lists are not
;;;;     modified). A response that already has Access-Control-Allow-Origin is
;;;;     left as it is. A Vary header already there gets ", Origin" appended
;;;;     (unless it already names Origin) instead of a second Vary header.
;;;;   * A request with ORIGIN whose decision is a refusal (origin, method or
;;;;     headers) SIGNALs CORS-REQUEST-REFUSED (a CONDITION, not an error;
;;;;     readers CORS-REFUSED-DECISION and CORS-REFUSED-REASON, the first line
;;;;     of EXPLAIN-CORS, also its report) before answering: a HANDLER-BIND
;;;;     around HANDLE may log it; unhandled, nothing happens.
;;;;   For requests that are not CLACK-REQUESTs the method does not apply
;;;;   (pass-through).
;;;;
;;;; CORS-HEADERS handler request origin preflight-p → plist
;;;;
;;;;   The headers for ORIGIN (a string, or NIL for no Origin), as a property
;;;;   list of keyword names and string values, in this order, each only when
;;;;   it applies:
;;;;     :ACCESS-CONTROL-ALLOW-ORIGIN      CORS-DECISION-ALLOW-ORIGIN.
;;;;     :VARY                             "Origin" when
;;;;                                       CORS-DECISION-VARY-ORIGIN-P.
;;;;     :ACCESS-CONTROL-ALLOW-CREDENTIALS "true" when CREDENTIALS is true and
;;;;                                       the origin is allowed.
;;;;     :ACCESS-CONTROL-EXPOSE-HEADERS    EXPOSE-HEADERS joined with ", ", when
;;;;                                       not empty and the origin is allowed.
;;;;   and for a preflight whose origin and method are allowed, also:
;;;;     :ACCESS-CONTROL-ALLOW-METHODS     METHODS as written, joined with ", ".
;;;;     :ACCESS-CONTROL-ALLOW-HEADERS     the names in the request's
;;;;                                       "access-control-request-headers"
;;;;                                       (split on commas, trimmed, as written)
;;;;                                       that are allowed, joined with ", ";
;;;;                                       absent when none.
;;;;     :ACCESS-CONTROL-MAX-AGE           MAX-AGE in decimal, when not NIL.
;;;;   A refused origin: (:VARY "Origin") on a response that varies, NIL on a
;;;;   preflight answer (no CORS headers at all, 4.8 step 8). Mixins may
;;;;   specialize it and reach the default with CALL-NEXT-METHOD.
;;;;
;;;; Out of scope: the preflight cache, Private Network Access
;;;; (Access-Control-Allow-Private-Network), regex origins (a glob in a
;;;; :CORS-POLICY layer, or a function), per-route options.

(in-package #:middleware-cors)

(defclass cors-handler (handler)
  ((%cors-origins :initarg :cors-origins :initform :all :accessor cors-handler-origins)
   (%cors-methods :initarg :cors-methods
                  :initform (list "GET" "HEAD" "POST" "OPTIONS" "PUT" "PATCH" "DELETE")
                  :accessor cors-handler-methods)
   (%cors-allow-headers :initarg :cors-allow-headers :initform :all
                        :accessor cors-handler-allow-headers)
   (%cors-expose-headers :initarg :cors-expose-headers :initform nil
                         :accessor cors-handler-expose-headers)
   (%cors-credentials :initarg :cors-credentials :initform nil
                      :accessor cors-handler-credentials)
   (%cors-max-age :initarg :cors-max-age :initform nil :accessor cors-handler-max-age)
   (%cors-send-wildcard :initarg :cors-send-wildcard :initform nil
                        :accessor cors-handler-send-wildcard)
   (%cors-policy :initarg :cors-policy :initform nil :accessor cors-handler-policy)
   ;; Caches of the built policy (THE POLICY): (key . policy) and
   ;; ((outer . layer) . layered). Read and written under *CORS-LOCK*.
   (%cors-outer-cache :initform nil)
   (%cors-layered-cache :initform nil))
  (:documentation "Mixin answering CORS preflights and adding CORS headers (file header)."))

(defgeneric cors-headers (handler request origin preflight-p)
  (:documentation "The CORS headers for ORIGIN (a string or NIL) as a plist (file header)."))

(defgeneric cors-policy (handler request)
  (:documentation "The policy-protocol policy REQUEST is decided with (file header, THE POLICY)."))

;;; Option types: one table, used at MAKE-INSTANCE and per request.

(defun %proper-list-p (x)
  "True when X is a proper list. Total: NIL for circular or dotted lists."
  (loop for slow = x then (cdr slow)
        for fast = x then (cddr fast)
        for first = t then nil
        do (cond ((null fast) (return t))
                 ((atom fast) (return nil))
                 ((null (cdr fast)) (return t))
                 ((atom (cdr fast)) (return nil))
                 ((and (not first) (eq slow fast)) (return nil)))))

(defun %cors-names-p (x)
  "A proper list of strings or symbols."
  (and (%proper-list-p x) (every (lambda (e) (typep e '(or string symbol))) x)))

(defun %cors-origins-p (x)
  (or (eq x :all) (stringp x) (and (%proper-list-p x) (every #'stringp x))))

(defun %cors-allow-headers-p (x) (or (eq x :all) (%cors-names-p x)))

(defun %cors-max-age-p (x) (typep x '(or null (integer 0))))

(defun %cors-any-p (x) (declare (ignore x)) t)

(defun %cors-policy-value-p (x)
  (typep x '(or null symbol policy-protocol:policy policy-protocol:layered-policy)))

(defparameter +cors-options+
  ;; (slot initarg key expected-type predicate words)
  '((%cors-origins :cors-origins :origins (or (eql :all) string list) %cors-origins-p
     "the keyword :ALL, a string, or a proper list of strings")
    (%cors-methods :cors-methods :methods list %cors-names-p
     "a proper list of strings or symbols")
    (%cors-allow-headers :cors-allow-headers :allow-headers (or (eql :all) list)
     %cors-allow-headers-p "the keyword :ALL or a proper list of strings or symbols")
    (%cors-expose-headers :cors-expose-headers :expose-headers list %cors-names-p
     "a proper list of strings or symbols")
    (%cors-credentials :cors-credentials :credentials t %cors-any-p "a generalized boolean")
    (%cors-max-age :cors-max-age :max-age (or null (integer 0)) %cors-max-age-p
     "NIL or a non-negative integer")
    (%cors-send-wildcard :cors-send-wildcard :send-wildcard t %cors-any-p
     "a generalized boolean")
    (%cors-policy :cors-policy :policy
     (or null symbol policy-protocol:policy policy-protocol:layered-policy)
     %cors-policy-value-p
     "NIL, a policy-protocol POLICY or LAYERED-POLICY, or a symbol naming one"))
  "One row per option: slot, initarg, snapshot key, readable expected type (CL and
policy-protocol types only), exact check, the wanted value in words (file header).")

;;; Conditions (file header, OPTION ERRORS and HANDLE)

(define-condition cors-option-error (type-error)
  ((option :initarg :option :reader cors-option-error-option
           :documentation "The initarg, e.g. :CORS-MAX-AGE.")
   (function-p :initarg :function-p :initform nil :reader cors-option-error-function-p
               :documentation "True when the value came from the option's function."))
  (:report (lambda (c s)
             (let ((*print-circle* t)
                   (row (find (cors-option-error-option c) +cors-options+ :key #'second)))
               (format s "CORS option ~S: ~S is not ~:[of type ~S~;~:*~A~*~]~
                          ~:[~; (the value of its function)~]"
                       (cors-option-error-option c) (type-error-datum c)
                       (sixth row) (type-error-expected-type c)
                       (cors-option-error-function-p c)))))
  (:documentation "A CORS option value of the wrong type (file header, OPTION ERRORS)."))

(define-condition cors-request-refused (condition)
  ((decision :initarg :decision :reader cors-refused-decision
             :documentation "The CORS-DECISION.")
   (reason :initarg :reason :initform nil :reader cors-refused-reason
           :documentation "One line: the refusal, its rule and why (the first line of EXPLAIN-CORS)."))
  (:report (lambda (c s)
             (or (and (cors-refused-reason c) (write-string (cors-refused-reason c) s))
                 (format s "CORS request refused (~(~A~))"
                         (cors-decision-refusal (cors-refused-decision c))))))
  (:documentation "Signalled (not an error) for a refused CORS request (file header, HANDLE)."))

(defun %cors-read-value ()
  (format *query-io* "Value (evaluated): ")
  (finish-output *query-io*)
  (list (eval (read *query-io*))))

(defun %cors-checked (row value function-p restart)
  "VALUE once it satisfies ROW's check. Else CORS-OPTION-ERROR with RESTART
(STORE-VALUE or USE-VALUE) taking a new value, checked again."
  (destructuring-bind (slot initarg key type predicate words) row
    (declare (ignore slot key words))
    (loop until (funcall predicate value)
          do (restart-case (error 'cors-option-error :option initarg :datum value
                                                     :expected-type type :function-p function-p)
               (store-value (new)
                 :test (lambda (c) (declare (ignore c)) (eq restart 'store-value))
                 :report (lambda (s) (format s "Store a new value in the option ~S." initarg))
                 :interactive %cors-read-value
                 (setf value new))
               (use-value (new)
                 :test (lambda (c) (declare (ignore c)) (eq restart 'use-value))
                 :report (lambda (s) (format s "Use a value of ~S for this request." initarg))
                 :interactive %cors-read-value
                 (setf value new))))
    value))

(defmethod initialize-instance :after ((handler cors-handler) &key)
  "Check the plain option values (STORE-VALUE); function values are checked per request."
  (dolist (row +cors-options+)
    (let ((value (slot-value handler (first row))))
      (unless (functionp value)
        (setf (slot-value handler (first row))
              (%cors-checked row value nil 'store-value))))))

(defvar *%cors-snapshot* nil
  "(handler request . plist) of the option values read for the request at hand.")

(defun %cors-values (handler request)
  "The checked option values for REQUEST as a plist keyed by the table's keys: each
function called once per request (in HANDLE's extent), each value checked (USE-VALUE)."
  (let ((memo *%cors-snapshot*))
    (if (and memo (eq (first memo) handler) (eq (second memo) request))
        (cddr memo)
        (loop for row in +cors-options+
              for raw = (slot-value handler (first row))
              for function-p = (functionp raw)
              collect (third row)
              collect (%cors-checked row (if function-p (funcall raw request) raw)
                                     function-p 'use-value)))))

(defun %cors-static-wildcard-p (handler)
  "STATIC \"*\" (file header): from the slots alone, no option function called.
Never with a :CORS-POLICY layer: then EVALUATE-POLICY decides each request."
  (let ((origins (slot-value handler '%cors-origins))
        (wildcard (slot-value handler '%cors-send-wildcard))
        (credentials (slot-value handler '%cors-credentials))
        (layer (slot-value handler '%cors-policy)))
    (and (eq origins :all)
         wildcard (not (functionp wildcard))
         (null credentials)
         (null layer))))

;;; Request readers and strings

(defun %cors-request-header (request name)
  "The value of header NAME (lowercase) in REQUEST's env, or NIL."
  (let ((table (getf (clack-request-env request) :headers)))
    (and (hash-table-p table) (values (gethash name table)))))

(defun %cors-preflight-p (request)
  "True for an OPTIONS request with an Access-Control-Request-Method header."
  (let ((method (getf (clack-request-env request) :request-method)))
    (and (typep method '(or string symbol))
         (string-equal (string method) "OPTIONS")
         (%cors-request-header request "access-control-request-method")
         t)))

(defun %cors-split (string)
  "The comma-separated items of STRING, trimmed of blanks, empty ones dropped."
  (when string
    (loop for start = 0 then (1+ end)
          for end = (position #\, string :start start)
          for item = (string-trim '(#\Space #\Tab) (subseq string start end))
          unless (string= item "") collect item
          while end)))

(defun %cors-join (names)
  "NAMES (strings or symbols) joined with \", \"."
  (format nil "~{~A~^, ~}" (mapcar #'string names)))

(defun %cors-name-member (name names)
  "True when NAME is STRING-EQUAL to one of NAMES (strings or symbols)."
  (member name names :test (lambda (a b) (string-equal (string a) (string b)))))

(defun %ascii-alnum-p (c) (and (char< c (code-char 128)) (alphanumericp c)))

(defun %ascii-digit-p (c) (char<= #\0 c #\9))

(defun %cors-host-port-p (s)
  "S is host [\":\" port]: host a bracketed IPv6 literal or 1+ of ALPHA / DIGIT /
\"-._~%\", port 1+ DIGIT."
  (let* ((bracket (and (plusp (length s)) (char= (char s 0) #\[)))
         (host-end (if bracket
                       (let ((close (position #\] s))) (and close (1+ close)))
                       (or (position #\: s) (length s)))))
    (and host-end
         (> host-end (if bracket 2 0))
         (every (if bracket
                    (lambda (c) (or (digit-char-p c 16) (find c ":.")))
                    (lambda (c) (or (%ascii-alnum-p c) (find c "-._~%"))))
                (subseq s (if bracket 1 0) (if bracket (1- host-end) host-end)))
         (or (= host-end (length s))
             (and (char= (char s host-end) #\:)
                  (< (1+ host-end) (length s))
                  (every #'%ascii-digit-p (subseq s (1+ host-end))))))))

(defun %cors-well-formed-origin-p (origin)
  "\"null\", or scheme \"://\" host [\":\" port] (RFC 6454 7.1)."
  (or (string= origin "null")
      (let ((sep (search "://" origin)))
        (and sep (plusp sep)
             (alpha-char-p (char origin 0))
             (every (lambda (c) (or (%ascii-alnum-p c) (find c "+-."))) (subseq origin 0 sep))
             (%cors-host-port-p (subseq origin (+ sep 3)))))))

;;; The policy (file header, THE POLICY): option values → rule forms.
;;; A mapping from configuration data to rules; every allow / deny and the
;;; Allow-Origin form is decided by EVALUATE-POLICY.

(defparameter +cors-safelisted-methods+ '("GET" "HEAD" "POST")
  "CORS-safelisted methods (Fetch 2.2.1): pass without being listed.")

(defun %cors-literal-p (name chars)
  "NAME is non-empty and has none of CHARS: usable as a literal pattern."
  (and (plusp (length name)) (not (find-if (lambda (c) (find c chars)) name))))

;;; The options layer combines :LAST-MATCH over three groups, in this order:
;;;   1. a FALLBACK forbid per action, on every resource ("<action>-not-allowed",
;;;      :feedback naming what is allowed): a default deny that names a rule;
;;;   2. the PERMITS for the configured values;
;;;   3. the HARD forbids (malformed origin, non-tokens, Authorization under "*").
;;; The last rule that applies wins, so a hard forbid beats every permit and a
;;; permit beats the fallback: per resource the same effect as :FORBID-OVERRIDES
;;; with a named forbid where a resource was undecided before.
;;; (policy-protocol#7: a named default under :FORBID-OVERRIDES would replace this.)
;;; Each function below returns (FALLBACKS PERMITS FORBIDS).

(defun %cors-names-text (names)
  "NAMES joined with \", \", or \"none\"."
  (if names (%cors-join names) "none"))

(defun %cors-origin-rules (origins)
  (list
   (unless (eq origins :all)
     (list `(forbid :id "origin-not-allowed" :action "origin"
                    :feedback ,(format nil "The origin is not in the allowed origins (~A)."
                                       (%cors-names-text (if (stringp origins)
                                                             (list origins)
                                                             origins))))))
   (if (eq origins :all)
       '((permit :id "origin-any" :action "origin" :resource "*"
          :when (or (credentials) (not (send-wildcard)))
          :obligation (allow-origin "echo"))
         (permit :id "origin-any-wildcard" :action "origin" :resource "*"
          :when (and (send-wildcard) (not (credentials)))
          :obligation (allow-origin "*")))
       ;; Literal globs only: a value with * ? \ can equal no serialized origin.
       (loop for origin in (if (stringp origins) (list origins) origins)
             for i from 0
             for lower = (string-downcase origin)
             when (%cors-literal-p lower "*?\\")
               collect `(permit :id ,(format nil "origin-~D" i) :action "origin"
                                :resource ,lower :obligation (allow-origin "echo"))))
   (list '(forbid :id "origin-malformed" :action "origin" :when (malformed-origin)
           :feedback "The Origin header is not a serialized origin or \"null\" (RFC 6454 7.1, 7.3)."))))

(defun %cors-token-rules (action names fallback-feedback)
  "Rules for the method or header NAMES (strings, as compared): a fallback
forbid with FALLBACK-FEEDBACK (NIL: none), \"*\" without credentials, each name
as an exact literal, a forbid for non-tokens."
  (list
   (when fallback-feedback
     (list `(forbid :id ,(format nil "~A-not-allowed" action) :action ,action
                    :feedback ,fallback-feedback)))
   (append
    (when (member "*" names :test #'string=)
      (list `(permit :id ,(format nil "~A-any" action) :action ,action :resource "*"
                     :when (not (credentials)))))
    (loop for name in names
          for i from 0
          when (%cors-literal-p name "/\\")
            collect `(permit :id ,(format nil "~A-~D" action i) :action ,action
                             :resource (:path ,name))))
   (list `(forbid :id ,(format nil "~A-not-token" action) :action ,action :resource "*/*"
                  :feedback ,(format nil "Not an HTTP ~A token." action)))))

(defun %cors-method-rules (methods)
  (let ((names (mapcar #'string methods)))
    (destructuring-bind (fallbacks permits forbids)
        (%cors-token-rules
         "method" names
         (format nil "The method is not in the allowed methods (~A); GET, HEAD and POST ~
                      always pass; methods compare byte for byte."
                 (%cors-names-text names)))
      (list fallbacks
            (append (loop for m in +cors-safelisted-methods+
                          collect `(permit :id ,(format nil "method-safelisted-~(~A~)" m)
                                           :action "method" :resource (:path ,m)))
                    permits)
            forbids))))

(defun %cors-header-rules (allow-headers)
  (if (eq allow-headers :all)
      (list '()
            '((permit :id "header-all" :action "header" :resource "*"))
            '((forbid :id "header-not-token" :action "header" :resource "*/*"
               :feedback "Not an HTTP header token.")))
      (let ((names (mapcar (lambda (n) (string-downcase (string n))) allow-headers)))
        (destructuring-bind (fallbacks permits forbids)
            (%cors-token-rules
             "header" names
             (format nil "The header is not in the allowed headers (~A)."
                     (%cors-names-text names)))
          (list fallbacks permits
                (append
                 forbids
                 ;; Fetch 2.2.2: "*" never covers Authorization; it must be listed by name.
                 (when (and (member "*" names :test #'string=)
                            (not (member "authorization" names :test #'string=)))
                   (list '(forbid :id "header-any-authorization" :action "header"
                           :resource (:path "authorization") :when (not (credentials))
                           :feedback "\"*\" does not cover Authorization; list it by name (Fetch 2.2.2).")))))))))

(defun %cors-options-policy (handler origins methods allow-headers)
  "The outer layer for these (checked) values; cached by EQUAL on them. Call
under *CORS-LOCK*."
  ;; A copy: an option list changed in place must not change the cached key.
  (let ((key (copy-tree (list origins methods allow-headers)))
        (cell (slot-value handler '%cors-outer-cache)))
    (if (and cell (equal key (car cell)))
        (cdr cell)
        (let* ((groups (list (%cors-origin-rules origins)
                             (%cors-method-rules methods)
                             (%cors-header-rules allow-headers)))
               (policy (policy-protocol:make-policy
                        :name "cors-options"
                        :combining :last-match
                        ;; fallbacks, then permits, then hard forbids
                        :rules (loop for k below 3
                                     append (loop for g in groups append (nth k g))))))
          (setf (slot-value handler '%cors-outer-cache) (cons key policy))
          policy))))

(defvar *cors-lock* (bt:make-recursive-lock "middleware-cors policy")
  "Held around building and evaluating policies (policy-protocol#2: EVALUATE-POLICY
is not thread-safe; :CORS-POLICY layers may be shared across handlers).")

(defmethod cors-policy ((handler cors-handler) request)
  "The options layer, plus :CORS-POLICY as an INNER layer (file header, THE POLICY)."
  (let ((option-values (%cors-values handler request)))
    (bt:with-recursive-lock-held (*cors-lock*)
      (let* ((outer (%cors-options-policy handler (getf option-values :origins)
                                          (getf option-values :methods)
                                          (getf option-values :allow-headers)))
             (named (getf option-values :policy))
             (layer (if (symbolp named)
                        (and named (or (policy-protocol:find-policy named) named))
                        named))
             (cell (slot-value handler '%cors-layered-cache)))
        (cond ((null layer) outer)
              ((and cell (eq (caar cell) outer) (eq (cdar cell) layer)) (cdr cell))
              (t (let ((layered (policy-protocol:make-layered-policy outer layer)))
                   (setf (slot-value handler '%cors-layered-cache)
                         (cons (cons outer layer) layered))
                   layered)))))))

;;; The decision (file header, THE DECISION)

(defclass cors-decision ()
  ((origin :initarg :origin :initform nil :reader cors-decision-origin)
   (preflight-p :initarg :preflight-p :initform nil :reader cors-decision-preflight-p)
   (allowed-p :initarg :allowed-p :initform nil :reader cors-decision-allowed-p)
   (refusal :initarg :refusal :initform nil :reader cors-decision-refusal)
   (allow-origin :initarg :allow-origin :initform nil :reader cors-decision-allow-origin)
   (vary-origin-p :initarg :vary-origin-p :initform nil :reader cors-decision-vary-origin-p)
   (policy :initarg :policy :initform nil :reader cors-decision-policy)
   (policy-decisions :initarg :policy-decisions :initform '()
                     :reader cors-decision-policy-decisions)
   (%option-values :initarg :option-values :initform '() :reader %decision-option-values
                   :documentation "The option values the request was decided with.")
   (%allowed-headers :initarg :allowed-headers :initform '() :reader %decision-allowed-headers
                     :documentation "The requested header names allowed, as written.")
   (%subjects :initarg :subjects :initform '() :reader %decision-subjects
              :documentation "Alist (CHECK . values it checked, as sent), for EXPLAIN-CORS."))
  (:documentation "How a request was decided, with the policy-protocol decisions (file header)."))

(defun %permit-p (decision)
  (eq :permit (policy-protocol:decision-effect decision)))

(defun %cors-evaluate (policy action resources context)
  (bt:with-recursive-lock-held (*cors-lock*)
    (policy-protocol:evaluate-policy
     policy (list :action action :resources resources :context context)
     :obligations '("allow-origin"))))

(defun %cors-allow-origin-form (decision origin)
  "The Allow-Origin value the permit DECISION's obligation names: \"*\" or ORIGIN."
  (let ((form (second (assoc "allow-origin" (policy-protocol:decision-obligations decision)
                             :test #'equal))))
    (cdr (assoc form (list (cons "*" "*") (cons "echo" origin)) :test #'equal))))

(defun %cors-no-origin-decision (handler)
  (let ((static (%cors-static-wildcard-p handler)))
    (make-instance 'cors-decision
                   :refusal :origin
                   :allow-origin (and static "*")
                   :vary-origin-p (not static))))

(defun %cors-decide (handler request origin preflight-p)
  "The CORS-DECISION for REQUEST from ORIGIN: the checks :ORIGIN, :METHOD,
:HEADERS that apply, in order, stopping at the first that is not a permit."
  (if (null origin)
      (%cors-no-origin-decision handler)
      (let* ((option-values (%cors-values handler request))
             (*%cors-snapshot* (list* handler request option-values))
             (static (%cors-static-wildcard-p handler))
             (method (and preflight-p
                          (%cors-request-header request "access-control-request-method")))
             (written (and preflight-p
                           (%cors-split (%cors-request-header
                                         request "access-control-request-headers"))))
             (lowered (mapcar #'string-downcase written))
             (context (append (and (getf option-values :credentials) '((credentials)))
                              (and preflight-p '((preflight)))
                              (and (getf option-values :send-wildcard) '((send-wildcard)))
                              (and (not (%cors-well-formed-origin-p origin))
                                   '((malformed-origin)))))
             (checks (append (list (list :origin "origin" (list (string-downcase origin))))
                             (and preflight-p (list (list :method "method" (list method))))
                             (and preflight-p lowered (list (list :headers "header" lowered))))))
        (bt:with-recursive-lock-held (*cors-lock*)
          (let* ((policy (cors-policy handler request))
                 (decisions (loop for (check action resources) in checks
                                  for d = (%cors-evaluate policy action resources context)
                                  collect (cons check d)
                                  until (not (%permit-p d))))
                 (refusal (car (find-if-not #'%permit-p decisions :key #'cdr)))
                 (origin-decision (cdr (assoc :origin decisions)))
                 (origin-ok (%permit-p origin-decision))
                 (headers-decision (cdr (assoc :headers decisions)))
                 (allowed-headers
                   (and headers-decision
                        (if (%permit-p headers-decision)
                            written
                            (loop for name in written
                                  for lower in lowered
                                  when (%permit-p (%cors-evaluate policy "header"
                                                                  (list lower) context))
                                    collect name)))))
            (make-instance 'cors-decision
                           :origin origin
                           :preflight-p preflight-p
                           :allowed-p (null refusal)
                           :refusal refusal
                           ;; The policy's form for an allowed origin; else the
                           ;; static "*" every non-preflight response carries.
                           :allow-origin (or (and origin-ok
                                                  (%cors-allow-origin-form origin-decision origin))
                                             (and static (not preflight-p) "*"))
                           :vary-origin-p (and (not static) (or (not preflight-p) origin-ok))
                           :policy policy
                           :policy-decisions decisions
                           :option-values option-values
                           :allowed-headers allowed-headers
                           :subjects (list (list :origin origin) (list :method method)
                                           (cons :headers written))))))))

(defvar *%cors-current* nil
  "(handler request origin preflight-p decision) while HANDLE decides a request.")

(defun %cors-current-decision (handler request origin preflight-p)
  (let ((current *%cors-current*))
    (if (and current
             (eq (first current) handler) (eq (second current) request)
             (equal (third current) origin) (eq (fourth current) preflight-p))
        (fifth current)
        (%cors-decide handler request origin preflight-p))))

(defun cors-decision (handler request)
  "The CORS-DECISION for REQUEST (file header, THE DECISION)."
  (let ((origin (%cors-request-header request "origin")))
    (%cors-current-decision handler request origin
                            (and origin (%cors-preflight-p request)))))

(defun %cors-layer-text (policy)
  (let ((name (and policy (policy-protocol:policy-name policy))))
    (if (symbolp name) (and name (string-downcase (symbol-name name))) name)))

(defun %cors-refused-headers (d)
  "The requested header names (as written) the decision D refused."
  (remove-if (lambda (name) (member name (%decision-allowed-headers d) :test #'string=))
             (cdr (assoc :headers (%decision-subjects d)))))

(defun %cors-refusal-reason (d)
  "One line: why the decision D refuses its request (file header, THE DECISION);
NIL when D allows it."
  (let ((origin (cors-decision-origin d))
        (refusal (cors-decision-refusal d)))
    (cond ((cors-decision-allowed-p d) nil)
          ((null origin) "CORS request refused: no Origin header.")
          (t
           (let* ((pd (cdr (assoc refusal (cors-decision-policy-decisions d))))
                  (rule (and pd (policy-protocol:decision-rule pd)))
                  (names (ecase refusal
                           (:origin (list origin))
                           (:method (cdr (assoc :method (%decision-subjects d))))
                           (:headers (%cors-refused-headers d)))))
             (format nil "CORS ~:[request~;preflight~] refused: ~A ~{~S~^, ~} ~
                          (~:[no rule decides~*~;rule ~:*~A~@[, layer ~A~]~]).~@[ ~A~]"
                     (cors-decision-preflight-p d)
                     (if (eq refusal :headers)
                         (if (rest names) "headers" "header")
                         (string-downcase (symbol-name refusal)))
                     names
                     (and rule (policy-protocol:policy-rule-id rule))
                     (and rule (%cors-layer-text (policy-protocol:decision-layer pd)))
                     (and pd (policy-protocol:decision-feedback pd))))))))

(defun explain-cors (handler request &optional stream)
  "Why REQUEST is allowed or refused, as text (file header, THE DECISION)."
  (flet ((write-it (s)
           (let* ((d (cors-decision handler request))
                  (decisions (cors-decision-policy-decisions d))
                  (refusal (cors-decision-refusal d))
                  (policy-decision (cdr (if refusal
                                            (assoc refusal decisions)
                                            (car (last decisions))))))
             (if (cors-decision-allowed-p d)
                 (format s "CORS ~:[request~;preflight~] allowed: origin ~S.~%"
                         (cors-decision-preflight-p d) (cors-decision-origin d))
                 (format s "~A~%" (%cors-refusal-reason d)))
             (when (and (eq refusal :headers) (%decision-allowed-headers d))
               (format s "Allowed request headers: ~A.~%" (%cors-join (%decision-allowed-headers d))))
             (when policy-decision
               (policy-protocol:policy-explain policy-decision s)))))
    (if stream
        (progn (write-it stream) nil)
        (with-output-to-string (s) (write-it s)))))

;;; The headers

(defmethod cors-headers ((handler cors-handler) request origin preflight-p)
  "The default headers (file header), rendered from the CORS-DECISION."
  (let* ((d (%cors-current-decision handler request origin preflight-p))
         (decisions (cors-decision-policy-decisions d))
         (origin-ok (let ((o (cdr (assoc :origin decisions)))) (and o (%permit-p o))))
         (method-ok (let ((m (cdr (assoc :method decisions)))) (and m (%permit-p m))))
         (option-values (%decision-option-values d))
         (headers '()))
    (unless (and preflight-p (not origin-ok))   ; 4.8 step 8: nothing at all
      (flet ((add (name value)
               (when value (push name headers) (push value headers))))
        (add :access-control-allow-origin (cors-decision-allow-origin d))
        (add :vary (and (cors-decision-vary-origin-p d) "Origin"))
        (add :access-control-allow-credentials
             (and origin-ok (getf option-values :credentials) "true"))
        (add :access-control-expose-headers
             (and origin-ok (getf option-values :expose-headers)
                  (%cors-join (getf option-values :expose-headers))))
        (when (and preflight-p method-ok)
          (add :access-control-allow-methods (%cors-join (getf option-values :methods)))
          (add :access-control-allow-headers
               (and (%decision-allowed-headers d) (%cors-join (%decision-allowed-headers d))))
          (add :access-control-max-age
               (and (getf option-values :max-age) (format nil "~D" (getf option-values :max-age)))))))
    (nreverse headers)))

;;; The response

(defun %cors-has-header-p (headers name)
  "True when the header plist HEADERS has NAME (STRING-EQUAL on (string name))."
  (loop for (present) on headers by #'cddr
        thereis (string-equal (string name) (string present))))

(defun %cors-vary-with-origin (value)
  "VALUE, a Vary header value, naming Origin."
  (if (%cors-name-member "Origin" (%cors-split value))
      value
      (format nil "~A, Origin" value)))

(defun %merge-cors-headers (response additions)
  "A new immediate response with the CORS headers ADDITIONS (file header): RESPONSE
itself when it has Access-Control-Allow-Origin or ADDITIONS is NIL; else a copy whose
Vary names Origin and that ends with the additions it lacks."
  (destructuring-bind (status headers &rest rest) response
    (if (or (null additions)
            (%cors-has-header-p headers :access-control-allow-origin))
        response
        (list* status
               (append (loop for (name value) on headers by #'cddr
                             collect name
                             collect (if (and (getf additions :vary)
                                              (string-equal (string name) "vary")
                                              (stringp value))
                                         (%cors-vary-with-origin value)
                                         value))
                       (loop for (name value) on additions by #'cddr
                             unless (%cors-has-header-p headers name)
                               collect name
                               and collect value))
               rest))))

(defmethod handle :around ((handler cors-handler) (request clack-request))
  "Answer preflights at once; add CORS headers to other responses (file header)."
  (let* ((origin (%cors-request-header request "origin"))
         (preflight-p (and origin (%cors-preflight-p request)))
         (decision (%cors-decide handler request origin preflight-p))
         (*%cors-current* (list handler request origin preflight-p decision)))
    ;; Signalled outside *CORS-LOCK*: a handler may call EXPLAIN-CORS or log.
    (when (and origin (not (cors-decision-allowed-p decision)))
      (signal 'cors-request-refused :decision decision
                                     :reason (%cors-refusal-reason decision)))
    (if preflight-p
        (list 200 (cors-headers handler request origin t) nil)
        ;; Computed here, in HANDLE's extent: option functions (and their
        ;; type errors) never run on a streaming thread.
        (let ((additions (cors-headers handler request origin nil)))
          (if additions
              (map-response (call-next-method)
                            (lambda (response)
                              (%merge-cors-headers response additions)))
              (call-next-method))))))
