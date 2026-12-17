;;;; middleware-cors 0.4.0: CORS-HANDLER, the CORS mixin of middleware-protocol,
;;;; conformant to the WHATWG Fetch Standard (https://fetch.spec.whatwg.org/:
;;;; 3.3 CORS protocol, 4.8 CORS-preflight fetch, 4.10 CORS check, and "CORS
;;;; protocol and HTTP caches"). The allow / deny decisions go through
;;;; policy-protocol (rule rules-and-logic; brief: cl-stack
;;;; docs/capabilities/middleware.md, M3). Header formatting, list splitting,
;;;; Vary merging and the option type checks stay plain Lisp.
;;;; Spec evidence: the cl-stack-demos harness/middleware oracle and checklist.
;;;; The Host / Origin guard ORIGIN-GUARD-HANDLER is in origin-guard.lisp.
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
;;;;   * ORIGINS: :ALL, :ALL-WITH-CREDENTIALS, a string, or a list of strings.
;;;;     An origin is allowed when, with its scheme and host lowercased, it
;;;;     equals one of them (likewise lowercased); any well-formed origin for
;;;;     :ALL. "null" is an origin like any other (RFC 6454 6.1). :ALL with
;;;;     credentials is refused (OPTION ERRORS): it would echo every origin
;;;;     with Allow-Credentials. :ALL-WITH-CREDENTIALS is the explicit opt-in;
;;;;     "null" is then refused while credentials are on (list it to allow
;;;;     it). Configured values are not checked for being serialized origins
;;;;     ("https://a.example/" matches nothing).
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
;;;;   0.4.0 (#17): ORIGINS :ALL with CREDENTIALS true signals
;;;;   CORS-CREDENTIALS-ORIGINS-ERROR (a CORS-OPTION-ERROR for :CORS-ORIGINS,
;;;;   datum :ALL), with the same restarts: list the origins, or opt in with
;;;;   :ALL-WITH-CREDENTIALS.
;;;;
;;;; THE POLICY (policy-protocol 0.4.0, on logic-protocol's default Datalog
;;;; backend, which loading logic-backend-datalog installs)
;;;;
;;;;   (CORS-POLICY handler request) → the POLICY-PROTOCOL policy (a POLICY or
;;;;   a LAYERED-POLICY) the request is decided with. The default method returns
;;;;   a LAYERED-POLICY of the options policy built from the option values
;;;;   (cached while they are plain values) and, when :CORS-POLICY is given, of
;;;;   it as an INNER layer: it can only tighten (a forbid refuses; its permits
;;;;   change nothing). The vocabulary, shared with policies loaded from data
;;;;   (POLICY-PROTOCOL:LOAD-POLICY; JSON / TOML through the
;;;;   policy-protocol/settings system):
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
;;;;   The options policy: one POLICY named "cors-options", :FORBID-OVERRIDES
;;;;   over the permits and the hard forbids of all three actions (malformed
;;;;   origin, non-token names, Authorization under "*"), with a named default
;;;;   forbid per action that says what is allowed ("origin-not-allowed",
;;;;   "method-not-allowed", "header-not-allowed"; none for :ALL), each scoped
;;;;   to its action (:for-action, policy-protocol 0.4.0), so it never fires
;;;;   for another action. So a hard forbid beats any permit, every refusal
;;;;   names a rule and its :FEEDBACK, and a permit names its own rule. Every
;;;;   check is decided by the policy CORS-POLICY returns.
;;;;   Options values are matched exactly ((:EXACT "…") patterns).
;;;;   POLICY-PROTOCOL and LOGIC-PROTOCOL conditions pass through unwrapped.
;;;;
;;;; THREADS
;;;;
;;;;   A handler may serve requests on many threads at once. No lock is held
;;;;   while option functions, CORS-POLICY methods or the policy engine run;
;;;;   a per-handler lock guards only reading and replacing the policy caches.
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
   ;; Caches of the built policies (THE POLICY): (key . options-policy) and
   ;; ((options layer) . policy). A cell is never changed; the lock guards
   ;; only reading and replacing it.
   (%cors-outer-cache :initform nil)
   (%cors-layered-cache :initform nil)
   (%cors-cache-lock :initform (bt:make-lock "middleware-cors cache")))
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
  (or (eq x :all) (eq x :all-with-credentials) (stringp x)
      (and (%proper-list-p x) (every #'stringp x))))

(defun %cors-allow-headers-p (x) (or (eq x :all) (%cors-names-p x)))

(defun %cors-max-age-p (x) (typep x '(or null (integer 0))))

(defun %cors-any-p (x) (declare (ignore x)) t)

(defun %cors-policy-value-p (x)
  (typep x '(or null symbol policy-protocol:policy policy-protocol:layered-policy)))

(defparameter +cors-options+
  ;; (slot initarg key expected-type predicate words)
  '((%cors-origins :cors-origins :origins (or (member :all :all-with-credentials) string list)
                   %cors-origins-p
                   "the keyword :ALL or :ALL-WITH-CREDENTIALS, a string, or a proper list of strings")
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

(define-condition cors-credentials-origins-error (cors-option-error)
  ()
  (:report (lambda (c s)
             (format s "CORS option ~S: ~S with :CORS-CREDENTIALS true would echo every ~
                        origin, \"null\" included, with Access-Control-Allow-Credentials: true; ~
                        list the origins, or opt in with :ALL-WITH-CREDENTIALS~
                        ~:[~; (the value of its function)~]"
                     (cors-option-error-option c) (type-error-datum c)
                     (cors-option-error-function-p c))))
  (:documentation "0.4.0 (#17): :CORS-ORIGINS :ALL with credentials on (file header, OPTION ERRORS)."))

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

(defun %cors-checked-credentials (origins credentials function-p restart)
  "ORIGINS once it is not :ALL with CREDENTIALS true (#17). Else
CORS-CREDENTIALS-ORIGINS-ERROR with RESTART taking new origins, checked again."
  (loop with row = (find :cors-origins +cors-options+ :key #'second)
        while (and (eq origins :all) credentials)
        do (restart-case (error 'cors-credentials-origins-error
                                :option :cors-origins :datum origins
                                :expected-type '(or (eql :all-with-credentials) string list)
                                :function-p function-p)
             (store-value (new)
               :test (lambda (c) (declare (ignore c)) (eq restart 'store-value))
               :report (lambda (s) (format s "Store new origins in the option :CORS-ORIGINS."))
               :interactive %cors-read-value
               (setf origins (%cors-checked row new function-p restart)))
             (use-value (new)
               :test (lambda (c) (declare (ignore c)) (eq restart 'use-value))
               :report (lambda (s) (format s "Use origins for this request."))
               :interactive %cors-read-value
               (setf origins (%cors-checked row new function-p restart)))))
  origins)

(defmethod initialize-instance :after ((handler cors-handler) &key)
  "Check the plain option values (STORE-VALUE); function values are checked per request."
  (dolist (row +cors-options+)
    (let ((value (slot-value handler (first row))))
      (unless (functionp value)
        (setf (slot-value handler (first row))
              (%cors-checked row value nil 'store-value)))))
  (let ((origins (slot-value handler '%cors-origins))
        (credentials (slot-value handler '%cors-credentials)))
    (unless (or (functionp origins) (functionp credentials))
      (setf (slot-value handler '%cors-origins)
            (%cors-checked-credentials origins credentials nil 'store-value)))))

(defvar *%cors-snapshot* nil
  "(handler request . plist) of the option values read for the request at hand.")

(defun %cors-values (handler request)
  "The checked option values for REQUEST as a plist keyed by the table's keys: each
function called once per request (in HANDLE's extent), each value checked (USE-VALUE),
:ORIGINS :ALL never with credentials (#17)."
  (let ((memo *%cors-snapshot*))
    (if (and memo (eq (first memo) handler) (eq (second memo) request))
        (cddr memo)
        (let ((plist (loop for row in +cors-options+
                           for raw = (slot-value handler (first row))
                           for function-p = (functionp raw)
                           collect (third row)
                           collect (%cors-checked row (if function-p (funcall raw request) raw)
                                                  function-p 'use-value))))
          (setf (getf plist :origins)
                (%cors-checked-credentials (getf plist :origins) (getf plist :credentials)
                                           (or (functionp (slot-value handler '%cors-origins))
                                               (functionp (slot-value handler '%cors-credentials)))
                                           'use-value))
          plist))))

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

(defun %cors-names-text (names)
  "NAMES joined with \", \", or \"none\"."
  (if names (%cors-join names) "none"))

;;; Each function below returns (values DEFAULT RULES) for one action: the
;;; named default forbid scoped to the action (NIL: none) and the permits and
;;; hard forbids.

(defun %cors-origin-rules (origins)
  (let ((listed (if (stringp origins) (list origins) origins))
        (any (member origins '(:all :all-with-credentials))))
    (values
     (unless any
       `(forbid :id "origin-not-allowed" :for-action "origin"
                :feedback ,(format nil "The origin is not in the allowed origins (~A)."
                                   (%cors-names-text listed))))
     (append
      (if any
          '((permit :id "origin-any" :action "origin" :resource "*"
                    :when (or (credentials) (not (send-wildcard)))
                    :obligation (allow-origin "echo"))
            (permit :id "origin-any-wildcard" :action "origin" :resource "*"
                    :when (and (send-wildcard) (not (credentials)))
                    :obligation (allow-origin "*"))
            ;; #17: "null" (sandboxed frames, file: pages) is never covered by
            ;; any origin when credentials are on; list it to allow it.
            (forbid :id "origin-any-null-credentials" :action "origin" :resource (:exact "null")
                    :when (credentials)
                    :feedback "\"null\" is not covered by any origin with credentials; list it to allow it."))
          (loop for origin in listed
                for i from 0
                when (plusp (length origin))
                  collect `(permit :id ,(format nil "origin-~D" i) :action "origin"
                                   :resource (:exact ,(string-downcase origin))
                                   :obligation (allow-origin "echo"))))
      '((forbid :id "origin-malformed" :action "origin" :when (malformed-origin)
                :feedback "The Origin header is not a serialized origin or \"null\" (RFC 6454 7.1, 7.3)."))))))

(defun %cors-token-rules (action names)
  "Permits for the method or header NAMES (strings, as compared): \"*\" without
credentials, each name exactly; a forbid for non-tokens."
  (append
   (when (member "*" names :test #'string=)
     (list `(permit :id ,(format nil "~A-any" action) :action ,action :resource "*"
                    :when (not (credentials)))))
   (loop for name in names
         for i from 0
         when (plusp (length name))
           collect `(permit :id ,(format nil "~A-~D" action i) :action ,action
                            :resource (:exact ,name)))
   (list `(forbid :id ,(format nil "~A-not-token" action) :action ,action :resource "*/*"
                  :feedback ,(format nil "Not an HTTP ~A token." action)))))

(defun %cors-method-rules (methods)
  (let ((names (mapcar #'string methods)))
    (values
     `(forbid :id "method-not-allowed" :for-action "method"
              :feedback ,(format nil "The method is not in the allowed methods (~A); GET, HEAD ~
                                      and POST always pass; methods compare byte for byte."
                                 (%cors-names-text names)))
     (append (loop for m in +cors-safelisted-methods+
                   collect `(permit :id ,(format nil "method-safelisted-~(~A~)" m)
                                    :action "method" :resource (:exact ,m)))
             (%cors-token-rules "method" names)))))

(defun %cors-header-rules (allow-headers)
  (if (eq allow-headers :all)
      (values nil
              '((permit :id "header-all" :action "header" :resource "*")
                (forbid :id "header-not-token" :action "header" :resource "*/*"
                 :feedback "Not an HTTP header token.")))
      (let ((names (mapcar (lambda (n) (string-downcase (string n))) allow-headers)))
        (values
         `(forbid :id "header-not-allowed" :for-action "header"
                  :feedback ,(format nil "The header is not in the allowed headers (~A)."
                                     (%cors-names-text names)))
         (append
          (%cors-token-rules "header" names)
          ;; Fetch 2.2.2: "*" never covers Authorization; it must be listed by name.
          (when (and (member "*" names :test #'string=)
                     (not (member "authorization" names :test #'string=)))
            (list '(forbid :id "header-any-authorization" :action "header"
                    :resource (:exact "authorization") :when (not (credentials))
                    :feedback "\"*\" does not cover Authorization; list it by name (Fetch 2.2.2)."))))))))

(defun %cors-cached (handler slot key build)
  "The value cached in SLOT under KEY (EQUAL), else BUILD's value, stored. The
handler's lock guards only reading and storing the (KEY . VALUE) cell, which is
never changed after it is made: BUILD runs without it."
  (let ((cell (bt:with-lock-held ((slot-value handler '%cors-cache-lock))
                (slot-value handler slot))))
    (if (and cell (equal key (car cell)))
        (cdr cell)
        (let ((value (funcall build)))
          (bt:with-lock-held ((slot-value handler '%cors-cache-lock))
            (setf (slot-value handler slot) (cons key value)))
          value))))

(defun %cors-options-policy (handler origins methods allow-headers)
  "The options policy for these (checked) values: :FORBID-OVERRIDES over the
rules of every action, with each action's named default scoped to it."
  ;; A copy: an option list changed in place must not change the cached key.
  (%cors-cached handler '%cors-outer-cache (copy-tree (list origins methods allow-headers))
                (lambda ()
                  (let ((defaults '()) (rules '()))
                    (dolist (rules-fn (list (lambda () (%cors-origin-rules origins))
                                            (lambda () (%cors-method-rules methods))
                                            (lambda () (%cors-header-rules allow-headers))))
                      (multiple-value-bind (default action-rules) (funcall rules-fn)
                        (when default (push default defaults))
                        (push action-rules rules)))
                    (policy-protocol:make-policy
                     :name "cors-options"
                     :combining :forbid-overrides
                     :default (nreverse defaults)
                     :rules (apply #'append (nreverse rules)))))))

(defmethod cors-policy ((handler cors-handler) request)
  "The options policy, plus :CORS-POLICY as an INNER layer (file header, THE POLICY)."
  (let* ((option-values (%cors-values handler request))
         (options (%cors-options-policy handler (getf option-values :origins)
                                        (getf option-values :methods)
                                        (getf option-values :allow-headers)))
         (named (getf option-values :policy))
         (layer (if (symbolp named)
                    (and named (or (policy-protocol:find-policy named) named))
                    named)))
    (%cors-cached handler '%cors-layered-cache (list options layer)
                  (lambda ()
                    (apply #'policy-protocol:make-layered-policy
                           options (and layer (list layer)))))))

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
  (policy-protocol:evaluate-policy
   policy (list :action action :resources resources :context context)
   :obligations '("allow-origin")))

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
                             (and preflight-p lowered (list (list :headers "header" lowered)))))
             (policy (cors-policy handler request)))
        (flet ((evaluate (action resources)
                 (%cors-evaluate policy action resources context)))
          (let* ((decisions (loop for (check action resources) in checks
                                  for d = (evaluate action resources)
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
                                  when (%permit-p (evaluate "header" (list lower)))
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
    ;; Signalled before answering: a handler may call EXPLAIN-CORS or log.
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
