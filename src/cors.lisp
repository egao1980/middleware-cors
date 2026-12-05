;;;; middleware-cors 0.2.0: CORS-HANDLER, the CORS mixin of middleware-protocol,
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
;;;;   saying whether the request is allowed and, for a refusal, which check
;;;;   failed, naming the origin, the method or the header names; then the
;;;;   POLICY-PROTOCOL:POLICY-EXPLAIN text of that check's decision.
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
;;;;   value and CREDENTIALS a plain false value. Then every response that is
;;;;   not a preflight answer gets Access-Control-Allow-Origin: * and no Vary,
;;;;   Origin or not. Otherwise every such response gets Vary: Origin: allowed,
;;;;   refused and no-Origin ones alike ("CORS protocol and HTTP caches").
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
;;;;     reader CORS-REFUSED-DECISION) before answering: a HANDLER-BIND around
;;;;     HANDLE may log it (EXPLAIN-CORS); unhandled, nothing happens.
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
   (%cors-policy :initarg :cors-policy :initform nil :accessor cors-handler-policy))
  (:documentation "Mixin answering CORS preflights and adding CORS headers (file header)."))

(defgeneric cors-headers (handler request origin preflight-p)
  (:documentation "The CORS headers for ORIGIN (a string or NIL) as a plist (file header)."))

(defgeneric cors-policy (handler request)
  (:documentation "The policy-protocol policy REQUEST is decided with (file header, THE POLICY)."))

;;; Conditions (file header, OPTION ERRORS and HANDLE)

(define-condition cors-option-error (type-error)
  ((option :initarg :option :reader cors-option-error-option
           :documentation "The initarg, e.g. :CORS-MAX-AGE.")
   (function-p :initarg :function-p :initform nil :reader cors-option-error-function-p
               :documentation "True when the value came from the option's function."))
  (:report (lambda (c s)
             (format s "CORS option ~S: ~S is not ~A~:[~; (the value of its function)~]"
                     (cors-option-error-option c) (type-error-datum c)
                     (%cors-type-description (type-error-expected-type c))
                     (cors-option-error-function-p c))))
  (:documentation "A CORS option value of the wrong type (file header, OPTION ERRORS)."))

(defun %cors-type-description (type)
  "TYPE in words, for the report of CORS-OPTION-ERROR."
  (format nil "of type ~S" type))

(define-condition cors-request-refused (condition)
  ((decision :initarg :decision :reader cors-refused-decision
             :documentation "The CORS-DECISION."))
  (:report (lambda (c s)
             (format s "CORS request refused (~(~A~))"
                     (cors-decision-refusal (cors-refused-decision c)))))
  (:documentation "Signalled (not an error) for a refused CORS request (file header, HANDLE)."))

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
                     :reader cors-decision-policy-decisions))
  (:documentation "How a request was decided, with the policy-protocol decisions (file header)."))

(defun %not-implemented (name)
  (error "~S is not implemented yet (middleware-cors 0.2.0 contract)" name))

(defmethod cors-policy ((handler cors-handler) request)
  "The default policy (file header, THE POLICY)."
  (declare (ignore request))
  (%not-implemented 'cors-policy))

(defun cors-decision (handler request)
  "The CORS-DECISION for REQUEST (file header, THE DECISION)."
  (declare (ignore handler request))
  (%not-implemented 'cors-decision))

(defun explain-cors (handler request &optional stream)
  "Why REQUEST is allowed or refused, as text (file header, THE DECISION)."
  (declare (ignore handler request stream))
  (%not-implemented 'explain-cors))

;;; Option types: one table, used at MAKE-INSTANCE and per request.

(defun %proper-list-of-p (x predicate)
  "True when X is a proper list whose elements all satisfy PREDICATE."
  (and (listp x)
       (loop for tail on x
             always (and (listp (cdr tail)) (funcall predicate (car tail))))))

(defun %cors-string-list-p (x) (%proper-list-of-p x #'stringp))

(defun %cors-name-list-p (x)
  (%proper-list-of-p x (lambda (e) (typep e '(or string symbol)))))

(deftype %cors-origins-value ()
  '(or (eql :all) string (and list (satisfies %cors-string-list-p))))

(deftype %cors-names-value () '(and list (satisfies %cors-name-list-p)))

(deftype %cors-allow-headers-value () '(or (eql :all) %cors-names-value))

(deftype %cors-max-age-value () '(or null (integer 0)))

(defparameter +cors-option-types+
  '((%cors-origins . %cors-origins-value)
    (%cors-methods . %cors-names-value)
    (%cors-allow-headers . %cors-allow-headers-value)
    (%cors-expose-headers . %cors-names-value)
    (%cors-credentials . t)
    (%cors-max-age . %cors-max-age-value)
    (%cors-send-wildcard . t)
    (%cors-policy . (or null symbol policy-protocol:policy policy-protocol:layered-policy)))
  "Slot name → type of a plain value (file header).")

(defun %cors-check (value type)
  "VALUE, or a TYPE-ERROR when it is not of TYPE."
  (if (typep value type)
      value
      (error 'type-error :datum value :expected-type type)))

(defmethod initialize-instance :after ((handler cors-handler) &key)
  "Check the plain option values; function values are checked per request."
  (loop for (slot . type) in +cors-option-types+
        for value = (slot-value handler slot)
        unless (functionp value)
          do (%cors-check value type)))

(defun %cors-value (handler request slot)
  "The value of option SLOT for REQUEST: a function's value or the plain value,
checked against the option's type (file header)."
  (let ((value (slot-value handler slot)))
    (%cors-check (if (functionp value) (funcall value request) value)
                 (cdr (assoc slot +cors-option-types+)))))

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

;;; The headers

(defmethod cors-headers ((handler cors-handler) request origin preflight-p)
  "The default headers (file header)."
  (let ((origins (%cors-value handler request '%cors-origins)))
    (when (or (eq origins :all)
              (%cors-name-member origin (if (stringp origins) (list origins) origins)))
      (let* ((credentials (%cors-value handler request '%cors-credentials))
             (wildcard (and (eq origins :all)
                            (not credentials)
                            (%cors-value handler request '%cors-send-wildcard)))
             (expose (%cors-value handler request '%cors-expose-headers))
             (headers '()))
        (flet ((add (name value) (push name headers) (push value headers)))
          ;; "*" only without credentials: WILDCARD requires (NOT CREDENTIALS).
          (add :access-control-allow-origin (if wildcard "*" origin))
          (unless wildcard (add :vary "Origin"))
          (when credentials (add :access-control-allow-credentials "true"))
          (when expose (add :access-control-expose-headers (%cors-join expose)))
          (when preflight-p
            (let ((methods (%cors-value handler request '%cors-methods))
                  (requested (%cors-request-header request "access-control-request-method")))
              (when (and requested (%cors-name-member requested methods))
                (add :access-control-allow-methods
                     (%cors-join (mapcar (lambda (m) (string-upcase (string m))) methods)))
                (let* ((allow (%cors-value handler request '%cors-allow-headers))
                       (names (remove-if-not
                               (lambda (name) (or (eq allow :all) (%cors-name-member name allow)))
                               (%cors-split (%cors-request-header
                                             request "access-control-request-headers")))))
                  (when names (add :access-control-allow-headers (%cors-join names))))
                (let ((max-age (%cors-value handler request '%cors-max-age)))
                  (when max-age (add :access-control-max-age (format nil "~D" max-age))))))))
        (nreverse headers)))))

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
  (let ((origin (%cors-request-header request "origin")))
    (cond ((null origin) (call-next-method))
          ((%cors-preflight-p request)
           (list 200 (cors-headers handler request origin t) nil))
          (t
           ;; Computed here, in HANDLE's extent: option functions (and their
           ;; type errors) never run on a streaming thread.
           (let ((additions (cors-headers handler request origin nil)))
             (if additions
                 (map-response (call-next-method)
                               (lambda (response)
                                 (%merge-cors-headers response additions)))
                 (call-next-method)))))))
