;;;; middleware-cors 0.2.0 against the WHATWG Fetch Standard
;;;; (https://fetch.spec.whatwg.org/, read 2026-12-05). The table holds the
;;;; cases of the cl-stack-demos harness/middleware demo (its checklist rows in
;;;; brackets); each row names the spec section it pins. Plus the issue tests:
;;;; middleware-cors#1 to #6.

(in-package #:middleware-cors/tests)

(defparameter +evil+ "https://evil.example")

(defparameter +spec-configs+
  `(("default" ())
    ("listed" (:cors-origins (,+origin-a+ ,+origin-b+)))
    ("one" (:cors-origins ,+origin-a+))
    ("expose" (:cors-origins (,+origin-a+ ,+origin-b+) :cors-expose-headers ("X-Total")))
    ("preflight" (:cors-origins (,+origin-a+ ,+origin-b+) :cors-methods ("GET" "POST" "PUT")
                  :cors-allow-headers ("Content-Type" "X-Token") :cors-max-age 600))
    ("creds" (:cors-origins (,+origin-a+ ,+origin-b+) :cors-credentials t))
    ;; 0.4.0 (#17): any origin with credentials is an explicit opt-in.
    ("creds-all" (:cors-origins :all-with-credentials :cors-credentials t))
    ("wildcard" (:cors-send-wildcard t))
    ("wildcard-creds" (:cors-origins :all-with-credentials :cors-send-wildcard t
                       :cors-credentials t))
    ("star" (:cors-methods ("*") :cors-allow-headers ("*") :cors-expose-headers ("*")
             :cors-send-wildcard t))
    ("star-creds" (:cors-origins :all-with-credentials
                   :cors-methods ("*") :cors-allow-headers ("*") :cors-expose-headers ("*")
                   :cors-credentials t))
    ("slash" (:cors-origins ("https://a.example/")))
    ("put-only" (:cors-methods ("PUT") :cors-allow-headers ("X-Token")))
    ("purge" (:cors-methods ("Purge" "GET"))))
  "The demo's configurations (name initargs), plus put-only and purge.")

(defparameter +all-methods+ "GET, HEAD, POST, OPTIONS, PUT, PATCH, DELETE")

(defparameter +spec-cases+
  ;; (id section config method request-headers app-runs expected-cors-headers)
  ;; EXPECTED: every Access-Control-* and Vary header of the response, as
  ;; (lowercase-name . value), in any order.
  `(;; Simple requests, Allow-Origin [1-3], caches [14]
    ("get-default" "4.10 steps 1-4" "default" :get ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")))
    ("get-listed" "4.10 step 4" "listed" :get ("origin" ,+origin-b+) t
     (("access-control-allow-origin" . ,+origin-b+) ("vary" . "Origin")))
    ("get-refused" "CORS protocol and HTTP caches (Vary)" "listed" :get ("origin" ,+evil+) t
     (("vary" . "Origin")))
    ("get-one-origin" "4.10 step 4" "one" :get ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")))
    ("get-other-scheme" "3.3.5, RFC 6454: another scheme is another origin" "one" :get
     ("origin" "http://a.example") t
     (("vary" . "Origin")))
    ("get-other-port" "3.3.5, RFC 6454: another port is another origin" "one" :get
     ("origin" "https://a.example:8443") t
     (("vary" . "Origin")))
    ("get-slash-config" "3.3.4 serialized origin (no trailing slash)" "slash" :get
     ("origin" ,+origin-a+) t
     (("vary" . "Origin")))
    ("get-null" "3.3.3, RFC 6454 6.1: null is an origin" "listed" :get ("origin" "null") t
     (("vary" . "Origin")))
    ("get-null-creds-all" "#17: null is never covered by any origin with credentials" "creds-all" :get
     ("origin" "null") t
     (("vary" . "Origin")))
    ("get-expose" "3.3.3, 4.1 step 14.1: Expose-Headers on the response" "expose" :get
     ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-expose-headers" . "X-Total")))
    ("get-creds" "4.10 step 7: Allow-Credentials is true" "creds" :get ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . ,+origin-a+) ("access-control-allow-credentials" . "true")
      ("vary" . "Origin")))
    ("get-wildcard" "4.10 step 3; caches: a static * and no Vary" "wildcard" :get
     ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . "*")))
    ("get-wildcard-creds" "3.3.5, 4.10 step 3: never * with credentials" "wildcard-creds" :get
     ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . ,+origin-a+) ("access-control-allow-credentials" . "true")
      ("vary" . "Origin")))
    ("get-star-expose" "3.3.4: * in Expose-Headers" "star" :get ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . "*") ("access-control-expose-headers" . "*")))
    ;; No Origin [14]
    ("get-no-origin" "CORS protocol and HTTP caches (Vary)" "listed" :get () t
     (("vary" . "Origin")))
    ("get-no-origin-wildcard" "CORS protocol and HTTP caches (always send a static *)"
     "wildcard" :get () t
     (("access-control-allow-origin" . "*")))
    ("options-no-origin" "3.3.2: no Origin, not a preflight" "listed" :options
     ("access-control-request-method" "PUT") t
     (("vary" . "Origin")))
    ;; Malformed Origin [19]
    ("two-origin-headers" "3.3.4 origin-or-null, RFC 6454 7.3" "default" :get
     ("origin" "https://a.example,https://b.example") t
     (("vary" . "Origin")))
    ("two-origin-headers-spaced" "3.3.4 origin-or-null, RFC 6454 7.3" "default" :get
     ("origin" "https://a.example, https://b.example") t
     (("vary" . "Origin")))
    ("origin-list" "3.3.4 origin-or-null, RFC 6454 7.1" "default" :get
     ("origin" "https://a.example https://b.example") t
     (("vary" . "Origin")))
    ("origin-list-wildcard" "3.3.4; caches: a static * is still sent" "wildcard" :get
     ("origin" "https://a.example https://b.example") t
     (("access-control-allow-origin" . "*")))
    ;; Not a preflight [15]
    ("options-no-acrm" "3.3.2: OPTIONS without Access-Control-Request-Method" "preflight"
     :options ("origin" ,+origin-a+) t
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")))
    ;; Preflights [5-12, 16]
    ("preflight-ok" "4.8 steps 7.5, 7.7, 7.8" "preflight" :options
     ("origin" ,+origin-a+ "access-control-request-method" "PUT"
      "access-control-request-headers" "content-type,x-token")
     nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-methods" . "GET, POST, PUT")
      ("access-control-allow-headers" . "content-type, x-token")
      ("access-control-max-age" . "600")))
    ("preflight-bad-method" "4.8 step 7.5" "preflight" :options
     ("origin" ,+origin-a+ "access-control-request-method" "DELETE") nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")))
    ("preflight-refused-origin" "4.8 step 8: no CORS headers" "preflight" :options
     ("origin" ,+evil+ "access-control-request-method" "PUT") nil
     ())
    ("preflight-malformed-origin" "4.8 step 8, 3.3.4 origin-or-null" "default" :options
     ("origin" "https://a.example https://b.example" "access-control-request-method" "PUT") nil
     ())
    ("preflight-patch" "4.8 step 7.5" "default" :options
     ("origin" ,+origin-a+ "access-control-request-method" "PATCH") nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-methods" . ,+all-methods+)))
    ("preflight-patch-lowercase" "4.8 step 7.5, 2.2.1: methods are case-sensitive" "default"
     :options ("origin" ,+origin-a+ "access-control-request-method" "patch") nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")))
    ("preflight-configured-case" "2.2.1: Purge is sent as written" "purge" :options
     ("origin" ,+origin-a+ "access-control-request-method" "Purge") nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-methods" . "Purge, GET")))
    ("preflight-configured-case-other" "4.8 step 7.5: PURGE is not Purge" "purge" :options
     ("origin" ,+origin-a+ "access-control-request-method" "PURGE") nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")))
    ("preflight-safelisted-method" "4.8 step 7.5, 2.2.1: GET needs no listing" "put-only"
     :options ("origin" ,+origin-a+ "access-control-request-method" "GET"
               "access-control-request-headers" "x-token")
     nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-methods" . "PUT")
      ("access-control-allow-headers" . "x-token")))
    ("post-json" "4.8 step 7.7" "listed" :options
     ("origin" ,+origin-a+ "access-control-request-method" "POST"
      "access-control-request-headers" "content-type")
     nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-methods" . ,+all-methods+)
      ("access-control-allow-headers" . "content-type")))
    ("preflight-auth-all" "4.8 step 7.6, 3.3.3: :all lists Authorization by name" "creds-all"
     :options ("origin" ,+origin-a+ "access-control-request-method" "GET"
               "access-control-request-headers" "authorization")
     nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-credentials" . "true")
      ("access-control-allow-methods" . ,+all-methods+)
      ("access-control-allow-headers" . "authorization")))
    ;; The * wildcard [8, 9]
    ("preflight-star" "3.3.4, 4.8 steps 7.5, 7.7: * without credentials" "star" :options
     ("origin" ,+origin-a+ "access-control-request-method" "PUT"
      "access-control-request-headers" "x-token")
     nil
     (("access-control-allow-origin" . "*") ("access-control-expose-headers" . "*")
      ("access-control-allow-methods" . "*")
      ("access-control-allow-headers" . "x-token")))
    ("preflight-star-creds" "3.3.5: * is a plain name with credentials" "star-creds" :options
     ("origin" ,+origin-a+ "access-control-request-method" "PUT"
      "access-control-request-headers" "x-token")
     nil
     (("access-control-allow-origin" . ,+origin-a+) ("vary" . "Origin")
      ("access-control-allow-credentials" . "true")
      ("access-control-expose-headers" . "*")))
    ("preflight-star-auth" "4.8 step 7.6, 2.2.2: * never covers Authorization" "star" :options
     ("origin" ,+origin-a+ "access-control-request-method" "GET"
      "access-control-request-headers" "authorization")
     nil
     (("access-control-allow-origin" . "*") ("access-control-expose-headers" . "*")
      ("access-control-allow-methods" . "*"))))
  "The spec table: see the column comment.")

(defun %spec-response (config method headers)
  "Handle METHOD /hello with HEADERS (alternating names and values) through a
fresh handler of CONFIG. → (values response app-ran-p)."
  (let ((*app-calls* 0)
        (initargs (second (assoc config +spec-configs+ :test #'string=))))
    (let ((response (handle (apply #'%cors-handler initargs)
                            (apply #'%cors-request method headers))))
      (values response (plusp *app-calls*)))))

(defun %cors-header-alist (response)
  "RESPONSE's Access-Control-* and Vary headers as (lowercase-name . value), sorted."
  (sort (loop for name in (%cors-header-names response)
              collect (cons name (%header response name)))
        #'string< :key #'car))

(deftest-parametrize cors-fetch-spec
    ((id section config method headers app-runs expected) :rows +spec-cases+)
  (multiple-value-bind (response app-ran-p) (%spec-response config method headers)
    (ok (eql 200 (first response)) (format nil "~A: status 200 (~A)" id section))
    (ok (eq (and app-runs t) app-ran-p)
        (format nil "~A: the app ~:[does not run~;runs~] (~A)" id app-runs section))
    (ok (equal (sort (copy-list expected) #'string< :key #'car)
               (%cors-header-alist response))
        (format nil "~A: CORS headers (~A)" id section))))

;;; middleware-cors#3: caches. Vary on every response that is not a preflight
;;; answer; a static * on every response.

(deftest cors-vary-and-static-wildcard-on-every-response
  (testing "Fetch, CORS protocol and HTTP caches: a function value is dynamic: Vary, never static *"
    (let ((response (handle (%cors-handler :cors-origins (constantly :all)
                                           :cors-send-wildcard t)
                            (%cors-request :get "origin" +origin-a+))))
      (ok (equal "*" (%header response :access-control-allow-origin)))
      (ok (equal "Origin" (%header response :vary)))))
  (testing "a streamed head without Origin gets Vary too"
    (let ((response (handle (%cors-handler :cors-origins (list +origin-a+)
                                           :response (streaming-app-response
                                                      (list 200 (list :content-type "text/plain"))
                                                      "a"))
                            (%cors-request :get))))
      (ok (functionp response))
      (let ((head (run-streaming response)))
        (ok (equal "Origin" (%header head :vary))))))
  (testing "an app Vary gets Origin appended on a refused request"
    (let ((response (handle (%cors-handler :cors-origins (list +origin-a+)
                                           :response (list 200 (list "Vary" "Accept-Encoding") nil))
                            (%cors-request :get "origin" +evil+))))
      (ok (equal "Accept-Encoding, Origin" (%header response :vary))))))

;;; middleware-cors#1, #2: option errors

(defun %make-cors (&rest initargs)
  (apply #'make-handler '(cors-handler clack-handler) :app #'identity initargs))

(defun %option-error (thunk)
  "The CORS-OPTION-ERROR THUNK signals, or NIL."
  (handler-case (progn (funcall thunk) nil)
    (cors-option-error (c) c)))

(defun %mentions-internal-type-p (type)
  "True when TYPE names a symbol of middleware-cors."
  (labels ((walk (x)
             (typecase x
               (symbol (eq (symbol-package x) (find-package '#:middleware-cors)))
               (cons (or (walk (car x)) (walk (cdr x)))))))
    (walk type)))

(deftest cors-option-error-names-the-option
  (let ((c (%option-error (lambda () (%make-cors :cors-max-age "600")))))
    (ok (typep c 'cors-option-error))
    (ok (typep c 'type-error) "a TYPE-ERROR")
    (when c
      (ok (eq :cors-max-age (cors-option-error-option c)))
      (ok (equal "600" (type-error-datum c)))
      (ok (not (cors-option-error-function-p c)))
      (ok (not (%mentions-internal-type-p (type-error-expected-type c)))
          "a readable expected type")
      (ok (subtypep '(integer 0) (type-error-expected-type c)))
      (ok (subtypep 'null (type-error-expected-type c)))
      (let ((report (princ-to-string c)))
        (ok (search "CORS-MAX-AGE" report) "the report names the option")
        (ok (search "\"600\"" report) "and the value")
        (ok (not (search "%" report)) "and no internal type"))))
  (dolist (case '((:cors-origins 42) (:cors-methods "GET") (:cors-allow-headers :some)
                  (:cors-expose-headers ("X" 1)) (:cors-max-age -1)
                  (:cors-origins ("https://a.example" :b))))
    (let ((c (%option-error (lambda () (apply #'%make-cors case)))))
      (ok (and c (eq (first case) (cors-option-error-option c))
               (not (%mentions-internal-type-p (type-error-expected-type c))))
          (format nil "~S: CORS-OPTION-ERROR naming the option" case)))))

(deftest cors-option-error-store-value-at-make-instance
  (let ((handler (handler-bind ((cors-option-error
                                  (lambda (c) (store-value 600 c))))
                   (%make-cors :cors-max-age "600"))))
    (ok (eql 600 (cors-handler-max-age handler)) "the value stored"))
  (let ((n 0))
    (handler-bind ((cors-option-error
                     (lambda (c)
                       (incf n)
                       (store-value (if (= n 1) "still bad" 60) c))))
      (%make-cors :cors-max-age "600"))
    (ok (= 2 n) "a stored value is checked again")))

(deftest cors-option-error-from-a-function-use-value
  (let* ((handler (%cors-handler :cors-max-age (constantly "600")))
         (preflight (lambda ()
                      (handle handler (%cors-request :options
                                                     "origin" +origin-a+
                                                     "access-control-request-method" "GET"))))
         (c (%option-error preflight)))
    (ok (typep c 'cors-option-error))
    (when c
      (ok (eq :cors-max-age (cors-option-error-option c)))
      (ok (cors-option-error-function-p c) "it came from the function")
      (ok (search "function" (princ-to-string c)) "the report says so"))
    (let ((response (handler-bind ((cors-option-error (lambda (c) (use-value 30 c))))
                      (funcall preflight))))
      (ok (equal "30" (%header response :access-control-max-age)) "used for this request"))
    (ok (functionp (cors-handler-max-age handler)) "the option keeps its function")))

(defmacro %within-seconds ((seconds) &body body)
  "BODY, or :TIMEOUT when it runs longer than SECONDS (SBCL; elsewhere BODY)."
  #+sbcl `(handler-case (sb-ext:with-timeout ,seconds ,@body)
            (sb-ext:timeout () :timeout))
  #-sbcl (progn seconds `(progn ,@body)))

(deftest cors-circular-option-list-is-an-option-error
  (dolist (option '(:cors-origins :cors-methods :cors-allow-headers :cors-expose-headers))
    (let* ((value (list "a" "b"))
           (result (progn (setf (cdr (last value)) value)
                          (%within-seconds (5)
                            (%option-error (lambda () (%make-cors option value)))))))
      (ok (not (eq result :timeout)) (format nil "~S: no hang" option))
      (ok (eq option (and (typep result 'cors-option-error)
                          (cors-option-error-option result)))
          (format nil "~S: CORS-OPTION-ERROR" option))
      (ok (stringp (let ((*print-circle* nil))
                     (%within-seconds (5) (princ-to-string result))))
          (format nil "~S: the report prints a circular value" option))))
  (let* ((value (list "https://a.example"))
         (handler (progn (setf (cdr value) value)
                         (%cors-handler :cors-origins (constantly value))))
         (result (%within-seconds (5)
                   (%option-error (lambda ()
                                    (handle handler (%cors-request :get "origin" +origin-a+)))))))
    (ok (not (eq result :timeout)) "a function's circular value: no hang")
    (ok (typep result 'cors-option-error))))
