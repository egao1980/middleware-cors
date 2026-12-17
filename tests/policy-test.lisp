;;;; middleware-cors 0.2.0: the decisions on policy-protocol (file header of
;;;; cors.lisp: THE POLICY, THE DECISION), the explanation (the logic family's
;;;; migration rule: one explanation test), CORS-REQUEST-REFUSED, and a
;;;; :CORS-POLICY layer loaded from data.

(in-package #:middleware-cors/tests)

(defun %preflight (origin method &optional request-headers)
  (apply #'%cors-request :options "origin" origin "access-control-request-method" method
         (and request-headers (list "access-control-request-headers" request-headers))))

(defun %check-decision (decision check)
  "The policy-protocol decision of CHECK in the CORS-DECISION DECISION."
  (cdr (assoc check (cors-decision-policy-decisions decision))))

(deftest cors-policy-is-a-policy-protocol-policy
  (let* ((handler (%cors-handler :cors-origins (list +origin-a+)))
         (policy (cors-policy handler (%cors-request :get "origin" +origin-a+))))
    (ok (typep policy '(or policy-protocol:policy policy-protocol:layered-policy))))
  (let* ((handler (%cors-handler :cors-origins (list +origin-a+)))
         (request (%cors-request :get "origin" +origin-a+)))
    (ok (eq (cors-policy handler request) (cors-policy handler request))
        "plain values: built once")))

(deftest cors-decision-allowed
  (let* ((handler (%cors-handler :cors-origins (list +origin-a+) :cors-methods '("PUT")))
         (d (cors-decision handler (%preflight +origin-a+ "PUT" "x-token"))))
    (ok (typep d 'cors-decision))
    (ok (equal +origin-a+ (cors-decision-origin d)))
    (ok (cors-decision-preflight-p d))
    (ok (cors-decision-allowed-p d))
    (ok (null (cors-decision-refusal d)))
    (ok (equal +origin-a+ (cors-decision-allow-origin d)))
    (ok (cors-decision-vary-origin-p d))
    (ok (typep (cors-decision-policy d) '(or policy-protocol:policy policy-protocol:layered-policy)))
    (ok (equal '(:origin :method :headers) (mapcar #'car (cors-decision-policy-decisions d)))
        "the three checks, in order")
    (ok (every (lambda (entry)
                 (and (typep (cdr entry) 'policy-protocol:decision)
                      (eq :permit (policy-protocol:decision-effect (cdr entry)))))
               (cors-decision-policy-decisions d))
        "each a policy-protocol permit")))

(deftest cors-decision-static-wildcard
  (let ((d (cors-decision (%cors-handler :cors-send-wildcard t)
                          (%cors-request :get "origin" +origin-a+))))
    (ok (cors-decision-allowed-p d))
    (ok (equal "*" (cors-decision-allow-origin d)))
    (ok (not (cors-decision-vary-origin-p d))))
  (let ((d (cors-decision (%cors-handler :cors-origins :all-with-credentials :cors-send-wildcard t
                                         :cors-credentials t)
                          (%cors-request :get "origin" +origin-a+))))
    (ok (equal +origin-a+ (cors-decision-allow-origin d)) "never * with credentials")))

;;; The explanation test (rule rules-and-logic: "plus one new explanation/proof test")

(deftest cors-explains-refused-origin-and-method
  (let ((handler (%cors-handler :cors-origins (list +origin-a+) :cors-methods '("GET" "PUT"))))
    (testing "a refused origin"
      (let* ((request (%cors-request :get "origin" +evil+))
             (d (cors-decision handler request))
             (origin-decision (%check-decision d :origin))
             (text (explain-cors handler request)))
        (ok (not (cors-decision-allowed-p d)))
        (ok (eq :origin (cors-decision-refusal d)))
        (ok (null (cors-decision-allow-origin d)))
        (ok (typep origin-decision 'policy-protocol:decision))
        (ok (and origin-decision
                 (not (eq :permit (policy-protocol:decision-effect origin-decision)))))
        (ok (and origin-decision (policy-protocol:decision-trace origin-decision))
            "the decision carries its trace")
        (ok (stringp text))
        (ok (and (stringp text) (search "origin" text :test #'char-equal)) "names the check")
        (ok (and (stringp text) (search +evil+ text)) "names the origin")
        (ok (and (stringp text) origin-decision
                 (search (policy-protocol:policy-explain origin-decision) text))
            "includes the policy's own explanation")))
    (testing "a refused method"
      (let* ((request (%preflight +origin-a+ "DELETE"))
             (d (cors-decision handler request))
             (method-decision (%check-decision d :method))
             (text (with-output-to-string (s)
                     (ok (null (explain-cors handler request s)) "NIL with a stream"))))
        (ok (eq :method (cors-decision-refusal d)))
        (ok (equal +origin-a+ (cors-decision-allow-origin d)) "the origin itself is allowed")
        (ok (eq :permit (policy-protocol:decision-effect (%check-decision d :origin))))
        (ok (and method-decision
                 (not (eq :permit (policy-protocol:decision-effect method-decision)))))
        (ok (search "method" text :test #'char-equal) "names the check")
        (ok (search "DELETE" text) "names the method")
        (ok (and method-decision (search (policy-protocol:policy-explain method-decision) text))
            "includes the policy's own explanation")))
    (testing "refused headers"
      (let ((d (cors-decision (%cors-handler :cors-allow-headers '("X-Token"))
                              (%preflight +origin-a+ "PUT" "x-token,x-other"))))
        (ok (eq :headers (cors-decision-refusal d)))))
    (testing "no Origin"
      (let ((d (cors-decision handler (%cors-request :get))))
        (ok (null (cors-decision-origin d)))
        (ok (eq :origin (cors-decision-refusal d)))))))

;;; The refusal signal

(defun %refusals (handler request)
  "The CORS-REQUEST-REFUSED conditions signalled while HANDLER handles REQUEST."
  (let ((seen '()))
    (handler-bind ((cors-request-refused (lambda (c) (push c seen))))
      (handle handler request))
    (nreverse seen)))

(deftest cors-request-refused-is-signalled
  (let ((handler (%cors-handler :cors-origins (list +origin-a+) :cors-methods '("GET"))))
    (let ((seen (%refusals handler (%cors-request :get "origin" +evil+))))
      (ok (= 1 (length seen)) "a refused origin")
      (ok (and seen (eq :origin (cors-decision-refusal (cors-refused-decision (first seen)))))))
    (let ((seen (%refusals handler (%preflight +origin-a+ "DELETE"))))
      (ok (= 1 (length seen)) "a refused method")
      (ok (and seen (eq :method (cors-decision-refusal (cors-refused-decision (first seen)))))))
    (ok (null (%refusals handler (%cors-request :get "origin" +origin-a+))) "allowed: none")
    (ok (null (%refusals handler (%cors-request :get))) "no Origin: none")
    (ok (not (subtypep 'cors-request-refused 'error)) "not an error")
    (ok (equal (list 200 (list :content-type "text/plain" :vary "Origin") (list "hi"))
               (handle handler (%cors-request :get "origin" +evil+)))
        "unhandled, nothing happens")))

;;; :CORS-POLICY, an inner layer, from data

(defparameter +data-policy+
  "(defpolicy cors-data ()
     (forbid :action \"origin\" :resource \"https://b.example\" :feedback \"B is blocked\")
     (forbid :action \"method\" :resource \"DELETE\" :when (credentials))
     (permit :action \"origin\" :resource \"https://c.example\"))"
  "A policy as data (policy-protocol:load-policy, :sexp; JSON and TOML are the same model).")

(deftest cors-policy-layer-from-data-only-tightens
  (let* ((layer (policy-protocol:load-policy +data-policy+))
         (handler (%cors-handler :cors-origins (list +origin-a+ +origin-b+)
                                 :cors-policy layer)))
    (ok (equal +origin-a+ (%header (handle handler (%cors-request :get "origin" +origin-a+))
                                   :access-control-allow-origin))
        "A: allowed by the options, not forbidden by the layer")
    (ok (null (%header (handle handler (%cors-request :get "origin" +origin-b+))
                       :access-control-allow-origin))
        "B: forbidden by the layer")
    (ok (null (%header (handle handler (%cors-request :get "origin" "https://c.example"))
                       :access-control-allow-origin))
        "C: the layer's permit does not widen the options")
    (let ((text (explain-cors handler (%cors-request :get "origin" +origin-b+))))
      (ok (search "B is blocked" text) "the layer's feedback is in the explanation"))
    (ok (equal +all-methods+
               (%header (handle handler (%preflight +origin-a+ "DELETE"))
                        :access-control-allow-methods))
        "DELETE without credentials: the layer's condition is false"))
  (let* ((layer (policy-protocol:load-policy +data-policy+))
         (handler (%cors-handler :cors-origins :all-with-credentials :cors-credentials t
                                 :cors-policy layer)))
    (ok (null (%header (handle handler (%preflight +origin-a+ "DELETE"))
                       :access-control-allow-methods))
        "DELETE with credentials: forbidden through the (credentials) fact")
    (let ((d (cors-decision (%cors-handler :cors-policy (constantly nil))
                            (%cors-request :get "origin" "https://a.example https://b.example"))))
      (ok (eq :origin (cors-decision-refusal d)) "a malformed Origin is refused")
      (ok (null (cors-decision-allow-origin d)) "and never echoed"))))

;;; 0.2.1: a :CORS-POLICY layer turns off the static "*" (#8)

(deftest cors-layer-disables-static-wildcard
  (let* ((layer (policy-protocol:load-policy +data-policy+))
         (handler (%cors-handler :cors-send-wildcard t :cors-policy layer)))
    (testing "with a layer: decided per request"
      (let ((response (handle handler (%cors-request :get "origin" +origin-b+))))
        (ok (null (%header response :access-control-allow-origin)) "B: forbidden, no Allow-Origin")
        (ok (equal "Origin" (%header response :vary)) "B: Vary: Origin"))
      (let ((response (handle handler (%cors-request :get "origin" +origin-a+))))
        (ok (equal "*" (%header response :access-control-allow-origin)) "A: the obligation's *")
        (ok (equal "Origin" (%header response :vary)) "A: Vary: Origin"))
      (let ((response (handle handler (%cors-request :get))))
        (ok (null (%header response :access-control-allow-origin)) "no Origin: no Allow-Origin")
        (ok (equal "Origin" (%header response :vary)) "no Origin: Vary: Origin"))))
  (let ((handler (%cors-handler :cors-send-wildcard t)))
    (testing "without a layer: static *"
      (let ((response (handle handler (%cors-request :get "origin" +origin-b+))))
        (ok (equal "*" (%header response :access-control-allow-origin)))
        (ok (null (%header response :vary)) "no Vary"))
      (let ((response (handle handler (%cors-request :get))))
        (ok (equal "*" (%header response :access-control-allow-origin)))
        (ok (null (%header response :vary)) "no Vary")))))

;;; 0.2.1: the policy cache key is a copy of the option lists (#9)

(deftest cors-policy-cache-follows-option-lists-changed-in-place
  (let* ((origins (list +origin-a+))
         (handler (%cors-handler :cors-origins origins))
         (request (%cors-request :get "origin" +origin-b+))
         (before (cors-policy handler request)))
    (ok (not (cors-decision-allowed-p (cors-decision handler request))) "B: not listed yet")
    (setf (first origins) +origin-b+)          ; the same list object the slot holds
    (ok (not (eq before (cors-policy handler request))) "the policy is rebuilt")
    (ok (cors-decision-allowed-p (cors-decision handler request)) "B: listed now")
    (ok (equal +origin-b+ (%header (handle handler request) :access-control-allow-origin)))))

;;; 0.2.2: an options-layer refusal explains itself (#12)

(defun %first-line (text)
  (subseq text 0 (position #\Newline text)))

(defun %count-matches (needle haystack)
  (loop for start = 0 then (+ pos (length needle))
        for pos = (search needle haystack :start2 start)
        while pos count t))

(deftest cors-refusal-names-a-rule-and-why
  (let ((handler (%cors-handler :cors-origins (list +origin-a+ +origin-b+)
                                :cors-methods '("GET" "POST" "PUT")
                                :cors-allow-headers '("Content-Type" "X-Token"))))
    (testing "a refused origin"
      (let* ((text (explain-cors handler (%cors-request :get "origin" +evil+)))
             (line (%first-line text)))
        (ok (search "origin-not-allowed" line) "names the rule")
        (ok (search +evil+ line) "names the origin")
        (ok (= 1 (%count-matches +evil+ line)) "once")
        (ok (search "not in the allowed origins (https://a.example, https://b.example)" line)
            "says what is allowed")
        (ok (not (search "no rule" text)) "a rule decides")))
    (testing "a refused method"
      (let ((line (%first-line (explain-cors handler (%preflight +origin-a+ "PATCH")))))
        (ok (search "method-not-allowed" line) "names the rule")
        (ok (search "\"PATCH\"" line) "names the method")
        (ok (search "not in the allowed methods (GET, POST, PUT)" line) "says what is allowed")
        (ok (search "byte for byte" line) "says how methods compare")))
    (testing "a refused lowercase method"
      (let ((line (%first-line (explain-cors handler (%preflight +origin-a+ "patch")))))
        (ok (search "method-not-allowed" line))
        (ok (search "\"patch\"" line) "names the method as sent")
        (ok (search "byte for byte" line))))
    (testing "a refused header among allowed ones"
      (let* ((text (explain-cors handler (%preflight +origin-a+ "PUT" "x-token,x-other")))
             (line (%first-line text)))
        (ok (search "header-not-allowed" line) "names the rule")
        (ok (search "\"x-other\"" line) "names the refused header")
        (ok (not (search "\"x-token\"" line)) "not the allowed one")
        (ok (search "not in the allowed headers (content-type, x-token)" line)
            "says what is allowed")
        (ok (search "x-token" (subseq text (length line))) "the allowed one is listed apart")))
    (testing "the refusal condition carries the reason"
      (let* ((request (%cors-request :get "origin" +evil+))
             (seen (%refusals handler request))
             (reason (and seen (cors-refused-reason (first seen)))))
        (ok (stringp reason))
        (ok (and (stringp reason) (search "origin-not-allowed" reason)))
        (ok (and (stringp reason)
                 (search reason (explain-cors handler request)))
            "the same reason as EXPLAIN-CORS")
        (ok (and seen (search "origin-not-allowed" (princ-to-string (first seen))))
            "its report says it"))))
  (testing "a layer refusal still names the layer's rule and feedback"
    (let* ((layer (policy-protocol:load-policy +data-policy+))
           (handler (%cors-handler :cors-origins (list +origin-a+ +origin-b+)
                                   :cors-policy layer))
           (line (%first-line (explain-cors handler (%cors-request :get "origin" +origin-b+)))))
      (ok (search "rule-0" line) "the layer's rule")
      (ok (search "cors-data" line :test #'char-equal) "the layer")
      (ok (search "B is blocked" line) "the layer's feedback"))))

;;; 0.3.0: one options layer per action on :FORBID-OVERRIDES, named defaults,
;;; exact names (policy-protocol#6, #7)

(defun %rule-id (decision)
  (let ((rule (policy-protocol:decision-rule decision)))
    (and rule (policy-protocol:policy-rule-id rule))))

(deftest cors-options-layers-per-action
  (let* ((handler (%cors-handler :cors-origins (list +origin-a+) :cors-methods '("PUT")
                                 :cors-allow-headers '("X-Token")))
         (policy (cors-policy handler (%cors-request :get "origin" +origin-a+))))
    (testing "the policy alone decides every action"
      (flet ((decide (action resource)
               (let ((d (policy-protocol:evaluate-policy
                         policy (list :action action :resources (list resource))
                         :obligations '("allow-origin"))))
                 (list (policy-protocol:decision-effect d) (%rule-id d)))))
        (ok (equal '(:forbid "origin-not-allowed") (decide "origin" "https://evil.example")))
        (ok (equal '(:forbid "method-not-allowed") (decide "method" "DELETE")))
        (ok (equal '(:forbid "header-not-allowed") (decide "header" "x-other")))
        (ok (equal '(:forbid "header-not-token") (decide "header" "a/b")))
        (ok (eq :permit (first (decide "origin" +origin-a+))))
        (ok (eq :permit (first (decide "method" "PUT"))))
        (ok (eq :permit (first (decide "header" "x-token"))))))
    (testing "a check's permit names its own rule"
      (let ((d (cors-decision handler (%preflight +origin-a+ "PUT" "x-token"))))
        (ok (equal "origin-0" (%rule-id (%check-decision d :origin))))
        (ok (equal "method-0" (%rule-id (%check-decision d :method))))
        (ok (equal "header-0" (%rule-id (%check-decision d :headers))))))
    (testing "a named default is the deciding rule"
      (let ((pd (%check-decision (cors-decision handler (%preflight +origin-a+ "DELETE")) :method)))
        (ok (policy-protocol:decision-default-p pd))
        (ok (equal "method-not-allowed" (%rule-id pd))))))
  (testing "names match exactly: * is a plain character"
    (let ((handler (%cors-handler :cors-origins :all-with-credentials :cors-allow-headers '("x-*")
                                  :cors-credentials t)))
      (ok (cors-decision-allowed-p (cors-decision handler (%preflight +origin-a+ "GET" "x-*"))))
      (ok (eq :headers (cors-decision-refusal
                        (cors-decision handler (%preflight +origin-a+ "GET" "x-a"))))))))
