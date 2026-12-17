;;;; middleware-cors 0.4.0: ORIGIN-GUARD-HANDLER (origin-guard.lisp), the Host /
;;;; Origin guard against DNS rebinding (#18). The table is the one of
;;;; mcp-backend-streamable-http 0.5.0 tests/hardening-test.lisp
;;;; (host-origin-guard), which this mixin replaces.

(in-package #:middleware-cors/tests)

(defun %guard-env (&key (method :post) host origin (port 8080) (scheme "http"))
  (let ((h (make-hash-table :test 'equal)))
    (when host (setf (gethash "host" h) host))
    (when origin (setf (gethash "origin" h) origin))
    (list :request-method method :path-info "/" :url-scheme scheme
          :server-name "127.0.0.1" :server-port port :headers h)))

(defvar *guarded-calls* 0 "How many times the guarded app ran.")

(defun %guarded-app (env)
  (declare (ignore env))
  (incf *guarded-calls*)
  '(200 (:content-type "text/plain") ("ok")))

(deftest-parametrize origin-guard-host-and-origin
    ((host origin port allowed-hosts expected)
     :ids ("rebinding" "rebinding-host-only" "look-alike-127" "look-alike-localhost"
           "no-host" "malformed-host" "origin-other-port" "origin-null"
           "localhost" "loopback-v4" "loopback-v6" "no-origin" "https-origin-443"
           "caller-host" "caller-host-with-port" "caller-host-wrong-port" "host-wrong-port")
     ("attacker.example:8080" "http://attacker.example:8080" 8080 nil 403)
     ("attacker.example:8080" nil 8080 nil 403)
     ("127.0.0.1" "http://127.0.0.1.attacker.example" 80 nil 403)
     ("localhost" "http://localhost.attacker.example" 80 nil 403)
     (nil "http://localhost:8080" 8080 nil 403)
     ("localhost:80:80" nil 8080 nil 403)
     ("127.0.0.1:8080" "http://127.0.0.1:9999" 8080 nil 403)
     ("127.0.0.1:8080" "null" 8080 nil 403)
     ("localhost:8080" "http://localhost:8080" 8080 nil 200)
     ("127.0.0.1:8080" "http://127.0.0.1:8080" 8080 nil 200)
     ("[::1]:8080" "http://[::1]:8080" 8080 nil 200)
     ("LOCALHOST:8080" nil 8080 nil 200)
     ("127.0.0.1:443" "https://127.0.0.1" 443 nil 200)
     ("mcp.example:8080" "http://mcp.example:8080" 8080 '("mcp.example") 200)
     ("mcp.example" "http://mcp.example" 8080 '("mcp.example:80") 200)
     ("mcp.example:9000" nil 8080 '("mcp.example") 403)
     ("localhost:9000" nil 8080 nil 403))
  (let* ((*guarded-calls* 0)
         (app (wrap-origin-guard #'%guarded-app :allowed-hosts allowed-hosts))
         (res (funcall app (%guard-env :host host :origin origin :port port
                                       :scheme (if (eql port 443) "https" "http")))))
    (ok (eql expected (first res)) (format nil "~a / ~a -> ~a" host origin (first res)))
    (ok (eql (if (eql expected 200) 1 0) *guarded-calls*)
        "the app runs only for an allowed request")))

(deftest origin-guard-allowed-origins-still-check-host
  (let ((app (wrap-origin-guard #'%guarded-app :allowed-origins '("https://app.example"))))
    (ok (eql 200 (first (funcall app (%guard-env :host "localhost:8080"
                                                 :origin "https://app.example")))))
    (ok (eql 200 (first (funcall app (%guard-env :host "localhost:8080"
                                                 :origin "HTTPS://APP.EXAMPLE"))))
        "origins compare case-insensitively")
    (ok (eql 403 (first (funcall app (%guard-env :host "evil.example:8080"
                                                 :origin "https://app.example")))))
    (ok (eql 403 (first (funcall app (%guard-env :host "localhost:8080"
                                                 :origin "https://app.example.evil")))))
    (ok (eql 403 (first (funcall app (%guard-env :host "localhost:8080"
                                                 :origin "http://localhost:8080"))))
        "the list replaces the Origin rule")))

(deftest origin-guard-any-host-keeps-origin-same-as-host
  (let ((app (wrap-origin-guard #'%guarded-app :allowed-hosts :any)))
    (ok (eql 200 (first (funcall app (%guard-env :host "proxy.example:8080")))))
    (ok (eql 200 (first (funcall app (%guard-env :host "proxy.example:8080"
                                                 :origin "http://proxy.example:8080")))))
    (ok (eql 403 (first (funcall app (%guard-env :host "proxy.example:8080"
                                                 :origin "http://evil.example:8080")))))
    (ok (eql 403 (first (funcall app (%guard-env :origin "http://proxy.example:8080"))))
        "a missing Host is refused with :ANY too")))

(deftest origin-guard-no-server-port-takes-any-port
  (let ((app (wrap-origin-guard #'%guarded-app)))
    (flet ((status (host origin)
             (let ((env (%guard-env :host host :origin origin)))
               (remf env :server-port)
               (first (funcall app env)))))
      (ok (eql 200 (status "localhost:3000" nil)))
      (ok (eql 200 (status "localhost:3000" "http://localhost:3000")))
      (ok (eql 403 (status "localhost:3000" "http://localhost:4000"))
          "the Origin's port must then be the Host's")
      (ok (eql 403 (status "evil.example:3000" nil))))))

(deftest origin-guard-refusal-is-403-and-explained
  (let* ((handler (make-handler '(origin-guard-handler clack-handler) :app #'%guarded-app))
         (request (make-instance 'clack-request
                                 :env (%guard-env :host "attacker.example:8080"
                                                  :origin "http://attacker.example:8080")))
         (signalled nil)
         (res (handler-bind ((origin-guard-refused
                               (lambda (c) (setf signalled c))))
                (handle handler request)))
         (d (origin-guard-decision handler request)))
    (ok (eql 403 (first res)))
    (ok (equal "forbidden host" (first (third res))) "a short body")
    (ok (typep signalled 'origin-guard-refused) "ORIGIN-GUARD-REFUSED is signalled")
    (ok (eq d (and signalled (origin-guard-refused-decision signalled)))
        "the decision of the request at hand")
    (ok (not (origin-guard-decision-allowed-p d)))
    (ok (eq :host (origin-guard-decision-refusal d)))
    (let ((pd (cdr (assoc :host (origin-guard-decision-policy-decisions d)))))
      (ok (eq :forbid (policy-protocol:decision-effect pd)) "decided by policy-protocol")
      (ok (equal "host-not-allowed"
                 (policy-protocol:policy-rule-id (policy-protocol:decision-rule pd)))))
    (ok (search "attacker.example:8080" (princ-to-string signalled))
        "the report names the refused host"))
  (let* ((handler (make-handler '(origin-guard-handler clack-handler) :app #'%guarded-app))
         (d (origin-guard-decision
             handler (make-instance 'clack-request
                                    :env (%guard-env :host "localhost:8080"
                                                     :origin "http://evil.example")))))
    (ok (eq :origin (origin-guard-decision-refusal d)))
    (ok (equal "forbidden origin" (origin-guard-decision-reason d))))
  (let* ((handler (make-handler '(origin-guard-handler clack-handler) :app #'%guarded-app))
         (d (origin-guard-decision
             handler (make-instance 'clack-request :env (%guard-env :host "localhost:8080")))))
    (ok (origin-guard-decision-allowed-p d))
    (ok (null (origin-guard-decision-refusal d)))
    (ok (null (origin-guard-decision-reason d)))))

(deftest origin-guard-policy-is-a-layered-policy
  (let* ((handler (make-handler '(origin-guard-handler clack-handler) :app #'%guarded-app
                                :origin-guard-allowed-hosts '("api.example")))
         (request (make-instance 'clack-request :env (%guard-env :host "api.example:8080"))))
    (ok (typep (origin-guard-policy handler request) 'policy-protocol:layered-policy))
    (ok (equal '("api.example") (origin-guard-handler-allowed-hosts handler)))
    (ok (null (origin-guard-handler-allowed-origins handler)))
    (ok (eql 200 (first (handle handler request))))))

(deftest origin-guard-layer-only-tightens
  (let* ((layer (policy-protocol:load-policy
                 "(defpolicy no-ipv6 ()
    (forbid :id \"no-ipv6\" :action \"host\" :resource \"[*\"
     :feedback \"no IPv6 literals here\"))"))
         (handler (make-handler '(origin-guard-handler clack-handler) :app #'%guarded-app
                                :origin-guard-policy layer)))
    (ok (eql 403 (first (handle handler (make-instance 'clack-request
                                                       :env (%guard-env :host "[::1]:8080"))))))
    (ok (eql 200 (first (handle handler (make-instance 'clack-request
                                                       :env (%guard-env :host "localhost:8080"))))))
    (ok (eql 403 (first (handle handler (make-instance 'clack-request
                                                       :env (%guard-env :host "evil.example:8080")))))
        "a layer's permits change nothing")))

(deftest origin-guard-option-errors
  (flet ((err (&rest initargs)
           (handler-case (progn (apply #'make-handler '(origin-guard-handler clack-handler)
                                       :app #'%guarded-app initargs)
                                nil)
             (origin-guard-option-error (c) c))))
    (let ((c (err :origin-guard-allowed-hosts "localhost")))
      (ok (typep c 'type-error))
      (ok (and c (eq :origin-guard-allowed-hosts (origin-guard-option-error-option c))))
      (ok (and c (search "ORIGIN-GUARD-ALLOWED-HOSTS" (princ-to-string c)))))
    (ok (err :origin-guard-allowed-origins :any))
    (ok (err :origin-guard-allowed-hosts '("ok" 42)))
    (ok (err :origin-guard-allowed-hosts '("bad host!")) "an entry must be name[:port]"))
  (let ((handler (handler-bind ((origin-guard-option-error
                                  (lambda (c) (store-value '("api.example") c))))
                   (make-handler '(origin-guard-handler clack-handler) :app #'%guarded-app
                                 :origin-guard-allowed-hosts "api.example"))))
    (ok (equal '("api.example") (origin-guard-handler-allowed-hosts handler))
        "STORE-VALUE"))
  (ok (signals (wrap-origin-guard #'%guarded-app :allowed-hosts 42) 'origin-guard-option-error)))

(deftest origin-guard-composes-with-cors
  (let* ((handler (make-handler '(origin-guard-handler cors-handler clack-handler)
                                :app #'%guarded-app
                                :origin-guard-allowed-origins '("https://a.example")
                                :cors-origins '("https://a.example")))
         (ok-res (handle handler (make-instance 'clack-request
                                                :env (%guard-env :host "localhost:8080"
                                                                 :origin "https://a.example"))))
         (bad-res (handle handler (make-instance 'clack-request
                                                 :env (%guard-env :host "localhost:8080"
                                                                  :origin "https://b.example")))))
    (ok (eql 200 (first ok-res)))
    (ok (equal "https://a.example" (getf (second ok-res) :access-control-allow-origin)))
    (ok (eql 403 (first bad-res)))))
