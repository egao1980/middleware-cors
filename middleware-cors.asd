(defsystem "middleware-cors"
  :version "0.1.0"
  :description "middleware-protocol mixin CORS-HANDLER: CORS headers and preflight answers for Clack requests, checked against Flask-CORS"
  :author "egao1980"
  :license "MIT"
  :depends-on ((:version "middleware-protocol" "0.3.0")
               "middleware-backend-clack")
  :pathname "src"
  :serial t
  :components ((:file "package")
               (:file "cors"))
  :in-order-to ((test-op (test-op "middleware-cors/tests"))))

(defsystem "middleware-cors/tests"
  :depends-on ("middleware-cors"
               "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "support")
               (:file "cors-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
