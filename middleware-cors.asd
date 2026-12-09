(defsystem "middleware-cors"
  :version "0.3.1"
  :description "middleware-protocol mixin CORS-HANDLER: CORS headers and preflight answers for Clack requests, Fetch-spec conformant, decided on policy-protocol"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "middleware-protocol" "0.3.0")
               "middleware-backend-clack"
               (:version "policy-protocol" "0.4.0")
               (:version "logic-protocol" "0.3.0")
               (:version "logic-backend-datalog" "0.3.0")
               "bordeaux-threads")
  :pathname "src"
  :serial t
  :components ((:file "package")
               (:file "cors"))
  :in-order-to ((test-op (test-op "middleware-cors/tests"))))

(defsystem "middleware-cors/tests"
  :depends-on ("middleware-cors"
               "policy-protocol"
               "bordeaux-threads"
               "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "support")
               (:file "cors-test")
               (:file "spec-test")
               (:file "policy-test")
               (:file "concurrency-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
