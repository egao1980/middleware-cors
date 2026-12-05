(defpackage #:middleware-cors
  (:use #:cl #:middleware-protocol #:middleware-backend-clack)
  (:nicknames #:stack-middleware-cors)
  (:documentation "CORS-HANDLER, the CORS mixin of middleware-protocol for Clack requests
(file header of cors.lisp).")
  (:export #:cors-handler
           #:cors-handler-origins
           #:cors-handler-methods
           #:cors-handler-allow-headers
           #:cors-handler-expose-headers
           #:cors-handler-credentials
           #:cors-handler-max-age
           #:cors-handler-send-wildcard
           #:cors-headers))
