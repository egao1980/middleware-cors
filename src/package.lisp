(defpackage #:middleware-cors
  (:use #:cl #:middleware-protocol #:middleware-backend-clack)
  (:nicknames #:stack-middleware-cors)
  (:documentation "CORS-HANDLER, the CORS mixin of middleware-protocol for Clack requests,
on policy-protocol (file header of cors.lisp).")
  (:export #:cors-handler
           #:cors-handler-origins
           #:cors-handler-methods
           #:cors-handler-allow-headers
           #:cors-handler-expose-headers
           #:cors-handler-credentials
           #:cors-handler-max-age
           #:cors-handler-send-wildcard
           #:cors-handler-policy
           #:cors-headers
           ;; the policy and the decision
           #:cors-policy
           #:cors-decision
           #:cors-decision-origin
           #:cors-decision-preflight-p
           #:cors-decision-allowed-p
           #:cors-decision-refusal
           #:cors-decision-allow-origin
           #:cors-decision-vary-origin-p
           #:cors-decision-policy
           #:cors-decision-policy-decisions
           #:explain-cors
           ;; conditions
           #:cors-option-error
           #:cors-option-error-option
           #:cors-option-error-function-p
           #:cors-request-refused
           #:cors-refused-decision
           #:cors-refused-reason))
