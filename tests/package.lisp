(defpackage #:middleware-cors/tests
  (:use #:cl #:rove #:middleware-protocol #:middleware-backend-clack #:middleware-cors)
  (:documentation "Rove suite of middleware-cors. Moved from middleware-protocol 0.2.0's suite
with no assertion changed. Specification: the file headers of src/."))

(in-package #:middleware-cors/tests)
