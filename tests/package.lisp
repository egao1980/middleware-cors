(defpackage #:middleware-cors/tests
  (:use #:cl #:rove #:middleware-protocol #:middleware-backend-clack #:middleware-cors)
  (:documentation "Rove suite of middleware-cors. Specification: the file header of
src/cors.lisp and the WHATWG Fetch Standard (spec-test.lisp)."))

(in-package #:middleware-cors/tests)
