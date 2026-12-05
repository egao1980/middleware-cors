;;;; Test support: a fake Clack responder (from middleware-protocol 0.2.0
;;;; tests/support.lisp).

(in-package #:middleware-cors/tests)

;;; A fake Clack server side

(defun run-streaming (response)
  "Call the Clack streaming RESPONSE like a server would.
→ (values head chunks closed writer): the list given to the responder, the body
chunks written through the writer, whether the writer was closed, and the writer
the responder returned (NIL when the head carried a body)."
  (let ((head nil) (chunks '()) (closed nil) (writer nil))
    (funcall response
             (lambda (list)
               (setf head list)
               (if (cddr list)
                   nil
                   (setf writer
                         (lambda (data &key start end close)
                           (declare (ignore start end))
                           (push data chunks)
                           (when close (setf closed t))
                           nil)))))
    (values head (reverse chunks) closed writer)))

(defun streaming-app-response (head &rest chunks)
  "A Clack streaming response that sends HEAD (status headers) then CHUNKS."
  (lambda (responder)
    (let ((writer (funcall responder head)))
      (loop for (chunk . more) on chunks
            do (funcall writer chunk :close (null more))))))
