;;;; middleware-cors 0.3.0: requests on many threads (#10). No process-wide
;;;; lock: every thread gets the decision one thread gets, and a slow
;;;; CORS-POLICY method blocks no other request.

(in-package #:middleware-cors/tests)

(defparameter *cors-threads* 8)

(defun %decision-key (d)
  "What a CORS-DECISION says, comparable with EQUAL."
  (list (cors-decision-allowed-p d)
        (cors-decision-refusal d)
        (cors-decision-allow-origin d)
        (let ((pd (cdr (assoc (cors-decision-refusal d) (cors-decision-policy-decisions d)))))
          (and pd (policy-protocol:decision-rule pd)
               (policy-protocol:policy-rule-id (policy-protocol:decision-rule pd))))))

(defun %concurrent-mismatches (handler requests &key (rounds 100))
  "Decide REQUESTS on HANDLER in *CORS-THREADS* threads at once, ROUNDS times
each, each thread in its own rotated order. → (values mismatches error-types):
the decisions that differ from one thread's, and the errors the threads saw."
  (let* ((expected (mapcar (lambda (r) (%decision-key (cors-decision handler r))) requests))
         (n (length requests))
         (go nil)
         (errors '())
         (lock (bt2:make-lock :name "start"))
         (cv (bt2:make-condition-variable))
         (threads
           (loop for k below *cors-threads*
                 collect (let ((k k))
                           (bt2:make-thread
                            (lambda ()
                              (bt2:with-lock-held (lock)
                                (loop until go do (bt2:condition-wait cv lock)))
                              (loop for j below (* rounds n)
                                    for i = (mod (+ j k) n)
                                    count (not (equal (nth i expected)
                                                      (handler-case
                                                          (%decision-key
                                                           (cors-decision handler (nth i requests)))
                                                        (error (c)
                                                          (bt2:with-lock-held (lock)
                                                            (pushnew (type-of c) errors))
                                                          (list :error (type-of c))))))))
                            :name (format nil "cors-~D" k))))))
    (bt2:with-lock-held (lock)
      (setf go t)
      (bt2:condition-broadcast cv))
    (values (reduce #'+ (mapcar #'bt2:join-thread threads)) errors)))

(defun %mixed-requests ()
  "Requests with distinct verdicts: allowed, and refused by origin, method, header."
  (list (%cors-request :get "origin" +origin-a+)
        (%cors-request :get "origin" +origin-b+)
        (%cors-request :get "origin" "https://evil.example")
        (%cors-request :get "origin" "https://a.example https://b.example")
        (%cors-request :options "origin" +origin-a+ "access-control-request-method" "PUT"
                       "access-control-request-headers" "x-token")
        (%cors-request :options "origin" +origin-b+ "access-control-request-method" "DELETE")
        (%cors-request :options "origin" +origin-a+ "access-control-request-method" "PUT"
                       "access-control-request-headers" "x-token,x-other")
        (%cors-request :options "origin" "https://evil.example"
                       "access-control-request-method" "PUT")))

(deftest many-threads-one-handler
  (let* ((handler (%cors-handler :cors-origins (list +origin-a+ +origin-b+)
                                 :cors-methods '("GET" "PUT")
                                 :cors-allow-headers '("X-Token")))
         (requests (%mixed-requests))
         (verdicts (mapcar (lambda (r) (%decision-key (cors-decision handler r))) requests)))
    (ok (>= (length (remove-duplicates verdicts :test #'equal)) 5) "distinct verdicts")
    (multiple-value-bind (mismatches errors) (%concurrent-mismatches handler requests)
      (format t "~&  ~D threads x ~D decisions: ~D wrong, errors ~S~%"
              *cors-threads* (* 100 (length requests)) mismatches errors)
      (ok (zerop mismatches) "every thread gets one thread's decision")
      (ok (null errors) "no errors")))
  (testing "with a :CORS-POLICY layer shared by two handlers"
    (let* ((layer (policy-protocol:load-policy +data-policy+))
           (h1 (%cors-handler :cors-origins (list +origin-a+ +origin-b+) :cors-policy layer))
           (h2 (%cors-handler :cors-origins :all-with-credentials :cors-credentials t
                              :cors-policy layer))
           (requests (%mixed-requests)))
      (ok (zerop (%concurrent-mismatches h1 requests :rounds 50)))
      (ok (zerop (%concurrent-mismatches h2 requests :rounds 50))))))

;;; A slow user CORS-POLICY method

(defclass slow-cors-handler (cors-handler)
  ((entered :initform nil :accessor slow-entered)
   (release :initform nil :accessor slow-release))
  (:documentation "Its CORS-POLICY waits for RELEASE on requests with an x-slow header."))

(defmethod cors-policy ((handler slow-cors-handler) request)
  (when (gethash "x-slow" (getf (clack-request-env request) :headers))
    (setf (slow-entered handler) t)
    (loop repeat 300 until (slow-release handler) do (sleep 0.01)))
  (call-next-method))

(defun %slow-handler (&rest initargs)
  (apply #'make-handler '(slow-cors-handler clack-handler)
         :app (lambda (env) (declare (ignore env)) (%app-response))
         initargs))

(defun %seconds-for (thunk)
  (let ((start (get-internal-real-time)))
    (funcall thunk)
    (/ (- (get-internal-real-time) start) internal-time-units-per-second)))

(defun %while-slow (slow thunk)
  "Time THUNK while SLOW's CORS-POLICY method waits in another thread.
→ (values seconds slow-response entered-p)."
  (setf (slow-entered slow) nil (slow-release slow) nil)
  (let ((thread (bt2:make-thread
                 (lambda () (handle slow (%cors-request :get "origin" +origin-a+ "x-slow" "1")))
                 :name "slow-cors")))
    (loop repeat 300 until (slow-entered slow) do (sleep 0.01))
    (let ((entered (slow-entered slow))
          (seconds (%seconds-for thunk)))
      (setf (slow-release slow) t)
      (values seconds (bt2:join-thread thread) entered))))

(deftest slow-cors-policy-blocks-no-one
  (let ((slow (%slow-handler :cors-origins (list +origin-a+)))
        (other (%cors-handler :cors-origins (list +origin-a+))))
    (multiple-value-bind (other-time response entered)
        (%while-slow slow (lambda () (handle other (%cors-request :get "origin" +origin-a+))))
      (ok entered "the slow method runs")
      (ok (equal +origin-a+ (%header response :access-control-allow-origin))
          "the slow request is answered too")
      (multiple-value-bind (same-time)
          (%while-slow slow (lambda () (handle slow (%cors-request :get "origin" +origin-a+))))
        (format t "~&  while a CORS-POLICY method waits: other handler ~,3Fs, same handler ~,3Fs~%"
                other-time same-time)
        (ok (< other-time 1) "another handler answers at once")
        (ok (< same-time 1) "the same handler answers other requests at once")))))
