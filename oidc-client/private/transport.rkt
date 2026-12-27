#lang racket/base

;; Shared HTTP transport for the network-facing oidc-client modules:
;; the injectable getter contract, the default getter (no redirects,
;; bounded body), header lookup, a per-call custodian deadline, and
;; the document size cap. Tests inject their own getter and never
;; touch the network.

(require racket/contract racket/string racket/port net/url
         "errors.rkt")

(provide
 (contract-out
  [http-getter/c contract?]
  [max-document-bytes exact-positive-integer?]
  [default-http-timeout positive?]
  [http-get (-> string? (values exact-positive-integer? (listof string?) bytes?))]
  [header-ref (-> (listof string?) string? (or/c string? #f))]
  [call-with-deadline
   (-> symbol? positive? (-> any) any)]))

(define http-getter/c
  (-> string? (values exact-positive-integer? (listof string?) bytes?)))

(define max-document-bytes (* 1024 1024))

;; Default deadline for one HTTP call, in seconds.
(define default-http-timeout 30)

;; Default getter. Redirects are not followed: a 3xx surfaces as a
;; non-200 status, so no document is ever read from a URL the caller
;; did not derive itself.
(define (http-get url)
  (define-values (port head)
    (get-pure-port/headers (string->url url) '() #:status? #t #:redirections 0))
  (define lines (string-split head "\r\n"))
  (define status
    (string->number (cadr (regexp-match #px"^HTTP/[0-9.]+ ([0-9]{3})" (car lines)))))
  (define body
    (dynamic-wind
      void
      (lambda ()
        (port->bytes (make-limited-input-port port (add1 max-document-bytes))))
      (lambda () (close-input-port port))))
  (values status (cdr lines) body))

(define (header-ref headers name)
  (for/or ([h (in-list headers)])
    (define m (regexp-match (pregexp (string-append "^(?i:" (regexp-quote name) "):[ \t]*(.*)$")) h))
    (and m (string-trim (cadr m)))))

;; Runs thunk in a thread under its own custodian and waits at most
;; seconds. On expiry the custodian is shut down, which closes the
;; sockets the thread opened, and 'timeout is raised; nothing keeps
;; running in the background.
(define (call-with-deadline who seconds thunk)
  (define cust (make-custodian))
  (define done (make-channel))
  (parameterize ([current-custodian cust])
    (thread
     (lambda ()
       (with-handlers ([values (lambda (e) (channel-put done (cons #f e)))])
         (channel-put done (cons #t (call-with-values thunk list)))))))
  (define result (sync/timeout seconds done))
  (cond
    [(not result)
     (custodian-shutdown-all cust)
     (oidc-fail who 'timeout seconds)]
    [(car result) (apply values (cdr result))]
    [else (raise (cdr result))]))
