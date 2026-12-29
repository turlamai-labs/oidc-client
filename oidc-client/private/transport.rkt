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
  [http-poster/c contract?]
  [max-document-bytes exact-positive-integer?]
  [default-http-timeout positive?]
  [http-get (-> string? (values exact-positive-integer? (listof string?) bytes?))]
  [http-post
   (->* (string? (listof (cons/c symbol? string?)))
        ((listof string?))
        (values exact-positive-integer? (listof string?) bytes?))]
  [header-ref (-> (listof string?) string? (or/c string? #f))]
  [call-with-deadline
   (-> symbol? positive? (-> any) any)]))

(define http-getter/c
  (-> string? (values exact-positive-integer? (listof string?) bytes?)))

;; Token endpoints take form-encoded POSTs; the poster shares the
;; getter's response shape so callers treat both uniformly.
(define http-poster/c
  (->* (string? (listof (cons/c symbol? string?)))
       ((listof string?))
       (values exact-positive-integer? (listof string?) bytes?)))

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

;; Default poster: no redirects, bounded body, same status/header
;; parsing as the getter. Fields are form-encoded (RFC 6749 section
;; 4.1.3 token requests); callers pass extra raw header lines (for
;; example a Basic client authentication header).
(define (http-post url fields [extra-headers '()])
  (define data
    (string->bytes/utf-8
     (string-join
      (for/list ([f (in-list fields)])
        (format "~a=~a"
                (form-url-encode (symbol->string (car f)))
                (form-url-encode (cdr f))))
      "&")))
  (define headers
    (list* (format "Content-Type: application/x-www-form-urlencoded")
           (format "Content-Length: ~a" (bytes-length data))
           extra-headers))
  ;; post-impure-port yields the status line and headers inline and
  ;; does not follow redirects; split them off before reading body.
  (define port (post-impure-port (string->url url) data headers))
  (define lines
    (let loop ([acc '()])
      (define l (read-line port))
      (if (or (eof-object? l) (string=? (string-trim l) ""))
          (reverse acc)
          (loop (cons (string-trim l "\r" "\n") acc)))))
  (define status
    (string->number (cadr (regexp-match #px"^HTTP/[0-9.]+ ([0-9]{3})" (car lines)))))
  (define body
    (dynamic-wind
      void
      (lambda ()
        (port->bytes (make-limited-input-port port (add1 max-document-bytes))))
      (lambda () (close-input-port port))))
  (values status (cdr lines) body))

;; RFC 3986 application/x-www-form-urlencoded escaping for values
;; that may carry base64url or JSON characters.
(define (form-url-encode s)
  (define out (open-output-string))
  (for ([ch (in-string s)])
    (cond
      [(or (char<=? #\a ch #\z) (char<=? #\A ch #\Z) (char<=? #\0 ch #\9)
           (memv ch '(#\- #\_ #\. #\~)))
       (display ch out)]
      [(eqv? ch #\space) (display "+" out)]
      [else
       (for ([b (in-bytes (string->bytes/utf-8 (string ch)))])
         (fprintf out "%~a"
                  (let ([h (string-upcase (number->string b 16))])
                    (if (= 1 (string-length h)) (string-append "0" h) h))))]))
  (get-output-string out))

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
