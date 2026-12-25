#lang racket/base

;; The one HTTP path in this package. A getter performs a single GET
;; and returns the status code, header lines and body; the default
;; getter follows no redirects, and every fetch runs under a deadline
;; so a stalled provider cannot hang the caller. Documents are JSON
;; objects of at most max-document-bytes.

(require racket/contract racket/string racket/port racket/math net/url net/http-client json
         "error.rkt")

(provide
 (contract-out
  [http-get http-getter/c]
  [http-getter/c contract?]
  [http-post http-postter/c]
  [http-postter/c contract?]
  [clock/c contract?]
  [post-json (-> symbol? string? bytes? (listof string?) http-postter/c positive?
                 (values exact-positive-integer? (or/c jsexpr? #f)))]))

;; Cap on any JSON document fetched from a provider (discovery, JWKS).
(define max-document-bytes (* 1024 1024))

;; Default deadline for one fetch, in seconds.
(define default-http-timeout 30)

(define http-getter/c
  (-> string? (values exact-positive-integer? (listof string?) bytes?)))

;; A clock in seconds; every time-dependent check takes one so tests
;; are deterministic.
(define clock/c (-> exact-integer?))

;; A poster performs one POST of a body with extra header lines.
(define http-postter/c
  (-> string? bytes? (listof string?)
      (values exact-positive-integer? (listof string?) bytes?)))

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
       (with-handlers ([exn:fail? (lambda (e) (channel-put done (cons #f e)))])
         (channel-put done (cons #t (call-with-values thunk list)))))))
  (define result (sync/timeout seconds done))
  (cond
    [(not result)
     (custodian-shutdown-all cust)
     (oidc-fail who 'timeout seconds)]
    [(car result) (apply values (cdr result))]
    [else (raise (cdr result))]))

;; Default getter. Redirects are not followed: a 3xx surfaces as
;; http-status, so documents are never read from a URL the client did
;; not derive itself.
(define (http-get url)
  (with-handlers ([exn:fail? (lambda (e)
                               (oidc-fail 'http-get 'network (exn-message e)))])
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
    (values status (cdr lines) body)))

(define (header-ref headers name)
  (for/or ([h (in-list headers)])
    (define m (regexp-match (pregexp (string-append "^(?i:" (regexp-quote name) "):[ \t]*(.*)$")) h))
    (and m (string-trim (cadr m)))))

;; Default poster on net/http-client (CS has no status-bearing
;; post-pure-port). Redirects are never followed by http-conn.
(define (url-target u)
  ;; The request target: path and query, with the origin removed.
  (define full (url->string (struct-copy url u [scheme "https"] [host "h"] [port #f] [user #f])))
  (substring full (string-length "https://h")))

(define (http-post url body headers)
  (with-handlers ([exn:fail? (lambda (e)
                               (oidc-fail 'http-post 'network (exn-message e)))])
    (define u (string->url url))
    (define conn
      (http-conn-open (url-host u) (url-port u) #:ssl? (string-ci=? (url-scheme u) "https")))
    (define-values (status-line headers/bytes body-port)
      (dynamic-wind
        void
        (lambda ()
          (http-conn-sendrecv! conn "POST" (url-target u)
                               #:headers (list* "Content-Type: application/x-www-form-urlencoded"
                                                (string-append "Content-Length: " (number->string (bytes-length body)))
                                                headers)
                               #:data body))
        void))
    (define status (string->number (cadr (regexp-match #px"^[^ ]+ ([0-9]{3})" (bytes->string/utf-8 status-line)))))
    (define data
      (dynamic-wind
        void
        (lambda () (port->bytes (make-limited-input-port body-port (add1 max-document-bytes))))
        (lambda () (http-conn-close! conn))))
    (values status (map bytes->string/utf-8 headers/bytes) data)))

;; Posts body to url and returns the status with the parsed JSON body
;; (or #f when the body is not a JSON object). Unlike fetch-json this
;; does not demand 200: OAuth endpoints report errors as 4xx JSON and
;; the flow layer decides what they mean.
(define (post-json who url body headers post timeout)
  (define-values (status response-headers response-body)
    (call-with-deadline who timeout (lambda () (post url body headers))))
  (values status
          (and (or (= status 200) (and (>= status 400) (< status 500)))
               (let ([content-type (header-ref response-headers "Content-Type")])
                 (and content-type
                      (string-ci=? (string-trim (car (string-split content-type ";"))) "application/json")
                      (<= (bytes-length response-body) max-document-bytes)
                      (with-handlers ([exn:fail? (lambda (e) #f)])
                        (define doc (string->jsexpr (bytes->string/utf-8 response-body)))
                        (and (hash? doc) doc)))))))

;; Fetches url through get within timeout seconds and returns the
;; parsed JSON value after the transport checks: status 200,
;; application/json, size cap, valid UTF-8 JSON.
(define (fetch-json who url get timeout)
  (define-values (status headers body)
    (call-with-deadline who timeout (lambda () (get url))))
  (unless (= status 200) (oidc-fail who 'http-status status))
  (define content-type (header-ref headers "Content-Type"))
  (define media-type (and content-type (string-trim (car (string-split content-type ";")))))
  (unless (and media-type (string-ci=? media-type "application/json"))
    (oidc-fail who 'content-type content-type))
  (when (> (bytes-length body) max-document-bytes)
    (oidc-fail who 'too-large (bytes-length body)))
  (with-handlers ([exn:fail? (lambda (e) (oidc-fail who 'not-json #f))])
    (string->jsexpr (bytes->string/utf-8 body))))

(provide fetch-json call-with-deadline default-http-timeout)
