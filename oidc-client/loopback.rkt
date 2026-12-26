#lang racket/base

;; Loopback redirect for native apps (RFC 8252 section 7.3, BCP 212):
;; a single-use listener on 127.0.0.1 that accepts one GET, answers
;; with a page telling the user to return to the app, and hands the
;; raw query string back for parse-authorization-response.
;;
;; Errors are exn:fail:oidc values (error.rkt).

(require racket/contract racket/string racket/tcp
         "error.rkt")

(provide
 (contract-out
  [loopback-listener? (-> any/c boolean?)]
  [make-loopback-listener
   (->* () (#:port exact-nonnegative-integer? #:host string?) loopback-listener?)]
  [loopback-listener-redirect-uri (-> loopback-listener? string?)]
  [loopback-listener-port (-> loopback-listener? exact-positive-integer?)]
  [loopback-listener-open? (-> loopback-listener? boolean?)]
  [loopback-listener-close! (-> loopback-listener? void?)]
  [accept-loopback-callback
   (->* (loopback-listener?) (#:timeout exact-nonnegative-integer? #:page string?) string?)]
  [make-loopback-redirect-uri (-> exact-positive-integer? string?)]))

(struct loopback-listener (listener host port open?)
  #:mutable
  #:transparent)

(define default-page
  (string-append
   "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sign-in complete</title></head>"
   "<body><p>Sign-in complete. You can close this window and return to the application.</p></body></html>"))

;; The redirect URI registered with the provider before the listener
;; exists (the port must match, so clients that need a fixed port pass
;; it to both).
(define (make-loopback-redirect-uri port)
  (format "http://127.0.0.1:~a/" port))

(define (loopback-listener-redirect-uri l)
  (format "http://~a:~a/" (loopback-listener-host l) (loopback-listener-port l)))

(define (make-loopback-listener #:port [port 0] #:host [host "127.0.0.1"])
  (define listener (tcp-listen port 1 #t host))
  ;; tcp-addresses on a listener with peer-port? reports the bound
  ;; host and port first.
  (define-values (_ actual-port _2 _3) (tcp-addresses listener #t))
  (loopback-listener listener host actual-port #t))

(define (loopback-listener-close! l)
  (when (loopback-listener-open? l)
    (tcp-close (loopback-listener-listener l))
    (set-loopback-listener-open?! l #f)))

;; Waits at most timeout seconds for the browser, serves the page and
;; returns the query string ("" when the request had no query). The
;; listener is closed afterwards: a loopback redirect is single-use.
(define (accept-loopback-callback l #:timeout [timeout 300] #:page [page default-page])
  (define who 'accept-loopback-callback)
  (unless (loopback-listener-open? l)
    (raise-arguments-error who "listener is closed"))
  (define listener (loopback-listener-listener l))
  (define accepted (sync/timeout timeout listener))
  (unless accepted
    (loopback-listener-close! l)
    (oidc-fail who 'loopback-timeout timeout))
  (define-values (in out) (tcp-accept listener))
  (dynamic-wind
    void
    (lambda ()
      (define request-line (string-trim (read-line in) #:right? #t))
      (define m (and (string? request-line)
                     (regexp-match #px"^GET ([^ ]+) HTTP/[0-9.]+$" request-line)))
      (unless m
        (oidc-fail who 'callback-request (if (string? request-line) request-line "")))
      (define target (cadr m))
      (define q (string-split target "?"))
      (fprintf out "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: ~a\r\n\r\n~a"
               (bytes-length (string->bytes/utf-8 page)) page)
      (if (null? (cdr q)) "" (cadr q)))
    (lambda ()
      ;; The accepted sockets are closed whatever happens, so a
      ;; browser never waits on a dead connection; the listener is
      ;; single-use and closes with them.
      (with-handlers ([exn:fail? void])
        (close-input-port in)
        (close-output-port out))
      (loopback-listener-close! l))))
