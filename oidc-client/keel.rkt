#lang racket/base

;; Keel-structured errors for oidc-client. The library itself raises
;; exn:fail:oidc; this module is the boundary where such failures become
;; keel app-errors, so an operation layer (CLI, MCP, GUI) can return a
;; structured value instead of letting an exception escape. Problem
;; symbols map one to one onto "err-<problem>" codes; the message is the
;; exception message and the data map carries the problem and detail as
;; keel values.

(require racket/contract racket/string
         keel/error
         keel/value
         "error.rkt")

(provide
 (contract-out
  [oidc-problem-code (-> oidc-problem/c app-error-code?)]
  [app-error-problem (-> app-error? (or/c oidc-problem/c #f))]
  [oidc-error->app-error (-> exn:fail:oidc? app-error?)]
  [internal-error->app-error (-> exn:fail? app-error?)]
  [with-keel-errors (-> (-> any) any/c)]))

;; Same shape as vernier's "err-<key>" codes.
(define (oidc-problem-code problem)
  (string-append "err-" (symbol->string problem)))

;; The inverse mapping; codes from other packages come back as #f.
(define (app-error-problem app-error)
  (define code (app-error-code app-error))
  (and (string-prefix? code "err-")
       (let ([candidate (string->symbol (substring code 4))])
         (and (oidc-problem? candidate) candidate))))

;; Detail values are already plain data; symbols become strings so the
;; map stays a canonical keel value.
(define (detail->app-value v)
  (cond
    [(not v) app-null]
    [(or (string? v) (exact-integer? v) (boolean? v) (bytes? v)) v]
    [(symbol? v) (symbol->string v)]
    [(real? v) (real->double-flonum v)]
    [(list? v) (map detail->app-value v)]
    [else (format "~a" v)]))

(define (oidc-error->app-error e)
  (define problem (exn:fail:oidc-problem e))
  (make-app-error (oidc-problem-code problem)
                  (exn-message e)
                  (hash "problem" (symbol->string problem)
                        "detail" (detail->app-value (exn:fail:oidc-detail e)))))

;; Failures outside the package's taxonomy are programming errors; the
;; message is kept for logs, the data carries nothing a protocol could
;; act on.
(define (internal-error->app-error e)
  (make-app-error "err-internal" (exn-message e) (hash "detail" app-null)))

;; Runs thunk and returns its value, or the keel error for a failure.
;; Contract violations stay exceptions: they report a caller bug, not a
;; condition an operation client can handle.
(define (with-keel-errors thunk)
  (with-handlers ([exn:fail:contract? raise]
                  [exn:fail:oidc? oidc-error->app-error]
                  [exn:fail? internal-error->app-error])
    (thunk)))
