#lang racket/base

;; keel error mapping: problem -> code, exn -> app-error, boundary.

(require rackunit
         keel
         oidc-client)

(define issuer "https://id.example.com")

;; Every problem symbol has a portable kebab-case code and maps back.
(for ([problem (in-list oidc-problems)])
  (define code (oidc-problem-code problem))
  (check-pred app-error-code? code)
  (define app-error (make-app-error code "m"))
  (check-equal? (app-error-problem app-error) problem))

;; Codes from other packages are not mistaken for ours.
(check-false (app-error-problem (make-app-error "err-xcp" "m")))
(check-false (app-error-problem (make-app-error "err-internal" "m")))
(check-false (app-error-problem (make-app-error "issuer-mismatch" "m")))
(check-false (app-error-problem (make-app-error "err-nonsense" "m")))
;; A bare problem name without the err- prefix is another package's code.
(check-false (app-error-problem (make-app-error "internal" "m")))

;; A discovery failure becomes an app-error with problem and detail.
(define (raise-oidc problem detail)
  (oidc-fail 'test problem detail))

(define (->app-error thunk)
  (with-handlers ([exn:fail:oidc? oidc-error->app-error]) (thunk)))

(define mismatch (->app-error (lambda () (raise-oidc 'issuer-mismatch "https://evil.example.com"))))
(check-equal? (app-error-code mismatch) "err-issuer-mismatch")
(check-equal? (app-error-message mismatch) "test: document issuer \"https://evil.example.com\" does not match requested issuer")
(check-equal? (app-error-data mismatch)
              (hash "problem" "issuer-mismatch" "detail" "https://evil.example.com"))
(check-equal? (app-error-problem mismatch) 'issuer-mismatch)

;; Detail conversion: symbols and lists become strings/lists, #f is null.
(define sig (->app-error (lambda () (raise-oidc 'signature 'signature-mismatch))))
(check-equal? (app-error-data sig) (hash "problem" "signature" "detail" "signature-mismatch"))
(define none (->app-error (lambda () (raise-oidc 'unsupported-header #f))))
(check-equal? (app-error-data none) (hash "problem" "unsupported-header" "detail" app-null))
(define status (->app-error (lambda () (raise-oidc 'http-status 404))))
(check-equal? (app-error-data status) (hash "problem" "http-status" "detail" 404))
(define listing (->app-error (lambda () (raise-oidc 'unknown-kid '("k1" "RS256")))))
(check-equal? (app-error-data listing) (hash "problem" "unknown-kid" "detail" '("k1" "RS256")))

;; The data map is a canonical keel value that round-trips through the
;; binary encoding.
(for ([e (in-list (list mismatch sig none status listing))])
  (define decoded (decode-app-value (encode-app-value (app-error-data e))))
  (check-equal? decoded (app-error-data e)))

;; The boundary returns the value on success and the error on failure.
(check-equal? (with-keel-errors (lambda () 42)) 42)
(define real-failure
  (with-keel-errors
   (lambda ()
     (parse-provider-metadata (hasheq 'issuer "https://evil.example.com") issuer))))
(check-pred app-error? real-failure)
(check-equal? (app-error-problem real-failure) 'issuer-mismatch)

;; A success path through discovery is unaffected.
(define doc
  (hasheq 'issuer issuer
          'authorization_endpoint "https://id.example.com/oauth/authorize"
          'token_endpoint "https://id.example.com/oauth/token"
          'jwks_uri "https://id.example.com/oauth/jwks"
          'response_types_supported '("code")))
(check-equal? (provider-metadata-issuer (with-keel-errors (lambda () (parse-provider-metadata doc issuer))))
              issuer)

;; Unknown failures become err-internal; contract violations still raise.
(define internal (with-keel-errors (lambda () (error 'boom "broken"))))
(check-equal? (app-error-code internal) "err-internal")
(check-equal? (app-error-message internal) "boom: broken")
(check-exn exn:fail:contract?
           (lambda () (with-keel-errors (lambda () (check-issuer "http://id.example.com")))))
(check-exn exn:fail:contract?
           (lambda () (oidc-error->app-error "not an error")))
(check-exn exn:fail:contract?
           (lambda () (oidc-problem-code 'not-a-problem)))
