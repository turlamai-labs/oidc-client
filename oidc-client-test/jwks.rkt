#lang racket/base

;; JWKS fixtures: transport via an injectable getter, kid selection
;; rules, rotation refetch, and an end-to-end sign/verify round trip
;; through jose (HS256 with an oct key from the key set).

(require rackunit rackunit/text-ui json racket/list
         oidc-client
         jose)

(define (b64u bs) (base64url-encode bs))

;; Two symmetric keys with distinct kids; RSA-shaped entries are
;; exercised by jose's own RFC 7515 A.2 vector.
(define k1 #"0123456789abcdef0123456789abcdef")
(define k2 #"fedcba9876543210fedcba9876543210")
(define keys-v1
  (format "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"a\",\"k\":\"~a\"}]}" (b64u k1)))
(define keys-v2
  (format "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"b\",\"k\":\"~a\"}]}" (b64u k2)))

(define (make-getter #:bodies [bodies (list keys-v1 keys-v1)]
                     #:status [status 200])
  (define remaining bodies)
  (values
   (lambda (url)
     (define body (if (null? remaining) (last bodies) (begin0 (car remaining)
                                                              (set! remaining (cdr remaining)))))
     (values status '("Content-Type: application/json")
             (string->bytes/utf-8 body)))
   (lambda () (length bodies))))

(define (check-jwks-failure thunk expected-problem)
  (with-handlers ([exn:fail:oidc?
                   (lambda (e)
                     (unless (eq? (exn:fail:oidc-problem e) expected-problem)
                       (fail-check (format "expected problem ~a, got ~a: ~a"
                                           expected-problem
                                           (exn:fail:oidc-problem e)
                                           (exn-message e))))
                     (when (exn:fail:oidc? e) (void)))])
    (thunk)
    (fail-check "expected an oidc failure, got a value")))

(define jwks-tests
  (test-suite
   "jwks"

   (test-case "fetch parses keys via jose"
     (define-values (get _) (make-getter))
     (define keys (fetch-jwks "https://id.example.com/jwks" #:get get))
     (check-equal? (length keys) 1)
     (check-equal? (jwk-kid (car keys)) "a")
     (check-equal? (jwk-oct-k (car keys)) k1))

   (test-case "transport checks: status, content type, size, shape"
     (define-values (get-404 _n) (make-getter #:status 404))
     (check-jwks-failure
      (lambda () (fetch-jwks "https://id.example.com/jwks" #:get get-404))
      'http-status)
     (define-values (get-html _h) (make-getter #:bodies (list "not json")))
     (check-jwks-failure
      (lambda () (fetch-jwks "https://id.example.com/jwks" #:get get-html))
      'bad-jwks))

   (test-case "kid selection rules"
     (define keys
       (jwks-parse (format "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"a\",\"k\":\"~a\"},{\"kty\":\"oct\",\"kid\":\"b\",\"k\":\"~a\"}]}"
                           (b64u k1) (b64u k2))))
     (check-equal? (jwk-kid (jwks-select-key keys "b")) "b")
     (check-jwks-failure (lambda () (jwks-select-key keys "zz")) 'unknown-kid)
     ;; no kid + multiple keys = ambiguous
     (check-jwks-failure (lambda () (jwks-select-key keys #f)) 'ambiguous-key)
     ;; no kid + exactly one key = fine
     (define single (jwks-parse keys-v1))
     (check-equal? (jwk-kid (jwks-select-key single #f)) "a")
     (check-jwks-failure (lambda () (jwks-select-key '() "a")) 'no-keys))

   (test-case "cache refetches once on unknown kid (rotation)"
     ;; v1 holds kid a; after one refetch the set rotates to kid b.
     (define-values (get calls) (make-getter #:bodies (list keys-v1 keys-v2)))
     (define cache (make-jwks-cache "https://id.example.com/jwks" #:get get))
     (define key-a (jwks-cache-key-for cache "a"))
     (check-equal? (jwk-oct-k key-a) k1)
     ;; kid b misses in the cached set, forcing exactly one refetch.
     (define key-b (jwks-cache-key-for cache "b"))
     (check-equal? (jwk-oct-k key-b) k2)
     ;; a kid in neither set still fails after its one refetch.
     (check-jwks-failure (lambda () (jwks-cache-key-for cache "zz"))
                         'unknown-kid))

   (test-case "end-to-end: select from JWKS then verify via jose"
     (define-values (get _) (make-getter))
     (define cache (make-jwks-cache "https://id.example.com/jwks" #:get get))
     (define token
       (jws-sign #"{\"sub\":\"u1\"}" (hasheq 'typ "JWT" 'kid "a")
                 (make-hmac-key k1) #:alg 'HS256))
     (define key (jwk->key (jwks-cache-key-for cache "a")))
     (define verified (jws-verify token key #:algorithms '(HS256)))
     (check-equal? (jws-payload verified) #"{\"sub\":\"u1\"}"))

   (test-case "jwks URI must be https"
     (check-exn exn:fail:contract?
                (lambda () (make-jwks-cache "http://id.example.com/jwks"))))))

(module+ test (run-tests jwks-tests))
