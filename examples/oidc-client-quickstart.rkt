#lang racket/base

;; Committed quickstart; CI runs this file verbatim. It never touches
;; the network: discovery is shown on a parsed document.

(require json jose keel oidc-client oidc-client/keel)

(printf "family issuer valid: ~a\n" (valid-issuer? "https://id.jrtx.site"))
(printf "checked: ~a\n" (check-issuer "https://id.jrtx.site"))

(unless (valid-issuer? "https://id.jrtx.site")
  (error 'quickstart "family issuer should be valid"))
(when (valid-issuer? "http://id.jrtx.site")
  (error 'quickstart "plain http issuer must be rejected"))

(define issuer "https://id.jrtx.site")
(printf "discovery url: ~a\n" (discovery-url issuer))

(define metadata-document
  (string->jsexpr
   (string-append
    "{\"issuer\": \"https://id.jrtx.site\""
    ", \"authorization_endpoint\": \"https://id.jrtx.site/oauth/authorize\""
    ", \"token_endpoint\": \"https://id.jrtx.site/oauth/token\""
    ", \"jwks_uri\": \"https://id.jrtx.site/oauth/jwks\""
    ", \"response_types_supported\": [\"code\"]}")))
(define metadata (parse-provider-metadata metadata-document issuer))
(printf "authorization endpoint: ~a\n" (provider-metadata-authorization-endpoint metadata))
(unless (string=? (provider-metadata-jwks-uri metadata) "https://id.jrtx.site/oauth/jwks")
  (error 'quickstart "jwks_uri should be carried through"))

(with-handlers ([exn:fail:oidc?
                 (lambda (e)
                   (printf "mismatch rejected: ~a\n" (exn:fail:oidc-problem e))
                   (unless (eq? (exn:fail:oidc-problem e) 'issuer-mismatch)
                     (error 'quickstart "expected an issuer-mismatch problem")))])
  (parse-provider-metadata (hash-set metadata-document 'issuer "https://evil.example.com") issuer)
  (error 'quickstart "issuer mismatch should be rejected"))

;; JWKS: an injected getter keeps the quickstart offline; the cache is
;; refreshed on age and on an unknown kid.
(define keys-fetched 0)
(define jwks-getter
  (lambda (url)
    (set! keys-fetched (add1 keys-fetched))
    (values 200
            '("Content-Type: application/json")
            (string->bytes/utf-8
             "{\"keys\": [{\"kty\": \"RSA\", \"kid\": \"key-1\", \"alg\": \"RS256\", \"use\": \"sig\", \"n\": \"opaque-modulus-bytes\", \"e\": \"AQAB\"}]}"))))
(define keys (make-jwks-client (provider-metadata-jwks-uri metadata) #:get jwks-getter))
(printf "kid selected: ~a\n" (jwk-kid (jwks-client-key keys "key-1" #:alg "RS256")))
(printf "cached keys: ~a (~a fetch)\n" (length (jwks-client-keys keys)) keys-fetched)
(unless (= keys-fetched 1)
  (error 'quickstart "a fresh cache should not refetch"))

;; ID token: signed offline with jose against an oct key in the set.
;; The default allow-list is RS256; HS256 is only listed here because
;; the example owns the secret.
(define secret #"quickstart-secret")
(define now 1700000000)
(define client-id "client-1")
(define oct-jwks-getter
  (lambda (url)
    (values 200
            '("Content-Type: application/json")
            (string->bytes/utf-8
             (string-append
              "{\"keys\": [{\"kty\": \"oct\", \"kid\": \"oct-1\", \"alg\": \"HS256\","
              " \"use\": \"sig\", \"k\": \"" (base64url-encode secret) "\"}]}")))))
(define oct-keys (make-jwks-client "https://id.jrtx.site/oauth/jwks"
                                   #:get oct-jwks-getter #:now (lambda () now)))
(define id-token-string
  (jws-sign
   (string->bytes/utf-8
    (jsexpr->string (hasheq 'iss issuer 'sub "user-1" 'aud client-id
                            'exp (+ now 300) 'iat now 'nonce "n-1")))
   (hasheq 'kid "oct-1" 'typ "JWT")
   (make-hmac-key secret)
   #:alg 'HS256))
(define id-token
  (verify-id-token id-token-string issuer client-id oct-keys
                   #:algorithms '(HS256) #:now (lambda () now) #:nonce "n-1"))
(printf "id token subject: ~a\n" (id-token-subject id-token))
(unless (string=? (id-token-subject id-token) "user-1")
  (error 'quickstart "the subject should come back"))
(with-handlers ([exn:fail:oidc?
                 (lambda (e)
                   (printf "wrong nonce rejected: ~a\n" (exn:fail:oidc-problem e))
                   (unless (eq? (exn:fail:oidc-problem e) 'nonce-mismatch)
                     (error 'quickstart "expected a nonce-mismatch problem")))])
  (verify-id-token id-token-string issuer client-id oct-keys
                   #:algorithms '(HS256) #:now (lambda () now) #:nonce "other")
  (error 'quickstart "a wrong nonce should be rejected"))

;; Operation layers return keel values: each problem symbol maps onto an
;; err-<problem> code with problem/detail in the data map.
(define outcome
  (with-keel-errors
   (lambda () (verify-id-token id-token-string issuer client-id oct-keys
                               #:algorithms '(HS256) #:now (lambda () now) #:nonce "other"))))
(unless (and (app-error? outcome) (string=? (app-error-code outcome) "err-nonce-mismatch"))
  (error 'quickstart "a wrong nonce should come back as err-nonce-mismatch"))
(printf "keel error: ~a ~a\n" (app-error-code outcome) (hash-ref (app-error-data outcome) "problem"))
(unless (eq? (with-keel-errors (lambda () 'passed)) 'passed)
  (error 'quickstart "the boundary should pass a success value through"))

(displayln "quickstart ok")
