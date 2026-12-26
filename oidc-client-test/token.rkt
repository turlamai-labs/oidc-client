#lang racket/base

;; ID-token validation per OpenID Connect Core 1.0 section 3.1.3.7:
;; algorithm allow-list before key selection, signature via jose,
;; issuer/audience/azp binding, explicit clock skew for exp/nbf/iat,
;; nonce and subject. Tokens are signed with jose (HS256/384 oct keys)
;; so every case stays offline and deterministic.

(require rackunit racket/string racket/list racket/dict json
         jose
         oidc-client)

(define issuer "https://id.example.com")
(define client-id "client-1")
(define secret #"family-secret")
(define now 1700000000)

(define (oct-key #:kid [kid "k1"] #:alg [alg "HS256"])
  (string-append
   "{\"kty\": \"oct\", \"kid\": " (jsexpr->string kid)
   ", \"alg\": " (jsexpr->string alg) ", \"use\": \"sig\""
   ", \"k\": \"" (base64url-encode secret) "\"}"))

(define (keys-with . keys)
  (define get
    (lambda (url)
      (values 200 '("Content-Type: application/json")
              (string->bytes/utf-8 (string-append "{\"keys\": [" (string-join keys ",") "]}")))))
  (make-jwks-client "https://id.example.com/oauth/jwks" #:get get #:now (lambda () now)))

(define keys (keys-with (oct-key)))

(define base-claims
  (hasheq 'iss issuer 'sub "user-1" 'aud client-id
          'exp (+ now 300) 'iat now 'nonce "n-1"))

;; Signs claims with jose; overrides is a list of (claim value) pairs,
;; where value 'remove drops the claim.
(define (make-token #:claims [claims base-claims]
                    #:overrides [overrides '()]
                    #:kid [kid "k1"]
                    #:key [key secret]
                    #:alg [alg 'HS256]
                    #:header-extra [header-extra '()])
  (define (apply-overrides base entries)
    (for/fold ([c base]) ([entry (in-list entries)])
      (define name (first entry))
      (define value (second entry))
      (if (eq? value 'remove) (hash-remove c name) (hash-set c name value))))
  (define merged (apply-overrides claims overrides))
  (define header (apply-overrides (if kid (hasheq 'kid kid 'typ "JWT") (hasheq 'typ "JWT")) header-extra))
  (jws-sign (string->bytes/utf-8 (jsexpr->string merged)) header
            (make-hmac-key key) #:alg alg))

(define (verify token
                #:algorithms [algorithms '(HS256)]
                #:skew [skew 60]
                #:nonce [nonce #f]
                #:keys [the-keys keys]
                #:client [the-client client-id])
  (verify-id-token token issuer the-client the-keys
                   #:algorithms algorithms
                   #:clock-skew-seconds skew
                   #:now (lambda () now)
                   #:nonce nonce))

(define (check-oidc-failure thunk expected-problem [expected-detail 'any])
  (define e
    (with-handlers ([exn:fail:oidc? values])
      (thunk)
      (fail "expected exn:fail:oidc")))
  (check-equal? (exn:fail:oidc-problem e) expected-problem)
  (unless (eq? expected-detail 'any)
    (check-equal? (exn:fail:oidc-detail e) expected-detail))
  e)

;; -- happy path -------------------------------------------------------------

(let ([t (verify (make-token))])
  (check-equal? (id-token-issuer t) issuer)
  (check-equal? (id-token-subject t) "user-1")
  (check-equal? (id-token-audience t) (list client-id))
  (check-equal? (id-token-expires-at t) (+ now 300))
  (check-equal? (id-token-issued-at t) now)
  (check-false (id-token-not-before t))
  (check-false (id-token-authorized-party t))
  (check-equal? (id-token-nonce t) "n-1")
  (check-equal? (hash-ref (id-token-header t) 'alg) "HS256")
  (check-equal? (hash-ref (id-token-claims t) 'sub) "user-1"))

;; Audience may be a list; azp is required then and must be the client.
(let ([t (verify (make-token #:overrides '((aud ("client-1" "client-2")) (azp "client-1"))))])
  (check-equal? (id-token-audience t) '("client-1" "client-2"))
  (check-equal? (id-token-authorized-party t) "client-1"))
;; azp is optional when the audience is a single string.
(let ([t (verify (make-token #:overrides '((azp "client-1"))))])
  (check-equal? (id-token-authorized-party t) "client-1"))

;; nbf inside the skew window is accepted.
(check-not-false (id-token-not-before
                  (verify (make-token #:overrides `((nbf ,(+ now 30)))))))

;; A fractional NumericDate is floored, not rejected.
(check-equal? (id-token-expires-at
               (verify (make-token #:overrides `((exp ,(+ 0.5 (+ now 300)))))))
              (+ now 300))

;; Other allowed algorithms and keys work when listed.
(define keys-384
  (keys-with (oct-key) (oct-key #:kid "k2" #:alg "HS384")))
(check-equal? (id-token-subject (verify (make-token #:alg 'HS384 #:kid "k2")
                                       #:algorithms '(HS256 HS384) #:keys keys-384))
              "user-1")
;; The same token is refused by the default algorithm list.
;; A token without kid is accepted when the key set has a single key.
(check-equal? (id-token-subject (verify (make-token #:kid #f))) "user-1")

;; The nonce must be bound when the caller expects one.
(check-equal? (id-token-subject (verify (make-token) #:nonce "n-1")) "user-1")

;; -- algorithm and header -----------------------------------------------------

;; Default allow-list is RS256: an HS256 token is refused before any key
;; is consulted, so an attacker cannot pick the algorithm.
(check-oidc-failure (lambda () (verify-id-token (make-token) issuer client-id keys
                                                 #:now (lambda () now)))
                    'alg-not-allowed "HS256")
(check-oidc-failure (lambda () (verify (make-token) #:algorithms '(RS256)))
                    'alg-not-allowed "HS256")
;; alg none is never accepted.
(let ([none-token
       (string-append
        (base64url-encode #"{\"alg\":\"none\",\"typ\":\"JWT\"}") "."
        (base64url-encode (string->bytes/utf-8 (jsexpr->string base-claims))) ".")])
  (check-oidc-failure (lambda () (verify none-token #:algorithms '(none HS256)))
                      'alg-not-allowed "none"))
;; crit and b64 header parameters are rejected.
(check-oidc-failure (lambda () (verify (make-token #:header-extra '((crit ("exp"))))))
                    'unsupported-header)
(check-oidc-failure (lambda () (verify (make-token #:header-extra '((b64 #f)))))
                    'unsupported-header)

;; -- signature -----------------------------------------------------------------

;; A different key under the same kid fails the signature.
(check-oidc-failure (lambda () (verify (make-token #:key #"other-secret")))
                    'signature)
;; A tampered payload fails the signature.
(let ([parts (string-split (make-token) "." #:trim? #f)])
  (define tampered
    (string-append (first parts) "."
                   (base64url-encode #"{\"iss\":\"https://evil.example.com\"}") "."
                   (third parts)))
  (check-oidc-failure (lambda () (verify tampered)) 'signature))
;; A token whose kid is not in the set is refused before verification.
(check-oidc-failure (lambda () (verify (make-token #:kid "nope"))) 'unknown-kid)

;; -- structure -----------------------------------------------------------------

(check-oidc-failure (lambda () (verify "not-a-token")) 'token-malformed)
(let ([array-payload (jws-sign #"[1,2]" (hasheq 'kid "k1" 'typ "JWT") (make-hmac-key secret))])
  (check-oidc-failure (lambda () (verify array-payload)) 'token-malformed))
(let ([not-json (jws-sign #"hello" (hasheq 'kid "k1") (make-hmac-key secret))])
  (check-oidc-failure (lambda () (verify not-json)) 'token-malformed))

;; -- issuer, audience, azp -----------------------------------------------------

(check-oidc-failure (lambda () (verify (make-token #:overrides '((iss "https://evil.example.com")))))
                    'issuer-mismatch "https://evil.example.com")
(check-oidc-failure (lambda () (verify (make-token #:overrides '((iss remove)))))
                    'missing-claim 'iss)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((aud "client-2")))))
                    'audience-mismatch client-id)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((aud remove)))))
                    'missing-claim 'aud)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((aud 7)))))
                    'invalid-claim 'aud)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((aud ("client-2" "client-3"))))))
                    'audience-mismatch client-id)
;; Several audiences require an azp equal to the client.
(check-oidc-failure (lambda () (verify (make-token #:overrides '((aud ("client-1" "client-2"))))))
                    'missing-claim 'azp)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((aud ("client-1" "client-2")) (azp "client-2")))))
                    'azp-mismatch "client-2")
(check-oidc-failure (lambda () (verify (make-token #:overrides '((azp 1)))))
                    'invalid-claim 'azp)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((azp "client-2")))))
                    'azp-mismatch "client-2")

;; -- time ------------------------------------------------------------------------

(check-oidc-failure (lambda () (verify (make-token #:overrides '((exp remove)))))
                    'missing-claim 'exp)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((exp "soon")))))
                    'invalid-claim 'exp)
;; The last acceptable second is exp + skew - 1 (now < exp + skew).
(check-not-false (verify (make-token #:overrides `((exp ,(- now 59))))))
(check-oidc-failure (lambda () (verify (make-token #:overrides `((exp ,(- now 60))))))
                    'expired (- now 60))
;; With no skew, exp itself is already expired (RFC 7519: now >= exp).
(check-oidc-failure (lambda () (verify (make-token #:overrides `((exp ,now))) #:skew 0))
                    'expired now)
(check-not-false (verify (make-token #:overrides `((exp ,(add1 now)))) #:skew 0))
(check-oidc-failure (lambda () (verify (make-token #:overrides `((nbf ,(+ now 61))))))
                    'not-yet-valid (+ now 61))
(check-oidc-failure (lambda () (verify (make-token #:overrides `((iat ,(+ now 61))))))
                    'issued-in-future (+ now 61))
(check-oidc-failure (lambda () (verify (make-token #:overrides '((nbf "later")))))
                    'invalid-claim 'nbf)

;; -- subject and nonce -------------------------------------------------------------

(check-oidc-failure (lambda () (verify (make-token #:overrides '((sub remove)))))
                    'missing-claim 'sub)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((sub "")))))
                    'invalid-claim 'sub)
(check-oidc-failure (lambda () (verify (make-token) #:nonce "other"))
                    'nonce-mismatch)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((nonce remove))) #:nonce "n-1"))
                    'nonce-mismatch)
(check-oidc-failure (lambda () (verify (make-token #:overrides '((nonce 5))) #:nonce "n-1"))
                    'invalid-claim 'nonce)

;; An invalid issuer is a contract error, as elsewhere.
(check-exn exn:fail:contract?
           (lambda () (verify-id-token (make-token) "http://id.example.com" client-id keys
                                       #:now (lambda () now))))
