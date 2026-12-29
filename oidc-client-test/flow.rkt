#lang racket/base

;; Authorization-code + PKCE flow and ID-token validation, tested
;; offline: the token endpoint is a stubbed poster, and tokens are
;; signed locally with jose (HS256 fixture key, Ed25519 fixture key).
;; RFC 7636 appendix B pins the S256 challenge computation.

(require rackunit racket/string racket/list json
         oidc-client/authorization
         oidc-client/id-token
         (only-in oidc-client/private/errors
                  exn:fail:oidc? exn:fail:oidc-problem))

(require (prefix-in jose: jose))

;; --- PKCE --------------------------------------------------------------

;; RFC 7636 appendix B: verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
;; challenges to "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".
(check-equal?
 (pkce-challenge "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
 "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

(define v (make-code-verifier))
(check-pred code-verifier? v)
(check-pred code-verifier?
            (jose:base64url-encode (make-bytes 64 97)))
(check-false (code-verifier? "short"))
(check-false (code-verifier? (make-string 129 #\a)))
(check-false (code-verifier? "contains+illegal/characters*"))
;; Two draws differ (probabilistic, collision beyond doubt).
(check-false (string=? v (make-code-verifier)))

;; --- authorization-request-url ----------------------------------------

(check-equal?
 (authorization-request-url
  "https://id.example.com/authorize" "client-1" "https://rp.example/cb"
  #:state "s1" #:nonce "n1"
  #:code-verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
 (string-append
  "https://id.example.com/authorize?"
  "response_type=code&client_id=client-1&redirect_uri=https%3A%2F%2Frp.example%2Fcb"
  "&scope=openid&state=s1&nonce=n1"
  "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  "&code_challenge_method=S256"))

;; A query string already present joins with &.
(check-equal?
 (authorization-request-url
  "https://id.example.com/authorize?tenant=a" "c" "https://rp/cb")
 "https://id.example.com/authorize?tenant=a&response_type=code&client_id=c&redirect_uri=https%3A%2F%2Frp%2Fcb&scope=openid")

;; --- token endpoint ----------------------------------------------------

;; A stubbed poster that records the fields it received.
(define (make-poster status body
                     #:content-type [ct "application/json"])
  (define calls '())
  (define (post url fields [extra-headers '()])
    (set! calls (cons (list url fields extra-headers) calls))
    (values status (list (format "Content-Type: ~a" ct)) body))
  (values post (lambda () (reverse calls))))

(define good-token-json
  (string->bytes/utf-8
   (jsexpr->string
    (hasheq 'access_token "at-1"
            'token_type "Bearer"
            'expires_in 3600
            'id_token "header.payload.sig"
            'refresh_token "rt-1"))))

(define-values (post-good calls-good) (make-poster 200 good-token-json))
(define response
  (exchange-authorization-code
   "https://id.example.com/token" "the-code"
   "https://rp.example/cb" "client-1"
   "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
   #:post post-good))
(check-equal? (token-response-access-token response) "at-1")
(check-equal? (token-response-id-token response) "header.payload.sig")
(check-equal? (token-response-refresh-token response) "rt-1")
(check-equal? (token-response-expires-in response) 3600)
;; The request carried the verifier and the exact redirect_uri.
(define sent (first (calls-good)))
(check-equal? (first sent) "https://id.example.com/token")
(check-equal?
 (assoc 'code_verifier (second sent)) '(code_verifier . "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
(check-equal?
 (assoc 'redirect_uri (second sent)) '(redirect_uri . "https://rp.example/cb"))
(check-equal? (assoc 'grant_type (second sent)) '(grant_type . "authorization_code"))

;; expires_in arriving as a JSON string still reads.
(define-values (post-str _) (make-poster 200
  (string->bytes/utf-8 "{\"access_token\":\"a\",\"expires_in\":\"90\"}")))
(check-equal?
 (token-response-expires-in
  (exchange-authorization-code "https://t" "c" "https://r" "cl"
                               "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                               #:post post-str))
 90)

;; Non-200, wrong content type, missing access_token, non-JSON.
(define-values (post-500 _1) (make-poster 500 #"x"))
(check-exn exn:fail:oidc?
 (lambda ()
   (exchange-authorization-code "https://t" "c" "https://r" "cl"
                                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                                #:post post-500)))
(define-values (post-text _2) (make-poster 200 #"x" #:content-type "text/plain"))
(check-exn exn:fail:oidc?
 (lambda ()
   (exchange-authorization-code "https://t" "c" "https://r" "cl"
                                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                                #:post post-text)))
(define-values (post-missing _3) (make-poster 200 #"{}"))
(check-exn exn:fail:oidc?
 (lambda ()
   (exchange-authorization-code "https://t" "c" "https://r" "cl"
                                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                                #:post post-missing)))
(define-values (post-badjson _4) (make-poster 200 #"not json"))
(check-exn exn:fail:oidc?
 (lambda ()
   (exchange-authorization-code "https://t" "c" "https://r" "cl"
                                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                                #:post post-badjson)))

;; Refresh: grant_type and refresh_token fields, optional scope.
(define-values (post-refresh calls-refresh) (make-poster 200 good-token-json))
(check-pred
 token-response?
 (refresh-access-token "https://t" "rt-1" "client-1"
                       #:scope "openid profile"
                       #:post post-refresh))
(check-equal?
 (assoc 'grant_type (second (first (calls-refresh))))
 '(grant_type . "refresh_token"))
(check-equal?
 (assoc 'refresh_token (second (first (calls-refresh))))
 '(refresh_token . "rt-1"))
(check-equal?
 (assoc 'scope (second (first (calls-refresh))))
 '(scope . "openid profile"))
(check-exn exn:fail:contract?
 (lambda () (refresh-access-token "https://t" "" "client-1")))

;; --- ID-token validation ----------------------------------------------

(define hs-jwk
  (jose:jwk-parse
   "{\"kty\":\"oct\",\"kid\":\"k-hs\",
     \"k\":\"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow\"}"))
(define ed-jwk-str
  "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"k-ed\",
    \"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}")
(define ed-private
  (jose:make-ed25519-private-key
   (jose:base64url-decode
    "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")))
(define ed-jwk (jose:jwk-parse (string-replace ed-jwk-str " " "")))

(define now 1900000000)

(define (make-hs-token claims)
  (jose:jws-sign
   (string->bytes/utf-8 (jsexpr->string claims))
   (hasheq 'kid "k-hs" 'typ "JWT")
   (jose:jwk->key hs-jwk) #:alg 'HS256))

(define base-claims
  (hasheq 'iss "https://id.example.com"
          'aud "client-1"
          'sub "user-7"
          'exp (+ now 300)
          'iat (- now 10)
          'nonce "n1"))

;; Happy path under an explicitly widened allow-list.
(define claims-out
  (validate-id-token (make-hs-token base-claims)
                     "https://id.example.com" "client-1"
                     hs-jwk
                     #:algorithms '(HS256)
                     #:nonce "n1" #:now now))
(check-equal? (hash-ref claims-out 'sub) "user-7")

;; EdDSA path: signed by jose, verified through the OKP JWK with the
;; default allow-list (asymmetric defaults admit it).
(define ed-claims
  (hasheq 'iss "https://id.example.com"
          'aud "client-1"
          'sub "user-9"
          'exp (+ now 300)
          'iat (- now 10)))
(check-equal?
 (hash-ref
  (validate-id-token
   (jose:jws-sign
    (string->bytes/utf-8 (jsexpr->string ed-claims))
    (hasheq 'kid "k-ed" 'typ "JWT")
    ed-private #:alg 'EdDSA)
   "https://id.example.com" "client-1" ed-jwk #:now now)
  'sub)
 "user-9")

;; HS256 against the default (asymmetric-only) allow-list is refused.
(check-exn exn:fail:oidc?
 (lambda ()
   (validate-id-token (make-hs-token base-claims)
                      "https://id.example.com" "client-1" hs-jwk
                      #:now now)))

;; Per-rule negatives, each with its problem symbol.
(define (problem-of thunk)
  (with-handlers ([exn:fail:oidc?
                   (lambda (e) (exn:fail:oidc-problem e))])
    (thunk)
    'no-failure))

(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token (make-hs-token (hash-set base-claims 'iss "https://evil"))
                       "https://id.example.com" "client-1" hs-jwk
                       #:algorithms '(HS256) #:now now)))
 'issuer-mismatch)

(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token (make-hs-token (hash-set base-claims 'aud "other"))
                       "https://id.example.com" "client-1" hs-jwk
                       #:algorithms '(HS256) #:now now)))
 'audience-mismatch)

(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token (make-hs-token (hash-set base-claims 'exp (- now 600)))
                       "https://id.example.com" "client-1" hs-jwk
                       #:algorithms '(HS256) #:now now)))
 'token-expired)

;; Within the clock skew an exp of "now" still passes.
(check-not-false
 (validate-id-token (make-hs-token (hash-set base-claims 'exp now))
                    "https://id.example.com" "client-1" hs-jwk
                    #:algorithms '(HS256) #:now now))

(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token (make-hs-token (hash-set base-claims 'iat (+ now 600)))
                       "https://id.example.com" "client-1" hs-jwk
                       #:algorithms '(HS256) #:now now)))
 'iat-in-future)

(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token (make-hs-token base-claims)
                       "https://id.example.com" "client-1" hs-jwk
                       #:algorithms '(HS256) #:nonce "other" #:now now)))
 'nonce-mismatch)

;; Multiple audiences need azp naming this client.
(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token
     (make-hs-token (hash-set base-claims 'aud '("client-1" "client-2")))
     "https://id.example.com" "client-1" hs-jwk
     #:algorithms '(HS256) #:now now)))
 'azp-mismatch)
(check-not-false
 (validate-id-token
  (make-hs-token
   (hash-set (hash-set base-claims 'aud '("client-1" "client-2"))
             'azp "client-1"))
  "https://id.example.com" "client-1" hs-jwk
  #:algorithms '(HS256) #:now now))

;; A tampered payload fails at the signature step.
(check-equal?
 (problem-of
  (lambda ()
    ;; The valid token's payload segment is replaced while its
    ;; signature is kept, so only the signature check can catch it.
    (define parts
      (string-split (make-hs-token base-claims) "." #:trim? #f))
    (define forged
      (string-append
       (first parts) "."
       (jose:base64url-encode
        (string->bytes/utf-8
         (jsexpr->string (hash-set base-claims 'sub "attacker"))))
       "." (third parts)))
    (validate-id-token forged
                       "https://id.example.com" "client-1" hs-jwk
                       #:algorithms '(HS256) #:now now)))
 'bad-signature)

;; nbf beyond the skew window is fatal.
(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token
     (make-hs-token (hash-set base-claims 'nbf (+ now 600)))
     "https://id.example.com" "client-1" hs-jwk
     #:algorithms '(HS256) #:now now)))
 'token-not-yet-valid)

;; No key, no validation.
(check-equal?
 (problem-of
  (lambda ()
    (validate-id-token (make-hs-token base-claims)
                       "https://id.example.com" "client-1" #f
                       #:algorithms '(HS256) #:now now)))
 'missing-key)
