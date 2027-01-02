#lang racket/base

;; ID-token validation per OpenID Connect Core 1.0 section 3.1.3.7 and
;; the design charter: algorithm allow-list required, signature through
;; jose under a key chosen by kid, issuer/audience/azp binding, explicit
;; clock skew for exp/nbf/iat, nonce binding. Nothing here touches the
;; network: the JWKS client is consulted only (and may refetch on an
;; unknown kid, rate-limited as documented in jwks.rkt).

(require racket/contract racket/string json racket/math
         jose/jwk jose/jws
         "issuer.rkt" "error.rkt" "jwks.rkt")

(provide
 (contract-out
  [verify-id-token
   (->* (string? string? string? jwks-client?)
        (#:algorithms (non-empty-listof symbol?)
         #:clock-skew-seconds exact-nonnegative-integer?
         #:now (-> exact-integer?)
         #:nonce (or/c string? #f))
        id-token?)]
  [id-token? (-> any/c boolean?)]
  [id-token-issuer (-> id-token? string?)]
  [id-token-subject (-> id-token? string?)]
  [id-token-audience (-> id-token? (listof string?))]
  [id-token-expires-at (-> id-token? exact-integer?)]
  [id-token-issued-at (-> id-token? (or/c #f exact-integer?))]
  [id-token-not-before (-> id-token? (or/c #f exact-integer?))]
  [id-token-authorized-party (-> id-token? (or/c #f string?))]
  [id-token-nonce (-> id-token? (or/c #f string?))]
  [id-token-header (-> id-token? hash?)]
  [id-token-claims (-> id-token? hash?)]))

(struct id-token
  (issuer subject audience expires-at issued-at not-before authorized-party
          nonce header claims)
  #:transparent)

(define default-clock-skew-seconds 60)

;; Maps jose's verification failures onto this package's problems.
(define (jws-failure who e)
  (define reason (exn:fail:jws-reason e))
  (define problem
    (case reason
      [(structure encoding header) 'token-malformed]
      [(alg-none alg-not-allowed unsupported-alg) 'alg-not-allowed]
      [(unsupported-crit) 'unsupported-header]
      [(signature-mismatch key-type-mismatch signature-length
                            signature-out-of-range key-too-small) 'signature]
      [else 'token-malformed]))
  (oidc-fail who problem reason))

;; Parses the token and checks the protected header against the
;; allow-list before any key is looked up, so an algorithm never seen in
;; the allow-list cannot steer key selection.
(define (parse-and-check-alg who token algorithms)
  (with-handlers ([exn:fail:jws? (lambda (e) (jws-failure who e))])
    (define j (jws-parse token))
    (define header (jws-header-jsexpr j))
    (define alg (hash-ref header 'alg #f))
    (define crit (hash-ref header 'crit #f))
    (when (and crit (pair? crit))
      (oidc-fail who 'unsupported-header #f))
    (when (and (hash-has-key? header 'b64) (not (eq? (hash-ref header 'b64) #t)))
      (oidc-fail who 'unsupported-header #f))
    (unless (string? alg)
      (oidc-fail who 'token-malformed "header carries no string alg"))
    (define alg-sym (string->symbol alg))
    ;; "none" is refused even when a caller lists it.
    (when (eq? alg-sym 'none)
      (oidc-fail who 'alg-not-allowed "none"))
    (unless (memq alg-sym algorithms)
      (oidc-fail who 'alg-not-allowed alg))
    (values j header alg)))

(define (verify-id-token token issuer client-id keys
                        #:algorithms [algorithms '(RS256)]
                        #:clock-skew-seconds [clock-skew-seconds default-clock-skew-seconds]
                        #:now [now current-seconds]
                        #:nonce [nonce #f])
  (define who 'verify-id-token)
  (check-issuer issuer)
  (define-values (parsed header alg)
    (parse-and-check-alg who token algorithms))
  ;; Key selection: by kid when the header has one, otherwise the alg
  ;; must single out a key.
  (define kid (hash-ref header 'kid #f))
  (define key (jwk->verification-key (jwks-client-key keys kid #:alg alg)))
  (define verified
    (with-handlers ([exn:fail:jws? (lambda (e) (jws-failure who e))])
      (jws-verify token key #:algorithms algorithms)))
  (define claims
    (with-handlers ([exn:fail:read? (lambda (e) (oidc-fail who 'token-malformed "payload is not JSON"))])
      (string->jsexpr (bytes->string/utf-8 (jws-payload verified)))))
  (unless (hash? claims)
    (oidc-fail who 'token-malformed "payload is not a JSON object"))

  ;; Issuer binding.
  (define token-issuer (hash-ref claims 'iss #f))
  (unless (string? token-issuer) (oidc-fail who 'missing-claim 'iss))
  (unless (string=? token-issuer issuer)
    (oidc-fail who 'issuer-mismatch token-issuer))

  ;; Audience and authorized party (Core 1.0 sections 3.1.3.7 items
  ;; 3 and 4).
  (define aud (hash-ref claims 'aud #f))
  (define audiences
    (cond
      [(string? aud) (list aud)]
      [(and (list? aud) (pair? aud) (andmap string? aud)) aud]
      [else (oidc-fail who (if aud 'invalid-claim 'missing-claim) 'aud)]))
  (unless (member client-id audiences)
    (oidc-fail who 'audience-mismatch client-id))
  (define azp (hash-ref claims 'azp #f))
  (cond
    [(eq? azp 'null) (set! azp #f)]
    [(not azp) (void)]
    [(not (string? azp)) (oidc-fail who 'invalid-claim 'azp)]
    [(not (string=? azp client-id)) (oidc-fail who 'azp-mismatch azp)])
  (when (and (not azp) (> (length audiences) 1))
    (oidc-fail who 'missing-claim 'azp))

  ;; Time claims with explicit clock skew. NumericDate values are
  ;; numbers; a fractional one is floored.
  (define now-seconds (now))
  (define (numeric-claim name required?)
    (define v (hash-ref claims name #f))
    (cond
      [(or (not v) (eq? v 'null))
       (when required? (oidc-fail who 'missing-claim name))
       #f]
      [(not (real? v)) (oidc-fail who 'invalid-claim name)]
      [else (exact-floor v)]))
  (define exp (numeric-claim 'exp #t))
  (define iat (numeric-claim 'iat #f))
  (define nbf (numeric-claim 'nbf #f))
  (when (>= now-seconds (+ exp clock-skew-seconds))
    (oidc-fail who 'expired exp))
  (when (and nbf (> nbf (+ now-seconds clock-skew-seconds)))
    (oidc-fail who 'not-yet-valid nbf))
  (when (and iat (> iat (+ now-seconds clock-skew-seconds)))
    (oidc-fail who 'issued-in-future iat))

  ;; Subject and nonce.
  (define sub (hash-ref claims 'sub #f))
  (unless (and (string? sub) (positive? (string-length sub)))
    (oidc-fail who (if sub 'invalid-claim 'missing-claim) 'sub))
  (define token-nonce (hash-ref claims 'nonce #f))
  (cond
    [(eq? token-nonce 'null) (set! token-nonce #f)]
    [(and token-nonce (not (string? token-nonce))) (oidc-fail who 'invalid-claim 'nonce)])
  (when (and nonce (not (equal? token-nonce nonce)))
    (oidc-fail who 'nonce-mismatch #f))

  (id-token token-issuer sub audiences exp iat nbf azp token-nonce header claims))
