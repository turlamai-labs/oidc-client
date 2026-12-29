#lang racket/base

;; ID-token validation (OIDC Core section 3.1.3.7 for the
;; authorization-code flow): jose verifies the JWS signature against a
;; caller-provided key (usually resolved from a jwks-cache by kid),
;; then the claim rules run — exact issuer match, audience contains
;; the client_id (with azp discipline when multiple audiences are
;; present), exp/iat windows with an explicit clock-skew allowance,
;; and the nonce binding when the caller issued one. Failures are
;; exn:fail:oidc with a problem symbol per rule; the claims hash is
;; the return value.

(require racket/contract json
         "private/errors.rkt")

(require (prefix-in jose: jose))

(provide
 (contract-out
  [validate-id-token
   (->* (string? string? string? (or/c jose:jwk? #f))
        (#:algorithms (non-empty-listof symbol?)
         #:nonce (or/c string? #f)
         #:now exact-nonnegative-integer?
         #:clock-skew exact-nonnegative-integer?)
        hash?)]))

;; Default allow-list: asymmetric algorithms only. HS* would make the
;; client an implicit authority over token issuance (the mixing
;; attack RFC 8725 section 3.5 warns about) and must be an explicit,
;; deliberate choice.
(define default-algorithms '(RS256 RS384 RS512 EdDSA))

(define (claim-ref claims name)
  (hash-ref claims (string->symbol name) #f))

(define (validate-id-token token expected-issuer client-id key
                           #:algorithms [allowed default-algorithms]
                           #:nonce [expected-nonce #f]
                           #:now [now (current-seconds)]
                           #:clock-skew [skew 120])
  (define who 'validate-id-token)
  (unless (string? token)
    (raise-argument-error 'validate-id-token "string?" token))
  ;; Signature first: without it, claims are attacker text.
  (unless key
    (oidc-fail who 'missing-key #f))
  (define verified
    (with-handlers
        ([jose:exn:fail:jws?
          (lambda (e)
            (oidc-fail who 'bad-signature
                       (symbol->string (jose:exn:fail:jws-reason e))))])
      (jose:jws-verify token
                       (jose:jwk->verification-key key)
                       #:algorithms allowed)))
  (define claims
    (with-handlers ([exn:fail:read?
                     (lambda (e) (oidc-fail who 'bad-payload #f))])
      (string->jsexpr
       (bytes->string/utf-8 (jose:jws-payload verified)) #:null 'null)))
  (unless (hash? claims) (oidc-fail who 'bad-payload #f))
  ;; iss: exact string match (OIDC Core 3.1.3.7 step 2).
  (define iss (claim-ref claims "iss"))
  (unless (and (string? iss) (string=? iss expected-issuer))
    (oidc-fail who 'issuer-mismatch iss))
  ;; aud: client_id present; multiple audiences require azp naming us.
  (define aud (claim-ref claims "aud"))
  (define auds
    (cond
      [(string? aud) (list aud)]
      [(and (list? aud) (andmap string? aud)) aud]
      [else '()]))
  (cond
    [(not (member client-id auds))
     (oidc-fail who 'audience-mismatch aud)]
    [(and (list? aud) (> (length aud) 1))
     (define azp (claim-ref claims "azp"))
     (unless (and (string? azp) (string=? azp client-id))
       (oidc-fail who 'azp-mismatch azp))])
  ;; exp: tokens age out even with skew.
  (define exp (claim-ref claims "exp"))
  (unless (and (real? exp) (> (+ exp skew) now))
    (oidc-fail who 'token-expired exp))
  ;; iat: reject far-future issuance (clock-rollback games).
  (define iat (claim-ref claims "iat"))
  (when (and (real? iat) (> iat (+ now skew)))
    (oidc-fail who 'iat-in-future iat))
  ;; nbf when present: tokens dated more than skew into the future
  ;; are not yet valid.
  (define nbf (claim-ref claims "nbf"))
  (when (and (real? nbf) (> nbf (+ now skew)))
    (oidc-fail who 'token-not-yet-valid nbf))
  ;; nonce binding when the caller issued one (3.1.3.7 step 11).
  (when expected-nonce
    (define nonce (claim-ref claims "nonce"))
    (unless (and (string? nonce) (string=? nonce expected-nonce))
      (oidc-fail who 'nonce-mismatch nonce)))
  claims)
