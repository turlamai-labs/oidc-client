#lang racket/base

;; PKCE (RFC 7636) for the authorization-code flow: a random verifier of
;; 43 unreserved characters and its S256 challenge. Only S256 is
;; produced; "plain" is never used.

(require racket/contract racket/random racket/string
         jose/base64url jose/sha2
         "error.rkt")

(provide
 (contract-out
  [pkce? (-> any/c boolean?)]
  [make-pkce (->* () (#:random-bytes (-> exact-positive-integer? bytes?)) pkce?)]
  [pkce-verifier (-> pkce? string?)]
  [pkce-challenge (-> pkce? string?)]
  [valid-code-verifier? (-> any/c boolean?)]))

;; 32 random bytes become a 43-character base64url string, inside the
;; RFC 7636 section 4.1 range (43..128) without padding.
(define verifier-bytes 32)

(define valid-code-verifier?
  (let ([rx #px"^[A-Za-z0-9\\-._~]{43,128}$"])
    (lambda (v) (and (string? v) (regexp-match-exact? rx v) #t))))

(struct pkce (verifier challenge)
  #:transparent
  #:guard
  (lambda (verifier challenge who)
    (unless (valid-code-verifier? verifier)
      (raise-arguments-error who "expected a 43..128 character code verifier" "verifier" verifier))
    (unless (string? challenge)
      (raise-arguments-error who "expected a string challenge" "challenge" challenge))
    (values verifier challenge)))

(define (make-pkce #:random-bytes [random-bytes crypto-random-bytes])
  (define verifier (base64url-encode (random-bytes verifier-bytes)))
  (pkce verifier (base64url-encode (sha256 (string->bytes/utf-8 verifier)))))
