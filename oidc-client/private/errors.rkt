#lang racket/base

;; Shared error type for oidc-client: exn:fail:oidc carries a problem
;; symbol (enumerated across all modules) and an arbitrary detail.
;; Each module documents the subset it raises.

(require racket/contract)

(provide
 (contract-out
  [exn:fail:oidc? (-> any/c boolean?)]
  [exn:fail:oidc-problem (-> exn:fail:oidc? oidc-problem/c)]
  [exn:fail:oidc-detail (-> exn:fail:oidc? any/c)]
  [oidc-problem/c contract?]
  [oidc-fail (-> symbol? symbol? any/c any)]))

;; Problem symbols across oidc-client:
;;   http-status content-type too-large not-json not-object
;;   issuer-mismatch missing-field bad-field response-types alg-none
;;   network timeout        (discovery + jwks transport)
;;   no-keys unknown-kid ambiguous-key bad-jwks   (jwks)
(define oidc-problem/c
  (or/c 'http-status 'content-type 'too-large 'not-json 'not-object
         'issuer-mismatch 'missing-field 'bad-field 'response-types 'alg-none
         'network 'timeout
         'no-keys 'unknown-kid 'ambiguous-key 'bad-jwks))

(struct exn:fail:oidc exn:fail (problem detail)
  #:extra-constructor-name make-exn:fail:oidc
  #:transparent)

(define (oidc-fail who problem detail)
  (raise
   (make-exn:fail:oidc
    (case problem
      [(http-status) (format "~a: HTTP status ~a" who detail)]
      [(content-type) (format "~a: Content-Type must be application/json, got ~s" who detail)]
      [(too-large) (format "~a: document exceeds ~a bytes" who detail)]
      [(not-json) (format "~a: body is not valid UTF-8 JSON" who)]
      [(not-object) (format "~a: document is not a JSON object" who)]
      [(issuer-mismatch) (format "~a: document issuer ~s does not match requested issuer" who detail)]
      [(missing-field) (format "~a: missing required field ~a" who detail)]
      [(bad-field) (format "~a: field ~a has an invalid value" who detail)]
      [(response-types) (format "~a: response_types_supported must include code" who)]
      [(alg-none) (format "~a: id_token_signing_alg_values_supported must not contain \"none\" (BCP 212)" who)]
      [(network) (format "~a: network failure: ~a" who detail)]
      [(timeout) (format "~a: timed out after ~a seconds" who detail)]
      [(no-keys) (format "~a: JWKS contains no usable keys" who)]
      [(unknown-kid) (format "~a: no key matches kid ~s after refresh" who detail)]
      [(ambiguous-key) (format "~a: token has no kid and the JWKS holds more than one key" who)]
      [(bad-jwks) (format "~a: document is not a valid JWKS (~a)" who detail)]
      [else (format "~a: ~a" who problem)])
    (current-continuation-marks)
    problem
    detail)))
