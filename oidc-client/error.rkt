#lang racket/base

;; Structured failures shared by every oidc-client module: an
;; exn:fail carrying a problem symbol and a detail. The symbols are part
;; of the public contract and map onto keel error codes when that
;; integration lands.

(require racket/contract)

(provide
 (contract-out
  [exn:fail:oidc? (-> any/c boolean?)]
  [exn:fail:oidc-problem (-> exn:fail:oidc? oidc-problem/c)]
  [exn:fail:oidc-detail (-> exn:fail:oidc? any/c)]))

;; Problem symbols carried by exn:fail:oidc.
;;   http-status      response status other than 200
;;   content-type     media type other than application/json
;;   too-large        body above the document size cap
;;   not-json         body is not UTF-8 JSON
;;   timeout          the HTTP getter did not finish within the deadline
;;   network          the HTTP getter raised
;;   not-object       the document is not a JSON object
;;   issuer-mismatch  discovery document issuer differs from the request
;;   missing-field    a required field is absent
;;   bad-field        a present field has the wrong shape
;;   response-types   response_types_supported lacks "code"
;;   jwks-empty       the JWKS holds no key this package can use
;;   unknown-kid      no key matches the requested kid / algorithm
;;   ambiguous-kid    more than one key matches
(define oidc-problem/c
  (or/c 'http-status 'content-type 'too-large 'not-json 'timeout 'network
         'not-object 'issuer-mismatch 'missing-field 'bad-field 'response-types
         'jwks-empty 'unknown-kid 'ambiguous-kid))

(struct exn:fail:oidc exn:fail (problem detail)
  #:extra-constructor-name make-exn:fail:oidc
  #:transparent)

(define (oidc-fail who problem detail)
  (define description
    (case problem
      [(http-status) (format "HTTP status ~a" detail)]
      [(content-type) (format "Content-Type must be application/json, got ~s" detail)]
      [(too-large) (format "document exceeds ~a bytes" detail)]
      [(not-json) "body is not valid UTF-8 JSON"]
      [(timeout) (format "getter did not finish within ~a seconds" detail)]
      [(network) (format "network failure: ~a" detail)]
      [(not-object) "document is not a JSON object"]
      [(issuer-mismatch) (format "document issuer ~s does not match requested issuer" detail)]
      [(missing-field) (format "missing required field ~a" detail)]
      [(bad-field) (format "field ~a has an invalid value" detail)]
      [(response-types) "response_types_supported must include code"]
      [(jwks-empty) "no usable key in the JWKS"]
      [(unknown-kid) (format "no key matches ~a" detail)]
      [(ambiguous-kid) (format "more than one key matches ~a" detail)]))
  (raise (make-exn:fail:oidc
          (format "~a: ~a" who description)
          (current-continuation-marks)
          problem
          detail)))

(provide oidc-fail)
