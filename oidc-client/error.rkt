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
;;   token-malformed  not a JWS with a JSON object payload
;;   unsupported-header  crit/b64 header parameters this client rejects
;;   alg-not-allowed  header alg is not in the caller's allow-list
;;   signature        signature does not verify under the selected key
;;   audience-mismatch aud does not contain the client id
;;   azp-mismatch     azp is present and differs from the client id
;;   expired          now is past exp (plus clock skew)
;;   not-yet-valid    nbf is in the future beyond clock skew
;;   issued-in-future iat is in the future beyond clock skew
;;   nonce-mismatch   nonce claim differs from the expected nonce
;;   missing-claim    a required claim is absent (detail: claim name)
;;   invalid-claim    a present claim has the wrong shape (detail: name)
;;   pkce-unsupported provider does not advertise S256 (detail: methods)
;;   authorization-response  redirect query is neither code nor error
;;   state-mismatch  redirect state differs from the request (detail: state)
;;   authorization-error     provider returned error on redirect (detail: code)
;;   token-endpoint-error    token endpoint returned an OAuth error (detail: code)
;;   invalid-token-response  token response lacks or misshapes a field (detail: name)
;;   unsupported-flow        provider lacks the endpoint a flow needs (detail: field)
;;   device-expired          device code expired before authorization
;;   loopback-timeout        no callback reached the loopback listener in time
;;   callback-request        the callback request was not a simple GET
(define oidc-problems
  '(http-status content-type too-large not-json timeout network
    not-object issuer-mismatch missing-field bad-field response-types
    jwks-empty unknown-kid ambiguous-kid
    token-malformed unsupported-header alg-not-allowed signature
    audience-mismatch azp-mismatch expired not-yet-valid issued-in-future
    nonce-mismatch missing-claim invalid-claim
    pkce-unsupported authorization-response state-mismatch authorization-error
    token-endpoint-error invalid-token-response unsupported-flow
    device-expired loopback-timeout callback-request))

(define (oidc-problem? v)
  (and (symbol? v) (memv v oidc-problems) #t))

(define oidc-problem/c
  (apply or/c oidc-problems))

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
      [(ambiguous-kid) (format "more than one key matches ~a" detail)]
      [(token-malformed) (format "token is not a well-formed JWS with a JSON payload: ~a" detail)]
      [(unsupported-header) "token header carries unsupported parameters (crit or b64)"]
      [(alg-not-allowed) (format "algorithm ~a is not in the allow-list" detail)]
      [(signature) (format "signature does not verify: ~a" detail)]
      [(audience-mismatch) (format "aud does not contain client id ~s" detail)]
      [(azp-mismatch) (format "azp ~s differs from the client id" detail)]
      [(expired) (format "token expired at ~a" detail)]
      [(not-yet-valid) (format "token not valid before ~a" detail)]
      [(issued-in-future) (format "token issued at ~a, in the future" detail)]
      [(nonce-mismatch) "nonce claim does not match the expected nonce"]
      [(missing-claim) (format "missing required claim ~a" detail)]
      [(invalid-claim) (format "claim ~a has an invalid value" detail)]
      [(pkce-unsupported) (format "provider does not support S256 code challenges: ~a" detail)]
      [(authorization-response) (format "authorization redirect carries neither code nor error: ~a" detail)]
      [(state-mismatch) (format "authorization redirect state ~s differs from the request" detail)]
      [(authorization-error) (format "authorization failed: ~a" (car detail))]
      [(token-endpoint-error) (format "token endpoint returned error ~a" (car detail))]
      [(invalid-token-response) (format "token response field ~a is missing or invalid" detail)]
      [(unsupported-flow) (format "provider metadata lacks ~a" detail)]
      [(device-expired) "device code expired before the user authorized"]
      [(loopback-timeout) (format "no authorization callback arrived within ~a seconds" detail)]
      [(callback-request) (format "callback request is not a simple GET: ~a" detail)]))
  (raise (make-exn:fail:oidc
          (format "~a: ~a" who description)
          (current-continuation-marks)
          problem
          detail)))

(provide oidc-problem? oidc-problems oidc-problem/c oidc-fail)
