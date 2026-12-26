#lang racket/base

;; Provider metadata discovery per OpenID Connect Discovery 1.0
;; sections 4.1-4.3 and RFC 8414 section 5. The well-known URL is derived
;; from the issuer, the document is fetched only through an explicit
;; call, and every field this client consumes is checked before use.
;;
;; Layering: discovery-url and parse-provider-metadata are pure;
;; fetch-discovery-document performs I/O through the shared transport
;; (http.rkt) and an injectable getter, so tests stay offline.
;;
;; JSON objects are jsexpr hashes keyed by symbol (string->jsexpr).
;;
;; Errors are exn:fail:oidc values (error.rkt) carrying a problem
;; symbol and a detail.

(require racket/contract net/url json
         "issuer.rkt" "error.rkt" "http.rkt")

(provide
 (contract-out
  [discovery-url (-> string? string?)]
  [fetch-discovery-document
   (->* (string?) (#:get http-getter/c #:timeout positive?) jsexpr?)]
  [parse-provider-metadata (-> jsexpr? string? provider-metadata?)]
  [discover-issuer (->* (string?) (#:get http-getter/c #:timeout positive?) provider-metadata?)]
  [provider-metadata? (-> any/c boolean?)]
  [provider-metadata-issuer (-> provider-metadata? string?)]
  [provider-metadata-authorization-endpoint (-> provider-metadata? string?)]
  [provider-metadata-token-endpoint (-> provider-metadata? string?)]
  [provider-metadata-jwks-uri (-> provider-metadata? string?)]
  [provider-metadata-userinfo-endpoint (-> provider-metadata? (or/c #f string?))]
  [provider-metadata-scopes-supported (-> provider-metadata? (or/c #f (listof string?)))]
  [provider-metadata-token-endpoint-auth-methods-supported
   (-> provider-metadata? (or/c #f (listof string?)))]
  [provider-metadata-raw (-> provider-metadata? hash?)]))

;; Validated subset of the provider metadata document. Endpoints may
;; live on hosts other than the issuer host (Google-style providers do
;; this); the issuer match is the only host binding.
(struct provider-metadata
  (issuer                      ; string, equal to the requested issuer
   authorization-endpoint      ; string
   token-endpoint              ; string
   jwks-uri                    ; string
   userinfo-endpoint           ; string or #f
   scopes-supported            ; (listof string) or #f
   token-endpoint-auth-methods-supported ; (listof string) or #f
   raw)                        ; the full parsed document
  #:transparent)

;; Discovery 1.0 section 4.1: for an issuer with a path component the
;; well-known path is inserted between the host and the path. The
;; issuer string is kept verbatim, so port, path and trailing slash
;; survive unchanged.
(define (discovery-url issuer)
  (check-issuer issuer)
  (define m (regexp-match #px"^((?i:https)://[^/?#]*)(.*)$" issuer))
  (string-append (cadr m) "/.well-known/openid-configuration" (caddr m)))

;; Discovery 1.0 section 4.3 required fields, plus token_endpoint, which
;; is required for this client because it only performs the
;; authorization-code flow.
(define (parse-provider-metadata doc issuer)
  (define who 'parse-provider-metadata)
  (check-issuer issuer)
  (unless (hash? doc)
    (oidc-fail who 'not-object #f))

  (define (required-string name)
    (define v (hash-ref doc name (lambda () 'absent)))
    (cond
      [(eq? v 'absent) (oidc-fail who 'missing-field name)]
      [(not (string? v)) (oidc-fail who 'bad-field name)]
      [else v]))

  (define (required-endpoint name)
    (define v (required-string name))
    (unless (valid-endpoint? v) (oidc-fail who 'bad-field name))
    v)

  ;; JSON null counts as absent for optional fields.
  (define (optional name)
    (define v (hash-ref doc name #f))
    (if (eq? v 'null) #f v))

  (define (optional-endpoint name)
    (define v (optional name))
    (cond
      [(not v) #f]
      [(or (not (string? v)) (not (valid-endpoint? v))) (oidc-fail who 'bad-field name)]
      [else v]))

  (define (optional-string-list name)
    (define v (optional name))
    (cond
      [(not v) #f]
      [(not (and (list? v) (andmap string? v))) (oidc-fail who 'bad-field name)]
      [else v]))

  ;; The issuer in the document must be identical to the issuer used to
  ;; build the well-known URL; no normalization is applied.
  (define document-issuer (required-string 'issuer))
  (unless (string=? document-issuer issuer)
    (oidc-fail who 'issuer-mismatch document-issuer))

  (define response-types (hash-ref doc 'response_types_supported (lambda () 'absent)))
  (cond
    [(eq? response-types 'absent) (oidc-fail who 'missing-field 'response_types_supported)]
    [(not (and (list? response-types) (andmap string? response-types)))
     (oidc-fail who 'bad-field 'response_types_supported)]
    [(not (member "code" response-types)) (oidc-fail who 'response-types #f)])

  (provider-metadata
   issuer
   (required-endpoint 'authorization_endpoint)
   (required-endpoint 'token_endpoint)
   (required-endpoint 'jwks_uri)
   (optional-endpoint 'userinfo_endpoint)
   (optional-string-list 'scopes_supported)
   (optional-string-list 'token_endpoint_auth_methods_supported)
   doc))

;; Fetches the discovery document for issuer and returns the parsed
;; JSON value. Transport checks only (http.rkt); field validation is
;; parse-provider-metadata.
(define (fetch-discovery-document issuer
                                  #:get [get http-get]
                                  #:timeout [timeout default-http-timeout])
  (fetch-json 'fetch-discovery-document (discovery-url issuer) get timeout))

;; Fetches and validates in one step; the network happens only here,
;; at the caller's explicit request.
(define (discover-issuer issuer
                         #:get [get http-get]
                         #:timeout [timeout default-http-timeout])
  (parse-provider-metadata
   (fetch-discovery-document issuer #:get get #:timeout timeout)
   issuer))
