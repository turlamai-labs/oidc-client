#lang racket/base

;; Provider metadata discovery per OpenID Connect Discovery 1.0
;; sections 4.1-4.3 and RFC 8414 section 5. The well-known URL is derived
;; from the issuer, the document is fetched only through an explicit
;; call, and every field this client consumes is checked before use.
;;
;; Layering: discovery-url and parse-provider-metadata are pure;
;; fetch-discovery-document is the only function that performs I/O, and
;; it does so through an injectable getter so tests stay offline.
;;
;; JSON objects are jsexpr hashes keyed by symbol (string->jsexpr).
;;
;; Errors are exn:fail:oidc values carrying a problem symbol and a
;; detail; the symbols are part of the public contract and map onto keel
;; error codes when that slice lands.

(require racket/contract racket/string racket/port net/url json
         "issuer.rkt"
         "private/transport.rkt"
         "private/errors.rkt")

(provide
 (contract-out
  [exn:fail:oidc? (-> any/c boolean?)]
  [exn:fail:oidc-problem (-> exn:fail:oidc? oidc-problem/c)]
  [exn:fail:oidc-detail (-> exn:fail:oidc? any/c)]
  [discovery-url (-> string? string?)]
  [fetch-discovery-document
   (->* (string?) (#:get discovery-getter/c #:timeout positive?) jsexpr?)]
  [parse-provider-metadata (-> jsexpr? string? provider-metadata?)]
  [discover-issuer (->* (string?) (#:get discovery-getter/c #:timeout positive?) provider-metadata?)]
  [provider-metadata? (-> any/c boolean?)]
  [provider-metadata-issuer (-> provider-metadata? string?)]
  [provider-metadata-authorization-endpoint (-> provider-metadata? string?)]
  [provider-metadata-token-endpoint (-> provider-metadata? string?)]
  [provider-metadata-jwks-uri (-> provider-metadata? string?)]
  [provider-metadata-userinfo-endpoint (-> provider-metadata? (or/c #f string?))]
  [provider-metadata-scopes-supported (-> provider-metadata? (or/c #f (listof string?)))]
  [provider-metadata-token-endpoint-auth-methods-supported
   (-> provider-metadata? (or/c #f (listof string?)))]
  [provider-metadata-id-token-algorithms
   (-> provider-metadata? (or/c #f (listof string?)))]
  [provider-metadata-raw (-> provider-metadata? hash?)]))

;; Problem symbols carried by exn:fail:oidc.
;;   http-status   response status other than 200
;;   content-type  media type other than application/json
;;   too-large     body above max-discovery-document-bytes
;;   not-json      body is not UTF-8 JSON
;;   not-object    document is not a JSON object
;;   issuer-mismatch  document issuer differs from the requested issuer
;;   missing-field a required field is absent
;;   bad-field     a present field has the wrong shape
;;   response-types  response_types_supported lacks "code"
;;   alg-none      id_token_signing_alg_values_supported advertises "none"
;;                 (BCP 212 section 2.1; never acceptable)
;;   network       the HTTP getter raised
;;   timeout       the HTTP getter did not finish within the deadline
(define discovery-problem/c
  (or/c 'http-status 'content-type 'too-large 'not-json 'not-object
         'issuer-mismatch 'missing-field 'bad-field 'response-types 'alg-none
         'network 'timeout))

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
   id-token-algorithms         ; (listof string) or #f, "none" rejected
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

;; Every endpoint this client talks to is an https URL with a host and
;; without userinfo or fragment (RFC 6749 section 3.1 lets endpoint URIs
;; carry a query component). Returns a problem symbol or #f.
(define (endpoint-problem s)
  (with-handlers ([exn:fail? (lambda (e) 'unparseable)])
    (define u (string->url s))
    (cond
      [(not (equal? (url-scheme u) "https")) 'scheme]
      [(url-user u) 'userinfo]
      [(or (not (url-host u)) (string=? (url-host u) "")) 'host]
      [(url-fragment u) 'fragment]
      [else #f])))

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
    (when (endpoint-problem v) (oidc-fail who 'bad-field name))
    v)

  ;; JSON null counts as absent for optional fields.
  (define (optional name)
    (define v (hash-ref doc name #f))
    (if (eq? v 'null) #f v))

  (define (optional-endpoint name)
    (define v (optional name))
    (cond
      [(not v) #f]
      [(or (not (string? v)) (endpoint-problem v)) (oidc-fail who 'bad-field name)]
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

  ;; BCP 212 (RFC 9700) section 2.1: "none" is never an acceptable
  ;; id_token signing algorithm, whether or not the client asked for it.
  (define id-token-algs
    (optional-string-list 'id_token_signing_alg_values_supported))
  (when (and id-token-algs (member "none" id-token-algs))
    (oidc-fail who 'alg-none 'id_token_signing_alg_values_supported))

  (provider-metadata
   issuer
   (required-endpoint 'authorization_endpoint)
   (required-endpoint 'token_endpoint)
   (required-endpoint 'jwks_uri)
   (optional-endpoint 'userinfo_endpoint)
   (optional-string-list 'scopes_supported)
   (optional-string-list 'token_endpoint_auth_methods_supported)
   id-token-algs
   doc))

;; The getter contract, default getter, deadline and size cap are
;; shared with the other network-facing modules; see
;; private/transport.rkt. The aliases keep discovery's public names.
(define discovery-getter/c http-getter/c)
(define max-discovery-document-bytes max-document-bytes)
(define default-discovery-timeout default-http-timeout)

;; Fetches the discovery document for issuer and returns the parsed
;; JSON value. Transport checks only; field validation is
;; parse-provider-metadata. The getter must finish within timeout
;; seconds, counted from the call.
(define (fetch-discovery-document issuer
                                  #:get [get http-get]
                                  #:timeout [timeout default-discovery-timeout])
  (define who 'fetch-discovery-document)
  (define url (discovery-url issuer))
  (define-values (status headers body)
    (call-with-deadline who timeout (lambda () (get url))))
  (unless (= status 200) (oidc-fail who 'http-status status))
  (define content-type (header-ref headers "Content-Type"))
  (define media-type (and content-type (string-trim (car (string-split content-type ";")))))
  (unless (and media-type (string-ci=? media-type "application/json"))
    (oidc-fail who 'content-type content-type))
  (when (> (bytes-length body) max-discovery-document-bytes)
    (oidc-fail who 'too-large (bytes-length body)))
  (with-handlers ([exn:fail? (lambda (e) (oidc-fail who 'not-json #f))])
    (string->jsexpr (bytes->string/utf-8 body))))

;; Fetches and validates in one step; the network happens only here,
;; at the caller's explicit request.
(define (discover-issuer issuer
                         #:get [get http-get]
                         #:timeout [timeout default-discovery-timeout])
  (parse-provider-metadata
   (fetch-discovery-document issuer #:get get #:timeout timeout)
   issuer))
