#lang racket/base

;; Provider metadata discovery per OpenID Connect Discovery 1.0
;; sections 4.1-4.3: well-known URL construction, document validation
;; (issuer match, required fields, endpoint shape) and the transport
;; checks of the explicit fetch. The HTTP getter is injected, so no
;; test touches the network.

(require rackunit racket/string json
         oidc-client)

(define issuer "https://id.example.com")
(define well-known "https://id.example.com/.well-known/openid-configuration")

;; A minimal valid document as a JSON string, with overrides per test.
(define (document-string #:issuer [document-issuer issuer] #:extra [extra ""])
  (string-append
   "{\"issuer\": " (jsexpr->string document-issuer)
   ", \"authorization_endpoint\": \"https://id.example.com/oauth/authorize\""
   ", \"token_endpoint\": \"https://id.example.com/oauth/token\""
   ", \"jwks_uri\": \"https://id.example.com/oauth/jwks\""
   ", \"response_types_supported\": [\"code\"]"
   ", \"scopes_supported\": [\"openid\", \"profile\"]"
   ", \"token_endpoint_auth_methods_supported\": [\"client_secret_basic\"]"
   ", \"claims_supported\": [\"sub\"]"
   extra "}"))

;; Parsed document; keyword arguments forward to document-string.
(define document
  (make-keyword-procedure
   (lambda (kws kw-args . args)
     (string->jsexpr (keyword-apply document-string kws kw-args args)))))

;; Parsed base document with one field replaced (or removed on 'remove).
(define (with-field field value)
  (define doc (document))
  (if (eq? value 'remove)
      (hash-remove doc field)
      (hash-set doc field value)))

;; A getter stub that records the URLs it was called with and replies
;; with canned status, header lines and body.
(define (make-getter #:status [status 200]
                     #:headers [headers '("Content-Type: application/json")]
                     #:body [body (document-string)])
  (define calls '())
  (define get
    (lambda (url)
      (set! calls (cons url calls))
      (values status headers
              (if (bytes? body) body (string->bytes/utf-8 body)))))
  (define called-urls (lambda () (reverse calls)))
  (values get called-urls))

;; Checks that thunk raises exn:fail:oidc with the expected problem (and
;; detail when given); returns the exception.
(define (check-oidc-failure thunk expected-problem [expected-detail 'any])
  (define e
    (with-handlers ([exn:fail:oidc? values])
      (thunk)
      (fail "expected exn:fail:oidc")))
  (check-pred exn:fail? e)
  (check-equal? (exn:fail:oidc-problem e) expected-problem)
  (unless (eq? expected-detail 'any)
    (check-equal? (exn:fail:oidc-detail e) expected-detail))
  e)

;; -- discovery-url ---------------------------------------------------------

(check-equal? (discovery-url issuer) well-known)
;; A trailing slash stays after the inserted path.
(check-equal? (discovery-url "https://id.example.com/")
              (string-append well-known "/"))
;; Path components move after the well-known path (section 4.1).
(check-equal? (discovery-url "https://example.com/tenants/a")
              "https://example.com/.well-known/openid-configuration/tenants/a")
(check-equal? (discovery-url "https://example.com:8443/idp")
              "https://example.com:8443/.well-known/openid-configuration/idp")
(check-exn exn:fail:contract?
           (lambda () (discovery-url "http://id.example.com")))

;; -- parse-provider-metadata: positives ------------------------------------

(define metadata (parse-provider-metadata (document) issuer))
(check-equal? (provider-metadata-issuer metadata) issuer)
(check-equal? (provider-metadata-authorization-endpoint metadata)
              "https://id.example.com/oauth/authorize")
(check-equal? (provider-metadata-token-endpoint metadata)
              "https://id.example.com/oauth/token")
(check-equal? (provider-metadata-jwks-uri metadata)
              "https://id.example.com/oauth/jwks")
(check-false (provider-metadata-userinfo-endpoint metadata))
(check-equal? (provider-metadata-scopes-supported metadata) '("openid" "profile"))
(check-equal? (provider-metadata-token-endpoint-auth-methods-supported metadata)
              '("client_secret_basic"))
;; Fields this slice does not model survive in raw for later slices.
(check-equal? (hash-ref (provider-metadata-raw metadata) 'claims_supported) '("sub"))

(define with-userinfo
  (parse-provider-metadata
   (document #:extra ", \"userinfo_endpoint\": \"https://id.example.com/oauth/userinfo\"")
   issuer))
(check-equal? (provider-metadata-userinfo-endpoint with-userinfo)
              "https://id.example.com/oauth/userinfo")

;; Optional fields may be JSON null or absent.
(define null-userinfo
  (parse-provider-metadata
   (document #:extra ", \"userinfo_endpoint\": null, \"scopes_supported\": null")
   issuer))
(check-false (provider-metadata-userinfo-endpoint null-userinfo))
(check-false (provider-metadata-scopes-supported null-userinfo))

;; Endpoints may sit on other hosts; only the issuer is host-bound.
;; Shape follows Google's published metadata.
(define google-like
  (string->jsexpr
   (string-append
    "{\"issuer\": \"https://accounts.example.com\""
    ", \"authorization_endpoint\": \"https://accounts.example.com/o/oauth2/v2/auth\""
    ", \"token_endpoint\": \"https://oauth2.example.com/token\""
    ", \"jwks_uri\": \"https://www.example.com/oauth2/v3/certs\""
    ", \"response_types_supported\": [\"code\", \"permission\"]}")))
(define google-metadata
  (parse-provider-metadata google-like "https://accounts.example.com"))
(check-equal? (provider-metadata-token-endpoint google-metadata)
              "https://oauth2.example.com/token")
(check-false (provider-metadata-scopes-supported google-metadata))

;; A query component is allowed on an endpoint (RFC 6749 section 3.1).
(check-equal?
 (provider-metadata-jwks-uri
  (parse-provider-metadata (with-field 'jwks_uri "https://id.example.com/j?k=1") issuer))
 "https://id.example.com/j?k=1")

;; -- parse-provider-metadata: negatives, one per rule ----------------------

;; Not a JSON object.
(check-oidc-failure (lambda () (parse-provider-metadata (string->jsexpr "[1]") issuer))
                    'not-object)

;; The issuer must match exactly: trailing slash, other host, other path.
(for ([document-issuer '("https://id.example.com/"
                        "https://evil.example.com"
                        "https://id.example.com/other")])
  (check-oidc-failure
   (lambda () (parse-provider-metadata (document #:issuer document-issuer) issuer))
   'issuer-mismatch document-issuer))

;; Missing required fields (token_endpoint is required for this client).
(for ([field '(issuer authorization_endpoint token_endpoint jwks_uri
               response_types_supported)])
  (check-oidc-failure (lambda () (parse-provider-metadata (with-field field 'remove) issuer))
                     'missing-field field))

;; Required string fields must be strings.
(for ([field '(issuer authorization_endpoint token_endpoint jwks_uri)])
  (check-oidc-failure (lambda () (parse-provider-metadata (with-field field 42) issuer))
                      'bad-field field))

;; Endpoint rules: https scheme, host present, no userinfo, no fragment.
(for ([bad '("http://id.example.com/a"
             "https://id.example.com/a#x"
             "https://user@id.example.com/a"
             "id.example.com/a"
             "https://")])
  (check-oidc-failure (lambda () (parse-provider-metadata (with-field 'jwks_uri bad) issuer))
                      'bad-field 'jwks_uri))

;; response_types_supported must be a list of strings that includes code.
(check-oidc-failure
 (lambda () (parse-provider-metadata (with-field 'response_types_supported "code") issuer))
 'bad-field 'response_types_supported)
(check-oidc-failure
 (lambda () (parse-provider-metadata (with-field 'response_types_supported '("code" 7)) issuer))
 'bad-field 'response_types_supported)
(check-oidc-failure
 (lambda () (parse-provider-metadata (with-field 'response_types_supported '("id_token")) issuer))
 'response-types)

;; Optional fields are validated when present.
(check-oidc-failure
 (lambda () (parse-provider-metadata (with-field 'userinfo_endpoint "http://id.example.com/u") issuer))
 'bad-field 'userinfo_endpoint)
(check-oidc-failure
 (lambda () (parse-provider-metadata (with-field 'scopes_supported "openid") issuer))
 'bad-field 'scopes_supported)
(check-oidc-failure
 (lambda () (parse-provider-metadata
             (with-field 'token_endpoint_auth_methods_supported '("none" 1)) issuer))
 'bad-field 'token_endpoint_auth_methods_supported)

;; An invalid requested issuer is a contract error, as in check-issuer.
(check-exn exn:fail:contract?
           (lambda () (parse-provider-metadata (document) "http://id.example.com")))

;; The error message names the rule and the offending issuer.
(define mismatch-error
  (check-oidc-failure
   (lambda () (parse-provider-metadata (document #:issuer "https://id.example.com/") issuer))
   'issuer-mismatch))
(check-regexp-match #rx"document issuer \"https://id.example.com/\" does not match"
                    (exn-message mismatch-error))

;; -- fetch-discovery-document -----------------------------------------------

;; The request goes to the well-known URL, exactly once.
(let ()
  (define-values (get called-urls) (make-getter))
  (check-equal? (fetch-discovery-document issuer #:get get) (document))
  (check-equal? (called-urls) (list well-known)))

;; Content-Type: parameters and case are ignored; anything else is rejected.
(let ()
  (define-values (get _) (make-getter #:headers '("Content-Type: application/json; charset=utf-8")))
  (check-equal? (fetch-discovery-document issuer #:get get) (document)))
(let ()
  (define-values (get _) (make-getter #:headers '("content-type: Application/JSON")))
  (check-equal? (fetch-discovery-document issuer #:get get) (document)))
(let ()
  (define-values (get _) (make-getter #:headers '("Content-Type: text/html")))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'content-type))
(let ()
  (define-values (get _) (make-getter #:headers '()))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'content-type))

;; Status: only 200 is accepted, and 3xx is not followed.
(let ()
  (define-values (get called-urls)
    (make-getter #:status 302 #:headers '("Location: https://evil.example.com/")))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'http-status 302)
  (check-equal? (called-urls) (list well-known)))
(let ()
  (define-values (get _) (make-getter #:status 404))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'http-status 404))

;; Body: UTF-8 JSON of at most max-discovery-document-bytes.
(let ()
  (define-values (get _) (make-getter #:body "<html>"))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'not-json))
(let ()
  (define-values (get _) (make-getter #:body #"\xff"))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'not-json))
(let ()
  (define-values (get _) (make-getter #:body (make-bytes (add1 (* 1024 1024)) 32)))
  (check-oidc-failure (lambda () (fetch-discovery-document issuer #:get get)) 'too-large))

;; The getter must finish within the deadline; a slow one is cut off.
(let ()
  (define slow-get
    (lambda (url)
      (sleep 10)
      (values 200 '("Content-Type: application/json") #"{}")))
  (define started (current-inexact-milliseconds))
  (check-oidc-failure
   (lambda () (fetch-discovery-document issuer #:get slow-get #:timeout 0.2))
   'timeout 0.2)
  (check-true (< (- (current-inexact-milliseconds) started) 5000)
              "a slow getter must not run to completion"))

;; -- discover-issuer -------------------------------------------------------

(let ()
  (define-values (get called-urls) (make-getter))
  (define d (discover-issuer issuer #:get get))
  (check-equal? (provider-metadata-issuer d) issuer)
  (check-equal? (provider-metadata-jwks-uri d) "https://id.example.com/oauth/jwks")
  (check-equal? (called-urls) (list well-known)))

;; The fetched document must name the issuer it was fetched for.
(let ()
  (define-values (get _)
    (make-getter #:body (document-string #:issuer "https://evil.example.com")))
  (check-oidc-failure (lambda () (discover-issuer issuer #:get get)) 'issuer-mismatch))

;; BCP 212: "none" in id_token_signing_alg_values_supported is rejected.
(let ()
  (check-oidc-failure
   (lambda ()
     (parse-provider-metadata
      (with-field 'id_token_signing_alg_values_supported '("RS256" "none"))
      issuer))
   'alg-none))

;; The accessor surfaces the advertised algorithms.
(let ()
  (define m
    (parse-provider-metadata
     (with-field 'id_token_signing_alg_values_supported '("RS256")) issuer))
  (check-equal? (provider-metadata-id-token-algorithms m) '("RS256")))
(let ()
  (define m
    (parse-provider-metadata
     (with-field 'id_token_signing_alg_values_supported 'remove) issuer))
  (check-false (provider-metadata-id-token-algorithms m)))
