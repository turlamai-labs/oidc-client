#lang racket/base

;; The authorization-code flow with PKCE (OAuth 2.0 RFC 6749 section 4.1,
;; OIDC Core 1.0 section 3.1, PKCE RFC 7636, native apps BCP 212): build
;; the authorization request, parse the redirect, exchange the code for
;; tokens and verify the ID token. State and nonce are generated unless
;; given; the transport is injectable so tests stay offline.
;;
;; Errors are exn:fail:oidc values (error.rkt).

(require racket/contract racket/random racket/string net/url net/uri-codec json
         jose/base64url
         "error.rkt" "http.rkt" "pkce.rkt" "token.rkt" "jwks.rkt" "discovery.rkt")

(provide
 (contract-out
  [authorization-request? (-> any/c boolean?)]
  [authorization-request-url (-> authorization-request? string?)]
  [authorization-request-state (-> authorization-request? string?)]
  [authorization-request-nonce (-> authorization-request? string?)]
  [authorization-request-pkce (-> authorization-request? pkce?)]
  [authorization-request-redirect-uri (-> authorization-request? string?)]
  [make-authorization-request
   (->* (provider-metadata? string? string?)
        (#:scope (listof string?) #:state string? #:nonce string?
         #:pkce pkce? #:extra-params (listof (cons/c string? string?)))
        authorization-request?)]
  [valid-redirect-uri? (-> any/c boolean?)]
  [authorization-code? (-> any/c boolean?)]
  [authorization-code-code (-> authorization-code? string?)]
  [authorization-code-state (-> authorization-code? (or/c #f string?))]
  [authorization-denied? (-> any/c boolean?)]
  [authorization-denied-error (-> authorization-denied? string?)]
  [authorization-denied-description (-> authorization-denied? (or/c #f string?))]
  [authorization-denied-uri (-> authorization-denied? (or/c #f string?))]
  [parse-authorization-response (-> string? (or/c authorization-code? authorization-denied?))]
  [complete-authorization
   (->* (authorization-request? (or/c authorization-code? authorization-denied?)
                                 provider-metadata? string? jwks-client?)
        (#:post http-postter/c #:timeout positive? #:now clock/c
         #:algorithms (listof symbol?))
        token-response?)]
  [exchange-code
   (->* (provider-metadata? string? string? pkce? string? jwks-client?)
        (#:nonce (or/c #f string?) #:post http-postter/c #:timeout positive?
         #:now clock/c #:algorithms (listof symbol?))
        token-response?)]
  [token-response? (-> any/c boolean?)]
  [token-response-access-token (-> token-response? string?)]
  [token-response-token-type (-> token-response? string?)]
  [token-response-expires-in (-> token-response? (or/c #f exact-integer?))]
  [token-response-refresh-token (-> token-response? (or/c #f string?))]
  [token-response-id-token (-> token-response? (or/c #f id-token?))]
  [token-response-raw (-> token-response? hash?)]
  [refresh-tokens
   (->* (provider-metadata? string? string? jwks-client?)
        (#:scope (or/c #f (listof string?)) #:post http-postter/c #:timeout positive?
         #:now clock/c #:algorithms (listof symbol?))
        token-response?)]))

;; RFC 6749 section 3.1.2.3 / BCP 212 section 7.3: https everywhere,
;; except the loopback redirect of a native app.
(define (valid-redirect-uri? v)
  (and (string? v)
       (let ([u (with-handlers ([exn:fail? (lambda (e) #f)]) (string->url v))])
         (and u
              (not (url-fragment u))
              (not (url-user u))
              (cond
                [(string-ci=? (url-scheme u) "https") (positive? (string-length (url-host u)))]
                [(string-ci=? (url-scheme u) "http")
                 (and (member (url-host u) '("127.0.0.1" "[::1]" "::1"))
                      (equal? (map path/param-path (url-path u)) '("")))]
                [else #f])))
       #t))

(struct authorization-request (url state nonce pkce redirect-uri scope)
  #:transparent
  #:guard
  (lambda (url state nonce pkce redirect-uri scope who)
    (unless (and (string? url) (positive? (string-length url)))
      (raise-arguments-error who "expected a non-empty authorization URL" "url" url))
    (unless (and (string? state) (positive? (string-length state)))
      (raise-arguments-error who "expected a non-empty state" "state" state))
    (unless (and (string? nonce) (positive? (string-length nonce)))
      (raise-arguments-error who "expected a non-empty nonce" "nonce" nonce))
    (unless (pkce? pkce)
      (raise-arguments-error who "expected a pkce" "pkce" pkce))
    (unless (valid-redirect-uri? redirect-uri)
      (raise-arguments-error who "expected an https or loopback redirect URI" "redirect-uri" redirect-uri))
    (unless (and (list? scope) (andmap string? scope) (member "openid" scope))
      (raise-arguments-error who "expected a scope list containing openid" "scope" scope))
    (values url state nonce pkce redirect-uri scope)))

(define (random-token)
  (base64url-encode (crypto-random-bytes 24)))

(define (make-authorization-request metadata client-id redirect-uri
                                    #:scope [scope '("openid")]
                                    #:state [state (random-token)]
                                    #:nonce [nonce (random-token)]
                                    #:pkce [pkce (make-pkce)]
                                    #:extra-params [extra-params '()])
  (define who 'make-authorization-request)
  (unless (and (list? extra-params)
               (andmap (lambda (p) (and (pair? p) (string? (car p)) (string? (cdr p)))) extra-params))
    (raise-arguments-error who "expected string pairs" "extra-params" extra-params))
  (define methods (hash-ref (provider-metadata-raw metadata) 'code_challenge_methods_supported #f))
  (when (and (list? methods) (not (member "S256" methods)))
    (oidc-fail who 'pkce-unsupported methods))
  (define params
    `(("response_type" . "code")
      ("client_id" . ,client-id)
      ("redirect_uri" . ,redirect-uri)
      ("scope" . ,(string-join scope " "))
      ("state" . ,state)
      ("nonce" . ,nonce)
      ("code_challenge" . ,(pkce-challenge pkce))
      ("code_challenge_method" . "S256")
      ,@extra-params))
  (define u (string->url (provider-metadata-authorization-endpoint metadata)))
  (authorization-request
   (url->string (struct-copy url u [query (append (url-query u)
                                                   (map (lambda (p) (cons (string->symbol (car p)) (cdr p))) params))]))
   state nonce pkce redirect-uri scope))

;; Redirect parsing: the raw query string with or without a leading "?".
(define (query->alist query)
  (define q (if (string-prefix? query "?") (substring query 1) query))
  (map (lambda (p) (cons (symbol->string (car p)) (cdr p)))
       (form-urlencoded->alist q)))

(struct authorization-code (code state) #:transparent)
(struct authorization-denied (error description uri) #:transparent)

(define (parse-authorization-response query)
  (define who 'parse-authorization-response)
  (define params (query->alist query))
  (define (ref name) (and (assoc name params) (cdr (assoc name params))))
  (define code (ref "code"))
  (define error (ref "error"))
  (define state (ref "state"))
  (cond
    [(and (not error) (and (string? code) (positive? (string-length code))))
     (authorization-code code state)]
    [(and (string? error) (positive? (string-length error)) (not code))
     (authorization-denied error (ref "error_description") (ref "error_uri"))]
    [else (oidc-fail who 'authorization-response (if (string? query) query ""))]))

;; Token endpoint: a 200 JSON body is a token response; a 4xx JSON body
;; carries the OAuth error (RFC 6749 section 5.2).
(define (oauth-error who doc)
  (oidc-fail who 'token-endpoint-error
             (list (hash-ref doc 'error "unknown") (hash-ref doc 'error_description #f))))

(struct token-response (access-token token-type expires-in refresh-token id-token raw)
  #:transparent)

(define (parse-token-response who issuer doc client-id keys nonce now algorithms
                             [require-id-token? #t])
  (define (string-field name [optional? #f])
    (define v (hash-ref doc name #f))
    (cond
      [(and (string? v) (positive? (string-length v))) v]
      [(and optional? (or (not v) (eq? v 'null))) #f]
      [else (oidc-fail who 'invalid-token-response name)]))
  (define access-token (string-field 'access_token))
  (define token-type (string-field 'token_type))
  (unless (string-ci=? token-type "Bearer")
    (oidc-fail who 'invalid-token-response 'token_type))
  (define expires-in
    (let ([v (hash-ref doc 'expires_in #f)])
      (cond
        [(or (not v) (eq? v 'null)) #f]
        [(and (exact-integer? v) (positive? v)) v]
        [else (oidc-fail who 'invalid-token-response 'expires_in)])))
  (define refresh-token (string-field 'refresh_token #t))
  (define id-token-string (string-field 'id_token (not require-id-token?)))
  (define id-token
    (and id-token-string
         (verify-id-token id-token-string issuer client-id keys
                         #:algorithms algorithms #:now now #:nonce nonce)))
  (token-response access-token token-type expires-in refresh-token id-token doc))

;; Shared with the device flow; not part of the public surface.
(provide parse-token-response)

;; RFC 6749 section 6: the refresh grant. The refreshed ID token (when
;; the provider sends one, Core 1.0 section 12.2) is verified like any
;; other; the caller compares its subject with the original session.
(define (refresh-tokens metadata client-id refresh-token keys
                        #:scope [scope #f]
                        #:post [post http-post]
                        #:timeout [timeout default-http-timeout]
                        #:now [now current-seconds]
                        #:algorithms [algorithms '(RS256)])
  (define who 'refresh-tokens)
  (unless (and (string? refresh-token) (positive? (string-length refresh-token)))
    (raise-arguments-error who "expected a non-empty refresh token" "refresh-token" refresh-token))
  (unless (or (not scope) (and (list? scope) (andmap string? scope)))
    (raise-arguments-error who "expected #f or a list of scope strings" "scope" scope))
  (define params
    `((grant_type . "refresh_token")
      (refresh_token . ,refresh-token)
      (client_id . ,client-id)
      ,@(if scope `((scope . ,(string-join scope " "))) '())))
  (define-values (status doc)
    (post-json who (provider-metadata-token-endpoint metadata)
               (string->bytes/utf-8 (alist->form-urlencoded params)) '() post timeout))
  (cond
    [(= status 200)
     (parse-token-response who (provider-metadata-issuer metadata) doc client-id keys #f now algorithms #f)]
    [(hash? doc) (oauth-error who doc)]
    [else (oidc-fail who 'http-status status)]))

(define (exchange-code metadata client-id code pkce redirect-uri keys
                       #:nonce [nonce #f]
                       #:post [post http-post]
                       #:timeout [timeout default-http-timeout]
                       #:now [now current-seconds]
                       #:algorithms [algorithms '(RS256)])
  (define who 'exchange-code)
  (define body
    (string->bytes/utf-8
     (alist->form-urlencoded
      `((grant_type . "authorization_code")
        (code . ,code)
        (redirect_uri . ,redirect-uri)
        (client_id . ,client-id)
        (code_verifier . ,(pkce-verifier pkce))))))
  (define-values (status doc)
    (post-json who (provider-metadata-token-endpoint metadata) body '() post timeout))
  (cond
    [(= status 200) (parse-token-response who (provider-metadata-issuer metadata) doc
                                           client-id keys nonce now algorithms)]
    [(hash? doc) (oauth-error who doc)]
    [else (oidc-fail who 'http-status status)]))

;; Runs the second half of the flow after the redirect arrived.
(define (complete-authorization request response metadata client-id keys
                               #:post [post http-post]
                               #:timeout [timeout default-http-timeout]
                               #:now [now current-seconds]
                               #:algorithms [algorithms '(RS256)])
  (define who 'complete-authorization)
  (when (authorization-denied? response)
    (oidc-fail who 'authorization-error
               (list (authorization-denied-error response)
                     (authorization-denied-description response)
                     (authorization-denied-uri response))))
  (unless (string=? (authorization-code-state response) (authorization-request-state request))
    (oidc-fail who 'state-mismatch (authorization-code-state response)))
  (exchange-code metadata client-id (authorization-code-code response)
                 (authorization-request-pkce request)
                 (authorization-request-redirect-uri request) keys
                 #:nonce (authorization-request-nonce request)
                 #:post post #:timeout timeout #:now now #:algorithms algorithms))
