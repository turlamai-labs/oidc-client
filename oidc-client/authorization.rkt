#lang racket/base

;; Authorization-code flow with PKCE (RFC 6749 section 4.1, OIDC Core
;; section 3.1.2, RFC 7636): authorization-request-url builds the
;; redirect with response_type=code, state, nonce and an S256 code
;; challenge; exchange-authorization-code redeems the code at the
;; token endpoint with the verifier; refresh-access-token renews an
;; access token. Network access happens only through the injectable
;; getter/poster; nothing is fetched at module load. Callers own the
;; state/nonce comparison on the way back (compare state before
;; exchanging; the nonce is checked by validate-id-token).

(require racket/contract racket/string racket/random json
         "private/errors.rkt"
         "private/transport.rkt")

(require (prefix-in jose: jose))

(provide
 (contract-out
  [code-verifier? (-> any/c boolean?)]
  [make-code-verifier (-> code-verifier?)]
  [pkce-challenge (-> code-verifier? string?)]
  [authorization-request-url
   (->* (string? string? string?)
        (#:state string? #:nonce string? #:scope string?
         #:code-verifier code-verifier?)
        string?)]
  [token-response? (-> any/c boolean?)]
  [token-response-access-token (-> token-response? string?)]
  [token-response-id-token (-> token-response? (or/c string? #f))]
  [token-response-refresh-token (-> token-response? (or/c string? #f))]
  [token-response-expires-in (-> token-response? (or/c exact-positive-integer? #f))]
  [token-response-raw (-> token-response? hash?)]
  [exchange-authorization-code
   (->* (string? string? string? string? string?)
        (#:post http-poster/c #:timeout positive?
         #:extra-headers (listof string?))
        token-response?)]
  [refresh-access-token
   (->* (string? string? (or/c string? #f))
        (#:scope (or/c string? #f)
         #:post http-poster/c #:timeout positive?
         #:extra-headers (listof string?))
        token-response?)]))

;; RFC 7636 section 4.1: 43-128 characters from the unreserved set.
;; 32 random bytes base64url-encoded land at exactly 43.
(define (code-verifier? v)
  (and (string? v)
       (<= 43 (string-length v) 128)
       (for/and ([ch (in-string v)])
         (or (char<=? #\a ch #\z) (char<=? #\A ch #\Z)
             (char<=? #\0 ch #\9) (memv ch '(#\- #\. #\_ #\~))))))

(define (make-code-verifier)
  (jose:base64url-encode (crypto-random-bytes 32)))

;; RFC 7636 section 4.2: S256 = base64url(SHA-256(verifier), no pad).
(define (pkce-challenge verifier)
  (unless (code-verifier? verifier)
    (raise-argument-error 'pkce-challenge "code-verifier?" verifier))
  (jose:base64url-encode (jose:sha256 (string->bytes/utf-8 verifier))))

(define (form-encode alist)
  (string-join
   (for/list ([kv (in-list alist)])
     (format "~a=~a" (car kv) (uri-encode (format "~a" (cdr kv)))))
   "&"))

;; The token endpoint receives secrets in the POST body; encode every
;; byte outside the unreserved set the way RFC 6749 expects.
(define (uri-encode s)
  (define out (open-output-string))
  (for ([ch (in-string s)])
    (cond
      [(or (char<=? #\a ch #\z) (char<=? #\A ch #\Z)
           (char<=? #\0 ch #\9) (memv ch '(#\- #\. #\_ #\~)))
       (display ch out)]
      [else
       (for ([b (in-bytes (string->bytes/utf-8 (string ch)))])
         (fprintf out "%~a"
                  (let ([h (string-upcase (number->string b 16))])
                    (if (= 1 (string-length h)) (string-append "0" h) h))))]))
  (get-output-string out))

;; Builds the authorization endpoint URL. The authorization endpoint
;; comes from discovery; every caller-visible parameter is explicit so
;; the redirect is auditable before it is handed to a browser.
(define (authorization-request-url authorization-endpoint client-id
                                   redirect-uri
                                   #:state [state #f]
                                   #:nonce [nonce #f]
                                   #:scope [scope "openid"]
                                   #:code-verifier [verifier #f])
  (define who 'authorization-request-url)
  (define params
    `(("response_type" . "code")
      ("client_id" . ,client-id)
      ("redirect_uri" . ,redirect-uri)
      ("scope" . ,scope)
      ,@(if state `(("state" . ,state)) '())
      ,@(if nonce `(("nonce" . ,nonce)) '())
      ,@(if verifier
            `(("code_challenge" . ,(pkce-challenge verifier))
              ("code_challenge_method" . "S256"))
            '())))
  (define separator (if (string-contains? authorization-endpoint "?") "&" "?"))
  (string-append authorization-endpoint separator (form-encode params)))

(struct token-response (access-token id-token refresh-token expires-in raw))

;; Shared token-endpoint POST: 200 only, JSON media type, bounded
;; body; the response document must carry a string access_token
;; (OIDC Core section 3.1.3.3).
(define (post-token-request who endpoint fields
                            #:post [post http-post]
                            #:timeout [timeout default-http-timeout]
                            #:extra-headers [extra-headers '()])
  (define-values (status headers body)
    (call-with-deadline who timeout
      (lambda ()
        (with-handlers ([exn:fail?
                         (lambda (e) (oidc-fail who 'network (exn-message e)))])
          (post endpoint fields extra-headers)))))
  (unless (= status 200) (oidc-fail who 'http-status status))
  (define content-type (header-ref headers "Content-Type"))
  (define media-type
    (and content-type (string-trim (car (string-split content-type ";")))))
  (unless (and media-type (string-ci=? media-type "application/json"))
    (oidc-fail who 'content-type content-type))
  (when (> (bytes-length body) max-document-bytes)
    (oidc-fail who 'too-large (bytes-length body)))
  (define document
    (with-handlers ([exn:fail:read?
                     (lambda (e) (oidc-fail who 'bad-json (exn-message e)))])
      (string->jsexpr (bytes->string/utf-8 body) #:null 'null)))
  (unless (hash? document)
    (oidc-fail who 'bad-json "token response is not a JSON object"))
  (define access-token (hash-ref document 'access_token #f))
  (unless (and (string? access-token) (non-empty-string? access-token))
    (oidc-fail who 'missing-access-token #f))
  (define expires-in (hash-ref document 'expires_in #f))
  (token-response
   access-token
   (hash-ref document 'id_token #f)
   (hash-ref document 'refresh_token #f)
   (cond
     [(exact-positive-integer? expires-in) expires-in]
     [(and (string? expires-in)
           (string->number expires-in)
           (exact-positive-integer? (string->number expires-in)))
      (string->number expires-in)]
     [else #f])
   document))

;; RFC 6749 section 4.1.3 + RFC 7636 section 4.6: the code, the
;; original redirect_uri and the verifier go to the token endpoint.
;; Client authentication rides extra-headers (Basic) when the provider
;; requires it for the flow variant.
(define (exchange-authorization-code token-endpoint code redirect-uri
                                     client-id verifier
                                     #:post [post http-post]
                                     #:timeout [timeout default-http-timeout]
                                     #:extra-headers [extra-headers '()])
  (unless (code-verifier? verifier)
    (raise-argument-error
     'exchange-authorization-code "code-verifier?" verifier))
  (post-token-request
   'exchange-authorization-code token-endpoint
   `((grant_type . "authorization_code")
     (code . ,code)
     (redirect_uri . ,redirect-uri)
     (client_id . ,client-id)
     (code_verifier . ,verifier))
   #:post post #:timeout timeout #:extra-headers extra-headers))

;; RFC 6749 section 6. Refresh keeps the scope narrow: only narrowing
;; re-scopes are legal, so scope is passed through verbatim only when
;; the caller supplies it explicitly.
(define (refresh-access-token token-endpoint refresh-token client-id
                              #:scope [scope #f]
                              #:post [post http-post]
                              #:timeout [timeout default-http-timeout]
                              #:extra-headers [extra-headers '()])
  (unless (and (string? refresh-token) (non-empty-string? refresh-token))
    (raise-argument-error 'refresh-access-token "non-empty string?" refresh-token))
  (post-token-request
   'refresh-access-token token-endpoint
   `((grant_type . "refresh_token")
     (refresh_token . ,refresh-token)
     (client_id . ,client-id)
     ,@(if scope `((scope . ,scope)) '()))
   #:post post #:timeout timeout #:extra-headers extra-headers))
