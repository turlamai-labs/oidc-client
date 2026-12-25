#lang racket/base

;; Committed quickstart; CI runs this file verbatim. It never touches
;; the network: discovery is shown on a parsed document.

(require json jose keel net/url oidc-client oidc-client/keel)

(printf "family issuer valid: ~a\n" (valid-issuer? "https://id.jrtx.site"))
(printf "checked: ~a\n" (check-issuer "https://id.jrtx.site"))

(unless (valid-issuer? "https://id.jrtx.site")
  (error 'quickstart "family issuer should be valid"))
(when (valid-issuer? "http://id.jrtx.site")
  (error 'quickstart "plain http issuer must be rejected"))

(define issuer "https://id.jrtx.site")
(printf "discovery url: ~a\n" (discovery-url issuer))

(define metadata-document
  (string->jsexpr
   (string-append
    "{\"issuer\": \"https://id.jrtx.site\""
    ", \"authorization_endpoint\": \"https://id.jrtx.site/oauth/authorize\""
    ", \"token_endpoint\": \"https://id.jrtx.site/oauth/token\""
    ", \"jwks_uri\": \"https://id.jrtx.site/oauth/jwks\""
    ", \"response_types_supported\": [\"code\"]}")))
(define metadata (parse-provider-metadata metadata-document issuer))
(printf "authorization endpoint: ~a\n" (provider-metadata-authorization-endpoint metadata))
(unless (string=? (provider-metadata-jwks-uri metadata) "https://id.jrtx.site/oauth/jwks")
  (error 'quickstart "jwks_uri should be carried through"))

(with-handlers ([exn:fail:oidc?
                 (lambda (e)
                   (printf "mismatch rejected: ~a\n" (exn:fail:oidc-problem e))
                   (unless (eq? (exn:fail:oidc-problem e) 'issuer-mismatch)
                     (error 'quickstart "expected an issuer-mismatch problem")))])
  (parse-provider-metadata (hash-set metadata-document 'issuer "https://evil.example.com") issuer)
  (error 'quickstart "issuer mismatch should be rejected"))

;; JWKS: an injected getter keeps the quickstart offline; the cache is
;; refreshed on age and on an unknown kid.
(define keys-fetched 0)
(define jwks-getter
  (lambda (url)
    (set! keys-fetched (add1 keys-fetched))
    (values 200
            '("Content-Type: application/json")
            (string->bytes/utf-8
             "{\"keys\": [{\"kty\": \"RSA\", \"kid\": \"key-1\", \"alg\": \"RS256\", \"use\": \"sig\", \"n\": \"opaque-modulus-bytes\", \"e\": \"AQAB\"}]}"))))
(define keys (make-jwks-client (provider-metadata-jwks-uri metadata) #:get jwks-getter))
(printf "kid selected: ~a\n" (jwk-kid (jwks-client-key keys "key-1" #:alg "RS256")))
(printf "cached keys: ~a (~a fetch)\n" (length (jwks-client-keys keys)) keys-fetched)
(unless (= keys-fetched 1)
  (error 'quickstart "a fresh cache should not refetch"))

;; ID token: signed offline with jose against an oct key in the set.
;; The default allow-list is RS256; HS256 is only listed here because
;; the example owns the secret.
(define secret #"quickstart-secret")
(define now 1700000000)
(define client-id "client-1")
(define oct-jwks-getter
  (lambda (url)
    (values 200
            '("Content-Type: application/json")
            (string->bytes/utf-8
             (string-append
              "{\"keys\": [{\"kty\": \"oct\", \"kid\": \"oct-1\", \"alg\": \"HS256\","
              " \"use\": \"sig\", \"k\": \"" (base64url-encode secret) "\"}]}")))))
(define oct-keys (make-jwks-client "https://id.jrtx.site/oauth/jwks"
                                   #:get oct-jwks-getter #:now (lambda () now)))
(define id-token-string
  (jws-sign
   (string->bytes/utf-8
    (jsexpr->string (hasheq 'iss issuer 'sub "user-1" 'aud client-id
                            'exp (+ now 300) 'iat now 'nonce "n-1")))
   (hasheq 'kid "oct-1" 'typ "JWT")
   (make-hmac-key secret)
   #:alg 'HS256))
(define id-token
  (verify-id-token id-token-string issuer client-id oct-keys
                   #:algorithms '(HS256) #:now (lambda () now) #:nonce "n-1"))
(printf "id token subject: ~a\n" (id-token-subject id-token))
(unless (string=? (id-token-subject id-token) "user-1")
  (error 'quickstart "the subject should come back"))
(with-handlers ([exn:fail:oidc?
                 (lambda (e)
                   (printf "wrong nonce rejected: ~a\n" (exn:fail:oidc-problem e))
                   (unless (eq? (exn:fail:oidc-problem e) 'nonce-mismatch)
                     (error 'quickstart "expected a nonce-mismatch problem")))])
  (verify-id-token id-token-string issuer client-id oct-keys
                   #:algorithms '(HS256) #:now (lambda () now) #:nonce "other")
  (error 'quickstart "a wrong nonce should be rejected"))

;; Operation layers return keel values: each problem symbol maps onto an
;; err-<problem> code with problem/detail in the data map.
(define outcome
  (with-keel-errors
   (lambda () (verify-id-token id-token-string issuer client-id oct-keys
                               #:algorithms '(HS256) #:now (lambda () now) #:nonce "other"))))
(unless (and (app-error? outcome) (string=? (app-error-code outcome) "err-nonce-mismatch"))
  (error 'quickstart "a wrong nonce should come back as err-nonce-mismatch"))
(printf "keel error: ~a ~a\n" (app-error-code outcome) (hash-ref (app-error-data outcome) "problem"))
(unless (eq? (with-keel-errors (lambda () 'passed)) 'passed)
  (error 'quickstart "the boundary should pass a success value through"))

;; Code + PKCE: the request carries state, nonce and an S256 challenge.
;; The token endpoint is an injected poster, so the quickstart stays
;; offline; the response's ID token must carry the request's nonce.
;; Injected posters answer with a JSON content type, like a real
;; token endpoint.
(define json-headers '("Content-Type: application/json"))
(define request (make-authorization-request metadata client-id "https://app.example.com/cb"))
(unless (regexp-match? #px"code_challenge_method=S256" (authorization-request-url request))
  (error 'quickstart "the authorization URL should carry the S256 challenge"))
(printf "authorization url host: ~a\n" (url-host (string->url (authorization-request-url request))))

(define (token-response-document)
  (hasheq 'access_token "at-1" 'token_type "Bearer" 'expires_in 3600 'refresh_token "rt-1"
          'id_token (jws-sign
                     (string->bytes/utf-8
                      (jsexpr->string (hasheq 'iss issuer 'sub "user-1" 'aud client-id
                                               'exp (+ now 300) 'iat now 'nonce (authorization-request-nonce request))))
                     (hasheq 'kid "oct-1" 'typ "JWT")
                     (make-hmac-key secret)
                     #:alg 'HS256)))
(define code-poster
  (lambda (url body headers)
    (values 200 json-headers (string->bytes/utf-8 (jsexpr->string (token-response-document))))))
(define redirect (string-append "code=c-1&state=" (authorization-request-state request)))
(define tokens
  (complete-authorization request (parse-authorization-response redirect) metadata client-id oct-keys
                         #:post code-poster #:now (lambda () now) #:algorithms '(HS256)))
(printf "code flow subject: ~a (~a)\n" (id-token-subject (token-response-id-token tokens))
        (token-response-access-token tokens))
(unless (string=? (id-token-subject (token-response-id-token tokens)) "user-1")
  (error 'quickstart "the code flow should return the verified ID token"))
(with-handlers ([exn:fail:oidc?
                 (lambda (e)
                   (printf "state mismatch rejected: ~a\n" (exn:fail:oidc-problem e))
                   (unless (eq? (exn:fail:oidc-problem e) 'state-mismatch)
                     (error 'quickstart "expected a state-mismatch problem")))])
  (complete-authorization request (parse-authorization-response "code=c-1&state=other")
                         metadata client-id oct-keys
                         #:post code-poster #:now (lambda () now) #:algorithms '(HS256))
  (error 'quickstart "a foreign state should be rejected"))

;; Refresh grant (RFC 6749 section 6): no ID token required in the
;; answer; the access token comes back.
(define refreshed
  (refresh-tokens metadata client-id (token-response-refresh-token tokens) oct-keys
                  #:post (lambda (url body headers)
                           (values 200 json-headers
                                   (string->bytes/utf-8
                                    (jsexpr->string (hasheq 'access_token "at-2" 'token_type "Bearer" 'expires_in 3000)))))
                  #:now (lambda () now) #:algorithms '(HS256)))
(unless (and (string=? (token-response-access-token refreshed) "at-2")
             (not (token-response-id-token refreshed)))
  (error 'quickstart "the refresh grant should return the new access token"))
(printf "refreshed access token: ~a\n" (token-response-access-token refreshed))

;; Native apps: a loopback listener is a valid redirect and is
;; single-use (the flows test drives it with a real local client).
(define listener (make-loopback-listener))
(printf "loopback redirect: ~a (valid: ~a)\n" (loopback-listener-redirect-uri listener)
        (valid-redirect-uri? (loopback-listener-redirect-uri listener)))
(unless (valid-redirect-uri? (loopback-listener-redirect-uri listener))
  (error 'quickstart "a loopback redirect should be accepted"))
(loopback-listener-close! listener)

;; Device grant: pending answers are polled on the injected clock.
(define device-metadata
  (parse-provider-metadata
   (hash-set metadata-document 'device_authorization_endpoint "https://id.jrtx.site/oauth/device")
   issuer))
(define device-clock (box now))
(define (device-poster url body headers)
  (if (< (unbox device-clock) (+ now 5))
      (values 400 json-headers (string->bytes/utf-8 (jsexpr->string (hasheq 'error "authorization_pending"))))
      (values 200 json-headers (string->bytes/utf-8 (jsexpr->string (token-response-document))))))
(define grant (start-device-authorization device-metadata client-id
                                          #:post (lambda (url body headers)
                                                   (values 200 json-headers
                                                           (string->bytes/utf-8
                                                            (jsexpr->string
                                                             (hasheq 'device_code "dc-1" 'user_code "ABCD-EFGH"
                                                                     'verification_uri "https://id.jrtx.site/activate"
                                                                     'expires_in 600 'interval 5)))))
                                          #:now (lambda () now)))
(define device-tokens
  (poll-device-token device-metadata grant client-id oct-keys
                     #:post (lambda (url body headers)
                              (begin0 (device-poster url body headers)
                                      (set-box! device-clock (+ (unbox device-clock) 5))))
                     #:now (lambda () (unbox device-clock)) #:sleep void #:algorithms '(HS256)))
(unless (string=? (token-response-access-token device-tokens) "at-1")
  (error 'quickstart "the device grant should return the tokens"))
(printf "device user code: ~a, subject: ~a\n" (device-authorization-user-code grant)
        (id-token-subject (token-response-id-token device-tokens)))

(displayln "quickstart ok")
