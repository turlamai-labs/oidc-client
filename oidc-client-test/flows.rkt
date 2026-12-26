#lang racket/base

;; Flows offline: PKCE vectors, the authorization request, redirect
;; parsing, the code exchange with an injectable poster, state and
;; nonce binding, the device grant polling loop and the loopback
;; listener driven by a real local TCP client.

(require rackunit racket/string racket/list racket/tcp racket/match racket/port json net/url net/uri-codec
         jose jose/sha2
         oidc-client)

(define now 1700000000)
(define issuer "https://id.example.com")
(define client-id "client-1")
(define secret #"family-secret")
(define redirect-uri "https://app.example.com/callback")

(define (metadata #:extra [extra (hasheq)])
  (define doc
    (hash-merge
     (hasheq 'issuer issuer
             'authorization_endpoint "https://id.example.com/oauth/authorize"
             'token_endpoint "https://id.example.com/oauth/token"
             'jwks_uri "https://id.example.com/oauth/jwks"
             'response_types_supported '("code")
             'code_challenge_methods_supported '("S256" "plain"))
     extra))
  (parse-provider-metadata doc issuer))

;; string->jsexpr produces symbol-keyed hashes; merge with override.
(define (hash-merge base extra) (for/fold ([h base]) ([k (in-hash-keys extra)]) (hash-set h k (hash-ref extra k))))

(define (oct-key #:kid [kid "k1"])
  (string-append "{\"kty\": \"oct\", \"kid\": \"" kid "\", \"alg\": \"HS256\", \"use\": \"sig\""
                 ", \"k\": \"" (base64url-encode secret) "\"}"))
(define keys
  (make-jwks-client "https://id.example.com/oauth/jwks"
                    #:get (lambda (url)
                            (values 200 '("Content-Type: application/json")
                                    (string->bytes/utf-8 (string-append "{\"keys\": [" (oct-key) "]}"))))
                    #:now (lambda () now)))

(define (id-token #:nonce [nonce "n-1"])
  (jws-sign (string->bytes/utf-8
             (jsexpr->string (hasheq 'iss issuer 'sub "user-1" 'aud client-id
                                     'exp (+ now 300) 'iat now 'nonce nonce)))
            (hasheq 'kid "k1" 'typ "JWT") (make-hmac-key secret) #:alg 'HS256))

(define (json-response doc)
  (values 200 '("Content-Type: application/json") (string->bytes/utf-8 (jsexpr->string doc))))

(define (token-doc #:nonce [nonce "n-1"])
  (hasheq 'access_token "at-1" 'token_type "Bearer" 'expires_in 3600
          'refresh_token "rt-1" 'id_token (id-token #:nonce nonce)))

;; A poster that records requests and replies from a script; each
;; script entry is (status doc) or (thunk).
(define (make-poster script)
  (define requests '())
  (define remaining script)
  (values
   (lambda (url body headers)
     (set! requests (append requests (list (cons url (list body headers)))))
     (define entry (if (null? remaining) (error "poster script exhausted") (car remaining)))
     (when (pair? remaining) (set! remaining (cdr remaining)))
     (define r (if (procedure? entry) (entry) entry))
     (match-define (list status doc) r)
     (if doc
         (values status '("Content-Type: application/json") (string->bytes/utf-8 (jsexpr->string doc)))
         (values status '("Content-Type: text/plain") #"nope")))
   (lambda () requests)))

;; -- PKCE
;; -------------------------------------------------------------------------

(define p (make-pkce))
(check-pred valid-code-verifier? (pkce-verifier p))
(check-equal? (string-length (pkce-verifier p)) 43)
(check-equal? (pkce-challenge p)
              (base64url-encode (sha256 (string->bytes/utf-8 (pkce-verifier p)))))
;; RFC 7636 appendix B: the challenge formula reproduces the vector.
(check-equal? (base64url-encode (sha256 (string->bytes/utf-8 "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")))
              "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
(check-exn exn:fail:contract? (lambda () (make-pkce #:random-bytes (lambda (n) (bytes 65 43)))))
(check-false (valid-code-verifier? "too-short"))
(check-false (valid-code-verifier? "has+invalid?chars-has+invalid?chars-has+inva"))

;; -- authorization request ---------------------------------------------------


(define req (make-authorization-request (metadata) client-id redirect-uri))
(define u (string->url (authorization-request-url req)))
(define q (for/hash ([p (in-list (url-query u))]) (values (symbol->string (car p)) (cdr p))))
(check-equal? (hash-ref q "response_type") "code")
(check-equal? (hash-ref q "client_id") client-id)
(check-equal? (hash-ref q "redirect_uri") redirect-uri)
(check-equal? (hash-ref q "scope") "openid")
(check-equal? (hash-ref q "code_challenge") (pkce-challenge (authorization-request-pkce req)))
(check-equal? (hash-ref q "code_challenge_method") "S256")
(check-equal? (hash-ref q "state") (authorization-request-state req))
(check-equal? (hash-ref q "nonce") (authorization-request-nonce req))
;; Extra parameters survive; a provider without S256 is refused.
(define req2 (make-authorization-request (metadata) client-id redirect-uri
                                         #:scope '("openid" "profile")
                                         #:extra-params '(("login_hint" . "user@example.com"))))
(check-equal? (hash-ref (for/hash ([p (in-list (url-query (string->url (authorization-request-url req2))))])
                          (values (symbol->string (car p)) (cdr p)))
                        "login_hint")
              "user@example.com")
(check-equal? (hash-ref (for/hash ([p (in-list (url-query (string->url (authorization-request-url req2))))])
                          (values (symbol->string (car p)) (cdr p)))
                        "scope")
              "openid profile")
(define no-s256
  (with-handlers ([exn:fail:oidc? values])
    (make-authorization-request (metadata #:extra (hasheq 'code_challenge_methods_supported '("plain")))
                                client-id redirect-uri)))
(check-equal? (exn:fail:oidc-problem no-s256) 'pkce-unsupported)
(check-equal? (exn:fail:oidc-detail no-s256) '("plain"))
;; Redirect URIs: https, or loopback; never http elsewhere.
(check-pred valid-redirect-uri? "https://app.example.com/cb")
(check-pred valid-redirect-uri? "http://127.0.0.1:49152/")
(check-pred valid-redirect-uri? "http://[::1]:49152/")
(check-false (valid-redirect-uri? "http://app.example.com/cb"))
(check-false (valid-redirect-uri? "https://app.example.com/cb#frag"))
(check-false (valid-redirect-uri? "custom-scheme:/cb"))
(check-exn exn:fail:contract?
           (lambda () (make-authorization-request (metadata) client-id "http://app.example.com/cb")))
(check-exn exn:fail:contract?
           (lambda () (make-authorization-request (metadata) client-id redirect-uri #:scope '("profile"))))

;; -- redirect parsing --------------------------------------------------------


(let ([c (parse-authorization-response "?code=abc&state=s-1")])
  (check-pred authorization-code? c)
  (check-equal? (authorization-code-code c) "abc")
  (check-equal? (authorization-code-state c) "s-1"))
(let ([d (parse-authorization-response "error=access_denied&error_description=nope&error_uri=https://x")])
  (check-pred authorization-denied? d)
  (check-equal? (authorization-denied-error d) "access_denied")
  (check-equal? (authorization-denied-description d) "nope")
  (check-equal? (authorization-denied-uri d) "https://x"))
(define (problem thunk)
  (with-handlers ([exn:fail:oidc? (lambda (e) (exn:fail:oidc-problem e))]) (thunk) 'no-error))
(check-equal? (problem (lambda () (parse-authorization-response "state=s-1"))) 'authorization-response)
(check-equal? (problem (lambda () (parse-authorization-response ""))) 'authorization-response)
(check-equal? (problem (lambda () (parse-authorization-response "code=abc&error=denied"))) 'authorization-response)

;; -- code exchange ------------------------------------------------------------


(define nonce (authorization-request-nonce req))
(define-values (post-ok requests-ok) (make-poster `((200 ,(token-doc #:nonce nonce)))))
(define tokens
  (complete-authorization req (parse-authorization-response
                               (string-append "code=abc&state=" (authorization-request-state req)))
                          (metadata) client-id keys
                          #:post post-ok #:now (lambda () now) #:algorithms '(HS256)))
(check-equal? (token-response-access-token tokens) "at-1")
(check-equal? (token-response-token-type tokens) "Bearer")
(check-equal? (token-response-expires-in tokens) 3600)
(check-equal? (token-response-refresh-token tokens) "rt-1")
(check-equal? (id-token-subject (token-response-id-token tokens)) "user-1")
(check-equal? (id-token-nonce (token-response-id-token tokens)) nonce)
;; The request carried the verifier and the redirect URI.
(define sent (car (requests-ok)))
(check-equal? (car sent) "https://id.example.com/oauth/token")
(define body (bytes->string/utf-8 (cadr sent)))
(check-true (string-contains? body "grant_type=authorization_code"))
(check-true (string-contains? body "code=abc"))
(check-true (string-contains? body (string-append "code_verifier=" (pkce-verifier (authorization-request-pkce req)))))
(check-true (string-contains? body "redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"))

;; State binding.
(define-values (post-unused _r1) (make-poster '()))
(check-equal? (problem (lambda ()
                         (complete-authorization req (parse-authorization-response "code=abc&state=other")
                                                (metadata) client-id keys #:post post-unused #:now (lambda () now)
                                                #:algorithms '(HS256))))
              'state-mismatch)
;; A denied redirect is reported as the provider's error.
(define denied (with-handlers ([exn:fail:oidc? values])
                 (complete-authorization req (parse-authorization-response "error=access_denied")
                                        (metadata) client-id keys #:post post-unused #:now (lambda () now)
                                        #:algorithms '(HS256))))
(check-equal? (exn:fail:oidc-problem denied) 'authorization-error)
(check-equal? (exn:fail:oidc-detail denied) '("access_denied" #f #f))
;; A token endpoint error.
(define-values (post-invalid-grant _r2) (make-poster `((400 ,(hasheq 'error "invalid_grant" 'error_description "bad code")))))
(check-equal? (problem (lambda ()
                         (exchange-code (metadata) client-id "abc" (authorization-request-pkce req) redirect-uri keys
                                        #:post post-invalid-grant #:now (lambda () now) #:algorithms '(HS256))))
              'token-endpoint-error)
;; Malformed token responses are named by field.
(for ([doc (list (hasheq 'token_type "Bearer" 'id_token (id-token))
                (hasheq 'access_token "at" 'token_type "Basic" 'id_token (id-token))
                (hasheq 'access_token "at" 'token_type "Bearer" 'expires_in "soon" 'id_token (id-token))
                (hasheq 'access_token "at" 'token_type "Bearer"))])
  (define-values (post _r3) (make-poster `((200 ,doc))))
  (check-equal? (problem (lambda () (exchange-code (metadata) client-id "abc" (authorization-request-pkce req) redirect-uri keys
                                                   #:post post #:now (lambda () now) #:algorithms '(HS256))))
                'invalid-token-response))
;; A non-JSON 500 is a transport status problem.
(define-values (post-500 _r4) (make-poster `((500 #f))))
(check-equal? (problem (lambda () (exchange-code (metadata) client-id "abc" (authorization-request-pkce req) redirect-uri keys
                                                  #:post post-500 #:now (lambda () now) #:algorithms '(HS256))))
              'http-status)
;; The ID token's nonce is bound to the request's nonce.
(define-values (post-wrong-nonce _r5) (make-poster `((200 ,(token-doc #:nonce "other")))))
(check-equal? (problem (lambda () (complete-authorization req (parse-authorization-response
                                                                 (string-append "code=abc&state=" (authorization-request-state req)))
                                                (metadata) client-id keys #:post post-wrong-nonce
                                                #:now (lambda () now) #:algorithms '(HS256))))
              'nonce-mismatch)

;; -- refresh grant -------------------------------------------------------------

;; grant_type=refresh_token with the token and client; scope only when asked.
(define-values (post-refresh refresh-requests)
  (make-poster `((200 ,(hasheq 'access_token "at-2" 'token_type "Bearer" 'expires_in 3000)))))
(define refreshed
  (refresh-tokens (metadata) client-id "rt-1" keys
                  #:scope '("openid") #:post post-refresh #:now (lambda () now) #:algorithms '(HS256)))
(check-equal? (token-response-access-token refreshed) "at-2")
(check-equal? (token-response-expires-in refreshed) 3000)
;; No ID token in a refresh response (Core 1.0 section 12.2 makes it
;; optional): the slot is #f rather than an error.
(check-false (token-response-id-token refreshed))
(define refresh-body
  (for/hash ([p (in-list (form-urlencoded->alist (bytes->string/utf-8 (cadr (car (refresh-requests))))))])
    (values (symbol->string (car p)) (cdr p))))
(check-equal? (hash-ref refresh-body "grant_type") "refresh_token")
(check-equal? (hash-ref refresh-body "refresh_token") "rt-1")
(check-equal? (hash-ref refresh-body "client_id") client-id)
(check-equal? (hash-ref refresh-body "scope") "openid")
(define-values (post-refresh-plain plain-requests)
  (make-poster `((200 ,(token-doc)))))
(define refreshed-with-id-token
  (refresh-tokens (metadata) client-id "rt-1" keys
                  #:post post-refresh-plain #:now (lambda () now) #:algorithms '(HS256)))
(check-equal? (id-token-subject (token-response-id-token refreshed-with-id-token)) "user-1")
(check-false (hash-has-key? (for/hash ([p (in-list (form-urlencoded->alist (bytes->string/utf-8 (cadr (car (plain-requests))))))])
                              (values (symbol->string (car p)) (cdr p)))
                            "scope"))
;; An ID token sent in a refresh response is still verified.
(define-values (post-refresh-bad _r9) (make-poster `((200 ,(hasheq 'access_token "at" 'token_type "Bearer" 'id_token "not-a-jwt")))))
(check-equal? (problem (lambda () (refresh-tokens (metadata) client-id "rt-1" keys
                                                  #:post post-refresh-bad #:now (lambda () now) #:algorithms '(HS256))))
              'token-malformed)
;; invalid_grant and friends are token-endpoint errors; a bad scope is
;; the caller's contract violation.
(define-values (post-stale _r10) (make-poster `((400 ,(hasheq 'error "invalid_grant")))))
(check-equal? (problem (lambda () (refresh-tokens (metadata) client-id "rt-1" keys #:post post-stale)))
              'token-endpoint-error)
(check-exn exn:fail:contract? (lambda () (refresh-tokens (metadata) client-id "rt-1" keys #:scope "openid" #:post post-stale)))
(check-exn exn:fail:contract? (lambda () (refresh-tokens (metadata) client-id "" keys #:post post-stale)))

;; -- device flow --------------------------------------------------------------


(define device-endpoint "https://id.example.com/oauth/device")
(define dmeta (metadata #:extra (hasheq 'device_authorization_endpoint device-endpoint)))
(define-values (post-start start-requests) (make-poster `((200 ,(hasheq 'device_code "dc-1" 'user_code "BCDF-GHJK"
                                                                       'verification_uri "https://id.example.com/activate"
                                                                       'verification_uri_complete "https://id.example.com/activate?code=BCDF-GHJK"
                                                                       'expires_in 600 'interval 5)))))
(define auth (start-device-authorization dmeta client-id #:post post-start #:now (lambda () now)))
(check-equal? (device-authorization-device-code auth) "dc-1")
(check-equal? (device-authorization-user-code auth) "BCDF-GHJK")
(check-equal? (device-authorization-interval auth) 5)
(check-equal? (device-authorization-verification-uri-complete auth) "https://id.example.com/activate?code=BCDF-GHJK")
(define start-body (bytes->string/utf-8 (cadr (car (start-requests)))))
(check-true (string-contains? start-body "client_id=client-1"))
(check-true (string-contains? start-body "scope=openid"))
;; No device endpoint: unsupported-flow.
(check-equal? (problem (lambda () (start-device-authorization (metadata) client-id #:post post-start)))
              'unsupported-flow)
;; Interval below five is raised to five (RFC 8628 section 3.2).
(define-values (post-fast _r6) (make-poster `((200 ,(hasheq 'device_code "dc" 'user_code "UC" 'verification_uri "https://x" 'interval 1)))))
(check-equal? (device-authorization-interval (start-device-authorization dmeta client-id #:post post-fast #:now (lambda () now))) 5)

;; Polling: pending, slow_down (interval grows by 5), then the token.
(define slept '())
(define clock (box now))
(define (tick) (set-box! clock (add1 (unbox clock))) (unbox clock))
(define-values (post-poll poll-count)
  (make-poster `((400 ,(hasheq 'error "authorization_pending"))
                 (400 ,(hasheq 'error "slow_down"))
                 (200 ,(hasheq 'access_token "at-2" 'token_type "bearer" 'id_token (id-token))))))
(define device-tokens
  (poll-device-token dmeta auth client-id keys
                     #:post post-poll #:now (lambda () (unbox clock)) #:sleep (lambda (s) (set! slept (cons s slept)))
                     #:algorithms '(HS256)))
(check-equal? (token-response-access-token device-tokens) "at-2")
(check-false (token-response-expires-in device-tokens))
(check-false (token-response-refresh-token device-tokens))
(check-equal? slept '(10 5))
;; Expiry and errors from the token endpoint.
(define-values (post-pending _r7) (make-poster `((400 ,(hasheq 'error "authorization_pending")))))
(check-equal? (problem (lambda () (poll-device-token dmeta auth client-id keys
                                                       #:post (lambda (url body headers) (post-pending url body headers))
                                                       #:now (lambda () (+ now 601)) #:sleep void #:algorithms '(HS256))))
              'device-expired)
(define-values (post-denied _r8) (make-poster `((400 ,(hasheq 'error "access_denied")))))
(check-equal? (problem (lambda () (poll-device-token dmeta auth client-id keys #:post post-denied
                                                       #:now (lambda () now) #:sleep void #:algorithms '(HS256))))
              'token-endpoint-error)

;; -- loopback listener ------------------------------------------------------

(define listener (make-loopback-listener))
(define port (loopback-listener-port listener))
(check-equal? (loopback-listener-redirect-uri listener) (format "http://127.0.0.1:~a/" port))
(check-pred valid-redirect-uri? (loopback-listener-redirect-uri listener))
(define callback-query (string-append "code=xyz&state=" (authorization-request-state req)))
(define callback-result (make-channel))
(define server-thread
  (thread (lambda () (channel-put callback-result (accept-loopback-callback listener #:timeout 30)))))
;; Give the listener a moment, then act as the browser.
(sleep 0.2)
(define-values (cin cout) (tcp-connect "127.0.0.1" port))
(fprintf cout "GET /?~a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" callback-query)
(flush-output cout)
(define response (port->string cin))
(check-true (string-prefix? response "HTTP/1.1 200 OK"))
(check-true (string-contains? response "Sign-in complete"))
(check-equal? (channel-get callback-result) callback-query)
(thread-wait server-thread)
(check-false (loopback-listener-open? listener))
;; A timeout closes nothing that is still open and reports the deadline.
(define listener2 (make-loopback-listener))
(check-equal? (problem (lambda () (accept-loopback-callback listener2 #:timeout 1)))
              'loopback-timeout)
(check-false (loopback-listener-open? listener2))
;; A non-GET request is refused and the socket is closed.
(define listener3 (make-loopback-listener))
(define port3 (loopback-listener-port listener3))
(define bad-client
  (thread (lambda ()
            (sleep 0.2)
            (define-values (in out) (tcp-connect "127.0.0.1" port3))
            (fprintf out "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
            (flush-output out)
            (with-handlers ([exn:fail? void]) (port->string in)))))
(check-equal? (problem (lambda () (accept-loopback-callback listener3 #:timeout 10)))
              'callback-request)
(thread-wait bad-client)
(check-false (loopback-listener-open? listener3))
(check-equal? (make-loopback-redirect-uri 49152) "http://127.0.0.1:49152/")
;; A closed listener is a contract error, not an oidc failure.
(check-exn exn:fail:contract? (lambda () (accept-loopback-callback listener3)))
