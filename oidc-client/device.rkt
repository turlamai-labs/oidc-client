#lang racket/base

;; Device authorization grant (RFC 8628) for CLIs and headless
;; clients: start the grant, show the user code, then poll the token
;; endpoint until the user authorizes, denies or the code expires. The
;; transport, the clock and sleep are injectable so tests stay offline
;; and instantaneous.
;;
;; Errors are exn:fail:oidc values (error.rkt).

(require racket/contract racket/string net/uri-codec json
         "error.rkt" "http.rkt" "flow.rkt" "issuer.rkt" "jwks.rkt" "discovery.rkt")

(provide
 (contract-out
  [device-authorization? (-> any/c boolean?)]
  [device-authorization-device-code (-> device-authorization? string?)]
  [device-authorization-user-code (-> device-authorization? string?)]
  [device-authorization-verification-uri (-> device-authorization? string?)]
  [device-authorization-verification-uri-complete (-> device-authorization? (or/c #f string?))]
  [device-authorization-expires-in (-> device-authorization? exact-integer?)]
  [device-authorization-interval (-> device-authorization? exact-integer?)]
  [device-authorization-issued-at (-> device-authorization? exact-integer?)]
  [device-authorization-raw (-> device-authorization? hash?)]
  [start-device-authorization
   (->* (provider-metadata? string?)
        (#:scope (listof string?) #:post http-postter/c #:timeout positive? #:now clock/c)
        device-authorization?)]
  [poll-device-token
   (->* (provider-metadata? device-authorization? string? jwks-client?)
        (#:post http-postter/c #:timeout positive? #:now clock/c
         #:sleep (-> exact-nonnegative-integer? any) #:algorithms (listof symbol?))
        token-response?)]))

(struct device-authorization (device-code user-code verification-uri verification-uri-complete
                                          expires-in interval issued-at raw)
  #:transparent)

;; RFC 8628 section 3.2: no faster than every five seconds.
(define minimum-poll-interval 5)

(define (start-device-authorization metadata client-id
                                    #:scope [scope '("openid")]
                                    #:post [post http-post]
                                    #:timeout [timeout default-http-timeout]
                                    #:now [now current-seconds])
  (define who 'start-device-authorization)
  (define endpoint (hash-ref (provider-metadata-raw metadata) 'device_authorization_endpoint #f))
  (unless (string? endpoint)
    (oidc-fail who 'unsupported-flow 'device_authorization_endpoint))
  (unless (valid-endpoint? endpoint)
    (oidc-fail who 'unsupported-flow 'device_authorization_endpoint))
  (define body
    (string->bytes/utf-8
     (alist->form-urlencoded `((client_id . ,client-id) (scope . ,(string-join scope " "))))))
  (define-values (status doc)
    (post-json who endpoint body '() post timeout))
  (unless (and (= status 200) (hash? doc))
    (oidc-fail who (if (hash? doc) 'token-endpoint-error 'http-status)
               (if (hash? doc) (hash-ref doc 'error "unknown") status)))
  (define (string-field name)
    (define v (hash-ref doc name #f))
    (unless (and (string? v) (positive? (string-length v)))
      (oidc-fail who 'invalid-token-response name))
    v)
  (define (integer-field name default)
    (define v (hash-ref doc name default))
    (unless (exact-positive-integer? v)
      (oidc-fail who 'invalid-token-response name))
    v)
  (define complete (hash-ref doc 'verification_uri_complete #f))
  (when (and complete (not (string? complete)))
    (oidc-fail who 'invalid-token-response 'verification_uri_complete))
  (define issued-at (now))
  (device-authorization
   (string-field 'device_code)
   (string-field 'user_code)
   (string-field 'verification_uri)
   complete
   (integer-field 'expires_in 600)
   (max minimum-poll-interval (integer-field 'interval minimum-poll-interval))
   issued-at
   doc))

;; Polls until the token arrives. authorization_pending waits the
;; interval, slow_down adds five seconds (section 3.5), and anything
;; else is either expired or an error the caller sees as such.
(define (poll-device-token metadata authorization client-id keys
                           #:post [post http-post]
                           #:timeout [timeout default-http-timeout]
                           #:now [now current-seconds]
                           #:sleep [sleep sleep]
                           #:algorithms [algorithms '(RS256)])
  (define who 'poll-device-token)
  (define deadline (+ (device-authorization-issued-at authorization)
                      (device-authorization-expires-in authorization)))
  (define (token-body)
    (string->bytes/utf-8
     (alist->form-urlencoded
      `((grant_type . "urn:ietf:params:oauth:grant-type:device_code")
        (device_code . ,(device-authorization-device-code authorization))
        (client_id . ,client-id)))))
  (let loop ([interval (device-authorization-interval authorization)])
    (when (>= (now) deadline)
      (oidc-fail who 'device-expired (device-authorization-device-code authorization)))
    (define-values (status doc)
      (post-json who (provider-metadata-token-endpoint metadata) (token-body) '() post timeout))
    (cond
      [(and (= status 200) (hash? doc))
       (parse-token-response who (provider-metadata-issuer metadata) doc client-id keys #f now algorithms)]
      [(and (hash? doc) (string? (hash-ref doc 'error #f)))
       (case (string->symbol (hash-ref doc 'error))
         [(authorization_pending) (sleep interval) (loop interval)]
         [(slow_down) (sleep (+ interval 5)) (loop (+ interval 5))]
         [(expired_token) (oidc-fail who 'device-expired (hash-ref doc 'error_description #f))]
         [else (oidc-fail who 'token-endpoint-error
                          (list (hash-ref doc 'error) (hash-ref doc 'error_description #f)))])]
      [else (oidc-fail who 'http-status status)])))
