#lang racket/base

;; JWKS (RFC 7517 section 5) retrieval and key selection. Key
;; material is parsed by jose's jwks-parse; this layer adds transport
;; checks, kid selection, and a cache that refetches exactly once on
;; an unknown kid so providers can rotate keys (the two-key overlap
;; window in RFC 7517 section 4.1.4 deployment practice). The cache
;; is explicit state: nothing is fetched unless the caller asks for a
;; key.

(require racket/contract racket/string json net/url
         "private/transport.rkt"
         "private/errors.rkt")

(require (prefix-in jose: jose))

(provide
 (contract-out
  [fetch-jwks
   (->* (string?) (#:get http-getter/c #:timeout positive?)
        (listof jose:jwk?))]
  [jwks-select-key
   (-> (listof jose:jwk?) (or/c string? #f) jose:jwk?)]
  [jwks-cache? (-> any/c boolean?)]
  [make-jwks-cache
   (->* (string?) (#:get http-getter/c #:timeout positive?) jwks-cache?)]
  [jwks-cache-refresh! (-> jwks-cache? (listof jose:jwk?))]
  [jwks-cache-key-for
   (-> jwks-cache? (or/c string? #f) jose:jwk?)]
  [jwks-cache-keys (-> jwks-cache? (listof jose:jwk?))]))

(struct jwks-cache (uri get timeout [keys #:mutable]))

;; A JWKS URI must at least be an https URL with a host; unlike an
;; issuer it may carry any path shape the provider metadata declares.
(define (https-url? s)
  (and (string? s)
       (with-handlers ([exn:fail? (lambda (e) #f)])
         (define u (string->url s))
         (and (string=? (url-scheme u) "https")
              (url-host u)
              (not (string=? (url-host u) ""))))))

(define (make-jwks-cache jwks-uri #:get [get http-get]
                         #:timeout [timeout default-http-timeout])
  (unless (https-url? jwks-uri)
    (raise-arguments-error 'make-jwks-cache
                           "jwks URI must be an https URL with a host"
                           "uri" jwks-uri))
  (jwks-cache jwks-uri get timeout #f))

;; Transport mirrors fetch-discovery-document: 200 only, JSON media
;; type, bounded body, then jose parses the key set (strict base64url
;; members). Errors are exn:fail:oidc values.
(define (fetch-jwks jwks-uri #:get [get http-get]
                    #:timeout [timeout default-http-timeout])
  (define who 'fetch-jwks)
  (define-values (status headers body)
    (call-with-deadline who timeout
      (lambda ()
        (with-handlers ([exn:fail? (lambda (e)
                                     (oidc-fail who 'network (exn-message e)))])
          (get jwks-uri)))))
  (unless (= status 200) (oidc-fail who 'http-status status))
  (define content-type (header-ref headers "Content-Type"))
  (define media-type (and content-type (string-trim (car (string-split content-type ";")))))
  (unless (and media-type (string-ci=? media-type "application/json"))
    (oidc-fail who 'content-type content-type))
  (when (> (bytes-length body) max-document-bytes)
    (oidc-fail who 'too-large (bytes-length body)))
  (with-handlers
      ([exn:fail:contract?
        (lambda (e) (oidc-fail who 'bad-jwks (exn-message e)))])
    (jose:jwks-parse (bytes->string/utf-8 body))))

;; kid selection per RFC 7517 section 4.3 practice: an exact string
;; match; a token without kid may use the key set only when it holds
;; exactly one key.
(define (jwks-select-key keys kid)
  (cond
    [(null? keys) (oidc-fail 'jwks-select-key 'no-keys #f)]
    [(not kid)
     (if (null? (cdr keys))
         (car keys)
         (oidc-fail 'jwks-select-key 'ambiguous-key (length keys)))]
    [else
     (define matches
       (for/list ([k (in-list keys)]
                  #:when (and (jose:jwk-kid k) (string=? (jose:jwk-kid k) kid)))
         k))
     (cond
       [(null? matches) (oidc-fail 'jwks-select-key 'unknown-kid kid)]
       [(null? (cdr matches)) (car matches)]
       ;; Duplicate kids are a provider defect; the ambiguity is fatal.
       [else (oidc-fail 'jwks-select-key 'ambiguous-key kid)])]))

(define (jwks-cache-refresh! cache)
  (define keys
    (fetch-jwks (jwks-cache-uri cache)
                #:get (jwks-cache-get cache)
                #:timeout (jwks-cache-timeout cache)))
  (set-jwks-cache-keys! cache keys)
  keys)

;; Returns the key for kid, fetching when the cache is empty and
;; refetching at most once when the kid is unknown — the rotation
;; window. Fails with 'unknown-kid if the refetch still misses.
(define (jwks-cache-key-for cache kid)
  (define keys (or (jwks-cache-keys cache) (jwks-cache-refresh! cache)))
  (with-handlers
      ([exn:fail:oidc?
        (lambda (e)
          (if (eq? (exn:fail:oidc-problem e) 'unknown-kid)
              (jwks-select-key (jwks-cache-refresh! cache) kid)
              (raise e)))])
    (jwks-select-key keys kid)))
