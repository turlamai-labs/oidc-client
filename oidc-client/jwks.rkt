#lang racket/base

;; JWKS handling (RFC 7517 section 5, OpenID Connect Core 1.0 section
;; 1.3.1 "Rotating Keys"): the set is fetched explicitly through the
;; shared transport, parsed by jose, cached in a client value the caller
;; owns, refreshed on age and, rate-limited, when a token names an
;; unknown kid. Key selection honours kid, the key's alg (must agree
;; with the token's) and use (must be "sig" when present).
;;
;; Keys jose cannot parse (other key types, malformed members) are
;; skipped rather than failing the whole set, because a provider may
;; publish keys this package does not support.

(require racket/contract racket/list json jose/jwk
         "issuer.rkt" "error.rkt" "http.rkt")

(provide
 (contract-out
  [jwks-client? (-> any/c boolean?)]
  [make-jwks-client
   (->* (string?)
        (#:get http-getter/c
         #:timeout positive?
         #:refresh-seconds positive?
         #:min-refetch-seconds exact-nonnegative-integer?
         #:now (-> exact-integer?))
        jwks-client?)]
  [jwks-client-jwks-uri (-> jwks-client? string?)]
  [jwks-client-fetched-at (-> jwks-client? (or/c #f exact-integer?))]
  [jwks-client-cached (-> jwks-client? (listof jwk?))]
  [jwks-client-keys (->* (jwks-client?) (#:force? boolean?) (listof jwk?))]
  [jwks-client-refresh! (-> jwks-client? (listof jwk?))]
  [jwks-client-key (->* (jwks-client? (or/c string? #f)) (#:alg (or/c string? #f)) jwk?)]))

;; Caller-owned cache. No global state: every lookup goes through a
;; jwks-client value, and time comes from the injected clock.
(struct jwks-client
  (jwks-uri                ; string
   getter                 ; http-getter/c
   timeout                ; seconds
   refresh-seconds        ; refetch when the cache is at least this old
   min-refetch-seconds    ; unknown-kid refetch only when the cache is at least this old
   now                    ; injected clock, seconds
   [cached #:mutable]     ; (listof jwk?)
   [fetched-at #:mutable])  ; seconds, or #f before the first fetch
  #:transparent)

(define (make-jwks-client jwks-uri
                          #:get [get http-get]
                          #:timeout [timeout default-http-timeout]
                          #:refresh-seconds [refresh-seconds 3600]
                          #:min-refetch-seconds [min-refetch-seconds 60]
                          #:now [now current-seconds])
  (check-endpoint jwks-uri)
  (jwks-client jwks-uri get timeout refresh-seconds min-refetch-seconds now '() #f))

;; Parses the keys jose understands; others are skipped.
(define (parse-keys doc)
  (unless (hash? doc) (oidc-fail 'jwks-fetch 'not-object #f))
  (define raw-keys (hash-ref doc 'keys #f))
  (unless (and (list? raw-keys) (andmap hash? raw-keys))
    (oidc-fail 'jwks-fetch 'bad-field 'keys))
  (filter values
          (for/list ([k (in-list raw-keys)])
            (with-handlers ([exn:fail:contract? (lambda (e) #f)])
              (jwk-parse k)))))

;; Fetches the set and replaces the cache. An unusable document leaves
;; the previous cache in place.
(define (jwks-client-refresh! client)
  (define doc (fetch-json 'jwks-fetch (jwks-client-jwks-uri client)
                          (jwks-client-getter client) (jwks-client-timeout client)))
  (define keys (parse-keys doc))
  (when (null? keys) (oidc-fail 'jwks-fetch 'jwks-empty #f))
  (set-jwks-client-cached! client keys)
  (set-jwks-client-fetched-at! client ((jwks-client-now client)))
  keys)

;; Returns the cached keys, fetching when never fetched or older than
;; refresh-seconds. Pass #:force? #t to fetch regardless of age.
(define (jwks-client-keys client #:force? [force? #f])
  (define fetched-at (jwks-client-fetched-at client))
  (define stale?
    (or (not fetched-at)
        (>= (- ((jwks-client-now client)) fetched-at)
            (jwks-client-refresh-seconds client))))
  (when (or force? stale?) (jwks-client-refresh! client))
  (jwks-client-cached client))

;; Candidate keys: kid equal when given, alg agreeing with the token's
;; alg when the key declares one, use "sig" when declared.
(define (candidates keys kid alg)
  (filter
   (lambda (k)
     (and (or (not kid) (equal? (jwk-kid k) kid))
          (let ([kalg (jwk-alg k)])
            (or (not kalg) (not alg) (string=? kalg alg)))
          (let ([use (jwk-use k)])
            (or (not use) (string=? use "sig")))))
   keys))

(define (select keys kid alg)
  (define matches (candidates keys kid alg))
  (cond
    [(null? matches) 'unknown]
    [(null? (cdr matches)) (car matches)]
    [else 'ambiguous]))

;; Selects the key for kid (or the only signature key when kid is #f).
;; An unknown kid triggers one refetch when the cache is at least
;; min-refetch-seconds old, so a rotation is picked up without letting
;; a flood of unknown kids hammer the provider.
(define (jwks-client-key client kid #:alg [alg #f])
  (define who 'jwks-client-key)
  (define keys (jwks-client-keys client))
  (define found
    (let ([first-hit (select keys kid alg)])
      (if (not (eq? first-hit 'unknown))
          first-hit
          (let ([age (- ((jwks-client-now client)) (jwks-client-fetched-at client))])
            (if (>= age (jwks-client-min-refetch-seconds client))
                (select (jwks-client-refresh! client) kid alg)
                first-hit)))))
  (define detail (format "kid ~s alg ~s" kid alg))
  (cond
    [(eq? found 'unknown) (oidc-fail who 'unknown-kid detail)]
    [(eq? found 'ambiguous) (oidc-fail who 'ambiguous-kid detail)]
    [else found]))
