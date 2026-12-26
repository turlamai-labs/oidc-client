#lang racket/base

;; JWKS handling: explicit fetch through an injected getter, parsing by
;; jose with unsupported keys skipped, cache refresh on age, and kid
;; selection with a rate-limited refetch on unknown kid. The clock is
;; injected, so no test waits or sleeps.

(require rackunit racket/list racket/string json jose/jwk
         oidc-client)

(define jwks-uri "https://id.example.com/oauth/jwks")

;; base64url members jose accepts: e = AQAB, n = any non-empty bytes.
(define (rsa-key #:kid [kid "k1"] #:alg [alg "RS256"] #:use [use "sig"] . extra)
  (string-append
   "{\"kty\": \"RSA\", \"kid\": " (jsexpr->string kid)
   ", \"alg\": " (jsexpr->string alg)
   (if use (string-append ", \"use\": " (jsexpr->string use)) "")
   ", \"n\": \"opaque-modulus-bytes\", \"e\": \"AQAB\""
   (apply string-append extra) "}"))

(define (jwks-string . keys)
  (string-append "{\"keys\": [" (string-join keys ",") "]}"))

;; A getter that answers from a script of bodies (one per call, last one
;; repeats) and records the URLs it was called with.
(define (make-getter bodies #:status [status 200])
  (define calls '())
  (define get
    (lambda (url)
      (set! calls (cons url calls))
      (define body (if (pair? bodies) (car bodies) (last bodies)))
      (set! bodies (if (null? (cdr bodies)) bodies (cdr bodies)))
      (values status '("Content-Type: application/json") (string->bytes/utf-8 body))))
  (values get (lambda () (reverse calls))))

;; A clock the tests move by hand; every new client starts it at 1000.
(define clock (make-parameter 1000))
(define (tick! seconds) (clock (+ (clock) seconds)))
(define (new-client get #:refresh-seconds [refresh 3600] #:min-refetch-seconds [min-refetch 60])
  (clock 1000)
  (make-jwks-client jwks-uri #:get get #:refresh-seconds refresh
                    #:min-refetch-seconds min-refetch #:now clock))

(define (check-oidc-failure thunk expected-problem [expected-detail 'any])
  (define e
    (with-handlers ([exn:fail:oidc? values])
      (thunk)
      (fail "expected exn:fail:oidc")))
  (check-equal? (exn:fail:oidc-problem e) expected-problem)
  (unless (eq? expected-detail 'any)
    (check-equal? (exn:fail:oidc-detail e) expected-detail))
  e)

;; -- construction ---------------------------------------------------------

(check-true (jwks-client? (new-client (lambda (url) (values 500 '() #"")))))
(check-false (jwks-client-fetched-at (new-client (lambda (url) (values 500 '() #"")))))
;; The JWKS URI must be an https endpoint.
(check-exn exn:fail:contract?
           (lambda () (make-jwks-client "http://id.example.com/jwks")))

;; -- fetch, parse, cache ----------------------------------------------------

(let ()
  (define-values (get called-urls) (make-getter (list (jwks-string (rsa-key)))))
  (define client (new-client get))
  (define keys (jwks-client-keys client))
  (check-equal? (length keys) 1)
  (check-equal? (jwk-kid (car keys)) "k1")
  (check-equal? (jwk-rsa-e (car keys)) 65537)
  (check-equal? (jwks-client-fetched-at client) 1000)
  (check-equal? (called-urls) (list jwks-uri))
  ;; Within refresh-seconds the cache answers without a request.
  (tick! 3599)
  (check-equal? (jwks-client-keys client) keys)
  (check-equal? (length (called-urls)) 1)
  ;; At refresh-seconds the set is fetched again.
  (tick! 1)
  (jwks-client-keys client)
  (check-equal? (length (called-urls)) 2)
  (check-equal? (jwks-client-fetched-at client) 4600)
  ;; #:force? bypasses the age check.
  (jwks-client-keys client #:force? #t)
  (check-equal? (length (called-urls)) 3))

;; Keys jose cannot parse (other key types, malformed members) are skipped.
(let ()
  (define ec-key "{\"kty\": \"EC\", \"kid\": \"ec1\", \"crv\": \"P-256\", \"x\": \"AA\", \"y\": \"AA\"}")
  (define broken-key "{\"kty\": \"RSA\", \"kid\": \"broken\", \"n\": \"!!!not-base64url!!!\", \"e\": \"AQAB\"}")
  (define no-kty "{\"kid\": \"nothing\"}")
  (define-values (get _) (make-getter (list (jwks-string ec-key (rsa-key #:kid "k2") broken-key no-kty))))
  (check-equal? (map jwk-kid (jwks-client-keys (new-client get))) '("k2")))

;; A set without a usable key is an error and leaves the cache alone.
(let ()
  (define-values (get _) (make-getter (list (jwks-string (rsa-key)) (jwks-string "{\"kty\": \"EC\"}"))))
  (define client (new-client get))
  (define keys (jwks-client-keys client))
  (check-oidc-failure (lambda () (jwks-client-keys client #:force? #t)) 'jwks-empty)
  (check-equal? (jwks-client-cached client) keys))

;; Shape and transport failures.
(let ()
  (define-values (get _) (make-getter (list "{}")))
  (check-oidc-failure (lambda () (jwks-client-keys (new-client get))) 'bad-field 'keys))
(let ()
  (define-values (get _) (make-getter (list "[1]")))
  (check-oidc-failure (lambda () (jwks-client-keys (new-client get))) 'not-object))
(let ()
  (define-values (get _) (make-getter (list "{}") #:status 503))
  (check-oidc-failure (lambda () (jwks-client-keys (new-client get))) 'http-status 503))
(let ()
  (define-values (get _) (make-getter (list "not json")))
  (check-oidc-failure (lambda () (jwks-client-keys (new-client get))) 'not-json))
;; A failed refresh keeps the previous cache.
(let ()
  (define-values (get _) (make-getter (list (jwks-string (rsa-key)) "not json")))
  (define client (new-client get #:refresh-seconds 10))
  (define keys (jwks-client-keys client))
  (tick! 10)
  (check-oidc-failure (lambda () (jwks-client-keys client)) 'not-json)
  (check-equal? (jwks-client-cached client) keys))

;; -- key selection ----------------------------------------------------------

(define two-keys
  (jwks-string (rsa-key #:kid "k1" #:alg "RS256")
               (rsa-key #:kid "k2" #:alg "RS512")
               (rsa-key #:kid "enc" #:alg "RSA-OAEP" #:use "enc")))

(let ()
  (define-values (get _) (make-getter (list two-keys)))
  (define client (new-client get))
  (check-equal? (jwk-kid (jwks-client-key client "k1")) "k1")
  (check-equal? (jwk-kid (jwks-client-key client "k2" #:alg "RS512")) "k2")
  ;; A key declaring another alg is not a candidate.
  (check-oidc-failure (lambda () (jwks-client-key client "k1" #:alg "RS512")) 'unknown-kid)
  ;; Encryption keys are never selected.
  (check-oidc-failure (lambda () (jwks-client-key client "enc")) 'unknown-kid)
  ;; Without a kid the alg must single out one key.
  (check-equal? (jwk-kid (jwks-client-key client #f #:alg "RS256")) "k1")
  (check-oidc-failure (lambda () (jwks-client-key client #f)) 'ambiguous-kid))

;; Two keys with the same kid and compatible alg are ambiguous.
(let ()
  (define-values (get _) (make-getter (list (jwks-string (rsa-key #:kid "dup") (rsa-key #:kid "dup")))))
  (check-oidc-failure (lambda () (jwks-client-key (new-client get) "dup")) 'ambiguous-kid))

;; Without a kid, a single key is selected even if it declares no alg.
(let ()
  (define-values (get _) (make-getter (list (jwks-string "{\"kty\": \"RSA\", \"n\": \"opaque-modulus-bytes\", \"e\": \"AQAB\"}"))))
  (define k (jwks-client-key (new-client get) #f))
  (check-false (jwk-kid k))
  (check-false (jwk-alg k)))

;; -- rotation: unknown kid refetches once, rate-limited -------------------

(let ()
  (define old (jwks-string (rsa-key #:kid "old")))
  (define new (jwks-string (rsa-key #:kid "old") (rsa-key #:kid "new")))
  (define-values (get called-urls) (make-getter (list old new)))
  (define client (new-client get #:min-refetch-seconds 60))
  (jwks-client-keys client)
  ;; The cache is fresh: an unknown kid does not hit the provider.
  (check-oidc-failure (lambda () (jwks-client-key client "new")) 'unknown-kid)
  (check-equal? (length (called-urls)) 1)
  ;; Once the cache is old enough, the same lookup picks up the rotation.
  (tick! 60)
  (check-equal? (jwk-kid (jwks-client-key client "new")) "new")
  (check-equal? (length (called-urls)) 2)
  (check-equal? (jwks-client-fetched-at client) 1060)
  ;; The refreshed cache serves both kids now.
  (check-equal? (jwk-kid (jwks-client-key client "old")) "old")
  (check-equal? (length (called-urls)) 2)
  ;; An unknown kid after a fresh refetch fails without a third request.
  (check-oidc-failure (lambda () (jwks-client-key client "gone")) 'unknown-kid)
  (check-equal? (length (called-urls)) 2))
