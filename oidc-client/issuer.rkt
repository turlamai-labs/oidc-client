#lang racket/base

;; Issuer validation per OpenID Connect Discovery 1.0 section 4 and
;; BCP 212 (OAuth 2.0 Security BCP) section 3: an issuer is a URL with
;; an https scheme, a host, and no userinfo, query or fragment. The
;; path (including a trailing slash) is allowed and significant.

(require racket/contract net/url)

(provide
 (contract-out
  [valid-issuer? (-> string? boolean?)]
  [check-issuer (-> string? string?)]
  [valid-endpoint? (-> string? boolean?)]
  [check-endpoint (-> string? string?)]))

;; Every provider endpoint this client talks to is an https URL with a
;; host and without userinfo or fragment (RFC 6749 section 3.1 lets
;; endpoint URIs carry a query component). Returns a problem symbol or
;; #f; never throws on unparseable input.
(define (endpoint-problem s)
  (with-handlers ([exn:fail? (lambda (e) 'unparseable)])
    (define u (string->url s))
    (cond
      [(not (equal? (url-scheme u) "https")) 'scheme]
      [(url-user u) 'userinfo]
      [(or (not (url-host u)) (string=? (url-host u) "")) 'host]
      [(url-fragment u) 'fragment]
      [else #f])))

(define (valid-endpoint? s)
  (not (endpoint-problem s)))

;; Returns the endpoint unchanged on success; raises a contract error
;; naming the violated rule otherwise.
(define (check-endpoint s)
  (define problem (endpoint-problem s))
  (if problem
      (raise-arguments-error
       'check-endpoint
       (case problem
         [(unparseable) "endpoint is not a parseable URL"]
         [(scheme) "endpoint must use the https scheme"]
         [(userinfo) "endpoint must not contain userinfo"]
         [(host) "endpoint must contain a host"]
         [(fragment) "endpoint must not contain a fragment"])
       "endpoint" s)
      s))

;; Returns a problem symbol or #f; never throws on unparseable input.
(define (issuer-problem issuer)
  (with-handlers ([exn:fail? (lambda (e) 'unparseable)])
    (define u (string->url issuer))
    (define host (url-host u))
    (cond
      [(not (string=? (url-scheme u) "https")) 'scheme]
      [(url-user u) 'userinfo]
      [(or (not host) (string=? host "")) 'host]
      [(pair? (url-query u)) 'query]
      [(url-fragment u) 'fragment]
      [else #f])))

(define (valid-issuer? issuer)
  (not (issuer-problem issuer)))

;; Returns the issuer unchanged on success; raises a contract error
;; naming the violated rule otherwise. Success does not normalize the
;; string: path and explicit port are caller-significant.
(define (check-issuer issuer)
  (define problem (issuer-problem issuer))
  (if problem
      (raise-arguments-error
       'check-issuer
       (case problem
         [(unparseable) "issuer is not a parseable URL"]
         [(scheme) "issuer must use the https scheme"]
         [(userinfo) "issuer must not contain userinfo"]
         [(host) "issuer must contain a host"]
         [(query) "issuer must not contain a query"]
         [(fragment) "issuer must not contain a fragment"])
       "issuer" issuer)
      issuer))
