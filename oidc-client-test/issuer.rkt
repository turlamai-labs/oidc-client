#lang racket/base

;; Issuer validation per OpenID Connect Discovery 1.0 section 4 and
;; BCP 212 section 3: positive fixtures (including the family
;; production issuer shape and multi-tenant paths) and negative
;; fixtures, one per rule.

(require rackunit racket/list
         oidc-client)

(define valid-issuers
  '("https://id.jrtx.site"
    "https://id.jrtx.site/"
    "https://accounts.google.com"
    "https://example.com/tenants/a"
    "https://example.com:8443/idp"))

(for ([issuer (in-list valid-issuers)])
  (check-true (valid-issuer? issuer) (format "expected valid: ~a" issuer))
  (check-equal? (check-issuer issuer) issuer))

(define invalid-issuers
  '(("http://id.jrtx.site" scheme)
    ("https://user@id.jrtx.site" userinfo)
    ("https://id.jrtx.site?client=x" query)
    ("https://id.jrtx.site#top" fragment)
    ("https://" host)
    ("id.jrtx.site" scheme)
    ("a b" scheme)))

(for ([pair (in-list invalid-issuers)])
  (define issuer (first pair))
  (check-false (valid-issuer? issuer) (format "expected invalid: ~a" issuer))
  (check-exn exn:fail:contract?
             (lambda () (check-issuer issuer))
             (format "expected raise: ~a" issuer)))

;; The error message names the violated rule, not a generic failure.
(check-exn
 #rx"https scheme"
 (lambda () (check-issuer "http://id.jrtx.site")))
