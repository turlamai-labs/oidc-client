#lang racket/base

;; Committed quickstart; CI runs this file verbatim. It never touches
;; the network: discovery is shown on a parsed document.

(require json oidc-client)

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

(displayln "quickstart ok")
