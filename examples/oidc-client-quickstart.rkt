#lang racket/base

;; Committed quickstart; CI runs this file verbatim.

(require oidc-client)

(printf "family issuer valid: ~a\n" (valid-issuer? "https://id.jrtx.site"))
(printf "checked: ~a\n" (check-issuer "https://id.jrtx.site"))

(unless (valid-issuer? "https://id.jrtx.site")
  (error 'quickstart "family issuer should be valid"))
(when (valid-issuer? "http://id.jrtx.site")
  (error 'quickstart "plain http issuer must be rejected"))
(displayln "quickstart ok")
