#lang info

(define name "oidc-client")
(define collection 'multi)
(define version "0.5")
(define pkg-desc "OIDC relying-party client for Racket: discovery, JWKS, code+PKCE, token validation")
(define pkg-authors '(turlamai))
(define license 'Apache-2.0)

;; Tests ship inside this package (oidc-client-test/), so their
;; requirements are runtime deps — raco setup --check-pkg-deps
;; classifies oidc-client-test requires as run-mode (ed25519, glaze,
;; foreman precedent). net/url comes in via net-lib. jose is not on the
;; package catalog yet: CI installs them from GitHub first.
(define deps '(["base" #:version "9.0"] "net-lib" "rackunit-lib" "jose" "keel"))
(define build-deps '("racket-doc" "scribble-lib"))
