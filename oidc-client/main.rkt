#lang racket/base

;; Public entry: re-export the stable surface. Modules are added slice
;; by slice (discovery, JWKS, token validation, flows), each landing
;; with keel-typed errors and behavior tests before it is re-exported.

(require "issuer.rkt" "error.rkt" "discovery.rkt" "jwks.rkt" "token.rkt" "keel.rkt"
         "pkce.rkt" "flow.rkt" "device.rkt" "loopback.rkt")

(provide oidc-client-version
         (all-from-out "issuer.rkt" "error.rkt" "discovery.rkt" "jwks.rkt" "token.rkt" "keel.rkt"
                       "pkce.rkt" "flow.rkt" "device.rkt" "loopback.rkt"))

(define oidc-client-version "0.6")
