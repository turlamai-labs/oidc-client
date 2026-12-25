#lang racket/base

;; Public entry: re-export the stable surface. Modules are added slice
;; by slice (discovery, JWKS, flows, token validation), each landing
;; with keel-typed errors and behavior tests before it is re-exported.

(require "issuer.rkt" "error.rkt" "discovery.rkt" "jwks.rkt")

(provide oidc-client-version
         (all-from-out "issuer.rkt" "error.rkt" "discovery.rkt" "jwks.rkt"))

(define oidc-client-version "0.3")
