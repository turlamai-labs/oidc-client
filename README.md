# oidc-client

OpenID Connect relying-party client for Racket: issuer validation, provider metadata discovery, JWKS handling, the authorization-code flow with PKCE, device authorization for CLIs, and ID-token validation — against any conformant OIDC provider.

Status: pre-release (0.3 ships issuer validation, provider metadata discovery and JWKS caching/key selection; flows and ID-token validation land slice by slice). Not yet published on the Racket package catalog; install from this repository. Racket 9.0+; no system dependencies. Cryptographic primitives and JWK parsing come from the companion [jose](https://github.com/turlamai-labs/jose) package, which is not on the catalog yet either, so install it first.

## Install

```sh
raco pkg install --auto https://github.com/turlamai-labs/jose.git
raco pkg install https://github.com/turlamai-labs/oidc-client.git
```

## Quickstart

```racket
#lang racket/base

(require oidc-client)

(valid-issuer? "https://id.example.com")       ; => #t
(valid-issuer? "http://id.example.com")        ; => #f, must be https
(check-issuer "https://id.example.com/tenant") ; => the issuer, unchanged

(discovery-url "https://id.example.com")
;; => "https://id.example.com/.well-known/openid-configuration"

;; Network happens only when you ask for it; the document must name the issuer.
(define metadata (discover-issuer "https://id.example.com"))
(provider-metadata-authorization-endpoint metadata)

;; Keys are cached and refreshed on age; an unknown kid triggers one
;; rate-limited refetch so rotation is picked up.
(define keys (make-jwks-client (provider-metadata-jwks-uri metadata)))
(define key (jwks-client-key keys "key-1" #:alg "RS256"))
(jwk->verification-key key) ; for jose's jws-verify
```

`discover-issuer` raises `exn:fail:oidc` with a problem symbol (for example `'issuer-mismatch` or `'missing-field`) when the provider's metadata does not satisfy the rules; pass `#:get` to supply your own HTTP getter.

The executable version of this example is [examples/oidc-client-quickstart.rkt](examples/oidc-client-quickstart.rkt); CI runs it on every push.

## API documentation

Rendered locally with `raco docs`, or read [oidc-client-doc/scribblings/oidc-client.scrbl](oidc-client-doc/scribblings/oidc-client.scrbl). Issuer rules follow OpenID Connect Discovery 1.0 section 4 and BCP 212 section 3: https scheme, host present, no userinfo/query/fragment; path and port are significant. Discovery follows Discovery sections 4.1–4.3: the document's issuer must be identical to the requested issuer, required endpoints must be https URLs, and the fetch accepts only a 200 `application/json` response of at most 1 MiB (redirects are not followed; the fetch is cut off after 30 seconds unless you pass `#:timeout`).

## Development

```sh
git clone https://github.com/turlamai-labs/oidc-client && cd oidc-client
raco pkg install --auto --link .
raco test -p oidc-client
raco setup --doc-index --check-pkg-deps --pkgs oidc-client
racket examples/oidc-client-quickstart.rkt
```

CI runs these on Linux, macOS and Windows against Racket 9.0 and 9.3. Report vulnerabilities privately via GitHub security advisories (see [SECURITY.md](SECURITY.md)).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). · [简体中文](README.zh-CN.md)
