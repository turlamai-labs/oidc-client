# oidc-client

## Positioning

OpenID Connect relying-party client for Racket: issuer validation,
discovery, JWKS (with caching/rotation), authorization-code + PKCE
(web redirect, native loopback, CLI device flow) and ID-token
validation. Solves the client side of OIDC against any conformant
provider. Does not solve token signing or JWK crypto (that is `jose`),
key custody and storage policy (products + `keel`), or acting as an
IdP (that is the future family IdP). Consumed by every family product
that logs users in; today's reference provider is Casdoor, replaced
later by the family IdP with an issuer-URL change only.

## Source map

- `oidc-client/issuer.rkt` — issuer validation (Discovery §4, BCP 212 §3)
- `oidc-client/discovery.rkt` — well-known URL, document validation (issuer match, required fields), explicit fetch with injectable getter; `exn:fail:oidc` problem symbols
- `oidc-client/authorization.rkt` — authorization-code + PKCE (RFC 6749 4.1/4.6, RFC 7636): request URL with S256 challenge, code exchange, refresh; injectable poster
- `oidc-client/id-token.rkt` — OIDC Core 3.1.3.7 validation: signature via jose, iss/aud/azp, exp/iat/nbf with clock skew, nonce
- `oidc-client/main.rkt` — public re-exports; modules land slice by slice
- `oidc-client-test/` — behavior fixtures (positive and per-rule negative)
- `oidc-client-doc/` — Scribble manual
- `examples/oidc-client-quickstart.rkt` — committed example, executed by CI

## Required checks

```sh
raco pkg install --auto --link .        # once, from the repo root
raco test -p oidc-client
raco setup --doc-index --check-pkg-deps --pkgs oidc-client
racket examples/oidc-client-quickstart.rkt
```

## Family contracts

- Pure Racket on `base` + `net-lib`; `rackunit-lib` is a runtime dep because tests ship in-package.
- Token/JWK crypto comes from `jose`, never reimplemented here.
- Errors are keel-structured values once flows land; no stringly-typed failures in public APIs.
- No provider-private APIs: everything goes through OIDC, so the issuer is a configuration line.
- 1.0 before any external consumer: zero compatibility promises until then; after 1.0, semver.

## Current decision

- Scope, validation charter and auth-stack slice order: [turlamai-labs/jose#1](https://github.com/turlamai-labs/jose/issues/1)
