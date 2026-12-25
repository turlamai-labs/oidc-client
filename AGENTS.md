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

- `oidc-client/issuer.rkt` — issuer and endpoint validation (Discovery §4, BCP 212 §3)
- `oidc-client/error.rkt` — `exn:fail:oidc` problem symbols, shared `oidc-fail`
- `oidc-client/http.rkt` — the only HTTP path: default getter (no redirects), deadline, JSON transport checks
- `oidc-client/discovery.rkt` — well-known URL, document validation (issuer match, required fields), explicit fetch with injectable getter
- `oidc-client/jwks.rkt` — JWKS fetch/cache (injected clock), refresh on age, rate-limited refetch on unknown kid, kid/alg/use selection
- `oidc-client/token.rkt` — `verify-id-token`: header allow-list before key lookup, signature via jose, iss/aud/azp/exp/nbf/iat/sub/nonce with explicit clock skew; `id-token` result
- `oidc-client/keel.rkt` — keel boundary: problem symbol → `err-<problem>` code, `exn:fail:oidc` → `app-error` (data map problem/detail), `with-keel-errors`
- `oidc-client/pkce.rkt` — S256 code verifier/challenge (RFC 7636), never plain
- `oidc-client/flow.rkt` — code + PKCE: authorization request, redirect parsing, token exchange and refresh grant with injectable poster, ID-token bound to the nonce
- `oidc-client/loopback.rkt` — single-use 127.0.0.1 callback listener (RFC 8252 §7.3)
- `oidc-client/device.rkt` — device authorization grant (RFC 8628) with injectable clock and sleep
- `oidc-client/main.rkt` — public re-exports; modules land slice by slice
- `oidc-client-test/` — behavior fixtures (positive and per-rule negative)
- `oidc-client-doc/` — Scribble manual
- `examples/oidc-client-quickstart.rkt` — committed example, executed by CI

## Required checks

```sh
raco pkg install --auto https://github.com/turlamai-labs/jose.git https://github.com/turlamai-labs/keel.git  # once; neither is on the catalog yet
raco pkg install --auto --link .        # once, from the repo root
raco test -p oidc-client
raco setup --doc-index --check-pkg-deps --pkgs oidc-client
racket examples/oidc-client-quickstart.rkt
```

## Family contracts

- Pure Racket on `base` + `net-lib` + `jose` + `keel`; `rackunit-lib` is a runtime dep because tests ship in-package.
- Token/JWK crypto comes from `jose`, never reimplemented here.
- Errors are keel-structured values at the `oidc-client/keel` boundary (`err-<problem>` codes); no stringly-typed failures in public APIs.
- No provider-private APIs: everything goes through OIDC, so the issuer is a configuration line.
- 1.0 before any external consumer: zero compatibility promises until then; after 1.0, semver.

## Current decision

- Scope, validation charter and auth-stack slice order: [turlamai-labs/jose#1](https://github.com/turlamai-labs/jose/issues/1)
