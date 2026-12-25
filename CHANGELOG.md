# Changelog

## 0.6

- Authorization-code + PKCE flow: `make-pkce` (43-character verifier,
  S256 challenge, never plain), `make-authorization-request`
  (response_type=code, scope containing openid, state, nonce and the
  challenge; `pkce-unsupported` when the provider lacks S256; https or
  loopback redirect URIs only), `parse-authorization-response`
  (`authorization-code` or `authorization-denied`),
  `complete-authorization` (denied redirect, state binding) and
  `exchange-code` (token endpoint POST with the verifier; OAuth errors
  as `token-endpoint-error`, malformed responses as
  `invalid-token-response`; the ID token is verified against the JWKS
  client and the request's nonce). `token-response` carries the
  access/refresh tokens, expiry, the verified `id-token` and the raw
  document.
- Refresh grant (RFC 6749 section 6): `refresh-tokens` with an optional
  scope; the ID token of a refresh response is optional (Core 1.0
  section 12.2), verified when present, so `token-response-id-token`
  is `#f` when the provider sends none.
- Loopback listener for native apps (RFC 8252 section 7.3):
  `make-loopback-listener` (free port on 127.0.0.1 by default),
  `loopback-listener-redirect-uri`, `accept-loopback-callback`
  (single-use, serves a page, returns the query string;
  `loopback-timeout`, `callback-request`).
- Device authorization grant (RFC 8628): `start-device-authorization`
  and `poll-device-token` (pending / slow_down / expired handling, poll
  interval never below five seconds, injectable clock and sleep).
- Transport: `http-post` on `net/http-client` (CS has no
  status-bearing `post-pure-port`), `http-postter/c` and `clock/c`.
- Tests: 464 checks (98 on the flows: PKCE vectors, injected posters,
  the device polling loop with a fake clock, the refresh grant, and
  the loopback listener driven by a real local TCP client).
## 0.5

- Keel-structured errors (`oidc-client/keel`): `oidc-problem-code` maps
  each problem symbol onto a portable `err-<problem>` code (the vernier
  precedent), `oidc-error->app-error` turns an `exn:fail:oidc` into a
  keel `app-error` whose data map carries `problem` and `detail` as keel
  values, `app-error-problem` maps a code back, and `with-keel-errors`
  is the operation-layer boundary (returns the value or the error;
  contract violations still raise). Unknown failures become
  `err-internal`.
- `oidc-problems` / `oidc-problem?` exported from `error.rkt`; the
  problem contract is built from that one list.
- `keel` is now a dependency; CI installs it from GitHub until it
  reaches the package catalog.
- Tests: 346 checks (79 on the keel boundary, including keel
  encode/decode round-trips of the error data).

## 0.4

- ID-token validation: `verify-id-token` checks the protected header
  (no `crit`, no non-default `b64`, `alg` in an explicit allow-list that
  defaults to `'(RS256)`, `none` refused even when listed) before any
  key lookup, selects the key by kid/alg through the JWKS client,
  verifies the signature with `jose`, then binds `iss`, `aud`/`azp`,
  `exp`/`nbf`/`iat` with an explicit `#:clock-skew-seconds` (default
  60), `sub` and the optional nonce. Returns an `id-token` struct with
  the validated claims, header and full claim set.
- New problem symbols for token failures: `token-malformed`,
  `unsupported-header`, `alg-not-allowed`, `signature`,
  `audience-mismatch`, `azp-mismatch`, `expired`, `not-yet-valid`,
  `issued-in-future`, `nonce-mismatch`, `missing-claim`, `invalid-claim`.
- Tests: 267 checks (77 on ID tokens, signed offline with `jose`).

## 0.3

- JWKS handling: `make-jwks-client` owns the cache (no global state,
  injected clock), `jwks-client-keys` fetches when empty or older than
  `#:refresh-seconds` (`#:force?` to bypass), `jwks-client-refresh!`
  fetches now, `jwks-client-key` selects by kid with the key's `alg`
  and `use` honoured and triggers one rate-limited refetch
  (`#:min-refetch-seconds`) on an unknown kid. Keys `jose` cannot
  parse are skipped; a set without a usable key raises `jwks-empty`
  and leaves the previous cache in place.
- `jose` is now a dependency (JWK parsing); CI installs it from
  GitHub until it reaches the package catalog.
- Shared internals: `error.rkt` (problem symbols, `jwks-empty`,
  `unknown-kid`, `ambiguous-kid`) and `http.rkt` (getter contract,
  default getter, deadline, JSON transport checks) used by discovery
  and JWKS; `valid-endpoint?` / `check-endpoint` exported from the
  issuer module.
- Tests: 190 checks (65 on JWKS with an injected clock and getter).

## 0.2

- Provider metadata discovery (OpenID Connect Discovery 1.0 sections
  4.1–4.3): `discovery-url` inserts the well-known path after the host
  and keeps the issuer verbatim; `parse-provider-metadata` validates
  the document (exact issuer match, required endpoints as https URLs,
  `response_types_supported` including `code`, optional fields when
  present); `discover-issuer` and `fetch-discovery-document` perform
  the only network access, through an injectable `#:get` getter.
- `provider-metadata` struct exposing the validated fields plus the
  raw document; `exn:fail:oidc` carries a problem symbol and detail in
  place of stringly-typed failures.
- Transport hardening in the default fetch: status 200 only, redirects
  not followed, `application/json` content type, 1 MiB body cap, and a
  30 s deadline (`#:timeout`) that shuts the connection down instead of
  leaving it in the background.
- Tests: 148 checks (offline getter stubs; per-rule negative fixtures
  including trailing-slash and foreign-host issuer mismatches).
- Quickstart covers discovery offline; manual, READMEs and SECURITY
  updated.

## 0.1

- Initial repository slice: issuer validation per OpenID Connect
  Discovery 1.0 section 4 and BCP 212 section 3 (https scheme, host
  present, no userinfo/query/fragment; path and port significant),
  with positive fixtures including multi-tenant paths and per-rule
  negative fixtures.
- Repository infrastructure: CI matrix (Linux/macOS/Windows, Racket
  9.0/9.3), Scribble manual skeleton, committed quickstart, bilingual
  README, Apache-2.0 license with NOTICE.
