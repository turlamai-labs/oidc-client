# Changelog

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
