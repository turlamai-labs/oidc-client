# Changelog

## 0.4

- Authorization-code flow with PKCE (RFC 6749 4.1, OIDC Core 3.1.2,
  RFC 7636): `authorization-request-url` builds the redirect with
  response_type=code, state, nonce and an S256 challenge;
  `make-code-verifier` draws 32 bytes from the OS CSPRNG
  (racket/random) into the 43-character unreserved form;
  `pkce-challenge` is pinned on the RFC 7636 appendix B vector.
- Token endpoint (RFC 6749 4.1.3 + 4.6): `exchange-authorization-code`
  and `refresh-access-token` POST through an injectable poster
  (private/transport gained a form-encoded, redirect-refusing
  `http-post`), enforce 200 + JSON + bounded body, and return a
  `token-response` (access/id/refresh tokens, expires_in, raw
  document). Missing access_token fails as 'missing-access-token.
- ID-token validation (OIDC Core 3.1.3.7): jose verifies the JWS
  against a caller-provided key; then iss exact match, aud membership
  with azp discipline for multi-audience tokens, exp/iat/nbf windows
  with explicit clock skew, nonce binding. Default algorithm
  allow-list is asymmetric-only (RS256/384/512, EdDSA): admitting HS*
  is an explicit caller decision (RFC 8725 3.5 mixing).
- Errors: the exn:fail:oidc problem enum extended with the flow
  symbols, each with a message entry.
- jose dependency moves to 0.3 (EdDSA verification + public SHA-2
  digests).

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

## 0.3

- JWKS (RFC 7517 §5): fetch-jwks with the shared injectable getter
  (200 + JSON content-type + 1 MiB cap), key material parsed by jose;
  jwks-select-key (exact kid; kid-less tokens require a single-key
  set; duplicate kids are fatal); jwks-cache with one-refetch-on-
  unknown-kid rotation support.
- Shared private/transport.rkt and private/errors.rkt extracted from
  discovery (behavior-neutral refactor; discovery aliases kept).
- jose is now a runtime dependency; CI preinstalls it from the git
  URL until the catalog snapshot includes the registration.
- End-to-end test: sign an HS256 token, select the oct key from a
  JWKS by kid, verify through jose.
