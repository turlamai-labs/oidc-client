# Changelog

## 0.1

- Initial repository slice: issuer validation per OpenID Connect
  Discovery 1.0 section 4 and BCP 212 section 3 (https scheme, host
  present, no userinfo/query/fragment; path and port significant),
  with positive fixtures including multi-tenant paths and per-rule
  negative fixtures.
- Repository infrastructure: CI matrix (Linux/macOS/Windows, Racket
  9.0/9.3), Scribble manual skeleton, committed quickstart, bilingual
  README, Apache-2.0 license with NOTICE.
