# Security Policy

## Scope

`oidc-client` implements the OpenID Connect relying-party side:
issuer validation, provider metadata discovery, JWKS caching/key
selection and ID-token validation now; flows in later slices. It does not hold user passwords, sign tokens, or act
as an identity provider. Token verification results are only as
trustworthy as the issuer configuration the application supplies.

## Reporting a vulnerability

Report privately via GitHub security advisories for this repository
(Security → Report a vulnerability). Do not open a public issue for an
unreleased vulnerability. You will get a response within a few days;
fixes land on `main` and are released as a patch version.

## Trust model and limitations

- Verification defaults are safe-by-construction: discovery
  documents are accepted only when their issuer is identical to the
  requested issuer and every consumed endpoint is an https URL;
  redirects are not followed, the body is capped at 1 MiB and the
  fetch is cut off after 30 seconds (configurable with `#:timeout`).
  JWKS documents are accepted only with an https `jwks_uri`; keys are
  selected by kid with the key's `alg` and `use` checked, and an
  unknown kid causes at most one rate-limited refetch. ID tokens are
  checked against an explicit algorithm allow-list that defaults to
  `RS256`; the header check runs before any key is looked up, `alg:
  none` is refused even if listed, `crit`/`b64` headers are rejected,
  and the clock skew applied to `exp`/`nbf`/`iat` is a named argument
  (60 seconds by default, `0` disables it) rather than a hidden
  constant.
- No implicit network in verification paths: fetching (discovery,
  JWKS) is always an explicit operation the caller initiates.
- This package relies on `jose` for cryptographic verification and
  inherits its documented (non-)constant-time limitations for
  public-data verification use.
