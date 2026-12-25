# Security Policy

## Scope

`oidc-client` implements the OpenID Connect relying-party side:
issuer validation now; discovery, JWKS, flows and ID-token validation
in later slices. It does not hold user passwords, sign tokens, or act
as an identity provider. Token verification results are only as
trustworthy as the issuer configuration the application supplies.

## Reporting a vulnerability

Report privately via GitHub security advisories for this repository
(Security → Report a vulnerability). Do not open a public issue for an
unreleased vulnerability. You will get a response within a few days;
fixes land on `main` and are released as a patch version.

## Trust model and limitations

- Verification defaults are safe-by-construction: no provider
  metadata or token is accepted without issuer-bound validation
  (discovery-document issuer match, algorithm allow-lists,
  `alg: none` rejection) once those slices land.
- No implicit network in verification paths: fetching (discovery,
  JWKS) is always an explicit operation the caller initiates.
- This package relies on `jose` for cryptographic verification and
  inherits its documented (non-)constant-time limitations for
  public-data verification use.
