# oidc-client

OpenID Connect relying-party client for Racket: issuer validation, provider metadata discovery, JWKS handling, the authorization-code flow with PKCE, device authorization for CLIs, and ID-token validation — against any conformant OIDC provider.

Status: pre-release (0.6 ships issuer validation, provider metadata discovery, JWKS caching/key selection, ID-token validation, the keel error boundary, the authorization-code + PKCE flow with a loopback listener, and the device authorization grant). Not yet published on the Racket package catalog; install from this repository. Racket 9.0+; no system dependencies. Cryptographic primitives and JWK parsing come from the companion [jose](https://github.com/turlamai-labs/jose) package, and structured errors from [keel](https://github.com/turlamai-labs/keel); neither is on the catalog yet, so install them first.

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

;; ID tokens are verified end to end: header allow-list, key by kid,
;; signature, iss/aud/azp, time claims with explicit skew, nonce.
(define id-token
  (verify-id-token id-token-string "https://id.example.com" "client-1" keys
                   #:nonce expected-nonce))
(id-token-subject id-token)

;; Code + PKCE: build the request, open the URL, take the redirect query.
(define request (make-authorization-request metadata "client-1" "https://app.example.com/cb"))
(authorization-request-url request)           ; send the user's browser here
(define tokens
  (complete-authorization request (parse-authorization-response "code=...&state=...")
                          metadata "client-1" keys))
(id-token-subject (token-response-id-token tokens))

;; Later: refresh the session with the grant (RFC 6749 section 6).
(define tokens (refresh-tokens metadata "client-1" (token-response-refresh-token tokens) keys))

;; Native apps: a single-use loopback listener supplies the redirect URI.
(define listener (make-loopback-listener))
(define native-request
  (make-authorization-request metadata "client-1" (loopback-listener-redirect-uri listener)))
(define query (accept-loopback-callback listener)) ; blocks until the browser calls back

;; CLIs: the device grant.
(define grant (start-device-authorization metadata "client-1"))
(device-authorization-user-code grant)
(poll-device-token metadata grant "client-1" keys)
```

`discover-issuer` and `verify-id-token` raise `exn:fail:oidc` with a problem symbol (for example `'issuer-mismatch`, `'missing-field`, `'signature` or `'expired`) when the provider's metadata or the token does not satisfy the rules; pass `#:get` to supply your own HTTP getter and `#:algorithms` to widen the token allow-list (default `'(RS256)`).

PKCE is always S256 (RFC 7636); a provider that does not advertise S256 is refused. The redirect URI must be https or a loopback address, the redirect `state` is checked against the request, and the ID token that comes back from the token endpoint is verified against the JWKS client and the request's nonce before anything is returned. Pass `#:post` to inject the token-endpoint transport.

Operation layers (CLI, MCP, GUI) return keel values instead of letting exceptions escape: `(require oidc-client/keel)` and wrap the call in `with-keel-errors`. Each problem symbol becomes a portable `err-<problem>` code (for example `"err-issuer-mismatch"`), and the error's data map carries `problem` and `detail` as keel values.

The executable version of this example is [examples/oidc-client-quickstart.rkt](examples/oidc-client-quickstart.rkt); CI runs it on every push.

## API documentation

Rendered locally with `raco docs`, or read [oidc-client-doc/scribblings/oidc-client.scrbl](oidc-client-doc/scribblings/oidc-client.scrbl). Issuer rules follow OpenID Connect Discovery 1.0 section 4 and BCP 212 section 3: https scheme, host present, no userinfo/query/fragment; path and port are significant. Discovery follows Discovery sections 4.1–4.3: the document's issuer must be identical to the requested issuer, required endpoints must be https URLs, and the fetch accepts only a 200 `application/json` response of at most 1 MiB (redirects are not followed; the fetch is cut off after 30 seconds unless you pass `#:timeout`). ID tokens follow OpenID Connect Core 1.0 section 3.1.3.7: the algorithm must be in `#:algorithms` (default `'(RS256)`), `alg: none` is always refused, the signature is checked against a key chosen by kid, and `exp`/`nbf`/`iat` allow `#:clock-skew-seconds` (default 60, `0` disables). The code flow follows RFC 6749 section 4.1 with PKCE S256 (RFC 7636), native redirect via loopback (RFC 8252 section 7.3), and the device grant follows RFC 8628 with the poll interval never below five seconds.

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
