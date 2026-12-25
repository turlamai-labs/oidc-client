#lang scribble/manual

@(require (for-label oidc-client net/url))

@title{oidc-client: an OpenID Connect relying party for Racket}

@defmodule[oidc-client]

Client-side OpenID Connect for Racket applications: issuer
validation, provider metadata discovery, JWKS handling, the
authorization-code flow with PKCE, device authorization, and ID-token
validation. The library speaks standard OIDC to any conformant
provider and stays independent of provider-specific APIs.

This package is the relying-party side. Token signing and JWK
cryptographic primitives live in the companion @litchar{jose} package
(https://github.com/turlamai-labs/jose); key custody and storage
policy belong to the application or the family @litchar{keel} runtime
contracts.

@section[#:tag "issuer"]{Issuer validation}

Per OpenID Connect Discovery 1.0 section 4 and BCP 212 section 3, an
issuer is an @litchar{https} URL with a host and no userinfo, query or
fragment. Path and port are significant and left untouched.

@defproc[(valid-issuer? [issuer string?]) boolean?]{

True when @racket[issuer] satisfies the issuer rules.

@racketblock[
(valid-issuer? "https://id.example.com")
(valid-issuer? "http://id.example.com")
]}

@defproc[(check-issuer [issuer string?]) string?]{

Returns @racket[issuer] when valid; raises @racket[exn:fail:contract?]
naming the violated rule otherwise.

@racketblock[
(check-issuer "https://id.example.com/tenant")
]}

@section{Roadmap}

Later slices add discovery-document fetching and validation, JWKS
retrieval with caching and rotation, the authorization-code + PKCE
flow (web redirect, native loopback, CLI device flow), and ID-token
verification via @litchar{jose}. Errors across those APIs will be
keel-structured.
