#lang scribble/manual

@(require (for-label oidc-client net/url json))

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

@section[#:tag "discovery"]{Provider metadata discovery}

Discovery follows OpenID Connect Discovery 1.0 sections 4.1 to 4.3 and
is split into pure and networked parts: building the well-known URL
and validating a document never touch the network; only the explicit
fetch does.

@defproc[(discovery-url [issuer string?]) string?]{

The well-known URL for @racket[issuer] (Discovery 1.0 section 4.1):
for an issuer with a path, @litchar{/.well-known/openid-configuration}
is inserted between the host and the path. The issuer string is kept
verbatim, so port, path and a trailing slash are preserved. Raises
@racket[exn:fail:contract?] for an invalid issuer.

@racketblock[
(discovery-url "https://id.example.com")
(discovery-url "https://example.com/tenants/a")
]}

@defproc[(parse-provider-metadata [doc jsexpr?] [issuer string?]) provider-metadata?]{

Validates a parsed discovery document against the issuer it was
requested for. The rules:

@itemize[
@item{@racket[doc] is a JSON object.}
@item{Its @litchar{issuer} is a string identical to @racket[issuer];
no normalization is applied, so a trailing slash or a different host
is a mismatch.}
@item{@litchar{authorization_endpoint}, @litchar{token_endpoint} and
@litchar{jwks_uri} are present and are @litchar{https} URLs with a
host and without userinfo or fragment (a query component is
allowed). @litchar{token_endpoint} is required because this client
only performs the authorization-code flow.}
@item{@litchar{response_types_supported} is a list of strings that
includes @litchar{"code"}.}
@item{When present, @litchar{userinfo_endpoint} is an endpoint URL,
and @litchar{scopes_supported} and
@litchar{token_endpoint_auth_methods_supported} are lists of strings.
JSON @litchar{null} counts as absent.}
]

Endpoints may live on hosts other than the issuer host; the issuer
match is the only host binding. Fields this slice does not model stay
available through @racket[provider-metadata-raw].

@racketblock[
(parse-provider-metadata
 (string->jsexpr "{\"issuer\": \"https://id.example.com\", ...}")
 "https://id.example.com")
]}

@defproc[(fetch-discovery-document [issuer string?]
                                   [#:get discovery-getter/c http-get]
                                   [#:timeout positive? 30])
         jsexpr?]{

Fetches the discovery document for @racket[issuer] from
@racket[discovery-url] and returns the parsed JSON value. This is the
function that performs I/O; it checks the transport only (status 200,
@litchar{Content-Type: application/json}, at most 1 MiB, valid UTF-8
JSON) and leaves field validation to
@racket[parse-provider-metadata]. Redirects are not followed.

@racket[get] performs one HTTP GET on a URL string and returns the
status code, the header lines (without the status line) and the body;
pass a stub to work offline or to record the request. The call must
finish within @racket[timeout] seconds (connection, headers and body
alike); otherwise the connection is shut down and a
@racket['timeout] problem is raised, so nothing keeps running in the
background.

@racketblock[
(define get
  (lambda (target)
    (values 200 '("Content-Type: application/json") body-bytes)))
(fetch-discovery-document "https://id.example.com" #:get get)
]}

@defproc[(discover-issuer [issuer string?]
                          [#:get discovery-getter/c http-get]
                          [#:timeout positive? 30])
         provider-metadata?]{

Fetches and validates in one step; the network is touched only here,
at the caller's explicit request.

@racketblock[
(define metadata (discover-issuer "https://id.example.com"))
(provider-metadata-authorization-endpoint metadata)
]}

@defstruct*[provider-metadata
            ([issuer string?]
             [authorization-endpoint string?]
             [token-endpoint string?]
             [jwks-uri string?]
             [userinfo-endpoint (or/c #f string?)]
             [scopes-supported (or/c #f (listof string?))]
             [token-endpoint-auth-methods-supported (or/c #f (listof string?))]
             [raw hash?])]{

The validated view of a discovery document. Optional fields are
@racket[#f] when the provider does not publish them; @racket[raw]
holds the full parsed document (a @racket[jsexpr?] hash keyed by
symbol).

@history[#:changed "0.2" @elem{Added.}]}

@subsection{Discovery errors}

Discovery failures raise @racket[exn:fail:oidc], an @racket[exn:fail]
with two fields:

@defstruct*[exn:fail:oidc ([problem discovery-problem/c] [detail any/c])
           #:transparent]{

@racket[problem] names the rule that failed; @racket[detail] carries
the offending value (the document issuer, the field name, the HTTP
status code, or @racket[#f]). The problem symbols are part of the
public contract and will map onto @litchar{keel} error codes when
that integration lands.

@itemize[
@item{@racket['http-status]: status other than 200 (detail: the status).}
@item{@racket['content-type]: media type other than
@litchar{application/json} (detail: the header value or @racket[#f]).}
@item{@racket['too-large]: body above 1 MiB (detail: the size).}
@item{@racket['not-json]: body is not UTF-8 JSON.}
@item{@racket['network]: the HTTP getter raised (detail: its message).}
@item{@racket['timeout]: the getter did not finish within
@racket[#:timeout] seconds (detail: the deadline).}
@item{@racket['not-object]: the document is not a JSON object.}
@item{@racket['issuer-mismatch]: the document issuer differs from the
requested issuer (detail: the document issuer).}
@item{@racket['missing-field]: a required field is absent (detail: the
field name).}
@item{@racket['bad-field]: a present field has the wrong shape (detail:
the field name).}
@item{@racket['response-types]: @litchar{response_types_supported} lacks
@litchar{"code"}.}
]}

@defthing[discovery-getter/c contract?]{
The contract on @racket[#:get]:
@racket[(-> string? (values exact-positive-integer? (listof string?) bytes?))].}

@section{Roadmap}

Later slices add JWKS retrieval with caching and rotation, the
authorization-code + PKCE flow (web redirect, native loopback, CLI
device flow), ID-token verification via @litchar{jose}, and
@litchar{keel}-structured errors.
