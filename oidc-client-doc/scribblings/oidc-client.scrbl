#lang scribble/manual

@(require (for-label oidc-client oidc-client/keel net/url json jose keel))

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

Every provider endpoint (authorization, token, JWKS, userinfo) is an
@litchar{https} URL with a host and without userinfo or fragment; a
query component is allowed (RFC 6749 section 3.1).

@defproc[(valid-endpoint? [endpoint string?]) boolean?]{
True when @racket[endpoint] satisfies the endpoint rules.}

@defproc[(check-endpoint [endpoint string?]) string?]{
Returns @racket[endpoint] when valid; raises @racket[exn:fail:contract?]
naming the violated rule otherwise.}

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
                                   [#:get get http-getter/c http-get]
                                   [#:timeout timeout positive? 30])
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
                          [#:get get http-getter/c http-get]
                          [#:timeout timeout positive? 30])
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

@subsection{Errors}

Every failure in this package raises @racket[exn:fail:oidc], an
@racket[exn:fail] with two fields:

@defstruct*[exn:fail:oidc ([problem oidc-problem/c] [detail any/c])
           #:transparent]{

@racket[problem] names the rule that failed; @racket[detail] carries
the offending value (the document issuer, the field name, the HTTP
status code, the deadline, or @racket[#f]). The problem symbols are
part of the public contract; @secref["keel-errors"] maps them onto
@litchar{keel} error codes.

@defthing[oidc-problems (listof oidc-problem/c)]{
Every problem symbol this package raises.}

@defthing[oidc-problem/c contract?]{
The flat contract on problem symbols (one of @racket[oidc-problems]).}

@defproc[(oidc-problem? [v any/c]) boolean?]{
Recognizes a problem symbol.}

Transport (@racket[fetch-discovery-document], @racket[jwks-client-refresh!]):
@itemize[
@item{@racket['http-status]: status other than 200 (detail: the status).}
@item{@racket['content-type]: media type other than
@litchar{application/json} (detail: the header value or @racket[#f]).}
@item{@racket['too-large]: body above 1 MiB (detail: the size).}
@item{@racket['not-json]: body is not UTF-8 JSON.}
@item{@racket['network]: the HTTP getter raised (detail: its message).}
@item{@racket['timeout]: the getter did not finish within
@racket[#:timeout] seconds (detail: the deadline).}
]

Discovery document (@racket[parse-provider-metadata]):
@itemize[
@item{@racket['not-object]: the document is not a JSON object.}
@item{@racket['issuer-mismatch]: the document issuer differs from the
requested issuer (detail: the document issuer).}
@item{@racket['missing-field]: a required field is absent (detail: the
field name).}
@item{@racket['bad-field]: a present field has the wrong shape (detail:
the field name).}
@item{@racket['response-types]: @litchar{response_types_supported} lacks
@litchar{"code"}.}
]

JWKS (@racket[jwks-client-keys], @racket[jwks-client-key]):
@itemize[
@item{@racket['not-object], @racket['bad-field]: the set is not an object
or its @litchar{keys} is not an array of objects.}
@item{@racket['jwks-empty]: no key in the set is usable (keys jose
cannot parse are skipped).}
@item{@racket['unknown-kid]: no key matches the kid and algorithm
(detail: the kid and alg).}
@item{@racket['ambiguous-kid]: more than one key matches.}
]}

@defthing[clock/c contract?]{
The contract on @racket[#:now]: @racket[(-> exact-integer?)] (a clock in seconds).}

@defthing[http-getter/c contract?]{
The contract on @racket[#:get]:
@racket[(-> string? (values exact-positive-integer? (listof string?) bytes?))].}

@section[#:tag "jwks"]{JWKS retrieval, caching and key selection}

A @racket[jwks-client] owns the key set for one provider: it fetches
the JWKS through the shared transport, parses it with @litchar{jose},
caches it, refreshes it on age and, rate-limited, when a token names
an unknown kid (OpenID Connect Core 1.0 section 1.3.1). Keys
@litchar{jose} cannot parse (other key types, malformed members) are
skipped rather than failing the whole set. Time comes from an
injected clock, so behavior is deterministic and testable.

@defproc[(make-jwks-client [jwks-uri string?]
                           [#:get get http-getter/c http-get]
                           [#:timeout timeout positive? 30]
                           [#:refresh-seconds refresh-seconds positive? 3600]
                           [#:min-refetch-seconds min-refetch-seconds exact-nonnegative-integer? 60]
                            [#:now now clock/c current-seconds])
         jwks-client?]{

Creates an empty cache for @racket[jwks-uri], which must be an https
endpoint. The set is fetched when the cache is empty or at least
@racket[refresh-seconds] old. An unknown kid triggers one refetch only
when the cache is at least @racket[min-refetch-seconds] old, so a
rotation is picked up without letting a flood of unknown kids hammer
the provider.}

@defproc[(jwks-client-keys [client jwks-client?] [#:force? force? boolean? #f])
         (listof jwk?)]{

Returns the cached keys, fetching first when never fetched or older
than @racket[refresh-seconds]; @racket[#:force? #t] fetches regardless
of age. A failed refresh raises and leaves the previous cache in
place.}

@defproc[(jwks-client-refresh! [client jwks-client?]) (listof jwk?)]{

Fetches the set now and replaces the cache.}

@defproc[(jwks-client-key [client jwks-client?]
                          [kid (or/c string? #f)]
                          [#:alg alg (or/c string? #f) #f])
         jwk?]{

Selects one key. A candidate has the given @racket[kid] (any kid when
@racket[#f]), declares either no @litchar{alg} or one equal to
@racket[alg], and declares either no @litchar{use} or
@litchar{"sig"}. Raises @racket['unknown-kid] (after the rate-limited
refetch) or @racket['ambiguous-kid] when the choice is not unique.

@racketblock[
(define keys (make-jwks-client (provider-metadata-jwks-uri metadata)))
(jwk->verification-key (jwks-client-key keys "key-1" #:alg "RS256"))
]}

@defstruct*[jwks-client ([jwks-uri string?] [fetched-at (or/c #f exact-integer?)]
                         [cached (listof jwk?)])]
The caller-owned cache; the other fields are configuration. Accessors
are for inspection; use the functions above to fetch and select.}

@section[#:tag "id-token"]{ID-token validation}

@defproc[(verify-id-token [token string?] [issuer string?] [client-id string?]
                          [keys jwks-client?]
                          [#:algorithms algorithms (listof symbol?) '(RS256)]
                          [#:clock-skew-seconds clock-skew-seconds exact-nonnegative-integer? 60]
                          [#:now now clock/c current-seconds]
                          [#:nonce nonce (or/c string? #f) #f])
         id-token?]{

Verifies a compact ID-token the way OpenID Connect Core 1.0 section
3.1.3.7 requires, in this order:

@itemize[
@item{The protected header carries no @litchar{crit} and no
@litchar{b64} other than @racket[#true], and its @litchar{alg} is in
@racket[algorithms]. The check runs before any key is looked up, so a
token can never steer key selection with an algorithm. @racket['none]
is refused even when listed.}
@item{The key is selected from @racket[keys] by @litchar{kid} and the
algorithm, and the signature verifies against it.}
@item{The payload is a JSON object with @litchar{iss} equal to
@racket[issuer], @litchar{aud} (string or array of strings) containing
@racket[client-id], and, when @litchar{azp} is present, @litchar{azp}
equal to @racket[client-id]. An audience array with several entries
requires @litchar{azp}.}
@item{@litchar{exp} is required and @racket[now] is earlier than
@litchar{exp} plus @racket[clock-skew-seconds]; @litchar{nbf} and
@litchar{iat}, when present, are not later than @racket[now] plus the
skew. NumericDate fractions are floored.}
@item{@litchar{sub} is a non-empty string. When @racket[nonce] is given
the @litchar{nonce} claim must equal it.}
]

The default allow-list is @racket['(RS256)]; pass @racket[#:algorithms]
explicitly to accept anything else, and never list @racket['HS256]
unless the key set is the application's own secret. The clock skew is
explicit: there is no hidden default beyond the 60 seconds shown, and
@racket[0] disables it.

@racketblock[
(define id-token
  (verify-id-token token issuer client-id keys #:nonce expected-nonce))
(id-token-subject id-token)
]

@history[#:changed "0.4" @elem{Added.}]}

@defstruct*[id-token ([issuer string?] [subject string?] [audience (listof string?)]
                      [expires-at exact-integer?] [issued-at (or/c #f exact-integer?)]
                      [not-before (or/c #f exact-integer?)] [authorized-party (or/c #f string?)]
                      [nonce (or/c #f string?)] [header jsexpr?] [claims jsexpr?])
           #:transparent]{
The verified token. @racket[header] is the protected header and
@racket[claims] the full claim set as @racket[jsexpr?] hashes keyed by
symbol; the other fields are the validated claims.

@history[#:changed "0.4" @elem{Added.}]}

ID-token problems (@racket[verify-id-token]):
@itemize[
@item{@racket['token-malformed]: not a compact JWS, not a JSON object
payload, or a header without a string @litchar{alg} (detail: the
jose reason or a description).}
@item{@racket['unsupported-header]: @litchar{crit} or a non-default
@litchar{b64}.}
@item{@racket['alg-not-allowed]: the algorithm is not in
@racket[#:algorithms] (detail: the alg).}
@item{@racket['signature]: the signature does not verify (detail: the
jose reason).}
@item{@racket['issuer-mismatch] (detail: the token issuer),
@racket['audience-mismatch] (detail: the client id),
@racket['azp-mismatch] (detail: the azp).}
@item{@racket['missing-claim] (detail: the claim name),
@racket['invalid-claim] (detail: the claim name).}
@item{@racket['expired], @racket['not-yet-valid],
@racket['issued-in-future] (detail: the claim value).}
@item{@racket['nonce-mismatch].}
@item{@racket['unknown-kid], @racket['ambiguous-kid],
@racket['jwks-empty]: key selection failed as above.}
]}

@section[#:tag "keel-errors"]{Keel-structured errors}

The library raises @racket[exn:fail:oidc]; operation layers (CLI, MCP,
GUI) return @litchar{keel} values. @racket[oidc-client/keel] is the
boundary: every problem symbol maps one to one onto a portable
@litchar{err-<problem>} code (the vernier precedent), the message is
the exception message and the data map carries @litchar{"problem"} and
@litchar{"detail"} as keel values (symbols become strings, @racket[#f]
becomes keel null).

@defmodule[oidc-client/keel]

@defproc[(oidc-problem-code [problem oidc-problem/c]) app-error-code?]{

The keel code for a problem symbol: @racket['issuer-mismatch] is
@litchar{"err-issuer-mismatch"}.}

@defproc[(app-error-problem [error app-error?]) (or/c oidc-problem/c #f)]{

The problem behind a keel error made by this module; @racket[#f] for
codes owned by other packages (@litchar{"err-internal"} included).}

@defproc[(oidc-error->app-error [e exn:fail:oidc?]) app-error?]{

Builds the keel error for an @racket[exn:fail:oidc].}

@defproc[(internal-error->app-error [e exn:fail?]) app-error?]{

Builds @litchar{"err-internal"} for a failure outside this package's
taxonomy; the data carries nothing a protocol could act on.}

@defproc[(with-keel-errors [thunk (-> any)]) any/c]{

Runs @racket[thunk] and returns its value, or the keel error for a
failure. Contract violations stay exceptions: they report a caller
bug, not a condition a client can handle.

@racketblock[
(with-keel-errors (lambda () (discover-issuer issuer)))
;; => provider-metadata, or (app-error "err-network" "..." (hash ...))
]

@history[#:changed "0.5" @elem{Added.}]}

@section{Roadmap}

Later slices add the authorization-code + PKCE flow (web redirect,
native loopback, CLI device flow).
