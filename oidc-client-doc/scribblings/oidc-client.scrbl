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

Transport (@racket[fetch-discovery-document], @racket[jwks-client-refresh!],
@racket[exchange-code], @racket[start-device-authorization],
@racket[poll-device-token]):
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
@item{@racket['pkce-unsupported]: the provider does not advertise S256
(detail: the methods).}
@item{@racket['authorization-response]: the redirect carries neither a
code nor an error.}
@item{@racket['state-mismatch] (detail: the redirect's state),
@racket['authorization-error] (detail: error code, description, URI).}
@item{@racket['token-endpoint-error] (detail: OAuth error code and
description), @racket['invalid-token-response] (detail: field name).}
@item{@racket['unsupported-flow] (detail: the missing metadata field),
@racket['device-expired].}
@item{@racket['loopback-timeout] (detail: seconds),
@racket['callback-request] (detail: the request line).}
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

@section[#:tag "flows"]{Authorization-code + PKCE flow}

The code flow (OAuth 2.0 RFC 6749 section 4.1, OpenID Connect Core 1.0
section 3.1) always carries a PKCE S256 challenge (RFC 7636); the
@litchar{plain} method is never produced. State and nonce are generated
unless given. The token exchange runs through an injectable poster,
and the returned ID token is verified with @racket[verify-id-token]
against the request's nonce before anything is handed back.

@defmodule[oidc-client/pkce]

@defproc[(make-pkce [#:random-bytes random-bytes (-> exact-positive-integer? bytes?)]) pkce?]{
A random 43-character verifier and its S256 challenge.}

@defproc[(pkce-verifier [p pkce?]) string?]{

The verifier, kept in the application and sent only to the token endpoint.}

@defproc[(pkce-challenge [p pkce?]) string?]{

@racket[(base64url-encode (sha256 (string->bytes/utf-8 (pkce-verifier p))))].}

@defproc[(valid-code-verifier? [v any/c]) boolean?]{

True for a string of 43 to 128 unreserved characters (RFC 7636 section 4.1).}

@defmodule[oidc-client/flow]

@defproc[(make-authorization-request [metadata provider-metadata?] [client-id string?] [redirect-uri string?]
                                   [#:scope scope (listof string?) '("openid")]
                                   [#:state state string?]
                                   [#:nonce nonce string?]
                                   [#:pkce pkce pkce?]
                                   [#:extra-params extra-params (listof (cons/c string? string?)) '()])
         authorization-request?]{
Builds the request. The authorization URL carries
@litchar{response_type=code}, the client id, the redirect URI, the
scope (which must contain @litchar{openid}), state, nonce and the S256
challenge; @racket[extra-params] are appended verbatim. When the
provider publishes @litchar{code_challenge_methods_supported} without
@litchar{S256}, @racket['pkce-unsupported] is raised. The redirect URI
must be https, or @litchar{http://127.0.0.1:PORT/} / @litchar{http://[::1]:PORT/}
for a native app (RFC 8252 section 7.3); anything else is a contract
error.}

@defproc[(authorization-request-url [request authorization-request?]) string?]{
Where to send the user's browser.}

@defproc[(parse-authorization-response [query string?])
         (or/c authorization-code? authorization-denied?)]{
Parses the query string of the redirect (with or without the leading
@litchar{?}). A @litchar{code} yields @racket[authorization-code]; an
@litchar{error} yields @racket[authorization-denied] with the
provider's error code, description and URI; neither raises
@racket['authorization-response].}

@defproc[(complete-authorization [request authorization-request?]
                                 [response (or/c authorization-code? authorization-denied?)]
                                 [metadata provider-metadata?] [client-id string?] [keys jwks-client?]
                                 [#:post post http-postter/c http-post]
                                 [#:timeout timeout positive? 30]
                                 [#:now now clock/c current-seconds]
                                 [#:algorithms algorithms (listof symbol?) '(RS256)])
         token-response?]{
Runs the second half: a denied redirect raises @racket['authorization-error]
(detail: the error code, description and URI), a state different from the
request's raises @racket['state-mismatch], then the code is exchanged.}

@defproc[(exchange-code [metadata provider-metadata?] [client-id string?] [code string?]
                        [pkce pkce?] [redirect-uri string?] [keys jwks-client?]
                        [#:nonce nonce (or/c #f string?) #f]
                        [#:post post http-postter/c http-post]
                        [#:timeout timeout positive? 30]
                        [#:now now clock/c current-seconds]
                        [#:algorithms algorithms (listof symbol?) '(RS256)])
         token-response?]{
Posts @litchar{grant_type=authorization_code}, the code, the redirect
URI, the client id and the verifier to the token endpoint. A 4xx JSON
body raises @racket['token-endpoint-error] (detail: the OAuth error code
and description); a response missing or misshaping
@litchar{access_token}, @litchar{token_type} (must be Bearer),
@litchar{expires_in}, @litchar{refresh_token} or @litchar{id_token}
raises @racket['invalid-token-response] naming the field; the ID token
is verified against @racket[keys] with the request's nonce.}

@defproc[(refresh-tokens [metadata provider-metadata?] [client-id string?]
                        [refresh-token string?] [keys jwks-client?]
                        [#:scope scope (or/c #f (listof string?)) #f]
                        [#:post post http-postter/c http-post]
                        [#:timeout timeout positive? 30]
                        [#:now now clock/c current-seconds]
                        [#:algorithms algorithms (listof symbol?) '(RS256)])
         token-response?]{
The refresh grant (RFC 6749 section 6): posts @litchar{grant_type=refresh_token},
the refresh token and the client id, plus @racket[scope] when given.
Errors follow @racket[exchange-code]. The ID token of a refresh response
is optional (OpenID Connect Core 1.0 section 12.2): when the provider
sends one it is verified against @racket[keys] (without a nonce), and
@racket[token-response-id-token] is @racket[#f] when it sends none. The
caller should keep the refresh token that comes back, if any.}

@defstruct*[token-response ([access-token string?] [token-type string?]
                            [expires-in (or/c #f exact-integer?)] [refresh-token (or/c #f string?)]
                            [id-token (or/c #f id-token?)] [raw hash?])]{
The verified token response; @racket[raw] is the parsed document.}

@racketblock[
(define request (make-authorization-request metadata "client-1" "https://app.example.com/cb"))
(displayln (authorization-request-url request))   ; open in the user's browser
(define tokens (complete-authorization request (parse-authorization-response query)
                                        metadata "client-1" keys))
(id-token-subject (token-response-id-token tokens))

(define tokens (refresh-tokens metadata "client-1" (token-response-refresh-token tokens) keys))
]

@history[#:changed "0.6" @elem{Added.}]}

@subsection{Loopback listener for native apps}

@defmodule[oidc-client/loopback]

@defproc[(make-loopback-listener [#:port port exact-nonnegative-integer? 0] [#:host host string? "127.0.0.1"])
         loopback-listener?]{
Binds a single-use listener; port @racket[0] picks a free one.}

@defproc[(loopback-listener-redirect-uri [listener loopback-listener?]) string?]{
The redirect URI to put in the authorization request
(@litchar{http://127.0.0.1:PORT/}).}

@defproc[(accept-loopback-callback [listener loopback-listener?]
                                   [#:timeout timeout exact-nonnegative-integer? 300]
                                   [#:page page string? default-page])
         string?]{
Waits for the browser's GET, answers with @racket[page] (an HTML page
by default), closes everything and returns the query string for
@racket[parse-authorization-response]. No request within
@racket[timeout] seconds raises @racket['loopback-timeout]; anything
but a simple GET raises @racket['callback-request].}

@defproc[(loopback-listener-close! [listener loopback-listener?]) void?]{
Closes a listener that was never used.}

@history[#:changed "0.6" @elem{Added.}]}

@section[#:tag "device"]{Device authorization grant}

RFC 8628 for CLIs and headless clients. The provider must publish
@litchar{device_authorization_endpoint}; otherwise
@racket['unsupported-flow] is raised.

@defmodule[oidc-client/device]

@defproc[(start-device-authorization [metadata provider-metadata?] [client-id string?]
                                     [#:scope scope (listof string?) '("openid")]
                                     [#:post post http-postter/c http-post]
                                     [#:timeout timeout positive? 30]
                                     [#:now now clock/c current-seconds])
         device-authorization?]{
Starts the grant and returns the device code, user code, verification
URIs, lifetime and poll interval (never below the RFC minimum of five
seconds).}

@defproc[(poll-device-token [metadata provider-metadata?] [authorization device-authorization?]
                            [client-id string?] [keys jwks-client?]
                            [#:post post http-postter/c http-post]
                            [#:timeout timeout positive? 30]
                            [#:now now clock/c current-seconds]
                            [#:sleep sleep (-> exact-nonnegative-integer? any) sleep]
                            [#:algorithms algorithms (listof symbol?) '(RS256)])
         token-response?]{
Polls the token endpoint until the user authorizes:
@litchar{authorization_pending} waits the interval, @litchar{slow_down}
adds five seconds, @litchar{expired_token} or the lifetime running out
raises @racket['device-expired], any other error raises
@racket['token-endpoint-error]. The resulting ID token (if any) is
verified against @racket[keys]; there is no nonce in this grant.}

@defstruct*[device-authorization ([device-code string?] [user-code string?]
                                  [verification-uri string?] [verification-uri-complete (or/c #f string?)]
                                  [expires-in exact-integer?] [interval exact-integer?]
                                  [issued-at exact-integer?] [raw hash?])]{
The grant as started; show @racket[user-code] and @racket[verification-uri]
(or the complete URI) to the user.}

@racketblock[
(define grant (start-device-authorization metadata "client-1"))
(printf "Open ~a and enter ~a\n" (device-authorization-verification-uri grant)
        (device-authorization-user-code grant))
(define tokens (poll-device-token metadata grant "client-1" keys))
]

@history[#:changed "0.6" @elem{Added.}]}

@section{Roadmap}

The slices of turlamai-labs/jose#1 have landed: discovery, JWKS, ID-token
validation, keel errors, code + PKCE (web and loopback), device flow and
the refresh grant. Next: a reference CLI against the family IdP, and
catalog publication with @litchar{jose} and @litchar{keel}.
