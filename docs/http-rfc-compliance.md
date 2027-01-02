# qpx HTTP RFC compliance matrix

This document is the authoritative release record for qpx HTTP conformance. It
covers the HTTP core, extensions, authentication and authorization boundaries,
QUIC and HTTP/3 dependencies, tunnels, WebSocket, WebDAV, and shared protocol
foundations. A row is releasable only when its named contract is green in the
same commit. Passing a parser unit test alone does not imply protocol-wide
conformance.

## Conformance status

- `complete`: the applicable qpx roles and protocol paths are implemented and
  are required by the release gates in this document.
- `external-authority`: qpx implements the resource-server or PEP side while
  identity, token issuance, session, MFA, or policy authority remains external.
- `transport-library-with-contract`: a pinned transport or TLS implementation owns wire-level
  mechanics and qpx owns configuration, limits, parity, and interoperability
  gates.
- `not-applicable`: the specification assigns a responsibility to a user agent,
  identity provider, authorization server, or another component outside qpx.
- `not-enabled`: qpx deliberately refuses the mechanism on every applicable
  path; the refusal is implemented and release-gated, while the capability
  itself is neither advertised nor enabled.

The status vocabulary above is exhaustive: there is no public `partial` status.
A capability that has not passed every applicable release gate is not advertised
or enabled in a release build.

## Classification

- `native`: qpx parses, validates, enforces, or serves the protocol behavior.
- `external-authority`: qpx enforces a provider-neutral result obtained through
  a standard or explicitly mapped external interface.
- `transport-library-with-contract`: a transport dependency supplies the wire
  implementation and qpx owns configuration, limits, and interoperability tests.

External product names are not part of the production domain model. Policy
integration is expressed through AuthZEN, explicit schema mapping, and configured
service authentication. qpx currently supports trusted-header and verified
reverse-mTLS identity mapping, configured external Bearer JWT/JWKS and OAuth
introspection verification with optional RFC 9449 DPoP, and configured signed
JWT assertion verification from static key material. qpx owns proxy-edge
verification, while identity issuance, login, session/token lifecycle, MFA, and
user-level policy authority remain external.

## Product-role applicability

| qpx role | Owned conformance scope | Explicitly outside the role |
|---|---|---|
| Forward proxy / PEP | request routing, policy enforcement, CONNECT, cache, forwarding metadata, protocol translation, trusted-header mapping | identity issuance, sessions/tokens, local user-policy authority |
| Reverse proxy / edge | TLS termination and client-certificate verification/mapping, external decision enforcement, cache, upstream selection, response policy | identity issuance, sessions/tokens, local user-policy authority |
| Origin server in qpxd | local responses, static and WebDAV resources, API metadata, HSTS, Problem Details | general identity-provider services |
| Transparent proxy / MITM | applicable HTTP semantics after protocol identification or authorized TLS inspection | semantics unavailable without inspection |
| Dynamic execution in qpxf | CGI, FastCGI, SCGI, and WASM execution with explicit verified-context opt-in | routing authority, WebDAV semantics, IdP/PDP integration |

An RFC row applies to every role and HTTP version for which that protocol
element is meaningful. Tests named in the row are supplemented by the
HTTP/1.1, HTTP/2, and HTTP/3 × forward, reverse, transparent, MITM, and origin
contract matrix. A non-applicable combination is recorded as such by the test
matrix rather than silently treated as passing.

## Complete RFC inventory

This inventory is the index of every RFC covered by the qpx HTTP conformance
program. Detailed contracts and evidence follow in the corresponding sections.

| Area | RFCs | qpx status | Detailed scope |
|---|---|---|---|
| HTTP semantics and versions | 9110, 9111, 9112, 9113, 9114 | complete / transport-library-with-contract | semantics, cache, HTTP/1.1, HTTP/2, HTTP/3 |
| Methods and status codes | 5789, 6585, 7725, 8297, 10008 | complete | PATCH, additional status codes, Early Hints, QUERY |
| Incremental forwarding | 10036 | complete | RFC 10036 Sec 3 `Incremental: ?1` remains on non-buffering streaming paths. Request and response policy refuse required pre-forward body inspection or unknown exact-size observation before reading with 501 and Proxy-Status `error=incremental_refused`; known-size-only and ended-body observations remain eligible. Buffered QUERY request cache-key generation is also refused. When the shared request-concurrency ceiling rejects `Incremental: ?1`, qpx keeps 429 and adds Proxy-Status `error=connection_limit_reached` (Sec 4.2), including on HTTP/1.1 and HTTP/2 forward CONNECT and conventional CONNECT, extended CONNECT, and CONNECT-UDP over HTTP/3. Quota-based 429s retain Retry-After without this error, and no incremental-only limit is introduced. No end-to-end incremental forwarding or upstream guarantee. |
| Early data | 8470 | not-enabled | ingress keeps `max_early_data_size = 0`; TCP TLS does not bridge accepted early bytes into HTTP, H3 waits for handshake, and no request-level `Early-Data`/425 policy exists |
| Fields and metadata | 10025, 6266, 7239, 7240, 7838, 8288, 8594, 8942, 9209, 9440, 9651, 9745, 9842 | complete | server/intermediary Cookie and Set-Cookie field handling and response hardening, disposition, forwarding, preferences, links, Client Hints, client certificates, proxy metadata, cross-host Alt-Svc with exact `h3` protocol matching, origin TLS identity, Alt-Used, 421 eviction and HTTPS fallback (address-pinned origins neither use nor populate the Alt-Svc cache), structured fields, dictionary compression |
| Cache extensions | 5861, 8246, 9211, 9213, 9875 | complete / opt-in | stale controls, immutable, Cache-Status, targeted controls, origin-scoped Cache Groups |
| Authentication and integrity | 6797, 7617, 9421, 9530, 9931 | complete / external-authority | HSTS, optional local Basic, message signatures, digest fields, optimistic-data safety |
| Decision-service client security | 6749, 7519, 8705 | external-authority | qpx client credentials, optional signed client assertions, and TLS client authentication for configured external services |
| HTTP API design | 9205, 9457 | complete | API design validation and Problem Details |
| QUIC and HTTP/3 | 9000, 9002, 9204, 9218, 9221 | native / transport-library-with-contract / complete | QUIC transport, recovery, QPACK; HTTP/3 admission uses initial Priority urgency, ignoring `i`, making a waiting urgency eligible after 8 bypasses and serving it within 15 admissions including up to 7 competing urgency buckets. Opt-in active response scheduling is available (see RFC 9218 below); DATAGRAM (QUIC v1 and reserved-version negotiation via quinn) |
| QUIC TLS handshake | 9001 | transport-library-with-contract | RFC 9001 §4.1.3 handshake-space validation is unverified in the current pinned adapter; see the detailed entry below. |
| MASQUE and tunnels | 9297, 9298, 9484 | complete | HTTP Datagrams and Capsule fallback plus CONNECT-UDP and CONNECT-IP over HTTP/3 |
| WebSocket | 6455, 8441, 9220 | complete | HTTP/1.1 Upgrade and HTTP/2/HTTP/3 extended CONNECT. WebSocket-specific handshake validation runs on H1, H2 and HTTP/3, which relays `:protocol` tokens through its generic extended-CONNECT handler. The HTTP/3 smoke test is repository-local and does not establish external interoperability. |
| WebDAV and CalDAV | 3253, 3744, 4791, 4918, 5323, 5689, 5842 | complete | versioning, ACL, calendars, core DAV, search, MKCOL, bindings |
| Shared foundations | 3986, 6838, 7301, 8446, 8879 | complete / transport-library-with-contract | URI, media types, ALPN, TLS 1.3, certificate compression |

### HTTP core

| RFC | Classification | Implemented contract | Evidence |
|---|---|---|---|
| 9110 | native | shared semantics, methods, status codes, fields, conditional requests, ranges, authentication framework, and one canonical Content-Length field line at every writer | `qpx-http` protocol tests and `qpxd/tests/http_rfc_contract.rs` |
| 9111 | native | cache keying, freshness, validation, invalidation, Vary, Age, and warning behavior. `If-Match` and `If-Unmodified-Since` bypass reuse for origin evaluation. Cache-owned 304s check ETag first, then Last-Modified. Conflicts and 304s to unconditional cache fetches return 502. A successful condition without matching update validators permits one replay without adopting new validators or extending freshness. | `qpxd-cache` unit/scenario tests and RFC cache contracts |
| 9875 | native / opt-in | combined RFC 9651 String lists for Cache-Groups and Cache-Group-Invalidation; group invalidation of matching Vary generations is scoped to normalized origin and cache namespace, applies only to unsafe-method responses, and is disabled by default | `groups::tests`, cache-group storage/revalidation/invalidation tests; no cross-origin or independent-cache synchronization |
| 9112 | native | strict HTTP/1.1 framing, connection lifecycle, trailers, Upgrade, CONNECT, absolute-form authority/target handling, and empty-path/asterisk-form OPTIONS normalization | H1 codec tests, target-form validation, smuggling regressions, configured-upstream/direct-origin E2E, and the Hyper H1 `max_header_size` helper (`qpx-http` `protocol::common`, fixture-derived allowance, unset preserves Hyper default) |
| 9113 | transport-library-with-contract | pinned h2 transport with non-poisoning low-contention stream locks; HTTP/2 framing, stream lifecycle, extended CONNECT, limits, and forward/reverse/transparent paths | qpxd HTTP/2 codec lifecycle tests; HTTP/2 contract, E2E, and comparative performance suites |
| 9114 | native / transport-library-with-contract | HTTP semantics over QUIC, control streams, settings, QPACK, pseudo-header validation (:authority/Host same-value and :path form), `H3_MESSAGE_ERROR` resets for Content-Length overrun/underflow, and `H3_FRAME_ERROR` connection close when a clean FIN truncates a frame payload. Both clients and servers use protocol initial values for ordinary requests without waiting for SETTINGS; extended CONNECT waits for peer SETTINGS before sending `:protocol` and deciding whether to register an HTTP datagram route. CONNECT-UDP/CONNECT-IP fail closed unless `H3_DATAGRAM` is enabled. The HTTP/3 field-section cap defaults to 128 KiB and is shared by listeners and upstream client sessions (`runtime.h3_max_field_section_size_bytes`). | qpxd H3 cap test; qpx-h3 `Settings` and QPACK encoder/decoder, including `encoder_instruction_consumption_spans_chunks_without_replaying_bytes`; request-admission and datagram CONNECT e2e tests, including client `ordinary_request_before_settings_extended_connect_waits`, `extended_connect_settings_timeout_preserves_an_existing_request`, and server `request_uses_initial_peer_settings_before_delayed_settings`, `connect_udp_relays_capsules_and_datagrams`, and `extended_connect_relays_bytes_and_datagrams`; qpxd forward H3 `forward_h3_qpx_extended_connect_websocket_smoke`; `request_content_length_underflow_at_fin_resets_with_h3_message_error`, `response_content_length_mismatch_resets_with_h3_message_error`, qpx-h3 client/server wire regressions for clean-FIN truncation of HEADERS, DATA, and ignored frames; external H3 GET-only smoke |

### HTTP/1 raw framing guards

The H1 request head is framed only by CRLF line endings and field lines with no
whitespace before the colon (RFC 9112 sections 2.2 and 5.1). Both the generic
H1 codec and the reverse listener's raw fast path refuse bare LF in heads. A
head carrying bare LF, whitespace before a field-name colon, or conflicting
Transfer-Encoding with Content-Length is rejected before the service runs: the
edge answers 400 with `Connection: close`, and pipelined bytes after the
rejected head never reach the service. A Transfer-Encoding list whose final
coding is not `chunked`, or that applies `chunked` more than once (RFC 9112
section 6.1), is rejected the same way so repeated chunking cannot desync the
request body against the next hop. Chunked trailers are parsed from the body
while the service may already be running. A bare LF in trailers stops body
processing and prevents connection reuse, but RFC 9110 section 6.5 does not let
a late trailer unmake choices already made from the head or rewrite a response
whose head has been committed; RFC 9112 section 7.1.2 does not require a 400 for
a malformed trailer. qpx therefore does not promise a particular status or
`Connection` header when a trailer failure is discovered after the response has
started. A request whose framing the H1 upstream writer rejects is dropped
rather than returned to the connection pool. A response egressing as
`chunked` drops any `Content-Length` it arrived with, including when both
fields were received together (RFC 9112 section 6.3), so a downstream
recipient cannot frame the same bytes by a different boundary. Evidence:
`raw_fast_path_rejects_bare_lf_head_and_accepts_crlf_head`,
`request_head_parser_rejects_bare_lf_line_endings`,
`request_head_parser_rejects_whitespace_before_field_name_colon`,
`rejected_request_heads_close_without_reaching_service`,
`framing_rejected_h1_request_never_recycles_upstream_connection`,
`h1_chunked_response_drops_conflicting_content_length`, and the existing CL+TE
and bare-LF trailer regressions in the H1 codec tests.

For HTTP/2 or HTTP/3 uploads to HTTP/1.1 origins, announce trailer names in
`Trailer` when sending `Content-Length`. qpx then uses chunked encoding and
still enforces the declared byte count. Without an announcement, qpx keeps
fixed-length framing for origins that require it and cannot forward late
trailers after committing the request head.

## Methods, status codes, and fields

| RFC | Classification | Implemented contract | Evidence |
|---|---|---|---|
| 5789 | native | PATCH semantics, invalidation, `Accept-Patch` | `protocol::method`, RFC contract suite |
| 10008 | native | safe/idempotent QUERY, cache key binds request body plus Content-Type, Content-Encoding, Content-Language, and Content-Location; never 0-RTT | `query_cache_digest_includes_content_and_representation_metadata`, `query_cache_digest_includes_content_location`, `query_content_digest_selects_variant_without_fragmenting_primary_index`, `query_is_safe_idempotent_and_content_keyed` |
| 10036 | native | RFC 10036 Sec 3 Boolean `Incremental: ?1` is relayed on existing non-buffering streaming paths. When request rules, HTTP Guard, or late response-policy request context require full-body inspection—or an exact-size rule needs an unknown length—forward, reverse, intercepted/MITM, and transparent paths refuse before reading with 501 and Proxy-Status `error=incremental_refused` (Sec 4.1). The shared response-rule path likewise returns 501 with the same Proxy-Status error before polling a response body if rule evaluation requires the full body or an unknown exact size. Known-length size-only observations and ended/empty bodies do not trigger refusal; unrelated response capture is not a policy refusal. Cached QUERY body-derived request cache-key buffering is also refused. `?0`, absent, malformed/non-Boolean, or repeated fields do not trigger this refusal, preserving configured observation behavior. When the shared request-concurrency ceiling rejects `Incremental: ?1`, qpx keeps 429 and adds Proxy-Status `error=connection_limit_reached` (Sec 4.2), including on HTTP/1.1 and HTTP/2 forward CONNECT and conventional CONNECT, extended CONNECT, and CONNECT-UDP over HTTP/3. Quota-based 429s retain Retry-After without this error. No separate incremental-only limit is introduced, and ordinary rate-limit responses are unchanged. This does not promise end-to-end incremental forwarding or upstream support. | `incremental_response_policy_*`, `incremental_tests`, `request_observation_refuses_incremental_only_when_buffering_is_needed`, `forward_incremental_request_size_rule_refuses_only_when_buffering_is_needed`, `forward_incremental_http_guard_refuses_before_body_observation`, `forward_incremental_refuses_late_observation_for_response_rules`, `mitm_incremental_request_size_rule_refuses_before_reading`, `transparent_incremental_request_size_rule_refuses_before_reading`, `forward_query_cache_tests`, reverse query-cache tests, `reverse_guard_route_refuses_incremental_before_body_polling`, `incremental_concurrency_rejection_signals_connection_limit`, `classic_h2_connect_signals_incremental_concurrency_rejection`, `qpxd/tests/forward_e2e/h3.rs` (HTTP/3 CONNECT/CONNECT-UDP tests), `h3_connect_concurrency_signals_incremental_but_not_session_quota` (helper-level quota distinction), `proxy_status::tests` |
| 6585 | native | 428 policy, 429, 431, CAPPORT-only 511 | qpxd protocol/config tests and RFC contract suite |
| 7725 | native | policy-generated 451 with legal-information `Link` | API metadata and local-response contract tests |
| 8297 | native | generation and relay of 103 across supported HTTP paths; raw reverse HTTP/1 emits hints before waiting for the final head | informational-response RFC scenarios and downstream/origin handshake regression |
| 8470 | native | Inbound 0-RTT remains disabled: TCP, MITM, reverse TLS, and QUIC server configs pin `max_early_data_size = 0`. The current `tokio-rustls` accept path passes a normal TLS stream to HTTP without bridging rustls's separate `ServerConnection::early_data()` reader; the H3 listener awaits the QUIC handshake before H3 request handling and does not use `Connecting::into_0rtt`. Outbound TLS/QUIC clients wait for handshakes and do not send 0-RTT (the rustls client setting remains at its default `false`). qpx has no request-level `Early-Data` policy, replay-safety classification, origin-capability contract, or RFC 8470-specific 425 generation/retry policy. RFC 8470 §§3, 5.1–5.2, and 6.1–6.4 require replay-aware processing and intermediary signaling; method alone does not establish resource safety. Enabling `max_early_data_size` alone could lose TCP early bytes and would not supply a safe gateway contract, so early data stays disabled until transport delivery and `Early-Data`/425/replay policy are implemented and tested across applicable roles | `qpx_core::tls::tests::tls_server_configs_disable_early_data` asserts TCP and MITM configs; `qpxd::reverse::tls::accept::tests::reverse_tls_server_config_disables_early_data` asserts reverse TLS; `qpxd::http3::quic::tests::h3_server_tls_config_disables_early_data` asserts QUIC |
| 10025 | native | intermediary Cookie and Set-Cookie field preservation plus opt-in Set-Cookie response hardening; user-agent storage/retrieval and session authority are outside qpx | `cookie_policy::tests` |
| 6266 | native | strict Content-Disposition parser/serializer and extended filename handling | `content_disposition::tests` |
| 7239 | native | strict Forwarded codec and configured trusted-chain handling | `forwarded::tests`, qpxd forwarded tests |
| 7240 | native | strict Prefer parser/serializer | `prefer::tests` |
| 8288 | native | Link generation and validation for API lifecycle metadata | `api_metadata::tests` |
| 8942 | native | validated Accept-CH and Critical-CH, including critical-subset consistency | `browser_policy::tests` and browser-origin E2E |
| 9440 | native | opt-in Client-Cert and ordered Client-Cert-Chain generation from the authenticated TLS peer; inbound spoofing rejection and bounded X.509/field sizes | `client_cert::tests` and reverse route policy tests |
| 9651 | native | shared Structured Fields codec; duplicate dictionary members use last-member semantics | `structured_fields::tests` |
| 9209 | native | Proxy-Status append on proxy responses only | `proxy_status::tests`, response-path tests |
| 8594, 9745 | native | validated Sunset and Deprecation route metadata with Link integration | `api_metadata::tests` |
| 9842 | native | HTTPS/same-origin/freshness/hash policy, dcb/dcz, bounded dictionary cache | `compression_dictionary::tests`, response-compression tests |

## Cache, integrity, authentication, and API behavior

Cache writeback checks a valid declared `Content-Length` against the streamed
cache mirror before a backend can publish the body, metadata, or variant index.
Short and overlong bodies are not stored; malformed or conflicting length fields
bypass storage. This check does not change the primary/client response stream.
HEAD and body-forbidden responses (1xx, 204, 205, 304, and successful CONNECT)
are excluded from the byte comparison, consistent with response normalization.
Disk writes publish only after successful stream completion, and Redis writes
stage under an expiring temporary key before rename. An HTTP cache gateway must
likewise publish only after receiving the complete PUT body: a mirror error
aborts the chunked request without its terminating chunk.

| RFC | Classification | Implemented contract | Evidence |
|---|---|---|---|
| 5861 | native | stale-while-revalidate and stale-if-error | `qpxd-cache` freshness/scenario tests |
| 8246 | native | immutable response handling | `qpxd-cache` directive/freshness tests |
| 9211 | native | each qpx cache appends its own named Cache-Status member | cache RFC scenarios |
| 9213 | native / CDN opt-in | `Qpx-Cache-Control` takes precedence over `Cache-Control` / `Expires`. The generic cache ignores and forwards `CDN-Cache-Control`; explicit CDN mode targets it after `Qpx-Cache-Control`. | `qpxd-cache` directive and lookup policy tests |
| 7617 | native | optional local Basic authentication | authentication contract tests |
| 6797 | native | reverse TLS origin HSTS policy | `hsts::tests` and response module tests |
| 9421 | native | generic HTTP message signing/verification and external-service request signing | decision-service signature tests |
| 9530 | native | Content-Digest/Repr-Digest parse, generation, verification, and cache association across bodyless, range, and revalidated responses | `digest_fields::tests`, body-spool, cache replay, and revalidation tests |
| 9205 | native | origin API configuration lint | configuration validation tests |
| 9457 | native | machine-readable qpx origin errors use Problem Details | `problem::tests`, local response tests |

### No-Vary-Search (Internet-Draft)

The cache implements [draft-ietf-httpbis-no-vary-search-11][nvs-draft], in the
RFC Editor queue as of 2026-12-01; it is not a published RFC. Exact URI lookup
comes first. An origin can opt in to query equivalence when scheme, authority,
and the path components produced by WHATWG URL parsing match, including
standard dot-segment normalization. Cached field values are replayed verbatim.
Absent, invalid, and default-equivalent policies retain exact
query matching; a newer non-empty invalid field can still suppress older
policies.
The bounded secondary index never bypasses `Vary`, freshness, or request
cache controls. It widens response reuse matching only: under RFC 9111
Section 4.3.1, validators are sourced from the same target URI, so a stale
equivalent-query candidate is fetched without its validators and a 304 for that
alternate URI cannot refresh the stored candidate. Stale-while-revalidate can
still serve the origin-permitted stale response, while its background fetch is
unconditional for the requested URI. If index publication is uncertain, the
cache uses exact URI matching only.

[nvs-draft]: https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-no-vary-search-11

### Provider-neutral decision-service client

qpx supports configured OAuth2 client-credentials authentication for external
decision-service calls. It can authenticate the decision-service connection
using OAuth client-credentials methods, including `private_key_jwt` client
assertions when configured, TLS, or mTLS. These credentials authenticate qpx
to the token or decision-service endpoint; they do not validate the proxy
caller's user credential.

Configured external Bearer sources support JWT verification through a
configured JWKS endpoint (asymmetric algorithms only, issuer/audience/`exp`/
`nbf` validation, bounded unknown-key refresh) and opaque-token OAuth
introspection (a boolean `active`), with malformed or invalid credentials
failing closed as `401` with
`WWW-Authenticate: Bearer error="invalid_token"` and authority failures as
`502`. Optional RFC 9449 DPoP resource-server validation verifies the `DPoP`
authorization/proof relationship, embedded public-key signature, actual
method/URI, `ath`/`cnf.jkt` token binding, nonce, and bounded replay state,
returning `DPoP` 401 challenges without exposing credentials. Configured
`signed_assertion` sources verify compact JWT assertions from an explicit header
using static HMAC or public-key material from environment variables
(HS256/384/512, RS256/384/512, ES256/384, EdDSA), with optional
issuer/audience, required `exp`, optional `nbf`, configured clock skew, and
claim mapping; an invalid present assertion fails closed as generic `401`
ProblemDetails without exposing token or claim details, and the configured
assertion header is not stripped by trusted-header sanitization. qpx also
supports explicitly configured trusted-header and verified reverse-mTLS subject
mapping into configured external decision context; those mappings are not a
local user-policy decision. qid remains responsible for identity issuance,
sessions, tokens, user-level policy, and identity audit. qpx excludes incoming
`Authorization`, `Proxy-Authorization`, and `Cookie` values from external
decision-service signals, logs, audit records, and QPX-IPC metadata; a bearer
source contributes only mapped claims to identity context and does not strip a
verified request's `Authorization` before forwarding.

External authorization supports the provider-neutral `authzen` and
`schema_mapped_http` drivers. Effects are mapped to `QpxEnforceableEffectV1`,
validated against declared capabilities and local allowlists, and fail closed.

## HTTP/2, HTTP/3, QUIC, tunnels, and WebSocket

| RFC | Classification | Implemented contract | Evidence |
|---|---|---|---|
| 9204 | native / transport-library-with-contract | QPACK uses the qpx-h3 stack with a 128 KiB default field-section cap shared by listeners and upstream clients (`runtime.h3_max_field_section_size_bytes`). QPACK retains never-index markings on ordinary headers and trailers. Pseudo-fields are reconstructed without sensitivity metadata; the h2 HPACK decoder does not expose incoming never-index flags. | qpxd `h2_and_h3_header_caps_match_h1_edge_cap`; qpxd QPX handler settings; qpx-h3 QPACK tests, `Settings` default, and field-section decoder |
| 9218 | native | qpx-h3 parses initial Priority and PRIORITY_UPDATE and exposes the latest per-request value. HTTP/3 admission uses initial urgency (`u`, default 3), ignores `i`, preserves FIFO within urgency, and serves a continuously waiting urgency within 15 admissions (an 8-bypass threshold plus at most 7 competing urgency buckets). Active responses share service equally by default. `http3.response_priority_enabled` opts into strict initial urgency for non-CONNECT responses with fair ties but possible starvation across levels. HTTP/3 does not schedule on PRIORITY_UPDATE. qpxd HTTP/2 does not schedule locally on Priority, and locked h2 0.4.21 ignores unknown PRIORITY_UPDATE frames. These are advisory scheduling choices, not a claim of RFC 9218 conformance or performance improvement; the RFC permits servers to ignore client priority signals. | qpx-h3 protocol-control, admission and Quinn response-priority tests (incl. paired pending-data on/off ordering `response_priority_orders_pending_data_under_constraint`); qpxd HTTP/2 request conversion and h2 0.4.21 unknown-frame decoder |
| 9000, 9002 | transport-library-with-contract | QUIC transport and loss-recovery behavior with qpx resource limits | qpx-h3 E2E and interop lane |
| 9001 | transport-library-with-contract | In pinned `quinn-proto` 0.11.19, the Quinn Rustls adapter calls `read_hs` without passing packet-number-space identity while the QUIC assembler supplies CRYPTO chunks from per-space streams. Existing qpx-h3 E2E and interoperability gates do not establish RFC 9001 §4.1.3's requirement to treat unconsumed earlier-level CRYPTO data at a higher-level transition as `PROTOCOL_VIOLATION`; this behavior remains unverified pending upstream integration and focused tests. This is an evidence gap, not a demonstrated protocol violation or exploit. | qpx-h3 E2E and interop lane; pinned `quinn-proto` 0.11.19 adapter |
| 9221 | transport-library-with-contract | bounded QUIC DATAGRAM handling | qpx-h3 datagram tests |
| 9297 | native | HTTP Datagrams, context IDs, Capsule fallback; Capsule-Protocol Boolean Structured Field parsing | shared protocol semantics unit tests; HTTP/3 datagram/capsule tests |
| 9298 | native | HTTP/3-only CONNECT-UDP URI template, flow policy, and chained relay; no HTTP/1.x CONNECT-UDP endpoint or optimistic-datagram path; single target per tunnel with non-zero Context IDs dropped fail-closed; LISTEN-style multi-target and ECN/DSCP context extensions not supported | HTTP/3 MASQUE tests |
| 9484 | native | Forward-proxy CONNECT-IP capsules, MTU/CIDR policy, chained relay, Linux TUN, macOS utun, and Windows Wintun. | qpxd feature-capability gate; CONNECT-IP relay/device tests; platform and interop lanes |
| 6455, 8441, 9220 | native | HTTP/1.1 Upgrade and HTTP/2/HTTP/3 extended CONNECT. WebSocket-specific handshake validation runs on H1, H2, and HTTP/3. | H1 forward/reverse WebSocket E2E; H2 forward-proxy WebSocket extended-CONNECT E2E; H3 WebSocket extended-CONNECT E2E; generic handler: `qpxd/src/forward/h3/connect/mod.rs` |
| 9931 | native | An HTTP/1.1 proxy server closes a rejected CONNECT without processing subsequent requests. This close requirement is CONNECT-specific; RFC 9931 does not require an ordinary rejected Upgrade to close. | `rejected_connect_closes_http1_connection`; HTTP/1 response serializer CONNECT policy |

Capsule-Protocol negotiation requires exactly one field occurrence containing a
Boolean true Structured Field Item. Valid unknown parameters are ignored. Absent,
false, non-Boolean, malformed, comma-list, and repeated fields are treated as
absent; CONNECT-UDP and CONNECT-IP paths that require negotiation reject them.
Generated negotiation fields remain canonical `Capsule-Protocol: ?1`. qpxd's feature-capability validation rejects `http3.connect_ip.enabled` when HTTP/3 support is unavailable.

The CONNECT-UDP idle timeout defaults to 120 seconds per RFC 9298 section 3.1's
guidance not to close inactive UDP sockets after less than two minutes. It is
operator-configurable via `connect_udp.idle_timeout_secs`; choosing a shorter
value, for example in a constrained test or development setup, is a deliberate
departure from that guidance. CONNECT-IP has its own operator-configurable idle
timeout, `connect_ip.idle_timeout_secs` (default 120 seconds), which governs both
CONNECT-IP relay paths: local device termination and the chained stream relay. The
runtime clamps each effective interval to 30 days: a larger configured value is
clamped before any idle timer starts, so for both protocols the initial idle period
and every activity-based reset use the same effective interval. The current deadline
also bounds CONNECT-IP device writes, CONNECT-UDP bandwidth waits and socket
writes, and HTTP/3 capsule writes for both protocols.
A stalled capsule write resets the sending direction rather than ending it with FIN.
RFC 9298's two-minute guidance applies only to CONNECT-UDP; RFC 9484 defines no
such floor for CONNECT-IP.

Direct CONNECT-UDP disables fragmentation
on Linux, Android, Apple platforms, FreeBSD and Windows and refuses to open a
target socket if this cannot be enforced. A packet exceeding the target path MTU
is dropped; a context-zero payload over 65,527 bytes resets the request stream.

When forwarding QUIC DATAGRAM frames over another DATAGRAM-capable hop,
qpx drops frames that exceed that hop's limit rather than converting them to
reliable capsules (RFC 9297). Capsule-only hops still use capsules.

CONNECT-IP control messages and every relayed IP packet are checked against the
configured address families, source/destination CIDRs, range containment, and
MTU. Unknown datagram contexts and packets that fail validation are dropped
without closing the tunnel, whether carried by QUIC or capsules. A prefix or route that merely has an allowed endpoint but escapes the
configured CIDR is rejected. Assignments and route advertisements apply to the
recipient's source and destination CIDRs respectively. Local devices confirm
explicit permitted prefixes only; wildcard requests and denied prefixes receive
an individual refusal (0.0.0.0/32 or ::/128) with the original request ID.

## WebDAV and origin execution

| RFC | Classification | Implemented contract | Evidence |
|---|---|---|---|
| 4918 | native | resources, properties, locks, atomic COPY/MOVE, bounded multistatus | qpx-webdav unit and DAV integration lane |
| 5323 | native | bounded basicsearch | qpx-webdav search tests and DAV integration lane |
| 3253 | native | version resource, checkout/checkin/update/merge state | qpx-webdav version tests |
| 3744 | native | qpx-webdav ACL evaluation over a caller-supplied verified context: a resource without its own ACL inherits the nearest ancestor collection's, denying by default, so a collection ACL protects its members and their searches; ACE inheritance flags and protected ACLs are not modeled; the library does not authenticate users | qpx-webdav ACL tests |
| 4791 | native | calendar collection/query/free-busy and iCalendar validation | qpx-webdav CalDAV tests and CalDAV integration lane |
| 5689 | native | Extended MKCOL | qpx-webdav tests |
| 5842 | native | BIND/UNBIND/REBIND and cycle rejection | qpx-webdav binding tests |

`qpx-webdav` is an origin service embedded by qpxd. qpxf is only the dynamic
execution substrate for CGI, FastCGI, SCGI, and WASM. Neither component knows an
IdP or PDP product name. qpx-webdav consumes a verified request context supplied
by its caller but does not authenticate users. qpxd can map configured identity
context for external edge decisions, but that context is not automatically
passed to the WebDAV principal/ACL interface; its reverse WebDAV route does not
authenticate a user. Deployments needing user-specific WebDAV ACLs must use an
identity-aware WebDAV backend or gateway. Verified
identity and authorization-decision metadata remain separate QPX-IPC values;
qpxd forwards available metadata to a handler only by explicit opt-in.

The filesystem store pins the configured root directory at open and resolves
resources through acquired parent-directory capabilities, one component at a
time. Reads and directory traversal reject symlinks (including links whose
target is inside the root); metadata, listing, PUT, MKCOL, COPY, MOVE and DELETE
use those capabilities rather than reconstructing absolute resource paths.
PUT installs a uniquely created temporary file by same-parent atomic rename.
Recursive COPY rejects nested links; recursive DELETE unlinks nested links
without traversing them, while explicitly addressed links are rejected.
Configured ancestor symlinks are allowed during startup, but a linked root leaf
is not. The `root()` path is advisory, not filesystem authority.

Replacing the root, a root ancestor, or an acquired parent after open cannot
redirect operations to a substituted directory or link. An already acquired
directory object remains authorized if a local actor renames it; on Windows,
retained directory handles may instead prevent replacement with a sharing
violation. This boundary does not prevent hard-link aliases, privileged mount
changes, or direct modification of file bytes by local writers. The repaired
replacement scenario requires local filesystem replacement access, not merely
remote HTTP access. Deterministic Linux regressions cover root/ancestor/parent
replacement and outside sentinels; native Windows build/test remains necessary
to validate platform-specific handle behavior.

Metadata mutations use redb transactions. OPTIONS/DAV advertises only
implemented capabilities.

## Web-platform behavior

CORS is defined by the WHATWG Fetch Standard rather than an RFC. Reverse routes
can own a validated CORS policy for upstream, weighted, IPC, local-response, and
WebDAV targets. qpx handles matching preflights without invoking the target,
uses the requested method for route selection, enforces credential/wildcard and
`Authorization` wildcard restrictions, and makes the route policy authoritative
over target response fields. Private Network Access preflight support is explicit
and disabled by default; it is a legacy web-platform extension superseded by
permission-gated Local Network Access. Evidence is provided
by `qpx_core::cors::tests`, reverse transport CORS tests across HTTP/1.1,
HTTP/2, and HTTP/3, configuration validation tests, and the checked
`reverse-cors-origin.yaml` sample.

Reverse routes can additionally enforce Fetch Metadata before origin dispatch
and publish authoritative CSP, Referrer-Policy, Permissions-Policy, COOP, COEP,
CORP, nosniff, Origin-Agent-Cluster, Clear-Site-Data, Reporting-Endpoints,
Timing-Allow-Origin, Accept-CH, and Critical-CH fields. Configured fields replace
conflicting target values. Fetch-dependent responses carry the corresponding
`Vary` fields. The built-in Reporting API collector accepts bounded
`application/reports+json` batches, rejects malformed payloads, and emits
structured logs and `qpx_browser_reports_received_total` metrics. Cookie policy
can enforce Secure, HttpOnly, SameSite, and Partitioned attributes on every
Set-Cookie field while preserving the cookie-pair value and validated extension
attributes. Evidence is
provided by `browser_policy::tests`, `cookie_policy::tests`, reverse collector
tests, and `scripts/e2e-browser-origin.sh` using an unmodified headless browser.

RateLimit and RateLimit-Policy fields implement the current IETF draft syntax
behind `experimental_rate_limit_fields: true`. The opt-in requires fixed quota
metadata, preserves Retry-After, marks generated 429 responses private and
non-storable, and covers rate limit responses for requests, CONNECT, and
HTTP/3 tunnels. It is deliberately not presented as a published RFC.

## Shared foundations

| RFC | Classification | Contract | Evidence |
|---|---|---|---|
| 3986 | native | strict URI/authority and URI-template validation | protocol address and template tests |
| 6838 | native | validated media types in origin/WebDAV/QUERY APIs | codec and qpx-webdav tests |
| 8446 | transport-library-with-contract | TLS 1.3 policy | TLS unit and interoperability lane |
| 7301 | transport-library-with-contract | HTTP/1.1, h2, and h3 ALPN selection | TLS/H2/H3 contract tests |
| 8879 | transport-library-with-contract | rustls installs brotli certificate compression on TCP and QUIC TLS 1.3 configs; peers that do not negotiate brotli receive the ordinary uncompressed certificate chain | qpx-core TLS config test (algorithm lists only; no wire, browser, or compression handshake assertion) |

Zlib certificate compression is intentionally not enabled.

## Release gates

All gates below must pass on one commit before a release is published:

1. `cargo test --workspace --all-features --locked`
2. clippy and rustdoc with warnings denied
3. fuzz smoke and ASan lanes
4. every checked-in configuration sample
5. real AuthZEN/schema-mapped provider matrix using the same qpx binary
6. HTTP/1.1, HTTP/2, and HTTP/3 RFC contract matrix, including the
   Content-Length sender rule: one field line whose value is the resolved
   decimal
7. H3, WebSocket, CONNECT-UDP, and CONNECT-IP interop
8. DAV litmus and CalDAV tester against a real qpxd listener and filesystem/redb
9. memory, file-descriptor, queue, and p95 performance budgets
10. provider-neutral authorization and resource-server contract tests
11. real-browser CORS, Fetch Metadata, browser-security-field, and Reporting API contracts

Platform-specific CONNECT-IP gates run on their native OS. A cross-check that
stops before Rust compilation because the host lacks a Windows SDK is not a
passing Windows gate.
