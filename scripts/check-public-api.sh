#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/temp-dir.sh"

if ! command -v cargo-public-api >/dev/null 2>&1 && ! cargo public-api --version >/dev/null 2>&1; then
  echo "cargo-public-api 0.52.0 is required; install with: cargo install cargo-public-api --version 0.52.0 --locked" >&2
  exit 1
fi
if [ "$(cargo public-api --version)" != "cargo-public-api 0.52.0" ]; then
  echo "cargo-public-api 0.52.0 is required" >&2
  exit 1
fi


hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

tmpdir="$(make_temp_dir qpx-public-api)"
trap 'rm -rf "$tmpdir"' EXIT

check_crate() {
  local crate="$1"
  local expected="$2"
  local output="$tmpdir/${crate}.api"

  cargo public-api --manifest-path "$ROOT_DIR/$crate/Cargo.toml" -sss --color never >"$output"
  local actual
  actual="$(hash_file "$output")"
  if [[ "$actual" != "$expected" ]]; then
    {
      echo "public API fingerprint changed for ${crate}"
      echo "expected: ${expected}"
      echo "actual:   ${actual}"
      echo "Review the public API change. If it is intentional, update scripts/check-public-api.sh."
    } >&2
    return 1
  fi
}

# RetryBudgetConfig exposes explicit `retry_percent` and `burst_tokens` bounds for reverse-route
# retry budgets, replacing the reserved ratio/min_retry_tokens fields that were never accepted.
# RuntimeConfig also exposes downstream H3 receive/send window policy as three u64 fields,
# downstream H3 bidirectional and unidirectional stream caps as usize fields, downstream
# QUIC connection-migration policy as a bool, and downstream H2 server header-list and
# stream limits as two u32 fields, and per-runtime cache writeback concurrency as a usize.
# qpx-core exposes opaque owner-backed request/header carriers, owner-safe ordinary-field
# mutation, policy/Vary operations, and `value_members` for parsing borrowed values without
# projecting an owner-backed header map. CORS preflight field mutation accepts owner-backed
# and standard headers without an internal conversion. Response library-hook transfer is
# lossless, separate from the validating codec export. The closed opaque cache-field carrier is
# the fixed-format cache persistence boundary; no generic serde or arbitrary field-pair
# projection is public. Revalidation merging stays within the owner.
# `secure_dir` owns the ancestor ownership/writability policy for resolved directories, so
# shared memory and UDP handoff paths reuse it instead of re-implementing it.
# `text_pattern` owns the workspace-wide glob-set compilation used by prefilter, upstream
# trust, destination sets, reverse TLS host policy and runtime verify exceptions.
# CacheBackendConfig exposes `writer_mode` (default `single_instance`; `shared` is
# limited to Unix disk), `commit_lock_stripes` (default 64) for shared disk-cache
# writers, and `allow_local_only_remote_coordination` (default false) which opts
# into reduced-guarantee single-process remote coordination.
# AcmeDnsHookConfig exposes `timeout_secs` (default 60) to bound DNS challenge hooks.
# AcmeConfig exposes optional `failure_backoff_initial_secs` (default 3600) and
# `failure_backoff_max_secs` (default 86400) with effective-value accessors so the
# ACME failure backoff is configurable without changing omitted-field behaviour.
# qpx-core intentionally exposes `canonical_fields_for_serialization`, the narrow
# owner-based header serialization API used by IPC request metadata, and
# `CompiledMatch::matches_response_size` for known-size response-rule filtering
# before body observation. The cache uses `cache_fields` and `merge_after_304`
# for all eligible field bytes; no separate opaque-field selection API.
# CachePolicyConfig exposes `enable_cache_groups` (default false) for opt-in RFC 9875 support.
# CachePolicyConfig exposes `target_cdn_cache_control` (default false) to opt in to RFC 9213 CDN field targeting.
# CachePolicyConfig exposes `enable_partial_responses` (default false) for opt-in exact-match 206 partial caching.
# ConnectUdpConfig exposes `allowed_destination_cidrs` for opt-in direct HTTP/3
# CONNECT-UDP egress policy; its empty default preserves unrestricted destinations.
# IngressEdgeConfig exposes one root `connect_tcp` policy for H2/H3, and
# Http3IngressEdgeConfig exposes `connect_tcp_enabled` to select only H3 transport.
# RuntimeConfig exposes upgrade_drain_deadline_secs (default unset = unbounded
# graceful drain) for the opt-in seamless-upgrade drain deadline, and
# shutdown_drain_deadline_secs (default 30) to bound normal Unix SIGTERM drains.
# RuntimeConfig also exposes max_connection_duration_ms (default unset =
# unlimited downstream connection age).
# RuntimeConfig exposes http1_max_header_bytes (default 131072) to bound
# HTTP/1 request and raw-origin response header parsing.
# RuntimeConfig also exposes max_upstream_connection_duration_ms (default
# unset = pooled upstream connections reused indefinitely), independent of
# the downstream cap. RuntimeConfig also exposes dns_query_timeout_ms
# (default unset = 2s per query stage) and dns_ttl_fallback_secs (default
# unset = 30s no-TTL refresh delay) for DNS discovery tuning.
# AdaptiveThresholdConfig exposes peer success-rate
# interval, request-volume, host-count, deviation, local-failure and probe
# recovery controls.
# UpstreamDiscoveryConfig exposes nameservers for upstream-specific resolver selection
# and stale_hold_ms (default 30000) to bound how
# long forward-proxy discovery keeps dynamic endpoints without a valid answer.
# qpx-core exposes constant_time::constant_time_eq, the shared hashed constant-time
# byte equality used by qpxr token checks.
# Its text_pattern primitives share exactness, DNS suffix boundaries, and
# ASCII-case-insensitive regex prefixes across prefilter, TLS trust, and destination;
# callers retain their own normalization and the prefilter's case-sensitive parser.
# qpx-core exposes edge identity-source configuration for trusted headers, verified mTLS,
# external Bearer JWT/JWKS and introspection, and configured signed JWT assertions, plus
# optional RFC 9449 DPoP proof primitives and DpopConfig. SignedAssertionConfig adds the
# assertion config for IdentitySourceKind::SignedAssertion, and IdentityClaimsConfig is the
# shared public claim-mapping type used by both Bearer and signed assertions (replacing the
# Bearer-only claims name). qpx verifies external credentials/assertions and maps them into
# its decision-service context; qid retains identity issuance, sessions and user policy.
# The draft-05 WebTransport relay is retired: RateLimitApplyTo::Webtransport* variants
# and the RuntimeConfig webtransport stream/datagram channel capacities are gone.
# `config::input_schema_value` is the one public schema entry point: it derives the
# JSON Schema from the config types themselves (`JsonSchema` impls on the input types),
# replacing the hand-written canonical schema module and its `canonical_schema_value`.
# qpx-core exposes `tls::supported_verify_schemes` as the single owner of the accepted TLS
# verify signature schemes (the qpx-http verifier delegates to it), and qpx-h3 re-exports
# `qpx_http::priority::StreamPriority` (RFC 9218) instead of defining its own copy, so the
# priority type and its dictionary parser have one owner in qpx-http.
# `secure_dir::reject_symlink` is the shared no-follow symlink guard for path writers in
# qpx-core, qpx-observability and the disk cache.
# qpx-core exposes the Connect RPC status code vocabulary (`connect::STATUS_CODE_NAMES`),
# the one list that proxy action and decision-service validation both check.
# OrdinaryHeaderName now also implements FromStr; keep TryFrom<&str> as its delegating API.
# RuntimeConfig exposes h3_max_field_section_size_bytes (default 131072,
# bounded to the QUIC varint range) for the HTTP/3 field-section cap.
# RuntimeConfig exposes transparent_udp_max_active_lanes (default 64),
# transparent_udp_max_pending_datagrams (default 256), and
# transparent_udp_max_pending_per_lane (default 16) to bound transparent UDP work.
# OrdinaryHeaderName::from_static is public: a checked const constructor for fixed
# protocol field names that rejects Content-Length during const evaluation.
check_crate qpx-core 3046cbbb901ea27e0c9a548c9c2af2966ed5ee2113f72f0c652eb8b3c2158ff0
check_crate qpx-auth f4b656e8379bf3fdf5ce79c57fe175db5f39b07936d786457164f088e8cd1032
# qpx-h3 request streams expose abort_connect_stream() so CONNECT-TCP capsule
# violations and abrupt tunnel closure use H3_CONNECT_ERROR, and
# stop_receiving_unneeded_request_body() so a complete early response stops
# unread request bytes with H3_NO_ERROR (RFC 9114 §4.1).
# qpx-h3 Settings exposes `max_connection_duration` (default None = unlimited)
# for the opt-in downstream H3 connection age cap. BACKEND_NAME is gone: the
# backend name is internal, with no public caller.
# qpx-core re-exports `Request` from `http_message::message`, so qpx-h3's listing shows
# that canonical path; no qpx-h3 item was added or removed.
# The same retirement removed Protocol::WebTransport, WebTransportSession, its bidi/uni
# stream wrappers, the OpenStreams webtransport openers, the Settings webtransport
# fields and RequestHandler::handle_webtransport_connect.
# The h3 origin backend runs on qpx-h3, so the client side is public: `ClientSession`
# (a reusable session: open ordinary and extended-CONNECT streams, inflight accounting,
# closure and GOAWAY-drain state), `ClientRequestStream`, and `RequestRecvStream`'s
# `recv_response_head`/`recv_response_with_interim` with the split request stream.
# RequestRecvStream also exposes `stop_receiving_unneeded_request_body()` for
# policy-driven early responses; this is distinct from malformed-message and
# CONNECT-cancellation stop codes.
# qpx-h3 serve_connection takes the configured listener name for server-side stream-DATAGRAM metrics.
check_crate qpx-h3 94779a97094f22b09d93e9dfcb09aed451c79ffd20216100c48f44efe9d6550a
check_crate qpx-acme b820302dee43b06e8705c619014f0e5737d52a73e51f5e4c45f00399da33ae2c
# qpx-observability's listing likewise references qpx_core::http_message::message types,
# so the same qpx-core canonical path change moved its fingerprint; no qpx-observability
# item was added or removed.
check_crate qpx-observability ee1c13e02e67413fc72ea9710ab80ae1490a3bc0a900c7ecb26c3fd40527f6bc
# Structural guard: no direct TcpStream::connect in production code outside
# the staggered dialer (qpx_core::dial).
bash "$ROOT_DIR/scripts/check-dial-sites.sh"
