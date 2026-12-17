# Streaming Configuration

qpx resolves streaming limits in this order:

1. route-level `streaming`, `grpc`, and `sse`
2. listener-level `streaming`, `grpc`, and `sse`
3. `runtime` defaults

The resolved values are used by HTTP/3 request relays, HTTP/3 response senders,
HTTP/1 ingress body channels, response compression, and RPC frame observers.
HTTP/2 uses transport stream flow control directly and has no body chunk channel.

## Runtime Defaults

```yaml
runtime:
  body_channel_capacity: 16
  h3_origin_pool_max_connections_per_origin: 4
  h3_origin_pool_max_inflight_streams_per_connection: 128
  unknown_length_exact_size: reject
  max_grpc_message_bytes: 4194304
  max_grpc_web_trailer_bytes: 65536
  max_grpc_stream_duration_ms: 300000
  sse:
    disable_compression: true
    flush_policy: low_latency
    idle_timeout_ms: 300000
    max_stream_duration_ms: 3600000
    max_line_bytes: 8192
    max_event_id_bytes: 256
```

## Listener And Route Overrides

```yaml
edges:
- kind: reverse
  name: api
  listen: 127.0.0.1:8443
  streaming:
    body_channel_capacity: 32
    body_read_timeout_ms: 30000
    body_send_timeout_ms: 30000
  grpc:
    max_message_bytes: 16777216
    max_web_trailer_bytes: 65536
    max_stream_duration_ms: 300000
    observe_messages: true
  sse:
    disable_compression: true
    flush_policy: low_latency
    idle_timeout_ms: 300000
    max_stream_duration_ms: 3600000
    max_line_bytes: 8192
    max_event_id_bytes: 256
  routes:
  - name: ml-inference
    match:
      host: ["ml.example.test"]
    target:
      type: upstream
      upstreams: ["ml"]
    streaming:
      body_channel_capacity: 64
      body_read_timeout_ms: 120000
    capture:
      plaintext:
        enabled: true
        headers: true
        body: stream_sample
        body_sample_bytes: 4096
    grpc:
      max_stream_duration_ms: 7200000
    streaming_requirement: required
```

## Protocol Guidance

General HTTP usually works with the defaults. `body_read_timeout_ms` is an
idle timeout for each body read, not a total request-body duration. Non-gRPC
HTTP/3 qpx ingress also applies an absolute request-body deadline: forward uses
`runtime.upstream_http_timeout_ms`, while reverse uses the selected route's
timeout (or the runtime timeout when body-dependent policy has not selected a
route yet). This deadline still applies when the upstream stops consuming the
body and qpx is draining the remaining HTTP/3 request. Increase
`body_channel_capacity` only when upstream and downstream flow control can
benefit from more in-flight chunks.

## Body Channel Capacity Tuning

`body_channel_capacity` bounds in-flight body chunks per streaming body channel.
The default `16` is intentionally conservative. Tune it per listener or route
when a workload has a clear latency, memory, or throughput profile:

| Workload | Starting range | Guidance |
| --- | ---: | --- |
| Low-latency SSE | `4-16` | Keep queues short so heartbeat and event latency stay visible. |
| General HTTP | `16` | Prefer the default until perf smoke or production metrics show pressure. |
| Large download | `32-128` | More in-flight chunks can help when both sides have healthy flow control. |
| Many slow downstream clients | `4-16` | Avoid large queues that turn client slowness into memory growth. |
| High-throughput internal network | `64-256` | Validate with the `body_channel_capacity_sweep` perf lane before rollout. |

If memory grows under streaming load, lower `body_channel_capacity` before
lowering body size limits. If throughput stalls without memory pressure, sweep
capacity values on the same runner and compare p95 chunk gap and total time.

For gRPC unary traffic, keep short body timeouts and the default capacity. For
gRPC streaming, use a larger capacity, set `max_stream_duration_ms` to the
expected call duration, and rely on `grpc-timeout` to propagate tighter client
deadlines upstream.

For SSE, keep compression disabled, use `flush_policy: low_latency`, and set
the resolved SSE `idle_timeout_ms` higher than the longest expected heartbeat
gap. The general `runtime.idle_timeout_ms` also caps idle waits between response
body frames while trailers are sanitized; raise it above its 30-second default
when an SSE heartbeat gap can exceed that limit.

Only the retained legacy draft-05 WebTransport code path uses its own datagram
and associated stream capacities under `runtime.webtransport_*`; it is not a
supported current-draft implementation. These settings do not enable
[current-draft WebTransport](interoperability-matrix.md#legacy-webtransport).

HTTP/3 upstream relay is enabled with `h3://` upstream URLs when the
`http3-backend-h3` feature is active. HTTPS upstream discovery also records
same-host `Alt-Svc: h3=":port"` alternatives and DNS HTTPS records with
`alpn=h3`; safe empty-body requests may use the discovered H3 endpoint while
retaining HTTPS fallback. Cross-host Alt-Svc alternatives are intentionally not
used. `h3_origin_pool_max_connections_per_origin` and
`h3_origin_pool_max_inflight_streams_per_connection` tune H3 origin pools; with
the qpx HTTP/3 backend they also tune upstream qpx-h3 session pooling for
CONNECT and legacy draft-05 WebTransport.

The default hot path is streaming-first: routes do not buffer bodies unless a
feature explicitly requires exact body inspection or retry templating.
`body: stream_sample` keeps body capture on the streaming path by emitting only
the first `body_sample_bytes`. `body: full` also stays on the streaming path by
teeing chunks to the exporter while forwarding them, but it must be bounded
with `max_body_bytes`.

When `streaming_requirement` is omitted, qpx keeps the hot path
streaming-first and rejects any route/action that can buffer bodies. Set
`streaming_requirement: preferred` to explicitly opt into exact inspection and
bounded buffering. Set `streaming_requirement: required` to keep a hard
no-buffering assertion. Unknown-length exact `request_size` / `response_size`
matching also requires `runtime.unknown_length_exact_size: buffer`; the default
`reject` mode keeps this EOF/spool/replay path out of the hot path even when a
route has `streaming_requirement: preferred`. The guarded features include
`request_size` / `response_size` matchers, buffering HTTP guard profiles,
`match.rpc.*` predicates that need full request/response body observation,
retry templates, buffering HTTP modules, and response
rules that need request or response body observation.

When `Content-Length` is unavailable, exact `request_size` / `response_size`
matching must read the body to EOF to compute the exact size and then replay
it. That path is intentionally treated as explicit bounded buffering rather
than as part of the default streaming hot path.

Other intentionally non-hot-path features follow the same contract:

- cache writeback keeps the client response path streaming and passes the
  mirrored body directly into the backend streaming write API; custom backends
  must implement that API instead of relying on implicit full-object reads;
- HTTP/3 SETTINGS and known control frames are decoded from the stream without
  holding the whole frame payload, while HEADERS/trailers still hold the
  bounded QPACK field section until it can be decoded;
- response compression is an explicit response module and uses a bounded,
  per-module worker pool; tune
  `settings.worker_count` for compression-heavy routes;
- FTP-over-HTTP is a compatibility path that bridges to blocking FTP I/O and is
  not part of the zero-buffer HTTP hot path.

Use `qpxd explain` to make the cost explicit before rollout. Routes that can
buffer bodies include a section like:

```text
buffering
  mode: explicit
  because
    - rpc.body
    - request.size_exact_unknown
    - retry.body_template
```

## Observability

RPC streaming observability emits protocol-level metrics for gRPC, gRPC-Web,
and Connect:

- `qpx_rpc_messages_total`
- `qpx_rpc_message_bytes_total`
- `qpx_rpc_status_total`
- `qpx_rpc_stream_duration_seconds`

SSE observability emits:

- `qpx_sse_events_total`
- `qpx_sse_bytes_total`
- `qpx_sse_stream_duration_seconds`
- `qpx_sse_streams_active`
- `qpx_sse_first_event_latency_seconds`
- `qpx_sse_inter_event_latency_seconds`
- `qpx_sse_idle_disconnects_total`
- `qpx_sse_idle_timeouts_total`
- `qpx_sse_max_duration_exceeded_total`
- `qpx_sse_reconnections_total`

`qpx_upstream_slow_body_total` increments when a streamed response body read
takes at least 80% of the configured body read timeout.

Body buffering observability emits:

- `qpx_body_buffering_events_total{direction,reason}`
- `qpx_body_buffering_bytes_total{direction,reason}`
- `qpx_body_spooled_bytes_total{direction,reason}`
- `qpx_body_spool_errors_total{direction,reason,error}`
- `qpx_body_spool_cleanup_errors_total{direction,reason,error}`
- `qpx_body_mirror_drops_total{mirror,reason}`
- `qpx_cache_writeback_body_bytes_total`
- `qpx_cache_writeback_admission_rejections_total`

The `reason` label of the buffering and spool-error counters matches the
`qpxd explain` cost vocabulary, for example `rpc.body`,
`request.size_exact_unknown`, `response.size_exact_unknown`, or
`http_guard.body`. The spool-cleanup counter is different: a cleanup failure is
a property of the spool file rather than of the request that caused the body to
be observed, so its `reason` names the spool that owns the file
(`observed_body`, `retry_template`, `cache_body`, `cache_redis`) and its
`direction` is the side of the exchange the spooled body came from.

An observed body larger than the in-memory limit is spooled to a temporary
file that only the owner can read. The secure temp file helper provides that
owner-only file on Unix, with the file mode, and on Windows, with an access
control list that grants the local system, the administrators and the owner
full access and nobody else. On Windows the file is created inside a
per-process directory that is restricted to its owner, so the file inherits
that list from its first instant and is never readable by another local user.
A platform without either mechanism has no owner-only temporary file, so the
collection fails before it spills and the failure is counted by
`qpx_body_spool_errors_total` with `error="create"` rather than answered
with a "too large" response.

Cache writeback uses a lossy mirror so downstream response streaming is not
blocked by a slow cache backend. Dropped writeback mirror chunks increment
`qpx_body_mirror_drops_total{mirror="cache_writeback",...}` so hit-rate loss
under load is visible without putting cache completeness back on the hot path.
Each runtime also bounds concurrent writebacks with
[`runtime.cache_writeback_concurrency`](config-schema.md#cache-writeback-concurrency)
(default `16`). A cacheable miss arriving with all slots occupied is forwarded
without waiting or storing the response and increments
`qpx_cache_writeback_admission_rejections_total`. Admitted writes retain the
backend's durability and atomic-commit guarantees.
Reverse streaming mirrors use the same primary-protecting drop behavior and
report `qpx_body_mirror_drops_total{mirror="reverse_streaming_mirror",...}`.
Built-in HTTP and Redis cache backends stream the mirrored body directly from
the writeback worker into the backend while enforcing the cache object byte cap.
The metadata commit happens only after the backend body write succeeds. Custom
cache backends must implement `put_object_stream`; the trait default fails
closed so a custom backend cannot accidentally reintroduce hidden full-object
materialization.

Tunnel observability emits the common tunnel metric family across TCP CONNECT,
WebSocket upgrade tunnels, HTTP/2 and HTTP/3 extended CONNECT, and
legacy draft-05 WebTransport bidi streams:

- `qpx_tunnel_active{protocol,listener,route}`
- `qpx_tunnel_bytes_total{protocol,listener,route,direction}`
- `qpx_tunnel_duration_seconds{protocol,listener,route,close_reason}`
- `qpx_tunnel_resets_total{protocol,listener,route,reason}`
- `qpx_tunnel_idle_timeouts_total{protocol,listener,route}`
- `qpx_tunnel_backpressure_seconds_total{protocol,listener,route,direction}`

Generic stream aliases (`qpx_streams_active`, `qpx_stream_bytes_total`,
`qpx_stream_duration_seconds`, `qpx_stream_resets_total`,
`qpx_stream_idle_timeouts_total`, and `qpx_stream_backpressure_seconds_total`)
use the same low-cardinality `protocol`, `listener`, `route`, `direction`, and
`reason` vocabulary for dashboards that combine tunnel and non-tunnel streams.

## Troubleshooting

If memory grows under streaming load, lower `body_channel_capacity` before
lowering body size limits. If latency grows, inspect upstream body timing and
SSE/gRPC stream duration metrics. If gRPC calls end early, compare the inbound
`grpc-timeout` with the resolved proxy `max_stream_duration_ms`.
