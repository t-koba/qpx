# HTTP/3 Streaming

HTTP/3 request and response bodies are relayed as bounded streams. `Content-Length` is checked against transmitted body bytes on supported ingress and upstream paths. Responses with trailers close their send side immediately after the trailer fields, independently of any ongoing request drain. Response send failures are stage-aware: qpx can send fallback responses only before final response headers have been sent.

DATA frames on an established CONNECT tunnel carry tunnel traffic rather than request content, so they are not charged against the request-body limit; per-frame bounds and tunnel frame rules still apply.

Reverse `health_check.http` probes `h3://` endpoints with a fresh, certificate-verified HTTP/3 connection using the configured method, path, timeout and status policy. TCP-only checks skip QUIC endpoints.

Request body drain is controlled by:

```yaml
runtime:
  h3_request_body_drain:
    mode: bounded
    max_concurrent: 1024
    timeout_ms: 30000
```

When the handler produces its response before the request body is fully
read, the unread remainder is handled according to `mode` (applies to the
HTTP/3 forward and reverse served paths; a body already read up to its
`Content-Length` is not affected):

- `abort`: stop sending at once with `STOP_SENDING` and `H3_NO_ERROR`. The early
  response is complete, and the unread request body is not itself malformed.
- `bounded` (default): discard the remainder until the client's
  `END_STREAM`, bounded by `max_concurrent` concurrent drains (semaphore)
  and by `timeout_ms` overall. When no drain slot is free, or on timeout or
  a read error, the request receive side is stopped with `H3_NO_ERROR` as in
  `abort`.
- `best_effort`: discard the remainder under the same `timeout_ms` bound,
  without the concurrency limit.

A drain failure after the response was produced does not reset that
response; however, when the stream budget (request-body or gRPC deadline)
expires before the drain timeout, the budget still owns the outcome and
the synthetic deadline reply is sent. Discarded bytes still count toward
the request body limits.

Request-body drain metrics use `listener` and `reason` where applicable; response-send errors use `stage` and `reason`. Origin-pool metrics aggregate across destinations and use only bounded `state`, `reason`, or `outcome` labels.

- `qpx_h3_request_body_drains_started_total`
- `qpx_h3_request_body_drains_completed_total`
- `qpx_h3_request_body_drains_aborted_total`
- `qpx_h3_request_body_drains_limited_total`
- `qpx_h3_request_body_drain_duration_seconds`
- `qpx_h3_response_send_errors_total`
- `qpx_h3_origin_pool_connections`
- `qpx_h3_origin_pool_inflight`
- `qpx_h3_origin_pool_wait_seconds`
- `qpx_h3_origin_pool_request_open_seconds` (`outcome=success|error`): request-stream open duration, from calling the H3 session until it returns a stream or error
- `qpx_h3_origin_pool_saturation_rejections_total`: increments when checkout fails because capacity remains unavailable at the overall deadline; excludes dial errors and age-expiry retries
- `qpx_h3_origin_pool_reuse_total`
- `qpx_h3_origin_pool_evictions_total`
- `qpx_h3_origin_pool_connection_errors_total`

An origin that interrupts an upload with `STOP_SENDING` and `H3_NO_ERROR` can still return a final response. Other upload failures before the final head fail the attempt without waiting for the head timeout.

## HTTP/3 DATAGRAM metrics

The qpx-h3 stream-DATAGRAM metrics measure application payloads separately
from the QUIC socket-broker metrics described in `docs/performance.md`:

- `qpx_datagram_sent_total` and `qpx_datagram_sent_bytes_total` count
  datagrams and payload bytes after a QUIC send succeeds.
- `qpx_datagram_received_total` and `qpx_datagram_received_bytes_total` count
  datagrams and payload bytes after a registered stream's receive channel
  accepts them. Both byte counters exclude the encoded stream prefix.
- `qpx_datagram_dropped_total` counts receive-side routing drops with the
  bounded `reason` values `channel_full`, `disabled`, and `unknown_stream`.
  Datagrams for requests without datagram semantics use `disabled`: if the
  request receive side is open, only that stream is reset with
  `H3_DATAGRAM_ERROR`; after it closes, datagrams are silently dropped.
  Malformed or out-of-range stream prefixes are connection errors and are
  not included here.
- `qpx_datagram_channel_utilization` samples receive-channel occupancy as a
  fraction of capacity immediately before enqueue, on the first and then
  once per 64 additional enabled-stream datagrams on each connection. It is a
  sampled utilization histogram, not exact queue depth.
- `qpx_datagram_prefix_copy_bytes_total` and
  `qpx_datagram_prefix_copy_payload_bytes` measure the payload copy path used
  to add a stream prefix; they are copy-work metrics, not wire-volume metrics.

These qpx-h3 metrics use `transport=qpx_h3`. Server-side stream counters and
channel utilization use the configured listener name. Client-side H3 session
metrics retain `listener=unknown` because they do not belong to an ingress
listener; prefix-copy metrics remain transport-only. Broker metrics describe
separate socket-broker work and do not replace these stream-payload metrics.
