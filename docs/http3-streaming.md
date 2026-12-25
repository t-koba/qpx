# HTTP/3 Streaming

HTTP/3 request and response bodies are relayed as bounded streams. `Content-Length` is checked against transmitted body bytes on supported ingress and upstream paths. Response send failures are stage-aware: qpx can send fallback responses only before final response headers have been sent.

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
