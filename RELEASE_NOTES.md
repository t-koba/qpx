## HTTP and proxying

- Added opt-in HTTP/3 CONNECT-TCP through the `http3-backend-qpx` backend, using `draft-ietf-httpbis-connect-tcp-18` (an Internet-Draft) `DATA` and `FINAL_DATA` capsules and preserving TCP half-closes. Built-in local authentication uses `Authorization` with `401` and `WWW-Authenticate`. CONNECT-TCP is HTTP/3-only and unavailable on the default `http3-backend-h3` backend; HTTP/1.1 and HTTP/2 are not supported.
- Fixed HTTP/3 request-priority observers losing updates on active streams during heavy stream churn; inactive history is trimmed when streams finish.
- Fixed response-side EOF propagation for HTTP/2 extended CONNECT and hardened HTTP/1 framing against malformed heads and repeated chunked transfer coding.
- Added resolved-destination CIDR restrictions for HTTP/3 CONNECT-UDP, configurable downstream HTTP/2 and HTTP/3 limits, and QUIC migration controls.

## Caching, TLS, and execution

- Added exact partial-response caching, origin-declared `No-Vary-Search` matching, opt-in RFC 9875 Cache Groups, and configurable cache writeback concurrency; improved cache revalidation and range metadata handling.
- Added configurable reverse-proxy retry budgets, Brotli TLS certificate compression, and nonpersistent FastCGI mode in `qpxf`. ACME DNS challenge hooks now have bounded execution and output.
- The default Rustls/AWS-LC provider now prefers hybrid X25519+ML-KEM-768 key exchange when the peer offers it, while retaining classical fallback groups; certificate authentication remains as configured.

## Security maintenance

- Updated Wasmtime and `serde_json` to patched releases.
