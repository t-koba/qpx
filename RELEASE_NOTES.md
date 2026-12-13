## HTTP and proxying

- Fixed reverse round-robin slow start so repeated requests for the same key reach recovering upstreams gradually instead of jumping to a full share.
- Reverse routes can set `target.lb: power_of_two` to choose the less busy of two randomly sampled upstreams, spreading ties across the pool.
- Added opt-in CONNECT-TCP over HTTP/2 extended CONNECT and, with `http3-backend-qpx`, HTTP/3; relays draft-18 `DATA` and `FINAL_DATA` capsules and preserves TCP half-closes. Built-in local authentication uses `Authorization` with `401` and `WWW-Authenticate`. The single root `connect_tcp` setting holds the shared policy; the optional `http3.connect_tcp_enabled` flag selects only the HTTP/3 transport (automatic by default, `false` disables only HTTP/3 CONNECT-TCP, `true` explicitly requests it on the qpx backend).
- The default `h3` backend now relays WebSocket extended CONNECT (`:protocol=websocket`, RFC 9220) end to end, in addition to the `http3-backend-qpx` build; unrecognized `:protocol` tokens are still rejected.
- Added opt-in proxy-side QUIC qlog capture to the H3 suite matrix; rows list only run-local traces with event records, and the qpx-only CI artifact retains the raw qlog files.
- Failed H3 interop suites now leave a current partial result matrix with completed/failing suite status and run-local qlog attribution while preserving fail-fast exit behavior.
- Fixed HTTP/3 request-priority observers losing updates on active streams during heavy stream churn; inactive history is trimmed when streams finish.
- qpx-H3 uses initial RFC 9218 Priority urgency for bounded request admission, with bounded bypass. `RUST_LOG=warn,qpx_h3::server=trace` reports urgency and occupied handler slots on admission enqueue. QUIC bidirectional stream credit includes the bounded pending-request budget, so requests and legacy WebTransport associated streams can reach admission or classification while handler slots are busy. PRIORITY_UPDATE remains observable but does not affect scheduling.
- Forward and terminating reverse edges built with `http3-backend-qpx` can enable `http3.response_priority_enabled` for strict initial urgency on ordinary responses. New connections take priority and streaming limits from the same configuration snapshot. Rust struct literals for `Http3IngressEdgeConfig`, `ReverseHttp3Config` and `qpx_h3::Settings` now need `response_priority_enabled: false` to retain equal service; sustained higher urgency can starve lower levels in strict mode.
- Fixed response-side EOF propagation for HTTP/2 extended CONNECT and hardened HTTP/1 framing against malformed heads and repeated chunked transfer coding.
- Added resolved-destination CIDR restrictions for HTTP/3 CONNECT-UDP, configurable downstream HTTP/2 and HTTP/3 limits, and QUIC migration controls.
- Added opt-in `runtime.max_connection_duration_ms` to bound total downstream connection lifetime: a connection older than the cap finishes its in-flight request, then closes instead of serving another one (graceful GOAWAY drain for HTTP/2). The same cap also rotates pooled upstream origin connections (plain/TLS HTTP/1, shared HTTP/2/HTTP/3) at checkout while in-flight streams finish, and applies to downstream HTTP/3 sessions and decrypted MITM inner chains. Connections stay unlimited unless the cap is set.

## Caching, TLS, and execution

- Forward, transparent and reverse TCP listeners now use one file descriptor per listening socket during normal operation, including with `reuse_port`.
- TCP TLS configuration now selects the installed rustls provider explicitly, falling back to AWS-LC and retaining safe protocol defaults. QUIC uses AWS-LC explicitly with TLS 1.3.
- Release builds now combine Rust’s minimum-size optimization (`opt-level = "z"`) with whole-program link-time optimization. This can increase build time and memory use during linking.
- Native `x86_64-unknown-linux-gnu` release builds of `qpxd` target the build machine’s glibc and pack relative relocations by default on glibc 2.36 or newer. For older deployments, set `QPXD_NO_RELR=1` at build time and use a compatible glibc. Linux musl release archives are unaffected.
- Production `x86_64-unknown-linux-gnu` release builds of `qpxd` now use `scripts/build-qpxd-layout.sh`, placing startup code together to reduce resident executable pages after startup through the first HTTP/1 response. Other targets keep the plain release build.
- Unix binary upgrades now pass only the readiness pipe’s write end to the replacement process. Unrelated programs no longer inherit the pipe and delay detection of an early child exit.
- `qpxd` loads configuration once at startup and skips environment expansion for files without `${`. For consistent directory swaps, use one root with relative includes; separate `--config` paths can span generations.
- Reload watches preserve spaces in filenames and follow file and directory symlink replacements for configs, includes and file-backed named sets. Reloads recheck new paths after installing watches, even when successive reads reveal more includes. Repairing a failed target or restoring a missing parent can retry a reload without touching the link. An unwatched intermediate link produces a warning.
- Linux coalesces queued edits without a dedicated watcher thread. Windows and non-Linux Unix systems reuse unchanged directory watches. On macOS, a missing directory no longer discards other successful watches.
- Linux perf CI now estimates qpxd startup code footprint through the first HTTP/1 response, separately from warmed profiles and RSS, and exports `qpxd-startup.order` for LLD relinking. An optional local comparison captures native memory residency with and without that order.
- The opt-in Linux warmed streaming diagnostic now breaks down qpxd executable RSS by permission, counts open descriptors by kind and reports non-stdio pipes matching the observer by descriptor number and pipe identity.
- Added exact partial-response caching, origin-declared `No-Vary-Search` matching, opt-in RFC 9875 Cache Groups, and configurable cache writeback concurrency; improved cache revalidation and range metadata handling.
- Added configurable reverse-proxy retry budgets, Brotli TLS certificate compression, and nonpersistent FastCGI mode in `qpxf`. ACME DNS challenge hooks now have bounded execution and output.
- The default Rustls/AWS-LC provider now prefers hybrid X25519+ML-KEM-768 key exchange when the peer offers it, while retaining classical fallback groups; certificate authentication remains as configured.
- `start_metrics` now reports listener setup failures immediately. You can retry after a port conflict without restarting the process.
- Seamless binary upgrades wait for in-flight and held connections to finish before the old process exits. Set `runtime.upgrade_drain_deadline_secs` (1 or more) to bound that wait: when the deadline passes after handoff, the old process exits and drops still-held connections. Unset (the default) keeps the unbounded wait.
- On Linux, the stock `qpxd run` closes inherited file descriptors above 2 at startup (best effort, when `/proc/self/fd` is available), except the seamless-upgrade handoff channels, so descriptors leaked by a launcher no longer accumulate in the daemon. Non-Linux builds keep inherited descriptors, and `check`, `explain` and `match` keep caller descriptors on every platform, such as a configuration passed as `/proc/self/fd/N`.

## Security maintenance

- Updated Wasmtime and `serde_json` to patched releases.
