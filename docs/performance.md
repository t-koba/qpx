# Performance

qpx is streaming-first on the default HTTP hot path. Features that need exact body inspection, retry templates, full capture, or compatibility bridges are explicit and bounded.

CI performance tests are regression and dominance gates, not marketing
throughput claims. Every external comparison runs qpx, the direct backend, and
the competing proxies on the same runner and uses dimensionless ratios. A
dedicated benchmark claim still requires fixed hardware, pinned CPU policy, and
representative upstream/downstream latency.

Set `QPX_PERF_SMOKE_JSON=/path/to/perf.jsonl` when running
`cargo test -p qpxd --release --test perf_smoke -- --nocapture` to append
machine-readable perf smoke records.

CI stores these JSONL records as artifacts. Each line has the current canonical
shape:

```json
{
  "bench": "h3_qpx_backend_stream_100mb",
  "first_byte_ms": 8.7,
  "p95_chunk_gap_ms": 3.1,
  "total_ms": 1350.0,
  "rss_peak_mb": null,
  "cpu_ms": null,
  "bytes": 104857600,
  "commit": "abcdef0"
}
```

Runner-local values are regression signals only. Compare them against the same
runner class and the same benchmark lane; do not use CI artifacts as absolute
throughput claims.

The standalone HTTP/1 comparison writes
`target/perf/perf-audit-proxy-compare.jsonl` with `direct-backend`, `qpxd`, nginx,
Apache, and lighttpd rows. It interleaves implementations across three rounds.
Every timed sample must be functionally valid. Each metric aggregates
independently: lower medians for throughput and CPU efficiency, upper medians
for latency, and maxima for error and memory counters. This prevents a fast
request-rate sample from carrying unrelated latency or CPU values into a result.
`scripts/compare-proxy-baseline.sh` reports throughput, CPU efficiency, p99,
multi-axis dominance, and historical absolute/normalized qpx comparisons.

Competitive targets remain in `perf/proxy-performance-objectives.json`: the
lanes aim for at least 15% more throughput and CPU efficiency than the strongest
external result per axis, at least 5% lower p99, and dominance of at least 1.1.
Existing spread caps are unchanged: 1.10 for throughput/CPU and 1.25 for p99.
Over-cap spread by qpx makes the lane `INCONCLUSIVE` without remeasurement;
candidate variance can itself signal a regression. When the candidate spread is
within cap, over-cap spread by the direct backend **or any external reference**
is `RETRYABLE_INVALID` and may trigger a bounded remeasurement. Candidate-side
inconclusive status takes precedence if both candidate and reference spreads
exceed their caps. Neither status is a pass or a scored regression. Direct-backend
efficiency/headroom remains a diagnostic, not a proxy ceiling. RSS compares qpx
to nginx's same-class resident footprint while the other resource axes retain
best-of-breed external references.

These are competitive objectives, not a shared-runner regression oracle. The
required current-versus-pinned-release pair, bounded validity retries, fixed
per-metric regression tolerances and controlled-hardware opt-in are described
under **Shared-runner validity and paired-regression contract** below. The old
spread-derived allowance and global run-to-run noise floor are removed from
these checkers: spread establishes validity and cannot widen a pass allowance.

The same interleaved HTTP/1 harness also measures qpx in its other production
roles instead of inferring their performance from the minimal proxy lane:

CI invokes that harness through `scripts/perf-audit-proxy-matrix.sh`. The
orchestrator keeps a single build and CI step, but gives the generic proxy,
local origin, WebDAV origin, plain cache, and feature-rich cache groups fresh
processes and state directories. Only implementations selected for a group are
started. It validates the exact 34-row matrix before publishing one atomic
JSONL result, so isolation cannot silently omit a competitor or lane. The timed
sample count is unchanged; isolation adds only process startup and removes idle
services from scheduler accounting. Fatal socket errors remain forbidden;
sampling-boundary read errors use the same recorded ppm ceiling as the inner
harness. A rejected combined matrix is retained with an `.invalid` suffix for
diagnosis instead of replacing the last accepted artifact.

The role order remains WebDAV, plain cache, then feature-rich cache in every
round, while implementation order reverses inside each role on alternating
rounds. This pairwise counterbalance prevents feature-rich access-log file
reclamation from contaminating a different role's next timed sample without
giving either implementation a fixed first position.

- `proxy_cache_hit_http1` compares the persistent qpx disk cache with nginx
  `proxy_cache` for 1 KiB and 1 MiB objects. Both caches must report a verified
  hit before and after sampling. qpx keeps persistence as the source of truth
  while a bounded 64 MiB LRU serves hot objects up to 2 MiB without reopening
  or decoding the cache file on every request. A lock-free recent-object
  snapshot keeps the steady-state hit path independent of disk metadata and
  cache-maintenance locks. Expiry sweeping is owned by one delayed background
  task rather than being opportunistically duplicated by requests. Hot payloads
  retain the single-frame `Bytes` fast path without a producer task or copy.
- `proxy_cache_miss_http1` compares qpx and nginx for 1 KiB unique cache misses
  using the fixed `persistent_cache_unique_miss_v1` profile. The harness requires
  the timed qpx request to be a MISS and a unique follow-up request to be a HIT.
  The competitive qpx result is valid only when every raw qpxd-cache attempt has
  a well-formed nonnegative integer `cache_writeback_admission_rejections`
  value of zero; the aggregate preserves the maximum, and nonzero or incomplete
  evidence is `INCONCLUSIVE`. This report-only validity rule does not change
  runtime admission settings or establish a performance improvement.
- `origin_local_http1` compares qpx local origin responses with nginx static
  responses for the 1 KiB request-rate lane.
- `origin_webdav_http1` compares qpx WebDAV GET with Apache `mod_dav_fs` for
  1 KiB and 1 MiB resources. This deliberately uses a DAV-capable reference;
  comparing qpx WebDAV only with a semantics-free static file server would not
  be an equivalent workload. redb remains the durable metadata source of truth;
  committed properties, content types, and bindings are published through
  immutable read snapshots. File data is shared only while its size and
  modification timestamp still match the opened file; Unix device/inode identity
  also detects same-size, same-timestamp replacements. Canonical resource IDs
  are Arc-backed. A pinned root and component-by-component no-follow directory
  acquisition provide filesystem authority, not cached absolute pathname checks.
  Each read performs a no-follow open and checks the opened object's metadata
  before cache reuse; large file-backed reads retain their Arc-backed file region
  without materializing the body. Cache budgets and mutation invalidation are
  unchanged. The extra handle operations are part of confinement; previous
  benchmark figures do not measure this repair. The comparison mounts the same
  physical data directory at `/dav/` in both products: qpx uses its normal
  `path_rewrite.strip_prefix` route feature and Apache uses `Alias`. A compiled
  single-route WebDAV dispatch avoids constructing unused generic proxy policy
  state only when the execution plan proves that authorization, HTTP modules,
  rate limits, header policy, mirrors, and response rules are absent. Adding
  any of those features selects the complete dispatch path; path rewriting,
  API metadata, HSTS, request limits, route matching, and security rejection
  remain active in the direct path. The Apache reference disables
  `FollowSymLinks`, and startup probes require both products to reject a real
  symlink escaping the served root. The versioned
  `webdav_filesystem_redb_symlink_safe_v2` profile prevents results from the
  weaker reference configuration being accepted as equivalent evidence. A
  lock-free one-entry hot-path snapshot reuses only the canonical
  `ResourceId` for a repeated URI and applies a simple mount-prefix rewrite
  without rebuilding the URI. Filesystem metadata, body freshness, ACL, and
  authorization results are never stored in that snapshot.
- `feature_rich_cache_hit_http1` compares qpx and nginx with persistent cache,
  access logging, request rate limiting, request/response header policy,
  metadata headers, compression configuration, and protocol-safety processing
  enabled. qpx additionally exercises its RFC 7239 and API-lifecycle codecs.
  This is the fixed `feature_rich_cache_hit_v1` workload profile; benchmark
  environment variables cannot disable individual features. Inapplicable
  modules may prove they are inactive for a request before allocating session
  state, but they remain configured and are verified on applicable requests.
  The compiled rate-limit plan also records whether its key needs identity or
  route metadata. Global and source-address limits therefore avoid building
  unused authorization context. Integer-rate token buckets use a lock-free
  GCRA state and a bounded one-entry hot-key snapshot; rates that cannot be
  represented exactly retain the locked token-bucket implementation rather
  than accepting a semantic approximation. Protocol-guard rejection remains a
  synchronous head operation, while owned audit and route context is allocated
  only when configured body inspection actually needs it.
  Combined access logging retains timestamp, status, byte count, Referer,
  User-Agent, latency, redaction, escaping, buffered writes, and periodic
  flushing. Its stable request fields are compiled once per active request
  shape instead of being reformatted for every response. Sixteen bounded
  64 KiB shards spread file writes across the run instead of creating large,
  synchronized write bursts under sustained load;
  a replacement pool covering the complete bounded writer queue is allocated
  before serving traffic. A temporarily delayed writer therefore cannot force
  response-path allocation while the queue still has capacity. Queue limits,
  overflow reporting, background writes, periodic flushing, and shutdown
  delivery remain enforced.
  The comparison retains only bounded head and tail samples of high-volume
  access logs as CI artifacts. Each timed sample still writes its complete log
  to a regular file. After the load phase, the harness gives both writers 1.25
  seconds to drain and includes that work in process-tree CPU accounting. It
  then refreshes the bounded evidence, truncates the file, and waits 0.75
  seconds before allowing another sample. This keeps asynchronous log work and
filesystem reclamation from leaking into the next independent sample. It
  verifies output from both implementations and removes all temporary files on
  normal and abnormal exit. This preserves the production formatting, buffering, and
  filesystem-write cost without accumulating hundreds of megabytes per CI run.

Async-I/O comparisons allocate the same workers to qpx and the applicable
nginx reference: three for local-origin, four for cache, and four for the
feature-rich role. WebDAV uses two qpx async-I/O workers; this preserves the
single-frame `Bytes` fast path without cross-worker memory-bandwidth contention
under the fixed 64-connection load. The qpx WebDAV runtime bounds its blocking
filesystem pool at 128 threads, independently of async I/O. The pool remains
idle when no blocking operation is queued, retains cold-file and metadata
parallelism, and is included in process-tree CPU accounting. Apache event MPM
uses one request thread per active request while its
event listener owns idle keep-alive connections. Its complete
production-default event topology is explicit: three initial servers, 25
`ThreadsPerChild`, and 400 `MaxRequestWorkers`. Forcing it to four threads would
measure an artificial connection bottleneck, while collapsing the topology to
one oversized child was observably less stable than the production default.
Every row records `execution_model`, `role_workers`, and the applicable
`blocking_workers`; the checker requires equal workers for two async-I/O
products and explicitly validates the model mismatch for WebDAV. The objective
file pins every role topology and versioned workload profile. Complete-request
and error gates prove that both models serve the 64-connection workload. CPU
efficiency accounts for the resulting execution cost, and Apache CPU and memory
accounting covers its complete process tree. Unknown `QPX_PROXY_COMPARE_*`
environment variables are rejected so a misspelled benchmark control cannot
silently run a different matrix.

The qpx binary used by this harness enables the default production feature set,
including HTTP/3. Profiling-only `system-allocator` and the alternative
native-TLS build are intentionally excluded: enabling an instrumentation
allocator or two mutually exclusive TLS execution choices does not represent a
production request path. Runtime features are measured by the feature-rich
route rather than treated as zero-cost merely because they compile.

`scripts/check-origin-cache-performance.sh` reports every declared competitive
lane in `perf/origin-cache-performance-objectives.json`. The objectives retain
throughput, CPU-efficiency, p99, dominance, RSS and FD targets; the shared-runner
policy below determines which measurements can decide CI. The workload and role
topology in the objectives are mandatory in both the competitive measurement and
the current-versus-release pair. Connect, write, timeout, non-2xx and body-length
errors must be zero. `wrk` read errors at the sampling boundary retain their
recorded 1000 ppm ceiling and exact failed-request accounting. No failed sample
is discarded or replaced by a later functional success.

The TLS HTTP/2 comparison uses h2load against the direct static HTTP/2 backend,
qpx, and nginx. It covers both one stream per connection and 100 multiplexed
streams for the short and 1 MiB lanes. Every implementation is interleaved
across rounds and uses the same conservative per-metric aggregation as the
HTTP/1 comparison. Each round performs an immediately preceding calibration of
at least two seconds, converts that measured rate to a fixed request count, and
records the calibration duration, calibration requests, and resulting benchmark
request count. This keeps request accounting exact while preventing a short
calibration interval from amplifying runner noise. The benchmark records proxy
CPU and backend CPU separately, then compares qpx and nginx by requests per
total-system CPU second. The direct backend is a workload and saturation
reference; its request rate is not treated as a proxy ceiling because its
TLS/H2 topology differs from the two proxy lanes.
`scripts/check-http2-performance.sh` reports the four competitive lanes in
`perf/http2-performance-objectives.json`, including the 1.5 aggregate dominance
objective. Existing throughput/CPU spread caps and all competitive objectives
are unchanged. HTTP/2 now also records p99 spread, with a 1.25 cap for each
implementation; the HTTP/1 origin/cache lanes use the same p99 cap. A spread
breach by **any** required implementation leaves that measurement invalid; it
is never scored as passed or regressed.
The qpx HTTP/2 server runs streams
concurrently in the owning connection task. The single active stream reuses its
boxed future allocation; a second stream promotes both streams into the
connection-local concurrent scheduler. The scheduler drains ready completions
between accepts, and divides its initial response buffer budget across active
streams so multiplexed responses cannot collectively overrun the connection
flow-control window. Stream errors remain visible and the connection idle
deadline starts from the latest stream completion. Peer resets are observed
while service execution and response-body production are pending, so cancelled
work releases its upstream resources promptly. Expected peer cancellation is
recorded at debug level; protocol, framing, and local implementation errors
remain warnings or request failures.

The HTTP/2 Callgrind lane establishes warm connections while instrumentation is
disabled, records those warm-up requests separately, and enables instruction
counting only for the fixed measured request batch. This prevents TLS key
exchange and connection setup from dominating what is reported as an HTTP/2
request-path profile. The measured batch still uses the production TLS and
HTTP/2 implementation; only the location of the profiling window changes.

Linux CI sets `QPX_PERF_PROFILE_STARTUP_LAYOUT=1` for `scripts/perf-audit-profile.sh`.
After the measured profiles, a separate Callgrind run records launch through the
first successful HTTP/1 `/bench`. The perf audit artifact's `qpxd-startup-layout.json`
counts aligned 4 KiB pages and 64 KiB windows containing executed qpxd instruction
starts, in bytes, and the union of touched `nm` text symbol ranges in bytes.
`symbolized_addresses` out of `executed_addresses` gives coverage over unique
instruction starts. These are executable layout estimates, not RSS or budgets;
a failed diagnostic warns without failing the profiles. Raw startup dumps are discarded.

`qpxd-startup.order` lists distinct touched linker names in existing address
order, not execution order. With ELF LLD and the default `target/callgrind/qpxd`,
set `QPX_PERF_PROFILE_COMPARE_LAYOUT=1` alongside `QPX_PERF_PROFILE_STARTUP_LAYOUT=1`
to relink with this run's order and otherwise identical build settings. Use an
exclusive target directory: the script temporarily moves the original executable
and restores it before sampling. Routine CI exports the order without relinking.

The log compares aligned 64 KiB windows containing ordered `nm` symbol starts.
If the count changes, two alternating baseline/ordered pairs run natively against
the same backend. Each captures Linux smaps after the first successful HTTP/1
`/bench` in `target/perf/qpxd-startup-{baseline,ordered}-{1,2}.json`. These
snapshots measure residency, not latency; comparison failures only warn.

The production Linux x86_64 glibc (`x86_64-unknown-linux-gnu`) build uses
`scripts/build-qpxd-layout.sh`: it trains a startup-local text order from an
unstripped release binary with default features
(launch through the first HTTP/1 response), relinks with LLD
`--symbol-ordering-file`, and verifies the 64 KiB symbol spread shrinks. It
publishes the verified binary to `target/perf/qpxd-startup-layout/qpxd` (a
path Cargo does not own, so later ordinary builds keep their own freshness
result) and writes `qpxd-startup.order`, `qpxd-startup-layout.json`, and
`qpxd-startup-windows.txt` alongside it. The CI perf gates measure this layout
binary as the current binary, and the release archives for that target
package it. Exit codes: 0 layout improved, 3 order unchanged (binary still
verified and published), 2 guard/unavailable (fail-closed), 1
build/profile/relink failure.

For a release experiment with a compiler driver using ELF LLD, generate a fresh
list from the same unstripped build, keeping sources,
features, toolchain and flags fixed:

```sh
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=1
cargo build --release -p qpxd --bin qpxd
QPXD_BIN="$PWD/target/release/qpxd" QPX_PERF_PROFILE_STARTUP_LAYOUT=1 scripts/perf-audit-profile.sh
cargo rustc --release -p qpxd --bin qpxd -- -C link-arg=-Wl,--symbol-ordering-file="$PWD/target/perf/qpxd-startup.order"
```

Save the baseline before relinking; compare both binaries separately. The order
file alone says nothing about startup time.

### Startup-layout slow-streaming diagnostic (manual, not a gate)

Run **Startup-layout slow-streaming diagnostic**
(`.github/workflows/startup-layout-streaming-diagnostic.yml`) from Actions,
or locally `scripts/perf-audit-startup-layout-streaming.sh [OUT_DIR]` on
Linux x86_64 glibc. It builds the plain release and the startup-local layout
source-build from the same commit with the same toolchain and features
(default features), keeping the layout build in an isolated Cargo
target directory, then runs `scripts/perf-audit-streaming-compare.sh` in
pair-only `slow` mode with unchanged lane defaults (100 MiB, 32 KiB
observations, 1 ms slow delay, three rounds), using the plain build as the
same-source reference. It preserves `streaming/measurements.jsonl`,
`streaming-compare-raw.jsonl`, per-round logs, build logs, and
`manifest.json` (both variants, SHA-256, commit, toolchain, workload, rounds,
`gate_evidence: false`); it deletes the lane's
`streaming-compare-reference.json` so the plain build cannot be misread as
the pinned previous release. Nothing here changes the gate, objectives,
workload, pinned reference, or shipped builds.

Interpret per-round `total_ms`, `requests_per_cpu_second`, `rss_peak_kb`
and `fd_peak` between `qpxd` (layout) and `qpxd-previous` (plain same-source
reference) from the same
run only; p99/max gap and scheduler queue delay stay report-only
diagnostics. This is not gate evidence and not a previous-release
comparison: do not apply gate thresholds or publish it as a regression
verdict. A recorded `unchanged` layout verdict still measures the verified
binary.

### Matched-source comparison for the reverse HTTP/1 path

The streaming lane reports one ratio per run, so comparing the ratio of one
run with the ratio of another run compares two noisy statistics, not two
implementations. A comparison that measures two qpxd builds in the same round,
against the same origin, with the order rotated between rounds, isolates the
build difference from runner and origin load. The paired policy lanes measure
the current build and the pinned previous release that way, with one
difference: `scripts/perf-audit-policy.py` gives every sample its own fresh
origin instance, and cancels origin-load differences by counterbalancing the
order between rounds - round one measures the current build first, round two
the previous release first - and by publishing the per-round deltas.

Applied to the reverse HTTP/1 path, the last green streaming run `5ecb4d1` was
compared with the current tree over 30 rounds of the streaming lane's own
workload, using that lane's own backend, client and qpxd configuration:

- The paired current-minus-green difference in the qpx-versus-origin ratio
  has median `-0.020` with a bootstrap 95% interval of `-0.099` to `+0.025`.
  The step seen across CI runs was `+0.39`, from `1.03x` to `1.42x`, which
  lies far outside that interval.
- Bootstrapping the lane's own median-of-three statistic from the same
  measurements gives a 2.5th percentile of `0.957` and a 97.5th percentile of
  `1.798`. A single run's median-of-three lands at or below `1.03` about 12%
  of the time and at or above `1.42` about 38% of the time, so one run's value
  cannot by itself establish a change.
- In the 1 MiB reverse lane, the current build's requests per CPU second
  exceed the green build's by a median of `+41.6`, with a bootstrap 95%
  interval of `+23.1` to `+109.4`. The ratio seen across CI runs fell from
  `6.73` to `3.48`, which this measurement does not reproduce.

That measurement found no regression between the two builds. It is one
comparison of one pair of builds, so it is the record of that comparison and
not a standing claim about the path: a later build is not covered by it.

These figures come from a one-off measurement of that pair of builds, and no
script in the repository reproduces them: the bootstrap interval and the
median-of-three quantiles above were computed from the recorded per-round
samples, and the paired policy lanes report per-round deltas rather than a
bootstrap interval. Treat these numbers as the record of that measurement
rather than as a result the product's tooling regenerates. The method is
shipped, though: the streaming lane measures a reference build next to the
current build in the same rounds with the order counterbalanced, and
publishes the paired comparison of those rounds (see "The paired reference
build in the streaming lane" below). What the lane does not reproduce is
this pair of builds, because its reference is the pinned previous release
rather than the last green streaming run. A question about whether one build
regressed against another is answered by measuring both in the same rounds
with the order counterbalanced and the per-round measurements published, and
not by comparing ratios taken from separate runs.

### Manual HTTP/2 paired diagnostic (not an acceptance gate)

Run **HTTP/2 paired diagnostic** (`.github/workflows/http2-diagnostic.yml`) from
Actions with the desired workflow ref. It is `workflow_dispatch` only, has no
inputs and runs one `ubuntu-latest` job with the normal runner-capacity check.
It builds that ref and the pinned previous release on the same toolchain using
the same build commands as the protocol CI job (including its reference-only
warning allowance). It does not dispatch the CI workflow.

The fixed `scripts/perf-audit-policy.py diagnostic-http2` entrypoint reuses the
paired policy and HTTP/2 sampler for **only 1048576-byte bodies, m=1 and m=100**.
Both modes use concurrency **1** and client threads **1**, overriding inherited
client-mode settings; the target measurement duration is **10 seconds** (actual
request counts/durations are calibrated and recorded). There are three pairs in
the normal alternating current/previous `ORDER`, with the existing maximum of
three attempts and unchanged validity/retry rules. It runs no competitive
samples, aggregate competitive objective, other matrix lanes or netem audit.
The default `run http2` command and all CI gates/thresholds remain unchanged.

The **qpx-http2-paired-diagnostic** artifact retains runner capacity,
`diagnostic.json` (requested parameters, exact source SHAs, binary SHA-256 hashes,
toolchain/runner identity, lanes and sampling policy), `summary.json` and paired
measurements. Each round retains `request.json` (command, role identity and
environment parameters), `command.log`, samples and the sampler's raw logs,
including invalid attempts. Actual requests/durations, calibration, client and
server worker counts, p99, throughput, CPU and RSS remain in the sample records;
the diagnostic step summary includes identities, settings, comparison statuses
and accepted paired measurements, with all attempt evidence in the artifact.
A regression still exits nonzero; an inconclusive result stays inconclusive
under the existing policy. Neither is relabeled as a passing comparison.

Reports are explicitly **diagnostic_only**: this separately named run cannot
satisfy or override an existing acceptance check. Holding client settings equal
makes this a useful follow-up observation, but this comparison alone does **not**
establish causal stream-limit effects. No local performance result is implied
by fixture tests; a real run requires `h2load` and the hosted environment.

### Shared-runner validity and paired-regression contract

The proxy and HTTP/2 CI jobs use `scripts/perf-audit-policy.py run`, not a
competitive objective as a regression oracle. Their JSON objectives declare
`ci_policy`; all three files must agree. The required previous-release reference
is **v0.4.2**, pinned to `d67a148e7ccbbd272750415213601005af0f38c5`.
CI builds one current candidate and one pinned-reference artifact in parallel
jobs. The candidate comes from the workflow SHA using
`scripts/build-qpxd-layout.sh` with `RUSTFLAGS=-D warnings`; the current source
SHA is carried beside the binary and checked in each comparison job. The
v0.4.2 reference is built from the exact pinned SHA with
`--release --locked --features http3-backend-qpx`, an isolated target directory,
and empty `RUSTFLAGS` so newer lints cannot invalidate the historical reference.
Both proxy and HTTP/2 comparisons download these same-run artifacts. Their
`rustc -Vv` metadata must match the toolchain used to run the comparisons. Each
pair records the current and previous source SHA, executable SHA-256,
`rustc -Vv`, runner/job identity and sampling order. Missing binaries, a
mismatched source/pin, or a toolchain mismatch are errors, not unmeasured
performance.

For every pair-compatible workload, the pair reuses the existing sampler,
config, workers, client and functional probes. Pair compatibility defaults to
applicable. The four exceptions are declared per lane in
`perf/origin-cache-performance-objectives.json` via `pair_compatibility`, with
`applicable: false`, the exact `previous_sha` and an explanatory `reason`:

- WebDAV, 1KB and 1MB: v0.4.2 cannot express the top-level `origins` config.
- Feature-rich cache hit, 1KB and 1MB: v0.4.2 cannot express `http.forwarded`.

Only those qpx-vs-qpx pairs produce `NOT_APPLICABLE`, without sampling. Their
competitive functional probes, workloads and objective measurements still run
unchanged. A stale compatibility SHA is an error when the pin changes, not an
automatic exemption for a new pin. Summaries retain every declared assessment,
list skipped pairs in `coverage.not_applicable`, and include the pin and reason
in each result; `coverage.required` excludes these non-expressible pairs.

The shared HTTP/2 config omits `runtime.upstream_max_idle_connections_per_origin`
because v0.4.2 does not support it; neither binary gets a role-specific config.
Qpx cache probes recognize both RFC `Cache-Status` and v0.4.2's `X-Qpx-Cache`,
while still requiring the actual HIT/MISS result, status and body validation.
Same-role samples (including origin-local) are checked for internal workload and
worker consistency before aggregation, separately from competitive equivalence.

Three rounds measure current/previous,
previous/current, then current/previous. Startup and warmup are outside the timed
workload; restarting both implementations gives each sample the same initial
state. Per-round current/previous ratios are recorded, and their median is
gated **separately for each metric**:

| Metric | Valid-pair regression tolerance |
| --- | --- |
| Requests per second | current/previous must be at least **0.95** (at most 5% loss) |
| Requests per CPU second | current/previous must be at least **0.95** (at most 5% efficiency loss) |
| p99 response latency | current/previous must be at most **1.10** (at most 10% increase) |

HTTP/2 CPU includes the proxy and backend; HTTP/1 retains its process-tree CPU
measurement. These fixed tolerances are explicit CI policy, **not** a spread
band: no observed spread, queue delay, dominance average, historical baseline or
competitor advantage changes them. In particular, a throughput gain cannot
cancel a p99 regression. Both qpx identities use the existing **qpx** spread
caps, never the more permissive external-reference cap. Paired spread uses the
full max/min of the three samples, not a best subset or a blend of attempts.

Evaluation validates schema, request/error accounting, responses, resources,
workload equivalence and identities **before** checking spread or performance.
Candidate qpx functional failures, malformed candidate measurements, and
candidate-side startup/tool or wrong-body/cache-result failures produce `ERROR`
and exit **1**, immediately and without retries. An invalid pinned-release sample
or measurement makes its paired lane `INCONCLUSIVE`/unmeasured, retaining the
reason and logs; it is not retried because re-running the whole pair could hide
candidate instability. A pinned-binary identity/configuration error remains a
hard `ERROR`. An over-cap spread on the current qpx candidate also produces
`INCONCLUSIVE` immediately and is not remeasured; it can never be hidden by a
later attractive sample. A reference-only over-cap spread produces
`RETRYABLE_INVALID`. A parsed **competitive reference-side transient invalid
sample** can request a retry via sampler exit **75**:

- HTTP/2: parsed invalid-request/error or non-2xx accounting from nginx or the
  direct control backend, after counters, timings and latency rows are parsed.
  Other invalid reference data leaves the lane `INCONCLUSIVE`; candidate qpx
  errors remain `ERROR`.
- HTTP/1 proxy/origin/cache: a reference read-error overrun, only with otherwise
  clean request accounting, status probes, response lengths and cache results.
  The existing **1000ppm** default read-error ceiling is unchanged. Other
  invalid reference data leaves the lane `INCONCLUSIVE`; candidate qpx errors
  remain `ERROR`.

Exit 75 maps eligible reference transients to `RETRYABLE_INVALID`; the driver
remeasures the whole relevant pair/group up to configured `max_attempts` (currently 3 total).
Candidate spread/errors and non-transient pinned-reference failures are not retried;
all samples/logs/results stay under `target/perf/{proxy,http2}-policy/`.

A separate rule gives each valid non-diagnostic paired `REGRESSED` result one
fresh same-lane confirmation with the same workload, three paired samples and order.
That `bounded_measure` call can itself retry only exit-75 transients up to `max_attempts`.
A same-metric miss in both decisive samples remains `REGRESSED`.
A `PASSED` confirmation, or a `REGRESSED` one with no repeated metric, clears
the first miss as `unconfirmed_misses`; distinct confirmation misses stay visible.
A missing or non-decisive (`INCONCLUSIVE`/`ERROR`) confirmation retains the first valid regression.
The lane's `paired-confirmation/confirmation.json` records status and reasons.
Both samples' ratios/per-round data and raw samples/logs are uploaded.
`accepted-paired.jsonl` uses confirmation records when it clears the first miss.

At exhaustion, or when a paired reference sample is invalid, the lane is
`INCONCLUSIVE`/unmeasured with explicit required/valid/unmeasured coverage. The
summary remains visibly `INCONCLUSIVE`, but the shared-runner job exits **0**:
there is no measured qpx regression to report. This is neither a measured pass
nor a qpx regression. In short: lane unmeasured — reported visibly, not failed.
A valid paired regression or candidate `ERROR` remains
exit **1**, even when another lane is inconclusive. Controlled competitive
objective misses remain blocking. `NOT_APPLICABLE` is explicit coverage
exclusion, not a passing measurement. A report is `COMPLETE` only when every
required lane is measured; an inconclusive report can still be non-blocking.

Competitive dominance (including WebDAV), nginx/apache/lighttpd comparisons,
and historical absolute and normalized qpx baselines remain visible as JSON
artifacts/trends. `QPX_PERF_ASSESSMENT=shared` is the documented default and is
explicit in these CI jobs; competitive objective misses are `REPORT_ONLY`, and
incomplete competitive lanes remain `INCONCLUSIVE` without blocking the job.
Candidate functional or measurement-invalid errors still block. A separately
configured **controlled-hardware** assessment may set
`QPX_PERF_ASSESSMENT=controlled` to gate the unchanged competitive targets and
historical thresholds, without noise allowances or retries of valid misses.
Do not enable that mode on an ordinary shared runner. Scheduler queue-delay
ratios are diagnostics only in **both** modes and never affect the exit decision.
The standalone checkers inspect competitive JSONL and preserve missing or
invalid reference lanes as `INCONCLUSIVE` in their JSON output; shared assessment
returns success for these non-findings. They do not assert that the paired
regression gate ran. Exit 75 is an internal sampler signal for retryable
competitive-reference invalidity. Existing streaming and netem checks are
separate assessments, unchanged by this policy. The netem proxy comparison may
discard a failed reference-response sample only when its valid-sample minimum is
already met or remains attainable; candidate/QPX failures remain blocking.

Run the synthetic policy and sampler fixtures (no full benches or network).
They exercise real shell sampler functions with deterministic tool output,
retry bounds, compatibility exclusions and origin pairing. The generated wrk
Lua cache probe is also executed when the LuaJIT library (provided by `wrk` on
CI runners) is installed; otherwise that one test is reported as skipped:

```bash
python3 scripts/test-perf-policy.py
```

It covers equal pairs with competitive/queue-delay misses, each independent
metric regression, terminal candidate-side spread invalidity, retryable
reference-side spread invalidity followed by equal/regressed/exhausted outcomes,
regression plus an inconclusive lane, missing/corrupt/schema/wrong-response
errors, interleaved order, and the public checker entrypoints. It retains all
fixture attempts and coverage summaries in `target/perf/policy-fixtures/`.
To run the actual pair assessment after building the two binaries as above:

```bash
python3 scripts/perf-audit-policy.py run proxy target/perf/proxy-policy \
  --previous-bin "$QPX_PREVIOUS_BIN" \
  --previous-sha d67a148e7ccbbd272750415213601005af0f38c5
python3 scripts/perf-audit-policy.py run http2 target/perf/http2-policy \
  --previous-bin "$QPX_PREVIOUS_BIN" \
  --previous-sha d67a148e7ccbbd272750415213601005af0f38c5
```

Output directories must be new, so a run cannot overwrite earlier attempts.

To update the proxy baseline, download the latest `qpx-nightly-perf-jsonl`
artifact from the scheduled `nightly_perf_bench` job and regenerate the baseline
with the same checker:

```bash
scripts/compare-proxy-baseline.sh --generate-baseline target/perf/nightly-proxy-compare.jsonl perf/baseline-proxy-compare.json
scripts/compare-proxy-baseline.sh target/perf/nightly-proxy-compare.jsonl perf/baseline-proxy-compare.json perf/proxy-performance-objectives.json
```

Commit the regenerated baseline JSON together with the performance reason.
Baseline generation records measured ratios only. The independent
`perf/proxy-performance-objectives.json` contains release policy and is never
rewritten by baseline generation; it must not be weakened merely to accept a
failing run.

### qpxd text symbol size diagnostic (symbol failures non-gating, restore blocks measurement)

The release binary is stripped (`strip = "symbols"`), so symbol sizes
come from `scripts/qpxd-symbol-size.py` as
`target/perf/qpxd-text-symbols.jsonl`: the 128 largest nonzero text
symbols from `nm -S --size-sort --radix=d -C` (names only, never paths).
The script saves `target/release/qpxd`, relinks with
`cargo rustc --release --locked -p qpxd
--bin qpxd -- -C strip=none` under `RUSTFLAGS=-D warnings`, then
restores the saved binary in `finally` and verifies its SHA.
`SIGINT`/`SIGTERM` handlers raise so `finally` always runs.
Relink/report failures write a sanitized `unavailable` row and exit 0
after restore; only a restore mismatch exits nonzero, which blocks the
later benchmark (no `continue-on-error`).

## Long streaming gate

`scripts/perf-audit-streaming-compare.sh` transfers a 100 MiB response through
the direct backend, qpx, nginx, Apache, and lighttpd. It measures fast readers
and deliberately slow readers. Observations occur at fixed cumulative 32 KiB
boundaries; operating-system `recv` segmentation therefore cannot favor a
proxy that happens to emit smaller frames. The finer interval gives each fast
sample 25,592 gaps instead of 12,792, and twice as many observations at the p99
rank. A bounded illustrative fixture shows that a burst confined to the tail
can fall below the p99 at the finer interval; the captured quantiles alone do
not identify where the pauses began, so this is not an established cause of the
earlier spread. The p99 is still the nearest-rank 99th percentile of the
observed gaps, and every objective and spread cap, including the 3.0 p99
sample-spread cap, is unchanged. The five
implementations are interleaved across rounds. Each proxy requires a majority
of valid samples and uses independent conservative medians for total time,
latency, and CPU efficiency. Fast mode defaults to eight sequential complete
transfers per sample with client reads capped at 32 KiB; repetitions limit timer
quantization. Slow mode defaults to one complete transfer per sample, applying
the configured inter-read delay (`QPX_STREAMING_COMPARE_SLOW_READ_DELAY_MS`,
default 1 ms) at each 32 KiB observation, so a slow sample takes longer but
moves the same bytes. The interval can be overridden with
`QPX_STREAMING_COMPARE_CHUNK_BYTES`. `scripts/test-streaming-gap-percentile.py`
runs in CI alongside the other streaming fixtures and guards both the interval
and the rank rule against regression. Its rank assertions use fixed nearest-rank
indices and literal percentile values rather than deriving expectations from the
estimator they check; the measured verdict still comes from the lane's three
samples. CPU efficiency covers proxy and backend.
In each lane, the speed leader is the external proxy with the lowest `total_ms`.
The speed-equivalent frontier includes every external proxy whose `total_ms` is
at most the leader's `total_ms` times `stability.competitive_frontier_total_ratio`
(1.25). Total-time stability is mandatory for qpx, the direct backend, and
all frontier members, even those not selected as a resource reference. An
unstable proxy outside the frontier remains visible in the artifact but cannot
invalidate an otherwise stable competitive comparison.

The p99 gap, maximum chunk gap, scheduler queue-delay and CPU-rate spreads are
judged against the observed range the lane publishes for them beside their
spread: the `sample_extremes` field of the record, which the record schema
version 7 introduced and which version 8 extended with the CPU rate. Their
objectives are ratios against a reference, so the movement only makes the
measurement unjudgeable when it can change the verdict. The worst end of the
objective - qpx's largest observed value against the reference's smallest, or
qpx's smallest against the reference's largest for a ratio that is better when
it is larger - is compared with the objective's decisive bar: the objective times
the band of that metric for a ratio that is better when it is smaller, and
the objective divided by the band for a ratio that is better when it is
larger. While the worst end stays inside the decisive bar, no observed end of
the metric could have produced a failure, so the movement cannot excuse a
miss and the run stays judgeable.

The CPU rate enters two verdicts in the fast lane: the total-CPU-efficiency
ratio and the dominance score, which carries that ratio beside the other
three. Its worst end is compared with the decisive bar of both, so the run
stays judgeable only while neither verdict could have failed. The slow lane
has no CPU-rate objective, so the movement of the CPU rate cannot excuse a
verdict there, and the tracked stability cap stays the policy for that lane.

`scripts/check-streaming-performance.sh` enforces the tracked objectives in
`perf/streaming-performance-objectives.json`. For a fast reader, qpx must:

- exceed the fastest external proxy's throughput by at least 10%;
- retain at least 35% of direct-backend throughput;
- exceed the throughput leader's total-system CPU efficiency by at least 25%;
- keep first-byte latency within 1.1x of the leader and bound p99
  inter-observation gaps to 3.2x and maximum gaps to 250x;
- exceed the multi-axis dominance score by at least 25%.

For a slow reader, total time, first byte, p99 gap, and maximum gap are bounded
relative to the direct backend. This independently detects lost backpressure or
event-loop starvation even when bulk throughput remains high. For each slow
resource ratio, qpx is compared with the lowest value on the slow frontier for
that metric: total peak RSS, total peak file descriptors, and scheduler queue
delay per transfer (diagnostic only). The references are selected independently,
so a narrow change in the speed winner does not change the resource comparison
when frontier membership stays the same. The summary names the speed winner,
all frontier members, and the reference for each resource ratio.

Every competitive objective is judged against a measurement band. The tail
objectives (p99 chunk gap and maximum chunk gap) use the spread of their own
published metrics, because a tail statistic moves further between samples than
a total does. The remaining objectives - the time, CPU-rate, first-byte,
dominance and resource-peak ones - use the lane's observed total-time and
CPU-rate sample spread, because the benchmark publishes no per-sample spread
for the metrics they measure. A miss inside that band is reported as a marginal
objective and stays visible for trend review; a miss beyond it is a decisive
failure.
Reference spreads never widen the band, because competitor instability must not
excuse a qpx miss. The qpx-vs-external scheduler queue-delay ratio is not an
objective: it stays visible for trend review and never fails the gate. The
paired current-vs-pinned verdict enforces end-to-end latency and throughput
in both fast and slow modes: the median `total_ms` current/reference ratio
must be at most `paired.max_total_time_ratio` (1.25), and the median
`requests_per_cpu_second` ratio must be at least `paired.min_throughput_ratio`
(0.8), with no measurement band. Scheduler queue delay, its proxy/backend
components and paired p99 chunk gap remain report-only diagnostics.

Every band is bounded by a named policy multiplier, so an objective's
effective limit stays within a bounded factor of its documented cap: the
time and CPU-rate objectives use `stability.max_lane_noise_multiplier` (1.25),
and the tail objectives use `stability.max_tail_noise_multiplier` (1.5), which
is wider because a tail statistic moves further between samples than a total
does. The bound matters because the band comes from the subject's own
measurement: without it, a subject whose regression also inflates its
measurement noise would widen the band far enough to excuse the miss it
caused, and the effective limit would be data-dependent rather than the
documented cap. The band also has a floor, `stability.min_measurement_noise_multiplier`
(1.05). A shared CI runner varies more between runs than one interleaved
lane spread shows, so a perfectly stable measurement can still miss a cap by
a few percent for no product reason; that miss is reported as marginal
rather than failing the gate. The floor is the band's lower bound and the
multiplier its upper bound, and the multiplier wins if the two are ever
configured inconsistently.

The band is a multiplicative slack, so the direction of the objective decides
how it moves the effective limit. For a maximum-direction objective the
decisive threshold is the cap times the band, so a band of 1.25 lets the
measurement exceed the documented cap by 25% before the miss is decisive. For
a minimum-direction objective the decisive threshold is the cap divided by the
band, so the same band lets the measurement fall 20% below the cap before the
miss is decisive: with the lane band at its maximum of 1.25, the fast
throughput objective's cap of 1.1 has a decisive bar of 1.1 / 1.25 = 0.88.
Within the bound the measured spread still sets the band, so the same miss on
a stable measurement is still reported against the cap.
`scripts/test-streaming-performance.py` exercises both sides of both bounds
against synthetic lanes so the noise model is checked without running the
benchmark.

### Linux warmed diagnostic

`QPX_STREAMING_COMPARE_WARMED_SMAPS=1` requires pair-only slow mode, one
sample attempt and one fast transfer. After warm-up, `streaming.qpxd.warmed-smaps.json`
reports mapping totals and `qpxd_executable_rss_kb` by permission: `code` (x),
`writable` (remaining w), `read_only` (rest). Live `fd_counts` groups descriptors
0–2 as `stdio`, then counts `socket`, `pipe`, `eventpoll`, `eventfd`, `inotify`
and `other`. Top-level `observer_pipe_matches` counts non-stdio pipe descriptors
with the same number and pipe identity in the separately executed observer
from the same launcher. A match shows sharing, not how the pipe was acquired.
Descriptors closed during capture are skipped; unreadable inputs
fail capture. Synthetic `--smaps-file` summaries omit both descriptor fields. These
aggregates contain no paths or identifiers and do not affect objectives.

### The paired reference build in the streaming lane

The streaming lane also measures a reference build. When the caller exports
`QPX_PREVIOUS_BIN`, the script starts that binary on its own port with the
same reverse route, the same origin and the same body limit as the current
build, and measures the two next to each other in every round. The order
inside the pair alternates between rounds, so round one measures the current
build first and round two the reference first, and neither build can gain
from a fixed position in the round. The CI proxy audit exports the pinned
previous release this way, so the lane now performs the paired measurement
the matched-source section describes, against the pinned release rather than
against an arbitrary earlier commit.

The paired end-to-end latency and throughput verdict is enforced, not advisory.
`scripts/check-streaming-performance.sh` requires all three paired rounds in both fast and slow modes.
It verifies the exact current and pinned source SHAs and requires each mode's median `total_ms` current/reference ratio to be at most `paired.max_total_time_ratio` (1.25) and its median `requests_per_cpu_second` ratio to be at least `paired.min_throughput_ratio` (0.8).
Either metric can cause a miss; scheduler queue delay and its proxy/backend components are diagnostics only.
A missing reference, incomplete sample, malformed comparison or source mismatch fails closed.

On a complete first miss, the comparator takes one fresh confirmation sample for that mode only.
It restarts the current and pinned builds against the same streaming origin.
It repeats the configured paired-round count and counterbalanced order.
It does not rerun external proxy lanes.
A decisive miss in the same mode remains a failure.
A complete confirmation with matching source identities, workload and round count clears the first miss only when both enforced medians meet their objectives, even if only one metric missed initially.
The first miss is retained as `unconfirmed_misses` in `streaming-compare-confirmation.json` and reported in CI.
This does not clear unrelated streaming objective failures.
A missing, incomplete, invalid or mismatched confirmation never clears the first miss; an incomplete first sample is not confirmable.

The initial report is written to `target/perf/streaming-compare-reference.json` beside the streaming JSONL.
Confirmation raw samples and reports live under `target/perf/paired-confirmation/` and are retained in the existing uploaded streaming evidence.
Both reports carry the current and pinned source SHAs and workload.
Per-mode reports include round counts and median, minimum and maximum current/reference ratios, plus median differences for total time, CPU rate, p99 chunk gap and queue delay. Each retained sample also records `proxy_scheduler_run_delay_ns` and `backend_scheduler_run_delay_ns` from the corresponding process-tree `/proc/<pid>/task/<tid>/schedstat` deltas; their sum is the existing `total_scheduler_run_delay_ns` when both counters are monotonic. If kernel counters or any task schedstat read are unavailable, malformed, or a process-tree counter decreases between reads, component values are null and marked incomplete while the existing total metric keeps its previous calculation. The per-transfer component fields are in microseconds and raw records retain the sample's proxy, source SHA, read mode and round. For `direct-backend`, the proxy component is zero and the backend component owns the measured process tree. The total and component queue-delay fields aid attribution only; none affects the paired verdict.
A `total_ms` ratio above 1 means the current build was slower; a `requests_per_cpu_second` ratio below 1 means it was less efficient.
The qpx-vs-external queue-delay ratio remains trend-only and never affects failure or judgeability.

### Evidence for the paired verdict change

Exact-source paired runs on publication `c76f6161`, run `43836556957`
(three paired rounds plus same-mode confirmation; fast artifact
`vcs-read/c0da2846c1ee468ca8c60cb73ba37a90`, slow artifact
`vcs-read/db000356d64a4182b502132034349780`) measured current/reference
fast total time at 0.4595x, p99 gap at 0.1867x and requests per CPU second at
3.94x. Slow-mode ratios were 1.005x, 0.981x and 3.0x respectively. Yet the
fast scheduler queue-delay proxy at 1.416x exceeded its former 1.25 objective
and blocked the aggregate gate despite the decisive product outcome.
Operator answer
`operator/qpx/a-q7d13719fd54b3d92f1c0cbd3dba5ba2f31cd67ea-1794822640`
identified that proxy verdict as the defect: judge end-to-end latency and
throughput per mode, retaining scheduler delay as diagnostics. This measures
the product promise rather than lowering a bar; the workload, competitive
objectives, lanes, three paired rounds and exact-source confirmation remain
unchanged.

`scripts/test-streaming-reference-comparison.py` exercises the pairing, the
missing-reference case and the report against synthetic per-round records.
The lane's own pairing is exercised as well:
`scripts/test-streaming-pair.py` drives the plan that owns the round, the
library that holds that plan while the lane measures, and the record the
lane's writer produces, so a pair whose members no longer share a round, or
a record that carries a round of its own, fails there instead of leaving
the lane with a silently degraded report. The lane states no round of its
own: it begins each round with the plan, and the plan's round is the round
every record of that round carries. The per-round samples themselves
reach the artifact logs, one file per proxy, read mode and round
(`target/perf/streaming-compare-logs/*.valid-samples.jsonl`); the report
carries the statistics of the paired rounds.

## Allocation gate

The system allocator is the production default. The optional `mimalloc-allocator`
build feature is available when a workload demonstrates a benefit (an
exact-head competitive-lane comparison at 100x1MiB HTTP/2 streams showed no
RSS change). The allocation profiler builds the same code with the
`system-allocator` feature so Valgrind DHAT can observe every allocation
accurately.
`scripts/check-allocation-budget.sh` enforces the per-request byte and
allocation-count budgets in `perf/allocation-budget.json`; profiling does not
disable HTTP functionality.

Tracked lanes:

- `reverse_http1_plain_small`
- `reverse_http2_plain_small`
- `h3_qpx_backend_unary_1kb`
- `h3_qpx_backend_stream_100mb`
- `h3_sse_100_events`
- `grpc_server_stream_10000_messages`
- `grpc_web_text_stream_10000_messages`
- `connect_streaming_messages`
- `client_cancel_mid_stream`
- `body_channel_capacity_sweep`

Current local smoke baselines from the plan-f1 Phase 0 lanes, measured with
`cargo test -p qpxd --release --test perf_smoke -- --nocapture` on the
developer runner:

| Lane | Requests | Throughput | p95 |
| --- | ---: | ---: | ---: |
| `reverse_dispatch_rules_200` | 512 | 25122 req/s | 2 ms |
| `reverse_h3_bulk` | 128 | 96 req/s | 32 ms |
| `reverse_ipc_executor` | 32 | 575 req/s | 8 ms |
| `forward_mitm` | 32 | 2381 req/s | 2 ms |

Key cost signals:

- `qpx_body_buffering_events_total`
- `qpx_body_spooled_bytes_total`
- `qpx_h3_request_body_drains_*`
- `qpx_h3_origin_pool_*`
- `qpx_quic_broker_dropped_datagrams_total` (drop count by queue and reason)
- `qpx_quic_broker_packet_copy_bytes_total` and
  `qpx_quic_broker_packet_size_bytes` (copy volume and payload size by bucket)
- `qpx_quic_broker_packet_pool_events_total` (packet-pool events by event and
  bucket)
- `qpx_tunnel_*`

These broker signals describe socket-broker drops, packet copies and pool
events. Copies include individual inbound datagrams separated after UDP receive
offload. These signals do not measure HTTP/3 stream-payload totals or receive-channel
utilization. The separate `qpx_datagram_*` metrics in
`docs/http3-streaming.md` measure stream payloads and sampled channel
utilization, not exact queue depth.

Use `qpxd explain --format json` before rollout to identify routes that can buffer and why.
