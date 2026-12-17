# Performance

qpx is streaming-first on the default HTTP hot path. Features that need exact body inspection, retry templates, full capture, or compatibility bridges are explicit and bounded.

CI performance tests are regression and dominance gates, not marketing
throughput claims. Every external comparison runs qpx, the direct backend, and
the competing proxies on the same runner and uses dimensionless ratios. A
dedicated benchmark claim still requires fixed hardware, pinned CPU policy, and
representative upstream/downstream latency.

## Required audit categories and independent comparisons

The audit has eight isolated jobs: protocol, HTTP/1 proxy and origin/cache,
HTTP/2, streaming, allocation, netem, HTTP/3 interoperability, and callgrind.
The aggregate `perf_audit` gate requires every category to succeed, including
all 16 existing measurements and evaluations. Missing or skipped evaluations
fail the category and the release gate. `scripts/check-perf-audit-gates.py`
checks this wiring as part of the CI acceptance checks.

Every evaluation preserves its command exit status and writes its complete
output and a structured result under `target/perf/evaluations/`. Each category
uploads those files even on failure. Origin/cache and HTTP/2 results also list
the actual ratio, limit, direction, and violation percentage in the Actions
summary. Invalid sample diagnostics remain in the full log and summary.

The aggregate job downloads all eight category artifacts and checks every
required evaluation's commit, label, exit status, and log. Missing artifacts,
missing objective checks, invalid numeric values, and failed or skipped jobs
fail the aggregate gate. `qpx-perf-audit-summary` preserves both JSON and Markdown
reports, including absolute measurements, ratios, runner environments, and
the minimum, mean, maximum, and population standard deviation across independent
runs. Every individual run must pass; an average cannot hide a failed run.
The aggregate Actions summary includes the thresholds, violations, and diagnostic
log tails from all categories.

An initial cost comparison from GitHub job timestamps is retained below. Wall
time spans the audit jobs from their first start to final completion; runner
time sums their individual durations, including the shared build and aggregate
jobs after splitting. It excludes workflow queue time and unrelated CI jobs.

| Run | Audit wall time | Audit runner time | Result |
| --- | ---: | ---: | --- |
| [Original audit, `9500bb1`](https://github.com/t-koba/qpx/actions/runs/35880330277) | 95.55 min | 95.55 min | Failed |
| [Split audit, `fccf507`](https://github.com/t-koba/qpx/actions/runs/37100811495) | 35.57 min | 84.10 min | Failed |

These are observed failed runs, not a controlled performance comparison or proof
of completion. Repeat this accounting for the final revision's three successful
independent comparisons before claiming the final CI cost.

For three independent Linux comparisons, dispatch CI on the implementation
branch with `repeat_perf=true` and an explicit `baseline_ref` commit. HTTP/1,
HTTP/2, and streaming each run on three separate Ubuntu 24.04 runners. A shared build job builds the baseline and candidate before any comparison,
and every HTTP/1, HTTP/2, and streaming runner runs both revisions sequentially with the candidate's
measurement harness. Run 2 reverses revision order. HTTP/1, HTTP/2, streaming,
and netem use the same artifact binaries built with Rust 1.98.1; every runner
verifies the revision, compiler, executable permissions, and SHA-256 checksum
before measuring. This avoids redundant builds and prevents compiler updates
from changing the before/after comparison. Baseline
results and logs are separate artifacts. The baseline is checked in explicit
`measurement-quality` mode: complete samples, process accounting, and finite
stability limits are required, while product performance objectives apply to
the candidate in the default `acceptance` mode. An unstable or incomplete
baseline fails the comparison step. Other benchmarks never run concurrently
on that runner.

The runner manifest records CPU model, memory, kernel, runner image, compiler,
and revision. HTTP/1 records retain ready-process RSS (after one successful
readiness probe), the baseline before load, peak RSS, and both growth values.
A readiness measurement includes the probe and is not a pre-request allocation
measurement. This distinction must be preserved when interpreting memory costs.

Set `QPX_PROXY_COMPARE_THREAD_DIAGNOSTICS=1` only for a separate Linux
diagnostic run. It samples every implementation's process tree, including
per-thread CPU, scheduler queue time, and wait channel, into CSV files. This
sampling perturbs the workload; diagnostic records cannot satisfy either
HTTP/1 performance gate. The `proxy-phases` diagnostic enables the internal
`qpx_perf_phase` tracing target and records one timing per 1024 invocations at
each phase call site. It separates origin response headers, cache body transfer,
persistence and index updates, WebDAV metadata/file reads, blocking dispatch,
and file-backed sending. Timings are elapsed wall time, include scheduling and
can overlap; they must not be added together or interpreted as CPU time. The
phase summary retains the source log, sample count, interval, median, p99 and
maximum. Raw logs and thread samples remain diagnostic artifacts.
Sampled Linux file sends also record the TCP send queue and its unsent subset
after handing the body to the kernel. `socket-queue-summary.json` preserves
their byte distributions by source and body size. Sampling failures invalidate
the diagnostic summary; these measurements never run in ordinary gates.
The Linux sample on `0c16efb` showed a median 917,610 unsent bytes when a
1 MiB WebDAV send returned, while the send itself took a median 70.8 us.
File-backed transfers now temporarily apply a 64 KiB `TCP_NOTSENT_LOWAT` so
socket readiness follows client progress. The original setting is restored
after success, I/O failure, and cancellation. This changes queue management,
not the total socket buffer or the file contents. See the
[Linux TCP queue documentation](https://kernel.org/doc/html/v5.12/networking/ip-sysctl.html#tcp-notsent-lowat-unsigned-integer).

The `feature-callgrind` diagnostic profiles the actual 1 KiB feature-rich
configuration after warmup, with collection enabled only during the timed
requests. It preserves instruction profiles and annotations. On revision
`30d2ddc`, memory copies accounted for 50.72% of instructions in the first
sample; the outer reverse dispatcher contributed 36.76% through copies into
its heap allocation. The dispatcher now constructs the pinned future in a
separate function and boxes only the selected span variant. This preserves
request-span behavior and avoids moving both inactive variants on the hot path.
A second instruction profile still placed about 50% of its instructions in
memory copies, now in that constructor. Boxing only the cold IPC/HTTP dispatch
branches after a cache miss reduces the outer future from 30,488 to 20,544 bytes
on the local ARM64 debug build; cache hits do not allocate those branches.
Separating the general route state and allocating provider resolution only when
needed reduces this further to 6,472 bytes in the same compiler diagnostic.
The future-size regression uses a real compiled route and an 8 KiB budget.
The Linux native CPU diagnostic on revision `203f44a` attributed 11.76% of
feature-rich CPU samples in its second timed window to memory copies. Further
state-size inspection found that every head-only HTTP guard carried 3,776 bytes
of inactive body-evaluation state. Immediate guard results now use a ready
future; only body evaluation allocates its pending state. The same local ARM64
build measures 240 bytes for this guard. Reverse access control allocates the
provider future only when a provider is configured and borrows audit context
until rejection or body inspection requires ownership. Its size regression has
a 4 KiB budget. Request-collapse leaders also return a ready result; only
followers allocate the waiting and repeated-lookup state. QUERY body hashing
is allocated only for QUERY requests. These changes preserve guard, provider,
rate-limit, collapse, and body-inspection behavior; native profile shares and
state sizes are diagnostic evidence, not proof of passing performance ratios.
The exact Linux ELF from diagnostic revision `ec1e2ed` still copied 14,288 bytes
into the reverse-request allocation and 6,456 bytes into the uninstrumented
dispatcher allocation. Allocating with `Box::new_uninit` before constructing
the future and completing it with safe `Box::write` removes those whole-state
copies. The ELF from revision `2cd69fe` retains only initialized captures
(a 1,624-byte request-state block and a 656-byte dispatcher block), while the
allocation count and pinning boundary remain unchanged. Both native profiles
have zero lost samples and preserve the ELF digest. This proves the generated
copy removal; it does not establish passing normal performance objectives.
The `cache-miss-callgrind` diagnostic profiles the actual persistent cache
workload, including warm hits and unique misses, with the same instrumentation
boundaries and raw profiles as `feature-callgrind`.
The `proxy-native` diagnostic uses Linux perf's software CPU clock at 199 Hz
with DWARF call stacks, including kernel CPU work. It preserves raw profiles
and symbol reports for the cache and feature-rich roles. The exact ELF executable
is preserved as gzip with its SHA-256 and uncompressed size before measurement,
so raw addresses and DWARF stacks can be resolved after the runner is removed.
Report generation verifies the executable's ELF format, size and SHA-256 against
that recording before decoding any addresses. Per-window reports select timed
attempts; calibration retains its raw evidence without generating separate
workload reports. All reports
are retained before sampling-quality validation; any lost samples fail the
diagnostic and are recorded explicitly in `sampling-quality.json`. Each perf
ring uses 8 MiB to retain DWARF samples during report-consumer scheduling delays;
the lifecycle record preserves that diagnostic buffer capacity. Its isolated process
group owns both the profiler and server and waits for their shutdown. These
instrumented records cannot satisfy normal performance acceptance gates.
Before measurement, a real qpxd local-response server verifies that terminating
the wrapper closes the complete profiler/server process group. Lifecycle records
retain the owner, timestamps, exit status, and any forced shutdown; incomplete
shutdown is a diagnostic failure. CPU diagnostics have a 20-minute deadline,
and individual symbol reports have a three-minute deadline. Self-CPU reports omit
rendered call graphs while raw DWARF stacks remain available for further analysis.
The `feature-large-io` diagnostic reuses the HTTP/2 syscall tracer for the real
1 MiB feature-rich cache pair. Socket writes retain timestamps, return sizes
and durations using [raw argument formatting](https://github.com/strace/strace/blob/master/doc/strace.1.in),
without decoding payload buffers. The real TCP ownership probe verifies this
format before measurement. The same diagnostic also reuses the Linux TCP_INFO
sampler at its existing 100 ms interval for both cache listeners, retaining
socket cookies, queue/window counters, monotonic timestamps and sampling overhead.
Loss estimates, outstanding retransmissions, DSACK duplicates and reordering
counters follow the [Linux TCP_INFO UAPI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/tcp.h).
These distinguish transport recovery observations; retransmission alone does not
prove packet loss, and 100 ms snapshots cannot resolve individual recovery events.
Its real TCP probe must pass before recording. Set the workflow's `socket_syscalls`
input to false to record the same TCP counters without syscall tracing, checking
whether queue and retransmission observations persist without strace overhead.
Both modes retain diagnostic provenance and cannot satisfy acceptance gates.
Tracing overhead makes these records diagnostic;
they do not replace normal performance acceptance.
The `http2-native` variant records the 1 KiB, 100-stream workload in the same
way. HTTP/2 schema 11 requires explicit instrumentation provenance and workload-only
CPU and scheduler counter windows. Counter snapshots surround the completed
client workload before stopping samplers or processing their output. Native
HTTP/2 diagnostics also retain descriptor targets after the first FD observation
and each new peak, reusing the process-tree snapshot reader. Each retained record
contains the triggering count and observation/capture timestamps. Descriptors may
close or change between these reads, so target counts are not an atomic breakdown
of the earlier peak. Sampler CPU accounting includes capture work; normal gates
do not enable it, and HTTP/2 rejects target capture without diagnostic provenance.
These diagnostic rows and rows missing that provenance are rejected by the required
gate. Reports are restricted to the workload windows recorded by the real RSS
sampler's monotonic timestamps, separating warmup and the individual samples.
The `streaming-native` variant records the fast and slow 100 MiB transfers with
the same owned profiler group and workload-window reports. Streaming schema 10
also requires explicit instrumentation provenance and rejects native diagnostic
records in the required gate. CPU profiles are diagnostic evidence only; the
uninstrumented streaming comparison remains mandatory.
The persistent miss instruction profile exposes an eviction-specific cost:
after the hot cache fills, repeated path-component comparisons dominate the
second and third samples. Recent-entry invalidation now compares the existing
32-byte disk file identity, shared by a response's body and metadata, rather
than reparsing every path. Canonical path validation also avoids constructing
temporary paths. Real-file eviction tests verify that both recent entries are
invalidated while the persistent object remains readable.
These diagnostic percentages and type sizes are not throughput improvements;
acceptance still requires three independent normal comparisons. The `origin-cache` diagnostic
runs the normal origin/cache workload and its unchanged objectives separately
from instrumentation, to obtain focused feedback before the complete CI matrix.

Linux descriptor snapshots and I/O counters use the same privileged reader for
both implementations because reference servers can disable process dumping.
Unreadable data is a measurement failure. FD and RSS peak sampling use persistent readers at 20 Hz and 100 Hz respectively,
so polling does not repeatedly launch interpreters or shell utilities during
load. Raw observations and achieved sampling gaps are preserved with the logs;
a sampler failure or missing completion record invalidates the measurement.
Normal WebDAV comparisons do not sample only qpx's threads. HTTP/2 reference instability must fail measurement quality checks;
a permissive spread value must not be used to turn an unstable lane green.

A CI run passing the old role thresholds does not prove nginx/Apache parity.
Tighten the principal role objectives only after all three independent valid
comparisons demonstrate the new limits; retain raw results for that decision.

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

The HTTP/1 comparison writes `target/perf/perf-audit-proxy-compare.jsonl` with
`direct-backend`, `qpxd`, nginx, Apache, and lighttpd rows. The benchmark
interleaves every implementation across three rounds and requires a majority of
valid samples. It aggregates each metric independently: lower medians for
throughput and CPU efficiency, upper medians for latency, and maxima for error
and memory counters. This prevents an unusually fast request-rate sample from
silently carrying unrelated latency or CPU measurements into the result.
`scripts/compare-proxy-baseline.sh` evaluates all of these axes against the best
external result on the same runner:

- request throughput;
- requests per process-tree CPU second;
- p99 latency;
- the geometric multi-axis dominance score.

The gate also preserves the prior runner-relative baseline. On every lane, qpx
must exceed the independently strongest external throughput and CPU-efficiency
results by at least 25%, beat the best external p99 latency by at least 20%, and
reach a geometric multi-axis dominance score of at least 1.25. This is stricter
than comparing qpx with a single chosen competitor because the reference may
come from a different implementation on each axis. It rejects a lane without at
least 10% direct-backend headroom, and rejects throughput or CPU sample spread
above 10%. Direct-backend efficiency and p99 spread remain in the artifact so
backend saturation and runner noise remain visible.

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
- `origin_local_http1` compares qpx local origin responses with nginx static
  responses for the 1 KiB request-rate lane.
- `origin_webdav_http1` compares qpx WebDAV GET with Apache `mod_dav_fs` for
  1 KiB and 1 MiB resources. This deliberately uses a DAV-capable reference;
  comparing qpx WebDAV only with a semantics-free static file server would not
  be an equivalent workload. redb remains the durable metadata source of truth;
  committed properties, content types, and bindings are published through
  immutable read snapshots. File data is shared only while its size and
  modification timestamp still match the filesystem, so the optimization does
  not turn external file changes into stale responses. Canonical resource IDs
  are Arc-backed, while every path component is still checked for symlink
  traversal on each filesystem access. The comparison mounts the same physical
  data directory at `/dav/` in both products: qpx uses its normal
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

Persistent in-memory object writes use vectored I/O for framing, body, and
metadata rather than issuing a separate write for each buffer. Short writes
advance the remaining buffers; interrupted writes retry and zero-progress or
other failures propagate. The atomic rename and capacity accounting remain
unchanged. Directory validation runs at the actual write boundary, checks
existing components before attempting creation, and never memoizes verified
paths. Replacing a previously checked parent with a symlink is rejected on the
next write. Real-filesystem tests cover concurrent directory creation, parent
replacement, complete object sizes, restart reads, and empty objects.
  verifies output from both implementations and removes all temporary files on
  normal and abnormal exit. This preserves the production formatting, buffering, and
  filesystem-write cost without accumulating hundreds of megabytes per CI run.

Async-I/O comparisons allocate the same workers to qpx and the applicable
nginx reference: three for local-origin, four for cache, and four for the
feature-rich role. WebDAV uses two qpx async-I/O workers; this preserves the
single-frame `Bytes` fast path without cross-worker memory-bandwidth contention
under the fixed 64-connection load. The qpx WebDAV runtime bounds its blocking
filesystem pool at 16 threads, independently of async I/O. The pool remains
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

The qpx binary used by this harness enables the default production feature set
plus both HTTP/3 backends. Profiling-only `system-allocator` and the alternative
native-TLS build are intentionally excluded: enabling an instrumentation
allocator or two mutually exclusive TLS execution choices does not represent a
production request path. Runtime features are measured by the feature-rich
route rather than treated as zero-cost merely because they compile.

`scripts/check-origin-cache-performance.sh` enforces every declared lane in
`perf/origin-cache-performance-objectives.json`. Request-rate lanes require at
least 25% more throughput and CPU efficiency, at least 20% lower p99 latency,
and a geometric multi-axis dominance score of at least 1.25. The fully enabled
1 KiB lane requires at least 20% more throughput and CPU efficiency together
with 20% lower p99 and a 1.3 dominance score. For 1 MiB loopback lanes, memory
bandwidth and the client can become the shared throughput ceiling; those lanes
therefore forbid throughput regression, cap p99 at 1.15x, require at least 40%
higher CPU efficiency, and retain a dominance score of at least 1.1. WebDAV
additionally requires at least 50% higher CPU efficiency. This prevents a
bandwidth ceiling from hiding material efficiency or tail-latency gains without
accepting a merely marginal overall result. Missing
roles, unequal worker counts, unverified responses, unstable samples, or a
partially emitted matrix fail the release gate. Stability uses the narrowest
majority window of valid interleaved samples, matching the conservative median
instead of allowing one discarded outlier to dominate a max/min spread. qpx
majority spread is capped at 10%, and the reference at 15%. Connect, write,
timeout, non-2xx, and body-length errors must be zero. `wrk` read errors caused at the
sampling boundary are accepted only within the recorded 1000 ppm ceiling, and
failed-request accounting must match that bounded count exactly.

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
`scripts/check-http2-performance.sh` requires no per-lane throughput or
total-system CPU-efficiency regression, bounds mean latency to 1.05x, p99 to
1.1x, and maximum latency to the external leader on every lane. Every lane must
reach at least 1.25 multi-axis dominance, and the geometric score across the
complete four-lane matrix must reach 1.5. qpx sample spread is capped at 10%;
reference spread is recorded and capped separately so runner noise cannot
silently excuse a qpx regression. The qpx HTTP/2 server runs streams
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

## Long streaming gate

`scripts/perf-audit-streaming-compare.sh` transfers a 100 MiB response through
the direct backend, qpx, nginx, Apache, and lighttpd. It measures fast readers
and deliberately slow readers. Observations occur at fixed cumulative 64 KiB
boundaries; operating-system `recv` segmentation therefore cannot favor a
proxy that happens to emit smaller frames. The five implementations are
interleaved across three rounds. Every scheduled sample must be valid; missing
or invalid samples fail the measurement. Each proxy
uses independent conservative medians for total time, latency, and CPU
efficiency. Fast mode performs eight complete transfers per sample so subsecond
timer quantization cannot dominate CPU accounting. CPU efficiency includes both
the proxy and the shared backend. Stability is mandatory for qpx, the direct
backend, the winning external proxy, and every external proxy within 25% of the
leader. A distant unstable implementation remains visible in the artifact but
cannot invalidate an otherwise stable competitive comparison.

`scripts/check-streaming-performance.sh` enforces the tracked objectives in
`perf/streaming-performance-objectives.json`. For a fast reader, qpx must:

- exceed the fastest external proxy's throughput by at least 50%;
- retain at least 80% of direct-backend throughput;
- exceed the throughput leader's total-system CPU efficiency by at least 25%;
- keep first-byte latency within 1.1x of the leader and make both p99 and
  maximum inter-observation gaps no worse than the leader;
- exceed the multi-axis dominance score by at least 25%.

For a slow reader, total time, first byte, p99 gap, and maximum gap are bounded
relative to the direct backend. This independently detects lost backpressure or
event-loop starvation even when bulk throughput remains high.

## Allocation gate

The production binary uses the system allocator by default. Mimalloc is opt-in
through `mimalloc-allocator`; an explicit `system-allocator` takes precedence
when both features are enabled. The allocation profiler explicitly selects
`system-allocator` so Valgrind DHAT can observe allocations.
`scripts/check-allocation-budget.sh` enforces the
per-request byte and allocation-count budgets in `perf/allocation-budget.json`.
This explicit profiler selection does not disable HTTP functionality.

Tracked lanes:

- `reverse_http1_plain_small`
- `reverse_http2_plain_small`
- `h3_h3_backend_unary_1kb`
- `h3_qpx_backend_unary_1kb`
- `h3_h3_backend_stream_100mb`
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
- `qpx_datagrams_*`
- `qpx_tunnel_*`

Use `qpxd explain --format json` before rollout to identify routes that can buffer and why.

HTTP/2 completion processing now drives the connection after at most eight
ready completions, after an admission poll, or immediately after the final
outstanding stream completes. The native 1 KiB/100-stream profile attributed
2.19% of its second timed window to the connection driver itself; the change
avoids flushing each already-ready completion separately while preserving
flow-control progress. Real TCP regressions cover 128 responses and concurrent
slow readers with bodies larger than the connection flow-control window.
This is a candidate optimization until normal Linux comparisons pass.

Closed-idle origin tests synchronize with TCP EOF on the pooled client socket,
rather than treating a server-side close notification as proof that the client
has received FIN. Every pooled raw HTTP/1 connection is probed on reuse; the
previous five-second probe exemption is removed. No new request retry is added.
The native proxy diagnostic also preserves bounded memory-copy caller reports
for each second timed window, with absolute sample percentages. These reports
identify the remaining copy paths without treating instruction counts or
instrumented timings as acceptance measurements.

Streaming CPU efficiency uses Linux process CPU clocks, not `/proc/stat` tick
counts. The previous 100 Hz accounting quantized subsecond fast-transfer CPU
measurements to 10 ms. Schema 7 requires nanosecond process-clock provenance;
raw before/after snapshots preserve per-process CPU values and clock resolution.
Completed thread CPU time remains included in its process clock. Schema 9 brackets
CPU and scheduler counters immediately around the client workload, before sampler
shutdown and report processing. Resource peaks still use the complete sampled
workload; this counter boundary correction does not change any performance limit.
Workload sizes,
reference pairing, sample aggregation, and all acceptance thresholds are unchanged.
A disappearing measured process, inadequate clock resolution, or decreasing CPU
counter invalidates the measurement instead of becoming zero CPU consumption.
Resource ratios use the same validation across proxy, origin/cache, HTTP/2, and
streaming gates. Equal measured zero costs mean parity. A positive measured cost
against a zero reference has no finite ratio: it fails with the workload, metric,
both absolute values, and a null ratio. Maximum floating-point sentinels and
non-finite violation percentages are not used for this case.

Native copy-call reports disable perf's inline source expansion: the runner's
addr2line resolver failed to read its cached ELF and retried each address until
the report deadline. Function call chains remain recorded and displayed; the
raw DWARF stacks and real binary are preserved for source-level analysis.
CPU recording uses `--no-buildid` to defer stack processing until reporting:
perf 6.17 also walks callchains during build-ID postprocessing, and the same
resolver failure prevented graceful recorder shutdown. The preserved exact ELF
and SHA-256 remain required; report generation still rejects forced shutdown,
lost samples and incomplete windows. Workload binaries must not be rebuilt
between recording and reporting.
The `webdav-native` diagnostic profiles the normal 1 KiB and 1 MiB WebDAV
workloads against Apache, retaining per-thread waiting snapshots and six timed
CPU reports. It preserves the normal allocator environment and does not replace
any required performance gate.

The `http2-windows` experiment compares h2load's 30-bit default stream/connection
windows against 24-bit windows, sequentially on the same runner with the same
binary, 1 MiB bodies, and 100 streams. It records the wrapper and exact client
settings and keeps all records explicitly diagnostic; required gates reject them.
Each condition still enforces the existing finite 1.25 reference and 1.1 candidate
throughput/CPU spread limits and requires complete clean samples. A failed first
condition does not suppress evidence from the second condition. This diagnoses
reference stalls without changing the required workload or its objectives.

The `webdav-sockets` diagnostic samples Linux TCP information for both real
WebDAV servers alongside thread counters. It preserves raw `ss` output, process
identity, timestamps, TCP MSS, and observed bytes per data segment for every
workload round. This instrumented run is excluded from acceptance. Its segment
density describes observed active connections rather than a total packet count;
missing traffic attribution or workload rounds fail the diagnostic.

HTTP/2 request-count calibration must finish within 1.25 times the target
measurement duration. Each measured sample must last between target / 1.25
and target * 1.25 (8–12.5 seconds for the default 10-second workload).
Exact-workload calibration must lie within target / sqrt(1.25) and
target * sqrt(1.25), leaving the other half of the multiplicative budget for
rate drift before measurement. The measured-sample limits remain unchanged.
This budget uses the reference throughput stability envelope: a short sample can
underrepresent scheduler and resource costs, while a stalled calibration can
underestimate the subsequent request count. Every scheduled sample must be
valid; failed samples cannot be discarded to obtain a passing majority. The
gate verifies the minimum and maximum durations across all samples. Invalid
samples retain their actual metrics, limits, and reasons in JSONL artifacts,
and the raw per-request latency logs are retained for valid and invalid runs.

CPU, scheduler-delay, and process-tree I/O counters must not decrease between
observations. A decrease invalidates the measurement with the counter name,
before/after values, delta, and zero lower bound; it is never clamped to zero.
Proxy and backend scheduler counters are checked separately before summing so
one process cannot hide a missing observation from another. The real process
sampler check also verifies rejection of reversed real CPU observations.

The `http2-io` diagnostic traces the real h2load client, both reverse proxies,
and their real nginx origins for the 1 MiB / 100-stream workload. It records
epoll/poll waits, futex waits, socket options, connection/close operations,
and descriptor ownership with per-process timestamps and syscall durations.
Payload read/write buffers are excluded. Each tracer and its actual program
share an owned process group with bounded termination, verified first using
a real qpxd local-response server. Traced measurements carry diagnostic
provenance and cannot satisfy required performance gates. Long waits and
process lifecycle records are retained even when measurement quality fails.

The HTTP/2 syscall diagnostic uses strace seccomp filtering to avoid ptrace
stops for unobserved payload I/O. Its real-server ownership probe and every
server lifecycle must confirm kernel seccomp filter mode in `/proc`; an
unavailable filter cannot silently fall back to a valid diagnostic run.

## Observed CI timing after category separation

Job timestamps from the original [CI run 35880330277](https://github.com/t-koba/qpx/actions/runs/35880330277)
and [CI run 37077837510](https://github.com/t-koba/qpx/actions/runs/37077837510)
provide the following observations. Performance wall time spans the first
performance job start through the last performance job completion. Runner time
sums elapsed time for performance jobs, including the shared build and aggregate.
Queue time is excluded.

| Observation | Original audit | Separated categories |
|---|---:|---:|
| Performance wall time | 95.55 min | 34.37 min |
| Performance runner time | 95.55 min | 91.55 min |
| Entire CI wall time | 95.83 min | 34.47 min |

Both executions failed their performance gate. They used different product
commits and measurement validation rules, so this single pair does not establish
a reproducible runner-cost improvement. The separated run's longest lane was
proxy at 30.13 minutes; HTTP/2 took 12.25 minutes and netem 17.73 minutes.
Repeat this accounting after all required measurements pass at the final commit.

The `http2-events` diagnostic records kernel syscall tracepoints without ptrace.
Its workload reuses the required HTTP/2 network namespace, MTU 1500, balanced
client/server CPU partition and eight-second minimum calibration. The recorder
and SOCK_DIAG sampler run inside that namespace; the pre-build socket probe
remains a separate recorder functionality check.
It observes enter/exit events for epoll waits and connect calls with
`CLOCK_MONOTONIC`, retaining process and thread IDs for alignment with resource
sample windows. Linux SOCK_DIAG snapshots retain acknowledged, sent, received,
and unsent bytes, send/receive windows, queue depths, and retransmission counters
every 100 ms for the five IPv4 benchmark listener ports. Socket cookies identify
connections across port reuse. Kernel tracepoints record retransmissions.
System-wide futex events and per-packet TCP probe events are excluded: idle waits
dominated the first recording, and per-packet recording produced 5.7 GB of data
without reproducing the long stall. A real TCP readiness and SOCK_DIAG counter
probe verifies both recorders before the
comparison. Missing tracepoints, missing comparison processes, or lost events
fail the diagnostic. Raw perf data and the decoded event stream are retained.
Payload buffers are not captured, and instrumented measurements remain excluded
from acceptance. This diagnostic is intended for stalls that disappear under
strace; kernel recording still requires checking its effect on the workload.

The `http2-mtu` diagnostic runs the real 1 MiB, 100-stream comparison in an
owned Linux network namespace, sequentially comparing loopback MTU 65536 and
1500 on the same runner. It does not modify the host interface or replace
required measurements. Both results, logs, and exit statuses are retained; a
failed phase makes the diagnostic fail after both phases finish. Both phases
use the same 100 ms SOCK_DIAG sampler, retaining negotiated MSS, queues, receive
windows, and ACK progress without capturing payloads. Sampler metadata includes
its process CPU time, elapsed time, and fraction of one CPU core, so observer
overhead can be assessed rather than assumed negligible. Calibration lasts at
least eight seconds in this diagnostic only; normal comparisons retain their
existing calibration setting. The namespace
identity and interface MTU are recorded before starting servers; all three samples still
require complete responses within the existing duration budget. Its rows are
marked diagnostic and cannot satisfy required acceptance gates. This experiment
also runs the existing HTTP/2 checker in `diagnostic-quality` mode with its
explicit namespace/workload manifest. This mode requires all declared samples
and all three roles, preserves the existing finite spread limits, and skips
product objectives. Ordinary acceptance and measurement-quality modes still
reject all instrumented rows. A duration-valid but unstable phase fails rather
than being reported as a successful diagnostic comparison. The experiment
investigates transport stalls seen with queued output and advertised receive
windows below the ordinary loopback MSS; it is not evidence of a resolved cause
until independently reproduced comparisons establish the effect.
The `http2-observer` variant fixes MTU at 1500 and calibration at eight seconds,
then runs sampled and unobserved phases sequentially on the same runner. Both
retain three samples per role and use the same diagnostic-quality checker and
existing spread limits. The unobserved phase is still explicitly diagnostic;
it cannot replace any normal gate. This isolates TCP sampler overhead from
transport and calibration settings instead of assuming its measured CPU share
has no effect on workload stability.
The `http2-quality` variant runs all four required body/stream lanes without the
TCP sampler, keeping MTU 1500 and eight-second calibration in its own network
namespace. Its manifest must declare the complete normal matrix. Diagnostic
quality applies the default 1.1 candidate and 1.25 reference spread limits to
every lane, including the 1 MiB/one-stream lane with wider temporary normal
overrides. Missing lanes or failed samples invalidate the diagnostic. Normal
measurement conditions remain unchanged until independent complete-matrix
diagnostics establish reproducibility.

The `scheduler-accounting` diagnostic validates Linux taskstats TGID CPU delay
accounting with real competing processes on one CPU. It enables
`kernel.task_delayacct` before starting the probe, observes a busy thread while
alive and after joining it, and requires both its scheduler delay and event
count to remain accumulated. The probe runs on the host and inside an owned
network namespace, retaining both JSON snapshots. Missing kernel support,
privilege failures, unavailable accounting, or decreasing counters fail the
diagnostic. The host and namespace probes passed with an observed positive
worker delay retained after thread exit. HTTP/1 schema 5, HTTP/2 schema 11, and
streaming schema 10 therefore use TGID accounting instead of live-TID schedstat
sums, which can decrease when request threads exit. Accounting is enabled before
server startup. Both boundary snapshots retain process identities, taskstats
versions, event counts, and delay totals; process disappearance, identity changes,
or decreasing counters invalidate the measurement. Required checkers reject
records without the new accounting provenance. Performance thresholds remain
unchanged.

Native proxy diagnostics also decode the second sample's real call chains with
instruction addresses and symbol offsets. The exact ELF and its checksum remain
retained with the profile. These records distinguish hot copies within a large
async state machine from copies on cold branches; function-level percentages
alone cannot identify which copy should be changed. Decoding occurs after all
workload measurements and fails if no samples are produced.

RSS and descriptor sampler metadata retain their own CPU time, elapsed time,
and fraction of one CPU core. This measures observer cost directly without
subtracting it from server measurements or assuming calibration and measured
workloads see identical competition.

The retained Linux ELF from the cache-request borrowing diagnostic still reserves
`0x62a8` bytes on every poll of the request executor, with six page probes and
cold boxed transport futures copied through that stack. The plain HTTP, retrying
HTTP, IPC, and WebSocket constructors now allocate before creating their state
behind non-inlined constructors. They keep the same existing allocations and
protocol behavior while preventing concrete cold futures from becoming caller
stack temporaries. The unconditional plain HTTP path remains inline. The
retained Linux diagnostic at `1156c56` verifies a 15,048-byte (`0x3ac8`)
request-executor poll frame, down from 25,256 bytes (`0x62a8`), with three
page probes instead of six. The large cold-future copies are absent from that
frame. This is a 40.4% frame reduction in the exact profiled ELF; it does not
establish throughput, CPU-efficiency, or latency acceptance. Normal paired
measurements and independent repetitions remain required.

The decoded feature-rich cache-hit sample also identifies 90 memory-copy samples
at 47 callsites within the request executor, including 352-byte request moves
and 1,296-byte stage results. Access-control and module preparation now borrow
the request kept by their caller rather than returning it in stage results.
Exclusive borrowing preserves the existing Send requirement for bodies that
are not Sync. The obsolete module-result wrapper is removed. Evaluation order,
header rewrites, module responses, and request ownership on upstream dispatch
remain unchanged; the performance effect must be measured independently.

The optional `http2-affinity` diagnostic runs the complete HTTP/2 matrix in an
isolated network namespace with a 1,500-byte loopback MTU. It reserves one
available CPU for the real h2load process and the remaining CPUs for servers
and resource observers, retaining the disjoint partition in its manifest.
The eight-second calibration and all three samples per role use that same
partition. Every lane retains the default finite measurement-spread limits.
This experiment tests CPU competition as a cause of calibration instability;
it neither replaces normal acceptance gates nor establishes causality alone.

The retained native ELF at `2760716` verifies a further request-executor poll
frame reduction from 15,048 bytes to 12,216 bytes (`0x2fb8`), with two page
probes. Source-line decoding maps a remaining 352-byte copy to the owned
request entering `ReversePostModuleInput`; the observed access-result copy
is now 944 bytes. Sample counts alone are not a paired CPU-efficiency result.

GitHub job start/end timestamps provide an initial CI scheduling comparison:
run `35880330277` spent 95.55 minutes in the single performance audit; run
`37121209517` spanned 35.15 minutes from the performance build start through
aggregation, with 92.60 summed runner minutes across the build, eight categories,
and aggregate gate. These figures exclude queue time and other workflow jobs.
The commits, resource accounting, and cache state differ, so this is an observed
operational result rather than a controlled estimate of split-only savings.
Both runs failed acceptance; reduced waiting time does not establish completion.

Native diagnostics decode the second workload sample's complete call chains
for WebDAV and streaming as well as proxy workloads. Kernel and user-space
callers retain instruction addresses and symbol offsets. This lets task-switch
and mutex hot spots be attributed to file sending or metadata processing after
measurement, without running report generation during the benchmark.

The first complete CPU-partition diagnostic, run `37124959646` at `18e0fbe`,
failed measurement quality. Completed samples included 6.81, 12.70, and
16.83 seconds against the unchanged 8.0-to-12.5-second measurement window.
All requests in those samples completed successfully. CPU partitioning alone
therefore did not establish reliable calibration and is not adopted by normal
acceptance gates. The failed experiment's manifest, client logs, and raw
resource snapshots remain retained in its diagnostic artifact.

The fast streaming diagnostic at `dc969d0` retained only 47 CPU samples in
the second workload window. That is insufficient for precise hot-spot ranking.
Native streaming diagnostics therefore use 64 sequential 100 MiB transfers
instead of eight, preserving one active client, fresh connections, and all
response-completion checks. Normal required streaming measurements remain at
eight transfers. Extended native records remain instrumented diagnostic data
and cannot satisfy the normal performance gate.

The WebDAV callsite diagnostic at `147ad23` records blocking-pool condition
variables among the mutex callers, with 53 task-wakeup and 30 futex-wait CPU
samples in the second 1 MiB window. Thread snapshots retain two main runtime
workers and roughly 20 additional blocking workers. A runtime-owned WebDAV
admission semaphore was evaluated at `44f25c2`, limiting active filesystem
handlers to the lesser of the configured worker and blocking-thread counts.
The same-runner comparison in Actions run `37130078125` rejected this change:
1 MiB qpx throughput fell from 5921.87 to 5692.24 requests/s, CPU efficiency
fell from 5792.12 to 4930.05 requests/CPU-second, and p99 rose from 78.141 to
147.939 ms. Candidate CPU-efficiency spread was 1.1534, exceeding the unchanged
1.15 quality limit, so this run also fails measurement quality and cannot prove
a precise regression magnitude. The trial was removed; the profile alone did
not justify adopting blocking admission. Raw records and the comparison
diagnostic remain available for subsequent investigation.

The optional `webdav-revision` diagnostic builds its requested baseline and
candidate before measuring either on one Linux runner. It retains exact commit
identities and binary hashes, three interleaved samples per competitor, raw
resource snapshots, and both 1 KiB and 1 MiB workloads. Baseline measurement
quality, candidate measurement quality, unchanged existing acceptance, and the
1 MiB p99 goal are separate retained evaluations. The focused objectives copy
only the existing WebDAV lanes without weakening any limit; the additional
p99 objective can only tighten its current bound to 1.0. The diagnostic cannot
replace the complete required performance matrix.

HTTP/2 request-count calibration now enables the same h2load latency log and
Linux process-tree RSS/FD observers used during measurement. Previously those
observers and the per-request log were absent during calibration, so its rate
estimate described a different client and runner load. Every calibration round
retains its own h2load output, latency log, and observer metadata. This corrects
the condition mismatch without changing duration budgets, completion checks,
sample counts, or stability limits. It does not establish that observer cost
caused the previously observed HTTP/2 stalls; full-matrix independent quality
runs are still required.

Independent baseline comparisons at `5390482` against `9500bb1` completed in
[Actions run 37126374419](https://github.com/t-koba/qpx/actions/runs/37126374419).
Each Linux runner built both versions before measuring; run 2 reversed version
order. Non-performance workspace/OS, feature-matrix, preflight, and external
interoperability jobs passed. All three proxy and HTTP/2 gates failed; only
streaming run 2 passed. These runs do not establish performance completion.
The following candidate ratios retain each independent result rather than
averaging away failures:

| Workload and metric | Run 1 | Run 2 | Run 3 | Requested bound |
| --- | ---: | ---: | ---: | ---: |
| Local 1 KiB RSS | 0.997 | 0.991 | 1.014 | <= 1.06 |
| Feature-rich 1 KiB throughput | 0.904 | 1.050 | 0.802 | >= 1.0 |
| Feature-rich 1 KiB CPU efficiency | 0.997 | 1.242 | 0.834 | >= 1.0 |
| Feature-rich 1 KiB scheduler delay | 0.911 | 1.179 | 0.860 | <= 1.0 |
| Cache miss 1 KiB throughput | 0.964 | 2.073 | 1.659 | >= 1.0 |
| Cache miss 1 KiB CPU efficiency | 0.896 | 1.142 | 0.768 | >= 1.0 |
| Cache miss 1 KiB p99 | 0.472 | 0.341 | 0.450 | <= 1.0 |
| Cache miss 1 KiB scheduler delay | 2.926 | 2.154 | 1.646 | <= 1.0 |
| WebDAV 1 MiB CPU efficiency | 1.413 | 1.380 | 2.042 | >= 1.5 |
| WebDAV 1 MiB p99 | 1.489 | 0.761 | 3.211 | <= 1.0 |

Candidate WebDAV throughput improved in all three same-runner baseline pairs,
but its absolute CPU efficiency declined in all three. Cache-miss p99 improved
in all three pairs, while its scheduler delay increased. The separate raw and
aggregated baseline/candidate JSONL, process snapshots, environment records,
and retained evaluations are in the per-category artifacts. Existing limits
remain unchanged; unmet stronger goals have not been declared passing.

The extended streaming native diagnostic at `b874d77` completed without lost
samples. Its fast windows contain 376, 429, and 369 CPU samples, compared with
47 in the prior second window. Kernel networking, packet handling, and locking
dominate the observed hot symbols; the second window attributes 6.53% of sampled
events to `_raw_spin_unlock_irqrestore`. This identifies further investigation
areas but does not justify a product change or prove a normal gate improvement.

A subsequent WebDAV trial at `dd688ef` increased the contended file-send quantum
from 64 KiB to 128 KiB while retaining the 64 KiB Linux `TCP_NOTSENT_LOWAT`.
Native callsites at `147ad23` identified file-splice, TCP-send, and task-wakeup
work, but three same-runner comparisons rejected larger batches. Runs
`37134112087`, `37134113984` (reversed version order), and `37134115967` all
passed baseline/candidate measurement quality. Candidate 1 MiB CPU efficiency
fell by 5.0%, 12.1%, and 1.0%, and throughput fell by 2.5%, 4.2%, and 0.7%.
p99 changed from 100.248 to 113.376 ms, 67.399 to 60.817 ms, and 45.766 to
91.433 ms. All three failed the p99 goal. The trial was removed; active-transfer
thresholds, send-queue management, and scheduling quanta retain their previous
behavior. Raw comparisons and failure evaluations remain diagnostic evidence.

The refreshed feature-rich callgrind diagnostic at `d0cd523`, Actions run
`37133652146`, records 40,126 requests in its second window. Direct edges from
the audit-context builder attribute 16,893,042 copy instructions to its
by-value setters in `audit.rs`, with five calls per request. The builder now
initializes the final structure once, preserving every field and existing
observability condition. The single-use constructor and setters are removed.
This introduces no allocation and changes no audit/access-log semantics;
instruction profiles and normal comparisons must verify its performance effect.
The refreshed profile at `3eea4ef`, run `37134615410`, confirms direct
audit-builder copy calls fell from six per request (240,756 calls for 40,126
requests) to one (21,427 calls for 21,427 requests). Copy instructions at that
builder fell from approximately 486 to 65 per request. These normalized counts
verify removal of the targeted copies; they do not substitute for normal
throughput or CPU-efficiency acceptance.

The cache-miss callgrind diagnostic at `d0cd523`, Actions run `37133654237`,
retains separate hit dumps (parts 1-3) and persistent-miss dumps (parts 4-6).
Its second miss dump records repeated path-component parsing and `Path::hash`
work from the in-memory LRU. The LRU now uses the existing canonical 32-byte
disk file identity instead of owning and hashing a `PathBuf` for each object.
Disk filenames, SHA-256 identity generation, durable data, eviction order,
capacity accounting, and expiry handling are unchanged. Removal reuses the
validated identity for both hot and persistent indexes; noncanonical paths fail
before filesystem deletion. A real-file regression test verifies that rejection
preserves an unrelated file. Normal comparisons and a refreshed instruction
profile must still establish the performance effect.

The matched-observation HTTP/2 quality runs `37133211649`, `37133213817`, and
`37133215946` all failed. Recorded invalid durations include direct-backend
7.86/6.93 s, direct-backend 7.53 s, and direct-backend 6.66 s, respectively;
run 1 also records nginx 15.31 s and run 3 a direct-backend calibration of
13.87 s. All duration and completion criteria remain enforced. Linux diagnostic
runs now retain GNU time records for each calibration and measured h2load
process, including user/system CPU, context switches, peak RSS, and exit status.
The same wrapper observes calibration and measurement, while ordinary required
runs continue to execute h2load directly. These client observations supplement
server resource records and cannot satisfy the normal gate.

Review of the file-identity LRU exposed an existing inline-metadata defect:
body and metadata inserts used the same physical-file key and replaced each
other's LRU value. Real-file regression tests reproduced returning `metadata`
instead of `original` after a recent-cache slot collision, and accounting for
only 8 bytes when an 8-byte body and 8-byte metadata were both retained.
Hot entries now own the body's optional bytes and inline metadata separately
under one physical identity and account for their combined length. A completed
file write publishes both eligible recent views in one snapshot, removing old
views and avoiding a second LRU update and snapshot publication. Oversized
bodies still retain eligible metadata; an over-capacity combined object leaves
no unaccounted recent views. The existing eviction fixture now budgets the
actual 16-byte combined object and still verifies invalidation of both views.
Disk schema, filenames, writeback admission, and durable publication are unchanged.

Client usage evidence from `ad7b8d4`, Actions run `37135785415`, records average
h2load CPU use from 0.54 to 1.70 cores across the complete HTTP/2 matrix.
System CPU accounts for approximately 37-63% of its CPU time. Invalid measured
durations include direct-backend 7.94/14.14 s and nginx 13.21/6.95 s. These
observations do not distinguish networking from per-request log writes and
do not justify changing the load generator or the duration limits.

The `http2-client` diagnostic samples the actual packaged h2load with perf
CPU-clock at 199 Hz, without call graphs. It retains each process's complete
arguments and monotonic lifecycle timestamps, raw CPU data, symbol report,
and lost-sample validation, enabling alignment with calibration and measured
request logs. All four body/stream lanes run in an isolated MTU-1500 namespace
with the existing full quality settings. Profiling processes share owned
process groups with their real clients; interrupted, missing, empty, or lost
profiles fail explicitly. GNU time in this experiment includes the profiler,
as stated in its manifest; these values cannot substitute for direct client
CPU records or normal required performance results.

Normalized persistent-miss callgrind windows retain all three measurements
instead of comparing raw instruction totals with different request counts:

| Profile revision | Miss window 1 Ir/request | Miss window 2 Ir/request | Miss window 3 Ir/request |
| --- | ---: | ---: | ---: |
| `d0cd523` before file-identity LRU | 245,967 | 249,745 | 254,515 |
| `ad7b8d4` with file-identity LRU | 235,470 | 241,372 | 244,818 |
| `086e86a` with combined body/metadata | 234,242 | 237,359 | 238,173 |
| `c595b3e` with recent shard filters | 230,020 | 233,026 | 234,602 |

The refreshed `086e86a` profile, Actions run `37138034288`, still attributes
14,006,016 instructions in its second miss window to full file-identity
comparisons while invalidating recent views. Recent-cache shards now retain
a 64-bit membership filter derived from their file identities. Invalidation
skips shards that cannot contain a removed file and still compares full
identities in every candidate shard. Changed shards rebuild the filter before
publishing the immutable snapshot. Filter collisions therefore affect only
the amount of work, never eviction decisions. A real-file regression test
replaces and deletes one of two distinct objects sharing a filter bit and
verifies the other remains available in the recent cache. A refreshed profile
and normal comparisons must establish the performance effect of this trial.
The refreshed `c595b3e` profile, Actions run `37139269244`, completed successfully.
Its second miss window reduces recent-update self instructions from approximately
11,229 to 5,496 per completed request, while total instructions decline in all
three miss windows. This verifies removal of the targeted scan work, not normal
throughput, latency, or CPU-efficiency acceptance.

Copy callsites in the `086e86a` persistent-miss profile include the request-export
call at `dispatch_http.rs:140` (847,737 instructions and 13,059 copy calls).
Request export now borrows the owned request exclusively rather than returning
it through an async state machine. Sample/full capture replace only its body,
preserving the method, URI, version, headers, extensions, preview serialization,
channel limits, deadlines, and exporter behavior. Reverse HTTP/IPC, forward,
MITM, and transparent callers use the same internal interface; obsolete owned
helper signatures are removed. Existing real shared-memory capture tests and
the full workspace validate the behavior. Refreshed profiles and normal
comparisons must establish the performance effect of this trial.

The first client CPU diagnostic (`37138641272`) preserved 161 raw profiles,
but its initial report step ran as root against files owned by the invoking
runner and its new manifest was missing from the diagnostic quality checker.
Report generation now runs as the owning runner in an always-run workflow step;
the checker validates the diagnostic's explicit profiler provenance using the
unchanged full matrix limits. Run `37140288891` reanalyzed the original data
without sending any new requests and retained the source and analysis run IDs.
All four lanes passed measurement quality in that single instrumented run.
148 CPU profiles were valid with no lost samples; 13 short warmups had no CPU
samples and kept the overall profile result failed. Future captures sample
every logged calibration and measurement, while short connection warmups run
the same real h2load without CPU sampling. Empty or lost sampled windows still
fail. Valid second-round profiles emphasize socket reads, copying into user
buffers, syscall entry, and task/network synchronization; the data does not
establish per-request log writes as the dominant cause. One instrumented
quality success does not establish normal measurement stability.

The balanced-affinity diagnostic reserves two available CPUs for real h2load
and the remaining CPUs for servers and resource observers, requiring at least
two server CPUs. The preceding one-client-CPU trial cannot provide headroom
for the observed average client demand of up to 1.70 cores. The new partition
is recorded and checked as disjoint; insufficient CPUs fail explicitly. It
retains all body/stream lanes, interleaved sampling, logged 8-second minimum
calibration, completion accounting, and finite spread/duration bounds. Three
independent Linux runs must establish quality before considering these
conditions for a normal required measurement. CPU profiling remains disabled
in this experiment; ordinary required gates remain unchanged.

The `086e86a` persistent-miss callgrind profile attributes approximately
3.05 million instructions each to copying the HTTP attempt into its await
state and constructing the attempt itself, plus 3.00 million instructions to
its timeout construction, across 4,353 requests. Compiler state probes show
11,880 bytes for the attempt, including an inactive 9,184-byte HTTPS future;
the plain HTTP future itself is 4,744 bytes. HTTPS now constructs its future
in separately allocated storage only when that branch is selected. Its
handshake, certificate verification, connection pool, and HTTP/3 behavior
remain inside the same future body. The uncommon non-interim version branch
also constructs its state outside the common attempt. Together these changes
reduce the attempt to 8,728 bytes on the local ARM64 compiler, versus 9,544
bytes with only HTTPS separated. Plain HTTP and IPC retain their existing
allocation paths. A 9 KiB state budget guards against reintroducing inactive
protocol state. Workspace tests pass, but refreshed Linux instruction profiles
and normal performance measurements must establish the actual benefit and
check the cost of the additional HTTPS-only allocation.

Balanced-affinity diagnostic runs `37141272853`, `37141275017`, and
`37141277021` all pass the unchanged complete-matrix quality checker on
`21ed941`. Each records client CPUs `[0, 1]`, server CPUs `[2, 3]`, an isolated
1500-byte loopback MTU, three interleaved samples per role, and matching
requested/completed counts in all four lanes. Across all runs, measured sample
durations are 9.06–11.04 seconds; maximum qpxd throughput spread is 1.0923 and
maximum reference throughput spread is 1.1382, below the existing 1.10/1.25
limits. Complete raw logs remain in each Actions artifact. These results
establish measurement quality, not product performance acceptance.

Normal CI now invokes the isolated balanced measurement wrapper for both
baseline and current binaries. It verifies the namespace, MTU, and actual CPU
affinities, runs the real uninstrumented h2load, and embeds the environment in
each sample and aggregate. The normal checker rejects missing or inconsistent
environments, diagnostic data, insufficient CPUs, incomplete counts, and
unstable samples. Every existing performance threshold remains unchanged.
The normal three-run comparison must independently verify these conditions
and product acceptance; diagnostic results are never relabeled as normal data.

The refreshed `fdb7c03` profiles completed in Actions runs `37143171706`
(persistent miss) and `37143173866` (feature-rich hit). In the second miss
window, the three targeted attempt/await/timeout copy sites decrease from
approximately 701/701/689 to 605/605/593 instructions per call against
`9c2041f`, confirming removal of the intended copying. Whole-program miss
instructions per completed frontend request decrease in each of the three
windows, but writeback completion counts vary within those windows; this
normalization is not a precise measure of persistence cost or CPU efficiency.
Feature-rich hit instructions remain similar, as expected when no HTTPS
upstream attempt is made. Normal throughput, CPU efficiency, tail latency,
and queue-delay acceptance still require independent normal measurements.

The `9c2041f` feature-rich profile also attributes 3,117,750 copy instructions
to construction of the guarded-request future at `dispatch.rs:505`, and
3,242,460 to its earlier request-limit boundary at `prepare.rs:552`. Body
limiting now borrows the request and replaces only the body. Every reverse,
forward, MITM, transparent, and common dispatch caller uses the same internal
interface. Guard buffering moves the owned request only when observation
actually consumes its body. Limits, observed-size rejection, body deadlines,
streaming errors, and response handling retain their existing behavior. The
existing streaming-limit test now also verifies request context survives
wrapping. This is a separate optimization trial requiring fresh profiles and
normal comparisons; it does not change public APIs or configuration.

The three complete balanced-affinity quality runs also support removing the
old 1 MiB/single-stream reference-spread exceptions (5.2 for throughput and
1.6 for CPU efficiency). Every normal reference lane now uses the existing
1.25 spread ceilings; qpxd keeps its existing 1.10 ceilings. This tightens
measurement quality and does not relax any product objective.

The refreshed `42c4157` feature-rich profile (`37144416673`) reduces total
instructions per completed frontend request in all three windows, from
47,228/47,278/47,488 to 46,792/46,712/46,886 against `fdb7c03`. This confirms a
small consistent instruction reduction; it does not establish the required
throughput or CPU-efficiency ratios. Normal run `37143289872` on `0b28482`
still fails streaming: run 1's slow queue-delay ratio is 8.9549 against 1.5,
run 2's fast total-CPU efficiency is 1.2322 against 1.25, and run 3's slow
queue-delay ratio is 1.5505 against 1.5. These failures remain enforced.

The cache-writeback diagnostic enables the existing local metrics recorder
and retains real Prometheus snapshots around each workload. It reports body
bytes collected and admission rejections using the unchanged bounded product
writeback controller, plus raw frontend completion counts and capture times.
An uninitialized rejection counter explicitly means no rejection has yet
registered it; the body counter must exist after warmup. Missing pairs, missing
workloads, invalid/decreasing counters, and incomplete evidence fail the
diagnostic. Collection is before metadata encoding and persistence, so its
counter is never presented as durable completion. Window edges may include
in-flight work and metric scrapes. Every diagnostic sample remains marked
intrusive and cannot satisfy normal acceptance; full raw snapshots are saved
even if comparison or summary generation fails.

Instrumented storage comparison `49697578187` retained 68 complete windows.
Its final current capture held 36.3% more committed objects and used 14.7%
more RSS than the baseline. At approximately 168,000 objects on both sides,
current RSS was 1.8 MiB lower. This does not establish increased memory per
stored object or justify changing cache capacity, admission, or RSS goals.
The temporary storage-capture extension was retired after analysis; its raw
Actions artifact and the measurement commits remain available for reproduction.

The first real writeback diagnostic (`37146028231`, `76e98d8`) reports
64,396/78,955/75,787 admission rejections for 105,991/118,214/111,144
completed miss requests. Collected body-byte deltas are
42,637,312/40,241,152/36,270,080. These intrusive windows show substantial
pressure on the unchanged admission controller; they do not measure durable
completion or prove normal throughput. Its original file-mtime capture times
were rewritten during artifact handling and are invalid. Capture timestamps
are now explicit sidecar contents, must be present and strictly ordered, and
survive archival independently of file metadata. Historical counter deltas
remain usable, but historical timestamps must not be used for rates.

The WebDAV scheduling diagnostic uses real 1 MiB file transfers and records
I/O-pending poll counts and explicit cooperative yields alongside sampled
Linux socket queues. Only transfers selected by the existing phase sampler
wrap the I/O future to count polls. Unsampled transfers retain their original
I/O path, and scheduling quanta, admission, and socket thresholds are
unchanged. This observation must precede any attempt to eliminate redundant
handoffs; neither the diagnostic nor its counters can satisfy normal gates.

The scheduling observation (`37147472978`, `8cdbd46`) retains 125 sampled
1 MiB transfers. Fourteen have both pending I/O polls and explicit yields
(including two with 14 pending polls and 15 explicit yields). Sampled file
send time has median 221 microseconds and p99 16.24 milliseconds, compared
with 2.97 milliseconds p99 for blocking dispatch and 97 microseconds for
file reading. These diagnostic timings locate a tail in the send path but
do not prove a causal relationship between individual handoffs and latency.

A separate trial now counts actual pending I/O polls for every file transfer
and skips the immediately following cooperative handoff when I/O already
returned execution to the runtime. Transfers making uninterrupted progress
still enforce the existing quantum; socket queue limits, file ownership,
errors, and cancellation behavior remain unchanged. Sampled avoided-handoff
counts verify that the trial reaches the intended branch. Real-file tests
and same-runner revision comparisons must establish correctness and benefit
before this trial is accepted as a performance improvement.

Normal independent run `37143289872` on `0b28482` now has complete proxy
results. All three local 1 KiB RSS ratios (1.0183/1.0472/1.0270) meet 1.06,
and all three feature-rich 1 KiB queue-delay ratios
(0.9710/0.9445/0.8921) meet 1.0. The stronger goals remain unmet:
feature-rich throughput ratios are 0.8662/0.8904/0.8999 and CPU-efficiency
ratios 0.9010/0.9301/1.0194; miss throughput is 0.9248/0.8721/1.3922,
CPU efficiency 0.8501/0.7186/0.9327, and queue delay 2.1840/3.1854/2.5068.
Large WebDAV p99 ratios are 1.1167/1.7713/1.8621, with existing CPU-efficiency
acceptance failing in runs 1 and 3. The normal proxy jobs also fail the
existing reverse-proxy queue-delay and 1 MiB CPU-baseline checks. These
results do not constitute CI normalization or final performance acceptance.

Native proxy diagnostic `37147538478` on `8cdbd46` succeeds with zero lost
samples for both real server profiles. Its second miss window contains
4,447 callchain samples, including 626 sampled inside allocator functions
and 128 containing directory validation. Allocator callers include request
preparation, upstream dispatch, and cache-key construction. Directory checks
are therefore not the only cost and must not be removed speculatively.

Cache keys previously allocated three separate shared `OnceLock` owners for
the primary digest and two derived storage keys. A separate trial groups
those locks in one shared owner, removing two allocations per newly created
key and two reference-count updates per clone. Method-group changes still
create fresh derived state; content-digest changes retain the original
primary-key sharing semantics. Public methods, digest inputs, storage-key
formats, and writeback admission are unchanged. Existing cross-thread and
storage-key identity tests verify these invariants; fresh profiles and normal
comparisons must establish the performance effect.

The file-handoff trial `19acf14` is rejected and its product change is
reverted. Same-runner pairs `37148326780`, `37148328724`, and `37148330817`
compare against `8cdbd46`, reversing version order in the middle pair. Large
file CPU-efficiency ratios change from 1.4306/1.3606/1.4003 to
1.1996/1.3733/1.3331, and p99 ratios from 1.6125/1.0956/1.2875 to
1.7308/2.0963/1.5701. Pair 1's current CPU-efficiency spread is 1.1658,
exceeding 1.15, so its measurement quality fails and it cannot establish a
performance comparison. Pairs 2 and 3 pass quality for both versions but
their current p99 ratios worsen; current CPU ratios also miss the existing
1.5 objective. The intrusive scheduling
run `37148332829` confirms the trial avoids up to 12 handoffs per sampled
transfer, but reducing that counter is insufficient evidence of benefit.
The original handoff behavior is restored; all raw trial evidence remains in
Actions artifacts. The independent derived-cache-key trial is retained.

Review of the raw cache path finds that its conditional/directive exclusion
matched only lowercase and conventional title-case header names. The
existing real-server fixture now reproduces a failure with mixed-case
`iF-nOnE-mAtCh` before the fix. Header names are compared case-insensitively,
and the existing exclusion test also exercises mixed-case Range,
Cache-Control, and Pragma. This preserves generic conditional/cache-directive
handling for every legal casing and is a correctness fix, not a relaxation
of feature semantics or performance criteria.

Feature-rich Callgrind run `37149351082` on `92f1cc7` succeeds. Against
`42c4157`, whole-program instructions per completed request decrease in all
three windows from 46,792/46,712/46,886 to 46,219/46,565/46,623. This is a
small instruction reduction; normal throughput and CPU-efficiency goals
remain unproven. The file-handoff trial present in `92f1cc7` is not exercised
by this 1 KiB in-memory cache workload and has since been reverted.

Miss Callgrind run `37149349025` on `92f1cc7` also succeeds. In its second
miss window, `CacheRequestKey::from_parts` calls the allocator once per
constructor (10,054/10,054), compared with three times on `42c4157`
(25,659/8,553). This confirms the intended two-allocation removal independently
of frontend normalization. Whole-program instructions per completed miss
request decrease from 229,389/225,949/231,319 to 228,474/225,230/230,126;
in-window writeback variation still prevents interpreting these totals as a
precise persistence-cost reduction.

The native allocation review also exposes unused cache-miss preparation.
The production listener dispatches generic targets before calling the raw
origin dispatcher, so its prepared raw cache-miss descriptor cannot serve a
production cache miss. It nevertheless serializes an origin head, clones
route/cache policy, prepares an origin, and parses a second header map for
each new eligible request head. That unused descriptor, its unreachable
dispatcher branch, and its private duplicate response-limit helper are now
removed. The raw hot-hit path remains; misses retain the production generic
path with request collapse, revalidation, body limits, and bounded writeback.
The existing real-server differential test now also uses that production
generic path to fill its real disk cache before comparing hot-hit responses.
Fresh profiles must quantify the cleanup's performance effect.

The next allocation experiment shares the already derived primary key from
the raw cache probe with the generic cache lookup on the same worker. The
generic lookup still normalizes the request independently and compares all
four identity components (method group, scheme, authority, path-and-query)
before reuse. The memo contains one key per worker, no cache response or
admission decision; namespace, policy, revalidation, and persistence checks
remain in their existing paths. A different component or a missing authority
cannot reuse it. The generic lookup also borrows the URI path-and-query
instead of allocating a temporary string before creating its shared key.
Profiles and normal measurements must establish whether the saved key
allocation and duplicate digest work outweigh the additional memo ownership.

Feature-rich Callgrind run `37152238504` on cleanup revision `1cd6a36`
succeeds, with 46,635/46,699/46,711 instructions per completed request.
Compared with `92f1cc7` (46,219/46,565/46,623), this provides no evidence
of a feature-rich instruction improvement from the unused miss cleanup.
The new key-sharing experiment passes 1,302 workspace tests across 47
suites and all-feature Clippy. An all-feature local test attempt stops at
linking because of disk exhaustion; it is not counted as a test pass.

Cache-miss Callgrind run `37152892350` on `73ae6f0` confirms removal of
the duplicate constructor: the second miss window falls from 10,136
constructors / 5,028 frontend requests on `1cd6a36` to 8,015 / 7,959.
The earlier profile has two constructor callers (raw probe and generic
lookup); the new profile has only the raw probe caller. Both revisions
allocate once per constructor. Whole-program instructions per completed
miss request change from 227,152/225,808/224,040 to
212,915/213,016/211,798. Background persistence work still varies with
admission and sampling windows, so normal CPU-efficiency and throughput
measurements remain necessary. Feature-rich instructions stay approximately
unchanged (46,573/46,892/46,718); that path does not perform the raw probe.

A real-server/disk-cache fixture now verifies that structured JSON access
logging prevents raw request preparation entirely. The existing destination
trace guard already provides this protection; no additional production
condition is added. The additional regression test passes with all 1,303
workspace tests across 47 suites, all-feature Clippy, and the unchanged
eight-category / sixteen-evaluation performance-gate presence checks.

CI run `37152861672` exposes a shared-ring notification race in coverage:
`body_without_content_length_reaches_handler` receives HTTP 408 for its SHM
body. The producer previously decided whether to signal from the ring's
empty state before copying a frame. A consumer can drain the prior frame
and register its wait during that copy, leaving a newly published frame
without a doorbell signal. A deterministic test stages this ordering in a
real mapped ring with a real named semaphore; the previous publication
logic times out after two seconds, while the corrected logic completes.
Publication now checks the current wait flag, and both data and space
publication/registration/recheck operations share a sequential atomic order
so the waiter observes the published index or the publisher observes the
registered waiter. No timer, retry, ring layout, public API, or setting changes.
The real CGI/SHM IPC regression suite passes in 20 independent processes
(100 test executions), and the workspace passes 1,305 tests across 47 suites.

Normal proxy run `37152861672` on `73ae6f0` still fails required gates.
Local 1 KiB RSS is 1.003055 of nginx and feature-rich 1 KiB queue delay is
0.935621, within their existing limits. Feature-rich throughput/CPU efficiency
remain 0.886464/0.929788. Miss 1 KiB throughput/CPU efficiency are
0.957192/0.846100, with queue delay 2.885400 (above the existing 2.6 limit)
and p99 0.311183. WebDAV 1 MiB p99 is 1.331352 and CPU efficiency is
1.412388 (below the existing 1.5 limit). Reverse-proxy static-baseline CPU
and queue-delay checks also fail. The constructor removal is verified but
does not complete the normal performance objectives; no stronger objective
is enabled or existing limit weakened on the strength of these profiles.

The next miss-path experiment removes the tee relay only for a complete
single-frame in-memory body without trailers, a close signal, or a file
extent, and only when every mirror's size limit accepts the frame. The raw
origin reader already builds such bodies when its response-head buffer
contains the complete Content-Length payload. Instead of two channels and
a relay task, the lossy tee shares the immutable bytes with its mirrors and
returns the original primary body, retaining its transport flags and resource
ownership. Streaming, oversized, trailer-bearing, and file-backed bodies keep
the existing bounded relay and abort/drop accounting. Cache admission and
disk persistence remain unchanged. Native allocation samples include body
channel construction, but Linux profiles and normal measurements must still
quantify this experiment's actual effect. The three resource/limit/trailer
regressions pass with all 1,308 workspace tests across 47 suites, all-feature
Clippy, and the eight-category / sixteen-evaluation gate checks.

The feature-rich state-copy experiment borrows the request in
`ReversePostModuleInput`; only WebDAV, WebSocket, and uncached upstream
dispatch transfer its ownership. Cache hits retain it in the existing parent
allocation instead of moving it through another input and future. Local
ARM64 measurements change the input from 608 to 264 bytes and the dispatcher
future from 5,032 to 4,336 bytes; the request itself stays 352 bytes and cache
preparation stays 3,216 bytes. All 1,308 workspace tests across 47 suites and
all-feature Clippy pass, including real-server authentication, cache,
WebDAV, WebSocket, retry, and mirror scenarios. Linux instruction profiles
and normal throughput/CPU measurements must still establish the effect.
The tee experiment's feature-rich run `37155863069` attempt 1 fails before
measurement because crates.io DNS cannot resolve; its original failure log
is retained and attempt 2 reruns the same revision. No measurement from
attempt 1 is counted as valid.

Completed tee profiles (`37155856786` and `37155863069` attempt 2) remove
the relay task and body-channel calls from the sampled miss path. Total
miss instructions per request are 222,051/223,993/221,410, compared with
212,915/213,016/211,798 before the experiment. Background persistence work
varies, so removal of those calls does not establish an overall improvement.
Feature-rich instructions remain 46,573/46,860/46,814. The subsequent request
borrow profiles (`37156450764`, `37156454915`) report feature-rich
46,026/46,422/46,597 and miss 222,600/225,530/223,899. Only the feature-rich
samples consistently decrease relative to the immediately preceding revision;
normal measurements still decide whether either experiment is retained.

Prepared generic HTTP/1 requests now borrow their existing downstream
combined-log snapshot rather than constructing another request and cloning
its URI and logging headers on every dispatch. Access-log configuration
changes require restart, and the cached preparation validates runtime identity.
A real qpxd process, TCP origin, persistent downstream connection, and log
file verify exactly one record per request, changed request metadata after
reuse, downstream headers before route rewriting, and query-key redaction.
All 1,309 workspace tests across 47 suites and all-feature Clippy pass.

Normal pre-tee run `37155205831` still fails performance gates: local 1 KiB
RSS is 1.013392 and feature-rich queue delay is 0.880215, while feature-rich
throughput is 0.918226. Miss throughput/CPU efficiency are 1.409982/0.995412
and queue delay is 3.072445 (above the existing 2.6 limit). WebDAV 1 MiB CPU
efficiency is 1.465196 (below 1.5) and p99 is 2.685720. Coverage passes after
the shared-ring notification fix, but these results do not satisfy the final
performance objectives or the three-independent-run requirement.

Native miss samples attribute 52 allocator samples to
`RawHttp1ConnectionCache::store_prepared_request`. Callgrind round 2 records
8,712 direct malloc calls from that function for 4,315 completed miss requests
on `84efde0`: both the prepared request and serialized header are allocated
on each replacement. The connection now reuses its existing prepared-request
box, and copies a changed header into its existing box only when its length
is identical. Different lengths replace the header box, preserving exact
storage size rather than retaining spare capacity. The mutable cache borrow
excludes readers during replacement, and runtime-generation validation is
unchanged. The real downstream-log test changes URI and logging headers to
different values of equal length and checks that all metadata updates.
All 1,309 workspace tests across 47 suites, all-feature Clippy, formatting,
and the eight-category / sixteen-evaluation gate checks pass. Linux profiles
must still quantify allocation removal and normal performance effects.

The existing same-runner WebDAV revision harness is generalized as
`scripts/perf-diagnose-origin-cache-revision.sh`. The diagnostic workflow's
`cache-revision` workload compares 1 KiB/1 MiB persistent and feature-rich hits
and 1 KiB persistent misses for two exact revisions on the same runner. Both
release binaries are built before any measurement; version order is explicit,
and each version retains the normal matrix's three alternating hit samples
and five alternating miss samples. Manifests
record commits, binary hashes, required lanes, and sample counts. Both versions
must pass measurement-quality checks, while the current version also checks
existing acceptance and the stronger throughput/CPU/queue goals without
weakening stricter existing limits. Logs and results remain diagnostic artifacts
and do not replace any of the eight required CI categories. The real normal
`fa473e2` data passes the generated quality objectives and fails the stronger
goals as expected; shell syntax and repository structure checks pass.

Normal tee run `37155826620` reports miss throughput/CPU efficiency
0.925525/0.833296 and queue delay 2.486278, within the old 2.6 queue limit
but outside the stronger goals. Feature-rich throughput/CPU efficiency are
0.874028/0.907004. WebDAV 1 MiB p99 is 0.876709, while CPU efficiency is
1.359520, still below its existing 1.5 limit. These separate-runner results
cannot establish a causal effect of the tee change; paired revision measurements
are necessary before retaining or rejecting the experiment.

The completed prepared-storage miss profile (`37157765844`) records
273 direct malloc calls from `store_prepared_request` in each measured window:
0.057/0.064/0.063 calls per completed request, compared with 2.019 in the
preceding round-2 profile. Total miss instructions stay approximately unchanged
(223,230/225,761/225,230), and feature-rich instructions are
46,171/46,127/46,166. Allocation removal is verified; the normal throughput,
CPU-efficiency, and queue objectives still require paired measurements.

Native feature-rich samples attribute memory copies to the general request
state machine. Local ARM64 layout measurements identify a 2,568-byte guarded
body-buffering future that is constructed even when buffering is unnecessary.
Guard preparation now returns the synchronous streaming-limit result as a
ready future, allocating the buffering future only when observation actually
consumes the request body. Guard checks, observed-body reuse, size limits,
read deadlines, and error responses keep their existing behavior. Its common
future shrinks to 240 bytes; cache/dispatch futures remain 3,216/4,336 bytes.
All 1,309 workspace tests across 47 suites pass. The added 512-byte layout
budget passes separately, as do final all-feature Clippy, formatting, structure,
and the unchanged eight-category / sixteen-evaluation gate checks. Linux
profiles and normal measurements remain necessary before adopting this trial.

The second initial combined cache-revision diagnostic on `960793b` produces no
valid aggregate comparison. In run `37158134449`, both revisions fail on nginx-cache
round 2 because the normal cache-loader child exits between resource snapshots;
the nginx master and request workers remain alive. Before/after snapshots
identify exited children 10133 (current) and 11739 (baseline). Starting the
feature-rich pair alongside the persistent pair shifted this sample over the
loader's normal lifecycle. The diagnostic now uses separate persistent and
feature-rich invocations, matching normal CI's process ownership, body sizes,
and five-sample miss workload. It retains both groups' logs and combines their
records before quality/acceptance/goal checks. Missing or failed group output
still fails the comparison. Existing real normal records pass the generated
five-lane quality objectives; structure and shell syntax checks pass. No child
exit is ignored and no ratio threshold changes. The invalid second run remains
excluded. Runs `37158132351` and `37158136723` pass both revisions' quality checks:
feature-rich throughput improves by 3.1%/2.5% and CPU efficiency by 3.5%/4.3%,
but miss p99 worsens by 62.0%/28.7% and queue delay by 14.8%/20.1%. These combined
change comparisons cannot attribute the differences to an individual change,
and their process grouping differs from normal CI. The corrected three-run
diagnostic is therefore still required before retaining the cache trials.

The body-guard callgrind runs (`37159136381` and `37159138655`) complete with
46,370/46,646/46,396 instructions per feature-rich request and
223,446/225,789/224,872 per miss. Compared with prepared-storage profiles, the
whole-request instruction count does not improve consistently. The smaller
guard future alone does not establish a throughput or tail-latency improvement.

The measured HTTP/2 native profile (`37157596127`, round 2, 1 KiB, multiplexing
100) contains 1,913 callchain samples, including 80 in `memmove`; 16 of those
have a concurrent-stream `FuturesUnordered` caller. A trial extends the primary
stream's existing reusable future storage to concurrent streams. Completed
storage is retained only within the connection, bounded by the existing
256-stream admission limit; the completion queue holds a small wrapper.
Reset, timeout, completion fairness, and connection shutdown keep their existing
paths. All 1,309 workspace tests across 47 suites pass, along with all-feature
Clippy, formatting, structure, and unchanged required-gate checks. Native
profiles and normal HTTP/2 measurements must still verify instruction copies,
tail latency, throughput, and RSS before this trial can be adopted.

Normal CI `37159560609` exposes an invalid assumption in the new combined-log
regression: Windows file logging intentionally refuses operation without the
required private-ACL/reparse-point protection. The regression now always
exercises the existing stdout sink and additionally exercises the file sink on
Unix. Both use a real qpxd child and TCP origin, verify exactly three original
downstream records, and reject rewritten headers and unredacted secrets.
The two real sink paths pass the focused macOS test; Windows CI must still
verify its stdout path. Production logging and platform security remain
unchanged.

The `341205a` miss callgrind round-2 profile records 17.7 million instructions
in path-component backward parsing, with additional path-component traversal
and prefix checks. Canonical disk-object ID parsing now obtains the digest and
exact extension from the already extracted final component instead of walking
the full path twice more for `extension` and `file_stem`. Root-prefix, shard,
component-count, filename, lowercase-hex, and digest-length checks remain.
All 30 real disk-backend tests pass, including restart reads, capacity accounting,
concurrent directory creation, symlink rejection, and malformed-extension cases.
All-feature Clippy, formatting, structure, and required-gate checks pass.
Linux profiles and paired measurements still determine the performance effect.

The corrected `586307c` cache revision comparisons (`37159642181`,
`37159644192`, `37159645698`) pass measurement quality for both exact revisions
in all three runs. Current miss throughput relative to nginx is
0.929060/0.939709/0.850242, CPU efficiency 0.871654/0.873912/0.864012, and queue
delay 2.541861/2.710273/3.376531. Feature-rich throughput is
0.914341/0.902040/0.888997 and CPU efficiency 0.973989/0.949297/0.935330; its
queue ratio stays below one. The stronger goals fail in every run.
Against the same-runner `db32e60` qpxd baseline, current miss throughput falls
3.3%/0.8%/3.3%, while queue delay rises 25.9%/6.1%/22.2% and p99 rises
0.4%/10.9%/12.4%. Feature-rich throughput improves only 0.4%/1.1%/0.2%.
The combined changes cannot identify an individual cause; the immutable-body
tee task-removal trial requires a separate removal comparison.

HTTP/2 reusable-storage profile `37160201700` contains 2,103 measured round-2
samples: 69 memmove samples and none with the concurrent FuturesUnordered
caller, versus 16 of 80 among 1,913 samples before. This verifies removal of
that sampled copy path, without establishing a performance objective result.
Diagnostic `37160208155` has invalid nginx/direct-backend samples and is not
performance acceptance evidence. Normal isolated HTTP/2 CI remains required.

Windows control-plane CI on `632b27a` exits when retained file watches are
re-registered during the next configuration replacement. Notify's Windows
backend actually holds a parent-directory handle and filters by filename, so
those watches survive replacement. Windows refresh now applies only source-set
additions/removals; inode-bound platforms retain full refresh. A Windows-only
real watcher regression moves the configured file away, refreshes while it is
absent, publishes it again, and verifies a subsequent update event. No watch
error is ignored and no retry is added. Local all-feature Clippy, formatting,
structure, and required-gate checks pass; the Windows regression and control-plane
CI still need to execute. The preceding cache-path revision passes all 1,309
workspace tests across 47 suites.

The immutable-buffer lossy tee fast path is removed for a separate causal
comparison after the three paired miss regressions. Its original bounded relay,
backpressure, abort behavior, and drop metrics are restored. The three tests
introduced with that fast-path experiment are removed with it; the existing
streaming/limit/backpressure tests remain. All 1,306 workspace tests across
47 suites and all-feature Clippy pass after restoration. The next same-runner
comparison uses `8ad14b5` (tee fast path present) as its exact baseline so the
removal can be evaluated independently of the earlier combined changes.

The completed path-parsing profile (`37160802885`) reports
219,908/222,470/221,934 instructions per miss, versus
223,446/225,789/224,872 before: reductions of 1.6%/1.5%/1.3% across its three
instrumented windows. Normal throughput and tail-latency goals remain unproven.

The `http2-revision` diagnostic uses the existing required CI revision harness
and isolated HTTP/2 workload for two exact binaries built before measurement.
Revision order is explicit. Baseline quality and current acceptance retain all
four 1 KiB/1 MiB, multiplexing 1/100 lanes and their existing finite spread
limits. Both versions' raw logs and evaluations are always uploaded. This
diagnostic supplements the eight required CI categories and does not replace
them. YAML, embedded Bash syntax, structure, and required-gate checks pass.

Windows CI `37161600927` confirms both real regressions pass:
`retained_config_watch_survives_absence_during_replacement` and
`reverse_combined_log_preserves_downstream_headers_on_reused_generic_requests`.
Its Windows build/test and control-plane e2e jobs succeed. Performance goals
are still outstanding: the same run's streaming audit fails, so this is not
an overall CI success.

Paired quality evaluation headers now identify the measured revision instead
of inheriting the workflow checkout's SHA for the baseline. The raw records
and original manifests already identify both revisions correctly; numerical
results do not change. Re-evaluation of actual `db32e60` baseline records from
`37159642181` passes all five quality lanes and records the baseline SHA.
Shell syntax, structure, and required-gate checks pass.

At `c6bf124`, independent tee-removal comparisons use `8ad14b5` as baseline:
`37161958522`, `37161962580`, `37161966457`. Independent isolated HTTP/2
comparisons use `586307c` as baseline: `37161971483`, `37161976051`,
`37161980002`. Version order alternates baseline/current, current/baseline,
baseline/current. These are diagnostic comparisons, not the final three-run
required-gate acceptance. All six runs have now completed with valid paired
measurements, but their current-revision performance objectives fail.

Tee removal changes miss throughput by -1.5%/+2.3%/+6.5% and miss CPU
efficiency by -0.9%/+1.4%/+1.5% against the same runner's baseline. Miss p99
changes by +1.6%/-5.2%/-13.5%, and queue delay by +0.9%/-16.4%/-5.6%.
Feature-rich throughput changes by -0.2%/+0.3%/-2.0%. This supports retaining
the original bounded relay instead of restoring the unsupported fast path;
it does not establish the stronger goals. Against nginx, current miss
throughput is 0.918/0.923/0.922 and CPU efficiency 0.871/0.893/0.858, while
queue delay is 2.780/2.590/2.523. Feature-rich throughput is
0.904/0.896/0.871 and CPU efficiency 0.945/0.951/0.905; its queue ratios
0.938/0.945/0.978 satisfy the planned queue goal in these three runs.

Reusable HTTP/2 storage changes multiplexing-100 1 KiB throughput by
-0.5%/+1.1%/+2.4%, CPU efficiency by -1.0%/+1.4%/+2.3%, and p99 by
+0.3%/-2.4%/-3.3%. These small, mixed gains do not constitute acceptance.
Current p99 ratios against nginx are 1.258/1.242/1.223, exceeding the
unchanged 1.1 limit in all three runs. The first run also exceeds the 1 MiB
RSS limit, and the second exceeds the 1 KiB queue limit. Storage reuse remains
an experiment with native copy evidence and incomplete performance goals.

Normal `f78d063` CI (`37162196834`) fails proxy and HTTP/2 audits. WebDAV
1 MiB CPU efficiency is 1.382 against its unchanged 1.5 limit. Its p99 is
124.604 ms versus Apache's 39.296 ms, a ratio of 3.171 against the planned
1.0 goal. HTTP/2 fails measurement quality: nginx's 1 MiB, multiplexing-1
sample lasts 7.99 seconds, below the required 8.0 seconds, leaving only two
of three valid samples. That audit cannot establish performance acceptance.
All other category jobs, structure, security QA, and the non-performance
validation jobs succeed. Aggregate and release gates correctly fail.

Native proxy profiling now measures persistent-cache and feature-rich pairs
in separate harness invocations, matching normal CI process ownership. The
previous mixed invocation could leave an unrelated nginx cache loader alive
through another pair's workload. Each pair retains its own raw records and
logs inside the profile directory. Both profiled processes must shut down
cleanly, both CPU profiles must exist, the same eleven workload windows remain
required, and lost samples still invalidate the profile. This diagnostic
change leaves mandatory performance thresholds and measurement counts intact.

The separated native cache diagnostic (`37176474082`) completes successfully
with both profiled processes and no lost samples. Measured feature-rich
round 2 contains 4,045 CPU samples, including 332 memmove samples; 82 of those
have `execute_reverse_request` as the immediate caller. Miss round 2 contains
4,224 samples, including 156 memmove samples. These identify remaining state
copy costs without establishing normal throughput acceptance.

Latest normal CI (`37176447712`, `fda7f55`) completes with 41 successful and
four failed jobs. Direct failures are WebDAV 1 MiB CPU efficiency (1.374,
minimum 1.5), miss 1 KiB queue delay (2.837, maximum 2.6), and HTTP/2
multiplexing-100 1 KiB p99 (1.250, maximum 1.1), maximum latency (1.211,
maximum 1.1), dominance (0.909, minimum 0.95), and queue delay (2.007,
maximum 2.0). HTTP/2 measurement quality succeeds this time. Aggregate and
release failures follow these audits; structure and security QA succeed.

Fresh WebDAV native run `37176341812` completes with no lost samples. Its
three 1 MiB windows observe 26/30/34 process threads with two I/O workers.
In the second window, 81 of 1,753 decoded CPU samples show spin-unlock through
the blocking pool, and 57 show task switching through that pool. Most observed
thread wait states are futex waits. This motivates an independent admission
experiment for short GET/HEAD filesystem work: only as many operations as I/O
workers enter the blocking pool concurrently. Other methods retain their
existing execution path. The permit lives in the blocking closure, so caller
cancellation cannot release a running operation's admission early; file-body
transmission begins after admission is released. Runtime snapshots retain a
shared budget across reloads, and configurations without WebDAV allocate none.
This remains a trial until same-runner measurements establish its effect.
All 1,310 workspace tests across 47 suites and all-feature/all-target Clippy
pass. New real-filesystem tests cover concurrent reads with unconsumed file
bodies, cancellation while awaiting admission, and mutations while read slots
are occupied. A real qpxd regression holds four slow TCP clients open while
PUT and a fresh GET complete, then verifies the old file's complete snapshot
on an existing connection. Its initial attempt fails because the test uses
the wrong configuration nesting; the corrected root-level `origins` setup
passes. Reload testing verifies old and new snapshots share occupied slots.
Formatting, structure, and the eight-category/sixteen-evaluation checks pass.

The admission trial is rejected after three independent same-runner comparisons
against `fda7f55` (`37190085747`, `37190087606`, `37190089057`). Both revisions
pass measurement quality in all three runs. Current/baseline 1 MiB p99 ratios
are 1.351, 5.278, and 1.743; CPU efficiency ratios are 0.992, 0.990, and 1.000.
The 1 KiB throughput ratios are 0.997, 0.948, and 0.965. Reduced scheduler queue
delay does not justify these regressions. Read admission and its runtime budget
are removed; the independent slow-client/parallel-update server regression is
retained. Apache-relative 1 MiB p99 remains 4.341, 4.580, and 3.685, so the
planned latency goal remains unmet. Existing thresholds are unchanged.

The next independent cache-state trial follows native instruction mapping.
The `f78d063` and `fda7f55` native executables have the same SHA-256
(`e1590d2abd206879370c80c00fcd108326e9a84c4b3a67c7ca8cd59f07e12c73`).
Disassembly maps a 944-byte memmove in `execute_reverse_request` to access
control result storage. Its audit context embeds unused structured-log fields
even when the compiled response-observability flag is false, as with combined
logging. Optional observability fields now live behind one boxed context;
proxy kind, remote address, and method remain inline for all requests. The
existing compiled flag and OpenTelemetry enablement retain their meaning.
JSON access and audit output still retain route, destination, identity, and
policy information. A real-server regression verifies successful and guard-
rejected requests produce both structured logs with their original fields.
This trial must demonstrate a benefit under independent Linux comparisons;
reduced inline storage alone does not establish throughput acceptance.
Local validation for the optional audit-context trial passes 1,308 tests across
47 workspace suites, including both real-server logging regressions and the
retained WebDAV slow-client/update regression. No public configuration or API
is added. Existing untracked files remain untouched.

Normal `d883c3d` CI also identifies unchanged HTTP/2 1 KiB multiplexing-100
p99 (1.225, maximum 1.1), maximum latency (1.187, maximum 1.1), lane dominance
(0.914, minimum 0.95), and aggregate dominance (1.405, minimum 1.5) failures.
Fast streaming total CPU efficiency is 1.235 against its 1.25 minimum; slow
streaming checks pass. These measured failures remain failures, including
when a separate product optimization is under evaluation.
All-target/all-feature Clippy, formatting, structure checks, and the required
eight-category/sixteen-evaluation inventory also pass locally.

Normal `1f482bc` CI (`37191622743`) fails four jobs: proxy and HTTP/2 audits,
then aggregate and release gates. WebDAV 1 MiB CPU efficiency is 1.383 against
1.5. HTTP/2 1 KiB multiplexing-100 throughput is 0.941 against 0.95, p99 is
1.332 against 1.1, maximum latency is 1.353 against 1.1, dominance is 0.853
against 0.95, and queue delay is 2.032 against 2.0. The proxy baseline check
also fails: 1 KiB queue ratio is 7.147 against 2.5, 1 MiB CPU ratio is 4.581
against 5.268, and 1 MiB queue ratio is 174.772 against 14.0. These baseline
failures must not be omitted when assessing the category's final outcome.

All three optional-audit-context comparisons (`37191636347`, `37191639975`,
`37191643765`) pass measurement quality but fail the planned performance
objectives. Current/baseline cached 1 KiB throughput ratios are 1.015, 1.007,
and 1.025. Feature-rich 1 KiB ratios are 1.011, 0.967, and 0.994; CPU ratios
are 1.013, 0.964, and 0.987. Miss results are mixed. The intended feature-rich
improvement has not been established, and the overall goal remains unmet.

Streaming native diagnostic `37191696798` reaches its unchanged 20-minute
timeout during the first nginx fast window, after direct and qpxd each finish
64 complete 100 MiB transfers in 2.170 and 2.988 seconds. Profiler shutdown is
clean; its incomplete profile is not accepted. Diagnostic-only per-transfer
start/completion records now retain progress in each client log, with workload
counter/client completion stages in the evaluation log. This distinguishes
client transfer stalls from resource accounting stalls without changing the
normal workload, measurement counts, timeout, or required thresholds. The
actual streaming backend verifies fast/slow clients with diagnostics both on
and off; Python parsing and Bash syntax checks pass. Running the full harness
locally is blocked by unavailable privileged scheduler accounting.

A new complete workspace test run reproduces the planned retry/mirror reset
before any performance acceptance claim. The retained child log reports
`bind failed` and `Address already in use`, but startup had already returned
success after connecting to that port. TCP connectivity alone can therefore
mistake another test's listener for the newly spawned qpxd. Readiness now
requires the actual child to own the listening socket before connecting.
Linux matches listener inodes to the child's descriptors; macOS queries the
child's listening descriptors with lsof; Windows queries the owning process
with Get-NetTCPConnection. Query errors propagate. Existing bind-attempt counts
are unchanged, and a failed child remains reaped by its handle. A real foreign
HTTP listener regression verifies that startup rejects the occupied port and
preserves qpxd's bind-failure log. All eight reverse e2e cases pass locally.
The corrected readiness passes 20 independent parallel runs of all eight real-
server reverse e2e cases (160 executions) and 1,309 workspace tests across
47 suites. The pre-fix failed run is retained rather than discarded.

Native `1f482bc` proxy profiling (`37191647145`) succeeds with both required
roles and zero lost samples. Feature-rich round 2 has 244 memmove samples out
of 3,973 (6.14%), versus 332 of 4,045 (8.21%) before; miss has 109 of 3,800
(2.87%), versus 156 of 4,224 (3.69%). These diagnostic samples show a smaller
copy share but do not override the mixed normal revision comparisons.
A separate prepared-destination trial borrows the request-owned inline cache
instead of moving its 336-byte storage into another local. Exact before ELF
instruction mapping identified that move in the native dispatcher. No new
allocation or policy evaluation is introduced; the prepared request owns the
cache until all consumers finish. All 1,309 workspace tests and all-target/
all-feature Clippy pass with this change. Linux comparisons must determine
whether the reduced move improves the workloads; acceptance is not claimed.

Normal `4d42162` CI (`37195686658`) fails proxy, HTTP/2, streaming, aggregate,
and release gates. WebDAV CPU efficiency is 1.388 (minimum 1.5), miss queue
ratio is 2.735 (maximum 2.6), protocol 1 KiB queue ratio is 3.006 (maximum 2.5),
protocol 1 MiB CPU ratio is 4.554 (required 5.268), and its queue ratio is
55.856 (maximum 14). HTTP/2 1 KiB multiplexing-100 throughput is 0.926,
p99 1.420, maximum latency 1.325, and dominance 0.838; multiplexing-1 maximum
latency also exceeds its 1.3 limit. Streaming direct-backend spread is 1.792
against 1.5, so that comparison is not stable enough to establish acceptance.
All non-performance jobs, including three OS tests, structure and security QA,
succeed. The readiness regression does not recur in these completed OS jobs.

The prepared-destination borrow is rejected after three valid independent
comparisons (`37195715447`, `37195719959`, `37195724590`). Miss throughput
current/baseline ratios are 0.974, 0.973, and 0.986; queue ratios are 1.015,
1.090, and 1.107. Feature-rich throughput improves in two runs but not the
third (1.025, 1.017, 0.996). A smaller field move does not justify retaining
this mixed and miss-regressing optimization. The original ownership is
restored without removing the separately verified readiness fix.
The restored destination ownership passes all 1,309 workspace tests across
47 suites. The first local rebuild fails because linking exhausts disk space;
only locally generated qpxd/qpxf build outputs are cleaned before the passing
rerun. Existing untracked files remain untouched.

A dedicated HTTP/1 native diagnostic now profiles the unchanged protocol
workload at both 1 KiB and 1 MiB, including direct, qpxd, nginx, Apache and
lighttpd in their existing interleaved order. It requires the qpxd lifecycle,
six workload reports, and zero lost samples, using the same reporting pipeline
as the cache, WebDAV, HTTP/2 and streaming native diagnostics. Mandatory CI
categories and acceptance thresholds are unchanged.

The unstable streaming run's raw direct samples take 269.573, 279.179 and
483.124 ms for eight 100 MiB transfers. The aggregated qpxd fast window is
246.001 ms, with 1.996 total-time and 1.596 CPU-efficiency spread. These very
short windows motivate an independent duration diagnostic: 512 fast transfers
for every role, retaining all three interleaved samples and the unchanged
slow-client workload. It runs the existing quality and acceptance checks
separately and preserves any failures. No mandatory workload is changed until
three independent measurements demonstrate stable conditions; a longer window
alone does not establish product performance acceptance.

The three extended streaming diagnostics (`37198321393`, `37198323329`,
`37198324855`) all fail existing acceptance. One exceeds the slow-client
queue-delay ratio (2.882 versus 1.5); the other two exceed the fast-client
maximum-gap ratio (382.864 and 472.506 versus 250). Increasing the workload
duration therefore does not resolve the failures and is not adopted by CI.

The successful HTTP/1 native diagnostic (`37198314594`) shows socket delivery
and splice-related kernel work dominating the transfer windows. Inspection of
the socket relay finds a fairness defect: entering a readiness await sets
`waited_for_io`, even when that await completes without returning Pending.
The subsequent cooperative budget charge can also defer a handoff for many
byte quanta. The trial records actual Pending via the existing lazy-timeout
callback and yields at the existing byte quantum when no real suspension has
occurred. Payload length, timeout behavior, pipe ownership and socket settings
remain enforced. This is a provisional product change, not an accepted
performance improvement; three same-runner baseline/current comparisons use
the normal streaming workload and unchanged quality and acceptance checks.

The successful HTTP/2 native diagnostic (`37198316279`) previously ran with
host loopback MTU, shared client/server CPUs and a shorter calibration than
mandatory CI. Its stacks cannot establish the cause of normal isolated-lane
performance. Native diagnostics now use the same isolated namespace, MTU
1500, verified two-client/remaining-server CPU partition, 8-second minimum
calibration, all four body-size/multiplex lanes and three samples per lane.
The manifest explicitly marks instrumentation as enabled, which mandatory
acceptance continues to reject. Twelve qpxd workload reports and zero lost
samples are required; the normal invocation still disables instrumentation.

Inspection of the third extended streaming run's absolute values reveals an
additional measurement-quality defect. Nginx fast round 3 takes 10,792.480
seconds, compared with 135.571 and 139.258 seconds in rounds 1 and 2 (79.608
spread). The old checker omits references outside the competitive throughput
frontier and reports this run's quality as passing. All ten role/mode records
now receive the unchanged reference/project stability limits; the obsolete
frontier exemption is removed. Re-evaluating that retained real run fails
measurement quality for nginx explicitly. This stricter check does not make
the qpxd maximum-gap failure disappear.

The qpxd fast windows independently contain maximum gaps of 208.649, 208.936
and 207.992 ms. Native streaming clients now retain socket TCP_INFO bytes,
addresses, transfer position and both timestamps for fast gaps at least 50 ms,
alongside existing progress logs. Socket inspection errors fail the diagnostic,
and instrumented records remain ineligible for mandatory performance acceptance.
Normal clients retain their existing measurement behavior.

Splice fairness comparisons (`37221321802`, `37221324115`, `37221326393`)
produce one fully successful run. The other two fail baseline measurement
quality (zero-reference scheduler ratio and 2.918 project time spread).
Re-evaluating current records finds two acceptance passes and one failure:
the failing run contains a 202.024 ms maximum gap and a slow queue ratio
10.643 versus 1.5. Fast current/baseline throughput ratios are 0.610, 1.108
and 1.044; total CPU-efficiency ratios are 1.050, 1.163 and 1.021. This does
not demonstrate the required three independent passes. The socket diagnostic
also preserves the matching sender's `ss -tinp` state and inspection duration
after a gap, so cumulative retransmission/window data can distinguish TCP
stalls from scheduling without treating instrumented timings as acceptance.

The successful sender diagnostic (`37222500543`, artifact `11311017094`)
records qpxd gaps of 202.017 and 206.232 ms. Their matching sender sockets
retain 2,357,388 unsent bytes, one 65,483-byte retransmission and a 201 ms
retransmission timeout. Receive-window-limited time accounts for 98.2% and 97.7% of busy time.
The earlier receiver-only diagnostic (`37221928121`) has no qpxd CPU samples
inside a 202.882 ms gap, despite samples immediately before and after it.
These observations identify a TCP/backpressure stall rather than continuous
user-space worker occupancy; they do not establish that the trial below fixes
it.

The next local trial extends the existing Linux sendfile TCP_NOTSENT_LOWAT
guard to socket splice relays. Both paths use the existing 64 KiB threshold,
restore the original socket setting on success and retain RAII restoration
on failure or cancellation. The guard is renamed for both transfer kinds;
payload boundaries, I/O timeouts and pipe ownership are preserved. Real Linux
socket tests cover successful exact-payload/sentinel transfer and restoration
after cancellation and premature source EOF. Execution and same-runner
performance validation are still required. Local Linux cross-checking cannot
proceed because `x86_64-linux-gnu-gcc` is absent. GitHub access resumed after
the usage limit recovered; actual Linux CI and three independent same-runner
comparisons are required before accepting this trial. It is not yet
performance-accepted or CI-verified.

The 64 KiB socket-splice trial (`5e15885`) is not accepted. Independent
comparisons `37244198807`, `37244200443` and `37244201937` retain both
versions, even where the baseline quality gate fails. The current fast
maximum gaps are 0.231, 0.341 and 0.285 ms, but slow-transfer server CPU
times rise from 11.135/19.455/11.910 ms to 23.440/31.755/24.378 ms.
Slow scheduler delays also rise from 3.646/29.014/10.801 microseconds to
296.032/454.251/65.145 microseconds. The first two current objective
evaluations fail; the third baseline's fast sample spread is invalid.

The follow-up keeps the file threshold at 64 KiB and uses the existing
1 MiB balanced transfer quantum as the socket unsent-data bound. This
retains bounded buffering while allowing a larger batch before socket
readiness pauses a relay. It tests the observed slow-transfer CPU/wakeup
regression without relaxing any measurement or acceptance threshold.
Three independent comparisons and Linux socket restoration tests remain
required; the larger socket threshold is provisional.

Revision diagnostics now retain current acceptance results even when baseline
measurement quality fails. Both evaluations contribute to the final failure
status. Rechecking the retained third 64 KiB comparison produces a baseline
quality failure (2.594866 spread versus 2.5) and a current acceptance success,
with both result files present and the combined command still failing. This
prevents an invalid comparison from hiding independently available results.

The matched HTTP/2 native diagnostic (`37221328305`, artifact `11310437481`)
uses the mandatory CPU partition, loopback MTU and calibration windows. Its
1 KiB / 100-stream round-two window has 1,756 callchain samples; 87 contain
memmove, with 13 immediate callers in `dispatch_plain_reverse_http` and
seven in direct plain upstream response handling. The uninstrumented
`5377abf` CI still exceeds the p99 objective (1.173595 versus 1.1).

A separate internal cleanup removes duplicate async wrappers around direct
plain HTTP response handling and the dispatch branch selecting local versus
shared connection reuse. One function accepts the existing optional pool
reference, and every caller is updated. Pending-only timeout behavior,
health accounting, request preparation and response finalization remain
unchanged. On macOS ARM64, the plain dispatcher future falls from 6,920
to 6,056 bytes (12.5%); its state-size test prevents reintroducing the larger
layout. This is layout evidence, not an established throughput or latency
gain. Same-runner Linux HTTP/2 comparisons are still required.

Local validation of the async cleanup passes all 1,309 workspace tests in
47 nonempty suites, all-target Clippy with warnings denied, formatting,
spelling, structure and the eight-category / sixteen-evaluation gate
inventory. Linux and the three independent performance comparisons are
pending; no acceptance thresholds change.

Streaming client completion now has a finite whole-measurement watchdog.
The former 120-second timeout applied separately to every receive, allowing
a continuously progressing transfer to exceed hours. The completion budget
is 120 seconds plus one second per planned transfer and all intentional
read pacing. Socket reads, payloads, transfer counts, alternating order and
acceptance thresholds remain unchanged. An overrun emits an explicit invalid
measurement record and fails the required sample count; it cannot pass by
being removed from the reference frontier. The existing 512-transfer
diagnostic gets 632 seconds rather than unlimited progress.

A real TCP test verifies complete payload delivery and a paced transfer that
keeps every individual read below its socket timeout but exceeds the whole
transfer deadline. The production deadline helper is used directly, with
real listeners, peer sockets and timers. Both checks pass locally and are
required alongside process-resource sampling checks in CI and diagnostics.

A separate `streaming-window` diagnostic tests measurement sensitivity to
short CPU/counter windows: 64 sequential fast transfers and eight sequential
slow transfers, with the same three alternating role rounds. Required CI
retains eight fast transfers and one slow transfer. The diagnostic checker
requires exactly 64/8, uses the unchanged stability and performance limits,
and labels judgments `window-diagnostic`; mandatory acceptance still rejects
multi-transfer slow records. No diagnostic result substitutes for required
CI or the final three independent acceptance runs.

The production streaming backend and embedded client pass a local real HTTP
check of normal fast counts and eight paced slow transfers, including exact
body-byte and fixed-gap observation counts. A retained normal Linux dataset
is correctly rejected by the diagnostic's stricter workload-shape check.
Linux quality and resource comparisons determine whether a longer window
actually improves reproducibility before any required workload change.

Native streaming run `37246922729` (`b888a16`, artifact `11318989319`)
shows that the 1 MiB queue trial does not eliminate the TCP stalls. Seven
qpxd gaps across the 192 fast transfers remain at 202.011–208.596 ms;
sender snapshots retain about 0.85–0.98 MiB of unsent data and one
65,483-byte retransmission with a 201 ms retransmission timeout. The
round-two CPU report has no sampled setsockopt callchain, so eliminating
that syscall is not currently supported as the main CPU optimization.

Follow-up instrumentation records both socket endpoints with `ss -tinmp`,
including socket-memory usage/drop counters and explicit snapshot-availability
flags. It preserves the raw output and total inspection time rather than
attributing loss from sender data alone. This runs only in native diagnostics;
normal reads, socket buffers and acceptance measurements are unchanged.

Required CI run `37248458499` fails callgrind before profiling: crates.io
index DNS resolution fails immediately after apt restarts systemd-networkd
and systemd-resolved. The callgrind binary is now built with the same
warning flags before package installation. The profiling step uses Cargo's
explicit offline mode with those already acquired dependencies; missing
inputs still fail. Profiling workloads and instruction thresholds are
unchanged. YAML, embedded shell syntax and the 8-category / 16-evaluation
gate inventory pass locally; Linux validation remains required.

Native run `37248622455` (`bc0b850`, artifact `11320770603`) captures a
204.343 ms qpxd gap with receiver memory usage 200,448 bytes against a
201,408-byte budget and a socket drop counter of one. The sender records
one 65,483-byte retransmission and a 201 ms retransmission timeout. Its
subsequent 52.768 ms observation includes inspection overhead and is not
an acceptance measurement. This localizes the stall to packet loss under
receive-memory pressure rather than proving a CPU scheduling hotspot.

A provisional product trial caps each uncorked pipe-to-socket splice at
32 KiB, while preserving the source pipe capacity, scheduling quantum,
1 MiB unsent-data limit, timeouts and exact content-length handling.
This tests whether smaller submissions avoid the observed full-MSS drop
without sacrificing required CPU efficiency. No acceptance limit or client
socket setting changes; Linux correctness and three independent comparisons
are required before accepting the trial.

Plain-future cleanup `adb6d42` is not proven as an HTTP/2 performance fix.
Independent paired runs `37245728723`, `37245730817`, `37245732516` all
fail current acceptance. At 1 KiB / 100 streams, current/baseline throughput
ratios are 0.9810/1.0673/1.0106, CPU efficiency 0.9622/1.0852/1.0113,
and p99 1.0011/0.9305/0.9943. Other lanes include both improvements and
regressions; reduced future size alone is insufficient acceptance evidence.

The 64-fast / 8-slow measurement-window diagnostic fails all three runs
(`37247932334`, `37247934890`, `37247937460`). Run one fails slow queue
delay at 3.498295; run two fails fast maximum-gap ratio at 860.232513 and
slow queue delay at 1.641866; run three fails maximum-gap ratio at
1012.834390. Required workload counts remain unchanged.

The new isolated `http2-phases` diagnostic samples service dispatch and
response queuing separately through the existing 1-in-1024 phase logger.
It retains the same MTU, CPU partition, calibration and lane matrix as the
required comparison. Its records and environment explicitly mark diagnostic
instrumentation, so they cannot satisfy mandatory acceptance. Real TCP
128-request multiplexing and slow-reader flow-control tests pass locally,
alongside Clippy, structure, formatting, typos and gate-inventory checks.
A retained real native dataset is correctly rejected as instrumented.
Linux phase logs are needed to distinguish service latency from transport
progress before choosing the next optimization.

The timed phase summary also includes one fully owned `h2_connection_poll`
record per round, with validated thread CPU counters. Its complete connection
lifetime must lie inside that round's recorded workload boundaries. Warmup and
calibration connections remain in the general poll summary, but are excluded
from these timed parent records. Replaying diagnostic `42543199714` preserves
all 21 existing timed phase records and selects three parents out of 15.

The 32 KiB trial's first normal CI streaming gate (`37249737007`) passes:
throughput ratio 2.1177, total CPU efficiency 1.5918, slow queue-delay ratio
0.9402. Native run `37249771572` (artifact `11320128027`) observes no
50 ms qpxd gaps across 192 fast transfers; aggregated maximum gap is
0.934321 ms. This is diagnostic evidence, not a final acceptance pass.

The three paired trial runs do not establish acceptance. Run `37249774078`
has valid baseline quality but current CPU efficiency 1.145986 below 1.25;
fast current/baseline total CPU efficiency is 0.8153 and slow 0.8584.
Run `37249776217` passes current objectives but baseline lighttpd time
spread is 1.562567 above 1.5; its fast CPU efficiency improves 1.1583
while slow efficiency regresses to 0.8725. Run `37249778257` has an
invalid zero scheduler-delay reference and an nginx client whole-transfer
timeout. It is not a usable paired comparison. The trial remains provisional.

Timeout and truncated-body evidence now retains the completed-transfer
count, current body bytes, expected bytes, last-progress age, and whether
connection establishment, headers, body, or EOF was pending. Network and
truncated-body errors retain structured invalid evidence and are re-raised;
no incomplete transfer succeeds. A real TCP server sends 4 KiB of an 8 KiB
response and closes; the unmodified production measurement client correctly
reports zero completed transfers and the exact partial bytes. This check,
normal real HTTP fast/slow checks, YAML/shell syntax and gate inventory pass
locally. The failure-evidence check is required with process sampling in CI.

The next bounded trial raises the uncorked socket submission cap to 48 KiB.
The 32 KiB native round-two profile attributes 5.83% to IRQ spin unlocking
and 5.56% to queued spin-lock contention; its paired slow CPU efficiency
regresses in both completed comparisons. The 48 KiB trial remains below
the observed 65,483-byte MSS while reducing submissions for coalesced pipe
batches. It tests the packet-loss / kernel-work tradeoff; all other transfer
settings are unchanged, and both loss behavior and existing CPU objectives
must pass before adopting it.

The first HTTP/2 phase diagnostic (`37250378063`, artifact `11320199398`)
completes but its original summary combines body sizes, stream counts,
calibrations and timed rounds. Those combined percentiles cannot identify
the failing 1 KiB / 100-stream lane. The diagnostic now runs only that lane,
with the same MTU, CPU partition, calibration and three alternating rounds;
normal and native matrix workloads are unchanged.

TGID snapshots retain paired wall-clock and bracketed monotonic-clock
readings at each boundary without changing scheduler counters. A dedicated
HTTP/2 summarizer selects only phase completions inside each recorded timed
window. It rejects missing bounds, sampling uncertainty or clock drift above
1 ms, overlapping/missing rounds, and fewer than 16 samples per phase.
Service and response-queue summaries remain separate for all three rounds.
The Linux real completed-thread probe verifies the added clock bounds.
Locally, syntax, YAML/shell and gate-inventory checks pass; the retained old
real dataset is correctly rejected because it lacks clock-correlation bounds.
Linux positive validation is pending; no fabricated timing data is used.

Normal CI `37249737007` also fails WebDAV 1 MiB CPU efficiency
(1.382233 below 1.5), cache-miss 1 KiB scheduler queue delay
(2.772443 above 2.6), and the historic HTTP/1 1 MiB queue-delay comparison
(90.798937 above 14). Its WebDAV p99 ratio is 0.837682 in this run, but
three independent strong-goal passes are still absent. HTTP/2 1 KiB /
100-stream p99 remains 1.258134 and maximum latency 1.477027, both above
1.1. Functional success or one favorable latency run is insufficient to
complete the full performance plan.

The corrected 1 KiB / 100-stream phase run `37253087588` succeeds with
168, 162 and 168 samples in its three timed windows. Service-dispatch p99
is 5.709, 5.727 and 5.675 ms; response-queue p99 is 16.622, 26.530 and
28.804 microseconds. These instrumented values locate the delay in the
service path but are not acceptance evidence. The real Linux scheduler
clock-boundary probe `37253089584` also passes.

The 48 KiB paired trials have only one successful workflow out of three.
Run `37251831059` retains favorable fast metrics but fails the current
slow queue-delay objective (8.042828 above 1.5); favorable individual
metrics must not be mistaken for a successful comparison. Extended
64-fast / 8-slow runs `37253272862`, `37253274713` and `37253276387`
likewise have only one success. All fast objectives pass; the first two
fail slow queue-delay ratios 2.392465 and 4.705228. Extending the counter
window does not resolve this regression, so mandatory transfer counts
remain unchanged.

A separate service-state trial replaces the reverse listener's outer
async wrapper with a result mapping over the already constructed request
future. It retains the same pinned allocation boundary and interim-head
extension behavior. The matched native HTTP/2 profile identifies request
state moves in the service path; this trial removes one initial request
move and duplicated wrapper state without changing origin pooling or
stream scheduling. Real multiplexed TCP and slow-client flow-control
tests pass locally. Performance acceptance still requires independent
same-runner comparisons; this is not an established latency improvement.

The next instrumented HTTP/2 diagnosis splits the bodyless origin path
into connection/permit acquisition, serialized-request/header wait, and
response materialization. The same timed-window summarizer requires all
five phases in all three rounds. Local real origin connection reuse and
closed-idle-connection tests, Clippy and syntax checks pass; the older real
phase dataset correctly fails because it lacks these new origin samples.

An isolated CPU diagnostic separates streaming observers, load generation
and measured servers onto disjoint CPU sets. All compared proxies and the
real backend share the same server set; worker counts, loopback MTU,
transfer bytes and objective thresholds stay unchanged. The script verifies
actual kernel affinities, records the partition, and runs 64 fast / 8 slow
transfers for each of three alternating rounds. Partitioned records cannot
pass mandatory acceptance or measurement-quality evaluation. This is a
causality probe for observer/load-generator contention, not a measurement
condition change in the release gate.

Local real TCP checks through the new launch functions verify that the
recorded server PID is the actual server process, and that fast and slow
clients complete eight exact 1 MiB transfers each. The real truncated-body
failure check, workflow shell/YAML checks and the eight-category/sixteen-
evaluation gate inventory pass. Linux positive affinity validation and
comparisons remain pending.

Origin phases from `37254517399` locate HTTP/2 service delay in the
serialized-request/header wait. In three timed 1 KiB / 100-stream windows,
connection/permit acquisition p99 is 0.821, 2.375 and 2.104 microseconds;
materialization is 2.004, 14.658 and 2.013 microseconds. Header-wait p99 is
7.112, 6.990 and 7.821 ms. This does not justify optimizing connection
lookup or materialization as the main tail-latency fix.

CPU-partitioned streaming diagnostics `37254742863`, `37254745046` and
`37254747186` have one success. The second passes every slow objective but
fails fast total CPU efficiency (1.200735 below 1.25). The first fails
reference measurement: nginx completes two of 64 transfers and times out
at 184 seconds during the third body, after 30,861,206 bytes. Its last
progress was 193.551 ms before expiration. Partitioning alone does not
establish stable measurement conditions or acceptance.

A paired streaming MTU diagnostic runs loopback MTU 65536 and 1500
sequentially in an owned network namespace on the same runner, retaining
the same observer/client/server CPU partition for both phases. It records
and checks namespace identity and interface configuration before and after
measurement, retains both phases, and fails when either phase fails. The
host network interface and mandatory measurement conditions stay unchanged.
Partition provenance continues to exclude both phases from mandatory gates.

Native streaming additionally records per-transfer splice source and
destination batch counts, bytes, maximum sizes, short destination batches,
WouldBlock counts and the real pipe capacity. Allocation and pipe inspection
occur only with the dedicated debug target enabled. The native summarizer
requires all 192 fast and three slow transfers with complete byte accounting
and bounded batch sizes. These counts distinguish coalesced source reads
from unnecessarily short socket submissions before changing batching again.
Local Clippy, structure, gate inventory, Python and workflow shell/YAML
checks pass; positive Linux validation remains required.

Normal CI `37253034718` also confirms local 1 KiB RSS ratio 1.050976 and
feature-rich queue ratio 0.948041, but feature-rich throughput 0.883619 and
CPU efficiency 0.931483 remain below the planned 1.0 goals. Cache-miss
throughput is 1.003762 while CPU efficiency 0.886916 and queue delay 2.858618
still miss the stronger goals. WebDAV 1 MiB p99 is 1.705886 and CPU
efficiency 1.359443. Historic HTTP/1 queue and 1 MiB CPU comparisons also
fail. These results do not establish completion despite all functional
lanes, structure and security QA passing.

Native streaming `37256213596` validates the Linux counter implementation
and all 195 complete transfers. The kernel pipe capacity is 1 MiB; mean
source and destination batches are 69,545.755 and 33,296.559 bytes. Of
614,094 destination submissions, 48.102% are below 48 KiB. The first
counter version cannot distinguish pipe tails from partial kernel writes,
so version two separately records requested bytes, tail requests and
partial writes. It retains strict completion and batch-accounting checks.

The service-wrapper comparisons `37254317133`, `37254319588` and
`37254322252` all fail current HTTP/2 1 KiB / 100-stream objectives: p99
ratios are 1.216646, 1.506730 and 1.245414, above 1.1. The wrapper cleanup
does not establish resolution of the header-wait bottleneck.

The first paired MTU diagnostic `37256215561` passes both phases, including
all reference quality checks. Fast CPU-efficiency ratios are 1.368393
(MTU 65536) and 1.352074 (MTU 1500); slow scheduler queue-delay ratios are
0.105155 and 0.618923. Two further independent paired runs are required
to assess reproducibility. This diagnostic success is excluded from
mandatory acceptance and does not prove that MTU caused prior failures.

The listener wrapper trial is withdrawn after all three same-runner
comparisons fail acceptance and do not reproduce an improvement. For
1 KiB / 100 streams, current/baseline throughput ratios are 1.003533,
0.914772 and 0.995113; CPU-efficiency ratios are 1.002910, 0.951227 and
0.998187; p99 ratios are 0.993956, 1.149386 and 1.010934. For 1 MiB /
100 streams, p99 rises by 4.304% and 4.007% in the first and third runs.
The original wrapper and pinned initialization are restored; diagnostic
instrumentation remains. This is rejection of an unproven optimization,
not relaxation of any objective.

Native counter version two (`37257499521`) completes all 195 transfers.
Tail requests account for 47.407% of destination calls, whereas kernel
partial writes account for only 0.663%. Mean source/destination batches
are 68,680.731 / 32,561.593 bytes. This supports a bounded trial that
combines a short pipe tail with already readable source bytes before
sending it. The trial never waits for source data with buffered destination
bytes, retains the 48 KiB socket cap and existing scheduling quantum,
and preserves exact length, timeout and socket-setting restoration.
A real TCP test makes the source pause until its first 17 KiB fragment
is observed at the destination, detecting accidental tail retention.
Linux correctness, a fresh native counter profile and three independent
same-runner comparisons are required before accepting the trial.

Paired streaming MTU diagnostics `37256215561`, `37257387183` and
`37257392460` all pass both 65536 and 1500 phases with the same CPU
partition. Fast CPU-efficiency ratios range from 1.352074 to 1.730834;
slow queue-delay ratios range from 0.105155 to 0.659374. These runs
use 64 fast / 8 slow transfers, so they cannot establish the mandatory
8 fast / 1 slow workload's reproducibility. The `streaming-mtu-normal`
diagnostic runs the original counts with the same paired conditions and
unchanged objectives. Its strict `partition-diagnostic` mode requires
CPU-partition provenance and exact 8 / 1 counts; mandatory acceptance
continues to reject these diagnostic records.

The ready-source tail-coalescing trial is rejected. Same-runner runs
`37258489060`, `37258495213` and `37258503028` all fail; the second
has an incomplete baseline nginx transfer at the 128-second completion
deadline: three of eight transfers complete, and the fourth receives
21,495,808 bytes before expiration during the body. In
the first and third complete comparisons, fast total CPU time rises
15.828% and 17.748%, and total duration rises 17.971% and 25.229%.
The native profile (`37258481453`) reduces successful destination
batches to 463,732 and tail requests to 16.080%, but those counts do
not establish reduced CPU cost. Original splice scheduling and reads
are restored; the paused-source real TCP regression test is retained.

The mandatory-count MTU diagnostics `37258883065`, `37258889630` and
`37258898595` have only one success. Failed phases include fast CPU
efficiency 1.177726 and 1.221549 below 1.25, and slow queue delay
1.700400 above 1.5. Isolation and CPU partition do not establish stable
normal-count acceptance. Required measurement conditions and thresholds
remain unchanged; successes are not substituted for these failures.

A real HeaderMap regression test reproduces a pool capacity contract
violation before the fix: recycling an empty map with preallocated storage
and asking for more capacity can return the original smaller map.
`HeaderMap::reserve` interprets its argument relative to length, so
subtracting capacity under-reserves cleared maps. The pool now reserves
the full minimum entry count. Existing repeated-field and downstream
addition checks pass with the new growth regression. This correctness
repair has no established performance gain in warmed benchmark windows.


The mandatory run `37260728487` at `2f8dab6` passes the three OS test
jobs, release preflights, streaming, and the other non-proxy/non-HTTP/2
performance categories. Proxy and HTTP/2 fail, so aggregate and release
acceptance correctly fail. Feature-rich 1 KiB scheduler delay is 1.107152
against 1.0; persistent miss scheduler delay is 2.727509 against 2.6;
WebDAV 1 MiB CPU efficiency is 1.410724 against 1.5. HTTP/2 1 KiB /
100-stream p99 is 1.177090 against 1.1. This is not completion.

A feature-rich hot-cache trial prepares immutable request head processing
for an exactly repeated raw head under the same runtime Arc. It validates
the head-only guard, applies Forwarded and request header controls, computes
the resulting cache key, and requires every module to be inactive for that
transformed request. Module inactivity is checked again for every hit because
extension predicates may depend on mutable module state. The prepared head
is borrowed behind a short mutex solely for that check; no IO or admission
runs while its lock is held. Active compression, conditional/directive/range
headers, authentication, origin request policy, capture, RPC/body matchers,
concurrency, byte limits, and quotas keep using generic dispatch. A cold,
negotiated, stale/revalidation, oversized, or non-memory candidate also stays
on the generic path before request admission is acquired.

Each eligible served hit still acquires its request token and applies the
same cached-response header finalizer and route metadata as generic dispatch.
Combined access logging records successful hits and rate rejections through
the existing service. Native profiles attributing copies and allocations to
`execute_reverse_request` and request preparation motivate this trial;
no performance improvement is established yet. Real TCP origin and disk tests
cover differential headers/body, transformed Host cache keys, single admission,
guard rejection, active modules, transformed eligibility, runtime reload,
persistent reads after restart, and Vary negotiation. Independent same-runner
comparisons and all required CI gates remain necessary for adoption.

At `1572db6`, independent same-runner comparisons `37271969582`,
`37271972205`, and `37271974820` validate the feature-rich 1 KiB lane:

| Run | Throughput ratio | CPU efficiency ratio | Scheduler delay ratio | p99 ratio |
|---|---:|---:|---:|---:|
| 37271969582 | 1.259054 | 1.752318 | 0.729753 | 0.492561 |
| 37271972205 | 1.192299 | 1.654871 | 0.760995 | 0.443869 |
| 37271974820 | 1.118741 | 1.534141 | 0.827364 | 0.546777 |

All three satisfy throughput and CPU efficiency ratios of at least 1.0,
and scheduler delay and p99 ratios of at most 1.0. These throughput and CPU
goals now replace the weaker 0.8 and 0.7 mandatory minima, including the
checker's protection against weakening objectives. Native diagnostic
`37271977323` confirms the prepared cache-hit path is exercised; its
instrumented measurements are not substituted for acceptance results.

The comparison runs still fail overall because persistent misses do not
meet their throughput, CPU efficiency, and scheduler delay goals. Mandatory
CI `37340800470` at `048f964` also fails HTTP/2, streaming, and proxy.
Its HTTP/2 workload coverage now recognizes all four required dimension
combinations, without discarding any failed performance criteria. Feature-rich
1 MiB scheduler delay and dominance remain unstable, and WebDAV 1 MiB p99
does not meet the requested 1.0 goal. This is not completion.

HTTP/2 phase diagnostics now retain per-thread TASKSTATS CPU delay, schedstat
CPU execution time, timeslice count, thread name, start identity, and allowed
CPU list in scheduler snapshots. Only the phase diagnostic enables these
additional reads; mandatory comparisons keep the existing TGID sampling.
Completed threads remain included in the authoritative TGID delay total.
Threads that exit during a diagnostic snapshot are explicitly marked and
are not assigned fabricated counters. The real Linux accounting probe checks
a competing live thread and confirms that normal snapshots omit this detail.
This evidence is intended to distinguish connection-task scheduling from
origin wait and worker oversubscription before selecting another optimization.

WebDAV diagnostic `37447272741` at `b398d0b` records 181 sampled real
1 MiB file sends. The file-send p99 sample takes 11.844 ms: 10.235 ms
precedes its actual I/O notification, 1.401 ms follows notification before
resumption, and 0.202 ms executes inside future polls. Forty samples suspend;
the median completes without suspension. Metadata p99 is 0.014 ms and file
read p99 is 0.516 ms. Thread sampling and debug logging make these diagnostic
values unsuitable as acceptance evidence. The run's initial summarizer fails
on duration-only timer providers; reprocessing the retained real logs with
the corrected provider-aware summarizer recovers the observations.

This motivates a bounded file-send queue trial: increase TCP_NOTSENT_LOWAT
from 64 to 128 KiB while retaining the existing 64 KiB contended transfer
quantum, cooperative handoffs, cancellation restoration, and low-speed client
backpressure. This changes the I/O readiness bound, not the previously rejected
128 KiB transfer quantum. Same-runner revision comparisons and all required
resource and correctness checks determine adoption; no improvement is claimed
before those comparisons complete.

Cache prefix-state reuse at `ce22724` is rejected after same-runner comparison
`37445151300` against `c0f44b9`. Persistent miss throughput changes from
11,949.65 to 11,924.55 requests/s and CPU efficiency from 5,301.93 to
5,202.53 requests/CPU second. All measurement-quality checks pass, but CPU
efficiency regresses by 1.87% and the strong miss objectives still fail:
throughput ratio 0.920927, CPU efficiency ratio 0.874083, and scheduler
delay ratio 3.157372. The p99 improvement is insufficient evidence for
adoption given the other results. Restore the original full SHA-256 path;
do not repeat prefix reuse without new profiling evidence.


Same-runner WebDAV queue comparison `37448545607` measures baseline
`b398d0b` and the 128 KiB queue trial `1172744`. The 1 MiB qpx p99
falls from 61.067 to 41.987 ms; its Apache ratio is 0.825914, satisfying
the requested p99 goal in this one run. Throughput improves from 3,734.34
to 3,790.87 requests/s and CPU efficiency from 3,387.69 to 3,464.53
requests/CPU second. The CPU ratio remains 1.363950 below the existing
1.5 minimum, so the overall comparison fails and the trial is not accepted.
Three independent complete passes remain required. Native diagnostic
`37450694300` retains 2,035 CPU callchains in the second 1 MiB window;
1,529 include the sendfile syscall, and 1,699 have a kernel leaf. These
instrumented counts locate CPU consumption but do not establish a gain.

Required HTTP/2 job `112222291288` at `b997cc9` fails because a 74.72 ms
calibration finishes before the FD observer collects its first sample.
The actual FD CSV contains its header and zero observations. Resource
observers now publish readiness only after a real snapshot is flushed,
and every HTTP/2, proxy, and streaming workload waits for that readiness.
No-observation, observer failure, and readiness timeout remain errors.
The real Linux process sampler check stops observers immediately after
readiness and validates their actual CSV and sampling metadata, replacing
its previous fixed startup sleep.

The `http2-io-timeline` diagnostic correlates kernel TCP receive tracepoints
with actual origin-future notification timestamps. A real TCP probe verifies
the tracepoint socket identities before building. Sampled phases carry their
real local/peer tuple and a CLOCK_MONOTONIC calibration interval; fully
contained workload windows and exactly one notified pending poll are reported
separately from excluded multi-poll phases. Missing arrivals and trace loss
invalidate the diagnostic. This added instrumentation does not run in mandatory
performance gates and cannot replace their acceptance results.


A separate follow-up tests a 96 KiB contended file quantum with the 128 KiB
queue bound. The retained native profile places 75.1% of 1 MiB CPU samples
under the sendfile syscall; the previous 128 KiB quantum trial retained the
64 KiB queue bound and was rejected. The new intermediate quantum keeps
explicit contended handoffs and the current bounded queue/cancellation guards.
Its purpose is to reduce repeated sendfile and handoff overhead without
returning to the rejected doubled quantum. The same-runner comparison against
`284e3c0` must meet every original criterion and the requested p99 goal;
this remains a trial until independent complete measurements establish a gain.


TCP-arrival diagnostic `37452325332` succeeds at `9391eea`, matching
439 single-pending origin reads with zero missing receive events, zero
unpaired completed identities, and no trace loss. Across three rounds,
median arrival-to-notification bounds are 27.653..27.793,
34.551..34.651, and 27.991..28.071 microseconds; median notification-to-resume
waits are 59.422, 101.266, and 73.347 microseconds. The corresponding
arrival-to-notification p99 lower bounds are 1.791, 1.653, and 1.877 ms;
notification-to-resume p99 is 2.307, 2.225, and 2.503 ms. These include
kernel tracing overhead and are not normal performance results. They justify
measuring the parent connection future's maximum active poll before changing
its cooperative scheduling. Phase-only diagnostics now observe every real
HTTP/2 parent connection without enabling kernel event recording; ordinary
runs retain disabled diagnostic sampling.


The first intermediate-quantum comparison, `37453145641` at `eac7083`,
passes both WebDAV lanes, every existing resource/quality criterion, and
the 1 MiB p99 goal. Against `284e3c0` on the same runner, 1 MiB qpx p99
changes from 22.019 to 16.817 ms, throughput from 6,379.50 to 6,361.41
requests/s, and CPU efficiency from 5,895.61 to 5,891.74 requests/CPU
second. Its Apache ratios are throughput 1.846576, CPU efficiency 2.186880,
p99 0.662661, and scheduler delay 0.120562. Thus this comparison shows a
23.62% p99 improvement, not a CPU gain; two additional independent complete
passes are required before adopting the quantum change.


Lightweight parent-poll diagnostic `37455287352` at `b4110bf` succeeds and
observes 15 actual HTTP/2 connections. Their median maximum active poll is
3.970 ms and the largest is 10.057 ms. These are wall durations, not isolated
thread CPU measurements. The connection-local stream futures retain their
existing unconstrained inner I/O behavior; previously their outer poll did not
charge the connection task's cooperative budget. A trial charges one parent
budget unit per primary or concurrent stream poll, including polls which perform
work and then suspend. It keeps stream storage reuse, bounded admission and
driver completion bursts, cancellation handling, and backpressure. Same-runner
HTTP/2 comparisons decide whether the bounded polling improves the observed
latency without throughput, CPU, or resource regressions.


The 96 KiB quantum trial is rejected after the two additional independent
comparisons, `37455005056` and `37455016332`. Although 1 MiB p99 ratios
are 0.564204 and 0.567628, CPU efficiency ratios are 1.350217 and 1.401710,
below the unchanged 1.5 requirement. In the first additional comparison,
qpx CPU efficiency declines from 3,535.89 to 3,442.52 requests/CPU second
against the same-runner baseline. The contended quantum returns to 64 KiB;
the isolated 128 KiB queue-bound trial remains separate. The first passing
comparison does not constitute three independent acceptance passes.


At `b4110bf`, mandatory streaming run `37455267043` is invalid: nginx
completes two of eight fast transfers before the 128-second deadline,
with 30,884,758 bytes received in the third; Apache completes seven,
with 1,243,083 bytes received in the eighth. Last progress ages are
140.361 and 78.805 ms. Failure-only socket inspection now retains the
actual receiver buffers, TCP_INFO, both frontend endpoints and owned origin
sockets before closing the failed transfer. Failed inspection is explicit,
and the original failure still exits nonzero. Successful measurements keep
their existing observation path and deadlines. The real truncated-response
check verifies socket identity and buffer evidence.

The retained native streaming profile `37256213596` has three complete
100 MiB slow transfers with 176, 176 and 177 destination WouldBlock events,
but only 9, 9 and 14 source WouldBlock events. Lightweight diagnostics at
`b4110bf` show qpx frontend time slices of 205, 209 and 202 versus nginx
132, 112 and 113; qpx frontend CPU is 23.02..25.26 ms versus nginx
114.93..121.68 ms. A separate trial raises the bounded socket-relay
TCP_NOTSENT_LOWAT from 1 to 2 MiB to investigate destination wake frequency.
It retains the 48 KiB syscall cap, 1 MiB pipe, scheduling quanta, exact
length, timeouts, cancellation and original-setting restoration. File-body
queue settings are unchanged. A real Linux slow-receiver test inspects
backpressure and cancellation restoration; same-runner comparisons must
pass all unchanged streaming objectives before the trial can be adopted.


WebDAV socket diagnostic `37458026041` at `6a3e6ed` observes 1 MiB
qpx median TCP MSS 65,483 bytes and median bytes per data segment
50,280.59, 54,243.85 and 54,884.28 across its three rounds. Maximum
unsent queues are 196,502, 196,449 and 160,768 bytes. Together with the
retained 75.1% sendfile-kernel CPU profile, these measurements motivate
a separate large-file TCP_CORK trial to retain partial segments across
64 KiB scheduling handoffs. It applies only to file regions larger than
one contended quantum, leaving small responses and socket relays unchanged.
The existing queue guard preserves and restores original corking before
the original queue limit on completion, failure and cancellation; failed
restoration remains an explicit error. Real Linux tests verify the partial
file tail, both original cork states, declared-region failure and cancellation.
The [Linux TCP documentation](https://man7.org/linux/man-pages/man7/tcp.7.html)
describes flushing partial frames when corking is cleared and its kernel
flush ceiling. Same-runner comparisons and three independent original-gate
passes are required; packet coalescing alone is not an acceptance result.

The first cork comparison, `37459734822` at `4e96630`, passes both
WebDAV sizes and every original resource, quality and performance criterion.
Against `bf163fc` on the same runner, 1 MiB qpx p99 changes from 20.157
to 17.814 ms, throughput from 6,201.08 to 6,213.44 requests/s, and CPU
efficiency from 5,698.18 to 5,527.87 requests/CPU second. Apache ratios
are p99 0.695588 and CPU efficiency 2.123397. This is an 11.62% p99
improvement with a 2.99% CPU efficiency decline, not a CPU optimization.
Additional independent comparisons `37462561946` and `37462565670`
reverse and then restore version order before an adoption decision.

Native cache-miss diagnostic `37459811347` at `4e96630` contains 4,267
actual CPU samples with no lost samples. Of these, 815 include the disk
object writer: 288 include directory validation, 299 secure file creation,
143 rename, and 59 vectored writes. Creation includes 67 path-stat and
30 permission-change samples. These overlapping callchain categories are
not additive. The writer diagnostic now separates blocking-pool dispatch
from execution and directory validation, creation, encoding/write and commit.
Child timers retain the parent's sampling decision; disabled diagnostics
do not read the clock or allocate. These observations do not justify dropping
path security checks or weakening persistence and capacity requirements.

HTTP/2 revision comparison `37457960356` is invalid: the current direct
backend 1 MiB/m=100 sample completes in 7.88 seconds, below the unchanged
8-second minimum. Only two of three samples are valid. The cooperative
budget trial therefore has no complete same-runner acceptance evidence.
Mandatory `37459729264` also fails 1 KiB/m=100 p99 1.236887 versus
1.1, maximum latency 2.934164 versus 1.1, and dominance 0.750275 versus
0.95. Streaming in that run fails slow scheduler delay 3.777323 versus
1.5; a separate passing revision comparison does not supersede that failure.

The native writer's 67 pre-creation stat samples motivate removing the
duplicate final-component inspection on Unix. Creation retains
`O_CREAT | O_EXCL | O_NOFOLLOW`, exact 0600 permissions and all directory
validation. The [Linux open specification](https://man7.org/linux/man-pages/man2/open.2.html)
requires exclusive creation to reject existing components, including dangling
symlinks. Real filesystem tests preserve existing target contents, reject both
symlink forms and existing regular files, and verify private creation.
Non-Unix inspection remains explicit. This small trial must be measured;
the observed stat share does not imply the complete cache-miss goals are met.

The first 2 MiB socket-queue comparison `37459148193` passes, but does
not demonstrate an absolute CPU improvement: qpx fast total CPU changes
from 259.05 to 299.46 ms, with sample spreads 1.409 and 1.382; slow
total CPU changes from 31.00 to 32.01 ms. Fast qpx measurement windows
are only 174.35 and 173.86 ms. The same-runner window diagnostic now
compares the original 8 fast/1 slow transfers with 64 fast/8 slow transfers,
using the same binary, unchanged CPU scheduling and unchanged loopback MTU.
Both retain alternating role sampling, three samples, original aggregation,
all original thresholds and complete-transfer validation. Either failure
remains nonzero and retains its separate logs and results. This diagnostic
does not replace or alter any required CI lane; duration sensitivity must
be established independently before a measurement change is considered.

The cooperative HTTP/2 budget trial is rejected using the complete valid
1 KiB/m=100 lane in `37457960356`, independently of its invalid direct
backend 1 MiB sample. Same-runner qpx throughput changes from 17,621.97
to 17,243.75 requests/s, CPU efficiency from 10,866.94 to 10,666.32,
p99 from 9.929 to 10.348 ms, and maximum latency from 14.406 to 31.290 ms.
Nginx p99 changes from 7.686 to 7.972 ms and maximum latency from
11.231 to 11.470 ms. The extra parent budget charge is removed; stream
reuse, admission and bounded driver completion bursts remain unchanged.

The file-cork trial is rejected after the two additional comparisons.
Runs `37462561946` and `37462565670` fail the unchanged 1.5 CPU
efficiency requirement with ratios 1.341262 and 1.354612. In the reversed
comparison, current qpx p99 is 27.051 ms versus baseline 25.655 ms and
CPU efficiency 3,421.50 versus 3,488.82 requests/CPU second. In the
third comparison, current p99 is 30.260 versus baseline 28.318 ms and
CPU efficiency 3,356.51 versus 3,412.31. The additional runs regress
both absolute p99 and CPU efficiency; the first passing runner does not
justify adoption. Automatic file corking is removed. Real tail-delivery
and caller-cork preservation tests remain, together with failure and
cancellation checks; queue bounds and scheduling quanta are unchanged.

Current native profile `42576666545` retains 12 complete owned windows,
zero lost samples and a fully verified ELF. The 1 MiB qpx window has
1,776 stacks, including 1,163 sendfile and 718 TCP-push ancestries; these
overlap and are not syscall counts. Socket diagnostic `42580063570` has
221 wholly owned observations across all 12 windows, with no observations
crossing their bounds. Its 1 MiB MSS is 65,483 bytes. Qpx's per-round
median bytes per segment are 56,376, 37,441 and 52,399, versus Apache's
48,477, 48,392 and 48,476. Density alone does not establish a cause.

MSS-aligned trial `ba71c07` is rejected and its 47 added runtime/test
lines are removed. The shared 64 KiB contended file quantum is restored;
existing exact-region, tail, caller-cork, backpressure, queue restoration,
failure and cancellation tests remain. No per-transfer MSS query remains.

Both same-runner comparisons retain 24 complete owned windows and pass
both quality checks. Run `42584272922` (baseline then current) improves
1 MiB CPU efficiency by 5.38% and p99 by 9.69%, but increases scheduler
queue delay by 13.40%. Reverse-order run `42587971105` improves CPU by
8.18% and p99 by 28.77%, while queue delay increases by 8.58%. The first
run passes the strong goals; the second has CPU efficiency ratio 1.282879
against Apache, below 1.5. Normal CI also fails with ratio 1.407209.
The candidate binary SHA, declared workload, allocator environment and
worker counts match. These CPU gains do not establish the complete goal,
and both comparisons regress scheduler delay. Later socket observations
show denser qpx segments than Apache; inclusive TCP-push stacks do not
prove that MSS alignment fixes the remaining bottleneck. Do not repeat
this trial without new causal evidence.

The next existing file-scheduling diagnostic examines sampled explicit
yields, reactor pending polls, queued bytes and owned thread delays after
alignment. Its allocator environment now matches normal WebDAV and the
revision comparison (two arenas and a 128 MiB trim threshold); the previous
scheduling entry omitted it. This diagnostic does not replace acceptance
or change any scheduling limit, duration or performance requirement.

Scheduling run `42591779071` has six complete owned windows and 111 sampled
file sends wholly inside the three qpx windows. Five yield explicitly and
one reports reactor pending polls; most sampled bodies complete in one poll.
The existing `webdav_blocking_dispatch` timer incorrectly spans the entire
blocking call, including service and async resumption, so its 214–413 us
per-round medians cannot be attributed to dispatch alone. Its boundary is
moved into the start of the blocking closure, the service timer ends before
returning, and `webdav_blocking_resume` ends after the join resumes. Service
and join errors still propagate. These are sampled wall intervals, not CPU
measurements; independent phase medians must not be subtracted per request.

The corrected run `42594108086` validates six owned windows. Each qpx round
has 37 complete dispatch, service and resume samples. Dispatch medians are
26–34 us, service 24–32 us and resume 23–124 us; resume p99 is 1.6–1.9 ms.
File poll wall medians are 213–224 us, with only nine of 111 sampled bodies
yielding explicitly. These wall intervals do not identify CPU occupancy.
Reuse the existing Linux thread-CPU poll clock for sampled file-body sends,
as already done for HTTP/2, and retain the same clock-error and accounting
checks in the summarizer. Normal unsampled requests do not read that clock.
No new worker count, transfer cap or scheduling policy follows from this data.

Same-runner window run `37463590497` at `a57fa3a` has a complete normal
phase but an invalid extended phase. Apache completes only six of 64
fast transfers within 184 seconds, receiving 26,281,878 bytes of the next
100 MiB body. Failure-only socket evidence shows its actual upstream
receive buffer 29,685 bytes and advertised window 29,696 bytes, below
the observed 65,483-byte MSS. The origin retains 2,203,386 unsent bytes,
reports seven retransmissions and is receive-window limited for 183,183 ms,
100% of its busy interval. The frontend receiver is empty with an advertised
403,456-byte window. This locates the observed stall on the origin-to-Apache
leg rather than the benchmark receiver. It does not establish all stall causes.
The next isolated same-runner diagnostic changes only loopback MTU between
65,536 and 1,500 with the original 8/1 transfers, normal CPU scheduling,
all three samples and unchanged original acceptance/quality checks. Version
order controls MTU order for repetitions. This differs from the prior CPU
partition experiments and does not change a required gate.

Writer phase run `37463128686` at `9c3cd44` succeeds. Its 236 sampled
cache writes have medians 64.856 microseconds dispatch, 76.145 execution,
11.943 directory validation, 30.721 creation, 9.164 encoding/write,
16.075 commit, 1.812 index update and 449.200 total persistence.
Independent phase medians are not additive and the run mixes cache lanes.
Directory validation p99 is 4,187.387 microseconds; dispatch p99 is
786.811. The next diagnostic separately measures return-to-async-worker
waiting and hot-cache publication, retaining the sampled parent's decision
and making no clock reads when diagnostics are disabled.


Exclusive-create comparison `37463356086` at `2a4d347` is complete and
measurement-valid, but still fails cache-miss goals. Against `9c3cd44` on
the same runner, qpx throughput changes from 11,587.63 to 11,944.12
requests/s and CPU efficiency from 5,104.22 to 5,219.01 requests/CPU second.
P99 changes from 20.609 to 21.699 ms and scheduler delay from 330.921 to
378.626 microseconds/request. Current nginx-relative ratios are throughput
0.920807, CPU efficiency 0.877842, p99 0.321724 and delay 2.890531.
The original 2.6 delay gate and the stronger 1.0 miss goals remain failures;
the modest throughput/CPU changes do not establish complete improvement.

Normal-CPU MTU comparison `37466162062` at `c87b29c` has an invalid
65,536-MTU phase: Apache completes seven of eight transfers and receives
25,108,374 bytes of the eighth before the unchanged 128-second deadline.
The same-runner 1,500-MTU phase completes every transfer and passes both
fast and slow original acceptance and measurement-quality criteria. The
complete diagnostic remains failed because its first phase is invalid.
A reversed-order independent comparison is required before adoption; CPU
affinity, transfer counts, aggregation and thresholds are unchanged.

Per-thread cache-miss evidence from `37463128686` round 2 separates four
I/O workers from 40 additional participating blocking-pool workers. The
four I/O workers accumulate 13.915 seconds CPU and 13.470 seconds scheduler
queue delay; the additional workers accumulate 4.433 seconds CPU and
21.026 seconds queue delay. Nginx's complete process tree accumulates
16.493 seconds CPU and 9.101 seconds queue delay in its separate window.
The threads are participating threads, not simultaneously runnable threads;
these instrumented windows are diagnostic evidence, not acceptance ratios.
They motivate a separate trial that bounds synchronous disk writers by
available CPU parallelism. Other blocking I/O and streaming file writes keep
their existing paths. Admission is asynchronous and shared by clones of
the disk backend; its owned permit remains inside the blocking closure so
cancelling the async caller cannot admit work before its filesystem write
finishes. Creation security, atomic publication, capacity enforcement and
writeback admission are unchanged. Real filesystem tests cover caller
cancellation, queued work, persistent contents and failure recovery. The
trial must pass same-runner comparisons before being retained as an
optimization; fewer workers alone are not a performance result.


Post-writer diagnostic `37466166225` at `c87b29c` records 242 sampled
cache writes. Median dispatch is 65.675 microseconds, writer execution
77.202, async resumption 59.565, index update 1.963 and hot publication
5.894; total persistence median is 423.900. These independently aggregated
medians are not additive. Creation p99 is 5,349.373 microseconds, execution
p99 3,823.336, dispatch p99 1,266.176 and resumption p99 546.670. Hot
publication is not the dominant median phase. The bounded-writer trial
therefore targets actual blocking-pool participation and dispatch contention,
not an unsupported global hot-cache rewrite.


HTTP/2 parent-poll diagnostics now measure Linux thread CPU time around each
actual poll, alongside its existing wall time. The thread CPU clock is read
only for sampled native parent-connection diagnostics; mandatory runs make
no additional clock reads. Each before/after pair is local to one synchronous
poll, so migration between polls does not mix clocks from different threads.
The report retains total/max poll CPU and CPU inside the longest wall poll,
allowing OS suspension during that same poll to be separated from actual
execution. Missing samples, clock errors, regression and inconsistent
accounting invalidate the diagnostic explicitly. The real TCP readiness test
checks complete clock coverage on Linux. This investigation does not repeat
the rejected cooperative-budget trial or change scheduling or acceptance.


Normal-CPU reversed MTU comparison `37467736651` passes every original
criterion at MTU 1,500, while its complete MTU 65,536 phase fails slow
scheduler delay 18.540737 versus 1.5. Third comparison `37468869195`
at `0ed0c2a` completes all transfers in both phases, but MTU 1,500 fails
slow scheduler delay 1.907788 versus 1.5; its MTU 65,536 phase passes.
Thus two of three 1,500-MTU original-window phases pass and all three
complete, but three independent passes are absent. No required measurement
is changed. The next diagnostic uses the established non-stalling 1,500
MTU, unchanged normal CPU scheduling and 64 fast/8 slow transfers to
investigate window sensitivity. It retains three samples, complete-transfer
validation, conservative aggregation and every original performance/resource
threshold. The extended-window mode changes only the expected transfer counts;
it is diagnostic evidence, not a substitute for a failed required lane.


WebDAV native diagnostics now record both the real qpx server and Apache
reference process trees in their existing alternating workload windows.
The qpx-only profile identifies sendfile-kernel work but cannot explain the
reference's CPU advantage. Both profilers use the same 199 Hz CPU event,
8 MiB ring and DWARF stack capture; all twelve size/round reports and both
second-round callchains are required. Reference version queries execute the
real Apache binary directly, while only its foreground/config invocation
enters the existing owned profiler process group. Both servers must shut
down cleanly and both profiles must report zero lost samples. This is an
instrumented diagnostic, not an acceptance measurement or server change.


HTTP/2 CPU diagnostic `37469840074` completes with all 15 sampled parent
connections valid. Median maximum wall poll is 4.219 milliseconds and median
maximum CPU poll is 3.007 milliseconds. CPU inside the longest wall poll has
a median of 2.833 milliseconds, with 1.207 milliseconds non-CPU time in that
same poll. The independently aggregated maximum CPU and wall medians are not
additive. Actual execution therefore contributes materially to long polls.
A separate product trial bounds stream-future polls to sixteen per actual
parent connection poll. The connection driver resets this shared local budget
at each outer poll; exhausted stream work wakes and yields while transport
progress and admission retain their existing paths. This is a strict stream
work bound, distinct from the rejected Tokio cooperative-budget trial. The
real TCP multiplexed batch now exceeds the 256-stream admission bound with
512 requests. All 618 library tests and all-feature Clippy pass. Performance
retention requires same-runner comparisons against `0104674`.

Normal-CPU extended-window diagnostic `37470554096` at `68d7b0d` completes
all 64 fast and eight slow transfers in all three samples at MTU 1,500.
Every unchanged criterion passes: fast throughput ratio 2.134113, total CPU
efficiency 1.468283 and scheduler delay 1.502987; slow scheduler delay
0.473673. This is one independent passing extended-window comparison, not
three passes and not a replacement for the required original-window lane.


Strict HTTP/2 stream-poll trial `8869af8` is rejected after same-runner
comparison `37472969555` against `0104674`. In the 1 KiB/100-stream
lane throughput falls from 17,868.14 to 16,090.96 requests/s and total
CPU efficiency from 10,990.64 to 9,571.64 requests/CPU second. P99 grows
from 9.753 to 13.694 milliseconds and maximum latency from 14.895 to
26.296 milliseconds. Scheduler delay rises from 103.329 to 177.360
microseconds/request. Restore the preceding connection driver and retain
the real 512-request batch coverage. Long active polls alone do not establish
that additional stream handoffs improve end-to-end latency; do not repeat
this quota trial without new causal evidence.

Second normal-CPU extended streaming window `37472974183` completes all
transfers but fails slow scheduler delay 3.214545 against 1.5. The first
extended-window pass is not reproducible across independent runs. Keep the
required measurement unchanged; MTU and longer windows alone do not meet
the existing scheduler objective.

Bounded cache-writer comparison `37468756032` at `0ed0c2a` against
`c87b29c` completes five valid miss samples per revision. Miss throughput
improves from 16,609.48 to 19,354.79 requests/s, p99 from 282.105 to
103.420 milliseconds and scheduler delay from 247.466 to 149.869
microseconds/request. Absolute CPU efficiency declines from 9,171.50 to
8,925.05 requests/CPU second, while the reference declines from 9,013.98
to 8,695.57. Current reference ratios are throughput 1.641413, CPU
1.026390, p99 0.367490 and scheduler delay 2.012374. The last ratio fails
the requested 1.0 goal. This single run is insufficient for adoption; a
reversed-order independent comparison is required before deciding whether
the measured queue reduction compensates for the absolute CPU change.


Worker-scaling phase diagnostic `37567341492` at `a85c0d7` keeps the same
two server CPUs and matches each role's worker count. Qpx 1 KiB/100-stream
throughput is 40,977.32 requests/s with four workers, 39,897.56 with two
and 48,710.82 with one. Scheduler delay is respectively 45.112, 28.988
and 0.851 microseconds/request. P99 is 4.888, 4.506 and 2.391 milliseconds.
The one-worker reference p99 is 2.771 milliseconds, but its maximum latency
still beats qpx (4.643 versus 5.430 milliseconds). Two workers therefore
do not eliminate the tail disadvantage. Timed origin-header phases include
thread migration with multiple workers; the single worker has none.
These instrumented results are causal-investigation evidence, not acceptance.
Reanalysis of the retained timed windows separates origin-header samples
by observed task migration. With four workers, 919 non-migrated samples
have median 313.928 and p99 2,095.814 microseconds; 497 migrated samples
have median 920.442 and p99 2,849.785. Two-worker medians are 434.798 and
981.500; the one-worker median is 552.802 with no migrated samples.
This is correlation: a longer origin wait can itself permit migration.
It does not prove that adding connection runtimes or pinning tasks will
improve the unchanged full workload, resource and shutdown requirements.

The worker-count experiment is closed. The completed normal single-worker
measurements fail RSS, FD and maximum-latency objectives (see the retained
results below), so no worker-count change is adopted. Retire the
`http2-worker-scaling` and `http2-worker-normal` workflow categories and the
isolated runner's `--workers` argument. Retain the measured evidence and
rejection rationale; normal balanced CPU partitioning, native causal profiles
and all required acceptance categories remain in use.

Changing the diagnostic workflow catalog no longer starts an unrelated default
streaming diagnostic automatically. Explicit dispatch and the existing sampler,
streaming and configuration-watch path triggers remain. All eight required CI
categories still run independently of this diagnostic trigger adjustment.


Bounded-writer phase diagnostic `37567343959` at `a85c0d7` records 128
sampled writes. Admission median is 0.251 microseconds and p99 2,137.988;
execution median is 142.022 and p99 5,917.674; dispatch p99 is 1,378.348.
These wall durations alone do not attribute long writer execution to CPU
work versus OS/filesystem suspension, and differ from earlier runner windows.
Sampled Linux writers now bracket the actual synchronous filesystem closure
with the thread CPU clock. Each pair remains on one thread and records CPU,
wall and their non-CPU difference; async admission/dispatch/resumption cannot
mix CPU clocks. Normal comparisons make no additional clock reads. Clock
failure, inconsistent counters or incomplete sampled-writer coverage fail the
phase summarizer explicitly. This adds diagnosis, not another writer-limit
or filesystem-security optimization.

The `cache-writer-phases` diagnostic isolates qpx and nginx persistent-cache
1 KiB workloads, retaining five miss samples and the existing alternating
sampling. It requires at least one writer execution sample and complete CPU
coverage for every sampled execution. This avoids mixing 1 KiB and 1 MiB
writer durations from the broader proxy-phase diagnostic. Reports and raw
logs remain available even when coverage validation fails.


The 2 MiB splice send-queue trial is rejected after reversed same-runner
comparison `37567909316` at `a85c0d7` against `09a8892`. Current fast
qpx total CPU is 457.866 milliseconds versus baseline 371.469; qpx-only
CPU is 213.243 versus 170.539; transfer time is 249.264 versus 223.037.
Slow total CPU is 39.426 versus 38.512 milliseconds. All samples complete
and the original relative criteria pass, but fast CPU spreads are 2.292
and 1.330, so a relative pass does not establish an absolute improvement.
Together with the preceding comparison's absolute CPU increase, this provides
no support for retaining the larger queue. Restore the preceding 1 MiB bound
and keep the real slow-receiver bounded-queue and cancellation-restoration
regression. Do not repeat the queue enlargement without new causal evidence.

Reversed bounded-writer comparison `37567339190` at `a85c0d7` against
`c87b29c` completes five valid 1 KiB miss samples for each revision.
Qpx throughput increases from 19,069.64 to 21,437.76 requests/s, CPU
efficiency from 9,021.59 to 9,367.59 requests/CPU second, p99 falls from
123.772 to 13.374 milliseconds, and scheduler delay falls from 137.118
to 116.890 microseconds/request. The reference CPU efficiency increases
from 10,784.39 to 11,024.65. Current reference ratios remain CPU 0.849695
and delay 1.457607, failing the requested 1.0 goals. Ordinary cache hit
1 KiB throughput also fails 1.149013 against 1.2; 1 MiB hit delay fails
1.108932 against 1.0, and feature-rich 1 MiB delay fails 1.039970 against
1.0. Feature-rich 1 KiB still passes. The writer bound has repeated queue
and p99 gains but not three independent full acceptance passes.

Isolated writer CPU diagnostic `37569219983` records 227 complete real
1 KiB filesystem closures. Median CPU is 82.311 microseconds, CPU p99
148.450 microseconds and non-CPU p99 1,001.768 microseconds. The longest
paired closure takes 101.956203 milliseconds with only 0.099203 milliseconds
of thread CPU. That closure occurs between observed workload windows, so
it is not an acceptance latency sample. The retained workload thread CSVs
also observe actual uninterruptible waits in `jbd2_log_wait_commit`,
`__lock_buffer`, `__wait_on_buffer`, and `do_get_write_access` across the
five miss windows. These observations establish filesystem journal/buffer
waiting in the workload, but do not attribute every delay to that cause.
No sampled-clock errors or missing writer CPU pairs occur.
The existing cache-writer diagnostic also measures thread CPU and wall time
for directory validation, object creation, encoding/write and atomic publication.
Each interval runs synchronously on the same writer thread; normal comparisons
perform no additional clock reads. The report requires complete paired coverage
for every interval and rejects clock failures. This separates filesystem waiting
from CPU work before selecting a storage change; it does not establish acceptance.
Writer diagnostic `42554262402` at `d2db48d` validates 16 complete hit/miss
windows, with no request errors and writeback enabled in all ten miss samples.
Within the five actual Qpx miss windows, 129 writer samples and all 645
synchronous stage CPU pairs are complete. Per-round admission medians are
1.670–4.559 ms, dispatch medians 31.587–40.626 microseconds, execution CPU
medians 87.426–103.404 microseconds and execution non-CPU medians
1.973–2.173 microseconds. Thread observations include `jbd2_log_wait_commit`
in every miss window (59 observations total), plus journal transaction/write
access waits. These observations do not make journal waiting the cause of
every admission delay: sampled execution non-CPU maxima are only
56.124–359.767 microseconds, and independent marginal medians cannot be added.
No writer limit, durability or filesystem safety change is justified by this
instrumented run alone. The diagnostic now reports each owned miss window
separately using `--cache-miss-windows`; it excludes phases whose full lifetime
crosses a boundary, rejects missing CPU pairs or clock correlations, and
requires all five writer stages in every window. The default global report
remains available for other diagnostics. Replaying the retained real logs
reproduces all owned stage statistics and leaves the default report identical.
Primary-record writes no longer remove a separate default-variant index.
Removal CPU and lock coverage remain mandatory whenever a removal is observed;
their absence is valid for windows containing only primary-record writes.

The `http2-native` diagnostic also records Linux process I/O counters
(`rchar`, `wchar`, `syscr`, `syscw`) in the existing scheduler snapshots.
Read failures, missing counters, identity changes and counter regression fail
the measurement. Normal runs leave this observer disabled. Compare deltas only
within each actual workload window; these process-wide counters do not identify
a socket, include every network syscall, or establish a causal latency result.

The bounded persistent-writer trial `37686721638` was rejected. Its pinned
comparison against `9b8b31c` reduced cache-miss CPU efficiency by 1.99% and
increased RSS by 21.93%; the 1 MiB cache-hit p99 rose by 19.26%. Per-object
blocking dispatch remains in production, and the trial worker module was removed.

Normal single-worker HTTP/2 diagnostic `37568710346` completes all four
size/stream configurations without native instrumentation. The 1 KiB,
100-stream p99 ratio is 0.965511, but maximum latency is 1.257576 against
1.1 and total RSS is 1.074456 against 1.0. The 1 KiB/single-stream lane
also fails maximum latency 3.543734 against 1.3, dominance 0.901989 against
1.05, RSS 1.079821 and FD 1.042654 against 1.0. Both 1 MiB lanes pass
throughput, CPU, latency and queue checks, but fail RSS (1.198363 and
1.371587); the 100-stream lane also fails FD 1.288793. One worker is
therefore not an accepted replacement for the required configuration.

MacOS CI job `112627781955` at `4b712f1` exposes a race in the retained
512-request real TCP scheduler test: stream 513 (the 257th request) is
reset with REFUSED_STREAM when the client sends before receiving the
server's 256-stream SETTINGS limit. The h2 client builder defaults its
pre-SETTINGS send allowance to unlimited. The test now starts that
allowance at zero, keeping the first stream pending until actual peer
SETTINGS. The next `ready()` call waits for that pending admission and the
test asserts the advertised limit before sending the remaining requests. It still
sends and consumes all 512 requests concurrently, retains the same
timeouts, and does not retry or hide refused streams.
All 618 qpxd library tests and all-feature/all-target Clippy pass locally;
20 additional independent real TCP connections complete the full batch.
Required proxy CI at `a85c0d7` still fails WebDAV 1 MiB CPU efficiency
1.346366 against 1.5 and miss scheduler delay 2.679133 against 2.6.
Its WebDAV p99 ratio is 0.563131 and miss p99 ratio is 0.293505; those
latency gains do not compensate for the failed criteria.

Native diagnostic `37570638116` at `4b712f1` records 4,277 samples in the
second 1 KiB cache-miss window with no lost samples. Header reads account
for 470 inclusive samples (10.99%); lookup-related `openat` calls account
for 391 (9.14%). Metadata trailer reads account for 215 (5.03%, overlapping
header reads). Actual workload thread CSVs from `37569219983` show the
initial async runtime workers in uninterruptible filesystem waits,
including `walk_component`, `open_last_lookups`, `__wait_on_buffer`, and
`jbd2_log_wait_commit`. Small synchronous cold reads can therefore block
a runtime worker even though their typical duration is short.

The cold-read trial moves header and trailer reads to the blocking pool,
with a shared reader semaphore sized to available CPU parallelism and
independent of writer admission. Cancellation keeps the owned permit in
the filesystem closure until it finishes. Metadata variants are batched
into one dispatch; hot metadata and response candidates retain their
existing in-memory paths. File validation, expiration, corruption and
symlink errors remain unchanged. Initial directory indexing is unchanged.
All 107 cache library tests and all-feature/all-target Clippy pass locally,
including a real-file read cancellation/admission test. This is a trial,
not an accepted performance gain; same-runner measurements must assess
its dispatch cost, throughput, CPU efficiency, latency and scheduler delay.
The first concurrent qpxd suite run completes 617 tests but the persistent
restart test receives 502 during its initial origin dispatch, before the
restart. Coverage, RFC and Windows CI subsequently reproduce the failure.
The cause is the finite real HTTP test server counting accepted TCP
connections instead of completed HTTP requests. The router's immediate TCP
health probe closes without sending a request and can consume the only
response allowance after cold lookup yields. The helper now counts completed
HTTP requests, explicitly handles empty health-probe connections and rejects
incomplete nonempty heads. A real TCP probe followed by a full HTTP response
regression test and all 619 qpxd library tests pass. No health checks, cache
features, admission checks or timeouts are disabled or relaxed.

Third bounded-writer comparison `37570528339` at `4b712f1` versus `c87b29c`
uses current-baseline order and five valid miss samples per server/revision.
Qpx throughput improves 11,634.967446 to 12,465.572034 requests/s (+7.14%),
CPU efficiency 5,208.903226 to 5,507.881990 requests/CPU second (+5.74%),
p99 22.357 to 16.992 ms (-24.00%) and scheduler delay 360.340266 to
309.848569 microseconds/request (-14.01%). Current reference ratios remain
CPU 0.909260 below 1.0 and delay 2.148861 above 1.0; all performance goals
are not achieved. The cold-read trial runs independently against `419c22e`
in baseline-current order as diagnostic `37573130578`.

Required streaming job `112636446994` at `6cfacc2` completes valid fast/slow
workloads. The slow lane passes all criteria; the fast lane fails total CPU
efficiency 1.102846 against 1.25 and scheduler delay 6.436598 against 6.0.
Cold-cache reads are not part of this workload. These results do not justify
reintroducing the rejected larger socket queue or relaxing existing gates.

The failed normal fast streaming window at `6cfacc2` records qpx server CPU
224.904046 ms and backend CPU 252.113351 ms, versus lighttpd server CPU
377.244401 ms and backend CPU 164.215619 ms. Conservative aggregate total
CPU is 488.999489 versus 539.291118 ms; independently aggregated component
medians are not additive. A qpx-only CPU profile cannot explain this total
CPU objective. The native streaming diagnostic now records the real Python
backend alongside qpx, retaining backend windows under both qpx and lighttpd
loads. It requires two complete owned profiles, all eighteen workload
reports, real script/parameter validation, clean shutdown and zero lost
samples. Normal backend invocation and all mandatory workloads are unchanged.
Profiler costs belong to diagnostic runs; these CPU totals cannot replace
uninstrumented acceptance measurements. No new transfer optimization is
adopted without the resulting profiles.

Normal single-worker HTTP/2 evidence also separates the resource failure:
1 KiB/100-stream qpx RSS is 26,672 KiB plus backend 16,216 KiB, versus
nginx 23,772 KiB plus backend 16,144 KiB. At 1 MiB/100 streams qpx peaks
at 39,156 KiB plus backend 17,112 KiB, versus nginx 24,580 KiB plus backend
16,444 KiB. Backend FD peak is 185 under qpx versus 116 under nginx;
independent peak values need not occur simultaneously. These observations
are not grounds to disable pooling or reduce concurrency. RSS sampler CSVs
now retain anonymous, file-backed and shared resident memory from the same
already-read `/proc/<pid>/status` snapshot. The accepted `value` remains the
same complete process-tree VmRSS sum, with unchanged timing, aggregation
and thresholds. Missing component fields fail explicitly. The additional
columns distinguish active/retained anonymous allocations from executable
and shared mappings before a memory optimization is considered.

Cold-read comparison `37573130578` rejects the individual blocking-pool
dispatch trial `6cfacc2` against `419c22e`. Five valid miss samples per
revision show throughput 12,272.928136 to 8,676.692287 requests/s, CPU
efficiency 5,456.097561 to 3,614.867110 requests/CPU second and scheduler
delay 324.607859 to 830.932301 microseconds/request. Miss p99 improves
17.549 to 15.573 ms, but this does not compensate for the throughput and
CPU regressions. Current reference ratios fail throughput 0.688173 below
1.0, CPU efficiency 0.601009 below 1.0 and delay 5.413118 above 1.0.
Ordinary 1 MiB hits also regress CPU efficiency 3,025.435540 to
2,390.332326 and delay 117.968936 to 523.464825; feature-rich 1 MiB hits
regress similarly. All recorded workload samples are valid. Restore the
previous read path and remove the rejected reader admission/dispatch
machinery; retain bounded writers and the real TCP health-probe test fix.
The async-worker filesystem stall remains a causal observation, but
per-stage task handoffs are not an accepted solution.

Backend CPU diagnostic `37573871933` completes two owned profiles and
eighteen workload reports with zero lost samples. In the second fast
64-transfer window, backend profiles contain 382 samples under qpx and
210 under lighttpd. Page clearing counts are 53 versus 52; inclusive
TCP transmit counts are 108 versus 25 and receive softirq counts 62
versus 17. Inclusive counts overlap and are not additive. This directs
the next investigation toward TCP traffic rather than Python payload
generation. Linux `tcp_read_sock` performs receive-space adjustment and
receive-buffer cleanup, so splice does not itself omit those operations.
Native diagnostics now retain real backend TCP_INFO before and after
each completed transfer, socket buffer sizes, addresses and monotonic
timestamps. Incomplete or failed records fail the diagnostic explicitly.
Normal transfers and their acceptance thresholds are unchanged.

RSS component diagnostic `37574258005` confirms that the first valid
1 KiB/100-stream qpx window peaks at 26,596 KiB: anonymous 6,816 KiB,
file-backed 19,780 KiB. Nginx peaks at 23,968 KiB: anonymous 12,364 KiB,
file-backed 11,596 KiB and shared 8 KiB. The file-backed difference is
not evidence of heap retention. At 1 MiB/100 streams, qpx anonymous
memory rises to 18,208 KiB while file-backed memory remains 19,780 KiB;
nginx anonymous memory is 13,388 KiB. Backend peaks are 17,100 versus
16,452 KiB. These individual sample peaks do not replace conservative
aggregate acceptance values or imply simultaneous peaks. The next
single-worker diagnostic records per-file/per-permission resident maps
after the workload sampler stops. Map collection does not run in the
polling loop and occurs after sampler CPU accounting; snapshots are
explicitly post-workload observations, not peak allocation profiles.
Missing maps fail the diagnostic instead of becoming zero memory.

The cache writer profile also provides a separate filesystem-layout lead:
288 of 4,267 native samples include directory validation; sampled writer
directory-validation p99 is 4,187.387 microseconds. The previous two-plus-two
hex-digit layout can create 65,536 leaf directories, while the real nginx
reference uses `levels=1:2` (4,096 leaves). A one-plus-two layout trial
reduces directory fanout without reducing hash identity, stored responses,
capacity enforcement, private directory/file permissions, symlink checks
or atomic publication. Full digest filenames and strict canonical-path
parsing remain. Former-layout paths are not accepted as canonical; no
compatibility search or implicit fallback is added. Real filesystem restart,
concurrent creation, malformed path, permission and symlink tests retain
their existing expectations. This is a profile-directed trial, not a claimed
throughput/CPU improvement. Independent comparisons against `d3926aa` must
assess all cache lanes and the stronger miss objectives before adoption.

Backend TCP diagnostic `37576114230` validates all 975 transfer records.
Second fast qpx/lighttpd windows each contain 64 records and zero backend
retransmissions. Backend data segments total 121,261 versus 110,407;
incoming segments total 20,383 versus 26,726. Median final advertised
receive windows are 2,695,168 versus 279,552 bytes. Qpx is not limited by
the tiny receive window observed in the earlier Apache stall. Snapshots
occur after the backend finishes writing, not after all queued bytes are
acknowledged: transmitted-byte totals are 6,677,658,418 versus
6,511,996,333, below the full 6,710,886,400-byte payload in both cases.
Thus these counters do not represent identical completed wire intervals.
Packet counts alone do not explain the earlier CPU sample difference;
zero retransmissions do not justify changing MSS, destination batching
or reintroducing a rejected queue-size trial.

Memory-map diagnostic `37576510138` completes its normal measurements
but retains no map records: the isolated namespace's explicit sudo
environment allowlist omitted the diagnostic flag. This is missing
diagnostic evidence, not successful mapping validation. Preserve the
flag explicitly and require actual qpx/nginx maps for all 24 measured
windows before evaluating the diagnostic. No missing map is accepted
as zero RSS and no measurement condition is changed.

Directory-fanout comparison `37577110575` rejects `ac8dc44` against
`d3926aa`. All five miss samples per revision are valid. Qpx miss throughput
falls from 12,324.579433 to 10,373.353981 requests/s, CPU efficiency from
5,402.462380 to 4,731.604737 requests/CPU second, and scheduler delay rises
from 317.201482 to 421.149247 microseconds/request. P99 improves from
18.010 to 15.961 ms, but the throughput and CPU regressions reject the trial.
Current reference ratios are throughput 0.837761, CPU efficiency 0.766841
and delay 3.608466, failing the stronger 1.0 goals and the existing 2.6
delay gate. Restore the original two-plus-two directory layout; do not
repeat fanout reduction without new causal evidence.

The earlier native miss profile `37570638116` has 470 header-lookup stacks,
391 including openat and 37 including error-context string formatting.
The missing-object open path constructs a formatted anyhow error before
callers inspect its I/O kind and turn NotFound into a normal cache miss.
Return explicit `Ok(None)` at the actual NotFound boundary instead. Keep
path context and errors for every other open failure, and keep all header,
schema, size, expiration and symlink validation. This removes measured
missing-object error construction; it does not establish an acceptance gain.
Do not replace real reads with an authoritative-index shortcut: the real
read-error regression intentionally installs invalid objects after indexing
and requires their errors to remain observable.

Normal streaming job `112653283392` at `de27a12` completes every sample
but fails slow delay ratio 7.096905 against 1.5. Raw qpx frontend delays are
275.432, 0 and 325.386 microseconds across three rounds; its backend delays
are 0, 4.658 and 0. Nginx frontend delays are 23.524, 40.670 and 0, and
backend delays are 0, 5.179 and 0. The maximum-delay aggregate is 325.386
versus 45.849 microseconds/transfer. This failing window places the excess
in the frontend, unlike the separate successful thread diagnostic's backend
spike; neither result licenses removing backend accounting or changing the
unchanged delay objective.

Memory-map diagnostic `37578400568` validates actual frontend snapshots for
all 24 required qpx/nginx windows. Post-workload qpx executable mappings
remain 16,920 KiB in every lane, including 15,324 KiB of the qpx binary's
executable text. Nginx's process-tree executable mappings are 9,556 KiB for
1 KiB/single stream and 9,620 KiB in the other lanes. Median qpx anonymous
memory is 6,864/7,028 KiB in the two small lanes, versus nginx
12,524/12,520 KiB. The large lanes retain 10,708 KiB qpx anonymous memory
versus nginx 13,748/13,732 KiB. These snapshots occur after the workload;
they do not replace sampled peak RSS or prove the absence of temporary
large-response allocations. Single-worker acceptance still fails RSS,
FD and maximum-latency objectives and is not adopted.

The executable-page footprint directs a separate release-build trial from
thin to fat LTO. The [Cargo profile specification](https://doc.rust-lang.org/cargo/reference/profiles.html#lto)
defines fat LTO as optimization across crates in the dependency graph.
Keep the same feature set, optimization level, codegen-unit count, panic
behavior, servers, filesystems, measurement conditions and thresholds.
The fixed `b91a395` baseline retains thin LTO. Required CI and an independent
normal four-worker HTTP/2 comparison must establish the trial's actual
CPU, latency and resource behavior; whole-program optimization alone is
not a performance result. Compile and runtime regressions reject the trial.


The bounded WebDAV replayable-body trial follows native comparison
`37470949995`: qpx's 1 MiB second-round profile contains sendfile in
1,539 of 2,145 stacks, while Apache uses writev in 1,112 of 1,674 stacks.
This is evidence for comparing transport strategies, not proof of a gain.
The existing 64 MiB/64-entry cache budget now permits one equal-share
1 MiB body per entry. Verified complete bodies remain shared Bytes snapshots
and use the existing vectored HTTP/1 response path. Objects beyond that
per-entry bound retain verified file descriptors and zero-copy delivery.
There is no mmap access to externally mutable files. Every lookup still
checks the real filesystem and symlink confinement. Cache hits and opened
files also compare inode/device identity on Unix so an atomic replacement
with unchanged length and modification time cannot reuse the old snapshot.

All 23 WebDAV library tests and 619 qpxd library tests pass with real
filesystem/TCP services. WebDAV and qpxd all-feature/all-target Clippy pass.
Real-file regressions verify shared payload storage, replacement identity,
unchanged old snapshots, and non-materialized regions above the tier bound.
The transport regression now retains a complete 1 MiB snapshot even when
its accompanying descriptor contains different data. Adoption requires an
independent same-runner WebDAV comparison against `9e5189a`, unchanged
CPU/p99/resource gates and full CI; normal measurement is not instrumented.
The running cache-miss and LTO comparisons remain pinned to their original
revision pairs and do not include this trial.


Missing-object comparison `37580145066` validates all five miss samples
per revision. Against `d3926aa`, explicit NotFound handling at `b91a395`
changes qpx throughput from 29,110.168065 to 30,152.224122 requests/s,
CPU efficiency from 13,142.024401 to 13,155.691234 requests/CPU second,
p99 from 6.485 to 5.589 ms, and scheduler delay from 125.264767 to
129.590955 microseconds/request. Current nginx delay is 61.197001, so
the stronger 1.0 delay goal still fails at 2.117603. These are one-run
results; the cleanup is not three independent full acceptance passes.

Normal fat-LTO HTTP/2 job `112661663055` at `9e5189a` fails only the
1 KiB/100-stream lane: p99 6.330 versus nginx 4.879 ms (1.297397 versus
1.1), maximum latency ratio 1.217097 versus 1.1, dominance 0.908197
versus 0.95, and delay 62.836901 versus 27.831929 microseconds/request
(2.257727 versus 2.0). Current CPU and RSS profiles are being measured
separately; the existing strict stream-poll quota remains rejected.

Replayable-body comparison `37581936545` rejects the 1 MiB tier expansion
at `43f8a15` against `9e5189a`. All three samples per size/revision are
valid. Qpx 1 MiB CPU efficiency rises from 3,650.088652 to 4,522.638436
requests/CPU second, but throughput falls from 4,077.936315 to
3,297.942050 requests/s. P99 falls from 56.259 to 36.108 ms, yet the
current Apache reference is 29.791 ms, leaving p99 ratio 1.212044 above
1.0. CPU ratio 1.393667 also misses 1.5. Restore the 64 KiB per-object
materialization bound. Keep file-identity validation and preservation of
an already verified complete snapshot: those fix stale atomic replacement
and descriptor re-read semantics without eagerly materializing large files.
The profile does not justify repeating eager large-body caching unchanged.

HTTP/2 native diagnostic `37582972906` records 1,770 stacks with zero
lost samples for 1 KiB/100 streams. `drive_h2_connection_now` appears in
468 stacks; these include necessary final-response flushes, so this is
not an estimate of removable CPU cost. In locked h2 0.4.19,
`server::Connection::poll_accept` first calls `poll_closed`. The current
completion loop explicitly drives after eight completions immediately
before prioritizing admission, which polls the same driver again.
Remove that redundant non-final drive and its separate counter. Keep the
eight-completion admission priority, bounded backlog, backlog-full driver,
and explicit final/closed-admission flushes. Validate real TCP lifecycle
and multiplexed tests, then compare independently against `27d2c2d`;
this is distinct from the rejected stream-poll quota and scheduler trials.

Normal streaming job `112673111182` at `27d2c2d` passes sample quality and
all slow-reader objectives, including scheduler-delay ratio 0.377392.
Fast-reader total CPU efficiency is 1.226796 versus the unchanged 1.25
minimum; all other fast-reader objectives pass. The earlier successful
normal run is therefore not three independent acceptance passes.
The driver cleanup passes all 619 qpxd library tests with real TCP servers,
all-feature/all-target Clippy with warnings denied, formatting, spelling,
and the unchanged eight-category/sixteen-evaluation gate completeness check.

Native cache diagnostic `37584784094` at `27d2c2d` succeeds with two
owned profiles, eleven workload reports and zero lost samples. The second
unique-miss window contains 4,264 CPU stacks: 785 include object writes,
394 header reads and 133 memmove. Per-thread sampled counter differences
attribute about 16.9 seconds CPU and 17.8 seconds scheduler wait to four
I/O workers, and 4.5 seconds CPU and 18.9 seconds wait to additional
blocking workers. The participating-thread count and sequential `/proc`
snapshots do not establish simultaneous writer concurrency, and these
instrumented values are not acceptance measurements.
Trial a writer admission budget of half the available CPU count, rounded
up, reserving CPU capacity for the socket workers. Preserve asynchronous
admission, clone sharing, permit ownership through caller cancellation,
atomic publication, path validation and the existing writeback limit.
Compare all cache lanes against `7a0b001`; retain only if independently
measured throughput, CPU, p99 and scheduler-delay goals improve without
regressions. The earlier fanout and per-stage reader dispatch trials remain
rejected. Fewer threads alone do not establish a performance benefit.
The writer-budget trial passes all 106 cache library tests with real
filesystem and HTTP servers, including cancelled-caller admission and
failure recovery, plus all-feature/all-target Clippy with warnings denied,
formatting and spelling checks. An initial sandboxed run could not bind
the HTTP test server; the authorized real-server run passes completely.

Streaming native run `37586376660` at `7a0b001` fails when Apache's first
64-transfer fast window exceeds the unchanged 184-second completion deadline.
The subsequent qpx and lighttpd windows complete, but `set -e` previously
terminated the diagnostic before decoding either owned CPU profile. The
raw profiles, exact executable and lifecycle records are retained.
Extract native report generation into a shared reporting script and retain
completed owned windows before validating all backend transfer snapshots.
A failed benchmark still fails the diagnostic; incomplete profiles, forced
shutdown, empty windows, lost samples and incomplete TCP snapshots remain
explicit failures. Add retained streaming-profile analysis without another
workload or release build. Restore only the recorded executable destination
inside the workspace, verifying ELF format, byte count and SHA-256 before
atomic publication. Require completed source-run identity and all three
valid qpx/lighttpd fast and slow source samples; record the source revision,
source conclusion and analysis revision separately. This recovery supplies
CPU evidence and cannot replace acceptance or erase Apache's failure.
Bash syntax, ShellCheck, Actionlint, Python syntax, spelling and the unchanged
8-category/16-evaluation gate inventory pass. Positive Linux validation uses
the real retained profiles from the failed run, without mocks or stubs.

Retained analysis `37588643172` restores the exact source ELF, produces two
owned profiles and eighteen reports with zero lost samples, and still fails
the original incomplete backend TCP snapshot requirement. All 195 qpx splice
transfers have valid counters. The second fast window contains splice in
242 of 265 qpx stacks. Backend page clearing appears in 62 of 312 stacks
under qpx and 31 of 169 under lighttpd, beneath the kernel page-fragment
allocation path. This is evidence for investigating page lifetime, not proof
that changing pipe capacity improves performance or acceptance.

Second LTO comparison `37585262565` fixes fat `27d2c2d` against thin
`b91a395` in baseline-current order. Both 100-stream lanes have valid three
samples per revision. For 1 KiB, throughput changes from 41,011.60 to
39,813.51 requests/s, CPU efficiency from 24,502.948113 to 23,879.950800,
p99 from 4.944 to 5.106 ms, and peak RSS from 79,208 to 76,116 KiB.
For 1 MiB, CPU efficiency changes from 998.352125 to 973.801653 and p99
from 125.117 to 132.301 ms. Single-stream quality fails for the current
direct-backend 1 KiB lane and qpx 1 MiB throughput spread; those lanes
cannot establish adoption. The small-response CPU improvement in the first
comparison is not reproduced. Keep fat LTO provisional pending a third
fixed-revision comparison in current-baseline order. The current nginx
1 MiB/100-stream scheduler reference also changes substantially, so the
10.348722 relative-delay failure does not establish a tenfold qpx regression.

Revision diagnostics accept an optional pinned current checkout separately
from the workflow revision. Record both SHAs and the requested ref, and pass
the actual checked-out SHA to measurement and aggregation. This permits the
third LTO pair to retain its original product revisions while subsequent
workflow fixes remain independently identifiable. Only revision comparisons
accept this input; it cannot be combined with retained profile analysis.

Half-budget cache comparison `37587098455` validates every required lane
against `7a0b001`. Unique-miss throughput changes from 21,490.136815 to
21,939.497679 requests/s, CPU efficiency from 9,805.812897 to 9,684.845776,
p99 from 44.393 to 25.093 ms, and scheduler delay from 145.680215 to
133.992082 microseconds/request. Delay ratio 1.809990 still exceeds the
unchanged 1.0 goal. A reverse-order independent comparison retains these
same product revisions. Prepare a separate quarter-CPU writer budget,
rounded up, giving one admitted writer on a four-CPU runner. The existing
native writer CPU/scheduler evidence and measured residual wait motivate
this admission trial; it is not established performance acceptance.
All 106 real-filesystem/HTTP cache library tests, all-feature/all-target
Clippy with warnings denied, formatting and spelling pass. Preserve permit
ownership through cancellation, writeback limits, secure publication and
all filesystem error checks. Compare this candidate against `5d53760`
separately; retain only independently demonstrated full-goal improvement.

HTTP/2 driver comparison `37586340451`, current-baseline order, passes
baseline and current measurement quality in all four lanes. Removing the
non-final explicit drive does not show a CPU improvement: efficiencies
fall by 1.621%, 0.567%, 1.212% and 2.500% for small/single, small/multiplex,
large/single and large/multiplex respectively. Large/multiplex scheduler
delay rises from 567.714139 to 672.223148 microseconds/request. Small/
multiplex p99 ratio 1.273715 misses 1.1 and aggregate dominance 1.377921
misses 1.5. Keep the change provisional while an independent reversed-order
pair distinguishes ordering variation from a product regression.

Cold cache reads expose a separate filesystem confinement defect: after the
index is initialized, replacing an object's parent directory with a symlink
permits reading the valid object after it has been moved outside the cache.
A real-filesystem regression fails before the fix. Final-component
`O_NOFOLLOW` does not protect ancestor components. Linux reads now use
`openat2` with `RESOLVE_NO_SYMLINKS`, validating the entire path in the same
operation that opens it; unsupported or restricted syscalls remain errors.
Other Unix platforms walk each component through owned directory descriptors
with `openat` and `O_NOFOLLOW`. Both paths reject parent traversal and retain
the verified file descriptor, so there is no separate validation/open race.
Nonblocking opens and regular-file validation also reject real FIFO objects
without waiting for an external writer. Missing objects alone remain cache
misses. Existing format, length, expiry and metadata errors still propagate.
These correctness changes are separate from writer admission experiments;
their pinned revisions and benchmark results remain unchanged. Real parent
replacement and FIFO regressions join the complete cache test suite, and
Linux CI must validate the Linux syscall path before full acceptance.


Second half-budget cache comparison `37590822735`, current-baseline order,
retains `5d53760` against `7a0b001`. Unique-miss throughput changes from
31,059.968070 to 32,403.421680 requests/s, CPU efficiency from 13,345.536481
to 14,781.687063, p99 from 5.471 to 4.828 ms, and scheduler delay from
128.124063 to 88.751277 microseconds/request. Its delay ratio 1.040205 still
misses the unchanged 1.0 goal. Feature-rich 1 MiB throughput ratio 0.998706
also misses 1.0. The first and second comparisons therefore do not establish
full-goal adoption; the independent quarter-budget trial remains pending.

Cache publication now retains a verified parent directory descriptor through
exclusive temporary creation, atomic rename, and failure cleanup. Existing
Unix parents are opened with the same whole-path no-symlink validation used
for reads. Missing parents are created using mkdirat and opened with
O_DIRECTORY/O_NOFOLLOW relative to owned descriptors; new permissions are
applied to those descriptors. Neither publication nor cleanup reopens the
parent by pathname. The zero-copy source also uses whole-path validation.
A real-filesystem regression replaces the parent with an outside symlink
between acquisition and publication, verifies that create/rename/cleanup
remain in the acquired directory, and rejects missing-child creation through
the replacement without creating anything outside. All 109 cache library
tests pass. This also removes repeated ancestor metadata inspections from
existing-parent publication, a cost visible in the native cache profile;
performance improvement requires a separate fixed-revision comparison.


Third fixed LTO comparison `37590455070`, current-baseline order, passes
measurement quality for all lanes on both revisions. Fat `27d2c2d` versus
thin `b91a395` changes total CPU efficiency by +5.817%, +2.316%, +2.031%
and +2.398% for small/single, small/multiplex, large/single and
large/multiplex. Small-response RSS falls about 4.4%; large/multiplex RSS
rises 4.727% and p99 rises 1.384%. Required small/multiplex p99 ratio
1.220976 and maximum ratio 1.229589 exceed 1.1, dominance 0.909622 misses
0.95, and large/multiplex FD ratio 1.055215 exceeds 1.0. The second
comparison did not reproduce these CPU gains, so this does not establish
three independent full-goal passes.

Fresh HTTP/1 native diagnostic `37590967932` retains zero lost samples.
Of 843 qpx 1 MiB stacks, 688 include splice (81.6%) and none include
memmove. The measured qpx workload serves about 1,659 requests/s against
nginx's 516, so the same benchmark settings do not imply equal backend
and client CPU demand. The dependency-load explanation is still a
hypothesis. HTTP/1 native diagnostics now capture high-resolution owned
frontend/backend process-clock snapshots immediately around each real
wrk workload, with identity-checked deltas, and wait4 client user/system
CPU usage, elapsed time and original exit status. All sidecars remain
explicit diagnostic artifacts; normal comparisons and acceptance objectives
are unchanged. Direct-backend runs name the same process as frontend and
backend, so their role counters must not be added twice. Real child CPU
work, failed/signal exits, and a real HTTP server serving a real file verify
the client wrapper locally. Linux execution must verify dependency capture.


Second driver comparison `37591390878`, baseline-current order, rejects
removal of the bounded non-final HTTP/2 drive. Both revisions pass all
required measurement-quality lanes. Total CPU efficiency changes by
-0.606%, -0.091%, +0.031% and -1.014% across small/single,
small/multiplex, large/single and large/multiplex. Large/multiplex p99
changes from 260.842 to 279.293 ms (+7.074%), scheduler delay from
566.541439 to 617.927177 microseconds/request (+9.070%), and RSS rises
4.686%. The first pair also lacked CPU gains and worsened large/multiplex
delay. Restore the preceding completion-burst drive, preserving admission
fairness, final-response flushing, closed-connection errors and backlog
limits. Do not repeat this removal without new causal evidence.

The restored driver passes all 619 real TCP/library tests and all-feature,
all-target Clippy with warnings denied, formatting and spelling. Local
compilation first ran out of disk space; removing only reproducible local
build executables permitted the same test run to complete. Retained profile
archives and raw measurement evidence are preserved. Anchored publication
`c7f7375` also passes Linux, macOS and Windows build/test jobs. Full CI and
independent performance goals remain outstanding.

Native frontend snapshots retain individual process identities, including
the profiler wrapper and observer when present. Attribute frontend CPU to
the actual server PID from the retained lifecycle/callchain evidence rather
than adding observer CPU to the server. Backend and client role accounting
must likewise use their recorded process identities.


Quarter-budget comparison `37593006673` fixes `f723a71` against half-budget
`5d53760`, baseline-current order. Unique-miss throughput improves from
31,910.678599 to 38,023.526054 requests/s, CPU efficiency from
14,329.439861 to 16,988.169643, p99 from 5.054 to 4.176 ms, and scheduler
delay from 90.497826 to 57.962707 microseconds/request. Current nginx delay
is 59.804166, giving a strict-goal ratio about 0.969. This independent run
meets the strong miss goals, but feature-rich 1 MiB throughput ratio
0.972713 misses the unchanged 1.0 gate. Reverse the product sampling order
in a second independent comparison before claiming reproducible admission
improvement. Anchored publication is compared separately against `5d8d65a`
with the same quarter-budget admission; no thresholds or features change.


The remaining feature-rich 1 MiB throughput failures need workload-specific
CPU evidence. `feature-large-native` profiles only the real feature-rich
qpx/nginx 1 MiB pair, retaining one owned qpx profile and at least three
actual workload windows, including second-round callchains and memory-copy
callers. Existing native ownership, shutdown, exact ELF preservation and
lost-sample checks remain mandatory. This diagnostic does not replace any
required comparison or change normal workload conditions or objectives.


HTTP/1 dependency CPU diagnostic `37595769573` at `6da93fe` succeeds with
one owned profile and zero lost samples. All three qpx/nginx 1 MiB rounds
retain successful real-client exits and identity-checked role snapshots.
Qpx's actual server PID 9920 uses about 4.1 CPU seconds per 10-second
workload; wrapper 9909 and profiler 9913 contribute only about 0.017 seconds
and remain separate. Median client CPU is 19.737982 seconds for qpx versus
8.854103 for nginx, and backend worker CPU is about 4.090211 versus
0.767318 seconds. Nginx frontend CPU is about 9.992058 seconds. Thus the
instrumented qpx workload drives both real client threads close to full
CPU use, whereas its frontend uses about 0.41 cores. Aggregate qpx
throughput 1,612.658578 requests/s and CPU efficiency 3,924.819277 exceed
nginx's 497.162079 and 499.199199, but qpx's diagnostic scheduler delay
94.309407 microseconds/request exceeds nginx's 0.382759. These are marked
instrumented measurements, not independent normal-goal passes. Role CPU
alone does not establish scheduler pressure at each wakeup; monitoring
processes and time-varying demand are not covered by their sum. Do not
change workload conditions, affinity or acceptance ratios based on this
observation. Use actual callsite/scheduling evidence before a product trial.

Anchored-publication comparison `37595197462` fixes `c7f7375` against
`5d8d65a`, both using quarter-CPU writer admission. Both products pass all
five measurement-quality evaluations. Miss throughput improves from
30,525.141242 to 34,225.446573 requests/s, CPU efficiency from
12,273.196721 to 13,361.742868, p99 from 4.382 to 3.705 ms, and scheduler
delay from 63.262012 to 54.589572 microseconds/request. The current strong
miss CPU ratio 0.900171 remains below 1.0 and delay ratio 1.010005 exceeds
1.0. Feature-rich 1 MiB throughput is essentially unchanged, while its
delay improves from 156.393716 to 144.034101 but still exceeds nginx's
129.445750. Feature-rich 1 KiB throughput ratio 0.986883 also misses 1.0.
This is evidence of reduced miss-path overhead, not a full-goal pass.

Feature-rich 1 MiB native diagnostic `37597299627` at `fb85795` succeeds
with one owned profile, three actual qpx/nginx rounds and zero lost samples.
The second-round callchains contain 996 stacks, no sendfile or splice,
632 socket poll-write stacks and 625 TCP-send stacks. Kernel page clearing
and copying from user buffers account for 201 and 129 leaf samples,
respectively. Metadata and access logging are minor in this workload.
Inspection identifies the generic raw HTTP/1 listener's single-frame
optimization consuming the memory fallback without checking its existing
file extent. Unlike the transport's equivalent selection, it discards the
extent and forces copied socket writes on feature-rich cache hits.

Preserve file extents in generic response selection and pass them through
the existing framing-validated file sender. Compression negotiation,
guards, headers, logging and body limits still execute unchanged. A real
file regression first fails on the former selection, then verifies extent
preservation and exact offset/length payload transfer over real TCP. All
620 qpxd library tests pass after the fix. Require fresh native evidence
and independent normal comparisons before claiming a performance gain.

Post-selection-fix native run `37600355788` at `392ba5c` succeeds with
one owned profile, three real qpx/nginx rounds and zero lost samples.
Second-round callchains now contain sendfile in 977 of 1,644 stacks,
splice in 929 and socket poll-write in 83. Page clearing and copying from
user buffers appear as leaves in only two and one samples, respectively.
This establishes restoration of file transfer and removal of the former
copied-write path, but not performance improvement. Instrumented qpx CPU
efficiency is 1,984.560570 versus nginx's 2,063.968668, and qpx scheduler
delay is 435.436212 versus 250.370140 microseconds/request. These separate
runner measurements must not be treated as a causal before/after estimate.
The pinned normal comparison remains pending; keep the selection change
provisional and investigate file-transfer syscall/handoff cost if it
reproduces a regression. Do not repeat rejected WebDAV quantum changes on
the strength of a restored syscall alone.

Second quarter-budget comparison `37597012779` reverses the product order
to current-baseline and passes all five measurement-quality evaluations
for both revisions. Miss throughput rises from 29,915.693089 to
35,721.299485 requests/s, CPU efficiency from 13,345.060659 to
16,437.458668, p99 falls from 5.678 to 4.459 ms, and scheduler delay falls
from 105.321864 to 61.031070 microseconds/request. Strong miss ratios are
2.397451 throughput, 1.565037 CPU and 0.902902 delay, giving a second
independent strong-miss pass. The complete comparison still fails ordinary
1 MiB cache delay ratio 1.490586 against 1.0. These are pinned historical
admission results, not three full-goal passes at the latest HEAD.

The retained large-body lanes of H2 native diagnostic `37582972906` contain
3,220 single-stream and 2,018 multiplexed stacks. AES-GCM bulk encryption
is the leaf in 512 and 314 samples (about 16%); socket sends appear in
1,450 and 720 stacks. Coalescer inspection identifies a possible source of
extra TLS writes: with buffered bytes present, the bulk vectored path
forwards only the first nonempty caller slice alongside its buffer and
returns partial caller consumption. This is legal I/O behavior, but the
profile does not establish how often that branch is exercised.

Pinned normal comparison `37600364322` rejects the generic file-extent
selection change. Both revisions pass all five measurement-quality lanes.
Against `fb85795`, `392ba5c` raises ordinary 1 MiB throughput from
2,603.367836 to 2,801.755346 requests/s, but lowers CPU efficiency from
5,772.413793 to 3,547.984887 and raises scheduler delay from 42.719221 to
177.210374 microseconds/request. Feature-rich 1 MiB CPU efficiency falls
from 5,743.891403 to 3,506.586022 and delay rises from 55.670874 to
174.667666. Restore the previous single-frame selection and remove the
trial-specific helper and regression test. The memory body remains an
equivalent complete payload; the optional file extent is a transfer hint.
Do not retain an optimization merely because it eliminates copied syscalls.

Fresh cache native diagnostic `37602256740` retains two owned profiles,
eleven workload reports and zero lost samples. The second-round miss window
contains 4,546 stacks: memory copying appears as a leaf in 237 samples,
openat2 in 463 stacks, mkdir in 84, and the synchronous object writer in
353. These do not justify changing fan-out, weakening path validation or
repeating the rejected cold-reader split. Memory-copy callers are spread
across dispatch and origin futures; no single new root cause is established.

HTTP/2 CI `37600317589` completes all requests and passes measurement
quality. Its small multiplexed lane still fails p99 ratio 1.277690 against
1.1, maximum latency ratio 1.270515 against 1.1, dominance 0.901184 against
0.95 and scheduler delay ratio 2.183969 against 2.0. Both large-body lanes
pass. The completed TLS diagnostic below does not establish a batching cause;
failure alone is not evidence for another scheduling or batching trial.

TLS native diagnostic `37602167315` succeeds with zero lost samples and
1,425 real coalescer connection-start records. Only one 1-in-1,024 branch
sample is recorded across calibration and all measured lanes: 1,996 pending
bytes, a 256-byte first slice and 14,358 omitted caller bytes. This bounds
successful branch executions to between one and 1,024 over the complete
profile, without attributing them to a particular lane. It does not establish
this legal partial-write path as the cause of the persistent multiplexed
tail. Remove the temporary target, collector and native logging override;
retain the original writer and the completed artifact as evidence. Do not
introduce an all-slice batching optimization based on this sparse observation.

CI `37602395612` reports an unexpected IPC CGI response body in perf smoke,
while the other ten smoke cases and all three advanced transports pass.
The former message discarded the actual body and process log. Retain a
bounded body prefix/length and the existing daemon log on failure, and run
the IPC case in debug builds too with the same request count, concurrency
and thresholds. Eleven local real-CGI/TCP executions verify 352 responses
without reproducing that Linux release failure; do not claim it resolved.

CI `37663879567` repeats the IPC failure with status 200 and an empty body.
A real shared-body channel regression reproduces the same loss: a producer
thread enqueues an 11-byte final frame and drops its sender, but collection
returns zero bytes at iteration 14,073. The `http-body-util` 0.1.3 channel
polls the frame queue and its separate completion receiver independently;
closure between those polls can return EOF despite a newly queued frame.
The shared qpx body channel now reads the terminal error or EOF only after
the frame queue reports that it is drained and closed. This uses the same
bounded Tokio frame queue and one-shot error channel, without retry delays,
extra tasks, unbounded buffering or suppression of producer errors. Remove
the unused dependency channel feature. Verify concurrent final-frame drain,
buffered-data-before-abort ordering, trailers and real TCP/CGI smoke tests;
Linux CI `37667223134` confirms that the original real IPC smoke and the
concurrent final-frame regression pass.

Inspection separately finds a definite IPC transport error-propagation bug:
the TCP body reader handles a failed read like successful EOF. A real socket
reset first fails a regression requiring a downstream body error. Abort the
body on read failure and retain the error in the log, while preserving clean
FIN as successful EOF. This corrects silent truncation classification; it
does not establish that the unrecorded CI failure was a connection reset.

The same IPC transport audit finds that shared-memory ring corruption and
doorbell wait failures also become successful response EOF. A real mapped
file regression corrupts the published message length and fails before the
fix. The shared-memory response reader now aborts downstream on read or
wait failure and rejects reuse, while explicit ring EOF remains reusable.
All 621 library tests pass; real qpxd/qpxf CGI end-to-end tests pass in both
TCP and shared-memory modes. This fixes error classification without
claiming to resolve the unrecorded earlier CGI response mismatch.

WebDAV native diagnostic `37609809581` at `ed928f4` retains both server
profiles and twelve workload windows with zero lost samples. The second
1 MiB qpx window has 1,811 stacks: sendfile appears in 1,136, socket splice
in 954, and page-cache pipe confirmation/release in 137. Request preparation
appears in only six. Apache's 2,195 stacks contain no sendfile; page clearing
and copying from iterators appear in 690 and 460. Profiling perturbs both
servers, so its Apache-relative CPU ratio is not a normal acceptance result.
These stacks do not justify repeating rejected blocking admission, file
quantum or copied-body trials. The normal `ed928f4` streaming gate fails
fast total CPU efficiency 1.207774 against 1.25; HTTP/2 still fails small
multiplexed p99/max ratios 1.162440/1.212146 against 1.1 and aggregate
dominance 1.425023 against 1.5. Both audits pass measurement quality.

Primary and concurrent HTTP/2 stream completion now share driver progress
and idle-deadline handling. Storage recycling remains specific to each
stream kind; completion bursts, final-stream flushing and admission order
are unchanged. All 621 library tests pass, including real TCP multiplexing,
slow-client flow control, cancellation and idle deadlines. This removes
duplicate state transitions without claiming a performance gain.

The native HTTP/2 CPU diagnostic now enables the existing connection-poll
observer and retains monotonic begin/end bounds, Linux TID and thread CPU
for polls lasting at least 1 ms. It keeps the complete native workload
matrix and rejects missing intervals or clock errors. This temporarily
connects long parent execution to owned CPU callchains; the normal observer
remains disabled. Remove this interval instrumentation after the callsite
investigation, rather than retaining another permanent timing layer.

Native HTTP/2 diagnostic `37614001737` completes with one owned profile,
68 workload CPU reports and zero lost samples. Match the small
100-stream second-round callchains to Linux TID and monotonic poll bounds:
1,640 of 1,758 CPU samples lie in polls longer than 1 ms, and 1,636 lie
in intervals whose thread CPU accounts for at least half their wall time.
The matching workload window plus one-second margins contains 2,132 long
polls with median wall/thread CPU of 4.826/4.220 ms and maxima of
10.560/7.541 ms. Reverse dispatch appears in 755 stacks, stream service
in 653, and diagnostic code in 53; application mutex contention is absent.
This identifies prolonged connection execution rather than one dominant
application function or a purely descheduled parent. It does not prove a
performance remedy. Remove the temporary interval logging and native
override now that the retained callchains have been correlated.

The filesystem audit finds a deletion invariant missing from the disk
cache: replacing an object parent with a symlink makes public deletion
remove the object outside the cache, although cold reads already reject
that path. A real directory-rename/symlink regression fails before the fix.
Public deletion and index cleanup now share removal through the existing
verified parent descriptor on Unix. Failed deletion preserves accounting;
missing objects remain idempotent. All 110 cache library tests pass with
real filesystem fixtures and a real TCP cache server. This is a correctness
fix, not a performance optimization or an acceptance measurement.

Reject the separate 2 ms HTTP/2 loop-boundary handoff trial after run
37618831819. Its full comparison is invalid because one direct-backend
1 MiB window lasts 13.33 s against the unchanged 12.5 s maximum. All three
small 100-stream windows remain valid for both qpxd and nginx. There,
qpxd throughput and total-CPU efficiency improve by 5.2% and 4.5%, but
p99 only falls from 5.389 to 5.300 ms and maximum latency rises from
8.609 to 9.286 ms. The unchanged p99 goal still fails at 1.444 against
nginx, and maximum per-window queue delay still fails at 2.391 against
the 2.0 limit. The trial does not resolve the measured tail and adds a
clock/atomic state machine. Remove it instead of keeping unproven budget
machinery or repeating a different quota. The incomplete full comparison
does not count as an independent acceptance pass.

The 6a75c8a CalDAV compliance run reports an unknown get-by-URL result
and a truncated-XML error. The identical client passes 30 consecutive
local real-server runs; the CI request bytes were not retained, so its
specific disconnect cause is not established. A real TCP partial request
does reproduce the same XML error: HTTP/1 body-reader failure drops its
sender as successful EOF, exposing an incomplete body to the application.
The regression fails before correction. Content-length and chunked readers
now share error propagation to the body consumer, preserving the original
failure message. Complete framing still delivers clean EOF. Failed DAV
compliance runs retain the fixture, server log and client communication
dump for diagnosis rather than suppressing the tester's unknown result.

A real-filesystem regression at `6c49eed` exposes an independent cache
correctness bug while investigating these reads: publishing a Vary-less
replacement leaves an earlier Vary index intact, so matching requests still
receive the superseded variant. Publish the replacement object first, then
remove the old index with error propagation. The regression covers Vary-less
to Vary to Vary-less transitions through both warm and restarted disk backends;
an actual qpxd/origin TCP test verifies the same transition and persisted hit
after restart. Removing the fix reproduces the stale response with the same
completion synchronization. Cache tests and Clippy pass. The extra deletion
requires independent performance measurement; correctness validation does not
establish throughput, CPU or scheduler-delay acceptance.

Comparison `42562539131` isolates that fix against `6c49eed` and passes
both quality checks and all 68 complete owned workload windows. Cache-miss
throughput falls 19.53% and CPU efficiency falls 20.06%; the reference also
loses 3.40% throughput and 10.97% CPU efficiency. These changes do not isolate
the deletion cost from runner drift. Preserve the correctness fix and measure
the newly required deletion before changing its implementation. The existing
cache-writer diagnostic now separates removal dispatch, synchronous filesystem
wall/CPU time, resumption and bookkeeping. Require removal CPU samples in each
of the five owned miss windows, alongside the existing writer stages. Missing
coverage fails the diagnostic. No caching shortcut or performance threshold
changes; these measurements are not acceptance runs.

The refined diagnostic `42570493278` passes all 16 complete owned windows
and its phase summary exactly reproduces from the raw logs. Across 118 sampled
removals, per-round median state updates take 3.7–10.2 microseconds; waiting
for the shared async state mutex takes 3.6–938.6 microseconds. Hot-view
invalidation takes 4.9–6.5 microseconds. These marginal medians must not be
summed. Reject the synchronous state-mutex trial `f2479ca` after comparison
`42572187888` against `92ff0cf`. Both versions pass measurement quality and
all 68 owned workload windows are complete and error-free. Miss throughput
rises 7.85%, but CPU efficiency falls 10.85% and queue delay rises 8.28%.
Reference miss CPU efficiency falls 2.05%; the current/reference miss queue
ratio remains 1.438918 against the strong maximum 1.0. Feature-rich 1 MiB
queue delay rises 20.94%. A shorter p99 alone does not justify these losses.
Restore the async state mutex and remove the trial helper. Preserve all
accounting, error propagation, Vary correctness fixes and diagnostic coverage;
do not replace this with arbitrary spinning or lock-priority tuning.

A separate deterministic regression reproduces a lost request-collapse wakeup:
the leader completes after a follower joins but before it first polls `wait`.
Create the owned notification future while joining under the registry lock,
so it retains that generation's completion even before its first poll. The
one-shot waiter still enforces its timeout, and completion cannot release a
later generation. This removes the explicit early-poll workaround from the
real disk publication test. No extra registry, task, or completion flag is
introduced; this is a correctness fix, not a measured performance gain.

Real filesystem error testing also exposes silent failures in obsolete-variant
cleanup: both backend deletion results and deletion-task failures were dropped.
Propagate these failures through writeback before publishing the updated index.
A symlink-replacement regression checks the actual disk backend, preserves the
outside sentinel and original cache files on failure, then restores the parent
and verifies removal of both metadata and body. The existing concurrency bound
is unchanged; no failed cleanup is reported as successful.

The retained cache-miss native profile contains 4,546 stacks, including
311 publication stacks and 84 mkdir frames. Trial creating only missing
directory suffixes: existing ancestors previously incurred mkdirat/openat
again whenever a fanout directory was first created. Metadata only locates
a candidate prefix; the complete prefix must still pass the existing
no-symlink descriptor open before any creation. New directories retain
mode 0700, existing permissions remain unchanged, and a symlink-prefix
regression confirms that no outside descendant is created. All 112 cache
tests and Clippy pass. This is a trial pending the normal same-runner cache
comparison against edc9e26, including both persistent and feature-rich
lanes and unchanged strong miss goals; it is not an acceptance pass.
Run 37624735653 retains every required lane with all five miss samples
valid. Miss throughput changes from 24,952.26 to 25,111.99 requests/s,
but CPU efficiency falls from 11,403.00 to 10,569.50 requests/CPU second
and queue delay rises from 75.87 to 96.26 us/request. The strong queue
ratio still fails at 1.022722 against the unchanged 1.0 maximum. The
p99 reduction from 14.110 to 5.430 ms does not justify the CPU and queue
regressions. Restore the original verified directory creation and retain
the real-filesystem permission and symlink-boundary regressions.

Trial independently scheduled multiplexed HTTP/2 streams after the retained
native profile places 93.1% of samples in CPU-active long connection polls.
The primary stream keeps its reusable inline future. Additional streams use
Tokio's existing JoinSet under the unchanged admission bound, replacing the
connection-local reusable completion pool. Connection teardown aborts owned
stream tasks, and join failures propagate instead of being ignored. The
real-TCP disconnect regression now retains two pending requests until socket
closure and verifies both service futures are dropped. All 622 library tests
and all-feature/all-target Clippy pass. This changes scheduler ownership,
not another arbitrary polling quota; adoption still requires a pinned
same-runner HTTP/2 comparison with every original gate unchanged.

Reject the stream-task trial after pinned comparison 37627668054 against
54de1b1. All 72 baseline/current windows retain complete requests with zero
request failures and non-2xx responses. At 1 MiB/m=100, throughput falls
from 591.23 to 437.66 requests/s (-26.0%), total CPU efficiency falls from
509.114359 to 297.075209 requests/CPU second (-41.6%), p99 rises from
264.437 to 328.785 ms (+24.3%), and queue delay rises from 652.667350 to
2476.350518 us/request (3.794 times). At 1 KiB/m=100, queue delay rises
59.5% despite an 11.1% throughput gain. Restore the connection-local
reusable stream futures and retain the stronger real-TCP teardown test.
Long CPU-active polls alone do not establish that task separation improves
the required latency and CPU-efficiency goals. No thresholds change.

The H2 stream retains its completed boxed service future until response
body transmission finishes. Release that allocation immediately after
service completion, before sending headers or waiting on body flow control.
The normal reverse handler constructs its full dispatch state in this box;
keeping a completed allocation serves no response-lifetime purpose. This
is a lifetime cleanup, not proof of a CPU or tail-latency improvement.
Pinned comparison 37635737168 against 1841516 retains 72 complete workload
windows, with no failed requests or non-2xx responses. Large/multiplex RSS
falls 5.779%, but throughput falls 2.250%, CPU efficiency falls 1.853%, and
scheduler delay rises 3.912%. Small/multiplex p99 improves 2.053% but still
fails the nginx ratio at 1.242393 against 1.1. This single comparison does
not establish a general performance improvement or satisfy the goals.

Remove the retired test-only upstream HTTP/1 relay implementation and its
reader helpers. Move oversized-chunk and cancellation checks to the actual
pull body reader over TCP. The read-capacity check now observes a real TCP
stream instead of synthesizing reads and accepting writes without I/O.
The old channel receiver parameter had no remaining production caller;
remove that branch while preserving the header timeout and framing checks.

The `http2-timeline-native` diagnostic composes the existing owned CPU
profiler and real TCP receive/notification recorder in one 1 KiB/100-stream
workload. Both use CLOCK_MONOTONIC and retain the same three actual windows,
so delayed notifications can be correlated with CPU callchains without
joining different executions. Kernel process validation includes the owned
server descendants when a profiler wraps qpxd. Real TCP probes, complete
profiler shutdown and lost-event checks remain required. This diagnostic
does not replace any acceptance measurement or change a performance gate.
Native CPU recording retains 48 KiB of user stack: independent replay of
[recording 50102800129](https://github.com/t-koba/qpx/actions/runs/50102800129)
found caller stack words beyond the old 16 KiB dump, reaching 42 KiB.
Reports use a pinned perf decoder corrected for ELF load bias and recorded
thread selection. Each thread with a qpx ELF instruction sample must have
recovered qpx callers, in addition to zero lost samples. These checks validate
diagnostic evidence and do not establish performance acceptance.
TCP arrival searches start immediately before the request write, because a
response can reach the socket before the response-read phase begins. The read
duration still excludes the write. An earlier arrival contributes zero network
wait inside that read phase; its full arrival-to-notification interval remains
visible. Both request start and read completion must lie in the same measured
workload window. Missing receive events remain diagnostic failures.

Correlated native recording 37651776577 validates 444 response waits with no
missing receive events or lost CPU samples. Notification-to-resumption p95 is
1.679 ms, while connection polls contain 6--10 ms of CPU execution. The separate
transport-driver hypothesis was rejected by same-runner comparison 37655432336:
for 1 MiB with 100 streams, CPU efficiency fell from 950.09 to 672.23 requests
per CPU second and scheduler queue delay rose from 276.95 to 966.73 us per
request. Production transport ownership remains in the connection dispatcher.
The real TCP regression verifies response flushing with two pending handlers,
reset error propagation and cancellation of both handlers.

Same-runner cache comparison 37663911538 does not justify adopting the direct
HTTP attempt timeout trial. All 68 requested role/lane windows were valid and
cache-miss writeback was verified. Cache-miss CPU efficiency rose 5.90%, but the
reference rose 5.00%; relative CPU efficiency improved only 0.86%. Candidate
scheduler delay rose from 156.84 to 158.90 us per request, and its reference
ratio worsened from 1.290329 to 1.339421 against the unchanged 1.0 objective.
Restore the previous attempt constructor instead of retaining an unproven
optimization. The independently verified shared-body completion fix remains.

Retire the streaming MTU, CPU-partition and extended-window experiment entry
points and their three dedicated scripts. Their completed measurements did
not establish normal-workload reproducibility, and they must not be repeated
without a new causal hypothesis. Historical measurements above remain evidence
for rejection. Normal streaming acceptance, same-runner revision comparison,
native CPU/TCP recording and retained-profile analysis remain available.
No mandatory workload, threshold, error check or real TCP test changes.

Reject request-derived key reuse in cold cache lookups (7943790). Paired
comparisons 37703610935 and 37707423668 use opposite revision orders against
5e64d50. In the reverse-order run, all 68 actual workload windows complete
without errors, miss writeback is verified, and owned scheduler deltas match
the raw samples. Miss throughput improves 4.53%, but p99 rises 7.15% and queue
delay rises 3.21%; the reference queue ratio is still 1.548829 against 1.0.
Feature-rich 1 KiB RSS increases 8.86% and 7.95% across the two comparisons;
ordinary 1 MiB hit CPU efficiency decreases in both. These mixed results do
not establish a performance benefit. Restore the previous cold-key construction
without changing storage probes, error propagation or acceptance criteria.

Reject the 64 KiB memory-response write budget (3fbadf8). Same-runner comparison
42514177182 against b0133b1 passes both quality checks and all 68 complete,
error-free owned workload windows. Ordinary 1 MiB CPU efficiency falls 23.60%
and queue delay rises 67.30%; feature-rich 1 MiB CPU efficiency falls 29.04%
and queue delay rises 81.80%. Restore the previous vectored write construction.
Retain the real TCP large-body and subsequent keep-alive response integrity test.
The observed loss-probe/DSACK activity does not justify repeating this write cap.

The historical LTO pair `b91a395`/`27d2c2d` also differs in WebDAV filesystem
and response-region handling. Its HTTP/2 measurements are useful observations,
but binary layout and cross-crate optimization can change when other compiled
code changes; the results do not isolate the LTO setting. Restore the original
thin release setting and isolate the profile difference with `acb832f` versus
`88f842d`, holding codegen units, features, panic behavior and all acceptance
criteria constant. First comparison `42519014875` has two incomplete reference
triples: clean transfers take 7.97 s and 12.52 s, outside the 8–12.5 s budget.
Do not combine its partial samples with another independent run.

Reverse-order comparison `42523044254` passes both measurement-quality checks
and all 72 complete, error-free owned windows, with scheduler family sums
matching the workload records. Thin versus fat total CPU efficiency changes
by -0.73%, +4.62%, -0.21% and -4.03% for 1 KiB/one stream, 1 KiB/100 streams,
1 MiB/one stream and 1 MiB/100 streams respectively. The last lane's p99 rises
9.24%; both profiles still fail the required HTTP/2 objectives. These mixed
results establish no general LTO improvement. Retain the original thin setting
and do not repeat profile-only trials without new causal evidence.

Retired downstream-affinity connection reuse (`ccc9806`) is not adopted.
Comparisons `42534782527` and `42538969911` use opposite revision orders
against `636d411`. The first has 72 complete, error-free owned windows with
matching scheduler family sums, but both revisions fail the existing sample
spread limits. In the reverse-order comparison, the current 1 MiB/100-stream
throughput and CPU spreads are 1.116785 and 1.108445, exceeding 1.1. These
comparisons do not establish a repeatable performance benefit; partial valid
lanes must not be combined across runs.

A separate macOS functional reproduction uses actual qpxd and nginx servers,
an actual 1 MiB file and 332 successful HTTP/2 requests. After 100 concurrent
streams, the qpxd process retains 100 upstream TCP connections when subsequent
loads use 64 downstream connections and then one connection. This is consistent
with the elevated pre-window descriptor counts in the paired raw data; it is
not a Linux performance acceptance result or proof of a socket leak. Restore
affinity-owned idle connection cleanup on downstream retirement, preserving
live-owner isolation, aggregate pool limits, closed/dirty peer checks and error
propagation. Reconsider retention only with new evidence accounting for both
reuse benefits and retained resources.

Isolated 1 KiB/100-stream TCP timeline `42544735103` completes nine clean
owned workload windows. Replaying all 28,593,975 kernel event lines verifies
the archive CRC and zero lost events; all 373 request correlations exactly
match the runner report. Per-round receive-to-notification medians are
165–285 microseconds and notification-to-resumption medians are 587–660
microseconds. Computing the combined post-arrival fraction within each
individual sample gives per-round medians of 51–62% of origin-read elapsed
time. Marginal medians must not be added; these are instrumented diagnostics,
not acceptance results.

Reject the per-tick runtime I/O trial (`e6969c8`) after comparison
`42550024004` against `735033a`. Both revisions pass measurement quality
and all 72 complete, error-free owned windows match their scheduler sums.
For 1 KiB/one stream, p99 rises 42.78% and total CPU efficiency falls 1.72%.
For 1 KiB/100 streams, throughput changes only 0.006% and CPU efficiency
falls 0.078%. The 1 MiB/100-stream p99 improves 24.59%, but queue delay rises
52.73% and CPU efficiency falls 1.32%. Restore Tokio's default I/O interval;
do not retune arbitrary intervals from these mixed results. The observed
post-arrival delay alone does not establish the 61-tick interval as its cause.
Ticks can include multiple LIFO task polls, and changing their interval cannot
interrupt an individual long poll. No stream quota, timer handoff, worker
change or separate driver is retained.


The cache-state separation trial `f07131c` is rejected. Comparison
`42605909790` retains all 68 complete owned windows, exact scheduler deltas,
zero request errors and passing quality checks for both revisions. Separating
the hot LRU from disk indexing/capacity accounting regresses cache-miss
throughput by 7.95%, CPU efficiency by 8.95%, scheduler queue delay by 15.90%
and RSS by 18.03%. The reference gains 8.02% throughput and loses 3.93% CPU
efficiency, so those shifts do not justify the candidate regression. Current
strong miss ratios are throughput 0.939116, CPU 1.000604, p99 0.690166 and
queue 1.969344; the complete goal fails. The 1 MiB hot-hit p99 also increases
by 18.50%. Private state splitting and its additional mutex are removed.
The prior shared Tokio mutex, all capacity limits, real safety tests, secure
filesystem operations, Vary invalidation and error propagation are restored
unchanged. Shared wait evidence alone does not justify another lock rewrite.

The completed cache-holder experiment sampled LRU lookup, insertion and
index-publication wait/hold pairs at 1/1024. It deferred wait logging until
after unlocking and recorded that delay for correct interval ownership.
Hold wall time includes unlocking and cannot distinguish CPU work from
descheduling. After all three proposed lock changes were rejected, remove
these temporary hooks, the deferred-recording helper and their workflow-only
presence assertion. Existing writer/removal CPU diagnostics and all real
safety tests remain. Keep the reader's `record_delay_ns` correction so archived
owned intervals still replay exactly; no performance gain is inferred from
this instrumentation cleanup.

Cache holder diagnostic `42619963873` retains all 16 complete owned windows,
zero request errors and exact scheduler/summary replay. Across its five
miss windows, sampled LRU lookup hold medians are below 1 us while later
wait medians reach 1.7--2.4 ms. Insertion holds are about 2 us and index-write
holds about 1 us; an 8.28 ms index-write hold outlier is retained. These
wall intervals do not prove holder CPU cost or justify another mutex swap.
A real-filesystem regression test holding the bookkeeping guard reproduces
an absent object's 100 ms lookup timeout before the proposed change.

Reject nonblocking advisory LRU trial `87837e6`. Same-runner comparison
`42624008199` retains all 68 complete owned windows, exact scheduler deltas,
zero fatal errors and passing quality checks for both revisions. Cache-miss
throughput declines 3.23% and CPU efficiency declines 11.47%; scheduler queue
delay rises 43.15% and RSS rises 15.43%, despite p99 improving 40.56%.
The reference measurements are retained in the raw comparison. Strong miss
CPU and queue objectives still fail. The 1 MiB hot-hit queue also rises 6.80%.
The extra disk-read route does not meet adoption criteria; restore the prior
asynchronous LRU lookup and remove the two trial-specific contention tests.
Existing real filesystem, secure-path, Vary, cancellation, capacity and
error-propagation tests remain. A blocked-lookup reproduction proves a local
wait, not that bypassing the memory tier improves complete workloads. Do not
repeat this trial, a mutex-type switch or state splitting from the same data.

After the December 15 CI restart, dependency policy reports 28 new RustSec
vulnerabilities in the previous lockfile. Update Wasmtime/WASI to 48.0.11,
serde_json to 1.0.157, url to 2.5.9, quinn-udp to 0.5.16 and rustix to 1.1.6;
refresh the yanked pin-project-lite patch in both applicable lockfiles.
The [Wasmtime](https://rustsec.org/advisories/RUSTSEC-2026-0642.html),
[JSON](https://rustsec.org/advisories/RUSTSEC-2026-0650.html),
[URL](https://rustsec.org/advisories/RUSTSEC-2026-0592.html) and
[UDP](https://rustsec.org/advisories/RUSTSEC-2026-0538.html) advisories identify
these patched ranges. [chrono has no maintained upgrade](https://rustsec.org/advisories/RUSTSEC-2026-0543.html),
so replace its two uses with the already-present time crate. Keep UTC-midnight
CA validity for 3650 days and the timestamped capture filename format, verified
against generated/persisted certificates and real rotated pcap files. Remove
two stale dependency-duplication exceptions, without adding any advisory ignore
or disabling features. Security updates do not establish performance adoption;
all existing performance criteria and independent-run requirements remain.


The Windows run after the security update exposes an invalid assumption in
its new capture test: secure output creation deliberately fails closed on
non-Unix platforms without owner-only file permissions. Keep that policy.
Test UTC filename formatting on all platforms, real capture rotation on Unix,
and actual secure-creation rejection on non-Unix. The shared filename helper
normalizes its timestamp to UTC; the portable test crosses a UTC date boundary.
No production file permission check or supported feature is removed.

### Matched HTTP/2 client controls

Controls [49581422263](https://github.com/t-koba/qpx/actions/runs/49581422263)
[49589620030](https://github.com/t-koba/qpx/actions/runs/49589620030),
and [49599481467](https://github.com/t-koba/qpx/actions/runs/49599481467)
use the same pinned nghttp2 1.71 executable, with `-N 2` in every warmup,
calibration, and measurement. Their v2 manifests exclude earlier controls
whose duration-only inactivity watchdog differed. Both orders passed strict
quality checks: 216 complete windows and 85,733,719 clean requests, with raw
latency quantiles, payload bytes, calibration counts, process ownership, and
scheduler deltas independently replayed. These are diagnostic controls, not
normal performance-goal passes or source-change adoption evidence.

The methods still produce different load shapes. Reconstructing estimated
in-flight requests from all six NGINX 1 MiB, 64-client, single-stream latency
files per control gives final-decile means of 19.73–41.09 for fixed counts,
versus 62.19–63.10 for duration/drain. Earlier deciles generally approach 64.
This reconstruction pairs wall-clock request starts with steady-clock elapsed
times; it does not identify individual connections. No acceptance samples are
trimmed. The duration/fixed median p99 ratios are 1.15455 and 1.11276 for this
lane, and differences also occur before ramp-down. Thus matching watchdogs
does not establish workload equivalence or explain every latency difference.
The third control gives a 2.0467 p99 ratio in this lane. Keep the methods
distinct. The `http2-revision` diagnostic now uses pinned duration/drain for
both source revisions, enforcing diagnostic quality and retaining manifests.
It cannot replace ordinary acceptance: normal CI still invokes the existing
`http2` fixed-count revision comparison and all performance objectives remain.

The raw-header ownership trial `f27c657` is rejected after duration/drain source
comparisons [49609427757](https://github.com/t-koba/qpx/actions/runs/49609427757)
and [49615294350](https://github.com/t-koba/qpx/actions/runs/49615294350).
Both orders passed raw and diagnostic-quality audits, totaling 144 windows
and 65,209,288 requests. At 100 streams, current/baseline total CPU efficiency
was 0.97878/0.99256 for 1 KiB and 0.98011/0.95647 for 1 MiB. Reference drift
prevents attributing every difference to the trial, but improvement was not
repeatable. Restore the original materialization path and remove the extra
ownership branch. Retain repeated-header, shared-head immutability, unfinished
head, and incomplete-header tests against that path. This rejection is not
completion of the outstanding performance goals.

HTTP/1 native run `49751287672` at `65ad6b8` retains 30 valid real workload
windows, six CPU reports and two owned second-round callchains without lost
samples. The 1 MiB window has 674 samples, including 621 kernel leaves and
403 stacks with splice ancestry; these are not syscall or copied-byte counts.
Its connection work runs on one observed server thread. CPU sampling cannot
establish the longest active connection poll or separate CPU from preemption.
The temporary shared connection-future observer was exercised by diagnostic
`49762357270`. Its 623 archive entries and exact executable are validated;
all 30 real workload windows and the original phase summary replay exactly.
Of 512 connection records, 266 have complete lifetimes inside both their
measurement windows and conservatively correlated real client intervals.
Other records are excluded from the owned analysis. In the second 1 MiB
window, the largest observed active poll lasts 3.229563 ms with matched
thread CPU of 0.168640 ms. Its remaining 3.060923 ms is not CPU execution;
it does not uniquely identify kernel runqueue time. The largest thread CPU
at any poll in that window is 0.293864 ms, possibly from a different poll.
These parent-connection maxima are not request latency quantiles and do not
justify reducing the connection's cooperative budget. Retire the temporary
HTTP/1 observer after preserving the raw evidence and analysis. Existing
HTTP/2 diagnostics, real TCP tests and all acceptance criteria are retained.

Explicit proxy thread diagnostics now request the existing per-thread scheduler
snapshots as well as the sampled CSV. Retained native cache-miss windows have
`thread_details: false`, and their CSV lacks thread start identities. Those
records cannot establish complete-window attribution across worker creation or
exit. Diagnostic snapshots now retain TID/start identity, taskstats and schedstat
at both boundaries. The complete TGID counter remains authoritative; matched
thread sums never replace it. Ordinary comparisons keep thread detail disabled.

Cache-writer diagnostic `49773049051` captures 16 valid real workload windows.
The original phase summary replays exactly. Across five miss windows, four
matched startup workers account for 74.338..76.265% of TGID runqueue delay.
Four matched-thread sums equal the TGID delta; the other window's residual
1.151214255 seconds equals the cumulative counter of one newly appeared thread.
Keep the complete TGID counter authoritative. These totals do not establish
wake sources or scheduling transitions. Reuse the existing kernel scheduler
recorder for this marked diagnostic, including both qpxd and Tokio worker comms,
with the existing real-process probe and zero-loss checks. No new diagnostic
category or normal workload change is introduced. PID/start identity and owned
window replay remain necessary before attributing the resulting trace.


Retained scheduler run `49783981561` exposes a lossy formatted trace: its real
sample at 425913011199 ns has raw `prev_state = 256`, while the text formatter
prints `R`. Runnable switchout totals cannot distinguish preemption from
voluntary rescheduling using that text. The recorder now exports original
numeric tracepoint fields through perf's Python interface to `events.jsonl`.
A regression check replays the actual retained sample. Python decoding must
pass the real-process probe; missing support is an error. Scheduler categories
accept `profile_source_run` to decode retained `perf.data` without issuing new
requests. Replay verifies source commit/category, original event counts and
zero lost records, preserving workload status and source conclusion. This
repairs diagnostic evidence; it does not establish a performance improvement.


Numeric replay `49791201916` preserves all 4,358,136 original events with no
loss. All five owned cache-miss interval totals replay exactly. Across startup
workers, preemption-flagged switchout wait is only 0.25..0.31% of trace wait;
state-zero runnable wait is 53.42..57.40%. State zero does not identify a
userspace yield call or a kernel rescheduling caller. Scheduler diagnostics
therefore capture kernel-only callchains with a 32-frame limit and retain the
recording host's kallsyms for decoding on another runner. Export selected
state-zero switchout frames, retaining unresolved symbols explicitly; the raw
perf recording preserves other stacks. The real probe checks its actual
switchout stacks before workloads run. Required stacks or symbol resolution
missing from a new recording fail validation. Historical recordings without
stacks remain explicitly identified as such. These instrumented runs do not
satisfy normal performance goals or justify runtime tuning.


In cache trace `49794949972`, syscall-return rescheduling accounts for
95.1..96.1% of startup-worker state-zero wait across five owned miss windows.
Temporary per-process syscall capture `49803505036` preserves 28,529,862
numeric exit records with exact original/decoded counts and zero loss. Across
five owned miss windows, matched return waits are distributed among sendto,
futex, writev, recvfrom and missing-file openat2. No single yield path explains
the result. Retire the temporary syscall wrapper after preserving the raw
binary, decoded events, syscall-number map, identities and interval analysis.
The shared scheduler recorder retains kernel stacks and numeric states.
Streamed raw-sample/lost-record checks retain exact original counts without
redundant multi-gigabyte text dumps. Required errors still fail validation.

Buffer-reservation candidate `686b559` reduced a queued 126-byte header from
two reads to one in a real TCP reproduction. Two independent revision pairs,
`49813682989` and `49821234800`, replay 136 real windows with both version
measurement qualities passing and opposite execution orders. The miss CPU
efficiency current/baseline ratios are 0.99285 and 0.99947; queue-delay ratios
are 1.03353 and 1.00601. Throughput and p99 move in opposite directions across
the pairs. Retire the candidate and its implementation-specific TCP test;
normal workload measurements do not establish a repeatable performance gain.
Preserve all pre-existing listener/cache tests and the original binary data.
Do not repeat read-floor variants solely from the local read-count result.
