# qpx

Quick HTTP proxy and server in Rust. qpx supports forward, reverse, and
transparent proxy modes with HTTP/1.1, HTTP/2, HTTP/3, TLS inspection, caching,
policy enforcement, observability, PCAPNG capture, and a separate function
executor for CGI / WASM / FastCGI / SCGI workloads.

qpx is a traffic-processing edge and policy enforcement point, not an identity
or user-policy authority. It can map explicitly trusted upstream headers,
verified reverse-proxy client certificates, configured external Bearer
credentials (JWT validated through JWKS or opaque-token OAuth introspection,
with optional RFC 9449 DPoP proof verification), and explicitly configured
signed JWT assertions verified from static HMAC or public-key material into
identity context for external decisions. qid owns identity-provider and
directory authentication, sessions, token issuance, user-level policy
decisions, and identity audit. qpx retains optional local Basic authentication
and can call a provider-neutral external decision service; it does not issue or
manage tokens/sessions or make local user-identity policy decisions.

qpx uses bounded, backpressure-aware body streams for HTTP/3 request and response relay. Streaming-aware policies cover gRPC, gRPC-Web, Connect, and SSE without requiring qpx to become an application authentication authority. Buffering modules must opt in explicitly and can be rejected by route-level streaming requirements.

qpx treats `text/event-stream` as latency-sensitive streaming traffic: response buffering and compression are disabled by default, and SSE streams get dedicated idle timeout and observability.

qpx runs continuous performance regression tests. These CI results are used to detect large regressions, not to claim absolute throughput. Release-grade comparative benchmarks require dedicated hardware.

## Features

- **Forward proxy**: HTTP/HTTPS, CONNECT, rules, optional built-in auth,
  upstream proxy chaining, and FTP-over-HTTP. WebSocket uses HTTP/1.1 Upgrade,
  HTTP/2 extended CONNECT, or HTTP/3 extended CONNECT with either backend:
  the default `http3-backend-h3` (upstream `h3` 0.0.9) relays the RFC 9220
  `websocket` token through its generic extended-CONNECT relay, while
  unrecognized `:protocol` tokens are still rejected by the `h3` parser.
  Packaged `x86_64-unknown-linux-gnu` release binaries are built with
  `http3-backend-qpx` instead (see `scripts/build-qpxd-layout.sh`). HTTP/3
  CONNECT-UDP / MASQUE works with either backend; RFC 9484 CONNECT-IP with
  MTU/CIDR policy and chained relays is available only with `http3-backend-qpx`,
  which also supports Linux TUN, macOS utun, and Windows Wintun devices. Other
  targets can select it in source builds with the command below. Generic
  non-WebTransport extended-CONNECT relay is provided by both backends. Opt-in
  CONNECT-TCP is available over HTTP/2 extended CONNECT and, with
  `http3-backend-qpx`, over HTTP/3; it follows the capsule framing in
  `draft-ietf-httpbis-connect-tcp-18`.
- **Reverse proxy**: Host/SNI/path/src_ip routing, TLS termination, TLS
  passthrough, retry, health checks, header/path rewrite, canary splitting,
  mirroring, HTTP/3 termination, HTTP/3 passthrough, and `qpxf` IPC targets.
- **WebDAV / CalDAV origin**: serve filesystem-backed WebDAV collections with
  properties, locks, versions, and CalDAV from a reverse route's `webdav`
  target, backed by a named `origins.webdav` entry.
- **Transparent proxy**: Linux `SO_ORIGINAL_DST` plus metadata fallback
  routing, with optional TLS MITM inspection.
- **Policy inputs**: traffic and protocol facts, provider-neutral external
  authorization, named sets/external feeds, destination intelligence, and
  HTTP/TLS/certificate/RPC matchers. Configured trusted-header, verified
  reverse-mTLS, external Bearer verification sources (JWKS-validated JWT
  access tokens, OAuth token introspection, and optional RFC 9449 DPoP proof
  validation), and configured signed assertions (compact JWTs verified from
  static HMAC/public-key environment material with optional issuer/audience,
  required `exp`, optional `nbf`, configured clock skew, and claim mapping)
  can populate external decision identity context; qpx does not make local
  user-identity allow/deny decisions or issue tokens/sessions.
- **Streaming-aware HTTP policy**: bounded body streams, explicit buffering
  opt-in, gRPC / gRPC-Web / Connect observation, SSE low-latency defaults, and
  `qpxd explain` visibility into buffering cost.
- **HTTP modules**: built-in response compression, internal subrequests, cache
  purge endpoints, and a public in-process module API.
- **Caching**: RFC 9111 + RFC 5861 proxy cache with opt-in RFC 9875 Cache
  Groups and in-memory, disk, Redis, and HTTP object-storage backends.
- **Capture and observability**: structured logs, Prometheus metrics, optional
  OpenTelemetry, shared-memory capture export from `qpxd`, PCAPNG generation by
  `qpxr`, and client streaming by `qpxc`.
- **ACME**: HTTP-01 certificate issuance/renewal for reverse TLS termination
  when `qpxd` is built with `acme` and `tls-rustls`.

### CONNECT-TCP (draft-18)

CONNECT-TCP is disabled by default. Configure it once at the forward-edge
level with root `connect_tcp`; HTTP/2 extended CONNECT needs no HTTP/3
section. The optional `http3.connect_tcp_enabled` flag selects only the
HTTP/3 transport: absent (default) is automatic — HTTP/2 CONNECT-TCP plus
ordinary HTTP/3 on either backend, with HTTP/3 CONNECT-TCP served on
`http3-backend-qpx` builds from the shared root policy; `false` disables only
HTTP/3 CONNECT-TCP while HTTP/2 keeps serving; `true` explicitly requests
HTTP/3 CONNECT-TCP and requires `http3.enabled`, root `connect_tcp.enabled`,
and an `http3-backend-qpx` build, failing closed otherwise. The removed
`http3.connect_tcp` object form stays rejected.

```yaml
connect_tcp:
  enabled: true
  idle_timeout_secs: 120
  # Optional direct-egress CIDR restriction; empty means unrestricted by CIDR.
  allowed_destination_cidrs: []
```

The implementation tracks `DATA` (`0x08`) and `FINAL_DATA` (`0x09`)
capsules from `draft-ietf-httpbis-connect-tcp-18` over HTTP/2 extended CONNECT
and HTTP/3. The default URI template is
`/.well-known/masque/tcp/{target_host}/{target_port}/`; custom
`uri_template` values may provide another template. Built-in local
authentication uses `Authorization` and a `401` `WWW-Authenticate` challenge, as
specified for CONNECT-TCP; `Proxy-Authorization`
and `407` are not used ([draft-18, Section 3.4.2](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-connect-tcp-18#section-3.4.2)). See the [interoperability matrix](docs/interoperability-matrix.md#connect-tcp-draft-18).

## Quick Start

Prefer a prebuilt binary? Download the matching archive from the [latest GitHub
release](https://github.com/t-koba/qpx/releases/latest); the [Platform Support
table](#platform-support) maps each target to its archive name. Archives include
the `config/` samples and available companion tools; verify the `.sha256` sidecar
before use (instructions below).

Start with [`forward-minimal.yaml`](config/usecases/01-getting-started/forward-minimal.yaml).
It listens only on `127.0.0.1:18080`, defaults to blocking, and permits direct
forwarding only for clients from loopback addresses. Keep this profile bound to
loopback; do not expose it on a network interface.

Build and validate the daemon from the source tree:

```sh
cargo build --release -p qpxd
./target/release/qpxd check --config config/usecases/01-getting-started/forward-minimal.yaml
./target/release/qpxd schema --format json
./target/release/qpxd explain --config config/usecases/01-getting-started/forward-minimal.yaml
```

Native `x86_64-unknown-linux-gnu` release builds of `qpxd` target the build
machine’s glibc. With default linking and code generation, `qpxd` packs relative
relocations to reduce binary size when `getconf` reports glibc 2.36 or newer.
For older deployments, build against a compatible glibc and disable packing
with `QPXD_NO_RELR=1 cargo build --release -p qpxd`. The Linux musl release
archives are unaffected.

Run it in the foreground with:

```sh
./target/release/qpxd run --config config/usecases/01-getting-started/forward-minimal.yaml
```

The same profile is bundled in release archives. See [Platform Support](#platform-support)
for Unix and Windows extraction and invocation commands. The comprehensive
[`config/qpx.example.yaml`](config/qpx.example.yaml) remains a reference; its
reverse TLS listener needs certificate and key files, so it is not the first-run
profile. The full sample index is [`config/README.md`](config/README.md).

<details>
<summary>Build features</summary>

`qpxd` default features are `tls-rustls`, `http3-backend-h3`, `mitm`, and `acme`.

- `tls-rustls` is the default TLS backend and is required by HTTP/3, MITM, and
  ACME. Its AWS-LC provider prefers the hybrid X25519+ML-KEM-768 key-exchange
  group when a peer offers it; classical groups remain available for compatible
  fallback. This does not make certificate authentication post-quantum.
- `auth-basic` optionally enables local Basic authentication; it is disabled by
  default. qpx does not include Digest or LDAP authentication.
- `tls-native` uses `native-tls` / `tokio-native-tls`; HTTP/3 and MITM are not
  available with this backend.
- `http3-backend-h3` is the default upstream-`h3` backend for standard HTTP/3,
  classic CONNECT, CONNECT-UDP / MASQUE, and upstream HTTP/3 proxying. Its
  `h3` 0.0.9 parser recognizes registered `:protocol` tokens such as the
  RFC 9220 `websocket` token, which qpx relays through its generic
  extended-CONNECT handler without qpx-specific token validation; unrecognized
  tokens remain rejected. The standard-backend smoke test is repository-local
  and does not establish external WebSocket interoperability. Packaged
  `x86_64-unknown-linux-gnu` release binaries use `http3-backend-qpx` instead
  (built by `scripts/build-qpxd-layout.sh`).
- `http3-backend-qpx` enables the clean-room `qpx-h3` backend for advanced
  HTTP/3 use cases, including generic non-WebTransport extended-CONNECT relay
  and opt-in CONNECT-TCP draft-18 capsule framing. Its retained WebTransport
  relay is legacy draft-05 only.
  Current-draft settings, `RESET_STREAM_AT` final-size handling, and the
  required flow-control capsules are not implemented; browser interoperability
  is not established. See the
  [interoperability matrix](docs/interoperability-matrix.md#legacy-webtransport).
- Reverse HTTP/3 passthrough is backend-neutral because it is raw UDP/QUIC
  session routing inside `qpxd`.

```bash
# Clean-room HTTP/3 backend.
cargo build --release -p qpxd --no-default-features --features tls-rustls,http3-backend-qpx

# Native TLS backend.
cargo build --release -p qpxd --no-default-features --features tls-native
cargo build --release -p qpxr --no-default-features --features tls-native
cargo build --release -p qpxc --no-default-features --features tls-native

# Minimal qpxd build with no TLS backend.
cargo build --release -p qpxd --no-default-features
```

</details>

<details>
<summary>CLI surface</summary>

`qpxd` subcommands:

- `run --config <file>...`
- `check --config <file>...`
- `init <reverse-basic|forward-egress|transparent-linux|ipc-gateway|decision-service>`
- `schema --format <json|yaml>`
- `explain --config <file>... [--format <text|json>] [--edge <name>] [--route <name>]`
- `match --config <file>... --edge <name> [--src-ip <ip>] [--dst-port <port>] [--sni <name>] [--tls] [--host <name>] [--method <method>] [--path <path>]`
- `gen-ca --state-dir <dir>` when built with `tls-rustls`
- `upgrade --pid <pid>`

`run`, `check`, `explain`, and `match` accept repeated `--config` arguments.
Files are merged in order; later files override earlier scalar/object values,
while named collections append and are then checked for duplicate names.

</details>

## Configuration

qpx uses one current canonical YAML schema. Unknown keys are rejected so typos do
not silently become defaults. Use `qpxd schema` for the machine-readable schema
and `qpxd check` for deployment validation.

The schema is edge-oriented:

- `runtime`: process and protocol limits
- `telemetry`: logs, metrics, OpenTelemetry, ACME, capture exporter
- `security`: Basic auth, identity sources (trusted headers, reverse mTLS,
  external JWT/introspection Bearer verification, configured signed JWT
  assertions), TLS trust, named sets, destination intelligence, trust profiles,
  and external authorization decisions
- `http`: reusable HTTP policy, guard profiles, and module chains
- `traffic`: reusable rate-limit profiles
- `caches`: cache backend definitions
- `edges[]`: forward, reverse, and transparent entry points

Reverse routes use one typed `target`: `upstream`, `weighted`, `ipc`,
`local_response`, or `tls_passthrough`.

<details>
<summary>Important config notes</summary>

- Forward and transparent samples default to `default_action: block` except for
  loopback-only local-dev and test-fixture profiles.
- Include composition uses `include:`; included files are merged depth-first and
  the including file wins.
- Transport-aware shaping uses `rate_limit` / `rate_limit_profiles` with
  `apply_to`, `requests`, `traffic`, and `sessions`.
- Response-stage policy lives under `edges[].http.response_rules` and reverse
  route `http.response_rules`.
- `connection_filter` is a low-cost early-drop DSL on `edges[]`. It requires
  `match:` and only supports `action.type: block`.
- Streaming behavior can be tuned under `runtime`, `edges[].streaming` /
  `grpc` / `sse`, and reverse route `streaming` / `grpc` / `sse`.
- `streaming_requirement: required` rejects buffering features; `preferred`
  makes buffering an explicit opt-in.
- Exact size matching for unknown-length bodies additionally requires
  `runtime.unknown_length_exact_size: buffer`.

See [`docs/config-schema.md`](docs/config-schema.md),
[`docs/streaming-config.md`](docs/streaming-config.md), and
[`config/README.md`](config/README.md).

</details>

## Components

| Binary | Role |
|---|---|
| `qpxd` | Proxy daemon and policy runtime |
| `qpxf` | QPX-IPC function executor for CGI / WASM / FastCGI / SCGI |
| `qpxr` | Shared-memory capture reader and PCAPNG stream/server |
| `qpxc` | PCAPNG stream client and Wireshark/extcap bridge |

Detailed component guides:

- [`docs/function-executor.md`](docs/function-executor.md)
- [`docs/capture-pipeline.md`](docs/capture-pipeline.md)
- [`docs/http-modules.md`](docs/http-modules.md)
- [`docs/operations.md`](docs/operations.md)

## Platform Support

CI runs native build/test coverage on Linux, Windows, macOS Intel, and macOS
Apple Silicon, and preflights the release-target matrix for Linux musl
`x86_64` / `aarch64`, macOS `x86_64` / `aarch64`, and Windows `x86_64`.
A non-tag `workflow_dispatch` of `.github/workflows/release.yml` invokes the
same reusable `.github/workflows/release-preflight.yml` matrix as CI, without
running the full CI suite. It builds archives with the release packager, verifies
their checksums and contents, validates the bundled first-run profile with
`qpxd check`, and sends an HTTP/1 proxy request to a loopback origin on native
runners. Linux `aarch64` musl is cross-built on x86_64, then the exact staged
archive is smoke-tested on native ARM64. This establishes archive health only;
it does not run the HTTP RFC release gate, publish or attest artifacts, or make
a build eligible for release. Tag releases build each target archive once, then
run native first-run smokes against all five exact staged archives (four
target-native runners plus the existing Linux ARM64 smoke) before the single
tag-only publisher verifies the complete set, attests, and publishes.

Release binaries are published for:

| Target | Release archive | Notes |
|---|---|---|
| `x86_64-unknown-linux-musl` | `qpx-x86_64-unknown-linux-musl.tar.gz` | Static musl binary |
| `aarch64-unknown-linux-musl` | `qpx-aarch64-unknown-linux-musl.tar.gz` | Static musl binary |
| `x86_64-apple-darwin` | `qpx-x86_64-apple-darwin.tar.gz` | macOS Intel |
| `aarch64-apple-darwin` | `qpx-aarch64-apple-darwin.tar.gz` | macOS Apple Silicon |
| `x86_64-pc-windows-msvc` | `qpx-x86_64-pc-windows-msvc.zip` | Windows |

Tagged release archives include `.sha256` sidecars and GitHub build-provenance
attestations. Download the archive and matching sidecar from [GitHub
Releases](https://github.com/t-koba/qpx/releases/latest) into the same
directory, then verify the checksum before extracting:

```sh
# Linux
asset=qpx-x86_64-unknown-linux-musl.tar.gz
sha256sum --check "$asset.sha256"

# macOS
asset=qpx-aarch64-apple-darwin.tar.gz
shasum -a 256 -c "$asset.sha256"
```

On Windows PowerShell, compare the archive hash with the first field in its
`.sha256` sidecar:

```powershell
$asset = "qpx-x86_64-pc-windows-msvc.zip"
$expected = ((Get-Content "$asset.sha256" -Raw) -split '\s+')[0]
$actual = (Get-FileHash $asset -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw "SHA-256 mismatch" }
```

For tagged archives, verify the signed build-provenance attestation with the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify qpx-x86_64-unknown-linux-musl.tar.gz --repo t-koba/qpx
```

Use the archive filename for your target. This optional online check requires
the GitHub CLI to be authenticated; downloading, checking the sidecar, and using
the archive do not.

The first-run profile is bundled at
`config/usecases/01-getting-started/forward-minimal.yaml`. After extracting a
verified archive, run the matching `qpxd` binary from the archive directory.
The example below uses Linux x86_64; substitute the matching archive and
extracted directory for another target:

```sh
tar -xzf qpx-x86_64-unknown-linux-musl.tar.gz
cd qpx-x86_64-unknown-linux-musl
./qpxd check --config config/usecases/01-getting-started/forward-minimal.yaml
./qpxd run --config config/usecases/01-getting-started/forward-minimal.yaml
```

On Windows PowerShell, extract the Windows archive and invoke `qpxd.exe`:

```powershell
Expand-Archive .\qpx-x86_64-pc-windows-msvc.zip -DestinationPath .
Set-Location .\qpx-x86_64-pc-windows-msvc
.\qpxd.exe check --config .\config\usecases\01-getting-started\forward-minimal.yaml
.\qpxd.exe run --config .\config\usecases\01-getting-started\forward-minimal.yaml
```

Do not use `config/qpx.example.yaml` as a first-run config: its reverse TLS
listener defaults to certificate and key paths under `/etc/qpx/certs`, which
are not shipped in the archive. Supply the required TLS files and configure any
other referenced services before running that comprehensive reference sample.
Archives also include `README.md`, `LICENSE`, `THIRDPARTY.md`, and any
available `qpxr`, `qpxc`, and `qpxf` companion tools.

<details>
<summary>Platform-specific behavior</summary>

- Transparent original-destination recovery uses Linux `SO_ORIGINAL_DST`; on
  non-Linux it falls back to TLS SNI, HTTP `Host`, or PROXY metadata.
- Practical transparent interception requires Linux packet redirection through
  iptables/nftables or an L4 frontend.
- `tls-native` builds depend on the platform TLS stack. Linux requires OpenSSL
  development headers.
- Redis cache `redis+unix://` endpoints require Unix domain sockets; on Windows
  use `redis://` or `rediss://`.

</details>

## Tests

```bash
cargo build -p qpxd -p qpxf
./scripts/check-config-samples.sh
./scripts/e2e-config-samples.sh
./scripts/e2e-http2.sh
./scripts/e2e-local-response.sh
```

CI also gates formatting, documentation warnings, unused dependency checks,
feature-matrix clippy, RustSec audit, CodeQL, AddressSanitizer smoke tests, fuzz
smoke tests, multi-platform builds, and end-to-end reload/upgrade paths.

## Documentation

- [`config/README.md`](config/README.md): configuration sample index and usage
  guide
- [`docs/config-schema.md`](docs/config-schema.md): schema rules and validation
  workflow
- [`docs/code-structure.md`](docs/code-structure.md): source-level module index
- [`docs/operations.md`](docs/operations.md): reload, binary upgrade, runtime
  tuning, and operational safeguards
- [`docs/function-executor.md`](docs/function-executor.md): `qpxf` and QPX-IPC
  guide
- [`docs/capture-pipeline.md`](docs/capture-pipeline.md): capture exporter,
  `qpxr`, and `qpxc`
- [`docs/http-modules.md`](docs/http-modules.md): built-in and custom HTTP
  modules
- [`docs/local-response-and-routing.md`](docs/local-response-and-routing.md):
  local responses, routing, and RFC 10088 PvD publication
- [`docs/cors.md`](docs/cors.md): reverse-route CORS and preflight handling
- [`docs/browser-origin-security.md`](docs/browser-origin-security.md): Fetch Metadata, browser response policy, Reporting API, secure cookies, RFC 9440, and experimental RateLimit fields
- [`docs/enterprise-edge-scope.md`](docs/enterprise-edge-scope.md): enterprise
  cloud-edge positioning
- [`docs/http-rfc-compliance.md`](docs/http-rfc-compliance.md): comprehensive HTTP RFC compliance matrix
  notes and verification
- [`docs/interoperability-matrix.md`](docs/interoperability-matrix.md):
  protocol interoperability lanes
- [`docs/usecase-inventory.md`](docs/usecase-inventory.md): `config/usecases/`
  capability inventory
- [`docs/ci-runner-minutes.md`](docs/ci-runner-minutes.md): what each CI push
  costs in runner minutes, and how the report is produced

## License

[MIT](LICENSE)
