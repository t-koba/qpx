//! `qpxf` configuration: listener and execution bounds plus handler routing
//! to CGI, WASM, FastCGI, and SCGI backends.

use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;

mod load;
mod validate;

#[cfg(test)]
mod tests;

pub use load::load_config;

/// Top-level qpxf configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QpxfConfig {
    /// Listen address — prefer Unix sockets ("unix:///var/run/qpxf.sock").
    /// TCP listeners are opt-in with `allow_insecure_tcp=true`.
    #[serde(default = "default_listen")]
    pub listen: String,

    /// Maximum concurrent request executions (CGI/WASM combined).
    #[serde(default = "default_workers")]
    pub workers: usize,

    /// Maximum concurrent client connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Maximum number of requests per connection (keep-alive cap).
    #[serde(default = "default_max_requests_per_connection")]
    pub max_requests_per_connection: usize,

    /// Allow binding to non-loopback TCP addresses without auth/TLS.
    ///
    /// qpxf provides an execution surface; exposing it to an untrusted network is unsafe.
    #[serde(default)]
    pub allow_insecure_tcp: bool,

    /// Maximum PARAMS buffer size per request (bytes). Protects against DoS.
    #[serde(default = "default_max_params_bytes")]
    pub max_params_bytes: usize,

    /// Maximum STDIN body size per request (bytes). Protects against DoS.
    #[serde(default = "default_max_stdin_bytes")]
    pub max_stdin_bytes: usize,

    /// Maximum time to wait between request records while reading PARAMS/STDIN (ms).
    #[serde(default = "default_input_idle_timeout_ms")]
    pub input_idle_timeout_ms: u64,

    /// Idle timeout for keep-alive connections with no in-flight requests (ms).
    #[serde(default = "default_conn_idle_timeout_ms")]
    pub conn_idle_timeout_ms: u64,

    /// Handler routing rules.
    #[serde(default)]
    pub handlers: Vec<HandlerConfig>,
}

/// One routing rule: requests matching `r#match` run on `backend`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerConfig {
    /// Conditions a request must satisfy for this handler to be selected.
    pub r#match: MatchConfig,
    /// How verified identity and authorization context reaches the backend.
    #[serde(default)]
    pub verified_context: VerifiedContextMode,
    /// Executor backend for matched requests.
    pub backend: BackendConfig,
}

/// How verified identity and authorization context is handed to a backend.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedContextMode {
    /// Pass no verified context to the backend.
    #[default]
    None,
    /// Render verified context as `QPX_VERIFIED_*` CGI environment variables.
    CgiEnv,
    /// Render verified context as `QPX_VERIFIED_*` WASI environment variables.
    Wasi,
}

/// Handler conditions; every present condition must match.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchConfig {
    /// Script-name path prefix, matched on a path-segment boundary.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Regular expression matched against the script name.
    #[serde(default)]
    pub path_regex: Option<String>,
    /// Expected host, compared case-insensitively.
    #[serde(default)]
    pub host: Option<String>,
}

/// Function backend a handler executes matched requests on.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum BackendConfig {
    /// Run scripts as CGI subprocesses.
    #[serde(rename = "cgi")]
    Cgi(CgiBackendConfig),
    /// Run a WASM module under WASI.
    #[serde(rename = "wasm")]
    Wasm(WasmBackendConfig),
    /// Forward requests to a persistent FastCGI backend.
    #[serde(rename = "fastcgi")]
    FastCgi(FastCgiBackendConfig),
    /// Forward requests to a persistent SCGI backend.
    #[serde(rename = "scgi")]
    Scgi(ScgiBackendConfig),
}

/// CGI subprocess backend configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgiBackendConfig {
    /// Directory containing CGI scripts; canonicalized and used for
    /// containment checks.
    pub root: PathBuf,
    /// Per-execution timeout in milliseconds.
    #[serde(default = "default_cgi_timeout_ms")]
    pub timeout_ms: u64,
    /// Host environment variable names passed through to CGI processes;
    /// reserved CGI variable names are rejected.
    #[serde(default)]
    pub env_passthrough: Vec<String>,
    /// Maximum CGI stdout size (bytes).
    #[serde(default = "default_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    /// Maximum CGI stderr size (bytes).
    #[serde(default = "default_max_stderr_bytes")]
    pub max_stderr_bytes: usize,
}

/// WASM (WASI) backend configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmBackendConfig {
    /// Path to the WASM module file.
    pub module: PathBuf,
    /// Precompile the module when the executor is built.
    #[serde(default)]
    pub precompile: bool,
    /// Optional instance pool; absent means a single instance.
    #[serde(default)]
    pub pool: Option<WasmPoolConfig>,
    /// Maximum WASM module file size accepted by the executor (bytes).
    #[serde(default = "default_wasm_max_module_bytes")]
    pub max_module_bytes: u64,
    /// Per-instance memory limit in mebibytes.
    #[serde(default = "default_wasm_max_memory_mb")]
    pub max_memory_mb: u64,
    /// Per-execution timeout in milliseconds.
    #[serde(default = "default_wasm_timeout_ms")]
    pub timeout_ms: u64,
    /// Static environment variables set for every execution; empty keys and
    /// reserved CGI variable names are rejected.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Maximum WASM stdin size accepted by the executor (bytes).
    #[serde(default = "default_max_stdin_bytes")]
    pub max_stdin_bytes: usize,
    /// Maximum WASM stdout capture size (bytes).
    #[serde(default = "default_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    /// Maximum WASM stderr capture size (bytes).
    #[serde(default = "default_max_stderr_bytes")]
    pub max_stderr_bytes: usize,
}

/// WASM instance pool configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmPoolConfig {
    /// Instances created eagerly at startup; effectively at least 1 and at
    /// most `max_instances`.
    #[serde(default)]
    pub min_idle: usize,
    /// Maximum number of concurrent WASM instances.
    #[serde(default = "default_wasm_pool_max_instances")]
    pub max_instances: usize,
    /// Precompile the module at startup, like `WasmBackendConfig::precompile`.
    #[serde(default)]
    pub prewarm: bool,
}

/// FastCGI backend configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastCgiBackendConfig {
    /// Backend address: a TCP authority or an `unix://` socket path.
    pub address: String,
    /// Per-request timeout in milliseconds.
    #[serde(default = "default_persistent_backend_timeout_ms")]
    pub timeout_ms: u64,
    /// Script-name prefixes mapped longest-first to the backend script
    /// name, splitting the remainder into path info at a segment boundary.
    #[serde(default)]
    pub script_name_prefixes: Vec<String>,
    /// Connection pool configuration.
    #[serde(default)]
    pub pool: FastCgiPoolConfig,
    /// Maximum request body forwarded to the backend (bytes).
    #[serde(default = "default_max_stdin_bytes")]
    pub max_stdin_bytes: usize,
    /// Maximum backend stdout captured per request (bytes).
    #[serde(default = "default_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    /// Maximum backend stderr captured per request (bytes).
    #[serde(default = "default_max_stderr_bytes")]
    pub max_stderr_bytes: usize,
}

/// FastCGI connection pool configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastCgiPoolConfig {
    /// Maximum concurrent backend requests.
    #[serde(default = "default_persistent_backend_max_concurrency")]
    pub max_concurrency: usize,
    /// Maximum idle backend connections kept for reuse.
    #[serde(default = "default_fastcgi_pool_max_idle")]
    pub max_idle: usize,
    /// Set the FCGI_KEEP_CONN flag and reuse idle backend connections.
    /// Disable for a fresh backend connection per request.
    #[serde(default = "default_fastcgi_pool_keep_conn")]
    pub keep_conn: bool,
}

impl Default for FastCgiPoolConfig {
    fn default() -> Self {
        Self {
            max_concurrency: default_persistent_backend_max_concurrency(),
            max_idle: default_fastcgi_pool_max_idle(),
            keep_conn: default_fastcgi_pool_keep_conn(),
        }
    }
}

/// SCGI backend configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScgiBackendConfig {
    /// Backend address: a TCP authority or an `unix://` socket path.
    pub address: String,
    /// Per-request timeout in milliseconds.
    #[serde(default = "default_persistent_backend_timeout_ms")]
    pub timeout_ms: u64,
    /// Script-name prefixes mapped longest-first to the backend script
    /// name, splitting the remainder into path info at a segment boundary.
    #[serde(default)]
    pub script_name_prefixes: Vec<String>,
    /// Maximum concurrent backend requests.
    #[serde(default = "default_persistent_backend_max_concurrency")]
    pub max_concurrency: usize,
    /// Maximum request body forwarded to the backend (bytes).
    #[serde(default = "default_max_stdin_bytes")]
    pub max_stdin_bytes: usize,
    /// Maximum backend stdout captured per request (bytes).
    #[serde(default = "default_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    /// Maximum backend stderr captured per request (bytes).
    #[serde(default = "default_max_stderr_bytes")]
    pub max_stderr_bytes: usize,
}

fn default_listen() -> String {
    #[cfg(unix)]
    {
        let path = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs_next::home_dir().map(|home| home.join(".qpxf").join("run")))
            .unwrap_or_else(|| {
                let user = std::env::var("USER").unwrap_or_else(|_| "local-user".to_string());
                std::env::temp_dir().join(format!("qpxf-{user}"))
            })
            .join("qpxf.sock");
        format!("unix://{}", path.display())
    }
    #[cfg(not(unix))]
    {
        "127.0.0.1:9000".to_string()
    }
}

fn default_workers() -> usize {
    4
}

fn default_max_connections() -> usize {
    64
}

fn default_max_requests_per_connection() -> usize {
    64
}

fn default_cgi_timeout_ms() -> u64 {
    30_000
}

fn default_wasm_max_memory_mb() -> u64 {
    128
}

fn default_wasm_max_module_bytes() -> u64 {
    134_217_728 // 128 MiB
}

fn default_wasm_timeout_ms() -> u64 {
    10_000
}

fn default_wasm_pool_max_instances() -> usize {
    1
}

fn default_persistent_backend_timeout_ms() -> u64 {
    30_000
}

fn default_persistent_backend_max_concurrency() -> usize {
    128
}

fn default_fastcgi_pool_max_idle() -> usize {
    16
}

fn default_fastcgi_pool_keep_conn() -> bool {
    true
}

fn default_max_params_bytes() -> usize {
    1_048_576 // 1 MiB
}

fn default_max_stdin_bytes() -> usize {
    33_554_432 // 32 MiB
}

fn default_input_idle_timeout_ms() -> u64 {
    30_000
}

fn default_conn_idle_timeout_ms() -> u64 {
    60_000
}

fn default_max_stdout_bytes() -> usize {
    33_554_432 // 32 MiB
}

fn default_max_stderr_bytes() -> usize {
    1_048_576 // 1 MiB
}
