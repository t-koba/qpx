//! Handler routing: compile `QpxfConfig` handlers into executors and match
//! requests by script name and host.

use crate::config::{BackendConfig, QpxfConfig, VerifiedContextMode};
use crate::executor::Executor;
use crate::executor::cgi::CgiExecutor;
use crate::executor::persistent::{FastCgiExecutor, ScgiExecutor};
#[cfg(feature = "wasm")]
use crate::executor::wasm::WasmExecutor;
use anyhow::Result;
#[cfg(not(feature = "wasm"))]
use anyhow::anyhow;
use regex::Regex;
use std::sync::Arc;

struct CompiledHandler {
    path_prefix: Option<String>,
    path_regex: Option<Regex>,
    host: Option<String>,
    executor: Arc<dyn Executor>,
    verified_context: VerifiedContextMode,
}

/// Handler router compiled from a `QpxfConfig`.
pub type Router = CompiledRuntime;

/// Executors compiled from the configured handlers, in routing order.
pub struct CompiledRuntime {
    handlers: Vec<CompiledHandler>,
}

impl CompiledRuntime {
    /// Build an executor for every configured handler, compiling path
    /// regexes. Fails when a backend cannot be constructed.
    pub fn new(config: &QpxfConfig) -> Result<Self> {
        let mut handlers = Vec::new();
        for h in &config.handlers {
            let executor: Arc<dyn Executor> = match &h.backend {
                BackendConfig::Cgi(cgi_config) => Arc::new(CgiExecutor::new(cgi_config)?),
                #[cfg(feature = "wasm")]
                BackendConfig::Wasm(wasm_config) => Arc::new(WasmExecutor::new(wasm_config)?),
                #[cfg(not(feature = "wasm"))]
                BackendConfig::Wasm(_) => {
                    return Err(anyhow!(
                        "WASM backend requires the 'wasm' feature to be enabled"
                    ));
                }
                BackendConfig::FastCgi(fastcgi_config) => {
                    Arc::new(FastCgiExecutor::new(fastcgi_config)?)
                }
                BackendConfig::Scgi(scgi_config) => Arc::new(ScgiExecutor::new(scgi_config)?),
            };

            let path_regex = h
                .r#match
                .path_regex
                .as_ref()
                .map(|p| Regex::new(p))
                .transpose()?;

            handlers.push(CompiledHandler {
                path_prefix: h.r#match.path_prefix.clone(),
                path_regex,
                host: h.r#match.host.clone(),
                executor,
                verified_context: h.verified_context,
            });
        }
        Ok(Self { handlers })
    }

    /// Route a request and return the matched executor and the matched prefix (if any).
    pub fn route(
        &self,
        script_name: &str,
        host: Option<&str>,
    ) -> Option<(Arc<dyn Executor>, Option<String>, VerifiedContextMode)> {
        for h in &self.handlers {
            if let Some(prefix) = &h.path_prefix {
                let prefix = prefix.as_str();
                let boundary_ok = script_name == prefix
                    || (script_name.starts_with(prefix)
                        && (prefix.ends_with('/')
                            || script_name.as_bytes().get(prefix.len()) == Some(&b'/')));
                if !boundary_ok {
                    continue;
                }
            }
            if let Some(regex) = &h.path_regex
                && !regex.is_match(script_name)
            {
                continue;
            }
            if let Some(expected_host) = &h.host {
                match host {
                    Some(actual) if actual.eq_ignore_ascii_case(expected_host) => {}
                    _ => continue,
                }
            }
            return Some((
                Arc::clone(&h.executor),
                h.path_prefix.clone(),
                h.verified_context,
            ));
        }
        None
    }
}
