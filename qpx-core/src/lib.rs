//! Core configuration, protocol, security, and matching primitives shared by
//! the qpx workspace.
//!
//! This crate intentionally contains no proxy runtime loop. It owns stable data
//! shapes and helpers that are consumed by `qpxd`, `qpxf`, `qpxr`, and related
//! crates: canonical configuration loading, matcher compilation, redaction,
//! secure local-file handling, IPC framing, shared-memory rings, and TLS
//! material management.

#![recursion_limit = "256"]
#![warn(missing_docs)]

/// Typed browser-facing policy parsing and response application.
pub mod browser_policy;
/// Canonical configuration types, defaults, merge logic, and validation.
pub mod config;
/// The Connect RPC status code vocabulary.
pub mod connect;
/// Length-hiding constant-time byte equality.
pub mod constant_time;
/// Cross-Origin Resource Sharing policy compilation and request semantics.
pub mod cors;
/// Staggered connection attempts over resolved addresses (RFC 8305).
#[cfg(feature = "ipc-support")]
pub mod dial;
/// Demonstrating Proof-of-Possession validation primitives.
pub mod dpop;
/// Environment-variable substitution helpers for configuration loading.
pub mod envsubst;
/// Closed CGI and WASI execution metadata and final environments.
pub mod execution;
/// Shared exporter configuration and queue policy types.
pub mod exporter;
/// The HTTP token vocabulary: the RFC 9110 token grammar and the
/// comma-separated header token search.
pub mod http_content_length;
/// Opaque headers and body-generic owned HTTP messages.
pub mod http_message;
pub mod http_token;
/// IPC framing and shared metadata protocol definitions.
#[cfg(feature = "ipc-support")]
pub mod ipc;
/// Rule matcher compilation and evaluation primitives.
pub mod matchers;
/// Request prefilter helpers used to avoid evaluating impossible rule matches.
pub mod prefilter;
/// Header, query, and JSON redaction helpers shared by audit/export paths.
pub mod redaction;
/// Compiled rule-side utilities such as header mutations and observation flags.
pub mod rules;
/// Secure creation and validation of private directory chains.
pub mod secure_dir;
/// Secure file creation/opening helpers for sensitive generated material.
pub mod secure_file;
/// Shared-memory ring buffer used by capture/export paths.
#[cfg(feature = "ipc-support")]
pub mod shm_ring;

/// Shared text-pattern matching primitives; callers own normalization.
pub mod text_pattern;
/// TLS configuration, certificate, trust, and MITM CA helpers.
pub mod tls;
/// RFC 3986 URI character classes shared by the protocol codecs.
pub mod uri;
/// RFC 6570 URI template parsing, expansion, and reverse matching.
pub mod uri_template;
