//! CONNECT-TCP shared ingress logic (HTTP/2 and HTTP/3).
//!
//! The implementation lives in [`crate::forward::connect::tcp`] so the HTTP/2
//! extended-CONNECT ingress reuses the same target parsing, capsule framing,
//! and FIN mapping as HTTP/3. This module re-exports that surface to preserve
//! the existing HTTP/3 import paths.

pub(crate) use crate::forward::connect::tcp::*;
