//! Function-executor daemon library for `qpxd` IPC targets.
//!
//! `qpxf` receives execution requests from `qpxd` over its IPC protocol and
//! runs them on the CGI, FastCGI, SCGI, or WASM backend its handler routing
//! selects. `qpxd` owns proxying and policy; `qpxf` only executes the
//! function backend a request was routed to.

#![warn(missing_docs)]

pub mod config;
pub mod executor;
mod ipc_request;
pub(crate) mod metrics;

pub mod router;
pub mod server;
