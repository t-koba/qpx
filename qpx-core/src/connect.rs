//! The Connect RPC status code vocabulary.
//!
//! A Connect error carries one of the gRPC status names, and both the proxy
//! action and decision-service configurations validate against that same
//! vocabulary, so one list serves every validator.

/// Every Connect status code name, `ok` included, in numeric order.
pub const STATUS_CODE_NAMES: &[&str] = &[
    "ok",
    "canceled",
    "unknown",
    "invalid_argument",
    "deadline_exceeded",
    "not_found",
    "already_exists",
    "permission_denied",
    "resource_exhausted",
    "failed_precondition",
    "aborted",
    "out_of_range",
    "unimplemented",
    "internal",
    "unavailable",
    "data_loss",
    "unauthenticated",
];
