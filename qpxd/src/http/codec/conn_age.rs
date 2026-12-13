//! Opt-in downstream connection age cap (`runtime.max_connection_duration_ms`).
//!
//! Unlike idle timeouts (which close quiet connections) and per-stream or
//! per-route duration caps, this bounds the total age of a downstream TCP
//! connection. Enforcement happens only at HTTP request boundaries: a request
//! that is already in flight always runs to completion, and an idle connection
//! still expires through the regular header-read idle timeout first. When the
//! cap is unset (`None`) the limit is inert and costs a single `Option` check
//! per request boundary; no clock reads or timers are armed.

/// Maximum downstream connection age measured from TCP accept.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectionAgeLimit {
    /// When the downstream TCP connection was accepted.
    pub started: std::time::Instant,
    /// Total connection lifetime after which no new request is processed.
    pub max_duration: std::time::Duration,
}

impl ConnectionAgeLimit {
    /// True once the connection has lived at least `max_duration`.
    pub(crate) fn expired(&self) -> bool {
        self.started.elapsed() >= self.max_duration
    }

    /// Time left before expiry; zero once the cap has passed.
    pub(crate) fn remaining(&self) -> std::time::Duration {
        self.max_duration.saturating_sub(self.started.elapsed())
    }
}
