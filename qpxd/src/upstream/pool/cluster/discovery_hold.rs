use super::*;

/// Forward discovery stale-hold state: the hold arms only after a failed or
/// empty refresh, so `None` before the first valid answer (seed endpoints are
/// then retained indefinitely). Only an armed deadline (`Some`) can expire; an
/// unarmed (`None`) deadline never expires, so waiting for the next scheduled
/// refresh or a refresh still in flight does not by itself withdraw endpoints.
pub(crate) struct DiscoveryStaleHold {
    pub(super) last_valid_ms: Option<u64>,
    pub(super) stale_deadline_ms: Option<u64>,
    pub(super) withdrawn: bool,
}

impl DiscoveryStaleHold {
    pub(crate) fn new() -> Self {
        Self {
            last_valid_ms: None,
            stale_deadline_ms: None,
            withdrawn: false,
        }
    }

    pub(crate) fn on_valid(&mut self, now_ms: u64) {
        self.last_valid_ms = Some(now_ms);
        self.stale_deadline_ms = None;
        self.withdrawn = false;
    }

    pub(crate) fn on_failure(&mut self, now_ms: u64, stale_hold_ms: u64) -> bool {
        if self.withdrawn {
            return false;
        }
        self.stale_deadline_ms = self
            .last_valid_ms
            .map(|last| last.saturating_add(stale_hold_ms));
        if self
            .stale_deadline_ms
            .map(|deadline| now_ms >= deadline)
            .unwrap_or(false)
        {
            self.withdrawn = true;
            self.stale_deadline_ms = None;
            return true;
        }
        false
    }

    pub(crate) fn withdraw_if_expired(&mut self, now_ms: u64) -> bool {
        if !self.withdrawn
            && self.stale_deadline_ms.is_some()
            && self
                .stale_deadline_ms
                .map(|deadline| now_ms >= deadline)
                .unwrap_or(false)
        {
            self.withdrawn = true;
            self.stale_deadline_ms = None;
            return true;
        }
        false
    }

    pub(crate) fn remaining_ms(&self, now_ms: u64) -> Option<u64> {
        self.stale_deadline_ms
            .map(|deadline| deadline.saturating_sub(now_ms))
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.withdrawn
    }

    /// Whether any valid nonempty answer has been recorded. A hold that never
    /// saw one is unarmed: failures before the first valid answer must retain
    /// seed endpoints instead of withdrawing.
    pub(crate) fn has_valid(&self) -> bool {
        self.last_valid_ms.is_some()
    }

    #[cfg(test)]
    pub(crate) fn deadline_ms(&self) -> Option<u64> {
        self.stale_deadline_ms
    }

    #[cfg(test)]
    pub(crate) fn last_valid_ms(&self) -> Option<u64> {
        self.last_valid_ms
    }

    pub(crate) fn delay(&self, normal: Duration, now_ms: u64, stale_hold_ms: u64) -> Duration {
        if self.withdrawn {
            return normal;
        }
        match self.remaining_ms(now_ms) {
            // Expired positive hold: wake immediately so the loop-top check
            // withdraws now instead of sleeping a full refresh interval.
            Some(0) if stale_hold_ms > 0 => Duration::ZERO,
            // Zero hold: keep the normal cadence (withdrawal is handled by the
            // outcome checks, wake-time check, and in-flight race) rather than
            // hot-looping refreshes.
            Some(0) | None => normal,
            Some(remaining) => normal.min(Duration::from_millis(remaining)),
        }
    }
}

pub(super) async fn refresh_dynamic_endpoints(
    discovery: &DynamicDiscovery,
) -> Result<(Vec<UpstreamProxyEndpoint>, Duration)> {
    let (origins, delay) = discover_origin_endpoints(
        &discovery.seed.cache_key(),
        &discovery.config,
        discovery.nameserver_ttl,
        discovery.query_timeout,
        discovery.ttl_fallback,
        false,
    )
    .await?;
    let endpoints = origins
        .iter()
        .map(|origin| discovery.seed.discovered(origin))
        .collect::<Result<Vec<_>>>()?;
    Ok((endpoints, delay))
}

#[derive(Debug, Clone)]
pub(crate) struct DynamicDiscovery {
    pub(super) nameserver_ttl: Duration,
    pub(super) query_timeout: Duration,
    pub(super) ttl_fallback: Duration,
    pub(super) seed: UpstreamProxyEndpoint,
    pub(super) config: qpx_core::config::UpstreamDiscoveryConfig,
}
