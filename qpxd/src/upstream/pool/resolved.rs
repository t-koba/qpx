use super::cluster::UpstreamProxyCluster;
use super::cluster::{ManagedUpstreamEndpoint, PassiveHealthPolicy};
use crate::runtime::now_millis;
use crate::upstream::health::{EjectionReason, PassiveFailureKind, Probe, SuccessRateCohort};
use crate::upstream::http1::{UpstreamProxyEndpoint, parse_upstream_proxy_endpoint};
use anyhow::Result;
use hyper::StatusCode;
use qpx_core::config::UpstreamConfig;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use tokio::time::Duration;
use url::Url;

pub(super) struct EndpointConcurrencyPermit {
    pub(super) probe: Option<Probe>,
    pub(super) endpoint: Arc<ManagedUpstreamEndpoint>,
}

impl Drop for EndpointConcurrencyPermit {
    fn drop(&mut self) {
        self.endpoint.recovery.release(self.probe);
        self.endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct ResolvedUpstreamProxy {
    pub(super) key: Arc<str>,
    pub(super) endpoint: Arc<ManagedUpstreamEndpoint>,
    pub(super) trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    pub(super) passive_health: Option<PassiveHealthPolicy>,
    pub(super) success_rate_cohort: Arc<SuccessRateCohort>,
    pub(super) cluster: Option<Weak<UpstreamProxyCluster>>,
    pub(super) permit: Option<EndpointConcurrencyPermit>,
}

impl ResolvedUpstreamProxy {
    pub(crate) fn direct(raw: &str) -> Result<Self> {
        Ok(Self {
            key: Arc::<str>::from(raw),
            endpoint: Arc::new(ManagedUpstreamEndpoint::new(parse_upstream_proxy_endpoint(
                raw,
            )?)),
            trust: None,
            passive_health: None,
            success_rate_cohort: Arc::new(SuccessRateCohort::new()),
            cluster: None,
            permit: None,
        })
    }

    pub(crate) fn key(&self) -> &str {
        self.key.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn label(&self) -> &str {
        self.key.as_ref()
    }

    pub(crate) fn endpoint(&self) -> &UpstreamProxyEndpoint {
        &self.endpoint.endpoint
    }

    pub(crate) fn trust(&self) -> Option<&CompiledUpstreamTlsTrust> {
        self.trust.as_deref()
    }

    /// Comparison closure for the completed cohort, resolved only inside the
    /// boundary closure from the cluster's current membership.
    ///
    /// Returns `None` without touching cluster membership when no
    /// peer-relative scan is configured, keeping ordinary recording O(1).
    /// The returned closure declines (`None`) when the cluster is gone or
    /// this endpoint has left the current set, so a removed endpoint's
    /// late outcome never consumes the live cluster's one scan. Otherwise
    /// it picks the completed interval from group state — the maximum
    /// sampled start in `[cursor, completed_start]` across current peers,
    /// falling back to `completed_start` — snapshots that interval, ejects
    /// healthy outliers, and returns it for the exact-once cursor.
    pub(super) fn success_rate_compare(
        &self,
    ) -> Option<impl FnOnce(u64, u64) -> Option<(u64, ())>> {
        let policy = self.passive_health.clone()?;
        let success_rate = policy.success_rate?;
        let weak = self.cluster.clone()?;
        let own = self.endpoint.clone();
        Some(
            move |completed_start: u64, cursor: u64| -> Option<(u64, ())> {
                let cluster = weak.upgrade()?;
                let current = cluster.endpoints.load_full();
                if !current.iter().any(|peer| Arc::ptr_eq(peer, &own)) {
                    return None;
                }
                let mut scan_start = completed_start;
                let mut best: Option<u64> = None;
                for peer in current.iter() {
                    if let Some(sampled) = peer.latest_sampled_start(cursor, completed_start) {
                        best = Some(best.map_or(sampled, |current| current.max(sampled)));
                    }
                }
                if let Some(candidate) = best {
                    scan_start = candidate;
                }
                let counters: Vec<(u32, u32)> = current
                    .iter()
                    .map(|peer| peer.completed_success_snapshot(&policy, scan_start))
                    .collect();
                for index in success_rate.outliers(&counters) {
                    let endpoint = &current[index];
                    if endpoint.is_healthy(now_millis()) {
                        endpoint.eject(policy.max_ejection, EjectionReason::SuccessRate);
                    }
                }
                Some((scan_start, ()))
            },
        )
    }

    pub(crate) fn mark_success(&self) {
        if self.passive_health.is_some() {
            self.endpoint.mark_passive_success_with_cohort(
                self.permit.as_ref().and_then(|p| p.probe),
                self.passive_health.as_ref(),
                self.success_rate_compare(),
                Some(&self.success_rate_cohort),
            );
        }
    }

    pub(crate) fn mark_http_response(&self, status: StatusCode, elapsed: Duration) {
        if status.is_server_error() {
            self.endpoint.mark_passive_failure_with_cohort(
                self.passive_health.as_ref(),
                PassiveFailureKind::Http5xx,
                self.success_rate_compare(),
                Some(&self.success_rate_cohort),
            );
            return;
        }
        self.endpoint.mark_passive_success_with_cohort(
            self.permit.as_ref().and_then(|p| p.probe),
            self.passive_health.as_ref(),
            self.success_rate_compare(),
            Some(&self.success_rate_cohort),
        );
        self.endpoint
            .mark_passive_latency(self.passive_health.as_ref(), elapsed);
    }

    pub(crate) fn mark_timeout(&self) {
        self.endpoint.mark_passive_failure_with_cohort(
            self.passive_health.as_ref(),
            PassiveFailureKind::Timeout,
            self.success_rate_compare(),
            Some(&self.success_rate_cohort),
        );
    }

    pub(crate) fn mark_connect_error(&self) {
        self.endpoint.mark_passive_failure_with_cohort(
            self.passive_health.as_ref(),
            PassiveFailureKind::ConnectError,
            self.success_rate_compare(),
            Some(&self.success_rate_cohort),
        );
    }

    pub(crate) fn mark_reset(&self) {
        self.endpoint.mark_passive_failure_with_cohort(
            self.passive_health.as_ref(),
            PassiveFailureKind::Reset,
            self.success_rate_compare(),
            Some(&self.success_rate_cohort),
        );
    }

    #[cfg(test)]
    pub(super) fn mark_success_at(&self, now_ms: u64) {
        if self.passive_health.is_some() {
            self.endpoint.mark_passive_success_at_with_cohort(
                self.permit.as_ref().and_then(|p| p.probe),
                self.passive_health.as_ref(),
                self.success_rate_compare(),
                Some(&self.success_rate_cohort),
                now_ms,
            );
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn mark_http_response_at(&self, status: StatusCode, elapsed: Duration, now_ms: u64) {
        if status.is_server_error() {
            self.endpoint.mark_passive_failure_at_with_cohort(
                self.passive_health.as_ref(),
                PassiveFailureKind::Http5xx,
                self.success_rate_compare(),
                Some(&self.success_rate_cohort),
                now_ms,
            );
            return;
        }
        self.endpoint.mark_passive_success_at_with_cohort(
            self.permit.as_ref().and_then(|p| p.probe),
            self.passive_health.as_ref(),
            self.success_rate_compare(),
            Some(&self.success_rate_cohort),
            now_ms,
        );
        self.endpoint
            .mark_passive_latency(self.passive_health.as_ref(), elapsed);
    }
}

pub(crate) fn build_named_upstream_proxies(
    upstreams: &[UpstreamConfig],
    nameserver_ttl: Duration,
    query_timeout: Duration,
    ttl_fallback: Duration,
) -> Result<HashMap<String, Arc<UpstreamProxyCluster>>> {
    let mut clusters = HashMap::new();
    for cfg in upstreams {
        let scheme = Url::parse(cfg.url.as_str())
            .ok()
            .map(|url| url.scheme().to_ascii_lowercase())
            .unwrap_or_default();
        if scheme != "http" && scheme != "https" {
            continue;
        }
        clusters.insert(
            cfg.name.clone(),
            UpstreamProxyCluster::from_config(cfg, nameserver_ttl, query_timeout, ttl_fallback)?,
        );
    }
    Ok(clusters)
}
