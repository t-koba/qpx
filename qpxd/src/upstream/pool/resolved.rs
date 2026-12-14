use super::cluster::UpstreamProxyCluster;
use super::cluster::{ManagedUpstreamEndpoint, PassiveHealthPolicy};
use crate::upstream::health::{PassiveFailureKind, SuccessRateCohort};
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
    pub(super) endpoint: Arc<ManagedUpstreamEndpoint>,
}

impl Drop for EndpointConcurrencyPermit {
    fn drop(&mut self) {
        self.endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct ResolvedUpstreamProxy {
    pub(super) key: Arc<str>,
    pub(super) endpoint: Arc<ManagedUpstreamEndpoint>,
    pub(super) trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    pub(super) passive_health: Option<PassiveHealthPolicy>,
    pub(super) success_rate_cohort: Arc<SuccessRateCohort>,
    pub(super) peers: Option<Arc<Vec<Arc<ManagedUpstreamEndpoint>>>>,
    pub(super) cluster: Option<Weak<UpstreamProxyCluster>>,
    pub(super) _permit: Option<EndpointConcurrencyPermit>,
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
            peers: None,
            cluster: None,
            _permit: None,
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

    /// Peers for the success-rate comparison, resolved at recording time.
    ///
    /// The selection-time snapshot goes stale when discovery replaces the
    /// cluster membership while an attempt is in flight; using it for the
    /// completed-cohort comparison could consume that interval's one scan
    /// with a peer set that never met `min_hosts`, leaving the current
    /// membership unable to rescan. Prefer the cluster's current membership
    /// when it still contains this endpoint, and keep the snapshot only as
    /// a fallback for an endpoint that has since left the cluster.
    pub(super) fn record_peers(&self) -> Option<Arc<Vec<Arc<ManagedUpstreamEndpoint>>>> {
        if let Some(cluster) = self.cluster.as_ref().and_then(Weak::upgrade) {
            let current = cluster.endpoints.load_full();
            if current.iter().any(|peer| Arc::ptr_eq(peer, &self.endpoint)) {
                return Some(current);
            }
        }
        self.peers.clone()
    }

    /// Outcome peers, resolved only when a success-rate comparison can
    /// use them. Without a configured success-rate policy the owners
    /// build no comparison closure, so skip the membership scan entirely
    /// and keep the ordinary recording path O(1).
    pub(super) fn record_peers_for_outcome(
        &self,
    ) -> Option<Arc<Vec<Arc<ManagedUpstreamEndpoint>>>> {
        self.passive_health.as_ref()?.success_rate.as_ref()?;
        self.record_peers()
    }

    pub(crate) fn mark_success(&self) {
        if self.passive_health.is_some() {
            let peers = self.record_peers_for_outcome();
            self.endpoint.mark_passive_success_with_cohort(
                self.passive_health.as_ref(),
                peers.as_deref().map(Vec::as_slice),
                Some(&self.success_rate_cohort),
            );
        }
    }

    pub(crate) fn mark_http_response(&self, status: StatusCode, elapsed: Duration) {
        let peers = self.record_peers_for_outcome();
        if status.is_server_error() {
            self.endpoint.mark_passive_failure_with_cohort(
                self.passive_health.as_ref(),
                PassiveFailureKind::Http5xx,
                peers.as_deref().map(Vec::as_slice),
                Some(&self.success_rate_cohort),
            );
            return;
        }
        self.endpoint.mark_passive_success_with_cohort(
            self.passive_health.as_ref(),
            peers.as_deref().map(Vec::as_slice),
            Some(&self.success_rate_cohort),
        );
        self.endpoint
            .mark_passive_latency(self.passive_health.as_ref(), elapsed);
    }

    pub(crate) fn mark_timeout(&self) {
        let peers = self.record_peers_for_outcome();
        self.endpoint.mark_passive_failure_with_cohort(
            self.passive_health.as_ref(),
            PassiveFailureKind::Timeout,
            peers.as_deref().map(Vec::as_slice),
            Some(&self.success_rate_cohort),
        );
    }

    pub(crate) fn mark_connect_error(&self) {
        let peers = self.record_peers_for_outcome();
        self.endpoint.mark_passive_failure_with_cohort(
            self.passive_health.as_ref(),
            PassiveFailureKind::ConnectError,
            peers.as_deref().map(Vec::as_slice),
            Some(&self.success_rate_cohort),
        );
    }

    pub(crate) fn mark_reset(&self) {
        let peers = self.record_peers_for_outcome();
        self.endpoint.mark_passive_failure_with_cohort(
            self.passive_health.as_ref(),
            PassiveFailureKind::Reset,
            peers.as_deref().map(Vec::as_slice),
            Some(&self.success_rate_cohort),
        );
    }
}

pub(crate) fn build_named_upstream_proxies(
    upstreams: &[UpstreamConfig],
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
        clusters.insert(cfg.name.clone(), UpstreamProxyCluster::from_config(cfg)?);
    }
    Ok(clusters)
}
