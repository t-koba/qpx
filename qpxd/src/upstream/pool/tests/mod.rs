use super::cluster::{
    DiscoveryStaleHold, ManagedUpstreamEndpoint, PassiveHealthPolicy, UpstreamProxyCluster,
};
use super::sender_pool::UpstreamProxyPool;
use super::sender_pool::upstream_proxy_pool_key;
use crate::runtime::now_millis;
use crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES;
use crate::upstream::health::{PassiveFailureKind, SuccessRateCohort};
use crate::upstream::http1::parse_upstream_proxy_endpoint;
use arc_swap::ArcSwap;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::time::Duration;

#[cfg(test)]
mod health;

#[cfg(test)]
mod scheduler;

#[cfg(test)]
mod selection;

fn policy() -> PassiveHealthPolicy {
    PassiveHealthPolicy {
        half_open: Default::default(),
        consecutive_5xx: 1,
        consecutive_timeouts: 1,
        consecutive_connect_errors: 1,
        consecutive_resets: 1,
        max_ejection: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    }
}

/// Group-state comparison for endpoint-level tests: picks the completed
/// interval from group state and ejects healthy outliers, mirroring the
/// production `ResolvedUpstreamProxy::success_rate_compare` closure.
fn group_compare<'a>(
    peers: &'a [Arc<ManagedUpstreamEndpoint>],
    policy: &'a PassiveHealthPolicy,
) -> impl FnOnce(u64, u64) -> Option<(u64, ())> + 'a {
    move |completed_start: u64, cursor: u64| {
        let mut scan_start = completed_start;
        let mut best: Option<u64> = None;
        for peer in peers.iter() {
            if let Some(sampled) = peer.latest_sampled_start(cursor, completed_start) {
                best = Some(best.map_or(sampled, |current| current.max(sampled)));
            }
        }
        if let Some(candidate) = best {
            scan_start = candidate;
        }
        let success_rate = policy.success_rate.expect("success policy");
        let counters: Vec<(u32, u32)> = peers
            .iter()
            .map(|peer| peer.completed_success_snapshot(policy, scan_start))
            .collect();
        for index in success_rate.outliers(&counters) {
            let endpoint = &peers[index];
            if endpoint.is_healthy(now_millis()) {
                endpoint.eject(
                    policy.max_ejection,
                    crate::upstream::health::EjectionReason::SuccessRate,
                );
            }
        }
        Some((scan_start, ()))
    }
}

// ---- Forward discovery scheduler scenarios (through run_discovery_loop) ----

type SchedOutcome = anyhow::Result<(Vec<crate::upstream::http1::UpstreamProxyEndpoint>, Duration)>;

enum SchedStub {
    Ready(SchedOutcome),
    Delayed(u64, SchedOutcome),
    Hang,
}

fn discovery_sched_cluster(
    interval_ms: u64,
    stale_hold_ms: u64,
    refresh_timeout_ms: u64,
) -> (
    Arc<UpstreamProxyCluster>,
    qpx_core::config::UpstreamDiscoveryConfig,
) {
    let cfg = qpx_core::config::UpstreamConfig {
        name: "discovery-sched".to_string(),
        url: "http://127.0.0.1:3128".to_string(),
        tls_trust_profile: None,
        tls_trust: None,
        discovery: Some(qpx_core::config::UpstreamDiscoveryConfig {
            kind: Default::default(),
            nameservers: None,
            name: None,
            port: None,
            interval_ms,
            min_ttl_ms: 1_000,
            max_ttl_ms: 300_000,
            stale_hold_ms,
            refresh_timeout_ms,
        }),
        resilience: None,
    };
    let config = cfg.discovery.clone().expect("discovery config");
    let cluster = UpstreamProxyCluster::from_config(
        &cfg,
        crate::upstream::origin::nameserver_cache_ttl(&Default::default()),
        crate::upstream::origin::dns_query_timeout(&Default::default()),
        crate::upstream::origin::dns_ttl_fallback(&Default::default()),
    )
    .expect("cluster");
    (cluster, config)
}

fn sched_endpoint(url: &str) -> crate::upstream::http1::UpstreamProxyEndpoint {
    parse_upstream_proxy_endpoint(url).expect("endpoint")
}

fn sched_authorities(cluster: &Arc<UpstreamProxyCluster>) -> Vec<String> {
    cluster
        .endpoints
        .load_full()
        .iter()
        .map(|managed| managed.endpoint.authority.clone())
        .collect()
}

async fn sched_pump() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

async fn sched_advance(clock_ms: &Arc<AtomicU64>, ms: u64) {
    clock_ms.fetch_add(ms, Ordering::Relaxed);
    tokio::time::advance(Duration::from_millis(ms)).await;
    sched_pump().await;
}

fn sched_script(stubs: Vec<SchedStub>) -> Arc<Mutex<VecDeque<SchedStub>>> {
    Arc::new(Mutex::new(VecDeque::from(stubs)))
}

fn sched_refresh(
    script: Arc<Mutex<VecDeque<SchedStub>>>,
) -> impl FnMut() -> Pin<Box<dyn Future<Output = SchedOutcome> + Send>> + Send + 'static {
    move || {
        let next =
            script.lock().expect("script lock").pop_front().expect(
                "scripted refresh exhausted: advance/pump drove more attempts than stubbed",
            );
        match next {
            SchedStub::Ready(outcome) => Box::pin(async move { outcome })
                as Pin<Box<dyn Future<Output = SchedOutcome> + Send>>,
            SchedStub::Delayed(ms, outcome) => Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                outcome
            })
                as Pin<Box<dyn Future<Output = SchedOutcome> + Send>>,
            SchedStub::Hang => {
                Box::pin(async move { std::future::pending::<SchedOutcome>().await })
                    as Pin<Box<dyn Future<Output = SchedOutcome> + Send>>
            }
        }
    }
}

fn sched_now(clock_ms: Arc<AtomicU64>) -> impl Fn() -> u64 + Send + Sync + 'static {
    move || clock_ms.load(Ordering::Relaxed)
}
