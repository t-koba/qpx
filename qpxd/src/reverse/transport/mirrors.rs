use super::ReverseConnInfo;
use super::request_template::{ReverseRequestHeadTemplate, ReverseRequestTemplate};
use crate::reverse::health::{EndpointLifecycleRuntime, HealthCheckRuntime, UpstreamEndpoint};
use crate::reverse::router::{HttpRoute, SelectedMirrorTarget};
use crate::upstream::health::PassiveFailureKind;
use crate::upstream::origin::proxy_http;
use anyhow::Error;
use http::header::TRANSFER_ENCODING;
use hyper::StatusCode;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Duration, Instant, timeout};
use tracing::warn;

const MIRROR_MAX_INFLIGHT_PER_ENDPOINT: usize = 256;
static MIRROR_PERMITS: LazyLock<Mutex<HashMap<String, Arc<Semaphore>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(in crate::reverse) fn prune_mirror_permits(active_targets: &[String]) {
    let active = active_targets.iter().collect::<HashSet<_>>();
    let mut permits = MIRROR_PERMITS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    permits.retain(|target, _| active.contains(target));
}

pub(super) fn request_seed(conn: &ReverseConnInfo, host: &str, req: &OwnerRequest<Body>) -> u64 {
    // Deterministic hashing for stable canary/mirror sampling.
    const FNV_OFFSET: u64 = 14695981039346656037;
    const FNV_PRIME: u64 = 1099511628211;

    fn feed(mut hash: u64, bytes: &[u8]) -> u64 {
        for b in bytes {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash
    }

    let mut hash = FNV_OFFSET;
    match conn.remote_addr.ip() {
        std::net::IpAddr::V4(ip) => {
            hash = feed(hash, &ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            hash = feed(hash, &ip.octets());
        }
    }
    hash = feed(hash, host.as_bytes());
    hash = feed(hash, req.method().as_str().as_bytes());
    if let Some(pq) = req.uri().path_and_query() {
        hash = feed(hash, pq.as_str().as_bytes());
    } else {
        hash = feed(hash, b"/");
    }
    hash
}

pub(super) fn record_reverse_upstream_status(
    probe: Option<crate::upstream::health::Probe>,
    upstream: &UpstreamEndpoint,
    route: &HttpRoute,
    status: StatusCode,
    started: Option<Instant>,
) {
    let policy = &route.policy;
    let peer_context = route.peer_success_rate_endpoints(upstream);
    let peers = peer_context.as_ref().map(|(peers, _)| peers.as_slice());
    let cohort = peer_context.as_ref().map(|(_, cohort)| cohort.as_ref());
    let Some(passive) = policy.passive_health.as_ref() else {
        if status.is_server_error() {
            upstream.mark_failure(&policy.health);
        } else {
            if policy.retry_attempts > 1 {
                policy.retry_budget.record_success();
            }
            upstream.mark_response_success(probe, &policy.lifecycle);
        }
        return;
    };
    if status.is_server_error() {
        upstream.mark_passive_failure_with_cohort(
            Some(passive),
            PassiveFailureKind::Http5xx,
            peers,
            cohort,
        );
        return;
    }
    if policy.retry_attempts > 1 {
        policy.retry_budget.record_success();
    }
    upstream.mark_passive_success_with_cohort(
        probe,
        &policy.lifecycle,
        Some(passive),
        peers,
        cohort,
    );
    if passive.latency_threshold.is_some()
        && let Some(started) = started
    {
        upstream.mark_passive_latency(Some(passive), started.elapsed());
    }
}

pub(super) fn record_reverse_upstream_error(
    upstream: &UpstreamEndpoint,
    route: &HttpRoute,
    err: &Error,
) {
    let policy = &route.policy;
    let peer_context = route.peer_success_rate_endpoints(upstream);
    let peers = peer_context.as_ref().map(|(peers, _)| peers.as_slice());
    let cohort = peer_context.as_ref().map(|(_, cohort)| cohort.as_ref());
    let Some(passive) = policy.passive_health.as_ref() else {
        upstream.mark_failure(&policy.health);
        return;
    };
    let err_text = err.to_string().to_ascii_lowercase();
    let kind = if err_text.contains("reset") {
        PassiveFailureKind::Reset
    } else {
        PassiveFailureKind::ConnectError
    };
    upstream.mark_passive_failure_with_cohort(Some(passive), kind, peers, cohort);
}

pub(super) fn record_reverse_upstream_timeout(upstream: &UpstreamEndpoint, route: &HttpRoute) {
    let policy = &route.policy;
    if policy.passive_health.is_some() {
        let peer_context = route.peer_success_rate_endpoints(upstream);
        let peers = peer_context.as_ref().map(|(peers, _)| peers.as_slice());
        let cohort = peer_context.as_ref().map(|(_, cohort)| cohort.as_ref());
        upstream.mark_passive_failure_with_cohort(
            policy.passive_health.as_ref(),
            PassiveFailureKind::Timeout,
            peers,
            cohort,
        );
    } else {
        upstream.mark_failure(&policy.health);
    }
}

pub(super) fn request_is_templateable(req: &OwnerRequest<Body>, max_body_bytes: usize) -> bool {
    // We only attempt to clone/mirror requests that can be safely buffered.
    if req.headers().contains_key(
        &qpx_core::http_message::OrdinaryHeaderName::try_from(TRANSFER_ENCODING)
            .expect("ordinary header"),
    ) {
        return false;
    }
    match req.headers().declared_content_length() {
        Ok(Some(length)) => usize::try_from(length).is_ok_and(|length| length <= max_body_bytes),
        // HTTP/1.1 without Content-Length/Transfer-Encoding cannot have a body.
        Ok(None) => req.version() == http::Version::HTTP_11,
        // A declaration the grammar does not have names no length, so the
        // request is not one that can be safely buffered.
        Err(_) => false,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirror dispatch threads each routing/health dimension plus the pool registry"
)]
pub(super) fn dispatch_mirrors(
    pools: Arc<crate::pool::PoolRegistry>,
    template: &ReverseRequestTemplate,
    mirror_upstreams: Vec<SelectedMirrorTarget>,
    timeout_dur: Duration,
    health_policy: HealthCheckRuntime,
    lifecycle: EndpointLifecycleRuntime,
    upstream_trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    proxy_name: &str,
) {
    if mirror_upstreams.is_empty() {
        return;
    }
    let proxy_name = proxy_name.to_string();
    let body_len = template.body_len();
    for mirror in mirror_upstreams {
        if mirror
            .max_mirror_body_bytes
            .is_some_and(|limit| body_len > limit)
        {
            continue;
        }
        let upstream = mirror.upstream;
        let req = match template.build() {
            Ok(req) => req,
            Err(err) => {
                warn!(error = ?err, "reverse mirror build failed");
                continue;
            }
        };
        let Some(inflight_guard) = upstream.try_hold_inflight(lifecycle.half_open) else {
            continue;
        };
        let Some(_mirror_permit) = try_acquire_mirror_permit(upstream.as_ref()) else {
            continue;
        };
        let upstream_for_task = upstream.clone();
        let target = upstream.origin.clone();
        let proxy_name = proxy_name.clone();
        let health_policy = health_policy.clone();
        let lifecycle = lifecycle.clone();
        let upstream_trust = upstream_trust.clone();
        let pools = pools.clone();
        tokio::spawn(async move {
            let _mirror_permit = _mirror_permit;
            let response = timeout(
                timeout_dur,
                proxy_http(
                    &pools,
                    req,
                    &target,
                    proxy_name.as_str(),
                    upstream_trust.as_deref(),
                ),
            )
            .await;
            let probe = inflight_guard.release();
            match response {
                Ok(Ok(_)) => upstream_for_task.mark_response_success(probe, &lifecycle),
                Ok(Err(_)) | Err(_) => upstream_for_task.mark_failure(&health_policy),
            }
        });
    }
}

pub(super) fn dispatch_streaming_mirrors(input: StreamingMirrorDispatch<'_>) {
    let StreamingMirrorDispatch {
        pools,
        template,
        mirror_upstreams,
        mirror_bodies,
        timeout_dur,
        health_policy,
        lifecycle,
        upstream_trust,
        proxy_name,
    } = input;
    if mirror_upstreams.is_empty() {
        return;
    }
    let proxy_name = proxy_name.to_string();
    for (mirror, body) in mirror_upstreams.into_iter().zip(mirror_bodies) {
        let req = match template.build_with_body(body) {
            Ok(req) => req,
            Err(err) => {
                warn!(error = ?err, "reverse streaming mirror build failed");
                continue;
            }
        };
        let upstream = mirror.upstream;
        let Some(inflight_guard) = upstream.try_hold_inflight(lifecycle.half_open) else {
            continue;
        };
        let Some(_mirror_permit) = try_acquire_mirror_permit(upstream.as_ref()) else {
            continue;
        };
        let upstream_for_task = upstream.clone();
        let target = upstream.origin.clone();
        let proxy_name = proxy_name.clone();
        let health_policy = health_policy.clone();
        let lifecycle = lifecycle.clone();
        let upstream_trust = upstream_trust.clone();
        let pools = pools.clone();
        tokio::spawn(async move {
            let _mirror_permit = _mirror_permit;
            let response = timeout(
                timeout_dur,
                proxy_http(
                    &pools,
                    req,
                    &target,
                    proxy_name.as_str(),
                    upstream_trust.as_deref(),
                ),
            )
            .await;
            let probe = inflight_guard.release();
            match response {
                Ok(Ok(_)) => upstream_for_task.mark_response_success(probe, &lifecycle),
                Ok(Err(_)) | Err(_) => upstream_for_task.mark_failure(&health_policy),
            }
        });
    }
}

fn try_acquire_mirror_permit(upstream: &UpstreamEndpoint) -> Option<OwnedSemaphorePermit> {
    let semaphore = {
        let mut permits = MIRROR_PERMITS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        permits
            .entry(upstream.target.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(MIRROR_MAX_INFLIGHT_PER_ENDPOINT)))
            .clone()
    };
    match semaphore.try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(err) => {
            super::metrics::mirror_dropped(upstream.target.as_str(), "inflight_limit");
            warn!(
                error = ?err,
                target = upstream.target.as_str(),
                "reverse mirror dropped because endpoint mirror concurrency is full"
            );
            None
        }
    }
}

pub(super) struct StreamingMirrorDispatch<'a> {
    pub(super) pools: Arc<crate::pool::PoolRegistry>,
    pub(super) template: ReverseRequestHeadTemplate,
    pub(super) mirror_upstreams: Vec<SelectedMirrorTarget>,
    pub(super) mirror_bodies: Vec<Body>,
    pub(super) timeout_dur: Duration,
    pub(super) health_policy: HealthCheckRuntime,
    pub(super) lifecycle: EndpointLifecycleRuntime,
    pub(super) upstream_trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    pub(super) proxy_name: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::CONTENT_LENGTH;

    fn request_with_content_length(value: &str) -> OwnerRequest<Body> {
        OwnerRequest::from_http(
            http::Request::builder()
                .method(http::Method::GET)
                .uri("http://example.test/")
                .header(CONTENT_LENGTH, value)
                .body(Body::empty())
                .expect("request"),
        )
    }

    #[test]
    fn templateable_request_reads_the_declared_length_through_the_owner() {
        // A comma list of equal members is one length, so such a request can
        // be mirrored.
        let listed = request_with_content_length("16, 16");
        assert!(request_is_templateable(&listed, 16));

        // A declared length within the threshold can be mirrored.
        let within = request_with_content_length("16");
        assert!(request_is_templateable(&within, 16));

        // A declared length beyond the threshold cannot.
        let beyond = request_with_content_length("17");
        assert!(!request_is_templateable(&beyond, 16));

        // A request without a declaration is one without a body on HTTP/1.1.
        let plain = OwnerRequest::from_http(
            http::Request::builder()
                .method(http::Method::GET)
                .uri("http://example.test/")
                .body(Body::empty())
                .expect("request"),
        );
        assert!(request_is_templateable(&plain, 16));
    }

    #[test]
    fn templateable_request_refuses_a_signed_content_length() {
        // The owner's grammar has no signed member, so the declaration names
        // no length and the request is not one that can be safely buffered.
        let signed = request_with_content_length("+16");
        assert!(!request_is_templateable(&signed, 16));
    }

    #[tokio::test]
    async fn buffered_mirror_respects_target_body_cap() {
        use crate::reverse::router::SelectedMirrorTarget;
        use bytes::Bytes;
        use std::sync::atomic::Ordering;

        let request = OwnerRequest::from_http(
            http::Request::builder()
                .method(http::Method::PUT)
                .uri("http://example.test/upload")
                .header(CONTENT_LENGTH, "4")
                .body(Body::replay(Bytes::from_static(b"body"), None))
                .expect("request"),
        );
        let template = super::super::request_template::ReverseRequestTemplate::from_request(
            request,
            16,
            Duration::from_secs(1),
        )
        .await
        .expect("template");
        let endpoint = Arc::new(UpstreamEndpoint::new("http://mirror-over-cap.test".into()));
        let mirrors = vec![SelectedMirrorTarget {
            upstream: endpoint.clone(),
            max_mirror_body_bytes: Some(3),
        }];

        dispatch_mirrors(
            Arc::new(crate::pool::PoolRegistry::new()),
            &template,
            mirrors,
            Duration::from_secs(1),
            HealthCheckRuntime::from_config(None),
            EndpointLifecycleRuntime::default(),
            None,
            "test",
        );
        assert_eq!(
            endpoint.inflight.load(Ordering::Relaxed),
            0,
            "over-cap mirror must not be scheduled"
        );
    }

    #[test]
    fn mirror_permits_saturate_per_endpoint_and_recover_after_release() {
        // Mirror permits are per endpoint target, capped at
        // MIRROR_MAX_INFLIGHT_PER_ENDPOINT concurrent holds.
        let endpoint = UpstreamEndpoint::new("http://mirror-permit-saturation.test".into());
        let mut held = Vec::with_capacity(MIRROR_MAX_INFLIGHT_PER_ENDPOINT);
        for _ in 0..MIRROR_MAX_INFLIGHT_PER_ENDPOINT {
            held.push(try_acquire_mirror_permit(&endpoint).expect("permit below saturation"));
        }
        assert!(
            try_acquire_mirror_permit(&endpoint).is_none(),
            "permit past saturation must be refused"
        );
        // Saturation is per endpoint: an unrelated target is unaffected.
        let other = UpstreamEndpoint::new("http://mirror-permit-saturation-other.test".into());
        let _other_permit =
            try_acquire_mirror_permit(&other).expect("unrelated target must have permits");
        // Releasing every hold recovers the endpoint without any prune step.
        drop(held);
        assert!(
            try_acquire_mirror_permit(&endpoint).is_some(),
            "permits must recover after release"
        );
    }

    #[tokio::test]
    async fn buffered_mirror_drops_when_endpoint_permits_saturated() {
        use crate::reverse::router::SelectedMirrorTarget;
        use bytes::Bytes;
        use std::sync::atomic::Ordering;

        // try_hold_inflight increments endpoint.inflight synchronously inside
        // dispatch_mirrors (before tokio::spawn), and the permit gate drops that
        // guard again synchronously when saturated. The single-threaded test
        // runtime cannot interleave the spawned task, so a scheduled dispatch
        // reads as inflight == 1 until the test awaits.
        let request = OwnerRequest::from_http(
            http::Request::builder()
                .method(http::Method::PUT)
                .uri("http://example.test/upload")
                .header(CONTENT_LENGTH, "4")
                .body(Body::replay(Bytes::from_static(b"body"), None))
                .expect("request"),
        );
        let template = super::super::request_template::ReverseRequestTemplate::from_request(
            request,
            16,
            Duration::from_secs(1),
        )
        .await
        .expect("template");
        let endpoint = Arc::new(UpstreamEndpoint::new(
            "http://mirror-buffered-saturated.test".into(),
        ));
        let mirrors = || {
            vec![SelectedMirrorTarget {
                upstream: endpoint.clone(),
                max_mirror_body_bytes: None,
            }]
        };
        let pools = Arc::new(crate::pool::PoolRegistry::new());

        let mut held = Vec::with_capacity(MIRROR_MAX_INFLIGHT_PER_ENDPOINT);
        for _ in 0..MIRROR_MAX_INFLIGHT_PER_ENDPOINT {
            held.push(try_acquire_mirror_permit(&endpoint).expect("permit below saturation"));
        }
        dispatch_mirrors(
            pools.clone(),
            &template,
            mirrors(),
            Duration::from_secs(1),
            HealthCheckRuntime::from_config(None),
            EndpointLifecycleRuntime::default(),
            None,
            "test",
        );
        assert_eq!(
            endpoint.inflight.load(Ordering::Relaxed),
            0,
            "saturated mirror must not be scheduled"
        );

        // Positive control: with permits available the same dispatch schedules
        // a task, which holds inflight until the fast-failing origin exchange
        // ends (unique .test target against an empty pool registry).
        drop(held);
        dispatch_mirrors(
            pools,
            &template,
            mirrors(),
            Duration::from_secs(1),
            HealthCheckRuntime::from_config(None),
            EndpointLifecycleRuntime::default(),
            None,
            "test",
        );
        assert_eq!(
            endpoint.inflight.load(Ordering::Relaxed),
            1,
            "available permit must schedule the mirror task"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while endpoint.inflight.load(Ordering::Relaxed) != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "mirror task must release inflight"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn streaming_mirror_drops_when_endpoint_permits_saturated() {
        use super::super::request_template::ReverseRequestHeadTemplate;
        use crate::reverse::router::SelectedMirrorTarget;
        use std::sync::atomic::Ordering;

        // Same synchronous inflight accounting as the buffered path: the guard
        // is held inside dispatch_streaming_mirrors and dropped again on the
        // saturated path before any task is spawned.
        let request = OwnerRequest::from_http(
            http::Request::builder()
                .method(http::Method::PUT)
                .uri("http://example.test/upload")
                .body(Body::empty())
                .expect("request"),
        );
        let (head, _) = request.into_head_and_body();
        let head_template = ReverseRequestHeadTemplate::from_head(&head);
        let endpoint = Arc::new(UpstreamEndpoint::new(
            "http://mirror-streaming-saturated.test".into(),
        ));
        let pools = Arc::new(crate::pool::PoolRegistry::new());
        let dispatch = || StreamingMirrorDispatch {
            pools: pools.clone(),
            template: head_template.clone(),
            mirror_upstreams: vec![SelectedMirrorTarget {
                upstream: endpoint.clone(),
                max_mirror_body_bytes: None,
            }],
            mirror_bodies: vec![Body::empty()],
            timeout_dur: Duration::from_secs(1),
            health_policy: HealthCheckRuntime::from_config(None),
            lifecycle: EndpointLifecycleRuntime::default(),
            upstream_trust: None,
            proxy_name: "test",
        };

        let mut held = Vec::with_capacity(MIRROR_MAX_INFLIGHT_PER_ENDPOINT);
        for _ in 0..MIRROR_MAX_INFLIGHT_PER_ENDPOINT {
            held.push(try_acquire_mirror_permit(&endpoint).expect("permit below saturation"));
        }
        dispatch_streaming_mirrors(dispatch());
        assert_eq!(
            endpoint.inflight.load(Ordering::Relaxed),
            0,
            "saturated streaming mirror must not be scheduled"
        );

        // Positive control, as in the buffered path.
        drop(held);
        dispatch_streaming_mirrors(dispatch());
        assert_eq!(
            endpoint.inflight.load(Ordering::Relaxed),
            1,
            "available permit must schedule the streaming mirror task"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while endpoint.inflight.load(Ordering::Relaxed) != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "streaming mirror task must release inflight"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn templateable_request_refuses_conflicting_content_lengths() {
        let conflicting = request_with_content_length("16, 17");
        assert!(!request_is_templateable(&conflicting, 16));
    }
}
