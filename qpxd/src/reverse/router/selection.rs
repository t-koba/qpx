use super::{LoadBalanceStrategy, RoutePolicy};
use qpx_core::http_message::Request as OwnerRequest;
use qpx_http::body::Body;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::reverse::health::{EndpointLifecycleRuntime, UpstreamEndpoint, now_millis};

pub(super) fn select_upstream_inner(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    rr_counter: &AtomicUsize,
    request_seed: u64,
    sticky_seed: u64,
) -> Option<Arc<UpstreamEndpoint>> {
    select_upstream_inner_at(
        upstreams,
        policy,
        rr_counter,
        request_seed,
        sticky_seed,
        now_millis(),
    )
}

pub(super) fn select_upstream_inner_at(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    rr_counter: &AtomicUsize,
    request_seed: u64,
    sticky_seed: u64,
    now_ms: u64,
) -> Option<Arc<UpstreamEndpoint>> {
    if upstreams.is_empty() {
        return None;
    }
    if upstreams.len() == 1 {
        let endpoint = &upstreams[0];
        if !endpoint.has_time_dependent_admission_state() {
            return policy
                .max_upstream_concurrency
                .is_none_or(|max| endpoint.inflight.load(Ordering::Relaxed) < max)
                .then(|| endpoint.clone());
        }
        let gate_seed = request_seed ^ sticky_seed;
        return classify_endpoint(endpoint, policy, now_ms, gate_seed)
            .is_some()
            .then(|| endpoint.clone());
    }
    let gate_seed = request_seed ^ sticky_seed;
    if matches!(policy.lb, LoadBalanceStrategy::RoundRobin) && policy.lifecycle.slow_start.is_some()
    {
        return slow_start_round_robin(upstreams, policy, rr_counter, now_ms);
    }
    let counts = count_candidates(upstreams, policy, now_ms, gate_seed);
    if counts.eligible == 0 {
        return None;
    }
    let scope = selection_scope(counts);
    let effective_len = scope_len(counts, scope);

    let candidates = upstreams.iter().filter(|endpoint| {
        classify_endpoint(endpoint, policy, now_ms, gate_seed)
            .is_some_and(|class| candidate_in_scope(class, scope))
    });
    const FNV_OFFSET: u64 = 14695981039346656037;
    const FNV_PRIME: u64 = 1099511628211;
    let rendezvous = |seed: u64| -> Option<Arc<UpstreamEndpoint>> {
        let mut best = None;
        for endpoint in candidates.clone() {
            let mut hash = seed ^ FNV_OFFSET;
            for b in endpoint.target.as_bytes() {
                hash ^= *b as u64;
                hash = hash.wrapping_mul(FNV_PRIME);
            }
            match best {
                Some((_, score)) if score >= hash => {}
                _ => {
                    best = Some((endpoint.clone(), hash));
                }
            }
        }
        best.map(|(u, _)| u)
    };

    // A missing candidate means admission changed between the count scan
    // and the selection scan (health, drain, and inflight are read live, so
    // concurrent requests and probes can flip them in between). Return None
    // so the caller takes the no-upstream path: falling back to upstreams[0]
    // here could send traffic to an endpoint rejected in both scans.
    match policy.lb {
        LoadBalanceStrategy::RoundRobin => {
            let idx = rr_counter.fetch_add(1, Ordering::Relaxed) % effective_len;
            nth_candidate(upstreams, policy, now_ms, gate_seed, scope, counts, idx)
        }
        LoadBalanceStrategy::Random => {
            let idx = (request_seed as usize) % effective_len;
            nth_candidate(upstreams, policy, now_ms, gate_seed, scope, counts, idx)
        }
        LoadBalanceStrategy::LeastConnections => candidates
            .min_by_key(|endpoint| endpoint.inflight.load(Ordering::Relaxed))
            .cloned(),
        LoadBalanceStrategy::PowerOfTwo => power_of_two(candidates, effective_len, uniform_rank),
        LoadBalanceStrategy::ConsistentHash => rendezvous(request_seed),
        LoadBalanceStrategy::Sticky => rendezvous(sticky_seed),
    }
}

fn slow_start_round_robin(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    counter: &AtomicUsize,
    now_ms: u64,
) -> Option<Arc<UpstreamEndpoint>> {
    use EndpointLifecycleState::*;
    let mut candidates = upstreams.iter().filter_map(|endpoint| {
        eligible_state(endpoint, policy, now_ms).map(|state| (endpoint, state))
    });
    let (mut ready, mut ramping, mut warming) = (0, 0, 0);
    let mut total = 0.0;
    for (_, state) in candidates.clone() {
        match state {
            Ready => ready += 1,
            Ramping(_) => ramping += 1,
            Warming => warming += 1,
        }
        total += state.weight();
    }
    if ready + ramping + warming == 0 {
        return None;
    }
    let ticket = counter.fetch_add(1, Ordering::Relaxed);
    if ramping == 0 || total == 0.0 {
        // Ordinary rotation, including pools entirely at zero progress or warming.
        let len = if ready + ramping > 0 {
            ready + ramping
        } else {
            warming
        };
        return candidates
            .filter(|(_, state)| match state {
                Ready => ready > 0,
                Ramping(_) => ramping > 0,
                Warming => ready + ramping == 0,
            })
            .nth(ticket % len)
            .map(|(endpoint, _)| endpoint.clone());
    }
    // A golden-ratio step spreads consecutive tickets over [0, total) even
    // for identical request keys. Keep 53 bits for an exact f64 fraction.
    let bits = (ticket as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 11;
    let target = bits as f64 / (1u64 << 53) as f64 * total;
    let mut cumulative = 0.0;
    candidates.find_map(|(endpoint, state)| {
        cumulative += state.weight();
        (target < cumulative).then(|| endpoint.clone())
    })
}

fn uniform_rank(bound: usize) -> Option<usize> {
    if bound == 1 {
        return Some(0);
    }
    use ring::rand::{SecureRandom, SystemRandom};
    // Reject the incomplete residue cycle so every rank is equally likely.
    let threshold = bound.wrapping_neg() % bound;
    let rng = SystemRandom::new();
    loop {
        let mut bytes = [0; size_of::<usize>()];
        rng.fill(&mut bytes).ok()?;
        let value = usize::from_ne_bytes(bytes);
        if value >= threshold {
            return Some(value % bound);
        }
    }
}

pub(super) fn power_of_two<'a>(
    mut candidates: impl Iterator<Item = &'a Arc<UpstreamEndpoint>>,
    len: usize,
    mut draw: impl FnMut(usize) -> Option<usize>,
) -> Option<Arc<UpstreamEndpoint>> {
    match len {
        0 => return None,
        1 => return candidates.next().cloned(),
        _ => {}
    }
    let first = draw(len)?;
    // Map a uniform draw over the remaining ranks past the hole at first.
    let other = draw(len - 1)?;
    let second = other + usize::from(other >= first);
    let low = candidates.nth(first.min(second))?;
    let high = candidates.nth(first.abs_diff(second) - 1)?;
    let (a, b) = if first < second {
        (low, high)
    } else {
        (high, low)
    };
    Some(
        if a.inflight.load(Ordering::Relaxed) <= b.inflight.load(Ordering::Relaxed) {
            a.clone()
        } else {
            b.clone()
        },
    )
}

#[derive(Clone, Copy, Debug)]
pub(super) struct EndpointSelectionCounts {
    eligible: usize,
    ready: usize,
    admitted_ramping: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EndpointCandidateClass {
    Ready,
    AdmittedRamping,
    EligibleOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndpointSelectionScope {
    Eligible,
    AdmittedOnly,
    ReadyThenAdmitted,
}

pub(super) fn count_candidates(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    now_ms: u64,
    gate_seed: u64,
) -> EndpointSelectionCounts {
    let mut counts = EndpointSelectionCounts {
        eligible: 0,
        ready: 0,
        admitted_ramping: 0,
    };
    for endpoint in upstreams {
        let Some(class) = classify_endpoint(endpoint, policy, now_ms, gate_seed) else {
            continue;
        };
        counts.eligible += 1;
        match class {
            EndpointCandidateClass::Ready => counts.ready += 1,
            EndpointCandidateClass::AdmittedRamping => counts.admitted_ramping += 1,
            EndpointCandidateClass::EligibleOnly => {}
        }
    }
    counts
}

fn classify_endpoint(
    endpoint: &UpstreamEndpoint,
    policy: &RoutePolicy,
    now_ms: u64,
    gate_seed: u64,
) -> Option<EndpointCandidateClass> {
    let state = eligible_state(endpoint, policy, now_ms)?;
    Some(match state {
        EndpointLifecycleState::Ready => EndpointCandidateClass::Ready,
        EndpointLifecycleState::Ramping(progress) => {
            if slow_start_admits(endpoint, gate_seed, progress) {
                EndpointCandidateClass::AdmittedRamping
            } else {
                EndpointCandidateClass::EligibleOnly
            }
        }
        EndpointLifecycleState::Warming => EndpointCandidateClass::EligibleOnly,
    })
}

fn eligible_state(
    endpoint: &UpstreamEndpoint,
    policy: &RoutePolicy,
    now_ms: u64,
) -> Option<EndpointLifecycleState> {
    if !endpoint.is_healthy(now_ms)
        || (endpoint.is_half_open(now_ms) && endpoint.inflight.load(Ordering::Relaxed) != 0)
        || endpoint.is_draining()
        || policy
            .max_upstream_concurrency
            .is_some_and(|max| endpoint.inflight.load(Ordering::Relaxed) >= max)
    {
        return None;
    }

    Some(endpoint_lifecycle_state(
        endpoint,
        &policy.lifecycle,
        now_ms,
    ))
}

pub(super) fn selection_scope(counts: EndpointSelectionCounts) -> EndpointSelectionScope {
    if counts.ready > 0 {
        EndpointSelectionScope::ReadyThenAdmitted
    } else if counts.admitted_ramping > 0 {
        EndpointSelectionScope::AdmittedOnly
    } else {
        EndpointSelectionScope::Eligible
    }
}

pub(super) fn scope_len(counts: EndpointSelectionCounts, scope: EndpointSelectionScope) -> usize {
    match scope {
        EndpointSelectionScope::Eligible => counts.eligible,
        EndpointSelectionScope::AdmittedOnly => counts.admitted_ramping,
        EndpointSelectionScope::ReadyThenAdmitted => counts.ready + counts.admitted_ramping,
    }
}

fn candidate_in_scope(class: EndpointCandidateClass, scope: EndpointSelectionScope) -> bool {
    match scope {
        EndpointSelectionScope::Eligible => true,
        EndpointSelectionScope::AdmittedOnly => class == EndpointCandidateClass::AdmittedRamping,
        EndpointSelectionScope::ReadyThenAdmitted => {
            matches!(
                class,
                EndpointCandidateClass::Ready | EndpointCandidateClass::AdmittedRamping
            )
        }
    }
}

pub(super) fn nth_candidate(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    now_ms: u64,
    gate_seed: u64,
    scope: EndpointSelectionScope,
    counts: EndpointSelectionCounts,
    idx: usize,
) -> Option<Arc<UpstreamEndpoint>> {
    match scope {
        EndpointSelectionScope::Eligible => {
            nth_candidate_in_scope(upstreams, policy, now_ms, gate_seed, scope, idx)
        }
        EndpointSelectionScope::AdmittedOnly => {
            nth_candidate_in_scope(upstreams, policy, now_ms, gate_seed, scope, idx)
        }
        EndpointSelectionScope::ReadyThenAdmitted => {
            if idx < counts.ready {
                nth_candidate_by_class(
                    upstreams,
                    policy,
                    now_ms,
                    gate_seed,
                    EndpointCandidateClass::Ready,
                    idx,
                )
            } else {
                nth_candidate_by_class(
                    upstreams,
                    policy,
                    now_ms,
                    gate_seed,
                    EndpointCandidateClass::AdmittedRamping,
                    idx - counts.ready,
                )
            }
        }
    }
}

fn nth_candidate_in_scope(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    now_ms: u64,
    gate_seed: u64,
    scope: EndpointSelectionScope,
    idx: usize,
) -> Option<Arc<UpstreamEndpoint>> {
    let mut seen = 0usize;
    for endpoint in upstreams {
        if let Some(class) = classify_endpoint(endpoint, policy, now_ms, gate_seed)
            && candidate_in_scope(class, scope)
        {
            if seen == idx {
                return Some(endpoint.clone());
            }
            seen += 1;
        }
    }
    None
}

fn nth_candidate_by_class(
    upstreams: &[Arc<UpstreamEndpoint>],
    policy: &RoutePolicy,
    now_ms: u64,
    gate_seed: u64,
    class: EndpointCandidateClass,
    idx: usize,
) -> Option<Arc<UpstreamEndpoint>> {
    let mut seen = 0usize;
    for endpoint in upstreams {
        if classify_endpoint(endpoint, policy, now_ms, gate_seed) == Some(class) {
            if seen == idx {
                return Some(endpoint.clone());
            }
            seen += 1;
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum EndpointLifecycleState {
    Ready,
    Ramping(f64),
    Warming,
}

impl EndpointLifecycleState {
    fn weight(self) -> f64 {
        match self {
            Self::Ready => 1.0,
            Self::Ramping(progress) => progress,
            Self::Warming => 0.0,
        }
    }
}

pub(super) fn endpoint_lifecycle_state(
    endpoint: &UpstreamEndpoint,
    lifecycle: &EndpointLifecycleRuntime,
    now_ms: u64,
) -> EndpointLifecycleState {
    if !lifecycle.is_enabled() {
        return EndpointLifecycleState::Ready;
    }
    let warmup_until = endpoint.warmup_until_ms();
    if warmup_until > now_ms {
        return EndpointLifecycleState::Warming;
    }
    let Some(slow_start) = lifecycle.slow_start else {
        return EndpointLifecycleState::Ready;
    };
    let recovery_start = endpoint.recovery_start_ms();
    if recovery_start == 0 || recovery_start > now_ms {
        return EndpointLifecycleState::Ready;
    }
    let elapsed_ms = now_ms.saturating_sub(recovery_start);
    let slow_start_ms = slow_start.as_millis() as u64;
    if elapsed_ms >= slow_start_ms {
        EndpointLifecycleState::Ready
    } else {
        EndpointLifecycleState::Ramping(elapsed_ms as f64 / slow_start_ms as f64)
    }
}

pub(super) fn slow_start_admits(endpoint: &UpstreamEndpoint, seed: u64, progress: f64) -> bool {
    let ratio = progress.clamp(0.0, 1.0);
    if ratio >= 1.0 {
        return true;
    }
    let bucket = feed(seed ^ fnv_offset(), endpoint.target.as_bytes()) % 10_000;
    bucket < (ratio * 10_000.0) as u64
}

pub(super) fn fnv_offset() -> u64 {
    14695981039346656037
}

pub(super) fn feed(mut hash: u64, bytes: &[u8]) -> u64 {
    const FNV_PRIME: u64 = 1099511628211;
    for b in bytes {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub(super) fn feed_ip(hash: u64, ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(ip) => feed(hash, &ip.octets()),
        IpAddr::V6(ip) => feed(hash, &ip.octets()),
    }
}

pub(super) fn header_affinity_seed(
    hash: u64,
    req: &OwnerRequest<Body>,
    name: &str,
    fallback: &str,
) -> u64 {
    let value = qpx_core::http_message::OrdinaryHeaderName::try_from(name)
        .ok()
        .and_then(|ordinary| req.headers().get(&ordinary))
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    value
        .map(|value| feed(hash, value.as_bytes()))
        .unwrap_or_else(|| feed(hash, fallback.as_bytes()))
}

pub(super) fn cookie_affinity_seed(
    hash: u64,
    req: &OwnerRequest<Body>,
    name: &str,
    fallback: &str,
) -> u64 {
    let cookie = qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::COOKIE)
        .ok()
        .and_then(|cookie_name| {
            req.headers()
                .get_all(&cookie_name)
                .filter_map(|value| value.to_str().ok())
                .find_map(|value| {
                    value.split(';').find_map(|part| {
                        let (cookie_name, cookie_value) = part.trim().split_once('=')?;
                        (cookie_name.trim() == name)
                            .then_some(cookie_value.trim())
                            .filter(|value| !value.is_empty())
                    })
                })
        });
    cookie
        .map(|value| feed(hash, value.as_bytes()))
        .unwrap_or_else(|| feed(hash, fallback.as_bytes()))
}

pub(super) fn query_affinity_seed(
    hash: u64,
    req: &OwnerRequest<Body>,
    name: &str,
    fallback: &str,
) -> u64 {
    let query = req.uri().query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes()).find_map(|(key, value)| {
            (key == name && !value.is_empty()).then_some(value.into_owned())
        })
    });
    query
        .as_deref()
        .map(|value| feed(hash, value.as_bytes()))
        .unwrap_or_else(|| feed(hash, fallback.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with_cookies(values: &[&'static str]) -> OwnerRequest<Body> {
        let mut request = http::Request::builder()
            .version(http::Version::HTTP_3)
            .body(Body::empty())
            .expect("valid request");
        for value in values {
            request
                .headers_mut()
                .append(http::header::COOKIE, http::HeaderValue::from_static(value));
        }
        OwnerRequest::from_http(request)
    }

    #[test]
    fn cookie_affinity_finds_later_field_in_wire_order_without_coalescing() {
        let split = request_with_cookies(&["a=1", "session=xyz", "session=later"]);
        let joined = request_with_cookies(&["a=1; session=xyz; session=later"]);

        let seed = cookie_affinity_seed(fnv_offset(), &split, "session", "host.example");
        let joined_seed = cookie_affinity_seed(fnv_offset(), &joined, "session", "host.example");

        assert_eq!(seed, joined_seed);
        assert_eq!(seed, feed(fnv_offset(), b"xyz"));

        let cookie_name =
            qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::COOKIE)
                .expect("cookie is ordinary");
        let fields = split
            .headers()
            .get_all(&cookie_name)
            .map(|value| value.to_str().expect("cookie value is text"))
            .collect::<Vec<_>>();
        assert_eq!(fields, ["a=1", "session=xyz", "session=later"]);
    }
}
