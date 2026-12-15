// Extracted from rate_limit.rs; public surface is re-exported by mod.rs.
use super::bucket::RateLimiter;
use super::concurrency::{ConcurrencyLimiter, ConcurrencyPermit};
use super::key::{DEFAULT_ENTRY_TTL, KeyKind, RateLimitContext};
use super::quota::QuotaLimiter;
use anyhow::{Result, anyhow};
use qpx_core::config::{RateLimitApplyTo, RateLimitConfig, RateLimitProfileConfig};
use smallvec::SmallVec;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct RateLimitPolicy {
    pub(crate) name: &'static str,
    pub(crate) quota: u64,
    pub(crate) window_seconds: u64,
    pub(crate) quota_unit: Option<&'static str>,
    limiter: Arc<QuotaLimiter>,
}

impl RateLimitPolicy {
    fn new(
        name: &'static str,
        quota: u64,
        window_seconds: u64,
        quota_unit: Option<&'static str>,
        limiter: Arc<QuotaLimiter>,
    ) -> Self {
        Self {
            name,
            quota,
            window_seconds,
            quota_unit,
            limiter,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RateLimitSet {
    apply_to: Arc<[TransportScope]>,
    requires_extended_context: bool,
    pub(crate) requests: Option<Arc<RateLimiter>>,
    pub(crate) bytes: Option<Arc<RateLimiter>>,
    pub(crate) concurrency: Option<Arc<ConcurrencyLimiter>>,
    pub(crate) request_quota: Option<Arc<QuotaLimiter>>,
    pub(crate) byte_quota: Option<Arc<QuotaLimiter>>,
    pub(crate) session_quota: Option<Arc<QuotaLimiter>>,
    rate_limit_policies: Arc<[RateLimitPolicy]>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CompiledRateLimitPlan {
    pub(crate) base: RateLimitSet,
    pub(crate) selected: RateLimitSet,
}

impl CompiledRateLimitPlan {
    pub(crate) fn from_sets(base: RateLimitSet, selected: RateLimitSet) -> Self {
        Self { base, selected }
    }

    pub(crate) fn collect(&self, scope: TransportScope) -> AppliedRateLimits {
        let mut out = AppliedRateLimits::default();
        out.extend_set(&self.base, scope);
        out.extend_set(&self.selected, scope);
        out
    }

    pub(crate) fn is_empty_for_scope(&self, scope: TransportScope) -> bool {
        self.base.is_empty_for_scope(scope) && self.selected.is_empty_for_scope(scope)
    }

    pub(crate) fn requires_extended_context(&self, scope: TransportScope) -> bool {
        self.base.requires_extended_context(scope) || self.selected.requires_extended_context(scope)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AppliedRateLimits {
    pub(crate) request_limiters: SmallVec<[Arc<RateLimiter>; 2]>,
    pub(crate) byte_limiters: SmallVec<[Arc<RateLimiter>; 2]>,
    pub(crate) concurrency_limiters: SmallVec<[Arc<ConcurrencyLimiter>; 2]>,
    pub(crate) request_quota_limiters: SmallVec<[Arc<QuotaLimiter>; 2]>,
    pub(crate) byte_quota_limiters: SmallVec<[Arc<QuotaLimiter>; 2]>,
    pub(crate) session_quota_limiters: SmallVec<[Arc<QuotaLimiter>; 2]>,
    pub(crate) rate_limit_policies: SmallVec<[RateLimitPolicy; 3]>,
    pub(crate) rejected_rate_limit_policies: SmallVec<[usize; 3]>,
}

impl AppliedRateLimits {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.request_limiters.is_empty()
            && self.byte_limiters.is_empty()
            && self.concurrency_limiters.is_empty()
            && self.request_quota_limiters.is_empty()
            && self.byte_quota_limiters.is_empty()
            && self.session_quota_limiters.is_empty()
            && self.rate_limit_policies.is_empty()
    }
}

#[derive(Debug)]
pub(crate) struct ConcurrencyPermits {
    _permits: Vec<ConcurrencyPermit>,
}

#[derive(Debug)]
pub(crate) struct ConcurrencyAcquire {
    pub(crate) permits: Option<ConcurrencyPermits>,
    /// Set for session-quota rejection; concurrency saturation has no estimate.
    pub(crate) retry_after: Option<Duration>,
    /// True only when a configured concurrency limiter denied admission.
    pub(crate) connection_limit_reached: bool,
}

#[derive(Debug)]
pub(crate) struct RequestLimitAcquire {
    pub(crate) limits: AppliedRateLimits,
    pub(crate) retry_after: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TransportScope {
    Request,
    Connect,
    Udp,
    Http3Datagram,
    Webtransport,
    WebtransportBidi,
    WebtransportBidiDownstream,
    WebtransportBidiUpstream,
    WebtransportUni,
    WebtransportUniDownstream,
    WebtransportUniUpstream,
    WebtransportDatagram,
    WebtransportDatagramDownstream,
    WebtransportDatagramUpstream,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RateLimiters {
    profiles: HashMap<String, RateLimitSet>,
}

/// The request-scope rate-limit admission for one request.
///
/// The caller's identity and matched rule form the rate-limit key, and the
/// selected plan's request limits are collected and acquired against it. A
/// `retry_after` means the request is over the limit and the caller answers
/// it with a 429.
pub(crate) fn admit_request(
    limiters: &RateLimiters,
    plan: &CompiledRateLimitPlan,
    remote_ip: std::net::IpAddr,
    identity: &crate::policy_context::ResolvedIdentity,
    matched_rule: Option<&str>,
) -> Result<(RateLimitContext, RequestLimitAcquire)> {
    let ctx = RateLimitContext::from_identity(remote_ip, identity, matched_rule, None);
    let acquired =
        limiters.collect_checked_plan_request(plan, None, TransportScope::Request, &ctx, 1)?;
    Ok((ctx, acquired))
}

impl RateLimiters {
    pub(crate) fn from_config(
        entry_ttl_secs: Option<u64>,
        profiles: &[RateLimitProfileConfig],
    ) -> Self {
        let mut compiled_profiles = HashMap::new();
        for profile in profiles {
            let set = RateLimitSet::from_config(Some(&profile.limit), entry_ttl_secs);
            if set.requests.is_some()
                || set.bytes.is_some()
                || set.concurrency.is_some()
                || set.request_quota.is_some()
                || set.byte_quota.is_some()
                || set.session_quota.is_some()
            {
                compiled_profiles.insert(profile.name.clone(), set);
            }
        }

        Self {
            profiles: compiled_profiles,
        }
    }

    pub(crate) fn collect_profile(
        &self,
        profile: Option<&str>,
        scope: TransportScope,
    ) -> Result<AppliedRateLimits> {
        let mut out = AppliedRateLimits::default();
        if let Some(profile) = profile {
            let profile_limits = self
                .profiles
                .get(profile)
                .ok_or_else(|| anyhow!("unknown rate limit profile: {profile}"))?;
            out.extend_set(profile_limits, scope);
        }
        Ok(out)
    }

    pub(crate) fn collect_checked_plan_request(
        &self,
        plan: &CompiledRateLimitPlan,
        profile: Option<&str>,
        scope: TransportScope,
        ctx: &RateLimitContext,
        cost: u64,
    ) -> Result<RequestLimitAcquire> {
        let mut limits = plan.collect(scope);
        let plan_retry_after = limits.try_acquire_request(ctx, cost);
        let profile_retry_after =
            limits.merge_profile_and_check(self, profile, scope, ctx, cost)?;
        let retry_after = match (plan_retry_after, profile_retry_after) {
            (Some(plan), Some(profile)) => Some(plan.max(profile)),
            (plan, profile) => plan.or(profile),
        };
        Ok(RequestLimitAcquire {
            limits,
            retry_after,
        })
    }

    #[cfg(feature = "http3")]
    pub(crate) fn collect_plan_with_profile(
        &self,
        plan: &CompiledRateLimitPlan,
        profile: Option<&str>,
        scope: TransportScope,
    ) -> Result<AppliedRateLimits> {
        let mut limits = plan.collect(scope);
        limits.extend_from(&self.collect_profile(profile, scope)?);
        Ok(limits)
    }
}

impl AppliedRateLimits {
    pub(crate) fn extend_from(&mut self, other: &AppliedRateLimits) {
        self.request_limiters
            .extend(other.request_limiters.iter().cloned());
        self.byte_limiters
            .extend(other.byte_limiters.iter().cloned());
        self.concurrency_limiters
            .extend(other.concurrency_limiters.iter().cloned());
        self.request_quota_limiters
            .extend(other.request_quota_limiters.iter().cloned());
        self.byte_quota_limiters
            .extend(other.byte_quota_limiters.iter().cloned());
        self.session_quota_limiters
            .extend(other.session_quota_limiters.iter().cloned());
        let policy_offset = self.rate_limit_policies.len();
        self.rate_limit_policies
            .extend(other.rate_limit_policies.iter().cloned());
        self.rejected_rate_limit_policies.extend(
            other
                .rejected_rate_limit_policies
                .iter()
                .map(|index| policy_offset + index),
        );
    }

    pub(crate) fn extend_set(&mut self, set: &RateLimitSet, scope: TransportScope) {
        if !set.applies_to(scope) {
            return;
        }
        if let Some(limiter) = set.requests.as_ref() {
            self.request_limiters.push(limiter.clone());
        }
        if let Some(limiter) = set.bytes.as_ref() {
            self.byte_limiters.push(limiter.clone());
        }
        if let Some(limiter) = set.concurrency.as_ref() {
            self.concurrency_limiters.push(limiter.clone());
        }
        if let Some(limiter) = set.request_quota.as_ref() {
            self.request_quota_limiters.push(limiter.clone());
        }
        if let Some(limiter) = set.byte_quota.as_ref() {
            self.byte_quota_limiters.push(limiter.clone());
        }
        if let Some(limiter) = set.session_quota.as_ref() {
            self.session_quota_limiters.push(limiter.clone());
        }
        self.rate_limit_policies
            .extend(set.rate_limit_policies.iter().cloned());
    }

    pub(crate) fn apply_rate_limit_fields(
        &self,
        headers: &mut impl qpx_core::http_message::OrdinaryHeaderMut,
        retry_after: Option<Duration>,
    ) {
        if self.rate_limit_policies.is_empty() {
            return;
        }

        let policy_header =
            qpx_core::http_message::OrdinaryHeaderName::try_from("rate-limit-policy")
                .expect("ordinary");
        let current_header =
            qpx_core::http_message::OrdinaryHeaderName::try_from("ratelimit").expect("ordinary");
        headers.ordinary_remove(&policy_header);
        headers.ordinary_remove(&current_header);

        for policy in &self.rate_limit_policies {
            let value = qpx_http::rate_limit_fields::RateLimitPolicyField {
                name: policy.name.to_string(),
                quota: policy.quota,
                window_seconds: policy.window_seconds,
                quota_unit: policy.quota_unit.map(str::to_string),
                partition_key: None,
            }
            .to_header_value();
            if let Ok(value) = value {
                headers.ordinary_append(policy_header.clone(), value);
            }
        }

        for index in &self.rejected_rate_limit_policies {
            let policy = self.rate_limit_policies.get(*index);
            let Some(policy) = policy else {
                continue;
            };
            let value = qpx_http::rate_limit_fields::RateLimitField {
                name: policy.name.to_string(),
                remaining: 0,
                reset_seconds: retry_after.map(|retry_after| retry_after.as_secs().max(1)),
                partition_key: None,
            }
            .to_header_value();
            if let Ok(value) = value {
                headers.ordinary_append(current_header.clone(), value);
            }
        }

        headers.ordinary_insert(
            qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::CACHE_CONTROL)
                .expect("ordinary"),
            http::HeaderValue::from_static("private, no-store"),
        );
    }

    pub(crate) fn has_concurrency_controls(&self) -> bool {
        !self.concurrency_limiters.is_empty() || !self.session_quota_limiters.is_empty()
    }

    pub(crate) fn try_acquire_request(
        &mut self,
        ctx: &RateLimitContext,
        cost: u64,
    ) -> Option<Duration> {
        let mut retry_after = Duration::ZERO;
        self.rejected_rate_limit_policies.clear();
        for limiter in &self.request_limiters {
            if let Some(delay) = limiter.try_acquire_with_context(ctx, cost) {
                retry_after = retry_after.max(delay);
            }
        }
        for limiter in &self.request_quota_limiters {
            if let Some(delay) = limiter.try_take_requests_with_context(ctx, cost) {
                retry_after = retry_after.max(delay);
                if let Some(index) = self
                    .rate_limit_policies
                    .iter()
                    .position(|policy| Arc::ptr_eq(&policy.limiter, limiter))
                {
                    self.rejected_rate_limit_policies.push(index);
                }
            }
        }
        (!retry_after.is_zero()).then_some(retry_after)
    }

    pub(crate) fn acquire_concurrency(&self, ctx: &RateLimitContext) -> Option<ConcurrencyPermits> {
        let mut permits = Vec::with_capacity(self.concurrency_limiters.len());
        for limiter in &self.concurrency_limiters {
            let permit = limiter.try_acquire_with_context(ctx)?;
            permits.push(permit);
        }
        for quota in &self.session_quota_limiters {
            quota.try_take_requests_with_context(ctx, 1)?;
        }
        Some(ConcurrencyPermits { _permits: permits })
    }

    pub(crate) fn acquire_concurrency_with_retry(
        &mut self,
        ctx: &RateLimitContext,
    ) -> ConcurrencyAcquire {
        let mut permits = Vec::with_capacity(self.concurrency_limiters.len());
        for limiter in &self.concurrency_limiters {
            let Some(permit) = limiter.try_acquire_with_context(ctx) else {
                return ConcurrencyAcquire {
                    permits: None,
                    retry_after: None,
                    connection_limit_reached: true,
                };
            };
            permits.push(permit);
        }

        let session_quota_limiters = self.session_quota_limiters.clone();
        for quota in session_quota_limiters {
            if let Some(delay) = quota.try_take_requests_with_context(ctx, 1) {
                self.mark_rejected_rate_limit_policy(&quota);
                return ConcurrencyAcquire {
                    permits: None,
                    retry_after: Some(delay),
                    connection_limit_reached: false,
                };
            }
        }

        ConcurrencyAcquire {
            permits: Some(ConcurrencyPermits { _permits: permits }),
            retry_after: None,
            connection_limit_reached: false,
        }
    }

    fn mark_rejected_rate_limit_policy(&mut self, limiter: &Arc<QuotaLimiter>) {
        if let Some(index) = self
            .rate_limit_policies
            .iter()
            .position(|policy| Arc::ptr_eq(&policy.limiter, limiter))
            && !self.rejected_rate_limit_policies.contains(&index)
        {
            self.rejected_rate_limit_policies.push(index);
        }
    }

    pub(crate) fn reserve_bytes(
        &self,
        ctx: &RateLimitContext,
        bytes: u64,
    ) -> std::result::Result<Duration, ()> {
        let mut delay = Duration::ZERO;
        for limiter in &self.byte_limiters {
            delay = delay.max(limiter.reserve_delay_with_context(ctx, bytes));
        }
        for quota in &self.byte_quota_limiters {
            if !quota.try_take_bytes_with_context(ctx, bytes) {
                return Err(());
            }
        }
        Ok(delay)
    }

    pub(crate) fn merge_profile_and_check(
        &mut self,
        rate_limiters: &RateLimiters,
        profile: Option<&str>,
        scope: TransportScope,
        ctx: &RateLimitContext,
        cost: u64,
    ) -> Result<Option<Duration>> {
        if let Some(profile) = profile {
            let mut profile_limits = rate_limiters.collect_profile(Some(profile), scope)?;
            let retry_after = profile_limits.try_acquire_request(ctx, cost);
            self.extend_from(&profile_limits);
            Ok(retry_after)
        } else {
            Ok(None)
        }
    }
}

impl RateLimitSet {
    fn is_empty_for_scope(&self, scope: TransportScope) -> bool {
        !self.applies_to(scope)
            || (self.requests.is_none()
                && self.bytes.is_none()
                && self.concurrency.is_none()
                && self.request_quota.is_none()
                && self.byte_quota.is_none()
                && self.session_quota.is_none())
    }

    fn parse_key_kind(raw: &str) -> KeyKind {
        match raw.trim().to_ascii_lowercase().as_str() {
            "global" => KeyKind::Global,
            "user" => KeyKind::User,
            "group" => KeyKind::Group,
            "tenant" => KeyKind::Tenant,
            "device" => KeyKind::Device,
            "route" => KeyKind::Route,
            "upstream" => KeyKind::Upstream,
            _ => KeyKind::SrcIp,
        }
    }

    fn requires_extended_context(&self, scope: TransportScope) -> bool {
        self.applies_to(scope) && self.requires_extended_context
    }

    pub(crate) fn from_config(cfg: Option<&RateLimitConfig>, entry_ttl_secs: Option<u64>) -> Self {
        let Some(cfg) = cfg.filter(|c| c.enabled) else {
            return Self::default();
        };
        let entry_ttl = entry_ttl_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_ENTRY_TTL);
        let key_kind = Self::parse_key_kind(cfg.key.as_str());
        let requests = cfg
            .requests
            .as_ref()
            .and_then(|requests| requests.rps)
            .map(|rps| {
                let burst = cfg
                    .requests
                    .as_ref()
                    .and_then(|requests| requests.burst)
                    .unwrap_or(rps)
                    .max(1) as f64;
                Arc::new(RateLimiter::new(
                    key_kind,
                    burst,
                    rps.max(1) as f64,
                    entry_ttl,
                ))
            });
        let bytes = cfg
            .traffic
            .as_ref()
            .and_then(|traffic| traffic.bytes_per_sec)
            .map(|bps| {
                let burst = cfg
                    .traffic
                    .as_ref()
                    .and_then(|traffic| traffic.burst_bytes)
                    .unwrap_or(bps)
                    .max(1) as f64;
                Arc::new(RateLimiter::new(
                    key_kind,
                    burst,
                    bps.max(1) as f64,
                    entry_ttl,
                ))
            });
        let concurrency = cfg
            .sessions
            .as_ref()
            .and_then(|sessions| sessions.max_concurrency)
            .map(|max| Arc::new(ConcurrencyLimiter::new(key_kind, max as usize)));
        let request_quota = cfg
            .requests
            .as_ref()
            .and_then(|requests| requests.quota.as_ref())
            .map(|quota| {
                Arc::new(QuotaLimiter::new(
                    key_kind,
                    Duration::from_secs(quota.interval_secs.max(1)),
                    quota.amount,
                    None,
                ))
            });
        let byte_quota = cfg
            .traffic
            .as_ref()
            .and_then(|traffic| traffic.quota_bytes.as_ref())
            .map(|quota| {
                Arc::new(QuotaLimiter::new(
                    key_kind,
                    Duration::from_secs(quota.interval_secs.max(1)),
                    None,
                    quota.amount,
                ))
            });
        let session_quota = cfg
            .sessions
            .as_ref()
            .and_then(|sessions| sessions.quota_sessions.as_ref())
            .map(|quota| {
                Arc::new(QuotaLimiter::new(
                    key_kind,
                    Duration::from_secs(quota.interval_secs.max(1)),
                    quota.amount,
                    None,
                ))
            });
        let mut rate_limit_policies = Vec::new();
        if cfg.experimental_rate_limit_fields {
            if let (Some(quota), Some(limiter)) = (
                cfg.requests
                    .as_ref()
                    .and_then(|requests| requests.quota.as_ref()),
                request_quota.as_ref(),
            ) && let Some(amount) = quota.amount
            {
                rate_limit_policies.push(RateLimitPolicy::new(
                    "requests",
                    amount,
                    quota.interval_secs.max(1),
                    Some("requests"),
                    limiter.clone(),
                ));
            }
            if let (Some(quota), Some(limiter)) = (
                cfg.traffic
                    .as_ref()
                    .and_then(|traffic| traffic.quota_bytes.as_ref()),
                byte_quota.as_ref(),
            ) && let Some(amount) = quota.amount
            {
                rate_limit_policies.push(RateLimitPolicy::new(
                    "traffic",
                    amount,
                    quota.interval_secs.max(1),
                    Some("content-bytes"),
                    limiter.clone(),
                ));
            }
            if let (Some(quota), Some(limiter)) = (
                cfg.sessions
                    .as_ref()
                    .and_then(|sessions| sessions.quota_sessions.as_ref()),
                session_quota.as_ref(),
            ) && let Some(amount) = quota.amount
            {
                rate_limit_policies.push(RateLimitPolicy::new(
                    "sessions",
                    amount,
                    quota.interval_secs.max(1),
                    Some("concurrent-requests"),
                    limiter.clone(),
                ));
            }
        }
        let has_limits = requests.is_some()
            || bytes.is_some()
            || concurrency.is_some()
            || request_quota.is_some()
            || byte_quota.is_some()
            || session_quota.is_some();
        Self {
            apply_to: Arc::from(parse_transport_scopes(cfg.apply_to.as_slice())),
            requires_extended_context: has_limits
                && !matches!(key_kind, KeyKind::Global | KeyKind::SrcIp),
            requests,
            bytes,
            concurrency,
            request_quota,
            byte_quota,
            session_quota,
            rate_limit_policies: Arc::from(rate_limit_policies),
        }
    }

    fn applies_to(&self, scope: TransportScope) -> bool {
        self.apply_to.contains(&scope)
    }
}

fn parse_transport_scopes(scopes: &[RateLimitApplyTo]) -> Vec<TransportScope> {
    let mut out = Vec::new();
    for scope in scopes {
        let parsed = match scope {
            RateLimitApplyTo::Request => TransportScope::Request,
            RateLimitApplyTo::Connect => TransportScope::Connect,
            RateLimitApplyTo::Udp => TransportScope::Udp,
            RateLimitApplyTo::Http3Datagram => TransportScope::Http3Datagram,
            RateLimitApplyTo::Webtransport => TransportScope::Webtransport,
            RateLimitApplyTo::WebtransportBidi => TransportScope::WebtransportBidi,
            RateLimitApplyTo::WebtransportBidiDownstream => {
                TransportScope::WebtransportBidiDownstream
            }
            RateLimitApplyTo::WebtransportBidiUpstream => TransportScope::WebtransportBidiUpstream,
            RateLimitApplyTo::WebtransportUni => TransportScope::WebtransportUni,
            RateLimitApplyTo::WebtransportUniDownstream => {
                TransportScope::WebtransportUniDownstream
            }
            RateLimitApplyTo::WebtransportUniUpstream => TransportScope::WebtransportUniUpstream,
            RateLimitApplyTo::WebtransportDatagram => TransportScope::WebtransportDatagram,
            RateLimitApplyTo::WebtransportDatagramDownstream => {
                TransportScope::WebtransportDatagramDownstream
            }
            RateLimitApplyTo::WebtransportDatagramUpstream => {
                TransportScope::WebtransportDatagramUpstream
            }
        };
        if !out.contains(&parsed) {
            out.push(parsed);
        }
    }
    if out.is_empty() {
        out.push(TransportScope::Request);
    }
    out
}
