// Extracted from rate_limit.rs; public surface is re-exported by mod.rs.
use super::key::{DEFAULT_MAX_ENTRIES, KeyKind, LimiterKey, SRC_IP_SHARDS};
use super::quota::QuotaState;
use super::*;
use qpx_core::config::{
    ActionConfig, ActionKind, IngressEdgeConfig, IngressEdgeMode, RateLimitApplyTo,
    RateLimitConfig, RateLimitProfileConfig,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

#[test]
fn rate_limit_plan_requires_extended_context_only_for_extended_keys() {
    for (key, expected) in [
        ("global", false),
        ("src_ip", false),
        ("user", true),
        ("group", true),
        ("tenant", true),
        ("device", true),
        ("route", true),
        ("upstream", true),
    ] {
        let config = RateLimitConfig {
            enabled: true,
            experimental_rate_limit_fields: false,
            apply_to: vec![RateLimitApplyTo::Request],
            key: key.to_string(),
            requests: Some(qpx_core::config::RateLimitRequestsConfig {
                rps: Some(10),
                burst: Some(10),
                quota: None,
            }),
            traffic: None,
            sessions: None,
        };
        let plan = CompiledRateLimitPlan::from_sets(
            RateLimitSet::from_config(Some(&config)),
            RateLimitSet::default(),
        );

        assert_eq!(
            plan.requires_extended_context(TransportScope::Request),
            expected,
            "unexpected context requirement for {key}"
        );
        assert!(!plan.requires_extended_context(TransportScope::Connect));
    }
}

#[test]
fn collect_profile_rejects_unknown_profile_name() {
    let listener = IngressEdgeConfig {
        name: "forward".to_string(),
        mode: IngressEdgeMode::Forward,
        listen: "127.0.0.1:0".to_string(),
        default_action: ActionConfig {
            kind: ActionKind::Direct,
            upstream: None,
            local_response: None,
        },
        original_dst: None,
        tls_inspection: None,
        rules: Vec::new(),
        connection_filter: Vec::new(),
        streaming: None,
        grpc: None,
        sse: None,
        streaming_requirement: None,
        upstream_proxy: None,
        http3: None,
        connect_tcp: None,
        ftp: Default::default(),
        xdp: None,
        cache: None,
        capture: None,
        rate_limit: None,
        policy_context: None,
        http: None,
        http_guard_profile: None,
        destination_resolution: None,
        http_modules: Vec::new(),
    };
    let profile = RateLimitProfileConfig {
        name: "known".to_string(),
        limit: RateLimitConfig {
            enabled: true,
            experimental_rate_limit_fields: false,
            apply_to: vec![RateLimitApplyTo::Request],
            key: "user".to_string(),
            requests: Some(qpx_core::config::RateLimitRequestsConfig {
                rps: Some(10),
                burst: Some(10),
                quota: None,
            }),
            traffic: None,
            sessions: None,
        },
    };
    let limiters = RateLimiters::from_config(&[listener], &[profile]);

    assert!(
        limiters
            .collect_profile(Some("missing"), TransportScope::Request)
            .is_err()
    );
    assert!(
        limiters
            .collect_profile(Some("known"), TransportScope::Request)
            .is_ok()
    );
    assert!(
        limiters
            .collect_profile(None, TransportScope::Request)
            .expect("no profile")
            .is_empty()
    );
}

#[test]
fn absent_decision_profile_does_not_consume_route_limit_twice() {
    let config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: false,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "global".to_string(),
        requests: Some(qpx_core::config::RateLimitRequestsConfig {
            rps: Some(1),
            burst: Some(1),
            quota: None,
        }),
        traffic: None,
        sessions: None,
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&config)),
        RateLimitSet::default(),
    );
    let rate_limiters = RateLimiters::default();
    let ctx = RateLimitContext::default();
    let RequestLimitAcquire {
        mut limits,
        retry_after,
    } = rate_limiters
        .collect_checked_plan_request(&plan, None, TransportScope::Request, &ctx, 1)
        .expect("collect route rate limit");

    assert_eq!(retry_after, None);
    assert_eq!(
        limits
            .merge_profile_and_check(&rate_limiters, None, TransportScope::Request, &ctx, 1,)
            .expect("merge absent decision profile"),
        None
    );
    assert!(
        rate_limiters
            .collect_checked_plan_request(&plan, None, TransportScope::Request, &ctx, 1)
            .expect("collect second route request")
            .retry_after
            .is_some(),
        "the next request must observe exactly one consumed token"
    );
}

#[test]
fn initial_profile_check_also_enforces_route_limit() {
    let route_config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: false,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "global".to_string(),
        requests: Some(qpx_core::config::RateLimitRequestsConfig {
            rps: Some(1),
            burst: Some(1),
            quota: None,
        }),
        traffic: None,
        sessions: None,
    };
    let profile = RateLimitProfileConfig {
        name: "external".to_string(),
        limit: RateLimitConfig {
            enabled: true,
            experimental_rate_limit_fields: false,
            apply_to: vec![RateLimitApplyTo::Request],
            key: "global".to_string(),
            requests: Some(qpx_core::config::RateLimitRequestsConfig {
                rps: Some(1_000_000_000),
                burst: Some(1_000_000_000),
                quota: None,
            }),
            traffic: None,
            sessions: None,
        },
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&route_config)),
        RateLimitSet::default(),
    );
    let rate_limiters = RateLimiters::from_config(
        std::iter::empty::<&IngressEdgeConfig>(),
        std::slice::from_ref(&profile),
    );
    let ctx = RateLimitContext::default();

    assert_eq!(
        rate_limiters
            .collect_checked_plan_request(
                &plan,
                Some("external"),
                TransportScope::Request,
                &ctx,
                1,
            )
            .expect("collect first request")
            .retry_after,
        None
    );
    assert!(
        rate_limiters
            .collect_checked_plan_request(
                &plan,
                Some("external"),
                TransportScope::Request,
                &ctx,
                1,
            )
            .expect("collect second request")
            .retry_after
            .is_some(),
        "the route limit must remain authoritative when a profile is present"
    );
}

#[test]
fn admit_request_keys_the_admission_by_identity_and_matched_rule() {
    // A route limit of one request per window, so the second request from
    // the same key is over the limit.
    let route_config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: false,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "route".to_string(),
        requests: Some(qpx_core::config::RateLimitRequestsConfig {
            rps: None,
            burst: None,
            quota: Some(qpx_core::config::RateLimitQuotaConfig {
                interval_secs: 60,
                amount: Some(1),
            }),
        }),
        traffic: None,
        sessions: None,
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&route_config)),
        RateLimitSet::default(),
    );
    let limiters = RateLimiters::from_config(
        std::iter::empty::<&IngressEdgeConfig>(),
        &[] as &[RateLimitProfileConfig],
    );
    let identity = crate::policy_context::ResolvedIdentity {
        user: Some("alice".to_string()),
        groups: Vec::new(),
        roles: Vec::new(),
        entitlements: Vec::new(),
        device_id: None,
        posture: Vec::new(),
        tenant: None,
        auth_strength: None,
        idp: None,
        identity_source: None,
    };
    let ip = "192.0.2.10".parse().expect("ip");

    let (_, first) = admit_request(&limiters, &plan, ip, &identity, Some("rule-a"))
        .expect("admit first request");
    assert_eq!(first.retry_after, None);

    // The same key is over the limit on the second request.
    let (_, second) = admit_request(&limiters, &plan, ip, &identity, Some("rule-a"))
        .expect("admit second request");
    assert!(
        second.retry_after.is_some(),
        "the second request under the same key must be over the limit"
    );

    // A different matched rule is a different key, so it is admitted again.
    let (_, other_rule) = admit_request(&limiters, &plan, ip, &identity, Some("rule-b"))
        .expect("admit request under another rule");
    assert_eq!(
        other_rule.retry_after, None,
        "a different matched rule must key separately"
    );
}

#[test]
fn experimental_rate_limit_fields_describe_rejected_fixed_quota() {
    let config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: true,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "global".to_string(),
        requests: Some(qpx_core::config::RateLimitRequestsConfig {
            rps: None,
            burst: None,
            quota: Some(qpx_core::config::RateLimitQuotaConfig {
                interval_secs: 60,
                amount: Some(1),
            }),
        }),
        traffic: None,
        sessions: None,
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&config)),
        RateLimitSet::default(),
    );
    let mut limits = plan.collect(TransportScope::Request);
    let context = RateLimitContext::default();
    assert_eq!(limits.try_acquire_request(&context, 1), None);
    let retry_after = limits
        .try_acquire_request(&context, 1)
        .expect("second request must exceed the fixed quota");

    let mut headers = http::HeaderMap::new();
    limits.apply_rate_limit_fields(&mut headers, Some(retry_after));
    assert_eq!(
        headers
            .get("rate-limit-policy")
            .expect("RateLimit-Policy")
            .to_str()
            .expect("ASCII header"),
        "\"requests\";q=1;w=60;qu=\"requests\""
    );
    assert_eq!(
        headers
            .get("ratelimit")
            .expect("RateLimit")
            .to_str()
            .expect("ASCII header"),
        format!("\"requests\";r=0;t={}", retry_after.as_secs().max(1))
    );
    assert_eq!(
        headers
            .get(http::header::CACHE_CONTROL)
            .expect("Cache-Control")
            .to_str()
            .expect("ASCII header"),
        "private, no-store"
    );
}

#[test]
fn rate_limit_fields_are_not_emitted_without_opt_in() {
    let config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: false,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "global".to_string(),
        requests: Some(qpx_core::config::RateLimitRequestsConfig {
            rps: None,
            burst: None,
            quota: Some(qpx_core::config::RateLimitQuotaConfig {
                interval_secs: 60,
                amount: Some(1),
            }),
        }),
        traffic: None,
        sessions: None,
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&config)),
        RateLimitSet::default(),
    );
    let mut limits = plan.collect(TransportScope::Request);
    let context = RateLimitContext::default();
    assert_eq!(limits.try_acquire_request(&context, 1), None);
    let retry_after = limits
        .try_acquire_request(&context, 1)
        .expect("second request must exceed the fixed quota");
    let mut headers = http::HeaderMap::new();
    limits.apply_rate_limit_fields(&mut headers, Some(retry_after));
    assert!(headers.get("rate-limit-policy").is_none());
    assert!(headers.get("ratelimit").is_none());
    assert!(headers.get(http::header::CACHE_CONTROL).is_none());
}

#[test]
fn concurrency_admission_reports_limit_separately_from_quota() {
    let config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: true,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "global".to_string(),
        requests: None,
        traffic: None,
        sessions: Some(qpx_core::config::RateLimitSessionsConfig {
            max_concurrency: Some(1),
            quota_sessions: None,
        }),
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&config)),
        RateLimitSet::default(),
    );
    let mut limits = plan.collect(TransportScope::Request);
    let context = RateLimitContext::default();
    let acquired = limits.acquire_concurrency_with_retry(&context);
    assert!(acquired.permits.is_some());
    assert!(!acquired.connection_limit_reached);

    let rejected = limits.acquire_concurrency_with_retry(&context);
    assert!(rejected.permits.is_none());
    assert!(rejected.connection_limit_reached);
    assert!(rejected.retry_after.is_none());
}

#[test]
fn experimental_rate_limit_fields_describe_rejected_session_quota() {
    let config = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: true,
        apply_to: vec![RateLimitApplyTo::Request],
        key: "global".to_string(),
        requests: None,
        traffic: None,
        sessions: Some(qpx_core::config::RateLimitSessionsConfig {
            max_concurrency: None,
            quota_sessions: Some(qpx_core::config::RateLimitQuotaConfig {
                interval_secs: 60,
                amount: Some(1),
            }),
        }),
    };
    let plan = CompiledRateLimitPlan::from_sets(
        RateLimitSet::from_config(Some(&config)),
        RateLimitSet::default(),
    );
    let mut limits = plan.collect(TransportScope::Request);
    let context = RateLimitContext::default();
    assert!(
        limits
            .acquire_concurrency_with_retry(&context)
            .permits
            .is_some()
    );
    let rejected = limits.acquire_concurrency_with_retry(&context);
    assert!(rejected.permits.is_none());
    assert!(!rejected.connection_limit_reached);
    let retry_after = rejected.retry_after.expect("session quota retry delay");

    let mut headers = http::HeaderMap::new();
    limits.apply_rate_limit_fields(&mut headers, Some(retry_after));
    assert_eq!(
        headers
            .get("rate-limit-policy")
            .expect("RateLimit-Policy")
            .to_str()
            .expect("ASCII header"),
        "\"sessions\";q=1;w=60;qu=\"concurrent-requests\""
    );
    assert_eq!(
        headers
            .get("ratelimit")
            .expect("RateLimit")
            .to_str()
            .expect("ASCII header"),
        format!("\"sessions\";r=0;t={}", retry_after.as_secs().max(1))
    );
}

#[test]
fn reserve_bytes_enforces_quota() {
    let limits = AppliedRateLimits {
        byte_quota_limiters: vec![Arc::new(QuotaLimiter::new(
            KeyKind::User,
            Duration::from_secs(60),
            None,
            Some(8),
        ))]
        .into(),
        ..Default::default()
    };
    let ctx = RateLimitContext {
        user: Some("alice".to_string()),
        ..Default::default()
    };

    assert_eq!(limits.reserve_bytes(&ctx, 4), Ok(Duration::ZERO));
    assert_eq!(limits.reserve_bytes(&ctx, 5), Err(()));
}

#[tokio::test(start_paused = true)]
async fn quota_request_and_byte_limits_share_fixed_window_rollover() {
    let interval = Duration::from_secs(60);
    let limiter = QuotaLimiter::new(KeyKind::User, interval, Some(2), Some(8));
    let ctx = RateLimitContext {
        user: Some("alice".to_string()),
        ..Default::default()
    };

    assert_eq!(limiter.try_take_requests_with_context(&ctx, 2), None);
    assert_eq!(
        limiter.try_take_requests_with_context(&ctx, 1),
        Some(interval)
    );
    assert_eq!(
        limiter.try_take_requests_with_context(&ctx, u64::MAX),
        Some(interval)
    );
    assert_eq!(limiter.try_take_requests_with_context(&ctx, 0), None);

    assert!(limiter.try_take_bytes_with_context(&ctx, 8));
    assert!(!limiter.try_take_bytes_with_context(&ctx, 1));
    assert!(!limiter.try_take_bytes_with_context(&ctx, u64::MAX));
    assert!(limiter.try_take_bytes_with_context(&ctx, 0));

    tokio::time::advance(interval / 2).await;
    assert_eq!(
        limiter.try_take_requests_with_context(&ctx, 1),
        Some(interval / 2)
    );
    tokio::time::advance(interval / 2).await;
    assert_eq!(limiter.try_take_requests_with_context(&ctx, 2), None);
    assert!(limiter.try_take_bytes_with_context(&ctx, 8));
    assert!(!limiter.try_take_bytes_with_context(&ctx, 1));

    tokio::time::advance(interval).await;
    assert!(limiter.try_take_bytes_with_context(&ctx, 8));
    assert_eq!(limiter.try_take_requests_with_context(&ctx, 2), None);
}

#[test]
fn quota_state_prunes_expired_and_caps_cardinality() {
    let now = Instant::now();
    let interval = Duration::from_secs(60);
    let mut state = QuotaState::new(2);
    for user in ["alice", "bob"] {
        let entry = state.entry(LimiterKey::Text(Arc::from(user)), now, interval);
        entry.requests_used = 1;
    }
    assert_eq!(state.entries.len(), 2);

    let _ = state.entry(LimiterKey::Text(Arc::from("alice")), now, interval);
    let _ = state.entry(LimiterKey::Text(Arc::from("carol")), now, interval);
    assert_eq!(state.entries.len(), 2);
    assert!(!state.entries.contains(&LimiterKey::Text(Arc::from("bob"))));
    assert!(
        state
            .entries
            .contains(&LimiterKey::Text(Arc::from("alice")))
    );

    let later = now + interval;
    let _ = state.entry(LimiterKey::Text(Arc::from("alice")), later, interval);
    assert_eq!(state.entries.len(), 2);
    let _ = state.entry(LimiterKey::Text(Arc::from("dave")), later, interval);
    assert_eq!(state.entries.len(), 1);
    assert!(state.entries.contains(&LimiterKey::Text(Arc::from("dave"))));
    assert_eq!(state.entries.len(), 1);
}

#[test]
fn token_bucket_lru_refresh_keeps_single_entry() {
    let limiter = RateLimiter::new(KeyKind::User, 1_000_000.0, 1_000_000.0);
    let ctx = RateLimitContext {
        user: Some("alice".to_string()),
        ..Default::default()
    };
    for _ in 0..(DEFAULT_MAX_ENTRIES / SRC_IP_SHARDS * 3) {
        assert_eq!(limiter.try_acquire_with_context(&ctx, 1), None);
    }
    assert_eq!(limiter.test_entry_count_for_context(&ctx), 1);
}
