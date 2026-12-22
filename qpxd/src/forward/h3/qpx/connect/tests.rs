#[test]
fn connect_ip_relay_idle_timeout_follows_connect_ip_config() {
    use qpx_core::config::ConnectIpConfig;
    use tokio::time::Duration;

    const CONFIGURED_IDLE_SECS: u64 = 37;
    let cfg = ConnectIpConfig {
        enabled: true,
        uri_template: "https://example.test/.well-known/masque/ip/{target}/{ipproto}/".to_owned(),
        allowed_source_cidrs: vec!["192.0.2.0/24".to_owned()],
        allowed_destination_cidrs: vec!["198.51.100.0/24".to_owned()],
        mtu: 1280,
        idle_timeout_secs: CONFIGURED_IDLE_SECS,
        max_capsule_buffer_bytes: 256 * 1024,
        device: None,
        wintun_dll: None,
    };

    let policies = super::build_connect_ip_relay_policies(&cfg).expect("CONNECT-IP relay policies");
    assert_eq!(
        policies.idle_timeout,
        Duration::from_secs(CONFIGURED_IDLE_SECS)
    );
    let global_tunnel_timeout = Duration::from_millis(300_000);
    assert_ne!(policies.idle_timeout, global_tunnel_timeout);

    // The relay call sites must use the CONNECT-IP deadline, not the global
    // tunnel deadline; non-IP relays keep using the global one. Needles are
    // assembled so the assertions cannot match their own source literals.
    let source: String = include_str!("mod.rs")
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let needle = |parts: &[&str]| parts.concat();
    let device_call = needle(&[
        "relay_qpx_connect_ip_device(",
        "req_stream,datagrams,device,",
        "policies.downstream,policies.upstream,",
        "policies.max_capsule_buffer_bytes,",
        "policies.",
        "idle_timeout,)",
    ]);
    let chained_call = needle(&["idle_timeout:", "policies.idle_timeout,"]);
    let non_ip_call = needle(&[
        "relay_qpx_extended_connect_stream(",
        "req_stream,datagrams,",
        "upstream_stream,upstream_datagrams,",
        "tunnel_idle_timeout,)",
    ]);
    let non_ip_tunnel_call = needle(&["Some(", "tunnel_idle_timeout", "),"]);
    assert!(
        source.contains(&device_call),
        "device relay must use the configured CONNECT-IP idle timeout"
    );
    assert!(
        source.contains(&chained_call),
        "chained relay must use the configured CONNECT-IP idle timeout"
    );
    assert!(
        source.contains(&non_ip_call),
        "non-IP extended CONNECT relay must keep the global tunnel timeout"
    );
    assert!(
        source.contains(&non_ip_tunnel_call),
        "non-IP tunnel relay must keep the global tunnel timeout"
    );
}

#[tokio::test]
async fn connect_ip_idle_timeout_uses_one_effective_interval_at_the_timer_limit() {
    use qpx_core::config::ConnectIpConfig;
    use tokio::time::{Duration, Instant};

    const THIRTY_ONE_DAYS_SECS: u64 = 31 * 24 * 60 * 60;
    let cfg = ConnectIpConfig {
        enabled: true,
        uri_template: "https://example.test/.well-known/masque/ip/{target}/{ipproto}/".to_owned(),
        allowed_source_cidrs: vec!["192.0.2.0/24".to_owned()],
        allowed_destination_cidrs: vec!["198.51.100.0/24".to_owned()],
        mtu: 1280,
        idle_timeout_secs: THIRTY_ONE_DAYS_SECS,
        max_capsule_buffer_bytes: 256 * 1024,
        device: None,
        wintun_dll: None,
    };

    let policies = super::build_connect_ip_relay_policies(&cfg).expect("CONNECT-IP relay policies");
    let cap = crate::runtime::MAX_TIMER_DURATION;
    assert_eq!(
        policies.idle_timeout, cap,
        "the configured interval must be clamped before driving either CONNECT-IP timer"
    );
    assert_eq!(
        crate::runtime::clamp_timer_duration(policies.idle_timeout),
        policies.idle_timeout,
        "the effective interval must be stable under the activity-reset clamp"
    );

    let now = Instant::now();
    let reset_deadline = crate::runtime::tokio_deadline_after(policies.idle_timeout);
    let reset_interval = reset_deadline.duration_since(now);
    let drift = reset_interval.abs_diff(cap);
    assert!(
        drift <= Duration::from_secs(1),
        "activity resets must use the same effective interval as the initial sleep"
    );
}

#[tokio::test]
async fn connect_ip_missing_device_owner_reply_matches_standard_finalization() {
    use crate::forward::h3::connect::{
        finalize_h3_connect_owner_response, finalize_h3_connect_response,
    };
    use qpx_core::{
        config::HeaderControl, http_message::Response as OwnerResponse,
        rules::CompiledHeaderControl,
    };
    use qpx_http::body::Body;

    let control = CompiledHeaderControl::compile(&HeaderControl {
        response_set: [("x-configured".into(), "configured".into())].into(),
        ..Default::default()
    })
    .expect("header control");
    let body = "CONNECT-IP local termination requires a device";

    let mut owner = OwnerResponse::new(Body::from(body));
    *owner.status_mut() = hyper::StatusCode::NOT_IMPLEMENTED;
    let actual = finalize_h3_connect_owner_response("qpx-test", owner, Some(&control))
        .into_http_for_library();

    let standard = http::Response::builder()
        .status(hyper::StatusCode::NOT_IMPLEMENTED)
        .body(Body::from(body))
        .expect("valid standard response");
    let expected = finalize_h3_connect_response("qpx-test", standard, Some(&control));

    assert_eq!(actual.status(), hyper::StatusCode::NOT_IMPLEMENTED);
    assert_eq!(actual.status(), expected.status());
    assert_eq!(actual.version(), expected.version());
    assert_eq!(actual.headers(), expected.headers());
    assert_eq!(actual.headers().get("x-configured").unwrap(), "configured");
    let actual_body = qpx_http::body::to_bytes(actual.into_body())
        .await
        .expect("owner response body");
    let expected_body = qpx_http::body::to_bytes(expected.into_body())
        .await
        .expect("standard response body");
    assert_eq!(actual_body, expected_body);
    assert_eq!(actual_body.as_ref(), body.as_bytes());
}
