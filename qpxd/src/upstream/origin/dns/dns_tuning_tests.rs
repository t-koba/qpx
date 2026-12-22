use super::*;

#[test]
fn dns_tuning_helpers_default_to_current_behavior() {
    let runtime = qpx_core::config::RuntimeConfig::default();
    assert_eq!(dns_query_timeout(&runtime), Duration::from_secs(2));
    assert_eq!(dns_ttl_fallback(&runtime), Duration::from_secs(30));
}

#[test]
fn dns_tuning_helpers_honor_configured_values() {
    let runtime = qpx_core::config::RuntimeConfig {
        dns_query_timeout_ms: Some(150),
        dns_ttl_fallback_secs: Some(7),
        ..Default::default()
    };
    assert_eq!(dns_query_timeout(&runtime), Duration::from_millis(150));
    assert_eq!(dns_ttl_fallback(&runtime), Duration::from_secs(7));
}
