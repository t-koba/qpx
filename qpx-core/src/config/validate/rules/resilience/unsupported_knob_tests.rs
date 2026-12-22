use super::*;
use crate::config::{
    AdaptiveThresholdConfig, EjectionConfig, LatencyThresholdConfig, OutlierDetectionConfig,
    ResilienceConfig, ResilienceRetryConfig,
};

#[test]
fn half_open_bounds() {
    let mut value = serde_json::json!({"half_open": {
        "max_probes": 2, "successes_to_close": 3, "probe_timeout_ms": 1
    }});
    let validate = |v| {
        serde_json::from_value::<ResilienceConfig>(v)
            .unwrap()
            .validate("route")
    };
    validate(value.clone()).unwrap();
    for field in ["max_probes", "successes_to_close", "probe_timeout_ms"] {
        value["half_open"][field] = 0.into();
        assert!(
            validate(value.clone())
                .unwrap_err()
                .to_string()
                .contains(field)
        );
        value["half_open"][field] = 1.into();
    }
}

#[test]
fn success_rate_bounds_are_rejected() {
    for success_rate in [
        AdaptiveThresholdConfig {
            min_requests: Some(0),
            ..Default::default()
        },
        AdaptiveThresholdConfig {
            stdev_factor_milli: Some(0),
            ..Default::default()
        },
        AdaptiveThresholdConfig {
            min_hosts: Some(0),
            ..Default::default()
        },
        AdaptiveThresholdConfig {
            min_hosts: Some(1),
            ..Default::default()
        },
        AdaptiveThresholdConfig {
            interval_ms: Some(0),
            ..Default::default()
        },
    ] {
        let config = ResilienceConfig {
            outlier_detection: Some(OutlierDetectionConfig {
                success_rate: Some(success_rate),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = validate_resilience_fields(&config, "test").expect_err("success_rate bound");
        assert!(err.to_string().contains("must be >="), "{err}");
    }
}

#[test]
fn success_rate_valid_config_is_accepted() {
    let config = ResilienceConfig {
        outlier_detection: Some(OutlierDetectionConfig {
            success_rate: Some(AdaptiveThresholdConfig {
                min_requests: Some(100),
                stdev_factor_milli: Some(1900),
                min_hosts: Some(5),
                interval_ms: Some(10_000),
                include_local_failures: Some(false),
                allow_probe_uneject: Some(true),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    validate_resilience_fields(&config, "test").expect("success_rate valid");
    let unset = ResilienceConfig {
        outlier_detection: Some(OutlierDetectionConfig {
            success_rate: Some(AdaptiveThresholdConfig::default()),
            ..Default::default()
        }),
        ..Default::default()
    };
    validate_resilience_fields(&unset, "test").expect("success_rate defaults");
    assert_eq!(
        AdaptiveThresholdConfig::default().resolved_min_requests(),
        AdaptiveThresholdConfig::DEFAULT_MIN_REQUESTS
    );
    assert_eq!(
        AdaptiveThresholdConfig::default().resolved_stdev_factor_milli(),
        AdaptiveThresholdConfig::DEFAULT_STDEV_FACTOR_MILLI
    );
    assert_eq!(
        AdaptiveThresholdConfig::default().resolved_min_hosts(),
        AdaptiveThresholdConfig::DEFAULT_MIN_HOSTS
    );
    assert_eq!(
        AdaptiveThresholdConfig::default().resolved_interval_ms(),
        AdaptiveThresholdConfig::DEFAULT_INTERVAL_MS
    );
    assert_eq!(
        AdaptiveThresholdConfig::default().resolved_include_local_failures(),
        AdaptiveThresholdConfig::DEFAULT_INCLUDE_LOCAL_FAILURES
    );
    assert_eq!(
        AdaptiveThresholdConfig::default().resolved_allow_probe_uneject(),
        AdaptiveThresholdConfig::DEFAULT_ALLOW_PROBE_UNEJECT
    );
}

#[test]
fn zero_latency_min_requests_is_rejected() {
    let latency_floor = ResilienceConfig {
        outlier_detection: Some(OutlierDetectionConfig {
            latency: Some(LatencyThresholdConfig {
                p95_ms: Some(100),
                min_requests: Some(0),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let err = validate_resilience_fields(&latency_floor, "test").expect_err("min_requests");
    assert!(err.to_string().contains("must be >= 1"), "{err}");
}

#[test]
fn ejection_max_below_base_is_rejected() {
    let inverted = ResilienceConfig {
        ejection: Some(EjectionConfig {
            base_ms: Some(5_000),
            max_ms: Some(1_000),
        }),
        ..Default::default()
    };
    let err = validate_resilience_fields(&inverted, "test").expect_err("max below base");
    assert!(err.to_string().contains("must be >="), "{err}");

    let ordered = ResilienceConfig {
        ejection: Some(EjectionConfig {
            base_ms: Some(1_000),
            max_ms: Some(5_000),
        }),
        ..Default::default()
    };
    validate_resilience_fields(&ordered, "test").expect("base below max");

    let single = ResilienceConfig {
        ejection: Some(EjectionConfig {
            base_ms: None,
            max_ms: Some(5_000),
        }),
        ..Default::default()
    };
    validate_resilience_fields(&single, "test").expect("max alone");
}

#[test]
fn live_resilience_knobs_still_validate() {
    let live = ResilienceConfig {
        retry: Some(ResilienceRetryConfig {
            attempts: 3,
            retry_body_threshold_bytes: 1024,
            ..Default::default()
        }),
        outlier_detection: Some(OutlierDetectionConfig {
            latency: Some(LatencyThresholdConfig {
                p95_ms: Some(100),
                min_requests: Some(50),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    validate_resilience_fields(&live, "test").expect("live knobs");
}
