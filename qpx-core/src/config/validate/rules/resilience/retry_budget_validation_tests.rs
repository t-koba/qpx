use super::*;
use crate::config::{ResilienceConfig, ResilienceRetryConfig, RetryBudgetConfig};

fn resilience(retry_percent: u32, burst_tokens: u32) -> ResilienceConfig {
    ResilienceConfig {
        retry: Some(ResilienceRetryConfig {
            attempts: 2,
            retry_body_threshold_bytes: 64 * 1024,
            budget: Some(RetryBudgetConfig {
                retry_percent,
                burst_tokens,
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn budget_bounds_are_inclusive_at_both_ends() {
    for (percent, burst) in [(1, 1), (25, 4), (100, 1), (100, u32::MAX / 100)] {
        validate_resilience_fields(&resilience(percent, burst), "test")
            .expect("valid retry budget");
    }
}

#[test]
fn budget_one_step_outside_bounds_is_rejected() {
    for (percent, burst, field) in [
        (0, 4, "retry_percent"),
        (101, 4, "retry_percent"),
        (25, 0, "burst_tokens"),
        (25, u32::MAX / 100 + 1, "burst_tokens"),
    ] {
        let err = validate_resilience_fields(&resilience(percent, burst), "test").expect_err(field);
        assert!(err.to_string().contains(field), "{err}");
    }
}
