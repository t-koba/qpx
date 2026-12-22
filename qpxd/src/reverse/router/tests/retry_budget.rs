use super::*;

#[test]
fn explicit_retry_budget_credits_retry_percent_units() {
    let config = RetryBudgetConfig {
        retry_percent: 25,
        burst_tokens: 2,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&config));
    assert!(!budget.try_consume_retry());
    for _ in 0..3 {
        budget.record_budget_success();
    }
    assert!(!budget.try_consume_retry());
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    for _ in 0..4 {
        budget.record_budget_success();
    }
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());

    let full = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: 2,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&full));
    assert!(!budget.try_consume_retry());
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    budget.record_budget_success();
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
}

#[test]
fn explicit_retry_budget_caps_drained_balance_and_ignores_legacy_credit() {
    let config = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: 1,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&config));
    for _ in 0..5 {
        budget.record_budget_success();
    }
    budget.record_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
}

#[test]
fn omitted_retry_budget_keeps_attempt_seeded_credit() {
    let budget = RetryBudgetRuntime::new(3);
    assert!(budget.try_consume_retry());
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    budget.record_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    for _ in 0..16 {
        budget.record_success();
    }
    for _ in 0..16 {
        assert!(budget.try_consume_retry());
    }
    assert!(!budget.try_consume_retry());
}

#[test]
fn explicit_retry_budget_handles_max_accepted_burst() {
    let max_burst = u32::MAX / 100;
    let config = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: max_burst,
    };
    let configured = RetryBudgetRuntime::from_config(2, Some(&config));
    let cap = u64::from(max_burst) * 100;
    assert_eq!(configured.cap, cap);
    assert_eq!(configured.retry_cost, 100);
    assert_eq!(configured.credit_per_success, 100);

    // Seed directly at the boundaries: the maximum burst is checked by the
    // cap arithmetic above, not by millions of atomic updates.
    let at_cap = Arc::new(RetryBudgetRuntime {
        balance: AtomicU64::new(cap),
        cap,
        retry_cost: configured.retry_cost,
        credit_per_success: configured.credit_per_success,
        explicit: true,
    });
    at_cap.record_budget_success();
    assert_eq!(at_cap.balance.load(Ordering::Relaxed), cap);
    assert!(at_cap.try_consume_retry());
    assert_eq!(at_cap.balance.load(Ordering::Relaxed), cap - 100);

    let near_exhaustion = Arc::new(RetryBudgetRuntime {
        balance: AtomicU64::new(50),
        cap,
        retry_cost: configured.retry_cost,
        credit_per_success: configured.credit_per_success,
        explicit: true,
    });
    assert!(!near_exhaustion.try_consume_retry());
    near_exhaustion.record_budget_success();
    assert!(near_exhaustion.try_consume_retry());
    assert_eq!(near_exhaustion.balance.load(Ordering::Relaxed), 50);
    assert!(!near_exhaustion.try_consume_retry());
}

#[test]
fn explicit_retry_budget_grants_exactly_cap_under_concurrency() {
    let config = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: 4,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&config));
    for _ in 0..4 {
        budget.record_budget_success();
    }
    let granted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let budget = budget.as_ref();
            let granted = &granted;
            scope.spawn(move || {
                while budget.try_consume_retry() {
                    granted.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(granted.load(Ordering::Relaxed), 4);
}
