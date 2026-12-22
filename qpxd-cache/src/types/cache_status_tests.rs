use super::{CacheWritebackAdmission, CachedBody, CachedResponseEnvelope, cache_status_header};
use std::sync::{Arc, OnceLock};

#[test]
fn generated_cache_status_shapes_are_rfc_9651_lists() {
    for (state, ttl) in [
        ("HIT", None),
        ("HIT", Some(0)),
        ("HIT", Some(999_999_999_999_999)),
        ("MISS", None),
        ("BYPASS", None),
        ("REVALIDATED", None),
    ] {
        let value = cache_status_header(state, ttl).expect("build Cache-Status");
        qpx_http::structured_fields::parse_list(value.as_bytes())
            .expect("parse generated Cache-Status");
    }
    let saturated = cache_status_header("HIT", Some(u64::MAX)).expect("clamped ttl");
    assert_eq!(
        saturated.to_str().expect("valid header text"),
        "qpx; hit; ttl=999999999999999"
    );
    qpx_http::structured_fields::parse_list(saturated.as_bytes())
        .expect("parse clamped Cache-Status");
}

#[test]
fn cache_writeback_admission_is_bounded_and_recovers_capacity() {
    for (admission, capacity) in [
        (CacheWritebackAdmission::with_default_capacity(), 16),
        (CacheWritebackAdmission::with_capacity(2).unwrap(), 2),
    ] {
        let mut permits = (0..capacity)
            .map(|_| admission.try_acquire().expect("writeback permit"))
            .collect::<Vec<_>>();

        assert!(admission.try_acquire().is_none());
        permits.pop();
        assert!(admission.try_acquire().is_some());
    }
}

#[test]
fn cache_writeback_admission_rejects_invalid_capacity_before_constructing_semaphore() {
    use tokio::sync::Semaphore;

    assert!(CacheWritebackAdmission::with_capacity(0).is_err());
    assert!(CacheWritebackAdmission::with_capacity(Semaphore::MAX_PERMITS + 1).is_err());
    assert!(CacheWritebackAdmission::with_capacity(Semaphore::MAX_PERMITS).is_ok());
}

#[test]
fn age_dependent_response_fields_are_shared_only_for_an_exact_value_set() {
    let envelope = CachedResponseEnvelope {
        status: 200,
        headers: crate::types::CachedHeaders::from_pairs(Vec::new()),
        body: CachedBody::default(),
        body_len: 0,
        stored_at_ms: 0,
        initial_age_secs: 0,
        response_delay_secs: 0,
        freshness_lifetime_secs: 60,
        vary_headers: Vec::new(),
        vary_values: Vec::new(),
        response_directives: OnceLock::new(),
        date_is_origin: false,
        response_header_values: OnceLock::new(),
    };

    let first = envelope
        .response_header_values("HIT", 7, Some(53))
        .expect("first response fields");
    let first_cached = envelope
        .response_header_values
        .get()
        .expect("initialized response field cache")
        .load_full()
        .expect("first cached response fields");
    let repeated = envelope
        .response_header_values("HIT", 7, Some(53))
        .expect("repeated response fields");
    let repeated_cached = envelope
        .response_header_values
        .get()
        .expect("initialized response field cache")
        .load_full()
        .expect("repeated cached response fields");
    let advanced = envelope
        .response_header_values("HIT", 8, Some(52))
        .expect("advanced response fields");

    assert!(Arc::ptr_eq(&first_cached, &repeated_cached));
    assert_eq!(first, repeated);
    assert_ne!(first, advanced);
    assert_eq!(advanced.0, "8");
    assert_eq!(advanced.1, "qpx; hit; ttl=52");
}
