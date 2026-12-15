use super::ca::load_or_generate_ca;

#[test]
fn mitm_resolver_prewarm_populates_certificate_cache() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");
    let mitm = ca.mitm_config().expect("mitm");

    assert!(mitm.resolver.prewarm_server_name("example.com"));
    assert!(mitm.resolver.prewarm_server_name("example.com"));
}

#[test]
fn mitm_resolver_cached_lookup_does_not_issue_on_miss() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");
    let mitm = ca.mitm_config().expect("mitm");

    assert!(mitm.resolver.cached_server_name("example.com").is_none());
    assert!(mitm.resolver.prewarm_server_name("example.com"));
    assert!(mitm.resolver.cached_server_name("example.com").is_some());
}

#[test]
fn generated_ca_preserves_utc_day_boundaries_and_ten_year_validity() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("real CA directory");
    let earliest_day = time::OffsetDateTime::now_utc()
        .date()
        .midnight()
        .assume_utc()
        .unix_timestamp();
    let ca = load_or_generate_ca(dir.path()).expect("generate real CA");
    let latest_day = time::OffsetDateTime::now_utc()
        .date()
        .midnight()
        .assume_utc()
        .unix_timestamp();
    let (_, certificate) =
        x509_parser::parse_x509_certificate(&ca.ca_der).expect("parse generated CA");
    let validity = certificate.validity();
    let start = validity.not_before.timestamp();
    let end = validity.not_after.timestamp();
    assert!((earliest_day..=latest_day).contains(&start));
    assert_eq!(start.rem_euclid(86400), 0);
    assert_eq!(end.rem_euclid(86400), 0);
    assert_eq!(end - start, 3650 * 86400);
    let reloaded = load_or_generate_ca(dir.path()).expect("reload persisted CA");
    assert_eq!(reloaded.ca_der, ca.ca_der);
}
