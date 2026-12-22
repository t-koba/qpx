use super::*;

#[test]
fn reverse_router_rejects_compiled_route_count_mismatch() {
    let (cfg, compiled, registry) = compiled_reverse_fixture(false);
    let mut bad = compiled.clone();
    bad.routes = Vec::new().into();

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &bad,
    ));
    assert!(err.to_string().contains("compiled route count mismatch"));
}

#[test]
fn reverse_router_rejects_compiled_route_identity_mismatch() {
    let (mut cfg, compiled, registry) = compiled_reverse_fixture(false);
    cfg.routes[0].name = Some("changed".to_string());

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &compiled,
    ));
    assert!(err.to_string().contains("route id mismatch"));
}

#[test]
fn reverse_router_rejects_compiled_route_target_kind_mismatch() {
    let (cfg, compiled, registry) = compiled_reverse_fixture(false);
    let mut routes = compiled.routes.to_vec();
    routes[0].target = CompiledReverseRouteTarget::LocalResponse { status: 204 };
    let mut bad = compiled.clone();
    bad.routes = routes.into();

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &bad,
    ));
    assert!(err.to_string().contains("route target kind mismatch"));
}

#[test]
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
fn reverse_router_rejects_compiled_tls_passthrough_count_mismatch() {
    let (cfg, compiled, registry) = compiled_reverse_fixture(true);
    let mut bad = compiled.clone();
    bad.tls_passthrough_routes = Vec::new().into();

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &bad,
    ));
    assert!(
        err.to_string()
            .contains("compiled TLS passthrough route count mismatch")
    );
}
