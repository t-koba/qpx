use super::*;
use crate::http::dispatch::DispatchAuditContext;
use crate::http::protocol::base_fields::{BaseRequestContext, extract_base_request_fields};
use crate::reverse::router::ReverseRouter;
use crate::reverse::transport::ReverseConnInfo;
use crate::runtime::Runtime;
use crate::test_util::{changed_host_control, uri_rewrite_registry};
use qpx_core::http_message::Request;
use qpx_http::body::Body;

#[tokio::test]
async fn reverse_modules_pin_routing_authority_before_host_control() {
    for tls in [false, true] {
        let scheme = if tls { "https" } else { "http" };
        let port = if tls { 443 } else { 80 };
        let other_scheme = if tls { "http" } else { "https" };
        let other_port = if tls { 80 } else { 443 };
        for (original, host, target_scheme) in [
            ("/old".to_owned(), Some("selected.test"), None),
            (
                format!("{scheme}://selected.test/old"),
                Some("selected.test"),
                Some(scheme),
            ),
            (
                format!("{other_scheme}://selected.test/old"),
                Some("selected.test"),
                Some(other_scheme),
            ),
            (format!("{scheme}://selected.test/old"), None, Some(scheme)),
            ("/old".to_owned(), None, None),
        ] {
            let selected_authority = if !original.starts_with('/') || host.is_some() {
                Some("selected.test")
            } else if tls {
                Some("sni.test")
            } else {
                None
            };
            let request_scheme = target_scheme.unwrap_or(scheme);
            let request_port = if request_scheme == "https" { 443 } else { 80 };
            for (rewrite, allowed) in [
                (format!("{request_scheme}://changed.test/new"), false),
                ("/new?q=1".to_owned(), true),
                (
                    format!("{request_scheme}://SELECTED.test:{request_port}/new?q=1"),
                    selected_authority == Some("selected.test"),
                ),
                (
                    format!("{request_scheme}://sni.test/new"),
                    selected_authority == Some("sni.test"),
                ),
                (
                    format!("{other_scheme}://SELECTED.test:{other_port}/new?q=1"),
                    selected_authority == Some("selected.test") && request_scheme == other_scheme,
                ),
            ] {
                let registry = uri_rewrite_registry(
                    &rewrite,
                    if original.starts_with('/') {
                        "changed.test"
                    } else {
                        "selected.test"
                    },
                );
                let runtime = Runtime::with_http_module_registry(
                    serde_yaml::from_str("{}").unwrap(),
                    registry.clone(),
                )
                .unwrap();
                let state = runtime.state();
                let config = serde_yaml::from_str(
                    "name: test\nlisten: 127.0.0.1:0\nroutes:\n  - name: selected\n    match: {}\n    target: { type: upstream, upstreams: [backend] }\n    http_modules: [{ type: rewrite }]",
                ).unwrap();
                let upstreams = vec![
                    serde_yaml::from_str("name: backend\nurl: http://127.0.0.1:8080").unwrap(),
                ];
                let router = ReverseRouter::new(config, &upstreams, &registry).unwrap();
                let route = router.route_at(0).unwrap();
                let mut request = http::Request::builder().uri(&original);
                if let Some(host) = host {
                    request = request.header(http::header::HOST, host);
                }
                let req = Request::from_http(request.body(Body::empty()).unwrap());
                let mut conn = ReverseConnInfo::plain("127.0.0.1:1234".parse().unwrap(), port);
                conn.tls_terminated = tls;
                conn.tls_sni = tls.then(|| "sni.test".into());
                let base = extract_base_request_fields(
                    &req,
                    BaseRequestContext {
                        shared_sni: conn.tls_sni.clone(),
                        scheme: Some(if tls {
                            http::uri::Scheme::HTTPS
                        } else {
                            http::uri::Scheme::HTTP
                        }),
                        ..Default::default()
                    },
                );
                let audit = DispatchAuditContext::new(
                    None,
                    ProxyKind::Reverse,
                    None,
                    conn.remote_addr,
                    http::Method::GET,
                    None,
                    Default::default(),
                );
                let result = prepare_reverse_modules(ReverseModuleInput {
                    base: &base,
                    req,
                    state: &state,
                    conn: &conn,
                    route,
                    reverse_name: "test",
                    proxy_name: "test",
                    identity: &Default::default(),
                    route_headers: Some(&changed_host_control()),
                    cache_bypass: false,
                    audit_ctx: &audit,
                })
                .await;
                if allowed {
                    let ReverseModuleOutcome::Response(response) = result.unwrap() else {
                        panic!("module response")
                    };
                    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
                } else {
                    let Err(err) = result else {
                        panic!("authority rewrite accepted: {original} -> {rewrite}")
                    };
                    assert!(err.to_string().contains("request URI authority changed"));
                }
            }
        }
    }
}
