use super::{declared_stdin_bytes, split_script_name_path_info, verified_context_env};
use crate::config::VerifiedContextMode;
use qpx_core::ipc::meta::VerifiedIdentityContext;

#[test]
fn invalid_uri_diagnostic_omits_userinfo() {
    let config = serde_json::from_str::<crate::config::QpxfConfig>("{}").unwrap();
    let router = crate::router::Router::new(&config).unwrap();
    let meta = serde_json::from_value(serde_json::json!({
        "method": "GET",
        "uri": "http://synthetic-user:synthetic-pass@host/invalid target",
        "server_protocol": "HTTP/1.1",
        "headers": [], "params": {}
    }))
    .unwrap();
    let err = match super::plan_ipc_request(meta, &router, 1024 * 1024, 1024) {
        Err(err) => err,
        Ok(_) => panic!("invalid URI must fail"),
    };
    let diagnostic = format!("{err:?}");
    assert!(diagnostic.contains("invalid IPC request URI"));
    assert!(!diagnostic.contains("synthetic-user"));
    assert!(!diagnostic.contains("synthetic-pass"));
}

#[test]
fn ipc_plan_preserves_routing_cgi_joins_and_length_validation() {
    let config = serde_json::from_value(serde_json::json!({
        "handlers": [{
            "match": {"path_prefix": "/app", "host": "first.test"},
            "backend": {"type": "scgi", "address": "127.0.0.1:9000"}
        }]
    }))
    .unwrap();
    let router = crate::router::Router::new(&config).unwrap();
    let meta: qpx_core::ipc::meta::IpcRequestMeta = serde_json::from_value(serde_json::json!({
        "method": "POST", "uri": "https://uri.test/app/path?q=1",
        "server_protocol": "HTTP/2", "params": {},
        "headers": [
            ["HOST", "first.test:8080"], ["Host", "ignored.test"],
            ["Content-Type", "text/plain"], ["content-type", "ignored/type"],
            ["X-Dup", "first"], ["x-dup", "second"],
            ["Cookie", "a=1"], ["COOKIE", "b=2"],
            ["Content-Length", "5"], ["content-length", "5, 5"]
        ]
    }))
    .unwrap();
    let plan = match super::plan_ipc_request(meta.clone(), &router, 1024, 1024).unwrap() {
        Ok(plan) => plan,
        Err(response) => panic!("unexpected status {}", response.status),
    };
    assert_eq!(plan.expected_stdin_bytes, Some(5));
    let req = plan.cgi_req;
    assert_eq!(req.script_name, "/app");
    assert_eq!(req.path_info, "/path");
    assert_eq!(req.query_string, "q=1");
    assert_eq!(req.server_name, "first.test");
    assert_eq!(req.server_port, 8080);
    assert_eq!(req.content_type, "text/plain");
    assert_eq!(req.declared_content_length, Some(5));
    let env = req.cgi_environment().into_variables();
    assert_eq!(env["HTTP_HOST"], "first.test:8080, ignored.test");
    assert_eq!(env["HTTP_X_DUP"], "first, second");
    assert_eq!(env["HTTP_COOKIE"], "a=1; b=2");
    assert_eq!(env["CONTENT_TYPE"], "text/plain");
    assert_eq!(env["CONTENT_LENGTH"], "5");
    for invalid in ["6", "+5", "nope"] {
        let mut rejected = meta.clone();
        rejected
            .headers
            .push(("Content-Length".into(), invalid.into()));
        match super::plan_ipc_request(rejected, &router, 1024, 1024).unwrap() {
            Err(response) => assert_eq!(response.status, 400),
            Ok(_) => panic!("invalid length accepted"),
        }
    }
}

#[test]
fn declared_content_length_accepts_repeated_equal_values() {
    let headers = vec![
        ("Content-Length".to_string(), "5".to_string()),
        ("content-length".to_string(), "5, 5".to_string()),
    ];
    assert_eq!(
        declared_stdin_bytes(&qpx_core::ipc::meta::IpcRequestHeaders::from_pairs(headers))
            .expect("length"),
        Some(5)
    );
}

#[test]
fn declared_content_length_rejects_conflicting_values() {
    let headers = vec![
        ("Content-Length".to_string(), "5".to_string()),
        ("content-length".to_string(), "6".to_string()),
    ];
    assert!(
        declared_stdin_bytes(&qpx_core::ipc::meta::IpcRequestHeaders::from_pairs(headers)).is_err()
    );
}

#[test]
fn declared_content_length_rejects_invalid_values() {
    let headers = vec![("Content-Length".to_string(), "nope".to_string())];
    assert!(
        declared_stdin_bytes(&qpx_core::ipc::meta::IpcRequestHeaders::from_pairs(headers)).is_err()
    );
}

#[test]
fn declared_content_length_rejects_a_signed_value() {
    // The owner's grammar is `1*DIGIT`, so a leading plus sign names no
    // length and the request is refused.
    let headers = vec![("Content-Length".to_string(), "+5".to_string())];
    assert!(
        declared_stdin_bytes(&qpx_core::ipc::meta::IpcRequestHeaders::from_pairs(headers)).is_err()
    );
}

#[test]
fn splits_script_name_and_path_info_after_matched_prefix() {
    let (script_name, path_info) =
        split_script_name_path_info("/cgi-bin/app/foo/bar", Some("/cgi-bin/"));
    assert_eq!(script_name, "/cgi-bin/app");
    assert_eq!(path_info, "/foo/bar");
}

#[test]
fn treats_non_slash_terminated_prefix_as_script_name() {
    let (script_name, path_info) =
        split_script_name_path_info("/cgi-bin/nested/app/foo", Some("/cgi-bin/nested/app"));
    assert_eq!(script_name, "/cgi-bin/nested/app");
    assert_eq!(path_info, "/foo");
}

#[test]
fn exact_non_slash_terminated_prefix_is_script_name() {
    let (script_name, path_info) =
        split_script_name_path_info("/cgi-bin/nested/app", Some("/cgi-bin/nested/app"));
    assert_eq!(script_name, "/cgi-bin/nested/app");
    assert_eq!(path_info, "");
}

#[test]
fn splits_without_matched_prefix() {
    let (script_name, path_info) = split_script_name_path_info("/app/foo", None);
    assert_eq!(script_name, "/app");
    assert_eq!(path_info, "/foo");
}

#[test]
fn verified_identity_requires_explicit_handler_opt_in() {
    let identity = VerifiedIdentityContext {
        subject: Some("alice".to_string()),
        groups: vec!["finance".to_string()],
        ..Default::default()
    };
    assert!(
        verified_context_env(Some(&identity), None, VerifiedContextMode::None)
            .unwrap()
            .is_empty()
    );
    let env = verified_context_env(Some(&identity), None, VerifiedContextMode::CgiEnv).unwrap();
    assert_eq!(env["QPX_VERIFIED_SUBJECT"], "alice");
    assert_eq!(env["QPX_VERIFIED_GROUPS_JSON"], "[\"finance\"]");
}
