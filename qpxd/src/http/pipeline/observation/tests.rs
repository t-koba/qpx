use super::*;
use http::{HeaderMap, HeaderValue};
use qpx_core::config::{
    ActionConfig, ActionKind, HeaderMatch, MatchConfig, RpcMatchConfig, RuleConfig,
};

fn test_engine(rules: Vec<RuleConfig>) -> RuleEngine {
    RuleEngine::new(
        rules,
        ActionConfig {
            kind: ActionKind::Block,
            upstream: None,
            local_response: None,
        },
    )
    .expect("engine")
}

fn rule(name: &str, r#match: MatchConfig) -> RuleConfig {
    RuleConfig {
        name: name.to_string(),
        r#match: Some(r#match),
        auth: None,
        action: None,
        headers: None,
        rate_limit: None,
    }
}

#[test]
fn header_match_prevents_later_size_rule_from_forcing_observation() {
    let engine = test_engine(vec![
        rule(
            "header-only",
            MatchConfig {
                headers: vec![HeaderMatch {
                    name: "x-mode".to_string(),
                    value: Some("fast".to_string()),
                    regex: None,
                }],
                ..Default::default()
            },
        ),
        rule(
            "size-later",
            MatchConfig {
                request_size: vec![">=1".to_string()],
                ..Default::default()
            },
        ),
    ]);
    let mut headers = HeaderMap::new();
    headers.insert("x-mode", HeaderValue::from_static("fast"));
    let ctx = RuleMatchContext {
        headers: Some(qpx_core::http_content_length::HeaderView::new(&headers)),
        ..Default::default()
    };
    assert!(staged_request_observation_requirements(&engine, &ctx).is_none());
}

#[test]
fn matching_size_rule_returns_size_requirement() {
    let engine = test_engine(vec![rule(
        "size-first",
        MatchConfig {
            method: vec!["GET".to_string()],
            request_size: vec![">=1".to_string()],
            ..Default::default()
        },
    )]);
    let ctx = RuleMatchContext {
        method: Some("GET"),
        ..Default::default()
    };
    let requirements = staged_request_observation_requirements(&engine, &ctx).expect("observation");
    assert!(requirements.needs_size);
    assert!(!requirements.needs_body);
    assert!(!requirements.needs_rpc);
}

#[test]
fn later_matching_rules_contribute_observation_requirements() {
    let engine = test_engine(vec![
        rule(
            "size-first",
            MatchConfig {
                method: vec!["GET".to_string()],
                request_size: vec![">=1".to_string()],
                ..Default::default()
            },
        ),
        rule(
            "rpc-later",
            MatchConfig {
                method: vec!["GET".to_string()],
                rpc: Some(RpcMatchConfig {
                    method: vec!["Lookup".to_string()],
                    streaming: vec!["client".to_string()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    ]);
    let ctx = RuleMatchContext {
        method: Some("GET"),
        rpc_method: Some("Lookup"),
        ..Default::default()
    };
    let requirements = staged_request_observation_requirements(&engine, &ctx).expect("observation");
    assert!(requirements.needs_size);
    assert!(requirements.needs_rpc);
    assert!(requirements.needs_body);
}

#[test]
fn non_matching_observation_rule_requires_nothing() {
    let engine = test_engine(vec![rule(
        "other-host-size",
        MatchConfig {
            host: vec!["other.example".to_string()],
            request_size: vec![">=1".to_string()],
            ..Default::default()
        },
    )]);
    let ctx = RuleMatchContext {
        host: Some("example.com"),
        ..Default::default()
    };
    assert!(staged_request_observation_requirements(&engine, &ctx).is_none());
}
