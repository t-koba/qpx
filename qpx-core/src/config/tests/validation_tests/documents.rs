use super::*;

#[test]
fn load_config_rejects_invalid_documents() {
    assert_rejected([
        (
            "invalid-rate-limit-fields",
            format!(
                "{FORWARD_EDGE}\n  rate_limit:\n    enabled: true\n    experimental_rate_limit_fields: true\n    apply_to: [request]\n    key: global\n    requests:\n      rps: 10\n      burst: 10"
            ),
            "experimental_rate_limit_fields requires at least one fixed quota",
        ),
        (
            "disabled-rate-limit-fields",
            format!(
                "{FORWARD_EDGE}\n  rate_limit:\n    enabled: false\n    experimental_rate_limit_fields: true\n    apply_to: [request]\n    key: global\n    requests:\n      quota:\n        interval_secs: 60\n        amount: 10"
            ),
            "experimental_rate_limit_fields requires rate_limit.enabled",
        ),
        (
            "removed-ldap-auth",
            "edges: []\nsecurity:\n  auth:\n    ldap: {}".to_string(),
            "unknown field",
        ),
        (
            "duplicate-upstreams",
            format!(
                "{FORWARD_EDGE}\nupstreams:\n- name: egress\n  url: http://proxy-a.local:3128\n- name: egress\n  url: http://proxy-b.local:3128"
            ),
            "duplicate upstream name",
        ),
        (
            "invalid-connection-filter-action",
            format!(
                "{FORWARD_EDGE}\n  connection_filter:\n  - name: bad-filter\n    match:\n      src_ip:\n      - 127.0.0.1/32\n    action:\n      type: direct"
            ),
            "connection_filter rule bad-filter action.type must be block",
        ),
        (
            "invalid-connection-filter-host",
            format!(
                "{FORWARD_EDGE}\n  connection_filter:\n  - name: bad-filter\n    match:\n      host:\n      - example.com\n    action:\n      type: block"
            ),
            "connection_filter rule bad-filter must not match host",
        ),
        (
            "proxy-basic-ambiguous-user",
            format!("{FORWARD_EDGE}\n  upstream_proxy: https://a%3Ab@proxy.test"),
            "Basic user ID must not contain a colon",
        ),
        (
            "proxy-basic-control",
            format!("{FORWARD_EDGE}\nupstreams:\n- name: egress\n  url: https://a:%0D@proxy.test"),
            "control character in upstream Basic credentials",
        ),
        (
            "unknown-upstream-ref",
            "edges:\n- kind: forward\n  name: forward\n  listen: 127.0.0.1:18080\n  default_action:\n    type: proxy\n  upstream_proxy: typo-egress\nupstreams:\n- name: corp-egress\n  url: http://proxy-a.local:3128".to_string(),
            "references unknown upstream",
        ),
        (
            "missing-upstream-ref",
            "edges:\n- kind: forward\n  name: forward\n  listen: 127.0.0.1:18080\n  default_action:\n    type: proxy".to_string(),
            "action type Proxy requires action.upstream or edges[].upstream_proxy",
        ),
        (
            "missing-rule-upstream-ref",
            format!(
                "{FORWARD_EDGE}\n  rules:\n  - name: tunnel\n    match:\n      host:\n      - example.com\n    action:\n      type: tunnel"
            ),
            "edge forward rule tunnel: action type Tunnel requires action.upstream or edges[].upstream_proxy",
        ),
    ]);
}

#[test]
fn load_config_rejects_disabled_streaming_requirement() {
    let dir = unique_tmp_dir();
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg = dir.join("disabled-streaming-requirement.yaml");
    write_config(
        &cfg,
        r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  streaming_requirement: disabled
  default_action:
    type: block"#,
    )
    .expect("write");
    let err = load_config(&cfg).expect_err("must fail");
    fs::remove_dir_all(&dir).ok();
    assert!(
        err.to_string().contains("unknown variant `disabled`")
            || err.to_string().contains("streaming_requirement"),
        "unexpected error: {err}"
    );
}

#[test]
fn load_config_rejects_unknown_keys() {
    let dir = unique_tmp_dir();
    fs::create_dir_all(&dir).expect("mkdir");
    let cfg = dir.join("unknown-keys.yaml");
    write_config(
        &cfg,
        r#"edges:
- kind: forward
  name: forward
  unknown_edge_key: true
  listen: 127.0.0.1:18080
  default_action:
    type: direct
  rules:
  - name: typo-match
    match:
      hosts:
      - example.com
    action:
      type: direct"#,
    )
    .expect("write");
    let err = load_config(&cfg).expect_err("must fail");
    let error_chain = err
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        error_chain.contains("unknown config keys") || error_chain.contains("unknown field"),
        "unexpected error: {err}"
    );
    assert!(
        error_chain.contains("unknown_edge_key"),
        "unexpected error: {err}"
    );

    fs::remove_dir_all(&dir).ok();
}
