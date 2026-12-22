use super::*;

fn caps_all() -> BuildCapabilities {
    BuildCapabilities {
        mitm: true,
        acme: true,
        auth_basic: true,
        tls_rustls: true,
        tls_native: false,
        http3: true,
        http3_backend_h3: true,
        http3_backend_qpx: true,
    }
}

fn load_config(yaml: &str) -> Config {
    qpx_core::config::load_config_value(
        serde_yaml::from_str(yaml).expect("yaml"),
        "capability test",
    )
    .expect("config")
}

#[test]
fn rejects_config_that_needs_absent_build_capabilities() {
    type Adjust = fn(&mut BuildCapabilities);
    let cases: [(&str, &str, Adjust, &str); 9] = [
        (
            "tls-inspection-without-mitm",
            r#"
edges:
- kind: forward
  name: egress
  listen: 127.0.0.1:8080
  tls_inspection:
    enabled: true
  default_action:
    type: direct
"#,
            |caps| caps.mitm = false,
            "forward edge egress tls_inspection.enabled requires qpxd feature mitm",
        ),
        (
            "inspect-action-without-mitm",
            r#"
edges:
- kind: transparent
  name: transparent
  listen: 127.0.0.1:18080
  tls_inspection:
    enabled: true
  default_action:
    type: block
  rules:
  - name: inspect-example
    action:
      type: inspect
"#,
            |caps| caps.mitm = false,
            "transparent edge transparent rule inspect-example action inspect requires qpxd feature mitm",
        ),
        (
            "auth-features-not-built",
            r#"
security:
  auth:
    users:
    - username: alice
      password: secret
edges:
- kind: forward
  name: egress
  listen: 127.0.0.1:8080
  default_action:
    type: block
  rules:
  - name: require-local
    auth:
      require: [local]
    action:
      type: direct
"#,
            |caps| caps.auth_basic = false,
            "security.auth.users requires qpxd feature auth-basic",
        ),
        (
            "acme-without-feature",
            r#"
acme:
  enabled: true
  email: ops@example.com
  terms_of_service_agreed: true
  directory_url: https://acme.example/directory
  http01_listen: 127.0.0.1:18081
state_dir: /tmp/qpx-capability-test
edges:
- kind: reverse
  name: site
  listen: 127.0.0.1:8443
  tls:
    certificates:
    - sni: site.example.com
  routes:
  - match:
      host: [site.example.com]
    target:
      type: upstream
      upstreams: [http://127.0.0.1:8080]
"#,
            |caps| caps.acme = false,
            "acme config requires qpxd feature acme",
        ),
        (
            "http3-without-http3-rustls-and-mitm",
            r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  http3:
    enabled: true
    listen: 127.0.0.1:8443
"#,
            |caps| {
                caps.http3 = false;
                caps.tls_rustls = false;
                caps.mitm = false;
            },
            "forward edge forward-h3 http3.enabled requires qpxd feature http3",
        ),
        (
            "h3-connect-tcp-without-qpx-backend",
            r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
  http3:
    enabled: true
    listen: 127.0.0.1:8443
    connect_tcp_enabled: true
"#,
            |caps| caps.http3_backend_qpx = false,
            "forward edge forward-h3 HTTP/3 CONNECT-TCP requires qpxd feature http3-backend-qpx",
        ),
        (
            "h3-connect-tcp-without-root-policy",
            r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  http3:
    enabled: true
    listen: 127.0.0.1:8443
    connect_tcp_enabled: true
"#,
            |_| {},
            "forward edge forward-h3 http3.connect_tcp_enabled requires connect_tcp.enabled",
        ),
        (
            "h3-connect-tcp-without-http3",
            r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
  http3:
    enabled: false
    connect_tcp_enabled: true
"#,
            |_| {},
            "forward edge forward-h3 http3.connect_tcp_enabled requires http3.enabled",
        ),
        (
            "reverse-tls-without-backend",
            r#"
edges:
- kind: reverse
  name: site
  listen: 127.0.0.1:8443
  tls:
    certificates:
    - sni: site.example.com
      cert: /tmp/site.crt
      key: /tmp/site.key
  routes:
  - match:
      host: [site.example.com]
    target:
      type: upstream
      upstreams: [http://127.0.0.1:8080]
"#,
            |caps| {
                caps.tls_rustls = false;
                caps.tls_native = false;
            },
            "reverse edge site tls requires qpxd feature tls-rustls or tls-native",
        ),
    ];
    for (name, yaml, adjust, expected) in cases {
        let mut caps = caps_all();
        adjust(&mut caps);
        let config = load_config(yaml);
        let err = validate_build_capabilities(&config, &caps).expect_err(name);
        assert!(
            err.to_string().contains(expected),
            "{name}: expected {expected:?} in {err}"
        );
    }
}

#[test]
fn accepts_config_when_capabilities_are_present() {
    let config = load_config(
        r#"
security:
  auth:
    users:
    - username: alice
      password: secret
edges:
- kind: forward
  name: egress
  listen: 127.0.0.1:8080
  tls_inspection:
    enabled: true
  default_action:
    type: inspect
"#,
    );
    validate_build_capabilities(&config, &caps_all()).expect("capabilities");
}

#[test]
fn response_priority_requires_qpx_on_both_edges() {
    let config = serde_yaml::from_str(
        r#"
edges:
- kind: forward
  name: proxy
  listen: 127.0.0.1:8080
  default_action: {type: direct}
  http3: {enabled: true, response_priority_enabled: true}
- kind: reverse
  name: site
  listen: 127.0.0.1:8443
  http3: {enabled: true, response_priority_enabled: true}
"#,
    )
    .expect("edge config");
    let mut caps = caps_all();
    validate_build_capabilities(&config, &caps).expect("qpx");
    caps.http3_backend_qpx = false;
    let err = validate_build_capabilities(&config, &caps)
        .unwrap_err()
        .to_string();
    for edge in ["forward edge proxy", "reverse edge site"] {
        assert!(
            err.contains(&format!(
                "{edge} http3.response_priority_enabled requires qpxd feature http3-backend-qpx"
            )),
            "{err}"
        );
    }

    let unsupported = serde_yaml::from_str(
        r#"
edges:
- kind: forward
  name: disabled
  listen: 127.0.0.1:8080
  default_action: {type: direct}
  http3: {enabled: false, response_priority_enabled: true}
- kind: transparent
  name: intercept
  listen: 127.0.0.1:8081
  default_action: {type: direct}
  http3: {enabled: true, response_priority_enabled: true}
- kind: reverse
  name: passthrough
  listen: 127.0.0.1:8443
  http3: {enabled: true, response_priority_enabled: true, passthrough_upstreams: [origin]}
"#,
    )
    .expect("edge config");
    let err = validate_build_capabilities(&unsupported, &caps_all())
        .unwrap_err()
        .to_string();
    for edge in [
        "forward edge disabled",
        "transparent edge intercept",
        "reverse edge passthrough",
    ] {
        assert!(err.contains(&format!("{edge} http3.response_priority_enabled requires http3.enabled on a forward or terminating reverse edge")), "{err}");
    }
}

#[test]
fn h2_connect_tcp_does_not_require_an_http3_backend() {
    let mut caps = caps_all();
    caps.http3 = false;
    caps.http3_backend_h3 = false;
    caps.http3_backend_qpx = false;
    let config = load_config(
        r#"
edges:
- kind: forward
  name: h2-only
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
"#,
    );
    validate_build_capabilities(&config, &caps).expect("H2 CONNECT-TCP is transport independent");
}

#[test]
fn mixed_h2_connect_tcp_with_plain_http3_needs_no_h3_backend() {
    // Auditor finding: root `connect_tcp` (H2) alongside ordinary HTTP/3
    // must be accepted on the `http3-backend-h3` build when no
    // explicit H3 CONNECT-TCP is requested.
    let mut caps = caps_all();
    caps.http3_backend_qpx = false;
    let config = load_config(
        r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
  http3:
    enabled: true
    listen: 127.0.0.1:8443
"#,
    );
    validate_build_capabilities(&config, &caps)
        .expect("automatic H3 CONNECT-TCP must not reject H2 CONNECT-TCP");
}

#[test]
fn explicit_false_disables_only_h3_connect_tcp() {
    let mut caps = caps_all();
    caps.http3_backend_qpx = false;
    let config = load_config(
        r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
  http3:
    enabled: true
    listen: 127.0.0.1:8443
    connect_tcp_enabled: false
"#,
    );
    validate_build_capabilities(&config, &caps)
        .expect("explicit false disables only H3 CONNECT-TCP");
}

#[test]
fn accepts_explicit_h3_connect_tcp_on_qpx_backend() {
    let caps = caps_all();
    let config = load_config(
        r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
  http3:
    enabled: true
    listen: 127.0.0.1:8443
    connect_tcp_enabled: true
"#,
    );
    validate_build_capabilities(&config, &caps)
        .expect("explicit H3 CONNECT-TCP is supported on the qpx backend");
}
