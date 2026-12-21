use anyhow::{Result, anyhow};
use qpx_core::config::{
    ActionKind, Config, EdgeConfig, IngressEdgeConfig, IngressEdgeMode, ReverseEdgeConfig,
    RuleConfig, TlsCertConfig,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct BuildCapabilities {
    pub(crate) mitm: bool,
    pub(crate) acme: bool,
    pub(crate) auth_basic: bool,
    pub(crate) tls_rustls: bool,
    pub(crate) tls_native: bool,
    pub(crate) http3: bool,
    pub(crate) http3_backend_h3: bool,
    pub(crate) http3_backend_qpx: bool,
}

impl BuildCapabilities {
    pub(crate) fn current() -> Self {
        Self {
            mitm: cfg!(feature = "mitm"),
            acme: cfg!(feature = "acme"),
            auth_basic: cfg!(feature = "auth-basic"),
            tls_rustls: cfg!(feature = "tls-rustls"),
            tls_native: cfg!(feature = "tls-native"),
            http3: cfg!(feature = "http3"),
            http3_backend_h3: cfg!(feature = "http3-backend-h3"),
            http3_backend_qpx: cfg!(feature = "http3-backend-qpx"),
        }
    }

    pub(crate) fn text_lines(self) -> [(&'static str, bool); 8] {
        [
            ("mitm", self.mitm),
            ("acme", self.acme),
            ("auth_basic", self.auth_basic),
            ("tls_rustls", self.tls_rustls),
            ("tls_native", self.tls_native),
            ("http3", self.http3),
            ("http3_backend_h3", self.http3_backend_h3),
            ("http3_backend_qpx", self.http3_backend_qpx),
        ]
    }
}

pub(crate) fn validate_build_capabilities(config: &Config, caps: &BuildCapabilities) -> Result<()> {
    let mut violations = Vec::new();

    validate_auth_capabilities(config, caps, &mut violations);
    validate_acme_capabilities(config, caps, &mut violations);

    for edge in &config.edges {
        match edge {
            EdgeConfig::Forward(edge) | EdgeConfig::Transparent(edge) => {
                validate_ingress_edge_capabilities(edge, caps, &mut violations);
            }
            EdgeConfig::Reverse(edge) => {
                validate_reverse_edge_capabilities(edge, caps, &mut violations);
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(
            "config requires build capabilities that are not enabled:\n{}",
            violations.join("\n")
        ))
    }
}

fn validate_auth_capabilities(
    config: &Config,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    if !caps.auth_basic && !config.security.auth.users.is_empty() {
        violations.push(
            "security.auth.users requires qpxd feature auth-basic for local auth".to_string(),
        );
    }
}

fn validate_acme_capabilities(
    config: &Config,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    if caps.acme {
        return;
    }
    if config.acme.is_some() {
        violations.push("acme config requires qpxd feature acme".to_string());
    }
}

fn validate_ingress_edge_capabilities(
    edge: &IngressEdgeConfig,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    let edge_kind = match edge.mode {
        IngressEdgeMode::Forward => "forward edge",
        IngressEdgeMode::Transparent => "transparent edge",
    };
    let edge_context = format!("{edge_kind} {}", edge.name);

    if edge
        .tls_inspection
        .as_ref()
        .map(|tls| tls.enabled)
        .unwrap_or(false)
        && !caps.mitm
    {
        violations.push(format!(
            "{edge_context} tls_inspection.enabled requires qpxd feature mitm"
        ));
    }

    validate_action_capabilities(&edge_context, &edge.default_action.kind, caps, violations);
    validate_rules_capabilities(&edge_context, edge.rules.as_slice(), caps, violations);

    if let Some(http3) = &edge.http3
        && http3.response_priority_enabled
    {
        validate_response_priority(
            &edge_context,
            http3.enabled && matches!(edge.mode, IngressEdgeMode::Forward),
            caps,
            violations,
        );
    }
    if edge.http3.as_ref().is_some_and(|http3| http3.enabled) {
        validate_http3_listener_capabilities(&edge_context, caps, violations);
        if edge
            .http3
            .as_ref()
            .and_then(|http3| http3.connect_ip.as_ref())
            .is_some_and(|connect_ip| connect_ip.enabled)
            && !caps.http3_backend_qpx
        {
            violations.push(format!(
                "{edge_context} http3.connect_ip.enabled requires qpxd feature http3-backend-qpx"
            ));
        }
        // Shared policy lives solely in root `connect_tcp`: an absent
        // `http3.connect_tcp_enabled` is automatic (H2 CONNECT-TCP plus
        // ordinary HTTP/3 on either backend; H3 CONNECT-TCP only on the qpx
        // backend), `Some(false)` disables only H3 CONNECT-TCP, and
        // `Some(true)` explicitly requests H3 CONNECT-TCP and fails closed
        // unless `http3.enabled`, root `connect_tcp.enabled`, and the qpx
        // backend are all present.
        let h3_connect_tcp_flag = edge
            .http3
            .as_ref()
            .and_then(|http3| http3.connect_tcp_enabled);
        if h3_connect_tcp_flag == Some(true) {
            let root_enabled = edge
                .connect_tcp
                .as_ref()
                .is_some_and(|connect_tcp| connect_tcp.enabled);
            if !root_enabled {
                violations.push(format!(
                    "{edge_context} http3.connect_tcp_enabled requires connect_tcp.enabled"
                ));
            }
            if !caps.http3_backend_qpx {
                violations.push(format!(
                    "{edge_context} HTTP/3 CONNECT-TCP requires qpxd feature http3-backend-qpx"
                ));
            }
        }
        if matches!(edge.mode, IngressEdgeMode::Forward) && !caps.mitm {
            violations.push(format!(
                "{edge_context} http3.enabled currently requires qpxd feature mitm for generated forward HTTP/3 TLS certificates"
            ));
        }
    }
    // Fail closed when H3 CONNECT-TCP is explicitly requested without an
    // enabled HTTP/3 listener (the guard above only runs when enabled).
    if edge
        .http3
        .as_ref()
        .and_then(|http3| http3.connect_tcp_enabled)
        == Some(true)
        && !edge
            .http3
            .as_ref()
            .map(|http3| http3.enabled)
            .unwrap_or(false)
    {
        violations.push(format!(
            "{edge_context} http3.connect_tcp_enabled requires http3.enabled"
        ));
    }
}

fn validate_reverse_edge_capabilities(
    edge: &ReverseEdgeConfig,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    let edge_context = format!("reverse edge {}", edge.name);
    if edge.tls.is_some() && !caps.tls_rustls && !caps.tls_native {
        violations.push(format!(
            "{edge_context} tls requires qpxd feature tls-rustls or tls-native"
        ));
    }

    if let Some(tls) = edge.tls.as_ref() {
        for cert in &tls.certificates {
            validate_reverse_tls_certificate_capabilities(&edge_context, cert, caps, violations);
        }
    }

    if let Some(http3) = &edge.http3
        && http3.response_priority_enabled
    {
        validate_response_priority(
            &edge_context,
            http3.enabled && http3.passthrough_upstreams.is_empty(),
            caps,
            violations,
        );
    }
    if edge.http3.as_ref().is_some_and(|http3| http3.enabled) {
        validate_http3_listener_capabilities(&edge_context, caps, violations);
    }
}

fn validate_reverse_tls_certificate_capabilities(
    edge_context: &str,
    cert: &TlsCertConfig,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    if caps.acme {
        return;
    }
    if cert.cert.is_none() && cert.key.is_none() && cert.pkcs12.is_none() {
        violations.push(format!(
            "{edge_context} tls certificate {} uses ACME-managed material and requires qpxd feature acme",
            cert.sni
        ));
    }
}

fn validate_rules_capabilities(
    edge_context: &str,
    rules: &[RuleConfig],
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    for rule in rules {
        let rule_context = format!("{edge_context} rule {}", rule.name);
        if let Some(action) = rule.action.as_ref() {
            validate_action_capabilities(&rule_context, &action.kind, caps, violations);
        }
        if let Some(auth) = rule.auth.as_ref() {
            for provider in &auth.require {
                match provider.as_str() {
                    "local" if !caps.auth_basic => violations.push(format!(
                        "{rule_context} auth.require local requires qpxd feature auth-basic"
                    )),
                    "local" => {}
                    _ => violations.push(format!(
                        "{rule_context} auth.require provider {provider:?} is unsupported; only local Basic auth is available"
                    )),
                }
            }
        }
    }
}

fn validate_action_capabilities(
    context: &str,
    kind: &ActionKind,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    if matches!(kind, ActionKind::Inspect) && !caps.mitm {
        violations.push(format!(
            "{context} action inspect requires qpxd feature mitm"
        ));
    }
}

fn validate_response_priority(
    context: &str,
    terminates: bool,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    if !terminates {
        violations.push(format!("{context} http3.response_priority_enabled requires http3.enabled on a forward or terminating reverse edge"));
    } else if !caps.http3_backend_qpx {
        violations.push(format!(
            "{context} http3.response_priority_enabled requires qpxd feature http3-backend-qpx"
        ));
    }
}

fn validate_http3_listener_capabilities(
    context: &str,
    caps: &BuildCapabilities,
    violations: &mut Vec<String>,
) {
    if !caps.http3 {
        violations.push(format!(
            "{context} http3.enabled requires qpxd feature http3"
        ));
    }
    if !caps.tls_rustls {
        violations.push(format!(
            "{context} http3.enabled requires qpxd feature tls-rustls"
        ));
    }
}

#[cfg(test)]
mod tests {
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
        validate_build_capabilities(&config, &caps)
            .expect("H2 CONNECT-TCP is transport independent");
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
}
