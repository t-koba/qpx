use super::*;

/// The forward edge shared by the observability config documents below.
const FORWARD_EDGE: &str = "\
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  default_action:
    type: direct";

/// Writes `yaml` into a fresh temporary directory, loads it and removes the
/// directory again.
fn load_yaml(name: &str, yaml: &str) -> Result<Config, ConfigLoadError> {
    let dir = unique_tmp_dir();
    fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join(name);
    write_config(&path, yaml).expect("write");
    let loaded = load_config(&path);
    fs::remove_dir_all(&dir).ok();
    loaded
}

/// Every case must fail to load with a message containing `expected`.
fn assert_rejected(cases: impl IntoIterator<Item = (&'static str, String, &'static str)>) {
    for (name, yaml, expected) in cases {
        let err = load_yaml(&format!("{name}.yaml"), &yaml).expect_err(name);
        assert!(
            err.to_string().contains(expected),
            "{name}: unexpected error: {err}"
        );
    }
}

#[test]
fn load_config_rejects_invalid_observability_settings() {
    assert_rejected([
        (
            "invalid-metrics-prefix",
            format!("{FORWARD_EDGE}\nidentity:\n  metrics_prefix: 1bad"),
            "identity.metrics_prefix must start with [A-Za-z_:]",
        ),
        (
            "zero-metrics-io-timeout",
            format!(
                "{FORWARD_EDGE}\ntelemetry:\n  metrics:\n    listen: 127.0.0.1:19090\n    io_timeout_ms: 0"
            ),
            "metrics.io_timeout_ms must be >= 1",
        ),
        (
            "empty-message",
            format!("{FORWARD_EDGE}\nmessages:\n  proxy_error: ''"),
            "messages.proxy_error must not be empty",
        ),
        (
            "otel-without-endpoint",
            format!("{FORWARD_EDGE}\ntelemetry:\n  otel:\n    enabled: true"),
            "otel.endpoint must be set when otel.enabled=true",
        ),
    ]);
}

#[test]
fn load_config_accepts_valid_metrics_io_timeout() {
    let loaded = load_yaml(
        "valid-metrics-io-timeout.yaml",
        &format!(
            "{FORWARD_EDGE}\ntelemetry:\n  metrics:\n    listen: 127.0.0.1:19090\n    io_timeout_ms: 100"
        ),
    )
    .expect("load config");
    assert_eq!(
        loaded
            .telemetry
            .metrics
            .as_ref()
            .expect("metrics")
            .io_timeout_ms,
        Some(100)
    );
}

#[test]
fn load_config_allows_empty_exporter_shm_path() {
    for enabled in [true, false] {
        let loaded = load_yaml(
            "exporter.yaml",
            &format!(
                "{FORWARD_EDGE}\ntelemetry:\n  exporter:\n    enabled: {enabled}\n    shm_path: ''"
            ),
        )
        .expect("load config");
        assert!(loaded.telemetry.exporter.is_some());
    }
}

#[test]
fn load_config_allows_access_and_audit_logs() {
    let loaded = load_yaml(
        "logs.yaml",
        &format!(
            "{FORWARD_EDGE}\ntelemetry:\n  system_log:\n    level: info\n    format: json\n  access_log:\n    enabled: true\n    path: /tmp/qpx-access.log\n    format: json\n    rotation: daily\n    rotation_count: 30\n    exclude:\n    - /health\n    - /metrics\n  audit_log:\n    enabled: true\n    path: /tmp/qpx-audit.log\n    format: json\n    rotation: daily\n    rotation_count: 365"
        ),
    )
    .expect("load config");
    assert!(loaded.telemetry.access_log.output.enabled);
    assert!(loaded.telemetry.audit_log.output.enabled);
    assert_eq!(
        loaded.telemetry.access_log.exclude,
        vec!["/health", "/metrics"]
    );
}

#[cfg(feature = "tls-rustls")]
mod acme {
    use super::*;

    /// Common ACME settings; cases append their own challenge and options.
    const ACME_BASE: &str = "\
state_dir: /tmp/qpx-acme-test
acme:
  enabled: true
  terms_of_service_agreed: true
  directory_url: https://acme.example/directory";

    /// The reverse edge whose certificate ACME manages.
    const ACME_REVERSE_EDGE: &str = "\
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:18443
  tls:
    certificates:
    - sni: \"*.example.com\"
  routes:
  - match:
      host:
      - api.example.com
    target:
      type: upstream
      upstreams:
      - http://127.0.0.1:18080";

    const HTTP01: &str = "  challenge: http-01\n  http01_listen: 127.0.0.1:18080";

    #[test]
    fn load_config_rejects_invalid_acme_settings() {
        assert_rejected([
            (
                "invalid-acme-challenge",
                format!(
                    "{ACME_BASE}\n  challenge: bogus\n  http01_listen: 127.0.0.1:18080\n{FORWARD_EDGE}"
                ),
                "acme.challenge must be one of",
            ),
            (
                "dns-no-hook",
                format!("{ACME_BASE}\n  challenge: dns-01\n{ACME_REVERSE_EDGE}"),
                "acme.dns_hook must be set when acme.challenge=dns-01",
            ),
            (
                "dns-hook-zero-timeout",
                format!(
                    "{ACME_BASE}\n  challenge: dns-01\n  dns_hook:\n    set_command: \"true\"\n    clear_command: \"true\"\n    timeout_secs: 0\n{ACME_REVERSE_EDGE}"
                ),
                "acme.dns_hook.timeout_secs must be >= 1",
            ),
            (
                "zero-failure-backoff-initial",
                format!("{ACME_BASE}\n{HTTP01}\n  failure_backoff_initial_secs: 0\n{FORWARD_EDGE}"),
                "acme.failure_backoff_initial_secs must be >= 1",
            ),
            (
                "zero-failure-backoff-max",
                format!("{ACME_BASE}\n{HTTP01}\n  failure_backoff_max_secs: 0\n{FORWARD_EDGE}"),
                "acme.failure_backoff_max_secs must be >= 1",
            ),
            (
                "backoff-max-below-initial",
                format!("{ACME_BASE}\n{HTTP01}\n  failure_backoff_max_secs: 3599\n{FORWARD_EDGE}"),
                "acme.failure_backoff_max_secs (3599) must be >= acme.failure_backoff_initial_secs (3600)",
            ),
            (
                "backoff-initial-above-max",
                format!(
                    "{ACME_BASE}\n{HTTP01}\n  failure_backoff_initial_secs: 90000\n{FORWARD_EDGE}"
                ),
                "acme.failure_backoff_max_secs (86400) must be >= acme.failure_backoff_initial_secs (90000)",
            ),
            (
                "tls-alpn-no-tls",
                format!("{ACME_BASE}\n  challenge: tls-alpn-01\n{FORWARD_EDGE}"),
                "acme.challenge=tls-alpn-01 requires at least one ACME-managed reverse TLS certificate",
            ),
        ]);
    }

    #[test]
    fn load_config_requires_acme_directory_url() {
        let base = "\
state_dir: /tmp/qpx-acme-test
acme:
  enabled: true
  challenge: http-01
  terms_of_service_agreed: true
  http01_listen: 127.0.0.1:18080";
        let err = load_yaml("acme-no-directory.yaml", &format!("{base}\n{FORWARD_EDGE}"))
            .expect_err("must reject missing directory_url");
        assert!(
            err.to_string().contains(
                "acme.directory_url must be set when acme.enabled=true (no compiled-in ACME directory default)"
            ),
            "unexpected error: {err}"
        );
        let loaded = load_yaml(
            "acme-with-directory.yaml",
            &format!("{base}\n  directory_url: https://acme.example/directory\n{FORWARD_EDGE}"),
        )
        .expect("load config");
        assert_eq!(
            loaded.acme.as_ref().unwrap().directory_url.as_deref(),
            Some("https://acme.example/directory")
        );
    }

    #[test]
    fn load_config_allows_dns01_wildcard_with_hooks() {
        let loaded = load_yaml(
            "dns-wildcard.yaml",
            &format!(
                "{ACME_BASE}\n  challenge: dns-01\n  dns_hook:\n    set_command: \"true\"\n    clear_command: \"true\"\n{ACME_REVERSE_EDGE}"
            ),
        )
        .expect("load config");
        let acme = loaded.acme.as_ref().unwrap();
        assert_eq!(acme.challenge, "dns-01");
        assert_eq!(acme.dns_hook.as_ref().unwrap().timeout_secs, 60);
    }

    #[test]
    fn load_config_accepts_custom_failure_backoff_bounds() {
        let loaded = load_yaml(
            "custom-backoff.yaml",
            &format!(
                "{ACME_BASE}\n{HTTP01}\n  failure_backoff_initial_secs: 60\n  failure_backoff_max_secs: 120\n{FORWARD_EDGE}"
            ),
        )
        .expect("load config");
        let acme = loaded.acme.as_ref().unwrap();
        assert_eq!(acme.effective_failure_backoff_initial_secs(), 60);
        assert_eq!(acme.effective_failure_backoff_max_secs(), 120);

        // Omitted bounds keep the documented defaults.
        let loaded = load_yaml(
            "default-backoff.yaml",
            &format!("{ACME_BASE}\n{HTTP01}\n{FORWARD_EDGE}"),
        )
        .expect("load config");
        let acme = loaded.acme.as_ref().unwrap();
        assert_eq!(acme.failure_backoff_initial_secs, None);
        assert_eq!(acme.failure_backoff_max_secs, None);
        assert_eq!(acme.effective_failure_backoff_initial_secs(), 3600);
        assert_eq!(acme.effective_failure_backoff_max_secs(), 86400);
    }
}
