use crate::redaction::compile_json_redaction_path;
use anyhow::{Result, anyhow};
use cidr::IpCidr;

use super::super::types::{
    AccessLogConfig, AcmeConfig, AuditLogConfig, CapturePolicyConfig, CaptureRedactionConfig,
    Config, ExporterConfig, LogOutputConfig, MetricsConfig, OtelConfig, SystemLogConfig,
};

const MAX_PLAINTEXT_BODY_SAMPLE_BYTES: usize = 1024 * 1024;

pub(super) fn validate_system_log_config(system: &SystemLogConfig) -> Result<()> {
    let level = system.level.trim();
    if level.is_empty() {
        return Err(anyhow!("system_log.level must not be empty"));
    }
    tracing_subscriber::EnvFilter::try_new(level)
        .map_err(|e| anyhow!("system_log.level is invalid: {e}"))?;
    let format = system.format.trim().to_ascii_lowercase();
    if format != "json" && format != "text" {
        return Err(anyhow!("system_log.format must be one of: json, text"));
    }
    Ok(())
}

fn validate_log_output_config(
    output: &LogOutputConfig,
    context: &str,
    allow_combined: bool,
) -> Result<()> {
    let format = output.format.trim().to_ascii_lowercase();
    let format_ok = match format.as_str() {
        "json" | "text" => true,
        "combined" => allow_combined,
        _ => false,
    };
    if !format_ok {
        if allow_combined {
            return Err(anyhow!(
                "{context}.format must be one of: json, combined, text"
            ));
        }
        return Err(anyhow!("{context}.format must be one of: json, text"));
    }

    let rotation = output.rotation.trim().to_ascii_lowercase();
    if rotation != "hourly" && rotation != "daily" && rotation != "never" {
        return Err(anyhow!(
            "{context}.rotation must be one of: hourly, daily, never"
        ));
    }
    if output.rotation_count == 0 {
        return Err(anyhow!("{context}.rotation_count must be >= 1"));
    }
    if let Some(path) = output.path.as_deref() {
        let path = path.trim();
        if path.is_empty() {
            return Err(anyhow!("{context}.path must not be empty when set"));
        }
        let p = std::path::Path::new(path);
        if p.file_name().is_none() {
            return Err(anyhow!("{context}.path must include a file name"));
        }
    }
    Ok(())
}

pub(super) fn validate_access_log_config(access: &AccessLogConfig) -> Result<()> {
    validate_log_output_config(&access.output, "access_log", true)?;
    for prefix in &access.exclude {
        let prefix = prefix.trim();
        if prefix.is_empty() {
            return Err(anyhow!("access_log.exclude entries must not be empty"));
        }
        if !prefix.starts_with('/') {
            return Err(anyhow!(
                "access_log.exclude entries must be absolute paths (start with /): {prefix}"
            ));
        }
        if prefix.contains('?') || prefix.contains('#') {
            return Err(anyhow!(
                "access_log.exclude entries must not include '?' or '#': {prefix}"
            ));
        }
    }
    validate_capture_redaction(&access.redact, "access_log.redact")?;
    Ok(())
}

pub(super) fn validate_audit_log_config(audit: &AuditLogConfig) -> Result<()> {
    validate_log_output_config(&audit.output, "audit_log", false)?;
    let mut seen = std::collections::HashSet::new();
    for field in &audit.include {
        if !seen.insert(std::mem::discriminant(field)) {
            return Err(anyhow!("audit_log.include contains duplicate field"));
        }
    }
    Ok(())
}

pub(super) fn validate_metrics_config(metrics: &MetricsConfig) -> Result<()> {
    let listen: std::net::SocketAddr = metrics
        .listen
        .parse()
        .map_err(|e| anyhow!("metrics.listen is invalid: {}", e))?;
    if metrics.max_concurrent_connections == 0 {
        return Err(anyhow!("metrics.max_concurrent_connections must be >= 1"));
    }
    if metrics.io_timeout_ms.is_some_and(|ms| ms == 0) {
        return Err(anyhow!("metrics.io_timeout_ms must be >= 1"));
    }
    if metrics.allow.is_empty() {
        if !listen.ip().is_loopback() {
            return Err(anyhow!(
                "metrics.listen must be loopback unless metrics.allow is configured"
            ));
        }
        return Ok(());
    }
    for cidr in &metrics.allow {
        if cidr.trim().is_empty() {
            return Err(anyhow!("metrics.allow entries must not be empty"));
        }
        let _: IpCidr = cidr
            .parse()
            .map_err(|_| anyhow!("metrics.allow has invalid CIDR: {}", cidr))?;
    }
    Ok(())
}

pub(super) fn validate_otel_config(otel: &OtelConfig) -> Result<()> {
    let protocol = otel.protocol.trim().to_ascii_lowercase();
    if protocol != "grpc" {
        return Err(anyhow!("otel.protocol must be grpc"));
    }
    let level = otel.level.trim();
    if level.is_empty() {
        return Err(anyhow!("otel.level must not be empty"));
    }
    tracing_subscriber::EnvFilter::try_new(level)
        .map_err(|e| anyhow!("otel.level is invalid: {e}"))?;
    if otel.sample_percent > 100 {
        return Err(anyhow!("otel.sample_percent must be between 0 and 100"));
    }
    if let Some(service) = otel.service_name.as_deref()
        && service.trim().is_empty()
    {
        return Err(anyhow!("otel.service_name must not be empty when set"));
    }
    for (key, value) in &otel.headers {
        let key = key.trim();
        if key.is_empty() {
            return Err(anyhow!("otel.headers keys must not be empty"));
        }
        http::header::HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| anyhow!("otel.headers has invalid header name: {key}"))?;
        http::HeaderValue::from_str(value.trim()).map_err(|_| {
            anyhow!(
                "otel.headers has invalid header value for {key}: {}",
                value.trim()
            )
        })?;
    }
    validate_capture_redaction(&otel.redact, "otel.redact")?;

    let Some(endpoint) = otel.endpoint.as_deref() else {
        if otel.enabled {
            return Err(anyhow!("otel.endpoint must be set when otel.enabled=true"));
        }
        return Ok(());
    };
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err(anyhow!("otel.endpoint must not be empty"));
    }
    let raw = if endpoint.contains("://") {
        endpoint.to_string()
    } else {
        format!("http://{}", endpoint)
    };
    let url = url::Url::parse(&raw).map_err(|e| anyhow!("otel.endpoint is invalid: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(anyhow!(
            "otel.endpoint must use http:// or https:// (got {})",
            url.scheme()
        ));
    }
    if url.host_str().is_none() {
        return Err(anyhow!("otel.endpoint is invalid: missing host"));
    }
    if url.port_or_known_default().is_none() {
        return Err(anyhow!("otel.endpoint is invalid: missing port"));
    }
    Ok(())
}

#[cfg(feature = "tls-rustls")]
pub(super) fn validate_acme_config(config: &Config, acme: &AcmeConfig) -> Result<()> {
    if !acme.enabled {
        return Ok(());
    }
    if config
        .state_dir
        .as_deref()
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        return Err(anyhow!(
            "state_dir must be set when acme.enabled=true (used for account/cert persistence)"
        ));
    }
    if !acme.terms_of_service_agreed {
        return Err(anyhow!(
            "acme.terms_of_service_agreed must be true when acme.enabled=true"
        ));
    }
    if acme.renew_before_days == 0 {
        return Err(anyhow!("acme.renew_before_days must be >= 1"));
    }
    if acme.failure_backoff_initial_secs.is_some_and(|v| v == 0) {
        return Err(anyhow!("acme.failure_backoff_initial_secs must be >= 1"));
    }
    if acme.failure_backoff_max_secs.is_some_and(|v| v == 0) {
        return Err(anyhow!("acme.failure_backoff_max_secs must be >= 1"));
    }
    let effective_initial = acme.effective_failure_backoff_initial_secs();
    let effective_max = acme.effective_failure_backoff_max_secs();
    if effective_max < effective_initial {
        return Err(anyhow!(
            "acme.failure_backoff_max_secs ({effective_max}) must be >= acme.failure_backoff_initial_secs ({effective_initial})"
        ));
    }
    let challenge = acme.challenge.trim();
    match challenge {
        "http-01" | "tls-alpn-01" | "dns-01" => {}
        other => {
            return Err(anyhow!(
                "acme.challenge must be one of http-01, tls-alpn-01, dns-01 (got {other})"
            ));
        }
    }
    if let Some(email) = acme.email.as_deref()
        && email.trim().is_empty()
    {
        return Err(anyhow!("acme.email must not be empty when set"));
    }
    if challenge == "http-01" {
        let Some(listen) = acme.http01_listen.as_deref() else {
            return Err(anyhow!(
                "acme.http01_listen must be set when acme.challenge=http-01"
            ));
        };
        let _: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| anyhow!("acme.http01_listen is invalid: {}", e))?;
    } else if let Some(listen) = acme.http01_listen.as_deref() {
        let _: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| anyhow!("acme.http01_listen is invalid: {}", e))?;
    }
    if acme
        .dns_hook
        .as_ref()
        .is_some_and(|hook| hook.timeout_secs == 0)
    {
        return Err(anyhow!("acme.dns_hook.timeout_secs must be >= 1"));
    }
    if challenge == "dns-01" {
        let Some(hook) = acme.dns_hook.as_ref() else {
            return Err(anyhow!(
                "acme.dns_hook must be set when acme.challenge=dns-01"
            ));
        };
        if hook.set_command.trim().is_empty() {
            return Err(anyhow!("acme.dns_hook.set_command must not be empty"));
        }
        if hook.clear_command.trim().is_empty() {
            return Err(anyhow!("acme.dns_hook.clear_command must not be empty"));
        }
    }
    if challenge == "tls-alpn-01" && !has_acme_tls_terminating_listener(config) {
        return Err(anyhow!(
            "acme.challenge=tls-alpn-01 requires at least one ACME-managed reverse TLS certificate"
        ));
    }

    let Some(dir) = acme.directory_url.as_deref() else {
        return Err(anyhow!(
            "acme.directory_url must be set when acme.enabled=true (no compiled-in ACME directory default)"
        ));
    };
    let raw = dir.trim();
    if raw.is_empty() {
        return Err(anyhow!("acme.directory_url must not be empty when set"));
    }
    let url = url::Url::parse(raw).map_err(|e| anyhow!("acme.directory_url is invalid: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(anyhow!(
            "acme.directory_url must use http:// or https:// (got {})",
            url.scheme()
        ));
    }
    Ok(())
}

#[cfg(feature = "tls-rustls")]
fn has_acme_tls_terminating_listener(config: &Config) -> bool {
    config.reverse_edge_configs().into_iter().any(|reverse| {
        reverse.tls.as_ref().is_some_and(|tls| {
            tls.certificates.iter().any(|cert| {
                cert.cert.as_deref().unwrap_or("").trim().is_empty()
                    && cert.key.as_deref().unwrap_or("").trim().is_empty()
            })
        })
    })
}

#[cfg(not(feature = "tls-rustls"))]
pub(super) fn validate_acme_config(_config: &Config, acme: &AcmeConfig) -> Result<()> {
    if acme.enabled {
        return Err(anyhow!(
            "acme is only supported on tls-rustls builds (this build does not enable tls-rustls)"
        ));
    }
    Ok(())
}

pub(super) fn validate_exporter_config(exporter: &ExporterConfig) -> Result<()> {
    if !exporter.enabled {
        return Ok(());
    }
    if exporter.shm_size_mb == 0 {
        return Err(anyhow!("exporter.shm_size_mb must be >= 1"));
    }
    if exporter.max_queue_events == 0 {
        return Err(anyhow!("exporter.max_queue_events must be >= 1"));
    }
    if exporter.capture.max_chunk_bytes == 0 {
        return Err(anyhow!("exporter.capture.max_chunk_bytes must be >= 1"));
    }
    validate_capture_redaction(&exporter.capture.redact, "exporter.capture.redact")?;
    Ok(())
}

pub(super) fn validate_capture_policy(
    capture: Option<&CapturePolicyConfig>,
    context: &str,
) -> Result<()> {
    let Some(capture) = capture else {
        return Ok(());
    };
    if let Some(sample_percent) = capture.plaintext.sample_percent
        && sample_percent > 100
    {
        return Err(anyhow!("{context}.plaintext.sample_percent must be <= 100"));
    }
    if capture.plaintext.body.is_full() {
        match capture.plaintext.max_body_bytes {
            Some(max_body_bytes) if max_body_bytes > 0 => {}
            Some(_) => return Err(anyhow!("{context}.plaintext.max_body_bytes must be >= 1")),
            None => {
                return Err(anyhow!(
                    "{context}.plaintext.max_body_bytes is required when plaintext.body is full"
                ));
            }
        }
    }
    if capture.plaintext.body.is_stream_sample() {
        match capture.plaintext.body_sample_bytes {
            Some(body_sample_bytes)
                if (1..=MAX_PLAINTEXT_BODY_SAMPLE_BYTES).contains(&body_sample_bytes) => {}
            Some(body_sample_bytes) if body_sample_bytes > MAX_PLAINTEXT_BODY_SAMPLE_BYTES => {
                return Err(anyhow!(
                    "{context}.plaintext.body_sample_bytes must be <= {MAX_PLAINTEXT_BODY_SAMPLE_BYTES}"
                ));
            }
            Some(_) => {
                return Err(anyhow!(
                    "{context}.plaintext.body_sample_bytes must be >= 1"
                ));
            }
            None => {
                return Err(anyhow!(
                    "{context}.plaintext.body_sample_bytes is required when plaintext.body is stream_sample"
                ));
            }
        }
    }
    if let Some(max_body_bytes) = capture.plaintext.max_body_bytes
        && max_body_bytes == 0
    {
        return Err(anyhow!("{context}.plaintext.max_body_bytes must be >= 1"));
    }
    validate_capture_redaction(
        &capture.plaintext.redact,
        format!("{context}.plaintext.redact").as_str(),
    )?;
    Ok(())
}

fn validate_capture_redaction(redact: &CaptureRedactionConfig, context: &str) -> Result<()> {
    for header in &redact.headers {
        if header.trim().is_empty() {
            return Err(anyhow!("{context}.headers[] must not be empty"));
        }
    }
    for key in &redact.query_keys {
        if key.trim().is_empty() {
            return Err(anyhow!("{context}.query_keys[] must not be empty"));
        }
    }
    for path in &redact.json_paths {
        if path.trim().is_empty() {
            return Err(anyhow!("{context}.json_paths[] must not be empty"));
        }
        compile_json_redaction_path(path)
            .map_err(|err| anyhow!("{context}.json_paths[] is invalid: {err}"))?;
    }
    Ok(())
}
