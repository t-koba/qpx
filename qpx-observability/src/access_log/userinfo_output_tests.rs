use super::*;
use std::io::Write;
use std::sync::Mutex;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);
impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn json_redacts_opaque_referer() {
    let output = Output::default();
    let writer = output.clone();
    let _guard = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .without_time()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .set_default();

    let mut config = AccessLogConfig::default();
    config.output.enabled = true;
    config.output.format = "json".into();
    config.redact.headers = vec!["referer".into()];
    let service = AccessLogService::new(
        crate::handler_fn(|_: Request<()>| async {
            Ok::<_, ()>(Response::from_http(http::Response::new(())))
        }),
        "127.0.0.1:8080".parse().unwrap(),
        AccessLogContext {
            kind: "test",
            name: Arc::from("test"),
        },
        &config,
    );
    let referer = http::HeaderValue::from_bytes(b"https://example.test/\xE9").unwrap();
    let request = Request::builder()
        .header(http::header::REFERER, referer)
        .body(())
        .unwrap();
    service
        .call_with_otel_enabled(request, false)
        .await
        .unwrap();

    let bytes = output.0.lock().unwrap();
    let log = std::str::from_utf8(&bytes).unwrap();
    assert!(log.contains(r#""referer":"<redacted>""#), "{log}");
}

#[tokio::test(flavor = "current_thread")]
async fn json_preserves_utf8_user_agent() {
    let output = Output::default();
    let writer = output.clone();
    let _guard = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .without_time()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .set_default();

    let mut config = AccessLogConfig::default();
    config.output.enabled = true;
    config.output.format = "json".into();
    let service = AccessLogService::new(
        crate::handler_fn(|_: Request<()>| async {
            Ok::<_, ()>(Response::from_http(http::Response::new(())))
        }),
        "127.0.0.1:8080".parse().unwrap(),
        AccessLogContext {
            kind: "test",
            name: Arc::from("test"),
        },
        &config,
    );
    let request = Request::builder()
        .header(
            http::header::USER_AGENT,
            http::HeaderValue::from_bytes(b"Probe/1.0 (caf\xC3\xA9)").unwrap(),
        )
        .body(())
        .unwrap();
    service
        .call_with_otel_enabled(request, false)
        .await
        .unwrap();

    let bytes = output.0.lock().unwrap();
    let log = std::str::from_utf8(&bytes).unwrap();
    assert!(log.contains(r#""user_agent":"Probe/1.0 (café)""#), "{log}");
}

#[tokio::test(flavor = "current_thread")]
async fn utf8_user_agent_is_pinned_at_every_emission_site() {
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::prelude::*;

    let spans = Spans::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let output = Output::default();
    let writer = output.clone();
    let _guard = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone()),
        )
        .set_default();

    let expected = "\"user_agent\":\"Probe/1.0 (café)\"";
    for format in ["combined", "json"] {
        let mut config = AccessLogConfig::default();
        config.output.enabled = true;
        config.output.format = format.into();
        let service = AccessLogService::new(
            crate::handler_fn(|_: Request<()>| async {
                Ok::<_, ()>(Response::from_http(http::Response::new(())))
            }),
            "127.0.0.1:8080".parse().unwrap(),
            AccessLogContext {
                kind: "test",
                name: Arc::from("test"),
            },
            &config,
        );
        let request = Request::builder()
            .header(
                http::header::USER_AGENT,
                http::HeaderValue::from_bytes(b"Probe/1.0 (caf\xC3\xA9)").unwrap(),
            )
            .body(())
            .unwrap();
        service.call_with_otel_enabled(request, true).await.unwrap();
    }

    provider.force_flush().unwrap();
    let captured = spans.0.lock().unwrap();
    assert_eq!(captured.len(), 2);
    for span in captured.iter() {
        assert!(
            span.attributes.iter().any(|attr| {
                attr.key.as_str() == "user_agent.original"
                    && attr.value.to_string() == "Probe/1.0 (café)"
            }),
            "{span:?}"
        );
    }
    let log = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert_eq!(log.matches(expected).count(), 2, "{log}");
}

#[tokio::test(flavor = "current_thread")]
async fn userinfo_absent_from_combined_structured_logs_and_trace_uri_fields() {
    let output = Output::default();
    let writer = output.clone();
    let _guard = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .set_default();
    for scheme in ["ftp", "http", "https", "custom"] {
        for format in ["combined", "json"] {
            for query in ["", "?ok=1"] {
                let mut config = AccessLogConfig::default();
                config.output.enabled = true;
                config.output.format = format.into();
                config.redact.headers.clear();
                config.redact.query_keys.clear();
                let inner = crate::handler_fn(|_: Request<()>| async {
                    Ok::<_, ()>(
                        http::Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(())
                            .map(Response::from_http)
                            .unwrap(),
                    )
                });
                let service = AccessLogService::new(
                    inner,
                    "127.0.0.1:12345".parse().unwrap(),
                    AccessLogContext {
                        kind: "forward",
                        name: Arc::from("test"),
                    },
                    &config,
                );
                let req = Request::builder()
                    .uri(format!(
                        "{scheme}://synthetic-user:synthetic-pass@host/file{query}"
                    ))
                    .header("host", "synthetic-user:synthetic-pass@host")
                    .header(
                        "referer",
                        format!("{scheme}://synthetic-user:synthetic-pass@host/ref"),
                    )
                    .body(())
                    .unwrap();
                // Both direct combined templates and structured snapshots must be safe.
                let template = service.combined_request_template(&req);
                assert!(template.uri.is_none(), "credential URI retained in cache");
                let template_debug = format!("{template:?}");
                assert!(!template_debug.contains("synthetic-user"));
                assert!(!template_debug.contains("synthetic-pass"));
                let template_text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&template.request_suffix),
                    String::from_utf8_lossy(&template.metadata_suffix)
                );
                assert!(!template_text.contains("synthetic-user"));
                assert!(!template_text.contains("synthetic-pass"));
                assert!(template_text.contains(&format!("{scheme}://host/file{query}")));
                service.call(req).await.unwrap();
                // The same redacted URI is used as url.full for tracing.
                let trace_uri = redact_uri_query_keys(
                    &format!("{scheme}://synthetic-user:synthetic-pass@host/file{query}"),
                    &[],
                );
                assert_eq!(trace_uri, format!("{scheme}://host/file{query}"));
            }
        }
    }
    let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(output.contains("http://host/file"));
    assert!(output.contains("400"));
    assert!(!output.contains("synthetic-user"));
    assert!(!output.contains("synthetic-pass"));
}
#[test]
fn locked_http_rejects_absolute_uris_as_path_and_query() {
    // http 1.5 rejects the old codec fallback representation before the
    // logging service can see it. Exercise the reachable network-path
    // representation below, without weakening the protocol parser.
    let target = "http://synthetic-user:synthetic-pass@host:bad/file";
    assert!(http::Uri::builder().path_and_query(target).build().is_err());
    assert!(target.parse::<http::uri::PathAndQuery>().is_err());
}

#[derive(Debug, Clone, Default)]
struct Spans(Arc<Mutex<Vec<opentelemetry_sdk::trace::SpanData>>>);

impl opentelemetry_sdk::trace::SpanExporter for Spans {
    async fn export(
        &self,
        batch: Vec<opentelemetry_sdk::trace::SpanData>,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.lock().unwrap().extend(batch);
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_network_target_in_path_is_safe_in_all_log_and_otel_fields() {
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::prelude::*;
    let spans = Spans::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let output = Output::default();
    let writer = output.clone();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(move || writer.clone()),
        );
    let _guard = subscriber.set_default();
    for format in ["combined", "json"] {
        for query in ["", "?ok=1"] {
            for host in [
                "synthetic-user:synthetic-pass@host",
                "'1bad://synthetic-user:synthetic-pass@host'",
                "/foo://synthetic-user:synthetic-pass@host",
                " \"//synthetic-user:synthetic-pass@host\" ",
            ] {
                let mut config = AccessLogConfig::default();
                config.output.enabled = true;
                config.output.format = format.into();
                config.redact.headers.clear();
                config.redact.query_keys.clear();
                let inner = crate::handler_fn(|req: Request<()>| async move {
                    // The logging sanitizer must not change routing inputs.
                    assert!(req.uri().path().contains("synthetic-user"));
                    Ok::<_, ()>(
                        http::Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(())
                            .map(Response::from_http)
                            .unwrap(),
                    )
                });
                let service = AccessLogService::new(
                    inner,
                    "127.0.0.1:12345".parse().unwrap(),
                    AccessLogContext {
                        kind: "forward",
                        name: Arc::from("test"),
                    },
                    &config,
                );
                let target: http::uri::PathAndQuery =
                    format!("//synthetic-user:synthetic-pass@host:bad/file{query}")
                        .parse()
                        .unwrap();
                let uri = http::Uri::from(target);
                assert!(uri.scheme().is_none());
                assert!(uri.authority().is_none());
                let req = Request::builder()
                    .uri(uri)
                    .header("host", host)
                    .header(
                        "referer",
                        " '1bad://synthetic-user:synthetic-pass@host/ref' ",
                    )
                    .body(())
                    .unwrap();
                // Also cover the direct combined writer's cached template.
                let template = service.combined_request_template(&req);
                assert!(!String::from_utf8_lossy(&template.request_suffix).contains("synthetic-"));
                assert!(!String::from_utf8_lossy(&template.metadata_suffix).contains("synthetic-"));
                assert_eq!(
                    service
                        .call_with_otel_enabled(req, true)
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::BAD_REQUEST
                );
            }
        }
    }
    provider.force_flush().unwrap();
    let spans = spans.0.lock().unwrap();
    assert_eq!(spans.len(), 16);
    for span in spans.iter() {
        assert!(!format!("{span:?}").contains("synthetic-"));
        assert!(span.name.contains("//host:bad/file"));
        for key in [
            "url.full",
            "url.path",
            "http.request.header.host",
            "http.response.status_code",
        ] {
            assert!(
                span.attributes.iter().any(|attr| attr.key.as_str() == key),
                "missing {key}"
            );
        }
    }
    let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(!output.contains("synthetic-"));
    assert!(output.contains("//host:bad/file"));
    assert!(output.contains("400"));
    assert!(output.contains("1bad://host/ref"));
}
#[tokio::test(flavor = "current_thread")]
async fn connect_authority_userinfo_is_absent_from_logs_cache_and_otel_fields() {
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::prelude::*;
    let spans = Spans::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let output = Output::default();
    let writer = output.clone();
    let _guard = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(move || writer.clone()),
        )
        .set_default();
    for format in ["combined", "json"] {
        let mut config = AccessLogConfig::default();
        config.output.enabled = true;
        config.output.format = format.into();
        config.redact.headers.clear();
        config.redact.query_keys.clear();
        let inner = crate::handler_fn(|req: Request<()>| async move {
            // Sanitization must not change the protocol/routing input.
            assert_eq!(
                req.uri().to_string(),
                "synthetic-user:synthetic-pass@host:443"
            );
            Ok::<_, ()>(
                http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(())
                    .map(Response::from_http)
                    .unwrap(),
            )
        });
        let service = AccessLogService::new(
            inner,
            "127.0.0.1:12345".parse().unwrap(),
            AccessLogContext {
                kind: "forward",
                name: Arc::from("test"),
            },
            &config,
        );
        let req = Request::builder()
            .method("CONNECT")
            .uri(
                http::Uri::builder()
                    .authority("synthetic-user:synthetic-pass@host:443")
                    .build()
                    .unwrap(),
            )
            .header("host", "synthetic-user:synthetic-pass@host:443")
            .header("referer", "mailto:alice@example.com")
            .body(())
            .unwrap();
        let template = service.combined_request_template(&req);
        assert!(template.uri.is_none());
        assert!(!format!("{template:?}").contains("synthetic-"));
        assert!(String::from_utf8_lossy(&template.request_suffix).contains("CONNECT host:443"));
        assert!(
            String::from_utf8_lossy(&template.metadata_suffix).contains("mailto:alice@example.com")
        );
        service.call_with_otel_enabled(req, true).await.unwrap();
    }
    provider.force_flush().unwrap();
    let spans = spans.0.lock().unwrap();
    assert_eq!(spans.len(), 2);
    for span in spans.iter() {
        assert!(!format!("{span:?}").contains("synthetic-"));
        assert!(
            span.attributes
                .iter()
                .any(|attr| attr.key.as_str() == "url.full" && attr.value.as_str() == "host:443")
        );
        assert!(
            span.attributes
                .iter()
                .any(|attr| attr.key.as_str() == "http.request.header.host"
                    && attr.value.as_str() == "host:443")
        );
    }
    let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(!output.contains("synthetic-"));
    assert!(output.contains("host:443"));
    assert!(output.contains("mailto:alice@example.com"));
}
