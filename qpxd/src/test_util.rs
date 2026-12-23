#[cfg(feature = "http3")]
pub(crate) mod quic;

use std::io::Read;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use qpx_core::config::{
    DecisionServiceCapabilityConfig, DecisionServiceConfig, DecisionServiceContractConfig,
    DecisionServiceDriver, DecisionServiceMappingRuleConfig, DecisionServiceMappingTargetDocument,
    DecisionServiceSchemasConfig,
};

pub(crate) fn decode_gzip(bytes: &[u8]) -> String {
    let mut decoder = flate2::read::GzDecoder::new(bytes);
    let mut out = String::new();
    decoder.read_to_string(&mut out).expect("decode gzip");
    out
}

/// Read one HTTP request head until `CRLFCRLF`, preserving over-read bytes.
///
/// Test-only exact clone of the inline loops previously scattered across
/// `qpxd` test servers: unbounded `read`, break on EOF (`n == 0`), extend
/// `raw`, break once `raw` contains `CRLFCRLF`. No timeout, same 1024-byte
/// caller buffer, same `expect("read request")` semantics.
pub(crate) async fn read_request_head<S>(stream: &mut S, raw: &mut Vec<u8>, buf: &mut [u8; 1024])
where
    S: AsyncRead + Unpin,
{
    loop {
        let n = stream.read(buf).await.expect("read request");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
}

pub(crate) async fn spawn_static_http_server(
    status_line: &'static str,
    headers: Vec<(&'static str, String)>,
    body: String,
    accepts: usize,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind static http server");
    let addr = listener.local_addr().expect("server addr");
    tokio::spawn(async move {
        for _ in 0..accepts {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            read_request_head(&mut stream, &mut raw, &mut buf).await;
            drain_declared_request_body(&mut stream, raw.as_slice(), &mut buf).await;
            let mut response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (name, value) in &headers {
                response.push_str(name);
                response.push_str(": ");
                response.push_str(value);
                response.push_str("\r\n");
            }
            response.push_str("\r\n");
            response.push_str(body.as_str());
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        }
    });
    addr
}

#[cfg(feature = "mitm")]
pub(crate) async fn spawn_http1_send_request(
    body: &str,
) -> std::sync::Arc<tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<qpx_http::body::Body>>>
{
    let addr = spawn_static_http_server(
        "200 OK",
        vec![("Content-Type", "text/plain".to_string())],
        body.to_string(),
        1,
    )
    .await;
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (sender, connection) = qpx_http::protocol::common::handshake_http1(
        stream,
        qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
    )
    .await
    .expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    std::sync::Arc::new(tokio::sync::Mutex::new(sender))
}

/// The body length a raw request head declares.
///
/// The head is raw text rather than a header map, so its header lines are
/// handed to the owner, which finds the field's own values and owns the
/// member grammar and the conflict rule. A head that declares no length,
/// or one the owner refuses, declares no length here.
pub(crate) fn declared_content_length(head: &str) -> usize {
    let lines = head.lines().filter_map(|line| line.split_once(':'));
    qpx_core::http_content_length::declared_content_length_in_named_values(lines)
        .ok()
        .flatten()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
}

async fn drain_declared_request_body(
    stream: &mut tokio::net::TcpStream,
    raw: &[u8],
    buf: &mut [u8; 1024],
) {
    let Some(header_end) = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|idx| idx + 4)
    else {
        return;
    };
    let headers = String::from_utf8_lossy(&raw[..header_end]);
    let content_length = declared_content_length(&headers);
    let mut received_body = raw.len().saturating_sub(header_end);
    while received_body < content_length {
        let n = stream.read(buf).await.expect("read request body");
        if n == 0 {
            break;
        }
        received_body = received_body.saturating_add(n);
    }
}

/// Echo one synthetic request head so dispatch tests can inspect the outgoing wire.
pub(crate) async fn spawn_request_head_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            let (mut stream, _) = listener.accept().await.expect("echo accept");
            let mut raw = Vec::new();
            let mut buf = [0; 1024];
            while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.expect("echo read");
                assert!(n > 0 && raw.len() + n <= 8192, "bounded request head");
                raw.extend_from_slice(&buf[..n]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("echo head");
            stream.write_all(&raw).await.expect("echo body");
        })
        .await
        .expect("echo timeout");
    });
    addr
}

#[cfg(feature = "mitm")]
pub(crate) fn wire_headers(headers: &qpx_core::http_message::Headers) -> http::HeaderMap {
    let mut response = qpx_core::http_message::Response::new(());
    *response.headers_mut() = headers.clone();
    response.into_http_for_library().into_parts().0.headers
}

/// A trusted RequestHeaders module used to test dispatch authority pinning.
pub(crate) fn uri_rewrite_registry(
    uri: &str,
    expected_host: &str,
) -> std::sync::Arc<crate::http::modules::HttpModuleRegistry> {
    use crate::http::modules::*;
    use std::sync::Arc;

    struct Rewrite {
        uri: http::Uri,
        expected_host: String,
    }
    impl HttpModuleFactory for Arc<Rewrite> {
        fn build(
            &self,
            _: &qpx_core::config::HttpModuleConfig,
        ) -> anyhow::Result<Arc<dyn HttpModule>> {
            Ok(self.clone())
        }
    }
    #[async_trait::async_trait]
    impl HttpModule for Rewrite {
        fn capabilities(&self) -> HttpModuleCapabilities {
            HttpModuleCapabilities {
                mutates_request_headers: true,
                may_short_circuit: true,
                ..HttpModuleCapabilities::headers_only(ModuleStages::REQUEST_HEADERS)
            }
        }
        async fn call<'a>(
            &self,
            _: HttpModuleStage,
            _: &mut HttpModuleContext,
            event: HttpModuleEvent<'a>,
        ) -> anyhow::Result<HttpModuleEvent<'a>> {
            let HttpModuleEvent::RequestHeaders(mut request) = event else {
                unreachable!()
            };
            assert_eq!(request.host(), Some(self.expected_host.as_str()));
            request.set_uri(self.uri.clone());
            // The authority check must run even on a local module response.
            Ok(HttpModuleEvent::RequestHeadersResult(
                RequestHeadersOutcome::Respond(Box::new(HttpModuleResponse::new(
                    http::StatusCode::NO_CONTENT,
                    Body::empty(),
                ))),
            ))
        }
    }
    let mut registry = HttpModuleRegistryBuilder::new();
    registry
        .register_factory(
            "rewrite",
            Arc::new(Rewrite {
                uri: uri.parse().unwrap(),
                expected_host: expected_host.to_owned(),
            }),
        )
        .unwrap();
    Arc::new(registry.build())
}

pub(crate) fn changed_host_control() -> std::sync::Arc<qpx_core::rules::CompiledHeaderControl> {
    std::sync::Arc::new(
        qpx_core::rules::CompiledHeaderControl::compile(
            &serde_yaml::from_str::<qpx_core::config::HeaderControl>(
                "request_set: { host: changed.test }",
            )
            .unwrap(),
        )
        .unwrap(),
    )
}

/// Decision-service configuration shared by authz tests: schema-mapped HTTP
/// contract returning an enforceable decision and an optional rate-limit profile.
pub(crate) fn test_decision_service_config(name: &str, endpoint: String) -> DecisionServiceConfig {
    DecisionServiceConfig {
        name: name.to_string(),
        endpoint,
        timeout_ms: 1_000,
        max_response_bytes: 1024 * 1024,
        contract: DecisionServiceContractConfig {
            driver: DecisionServiceDriver::SchemaMappedHttp,
            profile_id: "test".to_string(),
            contract_id: None,
            schemas: DecisionServiceSchemasConfig::default(),
        },
        schema_resolution: Default::default(),
        request_mapping: Vec::new(),
        response_mapping: vec![
            DecisionServiceMappingRuleConfig {
                target_document: DecisionServiceMappingTargetDocument::EnforceableEffect,
                target: "/decision".to_string(),
                source: Some("$.decision_response.decision".to_string()),
                literal: None,
                value_map: Default::default(),
                optional: false,
            },
            DecisionServiceMappingRuleConfig {
                target_document: DecisionServiceMappingTargetDocument::EnforceableEffect,
                target: "/rate_limit_profile".to_string(),
                source: Some("$.decision_response.rate_limit_profile".to_string()),
                literal: None,
                value_map: Default::default(),
                optional: true,
            },
        ],
        pep_signal: Default::default(),
        capability: DecisionServiceCapabilityConfig {
            effects: vec!["allow".to_string(), "rate_limit_profile".to_string()],
            ..Default::default()
        },
        auth: Default::default(),
        cache: Default::default(),
        signal_extensions: serde_json::Value::Object(Default::default()),
    }
}

/// PROXY protocol v2 header for an IPv4 source/destination pair.
pub(crate) fn proxy_v2_header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (src, dst) else {
        panic!("test helper only supports ipv4");
    };
    let mut bytes = vec![
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0x00,
        0x0c,
    ];
    bytes.extend_from_slice(&src.ip().octets());
    bytes.extend_from_slice(&dst.ip().octets());
    bytes.extend_from_slice(&src.port().to_be_bytes());
    bytes.extend_from_slice(&dst.port().to_be_bytes());
    bytes
}

/// Minimal enabled cache policy shared by the cache dispatch tests.
pub(crate) fn cache_test_policy() -> qpx_core::config::CachePolicyConfig {
    qpx_core::config::CachePolicyConfig {
        enabled: true,
        backend: "test".to_string(),
        namespace: None,
        default_ttl_secs: None,
        max_object_bytes: 1024 * 1024,
        allow_set_cookie_store: false,
        allow_authorization_without_vary_store: false,
        target_cdn_cache_control: false,
        enable_cache_groups: false,
        enable_partial_responses: false,
    }
}
