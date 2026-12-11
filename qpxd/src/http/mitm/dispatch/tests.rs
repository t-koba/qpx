use crate::http::mitm::proxy_mitm_request;
use crate::runtime::Runtime;
use crate::test_util::{decode_gzip, spawn_http1_send_request};
use hyper::Request;
use qpx_core::config::{
    AccessLogConfig, ActionConfig, ActionKind, AuditLogConfig, AuthConfig, Config, EdgeConfig,
    IdentityConfig, IngressEdgeConfig, IngressEdgeMode, MessagesConfig, RuntimeConfig,
    StreamingRequirement, SystemLogConfig, UnknownLengthExactSizePolicy,
};
use qpx_core::http_message::OrdinaryHeaderName;
use qpx_http::body::{Body, to_bytes};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn mitm_runtime(http_modules: Vec<qpx_core::config::HttpModuleConfig>) -> Runtime {
    Runtime::new(mitm_config(http_modules)).expect("runtime")
}

fn mitm_config(http_modules: Vec<qpx_core::config::HttpModuleConfig>) -> Config {
    Config {
        state_dir: None,
        identity: IdentityConfig::default(),
        messages: MessagesConfig::default(),
        runtime: RuntimeConfig::default(),
        telemetry: qpx_core::config::TelemetryConfig {
            system_log: SystemLogConfig::default(),
            access_log: AccessLogConfig::default(),
            audit_log: AuditLogConfig::default(),
            metrics: None,
            otel: None,
            exporter: None,
        },
        security: qpx_core::config::SecurityConfig {
            auth: AuthConfig::default(),
            identity_sources: Vec::new(),
            decisions: qpx_core::config::DecisionConfig {
                services: Vec::new(),
            },
            destination: Default::default(),
            named_sets: Vec::new(),
            upstream_trust_profiles: Vec::new(),
        },
        http: qpx_core::config::HttpGlobalConfig::default(),
        traffic: qpx_core::config::TrafficConfig::default(),
        acme: None,
        edges: vec![qpx_core::config::EdgeConfig::Forward(IngressEdgeConfig {
            name: "forward".to_string(),
            mode: IngressEdgeMode::Forward,
            listen: "127.0.0.1:0".to_string(),
            default_action: ActionConfig {
                kind: ActionKind::Direct,
                upstream: None,
                local_response: None,
            },
            original_dst: None,
            tls_inspection: None,
            rules: Vec::new(),
            connection_filter: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: None,
            upstream_proxy: None,
            http3: None,
            connect_tcp: None,
            ftp: Default::default(),
            xdp: None,
            cache: None,
            capture: None,
            rate_limit: None,
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            http_modules,
        })],
        upstreams: Vec::new(),
        caches: Vec::new(),
    }
}

#[tokio::test(start_paused = true)]
async fn mitm_incremental_request_size_rule_refuses_before_reading() {
    use std::sync::Arc;
    use tokio::sync::Mutex;
    use tokio::time::{Duration, timeout};

    let mut config = mitm_config(Vec::new());
    config.runtime.unknown_length_exact_size = UnknownLengthExactSizePolicy::Buffer;
    let EdgeConfig::Forward(edge) = &mut config.edges[0] else {
        panic!("expected ingress edge");
    };
    edge.default_action.kind = ActionKind::Block;
    edge.streaming_requirement = Some(StreamingRequirement::Preferred);
    edge.rules.push(
        serde_yaml::from_str(
            r#"name: size
match:
  request_size: ['4']
action:
  type: respond
  local_response:
    status: 204"#,
        )
        .expect("request_size rule"),
    );
    let runtime = Runtime::new(config).expect("runtime");
    let (client_io, _server_io) = tokio::io::duplex(8192);
    let (sender, _connection) = qpx_http::protocol::common::handshake_http1(client_io)
        .await
        .expect("handshake");
    let (body_sender, body) = Body::channel();
    let request = Request::builder()
        .method(http::Method::POST)
        .uri("/upload")
        .header("host", "secure.example")
        .header("incremental", "?1")
        .body(body)
        .expect("request");
    let peer = "127.0.0.1:12345".parse().unwrap();
    let response = timeout(
        Duration::from_secs(1),
        proxy_mitm_request(
            request,
            runtime,
            Arc::new(Mutex::new(sender)),
            crate::http::mitm::MitmRouteContext {
                listener_name: "forward",
                src_addr: peer,
                direct_remote: peer,
                dst_port: 443,
                host: "secure.example",
                sni: "secure.example",
                upstream_cert: None,
            },
        ),
    )
    .await
    .expect("dispatch must not wait for a withheld body")
    .expect("response");
    drop(body_sender);

    assert_eq!(response.status(), http::StatusCode::NOT_IMPLEMENTED);
    let proxy_status = OrdinaryHeaderName::try_from("proxy-status").unwrap();
    assert!(
        response
            .headers()
            .get(&proxy_status)
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(";error=incremental_refused")
    );
}

#[tokio::test]
async fn mitm_http_modules_can_compress_responses() {
    let http_modules = vec![
        serde_yaml::from_str(
            r#"type: response_compression
settings:
  min_body_bytes: 1
  max_body_bytes: 65536
  content_types:
    - text/plain
  gzip: true
  brotli: false
  zstd: false
  gzip_level: 6
  brotli_level: 5
  zstd_level: 3"#,
        )
        .expect("http module config"),
    ];
    let runtime = mitm_runtime(http_modules);
    let sender = spawn_http1_send_request("mitm compression").await;
    let request = Request::builder()
        .method(http::Method::GET)
        .uri("/asset")
        .header("host", "secure.example")
        .header("accept-encoding", "gzip")
        .version(http::Version::HTTP_11)
        .body(Body::empty())
        .expect("request");

    let response = proxy_mitm_request(
        request,
        runtime,
        sender,
        crate::http::mitm::MitmRouteContext {
            listener_name: "forward",
            src_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            direct_remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            dst_port: 443,
            host: "secure.example",
            sni: "secure.example",
            upstream_cert: None,
        },
    )
    .await
    .expect("response");

    assert_eq!(
        crate::test_util::wire_headers(response.headers())
            .get(http::header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    let body = to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(decode_gzip(body.as_ref()), "mitm compression");
}

// Exercise the whole MITM request direction, including the real Hyper client
// handoff, rather than exporting a head just to inspect it inside the pipeline.
#[tokio::test]
async fn mitm_forwards_owned_request_bytes_and_body() {
    use http_body_util::BodyExt as _;
    use hyper_util::rt::TokioIo;
    use std::sync::Arc;
    use tokio::sync::{Mutex, oneshot};
    use tokio::time::{Duration, timeout};

    timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (observed_tx, observed_rx) = oneshot::channel();
        let observed_tx = Arc::new(Mutex::new(Some(observed_tx)));
        let server = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(server_io),
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let observed_tx = observed_tx.clone();
                        async move {
                            let (head, body) = req.into_parts();
                            let body = body.collect().await.expect("upstream body");
                            observed_tx
                                .lock()
                                .await
                                .take()
                                .expect("one request")
                                .send((head, body.to_bytes()))
                                .expect("observed request");
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Body::from(
                                "ok",
                            )))
                        }
                    }),
                )
                .await
                .expect("upstream server");
        });
        let (sender, connection) = qpx_http::protocol::common::handshake_http1(client_io)
            .await
            .expect("handshake");
        let connection = tokio::spawn(connection);
        let sender = Arc::new(Mutex::new(sender));
        let (mut body_tx, body) = Body::channel();
        let producer = tokio::spawn(async move {
            body_tx
                .send_data(bytes::Bytes::from_static(b"payload"))
                .await
                .expect("data");
        });
        let mut request = Request::builder()
            .method(http::Method::POST)
            .uri("/upload?part=1")
            .header("host", "secure.example")
            .header("x-order", "first")
            .header("x-order", "second")
            .header("connection", "x-remove")
            .header("x-remove", "hop only")
            .body(body)
            .expect("request");
        request
            .headers_mut()
            .insert("x-bytes", http::HeaderValue::from_bytes(b"a\x80z").unwrap());
        let response = proxy_mitm_request(
            request,
            mitm_runtime(Vec::new()),
            sender,
            crate::http::mitm::MitmRouteContext {
                listener_name: "forward",
                src_addr: "127.0.0.1:12345".parse().unwrap(),
                direct_remote: "127.0.0.1:12345".parse().unwrap(),
                dst_port: 443,
                host: "secure.example",
                sni: "secure.example",
                upstream_cert: None,
            },
        )
        .await
        .expect("MITM response");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            to_bytes(response.into_head_and_body().1)
                .await
                .unwrap()
                .as_ref(),
            b"ok"
        );
        let (head, body) = observed_rx.await.expect("observed request");
        assert_eq!(head.method, http::Method::POST);
        assert_eq!(head.uri, "/upload?part=1");
        assert_eq!(head.version, http::Version::HTTP_11);
        assert_eq!(head.headers["host"], "secure.example");
        assert_eq!(
            head.headers
                .get_all("x-order")
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            vec![b"first".as_slice(), b"second".as_slice()]
        );
        assert_eq!(head.headers["x-bytes"].as_bytes(), b"a\x80z");
        assert!(!head.headers.contains_key("x-remove"));
        assert_eq!(body.as_ref(), b"payload");
        producer.await.expect("body producer");
        connection.abort();
        server.abort();
    })
    .await
    .expect("bounded MITM round trip");
}

#[tokio::test]
async fn mitm_owned_ingress_retains_upgrade_cancellation_and_trailer_frames() {
    use crate::http::protocol::{l7, upgrade, websocket};
    use qpx_core::http_message::Request as OwnerRequest;

    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-check", http::HeaderValue::from_static("done"));
    let mut decoded = Request::builder()
        .uri("/socket")
        .header("host", "secure.example")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("trailer", "x-check")
        .body(Body::replay(
            bytes::Bytes::from_static(b"payload"),
            Some(trailers),
        ))
        .unwrap();
    let commit = upgrade::install(&mut decoded);
    let mut req = OwnerRequest::from_http(decoded);
    assert!(websocket::is_websocket_upgrade(req.method(), req.headers()).unwrap());
    let pending = upgrade::on(req.extensions_mut());
    l7::prepare_request_with_headers_in_place(&mut req, "qpx", None, true);
    assert_eq!(
        req.body_mut().data().await.unwrap().unwrap().as_ref(),
        b"payload"
    );
    assert!(req.body_mut().data().await.is_none());
    assert_eq!(
        req.body_mut().trailers().await.unwrap().unwrap()["x-check"],
        "done"
    );
    drop(commit);
    assert_eq!(
        pending.await.err().unwrap().to_string(),
        "downstream upgrade canceled"
    );
}

#[tokio::test]
async fn mitm_websocket_upstream_upgrade_relays_bytes_and_rejects_bad_accept() {
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    timeout(Duration::from_secs(5), async {
        for valid_accept in [true, false] {
            let (client_io, server_io) = tokio::io::duplex(8192);
            let server = tokio::spawn(async move {
                let service = service_fn(move |mut request: Request<Incoming>| async move {
                    let server_upgrade = hyper::upgrade::on(&mut request);
                    if valid_accept {
                        tokio::spawn(async move {
                            let upgraded = server_upgrade.await.expect("upstream upgrade");
                            let mut upgraded = TokioIo::new(upgraded);
                            let mut received = [0; 4];
                            upgraded
                                .read_exact(&mut received)
                                .await
                                .expect("client bytes");
                            assert_eq!(&received, b"ping");
                            upgraded.write_all(b"pong").await.expect("server bytes");
                        });
                    }
                    let accept = if valid_accept {
                        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
                    } else {
                        "invalid"
                    };
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(http::StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .header("sec-websocket-accept", accept)
                            .body(Body::empty())
                            .expect("101 response"),
                    )
                });
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server_io), service)
                    .with_upgrades()
                    .await
                    .expect("upstream server connection");
            });
            let (sender, connection) = qpx_http::protocol::common::handshake_http1(client_io)
                .await
                .expect("upstream client handshake");
            let connection = tokio::spawn(async move {
                connection
                    .with_upgrades()
                    .await
                    .expect("upstream client connection");
            });
            let sender = std::sync::Arc::new(tokio::sync::Mutex::new(sender));

            let mut request = Request::builder()
                .method(http::Method::GET)
                .uri("/socket")
                .version(http::Version::HTTP_11)
                .header(http::header::HOST, "secure.example")
                .header(http::header::CONNECTION, "upgrade")
                .header(http::header::UPGRADE, "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Body::empty())
                .expect("websocket request");
            let commit = crate::http::protocol::upgrade::install(&mut request);
            let (downstream_io, mut downstream_client) = tokio::io::duplex(64);
            commit.resolve_with_io(downstream_io);

            let result = proxy_mitm_request(
                request,
                mitm_runtime(Vec::new()),
                sender,
                crate::http::mitm::MitmRouteContext {
                    listener_name: "forward",
                    src_addr: "127.0.0.1:12345".parse().expect("source address"),
                    direct_remote: "127.0.0.1:12345".parse().expect("direct address"),
                    dst_port: 443,
                    host: "secure.example",
                    sni: "secure.example",
                    upstream_cert: None,
                },
            )
            .await;

            if valid_accept {
                let response = result.expect("valid WebSocket response");
                assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
                assert_eq!(
                    crate::test_util::wire_headers(response.headers())
                        .get("sec-websocket-accept")
                        .and_then(|value| value.to_str().ok()),
                    Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                );
                downstream_client
                    .write_all(b"ping")
                    .await
                    .expect("downstream bytes");
                let mut relayed = [0; 4];
                timeout(
                    Duration::from_secs(1),
                    downstream_client.read_exact(&mut relayed),
                )
                .await
                .expect("relay response timeout")
                .expect("relayed bytes");
                assert_eq!(&relayed, b"pong");
            } else {
                let error = result.expect_err("invalid WebSocket accept must be rejected");
                assert!(
                    format!("{error:#}").contains("WebSocket accept does not match request key"),
                    "unexpected validation error: {error:#}"
                );
            }

            drop(downstream_client);
            server.abort();
            connection.abort();
        }
    })
    .await
    .expect("bounded MITM WebSocket upgrade test");
}
