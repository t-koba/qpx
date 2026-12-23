use crate::reverse::h3::terminate::*;
use crate::runtime::Runtime;
use crate::tls::sniff::extract_client_hello_info_from_handshake;
use qpx_core::config::{
    ActionConfig, ActionKind, Config, MatchConfig, ReverseEdgeConfig, ReverseRouteConfig,
    RuleConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::quic::{Keys, Version};
use rustls::{CipherSuite, Side};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::io::IoSliceMut;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};



#[derive(Default)]
struct ReverseTestOptions {
    enforce_sni_host_match: bool,
    guard_json_body: bool,
}

fn build_reloadable_reverse_with_filter(
    connection_filter: Vec<RuleConfig>,
    options: ReverseTestOptions,
) -> ReloadableReverse {
    let reverse_cfg = ReverseEdgeConfig {
        name: "test".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: None,
        http3: None,
        xdp: None,
        enforce_sni_host_match: options.enforce_sni_host_match,
        sni_host_exceptions: Vec::new(),
        policy_context: None,
        connection_filter,
        destination_resolution: None,
        streaming: None,
        grpc: None,
        sse: None,
        routes: vec![ReverseRouteConfig {
            name: Some("route".to_string()),
            r#match: MatchConfig::default(),
            target: qpx_core::config::ReverseRouteTargetConfig::LocalResponse {
                response: Box::new(qpx_core::config::LocalResponseConfig {
                    status: 200,
                    body: "ok".to_string(),
                    ..Default::default()
                }),
            },
            mirrors: Vec::new(),
            headers: None,
            timeout_ms: None,
            health_check: None,
            cache: None,
            capture: None,
            rate_limit: None,
            path_rewrite: None,
            upstream_trust_profile: None,
            upstream_trust: None,
            lifecycle: None,
            affinity: None,
            policy_context: None,
            http: None,
            http_guard_profile: options.guard_json_body.then(|| "json-body".to_string()),
            destination_resolution: None,
            resilience: None,
            http_modules: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: options
                .guard_json_body
                .then_some(qpx_core::config::StreamingRequirement::Preferred),
        }],
        tls_passthrough_routes: Vec::new(),
    };
    let config = Config {
        security: qpx_core::config::SecurityConfig::default(),
        http: qpx_core::config::HttpGlobalConfig {
            guard_profiles: if options.guard_json_body {
                vec![qpx_core::config::HttpGuardProfileConfig {
                    name: "json-body".to_string(),
                    normalize: Default::default(),
                    protocol_safety: Default::default(),
                    limits: Default::default(),
                    json: qpx_core::config::HttpGuardJsonConfig {
                        max_depth: Some(4),
                        ..Default::default()
                    },
                    multipart: Default::default(),
                }]
            } else {
                Vec::new()
            },
            ..Default::default()
        },
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        ..Config::default()
    };
    let runtime = Runtime::new(config).expect("runtime");
    ReloadableReverse::new(
        reverse_cfg,
        runtime,
        Arc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse")
}

#[tokio::test]
async fn reverse_quic_connection_filter_matches_client_hello_metadata() {
    let reverse = build_reloadable_reverse_with_filter(
        vec![RuleConfig {
            name: "block-quic".to_string(),
            r#match: Some(MatchConfig {
                sni: vec!["blocked.example".to_string()],
                alpn: vec!["h3".to_string()],
                tls_version: vec!["tls1.3".to_string()],
                ..Default::default()
            }),
            auth: None,
            action: Some(ActionConfig {
                kind: ActionKind::Block,
                upstream: None,
                local_response: None,
            }),
            headers: None,
            rate_limit: None,
        }],
        ReverseTestOptions::default(),
    );
    let packet = build_client_initial("blocked.example", Some(b"h3"));
    let client_hello = crate::transparent::quic::extract_quic_client_hello_info(packet.as_slice())
        .expect("client hello");
    assert_eq!(client_hello.sni.as_deref(), Some("blocked.example"));
    assert_eq!(client_hello.alpn.as_deref(), Some("h3"));
    assert_eq!(client_hello.tls_version.as_deref(), Some("tls1.3"));
    let matched = reverse_quic_connection_filter_match(
        &reverse,
        "127.0.0.1:54000".parse().expect("remote"),
        443,
        packet.as_slice(),
    )
    .expect("matched");
    assert_eq!(
        matched.0,
        crate::tcp_bindings::filter::ConnectionFilterStage::ClientHello
    );
    assert_eq!(matched.1, "block-quic");
    assert_eq!(matched.2.as_deref(), Some("blocked.example"));
}

#[tokio::test]
async fn filter_quic_recv_batch_drops_blocked_initials_and_compacts_batch() {
    let reverse = build_reloadable_reverse_with_filter(
        vec![RuleConfig {
            name: "block-quic".to_string(),
            r#match: Some(MatchConfig {
                sni: vec!["blocked.example".to_string()],
                ..Default::default()
            }),
            auth: None,
            action: Some(ActionConfig {
                kind: ActionKind::Block,
                upstream: None,
                local_response: None,
            }),
            headers: None,
            rate_limit: None,
        }],
        ReverseTestOptions::default(),
    );
    let blocked = build_client_initial("blocked.example", Some(b"h3"));
    let allowed = build_client_initial("allowed.example", Some(b"h3"));
    assert_eq!(
        crate::transparent::quic::extract_quic_client_hello_info(blocked.as_slice())
            .and_then(|hello| hello.sni),
        Some("blocked.example".to_string())
    );
    assert_eq!(
        crate::transparent::quic::extract_quic_client_hello_info(allowed.as_slice())
            .and_then(|hello| hello.sni),
        Some("allowed.example".to_string())
    );
    let mut first = blocked.clone();
    first.extend_from_slice(allowed.as_slice());
    let second = blocked.clone();
    let mut meta = [
        quinn::udp::RecvMeta {
            addr: "127.0.0.1:54000".parse().expect("addr"),
            len: first.len(),
            stride: blocked.len(),
            ecn: None,
            dst_ip: None,
        },
        quinn::udp::RecvMeta {
            addr: "127.0.0.1:54001".parse().expect("addr"),
            len: second.len(),
            stride: second.len(),
            ecn: None,
            dst_ip: None,
        },
    ];
    let mut second_buf = second.clone();
    let mut bufs = [
        IoSliceMut::new(first.as_mut_slice()),
        IoSliceMut::new(second_buf.as_mut_slice()),
    ];
    let count = filter_quic_recv_batch(&reverse, 443, &mut bufs, &mut meta, 2);
    assert_eq!(count, 1);
    assert_eq!(meta[0].len, allowed.len());
    assert_eq!(meta[0].stride, allowed.len());
    assert_eq!(&bufs[0][..allowed.len()], allowed.as_slice());
}

fn build_client_initial(server_name: &str, alpn: Option<&[u8]>) -> Vec<u8> {
    let (packet, handshake) = client_initial(server_name, alpn);
    let hello = extract_client_hello_info_from_handshake(handshake.as_slice())
        .expect("client hello");
    assert_eq!(hello.sni.as_deref(), Some(server_name));
    packet
}



fn encode_quic_varint(value: u64, out: &mut Vec<u8>) -> Result<(), &'static str> {
    match value {
        0..=63 => out.push(value as u8),
        64..=16383 => {
            let encoded = 0x4000 | value as u16;
            out.extend_from_slice(&encoded.to_be_bytes());
        }
        16384..=1_073_741_823 => {
            let encoded = 0x8000_0000 | value as u32;
            out.extend_from_slice(&encoded.to_be_bytes());
        }
        1_073_741_824..=4_611_686_018_427_387_903 => {
            let encoded = 0xc000_0000_0000_0000 | value;
            out.extend_from_slice(&encoded.to_be_bytes());
        }
        _ => return Err("value too large"),
    }
    Ok(())
}

#[derive(Debug)]
struct ReadCountingBody(Arc<AtomicUsize>);

impl http_body::Body for ReadCountingBody {
    type Data = bytes::Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(None)
    }
}

#[tokio::test]
async fn incremental_guard_observation_is_refused_before_body_polling() {
    let reverse = build_reloadable_reverse_with_filter(
        Vec::new(),
        ReverseTestOptions {
            guard_json_body: true,
            ..Default::default()
        },
    );
    let handler = ReverseH3Handler { reverse };
    let conn = crate::http3::listener::H3ConnInfo {
        remote_addr: "127.0.0.1:54000".parse().expect("remote address"),
        dst_port: 443,
        tls_sni: Some(Arc::<str>::from("first.example")),
        peer_certificates: None,
        connection_age_limit: None,
    };
    let polls = Arc::new(AtomicUsize::new(0));
    let request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method("POST")
            .version(http::Version::HTTP_3)
            .uri("https://first.example/resource")
            .header("content-type", "application/json")
            .header("incremental", "?1")
            .body(Body::wrap(ReadCountingBody(polls.clone())))
            .expect("incremental request"),
    );

    let response = handler.handle_http(request, conn.clone()).await;
    assert_eq!(response.status(), http::StatusCode::NOT_IMPLEMENTED);
    let proxy_status = qpx_core::http_message::OrdinaryHeaderName::try_from("proxy-status")
        .expect("ordinary header");
    assert!(
        response
            .headers()
            .get(&proxy_status)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("error=incremental_refused"))
    );
    assert_eq!(polls.load(Ordering::Relaxed), 0);

    // False and malformed values do not bypass the guard: its invalid-JSON
    // rejection remains observable instead of being converted to 501.
    for incremental in [Some("?0"), Some("not-a-boolean"), None] {
        let mut builder = http::Request::builder()
            .method("POST")
            .version(http::Version::HTTP_3)
            .uri("https://first.example/resource")
            .header("content-type", "application/json");
        if let Some(value) = incremental {
            builder = builder.header("incremental", value);
        }
        let request = qpx_core::http_message::Request::from_http(
            builder.body(Body::from("not-json")).expect("guard request"),
        );
        let response = handler.handle_http(request, conn.clone()).await;
        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    }

    // With no route-body inspection, Incremental remains untouched by the
    // guard-specific refusal path.
    let unguarded = ReverseH3Handler {
        reverse: build_reloadable_reverse_with_filter(Vec::new(), ReverseTestOptions::default()),
    };
    let request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method("POST")
            .version(http::Version::HTTP_3)
            .uri("https://first.example/resource")
            .header("incremental", "?1")
            .body(Body::from("body"))
            .expect("unguarded request"),
    );
    let response = unguarded.handle_http(request, conn).await;
    assert_eq!(response.status(), http::StatusCode::OK);
}
