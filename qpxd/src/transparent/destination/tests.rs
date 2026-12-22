use crate::transparent::destination::*;
use cidr::IpCidr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn resolve_http_target_prefers_original_target_over_host_fallback() {
    let request = hyper::Request::builder()
        .uri("/resource")
        .header(http::header::HOST, "ignored.example:8080")
        .body(Body::empty())
        .expect("request");
    let request = Request::from_http(request);
    let fallback = ConnectTarget::Socket("127.0.0.1:18080".parse().expect("socket"));

    let (target, host_for_match) = resolve_http_target(&request, Some(&fallback)).expect("target");
    assert!(matches!(target, ConnectTarget::Socket(addr) if addr.port() == 18080));
    assert_eq!(host_for_match.as_deref(), Some("127.0.0.1"));
}

#[test]
fn resolve_http_target_uses_host_header_when_original_target_is_unavailable() {
    let request = hyper::Request::builder()
        .uri("/resource")
        .header(http::header::HOST, "example.com:8443")
        .body(Body::empty())
        .expect("request");

    let request = Request::from_http(request);
    let (target, host_for_match) = resolve_http_target(&request, None).expect("target");
    assert!(matches!(target, ConnectTarget::HostPort(ref host, 8443) if host == "example.com"));
    assert_eq!(host_for_match.as_deref(), Some("example.com"));
}

#[test]
fn resolve_http_target_uses_uri_authority_and_rejects_missing_host() {
    let request = Request::from_http(
        hyper::Request::builder()
            .uri("http://example.net:8081/resource")
            .body(Body::empty())
            .expect("request"),
    );
    let (target, host) = resolve_http_target(&request, None).expect("target");
    assert!(matches!(target, ConnectTarget::HostPort(ref host, 8081) if host == "example.net"));
    assert_eq!(host.as_deref(), Some("example.net"));
    let missing = Request::from_http(hyper::Request::new(Body::empty()));
    assert!(resolve_http_target(&missing, None).is_err());
}

#[tokio::test]
async fn xdp_proxy_v2_destination_resolver_uses_proxy_metadata_for_target() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let listen_addr = listener.local_addr().expect("listen addr");
    let payload = b"CONNECT example.com:443 HTTP/1.1\r\n\r\n".to_vec();
    let client_payload = payload.clone();
    let proxy = crate::test_util::proxy_v2_header(
        "10.2.3.4:41234".parse().expect("src"),
        "203.0.113.8:8443".parse().expect("dst"),
    );

    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(listen_addr).await.expect("connect");
        stream.write_all(&proxy).await.expect("write proxy");
        stream
            .write_all(&client_payload)
            .await
            .expect("write payload");
    });

    let (stream, remote_addr) = listener.accept().await.expect("accept");
    let resolver = DestinationResolver::XdpProxyV2 {
        require_metadata: true,
        trusted_peers: vec!["127.0.0.0/8".parse::<IpCidr>().expect("cidr")],
        original_dst_source: OriginalDstSource::LinuxSoOriginalDst,
    };
    let (mut prefixed, effective_remote, direct_remote, target) = resolver
        .resolve_original_target(stream, remote_addr, Duration::from_secs(1))
        .await
        .expect("resolve");

    assert_eq!(effective_remote, "10.2.3.4:41234".parse().unwrap());
    assert_eq!(direct_remote, remote_addr);
    assert!(matches!(
        target,
        Some(ConnectTarget::Socket(addr)) if addr == "203.0.113.8:8443".parse().unwrap()
    ));
    let mut buf = vec![0u8; payload.len()];
    prefixed.read_exact(&mut buf).await.expect("read prefixed");
    assert_eq!(buf, payload);
    client.await.expect("client");
}
