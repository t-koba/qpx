use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn decision_service_template_forwards_allowed_connect() -> Result<()> {
    let dir = temp_dir("qpxd-decision-service-connect-e2e")?;
    let policy_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let policy_addr = policy_listener.local_addr()?;
    let policy = tokio::spawn(async move {
        let (mut stream, _) = policy_listener.accept().await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await?);
            if request.len() > 64 * 1024 {
                anyhow::bail!("decision-service request head exceeds test bound");
            }
        }
        let content_length = String::from_utf8_lossy(&request)
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        if content_length > 64 * 1024 {
            anyhow::bail!("decision-service request body exceeds test bound");
        }
        let body_start = request.len();
        request.resize(body_start + content_length, 0);
        stream.read_exact(&mut request[body_start..]).await?;

        let response_body = b"{\"decision\":\"allow\"}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        stream.write_all(response.as_bytes()).await?;
        stream.write_all(response_body).await?;
        stream.shutdown().await?;
        Ok::<_, anyhow::Error>(request)
    });

    let (echo_addr, captured) = serve_tcp_echo_once().await?;
    let cfg = dir.join("decision-service.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("decision-service.log"), |port| {
            include_str!("../../config-templates/decision-service.yaml")
                .replace("127.0.0.1:18080", &format!("127.0.0.1:{port}"))
                .replace("127.0.0.1:8181", &policy_addr.to_string())
        })?;

    let proxy_addr = ("127.0.0.1", port);
    let mut client = timeout(Duration::from_secs(3), TcpStream::connect(proxy_addr)).await??;
    let authority = echo_addr.to_string();
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await?;
    let (status, _, _) = timeout(Duration::from_secs(5), read_http1_head(&mut client)).await??;
    assert_eq!(
        status, 200,
        "an external Allow must reach the template's direct action"
    );

    client.write_all(b"ping").await?;
    let mut pong = [0; 4];
    timeout(Duration::from_secs(3), client.read_exact(&mut pong)).await??;
    assert_eq!(&pong, b"pong");

    let policy_request = timeout(Duration::from_secs(3), policy).await???;
    assert!(policy_request.starts_with(b"POST /authorize HTTP/1.1\r\n"));
    assert!(String::from_utf8_lossy(&policy_request).contains("CONNECT"));
    assert_eq!(timeout(Duration::from_secs(5), captured).await??, b"ping");
    Ok(())
}
