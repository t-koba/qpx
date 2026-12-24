use crate::upstream::http1::UpstreamProxyScheme;
use crate::upstream::pool::ResolvedUpstreamProxy;
use anyhow::{Result, anyhow};
use hyper::header::{HOST, HeaderValue};
use hyper::{StatusCode, Version};
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use qpx_http::protocol::address::format_authority_host_port;
use qpx_http::protocol::semantics::via_header_value;
use qpx_http::tls::builder::connect_client_http1;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::lookup_host;
use tokio::time::{Duration, Instant, timeout, timeout_at};

pub type TunnelIo = qpx_http::tls::builder::BoxTlsStream;

pub struct ConnectedTunnel {
    pub io: TunnelIo,
    pub peer_addr: Option<SocketAddr>,
}

const MAX_CONNECT_RESPONSE_HEADER_BYTES: usize = 64 * 1024;

fn build_upstream_connect_request(
    authority: &str,
    proxy_authorization: Option<&HeaderValue>,
    proxy_name: &str,
) -> Result<String> {
    // Owner CONNECT head at the genuine network serialization boundary: the
    // shared Via/trace helpers see the same owner headers that are serialized.
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from(HOST).expect("host is ordinary"),
        HeaderValue::from_str(authority)?,
    );
    if let Some(value) = proxy_authorization {
        headers.insert(
            OrdinaryHeaderName::try_from("proxy-authorization")
                .expect("proxy-authorization is ordinary"),
            value.clone(),
        );
    }
    if let Some(value) = via_header_value(Version::HTTP_11, proxy_name) {
        headers.append(
            OrdinaryHeaderName::try_from("via").expect("via is ordinary"),
            value,
        );
    }
    qpx_observability::inject_trace_context(&mut headers);

    let mut request = format!("CONNECT {} HTTP/1.1\r\n", authority);
    for (name, value) in headers.iter() {
        request.push_str(name.as_str());
        request.push_str(": ");
        request.push_str(value.to_str()?);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    Ok(request)
}

pub(crate) async fn connect_via_upstream(
    upstream: &ResolvedUpstreamProxy,
    host: &str,
    port: u16,
    proxy_name: &str,
    handshake_timeout: Duration,
) -> Result<ConnectedTunnel> {
    let endpoint = upstream.endpoint().clone();
    let started = std::time::Instant::now();
    let deadline = Instant::now() + handshake_timeout;
    let addresses = match timeout_at(deadline, lookup_host(endpoint.authority.as_str())).await {
        Ok(Ok(addresses)) => addresses,
        Ok(Err(err)) => {
            upstream.mark_connect_error();
            return Err(err.into());
        }
        Err(_) => {
            upstream.mark_timeout();
            return Err(anyhow!("upstream proxy connect timed out"));
        }
    };
    let tcp = match crate::upstream::dial::connect_first_staggered(
        addresses,
        crate::upstream::dial::CONNECTION_ATTEMPT_DELAY,
        deadline,
        |address| async move {
            crate::upstream::dial::connect_tcp_at(address)
                .await
                .map_err(anyhow::Error::from)
        },
    )
    .await
    {
        Ok(tcp) => tcp,
        Err(_) if Instant::now() >= deadline => {
            upstream.mark_timeout();
            return Err(anyhow!("upstream proxy connect timed out"));
        }
        Err(err) => {
            upstream.mark_connect_error();
            return Err(err);
        }
    };
    let _ = tcp.set_nodelay(true);
    let peer_addr = tcp.peer_addr().ok();
    let mut stream: TunnelIo = match endpoint.scheme {
        UpstreamProxyScheme::Http => Box::new(tcp),
        UpstreamProxyScheme::Https => match timeout(
            handshake_timeout,
            connect_client_http1(endpoint.host.as_str(), tcp, true, upstream.trust()),
        )
        .await
        {
            Ok(Ok((tls, _cert))) => tls,
            Ok(Err(err)) => {
                upstream.mark_connect_error();
                return Err(err);
            }
            Err(_) => {
                upstream.mark_timeout();
                return Err(anyhow!("upstream proxy TLS handshake timed out"));
            }
        },
    };
    let authority = format_authority_host_port(host, port);
    let connect_req = build_upstream_connect_request(
        &authority,
        endpoint.proxy_authorization.as_ref(),
        proxy_name,
    )?;
    match timeout(handshake_timeout, stream.write_all(connect_req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            upstream.mark_reset();
            return Err(err.into());
        }
        Err(_) => {
            upstream.mark_timeout();
            return Err(anyhow!("upstream proxy CONNECT write timed out"));
        }
    }

    let mut raw = Vec::with_capacity(256);
    let mut one = [0u8; 1];
    loop {
        raw.clear();
        match timeout(handshake_timeout, async {
            loop {
                if raw.len() >= MAX_CONNECT_RESPONSE_HEADER_BYTES {
                    return Err(anyhow!("upstream CONNECT response headers too large"));
                }
                let n = stream.read(&mut one).await?;
                if n == 0 {
                    return Err(anyhow!(
                        "upstream CONNECT response closed before completion"
                    ));
                }
                raw.push(one[0]);
                if raw.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                upstream.mark_reset();
                return Err(err);
            }
            Err(_) => {
                upstream.mark_timeout();
                return Err(anyhow!("upstream CONNECT response timed out"));
            }
        }

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut res = httparse::Response::new(&mut headers);
        let status = match res.parse(&raw)? {
            httparse::Status::Complete(_) => res
                .code
                .ok_or_else(|| anyhow!("upstream CONNECT missing status code"))?,
            httparse::Status::Partial => {
                return Err(anyhow!("upstream CONNECT response incomplete"));
            }
        };
        if (100..200).contains(&status) {
            continue;
        }
        if !(200..300).contains(&status) {
            match validated_upstream_connect_failure_status(status) {
                Some(status) => upstream.mark_http_response(status, started.elapsed()),
                None => upstream.mark_reset(),
            }
            return Err(anyhow!("upstream CONNECT failed with status {}", status));
        }
        break;
    }
    upstream.mark_success();
    Ok(ConnectedTunnel {
        io: stream,
        peer_addr,
    })
}

fn validated_upstream_connect_failure_status(status: u16) -> Option<StatusCode> {
    let status = StatusCode::from_u16(status).ok()?;
    qpx_http::protocol::semantics::validate_http_status_class(status, "upstream CONNECT response")
        .ok()
}

pub(crate) async fn connect_tunnel_target(
    host: &str,
    port: u16,
    upstream: Option<&ResolvedUpstreamProxy>,
    proxy_name: &str,
    timeout_dur: Duration,
    handshake_timeout: Duration,
) -> Result<ConnectedTunnel> {
    if let Some(upstream) = upstream {
        return match timeout(
            timeout_dur,
            connect_via_upstream(upstream, host, port, proxy_name, handshake_timeout),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                upstream.mark_timeout();
                Err(anyhow!("upstream tunnel connect timed out"))
            }
        };
    }
    let stream =
        crate::upstream::dial::connect_host_staggered(host, port, Some(timeout_dur)).await?;
    let _ = stream.set_nodelay(true);
    let peer_addr = stream.peer_addr().ok();
    Ok(ConnectedTunnel {
        io: Box::new(stream),
        peer_addr,
    })
}

#[cfg(test)]
mod tests {
    use crate::upstream::connect::*;

    #[tokio::test]
    async fn configured_connect_timeout_bounds_stalled_response() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream =
            ResolvedUpstreamProxy::direct(&format!("http://{}", listener.local_addr()?))?;
        let stall = || async {
            let (mut socket, _) = listener.accept().await?;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await?);
            }
            assert!(head.starts_with(b"CONNECT example.com:443 HTTP/1.1\r\n"));
            // join! retains the open socket until the client finishes.
            Ok::<_, anyhow::Error>(socket)
        };
        let connect = |limit| connect_via_upstream(&upstream, "example.com", 443, "qpx", limit);
        timeout(Duration::from_secs(4), async {
            let bound = Duration::from_secs(2);
            let start = std::time::Instant::now();
            let (peer, result) =
                tokio::join!(stall(), timeout(bound, connect(Duration::from_millis(125))));
            peer?;
            let err = result?.err().expect("stalled CONNECT must fail");
            assert_eq!(err.to_string(), "upstream CONNECT response timed out");
            assert!(start.elapsed() < bound);
            // The still-pending contrast for a large timeout now lives in the
            // configured forward e2e
            // (`forward_connect_uses_configured_handshake_timeout`), which proves
            // config -> plan -> forward CONNECT uses the configured value; the
            // helper keeps only the exact `connect_via_upstream` error contract
            // the e2e 502 cannot see.
            Ok(())
        })
        .await?
    }

    #[test]
    fn build_upstream_connect_request_adds_via_and_trace_context() {
        let request =
            build_upstream_connect_request("example.com:443", None, "qpx").expect("request");
        assert!(request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(request.contains("host: example.com:443\r\n"));
        assert!(request.contains("via: 1.1 qpx\r\n"));
    }

    #[test]
    fn upstream_connect_failure_status_rejects_non_http_status_class() {
        assert_eq!(
            validated_upstream_connect_failure_status(599),
            Some(StatusCode::from_u16(599).expect("599"))
        );
        assert_eq!(validated_upstream_connect_failure_status(600), None);
        assert_eq!(validated_upstream_connect_failure_status(999), None);
    }
}
