use crate::http::codec::h2::{
    http_uri_to_http1_uri, recv_h2_response_with_interim, tuned_h2_client_builder,
};
use crate::http::protocol::l7::prepare_request_with_headers_in_place;
use ::http::{Method, Response as Http1Response, Uri};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::ext::Protocol as H2Protocol;
use h2::{Reason as H2Reason, RecvStream as H2RecvStream};
use qpx_core::http_message::{Headers, Request};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use qpx_http::protocol::address::parse_authority_host_port;
use qpx_http::tls::builder::{BoxTlsStream, connect_client_h2_h1};
use std::{future::poll_fn, task::Poll};
use tokio::time::{Duration, Instant, timeout_at};
use tracing::warn;

mod relay;
pub(super) use relay::*;

pub(super) struct H2ExtendedConnectUpstream {
    pub(super) interim: Vec<crate::upstream::raw_http1::InterimResponseHead>,
    pub(super) response: Http1Response<H2RecvStream>,
    pub(super) send_stream: h2::SendStream<Bytes>,
}

pub(super) async fn open_upstream_h2_extended_connect_stream(
    uri: &Uri,
    sanitized_headers: &Headers,
    protocol: H2Protocol,
    proxy_name: &str,
    upstream: Option<&crate::forward::request::ExtendedProxy>,
    timeout_dur: Duration,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<H2ExtendedConnectUpstream> {
    let (connect_host, connect_port, use_tls) =
        parse_h2_extended_connect_upstream(uri, upstream.map(|p| p.url.as_str()))?;
    let trust = upstream.and_then(|p| p.trust()).or(trust);
    let deadline = crate::runtime::tokio_deadline_after(timeout_dur);
    let connect = async {
        let tcp = if let Some(address) = upstream.and_then(|p| p.address) {
            qpx_core::dial::connect_tcp_staggered([address], Some(deadline)).await?
        } else {
            qpx_core::dial::connect_host_staggered(
                &connect_host,
                connect_port,
                Some(deadline.saturating_duration_since(Instant::now())),
            )
            .await?
        };
        let _ = tcp.set_nodelay(true);
        if !use_tls {
            return Ok(Box::new(tcp) as BoxTlsStream);
        }
        let (tls, negotiated_h2, _) = connect_client_h2_h1(&connect_host, tcp, true, trust).await?;
        if !negotiated_h2 {
            return Err(anyhow!(
                "extended CONNECT upstream did not negotiate HTTP/2"
            ));
        }
        Ok(tls)
    };
    let mut request = prepare_h2_upstream_connect_request(uri, sanitized_headers, proxy_name)?;
    request.extensions_mut().insert(protocol);
    establish_extended_connect(connect, request, deadline).await
}

async fn establish_extended_connect(
    connect: impl Future<Output = Result<BoxTlsStream>>,
    request: Request<Body>,
    deadline: Instant,
) -> Result<H2ExtendedConnectUpstream> {
    timeout_at(deadline, async {
        let request = request.map_body(|_| ()).into_http_for_codec()?;
        let (sender, connection) = tuned_h2_client_builder().handshake(connect.await?).await?;
        let mut connection = Box::pin(connection);
        poll_fn(|cx| match connection.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Err(anyhow!(
                "upstream closed before enabling extended CONNECT"
            ))),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err.into())),
            Poll::Pending if sender.is_extended_connect_protocol_enabled() => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        })
        .await?;

        // Own the driver until the final head. Cancelling setup must also
        // close the transport, even if the peer stops reading.
        let exchange = async move {
            let mut sender = sender.ready().await?;
            let (mut response, send_stream) = sender.send_request(request, false)?;
            let (interim, response) = recv_h2_response_with_interim(&mut response).await?;
            Ok::<_, anyhow::Error>(H2ExtendedConnectUpstream {
                interim,
                response,
                send_stream,
            })
        };
        tokio::pin!(exchange);
        let upstream = tokio::select! {
            result = &mut exchange => result?,
            _ = &mut connection => return exchange.await,
        };
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                warn!(error = ?err, "extended CONNECT upstream h2 connection closed");
            }
        });
        Ok(upstream)
    })
    .await
    .map_err(|_| anyhow!("HTTP/2 extended CONNECT establishment timed out"))?
}

pub(super) fn prepare_h2_upstream_connect_request(
    uri: &Uri,
    headers: &Headers,
    proxy_name: &str,
) -> Result<Request<Body>> {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = http_uri_to_http1_uri(uri, "invalid HTTP/2 extended CONNECT uri")?;
    *request.version_mut() = http::Version::HTTP_2;
    *request.headers_mut() = headers.clone();
    prepare_request_with_headers_in_place(&mut request, proxy_name, None, false);
    Ok(request)
}

fn parse_h2_extended_connect_upstream(
    uri: &Uri,
    upstream: Option<&str>,
) -> Result<(String, u16, bool)> {
    if let Some(upstream) = upstream {
        if upstream.contains("://") {
            let parsed = url::Url::parse(upstream)?;
            let use_tls = match parsed.scheme() {
                "https" | "wss" | "h2" => true,
                "http" | "ws" | "h2c" => false,
                _ => return Err(anyhow!("unsupported extended CONNECT upstream scheme")),
            };
            let host = crate::upstream::url_peer_host(&parsed)?;
            let port = parsed
                .port()
                .unwrap_or_else(|| default_port_for_scheme(parsed.scheme()));
            return Ok((host, port, use_tls));
        }
        let (host, port) = parse_authority_host_port(upstream, 80)
            .ok_or_else(|| anyhow!("invalid extended CONNECT upstream authority"))?;
        return Ok((host, port, false));
    }

    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("extended CONNECT missing authority"))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let (host, port) =
        parse_authority_host_port(authority.as_str(), default_port_for_scheme(scheme))
            .ok_or_else(|| anyhow!("invalid extended CONNECT authority"))?;
    let use_tls = matches!(scheme, "https" | "wss" | "h2");
    Ok((host, port, use_tls))
}

pub(super) use crate::http::protocol::default_port_for_http_upstream_scheme as default_port_for_scheme;

/// Relay an inbound HTTP/2 CONNECT-TCP stream against a TCP socket.
///
/// Downstream DATA carries draft-18 capsules decoded incrementally with bounded
/// memory (`ConnectTcpReceiveDecoder` buffers at most 16 header bytes and never
/// a whole payload). `FINAL_DATA` shuts the TCP write half; TCP EOF is forwarded
/// downstream as empty `FINAL_DATA` with a clean end. Malformed or truncated
/// capsule data, abrupt TCP closure, idle timeouts and quota overruns abort the
/// response body with a CONNECT-TCP protocol error, which the H2 codec maps to
/// `CONNECT_ERROR` (never clean FIN). A clean downstream FIN requires prior
/// `FINAL_DATA`, per draft-18 §4.
pub(super) fn spawn_h2_connect_tcp_relay(
    mut downstream_body: Body,
    tcp: crate::upstream::connect::TunnelIo,
    tunnel_idle_timeout: Duration,
    rate_limit_ctx: crate::rate_limit::RateLimitContext,
    request_limits: crate::rate_limit::AppliedRateLimits,
    concurrency_permits: crate::rate_limit::ConcurrencyPermits,
) -> Body {
    use super::tcp::{
        ConnectTcpReceiveDecoder, encode_connect_tcp_data, encode_connect_tcp_final_data,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn apply_bandwidth(
        ctx: &crate::rate_limit::RateLimitContext,
        limits: &crate::rate_limit::AppliedRateLimits,
        bytes: usize,
    ) -> Result<()> {
        let delay = limits
            .reserve_bytes(ctx, bytes as u64)
            .map_err(|_| anyhow!("CONNECT-TCP bandwidth quota exceeded"))?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }

    async fn with_idle_deadline<T>(
        deadline: tokio::time::Instant,
        operation: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::time::timeout_at(deadline, operation)
            .await
            .map_err(|_| anyhow!("CONNECT-TCP idle timeout"))?
    }

    fn abort_with_connect_error(sender: &mut Option<qpx_http::body::Sender>) {
        if let Some(mut sender) = sender.take() {
            sender.abort_with(qpx_http::body::BodyError::connect_protocol_error());
        }
    }

    let (sender, body) = Body::channel_with_capacity(16);
    tokio::spawn(async move {
        // Keep the configured connection slot until this relayed stream ends.
        let _concurrency_permits = concurrency_permits;
        let mut sender = Some(sender);
        let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let mut client_eof = false;
        let mut server_eof = false;
        let mut tcp_write_closed = false;
        let mut tcp_buf = vec![0u8; 16 * 1024];
        let mut idle_deadline = crate::runtime::tokio_deadline_after(tunnel_idle_timeout);
        loop {
            if client_eof && server_eof {
                break;
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(idle_deadline) => {
                    warn!("HTTP/2 CONNECT-TCP idle timeout");
                    abort_with_connect_error(&mut sender);
                    return;
                }
                next = downstream_body.data(), if !client_eof => {
                    match next {
                        Some(Ok(chunk)) => {
                            let feed = match decoder.feed(chunk) {
                                Ok(feed) => feed,
                                Err(err) => {
                                    warn!(error = ?err, "HTTP/2 CONNECT-TCP downstream capsule error");
                                    abort_with_connect_error(&mut sender);
                                    return;
                                }
                            };
                            let result = with_idle_deadline(idle_deadline, async {
                                for data in feed.writes {
                                    apply_bandwidth(&rate_limit_ctx, &request_limits, data.len())
                                        .await?;
                                    tcp_write.write_all(data.as_ref()).await?;
                                }
                                if feed.fin_completed && !tcp_write_closed {
                                    tcp_write.shutdown().await?;
                                }
                                Ok::<(), anyhow::Error>(())
                            })
                            .await;
                            if let Err(err) = result {
                                warn!(error = ?err, "HTTP/2 CONNECT-TCP downstream relay failed");
                                abort_with_connect_error(&mut sender);
                                return;
                            }
                            if feed.fin_completed {
                                tcp_write_closed = true;
                            }
                            idle_deadline =
                                crate::runtime::tokio_deadline_after(tunnel_idle_timeout);
                        }
                        Some(Err(err)) => {
                            // The downstream peer is gone; just close TCP.
                            warn!(error = ?err, "HTTP/2 CONNECT-TCP downstream body failed");
                            return;
                        }
                        None => {
                            // Clean downstream FIN requires FINAL_DATA (draft-18 §4).
                            if let Err(err) = decoder.check_eof() {
                                warn!(error = ?err, "HTTP/2 CONNECT-TCP downstream ended without FINAL_DATA");
                                abort_with_connect_error(&mut sender);
                                return;
                            }
                            client_eof = true;
                            idle_deadline =
                                crate::runtime::tokio_deadline_after(tunnel_idle_timeout);
                        }
                    }
                }
                read = tcp_read.read(&mut tcp_buf), if !server_eof => {
                    match read {
                        Ok(0) => {
                            // TCP EOF maps to FINAL_DATA with a clean downstream end.
                            let result = with_idle_deadline(idle_deadline, async {
                                if let Some(sender) = sender.as_mut() {
                                    let fin = encode_connect_tcp_final_data(&[])?;
                                    sender.send_data(fin).await?;
                                }
                                Ok::<(), anyhow::Error>(())
                            })
                            .await;
                            if result.is_err() {
                                return;
                            }
                            server_eof = true;
                            sender.take();
                            idle_deadline =
                                crate::runtime::tokio_deadline_after(tunnel_idle_timeout);
                        }
                        Ok(n) => {
                            let result = with_idle_deadline(idle_deadline, async {
                                apply_bandwidth(&rate_limit_ctx, &request_limits, n).await?;
                                let data = encode_connect_tcp_data(&tcp_buf[..n])?;
                                if let Some(sender) = sender.as_mut() {
                                    sender.send_data(data).await?;
                                }
                                Ok::<(), anyhow::Error>(())
                            })
                            .await;
                            if result.is_err() {
                                return;
                            }
                            idle_deadline =
                                crate::runtime::tokio_deadline_after(tunnel_idle_timeout);
                        }
                        Err(err) => {
                            // Abrupt TCP closure maps to CONNECT_ERROR, never clean FIN.
                            warn!(error = ?err, "HTTP/2 CONNECT-TCP upstream read failed");
                            abort_with_connect_error(&mut sender);
                            return;
                        }
                    }
                }
            }
        }
    });
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn extended_connect_setup_and_early_hints_share_one_deadline() -> Result<()> {
        let (client, server) = tokio::io::duplex(4096);
        let mut request = prepare_h2_upstream_connect_request(
            &"https://origin.test/chat".parse()?,
            &Headers::new(),
            "qpx",
        )?;
        request
            .extensions_mut()
            .insert(H2Protocol::from_static("websocket"));
        let deadline = Instant::now() + Duration::from_secs(10);
        let connect = async {
            tokio::time::sleep(Duration::from_secs(6)).await;
            Ok(Box::new(client) as BoxTlsStream)
        };
        let peer = async {
            let mut connection = h2::server::Builder::new()
                .enable_connect_protocol()
                .handshake::<_, Bytes>(server)
                .await?;
            let (_request, mut respond) = connection.accept().await.expect("CONNECT")?;
            respond.send_informational(http::Response::builder().status(103).body(())?)?;
            // Drive the pending response until cancellation closes the transport.
            let _ = tokio::time::timeout(Duration::from_secs(5), connection.accept())
                .await
                .expect("setup cancellation must close the transport");
            Ok::<_, anyhow::Error>(())
        };
        let (opened, peer) =
            tokio::join!(establish_extended_connect(connect, request, deadline), peer);
        peer?;
        assert!(opened.is_err());
        assert!(Instant::now() >= deadline && Instant::now() < deadline + Duration::from_secs(1));
        Ok(())
    }
}
