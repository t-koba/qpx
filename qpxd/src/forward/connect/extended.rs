use crate::http::codec::h2::{http_uri_to_http1_uri, tuned_h2_client_builder};
use crate::http::protocol::l7::prepare_request_with_headers_in_place;
use ::http::{Method, Response as Http1Response, StatusCode, Uri};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::ext::Protocol as H2Protocol;
use h2::{Reason as H2Reason, RecvStream as H2RecvStream};
use qpx_core::http_message::{Headers, Request};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use qpx_http::protocol::address::parse_authority_host_port;
use qpx_http::tls::builder::{BoxTlsStream, connect_client_h2_h1};
use std::{future::poll_fn, pin::Pin, task::Poll};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Duration, timeout};
use tracing::warn;

pub(super) struct H2ExtendedConnectUpstream {
    pub(super) interim: Vec<crate::upstream::raw_http1::InterimResponseHead>,
    pub(super) response: Http1Response<H2RecvStream>,
    pub(super) send_stream: h2::SendStream<Bytes>,
}

pub(super) async fn recv_upstream_h2_response_with_interim(
    response: &mut h2::client::ResponseFuture,
    timeout_dur: Duration,
    context: &str,
) -> Result<(
    Vec<crate::upstream::raw_http1::InterimResponseHead>,
    Http1Response<H2RecvStream>,
)> {
    let mut interim = Vec::new();
    loop {
        enum H2ResponseEvent {
            Informational(Http1Response<()>),
            Final(Http1Response<H2RecvStream>),
        }

        let event = match timeout(
            timeout_dur,
            poll_fn(|cx| match Pin::new(&mut *response).poll(cx) {
                Poll::Ready(Ok(response)) => Poll::Ready(Ok(H2ResponseEvent::Final(response))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(anyhow!(err))),
                Poll::Pending => match response.poll_informational(cx) {
                    Poll::Ready(Some(Ok(response))) => {
                        Poll::Ready(Ok(H2ResponseEvent::Informational(response)))
                    }
                    Poll::Ready(Some(Err(err))) => Poll::Ready(Err(anyhow!(err))),
                    Poll::Ready(None) | Poll::Pending => Poll::Pending,
                },
            }),
        )
        .await
        {
            Ok(Ok(event)) => event,
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(anyhow!("{context} timed out")),
        };

        match event {
            H2ResponseEvent::Informational(response) => {
                let status = qpx_http::protocol::semantics::validate_http_status_class(
                    response.status(),
                    "HTTP/2 extended CONNECT interim response",
                )?;
                if status == StatusCode::SWITCHING_PROTOCOLS {
                    return Err(anyhow!("HTTP/2 interim responses must not use 101"));
                }
                let (parts, ()) = response.into_parts();
                interim.push(crate::upstream::raw_http1::InterimResponseHead::new(
                    status,
                    parts.headers,
                ))
            }
            H2ResponseEvent::Final(response) => return Ok((interim, response)),
        }
    }
}

type ConnectAttempt = Pin<Box<dyn std::future::Future<Output = std::io::Result<TcpStream>> + Send>>;

async fn connect_extended_upstream_addrs(
    addrs: impl Iterator<Item = std::net::SocketAddr>,
    timeout_dur: Duration,
) -> Result<TcpStream> {
    connect_extended_upstream_addrs_with(addrs, timeout_dur, |addr| {
        Box::pin(TcpStream::connect(addr))
    })
    .await
}

async fn connect_extended_upstream_addrs_with(
    addrs: impl Iterator<Item = std::net::SocketAddr>,
    timeout_dur: Duration,
    connect: impl Fn(std::net::SocketAddr) -> ConnectAttempt,
) -> Result<TcpStream> {
    let addrs: Vec<_> = addrs.collect();
    if addrs.is_empty() {
        return Err(anyhow!("failed to resolve extended CONNECT upstream"));
    }
    // One address must not consume the whole fallback window when it stalls
    // (for example a SYN blackhole). Each address gets an equal share of the
    // overall budget; fast failures leave the rest of the budget unused.
    let per_attempt = timeout_dur
        .checked_div(u32::try_from(addrs.len()).unwrap_or(u32::MAX))
        .filter(|share| !share.is_zero())
        .unwrap_or(Duration::from_millis(1));
    timeout(timeout_dur, async {
        let mut last_error = None;
        for addr in addrs {
            match timeout(per_attempt, connect(addr)).await {
                Ok(Ok(tcp)) => return Ok(tcp),
                Ok(Err(err)) => last_error = Some(anyhow::Error::new(err)),
                Err(_) => {
                    last_error = Some(anyhow!(
                        "extended CONNECT upstream {addr} connect timed out"
                    ))
                }
            }
        }
        match last_error {
            Some(err) => Err(err),
            None => Err(anyhow!("failed to resolve extended CONNECT upstream")),
        }
    })
    .await
    .map_err(|_| anyhow!("extended CONNECT upstream connect timed out"))?
}

pub(super) async fn open_upstream_h2_extended_connect_stream(
    uri: &Uri,
    sanitized_headers: &Headers,
    protocol: H2Protocol,
    proxy_name: &str,
    upstream: Option<&str>,
    timeout_dur: Duration,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<H2ExtendedConnectUpstream> {
    let (connect_host, connect_port, use_tls) = parse_h2_extended_connect_upstream(uri, upstream)?;
    let addrs = match timeout(
        timeout_dur,
        lookup_host((connect_host.as_str(), connect_port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => return Err(anyhow!("extended CONNECT upstream resolution timed out")),
    };
    let tcp = connect_extended_upstream_addrs(addrs, timeout_dur).await?;
    let _ = tcp.set_nodelay(true);
    let io: BoxTlsStream = if use_tls {
        let (tls, negotiated_h2) = match timeout(
            timeout_dur,
            connect_client_h2_h1(connect_host.as_str(), tcp, true, trust),
        )
        .await
        {
            Ok(Ok((tls, negotiated_h2, _cert))) => (tls, negotiated_h2),
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(anyhow!("extended CONNECT upstream TLS handshake timed out")),
        };
        if !negotiated_h2 {
            return Err(anyhow!(
                "extended CONNECT upstream did not negotiate HTTP/2"
            ));
        }
        tls
    } else {
        Box::new(tcp)
    };
    let (sender, connection) =
        match timeout(timeout_dur, tuned_h2_client_builder().handshake(io)).await {
            Ok(Ok(parts)) => parts,
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => return Err(anyhow!("extended CONNECT upstream h2 setup timed out")),
        };
    let mut connection = Box::pin(connection);
    match timeout(
        timeout_dur,
        poll_fn(|cx| {
            if sender.is_extended_connect_protocol_enabled() {
                return Poll::Ready(Ok(()));
            }
            match connection.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Err(anyhow!(
                    "extended CONNECT upstream h2 connection closed before enabling extended CONNECT"
                ))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err.into())),
                Poll::Pending if sender.is_extended_connect_protocol_enabled() => {
                    Poll::Ready(Ok(()))
                }
                Poll::Pending => Poll::Pending,
            }
        }),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(anyhow!(
                "timed out waiting for upstream extended CONNECT support"
            ));
        }
    }
    tokio::spawn(async move {
        if let Err(err) = connection.await {
            warn!(error = ?err, "extended CONNECT upstream h2 connection closed");
        }
    });
    let mut sender = match timeout(timeout_dur, sender.ready()).await {
        Ok(Ok(sender)) => sender,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Err(anyhow!(
                "extended CONNECT upstream request sender timed out"
            ));
        }
    };

    let mut request = prepare_h2_upstream_connect_request(uri, sanitized_headers, proxy_name)?;
    request.extensions_mut().insert(protocol);
    // Actual h2 client/codec egress: framing validation and export happen once.
    let request = request.map_body(|_| ()).into_http_for_codec()?;

    let (mut response, send_stream) = sender.send_request(request, false)?;
    let (interim, response) = recv_upstream_h2_response_with_interim(
        &mut response,
        timeout_dur,
        "extended CONNECT upstream response",
    )
    .await?;
    Ok(H2ExtendedConnectUpstream {
        interim,
        response,
        send_stream,
    })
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
            let host = parsed
                .host_str()
                .ok_or_else(|| anyhow!("extended CONNECT upstream host missing"))?;
            let port = parsed
                .port()
                .unwrap_or_else(|| default_port_for_scheme(parsed.scheme()));
            return Ok((host.to_string(), port, use_tls));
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

pub(super) fn spawn_h2_extended_connect_relay(
    mut downstream_body: Body,
    declared_request_length: Option<u64>,
    mut upstream_send: h2::SendStream<Bytes>,
    mut upstream_body: H2RecvStream,
    tunnel_idle_timeout: Duration,
) -> Body {
    let (sender, body) = Body::channel_with_capacity(16);
    tokio::spawn(async move {
        let mut sender = Some(sender);
        let mut upstream_flow = upstream_body.flow_control().clone();
        let mut upload_done = false;
        let mut download_done = false;
        let mut sent_request_len = 0u64;
        // Upload bytes accepted from downstream but not yet granted upstream
        // window. At most one downstream chunk is parked here: while it is
        // non-empty the upload branch stops reading downstream, so downstream
        // flow control stalls the producer instead of queueing unboundedly
        // inside h2. The flush branch below drains it without awaiting inside
        // the data branches, so downloads keep progressing while the upload
        // waits for WINDOW_UPDATE.
        let mut pending_upload = Bytes::new();

        loop {
            tokio::select! {
                next = downstream_body.data(), if !upload_done && pending_upload.is_empty() => {
                    match next {
                        Some(Ok(chunk)) => {
                            sent_request_len = match sent_request_len.checked_add(chunk.len() as u64) {
                                Some(len) => len,
                                None => {
                                    reset_upstream_and_abort(
                                        &mut upstream_send,
                                        H2Reason::PROTOCOL_ERROR,
                                        &mut sender,
                                    );
                                    return;
                                }
                            };
                            if let Some(expected) = declared_request_length
                                && sent_request_len > expected {
                                    reset_upstream_and_abort(
                                        &mut upstream_send,
                                        H2Reason::PROTOCOL_ERROR,
                                        &mut sender,
                                    );
                                    return;
                                }
                            pending_upload = chunk;
                            if !try_send_h2_connect_upload(&mut upstream_send, &mut pending_upload) {
                                abort_downstream(&mut sender);
                                return;
                            }
                        }
                        Some(Err(err)) => {
                            warn!(error = ?err, "HTTP/2 extended CONNECT downstream body failed");
                            reset_upstream_and_abort(
                                &mut upstream_send,
                                H2Reason::INTERNAL_ERROR,
                                &mut sender,
                            );
                            return;
                        }
                        None => {
                            if !finish_h2_extended_connect_upload(
                                &mut downstream_body,
                                &mut upstream_send,
                                declared_request_length,
                                sent_request_len,
                                &mut sender,
                                tunnel_idle_timeout,
                            )
                            .await
                            {
                                return;
                            }
                            upload_done = true;
                            if download_done {
                                break;
                            }
                        }
                    }
                }
                capacity = poll_fn(|cx| upstream_send.poll_capacity(cx)), if !pending_upload.is_empty() => {
                    match capacity {
                        Some(Ok(_)) => {
                            if !try_send_h2_connect_upload(&mut upstream_send, &mut pending_upload) {
                                abort_downstream(&mut sender);
                                return;
                            }
                        }
                        _ => {
                            reset_upstream_and_abort(
                                &mut upstream_send,
                                H2Reason::INTERNAL_ERROR,
                                &mut sender,
                            );
                            return;
                        }
                    }
                }
                next = upstream_body.data(), if !download_done => {
                    match next {
                        Some(Ok(chunk)) => {
                            let len = chunk.len();
                            if !chunk.is_empty() {
                                let Some(sender) = sender.as_mut() else {
                                    let _ = upstream_flow.release_capacity(len);
                                    return;
                                };
                                if sender.send_data(chunk).await.is_err() {
                                    let _ = upstream_flow.release_capacity(len);
                                    return;
                                }
                            }
                            if let Err(err) = upstream_flow.release_capacity(len) {
                                warn!(error = ?err, "HTTP/2 extended CONNECT upstream flow control release failed");
                                if let Some(mut sender) = sender.take() {
                                    sender.abort();
                                }
                                return;
                            }
                        }
                        Some(Err(err)) => {
                            warn!(error = ?err, "HTTP/2 extended CONNECT upstream body failed");
                            abort_downstream(&mut sender);
                            return;
                        }
                        None => {
                            let trailers =
                                match tokio::time::timeout(tunnel_idle_timeout, upstream_body.trailers()).await {
                                Ok(trailers) => trailers,
                                Err(_) => {
                                    reset_upstream_and_abort(
                                        &mut upstream_send,
                                        H2Reason::CANCEL,
                                        &mut sender,
                                    );
                                    return;
                                }
                            };
                            let trailers = match trailers {
                                Ok(trailers) => trailers,
                                Err(err) => {
                                    warn!(error = ?err, "HTTP/2 extended CONNECT upstream trailers failed");
                                    abort_downstream(&mut sender);
                                    return;
                                }
                            };
                            if trailers.is_some() {
                                warn!("HTTP/2 extended CONNECT upstream sent forbidden trailing HEADERS");
                                reset_upstream_and_abort(
                                    &mut upstream_send,
                                    H2Reason::PROTOCOL_ERROR,
                                    &mut sender,
                                );
                                return;
                            }
                            // End the response independently of the still-open upload.
                            drop(sender.take());
                            download_done = true;
                            if upload_done {
                                break;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(tunnel_idle_timeout) => {
                    reset_upstream_and_abort(&mut upstream_send, H2Reason::CANCEL, &mut sender);
                    return;
                }
            }
        }
    });
    body
}

async fn finish_h2_extended_connect_upload(
    downstream_body: &mut Body,
    upstream_send: &mut h2::SendStream<Bytes>,
    declared_request_length: Option<u64>,
    sent_request_len: u64,
    sender: &mut Option<qpx_http::body::Sender>,
    tunnel_idle_timeout: Duration,
) -> bool {
    let trailers = match tokio::time::timeout(tunnel_idle_timeout, downstream_body.trailers()).await
    {
        Ok(Ok(trailers)) => trailers,
        Ok(Err(err)) => {
            warn!(error = ?err, "HTTP/2 extended CONNECT downstream trailers failed");
            reset_upstream_and_abort(upstream_send, H2Reason::INTERNAL_ERROR, sender);
            return false;
        }
        Err(_) => {
            reset_upstream_and_abort(upstream_send, H2Reason::CANCEL, sender);
            return false;
        }
    };
    if let Some(expected) = declared_request_length
        && sent_request_len != expected
    {
        reset_upstream_and_abort(upstream_send, H2Reason::PROTOCOL_ERROR, sender);
        return false;
    }
    if trailers.is_some() {
        warn!("HTTP/2 extended CONNECT downstream sent forbidden trailing HEADERS");
        reset_upstream_and_abort(upstream_send, H2Reason::CANCEL, sender);
        return false;
    }
    send_h2_connect_data_end_stream(upstream_send, sender)
}

fn send_h2_connect_data_end_stream(
    upstream_send: &mut h2::SendStream<Bytes>,
    sender: &mut Option<qpx_http::body::Sender>,
) -> bool {
    // CONNECT tunnel data uses DATA frames; END_STREAM on an empty DATA frame
    // half-closes the upload direction while leaving the response direction open.
    if upstream_send.send_data(Bytes::new(), true).is_err() {
        abort_downstream(sender);
        false
    } else {
        true
    }
}

/// Move parked upload bytes into the upstream send window without waiting:
/// reserves the outstanding bytes and forwards whatever capacity is currently
/// granted, leaving the remainder parked. Returns false when the send stream
/// is dead, in which case the caller aborts. Mirrors the pacing in
/// `crate::http::codec::h2::send_h2_data`: `send_data` without reserved
/// capacity buffers unboundedly inside h2 when the peer withholds
/// WINDOW_UPDATE.
fn try_send_h2_connect_upload(
    upstream_send: &mut h2::SendStream<Bytes>,
    pending: &mut Bytes,
) -> bool {
    if pending.is_empty() {
        return true;
    }
    upstream_send.reserve_capacity(pending.len());
    let mut capacity = upstream_send.capacity();
    while !pending.is_empty() && capacity > 0 {
        let len = capacity.min(pending.len());
        let chunk = pending.split_to(len);
        capacity -= len;
        if upstream_send.send_data(chunk, false).is_err() {
            return false;
        }
    }
    true
}

fn reset_upstream_and_abort(
    upstream_send: &mut h2::SendStream<Bytes>,
    reason: H2Reason,
    sender: &mut Option<qpx_http::body::Sender>,
) {
    upstream_send.send_reset(reason);
    abort_downstream(sender);
}

fn abort_downstream(sender: &mut Option<qpx_http::body::Sender>) {
    if let Some(mut sender) = sender.take() {
        sender.abort();
    }
}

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
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn extended_connect_dial_times_out_stalled_address_and_falls_back() -> Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let live_addr = listener.local_addr()?;
        let stalled_addr: std::net::SocketAddr = "127.0.0.1:9".parse()?;
        let addrs = vec![stalled_addr, live_addr];

        let tcp = tokio::time::timeout(
            Duration::from_millis(500),
            connect_extended_upstream_addrs_with(
                addrs.into_iter(),
                Duration::from_millis(50),
                |addr| {
                    if addr == stalled_addr {
                        Box::pin(std::future::pending::<std::io::Result<TcpStream>>())
                    } else {
                        Box::pin(TcpStream::connect(addr))
                    }
                },
            ),
        )
        .await
        .expect("a stalled address must not consume the whole fallback budget")?;
        assert_eq!(tcp.peer_addr()?, live_addr);
        Ok(())
    }

    #[tokio::test]
    async fn extended_connect_dial_falls_back_to_next_address() -> Result<()> {
        let refused_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let refused_addr = refused_listener.local_addr()?;
        drop(refused_listener);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let live_addr = listener.local_addr()?;
        let addrs = vec![refused_addr, live_addr];

        let tcp =
            connect_extended_upstream_addrs(addrs.into_iter(), Duration::from_secs(1)).await?;
        assert_eq!(tcp.peer_addr()?, live_addr);
        Ok(())
    }
}
