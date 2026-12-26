//! Extended CONNECT relays: H2 tunnel bidirectional relay, upload helpers and aborts.

use super::*;

pub(crate) fn spawn_h2_extended_connect_relay(
    mut downstream_body: Body,
    declared_request_length: Option<u64>,
    mut upstream_send: h2::SendStream<Bytes>,
    mut upstream_body: H2RecvStream,
    tunnel_idle_timeout: Duration,
    permits: impl Send + 'static,
) -> Body {
    let (sender, body) = Body::channel_with_capacity(16);
    tokio::spawn(async move {
        let _permits = permits;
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
