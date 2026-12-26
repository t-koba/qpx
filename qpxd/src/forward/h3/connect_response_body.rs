pub(super) fn body_from_upstream_qpx_stream(
    mut upstream: qpx_h3::RequestStream,
    body_read_timeout: std::time::Duration,
) -> qpx_http::body::Body {
    let (mut sender, body) = qpx_http::body::Body::channel_with_capacity(16);
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                _ = sender.closed() => return,
                recv = tokio::time::timeout(body_read_timeout, upstream.recv_data()) => recv,
            };
            match next {
                Err(_) => {
                    tracing::warn!("extended CONNECT upstream error body timed out");
                    sender.abort();
                    return;
                }
                Ok(Ok(Some(chunk))) => {
                    if sender.send_data(chunk).await.is_err() {
                        return;
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(err)) => {
                    tracing::warn!(error = ?err, "extended CONNECT upstream error body stream failed");
                    sender.abort();
                    return;
                }
            }
        }
        let trailers = tokio::select! {
            _ = sender.closed() => return,
            recv = tokio::time::timeout(body_read_timeout, upstream.recv_trailers()) => recv,
        };
        match trailers {
            Err(_) => {
                tracing::warn!("extended CONNECT upstream error trailers timed out");
                sender.abort();
            }
            Ok(Ok(Some(trailers))) => {
                let _ = sender.send_trailers(trailers).await;
            }
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                tracing::warn!(error = ?err, "extended CONNECT upstream error trailers failed");
            }
        }
    });
    body
}
