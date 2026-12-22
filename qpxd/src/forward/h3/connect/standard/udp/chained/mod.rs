use super::super::super::apply_connect_udp_bandwidth_controls;
use crate::http3::datagram::H3StreamDatagrams;
use crate::http3::h3_buf_to_bytes;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use qpx_core::config::ConnectUdpConfig;
use tokio::time::{Duration, timeout};

use crate::http3::capsule::encode_datagram_capsule_header;

pub(super) async fn relay_h3_connect_udp_stream_chained(
    downstream: ::h3::server::RequestStream<crate::http3::quinn_adapter::BidiStream<Bytes>, Bytes>,
    mut downstream_datagrams: Option<H3StreamDatagrams>,
    upstream: ::h3::client::RequestStream<crate::http3::quinn_adapter::BidiStream<Bytes>, Bytes>,
    mut upstream_datagrams: Option<H3StreamDatagrams>,
    connect_udp_cfg: ConnectUdpConfig,
    rate_limit_ctx: RateLimitContext,
    request_limits: AppliedRateLimits,
) -> Result<()> {
    let (mut downstream_send, mut downstream_recv) = downstream.split();
    let (mut upstream_send, mut upstream_recv) = upstream.split();

    let idle_timeout = crate::runtime::clamped_seconds_duration(connect_udp_cfg.idle_timeout_secs);
    let idle_deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_deadline);
    let mut downstream_eof = false;
    let mut upstream_eof = false;
    let mut upstream_send_finished = false;
    let mut downstream_send_finished = false;

    loop {
        if downstream_eof && upstream_eof {
            break;
        }
        tokio::select! {
            _ = &mut idle_deadline => {
                break;
            }
            recv = downstream_recv.recv_data(), if !downstream_eof => {
                match recv? {
                    Some(chunk) => {
                        let bytes = h3_buf_to_bytes(chunk);
                        apply_connect_udp_bandwidth_controls(
                            &rate_limit_ctx,
                            &request_limits,
                            bytes.len(),
                        )
                        .await?;
                        timeout(idle_timeout, upstream_send.send_data(bytes))
                            .await
                            .map_err(|_| anyhow!("CONNECT-UDP upstream DATA send timed out"))??;
                        reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
                    }
                    None => {
                        downstream_eof = true;
                        if !upstream_send_finished {
                            let _ = timeout(idle_timeout, upstream_send.finish()).await;
                            upstream_send_finished = true;
                        }
                    }
                }
            }
            recv = upstream_recv.recv_data(), if !upstream_eof => {
                match recv? {
                    Some(chunk) => {
                        let bytes = h3_buf_to_bytes(chunk);
                        apply_connect_udp_bandwidth_controls(
                            &rate_limit_ctx,
                            &request_limits,
                            bytes.len(),
                        )
                        .await?;
                        timeout(idle_timeout, downstream_send.send_data(bytes))
                            .await
                            .map_err(|_| anyhow!("CONNECT-UDP downstream DATA send timed out"))??;
                        reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
                    }
                    None => {
                        upstream_eof = true;
                        if !downstream_send_finished {
                            let _ = timeout(idle_timeout, downstream_send.finish()).await;
                            downstream_send_finished = true;
                        }
                    }
                }
            }
            down_payload = recv_datagram(&mut downstream_datagrams) => {
                let Some(payload) = down_payload else {
                    downstream_datagrams = None;
                    continue;
                };
                // The downstream FIN finished our upstream send half; RFC 9297
                // 2.1 closes DATAGRAMs in that direction too. Drop them before
                // accounting or renewing the idle deadline.
                if upstream_send_finished {
                    continue;
                }
                let fallback = payload.clone();
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    fallback.len(),
                )
                .await?;
                let mut sent = false;
                // RFC 9297 2.1: a DATAGRAM cannot be sent on a finished
                // send half; drop it instead of writing a capsule fallback.
                if !upstream_send_finished
                    && let Some(datagrams) = upstream_datagrams.as_mut()
                    && datagrams.sender.send_datagram(payload).is_ok() {
                        sent = true;
                    }
                if !sent {
                    let header = encode_datagram_capsule_header(fallback.len())?;
                    timeout(idle_timeout, upstream_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP upstream capsule send timed out"))??;
                    timeout(idle_timeout, upstream_send.send_data(fallback))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP upstream capsule payload send timed out"))??;
                }
                reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
            }
            up_payload = recv_datagram(&mut upstream_datagrams) => {
                let Some(payload) = up_payload else {
                    upstream_datagrams = None;
                    continue;
                };
                // The upstream FIN finished our downstream send half; RFC 9297
                // 2.1 closes DATAGRAMs in that direction too. Drop them before
                // accounting or renewing the idle deadline.
                if downstream_send_finished {
                    continue;
                }
                let fallback = payload.clone();
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    fallback.len(),
                )
                .await?;
                let mut sent = false;
                if !downstream_send_finished
                    && let Some(datagrams) = downstream_datagrams.as_mut()
                    && datagrams.sender.send_datagram(payload).is_ok() {
                        sent = true;
                    }
                if !sent {
                    let header = encode_datagram_capsule_header(fallback.len())?;
                    timeout(idle_timeout, downstream_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP downstream capsule send timed out"))??;
                    timeout(idle_timeout, downstream_send.send_data(fallback))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP downstream capsule payload send timed out"))??;
                }
                reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
            }
        }
    }

    if !upstream_send_finished {
        let _ = timeout(idle_timeout, upstream_send.finish()).await;
    }
    if !downstream_send_finished {
        let _ = timeout(idle_timeout, downstream_send.finish()).await;
    }
    Ok(())
}

async fn recv_datagram(datagrams: &mut Option<H3StreamDatagrams>) -> Option<Bytes> {
    if let Some(datagrams) = datagrams.as_mut() {
        datagrams.receiver.recv().await
    } else {
        std::future::pending::<Option<Bytes>>().await
    }
}

fn reset_idle_deadline(deadline: std::pin::Pin<&mut tokio::time::Sleep>, idle_timeout: Duration) {
    deadline.reset(crate::runtime::tokio_deadline_after(idle_timeout));
}

#[cfg(test)]
mod tests;
