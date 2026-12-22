use crate::TlsAcceptor;
use crate::hub::{
    ExporterHub, FollowBoundary, HistorySnapshot, LIVE_CHANNEL_CAPACITY, SequencedBlock,
};
use anyhow::{Result, anyhow};
use cidr::IpCidr;
use qpx_core::exporter::STREAM_PREFACE_LINE;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast};
use tokio::time::timeout;
use tracing::warn;

const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamMode {
    Live,
    History,
    Follow,
}

pub(crate) struct StreamAcceptContext {
    pub(crate) hub: ExporterHub,
    pub(crate) allow: Vec<IpCidr>,
    pub(crate) token: Option<String>,
    pub(crate) tls: Option<TlsAcceptor>,
    pub(crate) tls_accept_timeout: Duration,
    pub(crate) max_control_line_bytes: usize,
    pub(crate) handshake_timeout: Duration,
    pub(crate) connections: Arc<Semaphore>,
}

pub(crate) async fn run_stream_accept_loop(
    listener: TcpListener,
    ctx: StreamAcceptContext,
) -> Result<()> {
    let StreamAcceptContext {
        hub,
        allow,
        token,
        tls,
        tls_accept_timeout,
        max_control_line_bytes,
        handshake_timeout,
        connections,
    } = ctx;
    #[cfg(not(any(feature = "tls-rustls", feature = "tls-native")))]
    let _ = tls_accept_timeout;
    loop {
        let permit = connections.clone().acquire_owned().await?;
        let (stream, peer) = listener.accept().await?;
        if !ip_allowed(peer.ip(), &allow) {
            continue;
        }
        let hub = hub.clone();
        let token = token.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let res = match tls {
                Some(acceptor) => {
                    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
                    {
                        match timeout(tls_accept_timeout, acceptor.accept(stream)).await {
                            Ok(Ok(tls_stream)) => {
                                handle_stream_client(
                                    tls_stream,
                                    hub,
                                    token,
                                    max_control_line_bytes,
                                    handshake_timeout,
                                )
                                .await
                            }
                            Ok(Err(err)) => Err(anyhow!("tls accept failed: {err}")),
                            Err(_) => Err(anyhow!("tls accept timed out")),
                        }
                    }
                    #[cfg(not(any(feature = "tls-rustls", feature = "tls-native")))]
                    {
                        let _ = acceptor;
                        drop(stream);
                        Err(anyhow!("TLS is not supported in this build"))
                    }
                }
                None => {
                    handle_stream_client(
                        stream,
                        hub,
                        token,
                        max_control_line_bytes,
                        handshake_timeout,
                    )
                    .await
                }
            };
            if let Err(err) = res {
                warn!(error = ?err, peer = %peer, "stream client disconnected");
            }
        });
    }
}

async fn handle_stream_client<S>(
    stream: S,
    hub: ExporterHub,
    token: Option<String>,
    max_control_line_bytes: usize,
    handshake_timeout: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);

    let Some(preface) =
        read_line_limited_with_timeout(&mut reader, max_control_line_bytes, handshake_timeout)
            .await?
    else {
        return Ok(());
    };
    if preface != STREAM_PREFACE_LINE.as_bytes() {
        return Err(anyhow!("invalid stream preface"));
    }

    let mut next =
        read_line_limited_with_timeout(&mut reader, max_control_line_bytes, handshake_timeout)
            .await?;
    if let Some(line) = next.as_ref().and_then(|l| parse_auth_line(l)) {
        if let Some(expected) = token.as_deref() {
            if !qpx_core::constant_time::constant_time_eq(line.as_bytes(), expected.as_bytes()) {
                return Err(anyhow!("invalid token"));
            }
        } else {
            // AUTH provided but not required: accept.
        }
        next =
            read_line_limited_with_timeout(&mut reader, max_control_line_bytes, handshake_timeout)
                .await?;
    } else if token.is_some() {
        return Err(anyhow!("missing AUTH line"));
    }

    let mode = parse_mode(next.ok_or_else(|| anyhow!("missing MODE line"))?.as_slice())?;

    // Always start the stream with a valid section header + interfaces.
    write_stream_block(&mut writer, &hub.pcap_preface).await?;

    // Subscribe before reading history: publications during the transfer
    // stay in the live buffer, and the snapshot boundary below drops the
    // overlap, so nothing falls between snapshot and subscription.
    let mut live_rx = if matches!(mode, StreamMode::Live | StreamMode::Follow) {
        Some(hub.live_tx.subscribe())
    } else {
        None
    };
    let mut follow_boundary: Option<FollowBoundary> = None;
    let mut pending_live = None;
    if matches!(mode, StreamMode::History | StreamMode::Follow) {
        let snapshot = hub.history_snapshot().await;
        let max_seq = snapshot.published_seq;
        let handoff_blocks = if matches!(mode, StreamMode::Follow) {
            let (queued, pending) = live_rx
                .as_mut()
                .map(|rx| drain_live_handoff(rx, Some(max_seq), LIVE_CHANNEL_CAPACITY, || {}))
                .unwrap_or_default();
            pending_live = pending;
            follow_handoff_blocks(&snapshot, queued)
        } else {
            snapshot.blocks()
        };
        for bytes in &handoff_blocks {
            write_stream_block(&mut writer, bytes).await?;
        }
        if matches!(mode, StreamMode::Follow) {
            follow_boundary = Some(snapshot.into_boundary());
        }
    }
    if let Some(mut rx) = live_rx {
        loop {
            let block = if let Some(block) = pending_live.take() {
                block
            } else {
                match rx.recv().await {
                    Ok(block) => block,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            };
            let clear_boundary = match &follow_boundary {
                Some(boundary) if boundary.is_already_sent(block.seq) => continue,
                Some(boundary) if boundary.is_past(block.seq) => true,
                _ => false,
            };
            if clear_boundary {
                follow_boundary = None;
            }
            write_stream_block(&mut writer, &block.bytes).await?;
        }
    }
    Ok(())
}

async fn write_stream_block<W>(writer: &mut W, block: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    timeout(STREAM_WRITE_TIMEOUT, writer.write_all(block))
        .await
        .map_err(|_| anyhow!("qpxr stream client write timed out"))??;
    Ok(())
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_bytes {
                return Err(anyhow!("line too long"));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        if out.len() + buf.len() > max_bytes {
            return Err(anyhow!("line too long"));
        }
        out.extend_from_slice(buf);
        let len = buf.len();
        reader.consume(len);
    }

    if out.ends_with(b"\n") {
        out.pop();
    }
    if out.ends_with(b"\r") {
        out.pop();
    }
    Ok(Some(out))
}

async fn read_line_limited_with_timeout<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout_dur: Duration,
) -> Result<Option<Vec<u8>>> {
    timeout(timeout_dur, read_line_limited(reader, max_bytes))
        .await
        .map_err(|_| anyhow!("read timed out"))?
}

fn parse_auth_line(line: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(line).ok()?;
    let text = text.trim();
    let rest = text.strip_prefix("AUTH ")?;
    Some(rest.trim())
}

fn parse_mode(line: &[u8]) -> Result<StreamMode> {
    let text = std::str::from_utf8(line).map_err(|_| anyhow!("MODE line is not utf-8"))?;
    let trimmed = text.trim();
    let body = trimmed.strip_prefix("MODE ").unwrap_or(trimmed);
    let normalized = body.trim().to_ascii_uppercase();
    Ok(match normalized.as_str() {
        "HISTORY" => StreamMode::History,
        "FOLLOW" => StreamMode::Follow,
        "LIVE" => StreamMode::Live,
        other => return Err(anyhow!("unknown mode: {}", other)),
    })
}

/// Drains the buffered live handoff without waiting for new publications.
fn drain_live_handoff(
    rx: &mut broadcast::Receiver<SequencedBlock>,
    max_seq: Option<u64>,
    budget: usize,
    mut before_recv: impl FnMut(),
) -> (Vec<SequencedBlock>, Option<SequencedBlock>) {
    use broadcast::error::TryRecvError;

    let mut queued = Vec::new();
    // One extra attempt lets the loop observe the first post-snapshot block.
    // The budget is the ring capacity, not the lifetime publication sequence:
    // no more than that many blocks can be buffered for the initial merge.
    let mut remaining = budget.saturating_add(1);
    loop {
        before_recv();
        match rx.try_recv() {
            Ok(block) => {
                // Publications made after the history snapshot belong to the
                // live stream. Keep the first one so the caller can emit it
                // after the handoff instead of dropping it from the channel.
                if max_seq.is_some_and(|max| block.seq > max) {
                    return (queued, Some(block));
                }
                queued.push(block);
                remaining = remaining.saturating_sub(1);
                if remaining == 0 {
                    break;
                }
            }
            // Lagged advances the cursor to the oldest still-buffered block;
            // those survivors belong in the ordered initial handoff too. A
            // lag still consumes budget: a busy publisher must not keep the
            // handoff from reaching replay by making every receive lag.
            Err(TryRecvError::Lagged(_)) => {
                remaining = remaining.saturating_sub(1);
                if remaining == 0 {
                    break;
                }
            }
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
        }
    }
    (queued, None)
}

/// Builds the ordered first batch for FOLLOW: live blocks older than the
/// snapshot's first block, then history, then newer live blocks. Blocks that
/// are already in the history snapshot are dropped instead of duplicated.
fn follow_handoff_blocks(
    snapshot: &HistorySnapshot,
    queued: Vec<SequencedBlock>,
) -> Vec<bytes::Bytes> {
    let mut merged = Vec::with_capacity(snapshot.entries.len() + queued.len());
    merged.extend(snapshot.entries.iter().cloned());
    merged.extend(queued);
    merged.sort_by_key(|block| block.seq);
    merged.dedup_by_key(|block| block.seq);
    merged.into_iter().map(|block| block.bytes).collect()
}

fn ip_allowed(peer: IpAddr, allow: &[IpCidr]) -> bool {
    if allow.is_empty() {
        return true;
    }
    allow.iter().any(|cidr| cidr.contains(&peer))
}

#[cfg(test)]
mod tests;
