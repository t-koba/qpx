//! Tee a body into a primary stream and lossy mirror streams.
use crate::body::{Body, Sender};
use bytes::Bytes;
#[cfg(test)]
use tokio::time::{Duration, timeout};

#[cfg(test)]
const MIRROR_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(25);

/// Test helper: tees `source` with mirror backpressure governed by
/// `MIRROR_BACKPRESSURE_TIMEOUT`.
#[cfg(test)]
pub fn tee_body(
    source: Body,
    mirror_limits: Vec<Option<usize>>,
    capacity: usize,
) -> (Body, Vec<Body>) {
    tee_body_with_backpressure(source, mirror_limits, capacity, MIRROR_BACKPRESSURE_TIMEOUT)
}

/// Test helper: tees `source`, timing out a full mirror after
/// `mirror_backpressure_timeout`.
#[cfg(test)]
pub fn tee_body_with_backpressure(
    mut source: Body,
    mirror_limits: Vec<Option<usize>>,
    capacity: usize,
    mirror_backpressure_timeout: Duration,
) -> (Body, Vec<Body>) {
    tee_body_inner(
        &mut source,
        mirror_limits,
        capacity,
        MirrorBackpressure::Timeout(mirror_backpressure_timeout),
        None,
    )
}

/// Test helper: tees `source` with lossy mirrors (see
/// [`tee_body_lossy_with_metrics`]).
#[cfg(test)]
pub fn tee_body_lossy(
    source: Body,
    mirror_limits: Vec<Option<usize>>,
    capacity: usize,
) -> (Body, Vec<Body>) {
    tee_body_lossy_with_metrics(source, mirror_limits, capacity, None)
}

/// Tees `source` into a primary body and one mirror per entry of
/// `mirror_limits` (each entry being an optional byte limit).
///
/// Mirrors are lossy: frames are dropped when a mirror is full or exceeds its
/// limit instead of blocking the primary, and drops are recorded under
/// `drop_metric_label` when provided.
pub fn tee_body_lossy_with_metrics(
    mut source: Body,
    mirror_limits: Vec<Option<usize>>,
    capacity: usize,
    drop_metric_label: Option<&'static str>,
) -> (Body, Vec<Body>) {
    tee_body_inner(
        &mut source,
        mirror_limits,
        capacity,
        MirrorBackpressure::DropOnFull,
        drop_metric_label,
    )
}

fn tee_body_inner(
    source: &mut Body,
    mirror_limits: Vec<Option<usize>>,
    capacity: usize,
    backpressure: MirrorBackpressure,
    drop_metric_label: Option<&'static str>,
) -> (Body, Vec<Body>) {
    let mirror_count = mirror_limits.len();
    if mirror_count == 0 {
        return (std::mem::take(source), Vec::new());
    }

    let (primary_sender, primary_body) = Body::channel_with_capacity(capacity.max(1));
    let mut mirror_senders = Vec::with_capacity(mirror_count);
    let mut mirror_bodies = Vec::with_capacity(mirror_count);
    for limit in mirror_limits {
        let (sender, body) = Body::channel_with_capacity(capacity.max(1));
        mirror_senders.push(MirrorSender {
            sender,
            bytes_sent: 0,
            max_body_bytes: limit,
            active: true,
        });
        mirror_bodies.push(body);
    }

    let mut source = std::mem::take(source);
    tokio::spawn(async move {
        copy_tee_body(
            &mut source,
            primary_sender,
            mirror_senders,
            backpressure,
            drop_metric_label,
        )
        .await;
    });
    (primary_body, mirror_bodies)
}

#[derive(Clone, Copy)]
enum MirrorBackpressure {
    #[cfg(test)]
    Timeout(Duration),
    DropOnFull,
}

struct MirrorSender {
    sender: Sender,
    bytes_sent: usize,
    max_body_bytes: Option<usize>,
    active: bool,
}

async fn copy_tee_body(
    source: &mut Body,
    mut primary_sender: Sender,
    mut mirror_senders: Vec<MirrorSender>,
    backpressure: MirrorBackpressure,
    drop_metric_label: Option<&'static str>,
) {
    loop {
        let chunk = tokio::select! {
            biased;
            chunk = source.data() => chunk,
            _ = primary_sender.closed() => {
                abort_mirrors(&mut mirror_senders, drop_metric_label, "primary_closed");
                return;
            }
        };
        let Some(chunk) = chunk else { break };
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(_) => {
                primary_sender.abort();
                abort_mirrors(&mut mirror_senders, drop_metric_label, "source_error");
                return;
            }
        };
        if primary_sender.send_data(chunk.clone()).await.is_err() {
            abort_mirrors(&mut mirror_senders, drop_metric_label, "primary_closed");
            return;
        }
        send_to_mirrors(&mut mirror_senders, &chunk, backpressure, drop_metric_label).await;
    }

    match source.trailers().await {
        Ok(Some(trailers)) => {
            for mirror in &mut mirror_senders {
                if !mirror.active {
                    continue;
                }
                let sent = match backpressure {
                    #[cfg(test)]
                    MirrorBackpressure::Timeout(duration) => {
                        matches!(
                            timeout(duration, mirror.sender.send_trailers(trailers.clone())).await,
                            Ok(Ok(()))
                        )
                    }
                    MirrorBackpressure::DropOnFull => {
                        mirror.sender.try_send_trailers(trailers.clone()).is_ok()
                    }
                };
                if !sent {
                    deactivate_mirror(mirror, drop_metric_label, "trailers_backpressure");
                }
            }
            let _ = primary_sender.send_trailers(trailers).await;
        }
        Ok(None) => {}
        Err(_) => {
            primary_sender.abort();
            abort_mirrors(&mut mirror_senders, drop_metric_label, "trailers_error");
        }
    }
}

async fn send_to_mirrors(
    mirror_senders: &mut [MirrorSender],
    chunk: &Bytes,
    backpressure: MirrorBackpressure,
    drop_metric_label: Option<&'static str>,
) {
    for mirror in mirror_senders {
        if !mirror.active {
            continue;
        }
        let next = mirror.bytes_sent.saturating_add(chunk.len());
        if mirror.max_body_bytes.is_some_and(|limit| next > limit) {
            deactivate_mirror(mirror, drop_metric_label, "limit");
            continue;
        }
        let sent = match backpressure {
            #[cfg(test)]
            MirrorBackpressure::Timeout(duration) => {
                matches!(
                    timeout(duration, mirror.sender.send_data(chunk.clone())).await,
                    Ok(Ok(()))
                )
            }
            MirrorBackpressure::DropOnFull => mirror.sender.try_send_data(chunk.clone()).is_ok(),
        };
        if !sent {
            deactivate_mirror(mirror, drop_metric_label, "backpressure");
            continue;
        }
        mirror.bytes_sent = next;
    }
}

fn deactivate_mirror(
    mirror: &mut MirrorSender,
    drop_metric_label: Option<&'static str>,
    reason: &'static str,
) {
    if let Some(label) = drop_metric_label {
        super::metrics::mirror_drop(label, reason);
    }
    mirror.sender.abort();
    mirror.active = false;
}

fn abort_mirrors(
    mirror_senders: &mut [MirrorSender],
    drop_metric_label: Option<&'static str>,
    reason: &'static str,
) {
    for mirror in mirror_senders {
        if mirror.active {
            deactivate_mirror(mirror, drop_metric_label, reason);
        }
    }
}

#[cfg(test)]
mod tests;
