//! Peer-initiated unidirectional stream handling shared by both endpoints.
//!
//! A client receiving server streams and a server receiving client streams run
//! the same control-stream state machine, hand QPACK streams to the same
//! connection, and discard unknown streams the same way. Only the
//! endpoint-specific checks differ, and `endpoint_is_client` selects them, so
//! one implementation owns this protocol path.

use std::time::Duration;

use tokio::time::timeout;

use super::{
    ConnectionClose, ControlFrameHeaderError, FRAME_SETTINGS, H3_CLOSED_CRITICAL_STREAM,
    H3_MESSAGE_ERROR, H3_MISSING_SETTINGS, H3_SETTINGS_ERROR, H3_STREAM_CREATION_ERROR,
    PeerControlState, STREAM_CONTROL, STREAM_PUSH, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER,
    control_frame_payload_is_known, decode_settings_frame_from_reader, discard_frame_payload,
    discard_uni_stream, read_frame_header, read_frame_header_after_idle, read_varint,
};
use crate::qpack::QpackConnection;

/// Bounds one peer unidirectional stream handler.
#[derive(Clone, Copy)]
struct UniStreamLimits {
    /// Largest control frame payload accepted from the peer.
    max_control_frame_payload_bytes: usize,
    /// How long one read may take before the connection is closed.
    read_timeout: Duration,
}

/// Apply backpressure before accepting more peer streams, never rejecting
/// a critical stream just because request concurrency is exhausted.
pub(crate) fn spawn_uni_driver(
    connection: quinn::Connection,
    qpack: QpackConnection,
    control_state: PeerControlState,
    settings: &crate::Settings,
    endpoint_is_client: bool,
) -> tokio::task::JoinHandle<()> {
    use tokio::sync::Semaphore;
    // RFC 9114 §6.2: control, QPACK encoder and QPACK decoder.
    let capacity = settings
        .max_concurrent_uni_streams
        .clamp(3, Semaphore::MAX_PERMITS);
    let permits = std::sync::Arc::new(Semaphore::new(capacity));
    let limits = UniStreamLimits {
        max_control_frame_payload_bytes: settings.max_control_frame_payload_bytes,
        read_timeout: settings.read_timeout,
    };
    tokio::spawn(async move {
        while let Ok(permit) = permits.clone().acquire_owned().await {
            let Ok(recv) = connection.accept_uni().await else {
                break;
            };
            let qpack = qpack.clone();
            let conn = connection.clone();
            let control_state = control_state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) =
                    consume_peer_uni_stream(recv, qpack, control_state, limits, endpoint_is_client)
                        .await
                {
                    tracing::warn!(code = err.code, message = %err.message, "qpx-h3 closing connection");
                    super::close_quic_connection(&conn, &err);
                }
            });
        }
    })
}

/// Routes one peer-initiated unidirectional stream.
///
/// `endpoint_is_client` says whether this endpoint is the client; the control
/// state and the push refusal use it to apply the role's rules and to name the
/// peer that sent the stream.
async fn consume_peer_uni_stream(
    mut recv: quinn::RecvStream,
    qpack: QpackConnection,
    control_state: PeerControlState,
    limits: UniStreamLimits,
    endpoint_is_client: bool,
) -> std::result::Result<(), ConnectionClose> {
    let Some(stream_type) =
        read_varint_with_timeout(&mut recv, limits.read_timeout, "unidirectional stream type")
            .await?
    else {
        return Ok(());
    };
    match stream_type {
        STREAM_CONTROL => {
            control_state.register_control_stream().await?;
            let mut saw_settings = false;
            loop {
                let frame_header = if saw_settings {
                    read_frame_header_after_idle(&mut recv, limits.read_timeout)
                        .await
                        .map_err(ControlFrameHeaderError::into_connection_close)?
                } else {
                    timeout(limits.read_timeout, read_frame_header(&mut recv))
                        .await
                        .map_err(|_| {
                            ConnectionClose::new(
                                H3_CLOSED_CRITICAL_STREAM,
                                "control stream timed out",
                            )
                        })??
                };
                let Some((frame_ty, frame_len)) = frame_header else {
                    return Err(ConnectionClose::new(
                        if saw_settings {
                            H3_CLOSED_CRITICAL_STREAM
                        } else {
                            H3_MISSING_SETTINGS
                        },
                        "HTTP/3 control stream closed before graceful shutdown",
                    ));
                };
                if !saw_settings {
                    if frame_ty != FRAME_SETTINGS {
                        return Err(ConnectionClose::new(
                            H3_MISSING_SETTINGS,
                            "HTTP/3 control stream did not begin with SETTINGS",
                        ));
                    }
                    let peer_settings = timeout(
                        limits.read_timeout,
                        decode_settings_frame_from_reader(
                            &mut recv,
                            frame_len,
                            limits.max_control_frame_payload_bytes,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, "control stream timed out")
                    })?
                    .map_err(|err| ConnectionClose::new(H3_SETTINGS_ERROR, err.to_string()))?;
                    control_state.register_settings(peer_settings).await?;
                    saw_settings = true;
                    continue;
                }
                if control_frame_payload_is_known(frame_ty) {
                    timeout(
                        limits.read_timeout,
                        control_state.handle_control_frame_from_reader(
                            &mut recv,
                            frame_ty,
                            frame_len,
                            limits.max_control_frame_payload_bytes,
                            endpoint_is_client,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, "control stream timed out")
                    })??;
                } else {
                    control_state
                        .handle_control_frame(frame_ty, &[], endpoint_is_client)
                        .await?;
                    timeout(
                        limits.read_timeout,
                        discard_frame_payload(
                            &mut recv,
                            frame_len,
                            limits.max_control_frame_payload_bytes,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, "control stream timed out")
                    })?
                    .map_err(|err| ConnectionClose::new(H3_MESSAGE_ERROR, err.to_string()))?;
                }
            }
        }
        STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => {
            qpack
                .consume_peer_uni_stream(stream_type, recv, &control_state)
                .await?;
        }
        STREAM_PUSH => {
            return Err(ConnectionClose::new(
                H3_STREAM_CREATION_ERROR,
                if endpoint_is_client {
                    "HTTP/3 push streams were not negotiated"
                } else {
                    "HTTP/3 push streams are not permitted from clients"
                },
            ));
        }
        _ => {
            ignore_unknown_uni_stream(
                &mut recv,
                limits.max_control_frame_payload_bytes,
                limits.read_timeout,
                if endpoint_is_client {
                    "unknown server-initiated unidirectional stream"
                } else {
                    "unknown client-initiated unidirectional stream"
                },
            )
            .await;
        }
    }
    Ok(())
}

async fn read_varint_with_timeout(
    recv: &mut quinn::RecvStream,
    read_timeout: Duration,
    label: &'static str,
) -> std::result::Result<Option<u64>, ConnectionClose> {
    timeout(read_timeout, read_varint(recv))
        .await
        .map_err(|_| ConnectionClose::new(H3_MESSAGE_ERROR, format!("{label} timed out")))?
        .map_err(|err| ConnectionClose::new(H3_MESSAGE_ERROR, err.to_string()))
}

async fn ignore_unknown_uni_stream(
    recv: &mut quinn::RecvStream,
    max_bytes: usize,
    read_timeout: Duration,
    label: &'static str,
) {
    if let Err(err) = discard_uni_stream(
        recv,
        max_bytes,
        read_timeout,
        H3_STREAM_CREATION_ERROR,
        label,
    )
    .await
    {
        tracing::debug!(
            error = %err.message,
            code = err.code,
            "{label} discarded with local stop"
        );
        stop_recv_with_code(recv, H3_STREAM_CREATION_ERROR);
    }
}

/// Stops a receive stream with the given HTTP/3 error code, ignoring a stream
/// that is already closed.
fn stop_recv_with_code(recv: &mut quinn::RecvStream, code: u64) {
    if let Ok(code) = quinn::VarInt::from_u64(code) {
        let _ = recv.stop(code);
    }
}
