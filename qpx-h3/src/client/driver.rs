use crate::H3Result as Result;
use crate::protocol::{
    ConnectionClose, H3_MESSAGE_ERROR, H3_STREAM_CREATION_ERROR, PeerControlState, PeerSettings,
    UniStreamLimits, consume_peer_uni_stream, stop_recv_with_code,
};
use crate::qpack::QpackConnection;
use crate::server::{Protocol, Settings};
use crate::transport::RequestStream;
use anyhow::anyhow;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout};

#[derive(Clone, Copy)]
struct ClientDriverLimits {
    read_timeout: Duration,
    max_control_frame_payload_bytes: usize,
    max_concurrent_streams_per_connection: usize,
}

pub(super) fn spawn_client_driver(
    connection: quinn::Connection,
    qpack: QpackConnection,
    control_state: PeerControlState,
    settings: &Settings,
) -> JoinHandle<()> {
    let limits = ClientDriverLimits {
        read_timeout: settings.read_timeout,
        max_control_frame_payload_bytes: settings.max_control_frame_payload_bytes,
        max_concurrent_streams_per_connection: settings
            .max_concurrent_streams_per_connection
            .max(1),
    };
    tokio::spawn(async move {
        if let Err(err) = drive_connection(connection.clone(), qpack, control_state, limits).await {
            tracing::warn!(error = ?err, "qpx-h3 client driver stopped");
        }
    })
}

pub(super) fn validate_peer_settings_for_protocol(
    connection: &quinn::Connection,
    peer_settings: &PeerSettings,
    protocol: Option<&Protocol>,
    close_on_error: bool,
) -> Result<()> {
    let err = if protocol.is_some() && !peer_settings.enable_extended_connect {
        Some(anyhow!("peer did not negotiate HTTP/3 extended CONNECT"))
    } else if protocol == Some(&Protocol::ConnectUdp) && !peer_settings.enable_datagram {
        Some(anyhow!("peer did not negotiate HTTP/3 datagrams"))
    } else {
        None
    };
    if let Some(err) = err {
        if close_on_error {
            return fail_client_setup(connection, err);
        }
        return Err(err.into());
    }
    Ok(())
}

pub(super) fn fail_client_setup<T>(
    connection: &quinn::Connection,
    err: impl Into<anyhow::Error>,
) -> Result<T> {
    connection.close(
        quinn::VarInt::from_u32(H3_MESSAGE_ERROR as u32),
        b"qpx-h3 client setup failed",
    );
    Err(err.into().into())
}

pub(super) async fn open_critical_streams(
    connection: &quinn::Connection,
    settings: &Settings,
) -> Result<(quinn::SendStream, quinn::SendStream, quinn::SendStream)> {
    let payload = crate::server::encode_settings(settings);
    crate::protocol::open_critical_streams(connection, settings.read_timeout, &payload).await
}

pub(super) async fn recv_response_with_interim(
    request_stream: &mut RequestStream,
    timeout_dur: Duration,
) -> Result<(Vec<http::Response<()>>, http::Response<()>)> {
    timeout(timeout_dur, request_stream.recv_response_with_interim())
        .await
        .map_err(|_| anyhow!("extended CONNECT response timed out"))?
}

async fn drive_connection(
    connection: quinn::Connection,
    qpack: QpackConnection,
    control_state: PeerControlState,
    limits: ClientDriverLimits,
) -> Result<()> {
    let stream_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_streams_per_connection));
    loop {
        tokio::select! {
            accepted = connection.accept_uni() => {
                let mut recv = match accepted {
                    Ok(recv) => recv,
                    Err(quinn::ConnectionError::ApplicationClosed(_))
                    | Err(quinn::ConnectionError::LocallyClosed)
                    | Err(quinn::ConnectionError::TimedOut)
                    | Err(quinn::ConnectionError::ConnectionClosed(_))
                    | Err(quinn::ConnectionError::Reset) => break,
                    Err(err) => return Err(err.into()),
                };
                let permit = match stream_semaphore.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(tokio::sync::TryAcquireError::NoPermits) => {
                        stop_recv_with_code(&mut recv, H3_STREAM_CREATION_ERROR);
                        continue;
                    }
                    Err(tokio::sync::TryAcquireError::Closed) => break,
                };
                let qpack = qpack.clone();
                let control_state = control_state.clone();
                let conn = connection.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let uni_limits = UniStreamLimits {
                        max_control_frame_payload_bytes: limits.max_control_frame_payload_bytes,
                        read_timeout: limits.read_timeout,
                    };
                    if let Err(err) = consume_peer_uni_stream(
                        recv,
                        qpack,
                        control_state,
                        uni_limits,
                        true,
                    )
                    .await
                    {
                        close_connection(&conn, err);
                    }
                });
            }
        }
    }
    Ok(())
}

fn close_connection(conn: &quinn::Connection, close: ConnectionClose) {
    tracing::warn!(code = close.code, message = %close.message, "qpx-h3 client closing connection");
    crate::protocol::close_quic_connection(conn, &close);
}
