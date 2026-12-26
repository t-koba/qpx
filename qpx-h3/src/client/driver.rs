use crate::H3Result as Result;
use crate::protocol::{H3_MESSAGE_ERROR, PeerSettings};
use crate::server::{Protocol, Settings};
use crate::transport::RequestStream;
use anyhow::anyhow;
use tokio::time::{Duration, timeout};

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
