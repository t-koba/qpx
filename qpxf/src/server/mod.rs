//! IPC server: serves `qpxd` execution requests on a stream using a
//! compiled `Router`.

mod protocol;

use self::protocol::{
    ShmRequestContext, TcpRequestContext, handle_one_request_shm, handle_one_request_tcp,
    meta_uses_shm,
};
use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio::time::{Duration, timeout};

use crate::router::Router;

use qpx_core::ipc::meta::IpcRequestMeta;
use qpx_core::ipc::protocol::{IpcProtocolError, read_frame};

/// Per-connection serving state shared by the requests on one stream.
#[derive(Clone)]
pub struct ConnectionContext {
    /// Handler router selecting the executor for each request.
    pub router: Arc<Router>,
    /// Bounds concurrent executions (the configured worker count).
    pub semaphore: Arc<Semaphore>,
    /// Whether shared-memory bodies the client marks reusable may be reused.
    pub allow_shm_reuse: bool,
    /// Maximum idle time between request records while reading a request.
    pub input_idle: Duration,
    /// Idle keep-alive timeout between requests on a connection.
    pub conn_idle: Duration,
    /// Maximum requests served before the connection is closed.
    pub max_requests_per_connection: usize,
    /// Maximum request metadata (PARAMS) size per request.
    pub max_params_bytes: usize,
    /// Maximum request body size per request.
    pub max_stdin_bytes: usize,
}

/// Serve framed execution requests from `stream` until EOF, the idle
/// timeout, or the per-connection request cap.
pub async fn handle_connection<S>(mut stream: S, ctx: ConnectionContext) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ConnectionContext {
        router,
        semaphore,
        allow_shm_reuse,
        input_idle,
        conn_idle,
        max_requests_per_connection,
        max_params_bytes,
        max_stdin_bytes,
    } = ctx;
    let mut handled_requests: usize = 0;
    loop {
        // 1) Read the metadata frame from qpxd.
        let meta: IpcRequestMeta = match timeout(conn_idle, read_frame(&mut stream)).await {
            Ok(Ok(meta)) => meta,
            Ok(Err(err)) => {
                if is_unexpected_eof(&err) {
                    return Ok(());
                }
                return Err(err.into());
            }
            Err(_) => return Ok(()), // idle
        };

        let uses_shm = meta_uses_shm(&meta);
        if uses_shm {
            handle_one_request_shm(
                &mut stream,
                meta,
                ShmRequestContext {
                    router: &router,
                    semaphore: &semaphore,
                    input_idle,
                    max_params_bytes,
                    max_stdin_bytes,
                    allow_shm_reuse,
                },
            )
            .await?;
            handled_requests = handled_requests.saturating_add(1);
            if handled_requests >= max_requests_per_connection {
                return Ok(());
            }
            continue;
        }
        // TCP-streaming mode uses connection-close (EOF) semantics, so keep-alive isn't possible.
        return handle_one_request_tcp(
            stream,
            meta,
            TcpRequestContext {
                router,
                semaphore,
                input_idle,
                output_idle: conn_idle,
                max_params_bytes,
                max_stdin_bytes,
            },
        )
        .await;
    }
}

fn is_unexpected_eof(err: &IpcProtocolError) -> bool {
    matches!(err, IpcProtocolError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof)
}
