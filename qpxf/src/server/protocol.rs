mod staging;

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use memchr::memmem;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::sync::oneshot;
use tokio::time::{Duration, timeout};
use tracing::warn;

use crate::executor::{CgiResponse, Execution};
use crate::ipc_request::{IpcPlainResponse, plaintext_meta, plan_ipc_request};
use crate::router::Router;

use qpx_core::ipc::meta::{IpcRequestMeta, IpcResponseMeta};
use qpx_core::ipc::protocol::write_frame;
use qpx_core::shm_ring::ShmRingBuffer;

const MAX_IPC_SHM_RING_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

struct ParsedCgiOutputHead {
    meta: IpcResponseMeta,
    body_leftover: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdinReadOutcome {
    Complete,
    LengthMismatch,
    TooLarge,
    TimedOut,
    Truncated,
}

impl StdinReadOutcome {
    fn error_response(self) -> Option<(u16, &'static [u8])> {
        match self {
            Self::Complete => None,
            Self::LengthMismatch => Some((400, b"request body length mismatch")),
            Self::TooLarge => Some((413, b"request body too large")),
            Self::TimedOut => Some((408, b"request body timed out")),
            Self::Truncated => Some((400, b"request body truncated")),
        }
    }
}
pub(super) fn meta_uses_shm(meta: &IpcRequestMeta) -> bool {
    meta.req_body_shm_path.is_some()
        || meta.req_body_shm_size_bytes.is_some()
        || meta.res_body_shm_path.is_some()
        || meta.res_body_shm_size_bytes.is_some()
}

fn validate_ipc_shm_token(token: &str, expected_prefix: &str) -> Result<()> {
    Ok(qpx_core::ipc::shm::validate_ipc_shm_token(
        token,
        expected_prefix,
    )?)
}

fn remove_ipc_shm_path(path: impl AsRef<Path>) {
    let path = path.as_ref();
    qpx_core::ipc::shm::unregister_ipc_shm_path(path);
    let _ = std::fs::remove_file(path);
}

fn release_ipc_shm_path(path: impl AsRef<Path>, reusable: bool) {
    let path = path.as_ref();
    if reusable {
        qpx_core::ipc::shm::unregister_ipc_shm_path(path);
    } else {
        remove_ipc_shm_path(path);
    }
}

async fn drain_req_ring(
    req_path: &Path,
    ring: &mut ShmRingBuffer,
    input_idle: Duration,
    reusable: bool,
    max_drain_bytes: usize,
) {
    let mut data = Vec::new();
    let mut drained = 0usize;
    loop {
        match ring.try_pop_into(&mut data) {
            Ok(true) => {
                if data.is_empty() {
                    break;
                }
                drained = drained.saturating_add(data.len());
                if drained > max_drain_bytes {
                    warn!(
                        drained,
                        max_drain_bytes, "IPC SHM rejected request drain exceeded limit"
                    );
                    break;
                }
            }
            Ok(false) => {
                let waited = timeout(input_idle, ring.wait_for_data()).await;
                if waited.is_err() || waited.is_ok_and(|r| r.is_err()) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    release_ipc_shm_path(req_path, reusable);
}

async fn push_ring_bytes(
    ring: &mut ShmRingBuffer,
    bytes: &[u8],
    wait_timeout: Duration,
) -> Result<()> {
    loop {
        match ring.try_push(bytes) {
            Ok(true) => return Ok(()),
            Ok(false) => timeout(wait_timeout, ring.wait_for_space(bytes.len())).await??,
            Err(e) => return Err(e.into()),
        }
    }
}

async fn push_ring_eof(ring: &mut ShmRingBuffer, wait_timeout: Duration) -> Result<()> {
    push_ring_bytes(ring, &[], wait_timeout).await
}

fn log_executor_stderr_chunk(chunk: &[u8]) {
    if !chunk.is_empty() {
        warn!(bytes = chunk.len(), "CGI STDERR chunk suppressed");
    }
}

async fn abort_execution(
    exec_abort: oneshot::Sender<()>,
    stdin_task: tokio::task::JoinHandle<()>,
    exec_done: tokio::task::JoinHandle<Result<()>>,
) {
    let _ = exec_abort.send(());
    let _ = stdin_task.await;
    let _ = exec_done.await;
}

fn consume_cgi_stdout_header(
    header_buf: &mut BytesMut,
    chunk: Bytes,
) -> Result<Option<ParsedCgiOutputHead>> {
    let prefix_len = header_buf.len().min(3);
    let prefix = &header_buf[header_buf.len().saturating_sub(prefix_len)..];
    let header_prefix = header_buf.len() - prefix_len;
    let terminator = find_cgi_header_terminator(prefix, chunk.as_ref())
        .and_then(|(idx, len)| idx.checked_add(len).map(|end| (idx, len, end)));
    if let Some((idx, len, end_in_scan)) = terminator {
        let absolute_end = header_prefix + idx;
        let chunk_header_end = end_in_scan.saturating_sub(prefix_len).min(chunk.len());
        if absolute_end + len > 65536 {
            return Err(anyhow!("CGI output headers exceeded 65536 bytes"));
        }
        header_buf.extend_from_slice(&chunk[..chunk_header_end]);
        let (meta, _) = CgiResponse::parse_cgi_head(header_buf.as_ref())?.into_ipc_response();
        return Ok(Some(ParsedCgiOutputHead {
            meta,
            body_leftover: chunk.slice(chunk_header_end..),
        }));
    }

    if header_buf.len().saturating_add(chunk.len()) > 65536 {
        return Err(anyhow!("CGI output headers exceeded 65536 bytes"));
    }
    header_buf.extend_from_slice(chunk.as_ref());
    Ok(None)
}

fn find_cgi_header_terminator(prefix: &[u8], chunk: &[u8]) -> Option<(usize, usize)> {
    let prefix_len = prefix.len();
    let byte_at = |idx: usize| -> u8 {
        if idx < prefix_len {
            prefix[idx]
        } else {
            chunk[idx - prefix_len]
        }
    };
    for idx in 0..prefix_len {
        let remaining = prefix_len + chunk.len() - idx;
        if remaining < 2 {
            break;
        }
        if byte_at(idx) == b'\n' && byte_at(idx + 1) == b'\n' {
            return Some((idx, 2));
        }
        if remaining >= 4
            && byte_at(idx) == b'\r'
            && byte_at(idx + 1) == b'\n'
            && byte_at(idx + 2) == b'\r'
            && byte_at(idx + 3) == b'\n'
        {
            return Some((idx, 4));
        }
    }
    // Body bytes may contain the other delimiter, so choose by position, not form.
    [
        memmem::find(chunk, b"\n\n").map(|pos| (prefix_len + pos, 2)),
        memmem::find(chunk, b"\r\n\r\n").map(|pos| (prefix_len + pos, 4)),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|&(pos, _)| pos)
}

fn stdin_chunk_exceeds_declared_length(
    expected_stdin_bytes: Option<usize>,
    stdin_bytes: usize,
    chunk_len: usize,
) -> bool {
    expected_stdin_bytes.is_some_and(|expected| chunk_len > expected.saturating_sub(stdin_bytes))
}

async fn write_shm_plain_response<S>(
    stream: &mut S,
    ring: &mut ShmRingBuffer,
    response: &IpcPlainResponse,
    wait_timeout: Duration,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    write_frame(stream, &response.meta()).await?;
    push_ring_bytes(ring, response.body, wait_timeout).await?;
    push_ring_eof(ring, wait_timeout).await
}

pub(super) struct ShmRequestContext<'a> {
    pub(super) router: &'a Arc<Router>,
    pub(super) semaphore: &'a Arc<Semaphore>,
    pub(super) input_idle: Duration,
    pub(super) max_params_bytes: usize,
    pub(super) max_stdin_bytes: usize,
    pub(super) allow_shm_reuse: bool,
}

pub(super) async fn handle_one_request_shm<S>(
    stream: &mut S,
    mut meta: IpcRequestMeta,
    ctx: ShmRequestContext<'_>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let ShmRequestContext {
        router,
        semaphore,
        input_idle,
        max_params_bytes,
        max_stdin_bytes,
        allow_shm_reuse,
    } = ctx;
    let req_token = meta.req_body_shm_path.take().ok_or_else(|| {
        anyhow!("req_body_shm_path is required when shared memory IPC is enabled")
    })?;
    let req_size = meta.req_body_shm_size_bytes.take().ok_or_else(|| {
        anyhow!("req_body_shm_size_bytes is required when shared memory IPC is enabled")
    })?;
    let res_token = meta.res_body_shm_path.take().ok_or_else(|| {
        anyhow!("res_body_shm_path is required when shared memory IPC is enabled")
    })?;
    let res_size = meta.res_body_shm_size_bytes.take().ok_or_else(|| {
        anyhow!("res_body_shm_size_bytes is required when shared memory IPC is enabled")
    })?;

    if req_size == 0
        || res_size == 0
        || req_size > MAX_IPC_SHM_RING_BYTES
        || res_size > MAX_IPC_SHM_RING_BYTES
    {
        return Err(anyhow!(
            "IPC shared memory ring size is out of allowed range"
        ));
    }

    validate_ipc_shm_token(req_token.as_str(), "ipc_req_")?;
    validate_ipc_shm_token(res_token.as_str(), "ipc_res_")?;
    let shm_reusable = meta.shm_reusable && allow_shm_reuse;
    let (req_path, mut req_ring) =
        qpx_core::ipc::shm::create_or_open_ipc_ring(req_token.as_str(), "ipc_req_", req_size)?;
    let (res_path, mut res_ring) =
        qpx_core::ipc::shm::create_or_open_ipc_ring(res_token.as_str(), "ipc_res_", res_size)?;

    if !shm_reusable {
        // Per-request SHM doorbells should not leak named kernel objects (notably on macOS).
        if let Err(e) = req_ring.unlink_doorbells() {
            warn!(error = ?e, "failed to unlink IPC request SHM doorbells");
        }
        if let Err(e) = res_ring.unlink_doorbells() {
            warn!(error = ?e, "failed to unlink IPC response SHM doorbells");
        }
    }

    let plan = match plan_ipc_request(meta, router, max_params_bytes, max_stdin_bytes)? {
        Ok(plan) => plan,
        Err(response) => {
            let _ = write_shm_plain_response(stream, &mut res_ring, &response, input_idle).await;
            drain_req_ring(
                &req_path,
                &mut req_ring,
                input_idle,
                shm_reusable,
                max_stdin_bytes,
            )
            .await;
            release_ipc_shm_path(&res_path, shm_reusable);
            return Ok(());
        }
    };

    let _permit = match Arc::clone(semaphore).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let response = IpcPlainResponse::new(503, b"overloaded");
            let _ = write_shm_plain_response(stream, &mut res_ring, &response, input_idle).await;
            drain_req_ring(
                &req_path,
                &mut req_ring,
                input_idle,
                shm_reusable,
                max_stdin_bytes,
            )
            .await;
            release_ipc_shm_path(&res_path, shm_reusable);
            return Ok(());
        }
    };

    let expected_stdin_bytes = plan.expected_stdin_bytes;
    let exec = match plan.executor.start(plan.cgi_req).await {
        Ok(exec) => exec,
        Err(e) => {
            write_frame(stream, &plaintext_meta(502)).await?;
            let msg = format!("executor start error: {}", e);
            let _ = push_ring_bytes(&mut res_ring, msg.as_bytes(), input_idle).await;
            let _ = push_ring_eof(&mut res_ring, input_idle).await;
            drain_req_ring(
                &req_path,
                &mut req_ring,
                input_idle,
                shm_reusable,
                max_stdin_bytes,
            )
            .await;
            release_ipc_shm_path(&res_path, shm_reusable);
            return Ok(());
        }
    };

    let Execution {
        max_stdout_bytes,
        stdin: exec_stdin,
        stdout: mut exec_stdout,
        stderr: mut exec_stderr,
        abort: exec_abort,
        done: exec_done,
    } = exec;

    let stderr_task = tokio::spawn(async move {
        while let Some(chunk) = exec_stderr.recv().await {
            log_executor_stderr_chunk(&chunk);
        }
    });

    // Drain request body into executor stdin concurrently with header parsing.
    let req_path_task = req_path.clone();
    let (stdin_result_tx, stdin_result_rx) = oneshot::channel::<StdinReadOutcome>();
    let stdin_task = tokio::spawn(async move {
        let mut stdin_bytes: usize = 0;
        let mut stdin_result_tx = Some(stdin_result_tx);
        let mut ring = req_ring;
        let mut outcome = StdinReadOutcome::Complete;
        if expected_stdin_bytes == Some(0) {
            if let Some(tx) = stdin_result_tx.take() {
                let _ = tx.send(outcome);
            }
            drop(ring);
            release_ipc_shm_path(req_path_task, shm_reusable);
            return;
        }
        let mut data = Vec::new();
        loop {
            match ring.try_pop_into(&mut data) {
                Ok(true) => {
                    if data.is_empty() {
                        if expected_stdin_bytes.is_some_and(|expected| stdin_bytes < expected) {
                            outcome = StdinReadOutcome::Truncated;
                        }
                        break; // EOF
                    }
                    if stdin_chunk_exceeds_declared_length(
                        expected_stdin_bytes,
                        stdin_bytes,
                        data.len(),
                    ) {
                        outcome = StdinReadOutcome::LengthMismatch;
                        break;
                    }
                    stdin_bytes = stdin_bytes.saturating_add(data.len());
                    if stdin_bytes > max_stdin_bytes {
                        outcome = StdinReadOutcome::TooLarge;
                        break;
                    }
                    let cap = data.capacity();
                    let chunk = Bytes::from(std::mem::replace(&mut data, Vec::with_capacity(cap)));
                    if exec_stdin.send(chunk).await.is_err() {
                        break;
                    }
                    if expected_stdin_bytes.is_some_and(|expected| stdin_bytes >= expected) {
                        break;
                    }
                }
                Ok(false) => {
                    let waited = timeout(input_idle, ring.wait_for_data()).await;
                    if waited.is_err() || waited.is_ok_and(|r| r.is_err()) {
                        outcome = StdinReadOutcome::TimedOut;
                        break;
                    }
                }
                Err(_) => {
                    outcome = StdinReadOutcome::Truncated;
                    break;
                }
            }
        }
        if let Some(tx) = stdin_result_tx.take() {
            let _ = tx.send(outcome);
        }
        drop(ring);
        release_ipc_shm_path(req_path_task, shm_reusable);
    });

    let mut prepared = match staging::prepare_response(
        &mut exec_stdout,
        stdin_result_rx,
        max_stdout_bytes,
        b"bad gateway (invalid CGI headers)",
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(response) => {
            let _ = write_shm_plain_response(stream, &mut res_ring, &response, input_idle).await;
            abort_execution(exec_abort, stdin_task, exec_done).await;
            let _ = stderr_task.await;
            drop(res_ring);
            release_ipc_shm_path(&res_path, shm_reusable);
            return Ok(());
        }
    };
    // Forward in the handler so a failed ring push cancels execution before
    // waiting for the backend. Keep response-ring ownership on this path.
    let forwarding_result: Result<()> = async {
        write_frame(stream, &prepared.meta).await?;
        while let Some(chunk) = prepared.next_staged_chunk().await? {
            push_ring_bytes(&mut res_ring, &chunk, input_idle).await?;
        }
        if !prepared.body_leftover.is_empty() {
            push_ring_bytes(&mut res_ring, &prepared.body_leftover, input_idle).await?;
        }
        while let Some(chunk) = exec_stdout.recv().await {
            push_ring_bytes(&mut res_ring, &chunk, input_idle).await?;
        }
        push_ring_eof(&mut res_ring, input_idle).await
    }
    .await;

    if forwarding_result.is_err() {
        // Join stdin rather than aborting its task: it owns request-path release.
        abort_execution(exec_abort, stdin_task, exec_done).await;
    } else {
        let _ = exec_done.await;
        let _ = stdin_task.await;
    }
    let _ = stderr_task.await;
    drop(res_ring);
    release_ipc_shm_path(&res_path, shm_reusable);

    forwarding_result
}

async fn write_frame_with_timeout<S, T>(
    stream: &mut S,
    value: &T,
    write_timeout: Duration,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    timeout(write_timeout, write_frame(stream, value))
        .await
        .map_err(|_| anyhow!("IPC TCP response metadata write timed out"))??;
    Ok(())
}

async fn write_all_with_timeout<S>(
    stream: &mut S,
    bytes: &[u8],
    write_timeout: Duration,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    timeout(write_timeout, stream.write_all(bytes))
        .await
        .map_err(|_| anyhow!("IPC TCP response body write timed out"))??;
    Ok(())
}

async fn write_tcp_plain_response<S>(
    stream: &mut S,
    response: &IpcPlainResponse,
    output_idle: Duration,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    write_frame_with_timeout(stream, &response.meta(), output_idle).await?;
    write_all_with_timeout(stream, response.body, output_idle).await
}

pub(super) struct TcpRequestContext {
    pub(super) router: Arc<Router>,
    pub(super) semaphore: Arc<Semaphore>,
    pub(super) input_idle: Duration,
    pub(super) output_idle: Duration,
    pub(super) max_params_bytes: usize,
    pub(super) max_stdin_bytes: usize,
}

pub(super) async fn handle_one_request_tcp<S>(
    mut stream: S,
    meta: IpcRequestMeta,
    ctx: TcpRequestContext,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let TcpRequestContext {
        router,
        semaphore,
        input_idle,
        output_idle,
        max_params_bytes,
        max_stdin_bytes,
    } = ctx;
    let plan = match plan_ipc_request(meta, &router, max_params_bytes, max_stdin_bytes)? {
        Ok(plan) => plan,
        Err(response) => {
            write_tcp_plain_response(&mut stream, &response, output_idle).await?;
            // The TCP response body is delimited by EOF. Complete the response
            // before waiting for request stdin, which the client may legitimately
            // leave open once it sees the rejection.
            let _ = stream.shutdown().await;
            let mut buf = [0u8; 65536];
            let mut drained = 0usize;
            loop {
                let n = match timeout(input_idle, stream.read(&mut buf)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => n,
                    _ => break,
                };
                drained = drained.saturating_add(n);
                if drained > max_stdin_bytes {
                    warn!(
                        drained,
                        max_stdin_bytes, "IPC TCP rejected request drain exceeded limit"
                    );
                    break;
                }
            }
            return Ok(());
        }
    };

    let _permit = match Arc::clone(&semaphore).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let response = IpcPlainResponse::new(503, b"overloaded");
            write_tcp_plain_response(&mut stream, &response, output_idle).await?;
            return Ok(());
        }
    };

    let expected_stdin_bytes = plan.expected_stdin_bytes;
    let exec = match plan.executor.start(plan.cgi_req).await {
        Ok(exec) => exec,
        Err(e) => {
            write_frame_with_timeout(&mut stream, &plaintext_meta(502), output_idle).await?;
            let msg = format!("executor start error: {}", e);
            write_all_with_timeout(&mut stream, msg.as_bytes(), output_idle).await?;
            return Ok(());
        }
    };

    let Execution {
        max_stdout_bytes,
        stdin: exec_stdin,
        stdout: mut exec_stdout,
        stderr: mut exec_stderr,
        abort: exec_abort,
        done: exec_done,
    } = exec;

    let stderr_task = tokio::spawn(async move {
        while let Some(chunk) = exec_stderr.recv().await {
            log_executor_stderr_chunk(&chunk);
        }
    });

    let (mut rx, mut tx) = tokio::io::split(stream);

    // Drain request body into executor stdin concurrently with header parsing.
    let (stdin_result_tx, stdin_result_rx) = oneshot::channel::<StdinReadOutcome>();
    let stdin_task = tokio::spawn(async move {
        let mut stdin_bytes: usize = 0;
        let mut stdin_result_tx = Some(stdin_result_tx);
        let mut outcome = StdinReadOutcome::Complete;
        if expected_stdin_bytes == Some(0) {
            let _ = stdin_result_tx.take().and_then(|tx| tx.send(outcome).ok());
            return;
        }
        let mut buf = BytesMut::with_capacity(65536);
        loop {
            buf.clear();
            buf.reserve(65536);
            let n = match timeout(input_idle, rx.read_buf(&mut buf)).await {
                Ok(Ok(0)) => {
                    if expected_stdin_bytes.is_some_and(|expected| stdin_bytes < expected) {
                        outcome = StdinReadOutcome::Truncated;
                    }
                    break;
                }
                Ok(Ok(n)) => n,
                Ok(Err(_)) => {
                    outcome = StdinReadOutcome::Truncated;
                    break;
                }
                Err(_) => {
                    outcome = StdinReadOutcome::TimedOut;
                    break;
                }
            };
            if stdin_chunk_exceeds_declared_length(expected_stdin_bytes, stdin_bytes, n) {
                outcome = StdinReadOutcome::LengthMismatch;
                break;
            }
            stdin_bytes = stdin_bytes.saturating_add(n);
            if stdin_bytes > max_stdin_bytes {
                outcome = StdinReadOutcome::TooLarge;
                break;
            }
            if exec_stdin.send(buf.split().freeze()).await.is_err() {
                break;
            }
            if expected_stdin_bytes.is_some_and(|expected| stdin_bytes >= expected) {
                break;
            }
        }
        if let Some(tx) = stdin_result_tx.take() {
            let _ = tx.send(outcome);
        }
    });

    let mut prepared = match staging::prepare_response(
        &mut exec_stdout,
        stdin_result_rx,
        max_stdout_bytes,
        b"bad gateway (no output)",
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(response) => {
            let result = write_tcp_plain_response(&mut tx, &response, output_idle).await;
            abort_execution(exec_abort, stdin_task, exec_done).await;
            result?;
            return Ok(());
        }
    };
    // Forward in the handler so a failed client write cancels execution before
    // waiting for the backend. The executor itself already runs concurrently.
    let forwarding_result: Result<()> = async {
        write_frame_with_timeout(&mut tx, &prepared.meta, output_idle).await?;

        // Replay bounded pre-commit output before forwarding new stdout.
        while let Some(chunk) = prepared.next_staged_chunk().await? {
            write_all_with_timeout(&mut tx, &chunk, output_idle).await?;
        }
        if !prepared.body_leftover.is_empty() {
            write_all_with_timeout(&mut tx, &prepared.body_leftover, output_idle).await?;
        }
        while let Some(chunk) = exec_stdout.recv().await {
            write_all_with_timeout(&mut tx, &chunk, output_idle).await?;
        }
        Ok(())
    }
    .await;

    if let Err(err) = forwarding_result {
        // The client can no longer receive a response. Do not wait for an
        // outstanding request read (or its input deadline) during cancellation.
        stdin_task.abort();
        abort_execution(exec_abort, stdin_task, exec_done).await;
        let _ = stderr_task.await;
        return Err(err);
    }

    let _ = exec_done.await;
    let _ = stdin_task.await;
    let _ = stderr_task.await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejected_tcp_response_completes_after_bounded_stdin_drain() {
        let config = serde_json::from_str::<crate::config::QpxfConfig>("{}").expect("config");
        let router = Arc::new(crate::router::Router::new(&config).expect("router"));
        let meta: qpx_core::ipc::meta::IpcRequestMeta = serde_json::from_value(serde_json::json!({
            "method": "POST",
            "uri": "/missing",
            "server_protocol": "HTTP/1.1",
            "headers": [],
            "params": {}
        }))
        .expect("meta");
        let ctx = TcpRequestContext {
            router,
            semaphore: Arc::new(Semaphore::new(1)),
            input_idle: Duration::from_secs(60),
            output_idle: Duration::from_secs(1),
            max_params_bytes: 1024,
            max_stdin_bytes: 8,
        };
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(handle_one_request_tcp(server, meta, ctx));
        client
            .write_all(&[7; 4096])
            .await
            .expect("oversized rejected request body");

        let mut response = Vec::new();
        timeout(Duration::from_secs(1), client.read_to_end(&mut response))
            .await
            .expect("rejected response must complete without stdin EOF")
            .expect("read response");
        assert!(
            String::from_utf8_lossy(&response).contains("no handler matched"),
            "unexpected response: {response:?}"
        );
        task.await
            .expect("handler task")
            .expect("bounded rejected-request drain");
    }

    #[test]
    fn declared_stdin_length_rejects_oversized_chunk_before_executor_send() {
        assert!(!stdin_chunk_exceeds_declared_length(Some(5), 0, 5));
        assert!(!stdin_chunk_exceeds_declared_length(Some(5), 3, 2));
        assert!(stdin_chunk_exceeds_declared_length(Some(5), 0, 6));
        assert!(stdin_chunk_exceeds_declared_length(Some(5), 4, 2));
        assert!(!stdin_chunk_exceeds_declared_length(None, usize::MAX, 1));
    }

    #[test]
    fn cgi_header_parser_preserves_body_with_mixed_terminators_at_every_split() {
        for (headers, body) in [
            (
                b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n".as_slice(),
                b"alpha\n\nbeta".as_slice(),
            ),
            (
                b"Status: 200 OK\nContent-Type: text/plain\n\n".as_slice(),
                b"alpha\r\n\r\nbeta".as_slice(),
            ),
        ] {
            let response = [headers, body].concat();
            for split in 0..=response.len() {
                let mut header_buf = BytesMut::new();
                let mut parsed = false;
                let mut actual_body = Vec::new();
                for chunk in [&response[..split], &response[split..]] {
                    if parsed {
                        actual_body.extend_from_slice(chunk);
                    } else if let Some(head) =
                        consume_cgi_stdout_header(&mut header_buf, Bytes::copy_from_slice(chunk))
                            .expect("valid CGI headers")
                    {
                        assert_eq!(head.meta.status, 200);
                        actual_body.extend_from_slice(&head.body_leftover);
                        parsed = true;
                    }
                }
                assert!(parsed, "headers not parsed at split {split}");
                assert_eq!(actual_body, body, "body changed at split {split}");
            }
        }
    }

    #[test]
    fn cgi_header_terminator_detects_boundary_and_chunk_local_sequences() {
        assert_eq!(
            find_cgi_header_terminator(b"X\r\n", b"\r\nbody"),
            Some((1, 4))
        );
        assert_eq!(
            find_cgi_header_terminator(b"", b"Status: 200\r\n\r\nbody"),
            Some((11, 4))
        );
        assert_eq!(find_cgi_header_terminator(b"X\n", b"\nbody"), Some((1, 2)));
        assert_eq!(find_cgi_header_terminator(b"", b"Status: 200"), None);
    }

    #[cfg(unix)]
    fn unique_shm_drain_path(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("qpxf-shm-drain-{tag}-{}-{n}", std::process::id()))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shm_drain_stops_at_byte_ceiling_with_data_remaining() {
        let path = unique_shm_drain_path("ceiling");
        let mut ring = ShmRingBuffer::create_or_open(&path, 64 * 1024).expect("ring");
        let chunk = [7u8; 8];
        for _ in 0..8 {
            assert!(
                ring.try_push(&chunk).expect("push"),
                "ring must accept chunk"
            );
        }
        timeout(
            Duration::from_secs(5),
            drain_req_ring(&path, &mut ring, Duration::from_millis(20), false, 8),
        )
        .await
        .expect("drain must return");
        // Ceiling arithmetic: the first pop drains 8 bytes (8 > 8 is false),
        // the second pop reaches 16 > 8 and breaks, leaving 6 messages behind.
        let mut leftover = Vec::new();
        assert!(
            ring.try_pop_into(&mut leftover).expect("pop"),
            "bytes must remain after the ceiling break"
        );
        assert!(!leftover.is_empty());
        assert!(!path.exists(), "reusable=false must release the SHM file");
        let _ = ring.unlink_doorbells();
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    struct TestIpcRings {
        req_path: std::path::PathBuf,
        res_path: std::path::PathBuf,
        req_ring: ShmRingBuffer,
        res_ring: ShmRingBuffer,
    }

    #[cfg(unix)]
    impl Drop for TestIpcRings {
        fn drop(&mut self) {
            let _ = self.req_ring.unlink_doorbells();
            let _ = self.res_ring.unlink_doorbells();
            let _ = std::fs::remove_file(&self.req_path);
            let _ = std::fs::remove_file(&self.res_path);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shm_rejection_overload_and_startup_error_bound_request_drain() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = tempfile::tempdir().expect("CGI root");
        let startup_error_script = root.path().join("startup_error.sh");
        // A missing interpreter fails spawn on both direct-exec and shebang-based platforms.
        std::fs::write(&startup_error_script, b"#!/qpxf-missing-test-interpreter\n")
            .expect("write script with unavailable interpreter");
        std::fs::set_permissions(
            &startup_error_script,
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("make startup-error script executable");
        let handler_config = serde_yaml::from_str::<crate::config::QpxfConfig>(&format!(
            r#"handlers:
  - match:
      path_prefix: "/"
    backend:
      type: cgi
      root: "{}"
      timeout_ms: 5000
      env_passthrough: []
"#,
            root.path().display()
        ))
        .expect("handler config");
        let empty_config =
            serde_json::from_str::<crate::config::QpxfConfig>("{}").expect("empty config");
        let ring_size = 64 * 1024;
        let max_stdin_bytes = 8;

        for (name, uri, expected_status, use_handler, permits) in [
            ("rejected", "/missing", 404, false, 1),
            ("overloaded", "/startup_error.sh", 503, true, 0),
            ("startup", "/startup_error.sh", 502, true, 1),
        ] {
            let config = if use_handler {
                &handler_config
            } else {
                &empty_config
            };
            let router = Arc::new(crate::router::Router::new(config).expect("router"));
            let semaphore = Arc::new(Semaphore::new(permits));
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let suffix = format!("test_{}_{}", std::process::id(), id);
            let req_token = format!("ipc_req_{suffix}.shm");
            let res_token = format!("ipc_res_{suffix}.shm");
            let (req_path, req_ring) =
                qpx_core::ipc::shm::create_or_open_ipc_ring(&req_token, "ipc_req_", ring_size)
                    .expect("request ring");
            let (res_path, res_ring) =
                qpx_core::ipc::shm::create_or_open_ipc_ring(&res_token, "ipc_res_", ring_size)
                    .expect("response ring");
            let mut rings = TestIpcRings {
                req_path: req_path.clone(),
                res_path: res_path.clone(),
                req_ring,
                res_ring,
            };
            let chunk = [7u8; 8];
            for _ in 0..8 {
                assert!(
                    rings.req_ring.try_push(&chunk).expect("request body push"),
                    "request ring must accept body"
                );
            }
            let mut meta: IpcRequestMeta = serde_json::from_value(serde_json::json!({
                "method": "POST",
                "uri": uri,
                "server_protocol": "HTTP/2",
                "headers": [],
                "params": {}
            }))
            .expect("request meta");
            meta.req_body_shm_path = Some(req_token);
            meta.req_body_shm_size_bytes = Some(ring_size);
            meta.res_body_shm_path = Some(res_token);
            meta.res_body_shm_size_bytes = Some(ring_size);

            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move {
                handle_one_request_shm(
                    &mut server,
                    meta,
                    ShmRequestContext {
                        router: &router,
                        semaphore: &semaphore,
                        input_idle: Duration::from_millis(50),
                        max_params_bytes: 1024,
                        max_stdin_bytes,
                        allow_shm_reuse: false,
                    },
                )
                .await
            });
            timeout(Duration::from_secs(2), task)
                .await
                .unwrap_or_else(|_| panic!("{name} handler must respect the drain ceiling"))
                .expect("handler task")
                .expect("handler success");
            let response: IpcResponseMeta = qpx_core::ipc::protocol::read_frame(&mut client)
                .await
                .expect("response metadata");
            assert_eq!(response.status, expected_status, "{name} status");
            let mut remaining_bytes = 0;
            loop {
                let mut chunk = Vec::new();
                if !rings
                    .req_ring
                    .try_pop_into(&mut chunk)
                    .expect("remaining data")
                {
                    break;
                }
                remaining_bytes += chunk.len();
            }
            assert!(
                remaining_bytes >= 48,
                "{name} drain exceeded the configured byte ceiling: {remaining_bytes} bytes remain"
            );
            assert!(!req_path.exists(), "{name} request ring must be released");
            assert!(!res_path.exists(), "{name} response ring must be released");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shm_response_push_failure_releases_rings_and_aborts_executor() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = tempfile::tempdir().expect("CGI root");
        let script = root.path().join("long-response.sh");
        std::fs::write(
            &script,
            b"#!/bin/sh\nprintf 'Status: 200 OK\\r\\nContent-Type: application/octet-stream\\r\\n\\r\\n'\nhead -c 8192 /dev/zero\nexec sleep 30\n",
        )
        .expect("write CGI script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make CGI script executable");
        let config = serde_yaml::from_str::<crate::config::QpxfConfig>(&format!(
            r#"handlers:
  - match:
      path_prefix: "/"
    backend:
      type: cgi
      root: "{}"
      timeout_ms: 5000
      env_passthrough: []
"#,
            root.path().display()
        ))
        .expect("handler config");
        let router = Arc::new(crate::router::Router::new(&config).expect("router"));
        let semaphore = Arc::new(Semaphore::new(1));
        let ring_size = 64 * 1024;
        let suffix = format!(
            "test_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let req_token = format!("ipc_req_{suffix}.shm");
        let res_token = format!("ipc_res_{suffix}.shm");
        let (req_path, req_ring) =
            qpx_core::ipc::shm::create_or_open_ipc_ring(&req_token, "ipc_req_", ring_size)
                .expect("request ring");
        let (res_path, res_ring) =
            qpx_core::ipc::shm::create_or_open_ipc_ring(&res_token, "ipc_res_", ring_size)
                .expect("response ring");
        let mut rings = TestIpcRings {
            req_path: req_path.clone(),
            res_path: res_path.clone(),
            req_ring,
            res_ring,
        };
        let fill_chunk = [0u8; 1024];
        let mut filled_bytes = 0;
        while rings
            .res_ring
            .try_push(&fill_chunk)
            .expect("fill response ring")
        {
            filled_bytes += fill_chunk.len();
        }
        assert!(filled_bytes > 0, "response ring must have been filled");
        // Leave no room at all: a chunk-sized fill can leave up to a chunk
        // minus one byte free, which a small body chunk would still fit into.
        while rings
            .res_ring
            .try_push(&[0u8])
            .expect("fill response ring to the last byte")
        {}

        let mut meta: IpcRequestMeta = serde_json::from_value(serde_json::json!({
            "method": "GET",
            "uri": "/long-response.sh",
            "server_protocol": "HTTP/2",
            "headers": [["Content-Length", "0"]],
            "params": {}
        }))
        .expect("request meta");
        meta.req_body_shm_path = Some(req_token);
        meta.req_body_shm_size_bytes = Some(ring_size);
        meta.res_body_shm_path = Some(res_token);
        meta.res_body_shm_size_bytes = Some(ring_size);

        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            handle_one_request_shm(
                &mut server,
                meta,
                ShmRequestContext {
                    router: &router,
                    semaphore: &semaphore,
                    input_idle: Duration::from_millis(50),
                    max_params_bytes: 1024,
                    max_stdin_bytes: 1024,
                    allow_shm_reuse: false,
                },
            )
            .await
        });
        // The guard must exceed the configured CGI timeout (5s): the handler can
        // legitimately reach the blocked push only when the CGI stage times out, and
        // under coverage instrumentation the two deadlines are otherwise a race.
        let result = timeout(Duration::from_secs(20), task)
            .await
            .expect("blocked SHM response push must time out")
            .expect("handler task");
        assert!(
            result.is_err(),
            "response-ring backpressure must fail the request"
        );
        let response: IpcResponseMeta = qpx_core::ipc::protocol::read_frame(&mut client)
            .await
            .expect("response metadata");
        assert_eq!(
            response.status, 200,
            "CGI must start before the SHM push fails"
        );
        assert!(!req_path.exists(), "request ring must be released");
        assert!(
            !res_path.exists(),
            "response ring must be released after push failure"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shm_drain_below_ceiling_empties_ring() {
        let path = unique_shm_drain_path("under");
        let mut ring = ShmRingBuffer::create_or_open(&path, 64 * 1024).expect("ring");
        assert!(ring.try_push(b"hi").expect("push"));
        timeout(
            Duration::from_secs(5),
            drain_req_ring(&path, &mut ring, Duration::from_millis(20), false, 1024),
        )
        .await
        .expect("drain must return");
        let mut leftover = Vec::new();
        assert!(
            !ring.try_pop_into(&mut leftover).expect("pop"),
            "ring must be empty after draining below the ceiling"
        );
        assert!(!path.exists(), "reusable=false must release the SHM file");
        let _ = ring.unlink_doorbells();
        let _ = std::fs::remove_file(&path);
    }
}
