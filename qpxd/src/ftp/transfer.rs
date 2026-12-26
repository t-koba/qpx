use super::control::{BasicFtpClient, FtpDeadline};
use super::{FTP_RESPONSE_STREAM_CHANNEL_CAPACITY, ResponseBodyTooLarge};
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use qpx_http::body::Body;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tracing::warn;

pub(super) struct FtpDataTransfer {
    pub(super) client: BasicFtpClient,
    pub(super) data: TcpStream,
    pub(super) finalize_context: &'static str,
}

#[derive(Clone, Copy)]
pub(super) enum FtpResponseTransform {
    Raw,
    Listing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FtpBodyStreamOutcome {
    Complete,
    DownstreamClosed,
}
pub(super) fn spawn_ftp_response_body(
    transfer: FtpDataTransfer,
    transform: FtpResponseTransform,
    max_download_bytes: usize,
    permit: OwnedSemaphorePermit,
) -> Result<Body> {
    let (mut sender, body) = Body::channel_with_capacity(FTP_RESPONSE_STREAM_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        // Hold the FTP concurrency permit until the response body has finished streaming.
        let _permit = permit;
        if let Err(err) =
            stream_ftp_response_body(transfer, transform, max_download_bytes, &mut sender).await
        {
            sender.abort();
            warn!(error = ?err, "FTP response streaming failed");
        }
    });
    Ok(body)
}

async fn stream_ftp_response_body(
    transfer: FtpDataTransfer,
    transform: FtpResponseTransform,
    max_download_bytes: usize,
    sender: &mut qpx_http::body::Sender,
) -> Result<()> {
    let FtpDataTransfer {
        mut client,
        mut data,
        finalize_context,
    } = transfer;
    let outcome = match transform {
        FtpResponseTransform::Raw => {
            stream_raw_ftp_data(&mut data, max_download_bytes, client.deadline, sender).await
        }
        FtpResponseTransform::Listing => {
            stream_listing_ftp_data(&mut data, max_download_bytes, client.deadline, sender).await
        }
    }?;
    drop(data);
    if outcome == FtpBodyStreamOutcome::Complete {
        tokio::select! {
            _ = sender.closed() => {},
            reply = client.expect_reply(&[226, 250], finalize_context) => { reply?; }
        }
    }
    Ok(())
}

pub(super) async fn stream_raw_ftp_data(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    max_bytes: usize,
    deadline: FtpDeadline,
    sender: &mut qpx_http::body::Sender,
) -> Result<FtpBodyStreamOutcome> {
    let mut sent = 0usize;
    let mut chunk = BytesMut::with_capacity(16 * 1024);
    loop {
        chunk.clear();
        let read = tokio::select! {
            _ = sender.closed() => return Ok(FtpBodyStreamOutcome::DownstreamClosed),
            read = deadline.run(reader.read_buf(&mut chunk)) => read??,
        };
        if read == 0 {
            return Ok(FtpBodyStreamOutcome::Complete);
        }
        sent = checked_ftp_download_size(sent, read, max_bytes)?;
        if deadline
            .run(sender.send_data(chunk.split().freeze()))
            .await?
            .is_err()
        {
            return Ok(FtpBodyStreamOutcome::DownstreamClosed);
        }
        chunk.reserve(16 * 1024);
    }
}

pub(super) async fn stream_listing_ftp_data(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    max_bytes: usize,
    deadline: FtpDeadline,
    sender: &mut qpx_http::body::Sender,
) -> Result<FtpBodyStreamOutcome> {
    let mut seen = 0usize;
    let mut emitted = false;
    let mut line = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        let read = tokio::select! {
            _ = sender.closed() => return Ok(FtpBodyStreamOutcome::DownstreamClosed),
            read = deadline.run(reader.read(&mut chunk)) => read??,
        };
        if read == 0 {
            if flush_ftp_listing_line(sender, &mut line, &mut emitted, deadline)
                .await?
                .is_err()
            {
                return Ok(FtpBodyStreamOutcome::DownstreamClosed);
            }
            return Ok(FtpBodyStreamOutcome::Complete);
        }
        seen = checked_ftp_download_size(seen, read, max_bytes)?;
        for byte in &chunk[..read] {
            if *byte == b'\n' {
                if flush_ftp_listing_line(sender, &mut line, &mut emitted, deadline)
                    .await?
                    .is_err()
                {
                    return Ok(FtpBodyStreamOutcome::DownstreamClosed);
                }
            } else {
                line.push(*byte);
            }
        }
    }
}

async fn flush_ftp_listing_line(
    sender: &mut qpx_http::body::Sender,
    line: &mut Vec<u8>,
    emitted: &mut bool,
    deadline: FtpDeadline,
) -> Result<Result<(), ()>> {
    if line.ends_with(b"\r") {
        line.pop();
    }
    if line.is_empty() {
        return Ok(Ok(()));
    }
    let mut out = Vec::with_capacity(line.len() + usize::from(*emitted));
    if *emitted {
        out.push(b'\n');
    }
    out.extend_from_slice(line);
    line.clear();
    *emitted = true;
    Ok(deadline
        .run(sender.send_data(Bytes::from(out)))
        .await?
        .map_err(|_| ()))
}

fn checked_ftp_download_size(current: usize, read: usize, max_bytes: usize) -> Result<usize> {
    let next = current
        .checked_add(read)
        .ok_or_else(|| anyhow!("ftp response body length overflow"))?;
    if next > max_bytes {
        return Err(anyhow::Error::new(ResponseBodyTooLarge(max_bytes)));
    }
    Ok(next)
}
