use super::RequestBodyTooLarge;
use super::control::{FtpDeadline, open_transfer_once_active, open_transfer_once_passive};
use super::transfer::FtpDataTransfer;
use anyhow::{Result, anyhow};
use qpx_http::body::Body;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;

pub(super) async fn open_get_file_with_mode_fallback(
    addrs: &[SocketAddr],
    user: &str,
    pass: &str,
    path: &str,
    deadline: FtpDeadline,
) -> Result<FtpDataTransfer> {
    match open_transfer_once_passive(
        addrs,
        user,
        pass,
        format!("RETR {path}"),
        "RETR",
        "RETR finalize",
        deadline,
    )
    .await
    {
        Ok(data) => Ok(data),
        Err(passive_err) => open_transfer_once_active(
            addrs,
            user,
            pass,
            format!("RETR {path}"),
            "RETR",
            "RETR finalize",
            deadline,
        )
        .await
        .map_err(|active_err| {
            anyhow!(
                "FTP GET failed in passive and active mode: passive={}, active={}",
                passive_err,
                active_err
            )
        }),
    }
}

pub(super) async fn put_file_with_mode_fallback(
    addrs: &[SocketAddr],
    user: &str,
    pass: &str,
    path: &str,
    body: Body,
    max_body_bytes: usize,
    deadline: FtpDeadline,
) -> Result<()> {
    let transfer = match open_transfer_once_passive(
        addrs,
        user,
        pass,
        format!("STOR {path}"),
        "STOR",
        "STOR finalize",
        deadline,
    )
    .await
    {
        Ok(transfer) => transfer,
        Err(passive_err) => open_transfer_once_active(
            addrs,
            user,
            pass,
            format!("STOR {path}"),
            "STOR",
            "STOR finalize",
            deadline,
        )
        .await
        .map_err(|active_err| {
            anyhow!(
                "FTP PUT failed in passive and active mode: passive={}, active={}",
                passive_err,
                active_err
            )
        })?,
    };
    write_ftp_upload_body(transfer, body, max_body_bytes).await
}

async fn write_ftp_upload_body(
    transfer: FtpDataTransfer,
    body: Body,
    max_body_bytes: usize,
) -> Result<()> {
    let FtpDataTransfer {
        mut client,
        mut data,
        finalize_context,
    } = transfer;
    stream_ftp_upload_to_data(body, &mut data, max_body_bytes, client.deadline).await?;
    drop(data);
    client.expect_reply(&[226, 250], finalize_context).await?;
    Ok(())
}

pub(super) async fn stream_ftp_upload_to_data(
    mut body: Body,
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    max_bytes: usize,
    deadline: FtpDeadline,
) -> Result<()> {
    let mut seen = 0usize;
    while let Some(frame) = deadline.run(body.data()).await? {
        let chunk = frame?;
        seen = seen
            .checked_add(chunk.len())
            .filter(|n| *n <= max_bytes)
            .ok_or(RequestBodyTooLarge(max_bytes))?;
        deadline.run(writer.write_all(&chunk)).await??;
    }
    deadline.run(writer.shutdown()).await??;
    Ok(())
}
