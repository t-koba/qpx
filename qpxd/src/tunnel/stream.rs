use async_trait::async_trait;
use bytes::Bytes;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const TUNNEL_CHUNK_BYTES: usize = 16 * 1024;

// async-trait emits `#[must_use]` on the boxed future, which is already `#[must_use]`;
// newer clippy reports it as `double_must_use`.
#[allow(clippy::double_must_use)]
#[async_trait]
pub(crate) trait TunnelHalf: Send {
    async fn recv(&mut self) -> io::Result<Option<Bytes>>;
}

// async-trait emits `#[must_use]` on the boxed future, which is already `#[must_use]`;
// newer clippy reports it as `double_must_use`.
#[allow(clippy::double_must_use)]
#[async_trait]
pub(crate) trait TunnelHalfWrite: Send {
    async fn send(&mut self, data: Bytes) -> io::Result<()>;
    async fn shutdown(&mut self) -> io::Result<()>;
}

#[async_trait]
impl<T> TunnelHalf for tokio::io::ReadHalf<T>
where
    T: AsyncRead + Unpin + Send,
{
    async fn recv(&mut self) -> io::Result<Option<Bytes>> {
        let mut buf = vec![0u8; TUNNEL_CHUNK_BYTES];
        let n = self.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some(Bytes::from(buf)))
    }
}

#[async_trait]
impl<T> TunnelHalfWrite for tokio::io::WriteHalf<T>
where
    T: AsyncWrite + Unpin + Send,
{
    async fn send(&mut self, data: Bytes) -> io::Result<()> {
        self.write_all(data.as_ref()).await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        AsyncWriteExt::shutdown(self).await
    }
}

#[cfg(feature = "http3")]
#[async_trait]
impl TunnelHalf for qpx_h3::RequestRecvStream {
    async fn recv(&mut self) -> io::Result<Option<Bytes>> {
        qpx_result(self.recv_data().await)
    }
}

#[cfg(feature = "http3")]
#[async_trait]
impl TunnelHalfWrite for qpx_h3::RequestSendStream {
    async fn send(&mut self, data: Bytes) -> io::Result<()> {
        qpx_result(self.send_data(data).await)
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        qpx_result(self.finish().await)
    }
}

#[cfg(feature = "http3")]
fn qpx_result<T>(result: qpx_h3::H3Result<T>) -> io::Result<T> {
    result.map_err(io_other)
}

#[cfg(feature = "http3")]
fn io_other(err: impl std::fmt::Display) -> io::Error {
    io::Error::other(err.to_string())
}
