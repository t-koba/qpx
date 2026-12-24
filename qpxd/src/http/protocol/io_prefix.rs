use bytes::{Buf, Bytes, BytesMut};
use std::io::IoSlice;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// An IO wrapper that "unreads" a prefix before delegating to the inner IO.
///
/// This is used when we must inspect bytes from a stream (e.g. PROXYv2 metadata, TLS ClientHello)
/// but still want downstream consumers to see the original byte stream.
pub struct PrefixedIo<I> {
    inner: I,
    prefix: Bytes,
}

impl<I> PrefixedIo<I> {
    pub fn new(inner: I, prefix: Bytes) -> Self {
        Self { inner, prefix }
    }

    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
    pub fn inner(&self) -> &I {
        &self.inner
    }

    pub fn into_inner_with_leading_prefix(self, leading: Bytes) -> (I, Bytes) {
        let remaining = self.prefix;
        if remaining.is_empty() {
            return (self.inner, leading);
        }
        if leading.is_empty() {
            return (self.inner, remaining);
        }
        let mut combined = BytesMut::with_capacity(leading.len() + remaining.len());
        combined.extend_from_slice(&leading);
        combined.extend_from_slice(&remaining);
        (self.inner, combined.freeze())
    }
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native", test))]
impl PrefixedIo<tokio::net::TcpStream> {
    /// True when the peer has already closed (FIN or RST queued) behind any
    /// buffered prefix bytes, so spending a TLS handshake on the buffered
    /// ClientHello would only waste the crypto. Buffered prefix bytes were
    /// already read from the socket; an EOF on the inner stream therefore
    /// means the peer is gone regardless of the prefix. Data ready, no
    /// data yet, and an empty prefix with data still queued all read as
    /// "not closed": the handshake proceeds untouched.
    pub async fn peer_already_closed(&self) -> bool {
        let mut buf = [0u8; 1];
        matches!(
            tokio::time::timeout(std::time::Duration::ZERO, self.inner.peek(&mut buf)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for PrefixedIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() && buf.remaining() > 0 {
            let to_copy = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..to_copy]);
            self.prefix.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn leading_prefix_is_combined_with_unread_existing_prefix() {
        let mut prefixed = PrefixedIo::new(tokio::io::empty(), Bytes::from_static(b"abcdef"));
        let mut consumed = [0; 2];
        prefixed
            .read_exact(&mut consumed)
            .await
            .expect("read prefix");

        let (_inner, prefix) = prefixed.into_inner_with_leading_prefix(Bytes::from_static(b"12"));

        assert_eq!(consumed, *b"ab");
        assert_eq!(prefix, b"12cdef"[..]);
    }

    async fn accepted_prefixed_pair(prefix: Bytes) -> (TcpStream, PrefixedIo<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let connect = TcpStream::connect(address);
        let accept = listener.accept();
        let (client, accepted) = tokio::join!(connect, accept);
        let client = client.expect("connect");
        let (server, _) = accepted.expect("accept");
        (client, PrefixedIo::new(server, prefix))
    }

    async fn eventually_closed(prefixed: &PrefixedIo<TcpStream>) -> bool {
        for _ in 0..40 {
            if prefixed.peer_already_closed().await {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        prefixed.peer_already_closed().await
    }

    #[tokio::test]
    async fn peer_closed_behind_buffered_prefix_is_detected() {
        use tokio::io::AsyncWriteExt;

        // Mirror the listener flow: the ClientHello bytes are read off the
        // socket into the prefix, then the peer half-closes behind them.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let mut client = TcpStream::connect(address).await.expect("connect");
        let (mut server, _) = listener.accept().await.expect("accept");
        client.write_all(b"hello").await.expect("send");
        let mut peeked = [0u8; 5];
        server.read_exact(&mut peeked).await.expect("peek read");
        client.shutdown().await.expect("half-close");
        let prefixed = PrefixedIo::new(server, Bytes::copy_from_slice(&peeked));

        assert!(eventually_closed(&prefixed).await);
    }

    #[tokio::test]
    async fn peer_closed_without_data_is_detected() {
        use tokio::io::AsyncWriteExt;

        let (mut client, prefixed) = accepted_prefixed_pair(Bytes::new()).await;
        client.shutdown().await.expect("half-close");

        assert!(eventually_closed(&prefixed).await);
    }

    #[tokio::test]
    async fn open_peer_is_not_reported_closed() {
        use tokio::io::AsyncWriteExt;

        // Data queued behind the prefix, peer still open.
        let (mut client, prefixed) = accepted_prefixed_pair(Bytes::from_static(b"hello")).await;
        client.write_all(b"hello").await.expect("send");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!prefixed.peer_already_closed().await);

        // No data yet, peer still open.
        let (_idle_client, idle_prefixed) = accepted_prefixed_pair(Bytes::new()).await;
        assert!(!idle_prefixed.peer_already_closed().await);
    }

    #[tokio::test]
    async fn vectored_write_capability_is_forwarded_from_real_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let connect = TcpStream::connect(address);
        let accept = listener.accept();
        let (client, accepted) = tokio::join!(connect, accept);
        let client = client.expect("connect");
        let (_server, _) = accepted.expect("accept");
        let expected = client.is_write_vectored();

        let prefixed = PrefixedIo::new(client, Bytes::new());

        assert_eq!(prefixed.is_write_vectored(), expected);
    }
}
