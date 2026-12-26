use super::super::frame::InjectedPacket;
use super::BrokerFrame;
use quinn::UdpPoller;
use std::io::IoSliceMut;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::ReusableBoxFuture;

#[derive(Debug)]
pub(super) struct Outbound {
    pub(super) writer: mpsc::Sender<BrokerFrame>,
    pub(super) space: tokio::sync::Notify,
}

#[derive(Debug)]
pub(super) struct SocketPoller {
    io: Arc<UdpSocket>,
    outbound: Option<Arc<Outbound>>,
    ready: ReusableBoxFuture<'static, std::io::Result<()>>,
}

impl SocketPoller {
    pub(super) fn new(io: Arc<UdpSocket>, outbound: Option<Arc<Outbound>>) -> Self {
        let ready = ReusableBoxFuture::new(writable(io.clone(), outbound.clone()));
        Self {
            io,
            outbound,
            ready,
        }
    }
}

async fn writable(io: Arc<UdpSocket>, outbound: Option<Arc<Outbound>>) -> std::io::Result<()> {
    if let Some(queue) = outbound {
        // Register before checking capacity. Readiness must not reserve a slot:
        // Quinn retries on the shared socket, not on this connection's poller.
        let space = queue.space.notified();
        if !queue.writer.is_closed() {
            if queue.writer.capacity() != 0 {
                return Ok(());
            }
            tokio::select! {
                _ = space => return Ok(()),
                _ = queue.writer.closed() => {},
            }
        }
    }
    // Unlike poll_send_ready, writable retains a waker for each connection.
    io.writable().await
}

impl UdpPoller for SocketPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = this.ready.poll(cx);
        if result.is_ready() {
            this.ready
                .set(writable(this.io.clone(), this.outbound.clone()));
        }
        result
    }
}

#[derive(Debug)]
pub(super) struct Ingress {
    rx: mpsc::Receiver<InjectedPacket>,
    task: Option<tokio::task::JoinHandle<std::io::Error>>,
}

impl Drop for Ingress {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Ingress {
    pub(super) fn new(
        rx: mpsc::Receiver<InjectedPacket>,
        task: tokio::task::JoinHandle<std::io::Error>,
    ) -> Self {
        Self {
            rx,
            task: Some(task),
        }
    }

    pub(super) fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let rx = &mut self.rx;
        let mut count = 0usize;
        loop {
            if count >= bufs.len() || count >= meta.len() {
                break;
            }
            let packet = if count == 0 {
                match Pin::new(&mut *rx).poll_recv(cx) {
                    Poll::Ready(Some(packet)) => Some(packet),
                    // Only the receive task owns a sender. Drain queued packets
                    // before reporting its terminal error, even after saturation.
                    Poll::Ready(None) => {
                        let Some(task) = &mut self.task else {
                            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                        };
                        let result = std::task::ready!(Pin::new(task).poll(cx));
                        self.task = None;
                        return Poll::Ready(Err(result.unwrap_or_else(std::io::Error::other)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                rx.try_recv().ok()
            };
            let Some(packet) = packet else {
                break;
            };
            let dst = &mut bufs[count];
            let len = packet.payload.len();
            if len > dst.len() {
                super::record_broker_drop("endpoint", "datagram_too_large");
                if count != 0 {
                    break;
                }
                continue;
            }
            dst[..len].copy_from_slice(&packet.payload);
            meta[count] = quinn::udp::RecvMeta {
                addr: packet.addr,
                len,
                stride: len,
                ecn: packet.ecn,
                dst_ip: packet.dst_ip,
            };
            count += 1;
        }
        Poll::Ready(Ok(count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    fn packet(value: u8) -> InjectedPacket {
        InjectedPacket {
            addr: "127.0.0.1:4433".parse().unwrap(),
            ecn: None,
            dst_ip: None,
            payload: bytes::Bytes::from(vec![value]),
        }
    }

    #[tokio::test]
    async fn full_handoff_waits_for_dequeue_then_follows_direct_mode() -> anyhow::Result<()> {
        let io = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let (writer, frames) = mpsc::channel(1);
        let queue = Arc::new(Outbound {
            writer,
            space: Default::default(),
        });
        let mut poller = Box::pin(SocketPoller::new(io, Some(queue.clone())));
        let (stream, _peer) = tokio::io::duplex(1);
        let (_, sink) = tokio::io::split(stream);
        let fill = || {
            queue
                .writer
                .try_send(BrokerFrame::InboundDatagram(packet(1)))
                .unwrap()
        };
        fill();
        assert!(
            poller
                .as_mut()
                .poll_writable(&mut TaskContext::from_waker(Waker::noop()))
                .is_pending()
        );
        let task_queue = queue.clone();
        let task = tokio::spawn(async move {
            super::super::broker_writer_loop(sink, frames, Some(&task_queue.space)).await;
        });
        let timeout = std::time::Duration::from_secs(3);
        tokio::time::timeout(
            timeout,
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await??;
        // The peer isn't reading: the writer is blocked on the first frame.
        fill();
        assert!(
            poller
                .as_mut()
                .poll_writable(&mut TaskContext::from_waker(Waker::noop()))
                .is_pending()
        );
        task.abort();
        tokio::time::timeout(
            timeout,
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await??;
        assert!(queue.writer.is_closed());
        Ok(())
    }

    #[tokio::test]
    async fn ingress_drains_whole_datagrams_before_reporting_receive_failure() {
        let (tx, rx) = mpsc::channel(3);
        tx.try_send(packet(1)).unwrap();
        tx.try_send(InjectedPacket {
            payload: bytes::Bytes::from_static(b"too large"),
            ..packet(0)
        })
        .unwrap();
        tx.try_send(packet(2)).unwrap();
        let task = tokio::spawn(async move {
            drop(tx);
            std::io::ErrorKind::NetworkDown.into()
        });
        let mut receiver = Ingress::new(rx, task);
        let mut payload = [0u8; 1];
        let mut meta = [quinn::udp::RecvMeta::default()];
        for (buf_count, meta_count) in [(0, 0), (0, 1), (1, 0)] {
            let mut bufs = [IoSliceMut::new(&mut payload)];
            assert!(matches!(
                receiver.poll_recv(
                    &mut TaskContext::from_waker(Waker::noop()),
                    &mut bufs[..buf_count],
                    &mut meta[..meta_count],
                ),
                Poll::Ready(Ok(0))
            ));
        }
        for expected in [1, 2] {
            let mut bufs = [IoSliceMut::new(&mut payload)];
            assert_eq!(
                std::future::poll_fn(|cx| receiver.poll_recv(cx, &mut bufs, &mut meta))
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(payload, [expected]);
            assert_eq!(meta[0].len, 1);
        }
        let mut bufs = [IoSliceMut::new(&mut payload)];
        let err = std::future::poll_fn(|cx| receiver.poll_recv(cx, &mut bufs, &mut meta))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NetworkDown);
    }
}
