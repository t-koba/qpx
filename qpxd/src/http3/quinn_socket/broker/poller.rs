use super::super::frame::InjectedPacket;
use super::BrokerFrame;
use quinn::UdpPoller;
use std::io::IoSliceMut;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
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

pub(super) fn poll_injected_packets(
    receiver: &Mutex<mpsc::Receiver<InjectedPacket>>,
    cx: &mut TaskContext<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn::udp::RecvMeta],
) -> Poll<std::io::Result<usize>> {
    let mut rx = receiver
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut count = 0usize;
    loop {
        if count >= bufs.len() || count >= meta.len() {
            break;
        }
        let packet = if count == 0 {
            match Pin::new(&mut *rx).poll_recv(cx) {
                Poll::Ready(Some(packet)) => Some(packet),
                Poll::Ready(None) => return Poll::Ready(Ok(0)),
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

    #[test]
    fn one_slot_batches_skip_oversized_datagrams_without_truncation() {
        let (tx, rx) = mpsc::channel(4);
        tx.try_send(InjectedPacket {
            payload: bytes::Bytes::from_static(b"too large"),
            ..packet(0)
        })
        .unwrap();
        for value in 1..=3 {
            tx.try_send(packet(value)).unwrap();
        }
        let receiver = Mutex::new(rx);
        let mut cx = TaskContext::from_waker(Waker::noop());

        for expected in 1..=3 {
            let mut payload = [0u8; 1];
            let mut bufs = [IoSliceMut::new(&mut payload)];
            let mut meta = [quinn::udp::RecvMeta::default()];
            assert!(matches!(
                poll_injected_packets(&receiver, &mut cx, &mut bufs, &mut meta),
                Poll::Ready(Ok(1))
            ));
            assert_eq!(payload, [expected]);
            assert_eq!(meta[0].len, 1);
        }
        assert_eq!(receiver.lock().unwrap().len(), 0);
    }

    #[test]
    fn zero_capacity_does_not_consume_queued_datagram() {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(packet(42)).unwrap();
        let receiver = Mutex::new(rx);
        let mut cx = TaskContext::from_waker(Waker::noop());

        for (buf_count, meta_count) in [(0, 0), (0, 1), (1, 0)] {
            let mut payload = [0u8; 1];
            let mut bufs = [IoSliceMut::new(&mut payload)];
            let mut meta = [quinn::udp::RecvMeta::default()];
            assert!(matches!(
                poll_injected_packets(
                    &receiver,
                    &mut cx,
                    &mut bufs[..buf_count],
                    &mut meta[..meta_count],
                ),
                Poll::Ready(Ok(0))
            ));
            assert_eq!(receiver.lock().unwrap().len(), 1);
        }

        let mut payload = [0u8; 1];
        let mut bufs = [IoSliceMut::new(&mut payload)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        assert!(matches!(
            poll_injected_packets(&receiver, &mut cx, &mut bufs, &mut meta),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(payload, [42]);
        assert_eq!(meta[0].len, 1);
        assert_eq!(receiver.lock().unwrap().len(), 0);
    }
}
