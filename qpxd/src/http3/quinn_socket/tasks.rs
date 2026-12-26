mod io;

use super::broker::enqueue_injected_packet;
use super::frame::{BrokerFrame, InjectedPacket};
use super::routing::SharedRouteState;
use io::{read_frame, write_frame_no_flush};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

pub(super) async fn broker_writer_loop<S>(
    mut write_half: WriteHalf<S>,
    mut frames: mpsc::Receiver<BrokerFrame>,
    space: Option<&tokio::sync::Notify>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(frame) = frames.recv().await {
        let mut next = frame;
        loop {
            if let Some(space) = space
                && frames.capacity() == 1
            {
                space.notify_waiters();
            }
            if write_frame_no_flush(&mut write_half, &next).await.is_err() {
                return;
            }
            let Ok(frame) = frames.try_recv() else {
                break;
            };
            next = frame;
        }
        if write_half.flush().await.is_err() {
            break;
        }
    }
}

pub(super) async fn local_remote_reader_loop<S>(
    route: Arc<SharedRouteState>,
    io: Arc<tokio::net::UdpSocket>,
    inner: Arc<quinn::udp::UdpSocketState>,
    mut read_half: ReadHalf<S>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let frame = match read_frame(&mut read_half).await {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(_) => break,
        };
        match frame {
            BrokerFrame::OutboundTransmit(transmit) => {
                for packet in transmit.datagrams() {
                    if route.outbound_update_needed(transmit.destination, packet) {
                        route.observe_outbound(transmit.destination, packet);
                    }
                }
                let _ = io
                    .async_io(tokio::io::Interest::WRITABLE, || {
                        inner.send((&*io).into(), &transmit.borrowed())
                    })
                    .await;
            }
            BrokerFrame::InboundDatagram(_) => {}
        }
    }
}

pub(super) async fn remote_broker_reader_loop<S>(
    tx: &mpsc::Sender<InjectedPacket>,
    mut read_half: ReadHalf<S>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match read_frame(&mut read_half).await {
            Ok(Some(BrokerFrame::InboundDatagram(packet))) => {
                enqueue_injected_packet(tx, packet, "broker_stream");
            }
            Ok(Some(BrokerFrame::OutboundTransmit(_))) => {}
            Ok(None) | Err(_) => {
                break;
            }
        }
    }
}
