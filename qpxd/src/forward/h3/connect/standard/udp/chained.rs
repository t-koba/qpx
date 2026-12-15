use super::super::super::apply_connect_udp_bandwidth_controls;
use crate::http3::datagram::H3StreamDatagrams;
use crate::http3::h3_buf_to_bytes;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use qpx_core::config::ConnectUdpConfig;
use tokio::time::{Duration, timeout};

use crate::http3::capsule::encode_datagram_capsule_header;

pub(super) async fn relay_h3_connect_udp_stream_chained(
    downstream: ::h3::server::RequestStream<crate::http3::quinn_adapter::BidiStream<Bytes>, Bytes>,
    mut downstream_datagrams: Option<H3StreamDatagrams>,
    upstream: ::h3::client::RequestStream<crate::http3::quinn_adapter::BidiStream<Bytes>, Bytes>,
    mut upstream_datagrams: Option<H3StreamDatagrams>,
    connect_udp_cfg: ConnectUdpConfig,
    rate_limit_ctx: RateLimitContext,
    request_limits: AppliedRateLimits,
) -> Result<()> {
    let (mut downstream_send, mut downstream_recv) = downstream.split();
    let (mut upstream_send, mut upstream_recv) = upstream.split();

    let idle_timeout = crate::runtime::clamped_seconds_duration(connect_udp_cfg.idle_timeout_secs);
    let idle_deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_deadline);
    let mut downstream_eof = false;
    let mut upstream_eof = false;
    let mut upstream_send_finished = false;
    let mut downstream_send_finished = false;

    loop {
        if downstream_eof && upstream_eof {
            break;
        }
        tokio::select! {
            _ = &mut idle_deadline => {
                break;
            }
            recv = downstream_recv.recv_data(), if !downstream_eof => {
                match recv? {
                    Some(chunk) => {
                        let bytes = h3_buf_to_bytes(chunk);
                        apply_connect_udp_bandwidth_controls(
                            &rate_limit_ctx,
                            &request_limits,
                            bytes.len(),
                        )
                        .await?;
                        timeout(idle_timeout, upstream_send.send_data(bytes))
                            .await
                            .map_err(|_| anyhow!("CONNECT-UDP upstream DATA send timed out"))??;
                        reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
                    }
                    None => {
                        downstream_eof = true;
                        if !upstream_send_finished {
                            let _ = timeout(idle_timeout, upstream_send.finish()).await;
                            upstream_send_finished = true;
                        }
                    }
                }
            }
            recv = upstream_recv.recv_data(), if !upstream_eof => {
                match recv? {
                    Some(chunk) => {
                        let bytes = h3_buf_to_bytes(chunk);
                        apply_connect_udp_bandwidth_controls(
                            &rate_limit_ctx,
                            &request_limits,
                            bytes.len(),
                        )
                        .await?;
                        timeout(idle_timeout, downstream_send.send_data(bytes))
                            .await
                            .map_err(|_| anyhow!("CONNECT-UDP downstream DATA send timed out"))??;
                        reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
                    }
                    None => {
                        upstream_eof = true;
                        if !downstream_send_finished {
                            let _ = timeout(idle_timeout, downstream_send.finish()).await;
                            downstream_send_finished = true;
                        }
                    }
                }
            }
            down_payload = recv_datagram(&mut downstream_datagrams) => {
                let Some(payload) = down_payload else {
                    downstream_datagrams = None;
                    continue;
                };
                // The downstream FIN finished our upstream send half; RFC 9297
                // 2.1 closes DATAGRAMs in that direction too. Drop them before
                // accounting or renewing the idle deadline.
                if upstream_send_finished {
                    continue;
                }
                let fallback = payload.clone();
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    fallback.len(),
                )
                .await?;
                let mut sent = false;
                // RFC 9297 2.1: a DATAGRAM cannot be sent on a finished
                // send half; drop it instead of writing a capsule fallback.
                if !upstream_send_finished
                    && let Some(datagrams) = upstream_datagrams.as_mut()
                    && datagrams.sender.send_datagram(payload).is_ok() {
                        sent = true;
                    }
                if !sent {
                    let header = encode_datagram_capsule_header(fallback.len())?;
                    timeout(idle_timeout, upstream_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP upstream capsule send timed out"))??;
                    timeout(idle_timeout, upstream_send.send_data(fallback))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP upstream capsule payload send timed out"))??;
                }
                reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
            }
            up_payload = recv_datagram(&mut upstream_datagrams) => {
                let Some(payload) = up_payload else {
                    upstream_datagrams = None;
                    continue;
                };
                // The upstream FIN finished our downstream send half; RFC 9297
                // 2.1 closes DATAGRAMs in that direction too. Drop them before
                // accounting or renewing the idle deadline.
                if downstream_send_finished {
                    continue;
                }
                let fallback = payload.clone();
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    fallback.len(),
                )
                .await?;
                let mut sent = false;
                if !downstream_send_finished
                    && let Some(datagrams) = downstream_datagrams.as_mut()
                    && datagrams.sender.send_datagram(payload).is_ok() {
                        sent = true;
                    }
                if !sent {
                    let header = encode_datagram_capsule_header(fallback.len())?;
                    timeout(idle_timeout, downstream_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP downstream capsule send timed out"))??;
                    timeout(idle_timeout, downstream_send.send_data(fallback))
                        .await
                        .map_err(|_| anyhow!("CONNECT-UDP downstream capsule payload send timed out"))??;
                }
                reset_idle_deadline(idle_deadline.as_mut(), idle_timeout);
            }
        }
    }

    if !upstream_send_finished {
        let _ = timeout(idle_timeout, upstream_send.finish()).await;
    }
    if !downstream_send_finished {
        let _ = timeout(idle_timeout, downstream_send.finish()).await;
    }
    Ok(())
}

async fn recv_datagram(datagrams: &mut Option<H3StreamDatagrams>) -> Option<Bytes> {
    if let Some(datagrams) = datagrams.as_mut() {
        datagrams.receiver.recv().await
    } else {
        std::future::pending::<Option<Bytes>>().await
    }
}

fn reset_idle_deadline(deadline: std::pin::Pin<&mut tokio::time::Sleep>, idle_timeout: Duration) {
    deadline.reset(crate::runtime::tokio_deadline_after(idle_timeout));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http3::capsule::encode_datagram_capsule_context_header;
    use crate::http3::datagram::{H3DatagramDispatch, H3DatagramSender, H3StreamDatagrams};
    use crate::http3::server::H3ServerRequestStream;
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;

    type ClientStream =
        ::h3::client::RequestStream<crate::http3::quinn_adapter::BidiStream<Bytes>, Bytes>;

    const WAIT: Duration = Duration::from_secs(5);

    // Charge even a single byte of closed-direction DATAGRAM payload would
    // exceed this quota, so accounting on that direction would fail the relay.
    fn bounded_udp_byte_quota_limits() -> AppliedRateLimits {
        use crate::rate_limit::{CompiledRateLimitPlan, RateLimitSet, TransportScope};

        let config = serde_yaml::from_str(
            "enabled: true\napply_to: [udp]\nkey: global\ntraffic: { quota_bytes: { interval_secs: 60, amount: 1 } }",
        )
        .unwrap();
        CompiledRateLimitPlan::from_sets(
            RateLimitSet::from_config(Some(&config), None),
            RateLimitSet::default(),
        )
        .collect(TransportScope::Udp)
    }

    type SendRequest = ::h3::client::SendRequest<crate::http3::quinn_adapter::OpenStreams, Bytes>;

    struct StreamPair {
        // Dropping the last h3 client sender closes the connection.
        _sender: SendRequest,
        client: ClientStream,
        server: H3ServerRequestStream,
        client_datagrams: Option<H3DatagramSender>,
        client_datagram_stream: Option<H3StreamDatagrams>,
        server_datagrams: Option<H3StreamDatagrams>,
        tasks: Vec<JoinHandle<()>>,
    }

    async fn loopback() -> Result<(quinn::Connection, quinn::Connection)> {
        use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
        use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let der = cert.cert.der().clone();
        let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
        let mut server_tls =
            quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
                .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        cert.signing_key.serialize_der(),
                    )),
                )?;
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls)?)),
            "127.0.0.1:0".parse()?,
        )?;
        let addr = endpoint.local_addr()?;
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(der)?;
        let mut client_tls = quinn::rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client_tls)?,
        )));
        tokio::try_join!(
            async {
                Ok::<_, anyhow::Error>(
                    endpoint
                        .accept()
                        .await
                        .ok_or_else(|| anyhow!("missing incoming connection"))?
                        .await?,
                )
            },
            async { Ok::<_, anyhow::Error>(client.connect(addr, "localhost")?.await?) },
        )
    }

    async fn stream_pair(datagrams: bool) -> Result<StreamPair> {
        use h3_datagram::datagram_handler::HandleDatagramsExt as _;

        let (server_conn, client_conn) = loopback().await?;
        let (stream_tx, mut stream_rx) = mpsc::channel(1);
        let (datagram_tx, mut datagram_rx) = mpsc::channel(1);
        let server_task = tokio::spawn(async move {
            let mut builder = ::h3::server::builder();
            builder
                .enable_extended_connect(true)
                .enable_datagram(datagrams);
            let mut h3 = builder
                .build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(server_conn))
                .await
                .unwrap();
            let dispatch = if datagrams {
                let dispatch = Arc::new(H3DatagramDispatch::new(8));
                let reader = h3.get_datagram_reader();
                let runner = dispatch.clone();
                let reader_task = tokio::spawn(async move { runner.run(reader).await });
                Some((dispatch, reader_task))
            } else {
                None
            };
            let resolver = h3.accept().await.unwrap().unwrap();
            let (_, mut stream) = resolver.resolve_request().await.unwrap();
            stream
                .send_response(
                    http::Response::builder()
                        .status(200)
                        .header("capsule-protocol", "?1")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            let stream_datagrams = match dispatch.as_ref() {
                Some((dispatch, _)) => Some(
                    dispatch
                        .register_stream(stream.id(), h3.get_datagram_sender(stream.id()))
                        .await,
                ),
                None => None,
            };
            stream_tx.send(stream).await.unwrap();
            datagram_tx.send(stream_datagrams).await.unwrap();
            let _ = h3.accept().await;
        });

        let mut builder = ::h3::client::builder();
        builder
            .enable_extended_connect(true)
            .enable_datagram(datagrams);
        let (mut h3, mut sender) = builder
            .build::<_, _, Bytes>(crate::http3::quinn_adapter::Connection::new(client_conn))
            .await?;
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://localhost/.well-known/masque/udp/127.0.0.1/443/")
            .body(())?;
        request
            .extensions_mut()
            .insert(::h3::ext::Protocol::CONNECT_UDP);
        let mut client = sender.send_request(request).await?;
        let client_datagrams = datagrams.then(|| h3.get_datagram_sender(client.id()));
        let (client_datagram_stream, client_reader_task) = if datagrams {
            let dispatch = Arc::new(H3DatagramDispatch::new(8));
            let reader = h3.get_datagram_reader();
            let runner = dispatch.clone();
            let stream = dispatch
                .register_stream(client.id(), h3.get_datagram_sender(client.id()))
                .await;
            let task = tokio::spawn(async move { runner.run(reader).await });
            (Some(stream), Some(task))
        } else {
            (None, None)
        };
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3.poll_close(cx)).await;
        });
        assert_eq!(
            timeout(WAIT, client.recv_response()).await??.status(),
            http::StatusCode::OK
        );
        let server = timeout(WAIT, stream_rx.recv()).await?.unwrap();
        let server_datagrams = timeout(WAIT, datagram_rx.recv()).await?.unwrap();
        Ok(StreamPair {
            _sender: sender,
            client,
            server,
            client_datagrams,
            client_datagram_stream,
            server_datagrams,
            tasks: vec![server_task, driver]
                .into_iter()
                .chain(client_reader_task)
                .collect(),
        })
    }

    fn udp_config() -> ConnectUdpConfig {
        ConnectUdpConfig {
            enabled: true,
            idle_timeout_secs: 1,
            max_capsule_buffer_bytes: 1024,
            uri_template: None,
            allowed_destination_cidrs: Vec::new(),
        }
    }

    macro_rules! assert_eof {
        ($stream:expr) => {
            assert!(
                timeout(WAIT, $stream.recv_data()).await??.is_none(),
                "expected the opposite send half to finish"
            )
        };
    }

    macro_rules! assert_data {
        ($stream:expr, $expected:expr) => {{
            let mut received = Vec::new();
            while received.len() < $expected.len() {
                let chunk = timeout(WAIT, $stream.recv_data())
                    .await??
                    .ok_or_else(|| anyhow!("FIN before the forwarded DATA"))?;
                received.extend_from_slice(&h3_buf_to_bytes(chunk));
            }
            assert_eq!(received, $expected);
        }};
    }

    // A clean FIN on one receive half must not tear down the other direction.
    #[tokio::test]
    async fn connect_udp_chained_post_fin_data_both_directions() -> Result<()> {
        for from_upstream in [false, true] {
            let mut downstream = stream_pair(false).await?;
            let mut upstream = stream_pair(false).await?;
            let tasks = downstream
                .tasks
                .drain(..)
                .chain(upstream.tasks.drain(..))
                .collect::<Vec<_>>();
            let relay = tokio::spawn(relay_h3_connect_udp_stream_chained(
                downstream.server,
                downstream.server_datagrams.take(),
                upstream.client,
                None,
                udp_config(),
                RateLimitContext::default(),
                AppliedRateLimits::default(),
            ));

            if from_upstream {
                upstream.server.finish().await?;
                assert_eof!(downstream.client);
                downstream
                    .client
                    .send_data(Bytes::from_static(b"after-fin"))
                    .await?;
                assert_data!(upstream.server, b"after-fin");
                downstream.client.finish().await?;
            } else {
                downstream.client.finish().await?;
                assert_eof!(upstream.server);
                upstream
                    .server
                    .send_data(Bytes::from_static(b"after-fin"))
                    .await?;
                assert_data!(downstream.client, b"after-fin");
                upstream.server.finish().await?;
            }
            timeout(WAIT, relay).await???;
            assert_eof!(downstream.client);
            assert_eof!(upstream.server);
            for task in tasks {
                task.abort();
            }
        }
        Ok(())
    }

    // A DATAGRAM received after a clean FIN is dropped: the opposite stream
    // send half has already finished, so RFC 9297 2.1 forbids forwarding it as
    // either a DATAGRAM or a capsule, while the other direction stays live.
    #[tokio::test]
    async fn connect_udp_chained_post_fin_datagrams_are_dropped() -> Result<()> {
        let mut downstream = stream_pair(true).await?;
        let mut upstream = stream_pair(true).await?;
        let tasks = downstream
            .tasks
            .drain(..)
            .chain(upstream.tasks.drain(..))
            .collect::<Vec<_>>();
        let relay = tokio::spawn(relay_h3_connect_udp_stream_chained(
            downstream.server,
            downstream.server_datagrams.take(),
            upstream.client,
            upstream.client_datagram_stream.take(),
            udp_config(),
            RateLimitContext::default(),
            AppliedRateLimits::default(),
        ));

        // Positive control: the wiring forwards DATAGRAMs while both send
        // halves are open, before the downstream FIN closes one direction.
        downstream
            .client_datagrams
            .as_mut()
            .unwrap()
            .send_datagram(Bytes::from_static(&[0, b'x']))?;
        let control = timeout(
            WAIT,
            upstream.server_datagrams.as_mut().unwrap().receiver.recv(),
        )
        .await?
        .expect("open-direction DATAGRAM must be forwarded");
        assert_eq!(&control[..], &[0, b'x']);

        downstream.client.finish().await?;
        assert_eof!(upstream.server);
        downstream
            .client_datagrams
            .as_mut()
            .unwrap()
            .send_datagram(Bytes::from_static(&[0, b'y']))?;
        assert!(
            timeout(
                Duration::from_millis(200),
                upstream.server_datagrams.as_mut().unwrap().receiver.recv()
            )
            .await
            .is_err(),
            "post-FIN DATAGRAM must not be forwarded"
        );
        upstream
            .server
            .send_data(Bytes::from_static(b"still-live"))
            .await?;
        assert_data!(downstream.client, b"still-live");
        upstream.server.finish().await?;
        timeout(WAIT, relay).await???;
        for task in tasks {
            task.abort();
        }
        Ok(())
    }

    // After the client FIN its H3 DATAGRAM receive side is closed: a
    // subsequent client DATAGRAM is dropped, while UDP responses still reach
    // the live response half.
    #[tokio::test]
    async fn connect_udp_local_post_fin_datagrams_are_dropped() -> Result<()> {
        let mut pair = stream_pair(true).await?;
        let _tasks = std::mem::take(&mut pair.tasks);
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        relay.connect(target.local_addr()?).await?;
        let (fin_tx, fin_rx) = tokio::sync::oneshot::channel();
        let relay_task = tokio::spawn(super::super::relay_h3_connect_udp_stream_inner(
            pair.server,
            relay,
            udp_config(),
            pair.server_datagrams.take(),
            RateLimitContext::default(),
            AppliedRateLimits::default(),
            Some(fin_tx),
        ));
        let mut capsule = encode_datagram_capsule_context_header(1)?.to_vec();
        capsule.extend_from_slice(&[42]);
        pair.client.send_data(Bytes::from(capsule)).await?;
        let mut packet = [0; 16];
        let (n, peer) = timeout(WAIT, target.recv_from(&mut packet)).await??;
        assert_eq!(&packet[..n], &[42]);
        pair.client.finish().await?;
        timeout(WAIT, fin_rx).await??;
        pair.client_datagrams
            .as_mut()
            .unwrap()
            .send_datagram(Bytes::from_static(&[0, b'x']))?;
        assert!(
            timeout(Duration::from_millis(200), target.recv_from(&mut packet))
                .await
                .is_err(),
            "post-FIN client DATAGRAM must not reach the UDP target"
        );
        target.send_to(b"post-fin", peer).await?;
        let response = timeout(
            WAIT,
            pair.client_datagram_stream
                .as_mut()
                .unwrap()
                .receiver
                .recv(),
        )
        .await?
        .expect("post-FIN UDP response");
        assert_eq!(&response[..], b"\x00post-fin");
        relay_task.abort();
        Ok(())
    }

    // The client FIN closes only its send direction; UDP replies arriving
    // afterwards must still reach the response half as capsule DATA.
    #[tokio::test]
    async fn connect_udp_local_post_fin_response_is_delivered() -> Result<()> {
        let mut pair = stream_pair(false).await?;
        let _tasks = std::mem::take(&mut pair.tasks);
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        relay.connect(target.local_addr()?).await?;
        let relay_task = tokio::spawn(super::super::relay_h3_connect_udp_stream(
            pair.server,
            relay,
            udp_config(),
            None,
            RateLimitContext::default(),
            AppliedRateLimits::default(),
        ));
        let mut capsule = encode_datagram_capsule_context_header(1)?.to_vec();
        capsule.extend_from_slice(&[42]);
        pair.client.send_data(Bytes::from(capsule)).await?;
        let mut packet = [0; 16];
        let (n, peer) = timeout(WAIT, target.recv_from(&mut packet)).await??;
        assert_eq!(&packet[..n], &[42]);
        pair.client.finish().await?;
        target.send_to(b"post-fin", peer).await?;
        let header = encode_datagram_capsule_context_header(8)?;
        let mut expected = header.to_vec();
        expected.extend_from_slice(b"post-fin");
        assert_data!(pair.client, expected);
        relay_task.abort();
        Ok(())
    }

    // A DATAGRAM on the finished send half must be dropped before bandwidth
    // accounting: its 2-byte payload does not fit a 1-byte UDP quota.
    #[tokio::test]
    async fn connect_udp_chained_closed_direction_datagrams_do_not_consume_quota() -> Result<()> {
        let mut downstream = stream_pair(true).await?;
        let mut upstream = stream_pair(true).await?;
        let tasks = downstream
            .tasks
            .drain(..)
            .chain(upstream.tasks.drain(..))
            .collect::<Vec<_>>();
        let relay = tokio::spawn(relay_h3_connect_udp_stream_chained(
            downstream.server,
            downstream.server_datagrams.take(),
            upstream.client,
            upstream.client_datagram_stream.take(),
            udp_config(),
            RateLimitContext::default(),
            bounded_udp_byte_quota_limits(),
        ));

        downstream.client.finish().await?;
        assert_eof!(upstream.server);
        let sender = downstream.client_datagrams.as_mut().unwrap();
        for _ in 0..10 {
            sender.send_datagram(Bytes::from_static(&[0, b'x']))?;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            timeout(WAIT, relay).await??.is_ok(),
            "closed-direction DATAGRAMs must not consume the UDP byte quota"
        );
        for task in tasks {
            task.abort();
        }
        Ok(())
    }

    // A DATAGRAM on the finished send half must not renew the idle deadline;
    // a steady stream of them must not keep the relay alive past idle timeout.
    #[tokio::test]
    async fn connect_udp_chained_closed_direction_datagrams_do_not_renew_idle() -> Result<()> {
        let mut downstream = stream_pair(true).await?;
        let mut upstream = stream_pair(true).await?;
        let tasks = downstream
            .tasks
            .drain(..)
            .chain(upstream.tasks.drain(..))
            .collect::<Vec<_>>();
        let relay = tokio::spawn(relay_h3_connect_udp_stream_chained(
            downstream.server,
            downstream.server_datagrams.take(),
            upstream.client,
            upstream.client_datagram_stream.take(),
            udp_config(),
            RateLimitContext::default(),
            AppliedRateLimits::default(),
        ));

        downstream.client.finish().await?;
        assert_eof!(upstream.server);
        let mut sender = downstream.client_datagrams.take().unwrap();
        let sender_task = tokio::spawn(async move {
            loop {
                let _ = sender.send_datagram(Bytes::from_static(&[0, b'x']));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });

        assert!(
            timeout(Duration::from_millis(2200), relay).await??.is_ok(),
            "closed-direction DATAGRAMs must not renew the idle deadline"
        );
        sender_task.abort();
        for task in tasks {
            task.abort();
        }
        Ok(())
    }
}
