use super::*;

// Charge even a single byte of closed-direction DATAGRAM payload would exceed
// this quota, so accounting on that direction would fail the relay.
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

#[tokio::test]
async fn connect_udp_path_loss_and_protocol_size_limit_are_distinct() -> Result<()> {
    let (mut client, stream, _, server) = stream_pair().await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let udp = crate::forward::h3::connect::udp_direct::open_direct_connect_udp_socket(
        "127.0.0.1",
        peer.local_addr()?.port(),
        WAIT,
        &[],
    )
    .await?
    .unwrap();
    let mut cfg = udp_config();
    cfg.max_capsule_buffer_bytes = 131_072;
    let relay = tokio::spawn(relay_qpx_connect_udp_stream(
        stream,
        udp,
        cfg,
        None,
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));
    // Context zero plus the largest legal payload, too large even for IPv4 loopback.
    let data = vec![0; 65_529];
    send_data_capsule(&mut client.request_stream, &data[..65_528]).await?;
    send_data_capsule(&mut client.request_stream, &[0, 42]).await?;
    let mut buf = [0; 2];
    let (len, _) = timeout(WAIT, peer.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..len], &[42]);
    // One byte more violates RFC 9298 and must reset the stream.
    send_data_capsule(&mut client.request_stream, &data).await?;
    assert!(timeout(WAIT, relay).await??.is_err());
    assert_completion(&mut client.request_stream, true).await?;
    server.abort();
    if let Some(task) = client.driver {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_local_response_after_client_fin_is_forwarded() -> Result<()> {
    let (mut client, stream, _, server) = stream_pair().await?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(peer.local_addr()?).await?;
    peer.connect(udp.local_addr()?).await?;
    let relay = tokio::spawn(relay_qpx_connect_udp_stream(
        stream,
        udp,
        udp_config(),
        None,
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    send_data_capsule(&mut client.request_stream, &[0, b'g', b'o']).await?;
    let mut buf = [0u8; 32];
    let read = timeout(WAIT, peer.recv(&mut buf)).await??;
    assert_eq!(&buf[..read], b"go");

    client.request_stream.finish().await?;
    peer.send(b"after-fin").await?;
    assert_forwarded_datagram(&mut client.request_stream, b"after-fin").await?;

    timeout(WAIT, relay).await???;
    assert_completion(&mut client.request_stream, false).await?;
    server.abort();
    if let Some(task) = client.driver {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_chained_datagram_after_fin_does_not_reset_other_half() -> Result<()> {
    let (mut downstream, downstream_stream, server_datagrams, _downstream_task) =
        stream_pair().await?;
    let (upstream, mut upstream_peer, _, _upstream_task) = stream_pair().await?;
    let mut sender = downstream.datagrams.as_mut().unwrap().sender.clone();
    let relay = tokio::spawn(relay_qpx_connect_udp_stream_chained(
        downstream_stream,
        server_datagrams,
        upstream.request_stream,
        None,
        udp_config(),
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    downstream.request_stream.finish().await?;
    assert_completion(&mut upstream_peer, false).await?;

    let mut scratch = BytesMut::new();
    for _ in 0..4 {
        sender.send_unprefixed_datagram_with_scratch(
            Bytes::from_static(&[0, b'g', b'o']),
            &mut scratch,
        )?;
    }

    let result = timeout(WAIT, relay).await??;
    assert!(result.is_ok(), "post-FIN datagram must not abort relay");
    assert_completion(&mut upstream_peer, false).await?;
    Ok(())
}

#[tokio::test]
async fn connect_udp_local_malformed_residue_at_eof_resets() -> Result<()> {
    let (mut client, stream, _, server) = stream_pair().await?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(peer.local_addr()?).await?;
    peer.connect(udp.local_addr()?).await?;
    let relay = tokio::spawn(relay_qpx_connect_udp_stream(
        stream,
        udp,
        udp_config(),
        None,
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    send_fragmented(&mut client.request_stream, &[0, 3, 0, 42]).await?;
    client.request_stream.finish().await?;
    let err = timeout(WAIT, relay)
        .await??
        .expect_err("truncated capsule must reset");
    assert!(err.to_string().contains("incomplete capsule"));
    assert_completion(&mut client.request_stream, true).await?;
    server.abort();
    if let Some(task) = client.driver {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_chained_post_fin_data_keeps_other_direction_live() -> Result<()> {
    for upstream_fin_first in [false, true] {
        let (mut downstream, downstream_stream, _, downstream_task) = stream_pair().await?;
        let (upstream, mut upstream_peer, _, upstream_task) = stream_pair().await?;
        let relay = tokio::spawn(relay_qpx_connect_udp_stream_chained(
            downstream_stream,
            None,
            upstream.request_stream,
            None,
            udp_config(),
            RateLimitContext::default(),
            AppliedRateLimits::default(),
        ));

        if upstream_fin_first {
            upstream_peer.finish().await?;
            assert_completion(&mut downstream.request_stream, false).await?;
            downstream
                .request_stream
                .send_data(Bytes::from_static(b"client-after-fin"))
                .await?;
            let mut forwarded = Vec::new();
            while forwarded.len() < b"client-after-fin".len() {
                let chunk = timeout(WAIT, upstream_peer.recv_data())
                    .await??
                    .ok_or_else(|| anyhow!("FIN before the post-FIN client DATA"))?;
                forwarded.extend_from_slice(&chunk);
            }
            assert_eq!(forwarded, b"client-after-fin");
            downstream.request_stream.finish().await?;
            timeout(WAIT, relay).await???;
            assert_completion(&mut upstream_peer, false).await?;
        } else {
            downstream.request_stream.finish().await?;
            assert_completion(&mut upstream_peer, false).await?;
            upstream_peer
                .send_data(Bytes::from_static(b"peer-after-fin"))
                .await?;
            let mut forwarded = Vec::new();
            while forwarded.len() < b"peer-after-fin".len() {
                let chunk = timeout(WAIT, downstream.request_stream.recv_data())
                    .await??
                    .ok_or_else(|| anyhow!("FIN before the post-FIN peer DATA"))?;
                forwarded.extend_from_slice(&chunk);
            }
            assert_eq!(forwarded, b"peer-after-fin");
            upstream_peer.finish().await?;
            timeout(WAIT, relay).await???;
            assert_completion(&mut downstream.request_stream, false).await?;
        }

        downstream_task.abort();
        upstream_task.abort();
        if let Some(task) = downstream.driver {
            task.abort();
        }
        if let Some(task) = upstream.driver {
            task.abort();
        }
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_chained_datagram_on_finished_direction_is_dropped() -> Result<()> {
    let (mut downstream, downstream_stream, downstream_datagrams, downstream_task) =
        stream_pair().await?;
    let (mut upstream, upstream_stream, upstream_datagrams, upstream_task) = stream_pair().await?;
    let mut downstream_sender = downstream.datagrams.as_mut().unwrap().sender.clone();
    let mut upstream_sender = upstream.datagrams.as_mut().unwrap().sender.clone();
    let relay = tokio::spawn(relay_qpx_connect_udp_stream_chained(
        downstream_stream,
        downstream_datagrams,
        upstream_stream,
        upstream_datagrams,
        udp_config(),
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    let datagram = Bytes::from_static(&[0, b'g', b'o']);
    let mut scratch = BytesMut::new();
    // Open-direction controls: both peers really receive H3 DATAGRAMs.
    downstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_datagram_received(
        &mut upstream.datagrams.as_mut().unwrap().receiver,
        &datagram,
    )
    .await?;
    upstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_datagram_received(
        &mut downstream.datagrams.as_mut().unwrap().receiver,
        &datagram,
    )
    .await?;

    downstream.request_stream.finish().await?;
    // FIN at the upstream peer proves the relay finished that send half.
    assert_completion(&mut upstream.request_stream, false).await?;

    downstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_no_datagram(
        &mut upstream.datagrams.as_mut().unwrap().receiver,
        "downstream FIN",
    )
    .await;

    // The surviving direction still delivers DATAGRAMs to its live peer.
    upstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_datagram_received(
        &mut downstream.datagrams.as_mut().unwrap().receiver,
        &datagram,
    )
    .await?;

    upstream.request_stream.finish().await?;
    timeout(WAIT, relay).await???;
    assert_completion(&mut downstream.request_stream, false).await?;
    downstream_task.abort();
    upstream_task.abort();
    if let Some(task) = downstream.driver {
        task.abort();
    }
    if let Some(task) = upstream.driver {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_chained_datagram_after_upstream_fin_is_dropped() -> Result<()> {
    let (mut downstream, downstream_stream, downstream_datagrams, downstream_task) =
        stream_pair().await?;
    let (mut upstream, upstream_stream, upstream_datagrams, upstream_task) = stream_pair().await?;
    let mut downstream_sender = downstream.datagrams.as_mut().unwrap().sender.clone();
    let mut upstream_sender = upstream.datagrams.as_mut().unwrap().sender.clone();
    let relay = tokio::spawn(relay_qpx_connect_udp_stream_chained(
        downstream_stream,
        downstream_datagrams,
        upstream_stream,
        upstream_datagrams,
        udp_config(),
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    let datagram = Bytes::from_static(&[0, b'g', b'o']);
    let mut scratch = BytesMut::new();
    // Open-direction controls: both peers really receive H3 DATAGRAMs.
    downstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_datagram_received(
        &mut upstream.datagrams.as_mut().unwrap().receiver,
        &datagram,
    )
    .await?;
    upstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_datagram_received(
        &mut downstream.datagrams.as_mut().unwrap().receiver,
        &datagram,
    )
    .await?;

    upstream.request_stream.finish().await?;
    // FIN at the downstream peer proves the relay finished that send half.
    assert_completion(&mut downstream.request_stream, false).await?;

    upstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_no_datagram(
        &mut downstream.datagrams.as_mut().unwrap().receiver,
        "upstream FIN",
    )
    .await;

    // The surviving direction still delivers DATAGRAMs to its live peer.
    downstream_sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    assert_datagram_received(
        &mut upstream.datagrams.as_mut().unwrap().receiver,
        &datagram,
    )
    .await?;

    downstream.request_stream.finish().await?;
    timeout(WAIT, relay).await???;
    assert_completion(&mut upstream.request_stream, false).await?;
    downstream_task.abort();
    upstream_task.abort();
    if let Some(task) = downstream.driver {
        task.abort();
    }
    if let Some(task) = upstream.driver {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_local_datagram_after_client_fin_is_dropped() -> Result<()> {
    let (mut client, stream, relay_datagrams, server) = stream_pair().await?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(peer.local_addr()?).await?;
    peer.connect(udp.local_addr()?).await?;
    let relay = tokio::spawn(relay_qpx_connect_udp_stream(
        stream,
        udp,
        udp_config(),
        relay_datagrams,
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    let mut sender = client.datagrams.as_mut().unwrap().sender.clone();
    let mut scratch = BytesMut::new();
    let mut buf = [0u8; 32];
    // Both client forms of a datagram reach the UDP peer while the request is open.
    send_data_capsule(&mut client.request_stream, &[0, b'c', b'a', b'p']).await?;
    let read = timeout(WAIT, peer.recv(&mut buf)).await??;
    assert_eq!(&buf[..read], b"cap");
    let datagram = Bytes::from_static(&[0, b'd', b'a', b't']);
    sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    let read = timeout(WAIT, peer.recv(&mut buf)).await??;
    assert_eq!(&buf[..read], b"dat");

    client.request_stream.finish().await?;
    // Repeat over a short window so the check cannot pass because a DATAGRAM
    // raced ahead of the relay observing the client FIN.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
    }
    match timeout(DROP_WAIT, peer.recv(&mut buf)).await {
        Err(_) => {}
        Ok(Ok(read)) => panic!("post-FIN client DATAGRAM reached the UDP peer: {read} bytes"),
        Ok(Err(err)) => panic!("UDP peer read failed: {err}"),
    }

    // The FIN closed only the client's send side: UDP responses still arrive.
    peer.send(b"after-fin").await?;
    let response = Bytes::from_static(b"\x00after-fin");
    assert_datagram_received(&mut client.datagrams.as_mut().unwrap().receiver, &response).await?;

    timeout(WAIT, relay).await???;
    assert_completion(&mut client.request_stream, false).await?;
    server.abort();
    if let Some(task) = client.driver {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_chained_closed_direction_datagrams_do_not_consume_quota() -> Result<()> {
    for from_upstream in [false, true] {
        let (mut downstream, downstream_stream, downstream_datagrams, downstream_task) =
            stream_pair().await?;
        let (mut upstream, upstream_stream, upstream_datagrams, upstream_task) =
            stream_pair().await?;
        let relay = tokio::spawn(relay_qpx_connect_udp_stream_chained(
            downstream_stream,
            downstream_datagrams,
            upstream_stream,
            upstream_datagrams,
            udp_config(),
            RateLimitContext::default(),
            bounded_udp_byte_quota_limits(),
        ));
        let datagram = Bytes::from_static(&[0, b'x']);
        let mut scratch = BytesMut::new();
        if from_upstream {
            upstream.request_stream.finish().await?;
            assert_completion(&mut downstream.request_stream, false).await?;
            let mut sender = upstream.datagrams.as_mut().unwrap().sender.clone();
            for _ in 0..10 {
                sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            downstream.request_stream.finish().await?;
        } else {
            downstream.request_stream.finish().await?;
            assert_completion(&mut upstream.request_stream, false).await?;
            let mut sender = downstream.datagrams.as_mut().unwrap().sender.clone();
            for _ in 0..10 {
                sender.send_unprefixed_datagram_with_scratch(datagram.clone(), &mut scratch)?;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            upstream.request_stream.finish().await?;
        }
        let result = timeout(WAIT, relay).await??;
        assert!(
            result.is_ok(),
            "closed-direction DATAGRAMs must not consume the UDP byte quota"
        );
        downstream_task.abort();
        upstream_task.abort();
        if let Some(task) = downstream.driver {
            task.abort();
        }
        if let Some(task) = upstream.driver {
            task.abort();
        }
    }
    Ok(())
}

#[tokio::test]
async fn connect_udp_chained_closed_direction_datagrams_do_not_renew_idle() -> Result<()> {
    let (mut downstream, downstream_stream, downstream_datagrams, downstream_task) =
        stream_pair().await?;
    let (mut upstream, upstream_stream, upstream_datagrams, upstream_task) = stream_pair().await?;
    let relay = tokio::spawn(relay_qpx_connect_udp_stream_chained(
        downstream_stream,
        downstream_datagrams,
        upstream_stream,
        upstream_datagrams,
        udp_config(),
        RateLimitContext::default(),
        AppliedRateLimits::default(),
    ));

    downstream.request_stream.finish().await?;
    assert_completion(&mut upstream.request_stream, false).await?;
    let mut sender = downstream.datagrams.as_mut().unwrap().sender.clone();
    let sender_task = tokio::spawn(async move {
        let mut scratch = BytesMut::new();
        loop {
            let _ = sender.send_unprefixed_datagram_with_scratch(
                Bytes::from_static(&[0, b'x']),
                &mut scratch,
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let result = timeout(Duration::from_millis(2_200), relay).await??;
    assert!(
        result.is_ok(),
        "closed-direction DATAGRAMs must not renew the idle deadline"
    );
    sender_task.abort();
    downstream_task.abort();
    upstream_task.abort();
    if let Some(task) = downstream.driver {
        task.abort();
    }
    if let Some(task) = upstream.driver {
        task.abort();
    }
    Ok(())
}
