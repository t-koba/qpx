use super::*;

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn proxy_https_h2_reuses_direct_origin_connection() -> Result<()> {
    let (origin, trust, accepts) = spawn_counting_https_h2_origin().await?;

    let pools = crate::pool::PoolRegistry::new();

    let first = proxy_https_with_options(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("https://reverse_edges.test/one")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        Some(trust.as_ref()),
        false,
        std::time::Duration::from_secs(30),
    )
    .await?;
    assert!(
        first
            .upstream_cert
            .as_ref()
            .map(|cert| cert.present)
            .unwrap_or(false)
    );
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");

    let second = proxy_https_with_options(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("https://reverse_edges.test/two")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        Some(trust.as_ref()),
        false,
        std::time::Duration::from_secs(30),
    )
    .await?;
    assert!(
        second
            .upstream_cert
            .as_ref()
            .map(|cert| cert.present)
            .unwrap_or(false)
    );
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    Ok(())
}

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn proxy_https_h2_reuses_connection_below_age_cap() -> Result<()> {
    let (origin, trust, accepts) = spawn_counting_https_h2_origin().await?;
    let pools = crate::pool::PoolRegistry::new();
    pools
        .direct_origin
        .set_max_connection_age(Some(std::time::Duration::from_secs(60)));

    for path in ["/one", "/two"] {
        let proxied = proxy_https_with_options(
            &pools,
            OwnerRequest::from_http(
                Request::builder()
                    .uri(format!("https://reverse_edges.test{path}"))
                    .body(Body::empty())?,
            ),
            &origin,
            "qpx-test",
            Some(trust.as_ref()),
            false,
            std::time::Duration::from_secs(30),
        )
        .await?;
        assert_eq!(
            to_bytes(proxied.response.into_head_and_body().1).await?,
            "OK"
        );
    }

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    Ok(())
}

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn proxy_https_h2_rotates_connection_beyond_age_cap() -> Result<()> {
    let (origin, trust, accepts) = spawn_counting_https_h2_origin().await?;
    let pools = crate::pool::PoolRegistry::new();
    pools
        .direct_origin
        .set_max_connection_age(Some(std::time::Duration::from_millis(50)));

    let first = proxy_https_with_options(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("https://reverse_edges.test/one")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        Some(trust.as_ref()),
        false,
        std::time::Duration::from_secs(30),
    )
    .await?;
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let second = proxy_https_with_options(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("https://reverse_edges.test/two")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        Some(trust.as_ref()),
        false,
        std::time::Duration::from_secs(30),
    )
    .await?;
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    Ok(())
}

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn proxy_https_h2_opens_additional_direct_origin_connections_under_stream_pressure()
-> Result<()> {
    let (origin, trust, accepts, release_first) = spawn_limited_https_h2_origin().await?;

    let pools = crate::pool::PoolRegistry::new();

    let first = proxy_https_with_options(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("https://reverse_edges.test/one")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        Some(trust.as_ref()),
        false,
        std::time::Duration::from_secs(30),
    )
    .await?;
    assert!(
        first
            .upstream_cert
            .as_ref()
            .map(|cert| cert.present)
            .unwrap_or(false)
    );

    let second = proxy_https_with_options(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("https://reverse_edges.test/two")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        Some(trust.as_ref()),
        false,
        std::time::Duration::from_secs(30),
    )
    .await?;
    assert!(
        second
            .upstream_cert
            .as_ref()
            .map(|cert| cert.present)
            .unwrap_or(false)
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    release_first.notify_waiters();
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );
    Ok(())
}
