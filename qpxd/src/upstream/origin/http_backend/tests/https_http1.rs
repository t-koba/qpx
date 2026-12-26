use super::*;

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn proxy_https_http1_reuses_direct_origin_connection() -> Result<()> {
    let (origin, trust, accepts) = spawn_counting_https_http1_origin().await?;

    let pools = crate::pool::PoolRegistry::new();

    let first = proxy_https_get(
        &pools,
        &origin,
        trust.as_ref(),
        "https://reverse_edges.test/one",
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
    yield_now().await;

    let second = proxy_https_get(
        &pools,
        &origin,
        trust.as_ref(),
        "https://reverse_edges.test/two",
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
async fn proxy_https_http1_reuses_connection_below_age_cap() -> Result<()> {
    let (origin, trust, accepts) = spawn_counting_https_http1_origin().await?;
    let pools = crate::pool::PoolRegistry::new();
    pools
        .direct_origin
        .max_connection_age
        .store(Some(std::time::Duration::from_secs(60)));

    for path in ["/one", "/two"] {
        let proxied = proxy_https_get(
            &pools,
            &origin,
            trust.as_ref(),
            &format!("https://reverse_edges.test{path}"),
        )
        .await?;
        assert_eq!(
            to_bytes(proxied.response.into_head_and_body().1).await?,
            "OK"
        );
        yield_now().await;
    }

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    Ok(())
}

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn proxy_https_http1_rotates_connection_beyond_age_cap() -> Result<()> {
    let (origin, trust, accepts) = spawn_counting_https_http1_origin().await?;
    let pools = crate::pool::PoolRegistry::new();
    pools
        .direct_origin
        .max_connection_age
        .store(Some(std::time::Duration::from_millis(50)));

    let first = proxy_https_get(
        &pools,
        &origin,
        trust.as_ref(),
        "https://reverse_edges.test/one",
    )
    .await?;
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let second = proxy_https_get(
        &pools,
        &origin,
        trust.as_ref(),
        "https://reverse_edges.test/two",
    )
    .await?;
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    Ok(())
}
