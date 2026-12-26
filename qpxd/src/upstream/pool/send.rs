use super::resolved::ResolvedUpstreamProxy;
use super::sender_pool::{UpstreamProxyPool, UpstreamProxySlot};
use crate::http::protocol::header_control::set_proxy_authorization_header;
use crate::upstream::http1::{
    UpstreamProxyEndpoint, UpstreamProxyScheme, open_upstream_proxy_sender,
    open_upstream_proxy_stream,
};
use crate::upstream::raw_http1::{Http1ResponseWithInterim, send_http1_request_with_interim};
use anyhow::{Result, anyhow};
use hyper::Response;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use tokio::time::{Duration, Instant, timeout_at};

pub(super) fn upstream_proxy_pool_key(
    endpoint: &UpstreamProxyEndpoint,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> super::sender_pool::ProxyPoolKey {
    // Discovery can map distinct verified names to the same dial authority.
    let tls_name = (endpoint.scheme == UpstreamProxyScheme::Https).then(|| endpoint.host.clone());
    (
        endpoint.cache_key(),
        tls_name,
        trust.map(CompiledUpstreamTlsTrust::pool_key),
    )
}

async fn proxy_exchange<T, F>(
    mut req: OwnerRequest<Body>,
    upstream: &ResolvedUpstreamProxy,
    timeout_dur: Duration,
    pool: &UpstreamProxyPool,
    send: impl FnOnce(http::Request<Body>, std::sync::Arc<UpstreamProxySlot>) -> F,
) -> Result<T>
where
    F: Future<Output = Result<(http::StatusCode, T)>>,
{
    let deadline = crate::runtime::tokio_deadline_after(timeout_dur);
    let endpoint = upstream.endpoint();
    set_proxy_authorization_header(req.headers_mut(), endpoint.proxy_authorization.as_ref());
    let request = crate::upstream::http1::into_http1_for_codec(req)?;
    let key = upstream_proxy_pool_key(endpoint, upstream.trust());
    // Local admission consumes request time but is not a peer health sample.
    let (slot, _permit) = timeout_at(deadline, async {
        let slot = pool.slot_for(key).await;
        let permit = slot.acquire().await?;
        Ok::<_, tokio::sync::AcquireError>((slot, permit))
    })
    .await
    .map_err(|_| anyhow!("upstream proxy admission timed out"))??;
    let started = Instant::now();
    let (status, response) = timeout_at(deadline, send(request, slot))
        .await
        .map_err(|_| {
            upstream.mark_timeout();
            anyhow!("upstream proxy request timed out")
        })??;
    upstream.mark_http_response(status, started.elapsed());
    Ok(response)
}

pub(crate) async fn send_via_upstream_proxy(
    req: OwnerRequest<Body>,
    upstream: &ResolvedUpstreamProxy,
    timeout_dur: Duration,
    pool: &UpstreamProxyPool,
    max_header_bytes: usize,
) -> Result<Response<Body>> {
    proxy_exchange(
        req,
        upstream,
        timeout_dur,
        pool,
        |request, slot| async move {
            let dial = || async {
                open_upstream_proxy_sender(
                    upstream.endpoint(),
                    "upstream proxy pooled",
                    upstream.trust(),
                    max_header_bytes,
                )
                .await
                .inspect_err(|_| upstream.mark_connect_error())
            };
            // A sender returned at headers may still be serving its previous body.
            // Never queue an unrelated refresh behind that body.
            let pooled = {
                let mut senders = slot.senders.lock().await;
                senders.retain(|sender| !sender.is_closed());
                senders
                    .iter()
                    .rposition(|sender| sender.is_ready())
                    .map(|i| senders.swap_remove(i))
            };
            let mut sender = match pooled {
                Some(sender) => sender,
                None => dial().await?,
            };
            let response = match sender.try_send_request(request).await {
                Ok(response) => response,
                Err(mut err) => {
                    // Hyper only returns the message if dispatch never occurred.
                    let Some(request) = err.take_message() else {
                        upstream.mark_reset();
                        return Err(err.into_error().into());
                    };
                    sender = dial().await?;
                    sender
                        .send_request(request)
                        .await
                        .inspect_err(|_| upstream.mark_reset())?
                }
            };
            if !sender.is_closed() {
                let mut senders = slot.senders.lock().await;
                if senders.len() < pool.max_concurrent_per_endpoint() {
                    senders.push(sender);
                }
            }
            Ok((response.status(), response.map(Body::from)))
        },
    )
    .await
}

pub(crate) async fn send_via_upstream_proxy_with_interim(
    req: OwnerRequest<Body>,
    upstream: &ResolvedUpstreamProxy,
    timeout_dur: Duration,
    head_idle_timeout: Duration,
    response_body_read_timeout: Duration,
    pools: &crate::pool::PoolRegistry,
) -> Result<Http1ResponseWithInterim> {
    proxy_exchange(
        req,
        upstream,
        timeout_dur,
        &pools.upstream_proxy,
        |request, _| async move {
            let stream = open_upstream_proxy_stream(upstream.endpoint(), upstream.trust())
                .await
                .inspect_err(|_| upstream.mark_connect_error())?;
            let response = send_http1_request_with_interim(
                pools.direct_origin.http1_max_header_bytes(),
                stream,
                request,
                head_idle_timeout,
                response_body_read_timeout,
            )
            .await
            .inspect_err(|err| {
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
                {
                    upstream.mark_timeout();
                } else {
                    upstream.mark_reset();
                }
            })?;
            Ok((response.response.status(), response))
        },
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn foreground_and_refresh_share_admission_and_request_deadline() -> Result<()> {
    use tokio::io::AsyncReadExt;
    let pools = crate::pool::PoolRegistry::new();
    let pool = &pools.upstream_proxy;
    pool.set_max_concurrent_per_endpoint(1);
    let upstream = ResolvedUpstreamProxy::direct("http://127.0.0.1:9")?;
    let slot = pool
        .slot_for(upstream_proxy_pool_key(upstream.endpoint(), None))
        .await;
    let held = slot.acquire().await?;
    let request = || {
        OwnerRequest::from_http(
            http::Request::builder()
                .uri("http://origin.test/")
                .body(Body::empty())
                .unwrap(),
        )
    };
    let budget = Duration::from_secs(10);
    let start = Instant::now();
    let Err(err) =
        send_via_upstream_proxy_with_interim(request(), &upstream, budget, budget, budget, &pools)
            .await
    else {
        panic!("foreground request bypassed admission");
    };
    assert!(err.to_string().contains("admission timed out"), "{err}");
    assert_eq!(start.elapsed(), budget);

    // Let a background request spend six seconds queued and then stall
    // after dispatch. It must not receive a fresh ten seconds for headers.
    let (client, mut server) = tokio::io::duplex(4096);
    let limit = pools.direct_origin.http1_max_header_bytes();
    let (mut sender, connection) =
        qpx_http::protocol::common::handshake_http1(client, limit).await?;
    let driver = tokio::spawn(connection);
    sender.ready().await?;
    slot.senders.lock().await.push(sender);
    let start = Instant::now();
    let release = async move {
        tokio::time::sleep(Duration::from_secs(6)).await;
        drop(held);
    };
    let (result, ()) = tokio::join!(
        send_via_upstream_proxy(request(), &upstream, budget, pool, limit),
        release
    );
    let Err(err) = result else {
        panic!("missing response must time out")
    };
    assert!(err.to_string().contains("request timed out"), "{err}");
    assert_eq!(start.elapsed(), budget);
    let mut wire = [0; 256];
    let n = server.read(&mut wire).await?;
    assert!(wire[..n].starts_with(b"GET http://origin.test/ "));
    assert!(slot.try_acquire().is_ok());
    driver.abort();
    Ok(())
}
