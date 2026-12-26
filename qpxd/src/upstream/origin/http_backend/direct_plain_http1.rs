//! The direct plain-HTTP/1 origin path and its connection recyclers.

use super::*;

pub(crate) async fn proxy_direct_plain_http1_with_interim(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    connect_authority: &str,
    host_authority: &str,
    response_body_read_timeout: Duration,
    request_write_idle_timeout: Duration,
) -> Result<Http1ResponseWithInterim> {
    proxy_direct_plain_http1_with_interim_inner(
        pools,
        req,
        connect_authority,
        None,
        host_authority,
        None,
        response_body_read_timeout,
        request_write_idle_timeout,
    )
    .await
}

pub(crate) fn plain_http1_recycler_for_slot(
    slot: Arc<pool::PlainHttpOriginSlot>,
    birth: std::time::Instant,
) -> Http1ConnectionRecycler<TcpStream> {
    Http1ConnectionRecycler::new(move |stream, read_buf, write_buf| {
        slot.recycle_idle(pool::PlainHttp1OriginConnection::recycled(
            stream, read_buf, write_buf, birth,
        ));
    })
}

fn plain_http1_recycler_for_affinity(
    target: Arc<PreparedPlainHttp1ConnectionAffinityTarget>,
    birth: std::time::Instant,
) -> Http1ConnectionRecycler<TcpStream> {
    Http1ConnectionRecycler::new(move |stream, read_buf, write_buf| {
        target.slot.recycle_idle_preferred(
            pool::PlainHttp1OriginConnection::recycled(stream, read_buf, write_buf, birth),
            target.idle_affinity,
        );
    })
}

pub(crate) fn plain_http1_recycler(
    slot: Arc<pool::PlainHttpOriginSlot>,
    local_target: Option<Arc<PreparedPlainHttp1ConnectionAffinityTarget>>,
    birth: std::time::Instant,
) -> Http1ConnectionRecycler<TcpStream> {
    match local_target {
        Some(target) => plain_http1_recycler_for_affinity(target, birth),
        None => plain_http1_recycler_for_slot(slot, birth),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_direct_plain_http1_with_interim_inner(
    pools: &crate::pool::PoolRegistry,
    mut req: OwnerRequest<Body>,
    connect_authority: &str,
    pinned_addrs: Option<&[std::net::SocketAddr]>,
    host_authority: &str,
    connection_pool: Option<&PreparedPlainHttp1ConnectionAffinity>,
    response_body_read_timeout: Duration,
    request_write_idle_timeout: Duration,
) -> Result<Http1ResponseWithInterim> {
    let slot = pools
        .direct_origin
        .plain_slot_for(connect_authority, host_authority, pinned_addrs);
    let active_permit = slot.acquire_active().await?;
    crate::upstream::http1::ensure_origin_form_uri(&mut req)?;
    crate::upstream::http1::ensure_host_header(&mut req, host_authority)?;
    *req.version_mut() = http::Version::HTTP_11;
    let local_target = connection_pool.map(|pool| pool.target_for(&slot));
    let pooled = match local_target.as_ref() {
        Some(target) => take_reusable_plain_http_stream(|| target.pop_idle()).await,
        None => take_reusable_plain_http_stream(|| slot.pop_idle()).await,
    };
    let connection = match pooled {
        Some(connection) => connection,
        None => open_plain_http_origin_stream(pinned_addrs, connect_authority).await?,
    };
    let recycler = plain_http1_recycler(slot, local_target, connection.birth);
    let hyper_req = crate::upstream::http1::into_http1_for_codec(req)?;
    let mut response = send_http1_request_with_interim_reusable_with_response_body_timeout(
        connection.stream,
        connection.read_buf,
        connection.write_buf,
        hyper_req,
        recycler,
        request_write_idle_timeout,
        crate::http::codec::h1_common::Http1ReadLimits::new(
            response_body_read_timeout,
            pools.direct_origin.http1_max_header_bytes(),
        ),
    )
    .await?;
    retain_active_permit(response.response.body_mut(), Some(active_permit));
    Ok(response)
}
