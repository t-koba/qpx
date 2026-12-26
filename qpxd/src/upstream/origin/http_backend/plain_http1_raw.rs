//! Raw HTTP/1 origin response proxying over pre-opened plain connections.

use super::*;

pub(crate) async fn proxy_direct_plain_http1_raw_response_with_interim(
    pools: &crate::pool::PoolRegistry,
    mut req: Request<Body>,
    connect_authority: &str,
    host_authority: &str,
    request_context: crate::upstream::raw_http1::RawHttp1RequestContext<'_>,
    connection_pool: Option<&PreparedPlainHttp1ConnectionAffinity>,
) -> Result<Http1ResponseWithInterim> {
    let slot = pools
        .direct_origin
        .plain_slot_for(connect_authority, host_authority, None);
    debug_assert_eq!(req.version(), http::Version::HTTP_11);
    debug_assert!(req.uri().authority().is_none());
    debug_assert_eq!(
        req.headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok()),
        Some(host_authority)
    );
    if matches!(*req.method(), http::Method::GET | http::Method::HEAD) {
        let h2_response_frame_size = if request_context.request_version == http::Version::HTTP_2 {
            crate::http::codec::h2::h2_upstream_response_frame_size()
        } else {
            1024 * 1024
        };
        req = match classify_bodyless_http1_request(req)? {
            Ok(req) => {
                return proxy_bodyless_plain_http1_raw_response_with_interim(
                    slot,
                    req,
                    connect_authority,
                    request_context.request_version,
                    request_context.proxy_name,
                    connection_pool,
                    h2_response_frame_size,
                )
                .await;
            }
            Err(req) => req,
        };
    }
    let active_permit = slot.acquire_active().await?;
    let connection = match take_reusable_plain_http_stream(|| slot.pop_idle()).await {
        Some(connection) => connection,
        None => open_plain_http_origin_stream(None, connect_authority).await?,
    };
    let recycler = plain_http1_recycler_for_slot(Arc::clone(&slot), connection.birth);
    let mut response = send_http1_request_with_interim_reusable_raw_response(
        connection.stream,
        connection.read_buf,
        connection.write_buf,
        req,
        request_context,
        recycler,
        slot.max_header_bytes(),
    )
    .await?;
    retain_active_permit(response.response.body_mut(), Some(active_permit));
    Ok(response)
}

pub(super) async fn proxy_bodyless_plain_http1_raw_response_with_interim(
    slot: Arc<pool::PlainHttpOriginSlot>,
    req: BodylessHttp1Request,
    connect_authority: &str,
    request_version: http::Version,
    proxy_name: &str,
    connection_pool: Option<&PreparedPlainHttp1ConnectionAffinity>,
    h2_response_frame_size: usize,
) -> Result<Http1ResponseWithInterim> {
    let active_permit = slot.acquire_active().await?;
    let local_target = connection_pool.map(|pool| pool.target_for(&slot));
    let pooled = loop {
        let pooled = match local_target.as_ref() {
            Some(target) => target.pop_idle(),
            None => slot.pop_idle(),
        };
        let Some(mut connection) = pooled else {
            break None;
        };
        if connection.requires_idle_probe()
            && idle_connection_closed_or_dirty(&mut connection.stream).await
        {
            continue;
        }
        break Some(connection);
    };
    let (mut connection, reused) = match pooled {
        Some(connection) => (connection, true),
        None => (
            open_plain_http_origin_stream(None, connect_authority).await?,
            false,
        ),
    };
    let recycler = plain_http1_recycler(
        Arc::clone(&slot),
        local_target.as_ref().map(Arc::clone),
        connection.birth,
    );
    let request_method = serialize_bodyless_http1_request(req, &mut connection.write_buf)?;
    let response_context = RawHttp1ResponseContext::new(
        &request_method,
        request_version,
        proxy_name,
        slot.max_header_bytes(),
    );
    let response = send_serialized_http1_head_with_interim_reusable_raw_response(
        connection.stream,
        connection.read_buf,
        connection.write_buf,
        response_context,
        recycler.clone(),
    )
    .await;
    let mut relay = match response {
        Ok(relay) => relay,
        Err(first_error) => {
            let (first_error, request_head) = first_error.into_parts();
            if !reused || !is_transport_error(&first_error) {
                return Err(first_error);
            }
            let mut connection = open_plain_http_origin_stream(None, connect_authority).await?;
            connection.write_buf = request_head;
            send_serialized_http1_head_with_interim_reusable_raw_response(
                connection.stream,
                connection.read_buf,
                connection.write_buf,
                response_context,
                recycler,
            )
            .await
            .map_err(|error| error.into_parts().0)?
        }
    };
    relay.active_permit = Some(active_permit);
    if request_version == http::Version::HTTP_2 {
        relay.into_materialized_http_response(h2_response_frame_size)
    } else {
        relay.into_http_response()
    }
}

pub(crate) async fn proxy_prepared_plain_http1_head_raw_response_with_interim(
    origin: &PreparedPlainHttp1Origin,
    session: &mut PreparedPlainHttp1Session,
    request_method: &http::Method,
    request_head: &[u8],
    request_version: http::Version,
    proxy_name: &str,
    interim_sender: Option<
        tokio::sync::mpsc::Sender<crate::upstream::raw_http1::InterimResponseHead>,
    >,
) -> Result<RawHttp1ResponseRelay<TcpStream>> {
    let mut interim_sink = interim_sender.map(crate::upstream::raw_http1::InterimResponseSink::new);
    session.prepare_for(origin).await?;
    // The sticky session slot bypasses `pop_idle` expiry checks, so drop an
    // expired stashed connection here and fall through to the normal
    // idle/dial path. Birth is the pool checkout birth preserved via
    // `pending_birth` through the session stash/recycle closures.
    let stashed = session.take_connection().filter(|connection| {
        !pool::connection_birth_expired(connection.birth, origin.slot.max_connection_age())
    });
    let (connection, reused) = match stashed.or_else(|| origin.slot.pop_idle()) {
        Some(connection) => (connection, true),
        None => (
            open_plain_http_origin_stream(None, origin.connect_authority.as_ref()).await?,
            false,
        ),
    };
    session.set_pending_birth(connection.birth);
    let response_context = RawHttp1ResponseContext::new(
        request_method,
        request_version,
        proxy_name,
        origin.slot.max_header_bytes(),
    );
    let response =
        send_prepared_http1_head_with_interim_reusable_raw_response_under_external_deadline(
            connection.stream,
            connection.read_buf,
            connection.write_buf,
            request_head,
            response_context,
            None,
            interim_sink.as_mut(),
        )
        .await;
    let first_error = match response {
        Ok(relay) => return Ok(relay),
        Err(error) => error,
    };
    if !reused || !is_transport_error(&first_error) {
        return Err(first_error);
    }

    if let Some(sink) = &mut interim_sink {
        sink.retry();
    }
    let connection = open_plain_http_origin_stream(None, origin.connect_authority.as_ref()).await?;
    send_prepared_http1_head_with_interim_reusable_raw_response_under_external_deadline(
        connection.stream,
        connection.read_buf,
        connection.write_buf,
        request_head,
        response_context,
        None,
        interim_sink.as_mut(),
    )
    .await
}

pub(crate) fn prepare_plain_http1_origin(
    pools: &crate::pool::PoolRegistry,
    connect_authority: &str,
    host_authority: &str,
) -> PreparedPlainHttp1Origin {
    PreparedPlainHttp1Origin {
        slot: pools
            .direct_origin
            .plain_slot_for(connect_authority, host_authority, None),
        connect_authority: Arc::from(connect_authority),
    }
}

pub(super) fn is_transport_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some()
            || cause.downcast_ref::<UpstreamConnectionClosed>().is_some()
    })
}

pub(super) async fn take_reusable_plain_http_stream(
    mut pop_idle: impl FnMut() -> Option<pool::PlainHttp1OriginConnection>,
) -> Option<pool::PlainHttp1OriginConnection> {
    loop {
        let mut connection = pop_idle()?;
        if idle_connection_closed_or_dirty(&mut connection.stream).await {
            continue;
        }
        return Some(connection);
    }
}
