//! Post-module completion of a reverse request.

use super::*;

pub(super) fn debug_assert_reverse_route_target(route: &HttpRoute) {
    debug_assert!(match &route.target {
        crate::runtime::CompiledReverseRouteTarget::Upstream { .. }
        | crate::runtime::CompiledReverseRouteTarget::Weighted { .. } =>
            route.local_response.is_none() && route.ipc.is_none() && route.webdav.is_none(),
        crate::runtime::CompiledReverseRouteTarget::Ipc { .. } =>
            route.local_response.is_none() && route.ipc.is_some() && route.webdav.is_none(),
        crate::runtime::CompiledReverseRouteTarget::LocalResponse { .. } =>
            route.local_response.is_some() && route.ipc.is_none() && route.webdav.is_none(),
        crate::runtime::CompiledReverseRouteTarget::Webdav { .. } =>
            route.local_response.is_none() && route.ipc.is_none() && route.webdav.is_some(),
        crate::runtime::CompiledReverseRouteTarget::TlsPassthrough { .. } => false,
    });
}

pub(super) async fn complete_reverse_after_modules<R: ReverseTerminalResponse>(
    input: ReversePostModuleInput<'_>,
) -> Result<(InterimList, R)> {
    let ReversePostModuleInput {
        req,
        original_incremental,
        mut http_modules,
        request_cache_policy,
        base,
        runtime,
        state,
        conn,
        host,
        route,
        resolution_override,
        request_destination,
        request_method,
        request_version,
        request_rpc,
        identity,
        authorization_decision,
        route_headers,
        override_upstream,
        decision_service_mirror_upstreams,
        seed,
        sticky_seed,
        route_timeout,
        proxy_name,
        request_limits,
        request_limit_ctx,
        audit_ctx,
        connection_pool,
    } = input;
    if override_upstream.is_none()
        && let Some(webdav) = route.webdav.as_ref()
    {
        let response = dispatch_reverse_webdav(ReverseWebDavDispatch {
            req,
            identity,
            service: webdav.clone(),
            request_method,
            request_version,
            proxy_name,
            route_headers: route_headers.as_deref(),
            http_modules: &mut http_modules,
            max_request_body_bytes: route.plan.streaming.max_request_body_bytes,
            allow_file_backed: request_version == http::Version::HTTP_11 && !conn.tls_terminated,
        })
        .await?;
        return Ok((Vec::new(), R::from_finalized_owner(response)));
    }
    if is_websocket_upgrade(req.method(), req.headers())? {
        return handle_reverse_websocket_upgrade::<R>(ReverseWebsocketDispatch {
            req,
            original_incremental,
            state,
            route,
            conn,
            override_upstream,
            seed,
            sticky_seed,
            request_limit_ctx,
            request_limits,
            route_timeout,
            proxy_name,
            route_headers: route_headers.as_deref(),
            request_method,
            http_modules: &mut http_modules,
            audit_ctx,
        })
        .await;
    }
    let cache_state = match prepare_reverse_cache(ReverseCacheInput {
        req,
        runtime,
        state,
        route,
        conn,
        request_method,
        request_version,
        proxy_name,
        route_headers: route_headers.as_deref(),
        request_cache_policy: request_cache_policy.as_ref(),
        override_upstream,
        seed,
        sticky_seed,
        route_timeout,
        http_modules: &mut http_modules,
        audit_ctx,
    })
    .await?
    {
        ReverseCacheOutcome::Response(response) => {
            let mut response = R::from_finalized_owner(*response);
            let export_session = state.export_session_for_plan(&route.plan, conn.remote_addr, host);
            response = crate::http::capture::stream::emit_optional_response_for_export(
                response,
                &route.plan,
                export_session.as_ref(),
            )
            .await;
            return Ok((Vec::new(), response));
        }
        ReverseCacheOutcome::Continue(state) => state,
    };
    let ReverseCacheState {
        req,
        request_headers_snapshot,
        cache_lookup_key,
        cache_target_key,
        revalidation_state,
        cache_collapse_guard,
    } = cache_state;
    let cache_policy = request_cache_policy.as_ref();
    let ReverseRetryDispatch {
        attempts,
        first_request,
        template,
        replay_recorder,
        mirror_upstreams,
    } = prepare_reverse_retry_dispatch(ReverseRetryPrepareInput {
        req,
        route,
        state,
        request_method,
        seed,
        sticky_seed,
        decision_service_mirror_upstreams,
        route_timeout,
        proxy_name,
    })
    .await?;
    if override_upstream.is_none() && route.ipc.is_some() {
        return Box::pin(dispatch_reverse_ipc_route::<R>(ReverseIpcDispatchInput {
            base,
            state,
            conn,
            route,
            request_destination,
            request_method,
            request_version,
            request_rpc,
            identity,
            authorization_decision,
            route_headers,
            cache_policy,
            request_headers_snapshot: request_headers_snapshot.as_ref(),
            original_incremental,
            cache_lookup_key: cache_lookup_key.as_ref(),
            cache_target_key: cache_target_key.as_ref(),
            revalidation_state,
            cache_collapse_guard,
            first_request,
            template,
            replay_recorder,
            mirror_upstreams,
            attempts,
            route_timeout,
            proxy_name,
            http_modules: &mut http_modules,
            request_limits,
            request_limit_ctx,
            audit_ctx,
        }))
        .await;
    }
    // Keep upstream-only futures out of the enclosing cache-hit state machine.
    // Otherwise boxing generic dispatch copies their large inline storage even
    // when prepare_reverse_cache has already returned a response.
    Box::pin(dispatch_reverse_http_route::<R>(ReverseHttpDispatchInput {
        base,
        state,
        conn,
        host,
        route,
        resolution_override,
        request_method,
        request_version,
        request_rpc,
        request_destination,
        route_headers,
        cache_policy,
        request_headers_snapshot: request_headers_snapshot.as_ref(),
        original_incremental,
        cache_lookup_key: cache_lookup_key.as_ref(),
        cache_target_key: cache_target_key.as_ref(),
        revalidation_state,
        cache_collapse_guard,
        first_request,
        template,
        replay_recorder,
        mirror_upstreams,
        attempts,
        override_upstream,
        seed,
        sticky_seed,
        route_timeout,
        proxy_name,
        http_modules: &mut http_modules,
        request_limits,
        request_limit_ctx,
        audit_ctx,
        connection_pool,
    }))
    .await
}
