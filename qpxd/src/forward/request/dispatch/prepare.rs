use super::super::resolve_upstream;
use super::local::{
    ForwardWebsocketInput, ensure_forward_host_header, forward_authority, proxy_forward_websocket,
};
use super::request_dispatch_cache::prepare_forward_cache_keys;
use super::types::{
    ForwardDispatchPrepareInput, ForwardDispatchPrepareOutcome, ForwardDispatchReady,
};
use crate::http::dispatch::{
    DispatchError, ProxyKind, QueryCacheKeyPrepareError,
    concurrency_limited_response_for_parts_with_limits, incremental_refused_response,
    prepare_http_module_local_response,
};
use crate::http::protocol::forwarded::apply_forwarded_policy;
use crate::http::protocol::incremental::incremental_enabled;
use crate::http::protocol::l7::{
    consume_request_hop_headers, prepare_request_with_headers_in_place,
};
use crate::http::protocol::websocket::is_websocket_upgrade;
use crate::policy_context::strip_untrusted_identity_headers;
use tokio::time::Duration;

pub(super) async fn prepare_forward_dispatch(
    input: ForwardDispatchPrepareInput<'_>,
) -> std::result::Result<ForwardDispatchPrepareOutcome, DispatchError> {
    let ForwardDispatchPrepareInput {
        mut req,
        state,
        effective_policy,
        remote_addr,
        direct_addr,
        proxy_name,
        listener_name,
        selected_plan,
        action,
        headers,
        cache_policy,
        identity,
        mut request_limits,
        mut request_limit_ctx,
        timeout_override,
        host,
        request_method,
        audit,
    } = input;
    let original_incremental = incremental_enabled(req.headers());
    strip_untrusted_identity_headers(
        &state,
        effective_policy,
        direct_addr.ip(),
        req.headers_mut(),
    )?;
    let forwarded_scheme = req.uri().scheme_str().unwrap_or("http").to_string();
    let http_authority = forward_authority(host, None);
    consume_request_hop_headers(&mut req);
    apply_forwarded_policy(
        req.headers_mut(),
        selected_plan.forwarded.as_deref(),
        remote_addr.ip(),
        direct_addr.ip(),
        forwarded_scheme.as_str(),
        Some(http_authority.as_str()),
    )?;
    let websocket = is_websocket_upgrade(req.method(), req.headers())?;
    prepare_request_with_headers_in_place(&mut req, proxy_name, headers, websocket);
    ensure_forward_host_header(&mut req, host)?;
    let mut http_modules = selected_plan.modules.start_for_request(&state, &req, || {
        crate::http::modules::HttpModuleSessionInit {
            proxy_kind: ProxyKind::Forward,
            proxy_name,
            scope_name: listener_name,
            route_name: None,
            remote_ip: remote_addr.ip(),
            sni: None,
            identity_user: identity.user.as_deref(),
            cache_policy: cache_policy.cloned(),
            cache_default_scheme: Some(req.uri().scheme_str().unwrap_or("http")),
        }
    });
    http_modules.preserve_request_authority(Some(&http_authority), &forwarded_scheme);
    if let crate::http::modules::RequestHeadersOutcome::Respond(response) =
        http_modules.on_request_headers(&mut req).await?
    {
        let response = prepare_http_module_local_response(
            &mut http_modules,
            *response,
            request_method,
            proxy_name,
            headers,
            audit,
        )
        .await?;
        let response =
            crate::http::capture::stream::limit_response_body_for_plan(response, selected_plan);
        return Ok(ForwardDispatchPrepareOutcome::Response(Box::new(response)));
    }
    let request_version = req.version();
    let (req_out, request_headers_snapshot, cache_lookup_key, cache_target_key) =
        match prepare_forward_cache_keys(
            req,
            action,
            cache_policy,
            selected_plan.streaming.max_request_body_bytes,
            Duration::from_millis(selected_plan.streaming.body_read_timeout_ms),
        )
        .await
        {
            Ok(keys) => keys,
            Err(QueryCacheKeyPrepareError::IncrementalRefused) => {
                let response = incremental_refused_response(
                    request_method,
                    request_version,
                    proxy_name,
                    Some(audit),
                )?;
                let response = crate::http::capture::stream::limit_response_body_for_plan(
                    response,
                    selected_plan,
                );
                return Ok(ForwardDispatchPrepareOutcome::Response(Box::new(response)));
            }
            Err(error) => return Err(anyhow::Error::new(error).into()),
        };
    req = req_out;
    let upstream = resolve_upstream(action, &state, listener_name)
        .map_err(|err| DispatchError::UpstreamUnavailable(err.to_string()))?;
    request_limit_ctx.upstream = upstream.as_ref().map(|upstream| upstream.key().to_string());
    let concurrency = request_limits.acquire_concurrency_with_retry(&request_limit_ctx);
    let Some(_concurrency_permits) = concurrency.permits else {
        let response = concurrency_limited_response_for_parts_with_limits(
            req.method(),
            req.version(),
            original_incremental && concurrency.connection_limit_reached,
            proxy_name,
            &request_limits,
            concurrency.retry_after,
            audit.clone(),
        );
        let response =
            crate::http::capture::stream::limit_response_body_for_plan(response, selected_plan);
        return Err(DispatchError::RateLimited {
            response: Box::new(response),
        });
    };
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    let export_session = state.export_session_for_plan(selected_plan, remote_addr, &http_authority);
    if websocket {
        let connect_authority = forward_authority(host, Some(80));
        let host_header = forward_authority(host, None);
        let response = proxy_forward_websocket(ForwardWebsocketInput {
            req,
            header_bytes: selected_plan.header_bytes(),
            upstream: upstream.as_ref(),
            connect_authority: connect_authority.as_str(),
            host_header: host_header.as_str(),
            upstream_timeout,
            upgrade_wait_timeout: Duration::from_millis(
                state.plan.limits.timeouts.upgrade_wait_timeout_ms,
            ),
            tunnel_idle_timeout: Duration::from_millis(
                state.plan.limits.timeouts.tunnel_idle_timeout_ms,
            ),
            export_session: export_session.as_ref(),
            request_method,
            proxy_name,
            headers,
            audit,
        })
        .await?;
        return Ok(ForwardDispatchPrepareOutcome::Response(Box::new(response)));
    }
    Ok(ForwardDispatchPrepareOutcome::Prepared(
        ForwardDispatchReady {
            req,
            http_modules,
            request_headers_snapshot,
            cache_lookup_key,
            cache_target_key,
            upstream,
            upstream_timeout,
            http_authority,
            export_session,
            _concurrency_permits,
        },
    ))
}
