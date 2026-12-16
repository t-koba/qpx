use super::super::ReverseTerminalResponse;
use super::super::mirrors::dispatch_mirrors;
use crate::http::capture::cache_flow::CacheResponseReceipt;
use crate::http::dispatch::{
    DispatchCacheWriteInput, DispatchOutcome, annotate_dispatch_response,
    write_dispatch_cache_result,
};
use crate::http::protocol::l7::finalize_response_with_headers_in_place;
use crate::reverse::router::{HttpRoute, SelectedMirrorTarget};
use crate::reverse::transport::request_template::{ReverseReplayRecorder, ReverseRequestTemplate};
use anyhow::Result;
use hyper::Method;
use qpx_core::http_message::Response;
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::body::Body;
use qpxd_cache::CacheRequestKey;
use std::sync::Arc;
use tokio::time::Duration;

pub(super) struct ReverseFinalizeResponseInput<'a> {
    pub(super) response: Response<Body>,
    pub(super) state: &'a Arc<crate::runtime::RuntimeState>,
    pub(super) route: &'a HttpRoute,
    pub(super) request_method: &'a Method,
    pub(super) cache_policy: Option<&'a qpx_core::config::CachePolicyConfig>,
    pub(super) response_cache_bypass: bool,
    pub(super) request_headers_snapshot: Option<&'a qpx_core::http_message::Request<()>>,
    pub(super) cache_target_key: Option<&'a CacheRequestKey>,
    pub(super) cache_lookup_key: Option<&'a CacheRequestKey>,
    pub(super) revalidation_state: &'a mut Option<qpxd_cache::RevalidationState>,
    pub(super) cache_collapse_guard: &'a mut Option<qpxd_cache::RequestCollapseGuard>,
    pub(super) response_receipt: Option<CacheResponseReceipt>,
    pub(super) route_headers_for_response: Option<Arc<CompiledHeaderControl>>,
    pub(super) export_session: Option<&'a crate::exporter::ExportSession>,
    pub(super) template: Option<&'a ReverseRequestTemplate>,
    pub(super) replay_recorder: Option<&'a ReverseReplayRecorder>,
    pub(super) mirror_upstreams: &'a mut Vec<SelectedMirrorTarget>,
    pub(super) mirror: Option<bool>,
    pub(super) route_timeout: Duration,
    pub(super) proxy_name: &'a str,
    pub(super) http_modules: &'a mut crate::http::modules::HttpModuleExecution,
    pub(super) audit_ctx: &'a crate::http::dispatch::DispatchAuditContext,
    pub(super) policy_tags: &'a [String],
}

pub(super) async fn finalize_reverse_dispatch_response<R: ReverseTerminalResponse>(
    input: ReverseFinalizeResponseInput<'_>,
) -> Result<R> {
    let ReverseFinalizeResponseInput {
        response: mut resp,
        state,
        route,
        request_method,
        cache_policy,
        response_cache_bypass,
        request_headers_snapshot,
        cache_target_key,
        cache_lookup_key,
        revalidation_state,
        cache_collapse_guard,
        response_receipt,
        route_headers_for_response,
        export_session,
        template,
        replay_recorder,
        mirror_upstreams,
        mirror,
        route_timeout,
        proxy_name,
        http_modules,
        audit_ctx,
        policy_tags,
    } = input;
    resp = write_dispatch_cache_result(DispatchCacheWriteInput {
        response: resp,
        cache_policy,
        response_cache_bypass,
        request_headers_snapshot,
        cache_target_key,
        cache_lookup_key,
        revalidation_state: revalidation_state.take(),
        request_collapse_guard: cache_collapse_guard.take(),
        request_method,
        response_receipt,
        state,
    })
    .await?;
    resp = http_modules.prepare_downstream_response(resp).await?;
    finalize_response_with_headers_in_place(
        request_method,
        resp.version(),
        proxy_name,
        &mut resp,
        route_headers_for_response.as_deref(),
        false,
    );
    let mut resp = crate::http::capture::stream::emit_optional_response_for_export(
        R::from_finalized_owner(resp),
        &route.plan,
        export_session,
    )
    .await;
    if mirror.unwrap_or(true) && !mirror_upstreams.is_empty() {
        if let Some(template) = template {
            dispatch_mirrors(
                state.pools.clone(),
                template,
                std::mem::take(mirror_upstreams),
                route_timeout,
                route.policy.health.clone(),
                route.policy.lifecycle.clone(),
                route.upstream_trust.clone(),
                proxy_name,
            );
        } else if let Some(recorder) = replay_recorder.cloned() {
            let pools = state.pools.clone();
            let mirror_upstreams = std::mem::take(mirror_upstreams);
            let health_policy = route.policy.health.clone();
            let lifecycle = route.policy.lifecycle.clone();
            let upstream_trust = route.upstream_trust.clone();
            let proxy_name = proxy_name.to_owned();
            resp = dispatch_mirrors_after_response(resp, recorder, move |template| {
                dispatch_mirrors(
                    pools,
                    template.as_ref(),
                    mirror_upstreams,
                    route_timeout,
                    health_policy,
                    lifecycle,
                    upstream_trust,
                    proxy_name.as_str(),
                );
            });
        }
    }
    http_modules.on_logging(Some(resp.status()), None).await;
    annotate_dispatch_response(&mut resp, audit_ctx, DispatchOutcome::Allow, policy_tags);
    Ok(resp)
}

fn dispatch_mirrors_after_response<R>(
    response: R,
    recorder: ReverseReplayRecorder,
    dispatch: impl FnOnce(Arc<ReverseRequestTemplate>) + Send + 'static,
) -> R {
    tokio::spawn(async move {
        if let Some(template) = recorder.template().await {
            dispatch(template);
        }
    });
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use qpx_core::http_message::Request as OwnerRequest;
    use tokio::sync::oneshot::error::TryRecvError;
    use tokio::time::timeout;

    #[tokio::test]
    async fn primary_response_returns_before_mirror_template_is_ready() {
        let (mut source, body) = Body::channel_with_capacity(1);
        let request = OwnerRequest::from_http(
            http::Request::builder()
                .method(hyper::Method::PUT)
                .uri("http://example.test/upload")
                .header(http::header::CONTENT_LENGTH, "7")
                .body(body)
                .expect("request"),
        );
        let (first_attempt, recorder) =
            ReverseReplayRecorder::wrap_first_request(request, 1024, Duration::from_secs(1), 1);
        drop(first_attempt);

        let (template_tx, mut template_rx) = tokio::sync::oneshot::channel();
        let response = http::Response::builder()
            .status(http::StatusCode::PAYLOAD_TOO_LARGE)
            .body(Body::empty())
            .expect("response");
        let response = dispatch_mirrors_after_response(response, recorder, move |template| {
            let _ = template_tx.send(template.body_len());
        });

        assert_eq!(response.status(), http::StatusCode::PAYLOAD_TOO_LARGE);
        assert!(matches!(template_rx.try_recv(), Err(TryRecvError::Empty)));

        source
            .send_data(Bytes::from_static(b"partial"))
            .await
            .expect("upload chunk");
        drop(source);
        assert_eq!(
            timeout(Duration::from_secs(1), template_rx)
                .await
                .expect("mirror template completion")
                .expect("mirror callback"),
            7
        );
    }
}
