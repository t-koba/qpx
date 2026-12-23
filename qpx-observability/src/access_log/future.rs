use super::combined_format::{
    AccessLogSnapshot, CombinedRequestTemplate, declared_response_bytes,
    emit_direct_combined_access_log,
};
use super::{RequestLogContext, RpcLogContext, header_utf8_or_empty, joined_or_empty};
use qpx_core::http_message::Response;
use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

/// Future returned by [`AccessLogService`](super::AccessLogService).
#[derive(Debug)]
pub struct AccessLogFuture<F> {
    pub(super) inner: F,
    pub(super) active: bool,
    pub(super) start: Option<Instant>,
    pub(super) snapshot: Option<AccessLogSnapshot>,
    pub(super) direct_snapshot: Option<Arc<CombinedRequestTemplate>>,
    pub(super) span: Option<tracing::Span>,
    pub(super) combined: bool,
    pub(super) direct_combined: bool,
}

/// Records HTTP result attributes on the request span.
///
/// Shared by the direct-combined fast path and the common completion path so
/// enabling combined access logs never changes tracing semantics: handler
/// polls run under the HTTP server span and status/identity/error attributes
/// are recorded on both paths.
fn record_http_result_on_span<B, E>(span: Option<&tracing::Span>, result: &Result<Response<B>, E>) {
    let Some(span) = span else {
        return;
    };
    use opentelemetry::trace::Status;
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    match result {
        Ok(resp) => {
            let status = resp.status().as_u16();
            span.record("http.response.status_code", status);
            if let Some(ctx) = resp.extensions().get::<RequestLogContext>() {
                if let Some(subject) = ctx.subject.as_deref() {
                    span.record("enduser.id", subject);
                }
                if let Some(device_id) = ctx.device_id.as_deref() {
                    span.record("qpx.device_id", device_id);
                }
                if let Some(rule) = ctx.matched_rule.as_deref() {
                    span.record("qpx.matched_rule", rule);
                }
                if let Some(route) = ctx.matched_route.as_deref() {
                    span.record("qpx.matched_route", route);
                }
                if let Some(policy_id) = ctx.decision_service_policy_id.as_deref() {
                    span.record("qpx.decision_service_policy_id", policy_id);
                }
                if !ctx.policy_tags.is_empty() {
                    let policy_tags = joined_or_empty(&ctx.policy_tags);
                    span.record("qpx.policy_tags", policy_tags.as_ref());
                }
            }
            if status >= 500 {
                span.set_status(Status::error(format!("HTTP {status}")));
            }
        }
        Err(_) => {
            span.set_status(Status::error("request failed"));
        }
    }
}

impl<F, B, E> Future for AccessLogFuture<F>
where
    F: Future<Output = Result<Response<B>, E>>,
{
    type Output = Result<Response<B>, E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.active {
            // SAFETY: `AccessLogFuture` is pinned and `inner` is never moved.
            return unsafe { self.as_mut().map_unchecked_mut(|state| &mut state.inner) }.poll(cx);
        }
        let direct_combined = self.as_ref().get_ref().direct_combined;
        if direct_combined {
            let span = {
                // SAFETY: `AccessLogFuture` is pinned, and accessing the non-pinned span
                // field does not move the pinned `inner` future.
                let this = unsafe { self.as_mut().get_unchecked_mut() };
                this.span.clone()
            };
            // SAFETY: `AccessLogFuture` is pinned and `inner` is never moved.
            let inner = unsafe { self.as_mut().map_unchecked_mut(|state| &mut state.inner) };
            // Enter the HTTP server span so async handler polls keep their trace
            // context and downstream propagation, as on the common path.
            let entered = span.as_ref().map(|span| span.enter());
            let polled = inner.poll(cx);
            drop(entered);
            if let Poll::Ready(result) = &polled {
                record_http_result_on_span(span.as_ref(), result);
                // SAFETY: polling is complete, and bookkeeping fields are not
                // structurally pinned.
                let this = unsafe { self.as_mut().get_unchecked_mut() };
                if let (Some(start), Some(snapshot), Ok(response)) =
                    (this.start.take(), this.direct_snapshot.take(), result)
                {
                    let completed = Instant::now();
                    let bytes_out = declared_response_bytes(response.headers());
                    let _ = emit_direct_combined_access_log(
                        &snapshot,
                        response.status(),
                        completed.saturating_duration_since(start),
                        completed,
                        bytes_out,
                    );
                }
            }
            return polled;
        }
        let span = {
            // SAFETY: `AccessLogFuture` is pinned, and accessing the non-pinned span field
            // does not move the pinned `inner` future.
            let this = unsafe { self.as_mut().get_unchecked_mut() };
            this.span.clone()
        };

        // SAFETY: we never move `inner` after being pinned.
        let inner = unsafe { self.as_mut().map_unchecked_mut(|s| &mut s.inner) };
        let entered = span.as_ref().map(|span| span.enter());
        let polled = inner.poll(cx);
        drop(entered);

        match polled {
            Poll::Ready(result) => {
                // SAFETY: polling is complete, and mutating bookkeeping fields does not move
                // the pinned `inner` future.
                let this = unsafe { self.as_mut().get_unchecked_mut() };
                record_http_result_on_span(span.as_ref(), &result);
                if let (Some(start), Some(snapshot), Ok(resp)) =
                    (this.start.take(), this.snapshot.take(), &result)
                {
                    let elapsed = start.elapsed();
                    let latency_ms = (elapsed.as_micros() as f64) / 1000.0;
                    let bytes_out = declared_response_bytes(resp.headers());
                    let direct_combined = false;
                    if this.combined && !direct_combined {
                        tracing::info!(
                            target: "access_log",
                            remote = %snapshot.remote_addr,
                            method = %snapshot.method,
                            uri = %snapshot.uri,
                            version = ?snapshot.version,
                            status = resp.status().as_u16(),
                            latency_ms = latency_ms,
                            bytes_out = bytes_out,
                            referer = snapshot.referer.as_deref().unwrap_or(""),
                            user_agent = header_utf8_or_empty(snapshot.user_agent.as_ref()),
                        );
                    } else if !this.combined {
                        let req_ctx = resp.extensions().get::<RequestLogContext>().cloned();
                        let rpc_ctx = resp.extensions().get::<RpcLogContext>().cloned();
                        let rpc_stream_duration_ms = rpc_ctx
                            .as_ref()
                            .and_then(|ctx| ctx.stream_duration_ms)
                            .unwrap_or(elapsed.as_millis() as u64);
                        if let Some(rpc) = rpc_ctx.as_ref()
                            && matches!(
                                rpc.protocol.as_deref(),
                                Some("grpc" | "grpc_web" | "connect")
                            )
                        {
                            crate::metrics::grpc_stream_duration_seconds(
                                snapshot.name.as_ref(),
                                rpc.protocol.clone().unwrap_or_default(),
                                rpc.streaming
                                    .clone()
                                    .unwrap_or_else(|| "unknown".to_string()),
                                elapsed.as_secs_f64(),
                            );
                        }
                        let groups = req_ctx
                            .as_ref()
                            .map(|ctx| joined_or_empty(&ctx.groups))
                            .unwrap_or(Cow::Borrowed(""));
                        let posture = req_ctx
                            .as_ref()
                            .map(|ctx| joined_or_empty(&ctx.posture))
                            .unwrap_or(Cow::Borrowed(""));
                        let policy_tags = req_ctx
                            .as_ref()
                            .map(|ctx| joined_or_empty(&ctx.policy_tags))
                            .unwrap_or(Cow::Borrowed(""));
                        tracing::info!(
                            target: "access_log",
                            kind = snapshot.kind,
                            name = %snapshot.name,
                            remote = %snapshot.remote_addr,
                            method = %snapshot.method,
                            uri = %snapshot.uri,
                            version = ?snapshot.version,
                            status = resp.status().as_u16(),
                            latency_ms = latency_ms,
                            bytes_out = bytes_out,
                            host = snapshot
                                .host
                                .as_ref()
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or(""),
                            referer = snapshot.referer.as_deref().unwrap_or(""),
                            user_agent = header_utf8_or_empty(snapshot.user_agent.as_ref()),
                            subject = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.subject.as_deref())
                                .unwrap_or(""),
                            groups = %groups,
                            device_id = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.device_id.as_deref())
                                .unwrap_or(""),
                            posture = %posture,
                            tenant = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.tenant.as_deref())
                                .unwrap_or(""),
                            auth_strength = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.auth_strength.as_deref())
                                .unwrap_or(""),
                            idp = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.idp.as_deref())
                                .unwrap_or(""),
                            identity_source = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.identity_source.as_deref())
                                .unwrap_or(""),
                            policy_tags = %policy_tags,
                            decision_service_policy_id = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.decision_service_policy_id.as_deref())
                                .unwrap_or(""),
                            matched_rule = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.matched_rule.as_deref())
                                .unwrap_or(""),
                            matched_route = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.matched_route.as_deref())
                                .unwrap_or(""),
                            destination_trace = req_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.destination_trace.as_deref())
                                .unwrap_or(""),
                            rpc_protocol = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.protocol.as_deref())
                                .unwrap_or(""),
                            rpc_service = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.service.as_deref())
                                .unwrap_or(""),
                            rpc_method = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.method.as_deref())
                                .unwrap_or(""),
                            rpc_streaming = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.streaming.as_deref())
                                .unwrap_or(""),
                            rpc_status = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.status.as_deref())
                                .unwrap_or(""),
                            rpc_message_size = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.message_size)
                                .unwrap_or(0),
                            rpc_message = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.message.as_deref())
                                .unwrap_or(""),
                            rpc_request_message_count = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.request_message_count)
                                .unwrap_or(0),
                            rpc_response_message_count = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.response_message_count)
                                .unwrap_or(0),
                            rpc_request_message_bytes = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.request_message_bytes)
                                .unwrap_or(0),
                            rpc_response_message_bytes = rpc_ctx
                                .as_ref()
                                .and_then(|ctx| ctx.response_message_bytes)
                                .unwrap_or(0),
                            rpc_stream_duration_ms = rpc_stream_duration_ms,
                        );
                    }
                }
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
