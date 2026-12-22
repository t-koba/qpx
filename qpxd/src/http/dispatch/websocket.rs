use crate::upstream::http1::{WebsocketProxyConfig, proxy_websocket_http1_owned};
use anyhow::Result;
use qpx_core::http_message::{Request as OwnerRequest, Response as OwnerResponse};
use qpx_http::body::Body;
use std::time::Duration;

pub(crate) struct DispatchWebsocketProxyInput<'a> {
    pub(crate) req: OwnerRequest<Body>,
    pub(crate) upstream_proxy: Option<&'a crate::upstream::pool::ResolvedUpstreamProxy>,
    pub(crate) direct_connect_authority: &'a str,
    pub(crate) direct_host_header: &'a str,
    pub(crate) timeout_dur: Duration,
    pub(crate) upgrade_wait_timeout: Duration,
    pub(crate) tunnel_idle_timeout: Duration,
    pub(crate) tunnel_label: &'static str,
    pub(crate) upstream_context: &'a str,
    pub(crate) direct_context: &'a str,
    pub(crate) max_header_bytes: usize,
    pub(crate) export_session: Option<&'a crate::exporter::ExportSession>,
}

pub(crate) async fn proxy_dispatch_websocket_http1(
    input: DispatchWebsocketProxyInput<'_>,
) -> Result<OwnerResponse<Body>> {
    let DispatchWebsocketProxyInput {
        req,
        upstream_proxy,
        direct_connect_authority,
        direct_host_header,
        timeout_dur,
        upgrade_wait_timeout,
        tunnel_idle_timeout,
        tunnel_label,
        upstream_context,
        direct_context,
        max_header_bytes,
        export_session,
    } = input;
    if let Some(session) = export_session {
        let preview = crate::exporter::serialize_request_preview_async(&req).await;
        session.emit_plaintext(true, &preview);
    }
    proxy_websocket_http1_owned(
        req,
        WebsocketProxyConfig {
            upstream_proxy,
            direct_connect_authority,
            direct_host_header,
            timeout_dur,
            upgrade_wait_timeout,
            tunnel_idle_timeout,
            tunnel_label,
            upstream_context,
            direct_context,
            max_header_bytes,
        },
    )
    .await
}

pub(crate) fn emit_dispatch_websocket_response_preview<
    R: crate::http::response_carrier::ResponseCarrier,
>(
    export_session: Option<&crate::exporter::ExportSession>,
    response: &R,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let session = export_session.cloned();
    let preview = crate::exporter::serialize_response_preview_async(response);
    async move {
        let Some(session) = session else {
            return;
        };
        let preview = preview.await;
        session.emit_plaintext(false, &preview);
    }
}
