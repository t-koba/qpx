use crate::http::modules::Body as ModuleBody;
use crate::runtime::RuntimeState;
use crate::upstream::origin::{HttpOriginOptions, OriginEndpoint, proxy_http_with_options};
use anyhow::{Result, anyhow};
use http::header::HOST;
use http::{Extensions, HeaderName, HeaderValue, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::{
    HeaderTransferMode, HeaderTransferPatch, OrdinaryHeaderName, Request as OwnerRequest,
    Response as OwnerResponse,
};
use qpx_http::body::Body;
use qpxd_cache::{CacheRequestKey, purge_cache_key};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;

use super::response::HttpModuleResponse;
use super::session::{HttpModuleSession, HttpModuleSessionInit, ModuleRequestAuthority};
use super::views::{FrozenRequestSnapshot, HttpModuleRequestView, ModuleResponseCarrier};

/// Per-request state passed to [`crate::module_api::HttpModule::call`] with
/// routing metadata, mutable extensions, response-header queueing, and
/// subrequest helpers.
pub struct HttpModuleContext {
    pub(super) request_authority: Option<ModuleRequestAuthority>,
    pub(super) runtime: Arc<RuntimeState>,
    pub(super) session: HttpModuleSession,
}

impl HttpModuleContext {
    pub(crate) fn new(runtime: Arc<RuntimeState>, init: HttpModuleSessionInit<'_>) -> Self {
        Self {
            request_authority: None,
            runtime,
            session: HttpModuleSession::new(init),
        }
    }

    pub(crate) fn sync_frozen_request(&mut self, req: &OwnerRequest<Body>) -> bool {
        if self
            .session
            .request
            .as_ref()
            .is_some_and(|snapshot| snapshot.matches_request(req))
        {
            return false;
        }
        self.session.request = Some(FrozenRequestSnapshot::from_request(req));
        true
    }

    pub(super) fn remember_request_header(&mut self, patch: HeaderTransferPatch) {
        if let Some(request) = self.session.request.as_mut() {
            patch.apply(&mut request.headers, HeaderTransferMode::Replace);
        }
    }

    pub(super) fn set_response_status(&mut self, status: StatusCode) {
        self.session.response_status = Some(status);
    }

    pub(super) fn apply_pending_response_headers<R: ModuleResponseCarrier>(
        &mut self,
        response: &mut R,
    ) {
        for patch in self.session.pending_response_headers.drain(..) {
            response.apply_header_patch(patch);
        }
    }

    /// Returns the proxy kind (`forward`, `reverse`, `transparent`, or
    /// `mitm`).
    pub fn proxy_kind(&self) -> &'static str {
        self.session.proxy_kind.as_str()
    }

    /// Returns the configured proxy edge name.
    pub fn proxy_name(&self) -> &str {
        self.session.proxy_name.as_str()
    }

    /// Returns the listener or reverse-edge scope name.
    pub fn scope_name(&self) -> &str {
        self.session.scope_name.as_str()
    }

    /// Returns the reverse route name, when present.
    pub fn route_name(&self) -> Option<&str> {
        self.session.route_name.as_deref()
    }

    /// Returns the client peer IP address.
    pub fn remote_ip(&self) -> IpAddr {
        self.session.remote_ip
    }

    /// Returns the TLS SNI host, when present.
    pub fn sni(&self) -> Option<&str> {
        self.session.sni.as_deref()
    }

    /// Returns the authenticated identity user, when present.
    pub fn identity_user(&self) -> Option<&str> {
        self.session.identity_user.as_deref()
    }

    /// Returns the captured request-head view when request snapshotting is
    /// enabled.
    pub fn frozen_request(&self) -> Option<HttpModuleRequestView<'_>> {
        self.session
            .request
            .as_ref()
            .map(HttpModuleRequestView::from_frozen)
    }

    /// Returns the current response status, once known.
    pub fn response_status(&self) -> Option<StatusCode> {
        self.session.response_status
    }

    /// Returns the cache policy applied to this request, when present.
    pub fn cache_policy(&self) -> Option<&CachePolicyConfig> {
        self.session.cache_policy.as_ref()
    }

    /// Returns the default scheme used to build cache keys for this request,
    /// when known.
    pub fn cache_default_scheme(&self) -> Option<&str> {
        self.session.cache_default_scheme.as_deref()
    }

    /// Returns per-request module extension storage shared across stages.
    pub fn extensions(&self) -> &Extensions {
        &self.session.extensions
    }

    /// Returns mutable per-request module extension storage.
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.session.extensions
    }

    pub(crate) fn runtime_state(&self) -> &RuntimeState {
        &self.runtime
    }

    /// Queues a caller-supplied header for owner-managed response insertion.
    ///
    /// The value is an input only: this method returns no stored or displaced
    /// value. When pending entries are applied, later entries with the same
    /// name replace earlier ones, matching `HeaderMap::insert` semantics.
    pub fn queue_response_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.session
            .pending_response_headers
            .push(HeaderTransferPatch::literal(name, value));
    }

    /// Sends a caller-owned absolute-form request, returning an opaque module response.
    ///
    /// The `OwnerRequest` input is consumed; the returned envelope imports the library
    /// transport response without reading, buffering or cloning its body.
    ///
    /// ```compile_fail
    /// use qpx_core::http_message::Request;
    /// use qpxd::module_api::{Body, HttpModuleContext};
    /// async fn cannot_read_raw_headers(ctx: &HttpModuleContext) {
    ///     let response = ctx
    ///         .send_absolute_request(Request::new(Body::empty()))
    ///         .await
    ///         .expect("response");
    ///     let _ = response.headers();
    /// }
    /// ```
    /// ```compile_fail
    /// use qpx_core::http_message::Request;
    /// use qpxd::module_api::HttpModuleContext;
    /// async fn no_transport_body(ctx: &HttpModuleContext) {
    ///     let _ = ctx.send_absolute_request(Request::new(qpx_http::body::Body::empty())).await;
    /// }
    /// ```
    /// Raw transport requests cannot bypass the request owner:
    /// ```compile_fail
    /// use qpxd::module_api::{Body, HttpModuleContext};
    /// async fn no_raw_request(ctx: &HttpModuleContext) {
    ///     let _ = ctx.send_absolute_request(http::Request::new(Body::empty())).await;
    /// }
    /// ```
    pub async fn send_absolute_request(
        &self,
        req: OwnerRequest<ModuleBody>,
    ) -> Result<HttpModuleResponse> {
        let mut req = req.map_body(ModuleBody::into_transport);
        crate::http::protocol::l7::mark_module_request_body_replaced(&mut req);
        self.send_absolute_request_inner(req)
            .await
            .map(HttpModuleResponse::from_owner)
    }

    pub(crate) async fn send_absolute_request_inner(
        &self,
        req: OwnerRequest<Body>,
    ) -> Result<OwnerResponse<Body>> {
        let url = req.uri().to_string();
        let origin = OriginEndpoint::direct(url.as_str());
        self.send_origin_request(req, &origin).await
    }

    /// Sends a caller-owned absolute-form request to a pinned address.
    ///
    /// `connect_addr` is the physical socket while the request URI authority and
    /// logical port stay the Host/TLS identity. The response is wrapped opaquely
    /// without reading, buffering or cloning its body.
    pub async fn send_absolute_request_to_addr(
        &self,
        req: OwnerRequest<ModuleBody>,
        connect_addr: SocketAddr,
    ) -> Result<HttpModuleResponse> {
        let mut req = req.map_body(ModuleBody::into_transport);
        crate::http::protocol::l7::mark_module_request_body_replaced(&mut req);
        self.send_absolute_request_to_addr_inner(req, vec![connect_addr])
            .await
            .map(HttpModuleResponse::from_owner)
    }

    pub(crate) async fn send_absolute_request_to_addr_inner(
        &self,
        req: OwnerRequest<Body>,
        connect_addrs: Vec<SocketAddr>,
    ) -> Result<OwnerResponse<Body>> {
        // Policy already validated every candidate. The candidate list
        // travels with the origin, so the dial that actually sends the
        // request staggers over it (no re-resolution, no throwaway probe
        // connection).
        let uri = req.uri();
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| anyhow!("subrequest URL missing scheme"))?;
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("subrequest URL missing host"))?;
        let logical_port = uri.port_u16().unwrap_or(match scheme {
            "http" => 80,
            "https" => 443,
            _ => 443,
        });
        let url = uri.to_string();
        let origin = OriginEndpoint::discovered_pinned(
            url.as_str(),
            &connect_addrs,
            host.to_string(),
            logical_port,
            host.to_string(),
        )?;
        self.send_origin_request(req, &origin).await
    }

    async fn send_origin_request(
        &self,
        req: OwnerRequest<Body>,
        origin: &OriginEndpoint,
    ) -> Result<OwnerResponse<Body>> {
        let options = self.upstream_options();
        let (response, _) = tokio::time::timeout(
            options.timeout,
            proxy_http_with_options(
                &self.runtime.pools,
                req,
                origin,
                self.session.proxy_name.as_str(),
                None,
                options,
            ),
        )
        .await
        .map_err(|_| anyhow!("upstream HTTP request timed out"))??;
        Ok(response)
    }

    fn upstream_options(&self) -> HttpOriginOptions<'static> {
        let timeouts = &self.runtime.plan.limits.timeouts;
        HttpOriginOptions {
            timeout: timeouts.upstream_body_read_timeout(),
            response_body_read_timeout: timeouts.upstream_body_read_timeout(),
            request_write_idle_timeout: timeouts.idle_timeout(),
            connection_pool: None,
            cache_started: None,
        }
    }

    /// Builds the cache key for a module request view.
    ///
    /// Normalization stays owned by `CacheRequestKey::for_target`. Only the
    /// method, target and first Host value are needed, for live and frozen views.
    pub fn cache_request_key(
        &self,
        request: &HttpModuleRequestView<'_>,
    ) -> Result<Option<CacheRequestKey>> {
        let Some(_) = self.session.cache_policy.as_ref() else {
            return Ok(None);
        };
        let default_scheme = self
            .session
            .cache_default_scheme
            .as_deref()
            .ok_or_else(|| anyhow!("cache purge missing default scheme"))?;
        // The cache owner needs only method, target and the first Host value.
        // Adapt borrowed head fields without exposing transport body storage.
        let mut minimal = OwnerRequest::new(());
        *minimal.method_mut() = request.method().clone();
        *minimal.uri_mut() = request.uri().clone();
        if let Ok(host) = OrdinaryHeaderName::try_from(HOST)
            && let Some(value) = request.headers().get(&host).cloned()
        {
            minimal.headers_mut().insert(host, value);
        }
        CacheRequestKey::for_target(&minimal, default_scheme)
    }

    /// Purges all cached method groups for `key` under this request's cache
    /// policy, returning `false` when no cache policy applies.
    pub async fn purge_cache_target(&self, key: &CacheRequestKey) -> Result<bool> {
        let Some(policy) = self.session.cache_policy.clone() else {
            return Ok(false);
        };
        let backends = self.runtime.cache.backends.clone();
        let _ = purge_cache_key(key, &policy, &backends).await?;
        Ok(true)
    }
}
