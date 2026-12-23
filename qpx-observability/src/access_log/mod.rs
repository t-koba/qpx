use crate::handler::RequestHandler;
use arc_swap::ArcSwapOption;
use http::{Request, StatusCode};
use qpx_core::config::AccessLogConfig;
use qpx_core::http_message::{Headers, Response};
use qpx_core::redaction::{
    redact_authority_userinfo, redact_request_target, redact_uri_query_keys,
};
use std::borrow::Cow;
use std::future::Future;
use std::net::SocketAddr;

use std::sync::Arc;

use std::time::Instant;
use tracing::Level;

/// Returns whether request access-log or OpenTelemetry processing is enabled.
pub fn access_log_service_required(config: &AccessLogConfig) -> bool {
    config.output.enabled || crate::otel_enabled()
}

/// Returns whether downstream response metadata is required by the access-log format.
///
/// Combined logs are produced from the request snapshot and response status only. Building and
/// attaching identity, policy, route, and destination metadata for that format would add request
/// processing cost without changing its output.
pub fn access_log_response_context_required(config: &AccessLogConfig) -> bool {
    config.output.enabled && !config.output.format.eq_ignore_ascii_case("combined")
}

/// Returns whether the raw HTTP/1.1 path may emit the configured combined log directly.
///
/// The direct writer is deliberately limited to the combined format. Structured logs and
/// tracing require the full request/response wrapper because they carry extensions and spans.
pub fn direct_combined_access_log_enabled(config: &AccessLogConfig) -> bool {
    config.output.enabled
        && config.output.format.eq_ignore_ascii_case("combined")
        && crate::logging::direct_combined_access_log_enabled()
}

/// Request handler wrapper that emits access logs and tracing spans.
#[derive(Debug, Clone)]
pub struct AccessLogService<S> {
    inner: S,
    remote_addr: SocketAddr,
    direct_remote_prefix: Arc<[u8]>,
    direct_template: Arc<ArcSwapOption<CombinedRequestTemplate>>,
    context: AccessLogContext,
    enabled: bool,
    combined: bool,
    exclude: Arc<[Arc<str>]>,
    redact_query_keys: Arc<[String]>,
    redact_headers: Arc<[String]>,
}

impl<S> AccessLogService<S> {
    fn call_with_otel_enabled<ReqBody, ResBody>(
        &self,
        req: Request<ReqBody>,
        should_trace: bool,
    ) -> impl Future<Output = Result<Response<ResBody>, S::Error>> + Send
    where
        S: RequestHandler<Request<ReqBody>, Response = Response<ResBody>>,
    {
        let direct_combined = self.combined && crate::logging::direct_combined_access_log_enabled();
        let should_log = self.enabled
            && (direct_combined || tracing::enabled!(target: "access_log", Level::INFO));
        let path = req.uri().path();
        let should_log = should_log && !self.is_excluded(path);

        let mut host = None;
        let mut user_agent = None;
        if should_trace || (should_log && !self.combined) {
            host = self.capture_header_value("host", req.headers().get(http::header::HOST));
        }
        if should_trace || (should_log && !direct_combined) {
            user_agent = self
                .capture_header_value("user-agent", req.headers().get(http::header::USER_AGENT));
        }

        let redacted_uri = (should_trace || (should_log && !direct_combined)).then(|| {
            redact_request_target(
                req.method().as_str(),
                &req.uri().to_string(),
                &self.redact_query_keys,
            )
        });

        let span = self.request_span(
            should_trace,
            &req,
            redacted_uri.as_deref(),
            host.as_ref(),
            user_agent.as_ref(),
        );

        let start = should_log.then(Instant::now);
        let direct_snapshot =
            (should_log && direct_combined).then(|| self.combined_request_template(&req));
        let snapshot = if should_log && !direct_combined {
            let referer = req.headers().get(http::header::REFERER).and_then(|v| {
                if self.header_is_redacted("referer") {
                    Some("<redacted>".to_string())
                } else {
                    v.to_str()
                        .ok()
                        .map(|s| redact_uri_query_keys(s, &self.redact_query_keys))
                }
            });
            Some(AccessLogSnapshot {
                remote_addr: self.remote_addr,
                kind: self.context.kind,
                name: self.context.name.clone(),
                method: req.method().clone(),
                uri: redacted_uri.unwrap_or_default(),
                version: req.version(),
                host: host.clone(),
                referer,
                user_agent: user_agent.clone(),
            })
        } else {
            None
        };

        let inner = if let Some(span) = span.as_ref() {
            let _enter = span.enter();
            self.inner.call(req)
        } else {
            self.inner.call(req)
        };

        AccessLogFuture {
            inner,
            active: should_log || should_trace,
            start,
            snapshot,
            direct_snapshot,
            span,
            combined: self.combined,
            direct_combined,
        }
    }

    fn request_span<B>(
        &self,
        should_trace: bool,
        req: &Request<B>,
        redacted_uri: Option<&str>,
        host: Option<&http::HeaderValue>,
        user_agent: Option<&http::HeaderValue>,
    ) -> Option<tracing::Span> {
        if !should_trace {
            return None;
        }

        use tracing_opentelemetry::OpenTelemetrySpanExt;

        let path = redact_request_target(
            req.method().as_str(),
            req.uri().path(),
            &self.redact_query_keys,
        );
        let span_name = format!("{} {} {}", self.context.kind, req.method().as_str(), path);
        let span = tracing::info_span!(
            target: "otel",
            "http",
            "otel.name" = span_name,
            "otel.kind" = "server",
            "http.request.method" = %req.method(),
            "url.full" = redacted_uri.unwrap_or(""),
            "url.path" = %path,
            "client.address" = %self.remote_addr.ip(),
            "client.port" = self.remote_addr.port(),
            "proxy.kind" = self.context.kind,
            "proxy.name" = %self.context.name,
            "http.request.header.host" = host.and_then(|value| value.to_str().ok()).unwrap_or(""),
            "user_agent.original" = header_utf8_or_empty(user_agent),
            "enduser.id" = tracing::field::Empty,
            "qpx.device_id" = tracing::field::Empty,
            "qpx.matched_rule" = tracing::field::Empty,
            "qpx.matched_route" = tracing::field::Empty,
            "qpx.policy_tags" = tracing::field::Empty,
            "qpx.decision_service_policy_id" = tracing::field::Empty,
            "http.response.status_code" = tracing::field::Empty,
        );
        let parent = crate::extract_trace_context(req.headers());
        let _ = span.set_parent(parent);
        Some(span)
    }

    /// Creates an access-log wrapper around an inner handler.
    pub fn new(
        inner: S,
        remote_addr: SocketAddr,
        context: AccessLogContext,
        config: &AccessLogConfig,
    ) -> Self {
        let exclude = config
            .exclude
            .iter()
            .map(|p| Arc::<str>::from(p.as_str()))
            .collect::<Vec<_>>()
            .into();
        Self {
            inner,
            remote_addr,
            direct_remote_prefix: Arc::from(format!("{remote_addr} - - [").into_bytes()),
            direct_template: Arc::new(ArcSwapOption::empty()),
            context,
            enabled: config.output.enabled,
            combined: config.output.format.eq_ignore_ascii_case("combined"),
            exclude,
            redact_query_keys: Arc::from(config.redact.query_keys.clone()),
            redact_headers: Arc::from(
                config
                    .redact
                    .headers
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect::<Vec<_>>(),
            ),
        }
    }

    fn header_is_redacted(&self, name: &str) -> bool {
        self.redact_headers.iter().any(|header| header == name)
    }

    /// Applies configured whole-header redaction at capture time, so every
    /// emission path (combined template, structured log, span) honors
    /// `redact.headers`. The `<redacted>` marker matches the capture
    /// pipeline's header-redaction marker.
    fn capture_header_value(
        &self,
        name: &str,
        value: Option<&http::HeaderValue>,
    ) -> Option<http::HeaderValue> {
        value.map(|raw| {
            if self.header_is_redacted(name) {
                http::HeaderValue::from_static("<redacted>")
            } else if name == "host" || name == "referer" {
                raw.to_str()
                    .ok()
                    .and_then(|value| {
                        let redacted = redact_uri_query_keys(value, &self.redact_query_keys);
                        let redacted = if name == "host" {
                            redact_authority_userinfo(&redacted)
                        } else {
                            redacted
                        };
                        http::HeaderValue::from_str(&redacted).ok()
                    })
                    .unwrap_or_else(|| http::HeaderValue::from_static("<redacted>"))
            } else {
                raw.clone()
            }
        })
    }

    fn is_excluded(&self, path: &str) -> bool {
        self.exclude.iter().any(|p| path.starts_with(p.as_ref()))
    }

    fn combined_request_template<ReqBody>(
        &self,
        request: &Request<ReqBody>,
    ) -> Arc<CombinedRequestTemplate> {
        let referer =
            self.capture_header_value("referer", request.headers().get(http::header::REFERER));
        let user_agent = self.capture_header_value(
            "user-agent",
            request.headers().get(http::header::USER_AGENT),
        );
        if let Some(template) = self.direct_template.load_full()
            && template.matches(request, referer.as_ref(), user_agent.as_ref())
        {
            return template;
        }
        let template = Arc::new(CombinedRequestTemplate::build(
            request,
            referer.as_ref(),
            user_agent.as_ref(),
            self.direct_remote_prefix.clone(),
            &self.redact_query_keys,
        ));
        self.direct_template.store(Some(template.clone()));
        template
    }
}

impl<S, ReqBody, ResBody> RequestHandler<Request<ReqBody>> for AccessLogService<S>
where
    S: RequestHandler<Request<ReqBody>, Response = Response<ResBody>>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;

    fn call(
        &self,
        req: Request<ReqBody>,
    ) -> impl Future<Output = Result<Response<ResBody>, S::Error>> + Send {
        self.call_with_otel_enabled(req, crate::otel_enabled())
    }
}

impl<S> AccessLogService<S> {
    /// Emits a combined access record for a response produced outside the request wrapper.
    ///
    /// Raw HTTP/1.1 origin responses intentionally bypass the generic dispatch stack. This
    /// method preserves the exact combined-log format and exclusion/redaction rules without
    /// constructing a second response body or tracing span.
    pub fn record_direct_combined_status(
        &self,
        request: &Request<()>,
        status: StatusCode,
        bytes_out: u64,
        started: Instant,
    ) {
        if !direct_combined_access_log_enabled_from_service(self)
            || self.is_excluded(request.uri().path())
        {
            return;
        }
        let completed = Instant::now();
        let snapshot = self.combined_request_template(request);
        let _ = emit_direct_combined_access_log(
            &snapshot,
            status,
            completed.saturating_duration_since(started),
            completed,
            bytes_out,
        );
    }
}

fn direct_combined_access_log_enabled_from_service<S>(service: &AccessLogService<S>) -> bool {
    service.enabled && service.combined && crate::logging::direct_combined_access_log_enabled()
}

mod combined_format;
mod context;
pub use context::*;

use self::combined_format::*;

mod future;
pub use future::*;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod regression_tests;

#[cfg(test)]
mod header_redaction_tests;

#[cfg(test)]
mod userinfo_output_tests;
