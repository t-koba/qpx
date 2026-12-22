use super::execution::subrequest::SubrequestModule;
use super::execution::template::{compile_template, render_template};
use super::*;
use crate::runtime::Runtime;
use bytes::Bytes;
use http::header::{HOST, LOCATION};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use qpx_core::config::{
    Config, HttpModuleConfig, RuntimeConfig, SubrequestModuleConfig, SubrequestPhase,
};
use qpx_core::http_message::{OrdinaryHeaderName, Request as OwnerRequest};
use qpx_http::body::Body;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use qpx_http::protocol::finalization::FinalizeResponse;

#[cfg(test)]
mod body;

#[cfg(test)]
mod facade;

#[cfg(test)]
mod lifecycle;

#[cfg(test)]
mod owner_hooks;

#[cfg(test)]
mod request_preparation;

#[cfg(test)]
mod subrequest;

fn finalize_get<R: FinalizeResponse<Body = Body>>(response: &mut R) {
    crate::http::protocol::l7::finalize_response_in_place(
        &Method::GET,
        http::Version::HTTP_11,
        "qpx",
        response,
        false,
    );
}

async fn body_bytes(body: Body) -> Bytes {
    qpx_http::body::to_bytes(body).await.expect("body")
}

fn module_test_runtime() -> Runtime {
    module_test_runtime_with_config(RuntimeConfig::default())
}

fn module_test_runtime_with_config(runtime: RuntimeConfig) -> Runtime {
    Runtime::new(Config {
        runtime,
        security: qpx_core::config::SecurityConfig::default(),
        ..Config::default()
    })
    .expect("runtime")
}

pub(super) fn module_test_context() -> HttpModuleContext {
    module_test_context_with_identity(Some("alice"))
}

pub(super) fn module_test_context_with_identity(identity_user: Option<&str>) -> HttpModuleContext {
    module_test_context_for_runtime(module_test_runtime(), identity_user)
}

fn module_test_context_for_runtime(
    runtime: Runtime,
    identity_user: Option<&str>,
) -> HttpModuleContext {
    let mut init = test_session_init(crate::http::dispatch::ProxyKind::Forward);
    init.sni = Some("example.com");
    init.identity_user = identity_user;
    init.cache_default_scheme = None;
    HttpModuleContext::new(runtime.state(), init)
}

fn test_session_init<'a>(
    proxy_kind: crate::http::dispatch::ProxyKind,
) -> HttpModuleSessionInit<'a> {
    HttpModuleSessionInit {
        proxy_kind,
        proxy_name: "test-proxy",
        scope_name: "test-scope",
        route_name: Some("test-route"),
        remote_ip: "127.0.0.1".parse::<IpAddr>().expect("ip"),
        sni: None,
        identity_user: None,
        cache_policy: None,
        cache_default_scheme: Some("http"),
    }
}

fn subrequest_config(url: &str) -> SubrequestModuleConfig {
    SubrequestModuleConfig {
        name: "authz".to_string(),
        phase: SubrequestPhase::RequestHeaders,
        url: url.to_string(),
        method: None,
        timeout_ms: None,
        max_response_bytes: Some(1024),
        allowed_schemes: vec!["http".to_string(), "https".to_string()],
        allowed_hosts: vec![
            "auth.example.com".to_string(),
            "203.0.113.10".to_string(),
            "127.0.0.1".to_string(),
        ],
        deny_redirects: false,
        deny_private_ip_redirects: true,
        pass_headers: Vec::new(),
        request_headers: HashMap::new(),
        copy_response_headers_to_request: Vec::new(),
        copy_response_headers_to_response: Vec::new(),
        response_mode: None,
    }
}

/// The predicate probe uses one request shape; `with_probe` toggles the
/// header the probe predicates look for.
fn predicate_request(with_probe: bool) -> OwnerRequest<Body> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/resource");
    if with_probe {
        builder = builder.header("x-probe", "1");
    }
    OwnerRequest::from_http(builder.body(Body::empty()).expect("request"))
}

fn predicate_response(with_probe: bool) -> Response<Body> {
    let mut builder = Response::builder().status(StatusCode::OK);
    if with_probe {
        builder = builder.header("x-probe", "1");
    }
    builder.body(Body::empty()).expect("response")
}

struct PredicateProbeModule;

#[async_trait::async_trait]
impl HttpModule for PredicateProbeModule {
    fn capabilities(&self) -> HttpModuleCapabilities {
        HttpModuleCapabilities::headers_only(ModuleStages::REQUEST_HEADERS)
    }

    fn applies_to_request_headers(&self, request: &HttpModuleRequestView<'_>) -> bool {
        request.has_header(&HeaderName::from_static("x-probe"))
    }

    fn is_inactive_for_request(&self, request: &HttpModuleRequestView<'_>) -> bool {
        !request.has_header(&HeaderName::from_static("x-probe"))
    }

    fn applies_to_downstream_response(
        &self,
        _ctx: &HttpModuleContext,
        response: &HttpModuleResponseView<'_>,
    ) -> bool {
        response.status() == StatusCode::OK
            && response.has_header(&HeaderName::from_static("x-probe"))
    }

    async fn call<'a>(
        &self,
        _stage: HttpModuleStage,
        _ctx: &mut HttpModuleContext,
        event: HttpModuleEvent<'a>,
    ) -> anyhow::Result<HttpModuleEvent<'a>> {
        Ok(event)
    }
}

fn cache_test_context(
    policy: Option<qpx_core::config::CachePolicyConfig>,
    default_scheme: Option<&str>,
) -> HttpModuleContext {
    let mut init = test_session_init(crate::http::dispatch::ProxyKind::Forward);
    init.cache_policy = policy;
    init.cache_default_scheme = default_scheme;
    HttpModuleContext::new(module_test_runtime().state(), init)
}

fn cache_key_parts(key: &qpxd_cache::CacheRequestKey) -> (String, String, String, String) {
    (
        key.method.to_string(),
        key.scheme.to_string(),
        key.authority.to_string(),
        key.path_and_query.to_string(),
    )
}

/// Trailer fields shared by the finalization tests: two protocol-owned names
/// that must be dropped, one RPC name that must survive, and duplicate
/// application values that must keep their order.
const MODULE_TEST_TRAILER_FIELDS: &[(&str, &str)] = &[
    ("content-length", "999"),
    ("host", "forbidden.example"),
    ("grpc-status", "0"),
    ("x-allowed", "first"),
    ("x-allowed", "second"),
];

fn module_test_trailers() -> super::Trailers {
    let mut trailers = super::Trailers::new();
    for &(name, value) in MODULE_TEST_TRAILER_FIELDS {
        trailers.append(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    trailers
}

fn module_test_trailer_map() -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    for &(name, value) in MODULE_TEST_TRAILER_FIELDS {
        trailers.append(name, HeaderValue::from_static(value));
    }
    trailers
}

fn module_test_chunks() -> Vec<Bytes> {
    vec![
        Bytes::from_static(b"first-data"),
        Bytes::from_static(b"second-data"),
    ]
}

async fn assert_module_finalized_trailers(response: super::HttpModuleResponse) {
    let mut response = response.into_owner().into_http_for_library();
    assert!(
        !response.body().trailers_are_sanitized(),
        "module re-entry must clear trust"
    );
    finalize_get(&mut response);
    let body = response.body_mut();
    assert_eq!(body.data().await.unwrap().unwrap(), "first-data");
    assert_eq!(body.data().await.unwrap().unwrap(), "second-data");
    assert!(body.data().await.is_none());
    let trailers = body.trailers().await.unwrap().expect("trailers");
    assert!(!trailers.contains_key(http::header::CONTENT_LENGTH));
    assert!(!trailers.contains_key(http::header::HOST));
    assert_eq!(trailers["grpc-status"], "0");
    let allowed = trailers.get_all("x-allowed").iter().collect::<Vec<_>>();
    assert_eq!(allowed, ["first", "second"]);
    assert!(body.data().await.is_none());
}

struct ReplacingBodyFactory;

impl HttpModuleFactory for ReplacingBodyFactory {
    fn build(&self, _spec: &HttpModuleConfig) -> anyhow::Result<Arc<dyn HttpModule>> {
        Ok(Arc::new(ReplacingBodyModule))
    }
}

struct ReplacingBodyModule;

#[async_trait::async_trait]
impl HttpModule for ReplacingBodyModule {
    fn capabilities(&self) -> HttpModuleCapabilities {
        HttpModuleCapabilities {
            stages: ModuleStages::UPSTREAM_REQUEST,
            body_access: BodyAccess::Streaming,
            ..HttpModuleCapabilities::default()
        }
    }

    async fn call<'a>(
        &self,
        stage: HttpModuleStage,
        _context: &mut HttpModuleContext,
        event: HttpModuleEvent<'a>,
    ) -> anyhow::Result<HttpModuleEvent<'a>> {
        match (stage, event) {
            (HttpModuleStage::UpstreamRequest, HttpModuleEvent::UpstreamRequest(mut request)) => {
                let mut trailers = super::Trailers::new();
                trailers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("99"));
                request.set_body(super::Body::replay_chunks(
                    vec![Bytes::from_static(b"module payload")],
                    Some(trailers),
                ));
                Ok(HttpModuleEvent::Complete)
            }
            (_, event) => Ok(event),
        }
    }
}

struct ResponseBoundaryFactory {
    stage: HttpModuleStage,
    phase: u8,
    framing: Vec<&'static str>,
}

impl HttpModuleFactory for ResponseBoundaryFactory {
    fn build(&self, _: &HttpModuleConfig) -> anyhow::Result<Arc<dyn HttpModule>> {
        Ok(Arc::new(Self {
            stage: self.stage,
            phase: self.phase,
            framing: self.framing.clone(),
        }))
    }
}

#[async_trait::async_trait]
impl HttpModule for ResponseBoundaryFactory {
    fn capabilities(&self) -> HttpModuleCapabilities {
        HttpModuleCapabilities {
            stages: match self.stage {
                HttpModuleStage::UpstreamResponse => ModuleStages::UPSTREAM_RESPONSE,
                HttpModuleStage::DownstreamResponse => ModuleStages::DOWNSTREAM_RESPONSE,
                _ => unreachable!(),
            },
            body_access: BodyAccess::Streaming,
            ..HttpModuleCapabilities::default()
        }
    }

    fn applies_to_downstream_response(
        &self,
        _: &HttpModuleContext,
        response: &HttpModuleResponseView<'_>,
    ) -> bool {
        assert!(response.has_header(&HeaderName::from_static("x-duplicate")));
        assert_eq!(
            response.has_header(&http::header::CONTENT_LENGTH),
            !self.framing.is_empty() || self.phase != 1
        );
        if self.phase != 1 {
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            assert_eq!(response.version(), http::Version::HTTP_2);
        }
        self.phase != 0 // Check the owned predicate path without crossing the library boundary.
    }

    async fn call<'a>(
        &self,
        stage: HttpModuleStage,
        context: &mut HttpModuleContext,
        event: HttpModuleEvent<'a>,
    ) -> anyhow::Result<HttpModuleEvent<'a>> {
        assert_eq!(stage, self.stage);
        let mut response = match event {
            HttpModuleEvent::UpstreamResponse(response)
            | HttpModuleEvent::DownstreamResponse(response) => response,
            _ => panic!("unexpected event"),
        };
        assert_ne!(self.phase, 0, "inapplicable module must not run");
        assert_eq!(context.response_status(), Some(response.status()));
        let raw = response.as_owner_mut();
        let mut expected = qpx_core::http_message::Headers::new();
        for value in self
            .framing
            .iter()
            .copied()
            .chain((self.phase == 2).then_some("module-invalid"))
        {
            let mut value = HeaderValue::from_static(value);
            value.set_sensitive(true);
            expected.append_content_length_value(value);
        }
        assert_eq!(
            raw.headers().view().vary_selector("content-length"),
            expected.view().vary_selector("content-length")
        );
        assert_eq!(
            raw.headers()
                .get_all(
                    &OrdinaryHeaderName::try_from(HeaderName::from_static("x-duplicate")).unwrap()
                )
                .map(|value| (value.as_bytes(), value.is_sensitive()))
                .collect::<Vec<_>>(),
            vec![(b"first".as_slice(), false), (b"\x80last".as_slice(), true)]
        );
        assert_eq!(
            raw.headers()
                .get(&OrdinaryHeaderName::try_from(HeaderName::from_static("x-pending")).unwrap())
                .unwrap(),
            if self.phase == 1 {
                "initial-last"
            } else {
                "between"
            }
        );
        assert_eq!(
            raw.extensions().get::<usize>(),
            Some(&usize::from(self.phase - 1))
        );
        if self.phase == 1 {
            assert_eq!(raw.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(raw.version(), http::Version::HTTP_11);
            let mut value = HeaderValue::from_static("module-invalid");
            value.set_sensitive(true);
            response.append_header(http::header::CONTENT_LENGTH, value);
            response.set_status(StatusCode::ACCEPTED);
            response.set_version(http::Version::HTTP_2);
            response.as_owner_mut().extensions_mut().insert(1_usize);
            context.queue_response_header(
                HeaderName::from_static("x-pending"),
                HeaderValue::from_static("between"),
            );
        } else {
            let mut value = HeaderValue::from_static("final-invalid");
            value.set_sensitive(true);
            context.queue_response_header(http::header::CONTENT_LENGTH, value);
        }
        Ok(match stage {
            HttpModuleStage::UpstreamResponse => HttpModuleEvent::UpstreamResponse(response),
            HttpModuleStage::DownstreamResponse => HttpModuleEvent::DownstreamResponse(response),
            _ => unreachable!(),
        })
    }
}

fn boundary_chain(
    stage: HttpModuleStage,
    framing: Vec<&'static str>,
) -> Arc<CompiledHttpModuleChain> {
    let mut registry = HttpModuleRegistryBuilder::new();
    let mut config = String::new();
    for (name, phase) in [
        ("boundary_first", 1),
        ("boundary_skip", 0),
        ("boundary_second", 2),
    ] {
        if phase == 0 && stage == HttpModuleStage::UpstreamResponse {
            continue; // Upstream hooks have no per-response predicate.
        }
        registry
            .register_factory(
                name,
                ResponseBoundaryFactory {
                    stage,
                    phase,
                    framing: framing.clone(),
                },
            )
            .unwrap();
        config.push_str(&format!("- type: {name}\n"));
    }
    let configs: Vec<HttpModuleConfig> = serde_yaml::from_str(&config).unwrap();
    compile_http_modules(&configs, &registry.build()).unwrap()
}

fn framing_response(framing: &[&'static str], body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    response.extensions_mut().insert(0_usize);
    for declaration in framing {
        let mut value = HeaderValue::from_static(declaration);
        value.set_sensitive(true);
        response
            .headers_mut()
            .append(http::header::CONTENT_LENGTH, value);
    }
    response
        .headers_mut()
        .append("x-duplicate", HeaderValue::from_static("first"));
    let mut value = HeaderValue::from_bytes(b"\x80last").unwrap();
    value.set_sensitive(true);
    response.headers_mut().append("x-duplicate", value);
    response
}

async fn check_response_library_boundary<R: super::execution::ModuleResponseCarrier>(
    stage: HttpModuleStage,
    framing: Vec<&'static str>,
    abort_body: bool,
) {
    use http_body_util::BodyExt as _;

    let chain = boundary_chain(stage, framing.clone());
    let mut context = module_test_context();
    for value in ["initial", "initial-last"] {
        context.queue_response_header(
            HeaderName::from_static("x-pending"),
            HeaderValue::from_static(value),
        );
    }
    let mut execution = HttpModuleExecution::new(chain, context);
    let body = if abort_body {
        let (mut sender, body) = Body::channel();
        sender.abort();
        body
    } else {
        let mut trailers = http::HeaderMap::new();
        trailers.append("x-trailer", HeaderValue::from_static("one"));
        trailers.append("x-trailer", HeaderValue::from_static("two"));
        Body::replay_chunks(vec![Bytes::from_static(b"payload")], Some(trailers))
    };
    let response = framing_response(&framing, body);
    let response: R = match stage {
        HttpModuleStage::UpstreamResponse => execution
            .on_upstream_response(R::from_module_response(
                qpx_core::http_message::Response::from_http(response),
            ))
            .await
            .unwrap(),
        HttpModuleStage::DownstreamResponse => execution
            .prepare_downstream_response(R::from_module_response(
                qpx_core::http_message::Response::from_http(response),
            ))
            .await
            .unwrap(),
        _ => unreachable!(),
    };
    let mut response = response.into_module_response().into_http_for_library();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.extensions().get::<usize>(), Some(&1));
    let lengths = response
        .headers()
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(lengths.len(), 1);
    assert_eq!(lengths[0], "final-invalid");
    assert!(lengths[0].is_sensitive());
    if abort_body {
        assert_eq!(
            response
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap_err()
                .to_string(),
            "body aborted"
        );
    } else {
        assert_eq!(
            response
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            "payload"
        );
        let trailers = response
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(
            trailers
                .get_all("x-trailer")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
    }
    if !abort_body {
        assert!(response.body_mut().frame().await.is_none());
    }
}

/// Content-Length shapes exercised by the response-boundary tests: absent,
/// zero, duplicate-equal, malformed and conflicting declarations.
fn framing_cases() -> [Vec<&'static str>; 5] {
    [
        vec![],
        vec!["0"],
        vec!["0007", "7"],
        vec!["invalid"],
        vec!["7", "8"],
    ]
}
