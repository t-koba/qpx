pub(crate) mod response;

use crate::http::body::observation::RequestObservationPlan;
use crate::http::body::size::{is_observed_body_limit_exceeded, limit_request_body};
use crate::http::policy::guard::CompiledHttpGuardProfile;
use crate::http::policy::response_policy::ResponseRuleCandidates;
use crate::policy_context::{
    EffectivePolicyContext, IdentityRequestContext, ResolvedIdentity,
    authentication_response_for_error, resolve_identity_for_request, sanitize_headers_for_policy,
};
use anyhow::Result;
use hyper::Method;
use qpx_core::http_message::{Headers, Request, Response};
use qpx_core::prefilter::MatchPrefilterContext;
use qpx_core::rules::RuleEngine;
use qpx_http::body::Body;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct DispatchRequestPrepareInput<'a> {
    pub(crate) req: Request<Body>,
    pub(crate) rule_engine: &'a RuleEngine,
    pub(crate) response_candidates: &'a ResponseRuleCandidates,
    pub(crate) prefilter_ctx: MatchPrefilterContext<'a>,
    pub(crate) defer_policy_observation: bool,
    pub(crate) http_guard: Option<&'a CompiledHttpGuardProfile>,
    pub(crate) max_observed_request_body_bytes: usize,
    pub(crate) read_timeout: Duration,
    pub(crate) request_method: &'a Method,
    pub(crate) request_version: http::Version,
    pub(crate) proxy_name: &'a str,
    pub(crate) state: &'a Arc<crate::runtime::RuntimeState>,
    pub(crate) effective_policy: &'a EffectivePolicyContext,
    /// PROXY-derived source, used by callers for rules, logs and generated hops.
    pub(crate) remote_ip: IpAddr,
    /// Physical peer; the only address trusted for header-chain and identity headers.
    pub(crate) direct_ip: IpAddr,
    pub(crate) request_scheme: &'a str,
}

pub(crate) struct PreparedDispatchRequest {
    pub(crate) req: Request<Body>,
    pub(crate) observation_plan: RequestObservationPlan,
    pub(crate) sanitized_headers: Headers,
    pub(crate) identity: ResolvedIdentity,
    pub(crate) request_rpc: Option<crate::http::rpc::RpcMatchContext>,
}

pub(crate) async fn prepare_dispatch_request(
    input: DispatchRequestPrepareInput<'_>,
) -> Result<Result<PreparedDispatchRequest, Response<Body>>> {
    let mut observation_plan = if input.defer_policy_observation {
        RequestObservationPlan::default()
    } else {
        RequestObservationPlan::from_policy_candidates(
            input.rule_engine,
            input.response_candidates,
            input.prefilter_ctx,
        )
    };
    observation_plan.include_body_with_reason(
        input
            .http_guard
            .is_some_and(|profile| profile.requires_request_body_buffering(&input.req)),
        "http_guard.body",
    );
    if observation_plan.refuses_incremental(&input.req) {
        return Ok(Err(response::incremental_refused_response(
            input.request_method,
            input.request_version,
            input.proxy_name,
            None,
        )?));
    }
    let too_large_response = || {
        response::request_body_too_large_response(
            input.request_method,
            input.request_version,
            input.proxy_name,
            None,
        )
    };
    let req = match observation_plan
        .observe_request(
            input.req,
            input.max_observed_request_body_bytes,
            input.read_timeout,
        )
        .await
    {
        Ok(req) => req,
        Err(err) if is_observed_body_limit_exceeded(&err) => {
            return Ok(Err(too_large_response()?));
        }
        Err(err) => return Err(err),
    };
    let req = if let Some(limit) = input
        .http_guard
        .and_then(|profile| profile.request_body_streaming_limit())
    {
        match limit_request_body(req, limit) {
            Ok(req) => req,
            Err(err) if is_observed_body_limit_exceeded(&err) => {
                return Ok(Err(too_large_response()?));
            }
            Err(err) => return Err(err),
        }
    } else {
        req
    };
    tracing::trace!(effective_ip = %input.remote_ip, "preparing dispatch request");
    let mut sanitized_headers = req.headers().clone();
    sanitize_headers_for_policy(
        input.state,
        input.effective_policy,
        input.direct_ip,
        &mut sanitized_headers,
    )?;
    let request_context = IdentityRequestContext::from_request_parts(
        req.method().as_str(),
        req.uri(),
        &sanitized_headers,
        input.request_scheme,
    );
    let identity = match resolve_identity_for_request(
        input.state,
        input.effective_policy,
        input.direct_ip,
        Some(&sanitized_headers),
        None,
        request_context.as_ref(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            if let Some(response) = authentication_response_for_error(
                input.request_method,
                input.request_version,
                input.proxy_name,
                &error,
            ) {
                return Ok(Err(response?));
            }
            return Err(error);
        }
    };
    let request_rpc = if observation_plan.needs_rpc {
        Some(crate::http::rpc::inspect_request(&req).await)
    } else {
        None
    };
    Ok(Ok(PreparedDispatchRequest {
        req,
        observation_plan,
        sanitized_headers,
        identity,
        request_rpc,
    }))
}
