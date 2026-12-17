use super::prepare_cors::apply_cors_to_early_response;
use super::prepare_scan::ReverseRouteSelection;
use super::route_constraints::enforce_selected_reverse_route_constraints;
use super::{PreparedReverseRequest, ReversePreparedContext, ReversePreparedRoute};
use crate::http::protocol::base_fields::BaseRequestFields;
use crate::policy_context::{IdentityRequestContext, identity_response_for_error};
use crate::reverse::transport::destination::classify_reverse_destination;
use crate::reverse::transport::{InterimList, ReverseConnInfo, empty_interim_response};
use anyhow::{Result, anyhow};
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::http_message::Response;
use qpx_http::body::Body;
use std::sync::Arc;

#[expect(
    clippy::too_many_arguments,
    reason = "route finalize assembles the prepared request from explicit selection outputs"
)]
pub(super) async fn finalize_reverse_route_selection(
    req: OwnerRequest<Body>,
    base: &BaseRequestFields,
    conn: &ReverseConnInfo,
    state: &Arc<crate::runtime::RuntimeState>,
    compiled: &Arc<crate::reverse::CompiledReverse>,
    cors_request: Option<&qpx_core::cors::CorsRequest>,
    host: &str,
    mut selection: ReverseRouteSelection,
    request_rpc: Option<crate::http::rpc::RpcMatchContext>,
) -> Result<std::result::Result<PreparedReverseRequest, (InterimList, Response<Body>)>> {
    let router = &compiled.router;
    let selected_route_idx = selection
        .route_idx
        .ok_or_else(|| anyhow!("no route matched"))?;
    let selected_route = router
        .route_at(selected_route_idx)
        .ok_or_else(|| anyhow!("selected reverse route is unavailable"))?;
    let request_context =
        IdentityRequestContext::from_base(base, if conn.tls_terminated { "https" } else { "http" });
    let identity = match crate::policy_context::resolve_identity(
        state,
        &selection.selected_policy,
        conn.direct_remote.ip(),
        Some(req.headers()),
        conn.peer_certificates.as_deref().map(Vec::as_slice),
        request_context.as_ref(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            if let Some(response) = identity_response_for_error(
                &base.method,
                base.version,
                state.plan.identity.proxy_name.as_ref(),
                &error,
            ) {
                return Ok(Err(empty_interim_response(response?)));
            }
            return Err(error);
        }
    };
    let selected_resolution_override = selected_route.plan.destination_resolution.as_ref();
    let selected_override_key = super::destination_override_key(selected_resolution_override);
    if !selection
        .request_destination_cache
        .contains(selected_override_key)
    {
        let destination = if selected_route.requires_destination_after_selection()
            || state.destination_trace_enabled()
        {
            classify_reverse_destination(state, conn, host, None, selected_resolution_override)
        } else {
            crate::destination::DestinationMetadata::default()
        };
        selection
            .request_destination_cache
            .push(selected_override_key, destination);
    }
    let req = match enforce_selected_reverse_route_constraints(
        req,
        selected_route,
        &base.method,
        state,
        conn,
    )? {
        Ok(req) => req,
        Err(mut response) => {
            super::apply_reverse_route_metadata(
                selected_route,
                conn.tls_terminated,
                &mut response.1,
            )?;
            apply_cors_to_early_response(selected_route, cors_request, &mut response.1);
            return Ok(Err(response));
        }
    };

    Ok(Ok(PreparedReverseRequest {
        req,
        context: ReversePreparedContext {
            compiled: Arc::clone(compiled),
            state: Arc::clone(state),
        },
        route: ReversePreparedRoute {
            route_idx: selected_route_idx,
            selected_policy: selection.selected_policy,
            identity,
            request_destination_cache: selection.request_destination_cache,
            max_observed_request_body_bytes: selection.max_observed_request_body_bytes,
        },
        observation: crate::http::pipeline::types::RequestObservation {
            request_rpc,
            response_request_observation: Default::default(),
            request_body_observed: selection.observation_plan.needs_body,
            request_rpc_observed: selection.observation_plan.needs_rpc,
        },
    }))
}
