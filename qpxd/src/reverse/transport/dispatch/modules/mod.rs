use super::{ReverseModuleDispatch, ReverseModuleInput, ReverseModuleOutcome};
use crate::http::dispatch::{ProxyKind, prepare_http_module_local_response};
use crate::http::protocol::l7::apply_request_header_control_in_place;
use crate::reverse::transport::path_rewrite::apply_path_rewrite;
use anyhow::Result;

pub(super) async fn prepare_reverse_modules(
    input: ReverseModuleInput<'_>,
) -> Result<ReverseModuleOutcome> {
    let ReverseModuleInput {
        base,
        mut req,
        state,
        conn,
        route,
        reverse_name,
        proxy_name,
        identity,
        route_headers,
        cache_bypass,
        audit_ctx,
    } = input;
    // Reverse routing can fall back to SNI when the request has no HTTP authority.
    let module_authority = base.authority().or(base.host()).or(base.sni.as_deref());
    let ingress_scheme = if conn.tls_terminated { "https" } else { "http" };
    let module_scheme = req.uri().scheme_str().unwrap_or(ingress_scheme).to_owned();

    if let Some(rewrite) = route.path_rewrite.as_ref() {
        apply_path_rewrite(&mut req, rewrite);
    }
    apply_request_header_control_in_place(&mut req, route_headers);
    let request_cache_policy = route.plan.cache.as_ref().filter(|_| !cache_bypass).cloned();
    let mut http_modules = route.plan.modules.start_for_request(state, &req, || {
        crate::http::modules::HttpModuleSessionInit {
            proxy_kind: ProxyKind::Reverse,
            proxy_name,
            scope_name: reverse_name,
            route_name: route.name.as_deref(),
            remote_ip: conn.remote_addr.ip(),
            sni: conn.tls_sni.as_deref(),
            identity_user: identity.user.as_deref(),
            cache_policy: request_cache_policy.clone(),
            cache_default_scheme: Some(ingress_scheme),
        }
    });
    http_modules.preserve_request_authority(module_authority, &module_scheme);
    if http_modules.is_empty() {
        return Ok(ReverseModuleOutcome::Continue(ReverseModuleDispatch {
            req,
            http_modules,
            request_cache_policy,
        }));
    }
    match http_modules.on_request_headers(&mut req).await? {
        crate::http::modules::RequestHeadersOutcome::Continue => {
            Ok(ReverseModuleOutcome::Continue(ReverseModuleDispatch {
                req,
                http_modules,
                request_cache_policy,
            }))
        }
        crate::http::modules::RequestHeadersOutcome::Respond(response) => {
            let response = prepare_http_module_local_response(
                &mut http_modules,
                *response,
                &audit_ctx.request_method,
                proxy_name,
                route_headers,
                audit_ctx,
            )
            .await?;
            Ok(ReverseModuleOutcome::Response(Box::new(response)))
        }
    }
}

#[cfg(test)]
mod tests;
