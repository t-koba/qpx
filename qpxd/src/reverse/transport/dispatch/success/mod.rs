use super::super::ReverseTerminalResponse;
use super::super::mirrors::record_reverse_upstream_status;
use super::super::response_rules::{
    DispatchResponseRuleInput, ResponseRuleInput, apply_dispatch_response_rules,
};
use super::finalize::{ReverseFinalizeResponseInput, finalize_reverse_dispatch_response};
use super::{
    ReverseAttemptOutcome, ReverseResponseRuleInput, ReverseSuccessInput,
    capture_reverse_response_outcome, record_reverse_success_metrics,
    reverse_continue_response_rule,
};
use crate::http::dispatch::finalize_dispatch_stale_if_error_response;
use anyhow::Result;

pub(super) async fn handle_reverse_success<R: ReverseTerminalResponse>(
    input: ReverseSuccessInput<'_>,
) -> Result<ReverseAttemptOutcome<R>> {
    let ReverseSuccessInput {
        base,
        state,
        conn,
        route,
        response_destination,
        request_method,
        request_version,
        request_rpc,
        route_headers,
        cache_policy,
        request_headers_snapshot,
        cache_lookup_key,
        cache_target_key,
        revalidation_state,
        cache_collapse_guard,
        template,
        replay_recorder,
        mirror_upstreams,
        attempts,
        route_timeout,
        proxy_name,
        http_modules,
        audit_ctx,
        attempt_idx,
        probe,
        selected_upstream,
        upstream_cert,
        interim,
        started,
        response_receipt,
        upstream_status,
        response: resp,
        export_session,
    } = input;
    // The original upstream head, before module and response-rule rewrites, is
    // the only credit source for an explicit retry budget. Typed IPC has no
    // selected upstream but still carries a genuine primary response here.
    if attempt_idx == 0 && (200..400).contains(&upstream_status.as_u16()) {
        route.policy.retry_budget.record_budget_success();
    }
    let response_rule = apply_dispatch_response_rules(DispatchResponseRuleInput {
        rule: ResponseRuleInput {
            route,
            base,
            conn,
            destination: response_destination,
            upstream_cert,
            request_rpc,
            route_headers: route_headers.clone(),
            response: resp,
            max_observed_response_body_bytes: route.plan.response_body_observation_limit(
                state.plan.limits.body.max_observed_response_body_bytes,
            ),
            response_body_read_timeout: state.plan.limits.timeouts.upstream_body_read_timeout(),
            force_response_body_observation: false,
        },
        http_modules,
        audit: audit_ctx,
        request_method,
        request_version,
        proxy_name,
    })
    .await?;
    let (resp, route_headers_for_response, response_cache_bypass, policy_tags, mirror) =
        match reverse_continue_response_rule(ReverseResponseRuleInput {
            response_rule,
            http_modules,
            state,
            route,
            selected_upstream,
            attempt_idx,
            attempts,
            started,
        })
        .await?
        {
            Ok(values) => values,
            Err(outcome) => {
                return Ok(capture_reverse_response_outcome(outcome, route, export_session).await);
            }
        };
    if resp.status().is_server_error()
        && let Some(stale) = finalize_dispatch_stale_if_error_response(
            revalidation_state.as_ref(),
            &route.plan,
            request_method,
            proxy_name,
            route_headers.as_deref(),
            http_modules,
            audit_ctx,
        )
        .await?
    {
        if let Some(upstream) = selected_upstream {
            record_reverse_upstream_status(probe, upstream, route, resp.status(), started);
        }
        let stale = crate::http::capture::stream::emit_optional_response_for_export(
            R::from_finalized_owner(stale),
            &route.plan,
            export_session,
        )
        .await;
        return Ok(ReverseAttemptOutcome::Response(Box::new((
            Vec::new(),
            stale,
        ))));
    }
    if let Some(upstream) = selected_upstream {
        record_reverse_upstream_status(probe, upstream, route, resp.status(), started);
    }
    record_reverse_success_metrics(state, started);
    let resp = finalize_reverse_dispatch_response::<R>(ReverseFinalizeResponseInput {
        response: resp,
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
        replay_recorder: replay_recorder.as_ref(),
        mirror_upstreams,
        mirror,
        route_timeout,
        proxy_name,
        http_modules,
        audit_ctx,
        policy_tags: policy_tags.as_slice(),
    })
    .await?;
    Ok(ReverseAttemptOutcome::Response(Box::new((interim, resp))))
}

#[cfg(test)]
mod tests;
