use super::ReverseConnInfo;
use super::prepare_scan::{ReverseRouteSelection, scan_reverse_routes};
use crate::http::protocol::base_fields::BaseRequestFields;
use crate::reverse::transport::ReverseRouter;
use anyhow::Result;
use qpx_core::prefilter::MatchPrefilterContext;
use std::sync::Arc;

pub(super) struct InitialReverseScan {
    pub(super) selection: ReverseRouteSelection,
}

pub(super) fn initial_scan_reverse_routes(
    request_headers: &qpx_core::http_message::Headers,
    base: &BaseRequestFields,
    conn: &ReverseConnInfo,
    state: &Arc<crate::runtime::RuntimeState>,
    router: &ReverseRouter,
    host: &str,
    prefilter_ctx: MatchPrefilterContext<'_>,
) -> Result<InitialReverseScan> {
    let mut selection =
        ReverseRouteSelection::new(state.plan.limits.body.max_observed_request_body_bytes);
    scan_reverse_routes(
        router,
        request_headers,
        base,
        state,
        conn,
        host,
        prefilter_ctx,
        None,
        None,
        false,
        &mut selection,
    )?;
    Ok(InitialReverseScan { selection })
}
