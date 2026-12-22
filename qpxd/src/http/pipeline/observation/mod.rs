//! Staged request-policy observation for the HTTP pipeline.
//!
//! Both forward and transparent dispatch stage policy before the request body
//! is observed: they walk prefilter candidates in order and request observation
//! only when the first candidate that can still match needs it.

use qpx_core::prefilter::MatchPrefilterContext;
use qpx_core::rules::{CandidateRequestObservationRequirements, RuleEngine, RuleMatchContext};

/// Returns the observation needed before a policy decision can be made.
///
/// Builds the same [`MatchPrefilterContext`] as staged callers, skips
/// candidates that fail `matches_without_request_body_observation`, and unions
/// requirements from the first matching observation-dependent candidate and
/// later eligible candidates. Returns `None` when an earlier header-only
/// candidate fully matches or no candidate needs observation.
pub(crate) fn staged_request_observation_requirements(
    engine: &RuleEngine,
    ctx: &RuleMatchContext<'_>,
) -> Option<CandidateRequestObservationRequirements> {
    let prefilter_ctx = MatchPrefilterContext {
        method: ctx.method,
        dst_port: ctx.dst_port,
        src_ip: ctx.src_ip,
        host: ctx.host,
        sni: ctx.sni,
        path: ctx.path,
    };
    let candidates = engine.candidate_rule_indices(prefilter_ctx);
    for (pos, idx) in candidates.iter().copied().enumerate() {
        let Some(rule) = engine.rule_at(idx) else {
            continue;
        };
        let requirements = rule.request_observation_requirements();
        if !requirements.is_empty() {
            if !rule.matches_without_request_body_observation(ctx) {
                continue;
            }
            let mut combined = CandidateRequestObservationRequirements::default();
            for later_idx in candidates.iter().copied().skip(pos) {
                if let Some(later) = engine.rule_at(later_idx) {
                    let later_requirements = later.request_observation_requirements();
                    if later_requirements.is_empty()
                        || later.matches_without_request_body_observation(ctx)
                    {
                        combined.include(later_requirements);
                    }
                }
            }
            return Some(combined);
        }
        if rule.matches(ctx) {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests;
