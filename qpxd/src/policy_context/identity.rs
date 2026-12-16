use crate::runtime::auth::AuthenticatedUser;
use qpx_core::config::PolicyContextConfig;
use qpx_observability::access_log::RequestLogContext;

#[derive(Debug, Clone, Default)]
pub(crate) struct EffectivePolicyContext {
    pub(crate) decision_service: Option<String>,
}

impl EffectivePolicyContext {
    pub(crate) fn from_single(policy: Option<&PolicyContextConfig>) -> Self {
        Self::merged(None, policy)
    }

    pub(crate) fn merged(
        base: Option<&PolicyContextConfig>,
        overlay: Option<&PolicyContextConfig>,
    ) -> Self {
        let decision_service = overlay
            .and_then(|policy| policy.decision_service.clone())
            .or_else(|| base.and_then(|policy| policy.decision_service.clone()));
        Self { decision_service }
    }
}

/// Identity data qpx can report after its optional local Basic check.
/// Other identity validation and policy decisions belong to qid.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedIdentity {
    pub(crate) user: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) roles: Vec<String>,
    pub(crate) entitlements: Vec<String>,
    pub(crate) device_id: Option<String>,
    pub(crate) posture: Vec<String>,
    pub(crate) tenant: Option<String>,
    pub(crate) auth_strength: Option<String>,
    pub(crate) idp: Option<String>,
    pub(crate) identity_source: Option<String>,
}

impl ResolvedIdentity {
    pub(crate) fn supplement_builtin_auth(&mut self, user: Option<&AuthenticatedUser>) {
        let Some(user) = user else {
            return;
        };
        if self.user.is_none() {
            self.user = Some(user.username.clone());
        }
        if self.idp.is_none() && user.provider != "none" {
            self.idp = Some(user.provider.clone());
        }
        for group in &user.groups {
            if !self.groups.iter().any(|existing| existing == group) {
                self.groups.push(group.clone());
            }
        }
    }

    pub(crate) fn to_log_context(
        &self,
        matched_rule: Option<&str>,
        matched_route: Option<&str>,
        decision_service_policy_id: Option<&str>,
    ) -> RequestLogContext {
        RequestLogContext {
            subject: self.user.clone(),
            groups: self.groups.clone(),
            device_id: self.device_id.clone(),
            posture: self.posture.clone(),
            tenant: self.tenant.clone(),
            auth_strength: self.auth_strength.clone(),
            idp: self.idp.clone(),
            identity_source: self.identity_source.clone(),
            policy_tags: Vec::new(),
            decision_service_policy_id: decision_service_policy_id.map(str::to_string),
            matched_rule: matched_rule.map(str::to_string),
            matched_route: matched_route.map(str::to_string),
            destination_trace: None,
        }
    }
}
