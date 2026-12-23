//! Access-log contexts and small formatting helpers shared by the service.

use super::*;

/// Static access-log identity for a listener or proxy surface.
#[derive(Debug, Clone)]
pub struct AccessLogContext {
    /// Proxy kind emitted in logs and tracing spans.
    pub kind: &'static str,
    /// Listener or route-facing name emitted in logs and tracing spans.
    pub name: Arc<str>,
}

/// Per-request identity and policy fields attached to responses for logging.
#[derive(Debug, Clone, Default)]
pub struct RequestLogContext {
    /// Authenticated subject.
    pub subject: Option<String>,
    /// Authenticated groups.
    pub groups: Vec<String>,
    /// Device identifier.
    pub device_id: Option<String>,
    /// Device or session posture labels.
    pub posture: Vec<String>,
    /// Tenant identifier.
    pub tenant: Option<String>,
    /// Authentication strength label.
    pub auth_strength: Option<String>,
    /// Identity provider label.
    pub idp: Option<String>,
    /// Source of identity material.
    pub identity_source: Option<String>,
    /// Policy tags associated with the decision.
    pub policy_tags: Vec<String>,
    /// External authorization policy identifier.
    pub decision_service_policy_id: Option<String>,
    /// Matched forward rule.
    pub matched_rule: Option<String>,
    /// Matched reverse route.
    pub matched_route: Option<String>,
    /// Destination trace string.
    pub destination_trace: Option<String>,
}

/// Per-request RPC fields attached to responses for logging.
#[derive(Debug, Clone, Default)]
pub struct RpcLogContext {
    /// RPC protocol name.
    pub protocol: Option<String>,
    /// RPC service name.
    pub service: Option<String>,
    /// RPC method name.
    pub method: Option<String>,
    /// RPC streaming mode.
    pub streaming: Option<String>,
    /// RPC status code or label.
    pub status: Option<String>,
    /// Last observed RPC message size.
    pub message_size: Option<u64>,
    /// Last observed RPC message text.
    pub message: Option<String>,
    /// Request message count.
    pub request_message_count: Option<usize>,
    /// Response message count.
    pub response_message_count: Option<usize>,
    /// Request message byte count.
    pub request_message_bytes: Option<u64>,
    /// Response message byte count.
    pub response_message_bytes: Option<u64>,
    /// RPC stream duration in milliseconds.
    pub stream_duration_ms: Option<u64>,
}

pub(crate) fn joined_or_empty(values: &[String]) -> Cow<'_, str> {
    match values {
        [] => Cow::Borrowed(""),
        [value] => Cow::Borrowed(value.as_str()),
        _ => Cow::Owned(values.join(",")),
    }
}

pub(crate) fn header_utf8_or_empty(value: Option<&http::HeaderValue>) -> &str {
    value
        .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
        .unwrap_or("")
}
