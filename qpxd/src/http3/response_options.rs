use tokio::time::{Duration, Instant};

/// A completed gRPC deadline reply gets the response send timeout, not the
/// request deadline that has already expired. Keep only an active deadline for
/// ordinary response streaming.
pub(crate) fn active_grpc_response_deadline(
    deadline: Option<Instant>,
    now: Instant,
) -> Option<Instant> {
    deadline.filter(|deadline| *deadline > now)
}

pub(crate) struct H3ResponseSendOptions<'a> {
    pub(crate) max_body_bytes: usize,
    pub(crate) body_read_timeout: Duration,
    pub(crate) body_send_timeout: Duration,
    pub(crate) listener_name: Option<&'a str>,
    pub(crate) fallback_grpc_protocol: Option<&'a str>,
    pub(crate) max_grpc_message_bytes: Option<u64>,
    pub(crate) max_grpc_web_trailer_bytes: Option<u64>,
    pub(crate) grpc_stream_deadline: Option<Instant>,
    pub(crate) sse_policy: Option<qpx_core::config::SseStreamingPolicy>,
    pub(crate) observe_grpc_messages: bool,
}

impl H3ResponseSendOptions<'_> {
    pub(crate) fn unobserved_with_timeouts(
        max_body_bytes: usize,
        body_read_timeout: Duration,
        body_send_timeout: Duration,
    ) -> Self {
        Self {
            max_body_bytes,
            body_read_timeout,
            body_send_timeout,
            listener_name: None,
            fallback_grpc_protocol: None,
            max_grpc_message_bytes: None,
            max_grpc_web_trailer_bytes: None,
            grpc_stream_deadline: None,
            sse_policy: None,
            observe_grpc_messages: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unobserved_can_keep_read_and_send_budgets_distinct() {
        let read_timeout = Duration::from_millis(321);
        let send_timeout = Duration::from_millis(654);
        let options =
            H3ResponseSendOptions::unobserved_with_timeouts(12345, read_timeout, send_timeout);

        assert_eq!(options.body_read_timeout, read_timeout);
        assert_eq!(options.body_send_timeout, send_timeout);
    }

    #[test]
    fn expired_grpc_deadline_does_not_preempt_deadline_reply_send() {
        let now = Instant::now();
        let expired = now - Duration::from_millis(1);
        let active = now + Duration::from_secs(1);

        assert_eq!(active_grpc_response_deadline(None, now), None);
        assert_eq!(active_grpc_response_deadline(Some(expired), now), None);
        assert_eq!(
            active_grpc_response_deadline(Some(active), now),
            Some(active)
        );
    }
}
