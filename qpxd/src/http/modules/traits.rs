use super::{
    HttpModuleContext, HttpModuleRequest, HttpModuleRequestView, HttpModuleResponse,
    HttpModuleResponseView,
};
use anyhow::{Result, anyhow};
use async_trait::async_trait;
use http::StatusCode;
use qpx_core::config::HttpModuleConfig;
use std::sync::Arc;

/// Builds configured [`HttpModule`] instances for an edge or route.
pub trait HttpModuleFactory: Send + Sync {
    /// Builds a module from its configuration spec.
    fn build(&self, spec: &HttpModuleConfig) -> Result<Arc<dyn HttpModule>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Cache lookup outcome observed by the cache-lookup stage.
pub enum CacheLookupStatus {
    /// A cached response matched the request.
    Hit,
    /// No cached response matched the request.
    Miss,
}

#[derive(Clone, Copy, Debug)]
/// Retry attempt metadata passed to the retry stage.
pub struct RetryEvent<'a> {
    /// One-based attempt number being started.
    pub attempt: usize,
    /// Reason the previous attempt failed.
    pub reason: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Bitmask of pipeline stages declared by an [`HttpModule`].
pub struct ModuleStages(u32);

impl ModuleStages {
    /// Stage bit for [`HttpModuleStage::RequestHeaders`].
    pub const REQUEST_HEADERS: Self = Self(1 << 0);
    /// Stage bit for [`HttpModuleStage::CacheLookup`].
    pub const CACHE_LOOKUP: Self = Self(1 << 1);
    /// Stage bit for [`HttpModuleStage::UpstreamRequest`].
    pub const UPSTREAM_REQUEST: Self = Self(1 << 2);
    /// Stage bit for [`HttpModuleStage::UpstreamResponse`].
    pub const UPSTREAM_RESPONSE: Self = Self(1 << 3);
    /// Stage bit for [`HttpModuleStage::DownstreamResponse`].
    pub const DOWNSTREAM_RESPONSE: Self = Self(1 << 4);
    /// Stage bit for [`HttpModuleStage::Retry`].
    pub const RETRY: Self = Self(1 << 5);
    /// Stage bit for [`HttpModuleStage::Error`].
    pub const ERROR: Self = Self(1 << 6);
    /// Stage bit for [`HttpModuleStage::Log`].
    pub const LOG: Self = Self(1 << 7);

    /// Creates an empty stage set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns a set containing all stages.
    pub const fn all() -> Self {
        Self(
            Self::REQUEST_HEADERS.0
                | Self::CACHE_LOOKUP.0
                | Self::UPSTREAM_REQUEST.0
                | Self::UPSTREAM_RESPONSE.0
                | Self::DOWNSTREAM_RESPONSE.0
                | Self::RETRY.0
                | Self::ERROR.0
                | Self::LOG.0,
        )
    }

    /// Returns whether all stage bits in `other` are present in this set.
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Adds all stage bits from `other` to this set.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// How a module accesses request and response bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyAccess {
    /// No body access; only headers are used.
    HeadersOnly,
    /// Buffers the request body up to `max_bytes` for inspection.
    RequestBodyBuffered {
        /// Maximum buffered request body bytes.
        max_bytes: usize,
    },
    /// Buffers the response body up to `max_bytes` for inspection.
    ResponseBodyBuffered {
        /// Maximum buffered response body bytes.
        max_bytes: usize,
    },
    /// Buffers both request and response bodies up to their limits.
    RequestAndResponseBodyBuffered {
        /// Maximum buffered request body bytes.
        max_request_bytes: usize,
        /// Maximum buffered response body bytes.
        max_response_bytes: usize,
    },
    /// Streams body frames without buffering whole bodies.
    Streaming,
}

impl BodyAccess {
    /// Returns the stable label reported in explain output for this mode.
    pub fn mode_label(self) -> &'static str {
        match self {
            Self::HeadersOnly => "headers_only",
            Self::Streaming => "stream_transform",
            Self::RequestBodyBuffered { .. } => "request_buffer_inspect",
            Self::ResponseBodyBuffered { .. } => "response_buffer_inspect",
            Self::RequestAndResponseBodyBuffered { .. } => "request_and_response_buffer_inspect",
        }
    }

    /// Returns whether this mode avoids whole-body buffering.
    pub fn streaming_safe(self) -> bool {
        matches!(self, Self::HeadersOnly | Self::Streaming)
    }

    /// Returns the request body buffering limit, if request buffering is
    /// configured.
    pub fn request_buffer_bytes(self) -> Option<usize> {
        match self {
            Self::RequestBodyBuffered { max_bytes } => Some(max_bytes),
            Self::RequestAndResponseBodyBuffered {
                max_request_bytes, ..
            } => Some(max_request_bytes),
            _ => None,
        }
    }

    /// Returns the response body buffering limit, if response buffering is
    /// configured.
    pub fn response_buffer_bytes(self) -> Option<usize> {
        match self {
            Self::ResponseBodyBuffered { max_bytes } => Some(max_bytes),
            Self::RequestAndResponseBodyBuffered {
                max_response_bytes, ..
            } => Some(max_response_bytes),
            _ => None,
        }
    }
}

/// Declared hook stages and behavior for an [`HttpModule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpModuleCapabilities {
    /// Pipeline stages this module observes.
    pub stages: ModuleStages,
    /// How this module accesses request and response bodies.
    pub body_access: BodyAccess,
    /// Whether the module may modify request headers.
    pub mutates_request_headers: bool,
    /// Whether the module may modify response headers.
    pub mutates_response_headers: bool,
    /// Whether the module may short-circuit request headers with a response.
    pub may_short_circuit: bool,
    /// Whether the module needs the captured request-head snapshot through
    /// [`HttpModuleContext::frozen_request`].
    pub needs_frozen_request: bool,
    /// Whether re-running the module on a retry attempt is safe.
    pub safe_on_retry: bool,
}

impl HttpModuleCapabilities {
    /// Builds default header-only capabilities for a module operating at
    /// `stages`.
    pub fn headers_only(stages: ModuleStages) -> Self {
        Self {
            stages,
            body_access: BodyAccess::HeadersOnly,
            mutates_request_headers: false,
            mutates_response_headers: false,
            may_short_circuit: false,
            needs_frozen_request: false,
            safe_on_retry: true,
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.stages.insert(other.stages);
        self.body_access = merge_body_access(self.body_access, other.body_access);
        self.mutates_request_headers |= other.mutates_request_headers;
        self.mutates_response_headers |= other.mutates_response_headers;
        self.may_short_circuit |= other.may_short_circuit;
        self.needs_frozen_request |= other.needs_frozen_request;
        self.safe_on_retry &= other.safe_on_retry;
    }
}

impl Default for HttpModuleCapabilities {
    fn default() -> Self {
        Self {
            stages: ModuleStages::empty(),
            body_access: BodyAccess::HeadersOnly,
            mutates_request_headers: false,
            mutates_response_headers: false,
            may_short_circuit: false,
            needs_frozen_request: false,
            safe_on_retry: true,
        }
    }
}

fn merge_body_access(left: BodyAccess, right: BodyAccess) -> BodyAccess {
    match (left, right) {
        (
            BodyAccess::RequestAndResponseBodyBuffered {
                max_request_bytes: left_request,
                max_response_bytes: left_response,
            },
            BodyAccess::RequestAndResponseBodyBuffered {
                max_request_bytes: right_request,
                max_response_bytes: right_response,
            },
        ) => BodyAccess::RequestAndResponseBodyBuffered {
            max_request_bytes: left_request.max(right_request),
            max_response_bytes: left_response.max(right_response),
        },
        (
            BodyAccess::RequestAndResponseBodyBuffered {
                max_request_bytes,
                max_response_bytes,
            },
            other,
        )
        | (
            other,
            BodyAccess::RequestAndResponseBodyBuffered {
                max_request_bytes,
                max_response_bytes,
            },
        ) => match other {
            BodyAccess::RequestBodyBuffered { max_bytes } => {
                BodyAccess::RequestAndResponseBodyBuffered {
                    max_request_bytes: max_request_bytes.max(max_bytes),
                    max_response_bytes,
                }
            }
            BodyAccess::ResponseBodyBuffered { max_bytes } => {
                BodyAccess::RequestAndResponseBodyBuffered {
                    max_request_bytes,
                    max_response_bytes: max_response_bytes.max(max_bytes),
                }
            }
            _ => BodyAccess::RequestAndResponseBodyBuffered {
                max_request_bytes,
                max_response_bytes,
            },
        },
        (
            BodyAccess::RequestBodyBuffered { max_bytes: request },
            BodyAccess::ResponseBodyBuffered {
                max_bytes: response,
            },
        )
        | (
            BodyAccess::ResponseBodyBuffered {
                max_bytes: response,
            },
            BodyAccess::RequestBodyBuffered { max_bytes: request },
        ) => BodyAccess::RequestAndResponseBodyBuffered {
            max_request_bytes: request,
            max_response_bytes: response,
        },
        (
            BodyAccess::RequestBodyBuffered { max_bytes: left },
            BodyAccess::RequestBodyBuffered { max_bytes: right },
        ) => BodyAccess::RequestBodyBuffered {
            max_bytes: left.max(right),
        },
        (
            BodyAccess::ResponseBodyBuffered { max_bytes: left },
            BodyAccess::ResponseBodyBuffered { max_bytes: right },
        ) => BodyAccess::ResponseBodyBuffered {
            max_bytes: left.max(right),
        },
        (BodyAccess::Streaming, BodyAccess::HeadersOnly)
        | (BodyAccess::HeadersOnly, BodyAccess::Streaming)
        | (BodyAccess::Streaming, BodyAccess::Streaming) => BodyAccess::Streaming,
        (BodyAccess::Streaming, other) | (other, BodyAccess::Streaming) => other,
        (BodyAccess::HeadersOnly, other) | (other, BodyAccess::HeadersOnly) => other,
    }
}

/// Result of the request-headers stage.
pub enum RequestHeadersOutcome {
    /// Continue processing with the current request.
    Continue,
    /// Short-circuit processing with the supplied response.
    Respond(Box<HttpModuleResponse>),
}

/// Pipeline stage passed to [`HttpModule::call`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpModuleStage {
    /// Request headers before cache lookup and upstream dispatch.
    RequestHeaders,
    /// Cache lookup outcome.
    CacheLookup,
    /// Outbound request before upstream dispatch.
    UpstreamRequest,
    /// Upstream response before proxy response policy.
    UpstreamResponse,
    /// Response on its way to the client.
    DownstreamResponse,
    /// Before a reverse-proxy retry attempt.
    Retry,
    /// Upstream dispatch failure.
    Error,
    /// Request completion with status and optional error.
    Log,
}

/// Stage-specific event passed to [`HttpModule::call`].
pub enum HttpModuleEvent<'a> {
    /// Mutable request headers for the request-headers stage.
    RequestHeaders(HttpModuleRequest<'a>),
    /// Result returned from the request-headers stage.
    RequestHeadersResult(RequestHeadersOutcome),
    /// Cache lookup outcome for the cache-lookup stage.
    CacheLookup(CacheLookupStatus),
    /// Mutable outbound request for the upstream-request stage.
    UpstreamRequest(HttpModuleRequest<'a>),
    /// Upstream response for the upstream-response stage.
    UpstreamResponse(HttpModuleResponse),
    /// Downstream response for the downstream-response stage.
    DownstreamResponse(HttpModuleResponse),
    /// Retry attempt metadata for the retry stage.
    Retry(RetryEvent<'a>),
    /// Upstream dispatch error for the error stage.
    Error(&'a anyhow::Error),
    /// Request completion details for the log stage.
    Log {
        /// Final response status, when a response was produced.
        response_status: Option<StatusCode>,
        /// Request error, when the request failed.
        err: Option<&'a anyhow::Error>,
    },
    /// Successful completion of a stage with no replacement event.
    Complete,
}

impl<'a> HttpModuleEvent<'a> {
    pub(super) fn request_headers_result(self, module: &str) -> Result<RequestHeadersOutcome> {
        match self {
            Self::RequestHeadersResult(outcome) => Ok(outcome),
            Self::Complete => Ok(RequestHeadersOutcome::Continue),
            _ => Err(anyhow!(
                "http module {module} returned invalid request_headers event"
            )),
        }
    }

    pub(super) fn into_complete(self, module: &str, stage: HttpModuleStage) -> Result<()> {
        match self {
            Self::Complete => Ok(()),
            _ => Err(anyhow!(
                "http module {module} returned invalid {stage:?} event"
            )),
        }
    }

    pub(super) fn upstream_response(self, module: &str) -> Result<HttpModuleResponse> {
        match self {
            Self::UpstreamResponse(response) => Ok(response),
            _ => Err(anyhow!(
                "http module {module} returned invalid upstream_response event"
            )),
        }
    }

    pub(super) fn downstream_response(self, module: &str) -> Result<HttpModuleResponse> {
        match self {
            Self::DownstreamResponse(response) => Ok(response),
            _ => Err(anyhow!(
                "http module {module} returned invalid downstream_response event"
            )),
        }
    }
}

// async-trait emits `#[must_use]` on the boxed future, which is already `#[must_use]`;
// newer clippy reports it as `double_must_use`.
#[allow(clippy::double_must_use)]
/// In-process hook that observes or transforms proxy traffic at declared
/// [`HttpModuleCapabilities`] stages.
#[async_trait]
pub trait HttpModule: Send + Sync {
    /// Returns the default ordering key; lower values run first.
    fn order(&self) -> i16 {
        0
    }

    /// Declares the stages and capabilities this module requires.
    fn capabilities(&self) -> HttpModuleCapabilities;

    /// Returns optional detail lines for `qpxd explain` output.
    fn explain(&self) -> Vec<String> {
        Vec::new()
    }

    /// Returns whether the module handles the request-headers stage for this
    /// request.
    fn applies_to_request_headers(&self, _request: &HttpModuleRequestView<'_>) -> bool {
        true
    }

    /// Returns whether the module is inactive for the whole request; chains
    /// whose modules are all inactive are skipped.
    fn is_inactive_for_request(&self, _request: &HttpModuleRequestView<'_>) -> bool {
        false
    }

    /// Returns whether the module handles the downstream-response stage for
    /// this response.
    fn applies_to_downstream_response(
        &self,
        _ctx: &HttpModuleContext,
        _response: &HttpModuleResponseView<'_>,
    ) -> bool {
        true
    }

    /// Invokes the module for `stage` with `event` and returns the stage result.
    ///
    /// The returned event must follow the stage contract: a
    /// [`HttpModuleEvent::RequestHeadersResult`] for request headers, the
    /// matching response event for response stages, or
    /// [`HttpModuleEvent::Complete`] for completion-only stages.
    async fn call<'a>(
        &self,
        stage: HttpModuleStage,
        ctx: &mut HttpModuleContext,
        event: HttpModuleEvent<'a>,
    ) -> Result<HttpModuleEvent<'a>>;
}

#[cfg(test)]
mod tests {
    use super::{BodyAccess, merge_body_access};

    #[test]
    fn streaming_body_access_does_not_hide_buffering_access() {
        assert_eq!(
            merge_body_access(
                BodyAccess::Streaming,
                BodyAccess::RequestBodyBuffered { max_bytes: 1024 }
            ),
            BodyAccess::RequestBodyBuffered { max_bytes: 1024 }
        );
        assert_eq!(
            merge_body_access(
                BodyAccess::ResponseBodyBuffered { max_bytes: 2048 },
                BodyAccess::Streaming
            ),
            BodyAccess::ResponseBodyBuffered { max_bytes: 2048 }
        );
    }

    #[test]
    fn combined_buffered_merge_takes_componentwise_maxima() {
        let pair =
            |max_request_bytes, max_response_bytes| BodyAccess::RequestAndResponseBodyBuffered {
                max_request_bytes,
                max_response_bytes,
            };
        let merged = pair(100, 200);
        assert_eq!(merge_body_access(pair(1, 2), pair(100, 200)), merged);
        assert_eq!(merge_body_access(pair(100, 200), pair(1, 2)), merged);
        assert_eq!(merge_body_access(pair(100, 2), pair(1, 200)), merged);
    }

    #[test]
    fn body_access_exposes_mode_and_streaming_safety() {
        assert_eq!(BodyAccess::HeadersOnly.mode_label(), "headers_only");
        assert!(BodyAccess::HeadersOnly.streaming_safe());
        assert_eq!(BodyAccess::Streaming.mode_label(), "stream_transform");
        assert!(BodyAccess::Streaming.streaming_safe());

        let buffered = BodyAccess::RequestAndResponseBodyBuffered {
            max_request_bytes: 1024,
            max_response_bytes: 2048,
        };
        assert_eq!(buffered.mode_label(), "request_and_response_buffer_inspect");
        assert!(!buffered.streaming_safe());
        assert_eq!(buffered.request_buffer_bytes(), Some(1024));
        assert_eq!(buffered.response_buffer_bytes(), Some(2048));
    }
}
