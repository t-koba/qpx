use crate::http::modules::{
    CacheLookupStatus, CompiledHttpModuleChain, HttpModuleEvent, HttpModuleStage,
    RequestHeadersOutcome, RetryEvent,
};
use anyhow::{Context, Result};
use http::StatusCode;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_http::body::Body;
use std::sync::Arc;
use tracing::warn;

use super::context::HttpModuleContext;
use super::request::HttpModuleRequest;
use super::response::HttpModuleResponse;
use super::session::ModuleRequestAuthority;
use super::views::{HttpModuleRequestView, ModuleResponseCarrier};

pub(crate) enum HttpModuleExecution {
    Empty,
    Active(Box<ActiveHttpModuleExecution>),
}

pub(crate) struct ActiveHttpModuleExecution {
    chain: Arc<CompiledHttpModuleChain>,
    context: HttpModuleContext,
}

impl HttpModuleExecution {
    pub(crate) fn empty() -> Self {
        Self::Empty
    }

    pub(crate) fn new(chain: Arc<CompiledHttpModuleChain>, context: HttpModuleContext) -> Self {
        Self::Active(Box::new(ActiveHttpModuleExecution { chain, context }))
    }

    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[cfg(test)]
    pub(crate) fn has_context(&self) -> bool {
        matches!(self, Self::Active(_))
    }

    fn active_mut(&mut self) -> Option<(&CompiledHttpModuleChain, &mut HttpModuleContext)> {
        match self {
            Self::Empty => None,
            Self::Active(active) => Some((active.chain.as_ref(), &mut active.context)),
        }
    }

    // Pin the routing selection, including its absence, independently of mutable
    // Host policy. An absent selection must not fall back to prepared headers.
    pub(crate) fn preserve_request_authority(&mut self, authority: Option<&str>, scheme: &str) {
        if let Some((_, context)) = self.active_mut() {
            context.request_authority = Some(ModuleRequestAuthority::new(
                authority.map(str::to_owned),
                scheme,
            ));
        }
    }

    pub(crate) async fn on_request_headers(
        &mut self,
        req: &mut OwnerRequest<Body>,
    ) -> Result<RequestHeadersOutcome> {
        let Some((chain, context)) = self.active_mut() else {
            return Ok(RequestHeadersOutcome::Continue);
        };
        context.request_authority.get_or_insert_with(|| {
            ModuleRequestAuthority::from_request(
                req,
                context.session.cache_default_scheme.as_deref(),
            )
        });
        for module in chain.request_headers.iter() {
            let applies = {
                let request_view = HttpModuleRequestView::from_request(&*req);
                module.module.applies_to_request_headers(&request_view)
            };
            if !applies {
                continue;
            }
            let label = module.label();
            let outcome = module
                .module
                .call(
                    HttpModuleStage::RequestHeaders,
                    context,
                    HttpModuleEvent::RequestHeaders(HttpModuleRequest::new(&mut *req)),
                )
                .await
                .with_context(|| format!("http module {label} request_headers failed"))?
                .request_headers_result(label)?;
            if let Some(authority) = &context.request_authority {
                authority.check(req.uri(), label, "request_headers")?;
            }
            match outcome {
                RequestHeadersOutcome::Continue => {}
                RequestHeadersOutcome::Respond(response) => {
                    if chain.aggregate.needs_frozen_request {
                        context.sync_frozen_request(req);
                    }
                    return Ok(RequestHeadersOutcome::Respond(response));
                }
            }
        }
        if chain.aggregate.needs_frozen_request {
            context.sync_frozen_request(req);
        }
        Ok(RequestHeadersOutcome::Continue)
    }

    pub(crate) async fn on_cache_lookup(&mut self, hit: bool) -> Result<()> {
        let Some((chain, context)) = self.active_mut() else {
            return Ok(());
        };
        let status = if hit {
            CacheLookupStatus::Hit
        } else {
            CacheLookupStatus::Miss
        };
        for module in chain.cache_lookup.iter() {
            let label = module.label();
            module
                .module
                .call(
                    HttpModuleStage::CacheLookup,
                    context,
                    HttpModuleEvent::CacheLookup(status),
                )
                .await
                .with_context(|| format!("http module {label} cache_lookup failed"))?
                .into_complete(label, HttpModuleStage::CacheLookup)?;
        }
        Ok(())
    }

    pub(crate) async fn on_upstream_request(&mut self, req: &mut OwnerRequest<Body>) -> Result<()> {
        let Some((chain, context)) = self.active_mut() else {
            return Ok(());
        };
        context.request_authority.get_or_insert_with(|| {
            ModuleRequestAuthority::from_request(
                req,
                context.session.cache_default_scheme.as_deref(),
            )
        });
        for module in chain.upstream_request.iter() {
            let label = module.label();
            module
                .module
                .call(
                    HttpModuleStage::UpstreamRequest,
                    context,
                    HttpModuleEvent::UpstreamRequest(HttpModuleRequest::new(&mut *req)),
                )
                .await
                .with_context(|| format!("http module {label} upstream_request failed"))?
                .into_complete(label, HttpModuleStage::UpstreamRequest)?;
            if let Some(authority) = &context.request_authority {
                authority.check(req.uri(), label, "upstream_request")?;
            }
        }
        crate::http::protocol::l7::prepare_module_request_body_in_place(req);
        if chain.aggregate.needs_frozen_request {
            context.sync_frozen_request(req);
        }
        Ok(())
    }

    pub(crate) async fn on_upstream_response<R: ModuleResponseCarrier>(
        &mut self,
        mut response: R,
    ) -> Result<R> {
        let Some((chain, context)) = self.active_mut() else {
            return Ok(response);
        };
        context.set_response_status(response.status());
        context.apply_pending_response_headers(&mut response);
        for module in chain.upstream_response.iter() {
            let label = module.label();
            let wrapped = module
                .module
                .call(
                    HttpModuleStage::UpstreamResponse,
                    context,
                    HttpModuleEvent::UpstreamResponse(HttpModuleResponse::from_owner(
                        response.into_module_response(),
                    )),
                )
                .await
                .with_context(|| format!("http module {label} upstream_response failed"))?
                .upstream_response(label)?;
            context.set_response_status(wrapped.status());
            let mut wrapped = wrapped;
            context.apply_pending_response_headers(wrapped.as_owner_mut());
            response = R::from_module_response(wrapped.into_owner());
        }
        Ok(response)
    }

    pub(crate) async fn prepare_downstream_response<R: ModuleResponseCarrier>(
        &mut self,
        mut response: R,
    ) -> Result<R> {
        let Some((chain, context)) = self.active_mut() else {
            return Ok(response);
        };
        context.set_response_status(response.status());
        context.apply_pending_response_headers(&mut response);
        for module in chain.downstream_response.iter() {
            let applies = {
                let response_view = response.module_view();
                module
                    .module
                    .applies_to_downstream_response(context, &response_view)
            };
            if !applies {
                continue;
            }
            let label = module.label();
            let wrapped = module
                .module
                .call(
                    HttpModuleStage::DownstreamResponse,
                    context,
                    HttpModuleEvent::DownstreamResponse(HttpModuleResponse::from_owner(
                        response.into_module_response(),
                    )),
                )
                .await
                .with_context(|| format!("http module {label} downstream_response failed"))?
                .downstream_response(label)?;
            context.set_response_status(wrapped.status());
            let mut wrapped = wrapped;
            context.apply_pending_response_headers(wrapped.as_owner_mut());
            response = R::from_module_response(wrapped.into_owner());
        }
        Ok(response)
    }

    pub(crate) async fn on_retry(&mut self, attempt: usize, reason: &str) -> Result<()> {
        let Some((chain, context)) = self.active_mut() else {
            return Ok(());
        };
        let event = RetryEvent { attempt, reason };
        for module in chain.retry.iter() {
            let label = module.label();
            module
                .module
                .call(
                    HttpModuleStage::Retry,
                    context,
                    HttpModuleEvent::Retry(event),
                )
                .await
                .with_context(|| format!("http module {label} retry failed"))?
                .into_complete(label, HttpModuleStage::Retry)?;
        }
        Ok(())
    }

    pub(crate) async fn on_error(&mut self, err: &anyhow::Error) {
        let Some((chain, context)) = self.active_mut() else {
            return;
        };
        for module in chain.error.iter() {
            let label = module.label();
            if let Err(err) = module
                .module
                .call(HttpModuleStage::Error, context, HttpModuleEvent::Error(err))
                .await
                .and_then(|event| event.into_complete(label, HttpModuleStage::Error))
            {
                warn!(error = ?err, module = label, "http module error hook failed");
            }
        }
    }

    pub(crate) async fn on_logging(
        &mut self,
        response_status: Option<StatusCode>,
        err: Option<&anyhow::Error>,
    ) {
        let Some((chain, context)) = self.active_mut() else {
            return;
        };
        if let Some(status) = response_status {
            context.set_response_status(status);
        }
        for module in chain.log.iter() {
            let label = module.label();
            if let Err(err) = module
                .module
                .call(
                    HttpModuleStage::Log,
                    context,
                    HttpModuleEvent::Log {
                        response_status,
                        err,
                    },
                )
                .await
                .and_then(|event| event.into_complete(label, HttpModuleStage::Log))
            {
                warn!(error = ?err, module = label, "http module log hook failed");
            }
        }
    }
}
