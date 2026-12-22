use crate::http::protocol::l7::finalize_response_with_headers_in_place;
use crate::http::rpc::build_rpc_local_response;
use anyhow::{Result, anyhow};
use bytes::Bytes;
use hyper::{StatusCode, Version};
use qpx_core::config::LocalResponseConfig;
use qpx_core::http_message::{Headers, Response};
use qpx_http::body::Body;

#[derive(Debug, Clone)]
pub(crate) enum CompiledLocalResponse {
    Static(StaticLocalResponse),
    Dynamic(LocalResponseConfig),
}

#[derive(Debug, Clone)]
pub(crate) struct StaticLocalResponse {
    status: StatusCode,
    version: Version,
    headers: Headers,
    body: Bytes,
}

impl CompiledLocalResponse {
    pub(crate) fn compile(config: LocalResponseConfig) -> Result<Self> {
        if config.rpc.is_none() {
            let response = build_local_response(&config)?;
            return Ok(Self::Static(StaticLocalResponse {
                status: response.status(),
                version: response.version(),
                headers: response.headers().clone(),
                body: Bytes::from(config.body),
            }));
        }
        Ok(Self::Dynamic(config))
    }

    fn build(&self) -> Result<Response<Body>> {
        match self {
            Self::Static(compiled) => {
                let mut response =
                    Response::new(Body::from(compiled.body.clone()).mark_trailers_sanitized());
                *response.status_mut() = compiled.status;
                *response.version_mut() = compiled.version;
                *response.headers_mut() = compiled.headers.clone();
                Ok(response)
            }
            Self::Dynamic(config) => build_local_response(config),
        }
    }
}

pub(crate) fn build_local_response(config: &LocalResponseConfig) -> Result<Response<Body>> {
    let mut response = if let Some(rpc) = config.rpc.as_ref() {
        build_rpc_local_response(rpc, config.body.as_bytes())?
    } else {
        let status = StatusCode::from_u16(config.status)
            .map_err(|_| anyhow!("invalid local response status: {}", config.status))?;
        let mut response = Response::new(Body::from(config.body.clone()));
        *response.status_mut() = status;
        response
    };

    if let Some(content_type) = config.content_type.as_ref() {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE.try_into()?,
            http::HeaderValue::from_str(content_type)?,
        );
    } else if config.rpc.is_none() && !config.body.is_empty() {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE.try_into()?,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }

    apply_local_response_headers(response.headers_mut(), &config.headers)?;

    Ok(response)
}

// Config maps replace all occurrences of each parsed name, including Content-Length.
pub(super) fn apply_local_response_headers(
    headers: &mut Headers,
    custom: &std::collections::HashMap<String, String>,
) -> Result<()> {
    for (name, value) in custom {
        let name = http::header::HeaderName::from_bytes(name.as_bytes())?;
        let value = http::HeaderValue::from_str(value)?;
        if name == http::header::CONTENT_LENGTH {
            headers.set_content_length_value(value);
        } else {
            headers.insert(name.try_into()?, value);
        }
    }
    Ok(())
}

pub(crate) fn finalized_local_response(
    request_method: &http::Method,
    request_version: http::Version,
    proxy_name: &str,
    local: &LocalResponseConfig,
    headers: Option<&qpx_core::rules::CompiledHeaderControl>,
) -> Result<Response<Body>> {
    let mut response = build_local_response(local)?;
    finalize_response_with_headers_in_place(
        request_method,
        request_version,
        proxy_name,
        &mut response,
        headers,
        false,
    );
    Ok(response)
}

pub(crate) fn finalized_compiled_local_response(
    request_method: &http::Method,
    request_version: http::Version,
    proxy_name: &str,
    local: &CompiledLocalResponse,
    headers: Option<&qpx_core::rules::CompiledHeaderControl>,
) -> Result<Response<Body>> {
    let mut response = local.build()?;
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        request_method,
        request_version,
        proxy_name,
        &mut response,
        headers,
        false,
    );
    Ok(response)
}

#[cfg(test)]
mod tests;
