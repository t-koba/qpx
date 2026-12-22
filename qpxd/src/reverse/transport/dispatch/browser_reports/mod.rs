use anyhow::{Result, anyhow};
use hyper::StatusCode;
use qpx_core::http_message::{
    Headers, OrdinaryHeaderName, Request as OwnerRequest, Response as OwnerResponse,
};
use qpx_core::redaction::redact_uri_query_keys;
use qpx_http::body::Body;

pub(super) async fn collect_browser_reports(
    req: OwnerRequest<Body>,
    config: &qpx_core::config::ReportingCollectorConfig,
    request_method: &http::Method,
    request_version: http::Version,
    proxy_name: &str,
    route_headers: Option<&qpx_core::rules::CompiledHeaderControl>,
    redact_query_keys: &[String],
) -> Result<OwnerResponse<Body>> {
    let finalize = |mut response: OwnerResponse<Body>| {
        crate::http::protocol::l7::finalize_response_with_headers_in_place(
            request_method,
            request_version,
            proxy_name,
            &mut response,
            route_headers,
            false,
        );
        response
    };
    if request_method != http::Method::POST {
        let mut response = reporting_problem_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "Browser report method is not allowed",
            "Reporting endpoints accept POST requests only",
        )?;
        response.headers_mut().insert(
            OrdinaryHeaderName::try_from(http::header::ALLOW).expect("ordinary header"),
            http::HeaderValue::from_static("POST"),
        );
        return Ok(finalize(response));
    }
    if req.headers().contains_key(
        &OrdinaryHeaderName::try_from(http::header::CONTENT_ENCODING).expect("ordinary header"),
    ) {
        return Ok(finalize(reporting_problem_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Encoded browser report is not supported",
            "Content-Encoding is not accepted by the report collector",
        )?));
    }
    let content_type = match single_media_type(req.headers()) {
        Ok(content_type) => content_type,
        Err(error) => {
            return Ok(finalize(reporting_problem_response(
                StatusCode::BAD_REQUEST,
                "Invalid browser report Content-Type",
                error.to_string().as_str(),
            )?));
        }
    };
    let legacy = match content_type.as_str() {
        "application/reports+json" => false,
        "application/csp-report" if config.accept_legacy_csp_reports => true,
        _ => {
            return Ok(finalize(reporting_problem_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Unsupported browser report media type",
                "Expected application/reports+json",
            )?));
        }
    };
    let bytes = match collect_bounded_report_body(req.into_head_and_body().1, config.max_body_bytes)
        .await
    {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(finalize(reporting_problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Browser report body is too large",
                error.to_string().as_str(),
            )?));
        }
    };
    let payload: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(payload) => payload,
        Err(error) => {
            return Ok(finalize(reporting_problem_response(
                StatusCode::BAD_REQUEST,
                "Invalid browser report",
                error.to_string().as_str(),
            )?));
        }
    };
    let report_count = match validate_and_observe_browser_reports(
        &payload,
        legacy,
        config.max_reports,
        redact_query_keys,
    ) {
        Ok((report_count, _)) => report_count,
        Err(error) => {
            return Ok(finalize(reporting_problem_response(
                StatusCode::BAD_REQUEST,
                "Invalid browser report",
                error.to_string().as_str(),
            )?));
        }
    };
    crate::reverse::transport::metrics::browser_reports_received(report_count as u64, legacy);
    let mut response = OwnerResponse::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    response.headers_mut().insert(
        OrdinaryHeaderName::try_from(http::header::CACHE_CONTROL).expect("ordinary header"),
        http::HeaderValue::from_static("no-store"),
    );
    Ok(finalize(response))
}

fn single_media_type(headers: &Headers) -> Result<String> {
    let mut values = headers.get_all(
        &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE).expect("ordinary header"),
    );
    let value = values
        .next()
        .ok_or_else(|| anyhow!("browser report Content-Type is missing"))?;
    if values.next().is_some() {
        return Err(anyhow!("browser report Content-Type must be a singleton"));
    }
    let value = value
        .to_str()
        .map_err(|_| anyhow!("browser report Content-Type is not ASCII"))?;
    let media_type = crate::http::media_type::media_type_without_parameters(value);
    if media_type.is_empty() {
        return Err(anyhow!("browser report Content-Type is empty"));
    }
    Ok(media_type.to_ascii_lowercase())
}

async fn collect_bounded_report_body(mut body: Body, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| anyhow!("browser report body length overflow"))?;
        if next > limit {
            return Err(anyhow!(
                "browser report body exceeds configured limit of {limit} bytes"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Validates report payloads and emits one structured event per report.
///
/// Returns the accepted count with the exact redacted URL strings that were
/// emitted, so tests can pin the observability surface without depending on
/// a tracing subscriber.
fn validate_and_observe_browser_reports(
    payload: &serde_json::Value,
    legacy: bool,
    max_reports: usize,
    redact_query_keys: &[String],
) -> Result<(usize, Vec<String>)> {
    if legacy {
        let report = payload
            .as_object()
            .and_then(|object| object.get("csp-report"))
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| anyhow!("legacy CSP report must contain a csp-report object"))?;
        let document_uri = bounded_report_string(report.get("document-uri"), "document-uri", 4096)?;
        let report_url = redact_uri_query_keys(document_uri, redact_query_keys);
        tracing::info!(
            report_type = "csp-violation",
            report_url = report_url.as_str(),
            "browser report received"
        );
        return Ok((1, vec![report_url]));
    }
    let reports = payload
        .as_array()
        .ok_or_else(|| anyhow!("Reporting API payload must be an array"))?;
    if reports.is_empty() || reports.len() > max_reports {
        return Err(anyhow!(
            "Reporting API payload must contain between 1 and {max_reports} reports"
        ));
    }
    let mut observed_urls = Vec::with_capacity(reports.len());
    for report in reports {
        let report = report
            .as_object()
            .ok_or_else(|| anyhow!("each Reporting API entry must be an object"))?;
        let report_type = bounded_report_string(report.get("type"), "type", 128)?;
        let raw_url = bounded_report_string(report.get("url"), "url", 4096)?;
        if !report.get("body").is_some_and(serde_json::Value::is_object) {
            return Err(anyhow!("Reporting API report body must be an object"));
        }
        let report_url = redact_uri_query_keys(raw_url, redact_query_keys);
        tracing::info!(
            report_type,
            report_url = report_url.as_str(),
            "browser report received"
        );
        observed_urls.push(report_url);
    }
    Ok((reports.len(), observed_urls))
}

fn bounded_report_string<'a>(
    value: Option<&'a serde_json::Value>,
    name: &str,
    max_bytes: usize,
) -> Result<&'a str> {
    let value = value
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("browser report {name} must be a string"))?;
    if value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(anyhow!("browser report {name} is invalid"));
    }
    Ok(value)
}

fn reporting_problem_response(
    status: StatusCode,
    title: &'static str,
    detail: &str,
) -> Result<OwnerResponse<Body>> {
    let body = qpx_http::problem::ProblemDetails::new(status, title)
        .with_detail(detail)
        .to_json()?;
    let mut response = OwnerResponse::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE).expect("ordinary header"),
        http::HeaderValue::from_static(qpx_http::problem::PROBLEM_JSON),
    );
    response.headers_mut().insert(
        OrdinaryHeaderName::try_from(http::header::CACHE_CONTROL).expect("ordinary header"),
        http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

#[cfg(test)]
mod browser_report_tests;

#[cfg(test)]
mod report_redaction_tests;
