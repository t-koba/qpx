mod dpop;
mod jwks;

#[cfg(test)]
mod tests;

use super::identity::{IdentityRequestContext, ResolvedIdentity};

use super::jwt::{
    CompiledIdentityClaims, JwtAlgorithm, decode_jwt_payload, decode_jwt_segment, json_i64_claim,
    parse_jwt_header, split_jwt, unix_seconds, validate_claims_with_skew,
};

use crate::pool::{FlightRole, SingleFlight};

use crate::runtime::RuntimeState;

use dpop::*;
use jwks::*;

use anyhow::{Result, anyhow};

use base64::Engine as _;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use http_body_util::BodyExt as _;

use hyper::Request;

use lru::LruCache;

use parking_lot::Mutex;

use qpx_core::config::{BearerIdentityConfig, BearerIdentitySourceConfig, DpopConfig};

use qpx_core::dpop::{
    DpopAlgorithm, DpopError, DpopJwk, DpopPolicy, DpopReplayError, DpopReplayKey, DpopReplayStore,
    DpopSignatureError, DpopSignatureVerifier, DpopValidationContext, access_token_jkt,
    validate_dpop,
};

use qpx_core::http_message::{
    Headers, OrdinaryHeaderMut, OrdinaryHeaderName, Response as OwnerResponse,
};

use qpx_http::body::Body;

use qpx_http::problem::{PROBLEM_JSON, ProblemDetails};

use ring::signature;

use serde::Deserialize;

use serde_json::Value;

use sha2::{Digest, Sha256};

use std::collections::{BTreeMap, HashMap};

use std::num::NonZeroUsize;

use std::sync::Arc;

use thiserror::Error;

use tokio::time::{Duration, Instant, timeout};

use url::Url;

use zeroize::Zeroizing;

const MAX_AUTHORITY_RESPONSE_BYTES: usize = 1024 * 1024;

const DEFAULT_JWKS_MAX_AGE_SECONDS: u64 = 300;

const MAX_JWKS_CACHE_SECONDS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DpopAuthErrorCode {
    InvalidProof,
    UseNonce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthenticationErrorCode {
    Dpop(DpopAuthErrorCode),
    DpopInvalidToken,
    BearerInvalidToken,
}

#[derive(Debug, Error)]
#[error("{detail}")]
pub(crate) struct BearerAuthenticationError {
    detail: String,
    nonce: Option<String>,
    code: AuthenticationErrorCode,
}

impl BearerAuthenticationError {
    fn new(detail: impl Into<String>, nonce: Option<&str>) -> Self {
        Self {
            detail: detail.into(),
            nonce: nonce.map(str::to_string),
            code: AuthenticationErrorCode::Dpop(DpopAuthErrorCode::InvalidProof),
        }
    }

    fn with_nonce_challenge(detail: impl Into<String>, nonce: Option<&str>) -> Self {
        Self {
            detail: detail.into(),
            nonce: nonce.map(str::to_string),
            code: AuthenticationErrorCode::Dpop(DpopAuthErrorCode::UseNonce),
        }
    }

    fn dpop_invalid_token(detail: impl Into<String>, nonce: Option<&str>) -> Self {
        Self {
            detail: detail.into(),
            nonce: nonce.map(str::to_string),
            code: AuthenticationErrorCode::DpopInvalidToken,
        }
    }

    fn invalid_token(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            nonce: None,
            code: AuthenticationErrorCode::BearerInvalidToken,
        }
    }

    fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }

    fn challenge(&self) -> &'static str {
        match self.code {
            AuthenticationErrorCode::Dpop(DpopAuthErrorCode::InvalidProof) => {
                "DPoP error=\"invalid_dpop_proof\""
            }
            AuthenticationErrorCode::Dpop(DpopAuthErrorCode::UseNonce) => {
                "DPoP error=\"use_dpop_nonce\""
            }
            AuthenticationErrorCode::DpopInvalidToken => "DPoP error=\"invalid_token\"",
            AuthenticationErrorCode::BearerInvalidToken => "Bearer error=\"invalid_token\"",
        }
    }

    fn is_dpop(&self) -> bool {
        matches!(
            self.code,
            AuthenticationErrorCode::Dpop(_) | AuthenticationErrorCode::DpopInvalidToken
        )
    }
}

#[derive(Debug, Error)]
#[error("{detail}")]
pub(crate) struct BearerAuthorityError {
    detail: String,
}

impl BearerAuthorityError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

pub(crate) fn identity_response_for_error(
    method: &http::Method,
    version: http::Version,
    proxy_name: &str,
    error: &anyhow::Error,
) -> Option<Result<OwnerResponse<Body>>> {
    if let Some(error) = error.downcast_ref::<BearerAuthenticationError>() {
        return Some(authentication_response(method, version, proxy_name, error));
    }
    if error.downcast_ref::<BearerAuthorityError>().is_some() {
        return Some(authority_response(method, version, proxy_name));
    }
    if error
        .downcast_ref::<super::signed_assertion::SignedAssertionAuthenticationError>()
        .is_some()
    {
        return Some(signed_assertion_response(method, version, proxy_name));
    }
    None
}

fn authentication_response(
    method: &http::Method,
    version: http::Version,
    proxy_name: &str,
    error: &BearerAuthenticationError,
) -> Result<OwnerResponse<Body>> {
    let title = if error.is_dpop() {
        "DPoP authentication required"
    } else {
        "Bearer authentication required"
    };
    let mut response = problem_response(
        method,
        version,
        proxy_name,
        http::StatusCode::UNAUTHORIZED,
        title,
        if error.is_dpop() {
            "The DPoP proof or bound token is invalid."
        } else {
            "The Bearer token is invalid."
        }
        .to_string(),
        Some(error.challenge()),
    )?;
    if error.is_dpop()
        && let Some(nonce) = error.nonce()
    {
        response
            .headers_mut()
            .insert(OrdinaryHeaderName::try_from("dpop-nonce")?, nonce.parse()?);
    }
    Ok(response)
}

fn signed_assertion_response(
    method: &http::Method,
    version: http::Version,
    proxy_name: &str,
) -> Result<OwnerResponse<Body>> {
    problem_response(
        method,
        version,
        proxy_name,
        http::StatusCode::UNAUTHORIZED,
        "Signed assertion authentication required",
        "The signed assertion is invalid.".to_string(),
        None,
    )
}

fn authority_response(
    method: &http::Method,
    version: http::Version,
    proxy_name: &str,
) -> Result<OwnerResponse<Body>> {
    problem_response(
        method,
        version,
        proxy_name,
        http::StatusCode::BAD_GATEWAY,
        "Bearer authority unavailable",
        "The Bearer verification authority is unavailable.".to_string(),
        None,
    )
}

fn problem_response(
    method: &http::Method,
    version: http::Version,
    proxy_name: &str,
    status: http::StatusCode,
    title: &str,
    detail: String,
    challenge: Option<&str>,
) -> Result<OwnerResponse<Body>> {
    let problem = ProblemDetails::new(status, title).with_detail(detail);
    let body = problem.to_json()?;
    let mut response = OwnerResponse::new(Body::from(body));
    *response.status_mut() = status;
    if let Some(challenge) = challenge {
        response.headers_mut().insert(
            http::header::WWW_AUTHENTICATE.try_into()?,
            challenge.parse()?,
        );
    }
    response.headers_mut().insert(
        http::header::CONTENT_TYPE.try_into()?,
        PROBLEM_JSON.parse()?,
    );
    Ok(crate::http::protocol::l7::finalize_response_for_request(
        method, version, proxy_name, response, false,
    ))
}

#[derive(Debug)]
pub(super) struct CompiledBearerIdentity {
    name: String,
    claims: CompiledIdentityClaims,
    source: BearerSource,
    dpop: Option<DpopRuntime>,
}

type DpopReplayId = (Arc<str>, Arc<str>);

#[derive(Debug)]
enum BearerSource {
    Jwt(JwtSource),
    Introspection(IntrospectionSource),
}

#[derive(Debug)]
struct JwtSource {
    issuer: String,
    audience: String,
    algorithms: Vec<JwtAlgorithm>,
    jwks: JwksSource,
    clock_skew_seconds: u64,
}

#[derive(Debug, Default)]
struct JwksCache {
    cached: Option<CachedJwks>,
    unknown_kid_refreshed_at: Option<Instant>,
    failed_refresh_at: Option<Instant>,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: Vec<JwkVerificationKey>,
    expires_at: Instant,
    cacheable: bool,
}

#[derive(Debug)]
struct IntrospectionSource {
    authority_timeout: Duration,
    endpoint: Url,
    client_id: String,
    client_secret: Zeroizing<String>,
    positive_cache_seconds: u64,
    negative_cache_seconds: u64,
    cache: Mutex<LruCache<[u8; 32], CachedIntrospection>>,
    flight: SingleFlight<[u8; 32], Result<Option<Value>, Arc<str>>>,
}

#[derive(Debug, Clone)]
struct CachedIntrospection {
    payload: Option<Value>,
    expires_at: Instant,
}

impl CompiledBearerIdentity {
    pub(super) fn from_config(name: &str, config: &BearerIdentityConfig) -> Result<Self> {
        if config.authority_timeout_ms == 0 {
            return Err(anyhow!("bearer authority_timeout_ms must be positive"));
        }
        let authority_timeout = Duration::from_millis(config.authority_timeout_ms);
        let source = match &config.source {
            BearerIdentitySourceConfig::Jwt {
                issuer,
                audience,
                algorithms,
                jwks_url,
                clock_skew_seconds,
                jwks_refresh_cooldown_seconds,
            } => {
                if issuer.trim().is_empty() || audience.trim().is_empty() {
                    return Err(anyhow!("bearer JWT issuer and audience are required"));
                }
                if *jwks_refresh_cooldown_seconds == 0 {
                    return Err(anyhow!(
                        "bearer jwks_refresh_cooldown_seconds must be positive"
                    ));
                }
                let algorithms = if algorithms.is_empty() {
                    vec![JwtAlgorithm::Rs256, JwtAlgorithm::Es256]
                } else {
                    algorithms
                        .iter()
                        .map(|value| JwtAlgorithm::parse_asymmetric(value))
                        .collect::<Result<Vec<_>>>()?
                };
                let url = parse_authority_url(jwks_url, "bearer.jwks_url")?;
                BearerSource::Jwt(JwtSource {
                    issuer: issuer.clone(),
                    audience: audience.clone(),
                    algorithms,
                    jwks: JwksSource {
                        authority_timeout,
                        refresh_cooldown: Duration::from_secs(*jwks_refresh_cooldown_seconds),
                        url,
                        cache: Mutex::new(JwksCache::default()),
                        flight: SingleFlight::new(),
                    },
                    clock_skew_seconds: *clock_skew_seconds,
                })
            }
            BearerIdentitySourceConfig::Introspection {
                endpoint,
                client_id,
                client_secret_env,
                positive_cache_seconds,
                negative_cache_seconds,
                cache_max_entries,
            } => {
                if client_id.trim().is_empty() || client_secret_env.trim().is_empty() {
                    return Err(anyhow!("introspection client credentials are required"));
                }
                if *positive_cache_seconds == 0
                    || *negative_cache_seconds == 0
                    || *cache_max_entries == 0
                {
                    return Err(anyhow!("introspection cache limits must be positive"));
                }
                let endpoint = parse_authority_url(endpoint, "bearer.introspection.endpoint")?;
                let client_secret = Zeroizing::new(std::env::var(client_secret_env).map_err(
                    |_| {
                        anyhow!(
                            "failed to read introspection client secret environment variable {client_secret_env}"
                        )
                    },
                )?);
                BearerSource::Introspection(IntrospectionSource {
                    authority_timeout,
                    endpoint,
                    client_id: client_id.clone(),
                    client_secret,
                    positive_cache_seconds: *positive_cache_seconds,
                    negative_cache_seconds: *negative_cache_seconds,
                    cache: Mutex::new(LruCache::new(
                        NonZeroUsize::new(*cache_max_entries).ok_or_else(|| {
                            anyhow!("introspection cache capacity must be positive")
                        })?,
                    )),
                    flight: SingleFlight::new(),
                })
            }
        };
        let dpop = config
            .dpop
            .as_ref()
            .map(DpopRuntime::from_config)
            .transpose()?;
        Ok(Self {
            name: name.to_string(),
            claims: CompiledIdentityClaims::from_config(&config.claims),
            source,
            dpop,
        })
    }

    pub(super) async fn extract(
        &self,
        state: &RuntimeState,
        headers: &Headers,
        request: Option<&IdentityRequestContext>,
    ) -> Result<ResolvedIdentity> {
        let authorization = match authorization_token(headers, self.dpop.is_some()) {
            Ok(authorization) => authorization,
            Err(message) => {
                if let Some(dpop) = self.dpop.as_ref() {
                    return Err(BearerAuthenticationError::new(
                        format!("bearer authorization rejected: {message}"),
                        dpop.nonce.as_deref(),
                    )
                    .into());
                }
                return Err(BearerAuthenticationError::invalid_token(format!(
                    "bearer authorization rejected: {message}"
                ))
                .into());
            }
        };
        let Some((token, dpop_scheme)) = authorization else {
            if let Some(dpop) = self.dpop.as_ref()
                && headers.contains_key(&dpop_header_name()?)
            {
                return Err(BearerAuthenticationError::dpop_invalid_token(
                    "DPoP authorization is required",
                    dpop.nonce.as_deref(),
                )
                .into());
            }
            return Ok(ResolvedIdentity::default());
        };
        let payload = match &self.source {
            BearerSource::Jwt(source) => source.verify(state, token).await,
            BearerSource::Introspection(source) => match source.introspect(state, token).await {
                Ok(Some(payload)) => Ok(payload),
                Ok(None) => Err(anyhow!("bearer token is inactive")),
                Err(error) => Err(error),
            },
        };
        let payload = match payload {
            Ok(payload) => payload,
            Err(error) => {
                if error.downcast_ref::<BearerAuthorityError>().is_some()
                    || error.downcast_ref::<BearerAuthenticationError>().is_some()
                {
                    return Err(error);
                }
                let detail = format!("bearer token rejected: {error}");
                let error = if let Some(dpop) = self.dpop.as_ref()
                    && dpop_scheme
                {
                    BearerAuthenticationError::dpop_invalid_token(detail, dpop.nonce.as_deref())
                } else {
                    BearerAuthenticationError::invalid_token(detail)
                };
                return Err(error.into());
            }
        };
        if let Some(dpop) = self.dpop.as_ref() {
            if dpop_scheme {
                let request = request.ok_or_else(|| {
                    BearerAuthenticationError::new(
                        "DPoP validation requires an HTTP request context",
                        dpop.nonce.as_deref(),
                    )
                })?;
                dpop.validate(headers, token, &payload, request)?;
            } else if dpop.required {
                return Err(BearerAuthenticationError::new(
                    "DPoP authorization scheme is required",
                    dpop.nonce.as_deref(),
                )
                .into());
            } else if headers.contains_key(&dpop_header_name()?) {
                return Err(BearerAuthenticationError::new(
                    "DPoP proof requires the DPoP authorization scheme",
                    dpop.nonce.as_deref(),
                )
                .into());
            } else if payload
                .get("cnf")
                .and_then(Value::as_object)
                .is_some_and(|cnf| cnf.contains_key("jkt"))
            {
                if access_token_jkt(&payload).is_err() {
                    return Err(BearerAuthenticationError::invalid_token(
                        "DPoP token binding claim is invalid",
                    )
                    .into());
                }
                // RFC 9449 section 7.2: a DPoP-bound token presented as
                // Bearer without proof is a downgrade and must be rejected
                // even when DPoP is optional.
                return Err(BearerAuthenticationError::new(
                    "DPoP-bound access token requires the DPoP authorization scheme",
                    dpop.nonce.as_deref(),
                )
                .into());
            }
        }
        Ok(self.claims.extract(&self.name, &payload))
    }
}

fn parse_authority_url(raw: &str, context: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).map_err(|error| anyhow!("{context} is invalid: {error}"))?;
    let loopback = url.scheme() == "http"
        && match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
            None => false,
        };
    if url.scheme() != "https" && !loopback {
        return Err(anyhow!("{context} must use https or loopback http"));
    }
    Ok(url)
}

fn dpop_header_name() -> Result<OrdinaryHeaderName> {
    Ok(OrdinaryHeaderName::try_from("dpop")?)
}

fn authorization_token(
    headers: &Headers,
    dpop_enabled: bool,
) -> std::result::Result<Option<(&str, bool)>, &'static str> {
    let name = OrdinaryHeaderName::try_from("authorization")
        .map_err(|_| "authorization field name is invalid")?;
    let mut values = headers.get_all(&name);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("authorization field must occur exactly once");
    }
    let value = value
        .to_str()
        .map_err(|_| "authorization field is not ASCII")?
        .trim();
    if value.is_empty() {
        return Err("authorization field is malformed");
    }
    let scheme_end = value
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(value.len());
    let scheme = &value[..scheme_end];
    let dpop_scheme = if scheme.eq_ignore_ascii_case("dpop") {
        if !dpop_enabled {
            return Ok(None);
        }
        true
    } else if scheme.eq_ignore_ascii_case("bearer") {
        false
    } else {
        return Ok(None);
    };
    let rest = &value[scheme_end..];
    if !rest.starts_with(' ') {
        return Err("bearer field is malformed");
    }
    let token = rest.trim_start_matches(' ');
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err("bearer field is malformed");
    }
    Ok(Some((token, dpop_scheme)))
}

impl JwtSource {
    async fn verify(&self, state: &RuntimeState, token: &str) -> Result<Value> {
        let segments = split_jwt(token)?;
        let header = parse_jwt_header(segments.header)?;
        let algorithm = JwtAlgorithm::parse_asymmetric(&header.alg)?;
        if !self.algorithms.contains(&algorithm) {
            return Err(anyhow!("JWT algorithm is not allowed"));
        }
        let key = self
            .jwks
            .verification_key(state, header.kid.as_deref(), algorithm)
            .await?;
        let signed = format!("{}.{}", segments.header, segments.payload);
        let signature = decode_jwt_segment(segments.signature)?;
        algorithm.verify_asymmetric(&key, signed.as_bytes(), &signature)?;
        let payload = decode_jwt_payload(segments.payload)?;
        validate_claims_with_skew(
            &payload,
            Some(&self.issuer),
            Some(&self.audience),
            self.clock_skew_seconds,
        )?;
        Ok(payload)
    }
}

impl IntrospectionSource {
    async fn introspect(&self, state: &RuntimeState, token: &str) -> Result<Option<Value>> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        loop {
            let now = Instant::now();
            {
                let mut cache = self.cache.lock();
                match cache.get(&digest) {
                    Some(entry) if now < entry.expires_at => return Ok(entry.payload.clone()),
                    Some(_) => {
                        cache.pop(&digest);
                    }
                    None => {}
                }
            }

            match self.flight.join(&digest).await {
                FlightRole::Leader(guard) => {
                    let cached = {
                        let mut cache = self.cache.lock();
                        let now = Instant::now();
                        match cache.get(&digest) {
                            Some(entry) if now < entry.expires_at => Some(entry.payload.clone()),
                            Some(_) => {
                                cache.pop(&digest);
                                None
                            }
                            None => None,
                        }
                    };
                    if let Some(payload) = cached {
                        guard.finish().await;
                        return Ok(payload);
                    }
                    let payload = match fetch_introspection(state, self, token).await {
                        Ok(payload) => payload,
                        Err(error) => {
                            let message = Arc::<str>::from(error.to_string());
                            guard.finish_with(Err(Arc::clone(&message))).await;
                            return Err(BearerAuthorityError::new(format!(
                                "introspection authority request failed: {message}"
                            ))
                            .into());
                        }
                    };
                    let now_unix = unix_seconds();
                    let ttl = if payload.is_some() {
                        payload
                            .as_ref()
                            .and_then(|value| json_i64_claim(value, "exp"))
                            .map(|exp| exp.saturating_sub(now_unix).max(0) as u64)
                            .unwrap_or(self.positive_cache_seconds)
                            .min(self.positive_cache_seconds)
                    } else {
                        self.negative_cache_seconds
                    };
                    if ttl > 0 {
                        self.cache.lock().put(
                            digest,
                            CachedIntrospection {
                                payload: payload.clone(),
                                expires_at: Instant::now() + Duration::from_secs(ttl),
                            },
                        );
                    }
                    guard.finish_with(Ok(payload.clone())).await;
                    return Ok(payload);
                }
                FlightRole::Follower(waiter) => {
                    if let Some(result) = waiter.await {
                        match result.as_ref() {
                            Ok(payload) => return Ok(payload.clone()),
                            Err(message) => {
                                return Err(BearerAuthorityError::new(format!(
                                    "introspection authority request failed: {message}"
                                ))
                                .into());
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn fetch_introspection(
    state: &RuntimeState,
    source: &IntrospectionSource,
    token: &str,
) -> Result<Option<Value>> {
    timeout(source.authority_timeout, async {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .finish();
        let authorization = super::oauth::oauth_client_secret_basic_header(
            &source.client_id,
            source.client_secret.as_str(),
        )?;
        let request = Request::builder()
            .method(http::Method::POST)
            .uri(source.endpoint.as_str())
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(http::header::AUTHORIZATION, authorization)
            .body(Body::from(body))?;
        let response = authority_request(state, &source.endpoint, request).await?;
        if !response.status().is_success() {
            return Err(anyhow!(
                "introspection endpoint returned {}",
                response.status()
            ));
        }
        let body = response
            .into_head_and_body()
            .1
            .limit_bytes(MAX_AUTHORITY_RESPONSE_BYTES)
            .collect()
            .await?
            .to_bytes();
        let payload: Value = serde_json::from_slice(&body)?;
        if !payload.is_object() {
            return Err(anyhow!("introspection response must be a JSON object"));
        }
        Ok(is_active(&payload)?.then_some(payload))
    })
    .await
    .map_err(|_| anyhow!("introspection authority request timed out"))?
}

async fn authority_request(
    state: &RuntimeState,
    url: &Url,
    request: Request<Body>,
) -> Result<OwnerResponse<Body>> {
    match url.scheme() {
        "http" => crate::http::protocol::common::request_with_shared_client(
            request,
            state.plan.limits.http1_max_header_bytes,
        )
        .await
        .map(OwnerResponse::from_http)
        .map_err(Into::into),
        "https" => {
            crate::upstream::origin::shared_reverse_https_request_with_trust(
                &state.pools,
                qpx_core::http_message::Request::from_http(request),
                None,
            )
            .await
        }
        scheme => Err(anyhow!("unsupported authority URL scheme: {scheme}")),
    }
}

fn is_active(payload: &Value) -> Result<bool> {
    payload
        .get("active")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow!("introspection response active must be a boolean"))
}

fn cache_max_age(headers: &impl OrdinaryHeaderMut) -> Option<u64> {
    let Ok(name) = OrdinaryHeaderName::try_from(http::header::CACHE_CONTROL) else {
        return Some(DEFAULT_JWKS_MAX_AGE_SECONDS);
    };
    let directives =
        qpx_core::http_token::value_members(headers.ordinary_values(&name)).collect::<Vec<_>>();
    if directives.iter().any(|directive| {
        let directive = *directive;
        let name = directive
            .split_once('=')
            .map_or(directive, |(name, _)| name)
            .trim();
        ["no-store", "no-cache", "private"]
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    }) {
        return None;
    }
    let directive_age = |name: &str| {
        directives.iter().find_map(|directive| {
            let (directive_name, value) = directive.split_once('=')?;
            if !directive_name.trim().eq_ignore_ascii_case(name) {
                return None;
            }
            value.trim().trim_matches('"').parse::<u64>().ok()
        })
    };
    Some(
        directive_age("s-maxage")
            .or_else(|| directive_age("max-age"))
            .unwrap_or(DEFAULT_JWKS_MAX_AGE_SECONDS),
    )
}
