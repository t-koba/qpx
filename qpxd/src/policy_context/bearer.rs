use super::identity::ResolvedIdentity;
use crate::runtime::RuntimeState;
use anyhow::{Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use hyper::Request;
use lru::LruCache;
use parking_lot::Mutex;
use qpx_core::config::{BearerClaimsConfig, BearerIdentityConfig, BearerIdentitySourceConfig};
use qpx_core::http_message::{
    Headers, OrdinaryHeaderMut, OrdinaryHeaderName, Response as OwnerResponse,
};
use qpx_http::body::Body;
use qpx_http::problem::{PROBLEM_JSON, ProblemDetails};
use ring::signature;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::num::NonZeroUsize;
use std::sync::Arc;
use thiserror::Error;
use tokio::time::{Duration, Instant, timeout};
use url::Url;
use zeroize::Zeroizing;

const MAX_AUTHORITY_RESPONSE_BYTES: usize = 1024 * 1024;
const DEFAULT_JWKS_MAX_AGE_SECONDS: u64 = 300;
const MAX_JWKS_CACHE_SECONDS: u64 = 3600;

#[derive(Debug, Error)]
#[error("{detail}")]
pub(crate) struct BearerAuthenticationError {
    detail: String,
}

impl BearerAuthenticationError {
    fn invalid_token(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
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
    if error.downcast_ref::<BearerAuthenticationError>().is_some() {
        return Some(authentication_response(method, version, proxy_name));
    }
    if error.downcast_ref::<BearerAuthorityError>().is_some() {
        return Some(authority_response(method, version, proxy_name));
    }
    None
}

fn authentication_response(
    method: &http::Method,
    version: http::Version,
    proxy_name: &str,
) -> Result<OwnerResponse<Body>> {
    problem_response(
        method,
        version,
        proxy_name,
        http::StatusCode::UNAUTHORIZED,
        "Bearer authentication required",
        "The Bearer credential is invalid or expired.".to_string(),
        Some("Bearer error=\"invalid_token\""),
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
    claims: CompiledBearerClaims,
    source: BearerSource,
}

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

#[derive(Debug)]
struct JwksSource {
    authority_timeout: Duration,
    refresh_cooldown: Duration,
    url: Url,
    cache: tokio::sync::Mutex<JwksCache>,
}

#[derive(Debug, Default)]
struct JwksCache {
    cached: Option<CachedJwks>,
    unknown_kid_refresh_after: Option<Instant>,
    failed_refresh_retry_after: Option<Instant>,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: Vec<JwkVerificationKey>,
    expires_at: Instant,
    cacheable: bool,
}

#[derive(Debug, Clone)]
struct JwkVerificationKey {
    kid: Option<String>,
    // Only RSA keys may omit alg; selection then permits RS256/RS384/RS512 only.
    algorithm: Option<JwtAlgorithm>,
    key: Arc<[u8]>,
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
}

#[derive(Debug, Clone)]
struct CachedIntrospection {
    payload: Option<Value>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CompiledBearerClaims {
    user: Option<String>,
    groups: Option<String>,
    roles: Option<String>,
    entitlements: Option<String>,
    device_id: Option<String>,
    posture: Option<String>,
    tenant: Option<String>,
    auth_strength: Option<String>,
    idp: Option<String>,
    user_from_sub: bool,
    groups_separator: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
    #[serde(default)]
    b64: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JwtAlgorithm {
    Rs256,
    Rs384,
    Rs512,
    Es256,
    Es384,
    Ed25519,
}

impl JwtAlgorithm {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "EDDSA" => Ok(Self::Ed25519),
            other => Err(anyhow!("unsupported JWT algorithm: {other}")),
        }
    }

    fn verify(self, public_key: &[u8], data: &[u8], signature_bytes: &[u8]) -> Result<()> {
        let verification_algorithm: &'static dyn signature::VerificationAlgorithm = match self {
            Self::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            Self::Es256 => &signature::ECDSA_P256_SHA256_FIXED,
            Self::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
            Self::Ed25519 => &signature::ED25519,
        };
        signature::UnparsedPublicKey::new(verification_algorithm, public_key)
            .verify(data, signature_bytes)
            .map_err(|_| anyhow!("JWT signature verification failed"))
    }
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
                if *jwks_refresh_cooldown_seconds == 0 || *jwks_refresh_cooldown_seconds > 300 {
                    return Err(anyhow!(
                        "bearer jwks_refresh_cooldown_seconds must be between 1 and 300"
                    ));
                }
                if *clock_skew_seconds > 300 {
                    return Err(anyhow!("bearer clock_skew_seconds must not exceed 300"));
                }
                let algorithms = if algorithms.is_empty() {
                    vec![JwtAlgorithm::Rs256, JwtAlgorithm::Es256]
                } else {
                    algorithms
                        .iter()
                        .map(|value| JwtAlgorithm::parse(value))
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
                        cache: tokio::sync::Mutex::new(JwksCache::default()),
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
                })
            }
        };
        Ok(Self {
            name: name.to_string(),
            claims: CompiledBearerClaims::from_config(&config.claims),
            source,
        })
    }

    pub(super) async fn extract(
        &self,
        state: &RuntimeState,
        headers: &Headers,
    ) -> Result<ResolvedIdentity> {
        let token = match bearer_token(headers) {
            Ok(token) => token,
            Err(message) => {
                return Err(BearerAuthenticationError::invalid_token(format!(
                    "bearer authorization rejected: {message}"
                ))
                .into());
            }
        };
        let Some(token) = token else {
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
                return Err(BearerAuthenticationError::invalid_token(format!(
                    "bearer token rejected: {error}"
                ))
                .into());
            }
        };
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

fn bearer_token(headers: &Headers) -> std::result::Result<Option<&str>, &'static str> {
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
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    let rest = &value[scheme_end..];
    if !rest.starts_with(' ') {
        return Err("bearer field is malformed");
    }
    let token = rest.trim_start_matches(' ');
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err("bearer field is malformed");
    }
    Ok(Some(token))
}

impl JwtSource {
    async fn verify(&self, state: &RuntimeState, token: &str) -> Result<Value> {
        let mut segments = token.split('.');
        let header_segment = segments
            .next()
            .ok_or_else(|| anyhow!("missing JWT header"))?;
        let payload_segment = segments
            .next()
            .ok_or_else(|| anyhow!("missing JWT payload"))?;
        let signature_segment = segments
            .next()
            .ok_or_else(|| anyhow!("missing JWT signature"))?;
        if segments.next().is_some() {
            return Err(anyhow!("JWT must contain exactly three segments"));
        }
        let header: JwtHeader = serde_json::from_slice(&decode_jwt_segment(header_segment)?)?;
        if header.crit.is_some() || header.b64 == Some(false) {
            return Err(anyhow!("JWT critical header parameters are unsupported"));
        }
        let algorithm = JwtAlgorithm::parse(&header.alg)?;
        if !self.algorithms.contains(&algorithm) {
            return Err(anyhow!("JWT algorithm is not allowed"));
        }
        let key = self
            .jwks
            .verification_key(state, header.kid.as_deref(), algorithm)
            .await?;
        let signed = format!("{header_segment}.{payload_segment}");
        let signature = decode_jwt_segment(signature_segment)?;
        algorithm.verify(&key, signed.as_bytes(), &signature)?;
        let payload: Value = serde_json::from_slice(&decode_jwt_segment(payload_segment)?)?;
        validate_claims_with_skew(
            &payload,
            &self.issuer,
            &self.audience,
            self.clock_skew_seconds,
        )?;
        Ok(payload)
    }
}

impl JwksSource {
    async fn verification_key(
        &self,
        state: &RuntimeState,
        kid: Option<&str>,
        algorithm: JwtAlgorithm,
    ) -> Result<Arc<[u8]>> {
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        if let Some(cached) = cache
            .cached
            .as_ref()
            .filter(|cached| now < cached.expires_at)
        {
            if let Some(key) = select_jwks_key(Some(cached), kid, algorithm)? {
                return Ok(key);
            }
            if cache.unknown_kid_refresh_after.is_some_and(|at| now < at) {
                return Err(anyhow!("JWT signing key was not found"));
            }

            // A missing `kid` is attacker-controlled. Refresh at most once per
            // interval for this source, and never let its failure turn a key
            // miss against a still-fresh set into an authority error.
            cache.unknown_kid_refresh_after = Some(now + self.refresh_cooldown);
            let fetched = match fetch_jwks(state, &self.url, self.authority_timeout).await {
                Ok(fetched) => fetched,
                Err(_) => return Err(anyhow!("JWT signing key was not found")),
            };
            let key = select_jwks_key(Some(&fetched), kid, algorithm)?;
            if fetched.cacheable {
                cache.cached = Some(fetched);
            }
            return key.ok_or_else(|| anyhow!("JWT signing key was not found"));
        }

        if cache.failed_refresh_retry_after.is_some_and(|at| now < at)
            || (cache.cached.is_none()
                && cache.unknown_kid_refresh_after.is_some_and(|at| now < at))
        {
            return Err(
                BearerAuthorityError::new("JWKS refresh is temporarily unavailable").into(),
            );
        }

        let fetched = match fetch_jwks(state, &self.url, self.authority_timeout).await {
            Ok(fetched) => fetched,
            Err(error) => {
                cache.failed_refresh_retry_after =
                    Some(Instant::now() + self.authority_timeout.max(Duration::from_secs(1)));
                return Err(BearerAuthorityError::new(format!(
                    "JWKS authority request failed: {error}"
                ))
                .into());
            }
        };
        cache.failed_refresh_retry_after = None;
        cache.unknown_kid_refresh_after = Some(Instant::now() + self.refresh_cooldown);
        let key = select_jwks_key(Some(&fetched), kid, algorithm)?;
        if fetched.cacheable {
            cache.cached = Some(fetched);
        } else {
            cache.cached = None;
        }
        key.ok_or_else(|| anyhow!("JWT signing key was not found"))
    }
}

fn select_jwks_key(
    cached: Option<&CachedJwks>,
    kid: Option<&str>,
    algorithm: JwtAlgorithm,
) -> Result<Option<Arc<[u8]>>> {
    let Some(cached) = cached else {
        return Ok(None);
    };
    let mut matching = cached.keys.iter().filter(|key| {
        key.algorithm.map_or_else(
            || {
                matches!(
                    algorithm,
                    JwtAlgorithm::Rs256 | JwtAlgorithm::Rs384 | JwtAlgorithm::Rs512
                )
            },
            |key_algorithm| key_algorithm == algorithm,
        ) && kid.is_none_or(|kid| key.kid.as_deref() == Some(kid))
    });
    let Some(key) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(anyhow!("JWT signing key is ambiguous"));
    }
    Ok(Some(key.key.clone()))
}

impl IntrospectionSource {
    async fn introspect(&self, state: &RuntimeState, token: &str) -> Result<Option<Value>> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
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
        let payload = fetch_introspection(state, self, token)
            .await
            .map_err(|error| {
                BearerAuthorityError::new(format!(
                    "introspection authority request failed: {error}"
                ))
            })?;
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
        Ok(payload)
    }
}

async fn fetch_jwks(
    state: &RuntimeState,
    url: &Url,
    authority_timeout: Duration,
) -> Result<CachedJwks> {
    timeout(authority_timeout, async {
        let request = Request::builder()
            .method(http::Method::GET)
            .uri(url.as_str())
            .body(Body::empty())?;
        let response = authority_request(state, url, request).await?;
        if !response.status().is_success() {
            return Err(anyhow!("JWKS endpoint returned {}", response.status()));
        }
        let max_age =
            cache_max_age(response.headers()).map(|seconds| seconds.min(MAX_JWKS_CACHE_SECONDS));
        let body = response
            .into_head_and_body()
            .1
            .limit_bytes(MAX_AUTHORITY_RESPONSE_BYTES)
            .collect()
            .await?
            .to_bytes();
        let document: JwksDocument = serde_json::from_slice(&body)?;
        let keys = verification_keys(document)?;
        if keys.is_empty() {
            return Err(anyhow!("JWKS contains no supported verification keys"));
        }
        Ok(CachedJwks {
            keys,
            expires_at: Instant::now() + Duration::from_secs(max_age.unwrap_or(0)),
            cacheable: max_age.is_some_and(|seconds| seconds > 0),
        })
    })
    .await
    .map_err(|_| anyhow!("JWKS authority request timed out"))?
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
        "http" => crate::http::protocol::common::request_with_shared_client(request)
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

fn validate_claims_with_skew(
    payload: &Value,
    issuer: &str,
    audience: &str,
    skew: u64,
) -> Result<()> {
    if payload.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(anyhow!("JWT issuer mismatch"));
    }
    let audience_matches = match payload.get("aud") {
        Some(Value::String(value)) => value == audience,
        Some(Value::Array(values)) => values.iter().any(|value| value.as_str() == Some(audience)),
        _ => false,
    };
    if !audience_matches {
        return Err(anyhow!("JWT audience mismatch"));
    }
    let now = unix_seconds();
    let skew = i64::try_from(skew).unwrap_or(i64::MAX);
    let exp = json_i64_claim(payload, "exp").ok_or_else(|| anyhow!("JWT exp is missing"))?;
    if now.saturating_sub(skew) >= exp {
        return Err(anyhow!("JWT is expired"));
    }
    if let Some(value) = payload.get("nbf") {
        let nbf = value
            .as_i64()
            .ok_or_else(|| anyhow!("JWT nbf is invalid"))?;
        if now.saturating_add(skew) < nbf {
            return Err(anyhow!("JWT is not yet valid"));
        }
    }
    Ok(())
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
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

fn decode_jwt_segment(segment: &str) -> Result<Vec<u8>> {
    if segment.is_empty() {
        return Err(anyhow!("empty JWT segment"));
    }
    URL_SAFE_NO_PAD
        .decode(segment.as_bytes())
        .map_err(|error| anyhow!("invalid base64url segment: {error}"))
}

fn json_i64_claim(payload: &Value, claim: &str) -> Option<i64> {
    payload.get(claim)?.as_i64()
}

fn json_string_claim(payload: &Value, claim: &str) -> Option<String> {
    payload
        .get(claim)?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn json_list_claim(payload: &Value, claim: &str, separator: Option<&str>) -> Vec<String> {
    let Some(value) = payload.get(claim) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match value {
        Value::String(raw) => {
            let separator = separator.unwrap_or(",");
            for item in raw.split(separator) {
                let item = item.trim();
                if !item.is_empty() && !out.iter().any(|existing| existing == item) {
                    out.push(item.to_string());
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                if let Some(item) = value.as_str().map(str::trim)
                    && !item.is_empty()
                    && !out.iter().any(|existing| existing == item)
                {
                    out.push(item.to_string());
                }
            }
        }
        _ => {}
    }
    out
}

impl CompiledBearerClaims {
    fn from_config(config: &BearerClaimsConfig) -> Self {
        Self {
            user: config.user.clone(),
            groups: config.groups.clone(),
            roles: config.roles.clone(),
            entitlements: config.entitlements.clone(),
            device_id: config.device_id.clone(),
            posture: config.posture.clone(),
            tenant: config.tenant.clone(),
            auth_strength: config.auth_strength.clone(),
            idp: config.idp.clone(),
            user_from_sub: config.user_from_sub,
            groups_separator: config.groups_separator.clone(),
        }
    }

    fn extract(&self, source_name: &str, payload: &Value) -> ResolvedIdentity {
        let mut identity = ResolvedIdentity::default();
        if self.user_from_sub {
            identity.user = json_string_claim(payload, "sub");
        }
        if identity.user.is_none() {
            identity.user = self
                .user
                .as_deref()
                .and_then(|claim| json_string_claim(payload, claim));
        }
        identity.groups = self
            .groups
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, self.groups_separator.as_deref()))
            .unwrap_or_default();
        identity.roles = self
            .roles
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, None))
            .unwrap_or_default();
        identity.entitlements = self
            .entitlements
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, None))
            .unwrap_or_default();
        identity.device_id = self
            .device_id
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        identity.posture = self
            .posture
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, None))
            .unwrap_or_default();
        identity.tenant = self
            .tenant
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        identity.auth_strength = self
            .auth_strength
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        identity.idp = self
            .idp
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        if identity.user.is_some()
            || !identity.groups.is_empty()
            || !identity.roles.is_empty()
            || !identity.entitlements.is_empty()
            || identity.device_id.is_some()
            || !identity.posture.is_empty()
            || identity.tenant.is_some()
            || identity.auth_strength.is_some()
            || identity.idp.is_some()
        {
            identity.identity_source = Some(source_name.to_string());
        }
        identity
    }
}

#[derive(Deserialize)]
struct JwksDocument {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

fn verification_keys(document: JwksDocument) -> Result<Vec<JwkVerificationKey>> {
    document
        .keys
        .into_iter()
        .filter_map(|jwk| match JwkVerificationKey::try_from(jwk) {
            Ok(Some(key)) => Some(Ok(key)),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        })
        .collect()
}

impl JwkVerificationKey {
    fn try_from(jwk: Jwk) -> Result<Option<Self>> {
        if jwk.key_use.as_deref().is_some_and(|value| value != "sig")
            || jwk
                .key_ops
                .as_ref()
                .is_some_and(|operations| !operations.iter().any(|operation| operation == "verify"))
        {
            return Ok(None);
        }
        match jwk.kty.as_str() {
            "EC" if jwk.crv.as_deref() == Some("P-256")
                && jwk
                    .alg
                    .as_deref()
                    .is_none_or(|algorithm| algorithm == "ES256") =>
            {
                let mut key = vec![4];
                key.extend(
                    URL_SAFE_NO_PAD.decode(jwk.x.ok_or_else(|| anyhow!("JWK x is missing"))?)?,
                );
                key.extend(
                    URL_SAFE_NO_PAD.decode(jwk.y.ok_or_else(|| anyhow!("JWK y is missing"))?)?,
                );
                if key.len() != 65 {
                    return Err(anyhow!("P-256 JWK coordinates have invalid length"));
                }
                Ok(Some(Self {
                    kid: jwk.kid,
                    algorithm: Some(JwtAlgorithm::Es256),
                    key: Arc::from(key),
                }))
            }
            "EC" if jwk.crv.as_deref() == Some("P-384")
                && jwk
                    .alg
                    .as_deref()
                    .is_none_or(|algorithm| algorithm == "ES384") =>
            {
                let mut key = vec![4];
                key.extend(
                    URL_SAFE_NO_PAD.decode(jwk.x.ok_or_else(|| anyhow!("JWK x is missing"))?)?,
                );
                key.extend(
                    URL_SAFE_NO_PAD.decode(jwk.y.ok_or_else(|| anyhow!("JWK y is missing"))?)?,
                );
                if key.len() != 97 {
                    return Err(anyhow!("P-384 JWK coordinates have invalid length"));
                }
                Ok(Some(Self {
                    kid: jwk.kid,
                    algorithm: Some(JwtAlgorithm::Es384),
                    key: Arc::from(key),
                }))
            }
            "OKP"
                if jwk.crv.as_deref() == Some("Ed25519")
                    && jwk
                        .alg
                        .as_deref()
                        .is_none_or(|algorithm| algorithm == "EdDSA") =>
            {
                let key =
                    URL_SAFE_NO_PAD.decode(jwk.x.ok_or_else(|| anyhow!("JWK x is missing"))?)?;
                if key.len() != 32 {
                    return Err(anyhow!("Ed25519 JWK public key has invalid length"));
                }
                Ok(Some(Self {
                    kid: jwk.kid,
                    algorithm: Some(JwtAlgorithm::Ed25519),
                    key: Arc::from(key),
                }))
            }
            "RSA"
                if jwk
                    .alg
                    .as_deref()
                    .is_none_or(|algorithm| matches!(algorithm, "RS256" | "RS384" | "RS512")) =>
            {
                let n =
                    URL_SAFE_NO_PAD.decode(jwk.n.ok_or_else(|| anyhow!("JWK n is missing"))?)?;
                let e =
                    URL_SAFE_NO_PAD.decode(jwk.e.ok_or_else(|| anyhow!("JWK e is missing"))?)?;
                if n.is_empty() || e.is_empty() {
                    return Err(anyhow!("RSA JWK modulus or exponent is empty"));
                }
                let algorithm = jwk.alg.as_deref().map(JwtAlgorithm::parse).transpose()?;
                Ok(Some(Self {
                    kid: jwk.kid,
                    algorithm,
                    key: Arc::from(der_rsa_public_key(&n, &e)),
                }))
            }
            _ => Ok(None),
        }
    }
}

fn der_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut body = der_integer(modulus);
    body.extend(der_integer(exponent));
    der_tlv(0x30, &body)
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let value = value
        .iter()
        .skip_while(|byte| **byte == 0)
        .copied()
        .collect::<Vec<_>>();
    let mut body = if value.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut prefixed = vec![0];
        prefixed.extend(value);
        prefixed
    } else {
        value
    };
    if body.is_empty() {
        body.push(0);
    }
    der_tlv(0x02, &body)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut output = vec![tag];
    if body.len() < 128 {
        output.push(body.len() as u8);
    } else {
        let bytes = body.len().to_be_bytes();
        let significant = bytes
            .iter()
            .skip_while(|byte| **byte == 0)
            .copied()
            .collect::<Vec<_>>();
        output.push(0x80 | significant.len() as u8);
        output.extend(significant);
    }
    output.extend(body);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Runtime;
    use qpx_core::config::Config;
    use ring::signature::{EcdsaKeyPair, KeyPair as _};
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    static ENV_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn test_env_name(label: &str) -> String {
        format!(
            "QPX_TEST_BEARER_{}_{}_{}",
            label,
            std::process::id(),
            ENV_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn test_runtime_state() -> Arc<RuntimeState> {
        let config: Config = serde_yaml::from_str("edges: []\n").expect("config");
        Runtime::new(config).expect("runtime").state()
    }

    struct CapturedRequest {
        head: String,
        body: String,
    }

    impl CapturedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.head.lines().find_map(|line| {
                let (header_name, value) = line.split_once(':')?;
                header_name
                    .trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim())
            })
        }
    }

    enum ServerAction {
        Respond {
            status: &'static str,
            headers: Vec<(&'static str, String)>,
            body: String,
        },
        StallBody {
            content_length: usize,
            delay: Duration,
        },
    }

    impl ServerAction {
        fn json(body: impl Into<String>) -> Self {
            Self::json_with_cache_control(body, None)
        }

        fn json_with_cache_control(body: impl Into<String>, cache_control: Option<&str>) -> Self {
            let mut headers = vec![("Content-Type", "application/json".to_string())];
            if let Some(value) = cache_control {
                headers.push(("Cache-Control", value.to_string()));
            }
            Self::Respond {
                status: "200 OK",
                headers,
                body: body.into(),
            }
        }
    }

    async fn spawn_authority(
        actions: Vec<ServerAction>,
    ) -> (
        std::net::SocketAddr,
        mpsc::UnboundedReceiver<CapturedRequest>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind authority");
        let addr = listener.local_addr().expect("authority addr");
        let (sender, receiver) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            for action in actions {
                let (mut stream, _) = listener.accept().await.expect("accept authority");
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
                let header_end = raw
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|position| position + 4)
                    .unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let content_length = crate::test_util::declared_content_length(&head);
                while raw.len() < header_end + content_length {
                    let n = stream.read(&mut buf).await.expect("read authority body");
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let body_end = raw.len().min(header_end + content_length);
                let body = String::from_utf8_lossy(&raw[header_end..body_end]).into_owned();
                let _ = sender.send(CapturedRequest { head, body });
                match action {
                    ServerAction::Respond {
                        status,
                        headers,
                        body,
                    } => {
                        let mut response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        for (name, value) in headers {
                            response.push_str(name);
                            response.push_str(": ");
                            response.push_str(&value);
                            response.push_str("\r\n");
                        }
                        response.push_str("\r\n");
                        response.push_str(&body);
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                    ServerAction::StallBody {
                        content_length,
                        delay,
                    } => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n{{"
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        });
        (addr, receiver)
    }

    struct Es256Signer {
        pkcs8: Vec<u8>,
        public: Vec<u8>,
    }

    impl Es256Signer {
        fn generate() -> Self {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .expect("generate pkcs8");
            let pair = EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .expect("ecdsa keypair");
            let public = pair.public_key().as_ref().to_vec();
            assert_eq!(public.len(), 65, "uncompressed P-256 public point");
            Self {
                pkcs8: pkcs8.as_ref().to_vec(),
                public,
            }
        }

        fn sign_with_header(&self, header: Value, payload: &Value) -> String {
            let rng = ring::rand::SystemRandom::new();
            let pair = EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &self.pkcs8,
                &rng,
            )
            .expect("ecdsa keypair");
            let header_segment = encode_segment(&header);
            let payload_segment = encode_segment(payload);
            let signing_input = format!("{header_segment}.{payload_segment}");
            let signature = pair
                .sign(&rng, signing_input.as_bytes())
                .expect("ecdsa sign");
            format!(
                "{signing_input}.{}",
                URL_SAFE_NO_PAD.encode(signature.as_ref())
            )
        }

        fn sign(&self, kid: &str, payload: &Value) -> String {
            self.sign_with_header(json!({"alg": "ES256", "kid": kid, "typ": "JWT"}), payload)
        }

        fn jwk(&self, kid: &str) -> Value {
            json!({
                "kty": "EC",
                "kid": kid,
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(&self.public[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&self.public[33..65]),
            })
        }
    }

    fn encode_segment(value: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("segment json"))
    }

    fn now() -> i64 {
        unix_seconds()
    }

    fn jwt_payload() -> Value {
        json!({
            "iss": "https://issuer.example",
            "aud": ["other", "api"],
            "sub": "alice",
            "user_claim": "fallback-alice",
            "groups": "eng, ops",
            "roles": ["admin", "auditor"],
            "entitlements": ["repo:a", "repo:b"],
            "device_id": "device-1",
            "posture": ["managed", "compliant"],
            "tenant": "tenant-a",
            "amr": "mfa",
            "idp_claim": "corp-idp",
            "nbf": now() - 10,
            "exp": now() + 300,
        })
    }

    fn full_claims() -> Value {
        json!({
            "user_from_sub": true,
            "user": "user_claim",
            "groups": "groups",
            "roles": "roles",
            "entitlements": "entitlements",
            "device_id": "device_id",
            "posture": "posture",
            "tenant": "tenant",
            "auth_strength": "amr",
            "idp": "idp_claim",
            "groups_separator": ",",
        })
    }

    fn compile_bearer(source: Value, claims: Value, timeout_ms: u64) -> CompiledBearerIdentity {
        let config: BearerIdentityConfig = serde_json::from_value(json!({
            "authority_timeout_ms": timeout_ms,
            "source": source,
            "claims": claims,
        }))
        .expect("bearer config");
        CompiledBearerIdentity::from_config("bearer", &config).expect("compile bearer")
    }

    fn jwt_identity(
        jwks_url: &str,
        algorithms: &[&str],
        clock_skew_seconds: u64,
    ) -> CompiledBearerIdentity {
        jwt_identity_with_refresh_cooldown(jwks_url, algorithms, clock_skew_seconds, 30)
    }

    fn jwt_identity_with_refresh_cooldown(
        jwks_url: &str,
        algorithms: &[&str],
        clock_skew_seconds: u64,
        refresh_cooldown_seconds: u64,
    ) -> CompiledBearerIdentity {
        compile_bearer(
            json!({
                "mode": "jwt",
                "issuer": "https://issuer.example",
                "audience": "api",
                "algorithms": algorithms,
                "jwks_url": jwks_url,
                "clock_skew_seconds": clock_skew_seconds,
                "jwks_refresh_cooldown_seconds": refresh_cooldown_seconds,
            }),
            full_claims(),
            300,
        )
    }

    fn authorization_headers(value: &str) -> Headers {
        let mut headers = Headers::new();
        headers.append(
            OrdinaryHeaderName::try_from("authorization").expect("authorization"),
            http::HeaderValue::from_str(value).expect("header value"),
        );
        headers
    }

    fn header_value<'a>(response: &'a OwnerResponse<Body>, name: &str) -> Option<&'a str> {
        let name = OrdinaryHeaderName::try_from(name).expect("ordinary header");
        response
            .headers()
            .get(&name)
            .and_then(|value| value.to_str().ok())
    }

    fn assert_invalid_token(error: &anyhow::Error) {
        assert!(
            error.downcast_ref::<BearerAuthenticationError>().is_some(),
            "expected invalid token error, got {error:#}"
        );
        let response =
            identity_response_for_error(&http::Method::GET, http::Version::HTTP_11, "qpx", error)
                .expect("identity response")
                .expect("response build");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            header_value(&response, "www-authenticate"),
            Some("Bearer error=\"invalid_token\"")
        );
    }

    fn assert_authority_failure(error: &anyhow::Error) {
        assert!(
            error.downcast_ref::<BearerAuthorityError>().is_some(),
            "expected authority error, got {error:#}"
        );
        let response =
            identity_response_for_error(&http::Method::GET, http::Version::HTTP_11, "qpx", error)
                .expect("identity response")
                .expect("response build");
        assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
        assert_eq!(header_value(&response, "www-authenticate"), None);
    }

    #[tokio::test]
    async fn authorization_selection_preserves_non_bearer_and_rejects_malformed_bearer() {
        let state = test_runtime_state();
        let identity = jwt_identity("https://issuer.example/jwks", &["ES256"], 30);

        let empty = identity
            .extract(&state, &Headers::new())
            .await
            .expect("no credential");
        assert!(empty.user.is_none());
        assert!(empty.identity_source.is_none());
        for value in ["Basic dXNlcjpwYXNz", "DPoP token", "Custom scheme"] {
            let extracted = identity
                .extract(&state, &authorization_headers(value))
                .await
                .expect("unclaimed authorization scheme");
            assert!(extracted.user.is_none(), "{value}");
            assert!(extracted.identity_source.is_none(), "{value}");
        }
        assert_eq!(
            bearer_token(&authorization_headers("Bearer    token")),
            Ok(Some("token")),
            "multiple SP characters separate the scheme and credential"
        );
        for value in [
            "",
            "Bearer",
            "Bearer ",
            "Bearer\ttoken",
            "Bearer token extra",
        ] {
            let error = identity
                .extract(&state, &authorization_headers(value))
                .await
                .expect_err("malformed bearer must fail");
            assert_invalid_token(&error);
        }

        let mut non_ascii = Headers::new();
        non_ascii.append(
            OrdinaryHeaderName::try_from("authorization").expect("authorization"),
            http::HeaderValue::from_bytes(b"Bearer \xff").expect("opaque header"),
        );
        let error = identity
            .extract(&state, &non_ascii)
            .await
            .expect_err("non-ASCII bearer must fail");
        assert_invalid_token(&error);

        let mut duplicate = Headers::new();
        let name = OrdinaryHeaderName::try_from("authorization").expect("authorization");
        duplicate.append(name.clone(), http::HeaderValue::from_static("Bearer one"));
        duplicate.append(name, http::HeaderValue::from_static("Bearer two"));
        let error = identity
            .extract(&state, &duplicate)
            .await
            .expect_err("duplicate authorization must fail");
        assert_invalid_token(&error);
    }

    #[tokio::test]
    async fn jwt_verifies_claims_and_rejects_signature_algorithm_and_temporal_failures() {
        let state = test_runtime_state();
        let signer = Es256Signer::generate();
        let other_signer = Es256Signer::generate();
        let (addr, _requests) = spawn_authority(vec![ServerAction::json(
            serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).expect("jwks"),
        )])
        .await;
        let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
        let token = signer.sign("k1", &jwt_payload());
        let resolved = identity
            .extract(&state, &authorization_headers(&format!("Bearer {token}")))
            .await
            .expect("valid JWT");
        assert_eq!(resolved.user.as_deref(), Some("alice"));
        assert_eq!(resolved.groups, ["eng", "ops"]);
        assert_eq!(resolved.roles, ["admin", "auditor"]);
        assert_eq!(resolved.entitlements, ["repo:a", "repo:b"]);
        assert_eq!(resolved.device_id.as_deref(), Some("device-1"));
        assert_eq!(resolved.posture, ["managed", "compliant"]);
        assert_eq!(resolved.tenant.as_deref(), Some("tenant-a"));
        assert_eq!(resolved.auth_strength.as_deref(), Some("mfa"));
        assert_eq!(resolved.idp.as_deref(), Some("corp-idp"));
        assert_eq!(resolved.identity_source.as_deref(), Some("bearer"));

        let now = now();
        let base = jwt_payload();
        let mut claim_cases = Vec::new();
        for (label, mutate) in [
            ("issuer mismatch", 0usize),
            ("audience mismatch", 1),
            ("missing exp", 2),
            ("expired", 3),
            ("not yet valid", 4),
            ("missing issuer", 5),
            ("missing audience", 6),
            ("invalid nbf", 7),
        ] {
            let mut payload = base.clone();
            match mutate {
                0 => payload["iss"] = json!("https://other.example"),
                1 => payload["aud"] = json!(["other"]),
                2 => {
                    payload.as_object_mut().unwrap().remove("exp");
                }
                3 => payload["exp"] = json!(now - 3600),
                4 => payload["nbf"] = json!(now + 3600),
                5 => {
                    payload.as_object_mut().unwrap().remove("iss");
                }
                6 => {
                    payload.as_object_mut().unwrap().remove("aud");
                }
                7 => payload["nbf"] = json!("not-a-number"),
                _ => unreachable!(),
            }
            claim_cases.push((label, signer.sign("k1", &payload)));
        }
        claim_cases.push((
            "wrong signature",
            other_signer.sign_with_header(json!({"alg": "ES256", "kid": "k1"}), &base),
        ));
        claim_cases.push((
            "disallowed algorithm",
            signer.sign_with_header(json!({"alg": "RS256", "kid": "k1"}), &base),
        ));
        claim_cases.push((
            "unsupported critical header",
            signer.sign_with_header(
                json!({"alg": "ES256", "kid": "k1", "crit": ["b64"], "b64": false}),
                &base,
            ),
        ));
        claim_cases.push((
            "none algorithm",
            signer.sign_with_header(json!({"alg": "none", "kid": "k1"}), &base),
        ));
        claim_cases.push((
            "hmac algorithm",
            signer.sign_with_header(json!({"alg": "HS256", "kid": "k1"}), &base),
        ));
        claim_cases.push(("malformed segments", "a.b".to_string()));
        claim_cases.push(("extra segment", "a.b.c.d".to_string()));
        for (label, token) in claim_cases {
            let error = identity
                .extract(&state, &authorization_headers(&format!("Bearer {token}")))
                .await
                .expect_err(label);
            assert_invalid_token(&error);
        }

        // Expiry and not-before within the configured skew remain accepted.
        let mut within_skew = base.clone();
        within_skew["exp"] = json!(now - 10);
        within_skew["nbf"] = json!(now + 10);
        let token = signer.sign("k1", &within_skew);
        identity
            .extract(&state, &authorization_headers(&format!("Bearer {token}")))
            .await
            .expect("skew tolerance");

        for (raw, expected) in [
            ("RS256", true),
            ("RS384", true),
            ("RS512", true),
            ("ES256", true),
            ("ES384", true),
            ("EdDSA", true),
            ("none", false),
            ("HS256", false),
            ("HS384", false),
            ("HS512", false),
            ("PS256", false),
            ("", false),
        ] {
            assert_eq!(JwtAlgorithm::parse(raw).is_ok(), expected, "{raw}");
        }

        let config: BearerIdentityConfig = serde_json::from_value(json!({
            "source": {
                "mode": "jwt",
                "issuer": "issuer",
                "audience": "api",
                "jwks_url": "https://issuer.example/jwks"
            }
        }))
        .expect("default config");
        let identity = CompiledBearerIdentity::from_config("default", &config).expect("compile");
        let BearerSource::Jwt(source) = identity.source else {
            panic!("expected JWT source")
        };
        assert_eq!(
            source.algorithms,
            [JwtAlgorithm::Rs256, JwtAlgorithm::Es256]
        );
        assert_eq!(source.jwks.refresh_cooldown, Duration::from_secs(30));
    }

    #[test]
    fn eddsa_jwks_key_verifies_and_unsupported_jwk_metadata_is_ignored() {
        let pair = signature::Ed25519KeyPair::from_seed_unchecked(&[42; 32]).expect("keypair");
        let public_key = pair.public_key().as_ref();
        let input = b"eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9";
        let signature_bytes = pair.sign(input);
        let jwk = json!({
            "kty": "OKP",
            "kid": "ed",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "x": URL_SAFE_NO_PAD.encode(public_key),
        });
        let document: JwksDocument = serde_json::from_value(json!({"keys": [jwk]})).expect("jwks");
        let keys = verification_keys(document).expect("verification keys");
        assert_eq!(keys.len(), 1);
        let cached = CachedJwks {
            keys,
            expires_at: Instant::now() + Duration::from_secs(60),
            cacheable: true,
        };
        let key = select_jwks_key(Some(&cached), Some("ed"), JwtAlgorithm::Ed25519)
            .expect("select")
            .expect("key");
        JwtAlgorithm::Ed25519
            .verify(&key, input, signature_bytes.as_ref())
            .expect("EdDSA verify");
        assert!(JwtAlgorithm::Ed25519.verify(&key, input, &[0; 64]).is_err());

        let document: JwksDocument = serde_json::from_value(json!({"keys": [
            {"kty": "RSA", "kid": "enc", "use": "enc", "alg": "RSA-OAEP", "n": "AQ", "e": "AQAB"},
            {"kty": "RSA", "kid": "sign-only", "use": "sig", "key_ops": ["sign"], "alg": "RS256", "n": "AQ", "e": "AQAB"},
            {"kty": "RSA", "kid": "hmac", "alg": "HS256", "n": "AQ", "e": "AQAB"},
        ]}))
        .expect("jwks");
        assert!(verification_keys(document).expect("keys").is_empty());
    }

    #[test]
    fn jwks_cache_control_honors_shared_cache_directives_and_bounded_max_age() {
        let name = OrdinaryHeaderName::try_from("cache-control").expect("cache-control");
        let mut headers = Headers::new();
        headers.append(
            name.clone(),
            http::HeaderValue::from_static("max-age=120, must-revalidate"),
        );
        assert_eq!(cache_max_age(&headers), Some(120));

        let mut no_store = Headers::new();
        no_store.append(
            name.clone(),
            http::HeaderValue::from_static("max-age=120, No-Store"),
        );
        assert_eq!(cache_max_age(&no_store), None);

        let mut no_cache = Headers::new();
        no_cache.append(name.clone(), http::HeaderValue::from_static("no-cache"));
        assert_eq!(cache_max_age(&no_cache), None);

        let mut field_no_cache = Headers::new();
        field_no_cache.append(
            name.clone(),
            http::HeaderValue::from_static(r#"no-cache="Set-Cookie", max-age=600"#),
        );
        assert_eq!(cache_max_age(&field_no_cache), None);

        let mut private = Headers::new();
        private.append(
            name.clone(),
            http::HeaderValue::from_static("private, max-age=60"),
        );
        assert_eq!(cache_max_age(&private), None);

        let mut field_private = Headers::new();
        field_private.append(
            name.clone(),
            http::HeaderValue::from_static(r#"private="Set-Cookie", max-age=600"#),
        );
        assert_eq!(cache_max_age(&field_private), None);

        let mut shared_max_age = Headers::new();
        shared_max_age.append(
            name.clone(),
            http::HeaderValue::from_static("max-age=60, s-maxage=15"),
        );
        assert_eq!(cache_max_age(&shared_max_age), Some(15));

        let mut zero = Headers::new();
        zero.append(name.clone(), http::HeaderValue::from_static("max-age=0"));
        assert_eq!(cache_max_age(&zero), Some(0));

        let mut invalid = Headers::new();
        invalid.append(name, http::HeaderValue::from_static("max-age=nonsense"));
        assert_eq!(cache_max_age(&invalid), Some(DEFAULT_JWKS_MAX_AGE_SECONDS));
        assert_eq!(
            cache_max_age(&Headers::new()),
            Some(DEFAULT_JWKS_MAX_AGE_SECONDS)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn jwks_coalesces_load_and_bounds_unknown_kid_refreshes() {
        let state = test_runtime_state();
        let signer_a = Es256Signer::generate();
        let signer_b = Es256Signer::generate();
        let jwks_a = serde_json::to_string(&json!({"keys": [signer_a.jwk("old")]})).unwrap();
        let jwks_b = serde_json::to_string(&json!({"keys": [signer_b.jwk("new")]})).unwrap();
        let (addr, mut requests) = spawn_authority(vec![
            ServerAction::json_with_cache_control(jwks_a, Some("max-age=3600")),
            ServerAction::json_with_cache_control(jwks_b, Some("max-age=3600")),
        ])
        .await;
        let identity =
            jwt_identity_with_refresh_cooldown(&format!("http://{addr}/jwks"), &["ES256"], 30, 5);
        let old_token = signer_a.sign("old", &jwt_payload());
        let old_headers = authorization_headers(&format!("Bearer {old_token}"));
        let request = || identity.extract(&state, &old_headers);
        let (first, second) = tokio::join!(request(), request());
        first.expect("initial key accepted");
        second.expect("concurrent request uses coalesced JWKS");
        assert!(requests.try_recv().is_ok(), "one initial JWKS fetch");
        assert!(requests.try_recv().is_err(), "cold fetches are coalesced");

        let new_token = signer_b.sign("new", &jwt_payload());
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {new_token}")),
            )
            .await
            .expect_err("unknown key is rejected without an immediate refresh");
        assert_invalid_token(&error);
        assert!(
            requests.try_recv().is_err(),
            "initial load sets the refresh cooldown"
        );

        tokio::time::advance(Duration::from_secs(5)).await;
        let resolved = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {new_token}")),
            )
            .await
            .expect("rotated key accepted after bounded refresh interval");
        assert_eq!(resolved.user.as_deref(), Some("alice"));
        assert!(
            requests.try_recv().is_ok(),
            "one bounded key-rotation refresh"
        );
        identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {new_token}")),
            )
            .await
            .expect("rotated key reused from cache");
        assert!(
            requests.try_recv().is_err(),
            "fresh key avoids another fetch"
        );

        let duplicate = serde_json::to_string(&json!({
            "keys": [signer_b.jwk("new"), signer_b.jwk("new")]
        }))
        .unwrap();
        let (addr, _) = spawn_authority(vec![ServerAction::json(duplicate)]).await;
        let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {new_token}")),
            )
            .await
            .expect_err("ambiguous key must be rejected");
        assert_invalid_token(&error);
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_kid_refresh_failure_stays_an_invalid_token_and_is_rate_limited() {
        let state = test_runtime_state();
        let signer = Es256Signer::generate();
        let unknown = Es256Signer::generate();
        let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("known")]})).unwrap();
        let (addr, mut requests) = spawn_authority(vec![
            ServerAction::json_with_cache_control(jwks, Some("max-age=3600")),
            ServerAction::Respond {
                status: "503 Service Unavailable",
                headers: Vec::new(),
                body: "private upstream detail".to_string(),
            },
        ])
        .await;
        let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
        let known = signer.sign("known", &jwt_payload());
        identity
            .extract(&state, &authorization_headers(&format!("Bearer {known}")))
            .await
            .expect("known key accepted");
        assert!(requests.try_recv().is_ok());

        tokio::time::advance(Duration::from_secs(30)).await;
        let token = unknown.sign("attacker-selected-kid", &jwt_payload());
        for _ in 0..2 {
            let error = identity
                .extract(&state, &authorization_headers(&format!("Bearer {token}")))
                .await
                .expect_err("unknown key remains invalid when refresh fails");
            assert_invalid_token(&error);
        }
        assert!(requests.try_recv().is_ok(), "at most one bounded refresh");
        assert!(
            requests.try_recv().is_err(),
            "failure cooldown prevents repeat fetch"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn jwks_no_store_is_not_cached() {
        let state = test_runtime_state();
        let signer = Es256Signer::generate();
        let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
        let (addr, mut requests) = spawn_authority(vec![
            ServerAction::json_with_cache_control(jwks.clone(), Some("no-store")),
            ServerAction::json_with_cache_control(jwks, Some("no-store")),
        ])
        .await;
        let identity =
            jwt_identity_with_refresh_cooldown(&format!("http://{addr}/jwks"), &["ES256"], 30, 2);
        let token = signer.sign("k1", &jwt_payload());
        identity
            .extract(&state, &authorization_headers(&format!("Bearer {token}")))
            .await
            .expect("no-store key is usable for the current request");
        assert!(requests.try_recv().is_ok());

        let error = identity
            .extract(&state, &authorization_headers(&format!("Bearer {token}")))
            .await
            .expect_err("uncached JWKS refreshes are bounded");
        assert_authority_failure(&error);
        assert!(
            requests.try_recv().is_err(),
            "cooldown suppresses repeat fetches"
        );

        tokio::time::advance(Duration::from_secs(2)).await;
        identity
            .extract(&state, &authorization_headers(&format!("Bearer {token}")))
            .await
            .expect("key can be checked against a fresh no-store response");
        assert!(requests.try_recv().is_ok());
        assert!(requests.try_recv().is_err());
    }

    #[tokio::test]
    async fn jwks_authority_failures_are_502_not_invalid_credentials() {
        let state = test_runtime_state();
        let signer = Es256Signer::generate();
        let token = signer.sign("k1", &jwt_payload());
        let cases = [
            ServerAction::Respond {
                status: "500 Internal Server Error",
                headers: Vec::new(),
                body: "unavailable".to_string(),
            },
            ServerAction::json("not json"),
            ServerAction::json(r#"{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","e":"AQAB"}]}"#),
            ServerAction::json(r#"{"keys":[]}"#),
        ];
        for action in cases {
            let (addr, _) = spawn_authority(vec![action]).await;
            let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
            let error = identity
                .extract(&state, &authorization_headers(&format!("Bearer {token}")))
                .await
                .expect_err("bad JWKS authority response must fail");
            assert_authority_failure(&error);
        }

        let (addr, _) = spawn_authority(vec![ServerAction::StallBody {
            content_length: 100,
            delay: Duration::from_millis(500),
        }])
        .await;
        let identity = compile_bearer(
            json!({
                "mode": "jwt",
                "issuer": "https://issuer.example",
                "audience": "api",
                "algorithms": ["ES256"],
                "jwks_url": format!("http://{addr}/jwks"),
            }),
            full_claims(),
            50,
        );
        let error = tokio::time::timeout(
            Duration::from_millis(500),
            identity.extract(&state, &authorization_headers(&format!("Bearer {token}"))),
        )
        .await
        .expect("authority timeout bounded")
        .expect_err("stalled JWKS body must fail closed");
        assert_authority_failure(&error);
    }

    fn compile_introspection(
        endpoint: &str,
        claims: Value,
        timeout_ms: u64,
        positive_cache_seconds: u64,
        negative_cache_seconds: u64,
    ) -> (CompiledBearerIdentity, &'static str) {
        compile_introspection_with_capacity(
            endpoint,
            claims,
            timeout_ms,
            positive_cache_seconds,
            negative_cache_seconds,
            1024,
        )
    }

    fn compile_introspection_with_capacity(
        endpoint: &str,
        claims: Value,
        timeout_ms: u64,
        positive_cache_seconds: u64,
        negative_cache_seconds: u64,
        cache_max_entries: usize,
    ) -> (CompiledBearerIdentity, &'static str) {
        let env_name = test_env_name("INTROSPECTION_SECRET");
        let secret = "s e+c%r:t";
        let identity = {
            let _guard = crate::test_env_lock().lock().expect("env lock");
            // SAFETY: the environment variable name is process-unique and the
            // value is removed while holding the environment lock.
            unsafe { std::env::set_var(&env_name, secret) };
            let config: BearerIdentityConfig = serde_json::from_value(json!({
                "authority_timeout_ms": timeout_ms,
                "source": {
                    "mode": "introspection",
                    "endpoint": endpoint,
                    "client_id": "client-id",
                    "client_secret_env": env_name,
                    "positive_cache_seconds": positive_cache_seconds,
                    "negative_cache_seconds": negative_cache_seconds,
                    "cache_max_entries": cache_max_entries,
                },
                "claims": claims,
            }))
            .expect("introspection config");
            let compiled = CompiledBearerIdentity::from_config("bearer", &config);
            // SAFETY: the environment variable is still protected by the lock.
            unsafe { std::env::remove_var(&env_name) };
            compiled.expect("compile introspection")
        };
        (identity, secret)
    }

    #[tokio::test]
    async fn introspection_requires_active_true_caches_and_sends_client_credentials() {
        let state = test_runtime_state();
        let token_one = "opaque+token/1=";
        let token_two = "opaque-token-2";
        let now = now();
        let first = serde_json::to_string(&json!({
            "active": true,
            "sub": "alice",
            "groups": "eng, ops",
            "exp": now + 120,
        }))
        .unwrap();
        let second = serde_json::to_string(&json!({
            "active": true,
            "sub": "bob",
            "exp": now + 120,
        }))
        .unwrap();
        let (addr, mut requests) =
            spawn_authority(vec![ServerAction::json(first), ServerAction::json(second)]).await;
        let claims = json!({
            "user_from_sub": true,
            "groups": "groups",
            "groups_separator": ",",
        });
        let (identity, secret) = compile_introspection(
            &format!("http://{addr}/introspect"),
            claims.clone(),
            300,
            60,
            5,
        );
        let resolved = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token_one}")),
            )
            .await
            .expect("active introspection");
        assert_eq!(resolved.user.as_deref(), Some("alice"));
        assert_eq!(resolved.groups, ["eng", "ops"]);
        assert_eq!(resolved.identity_source.as_deref(), Some("bearer"));

        let captured = requests.try_recv().expect("first introspection request");
        let expected_authorization =
            super::super::oauth::oauth_client_secret_basic_header("client-id", secret)
                .expect("basic header")
                .to_str()
                .expect("ascii")
                .to_string();
        assert_eq!(
            captured.header("authorization"),
            Some(expected_authorization.as_str())
        );
        assert_eq!(
            captured.header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(captured.body, "token=opaque%2Btoken%2F1%3D");

        let cached = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token_one}")),
            )
            .await
            .expect("cached active introspection");
        assert_eq!(cached.user.as_deref(), Some("alice"));
        assert!(
            requests.try_recv().is_err(),
            "positive introspection cache must avoid a second authority call"
        );

        let second_identity = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token_two}")),
            )
            .await
            .expect("second token");
        assert_eq!(second_identity.user.as_deref(), Some("bob"));
        let captured = requests.try_recv().expect("second token request");
        assert_eq!(captured.body, format!("token={token_two}"));

        let inactive = serde_json::to_string(&json!({"active": false, "sub": "mallory"})).unwrap();
        let (addr, mut requests) = spawn_authority(vec![ServerAction::json(inactive)]).await;
        let (identity, _) =
            compile_introspection(&format!("http://{addr}/introspect"), claims, 300, 60, 5);
        for _ in 0..2 {
            let error = identity
                .extract(
                    &state,
                    &authorization_headers(&format!("Bearer {token_two}")),
                )
                .await
                .expect_err("inactive token must fail");
            assert_invalid_token(&error);
        }
        assert!(requests.try_recv().is_ok(), "first inactive lookup");
        assert!(
            requests.try_recv().is_err(),
            "negative introspection cache must avoid a second authority call"
        );
    }

    #[tokio::test]
    async fn introspection_cache_respects_configured_entry_capacity() {
        let state = test_runtime_state();
        let token_one = "opaque-one";
        let token_two = "opaque-two";
        let responses = ["alice", "bob", "alice"]
            .map(|sub| ServerAction::json(json!({"active": true, "sub": sub}).to_string()));
        let (addr, mut requests) = spawn_authority(responses.into()).await;
        let (identity, _) = compile_introspection_with_capacity(
            &format!("http://{addr}/introspect"),
            json!({"user_from_sub": true}),
            300,
            60,
            5,
            1,
        );
        for token in [token_one, token_two, token_one] {
            identity
                .extract(&state, &authorization_headers(&format!("Bearer {token}")))
                .await
                .expect("active token");
            assert!(requests.try_recv().is_ok());
        }
        assert!(requests.try_recv().is_err());
    }

    #[tokio::test]
    async fn introspection_authority_failures_are_502_not_invalid_credentials() {
        let state = test_runtime_state();
        let claims = json!({"user_from_sub": true});
        let cases = [
            ServerAction::Respond {
                status: "503 Service Unavailable",
                headers: Vec::new(),
                body: String::new(),
            },
            ServerAction::json("not json"),
            ServerAction::json("[]"),
            ServerAction::json(r#"{"sub":"missing-active"}"#),
            ServerAction::json(r#"{"active":"true"}"#),
        ];
        for action in cases {
            let (addr, _) = spawn_authority(vec![action]).await;
            let (identity, _) = compile_introspection(
                &format!("http://{addr}/introspect"),
                claims.clone(),
                300,
                60,
                5,
            );
            let error = identity
                .extract(&state, &authorization_headers("Bearer opaque-token"))
                .await
                .expect_err("bad introspection response must fail");
            assert_authority_failure(&error);
        }

        let (addr, _) = spawn_authority(vec![ServerAction::StallBody {
            content_length: 100,
            delay: Duration::from_millis(500),
        }])
        .await;
        let (identity, _) =
            compile_introspection(&format!("http://{addr}/introspect"), claims, 50, 60, 5);
        let error = tokio::time::timeout(
            Duration::from_millis(500),
            identity.extract(&state, &authorization_headers("Bearer opaque-token")),
        )
        .await
        .expect("authority timeout bounded")
        .expect_err("stalled introspection body must fail closed");
        assert_authority_failure(&error);
    }

    fn forward_runtime(jwks_url: &str, decision_url: &str) -> Runtime {
        let yaml = format!(
            r#"
security:
  identity_sources:
  - name: jwt
    type: bearer
    bearer:
      authority_timeout_ms: 500
      source:
        mode: jwt
        issuer: https://issuer.example
        audience: api
        algorithms: [ES256]
        jwks_url: {jwks_url}
      claims:
        user_from_sub: true
        groups: groups
  decisions:
    services:
    - name: authz
      endpoint: {decision_url}
      timeout_ms: 1000
      contract:
        driver: schema_mapped_http
        profile_id: test
        schemas: {{}}
      capability:
        effects: [allow]
      request_mapping:
      - target_document: decision_request
        target: /subject/user
        source: $.pep_signal.identity.user
        optional: true
      - target_document: decision_request
        target: /subject/groups
        source: $.pep_signal.identity.groups
        optional: true
      - target_document: decision_request
        target: /subject/source
        source: $.pep_signal.identity.source
        optional: true
      response_mapping:
      - target_document: enforceable_effect
        target: /decision
        source: $.decision_response.decision
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:0
  default_action: {{ type: direct }}
  policy_context:
    identity_sources: [jwt]
    decision_service: authz
"#
        );
        let config: Config = serde_yaml::from_str(&yaml).expect("runtime config");
        Runtime::new(config).expect("runtime")
    }

    #[tokio::test]
    async fn bearer_identity_reaches_decision_service_and_auth_errors_become_responses() {
        let signer = Es256Signer::generate();
        let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
        let (jwks_addr, _) = spawn_authority(vec![ServerAction::json(jwks)]).await;
        let (decision_addr, mut decisions) =
            spawn_authority(vec![ServerAction::json(r#"{"decision":"allow"}"#)]).await;
        let runtime = forward_runtime(
            &format!("http://{jwks_addr}/jwks"),
            &format!("http://{decision_addr}"),
        );
        let upstream = crate::test_util::spawn_request_head_echo_server().await;
        let token = signer.sign("k1", &jwt_payload());
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{upstream}/"))
            .header("host", upstream.to_string())
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let response = crate::forward::handle_request_inner(
            qpx_core::http_message::Request::from_http(request),
            runtime.clone(),
            "forward",
            "127.0.0.1:12345".parse().expect("remote"),
            "127.0.0.1:54321".parse().expect("direct"),
        )
        .await
        .expect("response");
        assert_eq!(response.status(), http::StatusCode::OK);
        let echoed = response
            .into_head_and_body()
            .1
            .collect()
            .await
            .expect("echo body")
            .to_bytes();
        let echoed = String::from_utf8_lossy(&echoed);
        assert!(
            echoed.contains(&token),
            "Authorization must not be stripped: {echoed}"
        );

        let captured = decisions.recv().await.expect("decision request");
        let body: Value = serde_json::from_str(&captured.body).expect("decision json");
        assert_eq!(body["subject"]["user"], "alice");
        assert_eq!(body["subject"]["groups"], json!(["eng", "ops"]));
        assert_eq!(body["subject"]["source"], "jwt");

        let mut bad_request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{upstream}/"))
            .header("host", upstream.to_string())
            .header("authorization", "Bearer malformed token")
            .body(Body::empty())
            .expect("request");
        let response = crate::forward::handle_request_inner(
            qpx_core::http_message::Request::from_http(bad_request),
            runtime,
            "forward",
            "127.0.0.1:12345".parse().expect("remote"),
            "127.0.0.1:54321".parse().expect("direct"),
        )
        .await
        .expect("401 response");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            header_value(&response, "www-authenticate"),
            Some("Bearer error=\"invalid_token\"")
        );

        let (failed_jwks_addr, _) = spawn_authority(vec![ServerAction::Respond {
            status: "500 Internal Server Error",
            headers: Vec::new(),
            body: "down".to_string(),
        }])
        .await;
        let runtime = forward_runtime(
            &format!("http://{failed_jwks_addr}/jwks"),
            &format!("http://{decision_addr}"),
        );
        bad_request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{upstream}/"))
            .header("host", upstream.to_string())
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let response = crate::forward::handle_request_inner(
            qpx_core::http_message::Request::from_http(bad_request),
            runtime,
            "forward",
            "127.0.0.1:12345".parse().expect("remote"),
            "127.0.0.1:54321".parse().expect("direct"),
        )
        .await
        .expect("502 response");
        assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
        assert_eq!(header_value(&response, "www-authenticate"), None);
    }
}
