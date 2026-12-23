//! Token sources: JWT verification, introspection and the authority transport.

use super::*;

#[derive(Debug)]
pub(super) enum BearerSource {
    Jwt(JwtSource),
    Introspection(IntrospectionSource),
}

#[derive(Debug)]
pub(super) struct JwtSource {
    pub(super) issuer: String,
    pub(super) audience: String,
    pub(super) algorithms: Vec<JwtAlgorithm>,
    pub(super) jwks: JwksSource,
    pub(super) clock_skew_seconds: u64,
}

#[derive(Debug, Default)]
pub(super) struct JwksCache {
    pub(super) cached: Option<CachedJwks>,
    pub(super) unknown_kid_refreshed_at: Option<Instant>,
    pub(super) failed_refresh_at: Option<Instant>,
}

#[derive(Debug, Clone)]
pub(super) struct CachedJwks {
    pub(super) keys: Vec<JwkVerificationKey>,
    pub(super) expires_at: Instant,
    pub(super) cacheable: bool,
}

#[derive(Debug)]
pub(super) struct IntrospectionSource {
    pub(super) authority_timeout: Duration,
    pub(super) endpoint: Url,
    pub(super) client_id: String,
    pub(super) client_secret: Zeroizing<String>,
    pub(super) positive_cache_seconds: u64,
    pub(super) negative_cache_seconds: u64,
    pub(super) cache: Mutex<LruCache<[u8; 32], CachedIntrospection>>,
    pub(super) flight: SingleFlight<[u8; 32], Result<Option<Value>, Arc<str>>>,
}

#[derive(Debug, Clone)]
pub(super) struct CachedIntrospection {
    pub(super) payload: Option<Value>,
    pub(super) expires_at: Instant,
}
impl JwtSource {
    pub(super) async fn verify(&self, state: &RuntimeState, token: &str) -> Result<Value> {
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
    pub(super) async fn introspect(
        &self,
        state: &RuntimeState,
        token: &str,
    ) -> Result<Option<Value>> {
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

pub(super) async fn fetch_introspection(
    state: &RuntimeState,
    source: &IntrospectionSource,
    token: &str,
) -> Result<Option<Value>> {
    timeout(source.authority_timeout, async {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .finish();
        let authorization = crate::policy_context::oauth::oauth_client_secret_basic_header(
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

pub(super) async fn authority_request(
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
