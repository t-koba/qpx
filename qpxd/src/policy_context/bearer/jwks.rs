//! JWKS sources: key documents, caching decisions and key selection.

use super::sources::authority_request;
use super::*;

#[derive(Debug)]
pub(super) struct JwksSource {
    pub(super) authority_timeout: Duration,
    pub(super) refresh_cooldown: Duration,
    pub(super) url: Url,
    pub(super) cache: Mutex<JwksCache>,
    pub(super) flight: SingleFlight<(), CachedJwks>,
}

#[derive(Debug, Clone)]
pub(super) struct JwkVerificationKey {
    pub(super) kid: Option<String>,
    // Only RSA keys may omit alg; selection then permits RS256/RS384/RS512 only.
    pub(super) algorithm: Option<JwtAlgorithm>,
    pub(super) key: Arc<[u8]>,
}

pub(super) enum JwksDecision {
    Key(Arc<[u8]>),
    Refresh { unknown_kid: bool },
    UnknownKidCooldown,
    Fail(anyhow::Error),
}

pub(super) fn jwks_cache_decision(
    cache: &JwksCache,
    now: Instant,
    kid: Option<&str>,
    algorithm: JwtAlgorithm,
    refresh_cooldown: Duration,
    authority_timeout: Duration,
) -> JwksDecision {
    if let Some(cached) = cache
        .cached
        .as_ref()
        .filter(|cached| now < cached.expires_at)
    {
        match select_jwks_key(Some(cached), kid, algorithm) {
            Ok(Some(key)) => return JwksDecision::Key(key),
            Ok(None) => {}
            Err(error) => return JwksDecision::Fail(error),
        }
        if cache
            .unknown_kid_refreshed_at
            .is_some_and(|at| now.duration_since(at) < refresh_cooldown)
        {
            return JwksDecision::UnknownKidCooldown;
        }
        // A missing `kid` is attacker-controlled. Refresh at most once per
        // interval for this source, and never let its failure turn a key
        // miss against a still-fresh set into an authority error.
        return JwksDecision::Refresh { unknown_kid: true };
    }

    let failure_cooldown = authority_timeout.max(Duration::from_secs(1));
    if cache
        .failed_refresh_at
        .is_some_and(|at| now.duration_since(at) < failure_cooldown)
    {
        return JwksDecision::Fail(
            BearerAuthorityError::new("JWKS refresh is temporarily unavailable").into(),
        );
    }
    JwksDecision::Refresh { unknown_kid: false }
}

impl JwksSource {
    pub(super) async fn verification_key(
        &self,
        state: &RuntimeState,
        kid: Option<&str>,
        algorithm: JwtAlgorithm,
    ) -> Result<Arc<[u8]>> {
        loop {
            let decision = {
                let cache = self.cache.lock();
                jwks_cache_decision(
                    &cache,
                    Instant::now(),
                    kid,
                    algorithm,
                    self.refresh_cooldown,
                    self.authority_timeout,
                )
            };
            match decision {
                JwksDecision::Key(key) => return Ok(key),
                JwksDecision::Fail(error) => return Err(error),
                JwksDecision::UnknownKidCooldown => {
                    if let Some(waiter) = self.flight.join_existing(&()).await {
                        if let Some(fetched) = waiter.await {
                            return select_jwks_key(Some(fetched.as_ref()), kid, algorithm)?
                                .ok_or_else(|| anyhow!("JWT signing key was not found"));
                        }
                        continue;
                    }
                    return Err(anyhow!("JWT signing key was not found"));
                }
                JwksDecision::Refresh { .. } => {}
            }

            match self.flight.join(&()).await {
                FlightRole::Leader(guard) => {
                    let decision = {
                        let mut cache = self.cache.lock();
                        let now = Instant::now();
                        let decision = jwks_cache_decision(
                            &cache,
                            now,
                            kid,
                            algorithm,
                            self.refresh_cooldown,
                            self.authority_timeout,
                        );
                        if matches!(&decision, JwksDecision::Refresh { unknown_kid: true }) {
                            cache.unknown_kid_refreshed_at = Some(now);
                        }
                        decision
                    };
                    let unknown_kid = match decision {
                        JwksDecision::Key(key) => {
                            guard.finish().await;
                            return Ok(key);
                        }
                        JwksDecision::Fail(error) => {
                            guard.finish().await;
                            return Err(error);
                        }
                        JwksDecision::UnknownKidCooldown => {
                            guard.finish().await;
                            return Err(anyhow!("JWT signing key was not found"));
                        }
                        JwksDecision::Refresh { unknown_kid } => unknown_kid,
                    };

                    let fetched = match fetch_jwks(state, &self.url, self.authority_timeout).await {
                        Ok(fetched) => fetched,
                        Err(error) => {
                            if unknown_kid {
                                guard.finish().await;
                                return Err(anyhow!("JWT signing key was not found"));
                            }
                            self.cache.lock().failed_refresh_at = Some(Instant::now());
                            guard.finish().await;
                            return Err(BearerAuthorityError::new(format!(
                                "JWKS authority request failed: {error}"
                            ))
                            .into());
                        }
                    };

                    {
                        let mut cache = self.cache.lock();
                        if unknown_kid {
                            if fetched.cacheable {
                                cache.cached = Some(fetched.clone());
                            }
                        } else {
                            cache.failed_refresh_at = None;
                            if fetched.cacheable {
                                cache.unknown_kid_refreshed_at = Some(Instant::now());
                                cache.cached = Some(fetched.clone());
                            } else {
                                cache.unknown_kid_refreshed_at = None;
                                cache.cached = None;
                            }
                        }
                    }
                    let selected = match select_jwks_key(Some(&fetched), kid, algorithm) {
                        Ok(selected) => selected,
                        Err(error) => {
                            guard.finish_with(fetched).await;
                            return Err(error);
                        }
                    };
                    guard.finish_with(fetched).await;
                    return selected.ok_or_else(|| anyhow!("JWT signing key was not found"));
                }
                FlightRole::Follower(waiter) => {
                    if let Some(fetched) = waiter.await {
                        return select_jwks_key(Some(fetched.as_ref()), kid, algorithm)?
                            .ok_or_else(|| anyhow!("JWT signing key was not found"));
                    }
                }
            }
        }
    }
}

pub(super) fn select_jwks_key(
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

#[derive(Deserialize)]
pub(super) struct JwksDocument {
    pub(super) keys: Vec<Jwk>,
}

#[derive(Deserialize)]
pub(super) struct Jwk {
    pub(super) kty: String,
    #[serde(default)]
    pub(super) kid: Option<String>,
    #[serde(default)]
    pub(super) alg: Option<String>,
    #[serde(default, rename = "use")]
    pub(super) key_use: Option<String>,
    #[serde(default)]
    pub(super) key_ops: Option<Vec<String>>,
    #[serde(default)]
    pub(super) crv: Option<String>,
    #[serde(default)]
    pub(super) x: Option<String>,
    #[serde(default)]
    pub(super) y: Option<String>,
    #[serde(default)]
    pub(super) n: Option<String>,
    #[serde(default)]
    pub(super) e: Option<String>,
}

pub(super) fn verification_keys(document: JwksDocument) -> Result<Vec<JwkVerificationKey>> {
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
                let algorithm = jwk
                    .alg
                    .as_deref()
                    .map(JwtAlgorithm::parse_asymmetric)
                    .transpose()?;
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

pub(super) fn der_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut body = der_integer(modulus);
    body.extend(der_integer(exponent));
    der_tlv(0x30, &body)
}

pub(super) fn der_integer(value: &[u8]) -> Vec<u8> {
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

pub(super) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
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
