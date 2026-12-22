//! DPoP proof validation runtime, replay cache and signature verification.

use super::*;

#[derive(Debug)]
pub(super) struct DpopRuntime {
    pub(super) required: bool,
    pub(super) policy: DpopPolicy,
    pub(super) algorithms: Vec<DpopAlgorithm>,
    pub(super) nonce: Option<String>,
    pub(super) replay: Mutex<DpopReplayCache>,
}

#[derive(Debug)]
pub(super) struct DpopReplayCache {
    pub(super) entries: HashMap<DpopReplayId, i128>,
    pub(super) expirations: BTreeMap<i128, Vec<DpopReplayId>>,
    pub(super) capacity: usize,
    pub(super) lifetime_seconds: i128,
}

pub(super) struct LockedDpopReplayStore<'a>(&'a Mutex<DpopReplayCache>);

impl DpopReplayStore for LockedDpopReplayStore<'_> {
    fn check_and_store(&mut self, key: &DpopReplayKey) -> std::result::Result<(), DpopReplayError> {
        self.0.lock().check_and_store(key)
    }
}

impl DpopRuntime {
    pub(super) fn from_config(config: &DpopConfig) -> Result<Self> {
        if config.max_age_seconds == 0 {
            return Err(anyhow!("DPoP max_age_seconds must be greater than zero"));
        }
        if config.replay_cache_capacity == 0 {
            return Err(anyhow!(
                "DPoP replay_cache_capacity must be greater than zero"
            ));
        }
        let policy = DpopPolicy::new(config.max_age_seconds, config.clock_skew_seconds)
            .map_err(|error| anyhow!("invalid DPoP policy: {error}"))?;
        let algorithms = config
            .algorithms
            .iter()
            .map(|algorithm| {
                let algorithm = DpopAlgorithm::parse(algorithm.trim())
                    .map_err(|error| anyhow!("invalid DPoP algorithm: {error}"))?;
                if !matches!(
                    algorithm,
                    DpopAlgorithm::Es256
                        | DpopAlgorithm::Es384
                        | DpopAlgorithm::Rs256
                        | DpopAlgorithm::Rs384
                        | DpopAlgorithm::Rs512
                        | DpopAlgorithm::Ed25519
                ) {
                    return Err(anyhow!(
                        "DPoP algorithm {} is unavailable in the ring backend",
                        algorithm.as_str()
                    ));
                }
                Ok(algorithm)
            })
            .collect::<Result<Vec<_>>>()?;
        if algorithms.is_empty() {
            return Err(anyhow!("DPoP algorithm allow-list must not be empty"));
        }
        let lifetime_seconds =
            i128::from(config.max_age_seconds) + i128::from(config.clock_skew_seconds);
        Ok(Self {
            required: config.required,
            policy,
            algorithms,
            nonce: config.nonce.clone(),
            replay: Mutex::new(DpopReplayCache {
                entries: HashMap::new(),
                expirations: BTreeMap::new(),
                capacity: config.replay_cache_capacity,
                lifetime_seconds,
            }),
        })
    }

    pub(super) fn validate(
        &self,
        headers: &Headers,
        access_token: &str,
        payload: &Value,
        request: &IdentityRequestContext,
    ) -> Result<()> {
        let expected_jkt = access_token_jkt(payload).map_err(|_| {
            BearerAuthenticationError::dpop_invalid_token(
                "DPoP token binding claim is invalid",
                self.nonce.as_deref(),
            )
        })?;
        let context = DpopValidationContext {
            method: request.method.as_str(),
            request_uri: request.request_uri.as_str(),
            access_token: Some(access_token),
            expected_jkt: Some(expected_jkt.as_str()),
            expected_nonce: self.nonce.as_deref(),
            now: unix_seconds(),
        };
        let verifier = RingDpopSignatureVerifier {
            algorithms: &self.algorithms,
        };
        let mut replay = LockedDpopReplayStore(&self.replay);
        validate_dpop(headers, &context, self.policy, &verifier, &mut replay).map_err(|error| {
            let detail = format!("DPoP validation failed: {error}");
            if matches!(error, DpopError::InvalidNonce) {
                BearerAuthenticationError::with_nonce_challenge(detail, self.nonce.as_deref())
            } else {
                BearerAuthenticationError::new(detail, self.nonce.as_deref())
            }
        })?;
        Ok(())
    }
}

impl DpopReplayStore for DpopReplayCache {
    fn check_and_store(&mut self, key: &DpopReplayKey) -> std::result::Result<(), DpopReplayError> {
        let now = i128::from(unix_seconds());
        // Proof acceptance is inclusive of `iat + lifetime`, so purge only
        // entries expiring strictly before now. The ordered index makes work
        // proportional to expired entries instead of the live cache size.
        if self
            .expirations
            .first_key_value()
            .is_some_and(|(expires_at, _)| *expires_at < now)
        {
            let future_expirations = self.expirations.split_off(&now);
            let expired = std::mem::replace(&mut self.expirations, future_expirations);
            for (expires_at, expired_keys) in expired {
                for expired_key in expired_keys {
                    if self.entries.get(&expired_key) == Some(&expires_at) {
                        self.entries.remove(&expired_key);
                    }
                }
            }
        }
        let replay_key = (
            Arc::<str>::from(key.jkt.as_str()),
            Arc::<str>::from(key.jti.as_str()),
        );
        if self.entries.contains_key(&replay_key) {
            return Err(DpopReplayError::Replay);
        }
        if self.entries.len() >= self.capacity {
            return Err(DpopReplayError::Unavailable);
        }
        let expires_at = (i128::from(key.iat) + self.lifetime_seconds).max(now + 1);
        self.entries.insert(replay_key.clone(), expires_at);
        self.expirations
            .entry(expires_at)
            .or_default()
            .push(replay_key);
        Ok(())
    }
}

pub(super) struct RingDpopSignatureVerifier<'a> {
    pub(super) algorithms: &'a [DpopAlgorithm],
}

impl DpopSignatureVerifier for RingDpopSignatureVerifier<'_> {
    fn verify(
        &self,
        algorithm: DpopAlgorithm,
        key: &DpopJwk,
        signing_input: &[u8],
        signature_bytes: &[u8],
    ) -> std::result::Result<(), DpopSignatureError> {
        if !self.algorithms.contains(&algorithm) {
            return Err(DpopSignatureError::Unavailable);
        }
        let (verification_algorithm, public_key): (
            &'static dyn signature::VerificationAlgorithm,
            Vec<u8>,
        ) = match algorithm {
            DpopAlgorithm::Es256 => (
                &signature::ECDSA_P256_SHA256_FIXED,
                key.ec_uncompressed_point()
                    .ok_or(DpopSignatureError::Invalid)?,
            ),
            DpopAlgorithm::Es384 => (
                &signature::ECDSA_P384_SHA384_FIXED,
                key.ec_uncompressed_point()
                    .ok_or(DpopSignatureError::Invalid)?,
            ),
            DpopAlgorithm::Rs256 => (
                &signature::RSA_PKCS1_2048_8192_SHA256,
                der_rsa_public_key(
                    key.n_bytes().ok_or(DpopSignatureError::Invalid)?,
                    key.e_bytes().ok_or(DpopSignatureError::Invalid)?,
                ),
            ),
            DpopAlgorithm::Rs384 => (
                &signature::RSA_PKCS1_2048_8192_SHA384,
                der_rsa_public_key(
                    key.n_bytes().ok_or(DpopSignatureError::Invalid)?,
                    key.e_bytes().ok_or(DpopSignatureError::Invalid)?,
                ),
            ),
            DpopAlgorithm::Rs512 => (
                &signature::RSA_PKCS1_2048_8192_SHA512,
                der_rsa_public_key(
                    key.n_bytes().ok_or(DpopSignatureError::Invalid)?,
                    key.e_bytes().ok_or(DpopSignatureError::Invalid)?,
                ),
            ),
            DpopAlgorithm::Ed25519 => (
                &signature::ED25519,
                key.x_bytes().ok_or(DpopSignatureError::Invalid)?.to_vec(),
            ),
        };
        signature::UnparsedPublicKey::new(verification_algorithm, public_key)
            .verify(signing_input, signature_bytes)
            .map_err(|_| DpopSignatureError::Invalid)
    }
}
