use super::*;

pub(super) struct OAuth2ClientCredentialsProvider {
    pub(super) endpoint: Url,
    pub(super) client_id: String,
    pub(super) client_secret: Option<Zeroizing<String>>,
    pub(super) private_key: Option<Zeroizing<Vec<u8>>>,
    pub(super) key_id: Option<String>,
    pub(super) scope: Option<String>,
    pub(super) resource: Option<String>,
    pub(super) client_auth_method: OAuth2ClientAuthMethod,
    pub(super) token: tokio::sync::Mutex<Option<CachedOAuth2Token>>,
}

pub(super) struct CachedOAuth2Token {
    pub(super) access_token: Zeroizing<String>,
    pub(super) refresh_at: Instant,
}

impl std::fmt::Debug for OAuth2ClientCredentialsProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuth2ClientCredentialsProvider")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("private_key", &"[redacted]")
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .field("client_auth_method", &self.client_auth_method)
            .finish()
    }
}

#[derive(Deserialize)]
struct OAuth2TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

pub(super) async fn fetch_oauth2_client_credentials_token(
    pools: &crate::pool::PoolRegistry,
    cfg: &CompiledDecisionService,
    provider: &OAuth2ClientCredentialsProvider,
) -> Result<Zeroizing<String>> {
    let mut cached = provider.token.lock().await;
    if let Some(token) = cached.as_ref()
        && Instant::now() < token.refresh_at
    {
        return Ok(token.access_token.clone());
    }
    let body = {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("grant_type", "client_credentials");
        if provider.client_auth_method == OAuth2ClientAuthMethod::ClientSecretPost {
            let secret = provider
                .client_secret
                .as_deref()
                .ok_or_else(|| anyhow!("OAuth client secret is unavailable"))?;
            serializer
                .append_pair("client_id", &provider.client_id)
                .append_pair("client_secret", secret);
        } else if provider.client_auth_method == OAuth2ClientAuthMethod::PrivateKeyJwt {
            serializer
                .append_pair("client_id", &provider.client_id)
                .append_pair(
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                )
                .append_pair("client_assertion", &oauth_private_key_jwt(provider)?);
        } else if provider.client_auth_method == OAuth2ClientAuthMethod::TlsClientAuth {
            serializer.append_pair("client_id", &provider.client_id);
        }
        if let Some(resource) = provider.resource.as_deref() {
            serializer.append_pair("resource", resource);
        }
        if let Some(scope) = provider.scope.as_deref() {
            serializer.append_pair("scope", scope);
        }
        serializer.finish()
    };
    let mut request = Request::builder()
        .method(http::Method::POST)
        .uri(provider.endpoint.as_str())
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        );
    if provider.client_auth_method == OAuth2ClientAuthMethod::ClientSecretBasic {
        let secret = provider
            .client_secret
            .as_deref()
            .ok_or_else(|| anyhow!("OAuth client secret is unavailable"))?;
        let authorization = crate::policy_context::oauth::oauth_client_secret_basic_header(
            &provider.client_id,
            secret,
        )?;
        request = request.header(http::header::AUTHORIZATION, authorization);
    }
    let request = request.body(Body::from(body))?;
    let response = match provider.endpoint.scheme() {
        "http" => {
            timeout(cfg.timeout, async {
                crate::http::protocol::common::request_with_shared_client(
                    request,
                    pools.direct_origin.http1_max_header_bytes(),
                )
                .await
                .map(qpx_core::http_message::Response::from_http)
            })
            .await??
        }
        "https" => {
            timeout(cfg.timeout, async {
                crate::upstream::origin::shared_reverse_https_request_with_trust(
                    pools,
                    qpx_core::http_message::Request::from_http(request),
                    cfg.upstream_trust.as_deref(),
                )
                .await
            })
            .await??
        }
        scheme => return Err(anyhow!("unsupported OAuth token endpoint scheme: {scheme}")),
    };
    if !response.status().is_success() {
        return Err(anyhow!(
            "OAuth token endpoint returned {}",
            response.status()
        ));
    }
    let (_, value) = parse_decision_service_response_body(
        response.into_head_and_body().1,
        cfg.max_response_bytes.min(64 * 1024),
    )
    .await?;
    let response: OAuth2TokenResponse =
        serde_json::from_value(value).with_context(|| "failed to parse OAuth token response")?;
    if response.access_token.trim().is_empty()
        || !response.token_type.eq_ignore_ascii_case("bearer")
    {
        return Err(anyhow!("OAuth token response is invalid"));
    }
    if response.expires_in == 0 {
        return Err(anyhow!("OAuth token response expires_in must be positive"));
    }
    let access_token = Zeroizing::new(response.access_token);
    let refresh_after = response.expires_in.saturating_sub(60);
    *cached = Some(CachedOAuth2Token {
        access_token: access_token.clone(),
        refresh_at: Instant::now() + Duration::from_secs(refresh_after),
    });
    Ok(access_token)
}

fn oauth_private_key_jwt(provider: &OAuth2ClientCredentialsProvider) -> Result<String> {
    use ring::signature::Ed25519KeyPair;
    let pkcs8 = provider
        .private_key
        .as_deref()
        .ok_or_else(|| anyhow!("OAuth private key is unavailable"))?;
    let key = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| anyhow!("OAuth private_key_jwt key is not Ed25519 PKCS#8"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .with_context(|| "system clock is before the Unix epoch")?
        .as_secs();
    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": provider.key_id
    });
    let claims = json!({
        "iss": provider.client_id,
        "sub": provider.client_id,
        "aud": provider.endpoint.as_str(),
        "iat": now,
        "exp": now + 300,
        "jti": uuid::Uuid::new_v4().to_string()
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?)
    );
    let signature = key.sign(signing_input.as_bytes());
    Ok(format!(
        "{}.{}",
        signing_input,
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    ))
}
