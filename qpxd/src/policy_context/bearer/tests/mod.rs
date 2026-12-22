use super::*;
use crate::policy_context::{EffectivePolicyContext, IdentityRequestContext};
use crate::runtime::Runtime;
use qpx_core::config::Config;
use ring::signature::{EcdsaKeyPair, KeyPair as _};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[cfg(test)]
mod dpop;

#[cfg(test)]
mod introspection;

#[cfg(test)]
mod jwks;

#[cfg(test)]
mod jwt;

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
    BlockUntil {
        gate: Arc<tokio::sync::Notify>,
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
        Self::Respond {
            status: "200 OK",
            headers: json_headers(cache_control),
            body: body.into(),
        }
    }

    fn json_block_until(
        body: impl Into<String>,
        cache_control: Option<&str>,
        gate: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self::BlockUntil {
            gate,
            status: "200 OK",
            headers: json_headers(cache_control),
            body: body.into(),
        }
    }
}

fn json_headers(cache_control: Option<&str>) -> Vec<(&'static str, String)> {
    let mut headers = vec![("Content-Type", "application/json".to_string())];
    if let Some(value) = cache_control {
        headers.push(("Cache-Control", value.to_string()));
    }
    headers
}

async fn write_test_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    headers: &[(&str, String)],
    body: &str,
) {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    response.push_str(body);
    let _ = stream.write_all(response.as_bytes()).await;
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
                    write_test_response(&mut stream, status, &headers, &body).await;
                }
                ServerAction::BlockUntil {
                    gate,
                    status,
                    headers,
                    body,
                } => {
                    gate.notified().await;
                    write_test_response(&mut stream, status, &headers, &body).await;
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
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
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

    fn dpop_jwk(&self) -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(&self.public[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&self.public[33..65]),
        })
    }

    fn dpop_jkt(&self) -> String {
        DpopJwk::Ec {
            crv: "P-256".to_string(),
            x: URL_SAFE_NO_PAD.encode(&self.public[1..33]),
            y: URL_SAFE_NO_PAD.encode(&self.public[33..65]),
            x_bytes: self.public[1..33].to_vec(),
            y_bytes: self.public[33..65].to_vec(),
        }
        .thumbprint()
    }

    fn dpop_proof(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        nonce: Option<&str>,
        jti: &str,
        iat: i64,
    ) -> String {
        let mut payload = json!({
            "htm": method,
            "htu": uri,
            "iat": iat,
            "jti": jti,
            "ath": qpx_core::dpop::access_token_hash(token).expect("ath"),
        });
        if let Some(nonce) = nonce {
            payload["nonce"] = json!(nonce);
        }
        self.sign_with_header(
            json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.dpop_jwk()}),
            &payload,
        )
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

fn compile_bearer_with_dpop(
    source: Value,
    claims: Value,
    timeout_ms: u64,
    dpop: Value,
) -> CompiledBearerIdentity {
    let config: BearerIdentityConfig = serde_json::from_value(json!({
        "authority_timeout_ms": timeout_ms,
        "source": source,
        "claims": claims,
        "dpop": dpop,
    }))
    .expect("bearer config");
    CompiledBearerIdentity::from_config("bearer", &config).expect("compile bearer")
}

fn dpop_headers(token: &str, proof: &str) -> Headers {
    let mut headers = authorization_headers(&format!("DPoP {token}"));
    headers.append(
        dpop_header_name().expect("dpop header"),
        http::HeaderValue::from_str(proof).expect("proof header"),
    );
    headers
}

fn assert_dpop_authentication(
    error: &anyhow::Error,
    detail_contains: &str,
    challenge: &str,
    nonce: Option<&str>,
) {
    assert!(
        error.downcast_ref::<BearerAuthenticationError>().is_some(),
        "expected authentication error, got {error:#}"
    );
    assert!(
        error.to_string().contains(detail_contains),
        "expected {detail_contains:?} in {error}"
    );
    let response =
        identity_response_for_error(&http::Method::GET, http::Version::HTTP_11, "qpx", error)
            .expect("identity response")
            .expect("response build");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(header_value(&response, "www-authenticate"), Some(challenge));
    assert_eq!(header_value(&response, "dpop-nonce"), nonce);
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

fn expire_jwks_refresh_cooldown(identity: &CompiledBearerIdentity) {
    let BearerSource::Jwt(source) = &identity.source else {
        panic!("expected JWT bearer source");
    };
    source.jwks.cache.lock().unknown_kid_refreshed_at = None;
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
    compile_introspection_with_dpop(
        endpoint,
        claims,
        timeout_ms,
        positive_cache_seconds,
        negative_cache_seconds,
        cache_max_entries,
        None,
    )
}

fn compile_introspection_with_dpop(
    endpoint: &str,
    claims: Value,
    timeout_ms: u64,
    positive_cache_seconds: u64,
    negative_cache_seconds: u64,
    cache_max_entries: usize,
    dpop: Option<Value>,
) -> (CompiledBearerIdentity, &'static str) {
    let env_name = test_env_name("INTROSPECTION_SECRET");
    let secret = "s e+c%r:t";
    let identity = {
        let _guard = crate::test_env_lock().lock().expect("env lock");
        // SAFETY: the environment variable name is process-unique and the
        // value is removed while holding the environment lock.
        unsafe { std::env::set_var(&env_name, secret) };
        let mut config_value = json!({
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
        });
        if let Some(dpop) = dpop {
            config_value["dpop"] = dpop;
        }
        let config: BearerIdentityConfig =
            serde_json::from_value(config_value).expect("introspection config");
        let compiled = CompiledBearerIdentity::from_config("bearer", &config);
        // SAFETY: the environment variable is still protected by the lock.
        unsafe { std::env::remove_var(&env_name) };
        compiled.expect("compile introspection")
    };
    (identity, secret)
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
