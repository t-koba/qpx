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

#[tokio::test]
async fn dpop_jwt_verifies_proof_and_rejects_replay_binding_and_policy_failures() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let other = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let source = json!({
        "mode": "jwt",
        "issuer": "https://issuer.example",
        "audience": "api",
        "algorithms": ["ES256"],
        "jwks_url": format!("http://{addr}/jwks"),
        "clock_skew_seconds": 30,
    });
    let identity = compile_bearer_with_dpop(
        source,
        full_claims(),
        300,
        json!({
            "required": true,
            "max_age_seconds": 30,
            "clock_skew_seconds": 0,
            "nonce": "server-nonce",
            "replay_cache_capacity": 2,
            "algorithms": ["ES256"],
        }),
    );

    let empty = identity
        .extract(&state, &Headers::new(), None)
        .await
        .expect("no credential");
    assert!(empty.user.is_none());

    let now = now();
    let mut token_payload = jwt_payload();
    token_payload["cnf"] = json!({"jkt": signer.dpop_jkt()});
    let token = signer.sign("k1", &token_payload);
    let request = IdentityRequestContext::new("GET", "https://api.example/resource?cache=1");
    let htu = "https://api.example/resource";
    let proof = signer.dpop_proof("GET", htu, &token, Some("server-nonce"), "proof-1", now);
    let headers = dpop_headers(&token, &proof);
    let resolved = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect("valid DPoP request");
    assert_eq!(resolved.user.as_deref(), Some("alice"));

    let error = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect_err("replayed proof must fail");
    assert_dpop_authentication(
        &error,
        "replayed",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let no_context_proof =
        signer.dpop_proof("GET", htu, &token, Some("server-nonce"), "proof-2", now);
    let error = identity
        .extract(&state, &dpop_headers(&token, &no_context_proof), None)
        .await
        .expect_err("missing request context must fail closed");
    assert_dpop_authentication(
        &error,
        "requires an HTTP request context",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let error = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            Some(&request),
        )
        .await
        .expect_err("required DPoP rejects Bearer");
    assert_dpop_authentication(
        &error,
        "DPoP authorization scheme is required",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let wrong_nonce = signer.dpop_proof("GET", htu, &token, Some("wrong"), "proof-3", now);
    let error = identity
        .extract(&state, &dpop_headers(&token, &wrong_nonce), Some(&request))
        .await
        .expect_err("wrong nonce must fail");
    assert_dpop_authentication(
        &error,
        "nonce",
        r#"DPoP error="use_dpop_nonce""#,
        Some("server-nonce"),
    );

    let payload = json!({
        "htm": "GET",
        "htu": htu,
        "iat": now,
        "jti": "bad-proof",
        "ath": qpx_core::dpop::access_token_hash(&token).expect("ath"),
        "nonce": "server-nonce",
    });
    let sign_proof = |header: Value, payload: &Value| signer.sign_with_header(header, payload);
    let dpop_header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": signer.dpop_jwk()});
    let bad_cases = [
        (
            "method mismatch",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["htm"] = json!("POST");
                payload
            }),
        ),
        (
            "htu query",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["htu"] = json!("https://api.example/resource?cache=1");
                payload
            }),
        ),
        (
            "ath mismatch",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["ath"] = json!(qpx_core::dpop::access_token_hash("other").expect("ath"));
                payload
            }),
        ),
        (
            "missing ath",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload.as_object_mut().unwrap().remove("ath");
                payload
            }),
        ),
        (
            "stale iat",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["iat"] = json!(now - 120);
                payload
            }),
        ),
        (
            "wrong proof typ",
            sign_proof(
                json!({"typ": "JWT", "alg": "ES256", "jwk": signer.dpop_jwk()}),
                &payload,
            ),
        ),
        (
            "wrong signature",
            other.sign_with_header(dpop_header.clone(), &payload),
        ),
    ];
    for (label, proof) in bad_cases {
        let error = identity
            .extract(&state, &dpop_headers(&token, &proof), Some(&request))
            .await
            .expect_err(label);
        assert_dpop_authentication(
            &error,
            "DPoP validation failed",
            r#"DPoP error="invalid_dpop_proof""#,
            Some("server-nonce"),
        );
        assert!(!error.to_string().contains(&token), "{label}: {error}");
        assert!(!error.to_string().contains(&proof), "{label}: {error}");
    }

    let mut wrong_binding = jwt_payload();
    wrong_binding["cnf"] = json!({"jkt": other.dpop_jkt()});
    let bound_token = signer.sign("k1", &wrong_binding);
    let proof = signer.dpop_proof(
        "GET",
        htu,
        &bound_token,
        Some("server-nonce"),
        "binding-mismatch",
        now,
    );
    let error = identity
        .extract(&state, &dpop_headers(&bound_token, &proof), Some(&request))
        .await
        .expect_err("token cnf.jkt mismatch");
    assert_dpop_authentication(
        &error,
        "cnf.jkt",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let unbound_token = signer.sign("k1", &jwt_payload());
    let proof = signer.dpop_proof(
        "GET",
        htu,
        &unbound_token,
        Some("server-nonce"),
        "unbound",
        now,
    );
    let error = identity
        .extract(
            &state,
            &dpop_headers(&unbound_token, &proof),
            Some(&request),
        )
        .await
        .expect_err("DPoP requires cnf.jkt");
    assert_dpop_authentication(
        &error,
        "binding claim",
        r#"DPoP error="invalid_token""#,
        Some("server-nonce"),
    );
}

#[tokio::test]
async fn dpop_optional_mode_preserves_unbound_bearer_and_rejects_downgrade() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let identity = compile_bearer_with_dpop(
        json!({
            "mode": "jwt",
            "issuer": "https://issuer.example",
            "audience": "api",
            "algorithms": ["ES256"],
            "jwks_url": format!("http://{addr}/jwks"),
            "clock_skew_seconds": 30,
        }),
        full_claims(),
        300,
        json!({
            "required": false,
            "max_age_seconds": 30,
            "clock_skew_seconds": 0,
            "algorithms": ["ES256"],
        }),
    );

    let unbound_token = signer.sign("k1", &jwt_payload());
    let unbound = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {unbound_token}")),
            None,
        )
        .await
        .expect("unbound Bearer stays accepted in optional mode");
    assert_eq!(unbound.user.as_deref(), Some("alice"));

    let mut bound_payload = jwt_payload();
    bound_payload["cnf"] = json!({"jkt": signer.dpop_jkt()});
    let bound_token = signer.sign("k1", &bound_payload);
    let bearer_headers = authorization_headers(&format!("Bearer {bound_token}"));
    let error = identity
        .extract(&state, &bearer_headers, None)
        .await
        .expect_err("bound Bearer downgrade must fail");
    assert_dpop_authentication(
        &error,
        "DPoP-bound",
        r#"DPoP error="invalid_dpop_proof""#,
        None,
    );

    let mut malformed_binding_payload = jwt_payload();
    malformed_binding_payload["cnf"] = json!({"jkt": "not-a-thumbprint"});
    let malformed_binding_token = signer.sign("k1", &malformed_binding_payload);
    let error = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {malformed_binding_token}")),
            None,
        )
        .await
        .expect_err("malformed DPoP binding must not downgrade to unbound Bearer");
    assert_dpop_authentication(&error, "invalid", r#"Bearer error="invalid_token""#, None);

    let request = IdentityRequestContext::new("GET", "https://api.example/resource");
    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/resource",
        &bound_token,
        None,
        "optional-proof",
        now(),
    );
    let mut bearer_with_proof = bearer_headers.clone();
    bearer_with_proof.append(
        dpop_header_name().expect("dpop header"),
        http::HeaderValue::from_str(&proof).expect("proof header"),
    );
    let error = identity
        .extract(&state, &bearer_with_proof, Some(&request))
        .await
        .expect_err("proof without DPoP scheme must fail");
    assert_dpop_authentication(
        &error,
        "proof requires the DPoP authorization scheme",
        r#"DPoP error="invalid_dpop_proof""#,
        None,
    );

    let resolved = identity
        .extract(&state, &dpop_headers(&bound_token, &proof), Some(&request))
        .await
        .expect("bound token with proof accepted in optional mode");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
}

#[tokio::test]
async fn dpop_introspection_verifies_cnf_jkt_with_proof() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let token = "opaque+dpop/token";
    let introspection = serde_json::to_string(&json!({
        "active": true,
        "sub": "alice",
        "groups": "eng, ops",
        "cnf": {"jkt": signer.dpop_jkt()},
        "exp": now() + 120,
    }))
    .unwrap();
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json(introspection)]).await;
    let (identity, _secret) = compile_introspection_with_dpop(
        &format!("http://{addr}/introspect"),
        json!({
            "user_from_sub": true,
            "groups": "groups",
            "groups_separator": ",",
        }),
        300,
        60,
        5,
        8,
        Some(json!({
            "required": true,
            "max_age_seconds": 30,
            "clock_skew_seconds": 0,
            "nonce": "intro-nonce",
            "replay_cache_capacity": 4,
            "algorithms": ["ES256"],
        })),
    );
    let request = IdentityRequestContext::new("GET", "https://api.example/opaque?x=1");
    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/opaque",
        token,
        Some("intro-nonce"),
        "intro-proof",
        now(),
    );
    let headers = dpop_headers(token, &proof);
    let resolved = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect("DPoP introspection");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
    assert_eq!(resolved.groups, ["eng", "ops"]);
    assert!(requests.try_recv().is_ok(), "one introspection request");
    let error = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect_err("introspection DPoP replay must fail");
    assert_dpop_authentication(
        &error,
        "replayed",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("intro-nonce"),
    );
    assert!(
        requests.try_recv().is_err(),
        "cached introspection payload reused"
    );
}

#[test]
fn dpop_runtime_preserves_large_operator_policy_values() {
    let identity = compile_bearer_with_dpop(
        json!({
            "mode": "jwt",
            "issuer": "https://issuer.example",
            "audience": "api",
            "algorithms": ["ES256"],
            "jwks_url": "https://issuer.example/jwks",
        }),
        full_claims(),
        300,
        json!({
            "max_age_seconds": u64::MAX,
            "clock_skew_seconds": u64::MAX,
            "replay_cache_capacity": 1_000_001,
            "algorithms": ["ES256"],
        }),
    );
    let dpop = identity.dpop.expect("configured DPoP runtime");
    assert_eq!(dpop.policy.max_age_seconds, u64::MAX);
    assert_eq!(dpop.policy.clock_skew_seconds, u64::MAX);
    let replay = dpop.replay.lock();
    assert_eq!(replay.capacity, 1_000_001);
    assert_eq!(replay.lifetime_seconds, 2 * i128::from(u64::MAX));
}

#[test]
fn dpop_replay_cache_is_bounded_and_expires_inclusively() {
    let now = now();
    let key = |jti: &str, iat: i64| DpopReplayKey {
        jkt: "jkt".to_string(),
        jti: jti.to_string(),
        iat,
    };
    let replay_id = |jti: &str| -> DpopReplayId { (Arc::from("jkt"), Arc::from(jti)) };
    let mut cache = DpopReplayCache {
        entries: HashMap::new(),
        expirations: BTreeMap::new(),
        capacity: 3,
        lifetime_seconds: 30,
    };
    cache
        .check_and_store(&key("one", now))
        .expect("first proof stored");
    assert_eq!(
        cache.check_and_store(&key("one", now + 1)),
        Err(DpopReplayError::Replay)
    );
    let expiring_id = replay_id("expiring");
    cache
        .expirations
        .insert(i128::from(now), vec![expiring_id.clone()]);
    cache.entries.insert(expiring_id, i128::from(now));
    assert_eq!(
        cache.check_and_store(&key("expiring", now - 30)),
        Err(DpopReplayError::Replay)
    );
    let lapsed_id = replay_id("lapsed");
    cache
        .expirations
        .insert(i128::from(now) - 1, vec![lapsed_id.clone()]);
    cache.entries.insert(lapsed_id, i128::from(now) - 1);
    cache
        .check_and_store(&key("lapsed", now))
        .expect("expired entry purged");
    assert_eq!(
        cache.entries.get(&replay_id("lapsed")),
        Some(&(i128::from(now) + 30))
    );
    assert!(!cache.expirations.contains_key(&(i128::from(now) - 1)));
    let mut full = DpopReplayCache {
        entries: HashMap::new(),
        expirations: BTreeMap::new(),
        capacity: 1,
        lifetime_seconds: 30,
    };
    full.check_and_store(&key("live", now)).expect("stored");
    assert_eq!(
        full.check_and_store(&key("other", now)),
        Err(DpopReplayError::Unavailable)
    );
}

#[test]
fn dpop_authentication_challenges_are_structured_401() {
    let cases = [
        (
            BearerAuthenticationError::new("proof was replayed", Some("nonce-1")),
            r#"DPoP error="invalid_dpop_proof""#,
            Some("nonce-1"),
        ),
        (
            BearerAuthenticationError::with_nonce_challenge("nonce is missing", Some("nonce-1")),
            r#"DPoP error="use_dpop_nonce""#,
            Some("nonce-1"),
        ),
        (
            BearerAuthenticationError::dpop_invalid_token("token rejected", Some("nonce-1")),
            r#"DPoP error="invalid_token""#,
            Some("nonce-1"),
        ),
        (
            BearerAuthenticationError::invalid_token("token rejected"),
            r#"Bearer error="invalid_token""#,
            None,
        ),
    ];
    for (error, challenge, nonce) in cases {
        let response =
            authentication_response(&http::Method::GET, http::Version::HTTP_2, "qpx", &error)
                .expect("response");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(header_value(&response, "content-type"), Some(PROBLEM_JSON));
        assert_eq!(header_value(&response, "www-authenticate"), Some(challenge));
        assert_eq!(header_value(&response, "dpop-nonce"), nonce);
    }
}

#[tokio::test]
async fn authentication_response_does_not_expose_proof_details() {
    use http_body_util::BodyExt as _;

    let secret_detail = "proof-jti-and-token-material";
    let error = BearerAuthenticationError::new(secret_detail, Some("nonce-1"));
    let response =
        authentication_response(&http::Method::GET, http::Version::HTTP_2, "qpx", &error)
            .expect("response");
    let (_, body) = response.into_head_and_body();
    let body = body.collect().await.expect("problem body").to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("The DPoP proof or bound token is invalid."));
    assert!(!body.contains(secret_detail));
}

#[tokio::test]
async fn resolve_identity_passes_request_facts_to_dpop_bearer_source() {
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let config: Config = serde_yaml::from_str(&format!(
        r#"
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  default_action:
    type: direct
security:
  identity_sources:
  - name: bearer
    type: bearer
    bearer:
      source:
        mode: jwt
        issuer: https://issuer.example
        audience: api
        algorithms: [ES256]
        jwks_url: http://{addr}/jwks
        clock_skew_seconds: 30
      claims:
        user_from_sub: true
        groups: groups
        groups_separator: ","
      dpop:
        required: true
        max_age_seconds: 30
        clock_skew_seconds: 0
        nonce: resolver-nonce
        replay_cache_capacity: 4
        algorithms: [ES256]
"#
    ))
    .expect("config");
    let state = Runtime::new(config).expect("runtime").state();
    let policy = EffectivePolicyContext {
        identity_sources: vec!["bearer".into()],
        decision_service: None,
    };
    let mut token_payload = jwt_payload();
    token_payload["cnf"] = json!({"jkt": signer.dpop_jkt()});
    let token = signer.sign("k1", &token_payload);
    let request = IdentityRequestContext::new("GET", "https://api.example/resource");
    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/resource",
        &token,
        Some("resolver-nonce"),
        "resolver-proof-1",
        now(),
    );
    let headers = dpop_headers(&token, &proof);
    let identity = crate::policy_context::resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&headers),
        None,
        Some(&request),
    )
    .await
    .expect("resolved through request context");
    assert_eq!(identity.user.as_deref(), Some("alice"));

    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/resource",
        &token,
        Some("resolver-nonce"),
        "resolver-proof-2",
        now(),
    );
    let error = crate::policy_context::resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&dpop_headers(&token, &proof)),
        None,
        None,
    )
    .await
    .expect_err("missing request facts must fail closed");
    assert_dpop_authentication(
        &error,
        "requires an HTTP request context",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("resolver-nonce"),
    );
}

#[tokio::test]
async fn authorization_selection_preserves_non_bearer_and_rejects_malformed_bearer() {
    let state = test_runtime_state();
    let identity = jwt_identity("https://issuer.example/jwks", &["ES256"], 30);

    let empty = identity
        .extract(&state, &Headers::new(), None)
        .await
        .expect("no credential");
    assert!(empty.user.is_none());
    assert!(empty.identity_source.is_none());
    for value in ["Basic dXNlcjpwYXNz", "DPoP token", "Custom scheme"] {
        let extracted = identity
            .extract(&state, &authorization_headers(value), None)
            .await
            .expect("unclaimed authorization scheme");
        assert!(extracted.user.is_none(), "{value}");
        assert!(extracted.identity_source.is_none(), "{value}");
    }
    assert_eq!(
        authorization_token(&authorization_headers("Bearer    token"), false),
        Ok(Some(("token", false))),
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
            .extract(&state, &authorization_headers(value), None)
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
        .extract(&state, &non_ascii, None)
        .await
        .expect_err("non-ASCII bearer must fail");
    assert_invalid_token(&error);

    let mut duplicate = Headers::new();
    let name = OrdinaryHeaderName::try_from("authorization").expect("authorization");
    duplicate.append(name.clone(), http::HeaderValue::from_static("Bearer one"));
    duplicate.append(name, http::HeaderValue::from_static("Bearer two"));
    let error = identity
        .extract(&state, &duplicate, None)
        .await
        .expect_err("duplicate authorization must fail");
    assert_invalid_token(&error);
}

#[test]
fn bearer_timing_policy_accepts_values_above_five_minutes() {
    let _identity =
        jwt_identity_with_refresh_cooldown("https://issuer.example/jwks", &["ES256"], 3600, 3600);
    let expired_payload = json!({
        "iss": "https://issuer.example",
        "aud": "api",
        "exp": now() - 1800
    });
    assert!(
        validate_claims_with_skew(
            &expired_payload,
            Some("https://issuer.example"),
            Some("api"),
            3600,
        )
        .is_ok()
    );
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
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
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
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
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
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("skew tolerance");

    for (raw, expected) in [
        ("RS256", true),
        ("RS384", true),
        ("RS512", true),
        ("ES256", true),
        ("ES384", true),
        ("EdDSA", true),
        ("eddsa", false),
        ("none", false),
        ("HS256", false),
        ("HS384", false),
        ("HS512", false),
        ("PS256", false),
        ("", false),
    ] {
        assert_eq!(
            JwtAlgorithm::parse_asymmetric(raw).is_ok(),
            expected,
            "{raw}"
        );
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
        .verify_asymmetric(&key, input, signature_bytes.as_ref())
        .expect("EdDSA verify");
    assert!(
        JwtAlgorithm::Ed25519
            .verify_asymmetric(&key, input, &[0; 64])
            .is_err()
    );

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

#[tokio::test]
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
    let request = || identity.extract(&state, &old_headers, None);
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
            None,
        )
        .await
        .expect_err("unknown key is rejected without an immediate refresh");
    assert_invalid_token(&error);
    assert!(
        requests.try_recv().is_err(),
        "initial load sets the refresh cooldown"
    );

    expire_jwks_refresh_cooldown(&identity);
    let resolved = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {new_token}")),
            None,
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
            None,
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
            None,
        )
        .await
        .expect_err("ambiguous key must be rejected");
    assert_invalid_token(&error);
}

#[tokio::test]
async fn ambiguous_jwks_selection_is_cached_without_refetch() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({
        "keys": [signer.jwk("new"), signer.jwk("new")]
    }))
    .unwrap();
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json_with_cache_control(
        jwks,
        Some("max-age=3600"),
    )])
    .await;
    let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
    let token = signer.sign("new", &jwt_payload());
    let headers = authorization_headers(&format!("Bearer {token}"));
    for _ in 0..2 {
        let error = identity
            .extract(&state, &headers, None)
            .await
            .expect_err("ambiguous key must be rejected");
        assert_invalid_token(&error);
    }
    assert!(requests.try_recv().is_ok(), "initial JWKS fetch");
    assert!(
        requests.try_recv().is_err(),
        "ambiguous selection must not refetch the authority"
    );
}

#[tokio::test]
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
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {known}")),
            None,
        )
        .await
        .expect("known key accepted");
    assert!(requests.try_recv().is_ok());

    expire_jwks_refresh_cooldown(&identity);
    let token = unknown.sign("attacker-selected-kid", &jwt_payload());
    for _ in 0..2 {
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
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

#[tokio::test]
async fn jwks_uncacheable_responses_are_refetched_for_valid_tokens() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let token = signer.sign("k1", &jwt_payload());

    for cache_control in ["no-store", "no-cache", "private", "max-age=0"] {
        let (addr, mut requests) = spawn_authority(vec![
            ServerAction::json_with_cache_control(jwks.clone(), Some(cache_control)),
            ServerAction::json_with_cache_control(jwks.clone(), Some(cache_control)),
        ])
        .await;
        let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
        for _ in 0..2 {
            identity
                .extract(
                    &state,
                    &authorization_headers(&format!("Bearer {token}")),
                    None,
                )
                .await
                .expect("uncacheable key is usable after each authority fetch");
            assert!(requests.try_recv().is_ok(), "each request re-fetches JWKS");
        }
        assert!(requests.try_recv().is_err(), "key material was not cached");
    }
}

#[tokio::test]
async fn cached_jwks_key_verifies_while_unknown_kid_refresh_is_in_flight() {
    let state = test_runtime_state();
    let old_signer = Es256Signer::generate();
    let new_signer = Es256Signer::generate();
    let old_jwks = serde_json::to_string(&json!({"keys": [old_signer.jwk("old")]})).unwrap();
    let new_jwks = serde_json::to_string(&json!({"keys": [new_signer.jwk("new")]})).unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (addr, mut requests) = spawn_authority(vec![
        ServerAction::json_with_cache_control(old_jwks, Some("max-age=3600")),
        ServerAction::json_block_until(new_jwks, Some("max-age=3600"), Arc::clone(&gate)),
    ])
    .await;
    let identity = Arc::new(jwt_identity_with_refresh_cooldown(
        &format!("http://{addr}/jwks"),
        &["ES256"],
        30,
        1,
    ));
    let old_token = old_signer.sign("old", &jwt_payload());
    let new_token = new_signer.sign("new", &jwt_payload());
    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {old_token}")),
            None,
        )
        .await
        .expect("initial cached key accepted");
    assert!(requests.try_recv().is_ok(), "initial JWKS fetch");
    expire_jwks_refresh_cooldown(&identity);

    let refresh = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {new_token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    requests
        .recv()
        .await
        .expect("unknown-kid refresh request reached authority");
    tokio::time::timeout(
        Duration::from_secs(2),
        identity.extract(
            &state,
            &authorization_headers(&format!("Bearer {old_token}")),
            None,
        ),
    )
    .await
    .expect("cached JWKS key lookup must not wait for the refresh")
    .expect("cached JWKS key remains valid during refresh");
    assert!(
        !refresh.is_finished(),
        "refresh must still be blocked on the authority"
    );
    let waiting = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {new_token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    tokio::task::yield_now().await;
    assert!(
        !waiting.is_finished(),
        "unknown-kid waiter must join the in-flight refresh"
    );
    gate.notify_one();
    refresh
        .await
        .expect("refresh task")
        .expect("new key accepted after refresh");
    waiting
        .await
        .expect("waiter task")
        .expect("waiting unknown-kid token accepted after refresh");
    assert!(
        requests.try_recv().is_err(),
        "unknown-kid waiters share the in-flight authority call"
    );
}

#[tokio::test]
async fn concurrent_uncacheable_jwks_misses_share_one_flight() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let token = signer.sign("k1", &jwt_payload());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (addr, mut requests) = spawn_authority(vec![
        ServerAction::json_block_until(jwks.clone(), Some("no-store"), Arc::clone(&gate)),
        ServerAction::json_with_cache_control(jwks, Some("no-store")),
    ])
    .await;
    let identity = Arc::new(jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30));
    let first = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    let second = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    requests.recv().await.expect("first JWKS request");
    tokio::task::yield_now().await;
    gate.notify_one();
    let first = first.await.expect("task").expect("first token accepted");
    let second = second.await.expect("task").expect("second token accepted");
    assert_eq!(first.user.as_deref(), Some("alice"));
    assert_eq!(second.user.as_deref(), Some("alice"));
    assert!(
        requests.try_recv().is_err(),
        "concurrent waiters share one authority call"
    );

    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("later uncacheable fetch still succeeds");
    assert!(
        requests.try_recv().is_ok(),
        "non-cacheable response is not retained for later requests"
    );
    assert!(requests.try_recv().is_err());
}

#[tokio::test]
async fn concurrent_introspection_misses_share_one_flight() {
    let state = test_runtime_state();
    let token = "opaque-concurrent-token";
    let active = serde_json::to_string(&json!({
        "active": true,
        "sub": "alice",
        "groups": "eng, ops",
        "exp": now() + 120,
    }))
    .unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json_block_until(
        active,
        None,
        Arc::clone(&gate),
    )])
    .await;
    let claims = json!({
        "user_from_sub": true,
        "groups": "groups",
        "groups_separator": ",",
    });
    let (identity, _) =
        compile_introspection(&format!("http://{addr}/introspect"), claims, 5000, 60, 5);
    let identity = Arc::new(identity);
    let first = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    let second = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    requests.recv().await.expect("introspection request");
    tokio::task::yield_now().await;
    gate.notify_one();
    let first = first.await.expect("task").expect("first token accepted");
    let second = second.await.expect("task").expect("second token accepted");
    assert_eq!(first.user.as_deref(), Some("alice"));
    assert_eq!(second.user, first.user);
    assert_eq!(second.groups, first.groups);
    assert_eq!(first.groups, ["eng", "ops"]);
    assert!(
        requests.try_recv().is_err(),
        "concurrent misses share one authority call"
    );

    let cached = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("subsequent request uses cached introspection");
    assert_eq!(cached.user.as_deref(), Some("alice"));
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
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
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
        identity.extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        ),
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
            None,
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
            None,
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
            None,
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
                None,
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
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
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
            .extract(&state, &authorization_headers("Bearer opaque-token"), None)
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
        identity.extract(&state, &authorization_headers("Bearer opaque-token"), None),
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
