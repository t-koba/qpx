use super::*;
use crate::policy_context::{
    EffectivePolicyContext, identity_response_for_error, resolve_identity,
    sanitize_headers_for_policy,
};
use crate::runtime::Runtime;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::HeaderValue;
use http_body_util::BodyExt as _;
use qpx_core::config::{Config, IdentityClaimsConfig};
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use ring::{hmac, rand::SystemRandom, signature};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ENV_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const TEST_HMAC_SECRET: &str = "0123456789abcdef0123456789abcdef";

fn test_env_name(label: &str) -> String {
    format!(
        "QPX_TEST_SIGNED_ASSERTION_{}_{}_{}",
        label,
        std::process::id(),
        ENV_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

struct TestEnv {
    name: String,
}

impl TestEnv {
    fn set(label: &str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let name = test_env_name(label);
        // SAFETY: tests hold crate::test_env_lock(), use process-unique keys,
        // and Drop removes the variable before releasing the lock.
        unsafe {
            std::env::set_var(&name, value);
        }
        Self { name }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        // SAFETY: tests hold crate::test_env_lock() and use process-unique keys.
        unsafe {
            std::env::remove_var(&self.name);
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn encode_segment(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("segment json"))
}

fn sign_hmac(secret: &[u8], header: &Value, payload: &Value) -> String {
    let algorithm = match header["alg"].as_str().expect("alg") {
        "HS256" => hmac::HMAC_SHA256,
        "HS384" => hmac::HMAC_SHA384,
        "HS512" => hmac::HMAC_SHA512,
        other => panic!("unsupported test HMAC algorithm {other}"),
    };
    let header_segment = encode_segment(header);
    let payload_segment = encode_segment(payload);
    let signing_input = format!("{header_segment}.{payload_segment}");
    let key = hmac::Key::new(algorithm, secret);
    let signature = hmac::sign(&key, signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    )
}

fn sign_es256(key_pair: &rcgen::KeyPair, header: &Value, payload: &Value) -> String {
    let header_segment = encode_segment(header);
    let payload_segment = encode_segment(payload);
    let signing_input = format!("{header_segment}.{payload_segment}");
    let rng = SystemRandom::new();
    let private_key_der = key_pair.serialize_der();
    let pair = signature::EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        private_key_der.as_slice(),
        &rng,
    )
    .expect("ecdsa keypair");
    let signature = pair
        .sign(&rng, signing_input.as_bytes())
        .expect("ecdsa sign");
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    )
}

fn single_header(name: &str, value: &[u8]) -> Headers {
    let mut headers = Headers::new();
    headers.append(
        OrdinaryHeaderName::try_from(name).expect("ordinary header name"),
        HeaderValue::from_bytes(value).expect("header value"),
    );
    headers
}

fn compile_hs256(
    secret_env: &str,
    prefix: Option<&str>,
    issuer: Option<&str>,
    audience: Option<&str>,
    clock_skew_seconds: u64,
    claims: IdentityClaimsConfig,
) -> CompiledSignedAssertion {
    let config = SignedAssertionConfig {
        header: "x-assertion".to_string(),
        prefix: prefix.map(str::to_string),
        algorithms: vec!["HS256".to_string()],
        issuer: issuer.map(str::to_string),
        audience: audience.map(str::to_string),
        secret_env: Some(secret_env.to_string()),
        public_key_env: None,
        clock_skew_seconds,
        claims,
    };
    CompiledSignedAssertion::from_config("signed-jwt", &config).expect("compile signed assertion")
}

#[test]
fn verifies_hs256_and_es256_and_maps_configured_claims() {
    let _guard = crate::test_env_lock().lock().expect("env lock");
    let secret_env = TestEnv::set("HS_SECRET", TEST_HMAC_SECRET);

    let claims = IdentityClaimsConfig {
        user: Some("user_claim".to_string()),
        groups: Some("groups".to_string()),
        roles: Some("roles".to_string()),
        entitlements: Some("entitlements".to_string()),
        device_id: Some("device".to_string()),
        posture: Some("posture".to_string()),
        tenant: Some("tenant".to_string()),
        auth_strength: Some("amr".to_string()),
        idp: Some("idp".to_string()),
        user_from_sub: true,
        groups_separator: Some(",".to_string()),
    };
    let compiled = compile_hs256(
        &secret_env.name,
        Some("Assertion "),
        Some("https://issuer.example"),
        Some("api"),
        60,
        claims,
    );
    let now = now();
    let token = sign_hmac(
        TEST_HMAC_SECRET.as_bytes(),
        &json!({"alg": "HS256"}),
        &json!({
            "iss": "https://issuer.example",
            "aud": ["other", "api"],
            "sub": "alice",
            "user_claim": "fallback-user",
            "groups": "eng, ops",
            "roles": ["admin", "auditor"],
            "entitlements": ["repo:a", "repo:b"],
            "device": "device-1",
            "posture": "managed, compliant",
            "tenant": "acme",
            "amr": "mfa",
            "idp": "corp-idp",
            "nbf": now - 10,
            "exp": now + 300
        }),
    );
    let identity = compiled
        .extract(&single_header(
            "x-assertion",
            format!("Assertion {token}").as_bytes(),
        ))
        .expect("valid HS256 assertion");
    assert_eq!(identity.user.as_deref(), Some("alice"));
    assert_eq!(identity.groups, ["eng", "ops"]);
    assert_eq!(identity.roles, ["admin", "auditor"]);
    assert_eq!(identity.entitlements, ["repo:a", "repo:b"]);
    assert_eq!(identity.device_id.as_deref(), Some("device-1"));
    assert_eq!(identity.posture, ["managed", "compliant"]);
    assert_eq!(identity.tenant.as_deref(), Some("acme"));
    assert_eq!(identity.auth_strength.as_deref(), Some("mfa"));
    assert_eq!(identity.idp.as_deref(), Some("corp-idp"));
    assert_eq!(identity.identity_source.as_deref(), Some("signed-jwt"));

    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ecdsa keypair");
    let public_key_env = TestEnv::set("ES_PUBLIC_KEY", key_pair.public_key_pem());
    let config = SignedAssertionConfig {
        header: "x-assertion".to_string(),
        public_key_env: Some(public_key_env.name.clone()),
        claims: IdentityClaimsConfig {
            user_from_sub: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let compiled =
        CompiledSignedAssertion::from_config("signed-es256", &config).expect("compile ES256");
    let token = sign_es256(
        &key_pair,
        &json!({"alg": "ES256"}),
        &json!({"sub": "bob", "exp": now + 300}),
    );
    let identity = compiled
        .extract(&single_header("x-assertion", token.as_bytes()))
        .expect("valid ES256 assertion");
    assert_eq!(identity.user.as_deref(), Some("bob"));
    assert_eq!(identity.identity_source.as_deref(), Some("signed-es256"));
}

#[test]
fn compiles_env_keys_derives_default_algorithms_and_redacts_debug() {
    let _guard = crate::test_env_lock().lock().expect("env lock");
    let secret = TEST_HMAC_SECRET;
    let secret_env = TestEnv::set("COMBINED_SECRET", secret);
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ecdsa keypair");
    let public_key_pem = key_pair.public_key_pem();
    let public_key_env = TestEnv::set("COMBINED_PUBLIC_KEY", &public_key_pem);
    let claims = IdentityClaimsConfig {
        user_from_sub: true,
        ..Default::default()
    };
    let config = SignedAssertionConfig {
        header: "x-assertion".to_string(),
        secret_env: Some(secret_env.name.clone()),
        public_key_env: Some(public_key_env.name.clone()),
        claims: claims.clone(),
        ..Default::default()
    };
    let compiled =
        CompiledSignedAssertion::from_config("signed-both", &config).expect("compile both keys");
    let debug = format!("{compiled:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(secret));
    assert!(!debug.contains("BEGIN PUBLIC KEY"));
    assert!(!debug.contains(&public_key_pem));

    let payload = json!({"sub": "alice", "exp": now() + 300});
    let hmac_token = sign_hmac(secret.as_bytes(), &json!({"alg": "HS256"}), &payload);
    let identity = compiled
        .extract(&single_header("x-assertion", hmac_token.as_bytes()))
        .expect("default HMAC algorithm");
    assert_eq!(identity.user.as_deref(), Some("alice"));
    let es256_token = sign_es256(&key_pair, &json!({"alg": "ES256"}), &payload);
    let identity = compiled
        .extract(&single_header("x-assertion", es256_token.as_bytes()))
        .expect("default public-key algorithm");
    assert_eq!(identity.user.as_deref(), Some("alice"));

    let missing_env = test_env_name("MISSING");
    let empty_secret_env = TestEnv::set("EMPTY_SECRET", "");
    let invalid_key_env = TestEnv::set("INVALID_PUBLIC_KEY", "not-valid-base64!!");
    let cases = [
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                secret_env: Some(missing_env.clone()),
                claims: claims.clone(),
                ..Default::default()
            },
            "missing environment variable",
        ),
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                secret_env: Some(empty_secret_env.name.clone()),
                claims: claims.clone(),
                ..Default::default()
            },
            "signed assertion secret in environment variable",
        ),
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                public_key_env: Some(missing_env),
                claims: claims.clone(),
                ..Default::default()
            },
            "missing environment variable",
        ),
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                public_key_env: Some(invalid_key_env.name.clone()),
                claims: claims.clone(),
                ..Default::default()
            },
            "invalid public key encoding",
        ),
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                algorithms: vec!["HS256".to_string()],
                public_key_env: Some(public_key_env.name.clone()),
                claims: claims.clone(),
                ..Default::default()
            },
            "HMAC algorithms require assertion.secret_env",
        ),
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                algorithms: vec!["ES256".to_string()],
                secret_env: Some(secret_env.name.clone()),
                claims: claims.clone(),
                ..Default::default()
            },
            "public-key algorithms require assertion.public_key_env",
        ),
        (
            SignedAssertionConfig {
                header: "x-assertion".to_string(),
                claims,
                ..Default::default()
            },
            "requires assertion.secret_env or assertion.public_key_env",
        ),
    ];
    for (config, expected) in cases {
        let error = CompiledSignedAssertion::from_config("signed", &config)
            .expect_err("invalid key configuration must fail");
        assert!(
            error.to_string().contains(expected),
            "expected {expected:?} in {error}"
        );
    }
}

#[test]
fn hmac_secret_length_meets_the_strongest_configured_algorithm() {
    let _guard = crate::test_env_lock().lock().expect("env lock");
    for (algorithm, minimum_bytes) in [("HS256", 32), ("HS384", 48), ("HS512", 64)] {
        for (length, should_compile) in [(minimum_bytes - 1, false), (minimum_bytes, true)] {
            let secret = "x".repeat(length);
            let secret_env = TestEnv::set("KEY_MINIMUM", &secret);
            let config = SignedAssertionConfig {
                header: "x-assertion".to_string(),
                algorithms: vec![algorithm.to_string()],
                secret_env: Some(secret_env.name.clone()),
                claims: IdentityClaimsConfig {
                    user_from_sub: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            let compiled = CompiledSignedAssertion::from_config("key-minimum", &config);
            if should_compile {
                assert!(compiled.is_ok(), "{algorithm}, {length} bytes");
            } else {
                let error = compiled.expect_err("short key must fail compilation");
                assert!(
                    error
                        .to_string()
                        .contains(&format!("at least {minimum_bytes} bytes")),
                    "{algorithm} must report its minimum key length"
                );
            }
        }
    }

    let secret = "x".repeat(63);
    let secret_env = TestEnv::set("COMBINED_KEY_MINIMUM", &secret);
    let config = SignedAssertionConfig {
        header: "x-assertion".to_string(),
        algorithms: vec!["HS256".to_string(), "HS512".to_string()],
        secret_env: Some(secret_env.name.clone()),
        claims: IdentityClaimsConfig {
            user_from_sub: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        CompiledSignedAssertion::from_config("combined-key-minimum", &config).is_err(),
        "the strongest configured HMAC algorithm determines the minimum"
    );
}

#[test]
fn parses_public_key_material_formats() {
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ecdsa keypair");
    let public_key_pem = key_pair.public_key_pem();
    let raw_key = crate::policy_context::jwt::parse_public_key_material(&public_key_pem)
        .expect("PEM PUBLIC KEY");
    let spki = pem::parse(&public_key_pem)
        .expect("SPKI PEM")
        .into_contents();
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("certificate params");
    let certificate_pem = params
        .self_signed(&key_pair)
        .expect("self-signed certificate")
        .pem();
    for encoded in [
        public_key_pem,
        STANDARD.encode(&raw_key),
        STANDARD.encode(spki),
        URL_SAFE_NO_PAD.encode(&raw_key),
        certificate_pem,
    ] {
        assert_eq!(
            crate::policy_context::jwt::parse_public_key_material(&encoded).expect("public key"),
            raw_key
        );
    }
    for invalid in ["", "not-valid-base64!!"] {
        assert!(crate::policy_context::jwt::parse_public_key_material(invalid).is_err());
    }
}

#[test]
fn extracts_first_eligible_assertion_header_value_in_order() {
    let _guard = crate::test_env_lock().lock().expect("env lock");
    let secret_env = TestEnv::set("HEADER_SECRET", TEST_HMAC_SECRET);
    let compiled = compile_hs256(
        &secret_env.name,
        Some("Assertion "),
        None,
        None,
        60,
        IdentityClaimsConfig {
            user_from_sub: true,
            ..Default::default()
        },
    );
    let valid = sign_hmac(
        TEST_HMAC_SECRET.as_bytes(),
        &json!({"alg": "HS256"}),
        &json!({"sub": "alice", "exp": now() + 300}),
    );
    let name = OrdinaryHeaderName::try_from("x-assertion").expect("header name");
    let values: Vec<Vec<u8>> = vec![
        b"\xff".to_vec(),
        b" ".to_vec(),
        b"assertion wrong-case".to_vec(),
        b"Assertion ".to_vec(),
        format!(" Assertion {valid} ").into_bytes(),
        b"Assertion later-invalid".to_vec(),
    ];
    let mut headers = Headers::new();
    for value in values {
        headers.append(
            name.clone(),
            HeaderValue::from_bytes(&value).expect("header value"),
        );
    }
    let identity = compiled
        .extract(&headers)
        .expect("first eligible assertion is selected");
    assert_eq!(identity.user.as_deref(), Some("alice"));

    let mut invalid_first = Headers::new();
    for value in [
        b"Assertion not-a-jwt".to_vec(),
        format!("Assertion {valid}").into_bytes(),
    ] {
        invalid_first.append(
            name.clone(),
            HeaderValue::from_bytes(&value).expect("header value"),
        );
    }
    assert!(
        compiled.extract(&invalid_first).is_err(),
        "selected invalid token must not fall back to a later occurrence"
    );

    let absent = compiled.extract(&Headers::new()).expect("absent header");
    assert!(absent.user.is_none());
    assert!(absent.identity_source.is_none());

    let mut ineligible = Headers::new();
    ineligible.append(name, HeaderValue::from_static("wrong-prefix token"));
    let identity = compiled
        .extract(&ineligible)
        .expect("ineligible occurrences produce no identity");
    assert!(identity.user.is_none());
    assert!(identity.identity_source.is_none());
}

#[test]
fn rejects_invalid_signatures_algorithms_tokens_and_claims() {
    let _guard = crate::test_env_lock().lock().expect("env lock");
    let secret_env = TestEnv::set("INVALID_SECRET", TEST_HMAC_SECRET);
    let compiled = compile_hs256(
        &secret_env.name,
        None,
        Some("https://issuer.example"),
        Some("api"),
        60,
        IdentityClaimsConfig {
            user_from_sub: true,
            ..Default::default()
        },
    );
    let now = now();
    let base = json!({
        "iss": "https://issuer.example",
        "aud": "api",
        "sub": "alice",
        "exp": now + 300
    });
    let token = |payload: &Value| {
        sign_hmac(
            TEST_HMAC_SECRET.as_bytes(),
            &json!({"alg": "HS256"}),
            payload,
        )
    };
    let raw_token = |alg: &str, payload: &Value| {
        format!(
            "{}.{}.{}",
            encode_segment(&json!({"alg": alg})),
            encode_segment(payload),
            URL_SAFE_NO_PAD.encode(b"sig")
        )
    };
    let cases = [
        (
            "wrong signature",
            sign_hmac(b"other-secret", &json!({"alg": "HS256"}), &base),
        ),
        ("disallowed algorithm", raw_token("ES256", &base)),
        ("unknown algorithm", raw_token("none", &base)),
        ("non-canonical algorithm case", raw_token("hs256", &base)),
        ("malformed token", "not-a-jwt".to_string()),
        ("missing signature", "a.b".to_string()),
        ("extra segment", "a.b.c.d".to_string()),
        ("empty header segment", "..sig".to_string()),
        ("invalid header encoding", "%%% .payload.sig".to_string()),
        (
            "invalid header json",
            format!(
                "{}.{}.sig",
                encode_segment(&json!("not-an-object")),
                encode_segment(&base)
            ),
        ),
        (
            "missing exp",
            token(&json!({
                "iss": "https://issuer.example",
                "aud": "api",
                "sub": "alice"
            })),
        ),
        (
            "expired",
            token(&json!({
                "iss": "https://issuer.example",
                "aud": "api",
                "sub": "alice",
                "exp": now - 3600
            })),
        ),
        (
            "not yet valid",
            token(&json!({
                "iss": "https://issuer.example",
                "aud": "api",
                "sub": "alice",
                "exp": now + 300,
                "nbf": now + 3600
            })),
        ),
        (
            "invalid nbf",
            token(&json!({
                "iss": "https://issuer.example",
                "aud": "api",
                "sub": "alice",
                "exp": now + 300,
                "nbf": "soon"
            })),
        ),
        (
            "issuer mismatch",
            token(&json!({
                "iss": "https://other.example",
                "aud": "api",
                "sub": "alice",
                "exp": now + 300
            })),
        ),
        (
            "missing issuer",
            token(&json!({
                "aud": "api",
                "sub": "alice",
                "exp": now + 300
            })),
        ),
        (
            "audience mismatch",
            token(&json!({
                "iss": "https://issuer.example",
                "aud": "other",
                "sub": "alice",
                "exp": now + 300
            })),
        ),
        (
            "critical header",
            sign_hmac(
                TEST_HMAC_SECRET.as_bytes(),
                &json!({"alg": "HS256", "crit": ["b64"]}),
                &base,
            ),
        ),
        (
            "unencoded payload",
            sign_hmac(
                TEST_HMAC_SECRET.as_bytes(),
                &json!({"alg": "HS256", "b64": false}),
                &base,
            ),
        ),
    ];
    for (label, token) in cases {
        let error = compiled
            .extract(&single_header("x-assertion", token.as_bytes()))
            .expect_err(label);
        assert!(
            error
                .downcast_ref::<SignedAssertionAuthenticationError>()
                .is_some(),
            "{label}: expected signed assertion error, got {error:#}"
        );
        assert!(
            error
                .downcast_ref::<crate::policy_context::bearer::BearerAuthenticationError>()
                .is_none(),
            "{label}: signed assertion errors stay separate from Bearer/DPoP errors"
        );
    }
}

#[test]
fn applies_configured_clock_skew() {
    let _guard = crate::test_env_lock().lock().expect("env lock");
    let secret_env = TestEnv::set("SKEW_SECRET", TEST_HMAC_SECRET);
    let claims = || IdentityClaimsConfig {
        user_from_sub: true,
        ..Default::default()
    };
    let tolerant = compile_hs256(
        &secret_env.name,
        None,
        Some("https://issuer.example"),
        Some("api"),
        60,
        claims(),
    );
    let strict = compile_hs256(
        &secret_env.name,
        None,
        Some("https://issuer.example"),
        Some("api"),
        0,
        claims(),
    );
    let now = now();
    let token = sign_hmac(
        TEST_HMAC_SECRET.as_bytes(),
        &json!({"alg": "HS256"}),
        &json!({
            "iss": "https://issuer.example",
            "aud": "api",
            "sub": "alice",
            "nbf": now + 30,
            "exp": now - 30
        }),
    );
    let identity = tolerant
        .extract(&single_header("x-assertion", token.as_bytes()))
        .expect("within configured skew");
    assert_eq!(identity.user.as_deref(), Some("alice"));
    assert!(
        strict
            .extract(&single_header("x-assertion", token.as_bytes()))
            .is_err()
    );
}

#[tokio::test]
async fn generic_authentication_response_hides_assertion_details() {
    let compiled = {
        let _guard = crate::test_env_lock().lock().expect("env lock");
        let secret_env = TestEnv::set("GENERIC_SECRET", TEST_HMAC_SECRET);
        compile_hs256(
            &secret_env.name,
            None,
            Some("https://issuer.example"),
            Some("api"),
            60,
            IdentityClaimsConfig {
                user_from_sub: true,
                ..Default::default()
            },
        )
    };
    let token = format!(
        "secret-token-value.{}",
        encode_segment(&json!({
            "iss": "https://issuer.example",
            "aud": "api",
            "sub": "alice",
            "exp": now() + 300
        }))
    );
    let error = compiled
        .extract(&single_header("x-assertion", token.as_bytes()))
        .expect_err("malformed assertion");
    assert!(
        error
            .downcast_ref::<SignedAssertionAuthenticationError>()
            .is_some()
    );
    assert!(
        error
            .downcast_ref::<crate::policy_context::bearer::BearerAuthenticationError>()
            .is_none()
    );
    let response =
        identity_response_for_error(&http::Method::GET, http::Version::HTTP_11, "qpx", &error)
            .expect("identity response")
            .expect("response build");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    let content_type = response
        .headers()
        .get(&OrdinaryHeaderName::try_from("content-type").expect("content-type"))
        .and_then(|value| value.to_str().ok());
    assert_eq!(content_type, Some("application/problem+json"));
    let authenticate = response
        .headers()
        .get(&OrdinaryHeaderName::try_from("www-authenticate").expect("www-authenticate"));
    assert!(authenticate.is_none());
    let (_, body) = response.into_head_and_body();
    let body = body.collect().await.expect("problem body").to_bytes();
    let body = String::from_utf8(body.to_vec()).expect("utf8 problem body");
    assert!(!body.contains("secret-token-value"));
    assert!(!body.contains("signature"));
    assert!(!body.contains("issuer"));
    assert!(!body.contains("invalid signed assertion for identity source"));
    assert!(body.contains("The signed assertion is invalid."));
}

#[tokio::test]
async fn identity_source_resolution_verifies_assertions_and_leaves_header_unsanitized() {
    let (state, policy) = {
        let _guard = crate::test_env_lock().lock().expect("env lock");
        let secret_env = TestEnv::set("RESOLVE_SECRET", TEST_HMAC_SECRET);
        let config: Config = serde_yaml::from_str(&format!(
            r#"
edges: []
security:
  identity_sources:
  - name: signed-jwt
    type: signed_assertion
    assertion:
      header: x-assertion
      algorithms: [HS256]
      issuer: https://issuer.example
      audience: api
      secret_env: {}
      claims:
        user_from_sub: true
        groups: groups
"#,
            secret_env.name
        ))
        .expect("config");
        let state = Runtime::new(config).expect("runtime").state();
        let policy = EffectivePolicyContext {
            identity_sources: vec!["signed-jwt".into()],
            decision_service: None,
        };
        (state, policy)
    };
    let token = sign_hmac(
        TEST_HMAC_SECRET.as_bytes(),
        &json!({"alg": "HS256"}),
        &json!({
            "iss": "https://issuer.example",
            "aud": "api",
            "sub": "alice",
            "groups": ["eng", "ops"],
            "exp": now() + 300
        }),
    );
    let mut headers = single_header("x-assertion", token.as_bytes());
    sanitize_headers_for_policy(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &mut headers,
    )
    .expect("sanitize headers");
    assert!(
        headers.contains_key(&OrdinaryHeaderName::try_from("x-assertion").expect("header name")),
        "signed assertion headers are not stripped by trusted-header sanitization"
    );
    let identity = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&headers),
        None,
        None,
    )
    .await
    .expect("verified identity");
    assert_eq!(identity.user.as_deref(), Some("alice"));
    assert_eq!(identity.groups, ["eng", "ops"]);
    assert_eq!(identity.identity_source.as_deref(), Some("signed-jwt"));

    let absent = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        None,
        None,
    )
    .await
    .expect("absent headers");
    assert!(absent.user.is_none());
    assert!(absent.identity_source.is_none());

    let invalid = single_header("x-assertion", b"not-a-jwt");
    let error = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&invalid),
        None,
        None,
    )
    .await
    .expect_err("invalid assertion must fail closed");
    let response =
        identity_response_for_error(&http::Method::GET, http::Version::HTTP_11, "qpx", &error)
            .expect("identity response")
            .expect("response build");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
}
