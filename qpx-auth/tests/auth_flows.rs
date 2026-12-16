#![cfg(feature = "basic-auth")]

use qpx_auth::{AuthOutcome, Authenticator};
use qpx_core::config::{AuthConfig, LocalUser};
use qpx_core::http_message::{Headers, OrdinaryHeaderName};

fn proxy_auth_headers(value: http::HeaderValue) -> Headers {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("proxy-authorization").expect("ordinary header name"),
        value,
    );
    headers
}

fn local_config() -> AuthConfig {
    AuthConfig {
        users: vec![LocalUser {
            username: "alice".to_string(),
            password: "wonderland".to_string(),
        }],
    }
}

#[tokio::test]
async fn basic_auth_allows_valid_local_credentials() {
    let auth = Authenticator::new(&local_config(), "qpx").expect("authenticator");
    let headers = proxy_auth_headers(http::HeaderValue::from_static(
        "Basic YWxpY2U6d29uZGVybGFuZA==",
    ));
    let outcome = auth
        .authenticate_proxy(None, &headers, &["local".to_string()], "GET", "/resource")
        .await
        .expect("authenticate");
    let AuthOutcome::Allowed(user) = outcome else {
        panic!("valid Basic credentials should be allowed");
    };
    assert_eq!(user.username, "alice");
    assert_eq!(user.provider, "local");
}

#[tokio::test]
async fn basic_auth_challenges_missing_or_invalid_credentials() {
    let auth = Authenticator::new(&local_config(), "qpx").expect("authenticator");
    for headers in [
        Headers::new(),
        proxy_auth_headers(http::HeaderValue::from_static("Basic YWxpY2U6d3Jvbmc=")),
    ] {
        let outcome = auth
            .authenticate_proxy(None, &headers, &["local".to_string()], "GET", "/resource")
            .await
            .expect("authenticate");
        let AuthOutcome::Challenge(challenge) = outcome else {
            panic!("missing or invalid credentials should be challenged");
        };
        assert_eq!(challenge.header_values.len(), 1);
        assert!(challenge.header_values[0].starts_with("Basic "));
    }
}
