//! wiremock tests for the token endpoint.

use bward_bitwarden::api::{
    ApiClient, ApiError, LoginOutcome, MfaProvider, MfaRequest, PasswordLoginRequest,
};
use bward_bitwarden::crypto::KdfParams;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn req() -> PasswordLoginRequest {
    PasswordLoginRequest {
        email: "me@example.com".into(),
        master_password_hash: vec![0u8; 32],
        kdf: KdfParams::Pbkdf2 { iterations: 600000 },
        trust_device: false,
    }
}

#[tokio::test]
async fn login_success_returns_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-xyz",
            "refresh_token": "refresh-abc",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    match client.login_password(req()).await.unwrap() {
        LoginOutcome::Tokens(t) => {
            assert_eq!(t.access_token, "access-xyz");
            assert_eq!(t.refresh_token, "refresh-abc");
            assert!(t.trust_device_token.is_none());
        }
        other => panic!("expected Tokens, got {other:?}"),
    }
}

#[tokio::test]
async fn login_mfa_required_returns_providers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            // Real Bitwarden shape: array of ids + detail map.
            "TwoFactorProviders": ["0", "1"],
            "TwoFactorProviders2": { "0": {}, "1": {} }
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    match client.login_password(req()).await.unwrap() {
        LoginOutcome::MfaRequired {
            providers,
            captcha_required,
            captcha_bypass_token,
        } => {
            assert!(providers.contains(&MfaProvider::Authenticator));
            assert!(providers.contains(&MfaProvider::Email));
            assert!(!captcha_required);
            assert!(captcha_bypass_token.is_none());
        }
        other => panic!("expected MfaRequired, got {other:?}"),
    }
}

#[tokio::test]
async fn login_mfa_required_array_only_fallback() {
    // Defensive: if only the array form is present (no TwoFactorProviders2), we
    // still recognize the challenge.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "TwoFactorProviders": ["0"]
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    match client.login_password(req()).await.unwrap() {
        LoginOutcome::MfaRequired { providers, .. } => {
            assert!(providers.contains(&MfaProvider::Authenticator));
        }
        other => panic!("expected MfaRequired, got {other:?}"),
    }
}

#[tokio::test]
async fn login_invalid_grant_is_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "ErrorModel": { "Message": "username or password is incorrect" }
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client.login_password(req()).await.unwrap_err();
    match err {
        ApiError::InvalidGrant(msg) => assert!(msg.contains("incorrect")),
        other => panic!("expected InvalidGrant, got {other:?}"),
    }
}

#[tokio::test]
async fn login_captcha_required() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "HCaptcha_SiteKey": "site-key-xyz"
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client.login_password(req()).await.unwrap_err();
    assert!(matches!(err, ApiError::CaptchaRequired));
}

#[tokio::test]
async fn submit_mfa_success_returns_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "a",
            "refresh_token": "r",
            "expires_in": 3600,
            "TwoFactorToken": "trust-me-token"
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let mfa = MfaRequest {
        email: "me@x".into(),
        master_password_hash: vec![0u8; 32],
        kdf: KdfParams::Pbkdf2 { iterations: 600000 },
        code: "123456".into(),
        provider: MfaProvider::Authenticator,
        trust_device: true,
    };
    let tokens = client.submit_mfa(mfa).await.unwrap();
    assert_eq!(tokens.trust_device_token.as_deref(), Some("trust-me-token"));
}

#[tokio::test]
async fn submit_mfa_wrong_code_returns_mfa_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "TwoFactorProviders": ["0"],
            "TwoFactorProviders2": { "0": {} }
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let mfa = MfaRequest {
        email: "me@x".into(),
        master_password_hash: vec![0u8; 32],
        kdf: KdfParams::Pbkdf2 { iterations: 600000 },
        code: "000000".into(),
        provider: MfaProvider::Authenticator,
        trust_device: false,
    };
    let err = client.submit_mfa(mfa).await.unwrap_err();
    assert!(matches!(err, ApiError::Mfa(_)));
}

#[tokio::test]
async fn refresh_success_returns_new_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "new-access",
            "refresh_token": "new-refresh",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let tokens = client.refresh("old-refresh").await.unwrap();
    assert_eq!(tokens.access_token, "new-access");
    assert_eq!(tokens.refresh_token, "new-refresh");
}

#[tokio::test]
async fn refresh_expired_returns_unauthorized() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(401).set_body_string("expired"))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client.refresh("dead").await.unwrap_err();
    assert!(matches!(err, ApiError::Unauthorized));
}
