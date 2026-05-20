//! wiremock tests for the prelogin endpoint.

use bward_bitwarden::api::{ApiClient, ApiError};
use bward_bitwarden::crypto::KdfParams;
use wiremock::matchers::{body_json_string, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn prelogin_pbkdf2_account_returns_iterations() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .and(body_json_string(r#"{"email":"me@example.com"}"#))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "kdf": 0,
            "kdfIterations": 600000
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "dev-uuid".into()).unwrap();
    let pl = client.prelogin("me@example.com").await.unwrap();
    assert_eq!(pl.kdf, 0);
    assert_eq!(pl.kdf_iterations, 600000);

    let kdf = pl.to_kdf_params().unwrap();
    assert!(matches!(kdf, KdfParams::Pbkdf2 { iterations: 600000 }));
}

#[tokio::test]
async fn prelogin_argon2id_account_returns_full_params() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "kdf": 1,
            "kdfIterations": 3,
            // Bitwarden reports memory in MiB (64 = the default).
            "kdfMemory": 64,
            "kdfParallelism": 4
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "dev-uuid".into()).unwrap();
    let pl = client.prelogin("me@example.com").await.unwrap();
    let kdf = pl.to_kdf_params().unwrap();
    // 64 MiB must be converted to 65536 KiB for argon2's Params.
    assert!(matches!(
        kdf,
        KdfParams::Argon2id {
            iterations: 3,
            memory_kib: 65536,
            parallelism: 4,
        }
    ));
}

#[tokio::test]
async fn prelogin_argon2id_missing_memory_errors() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "kdf": 1,
            "kdfIterations": 3
        })))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "dev-uuid".into()).unwrap();
    let pl = client.prelogin("me@example.com").await.unwrap();
    let err = pl.to_kdf_params().unwrap_err();
    assert!(matches!(err, ApiError::BadResponseContent(_)));
}

#[tokio::test]
async fn prelogin_server_5xx_returns_http_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(503).set_body_string("nope"))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "dev-uuid".into()).unwrap();
    let err = client.prelogin("me@x").await.unwrap_err();
    match err {
        ApiError::Http { status, .. } => assert_eq!(status, 503),
        other => panic!("expected Http, got {other:?}"),
    }
}
