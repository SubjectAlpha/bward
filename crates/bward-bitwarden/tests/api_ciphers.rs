//! wiremock tests for cipher mutation endpoints.

use bward_bitwarden::api::types::{CipherRequest, LoginRequest, LoginUriRequest};
use bward_bitwarden::api::{ApiClient, ApiError};
use serde_json::json;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn login_request() -> CipherRequest {
    CipherRequest {
        kind: 1,
        name: "2.encname".into(),
        notes: None,
        folder_id: None,
        organization_id: None,
        favorite: false,
        login: Some(LoginRequest {
            username: Some("2.encuser".into()),
            password: Some("2.encpass".into()),
            totp: None,
            uris: vec![LoginUriRequest {
                uri: Some("2.encuri".into()),
                match_kind: None,
            }],
        }),
        secure_note: None,
        card: None,
        identity: None,
        fields: vec![],
    }
}

fn cipher_response_json() -> serde_json::Value {
    json!({
        "id": "new-cipher-id",
        "type": 1,
        "name": "2.encname",
        "login": { "username": "2.encuser", "password": "2.encpass", "uris": [] },
        "revisionDate": "2026-05-19T00:00:00Z",
        "creationDate": "2026-05-19T00:00:00Z"
    })
}

#[tokio::test]
async fn create_cipher_success() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let cipher = client
        .create_cipher("at-1", &login_request())
        .await
        .unwrap();
    assert_eq!(cipher.id, "new-cipher-id");
    assert_eq!(cipher.name, "2.encname");
}

#[tokio::test]
async fn create_cipher_serializes_login_request_camelcase() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(body_partial_json(json!({
            "type": 1,
            "name": "2.encname",
            "login": { "username": "2.encuser", "password": "2.encpass" }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let cipher = client
        .create_cipher("at-1", &login_request())
        .await
        .unwrap();
    assert_eq!(cipher.id, "new-cipher-id");
}

#[tokio::test]
async fn update_cipher_success() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/existing-id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let cipher = client
        .update_cipher("at-1", "existing-id", &login_request())
        .await
        .unwrap();
    assert_eq!(cipher.id, "new-cipher-id");
}

#[tokio::test]
async fn soft_delete_cipher_success() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c1/delete"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    client.soft_delete_cipher("at-1", "c1").await.unwrap();
}

#[tokio::test]
async fn restore_cipher_success() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c1/restore"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    client.restore_cipher("at-1", "c1").await.unwrap();
}

#[tokio::test]
async fn delete_cipher_success() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/ciphers/c1"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    client.delete_cipher("at-1", "c1").await.unwrap();
}

#[tokio::test]
async fn mutation_401_returns_unauthorized() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/ciphers/c1"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client.delete_cipher("expired", "c1").await.unwrap_err();
    assert!(matches!(err, ApiError::Unauthorized));
}

#[tokio::test]
async fn create_cipher_400_returns_http_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(400).set_body_string("validation failed"))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client
        .create_cipher("at-1", &login_request())
        .await
        .unwrap_err();
    match err {
        ApiError::Http { status, .. } => assert_eq!(status, 400),
        other => panic!("expected Http, got {other:?}"),
    }
}
