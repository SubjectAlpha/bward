//! wiremock tests for the sync endpoint + canned fixture decode test.

use bward_bitwarden::api::types::{CipherType, SyncResponse};
use bward_bitwarden::api::{ApiClient, ApiError};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture() -> serde_json::Value {
    let body = include_str!("fixtures/sync_response.json");
    serde_json::from_str(body).expect("fixture is valid JSON")
}

#[tokio::test]
async fn sync_success_returns_typed_response() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer at-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture()))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let r = client.sync("at-1").await.unwrap();

    assert_eq!(r.profile.email, "me@example.com");
    assert_eq!(r.profile.organizations.len(), 1);
    assert_eq!(r.profile.organizations[0].id, "org-1");
    assert_eq!(r.folders.len(), 1);
    assert_eq!(r.collections.len(), 1);
    assert_eq!(r.ciphers.len(), 4);
    assert_eq!(r.sends.len(), 1);

    let login = r
        .ciphers
        .iter()
        .find(|c| c.kind == CipherType::Login)
        .unwrap();
    assert_eq!(
        login.login.as_ref().unwrap().password.as_deref(),
        Some("2.encpw")
    );
    let note = r
        .ciphers
        .iter()
        .find(|c| c.kind == CipherType::SecureNote)
        .unwrap();
    assert!(note.secure_note.is_some());
    let card = r
        .ciphers
        .iter()
        .find(|c| c.kind == CipherType::Card)
        .unwrap();
    assert_eq!(
        card.card.as_ref().unwrap().number.as_deref(),
        Some("2.encnum")
    );
    let id = r
        .ciphers
        .iter()
        .find(|c| c.kind == CipherType::Identity)
        .unwrap();
    assert_eq!(
        id.identity.as_ref().unwrap().first_name.as_deref(),
        Some("2.encfirst")
    );
}

#[tokio::test]
async fn sync_401_returns_unauthorized() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client.sync("expired").await.unwrap_err();
    assert!(matches!(err, ApiError::Unauthorized));
}

#[tokio::test]
async fn sync_malformed_json_returns_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not json {{"))
        .mount(&server)
        .await;

    let client = ApiClient::new(&server.uri(), "uuid".into()).unwrap();
    let err = client.sync("at-1").await.unwrap_err();
    // reqwest's `.json()` failure surfaces as a Network/Decode error; we
    // accept any error variant as long as we don't panic.
    let _ = err;
}

#[test]
fn fixture_round_trips_through_sync_response() {
    let body = include_str!("fixtures/sync_response.json");
    let r: SyncResponse = serde_json::from_str(body).unwrap();
    assert_eq!(r.ciphers.len(), 4);
}
