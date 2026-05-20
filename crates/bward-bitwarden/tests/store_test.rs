//! Roundtrip tests for store::vault + store::session against tempfiles.

use bward_bitwarden::api::types::SyncResponse;
use bward_bitwarden::crypto::KdfParams;
use bward_bitwarden::store::{SessionData, load_session, load_vault, save_session, save_vault};
use tempfile::TempDir;

fn minimal_sync_response() -> SyncResponse {
    let body = include_str!("fixtures/sync_response.json");
    serde_json::from_str(body).expect("fixture is valid JSON")
}

fn fixture_session() -> SessionData {
    SessionData {
        refresh_token: "refresh-xyz".into(),
        trust_device_token: Some("trust-abc".into()),
        device_identifier: "dev-uuid".into(),
        email: "me@example.com".into(),
        server_url: "https://vault.bitwarden.com".into(),
        kdf: KdfParams::Pbkdf2 { iterations: 600000 },
    }
}

#[test]
fn vault_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("vault.enc");
    let vault = minimal_sync_response();
    save_vault(&path, "hunter2", &vault).unwrap();
    let back = load_vault(&path, "hunter2").unwrap();
    assert_eq!(back.ciphers.len(), vault.ciphers.len());
    assert_eq!(back.profile.email, vault.profile.email);
}

#[test]
fn session_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("session.enc");
    let session = fixture_session();
    save_session(&path, "hunter2", &session).unwrap();
    let back = load_session(&path, "hunter2").unwrap();
    assert_eq!(back, session);
}

#[test]
fn vault_wrong_password_fails() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("vault.enc");
    save_vault(&path, "right", &minimal_sync_response()).unwrap();
    assert!(load_vault(&path, "wrong").is_err());
}

#[test]
fn session_wrong_password_fails() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("session.enc");
    save_session(&path, "right", &fixture_session()).unwrap();
    assert!(load_session(&path, "wrong").is_err());
}

#[test]
fn vault_and_session_have_different_salts_with_same_password() {
    let tmp = TempDir::new().unwrap();
    let vault_path = tmp.path().join("vault.enc");
    let session_path = tmp.path().join("session.enc");
    save_vault(&vault_path, "hunter2", &minimal_sync_response()).unwrap();
    save_session(&session_path, "hunter2", &fixture_session()).unwrap();
    let vault_bytes = std::fs::read(&vault_path).unwrap();
    let session_bytes = std::fs::read(&session_path).unwrap();
    assert_ne!(
        &vault_bytes[..16],
        &session_bytes[..16],
        "salts must differ"
    );
}
