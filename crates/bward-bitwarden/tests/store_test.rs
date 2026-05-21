//! Roundtrip tests for the combined account store against tempfiles.

use bward_bitwarden::api::types::SyncResponse;
use bward_bitwarden::crypto::KdfParams;
use bward_bitwarden::store::{SessionData, load_account, save_account};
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
fn account_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("account.enc");
    let session = fixture_session();
    let vault = minimal_sync_response();
    save_account(&path, "hunter2", &session, &vault).unwrap();

    let back = load_account(&path, "hunter2").unwrap();
    assert_eq!(back.session, session);
    assert_eq!(back.vault.ciphers.len(), vault.ciphers.len());
    assert_eq!(back.vault.profile.email, vault.profile.email);
}

#[test]
fn account_wrong_password_fails() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("account.enc");
    save_account(&path, "right", &fixture_session(), &minimal_sync_response()).unwrap();
    assert!(load_account(&path, "wrong").is_err());
}

#[test]
fn account_is_a_single_file() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("account.enc");
    save_account(
        &path,
        "hunter2",
        &fixture_session(),
        &minimal_sync_response(),
    )
    .unwrap();
    assert!(path.exists());
    // No separate vault/session files alongside it.
    assert!(!tmp.path().join("vault.enc").exists());
    assert!(!tmp.path().join("session.enc").exists());
}
