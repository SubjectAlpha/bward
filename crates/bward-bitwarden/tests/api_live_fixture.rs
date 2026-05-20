//! End-to-end integration test against a real Bitwarden server.
//!
//! Gated behind `#[ignore]` — runs only when:
//!   1. A contributor has captured `tests/fixtures/api-live.json` (gitignored), and
//!   2. They invoke `cargo test -p bward-bitwarden -- --include-ignored`.
//!
//! Schema (capture instructions in tests/fixtures/README.md):
//!
//! {
//!   "server_url": "https://vault.bitwarden.com",
//!   "email": "me@example.com",
//!   "master_password": "real-password (sensitive)",
//!   "totp_secret": "JBSWY3DPEHPK3PXP",      // optional; for autopilot through MFA
//!   "expected_cipher_name_decrypts_to": "Google"
//! }
//!
//! The test prelogins, derives the master key with B2 crypto, logs in (handling
//! TOTP MFA if required and totp_secret is present), syncs, and asserts that
//! decrypting at least one cipher.name matches the expected plaintext.

use bward_bitwarden::api::{
    ApiClient, LoginOutcome, MfaProvider, MfaRequest, PasswordLoginRequest,
};
use bward_bitwarden::crypto::{
    EncString, derive_master_key, master_password_hash, stretch_master_key,
};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct LiveFixture {
    server_url: String,
    email: String,
    master_password: String,
    #[serde(default)]
    totp_secret: Option<String>,
    expected_cipher_name_decrypts_to: String,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("api-live.json")
}

#[tokio::test]
#[ignore]
async fn live_login_sync_decrypt_one_item() {
    let path = fixture_path();
    if !path.exists() {
        panic!("fixtures/api-live.json missing — see tests/fixtures/README.md");
    }
    let body = std::fs::read_to_string(&path).unwrap();
    let fx: LiveFixture = serde_json::from_str(&body).unwrap();

    let client = ApiClient::new(&fx.server_url, uuid::Uuid::new_v4().to_string()).unwrap();

    // 1. Prelogin → KDF params.
    let prelogin = client.prelogin(&fx.email).await.expect("prelogin failed");
    let kdf = prelogin.to_kdf_params().expect("kdf params");

    // 2. Derive master key + master_password_hash.
    let mk = derive_master_key(&fx.master_password, &fx.email, &kdf).expect("derive master key");
    let pw_hash = master_password_hash(&mk, &fx.master_password, 1).to_vec();

    // 3. Login.
    let req = PasswordLoginRequest {
        email: fx.email.clone(),
        master_password_hash: pw_hash.clone(),
        kdf: kdf.clone(),
        trust_device: false,
    };
    let tokens = match client.login_password(req).await.expect("login_password") {
        LoginOutcome::Tokens(t) => t,
        LoginOutcome::MfaRequired { providers, .. } => {
            let totp_secret = fx
                .totp_secret
                .as_deref()
                .expect("MFA required but no totp_secret in fixture");
            if !providers.contains(&MfaProvider::Authenticator) {
                panic!("server demanded MFA but Authenticator (TOTP) is not offered");
            }
            let code = totp_now(totp_secret).expect("totp generation");
            client
                .submit_mfa(MfaRequest {
                    email: fx.email.clone(),
                    master_password_hash: pw_hash,
                    kdf,
                    code,
                    provider: MfaProvider::Authenticator,
                    trust_device: false,
                })
                .await
                .expect("submit_mfa")
        }
    };

    // 4. Sync.
    let sync = client.sync(&tokens.access_token).await.expect("sync");

    // 5. Stretch master key + try to decrypt cipher names until one matches.
    let stretched = stretch_master_key(&mk);
    let mut found = false;
    for cipher in &sync.ciphers {
        let parsed = match EncString::parse(&cipher.name) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let bytes = match parsed.decrypt_symmetric(&stretched) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let name = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if name == fx.expected_cipher_name_decrypts_to {
            found = true;
            break;
        }
    }
    assert!(
        found,
        "no cipher decrypted to '{}'",
        fx.expected_cipher_name_decrypts_to
    );
}

/// Minimal TOTP-RFC6238 generator using HMAC-SHA1 over the current 30s window.
///
/// Implemented inline without pulling in additional crates — the sha1 crate
/// (v0.10) uses digest 0.10 while hmac 0.13 requires digest 0.11, so we
/// compute HMAC-SHA1 directly using the sha1::Sha1 digest API.
fn totp_now(secret_base32: &str) -> Result<String, String> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let key = base32_decode(secret_base32).ok_or_else(|| "bad base32".to_string())?;
    let counter = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30;
    let counter_be = counter.to_be_bytes();

    let tag = hmac_sha1_raw(&key, &counter_be);
    let offset = (tag[19] & 0x0f) as usize;
    let truncated = ((u32::from(tag[offset] & 0x7f)) << 24)
        | (u32::from(tag[offset + 1]) << 16)
        | (u32::from(tag[offset + 2]) << 8)
        | u32::from(tag[offset + 3]);
    Ok(format!("{:06}", truncated % 1_000_000))
}

/// Pure-Rust HMAC-SHA1 using the sha1 crate directly (avoids the digest
/// version incompatibility between sha1 0.10 / digest 0.10 and hmac 0.13 /
/// digest 0.11).
fn hmac_sha1_raw(key: &[u8], msg: &[u8]) -> [u8; 20] {
    use sha1::{Digest, Sha1};

    const BLOCK: usize = 64;

    // Shorten key if needed.
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = Sha1::digest(key);
        k[..20].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let inner = Sha1::new().chain_update(&ipad).chain_update(msg).finalize();
    let outer = Sha1::new()
        .chain_update(&opad)
        .chain_update(&inner)
        .finalize();
    outer.into()
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in s
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| *c != '=' && *c != ' ')
    {
        let i = ALPHABET.iter().position(|&a| a as char == c)? as u32;
        buf = (buf << 5) | i;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}
