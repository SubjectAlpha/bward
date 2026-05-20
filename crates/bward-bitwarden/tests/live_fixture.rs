//! Integration test against a real Bitwarden vault snapshot.
//!
//! Gated behind a `#[ignore]` attribute — runs only when:
//!   1. A contributor has captured `tests/fixtures/bitwarden.json` (gitignored), and
//!   2. They invoke `cargo test -p bward-bitwarden -- --include-ignored`.
//!
//! See `tests/fixtures/README.md` for the capture procedure.

use bward_bitwarden::crypto::{EncString, KdfParams, derive_master_key, stretch_master_key};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct Fixture {
    email: String,
    master_password: String,
    kdf: FixtureKdf,
    items: Vec<FixtureItem>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum FixtureKdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_kib: u32,
        parallelism: u32,
    },
}

#[derive(Debug, Deserialize)]
struct FixtureItem {
    ciphertext: String,
    expected_plain: String,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("bitwarden.json")
}

#[test]
#[ignore]
fn decrypt_real_vault() {
    let path = fixture_path();
    if !path.exists() {
        panic!("fixtures/bitwarden.json missing — see tests/fixtures/README.md");
    }
    let body = std::fs::read_to_string(&path).unwrap();
    let fx: Fixture = serde_json::from_str(&body).unwrap();

    let kdf = match fx.kdf {
        FixtureKdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
        FixtureKdf::Argon2id {
            iterations,
            memory_kib,
            parallelism,
        } => KdfParams::Argon2id {
            iterations,
            memory_kib,
            parallelism,
        },
    };

    let mk = derive_master_key(&fx.master_password, &fx.email, &kdf).unwrap();
    let stretched = stretch_master_key(&mk);

    for (i, item) in fx.items.iter().enumerate() {
        let parsed =
            EncString::parse(&item.ciphertext).unwrap_or_else(|e| panic!("item {i} parse: {e}"));
        let bytes = parsed
            .decrypt_symmetric(&stretched)
            .unwrap_or_else(|e| panic!("item {i} decrypt: {e}"));
        let got = String::from_utf8(bytes).unwrap_or_else(|_| panic!("item {i} not utf-8"));
        assert_eq!(got, item.expected_plain, "item {i} decrypt mismatch");
    }
}
