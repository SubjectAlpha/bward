//! Reference test vectors for the underlying primitives.
//!
//! Sources:
//!   - PBKDF2-HMAC-SHA256: well-known short-iteration vectors.

use bward_bitwarden::api::PreloginResponse;
use bward_bitwarden::crypto::{
    KdfParams, MasterKey, derive_master_key, master_password_hash, stretch_master_key,
};

#[test]
fn pbkdf2_hmac_sha256_short_iterations_matches_known_vector() {
    // PBKDF2-HMAC-SHA256("password", "salt", 1, 32) =
    // 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
    let mk = derive_master_key("password", "salt", &KdfParams::Pbkdf2 { iterations: 1 }).unwrap();
    let want =
        hex::decode("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b").unwrap();
    assert_eq!(mk.as_bytes()[..], want[..]);
}

#[test]
fn pbkdf2_hmac_sha256_two_iterations_matches_known_vector() {
    let mk = derive_master_key("password", "salt", &KdfParams::Pbkdf2 { iterations: 2 }).unwrap();
    let want =
        hex::decode("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43").unwrap();
    assert_eq!(mk.as_bytes()[..], want[..]);
}

#[test]
fn pbkdf2_hmac_sha256_4096_iterations_matches_known_vector() {
    let mk =
        derive_master_key("password", "salt", &KdfParams::Pbkdf2 { iterations: 4096 }).unwrap();
    let want =
        hex::decode("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a").unwrap();
    assert_eq!(mk.as_bytes()[..], want[..]);
}

#[test]
fn hkdf_stretch_is_deterministic_with_zero_master_key() {
    let mk = MasterKey::from_bytes([0u8; 32]);
    let a = stretch_master_key(&mk);
    let b = stretch_master_key(&mk);
    assert_eq!(a.enc.as_bytes(), b.enc.as_bytes());
    assert_eq!(a.mac.as_bytes(), b.mac.as_bytes());
    assert_ne!(a.enc.as_bytes(), a.mac.as_bytes());
}

#[test]
fn master_password_hash_returns_32_bytes() {
    let mk = MasterKey::from_bytes([0x42u8; 32]);
    let h = master_password_hash(&mk, "hunter2", 1);
    assert_eq!(h.len(), 32);
}

/// Bitwarden's official PBKDF2 master-password-hash vector
/// (sdk-internal crates/bitwarden-crypto, `master_key.rs::test_password_hash_pbkdf2`):
///   password = "asdfasdf", email = "test@bitwarden.com", PBKDF2 100_000,
///   ServerAuthorization purpose (1 iteration) =>
///   base64 "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=".
/// This is the only end-to-end check that our crypto matches what the Bitwarden
/// server expects — primitive NIST vectors don't catch a wrong salt/composition.
/// base64 "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=" decoded to hex.
const BW_PBKDF2_HASH_HEX: &str = "c26c9a751332059387ecffdafee71309b4a084a81dcc3a4fa949eefc3015b52c";

fn hash_hex(mk: &MasterKey) -> String {
    hex::encode(master_password_hash(mk, "asdfasdf", 1))
}

#[test]
fn bitwarden_official_pbkdf2_master_password_hash() {
    let kdf = KdfParams::Pbkdf2 {
        iterations: 100_000,
    };
    let mk = derive_master_key("asdfasdf", "test@bitwarden.com", &kdf).unwrap();
    assert_eq!(hash_hex(&mk), BW_PBKDF2_HASH_HEX);
}

/// Bitwarden trims and lowercases the email before using it as the KDF salt:
/// the official vector asserts `"TEST@bitwarden.com"` and `" test@bitwarden.com"`
/// (leading space) produce the identical hash. Logging in with surrounding
/// whitespace or different case must derive the same key, or the server rejects
/// the password as invalid.
#[test]
fn email_salt_is_trimmed_and_lowercased() {
    let kdf = KdfParams::Pbkdf2 {
        iterations: 100_000,
    };
    for email in [
        "TEST@bitwarden.com",
        " test@bitwarden.com",
        "  Test@Bitwarden.com \n",
    ] {
        let mk = derive_master_key("asdfasdf", email, &kdf).unwrap();
        assert_eq!(hash_hex(&mk), BW_PBKDF2_HASH_HEX, "email {email:?}");
    }
}

/// Bitwarden's official Argon2id master-password-hash vector
/// (sdk-internal crates/bitwarden-crypto, `master_key.rs::test_password_hash_argon2id`):
///   password = "asdfasdf", salt = "test_salt", iterations = 4,
///   memory = 32 MiB, parallelism = 2, ServerAuthorization (1 iteration) =>
///   base64 "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=".
const BW_ARGON2ID_HASH_HEX: &str =
    "3d1e948d89a39a9a5361c7724e235b0213c9b9040e9b29ca6dd125d68ca2fe24";

#[test]
fn bitwarden_official_argon2id_master_password_hash() {
    // argon2's Params takes memory in KiB; Bitwarden's 32 means 32 MiB.
    let kdf = KdfParams::Argon2id {
        iterations: 4,
        memory_kib: 32 * 1024,
        parallelism: 2,
    };
    let mk = derive_master_key("asdfasdf", "test_salt", &kdf).unwrap();
    assert_eq!(hash_hex(&mk), BW_ARGON2ID_HASH_HEX);
}

/// End-to-end through the prelogin mapping: Bitwarden's `kdfMemory` field is in
/// MiB, but argon2 wants KiB. `to_kdf_params` must convert (×1024) or every
/// Argon2id account derives a wrong key and the server rejects the (correct)
/// password as invalid.
#[test]
fn prelogin_argon2id_memory_field_is_mib() {
    let pl = PreloginResponse {
        kdf: 1,
        kdf_iterations: 4,
        kdf_memory: Some(32),
        kdf_parallelism: Some(2),
    };
    let kdf = pl.to_kdf_params().unwrap();
    let mk = derive_master_key("asdfasdf", "test_salt", &kdf).unwrap();
    assert_eq!(hash_hex(&mk), BW_ARGON2ID_HASH_HEX);
}
