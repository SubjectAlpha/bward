//! Reference test vectors for the underlying primitives.
//!
//! Sources:
//!   - PBKDF2-HMAC-SHA256: well-known short-iteration vectors.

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
