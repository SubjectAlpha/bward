//! AES-256-CBC + HMAC-SHA256 decryption.
//!
//! Bitwarden's "type 2" EncString:
//!
//!   - iv: 16 bytes
//!   - ct: AES-256-CBC ciphertext (PKCS7 padding)
//!   - mac: HMAC-SHA256(mac_key, iv || ct), 32 bytes
//!
//! "type 1" is rejected via UnsupportedType(1); only type 2 is supported.

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::crypto::error::CryptoError;
use crate::crypto::keys::{EncKey, MacKey};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Verify HMAC then AES-CBC decrypt. Returns the plaintext bytes (PKCS7-unpadded).
pub fn aes_cbc_hmac_decrypt(
    enc_key: &EncKey,
    mac_key: &MacKey,
    iv: &[u8],
    ct: &[u8],
    mac: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if iv.len() != 16 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 16,
            got: iv.len(),
        });
    }
    if mac.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            got: mac.len(),
        });
    }

    // 1. HMAC-SHA256 verify: compute over iv || ct, constant-time compare.
    let mut hmac = HmacSha256::new_from_slice(mac_key.as_bytes())
        .map_err(|e| CryptoError::Kdf(format!("hmac key: {e}")))?;
    hmac.update(iv);
    hmac.update(ct);
    hmac.verify_slice(mac).map_err(|_| CryptoError::Mac)?;

    // 2. AES-256-CBC decrypt with PKCS7 unpad.
    let cipher =
        Aes256CbcDec::new_from_slices(enc_key.as_bytes(), iv).map_err(|_| CryptoError::Decrypt)?;
    cipher
        .decrypt_padded_vec::<Pkcs7>(ct)
        .map_err(|_| CryptoError::Decrypt)
}

/// Output of `aes_cbc_hmac_encrypt`: ciphertext, MAC tag, and the random IV used.
#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub ciphertext: Vec<u8>,
    pub mac: Vec<u8>,
    pub iv: [u8; 16],
}

/// Encrypt-then-MAC: AES-256-CBC with fresh random IV, HMAC over `iv || ct`.
pub fn aes_cbc_hmac_encrypt(
    enc_key: &EncKey,
    mac_key: &MacKey,
    plaintext: &[u8],
) -> Result<EncryptedBlob, CryptoError> {
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let cipher = Aes256CbcEnc::new_from_slices(enc_key.as_bytes(), &iv)
        .map_err(|e| CryptoError::Kdf(format!("aes init: {e}")))?;
    let ct = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);

    let mut hmac = <HmacSha256 as hmac::KeyInit>::new_from_slice(mac_key.as_bytes())
        .map_err(|e| CryptoError::Kdf(format!("hmac key: {e}")))?;
    hmac.update(&iv);
    hmac.update(&ct);
    let tag = hmac.finalize().into_bytes().to_vec();

    Ok(EncryptedBlob {
        ciphertext: ct,
        mac: tag,
        iv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Aes256CbcEnc is now defined at module level; no re-import needed.

    /// Build a valid (ct, mac) pair for the given keys + plaintext.
    fn encrypt_helper(
        enc_key: &EncKey,
        mac_key: &MacKey,
        iv: [u8; 16],
        pt: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let cipher = Aes256CbcEnc::new_from_slices(enc_key.as_bytes(), &iv).unwrap();
        let ct = cipher.encrypt_padded_vec::<Pkcs7>(pt);
        let mut hmac = HmacSha256::new_from_slice(mac_key.as_bytes()).unwrap();
        hmac.update(&iv);
        hmac.update(&ct);
        let mac = hmac.finalize().into_bytes().to_vec();
        (ct, mac)
    }

    #[test]
    fn roundtrip_known_plaintext() {
        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac = MacKey::from_bytes([0x22u8; 32]);
        let iv = [0x33u8; 16];
        let pt = b"hello bward";
        let (ct, tag) = encrypt_helper(&enc, &mac, iv, pt);
        let out = aes_cbc_hmac_decrypt(&enc, &mac, &iv, &ct, &tag).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn wrong_mac_returns_mac_error() {
        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac = MacKey::from_bytes([0x22u8; 32]);
        let iv = [0x33u8; 16];
        let pt = b"hello bward";
        let (ct, mut tag) = encrypt_helper(&enc, &mac, iv, pt);
        tag[0] ^= 1;
        let err = aes_cbc_hmac_decrypt(&enc, &mac, &iv, &ct, &tag).unwrap_err();
        assert!(matches!(err, CryptoError::Mac));
    }

    #[test]
    fn wrong_iv_length_errors_before_crypto() {
        let enc = EncKey::from_bytes([0; 32]);
        let mac = MacKey::from_bytes([0; 32]);
        let err = aes_cbc_hmac_decrypt(&enc, &mac, &[0u8; 8], &[], &[0u8; 32]).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::InvalidKeyLength {
                expected: 16,
                got: 8
            }
        ));
    }

    #[test]
    fn tampered_ciphertext_fails_mac() {
        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac = MacKey::from_bytes([0x22u8; 32]);
        let iv = [0x33u8; 16];
        let pt = b"hello bward12345"; // exactly 16 bytes
        let (mut ct, tag) = encrypt_helper(&enc, &mac, iv, pt);
        ct[0] ^= 1;
        let err = aes_cbc_hmac_decrypt(&enc, &mac, &iv, &ct, &tag).unwrap_err();
        assert!(matches!(err, CryptoError::Mac));
    }

    #[test]
    fn aes_256_cbc_first_block_matches_nist_sp_800_38a_f2_6_decrypt() {
        // NIST SP 800-38A appendix F.2.6 (CBC-AES256.Decrypt) — block 1 only.
        // Key: 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4
        // IV:  000102030405060708090a0b0c0d0e0f
        // Plaintext block: 6bc1bee22e409f96e93d7e117393172a
        // Ciphertext block: f58c4c04d6e5f1ba779eabfb5f7bfbd6
        use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::NoPadding};

        type Aes256CbcDecNoPad = cbc::Decryptor<Aes256>;

        let key_hex = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
        let iv_hex = "000102030405060708090a0b0c0d0e0f";
        let ct_hex = "f58c4c04d6e5f1ba779eabfb5f7bfbd6";
        let pt_hex = "6bc1bee22e409f96e93d7e117393172a";

        let key = hex::decode(key_hex).unwrap();
        let iv = hex::decode(iv_hex).unwrap();
        let ct = hex::decode(ct_hex).unwrap();
        let want_pt = hex::decode(pt_hex).unwrap();

        let cipher = Aes256CbcDecNoPad::new_from_slices(&key, &iv).unwrap();
        let mut buf = ct.clone();
        let got = cipher.decrypt_padded::<NoPadding>(&mut buf).unwrap();
        assert_eq!(got, &want_pt[..]);
    }

    #[test]
    fn hmac_sha256_rfc4231_test_case_1() {
        // RFC 4231 §4.2 test case 1.
        // key = 0x0b * 20, data = "Hi There"
        // expected: b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let want = hex::decode("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
            .unwrap();

        let mut h = HmacSha256::new_from_slice(&key).unwrap();
        h.update(data);
        let tag = h.finalize().into_bytes();
        assert_eq!(tag.as_slice(), &want[..]);
    }

    #[test]
    fn encrypt_then_decrypt_roundtrip() {
        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac = MacKey::from_bytes([0x22u8; 32]);
        let plaintext = b"hello bward \xe2\x80\x94 round trip test";
        let blob = aes_cbc_hmac_encrypt(&enc, &mac, plaintext).unwrap();
        let recovered =
            aes_cbc_hmac_decrypt(&enc, &mac, &blob.iv, &blob.ciphertext, &blob.mac).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn encrypt_uses_fresh_iv_each_call() {
        let enc = EncKey::from_bytes([0u8; 32]);
        let mac = MacKey::from_bytes([0u8; 32]);
        let pt = b"same plaintext";
        let blob1 = aes_cbc_hmac_encrypt(&enc, &mac, pt).unwrap();
        let blob2 = aes_cbc_hmac_encrypt(&enc, &mac, pt).unwrap();
        assert_ne!(blob1.iv, blob2.iv);
    }

    #[test]
    fn nist_sp_800_38a_f2_5_encrypt_first_block() {
        // Inverse of the existing decrypt vector.
        // Key: 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4
        // IV:  000102030405060708090a0b0c0d0e0f
        // PT block: 6bc1bee22e409f96e93d7e117393172a
        // CT block: f58c4c04d6e5f1ba779eabfb5f7bfbd6
        use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};

        type Aes256CbcEncNoPad = cbc::Encryptor<Aes256>;

        let key_hex = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
        let iv_hex = "000102030405060708090a0b0c0d0e0f";
        let pt_hex = "6bc1bee22e409f96e93d7e117393172a";
        let want_ct_hex = "f58c4c04d6e5f1ba779eabfb5f7bfbd6";

        let key = hex::decode(key_hex).unwrap();
        let iv = hex::decode(iv_hex).unwrap();
        let pt = hex::decode(pt_hex).unwrap();
        let want = hex::decode(want_ct_hex).unwrap();

        let cipher = Aes256CbcEncNoPad::new_from_slices(&key, &iv).unwrap();
        let mut buf = pt.clone();
        let ct = cipher
            .encrypt_padded::<NoPadding>(&mut buf, pt.len())
            .unwrap();
        assert_eq!(ct, &want[..]);
    }
}
