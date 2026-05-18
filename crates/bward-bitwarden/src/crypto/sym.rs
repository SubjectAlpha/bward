//! AES-256-CBC + HMAC-SHA256 decryption.
//!
//! Bitwarden's "type 2" EncString:
//!   - iv: 16 bytes
//!   - ct: AES-256-CBC ciphertext (PKCS7 padding)
//!   - mac: HMAC-SHA256(mac_key, iv || ct), 32 bytes
//! "type 1" is identical except enc_key is 16 bytes (AES-128). We only support
//! type 2 in Bitwarden's modern protocol; type 1 routes to type-2 code with a
//! 32-byte key.

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::crypto::error::CryptoError;
use crate::crypto::keys::{EncKey, MacKey};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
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
        return Err(CryptoError::InvalidKeyLength { expected: 16, got: iv.len() });
    }
    if mac.len() != 32 {
        return Err(CryptoError::InvalidKeyLength { expected: 32, got: mac.len() });
    }

    // 1. HMAC-SHA256 verify: compute over iv || ct, constant-time compare.
    let mut hmac = HmacSha256::new_from_slice(mac_key.as_bytes())
        .map_err(|e| CryptoError::Kdf(format!("hmac key: {e}")))?;
    hmac.update(iv);
    hmac.update(ct);
    hmac.verify_slice(mac).map_err(|_| CryptoError::Mac)?;

    // 2. AES-256-CBC decrypt with PKCS7 unpad.
    let cipher = Aes256CbcDec::new_from_slices(enc_key.as_bytes(), iv)
        .map_err(|_| CryptoError::Decrypt)?;
    cipher
        .decrypt_padded_vec::<Pkcs7>(ct)
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

    /// Build a valid (ct, mac) pair for the given keys + plaintext.
    fn encrypt(enc_key: &EncKey, mac_key: &MacKey, iv: [u8; 16], pt: &[u8])
        -> (Vec<u8>, Vec<u8>)
    {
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
        let (ct, tag) = encrypt(&enc, &mac, iv, pt);
        let out = aes_cbc_hmac_decrypt(&enc, &mac, &iv, &ct, &tag).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn wrong_mac_returns_mac_error() {
        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac = MacKey::from_bytes([0x22u8; 32]);
        let iv = [0x33u8; 16];
        let pt = b"hello bward";
        let (ct, mut tag) = encrypt(&enc, &mac, iv, pt);
        tag[0] ^= 1;
        let err = aes_cbc_hmac_decrypt(&enc, &mac, &iv, &ct, &tag).unwrap_err();
        assert!(matches!(err, CryptoError::Mac));
    }

    #[test]
    fn wrong_iv_length_errors_before_crypto() {
        let enc = EncKey::from_bytes([0; 32]);
        let mac = MacKey::from_bytes([0; 32]);
        let err = aes_cbc_hmac_decrypt(&enc, &mac, &[0u8; 8], &[], &[0u8; 32]).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidKeyLength { expected: 16, got: 8 }));
    }

    #[test]
    fn tampered_ciphertext_fails_mac() {
        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac = MacKey::from_bytes([0x22u8; 32]);
        let iv = [0x33u8; 16];
        let pt = b"hello bward12345";  // exactly 16 bytes
        let (mut ct, tag) = encrypt(&enc, &mac, iv, pt);
        ct[0] ^= 1;
        let err = aes_cbc_hmac_decrypt(&enc, &mac, &iv, &ct, &tag).unwrap_err();
        assert!(matches!(err, CryptoError::Mac));
    }
}
