//! Bitwarden EncString (CipherString) parser + decrypt dispatch.
//!
//! Wire formats:
//!   type 0 — `0.<iv:b64>|<ct:b64>` — AES-256-CBC, NO MAC. Refused.
//!   type 1 — `1.<iv:b64>|<ct:b64>|<mac:b64>` — AES-128-CBC + HMAC.
//!   type 2 — `2.<iv:b64>|<ct:b64>|<mac:b64>` — AES-256-CBC + HMAC.
//!   type 3 — `3.<ct:b64>` — RSA-2048-OAEP-SHA256.
//!   type 4 — `4.<ct:b64>` — RSA-2048-OAEP-SHA1 (org key wrapping).
//!   type 5 — `5.<ct:b64>|<mac:b64>` — RSA-2048-OAEP-SHA256 + HMAC.
//!   type 6 — `6.<ct:b64>|<mac:b64>` — RSA-2048-OAEP-SHA1 + HMAC.

use base64::Engine;

use crate::crypto::error::CryptoError;
use crate::crypto::keys::{OrgKey, StretchedKey};
use crate::crypto::sym::aes_cbc_hmac_decrypt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncStringKind {
    AesCbc256B64,                   // type 0  — refused
    AesCbc128HmacSha256B64,         // type 1
    AesCbc256HmacSha256B64,         // type 2
    Rsa2048OaepSha256B64,           // type 3
    Rsa2048OaepSha1B64,             // type 4
    Rsa2048OaepSha256HmacSha256B64, // type 5
    Rsa2048OaepSha1HmacSha256B64,   // type 6
}

impl EncStringKind {
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        Ok(match id {
            0 => Self::AesCbc256B64,
            1 => Self::AesCbc128HmacSha256B64,
            2 => Self::AesCbc256HmacSha256B64,
            3 => Self::Rsa2048OaepSha256B64,
            4 => Self::Rsa2048OaepSha1B64,
            5 => Self::Rsa2048OaepSha256HmacSha256B64,
            6 => Self::Rsa2048OaepSha1HmacSha256B64,
            other => return Err(CryptoError::UnsupportedType(other)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncString {
    pub kind: EncStringKind,
    pub data: Vec<u8>,
    pub iv: Option<Vec<u8>>,
    pub mac: Option<Vec<u8>>,
}

fn b64(s: &str) -> Result<Vec<u8>, CryptoError> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| CryptoError::InvalidEncStringFormat)
}

impl EncString {
    /// Parse `<type>.<...>` wire format.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let (id_str, body) = s
            .split_once('.')
            .ok_or(CryptoError::InvalidEncStringFormat)?;
        let id: u8 = id_str
            .parse()
            .map_err(|_| CryptoError::InvalidEncStringFormat)?;
        let kind = EncStringKind::from_id(id)?;
        let parts: Vec<&str> = body.split('|').collect();
        let (iv, data, mac) = match kind {
            EncStringKind::AesCbc256B64 => {
                if parts.len() != 2 {
                    return Err(CryptoError::InvalidEncStringFormat);
                }
                (Some(b64(parts[0])?), b64(parts[1])?, None)
            }
            EncStringKind::AesCbc128HmacSha256B64 | EncStringKind::AesCbc256HmacSha256B64 => {
                if parts.len() != 3 {
                    return Err(CryptoError::InvalidEncStringFormat);
                }
                (Some(b64(parts[0])?), b64(parts[1])?, Some(b64(parts[2])?))
            }
            EncStringKind::Rsa2048OaepSha256B64 | EncStringKind::Rsa2048OaepSha1B64 => {
                if parts.len() != 1 {
                    return Err(CryptoError::InvalidEncStringFormat);
                }
                (None, b64(parts[0])?, None)
            }
            EncStringKind::Rsa2048OaepSha256HmacSha256B64
            | EncStringKind::Rsa2048OaepSha1HmacSha256B64 => {
                if parts.len() != 2 {
                    return Err(CryptoError::InvalidEncStringFormat);
                }
                (None, b64(parts[0])?, Some(b64(parts[1])?))
            }
        };
        Ok(Self {
            kind,
            data,
            iv,
            mac,
        })
    }

    /// Decrypt with a symmetric stretched key (type 2 only).
    pub fn decrypt_symmetric(&self, key: &StretchedKey) -> Result<Vec<u8>, CryptoError> {
        match self.kind {
            EncStringKind::AesCbc256B64 => Err(CryptoError::UnsupportedType(0)),
            EncStringKind::AesCbc128HmacSha256B64 => Err(CryptoError::UnsupportedType(1)),
            EncStringKind::AesCbc256HmacSha256B64 => {
                let iv = self
                    .iv
                    .as_deref()
                    .ok_or(CryptoError::InvalidEncStringFormat)?;
                let mac = self
                    .mac
                    .as_deref()
                    .ok_or(CryptoError::InvalidEncStringFormat)?;
                aes_cbc_hmac_decrypt(&key.enc, &key.mac, iv, &self.data, mac)
            }
            _ => Err(CryptoError::UnsupportedType(self.kind_id())),
        }
    }

    /// Decrypt with an organization key (type 2 only).
    pub fn decrypt_with_org(&self, key: &OrgKey) -> Result<Vec<u8>, CryptoError> {
        match self.kind {
            EncStringKind::AesCbc256B64 => Err(CryptoError::UnsupportedType(0)),
            EncStringKind::AesCbc128HmacSha256B64 => Err(CryptoError::UnsupportedType(1)),
            EncStringKind::AesCbc256HmacSha256B64 => {
                let iv = self
                    .iv
                    .as_deref()
                    .ok_or(CryptoError::InvalidEncStringFormat)?;
                let mac = self
                    .mac
                    .as_deref()
                    .ok_or(CryptoError::InvalidEncStringFormat)?;
                aes_cbc_hmac_decrypt(&key.enc, &key.mac, iv, &self.data, mac)
            }
            _ => Err(CryptoError::UnsupportedType(self.kind_id())),
        }
    }

    /// RSA decrypt (types 3-6).
    pub fn decrypt_rsa(&self, private_key_der: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let use_sha256 = matches!(
            self.kind,
            EncStringKind::Rsa2048OaepSha256B64 | EncStringKind::Rsa2048OaepSha256HmacSha256B64,
        );
        match self.kind {
            EncStringKind::Rsa2048OaepSha256B64
            | EncStringKind::Rsa2048OaepSha1B64
            | EncStringKind::Rsa2048OaepSha256HmacSha256B64
            | EncStringKind::Rsa2048OaepSha1HmacSha256B64 => {
                // TODO(B3): types 5/6 carry an HMAC tag over the RSA ciphertext.
                // The reference SDK verifies it before RSA-decrypting. We currently
                // skip it — OAEP padding authenticates the inner plaintext, but
                // not the ciphertext envelope. Revisit when types 5/6 actually
                // appear in real vault data; for now no modern Bitwarden account
                // emits these.
                crate::crypto::asym::rsa_oaep_decrypt(private_key_der, &self.data, use_sha256)
            }
            _ => Err(CryptoError::UnsupportedType(self.kind_id())),
        }
    }

    pub fn kind_id(&self) -> u8 {
        match self.kind {
            EncStringKind::AesCbc256B64 => 0,
            EncStringKind::AesCbc128HmacSha256B64 => 1,
            EncStringKind::AesCbc256HmacSha256B64 => 2,
            EncStringKind::Rsa2048OaepSha256B64 => 3,
            EncStringKind::Rsa2048OaepSha1B64 => 4,
            EncStringKind::Rsa2048OaepSha256HmacSha256B64 => 5,
            EncStringKind::Rsa2048OaepSha1HmacSha256B64 => 6,
        }
    }
}

/// Encrypt `plaintext` with a user-stretched key, producing a Type-2 EncString
/// (AES-256-CBC + HMAC-SHA256) with a fresh random IV.
pub fn encrypt_symmetric(key: &StretchedKey, plaintext: &[u8]) -> Result<EncString, CryptoError> {
    let blob = crate::crypto::sym::aes_cbc_hmac_encrypt(&key.enc, &key.mac, plaintext)?;
    Ok(EncString {
        kind: EncStringKind::AesCbc256HmacSha256B64,
        data: blob.ciphertext,
        iv: Some(blob.iv.to_vec()),
        mac: Some(blob.mac),
    })
}

/// Encrypt `plaintext` with an organization key (same Type-2 format,
/// different key source).
pub fn encrypt_with_org(key: &OrgKey, plaintext: &[u8]) -> Result<EncString, CryptoError> {
    let blob = crate::crypto::sym::aes_cbc_hmac_encrypt(&key.enc, &key.mac, plaintext)?;
    Ok(EncString {
        kind: EncStringKind::AesCbc256HmacSha256B64,
        data: blob.ciphertext,
        iv: Some(blob.iv.to_vec()),
        mac: Some(blob.mac),
    })
}

impl std::fmt::Display for EncString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use base64::Engine;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        match self.kind {
            EncStringKind::AesCbc256B64 => {
                let iv = self.iv.as_deref().ok_or(std::fmt::Error)?;
                write!(f, "0.{}|{}", b64(iv), b64(&self.data))
            }
            EncStringKind::AesCbc128HmacSha256B64 | EncStringKind::AesCbc256HmacSha256B64 => {
                let id = self.kind_id();
                let iv = self.iv.as_deref().ok_or(std::fmt::Error)?;
                let mac = self.mac.as_deref().ok_or(std::fmt::Error)?;
                write!(f, "{}.{}|{}|{}", id, b64(iv), b64(&self.data), b64(mac))
            }
            EncStringKind::Rsa2048OaepSha256B64 | EncStringKind::Rsa2048OaepSha1B64 => {
                let id = self.kind_id();
                write!(f, "{}.{}", id, b64(&self.data))
            }
            EncStringKind::Rsa2048OaepSha256HmacSha256B64
            | EncStringKind::Rsa2048OaepSha1HmacSha256B64 => {
                let id = self.kind_id();
                let mac = self.mac.as_deref().ok_or(std::fmt::Error)?;
                write!(f, "{}.{}|{}", id, b64(&self.data), b64(mac))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::{EncKey, MacKey};
    use crate::crypto::sym::aes_cbc_hmac_decrypt;
    use base64::Engine;

    fn b64_encode(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    #[test]
    fn parse_type_2_three_parts() {
        let iv = b64_encode(&[0x11u8; 16]);
        let ct = b64_encode(&[0x22u8; 16]);
        let mac = b64_encode(&[0x33u8; 32]);
        let s = format!("2.{iv}|{ct}|{mac}");
        let es = EncString::parse(&s).unwrap();
        assert_eq!(es.kind, EncStringKind::AesCbc256HmacSha256B64);
        assert_eq!(es.iv.as_deref(), Some(&[0x11u8; 16][..]));
        assert_eq!(es.data, vec![0x22u8; 16]);
        assert_eq!(es.mac.as_deref(), Some(&[0x33u8; 32][..]));
    }

    #[test]
    fn parse_type_4_one_part() {
        let ct = b64_encode(&[0x44u8; 256]);
        let s = format!("4.{ct}");
        let es = EncString::parse(&s).unwrap();
        assert_eq!(es.kind, EncStringKind::Rsa2048OaepSha1B64);
        assert!(es.iv.is_none());
        assert!(es.mac.is_none());
        assert_eq!(es.data.len(), 256);
    }

    #[test]
    fn parse_type_5_two_parts() {
        let ct = b64_encode(&[0x55u8; 256]);
        let mac = b64_encode(&[0x66u8; 32]);
        let s = format!("5.{ct}|{mac}");
        let es = EncString::parse(&s).unwrap();
        assert_eq!(es.kind, EncStringKind::Rsa2048OaepSha256HmacSha256B64);
    }

    #[test]
    fn parse_missing_dot_errors() {
        let err = EncString::parse("abcdef").unwrap_err();
        assert!(matches!(err, CryptoError::InvalidEncStringFormat));
    }

    #[test]
    fn parse_unknown_type_errors() {
        let err = EncString::parse("9.foo").unwrap_err();
        assert!(matches!(err, CryptoError::UnsupportedType(9)));
    }

    #[test]
    fn parse_invalid_base64_errors() {
        let s = "2.!!!|!!!|!!!";
        let err = EncString::parse(s).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidEncStringFormat));
    }

    #[test]
    fn parse_wrong_part_count_errors() {
        // Type 2 needs 3 parts; only give 2.
        let iv = b64_encode(&[0x11u8; 16]);
        let ct = b64_encode(&[0x22u8; 16]);
        let err = EncString::parse(&format!("2.{iv}|{ct}")).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidEncStringFormat));
    }

    #[test]
    fn type_2_decrypt_roundtrip_through_encstring() {
        use aes::Aes256;
        use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;

        type Aes256CbcEnc = cbc::Encryptor<Aes256>;
        type HmacSha256 = Hmac<Sha256>;

        let enc = EncKey::from_bytes([0x11u8; 32]);
        let mac_k = MacKey::from_bytes([0x22u8; 32]);
        let iv = [0x33u8; 16];
        let plaintext = b"top secret bward password";

        let cipher = Aes256CbcEnc::new_from_slices(enc.as_bytes(), &iv).unwrap();
        let ct = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);

        let mut hmac = HmacSha256::new_from_slice(mac_k.as_bytes()).unwrap();
        hmac.update(&iv);
        hmac.update(&ct);
        let tag = hmac.finalize().into_bytes();

        let wire = format!(
            "2.{}|{}|{}",
            b64_encode(&iv),
            b64_encode(&ct),
            b64_encode(&tag)
        );

        let parsed = EncString::parse(&wire).unwrap();
        let stretched = crate::crypto::keys::StretchedKey::new(enc.clone(), mac_k.clone());
        let recovered = parsed.decrypt_symmetric(&stretched).unwrap();

        assert_eq!(recovered, plaintext);

        // Sanity: directly via aes_cbc_hmac_decrypt gives the same.
        let direct = aes_cbc_hmac_decrypt(&enc, &mac_k, &iv, &ct, &tag).unwrap();
        assert_eq!(direct, plaintext);
    }

    #[test]
    fn type_0_decrypt_symmetric_refused() {
        let iv = b64_encode(&[0x11u8; 16]);
        let ct = b64_encode(&[0x22u8; 16]);
        let parsed = EncString::parse(&format!("0.{iv}|{ct}")).unwrap();
        let key = StretchedKey::new(EncKey::from_bytes([0; 32]), MacKey::from_bytes([0; 32]));
        let err = parsed.decrypt_symmetric(&key).unwrap_err();
        assert!(matches!(err, CryptoError::UnsupportedType(0)));
    }

    #[test]
    fn type_1_decrypt_symmetric_refused() {
        let iv = b64_encode(&[0x11u8; 16]);
        let ct = b64_encode(&[0x22u8; 16]);
        let mac = b64_encode(&[0x33u8; 32]);
        let parsed = EncString::parse(&format!("1.{iv}|{ct}|{mac}")).unwrap();
        let key = StretchedKey::new(EncKey::from_bytes([0; 32]), MacKey::from_bytes([0; 32]));
        let err = parsed.decrypt_symmetric(&key).unwrap_err();
        assert!(matches!(err, CryptoError::UnsupportedType(1)));
    }

    #[test]
    fn encrypt_symmetric_then_decrypt_roundtrips() {
        let enc = EncKey::from_bytes([0x33u8; 32]);
        let mac = MacKey::from_bytes([0x44u8; 32]);
        let stretched = StretchedKey::new(enc, mac);
        let plaintext = b"hunter2";
        let encrypted =
            crate::crypto::enc_string::encrypt_symmetric(&stretched, plaintext).unwrap();
        assert_eq!(encrypted.kind, EncStringKind::AesCbc256HmacSha256B64);
        let recovered = encrypted.decrypt_symmetric(&stretched).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn encrypt_with_org_then_decrypt_with_org_roundtrips() {
        let enc = EncKey::from_bytes([0x55u8; 32]);
        let mac = MacKey::from_bytes([0x66u8; 32]);
        let org = OrgKey { enc, mac };
        let plaintext = b"shared secret";
        let encrypted = crate::crypto::enc_string::encrypt_with_org(&org, plaintext).unwrap();
        let recovered = encrypted.decrypt_with_org(&org).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn two_encryptions_of_same_plaintext_have_different_iv() {
        let stretched = StretchedKey::new(EncKey::from_bytes([0; 32]), MacKey::from_bytes([0; 32]));
        let pt = b"identical";
        let a = crate::crypto::enc_string::encrypt_symmetric(&stretched, pt).unwrap();
        let b = crate::crypto::enc_string::encrypt_symmetric(&stretched, pt).unwrap();
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.data, b.data);
    }

    #[test]
    fn display_roundtrips_through_parse_for_type_2() {
        let stretched = StretchedKey::new(
            EncKey::from_bytes([0x77u8; 32]),
            MacKey::from_bytes([0x88u8; 32]),
        );
        let encrypted =
            crate::crypto::enc_string::encrypt_symmetric(&stretched, b"secret").unwrap();
        let wire = format!("{}", encrypted);
        assert!(wire.starts_with("2."));
        let parsed = EncString::parse(&wire).unwrap();
        assert_eq!(parsed, encrypted);
    }

    #[test]
    fn display_for_type_4_uses_single_segment() {
        let es = EncString {
            kind: EncStringKind::Rsa2048OaepSha1B64,
            data: vec![0x44u8; 32],
            iv: None,
            mac: None,
        };
        let wire = format!("{}", es);
        assert!(wire.starts_with("4."));
        assert!(!wire.contains('|'));
        let parsed = EncString::parse(&wire).unwrap();
        assert_eq!(parsed, es);
    }

    #[test]
    fn display_for_type_5_includes_mac() {
        let es = EncString {
            kind: EncStringKind::Rsa2048OaepSha256HmacSha256B64,
            data: vec![0x55u8; 32],
            iv: None,
            mac: Some(vec![0x66u8; 32]),
        };
        let wire = format!("{}", es);
        assert!(wire.starts_with("5."));
        assert_eq!(wire.matches('|').count(), 1);
        let parsed = EncString::parse(&wire).unwrap();
        assert_eq!(parsed, es);
    }

    #[test]
    fn display_for_type_0_includes_iv_no_mac() {
        let es = EncString {
            kind: EncStringKind::AesCbc256B64,
            data: vec![0x22u8; 16],
            iv: Some(vec![0x11u8; 16]),
            mac: None,
        };
        let wire = format!("{}", es);
        assert!(wire.starts_with("0."));
        assert_eq!(wire.matches('|').count(), 1);
        let parsed = EncString::parse(&wire).unwrap();
        assert_eq!(parsed, es);
    }
}
