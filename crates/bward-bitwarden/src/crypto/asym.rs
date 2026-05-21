//! RSA-2048 OAEP decryption (org-key unwrap).
//!
//! Uses `rsa::sha2::Sha256` (re-exported by rsa 0.9) for SHA-256 padding, and
//! the standalone `sha1` crate (0.10, same digest 0.10 series) for SHA-1 padding.
//! Both satisfy rsa's `digest::Digest + digest::FixedOutput + ...` bounds.

use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, RsaPrivateKey};
use sha1::Sha1;

use crate::crypto::enc_string::EncString;
use crate::crypto::error::CryptoError;
use crate::crypto::keys::OrgKey;

/// Decrypt an RSA-OAEP ciphertext with a PKCS#8 DER-encoded private key.
///
/// `use_sha256` selects between OAEP-SHA256 (types 3, 5) and OAEP-SHA1 (types 4, 6).
pub fn rsa_oaep_decrypt(
    private_key_der: &[u8],
    ciphertext: &[u8],
    use_sha256: bool,
) -> Result<Vec<u8>, CryptoError> {
    let key = RsaPrivateKey::from_pkcs8_der(private_key_der)
        .map_err(|e| CryptoError::Rsa(format!("parse pkcs8: {e}")))?;
    if use_sha256 {
        let padding = Oaep::new::<rsa::sha2::Sha256>();
        key.decrypt(padding, ciphertext)
            .map_err(|e| CryptoError::Rsa(format!("decrypt: {e}")))
    } else {
        let padding = Oaep::new::<Sha1>();
        key.decrypt(padding, ciphertext)
            .map_err(|e| CryptoError::Rsa(format!("decrypt: {e}")))
    }
}

/// Unwrap an organization key. The wrapped key is typically a type-4 EncString
/// containing the 64 bytes of OrgKey (32 enc + 32 mac).
pub fn unwrap_org_key(wrapped: &EncString, private_key_der: &[u8]) -> Result<OrgKey, CryptoError> {
    let buf = wrapped.decrypt_rsa(private_key_der)?;
    OrgKey::try_from_slice(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    // rand_core 0.6 OsRng: matches the rand_core rsa 0.9 is built against.
    use rand_core::OsRng;
    use rsa::RsaPublicKey;
    use rsa::pkcs8::EncodePrivateKey;

    fn generate_keypair() -> (Vec<u8>, RsaPublicKey) {
        let mut rng = OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate rsa-2048");
        let pub_key = RsaPublicKey::from(&priv_key);
        let der = priv_key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        (der, pub_key)
    }

    #[test]
    fn rsa_oaep_sha1_roundtrip_for_type_4() {
        let (der, pub_key) = generate_keypair();
        let pt = b"my 64-byte org key payload would go here in a real wrap";
        let ct = pub_key
            .encrypt(&mut OsRng, Oaep::new::<Sha1>(), pt)
            .unwrap();
        let recovered = rsa_oaep_decrypt(&der, &ct, false).unwrap();
        assert_eq!(recovered, pt);
    }

    #[test]
    fn rsa_oaep_sha256_roundtrip_for_type_3() {
        let (der, pub_key) = generate_keypair();
        let pt = b"sha256-padded payload";
        let ct = pub_key
            .encrypt(&mut OsRng, Oaep::new::<rsa::sha2::Sha256>(), pt)
            .unwrap();
        let recovered = rsa_oaep_decrypt(&der, &ct, true).unwrap();
        assert_eq!(recovered, pt);
    }

    #[test]
    fn unwrap_org_key_returns_64_byte_orgkey() {
        let (der, pub_key) = generate_keypair();
        let payload: Vec<u8> = (0..64).map(|i| i as u8).collect();
        let ct = pub_key
            .encrypt(&mut OsRng, Oaep::new::<Sha1>(), &payload)
            .unwrap();

        // Build a wire-format type-4 EncString.
        use base64::Engine;
        let wire = format!(
            "4.{}",
            base64::engine::general_purpose::STANDARD.encode(&ct)
        );
        let parsed = EncString::parse(&wire).unwrap();

        let org = unwrap_org_key(&parsed, &der).unwrap();
        assert_eq!(org.enc.as_bytes(), &payload[..32]);
        assert_eq!(org.mac.as_bytes(), &payload[32..]);
    }

    #[test]
    fn unwrap_with_wrong_length_payload_errors() {
        let (der, pub_key) = generate_keypair();
        let payload = b"too short";
        let ct = pub_key
            .encrypt(&mut OsRng, Oaep::new::<Sha1>(), payload)
            .unwrap();
        use base64::Engine;
        let wire = format!(
            "4.{}",
            base64::engine::general_purpose::STANDARD.encode(&ct)
        );
        let parsed = EncString::parse(&wire).unwrap();
        let err = unwrap_org_key(&parsed, &der).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::InvalidKeyLength {
                expected: 64,
                got: 9
            }
        ));
    }
}
