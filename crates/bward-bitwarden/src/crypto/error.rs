//! Crypto error type.

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("kdf error: {0}")]
    Kdf(String),
    #[error("invalid EncString format")]
    InvalidEncStringFormat,
    #[error("unsupported EncString type: {0}")]
    UnsupportedType(u8),
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("MAC verification failed (wrong password or tampered ciphertext)")]
    Mac,
    #[error("decryption failed")]
    Decrypt,
    #[error("rsa error: {0}")]
    Rsa(String),
    #[error("decrypted bytes are not valid UTF-8")]
    Utf8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_type_id_for_unsupported() {
        let e = CryptoError::UnsupportedType(0);
        assert_eq!(format!("{e}"), "unsupported EncString type: 0");
    }

    #[test]
    fn mac_error_message_mentions_password() {
        let e = CryptoError::Mac;
        assert!(format!("{e}").contains("password"));
    }

    #[test]
    fn invalid_key_length_includes_both_numbers() {
        let e = CryptoError::InvalidKeyLength {
            expected: 32,
            got: 16,
        };
        let s = format!("{e}");
        assert!(s.contains("32"));
        assert!(s.contains("16"));
    }
}
