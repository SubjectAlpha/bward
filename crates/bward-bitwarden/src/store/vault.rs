//! Shared error type for the on-disk account store.

use crate::crypto::CryptoError;

#[derive(Debug, thiserror::Error)]
pub enum VaultStoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialize: {0}")]
    Serialize(serde_json::Error),
    #[error("crypto: {0}")]
    Crypto(CryptoError),
}
