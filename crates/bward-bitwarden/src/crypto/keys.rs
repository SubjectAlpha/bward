//! Key newtypes with zeroize-on-drop.
//!
//! Each newtype wraps a 32-byte array. ZeroizeOnDrop guarantees the bytes
//! are wiped from memory when the struct is dropped.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::error::CryptoError;

/// PBKDF2/Argon2 output — the user's master key (32 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub(crate) [u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(***)")
    }
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// HKDF-Expand output — 32 bytes encryption key + 32 bytes MAC key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StretchedKey {
    pub enc: EncKey,
    pub mac: MacKey,
}

impl std::fmt::Debug for StretchedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StretchedKey(***)")
    }
}

/// AES-256 encryption key (32 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncKey(pub(crate) [u8; 32]);

impl std::fmt::Debug for EncKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncKey([REDACTED])")
    }
}

impl EncKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// HMAC-SHA256 key (32 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MacKey(pub(crate) [u8; 32]);

impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MacKey([REDACTED])")
    }
}

impl MacKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Organization key — same shape as `StretchedKey` but for org-scoped vaults.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OrgKey {
    pub enc: EncKey,
    pub mac: MacKey,
}

impl std::fmt::Debug for OrgKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OrgKey(***)")
    }
}

impl OrgKey {
    /// Split a 64-byte buffer (typical wire format after RSA-OAEP unwrap) into
    /// `EncKey` + `MacKey`.
    pub fn from_64(buf: [u8; 64]) -> Self {
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        enc.copy_from_slice(&buf[..32]);
        mac.copy_from_slice(&buf[32..]);
        Self {
            enc: EncKey(enc),
            mac: MacKey(mac),
        }
    }

    /// Convenience constructor matching org-key wire data of unexpected length.
    pub fn try_from_slice(buf: &[u8]) -> Result<Self, CryptoError> {
        if buf.len() != 64 {
            return Err(CryptoError::InvalidKeyLength {
                expected: 64,
                got: buf.len(),
            });
        }
        let mut a = [0u8; 64];
        a.copy_from_slice(buf);
        Ok(Self::from_64(a))
    }
}

impl StretchedKey {
    pub fn new(enc: EncKey, mac: MacKey) -> Self {
        Self { enc, mac }
    }

    /// Split a 64-byte buffer into `EncKey` + `MacKey`. Used to build a
    /// per-cipher key after unwrapping a cipher's `key` field (Bitwarden's
    /// "cipher key encryption").
    pub fn from_64(buf: [u8; 64]) -> Self {
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        enc.copy_from_slice(&buf[..32]);
        mac.copy_from_slice(&buf[32..]);
        Self {
            enc: EncKey(enc),
            mac: MacKey(mac),
        }
    }

    /// Build from a slice of unknown length, rejecting anything but 64 bytes.
    pub fn try_from_slice(buf: &[u8]) -> Result<Self, CryptoError> {
        if buf.len() != 64 {
            return Err(CryptoError::InvalidKeyLength {
                expected: 64,
                got: buf.len(),
            });
        }
        let mut a = [0u8; 64];
        a.copy_from_slice(buf);
        Ok(Self::from_64(a))
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn master_key_debug_is_redacted() {
        let k = MasterKey::from_bytes([7u8; 32]);
        let s = format!("{k:?}");
        assert!(!s.contains('7'), "debug leaked key bytes: {s}");
        assert!(s.contains("***") || s.contains("redacted"));
    }

    #[test]
    fn stretched_key_debug_is_redacted() {
        let k = StretchedKey::new(EncKey::from_bytes([1u8; 32]), MacKey::from_bytes([2u8; 32]));
        let s = format!("{k:?}");
        assert!(
            !s.contains('1') && !s.contains('2'),
            "debug leaked key bytes: {s}"
        );
        assert!(s.contains("***") || s.contains("redacted"));
    }

    #[test]
    fn org_key_debug_is_redacted() {
        let buf = [3u8; 64];
        let k = OrgKey::from_64(buf);
        let s = format!("{k:?}");
        assert!(!s.contains('3'), "debug leaked key bytes: {s}");
        assert!(s.contains("***") || s.contains("redacted"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_roundtrip() {
        let mk = MasterKey::from_bytes([7u8; 32]);
        assert_eq!(mk.as_bytes(), &[7u8; 32]);
    }

    #[test]
    fn org_key_split_at_32_byte_boundary() {
        let mut buf = [0u8; 64];
        buf[..32].fill(0xAA);
        buf[32..].fill(0xBB);
        let ok = OrgKey::from_64(buf);
        assert_eq!(ok.enc.as_bytes(), &[0xAAu8; 32]);
        assert_eq!(ok.mac.as_bytes(), &[0xBBu8; 32]);
    }

    #[test]
    fn org_key_try_from_short_slice_errors() {
        let err = OrgKey::try_from_slice(&[0u8; 10]).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::InvalidKeyLength {
                expected: 64,
                got: 10
            }
        ));
    }

    #[test]
    fn org_key_try_from_exact_slice_succeeds() {
        let buf = vec![1u8; 64];
        let ok = OrgKey::try_from_slice(&buf).unwrap();
        assert_eq!(ok.enc.as_bytes(), &[1u8; 32]);
    }
}
