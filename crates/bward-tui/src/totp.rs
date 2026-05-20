//! RFC 6238 TOTP generator (HMAC-SHA1, 30 s window, 6-digit code).

use hmac::{Hmac, Mac};
use sha1::Sha1;

#[derive(Debug, thiserror::Error)]
pub enum TotpError {
    #[error("bad base32 secret")]
    BadSecret,
}

/// Generate the current 6-digit TOTP code for a base32 secret.
pub fn generate(secret_base32: &str, unix_seconds: u64) -> Result<String, TotpError> {
    let key = base32_decode(secret_base32).ok_or(TotpError::BadSecret)?;
    let counter = unix_seconds / 30;
    let counter_be = counter.to_be_bytes();

    let mut mac =
        <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&key).map_err(|_| TotpError::BadSecret)?;
    mac.update(&counter_be);
    let tag = mac.finalize().into_bytes();
    let offset = (tag[19] & 0x0f) as usize;
    let truncated = ((u32::from(tag[offset] & 0x7f)) << 24)
        | (u32::from(tag[offset + 1]) << 16)
        | (u32::from(tag[offset + 2]) << 8)
        | u32::from(tag[offset + 3]);
    Ok(format!("{:06}", truncated % 1_000_000))
}

/// Seconds remaining in the current 30-second window.
pub fn seconds_remaining(unix_seconds: u64) -> u32 {
    30 - (unix_seconds % 30) as u32
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in s
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| *c != '=' && *c != ' ')
    {
        let i = ALPHABET.iter().position(|&a| a as char == c)? as u32;
        buf = (buf << 5) | i;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_test_vector_at_t1() {
        // RFC 6238 §B.1: secret = "12345678901234567890" (ASCII).
        // base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
        // T = 59 seconds → counter = 1 → expected SHA-1 code = 287082.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let code = generate(secret, 59).unwrap();
        assert_eq!(code, "287082");
    }

    #[test]
    fn rfc6238_test_vector_at_t2() {
        // T = 1111111109 → counter = 37037036 → expected = 081804.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let code = generate(secret, 1111111109).unwrap();
        assert_eq!(code, "081804");
    }

    #[test]
    fn bad_base32_errors() {
        let err = generate("not-base32!!!", 0).unwrap_err();
        assert!(matches!(err, TotpError::BadSecret));
    }

    #[test]
    fn seconds_remaining_at_window_start() {
        assert_eq!(seconds_remaining(60), 30);
        assert_eq!(seconds_remaining(0), 30);
    }

    #[test]
    fn seconds_remaining_mid_window() {
        assert_eq!(seconds_remaining(15), 15);
        assert_eq!(seconds_remaining(75), 15);
    }

    #[test]
    fn code_has_leading_zeros_when_short() {
        let s = generate("AAAAAAAA", 0).unwrap();
        assert_eq!(s.len(), 6);
    }
}
