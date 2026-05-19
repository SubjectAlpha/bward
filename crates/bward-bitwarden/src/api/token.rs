//! POST /identity/connect/token — login, MFA continuation, refresh.

/// Bitwarden MFA provider IDs. Full implementation lands in Task 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaProvider {
    Authenticator,
    Email,
    Duo,
    YubiKey,
    Remember,
    WebAuthn,
    Other(u8),
}
