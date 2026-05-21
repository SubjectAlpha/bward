//! POST /identity/connect/token — login, MFA continuation, refresh.

use base64::Engine;
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::api::error::MfaContext;
use crate::api::{ApiClient, ApiError};
use crate::crypto::KdfParams;

/// Bitwarden device-type IDs. We always send "Linux Desktop" (8).
const DEVICE_TYPE_LINUX_DESKTOP: u8 = 8;
const DEVICE_NAME: &str = "bward";
const CLIENT_ID: &str = "cli";
const SCOPE: &str = "api offline_access";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaProvider {
    Authenticator, // 0
    Email,         // 1
    Duo,           // 2
    YubiKey,       // 3
    Remember,      // 4
    WebAuthn,      // 7
    Other(u8),     // forward compat
}

impl MfaProvider {
    pub fn from_id(id: u8) -> Self {
        match id {
            0 => Self::Authenticator,
            1 => Self::Email,
            2 => Self::Duo,
            3 => Self::YubiKey,
            4 => Self::Remember,
            7 => Self::WebAuthn,
            other => Self::Other(other),
        }
    }

    pub fn id(&self) -> u8 {
        match *self {
            Self::Authenticator => 0,
            Self::Email => 1,
            Self::Duo => 2,
            Self::YubiKey => 3,
            Self::Remember => 4,
            Self::WebAuthn => 7,
            Self::Other(n) => n,
        }
    }
}

#[derive(Clone)]
pub struct AuthTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_unix: u64,
    pub trust_device_token: Option<String>,
}

impl std::fmt::Debug for AuthTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTokens")
            .field("access_token", &"***")
            .field("refresh_token", &"***")
            .field("expires_at_unix", &self.expires_at_unix)
            .field(
                "trust_device_token",
                &self.trust_device_token.as_ref().map(|_| "***"),
            )
            .finish()
    }
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Tokens(AuthTokens),
    MfaRequired {
        providers: Vec<MfaProvider>,
        captcha_required: bool,
        captcha_bypass_token: Option<String>,
    },
}

#[derive(Clone)]
pub struct PasswordLoginRequest {
    pub email: String,
    pub master_password_hash: Vec<u8>,
    pub kdf: KdfParams,
    pub trust_device: bool,
}

// Manual Debug: never print the master-password hash bytes.
impl std::fmt::Debug for PasswordLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordLoginRequest")
            .field("email", &self.email)
            .field("master_password_hash", &"***")
            .field("kdf", &self.kdf)
            .field("trust_device", &self.trust_device)
            .finish()
    }
}

#[derive(Clone)]
pub struct MfaRequest {
    pub email: String,
    pub master_password_hash: Vec<u8>,
    pub kdf: KdfParams,
    pub code: String,
    pub provider: MfaProvider,
    pub trust_device: bool,
}

// Manual Debug: never print the master-password hash or the OTP code.
impl std::fmt::Debug for MfaRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRequest")
            .field("email", &self.email)
            .field("master_password_hash", &"***")
            .field("kdf", &self.kdf)
            .field("code", &"***")
            .field("provider", &self.provider)
            .field("trust_device", &self.trust_device)
            .finish()
    }
}

/// JSON success body on /identity/connect/token. Bitwarden mixes lowercase
/// and PascalCase keys; each field renamed explicitly.
#[derive(Debug, Deserialize)]
struct TokenSuccess {
    access_token: String,
    refresh_token: String,
    #[serde(default)]
    expires_in: u64,
    #[serde(rename = "TwoFactorToken", default)]
    two_factor_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenError {
    #[serde(default)]
    error: String,
    #[serde(rename = "ErrorModel", default)]
    error_model: Option<ErrorModel>,
    // Bitwarden sends the available 2FA providers two ways: `TwoFactorProviders`
    // is an array of provider-id strings (["0"]) and `TwoFactorProviders2` is a
    // map of id -> provider details ({"0":{}}). We read the map when present and
    // fall back to the array. (Typing the array as a map made the whole error
    // body fail to deserialize, so 2FA challenges fell through to a generic 400.)
    #[serde(rename = "TwoFactorProviders2", default)]
    two_factor_providers2: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "TwoFactorProviders", default)]
    two_factor_provider_ids: Option<Vec<String>>,
    #[serde(rename = "CaptchaBypassToken", default)]
    captcha_bypass_token: Option<String>,
    #[serde(rename = "HCaptcha_SiteKey", default)]
    hcaptcha_site_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ErrorModel {
    #[serde(rename = "Message", default)]
    message: String,
}

impl ApiClient {
    pub async fn login_password(
        &self,
        req: PasswordLoginRequest,
    ) -> Result<LoginOutcome, ApiError> {
        let pw_b64 = base64::engine::general_purpose::STANDARD.encode(&req.master_password_hash);
        let form = self.build_password_form(&req.email, &pw_b64, None, None, req.trust_device);
        self.post_token_form(form).await
    }

    pub async fn submit_mfa(&self, req: MfaRequest) -> Result<AuthTokens, ApiError> {
        let pw_b64 = base64::engine::general_purpose::STANDARD.encode(&req.master_password_hash);
        let form = self.build_password_form(
            &req.email,
            &pw_b64,
            Some((req.code.as_str(), req.provider)),
            None,
            req.trust_device,
        );
        match self.post_token_form(form).await? {
            LoginOutcome::Tokens(t) => Ok(t),
            LoginOutcome::MfaRequired {
                providers,
                captcha_required: _,
                captcha_bypass_token,
            } => Err(ApiError::Mfa(MfaContext {
                providers,
                captcha_bypass: captcha_bypass_token,
            })),
        }
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthTokens, ApiError> {
        let form = vec![
            ("grant_type".to_string(), "refresh_token".to_string()),
            ("refresh_token".to_string(), refresh_token.to_string()),
            ("client_id".to_string(), CLIENT_ID.to_string()),
        ];
        match self.post_token_form(form).await? {
            LoginOutcome::Tokens(t) => Ok(t),
            LoginOutcome::MfaRequired { .. } => Err(ApiError::InvalidGrant(
                "refresh returned MFA challenge".into(),
            )),
        }
    }

    /// Build the standard password-grant form body. `mfa` is `Some((code, provider))`
    /// for MFA continuation. Exposed `pub #[doc(hidden)]` for external integration
    /// tests of the exact wire-bytes encoding.
    ///
    /// TODO(B4): The `_bypass` parameter is a placeholder for forwarding
    /// `captchaResponse=<token>` once B4 wires the captcha continuation flow.
    #[doc(hidden)]
    pub fn build_password_form(
        &self,
        email: &str,
        password_b64: &str,
        mfa: Option<(&str, MfaProvider)>,
        _bypass: Option<&str>,
        trust_device: bool,
    ) -> Vec<(String, String)> {
        let mut form = vec![
            ("grant_type".into(), "password".into()),
            ("username".into(), email.to_string()),
            ("password".into(), password_b64.to_string()),
            ("scope".into(), SCOPE.into()),
            ("client_id".into(), CLIENT_ID.into()),
            ("deviceType".into(), DEVICE_TYPE_LINUX_DESKTOP.to_string()),
            ("deviceIdentifier".into(), self.device_identifier.clone()),
            ("deviceName".into(), DEVICE_NAME.into()),
        ];
        if let Some((code, provider)) = mfa {
            form.push(("twoFactorToken".into(), code.to_string()));
            form.push(("twoFactorProvider".into(), provider.id().to_string()));
            if trust_device {
                form.push(("twoFactorRemember".into(), "1".into()));
            }
        }
        form
    }

    async fn post_token_form(&self, form: Vec<(String, String)>) -> Result<LoginOutcome, ApiError> {
        let url = self.identity_url("/connect/token")?;
        let resp = self.http.post(url).form(&form).send().await?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();

        if status.is_success() {
            let tok: TokenSuccess = serde_json::from_str(&body)?;
            return Ok(LoginOutcome::Tokens(AuthTokens {
                access_token: tok.access_token,
                refresh_token: tok.refresh_token,
                expires_at_unix: now_unix().saturating_add(tok.expires_in),
                trust_device_token: tok.two_factor_token,
            }));
        }

        // Try to parse a token error.
        if let Ok(err) = serde_json::from_str::<TokenError>(&body) {
            if err.hcaptcha_site_key.is_some() {
                return Err(ApiError::CaptchaRequired);
            }
            let mfa_providers: Option<Vec<MfaProvider>> = err
                .two_factor_providers2
                .as_ref()
                .map(|m| collect_providers(m.keys().map(String::as_str)))
                .or_else(|| {
                    err.two_factor_provider_ids
                        .as_ref()
                        .map(|ids| collect_providers(ids.iter().map(String::as_str)))
                });
            if let Some(providers) = mfa_providers {
                return Ok(LoginOutcome::MfaRequired {
                    providers,
                    captcha_required: err.captcha_bypass_token.is_some(),
                    captcha_bypass_token: err.captcha_bypass_token,
                });
            }
            if err.error == "invalid_grant" {
                let msg = err
                    .error_model
                    .map(|m| m.message)
                    .unwrap_or_else(|| "invalid grant".into());
                return Err(ApiError::InvalidGrant(msg));
            }
        }

        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if status.as_u16() == 429 {
            return Err(ApiError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        Err(ApiError::Http {
            status: status.as_u16(),
            body,
        })
    }
}

/// Parse provider-id strings (e.g. "0", "1") into `MfaProvider`s, dropping any
/// non-numeric keys.
fn collect_providers<'a>(ids: impl Iterator<Item = &'a str>) -> Vec<MfaProvider> {
    ids.filter_map(|k| k.parse::<u8>().ok())
        .map(MfaProvider::from_id)
        .collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mfa_provider_roundtrip_known_ids() {
        for id in [0, 1, 2, 3, 4, 7] {
            assert_eq!(MfaProvider::from_id(id).id(), id);
        }
    }

    #[test]
    fn mfa_provider_unknown_uses_other_variant() {
        let p = MfaProvider::from_id(99);
        assert_eq!(p, MfaProvider::Other(99));
        assert_eq!(p.id(), 99);
    }
}
