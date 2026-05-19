//! ApiError type and the MfaContext carried by Mfa variants.

use crate::api::token::MfaProvider;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("bad server URL: {0}")]
    BadServerUrl(String),
    #[error("http {status}: {body}")]
    Http { status: u16, body: String },
    #[error("invalid_grant: {0}")]
    InvalidGrant(String),
    #[error("bad response shape: {0}")]
    BadResponseShape(#[from] serde_json::Error),
    #[error("unauthorized (token expired)")]
    Unauthorized,
    #[error("rate limited; retry after {retry_after_secs:?} seconds")]
    RateLimited { retry_after_secs: Option<u64> },
    #[error("captcha required — log in via the web vault to clear")]
    CaptchaRequired,
    #[error("mfa required")]
    Mfa(MfaContext),
    #[error("bad response content: {0}")]
    BadResponseContent(String),
}

#[derive(Debug, Clone)]
pub struct MfaContext {
    pub providers: Vec<MfaProvider>,
    pub captcha_bypass: Option<String>,
}
