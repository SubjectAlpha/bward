//! Bitwarden HTTP API client.

pub mod ciphers;
pub mod error;
pub mod prelogin;
pub mod sync;
pub mod token;
pub mod types;

pub use error::{ApiError, MfaContext};
pub use prelogin::PreloginResponse;
pub use token::{AuthTokens, LoginOutcome, MfaProvider, MfaRequest, PasswordLoginRequest};

use std::time::Duration;

const USER_AGENT: &str = concat!("bward/", env!("CARGO_PKG_VERSION"));

/// Async HTTP client wrapping Bitwarden's REST endpoints.
#[derive(Debug)]
pub struct ApiClient {
    pub(crate) http: reqwest::Client,
    pub(crate) server_url: url::Url,
    pub(crate) device_identifier: String,
}

impl ApiClient {
    /// Build a new client. `server_url` must parse to a base URL (scheme + host).
    /// `device_identifier` should be a stable per-installation UUID v4 (callers
    /// generate once and persist in config).
    pub fn new(server_url: &str, device_identifier: String) -> Result<Self, ApiError> {
        let server_url = url::Url::parse(server_url)
            .map_err(|e| ApiError::BadServerUrl(format!("parse: {e}")))?;
        if server_url.cannot_be_a_base() {
            return Err(ApiError::BadServerUrl("not a base URL".into()));
        }
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(ApiError::Network)?;
        Ok(Self {
            http,
            server_url,
            device_identifier,
        })
    }

    /// Join a path onto the configured server URL.
    pub(crate) fn url(&self, path: &str) -> Result<url::Url, ApiError> {
        self.server_url
            .join(path)
            .map_err(|e| ApiError::BadServerUrl(format!("join {path}: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_with_valid_url_succeeds() {
        let c = ApiClient::new("https://vault.bitwarden.com", "uuid".into()).unwrap();
        assert_eq!(c.server_url.as_str(), "https://vault.bitwarden.com/");
        assert_eq!(c.device_identifier, "uuid");
    }

    #[test]
    fn new_with_garbage_url_errors() {
        let err = ApiClient::new("not a url", "uuid".into()).unwrap_err();
        assert!(matches!(err, ApiError::BadServerUrl(_)));
    }

    #[test]
    fn url_joins_path() {
        let c = ApiClient::new("https://vault.bitwarden.com", "uuid".into()).unwrap();
        let joined = c.url("/api/sync").unwrap();
        assert_eq!(joined.as_str(), "https://vault.bitwarden.com/api/sync");
    }

    #[test]
    fn url_join_replaces_base_path_for_absolute_paths() {
        let c = ApiClient::new("https://vault.example.com/bw", "uuid".into()).unwrap();
        // url::Url::join replaces the path component when joining an absolute
        // path. Self-hosted users with subpath deployments need to omit the
        // subpath from their server_url or risk this behavior.
        let joined = c.url("/api/sync").unwrap();
        assert_eq!(joined.as_str(), "https://vault.example.com/api/sync");
    }
}
