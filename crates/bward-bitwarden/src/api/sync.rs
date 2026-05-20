//! GET /sync (API base).

use crate::api::types::SyncResponse;
use crate::api::{ApiClient, ApiError};

impl ApiClient {
    pub async fn sync(&self, access_token: &str) -> Result<SyncResponse, ApiError> {
        let url = self.api_url("/sync")?;
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        let body: SyncResponse = resp.json().await?;
        Ok(body)
    }
}
