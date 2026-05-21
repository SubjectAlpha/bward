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
        // Read raw bytes (reqwest transparently decompresses gzip/br/deflate/zstd)
        // then parse, so a shape mismatch surfaces as a precise serde error with
        // the offending field rather than a generic body-read failure.
        let encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("identity")
            .to_string();
        let raw = resp.bytes().await?;
        let body: SyncResponse = serde_json::from_slice(&raw).map_err(|e| {
            tracing::warn!(
                target: "bward::debug",
                "sync parse failed (content-encoding={encoding}, {} bytes): {e}",
                raw.len()
            );
            ApiError::BadResponseShape(e)
        })?;
        Ok(body)
    }
}
