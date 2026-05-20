//! POST /api/accounts/prelogin.

use serde::{Deserialize, Serialize};

use crate::api::{ApiClient, ApiError};
use crate::crypto::KdfParams;

#[derive(Debug, Clone, Serialize)]
struct PreloginRequest<'a> {
    email: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginResponse {
    pub kdf: u8,
    pub kdf_iterations: u32,
    #[serde(default)]
    pub kdf_memory: Option<u32>,
    #[serde(default)]
    pub kdf_parallelism: Option<u32>,
}

impl PreloginResponse {
    /// Convert to bward's typed KdfParams.
    pub fn to_kdf_params(&self) -> Result<KdfParams, ApiError> {
        match self.kdf {
            0 => Ok(KdfParams::Pbkdf2 {
                iterations: self.kdf_iterations,
            }),
            1 => {
                let memory_kib = self.kdf_memory.ok_or_else(|| {
                    ApiError::BadResponseContent("missing kdfMemory for Argon2id".into())
                })?;
                let parallelism = self.kdf_parallelism.ok_or_else(|| {
                    ApiError::BadResponseContent("missing kdfParallelism for Argon2id".into())
                })?;
                Ok(KdfParams::Argon2id {
                    iterations: self.kdf_iterations,
                    memory_kib,
                    parallelism,
                })
            }
            other => Err(ApiError::BadResponseContent(format!(
                "unknown kdf type: {other}"
            ))),
        }
    }
}

impl ApiClient {
    pub async fn prelogin(&self, email: &str) -> Result<PreloginResponse, ApiError> {
        let url = self.api_url("/accounts/prelogin")?;
        let resp = self
            .http
            .post(url)
            .json(&PreloginRequest { email })
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        let body: PreloginResponse = resp.json().await?;
        Ok(body)
    }
}
