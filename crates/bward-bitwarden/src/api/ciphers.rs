//! Cipher mutation endpoints: create, update, soft-delete, restore, delete.

use crate::api::types::{Cipher, CipherRequest};
use crate::api::{ApiClient, ApiError};

impl ApiClient {
    /// POST /api/ciphers — create. Returns the server's stored Cipher.
    pub async fn create_cipher(
        &self,
        access_token: &str,
        req: &CipherRequest,
    ) -> Result<Cipher, ApiError> {
        let url = self.url("/api/ciphers")?;
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await?;
        parse_cipher_response(resp).await
    }

    /// PUT /api/ciphers/{id} — full update. Returns the updated Cipher.
    pub async fn update_cipher(
        &self,
        access_token: &str,
        id: &str,
        req: &CipherRequest,
    ) -> Result<Cipher, ApiError> {
        let url = self.url(&format!("/api/ciphers/{id}"))?;
        let resp = self
            .http
            .put(url)
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await?;
        parse_cipher_response(resp).await
    }

    /// PUT /api/ciphers/{id}/delete — soft-delete (move to trash).
    pub async fn soft_delete_cipher(&self, access_token: &str, id: &str) -> Result<(), ApiError> {
        let url = self.url(&format!("/api/ciphers/{id}/delete"))?;
        let resp = self.http.put(url).bearer_auth(access_token).send().await?;
        empty_ok(resp).await
    }

    /// PUT /api/ciphers/{id}/restore — restore from trash.
    pub async fn restore_cipher(&self, access_token: &str, id: &str) -> Result<(), ApiError> {
        let url = self.url(&format!("/api/ciphers/{id}/restore"))?;
        let resp = self.http.put(url).bearer_auth(access_token).send().await?;
        empty_ok(resp).await
    }

    /// DELETE /api/ciphers/{id} — permanent delete.
    pub async fn delete_cipher(&self, access_token: &str, id: &str) -> Result<(), ApiError> {
        let url = self.url(&format!("/api/ciphers/{id}"))?;
        let resp = self
            .http
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        empty_ok(resp).await
    }
}

async fn parse_cipher_response(resp: reqwest::Response) -> Result<Cipher, ApiError> {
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
    let cipher: Cipher = resp.json().await?;
    Ok(cipher)
}

async fn empty_ok(resp: reqwest::Response) -> Result<(), ApiError> {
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
    Ok(())
}
