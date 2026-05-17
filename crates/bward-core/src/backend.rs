use async_trait::async_trait;

use crate::error::Result;
use crate::types::{
    BackendState, Folder, ItemId, LoginOutcome, MfaMethod, Organization, TotpCode, VaultItem,
};

#[async_trait]
pub trait Backend: Send {
    async fn login(&mut self, email: &str, password: &str, server: &str) -> Result<LoginOutcome>;
    async fn submit_mfa(&mut self, code: &str, method: MfaMethod) -> Result<()>;
    async fn unlock(&mut self, password: &str) -> Result<()>;
    async fn lock(&mut self);
    async fn sync(&mut self) -> Result<()>;

    fn state(&self) -> BackendState;
    fn items(&self) -> &[VaultItem];
    fn folders(&self) -> &[Folder];
    fn organizations(&self) -> &[Organization];

    async fn totp_code(&self, item_id: &ItemId) -> Result<Option<TotpCode>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Compile-time check: the trait is object-safe.
    fn _box_it(b: Box<dyn Backend>) -> Box<dyn Backend> { b }
}
