use async_trait::async_trait;

use crate::error::Result;
use crate::types::{
    BackendState, Folder, ItemId, LoginOutcome, MfaMethod, Organization, TotpCode, VaultItem,
    VaultItemSummary,
};

#[async_trait]
pub trait Backend: Send {
    async fn login(&mut self, email: &str, password: &str, server: &str) -> Result<LoginOutcome>;
    async fn submit_mfa(&mut self, code: &str, method: MfaMethod) -> Result<()>;
    async fn unlock(&mut self, password: &str) -> Result<()>;
    async fn lock(&mut self);

    /// Check a master password without changing state. Used to satisfy the
    /// per-item master-password reprompt before revealing a protected item.
    async fn verify_password(&self, password: &str) -> Result<bool>;
    async fn sync(&mut self) -> Result<()>;

    /// Forget the current account: drop any cached vault/session and reset to
    /// the LoggedOut state. Idempotent — safe to call when already logged out.
    async fn forget(&mut self) -> Result<()>;

    fn state(&self) -> BackendState;

    /// Non-secret index for the item list: names, usernames, URI hosts, kind,
    /// folder/org, flags. A real backend keeps only this decrypted while
    /// unlocked — secret fields stay encrypted in memory until [`reveal_item`].
    ///
    /// [`reveal_item`]: Backend::reveal_item
    fn item_summaries(&self) -> Vec<VaultItemSummary>;
    fn folders(&self) -> &[Folder];
    fn organizations(&self) -> &[Organization];

    /// Decrypt a single item on demand, including its secret fields. The
    /// returned plaintext is meant to be consumed and dropped immediately so the
    /// whole vault is never held decrypted at once.
    async fn reveal_item(&self, id: &ItemId) -> Result<VaultItem>;

    async fn totp_code(&self, item_id: &ItemId) -> Result<Option<TotpCode>>;

    async fn get_item(&self, id: &ItemId) -> Result<crate::types::ItemDraft>;

    async fn create_item(&mut self, draft: &crate::types::ItemDraft) -> Result<()>;
    async fn update_item(&mut self, id: &ItemId, draft: &crate::types::ItemDraft) -> Result<()>;
    async fn soft_delete_item(&mut self, id: &ItemId) -> Result<()>;
    async fn restore_item(&mut self, id: &ItemId) -> Result<()>;
    async fn delete_item(&mut self, id: &ItemId) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Compile-time check: the trait is object-safe.
    fn _box_it(b: Box<dyn Backend>) -> Box<dyn Backend> {
        b
    }
}
