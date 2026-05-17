//! Hardcoded in-memory backend for development and tests.
//! Gated behind `feature = "mock"`.

use async_trait::async_trait;

use crate::backend::Backend;
use crate::error::{Error, Result};
use crate::types::*;

pub struct MockBackend {
    state: BackendState,
    items: Vec<VaultItem>,
    folders: Vec<Folder>,
    orgs: Vec<Organization>,
    pending_mfa: bool,
}

impl Default for MockBackend {
    fn default() -> Self { Self::new() }
}

impl MockBackend {
    pub fn new() -> Self {
        Self {
            state: BackendState::LoggedOut,
            items: Vec::new(),
            folders: Vec::new(),
            orgs: Vec::new(),
            pending_mfa: false,
        }
    }

    /// Build a populated, already-unlocked instance with fixture vault data.
    pub fn unlocked_with_fixtures() -> Self {
        let personal = Folder { id: FolderId("f-personal".into()), name: "Personal".into(), org: None };
        let work     = Folder { id: FolderId("f-work".into()),     name: "Work".into(),     org: None };
        let acme_org = Organization { id: OrgId("o-acme".into()), name: "Acme".into() };
        let shared   = Folder { id: FolderId("f-shared".into()), name: "Shared".into(), org: Some(acme_org.id.clone()) };

        let google = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("i-google"),
                name: "Google".into(),
                username: Some("me@example.com".into()),
                uri_host: Some("accounts.google.com".into()),
                kind: ItemKind::Login,
                folder: Some(personal.id.clone()),
                org: None,
                has_totp: true,
            },
            data: VaultItemData::Login(LoginItem {
                username: Some("me@example.com".into()),
                password: Some("hunter2".into()),
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                uris: vec!["https://accounts.google.com".into()],
            }),
            notes: None,
        };

        let github = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("i-github"),
                name: "GitHub".into(),
                username: Some("octocat".into()),
                uri_host: Some("github.com".into()),
                kind: ItemKind::Login,
                folder: Some(work.id.clone()),
                org: None,
                has_totp: false,
            },
            data: VaultItemData::Login(LoginItem {
                username: Some("octocat".into()),
                password: Some("correct horse battery staple".into()),
                totp_secret: None,
                uris: vec!["https://github.com".into()],
            }),
            notes: Some("personal access tokens live in 1password".into()),
        };

        let recovery = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("i-recovery"),
                name: "Recovery codes".into(),
                username: None,
                uri_host: None,
                kind: ItemKind::Note,
                folder: Some(personal.id.clone()),
                org: None,
                has_totp: false,
            },
            data: VaultItemData::Note(NoteItem {
                body: "1111-2222\n3333-4444\n5555-6666".into(),
            }),
            notes: None,
        };

        Self {
            state: BackendState::Unlocked,
            items: vec![google, github, recovery],
            folders: vec![personal, work, shared],
            orgs: vec![acme_org],
            pending_mfa: false,
        }
    }
}

#[async_trait]
impl Backend for MockBackend {
    async fn login(&mut self, _email: &str, password: &str, _server: &str) -> Result<LoginOutcome> {
        if password != "correct" {
            return Err(Error::BadPassword);
        }
        self.pending_mfa = true;
        self.state = BackendState::LoggedOut;
        Ok(LoginOutcome::MfaRequired(vec![MfaMethod::Totp]))
    }

    async fn submit_mfa(&mut self, code: &str, _method: MfaMethod) -> Result<()> {
        if !self.pending_mfa { return Err(Error::Backend("no mfa pending".into())); }
        if code != "000000" { return Err(Error::BadMfa); }
        self.pending_mfa = false;
        *self = Self::unlocked_with_fixtures();
        Ok(())
    }

    async fn unlock(&mut self, password: &str) -> Result<()> {
        if password != "correct" { return Err(Error::BadPassword); }
        *self = Self::unlocked_with_fixtures();
        Ok(())
    }

    async fn lock(&mut self) {
        self.state = BackendState::Locked;
    }

    async fn sync(&mut self) -> Result<()> { Ok(()) }

    fn state(&self) -> BackendState { self.state }
    fn items(&self) -> &[VaultItem] { &self.items }
    fn folders(&self) -> &[Folder] { &self.folders }
    fn organizations(&self) -> &[Organization] { &self.orgs }

    async fn totp_code(&self, item_id: &ItemId) -> Result<Option<TotpCode>> {
        let item = self.items.iter().find(|i| &i.summary.id == item_id)
            .ok_or_else(|| Error::ItemNotFound(item_id.0.clone()))?;
        if !item.summary.has_totp { return Ok(None); }
        Ok(Some(TotpCode { code: "482913".into(), expires_at_unix: 9_999_999_999, period_seconds: 30 }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fixtures_have_three_items_and_two_folders_one_org() {
        let m = MockBackend::unlocked_with_fixtures();
        assert_eq!(m.items().len(), 3);
        assert_eq!(m.folders().len(), 3);
        assert_eq!(m.organizations().len(), 1);
        assert_eq!(m.state(), BackendState::Unlocked);
    }

    #[tokio::test]
    async fn login_with_wrong_password_returns_bad_password() {
        let mut m = MockBackend::new();
        let err = m.login("x", "nope", "srv").await.unwrap_err();
        assert!(matches!(err, Error::BadPassword));
    }

    #[tokio::test]
    async fn login_then_mfa_unlocks_the_vault() {
        let mut m = MockBackend::new();
        let outcome = m.login("x", "correct", "srv").await.unwrap();
        assert!(matches!(outcome, LoginOutcome::MfaRequired(_)));
        m.submit_mfa("000000", MfaMethod::Totp).await.unwrap();
        assert_eq!(m.state(), BackendState::Unlocked);
        assert_eq!(m.items().len(), 3);
    }

    #[tokio::test]
    async fn totp_code_for_item_with_totp_is_some() {
        let m = MockBackend::unlocked_with_fixtures();
        let code = m.totp_code(&ItemId::new("i-google")).await.unwrap();
        assert!(code.is_some());
        let code = m.totp_code(&ItemId::new("i-github")).await.unwrap();
        assert!(code.is_none());
    }
}
