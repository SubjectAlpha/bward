use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ItemId(pub String);

impl ItemId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FolderId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OrgId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendState {
    LoggedOut,
    Locked,
    Unlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MfaMethod {
    Totp,
    Email,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginOutcome {
    Unlocked,
    MfaRequired(Vec<MfaMethod>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub id: FolderId,
    pub name: String,
    pub org: Option<OrgId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: OrgId,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
}

/// A user-defined custom field on a cipher. Used in two shapes: on
/// [`VaultItem`] every `value` is populated; on [`VaultItemSummary`] the values
/// of `hidden` fields are `None` (kept secret, fetched on demand) while text
/// values are carried for direct display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: Option<String>,
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemSummary {
    pub id: ItemId,
    pub name: String,
    pub username: Option<String>,
    /// Host of the first login URI — shown in the list column and searched.
    pub uri_host: Option<String>,
    /// Hosts of every login URI (the first equals `uri_host`); the detail pane
    /// lists one copyable entry per host.
    #[serde(default)]
    pub uri_hosts: Vec<String>,
    pub kind: ItemKind,
    pub folder: Option<FolderId>,
    pub org: Option<OrgId>,
    pub has_totp: bool,
    #[serde(default)]
    pub has_notes: bool,
    /// Custom-field metadata for the detail pane: names + hidden flags, with
    /// text values inline and hidden values omitted (`value: None`).
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    /// Bitwarden "master password re-prompt" flag — the user must re-enter their
    /// master password before this item's secrets are revealed or copied.
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginItem {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub uris: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteItem {
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardItem {
    pub cardholder: Option<String>,
    pub number: Option<String>,
    pub brand: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub cvv: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityItem {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    pub summary: VaultItemSummary,
    pub data: VaultItemData,
    pub notes: Option<String>,
    /// All custom fields with values populated (including hidden ones).
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
}

impl VaultItem {
    /// Build an editable draft from a decrypted item. Pure, infallible.
    /// The note body of a Note item lives in `notes` (matching D3's design).
    pub fn to_draft(&self) -> ItemDraft {
        let data = match &self.data {
            VaultItemData::Login(l) => ItemDraftData::Login(LoginDraft {
                username: l.username.clone(),
                password: l.password.clone(),
                totp: l.totp_secret.clone(),
                uris: l.uris.clone(),
            }),
            VaultItemData::Note(_) => ItemDraftData::Note,
            VaultItemData::Card(c) => ItemDraftData::Card(CardDraft {
                cardholder: c.cardholder.clone(),
                brand: c.brand.clone(),
                number: c.number.clone(),
                exp_month: c.exp_month.clone(),
                exp_year: c.exp_year.clone(),
                cvv: c.cvv.clone(),
            }),
            VaultItemData::Identity(i) => ItemDraftData::Identity(IdentityDraft {
                title: i.title.clone(),
                first_name: i.first_name.clone(),
                last_name: i.last_name.clone(),
                email: i.email.clone(),
                phone: i.phone.clone(),
                address: i.address.clone(),
            }),
        };
        ItemDraft {
            name: self.summary.name.clone(),
            kind: self.summary.kind,
            folder: self.summary.folder.clone(),
            org: self.summary.org.clone(),
            notes: self.notes.clone(),
            favorite: self.summary.favorite,
            data,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultItemData {
    Login(LoginItem),
    Note(NoteItem),
    Card(CardItem),
    Identity(IdentityItem),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub expires_at_unix: u64,
    pub period_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDraft {
    pub name: String,
    pub kind: ItemKind,
    pub folder: Option<FolderId>,
    pub org: Option<OrgId>,
    pub notes: Option<String>,
    pub favorite: bool,
    pub data: ItemDraftData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemDraftData {
    Login(LoginDraft),
    Note,
    Card(CardDraft),
    Identity(IdentityDraft),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LoginDraft {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CardDraft {
    pub cardholder: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub cvv: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IdentityDraft {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address: Option<String>,
}

#[cfg(test)]
mod draft_tests {
    use super::*;

    #[test]
    fn vault_item_to_draft_login_preserves_fields() {
        let item = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("x"),
                name: "Google".into(),
                username: Some("me".into()),
                uri_host: Some("google.com".into()),
                uri_hosts: vec!["google.com".into()],
                kind: ItemKind::Login,
                folder: Some(FolderId("f1".into())),
                org: None,
                has_totp: true,
                has_notes: true,
                custom_fields: vec![],
                reprompt: false,
                favorite: true,
                deleted: false,
            },
            data: VaultItemData::Login(LoginItem {
                username: Some("me".into()),
                password: Some("pw".into()),
                totp_secret: Some("SEED".into()),
                uris: vec!["https://google.com".into()],
            }),
            notes: Some("n".into()),
            custom_fields: vec![],
        };
        let d = item.to_draft();
        assert_eq!(d.name, "Google");
        assert_eq!(d.kind, ItemKind::Login);
        assert_eq!(d.folder, Some(FolderId("f1".into())));
        assert!(d.favorite);
        assert_eq!(d.notes, Some("n".into()));
        match d.data {
            ItemDraftData::Login(l) => {
                assert_eq!(l.password, Some("pw".into()));
                assert_eq!(l.totp, Some("SEED".into()));
                assert_eq!(l.uris, vec!["https://google.com".to_string()]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn vault_item_to_draft_note_uses_notes_field() {
        let item = VaultItem {
            summary: VaultItemSummary {
                id: ItemId::new("x"),
                name: "Codes".into(),
                username: None,
                uri_host: None,
                uri_hosts: vec![],
                kind: ItemKind::Note,
                folder: None,
                org: None,
                has_totp: false,
                has_notes: true,
                custom_fields: vec![],
                reprompt: false,
                favorite: false,
                deleted: false,
            },
            data: VaultItemData::Note(NoteItem {
                body: "secret".into(),
            }),
            notes: Some("secret".into()),
            custom_fields: vec![],
        };
        let d = item.to_draft();
        assert_eq!(d.kind, ItemKind::Note);
        assert!(matches!(d.data, ItemDraftData::Note));
        assert_eq!(d.notes, Some("secret".into()));
    }

    #[test]
    fn item_draft_login_serde_roundtrip() {
        let d = ItemDraft {
            name: "Google".into(),
            kind: ItemKind::Login,
            folder: None,
            org: None,
            notes: Some("a note".into()),
            favorite: true,
            data: ItemDraftData::Login(LoginDraft {
                username: Some("me@x".into()),
                password: Some("hunter2".into()),
                totp: None,
                uris: vec!["https://google.com".into()],
            }),
        };
        let json = serde_json::to_string(&d).unwrap();
        let back: ItemDraft = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn item_draft_note_has_no_data_fields() {
        let d = ItemDraft {
            name: "Note".into(),
            kind: ItemKind::Note,
            folder: None,
            org: None,
            notes: Some("body".into()),
            favorite: false,
            data: ItemDraftData::Note,
        };
        let json = serde_json::to_string(&d).unwrap();
        let back: ItemDraft = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn card_draft_default_is_all_none() {
        let c = CardDraft::default();
        assert!(c.number.is_none());
        assert!(c.cvv.is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_id_roundtrip_serde() {
        let id = ItemId::new("abc");
        let s = serde_json::to_string(&id).unwrap();
        assert_eq!(s, "\"abc\"");
        let back: ItemId = serde_json::from_str(&s).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn vault_item_summary_serde_roundtrip() {
        let s = VaultItemSummary {
            id: ItemId::new("1"),
            name: "Google".into(),
            username: Some("me@x".into()),
            uri_host: Some("accounts.google.com".into()),
            uri_hosts: vec!["accounts.google.com".into()],
            kind: ItemKind::Login,
            folder: None,
            org: None,
            has_totp: true,
            has_notes: false,
            custom_fields: vec![],
            reprompt: false,
            favorite: false,
            deleted: false,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: VaultItemSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn login_outcome_mfa_variant_serializes() {
        let o = LoginOutcome::MfaRequired(vec![MfaMethod::Totp, MfaMethod::Email]);
        let json = serde_json::to_string(&o).unwrap();
        assert!(json.contains("MfaRequired"));
        assert!(json.contains("Totp"));
        let back: LoginOutcome = serde_json::from_str(&json).unwrap();
        assert_eq!(back, o);
    }
}
