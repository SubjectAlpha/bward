//! Cipher and its sub-item types.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherType {
    Login,      // 1
    SecureNote, // 2
    Card,       // 3
    Identity,   // 4
    Other(u8),  // forward compat — preserve unknown type IDs
}

impl CipherType {
    pub fn from_id(id: u8) -> Self {
        match id {
            1 => Self::Login,
            2 => Self::SecureNote,
            3 => Self::Card,
            4 => Self::Identity,
            other => Self::Other(other),
        }
    }

    pub fn id(&self) -> u8 {
        match *self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::Other(n) => n,
        }
    }
}

impl<'de> Deserialize<'de> for CipherType {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let id = u8::deserialize(d)?;
        Ok(Self::from_id(id))
    }
}

impl Serialize for CipherType {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.id().serialize(s)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Cipher {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: CipherType,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub login: Option<LoginItem>,
    #[serde(default)]
    pub secure_note: Option<SecureNoteItem>,
    #[serde(default)]
    pub card: Option<CardItem>,
    #[serde(default)]
    pub identity: Option<IdentityItem>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub fields: Vec<CipherField>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub password_history: Vec<PasswordHistory>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: u8,
    #[serde(default)]
    pub edit: bool,
    #[serde(default)]
    pub view_password: bool,
    #[serde(default)]
    pub organization_use_totp: bool,
    #[serde(default)]
    pub revision_date: String,
    #[serde(default)]
    pub deleted_date: Option<String>,
    #[serde(default)]
    pub creation_date: String,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub collection_ids: Vec<String>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub permissions: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginItem {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub password_revision_date: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub uris: Vec<LoginUri>,
    #[serde(default)]
    pub autofill_on_page_load: Option<bool>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub fido2_credentials: Vec<Fido2Credential>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginUri {
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default, rename = "match")]
    pub match_kind: Option<u8>,
    #[serde(default)]
    pub uri_checksum: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureNoteItem {
    #[serde(default, rename = "type")]
    pub kind: u8,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardItem {
    #[serde(default)]
    pub cardholder_name: Option<String>,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub number: Option<String>,
    #[serde(default)]
    pub exp_month: Option<String>,
    #[serde(default)]
    pub exp_year: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityItem {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub address1: Option<String>,
    #[serde(default)]
    pub address2: Option<String>,
    #[serde(default)]
    pub address3: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub ssn: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub passport_number: Option<String>,
    #[serde(default)]
    pub license_number: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherField {
    #[serde(default, rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub linked_id: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistory {
    #[serde(default)]
    pub last_used_date: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub id: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub size: String,
    #[serde(default)]
    pub size_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Fido2Credential {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: Option<String>,
    pub counter: String,
    pub user_handle: String,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub user_display_name: Option<String>,
    pub discoverable: String,
    pub creation_date: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_type_deserializes_as_int() {
        assert_eq!(
            serde_json::from_str::<CipherType>("1").unwrap(),
            CipherType::Login
        );
        assert_eq!(
            serde_json::from_str::<CipherType>("4").unwrap(),
            CipherType::Identity
        );
    }

    #[test]
    fn unknown_cipher_type_is_preserved_as_other() {
        let unknown: CipherType = serde_json::from_str("99").unwrap();
        assert_eq!(unknown, CipherType::Other(99));
        let json = serde_json::to_string(&unknown).unwrap();
        assert_eq!(json, "99");
    }

    #[test]
    fn deleted_date_deserializes_from_camelcase() {
        let json = r#"{"id":"c1","type":1,"name":"2.n","deletedDate":"2026-05-20T00:00:00Z"}"#;
        let c: Cipher = serde_json::from_str(json).unwrap();
        assert_eq!(c.deleted_date.as_deref(), Some("2026-05-20T00:00:00Z"));
        // ...and a live cipher (no deletedDate) parses to None.
        let live = r#"{"id":"c2","type":1,"name":"2.n"}"#;
        let c: Cipher = serde_json::from_str(live).unwrap();
        assert!(c.deleted_date.is_none());
    }

    #[test]
    fn login_cipher_with_password() {
        let json = r#"{
            "id":"c1","type":1,"name":"2.name",
            "login":{"username":"2.user","password":"2.pass","uris":[]}
        }"#;
        let c: Cipher = serde_json::from_str(json).unwrap();
        assert_eq!(c.kind, CipherType::Login);
        let login = c.login.unwrap();
        assert_eq!(login.username.as_deref(), Some("2.user"));
        assert_eq!(login.password.as_deref(), Some("2.pass"));
    }

    #[test]
    fn note_cipher_minimal() {
        let json = r#"{"id":"c2","type":2,"name":"2.note","secureNote":{"type":0}}"#;
        let c: Cipher = serde_json::from_str(json).unwrap();
        assert_eq!(c.kind, CipherType::SecureNote);
        assert_eq!(c.secure_note.unwrap().kind, 0);
    }

    #[test]
    fn card_cipher() {
        let json = r#"{
            "id":"c3","type":3,"name":"2.card",
            "card":{"number":"2.num","code":"2.cvv","cardholderName":"2.name"}
        }"#;
        let c: Cipher = serde_json::from_str(json).unwrap();
        let card = c.card.unwrap();
        assert_eq!(card.number.as_deref(), Some("2.num"));
        assert_eq!(card.code.as_deref(), Some("2.cvv"));
    }

    #[test]
    fn identity_cipher() {
        let json = r#"{
            "id":"c4","type":4,"name":"2.id",
            "identity":{"firstName":"2.first","email":"2.email"}
        }"#;
        let c: Cipher = serde_json::from_str(json).unwrap();
        let id = c.identity.unwrap();
        assert_eq!(id.first_name.as_deref(), Some("2.first"));
        assert_eq!(id.email.as_deref(), Some("2.email"));
    }

    #[test]
    fn login_uri_match_kind() {
        let json = r#"{"uri":"2.url","match":3}"#;
        let u: LoginUri = serde_json::from_str(json).unwrap();
        assert_eq!(u.match_kind, Some(3));
    }
}
