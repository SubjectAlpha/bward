use serde::{Deserialize, Serialize};

use bward_core::{
    BackendState, Folder, ItemId, MfaMethod, Organization, VaultItemSummary,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Field {
    Username,
    Password,
    NoteBody,
    CardNumber,
    CardCvv,
    CardExpiry,
    IdentityField(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Status,
    Login { email: String, server: String, password: String },
    SubmitMfa { code: String, method: MfaMethod },
    Unlock { password: String },
    Lock,
    Sync,
    ListItems,
    ListFolders,
    ListOrganizations,
    GetSecret { item_id: ItemId, field: Field },
    GetTotp { item_id: ItemId },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Ok,
    State(BackendState),
    MfaRequired(Vec<MfaMethod>),
    Items(Vec<VaultItemSummary>),
    Folders(Vec<Folder>),
    Organizations(Vec<Organization>),
    Secret(String),
    Totp { code: String, expires_at_unix: u64, period_seconds: u32 },
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrips_through_json() {
        let req = Request::Login {
            email: "me@x".into(),
            server: "https://vault.bitwarden.com".into(),
            password: "hunter2".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn response_state_unlocked_roundtrips() {
        let resp = Response::State(BackendState::Unlocked);
        let json = serde_json::to_string(&resp).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, resp);
    }
}
