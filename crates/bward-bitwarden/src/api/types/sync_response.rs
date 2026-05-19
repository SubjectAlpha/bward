//! SyncResponse aggregate type.

use serde::{Deserialize, Serialize};

use crate::api::types::cipher::Cipher;
use crate::api::types::folder::{Collection, Folder};
use crate::api::types::misc::{Domains, Policy, Send};
use crate::api::types::profile::Profile;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SyncResponse {
    pub profile: Profile,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub collections: Vec<Collection>,
    #[serde(default)]
    pub ciphers: Vec<Cipher>,
    #[serde(default)]
    pub domains: Option<Domains>,
    #[serde(default)]
    pub policies: Vec<Policy>,
    #[serde(default)]
    pub sends: Vec<Send>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_response_with_just_profile() {
        let json = r#"{
            "Profile":{"Id":"u1","Email":"me@x","Key":"2.key","SecurityStamp":"s"}
        }"#;
        let r: SyncResponse = serde_json::from_str(json).unwrap();
        assert_eq!(r.profile.email, "me@x");
        assert!(r.folders.is_empty());
        assert!(r.ciphers.is_empty());
    }
}
