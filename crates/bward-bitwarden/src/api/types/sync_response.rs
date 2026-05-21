//! SyncResponse aggregate type.

use serde::{Deserialize, Serialize};

use crate::api::types::cipher::Cipher;
use crate::api::types::folder::{Collection, Folder};
use crate::api::types::misc::{Domains, Policy, Send};
use crate::api::types::profile::Profile;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    pub profile: Profile,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub folders: Vec<Folder>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub collections: Vec<Collection>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub ciphers: Vec<Cipher>,
    #[serde(default)]
    pub domains: Option<Domains>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub policies: Vec<Policy>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub sends: Vec<Send>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_response_with_just_profile() {
        let json = r#"{
            "profile":{"id":"u1","email":"me@x","key":"2.key","securityStamp":"s"}
        }"#;
        let r: SyncResponse = serde_json::from_str(json).unwrap();
        assert_eq!(r.profile.email, "me@x");
        assert!(r.folders.is_empty());
        assert!(r.ciphers.is_empty());
    }

    #[test]
    fn null_arrays_deserialize_as_empty() {
        // Bitwarden sends `null` (not `[]`) for some empty arrays.
        let json = r#"{
            "profile":{"id":"u1","email":"me@x","key":"2.key","securityStamp":"s",
                       "organizations":null,"providers":null},
            "folders":null,"collections":null,"ciphers":null,
            "policies":null,"sends":null
        }"#;
        let r: SyncResponse = serde_json::from_str(json).unwrap();
        assert!(r.folders.is_empty());
        assert!(r.collections.is_empty());
        assert!(r.ciphers.is_empty());
        assert!(r.policies.is_empty());
        assert!(r.sends.is_empty());
        assert!(r.profile.organizations.is_empty());
    }
}
