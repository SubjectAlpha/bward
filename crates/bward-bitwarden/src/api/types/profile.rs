//! Profile, OrganizationProfile, ProviderProfile.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub email: String,
    pub key: String,
    #[serde(default)]
    pub private_key: Option<String>,
    pub security_stamp: String,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub organizations: Vec<OrganizationProfile>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub providers: Vec<ProviderProfile>,
    #[serde(default, deserialize_with = "crate::api::types::null_as_default")]
    pub provider_organizations: Vec<OrganizationProfile>,
    #[serde(default)]
    pub master_password_hint: Option<String>,
    #[serde(default)]
    pub culture: String,
    #[serde(default)]
    pub two_factor_enabled: bool,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub force_password_reset: bool,
    #[serde(default)]
    pub avatar_color: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationProfile {
    pub id: String,
    pub name: String,
    pub key: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub status: u8,
    #[serde(default, rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub seats: Option<u32>,
    #[serde(default)]
    pub max_collections: Option<u32>,
    #[serde(default)]
    pub use_groups: bool,
    #[serde(default)]
    pub use_directory: bool,
    #[serde(default)]
    pub use_events: bool,
    #[serde(default)]
    pub use_totp: bool,
    #[serde(default, rename = "use2fa")]
    pub use_2fa: bool,
    #[serde(default)]
    pub use_api: bool,
    #[serde(default)]
    pub use_sso: bool,
    #[serde(default)]
    pub use_key_connector: bool,
    #[serde(default)]
    pub use_scim: bool,
    #[serde(default)]
    pub use_custom_permissions: bool,
    #[serde(default)]
    pub use_reset_password: bool,
    #[serde(default)]
    pub use_policies: bool,
    #[serde(default)]
    pub permissions: Option<serde_json::Value>,
    #[serde(default)]
    pub family_sponsorship_friendly_name: Option<String>,
    #[serde(default)]
    pub family_sponsorship_available: bool,
    #[serde(default)]
    pub plan_product_type: u8,
    #[serde(default)]
    pub sso_bound: bool,
    #[serde(default)]
    pub identifier: Option<String>,
    #[serde(default)]
    pub reset_password_enrolled: bool,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub product_tier_type: u8,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderProfile {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub status: u8,
    #[serde(default)]
    pub permissions: Option<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_deserializes_minimal_fields() {
        let json = r#"{
            "id":"abc","email":"me@x","key":"2.xxx","securityStamp":"stamp"
        }"#;
        let p: Profile = serde_json::from_str(json).unwrap();
        assert_eq!(p.id, "abc");
        assert!(p.organizations.is_empty());
        assert!(p.private_key.is_none());
    }

    #[test]
    fn organization_profile_deserializes() {
        let json = r#"{
            "id":"org1","name":"Acme","key":"4.xxx","enabled":true,"status":1,"type":2
        }"#;
        let o: OrganizationProfile = serde_json::from_str(json).unwrap();
        assert_eq!(o.id, "org1");
        assert_eq!(o.name, "Acme");
        assert!(o.enabled);
        assert_eq!(o.kind, 2);
    }
}
