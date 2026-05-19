//! Send, Policy, Domains.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Send {
    pub id: String,
    pub access_id: String,
    #[serde(default, rename = "Type")]
    pub kind: u8,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    pub key: String,
    #[serde(default)]
    pub max_access_count: Option<u32>,
    #[serde(default)]
    pub access_count: u32,
    #[serde(default)]
    pub revision_date: String,
    #[serde(default)]
    pub expiration_date: Option<String>,
    #[serde(default)]
    pub deletion_date: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
    #[serde(default)]
    pub text: Option<SendText>,
    #[serde(default)]
    pub file: Option<SendFile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SendText {
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SendFile {
    #[serde(default)]
    pub id: Option<String>,
    pub file_name: String,
    #[serde(default)]
    pub size: String,
    #[serde(default)]
    pub size_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Domains {
    #[serde(default)]
    pub equivalent_domains: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pub global_equivalent_domains: Vec<GlobalEquivalentDomain>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct GlobalEquivalentDomain {
    #[serde(default, rename = "Type")]
    pub kind: u8,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub excluded: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Policy {
    pub id: String,
    pub organization_id: String,
    #[serde(rename = "Type")]
    pub kind: u8,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
    #[serde(default)]
    pub enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_text_minimal() {
        let json = r#"{
            "Id":"s1","AccessId":"a1","Type":0,"Name":"2.name","Key":"2.key",
            "Text":{"Text":"2.body","Hidden":false}
        }"#;
        let s: Send = serde_json::from_str(json).unwrap();
        assert_eq!(s.kind, 0);
        assert!(s.text.is_some());
    }

    #[test]
    fn policy_deserializes() {
        let json = r#"{"Id":"p1","OrganizationId":"o1","Type":2,"Enabled":true}"#;
        let p: Policy = serde_json::from_str(json).unwrap();
        assert_eq!(p.kind, 2);
        assert!(p.enabled);
    }

    #[test]
    fn global_equivalent_domains_deserializes() {
        let json = r#"{"Type":1,"Domains":["google.com","gmail.com"],"Excluded":false}"#;
        let g: GlobalEquivalentDomain = serde_json::from_str(json).unwrap();
        assert_eq!(g.domains.len(), 2);
    }
}
