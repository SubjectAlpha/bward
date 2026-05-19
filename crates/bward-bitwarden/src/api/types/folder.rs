//! Folder, Collection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Folder {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub revision_date: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Collection {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub hide_passwords: bool,
    #[serde(default)]
    pub manage: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_deserializes() {
        let json = r#"{"Id":"f1","Name":"2.encname","RevisionDate":"2026-01-01T00:00:00Z"}"#;
        let f: Folder = serde_json::from_str(json).unwrap();
        assert_eq!(f.id, "f1");
        assert_eq!(f.name, "2.encname");
    }

    #[test]
    fn collection_deserializes_with_minimal_fields() {
        let json = r#"{"Id":"c1","OrganizationId":"o1","Name":"2.coll"}"#;
        let c: Collection = serde_json::from_str(json).unwrap();
        assert_eq!(c.id, "c1");
        assert!(!c.read_only);
        assert!(!c.manage);
    }
}
