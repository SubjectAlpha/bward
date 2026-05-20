//! Write-only request types for cipher create/update.
//! Mirrors Bitwarden's CipherRequestModel (camelCase, writable fields only).

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherRequest {
    #[serde(rename = "type")]
    pub kind: u8,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    pub favorite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<LoginRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_note: Option<SecureNoteRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<CardRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityRequest>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldRequest>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<LoginUriRequest>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginUriRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_kind: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecureNoteRequest {
    #[serde(rename = "type")]
    pub kind: u8, // always 0
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passport_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_number: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldRequest {
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_request_serializes_camelcase_with_type_field() {
        let req = CipherRequest {
            kind: 1,
            name: "2.encname".into(),
            notes: None,
            folder_id: None,
            organization_id: None,
            favorite: false,
            login: Some(LoginRequest {
                username: Some("2.encuser".into()),
                password: Some("2.encpass".into()),
                totp: None,
                uris: vec![LoginUriRequest {
                    uri: Some("2.encuri".into()),
                    match_kind: None,
                }],
            }),
            secure_note: None,
            card: None,
            identity: None,
            fields: vec![],
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["type"], 1);
        assert_eq!(json["name"], "2.encname");
        assert_eq!(json["login"]["username"], "2.encuser");
        assert_eq!(json["login"]["password"], "2.encpass");
        assert!(json["login"].get("totp").is_none());
        assert_eq!(json["login"]["uris"][0]["uri"], "2.encuri");
    }

    #[test]
    fn empty_optional_fields_are_omitted() {
        let req = CipherRequest {
            kind: 2,
            name: "2.note".into(),
            notes: Some("2.body".into()),
            folder_id: None,
            organization_id: None,
            favorite: false,
            login: None,
            secure_note: Some(SecureNoteRequest { kind: 0 }),
            card: None,
            identity: None,
            fields: vec![],
        };
        let json = serde_json::to_value(&req).unwrap();
        assert!(json.get("folderId").is_none());
        assert!(json.get("organizationId").is_none());
        assert!(json.get("login").is_none());
        assert!(json.get("card").is_none());
        assert!(json.get("fields").is_none());
        assert_eq!(json["secureNote"]["type"], 0);
    }

    #[test]
    fn card_request_uses_camelcase_keys() {
        let req = CardRequest {
            cardholder_name: Some("2.holder".into()),
            brand: None,
            number: Some("2.num".into()),
            exp_month: Some("2.mo".into()),
            exp_year: Some("2.yr".into()),
            code: Some("2.cvv".into()),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["cardholderName"], "2.holder");
        assert_eq!(json["expMonth"], "2.mo");
        assert!(json.get("brand").is_none());
    }

    #[test]
    fn login_uri_match_renamed_to_match() {
        let u = LoginUriRequest {
            uri: Some("2.u".into()),
            match_kind: Some(3),
        };
        let json = serde_json::to_value(&u).unwrap();
        assert_eq!(json["match"], 3);
        assert!(json.get("matchKind").is_none());
    }
}
