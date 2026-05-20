//! Unit tests for the adapter.

use std::collections::HashMap;

use aes::Aes256;
use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use bward_bitwarden::adapter::convert;
use bward_bitwarden::api::types::{
    Cipher, CipherType, LoginItem, LoginUri, OrganizationProfile, Profile, SyncResponse,
};
use bward_bitwarden::crypto::{EncKey, MacKey, StretchedKey};
use bward_core::VaultItemData;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

fn encrypt_type2(enc: &EncKey, mac: &MacKey, iv: [u8; 16], pt: &[u8]) -> String {
    let cipher = Aes256CbcEnc::new(enc.as_bytes().into(), &iv.into());
    let ct = cipher.encrypt_padded_vec::<Pkcs7>(pt);
    let mut hm = <HmacSha256 as KeyInit>::new_from_slice(mac.as_bytes()).unwrap();
    hm.update(&iv);
    hm.update(&ct);
    let tag = hm.finalize().into_bytes();
    format!(
        "2.{}|{}|{}",
        base64::engine::general_purpose::STANDARD.encode(iv),
        base64::engine::general_purpose::STANDARD.encode(&ct),
        base64::engine::general_purpose::STANDARD.encode(&tag)
    )
}

fn fixture_user_key() -> StretchedKey {
    StretchedKey::new(
        EncKey::from_bytes([0x11u8; 32]),
        MacKey::from_bytes([0x22u8; 32]),
    )
}

fn empty_profile() -> Profile {
    Profile {
        id: "u".into(),
        email: "me@x".into(),
        key: "2.placeholder".into(),
        private_key: None,
        security_stamp: "s".into(),
        organizations: vec![],
        providers: vec![],
        provider_organizations: vec![],
        master_password_hint: None,
        culture: "en-US".into(),
        two_factor_enabled: false,
        email_verified: true,
        force_password_reset: false,
        avatar_color: None,
        name: None,
    }
}

fn empty_sync(profile: Profile) -> SyncResponse {
    SyncResponse {
        profile,
        folders: vec![],
        collections: vec![],
        ciphers: vec![],
        domains: None,
        policies: vec![],
        sends: vec![],
    }
}

fn make_cipher(kind: CipherType, name: String) -> Cipher {
    Cipher {
        id: "c1".into(),
        kind,
        name,
        notes: None,
        folder_id: None,
        organization_id: None,
        login: None,
        secure_note: None,
        card: None,
        identity: None,
        fields: vec![],
        password_history: vec![],
        favorite: false,
        reprompt: 0,
        edit: true,
        view_password: true,
        organization_use_totp: false,
        revision_date: "2026-01-01T00:00:00Z".into(),
        deleted_date: None,
        creation_date: "2026-01-01T00:00:00Z".into(),
        key: None,
        collection_ids: vec![],
        attachments: vec![],
        permissions: None,
    }
}

#[test]
fn login_cipher_with_password_decrypts() {
    let user = fixture_user_key();
    let iv = [0x33u8; 16];
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Google"),
    );
    cipher.login = Some(LoginItem {
        username: Some(encrypt_type2(&user.enc, &user.mac, iv, b"me@example.com")),
        password: Some(encrypt_type2(&user.enc, &user.mac, iv, b"hunter2")),
        password_revision_date: None,
        totp: Some(encrypt_type2(&user.enc, &user.mac, iv, b"JBSWY3DPEHPK3PXP")),
        uris: vec![LoginUri {
            uri: Some(encrypt_type2(
                &user.enc,
                &user.mac,
                iv,
                b"https://accounts.google.com",
            )),
            match_kind: None,
            uri_checksum: None,
        }],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });
    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(cipher);

    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.items.len(), 1);
    let item = &decrypted.items[0];
    assert_eq!(item.summary.name, "Google");
    assert_eq!(item.summary.username.as_deref(), Some("me@example.com"));
    assert_eq!(
        item.summary.uri_host.as_deref(),
        Some("accounts.google.com")
    );
    assert!(item.summary.has_totp);
    match &item.data {
        VaultItemData::Login(l) => {
            assert_eq!(l.password.as_deref(), Some("hunter2"));
            assert_eq!(l.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        }
        other => panic!("expected Login, got {other:?}"),
    }
}

#[test]
fn decrypt_cipher_sets_favorite_and_deleted_flags() {
    let user = fixture_user_key();
    let iv = [0x44u8; 16];

    // First cipher: favorite=true, not deleted
    let mut fav_cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Fav"),
    );
    fav_cipher.id = "c-fav".into();
    fav_cipher.favorite = true;
    // CipherType::Login requires login: Some(..) for the adapter to emit a Login item
    fav_cipher.login = Some(LoginItem {
        username: None,
        password: None,
        password_revision_date: None,
        totp: None,
        uris: vec![],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });

    // Second cipher: not favorite, deleted
    let mut del_cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Del"),
    );
    del_cipher.id = "c-del".into();
    del_cipher.deleted_date = Some("2026-05-19T00:00:00Z".into());
    del_cipher.login = Some(LoginItem {
        username: None,
        password: None,
        password_revision_date: None,
        totp: None,
        uris: vec![],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });

    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(fav_cipher);
    sync.ciphers.push(del_cipher);

    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.items.len(), 2);

    let fav_item = decrypted
        .items
        .iter()
        .find(|i| i.summary.name == "Fav")
        .expect("Fav cipher missing");
    assert!(fav_item.summary.favorite, "favorite should be true");
    assert!(!fav_item.summary.deleted, "deleted should be false");

    let del_item = decrypted
        .items
        .iter()
        .find(|i| i.summary.name == "Del")
        .expect("Del cipher missing");
    assert!(del_item.summary.deleted, "deleted should be true");
    assert!(!del_item.summary.favorite, "favorite should be false");
}

#[test]
fn org_cipher_without_matching_key_is_skipped() {
    let user = fixture_user_key();
    let iv = [0u8; 16];
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Org Item"),
    );
    cipher.organization_id = Some("org-1".into());
    cipher.login = Some(LoginItem {
        username: None,
        password: None,
        password_revision_date: None,
        totp: None,
        uris: vec![],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });
    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(cipher);
    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.items.len(), 0);
}

#[test]
fn cipher_with_per_cipher_key_is_skipped() {
    let user = fixture_user_key();
    let iv = [0u8; 16];
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"x"),
    );
    cipher.key = Some("2.percipherkey".into());
    cipher.login = Some(LoginItem {
        username: None,
        password: None,
        password_revision_date: None,
        totp: None,
        uris: vec![],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });
    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(cipher);
    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.items.len(), 0);
}

#[test]
fn cipher_with_unknown_type_is_skipped() {
    let user = fixture_user_key();
    let iv = [0u8; 16];
    let cipher = make_cipher(
        CipherType::Other(99),
        encrypt_type2(&user.enc, &user.mac, iv, b"SSH Key"),
    );
    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(cipher);
    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.items.len(), 0);
}

#[test]
fn folder_with_encrypted_name_decrypts() {
    let user = fixture_user_key();
    let iv = [0u8; 16];
    let folder = bward_bitwarden::api::types::Folder {
        id: "f1".into(),
        name: encrypt_type2(&user.enc, &user.mac, iv, b"Personal"),
        revision_date: "2026-01-01T00:00:00Z".into(),
    };
    let mut sync = empty_sync(empty_profile());
    sync.folders.push(folder);
    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.folders.len(), 1);
    assert_eq!(decrypted.folders[0].name, "Personal");
}

#[test]
fn draft_to_request_login_encrypts_recoverable_fields() {
    use bward_bitwarden::adapter::draft_to_request;
    use bward_bitwarden::crypto::EncString;
    use bward_core::{ItemDraft, ItemDraftData, ItemKind, LoginDraft};
    use std::collections::HashMap;

    let user = fixture_user_key();
    let draft = ItemDraft {
        name: "Google".into(),
        kind: ItemKind::Login,
        folder: None,
        org: None,
        notes: None,
        favorite: false,
        data: ItemDraftData::Login(LoginDraft {
            username: Some("me@example.com".into()),
            password: Some("hunter2".into()),
            totp: None,
            uris: vec!["https://google.com".into()],
        }),
    };
    let req = draft_to_request(&draft, &user, &HashMap::new()).unwrap();
    assert_eq!(req.kind, 1);

    let name_es = EncString::parse(&req.name).unwrap();
    let name = String::from_utf8(name_es.decrypt_symmetric(&user).unwrap()).unwrap();
    assert_eq!(name, "Google");

    let login = req.login.unwrap();
    let pw_es = EncString::parse(login.password.as_ref().unwrap()).unwrap();
    let pw = String::from_utf8(pw_es.decrypt_symmetric(&user).unwrap()).unwrap();
    assert_eq!(pw, "hunter2");
}

#[test]
fn draft_to_request_missing_org_key_errors() {
    use bward_bitwarden::adapter::draft_to_request;
    use bward_core::{ItemDraft, ItemDraftData, ItemKind, LoginDraft, OrgId};
    use std::collections::HashMap;

    let user = fixture_user_key();
    let draft = ItemDraft {
        name: "x".into(),
        kind: ItemKind::Login,
        folder: None,
        org: Some(OrgId("org-1".into())),
        notes: None,
        favorite: false,
        data: ItemDraftData::Login(LoginDraft::default()),
    };
    let err = draft_to_request(&draft, &user, &HashMap::new());
    assert!(err.is_err());
}

#[test]
fn draft_to_request_note_maps_to_kind_2() {
    use bward_bitwarden::adapter::draft_to_request;
    use bward_core::{ItemDraft, ItemDraftData, ItemKind};
    use std::collections::HashMap;

    let user = fixture_user_key();
    let draft = ItemDraft {
        name: "Note".into(),
        kind: ItemKind::Note,
        folder: None,
        org: None,
        notes: Some("secret note".into()),
        favorite: false,
        data: ItemDraftData::Note,
    };
    let req = draft_to_request(&draft, &user, &HashMap::new()).unwrap();
    assert_eq!(req.kind, 2);
    assert!(req.secure_note.is_some());
    assert!(req.notes.is_some());
}

#[test]
fn draft_to_request_card_maps_to_kind_3() {
    use bward_bitwarden::adapter::draft_to_request;
    use bward_bitwarden::crypto::EncString;
    use bward_core::{CardDraft, ItemDraft, ItemDraftData, ItemKind};
    use std::collections::HashMap;

    let user = fixture_user_key();
    let draft = ItemDraft {
        name: "Visa".into(),
        kind: ItemKind::Card,
        folder: None,
        org: None,
        notes: None,
        favorite: false,
        data: ItemDraftData::Card(CardDraft {
            cardholder: Some("Jane Doe".into()),
            brand: Some("Visa".into()),
            number: Some("4111111111111111".into()),
            exp_month: Some("12".into()),
            exp_year: Some("2030".into()),
            cvv: Some("123".into()),
        }),
    };
    let req = draft_to_request(&draft, &user, &HashMap::new()).unwrap();
    assert_eq!(req.kind, 3);
    assert!(req.login.is_none());
    let card = req.card.unwrap();
    let num_es = EncString::parse(card.number.as_ref().unwrap()).unwrap();
    let num = String::from_utf8(num_es.decrypt_symmetric(&user).unwrap()).unwrap();
    assert_eq!(num, "4111111111111111");
}

#[test]
fn draft_to_request_identity_maps_to_kind_4() {
    use bward_bitwarden::adapter::draft_to_request;
    use bward_bitwarden::crypto::EncString;
    use bward_core::{IdentityDraft, ItemDraft, ItemDraftData, ItemKind};
    use std::collections::HashMap;

    let user = fixture_user_key();
    let draft = ItemDraft {
        name: "Me".into(),
        kind: ItemKind::Identity,
        folder: None,
        org: None,
        notes: None,
        favorite: false,
        data: ItemDraftData::Identity(IdentityDraft {
            title: Some("Mr".into()),
            first_name: Some("John".into()),
            last_name: Some("Smith".into()),
            email: Some("john@example.com".into()),
            phone: None,
            address: Some("1 Main St".into()),
        }),
    };
    let req = draft_to_request(&draft, &user, &HashMap::new()).unwrap();
    assert_eq!(req.kind, 4);
    assert!(req.card.is_none());
    let id = req.identity.unwrap();
    let fn_es = EncString::parse(id.first_name.as_ref().unwrap()).unwrap();
    let first = String::from_utf8(fn_es.decrypt_symmetric(&user).unwrap()).unwrap();
    assert_eq!(first, "John");
    let addr_es = EncString::parse(id.address1.as_ref().unwrap()).unwrap();
    let addr = String::from_utf8(addr_es.decrypt_symmetric(&user).unwrap()).unwrap();
    assert_eq!(addr, "1 Main St");
    // phone was None → stays None
    assert!(id.phone.is_none());
}

#[test]
fn org_passes_through_with_plaintext_name() {
    let user = fixture_user_key();
    let mut profile = empty_profile();
    profile.organizations.push(OrganizationProfile {
        id: "org-1".into(),
        name: "Acme".into(),
        key: "4.wrappedkey".into(),
        enabled: true,
        status: 2,
        kind: 0,
        seats: None,
        max_collections: None,
        use_groups: false,
        use_directory: false,
        use_events: false,
        use_totp: false,
        use_2fa: false,
        use_api: false,
        use_sso: false,
        use_key_connector: false,
        use_scim: false,
        use_custom_permissions: false,
        use_reset_password: false,
        use_policies: false,
        permissions: None,
        family_sponsorship_friendly_name: None,
        family_sponsorship_available: false,
        plan_product_type: 0,
        sso_bound: false,
        identifier: None,
        reset_password_enrolled: false,
        user_id: None,
        product_tier_type: 0,
    });
    let sync = empty_sync(profile);
    let decrypted = convert(&sync, &user, &HashMap::new());
    assert_eq!(decrypted.organizations.len(), 1);
    assert_eq!(decrypted.organizations[0].name, "Acme");
}
