//! Unit tests for the adapter.

use std::collections::HashMap;

use aes::Aes256;
use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use bward_bitwarden::adapter::convert;
use bward_bitwarden::api::types::{
    Cipher, CipherField, CipherType, LoginItem, LoginUri, OrganizationProfile, Profile,
    SyncResponse,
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
        base64::engine::general_purpose::STANDARD.encode(tag)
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
fn cipher_with_undecryptable_per_cipher_key_is_skipped() {
    let user = fixture_user_key();
    let iv = [0u8; 16];
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"x"),
    );
    // Not a parseable EncString → the cipher key can't be unwrapped → skip.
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

/// A 64-byte per-cipher key wrapped under the user key, with all fields
/// encrypted under that per-cipher key — Bitwarden's "cipher key encryption".
#[test]
fn cipher_with_valid_per_cipher_key_decrypts() {
    let user = fixture_user_key();
    let iv = [0x33u8; 16];

    // The per-cipher key: 32 bytes enc + 32 bytes mac.
    let cipher_enc = EncKey::from_bytes([0x44u8; 32]);
    let cipher_mac = MacKey::from_bytes([0x55u8; 32]);
    let mut key_bytes = [0u8; 64];
    key_bytes[..32].copy_from_slice(&[0x44u8; 32]);
    key_bytes[32..].copy_from_slice(&[0x55u8; 32]);

    // The cipher's `key` is the 64-byte key wrapped under the *user* key.
    let wrapped_key = encrypt_type2(&user.enc, &user.mac, iv, &key_bytes);

    // Every field is encrypted under the *per-cipher* key.
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&cipher_enc, &cipher_mac, iv, b"Cloudflare"),
    );
    cipher.key = Some(wrapped_key);
    cipher.notes = Some(encrypt_type2(&cipher_enc, &cipher_mac, iv, b"backup codes"));
    cipher.login = Some(LoginItem {
        username: Some(encrypt_type2(&cipher_enc, &cipher_mac, iv, b"admin@corp")),
        password: Some(encrypt_type2(&cipher_enc, &cipher_mac, iv, b"s3cret")),
        password_revision_date: None,
        totp: None,
        uris: vec![LoginUri {
            uri: Some(encrypt_type2(
                &cipher_enc,
                &cipher_mac,
                iv,
                b"https://dash.cloudflare.com",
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
    assert_eq!(item.summary.name, "Cloudflare");
    assert_eq!(item.notes.as_deref(), Some("backup codes"));
    assert!(item.summary.has_notes);
    match &item.data {
        VaultItemData::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("admin@corp"));
            assert_eq!(l.password.as_deref(), Some("s3cret"));
            assert_eq!(l.uris, vec!["https://dash.cloudflare.com".to_string()]);
        }
        other => panic!("expected login, got {other:?}"),
    }
}

#[test]
fn reprompt_flag_maps_to_summary() {
    let user = fixture_user_key();
    let iv = [0u8; 16];
    let empty_login = || {
        Some(LoginItem {
            username: None,
            password: None,
            password_revision_date: None,
            totp: None,
            uris: vec![],
            autofill_on_page_load: None,
            fido2_credentials: vec![],
        })
    };
    let mut on = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Protected"),
    );
    on.id = "c-on".into();
    on.reprompt = 1;
    on.login = empty_login();
    let mut off = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Plain"),
    );
    off.id = "c-off".into();
    off.login = empty_login();

    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(on);
    sync.ciphers.push(off);
    let decrypted = convert(&sync, &user, &HashMap::new());

    let by_id = |id: &str| {
        decrypted
            .items
            .iter()
            .find(|i| i.summary.id.0 == id)
            .unwrap()
    };
    assert!(by_id("c-on").summary.reprompt);
    assert!(!by_id("c-off").summary.reprompt);
}

#[test]
fn custom_fields_decrypt_and_hidden_value_withheld_from_summary() {
    let user = fixture_user_key();
    let iv = [0x33u8; 16];
    let enc = |s: &[u8]| Some(encrypt_type2(&user.enc, &user.mac, iv, s));
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Site"),
    );
    cipher.login = Some(LoginItem {
        username: None,
        password: None,
        password_revision_date: None,
        totp: None,
        uris: vec![],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });
    cipher.fields = vec![
        CipherField {
            kind: 0, // text
            name: enc(b"API Env"),
            value: enc(b"prod"),
            linked_id: None,
        },
        CipherField {
            kind: 1, // hidden
            name: enc(b"API Key"),
            value: enc(b"sk-secret"),
            linked_id: None,
        },
        CipherField {
            kind: 3, // linked — dropped
            name: enc(b"Owner"),
            value: None,
            linked_id: Some(1),
        },
    ];
    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(cipher);
    let decrypted = convert(&sync, &user, &HashMap::new());
    let item = &decrypted.items[0];

    // Full values live on the item; the linked field is dropped.
    assert_eq!(item.custom_fields.len(), 2);
    assert_eq!(item.custom_fields[0].name, "API Env");
    assert_eq!(item.custom_fields[0].value.as_deref(), Some("prod"));
    assert!(!item.custom_fields[0].hidden);
    assert_eq!(item.custom_fields[1].name, "API Key");
    assert_eq!(item.custom_fields[1].value.as_deref(), Some("sk-secret"));
    assert!(item.custom_fields[1].hidden);

    // The summary keeps text values but withholds hidden ones.
    let sf = &item.summary.custom_fields;
    assert_eq!(sf[0].value.as_deref(), Some("prod"));
    assert_eq!(sf[1].value, None);
    assert!(sf[1].hidden);
}

#[test]
fn login_with_multiple_uris_keeps_all_hosts() {
    let user = fixture_user_key();
    let iv = [0x33u8; 16];
    let mut cipher = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Cloudflare"),
    );
    let uri = |s: &[u8]| LoginUri {
        uri: Some(encrypt_type2(&user.enc, &user.mac, iv, s)),
        match_kind: None,
        uri_checksum: None,
    };
    cipher.login = Some(LoginItem {
        username: None,
        password: None,
        password_revision_date: None,
        totp: None,
        uris: vec![
            uri(b"https://dash.cloudflare.com"),
            uri(b"https://one.dash.cloudflare.com"),
        ],
        autofill_on_page_load: None,
        fido2_credentials: vec![],
    });
    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(cipher);
    let decrypted = convert(&sync, &user, &HashMap::new());

    let s = &decrypted.items[0].summary;
    assert_eq!(s.uri_host.as_deref(), Some("dash.cloudflare.com"));
    assert_eq!(
        s.uri_hosts,
        vec![
            "dash.cloudflare.com".to_string(),
            "one.dash.cloudflare.com".to_string()
        ]
    );
}

/// The reported bug: two items with the *same name*, one using a per-cipher
/// key and one not, must both survive the sync.
#[test]
fn same_named_ciphers_with_and_without_cipher_key_both_appear() {
    let user = fixture_user_key();
    let iv = [0x33u8; 16];

    let empty_login = || {
        Some(LoginItem {
            username: None,
            password: None,
            password_revision_date: None,
            totp: None,
            uris: vec![],
            autofill_on_page_load: None,
            fido2_credentials: vec![],
        })
    };

    // Plain item (no cipher key), name "Cloudflare".
    let mut plain = make_cipher(
        CipherType::Login,
        encrypt_type2(&user.enc, &user.mac, iv, b"Cloudflare"),
    );
    plain.login = empty_login();

    // Cipher-key item, also named "Cloudflare".
    let cipher_enc = EncKey::from_bytes([0x44u8; 32]);
    let cipher_mac = MacKey::from_bytes([0x55u8; 32]);
    let mut key_bytes = [0u8; 64];
    key_bytes[..32].copy_from_slice(&[0x44u8; 32]);
    key_bytes[32..].copy_from_slice(&[0x55u8; 32]);
    let mut keyed = make_cipher(
        CipherType::Login,
        encrypt_type2(&cipher_enc, &cipher_mac, iv, b"Cloudflare"),
    );
    keyed.id = "c2".into();
    keyed.key = Some(encrypt_type2(&user.enc, &user.mac, iv, &key_bytes));
    keyed.login = empty_login();

    let mut sync = empty_sync(empty_profile());
    sync.ciphers.push(plain);
    sync.ciphers.push(keyed);
    let decrypted = convert(&sync, &user, &HashMap::new());

    assert_eq!(decrypted.items.len(), 2);
    assert!(
        decrypted
            .items
            .iter()
            .all(|i| i.summary.name == "Cloudflare")
    );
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
