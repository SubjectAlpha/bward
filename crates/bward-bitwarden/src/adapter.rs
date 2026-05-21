//! Convert api::types::SyncResponse into decrypted bward_core types.
//!
//! Pure functions: no I/O, no async. Each `EncString` field is parsed and
//! decrypted with the user key (for personal ciphers) or the appropriate
//! org key (for org-scoped ciphers). One failed field becomes `None`;
//! one failed cipher is skipped. The whole sync does not fail because of
//! a single bad value.

use std::collections::HashMap;

use bward_core::{
    CardItem as DomainCard, Folder as DomainFolder, FolderId, IdentityItem as DomainIdentity,
    ItemDraft, ItemId, ItemKind, LoginItem as DomainLogin, NoteItem as DomainNote, OrgId,
    Organization as DomainOrg, VaultItem, VaultItemData, VaultItemSummary,
};
use tracing::{debug, warn};

use crate::api::types::{
    CardRequest, Cipher, CipherRequest, CipherType, IdentityRequest, LoginRequest, LoginUriRequest,
    OrganizationProfile, SecureNoteRequest, SyncResponse,
};
use crate::crypto::{
    CryptoError, EncString, OrgKey, StretchedKey, enc_string::encrypt_symmetric,
    enc_string::encrypt_with_org,
};

#[derive(Debug, Clone)]
pub struct Decrypted {
    pub items: Vec<VaultItem>,
    pub folders: Vec<DomainFolder>,
    pub organizations: Vec<DomainOrg>,
}

pub fn convert(
    sync: &SyncResponse,
    user_key: &StretchedKey,
    org_keys: &HashMap<OrgId, OrgKey>,
) -> Decrypted {
    let folders = sync
        .folders
        .iter()
        .filter_map(|f| decrypt_folder(f, user_key))
        .collect();
    let organizations = sync.profile.organizations.iter().map(decrypt_org).collect();
    let items = sync
        .ciphers
        .iter()
        .filter_map(|c| decrypt_cipher(c, user_key, org_keys))
        .collect();
    Decrypted {
        items,
        folders,
        organizations,
    }
}

/// Decrypt a single cipher by id on demand, including its secret fields.
///
/// Used by the reveal-on-demand path so the backend can keep ciphers encrypted
/// in memory and only ever materialize one item's plaintext at a time. Returns
/// `None` if the id isn't present or the cipher isn't decryptable (per-cipher
/// key / inaccessible org) — same filtering as [`convert`].
pub fn reveal_cipher(
    ciphers: &[Cipher],
    id: &str,
    user_key: &StretchedKey,
    org_keys: &HashMap<OrgId, OrgKey>,
) -> Option<VaultItem> {
    ciphers
        .iter()
        .find(|c| c.id.as_str() == id)
        .and_then(|c| decrypt_cipher(c, user_key, org_keys))
}

fn decrypt_string_with(key: &StretchedKey, s: &str) -> Option<String> {
    let parsed = EncString::parse(s).ok()?;
    let bytes = parsed.decrypt_symmetric(key).ok()?;
    String::from_utf8(bytes).ok()
}

fn decrypt_string_with_org(key: &OrgKey, s: &str) -> Option<String> {
    let parsed = EncString::parse(s).ok()?;
    let bytes = parsed.decrypt_with_org(key).ok()?;
    String::from_utf8(bytes).ok()
}

fn decrypt_field(
    s: &Option<String>,
    user_key: &StretchedKey,
    org_key: Option<&OrgKey>,
) -> Option<String> {
    let s = s.as_deref()?;
    if let Some(ok) = org_key {
        decrypt_string_with_org(ok, s)
    } else {
        decrypt_string_with(user_key, s)
    }
}

fn decrypt_folder(
    folder: &crate::api::types::Folder,
    user_key: &StretchedKey,
) -> Option<DomainFolder> {
    let name = decrypt_string_with(user_key, &folder.name)?;
    Some(DomainFolder {
        id: FolderId(folder.id.clone()),
        name,
        org: None,
    })
}

fn decrypt_org(org: &OrganizationProfile) -> DomainOrg {
    DomainOrg {
        id: OrgId(org.id.clone()),
        name: org.name.clone(),
    }
}

fn decrypt_cipher(
    cipher: &Cipher,
    user_key: &StretchedKey,
    org_keys: &HashMap<OrgId, OrgKey>,
) -> Option<VaultItem> {
    if cipher.key.is_some() {
        warn!(
            "cipher {} uses per-cipher key (Plan D); skipping",
            cipher.id
        );
        return None;
    }

    let org_key: Option<&OrgKey> = cipher
        .organization_id
        .as_ref()
        .and_then(|oid| org_keys.get(&OrgId(oid.clone())));
    if cipher.organization_id.is_some() && org_key.is_none() {
        debug!("cipher {} belongs to inaccessible org; skipping", cipher.id);
        return None;
    }

    let name = decrypt_field(&Some(cipher.name.clone()), user_key, org_key)?;
    let notes = decrypt_field(&cipher.notes, user_key, org_key);

    let (kind, data) = match cipher.kind {
        CipherType::Login => {
            let login = cipher.login.as_ref()?;
            let totp_secret = decrypt_field(&login.totp, user_key, org_key);
            let uris = login
                .uris
                .iter()
                .filter_map(|u| decrypt_field(&u.uri, user_key, org_key))
                .collect();
            let data = VaultItemData::Login(DomainLogin {
                username: decrypt_field(&login.username, user_key, org_key),
                password: decrypt_field(&login.password, user_key, org_key),
                totp_secret,
                uris,
            });
            (ItemKind::Login, data)
        }
        CipherType::SecureNote => {
            let body = notes.clone().unwrap_or_default();
            (ItemKind::Note, VaultItemData::Note(DomainNote { body }))
        }
        CipherType::Card => {
            let card = cipher.card.as_ref();
            let data = VaultItemData::Card(DomainCard {
                cardholder: card.and_then(|c| decrypt_field(&c.cardholder_name, user_key, org_key)),
                number: card.and_then(|c| decrypt_field(&c.number, user_key, org_key)),
                brand: card.and_then(|c| decrypt_field(&c.brand, user_key, org_key)),
                exp_month: card.and_then(|c| decrypt_field(&c.exp_month, user_key, org_key)),
                exp_year: card.and_then(|c| decrypt_field(&c.exp_year, user_key, org_key)),
                cvv: card.and_then(|c| decrypt_field(&c.code, user_key, org_key)),
            });
            (ItemKind::Card, data)
        }
        CipherType::Identity => {
            let id = cipher.identity.as_ref();
            let data = VaultItemData::Identity(DomainIdentity {
                title: id.and_then(|i| decrypt_field(&i.title, user_key, org_key)),
                first_name: id.and_then(|i| decrypt_field(&i.first_name, user_key, org_key)),
                last_name: id.and_then(|i| decrypt_field(&i.last_name, user_key, org_key)),
                email: id.and_then(|i| decrypt_field(&i.email, user_key, org_key)),
                phone: id.and_then(|i| decrypt_field(&i.phone, user_key, org_key)),
                address: id.and_then(|i| {
                    let parts: Vec<String> = [&i.address1, &i.address2, &i.address3]
                        .iter()
                        .filter_map(|f| decrypt_field(f, user_key, org_key))
                        .collect();
                    if parts.is_empty() {
                        None
                    } else {
                        Some(parts.join("\n"))
                    }
                }),
            });
            (ItemKind::Identity, data)
        }
        CipherType::Other(n) => {
            debug!("cipher {} has unknown type {}; skipping", cipher.id, n);
            return None;
        }
    };

    let (username, uri_host) = match &data {
        VaultItemData::Login(l) => (
            l.username.clone(),
            l.uris.first().and_then(|u| extract_host(u)),
        ),
        _ => (None, None),
    };
    let has_totp = matches!(&data, VaultItemData::Login(l) if l.totp_secret.is_some());

    let summary = VaultItemSummary {
        id: ItemId(cipher.id.clone()),
        name: name.clone(),
        username,
        uri_host,
        kind,
        folder: cipher.folder_id.as_ref().map(|s| FolderId(s.clone())),
        org: cipher.organization_id.as_ref().map(|s| OrgId(s.clone())),
        has_totp,
        favorite: cipher.favorite,
        deleted: cipher.deleted_date.is_some(),
    };

    Some(VaultItem {
        summary,
        data,
        notes,
    })
}

fn extract_host(uri: &str) -> Option<String> {
    url::Url::parse(uri)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
}

/// Encrypt an ItemDraft into a CipherRequest ready to POST/PUT.
pub fn draft_to_request(
    draft: &ItemDraft,
    user_key: &StretchedKey,
    org_keys: &HashMap<OrgId, OrgKey>,
) -> Result<CipherRequest, CryptoError> {
    use bward_core::ItemDraftData;

    let org_key: Option<&OrgKey> = match &draft.org {
        // Draft targets an org we have no key for: cannot encrypt. Reuse
        // UnsupportedType as the nearest CryptoError (no dedicated variant).
        Some(oid) => Some(org_keys.get(oid).ok_or(CryptoError::UnsupportedType(0))?),
        None => None,
    };

    let enc = |plaintext: &str| -> Result<String, CryptoError> {
        let es = match org_key {
            Some(ok) => encrypt_with_org(ok, plaintext.as_bytes())?,
            None => encrypt_symmetric(user_key, plaintext.as_bytes())?,
        };
        Ok(es.to_string())
    };
    let enc_opt = |o: &Option<String>| -> Result<Option<String>, CryptoError> {
        match o {
            Some(s) => Ok(Some(enc(s)?)),
            None => Ok(None),
        }
    };

    let (kind, login, secure_note, card, identity) = match &draft.data {
        ItemDraftData::Login(l) => {
            let lr = LoginRequest {
                username: enc_opt(&l.username)?,
                password: enc_opt(&l.password)?,
                totp: enc_opt(&l.totp)?,
                uris: l
                    .uris
                    .iter()
                    .map(|u| {
                        Ok(LoginUriRequest {
                            uri: Some(enc(u)?),
                            match_kind: None,
                        })
                    })
                    .collect::<Result<Vec<_>, CryptoError>>()?,
            };
            (1u8, Some(lr), None, None, None)
        }
        ItemDraftData::Note => (2u8, None, Some(SecureNoteRequest { kind: 0 }), None, None),
        ItemDraftData::Card(c) => {
            let cr = CardRequest {
                cardholder_name: enc_opt(&c.cardholder)?,
                brand: enc_opt(&c.brand)?,
                number: enc_opt(&c.number)?,
                exp_month: enc_opt(&c.exp_month)?,
                exp_year: enc_opt(&c.exp_year)?,
                code: enc_opt(&c.cvv)?,
            };
            (3u8, None, None, Some(cr), None)
        }
        ItemDraftData::Identity(i) => {
            let ir = IdentityRequest {
                title: enc_opt(&i.title)?,
                first_name: enc_opt(&i.first_name)?,
                middle_name: None,
                last_name: enc_opt(&i.last_name)?,
                address1: enc_opt(&i.address)?,
                address2: None,
                address3: None,
                city: None,
                state: None,
                postal_code: None,
                country: None,
                company: None,
                email: enc_opt(&i.email)?,
                phone: enc_opt(&i.phone)?,
                ssn: None,
                username: None,
                passport_number: None,
                license_number: None,
            };
            (4u8, None, None, None, Some(ir))
        }
    };

    Ok(CipherRequest {
        kind,
        name: enc(&draft.name)?,
        notes: enc_opt(&draft.notes)?,
        folder_id: draft.folder.as_ref().map(|f| f.0.clone()),
        organization_id: draft.org.as_ref().map(|o| o.0.clone()),
        favorite: draft.favorite,
        login,
        secure_note,
        card,
        identity,
        fields: vec![],
    })
}
