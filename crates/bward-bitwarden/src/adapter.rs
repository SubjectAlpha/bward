//! Convert api::types::SyncResponse into decrypted bward_core types.
//!
//! Pure functions: no I/O, no async. Each `EncString` field is parsed and
//! decrypted with the user key (for personal ciphers) or the appropriate
//! org key (for org-scoped ciphers). One failed field becomes `None`;
//! one failed cipher is skipped. The whole sync does not fail because of
//! a single bad value.

use std::collections::HashMap;

use bward_core::{
    CardItem as DomainCard, Folder as DomainFolder, FolderId,
    IdentityItem as DomainIdentity, ItemId, ItemKind, LoginItem as DomainLogin,
    NoteItem as DomainNote, OrgId, Organization as DomainOrg, VaultItem,
    VaultItemData, VaultItemSummary,
};
use tracing::{debug, warn};

use crate::api::types::{
    Cipher, CipherType, OrganizationProfile, SyncResponse,
};
use crate::crypto::{EncString, OrgKey, StretchedKey};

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
    let folders = sync.folders.iter()
        .filter_map(|f| decrypt_folder(f, user_key))
        .collect();
    let organizations = sync.profile.organizations.iter()
        .map(decrypt_org)
        .collect();
    let items = sync.ciphers.iter()
        .filter_map(|c| decrypt_cipher(c, user_key, org_keys))
        .collect();
    Decrypted { items, folders, organizations }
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

fn decrypt_folder(folder: &crate::api::types::Folder, user_key: &StretchedKey) -> Option<DomainFolder> {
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
        warn!("cipher {} uses per-cipher key (Plan D); skipping", cipher.id);
        return None;
    }

    let org_key: Option<&OrgKey> = cipher.organization_id.as_ref()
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
            let uris = login.uris.iter()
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
                    let parts: Vec<String> = [&i.address1, &i.address2, &i.address3].iter()
                        .filter_map(|f| decrypt_field(f, user_key, org_key))
                        .collect();
                    if parts.is_empty() { None } else { Some(parts.join("\n")) }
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
    };

    Some(VaultItem { summary, data, notes })
}

fn extract_host(uri: &str) -> Option<String> {
    url::Url::parse(uri).ok().and_then(|u| u.host_str().map(|s| s.to_string()))
}
