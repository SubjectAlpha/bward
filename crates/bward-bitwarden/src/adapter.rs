//! Convert api::types::SyncResponse into decrypted bward_core types.
//!
//! Pure functions: no I/O, no async. Each `EncString` field is parsed and
//! decrypted with the user key (for personal ciphers) or the appropriate
//! org key (for org-scoped ciphers). One failed field becomes `None`;
//! one failed cipher is skipped. The whole sync does not fail because of
//! a single bad value.

use std::collections::HashMap;

use bward_core::{
    CardItem as DomainCard, CustomField, Folder as DomainFolder, FolderId,
    IdentityItem as DomainIdentity, ItemDraft, ItemId, ItemKind, LoginItem as DomainLogin,
    NoteItem as DomainNote, OrgId, Organization as DomainOrg, VaultItem, VaultItemData,
    VaultItemSummary,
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
    let items: Vec<VaultItem> = sync
        .ciphers
        .iter()
        .filter_map(|c| decrypt_cipher(c, user_key, org_keys))
        .collect();
    let trashed = items.iter().filter(|i| i.summary.deleted).count();
    tracing::info!(
        "vault decrypted: {} ciphers → {} items ({} skipped, {} in trash)",
        sync.ciphers.len(),
        items.len(),
        sync.ciphers.len().saturating_sub(items.len()),
        trashed,
    );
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

/// Resolves which key decrypts a cipher's individual fields. For a cipher that
/// uses "cipher key encryption", every field (name, notes, login fields, …) is
/// encrypted under a per-cipher symmetric key; otherwise the user key (personal
/// ciphers) or org key (org-scoped ciphers) decrypts fields directly.
enum FieldKey<'a> {
    User(&'a StretchedKey),
    Org(&'a OrgKey),
    Cipher(StretchedKey),
}

impl FieldKey<'_> {
    fn decrypt(&self, s: &Option<String>) -> Option<String> {
        let s = s.as_deref()?;
        let parsed = EncString::parse(s).ok()?;
        let bytes = match self {
            FieldKey::User(k) => parsed.decrypt_symmetric(k).ok()?,
            FieldKey::Cipher(k) => parsed.decrypt_symmetric(k).ok()?,
            FieldKey::Org(k) => parsed.decrypt_with_org(k).ok()?,
        };
        String::from_utf8(bytes).ok()
    }
}

/// Unwrap a cipher's `key` (its per-cipher symmetric key, wrapped under the
/// user or org key) into a [`StretchedKey`]. Returns the underlying
/// [`CryptoError`] if the wrapped key can't be parsed/decrypted or isn't the
/// expected 64 bytes, so the caller can log *why* it failed.
fn unwrap_cipher_key(
    wrapped: &str,
    user_key: &StretchedKey,
    org_key: Option<&OrgKey>,
) -> Result<StretchedKey, CryptoError> {
    let parsed = EncString::parse(wrapped)?;
    let raw = match org_key {
        Some(ok) => parsed.decrypt_with_org(ok)?,
        None => parsed.decrypt_symmetric(user_key)?,
    };
    StretchedKey::try_from_slice(&raw)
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
    let org_key: Option<&OrgKey> = cipher
        .organization_id
        .as_ref()
        .and_then(|oid| org_keys.get(&OrgId(oid.clone())));
    if cipher.organization_id.is_some() && org_key.is_none() {
        debug!("cipher {} belongs to inaccessible org; skipping", cipher.id);
        return None;
    }

    // "Cipher key encryption": when present, the cipher's own key (wrapped
    // under the user/org key) decrypts every field. Otherwise fields are
    // decrypted directly with the user/org key.
    let fk = match &cipher.key {
        Some(wrapped) => match unwrap_cipher_key(wrapped, user_key, org_key) {
            Ok(k) => FieldKey::Cipher(k),
            Err(e) => {
                warn!(
                    "cipher {} has an undecryptable cipher key ({e}); skipping",
                    cipher.id
                );
                return None;
            }
        },
        None => match org_key {
            Some(ok) => FieldKey::Org(ok),
            None => FieldKey::User(user_key),
        },
    };

    let name = match fk.decrypt(&Some(cipher.name.clone())) {
        Some(n) => n,
        None => {
            warn!("cipher {} name failed to decrypt; skipping", cipher.id);
            return None;
        }
    };
    let notes = fk.decrypt(&cipher.notes);

    let (kind, data) = match cipher.kind {
        CipherType::Login => {
            let Some(login) = cipher.login.as_ref() else {
                warn!("login cipher {} has no login object; skipping", cipher.id);
                return None;
            };
            let totp_secret = fk.decrypt(&login.totp);
            let uris = login
                .uris
                .iter()
                .filter_map(|u| fk.decrypt(&u.uri))
                .collect();
            let data = VaultItemData::Login(DomainLogin {
                username: fk.decrypt(&login.username),
                password: fk.decrypt(&login.password),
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
                cardholder: card.and_then(|c| fk.decrypt(&c.cardholder_name)),
                number: card.and_then(|c| fk.decrypt(&c.number)),
                brand: card.and_then(|c| fk.decrypt(&c.brand)),
                exp_month: card.and_then(|c| fk.decrypt(&c.exp_month)),
                exp_year: card.and_then(|c| fk.decrypt(&c.exp_year)),
                cvv: card.and_then(|c| fk.decrypt(&c.code)),
            });
            (ItemKind::Card, data)
        }
        CipherType::Identity => {
            let id = cipher.identity.as_ref();
            let data = VaultItemData::Identity(DomainIdentity {
                title: id.and_then(|i| fk.decrypt(&i.title)),
                first_name: id.and_then(|i| fk.decrypt(&i.first_name)),
                last_name: id.and_then(|i| fk.decrypt(&i.last_name)),
                email: id.and_then(|i| fk.decrypt(&i.email)),
                phone: id.and_then(|i| fk.decrypt(&i.phone)),
                address: id.and_then(|i| {
                    let parts: Vec<String> = [&i.address1, &i.address2, &i.address3]
                        .iter()
                        .filter_map(|f| fk.decrypt(f))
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

    let (username, uri_hosts) = match &data {
        VaultItemData::Login(l) => (
            l.username.clone(),
            l.uris
                .iter()
                .filter_map(|u| extract_host(u))
                .collect::<Vec<_>>(),
        ),
        _ => (None, Vec::new()),
    };
    let uri_host = uri_hosts.first().cloned();
    let has_totp = matches!(&data, VaultItemData::Login(l) if l.totp_secret.is_some());
    // Secure notes carry their body in `data`, not `notes`; the dedicated Note
    // detail field already covers them, so only flag the side `notes` field here.
    let has_notes = notes.as_deref().is_some_and(|n| !n.is_empty());

    // Custom fields. Type 3 (linked) has no inline value — skip it. Hidden
    // fields (type 1) keep their value off the summary; the full value lives on
    // the VaultItem and is fetched on demand.
    let custom_fields: Vec<CustomField> = cipher
        .fields
        .iter()
        .filter(|f| f.kind != 3)
        .map(|f| CustomField {
            name: fk.decrypt(&f.name).unwrap_or_default(),
            value: fk.decrypt(&f.value),
            hidden: f.kind == 1,
        })
        .collect();
    let summary_fields: Vec<CustomField> = custom_fields
        .iter()
        .map(|f| CustomField {
            name: f.name.clone(),
            value: if f.hidden { None } else { f.value.clone() },
            hidden: f.hidden,
        })
        .collect();

    let summary = VaultItemSummary {
        id: ItemId(cipher.id.clone()),
        name: name.clone(),
        username,
        uri_host,
        uri_hosts,
        kind,
        folder: cipher.folder_id.as_ref().map(|s| FolderId(s.clone())),
        org: cipher.organization_id.as_ref().map(|s| OrgId(s.clone())),
        has_totp,
        has_notes,
        custom_fields: summary_fields,
        reprompt: cipher.reprompt != 0,
        favorite: cipher.favorite,
        deleted: cipher.deleted_date.is_some(),
    };

    Some(VaultItem {
        summary,
        data,
        notes,
        custom_fields,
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
