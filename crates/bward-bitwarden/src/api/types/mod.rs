//! Wire types for the Bitwarden API.

use serde::Deserialize as _;

/// Deserialize a possibly-`null` value as `T::default()`. Bitwarden sometimes
/// sends `null` for empty arrays where the schema implies a sequence; plain
/// `#[serde(default)]` only covers a *missing* field, not a present `null`.
pub(crate) fn null_as_default<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(de)?.unwrap_or_default())
}

pub mod cipher;
pub mod cipher_request;
pub mod folder;
pub mod misc;
pub mod profile;
pub mod sync_response;

pub use cipher::{
    Attachment, CardItem, Cipher, CipherField, CipherType, Fido2Credential, IdentityItem,
    LoginItem, LoginUri, PasswordHistory, SecureNoteItem,
};
pub use cipher_request::{
    CardRequest, CipherRequest, FieldRequest, IdentityRequest, LoginRequest, LoginUriRequest,
    SecureNoteRequest,
};
pub use folder::{Collection, Folder};
pub use misc::{Domains, GlobalEquivalentDomain, Policy, Send, SendFile, SendText};
pub use profile::{OrganizationProfile, Profile, ProviderProfile};
pub use sync_response::SyncResponse;
