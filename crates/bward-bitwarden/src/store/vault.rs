//! Persist the encrypted vault (SyncResponse JSON).

use std::path::Path;

use crate::api::types::SyncResponse;
use crate::crypto::CryptoError;
use crate::store::{ensure_parent_dir, envelope, set_file_mode_600};

#[derive(Debug, thiserror::Error)]
pub enum VaultStoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialize: {0}")]
    Serialize(serde_json::Error),
    #[error("crypto: {0}")]
    Crypto(CryptoError),
}

pub fn save_vault(
    path: &Path,
    password: &str,
    vault: &SyncResponse,
) -> Result<(), VaultStoreError> {
    let json = serde_json::to_vec(vault).map_err(VaultStoreError::Serialize)?;
    let env = envelope::seal(password, &json).map_err(VaultStoreError::Crypto)?;

    ensure_parent_dir(path).map_err(VaultStoreError::Io)?;
    let tmp = sibling_tempfile(path);
    std::fs::write(&tmp, &env).map_err(VaultStoreError::Io)?;
    set_file_mode_600(&tmp).map_err(VaultStoreError::Io)?;
    std::fs::rename(&tmp, path).map_err(VaultStoreError::Io)?;
    Ok(())
}

pub fn load_vault(path: &Path, password: &str) -> Result<SyncResponse, VaultStoreError> {
    let env = std::fs::read(path).map_err(VaultStoreError::Io)?;
    let json = envelope::open(password, &env).map_err(VaultStoreError::Crypto)?;
    let vault: SyncResponse = serde_json::from_slice(&json).map_err(VaultStoreError::Serialize)?;
    Ok(vault)
}

fn sibling_tempfile(path: &Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("file"));
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(&name);
    tmp.push(".tmp");
    path.with_file_name(tmp)
}
