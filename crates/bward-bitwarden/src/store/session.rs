//! Persist refresh + trust tokens + session metadata.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::crypto::KdfParams;
use crate::store::{ensure_parent_dir, envelope, set_file_mode_600, vault::VaultStoreError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionData {
    pub refresh_token: String,
    #[serde(default)]
    pub trust_device_token: Option<String>,
    pub device_identifier: String,
    pub email: String,
    pub server_url: String,
    pub kdf: KdfParams,
}

pub fn save_session(
    path: &Path,
    password: &str,
    session: &SessionData,
) -> Result<(), VaultStoreError> {
    let json = serde_json::to_vec(session).map_err(VaultStoreError::Serialize)?;
    let env = envelope::seal(password, &json).map_err(VaultStoreError::Crypto)?;

    ensure_parent_dir(path).map_err(VaultStoreError::Io)?;
    let tmp = sibling_tempfile(path);
    std::fs::write(&tmp, &env).map_err(VaultStoreError::Io)?;
    set_file_mode_600(&tmp).map_err(VaultStoreError::Io)?;
    std::fs::rename(&tmp, path).map_err(VaultStoreError::Io)?;
    Ok(())
}

pub fn load_session(path: &Path, password: &str) -> Result<SessionData, VaultStoreError> {
    let env = std::fs::read(path).map_err(VaultStoreError::Io)?;
    let json = envelope::open(password, &env).map_err(VaultStoreError::Crypto)?;
    let session: SessionData = serde_json::from_slice(&json).map_err(VaultStoreError::Serialize)?;
    Ok(session)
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
