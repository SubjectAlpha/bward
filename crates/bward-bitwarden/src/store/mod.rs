//! Encrypted on-disk persistence for vault + session.

pub mod envelope;
pub mod session;
pub mod vault;

use std::path::{Path, PathBuf};

pub use session::{SessionData, load_session, save_session};
pub use vault::{VaultStoreError, load_vault, save_vault};

#[derive(Debug, Clone)]
pub struct StorePaths {
    pub vault: PathBuf,
    pub session: PathBuf,
}

impl StorePaths {
    /// `$XDG_DATA_HOME/bward/{vault,session}.enc`, fallback `~/.local/share/bward/...`.
    pub fn default_xdg() -> Self {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("bward");
        Self {
            vault: dir.join("vault.enc"),
            session: dir.join("session.enc"),
        }
    }
}

/// Make sure the parent directory exists with mode 0700 (unix only).
pub(crate) fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Set file mode to 0600 (unix only).
pub(crate) fn set_file_mode_600(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
