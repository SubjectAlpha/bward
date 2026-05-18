//! User configuration: server URL, email, auto-lock duration.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub server_url: String,
    pub email: String,
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
}

fn default_auto_lock_minutes() -> u32 { 15 }

impl Config {
    /// Path to the user config file. Honors `$XDG_CONFIG_HOME`,
    /// falling back to `~/.config/bward/config.toml`.
    pub fn default_path() -> PathBuf {
        let base = directories::BaseDirs::new()
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("bward").join("config.toml")
    }

    /// Load from disk. Returns `Ok(None)` if the file doesn't exist;
    /// returns `Err` if the file exists but can't be parsed.
    pub fn load_from(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s)
                .map(Some)
                .map_err(|e| Error::Backend(format!("parse {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Backend(format!("read {}: {e}", path.display()))),
        }
    }

    /// Write to disk. Creates the parent directory with mode 0700 on Unix
    /// and writes the file with mode 0600 on Unix.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::Backend(format!("mkdir {}: {e}", parent.display())))?;
            set_dir_mode_700(parent)?;
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| Error::Backend(format!("serialize config: {e}")))?;

        // Atomic write: write to a sibling tempfile, set perms, then rename.
        let tmp = match path.file_name() {
            Some(name) => {
                let mut s = std::ffi::OsString::from(".");
                s.push(name);
                s.push(".tmp");
                path.with_file_name(s)
            }
            None => return Err(Error::Backend(format!("invalid config path: {}", path.display()))),
        };
        std::fs::write(&tmp, body)
            .map_err(|e| Error::Backend(format!("write {}: {e}", tmp.display())))?;
        set_file_mode_600(&tmp)?;
        std::fs::rename(&tmp, path)
            .map_err(|e| Error::Backend(format!("rename {} → {}: {e}", tmp.display(), path.display())))?;
        Ok(())
    }
}

#[cfg(unix)]
fn set_dir_mode_700(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| Error::Backend(format!("chmod 700 {}: {e}", p.display())))
}

#[cfg(unix)]
fn set_file_mode_600(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::Backend(format!("chmod 600 {}: {e}", p.display())))
}

#[cfg(not(unix))]
fn set_dir_mode_700(_p: &Path) -> Result<()> { Ok(()) }

#[cfg(not(unix))]
fn set_file_mode_600(_p: &Path) -> Result<()> { Ok(()) }

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fixture() -> Config {
        Config {
            server_url: "https://vault.bitwarden.com".into(),
            email: "me@example.com".into(),
            auto_lock_minutes: 15,
        }
    }

    #[test]
    fn missing_file_returns_none() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nope.toml");
        let got = Config::load_from(&path).unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn save_then_load_roundtrips() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("c.toml");
        fixture().save_to(&path).unwrap();
        let back = Config::load_from(&path).unwrap().unwrap();
        assert_eq!(back, fixture());
    }

    #[test]
    fn malformed_returns_err() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, "this is not = valid toml [[[").unwrap();
        let err = Config::load_from(&path).unwrap_err();
        assert!(matches!(err, Error::Backend(_)));
    }

    #[test]
    fn auto_lock_minutes_defaults_when_missing_from_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("c.toml");
        std::fs::write(
            &path,
            "server_url = \"x\"\nemail = \"y\"\n",
        ).unwrap();
        let cfg = Config::load_from(&path).unwrap().unwrap();
        assert_eq!(cfg.auto_lock_minutes, 15);
    }

    #[cfg(unix)]
    #[test]
    fn save_sets_file_mode_600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("c.toml");
        fixture().save_to(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn save_is_atomic_via_tempfile_rename() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("c.toml");
        fixture().save_to(&path).unwrap();
        // After save, the .tmp file should NOT exist (rename consumed it).
        let tmp = dir.path().join(".c.toml.tmp");
        assert!(!tmp.exists(), "tempfile should be renamed away");
        // And the real file is correct.
        let back = Config::load_from(&path).unwrap().unwrap();
        assert_eq!(back, fixture());
    }
}
