//! bward-agent: daemon that owns the unlocked vault and serves IPC.

pub mod session;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bward_core::Backend;
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Notify};
use tracing::{error, info};

use crate::session::{serve, ConfigSource, SharedBackend};

pub fn default_socket_path() -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    dir.join("bward-agent.sock")
}

pub fn default_pid_path() -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    dir.join("bward-agent.pid")
}

/// Run the agent until something signals Shutdown.
pub async fn run_agent(
    socket_path: &Path,
    backend: Box<dyn Backend>,
    config: ConfigSource,
) -> Result<()> {
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .with_context(|| format!("removing stale socket at {}", socket_path.display()))?;
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding {}", socket_path.display()))?;
    set_socket_mode_600(socket_path)?;
    info!("bward-agent listening on {}", socket_path.display());

    let shared: SharedBackend = Arc::new(Mutex::new(backend));
    let stop = Arc::new(Notify::new());

    loop {
        let stop_signal = stop.clone();
        tokio::select! {
            _ = stop_signal.notified() => {
                info!("agent shutdown requested");
                break;
            }
            accept = listener.accept() => {
                let (mut stream, _) = match accept {
                    Ok(a) => a,
                    Err(e) => { error!("accept failed: {e}"); continue; }
                };
                let backend = shared.clone();
                let cfg = config.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    match serve(&mut stream, backend, cfg).await {
                        Ok(true) => { stop.notify_one(); }
                        Ok(false) => {}
                        Err(e) => error!("session error: {e}"),
                    }
                });
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn set_socket_mode_600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms)
        .with_context(|| format!("chmod 600 {}", path.display()))
}
