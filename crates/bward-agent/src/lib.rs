//! bward-agent: daemon that owns the unlocked vault and serves IPC.

pub mod session;
#[cfg(feature = "tray")]
pub mod tray;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bward_core::Backend;
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Notify};
use tracing::{error, info};

use crate::session::{Activity, ConfigSource, SharedActivity, SharedBackend, serve};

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
    let activity: SharedActivity = Arc::new(Activity::new());
    activity.touch();
    let stop = Arc::new(Notify::new());

    #[cfg(feature = "tray")]
    tray::start(shared.clone(), stop.clone()).await;

    // Load auto-lock duration from config; 15 min default if no config.
    // Clamp to >= 60s to prevent footgun where 0 means "lock immediately".
    let auto_lock_secs: u64 = bward_core::Config::load_from(&config.path)
        .ok()
        .flatten()
        .map(|c| u64::from(c.auto_lock_minutes) * 60)
        .unwrap_or(15 * 60)
        .max(60);

    let mut idle_tick = tokio::time::interval(std::time::Duration::from_secs(30));
    // Skip the immediate tick that interval emits on first .tick().
    idle_tick.tick().await;

    let mut sync_tick = tokio::time::interval(std::time::Duration::from_secs(15 * 60));
    sync_tick.tick().await; // skip the immediate first tick

    loop {
        let stop_signal = stop.clone();
        tokio::select! {
            _ = stop_signal.notified() => {
                info!("agent shutdown requested");
                break;
            }
            _ = idle_tick.tick() => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs()).unwrap_or(0);
                if now.saturating_sub(activity.last()) >= auto_lock_secs {
                    info!("auto-lock fired (idle {}s)", now - activity.last());
                    let mut g = shared.lock().await;
                    g.lock().await;
                }
            }
            _ = sync_tick.tick() => {
                let mut g = shared.lock().await;
                if g.state() == bward_core::BackendState::Unlocked {
                    match g.sync().await {
                        Ok(()) => {}
                        Err(bward_core::Error::Network(_)) => {
                            tracing::debug!("background sync: offline, skipping");
                        }
                        Err(e) => {
                            tracing::warn!("background sync failed: {e}");
                        }
                    }
                }
            }
            accept = listener.accept() => {
                let (mut stream, _) = match accept {
                    Ok(a) => a,
                    Err(e) => { error!("accept failed: {e}"); continue; }
                };
                let backend = shared.clone();
                let cfg = config.clone();
                let act = activity.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    match serve(&mut stream, backend, cfg, act).await {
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
    std::fs::set_permissions(path, perms).with_context(|| format!("chmod 600 {}", path.display()))
}
