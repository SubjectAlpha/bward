//! Optional system-tray icon (StatusNotifierItem via DBus, using `ksni`).
//!
//! The tray reflects the backend's lock state and offers Lock / Open TUI /
//! Quit actions. It is always fail-soft: if no SNI host is available (headless,
//! SSH, missing DBus) `start` logs a warning and the agent keeps serving IPC.

use std::process::Stdio;
use std::sync::Arc;

use bward_core::BackendState;
use ksni::TrayMethods;
use tokio::sync::Notify;

use crate::session::SharedBackend;

/// ksni tray model. Cloneable handles into the agent let menu callbacks act on
/// the live backend; `state` is a cached snapshot refreshed by the poll loop.
pub struct BwardTray {
    state: BackendState,
    backend: SharedBackend,
    stop: Arc<Notify>,
    rt: tokio::runtime::Handle,
}

fn icon_for(state: BackendState) -> &'static str {
    match state {
        BackendState::Unlocked => "security-low",
        BackendState::Locked => "security-high",
        BackendState::LoggedOut => "dialog-password",
    }
}

fn label_for(state: BackendState) -> &'static str {
    match state {
        BackendState::Unlocked => "Unlocked",
        BackendState::Locked => "Locked",
        BackendState::LoggedOut => "Logged out",
    }
}

impl ksni::Tray for BwardTray {
    fn id(&self) -> String {
        "bward-agent".into()
    }

    fn title(&self) -> String {
        format!("bward ({})", label_for(self.state))
    }

    fn icon_name(&self) -> String {
        icon_for(self.state).into()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: icon_for(self.state).into(),
            title: "bward".into(),
            description: format!("Vault is {}", label_for(self.state).to_lowercase()),
            icon_pixmap: Vec::new(),
        }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem {
                label: format!("Status: {}", label_for(self.state)),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Lock".into(),
                icon_name: "system-lock-screen".into(),
                enabled: self.state == BackendState::Unlocked,
                activate: Box::new(|t: &mut Self| {
                    let backend = t.backend.clone();
                    t.rt.spawn(async move {
                        backend.lock().await.lock().await;
                    });
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Open TUI".into(),
                icon_name: "utilities-terminal".into(),
                activate: Box::new(|_: &mut Self| open_tui()),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit agent".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|t: &mut Self| t.stop.notify_one()),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Start the tray service and a background loop that keeps the icon in sync with
/// the backend state. Returns immediately; never fails the caller. A no-op when
/// no SNI host is reachable.
pub async fn start(backend: SharedBackend, stop: Arc<Notify>) {
    let rt = tokio::runtime::Handle::current();
    let state = backend.lock().await.state();
    let tray = BwardTray {
        state,
        backend: backend.clone(),
        stop,
        rt,
    };
    let handle = match tray.spawn().await {
        Ok(h) => {
            tracing::info!("system tray started");
            h
        }
        Err(e) => {
            tracing::warn!("system tray unavailable: {e}");
            return;
        }
    };

    // Poll the backend and refresh the icon/menu when the lock state changes.
    // Detached: dies with the runtime when the agent shuts down. It deliberately
    // does not wait on `stop` so it never steals the shutdown notification from
    // the main accept loop (`Notify::notify_one` wakes a single waiter).
    tokio::spawn(async move {
        let mut last = state;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        tick.tick().await; // consume the immediate first tick
        loop {
            tick.tick().await;
            let current = backend.lock().await.state();
            if current != last {
                last = current;
                if handle.update(|t| t.state = current).await.is_none() {
                    break; // tray service gone
                }
            }
        }
    });
}

/// Best-effort: open the bward TUI in a terminal emulator. There is no portable
/// "open my terminal" on Linux, so we try `$TERMINAL` then a fallback list.
fn open_tui() {
    let prog = tui_program();
    let mut candidates: Vec<(String, Vec<String>)> = Vec::new();
    if let Ok(t) = std::env::var("TERMINAL") {
        if !t.is_empty() {
            candidates.push((t, vec!["-e".into(), prog.clone()]));
        }
    }
    for term in [
        "kitty",
        "alacritty",
        "wezterm",
        "foot",
        "konsole",
        "gnome-terminal",
        "xterm",
    ] {
        let args = match term {
            "gnome-terminal" => vec!["--".into(), prog.clone()],
            "wezterm" => vec!["start".into(), prog.clone()],
            _ => vec!["-e".into(), prog.clone()],
        };
        candidates.push((term.into(), args));
    }
    for (term, args) in candidates {
        let spawned = std::process::Command::new(&term)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if spawned.is_ok() {
            return;
        }
    }
    tracing::warn!("tray: no terminal emulator found to open the TUI");
}

/// Resolve the path to the `bward` TUI binary. The agent may itself be that
/// binary (`bward agent`), in which case current_exe is correct; otherwise look
/// for a sibling `bward`, falling back to PATH lookup.
fn tui_program() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if exe.file_name().and_then(|s| s.to_str()) == Some("bward") {
            return exe.to_string_lossy().into_owned();
        }
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("bward");
            if sibling.exists() {
                return sibling.to_string_lossy().into_owned();
            }
        }
    }
    "bward".into()
}
