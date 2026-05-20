//! Wayland clipboard backend via `wl-copy` from the wl-clipboard package.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::{Clipboard, ClipboardError, Targets};

pub struct WaylandClipboard;

impl WaylandClipboard {
    pub fn new() -> Result<Self, ClipboardError> {
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return Err(ClipboardError::NoBackend);
        }
        Ok(Self)
    }
}

impl Clipboard for WaylandClipboard {
    fn copy(&mut self, text: &str, targets: Targets) -> Result<(), ClipboardError> {
        if targets.clipboard {
            wl_copy(text, false)?;
        }
        if targets.primary {
            if let Err(e) = wl_copy(text, true) {
                tracing::debug!(
                    "wl-copy --primary failed (compositor may lack primary-selection-v1): {e}"
                );
            }
        }
        Ok(())
    }
}

fn wl_copy(text: &str, primary: bool) -> Result<(), ClipboardError> {
    let mut cmd = Command::new("wl-copy");
    if primary {
        cmd.arg("--primary");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ClipboardError::MissingTool("wl-copy".into()),
            _ => ClipboardError::Other(format!("spawn wl-copy: {e}")),
        })?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| ClipboardError::Other("wl-copy stdin missing".into()))?;
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| ClipboardError::Other(format!("write wl-copy: {e}")))?;
    }
    let status = child
        .wait()
        .map_err(|e| ClipboardError::Other(format!("wait wl-copy: {e}")))?;
    if !status.success() {
        return Err(ClipboardError::Other(format!(
            "wl-copy exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn wayland_clipboard_compiles() {
        // Real I/O is exercised by an opt-in integration test gated on
        // BWARD_WAYLAND_TEST=1.
    }
}
