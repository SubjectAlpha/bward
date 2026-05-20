use std::io::Write;
use std::process::{Command, Stdio};

use crate::{Clipboard, ClipboardError, Targets};

pub struct X11Clipboard {
    inner: arboard::Clipboard,
}

impl X11Clipboard {
    pub fn new() -> Result<Self, ClipboardError> {
        let inner = arboard::Clipboard::new()
            .map_err(|e| ClipboardError::Other(format!("arboard init: {e}")))?;
        Ok(Self { inner })
    }
}

impl Clipboard for X11Clipboard {
    fn copy(&mut self, text: &str, targets: Targets) -> Result<(), ClipboardError> {
        if targets.clipboard {
            self.inner
                .set_text(text.to_string())
                .map_err(|e| ClipboardError::Other(format!("set CLIPBOARD: {e}")))?;
        }
        if targets.primary {
            xclip_set_primary(text)?;
        }
        Ok(())
    }
}

fn xclip_set_primary(text: &str) -> Result<(), ClipboardError> {
    let mut child = Command::new("xclip")
        .args(["-selection", "primary"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ClipboardError::MissingTool("xclip".into()),
            _ => ClipboardError::Other(format!("spawn xclip: {e}")),
        })?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| ClipboardError::Other("xclip stdin missing".into()))?;
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| ClipboardError::Other(format!("write xclip: {e}")))?;
    }
    let status = child
        .wait()
        .map_err(|e| ClipboardError::Other(format!("wait xclip: {e}")))?;
    if !status.success() {
        return Err(ClipboardError::Other(format!("xclip exited with {status}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn x11_clipboard_compiles() {
        // Real I/O is exercised by an opt-in integration test once Wayland
        // is added in Plan C. Construction itself requires a live X server,
        // so we don't run it here.
    }
}
