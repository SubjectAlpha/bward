//! bward-clipboard: clipboard abstraction (X11 and Wayland backends).

pub mod mock;
pub mod x11;

use std::fmt;

#[derive(Debug, thiserror::Error)]
pub enum ClipboardError {
    #[error("no clipboard backend available (need DISPLAY or WAYLAND_DISPLAY)")]
    NoBackend,
    #[error("required tool not found: {0}")]
    MissingTool(String),
    #[error("clipboard error: {0}")]
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Targets {
    pub clipboard: bool,
    pub primary: bool,
}

impl Targets {
    pub const BOTH: Self = Self { clipboard: true, primary: true };
    pub const CLIPBOARD: Self = Self { clipboard: true, primary: false };
    pub const PRIMARY: Self = Self { clipboard: false, primary: true };
}

impl fmt::Display for Targets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.clipboard, self.primary) {
            (true, true) => f.write_str("CLIPBOARD+PRIMARY"),
            (true, false) => f.write_str("CLIPBOARD"),
            (false, true) => f.write_str("PRIMARY"),
            (false, false) => f.write_str("(none)"),
        }
    }
}

pub trait Clipboard: Send {
    fn copy(&mut self, text: &str, targets: Targets) -> Result<(), ClipboardError>;
}

/// Pick a backend based on the environment. Plan A: X11 only. Wayland in Plan C.
pub fn select() -> Result<Box<dyn Clipboard>, ClipboardError> {
    if std::env::var_os("DISPLAY").is_some() {
        let c = x11::X11Clipboard::new()?;
        return Ok(Box::new(c));
    }
    Err(ClipboardError::NoBackend)
}
