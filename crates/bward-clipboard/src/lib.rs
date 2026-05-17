//! bward-clipboard: clipboard abstraction (X11 and Wayland backends).

pub mod mock;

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
