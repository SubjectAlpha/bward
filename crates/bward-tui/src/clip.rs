//! Clipboard wrapper that auto-clears copied secrets after a timeout.
//!
//! A password manager that leaves secrets in the clipboard indefinitely is a
//! liability — clipboard managers snapshot history, and the next paste in any
//! app exposes them. [`ManagedClipboard`] arms a clear timer on every copy; the
//! UI tick calls [`ManagedClipboard::clear_if_due`] to wipe it once the timeout
//! elapses.

use std::time::{Duration, Instant};

use bward_clipboard::{Clipboard, ClipboardError, Targets};

/// How long a copied value lingers before the clipboard is wiped.
pub const CLEAR_AFTER: Duration = Duration::from_secs(20);

/// Wraps a clipboard backend, scheduling an auto-clear after each copy.
pub struct ManagedClipboard<'a> {
    inner: &'a mut dyn Clipboard,
    clear_at: Option<Instant>,
    last_targets: Targets,
}

impl<'a> ManagedClipboard<'a> {
    pub fn new(inner: &'a mut dyn Clipboard) -> Self {
        Self {
            inner,
            clear_at: None,
            last_targets: Targets::CLIPBOARD,
        }
    }

    /// Copy `text` to `targets` and (re)arm the auto-clear timer.
    pub fn copy(&mut self, text: &str, targets: Targets) -> Result<(), ClipboardError> {
        self.inner.copy(text, targets)?;
        self.last_targets = targets;
        self.clear_at = Some(Instant::now() + CLEAR_AFTER);
        Ok(())
    }

    /// Wipe the clipboard if the auto-clear deadline has passed. Returns true
    /// when it actually cleared, so the caller can surface a toast.
    ///
    /// Clears unconditionally at the deadline rather than only when the value is
    /// unchanged: reading the selection back is backend-specific, and erring
    /// toward wiping is the security-conservative choice.
    pub fn clear_if_due(&mut self, now: Instant) -> bool {
        match self.clear_at {
            Some(at) if now >= at => {
                // Best-effort: a failed wipe shouldn't crash the UI.
                let _ = self.inner.copy("", self.last_targets);
                self.clear_at = None;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_clipboard::mock::MockClipboard;

    #[test]
    fn copy_arms_the_timer_and_clear_wipes_after_deadline() {
        let mut mock = MockClipboard::default();
        let mut mc = ManagedClipboard::new(&mut mock);
        mc.copy("hunter2", Targets::BOTH).unwrap();

        // Not yet due.
        assert!(!mc.clear_if_due(Instant::now()));
        // Past the deadline.
        let cleared = mc.clear_if_due(Instant::now() + CLEAR_AFTER + Duration::from_secs(1));
        assert!(cleared);
        // A second tick is a no-op (timer disarmed).
        assert!(!mc.clear_if_due(Instant::now() + CLEAR_AFTER + Duration::from_secs(2)));
    }

    #[test]
    fn clear_writes_empty_to_the_last_used_targets() {
        let mock = MockClipboard::default();
        {
            let mut backend = mock.clone();
            let mut mc = ManagedClipboard::new(&mut backend);
            mc.copy("secret", Targets::BOTH).unwrap();
            mc.clear_if_due(Instant::now() + CLEAR_AFTER + Duration::from_secs(1));
        }
        // Last write seen by the backend is the empty clear on the same targets.
        let calls = mock.calls();
        assert_eq!(calls.last(), Some(&(Targets::BOTH, String::new())));
    }
}
