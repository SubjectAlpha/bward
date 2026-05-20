use std::sync::{Arc, Mutex};

use crate::{Clipboard, ClipboardError, Targets};

#[derive(Debug, Clone, Default)]
pub struct MockClipboard {
    pub log: Arc<Mutex<Vec<(Targets, String)>>>,
}

impl MockClipboard {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn calls(&self) -> Vec<(Targets, String)> {
        self.log.lock().unwrap().clone()
    }
}

impl Clipboard for MockClipboard {
    fn copy(&mut self, text: &str, targets: Targets) -> Result<(), ClipboardError> {
        self.log.lock().unwrap().push((targets, text.to_string()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_records_calls() {
        let mut c = MockClipboard::new();
        c.copy("hi", Targets::BOTH).unwrap();
        c.copy("ho", Targets::CLIPBOARD).unwrap();
        let calls = c.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], (Targets::BOTH, "hi".to_string()));
        assert_eq!(calls[1].1, "ho");
    }

    #[test]
    fn targets_display() {
        assert_eq!(format!("{}", Targets::BOTH), "CLIPBOARD+PRIMARY");
        assert_eq!(format!("{}", Targets::PRIMARY), "PRIMARY");
    }
}
