//! Auto-dismissing status-line toast.

use std::time::{Duration, Instant};

use ratatui::layout::Rect;
use ratatui::prelude::Frame;
use ratatui::style::{Color, Style};
use ratatui::widgets::Paragraph;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub expires_at: Instant,
    pub severity: Severity,
}

impl Toast {
    pub fn info(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_secs(5),
            severity: Severity::Info,
        }
    }

    pub fn warn(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_secs(5),
            severity: Severity::Warn,
        }
    }

    pub fn error(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            expires_at: Instant::now() + Duration::from_secs(10),
            severity: Severity::Error,
        }
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

pub fn render(f: &mut Frame<'_>, area: Rect, toast: Option<&Toast>) {
    let Some(t) = toast else {
        return;
    };
    let color = match t.severity {
        Severity::Info => Color::Reset,
        Severity::Warn => Color::Yellow,
        Severity::Error => Color::Red,
    };
    f.render_widget(
        Paragraph::new(t.message.clone()).style(Style::default().fg(color)),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_dismisses_after_5s() {
        let mut t = Toast::info("ok");
        t.expires_at = Instant::now() - Duration::from_millis(1);
        assert!(t.is_expired());
    }

    #[test]
    fn error_lasts_longer_than_info() {
        let info = Toast::info("ok");
        let err = Toast::error("oops");
        assert!(err.expires_at > info.expires_at);
    }

    #[test]
    fn severity_round_trips() {
        let t = Toast::warn("hmm");
        assert_eq!(t.severity, Severity::Warn);
    }
}
