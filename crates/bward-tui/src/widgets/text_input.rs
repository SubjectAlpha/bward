//! Small single-line text input with optional masking.
//!
//! Not a ratatui widget — exposes `render_into(area, frame)` so callers can
//! place it inside their own layouts.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::Paragraph;

#[derive(Debug, Clone, Default)]
pub struct TextInput {
    pub buf: String,
    pub cursor: usize, // byte offset into buf
    pub mask: bool,
}

impl TextInput {
    pub fn new(mask: bool) -> Self {
        Self {
            buf: String::new(),
            cursor: 0,
            mask,
        }
    }

    pub fn with_value(value: impl Into<String>, mask: bool) -> Self {
        let buf = value.into();
        let cursor = buf.len();
        Self { buf, cursor, mask }
    }

    /// Apply a single key event. Returns true if `Enter` was pressed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char(c) => {
                self.buf.insert(self.cursor, c);
                self.cursor += c.len_utf8();
                false
            }
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    let prev = self.buf[..self.cursor]
                        .chars()
                        .last()
                        .map(|c| c.len_utf8())
                        .unwrap_or(0);
                    self.cursor -= prev;
                    self.buf.replace_range(self.cursor..self.cursor + prev, "");
                }
                false
            }
            KeyCode::Left => {
                if self.cursor > 0 {
                    let prev = self.buf[..self.cursor]
                        .chars()
                        .last()
                        .map(|c| c.len_utf8())
                        .unwrap_or(0);
                    self.cursor -= prev;
                }
                false
            }
            KeyCode::Right => {
                if self.cursor < self.buf.len() {
                    let next = self.buf[self.cursor..]
                        .chars()
                        .next()
                        .map(|c| c.len_utf8())
                        .unwrap_or(0);
                    self.cursor += next;
                }
                false
            }
            KeyCode::Home => {
                self.cursor = 0;
                false
            }
            KeyCode::End => {
                self.cursor = self.buf.len();
                false
            }
            KeyCode::Enter => true,
            _ => false,
        }
    }

    pub fn value(&self) -> &str {
        &self.buf
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.cursor = 0;
    }

    /// Render to a single-line area. The caller decides where.
    pub fn render_into(&self, area: Rect, frame: &mut Frame<'_>, focused: bool) {
        let display: String = if self.mask {
            "•".repeat(self.buf.chars().count())
        } else {
            self.buf.clone()
        };
        let style = if focused {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
        };
        let span = if focused {
            Span::styled(format!("{display}_"), style)
        } else {
            Span::styled(display, style)
        };
        frame.render_widget(Paragraph::new(span), area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn type_chars_grows_buffer() {
        let mut ti = TextInput::new(false);
        ti.handle_key(k(KeyCode::Char('h')));
        ti.handle_key(k(KeyCode::Char('i')));
        assert_eq!(ti.value(), "hi");
        assert_eq!(ti.cursor, 2);
    }

    #[test]
    fn backspace_removes_one_char() {
        let mut ti = TextInput::with_value("abc", false);
        ti.handle_key(k(KeyCode::Backspace));
        assert_eq!(ti.value(), "ab");
        assert_eq!(ti.cursor, 2);
    }

    #[test]
    fn left_then_type_inserts_in_middle() {
        let mut ti = TextInput::with_value("ac", false);
        ti.handle_key(k(KeyCode::Left));
        ti.handle_key(k(KeyCode::Char('b')));
        assert_eq!(ti.value(), "abc");
    }

    #[test]
    fn enter_returns_true() {
        let mut ti = TextInput::new(false);
        let submitted = ti.handle_key(k(KeyCode::Enter));
        assert!(submitted);
    }

    #[test]
    fn mask_replaces_display_but_value_is_real() {
        let ti = TextInput::with_value("hunter2", true);
        assert_eq!(ti.value(), "hunter2");
        assert!(ti.mask);
    }

    #[test]
    fn backspace_on_empty_is_noop() {
        let mut ti = TextInput::new(false);
        ti.handle_key(k(KeyCode::Backspace));
        assert_eq!(ti.value(), "");
        assert_eq!(ti.cursor, 0);
    }
}
