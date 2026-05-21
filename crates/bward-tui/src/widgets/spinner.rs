//! Animated braille spinner, shown as a subtle one-line indicator while a
//! request is in flight (not a modal).

use ratatui::layout::Rect;
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// Braille spinner frames (10-frame rotation).
pub const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// The glyph for a given animation frame index.
pub fn glyph(frame: usize) -> &'static str {
    FRAMES[frame % FRAMES.len()]
}

/// Draw a single "<spinner> <label>" line on the bottom row of the frame.
pub fn render(f: &mut Frame<'_>, frame: usize, label: &str) {
    let area = f.area();
    if area.height == 0 || area.width == 0 {
        return;
    }
    let row = Rect {
        x: area.x,
        y: area.y + area.height - 1,
        width: area.width,
        height: 1,
    };
    let line = Line::from(vec![
        Span::styled(glyph(frame), Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!(" {label}")),
    ]);
    f.render_widget(Paragraph::new(line), row);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyph_rotates_through_all_frames() {
        assert_eq!(glyph(0), FRAMES[0]);
        assert_eq!(glyph(FRAMES.len()), FRAMES[0]);
        assert_eq!(glyph(FRAMES.len() + 3), FRAMES[3]);
    }

    #[test]
    fn render_into_tiny_buffer_does_not_panic() {
        use ratatui::{Terminal, backend::TestBackend};
        let mut term = Terminal::new(TestBackend::new(10, 1)).unwrap();
        term.draw(|f| render(f, 0, "Logging in…")).unwrap();
    }
}
