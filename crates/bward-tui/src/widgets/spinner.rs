//! Animated braille spinner, shown as a subtle indicator in the top border row
//! (next to the screen title) while a request is in flight — not a modal.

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

/// Draw "<spinner> <label>" on the top border row, right-aligned next to the
/// title. Rendered over the screen, so it sits in the title bar.
pub fn render(f: &mut Frame<'_>, frame: usize, label: &str) {
    let area = f.area();
    if area.height == 0 || area.width < 4 {
        return;
    }
    let line = Line::from(vec![
        Span::raw(" "),
        Span::styled(glyph(frame), Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!(" {label} ")),
    ]);
    // Clamp to the inner width, leaving the corner cell on the right.
    let w = (line.width() as u16).min(area.width.saturating_sub(2));
    let x = area.x + area.width.saturating_sub(w).saturating_sub(1);
    let rect = Rect {
        x,
        y: area.y,
        width: w,
        height: 1,
    };
    f.render_widget(Paragraph::new(line), rect);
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
    fn render_into_small_buffer_does_not_panic() {
        use ratatui::{Terminal, backend::TestBackend};
        for w in [3u16, 10, 40] {
            let mut term = Terminal::new(TestBackend::new(w, 3)).unwrap();
            term.draw(|f| render(f, 0, "Logging in…")).unwrap();
        }
    }
}
