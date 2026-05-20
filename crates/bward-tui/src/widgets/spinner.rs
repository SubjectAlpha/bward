//! Animated braille spinner overlay, shown while a request is in flight.

use ratatui::layout::{Alignment, Rect};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

/// Braille spinner frames (10-frame rotation).
pub const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// The glyph for a given animation frame index.
pub fn glyph(frame: usize) -> &'static str {
    FRAMES[frame % FRAMES.len()]
}

/// Draw a centered "<spinner> <label>" box over the whole frame.
pub fn render(f: &mut Frame<'_>, frame: usize, label: &str) {
    let area = centered(f.area(), label);
    f.render_widget(Clear, area);
    let line = Line::from(vec![
        Span::styled(glyph(frame), Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!(" {label}")),
    ]);
    let p = Paragraph::new(line)
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(p, area);
}

/// A small box centered in `area`, wide enough for the label plus the spinner
/// glyph and borders.
fn centered(area: Rect, label: &str) -> Rect {
    let want = label.chars().count() as u16 + 6;
    let width = want.min(area.width.max(1));
    let height = 3.min(area.height.max(1));
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect {
        x,
        y,
        width,
        height,
    }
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
    fn centered_box_fits_within_area() {
        let area = Rect {
            x: 0,
            y: 0,
            width: 80,
            height: 24,
        };
        let r = centered(area, "Logging in…");
        assert!(r.x + r.width <= area.width);
        assert!(r.y + r.height <= area.height);
        assert_eq!(r.height, 3);
    }

    #[test]
    fn centered_box_clamps_to_tiny_area() {
        let area = Rect {
            x: 0,
            y: 0,
            width: 4,
            height: 1,
        };
        let r = centered(area, "Syncing vault…");
        assert!(r.width <= area.width);
        assert!(r.height <= area.height);
    }
}
