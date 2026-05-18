//! Main screen: the read-only list of vault items.

use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};

use crate::app::MainState;

pub fn render(f: &mut Frame<'_>, state: &MainState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1), Constraint::Length(1)])
        .split(f.area());

    let items: Vec<ListItem> = state.items.iter()
        .map(|s| {
            let user = s.username.as_deref().unwrap_or("");
            ListItem::new(format!("{:<32} {}", s.name, user))
        })
        .collect();

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("bward"))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));

    let mut state_widget = ListState::default();
    state_widget.select(Some(state.selected));
    f.render_stateful_widget(list, chunks[0], &mut state_widget);

    let status = state.status.clone().unwrap_or_default();
    f.render_widget(Paragraph::new(status), chunks[1]);

    f.render_widget(
        Paragraph::new("j/k move  u copy-user  p copy-pass  q quit"),
        chunks[2],
    );
}
