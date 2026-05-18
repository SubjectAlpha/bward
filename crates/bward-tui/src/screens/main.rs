//! Main screen: the read-only list of vault items.

use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};

use crate::app::App;

pub fn render(f: &mut Frame<'_>, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1), Constraint::Length(1)])
        .split(f.area());

    let items: Vec<ListItem> = app.items.iter()
        .map(|s| {
            let user = s.username.as_deref().unwrap_or("");
            ListItem::new(format!("{:<32} {}", s.name, user))
        })
        .collect();

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("bward"))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));

    let mut state = ListState::default();
    state.select(Some(app.selected));
    f.render_stateful_widget(list, chunks[0], &mut state);

    let status = app.status.clone().unwrap_or_default();
    f.render_widget(Paragraph::new(status), chunks[1]);

    f.render_widget(
        Paragraph::new("j/k move  u copy-user  p copy-pass  q quit"),
        chunks[2],
    );
}
