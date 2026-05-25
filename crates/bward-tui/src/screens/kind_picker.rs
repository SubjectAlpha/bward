//! Pick an item kind when creating a new item (shown on `a`).

use bward_core::ItemKind;
use crossterm::event::KeyEvent;
use ratatui::layout::{Constraint, Direction, Layout};

use crate::keymap::{Action, Context, Keymap};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};

const KINDS: [ItemKind; 4] = [
    ItemKind::Login,
    ItemKind::Note,
    ItemKind::Card,
    ItemKind::Identity,
];

#[derive(Debug, Default)]
pub struct KindPickerState {
    pub selected: usize,
}

impl KindPickerState {
    pub fn new() -> Self {
        Self { selected: 0 }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum KindPickerAction {
    None,
    Choose(ItemKind),
    Cancel,
}

fn label(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "Login",
        ItemKind::Note => "Secure Note",
        ItemKind::Card => "Card",
        ItemKind::Identity => "Identity",
    }
}

pub fn handle_key(state: &mut KindPickerState, key: KeyEvent, keymap: &Keymap) -> KindPickerAction {
    match keymap.action(Context::KindPicker, key) {
        Some(Action::Cancel) => KindPickerAction::Cancel,
        Some(Action::NavDown) => {
            if state.selected + 1 < KINDS.len() {
                state.selected += 1;
            }
            KindPickerAction::None
        }
        Some(Action::NavUp) => {
            if state.selected > 0 {
                state.selected -= 1;
            }
            KindPickerAction::None
        }
        Some(Action::Submit) => KindPickerAction::Choose(KINDS[state.selected]),
        _ => KindPickerAction::None,
    }
}

pub fn render(f: &mut Frame<'_>, state: &KindPickerState) {
    let area = f.area();
    let outer = Block::default()
        .borders(Borders::ALL)
        .title("bward · new item");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(inner);

    f.render_widget(Paragraph::new("Choose an item kind:"), rows[0]);

    let items: Vec<ListItem> = KINDS.iter().map(|k| ListItem::new(label(*k))).collect();
    let list = List::new(items).highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut ls = ListState::default();
    ls.select(Some(state.selected));
    f.render_stateful_widget(list, rows[1], &mut ls);

    f.render_widget(Paragraph::new("Enter to choose · Esc to cancel"), rows[2]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keymap::KeybindMode;
    use crossterm::event::{KeyCode, KeyModifiers};
    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }
    fn km() -> Keymap {
        Keymap::new(KeybindMode::Vim)
    }

    #[test]
    fn down_moves_selection() {
        let mut s = KindPickerState::new();
        handle_key(&mut s, k(KeyCode::Down), &km());
        assert_eq!(s.selected, 1);
    }

    #[test]
    fn enter_chooses_selected_kind() {
        let mut s = KindPickerState::new();
        handle_key(&mut s, k(KeyCode::Down), &km()); // Note
        assert_eq!(
            handle_key(&mut s, k(KeyCode::Enter), &km()),
            KindPickerAction::Choose(ItemKind::Note)
        );
    }

    #[test]
    fn esc_cancels() {
        let mut s = KindPickerState::new();
        assert_eq!(
            handle_key(&mut s, k(KeyCode::Esc), &km()),
            KindPickerAction::Cancel
        );
    }

    #[test]
    fn down_clamps_at_end() {
        let mut s = KindPickerState::new();
        for _ in 0..10 {
            handle_key(&mut s, k(KeyCode::Down), &km());
        }
        assert_eq!(s.selected, 3);
        assert_eq!(
            handle_key(&mut s, k(KeyCode::Enter), &km()),
            KindPickerAction::Choose(ItemKind::Identity)
        );
    }
}
