//! Yes/no confirmation modal for destructive actions and discarding a dirty form.

use bward_core::ItemId;
use crossterm::event::KeyEvent;
use ratatui::layout::{Constraint, Direction, Layout};

use crate::keymap::{Action, Context, Keymap};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::widgets::FormState;

/// What a confirmed "yes" should carry out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    SoftDelete(ItemId),
    PermanentDelete(ItemId),
    DiscardForm,
}

#[derive(Debug)]
pub struct ConfirmState {
    pub prompt: String,
    pub action: PendingAction,
    /// Present only for `DiscardForm`: the form to restore if the user says "no".
    pub pending_form: Option<Box<FormState>>,
}

impl ConfirmState {
    pub fn delete(prompt: impl Into<String>, action: PendingAction) -> Self {
        Self {
            prompt: prompt.into(),
            action,
            pending_form: None,
        }
    }
    pub fn discard(form: FormState) -> Self {
        Self {
            prompt: "Discard unsaved changes?".into(),
            action: PendingAction::DiscardForm,
            pending_form: Some(Box::new(form)),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfirmOutcome {
    None,
    Yes,
    No,
}

pub fn handle_key(_state: &ConfirmState, key: KeyEvent, keymap: &Keymap) -> ConfirmOutcome {
    match keymap.action(Context::Confirm, key) {
        Some(Action::Accept) => ConfirmOutcome::Yes,
        Some(Action::Decline) => ConfirmOutcome::No,
        _ => ConfirmOutcome::None,
    }
}

pub fn render(f: &mut Frame<'_>, state: &ConfirmState) {
    let area = f.area();
    let outer = Block::default()
        .borders(Borders::ALL)
        .title("bward · confirm");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);
    f.render_widget(Paragraph::new(state.prompt.as_str()), rows[0]);
    f.render_widget(Paragraph::new("y: yes   n: no"), rows[2]);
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
    fn y_confirms() {
        let s = ConfirmState::delete("x", PendingAction::SoftDelete(ItemId::new("i1")));
        assert_eq!(
            handle_key(&s, k(KeyCode::Char('y')), &km()),
            ConfirmOutcome::Yes
        );
    }

    #[test]
    fn n_and_esc_decline() {
        let s = ConfirmState::delete("x", PendingAction::PermanentDelete(ItemId::new("i1")));
        assert_eq!(
            handle_key(&s, k(KeyCode::Char('n')), &km()),
            ConfirmOutcome::No
        );
        assert_eq!(handle_key(&s, k(KeyCode::Esc), &km()), ConfirmOutcome::No);
    }

    #[test]
    fn enter_confirms() {
        let s = ConfirmState::delete("x", PendingAction::SoftDelete(ItemId::new("i1")));
        assert_eq!(
            handle_key(&s, k(KeyCode::Enter), &km()),
            ConfirmOutcome::Yes
        );
    }
}
