//! Unlock screen: master password only, used when an on-disk vault cache
//! exists. (In B1 this path is never reached because HasCachedVault always
//! returns false — B4 wires it up. The screen is still tested in isolation.)

use crossterm::event::KeyEvent;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::keymap::{Action, Context, Keymap};
use crate::widgets::TextInput;

#[derive(Debug, Default)]
pub struct UnlockState {
    pub password: TextInput,
    pub error: Option<String>,
    /// True while awaiting y/n confirmation of a remove-account request.
    pub confirm_forget: bool,
}

impl UnlockState {
    pub fn new() -> Self {
        Self {
            password: TextInput::new(true),
            error: None,
            confirm_forget: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UnlockAction {
    None,
    Submit { password: String },
    ForgetAccount,
    Abort,
}

pub fn handle_key(state: &mut UnlockState, key: KeyEvent, keymap: &Keymap) -> UnlockAction {
    // ^C aborts from anywhere, including the forget confirmation.
    if keymap.action(Context::Unlock, key) == Some(Action::Cancel) {
        return UnlockAction::Abort;
    }
    if state.confirm_forget {
        return match keymap.action(Context::Confirm, key) {
            Some(Action::Accept) => UnlockAction::ForgetAccount,
            _ => {
                state.confirm_forget = false;
                UnlockAction::None
            }
        };
    }
    match keymap.action(Context::Unlock, key) {
        Some(Action::ForgetAccount) => {
            state.confirm_forget = true;
            UnlockAction::None
        }
        Some(Action::Submit) => {
            if state.password.value().is_empty() {
                state.error = Some("master password is required".into());
                UnlockAction::None
            } else {
                UnlockAction::Submit {
                    password: state.password.value().to_string(),
                }
            }
        }
        _ => {
            state.password.handle_key(key);
            UnlockAction::None
        }
    }
}

pub fn render(f: &mut Frame<'_>, state: &UnlockState) {
    let area = f.area();
    let outer = Block::default()
        .borders(Borders::ALL)
        .title("bward · unlock");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // notice
            Constraint::Length(1), // pw line
            Constraint::Length(1), // spacer
            Constraint::Length(1), // error
            Constraint::Length(1), // help
        ])
        .split(inner);

    f.render_widget(Paragraph::new("Vault is locked."), rows[0]);

    let pw_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(18), Constraint::Min(1)])
        .split(rows[1]);
    f.render_widget(Paragraph::new("Master password"), pw_row[0]);
    state.password.render_into(pw_row[1], f, true);

    if state.confirm_forget {
        f.render_widget(
            Paragraph::new("Remove this account and forget all local data? (y/N)"),
            rows[3],
        );
    } else if let Some(err) = &state.error {
        f.render_widget(Paragraph::new(err.clone()), rows[3]);
    }
    f.render_widget(
        Paragraph::new("Enter to unlock · ^D remove account · ^C to abort"),
        rows[4],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }
    fn km() -> Keymap {
        crate::keymap::Keymap::new(crate::keymap::KeybindMode::Vim)
    }

    #[test]
    fn submit_returns_password() {
        let mut s = UnlockState::new();
        for c in "hunter2".chars() {
            handle_key(&mut s, k(KeyCode::Char(c)), &km());
        }
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(
            act,
            UnlockAction::Submit {
                password: "hunter2".into()
            }
        );
    }

    #[test]
    fn empty_submit_shows_error() {
        let mut s = UnlockState::new();
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(act, UnlockAction::None);
        assert!(s.error.is_some());
    }

    #[test]
    fn ctrl_c_aborts() {
        let mut s = UnlockState::new();
        let act = handle_key(
            &mut s,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &km(),
        );
        assert_eq!(act, UnlockAction::Abort);
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn ctrl_d_arms_forget_then_y_confirms() {
        let mut s = UnlockState::new();
        let armed = handle_key(&mut s, ctrl('d'), &km());
        assert_eq!(armed, UnlockAction::None);
        assert!(s.confirm_forget);
        let act = handle_key(&mut s, k(KeyCode::Char('y')), &km());
        assert_eq!(act, UnlockAction::ForgetAccount);
    }

    #[test]
    fn declining_forget_cancels_without_typing() {
        let mut s = UnlockState::new();
        handle_key(&mut s, ctrl('d'), &km());
        let act = handle_key(&mut s, k(KeyCode::Char('n')), &km());
        assert_eq!(act, UnlockAction::None);
        assert!(!s.confirm_forget);
        assert!(s.password.value().is_empty());
    }
}
