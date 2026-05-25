//! Login screen: master password entry. Email + server come from config
//! (the agent loads them and surfaces via Status/NeedsSetup queries).

use crossterm::event::KeyEvent;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::keymap::{Action, Context, Keymap};
use crate::widgets::TextInput;

#[derive(Debug)]
pub struct LoginState {
    pub email: String,
    pub password: TextInput,
    pub error: Option<String>,
    /// True while awaiting y/n confirmation of a remove-account request.
    pub confirm_forget: bool,
}

impl LoginState {
    pub fn new(email: String) -> Self {
        Self {
            email,
            password: TextInput::new(true),
            error: None,
            confirm_forget: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginAction {
    None,
    Submit { password: String },
    ForgetAccount,
    Abort,
}

pub fn handle_key(state: &mut LoginState, key: KeyEvent, keymap: &Keymap) -> LoginAction {
    // ^C aborts from anywhere, including the forget confirmation.
    if keymap.action(Context::Login, key) == Some(Action::Cancel) {
        return LoginAction::Abort;
    }
    if state.confirm_forget {
        return match keymap.action(Context::Confirm, key) {
            Some(Action::Accept) => LoginAction::ForgetAccount,
            _ => {
                state.confirm_forget = false;
                LoginAction::None
            }
        };
    }
    match keymap.action(Context::Login, key) {
        Some(Action::ForgetAccount) => {
            state.confirm_forget = true;
            LoginAction::None
        }
        Some(Action::Submit) => {
            if state.password.value().is_empty() {
                state.error = Some("master password is required".into());
                LoginAction::None
            } else {
                LoginAction::Submit {
                    password: state.password.value().to_string(),
                }
            }
        }
        _ => {
            state.password.handle_key(key);
            LoginAction::None
        }
    }
}

pub fn render(f: &mut Frame<'_>, state: &LoginState) {
    let area = f.area();
    let outer = Block::default()
        .borders(Borders::ALL)
        .title("bward · login");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // email line
            Constraint::Length(1), // password line
            Constraint::Length(1), // spacer
            Constraint::Length(1), // error
            Constraint::Length(1), // help
        ])
        .split(inner);

    f.render_widget(Paragraph::new(format!("Email  {}", state.email)), rows[0]);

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
        Paragraph::new("Enter to log in · ^D remove account · ^C to abort"),
        rows[4],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keymap::KeybindMode;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }
    fn km() -> Keymap {
        Keymap::new(KeybindMode::Vim)
    }

    #[test]
    fn submitting_returns_password() {
        let mut s = LoginState::new("me@x".into());
        for c in "hunter2".chars() {
            handle_key(&mut s, k(KeyCode::Char(c)), &km());
        }
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(
            act,
            LoginAction::Submit {
                password: "hunter2".into()
            }
        );
    }

    #[test]
    fn empty_submit_shows_error() {
        let mut s = LoginState::new("me@x".into());
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(act, LoginAction::None);
        assert!(s.error.is_some());
    }

    #[test]
    fn ctrl_c_aborts() {
        let mut s = LoginState::new("me@x".into());
        let act = handle_key(
            &mut s,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &km(),
        );
        assert_eq!(act, LoginAction::Abort);
    }

    #[test]
    fn password_is_masked() {
        let s = LoginState::new("me@x".into());
        assert!(s.password.mask);
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn ctrl_d_arms_forget_confirmation() {
        let mut s = LoginState::new("me@x".into());
        let act = handle_key(&mut s, ctrl('d'), &km());
        assert_eq!(act, LoginAction::None);
        assert!(s.confirm_forget);
    }

    #[test]
    fn confirming_forget_returns_action() {
        let mut s = LoginState::new("me@x".into());
        handle_key(&mut s, ctrl('d'), &km());
        let act = handle_key(&mut s, k(KeyCode::Char('y')), &km());
        assert_eq!(act, LoginAction::ForgetAccount);
    }

    #[test]
    fn declining_forget_cancels_and_does_not_type() {
        let mut s = LoginState::new("me@x".into());
        handle_key(&mut s, ctrl('d'), &km());
        let act = handle_key(&mut s, k(KeyCode::Char('n')), &km());
        assert_eq!(act, LoginAction::None);
        assert!(!s.confirm_forget);
        assert!(s.password.value().is_empty());
    }
}
