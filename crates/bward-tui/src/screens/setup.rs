//! Setup screen: collects server URL + email, sent as SetupConfig.

use crossterm::event::KeyEvent;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::keymap::{Action, Context, Keymap};
use crate::widgets::TextInput;

#[derive(Debug)]
pub struct SetupState {
    pub server: TextInput,
    pub email: TextInput,
    pub focus: Field,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Server,
    Email,
}

impl Default for SetupState {
    fn default() -> Self {
        Self {
            server: TextInput::with_value("https://vault.bitwarden.com", false),
            email: TextInput::new(false),
            focus: Field::Server,
            error: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SetupAction {
    None,
    Submit { server: String, email: String },
    Abort,
}

pub fn handle_key(state: &mut SetupState, key: KeyEvent, keymap: &Keymap) -> SetupAction {
    match keymap.action(Context::Setup, key) {
        Some(Action::Cancel) => SetupAction::Abort,
        Some(Action::CycleFocus) => {
            state.focus = match state.focus {
                Field::Server => Field::Email,
                Field::Email => Field::Server,
            };
            SetupAction::None
        }
        Some(Action::Submit) => {
            // Enter in the second field submits; in the first, advance.
            match state.focus {
                Field::Server => {
                    state.focus = Field::Email;
                    SetupAction::None
                }
                Field::Email => {
                    if state.email.value().is_empty() {
                        state.error = Some("email is required".into());
                        SetupAction::None
                    } else if state.server.value().is_empty() {
                        state.error = Some("server is required".into());
                        SetupAction::None
                    } else {
                        // Trim both: a pasted email/server commonly carries
                        // surrounding whitespace, which makes the server reject
                        // the (otherwise correct) account as "invalid".
                        SetupAction::Submit {
                            server: state.server.value().trim().to_string(),
                            email: state.email.value().trim().to_string(),
                        }
                    }
                }
            }
        }
        _ => {
            match state.focus {
                Field::Server => {
                    state.server.handle_key(key);
                }
                Field::Email => {
                    state.email.handle_key(key);
                }
            }
            SetupAction::None
        }
    }
}

pub fn render(f: &mut Frame<'_>, state: &SetupState) {
    let area = f.area();
    let outer = Block::default()
        .borders(Borders::ALL)
        .title("bward · setup");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // server label + field
            Constraint::Length(1), // email  label + field
            Constraint::Length(1), // spacer
            Constraint::Length(1), // error
            Constraint::Length(1), // help
        ])
        .split(inner);

    let server_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(14), Constraint::Min(1)])
        .split(rows[0]);
    f.render_widget(Paragraph::new("Server URL"), server_row[0]);
    state
        .server
        .render_into(server_row[1], f, state.focus == Field::Server);

    let email_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(14), Constraint::Min(1)])
        .split(rows[1]);
    f.render_widget(Paragraph::new("Email"), email_row[0]);
    state
        .email
        .render_into(email_row[1], f, state.focus == Field::Email);

    if let Some(err) = &state.error {
        f.render_widget(Paragraph::new(err.clone()), rows[3]);
    }
    f.render_widget(
        Paragraph::new("Tab/Enter to advance · ^C to abort"),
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
    fn enter_on_server_advances_to_email() {
        let mut s = SetupState::default();
        assert_eq!(s.focus, Field::Server);
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(act, SetupAction::None);
        assert_eq!(s.focus, Field::Email);
    }

    #[test]
    fn enter_on_email_with_value_submits() {
        let mut s = SetupState {
            focus: Field::Email,
            ..Default::default()
        };
        for c in "me@x.com".chars() {
            handle_key(&mut s, k(KeyCode::Char(c)), &km());
        }
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(
            act,
            SetupAction::Submit {
                server: "https://vault.bitwarden.com".to_string(),
                email: "me@x.com".to_string(),
            }
        );
    }

    #[test]
    fn submit_trims_surrounding_whitespace_from_email_and_server() {
        // Simulate a pasted email with leading/trailing spaces.
        let mut s = SetupState {
            focus: Field::Email,
            ..Default::default()
        };
        for c in "  me@x.com  ".chars() {
            handle_key(&mut s, k(KeyCode::Char(c)), &km());
        }
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(
            act,
            SetupAction::Submit {
                server: "https://vault.bitwarden.com".to_string(),
                email: "me@x.com".to_string(),
            }
        );
    }

    #[test]
    fn enter_on_email_without_value_shows_error() {
        let mut s = SetupState {
            focus: Field::Email,
            ..Default::default()
        };
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(act, SetupAction::None);
        assert!(s.error.is_some());
    }

    #[test]
    fn ctrl_c_aborts() {
        let mut s = SetupState::default();
        let act = handle_key(
            &mut s,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &km(),
        );
        assert_eq!(act, SetupAction::Abort);
    }

    #[test]
    fn tab_toggles_focus() {
        let mut s = SetupState::default();
        handle_key(&mut s, k(KeyCode::Tab), &km());
        assert_eq!(s.focus, Field::Email);
        handle_key(&mut s, k(KeyCode::Tab), &km());
        assert_eq!(s.focus, Field::Server);
    }
}
