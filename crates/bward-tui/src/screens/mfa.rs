//! MFA screen: method picker, 6-digit code, "Trust this device" toggle.

use bward_core::MfaMethod;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::widgets::TextInput;

#[derive(Debug)]
pub struct MfaState {
    pub methods: Vec<MfaMethod>,
    pub method_idx: usize,
    pub code: TextInput,
    pub trust_device: bool,
    pub focus: Field,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Method,
    Code,
    Trust,
}

impl MfaState {
    pub fn new(mut methods: Vec<MfaMethod>) -> Self {
        if methods.is_empty() {
            methods.push(MfaMethod::Totp);
        }
        let method_idx = methods
            .iter()
            .position(|m| matches!(m, MfaMethod::Totp))
            .unwrap_or(0);
        Self {
            methods,
            method_idx,
            code: TextInput::new(false),
            trust_device: false,
            focus: Field::Code,
            error: None,
        }
    }

    pub fn selected_method(&self) -> MfaMethod {
        self.methods[self.method_idx]
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum MfaAction {
    None,
    Submit {
        code: String,
        method: MfaMethod,
        trust_device: bool,
    },
    Abort,
}

pub fn handle_key(state: &mut MfaState, key: KeyEvent) -> MfaAction {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return MfaAction::Abort;
    }
    match key.code {
        KeyCode::Tab => {
            state.focus = match state.focus {
                Field::Method => Field::Code,
                Field::Code => Field::Trust,
                Field::Trust => Field::Method,
            };
            MfaAction::None
        }
        KeyCode::Left | KeyCode::Right if state.focus == Field::Method => {
            if state.methods.len() > 1 {
                state.method_idx = match key.code {
                    KeyCode::Left => {
                        (state.method_idx + state.methods.len() - 1) % state.methods.len()
                    }
                    KeyCode::Right => (state.method_idx + 1) % state.methods.len(),
                    _ => state.method_idx,
                };
            }
            MfaAction::None
        }
        KeyCode::Char(' ') if state.focus == Field::Trust => {
            state.trust_device = !state.trust_device;
            MfaAction::None
        }
        KeyCode::Enter => {
            if state.code.value().is_empty() {
                state.error = Some("code is required".into());
                MfaAction::None
            } else {
                MfaAction::Submit {
                    code: state.code.value().to_string(),
                    method: state.selected_method(),
                    trust_device: state.trust_device,
                }
            }
        }
        _ => {
            if state.focus == Field::Code {
                state.code.handle_key(key);
            }
            MfaAction::None
        }
    }
}

pub fn render(f: &mut Frame<'_>, state: &MfaState) {
    let area = f.area();
    let outer = Block::default().borders(Borders::ALL).title("bward · mfa");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // method line
            Constraint::Length(1), // code line
            Constraint::Length(1), // trust line
            Constraint::Length(1), // spacer
            Constraint::Length(1), // error
            Constraint::Length(1), // help
        ])
        .split(inner);

    let method_str: String = state
        .methods
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let marker = if i == state.method_idx {
                "(•)"
            } else {
                "( )"
            };
            let name = match m {
                MfaMethod::Totp => "TOTP",
                MfaMethod::Email => "Email",
            };
            format!("{marker} {name}")
        })
        .collect::<Vec<_>>()
        .join("   ");
    let method_label = if state.focus == Field::Method {
        "Method >"
    } else {
        "Method  "
    };
    f.render_widget(
        Paragraph::new(format!("{method_label} {method_str}")),
        rows[0],
    );

    let code_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(9), Constraint::Min(1)])
        .split(rows[1]);
    f.render_widget(Paragraph::new("Code"), code_row[0]);
    state
        .code
        .render_into(code_row[1], f, state.focus == Field::Code);

    let check = if state.trust_device { "[x]" } else { "[ ]" };
    let trust_label = if state.focus == Field::Trust {
        ">"
    } else {
        " "
    };
    f.render_widget(
        Paragraph::new(format!("{trust_label} {check} Trust this device")),
        rows[2],
    );

    if let Some(err) = &state.error {
        f.render_widget(Paragraph::new(err.clone()), rows[4]);
    }
    f.render_widget(
        Paragraph::new("Tab to switch field · Space to toggle trust · Enter to submit"),
        rows[5],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn totp_is_default_when_offered() {
        let s = MfaState::new(vec![MfaMethod::Email, MfaMethod::Totp]);
        assert_eq!(s.selected_method(), MfaMethod::Totp);
    }

    #[test]
    fn submitting_returns_full_payload() {
        let mut s = MfaState::new(vec![MfaMethod::Totp, MfaMethod::Email]);
        for c in "482913".chars() {
            handle_key(&mut s, k(KeyCode::Char(c)));
        }
        let act = handle_key(&mut s, k(KeyCode::Enter));
        assert_eq!(
            act,
            MfaAction::Submit {
                code: "482913".into(),
                method: MfaMethod::Totp,
                trust_device: false,
            }
        );
    }

    #[test]
    fn space_on_trust_focus_toggles_flag() {
        let mut s = MfaState::new(vec![MfaMethod::Totp]);
        s.focus = Field::Trust;
        handle_key(&mut s, k(KeyCode::Char(' ')));
        assert!(s.trust_device);
        handle_key(&mut s, k(KeyCode::Char(' ')));
        assert!(!s.trust_device);
    }

    #[test]
    fn right_on_method_focus_cycles_method() {
        let mut s = MfaState::new(vec![MfaMethod::Totp, MfaMethod::Email]);
        s.focus = Field::Method;
        assert_eq!(s.method_idx, 0);
        handle_key(&mut s, k(KeyCode::Right));
        assert_eq!(s.method_idx, 1);
        handle_key(&mut s, k(KeyCode::Right));
        assert_eq!(s.method_idx, 0); // wraps
    }

    #[test]
    fn empty_submit_shows_error() {
        let mut s = MfaState::new(vec![MfaMethod::Totp]);
        let act = handle_key(&mut s, k(KeyCode::Enter));
        assert_eq!(act, MfaAction::None);
        assert!(s.error.is_some());
    }

    #[test]
    fn ctrl_c_aborts() {
        let mut s = MfaState::new(vec![MfaMethod::Totp]);
        let act = handle_key(
            &mut s,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert_eq!(act, MfaAction::Abort);
    }

    #[test]
    fn empty_methods_vec_falls_back_to_totp() {
        let s = MfaState::new(vec![]);
        assert_eq!(s.methods.len(), 1);
        assert_eq!(s.selected_method(), MfaMethod::Totp);
    }
}
