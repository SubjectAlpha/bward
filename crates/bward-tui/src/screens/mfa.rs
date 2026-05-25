//! MFA screen: method picker, 6-digit code, "Trust this device" toggle.

use bward_core::MfaMethod;
use crossterm::event::KeyEvent;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::keymap::{Action, Context, Keymap};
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

pub fn handle_key(state: &mut MfaState, key: KeyEvent, keymap: &Keymap) -> MfaAction {
    match keymap.action(Context::Mfa, key) {
        Some(Action::Cancel) => MfaAction::Abort,
        Some(Action::CycleFocus) => {
            state.focus = match state.focus {
                Field::Method => Field::Code,
                Field::Code => Field::Method,
            };
            MfaAction::None
        }
        Some(dir @ (Action::NavLeft | Action::NavRight)) if state.focus == Field::Method => {
            if state.methods.len() > 1 {
                state.method_idx = match dir {
                    Action::NavLeft => {
                        (state.method_idx + state.methods.len() - 1) % state.methods.len()
                    }
                    _ => (state.method_idx + 1) % state.methods.len(),
                };
            }
            MfaAction::None
        }
        // `x` toggles "trust this device" from anywhere — 2FA codes are numeric,
        // so it never collides with code entry.
        Some(Action::ToggleTrust) => {
            state.trust_device = !state.trust_device;
            MfaAction::None
        }
        Some(Action::Submit) => {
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
    f.render_widget(
        Paragraph::new(format!("  {check} Trust this device  (x)")),
        rows[2],
    );

    if let Some(err) = &state.error {
        f.render_widget(Paragraph::new(err.clone()), rows[4]);
    }
    f.render_widget(
        Paragraph::new("Tab to switch field · x to toggle trust · Enter to submit"),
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
    fn km() -> Keymap {
        crate::keymap::Keymap::new(crate::keymap::KeybindMode::Vim)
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
            handle_key(&mut s, k(KeyCode::Char(c)), &km());
        }
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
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
    fn x_toggles_trust_from_any_focus() {
        let mut s = MfaState::new(vec![MfaMethod::Totp]);
        assert_eq!(s.focus, Field::Code);
        handle_key(&mut s, k(KeyCode::Char('x')), &km());
        assert!(s.trust_device);
        handle_key(&mut s, k(KeyCode::Char('x')), &km());
        assert!(!s.trust_device);
    }

    #[test]
    fn right_on_method_focus_cycles_method() {
        let mut s = MfaState::new(vec![MfaMethod::Totp, MfaMethod::Email]);
        s.focus = Field::Method;
        assert_eq!(s.method_idx, 0);
        handle_key(&mut s, k(KeyCode::Right), &km());
        assert_eq!(s.method_idx, 1);
        handle_key(&mut s, k(KeyCode::Right), &km());
        assert_eq!(s.method_idx, 0); // wraps
    }

    #[test]
    fn empty_submit_shows_error() {
        let mut s = MfaState::new(vec![MfaMethod::Totp]);
        let act = handle_key(&mut s, k(KeyCode::Enter), &km());
        assert_eq!(act, MfaAction::None);
        assert!(s.error.is_some());
    }

    #[test]
    fn ctrl_c_aborts() {
        let mut s = MfaState::new(vec![MfaMethod::Totp]);
        let act = handle_key(
            &mut s,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &km(),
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
