//! Shared key handling for the master-password screens (login + unlock).
//!
//! Both screens behave identically: `^C` aborts, `^D` arms a "forget account"
//! confirmation, `Enter` submits a non-empty password, and any other key is
//! typed into the field. The only difference is the screen's own action enum,
//! so each screen maps [`PasswordOutcome`] onto it.

use crossterm::event::{KeyCode, KeyEvent};

use crate::keymap::{Action, Context, Keymap};
use crate::widgets::TextInput;

/// Outcome of a key press on a master-password screen.
#[derive(Debug, PartialEq, Eq)]
pub enum PasswordOutcome {
    None,
    Abort,
    ForgetAccount,
    Submit(String),
}

/// Drive one key against a password field that also has a `confirm_forget`
/// sub-state. `ctx` is the screen's keymap context (`Login` or `Unlock`).
pub fn handle_key(
    password: &mut TextInput,
    error: &mut Option<String>,
    confirm_forget: &mut bool,
    key: KeyEvent,
    keymap: &Keymap,
    ctx: Context,
) -> PasswordOutcome {
    // ^C aborts from anywhere, including the forget confirmation.
    if keymap.action(ctx, key) == Some(Action::Cancel) {
        return PasswordOutcome::Abort;
    }
    if *confirm_forget {
        // Destructive: only an explicit y/Y confirms. The prompt shows "(y/N)",
        // so Enter (and every other key) must cancel — never wipe on Enter.
        return match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => PasswordOutcome::ForgetAccount,
            _ => {
                *confirm_forget = false;
                PasswordOutcome::None
            }
        };
    }
    match keymap.action(ctx, key) {
        Some(Action::ForgetAccount) => {
            *confirm_forget = true;
            PasswordOutcome::None
        }
        Some(Action::Submit) => {
            if password.value().is_empty() {
                *error = Some("master password is required".into());
                PasswordOutcome::None
            } else {
                PasswordOutcome::Submit(password.value().to_string())
            }
        }
        _ => {
            password.handle_key(key);
            PasswordOutcome::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keymap::vim_keymap;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn run(confirm_forget: &mut bool, key: KeyEvent) -> PasswordOutcome {
        let mut pw = TextInput::new(true);
        let mut err = None;
        handle_key(
            &mut pw,
            &mut err,
            confirm_forget,
            key,
            &vim_keymap(),
            Context::Unlock,
        )
    }

    #[test]
    fn explicit_y_confirms_forget() {
        let mut cf = true;
        assert_eq!(
            run(&mut cf, k(KeyCode::Char('y'))),
            PasswordOutcome::ForgetAccount
        );
    }

    #[test]
    fn enter_does_not_confirm_forget_and_cancels() {
        // Regression guard: the "(y/N)" prompt must not wipe the account on Enter.
        let mut cf = true;
        assert_eq!(run(&mut cf, k(KeyCode::Enter)), PasswordOutcome::None);
        assert!(!cf, "Enter should cancel the forget confirmation");
    }

    #[test]
    fn other_key_cancels_forget() {
        let mut cf = true;
        assert_eq!(run(&mut cf, k(KeyCode::Char('n'))), PasswordOutcome::None);
        assert!(!cf);
    }
}
