//! Keybinding indirection: handlers resolve a [`KeyEvent`] to a logical
//! [`Action`] via a [`Keymap`], instead of matching raw key codes. Two presets
//! exist — `Vim` (j/k/h/l + single-letter actions, the historical bindings) and
//! `Nano` (arrow navigation + Ctrl-chord actions). Navigation arrows, Enter,
//! Esc, and Tab are identical in both modes; only the letter/chord bindings
//! differ, and only on contexts that define them (the main panes + kind
//! picker). Text-entry screens resolve the same command keys in both modes.

pub use bward_core::KeybindMode;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// A logical action a key triggers. The same key can map to different actions
/// in different [`Context`]s (e.g. `c` copies the password in the list but the
/// selected field in the detail pane).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    // Navigation (mode-divergent on main panes + kind picker).
    NavDown,
    NavUp,
    NavLeft,
    NavRight,
    PageDown,
    PageUp,
    // Tree.
    TreeToggle,
    // Main item surface.
    Reveal,
    Search,
    CopyPassword,
    CopyUsername,
    CopyField,
    NewItem,
    EditItem,
    DeleteItem,
    RestoreItem,
    OpenUri,
    Resync,
    CycleType,
    Quit,
    Lock,
    // Generic dialog / form / auth (mode-independent).
    CycleFocus,
    Submit,
    Cancel,
    Accept,
    Decline,
    ForgetAccount,
    ToggleTrust,
    // Form editor.
    FocusNext,
    FocusPrev,
    ToggleReveal,
}

/// Which screen / pane is resolving the key. Determines what a key means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    Tree,
    List,
    Detail,
    Search,
    Login,
    Setup,
    Mfa,
    Unlock,
    Form,
    Confirm,
    KindPicker,
}

#[derive(Debug, Clone, Copy)]
pub struct Keymap {
    pub mode: KeybindMode,
}

fn ctrl(key: &KeyEvent, c: char) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char(c)
}

/// A plain (non-Ctrl) character press. Shift is ignored so uppercase letters
/// like `E`/`D` still match.
fn plain(key: &KeyEvent, c: char) -> bool {
    !key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char(c)
}

impl Keymap {
    pub fn new(mode: KeybindMode) -> Self {
        Self { mode }
    }

    fn is_vim(&self) -> bool {
        matches!(self.mode, KeybindMode::Vim)
    }

    /// Resolve a key in a context to its action, or `None` if unbound (e.g. a
    /// character that should be typed into a text field).
    pub fn action(&self, ctx: Context, key: KeyEvent) -> Option<Action> {
        match ctx {
            Context::Tree => self.tree(key),
            Context::List => self.list(key),
            Context::Detail => self.detail(key),
            Context::Search => self.search(key),
            Context::Confirm => self.confirm(key),
            Context::KindPicker => self.kind_picker(key),
            Context::Login => self.login(key),
            Context::Setup => self.text_form(key),
            Context::Mfa => self.mfa(key),
            Context::Unlock => self.unlock(key),
            Context::Form => self.form(key),
        }
    }

    // Actions handled before pane dispatch on the main screen: focus cycling,
    // quit, and the type-filter cycle. Same set in every main pane.
    fn main_global(&self, key: KeyEvent) -> Option<Action> {
        if key.code == KeyCode::Tab {
            return Some(Action::CycleFocus);
        }
        match self.mode {
            KeybindMode::Vim => {
                if plain(&key, 'q') {
                    return Some(Action::Quit);
                }
                if plain(&key, 't') {
                    return Some(Action::CycleType);
                }
            }
            KeybindMode::Nano => {
                if ctrl(&key, 'x') {
                    return Some(Action::Quit);
                }
                if ctrl(&key, 'f') {
                    return Some(Action::CycleType);
                }
            }
        }
        None
    }

    fn nav(&self, key: KeyEvent) -> Option<Action> {
        // Arrows + Page keys are identical in both modes.
        match key.code {
            KeyCode::Down => return Some(Action::NavDown),
            KeyCode::Up => return Some(Action::NavUp),
            KeyCode::Left => return Some(Action::NavLeft),
            KeyCode::Right => return Some(Action::NavRight),
            KeyCode::PageDown => return Some(Action::PageDown),
            KeyCode::PageUp => return Some(Action::PageUp),
            _ => {}
        }
        match self.mode {
            KeybindMode::Vim => {
                if plain(&key, 'j') {
                    Some(Action::NavDown)
                } else if plain(&key, 'k') {
                    Some(Action::NavUp)
                } else if plain(&key, 'h') {
                    Some(Action::NavLeft)
                } else if plain(&key, 'l') {
                    Some(Action::NavRight)
                } else {
                    None
                }
            }
            KeybindMode::Nano => {
                if ctrl(&key, 'v') {
                    Some(Action::PageDown)
                } else if ctrl(&key, 'y') {
                    Some(Action::PageUp)
                } else {
                    None
                }
            }
        }
    }

    fn tree(&self, key: KeyEvent) -> Option<Action> {
        if let Some(a) = self.main_global(key) {
            return Some(a);
        }
        if matches!(key.code, KeyCode::Char(' ') | KeyCode::Enter) {
            return Some(Action::TreeToggle);
        }
        self.nav(key)
    }

    fn list(&self, key: KeyEvent) -> Option<Action> {
        if let Some(a) = self.main_global(key) {
            return Some(a);
        }
        if let Some(a) = self.nav(key) {
            return Some(a);
        }
        if key.code == KeyCode::Char(' ') {
            return Some(Action::Reveal);
        }
        if key.code == KeyCode::Enter {
            return Some(Action::OpenUri);
        }
        if key.code == KeyCode::Esc {
            return Some(Action::Quit);
        }
        if self.is_vim() {
            vim_list_letter(key)
        } else {
            nano_list_chord(key)
        }
    }

    fn detail(&self, key: KeyEvent) -> Option<Action> {
        if let Some(a) = self.main_global(key) {
            return Some(a);
        }
        if let Some(a) = self.nav(key) {
            return Some(a);
        }
        if key.code == KeyCode::Char(' ') {
            return Some(Action::Reveal);
        }
        if (self.is_vim() && plain(&key, 'c')) || (!self.is_vim() && ctrl(&key, 'c')) {
            return Some(Action::CopyField);
        }
        None
    }

    fn search(&self, key: KeyEvent) -> Option<Action> {
        // Only focus-cycling is resolved here; Enter/Esc and text are owned by
        // the search input handler (`handle_search_key`).
        match key.code {
            KeyCode::Tab => Some(Action::CycleFocus),
            _ => None,
        }
    }

    fn confirm(&self, key: KeyEvent) -> Option<Action> {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => Some(Action::Accept),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => Some(Action::Decline),
            _ => None,
        }
    }

    fn kind_picker(&self, key: KeyEvent) -> Option<Action> {
        if matches!(key.code, KeyCode::Enter | KeyCode::Char(' ')) {
            return Some(Action::Submit);
        }
        if key.code == KeyCode::Esc {
            return Some(Action::Cancel);
        }
        self.nav(key)
    }

    // --- Auth / text-entry contexts: command keys identical in both modes. ---

    fn auth_common(&self, key: KeyEvent) -> Option<Action> {
        if ctrl(&key, 'c') {
            return Some(Action::Cancel);
        }
        match key.code {
            KeyCode::Tab => Some(Action::CycleFocus),
            KeyCode::Enter => Some(Action::Submit),
            _ => None,
        }
    }

    fn login(&self, key: KeyEvent) -> Option<Action> {
        if ctrl(&key, 'd') {
            return Some(Action::ForgetAccount);
        }
        // The forget confirmation (y/N) is resolved by the screen via Confirm.
        self.auth_common(key)
    }

    fn unlock(&self, key: KeyEvent) -> Option<Action> {
        if ctrl(&key, 'd') {
            return Some(Action::ForgetAccount);
        }
        self.auth_common(key)
    }

    fn mfa(&self, key: KeyEvent) -> Option<Action> {
        match key.code {
            KeyCode::Left => return Some(Action::NavLeft),
            KeyCode::Right => return Some(Action::NavRight),
            KeyCode::Char('x') | KeyCode::Char('X') => return Some(Action::ToggleTrust),
            _ => {}
        }
        self.auth_common(key)
    }

    fn text_form(&self, key: KeyEvent) -> Option<Action> {
        self.auth_common(key)
    }

    /// The item editor: ^S submits (Enter inserts a newline in notes), ^R
    /// toggles reveal, Tab/↓ and BackTab/↑ move between fields, ←/→ cycle a
    /// choice field. Mode-independent. ←/→ are returned as nav actions; the
    /// editor only treats them as choice-cycling when a choice field is focused
    /// and otherwise passes them to the text cursor.
    fn form(&self, key: KeyEvent) -> Option<Action> {
        if ctrl(&key, 's') {
            return Some(Action::Submit);
        }
        if ctrl(&key, 'r') {
            return Some(Action::ToggleReveal);
        }
        match key.code {
            KeyCode::Esc => Some(Action::Cancel),
            KeyCode::Tab | KeyCode::Down => Some(Action::FocusNext),
            KeyCode::BackTab | KeyCode::Up => Some(Action::FocusPrev),
            KeyCode::Left => Some(Action::NavLeft),
            KeyCode::Right => Some(Action::NavRight),
            _ => None,
        }
    }

    /// The display key(s) for an action in the current mode, for hint bars.
    pub fn label(&self, action: Action) -> &'static str {
        use Action::*;
        match (self.mode, action) {
            (_, CycleFocus) => "Tab",
            (_, Reveal) => "Space",
            (_, TreeToggle) => "Space",
            // Vim labels.
            (KeybindMode::Vim, NavDown) => "j/k",
            (KeybindMode::Vim, Search) => "/",
            (KeybindMode::Vim, CopyPassword) => "c",
            (KeybindMode::Vim, CopyField) => "c",
            (KeybindMode::Vim, CopyUsername) => "u",
            (KeybindMode::Vim, NewItem) => "n",
            (KeybindMode::Vim, EditItem) => "E",
            (KeybindMode::Vim, DeleteItem) => "D",
            (KeybindMode::Vim, RestoreItem) => "R",
            (KeybindMode::Vim, OpenUri) => "o",
            (KeybindMode::Vim, Resync) => "r",
            (KeybindMode::Vim, CycleType) => "t",
            (KeybindMode::Vim, Quit) => "q",
            (KeybindMode::Vim, Lock) => "Q",
            // Nano labels.
            (KeybindMode::Nano, NavDown) => "↑/↓",
            (KeybindMode::Nano, Search) => "^W",
            (KeybindMode::Nano, CopyPassword) => "^C",
            (KeybindMode::Nano, CopyField) => "^C",
            (KeybindMode::Nano, CopyUsername) => "^U",
            (KeybindMode::Nano, NewItem) => "^N",
            (KeybindMode::Nano, EditItem) => "^E",
            (KeybindMode::Nano, DeleteItem) => "^D",
            (KeybindMode::Nano, RestoreItem) => "^T",
            (KeybindMode::Nano, OpenUri) => "^O",
            (KeybindMode::Nano, Resync) => "^R",
            (KeybindMode::Nano, CycleType) => "^F",
            (KeybindMode::Nano, Quit) => "^X",
            (KeybindMode::Nano, Lock) => "^L",
            _ => "",
        }
    }
}

/// Shared vim-preset keymap for unit tests across the crate's modules.
#[cfg(test)]
pub(crate) fn vim_keymap() -> Keymap {
    Keymap::new(KeybindMode::Vim)
}

fn vim_list_letter(key: KeyEvent) -> Option<Action> {
    let a = if plain(&key, 'c') || plain(&key, 'p') {
        Action::CopyPassword
    } else if plain(&key, 'u') {
        Action::CopyUsername
    } else if plain(&key, '/') {
        Action::Search
    } else if plain(&key, 'n') {
        Action::NewItem
    } else if plain(&key, 'E') {
        Action::EditItem
    } else if plain(&key, 'D') {
        Action::DeleteItem
    } else if plain(&key, 'R') {
        Action::RestoreItem
    } else if plain(&key, 'o') {
        Action::OpenUri
    } else if plain(&key, 'r') {
        Action::Resync
    } else if plain(&key, 'Q') {
        Action::Lock
    } else {
        return None;
    };
    Some(a)
}

fn nano_list_chord(key: KeyEvent) -> Option<Action> {
    let a = if ctrl(&key, 'c') {
        Action::CopyPassword
    } else if ctrl(&key, 'u') {
        Action::CopyUsername
    } else if ctrl(&key, 'w') {
        Action::Search
    } else if ctrl(&key, 'n') {
        Action::NewItem
    } else if ctrl(&key, 'e') {
        Action::EditItem
    } else if ctrl(&key, 'd') {
        Action::DeleteItem
    } else if ctrl(&key, 't') {
        Action::RestoreItem
    } else if ctrl(&key, 'o') {
        Action::OpenUri
    } else if ctrl(&key, 'r') {
        Action::Resync
    } else if ctrl(&key, 'l') {
        Action::Lock
    } else {
        return None;
    };
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }
    fn ck(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }
    fn code(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn vim_list_letters_resolve() {
        let km = Keymap::new(KeybindMode::Vim);
        assert_eq!(km.action(Context::List, k('j')), Some(Action::NavDown));
        assert_eq!(km.action(Context::List, k('c')), Some(Action::CopyPassword));
        assert_eq!(km.action(Context::List, k('u')), Some(Action::CopyUsername));
        assert_eq!(km.action(Context::List, k('/')), Some(Action::Search));
        assert_eq!(km.action(Context::List, k('q')), Some(Action::Quit));
        assert_eq!(km.action(Context::List, k('D')), Some(Action::DeleteItem));
    }

    #[test]
    fn nano_list_uses_chords_not_letters() {
        let km = Keymap::new(KeybindMode::Nano);
        // Bare letters do nothing in nano.
        assert_eq!(km.action(Context::List, k('j')), None);
        assert_eq!(km.action(Context::List, k('c')), None);
        assert_eq!(km.action(Context::List, k('q')), None);
        // Chords + arrows do.
        assert_eq!(
            km.action(Context::List, ck('c')),
            Some(Action::CopyPassword)
        );
        assert_eq!(km.action(Context::List, ck('w')), Some(Action::Search));
        assert_eq!(km.action(Context::List, ck('x')), Some(Action::Quit));
        assert_eq!(
            km.action(Context::List, code(KeyCode::Down)),
            Some(Action::NavDown)
        );
    }

    #[test]
    fn arrows_and_tab_work_in_both_modes() {
        for mode in [KeybindMode::Vim, KeybindMode::Nano] {
            let km = Keymap::new(mode);
            assert_eq!(
                km.action(Context::List, code(KeyCode::Down)),
                Some(Action::NavDown)
            );
            assert_eq!(
                km.action(Context::List, code(KeyCode::Tab)),
                Some(Action::CycleFocus)
            );
            assert_eq!(
                km.action(Context::Tree, code(KeyCode::Enter)),
                Some(Action::TreeToggle)
            );
        }
    }

    #[test]
    fn detail_copy_is_context_specific() {
        let vim = Keymap::new(KeybindMode::Vim);
        assert_eq!(vim.action(Context::Detail, k('c')), Some(Action::CopyField));
        let nano = Keymap::new(KeybindMode::Nano);
        assert_eq!(nano.action(Context::Detail, k('c')), None);
        assert_eq!(
            nano.action(Context::Detail, ck('c')),
            Some(Action::CopyField)
        );
    }

    #[test]
    fn kind_picker_nav_is_mode_divergent() {
        assert_eq!(
            Keymap::new(KeybindMode::Vim).action(Context::KindPicker, k('j')),
            Some(Action::NavDown)
        );
        assert_eq!(
            Keymap::new(KeybindMode::Nano).action(Context::KindPicker, k('j')),
            None
        );
        // Choose/cancel universal.
        assert_eq!(
            Keymap::new(KeybindMode::Nano).action(Context::KindPicker, code(KeyCode::Enter)),
            Some(Action::Submit)
        );
    }

    #[test]
    fn confirm_yes_no_universal() {
        for mode in [KeybindMode::Vim, KeybindMode::Nano] {
            let km = Keymap::new(mode);
            assert_eq!(km.action(Context::Confirm, k('y')), Some(Action::Accept));
            assert_eq!(km.action(Context::Confirm, k('n')), Some(Action::Decline));
        }
    }

    #[test]
    fn auth_command_keys_identical_across_modes() {
        for mode in [KeybindMode::Vim, KeybindMode::Nano] {
            let km = Keymap::new(mode);
            assert_eq!(
                km.action(Context::Login, code(KeyCode::Enter)),
                Some(Action::Submit)
            );
            assert_eq!(km.action(Context::Login, ck('c')), Some(Action::Cancel));
            assert_eq!(
                km.action(Context::Login, ck('d')),
                Some(Action::ForgetAccount)
            );
            assert_eq!(km.action(Context::Mfa, k('x')), Some(Action::ToggleTrust));
        }
    }

    #[test]
    fn typed_chars_fall_through_on_text_contexts() {
        let km = Keymap::new(KeybindMode::Vim);
        // A password may contain 'j','c',etc — must not resolve to an action.
        assert_eq!(km.action(Context::Login, k('j')), None);
        assert_eq!(km.action(Context::Setup, k('c')), None);
        assert_eq!(km.action(Context::Search, k('a')), None);
    }
}
