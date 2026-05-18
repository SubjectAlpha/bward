//! TUI state: Screen enum (one variant per screen) and MainState
//! (the only screen that needs its own struct outside of `screens/`).

use crate::screens::{login, mfa, setup, unlock};

#[derive(Debug)]
pub enum Screen {
    Setup(setup::SetupState),
    Login(login::LoginState),
    Mfa(mfa::MfaState),
    Unlock(unlock::UnlockState),
    Main(MainState),
}

#[derive(Debug, Default)]
pub struct MainState {
    pub items: Vec<bward_core::VaultItemSummary>,
    pub selected: usize,
    pub status: Option<String>,
}

impl MainState {
    pub fn new(items: Vec<bward_core::VaultItemSummary>) -> Self {
        Self { items, selected: 0, status: None }
    }

    pub fn selected_id(&self) -> Option<&bward_core::ItemId> {
        self.items.get(self.selected).map(|s| &s.id)
    }

    pub fn move_up(&mut self) {
        if self.selected > 0 { self.selected -= 1; }
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.items.len() { self.selected += 1; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_core::{ItemId, ItemKind, VaultItemSummary};

    fn fake(id: &str) -> VaultItemSummary {
        VaultItemSummary {
            id: ItemId::new(id),
            name: id.into(),
            username: None, uri_host: None,
            kind: ItemKind::Login,
            folder: None, org: None,
            has_totp: false,
        }
    }

    #[test]
    fn main_state_move_down_then_up_returns_to_zero() {
        let mut s = MainState::new(vec![fake("a"), fake("b")]);
        s.move_down();
        assert_eq!(s.selected, 1);
        s.move_up();
        assert_eq!(s.selected, 0);
    }

    #[test]
    fn main_state_move_up_at_zero_is_noop() {
        let mut s = MainState::new(vec![fake("a")]);
        s.move_up();
        assert_eq!(s.selected, 0);
    }

    #[test]
    fn main_state_move_down_past_end_is_noop() {
        let mut s = MainState::new(vec![fake("a")]);
        s.move_down();
        assert_eq!(s.selected, 0);
    }
}
