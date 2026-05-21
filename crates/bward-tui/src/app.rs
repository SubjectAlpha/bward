//! TUI state: Screen enum + MainState.

use std::time::Instant;

use bward_core::VaultItemSummary;
use crossterm::event::{KeyCode, KeyEvent};

use crate::screens::{agent_died, confirm, kind_picker, login, mfa, setup, unlock};
use crate::widgets::{DetailState, FormState, ItemFilter, Toast, TreeWidget};

#[derive(Debug)]
pub enum Screen {
    Setup(setup::SetupState),
    Login(login::LoginState),
    Mfa(mfa::MfaState),
    Unlock(unlock::UnlockState),
    Main(MainState),
    AgentDied(agent_died::AgentDiedState),
    KindPicker(kind_picker::KindPickerState),
    Form(Box<FormState>),
    Confirm(confirm::ConfirmState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Tree,
    List,
    Detail,
    Search,
}

#[derive(Debug)]
pub struct MainState {
    pub all_items: Vec<VaultItemSummary>,
    pub tree: TreeWidget,
    pub list_selected: usize,
    pub search: String,
    pub search_cursor: usize,
    pub focus: Pane,
    pub detail: DetailState,
    pub status: Option<String>,
    pub toast: Option<Toast>,
    pub last_tick: Option<Instant>,
}

impl MainState {
    pub fn new(items: Vec<VaultItemSummary>, tree: TreeWidget) -> Self {
        Self {
            all_items: items,
            tree,
            list_selected: 0,
            search: String::new(),
            search_cursor: 0,
            focus: Pane::List,
            detail: DetailState::default(),
            status: None,
            toast: None,
            last_tick: None,
        }
    }

    /// Items matching the current tree filter and search query (alphabetical).
    pub fn filtered(&self) -> Vec<&VaultItemSummary> {
        let filter = self.tree.item_filter();
        let mut matches: Vec<&VaultItemSummary> = self
            .all_items
            .iter()
            .filter(|i| pass_tree_filter(i, &filter))
            .filter(|i| pass_search(i, &self.search))
            .collect();
        matches.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        matches
    }

    pub fn selected_item(&self) -> Option<&VaultItemSummary> {
        self.filtered().get(self.list_selected).copied()
    }

    pub fn move_up(&mut self) {
        if self.list_selected > 0 {
            self.list_selected -= 1;
        }
    }

    pub fn move_down(&mut self) {
        let n = self.filtered().len();
        if self.list_selected + 1 < n {
            self.list_selected += 1;
        }
    }

    /// Number of items a Page Up/Down jump moves.
    pub const PAGE: usize = 10;

    pub fn page_up(&mut self) {
        self.list_selected = self.list_selected.saturating_sub(Self::PAGE);
    }

    pub fn page_down(&mut self) {
        let n = self.filtered().len();
        if n > 0 {
            self.list_selected = (self.list_selected + Self::PAGE).min(n - 1);
        }
    }

    /// Move the detail-pane field cursor, clamped to the item's copyable fields.
    pub fn detail_down(&mut self) {
        let n = self
            .selected_item()
            .map(|i| crate::widgets::detail::copyable_fields(i).len())
            .unwrap_or(0);
        if n > 0 && self.detail.selected + 1 < n {
            self.detail.selected += 1;
        }
    }

    pub fn detail_up(&mut self) {
        self.detail.selected = self.detail.selected.saturating_sub(1);
    }

    pub fn clear_expired_toast(&mut self) {
        if let Some(t) = &self.toast {
            if t.is_expired() {
                self.toast = None;
            }
        }
    }

    pub fn cycle_focus(&mut self) {
        self.focus = match self.focus {
            Pane::Tree => Pane::List,
            Pane::List => Pane::Detail,
            Pane::Detail => Pane::Search,
            Pane::Search => Pane::Tree,
        };
    }
}

fn pass_tree_filter(item: &VaultItemSummary, filter: &ItemFilter) -> bool {
    match filter {
        ItemFilter::Trash => item.deleted,
        ItemFilter::All => !item.deleted,
        ItemFilter::Vault => !item.deleted && item.org.is_none(),
        ItemFilter::Org(id) => !item.deleted && item.org.as_ref() == Some(id),
        ItemFilter::Folder(id) => !item.deleted && item.folder.as_ref() == Some(id),
    }
}

fn pass_search(item: &VaultItemSummary, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    item.name.to_lowercase().contains(&q)
        || item
            .username
            .as_deref()
            .map(|s| s.to_lowercase().contains(&q))
            .unwrap_or(false)
        || item
            .uri_host
            .as_deref()
            .map(|s| s.to_lowercase().contains(&q))
            .unwrap_or(false)
}

#[derive(Debug, PartialEq, Eq)]
pub enum SearchAction {
    None,
    Filter,
    Done,
}

pub fn handle_search_key(state: &mut MainState, key: KeyEvent) -> SearchAction {
    match key.code {
        KeyCode::Esc => {
            state.search.clear();
            state.search_cursor = 0;
            state.focus = Pane::List;
            SearchAction::Done
        }
        KeyCode::Enter => {
            state.focus = Pane::List;
            SearchAction::Done
        }
        KeyCode::Char(c) => {
            state.search.insert(state.search_cursor, c);
            state.search_cursor += c.len_utf8();
            state.list_selected = 0;
            state.detail = DetailState::default();
            SearchAction::Filter
        }
        KeyCode::Backspace => {
            if state.search_cursor > 0 {
                let prev = state.search[..state.search_cursor]
                    .chars()
                    .last()
                    .map(|c| c.len_utf8())
                    .unwrap_or(0);
                state.search_cursor -= prev;
                state
                    .search
                    .replace_range(state.search_cursor..state.search_cursor + prev, "");
                state.list_selected = 0;
                state.detail = DetailState::default();
            }
            SearchAction::Filter
        }
        _ => SearchAction::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_core::{ItemId, ItemKind};

    fn fake(id: &str, name: &str, org: Option<&str>) -> VaultItemSummary {
        VaultItemSummary {
            id: ItemId::new(id),
            name: name.into(),
            username: None,
            uri_host: None,
            kind: ItemKind::Login,
            folder: None,
            org: org.map(|o| bward_core::OrgId(o.into())),
            has_totp: false,
            favorite: false,
            deleted: false,
        }
    }

    #[test]
    fn search_filters_by_name_substring_case_insensitive() {
        let items = vec![
            fake("1", "Google", None),
            fake("2", "github", None),
            fake("3", "Other", None),
        ];
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        s.search = "git".into();
        let r = s.filtered();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "github");
    }

    #[test]
    fn alphabetical_sort_by_name() {
        let items = vec![
            fake("1", "Zoo", None),
            fake("2", "Apple", None),
            fake("3", "mango", None),
        ];
        let s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        let r = s.filtered();
        assert_eq!(r[0].name, "Apple");
        assert_eq!(r[1].name, "mango");
        assert_eq!(r[2].name, "Zoo");
    }

    #[test]
    fn move_down_clamped() {
        let items = vec![fake("1", "a", None), fake("2", "b", None)];
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        s.move_down();
        s.move_down();
        assert_eq!(s.list_selected, 1);
    }

    #[test]
    fn page_down_then_up_jumps_and_clamps() {
        let items: Vec<_> = (0..25)
            .map(|i| fake(&i.to_string(), &format!("item{i:02}"), None))
            .collect();
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        s.page_down();
        assert_eq!(s.list_selected, MainState::PAGE); // 10
        s.page_down();
        assert_eq!(s.list_selected, 2 * MainState::PAGE); // 20
        s.page_down();
        assert_eq!(s.list_selected, 24); // clamped to last (25 items)
        s.page_up();
        assert_eq!(s.list_selected, 24 - MainState::PAGE); // 14
        s.page_up();
        s.page_up();
        assert_eq!(s.list_selected, 0); // saturates at 0
    }

    fn fake_del(id: &str, name: &str, deleted: bool) -> VaultItemSummary {
        let mut s = fake(id, name, None);
        s.deleted = deleted;
        s
    }

    #[test]
    fn live_views_hide_deleted_items() {
        let items = vec![fake_del("1", "Live", false), fake_del("2", "Trashed", true)];
        let s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        let names: Vec<&str> = s.filtered().iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["Live"]);
    }

    #[test]
    fn trash_filter_shows_only_deleted() {
        let items = vec![fake_del("1", "Live", false), fake_del("2", "Trashed", true)];
        let s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        let only_trash: Vec<&VaultItemSummary> = s
            .all_items
            .iter()
            .filter(|i| pass_tree_filter(i, &ItemFilter::Trash))
            .collect();
        assert_eq!(only_trash.len(), 1);
        assert_eq!(only_trash[0].name, "Trashed");
    }
}
