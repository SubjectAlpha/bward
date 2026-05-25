//! Detail pane — renders the selected item's copyable fields by ItemKind.
//!
//! When the pane is focused, fields are a selectable list (`j`/`k` to move,
//! `c` to copy). Secret fields (password, card number, CVV, identity, notes)
//! come from a `cached_secrets` map populated by the caller via
//! `Request::GetSecret`; masked when absent or when `revealed == false`.

use std::collections::{HashMap, HashSet};

use bward_core::{ItemKind, VaultItemSummary};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub enum FieldKey {
    Password,
    Notes,
    CardNumber,
    CardCvv,
    CardExpiry,
    Totp,
    TotpSecret,
    Username,
    Uri(usize),
    IdentityEmail,
    IdentityPhone,
    IdentityAddress,
    IdentityTitle,
    IdentityFirstName,
    IdentityLastName,
    /// Index into the item's custom fields.
    CustomField(usize),
}

#[derive(Debug, Default)]
pub struct DetailState {
    /// Fields the user has explicitly revealed (Space) — reveal is per-field, so
    /// revealing the password doesn't also unmask notes or custom fields.
    pub revealed: HashSet<FieldKey>,
    /// Decrypted secret values fetched on demand. Wrapped in `Zeroizing` so the
    /// plaintext is wiped from memory when an entry is dropped or the map clears.
    pub cached_secrets: HashMap<FieldKey, Zeroizing<String>>,
    pub totp_display: Option<TotpDisplay>,
    /// Index into [`copyable_fields`] of the highlighted field (Detail pane).
    pub selected: usize,
    /// Set once the master-password reprompt is satisfied for the current item
    /// view; reset whenever the selection changes (DetailState is rebuilt).
    pub reprompt_authorized: bool,
}

#[derive(Debug, Clone)]
pub struct TotpDisplay {
    pub code: String,
    pub seconds_remaining: u32,
    pub fetched_at_window: u64, // unix_seconds / 30, used to detect window rollover
}

/// Ordered list of copyable fields for `item`, as (label, key). Only fields
/// that exist on the item and are fetchable are included.
pub fn copyable_fields(item: &VaultItemSummary) -> Vec<(String, FieldKey)> {
    let fixed: Vec<(&'static str, FieldKey)> = match item.kind {
        ItemKind::Login => {
            let mut v = Vec::new();
            if item.username.is_some() {
                v.push(("Username", FieldKey::Username));
            }
            v.push(("Password", FieldKey::Password));
            if item.has_totp {
                v.push(("TOTP", FieldKey::Totp));
            }
            for i in 0..item.uri_hosts.len() {
                v.push(("URI", FieldKey::Uri(i)));
            }
            v
        }
        ItemKind::Card => vec![
            ("Number", FieldKey::CardNumber),
            ("Expiry", FieldKey::CardExpiry),
            ("CVV", FieldKey::CardCvv),
        ],
        // A secure note's body is its primary field.
        ItemKind::Note => vec![("Notes", FieldKey::Notes)],
        ItemKind::Identity => vec![
            ("Email", FieldKey::IdentityEmail),
            ("Phone", FieldKey::IdentityPhone),
            ("Address", FieldKey::IdentityAddress),
        ],
    };
    let mut v: Vec<(String, FieldKey)> =
        fixed.into_iter().map(|(l, k)| (l.to_string(), k)).collect();

    // Custom fields (any kind), labeled by their name.
    for (i, cf) in item.custom_fields.iter().enumerate() {
        let label = if cf.name.is_empty() {
            format!("Field {}", i + 1)
        } else {
            cf.name.clone()
        };
        v.push((label, FieldKey::CustomField(i)));
    }
    // Non-note kinds carry a side "notes" field; surface it last.
    if item.kind != ItemKind::Note && item.has_notes {
        v.push(("Notes".to_string(), FieldKey::Notes));
    }
    v
}

/// Display string for a field: revealed/cached secret, or a masked placeholder.
fn display_value(key: &FieldKey, item: &VaultItemSummary, state: &DetailState) -> String {
    let cached = state.cached_secrets.get(key);
    match key {
        FieldKey::Username => item.username.clone().unwrap_or_default(),
        FieldKey::Uri(i) => item.uri_hosts.get(*i).cloned().unwrap_or_default(),
        FieldKey::Totp => match &state.totp_display {
            Some(t) => format!("{}   ⏱ {}s", t.code, t.seconds_remaining),
            None => "fetching…".into(),
        },
        FieldKey::CardNumber => match (cached, state.revealed.contains(key)) {
            (Some(s), true) => format_card_number(s),
            _ => "•••• •••• •••• ••••".into(),
        },
        FieldKey::Password | FieldKey::CardCvv => match (cached, state.revealed.contains(key)) {
            (Some(s), true) => s.to_string(),
            _ => "••••••••".into(),
        },
        // Notes are reveal-gated; once revealed show the text as a single line
        // (newlines flattened to spaces, clipped to the pane width). Full,
        // multi-line text is available via copy.
        FieldKey::Notes => match (cached, state.revealed.contains(key)) {
            (Some(s), true) => flatten_note(s),
            _ => "•••••• (Space to reveal)".into(),
        },
        // Custom fields: hidden ones are reveal-gated like passwords; text
        // ones carry their value inline on the summary.
        FieldKey::CustomField(i) => match item.custom_fields.get(*i) {
            Some(f) if f.hidden => match (cached, state.revealed.contains(key)) {
                (Some(s), true) => s.to_string(),
                _ => "••••••••".into(),
            },
            Some(f) => f.value.clone().unwrap_or_default(),
            None => String::new(),
        },
        // Non-secret-by-reveal fields: show cached value or a placeholder.
        _ => match cached {
            Some(s) => s.lines().next().unwrap_or("").to_string(),
            None => "(c to copy)".into(),
        },
    }
}

/// Collapse a (possibly multi-line) note into one display line: trim each line,
/// drop blank ones, join with spaces. The detail pane clips to its width.
fn flatten_note(s: &str) -> String {
    let flat = s
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if flat.is_empty() {
        "(empty note)".into()
    } else {
        flat
    }
}

pub fn render(
    f: &mut Frame<'_>,
    area: Rect,
    item: Option<&VaultItemSummary>,
    state: &DetailState,
    focused: bool,
) {
    let block = Block::default().borders(Borders::ALL).title("Detail");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(item) = item else {
        f.render_widget(Paragraph::new("no item selected"), inner);
        return;
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(0)])
        .split(inner);
    f.render_widget(Paragraph::new(format!("{}\n", item.name)), rows[0]);

    let fields = copyable_fields(item);
    let items: Vec<ListItem> = fields
        .iter()
        .map(|(label, key)| {
            ListItem::new(format!("{label:<8}: {}", display_value(key, item, state)))
        })
        .collect();

    let list = List::new(items)
        .highlight_symbol("▸ ")
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut ls = ListState::default();
    // Only show the selection cursor when this pane is focused.
    if focused && !fields.is_empty() {
        ls.select(Some(state.selected.min(fields.len() - 1)));
    }
    f.render_stateful_widget(list, rows[1], &mut ls);
}

fn format_card_number(num: &str) -> String {
    let digits: String = num.chars().filter(|c| c.is_ascii_digit()).collect();
    digits
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<&str>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(username: Option<&str>, totp: bool, uri: Option<&str>) -> VaultItemSummary {
        VaultItemSummary {
            id: bward_core::ItemId("1".into()),
            name: "x".into(),
            username: username.map(str::to_string),
            uri_host: uri.map(str::to_string),
            uri_hosts: uri.map(str::to_string).into_iter().collect(),
            kind: ItemKind::Login,
            folder: None,
            org: None,
            has_totp: totp,
            has_notes: false,
            custom_fields: vec![],
            reprompt: false,
            favorite: false,
            deleted: false,
        }
    }

    #[test]
    fn formats_card_number_in_4_digit_groups() {
        assert_eq!(
            format_card_number("4111111111111111"),
            "4111 1111 1111 1111"
        );
        assert_eq!(
            format_card_number("4111-1111-1111-1111"),
            "4111 1111 1111 1111"
        );
    }

    #[test]
    fn login_copyable_fields_skip_absent() {
        let f = copyable_fields(&login(None, false, None));
        assert_eq!(
            f.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            vec!["Password"]
        );
        let f = copyable_fields(&login(Some("u"), true, Some("h")));
        assert_eq!(
            f.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            vec!["Username", "Password", "TOTP", "URI"]
        );
    }

    #[test]
    fn login_emits_one_uri_field_per_host() {
        let mut item = login(Some("u"), false, Some("a.example.com"));
        item.uri_hosts = vec!["a.example.com".into(), "b.example.com".into()];
        let f = copyable_fields(&item);
        let uris: Vec<_> = f.iter().filter(|(l, _)| l == "URI").collect();
        assert_eq!(uris.len(), 2);
        assert_eq!(uris[0].1, FieldKey::Uri(0));
        assert_eq!(uris[1].1, FieldKey::Uri(1));

        let state = DetailState::default();
        assert_eq!(
            display_value(&FieldKey::Uri(1), &item, &state),
            "b.example.com"
        );
    }

    #[test]
    fn notes_field_appended_to_login_when_present() {
        let mut item = login(Some("u"), false, Some("h"));
        item.has_notes = true;
        let f = copyable_fields(&item);
        assert_eq!(
            f.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            vec!["Username", "Password", "URI", "Notes"]
        );
        assert!(matches!(f.last(), Some((l, FieldKey::Notes)) if l == "Notes"));
    }

    #[test]
    fn notes_field_absent_when_item_has_no_notes() {
        let item = login(Some("u"), false, Some("h"));
        let f = copyable_fields(&item);
        assert!(!f.iter().any(|(l, _)| l == "Notes"));
    }

    #[test]
    fn custom_fields_appended_text_shown_hidden_reveal_gated() {
        use bward_core::CustomField;
        let mut item = login(Some("u"), false, None);
        item.custom_fields = vec![
            CustomField {
                name: "API Env".into(),
                value: Some("prod".into()),
                hidden: false,
            },
            CustomField {
                name: "API Key".into(),
                value: None, // hidden: withheld from summary
                hidden: true,
            },
        ];
        let f = copyable_fields(&item);
        let labels: Vec<_> = f.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels, vec!["Username", "Password", "API Env", "API Key"]);

        let mut state = DetailState::default();
        // Text custom field shows its value straight from the summary.
        assert_eq!(
            display_value(&FieldKey::CustomField(0), &item, &state),
            "prod"
        );
        // Hidden one is masked until revealed + cached.
        assert_eq!(
            display_value(&FieldKey::CustomField(1), &item, &state),
            "••••••••"
        );
        state.cached_secrets.insert(
            FieldKey::CustomField(1),
            Zeroizing::new("sk-secret".to_string()),
        );
        state.revealed.insert(FieldKey::CustomField(1));
        assert_eq!(
            display_value(&FieldKey::CustomField(1), &item, &state),
            "sk-secret"
        );
    }

    #[test]
    fn reveal_is_per_field_not_global() {
        // Revealing the password must not also unmask a cached note.
        let mut item = login(Some("u"), false, None);
        item.has_notes = true;
        let mut state = DetailState::default();
        state
            .cached_secrets
            .insert(FieldKey::Password, Zeroizing::new("pw".into()));
        state
            .cached_secrets
            .insert(FieldKey::Notes, Zeroizing::new("secret note".into()));
        state.revealed.insert(FieldKey::Password);
        assert_eq!(display_value(&FieldKey::Password, &item, &state), "pw");
        assert_eq!(
            display_value(&FieldKey::Notes, &item, &state),
            "•••••• (Space to reveal)"
        );
    }

    #[test]
    fn notes_masked_until_revealed_then_shows_flattened_text() {
        let mut item = login(None, false, None);
        item.has_notes = true;
        let mut state = DetailState::default();
        state.cached_secrets.insert(
            FieldKey::Notes,
            Zeroizing::new("\nline one\nline two".to_string()),
        );
        // Cached but not revealed → masked.
        assert_eq!(
            display_value(&FieldKey::Notes, &item, &state),
            "•••••• (Space to reveal)"
        );
        // Revealed → flattened content (leading blank line dropped, not "…").
        state.revealed.insert(FieldKey::Notes);
        assert_eq!(
            display_value(&FieldKey::Notes, &item, &state),
            "line one line two"
        );
    }

    #[test]
    fn detail_state_default_is_unrevealed_no_secrets() {
        let s = DetailState::default();
        assert!(s.revealed.is_empty());
        assert!(s.cached_secrets.is_empty());
        assert_eq!(s.selected, 0);
    }
}
