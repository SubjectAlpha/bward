//! Snapshot tests for the detail widget across item kinds + states.

use bward_core::{ItemId, ItemKind, VaultItemSummary};
use bward_tui::widgets::{DetailState, FieldKey, TotpDisplay, detail};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn login_item() -> VaultItemSummary {
    VaultItemSummary {
        id: ItemId::new("i1"),
        name: "Google".into(),
        username: Some("me@example.com".into()),
        uri_host: Some("accounts.google.com".into()),
        uri_hosts: vec!["accounts.google.com".into()],
        kind: ItemKind::Login,
        folder: None,
        org: None,
        has_totp: true,
        has_notes: false,
        custom_fields: vec![],
        reprompt: false,
        favorite: false,
        deleted: false,
    }
}

fn card_item() -> VaultItemSummary {
    VaultItemSummary {
        id: ItemId::new("c1"),
        name: "Visa".into(),
        username: None,
        uri_host: None,
        uri_hosts: vec![],
        kind: ItemKind::Card,
        folder: None,
        org: None,
        has_totp: false,
        has_notes: false,
        custom_fields: vec![],
        reprompt: false,
        favorite: false,
        deleted: false,
    }
}

fn render(item: Option<&VaultItemSummary>, state: &DetailState) -> Vec<String> {
    let backend = TestBackend::new(80, 12);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|f| {
            let area = f.area();
            detail::render(f, area, item, state, false);
        })
        .unwrap();
    let buf = terminal.backend().buffer().clone();
    let mut lines = Vec::new();
    for y in 0..buf.area().height {
        let mut line = String::new();
        for x in 0..buf.area().width {
            line.push_str(buf[(x, y)].symbol());
        }
        lines.push(line.trim_end().to_string());
    }
    lines
}

#[test]
fn login_masked_default() {
    let snap = render(Some(&login_item()), &DetailState::default()).join("\n");
    insta::assert_snapshot!(snap);
}

#[test]
fn login_revealed_with_totp() {
    let mut state = DetailState {
        revealed: true,
        ..Default::default()
    };
    state.cached_secrets.insert(
        FieldKey::Password,
        zeroize::Zeroizing::new("hunter2".to_string()),
    );
    state.totp_display = Some(TotpDisplay {
        code: "482913".into(),
        seconds_remaining: 18,
        fetched_at_window: 0,
    });
    let snap = render(Some(&login_item()), &state).join("\n");
    insta::assert_snapshot!(snap);
}

#[test]
fn card_masked() {
    let snap = render(Some(&card_item()), &DetailState::default()).join("\n");
    insta::assert_snapshot!(snap);
}

#[test]
fn no_item_selected() {
    let snap = render(None, &DetailState::default()).join("\n");
    insta::assert_snapshot!(snap);
}
