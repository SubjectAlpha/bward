//! Detail pane — renders the selected item's fields by ItemKind.
//!
//! Secret fields (password, card number, CVV) come from a `cached_secrets`
//! map populated by the caller via `Request::GetSecret` IPC. Masked when
//! absent or when `revealed == false`.

use std::collections::HashMap;

use bward_core::{ItemKind, VaultItemSummary};
use ratatui::layout::Rect;
use ratatui::prelude::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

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
}

#[derive(Debug, Default)]
pub struct DetailState {
    pub revealed: bool,
    pub cached_secrets: HashMap<FieldKey, String>,
    pub totp_display: Option<TotpDisplay>,
}

#[derive(Debug, Clone)]
pub struct TotpDisplay {
    pub code: String,
    pub seconds_remaining: u32,
    pub fetched_at_window: u64, // unix_seconds / 30, used to detect window rollover
}

pub fn render(f: &mut Frame<'_>, area: Rect, item: Option<&VaultItemSummary>, state: &DetailState) {
    let block = Block::default().borders(Borders::ALL).title("Detail");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(item) = item else {
        f.render_widget(Paragraph::new("no item selected"), inner);
        return;
    };

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{}", item.name));
    lines.push(String::new());

    match item.kind {
        ItemKind::Login => {
            if let Some(u) = &item.username {
                lines.push(format!("Username : {u}"));
            }
            let pw = state.cached_secrets.get(&FieldKey::Password);
            let pw_display = match (pw, state.revealed) {
                (Some(s), true) => s.clone(),
                (Some(_), false) => "••••••••••••     (Space to reveal)".into(),
                (None, _) => "••••••••••••     (p to copy)".into(),
            };
            lines.push(format!("Password : {pw_display}"));
            if let Some(h) = &item.uri_host {
                lines.push(format!("URI      : {h}"));
            }
            if item.has_totp {
                let totp = match &state.totp_display {
                    Some(t) => format!("{}   ⏱ {}s", t.code, t.seconds_remaining),
                    None => "fetching…".into(),
                };
                lines.push(format!("TOTP     : {totp}"));
            }
        }
        ItemKind::Note => {
            if let Some(body) = state.cached_secrets.get(&FieldKey::Notes) {
                lines.push(body.clone());
            } else {
                lines.push("(press 'y' to copy or wait for fetch)".into());
            }
        }
        ItemKind::Card => {
            let num = state.cached_secrets.get(&FieldKey::CardNumber);
            let num_display = match (num, state.revealed) {
                (Some(s), true) => format_card_number(s),
                (Some(_), false) => "•••• •••• •••• ••••  (Space to reveal)".into(),
                (None, _) => "•••• •••• •••• ••••  (n to copy)".into(),
            };
            lines.push(format!("Number  : {num_display}"));
            if let Some(exp) = state.cached_secrets.get(&FieldKey::CardExpiry) {
                lines.push(format!("Expiry  : {exp}"));
            }
            lines.push("CVV     : •••  (c to copy)".into());
        }
        ItemKind::Identity => {
            if let Some(s) = state.cached_secrets.get(&FieldKey::IdentityTitle) {
                lines.push(format!("Title   : {s}"));
            }
            if let Some(s) = state.cached_secrets.get(&FieldKey::IdentityFirstName) {
                lines.push(format!("First   : {s}"));
            }
            if let Some(s) = state.cached_secrets.get(&FieldKey::IdentityLastName) {
                lines.push(format!("Last    : {s}"));
            }
            if let Some(s) = state.cached_secrets.get(&FieldKey::IdentityEmail) {
                lines.push(format!("Email   : {s}"));
            }
            if let Some(s) = state.cached_secrets.get(&FieldKey::IdentityPhone) {
                lines.push(format!("Phone   : {s}"));
            }
            if let Some(s) = state.cached_secrets.get(&FieldKey::IdentityAddress) {
                for (i, l) in s.lines().enumerate() {
                    let prefix = if i == 0 { "Address : " } else { "          " };
                    lines.push(format!("{prefix}{l}"));
                }
            }
        }
    }

    f.render_widget(Paragraph::new(lines.join("\n")), inner);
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
    fn detail_state_default_is_unrevealed_no_secrets() {
        let s = DetailState::default();
        assert!(!s.revealed);
        assert!(s.cached_secrets.is_empty());
    }
}
