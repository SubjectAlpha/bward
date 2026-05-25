//! Main screen — three-pane layout: tree | (list + detail).

use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};

use crate::app::{MainState, Pane};
use crate::keymap::{Action, Keymap};
use crate::widgets::{detail, toast};

pub fn render(f: &mut Frame<'_>, state: &MainState, keymap: &Keymap) {
    let area = f.area();
    let outer = Block::default().borders(Borders::ALL).title("bward");
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);

    // Search row.
    let prompt = if state.focus == Pane::Search {
        "/: "
    } else {
        " /  "
    };
    let cursor = if state.focus == Pane::Search { "_" } else { "" };
    f.render_widget(
        Paragraph::new(format!(
            "{prompt}{}{cursor}    [{} matches]",
            state.search,
            state.filtered().len()
        )),
        rows[0],
    );

    // Body: tree | (list / detail stacked).
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(24), Constraint::Min(1)])
        .split(rows[1]);

    state.tree.render(f, cols[0], state.focus == Pane::Tree);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(cols[1]);

    let filtered = state.filtered();
    let items: Vec<ListItem> = filtered
        .iter()
        .map(|s| {
            let user = s.username.as_deref().unwrap_or("");
            ListItem::new(format!(
                "{:<32} {:<24} {}",
                s.name,
                user,
                s.uri_host.as_deref().unwrap_or("")
            ))
        })
        .collect();
    let list_title = if state.focus == Pane::List {
        "Items*"
    } else {
        "Items"
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(list_title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut list_state = ListState::default();
    list_state.select(Some(state.list_selected));
    f.render_stateful_widget(list, right[0], &mut list_state);

    let selected = state.selected_item();
    detail::render(
        f,
        right[1],
        selected,
        &state.detail,
        state.focus == Pane::Detail,
    );

    // The reprompt overlay takes over the bottom rows when active.
    if let Some(rp) = &state.reprompt {
        if let Some(err) = &rp.error {
            f.render_widget(Paragraph::new(format!("⚠ {err}")), rows[2]);
        } else {
            f.render_widget(
                Paragraph::new("Master password required to view this item."),
                rows[2],
            );
        }
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(18), Constraint::Min(1)])
            .split(rows[3]);
        f.render_widget(Paragraph::new("Master password "), cols[0]);
        rp.input.render_into(cols[1], f, true);
        return;
    }

    toast::render(f, rows[2], state.toast.as_ref());

    let lbl = |a: Action| keymap.label(a);
    let hint = match state.focus {
        Pane::Tree => format!(
            "{}:nav  {}:expand  {}:type  {}:next  {}:quit",
            lbl(Action::NavDown),
            lbl(Action::TreeToggle),
            lbl(Action::CycleType),
            lbl(Action::CycleFocus),
            lbl(Action::Quit),
        ),
        Pane::List => format!(
            "{}:nav  {}:search  {}:type  {}:copy-pass  {}:user  {}:new  {}:edit  {}:del  {}:restore  {}:detail  {}:quit",
            lbl(Action::NavDown),
            lbl(Action::Search),
            lbl(Action::CycleType),
            lbl(Action::CopyPassword),
            lbl(Action::CopyUsername),
            lbl(Action::NewItem),
            lbl(Action::EditItem),
            lbl(Action::DeleteItem),
            lbl(Action::RestoreItem),
            lbl(Action::CycleFocus),
            lbl(Action::Quit),
        ),
        Pane::Detail => format!(
            "{}:field  {}:copy  {}:reveal  {}:type  {}:next  {}:quit",
            lbl(Action::NavDown),
            lbl(Action::CopyField),
            lbl(Action::Reveal),
            lbl(Action::CycleType),
            lbl(Action::CycleFocus),
            lbl(Action::Quit),
        ),
        Pane::Search => "Esc:clear  Enter:done  type to filter".to_string(),
    };
    f.render_widget(Paragraph::new(hint), rows[3]);
}
