//! Data-driven create/edit form. Terminal-free logic + a thin render fn.
//!
//! One `FormState` holds an ordered list of labeled fields. Builders construct
//! the per-kind field list; `to_draft` folds the fields back into an
//! `ItemDraft`. The widget owns navigation, editing, choice-cycling, masked
//! reveal, submit, and cancel — screens (D4.3) translate the `FormAction`.

use bward_core::{
    CardDraft, Folder, FolderId, IdentityDraft, ItemDraft, ItemDraftData, ItemId, ItemKind,
    LoginDraft, OrgId, Organization,
};

use crossterm::event::KeyEvent;

use crate::keymap::{Action, Context, Keymap};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::widgets::text_input::TextInput;

/// The value carried by a cyclable Choice field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChoiceValue {
    None,
    Folder(FolderId),
    Org(OrgId),
    Bool(bool),
}

/// How a single field is edited.
#[derive(Debug, Clone)]
pub enum FieldInput {
    Text(TextInput),
    Masked(TextInput),
    Multiline(String),
    Choice {
        options: Vec<(String, ChoiceValue)>,
        selected: usize,
    },
}

/// Stable identity of a field, so `to_draft` folds by meaning, not position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldId {
    Name,
    Folder,
    Org,
    Favorite,
    Notes,
    Username,
    Password,
    Totp,
    Uri,
    Cardholder,
    Brand,
    CardNumber,
    ExpMonth,
    ExpYear,
    Cvv,
    Title,
    FirstName,
    LastName,
    Email,
    Phone,
    Address,
}

#[derive(Debug, Clone)]
pub struct FormField {
    pub label: String,
    pub key: FieldId,
    pub input: FieldInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormMode {
    Create,
    Edit(ItemId),
}

/// What `handle_key` tells the screen to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormAction {
    None,
    Submit,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct FormState {
    pub title: String,
    pub kind: ItemKind,
    pub fields: Vec<FormField>,
    pub focused: usize,
    pub error: Option<String>,
    pub mode: FormMode,
    pub dirty: bool,
}

impl FormState {
    /// Build an empty create-mode form for `kind`.
    pub fn new(kind: ItemKind, folders: &[Folder], orgs: &[Organization]) -> Self {
        let title = format!("New {}", kind_label(kind));
        let fields = build_fields(kind, folders, orgs);
        Self {
            title,
            kind,
            fields,
            focused: 0,
            error: None,
            mode: FormMode::Create,
            dirty: false,
        }
    }

    /// Borrow a field's input by id.
    pub fn field(&self, key: FieldId) -> Option<&FieldInput> {
        self.fields.iter().find(|f| f.key == key).map(|f| &f.input)
    }

    /// Mutably borrow a field's input by id.
    pub fn field_mut(&mut self, key: FieldId) -> Option<&mut FieldInput> {
        self.fields
            .iter_mut()
            .find(|f| f.key == key)
            .map(|f| &mut f.input)
    }

    /// Validate and fold the fields into an `ItemDraft`. `Err` carries a
    /// user-facing message (currently only "name is required").
    pub fn to_draft(&self) -> Result<ItemDraft, String> {
        let name = self.text(FieldId::Name).unwrap_or_default();
        if name.trim().is_empty() {
            return Err("name is required".into());
        }
        let notes = self.text(FieldId::Notes);
        let folder = match self.choice(FieldId::Folder) {
            Some(ChoiceValue::Folder(id)) => Some(id.clone()),
            _ => None,
        };
        let org = match self.choice(FieldId::Org) {
            Some(ChoiceValue::Org(id)) => Some(id.clone()),
            _ => None,
        };
        let favorite = matches!(
            self.choice(FieldId::Favorite),
            Some(ChoiceValue::Bool(true))
        );

        let data = match self.kind {
            ItemKind::Login => ItemDraftData::Login(LoginDraft {
                username: self.text(FieldId::Username),
                password: self.text(FieldId::Password),
                totp: self.text(FieldId::Totp),
                uris: self.text(FieldId::Uri).into_iter().collect(),
            }),
            ItemKind::Note => ItemDraftData::Note,
            ItemKind::Card => ItemDraftData::Card(CardDraft {
                cardholder: self.text(FieldId::Cardholder),
                brand: self.text(FieldId::Brand),
                number: self.text(FieldId::CardNumber),
                exp_month: self.text(FieldId::ExpMonth),
                exp_year: self.text(FieldId::ExpYear),
                cvv: self.text(FieldId::Cvv),
            }),
            ItemKind::Identity => ItemDraftData::Identity(IdentityDraft {
                title: self.text(FieldId::Title),
                first_name: self.text(FieldId::FirstName),
                last_name: self.text(FieldId::LastName),
                email: self.text(FieldId::Email),
                phone: self.text(FieldId::Phone),
                address: self.text(FieldId::Address),
            }),
        };

        Ok(ItemDraft {
            name,
            kind: self.kind,
            folder,
            org,
            notes,
            favorite,
            data,
        })
    }

    /// Text value of a Text/Masked/Multiline field. Returns `None` when the
    /// value is empty or contains only whitespace; otherwise the raw value
    /// (untrimmed, so intentional spaces in secrets are preserved).
    fn text(&self, key: FieldId) -> Option<String> {
        let raw = match self.field(key)? {
            FieldInput::Text(ti) | FieldInput::Masked(ti) => ti.value().to_string(),
            FieldInput::Multiline(s) => s.clone(),
            FieldInput::Choice { .. } => return None,
        };
        if raw.trim().is_empty() {
            None
        } else {
            Some(raw)
        }
    }

    fn choice(&self, key: FieldId) -> Option<&ChoiceValue> {
        match self.field(key)? {
            FieldInput::Choice { options, selected } => options.get(*selected).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Build an edit-mode form pre-filled from an existing draft.
    pub fn from_draft(
        draft: &ItemDraft,
        id: ItemId,
        folders: &[Folder],
        orgs: &[Organization],
    ) -> Self {
        let mut s = Self::new(draft.kind, folders, orgs);
        s.title = format!("Edit {}", kind_label(draft.kind));
        s.mode = FormMode::Edit(id);

        s.set_text(FieldId::Name, &draft.name);
        if let Some(n) = &draft.notes {
            s.set_text(FieldId::Notes, n);
        }
        s.select_choice(
            FieldId::Folder,
            &match &draft.folder {
                Some(f) => ChoiceValue::Folder(f.clone()),
                None => ChoiceValue::None,
            },
        );
        s.select_choice(
            FieldId::Org,
            &match &draft.org {
                Some(o) => ChoiceValue::Org(o.clone()),
                None => ChoiceValue::None,
            },
        );
        s.select_choice(FieldId::Favorite, &ChoiceValue::Bool(draft.favorite));

        match &draft.data {
            ItemDraftData::Login(l) => {
                if let Some(v) = &l.username {
                    s.set_text(FieldId::Username, v);
                }
                if let Some(v) = &l.password {
                    s.set_text(FieldId::Password, v);
                }
                if let Some(v) = &l.totp {
                    s.set_text(FieldId::Totp, v);
                }
                if let Some(v) = l.uris.first() {
                    s.set_text(FieldId::Uri, v);
                }
            }
            ItemDraftData::Note => {}
            ItemDraftData::Card(c) => {
                if let Some(v) = &c.cardholder {
                    s.set_text(FieldId::Cardholder, v);
                }
                if let Some(v) = &c.brand {
                    s.set_text(FieldId::Brand, v);
                }
                if let Some(v) = &c.number {
                    s.set_text(FieldId::CardNumber, v);
                }
                if let Some(v) = &c.exp_month {
                    s.set_text(FieldId::ExpMonth, v);
                }
                if let Some(v) = &c.exp_year {
                    s.set_text(FieldId::ExpYear, v);
                }
                if let Some(v) = &c.cvv {
                    s.set_text(FieldId::Cvv, v);
                }
            }
            ItemDraftData::Identity(i) => {
                if let Some(v) = &i.title {
                    s.set_text(FieldId::Title, v);
                }
                if let Some(v) = &i.first_name {
                    s.set_text(FieldId::FirstName, v);
                }
                if let Some(v) = &i.last_name {
                    s.set_text(FieldId::LastName, v);
                }
                if let Some(v) = &i.email {
                    s.set_text(FieldId::Email, v);
                }
                if let Some(v) = &i.phone {
                    s.set_text(FieldId::Phone, v);
                }
                if let Some(v) = &i.address {
                    s.set_text(FieldId::Address, v);
                }
            }
        }
        s.dirty = false;
        s
    }

    fn set_text(&mut self, key: FieldId, value: &str) {
        match self.field_mut(key) {
            Some(FieldInput::Text(ti)) | Some(FieldInput::Masked(ti)) => {
                *ti = TextInput::with_value(value, ti.mask);
            }
            Some(FieldInput::Multiline(s)) => *s = value.to_string(),
            _ => {}
        }
    }

    fn select_choice(&mut self, key: FieldId, want: &ChoiceValue) {
        if let Some(FieldInput::Choice { options, selected }) = self.field_mut(key) {
            if let Some(pos) = options.iter().position(|(_, v)| v == want) {
                *selected = pos;
            }
        }
    }

    /// Apply a key. Returns the resulting action (None unless Submit/Cancel).
    pub fn handle_key(&mut self, key: KeyEvent, keymap: &Keymap) -> FormAction {
        use crossterm::event::KeyCode;

        let action = keymap.action(Context::Form, key);
        match action {
            Some(Action::Submit) => return FormAction::Submit,
            Some(Action::ToggleReveal) => {
                self.toggle_reveal();
                return FormAction::None;
            }
            Some(Action::Cancel) => return FormAction::Cancel,
            Some(Action::FocusNext) => {
                self.focus_next();
                return FormAction::None;
            }
            Some(Action::FocusPrev) => {
                self.focus_prev();
                return FormAction::None;
            }
            _ => {}
        }

        let focused_is_choice = matches!(
            self.fields.get(self.focused).map(|f| &f.input),
            Some(FieldInput::Choice { .. })
        );
        if focused_is_choice {
            // ←/→ cycle the choice; other keys are ignored on a choice field.
            match action {
                Some(Action::NavLeft) => self.cycle_choice(-1),
                Some(Action::NavRight) => self.cycle_choice(1),
                _ => {}
            }
            return FormAction::None;
        }

        if let Some(field) = self.fields.get_mut(self.focused) {
            match &mut field.input {
                FieldInput::Text(ti) | FieldInput::Masked(ti) => {
                    let before = ti.value().to_string();
                    ti.handle_key(key);
                    if ti.value() != before {
                        self.dirty = true;
                    }
                }
                FieldInput::Multiline(s) => match key.code {
                    KeyCode::Char(c) => {
                        s.push(c);
                        self.dirty = true;
                    }
                    KeyCode::Backspace if s.pop().is_some() => {
                        self.dirty = true;
                    }
                    KeyCode::Enter => {
                        s.push('\n');
                        self.dirty = true;
                    }
                    _ => {}
                },
                FieldInput::Choice { .. } => {}
            }
        }
        FormAction::None
    }

    fn focus_next(&mut self) {
        if self.fields.is_empty() {
            return;
        }
        self.focused = (self.focused + 1) % self.fields.len();
    }
    fn focus_prev(&mut self) {
        if self.fields.is_empty() {
            return;
        }
        self.focused = (self.focused + self.fields.len() - 1) % self.fields.len();
    }
    fn cycle_choice(&mut self, delta: i32) {
        if let Some(FieldInput::Choice { options, selected }) =
            self.fields.get_mut(self.focused).map(|f| &mut f.input)
        {
            let n = options.len() as i32;
            if n == 0 {
                return;
            }
            *selected = (*selected as i32 + delta).rem_euclid(n) as usize;
            self.dirty = true;
        }
    }
    fn toggle_reveal(&mut self) {
        if let Some(FieldInput::Masked(ti)) =
            self.fields.get_mut(self.focused).map(|f| &mut f.input)
        {
            ti.mask = !ti.mask;
        }
    }
}

/// Render the form into `area`. Caller owns the surrounding layout.
pub fn render(f: &mut Frame<'_>, area: Rect, state: &FormState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(state.title.clone());
    let inner = block.inner(area);
    f.render_widget(block, area);

    let mut constraints: Vec<Constraint> =
        state.fields.iter().map(|_| Constraint::Length(1)).collect();
    constraints.push(Constraint::Length(1)); // footer / error line
    constraints.push(Constraint::Min(0));
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    for (i, field) in state.fields.iter().enumerate() {
        let focused = i == state.focused;
        let value = display_value(&field.input);
        let style = if focused {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
        };
        let line = Line::from(vec![
            Span::raw(format!("{:>12}: ", field.label)),
            Span::styled(value, style),
        ]);
        f.render_widget(Paragraph::new(line), rows[i]);
    }

    let footer = match &state.error {
        Some(e) => Span::styled(
            format!("error: {e}"),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        None => Span::raw("Tab/arrows move  left/right choose  ^R reveal  ^S save  Esc cancel"),
    };
    f.render_widget(Paragraph::new(Line::from(footer)), rows[state.fields.len()]);
}

fn display_value(input: &FieldInput) -> String {
    match input {
        FieldInput::Text(ti) => ti.value().to_string(),
        FieldInput::Masked(ti) => {
            if ti.mask {
                "•".repeat(ti.value().chars().count())
            } else {
                ti.value().to_string()
            }
        }
        FieldInput::Multiline(s) => s.replace('\n', " / "),
        FieldInput::Choice { options, selected } => options
            .get(*selected)
            .map(|(label, _)| format!("< {label} >"))
            .unwrap_or_default(),
    }
}

fn kind_label(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "Login",
        ItemKind::Note => "Note",
        ItemKind::Card => "Card",
        ItemKind::Identity => "Identity",
    }
}

fn text(label: &str, key: FieldId) -> FormField {
    FormField {
        label: label.into(),
        key,
        input: FieldInput::Text(TextInput::new(false)),
    }
}
fn masked(label: &str, key: FieldId) -> FormField {
    FormField {
        label: label.into(),
        key,
        input: FieldInput::Masked(TextInput::new(true)),
    }
}
fn multiline(label: &str, key: FieldId) -> FormField {
    FormField {
        label: label.into(),
        key,
        input: FieldInput::Multiline(String::new()),
    }
}

fn folder_choice(folders: &[Folder]) -> FormField {
    let mut options = vec![("None".to_string(), ChoiceValue::None)];
    for f in folders {
        options.push((f.name.clone(), ChoiceValue::Folder(f.id.clone())));
    }
    FormField {
        label: "Folder".into(),
        key: FieldId::Folder,
        input: FieldInput::Choice {
            options,
            selected: 0,
        },
    }
}
fn org_choice(orgs: &[Organization]) -> FormField {
    let mut options = vec![("None".to_string(), ChoiceValue::None)];
    for o in orgs {
        options.push((o.name.clone(), ChoiceValue::Org(o.id.clone())));
    }
    FormField {
        label: "Organization".into(),
        key: FieldId::Org,
        input: FieldInput::Choice {
            options,
            selected: 0,
        },
    }
}
fn favorite_choice() -> FormField {
    FormField {
        label: "Favorite".into(),
        key: FieldId::Favorite,
        input: FieldInput::Choice {
            options: vec![
                ("No".into(), ChoiceValue::Bool(false)),
                ("Yes".into(), ChoiceValue::Bool(true)),
            ],
            selected: 0,
        },
    }
}

fn build_fields(kind: ItemKind, folders: &[Folder], orgs: &[Organization]) -> Vec<FormField> {
    let mut v = vec![text("Name", FieldId::Name)];
    match kind {
        ItemKind::Login => {
            v.push(text("Username", FieldId::Username));
            v.push(masked("Password", FieldId::Password));
            v.push(text("TOTP", FieldId::Totp));
            v.push(text("URI", FieldId::Uri));
        }
        ItemKind::Note => {
            v.push(multiline("Note", FieldId::Notes));
        }
        ItemKind::Card => {
            v.push(text("Cardholder", FieldId::Cardholder));
            v.push(text("Brand", FieldId::Brand));
            v.push(masked("Number", FieldId::CardNumber));
            v.push(text("Exp month", FieldId::ExpMonth));
            v.push(text("Exp year", FieldId::ExpYear));
            v.push(masked("CVV", FieldId::Cvv));
        }
        ItemKind::Identity => {
            v.push(text("Title", FieldId::Title));
            v.push(text("First name", FieldId::FirstName));
            v.push(text("Last name", FieldId::LastName));
            v.push(text("Email", FieldId::Email));
            v.push(text("Phone", FieldId::Phone));
            v.push(multiline("Address", FieldId::Address));
        }
    }
    v.push(folder_choice(folders));
    v.push(org_choice(orgs));
    v.push(favorite_choice());
    if kind != ItemKind::Note {
        v.push(multiline("Notes", FieldId::Notes));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_core::{Folder, Organization};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    fn k(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }
    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }
    fn km() -> Keymap {
        Keymap::new(crate::keymap::KeybindMode::Vim)
    }

    fn folders() -> Vec<Folder> {
        vec![
            Folder {
                id: FolderId("f1".into()),
                name: "Personal".into(),
                org: None,
            },
            Folder {
                id: FolderId("f2".into()),
                name: "Work".into(),
                org: None,
            },
        ]
    }
    fn orgs() -> Vec<Organization> {
        vec![Organization {
            id: OrgId("o1".into()),
            name: "Acme".into(),
        }]
    }
    fn keys(state: &FormState) -> Vec<FieldId> {
        state.fields.iter().map(|f| f.key).collect()
    }

    #[test]
    fn new_login_has_expected_fields() {
        let s = FormState::new(ItemKind::Login, &folders(), &orgs());
        assert_eq!(s.kind, ItemKind::Login);
        assert_eq!(s.mode, FormMode::Create);
        assert!(!s.dirty);
        assert_eq!(
            keys(&s),
            vec![
                FieldId::Name,
                FieldId::Username,
                FieldId::Password,
                FieldId::Totp,
                FieldId::Uri,
                FieldId::Folder,
                FieldId::Org,
                FieldId::Favorite,
                FieldId::Notes,
            ]
        );
    }

    #[test]
    fn new_note_has_expected_fields() {
        let s = FormState::new(ItemKind::Note, &folders(), &orgs());
        assert_eq!(
            keys(&s),
            vec![
                FieldId::Name,
                FieldId::Notes,
                FieldId::Folder,
                FieldId::Org,
                FieldId::Favorite,
            ]
        );
    }

    #[test]
    fn new_card_has_expected_fields() {
        let s = FormState::new(ItemKind::Card, &folders(), &orgs());
        assert_eq!(
            keys(&s),
            vec![
                FieldId::Name,
                FieldId::Cardholder,
                FieldId::Brand,
                FieldId::CardNumber,
                FieldId::ExpMonth,
                FieldId::ExpYear,
                FieldId::Cvv,
                FieldId::Folder,
                FieldId::Org,
                FieldId::Favorite,
                FieldId::Notes,
            ]
        );
    }

    #[test]
    fn new_identity_has_expected_fields() {
        let s = FormState::new(ItemKind::Identity, &folders(), &orgs());
        assert_eq!(
            keys(&s),
            vec![
                FieldId::Name,
                FieldId::Title,
                FieldId::FirstName,
                FieldId::LastName,
                FieldId::Email,
                FieldId::Phone,
                FieldId::Address,
                FieldId::Folder,
                FieldId::Org,
                FieldId::Favorite,
                FieldId::Notes,
            ]
        );
    }

    #[test]
    fn password_and_cvv_are_masked() {
        let login = FormState::new(ItemKind::Login, &folders(), &orgs());
        assert!(matches!(
            login.field(FieldId::Password),
            Some(FieldInput::Masked(_))
        ));
        let card = FormState::new(ItemKind::Card, &folders(), &orgs());
        assert!(matches!(
            card.field(FieldId::CardNumber),
            Some(FieldInput::Masked(_))
        ));
        assert!(matches!(
            card.field(FieldId::Cvv),
            Some(FieldInput::Masked(_))
        ));
    }

    #[test]
    fn folder_choice_has_none_plus_each_folder() {
        let s = FormState::new(ItemKind::Note, &folders(), &orgs());
        match s.field(FieldId::Folder) {
            Some(FieldInput::Choice { options, selected }) => {
                assert_eq!(*selected, 0);
                assert_eq!(options[0].1, ChoiceValue::None);
                assert_eq!(options.len(), 3);
                assert_eq!(options[1].1, ChoiceValue::Folder(FolderId("f1".into())));
            }
            _ => panic!("expected Folder choice"),
        }
    }

    #[test]
    fn favorite_choice_defaults_to_no() {
        let s = FormState::new(ItemKind::Note, &folders(), &orgs());
        match s.field(FieldId::Favorite) {
            Some(FieldInput::Choice { options, selected }) => {
                assert_eq!(*selected, 0);
                assert_eq!(options[0].1, ChoiceValue::Bool(false));
                assert_eq!(options[1].1, ChoiceValue::Bool(true));
            }
            _ => panic!("expected Favorite choice"),
        }
    }

    #[test]
    fn field_lookup_returns_input() {
        let state = FormState {
            title: "t".into(),
            kind: ItemKind::Note,
            fields: vec![FormField {
                label: "Name".into(),
                key: FieldId::Name,
                input: FieldInput::Text(TextInput::with_value("hi", false)),
            }],
            focused: 0,
            error: None,
            mode: FormMode::Create,
            dirty: false,
        };
        match state.field(FieldId::Name) {
            Some(FieldInput::Text(ti)) => assert_eq!(ti.value(), "hi"),
            _ => panic!("expected Name text field"),
        }
        assert!(state.field(FieldId::Password).is_none());
    }

    fn set_text(state: &mut FormState, key: FieldId, value: &str) {
        match state.field_mut(key) {
            Some(FieldInput::Text(ti)) | Some(FieldInput::Masked(ti)) => {
                *ti = TextInput::with_value(value, ti.mask);
            }
            Some(FieldInput::Multiline(s)) => *s = value.to_string(),
            _ => panic!("not a text field: {key:?}"),
        }
    }
    fn set_choice(state: &mut FormState, key: FieldId, want: &ChoiceValue) {
        if let Some(FieldInput::Choice { options, selected }) = state.field_mut(key) {
            *selected = options
                .iter()
                .position(|(_, v)| v == want)
                .expect("option present");
        } else {
            panic!("not a choice: {key:?}");
        }
    }

    #[test]
    fn to_draft_empty_name_errors() {
        let s = FormState::new(ItemKind::Login, &folders(), &orgs());
        assert!(s.to_draft().is_err());
    }

    #[test]
    fn to_draft_login_folds_fields() {
        let mut s = FormState::new(ItemKind::Login, &folders(), &orgs());
        set_text(&mut s, FieldId::Name, "Google");
        set_text(&mut s, FieldId::Username, "me");
        set_text(&mut s, FieldId::Password, "pw");
        set_text(&mut s, FieldId::Uri, "https://g.com");
        set_choice(
            &mut s,
            FieldId::Folder,
            &ChoiceValue::Folder(FolderId("f2".into())),
        );
        set_choice(&mut s, FieldId::Favorite, &ChoiceValue::Bool(true));
        let d = s.to_draft().unwrap();
        assert_eq!(d.name, "Google");
        assert_eq!(d.kind, ItemKind::Login);
        assert_eq!(d.folder, Some(FolderId("f2".into())));
        assert_eq!(d.org, None);
        assert!(d.favorite);
        match d.data {
            ItemDraftData::Login(l) => {
                assert_eq!(l.username, Some("me".into()));
                assert_eq!(l.password, Some("pw".into()));
                assert_eq!(l.totp, None);
                assert_eq!(l.uris, vec!["https://g.com".to_string()]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn to_draft_login_empty_uri_is_empty_vec() {
        let mut s = FormState::new(ItemKind::Login, &folders(), &orgs());
        set_text(&mut s, FieldId::Name, "x");
        let d = s.to_draft().unwrap();
        match d.data {
            ItemDraftData::Login(l) => assert!(l.uris.is_empty()),
            _ => panic!(),
        }
    }

    #[test]
    fn to_draft_note_body_goes_to_notes() {
        let mut s = FormState::new(ItemKind::Note, &folders(), &orgs());
        set_text(&mut s, FieldId::Name, "Codes");
        set_text(&mut s, FieldId::Notes, "1111-2222");
        let d = s.to_draft().unwrap();
        assert!(matches!(d.data, ItemDraftData::Note));
        assert_eq!(d.notes, Some("1111-2222".into()));
    }

    #[test]
    fn to_draft_card_and_identity_fold() {
        let mut c = FormState::new(ItemKind::Card, &folders(), &orgs());
        set_text(&mut c, FieldId::Name, "Visa");
        set_text(&mut c, FieldId::CardNumber, "4111");
        set_text(&mut c, FieldId::Cvv, "123");
        let d = c.to_draft().unwrap();
        match d.data {
            ItemDraftData::Card(card) => {
                assert_eq!(card.number, Some("4111".into()));
                assert_eq!(card.cvv, Some("123".into()));
                assert_eq!(card.brand, None);
            }
            _ => panic!(),
        }

        let mut i = FormState::new(ItemKind::Identity, &folders(), &orgs());
        set_text(&mut i, FieldId::Name, "Me");
        set_text(&mut i, FieldId::FirstName, "John");
        set_text(&mut i, FieldId::Address, "1 Main St");
        let d = i.to_draft().unwrap();
        match d.data {
            ItemDraftData::Identity(id) => {
                assert_eq!(id.first_name, Some("John".into()));
                assert_eq!(id.address, Some("1 Main St".into()));
                assert_eq!(id.email, None);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn to_draft_empty_notes_is_none_for_login() {
        let mut s = FormState::new(ItemKind::Login, &folders(), &orgs());
        set_text(&mut s, FieldId::Name, "x");
        let d = s.to_draft().unwrap();
        assert_eq!(d.notes, None);
    }

    #[test]
    fn from_draft_roundtrips_login() {
        let draft = ItemDraft {
            name: "GitHub".into(),
            kind: ItemKind::Login,
            folder: Some(FolderId("f1".into())),
            org: None,
            notes: Some("note".into()),
            favorite: true,
            data: ItemDraftData::Login(LoginDraft {
                username: Some("octocat".into()),
                password: Some("pw".into()),
                totp: Some("SEED".into()),
                uris: vec!["https://github.com".into()],
            }),
        };
        let s = FormState::from_draft(&draft, ItemId::new("i1"), &folders(), &orgs());
        assert_eq!(s.mode, FormMode::Edit(ItemId::new("i1")));
        assert!(!s.dirty);
        assert_eq!(s.to_draft().unwrap(), draft);
    }

    #[test]
    fn from_draft_roundtrips_note() {
        let draft = ItemDraft {
            name: "Codes".into(),
            kind: ItemKind::Note,
            folder: None,
            org: None,
            notes: Some("body".into()),
            favorite: false,
            data: ItemDraftData::Note,
        };
        let s = FormState::from_draft(&draft, ItemId::new("n1"), &folders(), &orgs());
        assert_eq!(s.to_draft().unwrap(), draft);
    }

    #[test]
    fn from_draft_roundtrips_card() {
        let draft = ItemDraft {
            name: "Visa".into(),
            kind: ItemKind::Card,
            folder: None,
            org: Some(OrgId("o1".into())),
            notes: None,
            favorite: false,
            data: ItemDraftData::Card(CardDraft {
                cardholder: Some("Jane".into()),
                brand: Some("Visa".into()),
                number: Some("4111".into()),
                exp_month: Some("12".into()),
                exp_year: Some("2030".into()),
                cvv: Some("123".into()),
            }),
        };
        let s = FormState::from_draft(&draft, ItemId::new("c1"), &folders(), &orgs());
        assert_eq!(s.to_draft().unwrap(), draft);
    }

    #[test]
    fn from_draft_roundtrips_identity() {
        let draft = ItemDraft {
            name: "Me".into(),
            kind: ItemKind::Identity,
            folder: Some(FolderId("f1".into())),
            org: None,
            notes: Some("note".into()),
            favorite: true,
            data: ItemDraftData::Identity(IdentityDraft {
                title: Some("Mr".into()),
                first_name: Some("John".into()),
                last_name: Some("Smith".into()),
                email: Some("john@example.com".into()),
                phone: Some("555-1234".into()),
                address: Some("1 Main St".into()),
            }),
        };
        let s = FormState::from_draft(&draft, ItemId::new("id1"), &folders(), &orgs());
        assert_eq!(s.to_draft().unwrap(), draft);
    }

    #[test]
    fn whitespace_only_optional_field_is_none() {
        let mut s = FormState::new(ItemKind::Login, &folders(), &orgs());
        set_text(&mut s, FieldId::Name, "x");
        set_text(&mut s, FieldId::Username, "   ");
        let d = s.to_draft().unwrap();
        match d.data {
            ItemDraftData::Login(l) => assert_eq!(l.username, None),
            _ => panic!(),
        }
    }

    #[test]
    fn tab_and_shifttab_move_focus_with_wrap() {
        let mut s = FormState::new(ItemKind::Note, &folders(), &orgs());
        let n = s.fields.len();
        assert_eq!(s.focused, 0);
        s.handle_key(k(KeyCode::Tab), &km());
        assert_eq!(s.focused, 1);
        s.focused = 0;
        s.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT), &km());
        assert_eq!(s.focused, n - 1);
        s.handle_key(k(KeyCode::Tab), &km());
        assert_eq!(s.focused, 0);
    }

    #[test]
    fn typing_into_focused_text_field_edits_and_marks_dirty() {
        let mut s = FormState::new(ItemKind::Note, &folders(), &orgs());
        s.handle_key(k(KeyCode::Char('h')), &km());
        s.handle_key(k(KeyCode::Char('i')), &km());
        assert_eq!(s.text(FieldId::Name), Some("hi".to_string()));
        assert!(s.dirty);
    }

    #[test]
    fn left_right_cycle_choice_field() {
        let mut s = FormState::new(ItemKind::Note, &folders(), &orgs());
        let folder_pos = s
            .fields
            .iter()
            .position(|f| f.key == FieldId::Folder)
            .unwrap();
        s.focused = folder_pos;
        s.handle_key(k(KeyCode::Right), &km());
        assert_eq!(
            s.choice(FieldId::Folder),
            Some(&ChoiceValue::Folder(FolderId("f1".into())))
        );
        assert!(s.dirty);
        s.focused = folder_pos;
        if let Some(FieldInput::Choice { selected, .. }) = s.field_mut(FieldId::Folder) {
            *selected = 0;
        }
        s.handle_key(k(KeyCode::Left), &km());
        assert_eq!(
            s.choice(FieldId::Folder),
            Some(&ChoiceValue::Folder(FolderId("f2".into())))
        );
    }

    #[test]
    fn ctrl_r_toggles_mask_on_focused_masked_field() {
        let mut s = FormState::new(ItemKind::Login, &folders(), &orgs());
        let pw = s
            .fields
            .iter()
            .position(|f| f.key == FieldId::Password)
            .unwrap();
        s.focused = pw;
        assert!(matches!(s.field(FieldId::Password), Some(FieldInput::Masked(ti)) if ti.mask));
        s.handle_key(ctrl('r'), &km());
        assert!(matches!(s.field(FieldId::Password), Some(FieldInput::Masked(ti)) if !ti.mask));
    }

    #[test]
    fn ctrl_s_returns_submit() {
        let mut s = FormState::new(ItemKind::Note, &folders(), &orgs());
        assert_eq!(s.handle_key(ctrl('s'), &km()), FormAction::Submit);
    }

    #[test]
    fn esc_returns_cancel() {
        let mut s = FormState::new(ItemKind::Note, &folders(), &orgs());
        assert_eq!(s.handle_key(k(KeyCode::Esc), &km()), FormAction::Cancel);
    }

    #[test]
    fn arrows_up_down_navigate_non_choice() {
        let mut s = FormState::new(ItemKind::Login, &folders(), &orgs());
        s.focused = 0;
        s.handle_key(k(KeyCode::Down), &km());
        assert_eq!(s.focused, 1);
        s.handle_key(k(KeyCode::Up), &km());
        assert_eq!(s.focused, 0);
    }
}
