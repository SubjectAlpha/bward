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
    Choice { options: Vec<(String, ChoiceValue)>, selected: usize },
}

/// Stable identity of a field, so `to_draft` folds by meaning, not position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldId {
    Name, Folder, Org, Favorite, Notes,
    Username, Password, Totp, Uri,
    Cardholder, Brand, CardNumber, ExpMonth, ExpYear, Cvv,
    Title, FirstName, LastName, Email, Phone, Address,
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
        Self { title, kind, fields, focused: 0, error: None, mode: FormMode::Create, dirty: false }
    }

    /// Borrow a field's input by id.
    pub fn field(&self, key: FieldId) -> Option<&FieldInput> {
        self.fields.iter().find(|f| f.key == key).map(|f| &f.input)
    }

    /// Mutably borrow a field's input by id.
    pub fn field_mut(&mut self, key: FieldId) -> Option<&mut FieldInput> {
        self.fields.iter_mut().find(|f| f.key == key).map(|f| &mut f.input)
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
    FormField { label: label.into(), key, input: FieldInput::Text(TextInput::new(false)) }
}
fn masked(label: &str, key: FieldId) -> FormField {
    FormField { label: label.into(), key, input: FieldInput::Masked(TextInput::new(true)) }
}
fn multiline(label: &str, key: FieldId) -> FormField {
    FormField { label: label.into(), key, input: FieldInput::Multiline(String::new()) }
}

fn folder_choice(folders: &[Folder]) -> FormField {
    let mut options = vec![("None".to_string(), ChoiceValue::None)];
    for f in folders {
        options.push((f.name.clone(), ChoiceValue::Folder(f.id.clone())));
    }
    FormField { label: "Folder".into(), key: FieldId::Folder, input: FieldInput::Choice { options, selected: 0 } }
}
fn org_choice(orgs: &[Organization]) -> FormField {
    let mut options = vec![("None".to_string(), ChoiceValue::None)];
    for o in orgs {
        options.push((o.name.clone(), ChoiceValue::Org(o.id.clone())));
    }
    FormField { label: "Organization".into(), key: FieldId::Org, input: FieldInput::Choice { options, selected: 0 } }
}
fn favorite_choice() -> FormField {
    FormField {
        label: "Favorite".into(),
        key: FieldId::Favorite,
        input: FieldInput::Choice {
            options: vec![("No".into(), ChoiceValue::Bool(false)), ("Yes".into(), ChoiceValue::Bool(true))],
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

    fn folders() -> Vec<Folder> {
        vec![
            Folder { id: FolderId("f1".into()), name: "Personal".into(), org: None },
            Folder { id: FolderId("f2".into()), name: "Work".into(), org: None },
        ]
    }
    fn orgs() -> Vec<Organization> {
        vec![Organization { id: OrgId("o1".into()), name: "Acme".into() }]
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
        assert_eq!(keys(&s), vec![
            FieldId::Name, FieldId::Username, FieldId::Password, FieldId::Totp,
            FieldId::Uri, FieldId::Folder, FieldId::Org, FieldId::Favorite, FieldId::Notes,
        ]);
    }

    #[test]
    fn new_note_has_expected_fields() {
        let s = FormState::new(ItemKind::Note, &folders(), &orgs());
        assert_eq!(keys(&s), vec![
            FieldId::Name, FieldId::Notes, FieldId::Folder, FieldId::Org, FieldId::Favorite,
        ]);
    }

    #[test]
    fn new_card_has_expected_fields() {
        let s = FormState::new(ItemKind::Card, &folders(), &orgs());
        assert_eq!(keys(&s), vec![
            FieldId::Name, FieldId::Cardholder, FieldId::Brand, FieldId::CardNumber,
            FieldId::ExpMonth, FieldId::ExpYear, FieldId::Cvv,
            FieldId::Folder, FieldId::Org, FieldId::Favorite, FieldId::Notes,
        ]);
    }

    #[test]
    fn new_identity_has_expected_fields() {
        let s = FormState::new(ItemKind::Identity, &folders(), &orgs());
        assert_eq!(keys(&s), vec![
            FieldId::Name, FieldId::Title, FieldId::FirstName, FieldId::LastName,
            FieldId::Email, FieldId::Phone, FieldId::Address,
            FieldId::Folder, FieldId::Org, FieldId::Favorite, FieldId::Notes,
        ]);
    }

    #[test]
    fn password_and_cvv_are_masked() {
        let login = FormState::new(ItemKind::Login, &folders(), &orgs());
        assert!(matches!(login.field(FieldId::Password), Some(FieldInput::Masked(_))));
        let card = FormState::new(ItemKind::Card, &folders(), &orgs());
        assert!(matches!(card.field(FieldId::CardNumber), Some(FieldInput::Masked(_))));
        assert!(matches!(card.field(FieldId::Cvv), Some(FieldInput::Masked(_))));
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
}
