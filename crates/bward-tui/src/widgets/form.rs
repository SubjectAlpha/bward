//! Data-driven create/edit form. Terminal-free logic + a thin render fn.
//!
//! One `FormState` holds an ordered list of labeled fields. Builders construct
//! the per-kind field list; `to_draft` folds the fields back into an
//! `ItemDraft`. The widget owns navigation, editing, choice-cycling, masked
//! reveal, submit, and cancel — screens (D4.3) translate the `FormAction`.

use bward_core::{
    CardDraft, FolderId, IdentityDraft, ItemDraft, ItemDraftData, ItemId, ItemKind,
    LoginDraft, OrgId,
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
    /// Borrow a field's input by id.
    pub fn field(&self, key: FieldId) -> Option<&FieldInput> {
        self.fields.iter().find(|f| f.key == key).map(|f| &f.input)
    }

    /// Mutably borrow a field's input by id.
    pub fn field_mut(&mut self, key: FieldId) -> Option<&mut FieldInput> {
        self.fields.iter_mut().find(|f| f.key == key).map(|f| &mut f.input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
