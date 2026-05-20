//! Reusable TUI widgets shared across screens.

pub mod detail;
pub mod form;
pub mod spinner;
pub mod text_input;
pub mod toast;
pub mod tree;

pub use detail::{DetailState, FieldKey, TotpDisplay};
pub use form::{ChoiceValue, FieldId, FieldInput, FormAction, FormField, FormMode, FormState};
pub use text_input::TextInput;
pub use toast::{Severity, Toast};
pub use tree::{ItemFilter, NodeKind, TreeAction, TreeNode, TreeWidget};
