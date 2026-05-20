#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not logged in")]
    LoggedOut,
    #[error("vault is locked")]
    Locked,
    #[error("invalid master password")]
    BadPassword,
    #[error("multi-factor authentication required")]
    MfaRequired,
    #[error("invalid mfa code")]
    BadMfa,
    #[error("item not found: {0}")]
    ItemNotFound(String),
    #[error("field {field} not present on item {item}")]
    FieldMissing { item: String, field: String },
    #[error("network error: {0}")]
    Network(String),
    #[error("backend error: {0}")]
    Backend(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt;

    #[test]
    fn display_includes_id() {
        let e = Error::ItemNotFound("abc".into());
        assert_eq!(format!("{e}"), "item not found: abc");
    }

    #[test]
    fn field_missing_displays_both_parts() {
        let e = Error::FieldMissing {
            item: "x".into(),
            field: "y".into(),
        };
        assert_eq!(format!("{e}"), "field y not present on item x");
    }

    #[test]
    fn _trait_object_safety() {
        fn _is_send_sync<T: Send + Sync + fmt::Debug>() {}
        _is_send_sync::<Error>();
    }
}
