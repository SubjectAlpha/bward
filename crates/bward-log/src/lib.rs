//! Secret-safe logging for bward.
//!
//! Logging is only possible through the closed set of [`Field`] constructors and
//! the [`debug`]/[`audit`] emitters. No constructor accepts a key, token,
//! password, or raw vault content, so a secret has no expressible path into a
//! log line.

mod field;
mod init;

pub use field::{Field, KdfKind, MutationKind, Outcome};
pub use init::{init, state_dir};

/// Audit-stream event kinds. Written to `audit.log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEvent {
    LoginAttempt,
    Unlock,
    Lock,
    Logout,
    VaultMutation,
    Sync,
}

impl AuditEvent {
    fn as_str(self) -> &'static str {
        match self {
            AuditEvent::LoginAttempt => "login_attempt",
            AuditEvent::Unlock => "unlock",
            AuditEvent::Lock => "lock",
            AuditEvent::Logout => "logout",
            AuditEvent::VaultMutation => "vault_mutation",
            AuditEvent::Sync => "sync",
        }
    }
}

/// Render `event=<name> k=v k=v ...` from an allowlisted field set.
fn render(event: &str, fields: &[Field]) -> String {
    use std::fmt::Write as _;
    let mut s = format!("event={event}");
    for f in fields {
        let _ = write!(s, " {}={}", f.key(), f.value());
    }
    s
}

/// Emit a debug-stream line (target `bward::debug`).
///
/// Emitted at tracing INFO level (this is bward's own "debug stream", not
/// tracing's DEBUG severity), so `BWARD_LOG=info` shows it and `BWARD_LOG=warn`
/// silences it.
pub fn debug(event: &str, fields: &[Field]) {
    tracing::info!(target: "bward::debug", "{}", render(event, fields));
}

/// Emit an audit-stream line (target `bward::audit`).
pub fn audit(event: AuditEvent, fields: &[Field]) {
    tracing::info!(target: "bward::audit", "{}", render(event.as_str(), fields));
}
