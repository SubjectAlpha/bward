//! The logging allowlist: the only values that can reach a log line.

/// Login/operation result, safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Denied,
    Error,
}

/// KDF family, safe to log (never the derived key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfKind {
    Pbkdf2,
    Argon2id,
}

/// Vault mutation kind, safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    Create,
    Update,
    SoftDelete,
    Delete,
    Restore,
}

/// One allowlisted `key=value` pair. Constructable only via the methods below;
/// there is deliberately no constructor for secrets/PII-in-the-clear.
#[derive(Debug, Clone)]
pub struct Field {
    key: &'static str,
    value: String,
}

impl Field {
    pub(crate) fn key(&self) -> &'static str {
        self.key
    }
    pub(crate) fn value(&self) -> &str {
        &self.value
    }
    fn new(key: &'static str, value: impl Into<String>) -> Self {
        Self {
            key,
            value: value.into(),
        }
    }

    pub fn outcome(o: Outcome) -> Self {
        Self::new(
            "outcome",
            match o {
                Outcome::Ok => "ok",
                Outcome::Denied => "denied",
                Outcome::Error => "error",
            },
        )
    }
    pub fn kdf(k: KdfKind) -> Self {
        Self::new(
            "kdf",
            match k {
                KdfKind::Pbkdf2 => "pbkdf2",
                KdfKind::Argon2id => "argon2id",
            },
        )
    }
    pub fn mutation_kind(k: MutationKind) -> Self {
        Self::new(
            "kind",
            match k {
                MutationKind::Create => "create",
                MutationKind::Update => "update",
                MutationKind::SoftDelete => "soft_delete",
                MutationKind::Delete => "delete",
                MutationKind::Restore => "restore",
            },
        )
    }
    pub fn http_status(code: u16) -> Self {
        Self::new("http_status", code.to_string())
    }
    pub fn item_count(n: usize) -> Self {
        Self::new("item_count", n.to_string())
    }
    pub fn duration_ms(ms: u64) -> Self {
        Self::new("duration_ms", ms.to_string())
    }
    pub fn stage(s: &'static str) -> Self {
        Self::new("stage", s)
    }
    pub fn error_kind(s: &'static str) -> Self {
        Self::new("error_kind", s)
    }
    /// Host (and port) only — strips scheme, path, query, and any userinfo.
    pub fn server_host(raw: &str) -> Self {
        Self::new("server_host", host_only(raw))
    }
    /// First local-part char + `***@domain`, lowercased; never the full address.
    pub fn email_masked(raw: &str) -> Self {
        Self::new("email", mask_email(raw))
    }
}

fn mask_email(raw: &str) -> String {
    let e = raw.trim().to_lowercase();
    match e.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
            let first = local.chars().next().unwrap();
            format!("{first}***@{domain}")
        }
        _ => "***".to_string(),
    }
}

fn host_only(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(u) => match u.host_str() {
            Some(h) => match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            },
            None => "***".to_string(),
        },
        Err(_) => "***".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_masked_keeps_first_char_and_domain() {
        assert_eq!(
            Field::email_masked("  Jake@Gmail.com ").value(),
            "j***@gmail.com"
        );
        assert_eq!(Field::email_masked("a@b.co").value(), "a***@b.co");
    }

    #[test]
    fn email_masked_handles_degenerate_input() {
        assert_eq!(Field::email_masked("nope").value(), "***");
        assert_eq!(Field::email_masked("@domain.com").value(), "***");
        assert_eq!(Field::email_masked("local@").value(), "***");
        assert_eq!(Field::email_masked("").value(), "***");
    }

    #[test]
    fn server_host_strips_path_and_userinfo() {
        assert_eq!(
            Field::server_host("https://vault.bitwarden.com/api/x").value(),
            "vault.bitwarden.com"
        );
        assert_eq!(
            Field::server_host("https://user:pw@self.host:8443/").value(),
            "self.host:8443"
        );
        assert_eq!(Field::server_host("not a url").value(), "***");
    }

    #[test]
    fn enum_fields_render_expected_tokens() {
        assert_eq!(Field::outcome(Outcome::Denied).value(), "denied");
        assert_eq!(Field::kdf(KdfKind::Argon2id).value(), "argon2id");
        assert_eq!(
            Field::mutation_kind(MutationKind::SoftDelete).value(),
            "soft_delete"
        );
        assert_eq!(Field::http_status(404).value(), "404");
    }
}
