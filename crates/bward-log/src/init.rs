//! Subscriber setup: debug → debug.log (+stderr), audit → audit.log.

use std::path::{Path, PathBuf};

use tracing_appender::rolling;
use tracing_subscriber::filter::{EnvFilter, FilterExt, filter_fn};
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

/// `$XDG_STATE_HOME/bward`, falling back to `~/.local/state/bward`.
pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            home.join(".local/state")
        });
    base.join("bward")
}

fn env_filter() -> EnvFilter {
    EnvFilter::try_from_env("BWARD_LOG").unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Build the layered subscriber writing into `dir`. Separated from [`init`] so
/// tests can drive it with `tracing::subscriber::with_default` (the global
/// default can only be set once per process).
fn build(dir: &Path) -> impl tracing::Subscriber + Send + Sync {
    let debug_file = rolling::Builder::new()
        .rotation(rolling::Rotation::DAILY)
        .max_log_files(7)
        .filename_prefix("debug")
        .filename_suffix("log")
        .build(dir)
        .expect("build debug appender");
    let audit_file = rolling::Builder::new()
        .rotation(rolling::Rotation::NEVER)
        .filename_prefix("audit")
        .filename_suffix("log")
        .build(dir)
        .expect("build audit appender");

    let debug_layer = fmt::layer()
        .with_ansi(false)
        .with_writer(debug_file)
        .with_filter(env_filter().and(filter_fn(|m| m.target() != "bward::audit")));
    let stderr_layer = fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(env_filter().and(filter_fn(|m| m.target() != "bward::audit")));
    let audit_layer = fmt::layer()
        .with_ansi(false)
        .with_writer(audit_file)
        .with_filter(filter_fn(|m| m.target() == "bward::audit"));

    tracing_subscriber::registry()
        .with(debug_layer)
        .with(stderr_layer)
        .with(audit_layer)
}

/// Initialize global logging. Call once at process start; hold for the process
/// lifetime. Idempotent failures (already set) are ignored.
pub fn init() -> std::io::Result<()> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir)?;
    set_mode(&dir, 0o700);
    // Pre-create audit.log with 0600 so the appender opens an already-restricted
    // file (append preserves mode) — audit entries are never world-readable even
    // on the very first write. The 0700 dir is the backstop.
    precreate(&dir.join("audit.log"), 0o600);
    let _ = tracing::subscriber::set_global_default(build(&dir));
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}
#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn precreate(path: &Path, mode: u32) {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(mode)
        .open(path);
}
#[cfg(not(unix))]
fn precreate(path: &Path, _mode: u32) {
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path);
}

#[cfg(test)]
mod tests {
    use crate::{AuditEvent, Field, Outcome};

    fn read_glob(dir: &std::path::Path, prefix: &str) -> String {
        let mut out = String::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.file_name().unwrap().to_string_lossy().starts_with(prefix) {
                out.push_str(&std::fs::read_to_string(&p).unwrap());
            }
        }
        out
    }

    #[test]
    fn debug_and_audit_route_to_separate_files_without_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let sub = super::build(dir.path());
        tracing::subscriber::with_default(sub, || {
            crate::debug(
                "login",
                &[
                    Field::stage("token"),
                    Field::http_status(400),
                    Field::email_masked("  Jake@Gmail.com "),
                ],
            );
            crate::audit(AuditEvent::Unlock, &[Field::outcome(Outcome::Ok)]);
        });

        let debug = read_glob(dir.path(), "debug");
        let audit = read_glob(dir.path(), "audit");

        assert!(debug.contains("event=login"));
        assert!(debug.contains("http_status=400"));
        assert!(debug.contains("email=j***@gmail.com"));
        assert!(!debug.contains("Jake@Gmail.com"));
        assert!(!debug.contains("event=unlock"));

        assert!(audit.contains("event=unlock outcome=ok"));
        assert!(!audit.contains("event=login"));
    }
}
