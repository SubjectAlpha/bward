//! bward-core: backend trait, vault domain types, errors.

pub mod backend;
pub mod config;
pub mod error;
pub mod types;

#[cfg(feature = "mock")]
pub mod mock;

pub use backend::Backend;
pub use config::{Config, KeybindMode};
pub use error::{Error, Result};
pub use types::*;
