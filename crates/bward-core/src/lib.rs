//! bward-core: backend trait, vault domain types, errors.

pub mod error;
pub mod types;

pub use error::{Error, Result};
pub use types::*;
