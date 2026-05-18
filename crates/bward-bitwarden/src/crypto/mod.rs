//! Bitwarden crypto primitives — pure functions, no I/O.
//!
//! Six submodules: error, keys, kdf, sym, asym, enc_string.

pub mod asym;
pub mod enc_string;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod sym;

// Re-exports uncommented incrementally as each task lands real types.
// pub use enc_string::{EncString, EncStringKind};
// pub use error::CryptoError;
// pub use kdf::{derive_master_key, master_password_hash, stretch_master_key, KdfParams};
// pub use keys::{EncKey, MacKey, MasterKey, OrgKey, StretchedKey};
