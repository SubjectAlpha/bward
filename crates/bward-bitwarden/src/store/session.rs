//! Persisted refresh + trust tokens and session metadata.

use serde::{Deserialize, Serialize};

use crate::crypto::KdfParams;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionData {
    pub refresh_token: String,
    #[serde(default)]
    pub trust_device_token: Option<String>,
    pub device_identifier: String,
    pub email: String,
    pub server_url: String,
    pub kdf: KdfParams,
}
