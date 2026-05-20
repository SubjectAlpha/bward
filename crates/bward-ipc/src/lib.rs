//! bward-ipc: wire protocol and framing for the agent socket.

pub mod codec;
pub mod message;

pub use codec::{CodecError, MAX_FRAME_BYTES, read_message, write_message};
pub use message::*;
