//! bward-ipc: wire protocol and framing for the agent socket.

pub mod codec;
pub mod message;

pub use codec::{read_message, write_message, CodecError, MAX_FRAME_BYTES};
pub use message::*;
