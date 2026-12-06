//! # `device-agent-proto` — the mux ↔ agent wire protocol
//!
//! Layer 2 has two halves: the ADB multiplexer on the host and the device agent
//! inside the container. This crate is the contract between them: frame types, a
//! length-prefixed codec, and version/capability negotiation.
//!
//! # Framing
//!
//! Every frame is `u32` little-endian length followed by a `postcard` body:
//!
//! ```text
//! +--------+---------------------------+
//! | len: 4 | body: len bytes (postcard)|
//! +--------+---------------------------+
//! ```
//!
//! `postcard` rather than JSON because this is a hot path (shell output, file
//! chunks) and rather than `bincode` because postcard is the maintained,
//! no_std-proven, stable-format choice; the format is part of the wire contract,
//! so a churning codec would be a liability.
//!
//! # Sessions
//!
//! One connection per instance. Requests and responses are multiplexed by
//! [`RequestId`]; long-running operations (exec, file transfer) return an
//! [`StreamId`] and are then fed by [`Frame::Data`] in both directions. Each
//! stream has a byte window: the receiver sends [`Frame::Credit`] as its consumer
//! drains, so a slow host cannot make the agent buffer guest output without
//! bound — the container is the memory-constrained side.
//!
//! # Versioning
//!
//! Both sides send [`Frame::Hello`] first and must agree on
//! [`PROTOCOL_VERSION`]; capabilities are intersected, so a newer mux with an
//! older agent degrades to the features both understand instead of failing.

#![forbid(unsafe_code)]

pub mod codec;
pub mod wire;

pub use codec::{FrameCodec, ProtoError};
pub use wire::{
    Capability, Channel, EntryWire, ExecSpec, ExitWire, Frame, Hello, Method, Negotiated,
    RebootModeWire, Reply, RequestId, StatWire, StreamId, Tty, WireError, DEFAULT_WINDOW_BYTES,
    MAX_CHUNK_BYTES, MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
