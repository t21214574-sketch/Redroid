//! ADB wire protocol: framing, service strings, shell v2, sync, auth.
//!
//! Everything in this module tree is **pure**: no sockets, no timers, no agent
//! calls. That is deliberate — the wire format is where compatibility bugs hide,
//! so it is encoded as data types plus codec traits and is covered only by
//! table-driven unit tests.

pub mod auth;
pub mod packet;
pub mod service;
pub mod shell;
pub mod sync;
