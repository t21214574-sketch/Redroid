//! # `adb-multiplexer` — ADB multiplexer for the Redroid farm
//!
//! Layer 2 (*Device Runtime*). One daemon per host presents N namespace
//! containers as N ADB devices, routes every stream by serial to the
//! container-local device agent, and enforces isolation, quotas and
//! observability at that boundary.
//!
//! ## Boundaries
//!
//! * **Above** (control plane, automation engine) never sees namespaces,
//!   cgroups or agent socket paths: it sees [`Serial`], [`InstanceId`] and the
//!   facade in [`facade`].
//! * **Below** (compute fabric, layer 1) owns namespaces, cgroups and the
//!   overlayfs rootfs. This crate only receives an [`agent::AgentEndpoint`] to
//!   dial; it never calls `unshare`, `setns` or `pivot_root`.
//! * **Inside** the container a [`agent::DeviceAgent`] (its own crate) speaks the
//!   typed RPC declared in [`agent`]. The ADB wire protocol never crosses the
//!   namespace boundary.
//!
//! ## Shape
//!
//! * [`proto`] — pure wire codecs (framing, service strings, `shell_v2`, `sync`).
//! * [`session`] — the per-transport reducer: handshake, admission, streams.
//! * [`transport`], [`agent`], [`registry`] — the boundaries to other layers.
//! * [`facade`] — bind/run/handle plus the per-connection driver.
//!
//! The reducer performs no I/O: it turns events into effects, and the driver in
//! [`facade`] performs them. That keeps every protocol rule unit-testable, which
//! is where the test count comes from.

#![forbid(unsafe_code)]

pub mod agent;
pub mod config;
pub mod error;
pub mod facade;
pub mod proto;
pub mod registry;
pub mod session;
pub mod telemetry;
pub mod transport;

pub use error::{AgentError, MuxError};
pub use facade::{AdbMultiplexer, Dependencies, MultiplexerHandle};
pub use registry::{InstanceId, Serial};

use std::future::Future;
use std::pin::Pin;

/// Boxed, `Send` future returned by every fallible trait method in this crate.
///
/// Used instead of `async fn` in traits so that the traits stay object-safe —
/// `Arc<dyn DeviceAgent>` and `Arc<dyn InstanceRegistry>` are the runtime shape
/// of this crate — without adding a proc-macro dependency (`async-trait`) to the
/// transport hot path.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
