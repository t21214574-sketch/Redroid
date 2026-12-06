//! Container-local device agent: the typed RPC boundary.
//!
//! The multiplexer speaks ADB wire protocol on the host side and **this** RPC on
//! the container side. The agent lives in the instance's PID/mount namespace and
//! is the only process that touches the guest filesystem, PTYs or `uinput`.
//!
//! Why not `adbd` per container: `adbd` is a detection surface (listening socket,
//! `/proc` entry, `ro.debuggable` expectations, its own host-key store) and it
//! cannot enforce farm policy such as path allowlists or per-command deadlines.
//! Keeping the RPC typed also means the automation engine (layer 3) and the
//! stealth layer (layer 5) get a single choke point per instance.
//!
//! The trait is deliberately object-safe: the session layer holds
//! `Arc<dyn DeviceAgent>` handed out by an [`AgentConnector`]. A byte-level
//! proxy implementation (bridging a real `adbd`, should a guest need it) is a
//! drop-in alternative implementation of the same trait, so that fallback never
//! touches the session code.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::AgentError;
use crate::registry::{DeviceProfileSummary, InstanceId, InstanceRecord};
use crate::BoxFuture;

/// Where the multiplexer dials the in-container agent.
///
/// `Unix` is the production shape: the socket inode is bind-mounted into exactly
/// one instance's mount namespace, so no `setns` and no per-instance TCP port is
/// involved. `Vsock` is reserved for VM-backed instances. `Tcp` exists for local
/// development and is refused by `validate()` outside `--dev` profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum AgentEndpoint {
    /// Host-side unix socket path that is bind-mounted into the instance.
    Unix {
        /// Absolute host path of the agent socket.
        path: PathBuf,
    },
    /// AF_VSOCK endpoint for VM-backed instances.
    Vsock {
        /// Context id of the guest.
        cid: u32,
        /// Listening port inside the guest.
        port: u32,
    },
    /// Loopback TCP endpoint, development only.
    Tcp {
        /// `host:port` of the agent.
        addr: String,
    },
}

/// Policy for guest paths accepted from the ADB side.
///
/// Applied at the RPC boundary, before any agent call: the session converts a
/// wire string into [`AgentPath`] exactly once. This is the only place where
/// `/data`-style paths appear, and they come from configuration, never from code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PathPolicy {
    /// Guest roots that may be addressed, e.g. `/sdcard`, `/data/local/tmp`.
    pub roots: Vec<String>,
    /// Whether symlinks that escape a root are followed.
    pub allow_symlinks: bool,
    /// Hard cap on path length, in bytes.
    pub max_len: usize,
}

/// A validated guest path.
///
/// Invariants guaranteed to every [`DeviceAgent`] implementation:
/// absolute, normalised (no `.`/`..` segments), NUL-free, inside one of
/// [`PathPolicy::roots`], at most [`PathPolicy::max_len`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentPath(String);

impl AgentPath {
    /// Validate a wire path against the policy.
    ///
    /// # Errors
    ///
    /// [`AgentError::PathDenied`] when the path is relative, escapes a root,
    /// contains a NUL byte or exceeds [`PathPolicy::max_len`].
    pub fn parse(raw: &str, policy: &PathPolicy) -> Result<Self, AgentError> {
        if !raw.starts_with('/') {
            return Err(AgentError::PathDenied {
                path: raw.to_owned(),
                reason: "must be an absolute guest path",
            });
        }
        if raw.len() > policy.max_len {
            return Err(AgentError::PathDenied {
                path: raw.to_owned(),
                reason: "longer than the configured limit",
            });
        }
        if raw.contains('\0') {
            return Err(AgentError::PathDenied {
                path: raw.to_owned(),
                reason: "contains a NUL byte",
            });
        }

        // Lexical normalisation only: the agent is the one that can see the guest
        // filesystem, so symlink resolution happens there
        // (`PathPolicy::allow_symlinks`). Doing it here as well would double the
        // work and still leave a TOCTOU gap.
        let mut normalised = String::with_capacity(raw.len());
        for segment in raw.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    return Err(AgentError::PathDenied {
                        path: raw.to_owned(),
                        reason: "must not contain '..' segments",
                    })
                }
                segment => {
                    normalised.push('/');
                    normalised.push_str(segment);
                }
            }
        }
        if normalised.is_empty() {
            normalised.push('/');
        }

        // Segment-aligned prefix check: `/sdcardx` must not match the root
        // `/sdcard`, otherwise the policy is one character away from useless.
        let inside = policy.roots.iter().any(|root| {
            let root = root.trim_end_matches('/');
            normalised == root || normalised.starts_with(&format!("{root}/"))
        });
        if !inside {
            return Err(AgentError::PathDenied {
                path: raw.to_owned(),
                reason: "outside every allowed guest root",
            });
        }

        Ok(Self(normalised))
    }

    /// Borrow the normalised path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Terminal geometry for a PTY-backed exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct WindowSize {
    /// Rows.
    pub rows: u16,
    /// Columns.
    pub cols: u16,
    /// Pixel width, 0 when unknown.
    pub x_pixels: u16,
    /// Pixel height, 0 when unknown.
    pub y_pixels: u16,
}

/// PTY request for one exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtyRequest {
    /// `$TERM` value, e.g. `xterm-256color` (matches the device profile).
    pub term: String,
    /// Initial geometry.
    pub size: WindowSize,
}

/// One command to run inside the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// Command line, executed through the guest shell (`sh -c`).
    pub command: String,
    /// Allocate a PTY; `None` gives separate stdout/stderr pipes.
    pub tty: Option<TtyRequest>,
    /// Extra environment variables.
    pub env: Vec<(String, String)>,
    /// Working directory; `None` means the agent default.
    pub cwd: Option<String>,
    /// Per-command deadline enforced by the agent.
    pub deadline: Option<Duration>,
}

/// Process exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    /// Exit code, 127 when the shell could not start the command.
    pub code: u32,
    /// Signal number when the process was killed by a signal.
    pub signal: Option<i32>,
}

/// Ordered event of one exec session.
///
/// `Stdout`/`Stderr` compete for the same channel, so relative ordering is
/// preserved only inside a single stream — the same guarantee `adb shell` gives.
#[derive(Debug, Clone)]
pub enum ExecEvent {
    /// Standard output chunk.
    Stdout(Bytes),
    /// Standard error chunk.
    Stderr(Bytes),
    /// Terminal state; the channel closes afterwards.
    Exit(ExitStatus),
    /// Agent-side failure; the channel closes afterwards.
    Failed(AgentError),
}

/// Control operations on an exec session's stdin.
///
/// `Data` is the payload path (the reducer emits it as
/// [`crate::session::Effect::Pipe`]); the rest is the PTY control plane. Both
/// live here because they must arrive on one channel to stay ordered with
/// respect to each other.
#[derive(Debug, Clone)]
pub enum StdinOp {
    /// Bytes for stdin.
    Data(Bytes),
    /// Close stdin (EOF), keep stdout open.
    Close,
    /// Geometry change for a PTY.
    Resize(WindowSize),
}

/// Live exec session: input channel plus event channel.
///
/// Both channels are bounded, so a stalled consumer applies backpressure to the
/// guest process instead of growing host memory.
pub struct ExecSession {
    /// Control channel for the PTY (EOF, window changes).
    pub stdin: mpsc::Sender<StdinOp>,
    /// Receiver for stdout / stderr / exit.
    pub events: mpsc::Receiver<ExecEvent>,
}

/// Duplex byte pipe for services that are opaque to the multiplexer
/// (`abb:`, `abb_exec:`, `jdwp`).
pub struct AgentPipe {
    /// Host-to-guest direction.
    pub outbound: mpsc::Sender<Bytes>,
    /// Guest-to-host direction; `Err` terminates the pipe.
    pub inbound: mpsc::Receiver<Result<Bytes, AgentError>>,
}

/// Metadata of one path, normalised across the sync v1/v2 differences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    /// Permission bits.
    pub mode: u32,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, seconds since the unix epoch.
    pub mtime: i64,
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Entry name, no slashes.
    pub name: String,
    /// Entry metadata.
    pub stat: FileStat,
}

/// `sync:RECV` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvRequest {
    /// File to read.
    pub path: AgentPath,
}

/// `sync:SEND` request; the payload follows through [`DeviceAgent::send`]'s pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendRequest {
    /// Destination path.
    pub path: AgentPath,
    /// Permission bits (mode from the ADB `SEND` header).
    pub mode: u32,
    /// Expected length when the host announced one.
    pub total_len: Option<u64>,
    /// mtime to apply on close.
    pub mtime: Option<i64>,
}

/// Reboot flavour, mapped from the ADB `reboot:` service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebootMode {
    /// Normal reboot into the Android UI.
    System,
    /// Recovery.
    Recovery,
    /// Bootloader.
    Bootloader,
    /// Sideload.
    Sideload,
    /// `sideload-auto-reboot`.
    SideloadAutoReboot,
    /// Anything else, passed through verbatim.
    Other(String),
}

/// Agent liveness snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHealth {
    /// Agent is ready to serve new sessions.
    pub ready: bool,
    /// Agent build version, for skew detection after an upgrade.
    pub agent_version: String,
    /// RPC protocol version.
    pub protocol_version: u32,
    /// Guest uptime.
    pub uptime: Duration,
}

/// The device-side API of one instance.
///
/// Implementations must be `Sync`: a single agent object is shared by every
/// concurrent ADB stream of that instance.
pub trait DeviceAgent: Send + Sync {
    /// Instance this agent serves.
    fn instance_id(&self) -> InstanceId;

    /// Device identity used to build the CNXN banner (layer-5 profile).
    fn profile(&self) -> &DeviceProfileSummary;

    /// Liveness check; called on a schedule and on reconnect.
    fn health(&self) -> BoxFuture<'_, Result<AgentHealth, AgentError>>;

    /// Start a command.
    fn exec(&self, request: ExecRequest) -> BoxFuture<'_, Result<ExecSession, AgentError>>;

    /// Path metadata, `None` when the path does not exist.
    fn stat(&self, path: &AgentPath) -> BoxFuture<'_, Result<Option<FileStat>, AgentError>>;

    /// Directory listing.
    fn list(&self, path: &AgentPath) -> BoxFuture<'_, Result<Vec<FileEntry>, AgentError>>;

    /// Open a file for reading (`sync:RECV`).
    fn recv(&self, request: RecvRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>>;

    /// Open a file for writing (`sync:SEND`); the pipe carries the payload.
    fn send(&self, request: SendRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>>;

    /// Opaque service pass-through, used for `abb:`, `abb_exec:` and `jdwp`.
    fn open_service(
        &self,
        name: &str,
        params: &str,
    ) -> BoxFuture<'_, Result<AgentPipe, AgentError>>;

    /// Reboot the guest.
    fn reboot(&self, mode: RebootMode) -> BoxFuture<'_, Result<(), AgentError>>;

    /// Graceful stop; called during instance teardown.
    fn shutdown(&self) -> BoxFuture<'_, Result<(), AgentError>>;
}

/// Creates (and caches) [`DeviceAgent`] handles for instances.
///
/// Implemented by the agent RPC crate; the multiplexer only ever depends on this
/// trait, which is what keeps layer 2 free of wire-format details. Caching is an
/// implementation concern: a connector may return the same `Arc` for repeated
/// calls and is responsible for detecting dead connections via
/// [`DeviceAgent::health`].
pub trait AgentConnector: Send + Sync {
    /// Connect to (or reuse a connection to) the agent of `record`.
    ///
    /// # Errors
    ///
    /// [`AgentError::Disconnected`] when the socket is gone,
    /// [`AgentError::PeerRejected`] when peer credentials do not match the
    /// configured expectation, [`AgentError::Timeout`] on connect timeout.
    fn connect<'a>(
        &'a self,
        record: &'a InstanceRecord,
    ) -> BoxFuture<'a, Result<Arc<dyn DeviceAgent>, AgentError>>;
}
