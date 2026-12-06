//! Wire types: what the multiplexer and the agent can say to each other.
//!
//! Everything here is `serde`-serialisable and version-stable: changing a variant
//! or a field is a protocol change and needs [`PROTOCOL_VERSION`] to move.

use serde::{Deserialize, Serialize};

/// Protocol revision. Both sides must agree on it (see [`negotiate`]).
pub const PROTOCOL_VERSION: u16 = 1;

/// Largest frame accepted in either direction.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Largest single data chunk; keeps one `WRTE` of the ADB side representable.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;

/// Default per-stream window, in bytes.
///
/// Chosen as four maximum chunks: enough to keep a PTY busy across a scheduling
/// hiccup, small enough that 80 instances do not park gigabytes in the agent.
pub const DEFAULT_WINDOW_BYTES: u32 = 4 * MAX_CHUNK_BYTES as u32;

/// Correlates a [`Frame::Request`] with its [`Frame::Response`] or
/// [`Frame::Opened`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestId(pub u32);

/// Identifies a long-running stream (exec, file transfer, opaque service).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StreamId(pub u32);

/// Which logical channel of a stream a chunk belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Channel {
    /// Process standard output.
    Stdout,
    /// Process standard error.
    Stderr,
    /// Process standard input (host to agent).
    Stdin,
    /// File payload (host to agent for `SEND`, agent to host for `RECV`).
    File,
}

/// Feature bits negotiated in [`Frame::Hello`].
///
/// The intersection decides what the session may use; a missing capability is a
/// clean refusal, never a half-working call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum Capability {
    /// Start a command without a PTY.
    Exec,
    /// Allocate a PTY and support window changes.
    Pty,
    /// `stat` / `list`.
    Fs,
    /// Streaming file read and write.
    Sync,
    /// Accessibility node snapshots and node-addressed actions.
    Ui,
    /// `uinput` injection: touch, keys, text.
    Input,
    /// Sensor synthesis.
    Sensors,
    /// Reboot the guest.
    Reboot,
}

/// Initial greeting, sent by both sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Protocol revision the sender speaks.
    pub protocol_version: u16,
    /// Sender build, for skew detection in logs.
    pub build: String,
    /// Capabilities the sender can offer.
    pub capabilities: Vec<Capability>,
}

/// Result of [`negotiate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// Agreed revision.
    pub protocol_version: u16,
    /// Capabilities both sides support, sorted for determinism.
    pub capabilities: Vec<Capability>,
}

impl Negotiated {
    /// Whether the agreed feature set contains `capability`.
    pub fn supports(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// PTY geometry and terminal type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tty {
    /// `$TERM` value, e.g. `xterm-256color`.
    pub term: String,
    /// Rows; `0` means "keep the guest default" until the first window change.
    pub rows: u16,
    /// Columns; `0` as above.
    pub cols: u16,
}

/// One command to run inside the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSpec {
    /// Command line, executed through `sh -c`.
    pub command: String,
    /// Allocate a PTY; `None` gives separate stdout/stderr pipes.
    pub tty: Option<Tty>,
    /// Extra environment variables.
    pub env: Vec<(String, String)>,
    /// Working directory; `None` means the agent default.
    pub cwd: Option<String>,
    /// Per-command deadline enforced by the agent.
    pub timeout_ms: Option<u32>,
}

/// File metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatWire {
    /// Permission bits.
    pub mode: u32,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, seconds since the unix epoch.
    pub mtime: i64,
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryWire {
    /// Entry name, no slashes.
    pub name: String,
    /// Entry metadata.
    pub stat: StatWire,
}

/// Process exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitWire {
    /// Exit code, 127 when the shell could not start the command.
    pub code: u32,
    /// Signal number when the process was killed by a signal.
    pub signal: Option<i32>,
}

/// Reboot flavour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RebootModeWire {
    /// Normal reboot.
    System,
    /// Recovery.
    Recovery,
    /// Bootloader.
    Bootloader,
    /// Sideload.
    Sideload,
    /// `sideload-auto-reboot`.
    SideloadAutoReboot,
    /// Anything else, verbatim.
    Other(String),
}

/// A call that is not a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    /// Start a command; the answer is [`Frame::Opened`] plus stream frames.
    Exec(ExecSpec),
    /// Path metadata.
    Stat {
        /// Guest path.
        path: String,
    },
    /// Directory listing.
    List {
        /// Guest path.
        path: String,
    },
    /// Open a file for reading as a stream.
    OpenRead {
        /// Guest path.
        path: String,
    },
    /// Open a file for writing as a stream.
    OpenWrite {
        /// Guest path.
        path: String,
        /// Permission bits.
        mode: u32,
        /// mtime to apply on close.
        mtime: Option<i64>,
    },
    /// Opaque service pipe (`abb:`, `jdwp`, ...).
    OpenService {
        /// Service name.
        name: String,
        /// Parameter string.
        params: String,
    },
    /// Reboot the guest.
    Reboot {
        /// Flavour.
        mode: RebootModeWire,
    },
    /// Stop the agent (instance teardown).
    Shutdown,
    /// Liveness and build information.
    Health,
}

/// Immediate answer to a [`Method`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// `Health` answer.
    Health {
        /// Agent build.
        build: String,
        /// Guest uptime, milliseconds.
        uptime_ms: u64,
    },
    /// `Stat` answer; `None` when the path does not exist.
    Stat {
        /// Metadata, if the path exists.
        stat: Option<StatWire>,
    },
    /// `List` answer.
    List {
        /// Directory entries.
        entries: Vec<EntryWire>,
    },
    /// Completed with nothing to return.
    Ok,
}

/// Typed failure returned by the agent.
///
/// Mirrors [`adb_multiplexer::AgentError`] closely enough that the connector can
/// map it mechanically; keeping strings here makes the wire self-describing in
/// logs of either side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireError {
    /// The agent does not implement the capability or the method.
    Unsupported(String),
    /// The agent's path policy refused the request.
    Denied(String),
    /// The path or resource does not exist.
    NotFound(String),
    /// Guest-side I/O failure.
    Io(String),
    /// The agent could not parse or honour the request.
    Protocol(String),
}

/// One frame on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// Greeting from the connector.
    Hello(Hello),
    /// Greeting from the agent.
    HelloAck(Hello),
    /// A non-streaming call.
    Request {
        /// Correlation id.
        id: RequestId,
        /// What to do.
        method: Method,
    },
    /// Answer to a [`Frame::Request`].
    Response {
        /// Correlation id.
        id: RequestId,
        /// Result or typed failure.
        outcome: Result<Reply, WireError>,
    },
    /// A request turned into a stream.
    Opened {
        /// Correlation id of the request that opened it.
        id: RequestId,
        /// Stream to use from now on.
        stream: StreamId,
        /// Initial receive window in bytes.
        window: u32,
    },
    /// Stream payload.
    Data {
        /// Which stream.
        stream: StreamId,
        /// Which logical channel.
        channel: Channel,
        /// Payload; at most [`MAX_CHUNK_BYTES`].
        bytes: Vec<u8>,
    },
    /// Clean end of one channel of a stream.
    End {
        /// Which stream.
        stream: StreamId,
        /// Which channel ended.
        channel: Channel,
    },
    /// Process exit; terminates the stream after the output channels drain.
    Exit {
        /// Which stream.
        stream: StreamId,
        /// Exit status.
        status: ExitWire,
    },
    /// Flow-control credit for a stream.
    Credit {
        /// Which stream.
        stream: StreamId,
        /// Bytes the receiver has drained.
        bytes: u32,
    },
    /// Abort a request or a stream.
    Cancel {
        /// Request or stream to abort, as the sender named it.
        id: RequestId,
    },
    /// Liveness probe.
    Ping,
    /// Liveness answer.
    Pong,
}

/// Agree on protocol version and the intersection of capabilities.
///
/// # Errors
///
/// [`crate::ProtoError::VersionMismatch`] when the revisions differ: this
/// protocol has no downgrade path yet, and silently accepting a different
/// revision is how half-broken sessions happen.
pub fn negotiate(ours: &Hello, peer: &Hello) -> Result<Negotiated, crate::ProtoError> {
    if peer.protocol_version != ours.protocol_version {
        return Err(crate::ProtoError::VersionMismatch {
            peer: peer.protocol_version,
            ours: ours.protocol_version,
        });
    }

    let mut capabilities: Vec<Capability> = ours
        .capabilities
        .iter()
        .filter(|capability| peer.capabilities.contains(capability))
        .copied()
        .collect();
    capabilities.sort_unstable();

    Ok(Negotiated {
        protocol_version: ours.protocol_version,
        capabilities,
    })
}
