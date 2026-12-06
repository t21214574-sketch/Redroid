//! # `device-agent` — the in-container half of layer 2
//!
//! Runs inside each Redroid namespace container, listens on a unix socket that is
//! bind-mounted into exactly one instance (see
//! `adb_multiplexer::agent::AgentEndpoint`), and answers the typed RPC defined in
//! [`device_agent_proto`]. ADB wire protocol never crosses this boundary.
//!
//! # Why this process exists at all
//!
//! `adbd` would be the obvious choice, but it is a detection surface (listening
//! socket, `/proc` entry, its own host-key store) and it cannot enforce farm
//! policy: a guest path allowlist, a per-command deadline, typed errors that the
//! multiplexer can map, or the semantic input path that replaces coordinate taps.
//!
//! # Layers inside the agent
//!
//! ```text
//!  proto (this crate)      wire frames, handshake, credits
//!  ├── exec                PTY, stdout/stderr, exit status, window changes
//!  ├── fs                  stat/list/open-read/open-write with path policy
//!  ├── ui                  accessibility node snapshot + node-addressed actions
//!  ├── input               uinput: touch, key, text
//!  └── sensors             accelerometer / gyroscope synthesis
//! ```
//!
//! # Contract stage
//!
//! [`AgentHost`] is the boundary between the protocol machinery and the operating
//! system: the server owns framing, correlation, credits and cancellation, and the
//! host owns "actually do it in the guest". That split is what lets the server be
//! tested with a scripted host, and the host with a mocked guest tree — and it is
//! the seam the `uinput` and accessibility implementations will plug into.
//!
//! [`AgentServer`] is the machinery itself; it lands in the increment after the
//! connector, so that the two sides are developed against one protocol revision
//! instead of drifting.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use device_agent_proto::{Capability, EntryWire, ExecSpec, ExitWire, RebootModeWire, StatWire};
use thiserror::Error;
use tokio::sync::mpsc;

/// Boxed future used by [`AgentHost`], so the trait stays object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// What the server needs to know before it can accept a connection.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Unix socket the multiplexer dials.
    pub socket_path: PathBuf,
    /// Largest frame accepted from the host.
    pub max_frame_bytes: usize,
    /// Capabilities this build actually implements.
    ///
    /// Advertised in the handshake; anything not listed is refused with
    /// `WireError::Unsupported` instead of failing halfway through a stream.
    pub capabilities: Vec<Capability>,
    /// Build string announced in the handshake.
    pub build: String,
    /// Per-stream receive window handed to the host.
    pub window_bytes: u32,
}

impl ServerConfig {
    /// Capabilities of a build that has exec/fs and nothing else yet.
    pub fn exec_and_fs(socket_path: PathBuf, max_frame_bytes: usize, build: String) -> Self {
        Self {
            socket_path,
            max_frame_bytes,
            capabilities: vec![
                Capability::Exec,
                Capability::Pty,
                Capability::Fs,
                Capability::Reboot,
            ],
            build,
            window_bytes: device_agent_proto::DEFAULT_WINDOW_BYTES,
        }
    }
}

/// Input side of an exec session, as the host sees it.
#[derive(Debug)]
pub enum StdinOp {
    /// Bytes for the process.
    Data(Vec<u8>),
    /// Close stdin, keep stdout open.
    Close,
    /// Geometry change for a PTY.
    Resize {
        /// Rows.
        rows: u16,
        /// Columns.
        cols: u16,
    },
}

/// One event produced by a running command.
#[derive(Debug)]
pub enum ExecEvent {
    /// Standard output chunk.
    Stdout(Vec<u8>),
    /// Standard error chunk.
    Stderr(Vec<u8>),
    /// Terminal state; the channel closes afterwards.
    Exit(ExitWire),
}

/// A duplex byte channel produced by the host (file, opaque service).
pub struct HostStream {
    /// Bytes read from theguest, or EOF when the channel closes.
    pub reader: mpsc::Receiver<Vec<u8>>,
    /// Bytes written to the guest; dropping it signals end-of-file.
    pub writer: mpsc::Sender<Vec<u8>>,
}

/// Input and event halves of one exec session.
pub type ExecChannels = (mpsc::Sender<StdinOp>, mpsc::Receiver<ExecEvent>);

/// The operating-system side of the agent.
///
/// Implementations run inside the guest and are the only code that touches the
/// guest filesystem, PTYs or `uinput`. They must apply the guest path policy
/// themselves: the multiplexer validates too, but the agent is the last line.
pub trait AgentHost: Send + Sync {
    /// Start a command.
    fn spawn(&self, spec: ExecSpec) -> BoxFuture<'_, Result<ExecChannels, HostError>>;

    /// Path metadata; `None` when it does not exist.
    fn stat(&self, path: &str) -> BoxFuture<'_, Result<Option<StatWire>, HostError>>;

    /// Directory listing.
    fn list(&self, path: &str) -> BoxFuture<'_, Result<Vec<EntryWire>, HostError>>;

    /// Open a file for reading.
    fn open_read(&self, path: &str) -> BoxFuture<'_, Result<HostStream, HostError>>;

    /// Open a file for writing; the file is committed when `writer` is dropped.
    fn open_write(
        &self,
        path: &str,
        mode: u32,
        mtime: Option<i64>,
    ) -> BoxFuture<'_, Result<HostStream, HostError>>;

    /// Open an opaque service pipe.
    fn open_service(
        &self,
        name: &str,
        params: &str,
    ) -> BoxFuture<'_, Result<HostStream, HostError>>;

    /// Reboot the guest.
    fn reboot(&self, mode: RebootModeWire) -> BoxFuture<'_, Result<(), HostError>>;

    /// Stop the agent; called during instance teardown.
    fn shutdown(&self) -> BoxFuture<'_, Result<(), HostError>>;
}

/// Host-side failure, mapped onto the wire by the server.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HostError {
    /// The path policy refused the request.
    #[error("denied: {0}")]
    Denied(String),
    /// The resource does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// The host does not implement the capability.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// I/O failure inside the guest.
    #[error("i/o: {0}")]
    Io(String),
}

/// Server failure.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The socket could not be created or accepted from.
    #[error("socket failure at {path}: {source}")]
    Socket {
        /// Socket path.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The peer spoke an incompatible revision.
    #[error("handshake failed: {0}")]
    Handshake(String),
    /// A frame was malformed.
    #[error("protocol failure: {0}")]
    Protocol(String),
    /// The host failed outside a request context.
    #[error("host failure: {0}")]
    Host(#[from] HostError),
}

/// The agent's protocol machinery.
///
/// Owns framing, request correlation, credit accounting and cancellation; delegates
/// every guest operation to [`AgentHost`].
pub struct AgentServer {
    /// Configuration this server was created with.
    pub config: ServerConfig,
    /// Operating-system side.
    pub host: Arc<dyn AgentHost>,
    /// Idle budget before a silent peer is dropped.
    pub idle_timeout: Duration,
}

impl AgentServer {
    /// Serve until the host asks to shut down or the peer disappears.
    ///
    /// # Errors
    ///
    /// [`ServerError::Socket`] when the listening socket cannot be created,
    /// [`ServerError::Handshake`] when the first frame is not a compatible
    /// `Hello`, [`ServerError::Protocol`] for a malformed frame.
    pub async fn serve(self) -> Result<(), ServerError> {
        todo!("next increment: bind socket, Hello/HelloAck, dispatch requests, stream pumps")
    }
}
