//! # `device-agent-connector` — the mux-side adapter to a real agent
//!
//! [`adb_multiplexer::agent::AgentConnector`] is the hook the multiplexer calls to
//! reach an instance; this crate is the implementation that speaks
//! [`device_agent_proto`] over a socket. It exists as its own crate so the
//! in-container agent never depends on the multiplexer.
//!
//! # Shape of a session
//!
//! One connection per instance, one connection task per instance:
//!
//! ```text
//!   DeviceAgent::exec(..)  ──Request{Exec}──►  writer  ──frame──►  agent
//!          ▲                                       │
//!          │  ExecSession{events, stdin}           │
//!   stream pump  ◄──Data/Exit──  demux  ◄──frame── reader
//! ```
//!
//! * requests are correlated by [`RequestId`] and resolved through one-shot
//!   channels, so many ADB streams share one socket;
//! * a stream that outlives its request (exec, file transfer, opaque service)
//!   gets a [`StreamId`] and a bounded queue, which is where ADB backpressure
//!   meets agent backpressure;
//! * credit is returned with [`Frame::Credit`] as the consumer drains, so a
//!   stalled host throttles the guest instead of growing the agent's heap.
//!
//! # Error mapping
//!
//! The wire carries [`WireError`]; the mux's vocabulary is
//! [`AgentError`]. Mapping is mechanical and total:
//!
//! | wire | mux |
//! |---|---|
//! | `Unsupported` | `AgentError::ServiceRefused` |
//! | `Denied` | `AgentError::PathDenied` |
//! | `NotFound` | `AgentError::ExecFailed { code: 2, .. }` |
//! | `Io` | `AgentError::Io` |
//! | `Protocol` | `AgentError::Protocol` |
//! | connect/handshake failure | `AgentError::Disconnected` / `Timeout` |
//!
//! # Contract stage
//!
//! Types and the [`AgentConnector`] implementation signature only; the session
//! machinery lands in the next increment together with its in-process test
//! against a fake agent served over `tokio::io::duplex`.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use adb_multiplexer::agent::{
    AgentConnector, AgentHealth, AgentPath, AgentPipe, DeviceAgent, ExecRequest, ExecSession,
    FileEntry, FileStat, RebootMode, RecvRequest, SendRequest,
};
use adb_multiplexer::registry::{DeviceProfileSummary, InstanceId, InstanceRecord};
use adb_multiplexer::{AgentError, BoxFuture};
use device_agent_proto::PROTOCOL_VERSION;

/// Tunables of one connection.
///
/// Every value comes from the multiplexer configuration; there are no defaults in
/// code, because a container with 1.5 GiB of RAM and a host with 80 instances need
/// different windows.
#[derive(Debug, Clone)]
pub struct ConnectorConfig {
    /// Socket connect budget.
    pub connect_timeout: Duration,
    /// Budget for a non-streaming request.
    pub request_timeout: Duration,
    /// Per-stream receive window, in bytes (`device-agent-proto::DEFAULT_WINDOW_BYTES`
    /// is the reference value).
    pub window_bytes: u32,
    /// Largest frame accepted from the agent.
    pub max_frame_bytes: usize,
    /// Build string announced in the handshake.
    pub build: String,
}

impl ConnectorConfig {
    /// Capabilities this build can use, announced in the handshake.
    ///
    /// The intersection with the agent's list decides what the session may do; a
    /// missing capability is refused per request, never half-served.
    pub fn capabilities() -> Vec<device_agent_proto::Capability> {
        use device_agent_proto::Capability;
        vec![
            Capability::Exec,
            Capability::Pty,
            Capability::Fs,
            Capability::Sync,
            Capability::Ui,
            Capability::Input,
            Capability::Sensors,
            Capability::Reboot,
        ]
    }

    /// Protocol revision this build speaks.
    pub const fn protocol_version() -> u16 {
        PROTOCOL_VERSION
    }
}

/// Connects to, and drives, one container-local agent.
///
/// Holds no per-instance state: [`AgentConnector::connect`] opens (or reuses) the
/// session and hands back a `DeviceAgent` handle that owns the connection task.
pub struct UnixAgentConnector {
    config: ConnectorConfig,
}

impl UnixAgentConnector {
    /// Create a connector with explicit tunables.
    pub fn new(config: ConnectorConfig) -> Self {
        Self { config }
    }

    /// Tunables this connector was created with.
    pub fn config(&self) -> &ConnectorConfig {
        &self.config
    }
}

impl AgentConnector for UnixAgentConnector {
    fn connect<'a>(
        &'a self,
        record: &'a InstanceRecord,
    ) -> BoxFuture<'a, Result<Arc<dyn DeviceAgent>, AgentError>> {
        let _ = record;
        todo!(
            "next increment: dial AgentEndpoint, Hello/HelloAck, spawn reader+writer, \
             return AgentSession implementing DeviceAgent"
        )
    }
}

/// One live connection to an agent.
///
/// Opaque on purpose: callers get it as `Arc<dyn DeviceAgent>` and never need to
/// know about the socket, the demux table or the credit accounting.
pub struct AgentSession {
    /// Instance this session serves.
    pub instance: InstanceId,
    /// Device identity, copied from the catalog record for the ADB banner.
    pub profile: DeviceProfileSummary,
    /// Capabilities agreed in the handshake.
    pub negotiated: Vec<device_agent_proto::Capability>,
}

impl DeviceAgent for AgentSession {
    fn instance_id(&self) -> InstanceId {
        self.instance.clone()
    }

    fn profile(&self) -> &DeviceProfileSummary {
        &self.profile
    }

    fn health(&self) -> BoxFuture<'_, Result<AgentHealth, AgentError>> {
        todo!("next increment: Ping/Pong round trip with request_timeout")
    }

    fn exec(&self, request: ExecRequest) -> BoxFuture<'_, Result<ExecSession, AgentError>> {
        let _ = request;
        todo!("next increment: send an Exec request, wait for Opened, build an ExecSession")
    }

    fn stat(&self, path: &AgentPath) -> BoxFuture<'_, Result<Option<FileStat>, AgentError>> {
        let _ = path;
        todo!("next increment: Stat request, then the typed reply")
    }

    fn list(&self, path: &AgentPath) -> BoxFuture<'_, Result<Vec<FileEntry>, AgentError>> {
        let _ = path;
        todo!("next increment: List request, then the typed reply")
    }

    fn recv(&self, request: RecvRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        let _ = request;
        todo!("next increment: OpenRead request, then an AgentPipe over the stream")
    }

    fn send(&self, request: SendRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        let _ = request;
        todo!("next increment: OpenWrite request, then an AgentPipe over the stream")
    }

    fn open_service(
        &self,
        name: &str,
        params: &str,
    ) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        let _ = (name, params);
        todo!("next increment: OpenService request, then an AgentPipe over the stream")
    }

    fn reboot(&self, mode: RebootMode) -> BoxFuture<'_, Result<(), AgentError>> {
        let _ = mode;
        todo!("next increment: Reboot request, then the typed reply")
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), AgentError>> {
        todo!("next increment: Shutdown request; the connection closes afterwards")
    }
}
