//! Per-transport session state and the protocol vocabulary.
//!
//! # Shape
//!
//! One accepted connection becomes one [`TransportSession`], holding the
//! handshake phase and a table of open streams. The session is driven by a
//! **pure reducer** ([`machine::SessionMachine`]): it consumes
//! [`InboundEvent`]s (frames, agent output, timers) and returns [`Effect`]s
//! (frames to send, agent calls, timers to arm).
//!
//! Nothing here performs I/O. That is what makes the state machine testable
//! without sockets: a test feeds recorded frames and asserts on effects, and the
//! integration tests only have to prove that the driver executes those effects
//! faithfully.
//!
//! # Stream id ownership
//!
//! The peer owns [`HostStreamId`]s, we own [`DeviceStreamId`]s. A slot stores
//! both, so a `WRTE` addressed to a host id can never be forwarded to the wrong
//! agent pipe.

pub mod admission;
pub mod machine;
pub mod reducer;

pub use admission::{AdmissionControl, AdmissionPermit, StreamRequest};
pub use machine::{SessionContext, SessionFactory, SessionMachine, SessionSnapshot};
pub use reducer::{AdbSession, AdbSessionFactory};

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::agent::{
    AgentPath, ExecRequest, ExitStatus, FileEntry, FileStat, RebootMode, RecvRequest, SendRequest,
    StdinOp,
};
use crate::error::{AdmissionRejection, AgentError, ProtocolError};
use crate::proto::packet::{DeviceStreamId, HostStreamId, Message};
use crate::proto::service::{ServiceKind, ServiceRequest};
use crate::registry::{InstanceId, Serial};
use crate::telemetry::CorrelationId;

/// Handshake phase of one transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPhase {
    /// Waiting for the peer's `CNXN`.
    WaitCnxn,
    /// `AUTH` round-trip in progress.
    Authenticating {
        /// Remaining attempts before the transport is closed.
        attempts_left: u8,
    },
    /// Handshake done; `OPEN` is accepted.
    Ready,
    /// Draining: existing streams may finish, new `OPEN`s are refused.
    Draining,
}

/// One open stream.
#[derive(Debug, Clone)]
pub struct StreamSlot {
    /// Id allocated by the peer.
    pub host_id: HostStreamId,
    /// Id allocated by us.
    pub device_id: DeviceStreamId,
    /// Service kind, for metrics and policy.
    pub kind: ServiceKind,
    /// Parsed request, kept for diagnostics.
    pub request: ServiceRequest,
    /// When the stream was opened; drives idle timeouts.
    pub opened_at: Instant,
    /// Bytes received from the peer on this stream.
    pub bytes_in: u64,
    /// Bytes sent to the peer on this stream.
    pub bytes_out: u64,
}

/// State of one transport connection.
#[derive(Debug)]
pub struct TransportSession {
    /// Correlation id, attached to every log line and metric.
    pub correlation: CorrelationId,
    /// Instance served by this transport.
    pub instance: InstanceId,
    /// Its serial.
    pub serial: Serial,
    /// Handshake phase.
    pub phase: TransportPhase,
    /// Negotiated protocol version.
    pub version: u32,
    /// Features advertised by the peer.
    pub peer_features: Vec<String>,
    /// Open streams by device id.
    pub streams: BTreeMap<DeviceStreamId, StreamSlot>,
}

/// Which timer fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerKind {
    /// No `CNXN` within the handshake budget.
    Handshake,
    /// Stream exceeded the idle budget.
    StreamIdle(DeviceStreamId),
    /// Periodic agent health probe is due.
    AgentProbe,
}

/// Why a transport was closed.
#[derive(Debug)]
pub enum CloseReason {
    /// Peer sent `CLSE` on the transport or the socket reached EOF.
    PeerClosed,
    /// `CNXN`/`AUTH` did not finish in time.
    HandshakeTimeout,
    /// Peer violated the wire protocol; the error is logged and counted.
    ProtocolViolation(ProtocolError),
    /// The instance agent died; the instance moves to `Unreachable`.
    AgentLost(InstanceId),
    /// Admission refused the handshake itself (lease, disabled instance).
    AdmissionRefused(AdmissionRejection),
    /// Daemon is draining.
    ServerShutdown,
}

/// Why a single stream was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamCloseReason {
    /// Peer closed it.
    Peer,
    /// Agent reported end of stream.
    AgentEof,
    /// Agent failed for this stream only.
    AgentFailure,
    /// Idle timeout.
    Idle,
    /// Admission refused the `OPEN`.
    AdmissionRefused,
    /// Service is not served under the instance's policy.
    Unsupported,
    /// Transport is going away.
    TransportClosed,
}

/// Typed agent operation requested by the reducer.
#[derive(Debug, Clone)]
pub enum AgentCall {
    /// Start a command.
    Exec(ExecRequest),
    /// Path metadata.
    Stat(AgentPath),
    /// Directory listing.
    List(AgentPath),
    /// Read a file.
    Recv(RecvRequest),
    /// Write a file.
    Send(SendRequest),
    /// Opaque service pipe.
    OpenService {
        /// Service name.
        name: String,
        /// Parameter string after the first `:`.
        params: String,
    },
    /// Reboot.
    Reboot(RebootMode),
}

/// Something the driver must perform. Effects are executed in order.
#[derive(Debug)]
pub enum Effect {
    /// Write one ADB frame.
    Send(Message),
    /// Invoke the agent for `device`.
    Agent {
        /// Stream the call belongs to.
        device: DeviceStreamId,
        /// Operation to perform.
        call: AgentCall,
    },
    /// Bytes towards the agent: exec stdin or the payload of a `sync` `SEND`.
    ///
    /// One variant for both so host-to-guest backpressure and byte accounting
    /// have exactly one implementation point.
    Pipe {
        /// Stream the bytes belong to.
        device: DeviceStreamId,
        /// Payload chunk.
        chunk: Bytes,
    },
    /// Control operation on an exec session (EOF, window size); carries no data.
    Stdin {
        /// Stream the input belongs to.
        device: DeviceStreamId,
        /// Control operation.
        op: StdinOp,
    },
    /// Close the agent-side write half, keeping the read half open.
    ///
    /// Used by `sync:` `SEND`: dropping the outbound half is what tells the
    /// agent "the file is complete, commit it", and the read half then carries
    /// the commit result.
    Eof {
        /// Stream whose outbound half ends.
        device: DeviceStreamId,
    },
    /// Drop the agent-side resources of a stream.
    Cancel {
        /// Stream to cancel.
        device: DeviceStreamId,
    },
    /// Close the transport with a reason.
    CloseTransport {
        /// Why.
        reason: CloseReason,
    },
    /// Arm (or re-arm) a timer.
    ArmTimer {
        /// Which timer.
        kind: TimerKind,
        /// Delay from now.
        after: Duration,
    },
    /// Phase transition; the driver emits the metric and the log event.
    Transition {
        /// New phase.
        to: TransportPhase,
    },
    /// Ask the driver for a quota permit before the stream is answered.
    ///
    /// The reducer cannot await, so admission is a two-step handshake with the
    /// driver: this effect, then [`InboundEvent::Admitted`] or
    /// [`InboundEvent::AdmissionRefused`]. Until the answer arrives the stream
    /// exists in a pending state and any write on it is a protocol violation,
    /// because a conforming peer writes only after `OKAY`.
    Admit {
        /// Stream awaiting a permit.
        device: DeviceStreamId,
        /// Service kind, for policy and metrics.
        kind: ServiceKind,
    },
    /// Stream is now open; used for quota accounting and metrics.
    StreamOpened {
        /// Device id of the new stream.
        device: DeviceStreamId,
        /// Service kind.
        kind: ServiceKind,
    },
    /// Stream closed; releases the admission permit.
    StreamClosed {
        /// Device id.
        device: DeviceStreamId,
        /// Service kind.
        kind: ServiceKind,
        /// Why it closed.
        reason: StreamCloseReason,
    },
}

/// Which agent channel produced a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentSide {
    /// stdout
    Stdout,
    /// stderr
    Stderr,
}

/// Outcome of one agent operation, addressed at its stream.
///
/// One enum instead of a variant per service: the reducer only has to turn an
/// outcome into bytes for the peer, and every service needs the same terminal
/// cases (success, EOF, failure).
#[derive(Debug)]
pub enum AgentOutcome {
    /// stdout/stderr chunk of an exec.
    Chunk {
        /// Which channel.
        side: AgentSide,
        /// Payload.
        chunk: Bytes,
    },
    /// Exec finished.
    Exit(ExitStatus),
    /// `stat` reply; `None` means the path does not exist.
    Stat(Option<FileStat>),
    /// `list` reply, complete.
    List(Vec<FileEntry>),
    /// `recv` reached end of file.
    RecvEof,
    /// `send` completed and the file was committed.
    SendDone,
    /// Opaque pipe reached EOF.
    PipeClosed,
    /// The operation failed; the transport survives, only this stream closes.
    Failed(AgentError),
}

/// Everything the reducer reacts to.
#[derive(Debug)]
pub enum InboundEvent {
    /// One decoded ADB frame.
    Frame(Message),
    /// The agent produced an outcome for one stream.
    Agent {
        /// Stream the outcome belongs to.
        device: DeviceStreamId,
        /// What happened.
        outcome: AgentOutcome,
    },
    /// The driver obtained a permit for a pending stream.
    Admitted {
        /// Stream that may now be answered with `OKAY`.
        device: DeviceStreamId,
    },
    /// The driver could not obtain a permit; the peer gets `CLSE`.
    AdmissionRefused {
        /// Refused stream.
        device: DeviceStreamId,
        /// Why, for the metric and the log line.
        rejection: AdmissionRejection,
    },
    /// A timer fired.
    Timer {
        /// Which timer.
        kind: TimerKind,
    },
    /// Socket reached EOF.
    PeerEof,
    /// Daemon is draining; finish graceful work and close.
    Shutdown,
}
