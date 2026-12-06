//! Error taxonomy of the multiplexer.
//!
//! Every variant maps to exactly one externally observable outcome. The mapping
//! is part of the contract and is exercised at step 4:
//!
//! | error class                    | ADB-visible outcome                                 |
//! |--------------------------------|-----------------------------------------------------|
//! | `ProtocolError` during `OPEN`  | `CLSE` for that stream; transport stays up           |
//! | `ProtocolError` elsewhere      | transport closed, reason logged with correlation id  |
//! | `AgentError` on `OPEN`         | `CLSE` (adb reports "closed")                        |
//! | `AgentError` mid-`shell`       | v2: `EXIT`; legacy: `CLSE`                           |
//! | `AdmissionRejection`           | `CLSE` + refusal metric, never a silent timeout      |
//! | `HandshakeError`               | transport closed before any stream exists            |
//!
//! `unwrap()`/`expect()`/`panic!()` are denied by the workspace lints, so each
//! fallible step has a representable error here.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

use crate::proto::service::ServiceParseError;
use crate::registry::{InstanceHealth, InstanceId};

/// Failure of one device-agent RPC, or of the boundary in front of it.
///
/// `Clone` on purpose: a single failure has to be reported on several paths at
/// once (stream teardown, instance health, metric label), so it is copied rather
/// than reconstructed. The variants carry text instead of `io::Error` for the
/// same reason.
#[derive(Debug, Clone, Error)]
pub enum AgentError {
    /// The agent socket is gone.
    #[error("agent for instance {instance} is not connected")]
    Disconnected {
        /// Instance whose agent vanished.
        instance: InstanceId,
    },
    /// The RPC exceeded its budget.
    #[error("agent request {op} timed out after {timeout:?}")]
    Timeout {
        /// Operation name, for logs and metric labels.
        op: &'static str,
        /// Configured budget.
        timeout: Duration,
    },
    /// The path policy refused the path before it reached the agent.
    #[error("path {path:?} denied: {reason}")]
    PathDenied {
        /// Rejected path, as it arrived on the wire.
        path: String,
        /// Why the policy refused it.
        reason: &'static str,
    },
    /// The agent refused to serve a named service.
    #[error("service {service:?} refused: {reason}")]
    ServiceRefused {
        /// Service name.
        service: String,
        /// Agent-side explanation.
        reason: String,
    },
    /// The command ran and failed on its own terms.
    #[error("exec failed with exit code {code}: {stderr}")]
    ExecFailed {
        /// Exit code reported by the guest shell.
        code: u32,
        /// Captured stderr, truncated by the agent.
        stderr: String,
    },
    /// The peer of the agent socket did not match the expectation.
    #[error("agent peer credentials rejected for {path}: expected {expected}, got {actual}")]
    PeerRejected {
        /// Socket path.
        path: PathBuf,
        /// Expectation from configuration.
        expected: String,
        /// What the kernel reported.
        actual: String,
    },
    /// Wire-format violation on the agent channel.
    #[error("agent protocol error: {0}")]
    Protocol(String),
    /// I/O failure on the agent channel.
    #[error("agent i/o error: {0}")]
    Io(String),
}

/// Top-level error of the crate: what a driver, a supervisor or `main` sees.
#[derive(Debug, Error)]
pub enum MuxError {
    /// Configuration failed to load or violates a documented invariant.
    #[error("configuration is invalid: {0}")]
    Config(#[from] ConfigError),
    /// The instance catalog could not be built or queried consistently.
    #[error("instance registry failure: {0}")]
    Registry(#[from] RegistryError),
    /// Binding, accepting or dialling failed.
    #[error("transport failure: {0}")]
    Transport(#[from] TransportError),
    /// The ADB handshake did not complete (CNXN/AUTH/version negotiation).
    #[error("ADB handshake failed: {0}")]
    Handshake(#[from] HandshakeError),
    /// The peer violated the ADB wire protocol.
    #[error("ADB protocol violation: {0}")]
    Protocol(#[from] ProtocolError),
    /// A quota, lease or authorisation check refused the stream.
    #[error("admission rejected: {0}")]
    Admission(#[from] AdmissionRejection),
    /// The container-local agent failed in a way the caller must see.
    #[error("instance {instance} agent failure: {source}")]
    Agent {
        /// Instance whose agent failed.
        instance: InstanceId,
        /// Underlying agent error.
        #[source]
        source: AgentError,
    },
    /// Observability could not be set up (usually a double init).
    #[error("telemetry setup failed: {0}")]
    Telemetry(String),
    /// I/O failure on an accepted connection.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// The requested capability does not exist on this operating system.
    ///
    /// Returned by Windows builds for Linux-only features (unix sockets, peer
    /// credentials) so the crate compiles and the API stays honest everywhere,
    /// instead of silently pretending the feature exists.
    #[error("{what} is not available on this platform")]
    UnsupportedOs {
        /// Feature that was requested.
        what: &'static str,
    },
    /// The daemon is draining; new transports are refused.
    #[error("multiplexer is shutting down")]
    ShuttingDown,
}

/// Configuration error.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The YAML document could not be read.
    #[error("cannot read config {path}: {source}")]
    Read {
        /// Config path as given by the operator.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The YAML document is malformed or contains unknown keys.
    #[error("cannot parse config {path}: {source}")]
    Yaml {
        /// Config path as given by the operator.
        path: PathBuf,
        /// Underlying serde_yaml error (line/column included).
        #[source]
        source: serde_yaml::Error,
    },
    /// An environment override could not be applied.
    #[error("bad environment override {variable}: {detail}")]
    Env {
        /// Variable name, e.g. `ADBMUX__LIMITS__GLOBAL_STREAMS`.
        variable: String,
        /// Why the value was rejected.
        detail: String,
    },
    /// A documented invariant is violated; the message names the field path.
    #[error("config invariant violated at {field}: {detail}")]
    Invariant {
        /// Dotted path inside the config document.
        field: String,
        /// Human-readable explanation, safe to print at startup.
        detail: String,
    },
}

/// Registry error.
#[derive(Debug, Error)]
pub enum RegistryError {
    /// Two instances claim the same serial.
    #[error("duplicate serial {serial}")]
    DuplicateSerial {
        /// The colliding serial.
        serial: String,
    },
    /// Two instances claim the same instance id.
    #[error("duplicate instance id {instance}")]
    DuplicateInstanceId {
        /// The colliding id.
        instance: String,
    },
    /// A serial does not match the allowed charset/length.
    #[error("invalid serial {value:?}: {detail}")]
    InvalidSerial {
        /// Rejected value.
        value: String,
        /// Why it was rejected.
        detail: &'static str,
    },
    /// An instance id does not match the allowed charset/length.
    #[error("invalid instance id {value:?}: {detail}")]
    InvalidInstanceId {
        /// Rejected value.
        value: String,
        /// Why it was rejected.
        detail: &'static str,
    },
    /// An instance is disabled but was requested for a session.
    #[error("instance {instance} is disabled")]
    Disabled {
        /// Requested instance.
        instance: InstanceId,
    },
    /// The catalog is not loaded yet (startup ordering bug).
    #[error("instance registry is not initialised")]
    NotInitialised,
}

/// Transport error.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Listening socket could not be created.
    #[error("cannot bind {addr}: {source}")]
    Bind {
        /// Address or socket path that was attempted.
        addr: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// `accept()` failed.
    #[error("accept failed: {0}")]
    Accept(#[source] io::Error),
    /// The configured port range is exhausted.
    #[error("no free port left in range {start}..={end}")]
    PortRangeExhausted {
        /// Inclusive lower bound.
        start: u16,
        /// Inclusive upper bound.
        end: u16,
    },
    /// The instance has no reachable agent endpoint.
    #[error("instance {0} has no reachable agent endpoint")]
    InstanceUnreachable(InstanceId),
    /// Peer credentials are unavailable for a socket family that requires them.
    #[error("peer credentials unavailable: {0}")]
    PeerCredentialsUnavailable(&'static str),
    /// I/O error on an established connection.
    #[error("transport i/o error: {0}")]
    Io(#[from] io::Error),
}

/// Handshake error (CNXN / AUTH / version negotiation).
#[derive(Debug, Error)]
pub enum HandshakeError {
    /// The peer did not send CNXN within the configured budget.
    #[error("handshake did not complete within {0:?}")]
    Timeout(Duration),
    /// The host key is not authorised and the transport is closed.
    #[error("host key {fingerprint} rejected by auth mode {mode}")]
    AuthRejected {
        /// Auth mode that rejected the key.
        mode: &'static str,
        /// `sha256:…` fingerprint of the offered key.
        fingerprint: String,
    },
    /// The peer sent more AUTH packets than allowed.
    #[error("host exhausted {attempts} auth attempts")]
    AuthAttemptsExhausted {
        /// Configured maximum.
        attempts: u8,
    },
    /// The peer offered a protocol version the mux cannot serve.
    #[error("protocol version 0x{offered:08x} below minimum 0x{minimum:08x}")]
    VersionUnsupported {
        /// Version offered in CNXN.
        offered: u32,
        /// Minimum supported version.
        minimum: u32,
    },
    /// A_STLS was requested but TLS is not configured.
    #[error("host requested TLS (A_STLS) but tls is not configured")]
    TlsNotConfigured,
    /// The CNXN banner exceeds the configured frame limit.
    #[error("CNXN banner is {actual} bytes, limit is {limit}")]
    BannerTooLarge {
        /// Actual banner length.
        actual: usize,
        /// Configured limit.
        limit: usize,
    },
}

/// ADB wire protocol violation.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// A header arrived partial past the deadline.
    #[error("truncated frame: need {expected} bytes, have {actual}")]
    Truncated {
        /// Bytes required to make progress.
        expected: usize,
        /// Bytes actually present.
        actual: usize,
    },
    /// `magic` is not `command ^ 0xffff_ffff`.
    #[error("bad magic 0x{magic:08x} for command 0x{command:08x}")]
    BadMagic {
        /// Raw command word.
        command: u32,
        /// Raw magic word.
        magic: u32,
    },
    /// Unknown command word.
    #[error("unknown command 0x{0:08x}")]
    UnknownCommand(u32),
    /// Unknown `shell_v2` opcode.
    #[error("unknown shell_v2 opcode {0}")]
    UnknownShellOpcode(u8),
    /// Declared payload exceeds the configured maximum.
    #[error("payload {len} bytes exceeds limit {limit}")]
    PayloadTooLarge {
        /// Declared length.
        len: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// Payload checksum mismatch (only checked when the version has checksums).
    #[error("checksum mismatch: header 0x{declared:08x}, computed 0x{computed:08x}")]
    ChecksumMismatch {
        /// Checksum from the header.
        declared: u32,
        /// Checksum computed over the payload.
        computed: u32,
    },
    /// Frame kind is invalid in the current phase.
    #[error("unexpected {got} while transport is {state}")]
    UnexpectedFrame {
        /// Inbound frame kind.
        got: &'static str,
        /// Current handshake phase.
        state: &'static str,
    },
    /// A stream frame arrived before CNXN.
    #[error("stream frame arrived before the CNXN handshake")]
    NotConnected,
    /// A frame arrived after the transport began closing.
    #[error("frame arrived after the transport was closed")]
    TransportClosed,
    /// Stream id is not in the table.
    #[error("stream {0} is not open")]
    UnknownStream(u32),
    /// Stream id collides with an existing entry.
    #[error("stream id {0} is already in use")]
    DuplicateStream(u32),
    /// The device-local id space is exhausted.
    #[error("no free stream id ({0} streams open)")]
    StreamIdExhausted(usize),
    /// Service string could not be parsed.
    #[error(transparent)]
    ServiceParse(#[from] ServiceParseError),
    /// A well-formed service that this multiplexer refuses to serve.
    #[error("service {0:?} is not served by this multiplexer")]
    UnsupportedService(String),
}

/// Admission rejection: quota, lease or authorisation.
#[derive(Debug, Error)]
pub enum AdmissionRejection {
    /// Host-wide stream budget is exhausted.
    #[error("global stream limit reached ({limit})")]
    GlobalStreamLimit {
        /// Configured maximum.
        limit: u32,
    },
    /// Per-instance stream budget is exhausted.
    #[error("instance {instance} stream limit reached ({limit})")]
    InstanceStreamLimit {
        /// Instance that is saturated.
        instance: InstanceId,
        /// Configured maximum.
        limit: u32,
    },
    /// The admission queue timed out.
    #[error("admission timed out after {waited:?}")]
    QueueTimeout {
        /// How long the request waited.
        waited: Duration,
    },
    /// The instance is not serving new sessions.
    #[error("instance {instance} is {health:?}; new sessions are refused")]
    InstanceUnavailable {
        /// Instance that is not ready.
        instance: InstanceId,
        /// Its current health.
        health: InstanceHealth,
    },
    /// The lease manager says another agent holds the instance.
    #[error("instance {instance} is held by lease {holder}")]
    LeaseConflict {
        /// Contended instance.
        instance: InstanceId,
        /// Opaque lease id, supplied by the control plane.
        holder: String,
    },
    /// The caller is not authorised for this instance.
    #[error("principal {principal} is not authorised for instance {instance}")]
    Unauthorized {
        /// Caller identity (uid, token id, tenant).
        principal: String,
        /// Requested instance.
        instance: InstanceId,
    },
}
