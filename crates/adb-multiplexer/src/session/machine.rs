//! The pure session reducer and its construction contract.
//!
//! The reducer is the only place where ADB semantics live: what a `WRTE` means
//! in `WaitCnxn`, when a stream may be closed twice, how `shell_v2` `EXIT` maps
//! to `CLSE`. It is pure, so every one of those rules is a unit test rather than
//! a flaky integration test.

use std::sync::Arc;
use std::time::Duration;

use crate::agent::PathPolicy;
use crate::config::{AuthConfig, HandshakeConfig, LimitsConfig};
use crate::error::MuxError;
use crate::proto::auth::HostKeyVerifier;
use crate::registry::{InstanceRecord, Serial};
use crate::telemetry::CorrelationId;
use crate::transport::PeerInfo;
use crate::BoxFuture;

use super::admission::AdmissionControl;
use super::{Effect, InboundEvent, TransportPhase};

/// Everything a session needs for its whole life.
///
/// Deliberately holds **no** [`crate::agent::DeviceAgent`]: the reducer never
/// calls the agent, it emits [`super::Effect::Agent`] and the driver performs the
/// call. Keeping the handle out of here is what lets the whole state machine be
/// unit-tested with synthetic events instead of a fake agent.
pub struct SessionContext {
    /// Correlation id for this transport.
    pub correlation: CorrelationId,
    /// The instance being served.
    pub record: InstanceRecord,
    /// Who connected.
    pub peer: PeerInfo,
    /// Quotas and timeouts.
    pub limits: Arc<LimitsConfig>,
    /// Handshake knobs.
    pub handshake: Arc<HandshakeConfig>,
    /// Host-key policy for the `AUTH` round-trip.
    pub host_keys: Arc<dyn HostKeyVerifier>,
    /// Auth knobs (attempt budget), kept next to the verifier.
    pub auth: Arc<AuthConfig>,
    /// Guest path policy; the reducer builds every [`crate::agent::AgentPath`]
    /// through it, so no path reaches the agent unvalidated.
    pub path_policy: Arc<PathPolicy>,
    /// Quota gate for `OPEN`.
    pub admission: Arc<dyn AdmissionControl>,
}

/// Immutable view of a session for health endpoints and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    /// Correlation id.
    pub correlation: CorrelationId,
    /// Serial being served.
    pub serial: Serial,
    /// Handshake phase.
    pub phase: TransportPhase,
    /// Negotiated version.
    pub version: u32,
    /// Number of open streams.
    pub open_streams: u32,
    /// Bytes received from the peer.
    pub bytes_in: u64,
    /// Bytes sent to the peer.
    pub bytes_out: u64,
    /// Time since the last activity.
    pub idle_for: Duration,
}

/// One transport's protocol state machine.
///
/// Contract:
///
/// * `Ok(effects)` — the session survives; the driver performs the effects in
///   order.
/// * `Err(_)` — the transport is dead; the driver closes the socket and releases
///   every admission permit. Errors are only for conditions the peer cannot
///   observe through the protocol (I/O, agent loss).
/// * Never panics: every malformed input has a representable outcome, either an
///   [`Effect::CloseTransport`] or an [`crate::error::ProtocolError`].
pub trait SessionMachine: Send {
    /// Advance the state machine.
    ///
    /// # Errors
    ///
    /// [`MuxError::Agent`] when the agent is gone in a way that must tear the
    /// transport down, [`MuxError::ShuttingDown`] after [`InboundEvent::Shutdown`]
    /// completed the drain.
    fn on_event(&mut self, event: InboundEvent) -> Result<Vec<Effect>, MuxError>;

    /// Effects to perform before the first inbound event.
    ///
    /// Called exactly once by the driver right after construction. It exists
    /// because arming the handshake timer is state-machine behaviour, not driver
    /// policy, while the constructor must stay infallible for the caller.
    fn on_start(&mut self) -> Vec<Effect>;

    /// Current state, for logs and metrics.
    fn snapshot(&self) -> SessionSnapshot;
}

/// Creates a [`SessionMachine`] per accepted connection.
///
/// A trait rather than a constructor call so that integration tests can inject
/// scripted sessions and so the facade never names the concrete reducer.
pub trait SessionFactory: Send + Sync {
    /// Build a fresh machine for one transport.
    ///
    /// # Errors
    ///
    /// [`MuxError::Admission`] when the instance is not accepting sessions
    /// (disabled, unreachable, lease conflict).
    fn start<'a>(
        &'a self,
        context: SessionContext,
    ) -> BoxFuture<'a, Result<Box<dyn SessionMachine>, MuxError>>;
}
