//! Daemon facade: bind, accept, drive one session per connection.
//!
//! # Shape
//!
//! [`AdbMultiplexer::bind`] validates the configuration, binds every listener
//! (atomically — all or none) and publishes the effective address of each one.
//! [`AdbMultiplexer::run`] then spawns one accept loop per listener and one task
//! per accepted connection.
//!
//! Each connection task is a thin **driver**: it decodes frames into
//! [`InboundEvent`]s, feeds them to a [`SessionMachine`] and executes the
//! [`Effect`]s that come back (write a frame, call the agent, arm a timer, ask
//! admission). All ADB semantics live in the reducer; this file only does I/O.
//!
//! # Dependency injection
//!
//! Every collaborator is a trait object in [`Dependencies`]. That is what keeps
//! layer 2 free of namespace, lease and exporter details, and what lets the
//! integration test run the real daemon against a fake agent.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::agent::{AgentConnector, DeviceAgent, ExecEvent, StdinOp};
use crate::config::MultiplexerConfig;
use crate::error::{MuxError, TransportError};
use crate::proto::auth::HostKeyVerifier;
use crate::proto::packet::{AdbFrameCodec, DeviceStreamId, FrameCodec, FrameConfig};
use crate::registry::{InstanceHealth, InstanceId, InstanceRecord, InstanceRegistry, Serial};
use crate::session::admission::{AdmissionControl, AdmissionPermit, StreamRequest};
use crate::session::machine::{SessionContext, SessionFactory, SessionMachine};
use crate::session::{AgentCall, AgentOutcome, AgentSide, Effect, InboundEvent};
use crate::telemetry::{metric, CorrelationId, MetricsSink};
use crate::transport::{AccessPolicy, BoundTransport, Listener, TransportBinder};

/// All collaborators of a running daemon.
pub struct Dependencies {
    /// Instance catalog.
    pub registry: Arc<dyn InstanceRegistry>,
    /// Agent connection factory.
    pub agents: Arc<dyn AgentConnector>,
    /// Session reducer factory.
    pub sessions: Arc<dyn SessionFactory>,
    /// Quota gate.
    pub admission: Arc<dyn AdmissionControl>,
    /// Lease/tenancy hook, implemented by the control plane.
    pub access: Arc<dyn AccessPolicy>,
    /// Listener binder (real sockets in production, in-memory in tests).
    pub transport: Arc<dyn TransportBinder>,
    /// Host-key policy for the `AUTH` round-trip.
    pub host_keys: Arc<dyn HostKeyVerifier>,
    /// Metric sink.
    pub metrics: Arc<dyn MetricsSink>,
}

/// Counters shared with [`MultiplexerHandle`].
#[derive(Debug)]
struct HealthState {
    started: Instant,
    listeners: u32,
    transports: AtomicU32,
    streams: AtomicU32,
    instances_ready: AtomicU32,
    instances_unreachable: AtomicU32,
    shutting_down: AtomicBool,
}

impl HealthState {
    fn new(records: &[InstanceRecord], listeners: usize) -> Self {
        let ready = records
            .iter()
            .filter(|record| record.health == InstanceHealth::Ready)
            .count() as u32;
        let unreachable = records
            .iter()
            .filter(|record| record.health == InstanceHealth::Unreachable)
            .count() as u32;

        Self {
            started: Instant::now(),
            listeners: listeners as u32,
            transports: AtomicU32::new(0),
            streams: AtomicU32::new(0),
            instances_ready: AtomicU32::new(ready),
            instances_unreachable: AtomicU32::new(unreachable),
            shutting_down: AtomicBool::new(false),
        }
    }
}

/// The multiplexer daemon.
pub struct AdbMultiplexer {
    config: Arc<MultiplexerConfig>,
    deps: Arc<Dependencies>,
    listeners: Vec<Box<dyn Listener>>,
    bound: Vec<BoundTransport>,
    health: Arc<HealthState>,
    shutdown: watch::Sender<bool>,
}

impl AdbMultiplexer {
    /// Validate the configuration and bind every listener.
    ///
    /// # Errors
    ///
    /// [`MuxError::Config`] when the document violates an invariant,
    /// [`MuxError::Transport`] when a port or socket path cannot be bound. On
    /// failure no listener is left behind: the binder drops what it already
    /// created before returning.
    pub async fn bind(config: MultiplexerConfig, deps: Dependencies) -> Result<Self, MuxError> {
        crate::config::validate(&config)?;

        let records = deps.registry.all();
        let listeners = deps.transport.bind_all(&records, &config.listeners).await?;

        let bound = listeners
            .iter()
            .map(|listener| BoundTransport {
                instance: listener.instance().clone(),
                serial: listener.serial().clone(),
                spec: listener.spec().clone(),
                bound: listener.bound().clone(),
            })
            .collect::<Vec<_>>();

        let health = Arc::new(HealthState::new(&records, bound.len()));
        let (shutdown, _receiver) = watch::channel(false);

        for transport in &bound {
            tracing::info!(
                instance = %transport.instance,
                serial = %transport.serial,
                address = %transport.bound.display(),
                "listening"
            );
        }

        Ok(Self {
            config: Arc::new(config),
            deps: Arc::new(deps),
            listeners,
            bound,
            health,
            shutdown,
        })
    }

    /// Effective listeners, for readiness output and `adb connect` scripts.
    pub fn listen_addrs(&self) -> Vec<BoundTransport> {
        self.bound.clone()
    }

    /// Cloneable control surface (health, shutdown, serial lookup).
    pub fn handle(&self) -> MultiplexerHandle {
        MultiplexerHandle {
            health: Arc::clone(&self.health),
            bound: self.bound.clone(),
            shutdown: self.shutdown.clone(),
        }
    }

    /// Accept loop; returns when shutdown completes.
    ///
    /// # Errors
    ///
    /// [`MuxError::Transport`] only for failures of the accept path itself; a
    /// single bad connection is logged and does not stop the farm.
    pub async fn run(mut self) -> Result<(), MuxError> {
        let mut accept_loops = Vec::with_capacity(self.listeners.len());

        for mut listener in self.listeners.drain(..) {
            let deps = Arc::clone(&self.deps);
            let config = Arc::clone(&self.config);
            let health = Arc::clone(&self.health);
            let mut shutdown = self.shutdown.subscribe();

            accept_loops.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            match accepted {
                                Ok(Some(connection)) => {
                                    let deps = Arc::clone(&deps);
                                    let config = Arc::clone(&config);
                                    let health = Arc::clone(&health);
                                    let connection_shutdown = shutdown.clone();
                                    tokio::spawn(async move {
                                        if let Err(error) = drive(
                                            connection,
                                            deps,
                                            config,
                                            health,
                                            connection_shutdown,
                                        )
                                        .await
                                        {
                                            tracing::debug!(error = %error, "connection closed");
                                        }
                                    });
                                }
                                Ok(None) => break,
                                Err(error) => {
                                    tracing::warn!(error = %error, "accept failed");
                                }
                            }
                        }
                        _ = shutdown.changed() => break,
                    }
                }
            }));
        }

        let mut shutdown = self.shutdown.subscribe();
        let _ = shutdown.changed().await;
        self.health.shutting_down.store(true, Ordering::Relaxed);

        for task in accept_loops {
            let _ = task.await;
        }
        Ok(())
    }
}

/// Cloneable control surface of a running daemon.
#[derive(Clone)]
pub struct MultiplexerHandle {
    health: Arc<HealthState>,
    bound: Vec<BoundTransport>,
    shutdown: watch::Sender<bool>,
}

impl MultiplexerHandle {
    /// Serial served by a bound address, for the `adb connect` mapping.
    pub fn serial_for_addr(&self, addr: &SocketAddr) -> Option<Serial> {
        self.bound
            .iter()
            .find(|transport| matches!(&transport.bound, crate::transport::BoundAddr::Tcp(bound) if bound == addr))
            .map(|transport| transport.serial.clone())
    }

    /// Counters for `/healthz` and the metrics exporter.
    pub fn health(&self) -> MultiplexerHealth {
        MultiplexerHealth {
            ready: !self.health.shutting_down.load(Ordering::Relaxed),
            listeners: self.health.listeners as usize,
            transports: self.health.transports.load(Ordering::Relaxed),
            streams: self.health.streams.load(Ordering::Relaxed),
            instances_ready: self.health.instances_ready.load(Ordering::Relaxed),
            instances_unreachable: self.health.instances_unreachable.load(Ordering::Relaxed),
            uptime: self.health.started.elapsed(),
        }
    }

    /// Drain: refuse new transports, let open streams finish, then close.
    ///
    /// Idempotent, and safe before [`AdbMultiplexer::run`] starts: the caller's
    /// intent — "stop the daemon" — is already satisfied, so that is not an error.
    /// A supervisor may therefore call this without tracking lifecycle state.
    ///
    /// # Errors
    ///
    /// Currently infallible; the `Result` keeps the signature open for a future
    /// shutdown that can fail (for example, when a drain timeout is enforced).
    pub fn shutdown(&self) -> Result<(), MuxError> {
        // No receiver means the accept loop never started or already finished:
        // both are "nothing left to stop".
        let _sent = self.shutdown.send(true);
        Ok(())
    }
}

/// Point-in-time health of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiplexerHealth {
    /// All listeners bound and the accept loop running.
    pub ready: bool,
    /// Bound listeners.
    pub listeners: usize,
    /// Live transports.
    pub transports: u32,
    /// Open streams.
    pub streams: u32,
    /// Instances whose agent answered the last probe.
    pub instances_ready: u32,
    /// Instances that are unreachable.
    pub instances_unreachable: u32,
    /// Time since start.
    pub uptime: Duration,
}

// --- per-connection driver ---------------------------------------------------

/// Agent-side handles of one stream, owned by the driver.
#[derive(Default)]
struct StreamHandle {
    stdin: Option<mpsc::Sender<StdinOp>>,
    outbound: Option<mpsc::Sender<Bytes>>,
}

/// Mutable state of one connection's driver.
struct Driver {
    session: Box<dyn SessionMachine>,
    codec: AdbFrameCodec,
    out: BytesMut,
    streams: HashMap<DeviceStreamId, StreamHandle>,
    permits: HashMap<DeviceStreamId, Box<dyn AdmissionPermit>>,
    events: mpsc::Sender<InboundEvent>,
    agent: Arc<dyn DeviceAgent>,
    admission: Arc<dyn AdmissionControl>,
    metrics: Arc<dyn MetricsSink>,
    health: Arc<HealthState>,
    correlation: CorrelationId,
    instance: InstanceId,
    principal: String,
}

impl Driver {
    /// Execute effects in order. `Ok(false)` means "close the transport".
    async fn apply<W>(&mut self, effects: Vec<Effect>, writer: &mut W) -> Result<bool, MuxError>
    where
        W: AsyncWrite + Unpin,
    {
        for effect in effects {
            match effect {
                Effect::Send(message) => {
                    self.codec.encode(&message, &mut self.out)?;
                    writer.write_all(&self.out).await?;
                    self.out.clear();
                }
                Effect::Admit { device, kind } => {
                    let request = StreamRequest {
                        correlation: self.correlation,
                        instance: self.instance.clone(),
                        kind,
                        principal: self.principal.clone(),
                    };
                    let answer = self.admission.admit(&request).await;
                    let event = match answer {
                        Ok(permit) => {
                            self.permits.insert(device, permit);
                            InboundEvent::Admitted { device }
                        }
                        Err(rejection) => {
                            self.metrics.counter(
                                metric::ADMISSION_REFUSED,
                                &[("reason", rejection_kind(&rejection))],
                                1,
                            );
                            InboundEvent::AdmissionRefused { device, rejection }
                        }
                    };
                    self.send_event(event).await;
                }
                Effect::Agent { device, call } => self.start_agent_call(device, call).await,
                Effect::Pipe { device, chunk } => {
                    if let Some(handle) = self.streams.get_mut(&device) {
                        if let Some(stdin) = handle.stdin.as_mut() {
                            let _ = stdin.send(StdinOp::Data(chunk)).await;
                        } else if let Some(outbound) = handle.outbound.as_mut() {
                            let _ = outbound.send(chunk).await;
                        }
                    }
                }
                Effect::Stdin { device, op } => {
                    if let Some(handle) = self.streams.get_mut(&device) {
                        if let Some(stdin) = handle.stdin.as_mut() {
                            let _ = stdin.send(op).await;
                        }
                    }
                }
                Effect::Eof { device } => {
                    // Dropping the sender is the end-of-file signal for the agent.
                    if let Some(handle) = self.streams.get_mut(&device) {
                        drop(handle.outbound.take());
                    }
                }
                Effect::Cancel { device } => {
                    // Dropping the channels closes the agent-side resources.
                    self.streams.remove(&device);
                }
                Effect::CloseTransport { reason } => {
                    tracing::debug!(?reason, "closing transport");
                    return Ok(false);
                }
                Effect::ArmTimer { kind, after } => {
                    let events = self.events.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(after).await;
                        let _ = events.send(InboundEvent::Timer { kind }).await;
                    });
                }
                Effect::Transition { to } => {
                    tracing::debug!(?to, correlation = %self.correlation, "phase transition");
                }
                Effect::StreamOpened { device, kind } => {
                    self.health.streams.fetch_add(1, Ordering::Relaxed);
                    self.metrics.counter(
                        metric::STREAMS_OPENED,
                        &[("kind", service_label(kind))],
                        1,
                    );
                    self.metrics.gauge(
                        metric::STREAMS_OPEN,
                        &[],
                        i64::from(self.health.streams.load(Ordering::Relaxed)),
                    );
                    tracing::debug!(device = device.0, ?kind, "stream opened");
                }
                Effect::StreamClosed {
                    device,
                    kind,
                    reason,
                } => {
                    if let Some(permit) = self.permits.remove(&device) {
                        permit.release();
                    }
                    self.streams.remove(&device);
                    self.health.streams.fetch_sub(1, Ordering::Relaxed);
                    self.metrics.gauge(
                        metric::STREAMS_OPEN,
                        &[],
                        i64::from(self.health.streams.load(Ordering::Relaxed)),
                    );
                    tracing::debug!(device = device.0, ?kind, ?reason, "stream closed");
                }
            }
        }
        Ok(true)
    }

    async fn send_event(&mut self, event: InboundEvent) {
        let _ = self.events.send(event).await;
    }

    async fn start_agent_call(&mut self, device: DeviceStreamId, call: AgentCall) {
        match call {
            AgentCall::Exec(request) => match self.agent.exec(request).await {
                Ok(exec) => {
                    let stdin = exec.stdin;
                    let mut events = exec.events;
                    let sink = self.events.clone();
                    tokio::spawn(async move {
                        while let Some(event) = events.recv().await {
                            let terminal =
                                matches!(event, ExecEvent::Exit(_) | ExecEvent::Failed(_));
                            let outcome = match event {
                                ExecEvent::Stdout(chunk) => AgentOutcome::Chunk {
                                    side: AgentSide::Stdout,
                                    chunk,
                                },
                                ExecEvent::Stderr(chunk) => AgentOutcome::Chunk {
                                    side: AgentSide::Stderr,
                                    chunk,
                                },
                                ExecEvent::Exit(status) => AgentOutcome::Exit(status),
                                ExecEvent::Failed(error) => AgentOutcome::Failed(error),
                            };
                            if sink
                                .send(InboundEvent::Agent { device, outcome })
                                .await
                                .is_err()
                            {
                                break;
                            }
                            if terminal {
                                break;
                            }
                        }
                    });
                    self.streams.insert(
                        device,
                        StreamHandle {
                            stdin: Some(stdin),
                            outbound: None,
                        },
                    );
                }
                Err(error) => {
                    self.send_event(InboundEvent::Agent {
                        device,
                        outcome: AgentOutcome::Failed(error),
                    })
                    .await;
                }
            },
            AgentCall::OpenService { name, params } => {
                match self.agent.open_service(&name, &params).await {
                    Ok(pipe) => {
                        let mut inbound = pipe.inbound;
                        let sink = self.events.clone();
                        tokio::spawn(async move {
                            while let Some(chunk) = inbound.recv().await {
                                let outcome = match chunk {
                                    Ok(chunk) => AgentOutcome::Chunk {
                                        side: AgentSide::Stdout,
                                        chunk,
                                    },
                                    Err(error) => AgentOutcome::Failed(error),
                                };
                                let terminal = matches!(outcome, AgentOutcome::Failed(_));
                                if sink
                                    .send(InboundEvent::Agent { device, outcome })
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                if terminal {
                                    return;
                                }
                            }
                            let _ = sink
                                .send(InboundEvent::Agent {
                                    device,
                                    outcome: AgentOutcome::PipeClosed,
                                })
                                .await;
                        });
                        self.streams.insert(
                            device,
                            StreamHandle {
                                stdin: None,
                                outbound: Some(pipe.outbound),
                            },
                        );
                    }
                    Err(error) => {
                        self.send_event(InboundEvent::Agent {
                            device,
                            outcome: AgentOutcome::Failed(error),
                        })
                        .await;
                    }
                }
            }
            AgentCall::Reboot(mode) => {
                if let Err(error) = self.agent.reboot(mode).await {
                    self.send_event(InboundEvent::Agent {
                        device,
                        outcome: AgentOutcome::Failed(error),
                    })
                    .await;
                }
            }
            AgentCall::Stat(path) => {
                let outcome = match self.agent.stat(&path).await {
                    Ok(stat) => AgentOutcome::Stat(stat),
                    Err(error) => AgentOutcome::Failed(error),
                };
                self.send_event(InboundEvent::Agent { device, outcome })
                    .await;
            }
            AgentCall::List(path) => {
                let outcome = match self.agent.list(&path).await {
                    Ok(entries) => AgentOutcome::List(entries),
                    Err(error) => AgentOutcome::Failed(error),
                };
                self.send_event(InboundEvent::Agent { device, outcome })
                    .await;
            }
            AgentCall::Recv(request) => match self.agent.recv(request).await {
                Ok(pipe) => {
                    let mut inbound = pipe.inbound;
                    let sink = self.events.clone();
                    tokio::spawn(async move {
                        while let Some(chunk) = inbound.recv().await {
                            let outcome = match chunk {
                                Ok(chunk) => AgentOutcome::Chunk {
                                    side: AgentSide::Stdout,
                                    chunk,
                                },
                                Err(error) => AgentOutcome::Failed(error),
                            };
                            let terminal = matches!(outcome, AgentOutcome::Failed(_));
                            if sink
                                .send(InboundEvent::Agent { device, outcome })
                                .await
                                .is_err()
                            {
                                return;
                            }
                            if terminal {
                                return;
                            }
                        }
                        let _ = sink
                            .send(InboundEvent::Agent {
                                device,
                                outcome: AgentOutcome::RecvEof,
                            })
                            .await;
                    });
                    self.streams.insert(
                        device,
                        StreamHandle {
                            stdin: None,
                            outbound: Some(pipe.outbound),
                        },
                    );
                }
                Err(error) => {
                    self.send_event(InboundEvent::Agent {
                        device,
                        outcome: AgentOutcome::Failed(error),
                    })
                    .await;
                }
            },
            AgentCall::Send(request) => match self.agent.send(request).await {
                Ok(pipe) => {
                    let mut inbound = pipe.inbound;
                    let sink = self.events.clone();
                    tokio::spawn(async move {
                        // The agent commits the file when the outbound half is
                        // closed and then closes the inbound half; anything it
                        // writes before that is a commit detail we do not need.
                        while let Some(chunk) = inbound.recv().await {
                            if let Err(error) = chunk {
                                let _ = sink
                                    .send(InboundEvent::Agent {
                                        device,
                                        outcome: AgentOutcome::Failed(error),
                                    })
                                    .await;
                                return;
                            }
                        }
                        let _ = sink
                            .send(InboundEvent::Agent {
                                device,
                                outcome: AgentOutcome::SendDone,
                            })
                            .await;
                    });
                    self.streams.insert(
                        device,
                        StreamHandle {
                            stdin: None,
                            outbound: Some(pipe.outbound),
                        },
                    );
                }
                Err(error) => {
                    self.send_event(InboundEvent::Agent {
                        device,
                        outcome: AgentOutcome::Failed(error),
                    })
                    .await;
                }
            },
        }
    }
}

/// Run one accepted connection to completion.
async fn drive(
    connection: crate::transport::AcceptedConnection,
    deps: Arc<Dependencies>,
    config: Arc<MultiplexerConfig>,
    health: Arc<HealthState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), MuxError> {
    let Some(record) = deps.registry.by_id(&connection.instance) else {
        return Err(MuxError::Registry(
            crate::error::RegistryError::NotInitialised,
        ));
    };

    deps.access.authorize(&connection.peer, &record)?;

    if record.health == InstanceHealth::Unreachable {
        return Err(MuxError::Admission(
            crate::error::AdmissionRejection::InstanceUnavailable {
                instance: record.instance_id.clone(),
                health: record.health,
            },
        ));
    }

    let agent = deps.agents.connect(&record).await.map_err(|error| {
        deps.registry
            .set_health(&record.instance_id, InstanceHealth::Unreachable);
        MuxError::Agent {
            instance: record.instance_id.clone(),
            source: error,
        }
    })?;

    let correlation = CorrelationId(Uuid::new_v4());
    let context = SessionContext {
        correlation,
        record: record.clone(),
        peer: connection.peer.clone(),
        limits: Arc::new(config.limits.clone()),
        handshake: Arc::new(config.handshake.clone()),
        host_keys: Arc::clone(&deps.host_keys),
        auth: Arc::new(config.auth.clone()),
        path_policy: Arc::new(config.identity.path_policy.clone()),
        admission: Arc::clone(&deps.admission),
    };
    let session = deps.sessions.start(context).await?;

    let stream = connection.stream;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (events, mut receiver) = mpsc::channel::<InboundEvent>(64);

    let principal = match &connection.peer.origin {
        crate::transport::PeerOrigin::Unix { path } => {
            format!("uid:{}:{}", connection.peer.uid, path.display())
        }
        crate::transport::PeerOrigin::LoopbackTcp { addr } => format!("tcp:{addr}"),
    };

    let mut driver = Driver {
        session,
        codec: AdbFrameCodec::new(FrameConfig {
            max_payload: config.handshake.max_frame_bytes,
            protocol_version: config.handshake.protocol_version,
        }),
        out: BytesMut::with_capacity(4096),
        streams: HashMap::new(),
        permits: HashMap::new(),
        events: events.clone(),
        agent,
        admission: Arc::clone(&deps.admission),
        metrics: Arc::clone(&deps.metrics),
        health: Arc::clone(&health),
        correlation,
        instance: record.instance_id.clone(),
        principal,
    };

    health.transports.fetch_add(1, Ordering::Relaxed);
    let mut buffer = BytesMut::with_capacity(8 * 1024);
    let mut shutdown_seen = false;

    let outcome = 'session: loop {
        let mut effects = Vec::new();
        let mut closing = false;

        tokio::select! {
            read = reader.read_buf(&mut buffer) => {
                match read {
                    Ok(0) => {
                        match driver.session.on_event(InboundEvent::PeerEof) {
                            Ok(values) => effects = values,
                            Err(error) => break 'session Err(error),
                        }
                        closing = true;
                    }
                    Ok(_) => {
                        let mut failure = None;
                        loop {
                            match driver.codec.decode(&mut buffer) {
                                Ok(Some(message)) => {
                                    match driver.session.on_event(InboundEvent::Frame(message)) {
                                        Ok(values) => effects.extend(values),
                                        Err(error) => {
                                            failure = Some(error);
                                            break;
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(error) => {
                                    failure = Some(MuxError::Protocol(error));
                                    break;
                                }
                            }
                        }
                        if let Some(error) = failure {
                            break 'session Err(error);
                        }
                    }
                    Err(error) => {
                        break 'session Err(MuxError::Transport(TransportError::Io(error)));
                    }
                }
            }
            Some(event) = receiver.recv() => {
                match driver.session.on_event(event) {
                    Ok(values) => effects = values,
                    Err(error) => break 'session Err(error),
                }
            }
            // Once shutdown has been delivered, do not re-enter the branch: a
            // closed channel would otherwise spin the loop.
            changed = shutdown.changed(), if !shutdown_seen => {
                shutdown_seen = true;
                let _ = changed;
                match driver.session.on_event(InboundEvent::Shutdown) {
                    Ok(values) => effects = values,
                    Err(error) => break 'session Err(error),
                }
            }
        }

        if closing {
            break 'session Ok(());
        }

        match driver.apply(effects, &mut writer).await {
            Ok(true) => {}
            Ok(false) => break 'session Ok(()),
            Err(error) => break 'session Err(error),
        }
    };

    for (_, permit) in driver.permits.drain() {
        permit.release();
    }
    driver.streams.clear();
    drop(events);
    saturating_decrement(&health.transports);

    outcome
}

/// `fetch_sub` that cannot wrap the counter below zero.
fn saturating_decrement(counter: &AtomicU32) {
    let mut current = counter.load(Ordering::Relaxed);
    while current > 0 {
        match counter.compare_exchange_weak(
            current,
            current - 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

fn rejection_kind(rejection: &crate::error::AdmissionRejection) -> &'static str {
    match rejection {
        crate::error::AdmissionRejection::GlobalStreamLimit { .. } => "global-stream-limit",
        crate::error::AdmissionRejection::InstanceStreamLimit { .. } => "instance-stream-limit",
        crate::error::AdmissionRejection::QueueTimeout { .. } => "queue-timeout",
        crate::error::AdmissionRejection::InstanceUnavailable { .. } => "instance-unavailable",
        crate::error::AdmissionRejection::LeaseConflict { .. } => "lease-conflict",
        crate::error::AdmissionRejection::Unauthorized { .. } => "unauthorized",
    }
}

fn service_label(kind: crate::proto::service::ServiceKind) -> &'static str {
    use crate::proto::service::ServiceKind;
    match kind {
        ServiceKind::Shell => "shell",
        ServiceKind::Exec => "exec",
        ServiceKind::Sync => "sync",
        ServiceKind::Reboot => "reboot",
        ServiceKind::Root => "root",
        ServiceKind::Unroot => "unroot",
        ServiceKind::Remount => "remount",
        ServiceKind::TcpIp => "tcpip",
        ServiceKind::Usb => "usb",
        ServiceKind::Abb => "abb",
        ServiceKind::AbbExec => "abb-exec",
        ServiceKind::Log => "log",
        ServiceKind::Opaque => "opaque",
    }
}
