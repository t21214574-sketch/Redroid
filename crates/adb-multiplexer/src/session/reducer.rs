//! Concrete session reducer: the ADB handshake and the per-stream state machine.
//!
//! # Stream id direction
//!
//! This is the rule every adb-compatible implementation gets wrong once, so it is
//! stated once and asserted by the tests:
//!
//! * on the wire, `arg0` is the **sender's** stream id and `arg1` is the peer's;
//! * therefore, when we *receive* a frame, `arg0` is the host's id and `arg1` is
//!   ours (`OPEN` is the exception — the peer sets `arg1 = 0`);
//! * when we *send* `OKAY`/`WRTE`/`CLSE`, `arg0` is our device id and `arg1` is
//!   the host id.
//!
//! # Why everything is an effect
//!
//! The reducer performs no I/O: it never touches the socket, the agent or the
//! clock. Time arrives as [`InboundEvent::Timer`], agent answers as
//! [`InboundEvent::Agent`], quota answers as [`InboundEvent::Admitted`]. That is
//! what makes the whole state machine testable synchronously in this file.
//!
//! # Not implemented yet
//!
//! `sync:` is refused with `CLSE` (see [`SERVICE_NOT_SERVED_YET`]); the file
//! transfer state machine and its codec are the next increment. `root:`,
//! `unroot:`, `remount:`, `tcpip:` and `usb:` are refused the same way because the
//! agent RPC deliberately exposes no such capability.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use uuid::Uuid;

use crate::agent::{
    AgentPath, ExecRequest, ExitStatus, FileStat, RebootMode, RecvRequest, SendRequest, StdinOp,
    TtyRequest, WindowSize,
};
use crate::error::{HandshakeError, MuxError, ProtocolError};
use crate::proto::auth::{AuthDecision, AuthKind};
use crate::proto::packet::{
    device_banner, Command, DeviceStreamId, HostStreamId, Message, ADB_VERSION_MIN,
};
use crate::proto::service::{
    parse_service, RebootRequest, ServiceKind, ServiceRequest, ShellProtocol,
};
use crate::proto::shell::{ShellV2Codec, ShellV2Framer, ShellV2Op};
use crate::proto::sync::{
    FileStatWire, SyncCodec, SyncFramer, SyncReply, SyncRequest, SYNC_DATA_MAX,
};
use crate::session::machine::{SessionContext, SessionFactory, SessionMachine, SessionSnapshot};
use crate::session::{
    AgentCall, AgentOutcome, CloseReason, Effect, InboundEvent, StreamCloseReason, TimerKind,
    TransportPhase,
};
use crate::BoxFuture;

/// One live stream.
struct StreamState {
    host_id: HostStreamId,
    kind: ServiceKind,
    request: ServiceRequest,
    /// Waiting for the driver's admission answer; writes on it are a protocol
    /// violation because a conforming peer writes only after `OKAY`.
    pending: bool,
    last_activity: Instant,
    shell: Option<ShellState>,
    sync: Option<SyncState>,
}

/// Shell-specific buffering: `shell_v2` carries its own framing inside `WRTE`.
struct ShellState {
    v2: bool,
    inbound: BytesMut,
}

/// `sync:`-specific buffering and the request currently being served.
///
/// adb is strictly request/response here: the host sends one request and waits,
/// so a single `operation` field is enough — there is no pipelining to model.
/// The codec itself is stateless, so it is created per call, not stored.
struct SyncState {
    inbound: BytesMut,
    operation: Option<SyncOperation>,
}

#[derive(Clone, Copy)]
struct SyncOperation {
    v2: bool,
    kind: SyncKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncKind {
    Stat,
    List,
    Recv,
    Send,
}

/// The reducer itself.
pub struct AdbSession {
    ctx: Arc<SessionContext>,
    phase: TransportPhase,
    version: u32,
    peer_features: Vec<String>,
    challenge: [u8; 20],
    streams: BTreeMap<DeviceStreamId, StreamState>,
    next_device_id: u32,
    banner: Bytes,
    max_frame: usize,
    draining: bool,
    bytes_in: u64,
    bytes_out: u64,
    last_activity: Instant,
}

impl AdbSession {
    /// Build a session in the pre-handshake phase.
    ///
    /// # Errors
    ///
    /// [`MuxError::Protocol`] when the device profile does not fit into one frame
    /// — an operator error, refused before any peer is involved.
    pub fn new(ctx: Arc<SessionContext>) -> Result<Self, MuxError> {
        let max_frame = ctx.handshake.max_frame_bytes;
        let banner = device_banner(
            &ctx.record.profile,
            &ctx.handshake.extra_features,
            max_frame,
        )?;

        Ok(Self {
            phase: TransportPhase::WaitCnxn,
            version: ctx.handshake.protocol_version,
            peer_features: Vec::new(),
            challenge: new_challenge(),
            streams: BTreeMap::new(),
            next_device_id: 1,
            banner,
            max_frame,
            draining: false,
            bytes_in: 0,
            bytes_out: 0,
            last_activity: Instant::now(),
            ctx,
        })
    }

    /// Effects that start the connection: arm the handshake timer.
    fn opening_effects(&self) -> Vec<Effect> {
        vec![Effect::ArmTimer {
            kind: TimerKind::Handshake,
            after: self.ctx.handshake.timeout,
        }]
    }

    fn host_frame(
        command: Command,
        device: DeviceStreamId,
        host_id: HostStreamId,
        payload: Bytes,
    ) -> Message {
        Message {
            command,
            arg0: device.0,
            arg1: host_id.0,
            payload,
        }
    }

    fn okay(device: DeviceStreamId, host_id: HostStreamId) -> Effect {
        Effect::Send(Self::host_frame(
            Command::Okay,
            device,
            host_id,
            Bytes::new(),
        ))
    }

    fn close_stream_frame(device: DeviceStreamId, host_id: HostStreamId) -> Effect {
        Effect::Send(Self::host_frame(
            Command::Clse,
            device,
            host_id,
            Bytes::new(),
        ))
    }

    /// Allocate a device id that is not currently in use.
    fn allocate(&mut self) -> Result<DeviceStreamId, MuxError> {
        let start = self.next_device_id;
        loop {
            let candidate = DeviceStreamId(self.next_device_id);
            self.next_device_id = self.next_device_id.wrapping_add(1);
            if !self.streams.contains_key(&candidate) {
                return Ok(candidate);
            }
            if self.next_device_id == start {
                return Err(MuxError::Protocol(ProtocolError::StreamIdExhausted(
                    self.streams.len(),
                )));
            }
        }
    }

    /// Refuse an `OPEN` without creating a stream.
    fn refuse_open(&mut self, host_id: u32, effects: &mut Vec<Effect>) -> Result<(), MuxError> {
        let device = self.allocate()?;
        effects.push(Self::close_stream_frame(device, HostStreamId(host_id)));
        Ok(())
    }

    // --- handshake ---------------------------------------------------------

    fn on_handshake_frame(
        &mut self,
        message: Message,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        match message.command {
            Command::Cnxn => {
                let version = message.arg0;
                if version < ADB_VERSION_MIN {
                    return Err(MuxError::Handshake(HandshakeError::VersionUnsupported {
                        offered: version,
                        minimum: ADB_VERSION_MIN,
                    }));
                }
                self.version = self.version.min(version);
                self.peer_features = parse_features(&message.payload);
                self.send_challenge(effects);
                Ok(())
            }
            Command::Stls => Err(MuxError::Handshake(HandshakeError::TlsNotConfigured)),
            other => Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                got: command_name(other),
                state: "waiting for CNXN",
            })),
        }
    }

    fn send_challenge(&mut self, effects: &mut Vec<Effect>) {
        self.challenge = new_challenge();
        let attempts = self.ctx.auth.max_attempts;
        self.phase = TransportPhase::Authenticating {
            attempts_left: attempts,
        };
        effects.push(Effect::Send(Message {
            command: Command::Auth,
            arg0: AuthKind::Token as u32,
            arg1: 0,
            payload: Bytes::copy_from_slice(&self.challenge),
        }));
        effects.push(Effect::Transition { to: self.phase });
    }

    fn on_auth_frame(
        &mut self,
        message: Message,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        if message.command != Command::Auth {
            return Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                got: command_name(message.command),
                state: "authenticating",
            }));
        }

        let decision = match AuthKind::from_wire(message.arg0) {
            Some(AuthKind::RsaPublicKey) => self.ctx.host_keys.verify_public_key(&message.payload),
            Some(AuthKind::Signature) => self
                .ctx
                .host_keys
                .verify_signature(&self.challenge, &message.payload),
            Some(AuthKind::Token) | None => {
                return Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                    got: "AUTH(temporary)",
                    state: "authenticating",
                }))
            }
        };

        match decision {
            AuthDecision::Accept => {
                self.phase = TransportPhase::Ready;
                effects.push(Effect::Send(Message {
                    command: Command::Cnxn,
                    arg0: self.version,
                    arg1: self.max_frame as u32,
                    payload: self.banner.clone(),
                }));
                effects.push(Effect::Transition {
                    to: TransportPhase::Ready,
                });
                Ok(())
            }
            AuthDecision::Reject { .. } => {
                let TransportPhase::Authenticating { attempts_left } = self.phase else {
                    return Err(MuxError::ShuttingDown);
                };
                if attempts_left <= 1 {
                    return Err(MuxError::Handshake(HandshakeError::AuthAttemptsExhausted {
                        attempts: self.ctx.auth.max_attempts,
                    }));
                }
                self.phase = TransportPhase::Authenticating {
                    attempts_left: attempts_left - 1,
                };
                self.challenge = new_challenge();
                effects.push(Effect::Send(Message {
                    command: Command::Auth,
                    arg0: AuthKind::Token as u32,
                    arg1: 0,
                    payload: Bytes::copy_from_slice(&self.challenge),
                }));
                Ok(())
            }
        }
    }

    // --- established transport --------------------------------------------

    fn on_stream_frame(
        &mut self,
        message: Message,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        match message.command {
            Command::Open => self.on_open(message.arg0, message.arg1, message.payload, effects),
            Command::Wrte => self.on_wrte(message.arg0, message.arg1, message.payload, effects),
            Command::Clse => self.on_clse(message.arg0, message.arg1, effects),
            other => Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                got: command_name(other),
                state: "established",
            })),
        }
    }

    fn on_open(
        &mut self,
        host_id: u32,
        arg1: u32,
        payload: Bytes,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        if arg1 != 0 {
            return Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                got: "OPEN with a non-zero peer id",
                state: "established",
            }));
        }

        if self.draining {
            return self.refuse_open(host_id, effects);
        }

        let limit = self.ctx.limits.per_transport_streams as usize;
        if self.streams.len() >= limit {
            return self.refuse_open(host_id, effects);
        }

        let Ok(parsed) = parse_service(&payload, self.max_frame) else {
            return self.refuse_open(host_id, effects);
        };

        if !is_served(&parsed.request) {
            return self.refuse_open(host_id, effects);
        }

        let device = self.allocate()?;
        let now = Instant::now();
        let shell = match &parsed.request {
            ServiceRequest::Shell(shell) => Some(ShellState {
                v2: shell.protocol == ShellProtocol::V2,
                inbound: BytesMut::new(),
            }),
            ServiceRequest::Exec { .. } => Some(ShellState {
                v2: false,
                inbound: BytesMut::new(),
            }),
            _ => None,
        };
        let sync = matches!(parsed.request, ServiceRequest::Sync).then(|| SyncState {
            inbound: BytesMut::new(),
            operation: None,
        });

        self.streams.insert(
            device,
            StreamState {
                host_id: HostStreamId(host_id),
                kind: parsed.kind,
                request: parsed.request,
                pending: true,
                last_activity: now,
                shell,
                sync,
            },
        );

        effects.push(Effect::Admit {
            device,
            kind: parsed.kind,
        });
        Ok(())
    }

    fn on_admitted(
        &mut self,
        device: DeviceStreamId,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        let Some(state) = self.streams.get_mut(&device) else {
            // The driver answered for a stream the peer already closed.
            return Ok(());
        };
        if !state.pending {
            return Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                got: "duplicate admission answer",
                state: "established",
            }));
        }

        state.pending = false;
        let host_id = state.host_id;
        let kind = state.kind;
        let call = agent_call(&state.request);

        effects.push(Self::okay(device, host_id));
        if let Some(call) = call {
            effects.push(Effect::Agent { device, call });
        }
        effects.push(Effect::StreamOpened { device, kind });

        if let Some(idle) = self.ctx.limits.stream_idle_timeout {
            effects.push(Effect::ArmTimer {
                kind: TimerKind::StreamIdle(device),
                after: idle,
            });
        }
        Ok(())
    }

    fn on_admission_refused(&mut self, device: DeviceStreamId, effects: &mut Vec<Effect>) {
        let Some(state) = self.streams.remove(&device) else {
            return;
        };
        effects.push(Self::close_stream_frame(device, state.host_id));
        effects.push(Effect::StreamClosed {
            device,
            kind: state.kind,
            reason: StreamCloseReason::AdmissionRefused,
        });
    }

    fn on_wrte(
        &mut self,
        arg0: u32,
        arg1: u32,
        payload: Bytes,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        let device = DeviceStreamId(arg1);
        let max_frame = self.max_frame;

        let (host_id, is_sync, is_v2_shell) = {
            let Some(state) = self.streams.get(&device) else {
                return Err(MuxError::Protocol(ProtocolError::UnknownStream(arg1)));
            };
            if state.host_id.0 != arg0 {
                return Err(MuxError::Protocol(ProtocolError::UnknownStream(arg1)));
            }
            if state.pending {
                return Err(MuxError::Protocol(ProtocolError::UnexpectedFrame {
                    got: "WRTE before OKAY",
                    state: "pending admission",
                }));
            }
            (
                state.host_id,
                state.sync.is_some(),
                state.shell.as_ref().is_some_and(|shell| shell.v2),
            )
        };

        if let Some(state) = self.streams.get_mut(&device) {
            state.last_activity = Instant::now();
        }
        self.bytes_in += payload.len() as u64;
        self.last_activity = Instant::now();

        if is_sync {
            return self.on_sync_payload(device, host_id, payload, effects);
        }

        if !is_v2_shell {
            // Legacy shell and opaque services are plain byte pipes.
            effects.push(Effect::Pipe {
                device,
                chunk: payload,
            });
            return Ok(());
        }

        let Some(state) = self.streams.get_mut(&device) else {
            return Ok(());
        };
        let Some(shell) = state.shell.as_mut() else {
            return Ok(());
        };
        shell.inbound.extend_from_slice(&payload);
        let mut framer = ShellV2Framer::new(max_frame);
        loop {
            match framer.decode(&mut shell.inbound) {
                Ok(Some(frame)) => match frame.op {
                    ShellV2Op::Stdin if !frame.payload.is_empty() => {
                        effects.push(Effect::Pipe {
                            device,
                            chunk: frame.payload,
                        });
                    }
                    ShellV2Op::CloseStdin => effects.push(Effect::Stdin {
                        device,
                        op: StdinOp::Close,
                    }),
                    ShellV2Op::WindowSize => {
                        if let Some(size) = parse_window_size(&frame.payload) {
                            effects.push(Effect::Stdin {
                                device,
                                op: StdinOp::Resize(size),
                            });
                        }
                    }
                    // Device-to-host opcodes arriving from the host are ignored
                    // rather than fatal: `adbd` does the same and the peer may be
                    // a tool that echoes frames back.
                    ShellV2Op::Stdout | ShellV2Op::Stderr | ShellV2Op::Exit => {}
                    ShellV2Op::Stdin => {}
                },
                Ok(None) => break,
                Err(error) => {
                    return Err(MuxError::Protocol(error));
                }
            }
        }
        Ok(())
    }

    /// Decode every complete `sync` request out of the stream buffer.
    ///
    /// Requests are collected first and handled after the borrow on the stream
    /// table ends, because handling needs `&mut self` (path policy, agent call).
    fn on_sync_payload(
        &mut self,
        device: DeviceStreamId,
        host_id: HostStreamId,
        payload: Bytes,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        let max_frame = self.max_frame;
        let mut requests = Vec::new();

        {
            let Some(state) = self.streams.get_mut(&device) else {
                return Ok(());
            };
            let Some(sync) = state.sync.as_mut() else {
                return Ok(());
            };
            sync.inbound.extend_from_slice(&payload);

            let mut framer = SyncFramer::new(max_frame);
            loop {
                match framer.decode_request(&mut sync.inbound) {
                    Ok(Some(request)) => requests.push(request),
                    Ok(None) => break,
                    Err(error) => return Err(MuxError::Protocol(error)),
                }
            }
        }

        for request in requests {
            self.handle_sync_request(device, host_id, request, effects)?;
        }
        Ok(())
    }

    fn handle_sync_request(
        &mut self,
        device: DeviceStreamId,
        host_id: HostStreamId,
        request: SyncRequest,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        match request {
            SyncRequest::Stat { path, v2 } | SyncRequest::Lstat { path, v2 } => {
                match AgentPath::parse(&path, &self.ctx.path_policy) {
                    Ok(parsed) => {
                        self.set_sync_operation(
                            device,
                            SyncOperation {
                                v2,
                                kind: SyncKind::Stat,
                            },
                        );
                        effects.push(Effect::Agent {
                            device,
                            call: AgentCall::Stat(parsed),
                        });
                    }
                    Err(error) => {
                        self.push_sync_fail(device, host_id, error.to_string(), effects)?
                    }
                }
            }
            SyncRequest::List { path, v2 } => {
                match AgentPath::parse(&path, &self.ctx.path_policy) {
                    Ok(parsed) => {
                        self.set_sync_operation(
                            device,
                            SyncOperation {
                                v2,
                                kind: SyncKind::List,
                            },
                        );
                        effects.push(Effect::Agent {
                            device,
                            call: AgentCall::List(parsed),
                        });
                    }
                    Err(error) => {
                        self.push_sync_fail(device, host_id, error.to_string(), effects)?
                    }
                }
            }
            SyncRequest::Recv { path, flags, v2 } => {
                if flags != 0 {
                    self.push_sync_fail(
                        device,
                        host_id,
                        "sync compression is not supported".to_owned(),
                        effects,
                    )?;
                } else {
                    match AgentPath::parse(&path, &self.ctx.path_policy) {
                        Ok(parsed) => {
                            self.set_sync_operation(
                                device,
                                SyncOperation {
                                    v2,
                                    kind: SyncKind::Recv,
                                },
                            );
                            effects.push(Effect::Agent {
                                device,
                                call: AgentCall::Recv(RecvRequest { path: parsed }),
                            });
                        }
                        Err(error) => {
                            self.push_sync_fail(device, host_id, error.to_string(), effects)?
                        }
                    }
                }
            }
            SyncRequest::Send {
                path,
                mode,
                flags,
                v2,
            } => {
                if flags != 0 {
                    self.push_sync_fail(
                        device,
                        host_id,
                        "sync compression is not supported".to_owned(),
                        effects,
                    )?;
                } else {
                    match AgentPath::parse(&path, &self.ctx.path_policy) {
                        Ok(parsed) => {
                            self.set_sync_operation(
                                device,
                                SyncOperation {
                                    v2,
                                    kind: SyncKind::Send,
                                },
                            );
                            effects.push(Effect::Agent {
                                device,
                                call: AgentCall::Send(SendRequest {
                                    path: parsed,
                                    mode,
                                    total_len: None,
                                    mtime: None,
                                }),
                            });
                        }
                        Err(error) => {
                            self.push_sync_fail(device, host_id, error.to_string(), effects)?
                        }
                    }
                }
            }
            SyncRequest::Data(chunk) => effects.push(Effect::Pipe { device, chunk }),
            SyncRequest::Done { .. } => effects.push(Effect::Eof { device }),
            SyncRequest::Quit => self.close_sync_stream(device, effects),
        }
        Ok(())
    }

    fn set_sync_operation(&mut self, device: DeviceStreamId, operation: SyncOperation) {
        if let Some(state) = self.streams.get_mut(&device) {
            if let Some(sync) = state.sync.as_mut() {
                sync.operation = Some(operation);
            }
        }
    }

    fn push_sync_reply(
        &mut self,
        device: DeviceStreamId,
        host_id: HostStreamId,
        reply: SyncReply,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        let mut framer = SyncFramer::new(self.max_frame);
        let mut out = BytesMut::new();
        framer
            .encode_reply(&reply, &mut out)
            .map_err(MuxError::Protocol)?;

        if !out.is_empty() {
            effects.push(Effect::Send(Self::host_frame(
                Command::Wrte,
                device,
                host_id,
                out.freeze(),
            )));
        }
        Ok(())
    }

    fn push_sync_fail(
        &mut self,
        device: DeviceStreamId,
        host_id: HostStreamId,
        message: String,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        self.push_sync_reply(device, host_id, SyncReply::Fail(message), effects)
    }

    fn close_sync_stream(&mut self, device: DeviceStreamId, effects: &mut Vec<Effect>) {
        let Some(state) = self.streams.remove(&device) else {
            return;
        };
        effects.push(Self::close_stream_frame(device, state.host_id));
        effects.push(Effect::StreamClosed {
            device,
            kind: state.kind,
            reason: StreamCloseReason::Peer,
        });
        self.finish_drain(effects);
    }

    fn on_sync_outcome(
        &mut self,
        device: DeviceStreamId,
        host_id: HostStreamId,
        operation: SyncOperation,
        outcome: AgentOutcome,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        match outcome {
            AgentOutcome::Chunk { chunk, .. } => {
                for piece in chunk.chunks(SYNC_DATA_MAX) {
                    self.push_sync_reply(
                        device,
                        host_id,
                        SyncReply::Data(Bytes::copy_from_slice(piece)),
                        effects,
                    )?;
                }
            }
            AgentOutcome::Stat(stat) => {
                self.push_sync_reply(
                    device,
                    host_id,
                    SyncReply::Stat {
                        stat: stat.map(file_stat_wire),
                        v2: operation.v2,
                    },
                    effects,
                )?;
            }
            AgentOutcome::List(entries) => {
                for entry in entries {
                    self.push_sync_reply(
                        device,
                        host_id,
                        SyncReply::Dent {
                            name: entry.name,
                            stat: file_stat_wire(entry.stat),
                            v2: operation.v2,
                        },
                        effects,
                    )?;
                }
                self.push_sync_reply(
                    device,
                    host_id,
                    SyncReply::ListDone { v2: operation.v2 },
                    effects,
                )?;
            }
            AgentOutcome::RecvEof => {
                self.push_sync_reply(device, host_id, SyncReply::RecvDone, effects)?;
            }
            AgentOutcome::SendDone => {
                self.push_sync_reply(device, host_id, SyncReply::Okay, effects)?;
            }
            AgentOutcome::PipeClosed => {
                let reply = if operation.kind == SyncKind::Send {
                    SyncReply::Okay
                } else {
                    SyncReply::RecvDone
                };
                self.push_sync_reply(device, host_id, reply, effects)?;
            }
            AgentOutcome::Failed(error) => {
                self.push_sync_reply(device, host_id, SyncReply::Fail(error.to_string()), effects)?;
                self.close_sync_stream(device, effects);
            }
            AgentOutcome::Exit(_) => {}
        }
        Ok(())
    }

    fn on_clse(&mut self, arg0: u32, arg1: u32, effects: &mut Vec<Effect>) -> Result<(), MuxError> {
        let device = DeviceStreamId(arg1);
        let Some(state) = self.streams.get(&device) else {
            // A peer may close a stream it never got an `OKAY` for; that is a
            // benign race, not a protocol violation.
            return Ok(());
        };
        if state.host_id.0 != arg0 {
            return Err(MuxError::Protocol(ProtocolError::UnknownStream(arg1)));
        }

        let state = self
            .streams
            .remove(&device)
            .ok_or(ProtocolError::UnknownStream(arg1))?;

        effects.push(Effect::Cancel { device });
        effects.push(Effect::StreamClosed {
            device,
            kind: state.kind,
            reason: StreamCloseReason::Peer,
        });
        self.finish_drain(effects);
        Ok(())
    }

    // --- agent answers -----------------------------------------------------

    fn on_agent(
        &mut self,
        device: DeviceStreamId,
        outcome: AgentOutcome,
        effects: &mut Vec<Effect>,
    ) -> Result<(), MuxError> {
        let Some(state) = self.streams.get(&device) else {
            // Late output for a stream the peer already closed: drop it.
            return Ok(());
        };

        let host_id = state.host_id;
        let kind = state.kind;
        let v2 = state.shell.as_ref().is_some_and(|shell| shell.v2);
        let sync = state.sync.as_ref().and_then(|sync| sync.operation);

        if let Some(operation) = sync {
            return self.on_sync_outcome(device, host_id, operation, outcome, effects);
        }

        match outcome {
            AgentOutcome::Chunk { side, chunk } => {
                let payload = if v2 {
                    let op = match side {
                        crate::session::AgentSide::Stdout => ShellV2Op::Stdout,
                        crate::session::AgentSide::Stderr => ShellV2Op::Stderr,
                    };
                    shell_frame(op, chunk, self.max_frame)?
                } else {
                    // Legacy shell merges stderr into the byte pipe, like adbd.
                    chunk
                };
                if let Some(state) = self.streams.get_mut(&device) {
                    state.last_activity = Instant::now();
                }
                self.bytes_out += payload.len() as u64;
                self.last_activity = Instant::now();
                effects.push(Effect::Send(Self::host_frame(
                    Command::Wrte,
                    device,
                    host_id,
                    payload,
                )));
                Ok(())
            }
            AgentOutcome::Exit(status) => {
                if v2 {
                    let payload = shell_frame(
                        ShellV2Op::Exit,
                        Bytes::copy_from_slice(&exit_payload(status)),
                        self.max_frame,
                    )?;
                    effects.push(Effect::Send(Self::host_frame(
                        Command::Wrte,
                        device,
                        host_id,
                        payload,
                    )));
                }
                effects.push(Self::close_stream_frame(device, host_id));
                self.streams.remove(&device);
                effects.push(Effect::StreamClosed {
                    device,
                    kind,
                    reason: StreamCloseReason::AgentEof,
                });
                self.finish_drain(effects);
                Ok(())
            }
            AgentOutcome::Failed(error) => {
                let _ = error;
                effects.push(Self::close_stream_frame(device, host_id));
                self.streams.remove(&device);
                effects.push(Effect::StreamClosed {
                    device,
                    kind,
                    reason: StreamCloseReason::AgentFailure,
                });
                self.finish_drain(effects);
                Ok(())
            }
            AgentOutcome::PipeClosed => {
                effects.push(Self::close_stream_frame(device, host_id));
                self.streams.remove(&device);
                effects.push(Effect::StreamClosed {
                    device,
                    kind,
                    reason: StreamCloseReason::AgentEof,
                });
                self.finish_drain(effects);
                Ok(())
            }
            // File-transfer outcomes belong to the `sync:` increment; until it
            // exists the service is refused before a stream is created, so these
            // can only be stale.
            AgentOutcome::Stat(_)
            | AgentOutcome::List(_)
            | AgentOutcome::RecvEof
            | AgentOutcome::SendDone => Ok(()),
        }
    }

    // --- lifecycle ---------------------------------------------------------

    fn on_timer(&mut self, kind: TimerKind, effects: &mut Vec<Effect>) -> Result<(), MuxError> {
        match kind {
            TimerKind::Handshake => {
                if self.phase == TransportPhase::Ready {
                    return Ok(());
                }
                Err(MuxError::Handshake(HandshakeError::Timeout(
                    self.ctx.handshake.timeout,
                )))
            }
            TimerKind::StreamIdle(device) => {
                let Some(idle_after) = self.ctx.limits.stream_idle_timeout else {
                    return Ok(());
                };
                let Some(state) = self.streams.get(&device) else {
                    return Ok(());
                };

                let elapsed = state.last_activity.elapsed();
                if elapsed < idle_after {
                    effects.push(Effect::ArmTimer {
                        kind: TimerKind::StreamIdle(device),
                        after: idle_after.saturating_sub(elapsed),
                    });
                    return Ok(());
                }

                let host_id = state.host_id;
                let service_kind = state.kind;
                self.streams.remove(&device);
                effects.push(Self::close_stream_frame(device, host_id));
                effects.push(Effect::Cancel { device });
                effects.push(Effect::StreamClosed {
                    device,
                    kind: service_kind,
                    reason: StreamCloseReason::Idle,
                });
                self.finish_drain(effects);
                Ok(())
            }
            TimerKind::AgentProbe => Ok(()),
        }
    }

    fn close_everything(&mut self, effects: &mut Vec<Effect>, reason: StreamCloseReason) {
        for (device, state) in std::mem::take(&mut self.streams) {
            effects.push(Effect::Cancel { device });
            effects.push(Effect::StreamClosed {
                device,
                kind: state.kind,
                reason,
            });
        }
    }

    fn finish_drain(&mut self, effects: &mut Vec<Effect>) {
        if self.draining && self.streams.is_empty() {
            effects.push(Effect::CloseTransport {
                reason: CloseReason::ServerShutdown,
            });
        }
    }
}

impl SessionMachine for AdbSession {
    fn on_event(&mut self, event: InboundEvent) -> Result<Vec<Effect>, MuxError> {
        let mut effects = Vec::new();
        match event {
            InboundEvent::Frame(message) => match self.phase {
                TransportPhase::WaitCnxn => self.on_handshake_frame(message, &mut effects)?,
                TransportPhase::Authenticating { .. } => {
                    self.on_auth_frame(message, &mut effects)?
                }
                TransportPhase::Ready | TransportPhase::Draining => {
                    self.on_stream_frame(message, &mut effects)?
                }
            },
            InboundEvent::Admitted { device } => self.on_admitted(device, &mut effects)?,
            InboundEvent::AdmissionRefused { device, .. } => {
                self.on_admission_refused(device, &mut effects)
            }
            InboundEvent::Agent { device, outcome } => {
                self.on_agent(device, outcome, &mut effects)?
            }
            InboundEvent::Timer { kind } => self.on_timer(kind, &mut effects)?,
            InboundEvent::PeerEof => {
                self.close_everything(&mut effects, StreamCloseReason::TransportClosed);
                effects.push(Effect::CloseTransport {
                    reason: CloseReason::PeerClosed,
                });
            }
            InboundEvent::Shutdown => {
                self.draining = true;
                if self.streams.is_empty() {
                    effects.push(Effect::CloseTransport {
                        reason: CloseReason::ServerShutdown,
                    });
                } else {
                    effects.push(Effect::Transition {
                        to: TransportPhase::Draining,
                    });
                }
            }
        }
        Ok(effects)
    }

    fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            correlation: self.ctx.correlation,
            serial: self.ctx.record.serial.clone(),
            phase: self.phase,
            version: self.version,
            open_streams: self.streams.len() as u32,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            idle_for: self.last_activity.elapsed(),
        }
    }

    fn on_start(&mut self) -> Vec<Effect> {
        self.opening_effects()
    }
}

/// Factory used by the facade: builds one reducer per accepted connection.
#[derive(Debug, Default)]
pub struct AdbSessionFactory;

impl SessionFactory for AdbSessionFactory {
    fn start<'a>(
        &'a self,
        context: SessionContext,
    ) -> BoxFuture<'a, Result<Box<dyn SessionMachine>, MuxError>> {
        Box::pin(async move {
            let session = AdbSession::new(Arc::new(context))?;
            Ok(Box::new(session) as Box<dyn SessionMachine>)
        })
    }
}

// --- helpers ---------------------------------------------------------------

fn new_challenge() -> [u8; 20] {
    // The token only has to be unpredictable per transport (anti-replay of a
    // captured signature); it is not a secret, so two UUIDv4 values are enough
    // without pulling a `rand` dependency into the accept path.
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let mut token = [0u8; 20];
    token[..16].copy_from_slice(first.as_bytes());
    token[16..].copy_from_slice(&second.as_bytes()[..4]);
    token
}

fn parse_features(payload: &[u8]) -> Vec<String> {
    let text = payload.split(|byte| *byte == 0).next().unwrap_or_default();
    let Ok(text) = std::str::from_utf8(text) else {
        return Vec::new();
    };
    text.split(';')
        .filter_map(|property| property.strip_prefix("features="))
        .flat_map(|features| features.split(','))
        .filter(|feature| !feature.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_window_size(payload: &Bytes) -> Option<WindowSize> {
    if payload.len() != 8 {
        return None;
    }
    let mut raw = [0u16; 4];
    for (index, chunk) in payload.chunks_exact(2).enumerate() {
        raw[index] = u16::from_le_bytes([chunk[0], chunk[1]]);
    }
    Some(WindowSize {
        rows: raw[0],
        cols: raw[1],
        x_pixels: raw[2],
        y_pixels: raw[3],
    })
}

fn exit_payload(status: ExitStatus) -> [u8; 1] {
    [u8::try_from(status.code).unwrap_or(u8::MAX)]
}

fn shell_frame(op: ShellV2Op, payload: Bytes, max_frame: usize) -> Result<Bytes, MuxError> {
    let mut framer = ShellV2Framer::new(max_frame);
    let mut buffer = BytesMut::new();
    framer
        .encode(
            &crate::proto::shell::ShellV2Frame { op, payload },
            &mut buffer,
        )
        .map_err(MuxError::Protocol)?;
    Ok(buffer.freeze())
}

/// Services this reducer answers with `CLSE` for now: `sync:` (its codec and
/// file-transfer state machine are the next increment) and the guest-control
/// services the agent RPC deliberately does not expose (`root:`, `unroot:`,
/// `remount:`, `tcpip:`, `usb:`).
fn is_served(request: &ServiceRequest) -> bool {
    matches!(
        request,
        ServiceRequest::Shell(_)
            | ServiceRequest::Exec { .. }
            | ServiceRequest::Sync
            | ServiceRequest::Reboot(_)
            | ServiceRequest::Abb { .. }
            | ServiceRequest::AbbExec { .. }
            | ServiceRequest::Log { .. }
            | ServiceRequest::Opaque { .. }
    )
}

fn agent_call(request: &ServiceRequest) -> Option<AgentCall> {
    match request {
        ServiceRequest::Shell(shell) => Some(AgentCall::Exec(ExecRequest {
            command: shell.command.clone().unwrap_or_default(),
            tty: shell.pty.then(|| TtyRequest {
                term: shell
                    .term
                    .clone()
                    .unwrap_or_else(|| "xterm-256color".to_owned()),
                // All-zero geometry means "keep the guest default" until the
                // peer sends its first WINCH frame.
                size: WindowSize {
                    rows: 0,
                    cols: 0,
                    x_pixels: 0,
                    y_pixels: 0,
                },
            }),
            env: shell.env.clone(),
            cwd: None,
            deadline: None,
        })),
        ServiceRequest::Exec { command } => Some(AgentCall::Exec(ExecRequest {
            command: command.clone(),
            tty: None,
            env: Vec::new(),
            cwd: None,
            deadline: None,
        })),
        ServiceRequest::Reboot(mode) => Some(AgentCall::Reboot(reboot_mode(mode))),
        ServiceRequest::Abb { service } | ServiceRequest::AbbExec { service } => {
            Some(AgentCall::OpenService {
                name: "abb".to_owned(),
                params: service.clone(),
            })
        }
        ServiceRequest::Log { filter } => Some(AgentCall::OpenService {
            name: "log".to_owned(),
            params: filter.clone().unwrap_or_default(),
        }),
        ServiceRequest::Opaque { name, params } => Some(AgentCall::OpenService {
            name: name.clone(),
            params: params.clone(),
        }),
        ServiceRequest::Sync
        | ServiceRequest::Root
        | ServiceRequest::Unroot
        | ServiceRequest::Remount
        | ServiceRequest::TcpIp { .. }
        | ServiceRequest::Usb => None,
    }
}

fn reboot_mode(request: &RebootRequest) -> RebootMode {
    match request {
        RebootRequest::System => RebootMode::System,
        RebootRequest::Recovery => RebootMode::Recovery,
        RebootRequest::Bootloader => RebootMode::Bootloader,
        RebootRequest::Sideload => RebootMode::Sideload,
        RebootRequest::SideloadAutoReboot => RebootMode::SideloadAutoReboot,
        RebootRequest::Other(other) => RebootMode::Other(other.clone()),
    }
}

/// Normalise the agent's stat into the wire shape shared by v1 and v2.
fn file_stat_wire(stat: FileStat) -> FileStatWire {
    FileStatWire::v1(stat.mode, stat.size, stat.mtime)
}

fn command_name(command: Command) -> &'static str {
    match command {
        Command::Sync => "SYNC",
        Command::Cnxn => "CNXN",
        Command::Open => "OPEN",
        Command::Okay => "OKAY",
        Command::Clse => "CLSE",
        Command::Wrte => "WRTE",
        Command::Auth => "AUTH",
        Command::Stls => "STLS",
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use std::collections::BTreeMap;
    use std::time::Duration;

    use bytes::BufMut;

    use crate::agent::AgentEndpoint;
    use crate::config::{AuthConfig, AuthMode, HandshakeConfig, LimitsConfig, TransportSpec};
    use crate::error::AdmissionRejection;
    use crate::proto::auth::HostKeyVerifier;
    use crate::proto::sync::SyncId;
    use crate::registry::{
        DeviceProfileSummary, InstanceHealth, InstanceId, InstanceRecord, Serial,
    };
    use crate::session::admission::{AdmissionControl, AdmissionPermit};
    use crate::session::{AgentSide, StreamRequest};
    use crate::transport::{PeerInfo, PeerOrigin};

    use super::*;

    const HOST: u32 = 7;

    fn profile() -> DeviceProfileSummary {
        DeviceProfileSummary {
            manufacturer: "Google".to_owned(),
            brand: "google".to_owned(),
            model: "Pixel 7".to_owned(),
            device: "panther".to_owned(),
            product: "panther".to_owned(),
            hardware: "panther".to_owned(),
            board: "panther".to_owned(),
            abi: "arm64-v8a".to_owned(),
            sdk: 34,
            release: "14".to_owned(),
            build_id: "UQ1A.240205.002".to_owned(),
            build_fingerprint:
                "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys".to_owned(),
            features: vec!["shell_v2".to_owned()],
        }
    }

    fn record() -> InstanceRecord {
        InstanceRecord {
            instance_id: InstanceId::new("mow02-001").unwrap(),
            serial: Serial::new("farm-mow02-001").unwrap(),
            agent: AgentEndpoint::Unix {
                path: "/run/redroid-farm/agent.sock".into(),
            },
            transport: TransportSpec::TcpAuto,
            profile: profile(),
            health: InstanceHealth::Ready,
            labels: BTreeMap::new(),
        }
    }

    fn peer() -> PeerInfo {
        PeerInfo {
            uid: 1001,
            gid: 1001,
            pid: 0,
            origin: PeerOrigin::LoopbackTcp {
                addr: "127.0.0.1:50000".parse().expect("valid socket address"),
            },
        }
    }

    fn limits() -> LimitsConfig {
        LimitsConfig {
            global_streams: 8,
            per_instance_streams: 4,
            per_transport_streams: 4,
            admission_timeout: Duration::from_secs(1),
            stream_idle_timeout: None,
            sync_chunk_bytes: 4096,
            backpressure_bytes: 65536,
            handshake_concurrency: 8,
        }
    }

    fn handshake_config() -> HandshakeConfig {
        HandshakeConfig {
            timeout: Duration::from_secs(5),
            max_frame_bytes: 4096,
            protocol_version: crate::proto::packet::ADB_VERSION_SKIP_CHECKSUM,
            extra_features: vec!["cmd".to_owned()],
        }
    }

    fn auth_config(attempts: u8) -> AuthConfig {
        AuthConfig {
            mode: AuthMode::AcceptAll,
            allowlist: None,
            adb_keys_dir: None,
            max_attempts: attempts,
            allow_insecure: true,
        }
    }

    struct AcceptingKeys;

    impl HostKeyVerifier for AcceptingKeys {
        fn mode_name(&self) -> &'static str {
            "accept-all"
        }

        fn verify_public_key(&self, _key_blob: &[u8]) -> AuthDecision {
            AuthDecision::Accept
        }

        fn verify_signature(&self, _token: &[u8; 20], _signature: &[u8]) -> AuthDecision {
            AuthDecision::Accept
        }

        fn reload(&self) -> Result<(), crate::error::ConfigError> {
            Ok(())
        }
    }

    struct DenyingKeys;

    impl HostKeyVerifier for DenyingKeys {
        fn mode_name(&self) -> &'static str {
            "allowlist"
        }

        fn verify_public_key(&self, _key_blob: &[u8]) -> AuthDecision {
            AuthDecision::Reject { reason: "denied" }
        }

        fn verify_signature(&self, _token: &[u8; 20], _signature: &[u8]) -> AuthDecision {
            AuthDecision::Reject { reason: "denied" }
        }

        fn reload(&self) -> Result<(), crate::error::ConfigError> {
            Ok(())
        }
    }

    /// Admission is the driver's job; the reducer must never call it directly.
    struct NeverAdmission;

    impl AdmissionControl for NeverAdmission {
        fn admit<'a>(
            &'a self,
            _request: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<Box<dyn AdmissionPermit>, AdmissionRejection>> {
            Box::pin(async { panic!("the reducer must not call admission") })
        }
    }

    fn context(keys: Arc<dyn HostKeyVerifier>, attempts: u8) -> Arc<SessionContext> {
        Arc::new(SessionContext {
            correlation: crate::telemetry::CorrelationId(Uuid::new_v4()),
            record: record(),
            peer: peer(),
            limits: Arc::new(limits()),
            handshake: Arc::new(handshake_config()),
            host_keys: keys,
            auth: Arc::new(auth_config(attempts)),
            path_policy: Arc::new(crate::agent::PathPolicy {
                roots: vec!["/sdcard".to_owned()],
                allow_symlinks: false,
                max_len: 4096,
            }),
            admission: Arc::new(NeverAdmission),
        })
    }

    fn session_with(keys: Arc<dyn HostKeyVerifier>, attempts: u8) -> AdbSession {
        AdbSession::new(context(keys, attempts)).expect("session construction")
    }

    fn frame(command: Command, arg0: u32, arg1: u32, payload: &[u8]) -> InboundEvent {
        InboundEvent::Frame(Message {
            command,
            arg0,
            arg1,
            payload: Bytes::copy_from_slice(payload),
        })
    }

    fn sent(effects: &[Effect]) -> Vec<&Message> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Send(message) => Some(message),
                _ => None,
            })
            .collect()
    }

    fn only_sent(effects: &[Effect], command: Command) -> Message {
        let matching: Vec<&Message> = sent(effects)
            .into_iter()
            .filter(|message| message.command == command)
            .collect();
        assert_eq!(matching.len(), 1, "expected exactly one {command:?}");
        matching[0].clone()
    }

    fn admitted_device(effects: &[Effect]) -> DeviceStreamId {
        effects
            .iter()
            .find_map(|effect| match effect {
                Effect::Admit { device, .. } => Some(*device),
                _ => None,
            })
            .expect("an OPEN must request admission")
    }

    fn complete_handshake(session: &mut AdbSession) {
        let _ = session.on_start();
        session
            .on_event(frame(
                Command::Cnxn,
                crate::proto::packet::ADB_VERSION_SKIP_CHECKSUM,
                4096,
                b"host::features=shell_v2,cmd\0",
            ))
            .expect("host banner");
        session
            .on_event(frame(
                Command::Auth,
                AuthKind::Signature as u32,
                0,
                &[0xab; 32],
            ))
            .expect("auth");
    }

    fn ready_session() -> AdbSession {
        let mut session = session_with(Arc::new(AcceptingKeys), 3);
        complete_handshake(&mut session);
        session
    }

    fn open(session: &mut AdbSession, service: &str) -> DeviceStreamId {
        let effects = session
            .on_event(frame(Command::Open, HOST, 0, service.as_bytes()))
            .expect("open");
        admitted_device(&effects)
    }

    fn shell_stream(service: &str) -> (AdbSession, DeviceStreamId) {
        let mut session = ready_session();
        let device = open(&mut session, service);
        session
            .on_event(InboundEvent::Admitted { device })
            .expect("admission answer");
        (session, device)
    }

    #[test]
    fn start_arms_the_handshake_timer() {
        let mut session = session_with(Arc::new(AcceptingKeys), 3);
        let effects = session.on_start();

        assert!(matches!(
            effects.as_slice(),
            [Effect::ArmTimer {
                kind: TimerKind::Handshake,
                ..
            }]
        ));
    }

    #[test]
    fn rejects_protocol_versions_below_the_minimum() {
        let mut session = session_with(Arc::new(AcceptingKeys), 3);

        let error = session
            .on_event(frame(Command::Cnxn, 0x0000_0001, 4096, b"host::\0"))
            .expect_err("old version must be refused");

        assert!(matches!(
            error,
            MuxError::Handshake(HandshakeError::VersionUnsupported { .. })
        ));
    }

    #[test]
    fn handshake_asks_for_a_signature_and_answers_with_the_banner() {
        let mut session = session_with(Arc::new(AcceptingKeys), 3);
        let _ = session.on_start();

        let challenge = session
            .on_event(frame(
                Command::Cnxn,
                crate::proto::packet::ADB_VERSION_SKIP_CHECKSUM,
                4096,
                b"host::features=shell_v2\0",
            ))
            .expect("host banner");

        let auth = only_sent(&challenge, Command::Auth);
        assert_eq!(auth.arg0, AuthKind::Token as u32);
        assert_eq!(auth.payload.len(), 20, "challenge must be 20 bytes");
        assert!(matches!(
            session.snapshot().phase,
            TransportPhase::Authenticating { .. }
        ));

        let accept = session
            .on_event(frame(
                Command::Auth,
                AuthKind::Signature as u32,
                0,
                &[0u8; 32],
            ))
            .expect("auth accepted");

        let banner = only_sent(&accept, Command::Cnxn);
        assert!(banner.payload.starts_with(b"device::"));
        assert_eq!(banner.payload.last(), Some(&0));
        assert_eq!(session.snapshot().phase, TransportPhase::Ready);
    }

    #[test]
    fn rejects_tls_and_unexpected_first_frames() {
        let mut session = session_with(Arc::new(AcceptingKeys), 3);

        let tls = session
            .on_event(frame(Command::Stls, 0, 0, b""))
            .expect_err("tls is not configured");
        assert!(matches!(
            tls,
            MuxError::Handshake(HandshakeError::TlsNotConfigured)
        ));

        let mut session = session_with(Arc::new(AcceptingKeys), 3);
        let early = session
            .on_event(frame(Command::Open, 1, 0, b"shell:"))
            .expect_err("OPEN before CNXN");
        assert!(matches!(
            early,
            MuxError::Protocol(ProtocolError::UnexpectedFrame { .. })
        ));
    }

    #[test]
    fn exhausts_the_auth_budget() {
        let mut session = session_with(Arc::new(DenyingKeys), 2);
        let _ = session.on_start();
        let _ = session
            .on_event(frame(
                Command::Cnxn,
                crate::proto::packet::ADB_VERSION_SKIP_CHECKSUM,
                4096,
                b"host::\0",
            ))
            .expect("host banner");

        let second_challenge = session
            .on_event(frame(
                Command::Auth,
                AuthKind::Signature as u32,
                0,
                &[1; 32],
            ))
            .expect("second attempt is still allowed");
        assert_eq!(
            only_sent(&second_challenge, Command::Auth).payload.len(),
            20
        );

        let exhausted = session
            .on_event(frame(
                Command::Auth,
                AuthKind::Signature as u32,
                0,
                &[1; 32],
            ))
            .expect_err("third attempt must fail");
        assert!(matches!(
            exhausted,
            MuxError::Handshake(HandshakeError::AuthAttemptsExhausted { attempts: 2 })
        ));
    }

    #[test]
    fn handshake_timeout_is_fatal() {
        let mut session = session_with(Arc::new(AcceptingKeys), 3);

        let error = session
            .on_event(InboundEvent::Timer {
                kind: TimerKind::Handshake,
            })
            .expect_err("timeout must close the transport");

        assert!(matches!(
            error,
            MuxError::Handshake(HandshakeError::Timeout(_))
        ));
    }

    #[test]
    fn open_asks_for_admission_before_answering() {
        let mut session = ready_session();

        let effects = session
            .on_event(frame(Command::Open, HOST, 0, b"shell,v2,pty:ls"))
            .expect("open");

        let device = admitted_device(&effects);
        assert!(
            sent(&effects).is_empty(),
            "nothing may be sent to the peer before admission"
        );
        assert_eq!(session.snapshot().open_streams, 1);
        assert!(device.0 > 0);
    }

    #[test]
    fn admitted_stream_gets_okay_and_a_typed_agent_call() {
        let mut session = ready_session();
        let device = open(&mut session, "shell,v2,pty,TERM=screen:ls -la");

        let effects = session
            .on_event(InboundEvent::Admitted { device })
            .expect("admission answer");

        let okay = only_sent(&effects, Command::Okay);
        assert_eq!(okay.arg0, device.0, "OKAY arg0 is our id");
        assert_eq!(okay.arg1, HOST, "OKAY arg1 is the host id");

        let (call_device, call) = effects
            .iter()
            .find_map(|effect| match effect {
                Effect::Agent { device, call } => Some((*device, call)),
                _ => None,
            })
            .expect("an exec must be started");
        assert_eq!(call_device, device);
        match call {
            AgentCall::Exec(request) => {
                assert_eq!(request.command, "ls -la");
                let tty = request.tty.as_ref().expect("pty was requested");
                assert_eq!(tty.term, "screen");
            }
            other => panic!("expected an exec call, got {other:?}"),
        }
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::StreamOpened {
                kind: ServiceKind::Shell,
                ..
            }
        )));
    }

    #[test]
    fn shell_v2_output_is_framed_and_exit_is_reported() {
        let (mut session, device) = shell_stream("shell,v2:ls");

        let chunk = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::Chunk {
                    side: AgentSide::Stdout,
                    chunk: Bytes::from_static(b"hi"),
                },
            })
            .expect("stdout chunk");
        let stdout = only_sent(&chunk, Command::Wrte);
        assert_eq!(stdout.arg0, device.0);
        assert_eq!(stdout.arg1, HOST);
        assert_eq!(
            stdout.payload,
            shell_frame(ShellV2Op::Stdout, Bytes::from_static(b"hi"), 4096).unwrap()
        );

        let exit = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::Exit(ExitStatus {
                    code: 0,
                    signal: None,
                }),
            })
            .expect("exit");

        let frames = sent(&exit);
        assert_eq!(frames.len(), 2, "exit frames are WRTE(EXIT) then CLSE");
        assert_eq!(frames[0].command, Command::Wrte);
        assert_eq!(
            frames[0].payload,
            shell_frame(ShellV2Op::Exit, Bytes::from_static(&[0]), 4096).unwrap()
        );
        assert_eq!(frames[1].command, Command::Clse);
        assert!(exit
            .iter()
            .any(|effect| matches!(effect, Effect::StreamClosed { .. })));
        assert_eq!(session.snapshot().open_streams, 0);
    }

    #[test]
    fn legacy_shell_merges_stderr_into_the_pipe() {
        let (mut session, device) = shell_stream("shell:ls");

        let effects = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::Chunk {
                    side: AgentSide::Stderr,
                    chunk: Bytes::from_static(b"oops"),
                },
            })
            .expect("stderr chunk");

        let written = only_sent(&effects, Command::Wrte);
        assert_eq!(
            written.payload,
            Bytes::from_static(b"oops"),
            "legacy shell has no stderr channel, so it must be merged"
        );
    }

    #[test]
    fn host_stdin_frames_become_pipe_and_resize_effects() {
        let (mut session, device) = shell_stream("shell,v2,pty:top");

        let stdin = shell_frame(ShellV2Op::Stdin, Bytes::from_static(b"x"), 4096).unwrap();
        let effects = session
            .on_event(frame(Command::Wrte, HOST, device.0, &stdin))
            .expect("stdin frame");
        assert!(matches!(
            effects.as_slice(),
            [Effect::Pipe { chunk, .. }] if chunk.as_ref() == b"x"
        ));

        let mut geometry = BytesMut::new();
        for value in [1080u16, 1920, 0, 0] {
            geometry.extend_from_slice(&value.to_le_bytes());
        }
        let winch = shell_frame(ShellV2Op::WindowSize, geometry.freeze(), 4096).unwrap();
        let effects = session
            .on_event(frame(Command::Wrte, HOST, device.0, &winch))
            .expect("winch frame");

        assert!(matches!(
            effects.as_slice(),
            [Effect::Stdin {
                op: StdinOp::Resize(size),
                ..
            }] if size.rows == 1080 && size.cols == 1920
        ));
    }

    #[test]
    fn rejects_writes_before_okay_and_unknown_streams() {
        let mut session = ready_session();
        let device = open(&mut session, "shell:ls");

        let early = session
            .on_event(frame(Command::Wrte, HOST, device.0, b"ls\n"))
            .expect_err("write before OKAY");
        assert!(matches!(
            early,
            MuxError::Protocol(ProtocolError::UnexpectedFrame { .. })
        ));

        session
            .on_event(InboundEvent::Admitted { device })
            .expect("admission answer");
        let unknown = session
            .on_event(frame(Command::Wrte, HOST, 9999, b"ls\n"))
            .expect_err("unknown stream");
        assert!(matches!(
            unknown,
            MuxError::Protocol(ProtocolError::UnknownStream(9999))
        ));
    }

    #[test]
    fn host_close_releases_the_stream() {
        let (mut session, device) = shell_stream("shell:ls");

        let effects = session
            .on_event(frame(Command::Clse, HOST, device.0, b""))
            .expect("close");

        assert!(effects
            .iter()
            .any(|effect| matches!(effect, Effect::Cancel { .. })));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::StreamClosed {
                reason: StreamCloseReason::Peer,
                ..
            }
        )));
        assert_eq!(session.snapshot().open_streams, 0);

        // A second CLSE for the same id is a benign race, not a fatal error.
        session
            .on_event(frame(Command::Clse, HOST, device.0, b""))
            .expect("a duplicate CLSE must be ignored");
    }

    #[test]
    fn refuses_services_that_are_not_served_yet() {
        let mut session = ready_session();

        for service in ["root:", "unroot:", "remount:", "tcpip:5555", "usb:"] {
            let effects = session
                .on_event(frame(Command::Open, HOST, 0, service.as_bytes()))
                .expect("open");

            assert!(
                effects
                    .iter()
                    .all(|effect| !matches!(effect, Effect::Admit { .. })),
                "{service} must not reach admission"
            );
            assert_eq!(
                only_sent(&effects, Command::Clse).command,
                Command::Clse,
                "{service} must be refused with CLSE"
            );
        }
        assert_eq!(session.snapshot().open_streams, 0);
    }

    // --- sync --------------------------------------------------------------

    fn sync_stream() -> (AdbSession, DeviceStreamId) {
        let mut session = ready_session();
        let device = open(&mut session, "sync:");
        session
            .on_event(InboundEvent::Admitted { device })
            .expect("admission answer");
        (session, device)
    }

    fn sync_request(id: SyncId, argument: u32, payload: &[u8]) -> BytesMut {
        let mut buffer = BytesMut::new();
        buffer.put_u32_le(id as u32);
        buffer.put_u32_le(argument);
        buffer.extend_from_slice(payload);
        buffer
    }

    fn sync_wrte(
        session: &mut AdbSession,
        device: DeviceStreamId,
        request: &BytesMut,
    ) -> Vec<Effect> {
        session
            .on_event(frame(Command::Wrte, HOST, device.0, request))
            .expect("sync request")
    }

    #[test]
    fn sync_stat_v1_round_trips_through_the_agent() {
        let (mut session, device) = sync_stream();
        let request = sync_request(SyncId::LstatV1, 11, b"/sdcard/a.txt");

        let effects = sync_wrte(&mut session, device, &request);

        let (call_device, call) = effects
            .iter()
            .find_map(|effect| match effect {
                Effect::Agent { device, call } => Some((*device, call)),
                _ => None,
            })
            .expect("a stat call");
        assert_eq!(call_device, device);
        assert!(matches!(call, AgentCall::Stat(_)));

        let reply = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::Stat(Some(crate::agent::FileStat {
                    mode: 0o100644,
                    size: 12,
                    mtime: 1_700_000_000,
                })),
            })
            .expect("stat outcome");

        let written = only_sent(&reply, Command::Wrte);
        assert_eq!(written.payload.len(), 16, "v1 stat is a fixed struct");
        assert_eq!(
            u32::from_le_bytes(written.payload[0..4].try_into().unwrap()),
            SyncId::LstatV1 as u32
        );
        assert_eq!(
            u32::from_le_bytes(written.payload[8..12].try_into().unwrap()),
            12
        );
    }

    #[test]
    fn sync_stat_v2_uses_the_72_byte_struct() {
        let (mut session, device) = sync_stream();
        let request = sync_request(SyncId::StatV2, 7, b"/sdcard");

        let _ = sync_wrte(&mut session, device, &request);
        let reply = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::Stat(None),
            })
            .expect("stat outcome");

        // Missing path is reported as FAIL in both dialects.
        let written = only_sent(&reply, Command::Wrte);
        assert_eq!(
            u32::from_le_bytes(written.payload[0..4].try_into().unwrap()),
            SyncId::Fail as u32
        );
    }

    #[test]
    fn sync_list_emits_dents_then_a_full_size_done() {
        let (mut session, device) = sync_stream();
        let request = sync_request(SyncId::ListV1, 7, b"/sdcard");
        let _ = sync_wrte(&mut session, device, &request);

        let reply = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::List(vec![crate::agent::FileEntry {
                    name: "a.txt".to_owned(),
                    stat: crate::agent::FileStat {
                        mode: 0o100644,
                        size: 3,
                        mtime: 9,
                    },
                }]),
            })
            .expect("list outcome");

        // Each dent and the terminator are separate WRTE messages; concatenate
        // them to check the stream a host would actually read.
        let mut written = BytesMut::new();
        for message in sent(&reply) {
            if message.command == Command::Wrte {
                written.extend_from_slice(&message.payload);
            }
        }

        assert_eq!(
            u32::from_le_bytes(written[0..4].try_into().unwrap()),
            SyncId::DentV1 as u32
        );
        // dent_v1 (20) + name (5) + done dent (20)
        assert_eq!(written.len(), 45);
        assert_eq!(
            u32::from_le_bytes(written[25..29].try_into().unwrap()),
            SyncId::Done as u32
        );
    }

    #[test]
    fn sync_recv_streams_data_then_done() {
        let (mut session, device) = sync_stream();
        let request = sync_request(SyncId::RecvV1, 11, b"/sdcard/a.txt");
        let effects = sync_wrte(&mut session, device, &request);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Agent {
                call: AgentCall::Recv(_),
                ..
            }
        )));

        let chunk = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::Chunk {
                    side: AgentSide::Stdout,
                    chunk: Bytes::from_static(b"abc"),
                },
            })
            .expect("recv chunk");
        let written = only_sent(&chunk, Command::Wrte);
        assert_eq!(
            u32::from_le_bytes(written.payload[0..4].try_into().unwrap()),
            SyncId::Data as u32
        );
        assert_eq!(&written.payload[8..], b"abc");

        let end = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::RecvEof,
            })
            .expect("recv eof");
        let written = only_sent(&end, Command::Wrte);
        assert_eq!(written.payload.len(), 8);
        assert_eq!(
            u32::from_le_bytes(written.payload[0..4].try_into().unwrap()),
            SyncId::Done as u32
        );
    }

    #[test]
    fn sync_send_pipes_data_and_acknowledges_the_commit() {
        let (mut session, device) = sync_stream();
        // adb v1 packs the mode into the path string.
        let request = sync_request(SyncId::SendV1, 17, b"/sdcard/x.jpg,420");
        let effects = sync_wrte(&mut session, device, &request);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Agent {
                call: AgentCall::Send(_),
                ..
            }
        )));

        let data = sync_request(SyncId::Data, 3, b"raw");
        let effects = sync_wrte(&mut session, device, &data);
        assert!(matches!(
            effects.as_slice(),
            [Effect::Pipe { chunk, .. }] if chunk.as_ref() == b"raw"
        ));

        let done = sync_request(SyncId::Done, 1_700_000_000, b"");
        let effects = sync_wrte(&mut session, device, &done);
        assert!(matches!(effects.as_slice(), [Effect::Eof { .. }]));

        let committed = session
            .on_event(InboundEvent::Agent {
                device,
                outcome: AgentOutcome::SendDone,
            })
            .expect("send outcome");
        let written = only_sent(&committed, Command::Wrte);
        assert_eq!(
            u32::from_le_bytes(written.payload[0..4].try_into().unwrap()),
            SyncId::Okay as u32
        );
    }

    #[test]
    fn sync_refuses_compression_and_paths_outside_the_policy() {
        let (mut session, device) = sync_stream();

        // v2 SEND with a compression flag: FAIL, and no agent call at all.
        let mut payload = b"/sdcard/x.jpg".to_vec();
        payload.extend_from_slice(&(SyncId::SendV2 as u32).to_le_bytes());
        payload.extend_from_slice(&420u32.to_le_bytes());
        payload.extend_from_slice(&2u32.to_le_bytes());
        let request = sync_request(SyncId::SendV2, 13, &payload);
        let effects = sync_wrte(&mut session, device, &request);

        assert!(effects
            .iter()
            .all(|effect| !matches!(effect, Effect::Agent { .. })));
        let written = only_sent(&effects, Command::Wrte);
        assert_eq!(
            u32::from_le_bytes(written.payload[0..4].try_into().unwrap()),
            SyncId::Fail as u32
        );

        // A path outside the configured roots never reaches the agent.
        let request = sync_request(SyncId::LstatV1, 11, b"/etc/passwd");
        let effects = sync_wrte(&mut session, device, &request);
        assert!(effects
            .iter()
            .all(|effect| !matches!(effect, Effect::Agent { .. })));
        assert_eq!(
            u32::from_le_bytes(
                only_sent(&effects, Command::Wrte).payload[0..4]
                    .try_into()
                    .unwrap()
            ),
            SyncId::Fail as u32
        );
    }

    #[test]
    fn admission_refusal_closes_only_that_stream() {
        let mut session = ready_session();
        let device = open(&mut session, "shell:ls");

        let effects = session
            .on_event(InboundEvent::AdmissionRefused {
                device,
                rejection: AdmissionRejection::GlobalStreamLimit { limit: 1 },
            })
            .expect("refusal");

        assert_eq!(only_sent(&effects, Command::Clse).arg0, device.0);
        assert_eq!(session.snapshot().open_streams, 0);
    }

    #[test]
    fn peer_eof_closes_every_stream_and_the_transport() {
        let mut session = ready_session();
        for service in ["shell:one", "shell:two"] {
            let device = open(&mut session, service);
            session
                .on_event(InboundEvent::Admitted { device })
                .expect("admission answer");
        }
        assert_eq!(session.snapshot().open_streams, 2);

        let effects = session.on_event(InboundEvent::PeerEof).expect("eof");

        let cancelled = effects
            .iter()
            .filter(|effect| matches!(effect, Effect::Cancel { .. }))
            .count();
        assert_eq!(cancelled, 2);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::CloseTransport {
                reason: CloseReason::PeerClosed
            }
        )));
        assert_eq!(session.snapshot().open_streams, 0);
    }

    #[test]
    fn shutdown_drains_open_streams_first() {
        let (mut session, device) = shell_stream("shell:ls");

        let draining = session.on_event(InboundEvent::Shutdown).expect("shutdown");
        assert!(draining.iter().any(|effect| matches!(
            effect,
            Effect::Transition {
                to: TransportPhase::Draining
            }
        )));

        let closed = session
            .on_event(frame(Command::Clse, HOST, device.0, b""))
            .expect("peer close");
        assert!(closed.iter().any(|effect| matches!(
            effect,
            Effect::CloseTransport {
                reason: CloseReason::ServerShutdown
            }
        )));
    }
}
