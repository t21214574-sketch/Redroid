//! End-to-end test of the daemon over a real loopback socket.
//!
//! This is the joint the unit tests cannot cover: `TcpListener` accept ->
//! frame decoding -> reducer -> agent RPC -> framed replies on the wire. The
//! agent is a fake, because the real one lives in another crate; everything
//! else is the production path.

// A test may panic and unwrap: that is how a failed assertion reports itself.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use adb_multiplexer::agent::{
    AgentConnector, AgentEndpoint, AgentHealth, AgentPath, AgentPipe, DeviceAgent, ExecEvent,
    ExecRequest, ExecSession, FileEntry, FileStat, RebootMode, RecvRequest, SendRequest, StdinOp,
};
use adb_multiplexer::config::{
    AuthConfig, AuthMode, BackoffConfig, HandshakeConfig, IdentityConfig, InstanceConfig,
    LimitsConfig, ListenerConfig, MultiplexerConfig, PortRange, TcpListenerConfig, TransportSpec,
    UnixListenerConfig,
};
use adb_multiplexer::error::{AgentError, ConfigError};
use adb_multiplexer::facade::{AdbMultiplexer, Dependencies};
use adb_multiplexer::proto::auth::{AuthDecision, AuthKind, HostKeyVerifier};
use adb_multiplexer::proto::packet::{
    AdbFrameCodec, Command, FrameCodec, FrameConfig, Message, ADB_VERSION_SKIP_CHECKSUM,
};
use adb_multiplexer::proto::shell::{ShellV2Codec, ShellV2Framer, ShellV2Op};
use adb_multiplexer::registry::{
    catalog_from_config, DeviceProfileSummary, InstanceRecord, StaticRegistry,
};
use adb_multiplexer::session::admission::QuotaAdmission;
use adb_multiplexer::session::AdbSessionFactory;
use adb_multiplexer::telemetry::{CorrelationId, NoopMetrics, TelemetryConfig};
use adb_multiplexer::transport::{AllowAllPolicy, SocketBinder};
use adb_multiplexer::BoxFuture;

// --- fake agent -------------------------------------------------------------

struct FakeAgent {
    profile: DeviceProfileSummary,
    instance: adb_multiplexer::registry::InstanceId,
}

impl DeviceAgent for FakeAgent {
    fn instance_id(&self) -> adb_multiplexer::registry::InstanceId {
        self.instance.clone()
    }

    fn profile(&self) -> &DeviceProfileSummary {
        &self.profile
    }

    fn health(&self) -> BoxFuture<'_, Result<AgentHealth, AgentError>> {
        Box::pin(async {
            Ok(AgentHealth {
                ready: true,
                agent_version: "test".to_owned(),
                protocol_version: 1,
                uptime: Duration::from_secs(1),
            })
        })
    }

    fn exec(&self, _request: ExecRequest) -> BoxFuture<'_, Result<ExecSession, AgentError>> {
        Box::pin(async {
            let (stdin, _stdin_rx) = tokio::sync::mpsc::channel::<StdinOp>(4);
            let (events, receiver) = tokio::sync::mpsc::channel::<ExecEvent>(4);

            tokio::spawn(async move {
                let _ = events
                    .send(ExecEvent::Stdout(Bytes::from_static(b"hello")))
                    .await;
                let _ = events
                    .send(ExecEvent::Exit(adb_multiplexer::agent::ExitStatus {
                        code: 0,
                        signal: None,
                    }))
                    .await;
            });

            Ok(ExecSession {
                stdin,
                events: receiver,
            })
        })
    }

    fn stat(&self, _path: &AgentPath) -> BoxFuture<'_, Result<Option<FileStat>, AgentError>> {
        Box::pin(async { Err(AgentError::Io("not used in this test".to_owned())) })
    }

    fn list(&self, _path: &AgentPath) -> BoxFuture<'_, Result<Vec<FileEntry>, AgentError>> {
        Box::pin(async { Err(AgentError::Io("not used in this test".to_owned())) })
    }

    fn recv(&self, _request: RecvRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        Box::pin(async { Err(AgentError::Io("not used in this test".to_owned())) })
    }

    fn send(&self, _request: SendRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        Box::pin(async { Err(AgentError::Io("not used in this test".to_owned())) })
    }

    fn open_service(
        &self,
        _name: &str,
        _params: &str,
    ) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        Box::pin(async { Err(AgentError::Io("not used in this test".to_owned())) })
    }

    fn reboot(&self, _mode: RebootMode) -> BoxFuture<'_, Result<(), AgentError>> {
        Box::pin(async { Ok(()) })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), AgentError>> {
        Box::pin(async { Ok(()) })
    }
}

struct FakeConnector {
    profile: DeviceProfileSummary,
}

impl AgentConnector for FakeConnector {
    fn connect<'a>(
        &'a self,
        record: &'a InstanceRecord,
    ) -> BoxFuture<'a, Result<Arc<dyn DeviceAgent>, AgentError>> {
        Box::pin(async move {
            Ok(Arc::new(FakeAgent {
                profile: self.profile.clone(),
                instance: record.instance_id.clone(),
            }) as Arc<dyn DeviceAgent>)
        })
    }
}

// --- fake host key verifier -------------------------------------------------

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

    fn reload(&self) -> Result<(), ConfigError> {
        Ok(())
    }
}

// --- fixtures ---------------------------------------------------------------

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
        build_fingerprint: "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys"
            .to_owned(),
        features: vec!["shell_v2".to_owned(), "cmd".to_owned()],
    }
}

fn config() -> MultiplexerConfig {
    MultiplexerConfig {
        listeners: ListenerConfig {
            tcp: TcpListenerConfig {
                enabled: true,
                bind_host: "127.0.0.1".parse().expect("loopback"),
                port_range: PortRange {
                    start: 39000,
                    end: 39100,
                },
            },
            unix: UnixListenerConfig {
                enabled: false,
                dir: std::env::temp_dir(),
                file_mode: 0o600,
                require_peer_uid: None,
            },
            accept_backlog: 64,
        },
        handshake: HandshakeConfig {
            timeout: Duration::from_secs(5),
            max_frame_bytes: 4096,
            protocol_version: ADB_VERSION_SKIP_CHECKSUM,
            extra_features: vec!["cmd".to_owned()],
        },
        auth: AuthConfig {
            mode: AuthMode::AcceptAll,
            allowlist: None,
            adb_keys_dir: None,
            max_attempts: 3,
            allow_insecure: true,
        },
        limits: LimitsConfig {
            global_streams: 32,
            per_instance_streams: 8,
            per_transport_streams: 4,
            admission_timeout: Duration::from_millis(200),
            stream_idle_timeout: None,
            sync_chunk_bytes: 65536,
            backpressure_bytes: 1_048_576,
            handshake_concurrency: 16,
        },
        agents: adb_multiplexer::config::AgentConfig {
            connect_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(5),
            health_interval: Duration::from_secs(10),
            backoff: BackoffConfig {
                initial: Duration::from_millis(100),
                max: Duration::from_secs(10),
                multiplier: 2.0,
                jitter: 0.1,
            },
            peer: None,
        },
        identity: IdentityConfig {
            serial_prefix: "farm-test-".to_owned(),
            path_policy: adb_multiplexer::agent::PathPolicy {
                roots: vec!["/sdcard".to_owned()],
                allow_symlinks: false,
                max_len: 4096,
            },
            profile_store: std::env::temp_dir().join("profiles.db"),
        },
        telemetry: TelemetryConfig {
            service_name: "adb-multiplexer-test".to_owned(),
            log_filter: "warn".to_owned(),
            json: false,
            trace_sample_ratio: 0.0,
            metrics_listen: None,
        },
        instances: vec![InstanceConfig {
            instance_id: adb_multiplexer::registry::InstanceId::new("mow02-001").expect("valid id"),
            serial: adb_multiplexer::registry::Serial::new("farm-test-001").expect("valid serial"),
            agent: AgentEndpoint::Tcp {
                addr: "127.0.0.1:1".to_owned(),
            },
            // Ephemeral port: the test reads the real address from the daemon.
            transport: TransportSpec::Tcp { port: 0 },
            profile: profile(),
            disabled: false,
            labels: BTreeMap::new(),
        }],
    }
}

fn boxed_frame(codec: &mut AdbFrameCodec, message: &Message) -> BytesMut {
    let mut buffer = BytesMut::new();
    codec.encode(message, &mut buffer).expect("encode");
    buffer
}

/// Read one frame, waiting for more bytes as needed.
async fn read_frame(
    codec: &mut AdbFrameCodec,
    stream: &mut TcpStream,
    buffer: &mut BytesMut,
) -> Message {
    loop {
        if let Some(message) = codec.decode(buffer).expect("decode") {
            return message;
        }
        let read = stream.read_buf(buffer).await.expect("read");
        assert!(read > 0, "peer closed the connection");
    }
}

#[tokio::test]
async fn daemon_serves_a_shell_stream_end_to_end() {
    let configuration = config();
    let records = catalog_from_config(&configuration.instances).expect("catalog");
    let registry = Arc::new(StaticRegistry::new(records).expect("registry"));

    let dependencies = Dependencies {
        registry: registry.clone(),
        agents: Arc::new(FakeConnector { profile: profile() }),
        sessions: Arc::new(AdbSessionFactory),
        admission: Arc::new(QuotaAdmission::new(Arc::new(configuration.limits.clone()))),
        access: Arc::new(AllowAllPolicy),
        transport: Arc::new(SocketBinder),
        host_keys: Arc::new(AcceptingKeys),
        metrics: Arc::new(NoopMetrics),
    };

    let daemon = AdbMultiplexer::bind(configuration, dependencies)
        .await
        .expect("bind");
    let addresses = daemon.listen_addrs();
    assert_eq!(addresses.len(), 1);
    let address = match &addresses[0].bound {
        adb_multiplexer::transport::BoundAddr::Tcp(address) => *address,
        other => panic!("expected a TCP listener, got {other:?}"),
    };

    let handle = daemon.handle();
    let runner = tokio::spawn(async move { daemon.run().await });

    // --- speak ADB to the daemon -------------------------------------------
    let mut stream = TcpStream::connect(address).await.expect("connect");
    let mut codec = AdbFrameCodec::new(FrameConfig {
        max_payload: 4096,
        protocol_version: ADB_VERSION_SKIP_CHECKSUM,
    });
    let mut buffer = BytesMut::new();

    let cnxn = boxed_frame(
        &mut codec,
        &Message {
            command: Command::Cnxn,
            arg0: ADB_VERSION_SKIP_CHECKSUM,
            arg1: 4096,
            payload: Bytes::from_static(b"host::features=shell_v2,cmd\0"),
        },
    );
    stream.write_all(&cnxn).await.expect("write cnxn");

    let challenge = read_frame(&mut codec, &mut stream, &mut buffer).await;
    assert_eq!(challenge.command, Command::Auth);
    assert_eq!(challenge.arg0, AuthKind::Token as u32);
    assert_eq!(challenge.payload.len(), 20);

    let signature = boxed_frame(
        &mut codec,
        &Message {
            command: Command::Auth,
            arg0: AuthKind::Signature as u32,
            arg1: 0,
            payload: Bytes::from_static(&[0xab; 32]),
        },
    );
    stream.write_all(&signature).await.expect("write auth");

    let banner = read_frame(&mut codec, &mut stream, &mut buffer).await;
    assert_eq!(banner.command, Command::Cnxn);
    let banner_text = std::str::from_utf8(&banner.payload).expect("utf8 banner");
    assert!(banner_text.starts_with("device::ro.product.name=panther"));

    // OPEN a v2 shell. `arg1` must be 0, `arg0` is the host's stream id.
    let open = boxed_frame(
        &mut codec,
        &Message {
            command: Command::Open,
            arg0: 1,
            arg1: 0,
            payload: Bytes::from_static(b"shell,v2:echo hello"),
        },
    );
    stream.write_all(&open).await.expect("write open");

    let okay = tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut codec, &mut stream, &mut buffer),
    )
    .await
    .expect("okay within timeout");
    assert_eq!(okay.command, Command::Okay);
    assert_eq!(okay.arg1, 1, "OKAY arg1 is the host stream id");
    let device_id = okay.arg0;

    let mut framer = ShellV2Framer::new(4096);
    let mut stdout = BytesMut::new();
    let mut exit_code = None;
    let mut closed = false;

    for _ in 0..10 {
        let message = tokio::time::timeout(
            Duration::from_secs(5),
            read_frame(&mut codec, &mut stream, &mut buffer),
        )
        .await
        .expect("frame within timeout");

        match message.command {
            Command::Wrte => {
                assert_eq!(message.arg0, device_id, "WRTE arg0 is our stream id");
                let mut payload = BytesMut::from(message.payload.as_ref());
                while let Some(frame) = framer.decode(&mut payload).expect("shell v2 frame") {
                    match frame.op {
                        ShellV2Op::Stdout => stdout.extend_from_slice(&frame.payload),
                        ShellV2Op::Exit => {
                            exit_code = Some(frame.payload.first().copied().unwrap_or(255))
                        }
                        other => panic!("unexpected shell_v2 frame {other:?}"),
                    }
                }
            }
            Command::Clse => {
                closed = true;
                break;
            }
            other => panic!("unexpected command {other:?}"),
        }
    }

    assert_eq!(stdout.as_ref(), b"hello");
    assert_eq!(exit_code, Some(0));
    assert!(closed, "the daemon must close the stream after EXIT");

    // --- shutdown ----------------------------------------------------------
    let health = handle.health();
    assert!(health.listeners >= 1);

    handle.shutdown().expect("shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(5), runner).await;
}

#[test]
fn correlation_id_is_usable_as_a_label() {
    let id = CorrelationId(uuid::Uuid::nil());
    assert_eq!(id.to_string(), "00000000-0000-0000-0000-000000000000");
}
