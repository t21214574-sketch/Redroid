//! End-to-end test over a real unix socket.
//!
//! Exists because the unix listener is `#[cfg(unix)]`: on Windows it is not even
//! compiled, so nothing else in the suite proves it works. This test checks the
//! whole joint — path binding, file mode, peer-uid policy, frame decoding, the
//! reducer and the agent RPC — on the platform where it actually ships.

#![cfg(unix)]
// A test may panic and unwrap: that is how a failed assertion reports itself.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use adb_multiplexer::agent::{
    AgentConnector, AgentEndpoint, AgentHealth, AgentPath, AgentPipe, DeviceAgent, ExecEvent,
    ExecRequest, ExecSession, FileEntry, FileStat, RebootMode, RecvRequest, SendRequest, StdinOp,
};
use adb_multiplexer::config::{
    AgentConfig, AuthConfig, AuthMode, BackoffConfig, HandshakeConfig, IdentityConfig,
    InstanceConfig, LimitsConfig, ListenerConfig, MultiplexerConfig, PortRange, TcpListenerConfig,
    TransportSpec, UnixListenerConfig,
};
use adb_multiplexer::error::{AgentError, ConfigError, MuxError, TransportError};
use adb_multiplexer::facade::{AdbMultiplexer, Dependencies};
use adb_multiplexer::proto::auth::{AuthDecision, AuthKind, HostKeyVerifier};
use adb_multiplexer::proto::packet::{
    AdbFrameCodec, Command, FrameCodec, FrameConfig, Message, ADB_VERSION_SKIP_CHECKSUM,
};
use adb_multiplexer::proto::shell::{ShellV2Codec, ShellV2Framer, ShellV2Op};
use adb_multiplexer::registry::{
    catalog_from_config, DeviceProfileSummary, InstanceId, InstanceRecord, Serial, StaticRegistry,
};
use adb_multiplexer::session::admission::QuotaAdmission;
use adb_multiplexer::session::AdbSessionFactory;
use adb_multiplexer::telemetry::{NoopMetrics, TelemetryConfig};
use adb_multiplexer::transport::{AllowAllPolicy, BoundAddr, SocketBinder};
use adb_multiplexer::BoxFuture;

// --- fake agent -------------------------------------------------------------

struct FakeAgent {
    profile: DeviceProfileSummary,
    instance: InstanceId,
}

impl DeviceAgent for FakeAgent {
    fn instance_id(&self) -> InstanceId {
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

/// Current uid, read the portable way: the crate forbids `unsafe`, so `libc::getuid`
/// is not available to a test either.
fn current_uid() -> u32 {
    let output = std::process::Command::new("id")
        .arg("-u")
        .output()
        .expect("execute id -u");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("numeric uid")
}

fn socket_path(tag: &str) -> PathBuf {
    // Tagged per test: tests run in parallel inside one process, and a shared path
    // would make them delete each other's sockets.
    let path = std::env::temp_dir().join(format!("adb-mux-unix-{}-{tag}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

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

fn config(path: PathBuf) -> MultiplexerConfig {
    MultiplexerConfig {
        listeners: ListenerConfig {
            tcp: TcpListenerConfig {
                enabled: false,
                bind_host: "127.0.0.1".parse().expect("loopback"),
                port_range: PortRange {
                    start: 39000,
                    end: 39100,
                },
            },
            unix: UnixListenerConfig {
                enabled: true,
                dir: std::env::temp_dir(),
                file_mode: 0o600,
                // The peer is this very process, so the accept-time uid policy is
                // exercised for real instead of being skipped.
                require_peer_uid: Some(current_uid()),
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
        agents: AgentConfig {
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
            service_name: "adb-multiplexer-unix-test".to_owned(),
            log_filter: "warn".to_owned(),
            json: false,
            trace_sample_ratio: 0.0,
            metrics_listen: None,
        },
        instances: vec![InstanceConfig {
            instance_id: InstanceId::new("mow02-001").expect("valid id"),
            serial: Serial::new("farm-test-001").expect("valid serial"),
            agent: AgentEndpoint::Tcp {
                addr: "127.0.0.1:1".to_owned(),
            },
            transport: TransportSpec::Unix { path },
            profile: profile(),
            disabled: false,
            labels: BTreeMap::new(),
        }],
    }
}

// --- wire helpers -----------------------------------------------------------

fn boxed_frame(codec: &mut AdbFrameCodec, message: &Message) -> BytesMut {
    let mut buffer = BytesMut::new();
    codec.encode(message, &mut buffer).expect("encode");
    buffer
}

async fn read_frame<S>(codec: &mut AdbFrameCodec, stream: &mut S, buffer: &mut BytesMut) -> Message
where
    S: AsyncRead + Unpin,
{
    loop {
        if let Some(message) = codec.decode(buffer).expect("decode") {
            return message;
        }
        let read = stream.read_buf(buffer).await.expect("read");
        assert!(read > 0, "peer closed the connection");
    }
}

/// Dependencies for a daemon that only needs the transport and a fake agent.
fn dependencies(configuration: &MultiplexerConfig) -> Dependencies {
    let records = catalog_from_config(&configuration.instances).expect("catalog");
    let registry = Arc::new(StaticRegistry::new(records).expect("registry"));

    Dependencies {
        registry,
        agents: Arc::new(FakeConnector { profile: profile() }),
        sessions: Arc::new(AdbSessionFactory),
        admission: Arc::new(QuotaAdmission::new(Arc::new(configuration.limits.clone()))),
        access: Arc::new(AllowAllPolicy),
        transport: Arc::new(SocketBinder),
        host_keys: Arc::new(AcceptingKeys),
        metrics: Arc::new(NoopMetrics),
    }
}

#[tokio::test]
async fn daemon_serves_a_shell_over_a_unix_socket() {
    let path = socket_path("shell");
    let configuration = config(path.clone());
    let daemon = AdbMultiplexer::bind(configuration.clone(), dependencies(&configuration))
        .await
        .expect("bind unix listener");
    let listeners = daemon.listen_addrs();
    assert_eq!(listeners.len(), 1);
    match &listeners[0].bound {
        BoundAddr::Unix(bound) => assert_eq!(bound, &path),
        other => panic!("expected a unix listener, got {other:?}"),
    }

    // The socket must exist and be private to its owner.
    let metadata = std::fs::metadata(&path).expect("socket metadata");
    assert!(
        metadata.file_type().is_socket(),
        "the bound path must be a socket"
    );
    let mode = metadata.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode = {mode:o}, want 600");

    let handle = daemon.handle();
    let runner = tokio::spawn(async move { daemon.run().await });

    // --- speak ADB over the unix socket ------------------------------------
    let mut stream = UnixStream::connect(&path).await.expect("connect unix");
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

    let signature = boxed_frame(
        &mut codec,
        &Message {
            command: Command::Auth,
            arg0: AuthKind::Signature as u32,
            arg1: 0,
            payload: Bytes::from_static(&[0xcd; 32]),
        },
    );
    stream.write_all(&signature).await.expect("write auth");

    let banner = read_frame(&mut codec, &mut stream, &mut buffer).await;
    assert_eq!(banner.command, Command::Cnxn);
    let banner_text = std::str::from_utf8(&banner.payload).expect("utf8 banner");
    assert!(banner_text.starts_with("device::"));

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
                assert_eq!(message.arg0, device_id);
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

    handle.shutdown().expect("shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(5), runner).await;
    let _ = std::fs::remove_file(&path);
}

/// A crashed daemon leaves its socket file behind. Binding again must work, because
/// otherwise one unclean exit makes the instance permanently unstartable.
#[tokio::test]
async fn bind_replaces_a_stale_socket() {
    let path = socket_path("stale");

    let seed = std::os::unix::net::UnixListener::bind(&path).expect("seed socket");
    drop(seed);
    let seeded = std::fs::symlink_metadata(&path).expect("stale socket metadata");
    assert!(seeded.file_type().is_socket(), "seed must be a socket");

    let configuration = config(path.clone());
    let daemon = AdbMultiplexer::bind(configuration.clone(), dependencies(&configuration))
        .await
        .expect("bind over a stale socket");
    let bound = std::fs::symlink_metadata(&path).expect("bound socket metadata");
    assert!(bound.file_type().is_socket());
    let mode = bound.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode = {mode:o}, want 600");

    daemon.handle().shutdown().expect("shutdown");
    let _ = std::fs::remove_file(&path);
}

/// A socket somebody is listening on belongs to a live daemon: stealing it would
/// leave that daemon unreachable, so the bind must fail loudly instead.
#[tokio::test]
async fn bind_refuses_to_steal_a_live_socket() {
    let path = socket_path("live");
    let live = std::os::unix::net::UnixListener::bind(&path).expect("live listener");

    let configuration = config(path.clone());
    let error =
        match AdbMultiplexer::bind(configuration.clone(), dependencies(&configuration)).await {
            Ok(_) => panic!("binding over a live socket must fail"),
            Err(error) => error,
        };
    match error {
        MuxError::Transport(TransportError::Bind { source, .. }) => {
            assert_eq!(
                source.kind(),
                std::io::ErrorKind::AddrInUse,
                "unexpected source: {source}"
            );
        }
        other => panic!("unexpected error {other:?}"),
    }

    // The live listener still owns its socket.
    assert!(live.local_addr().is_ok());
    assert!(std::fs::symlink_metadata(&path).is_ok());
    drop(live);
    let _ = std::fs::remove_file(&path);
}

/// A regular file at the socket path is somebody's data, not a leftover: refuse and
/// leave it untouched rather than deleting it on the way to `bind`.
#[tokio::test]
async fn bind_refuses_to_delete_a_regular_file() {
    let path = socket_path("file");
    std::fs::write(&path, b"important").expect("write a regular file");

    let configuration = config(path.clone());
    let error =
        match AdbMultiplexer::bind(configuration.clone(), dependencies(&configuration)).await {
            Ok(_) => panic!("binding over a regular file must fail"),
            Err(error) => error,
        };
    match error {
        MuxError::Transport(TransportError::Bind { source, .. }) => {
            assert_eq!(
                source.kind(),
                std::io::ErrorKind::AlreadyExists,
                "unexpected source: {source}"
            );
        }
        other => panic!("unexpected error {other:?}"),
    }

    assert_eq!(
        std::fs::read(&path).expect("file still there"),
        b"important",
        "the file must not be deleted"
    );
    let _ = std::fs::remove_file(&path);
}
