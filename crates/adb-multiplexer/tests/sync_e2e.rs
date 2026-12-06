//! End-to-end test of the `sync:` service over a real socket.
//!
//! The unit tests drive the reducer with hand-built requests; this test speaks the
//! actual wire protocol to a running daemon and a fake agent backed by a real
//! directory, so the joint between "bytes on the socket" and "file on disk" is
//! covered for stat, list, recv (pull) and send (push).

// A test may panic and unwrap: that is how a failed assertion reports itself.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use adb_multiplexer::agent::{
    AgentConnector, AgentEndpoint, AgentHealth, AgentPath, AgentPipe, DeviceAgent, ExecRequest,
    ExecSession, FileEntry, FileStat, RebootMode, RecvRequest, SendRequest,
};
use adb_multiplexer::config::{
    AgentConfig, AuthConfig, AuthMode, BackoffConfig, HandshakeConfig, IdentityConfig,
    InstanceConfig, LimitsConfig, ListenerConfig, MultiplexerConfig, PortRange, TcpListenerConfig,
    TransportSpec, UnixListenerConfig,
};
use adb_multiplexer::error::{AgentError, ConfigError};
use adb_multiplexer::facade::{AdbMultiplexer, Dependencies};
use adb_multiplexer::proto::auth::{AuthDecision, AuthKind, HostKeyVerifier};
use adb_multiplexer::proto::packet::{
    AdbFrameCodec, Command, FrameCodec, FrameConfig, Message, ADB_VERSION_SKIP_CHECKSUM,
};
use adb_multiplexer::proto::sync::SyncId;
use adb_multiplexer::registry::{
    catalog_from_config, DeviceProfileSummary, InstanceId, InstanceRecord, Serial, StaticRegistry,
};
use adb_multiplexer::session::admission::QuotaAdmission;
use adb_multiplexer::session::AdbSessionFactory;
use adb_multiplexer::telemetry::{NoopMetrics, TelemetryConfig};
use adb_multiplexer::transport::{AllowAllPolicy, SocketBinder};
use adb_multiplexer::BoxFuture;

// --- fake agent backed by a directory ---------------------------------------

/// Guest paths start with `/sdcard`; everything below is this temporary directory.
struct FsAgent {
    root: PathBuf,
    profile: DeviceProfileSummary,
    instance: InstanceId,
}

impl FsAgent {
    fn local(&self, wire_path: &str) -> PathBuf {
        let relative = wire_path
            .trim_start_matches("/sdcard")
            .trim_start_matches('/');
        if relative.is_empty() {
            self.root.clone()
        } else {
            self.root.join(relative)
        }
    }
}

fn stat_of(metadata: &std::fs::Metadata) -> FileStat {
    let mode = if metadata.is_dir() {
        0o755
    } else if metadata.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    let mtime = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_secs() as i64);

    FileStat {
        mode,
        size: metadata.len(),
        mtime,
    }
}

impl DeviceAgent for FsAgent {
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
                agent_version: "fs-test".to_owned(),
                protocol_version: 1,
                uptime: Duration::from_secs(1),
            })
        })
    }

    fn exec(&self, _request: ExecRequest) -> BoxFuture<'_, Result<ExecSession, AgentError>> {
        Box::pin(async { Err(AgentError::Io("exec is not part of this test".to_owned())) })
    }

    fn stat(&self, path: &AgentPath) -> BoxFuture<'_, Result<Option<FileStat>, AgentError>> {
        let local = self.local(path.as_str());
        Box::pin(async move {
            match tokio::fs::metadata(&local).await {
                Ok(metadata) => Ok(Some(stat_of(&metadata))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(AgentError::Io(error.to_string())),
            }
        })
    }

    fn list(&self, path: &AgentPath) -> BoxFuture<'_, Result<Vec<FileEntry>, AgentError>> {
        let local = self.local(path.as_str());
        Box::pin(async move {
            let mut directory = tokio::fs::read_dir(&local)
                .await
                .map_err(|error| AgentError::Io(error.to_string()))?;

            let mut entries = Vec::new();
            while let Some(entry) = directory
                .next_entry()
                .await
                .map_err(|error| AgentError::Io(error.to_string()))?
            {
                let metadata = entry
                    .metadata()
                    .await
                    .map_err(|error| AgentError::Io(error.to_string()))?;
                entries.push(FileEntry {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    stat: stat_of(&metadata),
                });
            }
            // Deterministic order: the host gets a stable listing.
            entries.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(entries)
        })
    }

    fn recv(&self, request: RecvRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        let local = self.local(request.path.as_str());
        Box::pin(async move {
            let mut file = tokio::fs::File::open(&local)
                .await
                .map_err(|error| AgentError::Io(error.to_string()))?;

            let (outbound, _outbound_rx) = mpsc::channel::<Bytes>(4);
            let (inbound_tx, inbound) = mpsc::channel::<Result<Bytes, AgentError>>(4);

            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    match file.read(&mut buffer).await {
                        Ok(0) => break,
                        Ok(read) => {
                            let chunk = Bytes::copy_from_slice(&buffer[..read]);
                            if inbound_tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                        Err(error) => {
                            let _ = inbound_tx
                                .send(Err(AgentError::Io(error.to_string())))
                                .await;
                            return;
                        }
                    }
                }
                // Dropping the sender is the EOF the driver turns into `DONE`.
            });

            Ok(AgentPipe { outbound, inbound })
        })
    }

    fn send(&self, request: SendRequest) -> BoxFuture<'_, Result<AgentPipe, AgentError>> {
        let local = self.local(request.path.as_str());
        Box::pin(async move {
            if let Some(parent) = local.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|error| AgentError::Io(error.to_string()))?;
            }

            let (outbound, mut outbound_rx) = mpsc::channel::<Bytes>(4);
            let (inbound_tx, inbound) = mpsc::channel::<Result<Bytes, AgentError>>(1);

            tokio::spawn(async move {
                let mut file = match tokio::fs::File::create(&local).await {
                    Ok(file) => file,
                    Err(error) => {
                        let _ = inbound_tx
                            .send(Err(AgentError::Io(error.to_string())))
                            .await;
                        return;
                    }
                };

                while let Some(chunk) = outbound_rx.recv().await {
                    if let Err(error) = file.write_all(&chunk).await {
                        let _ = inbound_tx
                            .send(Err(AgentError::Io(error.to_string())))
                            .await;
                        return;
                    }
                }

                if let Err(error) = file.flush().await {
                    let _ = inbound_tx
                        .send(Err(AgentError::Io(error.to_string())))
                        .await;
                    return;
                }
                drop(file);
                // Closing the inbound half after the file is on disk is the commit
                // signal the driver turns into `OKAY`.
            });

            Ok(AgentPipe { outbound, inbound })
        })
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

struct FsConnector {
    root: PathBuf,
    profile: DeviceProfileSummary,
}

impl AgentConnector for FsConnector {
    fn connect<'a>(
        &'a self,
        record: &'a InstanceRecord,
    ) -> BoxFuture<'a, Result<Arc<dyn DeviceAgent>, AgentError>> {
        Box::pin(async move {
            Ok(Arc::new(FsAgent {
                root: self.root.clone(),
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
                    start: 39200,
                    end: 39300,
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
            max_frame_bytes: 128 * 1024,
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
                max_len: 1024,
            },
            profile_store: std::env::temp_dir().join("profiles.db"),
        },
        telemetry: TelemetryConfig {
            service_name: "adb-multiplexer-sync-test".to_owned(),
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
            transport: TransportSpec::Tcp { port: 0 },
            profile: profile(),
            disabled: false,
            labels: BTreeMap::new(),
        }],
    }
}

// --- wire client ------------------------------------------------------------

struct SyncClient {
    stream: TcpStream,
    codec: AdbFrameCodec,
    /// Raw stream bytes for the ADB frame decoder.
    frames: BytesMut,
    /// Decoded sync payload bytes, waiting to be parsed.
    pending: BytesMut,
    host_id: u32,
    device_id: u32,
}

impl SyncClient {
    async fn connect(address: std::net::SocketAddr) -> Self {
        let mut stream = TcpStream::connect(address).await.expect("connect");
        let mut codec = AdbFrameCodec::new(FrameConfig {
            max_payload: 128 * 1024,
            protocol_version: ADB_VERSION_SKIP_CHECKSUM,
        });
        let mut frames = BytesMut::new();

        let cnxn = frame(
            &mut codec,
            Command::Cnxn,
            ADB_VERSION_SKIP_CHECKSUM,
            128 * 1024,
            Bytes::from_static(b"host::features=shell_v2,cmd\0"),
        );
        stream.write_all(&cnxn).await.expect("write cnxn");

        let challenge = read_frame(&mut codec, &mut stream, &mut frames).await;
        assert_eq!(challenge.command, Command::Auth);
        assert_eq!(challenge.arg0, AuthKind::Token as u32);

        let signature = frame(
            &mut codec,
            Command::Auth,
            AuthKind::Signature as u32,
            0,
            Bytes::from_static(&[0x5a; 32]),
        );
        stream.write_all(&signature).await.expect("write auth");

        let banner = read_frame(&mut codec, &mut stream, &mut frames).await;
        assert_eq!(banner.command, Command::Cnxn);

        // Open the file sync service.
        let open = frame(
            &mut codec,
            Command::Open,
            1,
            0,
            Bytes::from_static(b"sync:"),
        );
        stream.write_all(&open).await.expect("write open");

        let okay = tokio::time::timeout(
            Duration::from_secs(5),
            read_frame(&mut codec, &mut stream, &mut frames),
        )
        .await
        .expect("okay within timeout");
        assert_eq!(okay.command, Command::Okay);

        Self {
            stream,
            codec,
            frames,
            pending: BytesMut::new(),
            host_id: 1,
            device_id: okay.arg0,
        }
    }

    /// Send one sync request as the payload of a `WRTE` frame.
    async fn send_sync(&mut self, id: SyncId, argument: u32, payload: &[u8]) {
        let mut body = BytesMut::new();
        body.extend_from_slice(&(id as u32).to_le_bytes());
        body.extend_from_slice(&argument.to_le_bytes());
        body.extend_from_slice(payload);

        let message = frame(
            &mut self.codec,
            Command::Wrte,
            self.host_id,
            self.device_id,
            body.freeze(),
        );
        self.stream.write_all(&message).await.expect("write sync");
    }

    /// Ensure at least `count` bytes of sync payload are buffered.
    async fn fill(&mut self, count: usize) {
        while self.pending.len() < count {
            let message = tokio::time::timeout(
                Duration::from_secs(5),
                read_frame(&mut self.codec, &mut self.stream, &mut self.frames),
            )
            .await
            .expect("frame within timeout");

            match message.command {
                Command::Wrte => self.pending.extend_from_slice(&message.payload),
                Command::Clse => panic!("the daemon closed the stream early"),
                other => panic!("unexpected command {other:?}"),
            }
        }
    }

    async fn take(&mut self, count: usize) -> BytesMut {
        self.fill(count).await;
        self.pending.split_to(count)
    }

    async fn take_u32(&mut self) -> u32 {
        let bytes = self.take(4).await;
        u32::from_le_bytes(bytes.as_ref().try_into().expect("4 bytes"))
    }

    /// Read a `stat` reply (v1 layout: id, mode, size, mtime).
    async fn read_stat(&mut self) -> (u32, u32, u32) {
        let id = self.take_u32().await;
        assert_eq!(id, SyncId::LstatV1 as u32, "expected a v1 stat reply");
        let mode = self.take_u32().await;
        let size = self.take_u32().await;
        let _mtime = self.take_u32().await;
        (id, mode, size)
    }

    /// Read one directory entry, or `None` when the `DONE` dent arrives.
    ///
    /// `LIST` is terminated by a full-size dent struct whose id is `DONE`, not by a
    /// short status, so the terminator is the same width as a real entry.
    async fn read_dent(&mut self) -> Option<(String, u32)> {
        let id = self.take_u32().await;
        if id == SyncId::Done as u32 {
            let _mode = self.take_u32().await;
            let _size = self.take_u32().await;
            let _mtime = self.take_u32().await;
            let _name_len = self.take_u32().await;
            return None;
        }
        if id == SyncId::Fail as u32 {
            let len = self.take_u32().await as usize;
            let message = String::from_utf8_lossy(&self.take(len).await).into_owned();
            panic!("sync answered FAIL instead of a dent: {message}");
        }
        assert_eq!(id, SyncId::DentV1 as u32, "expected a dent");
        let mode = self.take_u32().await;
        let _size = self.take_u32().await;
        let _mtime = self.take_u32().await;
        let name_len = self.take_u32().await as usize;
        let name = self.take(name_len).await;
        Some((String::from_utf8(name.to_vec()).expect("utf8 name"), mode))
    }

    /// Read a `DATA` chunk; `None` means `DONE` terminated the transfer.
    async fn read_data(&mut self) -> Option<Vec<u8>> {
        let id = self.take_u32().await;
        match id {
            value if value == SyncId::Data as u32 => {
                let len = self.take_u32().await as usize;
                Some(self.take(len).await.to_vec())
            }
            value if value == SyncId::Done as u32 => {
                let _zero = self.take_u32().await;
                None
            }
            other => panic!("expected DATA, got {other:#x}"),
        }
    }

    /// Read `OKAY`, or the `FAIL` message.
    async fn read_status(&mut self) -> Result<(), String> {
        let id = self.take_u32().await;
        let len = self.take_u32().await as usize;
        let payload = self.take(len).await;
        match id {
            value if value == SyncId::Okay as u32 => Ok(()),
            value if value == SyncId::Fail as u32 => {
                Err(String::from_utf8_lossy(&payload).into_owned())
            }
            other => panic!("expected OKAY/FAIL, got {other:#x}"),
        }
    }
}

fn frame(
    codec: &mut AdbFrameCodec,
    command: Command,
    arg0: u32,
    arg1: u32,
    payload: Bytes,
) -> BytesMut {
    let mut buffer = BytesMut::new();
    codec
        .encode(
            &Message {
                command,
                arg0,
                arg1,
                payload,
            },
            &mut buffer,
        )
        .expect("encode");
    buffer
}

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

// --- the test ---------------------------------------------------------------

fn workspace_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "adb-mux-sync-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create root");
    root
}

#[tokio::test]
async fn sync_serves_stat_list_pull_and_push() {
    let root = workspace_root();
    std::fs::write(root.join("hello.txt"), b"hello sync").expect("seed file");
    std::fs::create_dir_all(root.join("nested")).expect("seed directory");

    let configuration = config();
    let records = catalog_from_config(&configuration.instances).expect("catalog");
    let registry = Arc::new(StaticRegistry::new(records).expect("registry"));

    let dependencies = Dependencies {
        registry,
        agents: Arc::new(FsConnector {
            root: root.clone(),
            profile: profile(),
        }),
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
    let address = match &daemon.listen_addrs()[0].bound {
        adb_multiplexer::transport::BoundAddr::Tcp(address) => *address,
        other => panic!("expected a TCP listener, got {other:?}"),
    };

    let handle = daemon.handle();
    let runner = tokio::spawn(async move { daemon.run().await });
    let mut client = SyncClient::connect(address).await;

    // --- stat --------------------------------------------------------------
    let path = b"/sdcard/hello.txt";
    client
        .send_sync(SyncId::LstatV1, path.len() as u32, path)
        .await;
    let (_, mode, size) = client.read_stat().await;
    assert_eq!(size, 10, "stat must report the real size");
    assert_eq!(mode & 0o777, 0o644, "stat must report the real mode");

    // --- list --------------------------------------------------------------
    let directory = b"/sdcard";
    client
        .send_sync(SyncId::ListV1, directory.len() as u32, directory)
        .await;

    let mut names = Vec::new();
    while let Some((name, _mode)) = client.read_dent().await {
        names.push(name);
    }
    assert_eq!(names, vec!["hello.txt".to_owned(), "nested".to_owned()]);

    // --- pull (recv) -------------------------------------------------------
    client
        .send_sync(SyncId::RecvV1, path.len() as u32, path)
        .await;
    let mut pulled = Vec::new();
    while let Some(chunk) = client.read_data().await {
        pulled.extend_from_slice(&chunk);
    }
    assert_eq!(pulled, b"hello sync");

    // --- push (send) -------------------------------------------------------
    let destination = "/sdcard/out/pushed.txt";
    // v1 packs "<path>,<mode>" into one string; the mode is decimal on the wire.
    let header = format!("{destination},{}", 0o100644);
    client
        .send_sync(SyncId::SendV1, header.len() as u32, header.as_bytes())
        .await;

    let payload = b"pushed through sync";
    client
        .send_sync(SyncId::Data, payload.len() as u32, payload)
        .await;
    client.send_sync(SyncId::Done, 0, b"").await;

    client.read_status().await.expect("push must commit");

    let written = std::fs::read(root.join("out").join("pushed.txt")).expect("pushed file");
    assert_eq!(
        written, payload,
        "the file must contain exactly the pushed bytes"
    );

    // The pushed file is visible to a subsequent stat through the same session.
    let pushed_path = b"/sdcard/out/pushed.txt";
    client
        .send_sync(SyncId::LstatV1, pushed_path.len() as u32, pushed_path)
        .await;
    let (_, _, pushed_size) = client.read_stat().await;
    assert_eq!(pushed_size, payload.len() as u32);

    // --- refusals ----------------------------------------------------------
    // Missing file: the agent says "not found", the daemon answers FAIL.
    let missing = b"/sdcard/nope.txt";
    client
        .send_sync(SyncId::LstatV1, missing.len() as u32, missing)
        .await;
    let id = client.take_u32().await;
    assert_eq!(id, SyncId::Fail as u32, "missing file must be a FAIL");
    let len = client.take_u32().await as usize;
    let message = String::from_utf8_lossy(&client.take(len).await).into_owned();
    assert!(
        message.to_lowercase().contains("not found") || message.to_lowercase().contains("no such"),
        "unexpected message: {message}"
    );

    // Path outside the policy: refused before the agent is ever asked.
    let outside = b"/etc/passwd";
    client
        .send_sync(SyncId::LstatV1, outside.len() as u32, outside)
        .await;
    assert_eq!(client.take_u32().await, SyncId::Fail as u32);
    let len = client.take_u32().await as usize;
    let _ = client.take(len).await;

    handle.shutdown().expect("shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(5), runner).await;
    let _ = std::fs::remove_dir_all(&root);
}

/// A directory that vanishes between `list` and `stat` is how a real device behaves
/// when an app deletes files concurrently; the daemon must answer FAIL, not hang.
#[tokio::test]
async fn sync_survives_a_vanishing_directory() {
    let root = workspace_root();
    std::fs::create_dir_all(root.join("gone")).expect("seed directory");

    let configuration = config();
    let records = catalog_from_config(&configuration.instances).expect("catalog");
    let registry = Arc::new(StaticRegistry::new(records).expect("registry"));

    let dependencies = Dependencies {
        registry,
        agents: Arc::new(FsConnector {
            root: root.clone(),
            profile: profile(),
        }),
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
    let address = match &daemon.listen_addrs()[0].bound {
        adb_multiplexer::transport::BoundAddr::Tcp(address) => *address,
        other => panic!("expected a TCP listener, got {other:?}"),
    };

    let handle = daemon.handle();
    let runner = tokio::spawn(async move { daemon.run().await });
    let mut client = SyncClient::connect(address).await;

    std::fs::remove_dir_all(root.join("gone")).expect("remove directory");

    let path = b"/sdcard/gone";
    client
        .send_sync(SyncId::ListV1, path.len() as u32, path)
        .await;
    assert_eq!(client.take_u32().await, SyncId::Fail as u32);

    handle.shutdown().expect("shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(5), runner).await;
    let _ = std::fs::remove_dir_all(&root);
}
