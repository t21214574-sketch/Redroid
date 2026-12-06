//! Host-facing transports: listeners, peer identity, admission hook.
//!
//! Two shapes exist because two consumers exist:
//!
//! * **Loopback TCP** (`127.0.0.1:<port>`) — the compatibility path. Stock
//!   `adb connect`, Appium, `scrcpy` and any tool that insists on its own
//!   `adb server` work unchanged. Port-to-serial mapping is published through
//!   [`crate::facade::MultiplexerHandle::serial_for_addr`].
//! * **Unix socket** — the managed path used by the control plane and the
//!   automation engine: the peer uid is checked with `SO_PEERCRED`, so access
//!   control does not depend on loopback trust.
//!
//! Neither listener ever touches a namespace: the container side is reached
//! through [`crate::agent::AgentConnector`].

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{ListenerConfig, PortRange, TransportSpec};
use crate::error::{AdmissionRejection, TransportError};
use crate::registry::{InstanceHealth, InstanceId, InstanceRecord, Serial};
use crate::{BoxFuture, MuxError};

/// Object-safe I/O stream on the accepted-connection path.
///
/// The blanket impl is pure plumbing; it exists so `Box<dyn AsyncReadWrite>`
/// is a single type instead of a four-trait bound repeated everywhere.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// Who connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// Effective uid of the peer process.
    pub uid: u32,
    /// Effective gid of the peer process.
    pub gid: u32,
    /// Peer pid where the kernel reports it (`SO_PEERCRED`), `0` for TCP.
    pub pid: i32,
    /// How the peer reached us.
    pub origin: PeerOrigin,
}

/// Connection origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerOrigin {
    /// Loopback TCP.
    LoopbackTcp {
        /// Peer address.
        addr: SocketAddr,
    },
    /// A unix socket.
    Unix {
        /// Socket path the peer connected to.
        path: PathBuf,
    },
}

/// Expected socket owner for `Unix` agent endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PeerExpectation {
    /// Expected uid.
    pub uid: u32,
    /// Expected gid.
    pub gid: u32,
}

/// Concrete address a listener was bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundAddr {
    /// TCP address, with the port the kernel actually assigned.
    Tcp(SocketAddr),
    /// Unix socket path.
    Unix(PathBuf),
}

impl BoundAddr {
    /// Human-readable form for logs and readiness output.
    pub fn display(&self) -> String {
        match self {
            Self::Tcp(addr) => addr.to_string(),
            Self::Unix(path) => path.display().to_string(),
        }
    }
}

/// One bound listener and the instance it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundTransport {
    /// Instance served by this listener.
    pub instance: InstanceId,
    /// Its serial, so the facade can publish the mapping.
    pub serial: Serial,
    /// Configured spec.
    pub spec: TransportSpec,
    /// Effective address.
    pub bound: BoundAddr,
}

/// An accepted connection, with identity resolved.
pub struct AcceptedConnection {
    /// The connection.
    pub stream: Box<dyn AsyncReadWrite>,
    /// Peer identity.
    pub peer: PeerInfo,
    /// Instance the listener serves.
    pub instance: InstanceId,
    /// Serial of that instance.
    pub serial: Serial,
}

/// One bound listener.
pub trait Listener: Send {
    /// Instance this listener serves.
    fn instance(&self) -> &InstanceId;

    /// Serial this listener serves, published for the `adb connect` mapping.
    fn serial(&self) -> &Serial;

    /// Configured spec this listener was created from.
    fn spec(&self) -> &TransportSpec;

    /// Effective address.
    fn bound(&self) -> &BoundAddr;

    /// Wait for the next connection.
    ///
    /// `Ok(None)` means the listener was closed during shutdown.
    ///
    /// # Errors
    ///
    /// [`TransportError::Accept`] on a transient accept failure,
    /// [`TransportError::PeerCredentialsUnavailable`] when a unix peer cannot be
    /// identified and the policy requires it.
    fn accept(&mut self) -> BoxFuture<'_, Result<Option<AcceptedConnection>, TransportError>>;
}

/// Binds every listener described by the catalog.
///
/// Implemented by the crate's transport module (step 3). It is a trait so tests
/// can substitute an in-memory transport and so the facade stays free of
/// `TcpListener` details.
pub trait TransportBinder: Send + Sync {
    /// Bind all instances; fails atomically — either every listener is up or
    /// none is, which keeps `readiness` honest under Kubernetes.
    ///
    /// Listener knobs arrive here rather than from the binder's own state: the
    /// binder is a stateless strategy, `bind_all` is the only call that reads
    /// addresses, and port allocation for `TcpAuto` is resolved at this point
    /// (sorted by instance id, so it is stable across restarts).
    ///
    /// # Errors
    ///
    /// [`MuxError::Transport`] with the failing instance in the message.
    fn bind_all<'a>(
        &'a self,
        records: &'a [InstanceRecord],
        listeners: &'a ListenerConfig,
    ) -> BoxFuture<'a, Result<Vec<Box<dyn Listener>>, MuxError>>;
}

/// Lease / tenancy decision, supplied by the control plane.
///
/// This is the only seam where "who may drive this instance" is decided. The
/// multiplexer never imports the lease manager: it calls this hook, so layer 4
/// stays free of layer-2 internals and vice versa.
pub trait AccessPolicy: Send + Sync {
    /// Authorise a peer for an instance before the handshake starts.
    ///
    /// # Errors
    ///
    /// [`AdmissionRejection::Unauthorized`] or
    /// [`AdmissionRejection::LeaseConflict`].
    fn authorize(&self, peer: &PeerInfo, record: &InstanceRecord)
        -> Result<(), AdmissionRejection>;
}

/// Admits every peer.
///
/// Correct only when the listener is loopback-only (`listeners.tcp.bind-host`) or
/// protected by `listeners.unix.require-peer-uid`. Production deployments
/// replace this with the control plane's lease-aware policy; the multiplexer
/// itself has no opinion about tenancy.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllPolicy;

impl AccessPolicy for AllowAllPolicy {
    fn authorize(
        &self,
        _peer: &PeerInfo,
        _record: &InstanceRecord,
    ) -> Result<(), AdmissionRejection> {
        Ok(())
    }
}

/// Binds real sockets: loopback TCP everywhere, unix sockets on unix hosts.
///
/// Ports for [`TransportSpec::TcpAuto`] are assigned in catalog order, skipping
/// explicitly requested ports, so the mapping is stable across restarts as long
/// as the catalog is stable — which is what `adb connect` scripts depend on.
#[derive(Debug, Default, Clone, Copy)]
pub struct SocketBinder;

impl TransportBinder for SocketBinder {
    fn bind_all<'a>(
        &'a self,
        records: &'a [InstanceRecord],
        listeners: &'a ListenerConfig,
    ) -> BoxFuture<'a, Result<Vec<Box<dyn Listener>>, MuxError>> {
        Box::pin(async move {
            let mut used: BTreeSet<u16> = BTreeSet::new();
            for record in records {
                if let TransportSpec::Tcp { port } = record.transport {
                    if port != 0 {
                        used.insert(port);
                    }
                }
            }

            let mut next_port = listeners.tcp.port_range.start;
            let mut bound: Vec<Box<dyn Listener>> = Vec::new();

            for record in records {
                if record.health == InstanceHealth::Disabled {
                    continue;
                }
                match &record.transport {
                    TransportSpec::Disabled => {}
                    TransportSpec::Tcp { port } => {
                        if listeners.tcp.enabled {
                            let listener =
                                TcpListener::bind(record, *port, listeners.tcp.bind_host).await?;
                            bound.push(Box::new(listener));
                        }
                    }
                    TransportSpec::TcpAuto => {
                        let port = allocate_port(&mut next_port, listeners.tcp.port_range, &used)?;
                        used.insert(port);
                        if listeners.tcp.enabled {
                            let listener =
                                TcpListener::bind(record, port, listeners.tcp.bind_host).await?;
                            bound.push(Box::new(listener));
                        }
                    }
                    TransportSpec::Unix { path } => {
                        bound.push(bind_unix(record, path, listeners).await?);
                    }
                }
            }

            Ok(bound)
        })
    }
}

/// Next free port in the configured range.
fn allocate_port(
    next: &mut u16,
    range: PortRange,
    used: &BTreeSet<u16>,
) -> Result<u16, TransportError> {
    let mut candidate = (*next).max(range.start);
    loop {
        if candidate > range.end {
            return Err(TransportError::PortRangeExhausted {
                start: range.start,
                end: range.end,
            });
        }
        if !used.contains(&candidate) {
            *next = candidate.saturating_add(1);
            return Ok(candidate);
        }
        candidate = candidate.saturating_add(1);
    }
}

/// Loopback TCP listener: the compatibility path for stock `adb`, Appium, scrcpy.
pub struct TcpListener {
    instance: InstanceId,
    serial: Serial,
    spec: TransportSpec,
    inner: tokio::net::TcpListener,
    bound: BoundAddr,
}

impl TcpListener {
    /// Bind `host:port`; port `0` asks the kernel for an ephemeral port and the
    /// effective address is reported back through [`Listener::bound`].
    async fn bind(
        record: &InstanceRecord,
        port: u16,
        host: std::net::IpAddr,
    ) -> Result<Self, TransportError> {
        let inner = tokio::net::TcpListener::bind((host, port))
            .await
            .map_err(|source| TransportError::Bind {
                addr: format!("{host}:{port}"),
                source,
            })?;
        let bound = BoundAddr::Tcp(inner.local_addr().map_err(TransportError::Io)?);

        Ok(Self {
            instance: record.instance_id.clone(),
            serial: record.serial.clone(),
            spec: record.transport.clone(),
            inner,
            bound,
        })
    }
}

impl Listener for TcpListener {
    fn instance(&self) -> &InstanceId {
        &self.instance
    }

    fn serial(&self) -> &Serial {
        &self.serial
    }

    fn spec(&self) -> &TransportSpec {
        &self.spec
    }

    fn bound(&self) -> &BoundAddr {
        &self.bound
    }

    fn accept(&mut self) -> BoxFuture<'_, Result<Option<AcceptedConnection>, TransportError>> {
        Box::pin(async move {
            let (stream, addr) = self.inner.accept().await.map_err(TransportError::Accept)?;

            Ok(Some(AcceptedConnection {
                stream: Box::new(stream),
                peer: PeerInfo {
                    // Loopback TCP carries no kernel-attested identity; the
                    // address is the identity, which is why production binds
                    // 127.0.0.1 and uses the unix transport for anything else.
                    uid: 0,
                    gid: 0,
                    pid: 0,
                    origin: PeerOrigin::LoopbackTcp { addr },
                },
                instance: self.instance.clone(),
                serial: self.serial.clone(),
            }))
        })
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    use super::*;

    /// Unix socket listener: the managed path used by the control plane.
    pub struct UnixListener {
        instance: InstanceId,
        serial: Serial,
        spec: TransportSpec,
        inner: tokio::net::UnixListener,
        bound: BoundAddr,
        expected_uid: Option<u32>,
    }

    impl UnixListener {
        /// Clear a stale socket, bind, then restrict the file mode.
        pub async fn bind(
            record: &InstanceRecord,
            path: &Path,
            listeners: &ListenerConfig,
        ) -> Result<Self, TransportError> {
            let addr = path.display().to_string();
            let bind_error = |source: std::io::Error| TransportError::Bind {
                addr: addr.clone(),
                source,
            };

            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(bind_error)?;
            }
            clear_stale_socket(path).map_err(bind_error)?;

            let inner = tokio::net::UnixListener::bind(path).map_err(bind_error)?;
            std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode(listeners.unix.file_mode),
            )
            .map_err(bind_error)?;

            Ok(Self {
                instance: record.instance_id.clone(),
                serial: record.serial.clone(),
                spec: record.transport.clone(),
                inner,
                bound: BoundAddr::Unix(path.to_path_buf()),
                expected_uid: listeners.unix.require_peer_uid,
            })
        }
    }

    /// Decide what to do with an existing path before binding.
    ///
    /// A crashed daemon leaves its socket file behind, and binding over it fails
    /// with `EADDRINUSE`; so a socket nobody listens on is removed. Two cases must
    /// not be papered over, hence the explicit errors:
    ///
    /// * a path that is not a socket — deleting it would destroy somebody's file;
    /// * a socket someone is listening on — deleting it would leave the running
    ///   daemon unreachable instead of reporting the conflict.
    fn clear_stale_socket(path: &Path) -> std::io::Result<()> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };

        if !metadata.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "refusing to replace a path that is not a unix socket",
            ));
        }

        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "another process is listening on this socket",
            )),
            Err(_) => std::fs::remove_file(path),
        }
    }

    impl Listener for UnixListener {
        fn instance(&self) -> &InstanceId {
            &self.instance
        }

        fn serial(&self) -> &Serial {
            &self.serial
        }

        fn spec(&self) -> &TransportSpec {
            &self.spec
        }

        fn bound(&self) -> &BoundAddr {
            &self.bound
        }

        fn accept(&mut self) -> BoxFuture<'_, Result<Option<AcceptedConnection>, TransportError>> {
            Box::pin(async move {
                loop {
                    let (stream, _addr) =
                        self.inner.accept().await.map_err(TransportError::Accept)?;
                    let credentials = match stream.peer_cred() {
                        Ok(credentials) => credentials,
                        Err(error) => {
                            if self.expected_uid.is_some() {
                                return Err(TransportError::PeerCredentialsUnavailable(
                                    "SO_PEERCRED failed for a unix connection",
                                ));
                            }
                            let _ = error;
                            continue;
                        }
                    };

                    if let Some(expected) = self.expected_uid {
                        if expected != credentials.uid() {
                            // Refuse this connection but keep accepting: one
                            // unauthorised local process must not stop the farm.
                            tracing::warn!(
                                socket = %self.bound.display(),
                                expected_uid = expected,
                                actual_uid = credentials.uid(),
                                "rejected unix peer with an unexpected uid"
                            );
                            continue;
                        }
                    }

                    let path = match &self.bound {
                        BoundAddr::Unix(path) => path.clone(),
                        BoundAddr::Tcp(_) => PathBuf::new(),
                    };

                    return Ok(Some(AcceptedConnection {
                        stream: Box::new(stream),
                        peer: PeerInfo {
                            uid: credentials.uid(),
                            gid: credentials.gid(),
                            pid: credentials.pid().unwrap_or(0),
                            origin: PeerOrigin::Unix { path },
                        },
                        instance: self.instance.clone(),
                        serial: self.serial.clone(),
                    }));
                }
            })
        }
    }
}

#[cfg(unix)]
use unix_impl::UnixListener;

#[cfg(unix)]
async fn bind_unix(
    record: &InstanceRecord,
    path: &Path,
    listeners: &ListenerConfig,
) -> Result<Box<dyn Listener>, MuxError> {
    Ok(Box::new(UnixListener::bind(record, path, listeners).await?))
}

#[cfg(not(unix))]
async fn bind_unix(
    _record: &InstanceRecord,
    path: &Path,
    _listeners: &ListenerConfig,
) -> Result<Box<dyn Listener>, MuxError> {
    // Windows has no unix sockets in this crate's transport; the API stays honest
    // instead of failing later with a confusing i/o error.
    tracing::warn!(path = %path.display(), "unix transport requested on a non-unix host");
    Err(MuxError::UnsupportedOs {
        what: "unix socket transport",
    })
}
