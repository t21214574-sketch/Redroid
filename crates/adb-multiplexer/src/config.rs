//! Configuration: YAML document + `ADBMUX_*` environment overrides.
//!
//! Precedence is `defaults <- YAML <- environment`. There is no other source of
//! truth: listening addresses, ports, timeouts, limits, path policy and the
//! instance catalog all arrive from here, so no threshold or path is hardcoded
//! in code.
//!
//! Secrets (proxy credentials, agent tokens) are **not** part of this document;
//! they are read by the component that owns them, from the secret store.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::agent::{AgentEndpoint, PathPolicy};
use crate::error::ConfigError;
use crate::registry::{DeviceProfileSummary, InstanceId, Serial};
use crate::telemetry::TelemetryConfig;
use crate::transport::PeerExpectation;

/// Default environment prefix for overrides.
pub const ENV_PREFIX_DEFAULT: &str = "ADBMUX";

/// Where the document lives and which environment prefix applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSpec {
    /// Path to the YAML document.
    pub path: PathBuf,
    /// Prefix of override variables, conventionally `ADBMUX`.
    pub env_prefix: String,
}

/// Root document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MultiplexerConfig {
    /// Host-facing listeners.
    pub listeners: ListenerConfig,
    /// Handshake budget and protocol knobs.
    pub handshake: HandshakeConfig,
    /// Host-key policy.
    pub auth: AuthConfig,
    /// Quotas and backpressure.
    pub limits: LimitsConfig,
    /// Agent dial policy.
    pub agents: AgentConfig,
    /// Identity and path policy.
    pub identity: IdentityConfig,
    /// Observability.
    pub telemetry: TelemetryConfig,
    /// The catalog itself (static mode) or the seed set (dynamic mode).
    pub instances: Vec<InstanceConfig>,
}

/// Listener configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ListenerConfig {
    /// Loopback TCP listeners, one port per instance.
    pub tcp: TcpListenerConfig,
    /// Unix socket listeners, one socket per instance.
    pub unix: UnixListenerConfig,
    /// `listen(2)` backlog.
    pub accept_backlog: u32,
}

/// Loopback TCP listener configuration (the compatibility path for stock `adb`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TcpListenerConfig {
    /// Enable TCP listeners.
    pub enabled: bool,
    /// Address to bind; loopback only unless an operator explicitly says otherwise.
    pub bind_host: IpAddr,
    /// Port range used for auto-assigned ports.
    pub port_range: PortRange,
}

/// Inclusive port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PortRange {
    /// First port.
    pub start: u16,
    /// Last port.
    pub end: u16,
}

/// Unix socket listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UnixListenerConfig {
    /// Enable unix listeners.
    pub enabled: bool,
    /// Directory holding `<serial>.sock`; created with `file_mode`.
    pub dir: PathBuf,
    /// Socket file mode, e.g. `0o600`.
    pub file_mode: u32,
    /// Require this uid on the peer; `None` disables the check (dev only).
    pub require_peer_uid: Option<u32>,
}

/// Handshake configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HandshakeConfig {
    /// Budget for CNXN + AUTH + response.
    #[serde(with = "duration_serde")]
    pub timeout: Duration,
    /// Largest payload accepted from a peer.
    pub max_frame_bytes: usize,
    /// Protocol version advertised in CNXN (checksum behaviour follows it).
    pub protocol_version: u32,
    /// Extra features appended to the profile's feature list.
    pub extra_features: Vec<String>,
}

/// Host-key policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AuthConfig {
    /// Which keys are accepted.
    pub mode: AuthMode,
    /// File with one `sha256:…` fingerprint per line (`mode: allowlist`).
    pub allowlist: Option<PathBuf>,
    /// Directory of `*.pub` keys (`mode: adb-keys-file`).
    pub adb_keys_dir: Option<PathBuf>,
    /// AUTH round-trips before the transport is closed.
    pub max_attempts: u8,
    /// Explicit opt-in for [`AuthMode::AcceptAll`].
    ///
    /// Defaults to `false` so an insecure mode cannot be enabled by editing only
    /// one line; `validate()` refuses `accept-all` without it.
    #[serde(default)]
    pub allow_insecure: bool,
}

/// Host-key acceptance mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    /// Accept any key. Explicitly opt-in, logged once at `warn` per listener.
    AcceptAll,
    /// Accept keys whose fingerprint is listed in `allowlist`.
    Allowlist,
    /// Accept keys present in an `adb_keys_dir` directory, like `adbd`.
    AdbKeysFile,
}

/// Quotas and backpressure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct LimitsConfig {
    /// Streams across the whole daemon.
    pub global_streams: u32,
    /// Streams per instance (all transports of that instance).
    pub per_instance_streams: u32,
    /// Streams per single transport connection.
    pub per_transport_streams: u32,
    /// How long an `OPEN` may wait for a permit before it is refused.
    #[serde(with = "duration_serde")]
    pub admission_timeout: Duration,
    /// Idle stream is closed after this; `None` disables.
    #[serde(default, with = "duration_serde::option")]
    pub stream_idle_timeout: Option<Duration>,
    /// Payload chunk used for sync transfers.
    pub sync_chunk_bytes: usize,
    /// Per-stream queued bytes before the guest is throttled.
    pub backpressure_bytes: usize,
    /// Concurrent handshakes; bounds file descriptors under a connect storm.
    pub handshake_concurrency: u32,
}

/// Agent dial policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AgentConfig {
    /// Socket connect budget.
    #[serde(with = "duration_serde")]
    pub connect_timeout: Duration,
    /// Default per-RPC budget.
    #[serde(with = "duration_serde")]
    pub request_timeout: Duration,
    /// Probe interval for [`crate::agent::DeviceAgent::health`].
    #[serde(with = "duration_serde")]
    pub health_interval: Duration,
    /// Reconnect schedule after a disconnect.
    pub backoff: BackoffConfig,
    /// Expected socket owner for `Unix` endpoints (`SO_PEERCRED`).
    pub peer: Option<PeerExpectation>,
}

/// Exponential backoff with jitter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BackoffConfig {
    /// First delay.
    #[serde(with = "duration_serde")]
    pub initial: Duration,
    /// Delay ceiling.
    #[serde(with = "duration_serde")]
    pub max: Duration,
    /// Growth factor, `> 1.0`.
    pub multiplier: f32,
    /// Jitter fraction of the delay, `0.0..=1.0`.
    pub jitter: f32,
}

/// Identity and path policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct IdentityConfig {
    /// Prefix for generated serials, e.g. `farm-mow02-`.
    pub serial_prefix: String,
    /// Guest path policy for ADB sync/shell paths.
    pub path_policy: PathPolicy,
    /// SQLite profile database owned by layer 5 (read-only here).
    pub profile_store: PathBuf,
}

/// One instance entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InstanceConfig {
    /// Instance identity.
    pub instance_id: InstanceId,
    /// ADB serial.
    pub serial: Serial,
    /// Agent endpoint.
    pub agent: AgentEndpoint,
    /// Host-facing endpoint.
    pub transport: TransportSpec,
    /// Device identity for the banner.
    pub profile: DeviceProfileSummary,
    /// Disabled instances stay in the catalog but accept no sessions.
    ///
    /// Inverted on purpose: the default `false` means a missing key can never
    /// silently disable a production instance.
    #[serde(default)]
    pub disabled: bool,
    /// Labels for grouping and lease policy.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Host-facing endpoint of one instance.
///
/// Internally tagged (`type:`) rather than serde's default YAML representation,
/// which would turn this into `!tcp-auto` and similar tags an operator cannot
/// guess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TransportSpec {
    /// Fixed loopback port.
    Tcp {
        /// Port to bind.
        port: u16,
    },
    /// Port assigned from `listeners.tcp.port-range`; stable across restarts
    /// because assignment is sorted by instance id.
    TcpAuto,
    /// Unix socket at an explicit path.
    Unix {
        /// Socket path.
        path: PathBuf,
    },
    /// No host-facing listener (instance reachable only through the API).
    Disabled,
}

/// Load and validate the configuration.
///
/// Precedence is `defaults <- YAML <- environment`. Environment overrides use the
/// configured prefix plus `__` as the path separator, with dashes replacing
/// underscores inside a key:
///
/// ```text
/// ADBMUX__LIMITS__GLOBAL_STREAMS=2048   ->  limits.global-streams = 2048
/// ADBMUX__AUTH__MODE=allowlist          ->  auth.mode = "allowlist"
/// ```
///
/// Values are parsed as YAML scalars, so `true`, `2048` and `2s` all work. The
/// `instances` catalog is deliberately not overridable: it is the inventory, not
/// a tuning knob, and partial overrides would silently desynchronise serials.
///
/// # Errors
///
/// [`ConfigError::Read`], [`ConfigError::Yaml`], [`ConfigError::Env`] and
/// [`ConfigError::Invariant`] (see [`validate`] for the invariant list).
pub fn load(spec: &ConfigSpec) -> Result<MultiplexerConfig, ConfigError> {
    let environment: Vec<(String, String)> = std::env::vars().collect();
    load_with_env(spec, &environment)
}

/// [`load`] with the environment injected, so tests never mutate the process
/// environment (that would be a data race against other tests).
pub(crate) fn load_with_env(
    spec: &ConfigSpec,
    environment: &[(String, String)],
) -> Result<MultiplexerConfig, ConfigError> {
    let text = std::fs::read_to_string(&spec.path).map_err(|source| ConfigError::Read {
        path: spec.path.clone(),
        source,
    })?;
    let mut document: serde_yaml::Value =
        serde_yaml::from_str(&text).map_err(|source| ConfigError::Yaml {
            path: spec.path.clone(),
            source,
        })?;

    apply_env_overrides(&mut document, &spec.env_prefix, environment)?;

    let config: MultiplexerConfig =
        serde_yaml::from_value(document).map_err(|source| ConfigError::Yaml {
            path: spec.path.clone(),
            source,
        })?;

    validate(&config)?;
    Ok(config)
}

/// Apply `PREFIX__PATH__TO__KEY=value` overrides to the parsed document.
fn apply_env_overrides(
    document: &mut serde_yaml::Value,
    prefix: &str,
    environment: &[(String, String)],
) -> Result<(), ConfigError> {
    let marker = format!("{prefix}__");
    let mut overrides: Vec<&(String, String)> = environment
        .iter()
        .filter(|(name, _)| name.starts_with(&marker))
        .collect();
    // Deterministic order: an override must not depend on the OS enumeration.
    overrides.sort_by(|left, right| left.0.cmp(&right.0));

    for (name, raw) in overrides {
        let path = &name[marker.len()..];
        if path.is_empty() {
            return Err(ConfigError::Env {
                variable: name.clone(),
                detail: "empty override path".to_owned(),
            });
        }

        let keys: Vec<String> = path
            .split("__")
            .map(|segment| segment.to_ascii_lowercase().replace('_', "-"))
            .collect();

        if keys.first().map(String::as_str) == Some("instances") {
            return Err(ConfigError::Env {
                variable: name.clone(),
                detail: "the instance catalog is not overridable through the environment"
                    .to_owned(),
            });
        }

        let value: serde_yaml::Value =
            serde_yaml::from_str(raw).map_err(|error| ConfigError::Env {
                variable: name.clone(),
                detail: error.to_string(),
            })?;

        insert_at(document, &keys, value).map_err(|detail| ConfigError::Env {
            variable: name.clone(),
            detail,
        })?;
    }

    Ok(())
}

/// Write `value` at `keys`, creating intermediate mappings.
///
/// Recursive on purpose: an iterative `&mut` walk trips the borrow checker on the
/// "reassign the cursor to a value derived from itself" pattern.
fn insert_at(
    node: &mut serde_yaml::Value,
    keys: &[String],
    value: serde_yaml::Value,
) -> Result<(), String> {
    let Some((head, tail)) = keys.split_first() else {
        *node = value;
        return Ok(());
    };

    if !node.is_mapping() {
        *node = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    }
    let serde_yaml::Value::Mapping(mapping) = node else {
        return Err(format!("{head:?}: parent is not a mapping"));
    };

    let key = serde_yaml::Value::String(head.clone());
    if !mapping.contains_key(&key) {
        mapping.insert(
            key.clone(),
            serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
        );
    }
    let child = mapping
        .get_mut(&key)
        .ok_or_else(|| format!("{head:?}: cannot descend"))?;

    insert_at(child, tail, value)
}

/// Check the documented invariants of a loaded document.
///
/// Invariants (each has its own test):
/// 1. `serial` and `instance_id` are unique across `instances`.
/// 2. Explicit `transport.port` values are unique and inside
///    `listeners.tcp.port-range`.
/// 3. `TcpAuto` count does not exceed the range size.
/// 4. `per_transport_streams <= per_instance_streams <= global_streams`.
/// 5. `auth.mode = allowlist` requires `auth.allowlist`;
///    `auth.mode = adb-keys-file` requires `auth.adb_keys_dir`;
///    `auth.mode = accept-all` requires `auth.allow_insecure`.
/// 6. `agents.peer` is mandatory when any instance uses `Unix` endpoints and
///    `listeners.unix.require_peer_uid` is `None`.
/// 7. `identity.path_policy.roots` is non-empty and every root is absolute.
/// 8. `backpressure_bytes >= sync_chunk_bytes`.
/// 9. `handshake.max_frame_bytes >= 4096` (the protocol minimum) and
///    `handshake.protocol_version >= A_VERSION_MIN`.
///
/// # Errors
///
/// [`ConfigError::Invariant`] naming the violated field path.
pub fn validate(config: &MultiplexerConfig) -> Result<(), ConfigError> {
    let invariant = |field: &str, detail: String| ConfigError::Invariant {
        field: field.to_owned(),
        detail,
    };

    // 1 — identity is the routing key, so a duplicate silently steals traffic.
    let mut serials: BTreeSet<&str> = BTreeSet::new();
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    for (index, instance) in config.instances.iter().enumerate() {
        if !serials.insert(instance.serial.as_str()) {
            return Err(invariant(
                &format!("instances[{index}].serial"),
                format!("duplicate serial {:?}", instance.serial.as_str()),
            ));
        }
        if !ids.insert(instance.instance_id.as_str()) {
            return Err(invariant(
                &format!("instances[{index}].instance-id"),
                format!("duplicate instance id {:?}", instance.instance_id.as_str()),
            ));
        }
    }

    // 2/3 — listeners must be bindable.
    let range = config.listeners.tcp.port_range;
    if range.start > range.end {
        return Err(invariant(
            "listeners.tcp.port-range",
            format!("start {} is greater than end {}", range.start, range.end),
        ));
    }
    let mut fixed_ports: BTreeSet<u16> = BTreeSet::new();
    let mut auto_ports = 0usize;
    for (index, instance) in config.instances.iter().enumerate() {
        match instance.transport {
            // Port 0 means "let the kernel choose": it is the documented way to
            // run a daemon on an ephemeral port (tests, `--dev`), so it is exempt
            // from both the range and the uniqueness rule.
            TransportSpec::Tcp { port: 0 } => {}
            TransportSpec::Tcp { port } => {
                if port < range.start || port > range.end {
                    return Err(invariant(
                        &format!("instances[{index}].transport.tcp.port"),
                        format!("{port} is outside {}..={}", range.start, range.end),
                    ));
                }
                if !fixed_ports.insert(port) {
                    return Err(invariant(
                        &format!("instances[{index}].transport.tcp.port"),
                        format!("port {port} is assigned to more than one instance"),
                    ));
                }
            }
            TransportSpec::TcpAuto => auto_ports += 1,
            TransportSpec::Unix { .. } | TransportSpec::Disabled => {}
        }
    }
    let range_size = usize::from(range.end - range.start) + 1;
    if auto_ports + fixed_ports.len() > range_size {
        return Err(invariant(
            "listeners.tcp.port-range",
            format!(
                "{auto_ports} auto ports plus {} fixed ports exceed {range_size} available ports",
                fixed_ports.len()
            ),
        ));
    }

    // 4 — quotas must nest, otherwise the tighter limit is a lie.
    if config.limits.per_transport_streams > config.limits.per_instance_streams
        || config.limits.per_instance_streams > config.limits.global_streams
    {
        return Err(invariant(
            "limits",
            "require per-transport-streams <= per-instance-streams <= global-streams".to_owned(),
        ));
    }
    if config.limits.global_streams == 0
        || config.limits.handshake_concurrency == 0
        || config.limits.sync_chunk_bytes == 0
    {
        return Err(invariant(
            "limits",
            "global-streams, handshake-concurrency and sync-chunk-bytes must be non-zero"
                .to_owned(),
        ));
    }
    if config.limits.backpressure_bytes < config.limits.sync_chunk_bytes {
        return Err(invariant(
            "limits.backpressure-bytes",
            format!(
                "{} is smaller than sync-chunk-bytes {}",
                config.limits.backpressure_bytes, config.limits.sync_chunk_bytes
            ),
        ));
    }

    // 5 — an auth mode without its key source fails open or fails shut; both are
    // worse than refusing to start.
    match config.auth.mode {
        AuthMode::Allowlist => {
            if config
                .auth
                .allowlist
                .as_deref()
                .map_or(true, |path| path.as_os_str().is_empty())
            {
                return Err(invariant(
                    "auth.allowlist",
                    "required when auth.mode = allowlist".to_owned(),
                ));
            }
        }
        AuthMode::AdbKeysFile => {
            if config
                .auth
                .adb_keys_dir
                .as_deref()
                .map_or(true, |path| path.as_os_str().is_empty())
            {
                return Err(invariant(
                    "auth.adb-keys-dir",
                    "required when auth.mode = adb-keys-file".to_owned(),
                ));
            }
        }
        AuthMode::AcceptAll => {
            if !config.auth.allow_insecure {
                return Err(invariant(
                    "auth.mode",
                    "accept-all is refused unless auth.allow-insecure = true".to_owned(),
                ));
            }
        }
    }

    // 6 — without peer credentials a unix agent socket is reachable by any local
    // process, which defeats per-instance isolation.
    let uses_unix_agent = config
        .instances
        .iter()
        .any(|instance| matches!(instance.agent, AgentEndpoint::Unix { .. }));
    if uses_unix_agent
        && config.agents.peer.is_none()
        && config.listeners.unix.require_peer_uid.is_none()
    {
        return Err(invariant(
            "agents.peer",
            "required when an instance uses a unix agent endpoint and \
             listeners.unix.require-peer-uid is unset"
                .to_owned(),
        ));
    }

    // 7 — the path policy is the only guard between ADB and the guest filesystem.
    if config.identity.path_policy.roots.is_empty() {
        return Err(invariant(
            "identity.path-policy.roots",
            "at least one guest root is required".to_owned(),
        ));
    }
    for root in &config.identity.path_policy.roots {
        if !root.starts_with('/') {
            return Err(invariant(
                "identity.path-policy.roots",
                format!("{root:?} is not an absolute guest path"),
            ));
        }
    }
    if config.identity.path_policy.max_len == 0 {
        return Err(invariant(
            "identity.path-policy.max-len",
            "must be greater than zero".to_owned(),
        ));
    }

    // 9 — a frame limit below the protocol minimum breaks every real peer.
    if config.handshake.max_frame_bytes < ADB_MAX_PAYLOAD_MIN {
        return Err(invariant(
            "handshake.max-frame-bytes",
            format!(
                "{} is below the protocol minimum {ADB_MAX_PAYLOAD_MIN}",
                config.handshake.max_frame_bytes
            ),
        ));
    }
    if config.handshake.protocol_version < crate::proto::packet::ADB_VERSION_MIN {
        return Err(invariant(
            "handshake.protocol-version",
            format!(
                "0x{:08x} is below the minimum 0x{:08x}",
                config.handshake.protocol_version,
                crate::proto::packet::ADB_VERSION_MIN
            ),
        ));
    }
    if config.auth.max_attempts == 0 {
        return Err(invariant(
            "auth.max-attempts",
            "must be greater than zero".to_owned(),
        ));
    }

    Ok(())
}

/// Smallest frame limit the protocol still calls valid (`adbd`'s USB payload).
const ADB_MAX_PAYLOAD_MIN: usize = 4096;

/// `Duration` fields as `500ms` / `5s` / `2m` / `1h`, or a bare integer of
/// milliseconds.
///
/// Written by hand instead of pulling `humantime-serde`: the grammar is six
/// lines, and the error text has to name the field for an operator to fix it.
mod duration_serde {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Text(String),
        Millis(u64),
    }

    pub fn serialize<S>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("{}ms", value.as_millis()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Repr::deserialize(deserializer)? {
            Repr::Millis(millis) => Ok(Duration::from_millis(millis)),
            Repr::Text(text) => parse_duration(&text).map_err(serde::de::Error::custom),
        }
    }

    /// Parse `500`, `500ms`, `5s`, `2m`, `1h`; a bare number means milliseconds.
    pub(super) fn parse_duration(raw: &str) -> Result<Duration, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("empty duration".to_owned());
        }

        let (number, scale) = if let Some(number) = raw.strip_suffix("ms") {
            (number, 1.0)
        } else if let Some(number) = raw.strip_suffix('s') {
            (number, 1_000.0)
        } else if let Some(number) = raw.strip_suffix('m') {
            (number, 60_000.0)
        } else if let Some(number) = raw.strip_suffix('h') {
            (number, 3_600_000.0)
        } else {
            (raw, 1.0)
        };

        let value: f64 = number
            .trim()
            .parse()
            .map_err(|_| format!("{raw:?} is not a number with a unit (ms, s, m, h)"))?;
        if !value.is_finite() || value < 0.0 {
            return Err(format!("{raw:?} must be a finite, non-negative duration"));
        }

        Duration::try_from_secs_f64(value * scale / 1_000.0)
            .map_err(|_| format!("{raw:?} is out of range"))
    }

    /// Adapter for `Option<Duration>` fields, where `null` means "disabled".
    pub mod option {
        use std::time::Duration;

        use serde::{Deserialize, Deserializer, Serializer};

        use super::{parse_duration, Repr};

        pub fn serialize<S>(value: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            match value {
                Some(duration) => serializer.serialize_str(&format!("{}ms", duration.as_millis())),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
        where
            D: Deserializer<'de>,
        {
            match Option::<Repr>::deserialize(deserializer)? {
                Some(Repr::Millis(millis)) => Ok(Some(Duration::from_millis(millis))),
                Some(Repr::Text(text)) => parse_duration(&text)
                    .map(Some)
                    .map_err(serde::de::Error::custom),
                None => Ok(None),
            }
        }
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

    use super::*;
    use crate::registry::{InstanceId, Serial};

    /// Full, valid document. Doubles as the reference example of every key.
    const DOCUMENT: &str = r#"
listeners:
  tcp:
    enabled: true
    bind-host: 127.0.0.1
    port-range:
      start: 39000
      end: 39100
  unix:
    enabled: true
    dir: /run/redroid-farm/adb
    file-mode: 384
    require-peer-uid: 1001
  accept-backlog: 256
handshake:
  timeout: 5s
  max-frame-bytes: 4096
  protocol-version: 16777217
  extra-features:
    - cmd
    - abb
auth:
  mode: allowlist
  allowlist: /etc/redroid-farm/adb-keys.txt
  max-attempts: 3
limits:
  global-streams: 1024
  per-instance-streams: 16
  per-transport-streams: 8
  admission-timeout: 2s
  stream-idle-timeout: 300s
  sync-chunk-bytes: 65536
  backpressure-bytes: 1048576
  handshake-concurrency: 64
agents:
  connect-timeout: 2s
  request-timeout: 30s
  health-interval: 10s
  backoff:
    initial: 200ms
    max: 30s
    multiplier: 2.0
    jitter: 0.2
  peer:
    uid: 0
    gid: 0
identity:
  serial-prefix: farm-mow02-
  path-policy:
    roots:
      - /sdcard
      - /data/local/tmp
    allow-symlinks: false
    max-len: 4096
  profile-store: /var/lib/redroid-farm/profiles.db
telemetry:
  service-name: adb-multiplexer
  log-filter: info
  json: true
  trace-sample-ratio: 0.1
  metrics-listen: 0.0.0.0:9100
instances:
  - instance-id: mow02-001
    serial: farm-mow02-001
    agent:
      type: unix
      path: /run/redroid-farm/agent/001.sock
    transport:
      type: tcp-auto
    profile:
      manufacturer: Google
      brand: google
      model: Pixel 7
      device: panther
      product: panther
      hardware: panther
      board: panther
      abi: arm64-v8a
      sdk: 34
      release: "14"
      build-id: UQ1A.240205.002
      build-fingerprint: google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys
      features:
        - shell_v2
        - stat_v2
"#;

    fn document() -> MultiplexerConfig {
        serde_yaml::from_str(DOCUMENT).expect("sample document must match the schema")
    }

    fn second_instance(base: &mut MultiplexerConfig) -> &mut InstanceConfig {
        let mut second = base.instances[0].clone();
        second.serial = Serial::new("farm-mow02-002").unwrap();
        second.instance_id = InstanceId::new("mow02-002").unwrap();
        base.instances.push(second);
        base.instances.last_mut().unwrap()
    }

    fn invariant_field(error: ConfigError) -> String {
        match error {
            ConfigError::Invariant { field, .. } => field,
            other => panic!("expected an invariant violation, got {other:?}"),
        }
    }

    #[test]
    fn sample_document_matches_the_schema() {
        let config = document();

        assert_eq!(config.handshake.timeout, Duration::from_secs(5));
        assert_eq!(
            config.limits.stream_idle_timeout,
            Some(Duration::from_secs(300))
        );
        assert_eq!(config.agents.backoff.initial, Duration::from_millis(200));
        assert_eq!(config.handshake.protocol_version, 0x0100_0001);
        assert_eq!(config.instances.len(), 1);
        assert_eq!(config.instances[0].serial.as_str(), "farm-mow02-001");
        assert_eq!(config.telemetry.trace_sample_ratio, 0.1);
    }

    #[test]
    fn sample_document_is_valid() {
        validate(&document()).expect("the reference document must satisfy every invariant");
    }

    #[test]
    fn rejects_duplicate_identity() {
        let mut config = document();
        config.instances.push(config.instances[0].clone());
        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "instances[1].serial"
        );

        let mut config = document();
        let first_serial = config.instances[0].serial.clone();
        let second = second_instance(&mut config);
        second.serial = first_serial;
        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "instances[1].serial"
        );
    }

    #[test]
    fn rejects_duplicate_instance_id() {
        let mut config = document();
        let first_id = config.instances[0].instance_id.clone();
        let second = second_instance(&mut config);
        second.instance_id = first_id;

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "instances[1].instance-id"
        );
    }

    #[test]
    fn rejects_ports_outside_the_range_or_reused() {
        let mut config = document();
        config.instances[0].transport = TransportSpec::Tcp { port: 30000 };
        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "instances[0].transport.tcp.port"
        );

        let mut config = document();
        config.instances[0].transport = TransportSpec::Tcp { port: 39005 };
        second_instance(&mut config).transport = TransportSpec::Tcp { port: 39005 };
        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "instances[1].transport.tcp.port"
        );
    }

    #[test]
    fn rejects_more_auto_ports_than_the_range_holds() {
        let mut config = document();
        config.listeners.tcp.port_range = PortRange {
            start: 39000,
            end: 39000,
        };
        config.instances[0].transport = TransportSpec::TcpAuto;
        second_instance(&mut config).transport = TransportSpec::TcpAuto;

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "listeners.tcp.port-range"
        );
    }

    #[test]
    fn rejects_reversed_port_range() {
        let mut config = document();
        config.listeners.tcp.port_range = PortRange {
            start: 39100,
            end: 39000,
        };

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "listeners.tcp.port-range"
        );
    }

    #[test]
    fn rejects_quota_nesting_violations() {
        let mut config = document();
        config.limits.per_transport_streams = 64;

        assert_eq!(invariant_field(validate(&config).unwrap_err()), "limits");
    }

    #[test]
    fn rejects_backpressure_smaller_than_a_chunk() {
        let mut config = document();
        config.limits.backpressure_bytes = 1024;

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "limits.backpressure-bytes"
        );
    }

    #[test]
    fn rejects_frame_limit_below_the_protocol_minimum() {
        let mut config = document();
        config.handshake.max_frame_bytes = 1024;

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "handshake.max-frame-bytes"
        );
    }

    #[test]
    fn rejects_allowlist_mode_without_a_key_file() {
        let mut config = document();
        config.auth.allowlist = None;

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "auth.allowlist"
        );
    }

    #[test]
    fn accept_all_needs_an_explicit_opt_in() {
        let mut config = document();
        config.auth.mode = AuthMode::AcceptAll;
        config.auth.allowlist = None;
        assert_eq!(invariant_field(validate(&config).unwrap_err()), "auth.mode");

        config.auth.allow_insecure = true;
        validate(&config).expect("explicit opt-in must be accepted");
    }

    #[test]
    fn unix_agents_require_peer_credentials() {
        let mut config = document();
        config.agents.peer = None;
        config.listeners.unix.require_peer_uid = None;
        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "agents.peer"
        );

        config.listeners.unix.require_peer_uid = Some(1001);
        validate(&config).expect("a listener-level uid check is enough");
    }

    #[test]
    fn rejects_relative_path_roots() {
        let mut config = document();
        config.identity.path_policy.roots = vec!["sdcard".to_owned()];

        assert_eq!(
            invariant_field(validate(&config).unwrap_err()),
            "identity.path-policy.roots"
        );
    }

    #[test]
    fn applies_environment_overrides() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        std::fs::write(&path, DOCUMENT).unwrap();
        let spec = ConfigSpec {
            path,
            env_prefix: "ADBMUX".to_owned(),
        };
        let environment = vec![
            (
                "ADBMUX__LIMITS__GLOBAL_STREAMS".to_owned(),
                "2048".to_owned(),
            ),
            ("ADBMUX__AUTH__MODE".to_owned(), "adb-keys-file".to_owned()),
            (
                "ADBMUX__AUTH__ADB_KEYS_DIR".to_owned(),
                "/etc/redroid-farm/keys".to_owned(),
            ),
            ("UNRELATED__KEY".to_owned(), "1".to_owned()),
        ];

        let loaded = load_with_env(&spec, &environment).unwrap();

        assert_eq!(loaded.limits.global_streams, 2048);
        assert_eq!(loaded.auth.mode, AuthMode::AdbKeysFile);
        assert_eq!(
            loaded.auth.adb_keys_dir.as_deref(),
            Some(std::path::Path::new("/etc/redroid-farm/keys"))
        );
    }

    #[test]
    fn refuses_environment_override_of_the_catalog() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        std::fs::write(&path, DOCUMENT).unwrap();
        let spec = ConfigSpec {
            path,
            env_prefix: "ADBMUX".to_owned(),
        };
        let environment = vec![(
            "ADBMUX__INSTANCES__0__SERIAL".to_owned(),
            "stolen".to_owned(),
        )];

        let error = load_with_env(&spec, &environment).unwrap_err();

        assert!(matches!(error, ConfigError::Env { .. }));
    }

    #[test]
    fn parses_human_durations() {
        assert_eq!(
            duration_serde::parse_duration("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            duration_serde::parse_duration("5s").unwrap(),
            Duration::from_secs(5)
        );
        assert_eq!(
            duration_serde::parse_duration("2m").unwrap(),
            Duration::from_secs(120)
        );
        assert_eq!(
            duration_serde::parse_duration("1h").unwrap(),
            Duration::from_secs(3_600)
        );
        assert_eq!(
            duration_serde::parse_duration("750").unwrap(),
            Duration::from_millis(750)
        );
        assert_eq!(
            duration_serde::parse_duration("0.5s").unwrap(),
            Duration::from_millis(500)
        );
        assert!(duration_serde::parse_duration("").is_err());
        assert!(duration_serde::parse_duration("abc").is_err());
        assert!(duration_serde::parse_duration("-5s").is_err());
    }
}
