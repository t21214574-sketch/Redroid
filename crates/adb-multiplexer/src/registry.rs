//! Instance catalog: serial <-> instance mapping, health and identity.
//!
//! The registry is the only place where "which container is `farm-mow-07`" is
//! answered. It is a trait because the catalog is static on a single host
//! (loaded from YAML) but dynamic under Kubernetes (populated by a watcher);
//! the multiplexer must not care which one it was given.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::agent::AgentEndpoint;
use crate::config::{InstanceConfig, TransportSpec};
use crate::error::RegistryError;

/// Stable identity of one container inside the farm.
///
/// Charset `[a-z0-9][a-z0-9._-]{0,63}` (1..=64 bytes): safe as a directory name,
/// a metric label and a Kubernetes resource suffix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InstanceId(String);

impl InstanceId {
    /// Validate and wrap.
    ///
    /// # Errors
    ///
    /// [`RegistryError::InvalidInstanceId`] on charset/length violation.
    pub fn new(raw: impl Into<String>) -> Result<Self, RegistryError> {
        let value = raw.into();
        match instance_id_violation(&value) {
            Some(detail) => Err(RegistryError::InvalidInstanceId { value, detail }),
            None => Ok(Self(value)),
        }
    }

    /// Borrow the id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Charset/length rule for [`InstanceId`], shared by the constructor and the
/// catalog builder.
fn instance_id_violation(value: &str) -> Option<&'static str> {
    if value.len() > 64 {
        return Some("longer than 64 bytes");
    }
    let bytes = value.as_bytes();
    let Some(&first) = bytes.first() else {
        return Some("must not be empty");
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Some("must start with a lowercase ASCII letter or a digit");
    }
    if !bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    }) {
        return Some("allowed characters are a-z, 0-9, '.', '_' and '-'");
    }
    None
}

/// The serial an ADB peer addresses the instance by.
///
/// This is the value the automation engine and the control plane use for
/// routing; it is stable for the lifetime of the instance and independent of the
/// loopback port the transport happens to listen on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Serial(String);

impl Serial {
    /// Validate and wrap.
    ///
    /// # Errors
    ///
    /// [`RegistryError::InvalidSerial`] on charset/length violation.
    pub fn new(raw: impl Into<String>) -> Result<Self, RegistryError> {
        let value = raw.into();
        match serial_violation(&value) {
            Some(detail) => Err(RegistryError::InvalidSerial { value, detail }),
            None => Ok(Self(value)),
        }
    }

    /// Borrow the serial.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Charset/length rule for [`Serial`].
///
/// `:` is allowed because loopback transports are addressed as `127.0.0.1:port`
/// and the serial must be usable both as a display name and inside `-s`.
fn serial_violation(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        return Some("must not be empty");
    }
    if value.len() > 127 {
        return Some("longer than 127 bytes");
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        return Some("allowed characters are A-Z, a-z, 0-9, '.', '_', ':' and '-'");
    }
    None
}

/// Health of one instance as seen by the multiplexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstanceHealth {
    /// No probe has run yet.
    Unknown,
    /// Agent answered the last probe; new sessions are admitted.
    Ready,
    /// Agent is reachable but degraded (slow probes, protocol skew).
    Degraded,
    /// Agent is unreachable; existing sessions get closed, new ones refused.
    Unreachable,
    /// Operator disabled the instance.
    Disabled,
}

/// The subset of the device profile the ADB banner needs.
///
/// Filled from the layer-5 profile database (SQLite); the multiplexer never
/// generates these values itself. Every field maps to a documented ADB banner
/// key, so a mismatch is a profile bug, not a protocol bug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DeviceProfileSummary {
    /// `ro.product.manufacturer`.
    pub manufacturer: String,
    /// `ro.product.brand`.
    pub brand: String,
    /// `ro.product.model`.
    pub model: String,
    /// `ro.product.device`.
    pub device: String,
    /// `ro.product.name`.
    pub product: String,
    /// `ro.hardware`.
    pub hardware: String,
    /// `ro.product.board`.
    pub board: String,
    /// `ro.product.cpu.abi`.
    pub abi: String,
    /// `ro.build.version.sdk`.
    pub sdk: u32,
    /// `ro.build.version.release`.
    pub release: String,
    /// `ro.build.id`.
    pub build_id: String,
    /// `ro.build.fingerprint`.
    pub build_fingerprint: String,
    /// Advertised ADB features (`shell_v2`, `cmd`, `abb`, ...).
    pub features: Vec<String>,
}

/// A fully resolved instance: identity, transport and policy inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InstanceRecord {
    /// Instance identity.
    pub instance_id: InstanceId,
    /// ADB serial.
    pub serial: Serial,
    /// Where to dial the agent.
    pub agent: AgentEndpoint,
    /// Host-facing listening endpoint for this instance.
    pub transport: TransportSpec,
    /// Device identity for the ADB banner.
    pub profile: DeviceProfileSummary,
    /// Current health.
    pub health: InstanceHealth,
    /// Free-form labels for grouping and lease policies.
    pub labels: BTreeMap<String, String>,
}

/// Catalog change, delivered to subscribers.
///
/// `Added` carries an [`Arc`] rather than the record itself: a
/// [`tokio::sync::broadcast`] clone happens once per subscriber, and an
/// `InstanceRecord` is ~440 bytes of strings. Sharing it costs a refcount bump
/// and also keeps the profile identical across subscribers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryEvent {
    /// Instance added to the catalog.
    Added(Arc<InstanceRecord>),
    /// Instance removed; its listeners must be closed.
    Removed(InstanceId),
    /// Health transitioned.
    HealthChanged {
        /// Which instance.
        instance: InstanceId,
        /// New health.
        health: InstanceHealth,
    },
}

/// Read model of the catalog.
pub trait InstanceRegistry: Send + Sync {
    /// Resolve by ADB serial.
    fn by_serial(&self, serial: &Serial) -> Option<InstanceRecord>;

    /// Resolve by instance id.
    fn by_id(&self, id: &InstanceId) -> Option<InstanceRecord>;

    /// Snapshot of the whole catalog.
    fn all(&self) -> Vec<InstanceRecord>;

    /// Publish a health transition; no-op when the instance is unknown.
    fn set_health(&self, instance: &InstanceId, health: InstanceHealth);

    /// Subscribe to catalog changes.
    fn subscribe(&self) -> broadcast::Receiver<RegistryEvent>;
}

/// Build a static catalog from the configuration document.
///
/// Mapping rules, applied in this order:
///
/// * `disabled: true` becomes [`InstanceHealth::Disabled`];
/// * everything else starts as [`InstanceHealth::Unknown`] and becomes
///   `Ready`/`Unreachable` after the first agent probe;
/// * duplicate serials and duplicate ids are rejected here, before any listener
///   is bound, so a YAML copy-paste cannot silently shadow an instance.
///
/// # Errors
///
/// [`RegistryError::DuplicateSerial`], [`RegistryError::DuplicateInstanceId`],
/// [`RegistryError::InvalidSerial`], [`RegistryError::InvalidInstanceId`].
pub fn catalog_from_config(
    instances: &[InstanceConfig],
) -> Result<Vec<InstanceRecord>, RegistryError> {
    let mut records = Vec::with_capacity(instances.len());
    let mut serials = BTreeSet::new();
    let mut ids = BTreeSet::new();

    for entry in instances {
        if !serials.insert(entry.serial.as_str().to_owned()) {
            return Err(RegistryError::DuplicateSerial {
                serial: entry.serial.as_str().to_owned(),
            });
        }
        if !ids.insert(entry.instance_id.as_str().to_owned()) {
            return Err(RegistryError::DuplicateInstanceId {
                instance: entry.instance_id.as_str().to_owned(),
            });
        }

        records.push(InstanceRecord {
            instance_id: entry.instance_id.clone(),
            serial: entry.serial.clone(),
            agent: entry.agent.clone(),
            transport: entry.transport.clone(),
            profile: entry.profile.clone(),
            health: if entry.disabled {
                InstanceHealth::Disabled
            } else {
                InstanceHealth::Unknown
            },
            labels: entry.labels.clone(),
        });
    }

    Ok(records)
}

/// Static catalog loaded from configuration.
///
/// Health is the only mutable part: the catalog itself is immutable in static
/// mode, and health transitions are published to subscribers so the facade can
/// stop admitting sessions on an instance whose agent died.
pub struct StaticRegistry {
    records: RwLock<BTreeMap<InstanceId, InstanceRecord>>,
    events: broadcast::Sender<RegistryEvent>,
}

impl StaticRegistry {
    /// Build from a validated catalog.
    ///
    /// # Errors
    ///
    /// [`RegistryError::DuplicateInstanceId`] or
    /// [`RegistryError::DuplicateSerial`].
    pub fn new(records: Vec<InstanceRecord>) -> Result<Self, RegistryError> {
        let mut map = BTreeMap::new();
        let mut serials = BTreeSet::new();

        for record in records {
            if !serials.insert(record.serial.as_str().to_owned()) {
                return Err(RegistryError::DuplicateSerial {
                    serial: record.serial.as_str().to_owned(),
                });
            }
            if map.insert(record.instance_id.clone(), record).is_some() {
                return Err(RegistryError::DuplicateInstanceId {
                    instance: map
                        .keys()
                        .next()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_default(),
                });
            }
        }

        let (events, _receiver) = broadcast::channel(64);
        Ok(Self {
            records: RwLock::new(map),
            events,
        })
    }
}

impl InstanceRegistry for StaticRegistry {
    fn by_serial(&self, serial: &Serial) -> Option<InstanceRecord> {
        let guard = self
            .records
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .find(|record| &record.serial == serial)
            .cloned()
    }

    fn by_id(&self, instance: &InstanceId) -> Option<InstanceRecord> {
        let guard = self
            .records
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(instance).cloned()
    }

    fn all(&self) -> Vec<InstanceRecord> {
        let guard = self
            .records
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.values().cloned().collect()
    }

    fn set_health(&self, instance: &InstanceId, health: InstanceHealth) {
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(record) = guard.get_mut(instance) else {
            return;
        };
        if record.health == health {
            return;
        }
        record.health = health;
        let _ = self.events.send(RegistryEvent::HealthChanged {
            instance: instance.clone(),
            health,
        });
    }

    fn subscribe(&self) -> broadcast::Receiver<RegistryEvent> {
        self.events.subscribe()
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

    fn config_entry(id: &str, serial: &str) -> InstanceConfig {
        InstanceConfig {
            instance_id: InstanceId::new(id).unwrap(),
            serial: Serial::new(serial).unwrap(),
            agent: AgentEndpoint::Unix {
                path: std::path::PathBuf::from("/run/redroid-farm/agent.sock"),
            },
            transport: TransportSpec::TcpAuto,
            profile: profile(),
            disabled: false,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn accepts_well_formed_instance_ids() {
        let longest = "x".repeat(64);
        for value in ["a", "0", "mow02-001", "a.b_c-d", longest.as_str()] {
            InstanceId::new(value).unwrap_or_else(|error| panic!("{value:?} rejected: {error:?}"));
        }
    }

    #[test]
    fn rejects_malformed_instance_ids() {
        let longest = "x".repeat(65);
        for value in ["", "MOW02", "-mow", "mow 02", "mow/02", longest.as_str()] {
            assert!(
                matches!(
                    InstanceId::new(value),
                    Err(RegistryError::InvalidInstanceId { .. })
                ),
                "{value:?} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_well_formed_serials() {
        let longest = "x".repeat(127);
        for value in [
            "farm-mow02-001",
            "127.0.0.1:39005",
            "emulator-5554",
            "A_b.c:d-e",
            longest.as_str(),
        ] {
            Serial::new(value).unwrap_or_else(|error| panic!("{value:?} rejected: {error:?}"));
        }
    }

    #[test]
    fn rejects_malformed_serials() {
        let longest = "x".repeat(128);
        for value in ["", "has space", "sla/sh", longest.as_str()] {
            assert!(
                matches!(Serial::new(value), Err(RegistryError::InvalidSerial { .. })),
                "{value:?} must be rejected"
            );
        }
    }

    #[test]
    fn display_round_trips() {
        assert_eq!(
            InstanceId::new("mow02-001").unwrap().to_string(),
            "mow02-001"
        );
        assert_eq!(
            Serial::new("farm-mow02-001").unwrap().to_string(),
            "farm-mow02-001"
        );
    }

    #[test]
    fn catalog_maps_health_and_labels() {
        let mut first = config_entry("mow02-001", "farm-mow02-001");
        first.disabled = true;
        first.labels.insert("room".to_owned(), "mow-02".to_owned());
        let second = config_entry("mow02-002", "farm-mow02-002");

        let records = catalog_from_config(&[first, second]).unwrap();

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].health, InstanceHealth::Disabled);
        assert_eq!(records[1].health, InstanceHealth::Unknown);
        assert_eq!(
            records[0].labels.get("room").map(String::as_str),
            Some("mow-02")
        );
        assert_eq!(records[0].serial.as_str(), "farm-mow02-001");
    }

    #[test]
    fn catalog_rejects_duplicate_keys() {
        let duplicate_id = catalog_from_config(&[
            config_entry("mow02-001", "farm-mow02-001"),
            config_entry("mow02-001", "farm-mow02-002"),
        ])
        .unwrap_err();
        assert!(matches!(
            duplicate_id,
            RegistryError::DuplicateInstanceId { .. }
        ));

        let duplicate_serial = catalog_from_config(&[
            config_entry("mow02-001", "farm-mow02-001"),
            config_entry("mow02-002", "farm-mow02-001"),
        ])
        .unwrap_err();
        assert!(matches!(
            duplicate_serial,
            RegistryError::DuplicateSerial { .. }
        ));
    }
}
