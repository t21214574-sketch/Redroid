//! Observability: correlation ids, metric names, tracing setup.
//!
//! Every accepted transport gets one [`CorrelationId`], which is attached to
//! every span and every emitted metric for that transport. That makes a single
//! `adb push` traceable across: accept -> handshake -> OPEN -> agent RPC ->
//! CLSE, without correlating by timestamp.
//!
//! Metrics are pushed through [`MetricsSink`] instead of a concrete exporter, so
//! the OpenTelemetry/Prometheus wiring stays a deployment concern.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::MuxError;

/// Correlation id of one transport connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CorrelationId(pub Uuid);

impl fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Telemetry configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TelemetryConfig {
    /// `service.name` resource attribute.
    pub service_name: String,
    /// `EnvFilter` directive, e.g. `info,adb_multiplexer::session=debug`.
    pub log_filter: String,
    /// Emit JSON lines instead of human-readable output.
    pub json: bool,
    /// Head-based trace sampling, `0.0..=1.0`.
    pub trace_sample_ratio: f32,
    /// Metrics endpoint to export to; `None` keeps metrics in-process.
    pub metrics_listen: Option<String>,
}

/// Metric sink. Labels are static-keyed to keep cardinality auditable.
pub trait MetricsSink: Send + Sync {
    /// Monotonic counter.
    fn counter(&self, name: &'static str, labels: &[(&'static str, &str)], delta: u64);
    /// Up/down gauge.
    fn gauge(&self, name: &'static str, labels: &[(&'static str, &str)], value: i64);
    /// Distribution sample.
    fn histogram(&self, name: &'static str, labels: &[(&'static str, &str)], value: f64);
}

/// Canonical metric names used by this crate.
pub mod metric {
    /// Currently open streams.
    pub const STREAMS_OPEN: &str = "adbmux.streams.open";
    /// Streams opened since start.
    pub const STREAMS_OPENED: &str = "adbmux.streams.opened";
    /// Admission refusals, labelled by reason.
    pub const ADMISSION_REFUSED: &str = "adbmux.admission.refused";
    /// Handshake outcomes, labelled by outcome.
    pub const HANDSHAKE_TOTAL: &str = "adbmux.handshake.total";
    /// Agent RPC failures, labelled by operation.
    pub const AGENT_ERRORS: &str = "adbmux.agent.errors";
    /// Bytes moved, labelled by direction and service.
    pub const BYTES_TOTAL: &str = "adbmux.transport.bytes";
    /// Time from accept to CNXN completion.
    pub const HANDSHAKE_DURATION: &str = "adbmux.handshake.duration";
}

/// Install the global tracing subscriber.
///
/// # Errors
///
/// [`MuxError::Telemetry`] when a subscriber is already installed (double init is
/// a startup bug, not something to paper over).
pub fn init_tracing(config: &TelemetryConfig) -> Result<(), MuxError> {
    let filter = tracing_subscriber::EnvFilter::try_new(&config.log_filter)
        .map_err(|error| MuxError::Telemetry(format!("invalid log filter: {error}")))?;

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true);

    let installed = if config.json {
        builder
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .try_init()
    } else {
        builder.try_init()
    };

    installed.map_err(|error| MuxError::Telemetry(error.to_string()))
}

/// Discards every metric.
///
/// Used when no exporter is configured and in tests: the call sites stay
/// identical, so nothing has to be conditional on "metrics enabled".
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMetrics;

impl MetricsSink for NoopMetrics {
    fn counter(&self, _name: &'static str, _labels: &[(&'static str, &str)], _delta: u64) {}

    fn gauge(&self, _name: &'static str, _labels: &[(&'static str, &str)], _value: i64) {}

    fn histogram(&self, _name: &'static str, _labels: &[(&'static str, &str)], _value: f64) {}
}
