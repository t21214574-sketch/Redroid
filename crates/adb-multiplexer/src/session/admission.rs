//! Admission control: the quota gate between `OPEN` and the agent.
//!
//! Separation matters: the reducer decides *what* a stream needs, admission
//! decides *whether* it may exist. Quotas are global, per instance and per
//! transport, and a permit must be released exactly once — the permit is an
//! explicit object instead of a `Drop` side effect, because the driver may have
//! to release it after the session object is already gone.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::LimitsConfig;
use crate::error::AdmissionRejection;
use crate::proto::service::ServiceKind;
use crate::registry::InstanceId;
use crate::telemetry::CorrelationId;
use crate::BoxFuture;

/// What a caller wants admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRequest {
    /// Transport correlation id, for tracing.
    pub correlation: CorrelationId,
    /// Instance being addressed.
    pub instance: InstanceId,
    /// Service kind, so policy can allow `shell` but refuse `root`.
    pub kind: ServiceKind,
    /// Caller identity as seen by [`crate::transport::AccessPolicy`].
    pub principal: String,
}

/// Quota gate.
///
/// Implementations queue when the budget is momentarily full and fail with
/// [`AdmissionRejection::QueueTimeout`] after
/// [`crate::config::LimitsConfig::admission_timeout`]. A refusal is always
/// visible to the peer as `CLSE`, never as an indefinite hang.
pub trait AdmissionControl: Send + Sync {
    /// Take a permit for one stream.
    ///
    /// # Errors
    ///
    /// [`AdmissionRejection::GlobalStreamLimit`],
    /// [`AdmissionRejection::InstanceStreamLimit`],
    /// [`AdmissionRejection::QueueTimeout`],
    /// [`AdmissionRejection::InstanceUnavailable`],
    /// [`AdmissionRejection::LeaseConflict`],
    /// [`AdmissionRejection::Unauthorized`].
    fn admit<'a>(
        &'a self,
        request: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<Box<dyn AdmissionPermit>, AdmissionRejection>>;
}

/// A granted quota slot.
///
/// `release` must be called exactly once by the driver, on the
/// [`super::Effect::StreamClosed`] path and on transport teardown for any stream
/// that never produced one.
pub trait AdmissionPermit: Send + 'static {
    /// Return the slot. Idempotency is the implementation's responsibility.
    fn release(self: Box<Self>);
}

/// In-process quota gate.
///
/// Tracks the global and per-instance budgets under one mutex and waits for a
/// release by polling every [`RETRY_GRANULARITY`] until
/// [`crate::config::LimitsConfig::admission_timeout`]. Polling instead of a
/// `Notify` is deliberate: admission happens once per `OPEN`, so a 2 ms wake-up
/// granularity is invisible in practice, while a lost wake-up would turn into a
/// spurious refusal.
pub struct QuotaAdmission {
    limits: Arc<LimitsConfig>,
    state: Arc<Mutex<QuotaState>>,
}

/// Wake-up granularity while queued for a permit.
const RETRY_GRANULARITY: Duration = Duration::from_millis(2);

#[derive(Debug, Default)]
struct QuotaState {
    global: u32,
    per_instance: HashMap<InstanceId, u32>,
}

impl QuotaAdmission {
    /// Create a gate for the configured limits.
    pub fn new(limits: Arc<LimitsConfig>) -> Self {
        Self {
            limits,
            state: Arc::new(Mutex::new(QuotaState::default())),
        }
    }

    /// Streams currently admitted, for health output and tests.
    pub fn in_flight(&self) -> (u32, usize) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.global, guard.per_instance.len())
    }

    fn try_acquire(
        &self,
        instance: &InstanceId,
    ) -> Result<Box<dyn AdmissionPermit>, AdmissionRejection> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if guard.global >= self.limits.global_streams {
            return Err(AdmissionRejection::GlobalStreamLimit {
                limit: self.limits.global_streams,
            });
        }
        let used = guard.per_instance.get(instance).copied().unwrap_or(0);
        if used >= self.limits.per_instance_streams {
            return Err(AdmissionRejection::InstanceStreamLimit {
                instance: instance.clone(),
                limit: self.limits.per_instance_streams,
            });
        }

        guard.global += 1;
        *guard.per_instance.entry(instance.clone()).or_insert(0) += 1;

        Ok(Box::new(QuotaPermit {
            state: Arc::clone(&self.state),
            instance: instance.clone(),
            released: AtomicBool::new(false),
        }))
    }
}

impl AdmissionControl for QuotaAdmission {
    fn admit<'a>(
        &'a self,
        request: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<Box<dyn AdmissionPermit>, AdmissionRejection>> {
        let instance = request.instance.clone();
        let timeout = self.limits.admission_timeout;

        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                match self.try_acquire(&instance) {
                    Ok(permit) => return Ok(permit),
                    Err(rejection) => {
                        // Only a full budget is worth waiting for; an
                        // unavailable instance or a lease conflict is final.
                        if !matches!(
                            rejection,
                            AdmissionRejection::GlobalStreamLimit { .. }
                                | AdmissionRejection::InstanceStreamLimit { .. }
                        ) {
                            return Err(rejection);
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Err(AdmissionRejection::QueueTimeout { waited: timeout });
                        }
                        tokio::time::sleep(RETRY_GRANULARITY).await;
                    }
                }
            }
        })
    }
}

struct QuotaPermit {
    state: Arc<Mutex<QuotaState>>,
    instance: InstanceId,
    released: AtomicBool,
}

impl AdmissionPermit for QuotaPermit {
    fn release(self: Box<Self>) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.global = guard.global.saturating_sub(1);
        if let Some(count) = guard.per_instance.get_mut(&self.instance) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_instance.remove(&self.instance);
            }
        }
    }
}
