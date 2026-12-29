//! Durable deployment setup and manifest-apply dispatch.
//!
//! Request handlers commit an immutable payload in `deployment_apply_jobs`
//! alongside the deployment row.  Workers use renewable database leases, so
//! process termination after commit cannot strand an accepted deployment in an
//! in-memory Tokio task.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

use crate::deploy::{
    ApplyDeploymentManifestsRequest, DeploymentApplySnapshot, DeploymentRollout,
    DeploymentRolloutOutcome,
};
use crate::models::{App, AppStatus, DeployStatus};
use crate::state::AppState;
use enclava_engine::apply::{engine::ApplyEngine, types::ApplyConfig};
use enclava_engine::types::{AttestationConfig, LogEncryptionConfig, ProxyProtocol};

pub const DEPLOYMENT_SETUP_STATE: &str = "setup_state";
pub const DEPLOYMENT_SETUP_DNS_PENDING: &str = "dns_pending";
pub const DEPLOYMENT_SETUP_CLEANUP_PENDING: &str = "cleanup_pending";
pub const DEPLOYMENT_SETUP_ACCEPTED: &str = "accepted";
pub const DEPLOYMENT_SETUP_FAILED: &str = "failed";
pub const DEPLOYMENT_SETUP_FAILED_MESSAGE: &str = "deployment_setup_failed";
/// The customer-config handshake did not arrive before the hold deadline.
/// The deployment is failed without applying, so the previous workload stays.
pub const CUSTOMER_CONFIG_HOLD_EXPIRED: &str = "customer_config_hold_expired";
pub const MIN_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS: i32 = 30;
pub const MAX_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS: i32 = 7_200;

/// A hostname allocated at app creation is not a running TEE. Hold only a
/// replacement of a workload that is live and stable, so the CLI can write
/// config to it before the roll. A failed app may still be running its
/// previous workload — an apply or rollout failure does not stop the old
/// TEE — so `Failed` arms the hold when a prior deployment still reports
/// `healthy`, the same authority the KBS selector retains. A failed app
/// that never had a live workload has no TEE to receive customer config.
///
/// An earlier nonterminal rollout (`pending`/`applying`/`watching`) means
/// the workload is still being replaced: supersession terminalizes only
/// the job rows, not an apply already in flight, so that rollout could
/// boot or replace the TEE while the CLI holds the new roll. The hold is
/// not armed against an unstable workload; a request that explicitly asked
/// for one is rejected instead (see
/// [`customer_config_roll_hold_decision`]) so its safety guarantee is
/// never silently dropped.
pub fn customer_config_roll_hold_applies(
    is_new_app: bool,
    live_app_status: AppStatus,
    prior_healthy_workload: bool,
    rollout_in_flight: bool,
    tee_domain: Option<&str>,
) -> bool {
    if is_new_app || rollout_in_flight || tee_domain.is_none_or(|domain| domain.trim().is_empty()) {
        return false;
    }
    match live_app_status {
        AppStatus::Running => true,
        AppStatus::Failed => prior_healthy_workload,
        _ => false,
    }
}

/// The open hold's deadline state while this deployment's roll is still
/// waiting for the handshake. `until` is the stored authority set at accept
/// time — a lost-response retry replays it instead of budgeting a fresh
/// window — and `remaining_ms` is recomputed from the database clock at
/// response time so a client can derive a monotonic deadline without
/// trusting its own wall clock. `remaining_ms` is negative once the stored
/// expiry has passed.
#[derive(Debug, Clone, Copy)]
pub struct CustomerConfigOpenHold {
    pub until: chrono::DateTime<chrono::Utc>,
    pub remaining_ms: i64,
}

pub async fn customer_config_open_hold(
    pool: &PgPool,
    deployment_id: Uuid,
) -> Result<Option<CustomerConfigOpenHold>, sqlx::Error> {
    sqlx::query_as::<_, (Option<chrono::DateTime<chrono::Utc>>, Option<f64>)>(
        "SELECT customer_config_hold_until,
                FLOOR(EXTRACT(EPOCH FROM (customer_config_hold_until
                        - clock_timestamp())) * 1000)::float8
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND customer_config_hold
            AND customer_config_released_at IS NULL
            AND state = 'setup_pending'",
    )
    .bind(deployment_id)
    .fetch_optional(pool)
    .await
    .map(|row| {
        row.and_then(|(until, remaining)| {
            Some(CustomerConfigOpenHold {
                until: until?,
                // The hold check above guarantees a finite expiry; saturate
                // at the f64->i64 conversion boundary instead of panicking.
                remaining_ms: remaining.unwrap_or(0.0) as i64,
            })
        })
    })
}

/// Durable state of a deployment's customer-config hold, reloaded when an
/// idempotent create replay must decide whether the cached response still
/// describes a live handshake. Distinguishes *how* an ended hold ended: a
/// released hold rolled normally, while an unreleased terminal hold
/// expired or was superseded and its deployment never rolled.
#[derive(Debug, Clone, Copy)]
pub enum CustomerConfigHoldReplay {
    /// The handshake is still open; carry the stored expiry and a fresh
    /// database-clock remainder.
    Open(CustomerConfigOpenHold),
    /// The hold was released: the roll resumed and the deployment proceeds
    /// normally. A replay must not keep reporting a live window.
    Released,
    /// The hold ended without a release — it expired or was superseded.
    /// The deployment is terminal and its roll never happened, so a replay
    /// must fail closed instead of describing an ordinary unheld deploy.
    EndedUnreleased,
    /// No held apply job exists for this deployment.
    NotHeld,
}

/// Row shape of the hold-replay lookup: stored deadline, database-clock
/// remainder, released flag, and job state.
type CustomerConfigHoldReplayRow = (
    Option<chrono::DateTime<chrono::Utc>>,
    Option<f64>,
    bool,
    String,
);

/// Reload a deployment's hold for an idempotent response replay. A release
/// is checked before the job state because a released job stays
/// `setup_pending` until its setup is claimed; an unreleased job outside
/// `setup_pending` can only have ended terminally.
pub async fn customer_config_hold_replay_state(
    pool: &PgPool,
    deployment_id: Uuid,
) -> Result<CustomerConfigHoldReplay, sqlx::Error> {
    let row: Option<CustomerConfigHoldReplayRow> = sqlx::query_as(
        "SELECT customer_config_hold_until,
                CASE WHEN customer_config_hold_until IS NULL THEN NULL
                     ELSE FLOOR(EXTRACT(EPOCH FROM (customer_config_hold_until
                          - clock_timestamp())) * 1000)::float8
                END,
                customer_config_released_at IS NOT NULL,
                state
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND customer_config_hold",
    )
    .bind(deployment_id)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        None => CustomerConfigHoldReplay::NotHeld,
        Some((_, _, true, _)) => CustomerConfigHoldReplay::Released,
        Some((until, remaining, false, state)) => {
            if state == "setup_pending" {
                CustomerConfigHoldReplay::Open(CustomerConfigOpenHold {
                    until: until.unwrap_or_else(chrono::Utc::now),
                    remaining_ms: remaining.unwrap_or(0.0) as i64,
                })
            } else {
                CustomerConfigHoldReplay::EndedUnreleased
            }
        }
    })
}

/// Clamp a caller-requested hold. `None` and zero mean the roll starts
/// immediately. Values outside the window are clamped, not rejected, so a
/// CLI and CAP release can disagree on the exact budget without failing
/// the deployment request itself.
pub fn normalize_customer_config_roll_hold_seconds(
    requested: Option<u32>,
    redeploy_with_live_tee: bool,
) -> Option<i32> {
    if !redeploy_with_live_tee {
        return None;
    }
    let seconds = requested.filter(|seconds| *seconds > 0)?;
    let seconds = i32::try_from(seconds).unwrap_or(i32::MAX);
    Some(seconds.clamp(
        MIN_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS,
        MAX_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS,
    ))
}

/// Message of the transient conflict returned when a deployment explicitly
/// requests a customer-config roll hold that cannot be armed because an
/// earlier rollout may still replace the workload it must protect. The
/// request is rejected, never accepted unheld: the client's whole safety
/// contract is "write customer config into the live TEE before the roll",
/// and an in-flight rollout can swap that TEE during the write. The conflict
/// is known-not-applied (see `TRANSIENT_RETRY_CONFLICT_MESSAGES`), so a
/// same-key retry re-executes once the earlier rollout settles.
pub const CUSTOMER_CONFIG_HOLD_IN_FLIGHT_CONFLICT: &str =
    "an earlier deployment rollout is still in progress; retry after it settles";

/// Disposition of a deployment create's customer-config roll hold request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomerConfigRollHoldDecision {
    /// No positive hold was requested, or no live TEE exists whose roll must
    /// wait: the deployment starts immediately, exactly as before.
    Unheld,
    /// The accepted hold duration in seconds; the job stays `setup_pending`
    /// until customer config is released or the deadline expires.
    Hold(i32),
    /// A positive hold was requested for a live TEE's replacement, but an
    /// earlier rollout is still in flight and could replace that TEE while
    /// the CLI writes config. Accepting unheld would silently drop the
    /// requested guarantee, so the request is rejected instead and can be
    /// retried after the rollout settles.
    Conflict,
}

/// Decide how a create request's `customer_config_roll_hold_seconds` is
/// honored. `requested_seconds` is the already-honored request (`None` on
/// every path that may not arm holds). A first deploy and an app without a
/// TEE domain ignore the field by design, so those stay `Unheld` even with
/// a rollout in flight; `Conflict` fires where a live workload stands to be
/// protected but the in-flight rollout blocks the hold — including while an
/// apply has already projected the app to `Creating`, when the old TEE is
/// exactly what a prior `healthy` deployment row says is still serving.
pub fn customer_config_roll_hold_decision(
    requested_seconds: Option<u32>,
    is_new_app: bool,
    live_app_status: AppStatus,
    prior_healthy_workload: bool,
    rollout_in_flight: bool,
    tee_domain: Option<&str>,
) -> CustomerConfigRollHoldDecision {
    if let Some(seconds) = normalize_customer_config_roll_hold_seconds(
        requested_seconds,
        customer_config_roll_hold_applies(
            is_new_app,
            live_app_status,
            prior_healthy_workload,
            rollout_in_flight,
            tee_domain,
        ),
    ) {
        return CustomerConfigRollHoldDecision::Hold(seconds);
    }
    // The hold would arm but for the in-flight rollout, or the apply window
    // has projected the app to `Creating` while an earlier deployment still
    // reports healthy — the same live TEE, the same in-flight risk, and the
    // window where `watch()` keeps publishing `creating` for the whole
    // observation. A first deploy never has a healthy row and stays unheld.
    let live_workload_to_protect = customer_config_roll_hold_applies(
        is_new_app,
        live_app_status,
        prior_healthy_workload,
        false,
        tee_domain,
    ) || (!is_new_app
        && tee_domain.is_some_and(|domain| !domain.trim().is_empty())
        && matches!(live_app_status, AppStatus::Creating)
        && prior_healthy_workload);
    if requested_seconds.is_some_and(|seconds| seconds > 0)
        && rollout_in_flight
        && live_workload_to_protect
    {
        return CustomerConfigRollHoldDecision::Conflict;
    }
    CustomerConfigRollHoldDecision::Unheld
}
const DEPLOYMENT_APPLY_FAILED_MESSAGE: &str = "deployment_apply_failed";
/// Version 1: the snapshot records no render inputs and renders formula 0,
/// the shape derived from the memory limit. Every payload written today.
const JOB_PAYLOAD_VERSION: i32 = 1;
/// Version 2: the snapshot carries the render inputs resolved when the
/// deployment was accepted. A worker that only knows version 1 never claims
/// one (the claim filters on the supported range), so it cannot render such
/// a deployment with the wrong shape.
const JOB_PAYLOAD_VERSION_WITH_RENDER: i32 = 2;
/// Version 3: the accepted app carries a health check, with or without render
/// inputs. An older worker would deploy it without the check, so it must not
/// claim the job.
const JOB_PAYLOAD_VERSION_WITH_HEALTH_CHECK: i32 = 3;
/// Version 4: the tenant ingress sets the client address headers. A job
/// accepted without this keeps rendering the earlier ingress text, so that
/// every attempt of it produces the same manifest hash, and an older worker
/// must not claim one that has it.
const JOB_PAYLOAD_VERSION_WITH_CLIENT_HEADERS: i32 = 4;
const MIN_SUPPORTED_JOB_PAYLOAD_VERSION: i32 = JOB_PAYLOAD_VERSION;
const MAX_SUPPORTED_JOB_PAYLOAD_VERSION: i32 = JOB_PAYLOAD_VERSION_WITH_CLIENT_HEADERS;

/// The version a payload is written and validated with: decided by what it
/// carries, never chosen independently of it.
fn job_payload_version_for(
    app: &App,
    snapshot: &DeploymentApplySnapshot,
    ingress_client_headers: bool,
) -> i32 {
    if ingress_client_headers {
        JOB_PAYLOAD_VERSION_WITH_CLIENT_HEADERS
    } else if app.health_check.is_some() {
        JOB_PAYLOAD_VERSION_WITH_HEALTH_CHECK
    } else if snapshot.render.is_some() {
        JOB_PAYLOAD_VERSION_WITH_RENDER
    } else {
        JOB_PAYLOAD_VERSION
    }
}
const LEASE_INTERVAL_SQL: &str = "90 seconds";
const SETUP_RECOVERY_DELAY_SQL: &str = "5 seconds";
const CLEANUP_RETRY_INTERVAL_SQL: &str = "30 seconds";
/// Base retry interval (seconds) for the transient-contention requeue class.
const APPLY_RETRY_BASE_SECS: i64 = 5;
/// Base retry interval (seconds) for nonterminal rollout observations.
const ROLLOUT_OBSERVATION_RETRY_BASE_SECS: i64 = 30;
/// Ceiling (seconds) for the nonterminal observation retry above. Both
/// nonterminal observation reasons (password owner wait and a bounded slice
/// elapsing with rollout budget remaining) wait on external progress that can
/// finish right after a requeue, so unlike contention the cadence stays near
/// the base: an owner unlock must reach status within about a minute instead
/// of waiting out an exponential delay. Extended owner-wait observations
/// probe with a short slice (`EXTENDED_OWNER_WAIT_PROBE_SLICE` in deploy.rs)
/// on their own bounded dispatch lane (`MAX_OWNER_WAIT_PROBE_WORKERS`), so
/// this cadence costs no shared apply-worker time at all per never-unlocking
/// owner (#231, #387). The 24 h grace still bounds the loop.
const ROLLOUT_OBSERVATION_RETRY_MAX_SECS: i64 = 60;
/// Retry backoff grows exponentially with the job's attempt count so a job
/// that keeps requeueing without reaching a terminal observation releases
/// its apply worker instead of pinning one of the bounded worker slots at a
/// fixed duty cycle (#231). The ceiling bounds recovery latency for
/// genuinely transient contention.
const APPLY_RETRY_BACKOFF_CEILING_SECS: i64 = 3600;
/// Backoff stops doubling past this attempt count; the ceiling binds first.
const APPLY_RETRY_BACKOFF_SHIFT_CAP: i32 = 16;
/// Nonterminal rollout observations (password owner wait) deliberately keep
/// observing past their rollout budget so a later unlock can still become
/// healthy. This grace bounds that extension: once the observation anchor is
/// this far past its persisted budget, the requeue loop terminalizes with
/// `deployment_retry_exhausted` instead of retrying forever (#231).
const NONTERMINAL_OBSERVATION_GRACE_SECS: i64 = 24 * 60 * 60;
/// A job whose transient-contention requeues have spanned this long since
/// its first contention retry — without ever reaching a terminal observation —
/// is wedged, not delayed: terminalize it instead of requeueing (#231).
const APPLY_CONTENTION_HORIZON_SECS: i64 = 30 * 24 * 60 * 60;
/// Bounded, operator-visible classification for a requeue-without-terminal
/// loop that outlived every legitimate retry window (#231).
pub const DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE: &str = "deployment_retry_exhausted";
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const HEARTBEAT_RENEW_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(500);
const TERMINAL_LEASE_REPAIR_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SETUP_WORKERS: usize = 8;
const MAX_APPLY_WORKERS: usize = 32;
/// Bounded workers for past-budget watching observations — the extended
/// owner-wait probe shape (normally password-mode creates whose rollout
/// budget is spent and that only wait for a late unlock; see
/// [`OwnerWaitProbeFilter`] for the claim-time scope). The shared apply
/// lane excludes these candidates, so however many apps stay locked, they
/// can never delay a real deploy. The bound itself caps the concurrent
/// read-only Kubernetes polls a backlog of locked apps generates: with the
/// 3 s probe slice, two workers re-probe ~28 waiting apps — the backlog
/// that previously saturated a production 4-slot pool — each within about
/// a minute, keeping the #386 unlock-notice promise (#387). Headroom is
/// deliberately fixed for the pre-signup scale the issue targets; revisit
/// the bound and expose probe-lane queue depth in metrics before signup
/// opens widely.
const MAX_OWNER_WAIT_PROBE_WORKERS: usize = 2;

fn apply_worker_limit(configured_apply_concurrency: usize) -> usize {
    configured_apply_concurrency
        .max(1)
        .saturating_mul(4)
        .min(MAX_APPLY_WORKERS)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentApplyJobPayload {
    version: i32,
    pub app: App,
    pub snapshot: DeploymentApplySnapshot,
    pub attestation_config: Option<AttestationConfig>,
    pub api_signing_pubkey: String,
    pub api_url: String,
    pub artifact_deployment_id: Option<Uuid>,
    pub artifact_descriptor_core_hash: Option<[u8; 32]>,
    pub log_encryption: Option<LogEncryptionConfig>,
    /// A failed first generic deployment owns the newly inserted app and may
    /// delete it after all tracked DNS records have been removed.
    pub delete_app_on_setup_failure: bool,
    /// Set on every new payload. Absent from payloads accepted before the
    /// ingress set the client address headers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ingress_client_headers: bool,
}

impl DeploymentApplyJobPayload {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        app: App,
        snapshot: DeploymentApplySnapshot,
        attestation_config: Option<AttestationConfig>,
        api_signing_pubkey: String,
        api_url: String,
        artifact_deployment_id: Option<Uuid>,
        artifact_descriptor_core_hash: Option<[u8; 32]>,
        log_encryption: Option<LogEncryptionConfig>,
        delete_app_on_setup_failure: bool,
    ) -> Self {
        Self {
            version: job_payload_version_for(&app, &snapshot, true),
            app,
            snapshot,
            attestation_config,
            api_signing_pubkey,
            api_url,
            artifact_deployment_id,
            artifact_descriptor_core_hash,
            log_encryption,
            delete_app_on_setup_failure,
            ingress_client_headers: true,
        }
    }

    /// The payload as a build without the client address headers stored it.
    #[cfg(test)]
    fn before_client_headers(mut self) -> Self {
        self.ingress_client_headers = false;
        self.version = self.expected_version();
        self
    }

    fn expected_version(&self) -> i32 {
        job_payload_version_for(&self.app, &self.snapshot, self.ingress_client_headers)
    }

    /// The same payload with other recorded render inputs, and the version
    /// that goes with them. Fixtures use it to store a deployment that
    /// recorded its shape.
    #[cfg(test)]
    pub(crate) fn with_snapshot_render(
        mut self,
        render: Option<enclava_engine::manifest::shape::RenderInputs>,
    ) -> Self {
        self.snapshot.render = render;
        self.version = self.expected_version();
        self
    }

    fn validate_for_app(&self, app_id: Uuid, org_id: Uuid) -> Result<(), DeploymentJobError> {
        if self.version != self.expected_version() {
            return Err(DeploymentJobError::InvalidPayload);
        }
        // Recorded inputs are rendered verbatim, so inputs the engine cannot
        // render are refused here, before anything is built from them.
        if let Some(render) = self.snapshot.render.as_ref()
            && render.check(&self.snapshot.resources.memory_limit).is_err()
        {
            return Err(DeploymentJobError::InvalidPayload);
        }
        if self.app.id != app_id || self.app.org_id != org_id {
            return Err(DeploymentJobError::InvalidPayload);
        }
        if self.snapshot.containers.is_empty() {
            return Err(DeploymentJobError::InvalidPayload);
        }
        if self.artifact_deployment_id.is_some() != self.artifact_descriptor_core_hash.is_some() {
            return Err(DeploymentJobError::InvalidPayload);
        }
        if self
            .snapshot
            .containers
            .iter()
            .any(|container| container.app_id != self.app.id)
            || self.snapshot.resources.app_id != self.app.id
        {
            return Err(DeploymentJobError::InvalidPayload);
        }
        Ok(())
    }

    fn canonical_value_and_hash(
        &self,
    ) -> Result<(serde_json::Value, [u8; 32]), DeploymentJobError> {
        let value = canonicalize_json(
            serde_json::to_value(self).map_err(|_| DeploymentJobError::InvalidPayload)?,
        );
        Ok((value.clone(), canonical_payload_hash(&value)?))
    }
}

fn canonicalize_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(canonicalize_json).collect())
        }
        serde_json::Value::Object(values) => {
            let mut entries: Vec<_> = values.into_iter().collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut canonical = serde_json::Map::new();
            for (key, value) in entries {
                canonical.insert(key, canonicalize_json(value));
            }
            serde_json::Value::Object(canonical)
        }
        scalar => scalar,
    }
}

fn canonical_payload_hash(value: &serde_json::Value) -> Result<[u8; 32], DeploymentJobError> {
    let canonical = canonicalize_json(value.clone());
    let bytes = serde_json::to_vec(&canonical).map_err(|_| DeploymentJobError::InvalidPayload)?;
    Ok(Sha256::digest(bytes).into())
}

#[derive(Debug, Clone)]
pub struct SetupJobLease {
    pub deployment_id: Uuid,
}

#[derive(Debug, sqlx::FromRow)]
struct ClaimedJob {
    deployment_id: Uuid,
    app_id: Uuid,
    org_id: Uuid,
    source_deployment_id: Uuid,
    payload_version: i32,
    lock_token: Uuid,
    payload: serde_json::Value,
    payload_sha256: Vec<u8>,
    cleanup_app_on_setup_failure: bool,
    signed_required: bool,
    artifact_deployment_id: Option<Uuid>,
    artifact_descriptor_core_hash: Option<Vec<u8>>,
    log_encryption: Option<serde_json::Value>,
}

impl ClaimedJob {
    fn artifact_descriptor_core_hash(&self) -> Result<Option<[u8; 32]>, DeploymentJobError> {
        self.artifact_descriptor_core_hash
            .as_ref()
            .map(|bytes| {
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| DeploymentJobError::InvalidPayload)
            })
            .transpose()
    }

    fn decode_payload(&self) -> Result<DeploymentApplyJobPayload, DeploymentJobError> {
        if !(MIN_SUPPORTED_JOB_PAYLOAD_VERSION..=MAX_SUPPORTED_JOB_PAYLOAD_VERSION)
            .contains(&self.payload_version)
        {
            return Err(DeploymentJobError::UnsupportedPayloadVersion);
        }
        let actual_hash = canonical_payload_hash(&self.payload)?;
        if actual_hash.as_slice() != self.payload_sha256.as_slice() {
            return Err(DeploymentJobError::InvalidPayload);
        }
        let payload: DeploymentApplyJobPayload = serde_json::from_value(self.payload.clone())
            .map_err(|_| DeploymentJobError::InvalidPayload)?;
        payload.validate_for_app(self.app_id, self.org_id)?;
        if payload.version != self.payload_version
            || payload.delete_app_on_setup_failure != self.cleanup_app_on_setup_failure
            || payload.artifact_deployment_id != self.artifact_deployment_id
            || payload.artifact_descriptor_core_hash != self.artifact_descriptor_core_hash()?
            || serde_json::to_value(&payload.log_encryption)
                .map_err(|_| DeploymentJobError::InvalidPayload)?
                != self
                    .log_encryption
                    .clone()
                    .unwrap_or(serde_json::Value::Null)
        {
            return Err(DeploymentJobError::InvalidPayload);
        }
        Ok(payload)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredDeploymentApplyAuthority {
    pub payload: DeploymentApplyJobPayload,
    pub source_deployment_id: Uuid,
    pub signed_required: bool,
    pub artifact_deployment_id: Option<Uuid>,
    pub artifact_descriptor_core_hash: Option<[u8; 32]>,
    pub payload_sha256: [u8; 32],
}

/// Load an accepted deployment's exact immutable worker snapshot. Rollback
/// uses this instead of reconstructing historical runtime state from the
/// partial human-facing deployment spec snapshot.
pub(crate) async fn load_stored_deployment_apply_authority(
    pool: &PgPool,
    deployment_id: Uuid,
    app_id: Uuid,
    org_id: Uuid,
) -> Result<StoredDeploymentApplyAuthority, DeploymentJobError> {
    let job = sqlx::query_as::<_, ClaimedJob>(
        "SELECT deployment_id, app_id, org_id, source_deployment_id,
                payload_version,
                COALESCE(lock_token, '00000000-0000-0000-0000-000000000000'::uuid)
                    AS lock_token,
                payload, payload_sha256, cleanup_app_on_setup_failure,
                signed_required, artifact_deployment_id,
                artifact_descriptor_core_hash, log_encryption
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND app_id = $2
            AND org_id = $3",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .ok_or(DeploymentJobError::InvalidPayload)?;
    let payload = job.decode_payload()?;
    validate_canonical_source_snapshot(pool, &job, &payload).await?;
    Ok(StoredDeploymentApplyAuthority {
        payload,
        source_deployment_id: job.source_deployment_id,
        signed_required: job.signed_required,
        artifact_deployment_id: job.artifact_deployment_id,
        artifact_descriptor_core_hash: job.artifact_descriptor_core_hash()?,
        payload_sha256: job
            .payload_sha256
            .as_slice()
            .try_into()
            .map_err(|_| DeploymentJobError::InvalidPayload)?,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum DeploymentJobError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("DNS setup error: {0}")]
    Dns(#[from] crate::dns::DnsError),
    #[error("invalid durable deployment payload")]
    InvalidPayload,
    #[error("unsupported durable deployment payload version")]
    UnsupportedPayloadVersion,
    #[error("durable deployment setup failed")]
    SetupFailed,
    #[error("stored deployment artifact is unavailable or malformed")]
    Artifact,
    /// Named sibling of [`DeploymentJobError::Artifact`] for the cc_init_data
    /// render check (#392 pre-claim surface, folded into #377): the apply job
    /// runs `validate_and_pin_cc_init_data_render` before any pod exists, so
    /// a signed-vs-rendered hash skew (e.g. `kbs_url` resolved from the
    /// signed release by the CLI but env/DEFAULT by the API) fails HERE —
    /// pre-claim — and must surface with the sync path's
    /// `signed_artifact_mismatch` name and diagnostic instead of the opaque
    /// `artifact_invalid` that hides the skew from operators. The payload is
    /// the same bounded server-authored sentence the sync 400 body carries.
    #[error("signed artifact render mismatch: {0}")]
    ArtifactMismatch(String),
    #[error("deployment job lease was lost")]
    LeaseLost,
    #[error("deployment authority changed before apply")]
    Authority,
    #[error("deployment apply failed: {0}")]
    Apply(#[from] crate::deploy::DeployError),
    #[error("pre-apply volume inspection was transiently unavailable")]
    PreflightVolumeEvidenceUnavailable,
    #[error("the ingress listener switch could not be confirmed yet")]
    ProxyListenerUnsettled,
    #[error("KBS policy authority update failed: {0}")]
    Kbs(#[from] crate::kbs::KbsPolicyError),
    #[error("deployment apply limiter closed")]
    ApplyLimiterClosed,
    #[error("side-effect admission limiter closed")]
    SideEffectAdmissionClosed,
    #[error("durable application mutation fence failed: {0}")]
    Mutation(#[from] crate::mutation_leases::MutationLeaseError),
}

impl DeploymentJobError {
    /// Bounded operator-visible classification. Never log the Display source:
    /// provider, Kubernetes, and artifact failures can contain tenant text.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Db(_) => "database_error",
            Self::Dns(_) => "dns_setup_error",
            Self::InvalidPayload => "invalid_job_payload",
            Self::UnsupportedPayloadVersion => "unsupported_job_payload_version",
            Self::SetupFailed => "deployment_setup_failed",
            Self::Artifact => "artifact_invalid",
            Self::ArtifactMismatch(_) => "signed_artifact_mismatch",
            Self::LeaseLost => "lease_lost",
            Self::Authority => "deployment_authority_changed",
            Self::Apply(error) => error.public_code(),
            Self::Kbs(error) => error.public_code(),
            Self::PreflightVolumeEvidenceUnavailable => "volume_evidence_unavailable",
            Self::ProxyListenerUnsettled => "proxy_listener_unsettled",
            Self::ApplyLimiterClosed => "apply_limiter_closed",
            Self::SideEffectAdmissionClosed => "side_effect_admission_closed",
            Self::Mutation(error) => match error {
                crate::mutation_leases::MutationLeaseError::Busy => "app_mutation_busy",
                crate::mutation_leases::MutationLeaseError::Lost => "app_mutation_lease_lost",
                crate::mutation_leases::MutationLeaseError::AppUnavailable => {
                    "app_mutation_unavailable"
                }
                crate::mutation_leases::MutationLeaseError::AdmissionClosed => {
                    "side_effect_admission_closed"
                }
                crate::mutation_leases::MutationLeaseError::Database(_) => "database_error",
            },
        }
    }

    /// Trustee did not report Ready within the publication wait. Every KBS
    /// write in that attempt was awaited to a known outcome and the next
    /// attempt re-converges from the ConfigMap annotations, so this is a
    /// retryable platform condition, never a verdict on the deployment.
    fn is_trustee_rollout_timeout(&self) -> bool {
        matches!(
            self,
            Self::Apply(crate::deploy::DeployError::KbsPolicy(
                crate::kbs::KbsPolicyError::RolloutTimedOut
            )) | Self::Kbs(crate::kbs::KbsPolicyError::RolloutTimedOut)
        )
    }

    fn should_requeue_without_terminal_failure(&self) -> bool {
        matches!(
            self,
            Self::Apply(crate::deploy::DeployError::PullSecretReconcileDeferred(_))
                | Self::Db(_)
                | Self::LeaseLost
                | Self::ApplyLimiterClosed
                | Self::SideEffectAdmissionClosed
                | Self::PreflightVolumeEvidenceUnavailable
                | Self::ProxyListenerUnsettled
                | Self::Mutation(_)
        )
    }
}

fn dns_error_code(error: &crate::dns::DnsError) -> &'static str {
    match error {
        crate::dns::DnsError::NotConfigured => "dns_not_configured",
        crate::dns::DnsError::OutsideManagedZone(_) => "dns_outside_managed_zone",
        crate::dns::DnsError::HostnameInUse { .. } => "dns_hostname_in_use",
        crate::dns::DnsError::Cloudflare(_) => "dns_provider_error",
        crate::dns::DnsError::Http(_) => "dns_transport_error",
        crate::dns::DnsError::Db(_) => "database_error",
    }
}

/// Insert an unowned setup job in the same transaction as the deployment.
///
/// A request cannot safely own a lease until its transaction commits: the
/// transaction timestamp may be arbitrarily old and the worker cannot renew a
/// row that is not visible yet. The request claims this handle after commit,
/// immediately renews it with `clock_timestamp()`, and only then performs DNS
/// side effects.
pub async fn insert_setup_job(
    tx: &mut Transaction<'_, Postgres>,
    deployment_id: Uuid,
    source_deployment_id: Uuid,
    payload: &DeploymentApplyJobPayload,
    signed_required: bool,
    customer_config_hold_seconds: Option<i32>,
) -> Result<SetupJobLease, DeploymentJobError> {
    let (app_id, org_id) =
        sqlx::query_as::<_, (Uuid, Uuid)>("SELECT app_id, org_id FROM deployments WHERE id = $1")
            .bind(deployment_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(DeploymentJobError::InvalidPayload)?;
    payload.validate_for_app(app_id, org_id)?;
    let (payload_value, payload_sha256) = payload.canonical_value_and_hash()?;
    let log_encryption = payload
        .log_encryption
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| DeploymentJobError::InvalidPayload)?;
    let customer_config_hold = customer_config_hold_seconds.is_some();
    // Older workers only gate on next_attempt_at. Keep it infinite until release;
    // it must stay SQL-only because chrono cannot decode PostgreSQL infinity.
    let customer_config_hold_seconds = customer_config_hold_seconds.unwrap_or(0);
    sqlx::query(
        "INSERT INTO deployment_apply_jobs (
             deployment_id, app_id, org_id, source_deployment_id,
             payload_version, payload, payload_sha256,
             cleanup_app_on_setup_failure, signed_required,
             artifact_deployment_id, artifact_descriptor_core_hash,
             log_encryption, state, next_attempt_at,
             customer_config_hold, customer_config_hold_until
         )
         VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
             'setup_pending',
             CASE
                 WHEN $14 THEN 'infinity'::timestamptz
                 ELSE clock_timestamp() + $13::interval
             END,
             $14,
             CASE
                 WHEN $14 THEN clock_timestamp() + make_interval(secs => $15)
                 ELSE NULL
             END
         )",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .bind(source_deployment_id)
    .bind(payload.version)
    .bind(payload_value)
    .bind(payload_sha256.to_vec())
    .bind(payload.delete_app_on_setup_failure)
    .bind(signed_required)
    .bind(payload.artifact_deployment_id)
    .bind(
        payload
            .artifact_descriptor_core_hash
            .map(|hash| hash.to_vec()),
    )
    .bind(log_encryption)
    .bind(SETUP_RECOVERY_DELAY_SQL)
    .bind(customer_config_hold)
    .bind(customer_config_hold_seconds)
    .execute(&mut **tx)
    .await?;
    Ok(SetupJobLease { deployment_id })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomerConfigHoldRelease {
    Released,
    AlreadyReleased,
    /// This deployment was never held. The caller can continue; the roll was
    /// not waiting on the handshake.
    NotHeld,
    NotFound,
    /// The hold can no longer be released. The deployment must not roll.
    Unavailable(&'static str),
}

/// Release a customer-config roll hold so DNS setup and apply may start.
///
/// A late release, after the deadline, fails the deployment instead of
/// rolling. The previous workload is left in place.
pub async fn release_customer_config_hold(
    pool: &PgPool,
    org_id: Uuid,
    deployment_id: Uuid,
) -> Result<CustomerConfigHoldRelease, DeploymentJobError> {
    let app_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT app_id
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND org_id = $2",
    )
    .bind(deployment_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    let Some(app_id) = app_id else {
        return Ok(CustomerConfigHoldRelease::NotFound);
    };

    let mut tx = pool.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app_id).await?;
    let row: Option<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT state,
                customer_config_hold,
                customer_config_released_at IS NOT NULL,
                COALESCE(customer_config_hold_until <= clock_timestamp(), false)
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND org_id = $2
          FOR UPDATE",
    )
    .bind(deployment_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state, hold, released, expired)) = row else {
        tx.rollback().await?;
        return Ok(CustomerConfigHoldRelease::NotFound);
    };
    if !hold {
        tx.commit().await?;
        return Ok(CustomerConfigHoldRelease::NotHeld);
    }
    if released {
        tx.commit().await?;
        return Ok(CustomerConfigHoldRelease::AlreadyReleased);
    }
    if expired || state != "setup_pending" {
        if state == "setup_pending" {
            fail_unreleased_customer_config_hold_in_tx(&mut tx, deployment_id, app_id, org_id)
                .await?;
            tx.commit().await?;
            return Ok(CustomerConfigHoldRelease::Unavailable(
                "customer config roll hold expired before release; the running workload was left unchanged",
            ));
        }
        tx.commit().await?;
        return Ok(CustomerConfigHoldRelease::Unavailable(
            "deployment is no longer waiting for customer config; the running workload was left unchanged",
        ));
    }
    let updated = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET customer_config_released_at = clock_timestamp(),
                next_attempt_at = clock_timestamp(),
                updated_at = clock_timestamp()
          WHERE deployment_id = $1
            AND org_id = $2
            AND state = 'setup_pending'
            AND customer_config_hold
            AND customer_config_released_at IS NULL
            AND customer_config_hold_until > clock_timestamp()",
    )
    .bind(deployment_id)
    .bind(org_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        if fail_unreleased_customer_config_hold_in_tx(&mut tx, deployment_id, app_id, org_id)
            .await?
        {
            tx.commit().await?;
            return Ok(CustomerConfigHoldRelease::Unavailable(
                "customer config roll hold expired before release; the running workload was left unchanged",
            ));
        }
        return Err(DeploymentJobError::LeaseLost);
    }
    // Publish the released deployment only when signed-policy mode is already
    // active. An unconditional generation bump would turn a legacy-policy
    // installation's unsigned redeploy into an empty signed policy.
    crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx).await?;
    tx.commit().await?;
    Ok(CustomerConfigHoldRelease::Released)
}

/// Fail held deployments whose handshake deadline passed. Does not apply
/// the workload and does not change the app's current status.
pub async fn expire_customer_config_holds(pool: &PgPool) -> Result<u64, DeploymentJobError> {
    let due: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT deployment_id, app_id, org_id
           FROM deployment_apply_jobs
          WHERE customer_config_hold
            AND customer_config_released_at IS NULL
            AND state = 'setup_pending'
            AND lock_token IS NULL
            AND customer_config_hold_until <= clock_timestamp()
          ORDER BY customer_config_hold_until, deployment_id
          LIMIT 32",
    )
    .fetch_all(pool)
    .await?;
    let mut expired = 0u64;
    for (deployment_id, app_id, org_id) in due {
        let mut tx = pool.begin().await?;
        crate::deploy::lock_app_deployment_lane(&mut tx, app_id).await?;
        let failed =
            fail_unreleased_customer_config_hold_in_tx(&mut tx, deployment_id, app_id, org_id)
                .await?;
        tx.commit().await?;
        if failed {
            expired += 1;
        }
    }
    Ok(expired)
}

async fn fail_unreleased_customer_config_hold_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    deployment_id: Uuid,
    app_id: Uuid,
    org_id: Uuid,
) -> Result<bool, DeploymentJobError> {
    let job = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed',
                lock_token = NULL,
                locked_until = NULL,
                last_error_code = $4,
                updated_at = clock_timestamp()
          WHERE deployment_id = $1
            AND app_id = $2
            AND org_id = $3
            AND state = 'setup_pending'
            AND lock_token IS NULL
            AND customer_config_hold
            AND customer_config_hold_until <= clock_timestamp()
            AND customer_config_released_at IS NULL",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .bind(CUSTOMER_CONFIG_HOLD_EXPIRED)
    .execute(&mut **tx)
    .await?;
    if job.rows_affected() != 1 {
        return Ok(false);
    }
    let deployment = sqlx::query(
        "UPDATE deployments
            SET status = 'failed'::deploy_status_enum,
                spec_snapshot = jsonb_set(
                    spec_snapshot,
                    '{setup_state}',
                    to_jsonb($4::text),
                    true
                ),
                error_message = $5,
                completed_at = clock_timestamp()
          WHERE id = $1
            AND app_id = $2
            AND org_id = $3
            AND status IN (
                'pending'::deploy_status_enum,
                'applying'::deploy_status_enum,
                'watching'::deploy_status_enum
            )",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .bind(DEPLOYMENT_SETUP_FAILED)
    .bind(CUSTOMER_CONFIG_HOLD_EXPIRED)
    .execute(&mut **tx)
    .await?;
    if deployment.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    // Do not revoke signed policy. This deployment never became the running
    // workload, and the unreleased job is excluded from policy selection so
    // the previous authorization stays in place.
    Ok(true)
}

/// Insert a job whose setup was already satisfied (for example rollback).
pub async fn insert_ready_job(
    tx: &mut Transaction<'_, Postgres>,
    deployment_id: Uuid,
    source_deployment_id: Uuid,
    payload: &DeploymentApplyJobPayload,
    signed_required: bool,
) -> Result<(), DeploymentJobError> {
    let (app_id, org_id) =
        sqlx::query_as::<_, (Uuid, Uuid)>("SELECT app_id, org_id FROM deployments WHERE id = $1")
            .bind(deployment_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(DeploymentJobError::InvalidPayload)?;
    payload.validate_for_app(app_id, org_id)?;
    let (payload_value, payload_sha256) = payload.canonical_value_and_hash()?;
    let log_encryption = payload
        .log_encryption
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| DeploymentJobError::InvalidPayload)?;
    sqlx::query(
        "INSERT INTO deployment_apply_jobs (
             deployment_id, app_id, org_id, source_deployment_id,
             payload_version, payload, payload_sha256,
             cleanup_app_on_setup_failure, signed_required,
             artifact_deployment_id, artifact_descriptor_core_hash,
             log_encryption, state
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending')",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .bind(source_deployment_id)
    .bind(payload.version)
    .bind(payload_value)
    .bind(payload_sha256.to_vec())
    .bind(payload.delete_app_on_setup_failure)
    .bind(signed_required)
    .bind(payload.artifact_deployment_id)
    .bind(
        payload
            .artifact_descriptor_core_hash
            .map(|hash| hash.to_vec()),
    )
    .bind(log_encryption)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Finish the DNS setup owned by a request handler or a recovery worker.
pub async fn process_setup_job(
    state: &AppState,
    lease: SetupJobLease,
) -> Result<(), DeploymentJobError> {
    if let Some(job) = claim_job(
        &state.db,
        "setup_pending",
        "setting_up",
        Some(lease.deployment_id),
    )
    .await?
    {
        return process_claimed_setup_job(state, job).await;
    }

    // A dispatcher may have claimed the durable row in the small interval
    // between request commit and this call. Never return a false 500 or start
    // duplicate DNS work. Observe that owner; if its lease expires, reclaim by
    // ID, otherwise return once setup reaches an accepted/terminal state.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2 * 90 + 5);
    loop {
        let row = sqlx::query_as::<_, (String, bool)>(
            "SELECT state,
                    COALESCE(locked_until < clock_timestamp(), false)
               FROM deployment_apply_jobs
              WHERE deployment_id = $1",
        )
        .bind(lease.deployment_id)
        .fetch_optional(&state.db)
        .await?;
        match row {
            Some((job_state, _))
                if matches!(job_state.as_str(), "pending" | "running" | "completed") =>
            {
                return Ok(());
            }
            Some((job_state, _))
                if matches!(
                    job_state.as_str(),
                    "failed" | "cleanup_pending" | "cleaning_up"
                ) =>
            {
                return Err(DeploymentJobError::SetupFailed);
            }
            Some((job_state, expired))
                if job_state == "setup_pending" || (job_state == "setting_up" && expired) =>
            {
                if let Some(job) = claim_job(
                    &state.db,
                    "setup_pending",
                    "setting_up",
                    Some(lease.deployment_id),
                )
                .await?
                {
                    return process_claimed_setup_job(state, job).await;
                }
            }
            Some(_) => {}
            None => return Err(DeploymentJobError::SetupFailed),
        }
        if tokio::time::Instant::now() >= deadline {
            // The job remains durable and owned. Returning success here means
            // "accepted for asynchronous setup", not that DNS succeeded.
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Hold the app generation lane across an external setup/cleanup side effect.
/// No application or child row is locked while the external provider writes
/// its own CAP bookkeeping, avoiding a self-deadlock. The relational lease,
/// deployment generation and durable deleting phase are rechecked only after
/// the advisory lane has been acquired.
async fn acquire_job_side_effect_lane(
    state: &AppState,
    job: &ClaimedJob,
    expected_state: &'static str,
    expected_app_resources: Option<&App>,
) -> Result<Transaction<'static, Postgres>, DeploymentJobError> {
    let mut lane = state.db.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut lane, job.app_id).await?;
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM deployment_apply_jobs AS apply_job
               JOIN deployments AS deployment
                 ON deployment.id = apply_job.deployment_id
                AND deployment.app_id = apply_job.app_id
                AND deployment.org_id = apply_job.org_id
               JOIN apps AS app
                 ON app.id = apply_job.app_id
                AND app.org_id = apply_job.org_id
              WHERE apply_job.deployment_id = $1
                AND apply_job.app_id = $2
                AND apply_job.org_id = $3
                AND apply_job.state = $4
                AND apply_job.lock_token = $5
                AND app.status <> 'deleting'::app_status_enum
         )",
    )
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(expected_state)
    .bind(job.lock_token)
    .fetch_one(&mut *lane)
    .await?;
    if !current {
        return Err(DeploymentJobError::LeaseLost);
    }
    if let Some(expected) = expected_app_resources {
        let current_resources: Option<(String, Option<String>, Option<String>, String)> =
            sqlx::query_as(
                "SELECT domain, tee_domain, custom_domain, namespace
                   FROM apps
                  WHERE id = $1 AND org_id = $2",
            )
            .bind(job.app_id)
            .bind(job.org_id)
            .fetch_optional(&mut *lane)
            .await?;
        if current_resources
            != Some((
                expected.domain.clone(),
                expected.tee_domain.clone(),
                expected.custom_domain.clone(),
                expected.namespace.clone(),
            ))
        {
            return Err(DeploymentJobError::Authority);
        }
    }
    Ok(lane)
}

async fn process_claimed_setup_job(
    state: &AppState,
    job: ClaimedJob,
) -> Result<(), DeploymentJobError> {
    let payload = match job.decode_payload() {
        Ok(payload) => payload,
        Err(error @ DeploymentJobError::InvalidPayload) => {
            fail_unreadable_job(&state.db, &job, "setting_up").await;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let mut resources = vec![
        crate::mutation_leases::ResourceFence::dns(&payload.app.domain),
        crate::mutation_leases::ResourceFence::dns(
            payload
                .app
                .tee_domain
                .as_deref()
                .unwrap_or(&payload.app.domain),
        ),
        crate::mutation_leases::ResourceFence::kbs_policy(),
    ];
    if let Some(custom_domain) = payload.app.custom_domain.as_deref() {
        resources.push(crate::mutation_leases::ResourceFence::dns(custom_domain));
    }
    let mut mutation = match crate::mutation_leases::claim(
        state,
        job.app_id,
        "deployment_setup",
        job.deployment_id,
        false,
        resources.clone(),
    )
    .await
    {
        Ok(mutation) => mutation,
        Err(error) => {
            if matches!(error, crate::mutation_leases::MutationLeaseError::Busy) {
                // The requeue below is silent by design (it repeats every
                // few seconds); name the holder so a deploy stuck behind a
                // quarantined global fence is visible in the logs.
                crate::mutation_leases::warn_claim_busy(
                    &state.db,
                    "deployment_setup",
                    job.deployment_id,
                    Some(job.app_id),
                    &resources,
                )
                .await;
            }
            requeue_setup_job(&state.db, &job, DeploymentJobError::from(error).code()).await?;
            return Ok(());
        }
    };
    if state.dns.is_some() {
        mutation
            .arm_resource_scope_until_reconciled("dns_hostname")
            .await?;
    }
    let mut side_effect_lane =
        match acquire_job_side_effect_lane(state, &job, "setting_up", Some(&payload.app)).await {
            Ok(lane) => lane,
            Err(error) => {
                if matches!(error, DeploymentJobError::Authority) {
                    mark_setup_failed(&state.db, &job).await?;
                    reconcile_pending_kbs_with_mutation(state, &mutation).await?;
                }
                mutation.finish().await?;
                return Err(error);
            }
        };

    let setup = async {
        let tee_domain = payload
            .app
            .tee_domain
            .as_deref()
            .unwrap_or(&payload.app.domain);
        crate::dns::ensure_dns_pair(
            &state.db,
            &state.http_client,
            state.dns.as_ref(),
            job.app_id,
            &payload.app.domain,
            tee_domain,
        )
        .await?;
        if let Some(custom_domain) = payload.app.custom_domain.as_ref() {
            crate::dns::record_custom_domain(&state.db, job.app_id, custom_domain).await?;
        }
        Ok::<(), crate::dns::DnsError>(())
    };

    let outcome = mutation
        .guard_provider(with_lease_heartbeat(
            &state.db,
            job.deployment_id,
            job.lock_token,
            "setting_up",
            setup,
        ))
        .await??;
    match outcome {
        Ok(()) => {
            mark_setup_accepted_in_tx(&mut side_effect_lane, job.deployment_id, job.lock_token)
                .await?;
            mutation.finish_in_tx(&mut side_effect_lane).await?;
            side_effect_lane.commit().await?;
            Ok(())
        }
        Err(error) => {
            mutation.assert_current_in_tx(&mut side_effect_lane).await?;
            mark_setup_failed_in_tx(&mut side_effect_lane, &job).await?;
            side_effect_lane.commit().await?;
            let kbs = reconcile_pending_kbs_with_mutation(state, &mutation).await;
            if kbs_fence_is_releasable(&kbs) {
                // DNS may have accepted the failed request, so retain its
                // app/hostname quarantine while unblocking KBS revocation.
                release_kbs_resource(&state.db, &mut mutation).await?;
            }
            mutation
                .retain_resource_scope_until_reconciled("dns_hostname")
                .await?;
            Err(DeploymentJobError::Dns(error))
        }
    }
}

async fn requeue_setup_job(
    pool: &PgPool,
    job: &ClaimedJob,
    _reason: &'static str,
) -> Result<(), DeploymentJobError> {
    let result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'setup_pending',
                lock_token = NULL,
                locked_until = NULL,
                next_attempt_at = clock_timestamp() + $1::interval,
                last_error_code = NULL,
                updated_at = clock_timestamp()
          WHERE deployment_id = $2
            AND app_id = $3
            AND org_id = $4
            AND state = 'setting_up'
            AND lock_token = $5",
    )
    .bind(SETUP_RECOVERY_DELAY_SQL)
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(job.lock_token)
    .execute(pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

#[cfg(test)]
async fn mark_setup_accepted(
    pool: &PgPool,
    deployment_id: Uuid,
    lock_token: Uuid,
) -> Result<(), DeploymentJobError> {
    let mut tx = pool.begin().await?;
    mark_setup_accepted_in_tx(&mut tx, deployment_id, lock_token).await?;
    tx.commit().await?;
    Ok(())
}

async fn mark_setup_accepted_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    deployment_id: Uuid,
    lock_token: Uuid,
) -> Result<(), DeploymentJobError> {
    let deployment = sqlx::query(
        "UPDATE deployments
            SET spec_snapshot = jsonb_set(
                spec_snapshot,
                '{setup_state}',
                '\"accepted\"'::jsonb,
                true
            )
          WHERE id = $1
            AND spec_snapshot->>'setup_state' = $2",
    )
    .bind(deployment_id)
    .bind(DEPLOYMENT_SETUP_DNS_PENDING)
    .execute(&mut **tx)
    .await?;
    if deployment.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    let job = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'pending',
                attempts = 0,
                next_attempt_at = clock_timestamp(),
                lock_token = NULL,
                locked_until = NULL,
                last_error_code = NULL,
                updated_at = clock_timestamp()
          WHERE deployment_id = $1
            AND state = 'setting_up'
            AND lock_token = $2",
    )
    .bind(deployment_id)
    .bind(lock_token)
    .execute(&mut **tx)
    .await?;
    if job.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

async fn mark_setup_failed(pool: &PgPool, claimed: &ClaimedJob) -> Result<(), DeploymentJobError> {
    let mut tx = pool.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut tx, claimed.app_id).await?;
    mark_setup_failed_in_tx(&mut tx, claimed).await?;
    tx.commit().await?;
    Ok(())
}

async fn mark_setup_failed_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    claimed: &ClaimedJob,
) -> Result<(), DeploymentJobError> {
    let next_setup_state = if claimed.cleanup_app_on_setup_failure {
        DEPLOYMENT_SETUP_CLEANUP_PENDING
    } else {
        DEPLOYMENT_SETUP_FAILED
    };
    let next_job_state = if claimed.cleanup_app_on_setup_failure {
        "cleanup_pending"
    } else {
        "failed"
    };
    let job = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = $1,
                lock_token = NULL,
                locked_until = NULL,
                next_attempt_at = clock_timestamp(),
                last_error_code = $2,
                updated_at = clock_timestamp()
          WHERE deployment_id = $3
            AND app_id = $4
            AND org_id = $5
            AND state = 'setting_up'
            AND lock_token = $6",
    )
    .bind(next_job_state)
    .bind(DEPLOYMENT_SETUP_FAILED_MESSAGE)
    .bind(claimed.deployment_id)
    .bind(claimed.app_id)
    .bind(claimed.org_id)
    .bind(claimed.lock_token)
    .execute(&mut **tx)
    .await?;
    if job.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    let deployment = sqlx::query(
        "UPDATE deployments
            SET status = 'failed'::deploy_status_enum,
                spec_snapshot = jsonb_set(
                    spec_snapshot,
                    '{setup_state}',
                    to_jsonb($3::text),
                    true
                ),
                error_message = $1,
                completed_at = clock_timestamp()
          WHERE id = $2
            AND app_id = $4
            AND org_id = $5",
    )
    .bind(DEPLOYMENT_SETUP_FAILED_MESSAGE)
    .bind(claimed.deployment_id)
    .bind(next_setup_state)
    .bind(claimed.app_id)
    .bind(claimed.org_id)
    .execute(&mut **tx)
    .await?;
    if deployment.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    if claimed.cleanup_app_on_setup_failure {
        sqlx::query(
            "UPDATE apps
                SET status = 'failed'::app_status_enum,
                    updated_at = clock_timestamp()
              WHERE id = $1 AND org_id = $2",
        )
        .bind(claimed.app_id)
        .bind(claimed.org_id)
        .execute(&mut **tx)
        .await?;
    }
    crate::kbs::enqueue_signed_policy_revocation_if_active(tx).await?;
    Ok(())
}

async fn attempt_setup_cleanup(
    state: &AppState,
    app_id: Uuid,
    org_id: Uuid,
    expected_managed_pair: Option<(&str, &str)>,
) -> bool {
    if let Err(error) = crate::dns::delete_all_dns_records_for_app(
        &state.db,
        &state.http_client,
        state.dns.as_ref(),
        app_id,
    )
    .await
    {
        tracing::error!(
            app_id = %app_id,
            error_code = dns_error_code(&error),
            "failed to clean up DNS after deployment setup failure"
        );
        return false;
    }
    if let Some((app_host, tee_host)) = expected_managed_pair
        && let Err(error) = crate::dns::delete_managed_dns_pair_by_hostname(
            &state.db,
            &state.http_client,
            state.dns.as_ref(),
            app_id,
            app_host,
            tee_host,
        )
        .await
    {
        tracing::error!(
            app_id = %app_id,
            error_code = dns_error_code(&error),
            "failed to reconcile provider DNS after setup response loss"
        );
        return false;
    }

    let records_remain = match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM dns_records WHERE app_id = $1)",
    )
    .bind(app_id)
    .fetch_one(&state.db)
    .await
    {
        Ok(remaining) => remaining,
        Err(_error) => {
            tracing::error!(
                app_id = %app_id,
                error_code = "database_error",
                "failed to verify DNS cleanup after deployment setup failure"
            );
            return false;
        }
    };
    if records_remain {
        tracing::error!(
            app_id = %app_id,
            "DNS cleanup left tracked records; retaining app for reconciliation"
        );
        return false;
    }

    let _ = org_id;
    true
}

async fn process_cleanup_job(state: &AppState, job: ClaimedJob) {
    if !job.cleanup_app_on_setup_failure {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = "invalid_job_payload",
            "refused cleanup job without relational cleanup ownership"
        );
        return;
    }
    let expected_app = job.decode_payload().ok().map(|payload| payload.app);
    let hostnames = match sqlx::query_scalar::<_, String>(
        "SELECT hostname FROM dns_records WHERE app_id = $1 ORDER BY hostname",
    )
    .bind(job.app_id)
    .fetch_all(&state.db)
    .await
    {
        Ok(hostnames) => hostnames,
        Err(_) => {
            let _ = release_cleanup_for_retry(&state.db, job.deployment_id, job.lock_token).await;
            return;
        }
    };
    let mut resources: Vec<_> = hostnames
        .iter()
        .map(|hostname| crate::mutation_leases::ResourceFence::dns(hostname))
        .collect();
    if let Some(app) = expected_app.as_ref() {
        resources.push(crate::mutation_leases::ResourceFence::dns(&app.domain));
        resources.push(crate::mutation_leases::ResourceFence::dns(
            app.tee_domain.as_deref().unwrap_or(&app.domain),
        ));
        if let Some(custom_domain) = app.custom_domain.as_deref() {
            resources.push(crate::mutation_leases::ResourceFence::dns(custom_domain));
        }
    }
    let mut mutation = match crate::mutation_leases::claim(
        state,
        job.app_id,
        "deployment_cleanup",
        job.deployment_id,
        true,
        resources,
    )
    .await
    {
        Ok(mutation) => mutation,
        Err(error) => {
            let _ = release_cleanup_for_retry(&state.db, job.deployment_id, job.lock_token).await;
            tracing::info!(
                deployment_id = %job.deployment_id,
                error_code = DeploymentJobError::from(error).code(),
                "deferred durable deployment cleanup behind mutation fence"
            );
            return;
        }
    };
    if state.dns.is_some()
        && mutation
            .arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .is_err()
    {
        let _ = release_cleanup_for_retry(&state.db, job.deployment_id, job.lock_token).await;
        return;
    }
    let mut side_effect_lane =
        match acquire_job_side_effect_lane(state, &job, "cleaning_up", None).await {
            Ok(lane) => lane,
            Err(error) => {
                let _ = mutation.finish().await;
                tracing::info!(
                    deployment_id = %job.deployment_id,
                    error_code = error.code(),
                    "skipped stale durable deployment cleanup"
                );
                return;
            }
        };
    let current_hostnames = match sqlx::query_scalar::<_, String>(
        "SELECT hostname FROM dns_records WHERE app_id = $1 ORDER BY hostname",
    )
    .bind(job.app_id)
    .fetch_all(&mut *side_effect_lane)
    .await
    {
        Ok(hostnames) => hostnames,
        Err(_) => return,
    };
    if current_hostnames != hostnames {
        if mutation.finish_in_tx(&mut side_effect_lane).await.is_ok()
            && release_cleanup_for_retry_in_tx(
                &mut side_effect_lane,
                job.deployment_id,
                job.lock_token,
            )
            .await
            .is_ok()
        {
            let _ = side_effect_lane.commit().await;
        }
        return;
    }
    let outcome = mutation
        .guard_provider(with_lease_heartbeat(
            &state.db,
            job.deployment_id,
            job.lock_token,
            "cleaning_up",
            attempt_setup_cleanup(
                state,
                job.app_id,
                job.org_id,
                expected_app.as_ref().map(|app| {
                    (
                        app.domain.as_str(),
                        app.tee_domain.as_deref().unwrap_or(&app.domain),
                    )
                }),
            ),
        ))
        .await;
    let mut deleted_app_identity: Option<(Uuid, String, String)> = None;
    match outcome {
        Ok(Ok(true)) => {
            if sqlx::query("SAVEPOINT cleanup_app_delete")
                .execute(&mut *side_effect_lane)
                .await
                .is_err()
                || mutation.finish_in_tx(&mut side_effect_lane).await.is_err()
            {
                return;
            }
            let mut app_delete = sqlx::query("DELETE FROM apps WHERE id = $1 AND org_id = $2")
                .bind(job.app_id)
                .bind(job.org_id)
                .execute(&mut *side_effect_lane)
                .await;
            if app_delete
                .as_ref()
                .is_ok_and(|deleted| deleted.rows_affected() > 0)
                && let Err(error) = forget_proxy_listener(&mut side_effect_lane, job.app_id).await
            {
                app_delete = Err(error);
            }
            deleted_app_identity = expected_app
                .as_ref()
                .filter(|_| app_delete.is_ok())
                .map(|app| (app.id, app.name.clone(), app.namespace.clone()));
            if app_delete.is_err() {
                if sqlx::query("ROLLBACK TO SAVEPOINT cleanup_app_delete")
                    .execute(&mut *side_effect_lane)
                    .await
                    .is_err()
                    || sqlx::query("RELEASE SAVEPOINT cleanup_app_delete")
                        .execute(&mut *side_effect_lane)
                        .await
                        .is_err()
                    || mutation.finish_in_tx(&mut side_effect_lane).await.is_err()
                    || release_cleanup_for_retry_in_tx(
                        &mut side_effect_lane,
                        job.deployment_id,
                        job.lock_token,
                    )
                    .await
                    .is_err()
                {
                    return;
                }
            } else if sqlx::query("RELEASE SAVEPOINT cleanup_app_delete")
                .execute(&mut *side_effect_lane)
                .await
                .is_err()
            {
                return;
            }
        }
        Ok(Ok(false)) => {
            if mutation
                .assert_current_in_tx(&mut side_effect_lane)
                .await
                .is_err()
            {
                return;
            }
            if mutation
                .retain_resource_scope_until_reconciled_in_tx(&mut side_effect_lane, "dns_hostname")
                .await
                .is_err()
            {
                return;
            }
            if let Err(error) = release_cleanup_for_retry_in_tx(
                &mut side_effect_lane,
                job.deployment_id,
                job.lock_token,
            )
            .await
            {
                tracing::error!(deployment_id = %job.deployment_id, error_code = error.code(), "failed to schedule durable deployment cleanup retry");
                return;
            }
        }
        Ok(Err(error)) => {
            tracing::error!(deployment_id = %job.deployment_id, error_code = error.code(), "durable deployment cleanup lost its lease");
            return;
        }
        Err(_) => {
            tracing::error!(deployment_id = %job.deployment_id, error_code = "app_mutation_lease_lost", "durable deployment cleanup lost provider mutation authority");
            return;
        }
    }
    // Single commit point for the durable cleanup; the TEE probe failure
    // signature is dropped only after it succeeds, so a concurrent status
    // probe that read the app pre-commit can no longer repopulate the
    // signature after the clear (#219 review).
    let cleanup_committed = side_effect_lane.commit().await.is_ok();
    if !cleanup_committed {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = "database_error",
            "failed to publish durable deployment cleanup"
        );
    } else if let Some((app_id, app_name, app_namespace)) = deleted_app_identity {
        // The cleanup transaction is committed and the app row is gone:
        // drop any TEE probe failure signature so a recreated app of the
        // same name starts from a clean rate-limit state instead of
        // inheriting (and suppressing) this incarnation's last failure.
        crate::routes::status::clear_tee_probe_failure_state(
            state,
            app_id,
            &app_name,
            &app_namespace,
        );
    }
}

async fn release_cleanup_for_retry(
    pool: &PgPool,
    deployment_id: Uuid,
    lock_token: Uuid,
) -> Result<(), DeploymentJobError> {
    let mut tx = pool.begin().await?;
    release_cleanup_for_retry_in_tx(&mut tx, deployment_id, lock_token).await?;
    tx.commit().await?;
    Ok(())
}

async fn release_cleanup_for_retry_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    deployment_id: Uuid,
    lock_token: Uuid,
) -> Result<(), DeploymentJobError> {
    let result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'cleanup_pending',
                lock_token = NULL,
                locked_until = NULL,
                next_attempt_at = clock_timestamp() + $1::interval,
                last_error_code = $2,
                updated_at = clock_timestamp()
          WHERE deployment_id = $3
            AND state = 'cleaning_up'
            AND lock_token = $4",
    )
    .bind(CLEANUP_RETRY_INTERVAL_SQL)
    .bind(DEPLOYMENT_SETUP_FAILED_MESSAGE)
    .bind(deployment_id)
    .bind(lock_token)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

/// Start the durable dispatcher after migrations and runtime configuration
/// have loaded.  Every API replica may run this loop; `FOR UPDATE SKIP LOCKED`
/// and lease tokens ensure that only one owns a job at a time.
pub fn spawn_deployment_dispatcher(state: AppState, shutdown: tokio_util::sync::CancellationToken) {
    let repair_state = state.clone();
    crate::reconciler::spawn_reconciler("orphan-lease-repair", shutdown.clone(), async move {
        loop {
            match crate::mutation_leases::reconcile_orphaned_deployment_apply_leases(
                &repair_state.db,
            )
            .await
            {
                Ok(repaired) if repaired > 0 => tracing::warn!(
                    repaired,
                    "bounded orphaned deployment namespace mutation leases"
                ),
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    error_code = "orphaned_deployment_lease_repair_failed",
                    "failed to repair orphaned deployment namespace mutation leases"
                ),
            }
            match crate::mutation_leases::reconcile_orphaned_custom_domain_fences(&repair_state.db)
                .await
            {
                Ok(repaired) if repaired > 0 => {
                    tracing::warn!(repaired, "bounded orphaned custom-domain namespace fences")
                }
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    error_code = "orphaned_custom_domain_fence_repair_failed",
                    "failed to repair orphaned custom-domain namespace fences"
                ),
            }
            // Non-delete dns_hostname fences (cap#442): the create/setup/
            // cleanup kinds only ever `ensure_dns_pair`, so once their
            // owner is gone, expiry plus the ordinary quarantine is
            // authority to bound the fence for retry — pure database work,
            // so it shares this tick. The delete kind stays #440's
            // provider-level sweep's alone.
            match crate::mutation_leases::reconcile_stranded_non_delete_dns_fences(&repair_state.db)
                .await
            {
                Ok(repaired) if repaired > 0 => {
                    tracing::warn!(repaired, "bounded stranded non-delete dns_hostname fences")
                }
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    error_code = "non_delete_dns_fence_repair_failed",
                    "failed to bound stranded non-delete dns_hostname fences"
                ),
            }
            match expire_customer_config_holds(&repair_state.db).await {
                Ok(expired) if expired > 0 => tracing::warn!(
                    expired,
                    "expired customer-config roll holds without applying"
                ),
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    error_code = "customer_config_hold_expiry_failed",
                    "failed to expire customer-config roll holds"
                ),
            }
            tokio::time::sleep(TERMINAL_LEASE_REPAIR_INTERVAL).await;
        }
    });

    // Retained-namespace fence reconciliation probes Kubernetes and can be
    // held up by slow/unreachable API servers, so it runs on its own task:
    // orphaned-apply repair must never wait behind a stalled namespace GET.
    let retained_state = state.clone();
    crate::reconciler::spawn_reconciler("retained-fence-release", shutdown.clone(), async move {
        loop {
            // Retained-namespace fences from incomplete failed-apply teardowns
            // are released only after reconciliation observes the namespace
            // gone; fail closed on any uncertainty.
            match crate::mutation_leases::release_retained_deployment_namespace_fences(
                &retained_state.db,
                &retained_state.kube_client,
            )
            .await
            {
                Ok(released) if released > 0 => tracing::info!(
                    released,
                    "released retained deployment namespace fences after confirmed namespace deletion"
                ),
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    error_code = "retained_namespace_fence_repair_failed",
                    "failed to release retained deployment namespace fences"
                ),
            }
            tokio::time::sleep(TERMINAL_LEASE_REPAIR_INTERVAL).await;
        }
    });
    // Stranded app-delete DNS fences (cap#438): the sweep re-issues the
    // idempotent app-scoped provider delete for an app that is still deleting,
    // then CAS-releases the fence. Provider I/O can be slow, so it is its own
    // task like the retained-namespace probe.
    let dns_fence_state = state.clone();
    crate::reconciler::spawn_reconciler("dns-fence-release", shutdown.clone(), async move {
        loop {
            match crate::mutation_leases::release_stranded_dns_delete_fences(&dns_fence_state).await
            {
                Ok(released) if released > 0 => tracing::info!(
                    released,
                    "released stranded dns_hostname delete fences after reconciliation"
                ),
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    error_code = "stranded_dns_fence_repair_failed",
                    "failed to release stranded dns_hostname delete fences"
                ),
            }
            tokio::time::sleep(TERMINAL_LEASE_REPAIR_INTERVAL).await;
        }
    });
    let setup_worker_slots = Arc::new(tokio::sync::Semaphore::new(MAX_SETUP_WORKERS));
    let configured_apply_workers =
        apply_worker_limit(state.deployment_apply_permits.available_permits());
    let apply_worker_slots = Arc::new(tokio::sync::Semaphore::new(configured_apply_workers));
    let owner_wait_probe_slots =
        Arc::new(tokio::sync::Semaphore::new(MAX_OWNER_WAIT_PROBE_WORKERS));
    crate::reconciler::spawn_reconciler("deployment-dispatcher", shutdown.clone(), async move {
        loop {
            let mut found_work = false;

            if let Ok(worker_slot) = setup_worker_slots.clone().try_acquire_owned() {
                match claim_setup_job(&state.db).await {
                    Ok(Some(job)) => {
                        found_work = true;
                        let worker_state = state.clone();
                        tokio::spawn(async move {
                            let _worker_slot = worker_slot;
                            let deployment_id = job.deployment_id;
                            if let Err(error) = process_claimed_setup_job(&worker_state, job).await
                            {
                                tracing::error!(
                                    deployment_id = %deployment_id,
                                    error_code = error.code(),
                                    "durable deployment DNS setup failed"
                                );
                            }
                        });
                    }
                    Ok(None) => match claim_cleanup_job(&state.db).await {
                        Ok(Some(job)) => {
                            found_work = true;
                            let worker_state = state.clone();
                            tokio::spawn(async move {
                                let _worker_slot = worker_slot;
                                process_cleanup_job(&worker_state, job).await;
                            });
                        }
                        Ok(None) => drop(worker_slot),
                        Err(error) => {
                            drop(worker_slot);
                            tracing::error!(
                                error_code = error.code(),
                                "failed to claim durable deployment cleanup job"
                            );
                        }
                    },
                    Err(error) => {
                        drop(worker_slot);
                        tracing::error!(
                            error_code = error.code(),
                            "failed to claim durable deployment setup job"
                        );
                    }
                }
            }

            if let Ok(worker_slot) = apply_worker_slots.clone().try_acquire_owned() {
                match claim_apply_job(&state.db).await {
                    Ok(Some(job)) => {
                        found_work = true;
                        let worker_state = state.clone();
                        tokio::spawn(async move {
                            process_apply_job(worker_state, job, worker_slot).await;
                        });
                    }
                    Ok(None) => drop(worker_slot),
                    Err(error) => {
                        drop(worker_slot);
                        tracing::error!(
                            error_code = error.code(),
                            "failed to claim durable deployment apply job"
                        );
                    }
                }
            }

            // Extended owner-wait probes run on their own bounded lane so a
            // backlog of locked apps can never occupy shared apply-worker
            // slots or head-of-line block fresh deployments (#387).
            if let Ok(worker_slot) = owner_wait_probe_slots.clone().try_acquire_owned() {
                match claim_owner_wait_probe_job(&state.db).await {
                    Ok(Some(job)) => {
                        found_work = true;
                        let worker_state = state.clone();
                        tokio::spawn(async move {
                            process_apply_job(worker_state, job, worker_slot).await;
                        });
                    }
                    Ok(None) => drop(worker_slot),
                    Err(error) => {
                        drop(worker_slot);
                        tracing::error!(
                            error_code = error.code(),
                            "failed to claim durable deployment owner-wait probe job"
                        );
                    }
                }
            }

            if found_work {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(IDLE_POLL_INTERVAL).await;
            }
        }
    });
}

async fn claim_setup_job(pool: &PgPool) -> Result<Option<ClaimedJob>, DeploymentJobError> {
    claim_job(pool, "setup_pending", "setting_up", None).await
}

async fn claim_apply_job(pool: &PgPool) -> Result<Option<ClaimedJob>, DeploymentJobError> {
    // The shared apply lane must never pick up extended owner-wait probes:
    // their job rows stay oldest across the requeue loop, so without the
    // exclusion their due re-checks head-of-line block fresh deployments for
    // as long as the owner stays absent (#387).
    claim_job_candidate(
        pool,
        "pending",
        "running",
        None,
        false,
        OwnerWaitProbeFilter::Exclude,
    )
    .await
}

/// Claim one past-budget watching observation for the bounded probe lane —
/// the extended owner-wait probe shape (normally a locked password-mode
/// create whose rollout budget is spent and that only waits for a late
/// unlock). The claim-time predicate reads durable deployment rows only:
/// the owner-wait classification inputs (password mode, creating snapshot)
/// live in the frozen job payload, so a past-budget straggler that is not
/// an owner wait can also land here. That is deliberate — `watch()` gives
/// such a row a zero-length slice and the publish terminalizes it on its
/// first claim, at no meaningful cost — and it keeps every past-budget row
/// on exactly one lane (#387).
async fn claim_owner_wait_probe_job(
    pool: &PgPool,
) -> Result<Option<ClaimedJob>, DeploymentJobError> {
    claim_job_candidate(
        pool,
        "pending",
        "running",
        None,
        false,
        OwnerWaitProbeFilter::Only,
    )
    .await
}

async fn claim_cleanup_job(pool: &PgPool) -> Result<Option<ClaimedJob>, DeploymentJobError> {
    claim_job(pool, "cleanup_pending", "cleaning_up", None).await
}

/// Routing filter for extended owner-wait probe candidates in
/// [`claim_job_candidate`]. The shared apply lane's `Exclude` and the probe
/// lane's `Only` are exact complements over the same predicate, so every
/// row is claimable by exactly one lane and no job can be stranded by both
/// lanes refusing it. Targeted claims (a concrete `only_deployment_id`, and
/// the setup/cleanup lanes, whose states never observe rollouts) pass
/// `Any` and keep claim semantics unchanged.
#[derive(Debug, Clone, Copy)]
enum OwnerWaitProbeFilter {
    Any,
    Only,
    Exclude,
}

impl OwnerWaitProbeFilter {
    fn as_sql_arg(self) -> Option<bool> {
        match self {
            OwnerWaitProbeFilter::Any => None,
            OwnerWaitProbeFilter::Only => Some(true),
            OwnerWaitProbeFilter::Exclude => Some(false),
        }
    }
}

async fn claim_job(
    pool: &PgPool,
    ready_state: &str,
    claimed_state: &str,
    only_deployment_id: Option<Uuid>,
) -> Result<Option<ClaimedJob>, DeploymentJobError> {
    claim_job_candidate(
        pool,
        ready_state,
        claimed_state,
        only_deployment_id,
        only_deployment_id.is_some(),
        OwnerWaitProbeFilter::Any,
    )
    .await
}

async fn claim_job_candidate(
    pool: &PgPool,
    ready_state: &str,
    claimed_state: &str,
    only_deployment_id: Option<Uuid>,
    bypass_recovery_delay: bool,
    owner_wait_probe: OwnerWaitProbeFilter,
) -> Result<Option<ClaimedJob>, DeploymentJobError> {
    let lock_token = Uuid::new_v4();
    let job = sqlx::query_as::<_, ClaimedJob>(
        // The $9 probe predicate (a deployment durably `watching` past its
        // persisted rollout budget, still only observing for a late unlock)
        // is evaluated once here and drives both lane directions: the shared
        // apply lane passes false and the probe lane true over the exact
        // same expression, so the lanes partition the candidate set with no
        // gap a job could fall through (#387).
        //
        // Cost note (#402): the EXISTS runs per head-of-queue candidate row,
        // so a shared-lane claim with N past-budget rows pays N probes
        // before reaching a fresh deploy. The bound is the backlog size, not
        // the claim rate; the probe-lane queue-depth metric named on
        // `MAX_OWNER_WAIT_PROBE_WORKERS` must land before signup widens the
        // backlog.
        "WITH candidate AS (
             SELECT deployment_id
               FROM deployment_apply_jobs
              WHERE payload_version BETWEEN $4 AND $5
                AND (
                    (
                        state = $1
                        AND (
                            $8
                            OR next_attempt_at <= clock_timestamp()
                        )
                    )
                    OR (state = $2 AND locked_until < clock_timestamp())
                )
                AND ($7::uuid IS NULL OR deployment_id = $7)
                AND (
                    NOT customer_config_hold
                    OR customer_config_released_at IS NOT NULL
                )
                AND (
                    $9::boolean IS NULL
                    OR (
                        EXISTS (
                            SELECT 1
                              FROM deployments AS observe
                             WHERE observe.id = deployment_apply_jobs.deployment_id
                               AND observe.status = 'watching'::deploy_status_enum
                               AND observe.manifest_hash IS NOT NULL
                               AND observe.observing_since IS NOT NULL
                               AND observe.observing_since
                                   + observe.rollout_timeout_millis * interval '1 millisecond'
                                   <= clock_timestamp()
                        )
                    ) = $9
                )
              ORDER BY created_at, deployment_id
              FOR UPDATE SKIP LOCKED
              LIMIT 1
         )
         UPDATE deployment_apply_jobs AS job
            SET state = $2,
                lock_token = $3,
                locked_until = clock_timestamp() + $6::interval,
                attempts = attempts + 1,
                updated_at = clock_timestamp()
           FROM candidate
          WHERE job.deployment_id = candidate.deployment_id
         RETURNING job.deployment_id, job.app_id, job.org_id,
                   job.source_deployment_id, job.payload_version,
                   job.lock_token, job.payload, job.payload_sha256,
                   job.cleanup_app_on_setup_failure, job.signed_required,
                   job.artifact_deployment_id,
                   job.artifact_descriptor_core_hash, job.log_encryption",
    )
    .bind(ready_state)
    .bind(claimed_state)
    .bind(lock_token)
    .bind(MIN_SUPPORTED_JOB_PAYLOAD_VERSION)
    .bind(MAX_SUPPORTED_JOB_PAYLOAD_VERSION)
    .bind(LEASE_INTERVAL_SQL)
    .bind(only_deployment_id)
    .bind(bypass_recovery_delay)
    .bind(owner_wait_probe.as_sql_arg())
    .fetch_optional(pool)
    .await?;
    Ok(job)
}

async fn process_apply_job(
    state: AppState,
    job: ClaimedJob,
    _worker_slot: tokio::sync::OwnedSemaphorePermit,
) {
    let deployment_id = job.deployment_id;
    let lock_token = job.lock_token;
    let payload = match job.decode_payload() {
        Ok(payload) => payload,
        Err(DeploymentJobError::InvalidPayload) => {
            fail_unreadable_job(&state.db, &job, "running").await;
            return;
        }
        Err(_) => return,
    };

    let result = with_lease_heartbeat(
        &state.db,
        deployment_id,
        lock_token,
        "running",
        apply_claimed_job(&state, &job, &payload),
    )
    .await;

    match result {
        Ok(Ok(JobApplyOutcome::Applied(outcome))) => {
            // The watcher owns no mutation lease: publication is fenced by the
            // job lock token and generation, so a superseded or deleting
            // generation fails closed here without releasing anything.
            match publish_rollout_outcome_with_mutation(&state.db, &job, &outcome, None).await {
                Err(error) => {
                    tracing::error!(
                        deployment_id = %deployment_id,
                        error_code = error.code(),
                        "failed to publish durable deployment rollout outcome"
                    );
                }
                Ok(true) => {
                    // The publish transaction already enqueued the signed-policy
                    // revocation. Converge it under a freshly claimed global
                    // fence; the periodic reconciler covers a lost race.
                    if let Err(error) = reconcile_pending_kbs_for_apply(&state, deployment_id).await
                    {
                        tracing::error!(
                            deployment_id = %deployment_id,
                            error_code = error.code(),
                            "failed rollout revocation remains durably pending"
                        );
                    }
                }
                Ok(false) => {}
            }
        }
        Ok(Ok(JobApplyOutcome::AlreadyTerminal)) => {
            if let Err(error) =
                finish_job(&state.db, deployment_id, lock_token, "completed", None).await
            {
                tracing::error!(
                    deployment_id = %deployment_id,
                    error_code = error.code(),
                    "failed to complete terminal durable deployment job"
                );
            }
        }
        Ok(Ok(JobApplyOutcome::ApplyFailed(error, mutation)))
            if error.is_trustee_rollout_timeout() =>
        {
            requeue_after_trustee_rollout_timeout(&state, &job, &payload.app, &error, mutation)
                .await;
        }
        Ok(Ok(JobApplyOutcome::ApplyFailed(error, mutation)))
            if error.should_requeue_without_terminal_failure() =>
        {
            // The reconciliation timed out or encountered a newer rollout.
            // The provider may have accepted earlier writes in this attempt:
            // retain the mutation fence's quarantine before another worker
            // retries the same durable deployment, rather than terminalizing it.
            if let Err(requeue_error) = requeue_apply_job(&state.db, &job, error.code()).await {
                tracing::error!(deployment_id = %deployment_id,
                    error_code = requeue_error.code(),
                    "failed to requeue deferred pull-secret reconciliation");
            }
            if let Err(release_error) = mutation.release_after_provider_quarantine().await {
                tracing::error!(deployment_id = %deployment_id,
                    error_code = DeploymentJobError::from(release_error).code(),
                    "failed to quarantine deferred deployment mutation");
            }
        }
        Ok(Ok(JobApplyOutcome::ApplyFailed(error, mutation))) => {
            fail_apply_job_with_mutation(&state, &job, &error, Some(mutation), Some(&payload.app))
                .await;
        }
        Ok(Err(error)) if error.should_requeue_without_terminal_failure() => {
            if matches!(
                error,
                DeploymentJobError::Mutation(crate::mutation_leases::MutationLeaseError::Busy)
            ) {
                crate::mutation_leases::warn_claim_busy(
                    &state.db,
                    "deployment_apply",
                    deployment_id,
                    Some(job.app_id),
                    &deployment_apply_resource_fences(&payload.app),
                )
                .await;
            }
            match requeue_or_exhaust_apply_job(&state.db, &job).await {
                Ok(true) => {
                    tracing::warn!(
                        deployment_id = %deployment_id,
                        original_error_code = error.code(),
                        error_code = DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE,
                        "terminalized transient contention retries"
                    );
                    // The transient failures that fed this requeue loop may
                    // have left partial provider state (namespace objects,
                    // routes) behind, and the bare terminal publisher above
                    // does not compensate. Reacquire this generation's
                    // fences and run the same compensating cleanup an
                    // immediate terminal apply failure runs, then converge
                    // the signed-policy revocation that publication enqueued.
                    compensate_after_retry_exhaustion(&state, &job, &payload.app).await;
                }
                Ok(false) => {}
                Err(retry_error) => {
                    tracing::error!(
                        deployment_id = %deployment_id,
                        error_code = retry_error.code(),
                        original_error_code = error.code(),
                        "failed to requeue durable deployment after transient contention"
                    );
                }
            }
        }
        Ok(Err(error)) => {
            fail_apply_job(&state, &job, &error).await;
        }
        Err(error) => {
            tracing::error!(
                deployment_id = %deployment_id,
                error_code = error.code(),
                "durable deployment job lost its lease"
            );
        }
    }
}

/// Requeue an apply whose signed-policy publication timed out waiting for
/// Trustee, releasing this attempt's fences immediately.
///
/// `apply_deployment_manifests` converges KBS before it arms the namespace
/// fence or sends any namespace/edge write, and `RolloutTimedOut` is returned
/// only after every KBS write was awaited to a known outcome. Nothing of this
/// attempt can therefore still land, so the lease is finished instead of
/// being left to the reclaim quarantine — which would hold the global
/// `kbs_policy` fence against every other deployment for up to 540 s.
async fn requeue_after_trustee_rollout_timeout(
    state: &AppState,
    job: &ClaimedJob,
    app: &App,
    error: &DeploymentJobError,
    mutation: crate::mutation_leases::AppMutationLease,
) {
    if matches!(
        apply_job_retries_exhausted(&state.db, job.deployment_id).await,
        Ok(true)
    ) {
        fail_apply_job_with_mutation(state, job, error, Some(mutation), Some(app)).await;
        return;
    }
    tracing::warn!(
        deployment_id = %job.deployment_id,
        error_code = "kbs_trustee_rollout_timeout",
        "Trustee was not Ready within the signed-policy publication wait; requeueing the deployment apply"
    );
    if let Err(requeue_error) = requeue_apply_job(&state.db, job, error.code()).await {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = requeue_error.code(),
            "failed to requeue deployment apply after a Trustee rollout timeout"
        );
    }
    if let Err(release_error) = mutation.finish().await {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = DeploymentJobError::from(release_error).code(),
            "failed to release deployment mutation fences after a Trustee rollout timeout; they stay owned through the reclaim quarantine"
        );
    }
}

async fn requeue_apply_job(
    pool: &PgPool,
    job: &ClaimedJob,
    _reason: &'static str,
) -> Result<(), DeploymentJobError> {
    let result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'pending',
                lock_token = NULL,
                locked_until = NULL,
                next_attempt_at = clock_timestamp() + make_interval(secs =>
                    LEAST(
                        $1::bigint * (1::bigint << LEAST(GREATEST(attempts - 1, 0), $6::int)),
                        $2::bigint
                    )),
                contention_started_at = COALESCE(contention_started_at, clock_timestamp()),
                last_error_code = NULL,
                updated_at = clock_timestamp()
          WHERE deployment_id = $3
            AND app_id = $4
            AND org_id = $5
            AND state = 'running'
            AND lock_token = $7",
    )
    .bind(APPLY_RETRY_BASE_SECS)
    .bind(APPLY_RETRY_BACKOFF_CEILING_SECS)
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(APPLY_RETRY_BACKOFF_SHIFT_CAP)
    .bind(job.lock_token)
    .execute(pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

/// Has this job's requeue-without-terminal loop outlived every legitimate
/// retry window (#231)?
///
/// Two anchored horizons, both wall-clock so legitimately long rollout
/// budgets (storage-scaled observation windows) are never terminalized
/// early:
///
/// * a `watching` deployment whose observation anchor is past its persisted
///   rollout budget plus the nonterminal grace — the password owner-wait
///   class that deliberately keeps observing past its budget;
/// * otherwise, a job whose transient-contention requeues have spanned the
///   contention horizon since its first contention retry.
async fn apply_job_retries_exhausted(
    pool: &PgPool,
    deployment_id: Uuid,
) -> Result<bool, DeploymentJobError> {
    let exhausted = sqlx::query_scalar::<_, bool>(
        // Round 2 (Devin BUG): incomplete provenance no longer blocks
        // exhaustion — cleanup now accepts the pre-ledger live annotation
        // when the marker is set (see cleanup_after_terminal_apply_failure),
        // so leaving such jobs on the requeue loop forever has no remaining
        // purpose and strands every deployment in flight at 0078 time.
        "SELECT ((
                d.status = 'watching'::deploy_status_enum
                AND d.observing_since IS NOT NULL
                AND clock_timestamp() > d.observing_since
                    + make_interval(secs => d.rollout_timeout_millis / 1000.0)
                    + make_interval(secs => $2)
            )
            OR (
                (d.status <> 'watching'::deploy_status_enum OR d.observing_since IS NULL)
                AND j.contention_started_at IS NOT NULL
                AND clock_timestamp() > j.contention_started_at + make_interval(secs => $3)
            ))
           FROM deployments AS d
           JOIN deployment_apply_jobs AS j ON j.deployment_id = d.id
          WHERE d.id = $1",
    )
    .bind(deployment_id)
    .bind(NONTERMINAL_OBSERVATION_GRACE_SECS)
    .bind(APPLY_CONTENTION_HORIZON_SECS)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false);
    Ok(exhausted)
}

/// Requeue a transiently contended apply job with attempt-scaled backoff —
/// or, once the requeue loop has outlived every legitimate retry window,
/// publish the terminal retry-exhausted failure so the deployment, app, and
/// job rows surface the wedge instead of retrying forever (#231).
async fn requeue_or_exhaust_apply_job(
    pool: &PgPool,
    job: &ClaimedJob,
) -> Result<bool, DeploymentJobError> {
    if apply_job_retries_exhausted(pool, job.deployment_id).await? {
        publish_apply_failure_with_mutation(pool, job, DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE, None)
            .await?;
        return Ok(true);
    }
    requeue_apply_job(pool, job, "apply_retry").await?;
    Ok(false)
}

/// The provider fences a durable deployment apply claims, in the canonical
/// claim order (scope/key sorted by `claim`). Shared by the apply path's
/// construction and the retry-exhaustion compensation so the two can never
/// drift apart.
fn deployment_apply_resource_fences(app: &App) -> Vec<crate::mutation_leases::ResourceFence> {
    let mut resources = vec![
        crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
        crate::mutation_leases::ResourceFence::kbs_policy(),
        crate::mutation_leases::ResourceFence::edge_config(),
        crate::mutation_leases::ResourceFence::edge(&app.domain),
    ];
    if let Some(tee_domain) = app.tee_domain.as_deref() {
        resources.push(crate::mutation_leases::ResourceFence::edge(tee_domain));
    }
    if let Some(custom_domain) = app.custom_domain.as_deref() {
        resources.push(crate::mutation_leases::ResourceFence::edge(custom_domain));
    }
    resources
}

/// What blocks a fresh `claim` of this deployment's fences after the
/// requeue loop exhausted (Codex P2, #260 review rounds 1 and 3).
enum ExhaustionClaimBlocker {
    /// Every blocking row frees at a bounded instant: this deployment's
    /// OWN abandoned `deployment_apply` lease (dropped without `finish`,
    /// rows owned through the reclaim quarantine), any foreign owner of
    /// the SHARED global fences whose quarantine is finite, or a bounded
    /// NON-deployment owner of an app-specific lane — the desired-state
    /// reconciler, a custom-domain operation, create-time DNS. None of
    /// those owners can ever compensate THIS deployment, so waiting them
    /// out is the only way its partial provider state is ever cleaned
    /// (Codex P2, #260 review round 5).
    WaitableUntil(chrono::DateTime<chrono::Utc>),
    /// An APP-SPECIFIC lane (app row, namespace, app edge routes) is owned
    /// by a different DEPLOYMENT operation of this app — another
    /// generation whose own terminal path owns compensation — by the app
    /// delete flow (which tears the provider state down itself), or some
    /// row carries an unbounded retained marker. Never wait: the
    /// terminalized job is not this owner's to converge.
    ForeignOwner,
}

/// A fence whose row is intentionally shared across apps: a foreign owner
/// blocks this deployment's all-fence compensation claim but will never
/// compensate this deployment itself, so its bounded quarantine is worth
/// waiting out (Codex P2, #260 review round 3).
fn fence_is_shared_global(fence: &crate::mutation_leases::ResourceFence) -> bool {
    matches!(fence.scope.as_str(), "kbs_policy" | "edge_config")
}

/// Inspect what a `Busy` compensation claim is waiting on. App-specific
/// rows accept this deployment's abandoned lease or a bounded non-deployment
/// owner that cannot do its cleanup; global rows accept any bounded owner.
/// A database failure inspecting the rows is an
/// error, never a silent "nothing to wait for" — the caller skips with the
/// marker armed and the failure logged.
async fn exhaustion_claim_blocker(
    pool: &sqlx::PgPool,
    app_id: Uuid,
    deployment_id: Uuid,
    fences: &[crate::mutation_leases::ResourceFence],
) -> Result<ExhaustionClaimBlocker, sqlx::Error> {
    let mut waitable_until: Option<chrono::DateTime<chrono::Utc>> = None;
    // grok-4.7 review (loop #34): timestamptz 'infinity' binary-decodes to
    // i64::MAX microseconds, which PANICS chrono ("NaiveDateTime +
    // TimeDelta overflowed") — and armed fences legitimately store infinity
    // (kubernetes_namespace during provider writes, custom_domain_set for
    // the whole ingress restart). Select infinity as NULL plus an explicit
    // `unbounded` flag so the value never reaches the decoder, and treat
    // still-armed owners as waitable on a bounded PROBE horizon instead of
    // ForeignOwner: their owners release on completion, and the terminal
    // job must retry after they finish rather than skip compensation
    // forever.
    const UNBOUNDED_OWNER_PROBE_SECS: i64 = 30;
    type BlockerRow = (
        String,
        Option<Uuid>,
        Option<chrono::DateTime<chrono::Utc>>,
        bool,
    );
    let mut extend = |row: Option<BlockerRow>, shared_global: bool| -> bool {
        match row {
            None => true,
            Some((operation_kind, operation_id, reclaim_after, unbounded)) => {
                let own_abandoned =
                    operation_kind == "deployment_apply" && operation_id == Some(deployment_id);
                // Codex P2 (#260 review round 5): a bounded NON-deployment
                // owner of an app-specific lane is temporary and will never
                // compensate this deployment. Fresh evidence: the
                // `app_desired_state` Running path (routes/internal.rs)
                // claims the app and namespace while an apply job runs —
                // its in-progress-job check applies only to Stopped — and
                // releases the advisory lane for provider convergence
                // while its mutation lease stays live, so exhaustion
                // publication can commit underneath it. The same holds for
                // custom-domain operations and create-time DNS. Wait out
                // their finite quarantine exactly like shared-global
                // contention. Bounded deployment_setup owners are temporary
                // too: setup only owns DNS/KBS, not namespace/route cleanup.
                // Other deployment-flow owners of a different operation id
                // and app delete remain foreign: their terminal paths own
                // this deployment's convergence. An UNBOUNDED non-deployment
                // owner is an armed, still-live lease of the same
                // temporary classes — waitable on the probe horizon.
                let transient_non_deployment_owner =
                    !operation_kind.starts_with("deployment_") && operation_kind != "app_delete";
                if !(own_abandoned
                    || (shared_global && !unbounded)
                    || (operation_kind == "deployment_setup" && !unbounded)
                    || (!shared_global && transient_non_deployment_owner))
                {
                    return false;
                }
                let frees_at = reclaim_after.unwrap_or_else(|| {
                    chrono::Utc::now() + chrono::Duration::seconds(UNBOUNDED_OWNER_PROBE_SECS)
                });
                if waitable_until.is_none_or(|current| frees_at > current) {
                    waitable_until = Some(frees_at);
                }
                true
            }
        }
    };
    let app_lane = sqlx::query_as::<_, BlockerRow>(
        "SELECT operation_kind, operation_id,
                    CASE WHEN reclaim_after = 'infinity'::timestamptz
                         THEN NULL ELSE reclaim_after END,
                    reclaim_after = 'infinity'::timestamptz
           FROM app_mutation_leases
          WHERE app_id = $1
            AND owner_token IS NOT NULL
            AND reclaim_after > clock_timestamp()",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    if !extend(app_lane, false) {
        return Ok(ExhaustionClaimBlocker::ForeignOwner);
    }
    for fence in fences {
        let row = sqlx::query_as::<_, BlockerRow>(
            "SELECT operation_kind, operation_id,
                        CASE WHEN reclaim_after = 'infinity'::timestamptz
                             THEN NULL ELSE reclaim_after END,
                        reclaim_after = 'infinity'::timestamptz
                   FROM external_resource_mutation_leases
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token IS NOT NULL
                    AND reclaim_after > clock_timestamp()",
        )
        .bind(&fence.scope)
        .bind(&fence.key)
        .fetch_optional(pool)
        .await?;
        if !extend(row, fence_is_shared_global(fence)) {
            return Ok(ExhaustionClaimBlocker::ForeignOwner);
        }
    }
    Ok(ExhaustionClaimBlocker::WaitableUntil(
        waitable_until.unwrap_or_else(chrono::Utc::now),
    ))
}

/// Append one claimed namespace-fence generation to the deployment's
/// durable provenance set. Its own transaction, committed immediately, so
/// the record outlives any later failure of the attempt (Codex P2, #260
/// review round 2); `array_append` never replaces earlier values, so a
/// preflight-only attempt cannot strand an earlier writer's namespace
/// behind a mismatched generation (Devin, #260 review round 2).
///
/// The status guard mirrors `deployment_is_active_for_apply`: at claim
/// time a fresh apply's row is still `pending` and a reclaimed rollout's
/// is `watching` — `applying` alone would silently no-op (`rows_affected
/// == 0`) for exactly the attempt that stamps the namespace, because the
/// only production transition to `applying` runs later, inside the apply
/// itself. A zero-row match is therefore an error (`LeaseLost`), never a
/// quiet success: the deployment is no longer active for this apply, and
/// the attempt must release and requeue instead of proceeding.
async fn record_namespace_fence_claim(
    pool: &sqlx::PgPool,
    deployment_id: Uuid,
    app_id: Uuid,
    org_id: Uuid,
    generation: i64,
) -> Result<(), DeploymentJobError> {
    let mut tx = pool.begin().await?;
    let recorded = sqlx::query(
        "UPDATE deployments
            SET namespace_fence_generations =
                    array_append(namespace_fence_generations, $2)
          WHERE id = $1
            AND app_id = $3
            AND org_id = $4
            AND status IN (
                'pending'::deploy_status_enum,
                'applying'::deploy_status_enum,
                'watching'::deploy_status_enum
            )",
    )
    .bind(deployment_id)
    .bind(generation)
    .bind(app_id)
    .bind(org_id)
    .execute(&mut *tx)
    .await?;
    if recorded.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    tx.commit().await?;
    Ok(())
}

/// The set of namespace-fence generations this deployment's failed apply
/// attempts claimed, as durably appended before each attempt's provider
/// execution (Devin + Codex, #260 review rounds 1-2). The compensation's
/// REACQUIRED fence carries a fresh generation the attempts never stamped
/// the provider with; classifying against it would strand every partially
/// applied namespace as foreign. `None` for rows that predate the
/// provenance column or recorded nothing — compensation then keeps the
/// conservative fallback.
async fn retry_exhaustion_namespace_provenance(
    pool: &sqlx::PgPool,
    deployment_id: Uuid,
) -> Result<Option<Vec<enclava_engine::apply::generation::MutationGeneration>>, sqlx::Error> {
    let raw = sqlx::query_scalar::<_, Option<Vec<i64>>>(
        "SELECT namespace_fence_generations FROM deployments WHERE id = $1",
    )
    .bind(deployment_id)
    .fetch_optional(pool)
    .await?
    .flatten()
    .unwrap_or_default();
    let generations: Vec<_> = raw
        .into_iter()
        .filter_map(|value| enclava_engine::apply::generation::MutationGeneration::new(value).ok())
        .collect();
    Ok(if generations.is_empty() {
        None
    } else {
        Some(generations)
    })
}

/// Reacquire this generation's provider fences and run the compensating
/// cleanup that an immediate terminal apply failure runs through
/// `fail_apply_job_with_mutation` (Codex P2, #260 review): the exhaustion
/// path publishes through the bare publisher because the transient error
/// released — or lost — the mutation lease before the horizon tripped, yet
/// the failed attempts may still have left partial namespace or route state
/// behind. Publication arms the durable `cleanup_sweep_incomplete` marker,
/// so a crash between publication and this compensation leaves the sweep
/// retryable for a later failed generation instead of wedging the app.
///
/// Three exhaustion-specific hazards are handled here. First, the exhausting
/// attempt's own dropped lease still owns the fence rows through the
/// bounded reclaim quarantine, so the immediate reacquire returns `Busy`
/// for a lease that no live generation holds — since the job is already
/// terminal and is never claimed again, skipping would strand the partial
/// provider state indefinitely. When every blocking row belongs to this
/// deployment's own abandoned `deployment_apply` lease, wait out the
/// quarantine and claim again. Second, an owner that can never compensate
/// this deployment is waited out under a total wait budget with short
/// bounded polls, so a fence it releases early is reclaimed promptly
/// (each waiting compensation occupies one of the bounded apply worker
/// slots): any bounded foreign owner of the SHARED global fences (an
/// unrelated app's KBS/edge reconcile), and — Codex P2, #260 review
/// round 5 — any bounded NON-deployment owner of an APP-SPECIFIC lane
/// (the desired-state reconciler, which may claim the app and namespace
/// while an apply job runs and then release the advisory lane for
/// provider convergence; custom-domain operations; create-time DNS).
/// Still skipping: another deployment operation of this app (its own
/// terminal path owns compensation), the app delete flow (it tears the
/// provider state down itself), and any unbounded retained marker — the
/// periodic reconcilers retain convergence for every skipped step.
/// Third, a failed provenance lookup (as opposed to a
/// genuinely legacy NULL) never falls back to the reacquired generation:
/// the durable sweep marker stays armed and the fences release bounded.
///
/// Second, the reacquired fence's namespace generation is NEWER than
/// anything the failed attempts stamped, so classification runs against
/// the generation durably recorded by the attempts themselves (see
/// [`retry_exhaustion_namespace_provenance`]); without it the leftover
/// namespace would always classify as foreign and never be reclaimed.
async fn compensate_after_retry_exhaustion(state: &AppState, job: &ClaimedJob, app: &App) {
    let resources = deployment_apply_resource_fences(app);
    // Wait budget for Busy claims: every quarantined row this compensation
    // can legitimately wait on has a bounded horizon (lease + quarantine
    // seconds from the owner's last renewal), but a live global-fence
    // owner keeps RENEWING its horizon — the budget, not the horizon,
    // bounds this loop. Fifteen minutes covers an own-lease quarantine
    // (≤ 540 s) plus interleaved global contention with drift to spare.
    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(900);
    let mut mutation = loop {
        match crate::mutation_leases::claim(
            state,
            job.app_id,
            "deployment_apply",
            job.deployment_id,
            false,
            resources.clone(),
        )
        .await
        {
            Ok(mutation) => break mutation,
            Err(claim_error) => {
                let blocker = if matches!(
                    claim_error,
                    crate::mutation_leases::MutationLeaseError::Busy
                ) && tokio::time::Instant::now() < wait_deadline
                {
                    exhaustion_claim_blocker(&state.db, job.app_id, job.deployment_id, &resources)
                        .await
                } else {
                    // Not a Busy claim, or the wait budget is spent: do
                    // not wait, whatever the claim error was.
                    Ok(ExhaustionClaimBlocker::ForeignOwner)
                };
                let waitable_until = match blocker {
                    // Every blocking row frees at a bounded instant: our
                    // own abandoned lease, or an unrelated operation on a
                    // SHARED global fence that can never compensate this
                    // deployment. The terminalized job is never claimed
                    // again, so the compensation itself must outlive the
                    // quarantine.
                    Ok(ExhaustionClaimBlocker::WaitableUntil(reclaimable_at)) => {
                        Some(reclaimable_at)
                    }
                    // A database failure INSPECTING the blockers is
                    // distinct from a foreign owner: log it as its own
                    // error so operators can tell a wedged claim from a
                    // skipped one.
                    Err(inspect_error) => {
                        tracing::warn!(
                            deployment_id = %job.deployment_id,
                            app_id = %job.app_id,
                            error = %inspect_error,
                            error_code = "exhaustion_claim_blocker_lookup_failed",
                            "retry-exhaustion compensation could not inspect its Busy blockers"
                        );
                        None
                    }
                    Ok(ExhaustionClaimBlocker::ForeignOwner) => None,
                };
                let Some(waitable_until) = waitable_until else {
                    // Busy from a foreign APP-SPECIFIC owner (another live
                    // generation of this app owns the lanes — its own
                    // terminal path owns compensation, and the row-level
                    // gate in cleanup_after_terminal_apply_failure would
                    // skip this generation anyway); AppUnavailable (the
                    // delete flow tears the provider state down itself);
                    // an unbounded retained marker; or a bounded
                    // non-deployment app owner (desired-state, domains)
                    // that outlived the wait budget. Either way the sweep
                    // stays durably armed; converge only the enqueued
                    // revocation under an independent global fence.
                    tracing::warn!(
                        deployment_id = %job.deployment_id,
                        app_id = %job.app_id,
                        error_code = DeploymentJobError::from(claim_error).code(),
                        "retry-exhaustion compensating cleanup skipped: provider fences unavailable"
                    );
                    if let Err(reconcile_error) =
                        reconcile_pending_kbs_for_apply(state, job.deployment_id).await
                    {
                        tracing::error!(
                            deployment_id = %job.deployment_id,
                            error_code = reconcile_error.code(),
                            "retry-exhaustion revocation remains durably pending"
                        );
                    }
                    return;
                };
                tracing::info!(
                    deployment_id = %job.deployment_id,
                    app_id = %job.app_id,
                    reclaimable_at = %waitable_until,
                    "retry-exhaustion compensation polling a bounded fence quarantine"
                );
                // Poll, never park: a global owner may `finish` and clear
                // its row long before the reclaim deadline it last wrote,
                // and each waiting compensation occupies one of the bounded
                // apply worker slots (Devin, #260 review round 4). Short
                // bounded retries claim a released fence promptly while
                // the total budget still bounds the loop; the own-lease
                // case is dead by construction, so its fixed deadline is
                // simply polled at the same granularity.
                let wait = (waitable_until - chrono::Utc::now())
                    .to_std()
                    .unwrap_or_default()
                    + std::time::Duration::from_millis(250);
                let poll = wait.min(std::time::Duration::from_secs(5));
                let sleep_until = (tokio::time::Instant::now() + poll).min(wait_deadline);
                if sleep_until > tokio::time::Instant::now() {
                    tokio::time::sleep_until(sleep_until).await;
                }
            }
        }
    };
    // Classify and sweep against the generation the failed attempts
    // actually stamped (when they recorded one), never the fresh
    // generation the reacquired fence carries. A FAILED lookup is never
    // treated as "no provenance": classifying against the reacquired
    // generation would mark a namespace the attempts DID write as
    // foreign and strand it with no retry. The lookup gets one transient
    // retry; a persistent failure keeps the durable sweep marker armed,
    // converges the revocation under the held lease, and releases the
    // fences through the bounded quarantine.
    let mut namespace_provenance =
        retry_exhaustion_namespace_provenance(&state.db, job.deployment_id).await;
    if namespace_provenance.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        namespace_provenance =
            retry_exhaustion_namespace_provenance(&state.db, job.deployment_id).await;
    }
    let namespace_provenance = match namespace_provenance {
        Ok(provenance) => provenance,
        Err(lookup_error) => {
            tracing::error!(
                deployment_id = %job.deployment_id,
                app_id = %job.app_id,
                error = %lookup_error,
                error_code = "exhaustion_provenance_lookup_failed",
                "retry-exhaustion compensation skipped: cannot load the attempts' provenance; the durable sweep marker stays armed"
            );
            if kbs_fence_is_releasable(&reconcile_pending_kbs_with_mutation(state, &mutation).await)
                && let Err(release_error) = release_kbs_resource(&state.db, &mut mutation).await
            {
                tracing::error!(
                    deployment_id = %job.deployment_id,
                    error_code = release_error.code(),
                    "failed to release reconciled global KBS mutation fence"
                );
            }
            if let Err(release_error) = mutation.release_after_provider_quarantine().await {
                tracing::error!(
                    deployment_id = %job.deployment_id,
                    error_code = DeploymentJobError::from(release_error).code(),
                    "failed to bound retry-exhausted deployment mutation leases"
                );
            }
            return;
        }
    };
    let cleanup_outcome = crate::deployment_failure_cleanup::cleanup_after_terminal_apply_failure(
        state,
        app,
        job.deployment_id,
        &mut mutation,
        false,
        Ok(namespace_provenance),
    )
    .await;
    // The terminal publisher enqueued signed-policy revocation; converge it
    // under the same lease rather than waiting for the poller.
    let kbs = reconcile_pending_kbs_with_mutation(state, &mutation).await;
    if kbs.is_err() {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = "kbs_policy_reconciliation_failed",
            "retry-exhaustion revocation remains durably pending"
        );
    }
    if kbs_fence_is_releasable(&kbs)
        && let Err(release_error) = release_kbs_resource(&state.db, &mut mutation).await
    {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = release_error.code(),
            "failed to release the global KBS mutation fence"
        );
    }
    // RetainNamespaceFence implies the retained-namespace marker was already
    // persisted before the namespace DELETE: keep the namespace fence armed
    // until reconciliation confirms absence, mirroring the immediate
    // terminal-failure path. Every other outcome releases through the
    // bounded reclaim quarantine.
    if matches!(
        cleanup_outcome,
        crate::deployment_failure_cleanup::CleanupFenceOutcome::RetainNamespaceFence
    ) {
        tracing::info!(
            deployment_id = %job.deployment_id,
            "retry-exhaustion cleanup retained the namespace fence until reconciliation"
        );
    } else if let Err(release_error) = mutation.release_after_provider_quarantine().await {
        tracing::error!(
            deployment_id = %job.deployment_id,
            error_code = DeploymentJobError::from(release_error).code(),
            "failed to bound retry-exhausted deployment mutation leases"
        );
    }
}

async fn fail_unreadable_job(pool: &PgPool, claimed: &ClaimedJob, claimed_state: &str) {
    let setup_phase = claimed_state == "setting_up";
    let failure_code = if setup_phase {
        DEPLOYMENT_SETUP_FAILED_MESSAGE
    } else {
        DEPLOYMENT_APPLY_FAILED_MESSAGE
    };
    // Mandatory first-app cleanup is relational. Even completely malformed
    // JSON remains recoverable: quarantine setup, then let cleanup use app_id.
    let cleanup_pending = setup_phase && claimed.cleanup_app_on_setup_failure;
    let next_job_state = if cleanup_pending {
        "cleanup_pending"
    } else {
        "failed"
    };
    let next_setup_state = if cleanup_pending {
        DEPLOYMENT_SETUP_CLEANUP_PENDING
    } else {
        DEPLOYMENT_SETUP_FAILED
    };
    let result: Result<(), DeploymentJobError> = async {
        let mut tx = pool.begin().await?;
        // Canonical publication order: advisory app lane, durable job row,
        // deployment row, then app row.  Every acceptance/deletion/rollback
        // writer uses the same outer lane, preventing row-lock inversion.
        crate::deploy::lock_app_deployment_lane(&mut tx, claimed.app_id).await?;
        let job = sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = $1,
                    lock_token = NULL,
                    locked_until = NULL,
                    next_attempt_at = CASE
                        WHEN $1 = 'cleanup_pending' THEN clock_timestamp()
                        ELSE next_attempt_at
                    END,
                    last_error_code = $2,
                    updated_at = clock_timestamp()
              WHERE deployment_id = $3
                AND app_id = $4
                AND org_id = $5
                AND state = $6
                AND lock_token = $7",
        )
        .bind(next_job_state)
        .bind(failure_code)
        .bind(claimed.deployment_id)
        .bind(claimed.app_id)
        .bind(claimed.org_id)
        .bind(claimed_state)
        .bind(claimed.lock_token)
        .execute(&mut *tx)
        .await?;
        if job.rows_affected() != 1 {
            return Err(DeploymentJobError::LeaseLost);
        }
        sqlx::query(
            "UPDATE deployments
                SET status = 'failed'::deploy_status_enum,
                    spec_snapshot = CASE
                        WHEN $1 = 'setting_up' THEN jsonb_set(
                            spec_snapshot,
                            '{setup_state}',
                            to_jsonb($4::text),
                            true
                        )
                        ELSE spec_snapshot
                    END,
                    error_message = $2,
                    completed_at = clock_timestamp()
              WHERE id = $3
                AND app_id = $5
                AND org_id = $6",
        )
        .bind(claimed_state)
        .bind(failure_code)
        .bind(claimed.deployment_id)
        .bind(next_setup_state)
        .bind(claimed.app_id)
        .bind(claimed.org_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE apps AS app
                SET status = 'failed'::app_status_enum,
                    updated_at = clock_timestamp()
               FROM deployments AS deployment
              WHERE deployment.id = $1
                AND app.id = $2
                AND app.org_id = $3
                AND deployment.id = (
                    SELECT latest.deployment_id
                      FROM deployment_apply_jobs AS latest
                     WHERE latest.app_id = deployment.app_id
                     ORDER BY latest.generation DESC
                     LIMIT 1
                )",
        )
        .bind(claimed.deployment_id)
        .bind(claimed.app_id)
        .bind(claimed.org_id)
        .execute(&mut *tx)
        .await?;
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx).await?;
        tx.commit().await?;
        Ok::<(), DeploymentJobError>(())
    }
    .await;

    if result.is_err() {
        tracing::error!(
            deployment_id = %claimed.deployment_id,
            error_code = "database_error",
            "failed to quarantine malformed durable deployment job"
        );
    } else {
        tracing::error!(
            deployment_id = %claimed.deployment_id,
            error_code = "invalid_job_payload",
            "quarantined malformed durable deployment job"
        );
    }
}

#[derive(Debug)]
enum JobApplyOutcome {
    /// A rollout outcome whose worker holds no mutation lease. Publication is
    /// fenced by the job lock token under the app deployment lane, so a
    /// superseded or deleting generation fails closed.
    Applied(DeploymentRolloutOutcome),
    ApplyFailed(DeploymentJobError, crate::mutation_leases::AppMutationLease),
    AlreadyTerminal,
}

const LISTENER_PREFLIGHT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// A transaction for one preflight statement. PostgreSQL itself gives up on a
/// lock or a slow statement, so the connection is free again; a client-side
/// timeout alone leaves the server waiting on it.
async fn listener_transaction(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// PostgreSQL's lock_not_available and query_canceled are those two limits.
fn listener_query_error(error: sqlx::Error) -> DeploymentJobError {
    match error.as_database_error().and_then(|error| error.code()) {
        Some(code) if code == "55P03" || code == "57014" => {
            DeploymentJobError::ProxyListenerUnsettled
        }
        _ => error.into(),
    }
}

/// The deadline for what the server limits do not cover: getting a connection
/// and a database that does not answer.
const LISTENER_QUERY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);

async fn listener_query<T>(
    query: impl std::future::Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, DeploymentJobError> {
    match tokio::time::timeout(LISTENER_QUERY_DEADLINE, query).await {
        Ok(result) => result.map_err(listener_query_error),
        Err(_) => Err(DeploymentJobError::ProxyListenerUnsettled),
    }
}

async fn record_proxy_listener(pool: &PgPool, app_id: Uuid) -> Result<(), sqlx::Error> {
    let mut tx = listener_transaction(pool).await?;
    sqlx::query("INSERT INTO app_proxy_listeners (app_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Drop the app's row, in the transaction that deletes the app: the table has
/// no foreign key. Matches nothing for an app that never had the listener.
///
/// A left-over row is harmless, so this never fails or stalls the deletion: the
/// statement runs behind a savepoint under short server-side limits, and any
/// failure of it is logged and rolled back. An error means the savepoint itself
/// failed and the transaction cannot be trusted to commit.
pub(crate) async fn forget_proxy_listener(
    conn: &mut sqlx::PgConnection,
    app_id: Uuid,
) -> Result<(), sqlx::Error> {
    let mut savepoint = sqlx::Connection::begin(conn).await?;
    match delete_proxy_listener(&mut savepoint, app_id).await {
        Ok(()) => savepoint.commit().await,
        Err(error) => {
            tracing::warn!(
                %app_id,
                %error,
                "could not delete the app's proxy listener row; deleting the app anyway"
            );
            // Also restores the limits.
            savepoint.rollback().await
        }
    }
}

/// The delete and its limits. `SET LOCAL` outlives a released savepoint, so the
/// caller's limits are put back before success.
async fn delete_proxy_listener(
    conn: &mut sqlx::PgConnection,
    app_id: Uuid,
) -> Result<(), sqlx::Error> {
    const SET_LIMITS: &str = "SELECT set_config('lock_timeout', $1, true),
                set_config('statement_timeout', $2, true)";
    let (lock_timeout, statement_timeout): (String, String) = sqlx::query_as(
        "SELECT current_setting('lock_timeout'), current_setting('statement_timeout')",
    )
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(SET_LIMITS)
        .bind("2s")
        .bind("2s")
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM app_proxy_listeners WHERE app_id = $1")
        .bind(app_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(SET_LIMITS)
        .bind(lock_timeout)
        .bind(statement_timeout)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn proxy_listener_recorded(pool: &PgPool, app_id: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = listener_transaction(pool).await?;
    let recorded =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app_proxy_listeners WHERE app_id = $1)")
            .bind(app_id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(recorded)
}

async fn organization_slug(pool: &PgPool, org_id: Uuid) -> Result<String, sqlx::Error> {
    let mut tx = listener_transaction(pool).await?;
    let slug = sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(slug)
}

/// Under-fence preflight for the ingress listener this apply is about to mount.
///
/// Unset: nothing is read or written.
/// Accepting: record that the app gets that listener. No cluster call.
/// Withdrawing: only for an app with that record, and only while its template
/// still mounts it, take the header off the edge before the template changes.
/// Every wait has a deadline; anything inconclusive is an error the job
/// requeues on, with the fences released.
pub(crate) async fn settle_proxy_listener(
    pool: &PgPool,
    client: &kube::Client,
    app: &App,
    live: Option<&AttestationConfig>,
    edge_config_generation: i64,
) -> Result<(), DeploymentJobError> {
    match live.map(|config| &config.ingress_proxy_protocol) {
        None | Some(ProxyProtocol::Unset) => return Ok(()),
        Some(ProxyProtocol::Accept(_)) => {
            return listener_query(record_proxy_listener(pool, app.id)).await;
        }
        Some(ProxyProtocol::Withdraw) => {}
    }
    let recorded = listener_query(proxy_listener_recorded(pool, app.id)).await?;
    if !recorded {
        return Ok(());
    }
    let statefulsets: kube::Api<k8s_openapi::api::apps::v1::StatefulSet> =
        kube::Api::namespaced(client.clone(), &app.namespace);
    let mounted = match tokio::time::timeout(
        crate::edge::PROXY_LISTENER_LOOKUP_DEADLINE,
        statefulsets.get(&app.name),
    )
    .await
    {
        Ok(Ok(statefulset)) => crate::edge::template_mounts_proxy_listener(&statefulset, &app.name),
        Ok(Err(kube::Error::Api(error))) if error.code == 404 => false,
        Ok(Err(error)) if !kube_error_is_transient(&error) => {
            return Err(DeploymentJobError::Apply(
                enclava_engine::apply::engine::ApplyError::Kube(error).into(),
            ));
        }
        Ok(Err(_)) | Err(_) => return Err(DeploymentJobError::ProxyListenerUnsettled),
    };
    if !mounted {
        return Ok(());
    }
    let org_slug = listener_query(organization_slug(pool, app.org_id)).await?;
    let backend = crate::edge::backend_name_for(&org_slug, &app.name, crate::edge::BackendTag::App)
        .map_err(|error| DeploymentJobError::Apply(error.into()))?;
    // Cancelling is safe: both edge writes carry the resourceVersion they read.
    let withdrawn = tokio::time::timeout(
        LISTENER_PREFLIGHT_DEADLINE,
        crate::edge::withdraw_proxy_protocol(
            client,
            &crate::edge::EdgeRouteConfig::from_env(),
            edge_config_generation,
            &backend,
        ),
    )
    .await;
    match withdrawn {
        Ok(Ok(true)) => Ok(()),
        outcome => {
            tracing::warn!(
                app_id = %app.id,
                ?outcome,
                "the edge has not confirmed dropping the PROXY protocol; retrying later"
            );
            Err(DeploymentJobError::ProxyListenerUnsettled)
        }
    }
}

/// The job carries the attestation configuration accepted with it, except the
/// ingress listener: that is the installation's answer now, so a queued or held
/// job cannot bring back an earlier setting.
pub(crate) fn attestation_for_apply(
    stored: Option<AttestationConfig>,
    live: Option<&AttestationConfig>,
) -> Option<AttestationConfig> {
    stored.map(|mut config| {
        config.ingress_proxy_protocol = live
            .map(|live| live.ingress_proxy_protocol.clone())
            .unwrap_or_default();
        config
    })
}

async fn apply_claimed_job(
    state: &AppState,
    job: &ClaimedJob,
    payload: &DeploymentApplyJobPayload,
) -> Result<JobApplyOutcome, DeploymentJobError> {
    payload.validate_for_app(job.app_id, job.org_id)?;
    if deployment_is_terminal(&state.db, job.deployment_id).await? {
        return Ok(JobApplyOutcome::AlreadyTerminal);
    }
    // A previous worker may already have made this generation durable as
    // 'watching' before losing its job lease. Resume read-only observation
    // without claiming any mutation fence; the job lock token remains the
    // publication authority.
    match claim_rollout_observation(state, job, payload).await? {
        Some(RolloutObservation::AlreadyTerminal) => {
            return Ok(JobApplyOutcome::AlreadyTerminal);
        }
        Some(RolloutObservation::Watching {
            app,
            manifest_hash,
            observing_since,
            rollout_timeout,
        }) => {
            let engine = ApplyEngine::new(state.kube_client.clone(), ApplyConfig::default());
            // The budget was computed once before this generation's first
            // provider apply and persisted with the watching marker; resume
            // with the recorded value, never a fresh computation over
            // changed live pod or volume state.
            let outcome = DeploymentRollout::observe_only(
                *app,
                engine,
                manifest_hash,
                observing_since,
                rollout_timeout,
            )?
            .watch()
            .await;
            return Ok(JobApplyOutcome::Applied(outcome));
        }
        None => {}
    }

    let primary_image_digest = validate_canonical_source_snapshot(&state.db, job, payload).await?;

    // Preflight before queueing on the semaphore, then repeat after capacity is
    // granted. The latest org keyring can change while this future waits.
    validate_apply_artifacts(state, job, payload, &primary_image_digest).await?;
    let engine = ApplyEngine::new(state.kube_client.clone(), ApplyConfig::default());

    let Some((apply_permit, mut mutation, authority_lane, validated, fresh_volume_claims)) =
        acquire_apply_permit_and_revalidate(state, job, payload, &engine).await?
    else {
        return Ok(JobApplyOutcome::AlreadyTerminal);
    };

    let edge_config_generation = mutation
        .resource_generation(&crate::mutation_leases::ResourceFence::edge_config())
        .ok_or(crate::mutation_leases::MutationLeaseError::Lost)?;
    let kubernetes_mutation_generation = mutation
        .resource_generation(&crate::mutation_leases::ResourceFence::new(
            "kubernetes_namespace",
            &payload.app.namespace,
        ))
        .ok_or(crate::mutation_leases::MutationLeaseError::Lost)?;
    let rollout = mutation
        .guard_provider(crate::deploy::apply_deployment_manifests(
            ApplyDeploymentManifestsRequest {
                pool: state.db.clone(),
                app: payload.app.clone(),
                snapshot: payload.snapshot.clone(),
                engine,
                fresh_volume_claims,
                // The operation deployment remains distinct from the historical
                // source/artifact deployment used by rollback signatures. Manifests
                // and encrypted log frame metadata report this new operation ID.
                deployment_id: job.deployment_id,
                attestation_config: attestation_for_apply(
                    payload.attestation_config.clone(),
                    state.attestation.as_ref(),
                ),
                kbs_policy_config: state.kbs_policy.clone(),
                edge_config_generation,
                kubernetes_mutation_generation,
                api_signing_pubkey: payload.api_signing_pubkey.clone(),
                api_url: payload.api_url.clone(),
                workload_artifact_binding: validated.workload_artifact_binding,
                signed_policy_artifact: validated.signed_policy_artifact,
                local_workload_artifacts_json: validated.local_workload_artifacts_json,
                local_trustee_policy_json: validated.local_trustee_policy_json,
                sigstore_material: validated.sigstore_material,
                provenance_oci_material: validated.provenance_oci_material,
                log_encryption: payload.log_encryption.clone(),
                pod_supplemental_groups: validated.pod_supplemental_groups,
                ingress_client_headers: payload.ingress_client_headers,
            },
            &state.kube_client,
            &mutation,
        ))
        .await?;
    let mut authority_lane = authority_lane;
    drop(apply_permit);
    let rollout = match rollout {
        Ok(rollout) => rollout,
        Err(error) => {
            authority_lane.commit().await?;
            return Ok(JobApplyOutcome::ApplyFailed(error.into(), mutation));
        }
    };
    let Some(rollout) = rollout else {
        mutation.finish_in_tx(&mut authority_lane).await?;
        authority_lane.commit().await?;
        return Ok(JobApplyOutcome::AlreadyTerminal);
    };
    // Commit the observation marker, its once-computed budget, and the fence
    // release together. A crash before commit must resume
    // apply/reconciliation, never bypass retained fences.
    begin_rollout_observation(
        &mut authority_lane,
        job,
        &rollout.manifest_hash,
        rollout.rollout_timeout,
        &mut mutation,
    )
    .await?;
    authority_lane.commit().await?;
    let outcome = watch_committed_rollout(rollout, mutation).await;
    Ok(JobApplyOutcome::Applied(outcome))
}

/// Read-only observation of a generation whose durable fences were released
/// by the observation-marker commit. The lease's only remaining resource is
/// its process-local side-effect admission permit: a watch can occupy this
/// worker for a full observation slice, so the permit must be released
/// before watching. Otherwise enough queued watchers could exhaust admission
/// capacity and block unrelated mutations.
async fn watch_committed_rollout(
    rollout: DeploymentRollout,
    mutation: crate::mutation_leases::AppMutationLease,
) -> DeploymentRolloutOutcome {
    drop(mutation);
    rollout.watch().await
}

async fn begin_rollout_observation(
    tx: &mut Transaction<'_, Postgres>,
    job: &ClaimedJob,
    manifest_hash: &str,
    rollout_timeout: Duration,
    mutation: &mut crate::mutation_leases::AppMutationLease,
) -> Result<(), DeploymentJobError> {
    lock_owned_running_job(tx, job).await?;
    let rollout_timeout_millis = i64::try_from(rollout_timeout.as_millis()).map_err(|_| {
        DeploymentJobError::Apply(crate::deploy::DeployError::Validation(
            "rollout budget exceeds the persisted millisecond range".to_string(),
        ))
    })?;
    let result = sqlx::query(
        "UPDATE deployments
            SET status = 'watching'::deploy_status_enum,
                observing_since = COALESCE(observing_since, clock_timestamp()),
                rollout_timeout_millis = $5
          WHERE id = $1 AND app_id = $2 AND org_id = $3
            AND status = 'applying'::deploy_status_enum AND manifest_hash = $4",
    )
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(manifest_hash)
    .bind(rollout_timeout_millis)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    // The current running claim is the first observation attempt. Do not
    // inherit transient apply claims into observation's exponential backoff.
    sqlx::query("UPDATE deployment_apply_jobs SET attempts = 1 WHERE deployment_id = $1 AND lock_token = $2 AND state = 'running'")
        .bind(job.deployment_id).bind(job.lock_token).execute(&mut **tx).await?;
    mutation.finish_in_tx(tx).await?;
    Ok(())
}

/// Observation context for a generation a previous worker already made durable
/// as `watching`. Claiming this context deliberately takes no mutation fence:
/// watching is a read-only provider operation, the job lock token fences
/// publication, and supersession can safely terminalize the row underneath a
/// late watcher.
enum RolloutObservation {
    /// The row is terminal, deleting, or otherwise fenced out of publishing.
    AlreadyTerminal,
    /// Resume read-only observation of this exact manifest hash.
    Watching {
        app: Box<App>,
        manifest_hash: String,
        observing_since: chrono::DateTime<chrono::Utc>,
        /// Budget persisted by the watching transition (computed once before
        /// this generation's first provider apply).
        rollout_timeout: Duration,
    },
}

async fn claim_rollout_observation(
    state: &AppState,
    job: &ClaimedJob,
    payload: &DeploymentApplyJobPayload,
) -> Result<Option<RolloutObservation>, DeploymentJobError> {
    // Legacy rows lack the atomic observation marker: reconcile their retained
    // provider fences through apply before allowing read-only resumption.
    let watching_hint = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1
               FROM deployments
              WHERE id = $1
                AND app_id = $2
                AND org_id = $3
                AND status = 'watching'::deploy_status_enum
                AND manifest_hash IS NOT NULL
                AND observing_since IS NOT NULL
         )",
    )
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .fetch_one(&state.db)
    .await?;
    if !watching_hint {
        return Ok(None);
    }

    let mut tx = state.db.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut tx, job.app_id).await?;
    lock_owned_running_job(&mut tx, job).await?;
    let watched = sqlx::query_as::<
        _,
        (
            DeployStatus,
            Option<String>,
            Option<chrono::DateTime<chrono::Utc>>,
            i64,
        ),
    >(
        "SELECT status, manifest_hash, observing_since, rollout_timeout_millis
           FROM deployments
          WHERE id = $1
            AND app_id = $2
            AND org_id = $3
          FOR UPDATE",
    )
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DeploymentJobError::LeaseLost)?;
    let app = sqlx::query_as::<_, App>("SELECT * FROM apps WHERE id = $1")
        .bind(job.app_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DeploymentJobError::LeaseLost)?;
    let resumable = watched.0 == DeployStatus::Watching
        && watched.1.is_some()
        && watched.2.is_some()
        && app.status != AppStatus::Deleting;
    if !resumable {
        tx.commit().await?;
        // A pending/applying row cannot reappear after 'watching'; a terminal
        // or deleting row means this job is already fenced out of publishing.
        return Ok(Some(RolloutObservation::AlreadyTerminal));
    }
    // The column is NOT NULL with a positive CHECK, but a row written by a
    // buggy future binary still must not panic or silently extend the
    // rollout: fail the claim instead.
    let rollout_timeout = u64::try_from(watched.3)
        .map(Duration::from_millis)
        .map_err(|_| DeploymentJobError::InvalidPayload)?;
    let observation = RolloutObservation::Watching {
        // Classify exactly like the original observer: apply may already have
        // persisted the transient 'creating' status onto the app row, so the
        // resumed observer must take its classification inputs (status and
        // unlock mode) from the accepted job payload, not the mutated row.
        // Only the liveness check above consults the current row.
        app: Box::new(payload.app.clone()),
        manifest_hash: watched.1.expect("resumable rows record a manifest hash"),
        observing_since: watched
            .2
            .expect("resumable rows record an observation anchor"),
        rollout_timeout,
    };
    tx.commit().await?;
    Ok(Some(observation))
}

/// Whether a Kubernetes error from the pre-lease volume-evidence lookup is
/// TRANSIENT (safe to requeue) rather than authoritative or configuration:
/// transport failures, timeouts, 5xx, and 429 retry cleanly, while 4xx
/// denials, auth/TLS/config, and serialization failures must fail the job
/// instead of burning retry budget on a permanent condition. Conservative:
/// anything unrecognized is authoritative.
fn kube_error_is_transient(error: &kube::Error) -> bool {
    match error {
        kube::Error::Api(status) => {
            matches!(status.code, 408 | 429 | 500..=599)
        }
        kube::Error::HyperError(_) | kube::Error::Service(_) | kube::Error::ReadEvents(_) => true,
        _ => false,
    }
}

/// Classification for a failed pre-mutation volume-evidence lookup: a
/// transient provider read schedules a requeue, a database error already
/// requeues, and every other failure stays terminal.
/// `PreflightVolumeEvidenceUnavailable` is produced only by read-only
/// pre-provider inspections — the pre-lease availability check (no
/// ownership held) or the under-fence final read, whose validation-Err
/// path releases leases via `finish_in_tx`+commit before the error
/// returns. Post-inspection apply errors never take this classification:
/// no blanket retry of provider failures.
fn classify_preflight_lookup_error(error: crate::deploy::DeployError) -> DeploymentJobError {
    match error {
        crate::deploy::DeployError::Db(error) => DeploymentJobError::Db(error),
        crate::deploy::DeployError::Apply(enclava_engine::apply::engine::ApplyError::Kube(
            error,
        )) if kube_error_is_transient(&error) => {
            DeploymentJobError::PreflightVolumeEvidenceUnavailable
        }
        error => DeploymentJobError::Apply(error),
    }
}

/// Read the live fresh-claim verdict for this payload. Used twice: once as
/// a pre-lease AVAILABILITY check (its verdict is discarded — the fence
/// wait can stale it) and again under the final fences/authority lane,
/// where THAT verdict drives entitlement, the floor, and the rollout
/// budget. Transient failures classify for safe requeue at both points.
async fn read_fresh_volume_claims(
    payload: &DeploymentApplyJobPayload,
    engine: &ApplyEngine,
) -> Result<enclava_engine::apply::orchestrator::FreshVolumeClaims, DeploymentJobError> {
    enclava_engine::apply::orchestrator::inspect_fresh_volume_claims(
        engine,
        &payload.app.namespace,
        &payload.app.name,
        enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
    )
    .await
    .map_err(|error| classify_preflight_lookup_error(error.into()))
}

async fn acquire_apply_permit_and_revalidate(
    state: &AppState,
    job: &ClaimedJob,
    payload: &DeploymentApplyJobPayload,
    engine: &ApplyEngine,
) -> Result<
    Option<(
        tokio::sync::OwnedSemaphorePermit,
        crate::mutation_leases::AppMutationLease,
        Transaction<'static, Postgres>,
        ValidatedApplyArtifacts,
        enclava_engine::apply::orchestrator::FreshVolumeClaims,
    )>,
    DeploymentJobError,
> {
    let apply_permit = state
        .deployment_apply_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| DeploymentJobError::ApplyLimiterClosed)?;
    // Pre-lease AVAILABILITY check only: a transient cluster failure must
    // requeue before durable mutation ownership exists, so this inspection
    // runs before `claim` below and releases only the apply permit. Its
    // verdict is deliberately DISCARDED — a global fence wait can stale it,
    // and the under-fence reinspection in `validation` below is the
    // authoritative read for admission/floor/budget.
    read_fresh_volume_claims(payload, engine).await?;
    // Keep the apply-specific queue outside durable mutation admission. The
    // mutation claim acquires exactly one shared permit before any connection.
    let mut mutation = crate::mutation_leases::claim(
        state,
        job.app_id,
        "deployment_apply",
        job.deployment_id,
        false,
        deployment_apply_resource_fences(&payload.app),
    )
    .await?;
    // Durable provenance (Devin + Codex, #260 review rounds 1-2): append
    // the namespace-fence generation THIS attempt claimed, in its OWN
    // committed transaction before this attempt executes any provider
    // call. The retry-exhaustion compensation reacquires fresh fences
    // whose generations were never stamped onto the provider; the
    // append-only set is what lets its cleanup classify the leftover
    // namespace against every generation the failing attempts could have
    // written. Committing before provider execution means the record
    // survives a mid-write lease loss (the authority lane's later commit
    // cannot roll it back), and appending — never replacing — means a
    // later attempt that exits before any namespace write cannot strand
    // an earlier attempt's namespace behind a mismatched generation.
    // Recording a claim's own generation can never authorize anything the
    // lease did not already own: fence generations are unique per claim,
    // so a live annotation matching any appended value proves this
    // deployment's attempt was the last writer.
    if let Some(generation) = mutation.resource_generation(
        &crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &payload.app.namespace),
    ) {
        record_namespace_fence_claim(
            &state.db,
            job.deployment_id,
            job.app_id,
            job.org_id,
            generation,
        )
        .await?;
    }

    // Revalidate every mutable authority immediately before external side
    // effects while holding the global authority order. Keyring rotation,
    // entitlement revocation, app mutation, deletion and generation
    // supersession all take one of these lanes and therefore cannot commit
    // between validation and manifest/KBS application.
    let mut authority_lane = state.db.begin().await?;
    crate::entitlements::lock_org_entitlement_lane(&mut authority_lane, job.org_id).await?;
    crate::signing_service::lock_org_signing_authority_lane(&mut authority_lane, job.org_id)
        .await?;
    crate::deploy::lock_app_deployment_lane(&mut authority_lane, job.app_id).await?;
    let validation: Result<
        Option<(
            ValidatedApplyArtifacts,
            enclava_engine::apply::orchestrator::FreshVolumeClaims,
        )>,
        DeploymentJobError,
    > = async {
        let current_job: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1
                   FROM deployment_apply_jobs
                  WHERE deployment_id = $1
                    AND app_id = $2
                    AND org_id = $3
                    AND state = 'running'
                    AND lock_token = $4
             )",
        )
        .bind(job.deployment_id)
        .bind(job.app_id)
        .bind(job.org_id)
        .bind(job.lock_token)
        .fetch_one(&mut *authority_lane)
        .await?;
        if !current_job
            || !crate::deploy::deployment_is_active_for_apply(
                &mut authority_lane,
                job.app_id,
                job.deployment_id,
            )
            .await?
        {
            return Ok(None);
        }

        let expected_authority = crate::deploy::ExistingAppAuthoritySnapshot::new(
            payload.app.updated_at,
            payload.snapshot.containers.clone(),
            payload.snapshot.resources.clone(),
        );
        if !crate::deploy::verify_existing_app_authority(
            &mut authority_lane,
            job.app_id,
            &expected_authority,
        )
        .await?
        {
            return Err(DeploymentJobError::Authority);
        }
        // Final fresh-claim verdict, read under the mutation fences and
        // authority lanes the pre-lease probe could stale across: THIS read
        // drives entitlement, the persisted floor refusal, and the rollout
        // budget before ANY provider mutation. A transient failure takes
        // the classified requeue path — the validation-Err arm below
        // releases this claim's leases, so accepted work requeues without
        // leaking ownership.
        let fresh_volume_claims = read_fresh_volume_claims(payload, engine).await?;
        crate::routes::deployments::enforce_authoritative_entitlement_for(
            &mut authority_lane,
            job.org_id,
            &payload.snapshot.resources,
            false,
            fresh_volume_claims,
            payload
                .snapshot
                .render
                .as_ref()
                .map(|render| render.runtime_class.as_str()),
            state.large_vm_approved(),
        )
        .await
        .map_err(|_| DeploymentJobError::Authority)?;
        let primary_image_digest =
            validate_canonical_source_snapshot(&state.db, job, payload).await?;
        let artifacts =
            validate_apply_artifacts(state, job, payload, &primary_image_digest).await?;
        settle_proxy_listener(
            &state.db,
            &state.kube_client,
            &payload.app,
            state.attestation.as_ref(),
            mutation
                .resource_generation(&crate::mutation_leases::ResourceFence::edge_config())
                .ok_or(DeploymentJobError::Authority)?,
        )
        .await?;
        Ok(Some((artifacts, fresh_volume_claims)))
    }
    .await;
    let (validated, fresh_volume_claims) = match validation {
        Ok(Some(validated)) => validated,
        Ok(None) => {
            mutation.finish_in_tx(&mut authority_lane).await?;
            authority_lane.commit().await?;
            drop(apply_permit);
            return Ok(None);
        }
        Err(error) => {
            // No provider write can still be in flight (the only one before
            // this point, the listener preflight's, is resourceVersion
            // guarded), so releasing this claim is safe and avoids
            // quarantining KBS/namespace resources for a stale job, a
            // transient final evidence read, or a deterministic authority
            // rejection.
            mutation.finish_in_tx(&mut authority_lane).await?;
            authority_lane.commit().await?;
            drop(apply_permit);
            return Err(error);
        }
    };
    Ok(Some((
        apply_permit,
        mutation,
        authority_lane,
        validated,
        fresh_volume_claims,
    )))
}

#[derive(Debug)]
struct ValidatedApplyArtifacts {
    workload_artifact_binding: Option<enclava_engine::types::WorkloadArtifactBinding>,
    signed_policy_artifact: Option<crate::signing_service::SignedPolicyArtifact>,
    local_workload_artifacts_json: Option<String>,
    local_trustee_policy_json: Option<String>,
    sigstore_material: Vec<u8>,
    provenance_oci_material: Vec<u8>,
    /// Contract v1 (policy-templates#23): the signed descriptor's
    /// declared pod-level supplemental groups (fail-closed validated).
    pod_supplemental_groups: Option<Vec<i64>>,
}

async fn validate_apply_artifacts(
    state: &AppState,
    job: &ClaimedJob,
    payload: &DeploymentApplyJobPayload,
    primary_image_digest: &str,
) -> Result<ValidatedApplyArtifacts, DeploymentJobError> {
    let portable = sqlx::query_as::<_, (Option<Vec<u8>>, Option<Vec<u8>>)>(
        "SELECT sigstore_material, provenance_oci_material
           FROM deployments WHERE id = $1 AND app_id = $2 AND org_id = $3",
    )
    .bind(job.source_deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(DeploymentJobError::Artifact)?;
    // Historical deployments predate portable proof retention. Keep rollback
    // compatible; the verifier will explicitly reject the empty proof fields.
    let sigstore_material = portable.0.unwrap_or_default();
    let provenance_oci_material = portable.1.unwrap_or_default();
    let currently_signed_required = crate::routes::deployments::customer_signed_deploy_required(
        state.attestation.as_ref(),
        state.signing_service.is_some() || state.require_customer_signed_policy_artifact,
    );
    if (job.signed_required || currently_signed_required) && job.artifact_deployment_id.is_none() {
        return Err(DeploymentJobError::Artifact);
    }

    let (Some(artifact_deployment_id), Some(expected_descriptor_core_hash)) = (
        job.artifact_deployment_id,
        job.artifact_descriptor_core_hash()?,
    ) else {
        return Ok(ValidatedApplyArtifacts {
            workload_artifact_binding: None,
            signed_policy_artifact: None,
            local_workload_artifacts_json: None,
            local_trustee_policy_json: None,
            sigstore_material,
            provenance_oci_material,
            pod_supplemental_groups: None,
        });
    };
    let loaded = crate::signing_service::load_workload_artifacts_exact(
        &state.db,
        job.app_id,
        artifact_deployment_id,
        expected_descriptor_core_hash,
    )
    .await
    .map_err(|_| DeploymentJobError::Artifact)?
    .ok_or(DeploymentJobError::Artifact)?;
    if loaded.descriptor.org_id != job.org_id
        || loaded.descriptor.app_id != job.app_id
        || loaded.descriptor.deploy_id != artifact_deployment_id
        || artifact_deployment_id != job.source_deployment_id
    {
        return Err(DeploymentJobError::Artifact);
    }
    let signing_service_pubkey_hex = state
        .attestation
        .as_ref()
        .and_then(|config| config.signing_service_pubkey_hex.as_deref())
        .ok_or(DeploymentJobError::Artifact)?;
    loaded
        .validate_stored_authority(
            &state.db,
            &payload.app,
            primary_image_digest,
            &payload.api_signing_pubkey,
            signing_service_pubkey_hex,
            &crate::signing_service::descriptor_platform_binding_for(
                state,
                &crate::deploy::RenderSource::from_snapshot(&payload.snapshot)
                    .descriptor_runtime_class(state, &payload.snapshot.resources.memory_limit),
                &payload.snapshot.resources.cpu_limit,
            )
            .map_err(|_| DeploymentJobError::Artifact)?,
        )
        .await
        .map_err(|_| DeploymentJobError::Artifact)?;
    // Contract v1 (policy-templates#23): the declared groups ride the
    // signed descriptor; an invalid list fails closed rather than
    // rendering a StatefulSet genpolicy will reject at runtime.
    enclava_common::descriptor::validate_pod_supplemental_groups(
        loaded.descriptor.pod_supplemental_groups.as_ref(),
    )
    .map_err(|_| DeploymentJobError::Artifact)?;
    // Init-first rollout guard: fail the apply closed when this API
    // deployment has not enabled pod supplemental groups — a
    // group-bearing descriptor under a pre-change ENCLAVA_INIT_IMAGE pin
    // would fail guest verification on every start (deny_unknown_fields).
    if loaded.descriptor.pod_supplemental_groups.is_some()
        && !crate::routes::platform::pod_supplemental_groups_supported()
    {
        return Err(DeploymentJobError::Artifact);
    }
    let mut binding = loaded.binding.clone();
    // cap#517 round 2 (GAP C fix, plan C-D1, R3.2): the job-time render
    // reads the PINNED retiring-host list of the deployment row it is
    // validating — the exact Vec the admission's render consumed — so a
    // marker settling between sign and validation cannot reject an
    // ACCEPTED deploy. Round 3 (R3-A2 + the round-2 review's NIT): the
    // validator calls the SAME shared resolution the applier calls —
    // `retiring_hosts_for_deployment` — whose absent-pin arm is the EMPTY
    // list (never the live markers: a main-admitted deployment still in
    // the job queue must validate byte-identical while a window is open),
    // and a PRESENT pin of `[]` renders the EMPTY list (R3.4).
    let retiring_hosts =
        crate::deploy::retiring_hosts_for_deployment(&state.db, payload.app.id, job.deployment_id)
            .await
            .map_err(|_| DeploymentJobError::Artifact)?;
    validate_signed_render(
        job.deployment_id,
        payload,
        &loaded,
        &mut binding,
        retiring_hosts,
    )?;
    Ok(ValidatedApplyArtifacts {
        workload_artifact_binding: Some(binding),
        signed_policy_artifact: Some(loaded.signed_policy_artifact),
        local_workload_artifacts_json: Some(loaded.workload_artifacts_json),
        local_trustee_policy_json: Some(loaded.trustee_policy_json),
        sigstore_material,
        provenance_oci_material,
        pod_supplemental_groups: loaded.descriptor.pod_supplemental_groups.clone(),
    })
}

fn snapshot_signed_hash(
    spec_snapshot: &serde_json::Value,
) -> Result<Option<[u8; 32]>, DeploymentJobError> {
    match spec_snapshot.get("signed_descriptor_core_hash") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(hash)) => hex::decode(hash)
            .map_err(|_| DeploymentJobError::InvalidPayload)?
            .try_into()
            .map(Some)
            .map_err(|_: Vec<u8>| DeploymentJobError::InvalidPayload),
        Some(_) => Err(DeploymentJobError::InvalidPayload),
    }
}

fn snapshot_log_encryption(spec_snapshot: &serde_json::Value) -> serde_json::Value {
    spec_snapshot
        .get("log_encryption")
        .cloned()
        .unwrap_or(serde_json::Value::Null)
}

async fn validate_canonical_source_snapshot(
    pool: &PgPool,
    job: &ClaimedJob,
    payload: &DeploymentApplyJobPayload,
) -> Result<String, DeploymentJobError> {
    let operation = sqlx::query_as::<_, (Uuid, Uuid, Option<String>, serde_json::Value)>(
        "SELECT app_id, org_id, image_digest, spec_snapshot
           FROM deployments WHERE id = $1",
    )
    .bind(job.deployment_id)
    .fetch_optional(pool)
    .await?
    .ok_or(DeploymentJobError::LeaseLost)?;
    let source = sqlx::query_as::<_, (Uuid, Uuid, Option<String>, serde_json::Value)>(
        "SELECT app_id, org_id, image_digest, spec_snapshot
           FROM deployments WHERE id = $1",
    )
    .bind(job.source_deployment_id)
    .fetch_optional(pool)
    .await?
    .ok_or(DeploymentJobError::LeaseLost)?;
    if (operation.0, operation.1) != (job.app_id, job.org_id)
        || (source.0, source.1) != (job.app_id, job.org_id)
        || payload.app.id != job.app_id
        || payload.app.org_id != job.org_id
    {
        return Err(DeploymentJobError::InvalidPayload);
    }

    let primary = payload
        .snapshot
        .containers
        .iter()
        .find(|container| container.is_primary)
        .ok_or(DeploymentJobError::InvalidPayload)?;
    let primary_digest = primary
        .image_digest
        .clone()
        .ok_or(DeploymentJobError::InvalidPayload)?;
    if operation.2.as_deref() != Some(primary_digest.as_str())
        || source.2.as_deref() != Some(primary_digest.as_str())
    {
        return Err(DeploymentJobError::InvalidPayload);
    }

    let accepted_log_encryption = serde_json::to_value(&payload.log_encryption)
        .map_err(|_| DeploymentJobError::InvalidPayload)?;
    if snapshot_log_encryption(&operation.3) != accepted_log_encryption
        || snapshot_log_encryption(&source.3) != accepted_log_encryption
    {
        return Err(DeploymentJobError::InvalidPayload);
    }

    let operation_hash = snapshot_signed_hash(&operation.3)?;
    let source_hash = snapshot_signed_hash(&source.3)?;
    match (
        job.artifact_deployment_id,
        job.artifact_descriptor_core_hash()?,
    ) {
        (Some(artifact_deployment_id), Some(expected_hash)) => {
            if artifact_deployment_id != job.source_deployment_id
                || operation_hash != Some(expected_hash)
                || source_hash != Some(expected_hash)
            {
                return Err(DeploymentJobError::Artifact);
            }
        }
        (None, None) if operation_hash.is_none() && source_hash.is_none() => {}
        _ => return Err(DeploymentJobError::Artifact),
    }
    Ok(primary_digest)
}

/// Whether the cc_init_data this deployment's signer hashed carries the
/// app's health check.
pub(crate) async fn deployment_signed_health_claim(
    pool: &PgPool,
    deployment_id: Uuid,
    app: &App,
) -> Result<bool, DeploymentJobError> {
    let authority =
        load_stored_deployment_apply_authority(pool, deployment_id, app.id, app.org_id).await?;
    let (Some(artifact_deployment_id), Some(core_hash)) = (
        authority.artifact_deployment_id,
        authority.artifact_descriptor_core_hash,
    ) else {
        return Ok(false);
    };
    let loaded = crate::signing_service::load_workload_artifacts_exact(
        pool,
        app.id,
        artifact_deployment_id,
        core_hash,
    )
    .await
    .map_err(|_| DeploymentJobError::Artifact)?
    .ok_or(DeploymentJobError::Artifact)?;
    let retiring_hosts = crate::deploy::retiring_hosts_for_deployment(pool, app.id, deployment_id)
        .await
        .map_err(|_| DeploymentJobError::Artifact)?;
    let mut binding = loaded.binding.clone();
    validate_signed_render(
        deployment_id,
        &authority.payload,
        &loaded,
        &mut binding,
        retiring_hosts,
    )?;
    Ok(authority.payload.app.health_check.is_some() && !binding.omit_app_health_claim)
}

fn validate_signed_render(
    deployment_id: Uuid,
    payload: &DeploymentApplyJobPayload,
    loaded: &crate::signing_service::LoadedWorkloadArtifacts,
    binding: &mut enclava_engine::types::WorkloadArtifactBinding,
    retiring_hosts: Vec<String>,
) -> Result<(), DeploymentJobError> {
    let attestation = payload
        .attestation_config
        .as_ref()
        .ok_or(DeploymentJobError::Artifact)?;
    let mut app_spec = crate::deploy::build_confidential_app_from_rows(
        &payload.app,
        deployment_id,
        attestation,
        &payload.api_signing_pubkey,
        &payload.api_url,
        &payload.snapshot.containers,
        &payload.snapshot.resources,
        retiring_hosts,
        crate::deploy::RenderSource::from_snapshot(&payload.snapshot),
    )
    .map_err(|_| DeploymentJobError::Artifact)?;
    app_spec.workload_artifact_binding = Some(loaded.binding.clone());
    app_spec.log_encryption = payload.log_encryption.clone();
    crate::routes::deployments::select_local_signed_artifact_delivery(&mut app_spec.attestation);
    let policy_sha256: [u8; 32] = hex::decode(&loaded.signed_policy_artifact.agent_policy_sha256)
        .map_err(|_| DeploymentJobError::Artifact)?
        .try_into()
        .map_err(|_: Vec<u8>| DeploymentJobError::Artifact)?;
    app_spec.generated_agent_policy = Some(enclava_engine::types::GeneratedAgentPolicy {
        policy_text: loaded.signed_policy_artifact.agent_policy_text.clone(),
        policy_sha256,
        genpolicy_version_pin: loaded
            .signed_policy_artifact
            .metadata
            .genpolicy_version_pin
            .clone(),
    });
    // Accept either the modern render (with the log_encryption_json claim) or,
    // for artifacts signed before the claim existed, the legacy render without
    // it; a legacy match pins the binding carried into the apply request, so
    // the job worker renders the exact bytes the artifact was signed over.
    loaded
        .validate_and_pin_cc_init_data_render(&mut app_spec)
        .map_err(deployment_job_error_for_signed_render)?;
    *binding = app_spec
        .workload_artifact_binding
        .take()
        .expect("binding was set above");
    Ok(())
}

/// Map the apply-time cc_init_data render validation to its job error.
/// A `Mismatch` carries the server-authored, actionable sentence (both
/// hashes, the contract id, and the remedy — same text the sync deploy
/// path returns as the 400 `detail`); keeping the blanket `Artifact`
/// mapping would publish that failure as a bare `artifact_invalid`, the
/// unnamed surface #392/#377 close here. Every other signing-service
/// failure stays `Artifact` exactly as before.
fn deployment_job_error_for_signed_render(
    error: crate::signing_service::SigningServiceError,
) -> DeploymentJobError {
    match error {
        crate::signing_service::SigningServiceError::Mismatch(field) => {
            DeploymentJobError::ArtifactMismatch(
                crate::routes::deployments::bounded_signing_detail(&field),
            )
        }
        _ => DeploymentJobError::Artifact,
    }
}

async fn deployment_is_terminal(
    pool: &PgPool,
    deployment_id: Uuid,
) -> Result<bool, DeploymentJobError> {
    let status =
        sqlx::query_scalar::<_, DeployStatus>("SELECT status FROM deployments WHERE id = $1")
            .bind(deployment_id)
            .fetch_optional(pool)
            .await?
            .ok_or(DeploymentJobError::LeaseLost)?;
    Ok(matches!(
        status,
        DeployStatus::Healthy | DeployStatus::Failed | DeployStatus::RolledBack
    ))
}

async fn fail_apply_job(state: &AppState, job: &ClaimedJob, error: &DeploymentJobError) {
    fail_apply_job_with_mutation(state, job, error, None, None).await;
}
async fn reconcile_pending_kbs_with_mutation(
    state: &AppState,
    mutation: &crate::mutation_leases::AppMutationLease,
) -> Result<(), DeploymentJobError> {
    mutation
        .guard_provider(crate::kbs::reconcile_pending_signed_policy_artifacts(
            &state.db,
            state.kbs_policy.as_ref(),
            &state.kube_client,
        ))
        .await??;
    Ok(())
}

/// Converge a durably enqueued signed-policy change after the apply worker
/// released its mutation lease for observation. The global fence is claimed
/// only for the provider call itself; a `Busy` claim is safe to skip because
/// the periodic reconciler converges the same durable intent.
async fn reconcile_pending_kbs_for_apply(
    state: &AppState,
    operation_id: Uuid,
) -> Result<(), DeploymentJobError> {
    let lease = crate::mutation_leases::claim_resources(
        state,
        "deployment_apply_kbs_reconcile",
        operation_id,
        vec![crate::mutation_leases::ResourceFence::kbs_policy()],
    )
    .await?;
    crate::kbs::reconcile_pending_under_resource_lease(state, lease)
        .await
        .map_err(|error| match error {
            crate::kbs::KbsPolicyReconciliationError::Mutation(error) => {
                DeploymentJobError::Mutation(error)
            }
            crate::kbs::KbsPolicyReconciliationError::Policy(error) => {
                DeploymentJobError::Kbs(error)
            }
        })
}

/// Whether the global `kbs_policy` fence may be released after a
/// reconciliation under an app mutation lease: on success, and on a failure
/// that provably left no KBS write in flight (see
/// `KbsPolicyError::provider_write_may_be_in_flight`). A lost lease or an
/// uncertain write keeps the fence owned through the reclaim quarantine.
fn kbs_fence_is_releasable(result: &Result<(), DeploymentJobError>) -> bool {
    match result {
        Ok(()) => true,
        Err(DeploymentJobError::Kbs(error)) => !error.provider_write_may_be_in_flight(),
        Err(_) => false,
    }
}

async fn release_kbs_resource(
    pool: &PgPool,
    mutation: &mut crate::mutation_leases::AppMutationLease,
) -> Result<(), DeploymentJobError> {
    let mut tx = pool.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut tx, mutation.app_id()).await?;
    mutation
        .release_resource_in_tx(
            &mut tx,
            &crate::mutation_leases::ResourceFence::kbs_policy(),
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn fail_apply_job_with_mutation(
    state: &AppState,
    job: &ClaimedJob,
    error: &DeploymentJobError,
    mut mutation: Option<crate::mutation_leases::AppMutationLease>,
    failed_app: Option<&App>,
) {
    // The render-mismatch classification publishes under the sync path's
    // `signed_artifact_mismatch` code (allowlisted through the projection
    // and the CHECK constraint in lockstep). The actionable sentence itself
    // stays server-side: the public projection redacts any non-code string,
    // by design. Log it for operators here.
    if let DeploymentJobError::ArtifactMismatch(detail) = error {
        tracing::warn!(
            deployment_id = %job.deployment_id,
            app_id = %job.app_id,
            detail = %detail,
            "deployment apply failed: signed cc_init_data render mismatch (#392 surface)"
        );
    }
    let published =
        match publish_apply_failure_with_mutation(&state.db, job, error.code(), mutation.as_mut())
            .await
        {
            Ok(()) => true,
            Err(db_error) => {
                tracing::error!(
                    deployment_id = %job.deployment_id,
                    error_code = db_error.code(),
                    "failed to atomically publish durable deployment failure"
                );
                false
            }
        };
    // devin 🔴 round 9: when the terminal publication itself failed, the
    // structured `CreationEvidenceLost` classification dies with this
    // call — a retried apply's precondition GET observes the
    // already-unmarked object, so `preserved_creation_evidence` yields an
    // empty expectation and the loss is undetectable forever after. A
    // later adopted-namespace sweep could then classify the live
    // CAP-created object as foreign and clear cleanup evidence over it.
    // Persist the app-level marker directly from the in-memory
    // classification; the published path persists it inside
    // `cleanup_after_terminal_apply_failure`.
    if !published
        && matches!(
            error,
            DeploymentJobError::Apply(crate::deploy::DeployError::Apply(
                enclava_engine::apply::engine::ApplyError::CreationEvidenceLost { .. }
            ))
        )
        && !crate::deployment_failure_cleanup::persist_creation_evidence_loss(&state.db, job.app_id)
            .await
    {
        tracing::error!(
            deployment_id = %job.deployment_id,
            app_id = %job.app_id,
            "creation-evidence-loss marker could not be persisted after a failed publication; a retried apply can no longer detect the loss"
        );
    }
    // Compensating provider cleanup for the partial state this apply may have
    // published (HAProxy routes, namespace objects). Runs while the mutation
    // lease still owns the edge/namespace fences, before any fence release.
    // Cleanup persists the retained-namespace marker itself — BEFORE it
    // issues the namespace DELETE — and asks us to retain the pre-armed
    // namespace fence (fail closed, like app delete) only when the delete
    // is not confirmed complete. RetainNamespaceFence therefore implies the
    // marker is already durable; every other outcome releases through the
    // bounded reclaim quarantine, which also re-bounds any pre-armed marker
    // where retention proved unnecessary.
    let mut retain_namespace_fence = false;
    if published
        && let (Some(mutation), Some(app)) = (mutation.as_mut(), failed_app)
        // Codex P2: a `creation_evidence_lost` terminal failure must reach
        // the adopted-namespace sweep so it counts unmarked live targets
        // as unresolved instead of silently clearing cleanup evidence
        // over a webhook-stripped CAP-created object.
        && crate::deployment_failure_cleanup::cleanup_after_terminal_apply_failure(
            state,
            app,
            job.deployment_id,
            mutation,
            matches!(
                error,
                DeploymentJobError::Apply(crate::deploy::DeployError::Apply(
                    enclava_engine::apply::engine::ApplyError::CreationEvidenceLost { .. }
                ))
            ),
            // Preserve lookup failure as unknown, never current-generation-only.
            retry_exhaustion_namespace_provenance(&state.db, job.deployment_id).await,
        )
        .await
            == crate::deployment_failure_cleanup::CleanupFenceOutcome::RetainNamespaceFence
    {
        retain_namespace_fence = true;
    }
    // The retained-namespace marker is no longer written here: cleanup
    // persists it BEFORE issuing the namespace DELETE (Codex P1 — a process
    // exit between Kubernetes accepting the DELETE and this post-teardown
    // write used to leave the terminal job labeled `deployment_apply`, so
    // `reconcile_orphaned_deployment_apply_leases` would convert the
    // intentional infinite fence into the 360-second quarantine while the
    // deletion was still unresolved). RetainNamespaceFence now always
    // implies the marker is already durable.
    if published && let Some(mutation) = mutation.as_mut() {
        let kbs = reconcile_pending_kbs_with_mutation(state, mutation).await;
        if kbs.is_err() {
            tracing::error!(
                deployment_id = %job.deployment_id,
                error_code = "kbs_policy_reconciliation_failed",
                "terminal deployment revocation remains durably pending"
            );
        }
        if kbs_fence_is_releasable(&kbs)
            && let Err(release_error) = release_kbs_resource(&state.db, mutation).await
        {
            tracing::error!(
                deployment_id = %job.deployment_id,
                error_code = release_error.code(),
                "failed to release the global KBS mutation fence"
            );
        }
    }
    // RetainNamespaceFence implies the marker was already persisted before
    // the DELETE was issued: the namespace scope stays armed under the
    // retained-namespace marker operation until reconciliation confirms the
    // namespace is gone — mirroring the app-delete fail-closed teardown
    // contract. Every other outcome releases through the bounded reclaim
    // quarantine, which also re-bounds a pre-armed marker where retention
    // proved unnecessary (confirmed absence, no delete issued, rewritten
    // namespace); dropping the lease stops renewal so the reconciler's
    // expiry CAS becomes eligible.
    if published && let Some(mutation) = mutation {
        if retain_namespace_fence {
            tracing::info!(
                deployment_id = %job.deployment_id,
                "retained-namespace marker persisted before the delete; keeping the namespace fence armed until reconciliation"
            );
        } else if let Err(release_error) = mutation.release_after_provider_quarantine().await {
            tracing::error!(
                deployment_id = %job.deployment_id,
                error_code = DeploymentJobError::from(release_error).code(),
                "failed to bound failed deployment mutation leases"
            );
        }
    }
    tracing::error!(
        app_id = %job.app_id,
        deployment_id = %job.deployment_id,
        error_code = error.code(),
        "durable deployment apply failed"
    );
}

async fn lock_owned_running_job(
    tx: &mut Transaction<'_, Postgres>,
    job: &ClaimedJob,
) -> Result<(), DeploymentJobError> {
    let owned = sqlx::query_scalar::<_, Uuid>(
        "SELECT deployment_id
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND state = 'running'
            AND lock_token = $2
            AND app_id = $3
            AND org_id = $4
          FOR UPDATE",
    )
    .bind(job.deployment_id)
    .bind(job.lock_token)
    .bind(job.app_id)
    .bind(job.org_id)
    .fetch_optional(&mut **tx)
    .await?;
    if owned.is_none() {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

/// Deadline after which a nonterminal rollout observation is terminalized
/// as retry-exhausted (#231). Anchored at the persisted observation window
/// (`observing_since` + `rollout_timeout_millis` + grace) so legitimately
/// long, storage-scaled rollout budgets are never cut short; rows without
/// an observation anchor (legacy/hand-staged) fall back to the contention
/// horizon over the deployment's creation time.
fn nonterminal_observation_exhausted(
    observing_since: Option<chrono::DateTime<chrono::Utc>>,
    rollout_timeout_millis: i64,
    deployment_created_at: chrono::DateTime<chrono::Utc>,
) -> bool {
    let deadline = observing_since
        .map(|anchor| {
            anchor
                + chrono::Duration::milliseconds(rollout_timeout_millis)
                + chrono::Duration::seconds(NONTERMINAL_OBSERVATION_GRACE_SECS)
        })
        .unwrap_or_else(|| {
            deployment_created_at + chrono::Duration::seconds(APPLY_CONTENTION_HORIZON_SECS)
        });
    chrono::Utc::now() > deadline
}

async fn publish_rollout_outcome_with_mutation(
    pool: &PgPool,
    job: &ClaimedJob,
    outcome: &DeploymentRolloutOutcome,
    mutation: Option<&mut crate::mutation_leases::AppMutationLease>,
) -> Result<bool, DeploymentJobError> {
    let mut tx = pool.begin().await?;
    // Canonical order shared with acceptance/delete/rollback/unlock:
    // app advisory lane -> job row -> deployment row -> app row.
    crate::deploy::lock_app_deployment_lane(&mut tx, job.app_id).await?;
    lock_owned_running_job(&mut tx, job).await?;
    let deployment = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            DeployStatus,
            Option<String>,
            Option<chrono::DateTime<chrono::Utc>>,
            i64,
            chrono::DateTime<chrono::Utc>,
        ),
    >(
        "SELECT app_id, org_id, status, manifest_hash,
                observing_since, rollout_timeout_millis, created_at
           FROM deployments
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(job.deployment_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DeploymentJobError::LeaseLost)?;
    if deployment.0 != job.app_id || deployment.1 != job.org_id {
        return Err(DeploymentJobError::InvalidPayload);
    }
    if deployment.2 != DeployStatus::Watching
        || deployment.3.as_deref() != Some(outcome.manifest_hash.as_str())
    {
        return Err(DeploymentJobError::LeaseLost);
    }
    // A nonterminal observation whose anchored window is this far past its
    // persisted rollout budget has outlived the deliberately unbounded
    // owner-wait extension: terminalize the requeue loop instead of
    // scheduling another observation attempt (#231).
    // Incomplete migration provenance affects cleanup classification, not the
    // observation deadline: migrated watching jobs must also terminate.
    let exhausted = !outcome.terminal
        && nonterminal_observation_exhausted(deployment.4, deployment.5, deployment.6);
    let exhausted_outcome;
    let outcome = if exhausted {
        tracing::warn!(
            deployment_id = %job.deployment_id,
            app_id = %job.app_id,
            error_code = DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE,
            "terminalizing nonterminal rollout observation requeue loop"
        );
        exhausted_outcome = DeploymentRolloutOutcome {
            deploy_status: "failed",
            app_status: "failed",
            error_code: Some(DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE),
            terminal: true,
            manifest_hash: outcome.manifest_hash.clone(),
        };
        &exhausted_outcome
    } else {
        outcome
    };

    let deployment_result = sqlx::query(
        "UPDATE deployments
            SET status = $1::deploy_status_enum,
                error_message = $2,
                completed_at = CASE WHEN $3 THEN clock_timestamp() ELSE completed_at END
          WHERE id = $4
            AND app_id = $5
            AND org_id = $6
            AND status = 'watching'::deploy_status_enum
            AND manifest_hash = $7",
    )
    .bind(outcome.deploy_status)
    .bind(outcome.error_code)
    .bind(outcome.terminal)
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(&outcome.manifest_hash)
    .execute(&mut *tx)
    .await?;
    if deployment_result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    // A nonterminal watch result is a worker projection, not a mutation of
    // accepted app authority. Keep updated_at stable so the immutable payload
    // remains valid when this same job is claimed for its observation retry.
    let app_result = sqlx::query(
        "UPDATE apps
            SET status = $1::app_status_enum,
                updated_at = CASE
                    WHEN $2 THEN clock_timestamp()
                    ELSE updated_at
                END
          WHERE id = $3
            AND org_id = $4
            AND status <> 'deleting'::app_status_enum
            AND $5 = (
                SELECT latest.deployment_id
                  FROM deployment_apply_jobs AS latest
                 WHERE latest.app_id = $3
                 ORDER BY latest.generation DESC
                 LIMIT 1
            )",
    )
    .bind(outcome.app_status)
    .bind(outcome.terminal)
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(job.deployment_id)
    .execute(&mut *tx)
    .await?;
    if app_result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    let job_result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = CASE WHEN $7 THEN 'failed'
                             WHEN $1 THEN 'completed' ELSE 'pending' END,
                lock_token = NULL,
                locked_until = NULL,
                next_attempt_at = CASE
                    WHEN $1 THEN next_attempt_at
                    ELSE clock_timestamp() + make_interval(secs =>
                        LEAST(
                            $2::bigint * (1::bigint << LEAST(GREATEST(attempts - 1, 0), $5::int)),
                            $6::bigint
                        ))
                END,
                last_error_code = CASE WHEN $7 THEN $8 ELSE NULL END,
                updated_at = clock_timestamp()
          WHERE deployment_id = $3
            AND state = 'running'
            AND lock_token = $4",
    )
    .bind(outcome.terminal)
    .bind(ROLLOUT_OBSERVATION_RETRY_BASE_SECS)
    .bind(job.deployment_id)
    .bind(job.lock_token)
    .bind(APPLY_RETRY_BACKOFF_SHIFT_CAP)
    .bind(ROLLOUT_OBSERVATION_RETRY_MAX_SECS)
    .bind(exhausted)
    .bind(DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE)
    .execute(&mut *tx)
    .await?;
    if job_result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    let failed = outcome.deploy_status == "failed";
    if failed || outcome.deploy_status == "healthy" {
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx).await?;
    }
    if let Some(mutation) = mutation {
        if failed {
            // Keep the global/provider generations until the newly-enqueued
            // signed-policy revocation has converged after commit.
            mutation.assert_current_in_tx(&mut tx).await?;
        } else {
            mutation.finish_in_tx(&mut tx).await?;
        }
    }
    tx.commit().await?;
    Ok(failed)
}

#[cfg(test)]
async fn publish_rollout_outcome(
    pool: &PgPool,
    job: &ClaimedJob,
    outcome: &DeploymentRolloutOutcome,
) -> Result<(), DeploymentJobError> {
    publish_rollout_outcome_with_mutation(pool, job, outcome, None)
        .await
        .map(|_| ())
}

/// Terminalize a durable deployment apply failure. `failure_code` must be a
/// bounded classification from `DeploymentJobError::code` (or one of the
/// fixed setup/apply constants). It is persisted in both the deployment and
/// job rows so the public projection can expose the classification without
/// leaking backend plaintext.
async fn publish_apply_failure_with_mutation(
    pool: &PgPool,
    job: &ClaimedJob,

    failure_code: &'static str,
    mutation: Option<&mut crate::mutation_leases::AppMutationLease>,
) -> Result<(), DeploymentJobError> {
    let mut tx = pool.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut tx, job.app_id).await?;
    lock_owned_running_job(&mut tx, job).await?;
    let deployment = sqlx::query_as::<_, (Uuid, Uuid, DeployStatus)>(
        "SELECT app_id, org_id, status
           FROM deployments
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(job.deployment_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DeploymentJobError::LeaseLost)?;
    if deployment.0 != job.app_id || deployment.1 != job.org_id {
        return Err(DeploymentJobError::InvalidPayload);
    }
    if matches!(
        deployment.2,
        DeployStatus::Healthy | DeployStatus::Failed | DeployStatus::RolledBack
    ) {
        return Err(DeploymentJobError::LeaseLost);
    }

    let deployment_result = sqlx::query(
        "UPDATE deployments
            SET status = 'failed'::deploy_status_enum,
                error_message = $1,
                completed_at = clock_timestamp(),
                -- self-check: a row STILL 'watching' at terminal publish
                -- backed a WATCHED generation — possibly a live historical
                -- workload. Record that history NOW: the pre-0047
                -- population has NULL observing_since (the column shipped
                -- without a backfill) and would otherwise pass the
                -- self-veto in no_other_generation_owns_provider_state,
                -- letting this very row's compensating cleanup treat the
                -- namespace as adopted, remove the routes of the live
                -- workload, and clear its provider evidence. COALESCE
                -- keeps the real watch start where one exists.
                observing_since = CASE
                    WHEN status = 'watching' THEN COALESCE(observing_since, clock_timestamp())
                    ELSE observing_since
                END,
                -- Codex P2: arm the retryable-cleanup marker atomically with
                -- terminal failure publication. If the process exits after
                -- this commit but before/during the awaited compensating
                -- cleanup, the row keeps provider evidence AND the marker,
                -- so no_other_generation_owns_provider_state cannot treat
                -- it as a permanent owner and block every later failed
                -- generation's cleanup. The in-process compensation clears
                -- it on completion (ConfirmedAbsent/Adopted paths); every
                -- incomplete outcome deliberately keeps it.
                -- ONLY for rows whose apply never completed: a row that
                -- reached watching (observing_since set) may still back a
                -- LIVE workload, so it must keep its full ownership veto
                -- (devin: exempting it would let a later failed apply
                -- delete the namespace under that workload). Rows
                -- terminalized by supersede_incomplete_deployments do NOT
                -- pass through here either and keep their veto.
                -- devin 🔴 round-6: do not infer 'never watched' from
                -- NULL observing_since alone. A pre-0047 watched row carries
                -- NULL observing_since (the column was added without a
                -- backfill): the legacy re-apply path stamps it at its
                -- watching->applying demotion (see set_deployment_status),
                -- but a row STILL 'watching' here has not been through that
                -- demotion and its NULL is uninformative — it must keep the
                -- veto. status <> 'watching' is the conservative cut.
                cleanup_sweep_incomplete = CASE
                    WHEN observing_since IS NULL AND status <> 'watching'
                        THEN true
                    ELSE cleanup_sweep_incomplete
                END
          WHERE id = $2
            AND app_id = $3
            AND org_id = $4
            AND status IN ('pending', 'applying', 'watching')",
    )
    .bind(failure_code)
    .bind(job.deployment_id)
    .bind(job.app_id)
    .bind(job.org_id)
    .execute(&mut *tx)
    .await?;
    if deployment_result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    let app_result = sqlx::query(
        "UPDATE apps
            SET status = 'failed'::app_status_enum,
                updated_at = clock_timestamp()
          WHERE id = $1
            AND org_id = $2
            AND status <> 'deleting'::app_status_enum
            AND $3 = (
                SELECT latest.deployment_id
                  FROM deployment_apply_jobs AS latest
                 WHERE latest.app_id = $1
                 ORDER BY latest.generation DESC
                 LIMIT 1
            )",
    )
    .bind(job.app_id)
    .bind(job.org_id)
    .bind(job.deployment_id)
    .execute(&mut *tx)
    .await?;
    if app_result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    let job_result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed',
                lock_token = NULL,
                locked_until = NULL,
                last_error_code = $1,
                updated_at = clock_timestamp()
          WHERE deployment_id = $2
            AND state = 'running'
            AND lock_token = $3",
    )
    .bind(failure_code)
    .bind(job.deployment_id)
    .bind(job.lock_token)
    .execute(&mut *tx)
    .await?;
    if job_result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx).await?;
    if let Some(mutation) = mutation {
        // A deploy error can follow partial Kubernetes/KBS publication or a
        // local timeout. Fence the terminal DB publication, but deliberately
        // retain the provider generations through their reclaim quarantine so
        // a late response cannot clobber the next accepted generation.
        mutation.assert_current_in_tx(&mut tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
async fn publish_apply_failure(pool: &PgPool, job: &ClaimedJob) -> Result<(), DeploymentJobError> {
    publish_apply_failure_with_mutation(pool, job, DEPLOYMENT_APPLY_FAILED_MESSAGE, None).await
}

async fn finish_job(
    pool: &PgPool,
    deployment_id: Uuid,
    lock_token: Uuid,
    state: &str,
    last_error_code: Option<&str>,
) -> Result<(), DeploymentJobError> {
    let result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = $1,
                lock_token = NULL,
                locked_until = NULL,
                last_error_code = $2,
                updated_at = clock_timestamp()
          WHERE deployment_id = $3
            AND state = 'running'
            AND lock_token = $4",
    )
    .bind(state)
    .bind(last_error_code)
    .bind(deployment_id)
    .bind(lock_token)
    .execute(pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

fn with_lease_heartbeat<'a, F, T>(
    pool: &'a PgPool,
    deployment_id: Uuid,
    lock_token: Uuid,
    state: &'a str,
    future: F,
) -> impl Future<Output = Result<T, DeploymentJobError>> + 'a
where
    F: Future<Output = T> + 'a,
{
    let mut future = Box::pin(future);
    async move {
        // Renew immediately after the claim transaction commits and before the
        // future is first polled. `clock_timestamp()` is wall-clock time even in a
        // long transaction; `now()` would reuse the transaction start timestamp.
        renew_job_lease_bounded(pool, deployment_id, lock_token, state).await?;
        let mut heartbeat = tokio::time::interval_at(
            tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
            HEARTBEAT_INTERVAL,
        );
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                output = &mut future => return Ok(output),
                _ = heartbeat.tick() => {
                    renew_job_lease_bounded(pool, deployment_id, lock_token, state).await?;
                }
            }
        }
    }
}

async fn renew_job_lease_bounded(
    pool: &PgPool,
    deployment_id: Uuid,
    lock_token: Uuid,
    state: &str,
) -> Result<(), DeploymentJobError> {
    tokio::time::timeout(
        HEARTBEAT_RENEW_TIMEOUT,
        renew_job_lease(pool, deployment_id, lock_token, state),
    )
    .await
    .map_err(|_| DeploymentJobError::LeaseLost)?
}

async fn renew_job_lease(
    pool: &PgPool,
    deployment_id: Uuid,
    lock_token: Uuid,
    state: &str,
) -> Result<(), DeploymentJobError> {
    let result = sqlx::query(
        "UPDATE deployment_apply_jobs
            SET locked_until = clock_timestamp() + $1::interval,
                updated_at = clock_timestamp()
          WHERE deployment_id = $2
            AND state = $3
            AND lock_token = $4",
    )
    .bind(LEASE_INTERVAL_SQL)
    .bind(deployment_id)
    .bind(state)
    .bind(lock_token)
    .execute(pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(DeploymentJobError::LeaseLost);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    use ed25519_dalek::{Signer, SigningKey};
    use enclava_common::canonical::{ce_v1_bytes, ce_v1_hash};
    use enclava_common::descriptor::{
        Capabilities, DeploymentDescriptor, OciRuntimeSpec, Resources, SecurityContext, Sidecars,
        SignerIdentity, descriptor_canonical_bytes, descriptor_core_hash,
    };
    use enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH;
    use enclava_engine::types::{GeneratedAgentPolicy, WorkloadArtifactBinding};
    use sqlx::types::Json;

    static KBS_FENCE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn api_error(code: u16) -> kube::Error {
        kube::Error::Api(
            kube::core::Status::failure("detail", "reason")
                .with_code(code)
                .boxed(),
        )
    }
    #[test]
    fn deferred_pull_secret_reconciliation_requeues_after_apply() {
        let deferred =
            DeploymentJobError::Apply(crate::deploy::DeployError::PullSecretReconcileDeferred(
                "newer scope generation".to_string(),
            ));
        assert!(deferred.should_requeue_without_terminal_failure());
        assert_eq!(deferred.code(), "pull_secret_reconcile_deferred");
    }

    #[test]
    fn trustee_rollout_timeout_is_retryable_and_kbs_failures_classify_the_fence() {
        use crate::kbs::KbsPolicyError;
        let from_apply = DeploymentJobError::Apply(crate::deploy::DeployError::KbsPolicy(
            KbsPolicyError::RolloutTimedOut,
        ));
        assert!(from_apply.is_trustee_rollout_timeout());
        assert!(
            DeploymentJobError::Kbs(KbsPolicyError::RolloutTimedOut).is_trustee_rollout_timeout()
        );
        // Every other KBS failure keeps failing the deployment terminally.
        for terminal in [
            KbsPolicyError::ArtifactNotCurrent,
            KbsPolicyError::ProviderWriteTimeout,
            KbsPolicyError::PolicyCasExhausted,
            KbsPolicyError::InvalidPolicyGeneration,
        ] {
            let error = DeploymentJobError::Apply(crate::deploy::DeployError::KbsPolicy(terminal));
            assert!(!error.is_trustee_rollout_timeout());
            assert!(!error.should_requeue_without_terminal_failure());
        }

        // The global fence is released on success and on a failure that
        // provably left no KBS write in flight; an uncertain write or a lost
        // lease keeps the reclaim quarantine.
        assert!(kbs_fence_is_releasable(&Ok(())));
        assert!(kbs_fence_is_releasable(&Err(DeploymentJobError::Kbs(
            KbsPolicyError::RolloutTimedOut
        ))));
        assert!(kbs_fence_is_releasable(&Err(DeploymentJobError::Kbs(
            KbsPolicyError::PublicationDeferredByHold
        ))));
        assert!(!kbs_fence_is_releasable(&Err(DeploymentJobError::Kbs(
            KbsPolicyError::ProviderWriteTimeout
        ))));
        assert!(!kbs_fence_is_releasable(&Err(DeploymentJobError::Kbs(
            KbsPolicyError::ProviderWriteFailed(api_error(500))
        ))));
        assert!(!kbs_fence_is_releasable(&Err(
            DeploymentJobError::Mutation(crate::mutation_leases::MutationLeaseError::Lost)
        )));
    }

    /// cap#517 round 2 (R5, plan C-D1): the retiring_hosts pin rides the
    /// existing `deployments.spec_snapshot` jsonb, and the job's own
    /// snapshot writes are single-key `jsonb_set` calls (setup_state and
    /// kin) — this pins that the pin is byte-identical before and after
    /// the job's snapshot writes, so no code path mutates it after the
    /// INSERT (immutability without a migration this round; the 0038
    /// trigger extension is a named follow-up for the next
    /// migration-bearing PR).
    #[tokio::test]
    async fn the_retiring_hosts_pin_survives_the_job_snapshot_writes_byte_identically() {
        let pool = crate::test_support::database_test_pool().await;
        // The shared fixture: an app, a deployment row with
        // setup_state = DNS pending, and its durable apply job.
        let (_app, deployment_id, _lease, _payload) = insert_job_fixture(&pool).await;
        // R3.1's write shape: the pin rides the snapshot.
        let pinned = r#"["old-a.example.test", "old-b.example.test"]"#;
        sqlx::query(
            r#"UPDATE deployments
                  SET spec_snapshot = jsonb_set(
                        spec_snapshot,
                        '{retiring_hosts}',
                        $1::jsonb,
                        true
                      )
                WHERE id = $2"#,
        )
        .bind(pinned)
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("pin the fixture deployment");

        let read_pin = |pool: PgPool, deployment_id: Uuid| async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT spec_snapshot->>'retiring_hosts' FROM deployments WHERE id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("read the pin")
        };
        let before = read_pin(pool.clone(), deployment_id).await;
        assert_eq!(before.as_deref(), Some(pinned));

        // The job's own write: the accepted-transition single-key
        // jsonb_set, driven through the real helper (the job is claimed:
        // state 'setting_up' with the worker's lock token).
        let lock_token = Uuid::new_v4();
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'setting_up', lock_token = $2, locked_until = clock_timestamp() + interval '60 seconds'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .bind(lock_token)
        .execute(&pool)
        .await
        .expect("claim the fixture job");
        let mut tx = pool.begin().await.expect("begin");
        mark_setup_accepted_in_tx(&mut tx, deployment_id, lock_token)
            .await
            .expect("mark setup accepted");
        tx.commit().await.expect("commit");

        let after = read_pin(pool.clone(), deployment_id).await;
        assert_eq!(
            before, after,
            "the pin is byte-identical after the job's snapshot writes"
        );
        // And the write really happened (the state key moved).
        let setup_state: String = sqlx::query_scalar(
            "SELECT spec_snapshot->>'setup_state' FROM deployments WHERE id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("read setup state");
        assert_eq!(setup_state, DEPLOYMENT_SETUP_ACCEPTED);
    }

    #[tokio::test]
    async fn trustee_rollout_timeout_requeues_the_apply_and_frees_its_fences() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));

        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        let fences = deployment_apply_resource_fences(&app);
        let mutation = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            fences.clone(),
        )
        .await
        .expect("claim apply fences");

        // While the attempt owns its fences a contending claim can name it.
        let holders = crate::mutation_leases::busy_fence_holders(&pool, Some(app.id), &fences)
            .await
            .expect("inspect holders");
        assert_eq!(
            holders.len(),
            fences.len() + 1,
            "every fence plus the app lane"
        );
        let kbs_holder = holders
            .iter()
            .find(|holder| holder.fence_scope == "kbs_policy")
            .expect("the global KBS fence is owned");
        assert_eq!(
            kbs_holder.operation_kind.as_deref(),
            Some("deployment_apply")
        );
        assert_eq!(kbs_holder.operation_id, Some(deployment_id));
        assert!(kbs_holder.heartbeat_live);
        assert!(
            kbs_holder
                .reclaimable_in_seconds
                .is_some_and(|secs| secs > 0.0)
        );

        let error = DeploymentJobError::Apply(crate::deploy::DeployError::KbsPolicy(
            crate::kbs::KbsPolicyError::RolloutTimedOut,
        ));
        requeue_after_trustee_rollout_timeout(&state, &apply, &app, &error, mutation).await;

        let (job_state, next_attempt_in_future): (String, bool) = sqlx::query_as(
            "SELECT state, next_attempt_at > clock_timestamp()
               FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load job");
        assert_eq!(job_state, "pending", "the apply is requeued, not terminal");
        assert!(next_attempt_in_future, "the retry backs off");
        assert!(
            !deployment_is_terminal(&pool, deployment_id).await.unwrap(),
            "a Trustee rollout timeout must not fail the deployment"
        );
        assert!(
            crate::mutation_leases::busy_fence_holders(&pool, Some(app.id), &fences)
                .await
                .expect("inspect holders")
                .is_empty(),
            "no fence of the timed-out attempt stays owned through quarantine"
        );
        let retry = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            fences,
        )
        .await
        .expect("the requeued apply can claim its fences immediately");
        retry.finish().await.expect("release retry claim");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean fixture");
    }

    /// Preflight volume-evidence lookups classify Kubernetes failures
    /// conservatively: transport failures, request timeouts, throttle (429)
    /// and apiserver 5xx are retryable; 4xx authority/permission/config
    /// responses are terminal so a permanent condition fails the job instead
    /// of requeueing forever.
    #[test]
    fn kube_transient_classification_only_covers_retryable_failures() {
        for code in [408_u16, 429, 500, 502, 503, 504] {
            assert!(
                kube_error_is_transient(&api_error(code)),
                "code {code} must requeue"
            );
        }
        for code in [400_u16, 401, 403, 404, 409, 410, 422] {
            assert!(
                !kube_error_is_transient(&api_error(code)),
                "code {code} is authoritative and must fail terminally"
            );
        }
        assert!(kube_error_is_transient(&kube::Error::Service(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout").into(),
        )));
        assert!(!kube_error_is_transient(&kube::Error::SerdeError(
            serde_json::from_str::<serde_json::Value>("{").expect_err("invalid json"),
        )));
    }

    /// The requeue classifier is typed-preflight-only: transient evidence
    /// reads requeue; terminal apply/authority failures (including an
    /// authoritative kube error) never do — no blanket retry of post-permit
    /// provider errors.
    #[test]
    fn only_transient_preflight_evidence_requeues() {
        assert!(
            DeploymentJobError::PreflightVolumeEvidenceUnavailable
                .should_requeue_without_terminal_failure()
        );
        assert_eq!(
            DeploymentJobError::PreflightVolumeEvidenceUnavailable.code(),
            "volume_evidence_unavailable"
        );

        let terminal_apply = DeploymentJobError::Apply(crate::deploy::DeployError::Apply(
            enclava_engine::apply::engine::ApplyError::Kube(api_error(403)),
        ));
        assert!(!terminal_apply.should_requeue_without_terminal_failure());
        assert_eq!(terminal_apply.code(), "kubernetes_api_error");

        let terminal_floor = DeploymentJobError::Authority;
        assert!(!terminal_floor.should_requeue_without_terminal_failure());
    }

    /// `classify_preflight_lookup_error` routes each failure kind: transient
    /// kube reads → requeueable preflight variant, db errors → the existing
    /// requeueable Db variant, authoritative kube/config/other errors →
    /// terminal Apply. The job payload and deployment row are never touched.
    #[test]
    fn preflight_lookup_classification_maps_each_failure_kind() {
        let transient = classify_preflight_lookup_error(crate::deploy::DeployError::Apply(
            enclava_engine::apply::engine::ApplyError::Kube(api_error(503)),
        ));
        assert!(matches!(
            transient,
            DeploymentJobError::PreflightVolumeEvidenceUnavailable
        ));
        assert!(transient.should_requeue_without_terminal_failure());

        let throttled = classify_preflight_lookup_error(crate::deploy::DeployError::Apply(
            enclava_engine::apply::engine::ApplyError::Kube(api_error(429)),
        ));
        assert!(matches!(
            throttled,
            DeploymentJobError::PreflightVolumeEvidenceUnavailable
        ));

        let forbidden = classify_preflight_lookup_error(crate::deploy::DeployError::Apply(
            enclava_engine::apply::engine::ApplyError::Kube(api_error(403)),
        ));
        assert!(matches!(forbidden, DeploymentJobError::Apply(_)));
        assert!(!forbidden.should_requeue_without_terminal_failure());

        let misconfigured = classify_preflight_lookup_error(crate::deploy::DeployError::Apply(
            enclava_engine::apply::engine::ApplyError::ManifestGeneration("floor".into()),
        ));
        assert!(matches!(misconfigured, DeploymentJobError::Apply(_)));

        let db = classify_preflight_lookup_error(crate::deploy::DeployError::Db(
            sqlx::Error::RowNotFound,
        ));
        assert!(matches!(db, DeploymentJobError::Db(_)));
        assert!(db.should_requeue_without_terminal_failure());
    }

    #[tokio::test]
    async fn lease_heartbeat_does_not_duplicate_large_future_state() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://stack-size.invalid/enclava")
            .expect("lazy pool does not connect");
        let payload = [0_u8; 32 * 1024];
        let operation = async move {
            std::future::pending::<()>().await;
            std::hint::black_box(payload);
        };
        let operation_size = std::mem::size_of_val(&operation);
        assert!(
            operation_size >= payload.len(),
            "size canary must retain its {}-byte payload, got {operation_size}",
            payload.len()
        );
        let heartbeat = with_lease_heartbeat(&pool, Uuid::nil(), Uuid::nil(), "running", operation);
        let heartbeat_size = std::mem::size_of_val(&heartbeat);

        fn assert_send<T: Send>(_: &T) {}
        assert_send(&heartbeat);

        assert!(
            heartbeat_size <= 8 * 1024,
            "lease heartbeat amplified future state from {operation_size} to {heartbeat_size} bytes"
        );
    }

    async fn database_test_pool() -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = PgPool::connect(&database_url)
            .await
            .expect("connect deployment job test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate deployment job test database");
        pool
    }

    pub(crate) fn test_app(org_id: Uuid, app_id: Uuid) -> App {
        let now = chrono::Utc::now();
        let suffix = app_id.simple().to_string();
        App {
            health_check: None,
            id: app_id,
            org_id,
            name: format!("durable-{}", &suffix[..12]),
            namespace: format!("cap-durable-{}", &suffix[..12]),
            instance_id: format!("durable-{suffix}"),
            tenant_id: suffix[..8].to_string(),
            service_account: format!("cap-durable-{}-sa", &suffix[..12]),
            bootstrap_owner_pubkey_hash: "11".repeat(32),
            tenant_instance_identity_hash: "22".repeat(32),
            unlock_mode: crate::models::UnlockMode::Password,
            domain: format!("durable-{}.enclava.dev", &suffix[..12]),
            tee_domain: Some(format!("durable-{}.tee.enclava.dev", &suffix[..12])),
            custom_domain: None,
            status: crate::models::AppStatus::Creating,
            signer_identity_subject: None,
            signer_identity_issuer: None,
            signer_identity_set_at: None,
            signer_rotation_generation: 0,
            source_provider: None,
            source_repository: None,
            egress_allowlist: Json(Vec::new()),
            egress_mode: "restricted".to_string(),
            created_at: now,
            updated_at: now,
        }
    }

    /// A payload stored before the ingress set the client address headers, the
    /// base of the version 1 to 3 tests.
    fn test_payload(app: &App) -> DeploymentApplyJobPayload {
        DeploymentApplyJobPayload::new(
            app.clone(),
            DeploymentApplySnapshot::new(
                vec![crate::models::AppContainer {
                    id: Uuid::new_v4(),
                    app_id: app.id,
                    name: "web".to_string(),
                    image_ref: "ghcr.io/acme/app".to_string(),
                    image_digest: Some(format!("sha256:{}", "aa".repeat(32))),
                    port: None,
                    command: None,
                    storage_paths: None,
                    workload_security_profile: Some("restricted".to_string()),
                    is_primary: true,
                }],
                crate::models::AppResources {
                    app_id: app.id,
                    cpu_limit: "1".to_string(),
                    memory_limit: "1Gi".to_string(),
                    app_data_size: "5Gi".to_string(),
                    tls_data_size: "2Gi".to_string(),
                },
            ),
            None,
            "api-key".to_string(),
            "https://api.example.test".to_string(),
            None,
            None,
            None,
            false,
        )
        .before_client_headers()
    }

    pub(crate) async fn insert_job_fixture(
        pool: &PgPool,
    ) -> (App, Uuid, SetupJobLease, DeploymentApplyJobPayload) {
        insert_job_fixture_with_hold(pool, None).await
    }

    async fn insert_job_fixture_with_hold(
        pool: &PgPool,
        customer_config_hold_seconds: Option<i32>,
    ) -> (App, Uuid, SetupJobLease, DeploymentApplyJobPayload) {
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let deployment_id = Uuid::new_v4();
        let mut app = test_app(org_id, app_id);
        let mut payload = test_payload(&app);
        let mut tx = pool.begin().await.expect("begin deployment job fixture");
        sqlx::query(
            "INSERT INTO organizations (id, name, cust_slug)
             VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(format!("durable-{org_id}"))
        .bind(&org_id.simple().to_string()[..8])
        .execute(&mut *tx)
        .await
        .expect("insert deployment job organization");
        sqlx::query(
            "INSERT INTO apps (
                id, org_id, name, namespace, instance_id, tenant_id,
                service_account, bootstrap_owner_pubkey_hash,
                tenant_instance_identity_hash, unlock_mode, domain, tee_domain,
                status, egress_allowlist, egress_mode, created_at, updated_at
             )
             VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::unlock_enum,
                $11, $12, $13::app_status_enum, $14, $15, $16, $17
             )",
        )
        .bind(app.id)
        .bind(app.org_id)
        .bind(&app.name)
        .bind(&app.namespace)
        .bind(&app.instance_id)
        .bind(&app.tenant_id)
        .bind(&app.service_account)
        .bind(&app.bootstrap_owner_pubkey_hash)
        .bind(&app.tenant_instance_identity_hash)
        .bind(app.unlock_mode)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.status)
        .bind(&app.egress_allowlist)
        .bind(&app.egress_mode)
        .bind(app.created_at)
        .bind(app.updated_at)
        .execute(&mut *tx)
        .await
        .expect("insert deployment job app");
        app = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(&mut *tx)
            .await
            .expect("reload exact deployment job app");
        payload.app = app.clone();
        for container in &payload.snapshot.containers {
            sqlx::query(
                "INSERT INTO app_containers (
                     id, app_id, name, image_ref, image_digest, port, command,
                     storage_paths, workload_security_profile, is_primary
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(container.id)
            .bind(container.app_id)
            .bind(&container.name)
            .bind(&container.image_ref)
            .bind(container.image_digest.as_deref())
            .bind(container.port)
            .bind(container.command.as_deref())
            .bind(container.storage_paths.as_ref())
            .bind(container.workload_security_profile.as_deref())
            .bind(container.is_primary)
            .execute(&mut *tx)
            .await
            .expect("insert deployment job container");
        }
        sqlx::query(
            "INSERT INTO app_resources (
                 app_id, cpu_limit, memory_limit, app_data_size, tls_data_size
             ) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(payload.snapshot.resources.app_id)
        .bind(&payload.snapshot.resources.cpu_limit)
        .bind(&payload.snapshot.resources.memory_limit)
        .bind(&payload.snapshot.resources.app_data_size)
        .bind(&payload.snapshot.resources.tls_data_size)
        .execute(&mut *tx)
        .await
        .expect("insert deployment job resources");
        let image_digest = format!("sha256:{}", "aa".repeat(32));
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, spec_snapshot, image_digest
             ) VALUES ($1, $2, $3, 'api', $4, $5)",
        )
        .bind(deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(serde_json::json!({
            "setup_state": DEPLOYMENT_SETUP_DNS_PENDING,
            "image": "ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "image_digest": &image_digest,
            "signed_descriptor_core_hash": null,
            "log_encryption": null,
        }))
        .bind(&image_digest)
        .execute(&mut *tx)
        .await
        .expect("insert deployment job deployment");
        let lease = insert_setup_job(
            &mut tx,
            deployment_id,
            deployment_id,
            &payload,
            false,
            customer_config_hold_seconds,
        )
        .await
        .expect("insert setup job");
        tx.commit().await.expect("commit deployment job fixture");
        (app, deployment_id, lease, payload)
    }

    async fn replace_job_with_raw_payload(
        pool: &PgPool,
        deployment_id: Uuid,
        payload: serde_json::Value,
        payload_version: i32,
        cleanup_app_on_setup_failure: bool,
        state: &str,
    ) {
        let payload_sha256 = canonical_payload_hash(&payload).expect("hash raw job payload");
        let log_encryption = payload
            .get("log_encryption")
            .filter(|value| !value.is_null())
            .cloned();
        let mut tx = pool.begin().await.expect("begin raw job replacement");
        sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *tx)
            .await
            .expect("delete original job in replacement transaction");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state
             )
             SELECT id, app_id, org_id, id, $2, $3, $4, $5, false,
                    NULL, NULL, $6, $7
               FROM deployments
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(payload_version)
        .bind(payload)
        .bind(payload_sha256.to_vec())
        .bind(cleanup_app_on_setup_failure)
        .bind(log_encryption)
        .bind(state)
        .execute(&mut *tx)
        .await
        .expect("insert raw replacement job");
        tx.commit().await.expect("commit raw job replacement");
    }

    async fn recreate_test_deployment_with_signed_hash(
        tx: &mut Transaction<'_, Postgres>,
        deployment_id: Uuid,
        descriptor_hash: [u8; 32],
    ) {
        let (org_id, app_id, mut spec_snapshot, image_digest): (
            Uuid,
            Uuid,
            serde_json::Value,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT org_id, app_id, spec_snapshot, image_digest
               FROM deployments WHERE id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&mut **tx)
        .await
        .expect("load deployment before signed test recreation");
        sqlx::query("DELETE FROM deployments WHERE id = $1")
            .bind(deployment_id)
            .execute(&mut **tx)
            .await
            .expect("delete unsigned deployment before signed test recreation");
        spec_snapshot["signed_descriptor_core_hash"] =
            serde_json::json!(hex::encode(descriptor_hash));
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot, image_digest
             ) VALUES (
                 $1, $2, $3, 'api'::trigger_enum, 'pending'::deploy_status_enum, $4, $5
             )",
        )
        .bind(deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(spec_snapshot)
        .bind(image_digest)
        .execute(&mut **tx)
        .await
        .expect("recreate canonical signed test deployment");
    }

    async fn replace_job_with_fake_signed_binding(
        pool: &PgPool,
        deployment_id: Uuid,
        mut payload: DeploymentApplyJobPayload,
    ) -> [u8; 32] {
        let descriptor_hash = [0x5a; 32];
        payload.artifact_deployment_id = Some(deployment_id);
        payload.artifact_descriptor_core_hash = Some(descriptor_hash);
        let (payload_value, payload_sha256) = payload
            .canonical_value_and_hash()
            .expect("hash fake signed payload");
        let mut tx = pool.begin().await.expect("begin fake signed replacement");
        recreate_test_deployment_with_signed_hash(&mut tx, deployment_id, descriptor_hash).await;
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             )
             SELECT $2, app_id, id,
                    jsonb_build_object('app_id', app_id, 'deploy_id', id),
                    $3, 'fake-key', '{}'::jsonb, $4, '{}'::jsonb
               FROM deployments WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(descriptor_hash.to_vec())
        .bind(vec![0_u8; 64])
        .bind(vec![0_u8; 64])
        .execute(&mut *tx)
        .await
        .expect("insert fake signed artifact binding");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state
             )
             SELECT id, app_id, org_id, id, $2, $3, $4, false, true,
                    id, $5, NULL, 'setup_pending'
               FROM deployments WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(JOB_PAYLOAD_VERSION)
        .bind(payload_value)
        .bind(payload_sha256.to_vec())
        .bind(descriptor_hash.to_vec())
        .execute(&mut *tx)
        .await
        .expect("insert fake signed job");
        tx.commit().await.expect("commit fake signed replacement");
        descriptor_hash
    }

    pub(crate) struct TestKeyringAuthority {
        owner_key: SigningKey,
        user_id: Uuid,
        signing_key_id: Uuid,
        member_added_at: chrono::DateTime<chrono::Utc>,
    }

    fn signed_test_keyring(
        org_id: Uuid,
        authority: &TestKeyringAuthority,
        version: u64,
        updated_at: chrono::DateTime<chrono::Utc>,
    ) -> (serde_json::Value, serde_json::Value, Vec<u8>) {
        let pubkey = authority.owner_key.verifying_key().to_bytes();
        let added_at = authority.member_added_at.to_rfc3339();
        let member_hash = ce_v1_hash(&[
            ("user_id", authority.user_id.as_bytes().as_slice()),
            ("pubkey", pubkey.as_slice()),
            ("role", b"owner"),
            ("added_at", added_at.as_bytes()),
        ]);
        let user_id_label = authority.user_id.to_string();
        let members_hash = ce_v1_hash(&[(user_id_label.as_str(), member_hash.as_slice())]);
        let version_bytes = version.to_be_bytes();
        let updated_at_text = updated_at.to_rfc3339();
        let canonical = ce_v1_bytes(&[
            ("purpose", b"enclava-org-keyring-v1"),
            ("org_id", org_id.as_bytes().as_slice()),
            ("version", &version_bytes),
            ("members", &members_hash),
            ("updated_at", updated_at_text.as_bytes()),
        ]);
        let signature = authority.owner_key.sign(&canonical).to_bytes().to_vec();
        let keyring = serde_json::json!({
            "org_id": org_id,
            "version": version,
            "members": [{
                "user_id": authority.user_id,
                "pubkey": hex::encode(pubkey),
                "role": "owner",
                "added_at": authority.member_added_at,
            }],
            "updated_at": updated_at,
        });
        let envelope = serde_json::json!({
            "keyring": keyring,
            "signature": hex::encode(&signature),
            "signing_pubkey": hex::encode(pubkey),
        });
        (keyring, envelope, signature)
    }

    async fn insert_test_keyring_version(
        pool: &PgPool,
        org_id: Uuid,
        authority: &TestKeyringAuthority,
        version: u64,
        updated_at: chrono::DateTime<chrono::Utc>,
    ) -> serde_json::Value {
        let (keyring, envelope, signature) =
            signed_test_keyring(org_id, authority, version, updated_at);
        sqlx::query(
            "INSERT INTO org_keyrings (
                 org_id, version, keyring_payload, signature, signing_key_id
             ) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(org_id)
        .bind(version as i64)
        .bind(serde_json::to_vec(&keyring).expect("serialize test keyring"))
        .bind(signature)
        .bind(authority.signing_key_id)
        .execute(pool)
        .await
        .expect("insert test keyring version");
        envelope
    }

    pub(crate) async fn replace_job_with_valid_signed_binding(
        pool: &PgPool,
        deployment_id: Uuid,
        mut payload: DeploymentApplyJobPayload,
        state: &mut AppState,
    ) -> (DeploymentApplyJobPayload, TestKeyringAuthority) {
        let owner_key = SigningKey::from_bytes(&[0x41; 32]);
        let platform_key = SigningKey::from_bytes(&[0x52; 32]);
        payload.app.signer_identity_subject = Some(
            "https://github.com/acme/app/.github/workflows/deploy.yml@refs/heads/main".to_string(),
        );
        payload.app.signer_identity_issuer =
            Some("https://token.actions.githubusercontent.com".to_string());
        payload.app.signer_identity_set_at = Some(chrono::Utc::now());
        sqlx::query(
            "UPDATE apps
                SET signer_identity_subject = $2,
                    signer_identity_issuer = $3,
                    signer_identity_set_at = $4
              WHERE id = $1",
        )
        .bind(payload.app.id)
        .bind(payload.app.signer_identity_subject.as_deref())
        .bind(payload.app.signer_identity_issuer.as_deref())
        .bind(payload.app.signer_identity_set_at)
        .execute(pool)
        .await
        .expect("record signed fixture identity");
        let user_id = Uuid::new_v4();
        let signing_key_id = Uuid::new_v4();
        let member_added_at = chrono::Utc::now();
        let authority = TestKeyringAuthority {
            owner_key,
            user_id,
            signing_key_id,
            member_added_at,
        };
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'durable signer')")
            .bind(user_id)
            .execute(pool)
            .await
            .expect("insert durable signer user");
        sqlx::query(
            "INSERT INTO memberships (user_id, org_id, role)
             VALUES ($1, $2, 'owner'::role_enum)",
        )
        .bind(user_id)
        .bind(payload.app.org_id)
        .execute(pool)
        .await
        .expect("insert durable signer membership");
        sqlx::query(
            "INSERT INTO user_signing_keys (id, user_id, pubkey)
             VALUES ($1, $2, $3)",
        )
        .bind(signing_key_id)
        .bind(user_id)
        .bind(authority.owner_key.verifying_key().to_bytes().to_vec())
        .execute(pool)
        .await
        .expect("insert durable signer key");
        let keyring_envelope =
            insert_test_keyring_version(pool, payload.app.org_id, &authority, 1, member_added_at)
                .await;

        let platform_pubkey_hex = hex::encode(platform_key.verifying_key().to_bytes());
        state
            .attestation
            .as_mut()
            .expect("signed fixture attestation")
            .signing_service_pubkey_hex = Some(platform_pubkey_hex.clone());
        state.require_customer_signed_policy_artifact = true;
        payload.attestation_config = state.attestation.clone();

        let image_digest = payload.snapshot.containers[0]
            .image_digest
            .clone()
            .expect("signed fixture image digest");
        let agent_policy_text =
            "package agent_policy\n\ndefault CreateContainerRequest := true\n".to_string();
        let rego_text = "package policy\n\ndefault allow := false\n".to_string();
        let agent_policy_hash: [u8; 32] = Sha256::digest(agent_policy_text.as_bytes()).into();
        let rego_hash: [u8; 32] = Sha256::digest(rego_text.as_bytes()).into();
        let mut descriptor = DeploymentDescriptor {
            pod_supplemental_groups: None,
            schema_version: "v1".to_string(),
            org_id: payload.app.org_id,
            org_slug: payload.app.tenant_id.clone(),
            app_id: payload.app.id,
            app_name: payload.app.name.clone(),
            deploy_id: deployment_id,
            created_at: chrono::Utc::now(),
            nonce: [0x13; 32],
            app_domain: payload.app.domain.clone(),
            tee_domain: payload
                .app
                .tee_domain
                .clone()
                .unwrap_or_else(|| payload.app.domain.clone()),
            custom_domains: payload.app.custom_domain.clone().into_iter().collect(),
            namespace: payload.app.namespace.clone(),
            service_account: payload.app.service_account.clone(),
            identity_hash: hex::decode(&payload.app.tenant_instance_identity_hash)
                .expect("decode fixture identity hash")
                .try_into()
                .expect("fixture identity hash length"),
            image_ref: format!("ghcr.io/acme/app@{image_digest}"),
            image_digest: image_digest.clone(),
            signer_identity: SignerIdentity {
                subject: payload
                    .app
                    .signer_identity_subject
                    .clone()
                    .unwrap_or_default(),
                issuer: payload
                    .app
                    .signer_identity_issuer
                    .clone()
                    .unwrap_or_default(),
            },
            oci_runtime_spec: OciRuntimeSpec {
                command: vec![ENCLAVA_WAIT_EXEC_PATH.to_string()],
                args: vec!["/usr/local/bin/app".to_string()],
                env: vec![],
                ports: vec![],
                mounts: vec![],
                capabilities: Capabilities::default(),
                security_context: SecurityContext::default(),
                resources: Resources::default(),
            },
            sidecars: Sidecars {
                attestation_proxy_digest: format!("sha256:{}", "11".repeat(32)),
                caddy_digest: format!("sha256:{}", "22".repeat(32)),
            },
            api_signing_pubkey: payload.api_signing_pubkey.clone(),
            independent_verification: true,
            expected_firmware_measurement: [3; 32].into(),
            expected_runtime_class: "kata-qemu-snp".to_string(),
            kbs_resource_path: format!(
                "default/{}-{}-owner/seed-encrypted",
                payload.app.namespace, payload.app.name
            ),
            unlock_mode: "password".to_string(),
            policy_template_id: "enclava-kbs-policy-v1".to_string(),
            policy_template_sha256: [4; 32],
            platform_release_version: "cap-test".to_string(),
            expected_agent_policy_hash: agent_policy_hash,
            expected_cc_init_data_hash: [0; 32],
            expected_kbs_policy_hash: rego_hash,
        };
        let descriptor_hash = descriptor_core_hash(&descriptor);
        // Decode through the production adapter so the runtime binding uses
        // the exact CE-v1 keyring fingerprint implementation. decode_optional_blobs
        // verifies customer signatures at decode time (#128), so the provisional
        // descriptor must carry a real signature from the fixture owner key.
        let provisional_descriptor_blob = serde_json::json!({
            "descriptor": descriptor,
            "signature": hex::encode(
                authority
                    .owner_key
                    .sign(&descriptor_canonical_bytes(&descriptor))
                    .to_bytes()
            ),
            "signing_key_id": "durable-owner",
            "signing_pubkey": hex::encode(authority.owner_key.verifying_key().to_bytes()),
        })
        .to_string();
        let provisional = crate::signing_service::decode_optional_blobs(
            Some(provisional_descriptor_blob),
            Some(keyring_envelope.to_string()),
        )
        .expect("decode provisional signed fixture")
        .expect("provisional signed fixture exists");
        let binding = provisional.binding();
        assert_eq!(binding.descriptor_core_hash, descriptor_hash);

        let mut app_spec = crate::deploy::build_confidential_app_from_rows(
            &payload.app,
            deployment_id,
            payload
                .attestation_config
                .as_ref()
                .expect("signed fixture payload attestation"),
            &payload.api_signing_pubkey,
            &payload.api_url,
            &payload.snapshot.containers,
            &payload.snapshot.resources,
            Vec::new(),
            crate::deploy::RenderSource::from_snapshot(&payload.snapshot),
        )
        .expect("build signed fixture runtime");
        app_spec.workload_artifact_binding = Some(WorkloadArtifactBinding {
            omit_app_health_claim: false,
            descriptor_core_hash: binding.descriptor_core_hash,
            descriptor_signing_pubkey: binding.descriptor_signing_pubkey,
            org_keyring_fingerprint: binding.org_keyring_fingerprint,
            omit_log_encryption_claim: false,
            legacy_collapsed_trustee_key: false,
            omit_luks2_header_seal_claim: false,
            omit_log_spool_bind_claim: false,
        });
        crate::routes::deployments::select_local_signed_artifact_delivery(
            &mut app_spec.attestation,
        );
        app_spec.generated_agent_policy = Some(GeneratedAgentPolicy {
            policy_text: agent_policy_text.clone(),
            policy_sha256: agent_policy_hash,
            genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
        });
        let (_, cc_init_data_hash) =
            enclava_engine::manifest::cc_init_data::compute_cc_init_data(&app_spec);
        descriptor.expected_cc_init_data_hash = hex::decode(cc_init_data_hash)
            .expect("decode signed fixture cc-init hash")
            .try_into()
            .expect("signed fixture cc-init hash length");

        let descriptor_signature = authority
            .owner_key
            .sign(&descriptor_canonical_bytes(&descriptor));
        let descriptor_blob = serde_json::json!({
            "descriptor": descriptor,
            "signature": hex::encode(descriptor_signature.to_bytes()),
            "signing_key_id": "durable-owner",
            "signing_pubkey": hex::encode(authority.owner_key.verifying_key().to_bytes()),
        })
        .to_string();
        let artifacts = crate::signing_service::decode_optional_blobs(
            Some(descriptor_blob),
            Some(keyring_envelope.to_string()),
        )
        .expect("decode signed fixture")
        .expect("signed fixture exists");
        artifacts
            .validate_customer_authority(pool)
            .await
            .expect("validate initial signed fixture authority");

        let metadata = crate::signing_service::PolicyMetadata {
            app_id: payload.app.id.to_string(),
            deploy_id: deployment_id.to_string(),
            descriptor_core_hash: hex::encode(artifacts.descriptor_core_hash),
            descriptor_signing_pubkey: hex::encode(artifacts.descriptor_signing_pubkey),
            platform_release_version: artifacts.descriptor.platform_release_version.clone(),
            policy_template_id: artifacts.descriptor.policy_template_id.clone(),
            policy_template_sha256: hex::encode(artifacts.descriptor.policy_template_sha256),
            agent_policy_sha256: hex::encode(agent_policy_hash),
            genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
            signed_at: "2026-07-17T00:00:00+00:00".to_string(),
            key_id: "durable-policy-key".to_string(),
        };
        let metadata_hash = ce_v1_hash(&[
            ("app_id", payload.app.id.as_bytes().as_slice()),
            ("deploy_id", deployment_id.as_bytes().as_slice()),
            ("descriptor_core_hash", &artifacts.descriptor_core_hash),
            (
                "descriptor_signing_pubkey",
                &artifacts.descriptor_signing_pubkey,
            ),
            (
                "platform_release_version",
                metadata.platform_release_version.as_bytes(),
            ),
            ("policy_template_id", metadata.policy_template_id.as_bytes()),
            (
                "policy_template_sha256",
                &artifacts.descriptor.policy_template_sha256,
            ),
            ("agent_policy_sha256", &agent_policy_hash),
            (
                "genpolicy_version_pin",
                metadata.genpolicy_version_pin.as_bytes(),
            ),
            ("signed_at", metadata.signed_at.as_bytes()),
            ("key_id", metadata.key_id.as_bytes()),
        ]);
        let signing_input = ce_v1_bytes(&[
            ("purpose", b"enclava-policy-artifact-v1"),
            ("metadata", &metadata_hash),
            ("rego_sha256", &rego_hash),
        ]);
        let mut signed_policy_artifact = crate::signing_service::SignedPolicyArtifact {
            metadata,
            rego_text,
            rego_sha256: hex::encode(rego_hash),
            agent_policy_text,
            agent_policy_sha256: hex::encode(agent_policy_hash),
            signature: hex::encode(platform_key.sign(&signing_input).to_bytes()),
            verify_pubkey_b64: B64.encode(platform_key.verifying_key().to_bytes()),
            org_keyring: None,
        };
        artifacts
            .validate_signed_artifact(&signed_policy_artifact, &platform_pubkey_hex)
            .expect("validate signed fixture policy");
        artifacts
            .attach_customer_authority(&mut signed_policy_artifact)
            .expect("attach signed fixture authority");

        payload.artifact_deployment_id = Some(deployment_id);
        payload.artifact_descriptor_core_hash = Some(artifacts.descriptor_core_hash);
        let mut tx = pool.begin().await.expect("begin valid signed replacement");
        recreate_test_deployment_with_signed_hash(
            &mut tx,
            deployment_id,
            artifacts.descriptor_core_hash,
        )
        .await;
        crate::signing_service::insert_workload_artifact_fixture(
            &mut tx,
            payload.app.id,
            deployment_id,
            &artifacts,
            &signed_policy_artifact,
        )
        .await
        .expect("persist valid signed fixture");
        insert_setup_job(&mut tx, deployment_id, deployment_id, &payload, true, None)
            .await
            .expect("insert valid signed durable job");
        tx.commit()
            .await
            .expect("commit valid signed durable replacement");
        (payload, authority)
    }

    #[test]
    fn durable_payload_rejects_cross_app_rows() {
        let now = chrono::Utc::now();
        let app_id = Uuid::new_v4();
        let app = App {
            health_check: None,
            id: app_id,
            org_id: Uuid::new_v4(),
            name: "durable-app".to_string(),
            namespace: "cap-durable-app".to_string(),
            instance_id: "durable-instance".to_string(),
            tenant_id: "deadbeef".to_string(),
            service_account: "cap-durable-app-sa".to_string(),
            bootstrap_owner_pubkey_hash: "11".repeat(32),
            tenant_instance_identity_hash: "22".repeat(32),
            unlock_mode: crate::models::UnlockMode::Password,
            domain: "durable-app.deadbeef.enclava.dev".to_string(),
            tee_domain: Some("durable-app.deadbeef.tee.enclava.dev".to_string()),
            custom_domain: None,
            status: crate::models::AppStatus::Creating,
            signer_identity_subject: None,
            signer_identity_issuer: None,
            signer_identity_set_at: None,
            signer_rotation_generation: 0,
            source_provider: None,
            source_repository: None,
            egress_allowlist: Json(Vec::new()),
            egress_mode: "restricted".to_string(),
            created_at: now,
            updated_at: now,
        };
        let payload = DeploymentApplyJobPayload::new(
            app,
            DeploymentApplySnapshot::new(
                vec![crate::models::AppContainer {
                    id: Uuid::new_v4(),
                    app_id: Uuid::new_v4(),
                    name: "web".to_string(),
                    image_ref: "ghcr.io/acme/app".to_string(),
                    image_digest: Some(format!("sha256:{}", "aa".repeat(32))),
                    port: None,
                    command: None,
                    storage_paths: None,
                    workload_security_profile: Some("restricted".to_string()),
                    is_primary: true,
                }],
                crate::models::AppResources {
                    app_id,
                    cpu_limit: "1".to_string(),
                    memory_limit: "1Gi".to_string(),
                    app_data_size: "5Gi".to_string(),
                    tls_data_size: "2Gi".to_string(),
                },
            ),
            None,
            "api-key".to_string(),
            "https://api.example.test".to_string(),
            None,
            None,
            None,
            false,
        );

        assert!(matches!(
            payload.validate_for_app(payload.app.id, payload.app.org_id),
            Err(DeploymentJobError::InvalidPayload)
        ));
    }

    fn render_fixture_attestation() -> AttestationConfig {
        AttestationConfig {
            ingress_proxy_protocol: Default::default(),
            proxy_image: enclava_common::image::ImageRef::parse(&format!(
                "ghcr.io/enclava-labs/attestation-proxy@sha256:{}",
                "bb".repeat(32)
            ))
            .expect("proxy image"),
            caddy_image: enclava_common::image::ImageRef::parse(&format!(
                "ghcr.io/enclava-labs/caddy-ingress@sha256:{}",
                "cc".repeat(32)
            ))
            .expect("caddy image"),
            acme_ca_url: enclava_engine::types::default_acme_ca_url(),
            caddy_tls_mode: Default::default(),
            trustee_policy_read_available: false,
            workload_artifacts_url: None,
            tls_certificate_broker_url: None,
            amd_kds_base_url: None,
            trustee_policy_url: None,
            local_workload_artifacts_json: None,
            local_trustee_policy_json: None,
            platform_trustee_policy_pubkey_hex: None,
            signing_service_pubkey_hex: None,
            verification_material: None,
        }
    }

    /// The row a worker claims for `payload`, exactly as acceptance stores it.
    fn stored_job(payload: &DeploymentApplyJobPayload) -> ClaimedJob {
        let (value, hash) = payload
            .canonical_value_and_hash()
            .expect("hash accepted runtime payload");
        let deployment_id = Uuid::new_v4();
        ClaimedJob {
            deployment_id,
            app_id: payload.app.id,
            org_id: payload.app.org_id,
            source_deployment_id: deployment_id,
            payload_version: payload.version,
            lock_token: Uuid::new_v4(),
            payload: value,
            payload_sha256: hash.to_vec(),
            cleanup_app_on_setup_failure: false,
            signed_required: false,
            artifact_deployment_id: None,
            artifact_descriptor_core_hash: None,
            log_encryption: None,
        }
    }

    fn render_from_stored_payload(
        payload: &DeploymentApplyJobPayload,
    ) -> enclava_engine::types::ConfidentialApp {
        crate::deploy::build_confidential_app_from_rows(
            &payload.app,
            Uuid::new_v4(),
            &render_fixture_attestation(),
            &payload.api_signing_pubkey,
            &payload.api_url,
            &payload.snapshot.containers,
            &payload.snapshot.resources,
            Vec::new(),
            crate::deploy::RenderSource::from_snapshot(&payload.snapshot),
        )
        .expect("render the stored payload")
    }

    /// Every payload written before deployments recorded their render inputs,
    /// and every payload this release writes, is version 1: no `render` in
    /// the stored document, and a shape derived from the memory limit exactly
    /// as before.
    #[test]
    fn v1_payload_without_render_renders_legacy() {
        use enclava_engine::manifest::shape::{RenderInputs, SMALL_RUNTIME_CLASS};

        let app = test_app(Uuid::new_v4(), Uuid::new_v4());
        let default_class = enclava_engine::manifest::cc_init_data::runtime_class();
        for (limit, class) in [
            ("1Gi", default_class.as_str()),
            ("512Mi", default_class.as_str()),
            ("256Mi", SMALL_RUNTIME_CLASS),
        ] {
            let mut payload = test_payload(&app);
            payload.snapshot.resources.memory_limit = limit.to_string();
            assert_eq!(payload.version, JOB_PAYLOAD_VERSION);
            assert_eq!(payload.version, 1);
            payload
                .validate_for_app(app.id, app.org_id)
                .expect("version 1 payload validates");

            // The stored document is the one written before the field
            // existed: the snapshot holds its two row sets and nothing else.
            let job = stored_job(&payload);
            assert_eq!(job.payload_version, 1);
            assert_eq!(job.payload["version"], serde_json::json!(1));
            let snapshot_keys: Vec<&str> = job.payload["snapshot"]
                .as_object()
                .expect("snapshot object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(snapshot_keys, ["containers", "resources"], "limit={limit}");

            let decoded = job.decode_payload().expect("version 1 payload decodes");
            assert!(decoded.snapshot.render.is_none());
            let spec = render_from_stored_payload(&decoded);
            assert!(spec.render.is_none(), "limit={limit}");
            assert_eq!(
                spec.render_inputs(),
                RenderInputs::legacy(limit, &default_class),
                "limit={limit}"
            );
            assert_eq!(
                enclava_engine::manifest::shape::resolved_runtime_class(&spec),
                class,
                "limit={limit}"
            );
            enclava_engine::validate::validate_app(&spec).expect("legacy render validates");
        }
    }

    /// Recorded inputs the engine cannot render make the whole payload
    /// invalid, even with a matching hash.
    #[test]
    fn v2_payload_with_an_empty_runtime_class_is_invalid() {
        use enclava_engine::manifest::shape::{InitMemoryProfile, Recipe, RenderInputs};

        let app = test_app(Uuid::new_v4(), Uuid::new_v4());
        let payload = test_payload(&app);
        let mut render = RenderInputs::v1(
            Recipe::Tuned,
            InitMemoryProfile::Pbkdf2,
            &payload.snapshot.resources.memory_limit,
            "kata-qemu-snp",
        );
        render.runtime_class = String::new();
        let payload = payload.with_snapshot_render(Some(render));

        assert!(matches!(
            payload.validate_for_app(app.id, app.org_id),
            Err(DeploymentJobError::InvalidPayload)
        ));
        assert!(matches!(
            stored_job(&payload).decode_payload(),
            Err(DeploymentJobError::InvalidPayload)
        ));
    }

    /// A payload that carries render inputs is version 2, and the inputs sit
    /// inside the hashed document: nothing about the recorded shape can be
    /// changed, dropped or relabelled after acceptance.
    #[test]
    fn v2_payload_hash_binds_render() {
        use enclava_engine::manifest::shape::{
            InitMemoryProfile, Recipe, RenderInputs, SMALL_RUNTIME_CLASS,
        };

        let app = test_app(Uuid::new_v4(), Uuid::new_v4());
        let legacy = test_payload(&app);
        let render = RenderInputs::v1(
            Recipe::Tuned,
            InitMemoryProfile::Pbkdf2,
            &legacy.snapshot.resources.memory_limit,
            "kata-qemu-snp",
        );
        let mut snapshot = legacy.snapshot.clone();
        snapshot.render = Some(render.clone());
        let payload = DeploymentApplyJobPayload::new(
            app.clone(),
            snapshot,
            None,
            legacy.api_signing_pubkey.clone(),
            legacy.api_url.clone(),
            None,
            None,
            None,
            false,
        )
        .before_client_headers();
        assert_eq!(payload.version, JOB_PAYLOAD_VERSION_WITH_RENDER);
        assert_eq!(payload.version, 2);
        payload
            .validate_for_app(app.id, app.org_id)
            .expect("version 2 payload validates");

        let job = stored_job(&payload);
        assert_eq!(job.payload_version, 2);
        assert_eq!(
            job.payload["snapshot"]["render"],
            serde_json::to_value(&render).expect("render json")
        );
        assert_ne!(
            job.payload_sha256,
            stored_job(&legacy).payload_sha256,
            "the render is part of the hashed payload"
        );
        let decoded = job.decode_payload().expect("version 2 payload decodes");
        assert_eq!(decoded.snapshot.render.as_ref(), Some(&render));

        // Rendered verbatim: the class is the recorded one, at a memory limit
        // formula 0 would render on the default class.
        let spec = render_from_stored_payload(&decoded);
        assert_eq!(spec.render_inputs(), render);
        assert_eq!(
            enclava_engine::manifest::shape::resolved_runtime_class(&spec),
            SMALL_RUNTIME_CLASS
        );
        enclava_engine::validate::validate_app(&spec).expect("recorded render validates");

        // Changing or dropping the recorded shape breaks the stored hash.
        let mut tampered = stored_job(&payload);
        tampered.payload["snapshot"]["render"]["runtime_class"] =
            serde_json::json!("kata-qemu-snp");
        assert!(matches!(
            tampered.decode_payload(),
            Err(DeploymentJobError::InvalidPayload)
        ));
        let mut stripped = stored_job(&payload);
        stripped.payload["snapshot"]
            .as_object_mut()
            .expect("snapshot object")
            .remove("render");
        assert!(matches!(
            stripped.decode_payload(),
            Err(DeploymentJobError::InvalidPayload)
        ));

        // The version and the snapshot must agree even when the document is
        // re-hashed: version 1 cannot carry a render, version 2 cannot lack it.
        let mut relabelled = payload.clone();
        relabelled.version = JOB_PAYLOAD_VERSION;
        assert!(matches!(
            relabelled.validate_for_app(app.id, app.org_id),
            Err(DeploymentJobError::InvalidPayload)
        ));
        assert!(matches!(
            stored_job(&relabelled).decode_payload(),
            Err(DeploymentJobError::InvalidPayload)
        ));
        let mut renderless = legacy.clone();
        renderless.version = JOB_PAYLOAD_VERSION_WITH_RENDER;
        assert!(matches!(
            stored_job(&renderless).decode_payload(),
            Err(DeploymentJobError::InvalidPayload)
        ));

        // A version this build does not know is left for a worker that does.
        let mut future = stored_job(&payload);
        future.payload_version = MAX_SUPPORTED_JOB_PAYLOAD_VERSION + 1;
        assert!(matches!(
            future.decode_payload(),
            Err(DeploymentJobError::UnsupportedPayloadVersion)
        ));
    }

    /// An older worker claims versions 1 and 2 only, so a job whose app has a
    /// health check must be neither.
    #[test]
    fn a_job_with_a_health_check_is_version_3() {
        let mut app = test_app(Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(test_payload(&app).version, 1);
        app.health_check = Some(sqlx::types::Json(enclava_common::app_health::HealthCheck {
            path: "/readyz".to_string(),
            interval_seconds: 30,
            timeout_seconds: 5,
        }));
        let payload = test_payload(&app);
        assert_eq!(payload.version, 3);
        let job = stored_job(&payload);
        let decoded = job.decode_payload().expect("this worker decodes version 3");
        assert_eq!(decoded.app.health_check, app.health_check);
        for older in [1, 2] {
            let mut relabelled = payload.clone();
            relabelled.version = older;
            assert!(matches!(
                stored_job(&relabelled).decode_payload(),
                Err(DeploymentJobError::InvalidPayload)
            ));
        }
    }

    /// An older worker claims versions 1 to 3 only, so it never applies a job
    /// whose manifests carry the client address headers, and a job stored
    /// without them renders the ingress text it rendered before.
    #[test]
    fn only_a_new_job_renders_the_client_address_headers() {
        let mut app = test_app(Uuid::new_v4(), Uuid::new_v4());
        app.signer_identity_subject = Some("https://example.test/workflow".to_string());
        app.signer_identity_issuer = Some("https://issuer.example.test".to_string());
        let earlier = test_payload(&app);
        let new = DeploymentApplyJobPayload::new(
            app.clone(),
            earlier.snapshot.clone(),
            None,
            earlier.api_signing_pubkey.clone(),
            earlier.api_url.clone(),
            None,
            None,
            None,
            false,
        );
        assert_eq!(new.version, 4);
        assert_eq!(earlier.version, 1);
        assert!(
            stored_job(&earlier)
                .payload
                .get("ingress_client_headers")
                .is_none()
        );

        for (payload, headers) in [(&earlier, false), (&new, true)] {
            let decoded = stored_job(payload).decode_payload().expect("decodes");
            assert_eq!(decoded.ingress_client_headers, headers);
            let spec = render_from_stored_payload(&decoded);
            let manifests = crate::deploy::job_manifests(&spec, decoded.ingress_client_headers);
            let caddyfile = &manifests.ingress_configmap.data.as_ref().unwrap()["Caddyfile"];
            // The whole app route: the earlier text has no header lines.
            let lines = if headers {
                "    request_header -Forwarded\n    request_header X-Real-IP {remote_host}\n"
            } else {
                ""
            };
            let port = spec
                .primary_container()
                .and_then(|c| c.port)
                .unwrap_or(8080);
            assert!(
                caddyfile.ends_with(&format!(
                    "  handle {{\n{lines}    reverse_proxy 127.0.0.1:{port}\n  }}\n}}\n"
                )),
                "{caddyfile}"
            );
        }

        for older in [1, 2, 3] {
            let mut relabelled = new.clone();
            relabelled.version = older;
            assert!(matches!(
                stored_job(&relabelled).decode_payload(),
                Err(DeploymentJobError::InvalidPayload)
            ));
        }
    }

    #[test]
    fn durable_payload_hash_binds_the_full_runtime_snapshot() {
        let app = test_app(Uuid::new_v4(), Uuid::new_v4());
        let payload = test_payload(&app);
        let (mut value, accepted_hash) = payload
            .canonical_value_and_hash()
            .expect("hash accepted runtime payload");
        value["snapshot"]["resources"]["cpu_limit"] = serde_json::json!("64");
        let claimed = ClaimedJob {
            deployment_id: Uuid::new_v4(),
            app_id: app.id,
            org_id: app.org_id,
            source_deployment_id: Uuid::new_v4(),
            payload_version: JOB_PAYLOAD_VERSION,
            lock_token: Uuid::new_v4(),
            payload: value,
            payload_sha256: accepted_hash.to_vec(),
            cleanup_app_on_setup_failure: false,
            signed_required: false,
            artifact_deployment_id: None,
            artifact_descriptor_core_hash: None,
            log_encryption: None,
        };

        assert!(matches!(
            claimed.decode_payload(),
            Err(DeploymentJobError::InvalidPayload)
        ));
    }

    #[test]
    fn deployment_worker_backlog_is_bounded() {
        assert_eq!(apply_worker_limit(0), 4);
        assert_eq!(apply_worker_limit(1), 4);
        assert_eq!(apply_worker_limit(4), 16);
        assert_eq!(apply_worker_limit(usize::MAX), MAX_APPLY_WORKERS);
    }

    #[test]
    fn owner_wait_probe_lane_is_bounded() {
        // The probe lane serves read-only polls only: it must stay smaller
        // than the smallest shared apply pool and bounded away from zero.
        assert!(
            (1..apply_worker_limit(1)).contains(&MAX_OWNER_WAIT_PROBE_WORKERS),
            "the read-only probe lane must stay smaller than the smallest shared apply pool"
        );
    }

    /// Stage an abandoned locked create: setup accepted, manifests applied,
    /// the rollout durably `watching` past its persisted budget, and the
    /// latest nonterminal observation requeued due with the job row kept
    /// oldest — the exact candidate shape the extended owner-wait probe lane
    /// serves (#387).
    async fn insert_owner_wait_probe_fixture(pool: &PgPool) -> (App, Uuid) {
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(pool).await;
        let setup = claim_job(pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim owner-wait fixture setup")
            .expect("owner-wait fixture setup exists");
        mark_setup_accepted(pool, deployment_id, setup.lock_token)
            .await
            .expect("accept owner-wait fixture setup");
        let apply = claim_job(pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim owner-wait fixture apply")
            .expect("owner-wait fixture apply exists");
        let manifest_hash = "owner-wait-probe-lane-manifest";
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2,
                    observing_since = clock_timestamp() - interval '2 hours',
                    rollout_timeout_millis = 600000
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(pool)
        .await
        .expect("stage owner-wait observation past its rollout budget");
        publish_rollout_outcome(
            pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect("publish nonterminal owner-wait observation");
        // Due immediately and the oldest candidate in the table.
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET next_attempt_at = clock_timestamp() - interval '1 second',
                    created_at = created_at - interval '1 hour'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("make owner-wait probe due and oldest");
        (app, deployment_id)
    }

    /// Stage a fresh deploy queued behind the owner-wait backlog: setup
    /// accepted, apply due now (#387).
    async fn insert_fresh_apply_fixture(pool: &PgPool) -> (App, Uuid) {
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(pool).await;
        let setup = claim_job(pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim fresh fixture setup")
            .expect("fresh fixture setup exists");
        mark_setup_accepted(pool, deployment_id, setup.lock_token)
            .await
            .expect("accept fresh fixture setup");
        (app, deployment_id)
    }

    #[tokio::test]
    async fn extended_owner_wait_probe_lane_partition_is_exact() {
        // A locked password-mode create past its rollout budget requeues as
        // a read-only unlock probe for up to 24 h and its job row stays the
        // oldest candidate. The shared apply lane and the bounded probe lane
        // partition these rows exactly, so the probes can neither head-of-
        // line block fresh deployments nor strand a job both lanes refuse
        // (#387).
        let pool = database_test_pool().await;
        let (app_a, deployment_a) = insert_owner_wait_probe_fixture(&pool).await;
        let (app_b, deployment_b) = insert_fresh_apply_fixture(&pool).await;

        assert!(
            claim_job_candidate(
                &pool,
                "pending",
                "running",
                Some(deployment_a),
                false,
                OwnerWaitProbeFilter::Exclude,
            )
            .await
            .expect("exclude claim for owner-wait probe")
            .is_none(),
            "the shared apply lane must refuse extended owner-wait probes"
        );
        assert!(
            claim_job_candidate(
                &pool,
                "pending",
                "running",
                Some(deployment_b),
                false,
                OwnerWaitProbeFilter::Only,
            )
            .await
            .expect("probe-only claim for fresh deploy")
            .is_none(),
            "the probe lane must refuse fresh deploys"
        );
        let probe = claim_job_candidate(
            &pool,
            "pending",
            "running",
            Some(deployment_a),
            false,
            OwnerWaitProbeFilter::Only,
        )
        .await
        .expect("probe-only claim for owner-wait probe")
        .expect("the owner-wait probe is claimable on the probe lane");
        assert_eq!(probe.deployment_id, deployment_a);
        let shared = claim_job_candidate(
            &pool,
            "pending",
            "running",
            Some(deployment_b),
            false,
            OwnerWaitProbeFilter::Exclude,
        )
        .await
        .expect("shared claim for fresh deploy")
        .expect("the fresh deploy is claimable on the shared lane");
        assert_eq!(shared.deployment_id, deployment_b);

        sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
            .bind(app_a.org_id)
            .bind(app_b.org_id)
            .execute(&pool)
            .await
            .expect("delete lane partition fixtures");
    }

    #[tokio::test]
    async fn probe_lane_serves_past_budget_rows_beyond_the_owner_wait_shape() {
        // The claim-time predicate reads durable deployment rows only; the
        // owner-wait classification inputs (password mode, creating
        // snapshot) live in the frozen job payload. A past-budget straggler
        // that no longer matches the owner-wait shape must still land on
        // exactly one lane: `watch()` gives it a zero-length slice and the
        // publish terminalizes it on that first claim. Pinning this superset
        // keeps future predicate narrowing from pushing such rows back onto
        // the shared apply lane (#387).
        let pool = database_test_pool().await;
        let (app_a, deployment_a) = insert_owner_wait_probe_fixture(&pool).await;
        sqlx::query(
            "UPDATE apps
                SET unlock_mode = 'auto'::unlock_enum,
                    status = 'running'::app_status_enum
              WHERE id = $1",
        )
        .bind(app_a.id)
        .execute(&pool)
        .await
        .expect("move live app rows past the owner-wait shape");

        assert!(
            claim_job_candidate(
                &pool,
                "pending",
                "running",
                Some(deployment_a),
                false,
                OwnerWaitProbeFilter::Exclude,
            )
            .await
            .expect("exclude claim for past-budget straggler")
            .is_none(),
            "the shared apply lane must still refuse past-budget stragglers"
        );
        let probe = claim_job_candidate(
            &pool,
            "pending",
            "running",
            Some(deployment_a),
            false,
            OwnerWaitProbeFilter::Only,
        )
        .await
        .expect("probe-only claim for past-budget straggler")
        .expect("the past-budget straggler must land on the probe lane");
        assert_eq!(probe.deployment_id, deployment_a);

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app_a.org_id)
            .execute(&pool)
            .await
            .expect("delete straggler fixture");
    }

    #[tokio::test]
    async fn dispatcher_claim_wrappers_route_owner_wait_probes() {
        // End-to-end wiring of the lane partition through the dispatcher's
        // claim entry points. Claim order is oldest-first, so the due probe
        // fixture is always offered before its fresh sibling: the shared
        // lane must pass it over and serve the fresh deploy instead (the
        // head-of-line complaint in #387), and the probe lane must serve it
        // while leaving fresh deploys alone. Bounded claim loops keep the
        // assertions stable against rows a previously failed run left
        // behind in a shared test database.
        //
        // Those loops are drain-and-ignore (#402): they may lease foreign
        // leftover rows before reaching this run's fixtures, which is
        // harmless only because the shared test database serializes runs
        // (`--test-threads=1`). Filter to fixture orgs before ever running
        // this suite concurrently.
        let pool = database_test_pool().await;
        let (app_a1, deployment_a1) = insert_owner_wait_probe_fixture(&pool).await;
        let (app_b1, deployment_b1) = insert_fresh_apply_fixture(&pool).await;

        let mut shared_served = Vec::new();
        for _ in 0..64 {
            match claim_apply_job(&pool).await.expect("shared apply claim") {
                Some(job) if job.deployment_id == deployment_b1 => {
                    shared_served.push(job.deployment_id);
                    break;
                }
                Some(job) => {
                    assert_ne!(
                        job.deployment_id, deployment_a1,
                        "the shared apply lane must never serve an owner-wait probe"
                    );
                    shared_served.push(job.deployment_id);
                }
                None => break,
            }
        }
        assert!(
            shared_served.contains(&deployment_b1),
            "the shared lane must serve the fresh deploy while the older probe is due"
        );

        let (app_a2, deployment_a2) = insert_owner_wait_probe_fixture(&pool).await;
        let (app_b2, deployment_b2) = insert_fresh_apply_fixture(&pool).await;

        let mut probe_served_a2 = false;
        for _ in 0..64 {
            match claim_owner_wait_probe_job(&pool)
                .await
                .expect("probe lane claim")
            {
                Some(job) => {
                    assert_ne!(
                        job.deployment_id, deployment_b2,
                        "the probe lane must never serve a fresh deploy"
                    );
                    if job.deployment_id == deployment_a2 {
                        probe_served_a2 = true;
                    }
                }
                None => break,
            }
        }
        assert!(
            probe_served_a2,
            "the probe lane must serve the owner-wait probe"
        );

        sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2, $3, $4)")
            .bind(app_a1.org_id)
            .bind(app_b1.org_id)
            .bind(app_a2.org_id)
            .bind(app_b2.org_id)
            .execute(&pool)
            .await
            .expect("delete dispatcher wiring fixtures");
    }

    #[tokio::test]
    async fn expired_setup_and_apply_leases_recover_after_restart() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let original_setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim initial setup")
            .expect("initial setup job exists");

        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("expire setup lease");
        let recovered_setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim expired setup")
            .expect("expired setup job exists");
        assert_ne!(recovered_setup.lock_token, original_setup.lock_token);

        mark_setup_accepted(&pool, deployment_id, recovered_setup.lock_token)
            .await
            .expect("atomically accept recovered setup");
        let (setup_state, job_state): (String, String) = sqlx::query_as(
            "SELECT d.spec_snapshot->>'setup_state', j.state
               FROM deployments d
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load accepted recovered setup");
        assert_eq!(setup_state, DEPLOYMENT_SETUP_ACCEPTED);
        assert_eq!(job_state, "pending");

        let first_apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim ready apply")
            .expect("ready apply job exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("simulate apply worker crash");
        let recovered_apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim crashed apply")
            .expect("crashed apply job exists");
        assert_ne!(recovered_apply.lock_token, first_apply.lock_token);
        let recovered_payload = recovered_apply
            .decode_payload()
            .expect("decode recovered payload");
        assert_eq!(recovered_payload.app.id, app.id);

        let attempts: i32 = sqlx::query_scalar(
            "SELECT attempts FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load recovered attempt count");
        assert_eq!(attempts, 2, "apply attempts restart after setup acceptance");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete deployment job fixture");
    }

    #[tokio::test]
    async fn expired_watching_lease_is_reclaimed_and_publishes_terminal_result() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let first_apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim first apply")
            .expect("apply exists");
        let manifest_hash = "reclaimed-watching-manifest";
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(&pool)
        .await
        .expect("stage worker crash during watch");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("expire watching worker lease");
        let recovered = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim watching apply")
            .expect("watching apply is reclaimable");
        assert_ne!(recovered.lock_token, first_apply.lock_token);

        let mut lane = pool.begin().await.expect("begin reclaimed app lane");
        crate::deploy::lock_app_deployment_lane(&mut lane, app.id)
            .await
            .expect("lock reclaimed app lane");
        assert!(
            crate::deploy::deployment_is_active_for_apply(&mut lane, app.id, deployment_id,)
                .await
                .expect("check reclaimed watching generation"),
            "watching remains an active, idempotently re-applicable generation"
        );
        lane.rollback().await.expect("release reclaimed app lane");

        publish_rollout_outcome(
            &pool,
            &recovered,
            &DeploymentRolloutOutcome {
                deploy_status: "healthy",
                app_status: "running",
                error_code: None,
                terminal: true,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect("publish recovered rollout result");
        let (deployment_status, app_status, job_state): (String, String, String) = sqlx::query_as(
            "SELECT deployment.status::text, app.status::text, job.state
                   FROM deployments AS deployment
                   JOIN apps AS app ON app.id = deployment.app_id
                   JOIN deployment_apply_jobs AS job
                     ON job.deployment_id = deployment.id
                  WHERE deployment.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load recovered terminal state");
        assert_eq!(deployment_status, "healthy");
        assert_eq!(app_status, "running");
        assert_eq!(job_state, "completed");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete watching recovery fixture");
    }

    #[tokio::test]
    async fn nonterminal_password_rollout_preserves_authority_for_delayed_retry() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        let manifest_hash = "password-create-watching-manifest";
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(&pool)
        .await
        .expect("stage password rollout observation");

        publish_rollout_outcome(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect("publish nonterminal observation atomically");

        let (deployment_status, app_status, app_updated_at, job_state, token, delayed): (
            String,
            String,
            chrono::DateTime<chrono::Utc>,
            String,
            Option<Uuid>,
            bool,
        ) = sqlx::query_as(
            "SELECT deployment.status::text, app.status::text, app.updated_at,
                    job.state, job.lock_token,
                    job.next_attempt_at > clock_timestamp()
               FROM deployments AS deployment
               JOIN apps AS app ON app.id = deployment.app_id
               JOIN deployment_apply_jobs AS job
                 ON job.deployment_id = deployment.id
              WHERE deployment.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load nonterminal durable observation");
        assert_eq!(deployment_status, "watching");
        assert_eq!(app_status, "creating");
        assert_eq!(app_updated_at, payload.app.updated_at);
        assert_eq!(job_state, "pending");
        assert!(token.is_none());
        assert!(delayed);

        let retry = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim observation retry")
            .expect("observation retry exists");
        let retry_payload = retry.decode_payload().expect("decode observation retry");
        let expected_authority = crate::deploy::ExistingAppAuthoritySnapshot::new(
            retry_payload.app.updated_at,
            retry_payload.snapshot.containers,
            retry_payload.snapshot.resources,
        );
        let mut authority_lane = pool.begin().await.expect("begin retry authority check");
        crate::deploy::lock_app_deployment_lane(&mut authority_lane, app.id)
            .await
            .expect("lock retry app lane");
        assert!(
            crate::deploy::verify_existing_app_authority(
                &mut authority_lane,
                app.id,
                &expected_authority,
            )
            .await
            .expect("verify retry authority"),
            "nonterminal observation must preserve its immutable app authority"
        );
        authority_lane
            .rollback()
            .await
            .expect("release retry authority lane");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete nonterminal observation fixture");
    }

    #[tokio::test]
    async fn apply_contention_requeue_scales_backoff_with_attempts() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        sqlx::query("UPDATE deployment_apply_jobs SET attempts = 20 WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("simulate repeated setup retries");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");

        assert_eq!(
            sqlx::query_scalar::<_, i32>(
                "SELECT attempts FROM deployment_apply_jobs WHERE deployment_id = $1"
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("load first apply attempt"),
            1
        );
        // A fresh contention requeue stays fast so transient outages recover
        // quickly; the interval only doubles with the attempt count.
        requeue_apply_job(&pool, &apply, "contention")
            .await
            .expect("requeue fresh contention");
        let (job_state, fresh_delay_secs): (String, i64) = sqlx::query_as(
            "SELECT state,
                    EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp()))::bigint
               FROM deployment_apply_jobs
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load fresh requeue delay");
        assert_eq!(job_state, "pending");
        assert!(
            (4..=6).contains(&fresh_delay_secs),
            "fresh retry must stay fast, got {fresh_delay_secs}"
        );

        // A repeatedly requeued job backs off to the ceiling instead of
        // pinning one of the bounded apply workers at a fixed duty cycle.
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim aged apply")
            .expect("aged apply exists");
        sqlx::query("UPDATE deployment_apply_jobs SET attempts = 20 WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("age apply attempts");
        requeue_apply_job(&pool, &apply, "contention")
            .await
            .expect("requeue aged contention");
        let aged_delay_secs: i64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp()))::bigint
               FROM deployment_apply_jobs
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load aged requeue delay");
        assert!(
            (3500..=3600).contains(&aged_delay_secs),
            "aged retry must hit the backoff ceiling, got {aged_delay_secs}"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete backoff fixture");
    }

    #[tokio::test]
    async fn exhausted_contention_requeue_terminalizes_the_apply_job() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");

        // A fresh job requeues: nothing has outlived any retry window.
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim fresh apply")
            .expect("fresh apply exists");
        // An old job's first contention failure must not exhaust it merely
        // because dispatch was unavailable before any retries began.
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET created_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age job before first contention retry");
        requeue_or_exhaust_apply_job(&pool, &apply)
            .await
            .expect("requeue aged job's first contention");
        let (job_state, contention_started): (String, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as(
                "SELECT state, contention_started_at FROM deployment_apply_jobs WHERE deployment_id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("load first contention retry");
        assert_eq!(job_state, "pending");
        assert!(contention_started.is_some());

        // A job whose transient-contention requeues have spanned the
        // contention horizon without reaching a terminal observation is
        // wedged: the requeue publishes a terminal retry-exhausted failure.
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim exhausted apply")
            .expect("exhausted apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        // A live rollout observation owns its longer budget even if earlier
        // contention retries crossed the independent contention horizon.
        let original_status: String =
            sqlx::query_scalar("SELECT status::text FROM deployments WHERE id = $1")
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .expect("load status before watching test");
        sqlx::query(
            "UPDATE deployments SET status = 'watching'::deploy_status_enum,
                    observing_since = clock_timestamp(), rollout_timeout_millis = 600000
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("stage fresh observation");
        assert!(
            !apply_job_retries_exhausted(&pool, deployment_id)
                .await
                .expect("check active observation budget")
        );
        sqlx::query("UPDATE deployments SET status = $2::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .bind(original_status)
            .execute(&pool)
            .await
            .expect("restore status for contention exhaustion");
        assert!(
            requeue_or_exhaust_apply_job(&pool, &apply)
                .await
                .expect("terminalize exhausted contention")
        );
        let (deployment_status, deployment_error, app_status, job_state, job_error): (
            String,
            Option<String>,
            String,
            String,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT deployment.status::text, deployment.error_message,
                    app.status::text, job.state, job.last_error_code
               FROM deployments AS deployment
               JOIN apps AS app ON app.id = deployment.app_id
               JOIN deployment_apply_jobs AS job ON job.deployment_id = deployment.id
              WHERE deployment.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load terminalized exhaustion state");
        assert_eq!(deployment_status, "failed");
        assert_eq!(
            deployment_error.as_deref(),
            Some("deployment_retry_exhausted")
        );
        assert_eq!(app_status, "failed");
        assert_eq!(job_state, "failed");
        assert_eq!(job_error.as_deref(), Some("deployment_retry_exhausted"));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete exhaustion fixture");
    }

    #[test]
    fn every_apply_error_public_code_is_persistable_by_the_exhaustion_migration() {
        let migration = include_str!("../migrations/0076_apply_job_retry_exhausted_code.sql");
        // Each allowlist entry sits on its own quoted line inside the
        // CHECK's IN (...); the exhaustive-match guard below makes this test
        // fail to compile when an ApplyError variant is added without
        // extending the migration's allowlist.
        let allowed: std::collections::HashSet<&str> = migration
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim().trim_end_matches(',');
                trimmed
                    .strip_prefix('\'')
                    .and_then(|quoted| quoted.strip_suffix('\''))
            })
            .collect();
        assert!(
            allowed.contains("deployment_retry_exhausted"),
            "the exhaustion code itself must be persistable"
        );
        assert!(
            allowed.contains("creation_evidence_lost") && allowed.contains("resource_vanished"),
            "the engine classifications the target parent can already persist must stay legal"
        );
        use enclava_engine::apply::engine::ApplyError;
        let samples: Vec<ApplyError> = vec![
            ApplyError::Kube(kube::Error::Service("allowlist probe".into())),
            ApplyError::ProviderWriteTimeout,
            ApplyError::InvalidMutationGeneration(0),
            ApplyError::InvalidLiveMutationGeneration {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
            },
            ApplyError::StaleMutationGeneration {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
                desired: 2,
                actual: 1,
            },
            ApplyError::VanishedResource {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
            },
            ApplyError::ProviderGenerationNotApplied {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
                expected: 2,
                actual: 1,
            },
            ApplyError::CreationEvidenceLost {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
                key: "cap.enclava.dev/created-by".to_string(),
            },
            ApplyError::MissingResourceIdentity("object".to_string()),
            ApplyError::ResourceNotFound {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
            },
            ApplyError::MutationConflictExhausted {
                kind: "Deployment".to_string(),
                name: "app".to_string(),
            },
            ApplyError::NamespaceNotReady("namespace".to_string()),
            ApplyError::RolloutTimeout(Duration::from_secs(1), "budget elapsed".to_string()),
            ApplyError::RolloutFailed("rollout failed".to_string()),
            ApplyError::CleanupStepFailed {
                step: "route".to_string(),
                detail: "route cleanup failed".to_string(),
            },
            ApplyError::ManifestGeneration("manifest generation failed".to_string()),
            ApplyError::Serialization(
                serde_json::from_str::<serde_json::Value>("not json").expect_err("serde error"),
            ),
        ];
        for error in &samples {
            // Exhaustiveness guard: a new ApplyError variant that is not
            // listed here fails to compile, forcing the sample list (and
            // the migration allowlist) to grow with it.
            let code = match error {
                ApplyError::Kube(_)
                | ApplyError::ProviderWriteTimeout
                | ApplyError::InvalidMutationGeneration(_)
                | ApplyError::InvalidLiveMutationGeneration { .. }
                | ApplyError::StaleMutationGeneration { .. }
                | ApplyError::ProviderGenerationNotApplied { .. }
                | ApplyError::CreationEvidenceLost { .. }
                | ApplyError::MissingResourceIdentity(_)
                | ApplyError::ResourceNotFound { .. }
                | ApplyError::MutationConflictExhausted { .. }
                | ApplyError::VanishedResource { .. }
                | ApplyError::NamespaceNotReady(_)
                | ApplyError::RolloutTimeout(_, _)
                | ApplyError::RolloutFailed(_)
                | ApplyError::CleanupStepFailed { .. }
                | ApplyError::ManifestGeneration(_)
                | ApplyError::Serialization(_) => error.public_code(),
            };
            assert!(
                allowed.contains(code),
                "ApplyError::public_code {code:?} is missing from the final \
                 last_error_code CHECK allowlist in \
                 0076_apply_job_retry_exhausted_code.sql"
            );
        }
    }

    #[tokio::test]
    async fn retry_exhaustion_runs_compensating_cleanup_and_frees_the_fences() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );
        // The exhaustion terminalization must reacquire this generation's
        // fences and run the compensating cleanup instead of returning from
        // the bare publisher. No Kubernetes API server is reachable from
        // tests, so the cleanup fails closed and keeps the durable
        // retryable-sweep marker armed — the observable contract is that
        // compensation ran, converged, and left the lanes claimable again
        // instead of wedging every later generation of this app.
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let (job_error, sweep_armed): (Option<String>, bool) = sqlx::query_as(
            "SELECT job.last_error_code, deployment.cleanup_sweep_incomplete
               FROM deployment_apply_jobs AS job
               JOIN deployments AS deployment ON deployment.id = job.deployment_id
              WHERE job.deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load compensated exhaustion state");
        assert_eq!(job_error.as_deref(), Some("deployment_retry_exhausted"));
        assert!(
            sweep_armed,
            "an uninspectable namespace must keep the retryable-sweep marker armed"
        );
        // The reacquired fences must be released through the bounded reclaim
        // quarantine — finite horizons, never the infinite retained-namespace
        // marker — so a later generation of this app reclaims them without
        // operator action instead of wedging on permanent Busy.
        let (app_lane_bounded, namespace_fence_bounded): (Option<bool>, Option<bool>) =
            sqlx::query_as(
                "SELECT
                    (SELECT locked_until < 'infinity'::timestamptz
                            AND reclaim_after < 'infinity'::timestamptz
                       FROM app_mutation_leases
                      WHERE app_id = $1),
                    (SELECT reclaim_after < 'infinity'::timestamptz
                       FROM external_resource_mutation_leases
                      WHERE resource_scope = 'kubernetes_namespace'
                        AND resource_key = $2)",
            )
            .bind(app.id)
            .bind(&app.namespace)
            .fetch_one(&pool)
            .await
            .expect("load post-compensation lease horizons");
        assert_eq!(
            app_lane_bounded,
            Some(true),
            "the reacquired app lane must keep a finite reclaim horizon"
        );
        assert_eq!(
            namespace_fence_bounded,
            Some(true),
            "the namespace fence must be bounded for reclaim, not retained forever"
        );
        // The bounded reclaim quarantine deliberately keeps the reacquired
        // fences held until the reclaim sweeper frees them. No sweeper runs
        // between tests, and the quarantined global kbs_policy/edge_config
        // fences would return Busy to every later test claiming them on the
        // shared test database — so remove this test's fences explicitly,
        // mirroring the teardown the other fence-holding tests perform.
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove quarantined exhaustion fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete compensation fixture");
    }

    #[tokio::test]
    async fn exhaustion_claim_blocker_treats_armed_infinity_leases_as_waitable() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));

        // grok-4.7 (loop #34): armed fences legitimately store
        // reclaim_after = 'infinity' (kubernetes_namespace during provider
        // writes; custom_domain_set for the whole ingress restart). The
        // blocker must neither panic decoding timestamptz infinity into
        // chrono nor classify a still-armed temporary owner as Foreign —
        // the terminal deployment retries on the probe horizon after that
        // owner finishes instead of skipping compensation forever.
        let armed = crate::mutation_leases::claim(
            &state,
            app.id,
            "custom_domain_set",
            Uuid::new_v4(),
            false,
            Vec::new(),
        )
        .await
        .expect("claim the app lane for a custom-domain operation");
        drop(armed);
        sqlx::query(
            "UPDATE app_mutation_leases
                SET reclaim_after = 'infinity'::timestamptz
              WHERE app_id = $1",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("arm the lease like the ingress restart does");
        assert!(matches!(
            exhaustion_claim_blocker(&pool, app.id, deployment_id, &[])
                .await
                .expect("inspect blockers"),
            ExhaustionClaimBlocker::WaitableUntil(_)
        ));
    }

    #[tokio::test]
    async fn retry_exhaustion_compensation_reclaims_its_own_abandoned_lease() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));

        // The exhausting attempt (Codex P2, #260 review): it claimed the
        // provider fences, a post-provider error classified as requeueable
        // contention, and dropping the lease stopped its heartbeat while
        // leaving every row owned through the bounded reclaim quarantine.
        // Nothing else holds the lanes — the immediate compensating claim
        // still returns Busy against the attempt's OWN abandoned lease.
        let dead_attempt = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            deployment_apply_resource_fences(&payload.app),
        )
        .await
        .expect("claim the exhausting attempt's lease");
        drop(dead_attempt);
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );

        // Pull the abandoned quarantine close so the compensating reclaim
        // is observable without sleeping out the full lease window. The
        // ownership identity — operation_kind 'deployment_apply' with THIS
        // deployment's id — is exactly what the compensation must inspect.
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE app_id = $1
                AND operation_kind = 'deployment_apply'
                AND operation_id = $2
                AND owner_token IS NOT NULL",
        )
        .bind(app.id)
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("shrink the own abandoned app lane quarantine");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE operation_kind = 'deployment_apply'
                AND operation_id = $1
                AND owner_token IS NOT NULL",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("shrink the own abandoned fence quarantine");

        let started = std::time::Instant::now();
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let elapsed = started.elapsed();
        // The terminalized job is never claimed again: the compensation
        // must WAIT OUT its own abandoned lease's quarantine and finish
        // the cleanup instead of skipping on the Busy claim.
        assert!(
            elapsed >= std::time::Duration::from_secs(2),
            "compensation must wait out its own abandoned lease, took {elapsed:?}"
        );

        let (job_error, sweep_armed): (Option<String>, bool) = sqlx::query_as(
            "SELECT job.last_error_code, deployment.cleanup_sweep_incomplete
               FROM deployment_apply_jobs AS job
               JOIN deployments AS deployment ON deployment.id = job.deployment_id
              WHERE job.deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load compensated exhaustion state");
        assert_eq!(job_error.as_deref(), Some("deployment_retry_exhausted"));
        assert!(
            sweep_armed,
            "the compensating cleanup ran: an unreachable cluster keeps the retryable-sweep marker armed"
        );
        // The fences were reacquired past the abandoned generation and
        // released through the bounded reclaim quarantine, never the
        // infinite retained-namespace marker.
        let (app_lane_bounded, namespace_generation, namespace_bounded): (
            Option<bool>,
            Option<i64>,
            Option<bool>,
        ) = sqlx::query_as(
            "SELECT
                    (SELECT locked_until < 'infinity'::timestamptz
                            AND reclaim_after < 'infinity'::timestamptz
                       FROM app_mutation_leases
                      WHERE app_id = $1),
                    (SELECT generation
                       FROM external_resource_mutation_leases
                      WHERE resource_scope = 'kubernetes_namespace'
                        AND resource_key = $2),
                    (SELECT reclaim_after < 'infinity'::timestamptz
                       FROM external_resource_mutation_leases
                      WHERE resource_scope = 'kubernetes_namespace'
                        AND resource_key = $2)",
        )
        .bind(app.id)
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("load post-compensation lease state");
        assert_eq!(
            app_lane_bounded,
            Some(true),
            "the reacquired app lane must keep a finite reclaim horizon"
        );
        assert_eq!(
            namespace_generation,
            Some(2),
            "the namespace fence must be reclaimed past the abandoned generation"
        );
        assert_eq!(
            namespace_bounded,
            Some(true),
            "the reclaimed fence must keep a finite horizon, not the retained marker"
        );

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove quarantined exhaustion fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete abandoned-lease fixture");
    }

    #[tokio::test]
    async fn retry_exhaustion_compensation_waits_out_unrelated_global_fence_contention() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );

        // Codex P2 (#260 review round 3): an UNRELATED operation — another
        // app's KBS reconcile — owns the shared global kbs_policy fence.
        // It will never compensate THIS deployment, so the compensation
        // must wait out its (bounded) quarantine instead of skipping and
        // stranding the terminalized job's namespace forever. The app's
        // own lanes stay free.
        let unrelated_operation = Uuid::new_v4();
        let unrelated = crate::mutation_leases::claim_resources(
            &state,
            "deployment_apply_kbs_reconcile",
            unrelated_operation,
            vec![crate::mutation_leases::ResourceFence::kbs_policy()],
        )
        .await
        .expect("claim the unrelated global fence");
        drop(unrelated);
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE resource_scope = 'kbs_policy'
                AND operation_id = $1
                AND owner_token IS NOT NULL",
        )
        .bind(unrelated_operation)
        .execute(&pool)
        .await
        .expect("shrink the unrelated global fence quarantine");

        let started = std::time::Instant::now();
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_secs(2),
            "compensation must wait out the unrelated global fence's quarantine, took {elapsed:?}"
        );

        let (job_error, sweep_armed): (Option<String>, bool) = sqlx::query_as(
            "SELECT job.last_error_code, deployment.cleanup_sweep_incomplete
               FROM deployment_apply_jobs AS job
               JOIN deployments AS deployment ON deployment.id = job.deployment_id
              WHERE job.deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load compensated exhaustion state");
        assert_eq!(job_error.as_deref(), Some("deployment_retry_exhausted"));
        assert!(
            sweep_armed,
            "the compensating cleanup ran: an unreachable cluster keeps the retryable-sweep marker armed"
        );
        // The revocation reconcile fails without sending a KBS write (no
        // provider is configured), so the compensation now releases the
        // global fence outright: an unowned row (NULL horizon) is as bounded
        // as a finite quarantine, and never the infinite retained marker.
        let (kbs_generation, kbs_bounded): (i64, bool) = sqlx::query_as(
            "SELECT generation, COALESCE(reclaim_after < 'infinity'::timestamptz, true)
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kbs_policy' AND resource_key = 'global'",
        )
        .fetch_one(&pool)
        .await
        .expect("load the compensated global fence");
        assert!(
            kbs_generation >= 2,
            "the compensation reclaimed the global fence past the unrelated owner"
        );
        assert!(
            kbs_bounded,
            "the reclaimed global fence keeps a finite horizon"
        );

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove quarantined exhaustion fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete global-contention fixture");
    }

    /// Codex P2 (#260 review round 5): a bounded NON-deployment owner of
    /// the APP-SPECIFIC lanes is temporary and will never compensate this
    /// deployment. Fresh evidence: the `app_desired_state` Running path
    /// (routes/internal.rs) claims the app lane and namespace while an
    /// apply job is running — its in-progress-job check applies only to
    /// Stopped — then releases the advisory lane for provider convergence
    /// while its mutation lease stays live, so the exhaustion publication
    /// commits underneath it. The compensation must wait out that owner's
    /// finite quarantine instead of skipping and leaving the terminalized
    /// job's partial namespace indefinitely.
    #[tokio::test]
    async fn retry_exhaustion_compensation_waits_out_bounded_desired_state_owner() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );

        // The desired-state operation's DROPPED lease still owns the app
        // lane and the namespace fence through the bounded reclaim
        // quarantine — exactly a crashed convergence request. The
        // publication committed while the lane was released (the desired
        // state path drops it for provider convergence), so the
        // compensation now finds the lanes Busy.
        let desired_state = crate::mutation_leases::claim(
            &state,
            app.id,
            "app_desired_state",
            Uuid::new_v4(),
            false,
            vec![crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &app.namespace,
            )],
        )
        .await
        .expect("claim the desired-state operation's lease");
        drop(desired_state);
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE app_id = $1
                AND operation_kind = 'app_desired_state'
                AND owner_token IS NOT NULL",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("shrink the desired-state app lane quarantine");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1
                AND operation_kind = 'app_desired_state'
                AND owner_token IS NOT NULL",
        )
        .bind(&app.namespace)
        .execute(&pool)
        .await
        .expect("shrink the desired-state namespace fence quarantine");

        let started = std::time::Instant::now();
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_secs(2),
            "compensation must wait out the bounded desired-state owner, took {elapsed:?}"
        );

        let (job_error, sweep_armed): (Option<String>, bool) = sqlx::query_as(
            "SELECT job.last_error_code, deployment.cleanup_sweep_incomplete
               FROM deployment_apply_jobs AS job
               JOIN deployments AS deployment ON deployment.id = job.deployment_id
              WHERE job.deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load compensated exhaustion state");
        assert_eq!(job_error.as_deref(), Some("deployment_retry_exhausted"));
        assert!(
            sweep_armed,
            "the compensating cleanup ran: an unreachable cluster keeps the retryable-sweep marker armed"
        );
        let (namespace_generation, bounded): (i64, bool) = sqlx::query_as(
            "SELECT generation, reclaim_after < 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("load the compensated namespace fence");
        assert!(
            namespace_generation >= 2,
            "the compensation reclaimed the namespace fence past the desired-state owner"
        );
        assert!(bounded, "the reclaimed fence keeps a finite horizon");

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove quarantined exhaustion fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete desired-state fixture");
    }

    #[tokio::test]
    async fn retry_exhaustion_compensation_retries_after_live_desired_state_finishes() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query("UPDATE deployment_apply_jobs SET contention_started_at = clock_timestamp() - interval '31 days' WHERE deployment_id = $1")
            .bind(deployment_id).execute(&pool).await.expect("age contention");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        // Unlike the crashed-owner test, keep this owner LIVE through terminal
        // publication, then release well before its ordinary reclaim deadline.
        let owner = crate::mutation_leases::claim(
            &state,
            app.id,
            "app_desired_state",
            Uuid::new_v4(),
            false,
            vec![crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &app.namespace,
            )],
        )
        .await
        .expect("claim live desired-state convergence");
        assert!(
            requeue_or_exhaust_apply_job(&pool, &apply)
                .await
                .expect("publish exhaustion under temporary owner")
        );
        assert!(matches!(
            exhaustion_claim_blocker(
                &pool,
                app.id,
                deployment_id,
                &deployment_apply_resource_fences(&payload.app)
            )
            .await
            .expect("inspect live owner"),
            ExhaustionClaimBlocker::WaitableUntil(_)
        ));
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            owner
                .finish()
                .await
                .expect("desired-state convergence finishes");
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            compensate_after_retry_exhaustion(&state, &apply, &payload.app),
        )
        .await
        .expect("retry notices early release, not stale reclaim deadline");
        release.await.expect("release task");
        let generation: i64 = sqlx::query_scalar(
            "SELECT generation FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("compensation reclaimed namespace");
        assert!(
            generation >= 2,
            "must retry after temporary owner releases, not return ForeignOwner"
        );
        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE resource_key IN ('global', $1, $2, $3, $4)")
            .bind(&app.namespace).bind(&app.domain).bind(app.tee_domain.as_deref())
            .bind(app.custom_domain.as_deref()).execute(&pool).await.expect("remove compensation fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete live-owner fixture");
    }

    #[tokio::test]
    async fn retry_exhaustion_compensation_retries_after_live_setup_finishes() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query("UPDATE deployment_apply_jobs SET contention_started_at = clock_timestamp() - interval '31 days' WHERE deployment_id = $1")
            .bind(deployment_id).execute(&pool).await.expect("age contention");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        // Unlike the crashed-owner test, keep this owner LIVE through terminal
        // publication, then release well before its ordinary reclaim deadline.
        let owner = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_setup",
            Uuid::new_v4(),
            false,
            vec![crate::mutation_leases::ResourceFence::new(
                "kbs_policy",
                "global",
            )],
        )
        .await
        .expect("claim live setup");
        assert!(
            requeue_or_exhaust_apply_job(&pool, &apply)
                .await
                .expect("publish exhaustion under temporary owner")
        );
        assert!(matches!(
            exhaustion_claim_blocker(
                &pool,
                app.id,
                deployment_id,
                &deployment_apply_resource_fences(&payload.app)
            )
            .await
            .expect("inspect live owner"),
            ExhaustionClaimBlocker::WaitableUntil(_)
        ));
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            owner.finish().await.expect("setup finishes");
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            compensate_after_retry_exhaustion(&state, &apply, &payload.app),
        )
        .await
        .expect("retry notices early release, not stale reclaim deadline");
        release.await.expect("release task");
        let generation: i64 = sqlx::query_scalar(
            "SELECT generation FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("compensation reclaimed namespace");
        assert!(
            generation >= 1,
            "must retry after temporary owner releases, not return ForeignOwner"
        );
        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE resource_key IN ('global', $1, $2, $3, $4)")
            .bind(&app.namespace).bind(&app.domain).bind(app.tee_domain.as_deref())
            .bind(app.custom_domain.as_deref()).execute(&pool).await.expect("remove compensation fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete live-setup fixture");
    }

    /// Codex P2 (#260 review round 5), counter-case: the app DELETE flow
    /// owning the lanes is NOT a temporary non-deployment owner — it tears
    /// the provider state down itself — so the compensation must keep
    /// skipping immediately instead of waiting out (or stealing) its rows.
    #[tokio::test]
    async fn retry_exhaustion_compensation_still_skips_the_app_delete_owner() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));

        let delete_operation = crate::mutation_leases::claim(
            &state,
            app.id,
            "app_delete",
            app.id,
            true,
            deployment_apply_resource_fences(&payload.app),
        )
        .await
        .expect("claim the app delete flow's lease");
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );

        let started = std::time::Instant::now();
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(60),
            "the delete-flow owner must be skipped without waiting, took {elapsed:?}"
        );
        let (owner_operation, namespace_generation): (Option<Uuid>, i64) = sqlx::query_as(
            "SELECT operation_id, generation
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("load the delete-owned namespace fence");
        assert_eq!(
            owner_operation,
            Some(app.id),
            "the delete flow keeps its rows untouched"
        );
        assert_eq!(
            namespace_generation, 1,
            "the compensation must not advance the delete flow's fence"
        );

        drop(delete_operation);
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove delete-owned exhaustion fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete app-delete fixture");
    }

    #[tokio::test]
    async fn retry_exhaustion_compensation_skips_a_foreign_owned_fence_immediately() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));

        // A DIFFERENT live operation owns the lanes (another deployment of
        // this app, mid-flight). Its own terminal path owns compensation,
        // and the exhausted job's compensation must neither wait out the
        // foreign quarantine nor steal rows a live owner still renews.
        let foreign_operation = Uuid::new_v4();
        let foreign = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            foreign_operation,
            false,
            deployment_apply_resource_fences(&payload.app),
        )
        .await
        .expect("claim the foreign live lease");
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );

        let started = std::time::Instant::now();
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(60),
            "a foreign-owned fence must skip without waiting out its quarantine, took {elapsed:?}"
        );
        let (owner_operation, namespace_generation): (Option<Uuid>, i64) = sqlx::query_as(
            "SELECT operation_id, generation
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("load the foreign-owned namespace fence");
        assert_eq!(
            owner_operation,
            Some(foreign_operation),
            "the foreign owner keeps its rows untouched"
        );
        assert_eq!(
            namespace_generation, 1,
            "the compensation must not advance a foreign-owned fence's generation"
        );

        drop(foreign);
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove foreign-owned exhaustion fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete foreign-fence fixture");
    }

    #[tokio::test]
    async fn provenance_migration_marks_existing_active_rows_but_not_new_deployments() {
        let pool = database_test_pool().await;
        let mut tx = pool.begin().await.expect("migration test transaction");
        // Shadow only this transaction's deployments table: exercise the actual
        // migration against pre-column rows without rewriting the shared schema.
        sqlx::raw_sql(
            "CREATE TEMP TABLE deployments (status TEXT) ON COMMIT DROP;
             INSERT INTO deployments (status) VALUES
                 ('pending'), ('applying'), ('watching'), ('healthy'), ('failed');",
        )
        .execute(&mut *tx)
        .await
        .expect("stage pre-migration rows");
        sqlx::raw_sql(include_str!(
            "../migrations/0078_deployment_namespace_fence_generation.sql"
        ))
        .execute(&mut *tx)
        .await
        .expect("apply provenance migration");
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT status, namespace_fence_provenance_incomplete
               FROM pg_temp.deployments ORDER BY status",
        )
        .fetch_all(&mut *tx)
        .await
        .expect("read migrated rows");
        for (status, incomplete) in rows {
            assert_eq!(
                incomplete,
                matches!(status.as_str(), "pending" | "applying" | "watching")
            );
        }
        let incomplete: bool = sqlx::query_scalar(
            "INSERT INTO pg_temp.deployments (status) VALUES ('pending')
             RETURNING namespace_fence_provenance_incomplete",
        )
        .fetch_one(&mut *tx)
        .await
        .expect("insert post-migration deployment");
        assert!(
            !incomplete,
            "new jobs record every claim from their first attempt"
        );
        tx.rollback()
            .await
            .expect("discard isolated migration fixture");
    }

    #[tokio::test]
    async fn incomplete_migrated_provenance_exhausts_and_preserves_pre_ledger_provenance() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployments SET namespace_fence_provenance_incomplete = TRUE WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("simulate migrated in-flight job");
        // A preflight-only retry appends a NEW generation, but that does not
        // recover the namespace generation stamped before the migration.
        record_namespace_fence_claim(&pool, deployment_id, app.id, app.org_id, 42)
            .await
            .expect("append later claim");
        sqlx::query("UPDATE deployment_apply_jobs SET contention_started_at = clock_timestamp() - interval '31 days' WHERE deployment_id = $1")
            .bind(deployment_id).execute(&pool).await.expect("age contention");
        // Round 2 (Devin BUG on 844184d3): incomplete provenance no longer
        // blocks exhaustion — cleanup now accepts the pre-ledger live
        // annotation when the marker is set, so a migrated in-flight job
        // past its contention horizon terminalizes instead of requeueing
        // forever.
        assert!(
            requeue_or_exhaust_apply_job(&pool, &apply)
                .await
                .expect("exhaust legacy job")
        );
        let (status, error_message, incomplete, generations): (String, Option<String>, bool, Vec<i64>) = sqlx::query_as(
            "SELECT d.status::text, d.error_message, d.namespace_fence_provenance_incomplete, d.namespace_fence_generations FROM deployments d WHERE d.id = $1",
        ).bind(deployment_id).fetch_one(&pool).await.expect("load terminalized legacy state");
        assert_eq!(status, "failed");
        assert_eq!(
            error_message.as_deref(),
            Some(DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE),
            "exhaustion must publish the bounded classification"
        );
        // The pre-ledger marker and the recorded later claim both survive:
        // cleanup classifies the live annotation against them.
        assert!(incomplete);
        assert_eq!(generations, vec![42]);
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete legacy fixture");
    }

    // Devin ANALYSIS (round 6): drive the REAL cleanup path with a failed
    // provenance lookup instead of calling persist_creation_evidence_loss
    // directly — these two cover both early-return branches.
    #[tokio::test]
    async fn evidence_loss_marker_lands_before_provenance_error_retention() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        let mut mutation = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            deployment_apply_resource_fences(&app),
        )
        .await
        .expect("claim cleanup fences");
        // Healthy pool: the marker write must land BEFORE classification,
        // even though the provenance lookup arrives as a hard error.
        let outcome = crate::deployment_failure_cleanup::cleanup_after_terminal_apply_failure(
            &state,
            &app,
            deployment_id,
            &mut mutation,
            true,
            Err(sqlx::Error::PoolClosed),
        )
        .await;
        assert_eq!(
            outcome,
            crate::deployment_failure_cleanup::CleanupFenceOutcome::RetainNamespaceFence
        );
        let marked: bool =
            sqlx::query_scalar("SELECT creation_evidence_lost FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("read evidence-loss marker");
        assert!(
            marked,
            "evidence-loss marker must persist before provenance classification"
        );
        drop(mutation);
        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE resource_key IN ('global', $1, $2, $3, $4)")
            .bind(&app.namespace).bind(&app.domain).bind(app.tee_domain.as_deref())
            .bind(app.custom_domain.as_deref()).execute(&pool).await.expect("remove retained fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("remove fixture");
    }

    // Devin BUG 2 (round 6): marker write fails AND provenance errors — the
    // retention path must still run (lease pool), never a plain release.
    #[tokio::test]
    async fn evidence_loss_marker_failure_still_retains_fence_on_provenance_error() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        let mut mutation = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            deployment_apply_resource_fences(&app),
        )
        .await
        .expect("claim cleanup fences");
        // Closed pool: BOTH the marker write and any state.db read fail; the
        // lease keeps its own healthy pool for the retained-fence write.
        let unavailable = PgPool::connect_lazy("postgresql://unused.invalid/test").unwrap();
        unavailable.close().await;
        state.db = unavailable;
        let outcome = crate::deployment_failure_cleanup::cleanup_after_terminal_apply_failure(
            &state,
            &app,
            deployment_id,
            &mut mutation,
            true,
            Err(sqlx::Error::PoolClosed),
        )
        .await;
        assert_eq!(
            outcome,
            crate::deployment_failure_cleanup::CleanupFenceOutcome::RetainNamespaceFence
        );
        // The durable row-mark cannot land either (state.db is the closed
        // pool) — the DB is down by construction. The provable durable
        // effect is the retained namespace fence (reclaim_after = infinity),
        // written through the lease's own healthy pool.
        let retained_infinity: bool = sqlx::query_scalar(
            "SELECT reclaim_after = 'infinity'::timestamptz FROM external_resource_mutation_leases WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("read retained fence state");
        drop(mutation);
        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE resource_key IN ('global', $1, $2, $3, $4)")
            .bind(&app.namespace).bind(&app.domain).bind(app.tee_domain.as_deref())
            .bind(app.custom_domain.as_deref()).execute(&pool).await.expect("remove retained fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("remove fixture");
        assert!(
            retained_infinity,
            "retention path must durably retain the namespace fence even when the marker write fails"
        );
    }

    #[tokio::test]
    async fn incomplete_provenance_lookup_failure_retains_retryable_namespace_fence() {
        check_provenance_lookup_failure_retention(false).await;
    }

    #[tokio::test]
    async fn generation_provenance_lookup_failure_retains_retryable_namespace_fence() {
        check_provenance_lookup_failure_retention(true).await;
    }

    async fn check_provenance_lookup_failure_retention(generation_lookup_failed: bool) {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));
        let mut mutation = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            deployment_apply_resource_fences(&app),
        )
        .await
        .expect("claim cleanup fences");
        // Only the provenance read uses this closed pool; the lease retains
        // its healthy pool, simulating a failed lookup followed by recovery.
        let unavailable = PgPool::connect_lazy("postgresql://unused.invalid/test").unwrap();
        unavailable.close().await;
        state.db = unavailable;
        let outcome = crate::deployment_failure_cleanup::cleanup_after_terminal_apply_failure(
            &state,
            &app,
            deployment_id,
            &mut mutation,
            false,
            if generation_lookup_failed {
                Err(sqlx::Error::PoolClosed)
            } else {
                Ok(None)
            },
        )
        .await;
        assert_eq!(
            outcome,
            crate::deployment_failure_cleanup::CleanupFenceOutcome::RetainNamespaceFence
        );
        let (kind, retained): (String, bool) = sqlx::query_as(
            "SELECT operation_kind, reclaim_after = 'infinity'::timestamptz FROM external_resource_mutation_leases WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        ).bind(&app.namespace).fetch_one(&pool).await.expect("load durable retry marker");
        assert_eq!(
            kind,
            crate::mutation_leases::RETAINED_DEPLOYMENT_NAMESPACE_OPERATION
        );
        assert!(retained);
        drop(mutation);
        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE resource_key IN ('global', $1, $2, $3, $4)")
            .bind(&app.namespace).bind(&app.domain).bind(app.tee_domain.as_deref())
            .bind(app.custom_domain.as_deref()).execute(&pool).await.expect("remove retained fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("remove fixture");
    }

    #[tokio::test]
    async fn incomplete_migrated_observation_publishes_terminal_exhaustion() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query("UPDATE deployments SET status = 'watching', manifest_hash = 'legacy', observing_since = clock_timestamp() - interval '25 hours', rollout_timeout_millis = 600000, namespace_fence_provenance_incomplete = TRUE, namespace_fence_generations = ARRAY[42]::bigint[] WHERE id = $1")
            .bind(deployment_id).execute(&pool).await.expect("age migrated observation");
        assert!(
            apply_job_retries_exhausted(&pool, deployment_id)
                .await
                .expect("check observation horizon")
        );
        assert!(
            publish_rollout_outcome_with_mutation(
                &pool,
                &apply,
                &DeploymentRolloutOutcome {
                    deploy_status: "watching",
                    app_status: "creating",
                    error_code: None,
                    terminal: false,
                    manifest_hash: "legacy".to_string(),
                },
                None,
            )
            .await
            .expect("publish exhausted migrated observation")
        );
        let (status, job_state, code, incomplete, generations): (String, String, Option<String>, bool, Vec<i64>) = sqlx::query_as(
            "SELECT d.status::text, j.state, j.last_error_code, d.namespace_fence_provenance_incomplete, d.namespace_fence_generations FROM deployments d JOIN deployment_apply_jobs j ON j.deployment_id = d.id WHERE d.id = $1",
        ).bind(deployment_id).fetch_one(&pool).await.expect("load exhausted observation");
        assert_eq!((status.as_str(), job_state.as_str()), ("failed", "failed"));
        assert_eq!(code.as_deref(), Some(DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE));
        assert!(incomplete, "cleanup must retain incomplete provenance");
        assert_eq!(generations, vec![42]);
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete observation fixture");
    }

    #[tokio::test]
    async fn retry_exhaustion_compensation_classifies_against_the_recorded_attempt_generation() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET contention_started_at = clock_timestamp() - '31 days'::interval
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("age contention past the horizon");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(4));

        // Before any attempt records provenance the lookup stays None: the
        // conservative fallback classification, never a fabricated value.
        assert!(
            retry_exhaustion_namespace_provenance(&pool, deployment_id)
                .await
                .expect("the provenance lookup must propagate errors, not swallow them")
                .is_none(),
            "rows that predate the provenance column must classify conservatively"
        );

        // The fixture inserts the deployment as 'pending' and LEAVES it
        // there: a fresh apply claims its lease while the row is still
        // pending (the only production transition to 'applying' happens
        // later, inside the apply itself), so the writer below records
        // its provenance under exactly the status production presents at
        // claim time — the recording must succeed from 'pending'.
        let attempt = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            deployment_apply_resource_fences(&payload.app),
        )
        .await
        .expect("claim the writer attempt's lease");
        let attempt_generation = attempt
            .resource_generation(&crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &app.namespace,
            ))
            .expect("the attempt holds the namespace fence");
        record_namespace_fence_claim(
            &pool,
            deployment_id,
            app.id,
            apply.org_id,
            attempt_generation,
        )
        .await
        .expect("append the writer attempt's provenance like the apply path");
        drop(attempt);
        // The writer's dropped rows own the fences through the reclaim
        // quarantine; compress it so the sibling below can claim like a
        // production attempt whose requeue backoff outlived the window.
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE app_id = $1
                AND operation_kind = 'deployment_apply'
                AND operation_id = $2
                AND owner_token IS NOT NULL",
        )
        .bind(app.id)
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("shrink the writer's abandoned app lane quarantine");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE operation_kind = 'deployment_apply'
                AND operation_id = $1
                AND owner_token IS NOT NULL",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("shrink the writer's abandoned fence quarantine");
        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;

        // The preflight-only sibling (Devin, #260 review round 2): a later
        // attempt claims a FRESHER fence but its transient validation
        // failure exits before any namespace write. It appends — never
        // replaces — so the writer's generation stays cleanup-relevant,
        // and a namespace still carrying the writer's older annotation
        // must not classify as foreign.
        {
            let sibling = crate::mutation_leases::claim(
                &state,
                app.id,
                "deployment_apply",
                deployment_id,
                false,
                deployment_apply_resource_fences(&payload.app),
            )
            .await
            .expect("claim the preflight-only sibling's lease");
            let sibling_generation = sibling
                .resource_generation(&crate::mutation_leases::ResourceFence::new(
                    "kubernetes_namespace",
                    &app.namespace,
                ))
                .expect("the sibling holds the namespace fence");
            assert_eq!(sibling_generation, attempt_generation + 1);
            record_namespace_fence_claim(
                &pool,
                deployment_id,
                app.id,
                apply.org_id,
                sibling_generation,
            )
            .await
            .expect("append the preflight-only sibling's provenance");
            // The sibling's dropped rows are still owned through the
            // reclaim quarantine; the shrink below pulls that horizon
            // close so the compensation runs its own-lease reclaim path
            // instead of waiting out the full window.
        }
        // The provenance set holds BOTH claimed generations: membership
        // keeps the writer's annotation authoritative for cleanup while
        // the sibling's fresher claim alone would have stranded it.
        let provenance = retry_exhaustion_namespace_provenance(&pool, deployment_id)
            .await
            .expect("the provenance lookup must propagate errors, not swallow them")
            .expect("the recorded provenance set is non-empty");
        assert_eq!(
            provenance
                .iter()
                .map(|generation| generation.get())
                .collect::<Vec<_>>(),
            vec![attempt_generation, attempt_generation + 1],
            "compensation must classify against every generation the attempts claimed, appended not replaced"
        );
        assert!(
            requeue_or_exhaust_apply_job(&state.db, &apply)
                .await
                .expect("terminalize exhausted contention")
        );

        // Shrink the abandoned quarantine and run the compensation through
        // the reclaim path: the cleanup consumes the provenance generation
        // (an unreachable cluster keeps the marker armed), and the fence
        // itself advances past the attempt's generation.
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE app_id = $1
                AND operation_kind = 'deployment_apply'
                AND operation_id = $2
                AND owner_token IS NOT NULL",
        )
        .bind(app.id)
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("shrink the own abandoned app lane quarantine");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() + interval '1 second',
                    reclaim_after = clock_timestamp() + interval '2 seconds'
              WHERE operation_kind = 'deployment_apply'
                AND operation_id = $1
                AND owner_token IS NOT NULL",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("shrink the own abandoned fence quarantine");
        compensate_after_retry_exhaustion(&state, &apply, &payload.app).await;
        let (namespace_generation, bounded): (i64, bool) = sqlx::query_as(
            "SELECT generation, reclaim_after < 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("load the compensated namespace fence");
        assert_eq!(
            namespace_generation,
            attempt_generation + 2,
            "compensation reclaimed the fence past both attempts' generations"
        );
        assert!(bounded, "the reclaimed fence keeps a finite horizon");

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_key IN ('global', $1, $2, $3, $4)",
        )
        .bind(&app.namespace)
        .bind(&app.domain)
        .bind(app.tee_domain.as_deref())
        .bind(app.custom_domain.as_deref())
        .execute(&pool)
        .await
        .expect("remove quarantined provenance fences");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete provenance fixture");
    }

    #[tokio::test]
    async fn aged_nonterminal_observation_terminalizes_exhausted_rollout() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let manifest_hash = "exhausted-observation-manifest";

        // A freshly anchored nonterminal observation (password owner wait)
        // still requeues with a delayed retry: the grace window preserves
        // the delayed-unlock semantics.
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim fresh observation")
            .expect("fresh observation exists");
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2,
                    observing_since = clock_timestamp(),
                    rollout_timeout_millis = 600000
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(&pool)
        .await
        .expect("stage fresh watching anchor");
        publish_rollout_outcome(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect("publish fresh nonterminal observation");
        let (job_state, delayed): (String, bool) = sqlx::query_as(
            "SELECT state, next_attempt_at > clock_timestamp()
               FROM deployment_apply_jobs
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load fresh observation requeue");
        assert_eq!(job_state, "pending");
        assert!(
            delayed,
            "fresh nonterminal observation must stay requeueable"
        );

        // Once the observation anchor is past its persisted rollout budget
        // plus the nonterminal grace, the same publish terminalizes the
        // requeue loop instead of scheduling another observation attempt.
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim aged observation")
            .expect("aged observation exists");
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2,
                    observing_since =
                        clock_timestamp() - '25 hours'::interval,
                    rollout_timeout_millis = 600000
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(&pool)
        .await
        .expect("stage exhausted watching anchor");
        let effective_failed = publish_rollout_outcome_with_mutation(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: manifest_hash.to_string(),
            },
            None,
        )
        .await
        .expect("publish exhausted nonterminal observation");
        assert!(
            effective_failed,
            "caller must reconcile synthesized failure"
        );
        type ExhaustedRolloutRow = (
            String,
            Option<String>,
            Option<chrono::DateTime<chrono::Utc>>,
            String,
            String,
            Option<String>,
        );
        let (deployment_status, deployment_error, completed_at, app_status, job_state, job_error):
            ExhaustedRolloutRow = sqlx::query_as(
            "SELECT deployment.status::text, deployment.error_message,
                    deployment.completed_at, app.status::text, job.state, job.last_error_code
               FROM deployments AS deployment
               JOIN apps AS app ON app.id = deployment.app_id
               JOIN deployment_apply_jobs AS job ON job.deployment_id = deployment.id
              WHERE deployment.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load terminalized observation state");
        assert_eq!(deployment_status, "failed");
        assert_eq!(
            deployment_error.as_deref(),
            Some("deployment_retry_exhausted")
        );
        assert!(
            completed_at.is_some(),
            "exhaustion must complete the rollout"
        );
        assert_eq!(app_status, "failed");
        assert_eq!(job_state, "failed");
        assert_eq!(job_error.as_deref(), Some("deployment_retry_exhausted"));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete aged observation fixture");
    }

    #[tokio::test]
    async fn owner_wait_observation_requeue_caps_backoff_at_sixty_seconds() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let manifest_hash = "capped-observation-manifest";
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2,
                    observing_since = clock_timestamp(),
                    rollout_timeout_millis = 600000
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(&pool)
        .await
        .expect("stage watching anchor");

        // A first observation attempt keeps the 30 s base delay.
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim first observation")
            .expect("first observation exists");
        publish_rollout_outcome(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect("publish first nonterminal observation");
        let fresh_delay_secs: i64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp()))::bigint
               FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load first observation delay");
        assert!(
            (29..=30).contains(&fresh_delay_secs),
            "first observation must keep the 30 s base delay, got {fresh_delay_secs}"
        );

        // The owner can unlock right after any attempt; a repeatedly
        // requeued owner wait must not drift past a minute or CAP's status
        // stays stale long after the TEE unlocked (2026-11-12: +480 s).
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim aged observation")
            .expect("aged observation exists");
        sqlx::query("UPDATE deployment_apply_jobs SET attempts = 20 WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("age observation attempts");
        publish_rollout_outcome(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect("publish aged nonterminal observation");
        let aged_delay_secs: i64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp()))::bigint
               FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load aged observation delay");
        assert!(
            (59..=60).contains(&aged_delay_secs),
            "aged observation must cap at 60 s, got {aged_delay_secs}"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete capped observation fixture");
    }

    #[tokio::test]
    async fn superseded_watching_lease_cannot_publish_after_reclaim_window() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        let manifest_hash = "superseded-watching-manifest";
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = $2
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(manifest_hash)
        .execute(&pool)
        .await
        .expect("stage watching generation");
        let mut supersede = pool.begin().await.expect("begin supersession");
        crate::deploy::lock_app_deployment_lane(&mut supersede, app.id)
            .await
            .expect("lock supersession app lane");
        crate::deploy::supersede_incomplete_deployments(&mut supersede, app.id)
            .await
            .expect("supersede watching generation");
        supersede.commit().await.expect("commit supersession");

        let error = publish_rollout_outcome(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "healthy",
                app_status: "running",
                error_code: None,
                terminal: true,
                manifest_hash: manifest_hash.to_string(),
            },
        )
        .await
        .expect_err("superseded watcher publication must be fenced");
        assert!(matches!(error, DeploymentJobError::LeaseLost));
        let (deployment_status, deployment_error, job_state, job_error): (
            String,
            Option<String>,
            String,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT deployment.status::text, deployment.error_message,
                    job.state, job.last_error_code
               FROM deployments AS deployment
               JOIN deployment_apply_jobs AS job
                 ON job.deployment_id = deployment.id
              WHERE deployment.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load superseded watching state");
        assert_eq!(deployment_status, "failed");
        assert_eq!(deployment_error.as_deref(), Some("deployment_superseded"));
        assert_eq!(job_state, "failed");
        assert_eq!(job_error.as_deref(), Some("deployment_superseded"));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete superseded watching fixture");
    }

    #[tokio::test]
    async fn stale_setup_token_cannot_publish_false_acceptance() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");

        let error = mark_setup_accepted(&pool, deployment_id, Uuid::new_v4())
            .await
            .expect_err("stale setup owner rejected");
        assert!(matches!(error, DeploymentJobError::LeaseLost));
        let (setup_state, job_state, lock_token): (String, String, Uuid) = sqlx::query_as(
            "SELECT d.spec_snapshot->>'setup_state', j.state, j.lock_token
               FROM deployments d
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load rejected setup transition");
        assert_eq!(setup_state, DEPLOYMENT_SETUP_DNS_PENDING);
        assert_eq!(job_state, "setting_up");
        assert_eq!(lock_token, setup.lock_token);

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete deployment job fixture");
    }

    #[tokio::test]
    async fn existing_app_setup_failure_is_terminal_without_cleanup_marker() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");

        mark_setup_failed(&pool, &setup)
            .await
            .expect("persist existing-app setup failure");

        let (setup_state, job_state, lock_token, locked_until, app_status): (
            String,
            String,
            Option<Uuid>,
            Option<chrono::DateTime<chrono::Utc>>,
            String,
        ) = sqlx::query_as(
            "SELECT d.spec_snapshot->>'setup_state',
                    j.state,
                    j.lock_token,
                    j.locked_until,
                    a.status::text
               FROM deployments d
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
               JOIN apps a ON a.id = d.app_id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load existing-app setup failure");

        assert_eq!(setup_state, DEPLOYMENT_SETUP_FAILED);
        assert_eq!(job_state, "failed");
        assert!(lock_token.is_none());
        assert!(locked_until.is_none());
        assert_eq!(app_status, "creating");
        assert_ne!(setup_state, DEPLOYMENT_SETUP_DNS_PENDING);
        assert_ne!(setup_state, DEPLOYMENT_SETUP_CLEANUP_PENDING);

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete deployment job fixture");
    }

    #[tokio::test]
    async fn deferred_gate_rejects_old_style_insert_and_accepts_same_tx_job() {
        let pool = database_test_pool().await;
        let (app, _deployment_id, _setup_lease, payload) = insert_job_fixture(&pool).await;

        let old_style_id = Uuid::new_v4();
        let mut old_tx = pool.begin().await.expect("begin old-style deployment");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, trigger, spec_snapshot)
             VALUES ($1, $2, $3, 'api', $4)",
        )
        .bind(old_style_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(serde_json::json!({"setup_state": DEPLOYMENT_SETUP_ACCEPTED}))
        .execute(&mut *old_tx)
        .await
        .expect("deferred trigger permits statement");
        let error = old_tx
            .commit()
            .await
            .expect_err("commit without durable job must fail");
        assert_eq!(
            error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let new_style_id = Uuid::new_v4();
        let mut new_tx = pool.begin().await.expect("begin new-style deployment");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, trigger, spec_snapshot)
             VALUES ($1, $2, $3, 'api', $4)",
        )
        .bind(new_style_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(serde_json::json!({"setup_state": DEPLOYMENT_SETUP_ACCEPTED}))
        .execute(&mut *new_tx)
        .await
        .expect("insert new-style deployment");
        insert_ready_job(&mut new_tx, new_style_id, new_style_id, &payload, false)
            .await
            .expect("insert same-transaction durable job");
        new_tx
            .commit()
            .await
            .expect("same-transaction durable job satisfies gate");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete deployment gate fixture");
    }

    #[tokio::test]
    async fn unsupported_future_payload_version_waits_for_compatible_worker() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let mut future_payload = serde_json::to_value(payload).expect("serialize future payload");
        future_payload["version"] = serde_json::json!(MAX_SUPPORTED_JOB_PAYLOAD_VERSION + 1);
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            future_payload,
            MAX_SUPPORTED_JOB_PAYLOAD_VERSION + 1,
            false,
            "setup_pending",
        )
        .await;

        let claimed = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("future payload claim query");
        assert!(claimed.is_none());
        let (setup_state, job_state, lock_token, attempts): (String, String, Option<Uuid>, i32) =
            sqlx::query_as(
                "SELECT d.spec_snapshot->>'setup_state', j.state, j.lock_token, j.attempts
                   FROM deployments d
                   JOIN deployment_apply_jobs j ON j.deployment_id = d.id
                  WHERE d.id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("load future-version job");
        assert_eq!(setup_state, DEPLOYMENT_SETUP_DNS_PENDING);
        assert_eq!(job_state, "setup_pending");
        assert!(lock_token.is_none());
        assert_eq!(attempts, 0);

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete malformed payload fixture");
    }

    /// Version 2 is inside this worker's supported range: a job stored with
    /// recorded render inputs is claimed and decodes with them, where the
    /// version after it (above) is left alone.
    #[tokio::test]
    async fn render_payload_version_is_claimed_by_this_worker() {
        use enclava_engine::manifest::shape::{InitMemoryProfile, Recipe, RenderInputs};

        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, mut payload) = insert_job_fixture(&pool).await;
        let render = RenderInputs::v1(
            Recipe::Tuned,
            InitMemoryProfile::Pbkdf2,
            &payload.snapshot.resources.memory_limit,
            "kata-qemu-snp",
        );
        payload.snapshot.render = Some(render.clone());
        payload.ingress_client_headers = false;
        payload.version = payload.expected_version();
        assert_eq!(payload.version, JOB_PAYLOAD_VERSION_WITH_RENDER);
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            serde_json::to_value(&payload).expect("serialize render payload"),
            payload.version,
            false,
            "setup_pending",
        )
        .await;

        let claimed = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("render payload claim query")
            .expect("a version 2 job is claimed");
        assert_eq!(claimed.payload_version, JOB_PAYLOAD_VERSION_WITH_RENDER);
        let decoded = claimed.decode_payload().expect("decode render payload");
        assert_eq!(decoded.snapshot.render, Some(render));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete render payload fixture");
    }

    #[test]
    fn customer_config_roll_hold_requires_a_live_tee_and_stays_bounded() {
        let running = crate::models::AppStatus::Running;
        let failed = crate::models::AppStatus::Failed;
        let creating = crate::models::AppStatus::Creating;
        assert!(!customer_config_roll_hold_applies(
            true,
            running,
            true,
            false,
            Some("tee.example.test")
        ));
        assert!(!customer_config_roll_hold_applies(
            false,
            creating,
            true,
            false,
            Some("tee.example.test")
        ));
        assert!(!customer_config_roll_hold_applies(
            false, running, true, false, None
        ));
        assert!(!customer_config_roll_hold_applies(
            false,
            running,
            true,
            false,
            Some("  ")
        ));
        assert!(customer_config_roll_hold_applies(
            false,
            running,
            false,
            false,
            Some("tee.example.test")
        ));
        // An earlier rollout still in flight means the workload is unstable:
        // its in-progress apply could replace the TEE while the CLI writes
        // config, so the hold never arms against it.
        assert!(!customer_config_roll_hold_applies(
            false,
            running,
            false,
            true,
            Some("tee.example.test")
        ));
        assert!(!customer_config_roll_hold_applies(
            false,
            failed,
            true,
            true,
            Some("tee.example.test")
        ));
        // A failed app holds a redeploy only while a prior healthy workload
        // may still be live in the TEE; a never-live failed app has nothing
        // to receive the config and must not arm the hold.
        assert!(customer_config_roll_hold_applies(
            false,
            failed,
            true,
            false,
            Some("tee.example.test")
        ));
        assert!(!customer_config_roll_hold_applies(
            false,
            failed,
            false,
            false,
            Some("tee.example.test")
        ));
        assert!(!customer_config_roll_hold_applies(
            false, failed, true, false, None
        ));
        assert_eq!(
            normalize_customer_config_roll_hold_seconds(Some(120), false),
            None
        );
        assert_eq!(
            normalize_customer_config_roll_hold_seconds(None, true),
            None
        );
        assert_eq!(
            normalize_customer_config_roll_hold_seconds(Some(0), true),
            None
        );
        assert_eq!(
            normalize_customer_config_roll_hold_seconds(Some(10), true),
            Some(MIN_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS)
        );
        assert_eq!(
            normalize_customer_config_roll_hold_seconds(Some(90), true),
            Some(90)
        );
        assert_eq!(
            normalize_customer_config_roll_hold_seconds(Some(u32::MAX), true),
            Some(MAX_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS)
        );
    }

    #[test]
    fn customer_config_roll_hold_conflicts_with_a_requested_hold_over_an_in_flight_rollout() {
        use CustomerConfigRollHoldDecision::{Conflict, Hold, Unheld};
        let running = crate::models::AppStatus::Running;
        let failed = crate::models::AppStatus::Failed;
        let creating = crate::models::AppStatus::Creating;
        let tee = Some("tee.example.test");
        // A requested hold over an in-flight rollout is rejected, never
        // silently accepted unheld: the roll it protects could otherwise
        // start while the rollout replaces the TEE receiving the config.
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, running, false, true, tee),
            Conflict
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, failed, true, true, tee),
            Conflict
        );
        // Without a rollout in flight the same requests arm the hold, with
        // the requested duration clamped as before.
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, running, false, false, tee),
            Hold(600)
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(10), false, running, false, false, tee),
            Hold(MIN_CUSTOMER_CONFIG_ROLL_HOLD_SECONDS)
        );
        // No positive hold requested means the client accepts an immediate
        // roll, so there is nothing to reject.
        for requested in [None, Some(0)] {
            assert_eq!(
                customer_config_roll_hold_decision(requested, false, running, false, true, tee),
                Unheld
            );
        }
        // First deploys and apps without a TEE domain ignore the field by
        // design, so an in-flight rollout there is not a conflict.
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), true, running, false, true, tee),
            Unheld
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, running, false, true, None),
            Unheld
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, running, false, true, Some("  ")),
            Unheld
        );
        // A status that never showed a live TEE has nothing to protect.
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, creating, false, true, tee),
            Unheld
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, failed, false, true, tee),
            Unheld
        );
        // While an apply has projected the app to `Creating`, an earlier
        // deployment still reporting healthy is the live TEE under threat:
        // reject there too, or a hosted redeploy lands unheld for the whole
        // observation window the `Creating` status lasts.
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, creating, true, true, tee),
            Conflict
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), true, creating, true, true, tee),
            Unheld
        );
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, creating, true, true, Some("  ")),
            Unheld
        );
        // Without the in-flight rollout the same case has no rejection to
        // make: the hold gate stays exactly as before.
        assert_eq!(
            customer_config_roll_hold_decision(Some(600), false, creating, true, false, tee),
            Unheld
        );
    }

    #[tokio::test]
    async fn customer_config_hold_blocks_setup_until_release_and_expiry_does_not_roll() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup, _payload) = insert_job_fixture(&pool).await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() + interval '1 hour',
                    next_attempt_at = 'infinity'::timestamptz
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("arm customer-config hold");

        let claimed = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim while held");
        assert!(claimed.is_none(), "an unreleased hold must not start setup");
        let open_hold = customer_config_open_hold(&pool, deployment_id)
            .await
            .expect("read open hold")
            .expect("an armed hold must expose its expiry");
        // The deadline state pairs the stored expiry with a live database
        // remainder inside the armed window (the fixture armed one hour).
        assert!(open_hold.until > chrono::Utc::now());
        assert!(open_hold.remaining_ms > 0);
        assert!(
            open_hold.remaining_ms <= 3_600_000,
            "remaining must not exceed the armed hour"
        );

        let release = release_customer_config_hold(&pool, app.org_id, deployment_id)
            .await
            .expect("release hold");
        assert_eq!(release, CustomerConfigHoldRelease::Released);
        let again = release_customer_config_hold(&pool, app.org_id, deployment_id)
            .await
            .expect("repeat release");
        assert_eq!(again, CustomerConfigHoldRelease::AlreadyReleased);
        let claimed = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim after release");
        assert!(claimed.is_some(), "release must allow setup to start");

        let (expired_app, expired_deployment, _setup, _payload) = insert_job_fixture(&pool).await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() - interval '1 second',
                    next_attempt_at = 'infinity'::timestamptz
              WHERE deployment_id = $1",
        )
        .bind(expired_deployment)
        .execute(&pool)
        .await
        .expect("expire customer-config hold");
        let expired = expire_customer_config_holds(&pool)
            .await
            .expect("sweep expired holds");
        assert!(expired >= 1);
        let (job_state, deploy_status, app_status, error_code): (String, String, String, String) =
            sqlx::query_as(
                "SELECT job.state, deployment.status::text, app.status::text, job.last_error_code
                   FROM deployment_apply_jobs job
                   JOIN deployments deployment ON deployment.id = job.deployment_id
                   JOIN apps app ON app.id = job.app_id
                  WHERE job.deployment_id = $1",
            )
            .bind(expired_deployment)
            .fetch_one(&pool)
            .await
            .expect("load expired hold");
        assert_eq!(job_state, "failed");
        assert_eq!(deploy_status, "failed");
        assert_eq!(app_status, "creating");
        assert_eq!(error_code, CUSTOMER_CONFIG_HOLD_EXPIRED);
        let late = release_customer_config_hold(&pool, expired_app.org_id, expired_deployment)
            .await
            .expect("late release");
        assert!(matches!(late, CustomerConfigHoldRelease::Unavailable(_)));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete released hold fixture");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(expired_app.org_id)
            .execute(&pool)
            .await
            .expect("delete expired hold fixture");
    }

    /// An old worker's initial-claim predicate, scoped to the fixture deployment.
    async fn claim_with_pre_hold_worker_query(
        pool: &PgPool,
        deployment_id: Uuid,
    ) -> Result<Option<ClaimedJob>, sqlx::Error> {
        sqlx::query_as::<_, ClaimedJob>(
            "WITH candidate AS (
                 SELECT deployment_id
                   FROM deployment_apply_jobs
                  WHERE payload_version BETWEEN $1 AND $2
                    AND state = $3
                    AND next_attempt_at <= clock_timestamp()
                    AND deployment_id = $4
                  ORDER BY created_at, deployment_id
                  FOR UPDATE SKIP LOCKED
                  LIMIT 1
             )
             UPDATE deployment_apply_jobs AS job
                SET state = $5,
                    lock_token = $6,
                    locked_until = clock_timestamp() + $7::interval,
                    attempts = attempts + 1,
                    updated_at = clock_timestamp()
               FROM candidate
              WHERE job.deployment_id = candidate.deployment_id
             RETURNING job.deployment_id, job.app_id, job.org_id,
                       job.source_deployment_id, job.payload_version,
                       job.lock_token, job.payload, job.payload_sha256,
                       job.cleanup_app_on_setup_failure, job.signed_required,
                       job.artifact_deployment_id,
                       job.artifact_descriptor_core_hash, job.log_encryption",
        )
        .bind(MIN_SUPPORTED_JOB_PAYLOAD_VERSION)
        .bind(MAX_SUPPORTED_JOB_PAYLOAD_VERSION)
        .bind("setup_pending")
        .bind(deployment_id)
        .bind("setting_up")
        .bind(Uuid::new_v4())
        .bind(LEASE_INTERVAL_SQL)
        .fetch_optional(pool)
        .await
    }

    #[tokio::test]
    async fn pre_hold_worker_claim_requires_customer_config_release() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup, _payload) =
            insert_job_fixture_with_hold(&pool, Some(3600)).await;
        let wake = sqlx::query(
            "UPDATE deployment_apply_jobs
                SET next_attempt_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect_err("an older recovery writer must not wake an unreleased hold");
        assert_eq!(
            wake.as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("23514")
        );

        assert!(
            claim_with_pre_hold_worker_query(&pool, deployment_id)
                .await
                .expect("pre-hold worker claim while held")
                .is_none(),
            "an unreleased hold must be invisible to a pre-0055 claim query"
        );

        let release = release_customer_config_hold(&pool, app.org_id, deployment_id)
            .await
            .expect("release hold");
        assert_eq!(release, CustomerConfigHoldRelease::Released);

        let modern = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("modern claim after release")
            .expect("release must make the job claimable");
        modern
            .decode_payload()
            .expect("decode a released job through the modern read contract");
        requeue_setup_job(&pool, &modern, "exercise the pre-hold claim after release")
            .await
            .expect("requeue for the pre-hold claim");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET next_attempt_at = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("make the requeued job due for a pre-0055 worker");

        let legacy = claim_with_pre_hold_worker_query(&pool, deployment_id)
            .await
            .expect("pre-hold worker claim after release")
            .expect("release must activate the job for pre-0055 workers too");
        legacy
            .decode_payload()
            .expect("decode a released job through the pre-hold read contract");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete pre-hold claim fixture");
    }

    #[tokio::test]
    async fn late_release_past_an_unswept_deadline_fails_the_hold_without_rolling() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup, _payload) =
            insert_job_fixture_with_hold(&pool, Some(3600)).await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_hold_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("arm an expired but unswept customer-config hold");
        assert!(
            claim_with_pre_hold_worker_query(&pool, deployment_id)
                .await
                .expect("pre-hold claim past the unswept deadline")
                .is_none()
        );

        let release = release_customer_config_hold(&pool, app.org_id, deployment_id)
            .await
            .expect("release past the deadline");
        assert!(matches!(release, CustomerConfigHoldRelease::Unavailable(_)));

        let (job_state, error_code, unreleased, deploy_status, setup_state, app_status): (
            String,
            Option<String>,
            bool,
            String,
            Option<String>,
            String,
        ) = sqlx::query_as(
            "SELECT job.state,
                    job.last_error_code,
                    job.customer_config_released_at IS NULL,
                    deployment.status::text,
                    deployment.spec_snapshot->>'setup_state',
                    app.status::text
               FROM deployment_apply_jobs job
               JOIN deployments deployment ON deployment.id = job.deployment_id
               JOIN apps app ON app.id = job.app_id
              WHERE job.deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load the failed hold");
        assert_eq!(job_state, "failed");
        assert_eq!(error_code.as_deref(), Some(CUSTOMER_CONFIG_HOLD_EXPIRED));
        assert!(unreleased, "an expired hold must not be released");
        assert_eq!(deploy_status, "failed");
        assert_eq!(setup_state.as_deref(), Some(DEPLOYMENT_SETUP_FAILED));
        assert_eq!(
            app_status, "creating",
            "the previous workload projection is unchanged"
        );
        assert!(
            claim_with_pre_hold_worker_query(&pool, deployment_id)
                .await
                .expect("pre-hold worker claim after expiry")
                .is_none(),
            "an expired hold must not roll, not even for a pre-0055 worker"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete unswept deadline fixture");
    }

    #[tokio::test]
    async fn release_deadline_race_fails_the_hold_terminal_not_ambiguous() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup, _payload) =
            insert_job_fixture_with_hold(&pool, Some(3600)).await;

        // Expire the locked hold and suppress only the release write, forcing
        // the zero-row boundary without relying on scheduler timing.
        let trigger_suffix = deployment_id.simple().to_string();
        let trigger_name = format!("hold_deadline_crossing_{trigger_suffix}");
        let function_name = format!("hold_deadline_crossing_fn_{trigger_suffix}");
        sqlx::query(&format!(
            "CREATE FUNCTION {function_name}() RETURNS trigger AS $fn$
             BEGIN
                 UPDATE deployment_apply_jobs
                    SET customer_config_hold_until = clock_timestamp() - interval '1 second'
                  WHERE deployment_id = OLD.deployment_id;
                 RETURN NULL;
             END $fn$ LANGUAGE plpgsql"
        ))
        .execute(&pool)
        .await
        .expect("create deadline-crossing function");
        sqlx::query(&format!(
            "CREATE TRIGGER {trigger_name}
                 BEFORE UPDATE ON deployment_apply_jobs
                 FOR EACH ROW
                 WHEN (
                     NEW.customer_config_released_at IS DISTINCT FROM OLD.customer_config_released_at
                     AND OLD.deployment_id = '{deployment_id}'
                 )
                 EXECUTE FUNCTION {function_name}()"
        ))
        .execute(&pool)
        .await
        .expect("create deadline-crossing trigger");

        let release = release_customer_config_hold(&pool, app.org_id, deployment_id)
            .await
            .expect("release that loses the deadline race");
        assert!(
            matches!(release, CustomerConfigHoldRelease::Unavailable(_)),
            "a deadline crossing under the row lock must answer terminally, not LeaseLost"
        );

        let (job_state, error_code, unreleased): (String, Option<String>, bool) = sqlx::query_as(
            "SELECT state, last_error_code, customer_config_released_at IS NULL
                   FROM deployment_apply_jobs
                  WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load the raced hold");
        assert_eq!(job_state, "failed");
        assert_eq!(error_code.as_deref(), Some(CUSTOMER_CONFIG_HOLD_EXPIRED));
        assert!(unreleased, "the raced release must not apply");

        sqlx::query(&format!(
            "DROP TRIGGER {trigger_name} ON deployment_apply_jobs"
        ))
        .execute(&pool)
        .await
        .expect("drop deadline-crossing trigger");
        sqlx::query(&format!("DROP FUNCTION {function_name}()"))
            .execute(&pool)
            .await
            .expect("drop deadline-crossing function");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete deadline race fixture");
    }

    #[tokio::test]
    async fn cross_app_and_empty_setup_payloads_are_quarantined_not_reclaimed() {
        let pool = database_test_pool().await;
        for cross_app in [false, true] {
            let (app, deployment_id, setup_handle, payload) = insert_job_fixture(&pool).await;
            let mut malformed = serde_json::to_value(payload).expect("serialize payload");
            if cross_app {
                malformed["snapshot"]["containers"][0]["app_id"] =
                    serde_json::json!(Uuid::new_v4());
            } else {
                malformed["snapshot"]["containers"] = serde_json::json!([]);
            }
            replace_job_with_raw_payload(
                &pool,
                deployment_id,
                malformed,
                JOB_PAYLOAD_VERSION,
                false,
                "setup_pending",
            )
            .await;

            let mut state = crate::test_support::lazy_state();
            state.db = pool.clone();
            let error = process_setup_job(&state, setup_handle)
                .await
                .expect_err("semantically invalid setup rejected");
            assert!(matches!(error, DeploymentJobError::InvalidPayload));
            let (setup_state, job_state, lock_token): (String, String, Option<Uuid>) =
                sqlx::query_as(
                    "SELECT d.spec_snapshot->>'setup_state', j.state, j.lock_token
                       FROM deployments d
                       JOIN deployment_apply_jobs j ON j.deployment_id = d.id
                      WHERE d.id = $1",
                )
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .expect("load semantically quarantined setup");
            assert_eq!(setup_state, DEPLOYMENT_SETUP_FAILED);
            assert_eq!(job_state, "failed");
            assert!(lock_token.is_none());

            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(app.org_id)
                .execute(&pool)
                .await
                .expect("delete semantic payload fixture");
        }
    }

    #[tokio::test]
    async fn a_failed_listener_lookup_requeues_the_apply_and_holds_no_fence() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, payload) = insert_job_fixture(&pool).await;
        // A job that passes every other preflight check.
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        replace_job_with_valid_signed_binding(&pool, deployment_id, payload, &mut state).await;
        state
            .attestation
            .as_mut()
            .expect("attestation config")
            .ingress_proxy_protocol = ProxyProtocol::Withdraw;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        sqlx::query("INSERT INTO app_proxy_listeners (app_id) VALUES ($1)")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("record the accepting listener");
        let claimed = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply exists");
        let worker_slot = Arc::new(tokio::sync::Semaphore::new(1))
            .acquire_owned()
            .await
            .expect("acquire test worker slot");
        state.kube_client = kube::Client::new(
            tower::service_fn(|request: http::Request<kube::client::Body>| async move {
                let code = if request.uri().path().contains("/statefulsets/") {
                    503
                } else {
                    404
                };
                let status = serde_json::json!({"apiVersion": "v1", "kind": "Status",
                    "status": "Failure", "reason": if code == 404 { "NotFound" } else { "x" },
                    "message": "x", "code": code});
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(code)
                        .body(kube::client::Body::from(status.to_string().into_bytes()))
                        .unwrap(),
                )
            }),
            "default",
        );
        process_apply_job(state, claimed, worker_slot).await;

        let (deploy_status, job_state): (String, String) = sqlx::query_as(
            "SELECT d.status::text, j.state
               FROM deployments d JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("read outcome");
        assert_eq!(job_state, "pending");
        assert_ne!(deploy_status, "failed");
        let held: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM app_mutation_leases
                      WHERE app_id = $1 AND owner_token IS NOT NULL)
                  + (SELECT count(*) FROM external_resource_mutation_leases
                      WHERE owner_token IS NOT NULL
                        AND (resource_scope = 'edge_config'
                             OR resource_key = $2))",
        )
        .bind(app.id)
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("read fences");
        assert_eq!(held, 0);

        // The suite shares this database: leave no signed pending job behind.
        for (table, id) in [
            ("app_proxy_listeners", app.id),
            ("organizations", app.org_id),
        ] {
            let column = if table == "organizations" {
                "id"
            } else {
                "app_id"
            };
            sqlx::query(&format!("DELETE FROM {table} WHERE {column} = $1"))
                .bind(id)
                .execute(&pool)
                .await
                .expect("remove the fixture");
        }
    }

    #[tokio::test]
    async fn semantic_apply_payload_failure_is_token_conditionally_quarantined() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let mut malformed = serde_json::to_value(payload).expect("serialize payload");
        malformed["snapshot"]["containers"] = serde_json::json!([]);
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            malformed,
            JOB_PAYLOAD_VERSION,
            false,
            "pending",
        )
        .await;
        let claimed = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim invalid apply")
            .expect("invalid apply job exists");
        let worker_slot = Arc::new(tokio::sync::Semaphore::new(1))
            .acquire_owned()
            .await
            .expect("acquire test worker slot");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        process_apply_job(state, claimed, worker_slot).await;

        let (deploy_status, app_status, job_state, lock_token): (
            String,
            String,
            String,
            Option<Uuid>,
        ) = sqlx::query_as(
            "SELECT d.status::text, a.status::text, j.state, j.lock_token
               FROM deployments d
               JOIN apps a ON a.id = d.app_id
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load quarantined apply");
        assert_eq!(deploy_status, "failed");
        assert_eq!(app_status, "failed");
        assert_eq!(job_state, "failed");
        assert!(lock_token.is_none());

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete invalid apply fixture");
    }

    #[tokio::test]
    async fn setup_handoff_is_unowned_until_request_claim_and_dispatcher_honors_delay() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let (state, token, lease, recovery_delayed): (
            String,
            Option<Uuid>,
            Option<chrono::DateTime<chrono::Utc>>,
            bool,
        ) = sqlx::query_as(
            "SELECT state, lock_token, locked_until,
                    next_attempt_at > clock_timestamp()
               FROM deployment_apply_jobs
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load committed setup handoff");
        assert_eq!(state, "setup_pending");
        assert!(token.is_none());
        assert!(lease.is_none());
        assert!(recovery_delayed);
        assert!(
            claim_job_candidate(
                &pool,
                "setup_pending",
                "setting_up",
                Some(deployment_id),
                false,
                OwnerWaitProbeFilter::Any,
            )
            .await
            .expect("dispatcher claim query")
            .is_none()
        );

        let request_claim = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("request claim query")
            .expect("request bypasses recovery delay");
        renew_job_lease(&pool, deployment_id, request_claim.lock_token, "setting_up")
            .await
            .expect("request renews setup lease");
        let lease_is_live: bool = sqlx::query_scalar(
            "SELECT locked_until > clock_timestamp()
               FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load renewed request lease");
        assert!(lease_is_live);

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete setup handoff fixture");
    }

    #[tokio::test]
    async fn dispatcher_winner_is_observed_without_duplicate_request_setup() {
        let pool = database_test_pool().await;
        let (app, deployment_id, setup_handle, _payload) = insert_job_fixture(&pool).await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET next_attempt_at = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("make recovery setup due");
        let dispatcher = claim_job_candidate(
            &pool,
            "setup_pending",
            "setting_up",
            Some(deployment_id),
            false,
            OwnerWaitProbeFilter::Any,
        )
        .await
        .expect("dispatcher claim")
        .expect("dispatcher wins setup");
        mark_setup_accepted(&pool, deployment_id, dispatcher.lock_token)
            .await
            .expect("dispatcher accepts setup");

        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        process_setup_job(&state, setup_handle)
            .await
            .expect("request observes dispatcher acceptance");
        let attempts: i32 = sqlx::query_scalar(
            "SELECT attempts FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load dispatcher attempts");
        assert_eq!(
            attempts, 0,
            "accepted setup resets attempts; request must not reclaim it"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete dispatcher-winner fixture");
    }

    #[tokio::test]
    async fn request_owned_dns_failure_preserves_typed_error_mapping() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, setup_handle, _payload) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.dns = Some(crate::dns::DnsConfig {
            cloudflare_api_token: "unused-test-token".to_string(),
            cloudflare_api_base_url: "http://127.0.0.1:1".to_string(),
            cloudflare_zone_id: Some("unused-test-zone".to_string()),
            cloudflare_zone_name: "outside.example.test".to_string(),
            target: "127.0.0.1".to_string(),
            required: true,
        });
        let error = process_setup_job(&state, setup_handle)
            .await
            .expect_err("out-of-zone DNS fails setup");
        assert!(matches!(
            error,
            DeploymentJobError::Dns(crate::dns::DnsError::OutsideManagedZone(_))
        ));

        let (owner_token, app_generation): (Uuid, i64) = sqlx::query_as(
            "SELECT owner_token, generation
               FROM app_mutation_leases
              WHERE app_id = $1
                AND operation_kind = 'deployment_setup'
                AND operation_id = $2",
        )
        .bind(app.id)
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load exact failed setup mutation owner");
        let owned_resources: Vec<(String, String, i64, bool)> = sqlx::query_as(
            "SELECT resource_scope,
                    resource_key,
                    generation,
                    reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE owner_token = $1
                AND operation_kind = 'deployment_setup'
                AND operation_id = $2
              ORDER BY resource_scope, resource_key",
        )
        .bind(owner_token)
        .bind(deployment_id)
        .fetch_all(&pool)
        .await
        .expect("load failed setup provider ownership");
        assert!(
            owned_resources
                .iter()
                .any(|(scope, _, _, poisoned)| { scope == "dns_hostname" && *poisoned }),
            "failed setup must retain an infinite DNS ambiguity fence"
        );

        // OutsideManagedZone is rejected before an HTTP request is sent, so
        // this test knows no detached provider write exists. Clear only the
        // exact operation/token/generation it just observed; never weaken the
        // production fail-closed path or any later owner.
        let mut cleanup = pool.begin().await.expect("begin exact test-owner cleanup");
        for (scope, key, generation, _) in &owned_resources {
            let cleared = sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET owner_token = NULL,
                        operation_kind = NULL,
                        operation_id = NULL,
                        locked_until = NULL,
                        reclaim_after = NULL,
                        updated_at = clock_timestamp()
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND generation = $3
                    AND owner_token = $4
                    AND operation_kind = 'deployment_setup'
                    AND operation_id = $5",
            )
            .bind(scope)
            .bind(key)
            .bind(generation)
            .bind(owner_token)
            .bind(deployment_id)
            .execute(&mut *cleanup)
            .await
            .expect("clear exact failed setup resource owner");
            assert_eq!(cleared.rows_affected(), 1);
        }
        let cleared_app = sqlx::query(
            "UPDATE app_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE app_id = $1
                AND generation = $2
                AND owner_token = $3
                AND operation_kind = 'deployment_setup'
                AND operation_id = $4
                AND NOT EXISTS (
                    SELECT 1 FROM external_resource_mutation_leases
                     WHERE owner_token = $3
                )",
        )
        .bind(app.id)
        .bind(app_generation)
        .bind(owner_token)
        .bind(deployment_id)
        .execute(&mut *cleanup)
        .await
        .expect("clear exact failed setup app owner");
        assert_eq!(cleared_app.rows_affected(), 1);
        cleanup
            .commit()
            .await
            .expect("commit exact test-owner cleanup");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete DNS failure fixture");
    }

    #[tokio::test]
    async fn signed_job_and_artifact_snapshots_cannot_be_downgraded_or_mutated() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let descriptor_hash =
            replace_job_with_fake_signed_binding(&pool, deployment_id, payload).await;

        let downgrade_error = sqlx::query(
            "UPDATE deployment_apply_jobs
                SET signed_required = false,
                    artifact_deployment_id = NULL,
                    artifact_descriptor_core_hash = NULL
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect_err("signed durable job cannot be downgraded");
        assert_eq!(
            downgrade_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let payload_error = sqlx::query(
            "UPDATE deployment_apply_jobs
                SET payload = jsonb_set(payload, '{api_url}', to_jsonb('https://changed.test'::text))
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect_err("accepted runtime payload cannot be mutated");
        assert_eq!(
            payload_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let deployment_error = sqlx::query(
            "UPDATE deployments
                SET spec_snapshot = jsonb_set(
                    spec_snapshot,
                    '{signed_descriptor_core_hash}',
                    'null'::jsonb,
                    true
                )
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect_err("canonical signed deployment binding cannot be cleared");
        assert_eq!(
            deployment_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let mut delete_then_downgrade = pool
            .begin()
            .await
            .expect("begin delete-then-downgrade attempt");
        sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *delete_then_downgrade)
            .await
            .expect("job-side invariant is deferred inside bypass attempt");
        let delete_then_downgrade_error = sqlx::query(
            "UPDATE deployments
                SET spec_snapshot = jsonb_set(
                    spec_snapshot,
                    '{signed_descriptor_core_hash}',
                    'null'::jsonb,
                    true
                )
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&mut *delete_then_downgrade)
        .await
        .expect_err("deleting the job cannot bypass deployment snapshot immutability");
        assert_eq!(
            delete_then_downgrade_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );
        delete_then_downgrade
            .rollback()
            .await
            .expect("rollback delete-then-downgrade attempt");

        let artifact_update_error = sqlx::query(
            "UPDATE workload_artifacts
                SET descriptor_signing_key_id = 'changed'
              WHERE deploy_id = $1 AND descriptor_core_hash = $2",
        )
        .bind(deployment_id)
        .bind(descriptor_hash.to_vec())
        .execute(&pool)
        .await
        .expect_err("stored signed artifact cannot be mutated");
        assert_eq!(
            artifact_update_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let artifact_delete_error = sqlx::query(
            "DELETE FROM workload_artifacts
              WHERE deploy_id = $1 AND descriptor_core_hash = $2",
        )
        .bind(deployment_id)
        .bind(descriptor_hash.to_vec())
        .execute(&pool)
        .await
        .expect_err("referenced signed artifact cannot be deleted");
        assert_eq!(
            artifact_delete_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23503")
        );

        let mut delete_then_remove_artifact = pool
            .begin()
            .await
            .expect("begin delete-then-remove-artifact attempt");
        sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *delete_then_remove_artifact)
            .await
            .expect("delete job before direct artifact removal attempt");
        let live_artifact_delete_error = sqlx::query(
            "DELETE FROM workload_artifacts
              WHERE deploy_id = $1 AND descriptor_core_hash = $2",
        )
        .bind(deployment_id)
        .bind(descriptor_hash.to_vec())
        .execute(&mut *delete_then_remove_artifact)
        .await
        .expect_err("live deployment retains artifact even after job deletion");
        assert_eq!(
            live_artifact_delete_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23503")
        );
        delete_then_remove_artifact
            .rollback()
            .await
            .expect("rollback direct artifact removal attempt");

        let job_delete_error =
            sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(deployment_id)
                .execute(&pool)
                .await
                .expect_err("nonterminal signed deployment cannot lose its durable job");
        assert_eq!(
            job_delete_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete signed immutability fixture");
    }

    /// The custom-domain re-render asks this when the live ingress config is
    /// gone.
    #[tokio::test]
    async fn the_signed_deployment_tells_whether_it_carries_the_health_claim() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        // A signed binding left in the shared database switches later tests
        // into signed-policy mode.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap588_health_claim").await;
        let (app, deployment_id, _setup_handle, mut payload) = insert_job_fixture(&pool).await;
        assert!(
            !deployment_signed_health_claim(&pool, deployment_id, &app)
                .await
                .expect("unsigned deployment")
        );
        payload.app.health_check =
            Some(sqlx::types::Json(enclava_common::app_health::HealthCheck {
                path: "/readyz".to_string(),
                interval_seconds: 30,
                timeout_seconds: 5,
            }));
        payload.version = JOB_PAYLOAD_VERSION_WITH_HEALTH_CHECK;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        replace_job_with_valid_signed_binding(&pool, deployment_id, payload, &mut state).await;
        assert!(
            deployment_signed_health_claim(&pool, deployment_id, &app)
                .await
                .expect("signed deployment")
        );
        crate::test_support::drop_isolated_database("cap588_health_claim", pool).await;
    }

    #[tokio::test]
    async fn permit_wait_revalidates_latest_keyring_before_rendering() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, payload) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.deployment_apply_permits = Arc::new(tokio::sync::Semaphore::new(1));
        let (payload, authority) =
            replace_job_with_valid_signed_binding(&pool, deployment_id, payload, &mut state).await;

        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim signed setup")
            .expect("signed setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept signed setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim signed apply")
            .expect("signed apply exists");
        let decoded = job.decode_payload().expect("decode signed durable payload");
        assert_eq!(
            decoded.artifact_descriptor_core_hash,
            payload.artifact_descriptor_core_hash
        );
        let primary_image_digest = validate_canonical_source_snapshot(&pool, &job, &decoded)
            .await
            .expect("validate signed canonical snapshot before wait");
        validate_apply_artifacts(&state, &job, &decoded, &primary_image_digest)
            .await
            .expect("signed authority passes before permit wait");

        let blocker = state
            .deployment_apply_permits
            .clone()
            .acquire_owned()
            .await
            .expect("hold only apply permit");
        let state = Arc::new(state);
        let waiter_state = Arc::clone(&state);
        let waiter = tokio::spawn(async move {
            let engine = volume_lookup_engine(404);
            acquire_apply_permit_and_revalidate(&waiter_state, &job, &decoded, &engine).await
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "apply must wait behind held permit");

        insert_test_keyring_version(
            &pool,
            app.org_id,
            &authority,
            2,
            authority.member_added_at + chrono::Duration::seconds(1),
        )
        .await;
        drop(blocker);

        let result = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("post-permit validation completes")
            .expect("post-permit validation task joins");
        assert!(
            matches!(result, Err(DeploymentJobError::Artifact)),
            "rotated keyring must reject the queued apply, got {result:?}"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete keyring revalidation fixture");
    }

    #[tokio::test]
    async fn signed_rollback_commits_selection_and_policy_generation_atomically() {
        for fail_reconciliation in [false, true] {
            let (_cleanup, pool) =
                crate::test_support::isolated_database_test_pool("cap_signed_rollback").await;
            let (app, source_id, _lease, mut payload) = insert_job_fixture(&pool).await;
            let mut state = crate::test_support::lazy_state();
            state.db = pool.clone();
            payload.api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
            payload.api_url = state.api_url.clone();
            let (accepted_payload, authority) =
                replace_job_with_valid_signed_binding(&pool, source_id, payload, &mut state).await;
            let setup = claim_job(&pool, "setup_pending", "setting_up", Some(source_id))
                .await
                .expect("claim signed target setup")
                .expect("signed target setup exists");
            mark_setup_accepted(&pool, source_id, setup.lock_token)
                .await
                .expect("accept signed target setup");
            let mut tx = pool.begin().await.expect("begin healthy target");
            sqlx::query(
                "UPDATE deployments SET status = 'healthy', completed_at = now() WHERE id = $1",
            )
            .bind(source_id)
            .execute(&mut *tx)
            .await
            .expect("mark target healthy");
            sqlx::query(
                "UPDATE deployment_apply_jobs SET state = 'completed' WHERE deployment_id = $1",
            )
            .bind(source_id)
            .execute(&mut *tx)
            .await
            .expect("complete target job");
            sqlx::query("UPDATE apps SET status = 'running' WHERE id = $1")
                .bind(app.id)
                .execute(&mut *tx)
                .await
                .expect("mark app running");
            tx.commit().await.expect("commit healthy target");
            if fail_reconciliation {
                sqlx::query("DELETE FROM kbs_signed_policy_reconciliation")
                    .execute(&pool)
                    .await
                    .expect("remove generation singleton");
            }

            let result = crate::routes::deployments::rollback(
                crate::auth::middleware::AuthContext {
                    user_id: authority.user_id,
                    org_id: app.org_id,
                    org_name: "signed-rollback-test".to_string(),
                    role: crate::models::Role::Owner,
                    api_key: None,
                    management_origin: crate::auth::middleware::ManagementOrigin::Public,
                },
                axum::extract::State(state),
                axum::extract::Path(app.name),
                axum::Json(crate::routes::deployments::RollbackRequest {
                    deployment_id: Some(source_id),
                }),
            )
            .await;
            if fail_reconciliation {
                assert_eq!(
                    result.expect_err("policy failure must abort rollback").0,
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR
                );
            } else {
                let (status, axum::Json(accepted)) = result.expect("accept signed rollback");
                assert_eq!(status, axum::http::StatusCode::CREATED);
                let binding: (Uuid, Vec<u8>) = sqlx::query_as(
                    "SELECT artifact_deployment_id, artifact_descriptor_core_hash
                       FROM deployment_apply_jobs WHERE deployment_id = $1",
                )
                .bind(accepted.deployment_id)
                .fetch_one(&pool)
                .await
                .expect("read committed rollback binding");
                assert_eq!(
                    binding,
                    (
                        source_id,
                        accepted_payload
                            .artifact_descriptor_core_hash
                            .unwrap()
                            .to_vec()
                    )
                );
            }
            let persisted: (i64, i64, i64, Option<i64>) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM deployments WHERE app_id = $1),
                        (SELECT count(*) FROM deployment_apply_jobs WHERE app_id = $1),
                        (SELECT count(*) FROM workload_artifacts WHERE app_id = $1),
                        (SELECT desired_generation FROM kbs_signed_policy_reconciliation WHERE singleton)",
            )
            .bind(app.id)
            .fetch_one(&pool)
            .await
            .expect("read rollback transaction outcome");
            assert_eq!(
                persisted,
                if fail_reconciliation {
                    (1, 1, 1, None)
                } else {
                    (2, 2, 1, Some(1))
                }
            );
            crate::test_support::drop_isolated_database("cap_signed_rollback", pool).await;
        }
    }

    #[tokio::test]
    async fn cross_app_kbs_fence_contention_requeues_without_terminal_failure() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (holder_app, _, _, _) = insert_job_fixture(&pool).await;
        let (queued_app, queued_deployment, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        state.deployment_apply_permits = Arc::new(tokio::sync::Semaphore::new(2));
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;

        let holder = crate::mutation_leases::claim(
            &state,
            holder_app.id,
            "other_app_kbs_publish",
            Uuid::new_v4(),
            false,
            vec![crate::mutation_leases::ResourceFence::kbs_policy()],
        )
        .await
        .expect("hold global KBS generation for another app");

        let setup = claim_job(
            &pool,
            "setup_pending",
            "setting_up",
            Some(queued_deployment),
        )
        .await
        .expect("claim queued setup")
        .expect("queued setup exists");
        mark_setup_accepted(&pool, queued_deployment, setup.lock_token)
            .await
            .expect("accept queued setup without provider side effect");
        let apply = claim_job(&pool, "pending", "running", Some(queued_deployment))
            .await
            .expect("claim queued apply")
            .expect("queued apply exists");
        let payload = apply.decode_payload().unwrap();
        let engine = volume_lookup_engine(404);
        let error = acquire_apply_permit_and_revalidate(&state, &apply, &payload, &engine)
            .await
            .expect_err("another app owns the shared KBS fence");
        assert!(matches!(
            error,
            DeploymentJobError::Mutation(crate::mutation_leases::MutationLeaseError::Busy)
        ));
        assert!(error.should_requeue_without_terminal_failure());
        requeue_apply_job(&pool, &apply, "contention")
            .await
            .unwrap();

        let (job_state, token, deployment_status, app_status): (
            String,
            Option<Uuid>,
            DeployStatus,
            crate::models::AppStatus,
        ) = sqlx::query_as(
            "SELECT job.state, job.lock_token, deployment.status, app.status
               FROM deployment_apply_jobs AS job
               JOIN deployments AS deployment ON deployment.id = job.deployment_id
               JOIN apps AS app ON app.id = job.app_id
              WHERE job.deployment_id = $1",
        )
        .bind(queued_deployment)
        .fetch_one(&pool)
        .await
        .expect("read requeued deployment");
        assert_eq!(job_state, "pending");
        assert!(token.is_none());
        assert_eq!(deployment_status, DeployStatus::Pending);
        assert_ne!(app_status, crate::models::AppStatus::Failed);

        holder.finish().await.expect("release global KBS fence");
        let retry = crate::mutation_leases::claim(
            &state,
            queued_app.id,
            "retried_kbs_publish",
            queued_deployment,
            false,
            vec![crate::mutation_leases::ResourceFence::kbs_policy()],
        )
        .await
        .expect("retry can claim KBS generation after release");
        retry.finish().await.expect("release retry claim");
        for org_id in [holder_app.org_id, queued_app.org_id] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .expect("clean KBS contention fixture");
        }
    }

    #[tokio::test]
    async fn watching_generation_holds_no_shared_fences_for_other_tenants() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (waiting_app, waiting_deployment, _, waiting_payload) = insert_job_fixture(&pool).await;
        let (peer_app, _peer_deployment, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));

        let setup = claim_job(
            &pool,
            "setup_pending",
            "setting_up",
            Some(waiting_deployment),
        )
        .await
        .expect("claim waiting-tenant setup")
        .expect("waiting-tenant setup exists");
        mark_setup_accepted(&pool, waiting_deployment, setup.lock_token)
            .await
            .expect("accept waiting-tenant setup");
        let apply = claim_job(&pool, "pending", "running", Some(waiting_deployment))
            .await
            .expect("claim waiting-tenant apply")
            .expect("waiting-tenant apply exists");

        // The apply fence set: one private namespace, the two global shared
        // fences, and per-hostname edge routes.
        let mut waiting_fences = vec![
            crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &waiting_app.namespace,
            ),
            crate::mutation_leases::ResourceFence::kbs_policy(),
            crate::mutation_leases::ResourceFence::edge_config(),
            crate::mutation_leases::ResourceFence::edge(&waiting_app.domain),
        ];
        if let Some(tee_domain) = waiting_app.tee_domain.as_deref() {
            waiting_fences.push(crate::mutation_leases::ResourceFence::edge(tee_domain));
        }
        let mut mutation = crate::mutation_leases::claim(
            &state,
            waiting_app.id,
            "deployment_apply",
            waiting_deployment,
            false,
            waiting_fences,
        )
        .await
        .expect("claim waiting-tenant apply fences");

        // While the apply mutation is live, a different tenant contending for
        // the global shared fences is fenced out.
        let blocked = crate::mutation_leases::claim(
            &state,
            peer_app.id,
            "deployment_apply",
            Uuid::new_v4(),
            false,
            vec![
                crate::mutation_leases::ResourceFence::kbs_policy(),
                crate::mutation_leases::ResourceFence::edge_config(),
            ],
        )
        .await
        .expect_err("live shared fences reject a second tenant");
        assert!(matches!(
            blocked,
            crate::mutation_leases::MutationLeaseError::Busy
        ));

        // An upgraded legacy watcher must reconcile old fences, not skip apply.
        sqlx::query(
            "UPDATE deployments SET status = 'watching', manifest_hash = 'legacy' WHERE id = $1",
        )
        .bind(waiting_deployment)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            claim_rollout_observation(&state, &apply, &waiting_payload)
                .await
                .unwrap()
                .is_none()
        );

        // Stage a successful provider apply, then use the production transition
        // that atomically publishes watching and releases every mutation fence.
        sqlx::query(
            "UPDATE deployments
                SET status = 'applying'::deploy_status_enum,
                    manifest_hash = $2
              WHERE id = $1",
        )
        .bind(waiting_deployment)
        .bind("waiting-tenant-manifest")
        .execute(&pool)
        .await
        .expect("stage applied manifest hash");
        sqlx::query("UPDATE deployment_apply_jobs SET attempts = 20 WHERE deployment_id = $1")
            .bind(waiting_deployment)
            .execute(&pool)
            .await
            .expect("simulate apply retries before observing");
        let mut authority_lane = pool
            .begin()
            .await
            .expect("begin waiting-tenant fence release");
        crate::deploy::lock_app_deployment_lane(&mut authority_lane, waiting_app.id)
            .await
            .expect("lock waiting-tenant lane");
        begin_rollout_observation(
            &mut authority_lane,
            &apply,
            "waiting-tenant-manifest",
            Duration::from_secs(1200),
            &mut mutation,
        )
        .await
        .expect("release shared fences atomically with observation marker");
        // Simulate losing the commit: neither the marker nor fence release may
        // become visible, so recovery still takes the mutation path.
        authority_lane.rollback().await.unwrap();
        let staged: (String, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as("SELECT status::text, observing_since FROM deployments WHERE id = $1")
                .bind(waiting_deployment)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(staged, ("applying".to_string(), None));
        assert!(
            claim_rollout_observation(&state, &apply, &waiting_payload)
                .await
                .unwrap()
                .is_none()
        );
        let mut authority_lane = pool.begin().await.unwrap();
        crate::deploy::lock_app_deployment_lane(&mut authority_lane, waiting_app.id)
            .await
            .unwrap();
        begin_rollout_observation(
            &mut authority_lane,
            &apply,
            "waiting-tenant-manifest",
            Duration::from_secs(1200),
            &mut mutation,
        )
        .await
        .unwrap();
        authority_lane
            .commit()
            .await
            .expect("commit fence release with watching marker");
        // The budget recorded by the watching transition round-trips through
        // the observation claim: resumption reuses it verbatim.
        let Some(RolloutObservation::Watching {
            rollout_timeout, ..
        }) = claim_rollout_observation(&state, &apply, &waiting_payload)
            .await
            .unwrap()
        else {
            panic!("watching generation must be resumable");
        };
        assert_eq!(rollout_timeout, Duration::from_secs(1200));

        // The peer tenant deploys while the waiting tenant keeps observing:
        // the global KBS and edge-config fences are free.
        let peer = crate::mutation_leases::claim(
            &state,
            peer_app.id,
            "deployment_apply",
            Uuid::new_v4(),
            false,
            vec![
                crate::mutation_leases::ResourceFence::kbs_policy(),
                crate::mutation_leases::ResourceFence::edge_config(),
            ],
        )
        .await
        .expect("peer tenant claims shared fences while A watches");

        // The waiting generation stays resumable: a bounded observation slice
        // returns the job to pending without any mutation fence.
        publish_rollout_outcome(
            &pool,
            &apply,
            &DeploymentRolloutOutcome {
                deploy_status: "watching",
                app_status: "creating",
                error_code: None,
                terminal: false,
                manifest_hash: "waiting-tenant-manifest".to_string(),
            },
        )
        .await
        .expect("publish bounded nonterminal observation");
        let (job_state, deployment_status): (String, String) = sqlx::query_as(
            "SELECT job.state, deployment.status::text
               FROM deployment_apply_jobs AS job
               JOIN deployments AS deployment ON deployment.id = job.deployment_id
              WHERE job.deployment_id = $1",
        )
        .bind(waiting_deployment)
        .fetch_one(&pool)
        .await
        .expect("load resumable watching state");
        assert_eq!(job_state, "pending");
        assert_eq!(deployment_status, "watching");
        let (attempts, delay): (i32, i64) = sqlx::query_as(
            "SELECT attempts, EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp()))::bigint FROM deployment_apply_jobs WHERE deployment_id = $1",
        ).bind(waiting_deployment).fetch_one(&pool).await.expect("load observation phase backoff");
        assert_eq!(attempts, 1);
        assert!(
            (29..=30).contains(&delay),
            "first observation must use base delay, got {delay}"
        );

        peer.finish().await.expect("release peer shared fences");
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE (resource_scope = 'kubernetes_namespace' AND resource_key = $1)
                 OR (resource_scope = 'edge_route' AND resource_key IN ($2, $3))
                 OR (resource_scope IN ('kbs_policy', 'edge_config')
                     AND resource_key = 'global')",
        )
        .bind(&waiting_app.namespace)
        .bind(&waiting_app.domain)
        .bind(waiting_app.tee_domain.as_deref().unwrap_or(""))
        .execute(&pool)
        .await
        .expect("clean shared fence rows");
        for org_id in [waiting_app.org_id, peer_app.org_id] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .expect("clean watching isolation fixture");
        }
    }

    fn volume_lookup_engine(status: u16) -> ApplyEngine {
        use axum::http::{Request, Response};
        use kube::client::Body;
        use tower::service_fn;

        ApplyEngine::new(
            kube::Client::new(
                service_fn(move |request: Request<Body>| async move {
                    assert_eq!(request.method(), axum::http::Method::GET);
                    let reason = if status == 404 {
                        "NotFound"
                    } else {
                        "ServiceUnavailable"
                    };
                    let response =
                        kube::core::Status::failure("volume lookup", reason).with_code(status);
                    Ok::<_, std::io::Error>(
                        Response::builder()
                            .status(status)
                            .body(Body::from(serde_json::to_vec(&response).unwrap()))
                            .unwrap(),
                    )
                }),
                "default",
            ),
            enclava_engine::apply::types::ApplyConfig::default(),
        )
    }

    /// A Kubernetes API double whose claim evidence changes between reads:
    /// the first `serve_first` probe GETs return the app's PVC/pod objects
    /// (an initialized workload), and every later probe answers
    /// `stale_status` — 404 models objects deleted between the pre-lease
    /// probe and the under-fence reinspection, 503 a transient read. An
    /// early probe of an unrecognized name also answers `stale_status`.
    fn degrading_volume_evidence_engine(
        app: &App,
        serve_first: usize,
        stale_status: u16,
    ) -> ApplyEngine {
        use axum::http::{Request, Response};
        use kube::client::Body;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::service_fn;

        let namespace = app.namespace.clone();
        let state_claim = format!("state-{}-0", app.name);
        let tls_claim = format!("tls-state-{}-0", app.name);
        let pod_name = format!("{}-0", app.name);
        let reads = Arc::new(AtomicUsize::new(0));
        ApplyEngine::new(
            kube::Client::new(
                service_fn(move |request: Request<Body>| {
                    let reads = reads.clone();
                    let namespace = namespace.clone();
                    let state_claim = state_claim.clone();
                    let tls_claim = tls_claim.clone();
                    let pod_name = pod_name.clone();
                    async move {
                        let read = reads.fetch_add(1, Ordering::SeqCst);
                        let name = request.uri().path().rsplit('/').next().unwrap_or_default();
                        let object = if name == state_claim || name == tls_claim {
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "PersistentVolumeClaim",
                                "metadata": {
                                    "name": name,
                                    "namespace": namespace,
                                    "creationTimestamp": "2026-01-01T00:00:00Z",
                                },
                            })
                        } else if name == "pods" {
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "PodList",
                                "items": [{
                                    "apiVersion": "v1",
                                    "kind": "Pod",
                                "metadata": {
                                    "name": pod_name,
                                    "namespace": namespace,
                                    "creationTimestamp": "2026-01-02T00:00:00Z",
                                },
                                "spec": {
                                    "volumes": [
                                        {"name": "state", "persistentVolumeClaim": {"claimName": state_claim}},
                                        {"name": "tls", "persistentVolumeClaim": {"claimName": tls_claim}},
                                    ],
                                    "containers": [{"name": "app"}],
                                },
                                "status": {
                                    "conditions": [{"type": "Ready", "status": "True"}],
                                },
                                }],
                            })
                        } else {
                            serde_json::Value::Null
                        };
                        let reason = if stale_status == 404 {
                            "NotFound"
                        } else {
                            "ServiceUnavailable"
                        };
                        let (status, body) = if read < serve_first && !object.is_null() {
                            (200, object)
                        } else {
                            (
                                stale_status,
                                serde_json::json!({
                                    "kind": "Status", "apiVersion": "v1",
                                    "status": "Failure", "code": stale_status,
                                    "reason": reason,
                                }),
                            )
                        };
                        Ok::<_, std::io::Error>(
                            Response::builder()
                                .status(status)
                                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                                .unwrap(),
                        )
                    }
                }),
                "default",
            ),
            enclava_engine::apply::types::ApplyConfig::default(),
        )
    }

    /// A Kubernetes API double that runs `probe` on every request and reports
    /// a permanently not-ready StatefulSet with an empty pod list.
    fn probing_rollout_engine(probe: Arc<dyn Fn() + Send + Sync>) -> ApplyEngine {
        use axum::http::{Request, Response};
        use http_body_util::BodyExt;
        use kube::client::Body;
        use tower::service_fn;

        ApplyEngine::new(
            kube::Client::new(
                service_fn(move |request: Request<Body>| {
                    let probe = probe.clone();
                    async move {
                        probe();
                        let path = request.uri().path().to_string();
                        let _ = request.into_body().collect().await;
                        let value = if path.ends_with("/pods") {
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "PodList",
                                "items": [],
                            })
                        } else {
                            serde_json::json!({
                                "apiVersion": "apps/v1",
                                "kind": "StatefulSet",
                                "metadata": {
                                    "name": "probed",
                                    "namespace": "cap-probed",
                                    "generation": 1,
                                },
                                "spec": { "replicas": 1 },
                                "status": {
                                    "observedGeneration": 1,
                                    "replicas": 1,
                                    "readyReplicas": 0,
                                    "currentReplicas": 0,
                                    "updatedReplicas": 0,
                                },
                            })
                        };
                        Ok::<_, std::io::Error>(
                            Response::builder()
                                .status(200)
                                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                                .unwrap(),
                        )
                    }
                }),
                "default",
            ),
            enclava_engine::apply::types::ApplyConfig::default(),
        )
    }

    #[tokio::test]
    async fn watching_rollout_releases_admission_slot_before_observing() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        // One slot: the watching deployment's own claim exhausts admission.
        let admission = Arc::new(tokio::sync::Semaphore::new(1));
        state.side_effect_admission = admission.clone();

        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim admission-test setup")
            .expect("admission-test setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept admission-test setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim admission-test apply")
            .expect("admission-test apply exists");

        let mut mutation = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            vec![crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &app.namespace,
            )],
        )
        .await
        .expect("claim admission-test apply fences");
        assert_eq!(
            admission.available_permits(),
            0,
            "the claimed mutation exhausts the single admission slot"
        );

        // The probe runs inside watch_rollout's Kubernetes request: the
        // admission slot must already be free once observation starts.
        let observed_free = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = {
            let observed_free = observed_free.clone();
            let admission = admission.clone();
            Arc::new(move || {
                if admission.available_permits() > 0 {
                    observed_free.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }) as Arc<dyn Fn() + Send + Sync>
        };
        let engine = probing_rollout_engine(probe);

        // Publish the durable watching marker and release every mutation
        // fence, exactly as apply_claimed_job commits before watching.
        sqlx::query(
            "UPDATE deployments
                SET status = 'applying'::deploy_status_enum,
                    manifest_hash = $2
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind("admission-manifest")
        .execute(&pool)
        .await
        .expect("stage applied manifest");
        let mut authority_lane = pool.begin().await.expect("begin marker commit");
        crate::deploy::lock_app_deployment_lane(&mut authority_lane, app.id)
            .await
            .expect("lock admission-test lane");
        let recorded_budget = engine
            .config()
            .rollout_timeout_for_storage(
                "5Gi",
                "2Gi",
                enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
            )
            .expect("fixture rollout budget");
        begin_rollout_observation(
            &mut authority_lane,
            &apply,
            "admission-manifest",
            recorded_budget,
            &mut mutation,
        )
        .await
        .expect("publish observation marker and release fences");
        authority_lane.commit().await.expect("commit marker");

        let rollout = DeploymentRollout::observe_only(
            app.clone(),
            engine,
            "admission-manifest".to_string(),
            chrono::Utc::now() - chrono::Duration::seconds(601),
            recorded_budget,
        )
        .expect("observe-only rollout builds");
        let outcome = watch_committed_rollout(rollout, mutation).await;
        assert!(
            observed_free.load(std::sync::atomic::Ordering::SeqCst),
            "a watching rollout must release its side-effect admission slot before observing"
        );
        assert_eq!(admission.available_permits(), 1);
        assert_eq!(outcome.manifest_hash, "admission-manifest");

        // The durable fences were released at commit, independently of the
        // process-local admission slot.
        let app_owned: bool = sqlx::query_scalar(
            "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE app_id = $1",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("read released app claim");
        assert!(!app_owned);

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&app.namespace)
        .execute(&pool)
        .await
        .expect("clean admission-test fence rows");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean admission-test fixture");
    }

    #[tokio::test]
    async fn resumed_observer_uses_accepted_payload_not_mutated_app_row() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, mut payload) = insert_job_fixture(&pool).await;
        // The accepted payload describes an update of a previously-running
        // password-mode app.
        payload.app.status = AppStatus::Running;
        payload.app.unlock_mode = crate::models::UnlockMode::Password;

        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim resumption-test setup")
            .expect("resumption-test setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept resumption-test setup");
        let apply = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim resumption-test apply")
            .expect("resumption-test apply exists");

        // Before the simulated crash: apply already persisted the transient
        // 'creating' status onto the app row (the password app's unlock mode
        // is unchanged) and committed the durable watching marker.
        sqlx::query(
            "UPDATE apps
                SET status = 'creating'::app_status_enum,
                    unlock_mode = 'password'::unlock_enum
              WHERE id = $1",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("stage mutated app row");
        // cap#257: the resumed deadline is the persisted column, not a
        // recompute from current sizes or the 600s baseline. A sentinel that
        // matches neither must come back unchanged. The anchor is already
        // past that sentinel, so exhaustion classification is unchanged.
        let recorded = std::time::Duration::from_millis(123_456);
        let budget_millis = i64::try_from(recorded.as_millis()).unwrap();
        let expired_anchor = chrono::Utc::now()
            - chrono::Duration::from_std(recorded).expect("supported fixture duration")
            - chrono::Duration::seconds(1);
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum,
                    manifest_hash = 'resumed-manifest',
                    observing_since = $2,
                    rollout_timeout_millis = $3
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(expired_anchor)
        .bind(budget_millis)
        .execute(&pool)
        .await
        .expect("stage durable watching marker");

        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let observation = claim_rollout_observation(&state, &apply, &payload)
            .await
            .expect("resumable observation claim");
        let Some(RolloutObservation::Watching {
            app: observed,
            manifest_hash,
            observing_since,
            rollout_timeout,
        }) = observation
        else {
            panic!("watching generation must be resumable");
        };
        // The current row says 'creating' (apply persisted it); the accepted
        // payload still classifies this generation as a redeploy of a
        // previously-running password app. The resumed budget is the recorded
        // value, not a recompute over current pod or PVC state.
        assert_eq!(observed.status, AppStatus::Running);
        assert_eq!(observed.unlock_mode, crate::models::UnlockMode::Password);
        assert_eq!(manifest_hash, "resumed-manifest");
        assert_eq!(rollout_timeout, recorded);

        // A resumed observer must NOT wait for the owner: with the rollout
        // budget already exhausted, the redeploy classifies a timeout as a
        // terminal healthy publication. (A parked owner wait would hold this
        // future for a full observation slice.)
        let engine = probing_rollout_engine(Arc::new(|| {}));
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            DeploymentRollout::observe_only(
                *observed,
                engine,
                manifest_hash,
                observing_since,
                rollout_timeout,
            )
            .expect("observe-only rollout builds")
            .watch(),
        )
        .await
        .expect("resumed observation must not park in an owner wait");
        assert_eq!(outcome.deploy_status, "healthy");
        assert_eq!(outcome.app_status, "running");
        assert!(outcome.terminal);

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean resumption-test fixture");
    }

    #[tokio::test]
    async fn stale_apply_releases_pre_provider_app_and_resource_claims() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        state.deployment_apply_permits = Arc::new(tokio::sync::Semaphore::new(1));
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim stale setup")
            .expect("stale setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept stale setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim stale apply")
            .expect("stale apply exists");
        let payload = job.decode_payload().expect("decode stale apply payload");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET lock_token = $2,
                    locked_until = clock_timestamp() + interval '90 seconds'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .expect("make apply owner stale before final lane validation");

        let engine = volume_lookup_engine(404);
        let result = acquire_apply_permit_and_revalidate(&state, &job, &payload, &engine)
            .await
            .expect("stale validation returns cleanly");
        assert!(result.is_none());
        let app_owned: bool = sqlx::query_scalar(
            "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE app_id = $1",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("read released app claim");
        assert!(!app_owned);
        let owned_resources: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE owner_token IS NOT NULL
                AND (
                    (resource_scope = 'kbs_policy' AND resource_key = 'global')
                    OR (resource_scope = 'kubernetes_namespace' AND resource_key = $1)
                )",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("read released provider claims");
        assert_eq!(owned_resources, 0);
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean stale apply fixture");
    }

    #[tokio::test]
    async fn transient_default_size_volume_lookup_requeues_without_mutation_ownership() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.deployment_apply_permits = Arc::new(tokio::sync::Semaphore::new(1));
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .unwrap()
            .unwrap();
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .unwrap();
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .unwrap()
            .unwrap();
        let mut payload = job.decode_payload().unwrap();
        payload.snapshot.resources.app_data_size = "5Gi".to_string();
        payload.snapshot.resources.tls_data_size = "2Gi".to_string();
        let engine = volume_lookup_engine(503);
        let result = acquire_apply_permit_and_revalidate(&state, &job, &payload, &engine).await;
        let Err(DeploymentJobError::PreflightVolumeEvidenceUnavailable) = result else {
            panic!("default-size transient inspection must requeue before provider mutation");
        };
        requeue_apply_job(&pool, &job, "preflight_volume_evidence_unavailable")
            .await
            .unwrap();
        let (job_state, lock_token, locked_until, delayed): (
            String,
            Option<Uuid>,
            Option<chrono::DateTime<chrono::Utc>>,
            bool,
        ) = sqlx::query_as(
            "SELECT state, lock_token, locked_until, next_attempt_at > clock_timestamp()
               FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(job_state, "pending");
        assert_eq!(lock_token, None);
        assert_eq!(locked_until, None);
        assert!(delayed);
        let deployment_status: DeployStatus =
            sqlx::query_scalar("SELECT status FROM deployments WHERE id = $1")
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(deployment_status, DeployStatus::Pending);
        let app_status: AppStatus = sqlx::query_scalar("SELECT status FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(app_status, app.status);
        let app_owned: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM app_mutation_leases
                  WHERE app_id = $1 AND owner_token IS NOT NULL
             )",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("read app claim state");
        assert!(!app_owned, "a failed preflight must not hold the app lease");
        let owned_resources: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE owner_token IS NOT NULL
                AND (
                    (resource_scope = 'kbs_policy' AND resource_key = 'global')
                    OR (resource_scope = 'kubernetes_namespace' AND resource_key = $1)
                )",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("read provider claim state");
        assert_eq!(
            owned_resources, 0,
            "a failed preflight must not hold resource fences"
        );
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean preflight fixture");
    }

    /// Deterministic claim-removal regression: the pre-lease probe sees an
    /// initialized workload (claim + later-created Ready pod), but the
    /// under-fence reinspection sees every object gone — an external
    /// Kubernetes-admin deletion is outside CAP serialization. The FINAL
    /// verdict, not the cached preflight one, must drive admission: the
    /// sub-floor request loses its waiver and entitlement refuses it, and
    /// the validation-Err path releases every fence.
    #[tokio::test]
    async fn removed_claim_under_fences_refuses_sub_floor_waiver() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        state.deployment_apply_permits = Arc::new(tokio::sync::Semaphore::new(1));
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim removal-test setup")
            .expect("removal-test setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept removal-test setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim removal-test apply")
            .expect("removal-test apply exists");
        let mut payload = job.decode_payload().expect("decode removal-test payload");
        payload.snapshot.resources.app_data_size = "24Mi".to_string();
        payload.snapshot.resources.tls_data_size = "24Mi".to_string();
        sqlx::query("UPDATE app_resources SET app_data_size = '24Mi', tls_data_size = '24Mi' WHERE app_id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("persist sub-floor resources matching the payload");

        // Three pre-lease reads serve both claims and the later-created
        // Ready pod (verdict: initialized); the under-fence reinspection
        // sees them all deleted (verdict: fresh).
        let engine = degrading_volume_evidence_engine(&app, 3, 404);
        let result = acquire_apply_permit_and_revalidate(&state, &job, &payload, &engine).await;
        let Err(DeploymentJobError::Authority) = result else {
            panic!("the final verdict must refuse the sub-floor waiver, got {result:?}");
        };
        let app_owned: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM app_mutation_leases
                  WHERE app_id = $1 AND owner_token IS NOT NULL
             )",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("read app claim state");
        assert!(
            !app_owned,
            "a refused final verdict must not hold the app lease"
        );
        let owned_resources: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE owner_token IS NOT NULL
                AND (
                    (resource_scope = 'kbs_policy' AND resource_key = 'global')
                    OR (resource_scope = 'kubernetes_namespace' AND resource_key = $1)
                )",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("read provider claim state");
        assert_eq!(
            owned_resources, 0,
            "a refused final verdict must not hold resource fences"
        );
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean removal-test fixture");
    }

    /// A transient failure of the under-fence reinspection must release the
    /// claim's fences and requeue cleanly — the validation-Err path owns the
    /// release, so accepted work survives a flaky final read without leaking
    /// ownership.
    #[tokio::test]
    async fn transient_final_volume_read_releases_fences_and_requeues() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        state.deployment_apply_permits = Arc::new(tokio::sync::Semaphore::new(1));
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim final-read-test setup")
            .expect("final-read-test setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept final-read-test setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim final-read-test apply")
            .expect("final-read-test apply exists");
        let payload = job
            .decode_payload()
            .expect("decode final-read-test payload");

        // The pre-lease read succeeds; the first under-fence probe fails
        // transiently.
        let engine = degrading_volume_evidence_engine(&app, 3, 503);
        let result = acquire_apply_permit_and_revalidate(&state, &job, &payload, &engine).await;
        let Err(error @ DeploymentJobError::PreflightVolumeEvidenceUnavailable) = result else {
            panic!("a transient final read must requeue, got {result:?}");
        };
        assert!(error.should_requeue_without_terminal_failure());
        requeue_apply_job(&pool, &job, "transient_final_read")
            .await
            .unwrap();
        let (job_state, lock_token): (String, Option<Uuid>) = sqlx::query_as(
            "SELECT state, lock_token FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("read requeued job");
        assert_eq!(job_state, "pending");
        assert_eq!(lock_token, None);
        let app_owned: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM app_mutation_leases
                  WHERE app_id = $1 AND owner_token IS NOT NULL
             )",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("read app claim state");
        assert!(
            !app_owned,
            "a transient final read must not hold the app lease"
        );
        let owned_resources: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE owner_token IS NOT NULL
                AND (
                    (resource_scope = 'kbs_policy' AND resource_key = 'global')
                    OR (resource_scope = 'kubernetes_namespace' AND resource_key = $1)
                )",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("read provider claim state");
        assert_eq!(
            owned_resources, 0,
            "a transient final read must not hold resource fences"
        );
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean final-read fixture");
    }

    #[tokio::test]
    async fn orphan_reconciler_repairs_only_exact_inactive_deployment_owner() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        let resources = vec![
            crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
            crate::mutation_leases::ResourceFence::edge_config(),
        ];
        let owner = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim interrupted deployment resources");
        owner
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("pre-arm interrupted namespace");
        let owner_token: Uuid = sqlx::query_scalar(
            "SELECT owner_token
               FROM app_mutation_leases
              WHERE app_id = $1",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("load interrupted deployment owner");
        drop(owner);

        let unrelated_token = Uuid::new_v4();
        let unrelated_operation = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO external_resource_mutation_leases(
                 resource_scope, resource_key, generation, owner_token,
                 operation_kind, operation_id, locked_until, reclaim_after
             ) VALUES (
                 'kubernetes_namespace', $1, 1, $2, 'deployment_apply', $3,
                 clock_timestamp() - interval '1 second', 'infinity'::timestamptz
             )",
        )
        .bind(format!("unrelated-{}", Uuid::new_v4().simple()))
        .bind(unrelated_token)
        .bind(unrelated_operation)
        .execute(&pool)
        .await
        .expect("insert unrelated provider poison");

        let mut stalled = pool
            .begin()
            .await
            .expect("begin stalled deployment fixture");
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&mut *stalled)
        .await
        .expect("stage interrupted watching deployment");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'pending'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&mut *stalled)
        .await
        .expect("stage retryable pending apply job");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1
                AND owner_token = $2",
        )
        .bind(app.id)
        .bind(owner_token)
        .execute(&mut *stalled)
        .await
        .expect("expire interrupted app owner");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = CASE
                        WHEN resource_scope = 'kubernetes_namespace'
                            THEN 'infinity'::timestamptz
                        ELSE clock_timestamp() - interval '1 second'
                    END
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&mut *stalled)
        .await
        .expect("expire interrupted provider owners");
        stalled
            .commit()
            .await
            .expect("commit stalled deployment fixture");

        let repaired = crate::mutation_leases::reconcile_orphaned_deployment_apply_leases(&pool)
            .await
            .expect("repair inactive deployment owner");
        assert_eq!(
            repaired, 1,
            "only the exact infinite namespace poison is bounded"
        );

        let (app_infinite, namespace_infinite, edge_infinite, unrelated_infinite): (
            bool,
            bool,
            bool,
            bool,
        ) = sqlx::query_as(
            "SELECT
                (SELECT reclaim_after = 'infinity'::timestamptz
                   FROM app_mutation_leases WHERE app_id = $1),
                (SELECT reclaim_after = 'infinity'::timestamptz
                   FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace'
                    AND resource_key = $2),
                (SELECT reclaim_after = 'infinity'::timestamptz
                   FROM external_resource_mutation_leases
                  WHERE resource_scope = 'edge_config'
                    AND resource_key = 'global'),
                (SELECT reclaim_after = 'infinity'::timestamptz
                   FROM external_resource_mutation_leases
                  WHERE owner_token = $3)",
        )
        .bind(app.id)
        .bind(&app.namespace)
        .bind(unrelated_token)
        .fetch_one(&pool)
        .await
        .expect("verify exact inactive repair");
        assert!(!app_infinite);
        assert!(!namespace_infinite);
        assert!(!edge_infinite);
        assert!(unrelated_infinite);

        let blocked = crate::mutation_leases::claim(
            &state,
            app.id,
            "delete_app",
            Uuid::new_v4(),
            true,
            resources.clone(),
        )
        .await
        .expect_err("bounded quarantine still blocks immediate delete");
        assert!(matches!(
            blocked,
            crate::mutation_leases::MutationLeaseError::Busy
        ));

        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1 AND owner_token = $2",
        )
        .bind(app.id)
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire repaired app owner");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire repaired provider owners");
        let delete = crate::mutation_leases::claim(
            &state,
            app.id,
            "delete_app",
            Uuid::new_v4(),
            true,
            resources,
        )
        .await
        .expect("delete reclaims exact inactive owner after quarantine");
        delete.finish().await.expect("finish delete generation");

        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE owner_token = $1")
            .bind(unrelated_token)
            .execute(&pool)
            .await
            .expect("remove unrelated poison fixture");
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope IN ('kubernetes_namespace', 'edge_config')
                AND resource_key IN ($1, 'global')",
        )
        .bind(&app.namespace)
        .execute(&pool)
        .await
        .expect("remove inactive provider fixtures");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean inactive repair fixture");
    }

    #[tokio::test]
    async fn retained_namespace_fence_is_exempt_from_orphan_repair_until_reconciled() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        let resources = vec![
            crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
            crate::mutation_leases::ResourceFence::edge_config(),
        ];
        // Stage exactly what fail_apply_job_with_mutation leaves behind after
        // an incomplete teardown retain: a failed apply job, a failed
        // deployment, and a mutation whose namespace fence was retained under
        // the marker operation kind.
        let mut retained = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            deployment_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim failed apply resources");
        retained
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("pre-arm namespace before retain");
        retained
            .retain_resource_scope_under_marker(
                "kubernetes_namespace",
                crate::mutation_leases::RETAINED_DEPLOYMENT_NAMESPACE_OPERATION,
            )
            .await
            .expect("retain namespace fence under marker");
        sqlx::query(
            "UPDATE deployments
                SET status = 'failed'::deploy_status_enum
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("stage failed deployment");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'failed'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("stage failed apply job");
        let owner_token: Uuid =
            sqlx::query_scalar("SELECT owner_token FROM app_mutation_leases WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load retained owner");
        // Expire both leases past every reclaim boundary: the repair loop
        // must still not bound the retained namespace fence.
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1 AND owner_token = $2",
        )
        .bind(app.id)
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire retained app owner");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = CASE
                        WHEN resource_scope = 'kubernetes_namespace'
                            THEN 'infinity'::timestamptz
                        ELSE clock_timestamp() - interval '1 second'
                    END
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire retained provider owners");

        let repaired = crate::mutation_leases::reconcile_orphaned_deployment_apply_leases(&pool)
            .await
            .expect("run orphan repair over retained fence");
        assert_eq!(
            repaired, 0,
            "an intentionally retained namespace fence must not be re-bounded by the orphan repair loop"
        );
        let (namespace_operation, namespace_infinite): (String, bool) = sqlx::query_as(
            "SELECT operation_kind, reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&app.namespace)
        .fetch_one(&pool)
        .await
        .expect("verify retained fence");
        assert_eq!(
            namespace_operation,
            crate::mutation_leases::RETAINED_DEPLOYMENT_NAMESPACE_OPERATION
        );
        assert!(
            namespace_infinite,
            "the retained fence stays infinite while the delete is unconfirmed"
        );
        // And the fence genuinely blocks a retry claiming the namespace name
        // while the namespace may still be Terminating.
        let blocked = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            Uuid::new_v4(),
            false,
            resources.clone(),
        )
        .await
        .expect_err("retained fence rejects a new deployment apply");
        assert!(matches!(
            blocked,
            crate::mutation_leases::MutationLeaseError::Busy
        ));

        // Once reconciliation observes the namespace gone, the marker rows are
        // cleared exactly like the documented operator path, and a retry may
        // claim the name again.
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1
                AND owner_token = $2
                AND reclaim_after = 'infinity'::timestamptz",
        )
        .bind(&app.namespace)
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("reconciler clears the retained fence after namespace 404");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1 AND resource_scope <> 'kubernetes_namespace'",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire remaining provider quarantine");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL
              WHERE app_id = $1 AND owner_token = $2",
        )
        .bind(app.id)
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("clear retained app owner");
        let retry = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_apply",
            Uuid::new_v4(),
            false,
            resources,
        )
        .await
        .expect("retry claims the name after reconciliation");
        retry.finish().await.expect("finish retry generation");

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope IN ('kubernetes_namespace', 'edge_config')
                AND resource_key IN ($1, 'global')",
        )
        .bind(&app.namespace)
        .execute(&pool)
        .await
        .expect("remove retained-fence fixtures");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean retained-fence fixture");
    }

    #[tokio::test]
    async fn shared_dns_fence_contention_requeues_setup_without_failure() {
        let _kbs_fence_guard = KBS_FENCE_TEST_LOCK.lock().await;
        let pool = database_test_pool().await;
        let (holder_app, _, _, _) = insert_job_fixture(&pool).await;
        let (queued_app, queued_deployment, _, _) = insert_job_fixture(&pool).await;
        let shared_hostname = queued_app.domain.clone();

        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        let holder = crate::mutation_leases::claim(
            &state,
            holder_app.id,
            "other_setup_dns",
            Uuid::new_v4(),
            false,
            vec![crate::mutation_leases::ResourceFence::dns(&shared_hostname)],
        )
        .await
        .expect("hold shared DNS generation");
        let queued = claim_job(
            &pool,
            "setup_pending",
            "setting_up",
            Some(queued_deployment),
        )
        .await
        .expect("claim contended setup")
        .expect("contended setup exists");
        process_claimed_setup_job(&state, queued)
            .await
            .expect("contention is an accepted durable retry");
        let (job_state, lock_token, deployment_status): (String, Option<Uuid>, DeployStatus) =
            sqlx::query_as(
                "SELECT job.state, job.lock_token, deployment.status
                   FROM deployment_apply_jobs AS job
                   JOIN deployments AS deployment ON deployment.id = job.deployment_id
                  WHERE job.deployment_id = $1",
            )
            .bind(queued_deployment)
            .fetch_one(&pool)
            .await
            .expect("read requeued setup");
        assert_eq!(job_state, "setup_pending");
        assert!(lock_token.is_none());
        assert_eq!(deployment_status, DeployStatus::Pending);
        holder
            .finish()
            .await
            .expect("release shared DNS generation");
        for org_id in [holder_app.org_id, queued_app.org_id] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .expect("clean DNS contention fixture");
        }
    }

    #[tokio::test]
    async fn supersession_rejects_unexpired_mutator_and_accepts_expired_owner() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim supersession setup")
            .expect("supersession setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept supersession setup");
        let _running = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim supersession apply")
            .expect("supersession apply exists");

        let mut blocked = pool.begin().await.expect("begin blocked supersession");
        crate::deploy::lock_app_deployment_lane(&mut blocked, app.id)
            .await
            .expect("lock blocked supersession lane");
        assert!(matches!(
            crate::deploy::supersede_incomplete_deployments(&mut blocked, app.id).await,
            Err(crate::deploy::SupersedeDeploymentError::Busy)
        ));
        blocked
            .rollback()
            .await
            .expect("rollback blocked supersession");

        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("expire mutating owner");
        let mut reclaim = pool.begin().await.expect("begin expired supersession");
        crate::deploy::lock_app_deployment_lane(&mut reclaim, app.id)
            .await
            .expect("lock expired supersession lane");
        assert_eq!(
            crate::deploy::supersede_incomplete_deployments(&mut reclaim, app.id)
                .await
                .expect("supersede expired owner"),
            1
        );
        reclaim.commit().await.expect("commit expired supersession");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean supersession fixture");
    }

    #[tokio::test]
    async fn malformed_cleanup_owned_payload_remains_reconcilable_by_relational_app_id() {
        let pool = database_test_pool().await;
        let (app, deployment_id, setup_handle, mut payload) = insert_job_fixture(&pool).await;
        payload.delete_app_on_setup_failure = true;
        let mut malformed = serde_json::to_value(payload).expect("serialize cleanup payload");
        malformed["snapshot"]["containers"] = serde_json::json!([]);
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            malformed,
            JOB_PAYLOAD_VERSION,
            true,
            "setup_pending",
        )
        .await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let error = process_setup_job(&state, setup_handle)
            .await
            .expect_err("malformed mandatory setup is quarantined");
        assert!(matches!(error, DeploymentJobError::InvalidPayload));
        let cleanup = claim_job(&pool, "cleanup_pending", "cleaning_up", Some(deployment_id))
            .await
            .expect("claim malformed cleanup")
            .expect("malformed cleanup remains recoverable");
        process_cleanup_job(&state, cleanup).await;
        let app_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM apps WHERE id = $1)")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("verify relational cleanup");
        assert!(!app_exists);
    }

    #[tokio::test]
    async fn database_rejects_false_cleanup_state_and_terminal_job_stranding() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let cleanup_error = sqlx::query(
            "UPDATE deployment_apply_jobs SET state = 'cleanup_pending'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect_err("false cleanup ownership cannot enter cleanup state");
        assert_eq!(
            cleanup_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let mut stranded = pool.begin().await.expect("begin stranded terminal job");
        sqlx::query(
            "UPDATE deployment_apply_jobs SET state = 'failed'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&mut *stranded)
        .await
        .expect("terminal job transition is deferred");
        let stranded_error = stranded
            .commit()
            .await
            .expect_err("nonterminal deployment cannot retain terminal job");
        assert_eq!(
            stranded_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );

        let mut atomic = pool
            .begin()
            .await
            .expect("begin atomic terminal transition");
        sqlx::query("UPDATE deployments SET status = 'failed'::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .execute(&mut *atomic)
            .await
            .expect("terminalize deployment");
        sqlx::query("UPDATE deployment_apply_jobs SET state = 'failed' WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *atomic)
            .await
            .expect("terminalize job");
        atomic
            .commit()
            .await
            .expect("atomic deployment/job terminalization passes invariant");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete terminal invariant fixture");
    }

    #[tokio::test]
    async fn database_rejects_payload_without_relational_version_match() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let mut tx = pool
            .begin()
            .await
            .expect("begin missing-version replacement");
        sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *tx)
            .await
            .expect("delete versioned job inside replacement transaction");
        let error = sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state
             )
             SELECT id, app_id, org_id, id, 1, '{}'::jsonb, $2,
                    false, false, NULL, NULL, NULL, 'setup_pending'
               FROM deployments WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(vec![0_u8; 32])
        .execute(&mut *tx)
        .await
        .expect_err("missing JSON version cannot satisfy relational version check");
        assert_eq!(
            error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23514")
        );
        tx.rollback()
            .await
            .expect("rollback missing-version replacement");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete missing-version fixture");
    }

    #[tokio::test]
    async fn artifact_binding_is_unique_and_exact_hash_mismatch_is_absent() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_lease, _payload) = insert_job_fixture(&pool).await;
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test', '{}'::jsonb, $5, '{}'::jsonb)",
        )
        .bind(vec![1_u8; 32])
        .bind(app.id)
        .bind(deployment_id)
        .bind(Vec::<u8>::new())
        .bind(Vec::<u8>::new())
        .execute(&pool)
        .await
        .expect("insert authoritative artifact row");

        let duplicate_error = sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'other', '{}'::jsonb, $5, '{}'::jsonb)",
        )
        .bind(vec![2_u8; 32])
        .bind(app.id)
        .bind(deployment_id)
        .bind(Vec::<u8>::new())
        .bind(Vec::<u8>::new())
        .execute(&pool)
        .await
        .expect_err("duplicate app/deployment artifact binding rejected");
        assert_eq!(
            duplicate_error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref(),
            Some("23505")
        );

        let mismatched = crate::signing_service::load_workload_artifacts_exact(
            &pool,
            app.id,
            deployment_id,
            [3_u8; 32],
        )
        .await
        .expect("query exact mismatched binding");
        assert!(mismatched.is_none());

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete artifact binding fixture");
    }

    #[tokio::test]
    async fn deployment_identity_must_match_durable_payload() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_lease, mut payload) = insert_job_fixture(&pool).await;
        let claimed = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        payload.app.org_id = Uuid::new_v4();
        let error = validate_canonical_source_snapshot(&pool, &claimed, &payload)
            .await
            .expect_err("mismatched payload organization rejected");
        assert!(matches!(error, DeploymentJobError::InvalidPayload));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete deployment identity fixture");
    }

    #[tokio::test]
    async fn stale_apply_token_cannot_publish_rollout_success() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let stale = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply job exists");
        let manifest_hash = "stale-success-manifest";
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching'::deploy_status_enum, manifest_hash = $1
              WHERE id = $2",
        )
        .bind(manifest_hash)
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("prepare watching deployment");
        sqlx::query(
            "UPDATE deployment_apply_jobs SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("expire stale owner");
        let current = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim apply")
            .expect("reclaimed job exists");
        let outcome = DeploymentRolloutOutcome {
            deploy_status: "healthy",
            app_status: "running",
            error_code: None,
            terminal: true,
            manifest_hash: manifest_hash.to_string(),
        };

        let error = publish_rollout_outcome(&pool, &stale, &outcome)
            .await
            .expect_err("stale success publisher rejected");
        assert!(matches!(error, DeploymentJobError::LeaseLost));
        let (deploy_status, app_status, job_state, token): (String, String, String, Uuid) =
            sqlx::query_as(
                "SELECT d.status::text, a.status::text, j.state, j.lock_token
                   FROM deployments d
                   JOIN apps a ON a.id = d.app_id
                   JOIN deployment_apply_jobs j ON j.deployment_id = d.id
                  WHERE d.id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("load state after stale success");
        assert_eq!(deploy_status, "watching");
        assert_eq!(app_status, "creating");
        assert_eq!(job_state, "running");
        assert_eq!(token, current.lock_token);

        publish_rollout_outcome(&pool, &current, &outcome)
            .await
            .expect("current owner publishes success");
        let (deploy_status, app_status, job_state): (String, String, String) = sqlx::query_as(
            "SELECT d.status::text, a.status::text, j.state
               FROM deployments d
               JOIN apps a ON a.id = d.app_id
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load published success");
        assert_eq!(
            (
                deploy_status.as_str(),
                app_status.as_str(),
                job_state.as_str()
            ),
            ("healthy", "running", "completed")
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete stale success fixture");
    }

    #[tokio::test]
    async fn stale_apply_token_cannot_publish_failure() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let stale = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply job exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("expire stale owner");
        let current = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("reclaim apply")
            .expect("reclaimed job exists");

        let error = publish_apply_failure(&pool, &stale)
            .await
            .expect_err("stale failure publisher rejected");
        assert!(matches!(error, DeploymentJobError::LeaseLost));
        let (deploy_status, app_status, job_state, token): (String, String, String, Uuid) =
            sqlx::query_as(
                "SELECT d.status::text, a.status::text, j.state, j.lock_token
                   FROM deployments d
                   JOIN apps a ON a.id = d.app_id
                   JOIN deployment_apply_jobs j ON j.deployment_id = d.id
                  WHERE d.id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("load state after stale failure");
        assert_eq!(deploy_status, "pending");
        assert_eq!(app_status, "creating");
        assert_eq!(job_state, "running");
        assert_eq!(token, current.lock_token);

        publish_apply_failure(&pool, &current)
            .await
            .expect("current owner publishes failure");
        let (deploy_status, app_status, job_state): (String, String, String) = sqlx::query_as(
            "SELECT d.status::text, a.status::text, j.state
               FROM deployments d
               JOIN apps a ON a.id = d.app_id
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load published failure");
        assert_eq!(
            (
                deploy_status.as_str(),
                app_status.as_str(),
                job_state.as_str()
            ),
            ("failed", "failed", "failed")
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete stale failure fixture");
    }

    /// self-check regression: a row STILL 'watching' when the failure is
    /// published backed a WATCHED generation (possibly a live historical
    /// workload). The publish must stamp `observing_since` so the self-veto
    /// in `no_other_generation_owns_provider_state` fires before any
    /// provider call — without it a pre-0047 watching row (NULL marker,
    /// the column shipped without a backfill) would pass the gate and its
    /// own compensating cleanup would remove the live workload's routes
    /// and clear its evidence. The retryable marker stays un-armed for
    /// such rows (they keep the full ownership veto).
    #[tokio::test]
    async fn failure_publish_stamps_observation_for_watching_rows() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, _payload) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim apply")
            .expect("apply job exists");
        // Simulate the pre-0047 population: the row reached `watching`
        // under code that never stamped observing_since.
        sqlx::query(
            "UPDATE deployments
                SET status = 'watching', observing_since = NULL
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("mark row watching without observation marker");

        publish_apply_failure(&pool, &job)
            .await
            .expect("failure publishes from watching");

        let (status, observing_since, sweep_armed): (
            String,
            Option<chrono::DateTime<chrono::Utc>>,
            bool,
        ) = sqlx::query_as(
            "SELECT status::text, observing_since, cleanup_sweep_incomplete
               FROM deployments WHERE id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load published failure row");
        assert_eq!(status, "failed");
        assert!(
            observing_since.is_some(),
            "terminal publish from watching must record the observation so the row can never compensate itself"
        );
        assert!(
            !sweep_armed,
            "a watched generation keeps its full ownership veto; the retryable marker must stay un-armed"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete watching failure fixture");
    }

    #[tokio::test]
    async fn apply_failure_publishes_the_bounded_error_code() {
        // #18: the failure classification (e.g. `kbs_policy_error` for a
        // signed-policy budget rejection) must be persisted on the
        // deployments row so the public projection allowlist can surface
        // the real reason instead of a constant `deployment_apply_failed`.
        let pool = database_test_pool().await;
        // Each publication terminalizes its job and deployment, so use a
        // fresh fixture per code.
        for failure_code in ["kbs_policy_error", "signed_policy_budget_exceeded"] {
            let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
            let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
                .await
                .expect("claim code fixture setup")
                .expect("code fixture setup exists");
            mark_setup_accepted(&pool, deployment_id, setup.lock_token)
                .await
                .expect("accept code fixture setup");
            let job = claim_job(&pool, "pending", "running", Some(deployment_id))
                .await
                .expect("claim code fixture apply")
                .expect("code fixture apply exists");

            publish_apply_failure_with_mutation(&pool, &job, failure_code, None)
                .await
                .expect("publish classified apply failure");

            let (deploy_status, error_message, job_code): (String, Option<String>, Option<String>) =
                sqlx::query_as(
                    "SELECT d.status::text, d.error_message, j.last_error_code
                   FROM deployments d
                   JOIN deployment_apply_jobs j ON j.deployment_id = d.id
                  WHERE d.id = $1",
                )
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .expect("load classified failure");
            assert_eq!(deploy_status, "failed");
            assert_eq!(error_message.as_deref(), Some(failure_code));
            assert_eq!(job_code.as_deref(), Some(failure_code));

            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(app.org_id)
                .execute(&pool)
                .await
                .expect("delete classified failure fixture");
        }
    }

    #[tokio::test]
    async fn apply_failure_publishes_render_mismatch_detail_beside_the_code() {
        // #377/#392: the pre-claim cc_init_data render skew is caught by the
        // apply job's validate_and_pin_cc_init_data_render before any pod
        // exists; its failure must publish the actionable sentence (hashes +
        // contract + remedy) in `error_message` — which the CLI prints
        // verbatim — while `last_error_code` keeps the stable machine code.
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim mismatch-detail fixture setup")
            .expect("mismatch-detail fixture setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept mismatch-detail fixture setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim mismatch-detail fixture apply")
            .expect("mismatch-detail fixture apply exists");

        let detail =
            enclava_engine::manifest::cc_init_data::cc_init_data_hash_mismatch_detail("aa", "bb");
        publish_apply_failure_with_mutation(
            &pool,
            &job,
            DeploymentJobError::ArtifactMismatch(detail).code(),
            None,
        )
        .await
        .expect("publish render-mismatch failure");

        let (deploy_status, error_message, job_code): (String, Option<String>, Option<String>) =
            sqlx::query_as(
                "SELECT d.status::text, d.error_message, j.last_error_code
               FROM deployments d
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("load render-mismatch failure row");
        assert_eq!(deploy_status, "failed");
        // The public projection redacts any non-code string, so the row keeps
        // exactly the allowlisted code; the actionable sentence rides the
        // operator log instead (fail_apply_job_with_mutation).
        assert_eq!(error_message.as_deref(), Some("signed_artifact_mismatch"));
        assert_eq!(job_code.as_deref(), Some("signed_artifact_mismatch"));
        assert_eq!(
            crate::routes::deployments::public_deployment_error_message(error_message.as_deref())
                .as_deref(),
            Some("signed_artifact_mismatch"),
            "the named code must survive the public projection"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete render-mismatch failure fixture");
    }

    #[test]
    fn signed_render_mapping_names_the_mismatch_and_keeps_other_failures_opaque() {
        // The render check's Mismatch payload is the actionable sentence and
        // must keep its name on the durable path; any other signing-service
        // failure stays the legacy opaque Artifact classification.
        let mismatch = deployment_job_error_for_signed_render(
            crate::signing_service::SigningServiceError::Mismatch(
                enclava_engine::manifest::cc_init_data::cc_init_data_hash_mismatch_detail(
                    "aa", "bb",
                ),
            ),
        );
        assert_eq!(mismatch.code(), "signed_artifact_mismatch");
        let displayed = mismatch.to_string();
        assert!(displayed.contains("signed aa"), "{displayed}");
        assert!(displayed.contains("platform rendered bb"), "{displayed}");

        let other = deployment_job_error_for_signed_render(
            crate::signing_service::SigningServiceError::Blob("decode".into()),
        );
        assert_eq!(other.code(), "artifact_invalid");
        // The render-mismatch failure is terminal like Artifact: it never
        // requeues (a re-render cannot fix a signed-hash skew).
        assert!(!mismatch.should_requeue_without_terminal_failure());
        assert!(!other.should_requeue_without_terminal_failure());
    }

    #[tokio::test]
    async fn publisher_and_acceptance_share_app_then_job_lock_order() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _, _) = insert_job_fixture(&pool).await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim lock-order setup")
            .expect("lock-order setup exists");
        mark_setup_accepted(&pool, deployment_id, setup.lock_token)
            .await
            .expect("accept lock-order setup");
        let job = claim_job(&pool, "pending", "running", Some(deployment_id))
            .await
            .expect("claim lock-order apply")
            .expect("lock-order apply exists");

        let mut acceptance = pool.begin().await.expect("begin acceptance barrier");
        crate::deploy::lock_app_deployment_lane(&mut acceptance, app.id)
            .await
            .expect("acceptance owns outer app lane");
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let publisher_barrier = barrier.clone();
        let publisher_pool = pool.clone();
        let publisher = tokio::spawn(async move {
            publisher_barrier.wait().await;
            publish_apply_failure(&publisher_pool, &job).await
        });
        barrier.wait().await;
        // Give the publisher a scheduling turn. In the former inverse order it
        // acquired the job row here and then waited on our app lane.
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query(
                "SELECT deployment_id FROM deployment_apply_jobs
                  WHERE deployment_id = $1 FOR UPDATE",
            )
            .bind(deployment_id)
            .execute(&mut *acceptance),
        )
        .await
        .expect("app-lane owner is never blocked behind inverse job lock")
        .expect("acceptance locks job row");
        acceptance
            .commit()
            .await
            .expect("release acceptance barrier");

        tokio::time::timeout(Duration::from_secs(2), publisher)
            .await
            .expect("publisher completes without deadlock")
            .expect("publisher task joins")
            .expect("publisher commits after canonical lane wait");
        let (deployment_status, app_status): (DeployStatus, crate::models::AppStatus) =
            sqlx::query_as(
                "SELECT deployment.status, app.status
                   FROM deployments AS deployment
                   JOIN apps AS app ON app.id = deployment.app_id
                  WHERE deployment.id = $1",
            )
            .bind(deployment_id)
            .fetch_one(&pool)
            .await
            .expect("read lock-order publication");
        assert_eq!(deployment_status, DeployStatus::Failed);
        assert_eq!(app_status, crate::models::AppStatus::Failed);
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean lock-order fixture");
    }

    #[tokio::test]
    async fn cleanup_is_reclaimed_after_crash_and_retried_after_transient_failure() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, mut payload) = insert_job_fixture(&pool).await;
        payload.delete_app_on_setup_failure = true;
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            serde_json::to_value(&payload).expect("serialize cleanup payload"),
            JOB_PAYLOAD_VERSION,
            true,
            "setup_pending",
        )
        .await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim cleanup-owned setup")
            .expect("cleanup-owned setup exists");

        mark_setup_failed(&pool, &setup)
            .await
            .expect("persist cleanup-pending setup failure");
        let (setup_state, initial_state): (String, String) = sqlx::query_as(
            "SELECT d.spec_snapshot->>'setup_state', j.state
               FROM deployments d
               JOIN deployment_apply_jobs j ON j.deployment_id = d.id
              WHERE d.id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load initial cleanup state");
        assert_eq!(setup_state, DEPLOYMENT_SETUP_CLEANUP_PENDING);
        assert_eq!(initial_state, "cleanup_pending");

        // Claim cleanup and simulate process exit immediately afterward.
        let first_cleanup = claim_job(&pool, "cleanup_pending", "cleaning_up", Some(deployment_id))
            .await
            .expect("claim initial cleanup")
            .expect("initial cleanup exists");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("expire crashed cleanup lease");
        let claimed = claim_job(&pool, "cleanup_pending", "cleaning_up", Some(deployment_id))
            .await
            .expect("claim crashed cleanup")
            .expect("crashed cleanup exists");
        assert_ne!(claimed.lock_token, first_cleanup.lock_token);

        let suffix = app.id.simple().to_string();
        let function_name = format!("cap_test_block_cleanup_{suffix}");
        let trigger_name = format!("cap_test_block_cleanup_trigger_{suffix}");
        sqlx::query(&format!(
            "CREATE FUNCTION {function_name}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF OLD.id = '{}'::uuid THEN
                 RAISE EXCEPTION 'forced app cleanup failure';
               END IF;
               RETURN OLD;
             END
             $$",
            app.id
        ))
        .execute(&pool)
        .await
        .expect("create cleanup failure function");
        sqlx::query(&format!(
            "CREATE TRIGGER {trigger_name}
             BEFORE DELETE ON apps
             FOR EACH ROW EXECUTE FUNCTION {function_name}()"
        ))
        .execute(&pool)
        .await
        .expect("create cleanup failure trigger");

        record_proxy_listener(&pool, app.id)
            .await
            .expect("record the accepting listener");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        process_cleanup_job(&state, claimed).await;
        assert!(
            proxy_listener_recorded(&pool, app.id).await.unwrap(),
            "a cleanup that keeps the app keeps its listener row"
        );
        let retry_state: String =
            sqlx::query_scalar("SELECT state FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .expect("load scheduled cleanup retry");
        assert_eq!(retry_state, "cleanup_pending");

        sqlx::query(&format!("DROP TRIGGER {trigger_name} ON apps"))
            .execute(&pool)
            .await
            .expect("drop cleanup failure trigger");
        sqlx::query(&format!("DROP FUNCTION {function_name}()"))
            .execute(&pool)
            .await
            .expect("drop cleanup failure function");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET next_attempt_at = clock_timestamp() - interval '1 second'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("make cleanup retry due");
        let retry = claim_job(&pool, "cleanup_pending", "cleaning_up", Some(deployment_id))
            .await
            .expect("claim cleanup retry")
            .expect("cleanup retry exists");
        process_cleanup_job(&state, retry).await;

        let app_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM apps WHERE id = $1)")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("verify app cleanup");
        let job_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM deployment_apply_jobs WHERE deployment_id = $1)",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("verify job cleanup");
        assert!(!app_exists);
        assert!(!job_exists);
        assert!(!proxy_listener_recorded(&pool, app.id).await.unwrap());
    }

    /// Run the compensating cleanup of a fresh app, in a database of its own,
    /// with the listener table made unusable by `break_table`.
    async fn delete_app_despite(
        database: &str,
        break_table: &str,
    ) -> (PgPool, Uuid, sqlx::PgConnection, impl Sized) {
        let (cleanup_database, pool) =
            crate::test_support::isolated_database_test_pool(database).await;
        let (app, deployment_id, _setup_handle, mut payload) = insert_job_fixture(&pool).await;
        payload.delete_app_on_setup_failure = true;
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            serde_json::to_value(&payload).expect("serialize cleanup payload"),
            JOB_PAYLOAD_VERSION,
            true,
            "setup_pending",
        )
        .await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim setup")
            .expect("setup exists");
        mark_setup_failed(&pool, &setup)
            .await
            .expect("persist cleanup-pending setup failure");
        let claimed = claim_job(&pool, "cleanup_pending", "cleaning_up", Some(deployment_id))
            .await
            .expect("claim cleanup")
            .expect("cleanup exists");
        record_proxy_listener(&pool, app.id)
            .await
            .expect("record the accepting listener");

        let mut other =
            <sqlx::PgConnection as sqlx::Connection>::connect_with(&pool.connect_options())
                .await
                .expect("second connection");
        sqlx::raw_sql(break_table)
            .execute(&mut other)
            .await
            .expect("break the listener table");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            process_cleanup_job(&state, claimed),
        )
        .await
        .expect("the deletion must not wait for the listener table");
        let app_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM apps WHERE id = $1)")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("verify app cleanup");
        assert!(!app_exists, "the app is deleted all the same");
        (pool, app.id, other, cleanup_database)
    }

    #[tokio::test]
    async fn app_deletion_does_not_wait_for_a_locked_listener_table() {
        const DATABASE: &str = "cap_listener_locked";
        let (pool, app_id, mut other, _cleanup) = delete_app_despite(
            DATABASE,
            "BEGIN; LOCK TABLE app_proxy_listeners IN ACCESS EXCLUSIVE MODE",
        )
        .await;
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut other)
            .await
            .expect("release the lock");
        assert!(
            proxy_listener_recorded(&pool, app_id).await.unwrap(),
            "the row stays behind"
        );
        drop(other);
        crate::test_support::drop_isolated_database(DATABASE, pool).await;
    }

    #[tokio::test]
    async fn app_deletion_succeeds_without_the_listener_table() {
        const DATABASE: &str = "cap_listener_missing";
        let (pool, _, other, _cleanup) =
            delete_app_despite(DATABASE, "DROP TABLE app_proxy_listeners").await;
        drop(other);
        crate::test_support::drop_isolated_database(DATABASE, pool).await;
    }

    #[tokio::test]
    async fn forgetting_a_listener_leaves_the_transaction_limits_alone() {
        let pool = database_test_pool().await;
        let app_id = Uuid::new_v4();
        record_proxy_listener(&pool, app_id).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql("SET LOCAL lock_timeout = '7s'; SET LOCAL statement_timeout = '9s'")
            .execute(&mut *tx)
            .await
            .unwrap();
        forget_proxy_listener(&mut tx, app_id).await.unwrap();
        let limits: (String, String) = sqlx::query_as(
            "SELECT current_setting('lock_timeout'), current_setting('statement_timeout')",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(limits, ("7s".to_string(), "9s".to_string()));
        tx.commit().await.unwrap();
        assert!(!proxy_listener_recorded(&pool, app_id).await.unwrap());
    }

    // cap#442: the existing retry consumers complete once the new
    // bounded-reclaim loop (reconcile_stranded_non_delete_dns_fences) has
    // bounded a dead worker's dns_hostname fence — no manual database action.

    #[tokio::test]
    async fn stranded_setup_fence_requeues_then_reclaims_without_manual_action() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, mut payload) = insert_job_fixture(&pool).await;
        // The app owns a custom domain, so the setup runner's real claim
        // competes for its dns_hostname fence (the arm site) — in the JOB'S
        // payload too, exactly as a create-with-custom-domain would have
        // committed it (the runner reads the payload's app snapshot).
        let hostname = format!("setup-retry-{}.example.test", Uuid::new_v4().simple());
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(&hostname)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app's custom domain");
        payload.app.custom_domain = Some(hostname.clone());
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            serde_json::to_value(&payload).expect("serialize the updated payload"),
            JOB_PAYLOAD_VERSION,
            true,
            "setup_pending",
        )
        .await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));

        // A previous setup attempt died right after the arm.
        let dead = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_setup",
            deployment_id,
            false,
            vec![crate::mutation_leases::ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim the dead attempt's fence");
        dead.arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("arm the dead attempt's fence");
        drop(dead);
        let owner_token: Uuid =
            sqlx::query_scalar("SELECT owner_token FROM app_mutation_leases WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("read the dead owner's token");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire the dead owner's app lease");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire the dead owner's fence clock");

        // The requeued job's REAL setup claim (the runner's call shape) is
        // Busy behind the poisoned fence; the runner's own consumer
        // requeues it.
        let resources = vec![
            crate::mutation_leases::ResourceFence::dns(&app.domain),
            crate::mutation_leases::ResourceFence::dns(
                app.tee_domain.as_deref().unwrap_or(&app.domain),
            ),
            crate::mutation_leases::ResourceFence::kbs_policy(),
            crate::mutation_leases::ResourceFence::dns(&hostname),
        ];
        let busy = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_setup",
            deployment_id,
            false,
            resources.clone(),
        )
        .await;
        assert!(
            matches!(busy, Err(crate::mutation_leases::MutationLeaseError::Busy)),
            "the poisoned fence keeps the retry Busy: {busy:?}"
        );
        let job = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim the requeued setup job")
            .expect("the requeued setup job exists");
        requeue_setup_job(&pool, &job, "mutation_fence_busy")
            .await
            .expect("the existing retry consumer requeues the job");
        let job_state: String =
            sqlx::query_scalar("SELECT state FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .expect("read the job state");
        assert_eq!(job_state, "setup_pending", "the job is back on the queue");

        // The new loop bounds the fence; the quarantine elapses; the SAME
        // claim the runner makes now succeeds — no manual database action.
        let repaired = crate::mutation_leases::reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("the bounded-reclaim loop runs");
        assert_eq!(repaired, 1, "the stranded setup fence is bounded");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("advance the quarantine deadline");
        let retry = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_setup",
            deployment_id,
            false,
            resources,
        )
        .await
        .expect("the requeued job's claim succeeds after the bound");
        retry.finish().await.expect("finish the retried claim");
    }

    #[tokio::test]
    async fn stranded_cleanup_fence_requeues_then_reclaims_without_manual_action() {
        let pool = database_test_pool().await;
        let (app, deployment_id, _setup_handle, mut payload) = insert_job_fixture(&pool).await;
        let hostname = format!("cleanup-retry-{}.example.test", Uuid::new_v4().simple());
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(&hostname)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app's custom domain");
        // Stage the job in cleanup_pending (the cleanup kind's real shape)
        // and claim it, so the retry consumer below runs for a claimed
        // job with a lock token — exactly the runner's Busy arm.
        payload.delete_app_on_setup_failure = true;
        replace_job_with_raw_payload(
            &pool,
            deployment_id,
            serde_json::to_value(&payload).expect("serialize cleanup payload"),
            JOB_PAYLOAD_VERSION,
            true,
            "setup_pending",
        )
        .await;
        let setup = claim_job(&pool, "setup_pending", "setting_up", Some(deployment_id))
            .await
            .expect("claim the setup job")
            .expect("the setup job exists");
        mark_setup_failed(&pool, &setup)
            .await
            .expect("persist the cleanup-pending failure");
        let claimed = claim_job(&pool, "cleanup_pending", "cleaning_up", Some(deployment_id))
            .await
            .expect("claim the cleanup job")
            .expect("the cleanup job exists");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.side_effect_admission = Arc::new(tokio::sync::Semaphore::new(2));
        // The dead attempt's earlier SETUP wrote the app's record for the
        // fenced hostname — the cleanup runner builds its fences from these
        // rows (and the payload's app), so the retried claim competes for
        // the poisoned fence exactly as production would.
        sqlx::query(
            "INSERT INTO dns_records (id, app_id, hostname, zone_id, record_id, record_type, target, is_custom)
             VALUES ($1, $2, $3, NULL, NULL, 'A', 'managed-target', false)",
        )
        .bind(Uuid::new_v4())
        .bind(app.id)
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("persist the fenced hostname's record");

        // A previous cleanup attempt died right after the arm.
        let dead = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_cleanup",
            deployment_id,
            true,
            vec![crate::mutation_leases::ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim the dead cleanup attempt's fence");
        dead.arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("arm the dead cleanup attempt's fence");
        drop(dead);
        let owner_token: Uuid =
            sqlx::query_scalar("SELECT owner_token FROM app_mutation_leases WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("read the dead owner's token");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire the dead owner's app lease");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire the dead owner's fence clock");

        // The requeued cleanup's REAL claim (the runner's call shape,
        // allow_deleting = true) is Busy behind the poisoned fence; the
        // runner's own consumer releases it for retry.
        let busy = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_cleanup",
            deployment_id,
            true,
            vec![crate::mutation_leases::ResourceFence::dns(&hostname)],
        )
        .await;
        assert!(
            matches!(busy, Err(crate::mutation_leases::MutationLeaseError::Busy)),
            "the poisoned fence keeps the cleanup retry Busy: {busy:?}"
        );
        // The cleanup retry consumer (release_cleanup_for_retry) is the
        // path the runner takes on a Busy claim — on the CLAIMED job.
        release_cleanup_for_retry(&pool, deployment_id, claimed.lock_token)
            .await
            .expect("the existing cleanup retry consumer runs");
        let job_state: String =
            sqlx::query_scalar("SELECT state FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(deployment_id)
                .fetch_one(&pool)
                .await
                .expect("read the job state");
        assert_eq!(job_state, "cleanup_pending", "the job is back on the queue");

        // The new loop bounds the fence; the quarantine elapses; the SAME
        // claim the cleanup runner makes now succeeds.
        let repaired = crate::mutation_leases::reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("the bounded-reclaim loop runs");
        assert_eq!(repaired, 1, "the stranded cleanup fence is bounded");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("advance the quarantine deadline");
        let retry = crate::mutation_leases::claim(
            &state,
            app.id,
            "deployment_cleanup",
            deployment_id,
            true,
            vec![crate::mutation_leases::ResourceFence::dns(&hostname)],
        )
        .await
        .expect("the requeued cleanup's claim succeeds after the bound");
        retry.finish().await.expect("finish the retried claim");
    }
}
