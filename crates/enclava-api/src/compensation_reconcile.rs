//! Periodic reconciliation of unresolved post-create compensations (cap#254).
//!
//! The apply path persists the POST-returned UID before returning from an
//! unresolved compensating DELETE. This loop is what a restarted process uses
//! to finish that delete. It never deletes by name, never takes or waits on
//! mutation fences (it is not an apply path: the delete is authorized by the
//! recorded UID plus a live read that shows the object is still the failed
//! create), and never writes provider-state tables (`deployments`,
//! `app_mutation_leases`, creation-ledger rows). A database error leaves the
//! row in place and escalates the loop's own retry interval; it never falls
//! through to a name-only delete.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use kube::api::{Api, DeleteParams, DynamicObject, Preconditions};
use kube::{Client, Resource};
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::state::AppState;
use enclava_engine::apply::compensation::{
    UnresolvedCompensationRecord, UnresolvedCompensationSink,
};
use enclava_engine::apply::generation::MUTATION_GENERATION_ANNOTATION;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(20);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A pass whose database failed waits this long before trying again, so a
/// broken database is not hot-looped. The row is never dropped.
const DEFAULT_DB_RETRY_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Bounds for one reconcile pass. Production uses [`Self::production`];
/// tests shrink the confirmation wait and the database-failure interval.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CompensationReconcileLimits {
    pub request_timeout: Duration,
    pub confirm_attempts: usize,
    pub confirm_interval: Duration,
    pub db_retry_interval: Duration,
}

impl CompensationReconcileLimits {
    fn production() -> Self {
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            confirm_attempts: 2,
            confirm_interval: Duration::from_secs(1),
            db_retry_interval: DEFAULT_DB_RETRY_INTERVAL,
        }
    }
}

impl Default for CompensationReconcileLimits {
    fn default() -> Self {
        Self::production()
    }
}

/// Control-plane sink installed on the apply engine. Captures the failed
/// apply's identity so the engine, which has no database, can persist the
/// POST-returned UID before it returns.
pub struct DbCompensationSink {
    pool: PgPool,
    app_id: Uuid,
    deployment_id: Uuid,
}

impl DbCompensationSink {
    pub fn new(pool: PgPool, app_id: Uuid, deployment_id: Uuid) -> Self {
        Self {
            pool,
            app_id,
            deployment_id,
        }
    }
}

impl UnresolvedCompensationSink for DbCompensationSink {
    fn persist<'a>(
        &'a self,
        record: &'a UnresolvedCompensationRecord,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            persist_unresolved_compensation(&self.pool, self.app_id, self.deployment_id, record)
                .await
                .map_err(|error| {
                    tracing::error!(
                        error = %error,
                        uid = %record.uid,
                        "compensation record write failed"
                    );
                    "persist_failed".to_string()
                })
        })
    }
}

/// Durably record a POST-returned UID. Idempotent on UID. A previously
/// resolved row is reopened only when the obligation can recur: a
/// `later_generation` or `stale_replacement` resolution stays resolved,
/// because those are facts about the UID (a second POST cannot return it),
/// and reopening it would let the reconciler delete an object a later apply
/// adopted. Does not write any other table.
pub(crate) async fn persist_unresolved_compensation(
    pool: &PgPool,
    app_id: Uuid,
    deployment_id: Uuid,
    record: &UnresolvedCompensationRecord,
) -> Result<(), sqlx::Error> {
    if record.uid.is_empty() || record.name.is_empty() {
        return Err(sqlx::Error::Protocol(
            "compensation record requires a non-empty name and UID".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO unresolved_post_create_compensations
            (app_id, deployment_id, kind, namespace, name, uid, mutation_generation,
             requested_generation, created_resource_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (uid) DO UPDATE SET
            app_id = EXCLUDED.app_id,
            deployment_id = EXCLUDED.deployment_id,
            kind = EXCLUDED.kind,
            namespace = EXCLUDED.namespace,
            name = EXCLUDED.name,
            mutation_generation = EXCLUDED.mutation_generation,
            requested_generation = EXCLUDED.requested_generation,
            created_resource_version = EXCLUDED.created_resource_version,
            resolved_at = NULL,
            resolve_reason = NULL,
            last_error = NULL,
            next_attempt_at = clock_timestamp()
         WHERE unresolved_post_create_compensations.resolved_at IS NOT NULL
           AND unresolved_post_create_compensations.resolve_reason
               IS DISTINCT FROM 'later_generation'
           AND unresolved_post_create_compensations.resolve_reason
               IS DISTINCT FROM 'stale_replacement'",
    )
    .bind(app_id)
    .bind(deployment_id)
    .bind(&record.kind)
    .bind(&record.namespace)
    .bind(&record.name)
    .bind(&record.uid)
    .bind(record.mutation_generation)
    .bind(record.requested_generation)
    .bind(&record.created_resource_version)
    .execute(pool)
    .await?;
    Ok(())
}

/// Resolve a row by UID without a claim fence. Test support: production
/// resolves only through [`mark_held_compensation_resolved`], which is
/// fenced to the claim this pass holds.
#[cfg(test)]
async fn mark_compensation_resolved(
    pool: &PgPool,
    uid: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE unresolved_post_create_compensations
            SET resolved_at = clock_timestamp(),
                resolve_reason = $2,
                last_error = NULL
          WHERE uid = $1
            AND resolved_at IS NULL",
    )
    .bind(uid)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

async fn note_compensation_retry(
    pool: &PgPool,
    id: i64,
    attempt_count: i32,
    code: &str,
) -> Result<(), sqlx::Error> {
    // Bounded backoff, never a terminal give-up: eventual clearance requires
    // the row to stay until the UID is confirmed absent, deleted, or replaced.
    // The attempt_count fence is the claim. A replica whose lease lapsed must
    // not shorten the next_attempt_at a later claim just published.
    sqlx::query(
        "UPDATE unresolved_post_create_compensations
            SET last_error = $2,
                next_attempt_at = clock_timestamp()
                    + LEAST(
                        interval '600 seconds',
                        interval '5 seconds' * power(2, LEAST(attempt_count, 7))
                    )
          WHERE id = $1
            AND attempt_count = $3
            AND resolved_at IS NULL",
    )
    .bind(id)
    .bind(code)
    .bind(attempt_count)
    .execute(pool)
    .await?;
    Ok(())
}

/// Slack past one row's Kubernetes budget for the resolve or retry write.
const CLAIM_LEASE_SLACK: Duration = Duration::from_secs(30);

/// Lease for the row about to run. A slow pass spends a timeout on the owning
/// GET, the DELETE, the 409 re-read, and the retry DELETE, then one interval
/// plus one timeout per confirmation read.
fn claim_lease(limits: CompensationReconcileLimits) -> Duration {
    let requests = 4 + limits.confirm_attempts as u32;
    limits.request_timeout * requests
        + limits.confirm_interval * (limits.confirm_attempts as u32)
        + CLAIM_LEASE_SLACK
}

fn claim_lease_secs(limits: CompensationReconcileLimits) -> i64 {
    let millis = claim_lease(limits).as_millis();
    i64::try_from(millis.div_ceil(1000)).unwrap_or(i64::MAX)
}

#[derive(Debug, sqlx::FromRow)]
struct CompensationRow {
    id: i64,
    kind: String,
    namespace: Option<String>,
    name: String,
    uid: String,
    /// The SERVED generation recorded from the POST response.
    mutation_generation: i64,
    /// The REQUESTED generation the failed apply's lease acquired (D7).
    requested_generation: i64,
    /// The POST response's resourceVersion (D7's unchanged-create proof).
    created_resource_version: Option<String>,
    attempt_count: i32,
}

/// Claim the next due row — exactly one per pass. The CTE `FOR UPDATE SKIP
/// LOCKED` shape is the one `deployment_jobs` uses: the lock is taken on the
/// candidate select, then the update publishes the lease. `attempt_count` is
/// the claim fence: every later write for this row is pinned to the
/// attempt_count it read, so a replica whose lease lapsed can neither
/// resolve nor re-schedule a row a later claim owns. This write touches only
/// this table.
async fn claim_next_due_compensation(
    pool: &PgPool,
    lease_secs: i64,
) -> Result<Option<CompensationRow>, sqlx::Error> {
    sqlx::query_as(
        "WITH candidate AS (
             SELECT id
               FROM unresolved_post_create_compensations
              WHERE resolved_at IS NULL
                AND next_attempt_at <= clock_timestamp()
              ORDER BY next_attempt_at
              LIMIT 1
                FOR UPDATE SKIP LOCKED
         )
         UPDATE unresolved_post_create_compensations AS row
            SET attempt_count = row.attempt_count + 1,
                next_attempt_at = clock_timestamp() + make_interval(secs => $1::bigint)
           FROM candidate
          WHERE row.id = candidate.id
         RETURNING row.id, row.kind, row.namespace, row.name, row.uid,
                   row.mutation_generation, row.requested_generation,
                   row.created_resource_version, row.attempt_count",
    )
    .bind(lease_secs)
    .fetch_optional(pool)
    .await
}

/// Extend the claim immediately before a pinned DELETE. A pass that no longer
/// holds an unexpired claim must not delete, and must not publish a new lease
/// over a replica that has already taken the row.
async fn renew_claim_for_delete(pool: &PgPool, row: &CompensationRow, lease_secs: i64) -> bool {
    match sqlx::query(
        "UPDATE unresolved_post_create_compensations
            SET next_attempt_at = clock_timestamp() + make_interval(secs => $3::bigint)
          WHERE id = $1
            AND attempt_count = $2
            AND resolved_at IS NULL
            AND next_attempt_at > clock_timestamp()",
    )
    .bind(row.id)
    .bind(row.attempt_count)
    .bind(lease_secs)
    .execute(pool)
    .await
    {
        Ok(result) => result.rows_affected() == 1,
        Err(error) => {
            tracing::error!(
                error = %error,
                id = row.id,
                error_code = "compensation_claim_renew_failed",
                "could not renew a compensation claim; not deleting"
            );
            false
        }
    }
}

fn compensation_api_resource(kind: &str) -> Option<kube::api::ApiResource> {
    match kind {
        "Secret"
        | "StatefulSet"
        | "ServiceAccount"
        | "ResourceQuota"
        | "Service"
        | "ConfigMap"
        | "CiliumNetworkPolicy"
        | "EnvoyProxy"
        | "Gateway"
        | "TLSRoute"
        | "Namespace" => Some(crate::deployment_failure_cleanup::sweep_api_resource(kind)),
        _ => None,
    }
}

struct OwnedVersion {
    resource_version: String,
}

enum LiveView {
    Absent,
    DifferentUid,
    /// A later apply wrote this same UID. It is no longer the failed create.
    LaterGeneration,
    /// D7(c): the live object sits at the recorded SERVED generation, the
    /// served generation exceeds the requested one (an admission rewrite
    /// raised the stamp), and the live object is not provably the unchanged
    /// failed create. Never deleted on generation alone.
    AdoptionAmbiguous,
    Owned(OwnedVersion),
    Unreadable(&'static str),
}

fn live_mutation_generation(live: &DynamicObject) -> Option<i64> {
    live.meta()
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(MUTATION_GENERATION_ANNOTATION))
        .and_then(|raw| raw.parse().ok())
        .filter(|generation| *generation > 0)
}

fn classify_live(
    live: &DynamicObject,
    expected_uid: &str,
    served_generation: i64,
    requested_generation: i64,
    created_resource_version: Option<&str>,
) -> LiveView {
    match live.meta().uid.as_deref() {
        Some(uid) if uid != expected_uid => LiveView::DifferentUid,
        Some(_) => {
            // A newer mutation-generation annotation means a later apply
            // adopted this UID after the failed create. Deleting it now would
            // destroy the live object, including tenant volumes.
            if live_mutation_generation(live)
                .is_some_and(|generation| generation > served_generation)
            {
                return LiveView::LaterGeneration;
            }
            // D7(c): the live object sits at EXACTLY the recorded served
            // generation while admission raised that stamp above the
            // requested one. A legitimate later apply always carries a
            // strictly greater lease generation (mutation_leases increments
            // the counter per acquisition), so equality here could be the
            // unchanged failed create OR a later apply whose own stamp the
            // webhook raised to this same value. Delete only on the proof of
            // the unchanged create: the live resourceVersion still equals the
            // POST response's. Anything else - a different version, or no
            // recorded version to compare - is ambiguous, and ambiguity never
            // deletes.
            if live_mutation_generation(live) == Some(served_generation)
                && served_generation > requested_generation
                && !created_resource_version.is_some_and(|recorded| {
                    live.meta().resource_version.as_deref() == Some(recorded)
                })
            {
                return LiveView::AdoptionAmbiguous;
            }
            match live
                .meta()
                .resource_version
                .clone()
                .filter(|version| !version.is_empty())
            {
                Some(resource_version) => LiveView::Owned(OwnedVersion { resource_version }),
                None => LiveView::Unreadable("unpinned_resource_version"),
            }
        }
        None => LiveView::Unreadable("live_uid_missing"),
    }
}

async fn read_live(api: &Api<DynamicObject>, row: &CompensationRow, timeout: Duration) -> LiveView {
    match tokio::time::timeout(timeout, api.get_opt(&row.name)).await {
        Ok(Ok(None)) => LiveView::Absent,
        Ok(Ok(Some(live))) => classify_live(
            &live,
            &row.uid,
            row.mutation_generation,
            row.requested_generation,
            row.created_resource_version.as_deref(),
        ),
        Ok(Err(kube::Error::Api(error))) if error.code == 404 => LiveView::Absent,
        Ok(Err(_)) => LiveView::Unreadable("get_error"),
        Err(_) => LiveView::Unreadable("get_timeout"),
    }
}

/// One reconcile pass: claim ONE due row and drive it. Returns `Err` when a
/// database write or read failed — the caller then escalates its own retry
/// interval. The first Kubernetes request happens only after a successful
/// claim.
pub(crate) async fn reconcile_unresolved_post_create_compensations(
    pool: &PgPool,
    client: &Client,
    limits: CompensationReconcileLimits,
) -> Result<(), sqlx::Error> {
    let lease_secs = claim_lease_secs(limits);
    let Some(row) = claim_next_due_compensation(pool, lease_secs).await? else {
        return Ok(());
    };
    reconcile_one(pool, client, &row, limits, lease_secs)
        .await
        .map(|_| ())
}

/// `Ok(true)` when the row was resolved. Kubernetes errors and write
/// failures leave it unresolved. Never deletes a UID other than `row.uid`,
/// and never deletes after this pass has lost the claim.
async fn reconcile_one(
    pool: &PgPool,
    client: &Client,
    row: &CompensationRow,
    limits: CompensationReconcileLimits,
    lease_secs: i64,
) -> Result<bool, sqlx::Error> {
    if row.uid.is_empty() || row.name.is_empty() {
        return leave_unresolved(pool, row, "unpinned_identity").await;
    }
    let Some(resource) = compensation_api_resource(&row.kind) else {
        tracing::error!(
            kind = %row.kind,
            uid = %row.uid,
            error_code = "compensation_unknown_kind",
            "refusing to address an unmapped kind; the row stays unresolved"
        );
        return leave_unresolved(pool, row, "unknown_kind").await;
    };
    let api: Api<DynamicObject> = if row.kind == "Namespace" {
        Api::all_with(client.clone(), &resource)
    } else {
        let Some(namespace) = row.namespace.as_deref() else {
            return leave_unresolved(pool, row, "missing_namespace").await;
        };
        Api::namespaced_with(client.clone(), namespace, &resource)
    };

    match read_live(&api, row, limits.request_timeout).await {
        LiveView::Absent => resolve_or_keep(pool, row, "absent").await,
        LiveView::DifferentUid => {
            tracing::info!(
                kind = %row.kind,
                name = %row.name,
                uid = %row.uid,
                "compensation target was replaced; refusing a name-only delete"
            );
            resolve_or_keep(pool, row, "stale_replacement").await
        }
        LiveView::LaterGeneration => {
            tracing::info!(
                kind = %row.kind,
                name = %row.name,
                uid = %row.uid,
                recorded_generation = row.mutation_generation,
                "later apply adopted this UID; refusing the compensating delete"
            );
            resolve_or_keep(pool, row, "later_generation").await
        }
        LiveView::AdoptionAmbiguous => {
            // D7(c): ONE error line, not one per read - the reason is also
            // durable in last_error, visible on every read of the row.
            tracing::error!(
                kind = %row.kind,
                name = %row.name,
                uid = %row.uid,
                served_generation = row.mutation_generation,
                requested_generation = row.requested_generation,
                error_code = "adoption_ambiguous_same_generation",
                "live object sits at the admission-raised served generation and is not provably the unchanged failed create; refusing to delete on generation alone — manual review or a strictly later generation resolves this row"
            );
            leave_adoption_ambiguous(pool, row).await
        }
        LiveView::Unreadable(code) => leave_unresolved(pool, row, code).await,
        LiveView::Owned(owned) => {
            if !renew_claim_for_delete(pool, row, lease_secs).await {
                return Ok(false);
            }
            match issue_pinned_delete(
                &api,
                &row.name,
                &row.uid,
                &owned.resource_version,
                limits.request_timeout,
            )
            .await
            {
                DeleteOutcome::Absent => resolve_or_keep(pool, row, "absent").await,
                DeleteOutcome::Accepted => confirm_pinned_delete(pool, &api, row, limits).await,
                DeleteOutcome::Conflict => {
                    reclassify_after_conflict(pool, &api, row, limits, lease_secs).await
                }
                DeleteOutcome::Rejected => leave_unresolved(pool, row, "delete_rejected").await,
                DeleteOutcome::Ambiguous(code) => leave_unresolved(pool, row, code).await,
            }
        }
    }
}

enum DeleteOutcome {
    Absent,
    Accepted,
    /// UID or resourceVersion precondition failed. Re-read; do not fall back
    /// to a UID-only or name-only delete.
    Conflict,
    /// The API server rejected the request before accepting it (4xx other
    /// than 404/409). Nothing is in flight.
    Rejected,
    Ambiguous(&'static str),
}

async fn issue_pinned_delete(
    api: &Api<DynamicObject>,
    name: &str,
    uid: &str,
    resource_version: &str,
    timeout: Duration,
) -> DeleteOutcome {
    let params = DeleteParams {
        preconditions: Some(Preconditions {
            uid: Some(uid.to_string()),
            resource_version: Some(resource_version.to_string()),
        }),
        // Never Background. A tenant in an adopted namespace can attach this
        // UID as a PVC ownerReference; GC would then delete their volume.
        // Namespace content teardown is the namespace finalizer's job, not
        // ownerReference GC.
        ..DeleteParams::orphan()
    };
    match tokio::time::timeout(timeout, api.delete(name, &params)).await {
        Ok(Ok(_)) => DeleteOutcome::Accepted,
        Ok(Err(kube::Error::Api(error))) if error.code == 404 => DeleteOutcome::Absent,
        Ok(Err(kube::Error::Api(error))) if error.code == 409 => DeleteOutcome::Conflict,
        Ok(Err(kube::Error::Api(error))) if (400..500).contains(&error.code) => {
            DeleteOutcome::Rejected
        }
        Ok(Err(_)) => DeleteOutcome::Ambiguous("delete_error"),
        Err(_) => DeleteOutcome::Ambiguous("delete_timeout"),
    }
}

/// A 409 means the owning GET's resourceVersion is stale. Re-read and apply
/// the same generation check. One pinned retry is allowed only when the fresh
/// object is still the failed create. A bare UID delete is never issued.
async fn reclassify_after_conflict(
    pool: &PgPool,
    api: &Api<DynamicObject>,
    row: &CompensationRow,
    limits: CompensationReconcileLimits,
    lease_secs: i64,
) -> Result<bool, sqlx::Error> {
    match read_live(api, row, limits.request_timeout).await {
        LiveView::Absent => resolve_or_keep(pool, row, "absent").await,
        LiveView::DifferentUid => resolve_or_keep(pool, row, "stale_replacement").await,
        LiveView::LaterGeneration => resolve_or_keep(pool, row, "later_generation").await,
        LiveView::AdoptionAmbiguous => leave_adoption_ambiguous(pool, row).await,
        LiveView::Unreadable(code) => leave_unresolved(pool, row, code).await,
        LiveView::Owned(owned) => {
            if !renew_claim_for_delete(pool, row, lease_secs).await {
                return Ok(false);
            }
            match issue_pinned_delete(
                api,
                &row.name,
                &row.uid,
                &owned.resource_version,
                limits.request_timeout,
            )
            .await
            {
                DeleteOutcome::Absent => resolve_or_keep(pool, row, "absent").await,
                DeleteOutcome::Accepted => confirm_pinned_delete(pool, api, row, limits).await,
                DeleteOutcome::Conflict => {
                    leave_unresolved(pool, row, "precondition_rejected").await
                }
                DeleteOutcome::Rejected => leave_unresolved(pool, row, "delete_rejected").await,
                DeleteOutcome::Ambiguous(code) => leave_unresolved(pool, row, code).await,
            }
        }
    }
}

async fn confirm_pinned_delete(
    pool: &PgPool,
    api: &Api<DynamicObject>,
    row: &CompensationRow,
    limits: CompensationReconcileLimits,
) -> Result<bool, sqlx::Error> {
    for _ in 0..limits.confirm_attempts {
        if !limits.confirm_interval.is_zero() {
            tokio::time::sleep(limits.confirm_interval).await;
        }
        match read_live(api, row, limits.request_timeout).await {
            LiveView::Absent => return resolve_or_keep(pool, row, "deleted").await,
            LiveView::DifferentUid => return resolve_or_keep(pool, row, "stale_replacement").await,
            LiveView::LaterGeneration => {
                return resolve_or_keep(pool, row, "later_generation").await;
            }
            // The accepted delete did not take and the surviving object is
            // not provably the failed create: stop issuing deletes from this
            // pass and leave the named reason (D7(c), fail-closed).
            LiveView::AdoptionAmbiguous => {
                return leave_adoption_ambiguous(pool, row).await;
            }
            LiveView::Owned(_) => continue,
            LiveView::Unreadable(code) => return leave_unresolved(pool, row, code).await,
        }
    }
    // Still the same UID (finalizer, or the delete was accepted but not
    // observed). Leave the row. The next pass retries the pinned delete.
    leave_unresolved(pool, row, "finalizer").await
}

async fn resolve_or_keep(
    pool: &PgPool,
    row: &CompensationRow,
    reason: &str,
) -> Result<bool, sqlx::Error> {
    match mark_held_compensation_resolved(pool, row.id, row.attempt_count, reason).await {
        Ok(true) => Ok(true),
        Ok(false) => Ok(false),
        Err(error) => {
            tracing::error!(
                error = %error,
                uid = %row.uid,
                error_code = "compensation_resolve_unpersisted",
                "could not record compensation resolution; leaving the row"
            );
            Err(error)
        }
    }
}

/// Resolve only the claim this pass holds. A newer claim owns the outcome.
async fn mark_held_compensation_resolved(
    pool: &PgPool,
    id: i64,
    attempt_count: i32,
    reason: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE unresolved_post_create_compensations
            SET resolved_at = clock_timestamp(),
                resolve_reason = $3,
                last_error = NULL
          WHERE id = $1
            AND attempt_count = $2
            AND resolved_at IS NULL",
    )
    .bind(id)
    .bind(attempt_count)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn leave_unresolved(
    pool: &PgPool,
    row: &CompensationRow,
    code: &str,
) -> Result<bool, sqlx::Error> {
    note_compensation_retry(pool, row.id, row.attempt_count, code).await?;
    Ok(false)
}

/// D7(c): record the ambiguity and bound the retry pressure at the ONE HOUR
/// no-new-information interval the design already uses for database-failure
/// passes - not the 5 s backoff ladder (nothing can change the answer between
/// ticks, so read pressure would be waste), and not a terminal state (the
/// ambiguity clears itself the moment a strictly later generation lands on
/// the object, or the object is removed; the normal paths then resolve the
/// row). Fail closed: no delete is ever issued from this state.
async fn leave_adoption_ambiguous(
    pool: &PgPool,
    row: &CompensationRow,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE unresolved_post_create_compensations
            SET last_error = 'adoption_ambiguous_same_generation',
                next_attempt_at = clock_timestamp() + interval '3600 seconds'
          WHERE id = $1
            AND attempt_count = $2
            AND resolved_at IS NULL",
    )
    .bind(row.id)
    .bind(row.attempt_count)
    .execute(pool)
    .await?;
    Ok(false)
}

pub fn spawn_unresolved_compensation_reconciler(
    state: AppState,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    crate::reconciler::spawn_reconciler(
        "unresolved-post-create-compensation",
        shutdown,
        async move {
            let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let limits = CompensationReconcileLimits::production();
            loop {
                interval.tick().await;
                if let Err(error) = reconcile_unresolved_post_create_compensations(
                    &state.db,
                    &state.kube_client,
                    limits,
                )
                .await
                {
                    tracing::error!(
                        error = %error,
                        error_code = "compensation_reconcile_db_failed",
                        "unresolved compensation reconcile could not complete its pass; no delete was issued, retrying after the database-failure interval"
                    );
                    tokio::time::sleep(limits.db_retry_interval).await;
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, Request, Response, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum DeleteMode {
        Gone,
        Finalizer,
        ConflictThenNewer,
    }

    struct Cluster {
        live_uid: Option<String>,
        annotations: Value,
        resource_version: String,
        delete_mode: DeleteMode,
        deletes: Vec<String>,
        paths: Vec<String>,
        calls: usize,
    }

    fn cluster(
        live_uid: Option<&str>,
        annotations: Value,
        mode: DeleteMode,
    ) -> Arc<Mutex<Cluster>> {
        Arc::new(Mutex::new(Cluster {
            live_uid: live_uid.map(str::to_string),
            annotations,
            resource_version: "3".to_string(),
            delete_mode: mode,
            deletes: Vec::new(),
            paths: Vec::new(),
            calls: 0,
        }))
    }

    fn client(state: Arc<Mutex<Cluster>>) -> Client {
        Client::new(
            tower::service_fn(move |request: Request<kube::client::Body>| {
                let state = Arc::clone(&state);
                async move {
                    let method = request.method().clone();
                    let path = request.uri().path().to_string();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let action = {
                        let mut cluster = state.lock().expect("cluster");
                        cluster.calls += 1;
                        cluster.paths.push(path);
                        if method == Method::GET {
                            let Some(uid) = cluster.live_uid.clone() else {
                                return Ok::<_, std::io::Error>(status(StatusCode::NOT_FOUND));
                            };
                            let object = json!({
                                "apiVersion": "v1",
                                "kind": "Secret",
                                "metadata": {
                                    "name": "pull-secret",
                                    "namespace": "tenant-ns",
                                    "uid": uid,
                                    "resourceVersion": cluster.resource_version.clone(),
                                    "annotations": cluster.annotations.clone(),
                                }
                            });
                            return Ok(json_response(StatusCode::OK, &object));
                        }
                        if method == Method::DELETE {
                            let payload = String::from_utf8_lossy(&body).to_string();
                            cluster.deletes.push(payload);
                            let mode = cluster.delete_mode;
                            if matches!(mode, DeleteMode::Gone) {
                                cluster.live_uid = None;
                            }
                            if matches!(mode, DeleteMode::ConflictThenNewer) {
                                cluster.annotations = json!({
                                    MUTATION_GENERATION_ANNOTATION: "99"
                                });
                                cluster.resource_version = "9".to_string();
                            }
                            mode
                        } else {
                            return Err(std::io::Error::other(format!("unexpected {method}")));
                        }
                    };
                    match action {
                        DeleteMode::Gone | DeleteMode::Finalizer => Ok(status(StatusCode::OK)),
                        DeleteMode::ConflictThenNewer => Ok(status(StatusCode::CONFLICT)),
                    }
                }
            }),
            "default",
        )
    }

    fn status(code: StatusCode) -> Response<kube::client::Body> {
        let reason = match code {
            StatusCode::NOT_FOUND => "NotFound",
            StatusCode::CONFLICT => "Conflict",
            _ => "Failure",
        };
        json_response(
            code,
            &json!({
                "apiVersion": "v1",
                "kind": "Status",
                "status": "Failure",
                "reason": reason,
                "message": reason,
                "code": code.as_u16()
            }),
        )
    }

    fn json_response(code: StatusCode, value: &Value) -> Response<kube::client::Body> {
        Response::builder()
            .status(code)
            .body(kube::client::Body::from(serde_json::to_vec(value).unwrap()))
            .unwrap()
    }

    fn db_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        &LOCK
    }

    async fn isolated() -> (
        tokio::sync::MutexGuard<'static, ()>,
        crate::test_support::IsolatedDatabaseCleanup,
        PgPool,
    ) {
        let guard = db_lock().lock().await;
        let (cleanup, pool) =
            crate::test_support::isolated_database_test_pool("compensation").await;
        (guard, cleanup, pool)
    }

    async fn insert_restart_row(pool: &PgPool, uid: &str) {
        insert_row(pool, uid, 7, 7, Some("3")).await;
    }

    /// D7-shaped row: served generation, requested generation, and the POST
    /// response's resourceVersion. The mock cluster serves live objects at
    /// resourceVersion "3" by default.
    async fn insert_row(
        pool: &PgPool,
        uid: &str,
        served_generation: i64,
        requested_generation: i64,
        created_resource_version: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO unresolved_post_create_compensations
                (app_id, deployment_id, kind, namespace, name, uid, mutation_generation,
                 requested_generation, created_resource_version)
             VALUES ($1, $2, 'Secret', 'tenant-ns', 'pull-secret', $3, $4, $5, $6)",
        )
        .bind(Uuid::nil())
        .bind(Uuid::nil())
        .bind(uid)
        .bind(served_generation)
        .bind(requested_generation)
        .bind(created_resource_version)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn reason(pool: &PgPool, uid: &str) -> (Option<String>, Option<String>) {
        sqlx::query_as(
            "SELECT resolve_reason, last_error
               FROM unresolved_post_create_compensations
              WHERE uid = $1",
        )
        .bind(uid)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    fn limits() -> CompensationReconcileLimits {
        CompensationReconcileLimits {
            request_timeout: Duration::from_millis(200),
            confirm_attempts: 1,
            confirm_interval: Duration::ZERO,
            db_retry_interval: Duration::from_secs(1),
        }
    }

    /// The reconciler restart case: a row due after a restart deletes the
    /// recorded UID of an unmarked object — pinned to UID AND the observed
    /// resourceVersion, with orphan propagation.
    #[tokio::test]
    async fn restart_deletes_only_the_recorded_uid_of_an_unmarked_object() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        let state = cluster(Some("uid-254"), json!({}), DeleteMode::Gone);
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, last_error) = reason(&pool, "uid-254").await;
        assert_eq!(resolve_reason.as_deref(), Some("deleted"));
        assert_eq!(last_error, None);
        let deletes = state.lock().expect("cluster").deletes.clone();
        assert_eq!(deletes.len(), 1, "one pinned delete");
        let options: Value = serde_json::from_str(&deletes[0]).unwrap();
        assert_eq!(options["propagationPolicy"], "Orphan", "{}", deletes[0]);
        assert_eq!(options["preconditions"]["uid"], "uid-254", "{}", deletes[0]);
        assert_eq!(
            options["preconditions"]["resourceVersion"], "3",
            "{}",
            deletes[0]
        );
    }

    /// T4: a same-name replacement is never deleted — terminal
    /// `stale_replacement` with ZERO delete calls. Oracle (sabotage: drop
    /// the UID comparison in `classify_live`): a delete is issued against
    /// the replacement and this fails.
    #[tokio::test]
    async fn same_name_replacement_is_not_deleted() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        let state = cluster(Some("replacement-uid"), json!({}), DeleteMode::Gone);
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, _) = reason(&pool, "uid-254").await;
        assert_eq!(resolve_reason.as_deref(), Some("stale_replacement"));
        let cluster = state.lock().expect("cluster");
        assert!(
            cluster.deletes.is_empty(),
            "a replacement must not be deleted: {:?}",
            cluster.deletes
        );
    }

    /// T5: a same UID whose mutation-generation annotation is newer than the
    /// failed create was adopted by a later apply — terminal
    /// `later_generation`, no delete. Oracle (sabotage: drop the generation
    /// check in `classify_live`): the adopted object is deleted and this
    /// fails.
    #[tokio::test]
    async fn later_generation_adoption_is_not_deleted() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        let state = cluster(
            Some("uid-254"),
            json!({ MUTATION_GENERATION_ANNOTATION: "99" }),
            DeleteMode::Gone,
        );
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, _) = reason(&pool, "uid-254").await;
        assert_eq!(resolve_reason.as_deref(), Some("later_generation"));
        let cluster = state.lock().expect("cluster");
        assert!(
            cluster.deletes.is_empty(),
            "an adopted object must not be deleted: {:?}",
            cluster.deletes
        );
    }

    /// T10 (D7, review comment 4817919849): admission raised the failed
    /// create's stamp to 8 while the apply requested 7; a later apply at
    /// exactly 8 patched the same UID and succeeded - so the live object sits
    /// at the recorded served generation but is NOT the unchanged failed
    /// create (its resourceVersion moved past the POST response's). The
    /// reconciler must issue ZERO deletes and leave the row with the named
    /// reason. Oracle (sabotage: drop the ambiguity guard in classify_live):
    /// the live object is deleted and this fails.
    #[tokio::test]
    async fn same_generation_adoption_is_not_deleted_but_left_ambiguous() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_row(&pool, "uid-t10", 8, 7, Some("3")).await;
        // Live at generation 8 (== served, > requested) with a resourceVersion
        // the later apply bumped to 9: not provably the unchanged create.
        let state = cluster(
            Some("uid-t10"),
            json!({ MUTATION_GENERATION_ANNOTATION: "8" }),
            DeleteMode::Gone,
        );
        state.lock().expect("cluster").resource_version = "9".to_string();
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, last_error) = reason(&pool, "uid-t10").await;
        assert_eq!(
            resolve_reason, None,
            "the row stays unresolved, fail-closed"
        );
        assert_eq!(
            last_error.as_deref(),
            Some("adoption_ambiguous_same_generation"),
            "the named reason is visible on every read"
        );
        assert!(
            state.lock().expect("cluster").deletes.is_empty(),
            "an ambiguous same-generation adoption must not be deleted"
        );
        // Bounded retry pressure: the one-hour no-new-information interval,
        // not the 5 s backoff ladder.
        let next_attempt_in: f64 = sqlx::query_scalar(
            "SELECT extract(epoch from next_attempt_at - clock_timestamp())::float8
               FROM unresolved_post_create_compensations WHERE uid = $1",
        )
        .bind("uid-t10")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            next_attempt_in > 3000.0,
            "the retry must be bounded at ~1 h, got {next_attempt_in}s"
        );
    }

    /// D7(c) positive: the admission-raised row whose live object IS
    /// provably the unchanged failed create - the live resourceVersion still
    /// equals the POST response's - is deleted through the normal pinned
    /// path. The discriminator must open the door, not jam it shut.
    #[tokio::test]
    async fn admission_raised_row_deletes_when_provably_the_unchanged_create() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_row(&pool, "uid-c-pos", 8, 7, Some("3")).await;
        let state = cluster(
            Some("uid-c-pos"),
            json!({ MUTATION_GENERATION_ANNOTATION: "8" }),
            DeleteMode::Gone,
        );
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, last_error) = reason(&pool, "uid-c-pos").await;
        assert_eq!(
            resolve_reason.as_deref(),
            Some("deleted"),
            "the provably-unchanged create is still deleted"
        );
        assert_eq!(last_error, None);
        assert_eq!(state.lock().expect("cluster").deletes.len(), 1);
    }

    /// D7(b) positive control: served == requested (no admission rewrite) at
    /// the failed create's own generation. The lease counter may have
    /// advanced past 7 through later acquisitions elsewhere, but a
    /// LEGITIMATE later apply of THIS object would stamp a strictly greater
    /// generation (mutation_leases increments per acquisition); the live
    /// stamp is still 7, so this is the unchanged failed create and the
    /// pinned delete still runs.
    #[tokio::test]
    async fn same_generation_owned_row_is_still_deleted() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_row(&pool, "uid-b-pos", 7, 7, Some("3")).await;
        let state = cluster(
            Some("uid-b-pos"),
            json!({ MUTATION_GENERATION_ANNOTATION: "7" }),
            DeleteMode::Gone,
        );
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, _) = reason(&pool, "uid-b-pos").await;
        assert_eq!(resolve_reason.as_deref(), Some("deleted"));
        assert_eq!(state.lock().expect("cluster").deletes.len(), 1);
    }

    #[tokio::test]
    async fn absence_resolves_without_a_delete() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        let state = cluster(None, json!({}), DeleteMode::Gone);
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, _) = reason(&pool, "uid-254").await;
        assert_eq!(resolve_reason.as_deref(), Some("absent"));
        assert!(state.lock().expect("cluster").deletes.is_empty());
    }

    #[tokio::test]
    async fn finalizer_keeps_the_row_after_a_pinned_delete() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        let state = cluster(Some("uid-254"), json!({}), DeleteMode::Finalizer);
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, last_error) = reason(&pool, "uid-254").await;
        assert_eq!(resolve_reason, None, "the row stays due");
        assert_eq!(last_error.as_deref(), Some("finalizer"));
        assert_eq!(state.lock().expect("cluster").deletes.len(), 1);
    }

    /// A 409 on the pinned delete re-reads and applies the same generation
    /// check: the newer annotation makes the row terminal instead of a
    /// second delete.
    #[tokio::test]
    async fn ambiguous_delete_conflict_rechecks_and_refuses() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        let state = cluster(Some("uid-254"), json!({}), DeleteMode::ConflictThenNewer);
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, _) = reason(&pool, "uid-254").await;
        assert_eq!(resolve_reason.as_deref(), Some("later_generation"));
        assert_eq!(
            state.lock().expect("cluster").deletes.len(),
            1,
            "no second delete after the refusal re-read"
        );
    }

    /// T7: a pass whose database read fails issues no Kubernetes request.
    /// Oracle (sabotage: make the claim failure fall through to a delete):
    /// the cluster mock sees a call and this fails.
    #[tokio::test]
    async fn database_read_failure_issues_no_kubernetes_request() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://invalid:invalid@127.0.0.1:1/none")
            .unwrap();
        let state = cluster(Some("should-not-be-read"), json!({}), DeleteMode::Gone);
        let error = reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .expect_err("closed pool must fail the claim");
        assert!(state.lock().unwrap().calls == 0, "{error}");
    }

    /// T8 (the open review thread: "fence claims can strand orphan cleanup"):
    /// a row whose namespace fence has ADVANCED past the failed create's
    /// generation still progresses to a terminal state, with the reconciler
    /// taking or awaiting no fence. Oracle (sabotage: add a fence wait or a
    /// fence-generation refusal like the one the old PR carried): the row
    /// never resolves and this fails (or hangs).
    #[tokio::test]
    async fn a_row_behind_an_advanced_fence_still_progresses() {
        let (_guard, _cleanup, pool) = isolated().await;
        insert_restart_row(&pool, "uid-254").await;
        // The namespace fence is at generation 99 — far past the failed
        // create's generation 7 — and no later apply adopted the object
        // (the live annotation is absent).
        sqlx::query(
            "INSERT INTO external_resource_mutation_leases
                (resource_scope, resource_key, generation)
             VALUES ('kubernetes_namespace', 'tenant-ns', 99)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let state = cluster(Some("uid-254"), json!({}), DeleteMode::Gone);
        reconcile_unresolved_post_create_compensations(
            &pool,
            &client(Arc::clone(&state)),
            limits(),
        )
        .await
        .unwrap();
        let (resolve_reason, _) = reason(&pool, "uid-254").await;
        assert_eq!(
            resolve_reason.as_deref(),
            Some("deleted"),
            "convergence is bounded by the backoff cap, not by the fence"
        );
        let deletes = state.lock().expect("cluster").deletes.clone();
        assert_eq!(deletes.len(), 1, "the pinned delete was issued");
        let options: Value = serde_json::from_str(&deletes[0]).unwrap();
        assert_eq!(options["preconditions"]["uid"], "uid-254");
        // No fence was taken or awaited: the only table the reconciler
        // wrote is its own.
        let leases: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE locked_until IS NOT NULL OR owner_token IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(leases, 0, "no fence was acquired");
    }

    /// T3: persisting the same UID twice yields one row; a resolved row
    /// reopens only when the prior reason is a retry-state one —
    /// `stale_replacement` and `later_generation` are facts about the UID
    /// and stay resolved. Oracle (sabotage: drop the two
    /// `resolve_reason IS DISTINCT FROM` guards in the upsert): the
    /// `stale_replacement` row reopens and this fails.
    #[tokio::test]
    async fn persist_twice_is_idempotent_and_reopens_only_retry_state() {
        let (_guard, _cleanup, pool) = isolated().await;
        let app_id = Uuid::from_u128(0x254);
        let deployment_id = Uuid::from_u128(0x2540);
        let record = UnresolvedCompensationRecord {
            kind: "Secret".to_string(),
            namespace: Some("tenant-ns".to_string()),
            name: "pull-secret".to_string(),
            uid: "uid-t3".to_string(),
            mutation_generation: 7,
            requested_generation: 7,
            created_resource_version: Some("3".to_string()),
        };
        persist_unresolved_compensation(&pool, app_id, deployment_id, &record)
            .await
            .unwrap();
        persist_unresolved_compensation(&pool, app_id, deployment_id, &record)
            .await
            .unwrap();
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unresolved_post_create_compensations")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 1, "the UID is the idempotency key");

        // A retry-state resolution reopens: the same UID can fail again.
        mark_compensation_resolved(&pool, "uid-t3", "deleted")
            .await
            .unwrap();
        persist_unresolved_compensation(&pool, app_id, deployment_id, &record)
            .await
            .unwrap();
        let (resolved_at, _attempt): (Option<String>, i32) = sqlx::query_as(
            "SELECT resolved_at::text, attempt_count
               FROM unresolved_post_create_compensations WHERE uid = $1",
        )
        .bind("uid-t3")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(resolved_at, None, "a retry-state terminal reopens");

        // A UID-fact resolution stays resolved: reopening it would let the
        // reconciler delete an object a later apply adopted.
        mark_compensation_resolved(&pool, "uid-t3", "stale_replacement")
            .await
            .unwrap();
        persist_unresolved_compensation(&pool, app_id, deployment_id, &record)
            .await
            .unwrap();
        let (resolved_at, resolve_reason): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT resolved_at::text, resolve_reason
               FROM unresolved_post_create_compensations WHERE uid = $1",
        )
        .bind("uid-t3")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            resolved_at.is_some(),
            "a stale_replacement row stays resolved"
        );
        assert_eq!(resolve_reason.as_deref(), Some("stale_replacement"));
    }

    #[tokio::test]
    async fn persist_records_apply_identity_and_post_uid() {
        let (_guard, _cleanup, pool) = isolated().await;
        let app_id = Uuid::from_u128(0x254);
        let deployment_id = Uuid::from_u128(0x2540);
        let record = UnresolvedCompensationRecord {
            kind: "Secret".to_string(),
            namespace: Some("tenant-ns".to_string()),
            name: "pull-secret".to_string(),
            uid: "post-uid-identity".to_string(),
            mutation_generation: 9,
            requested_generation: 9,
            created_resource_version: Some("12".to_string()),
        };
        persist_unresolved_compensation(&pool, app_id, deployment_id, &record)
            .await
            .unwrap();
        let row: (
            Uuid,
            Uuid,
            String,
            Option<String>,
            String,
            i64,
            i64,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT app_id, deployment_id, kind, namespace, name, mutation_generation,
                        requested_generation, created_resource_version
               FROM unresolved_post_create_compensations WHERE uid = $1",
        )
        .bind(&record.uid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                app_id,
                deployment_id,
                "Secret".to_string(),
                Some("tenant-ns".to_string()),
                "pull-secret".to_string(),
                9,
                9,
                Some("12".to_string()),
            )
        );
    }

    #[tokio::test]
    async fn resolve_write_failure_is_not_swallowed() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://invalid:invalid@127.0.0.1:1/none")
            .unwrap();
        let error = mark_compensation_resolved(&pool, "uid", "absent")
            .await
            .expect_err("a failed resolution write must surface");
        // The exact transport error shape is not the contract; not
        // swallowing it is.
        assert!(!error.to_string().is_empty(), "{error}");
    }

    /// T9, fresh leg: the embedded migrator (max 0096) builds the table from
    /// an empty database — the shape every isolated test database already
    /// proves; assert the ledger explicitly.
    #[tokio::test]
    async fn migration_proof_fresh_database() {
        let (_guard, _cleanup, pool) = isolated().await;
        // 0096 is applied; later migrations may follow it.
        let applied_0096: i64 =
            sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE version = 96")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(applied_0096, 1, "the fresh database has applied 0096");
        let index_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_indexes
              WHERE indexname = 'unresolved_post_create_compensations_due_idx'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(index_count, 1, "the partial due index exists");
        let partial: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_indexes
              WHERE indexname = 'unresolved_post_create_compensations_due_idx'
                AND indexdef LIKE '%WHERE (resolved_at IS NULL)%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            partial, 1,
            "the due index is partial on resolved_at IS NULL"
        );
        let d7_columns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns
              WHERE table_name = 'unresolved_post_create_compensations'
                AND column_name IN ('requested_generation', 'created_resource_version')
                AND is_nullable = ANY('{NO,YES}')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(d7_columns, 2, "the D7 columns are present");
        let requested_nullable: String = sqlx::query_scalar(
            "SELECT is_nullable FROM information_schema.columns
              WHERE table_name = 'unresolved_post_create_compensations'
                AND column_name = 'requested_generation'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            requested_nullable, "NO",
            "requested_generation is NOT NULL: every row records the apply's ask"
        );
    }

    /// T9, already-migrated leg: a database migrated to MAIN's maximum
    /// (0095, applied from a directory holding every migration file except
    /// the new one) then has the new list applied on top — the in-order
    /// append path, observed (exit code + ledger), not assumed.
    #[tokio::test]
    async fn migration_proof_already_migrated_at_main_maximum() {
        let guard = db_lock().lock().await;
        let migrations_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let temp =
            std::env::temp_dir().join(format!("cap372-migrations-pre-0096-{}", std::process::id()));
        if temp.exists() {
            std::fs::remove_dir_all(&temp).unwrap();
        }
        std::fs::create_dir_all(&temp).unwrap();
        for entry in std::fs::read_dir(&migrations_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().to_string();
            // Leg one stops at 0095: leave out 0096 and everything after it.
            if name
                .get(..4)
                .and_then(|version| version.parse::<i64>().ok())
                .is_some_and(|version| version >= 96)
            {
                continue;
            }
            if name.ends_with(".sql") {
                std::fs::copy(entry.path(), temp.join(&name)).unwrap();
            }
        }
        let pre_new = sqlx::migrate::Migrator::new(temp.clone()).await.unwrap();

        let base_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let db_name = format!("cap372_migration_proof_{}", std::process::id());
        let admin = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap();
        sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
        ))
        .execute(&admin)
        .await
        .unwrap();
        sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
        let options = base_url
            .parse::<sqlx::postgres::PgConnectOptions>()
            .unwrap()
            .database(&db_name);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .unwrap();

        // Leg one: main's list, up to and including 0095.
        pre_new.run(&pool).await.expect("migrate to main's 0095");
        let at_main: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(at_main, 95);

        // Leg two: the new list applied on top — the in-order append.
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("append 0096 on the already-migrated database");
        let appended: i64 =
            sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE version = 96")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(appended, 1);
        let table: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables
              WHERE table_name = 'unresolved_post_create_compensations'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(table, 1);

        pool.close().await;
        let admin = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap();
        sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
        ))
        .execute(&admin)
        .await
        .unwrap();
        admin.close().await;
        std::fs::remove_dir_all(&temp).unwrap();
        drop(guard);
    }
}
