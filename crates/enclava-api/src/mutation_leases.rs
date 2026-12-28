//! Durable generation fencing for application and provider mutations.
//!
//! Advisory locks serialize healthy connections, but disappear immediately
//! when a connection is lost.  These renewable rows remain authoritative
//! through connection loss and through a provider's hard request deadline.
//! Provider-scoped rows are intentionally not foreign-keyed to `apps`, so a
//! late response cannot clobber a hostname/backend reused by a new app ID.

use std::{future::Future, time::Duration};

use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::{OwnedSemaphorePermit, watch};
use uuid::Uuid;

use crate::deployment_failure_cleanup::{
    InitialNamespaceOwnership, classify_initial_namespace_get,
};
use crate::state::AppState;
use enclava_engine::apply::generation::MutationGeneration;

const LEASE_SECONDS: i64 = 180;
// kube-client's default read/write timeout is 295s. Keep a full minute of
// margin after a canceled/accepted Kubernetes request before another durable
// generation may reuse the same external resource.
const RECLAIM_QUARANTINE_SECONDS: i64 = 360;

/// A retained namespace marker may be bounded back to the ordinary reclaim
/// quarantine (instead of retained until a 404) only once its owner has been
/// gone this long: any DELETE the dead owner still had in flight when its
/// heartbeat lapsed has since reached the API server — and an accepted
/// DELETE stamps `deletionTimestamp`, which the reconciler observes as the
/// retaining case — so a live, non-deleting namespace then proves no
/// deletion of ours is pending.
const RETAINED_FENCE_SETTLE_SECONDS: i64 = 300;
#[cfg(not(test))]
const HEARTBEAT_SECONDS: u64 = 30;
/// Tests drive renewal-loss arms deterministically: a fast heartbeat
/// interval and a short renew timeout let a test block the renewal long
/// enough to lose the lease in seconds instead of 30+10. Production
/// keeps 30s/10s.
#[cfg(test)]
const HEARTBEAT_SECONDS: u64 = 1;
#[cfg(not(test))]
const RENEW_TIMEOUT_SECONDS: u64 = 10;
#[cfg(test)]
const RENEW_TIMEOUT_SECONDS: u64 = 2;

/// Bound for each individual namespace-absence probe in
/// `release_retained_deployment_namespace_fences`. Without it, one stalled
/// Kubernetes GET could hold the reconciliation loop (and anything sequenced
/// after it) for the client's full 295 s read timeout. A timed-out probe is
/// fail-closed: the fence is retained and revisited next cycle.
const RETAINED_NAMESPACE_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Worst-case sequential Kubernetes calls for one admitted retained
/// fence: the initial GET, a pinned DELETE, and a confirmation GET.
/// Admission cannot know which arm the GET will take, so it reserves
/// all three. A later wave that only has one probe window left would
/// otherwise spend it on the GET, then rotate the cursor without
/// issuing the DELETE (cap#373).
const RETAINED_FENCE_SEQUENCE_CALLS: u32 = 3;

/// Work that sits outside a timed-out probe before the next wave is
/// polled. The GET timeout starts after the cursor stamp, and
/// `buffer_unordered` pulls the next fence only after that task clears
/// its claim. A batch equal to one probe plus one sequence therefore
/// rejects the second wave with nearly a full sequence left — the
/// timeout fires at or after the probe, not before it (cap#373).
/// Shorter than one probe, so it does not buy a third wave. A round
/// trip slower than this fails closed and leaves the fence at the head
/// of the next pass.
const RETAINED_FENCE_WAVE_SLACK: Duration = Duration::from_secs(5);

/// Overall budget for one reconciliation pass over expired retained
/// namespace fences: one probe (when the second wave is polled), plus
/// [`RETAINED_FENCE_SEQUENCE_CALLS`] probe windows for that wave, plus
/// [`RETAINED_FENCE_WAVE_SLACK`]. A fence is started only when that
/// sequence still fits; the rest keep their older probe cursor and are
/// resumed next pass (cap#240, cap#373). The bound still stops one slow
/// pass from running on without limit — it no longer does that by
/// handing later fences an expired timeout, by admitting a fence whose
/// follow-ups cannot finish, or by skipping a wave that a full probe
/// timeout left nearly a sequence.
const RETAINED_FENCE_BATCH_DEADLINE: Duration = Duration::from_secs(
    RETAINED_NAMESPACE_PROBE_TIMEOUT.as_secs() * (RETAINED_FENCE_SEQUENCE_CALLS as u64 + 1)
        + RETAINED_FENCE_WAVE_SLACK.as_secs(),
);

/// Concurrent retained-fence reconciles per pass: enough parallelism that
/// slow entries overlap, small enough not to monopolize the API pool.
const RETAINED_FENCE_RECONCILE_CONCURRENCY: usize = 4;

/// Shared deadline plus the full window one Kubernetes request needs.
/// A fence is started only while [`RETAINED_FENCE_SEQUENCE_CALLS`] of
/// those windows still fit before `batch_deadline` (cap#240, cap#373).
/// `captured_deadline` is taken after the cursor stamp, once that
/// sequence budget is confirmed again, and with no further await
/// between the capture and the first GET. Follow-up calls do not reuse
/// that instant: a GET that consumed most of it would leave the pinned
/// DELETE and the confirmation GET no time to finish, and a
/// consistently slow API would never clear the fence (cap#373). Each
/// later Kubernetes call takes its own probe window via
/// [`ProbeWindow::follow_up_deadline`], still capped by `batch_deadline`.
#[derive(Clone, Copy)]
struct ProbeWindow {
    batch_deadline: tokio::time::Instant,
    probe_timeout: Duration,
    captured_deadline: Option<tokio::time::Instant>,
}

impl ProbeWindow {
    /// Deadline for the admitted probe. The captured instant is used when
    /// set, so the first GET cannot start on a timeout an await after the
    /// window check already expired.
    fn request_deadline(&self) -> tokio::time::Instant {
        self.captured_deadline
            .unwrap_or_else(|| self.follow_up_deadline())
    }

    /// Fresh deadline for a Kubernetes call after the admitted GET (pinned
    /// DELETE, absence confirmation, foreign-namespace bounding re-check).
    /// Independent of [`Self::captured_deadline`]. Capped by the shared
    /// batch deadline, so a call whose batch instant has already passed
    /// fails closed instead of extending the pass.
    fn follow_up_deadline(&self) -> tokio::time::Instant {
        self.batch_deadline
            .min(tokio::time::Instant::now() + self.probe_timeout)
    }

    /// True when a fence started now can run [`RETAINED_FENCE_SEQUENCE_CALLS`]
    /// full probe timeouts without crossing the batch deadline. One
    /// remaining probe window is not enough: the GET would consume it and
    /// the pinned DELETE would see an expired follow-up deadline.
    fn has_sequence_budget(&self) -> bool {
        let Some(sequence) = self
            .probe_timeout
            .checked_mul(RETAINED_FENCE_SEQUENCE_CALLS)
        else {
            return false;
        };
        match tokio::time::Instant::now().checked_add(sequence) {
            Some(end) => end <= self.batch_deadline,
            None => false,
        }
    }
}

/// Upper bound on fences one pass can start when every probe burns a full
/// `probe_timeout`, at most `concurrency` run at once, and the first wave
/// starts with the deadline still intact. Admission requires
/// [`RETAINED_FENCE_SEQUENCE_CALLS`] probe windows. The next wave is
/// polled after that timeout plus the stamp and the claim clear, so a
/// batch equal to one probe plus one sequence counts a second wave here
/// and then skips it (cap#373). [`RETAINED_FENCE_WAVE_SLACK`] is what
/// makes the counted wave actually start.
/// [`ProbeWindow::has_sequence_budget`] may start fewer if that overrun
/// exceeds the slack, and a stamp that consumes the sequence is undone
/// rather than counted as a probe (cap#240). This is not a guaranteed
/// `ceil(n / fair_page)` bound.
#[cfg(test)]
fn retained_fence_fair_page(batch: Duration, probe: Duration, concurrency: usize) -> usize {
    let probe_ms = probe.as_millis().max(1);
    let sequence_ms = probe_ms.saturating_mul(u128::from(RETAINED_FENCE_SEQUENCE_CALLS));
    let batch_ms = batch.as_millis();
    if batch_ms < sequence_ms {
        return 0;
    }
    // The next wave starts `probe` after the previous one burned its
    // timeout. It is admitted only while a full sequence still fits.
    let waves = usize::try_from((batch_ms - sequence_ms) / probe_ms + 1).unwrap_or(usize::MAX);
    concurrency.saturating_mul(waves)
}

/// Marker written to `external_resource_mutation_leases.operation_kind` when a
/// failed deployment apply intentionally retains its `kubernetes_namespace`
/// fence until reconciliation confirms the namespace is gone. The orphaned
/// deployment-apply repair loop
/// ([`reconcile_orphaned_deployment_apply_leases`]) matches
/// `operation_kind = 'deployment_apply'`, so this relabel keeps an
/// intentionally retained fence — whose namespace may still be Terminating
/// under Longhorn PVC finalizers — indistinguishable from a crash only to
/// operators, never to the repair loop: the loop keeps bounding crashed
/// pre-arms (still labeled `deployment_apply`) while a retained fence stays
/// infinite until the retained-fence reconciler
/// ([`release_retained_deployment_namespace_fences`]) clears it after
/// observing namespace 404.
pub const RETAINED_DEPLOYMENT_NAMESPACE_OPERATION: &str = "deployment_apply_retained_namespace";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResourceFence {
    pub scope: String,
    pub key: String,
}

impl ResourceFence {
    pub fn new(scope: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            scope: scope.into(),
            key: key.into(),
        }
    }

    pub fn dns(hostname: &str) -> Self {
        Self::new(
            "dns_hostname",
            hostname.trim_end_matches('.').to_ascii_lowercase(),
        )
    }

    pub fn edge(key: &str) -> Self {
        Self::new("edge_route", key.to_ascii_lowercase())
    }

    pub fn edge_config() -> Self {
        Self::new("edge_config", "global")
    }

    pub fn kbs_policy() -> Self {
        Self::new("kbs_policy", "global")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MutationLeaseError {
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("application mutation is already in progress")]
    Busy,
    #[error("application mutation authority is unavailable")]
    AppUnavailable,
    #[error("application mutation lease was lost")]
    Lost,
    #[error("side-effect admission limiter closed")]
    AdmissionClosed,
}

#[derive(Clone, Debug)]
struct ClaimedResource {
    fence: ResourceFence,
    generation: i64,
}

/// A live mutation owner. Dropping without `finish_in_tx` intentionally leaves
/// the durable rows owned until lease+quarantine expiry. That is the safe
/// outcome after an uncertain provider response.
pub struct AppMutationLease {
    pool: PgPool,
    app_id: Uuid,
    token: Uuid,
    generation: i64,
    resources: Vec<ClaimedResource>,
    heartbeat: Option<tokio::task::JoinHandle<()>>,
    heartbeat_lost: watch::Receiver<bool>,
    _admission: OwnedSemaphorePermit,
}

impl std::fmt::Debug for AppMutationLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppMutationLease")
            .field("app_id", &self.app_id)
            .field("generation", &self.generation)
            .field("resource_count", &self.resources.len())
            .finish_non_exhaustive()
    }
}

impl AppMutationLease {
    pub fn app_id(&self) -> Uuid {
        self.app_id
    }

    pub fn generation(&self) -> i64 {
        self.generation
    }

    pub fn resource_generation(&self, fence: &ResourceFence) -> Option<i64> {
        self.resources
            .iter()
            .find(|resource| &resource.fence == fence)
            .map(|resource| resource.generation)
    }

    fn stop_heartbeat(&mut self) {
        if let Some(task) = self.heartbeat.take() {
            task.abort();
        }
    }

    /// Cancel the provider future as soon as durable renewal is lost.  The
    /// rows intentionally remain owned through reclaim quarantine, which is
    /// longer than one bounded in-flight provider request.
    pub fn guard_provider<'a, F, T>(
        &'a self,
        future: F,
    ) -> impl Future<Output = Result<T, MutationLeaseError>> + 'a + use<'a, F, T>
    where
        F: Future<Output = T> + 'a,
        T: 'a,
    {
        guard_provider_future(self.heartbeat_lost.clone(), future)
    }

    /// Assert generation/token ownership and clear it in the caller's
    /// publication transaction. The caller must acquire the app advisory lane
    /// before invoking this method.
    pub async fn finish_in_tx(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(), MutationLeaseError> {
        self.stop_heartbeat();
        assert_current_rows(
            tx,
            self.app_id,
            self.token,
            self.generation,
            &self.resources,
        )
        .await?;

        let app = sqlx::query(
            "UPDATE app_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE app_id = $1
                AND owner_token = $2
                AND generation = $3",
        )
        .bind(self.app_id)
        .bind(self.token)
        .bind(self.generation)
        .execute(&mut **tx)
        .await?;
        if app.rows_affected() != 1 {
            return Err(MutationLeaseError::Lost);
        }

        for resource in &self.resources {
            let result = sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET owner_token = NULL,
                        operation_kind = NULL,
                        operation_id = NULL,
                        locked_until = NULL,
                        reclaim_after = NULL,
                        updated_at = clock_timestamp()
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token = $3
                    AND generation = $4",
            )
            .bind(&resource.fence.scope)
            .bind(&resource.fence.key)
            .bind(self.token)
            .bind(resource.generation)
            .execute(&mut **tx)
            .await?;
            if result.rows_affected() != 1 {
                return Err(MutationLeaseError::Lost);
            }
        }
        Ok(())
    }

    /// Verify ownership without releasing it. Use this for a durable failure
    /// publication after an uncertain provider result; dropping the lease then
    /// preserves the reclaim quarantine for mandatory reconciliation.
    pub async fn assert_current_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(), MutationLeaseError> {
        assert_current_rows(
            tx,
            self.app_id,
            self.token,
            self.generation,
            &self.resources,
        )
        .await
    }

    /// Release one globally shared resource after its durable reconciliation
    /// succeeds while retaining app/other-resource quarantine for a different
    /// uncertain provider operation.
    pub async fn release_resource_in_tx(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        fence: &ResourceFence,
    ) -> Result<(), MutationLeaseError> {
        if *self.heartbeat_lost.borrow() {
            return Err(MutationLeaseError::Lost);
        }
        self.stop_heartbeat();
        assert_current_rows(
            tx,
            self.app_id,
            self.token,
            self.generation,
            &self.resources,
        )
        .await?;
        let index = self
            .resources
            .iter()
            .position(|resource| &resource.fence == fence)
            .ok_or(MutationLeaseError::Lost)?;
        let released = self.resources[index].clone();
        clear_resource_rows(tx, self.token, std::slice::from_ref(&released)).await?;
        self.resources.remove(index);
        let (heartbeat, heartbeat_lost) = spawn_app_heartbeat(
            self.pool.clone(),
            self.app_id,
            self.token,
            self.generation,
            self.resources.clone(),
            Duration::from_secs(HEARTBEAT_SECONDS),
            Duration::from_secs(RENEW_TIMEOUT_SECONDS),
        );
        self.heartbeat = Some(heartbeat);
        self.heartbeat_lost = heartbeat_lost;
        Ok(())
    }

    /// Arm every claimed resource in `resource_scope` before sending an
    /// unconditional provider mutation. Cloudflare does not expose a
    /// generation precondition, so a caller crash or lost response must leave
    /// the resource poisoned indefinitely rather than allowing elapsed time to
    /// authorize reuse.
    ///
    /// This intentionally does not require the renewable deadline to still be
    /// current. The token/generation CAS is the authority: after a heartbeat
    /// loss the old owner may still poison its exact generation, but it cannot
    /// touch a generation that has already been reclaimed.
    pub async fn arm_resource_scope_until_reconciled(
        &self,
        resource_scope: &str,
    ) -> Result<(), MutationLeaseError> {
        let mut tx = self.pool.begin().await?;
        let retained =
            poison_resource_scope(&mut tx, self.token, &self.resources, resource_scope).await?;
        if retained == 0 {
            return Err(MutationLeaseError::Lost);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Arm the `dns_hostname` pre-arm and hand back a cancellation guard
    /// (cap#438). The delete flow must keep the fences infinite while the
    /// Cloudflare call is genuinely in flight (there is no conditional
    /// delete), but a request dropped mid-call runs no error path: without
    /// this guard the infinity outlives the request forever and every retry
    /// fails `claim()` with `Busy`. The guard only ever BOUNDS the exact
    /// rows it armed -- to the ordinary reclaim quarantine -- and only while
    /// they are still the caller's token+generation; it never releases them.
    /// Callers disarm once they take explicit responsibility (released, or
    /// deliberately retained for the reconciler).
    pub async fn arm_dns_scope_cancel_safe(
        &self,
        resource_scope: &str,
    ) -> Result<ArmedDnsFenceGuard, MutationLeaseError> {
        let resources: Vec<ClaimedResource> = self
            .resources
            .iter()
            .filter(|resource| resource.fence.scope == resource_scope)
            .cloned()
            .collect();
        // Created before the commit so a future dropped inside the commit
        // still leaves a bounded fallback: the guard's UPDATE matches only
        // `reclaim_after='infinity'`, so it is a no-op if the arm never
        // landed.
        let guard = ArmedDnsFenceGuard {
            pool: self.pool.clone(),
            token: self.token,
            resources,
            runtime: tokio::runtime::Handle::current(),
            disarmed: false,
        };
        let mut tx = self.pool.begin().await?;
        let retained =
            poison_resource_scope(&mut tx, self.token, &self.resources, resource_scope).await?;
        if retained == 0 {
            return Err(MutationLeaseError::Lost);
        }
        tx.commit().await?;
        Ok(guard)
    }

    /// cap#422 R2 (review T1): on a renewal-loss arm the claimed rows stay
    /// quarantined until `reclaim_after` by design -- but a CROSS-APP
    /// fence (the global `edge_config`) blocks unrelated apps' deployment
    /// apply for the whole quarantine bound, and on those arms no write of
    /// THAT fence's own is in flight. Clear exactly the given fences' rows
    /// by token and generation: `release_resource_in_tx`'s heartbeat-alive
    /// guard does not apply (the loss is the reason we are here), and a
    /// zero-row result means the reclaimer already took the fence -- which
    /// is equally released. Everything not named keeps its reclaim
    /// quarantine.
    pub async fn release_fences_quarantined(
        &self,
        fences: &[ResourceFence],
    ) -> Result<(), MutationLeaseError> {
        let mut releases = Vec::new();
        for fence in fences {
            if let Some(resource) = self.resources.iter().find(|r| &r.fence == fence) {
                releases.push(resource.clone());
            }
        }
        if releases.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        for resource in &releases {
            sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET owner_token = NULL,
                        operation_kind = NULL,
                        operation_id = NULL,
                        locked_until = NULL,
                        reclaim_after = NULL,
                        updated_at = clock_timestamp()
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token = $3
                    AND generation = $4",
            )
            .bind(&resource.fence.scope)
            .bind(&resource.fence.key)
            .bind(self.token)
            .bind(resource.generation)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Fail closed after an external provider response is fundamentally
    /// unreconcilable (Cloudflare has no conditional mutation primitive).
    /// These rows require explicit/durable provider reconciliation before
    /// reuse; elapsed wall-clock time alone is not authority to reclaim them.
    pub async fn retain_resource_scope_until_reconciled_in_tx(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        resource_scope: &str,
    ) -> Result<(), MutationLeaseError> {
        self.stop_heartbeat();
        let retained =
            poison_resource_scope(tx, self.token, &self.resources, resource_scope).await?;
        if retained == 0 {
            return Err(MutationLeaseError::Lost);
        }
        Ok(())
    }

    pub async fn retain_resource_scope_until_reconciled(
        &mut self,
        resource_scope: &str,
    ) -> Result<(), MutationLeaseError> {
        let mut tx = self.pool.begin().await?;
        crate::deploy::lock_app_deployment_lane(&mut tx, self.app_id).await?;
        self.retain_resource_scope_until_reconciled_in_tx(&mut tx, resource_scope)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Retain `resource_scope` under a marker `operation_kind` the orphaned
    /// deployment-apply repair loop does not match. Unlike
    /// [`Self::retain_resource_scope_until_reconciled`], the retained rows are
    /// relabeled so that [`reconcile_orphaned_deployment_apply_leases`] (which
    /// joins on `operation_kind = 'deployment_apply'`) can never re-bound the
    /// fence to the 360s reclaim quarantine: an intentionally retained
    /// incomplete namespace delete — possibly still Terminating under Longhorn
    /// PVC finalizers — stays fenced until explicitly cleared after the
    /// namespace is observed gone, while a crashed worker's pre-arm (still
    /// labeled `deployment_apply`) remains repairable by the loop.
    ///
    /// The heartbeat keeps running: unlike the terminal retain paths, this
    /// marker is persisted EARLY — before unrelated follow-up provider work
    /// (KBS reconciliation) that may itself take unbounded time — so the
    /// lease must stay renewable while that work runs. A crash during that
    /// window still leaves the durable marker armed exactly as intended;
    /// renewal only extends `locked_until`/`reclaim_after` for rows whose
    /// `reclaim_after` is not already `'infinity'`, so the poisoned scope
    /// stays retained regardless.
    pub async fn retain_resource_scope_under_marker(
        &mut self,
        resource_scope: &str,
        marker_operation_kind: &str,
    ) -> Result<(), MutationLeaseError> {
        let mut tx = self.pool.begin().await?;
        crate::deploy::lock_app_deployment_lane(&mut tx, self.app_id).await?;
        let retained =
            poison_resource_scope(&mut tx, self.token, &self.resources, resource_scope).await?;
        if retained == 0 {
            return Err(MutationLeaseError::Lost);
        }
        for resource in self
            .resources
            .iter()
            .filter(|resource| resource.fence.scope == resource_scope)
        {
            let result = sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET operation_kind = $5,
                        updated_at = clock_timestamp()
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token = $3
                    AND generation = $4
                    AND reclaim_after = 'infinity'::timestamptz",
            )
            .bind(&resource.fence.scope)
            .bind(&resource.fence.key)
            .bind(self.token)
            .bind(resource.generation)
            .bind(marker_operation_kind)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() != 1 {
                return Err(MutationLeaseError::Lost);
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// A compensation DELETE may already be in flight before terminal cleanup
    /// can classify the namespace. Its durable marker takes precedence over
    /// the ledger's (necessarily unproven) adopted classification.
    pub(crate) async fn has_retained_namespace_fence(&self) -> Result<bool, MutationLeaseError> {
        for resource in self
            .resources
            .iter()
            .filter(|resource| resource.fence.scope == "kubernetes_namespace")
        {
            let retained: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM external_resource_mutation_leases
                     WHERE resource_scope = $1 AND resource_key = $2
                       AND owner_token = $3 AND generation = $4
                       AND operation_kind = $5
                       AND reclaim_after = 'infinity'::timestamptz
                )",
            )
            .bind(&resource.fence.scope)
            .bind(&resource.fence.key)
            .bind(self.token)
            .bind(resource.generation)
            .bind(RETAINED_DEPLOYMENT_NAMESPACE_OPERATION)
            .fetch_one(&self.pool)
            .await?;
            if retained {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Fail-closed fallback when the full retained-marker write could not be
    /// persisted (Codex P1): relabel the namespace fence rows so
    /// [`reconcile_orphaned_deployment_apply_leases`] — which joins on
    /// `operation_kind = 'deployment_apply'` — can never convert the
    /// pre-armed infinite fence into the bounded 360 s reclaim window while
    /// the namespace DELETE is still in flight. Unlike
    /// [`Self::retain_resource_scope_under_marker`] this skips the app
    /// deployment-lane lock (which may itself be the failing step) and only
    /// performs the durable relabel + poison, retried by the caller. The
    /// label is the same retained marker on purpose: the retained-fence
    /// reconciler then releases it exactly when the namespace is observed
    /// gone — safe in both the fallback and the normal path — while a
    /// never-reconciled special label would wedge the name permanently.
    pub async fn relabel_namespace_fence_fail_closed(
        &self,
        resource_scope: &str,
        marker_operation_kind: &str,
    ) -> Result<(), MutationLeaseError> {
        let mut tx = self.pool.begin().await?;
        for resource in self
            .resources
            .iter()
            .filter(|resource| resource.fence.scope == resource_scope)
        {
            let result = sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET operation_kind = $5,
                        reclaim_after = 'infinity'::timestamptz,
                        updated_at = clock_timestamp()
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token = $3
                    AND generation = $4",
            )
            .bind(&resource.fence.scope)
            .bind(&resource.fence.key)
            .bind(self.token)
            .bind(resource.generation)
            .bind(marker_operation_kind)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() != 1 {
                return Err(MutationLeaseError::Lost);
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// Stop renewal after a provider future has returned, but preserve the
    /// existing quarantine before this exact app/resource generation may be
    /// reclaimed. This converts any pre-send infinite ambiguity fence back to
    /// the same bounded quarantine used by ordinary canceled provider calls.
    /// Bounded retries: this write is the durable no-delete resolution for
    /// `OwnedRewritten` / `DeleteNotIssued` outcomes — losing it to a
    /// transient database error would leave the pre-armed infinite namespace
    /// fence for the retained-fence reconciler to settle (Devin, round 7).
    pub async fn release_after_provider_quarantine(mut self) -> Result<(), MutationLeaseError> {
        self.stop_heartbeat();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let outcome: Result<(), MutationLeaseError> = async {
                let mut tx = self.pool.begin().await?;
                crate::deploy::lock_app_deployment_lane(&mut tx, self.app_id).await?;
                let bounded = bound_resource_scope_for_reclaim(
                    &mut tx,
                    self.token,
                    &self.resources,
                    "kubernetes_namespace",
                )
                .await?;
                if bounded == 0 {
                    return Err(MutationLeaseError::Lost);
                }
                tx.commit().await?;
                Ok(())
            }
            .await;
            match outcome {
                Err(MutationLeaseError::Lost) => return Err(MutationLeaseError::Lost),
                Err(error) if attempt < 3 => {
                    tracing::warn!(
                        attempt,
                        error = %error,
                        "bounding failed-deployment mutation leases failed; retrying the durable no-delete resolution"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(250 * u64::from(attempt)))
                        .await;
                }
                outcome => return outcome,
            }
        }
    }

    /// Release a successful mutation when there is no other database
    /// publication to make.
    pub async fn finish(mut self) -> Result<(), MutationLeaseError> {
        self.stop_heartbeat();
        let mut tx = self.pool.begin().await?;
        crate::deploy::lock_app_deployment_lane(&mut tx, self.app_id).await?;
        self.finish_in_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }
}

impl Drop for AppMutationLease {
    fn drop(&mut self) {
        self.stop_heartbeat();
    }
}

/// Cancellation fallback for a committed `dns_hostname` infinity pre-arm
/// (cap#438). Held by the app-delete flow from before the arm commits until
/// the caller explicitly disarms it. A dropped request future runs no error
/// path, so without this the fence stays infinite forever and every retry
/// fails `claim()` with `Busy`. Drop bounds the exact rows this guard armed
/// back to the ordinary reclaim quarantine -- never releases them -- and
/// only while they are still the owner's token+generation.
pub struct ArmedDnsFenceGuard {
    pool: PgPool,
    token: Uuid,
    resources: Vec<ClaimedResource>,
    runtime: tokio::runtime::Handle,
    disarmed: bool,
}

impl ArmedDnsFenceGuard {
    /// The caller has taken responsibility for these fences: released them,
    /// or deliberately retained them for the reconciler. Do not bound.
    pub fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for ArmedDnsFenceGuard {
    fn drop(&mut self) {
        if self.disarmed || self.resources.is_empty() {
            return;
        }
        let pool = self.pool.clone();
        let token = self.token;
        let resources = std::mem::take(&mut self.resources);
        // Captured when the guard was created (inside the request's runtime):
        // Drop can run after the future's poll context is gone, and
        // Handle::current() would panic there.
        self.runtime.spawn(async move {
            match bound_dns_fences_after_cancel(&pool, token, &resources).await {
                Ok(bounded) if bounded > 0 => tracing::warn!(
                    bounded,
                    "cancelled app delete: bounded pre-armed DNS fences to the reclaim quarantine"
                ),
                Ok(_) => {}
                Err(error) => tracing::warn!(
                    error = %error,
                    error_code = "dns_fence_cancel_bound_failed",
                    "cancelled app delete: could not bound pre-armed DNS fences; the reconciler must release them"
                ),
            }
        });
    }
}

/// Bound (never clear) the guard's fenced rows: a still-infinite row owned by
/// this exact token+generation becomes claimable again after the ordinary
/// quarantine, which is the same fail-closed outcome as an ordinary cancelled
/// provider call.
async fn bound_dns_fences_after_cancel(
    pool: &PgPool,
    token: Uuid,
    resources: &[ClaimedResource],
) -> Result<u64, MutationLeaseError> {
    let mut tx = pool.begin().await?;
    let mut bounded = 0_u64;
    for resource in resources {
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = clock_timestamp()
                        + ($5::bigint * interval '1 second'),
                    updated_at = clock_timestamp()
              WHERE resource_scope = $1
                AND resource_key = $2
                AND owner_token = $3
                AND generation = $4
                AND reclaim_after = 'infinity'::timestamptz",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .bind(RECLAIM_QUARANTINE_SECONDS)
        .execute(&mut *tx)
        .await?;
        bounded += result.rows_affected();
    }
    tx.commit().await?;
    Ok(bounded)
}

/// A provider-resource owner not tied to a live app row.  This is used by
/// startup/periodic global reconciliation (for example an empty signed KBS
/// deny-set after the last app was deleted) and contends with app mutations
/// through the exact same resource rows.
pub struct ResourceMutationLease {
    pool: PgPool,
    token: Uuid,
    resources: Vec<ClaimedResource>,
    heartbeat: Option<tokio::task::JoinHandle<()>>,
    heartbeat_lost: watch::Receiver<bool>,
    _admission: OwnedSemaphorePermit,
}

impl ResourceMutationLease {
    fn stop_heartbeat(&mut self) {
        if let Some(task) = self.heartbeat.take() {
            task.abort();
        }
    }

    pub fn resource_generation(&self, fence: &ResourceFence) -> Option<i64> {
        self.resources
            .iter()
            .find(|resource| &resource.fence == fence)
            .map(|resource| resource.generation)
    }

    pub fn guard_provider<'a, F, T>(
        &'a self,
        future: F,
    ) -> impl Future<Output = Result<T, MutationLeaseError>> + 'a + use<'a, F, T>
    where
        F: Future<Output = T> + 'a,
        T: 'a,
    {
        guard_provider_future(self.heartbeat_lost.clone(), future)
    }

    pub async fn finish(mut self) -> Result<(), MutationLeaseError> {
        self.stop_heartbeat();
        let mut tx = self.pool.begin().await?;
        assert_current_resource_rows(&mut tx, self.token, &self.resources).await?;
        clear_resource_rows(&mut tx, self.token, &self.resources).await?;
        tx.commit().await?;
        Ok(())
    }
}

impl Drop for ResourceMutationLease {
    fn drop(&mut self) {
        self.stop_heartbeat();
    }
}

fn guard_provider_future<F, T>(
    mut heartbeat_lost: watch::Receiver<bool>,
    future: F,
) -> impl Future<Output = Result<T, MutationLeaseError>>
where
    F: Future<Output = T>,
{
    let mut future = Box::pin(future);
    async move {
        if *heartbeat_lost.borrow() {
            return Err(MutationLeaseError::Lost);
        }
        loop {
            tokio::select! {
                biased;
                changed = heartbeat_lost.changed() => {
                    if changed.is_err() || *heartbeat_lost.borrow() {
                        return Err(MutationLeaseError::Lost);
                    }
                }
                output = &mut future => return Ok(output),
            }
        }
    }
}

fn spawn_app_heartbeat(
    pool: PgPool,
    app_id: Uuid,
    token: Uuid,
    generation: i64,
    resources: Vec<ClaimedResource>,
    heartbeat_interval: Duration,
    renew_timeout: Duration,
) -> (tokio::task::JoinHandle<()>, watch::Receiver<bool>) {
    let (lost_tx, lost_rx) = watch::channel(false);
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(heartbeat_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The claim transaction already authored the first deadline.
        interval.tick().await;
        loop {
            interval.tick().await;
            if !matches!(
                tokio::time::timeout(
                    renew_timeout,
                    renew(&pool, app_id, token, generation, &resources),
                )
                .await,
                Ok(Ok(()))
            ) {
                let _ = lost_tx.send(true);
                return;
            }
        }
    });
    (heartbeat, lost_rx)
}

fn spawn_resource_heartbeat(
    pool: PgPool,
    token: Uuid,
    resources: Vec<ClaimedResource>,
    heartbeat_interval: Duration,
    renew_timeout: Duration,
) -> (tokio::task::JoinHandle<()>, watch::Receiver<bool>) {
    let (lost_tx, lost_rx) = watch::channel(false);
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(heartbeat_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            if !matches!(
                tokio::time::timeout(renew_timeout, renew_resources(&pool, token, &resources),)
                    .await,
                Ok(Ok(()))
            ) {
                let _ = lost_tx.send(true);
                return;
            }
        }
    });
    (heartbeat, lost_rx)
}

/// Claim only durable provider-resource generations.  Resource keys are
/// canonicalized by callers and sorted here so multi-resource claims cannot
/// invert row-lock order.
pub async fn claim_resources(
    state: &AppState,
    operation_kind: &str,
    operation_id: Uuid,
    mut resources: Vec<ResourceFence>,
) -> Result<ResourceMutationLease, MutationLeaseError> {
    let admission = state
        .admit_side_effect()
        .await
        .map_err(|_| MutationLeaseError::AdmissionClosed)?;
    resources.sort();
    resources.dedup();
    let token = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    let claimed_resources =
        claim_resource_rows(&mut tx, token, operation_kind, operation_id, resources).await?;
    tx.commit().await?;
    let (heartbeat, heartbeat_lost) = spawn_resource_heartbeat(
        state.db.clone(),
        token,
        claimed_resources.clone(),
        Duration::from_secs(HEARTBEAT_SECONDS),
        Duration::from_secs(RENEW_TIMEOUT_SECONDS),
    );
    Ok(ResourceMutationLease {
        pool: state.db.clone(),
        token,
        resources: claimed_resources,
        heartbeat: Some(heartbeat),
        heartbeat_lost,
        _admission: admission,
    })
}

/// Minimum spacing between busy-claim WARN lines, process-wide. Waiters
/// requeue every few seconds; one line per window is enough to name a holder.
const BUSY_CLAIM_LOG_INTERVAL: Duration = Duration::from_secs(30);
static BUSY_CLAIM_LOGGED_AT: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);

/// One live or quarantined owner blocking a claim.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct BusyFenceHolder {
    pub(crate) fence_scope: String,
    pub(crate) fence_key: String,
    pub(crate) operation_kind: Option<String>,
    pub(crate) operation_id: Option<Uuid>,
    pub(crate) generation: i64,
    /// False once renewal stopped: the owner is gone (or lost its lease) and
    /// only the reclaim quarantine still holds the row.
    pub(crate) heartbeat_live: bool,
    pub(crate) seconds_since_renewal: f64,
    /// `None` for a fence retained until explicit reconciliation.
    pub(crate) reclaimable_in_seconds: Option<f64>,
}

pub(crate) async fn busy_fence_holders(
    pool: &PgPool,
    app_id: Option<Uuid>,
    resources: &[ResourceFence],
) -> Result<Vec<BusyFenceHolder>, sqlx::Error> {
    let scopes: Vec<&str> = resources.iter().map(|fence| fence.scope.as_str()).collect();
    let keys: Vec<&str> = resources.iter().map(|fence| fence.key.as_str()).collect();
    sqlx::query_as(
        "SELECT resource_scope AS fence_scope,
                resource_key AS fence_key,
                operation_kind, operation_id, generation,
                COALESCE(locked_until > clock_timestamp(), false) AS heartbeat_live,
                EXTRACT(EPOCH FROM clock_timestamp() - updated_at)::float8
                    AS seconds_since_renewal,
                CASE WHEN reclaim_after = 'infinity'::timestamptz THEN NULL
                     ELSE EXTRACT(EPOCH FROM reclaim_after - clock_timestamp())::float8
                END AS reclaimable_in_seconds
           FROM external_resource_mutation_leases
          WHERE owner_token IS NOT NULL
            AND reclaim_after > clock_timestamp()
            AND (resource_scope, resource_key) IN (
                SELECT * FROM UNNEST($1::text[], $2::text[])
            )
         UNION ALL
         SELECT 'app' AS fence_scope,
                app_id::text AS fence_key,
                operation_kind, operation_id, generation,
                COALESCE(locked_until > clock_timestamp(), false) AS heartbeat_live,
                EXTRACT(EPOCH FROM clock_timestamp() - updated_at)::float8
                    AS seconds_since_renewal,
                CASE WHEN reclaim_after = 'infinity'::timestamptz THEN NULL
                     ELSE EXTRACT(EPOCH FROM reclaim_after - clock_timestamp())::float8
                END AS reclaimable_in_seconds
           FROM app_mutation_leases
          WHERE app_id = $3
            AND owner_token IS NOT NULL
            AND reclaim_after > clock_timestamp()",
    )
    .bind(scopes)
    .bind(keys)
    .bind(app_id)
    .fetch_all(pool)
    .await
}

/// Name the owners a `Busy` claim ran into, at WARN, at most once per
/// [`BUSY_CLAIM_LOG_INTERVAL`]. Diagnostic only: a failed lookup is ignored
/// and nothing here changes what the caller does with the `Busy` result.
pub(crate) async fn warn_claim_busy(
    pool: &PgPool,
    waiter: &'static str,
    waiting_operation_id: Uuid,
    app_id: Option<Uuid>,
    resources: &[ResourceFence],
) {
    let due = |logged_at: &Option<std::time::Instant>| {
        logged_at.is_none_or(|at| at.elapsed() >= BUSY_CLAIM_LOG_INTERVAL)
    };
    if !BUSY_CLAIM_LOGGED_AT.lock().is_ok_and(|at| due(&at)) {
        return;
    }
    let Ok(holders) = busy_fence_holders(pool, app_id, resources).await else {
        return;
    };
    if holders.is_empty() {
        return;
    }
    match BUSY_CLAIM_LOGGED_AT.lock() {
        Ok(mut logged_at) if due(&logged_at) => *logged_at = Some(std::time::Instant::now()),
        _ => return,
    }
    for holder in holders {
        tracing::warn!(
            waiter,
            %waiting_operation_id,
            fence_scope = %holder.fence_scope,
            fence_key = %holder.fence_key,
            holder_operation_kind = holder.operation_kind.as_deref().unwrap_or("unknown"),
            holder_operation_id = ?holder.operation_id,
            holder_generation = holder.generation,
            holder_heartbeat_live = holder.heartbeat_live,
            holder_seconds_since_renewal = holder.seconds_since_renewal,
            reclaimable_in_seconds = ?holder.reclaimable_in_seconds,
            error_code = "mutation_fence_busy",
            "mutation claim is waiting on an owned fence; the waiter requeues until it is released or reclaimable"
        );
    }
}

/// Test-only: forget the last busy-claim WARN, so a test asserting on that
/// line does not depend on which test logged within the previous window.
#[cfg(test)]
pub(crate) fn reset_busy_claim_log_window_for_tests() {
    *BUSY_CLAIM_LOGGED_AT.lock().expect("busy-claim log window") = None;
}

/// Sweep snapshot of every `kubernetes_namespace` lease.
///
/// Returns `(resource_key, generation, lease_held)`. `lease_held` is retained
/// ownership, not a live heartbeat: after renewal is lost, `locked_until`
/// expires while quarantine keeps `owner_token` through `reclaim_after`
/// (including `'infinity'`), because an accepted Kubernetes request may still
/// complete. A sweep that marks that window inactive treats the equal-generation
/// Secret as completed residue and can clear or delete it mid-completion.
/// The boolean is computed in SQL so an infinite `reclaim_after` is never
/// decoded into `chrono`.
pub(crate) async fn snapshot_namespace_mutation_leases(
    pool: &PgPool,
) -> Result<Vec<(String, i64, bool)>, sqlx::Error> {
    let leases: Vec<(String, i64, bool)> = sqlx::query_as(
        "SELECT resource_key, generation, \
                (owner_token IS NOT NULL AND reclaim_after > clock_timestamp()) \
           FROM external_resource_mutation_leases \
          WHERE resource_scope = 'kubernetes_namespace'",
    )
    .fetch_all(pool)
    .await?;
    Ok(leases)
}

/// Whether a desired-state stop/start is converging under a live app
/// mutation lease — the one mutation class that runs its Kubernetes
/// convergence with the app deployment lane released and then publishes a
/// terminal `apps` status (#95). Deployment acceptance paths consult this
/// under the lane so authority-snapshotted work is not accepted while that
/// publish is still pending. Worker-owned leases (deployment setup/apply,
/// including observation-only rollout watchers) are deliberately excluded:
/// supersession and the deployment busy checks own that contention, and any
/// future lane-released mutation kind must be added to this predicate.
/// Busy mirrors `claim`'s reclaimability complement, so anything claimable
/// is not busy.
pub(crate) async fn desired_state_mutation_in_progress(
    tx: &mut Transaction<'_, Postgres>,
    app_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM app_mutation_leases
              WHERE app_id = $1
                AND operation_kind = 'app_desired_state'
                AND owner_token IS NOT NULL
                AND reclaim_after > clock_timestamp()
         )",
    )
    .bind(app_id)
    .fetch_one(&mut **tx)
    .await
}

pub async fn claim(
    state: &AppState,
    app_id: Uuid,
    operation_kind: &str,
    operation_id: Uuid,
    allow_deleting: bool,
    mut resources: Vec<ResourceFence>,
) -> Result<AppMutationLease, MutationLeaseError> {
    let admission = state
        .admit_side_effect()
        .await
        .map_err(|_| MutationLeaseError::AdmissionClosed)?;
    resources.sort();
    resources.dedup();

    let token = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app_id).await?;
    let app_available: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM apps
              WHERE id = $1
                AND ($2 OR status <> 'deleting'::app_status_enum)
         )",
    )
    .bind(app_id)
    .bind(allow_deleting)
    .fetch_one(&mut *tx)
    .await?;
    if !app_available {
        return Err(MutationLeaseError::AppUnavailable);
    }

    sqlx::query(
        "INSERT INTO app_mutation_leases(app_id)
         VALUES ($1)
         ON CONFLICT (app_id) DO NOTHING",
    )
    .bind(app_id)
    .execute(&mut *tx)
    .await?;
    let generation: Option<i64> = sqlx::query_scalar(
        "UPDATE app_mutation_leases
            SET generation = generation + 1,
                owner_token = $2,
                operation_kind = $3,
                operation_id = $4,
                locked_until = clock_timestamp()
                    + ($5::bigint * interval '1 second'),
                reclaim_after = clock_timestamp()
                    + (($5 + $6)::bigint * interval '1 second'),
                updated_at = clock_timestamp()
          WHERE app_id = $1
            AND (owner_token IS NULL OR reclaim_after <= clock_timestamp())
        RETURNING generation",
    )
    .bind(app_id)
    .bind(token)
    .bind(operation_kind)
    .bind(operation_id)
    .bind(LEASE_SECONDS)
    .bind(RECLAIM_QUARANTINE_SECONDS)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(generation) = generation else {
        return Err(MutationLeaseError::Busy);
    };

    let claimed_resources =
        claim_resource_rows(&mut tx, token, operation_kind, operation_id, resources).await?;
    tx.commit().await?;

    let (heartbeat, heartbeat_lost) = spawn_app_heartbeat(
        state.db.clone(),
        app_id,
        token,
        generation,
        claimed_resources.clone(),
        Duration::from_secs(HEARTBEAT_SECONDS),
        Duration::from_secs(RENEW_TIMEOUT_SECONDS),
    );

    Ok(AppMutationLease {
        pool: state.db.clone(),
        app_id,
        token,
        generation,
        resources: claimed_resources,
        heartbeat: Some(heartbeat),
        heartbeat_lost,
        _admission: admission,
    })
}

async fn claim_resource_rows(
    tx: &mut Transaction<'_, Postgres>,
    token: Uuid,
    operation_kind: &str,
    operation_id: Uuid,
    resources: Vec<ResourceFence>,
) -> Result<Vec<ClaimedResource>, MutationLeaseError> {
    let mut claimed_resources = Vec::with_capacity(resources.len());
    for fence in resources {
        sqlx::query(
            "INSERT INTO external_resource_mutation_leases(resource_scope, resource_key)
             VALUES ($1, $2)
             ON CONFLICT (resource_scope, resource_key) DO NOTHING",
        )
        .bind(&fence.scope)
        .bind(&fence.key)
        .execute(&mut **tx)
        .await?;
        let resource_generation: Option<i64> = sqlx::query_scalar(
            "UPDATE external_resource_mutation_leases
                SET generation = generation + 1,
                    owner_token = $3,
                    operation_kind = $4,
                    operation_id = $5,
                    locked_until = clock_timestamp()
                        + ($6::bigint * interval '1 second'),
                    reclaim_after = clock_timestamp()
                        + (($6 + $7)::bigint * interval '1 second'),
                    updated_at = clock_timestamp()
              WHERE resource_scope = $1
                AND resource_key = $2
                AND (owner_token IS NULL OR reclaim_after <= clock_timestamp())
            RETURNING generation",
        )
        .bind(&fence.scope)
        .bind(&fence.key)
        .bind(token)
        .bind(operation_kind)
        .bind(operation_id)
        .bind(LEASE_SECONDS)
        .bind(RECLAIM_QUARANTINE_SECONDS)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(resource_generation) = resource_generation else {
            return Err(MutationLeaseError::Busy);
        };
        claimed_resources.push(ClaimedResource {
            fence,
            generation: resource_generation,
        });
    }
    Ok(claimed_resources)
}

async fn renew(
    pool: &PgPool,
    app_id: Uuid,
    token: Uuid,
    generation: i64,
    resources: &[ClaimedResource],
) -> Result<(), MutationLeaseError> {
    let mut tx = pool.begin().await?;
    let app = sqlx::query(
        "UPDATE app_mutation_leases
            SET locked_until = clock_timestamp()
                    + ($4::bigint * interval '1 second'),
                reclaim_after = clock_timestamp()
                    + (($4 + $5)::bigint * interval '1 second'),
                updated_at = clock_timestamp()
          WHERE app_id = $1
            AND owner_token = $2
            AND generation = $3
            AND locked_until > clock_timestamp()",
    )
    .bind(app_id)
    .bind(token)
    .bind(generation)
    .bind(LEASE_SECONDS)
    .bind(RECLAIM_QUARANTINE_SECONDS)
    .execute(&mut *tx)
    .await?;
    if app.rows_affected() != 1 {
        return Err(MutationLeaseError::Lost);
    }
    for resource in resources {
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp()
                        + ($5::bigint * interval '1 second'),
                    reclaim_after = CASE
                        WHEN reclaim_after = 'infinity'::timestamptz
                            THEN reclaim_after
                        ELSE clock_timestamp()
                            + (($5 + $6)::bigint * interval '1 second')
                    END,
                    updated_at = clock_timestamp()
              WHERE resource_scope = $1
                AND resource_key = $2
                AND owner_token = $3
                AND generation = $4
                AND locked_until > clock_timestamp()",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .bind(LEASE_SECONDS)
        .bind(RECLAIM_QUARANTINE_SECONDS)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(MutationLeaseError::Lost);
        }
    }
    tx.commit().await?;
    Ok(())
}

async fn renew_resources(
    pool: &PgPool,
    token: Uuid,
    resources: &[ClaimedResource],
) -> Result<(), MutationLeaseError> {
    let mut tx = pool.begin().await?;
    for resource in resources {
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp()
                        + ($5::bigint * interval '1 second'),
                    reclaim_after = CASE
                        WHEN reclaim_after = 'infinity'::timestamptz
                            THEN reclaim_after
                        ELSE clock_timestamp()
                            + (($5 + $6)::bigint * interval '1 second')
                    END,
                    updated_at = clock_timestamp()
              WHERE resource_scope = $1
                AND resource_key = $2
                AND owner_token = $3
                AND generation = $4
                AND locked_until > clock_timestamp()",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .bind(LEASE_SECONDS)
        .bind(RECLAIM_QUARANTINE_SECONDS)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(MutationLeaseError::Lost);
        }
    }
    tx.commit().await?;
    Ok(())
}

async fn assert_current_resource_rows(
    tx: &mut Transaction<'_, Postgres>,
    token: Uuid,
    resources: &[ClaimedResource],
) -> Result<(), MutationLeaseError> {
    for resource in resources {
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM external_resource_mutation_leases
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token = $3
                    AND generation = $4
                    AND locked_until > clock_timestamp()
             )",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .fetch_one(&mut **tx)
        .await?;
        if !current {
            return Err(MutationLeaseError::Lost);
        }
    }
    Ok(())
}

async fn clear_resource_rows(
    tx: &mut Transaction<'_, Postgres>,
    token: Uuid,
    resources: &[ClaimedResource],
) -> Result<(), MutationLeaseError> {
    for resource in resources {
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE resource_scope = $1
                AND resource_key = $2
                AND owner_token = $3
                AND generation = $4",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .execute(&mut **tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(MutationLeaseError::Lost);
        }
    }
    Ok(())
}

async fn bound_resource_scope_for_reclaim(
    tx: &mut Transaction<'_, Postgres>,
    token: Uuid,
    resources: &[ClaimedResource],
    resource_scope: &str,
) -> Result<usize, MutationLeaseError> {
    let mut bounded = 0usize;
    for resource in resources
        .iter()
        .filter(|resource| resource.fence.scope == resource_scope)
    {
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = locked_until
                        + ($5::bigint * interval '1 second')
              WHERE resource_scope = $1
                AND resource_key = $2
                AND owner_token = $3
                AND generation = $4",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .bind(RECLAIM_QUARANTINE_SECONDS)
        .execute(&mut **tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(MutationLeaseError::Lost);
        }
        bounded += 1;
    }
    Ok(bounded)
}

/// Repair an exact deployment apply whose worker no longer owns either lease.
/// Only its infinitely poisoned Kubernetes namespace is changed; app and
/// other provider rows retain their normal finite reclaim deadlines.
pub async fn reconcile_orphaned_deployment_apply_leases(
    pool: &PgPool,
) -> Result<u64, MutationLeaseError> {
    let resources = sqlx::query(
        "UPDATE external_resource_mutation_leases AS resource
            SET reclaim_after = resource.locked_until
                    + ($1::bigint * interval '1 second')
           FROM app_mutation_leases AS app,
                deployment_apply_jobs AS job,
                deployments AS deployment
          WHERE app.operation_kind = 'deployment_apply'
            AND app.operation_id = job.deployment_id
            AND app.owner_token IS NOT NULL
            AND job.app_id = app.app_id
            AND deployment.id = job.deployment_id
            AND deployment.app_id = job.app_id
            AND deployment.org_id = job.org_id
            AND app.locked_until <= clock_timestamp()
            AND (
                (
                    job.state IN ('completed', 'failed')
                    AND deployment.status = 'failed'::deploy_status_enum
                )
                OR (
                    job.state IN ('pending', 'running')
                    AND deployment.status IN (
                        'pending'::deploy_status_enum,
                        'applying'::deploy_status_enum,
                        'watching'::deploy_status_enum
                    )
                    AND (
                        job.lock_token IS NULL
                        OR job.locked_until <= clock_timestamp()
                    )
                )
            )
            AND resource.resource_scope = 'kubernetes_namespace'
            AND resource.owner_token = app.owner_token
            AND resource.operation_kind = app.operation_kind
            AND resource.operation_id = app.operation_id
            AND resource.reclaim_after = 'infinity'::timestamptz",
    )
    .bind(RECLAIM_QUARANTINE_SECONDS)
    .execute(pool)
    .await?;
    Ok(resources.rows_affected())
}

/// The operation kind the custom-domain verify path claims; shared by the
/// route, the reconciler, and tests so the literal cannot drift.
pub(crate) const CUSTOM_DOMAIN_SET_OPERATION: &str = "custom_domain_set";

/// Bound custom-domain namespace fences whose own renewal clock has
/// lapsed. Selection is by the FENCE row's expired `locked_until`, not a
/// join against the app lease: a later operation (deployment setup) can
/// replace an expired app lease without claiming the namespace fence, and
/// a join would then lose the orphan forever (Devin review on this PR).
/// A fence whose owner lease is still live is excluded explicitly; the
/// quarantine window runs from repair time (`GREATEST`), so a freshly
/// orphaned fence gets the full ordinary quarantine rather than an
/// already-past deadline.
///
/// A `custom_domain_set` verify that armed the infinite
/// `kubernetes_namespace` fence (the pre-F-C code) and then lost its
/// request — cancelled at the hosted proxy while the restarted pod sat
/// locked in password mode — left the fence orphaned with no reclaim
/// window: every later deploy, verify, or delete on that app answered
/// `mutation_fence_busy` forever, because the deployment-apply repair loop
/// joins on `operation_kind = 'deployment_apply'` and so never touched
/// these rows. The domain-only reapply writes only generation-CAS'd,
/// idempotent Kubernetes objects and never deletes the namespace, so
/// elapsed lease expiry IS authority to re-bound the fence to the ordinary
/// reclaim quarantine — the same reasoning the deployment loop applies to
/// a crashed worker's pre-arm rows (the deliberately retained
/// namespace-delete markers are labeled differently and stay infinite).
///
/// This is also the repair for apps wedged by the old behavior: once this
/// ships, their expired fences are bounded on the next reconciler tick
/// without manual database action.
/// The non-delete `dns_hostname` operation kinds whose stranded fences
/// [`reconcile_stranded_non_delete_dns_fences`] repairs: the app-create arm
/// (`routes/apps.rs`), the deployment-setup arm, and the deployment-cleanup
/// arm. Shared by the loop and its tests so the closed list cannot drift.
/// `app_delete` is deliberately absent: a delete fence resolves only through
/// #440's provider-level re-issue sweep (a late destructive DNS delete must
/// never time-reclaim into a new owner's records). A future operation kind
/// that arms a `dns_hostname` fence outside app delete must opt in here
/// deliberately — and only if its provider call is an idempotent ensure
/// like `ensure_dns_pair`, never a destructive delete.
pub(crate) const DNS_HOSTNAME_RECLAIMABLE_OPERATION_KINDS: &[&str] =
    &["app_create_dns", "deployment_setup", "deployment_cleanup"];

/// Bound non-delete `dns_hostname` fences whose owner is gone (cap#442).
///
/// Three sites arm `dns_hostname` fences to `reclaim_after = 'infinity'`
/// outside app delete: the create flow's pre-provider arm, the setup job's
/// arm, and the cleanup job's arm. A dropped request or a dead worker
/// leaves the row at infinity, and each site's deliberate fail-closed
/// error path RETAINS to infinity too — while `claim()` only reclaims
/// rows whose `reclaim_after` has elapsed, so an infinite row wedges the
/// hostname (and the job's own retry loop) until manual database action.
/// `#440`'s sweep covers only `app_delete` rows, and every other repair
/// loop selects `kubernetes_namespace`.
///
/// This loop is the sibling of [`reconcile_orphaned_custom_domain_fences`]
/// for those three kinds: it selects rows whose fence clock has lapsed and
/// whose owner lease is not live (the same NOT EXISTS guard), and bounds
/// `reclaim_after` to the ordinary reclaim quarantine — never clears the
/// row: owner token, generation, and operation stay, so the next `claim()`
/// takes over the generation CAS. The statement's own WHERE is the
/// compare-and-swap: a row is selected once. The bound is authoritative
/// because all three kinds only ever issue `ensure_dns_pair` — an
/// idempotent, non-destructive ensure — so after the lease expiry plus
/// the quarantine window no provider request of the dead owner is pending
/// (the same margin the crate's quarantine gives a cancelled Kubernetes
/// call and #440's cancel guard gives a cancelled delete).
///
/// Pure database work: it shares the `"orphan-lease-repair"` tick with the
/// other two loops and never needs its own task.
pub async fn reconcile_stranded_non_delete_dns_fences(
    pool: &PgPool,
) -> Result<u64, MutationLeaseError> {
    let resources = sqlx::query(
        "UPDATE external_resource_mutation_leases AS resource
            SET reclaim_after = GREATEST(resource.locked_until, clock_timestamp())
                    + ($1::bigint * interval '1 second'),
                updated_at = clock_timestamp()
          WHERE resource.resource_scope = 'dns_hostname'
            AND resource.operation_kind = ANY($2::text[])
            AND resource.reclaim_after = 'infinity'::timestamptz
            AND resource.locked_until <= clock_timestamp()
            AND NOT EXISTS (
                SELECT 1
                  FROM app_mutation_leases AS app
                 WHERE app.owner_token = resource.owner_token
                   AND app.locked_until > clock_timestamp()
            )",
    )
    .bind(RECLAIM_QUARANTINE_SECONDS)
    .bind(DNS_HOSTNAME_RECLAIMABLE_OPERATION_KINDS.to_vec())
    .execute(pool)
    .await?;
    Ok(resources.rows_affected())
}

pub async fn reconcile_orphaned_custom_domain_fences(
    pool: &PgPool,
) -> Result<u64, MutationLeaseError> {
    let resources = sqlx::query(
        "UPDATE external_resource_mutation_leases AS resource
            SET reclaim_after = GREATEST(resource.locked_until, clock_timestamp())
                    + ($1::bigint * interval '1 second'),
                updated_at = clock_timestamp()
          WHERE resource.resource_scope = 'kubernetes_namespace'
            AND resource.operation_kind = $2
            AND resource.reclaim_after = 'infinity'::timestamptz
            AND resource.locked_until <= clock_timestamp()
            AND NOT EXISTS (
                SELECT 1
                  FROM app_mutation_leases AS app
                 WHERE app.owner_token = resource.owner_token
                   AND app.locked_until > clock_timestamp()
            )",
    )
    .bind(RECLAIM_QUARANTINE_SECONDS)
    .bind(CUSTOM_DOMAIN_SET_OPERATION)
    .execute(pool)
    .await?;
    Ok(resources.rows_affected())
}

/// Periodic repair for stranded app-delete DNS fences (cap#438).
///
/// A delete request cancelled between the infinity pre-arm and the release
/// leaves the app's `dns_hostname` fences owned with no reclaim deadline.
/// Every later destroy then fails `claim()` with `Busy`, so no request can
/// ever reach the release that would clear them. This sweep resolves the
/// owning app by the fence's immutable `operation_id` (never by hostname: a
/// replacement app can reuse the name after the original destroy finished)
/// and re-issues the idempotent app-scoped DNS delete for an app that is
/// still `deleting`, then CAS-releases the exact row. A vanished app row needs
/// no provider work -- its records are unreachable and a same-name replacement
/// is never touched. A live app is never touched either: its records are not
/// ours to delete. The sweep re-issues only the app-scoped delete; provider
/// records with no local `dns_records` row (a lost create response) are removed
/// by the retried destroy's `delete_managed_dns_pair_by_hostname` call, which is
/// also the only path that can complete the deletion this fence blocks. An
/// app_delete fence is only selected once its owner's lease has expired; a live
/// owner still renews `locked_until` and is left alone.
pub async fn release_stranded_dns_delete_fences(
    state: &AppState,
) -> Result<u64, MutationLeaseError> {
    let dns = state.dns.clone();
    let db = state.db.clone();
    let http_client = state.http_client.clone();
    release_stranded_dns_delete_fences_with(&state.db, dns.is_some(), move |app_id| {
        let db = db.clone();
        let http_client = http_client.clone();
        let dns = dns.clone();
        async move {
            crate::dns::delete_all_dns_records_for_app(&db, &http_client, dns.as_ref(), app_id)
                .await
        }
    })
    .await
}

async fn release_stranded_dns_delete_fences_with<F, Fut>(
    pool: &PgPool,
    dns_configured: bool,
    delete_dns: F,
) -> Result<u64, MutationLeaseError>
where
    F: Fn(Uuid) -> Fut,
    Fut: Future<Output = Result<(), crate::dns::DnsError>>,
{
    if !dns_configured {
        // The delete flow only arms this scope when DNS is configured. With
        // no provider client there is no app-scoped delete to re-issue, so
        // leave the fences for an operator rather than releasing a scope we
        // cannot reconcile.
        return Ok(0);
    }
    let stranded: Vec<(String, Uuid, i64, Uuid)> = sqlx::query_as(
        "SELECT resource_key, owner_token, generation, operation_id
           FROM external_resource_mutation_leases
          WHERE resource_scope = 'dns_hostname'
            AND reclaim_after = 'infinity'::timestamptz
            AND owner_token IS NOT NULL
            AND operation_kind = 'app_delete'
            AND operation_id IS NOT NULL
            AND locked_until <= clock_timestamp()
          ORDER BY random()
          LIMIT 20",
    )
    .fetch_all(pool)
    .await?;
    let mut released = 0_u64;
    for (hostname, owner_token, generation, operation_id) in stranded {
        // Resolve the app by the fence's immutable operation id, never by
        // hostname: after the original destroy finished, a replacement app can
        // claim the same name, and an app-scoped DNS delete against that
        // replacement would remove records this fence never owned. A missing
        // original row means the fence's owner is gone: release the fence
        // without any provider work.
        let status: Option<String> =
            sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
                .bind(operation_id)
                .fetch_optional(pool)
                .await?;
        match status.as_deref() {
            None => {}
            Some("deleting") => {
                if let Err(error) = delete_dns(operation_id).await {
                    tracing::warn!(
                        hostname = %hostname,
                        error = %error,
                        error_code = "stranded_dns_fence_delete_failed",
                        "stranded DNS fence: app-scoped DNS delete failed; retaining the fence"
                    );
                    continue;
                }
            }
            Some(_) => continue,
        }
        // Exactly-once CAS on the observed owner: a fence another request
        // reclaimed first is not ours to touch.
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE resource_scope = 'dns_hostname'
                AND resource_key = $1
                AND owner_token = $2
                AND generation = $3
                AND reclaim_after = 'infinity'::timestamptz",
        )
        .bind(&hostname)
        .bind(owner_token)
        .bind(generation)
        .execute(pool)
        .await?;
        if result.rows_affected() == 1 {
            released += 1;
            tracing::info!(
                hostname = %hostname,
                "released stranded dns_hostname delete fence after reconciliation"
            );
        }
    }
    Ok(released)
}

/// Release retained-namespace fences whose Kubernetes namespace has since
/// been confirmed gone. A failed apply whose namespace delete was issued but
/// not confirmed complete retains its `kubernetes_namespace` fence under
/// [`RETAINED_DEPLOYMENT_NAMESPACE_OPERATION`] (fail closed), and an app
/// delete whose provider call errored after arming retains the same fence
/// under `operation_kind = 'app_delete'` (cap#336). Without this loop either
/// fence stays infinite forever and every later mutation of the namespace
/// name — redeploy or app delete — is rejected as `Busy` even after
/// Kubernetes finishes the deletion.
///
/// For every expired retained fence the Kubernetes API is asked whether the
/// namespace still exists. An observed 404 authorizes the release: the exact
/// owner/generation/marker row is cleared with a compare-and-swap that also
/// requires the fence to still be expired, so a snapshot taken before the
/// (potentially slow) GET cannot authorize the release. A GET error or a
/// still-deleting namespace retains the fence. A live, not-deleting
/// namespace retries the pinned delete only while it still classifies as
/// the retained generation's — or as one of the generations the marker's
/// deployment durably recorded (`namespace_fence_generations`; Codex P2,
/// #260 review round 5) — CAP-created namespace. A namespace that is live
/// but no longer classifies as any of those (external annotation rewrite,
/// or a same-named replacement) is released on a FRESH bounded
/// reclaim deadline instead — a 404 can never occur for it and the settle
/// margin proves no deletion is in flight (see
/// [`bound_stranded_foreign_namespace_fence`]); an operator can reclaim it
/// after that quarantine. An `app_delete` fence keeps the live/Terminating
/// arm retain-only: its delete's object preconditions were never recorded,
/// so no live object can be proven to be the one it targeted and a 404 is
/// the only safe release. The app owner row — re-resolved inside
/// the release transaction, after the GET — is cleared with the same
/// generation/expiry/no-remaining-resource guard the documented operator
/// path uses, and only when a live app row still owns the namespace name,
/// under that app's deployment-lane advisory lock (the same first lock
/// `claim`/`finish` take). Multiple API replicas may run this concurrently —
/// the CAS makes the release exactly-once and harmless to race.
pub async fn release_retained_deployment_namespace_fences(
    pool: &PgPool,
    client: &kube::Client,
) -> Result<u64, MutationLeaseError> {
    let retained = select_expired_retained_namespace_fences(pool).await?;
    if retained.is_empty() {
        return Ok(0);
    }
    release_retained_deployment_namespace_fences_with(pool, client.clone()).await
}

/// Expired retained namespace fences to probe this pass, oldest probe
/// cursor first. `updated_at` is that cursor (cap#240): a pass stamps it
/// only when it actually starts a probe, and restores the previous value
/// if the stamp itself consumes the remaining sequence. The stamp claims the
/// selected value with a compare-and-swap and parks it in the future for
/// the batch budget, so a second replica holding this same snapshot skips
/// that fence, and a replica that selects afterwards does not see it until
/// the probe returns or the claim expires (cap#373). Fences that are not
/// started stay older and are resumed next pass. A pass that still has a
/// full reconciliation sequence when its next wave is polled starts that
/// concurrent wave; scheduling delay may start fewer, so the bound is not
/// `ceil(n / fair_page)`. `app_delete` fences are selected alongside the
/// retained-apply marker (cap#336): the delete path arms the same infinite
/// fence before its namespace DELETE and a provider error strands it
/// identically.
async fn select_expired_retained_namespace_fences(
    pool: &PgPool,
) -> Result<
    Vec<(
        Uuid,
        String,
        Uuid,
        i64,
        String,
        chrono::DateTime<chrono::Utc>,
    )>,
    MutationLeaseError,
> {
    Ok(sqlx::query_as(
        "SELECT resource.owner_token, resource.resource_key, resource.operation_id, resource.generation,
                resource.operation_kind, resource.updated_at
           FROM external_resource_mutation_leases AS resource
          WHERE resource.resource_scope = 'kubernetes_namespace'
            AND resource.operation_kind IN ($1, 'app_delete')
            AND resource.reclaim_after = 'infinity'::timestamptz
            AND resource.locked_until <= clock_timestamp()
            AND resource.updated_at <= clock_timestamp()
          ORDER BY resource.updated_at ASC, resource.resource_key ASC",
    )
    .bind(RETAINED_DEPLOYMENT_NAMESPACE_OPERATION)
    .fetch_all(pool)
    .await?)
}

/// Move a fence we are about to probe behind fences this pass will not
/// start, and hide it from other replicas until the claim expires.
/// Returns the stamped `updated_at` so a stamp that consumes the
/// reconciliation sequence can be undone, and so the caller can drop the
/// claim when the probe returns. The compare-and-swap stays on the expired
/// retained row and on the `updated_at` this replica selected, so a
/// release, a renew, or another replica that already claimed this cursor
/// is left alone and the caller skips the probe. The new cursor is in the
/// future by `claim_secs` (the batch budget). Selection ignores a future
/// cursor, so a replica that loads its snapshot after this stamp does not
/// re-probe the fence while the claim is in flight (cap#373). `locked_until`
/// is not touched: the settle margin that bounds a foreign namespace reads it.
#[allow(clippy::too_many_arguments)]
async fn stamp_retained_fence_probe(
    pool: &PgPool,
    namespace: &str,
    owner_token: Uuid,
    generation: i64,
    operation_id: Uuid,
    operation_kind: &str,
    previous_updated_at: chrono::DateTime<chrono::Utc>,
    claim_secs: i64,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, MutationLeaseError> {
    Ok(sqlx::query_scalar(
        "UPDATE external_resource_mutation_leases
            SET updated_at = clock_timestamp()
                    + ($7::bigint * interval '1 second')
          WHERE resource_scope = 'kubernetes_namespace'
            AND resource_key = $1
            AND owner_token = $2
            AND generation = $3
            AND operation_id = $4
            AND operation_kind = $5
            AND reclaim_after = 'infinity'::timestamptz
            AND locked_until <= clock_timestamp()
            AND updated_at = $6
            AND updated_at <= clock_timestamp()
        RETURNING updated_at",
    )
    .bind(namespace)
    .bind(owner_token)
    .bind(generation)
    .bind(operation_id)
    .bind(operation_kind)
    .bind(previous_updated_at)
    .bind(claim_secs)
    .fetch_optional(pool)
    .await?)
}

/// Put a probe cursor back where the select found it. Only the value this
/// pass just stamped is restored, so a concurrent writer that moved the
/// cursor further is left alone. A zero-row update means the fence was
/// released or renewed; there is nothing to probe.
#[allow(clippy::too_many_arguments)]
async fn restore_retained_fence_probe_cursor(
    pool: &PgPool,
    namespace: &str,
    owner_token: Uuid,
    generation: i64,
    operation_id: Uuid,
    operation_kind: &str,
    previous_updated_at: chrono::DateTime<chrono::Utc>,
    stamped_updated_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), MutationLeaseError> {
    sqlx::query(
        "UPDATE external_resource_mutation_leases
            SET updated_at = $7
          WHERE resource_scope = 'kubernetes_namespace'
            AND resource_key = $1
            AND owner_token = $2
            AND generation = $3
            AND operation_id = $4
            AND operation_kind = $5
            AND reclaim_after = 'infinity'::timestamptz
            AND locked_until <= clock_timestamp()
            AND updated_at = $6",
    )
    .bind(namespace)
    .bind(owner_token)
    .bind(generation)
    .bind(operation_id)
    .bind(operation_kind)
    .bind(stamped_updated_at)
    .bind(previous_updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Drop an in-flight probe claim so the fence is selectable again and
/// sorts behind fences this pass did not start. Only the future cursor
/// this pass stamped is moved, so a peer that claimed the row after the
/// claim expired is left alone. A zero-row update means the fence was
/// released; the release already wrote its own `updated_at`.
#[allow(clippy::too_many_arguments)]
async fn clear_retained_fence_probe_claim(
    pool: &PgPool,
    namespace: &str,
    owner_token: Uuid,
    generation: i64,
    operation_id: Uuid,
    operation_kind: &str,
    stamped_updated_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), MutationLeaseError> {
    sqlx::query(
        "UPDATE external_resource_mutation_leases
            SET updated_at = clock_timestamp()
          WHERE resource_scope = 'kubernetes_namespace'
            AND resource_key = $1
            AND owner_token = $2
            AND generation = $3
            AND operation_id = $4
            AND operation_kind = $5
            AND reclaim_after = 'infinity'::timestamptz
            AND updated_at = $6",
    )
    .bind(namespace)
    .bind(owner_token)
    .bind(generation)
    .bind(operation_id)
    .bind(operation_kind)
    .bind(stamped_updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Retry the UID+resourceVersion-pinned namespace DELETE for a retained
/// fence whose namespace is still live and still classifies as the failed
/// generation's CAP-created namespace. Returns true only when absence is
/// positively confirmed (the DELETE raced to 404, or it was accepted and a
/// bounded re-probe observed 404); every other outcome keeps the caller's
/// fence retained for the next cycle. The preconditions come from the same
/// fresh GET that passed the ownership classification, so the retry can
/// only ever target THAT object — never a same-named replacement, and
/// never a same-UID object another writer has since modified.
async fn retry_retained_namespace_delete(
    api: &kube::Api<k8s_openapi::api::core::v1::Namespace>,
    namespace: &str,
    uid: String,
    resource_version: String,
    window: ProbeWindow,
) -> bool {
    match tokio::time::timeout_at(
        window.follow_up_deadline(),
        api.delete(
            namespace,
            &kube::api::DeleteParams {
                preconditions: Some(kube::api::Preconditions {
                    uid: Some(uid),
                    resource_version: Some(resource_version),
                }),
                ..kube::api::DeleteParams::default()
            },
        ),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(kube::Error::Api(error))) if error.code == 404 => {
            // Raced to absence: nothing of ours remains.
            return true;
        }
        Ok(Err(error)) => {
            tracing::warn!(
                namespace = %namespace,
                error = %error,
                "retained-namespace fence reconciliation delete retry failed; retaining fence"
            );
            return false;
        }
        Err(_) => {
            tracing::warn!(
                namespace = %namespace,
                "retained-namespace fence reconciliation delete retry timed out; retaining fence"
            );
            return false;
        }
    }
    // The delete was accepted. Confirm absence within the probe budget;
    // a still-live object (Terminating under finalizers) retains the fence
    // and converges via the deletionTimestamp path on the next cycle.
    match tokio::time::timeout_at(window.follow_up_deadline(), api.get_opt(namespace)).await {
        Ok(Ok(None)) => true,
        Ok(Ok(Some(_))) => {
            tracing::info!(
                namespace = %namespace,
                "retained-namespace fence reconciliation delete accepted; awaiting observed 404"
            );
            false
        }
        Ok(Err(error)) => {
            tracing::warn!(
                namespace = %namespace,
                error = %error,
                "retained-namespace fence reconciliation cannot confirm delete; retaining fence"
            );
            false
        }
        Err(_) => {
            tracing::warn!(
                namespace = %namespace,
                "retained-namespace fence reconciliation absence probe timed out; retaining fence"
            );
            false
        }
    }
}

/// Testable core of [`release_retained_deployment_namespace_fences`]: the
/// Kubernetes observation is made through the supplied client, with the
/// production budget constants.
async fn release_retained_deployment_namespace_fences_with(
    pool: &PgPool,
    client: kube::Client,
) -> Result<u64, MutationLeaseError> {
    release_retained_deployment_namespace_fences_budgeted(
        pool,
        client,
        RETAINED_FENCE_BATCH_DEADLINE,
        RETAINED_NAMESPACE_PROBE_TIMEOUT,
        RETAINED_FENCE_RECONCILE_CONCURRENCY,
    )
    .await
}

/// Same as [`release_retained_deployment_namespace_fences_with`] with an
/// injectable budget so tests can exhaust a slow-probe pass in seconds.
/// Production callers pass the module constants.
async fn release_retained_deployment_namespace_fences_budgeted(
    pool: &PgPool,
    client: kube::Client,
    batch_budget: Duration,
    probe_timeout: Duration,
    concurrency: usize,
) -> Result<u64, MutationLeaseError> {
    let retained = select_expired_retained_namespace_fences(pool).await?;
    if retained.is_empty() {
        return Ok(0);
    }
    let api: kube::Api<k8s_openapi::api::core::v1::Namespace> = kube::Api::all(client);
    // Codex P2 bounded the pass so one slow namespace could not delay every
    // later fence. cap#240: that shared deadline itself starved later fences
    // when a slow prefix burned it. Start a probe only while a full
    // reconciliation sequence remains, and stamp `updated_at` so the next
    // pass resumes at the fences this pass did not start. Fast probes still
    // drain the whole set in one pass — there is no hard page cap.
    let window = ProbeWindow {
        batch_deadline: tokio::time::Instant::now() + batch_budget,
        probe_timeout,
        captured_deadline: None,
    };
    // A claim lasts the batch budget, measured from the stamp on the
    // Postgres clock. Selection ignores that future cursor. Kubernetes
    // calls are capped by the batch deadline, but the release transaction
    // can still be waiting on the deployment-lane lock after the claim
    // expires; a peer may then start a duplicate probe. The release
    // compare-and-swap still makes the clear exactly-once. The claim is
    // cleared when the probe returns; a crash leaves it until this
    // interval elapses. `locked_until` is not the claim.
    let claim_secs = i64::try_from(batch_budget.as_secs()).unwrap_or(i64::MAX);
    let results = {
        use futures::StreamExt as _;
        futures::stream::iter(retained)
            .map(
                |(
                    owner_token,
                    namespace,
                    operation_id,
                    generation,
                    operation_kind,
                    previous_updated_at,
                )| {
                    let api = api.clone();
                    let pool = pool.clone();
                    async move {
                        // cap#240 / cap#373: do not start a probe the shared
                        // deadline cannot give a full reconciliation sequence
                        // (GET, pinned DELETE, confirmation). Leaving
                        // `updated_at` untouched is what puts this fence ahead
                        // of the ones we do start, on the next pass. One
                        // remaining probe window is not that sequence: the
                        // GET would consume it and the DELETE would see an
                        // expired follow-up deadline, then the cursor clear
                        // would rotate a fence that never completed.
                        if !window.has_sequence_budget() {
                            tracing::debug!(
                                namespace = %namespace,
                                "retained-namespace fence deferred; batch deadline cannot cover the reconciliation sequence"
                            );
                            return Ok(false);
                        }
                        // Claim the cursor this replica selected. The stamp
                        // is in the future, so a peer that selects after it
                        // does not see this fence. A peer that already
                        // loaded the same snapshot loses the CAS and skips;
                        // the stream then pulls a later fence.
                        let Some(stamped_updated_at) = stamp_retained_fence_probe(
                            &pool,
                            &namespace,
                            owner_token,
                            generation,
                            operation_id,
                            &operation_kind,
                            previous_updated_at,
                            claim_secs,
                        )
                        .await?
                        else {
                            return Ok(false);
                        };
                        // The stamp is an await. If it consumed the sequence
                        // budget, put the cursor back and do not call
                        // reconcile — an expired timeout_at is not a probe,
                        // and a moved cursor would send this fence to the
                        // back of the queue.
                        if !window.has_sequence_budget() {
                            restore_retained_fence_probe_cursor(
                                &pool,
                                &namespace,
                                owner_token,
                                generation,
                                operation_id,
                                &operation_kind,
                                previous_updated_at,
                                stamped_updated_at,
                            )
                            .await?;
                            tracing::debug!(
                                namespace = %namespace,
                                "retained-namespace fence probe cursor restored; stamp consumed the reconciliation sequence"
                            );
                            return Ok(false);
                        }
                        // No await between this capture and the first GET.
                        // Follow-ups do not reuse it; see follow_up_deadline.
                        let window = ProbeWindow {
                            captured_deadline: Some(
                                tokio::time::Instant::now() + window.probe_timeout,
                            ),
                            ..window
                        };
                        let outcome = reconcile_one_retained_namespace(
                            &pool,
                            &api,
                            owner_token,
                            namespace.clone(),
                            operation_id,
                            generation,
                            &operation_kind,
                            window,
                        )
                        .await;
                        // Drop the in-flight claim so a retained fence is
                        // eligible next pass, behind fences this pass did
                        // not start. A release already cleared the owner
                        // and matches zero rows.
                        if let Err(error) = clear_retained_fence_probe_claim(
                            &pool,
                            &namespace,
                            owner_token,
                            generation,
                            operation_id,
                            &operation_kind,
                            stamped_updated_at,
                        )
                        .await
                        {
                            tracing::warn!(
                                namespace = %namespace,
                                error = %error,
                                "retained-namespace fence probe claim could not be cleared; cursor stays hidden until it expires"
                            );
                        }
                        outcome
                    }
                },
            )
            .buffer_unordered(concurrency.max(1))
            .collect::<Vec<_>>()
            .await
    };
    let mut released = 0u64;
    for result in results {
        match result {
            Ok(true) => released += 1,
            Ok(false) => {}
            Err(error) => tracing::warn!(
                error = %error,
                "retained-namespace fence reconciliation entry failed; retaining fence for the next cycle"
            ),
        }
    }
    Ok(released)
}

/// Bound (never clear) a retained namespace fence whose namespace is live,
/// not deleting, and no longer classifies as the retained generation's —
/// the rewritten-namespace steady state that used to strand the marker
/// until a 404 that can never occur. The marker is converted back to a
/// FRESH bounded reclaim quarantine under the same exactly-once CAS and
/// lane locking as the release path, but only once it has settled:
/// `locked_until` must be at least [`RETAINED_FENCE_SETTLE_SECONDS`] in the
/// past, so any DELETE the dead owner still had in flight when its
/// heartbeat lapsed has long reached the API server — and would have
/// stamped `deletionTimestamp`, which the caller observes as the retaining
/// case. Two further guards close the external-delete race (Devin round 8):
/// the reclaim deadline is set fresh from now (the long-expired lease's
/// `locked_until + quarantine` is usually already past and would make the
/// name immediately claimable), and the namespace is re-observed AFTER the
/// CAS but BEFORE the commit — a deletion that started after the caller's
/// GET rolls the bounding back, so the marker stays retained until the
/// deleting arm converges on its own safe resolution. Provider-state
/// evidence is deliberately NOT cleared: the namespace (or its same-named
/// replacement) is live. Returns true when the marker was bounded; a
/// not-yet-settled marker, a losing CAS, a namespace that is now
/// deleting/absent, or any error keeps it retained for the next cycle.
async fn bound_stranded_foreign_namespace_fence(
    pool: &PgPool,
    api: &kube::Api<k8s_openapi::api::core::v1::Namespace>,
    owner_token: &Uuid,
    namespace: &str,
    operation_id: Uuid,
    generation: i64,
    window: ProbeWindow,
) -> Result<bool, MutationLeaseError> {
    let mut tx = pool.begin().await?;
    let lane_app: Option<Uuid> = sqlx::query_scalar(
        "SELECT app.id
           FROM apps AS app
          WHERE app.namespace = $1",
    )
    .bind(namespace)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(app_id) = lane_app {
        crate::deploy::lock_app_deployment_lane(&mut tx, app_id).await?;
    }
    // Exactly-once CAS on the marker we observed (token, generation,
    // operation id, operation kind), still infinite and still expired —
    // with the settle margin: a marker whose owner vanished moments ago
    // may still have had a DELETE in flight. The reclaim deadline is set
    // FRESH from now, never derived from the long-expired lease.
    let result = sqlx::query(
        "UPDATE external_resource_mutation_leases
            SET reclaim_after = clock_timestamp()
                    + ($6::bigint * interval '1 second'),
                updated_at = clock_timestamp()
          WHERE resource_scope = 'kubernetes_namespace'
            AND resource_key = $1
            AND owner_token = $2
            AND generation = $3
            AND operation_id = $4
            AND operation_kind = $5
            AND reclaim_after = 'infinity'::timestamptz
            AND locked_until <= clock_timestamp()
                    - ($7::bigint * interval '1 second')",
    )
    .bind(namespace)
    .bind(owner_token)
    .bind(generation)
    .bind(operation_id)
    .bind(RETAINED_DEPLOYMENT_NAMESPACE_OPERATION)
    .bind(RECLAIM_QUARANTINE_SECONDS)
    .bind(RETAINED_FENCE_SETTLE_SECONDS)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        // Lost the race or not yet settled: nothing to bound, revisit later.
        tx.rollback().await?;
        return Ok(false);
    }
    // Re-observe the namespace before committing (Devin round 8): an
    // external DELETE may have started after the caller's GET. Anything
    // but live-and-not-deleting rolls the bounding back — the marker stays
    // retained and the deleting/absence arms converge on their own safe
    // resolutions. GET errors and timeouts roll back too (fail closed).
    let still_live_and_not_deleting = match tokio::time::timeout_at(
        window.follow_up_deadline(),
        api.get_opt(namespace),
    )
    .await
    {
        Ok(Ok(Some(live))) => live.metadata.deletion_timestamp.is_none(),
        Ok(Ok(None)) => false,
        Ok(Err(error)) => {
            tracing::warn!(
                namespace = %namespace,
                error = %error,
                "retained-namespace fence bounding re-check failed; retaining fence for the next cycle"
            );
            false
        }
        Err(_) => {
            tracing::warn!(
                namespace = %namespace,
                "retained-namespace fence bounding re-check timed out; retaining fence for the next cycle"
            );
            false
        }
    };
    if !still_live_and_not_deleting {
        tx.rollback().await?;
        return Ok(false);
    }
    tracing::info!(
        namespace = %namespace,
        "retained-namespace fence reconciliation bounded a settled foreign namespace marker instead of stranding it"
    );
    tx.commit().await?;
    Ok(true)
}

/// The namespace-fence generations the retained marker's deployment
/// durably recorded for its failed apply attempts (each appended in its
/// own transaction before that attempt's provider execution; migration
/// 0078). A missing deployment row (the app was hard-deleted) yields an
/// empty set — the caller then classifies against the fence generation
/// alone, exactly the pre-provenance behavior. A database failure
/// propagates so the caller retains the fence and retries next cycle —
/// never a silent "no provenance" that would misclassify a still-live
/// namespace as foreign (Codex P2, #260 review round 5).
async fn retained_marker_namespace_provenance(
    pool: &PgPool,
    deployment_id: Uuid,
) -> Result<Vec<MutationGeneration>, MutationLeaseError> {
    let raw = sqlx::query_scalar::<_, Option<Vec<i64>>>(
        "SELECT namespace_fence_generations FROM deployments WHERE id = $1",
    )
    .bind(deployment_id)
    .fetch_optional(pool)
    .await?
    .flatten()
    .unwrap_or_default();
    Ok(raw
        .into_iter()
        .filter_map(|value| MutationGeneration::new(value).ok())
        .collect())
}

/// Reconcile a single expired retained-namespace fence: probe the live
/// namespace, retry the pinned delete when it is still provably ours, and
/// release the fence (plus the converged rows' stale evidence) only on
/// positively observed absence. `operation_kind` is the fence's recorded
/// kind — [`RETAINED_DEPLOYMENT_NAMESPACE_OPERATION`] or `app_delete`; only
/// the retained marker authorizes the live-namespace retry/bounding arms
/// below, while an `app_delete` fence releases on the observed 404 alone
/// (cap#336). The [`ProbeWindow`] caps every Kubernetes request so one entry
/// cannot stretch the caller's batch budget: the admitted GET uses the
/// captured instant, and every follow-up takes its own fresh window.
#[allow(clippy::too_many_arguments)]
async fn reconcile_one_retained_namespace(
    pool: &PgPool,
    api: &kube::Api<k8s_openapi::api::core::v1::Namespace>,
    owner_token: Uuid,
    namespace: String,
    operation_id: Uuid,
    generation: i64,
    operation_kind: &str,
    window: ProbeWindow,
) -> Result<bool, MutationLeaseError> {
    {
        // Bound each individual probe so one stalled Kubernetes GET cannot
        // block this reconciliation beyond the batch budget. A timed-out
        // probe is treated exactly like a GET error: retain the fence and
        // revisit next cycle.
        let live = match tokio::time::timeout_at(window.request_deadline(), api.get_opt(&namespace))
            .await
        {
            Ok(Ok(live)) => live,
            Ok(Err(error)) => {
                // Fail closed: an unobservable namespace must not release.
                tracing::warn!(
                    namespace = %namespace,
                    error = %error,
                    "retained-namespace fence reconciliation cannot inspect the namespace; retaining fence"
                );
                return Ok(false);
            }
            Err(_) => {
                tracing::warn!(
                    namespace = %namespace,
                    "retained-namespace fence reconciliation probe timed out (or the batch deadline passed); retaining fence"
                );
                return Ok(false);
            }
        };
        let absence = match live {
            None => true,
            Some(live_namespace) => {
                if live_namespace.metadata.deletion_timestamp.is_some() {
                    // A deletion is already converging (the original
                    // attempt's or an earlier retry's): the fence releases
                    // only on the observed 404.
                    return Ok(false);
                }
                if operation_kind != RETAINED_DEPLOYMENT_NAMESPACE_OPERATION {
                    // cap#336: an `app_delete` fence never recorded which
                    // object its in-flight DELETE preconditioned on, so no
                    // live namespace can be proven to be the one it
                    // targeted — retrying the deployment-only lineage
                    // checks on the app id cannot authorize a delete, and
                    // touching an unproven object could hit a same-named
                    // replacement. Retain and re-probe for the 404.
                    return Ok(false);
                }
                // Still live and NOT deleting: the retained fence's own
                // delete was lost or never landed, so waiting for a 404
                // that cannot occur would wedge every later deployment and
                // app deletion on permanent Busy. Retry the pinned
                // deletion — but only when the object still classifies as
                // THIS generation's CAP-created namespace (exact mutation
                // annotation equal to the retained fence's generation AND
                // creation evidence): a rewritten or replaced namespace is
                // never touched.
                let Ok(generation_value) = MutationGeneration::new(generation) else {
                    return Ok(false);
                };
                // Codex P2 (#260 review round 5): the retained fence often
                // belongs to the retry-exhaustion compensation's FRESHLY
                // reacquired generation, while the namespace was classified
                // and its delete issued against the OLDER generations the
                // failed attempts durably recorded
                // (`deployments.namespace_fence_generations`). Classifying
                // against the fence generation alone would misread that
                // still-live namespace as foreign, bound the marker, and
                // never retry the delete — so the ownership classification
                // accepts the recorded set too (every member was uniquely
                // claimed by this marker's own deployment). A missing
                // deployment row keeps the fence-generation-only behavior.
                let mut ownership_generations =
                    retained_marker_namespace_provenance(pool, operation_id).await?;

                // Round 3 (Devin BUG / Codex P2): a migrated deployment's
                // namespace may carry a PRE-LEDGER generation the recorded
                // set never includes; rejecting it here bounds the retained
                // fence without ever retrying the delete, stranding the
                // namespace. Carry the deployment's incomplete marker (a
                // missing row keeps fence-generation-only behavior; a
                // lookup error propagates and retries on the next pass —
                // fail closed, never misclassify).
                let provenance_incomplete = sqlx::query_scalar::<_, bool>(
                    "SELECT namespace_fence_provenance_incomplete FROM deployments WHERE id = $1",
                )
                .bind(operation_id)
                .fetch_optional(pool)
                .await?
                .unwrap_or(false);
                // A compensation fence was never stamped by an apply. It
                // cannot widen the ceiling for unrecorded migration stamps.
                if !provenance_incomplete {
                    ownership_generations.push(generation_value);
                }
                // A marker may originate from an uncertain provenance read,
                // before cleanup could establish provider ownership. Recheck
                // the durable gate before any retained DELETE; watched or
                // healthy generations must never lose their namespace.
                let app_id: Option<Uuid> =
                    sqlx::query_scalar("SELECT app_id FROM deployments WHERE id = $1")
                        .bind(operation_id)
                        .fetch_optional(pool)
                        .await?;
                let provider_state_exclusive = match app_id {
                    Some(app_id) => {
                        crate::deployment_failure_cleanup::no_other_generation_owns_provider_state(
                            pool,
                            app_id,
                            operation_id,
                        )
                        .await?
                    }
                    None => true,
                };
                if !provider_state_exclusive {
                    return bound_stranded_foreign_namespace_fence(
                        pool,
                        api,
                        &owner_token,
                        &namespace,
                        operation_id,
                        generation,
                        window,
                    )
                    .await;
                }
                // cap#272: the delete retry must clear the SAME
                // ledger-gated ownership proof as the original delete, not
                // just the annotation+manager check a namespace creator
                // can forge. A ledger load failure retains the fence and
                // retries next cycle (fail closed); an unproven lineage
                // classifies as Adopted below and the fence is converted
                // to the bounded quarantine instead of deleting.
                let namespace_creation_ledger =
                    match crate::deployment_failure_cleanup::load_creation_ledger_for_namespace(
                        pool, &namespace,
                    )
                    .await
                    {
                        Ok(ledger) => ledger,
                        Err(error) => {
                            tracing::warn!(
                                namespace = %namespace,
                                error = %error,
                                "retained-namespace fence reconciliation cannot load the creation ledger; retaining fence"
                            );
                            return Ok(false);
                        }
                    };
                match classify_initial_namespace_get(
                    &Ok(live_namespace),
                    &ownership_generations,
                    provenance_incomplete,
                    namespace_creation_ledger.as_ref(),
                ) {
                    InitialNamespaceOwnership::Owned {
                        uid,
                        resource_version,
                    } => {
                        if !retry_retained_namespace_delete(
                            api,
                            &namespace,
                            uid,
                            resource_version,
                            window,
                        )
                        .await
                        {
                            return Ok(false);
                        }
                        true
                    }
                    _ => {
                        // Live, NOT deleting, and no longer provably ours
                        // (external rewrite of the annotations, or a
                        // same-named replacement): waiting for a 404 that
                        // can never occur would strand the infinite fence
                        // forever and keep the namespace name on permanent
                        // Busy (Devin, round 7). Nothing of ours can still
                        // be deleting this object — an accepted DELETE
                        // stamps deletionTimestamp before it returns (the
                        // retaining case above), this entry was selected
                        // only after its owner's heartbeat expired, and the
                        // settle margin outlasts any request the dead owner
                        // still had in flight — so the marker is converted
                        // back to the ordinary bounded reclaim quarantine.
                        // The provider-state evidence is NOT cleared: the
                        // namespace (or its same-named replacement) is
                        // live. Fail closed on errors and on a not-yet-
                        // settled marker: the entry is revisited next cycle.
                        return bound_stranded_foreign_namespace_fence(
                            pool,
                            api,
                            &owner_token,
                            &namespace,
                            operation_id,
                            generation,
                            window,
                        )
                        .await;
                    }
                }
            }
        };
        if !absence {
            return Ok(false);
        }
        // Re-resolve the current app row inside the release transaction (the
        // Kubernetes GET may have blocked far past any earlier snapshot) and
        // take that app's deployment-lane advisory lock — the same first lock
        // `claim` and `finish` acquire — before any lease write. When no live
        // app row owns the namespace name anymore (the app was hard-deleted),
        // there is no lane to lock and the name died with the app, so the
        // fence is still released: external fences are deliberately not
        // foreign-keyed to `apps`, and retaining forever would re-create the
        // Busy-forever bug for the next app that reuses the name.
        let mut tx = pool.begin().await?;
        let lane_app: Option<Uuid> = sqlx::query_scalar(
            "SELECT app.id
               FROM apps AS app
              WHERE app.namespace = $1",
        )
        .bind(&namespace)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(app_id) = lane_app {
            crate::deploy::lock_app_deployment_lane(&mut tx, app_id).await?;
        }
        // Exactly-once compare-and-swap on the marker we observed: token,
        // generation, and operation id must all still match, and the fence
        // must still be the infinite retained one and still be expired —
        // the pre-GET snapshot alone must not authorize the release.
        let result = sqlx::query(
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
                AND generation = $3
                AND operation_id = $4
                AND operation_kind = $5
                AND reclaim_after = 'infinity'::timestamptz
                AND locked_until <= clock_timestamp()",
        )
        .bind(&namespace)
        .bind(owner_token)
        .bind(generation)
        .bind(operation_id)
        .bind(operation_kind)
        .execute(&mut *tx)
        .await?;
        let released_row = result.rows_affected() == 1;
        if released_row && operation_kind == RETAINED_DEPLOYMENT_NAMESPACE_OPERATION {
            // The release only happens on CONFIRMED absence, so the failed
            // deployment's provider-state evidence is provably stale: clear
            // it exactly like the cleanup path does on `ConfirmedAbsent`.
            // Sibling incomplete rows of the same app clear too: the
            // namespace deletion cascaded over every object their sweeps
            // targeted (shared names across generations), so their
            // retained evidence is equally stale — leaving it would keep
            // the storage-size guard in routes/deployments.rs permanently
            // armed for an app with no remaining workload. Best-effort
            // bookkeeping: failing to clear only keeps the previous (more
            // conservative) behavior. app_delete fences skip this entirely:
            // their operation id is an app id, not a deployment id (cap#336).
            if let Err(error) = sqlx::query(
                "UPDATE deployments
                    SET manifest_hash = NULL,
                        observing_since = NULL,
                        cleanup_sweep_incomplete = false
                  WHERE status = 'failed'
                    AND (
                        id = $1
                        OR (
                            cleanup_sweep_incomplete
                            AND app_id = (
                                SELECT app_id FROM deployments WHERE id = $1
                            )
                        )
                    )",
            )
            .bind(operation_id)
            .execute(&mut *tx)
            .await
            {
                tracing::warn!(
                    namespace = %namespace,
                    operation_id = %operation_id,
                    error = %error,
                    "retained-namespace fence reconciliation could not clear the converged row's provider-state evidence"
                );
            }
        }
        // Clear the retained app owner only under the same guards the
        // documented operator path uses: the app row must still be this
        // exact operation's (token + operation kind + operation id),
        // expired, and hold no remaining provider fence for the token —
        // sibling fences of the same operation (edge_config, kbs_policy,
        // per-host edge, dns) are still in their bounded quarantine and
        // keep the app row owned. The app row records the ORIGINAL kind
        // (`deployment_apply`/`app_delete`), never the resource row's
        // retained marker.
        let app_operation_kind = if operation_kind == RETAINED_DEPLOYMENT_NAMESPACE_OPERATION {
            "deployment_apply"
        } else {
            operation_kind
        };
        sqlx::query(
            "UPDATE app_mutation_leases AS app
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE app.owner_token = $1
                AND app.operation_id = $2
                AND app.operation_kind = $3
                AND app.locked_until <= clock_timestamp()
                AND NOT EXISTS (
                    SELECT 1 FROM external_resource_mutation_leases AS resource
                     WHERE resource.owner_token = app.owner_token
                )",
        )
        .bind(owner_token)
        .bind(operation_id)
        .bind(app_operation_kind)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        if released_row {
            tracing::info!(
                namespace = %namespace,
                operation_kind = %operation_kind,
                "released retained namespace fence after observed namespace deletion"
            );
        }
        Ok(released_row)
    }
}

async fn poison_resource_scope(
    tx: &mut Transaction<'_, Postgres>,
    token: Uuid,
    resources: &[ClaimedResource],
    resource_scope: &str,
) -> Result<usize, MutationLeaseError> {
    let mut retained = 0usize;
    for resource in resources
        .iter()
        .filter(|resource| resource.fence.scope == resource_scope)
    {
        let result = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = 'infinity'::timestamptz,
                    updated_at = clock_timestamp()
              WHERE resource_scope = $1
                AND resource_key = $2
                AND owner_token = $3
                AND generation = $4",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .execute(&mut **tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(MutationLeaseError::Lost);
        }
        retained += 1;
    }
    Ok(retained)
}

async fn assert_current_rows(
    tx: &mut Transaction<'_, Postgres>,
    app_id: Uuid,
    token: Uuid,
    generation: i64,
    resources: &[ClaimedResource],
) -> Result<(), MutationLeaseError> {
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM app_mutation_leases
              WHERE app_id = $1
                AND owner_token = $2
                AND generation = $3
                AND locked_until > clock_timestamp()
         )",
    )
    .bind(app_id)
    .bind(token)
    .bind(generation)
    .fetch_one(&mut **tx)
    .await?;
    if !current {
        return Err(MutationLeaseError::Lost);
    }
    for resource in resources {
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM external_resource_mutation_leases
                  WHERE resource_scope = $1
                    AND resource_key = $2
                    AND owner_token = $3
                    AND generation = $4
                    AND locked_until > clock_timestamp()
             )",
        )
        .bind(&resource.fence.scope)
        .bind(&resource.fence.key)
        .bind(token)
        .bind(resource.generation)
        .fetch_one(&mut **tx)
        .await?;
        if !current {
            return Err(MutationLeaseError::Lost);
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, routing::get};
    use serde_json::{Value, json};
    use sqlx::postgres::PgPoolOptions;
    use std::{
        collections::HashMap,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tokio::sync::{Mutex, Notify};

    fn test_app_mutation_lease(heartbeat_lost: watch::Receiver<bool>) -> AppMutationLease {
        test_app_mutation_lease_for_pool(
            PgPoolOptions::new()
                .connect_lazy("postgresql://stack-size.invalid/enclava")
                .expect("lazy pool does not connect"),
            heartbeat_lost,
        )
    }

    /// Shared with `crate::deploy` tests that need a lease whose DB calls
    /// reach the real test pool.
    pub(crate) fn test_app_mutation_lease_for_pool(
        pool: PgPool,
        heartbeat_lost: watch::Receiver<bool>,
    ) -> AppMutationLease {
        AppMutationLease {
            pool,
            app_id: Uuid::nil(),
            token: Uuid::nil(),
            generation: 1,
            resources: Vec::new(),
            heartbeat: None,
            heartbeat_lost,
            _admission: Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .expect("app admission permit"),
        }
    }

    fn test_resource_mutation_lease(
        heartbeat_lost: watch::Receiver<bool>,
    ) -> ResourceMutationLease {
        ResourceMutationLease {
            pool: PgPoolOptions::new()
                .connect_lazy("postgresql://stack-size.invalid/enclava")
                .expect("lazy pool does not connect"),
            token: Uuid::nil(),
            resources: Vec::new(),
            heartbeat: None,
            heartbeat_lost,
            _admission: Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .expect("resource admission permit"),
        }
    }

    #[tokio::test]
    async fn provider_guard_does_not_duplicate_large_future_state() {
        fn large_provider() -> impl Future<Output = ()> + Send + 'static {
            let payload = [0_u8; 32 * 1024];
            async move {
                std::future::pending::<()>().await;
                std::hint::black_box(payload);
            }
        }

        let (_app_lost_tx, app_lost_rx) = watch::channel(false);
        let app_lease = test_app_mutation_lease(app_lost_rx);
        let (_resource_lost_tx, resource_lost_rx) = watch::channel(false);
        let resource_lease = test_resource_mutation_lease(resource_lost_rx);

        let (_helper_lost_tx, helper_lost_rx) = watch::channel(false);
        let provider = large_provider();
        let provider_size = std::mem::size_of_val(&provider);
        assert!(
            provider_size >= 32 * 1024,
            "size canary must retain its 32 KiB payload, got {provider_size}"
        );
        let helper_guard = guard_provider_future(helper_lost_rx, provider);
        let helper_size = std::mem::size_of_val(&helper_guard);
        let app_guard = app_lease.guard_provider(large_provider());
        let app_size = std::mem::size_of_val(&app_guard);
        let resource_guard = resource_lease.guard_provider(large_provider());
        let resource_size = std::mem::size_of_val(&resource_guard);

        fn assert_send<T: Send>(_: &T) {}
        assert_send(&helper_guard);
        assert_send(&app_guard);
        assert_send(&resource_guard);

        assert!(
            helper_size <= 4 * 1024 && app_size <= 4 * 1024 && resource_size <= 4 * 1024,
            "provider guard amplified {provider_size}-byte state: helper={helper_size}, app={app_size}, resource={resource_size}"
        );
    }

    #[tokio::test]
    async fn public_provider_guard_preserves_completion_and_cancellation() {
        let (_lost_tx, lost_rx) = watch::channel(false);
        let app_lease = test_app_mutation_lease(lost_rx);
        assert_eq!(
            app_lease
                .guard_provider(async { 7_u8 })
                .await
                .expect("provider completion passes through"),
            7
        );

        struct DropSignal(Arc<AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let (lost_tx, lost_rx) = watch::channel(false);
        let app_lease = test_app_mutation_lease(lost_rx);
        let entered = Arc::new(Notify::new());
        let provider_entered = entered.clone();
        let dropped = Arc::new(AtomicBool::new(false));
        let provider_dropped = dropped.clone();
        let guarded = app_lease.guard_provider(async move {
            let _drop_signal = DropSignal(provider_dropped);
            provider_entered.notify_one();
            std::future::pending::<()>().await;
        });
        let signal_loss = async {
            entered.notified().await;
            lost_tx.send(true).expect("signal lease loss");
        };
        let (guarded, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(guarded, signal_loss)
        })
        .await
        .expect("provider guard must react promptly to lease loss");
        assert!(matches!(guarded, Err(MutationLeaseError::Lost)));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[derive(Default)]
    struct DelayedCloudflare {
        records: Mutex<HashMap<String, Value>>,
        accepted: Notify,
        release: Notify,
        applied: Notify,
    }

    async fn list_delayed_cloudflare_records() -> Json<Value> {
        Json(json!({"success": true, "result": [], "errors": []}))
    }

    async fn create_delayed_cloudflare_record(
        State(state): State<Arc<DelayedCloudflare>>,
        Json(payload): Json<Value>,
    ) -> Json<Value> {
        state.accepted.notify_one();
        let detached = state.clone();
        tokio::spawn(async move {
            detached.release.notified().await;
            detached
                .records
                .lock()
                .await
                .insert("accepted-record".to_string(), payload);
            detached.applied.notify_one();
        });

        // Model an accepted provider request whose response never reaches the
        // caller. The detached mutation above survives cancellation of this
        // response future.
        std::future::pending::<()>().await;
        unreachable!("pending provider response completed")
    }

    async fn delayed_cloudflare_server()
    -> (String, Arc<DelayedCloudflare>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(DelayedCloudflare::default());
        let app = Router::new()
            .route(
                "/zones/{zone_id}/dns_records",
                get(list_delayed_cloudflare_records).post(create_delayed_cloudflare_record),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind delayed Cloudflare");
        let address = listener.local_addr().expect("delayed Cloudflare address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve delayed Cloudflare");
        });
        (format!("http://{address}"), state, server)
    }

    async fn database_test_pool(max_connections: u32) -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(&database_url)
            .await
            .expect("connect mutation lease test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate mutation lease test database");
        pool
    }

    /// These tests share one database, while the fence reconcilers scan
    /// whole tables and return how many fences they released or bounded —
    /// including rows left behind by other tests or earlier runs on an
    /// accumulated database (CI never sees that: every job runs against a
    /// fresh postgres service). The count assertions in this module are
    /// therefore scoped to each test's own fixture keys, which keeps the
    /// same semantics on any database state and stays correct under the
    /// default parallel test runner: a delete-first cleanup would instead
    /// race concurrent tests' fixtures, and the reconcilers' global return
    /// counts can never be deterministic once the table carries foreign
    /// rows. Release sets `owner_token` to NULL; bounding keeps the row
    /// owned but gives `reclaim_after` a finite deadline.
    async fn owned_fence_count(pool: &PgPool, resource_scope: &str, keys: &[&str]) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases
              WHERE resource_scope = $1 AND resource_key = ANY($2)
                AND owner_token IS NOT NULL",
        )
        .bind(resource_scope)
        .bind(keys)
        .fetch_one(pool)
        .await
        .expect("count this test's still-owned fences")
    }

    async fn released_fence_count(pool: &PgPool, resource_scope: &str, keys: &[&str]) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases
              WHERE resource_scope = $1 AND resource_key = ANY($2)
                AND owner_token IS NULL",
        )
        .bind(resource_scope)
        .bind(keys)
        .fetch_one(pool)
        .await
        .expect("count this test's released fences")
    }

    async fn bounded_fence_count(pool: &PgPool, resource_scope: &str, keys: &[&str]) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases
              WHERE resource_scope = $1 AND resource_key = ANY($2)
                AND reclaim_after IS NOT NULL
                AND reclaim_after <> 'infinity'::timestamptz",
        )
        .bind(resource_scope)
        .bind(keys)
        .fetch_one(pool)
        .await
        .expect("count this test's bounded fences")
    }

    async fn infinite_owned_fence_count(pool: &PgPool, resource_scope: &str, keys: &[&str]) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases
              WHERE resource_scope = $1 AND resource_key = ANY($2)
                AND owner_token IS NOT NULL
                AND reclaim_after = 'infinity'::timestamptz",
        )
        .bind(resource_scope)
        .bind(keys)
        .fetch_one(pool)
        .await
        .expect("count this test's still-unbounded fences")
    }

    async fn bounded_fence_count_for_owner(pool: &PgPool, owner_token: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases
              WHERE owner_token = $1
                AND reclaim_after IS NOT NULL
                AND reclaim_after <> 'infinity'::timestamptz",
        )
        .bind(owner_token)
        .fetch_one(pool)
        .await
        .expect("count this owner's bounded fences")
    }

    async fn insert_app(pool: &PgPool, hostname: &str) -> (Uuid, Uuid) {
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations(id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("mutation-{suffix}"))
            .bind(&suffix[..8])
            .execute(pool)
            .await
            .expect("insert mutation organization");
        sqlx::query(
            "INSERT INTO apps(
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, unlock_mode, domain, tee_domain,
                 status, egress_allowlist, egress_mode
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, 'password', $10, $11,
                 'running', '[]'::jsonb, 'restricted'
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("app-{}", &suffix[..12]))
        .bind(format!("ns-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(format!("tenant-{suffix}"))
        .bind(format!("service-{suffix}"))
        .bind("owner-hash")
        .bind("identity-hash")
        .bind(hostname)
        .bind(format!("tee-{hostname}"))
        .execute(pool)
        .await
        .expect("insert mutation app");
        (org_id, app_id)
    }

    fn state_with_pool(pool: PgPool) -> AppState {
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool;
        state
    }

    async fn dns_fence_is_infinite(pool: &PgPool, hostname: &str) -> bool {
        sqlx::query_scalar(
            "SELECT reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(hostname)
        .fetch_one(pool)
        .await
        .expect("dns fence row")
    }

    async fn dns_fence_owner(pool: &PgPool, hostname: &str) -> Option<Uuid> {
        sqlx::query_scalar(
            "SELECT owner_token
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(hostname)
        .fetch_one(pool)
        .await
        .expect("dns fence row")
    }

    /// Stage what a cancelled-or-crashed app delete leaves behind (cap#438):
    /// a `dns_hostname` fence armed to `reclaim_after='infinity'` under
    /// `operation_kind='app_delete'` with every renewable deadline elapsed.
    /// Goes through the production `claim` + arm path (the same call shape as
    /// `delete_app_before`) and asserts the arm recorded the owning app id --
    /// the reconciler resolves by it.
    async fn poison_app_delete_dns_fence(pool: &PgPool, hostname: &str, app_id: Uuid) -> Uuid {
        let state = state_with_pool(pool.clone());
        let delete = claim(
            &state,
            app_id,
            "app_delete",
            app_id,
            true,
            vec![ResourceFence::dns(hostname)],
        )
        .await
        .expect("claim app delete dns fence");
        let owner_token = delete.token;
        delete
            .arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("arm app delete dns fence");
        drop(delete);
        let stored: Uuid = sqlx::query_scalar(
            "SELECT operation_id
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(hostname)
        .fetch_one(pool)
        .await
        .expect("dns fence operation id");
        assert_eq!(
            stored, app_id,
            "an app_delete claim must record the owning app id as operation_id"
        );
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '5 minutes'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(pool)
        .await
        .expect("expire app-delete owner deadline");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '5 minutes'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(pool)
        .await
        .expect("expire dns fence owner deadline");
        owner_token
    }

    #[tokio::test]
    async fn cancelled_dns_arm_guard_bounds_the_infinity_fence() {
        let pool = database_test_pool(2).await;
        let hostname = format!("cancel-guard-{}.example.test", Uuid::new_v4().simple());
        let (_, app_id) = insert_app(&pool, &hostname).await;
        let state = Arc::new(state_with_pool(pool.clone()));
        let lease = claim(
            &state,
            app_id,
            "app_delete",
            Uuid::new_v4(),
            true,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim delete lane");
        let guard = lease
            .arm_dns_scope_cancel_safe("dns_hostname")
            .await
            .expect("arm dns fences");
        assert!(
            dns_fence_is_infinite(&pool, &hostname).await,
            "the pre-arm must stay infinite while the provider call is in flight"
        );
        // Dropping the guard is the cancellation path: no error return runs.
        drop(guard);
        let mut bounded = false;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !dns_fence_is_infinite(&pool, &hostname).await {
                bounded = true;
                break;
            }
        }
        assert!(
            bounded,
            "a dropped delete future must bound its pre-armed DNS fences"
        );
    }

    #[tokio::test]
    async fn disarmed_dns_arm_guard_keeps_the_infinity_fence() {
        let pool = database_test_pool(2).await;
        let hostname = format!("disarm-guard-{}.example.test", Uuid::new_v4().simple());
        let (_, app_id) = insert_app(&pool, &hostname).await;
        let state = Arc::new(state_with_pool(pool.clone()));
        let lease = claim(
            &state,
            app_id,
            "app_delete",
            Uuid::new_v4(),
            true,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim delete lane");
        let guard = lease
            .arm_dns_scope_cancel_safe("dns_hostname")
            .await
            .expect("arm dns fences");
        guard.disarm();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            dns_fence_is_infinite(&pool, &hostname).await,
            "an explicit retain keeps the fence infinite for the reconciler"
        );
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("clean the retained dns fence");
    }

    #[tokio::test]
    async fn stranded_dns_fence_reconciler_releases_deleting_app_after_dns_delete() {
        let pool = database_test_pool(2).await;
        let (_, app_id) = insert_app(&pool, "stranded-deleting.example.test").await;
        sqlx::query("UPDATE apps SET status = 'deleting' WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark app deleting");
        poison_app_delete_dns_fence(&pool, "stranded-deleting.example.test", app_id).await;
        let deleted = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let sink = deleted.clone();
        let released = release_stranded_dns_delete_fences_with(&pool, true, move |app_id| {
            let sink = sink.clone();
            async move {
                sink.lock().await.push(app_id);
                Ok(())
            }
        })
        .await
        .expect("reconcile stranded fences");
        assert!(released >= 1);
        assert!(
            deleted.lock().await.contains(&app_id),
            "the fence's own app is the one passed to the DNS delete"
        );
        assert_eq!(
            dns_fence_owner(&pool, "stranded-deleting.example.test").await,
            None,
            "the exact fence must be released after the app-scoped DNS delete succeeds"
        );
    }

    #[tokio::test]
    async fn stranded_dns_fence_reconciler_never_deletes_a_replacement_apps_records() {
        let pool = database_test_pool(2).await;
        let hostname = format!(
            "stranded-replacement-{}.example.test",
            Uuid::new_v4().simple()
        );
        // The original owner of the stale fence is gone; a replacement app now
        // owns the hostname and is itself deleting. Resolving by hostname would
        // pass the replacement to the app-scoped DNS delete and remove records
        // the old fence never owned.
        let (_, original_id) = insert_app(&pool, &hostname).await;
        poison_app_delete_dns_fence(&pool, &hostname, original_id).await;
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(original_id)
            .execute(&pool)
            .await
            .expect("remove the original app row");
        let (_, replacement_id) = insert_app(&pool, &hostname).await;
        sqlx::query("UPDATE apps SET status = 'deleting' WHERE id = $1")
            .bind(replacement_id)
            .execute(&pool)
            .await
            .expect("mark replacement deleting");
        let deleted = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let sink = deleted.clone();
        release_stranded_dns_delete_fences_with(&pool, true, move |app_id| {
            let sink = sink.clone();
            async move {
                sink.lock().await.push(app_id);
                Ok(())
            }
        })
        .await
        .expect("reconcile stranded fences");
        assert!(
            !deleted.lock().await.contains(&replacement_id),
            "a replacement app reusing the hostname must never be passed to the DNS delete"
        );
        assert_eq!(
            dns_fence_owner(&pool, &hostname).await,
            None,
            "the stale fence of the vanished original app is released without provider work"
        );
    }

    #[tokio::test]
    async fn stranded_dns_fence_reconciler_releases_vanished_app() {
        let pool = database_test_pool(2).await;
        let hostname = "stranded-vanished.example.test";
        let (_, vanished_id) = insert_app(&pool, hostname).await;
        poison_app_delete_dns_fence(&pool, hostname, vanished_id).await;
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(vanished_id)
            .execute(&pool)
            .await
            .expect("remove the vanished app row");
        release_stranded_dns_delete_fences_with(&pool, true, |_| async { Ok(()) })
            .await
            .expect("reconcile stranded fences");
        assert_eq!(
            dns_fence_owner(&pool, hostname).await,
            None,
            "no app row means no live owner of the hostname"
        );
    }

    #[tokio::test]
    async fn stranded_dns_fence_reconciler_never_touches_live_app() {
        let pool = database_test_pool(2).await;
        // Unique per run: the live-app path intentionally leaves its infinity
        // fence behind, so a fixed hostname would make a second run against the
        // same database fail claim() with Busy.
        let hostname = format!("stranded-live-{}.example.test", Uuid::new_v4().simple());
        let (_, app_id) = insert_app(&pool, &hostname).await;
        let owner = poison_app_delete_dns_fence(&pool, &hostname, app_id).await;
        release_stranded_dns_delete_fences_with(&pool, true, |_| async { Ok(()) })
            .await
            .expect("reconcile stranded fences");
        assert_eq!(
            dns_fence_owner(&pool, &hostname).await,
            Some(owner),
            "a live app's DNS records are not ours to delete"
        );
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("clean the retained dns fence");
    }

    #[tokio::test]
    async fn stranded_dns_fence_reconciler_retains_on_dns_delete_error() {
        let pool = database_test_pool(2).await;
        // Unique per run: the retain path leaves its infinity fence behind by
        // design, so a fixed hostname would make a second run fail claim().
        let hostname = format!("stranded-error-{}.example.test", Uuid::new_v4().simple());
        let (_, app_id) = insert_app(&pool, &hostname).await;
        sqlx::query("UPDATE apps SET status = 'deleting' WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark app deleting");
        let owner = poison_app_delete_dns_fence(&pool, &hostname, app_id).await;
        release_stranded_dns_delete_fences_with(&pool, true, |_| async {
            Err(crate::dns::DnsError::NotConfigured)
        })
        .await
        .expect("reconcile stranded fences");
        assert_eq!(
            dns_fence_owner(&pool, &hostname).await,
            Some(owner),
            "a failed provider delete must keep the fence for the next pass"
        );
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("clean the retained dns fence");
    }

    #[tokio::test]
    async fn pool_two_waiter_holds_no_connection_and_owner_can_renew() {
        let pool = database_test_pool(2).await;
        let (_, app_one) = insert_app(&pool, "pool-one.example.test").await;
        let (_, app_two) = insert_app(&pool, "pool-two.example.test").await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        assert_eq!(crate::state::side_effect_admission_limit(&pool), 1);

        let first = claim(
            &state,
            app_one,
            "stalled_provider",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns("pool-one.example.test")],
        )
        .await
        .expect("claim first provider mutation");
        let waiter_state = state.clone();
        let waiter = tokio::spawn(async move {
            claim(
                &waiter_state,
                app_two,
                "queued_provider",
                Uuid::new_v4(),
                false,
                vec![ResourceFence::dns("pool-two.example.test")],
            )
            .await
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            renew(
                &pool,
                first.app_id,
                first.token,
                first.generation,
                &first.resources,
            ),
        )
        .await
        .expect("reserved pool headroom keeps heartbeat live")
        .expect("renew first owner");
        let one: i32 = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sqlx::query_scalar("SELECT 1").fetch_one(&pool),
        )
        .await
        .expect("ordinary query is not pool-starved")
        .expect("ordinary query succeeds");
        assert_eq!(one, 1);

        first.finish().await.expect("release first mutation");
        let second = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("queued mutation enters after release")
            .expect("queued mutation task joins")
            .expect("queued mutation claims");
        second.finish().await.expect("release second mutation");
    }

    #[tokio::test]
    async fn hung_renew_cancels_provider_and_retains_reclaim_quarantine() {
        let pool = database_test_pool(2).await;
        let hostname = format!("hung-renew-{}.example.test", Uuid::new_v4().simple());
        let (_, app_id) = insert_app(&pool, &hostname).await;
        let state = state_with_pool(pool.clone());
        let mut owner = claim(
            &state,
            app_id,
            "hung_renew_provider",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim provider generation");
        owner.stop_heartbeat();

        // Model a pool/network stall: renewal cannot obtain a connection and
        // must time out rather than leaving the provider future alive.
        let connection_one = pool.acquire().await.expect("hold first connection");
        let connection_two = pool.acquire().await.expect("hold second connection");
        let (heartbeat, lost) = spawn_app_heartbeat(
            pool.clone(),
            owner.app_id,
            owner.token,
            owner.generation,
            owner.resources.clone(),
            Duration::from_millis(5),
            Duration::from_millis(20),
        );
        owner.heartbeat = Some(heartbeat);
        owner.heartbeat_lost = lost;

        let provider_completed = Arc::new(AtomicBool::new(false));
        let completed = provider_completed.clone();
        let guarded = owner
            .guard_provider(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                completed.store(true, Ordering::SeqCst);
            })
            .await;
        assert!(matches!(guarded, Err(MutationLeaseError::Lost)));
        assert!(!provider_completed.load(Ordering::SeqCst));
        drop(connection_two);
        drop(connection_one);
        drop(owner);

        let reclaim_after: bool = sqlx::query_scalar(
            "SELECT reclaim_after > clock_timestamp()
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .fetch_one(&pool)
        .await
        .expect("load retained provider quarantine");
        assert!(reclaim_after);
        let replacement = claim(
            &state,
            app_id,
            "replacement_provider",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect_err("replacement cannot overlap quarantined provider request");
        assert!(matches!(replacement, MutationLeaseError::Busy));

        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("advance app quarantine for replacement proof");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("advance provider quarantine for replacement proof");
        let replacement = claim(
            &state,
            app_id,
            "replacement_after_quarantine",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim replacement after quarantine");
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !provider_completed.load(Ordering::SeqCst),
            "canceled old provider future cannot issue a late write after replacement"
        );
        replacement.finish().await.expect("finish replacement");
    }

    #[tokio::test]
    async fn prearmed_dns_rejects_reuse_after_detached_provider_outlives_caller() {
        let pool = database_test_pool(4).await;
        let hostname = format!("detached-{}.example.test", Uuid::new_v4().simple());
        let (org_id, app_id) = insert_app(&pool, &hostname).await;
        let state = state_with_pool(pool.clone());
        let mut owner = claim(
            &state,
            app_id,
            "detached_dns_create",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim detached DNS generation");
        let owner_token = owner.token;
        let app_generation = owner.generation;
        let resource_generation = owner.resources[0].generation;
        owner
            .arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("poison hostname before provider request");

        let (base_url, provider, server) = delayed_cloudflare_server().await;
        let dns_config = crate::dns::DnsConfig {
            cloudflare_api_token: "fake-token".to_string(),
            cloudflare_api_base_url: base_url,
            cloudflare_zone_id: Some("zone-1".to_string()),
            cloudflare_zone_name: "example.test".to_string(),
            target: "192.0.2.44".to_string(),
            required: true,
        };
        let request_pool = pool.clone();
        let request_hostname = hostname.clone();
        let request = tokio::spawn(async move {
            crate::dns::ensure_dns_record(
                &request_pool,
                &reqwest::Client::new(),
                Some(&dns_config),
                app_id,
                &request_hostname,
                false,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), provider.accepted.notified())
            .await
            .expect("provider accepts old create");

        // Simulate process death after provider acceptance: the request future
        // is gone, but the fake provider's detached accepted work remains.
        request.abort();
        assert!(
            request
                .await
                .expect_err("request is canceled")
                .is_cancelled()
        );
        owner.stop_heartbeat();
        drop(owner);

        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("advance app reclaim boundary");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("expire resource lease while preserving poison");
        let poisoned: bool = sqlx::query_scalar(
            "SELECT reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .fetch_one(&pool)
        .await
        .expect("load pre-send DNS poison");
        assert!(poisoned);

        let inverse = claim(
            &state,
            app_id,
            "newer_dns_delete",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect_err("poison rejects newer inverse mutation after timed reclaim");
        assert!(matches!(inverse, MutationLeaseError::Busy));

        provider.release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), provider.applied.notified())
            .await
            .expect("detached accepted provider write completes");
        let records = provider.records.lock().await;
        let record = records
            .get("accepted-record")
            .expect("detached create reached provider");
        assert_eq!(
            record.get("name").and_then(Value::as_str),
            Some(hostname.as_str())
        );
        assert_eq!(
            record.get("content").and_then(Value::as_str),
            Some("192.0.2.44")
        );
        drop(records);

        let still_rejected = claim(
            &state,
            app_id,
            "retry_dns_delete",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect_err("provider completion alone cannot authorize hostname reuse");
        assert!(matches!(still_rejected, MutationLeaseError::Busy));
        let persisted: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM dns_records WHERE app_id = $1 AND hostname = $2)",
        )
        .bind(app_id)
        .bind(&hostname)
        .fetch_one(&pool)
        .await
        .expect("check canceled caller publication");
        assert!(!persisted, "canceled caller must not publish a provider ID");

        // Model the documented operator path only after the detached provider
        // is known quiescent: converge the exact provider record, then clear
        // the poison with the captured token/generation CAS. A stale incident
        // record cannot unpoison a later generation.
        provider.records.lock().await.remove("accepted-record");
        let cleared_resource = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE resource_scope = 'dns_hostname'
                AND resource_key = $1
                AND generation = $2
                AND owner_token = $3
                AND reclaim_after = 'infinity'::timestamptz
                AND locked_until <= clock_timestamp()",
        )
        .bind(&hostname)
        .bind(resource_generation)
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("operator clears reconciled DNS poison");
        assert_eq!(cleared_resource.rows_affected(), 1);
        let cleared_app = sqlx::query(
            "UPDATE app_mutation_leases AS app
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL,
                    updated_at = clock_timestamp()
              WHERE app.app_id = $1
                AND app.generation = $2
                AND app.owner_token = $3
                AND app.locked_until <= clock_timestamp()
                AND NOT EXISTS (
                    SELECT 1 FROM external_resource_mutation_leases AS resource
                     WHERE resource.owner_token = app.owner_token
                )",
        )
        .bind(app_id)
        .bind(app_generation)
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("operator clears reconciled app owner");
        assert_eq!(cleared_app.rows_affected(), 1);
        let reconciled = claim(
            &state,
            app_id,
            "post_operator_reconciliation",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("exact reconciliation permits a new generation");
        assert_eq!(reconciled.generation(), app_generation + 1);
        reconciled
            .finish()
            .await
            .expect("finish post-reconciliation generation");
        assert!(provider.records.lock().await.is_empty());
        server.abort();
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("remove detached DNS poison fixture");
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("remove detached DNS app fixture");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("remove detached DNS organization fixture");
    }

    #[tokio::test]
    async fn prearmed_kubernetes_namespace_survives_process_loss_and_rejects_reclaim() {
        let pool = database_test_pool(4).await;
        let namespace = format!("detached-kube-{}", Uuid::new_v4().simple());
        let hostname = format!("{namespace}.example.test");
        let (org_id, app_id) = insert_app(&pool, &hostname).await;
        sqlx::query("UPDATE apps SET namespace = $1 WHERE id = $2")
            .bind(&namespace)
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("set unique Kubernetes namespace fixture");
        let state = state_with_pool(pool.clone());
        let mut owner = claim(
            &state,
            app_id,
            "detached_kubernetes_apply",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .expect("claim Kubernetes namespace generation");
        let generation = owner.resources[0].generation;
        owner
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm namespace before first Kubernetes write");

        // Model API process loss after a detached Kubernetes handler accepted
        // the request: no Drop cleanup or elapsed deadline may authorize a
        // newer inverse generation while that handler can still complete.
        owner.stop_heartbeat();
        drop(owner);
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("advance app reclaim boundary");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("expire renewable namespace lease");

        let poisoned: (i64, bool) = sqlx::query_as(
            "SELECT generation,
                    reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("load durable Kubernetes ambiguity fence");
        assert_eq!(poisoned, (generation, true));

        let inverse = claim(
            &state,
            app_id,
            "newer_kubernetes_delete",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .expect_err("infinite provider fence rejects timed namespace reclaim");
        assert!(matches!(inverse, MutationLeaseError::Busy));

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove Kubernetes ambiguity fixture");
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("remove Kubernetes app fixture");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("remove Kubernetes organization fixture");
    }

    #[tokio::test]
    async fn successful_publication_clears_prearmed_kubernetes_namespace_atomically() {
        let pool = database_test_pool(4).await;
        let namespace = format!("finished-kube-{}", Uuid::new_v4().simple());
        let hostname = format!("{namespace}.example.test");
        let (org_id, app_id) = insert_app(&pool, &hostname).await;
        let state = state_with_pool(pool.clone());
        let owner = claim(
            &state,
            app_id,
            "successful_kubernetes_apply",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .expect("claim Kubernetes namespace generation");
        owner
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm namespace before Kubernetes write");
        owner.finish().await.expect("publish and clear exact owner");

        let cleared: (bool, bool) = sqlx::query_as(
            "SELECT owner_token IS NULL, reclaim_after IS NULL
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("load cleared Kubernetes fence");
        assert_eq!(cleared, (true, true));

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove successful Kubernetes fence fixture");
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("remove successful Kubernetes app fixture");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("remove successful Kubernetes organization fixture");
    }

    #[tokio::test]
    async fn terminal_release_preserves_bounded_provider_quarantine() {
        let pool = database_test_pool(4).await;
        let namespace = format!("failed-kube-{}", Uuid::new_v4().simple());
        let hostname = format!("{namespace}.example.test");
        let (org_id, app_id) = insert_app(&pool, &hostname).await;
        let state = state_with_pool(pool.clone());
        let operation_id = Uuid::new_v4();
        let owner = claim(
            &state,
            app_id,
            "deployment_apply",
            operation_id,
            false,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .expect("claim failed deployment generation");
        let generation = owner.resources[0].generation;
        owner
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("pre-arm namespace provider fence");
        owner
            .release_after_provider_quarantine()
            .await
            .expect("bound failed provider generation");

        let app_quarantine: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM (reclaim_after - locked_until))::bigint
               FROM app_mutation_leases
              WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load bounded app quarantine");
        let resource_quarantine: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM (reclaim_after - locked_until))::bigint
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("load bounded namespace quarantine");
        assert_eq!(app_quarantine, RECLAIM_QUARANTINE_SECONDS);
        assert_eq!(resource_quarantine, RECLAIM_QUARANTINE_SECONDS);

        let blocked = claim(
            &state,
            app_id,
            "delete_app",
            Uuid::new_v4(),
            true,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .expect_err("provider quarantine must still reject immediate reuse");
        assert!(matches!(blocked, MutationLeaseError::Busy));

        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("expire app quarantine");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("expire namespace quarantine");
        let reclaimed = claim(
            &state,
            app_id,
            "delete_app",
            Uuid::new_v4(),
            true,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .expect("reclaim failed deployment generation after quarantine");
        assert_eq!(reclaimed.resources[0].generation, generation + 1);
        reclaimed
            .finish()
            .await
            .expect("finish reclaimed generation");

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove bounded namespace fixture");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("remove bounded quarantine fixture");
    }

    #[tokio::test]
    async fn reclaim_quarantine_rejects_late_owner_then_allows_new_generation() {
        let pool = database_test_pool(4).await;
        let hostname = format!("reclaim-{}.example.test", Uuid::new_v4().simple());
        let (_, app_id) = insert_app(&pool, &hostname).await;
        let state = state_with_pool(pool.clone());
        let mut old = claim(
            &state,
            app_id,
            "old_provider_call",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim old generation");
        old.stop_heartbeat();
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("expire app deadline only");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("expire resource deadline only");

        let quarantined = claim(
            &state,
            app_id,
            "too_early_reclaim",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect_err("provider quarantine blocks immediate reclaim");
        assert!(matches!(quarantined, MutationLeaseError::Busy));

        sqlx::query(
            "UPDATE app_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("advance app reclaim boundary");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("advance resource reclaim boundary");
        let next = claim(
            &state,
            app_id,
            "new_provider_call",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim next generation after quarantine");
        assert_eq!(next.generation(), old.generation() + 1);
        let mut late_publish = pool.begin().await.expect("begin late publication");
        crate::deploy::lock_app_deployment_lane(&mut late_publish, app_id)
            .await
            .expect("lock late publication lane");
        assert!(matches!(
            old.assert_current_in_tx(&mut late_publish).await,
            Err(MutationLeaseError::Lost)
        ));
        late_publish
            .rollback()
            .await
            .expect("rollback late publisher");
        next.finish().await.expect("finish current generation");
    }

    #[tokio::test]
    async fn provider_tombstone_survives_app_delete_and_hostname_reuse() {
        let pool = database_test_pool(4).await;
        let (old_org, old_app) = insert_app(&pool, "reuse.example.test").await;
        let state = state_with_pool(pool.clone());
        let mut old = claim(
            &state,
            old_app,
            "old_app_delete",
            old_app,
            true,
            vec![ResourceFence::dns("reuse.example.test")],
        )
        .await
        .expect("claim old app resource");
        let old_token = old.token;
        let old_resource_generation = old.resources[0].generation;
        let mut deletion = pool.begin().await.expect("begin fenced app deletion");
        crate::deploy::lock_app_deployment_lane(&mut deletion, old_app)
            .await
            .expect("lock old app lane");
        old.finish_in_tx(&mut deletion)
            .await
            .expect("finish old app generation");
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(old_app)
            .execute(&mut *deletion)
            .await
            .expect("delete old app");
        deletion.commit().await.expect("commit old app deletion");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(old_org)
            .execute(&pool)
            .await
            .expect("delete old organization");

        let (_, new_app) = insert_app(&pool, "reuse.example.test").await;
        let next = claim(
            &state,
            new_app,
            "new_app_create",
            new_app,
            false,
            vec![ResourceFence::dns("reuse.example.test")],
        )
        .await
        .expect("claim reused hostname for new app");
        assert_eq!(next.resources[0].generation, old_resource_generation + 1);
        let stale = sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp()
              WHERE resource_scope = 'dns_hostname'
                AND resource_key = $1
                AND owner_token = $2
                AND generation = $3",
        )
        .bind("reuse.example.test")
        .bind(old_token)
        .bind(old_resource_generation)
        .execute(&pool)
        .await
        .expect("attempt stale resource publication");
        assert_eq!(stale.rows_affected(), 0);
        next.finish().await.expect("finish reused hostname owner");
    }

    #[tokio::test]
    async fn desired_state_fence_scopes_to_desired_state_leases() {
        let pool = database_test_pool(2).await;
        let (_, app_id) = insert_app(&pool, "desired-state-fence.example.test").await;
        async fn hold_lease(pool: &PgPool, app_id: Uuid, operation_kind: &str) {
            sqlx::query(
                "INSERT INTO app_mutation_leases (app_id) VALUES ($1)
                 ON CONFLICT (app_id) DO NOTHING",
            )
            .bind(app_id)
            .execute(pool)
            .await
            .expect("seed app mutation lease row");
            sqlx::query(
                "UPDATE app_mutation_leases
                    SET owner_token = $2,
                        operation_kind = $3,
                        operation_id = $4,
                        locked_until = clock_timestamp() + interval '30 seconds',
                        reclaim_after = clock_timestamp() + interval '60 seconds'
                  WHERE app_id = $1",
            )
            .bind(app_id)
            .bind(Uuid::new_v4())
            .bind(operation_kind)
            .bind(Uuid::new_v4())
            .execute(pool)
            .await
            .expect("hold app mutation lease");
        }

        // Worker-owned leases (deployment apply, including observation-only
        // rollout watchers) must not fence deployment acceptance — that
        // contention is owned by supersession and the deploy busy checks.
        hold_lease(&pool, app_id, "deployment_apply").await;
        let mut tx = pool.begin().await.expect("begin worker lease check");
        assert!(
            !desired_state_mutation_in_progress(&mut tx, app_id)
                .await
                .expect("check worker-owned lease")
        );
        tx.commit().await.expect("commit worker lease check");

        hold_lease(&pool, app_id, "app_desired_state").await;
        let mut tx = pool.begin().await.expect("begin desired-state lease check");
        assert!(
            desired_state_mutation_in_progress(&mut tx, app_id)
                .await
                .expect("check desired-state lease")
        );
        tx.commit().await.expect("commit desired-state lease check");
    }

    fn mock_kube_client(server_url: &str) -> kube::Client {
        let uri: http::Uri = server_url
            .parse()
            .expect("mock Kubernetes server URL parses");
        kube::Client::try_from(kube::Config::new(uri)).expect("build mock Kubernetes client")
    }

    /// Mock Kubernetes API server modes.
    const MOCK_NS_LIVE: u8 = 0;
    const MOCK_NS_ABSENT: u8 = 1;
    const MOCK_NS_ERROR: u8 = 2;
    /// A live namespace still carrying the exact mutation-generation and
    /// creation-evidence annotations of a given generation: the reconciler's
    /// ownership re-classification must accept it and retry the pinned
    /// delete. Any DELETE flips the mock to [`MOCK_NS_ABSENT`] and answers
    /// success, so a bounded re-probe observes the 404.
    const MOCK_NS_OURS: u8 = 3;
    /// A live namespace already converging on deletion (deletionTimestamp
    /// set): the reconciler must retain the fence until the observed 404.
    const MOCK_NS_TERMINATING: u8 = 4;

    /// A mock Kubernetes API server reporting namespaces live (200), gone
    /// (404), or unobservable (500), switchable at runtime. When a race
    /// target is configured, a GET of that namespace first bumps the fence's
    /// generation in the database — injecting the SELECT-then-UPDATE race the
    /// release compare-and-swap must survive. When `ours_generation` is set,
    /// [`MOCK_NS_OURS`] serves a namespace carrying that generation's
    /// ownership annotations.
    /// A mock namespace API server serving exactly one namespace shape: the
    /// tenant-forged cap#272 object — this generation's ownership
    /// annotations inside an `enclava-platform` managed-fields entry, but
    /// created AFTER the ledger cutover with no recorded creation row.
    async fn mock_forged_post_cutover_namespace_server() -> (
        String,
        Arc<std::sync::atomic::AtomicU8>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let delete_count = Arc::clone(&mode);
        let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let delete_count = Arc::clone(&delete_count);
            async move {
                if request.method() == axum::http::Method::DELETE {
                    delete_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                let annotations = std::collections::BTreeMap::from([
                    (
                        enclava_engine::apply::generation::MUTATION_GENERATION_ANNOTATION
                            .to_string(),
                        "1".to_string(),
                    ),
                    (
                        enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                            .to_string(),
                        "1".to_string(),
                    ),
                ]);
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "apiVersion": "v1", "kind": "Namespace",
                        "metadata": {
                            "name": "forged", "uid": "forged", "resourceVersion": "1",
                            "creationTimestamp": "2026-10-18T00:00:00Z",
                            "annotations": annotations,
                            "managedFields": [{
                                "manager": "enclava-platform",
                                "apiVersion": "v1",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {
                                    "f:metadata": {
                                        "f:annotations": {
                                            format!(
                                                "f:{}",
                                                enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                                            ): {}
                                        }
                                    }
                                }
                            }]
                        }
                    })),
                )
                    .into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind forged-namespace mock API");
        let address = listener
            .local_addr()
            .expect("forged-namespace mock address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve forged-namespace mock API");
        });
        (format!("http://{address}"), mode, server)
    }

    async fn mock_namespace_api_server(
        race: Option<(PgPool, String)>,
        ours_generation: Arc<std::sync::atomic::AtomicI64>,
    ) -> (
        String,
        Arc<std::sync::atomic::AtomicU8>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(MOCK_NS_LIVE));
        let state = mode.clone();
        let ours = ours_generation;
        let app = Router::new().fallback(move |request: axum::extract::Request| {
            let absent = state.clone();
            let race = race.clone();
            let ours = ours.clone();
            async move {
                let name = request
                    .uri()
                    .path()
                    .rsplit('/')
                    .next()
                    .unwrap_or("ns")
                    .to_string();
                if let Some((pool, race_namespace)) = race.as_ref()
                    && request.method() == axum::http::Method::GET
                    && name == *race_namespace
                {
                    sqlx::query(
                        "UPDATE external_resource_mutation_leases
                            SET generation = generation + 1
                          WHERE resource_scope = 'kubernetes_namespace'
                            AND resource_key = $1",
                    )
                    .bind(race_namespace)
                    .execute(pool)
                    .await
                    .expect("race mutation bumps retained fence generation");
                }
                if request.method() == axum::http::Method::DELETE {
                    // Accept the delete and converge: subsequent probes
                    // observe the 404.
                    absent.store(MOCK_NS_ABSENT, std::sync::atomic::Ordering::SeqCst);
                    return (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "apiVersion": "v1", "kind": "Status",
                            "status": "Success", "code": 200
                        })),
                    )
                        .into_response();
                }
                match absent.load(std::sync::atomic::Ordering::SeqCst) {
                    MOCK_NS_ABSENT => (
                        StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({
                            "apiVersion": "v1", "kind": "Status",
                            "status": "Failure", "reason": "NotFound",
                            "message": "namespaces \"ns\" not found", "code": 404
                        })),
                    )
                        .into_response(),
                    MOCK_NS_TERMINATING => (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "apiVersion": "v1", "kind": "Namespace",
                            "metadata": {
                                "name": name, "uid": "fixture", "resourceVersion": "1",
                                "deletionTimestamp": "2026-10-28T00:00:00Z",
                                "finalizers": ["kubernetes"]
                            }
                        })),
                    )
                        .into_response(),
                    MOCK_NS_ERROR => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({
                            "apiVersion": "v1", "kind": "Status",
                            "status": "Failure", "reason": "InternalError",
                            "message": "unobservable", "code": 500
                        })),
                    )
                        .into_response(),
                    MOCK_NS_OURS => {
                        let generation = ours.load(std::sync::atomic::Ordering::SeqCst);
                        let annotations = std::collections::BTreeMap::from([
                            (
                                enclava_engine::apply::generation::MUTATION_GENERATION_ANNOTATION
                                    .to_string(),
                                generation.to_string(),
                            ),
                            (
                                enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                                    .to_string(),
                                generation.to_string(),
                            ),
                        ]);
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "apiVersion": "v1", "kind": "Namespace",
                                "metadata": {
                                    "name": name, "uid": "fixture", "resourceVersion": "1",
                                    // Pre-ledger-cutover creation: a legacy retained
                                    // fence whose namespace keeps the grandfathered
                                    // annotation+manager authority (cap#272).
                                    "creationTimestamp": "2026-10-01T00:00:00Z",
                                    "annotations": annotations,
                                    "managedFields": [{
                                        "manager": "enclava-platform",
                                        "apiVersion": "v1",
                                        "time": "2026-01-01T00:00:00Z",
                                        "fieldsType": "FieldsV1",
                                        "fieldsV1": {
                                            "f:metadata": {
                                                "f:annotations": {
                                                    format!(
                                                        "f:{}",
                                                        enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                                                    ): {}
                                                }
                                            }
                                        }
                                    }]
                                }
                            })),
                        )
                            .into_response()
                    }
                    _ => (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "apiVersion": "v1", "kind": "Namespace",
                            "metadata": {"name": name, "uid": "fixture", "resourceVersion": "1"}
                        })),
                    )
                        .into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock namespace API");
        let address = listener.local_addr().expect("mock namespace API address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve mock namespace API");
        });
        (format!("http://{address}"), mode, server)
    }

    /// Stage exactly what `fail_apply_job_with_mutation` leaves behind after
    /// an incomplete teardown retain plus a worker crash past every renewable
    /// deadline: a failed apply's namespace fence retained under the marker,
    /// with the sibling edge fence still in its bounded quarantine and the
    /// app owner row expired-but-not-yet-reclaimable. Returns the owner token.
    async fn stage_retained_namespace_fixture(
        pool: &PgPool,
        extra_fences: Vec<ResourceFence>,
    ) -> (Uuid, Uuid, Uuid, String) {
        let namespace = format!("retained-kube-{}", Uuid::new_v4().simple());
        let hostname = format!("{namespace}.example.test");
        let (org_id, app_id) = insert_app(pool, &hostname).await;
        sqlx::query("UPDATE apps SET namespace = $1 WHERE id = $2")
            .bind(&namespace)
            .bind(app_id)
            .execute(pool)
            .await
            .expect("set unique retained namespace fixture");
        // This mock UID is an actual CAP creation, not implicit timestamp
        // trust. The forged-server UID deliberately differs and has no row.
        sqlx::query("INSERT INTO resource_creation_ledger (app_id, kind, name, uid, mutation_generation) VALUES ($1, 'Namespace', $2, 'fixture', 1)")
            .bind(app_id)
            .bind(&namespace)
            .execute(pool)
            .await
            .expect("record retained mock namespace creation");
        let state = state_with_pool(pool.clone());
        let operation_id = Uuid::new_v4();
        let mut fences = vec![ResourceFence::new("kubernetes_namespace", &namespace)];
        fences.extend(extra_fences);
        let mut retained = claim(
            &state,
            app_id,
            "deployment_apply",
            operation_id,
            false,
            fences,
        )
        .await
        .expect("claim failed apply resources");
        let owner_token = retained.token;
        retained
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("pre-arm namespace fence");
        retained
            .retain_resource_scope_under_marker(
                "kubernetes_namespace",
                RETAINED_DEPLOYMENT_NAMESPACE_OPERATION,
            )
            .await
            .expect("retain namespace fence under marker");
        // Crash steady state: every renewable deadline elapsed, but the
        // bounded reclaim quarantines (app row and sibling edge fence) are
        // still in the future.
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds'
              WHERE app_id = $1",
        )
        .bind(app_id)
        .execute(pool)
        .await
        .expect("expire retained app owner deadline");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(pool)
        .await
        .expect("expire retained provider deadlines");
        (org_id, app_id, owner_token, namespace)
    }

    /// Stage what an `app_delete` provider error after arming leaves
    /// behind (cap#336): the app's `kubernetes_namespace` fence armed to
    /// `reclaim_after = 'infinity'` under `operation_kind = 'app_delete'`
    /// (operation id is the app id) with every renewable deadline elapsed —
    /// plus any extra sibling provider fences still in their bounded
    /// quarantine. When `expired` is false the lease deadlines are left in
    /// the future to model a still-current owner the reconciler must never
    /// select. Returns (org, app, owner token, namespace).
    async fn stage_app_delete_namespace_fixture(
        pool: &PgPool,
        extra_fences: Vec<ResourceFence>,
        expired: bool,
    ) -> (Uuid, Uuid, Uuid, String) {
        let namespace = format!("delete-fence-{}", Uuid::new_v4().simple());
        let hostname = format!("{namespace}.example.test");
        let (org_id, app_id) = insert_app(pool, &hostname).await;
        sqlx::query("UPDATE apps SET namespace = $1 WHERE id = $2")
            .bind(&namespace)
            .bind(app_id)
            .execute(pool)
            .await
            .expect("set unique app-delete namespace fixture");
        let state = state_with_pool(pool.clone());
        let mut fences = vec![ResourceFence::new("kubernetes_namespace", &namespace)];
        fences.extend(extra_fences);
        let delete = claim(&state, app_id, "app_delete", app_id, true, fences)
            .await
            .expect("claim app delete resources");
        let owner_token = delete.token;
        delete
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm app-delete namespace fence");
        drop(delete);
        if expired {
            sqlx::query(
                "UPDATE app_mutation_leases
                    SET locked_until = clock_timestamp() - interval '2 seconds'
                  WHERE app_id = $1",
            )
            .bind(app_id)
            .execute(pool)
            .await
            .expect("expire app-delete owner deadline");
            sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET locked_until = clock_timestamp() - interval '2 seconds'
                  WHERE owner_token = $1",
            )
            .bind(owner_token)
            .execute(pool)
            .await
            .expect("expire app-delete provider deadlines");
        }
        (org_id, app_id, owner_token, namespace)
    }

    /// cap#336: an expired `app_delete` namespace fence stranded by a
    /// provider error must release through retained-fence reconciliation
    /// once Kubernetes reports the namespace gone — no manual lease edits —
    /// and the app owner row clears so a fresh delete can claim the app.
    /// The same fence held by a still-current owner is never selected.
    #[tokio::test]
    async fn app_delete_namespace_fence_releases_after_observed_deletion() {
        let pool = database_test_pool(4).await;
        let state = state_with_pool(pool.clone());

        // Expired fence, all other provider fences of its token already
        // released: the observed 404 frees both the fence and the app row.
        let (org_one, app_one, _owner_one, namespace_one) =
            stage_app_delete_namespace_fixture(&pool, Vec::new(), true).await;
        // Expired fence, but a sibling dns fence of the same token is still
        // owned: the namespace fence releases while the app owner row stays.
        let (org_two, app_two, _owner_two, namespace_two) = stage_app_delete_namespace_fixture(
            &pool,
            vec![ResourceFence::dns("delete-fence-sibling.example.test")],
            true,
        )
        .await;

        let (server_url, mode, server) =
            mock_namespace_api_server(None, Arc::new(std::sync::atomic::AtomicI64::new(0))).await;
        let client = mock_kube_client(&server_url);

        // Error, live, and Terminating namespaces all retain the fences.
        for observe in [MOCK_NS_ERROR, MOCK_NS_LIVE, MOCK_NS_TERMINATING] {
            mode.store(observe, std::sync::atomic::Ordering::SeqCst);
            release_retained_deployment_namespace_fences_with(&pool, client.clone())
                .await
                .expect("reconcile app-delete fences against unobservable/live namespace");
            assert_eq!(
                owned_fence_count(
                    &pool,
                    "kubernetes_namespace",
                    &[&namespace_one, &namespace_two]
                )
                .await,
                2,
                "app_delete fences must retain on live/error"
            );
        }

        // Observed absence releases both expired fences; the sibling dns
        // fence keeps the second app row owned.
        mode.store(MOCK_NS_ABSENT, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile app-delete fences after namespace deletion");
        assert_eq!(
            released_fence_count(
                &pool,
                "kubernetes_namespace",
                &[&namespace_one, &namespace_two]
            )
            .await,
            2,
            "both expired app_delete fences must release"
        );
        for (app, namespace, expect_owner) in [
            (app_one, &namespace_one, false),
            (app_two, &namespace_two, true),
        ] {
            let fence_owner: Option<Uuid> = sqlx::query_scalar(
                "SELECT owner_token FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .fetch_one(&pool)
            .await
            .expect("verify app-delete fence release");
            assert_eq!(fence_owner, None, "{namespace} fence must be released");
            let app_owner: Option<Uuid> =
                sqlx::query_scalar("SELECT owner_token FROM app_mutation_leases WHERE app_id = $1")
                    .bind(app)
                    .fetch_one(&pool)
                    .await
                    .expect("verify app owner row");
            assert_eq!(
                app_owner.is_some(),
                expect_owner,
                "{namespace} app owner row guard"
            );
        }

        // Recovery: a fresh delete claims the app once the fences clear.
        let retry = claim(
            &state,
            app_one,
            "app_delete",
            app_one,
            true,
            vec![ResourceFence::new("kubernetes_namespace", &namespace_one)],
        )
        .await
        .expect("a delete retry claims after reconciliation");
        retry
            .finish()
            .await
            .expect("finish retry delete generation");
        // The second app's sibling quarantine still blocks its retry.
        assert!(matches!(
            claim(
                &state,
                app_two,
                "app_delete",
                app_two,
                true,
                vec![ResourceFence::dns("delete-fence-sibling.example.test")],
            )
            .await,
            Err(MutationLeaseError::Busy)
        ));

        server.abort();
        for (org, app, namespace) in [
            (org_one, app_one, namespace_one),
            (org_two, app_two, namespace_two),
        ] {
            for key in [namespace.as_str(), "delete-fence-sibling.example.test"] {
                sqlx::query(
                    "DELETE FROM external_resource_mutation_leases
                      WHERE resource_key = $1",
                )
                .bind(key)
                .execute(&pool)
                .await
                .expect("remove app-delete fence fixture");
            }
            sqlx::query("DELETE FROM apps WHERE id = $1")
                .bind(app)
                .execute(&pool)
                .await
                .expect("remove app-delete app fixture");
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove app-delete organization fixture");
        }
    }

    /// cap#336: a fence whose owner is still current is never selected, and
    /// a fence whose generation moved between the selection snapshot and
    /// the Kubernetes GET is never released by the stale snapshot.
    #[tokio::test]
    async fn app_delete_namespace_fence_preserves_current_and_raced_owners() {
        let pool = database_test_pool(4).await;
        // The race fixture's GET bumps its fence generation in the mock
        // server, injecting the SELECT-then-UPDATE race the CAS must lose.
        let (org_race, app_race, _, namespace_race) =
            stage_app_delete_namespace_fixture(&pool, Vec::new(), true).await;
        // A still-current owner: its deadlines are in the future, so the
        // pass must leave it infinite and owned.
        let (org_live, app_live, owner_live, namespace_live) =
            stage_app_delete_namespace_fixture(&pool, Vec::new(), false).await;

        let (server_url, mode, server) = mock_namespace_api_server(
            Some((pool.clone(), namespace_race.clone())),
            Arc::new(std::sync::atomic::AtomicI64::new(0)),
        )
        .await;
        let client = mock_kube_client(&server_url);

        mode.store(MOCK_NS_ABSENT, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client)
            .await
            .expect("reconcile app-delete fences during generation race");
        assert_eq!(
            owned_fence_count(
                &pool,
                "kubernetes_namespace",
                &[&namespace_race, &namespace_live]
            )
            .await,
            2,
            "the raced and unexpired fences must stay"
        );
        let raced_retained: bool = sqlx::query_scalar(
            "SELECT reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace_race)
        .fetch_one(&pool)
        .await
        .expect("verify raced fence retained");
        assert!(raced_retained, "a raced fence must stay infinite");
        let (live_retained, live_owner): (bool, Option<Uuid>) = sqlx::query_as(
            "SELECT reclaim_after = 'infinity'::timestamptz, owner_token
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace_live)
        .fetch_one(&pool)
        .await
        .expect("verify unexpired fence untouched");
        assert!(
            live_retained && live_owner == Some(owner_live),
            "a still-current owner must be untouched"
        );

        server.abort();
        for (org, app, namespace) in [
            (org_race, app_race, namespace_race),
            (org_live, app_live, namespace_live),
        ] {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(&namespace)
            .execute(&pool)
            .await
            .expect("remove app-delete fence fixture");
            sqlx::query("DELETE FROM apps WHERE id = $1")
                .bind(app)
                .execute(&pool)
                .await
                .expect("remove app-delete app fixture");
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove app-delete organization fixture");
        }
    }

    #[tokio::test]
    async fn unledgered_compensation_marker_survives_terminal_cleanup() {
        let pool = database_test_pool(4).await;
        let namespace = format!("unledgered-compensation-{}", Uuid::new_v4().simple());
        let (org_id, app_id) = insert_app(&pool, &format!("{namespace}.example.test")).await;
        sqlx::query("UPDATE apps SET namespace = $1 WHERE id = $2")
            .bind(&namespace)
            .bind(app_id)
            .execute(&pool)
            .await
            .unwrap();
        let state = state_with_pool(pool.clone());
        let mut owner = claim(
            &state,
            app_id,
            "deployment_apply",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::new("kubernetes_namespace", &namespace)],
        )
        .await
        .unwrap();
        let owner_token = owner.token;
        let generation = owner.resources[0].generation;
        assert!(!owner.has_retained_namespace_fence().await.unwrap());
        // Ledger persistence failed. The compensation path relabels before
        // DELETE, so neither lost responses nor finalizers permit name reuse.
        owner
            .relabel_namespace_fence_fail_closed(
                "kubernetes_namespace",
                RETAINED_DEPLOYMENT_NAMESPACE_OPERATION,
            )
            .await
            .unwrap();
        assert!(owner.has_retained_namespace_fence().await.unwrap());
        let app: crate::models::App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            crate::deployment_failure_cleanup::cleanup_after_terminal_apply_failure(
                &state,
                &app,
                Uuid::new_v4(),
                &mut owner,
                false,
                // Retained-fence short-circuit; provenance is not consulted.
                Ok(None),
            )
            .await,
            crate::deployment_failure_cleanup::CleanupFenceOutcome::RetainNamespaceFence,
        );
        let retained: (String, bool) = sqlx::query_as(
            "SELECT operation_kind, reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            retained,
            (RETAINED_DEPLOYMENT_NAMESPACE_OPERATION.to_string(), true)
        );
        drop(owner);
        sqlx::query("UPDATE app_mutation_leases SET locked_until = clock_timestamp() - interval '2 seconds', reclaim_after = clock_timestamp() - interval '1 second' WHERE app_id = $1")
            .bind(app_id).execute(&pool).await.unwrap();
        sqlx::query("UPDATE external_resource_mutation_leases SET locked_until = clock_timestamp() - interval '2 seconds' WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1")
            .bind(&namespace).execute(&pool).await.unwrap();
        reconcile_orphaned_deployment_apply_leases(&pool)
            .await
            .unwrap();
        assert!(matches!(
            claim(
                &state,
                app_id,
                "deployment_apply",
                Uuid::new_v4(),
                false,
                vec![ResourceFence::new("kubernetes_namespace", &namespace)]
            )
            .await,
            Err(MutationLeaseError::Busy)
        ));
        fn observation_client(absent: bool) -> kube::Client {
            kube::Client::new(
                tower::service_fn(
                    move |request: http::Request<kube::client::Body>| async move {
                        assert_eq!(
                            request.method(),
                            http::Method::GET,
                            "no unproven DELETE is authorized"
                        );
                        let name = request.uri().path().rsplit('/').next().unwrap();
                        let (code, value) = if absent {
                            (
                                404,
                                serde_json::json!({"apiVersion":"v1", "kind":"Status", "status":"Failure", "reason":"NotFound", "message":"absent", "code":404}),
                            )
                        } else {
                            (
                                200,
                                serde_json::json!({"apiVersion":"v1", "kind":"Namespace", "metadata":{
                                    "name":name, "uid":"unledgered-created-uid", "resourceVersion":"2",
                                    "deletionTimestamp":"2026-10-17T00:00:00Z", "finalizers":["kubernetes"]
                                }}),
                            )
                        };
                        Ok::<_, std::io::Error>(
                            http::Response::builder()
                                .status(code)
                                .body(axum::body::Body::from(serde_json::to_vec(&value).unwrap()))
                                .unwrap(),
                        )
                    },
                ),
                "default",
            )
        }
        let operation_id: Uuid = sqlx::query_scalar("SELECT operation_id FROM external_resource_mutation_leases WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1")
            .bind(&namespace).fetch_one(&pool).await.unwrap();
        // No ledger row exists: a still-Terminating namespace must remain
        // fenced anyway. Only an observed 404 converges compensation.
        let api = kube::Api::all(observation_client(false));
        assert!(
            !reconcile_one_retained_namespace(
                &pool,
                &api,
                owner_token,
                namespace.clone(),
                operation_id,
                generation,
                RETAINED_DEPLOYMENT_NAMESPACE_OPERATION,
                ProbeWindow {
                    batch_deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                    probe_timeout: RETAINED_NAMESPACE_PROBE_TIMEOUT,
                    captured_deadline: None,
                },
            )
            .await
            .unwrap()
        );
        let api = kube::Api::all(observation_client(true));
        assert!(
            reconcile_one_retained_namespace(
                &pool,
                &api,
                owner_token,
                namespace.clone(),
                operation_id,
                generation,
                RETAINED_DEPLOYMENT_NAMESPACE_OPERATION,
                ProbeWindow {
                    batch_deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                    probe_timeout: RETAINED_NAMESPACE_PROBE_TIMEOUT,
                    captured_deadline: None,
                },
            )
            .await
            .unwrap()
        );
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn retained_namespace_fence_releases_after_observed_deletion() {
        let pool = database_test_pool(4).await;
        let state = state_with_pool(pool.clone());

        // Primary fixture: the namespace fence plus a sibling edge fence
        // still owned by the same failed apply.
        let (org_one, app_one, owner_one, namespace_one) =
            stage_retained_namespace_fixture(&pool, vec![ResourceFence::edge_config()]).await;
        // Race fixture: its generation is bumped by the mock server during
        // the Kubernetes GET, after the reconciler's SELECT.
        let (org_two, app_two, _, namespace_two) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        // Vanished-app fixture: the app row is gone; the fence must still be
        // releasable so a future app reusing the name is not Busy forever.
        let (org_three, _, _, namespace_three) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        sqlx::query("DELETE FROM apps WHERE namespace = $1")
            .bind(&namespace_three)
            .execute(&pool)
            .await
            .expect("hard-delete vanished-app fixture app row");

        let (server_url, mode, server) = mock_namespace_api_server(
            Some((pool.clone(), namespace_two.clone())),
            Arc::new(std::sync::atomic::AtomicI64::new(0)),
        )
        .await;
        let client = mock_kube_client(&server_url);

        // An unobservable namespace (GET error) must retain the fence.
        mode.store(MOCK_NS_ERROR, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile retained fence with erroring API");
        assert_eq!(
            owned_fence_count(
                &pool,
                "kubernetes_namespace",
                &[&namespace_one, &namespace_two, &namespace_three]
            )
            .await,
            3,
            "an unobservable namespace must retain its fence"
        );

        // A live namespace (Terminating counts as existing) must retain it.
        mode.store(MOCK_NS_LIVE, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile retained fence with live namespace");
        assert_eq!(
            owned_fence_count(
                &pool,
                "kubernetes_namespace",
                &[&namespace_one, &namespace_two, &namespace_three]
            )
            .await,
            3,
            "a live namespace must retain its fence"
        );
        for namespace in [&namespace_one, &namespace_two, &namespace_three] {
            let still_retained: bool = sqlx::query_scalar(
                "SELECT reclaim_after = 'infinity'::timestamptz
                   FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace'
                    AND resource_key = $1",
            )
            .bind(namespace)
            .fetch_one(&pool)
            .await
            .expect("verify fence still retained");
            assert!(still_retained, "{namespace} must still be retained");
        }

        // Observed deletion: the exact fence releases, the raced fence does
        // not (generation moved under the SELECT), and the vanished-app fence
        // releases too.
        mode.store(MOCK_NS_ABSENT, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile retained fences after namespace deletion");
        assert_eq!(
            released_fence_count(
                &pool,
                "kubernetes_namespace",
                &[&namespace_one, &namespace_three]
            )
            .await,
            2,
            "only the exact fence and the vanished-app fence release"
        );
        let (one_owner, two_owner, three_owner): (Option<Uuid>, Option<Uuid>, Option<Uuid>) =
            sqlx::query_as(
                "SELECT
                    (SELECT owner_token FROM external_resource_mutation_leases
                      WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1),
                    (SELECT owner_token FROM external_resource_mutation_leases
                      WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $2),
                    (SELECT owner_token FROM external_resource_mutation_leases
                      WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $3)",
            )
            .bind(&namespace_one)
            .bind(&namespace_two)
            .bind(&namespace_three)
            .fetch_one(&pool)
            .await
            .expect("verify fence owners after release");
        assert_eq!(one_owner, None, "the exact observed-404 fence is released");
        assert!(two_owner.is_some(), "the raced fence is not released");
        assert_eq!(three_owner, None, "the vanished-app fence is released");

        // The sibling edge fence still in quarantine keeps the app owner
        // row owned: the operator-path guard must not clear it early.
        let app_one_owner: Option<Uuid> =
            sqlx::query_scalar("SELECT owner_token FROM app_mutation_leases WHERE app_id = $1")
                .bind(app_one)
                .fetch_one(&pool)
                .await
                .expect("load primary fixture app owner");
        assert_eq!(
            app_one_owner,
            Some(owner_one),
            "a sibling fence in quarantine keeps the app owner row owned"
        );

        // Once the sibling quarantine elapses, a retry claims the name.
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '2 seconds',
                    reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .execute(&pool)
        .await
        .expect("expire sibling edge quarantine");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE app_id = $1",
        )
        .bind(app_one)
        .execute(&pool)
        .await
        .expect("expire primary app reclaim window");
        let retry = claim(
            &state,
            app_one,
            "deployment_apply",
            Uuid::new_v4(),
            false,
            vec![
                ResourceFence::new("kubernetes_namespace", &namespace_one),
                ResourceFence::edge_config(),
            ],
        )
        .await
        .expect("a retry may claim the name after reconciliation");
        retry.finish().await.expect("finish retry generation");

        server.abort();
        for namespace in [&namespace_one, &namespace_two, &namespace_three] {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove retained-fence fixture");
        }
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .execute(&pool)
        .await
        .expect("remove sibling edge fixture");
        for (org, app) in [
            (org_one, Some(app_one)),
            (org_two, Some(app_two)),
            (org_three, None),
        ] {
            if let Some(app) = app {
                sqlx::query("DELETE FROM apps WHERE id = $1")
                    .bind(app)
                    .execute(&pool)
                    .await
                    .expect("remove retained-fence app fixture");
            }
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove retained-fence organization fixture");
        }
    }

    /// Devin (round 7): a retained marker whose namespace is live but no
    /// longer classifies as ours (external annotation rewrite, or a
    /// same-named replacement) used to be retained until a 404 that can
    /// never occur — the infinite fence stranded the namespace name on
    /// permanent Busy. Once the marker has settled (its owner long gone, so
    /// no DELETE can still be in flight — a live, non-deleting namespace
    /// proves none was accepted), the reconciler must bound it back to the
    /// ordinary reclaim quarantine. A not-yet-settled marker must stay
    /// infinite (fail closed).
    #[tokio::test]
    async fn settled_foreign_namespace_marker_bounds_instead_of_stranding() {
        let pool = database_test_pool(2).await;
        let (_, _, _, namespace) = stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let (server_url, _mode, server) =
            mock_namespace_api_server(None, Arc::new(std::sync::atomic::AtomicI64::new(0))).await;
        let client = mock_kube_client(&server_url);

        // Unsettled (owner vanished ~2 s ago): fail closed. The namespace
        // is live and foreign, but the owner may still have had a DELETE in
        // flight when its heartbeat lapsed — the marker must stay infinite.
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile unsettled foreign marker");
        assert_eq!(
            owned_fence_count(&pool, "kubernetes_namespace", &[&namespace]).await,
            1,
            "an unsettled foreign marker must stay retained"
        );
        let still_infinite: bool = sqlx::query_scalar(
            "SELECT reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("verify unsettled marker retained");
        assert!(still_infinite, "an unsettled marker must stay infinite");

        // Settled (owner long gone): the marker must bound to the ordinary
        // reclaim quarantine instead of stranding the name forever.
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '10 minutes'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("age the stranded marker past the settle margin");
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile settled foreign marker");
        assert_eq!(
            bounded_fence_count(&pool, "kubernetes_namespace", &[&namespace]).await,
            1,
            "a settled foreign marker must bound, not strand"
        );
        // The marker is now bounded on a FRESH full quarantine — never
        // immediately reclaimable (Devin round 8: the long-expired lease's
        // deadline would already be past).
        let (is_future, within_quarantine): (bool, bool) = sqlx::query_as(
            "SELECT reclaim_after > clock_timestamp(),
                    reclaim_after <= clock_timestamp() + interval '361 seconds'
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("load bounded marker deadline");
        assert!(
            is_future,
            "a bounded marker must never be immediately reclaimable"
        );
        assert!(
            within_quarantine,
            "a bounded marker gets one ordinary reclaim quarantine from now"
        );
        server.abort();
    }

    /// Same predicate the reconciler selects, not a name prefix: a
    /// panic leftover under another prefix would be probed and change an
    /// exact `released` count or page shape.
    async fn drop_leftover_retained_fence_fixtures(pool: &PgPool) {
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND operation_kind IN ($1, 'app_delete')
                AND reclaim_after = 'infinity'::timestamptz
                AND locked_until <= clock_timestamp()",
        )
        .bind(RETAINED_DEPLOYMENT_NAMESPACE_OPERATION)
        .execute(pool)
        .await
        .expect("drop leftover retained-fence fixtures");
    }

    /// cap#240: a slow prefix must not starve a later retained fence. The
    /// first `fair_page` probes each burn the full probe timeout, so the
    /// shared batch deadline is spent before a fence ordered after them can
    /// start. The next pass has to give that fence a real GET — not an
    /// already-expired timeout — and release it when the namespace is gone.
    #[tokio::test]
    async fn later_retained_fence_is_probed_after_slow_prefix_exhausts_the_batch() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        let probe = Duration::from_secs(2);
        // One wave per pass. The sequence is three probe windows (6s);
        // the extra second is slack so the cursor stamp's Postgres
        // round-trip cannot eat the budget. A batch equal to the sequence
        // would defer everyone: a few microseconds elapse before the
        // first future is polled. The next wave, one probe later, no
        // longer holds a full sequence.
        let batch = Duration::from_secs(7);
        let concurrency = 4usize;
        let page = retained_fence_fair_page(batch, probe, concurrency);
        assert_eq!(
            page, concurrency,
            "7s admits exactly one wave of `concurrency`; the next wave no longer holds a 6s sequence"
        );
        // Two full pages of slow fences ahead of the deleted namespace, so
        // it must survive pass 1 and pass 2 and release on pass 3.
        let slow_count = concurrency * 2;

        let pool = database_test_pool(4).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let mut slow_namespaces = Vec::with_capacity(slow_count);
        let mut orgs = Vec::with_capacity(slow_count + 1);
        for _ in 0..slow_count {
            let (org, _app, _token, namespace) =
                stage_retained_namespace_fixture(&pool, Vec::new()).await;
            slow_namespaces.push(namespace);
            orgs.push(org);
        }
        let (victim_org, _app, _token, victim_namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        orgs.push(victim_org);
        // Oldest-first cursor: the slow prefix sorts ahead of the deleted
        // namespace, which is the starvation order cap#240 describes.
        for namespace in &slow_namespaces {
            sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET updated_at = clock_timestamp() - interval '2 hours'
                  WHERE resource_scope = 'kubernetes_namespace'
                    AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("age slow-prefix cursor");
        }
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '1 hour'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .execute(&pool)
        .await
        .expect("age victim cursor behind the slow prefix");

        let gets = Arc::new(Mutex::new(Vec::<String>::new()));
        let slow = Arc::new(slow_namespaces.clone());
        let victim = victim_namespace.clone();
        let hang = probe * 5;
        let app = Router::new().fallback({
            let gets = Arc::clone(&gets);
            let slow = Arc::clone(&slow);
            let victim = victim.clone();
            move |request: axum::extract::Request| {
                let gets = Arc::clone(&gets);
                let slow = Arc::clone(&slow);
                let victim = victim.clone();
                async move {
                    let name = request
                        .uri()
                        .path()
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if request.method() == axum::http::Method::GET
                        && (slow.iter().any(|namespace| namespace == &name) || name == victim)
                    {
                        gets.lock().await.push(name.clone());
                    }
                    if name == victim {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "NotFound",
                                "message": "namespaces \"victim\" not found",
                                "code": 404
                            })),
                        )
                            .into_response();
                    }
                    if slow.iter().any(|namespace| namespace == &name) {
                        tokio::time::sleep(hang).await;
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "InternalError",
                                "message": "slow",
                                "code": 500
                            })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Status",
                            "status": "Failure",
                            "reason": "NotFound",
                            "message": "namespaces \"other\" not found",
                            "code": 404
                        })),
                    )
                        .into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind slow-prefix mock API");
        let address = listener.local_addr().expect("slow-prefix mock address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve slow-prefix mock API");
        });
        let client = mock_kube_client(&format!("http://{address}"));

        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client.clone(),
            batch,
            probe,
            concurrency,
        )
        .await
        .expect("first pass");
        let pass1 = gets.lock().await.clone();
        let contacted_slow: Vec<String> = pass1
            .iter()
            .filter(|name| slow_namespaces.iter().any(|namespace| namespace == *name))
            .cloned()
            .collect();
        let rotated: bool = sqlx::query_scalar(
            "SELECT COALESCE(bool_and(probed.updated_at > victim.updated_at), false)
               FROM external_resource_mutation_leases AS probed
               JOIN external_resource_mutation_leases AS victim
                 ON victim.resource_scope = 'kubernetes_namespace'
                AND victim.resource_key = $1
              WHERE probed.resource_scope = 'kubernetes_namespace'
                AND probed.resource_key = ANY($2)",
        )
        .bind(&victim_namespace)
        .bind(&contacted_slow)
        .fetch_one(&pool)
        .await
        .expect("compare probe cursor");
        assert!(
            rotated,
            "a started probe must rotate that fence behind fences this pass did not start; gets={pass1:?}"
        );
        assert!(
            !pass1.iter().any(|name| name == &victim_namespace),
            "the later fence must not be probed once the batch window is spent; gets={pass1:?}"
        );
        assert_eq!(
            released, 0,
            "the deleted namespace is past the first page and must stay fenced"
        );

        gets.lock().await.clear();
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client.clone(),
            batch,
            probe,
            concurrency,
        )
        .await
        .expect("second pass");
        let pass2 = gets.lock().await.clone();
        assert!(
            !pass2.iter().any(|name| name == &victim_namespace),
            "the second page of slow fences must still be ahead of the victim; gets={pass2:?}"
        );
        assert_eq!(
            released, 0,
            "the deleted namespace is still past the second page"
        );

        gets.lock().await.clear();
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client,
            batch,
            probe,
            concurrency,
        )
        .await
        .expect("third pass");
        let pass3 = gets.lock().await.clone();
        assert!(
            pass3.iter().any(|name| name == &victim_namespace),
            "pass 3 must GET the fence the first two passes skipped; gets={pass3:?}"
        );
        assert_eq!(
            released, 1,
            "the skipped deleted namespace must release on the pass that probes it"
        );
        let victim_released: bool = sqlx::query_scalar(
            "SELECT owner_token IS NULL
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .fetch_one(&pool)
        .await
        .expect("read victim fence after the 404 probe");
        assert!(
            victim_released,
            "the victim GET must have observed 404 and cleared that fence, not some other row"
        );

        server.abort();
        for namespace in slow_namespaces
            .iter()
            .chain(std::iter::once(&victim_namespace))
        {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove starvation-fixture fence");
        }
        for org in orgs {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove starvation-fixture organization");
        }
    }

    #[test]
    fn retained_fence_production_page_fits_inside_the_batch_deadline() {
        let page = retained_fence_fair_page(
            RETAINED_FENCE_BATCH_DEADLINE,
            RETAINED_NAMESPACE_PROBE_TIMEOUT,
            RETAINED_FENCE_RECONCILE_CONCURRENCY,
        );
        // Two waves of concurrency 4. The second is polled after one full
        // probe plus stamp and claim-clear, and still has a 90s sequence
        // (GET, pinned DELETE, confirmation). Exact equality (probe +
        // sequence) counts that wave and then skips it: the timeout fires
        // at or after the probe. A third wave must not fit.
        assert_eq!(page, 8);
        let waves = page / RETAINED_FENCE_RECONCILE_CONCURRENCY;
        assert_eq!(waves, 2);
        assert_eq!(
            RETAINED_FENCE_BATCH_DEADLINE,
            RETAINED_NAMESPACE_PROBE_TIMEOUT * (RETAINED_FENCE_SEQUENCE_CALLS + 1)
                + RETAINED_FENCE_WAVE_SLACK,
            "production must be probe + sequence + slack, not the 120s equality that skips the second wave"
        );
        assert!(
            RETAINED_FENCE_WAVE_SLACK < RETAINED_NAMESPACE_PROBE_TIMEOUT,
            "wave slack must not be large enough for fair_page to count a third wave"
        );
        let second_wave = RETAINED_NAMESPACE_PROBE_TIMEOUT;
        assert!(
            second_wave
                + RETAINED_FENCE_WAVE_SLACK
                + RETAINED_NAMESPACE_PROBE_TIMEOUT * RETAINED_FENCE_SEQUENCE_CALLS
                <= RETAINED_FENCE_BATCH_DEADLINE,
            "the second wave, polled after the timeout plus slack, must still hold a full sequence"
        );
        let third_wave = RETAINED_NAMESPACE_PROBE_TIMEOUT * 2;
        assert!(
            third_wave + RETAINED_NAMESPACE_PROBE_TIMEOUT * RETAINED_FENCE_SEQUENCE_CALLS
                > RETAINED_FENCE_BATCH_DEADLINE,
            "a third wave must not fit; admitting it with one probe left rotates an unfinished fence"
        );
        // A live owned retry is three Kubernetes calls (GET, pinned DELETE,
        // confirmation), each allowed a full probe window capped by the
        // batch. A batch shorter than that reintroduces the never-clears
        // bug even for a fence admitted at the start of the pass. The
        // remainder after that sequence is also sqlx's default
        // acquire_timeout (30s); DB work between those calls has to fit
        // in it when the fence is admitted at the start.
        let remainder = RETAINED_FENCE_BATCH_DEADLINE
            - RETAINED_NAMESPACE_PROBE_TIMEOUT * RETAINED_FENCE_SEQUENCE_CALLS;
        assert!(
            remainder >= Duration::from_secs(30),
            "DB work between the three calls has to fit in sqlx's default acquire_timeout when the fence is admitted at the start"
        );
    }

    /// A healthy pass (every namespace already gone) must still release the
    /// whole set in one call. The fairness gate only stops probes that would
    /// start without a full window; it must not hard-cap a pass whose probes
    /// return immediately. `fair_page + 1` is the count a static LIMIT would
    /// leave short.
    #[tokio::test]
    async fn retained_fence_pass_releases_every_absent_namespace_when_probes_are_fast() {
        let fence_count = retained_fence_fair_page(
            RETAINED_FENCE_BATCH_DEADLINE,
            RETAINED_NAMESPACE_PROBE_TIMEOUT,
            RETAINED_FENCE_RECONCILE_CONCURRENCY,
        ) + 1;
        let pool = database_test_pool(4).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let mut orgs = Vec::with_capacity(fence_count);
        let mut namespaces = Vec::with_capacity(fence_count);
        for _ in 0..fence_count {
            let (org, _app, _token, namespace) =
                stage_retained_namespace_fixture(&pool, Vec::new()).await;
            orgs.push(org);
            namespaces.push(namespace);
        }
        let (server_url, mode, server) =
            mock_namespace_api_server(None, Arc::new(std::sync::atomic::AtomicI64::new(0))).await;
        mode.store(MOCK_NS_ABSENT, std::sync::atomic::Ordering::SeqCst);
        let client = mock_kube_client(&server_url);
        let released = release_retained_deployment_namespace_fences_with(&pool, client)
            .await
            .expect("fast pass");
        assert_eq!(
            released, fence_count as u64,
            "instant 404s must all release in one pass; a hard page cap would leave some Busy"
        );
        server.abort();
        for namespace in &namespaces {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove fast-pass fixture fence");
        }
        for org in orgs {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove fast-pass fixture organization");
        }
    }

    /// cap#373: two replicas that selected the same oldest-first cursor
    /// must not both stamp it. The update compare-and-swaps that
    /// `updated_at`; the loser skips the probe. Restoring the winner's
    /// stamp puts the cursor back, so a replica that did not probe can
    /// claim it on a later pass.
    #[tokio::test]
    async fn retained_fence_probe_cursor_is_claimed_once_per_selected_updated_at() {
        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, _token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '1 hour'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("age the fixture cursor so a won stamp must move it");
        let selected = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select expired retained fences");
        let (
            owner_token,
            selected_namespace,
            operation_id,
            generation,
            operation_kind,
            previous_updated_at,
        ) = selected
            .into_iter()
            .find(|row| row.1 == namespace)
            .expect("fixture fence is selected");
        assert_eq!(selected_namespace, namespace);

        let (first, second) = tokio::join!(
            stamp_retained_fence_probe(
                &pool,
                &namespace,
                owner_token,
                generation,
                operation_id,
                &operation_kind,
                previous_updated_at,
                120,
            ),
            stamp_retained_fence_probe(
                &pool,
                &namespace,
                owner_token,
                generation,
                operation_id,
                &operation_kind,
                previous_updated_at,
                120,
            ),
        );
        let first = first.expect("first claim");
        let second = second.expect("second claim");
        let wins = [first, second].into_iter().flatten().collect::<Vec<_>>();
        assert_eq!(
            wins.len(),
            1,
            "two replicas holding the same selected cursor must not both claim it"
        );
        let stamped = wins[0];
        assert_ne!(
            stamped, previous_updated_at,
            "a won claim must move the probe cursor"
        );
        let hidden = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select while the claim is in flight");
        assert!(
            hidden.iter().all(|row| row.1 != namespace),
            "a replica that selects after the stamp must not see the in-flight fence"
        );
        let third = stamp_retained_fence_probe(
            &pool,
            &namespace,
            owner_token,
            generation,
            operation_id,
            &operation_kind,
            previous_updated_at,
            120,
        )
        .await
        .expect("third claim");
        assert!(
            third.is_none(),
            "a later replica still holding the pre-claim cursor must not stamp over the winner"
        );

        restore_retained_fence_probe_cursor(
            &pool,
            &namespace,
            owner_token,
            generation,
            operation_id,
            &operation_kind,
            previous_updated_at,
            stamped,
        )
        .await
        .expect("restore cursor");
        let after_restore = stamp_retained_fence_probe(
            &pool,
            &namespace,
            owner_token,
            generation,
            operation_id,
            &operation_kind,
            previous_updated_at,
            120,
        )
        .await
        .expect("claim after restore");
        assert!(
            after_restore.is_some(),
            "restoring the cursor must make the unprobed fence claimable again"
        );

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove claim-fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove claim-fixture organization");
    }

    /// cap#373: a replica that starts after another has stamped must not
    /// GET that fence. The claim parks `updated_at` in the future;
    /// selection ignores it. Clearing the claim makes the next pass probe
    /// and release an absent namespace. `locked_until` is not the claim.
    #[tokio::test]
    async fn later_pass_does_not_reprobe_an_in_flight_retained_fence_claim() {
        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, _token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '1 hour'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("age the fixture cursor");
        let (
            owner_token,
            _selected_namespace,
            operation_id,
            generation,
            operation_kind,
            previous_updated_at,
        ) = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select expired retained fences")
            .into_iter()
            .find(|row| row.1 == namespace)
            .expect("fixture fence is selected");
        let stamped = stamp_retained_fence_probe(
            &pool,
            &namespace,
            owner_token,
            generation,
            operation_id,
            &operation_kind,
            previous_updated_at,
            120,
        )
        .await
        .expect("claim")
        .expect("the selected cursor is claimable");

        let (server_url, mode, server) =
            mock_namespace_api_server(None, Arc::new(std::sync::atomic::AtomicI64::new(0))).await;
        mode.store(MOCK_NS_ABSENT, std::sync::atomic::Ordering::SeqCst);
        let client = mock_kube_client(&server_url);
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client.clone(),
            Duration::from_secs(7),
            Duration::from_secs(2),
            1,
        )
        .await
        .expect("pass while the claim is held");
        assert_eq!(
            released, 0,
            "a later pass must not probe a cursor another replica still holds"
        );
        let still_owned: bool = sqlx::query_scalar(
            "SELECT owner_token IS NOT NULL
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("owner during the in-flight claim");
        assert!(
            still_owned,
            "skipping the in-flight fence must not release it"
        );

        clear_retained_fence_probe_claim(
            &pool,
            &namespace,
            owner_token,
            generation,
            operation_id,
            &operation_kind,
            stamped,
        )
        .await
        .expect("clear the claim");
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client,
            Duration::from_secs(7),
            Duration::from_secs(2),
            1,
        )
        .await
        .expect("pass after the claim is cleared");
        assert_eq!(
            released, 1,
            "clearing the claim must let the next pass probe and release the absent namespace"
        );

        server.abort();
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove in-flight-claim fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove in-flight-claim fixture organization");
    }

    /// cap#373: a parked cursor hides the fence for exactly one budget, then
    /// returns it to the eligible set (the crash case: no claim clear ever
    /// ran). This is what bounds the worst case a crashed replica can cost.
    #[tokio::test]
    async fn stamped_probe_cursor_hides_the_fence_for_one_budget_then_returns_it() {
        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, _token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '1 hour'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("age the fixture cursor");
        let (
            owner_token,
            _selected_namespace,
            operation_id,
            generation,
            operation_kind,
            previous_updated_at,
        ) = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select expired retained fences")
            .into_iter()
            .find(|row| row.1 == namespace)
            .expect("fixture fence is selected");
        // A one-second budget, then no claim clear (the crash shape).
        stamp_retained_fence_probe(
            &pool,
            &namespace,
            owner_token,
            generation,
            operation_id,
            &operation_kind,
            previous_updated_at,
            1,
        )
        .await
        .expect("claim with a one-second budget")
        .expect("the selected cursor is claimable");
        let hidden = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select while the claim is parked");
        assert!(
            hidden.iter().all(|row| row.1 != namespace),
            "the parked future cursor must hide the fence from selection"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        let returned = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select after the budget elapsed");
        assert!(
            returned.iter().any(|row| row.1 == namespace),
            "the fence must return to the eligible set once the parked budget elapses"
        );

        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove parked-cursor fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove parked-cursor fixture organization");
    }

    /// cap#373: two concurrent passes over overlapping snapshots must probe
    /// each fence exactly once. The stamp compare-and-swap arbitrates every
    /// entry: the loser skips the probe, so the fake API sees one GET per
    /// namespace and the exactly-once release CAS clears each fence once.
    #[tokio::test]
    async fn two_concurrent_passes_probe_each_retained_fence_once() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        let pool = database_test_pool(4).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let mut orgs = Vec::with_capacity(2);
        let mut namespaces = Vec::with_capacity(2);
        for _ in 0..2 {
            let (org, _app, _token, namespace) =
                stage_retained_namespace_fixture(&pool, Vec::new()).await;
            orgs.push(org);
            namespaces.push(namespace);
        }
        let gets = Arc::new(Mutex::new(Vec::<String>::new()));
        let tracked = Arc::new(namespaces.clone());
        let app = Router::new().fallback({
            let gets = Arc::clone(&gets);
            let tracked = Arc::clone(&tracked);
            move |request: axum::extract::Request| {
                let gets = Arc::clone(&gets);
                let tracked = Arc::clone(&tracked);
                async move {
                    let name = request
                        .uri()
                        .path()
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if request.method() == axum::http::Method::GET
                        && tracked.iter().any(|namespace| namespace == &name)
                    {
                        gets.lock().await.push(name);
                    }
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Status",
                            "status": "Failure",
                            "reason": "NotFound",
                            "message": "namespaces \"ns\" not found",
                            "code": 404
                        })),
                    )
                        .into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind concurrent-passes mock API");
        let address = listener
            .local_addr()
            .expect("concurrent-passes mock API address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve concurrent-passes mock API");
        });
        let client = mock_kube_client(&format!("http://{address}"));

        let (first, second) = tokio::join!(
            release_retained_deployment_namespace_fences_budgeted(
                &pool,
                client.clone(),
                Duration::from_secs(7),
                Duration::from_secs(2),
                4,
            ),
            release_retained_deployment_namespace_fences_budgeted(
                &pool,
                client.clone(),
                Duration::from_secs(7),
                Duration::from_secs(2),
                4,
            ),
        );
        let released =
            first.expect("first concurrent pass") + second.expect("second concurrent pass");
        assert_eq!(
            released, 2,
            "both absent namespaces must release exactly once across the two passes"
        );
        let observed = gets.lock().await.clone();
        for namespace in &namespaces {
            assert_eq!(
                observed
                    .iter()
                    .filter(|name| name.as_str() == namespace.as_str())
                    .count(),
                1,
                "each fence must be probed exactly once: the stamp CAS must arbitrate the overlapping snapshots; gets={observed:?}"
            );
        }

        server.abort();
        for namespace in &namespaces {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove concurrent-passes fixture fence");
        }
        for org in orgs {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove concurrent-passes fixture organization");
        }
    }

    /// cap#240: selection is OLDEST CURSOR FIRST, deterministically. The
    /// rotation guarantee (a deferred fence is admitted ahead of the
    /// fences a pass already probed) rests on this order; `ORDER BY
    /// random()` would make every pass a fresh lottery, which is exactly
    /// what issue #240 closed as "a random chance, not a bounded
    /// guarantee". 12 rows make an accidental ascending order under a
    /// random permutation impossible for the sabotage proof.
    #[tokio::test]
    async fn retained_fence_selection_is_oldest_cursor_first() {
        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        const FIXTURES: usize = 12;
        let mut orgs = Vec::with_capacity(FIXTURES);
        let mut namespaces = Vec::with_capacity(FIXTURES);
        for _ in 0..FIXTURES {
            let (org, _app, _token, namespace) =
                stage_retained_namespace_fixture(&pool, Vec::new()).await;
            orgs.push(org);
            namespaces.push(namespace);
        }
        // Distinct, increasing ages so the intended order is total.
        for (index, namespace) in namespaces.iter().enumerate() {
            sqlx::query(
                "UPDATE external_resource_mutation_leases
                    SET updated_at = clock_timestamp()
                        - ($2::bigint * interval '1 minute')
                  WHERE resource_scope = 'kubernetes_namespace'
                    AND resource_key = $1",
            )
            .bind(namespace)
            .bind((index + 1) as i64)
            .execute(&pool)
            .await
            .expect("age the selection fixture cursor");
        }
        let selected = select_expired_retained_namespace_fences(&pool)
            .await
            .expect("select expired retained fences");
        let observed: Vec<String> = selected.into_iter().map(|row| row.1).collect();
        // Ages were staged strictly decreasing along the insertion order,
        // so oldest-cursor-first is exactly the REVERSED insertion order.
        let mut oldest_first = namespaces.clone();
        oldest_first.reverse();
        assert_eq!(
            observed, oldest_first,
            "selection must be oldest cursor first, resource_key ascending as the tie-break"
        );

        for namespace in &namespaces {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove selection-order fixture fence");
        }
        for org in orgs {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove selection-order fixture organization");
        }
    }

    #[test]
    fn sequence_budget_rejects_a_single_remaining_probe_window() {
        let probe = Duration::from_secs(30);
        let one_window = ProbeWindow {
            batch_deadline: tokio::time::Instant::now() + probe,
            probe_timeout: probe,
            captured_deadline: None,
        };
        assert!(
            !one_window.has_sequence_budget(),
            "one probe window covers the GET only; the DELETE and confirmation would expire"
        );
        let admits = ProbeWindow {
            batch_deadline: tokio::time::Instant::now()
                + probe * RETAINED_FENCE_SEQUENCE_CALLS
                + Duration::from_secs(1),
            probe_timeout: probe,
            captured_deadline: None,
        };
        assert!(
            admits.has_sequence_budget(),
            "a batch that still holds the full sequence must admit"
        );
        // The wave-slack bound (cap#373): a batch of exactly probe +
        // sequence still admits the first wave, but the wave polled one
        // probe later — the second — no longer holds a full sequence,
        // while probe + sequence + slack does. Past the slack it defers.
        let now = tokio::time::Instant::now();
        let sequence = probe * RETAINED_FENCE_SEQUENCE_CALLS;
        let tight = ProbeWindow {
            batch_deadline: now + probe + sequence,
            probe_timeout: probe,
            captured_deadline: None,
        };
        let with_slack = ProbeWindow {
            batch_deadline: now + probe + sequence + RETAINED_FENCE_WAVE_SLACK,
            probe_timeout: probe,
            captured_deadline: None,
        };
        let polled_late = ProbeWindow {
            batch_deadline: now - probe + sequence + RETAINED_FENCE_WAVE_SLACK,
            probe_timeout: probe,
            captured_deadline: None,
        };
        let past_slack = ProbeWindow {
            batch_deadline: now - probe - Duration::from_millis(1)
                + sequence
                + RETAINED_FENCE_WAVE_SLACK,
            probe_timeout: probe,
            captured_deadline: None,
        };
        assert!(tight.has_sequence_budget(), "the first wave is admissible");
        assert!(
            !polled_late.has_sequence_budget(),
            "the wave polled one probe later must no longer fit without slack"
        );
        assert!(
            with_slack.has_sequence_budget(),
            "wave slack must still admit the wave a full probe timeout left nearly a sequence"
        );
        assert!(
            !past_slack.has_sequence_budget(),
            "slack is a bound; an overrun past it must defer the fence instead of starting a short sequence"
        );
    }

    #[test]
    fn follow_up_deadline_ignores_a_nearly_spent_captured_instant() {
        let now = tokio::time::Instant::now();
        let window = ProbeWindow {
            batch_deadline: now + Duration::from_secs(90),
            probe_timeout: Duration::from_secs(30),
            captured_deadline: Some(now + Duration::from_millis(200)),
        };
        assert_eq!(
            window.request_deadline(),
            window.captured_deadline.unwrap(),
            "the admitted GET keeps the captured instant"
        );
        let follow = window.follow_up_deadline();
        assert!(
            follow > now + Duration::from_secs(20),
            "a follow-up must not inherit a nearly spent GET deadline"
        );
        assert!(follow <= window.batch_deadline);

        let expired = ProbeWindow {
            batch_deadline: now - Duration::from_secs(1),
            probe_timeout: Duration::from_secs(30),
            captured_deadline: Some(now + Duration::from_secs(30)),
        };
        assert!(
            expired.follow_up_deadline() <= now,
            "a passed batch deadline fail-closes the follow-up even while the captured GET window is still open"
        );
        assert!(
            expired.request_deadline() > now,
            "the admitted GET still uses its captured instant; only follow-ups are capped by the batch"
        );
    }

    /// Namespace API that delays only `/namespaces/` calls. Other paths
    /// answer immediately so client discovery cannot consume the probe
    /// window. `owned_generation: Some` serves the ledgered CAP-created
    /// shape; `None` serves a live foreign namespace. A DELETE flips later
    /// GETs to 404 after the same delay, so the confirmation probe is slow
    /// too.
    async fn delayed_namespace_server(
        owned_generation: Option<i64>,
        delay: Duration,
    ) -> (
        String,
        Arc<std::sync::atomic::AtomicU32>,
        Arc<std::sync::atomic::AtomicU32>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicBool;

        let gets = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let deletes = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let deleted = Arc::new(AtomicBool::new(false));
        let gets_state = Arc::clone(&gets);
        let deletes_state = Arc::clone(&deletes);
        let deleted_state = Arc::clone(&deleted);
        let app = Router::new().fallback(move |request: axum::extract::Request| {
            let gets = Arc::clone(&gets_state);
            let deletes = Arc::clone(&deletes_state);
            let deleted = Arc::clone(&deleted_state);
            async move {
                let path = request.uri().path().to_string();
                let namespace_call = path.contains("/namespaces/");
                if !namespace_call {
                    // Discovery and other client chatter must not consume
                    // the probe window. Same instant shape the other mocks
                    // return for every path.
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Namespace",
                            "metadata": {
                                "name": "discovery",
                                "uid": "discovery",
                                "resourceVersion": "1"
                            }
                        })),
                    )
                        .into_response();
                }
                tokio::time::sleep(delay).await;
                let name = path.rsplit('/').next().unwrap_or("ns").to_string();
                if request.method() == axum::http::Method::DELETE {
                    deletes.fetch_add(1, Ordering::SeqCst);
                    deleted.store(true, Ordering::SeqCst);
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Status",
                            "status": "Success",
                            "code": 200
                        })),
                    )
                        .into_response();
                }
                gets.fetch_add(1, Ordering::SeqCst);
                if deleted.load(Ordering::SeqCst) {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Status",
                            "status": "Failure",
                            "reason": "NotFound",
                            "message": "namespaces \"ns\" not found",
                            "code": 404
                        })),
                    )
                        .into_response();
                }
                let Some(generation) = owned_generation else {
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Namespace",
                            "metadata": {
                                "name": name,
                                "uid": "foreign",
                                "resourceVersion": "1"
                            }
                        })),
                    )
                        .into_response();
                };
                let annotations = std::collections::BTreeMap::from([
                    (
                        enclava_engine::apply::generation::MUTATION_GENERATION_ANNOTATION
                            .to_string(),
                        generation.to_string(),
                    ),
                    (
                        enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                            .to_string(),
                        generation.to_string(),
                    ),
                ]);
                (
                    StatusCode::OK,
                    Json(json!({
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {
                            "name": name,
                            "uid": "fixture",
                            "resourceVersion": "1",
                            "creationTimestamp": "2026-10-01T00:00:00Z",
                            "annotations": annotations,
                            "managedFields": [{
                                "manager": "enclava-platform",
                                "apiVersion": "v1",
                                "time": "2026-01-01T00:00:00Z",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {
                                    "f:metadata": {
                                        "f:annotations": {
                                            format!(
                                                "f:{}",
                                                enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                                            ): {}
                                        }
                                    }
                                }
                            }]
                        }
                    })),
                )
                    .into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind delayed-namespace mock");
        let address = listener
            .local_addr()
            .expect("delayed-namespace mock address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve delayed-namespace mock");
        });
        (format!("http://{address}"), gets, deletes, server)
    }

    /// cap#373: a GET that consumes most of the admitted probe window must
    /// not starve the pinned DELETE or the confirmation GET. `delay` is
    /// longer than the remainder of that window, and two follow-ups cannot
    /// share one fresh probe window either — each call needs its own. The
    /// batch still has room, so the cap is not what would fail this pass.
    #[tokio::test]
    async fn slow_owned_namespace_get_still_completes_the_pinned_delete() {
        let probe = Duration::from_secs(3);
        let batch = Duration::from_secs(20);
        let delay = Duration::from_secs(2);
        assert!(delay < probe, "the admitted GET must fit its own window");
        assert!(
            delay > probe - delay,
            "sabotage: the DELETE must be longer than the captured window's remainder"
        );
        assert!(
            delay + delay > probe,
            "sabotage: DELETE and confirmation must not fit in one shared follow-up window"
        );
        assert!(
            probe + delay + delay < batch,
            "the batch cap must not be what fails this pass"
        );

        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, _token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let generation: i64 = sqlx::query_scalar(
            "SELECT generation FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("load retained fence generation");
        let (url, gets, deletes, server) = delayed_namespace_server(Some(generation), delay).await;
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            mock_kube_client(&url),
            batch,
            probe,
            1,
        )
        .await
        .expect("reconcile a slow owned namespace");
        assert_eq!(
            released, 1,
            "a slow GET must not starve the pinned DELETE or the confirmation GET"
        );
        assert!(
            deletes.load(Ordering::SeqCst) >= 1,
            "the pinned DELETE must have been accepted"
        );
        assert!(
            gets.load(Ordering::SeqCst) >= 2,
            "the admission GET and the confirmation GET must both have completed"
        );
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("read the owned fence after the slow delete");
        assert_eq!(owner, None, "the exact fence must be cleared");
        server.abort();
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove slow-delete fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove slow-delete fixture organization");
    }

    /// Same shared-window bug on the foreign-namespace bounding re-check: a
    /// slow admission GET must not time out the re-check that commits the
    /// bound. The marker has already settled.
    #[tokio::test]
    async fn slow_foreign_namespace_get_still_bounds_on_its_own_recheck_window() {
        let probe = Duration::from_secs(3);
        let batch = Duration::from_secs(20);
        let delay = Duration::from_secs(2);
        assert!(delay < probe);
        assert!(delay > probe - delay);

        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, _token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '10 minutes'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("age the foreign marker past the settle margin");
        let (url, gets, deletes, server) = delayed_namespace_server(None, delay).await;
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            mock_kube_client(&url),
            batch,
            probe,
            1,
        )
        .await
        .expect("reconcile a slow foreign namespace");
        assert_eq!(
            released, 1,
            "a slow admission GET must not time out the bounding re-check"
        );
        assert_eq!(
            deletes.load(Ordering::SeqCst),
            0,
            "a foreign namespace must be bounded, not deleted"
        );
        assert!(
            gets.load(Ordering::SeqCst) >= 2,
            "the admission GET and the bounding re-check must both have completed"
        );
        let (infinite, is_future): (bool, bool) = sqlx::query_as(
            "SELECT reclaim_after = 'infinity'::timestamptz,
                    reclaim_after > clock_timestamp()
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("load the bounded marker");
        assert!(!infinite, "a settled foreign marker must not stay infinite");
        assert!(
            is_future,
            "the bound must be a fresh quarantine, not already past"
        );
        server.abort();
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove slow-recheck fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove slow-recheck fixture organization");
    }

    /// cap#373: a later wave that still has one probe window must not admit
    /// a live owned fence. Reconciliation may still need a GET, a pinned
    /// DELETE, and a confirmation. Admitting it would spend the window on
    /// the GET, then clear the claim and rotate a fence the DELETE never
    /// finished. The next pass, which still has the sequence, must issue
    /// that DELETE and release the fence.
    #[tokio::test]
    async fn later_wave_does_not_rotate_an_owned_fence_without_sequence_budget() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicU32;

        let probe = Duration::from_secs(2);
        let batch = Duration::from_secs(7);
        let delay = Duration::from_secs(1);
        let sequence = probe * RETAINED_FENCE_SEQUENCE_CALLS;
        assert!(batch > sequence, "the first wave must be admissible");
        assert!(
            batch - probe < sequence,
            "after one burned probe the sequence must no longer fit"
        );
        assert!(
            batch - probe >= probe,
            "sabotage: the old one-window gate would still admit"
        );
        assert!(
            delay * 3 < batch - probe,
            "sabotage: those three calls would finish in the leftover window"
        );

        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (slow_org, _slow_app, _slow_token, slow_namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let (victim_org, _victim_app, _victim_token, victim_namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let victim_generation: i64 = sqlx::query_scalar(
            "SELECT generation FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .fetch_one(&pool)
        .await
        .expect("load victim fence generation");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '2 hours'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&slow_namespace)
        .execute(&pool)
        .await
        .expect("age the slow prefix ahead of the victim");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '1 hour'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .execute(&pool)
        .await
        .expect("age the victim behind the slow prefix");
        let victim_cursor_before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT updated_at FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .fetch_one(&pool)
        .await
        .expect("read the victim cursor before the short pass");

        let gets = Arc::new(Mutex::new(Vec::<String>::new()));
        let deletes = Arc::new(AtomicU32::new(0));
        let deleted = Arc::new(AtomicBool::new(false));
        let hang = probe * 5;
        let app = Router::new().fallback({
            let gets = Arc::clone(&gets);
            let deletes = Arc::clone(&deletes);
            let deleted = Arc::clone(&deleted);
            let slow_namespace = slow_namespace.clone();
            let victim_namespace = victim_namespace.clone();
            move |request: axum::extract::Request| {
                let gets = Arc::clone(&gets);
                let deletes = Arc::clone(&deletes);
                let deleted = Arc::clone(&deleted);
                let slow_namespace = slow_namespace.clone();
                let victim_namespace = victim_namespace.clone();
                async move {
                    let path = request.uri().path().to_string();
                    if !path.contains("/namespaces/") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Namespace",
                                "metadata": {
                                    "name": "discovery",
                                    "uid": "discovery",
                                    "resourceVersion": "1"
                                }
                            })),
                        )
                            .into_response();
                    }
                    let name = path.rsplit('/').next().unwrap_or("").to_string();
                    if name == slow_namespace {
                        if request.method() == axum::http::Method::GET {
                            gets.lock().await.push(name);
                        }
                        tokio::time::sleep(hang).await;
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "code": 500
                            })),
                        )
                            .into_response();
                    }
                    if name != victim_namespace {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "reason": "NotFound",
                                "code": 404
                            })),
                        )
                            .into_response();
                    }
                    tokio::time::sleep(delay).await;
                    if request.method() == axum::http::Method::DELETE {
                        deletes.fetch_add(1, Ordering::SeqCst);
                        deleted.store(true, Ordering::SeqCst);
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Success",
                                "code": 200
                            })),
                        )
                            .into_response();
                    }
                    if request.method() == axum::http::Method::GET {
                        gets.lock().await.push(name.clone());
                    }
                    if deleted.load(Ordering::SeqCst) {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "reason": "NotFound",
                                "code": 404
                            })),
                        )
                            .into_response();
                    }
                    let annotations = std::collections::BTreeMap::from([
                        (
                            enclava_engine::apply::generation::MUTATION_GENERATION_ANNOTATION
                                .to_string(),
                            victim_generation.to_string(),
                        ),
                        (
                            enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                                .to_string(),
                            victim_generation.to_string(),
                        ),
                    ]);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "Namespace",
                            "metadata": {
                                "name": name,
                                "uid": "fixture",
                                "resourceVersion": "1",
                                "creationTimestamp": "2026-10-01T00:00:00Z",
                                "annotations": annotations,
                                "managedFields": [{
                                    "manager": "enclava-platform",
                                    "apiVersion": "v1",
                                    "time": "2026-01-01T00:00:00Z",
                                    "fieldsType": "FieldsV1",
                                    "fieldsV1": {
                                        "f:metadata": {
                                            "f:annotations": {
                                                format!(
                                                    "f:{}",
                                                    enclava_engine::apply::generation::NAMESPACE_CREATED_BY_ANNOTATION
                                                ): {}
                                            }
                                        }
                                    }
                                }]
                            }
                        })),
                    )
                        .into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sequence-budget mock");
        let address = listener.local_addr().expect("sequence-budget mock address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve sequence-budget mock");
        });
        let client = mock_kube_client(&format!("http://{address}"));

        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client.clone(),
            batch,
            probe,
            1,
        )
        .await
        .expect("pass that can finish only the slow prefix");
        let pass1 = gets.lock().await.clone();
        assert!(
            pass1.iter().any(|name| name == &slow_namespace),
            "the prefix must burn its probe so the victim is checked with one window left; gets={pass1:?}"
        );
        assert!(
            !pass1.iter().any(|name| name == &victim_namespace),
            "the owned fence must not be probed once the sequence no longer fits; gets={pass1:?}"
        );
        assert_eq!(released, 0, "the deferred owned fence must stay retained");
        assert_eq!(
            deletes.load(Ordering::SeqCst),
            0,
            "a deferred fence must not issue the pinned DELETE"
        );
        let victim_cursor_after: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT updated_at FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .fetch_one(&pool)
        .await
        .expect("read the victim cursor after the short pass");
        assert_eq!(
            victim_cursor_before, victim_cursor_after,
            "deferring the fence must not rotate its cursor"
        );

        gets.lock().await.clear();
        let released =
            release_retained_deployment_namespace_fences_budgeted(&pool, client, batch, probe, 1)
                .await
                .expect("pass with a fresh sequence budget");
        let pass2 = gets.lock().await.clone();
        assert!(
            pass2.iter().any(|name| name == &victim_namespace),
            "the next pass must GET the fence this pass deferred; gets={pass2:?}"
        );
        assert!(
            deletes.load(Ordering::SeqCst) >= 1,
            "the admitted owned fence must issue the pinned DELETE"
        );
        assert_eq!(
            released, 1,
            "the owned fence must release once the sequence fits"
        );
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&victim_namespace)
        .fetch_one(&pool)
        .await
        .expect("read the owned fence after the full-sequence pass");
        assert_eq!(owner, None, "the exact owned fence must be cleared");

        server.abort();
        for namespace in [&slow_namespace, &victim_namespace] {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove sequence-budget fixture fence");
        }
        for org in [slow_org, victim_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove sequence-budget fixture organization");
        }
    }

    /// Same database as [`database_test_pool`], with every connection
    /// aborting a statement that waits more than 500 ms for a lock. The
    /// reconciler's stamp and claim clear touch only the fence row, so a
    /// test that locks a different row of the release transaction injects
    /// one failing statement — a reconciliation error after a successful
    /// stamp — and every later statement still succeeds.
    async fn database_test_pool_with_lock_timeout(max_connections: u32) -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SET lock_timeout = '500ms'")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(&database_url)
            .await
            .expect("connect mutation lease test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate mutation lease test database");
        pool
    }

    /// Mock Kubernetes API server for the probe-gate pins. Every namespace
    /// GET is recorded by name and answered 404 (the namespace is gone),
    /// except a name in `hang`, whose request sleeps for the given delay —
    /// longer than the probe window — and then fails. Discovery and other
    /// client chatter answer without being recorded, so the log holds
    /// probes only.
    async fn recording_absent_namespace_server(
        hang: Option<(String, Duration)>,
    ) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        let gets = Arc::new(Mutex::new(Vec::<String>::new()));
        let app = Router::new().fallback({
            let gets = Arc::clone(&gets);
            move |request: axum::extract::Request| {
                let gets = Arc::clone(&gets);
                let hang = hang.clone();
                async move {
                    let path = request.uri().path().to_string();
                    if !path.contains("/namespaces/") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "apiVersion": "v1",
                                "kind": "Namespace",
                                "metadata": {
                                    "name": "discovery", "uid": "discovery", "resourceVersion": "1"
                                }
                            })),
                        )
                            .into_response();
                    }
                    let name = path.rsplit('/').next().unwrap_or("").to_string();
                    if request.method() == axum::http::Method::GET {
                        gets.lock().await.push(name.clone());
                    }
                    if let Some((slow, delay)) = hang.as_ref()
                        && slow == &name
                    {
                        tokio::time::sleep(*delay).await;
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({
                                "apiVersion": "v1", "kind": "Status",
                                "status": "Failure", "reason": "InternalError",
                                "message": "slow", "code": 500
                            })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "apiVersion": "v1", "kind": "Status",
                            "status": "Failure", "reason": "NotFound",
                            "message": "namespace not found", "code": 404
                        })),
                    )
                        .into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind recording-namespace mock API");
        let address = listener
            .local_addr()
            .expect("recording-namespace mock address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve recording-namespace mock API");
        });
        (format!("http://{address}"), gets, server)
    }

    /// True once a backend waits for a lock on the probe-cursor stamp — the
    /// only statement of a pass that `RETURNING updated_at` — so a test
    /// knows the stamp is in flight before it lets the statement finish.
    async fn stamp_waiting_for_a_lock(pool: &PgPool, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_stat_activity
                  WHERE wait_event_type = 'Lock'
                    AND query LIKE '%external_resource_mutation_leases%'
                    AND query LIKE '%RETURNING updated_at%'",
            )
            .fetch_one(pool)
            .await
            .expect("count lock waits on the probe-cursor stamp");
            if waiting > 0 {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// cap#373 QA sabotage S6a: the post-stamp gate, pinned on its own (the
    /// pre-stamp gate stays). The stamp is the first await after admission.
    /// A stamp whose own round trip consumes the sequence budget — here the
    /// test holds the fence row `FOR UPDATE` until the budget is spent, so
    /// the stamp returns only then — must put the cursor back and return
    /// before the probe: never probe on an expired window, never rotate the
    /// fence to the back of the queue through the claim clear.
    #[tokio::test]
    async fn stamp_that_consumes_the_sequence_restores_the_cursor_without_probing() {
        let probe = Duration::from_secs(2);
        let sequence = probe * RETAINED_FENCE_SEQUENCE_CALLS;
        // Admissible when the pass starts: one spare probe beyond the
        // sequence, which is what the held stamp consumes.
        let batch = sequence + probe;
        let hold = probe * 2;
        assert!(batch > sequence, "the pre-stamp gate must admit the fence");
        assert!(
            hold + sequence > batch,
            "a stamp returning after `hold` no longer holds the sequence"
        );

        let pool = database_test_pool(3).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        // Oldest cursor, so this fence is the pass's first entry whatever
        // else the shared table still carries.
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '3 hours'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("age the stamped fixture to the head of the pass");
        let mut blocker = pool.begin().await.expect("open the blocking transaction");
        let cursor_before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT updated_at FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1
                FOR UPDATE",
        )
        .bind(&namespace)
        .fetch_one(&mut *blocker)
        .await
        .expect("hold the fence row so the stamp waits");

        let (url, gets, server) = recording_absent_namespace_server(None).await;
        let client = mock_kube_client(&url);
        let pass_pool = pool.clone();
        let pass_client = client.clone();
        let started = tokio::time::Instant::now();
        let pass = tokio::spawn(async move {
            release_retained_deployment_namespace_fences_budgeted(
                &pass_pool,
                pass_client,
                batch,
                probe,
                1,
            )
            .await
        });
        assert!(
            stamp_waiting_for_a_lock(&pool, Duration::from_secs(3)).await,
            "the stamp must be in flight — waiting on the held row — after the pre-stamp gate admitted the fence"
        );
        tokio::time::sleep_until(started + hold).await;
        blocker.commit().await.expect("let the stamp finish");

        let released = match tokio::time::timeout(sequence, pass).await {
            Ok(Ok(Ok(released))) => released,
            Ok(Ok(Err(error))) => panic!("the short pass failed: {error}"),
            Ok(Err(error)) => panic!("the pass task panicked: {error}"),
            Err(_) => panic!("the pass did not end once the stamp returned"),
        };
        let pass_gets = gets.lock().await.clone();
        assert_eq!(
            released, 0,
            "a fence whose stamp ate the sequence is not released"
        );
        assert!(
            pass_gets.is_empty(),
            "the post-stamp gate must return before the probe; gets={pass_gets:?}"
        );
        let (owner, cursor_after): (Option<Uuid>, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
            "SELECT owner_token, updated_at FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("read the fence after the short pass");
        assert_eq!(owner, Some(token), "the fence stays retained");
        assert_eq!(
            cursor_after, cursor_before,
            "the cursor returns to the value the select read, not the back of the queue"
        );

        // Neither rotated nor hidden: the very next pass probes it first
        // and releases it on the observed 404.
        let released =
            release_retained_deployment_namespace_fences_budgeted(&pool, client, batch, probe, 1)
                .await
                .expect("second pass");
        let second_gets = gets.lock().await.clone();
        assert_eq!(
            second_gets.first(),
            Some(&namespace),
            "the restored fence is probed first on the next pass; gets={second_gets:?}"
        );
        assert_eq!(released, 1, "the observed 404 releases it");

        server.abort();
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove stamp-budget fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove stamp-budget fixture organization");
    }

    /// cap#373 QA sabotage S6b: the pre-stamp gate, pinned on its own (the
    /// post-stamp gate stays). With one probe slot, the first fence's slow
    /// probe spends part of the sequence budget before the next fence's
    /// closure starts, so the snapshot that fence was selected on is stale.
    /// The pre-stamp check must refuse there — before the stamp is written.
    /// A stamp-then-restore also puts the cursor back; what tells it apart
    /// is the new row version it leaves behind (`xmin`).
    #[tokio::test]
    async fn stale_snapshot_is_refused_before_the_stamp() {
        let probe = Duration::from_secs(2);
        let batch = Duration::from_secs(7);
        let sequence = probe * RETAINED_FENCE_SEQUENCE_CALLS;
        assert!(batch > sequence, "the first fence is admissible");
        assert!(
            batch - probe < sequence,
            "after one burned probe the next fence no longer holds a sequence"
        );

        let pool = database_test_pool(2).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (slow_org, _slow_app, _slow_token, slow_namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let (later_org, _later_app, _later_token, later_namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        // Oldest first: with concurrency 1 the slow probe runs to its
        // timeout, then the later fence's closure starts.
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '2 hours'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&slow_namespace)
        .execute(&pool)
        .await
        .expect("age the slow fence ahead of the later one");
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET updated_at = clock_timestamp() - interval '1 hour'
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&later_namespace)
        .execute(&pool)
        .await
        .expect("age the later fence behind the slow one");
        let (later_version_before, later_cursor_before): (String, chrono::DateTime<chrono::Utc>) =
            sqlx::query_as(
                "SELECT xmin::text, updated_at FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(&later_namespace)
            .fetch_one(&pool)
            .await
            .expect("read the later fence's row version and cursor before the pass");

        let (url, gets, server) =
            recording_absent_namespace_server(Some((slow_namespace.clone(), probe * 5))).await;
        let client = mock_kube_client(&url);

        let released =
            release_retained_deployment_namespace_fences_budgeted(&pool, client, batch, probe, 1)
                .await
                .expect("short pass");
        let pass_gets = gets.lock().await.clone();
        assert_eq!(released, 0, "nothing is gone in this pass");
        assert_eq!(
            pass_gets,
            vec![slow_namespace.clone()],
            "only the slow first fence is probed; the later one is refused before any request; gets={pass_gets:?}"
        );

        let (later_version_after, later_cursor_after): (String, chrono::DateTime<chrono::Utc>) =
            sqlx::query_as(
                "SELECT xmin::text, updated_at FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(&later_namespace)
            .fetch_one(&pool)
            .await
            .expect("read the later fence's row version and cursor after the pass");
        assert_eq!(
            later_cursor_after, later_cursor_before,
            "the refused fence keeps its place at the head of the next pass"
        );
        assert_eq!(
            later_version_after, later_version_before,
            "the pre-stamp gate must refuse BEFORE the stamp: the row was rewritten (xmin {} -> {}), i.e. stamped and only then restored by the post-stamp gate",
            later_version_before, later_version_after
        );

        server.abort();
        for namespace in [&slow_namespace, &later_namespace] {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove pre-stamp-gate fixture fence");
        }
        for org in [slow_org, later_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove pre-stamp-gate fixture organization");
        }
    }

    /// cap#373 QA sabotage S5: the probe loop's error exit. Every Kubernetes
    /// error of the probe is folded to "retained" inside the reconciliation;
    /// what reaches the loop's `Err` arm after a successful stamp is a
    /// database error from the release transaction. Here that transaction's
    /// last statement — the app-owner row rewrite — waits on a row the test
    /// holds `FOR UPDATE` and aborts on the pool's lock timeout, after the
    /// fence compare-and-swap: the transaction rolls back, the fence stays
    /// retained, and the loop must still clear the stamped claim so the
    /// fence is selectable on the very next pass.
    #[tokio::test]
    async fn reconciliation_error_after_the_stamp_still_clears_the_claim() {
        let pool = database_test_pool_with_lock_timeout(4).await;
        drop_leftover_retained_fence_fixtures(&pool).await;
        let (org, _app, token, namespace) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let mut blocker = pool.begin().await.expect("open the blocking transaction");
        let held: Uuid = sqlx::query_scalar(
            "SELECT owner_token FROM app_mutation_leases WHERE owner_token = $1 FOR UPDATE",
        )
        .bind(token)
        .fetch_one(&mut *blocker)
        .await
        .expect("hold the app-owner row against the release transaction's last statement");
        assert_eq!(held, token, "the fixture's app-owner row is the held one");

        let (url, gets, server) = recording_absent_namespace_server(None).await;
        let client = mock_kube_client(&url);
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            client,
            RETAINED_FENCE_BATCH_DEADLINE,
            RETAINED_NAMESPACE_PROBE_TIMEOUT,
            1,
        )
        .await
        .expect("first pass");
        let first_gets = gets.lock().await.clone();
        assert_eq!(released, 0, "a failed release counts for nothing");
        assert_eq!(
            first_gets,
            vec![namespace.clone()],
            "the probe observed the 404, so the release transaction ran — and failed inside; gets={first_gets:?}"
        );
        let fence_owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("read the fence owner after the failed release");
        assert_eq!(
            fence_owner,
            Some(token),
            "the rolled-back release leaves the fence retained"
        );
        let app_owner_still_set: Option<bool> = sqlx::query_scalar(
            "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE owner_token = $1",
        )
        .bind(token)
        .fetch_optional(&pool)
        .await
        .expect("read the app-owner row after the failed release");
        assert_eq!(
            app_owner_still_set,
            Some(true),
            "the release never committed: its last statement is the one that failed"
        );
        let claim_cleared: bool = sqlx::query_scalar(
            "SELECT updated_at <= clock_timestamp() FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("read the stamped claim after the error exit");
        assert!(
            claim_cleared,
            "the loop's error exit must clear the stamped claim: a cursor left in the future hides the fence until the claim expires"
        );
        blocker.rollback().await.expect("release the held row");

        // With the fault gone, the cleared claim makes the fence selectable
        // on the very next pass, which releases it on the observed 404.
        gets.lock().await.clear();
        let released = release_retained_deployment_namespace_fences_budgeted(
            &pool,
            mock_kube_client(&url),
            RETAINED_FENCE_BATCH_DEADLINE,
            RETAINED_NAMESPACE_PROBE_TIMEOUT,
            1,
        )
        .await
        .expect("second pass");
        let second_gets = gets.lock().await.clone();
        assert_eq!(
            second_gets
                .iter()
                .filter(|name| *name == &namespace)
                .count(),
            1,
            "a cleared claim makes the fence selectable on the next pass; gets={second_gets:?}"
        );
        assert_eq!(released, 1, "the observed 404 releases it");
        let released_fence: bool = sqlx::query_scalar(
            "SELECT owner_token IS NULL FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .fetch_one(&pool)
        .await
        .expect("read the fence after the second pass");
        assert!(released_fence, "this fixture's fence is the released one");

        server.abort();
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace)
        .execute(&pool)
        .await
        .expect("remove error-exit fixture fence");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .expect("remove error-exit fixture organization");
    }

    /// A retained fence whose namespace is still LIVE but still classifies
    /// as the failed generation's CAP-created namespace (exact mutation
    /// annotation + manager-attributed creation evidence + fresh UID/RV)
    /// must have its pinned DELETE retried by the reconciler — the "delete
    /// was lost or never landed" arm of
    /// [`release_retained_deployment_namespace_fences`]. A same-shaped
    /// namespace whose annotation generation no longer matches the fence is
    /// never deleted.
    #[tokio::test]
    async fn retained_namespace_fence_retries_pinned_delete_for_live_owned_namespace() {
        let pool = database_test_pool(2).await;

        // Cycle one: exactly one retained fence, served as a live namespace
        // carrying that fence generation's ownership annotations with CAP
        // managed-fields provenance. The reconciler must re-classify it as
        // Owned, retry the UID+resourceVersion-pinned DELETE (the mock
        // accepts it and converges to 404), and release the fence on the
        // confirmed absence of the same cycle.
        let (org_one, _app_one, _owner_one, namespace_one) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let fence_generation: i64 = sqlx::query_scalar(
            "SELECT generation FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace_one)
        .fetch_one(&pool)
        .await
        .expect("load retained fence generation");

        let (server_url, mode, server) = mock_namespace_api_server(
            None,
            Arc::new(std::sync::atomic::AtomicI64::new(fence_generation)),
        )
        .await;
        let client = mock_kube_client(&server_url);

        mode.store(MOCK_NS_OURS, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile retained fence against a live owned namespace");
        assert_eq!(
            released_fence_count(&pool, "kubernetes_namespace", &[&namespace_one]).await,
            1,
            "the pinned delete retry releases the fence after confirmed absence"
        );
        let one_owner: Option<Uuid> =
            sqlx::query_scalar("SELECT owner_token FROM external_resource_mutation_leases WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1")
                .bind(&namespace_one)
                .fetch_one(&pool)
                .await
                .expect("verify retried fence owner");
        assert_eq!(
            one_owner, None,
            "the live owned namespace's retried delete released the exact fence"
        );
        assert_eq!(
            mode.load(std::sync::atomic::Ordering::SeqCst),
            MOCK_NS_ABSENT,
            "the reconciler issued the pinned DELETE (mock converged)"
        );

        // Cycle two: a fresh retained fence whose namespace is served with
        // the SAME annotations but whose fence generation was bumped — the
        // live object no longer classifies as this fence's generation, so
        // no delete may be issued and the fence stays retained.
        let (org_two, _app_two, _owner_two, namespace_two) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET generation = generation + 1
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
        )
        .bind(&namespace_two)
        .execute(&pool)
        .await
        .expect("advance the second fixture's fence generation");
        mode.store(MOCK_NS_OURS, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile retained fence against a replaced-generation namespace");
        assert_eq!(
            infinite_owned_fence_count(&pool, "kubernetes_namespace", &[&namespace_two]).await,
            1,
            "while unsettled (inside the settle window) a namespace that no longer \
             classifies as the fence's generation is neither deleted nor bounded — \
             it must stay infinite, not merely owned; only the settled-marker path \
             bounds it, and that is the other test"
        );
        let two_owner: Option<Uuid> =
            sqlx::query_scalar("SELECT owner_token FROM external_resource_mutation_leases WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1")
                .bind(&namespace_two)
                .fetch_one(&pool)
                .await
                .expect("verify non-matching fence owner");
        assert!(
            two_owner.is_some(),
            "the non-matching retained fence stays retained"
        );
        assert_eq!(
            mode.load(std::sync::atomic::Ordering::SeqCst),
            MOCK_NS_OURS,
            "no DELETE was issued against the non-matching namespace"
        );

        // Cycle three (cap#272): a fresh retained fence whose namespace is
        // served with the SAME CAP-shaped ownership annotations and
        // managed-fields provenance but created AFTER the ledger cutover,
        // with no recorded creation row — the tenant-forged shape. The
        // reconciler must refuse the delete (unproven lineage), keep the
        // fence retained for operator resolution, and issue no DELETE.
        let (org_three, _app_three, _owner_three, namespace_three) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;

        let (forged_url, forged_mode, forged_server) =
            mock_forged_post_cutover_namespace_server().await;
        let forged_client = mock_kube_client(&forged_url);
        release_retained_deployment_namespace_fences_with(&pool, forged_client)
            .await
            .expect("reconcile retained fence against a forged post-cutover namespace");
        assert_eq!(
            infinite_owned_fence_count(&pool, "kubernetes_namespace", &[&namespace_three]).await,
            1,
            "while unsettled (inside the settle window) a forged post-cutover namespace never \
             gains delete authority (cap#272) — the fence must stay infinite, not merely owned; \
             only the settled-marker path bounds it, and that is the other test"
        );
        let three_owner: Option<Uuid> =
            sqlx::query_scalar("SELECT owner_token FROM external_resource_mutation_leases WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1")
                .bind(&namespace_three)
                .fetch_one(&pool)
                .await
                .expect("verify forged-namespace fence owner");
        assert!(
            three_owner.is_some(),
            "the forged namespace's fence stays retained (fail closed)"
        );
        assert_eq!(
            forged_mode.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no DELETE was issued against the forged namespace"
        );
        forged_server.abort();

        server.abort();
        for namespace in [&namespace_one, &namespace_two, &namespace_three] {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove retry-fixture fence");
        }
        for org in [org_one, org_two, org_three] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove retry-fixture organization");
        }
    }

    /// Codex P2 (#260 review round 5): a retry-exhaustion compensation's
    /// retained fence carries the FRESHLY reacquired generation, while the
    /// namespace it classified and tried to delete is annotated with an
    /// OLDER generation from `deployments.namespace_fence_generations`
    /// (the set the failed attempts durably claimed before their provider
    /// execution). The reconciler must classify against that recorded set
    /// — retrying the pinned delete for a namespace whose annotation
    /// matches a recorded generation even though it differs from the
    /// retained fence's own — and must still never delete a namespace
    /// whose annotation matches neither.
    #[tokio::test]
    async fn retained_fence_reconciliation_retries_incomplete_legacy_provenance() {
        check_retained_fence_provenance(true, false, false).await;
    }

    #[tokio::test]
    async fn retained_fence_reconciliation_classifies_against_recorded_provenance() {
        check_retained_fence_provenance(false, false, false).await;
    }

    #[tokio::test]
    async fn retained_incomplete_provenance_rejects_unstamped_compensation_ceiling() {
        check_retained_fence_provenance(true, true, false).await;
    }

    #[tokio::test]
    async fn retained_incomplete_provenance_preserves_observed_namespace() {
        check_retained_fence_provenance(true, false, true).await;
    }

    async fn check_retained_fence_provenance(incomplete: bool, rewritten: bool, observing: bool) {
        let pool = database_test_pool(2).await;

        // Fixture one mirrors the exhaustion shape: the attempts claimed
        // generation 1 (recorded in the deployment's provenance set), the
        // compensation reacquired the fence at a FRESH generation 2 and
        // retained it under the marker after its delete could not be
        // confirmed.
        let (org_one, app_one, _owner_one, namespace_one) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let (operation_one, fence_one): (Uuid, i64) = sqlx::query_as(
            "UPDATE external_resource_mutation_leases
                SET generation = generation + 3
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1
            RETURNING operation_id, generation",
        )
        .bind(&namespace_one)
        .fetch_one(&pool)
        .await
        .expect("reacquire the retained fence at a fresh generation");
        let provenance_generation = if rewritten {
            fence_one - 1
        } else {
            fence_one - 3
        };
        assert!(
            provenance_generation > 0,
            "the fixture must hold a recordable provenance generation"
        );
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, status, spec_snapshot,
                 namespace_fence_generations, namespace_fence_provenance_incomplete
             ) VALUES (
                 $1, $2, $3, 'failed'::deploy_status_enum, '{}'::jsonb, $4, $5
             )",
        )
        .bind(operation_one)
        .bind(org_one)
        .bind(app_one)
        .bind(vec![if incomplete {
            fence_one - 2
        } else {
            provenance_generation
        }])
        .bind(incomplete)
        .execute(&pool)
        .await
        .expect("insert the marker's failed deployment row");

        if observing {
            sqlx::query("UPDATE deployments SET observing_since = clock_timestamp() WHERE id = $1")
                .bind(operation_one)
                .execute(&pool)
                .await
                .expect("preserve watched namespace");
        }
        let (server_url, mode, server) = mock_namespace_api_server(
            None,
            Arc::new(std::sync::atomic::AtomicI64::new(provenance_generation)),
        )
        .await;
        let client = mock_kube_client(&server_url);

        // The live namespace carries the OLDER recorded generation's
        // ownership annotations: still provably an attempt's of THIS
        // deployment, so the reconciler must retry the pinned delete and
        // release the fence on the confirmed absence — classifying against
        // the fence's fresh generation alone would have misread it as
        // foreign and bounded the marker without ever deleting.
        mode.store(MOCK_NS_OURS, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client.clone())
            .await
            .expect("reconcile provenance-annotated namespace");
        if rewritten || observing {
            assert_eq!(
                owned_fence_count(&pool, "kubernetes_namespace", &[&namespace_one]).await,
                1,
                "a rewritten or watched marker stays retained, never deleted"
            );
        } else {
            assert_eq!(
                released_fence_count(&pool, "kubernetes_namespace", &[&namespace_one]).await,
                1,
                "a recorded provenance generation authorizes the pinned delete retry"
            );
        }
        assert_eq!(
            mode.load(std::sync::atomic::Ordering::SeqCst),
            if rewritten || observing {
                MOCK_NS_OURS
            } else {
                MOCK_NS_ABSENT
            },
            "the reconciler issued the pinned DELETE against the provenance-owned namespace"
        );

        // Fixture two: the same shape, but the live annotation matches
        // NEITHER the retained fence's fresh generation NOR the recorded
        // set — a replaced or externally rewritten namespace is never
        // deleted, and the unsettled marker stays retained (fail closed).
        let (org_two, app_two, _owner_two, namespace_two) =
            stage_retained_namespace_fixture(&pool, Vec::new()).await;
        let (operation_two, fence_two): (Uuid, i64) = sqlx::query_as(
            "UPDATE external_resource_mutation_leases
                SET generation = generation + 1
              WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1
            RETURNING operation_id, generation",
        )
        .bind(&namespace_two)
        .fetch_one(&pool)
        .await
        .expect("reacquire the second fixture's fence at a fresh generation");
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, status, spec_snapshot,
                 namespace_fence_generations, namespace_fence_provenance_incomplete
             ) VALUES (
                 $1, $2, $3, 'failed'::deploy_status_enum, '{}'::jsonb, $4, $5
             )",
        )
        .bind(operation_two)
        .bind(org_two)
        .bind(app_two)
        .bind(vec![fence_two - 1])
        .bind(incomplete)
        .execute(&pool)
        .await
        .expect("insert the second marker's failed deployment row");

        // Serve an annotation that matches nothing: the fixture's shared
        // mock keeps one `ours` value for every namespace, so the stranger
        // case runs through a fresh mock (fixture one's fence is already
        // released and is not re-probed).
        let stranger_generation = fence_two + 5;
        let (server_url_two, mode_two, server_two) = mock_namespace_api_server(
            None,
            Arc::new(std::sync::atomic::AtomicI64::new(stranger_generation)),
        )
        .await;
        let client_two = mock_kube_client(&server_url_two);
        mode_two.store(MOCK_NS_OURS, std::sync::atomic::Ordering::SeqCst);
        release_retained_deployment_namespace_fences_with(&pool, client_two)
            .await
            .expect("reconcile stranger-annotated namespace");
        assert_eq!(
            owned_fence_count(&pool, "kubernetes_namespace", &[&namespace_two]).await,
            1,
            "an annotation matching neither the fence nor the recorded set is never deleted"
        );
        assert_eq!(
            mode_two.load(std::sync::atomic::Ordering::SeqCst),
            MOCK_NS_OURS,
            "no DELETE was issued against the stranger-annotated namespace"
        );
        let still_infinite: bool = sqlx::query_scalar(
            "SELECT reclaim_after = 'infinity'::timestamptz
               FROM external_resource_mutation_leases
              WHERE resource_scope = 'kubernetes_namespace'
                AND resource_key = $1",
        )
        .bind(&namespace_two)
        .fetch_one(&pool)
        .await
        .expect("verify unsettled stranger marker retained");
        assert!(
            still_infinite,
            "the unsettled stranger marker must stay retained (fail closed)"
        );

        server.abort();
        server_two.abort();
        for namespace in [&namespace_one, &namespace_two] {
            sqlx::query(
                "DELETE FROM external_resource_mutation_leases
                  WHERE resource_scope = 'kubernetes_namespace' AND resource_key = $1",
            )
            .bind(namespace)
            .execute(&pool)
            .await
            .expect("remove provenance-fixture fence");
        }
        for org in [org_one, org_two] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(&pool)
                .await
                .expect("remove provenance-fixture organization");
        }
    }

    #[tokio::test]
    async fn custom_domain_fence_reconciler_bounds_orphaned_infinite_fences() {
        // The F-C wedge, reproduced at the data layer: a custom_domain_set
        // verify armed the infinite namespace fence, then lost its request;
        // the lease heartbeat died and locked_until lapsed. The reconciler
        // must bound the fence to the ordinary reclaim quarantine so the
        // next mutation can proceed — this is also the repair for apps
        // wedged by the pre-fix behavior.
        let pool = database_test_pool(2).await;
        let (_org_id, app_id) = insert_app(&pool, "fence-reconcile.example.test").await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let operation_id = Uuid::new_v4();
        let resources = vec![ResourceFence::new(
            "kubernetes_namespace",
            format!("cap-testing-fence-{}", uuid::Uuid::new_v4().simple()),
        )];
        let lease = claim(
            &state,
            app_id,
            CUSTOM_DOMAIN_SET_OPERATION,
            operation_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim custom_domain_set lease");
        lease
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm the infinite fence (the pre-F-C behavior)");
        let (owner_token, _generation) = (lease.token, 0i64);
        // Simulate the lost holder: `renew` keeps the app lease and every
        // fence in ONE transaction, so heartbeat death (process loss,
        // request cancellation) lapses BOTH clocks together — that is the
        // real orphan shape this reconciler repairs. Nothing ever bounds
        // an armed fence on its own: `renew`'s CASE preserves
        // reclaim_after = 'infinity', so once the holder is gone the
        // fence-row clock is the only selector that can pick it up.
        for table in ["app_mutation_leases", "external_resource_mutation_leases"] {
            sqlx::query(&format!(
                "UPDATE {table} SET locked_until = clock_timestamp() - interval '1 second' WHERE owner_token = $1"
            ))
            .bind(owner_token)
            .execute(&pool)
            .await
            .expect("expire the holder's rows");
        }
        let still_infinite: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases WHERE reclaim_after = 'infinity'::timestamptz AND owner_token = $1",
        )
        .bind(owner_token)
        .fetch_one(&pool)
        .await
        .expect("count infinite fences");
        assert_eq!(still_infinite, 1, "precondition: the fence is infinite");

        reconcile_orphaned_custom_domain_fences(&pool)
            .await
            .expect("reconciler run");
        assert_eq!(
            bounded_fence_count_for_owner(&pool, owner_token).await,
            1,
            "the orphaned custom_domain_set fence is bounded"
        );
        let bounded: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT reclaim_after FROM external_resource_mutation_leases WHERE owner_token = $1 AND resource_scope = 'kubernetes_namespace'",
        )
        .bind(owner_token)
        .fetch_one(&pool)
        .await
        .expect("fetch the bounded fence");
        let bounded = bounded.expect("reclaim_after is finite now");
        assert!(
            bounded > chrono::Utc::now(),
            "the reclaim window is in the future (quarantine), not immediate"
        );
    }

    #[tokio::test]
    async fn custom_domain_fence_reconciler_leaves_live_leases_and_other_kinds_alone() {
        let pool = database_test_pool(2).await;
        let (_org_id, app_id) = insert_app(&pool, "fence-live.example.test").await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let operation_id = Uuid::new_v4();
        let lease = claim(
            &state,
            app_id,
            CUSTOM_DOMAIN_SET_OPERATION,
            operation_id,
            false,
            vec![ResourceFence::new(
                "kubernetes_namespace",
                format!("cap-testing-fence-{}", uuid::Uuid::new_v4().simple()),
            )],
        )
        .await
        .expect("claim");
        lease
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm");
        // Lease still LIVE (locked_until in the future): the reconciler
        // must not touch THIS lease's fence (the global repair count is
        // not asserted — a sibling test's genuinely orphaned row may
        // legitimately be bounded by the same run).
        let _ = reconcile_orphaned_custom_domain_fences(&pool)
            .await
            .expect("reconciler run");
        let still_infinite: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases WHERE reclaim_after = 'infinity'::timestamptz AND owner_token = $1",
        )
        .bind(lease.token)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(still_infinite, 1, "the live lease's fence stays armed");

        // An expired DEPLOYMENT-apply infinite fence (the deliberately
        // retained marker kind) is not this reconciler's business either.
        let (_org_two, app_two) = insert_app(&pool, "fence-other.example.test").await;
        let state_two = std::sync::Arc::new(state_with_pool(pool.clone()));
        let op_two = Uuid::new_v4();
        let other = claim(
            &state_two,
            app_two,
            RETAINED_DEPLOYMENT_NAMESPACE_OPERATION,
            op_two,
            false,
            vec![ResourceFence::new(
                "kubernetes_namespace",
                format!("cap-testing-fence-{}", uuid::Uuid::new_v4().simple()),
            )],
        )
        .await
        .expect("claim");
        other
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm");
        sqlx::query("UPDATE app_mutation_leases SET locked_until = clock_timestamp() - interval '1 second' WHERE owner_token = $1")
            .bind(other.token)
            .execute(&pool)
            .await
            .expect("expire");
        reconcile_orphaned_custom_domain_fences(&pool)
            .await
            .expect("reconciler run");
        // The retained deployment marker kind is not this reconciler's
        // business: its fence stays infinite even with the lease expired.
        let other_still_infinite: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases WHERE reclaim_after = 'infinity'::timestamptz AND owner_token = $1",
        )
        .bind(other.token)
        .fetch_one(&pool)
        .await
        .expect("count other");
        assert_eq!(
            other_still_infinite, 1,
            "the retained deployment marker kind is untouched by the custom-domain reconciler"
        );
    }

    // cap#442: the non-delete dns_hostname bounded-reclaim loop
    // (reconcile_stranded_non_delete_dns_fences) — staged through the
    // production claim + arm paths, asserted through the real claim().

    #[tokio::test]
    async fn stranded_create_dns_fence_bounded_only_after_expiry_and_reclaimable() {
        // Decision 4a: a dead owner's app_create_dns fence stays infinite
        // while its lease is live, is bounded on the first tick after
        // expiry, and a second app's real claim() on the same hostname
        // succeeds only after the quarantine elapses.
        let pool = database_test_pool(2).await;
        let hostname = format!(
            "create-strand-{}.example.test",
            uuid::Uuid::new_v4().simple()
        );
        let (_org_id, app_id) = insert_app(&pool, &hostname).await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let dead = claim(
            &state,
            app_id,
            "app_create_dns",
            app_id,
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim the create dns fence");
        dead.arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("arm the create dns fence");
        let owner_token = dead.token;
        drop(dead);

        // While the owner lease is LIVE, the loop must not touch the fence.
        reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("reconciler run with a live owner");
        assert_eq!(
            bounded_fence_count(&pool, "dns_hostname", &[&hostname]).await,
            0,
            "a live owner's fence is never bounded"
        );
        assert!(
            dns_fence_is_infinite(&pool, &hostname).await,
            "precondition: the create fence is still infinite"
        );

        // The owner dies: both clocks lapse together (renew keeps the app
        // lease and the fence in one transaction).
        for table in ["app_mutation_leases", "external_resource_mutation_leases"] {
            sqlx::query(&format!(
                "UPDATE {table} SET locked_until = clock_timestamp() - interval '1 second' WHERE owner_token = $1"
            ))
            .bind(owner_token)
            .execute(&pool)
            .await
            .expect("expire the dead owner's rows");
        }
        reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("reconciler run after expiry");
        assert_eq!(
            bounded_fence_count(&pool, "dns_hostname", &[&hostname]).await,
            1,
            "the dead owner's create fence is bounded"
        );
        assert!(
            !dns_fence_is_infinite(&pool, &hostname).await,
            "the fence is no longer infinite"
        );
        // Bounded, never cleared: the owner token and operation stay, so
        // the next claim takes over the generation CAS.
        assert_eq!(
            dns_fence_owner(&pool, &hostname).await,
            Some(owner_token),
            "the row keeps its owner token — the bound is a deadline, not a clear"
        );

        // A second app's REAL create claim on the same hostname: Busy until
        // the quarantine elapses, then it succeeds.
        let (_org_two, app_two) = insert_app(&pool, "create-strand-second.example.test").await;
        let state_two = std::sync::Arc::new(state_with_pool(pool.clone()));
        let busy = claim(
            &state_two,
            app_two,
            "app_create_dns",
            app_two,
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await;
        assert!(
            matches!(busy, Err(MutationLeaseError::Busy)),
            "inside the quarantine window the hostname is still fenced: {busy:?}"
        );
        // Quarantine elapses (simulated time travel on the deadline only).
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("advance the quarantine deadline");
        let replacement = claim(
            &state_two,
            app_two,
            "app_create_dns",
            app_two,
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("the replacement create claim succeeds after the quarantine");
        replacement
            .finish()
            .await
            .expect("finish the replacement claim");
    }

    #[tokio::test]
    async fn stranded_worker_dns_fences_are_bounded_per_kind() {
        // Decision 4b (the fence-level half): a dead setup job's and a dead
        // cleanup job's dns_hostname fences — operation_id = deployment id,
        // exactly as the job runners claim them — are both bounded by the
        // one loop. The retry-consumer halves live in the
        // deployment_jobs tests.
        let pool = database_test_pool(2).await;
        for (kind, label) in [
            ("deployment_setup", "setup"),
            ("deployment_cleanup", "cleanup"),
        ] {
            let hostname = format!(
                "{label}-strand-{}.example.test",
                uuid::Uuid::new_v4().simple()
            );
            let (_org_id, app_id) = insert_app(&pool, &hostname).await;
            let state = std::sync::Arc::new(state_with_pool(pool.clone()));
            let deployment_id = Uuid::new_v4();
            let dead = claim(
                &state,
                app_id,
                kind,
                deployment_id,
                false,
                vec![ResourceFence::dns(&hostname)],
            )
            .await
            .unwrap_or_else(|_| panic!("claim the {kind} dns fence"));
            dead.arm_resource_scope_until_reconciled("dns_hostname")
                .await
                .unwrap_or_else(|_| panic!("arm the {kind} dns fence"));
            let owner_token = dead.token;
            drop(dead);
            for table in ["app_mutation_leases", "external_resource_mutation_leases"] {
                sqlx::query(&format!(
                    "UPDATE {table} SET locked_until = clock_timestamp() - interval '1 second' WHERE owner_token = $1"
                ))
                .bind(owner_token)
                .execute(&pool)
                .await
                .expect("expire the dead worker's rows");
            }
            reconcile_stranded_non_delete_dns_fences(&pool)
                .await
                .unwrap_or_else(|_| panic!("reconciler run for {kind}"));
            assert_eq!(
                bounded_fence_count(&pool, "dns_hostname", &[&hostname]).await,
                1,
                "the dead {kind} fence is bounded"
            );
            assert!(
                !dns_fence_is_infinite(&pool, &hostname).await,
                "the {kind} fence is no longer infinite"
            );
        }
    }

    #[tokio::test]
    async fn retained_error_path_dns_fence_is_bounded_and_the_retry_claim_proceeds() {
        // Decision 4c: the fail-closed error path RETAINS the fence to
        // infinity through the production retain call; once the owner's
        // clocks lapse, the loop bounds it and the retried mutation's real
        // claim() proceeds — the same DB shape at all three sites (the
        // sites' code paths are deliberately unchanged).
        let pool = database_test_pool(2).await;
        let hostname = format!(
            "retain-strand-{}.example.test",
            uuid::Uuid::new_v4().simple()
        );
        let (_org_id, app_id) = insert_app(&pool, &hostname).await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let deployment_id = Uuid::new_v4();
        let mut retained = claim(
            &state,
            app_id,
            "deployment_setup",
            deployment_id,
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim the setup dns fence");
        retained
            .arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("arm the setup dns fence");
        let owner_token = retained.token;
        retained
            .retain_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("retain the fence (the fail-closed error path)");
        drop(retained);
        assert!(
            dns_fence_is_infinite(&pool, &hostname).await,
            "the retained fence is infinite"
        );

        // The heartbeat stopped with the retain; the clocks lapse. The
        // app lease's finite reclaim window elapses with them (the fence
        // row is the infinite one).
        for table in ["app_mutation_leases", "external_resource_mutation_leases"] {
            sqlx::query(&format!(
                "UPDATE {table} SET locked_until = clock_timestamp() - interval '2 seconds',
                        reclaim_after = clock_timestamp() - interval '1 second'
                  WHERE owner_token = $1 AND reclaim_after <> 'infinity'::timestamptz"
            ))
            .bind(owner_token)
            .execute(&pool)
            .await
            .expect("expire the retained owner's finite rows");
        }
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '1 second'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("expire the retained fence's clock");
        reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("reconciler run");
        assert_eq!(
            bounded_fence_count(&pool, "dns_hostname", &[&hostname]).await,
            1,
            "the retained fence is bounded"
        );
        // Quarantine elapses; the retry's real claim (the same call shape
        // the setup runner makes) proceeds.
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET reclaim_after = clock_timestamp() - interval '1 second'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("advance the quarantine deadline");
        let retry = claim(
            &state,
            app_id,
            "deployment_setup",
            deployment_id,
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("the retried setup claim proceeds");
        retry.finish().await.expect("finish the retry claim");
    }

    #[tokio::test]
    async fn app_delete_dns_fence_stays_infinite_under_the_non_delete_loop() {
        // Decision 4d (boundary): a staged app_delete dns fence (an
        // expired owner, exactly #438's stranded shape) stays infinite
        // after THIS loop runs — the delete kind is #440's provider-level
        // sweep's alone.
        let pool = database_test_pool(2).await;
        let hostname = format!(
            "delete-boundary-{}.example.test",
            uuid::Uuid::new_v4().simple()
        );
        let (_org_id, app_id) = insert_app(&pool, &hostname).await;
        poison_app_delete_dns_fence(&pool, &hostname, app_id).await;

        reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("the non-delete loop runs");
        assert_eq!(
            bounded_fence_count(&pool, "dns_hostname", &[&hostname]).await,
            0,
            "the non-delete loop selects no app_delete row"
        );
        assert!(
            dns_fence_is_infinite(&pool, &hostname).await,
            "the app_delete fence stays infinite — #440's sweep owns it"
        );
    }

    #[tokio::test]
    async fn failed_apps_delete_refuses_a_hostname_reused_by_the_replacement() {
        // cap#442 (Decision 4e): after the bound, a replacement app takes
        // the hostname; the failed app's later delete must not remove the
        // replacement's records — delete_managed_dns_record_by_hostname
        // refuses with HostnameInUse while another app owns the name.
        let pool = database_test_pool(2).await;
        let hostname = format!("reuse-{}.example.test", uuid::Uuid::new_v4().simple());
        let (_org_failed, app_failed) = insert_app(&pool, &hostname).await;
        let (_org_replacement, app_replacement) =
            insert_app(&pool, "reuse-replacement-base.example.test").await;
        // The replacement's create claimed the hostname (Decision 4a's
        // claim) and its ensure_dns_pair persisted record ownership.
        sqlx::query(
            "INSERT INTO dns_records (id, app_id, hostname, zone_id, record_id, record_type, target, is_custom)
             VALUES ($1, $2, $3, NULL, NULL, 'A', 'managed-target', false)",
        )
        .bind(Uuid::new_v4())
        .bind(app_replacement)
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("persist the replacement's record ownership");

        let config = crate::dns::DnsConfig {
            cloudflare_api_token: "test-token".to_string(),
            cloudflare_api_base_url: "http://127.0.0.1:9".to_string(),
            cloudflare_zone_id: None,
            cloudflare_zone_name: "example.test".to_string(),
            target: "managed-target".to_string(),
            required: true,
        };
        let client = reqwest::Client::new();
        let error = crate::dns::delete_managed_dns_record_by_hostname(
            &pool,
            &client,
            Some(&config),
            app_failed,
            &hostname,
        )
        .await;
        assert!(
            matches!(error, Err(crate::dns::DnsError::HostnameInUse { .. })),
            "the failed app's delete must refuse the reused hostname: {error:?}"
        );
    }

    #[tokio::test]
    async fn renewing_owner_fence_is_never_bounded() {
        // Decision 4d (liveness): a fence whose owner is still renewing is
        // never bounded. The discriminating shape: the FENCE row's clock
        // has lapsed (stale) while the owner's app lease is still live —
        // only the NOT EXISTS guard keeps the loop away.
        let pool = database_test_pool(2).await;
        let hostname = format!("live-owner-{}.example.test", uuid::Uuid::new_v4().simple());
        let (_org_id, app_id) = insert_app(&pool, &hostname).await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let live = claim(
            &state,
            app_id,
            "app_create_dns",
            app_id,
            false,
            vec![ResourceFence::dns(&hostname)],
        )
        .await
        .expect("claim the live owner's fence");
        live.arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .expect("arm the live owner's fence");
        let owner_token = live.token;
        drop(live);
        // The fence row's own clock goes stale; the app lease keeps
        // renewing (locked_until in the future).
        sqlx::query(
            "UPDATE external_resource_mutation_leases
                SET locked_until = clock_timestamp() - interval '5 minutes'
              WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
        )
        .bind(&hostname)
        .execute(&pool)
        .await
        .expect("stale the fence clock only");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET locked_until = clock_timestamp() + interval '5 minutes'
              WHERE owner_token = $1",
        )
        .bind(owner_token)
        .execute(&pool)
        .await
        .expect("keep the owner lease live");

        reconcile_stranded_non_delete_dns_fences(&pool)
            .await
            .expect("reconciler run");
        assert_eq!(
            bounded_fence_count(&pool, "dns_hostname", &[&hostname]).await,
            0,
            "a renewing owner's fence is never bounded"
        );
        assert!(
            dns_fence_is_infinite(&pool, &hostname).await,
            "the live owner's fence stays armed to infinity"
        );

        // The staged fence is test-local state on a shared database: remove
        // it (and its lease rows) so later runs' loop counts stay exact.
        sqlx::query("DELETE FROM external_resource_mutation_leases WHERE owner_token = $1")
            .bind(owner_token)
            .execute(&pool)
            .await
            .expect("remove the liveness fence fixture");
        sqlx::query("DELETE FROM app_mutation_leases WHERE owner_token = $1")
            .bind(owner_token)
            .execute(&pool)
            .await
            .expect("remove the liveness lease fixture");
    }

    #[tokio::test]
    async fn custom_domain_fence_reconciler_repairs_after_app_lease_replacement() {
        // Devin review on this PR: a later operation (deployment setup)
        // can replace an expired app lease WITHOUT claiming the namespace
        // fence, so an owner-token JOIN would lose the orphan forever.
        // Selection is by the fence row's own expired clock; a live owner
        // is excluded explicitly.
        let pool = database_test_pool(2).await;
        let (_org_id, app_id) = insert_app(&pool, "fence-replaced.example.test").await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let fence_key = format!("cap-testing-fence-{}", uuid::Uuid::new_v4().simple());
        let mut lease = claim(
            &state,
            app_id,
            CUSTOM_DOMAIN_SET_OPERATION,
            Uuid::new_v4(),
            false,
            vec![ResourceFence::new("kubernetes_namespace", &fence_key)],
        )
        .await
        .expect("claim");
        lease
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm");
        // Holder death: stop the heartbeat (no more renewal), keep the
        // durable rows, then lap BOTH clocks. Dropping the lease object
        // also releases the side-effect admission the replacement claim
        // needs; the fenced rows persist exactly as a crashed holder's do.
        let orphan_token = lease.token;
        lease.stop_heartbeat();
        drop(lease);
        // Both clocks lapse AND the app lease's reclaim quarantine elapses
        // (a real replacement claim cannot happen before it).
        // Both timestamps past, preserving the reclaim_after > locked_until
        // shape constraint the schema enforces on owned rows.
        sqlx::query(
            "UPDATE app_mutation_leases SET locked_until = clock_timestamp() - interval '2 seconds', reclaim_after = clock_timestamp() - interval '1 second' WHERE owner_token = $1",
        )
        .bind(orphan_token)
        .execute(&pool)
        .await
        .expect("expire the app lease");
        sqlx::query(
            "UPDATE external_resource_mutation_leases SET locked_until = clock_timestamp() - interval '1 second' WHERE owner_token = $1",
        )
        .bind(orphan_token)
        .execute(&pool)
        .await
        .expect("expire the fence row");
        // A later operation replaces the app lease (deployment setup does
        // not request the namespace fence) — the orphan's owner row is gone.
        let replacement = claim(
            &state,
            app_id,
            "deployment_setup",
            Uuid::new_v4(),
            false,
            vec![],
        )
        .await
        .expect("replacement claim without the namespace fence");

        reconcile_orphaned_custom_domain_fences(&pool)
            .await
            .expect("reconciler run");
        assert_eq!(
            bounded_fence_count_for_owner(&pool, orphan_token).await,
            1,
            "the fence is bounded even though its app lease was replaced"
        );
        let bounded = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
            "SELECT reclaim_after FROM external_resource_mutation_leases WHERE owner_token = $1 AND resource_scope = 'kubernetes_namespace'",
        )
        .bind(orphan_token)
        .fetch_one(&pool)
        .await
        .expect("fetch the bounded reclaim deadline");
        assert!(bounded > chrono::Utc::now());
        drop(replacement);
    }

    #[tokio::test]
    async fn custom_domain_fence_reconciler_never_bounds_a_fence_with_live_owner() {
        // The crash-between-renews shape: `renew` (app lease) and
        // `renew_resources` (fence rows) are SEPARATE transactions, so a
        // holder can crash between them leaving fence-EXPIRED +
        // owner-LIVE. The NOT-EXISTS live-owner exclusion is what keeps
        // the reconciler from bounding a live operation's fence (which
        // would admit a concurrent same-scope mutation mid-operation).
        // Mixed clocks — ONLY the fence row's clock is expired.
        let pool = database_test_pool(2).await;
        let (_org_id, app_id) = insert_app(&pool, "fence-mixed-clock.example.test").await;
        let state = std::sync::Arc::new(state_with_pool(pool.clone()));
        let fence_key = format!("cap-testing-fence-{}", uuid::Uuid::new_v4().simple());
        let lease = claim(
            &state,
            app_id,
            "custom_domain_set",
            Uuid::new_v4(),
            false,
            vec![ResourceFence::new("kubernetes_namespace", &fence_key)],
        )
        .await
        .expect("claim");
        lease
            .arm_resource_scope_until_reconciled("kubernetes_namespace")
            .await
            .expect("arm");
        // ONLY the fence row's clock lapses; the app lease stays live
        // (heartbeat still running).
        sqlx::query(
            "UPDATE external_resource_mutation_leases SET locked_until = clock_timestamp() - interval '1 second' WHERE owner_token = $1 AND resource_scope = 'kubernetes_namespace'",
        )
        .bind(lease.token)
        .execute(&pool)
        .await
        .expect("lapse only the fence clock");

        reconcile_orphaned_custom_domain_fences(&pool)
            .await
            .expect("reconciler run");
        assert_eq!(
            bounded_fence_count_for_owner(&pool, lease.token).await,
            0,
            "a fence whose owner lease is still live is never bounded"
        );
        let still_infinite: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_resource_mutation_leases WHERE reclaim_after = 'infinity'::timestamptz AND owner_token = $1 AND resource_scope = 'kubernetes_namespace'",
        )
        .bind(lease.token)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(still_infinite, 1, "the live owner's fence stays armed");
    }
}
