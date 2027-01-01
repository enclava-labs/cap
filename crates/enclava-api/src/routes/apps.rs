use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::Duration;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::jwt::{
    SignerRotationTokenInput, issue_signer_rotation_token, verify_signer_rotation_token,
};
use crate::auth::middleware::{AuthContext, ManagementOrigin};
use crate::auth::scopes;
use crate::models::{App, AppStatus};
use crate::source_provider::{
    SourceProvider, validate_signing_identity, validate_source_repository,
};
use crate::state::{AppState, CapManagementMode};
use enclava_common::app_health::HealthCheck;
use enclava_engine::types::{EgressMode, EgressRule};
use sqlx::types::Json as SqlJson;

/// Stable rejection code for every auto-unlock admission guard, matching the
/// proxy's guest-visible `auto_unlock_disabled` 403 body. Auto-unlock is
/// hard-disabled: creation, mode transitions, and applies of stored-auto apps
/// all refuse with this marker (HTTP 403 where the surface maps it).
pub(crate) const AUTO_UNLOCK_DISABLED_REJECTION: &str = "auto_unlock_disabled";

/// The 403 form of [`AUTO_UNLOCK_DISABLED_REJECTION`] for HTTP surfaces.
pub(crate) fn auto_unlock_disabled_response() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": AUTO_UNLOCK_DISABLED_REJECTION})),
    )
}

/// Helper function for consistent internal server error responses
fn internal_server_error() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error": "internal server error"})),
    )
}

/// Publication failures must not disguise an already-committed rotation as an
/// uncertain mutation failure.
pub(crate) const SIGNER_ROTATION_PUBLICATION_PENDING_CODE: &str =
    "signer_rotation_publication_pending";
/// cap#438 part 3: the destroy pre-flight's authority-changed 409. It fires
/// before any resource teardown is applied, so it is a known-not-applied
/// outcome for idempotency; receipts terminalized before that reclassification
/// (the completion-stamped shape) are revivable by a same-key delete retry.
pub(crate) const APP_DELETE_AUTHORITY_CHANGED_MESSAGE: &str =
    "app resource authority changed; retry deletion";

/// Whether a (possibly completion-stamped) cached receipt body carries the
/// destroy authority-changed code. Message-only on purpose: the stamp adds
/// `idempotency_disposition` / `retryable`, and future additive fields must
/// not break the revive.
pub(crate) fn is_app_delete_authority_changed_receipt(body: &serde_json::Value) -> bool {
    body.get("error").and_then(serde_json::Value::as_str)
        == Some(APP_DELETE_AUTHORITY_CHANGED_MESSAGE)
}

/// Terminal disposition for a committed rotation whose identity a later
/// authority replaced before publication was confirmed: the app's live
/// signer identity is authoritative, so callers must not receive the
/// superseded rotation's saved response.
pub(crate) const SIGNER_ROTATION_SUPERSEDED_CODE: &str = "signer_rotation_superseded";

/// Lease-window columns the busy hint derives from: the holding operation's
/// kind and id, its renewable lock expiry, the reclaim-quarantine deadline,
/// and whether the holder heartbeat is still live. Poisoned/parked fences
/// carry `reclaim_after = infinity` (never claimable), mapped to NULL so the
/// row still reads and no finite hint is invented.
type LeaseHintRow = (
    Option<String>,
    Option<Uuid>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
    bool,
);

/// The app-lane Busy 409, enriched with what the live lease rows know: the
/// holding operation's kind and whole seconds until a retry may be admitted.
/// Additive fields only -- the `error` string is a cross-repo contract (the
/// PaaS classifies on it byte-exactly) and must stay stable. The holder is
/// resolved from the app-lane row when it is held (the app-row claim
/// conflicted), else from the caller's contested fences: a resource claim
/// rolls the app-row claim back and conflicts on a fence whose row -- not
/// this app's -- carries the holder. A row that cannot be read (or has no
/// holder) yields the bare body: no invented values. The `.ok()`s are
/// deliberate: a transient read failure under real contention degrades to
/// "unknown wait", never to a 500. Every refused request also emits one
/// info line naming the refused operation, the busy lock, and the holder --
/// the deferral was previously invisible outside the database rows.
pub(crate) async fn app_mutation_busy_error(
    db: &sqlx::PgPool,
    app_id: Uuid,
    operation_kind: &str,
    fences: &[crate::mutation_leases::ResourceFence],
) -> (StatusCode, Json<serde_json::Value>) {
    let held: Option<LeaseHintRow> = sqlx::query_as(
        "SELECT operation_kind,
                operation_id,
                locked_until,
                NULLIF(reclaim_after, 'infinity'::timestamptz),
                COALESCE(locked_until > clock_timestamp(), false)
           FROM app_mutation_leases
          WHERE app_id = $1 AND owner_token IS NOT NULL",
    )
    .bind(app_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    // (lock descriptor, holder row); the app row wins when held because a
    // held app row is what made claim() return Busy before any fence ran.
    let mut busy: Option<(
        &'static str,
        Option<&crate::mutation_leases::ResourceFence>,
        LeaseHintRow,
    )> = held.map(|row| ("app_lease", None, row));
    if busy.is_none() {
        for fence in fences {
            let found = sqlx::query_as::<_, LeaseHintRow>(
                "SELECT operation_kind,
                        operation_id,
                        locked_until,
                        NULLIF(reclaim_after, 'infinity'::timestamptz),
                        COALESCE(locked_until > clock_timestamp(), false)
                   FROM external_resource_mutation_leases
                  WHERE resource_scope = $1 AND resource_key = $2
                    AND owner_token IS NOT NULL",
            )
            .bind(&fence.scope)
            .bind(&fence.key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            if let Some(row) = found {
                busy = Some(("resource_fence", Some(fence), row));
                break;
            }
        }
    }
    let mut body = serde_json::json!({"error": "app mutation already in progress"});
    if let Some((
        lock_kind,
        fence,
        (holder_kind, holder_id, locked_until, reclaim_after, heartbeat_live),
    )) = busy
    {
        if let Some(holder_kind) = &holder_kind {
            body["held_by"] = serde_json::json!(holder_kind);
        }
        let retry_after = lease_retry_after_seconds(locked_until, reclaim_after);
        if let Some(seconds) = retry_after {
            body["retry_after"] = serde_json::json!(seconds);
        }
        let app_key;
        let (fence_scope, fence_key) = if let Some(fence) = fence {
            (fence.scope.as_str(), fence.key.as_str())
        } else {
            app_key = app_id.to_string();
            ("app", app_key.as_str())
        };
        tracing::info!(
            operation_kind,
            %app_id,
            lock = lock_kind,
            fence_scope = %fence_scope,
            fence_key = %fence_key,
            holder_operation_kind = holder_kind.as_deref().unwrap_or("unknown"),
            holder_operation_id = ?holder_id,
            holder_heartbeat_live = heartbeat_live,
            retry_after_seconds = ?retry_after,
            error_code = "app_mutation_busy",
            "mutation claim refused: app mutation lane busy"
        );
    }
    (StatusCode::CONFLICT, Json(body))
}

/// Whole seconds for the in-band `retry_after` hint: the next point at which
/// the lane may admit the claim. While the holder's lock is live that is its
/// renewable expiry -- the holder can release at any checkpoint before then,
/// and hinting the later quarantine would only delay a retry that can already
/// succeed. Once the lock has lapsed the row IS the lost-owner reclaim
/// quarantine, so the hint follows `reclaim_after` and never the dead lock
/// expiry, which no longer admits anything. Poisoned/parked fences carry no
/// finite window (`reclaim_after = infinity`) and get no hint.
fn lease_retry_after_seconds(
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
    reclaim_after: Option<chrono::DateTime<chrono::Utc>>,
) -> Option<i64> {
    let now = chrono::Utc::now();
    let deadline = match (locked_until, reclaim_after) {
        (Some(locked_until), _) if locked_until > now => locked_until,
        (_, Some(reclaim_after)) => reclaim_after,
        _ => return None,
    };
    let seconds = (deadline - now).num_seconds();
    (seconds > 0).then(|| seconds.min(crate::routes::internal::IDEMPOTENCY_RETRY_HINT_MAX_SECONDS))
}

/// Bounded diagnostics for app deletion failures.
///
/// Deletion dependencies can embed tenant-controlled hostnames, namespaces,
/// response bodies, and upstream error messages in their `Display`
/// implementations. Keep both the public response and operator diagnostics
/// on this fixed allowlist instead of formatting those source errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppDeleteFailure {
    TeardownToken,
    TeardownEndpoint,
    TeardownLocked,
    DnsNotConfigured,
    DnsOutsideManagedZone,
    DnsHostnameInUse,
    DnsUnavailable,
    EdgeBackend,
    EdgeRoute,
    Namespace,
    KbsOwnerBinding,
    KbsTlsBinding,
    KbsPolicy,
    KbsPolicyBudget,
    TeardownLivePodUnavailable,
    TeardownLivePodUnnamed,
    TeardownLivePodUncovered,
}

impl AppDeleteFailure {
    const fn code(self) -> &'static str {
        match self {
            Self::TeardownToken => "app_delete_teardown_token_failed",
            Self::TeardownEndpoint => "app_delete_teardown_unavailable",
            Self::TeardownLocked => "app_delete_teardown_locked",
            Self::DnsNotConfigured => "app_delete_dns_not_configured",
            Self::DnsOutsideManagedZone => "app_delete_dns_outside_managed_zone",
            Self::DnsHostnameInUse => "app_delete_dns_hostname_in_use",
            Self::DnsUnavailable => "app_delete_dns_unavailable",
            Self::EdgeBackend => "app_delete_edge_backend_invalid",
            Self::EdgeRoute => "app_delete_edge_unavailable",
            Self::Namespace => "app_delete_namespace_unavailable",
            Self::KbsOwnerBinding => "app_delete_kbs_owner_binding_failed",
            Self::KbsTlsBinding => "app_delete_kbs_tls_binding_failed",
            Self::KbsPolicy => "app_delete_kbs_policy_failed",
            Self::KbsPolicyBudget => "app_delete_kbs_policy_budget_exceeded",
            Self::TeardownLivePodUnavailable => "app_delete_teardown_live_pod_unavailable",
            Self::TeardownLivePodUnnamed => "app_delete_teardown_live_pod_unnamed",
            Self::TeardownLivePodUncovered => "app_delete_teardown_live_pod_uncovered",
        }
    }

    const fn status(self) -> StatusCode {
        match self {
            Self::TeardownToken | Self::DnsNotConfigured | Self::EdgeBackend => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::DnsOutsideManagedZone => StatusCode::BAD_REQUEST,
            Self::DnsHostnameInUse | Self::KbsPolicyBudget => StatusCode::CONFLICT,
            Self::TeardownLocked => StatusCode::LOCKED,
            Self::TeardownEndpoint
            | Self::DnsUnavailable
            | Self::EdgeRoute
            | Self::Namespace
            | Self::KbsOwnerBinding
            | Self::KbsTlsBinding
            | Self::KbsPolicy
            | Self::TeardownLivePodUnavailable
            | Self::TeardownLivePodUnnamed
            | Self::TeardownLivePodUncovered => StatusCode::BAD_GATEWAY,
        }
    }
}

fn app_delete_failure<T>(
    app_id: Uuid,
    failure: AppDeleteFailure,
    _source: T,
) -> (StatusCode, Json<serde_json::Value>) {
    let status = failure.status();
    let code = failure.code();
    tracing::warn!(
        app_id = %app_id,
        status = status.as_u16(),
        code,
        "app deletion step failed"
    );
    (status, Json(serde_json::json!({"error": code})))
}

fn teardown_live_pod_failure(
    app_id: Uuid,
    error: crate::kbs::TeardownLivePodError,
) -> (StatusCode, Json<serde_json::Value>) {
    let failure = match error {
        crate::kbs::TeardownLivePodError::Db(_) | crate::kbs::TeardownLivePodError::Projection => {
            return internal_server_error();
        }
        crate::kbs::TeardownLivePodError::KubernetesUnavailable { cause } => {
            // The cause rides the log only: the 502 code and body stay
            // byte-identical, and the stop-signal code set stays closed on
            // its consumers (tom-h's D2).
            tracing::warn!(
                app_id = %app_id,
                kube_cause = %cause,
                "teardown live pod probe failed: the kube read's status class"
            );
            AppDeleteFailure::TeardownLivePodUnavailable
        }
        crate::kbs::TeardownLivePodError::Unnamed => AppDeleteFailure::TeardownLivePodUnnamed,
        crate::kbs::TeardownLivePodError::Uncovered => AppDeleteFailure::TeardownLivePodUncovered,
    };
    tracing::warn!(
        app_id = %app_id,
        error = %error,
        code = failure.code(),
        "teardown live pod could not be named or its artifact is not in the published unit"
    );
    app_delete_failure(app_id, failure, error)
}

fn app_delete_dns_failure(
    app_id: Uuid,
    source: crate::dns::DnsError,
) -> (StatusCode, Json<serde_json::Value>) {
    let failure = match &source {
        crate::dns::DnsError::NotConfigured => AppDeleteFailure::DnsNotConfigured,
        crate::dns::DnsError::OutsideManagedZone(_) => AppDeleteFailure::DnsOutsideManagedZone,
        crate::dns::DnsError::HostnameInUse { .. } => AppDeleteFailure::DnsHostnameInUse,
        crate::dns::DnsError::Cloudflare(_)
        | crate::dns::DnsError::Http(_)
        | crate::dns::DnsError::Db(_) => AppDeleteFailure::DnsUnavailable,
    };
    app_delete_failure(app_id, failure, source)
}

fn deploy_blocked_response(reason: &str, message: String) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "deploy_blocked",
            "reason": reason,
            "message": message,
        })),
    )
}

fn dns_error_response(error: crate::dns::DnsError) -> (StatusCode, Json<serde_json::Value>) {
    let (status, code) = match &error {
        crate::dns::DnsError::OutsideManagedZone(_) => {
            (StatusCode::BAD_REQUEST, "dns_outside_managed_zone")
        }
        crate::dns::DnsError::HostnameInUse { .. } => (StatusCode::CONFLICT, "dns_hostname_in_use"),
        crate::dns::DnsError::NotConfigured => {
            (StatusCode::INTERNAL_SERVER_ERROR, "dns_not_configured")
        }
        crate::dns::DnsError::Cloudflare(_)
        | crate::dns::DnsError::Http(_)
        | crate::dns::DnsError::Db(_) => (StatusCode::BAD_GATEWAY, "dns_unavailable"),
    };

    (status, Json(serde_json::json!({"error": code})))
}

pub(crate) async fn ensure_management_write_allowed(
    state: &AppState,
    auth: &AuthContext,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    match (state.management_mode, auth.management_origin) {
        (CapManagementMode::Standalone, ManagementOrigin::Public)
        | (CapManagementMode::PaasManaged, ManagementOrigin::PaasInternal) => Ok(()),
        (CapManagementMode::Standalone, ManagementOrigin::PaasInternal) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "standalone_instance",
                "message": "Standalone CAP instances do not accept PaaS internal management writes"
            })),
        )),
        (CapManagementMode::PaasManaged, ManagementOrigin::Public) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "paas_managed_instance",
                "message": "This CAP instance is managed by PaaS; management writes must use PaaS internal routes"
            })),
        )),
    }
}

async fn delete_tenant_namespace(
    api: kube::Api<k8s_openapi::api::core::v1::Namespace>,
    namespace: &str,
    generation: enclava_engine::apply::generation::MutationGeneration,
) -> Result<(), enclava_engine::apply::engine::ApplyError> {
    delete_tenant_namespace_with_timeouts(
        api,
        namespace,
        generation,
        std::time::Duration::from_secs(120),
        std::time::Duration::from_secs(150),
    )
    .await
}

async fn delete_tenant_namespace_with_timeouts(
    api: kube::Api<k8s_openapi::api::core::v1::Namespace>,
    namespace: &str,
    generation: enclava_engine::apply::generation::MutationGeneration,
    convergence_timeout: std::time::Duration,
    operation_timeout: std::time::Duration,
) -> Result<(), enclava_engine::apply::engine::ApplyError> {
    let delete_and_wait = async {
        let deleted = enclava_engine::apply::generation::delete_resource(
            &api,
            namespace,
            generation,
            kube::api::DeleteParams::default(),
        )
        .await?;
        if !deleted {
            return Ok(());
        }

        let deadline = tokio::time::Instant::now() + convergence_timeout;
        loop {
            match api.get(namespace).await {
                Err(kube::Error::Api(error)) if error.code == 404 => return Ok(()),
                Ok(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                Ok(_) => {
                    return Err(
                        enclava_engine::apply::engine::ApplyError::CleanupStepFailed {
                            step: "delete_namespace".to_string(),
                            detail: "namespace deletion did not converge".to_string(),
                        },
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
    };

    // A Kubernetes read can hang beyond the convergence deadline. Bound the
    // entire provider operation so this path fails closed while the pre-armed
    // resource fence remains at infinity for operator reconciliation.
    tokio::time::timeout(operation_timeout, delete_and_wait)
        .await
        .map_err(
            |_| enclava_engine::apply::engine::ApplyError::CleanupStepFailed {
                step: "delete_namespace".to_string(),
                detail: "namespace deletion provider operation timed out".to_string(),
            },
        )?
}

fn workload_teardown_instance_id(app: &App) -> String {
    format!("{}-{}", app.namespace, app.name)
}

fn requires_workload_teardown(status: AppStatus) -> bool {
    matches!(status, AppStatus::Running)
}

/// Seed evidence for the pre-delete teardown decision: a workload spec was
/// published, or the deployment provably entered the StatefulSet step —
/// `sts_apply_started_at`/`apply_committed_at` are stamped around the
/// StatefulSet call (first-writer-wins, never reset), `observing_since`
/// marks a completed apply, and `manifest_hash` is written with
/// `apply_started_at` at the 'applying' transition, covering rows from
/// before the stamp column existed. An owner binding row is evidence on its
/// own. A `deployments` row alone is acceptance-time evidence only — a
/// generation superseded before its apply began never ran a pod, so no seed
/// can exist and teardown attestation has no identity to bind. The caller
/// evaluates this after publication recovery, so a live-but-unstamped spec
/// still counts, and an UNCLASSIFIED live spec counts too: absence of all
/// of this evidence means no workload of this app ever reached the
/// StatefulSet step.
const TEARDOWN_SEED_EVIDENCE_EXISTS: &str = "EXISTS(
             SELECT 1 FROM deployments
              WHERE app_id = $1
                AND (
                    workload_spec_published_at IS NOT NULL
                    OR sts_apply_started_at IS NOT NULL
                    OR apply_committed_at IS NOT NULL
                    OR observing_since IS NOT NULL
                    OR manifest_hash IS NOT NULL
                )
         ) OR EXISTS(
             SELECT 1 FROM kbs_owner_bindings WHERE app_id = $1
         )";

// Recorded status can lag a live TEE; use the same seed evidence as the waiver guard.
async fn teardown_required_pre_delete(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app: &App,
) -> Result<bool, sqlx::Error> {
    if requires_workload_teardown(app.status) {
        return Ok(true);
    }
    sqlx::query_scalar(&format!("SELECT {TEARDOWN_SEED_EVIDENCE_EXISTS}"))
        .bind(app.id)
        .fetch_one(&mut **tx)
        .await
}

/// A teardown refusal on its way to the exit (paas#521, CAP half). The
/// guest's observed ownership state travels BESIDE the failure, never inside
/// its JSON: the failure is the wire answer and stays what it was, and the
/// state is read only after the LOCKED refusal.
#[derive(Clone, Debug)]
pub(crate) struct TeardownRefusal {
    pub(crate) failure: (StatusCode, Json<serde_json::Value>),
    pub(crate) ownership_state: Option<String>,
}

impl From<(StatusCode, Json<serde_json::Value>)> for TeardownRefusal {
    fn from(failure: (StatusCode, Json<serde_json::Value>)) -> Self {
        Self {
            failure,
            ownership_state: None,
        }
    }
}

impl TeardownRefusal {
    fn into_failure(self) -> (StatusCode, Json<serde_json::Value>) {
        self.failure
    }
}

/// The teardown-failure exit's answer. `reason` rides every deferral-worthy
/// teardown failure, as before; `unclaimed: true` is added only under C1a'
/// ([`teardown_refusal_is_unclaimed`]). The key is informational for the
/// hosted caller: the status, the code and which requests pin are unchanged.
fn teardown_failure_exit(
    refusal: TeardownRefusal,
    restored: bool,
) -> (StatusCode, Json<serde_json::Value>) {
    let TeardownRefusal {
        failure,
        ownership_state,
    } = refusal;
    let unclaimed = teardown_refusal_is_unclaimed(&failure, ownership_state.as_deref());
    let (status, mut body) = failure;
    if let Some(object) = body.0.as_object_mut() {
        object.insert(
            "reason".to_string(),
            serde_json::json!(if restored {
                "app_restored"
            } else {
                "app_kept_deleting"
            }),
        );
        if unclaimed {
            object.insert("unclaimed".to_string(), serde_json::json!(true));
        }
    }
    (status, body)
}

/// C1a': `true` only when (i) `failure` is the LOCKED teardown refusal
/// (`app_delete_teardown_locked`) and (ii) the guest's own KBS-re-verified
/// state, read on the teardown client after that refusal, is exactly
/// `unclaimed`. Any other state, and a state that could not be read, is
/// `false`: the key is never written on a guess. No CAP table is consulted:
/// the claim is CLI-to-TEE and leaves no row here.
fn teardown_refusal_is_unclaimed(
    failure: &(StatusCode, Json<serde_json::Value>),
    ownership_state: Option<&str>,
) -> bool {
    failure.0 == StatusCode::LOCKED
        && failure.1.get("error").and_then(serde_json::Value::as_str)
            == Some("app_delete_teardown_locked")
        && ownership_state == Some("unclaimed")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WorkloadTeardownDecision {
    required: bool,
    completed: bool,
}

fn workload_teardown_url(domain: &str) -> String {
    format!(
        "https://{}/.well-known/confidential/teardown",
        domain.trim_end_matches('/')
    )
}

/// C1a' (ii): the status read that follows a LOCKED refusal goes to the
/// guest's `confidential/status` on the origin that answered the teardown
/// POST. `None` when `teardown_url` is not that endpoint's URL.
fn workload_status_url(teardown_url: &str) -> Option<String> {
    teardown_url
        .strip_suffix("/.well-known/confidential/teardown")
        .map(|origin| format!("{origin}/.well-known/confidential/status"))
}

/// The per-request bound on the status read (paas#521, CAP half): it runs on
/// the delete path, inside the delete lane, and must never hold either open
/// without a limit.
const UNCLAIMED_STATUS_REQUEST_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

async fn request_workload_teardown(
    state: &AppState,
    auth: &AuthContext,
    app: &App,
    decision: WorkloadTeardownDecision,
) -> Result<(), TeardownRefusal> {
    if !decision.required {
        tracing::info!(
            app_id = %app.id,
            code = "app_delete_teardown_not_required",
            "skipping workload teardown endpoint: no owner-seed evidence"
        );
        return Ok(());
    }
    if decision.completed {
        tracing::info!(
            app_id = %app.id,
            code = "app_delete_teardown_already_completed",
            "skipping workload teardown endpoint after durable completion"
        );
        return Ok(());
    }

    let domain = app.tee_domain.as_deref().unwrap_or(&app.domain);

    // The per-boot leaf must be attested before a teardown token is issued.
    let tee_http_client = if crate::routes::logs::accepts_invalid_tenant_tee_certs() {
        let mut relaxed = state.tee_http_client.clone();
        // The public tee origin is unreachable from inside the cluster on
        // hairpin-blocked deployments (pods cannot reach their own external
        // edge address), which made every teardown POST time out and the
        // TEE-side owner-seed erasure fail open. Prefer the instance tenant
        // Gateway dataplane via the shared bounded resolver; every failure
        // mode falls back to the public client — the pre-Gateway behavior,
        // which on a Gateway deployment still carries the original defect
        // (#204): if teardown-unavailable symptoms persist after this
        // ships, the fallback is the first place to look.
        if let Some(client) = crate::routes::logs::resolved_tenant_tee_client(
            app.id,
            &state.kube_client,
            &app.name,
            &app.namespace,
            domain,
        )
        .await
        {
            relaxed = client;
        }
        relaxed
    } else {
        match crate::tee_attestation::attested_tee_channel(
            app,
            &state.db,
            &state.kube_client,
            state
                .attestation
                .as_ref()
                .and_then(|config| config.amd_kds_base_url.as_deref()),
            // cap#474: the decommission channel binds the possibly-serving
            // generation's identity even after a rotation withdrew the
            // artifact, so a rotated app stays destroyable.
            crate::tee_attestation::TeeAdmission::Teardown,
        )
        .await
        {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(
                    app_id = %app.id,
                    category = error.category(),
                    reason = error.reason(),
                    code = "app_delete_teardown_attestation",
                    "workload teardown endpoint failed attestation"
                );
                return Err(TeardownRefusal::from(app_delete_failure(
                    app.id,
                    AppDeleteFailure::TeardownEndpoint,
                    error.category(),
                )));
            }
        }
    };

    let token = crate::auth::jwt::issue_config_token(
        &state.signing_key,
        auth.user_id,
        auth.org_id,
        app.id,
        &workload_teardown_instance_id(app),
        vec!["teardown".to_string()],
    )
    .map_err(|error| {
        TeardownRefusal::from(app_delete_failure(
            app.id,
            AppDeleteFailure::TeardownToken,
            error,
        ))
    })?;

    let mut teardown_state = state.clone();
    teardown_state.tee_http_client = tee_http_client;
    post_workload_teardown(&teardown_state, app, &token, &workload_teardown_url(domain)).await
}

pub(crate) async fn post_workload_teardown(
    state: &AppState,
    app: &App,
    token: &str,
    url: &str,
) -> Result<(), TeardownRefusal> {
    let response = match state
        .tee_http_client
        .post(url)
        .bearer_auth(token)
        // Out-wait the attestation-proxy teardown, which performs two KBS
        // resource deletes with 20 s timeouts each plus attestation. A client
        // timeout shorter than the proxy's own would report a slow success as
        // a failure, and the retry would then hit the proxy's non-idempotent
        // teardown (404 on the erased wrap -> 500) and wedge the delete.
        .timeout(std::time::Duration::from_secs(60))
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            // Coarse, content-free category: distinguishes "endpoint slow"
            // from "endpoint gone" without leaking transport detail.
            let category = if error.is_timeout() {
                "timeout"
            } else if error.is_connect() {
                "connect"
            } else {
                "transport"
            };
            tracing::warn!(
                app_id = %app.id,
                category,
                code = "app_delete_teardown_unavailable",
                "workload teardown endpoint transport failure"
            );
            return Err(
                app_delete_failure(app.id, AppDeleteFailure::TeardownEndpoint, category).into(),
            );
        }
    };

    if response.status().is_success() {
        // The wrap is erased on the TEE at this point. The marker is what lets
        // a later-step retry skip re-POSTing teardown, so ride out transient
        // pool/database blips with a few bounded attempts. If it still fails,
        // proceeding is the lesser evil: the wrap is erased, the marker only
        // matters if a later step fails and a retry runs, and that retry's
        // re-POST converges once the in-guest teardown treats an
        // already-erased resource as success (attestation-proxy #11). Until
        // that ships, a lost marker plus a later-step failure can still wedge
        // the retry at the non-idempotent endpoint; the bounded-recovery
        // delete (cap #194 recovery half) is the backstop for that corner.
        let mut marker_persisted = false;
        for attempt in 0..5u32 {
            match persist_workload_teardown_completed(&state.db, app.id).await {
                Ok(()) => {
                    marker_persisted = true;
                    break;
                }
                Err(_) if attempt < 4 => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(_) => break,
            }
        }
        if !marker_persisted {
            tracing::warn!(
                app_id = %app.id,
                code = "app_delete_teardown_marker_persist_failed",
                "teardown completed on the TEE but the durable marker was not persisted"
            );
        }
        return Ok(());
    }

    // C1a' (ii): only the LOCKED refusal reads the guest's own state, on the
    // client that just issued the teardown POST, under an explicit bound. A
    // 2xx teardown above and any other refusal never issue the GET.
    let ownership_state = if response.status() == StatusCode::LOCKED {
        match workload_status_url(url) {
            Some(status_url) => {
                crate::routes::unlock::tee_ownership_state_at(
                    &state.tee_http_client,
                    &status_url,
                    Some(UNCLAIMED_STATUS_REQUEST_BOUND),
                )
                .await
            }
            None => None,
        }
    } else {
        None
    };
    Err(TeardownRefusal {
        failure: workload_teardown_http_failure(app.id, response.status()),
        ownership_state,
    })
}

pub(crate) fn workload_teardown_http_failure(
    app_id: Uuid,
    status: StatusCode,
) -> (StatusCode, Json<serde_json::Value>) {
    let failure = if status == StatusCode::LOCKED {
        AppDeleteFailure::TeardownLocked
    } else {
        AppDeleteFailure::TeardownEndpoint
    };
    tracing::warn!(
        app_id = %app_id,
        upstream_status = status.as_u16(),
        code = failure.code(),
        "workload teardown endpoint refused the request"
    );
    app_delete_failure(app_id, failure, status.as_u16())
}

async fn persist_workload_teardown_completed(
    pool: &sqlx::PgPool,
    app_id: Uuid,
) -> Result<(), sqlx::Error> {
    // Single transaction: the marker and the waiver clear commit together, so
    // a teardown that erased the seed can never leave a stale tombstone
    // behind — an abandoned attempt's waiver would otherwise outlive a
    // successful retry and refuse every same-name recreate despite the
    // erasure. Still committed independently of the delete lane so a later
    // step failure cannot roll back the marker.
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE apps
            SET workload_teardown_completed_at = COALESCE(workload_teardown_completed_at, clock_timestamp()),
                updated_at = clock_timestamp()
          WHERE id = $1",
    )
    .bind(app_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM kbs_owner_seed_waivers WHERE app_id = $1")
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
    // The completed marker removes teardown pins from the selector. Publish
    // its new desired generation in this same commit so a process loss cannot
    // strand the old body behind an already-applied generation.
    crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx)
        .await
        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    tx.commit().await?;
    Ok(())
}

/// Comprehensive app name validation. The canonical ruleset lives in
/// `enclava_common::validate::validate_app_name` (shared with the CLI) so
/// both surfaces reject identically; this wrapper only adapts the error type.
pub(crate) fn validate_app_name(name: &str) -> Result<(), String> {
    enclava_common::validate::validate_app_name(name).map_err(|error| error.to_string())
}

/// Legacy-tolerant validation for handlers that address **stored state** —
/// delete / desired-state / proofs / routing for an app that may predate
/// the admission rules consolidated here (digit-led names). New-name
/// admission must use [`validate_app_name`].
pub(crate) fn validate_app_name_for_existing(name: &str) -> Result<(), String> {
    enclava_common::validate::validate_app_name_legacy(name).map_err(|error| error.to_string())
}

#[derive(Debug, Deserialize)]
pub struct CreateAppRequest {
    pub name: String,
    #[serde(default = "default_unlock_mode")]
    pub unlock_mode: String,
    /// For password-mode: hex SHA256 of the user's bootstrap claim public key.
    /// Required when unlock_mode is "password".
    #[serde(default)]
    pub bootstrap_pubkey_hash: Option<String>,
    /// Cosign Fulcio identity subject (e.g. an email or workload identity URI).
    /// Optional at create-time; Phase 9 wires the validation/requirement.
    #[serde(default)]
    pub signer_identity_subject: Option<String>,
    /// Cosign Fulcio issuer URL. Optional at create-time; Phase 9 wires it in.
    #[serde(default)]
    pub signer_identity_issuer: Option<String>,
    /// Source provider that owns the workload repository.
    #[serde(default)]
    pub source_provider: Option<SourceProvider>,
    /// Provider-local repository path, e.g. owner/repo or group/subgroup/project.
    #[serde(default)]
    pub source_repository: Option<String>,
    /// Per-app FQDN egress allowlist rendered into the tenant Cilium policy.
    #[serde(default)]
    pub egress_allowlist: Vec<CreateEgressAllowRule>,
    /// Tenant egress posture. Defaults to restricted.
    #[serde(default = "default_egress_mode")]
    pub egress_mode: String,
    /// Store the health settings below. Older clients send them without this
    /// and they stay ignored.
    #[serde(default)]
    pub health_check_enabled: bool,
    /// HTTP health check observed in the guest. Without a path there is none.
    #[serde(default)]
    pub health_path: Option<String>,
    /// Seconds between checks, default 30.
    #[serde(default)]
    pub health_interval: Option<u32>,
    /// Seconds per check, default 5.
    #[serde(default)]
    pub health_timeout: Option<u32>,
}

fn default_unlock_mode() -> String {
    "password".to_string()
}

pub(crate) fn default_egress_mode() -> String {
    EgressMode::Restricted.as_str().to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEgressAllowRule {
    pub host: String,
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EgressAllowlistAuditReason {
    Localhost,
    Metadata,
    KubernetesService,
    InternalDnsSuffix,
    RebindingHelper,
}

impl EgressAllowlistAuditReason {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            EgressAllowlistAuditReason::Localhost => "localhost",
            EgressAllowlistAuditReason::Metadata => "metadata",
            EgressAllowlistAuditReason::KubernetesService => "kubernetes-service",
            EgressAllowlistAuditReason::InternalDnsSuffix => "internal-dns-suffix",
            EgressAllowlistAuditReason::RebindingHelper => "rebinding-helper",
        }
    }
}

pub(crate) fn validate_egress_allowlist(
    rules: &[CreateEgressAllowRule],
) -> Result<Vec<EgressRule>, String> {
    rules
        .iter()
        .map(|rule| {
            let host = rule.host.as_str();
            if host.trim() != host {
                return Err(
                    "egress_allowlist host must not have surrounding whitespace".to_string()
                );
            }
            if host.parse::<std::net::IpAddr>().is_ok() {
                return Err(
                    "egress_allowlist host must be a DNS hostname, not an IP address".to_string(),
                );
            }
            enclava_common::validate::validate_fqdn(host)
                .map_err(|e| format!("invalid egress_allowlist host: {e}"))?;
            enforce_egress_allowlist_host(host)?;

            let ports = rule.ports.clone().unwrap_or_else(|| vec![443]);
            if ports.is_empty() || ports.contains(&0) {
                return Err("egress_allowlist ports must be between 1 and 65535".to_string());
            }

            Ok(EgressRule {
                host: host.to_string(),
                ports,
            })
        })
        .collect()
}

/// Internal, cluster, metadata, and DNS-rebinding helper hosts are rejected
/// from tenant egress allowlists: opening TEE egress to the Kubernetes API
/// server or cloud metadata endpoints is a platform-level risk, not a tenant
/// preference. Operators with an explicit use case can opt in process-wide
/// with `CAP_EGRESS_ALLOW_INTERNAL_HOSTS=true` (audited, logged per host).
/// Release builds additionally require the second production opt-in
/// `CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS=true` (see `env_gates.rs`).
fn enforce_egress_allowlist_host(host: &str) -> Result<(), String> {
    let reasons = egress_allowlist_host_audit_reasons(host);
    if reasons.is_empty() {
        return Ok(());
    }

    if internal_egress_allowlist_enabled() {
        tracing::warn!(
            host = %host,
            reasons = ?reasons,
            "egress_allowlist host matched internal/rebinding pattern; accepted because CAP_EGRESS_ALLOW_INTERNAL_HOSTS is set"
        );
        return Ok(());
    }

    let reasons = reasons
        .iter()
        .map(|reason| reason.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "egress_allowlist host {host} targets an internal or rebinding-helper endpoint \
         ({reasons}); tenant egress to internal endpoints is not allowed"
    ))
}

pub(crate) fn internal_egress_allowlist_enabled() -> bool {
    let flag = std::env::var("CAP_EGRESS_ALLOW_INTERNAL_HOSTS")
        .ok()
        .is_some_and(|value| crate::env_gates::flag_is_truthy(&value));
    let production_ack = std::env::var("CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS")
        .ok()
        .is_some_and(|value| crate::env_gates::flag_is_truthy(&value));
    internal_egress_enabled_from(flag, production_ack, cfg!(debug_assertions))
}

/// Pure decision core for [`internal_egress_allowlist_enabled`], kept free of
/// process-env reads so tests can pin the truthy contract shared with
/// `env_gates` (drift here would arm internal egress without tripping the
/// startup gate). Release builds require both the operator opt-out and the
/// explicit production acknowledgment; debug builds only the opt-out.
pub(crate) fn internal_egress_enabled_from(
    flag: bool,
    production_ack: bool,
    debug_assertions: bool,
) -> bool {
    if debug_assertions {
        flag
    } else {
        flag && production_ack
    }
}

pub(crate) fn egress_allowlist_host_audit_reasons(host: &str) -> Vec<EgressAllowlistAuditReason> {
    let host = host.to_ascii_lowercase();
    let mut reasons = Vec::new();

    if host == "localhost" || host.ends_with(".localhost") {
        add_egress_audit_reason(&mut reasons, EgressAllowlistAuditReason::Localhost);
    }
    if host == "metadata" || host == "metadata.google.internal" || host.starts_with("metadata.") {
        add_egress_audit_reason(&mut reasons, EgressAllowlistAuditReason::Metadata);
    }
    if host == "kubernetes.default.svc"
        || host == "kubernetes.default.svc.cluster.local"
        || host.ends_with(".svc")
        || host.ends_with(".svc.cluster.local")
    {
        add_egress_audit_reason(&mut reasons, EgressAllowlistAuditReason::KubernetesService);
    }
    if host.ends_with(".cluster.local")
        || host.ends_with(".internal")
        || host.ends_with(".local")
        || host.ends_with(".localdomain")
    {
        add_egress_audit_reason(&mut reasons, EgressAllowlistAuditReason::InternalDnsSuffix);
    }
    if host.ends_with(".nip.io")
        || host.ends_with(".sslip.io")
        || host.ends_with(".localtest.me")
        || host.ends_with(".lvh.me")
    {
        add_egress_audit_reason(&mut reasons, EgressAllowlistAuditReason::RebindingHelper);
    }

    reasons
}

fn add_egress_audit_reason(
    reasons: &mut Vec<EgressAllowlistAuditReason>,
    reason: EgressAllowlistAuditReason,
) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

/// The app's health check, `None` without a `health_path`.
pub(crate) fn requested_health_check(
    path: Option<&str>,
    interval: Option<u32>,
    timeout: Option<u32>,
) -> Result<Option<HealthCheck>, &'static str> {
    let Some(path) = path else {
        return Ok(None);
    };
    let check = HealthCheck {
        path: path.to_string(),
        interval_seconds: interval.unwrap_or(30),
        timeout_seconds: timeout.unwrap_or(5),
    };
    check.validate()?;
    Ok(Some(check))
}

pub(crate) fn validate_egress_mode(value: &str) -> Result<EgressMode, String> {
    value.parse()
}

#[derive(Debug, Serialize)]
pub struct AppResponse {
    pub id: Uuid,
    pub name: String,
    pub namespace: String,
    pub instance_id: String,
    pub service_account: String,
    pub bootstrap_owner_pubkey_hash: String,
    pub tenant_instance_identity_hash: String,
    pub domain: String,
    pub tee_domain: Option<String>,
    pub custom_domain: Option<String>,
    pub unlock_mode: String,
    pub status: String,
    pub signer_identity_subject: Option<String>,
    pub signer_identity_issuer: Option<String>,
    pub source_provider: Option<String>,
    pub source_repository: Option<String>,
    pub egress_mode: String,
    /// The hosts and ports submitted at create. Single-app answers only: the
    /// rule count has no limit, so a list carrying it could outgrow what a
    /// client reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_allowlist: Option<Vec<EgressRule>>,
    /// The stored health check, which a signer copies into cc_init_data.
    /// Always present: a client reads a missing field as an older API.
    pub health_check: Option<HealthCheck>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<App> for AppResponse {
    fn from(a: App) -> Self {
        Self {
            id: a.id,
            name: a.name,
            namespace: a.namespace,
            instance_id: a.instance_id,
            service_account: a.service_account,
            bootstrap_owner_pubkey_hash: a.bootstrap_owner_pubkey_hash,
            tenant_instance_identity_hash: a.tenant_instance_identity_hash,
            domain: a.domain,
            tee_domain: a.tee_domain,
            custom_domain: a.custom_domain,
            unlock_mode: a.unlock_mode.as_str().to_string(),
            status: a.status.as_str().to_string(),
            signer_identity_subject: a.signer_identity_subject,
            signer_identity_issuer: a.signer_identity_issuer,
            source_provider: a.source_provider,
            source_repository: a.source_repository,
            egress_mode: a.egress_mode,
            egress_allowlist: Some(a.egress_allowlist.0),
            health_check: a.health_check.map(|check| check.0),
            created_at: a.created_at,
        }
    }
}

fn validate_source_metadata(
    provider: Option<SourceProvider>,
    repository: Option<&str>,
    signer_subject: Option<&str>,
    signer_issuer: Option<&str>,
) -> Result<(), String> {
    match (provider, repository) {
        (None, None) => Ok(()),
        (Some(provider), Some(repository)) => {
            if let (Some(subject), Some(issuer)) = (signer_subject, signer_issuer) {
                validate_signing_identity(provider, repository, subject, issuer)
                    .map_err(|e| e.to_string())
            } else {
                validate_source_repository(provider, repository).map_err(|e| e.to_string())
            }
        }
        _ => Err("source_provider and source_repository must be provided together".to_string()),
    }
}

/// Derive identity fields per OID-1 and OID-6.
pub(crate) fn derive_identity(
    org_name: &str,
    app_id: Uuid,
    app_name: &str,
    unlock_mode: &str,
    user_pubkey_hash: Option<&str>,
) -> Result<(String, String, String, String, String, String), String> {
    let tenant_id = org_name.to_string();
    let app_id_short = &app_id.to_string()[..8];
    let instance_id = format!("{tenant_id}-{app_id_short}");
    let namespace = format!("cap-{org_name}-{app_name}");
    if namespace.len() > 63 {
        return Err(
            "organization and app names produce a Kubernetes namespace longer than 63 characters"
                .to_string(),
        );
    }
    let service_account = format!("cap-{app_name}-sa");

    let bootstrap_owner_pubkey_hash = match unlock_mode {
        "password" => {
            let hash =
                user_pubkey_hash.ok_or("bootstrap_pubkey_hash required for password mode")?;
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("bootstrap_pubkey_hash must be 64 hex characters".to_string());
            }
            hash.to_lowercase()
        }
        // Auto-unlock creation is hard-disabled (no generated bootstrap key,
        // no auto-mode apps): every create lineage — public, hosted, and
        // generic create-if-missing — derives identity here, so this is the
        // single refusal point ahead of any side effect.
        "auto" | "auto-unlock" => {
            return Err(AUTO_UNLOCK_DISABLED_REJECTION.to_string());
        }
        _ => return Err(format!("invalid unlock_mode: {unlock_mode}")),
    };

    let identity_hash = enclava_common::crypto::compute_identity_hash(
        &tenant_id,
        &instance_id,
        &bootstrap_owner_pubkey_hash,
    );

    Ok((
        tenant_id,
        instance_id,
        namespace,
        service_account,
        bootstrap_owner_pubkey_hash,
        identity_hash,
    ))
}

/// Validate an app creation request and construct the row that would be
/// inserted, without mutating persistent state.
///
/// Generic deployment uses this candidate while validating signed artifacts;
/// the row is inserted only when the deployment itself is ready to commit.
pub(crate) async fn prepare_app_candidate(
    state: &AppState,
    auth: &AuthContext,
    body: &CreateAppRequest,
) -> Result<App, (StatusCode, Json<serde_json::Value>)> {
    validate_app_name(&body.name).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;
    validate_source_metadata(
        body.source_provider,
        body.source_repository.as_deref(),
        body.signer_identity_subject.as_deref(),
        body.signer_identity_issuer.as_deref(),
    )
    .map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;
    // Request-shape validation runs up front for error ordering; the shared
    // candidate builder re-validates when it assembles the row.
    validate_egress_allowlist(&body.egress_allowlist).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;
    validate_egress_mode(&body.egress_mode).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;

    let org: crate::models::Organization =
        sqlx::query_as("SELECT * FROM organizations WHERE id = $1")
            .bind(auth.org_id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| internal_server_error())?;
    let entitlement_class = org.entitlement_class.clone();
    let decision = crate::entitlements::entitlement_decision_for_org(
        &state.db,
        auth.org_id,
        &entitlement_class,
    )
    .await
    .map_err(|_| internal_server_error())?;
    if !decision.deploy_allowed {
        return Err(deploy_blocked_response(
            decision
                .deploy_block_reason
                .as_deref()
                .unwrap_or("entitlement_blocked"),
            format!("Org entitlement class {entitlement_class} does not allow app creation"),
        ));
    }
    let limits = decision.limits.ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error": "unknown entitlement class"})),
    ))?;
    let app_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE org_id = $1")
        .bind(auth.org_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| internal_server_error())?;
    if app_count >= limits.max_apps as i64 {
        return Err(deploy_blocked_response(
            "entitlement_app_limit",
            format!(
                "Org entitlement class {entitlement_class} allows max {} apps, you have {app_count}. Increase the entitlement class or delete an app.",
                limits.max_apps
            ),
        ));
    }

    build_app_candidate(
        state,
        Uuid::new_v4(),
        auth.org_id,
        &auth.org_name,
        &org.cust_slug,
        body,
    )
    .await
}

/// Assemble the app row a create would insert, without mutating persistent
/// state. Shared by every app-create write path: the public
/// [`prepare_app_candidate`] performs its entitlement and app-count
/// pre-checks first, while the hosted internal create derives its own
/// deterministic id and performs its PaaS-specific pre-checks.
pub(crate) async fn build_app_candidate(
    state: &AppState,
    app_id: Uuid,
    org_id: Uuid,
    org_name: &str,
    org_slug: &str,
    body: &CreateAppRequest,
) -> Result<App, (StatusCode, Json<serde_json::Value>)> {
    let egress_allowlist = validate_egress_allowlist(&body.egress_allowlist).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;
    let egress_mode = validate_egress_mode(&body.egress_mode).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;
    let health_check = requested_health_check(
        body.health_path
            .as_deref()
            .filter(|_| body.health_check_enabled),
        body.health_interval,
        body.health_timeout,
    )
    .map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
    })?;
    let (tenant_id, instance_id, namespace, service_account, pubkey_hash, identity_hash) =
        derive_identity(
            org_name,
            app_id,
            &body.name,
            &body.unlock_mode,
            body.bootstrap_pubkey_hash.as_deref(),
        )
        .map_err(|error| {
            if error == AUTO_UNLOCK_DISABLED_REJECTION {
                auto_unlock_disabled_response()
            } else {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": error})),
                )
            }
        })?;
    // Every create path derives the KBS owner binding key from the tenant
    // namespace and app name, so it is identical across incarnations of the
    // same name: refuse the create here (the shared chokepoint) when the
    // previous incarnation was destroyed without completing its confidential
    // teardown.
    refuse_stale_owner_seed(state, &namespace, &body.name).await?;
    let app_host =
        enclava_common::hostnames::app_hostname(&body.name, org_slug, &state.platform_domain)
            .map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("invalid app hostname: {error}")
                    })),
                )
            })?;
    let tee_host =
        enclava_common::hostnames::tee_hostname(&body.name, org_slug, &state.tee_domain_suffix)
            .map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("invalid tee hostname: {error}")
                    })),
                )
            })?;
    let unlock_mode = match body.unlock_mode.as_str() {
        "password" => crate::models::UnlockMode::Password,
        _ => unreachable!("derive_identity validates unlock_mode"),
    };
    let now = chrono::Utc::now();

    Ok(App {
        id: app_id,
        org_id,
        name: body.name.clone(),
        namespace,
        instance_id,
        tenant_id,
        service_account,
        bootstrap_owner_pubkey_hash: pubkey_hash,
        tenant_instance_identity_hash: identity_hash,
        unlock_mode,
        domain: app_host,
        tee_domain: Some(tee_host),
        custom_domain: None,
        status: AppStatus::Creating,
        signer_identity_subject: body.signer_identity_subject.clone(),
        signer_identity_issuer: body.signer_identity_issuer.clone(),
        signer_identity_set_at: (body.signer_identity_subject.is_some()
            || body.signer_identity_issuer.is_some())
        .then_some(now),
        // An initial identity set counts as the first rotation event (the
        // generation trigger only bumps on UPDATE, so seed it here).
        signer_rotation_generation: i64::from(
            body.signer_identity_subject.is_some() || body.signer_identity_issuer.is_some(),
        ),
        source_provider: body
            .source_provider
            .map(SourceProvider::as_str)
            .map(str::to_string),
        source_repository: body.source_repository.clone(),
        egress_allowlist: SqlJson(egress_allowlist),
        egress_mode: egress_mode.as_str().to_string(),
        health_check: health_check.map(SqlJson),
        created_at: now,
        updated_at: now,
    })
}

/// POST /apps -- create a new app.
/// Refuse a create whose binding key carries a recorded teardown waiver: the
/// previous incarnation of this name was destroyed while its owner seed may
/// still exist in KBS, and a fresh workload would boot already-claimed.
/// Shared by every create path (public, generic-deployment, hosted).
pub(crate) fn stale_owner_seed_response() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "stale_owner_seed",
            "message": "the previous incarnation of this app name was destroyed without completing its confidential teardown; its owner seed may still exist in KBS and a new workload would boot already-claimed. Have the operator erase the stale seed (KBS repository removal per the destroy runbook) and clear the recorded waiver (the kbs_owner_seed_waivers row for this binding key), or choose a different name.",
        })),
    )
}

/// A false result requires rolling back the transaction, including its inserted row.
pub(crate) async fn insert_app_if_owner_seed_fresh(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    insert: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
    namespace: &str,
    name: &str,
) -> Result<bool, sqlx::Error> {
    let inserted = insert.execute(&mut **tx).await?;
    // A unique-index wait can outlive the INSERT's READ COMMITTED snapshot.
    Ok(inserted.rows_affected() != 0
        && !crate::kbs::owner_seed_waiver_recorded_in_tx(tx, namespace, name).await?)
}

pub(crate) async fn refuse_stale_owner_seed(
    state: &AppState,
    namespace: &str,
    name: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let stale_owner_seed = crate::kbs::stale_owner_seed_for_binding(&state.db, namespace, name)
        .await
        .map_err(|_| internal_server_error())?;
    if stale_owner_seed {
        return Err(stale_owner_seed_response());
    }
    Ok(())
}
/// The app-insert statement shared by every app-create write path (public
/// create, hosted internal create, and generic `app.create_if_missing`). Its
/// target column list, SELECT placeholder list, and [`bind_app_insert`]'s bind
/// order must stay aligned: an added column without its SELECT placeholder
/// makes PostgreSQL reject every such insert before execution, and sqlx only
/// checks the bind count at runtime. Timestamps come from the database clock:
/// incarnation fences compare `apps.created_at` with idempotency-ledger
/// timestamps written by the same database.
pub(crate) const APP_INSERT_SQL: &str = "INSERT INTO apps (
    id, org_id, name, namespace, instance_id, tenant_id, service_account,
    bootstrap_owner_pubkey_hash, tenant_instance_identity_hash, unlock_mode,
    domain, tee_domain, custom_domain, status, signer_identity_subject,
    signer_identity_issuer, signer_identity_set_at, signer_rotation_generation,
    source_provider,
    source_repository, egress_allowlist, egress_mode, health_check, created_at, updated_at
 )
 SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::unlock_enum,
    $11, $12, $13, $14::app_status_enum, $15, $16, $17, $18,
    $19, $20, $21, $22, $23, now(), now()
 WHERE NOT EXISTS (
     SELECT 1 FROM kbs_owner_seed_waivers
      WHERE binding_key = $24
 )";

/// Bind an [`App`] row onto [`APP_INSERT_SQL`] in placeholder order.
pub(crate) fn bind_app_insert<'a>(
    app: &'a App,
) -> sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments> {
    sqlx::query(APP_INSERT_SQL)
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
        .bind(app.custom_domain.as_deref())
        .bind(app.status)
        .bind(app.signer_identity_subject.as_deref())
        .bind(app.signer_identity_issuer.as_deref())
        .bind(app.signer_identity_set_at)
        .bind(app.signer_rotation_generation)
        .bind(app.source_provider.as_deref())
        .bind(app.source_repository.as_deref())
        .bind(&app.egress_allowlist)
        .bind(&app.egress_mode)
        .bind(&app.health_check)
        .bind(crate::kbs::owner_binding_key_for(&app.namespace, &app.name))
}

/// Effective `app_resources` row for a create: the hosted defaults overlaid
/// with caller-supplied per-field overrides. Absent fields keep the default;
/// only the internal hosted create supplies overrides.
pub(crate) fn hosted_app_resources(
    app_id: Uuid,
    overrides: Option<&crate::routes::deployments::DeployResources>,
) -> crate::models::AppResources {
    let mut resources = crate::models::AppResources {
        app_id,
        cpu_limit: "1".to_string(),
        memory_limit: "1Gi".to_string(),
        app_data_size: "5Gi".to_string(),
        tls_data_size: "2Gi".to_string(),
    };
    if let Some(overrides) = overrides {
        if let Some(cpu) = overrides.cpu.as_ref() {
            resources.cpu_limit = cpu.clone();
        }
        if let Some(memory) = overrides.memory.as_ref() {
            resources.memory_limit = memory.clone();
        }
        if let Some(storage) = overrides.storage.as_ref() {
            resources.app_data_size = storage.clone();
        }
        if let Some(tls_storage) = overrides.tls_storage.as_ref() {
            resources.tls_data_size = tls_storage.clone();
        }
    }
    resources
}

/// Who is creating the app. The write core runs identical for every caller
/// except the member-only in-transaction role re-check and `app.create`
/// audit row; the internal hosted create performs neither (its caller has
/// no user).
pub(crate) enum CreateAppActor {
    Member { org_id: Uuid, user_id: Uuid },
    PaasInternal,
}

/// Inputs to [`create_app_inner`]. `app` is the fully-derived candidate row;
/// `resource_overrides` carries hosted per-field resource overrides (`None`
/// on the public route).
pub(crate) struct CreateAppInput<'a> {
    pub app: &'a App,
    pub resource_overrides: Option<&'a crate::routes::deployments::DeployResources>,
    /// [`crate::state::AppState::large_vm_approved`].
    pub large_vm_approved: bool,
}

/// Failure of the shared create write core, before caller-specific error
/// shaping: each caller maps `Response` verbatim and maps the rest to its
/// own error bodies.
pub(crate) enum CreateAppError {
    /// A ready-made HTTP error (authz re-check, authoritative entitlement).
    Response((StatusCode, Json<serde_json::Value>)),
    /// The apps insert failed on a name/id uniqueness violation.
    NameTaken,
    /// The post-insert owner-seed waiver recheck found the insert guarded out.
    StaleOwnerSeed,
    /// Any other database failure; each caller emits its own body.
    Db,
}

fn public_create_app_error(error: CreateAppError) -> (StatusCode, Json<serde_json::Value>) {
    match error {
        CreateAppError::Response(response) => response,
        CreateAppError::NameTaken => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "app name already taken in this org"})),
        ),
        CreateAppError::StaleOwnerSeed => stale_owner_seed_response(),
        CreateAppError::Db => internal_server_error(),
    }
}

/// Shared transactional write core of app creation, in the global lock
/// order: org entitlement lane -> (member callers: role re-check) -> app
/// deployment lane -> authoritative entitlement -> guarded apps insert ->
/// app_resources insert -> (member callers: `app.create` audit). The caller
/// owns the transaction so its commit can join additional writes; on error
/// it must roll the transaction back.
pub(crate) async fn create_app_inner(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: CreateAppActor,
    input: CreateAppInput<'_>,
) -> Result<(), CreateAppError> {
    let app = input.app;
    let resources = hosted_app_resources(app.id, input.resource_overrides);

    crate::entitlements::lock_org_entitlement_lane(tx, app.org_id)
        .await
        .map_err(|_| CreateAppError::Db)?;
    if let CreateAppActor::Member { org_id, user_id } = actor {
        let current_role =
            crate::auth::scopes::lock_and_read_active_membership_role_in_tx(tx, org_id, user_id)
                .await
                .map_err(CreateAppError::Response)?;
        crate::auth::scopes::require_admin_role(current_role).map_err(CreateAppError::Response)?;
    }
    crate::deploy::lock_app_deployment_lane(tx, app.id)
        .await
        .map_err(|_| CreateAppError::Db)?;
    crate::routes::deployments::enforce_authoritative_entitlement(
        tx,
        app.org_id,
        &resources,
        true,
        // App creation provisions fresh volumes for these sizes; enforce the
        // 32 MiB LUKS2 floor synchronously (defaults 5Gi/2Gi always pass).
        enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
        input.large_vm_approved,
    )
    .await
    .map_err(CreateAppError::Response)?;

    let inserted =
        insert_app_if_owner_seed_fresh(tx, bind_app_insert(app), &app.namespace, &app.name)
            .await
            .map_err(|error| {
                if error.to_string().contains("duplicate key")
                    || error.to_string().contains("unique")
                {
                    CreateAppError::NameTaken
                } else {
                    CreateAppError::Db
                }
            })?;
    if !inserted {
        return Err(CreateAppError::StaleOwnerSeed);
    }

    sqlx::query(
        "INSERT INTO app_resources (
             app_id, cpu_limit, memory_limit, app_data_size, tls_data_size
         ) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(resources.app_id)
    .bind(&resources.cpu_limit)
    .bind(&resources.memory_limit)
    .bind(&resources.app_data_size)
    .bind(&resources.tls_data_size)
    .execute(&mut **tx)
    .await
    .map_err(|_| CreateAppError::Db)?;

    if let CreateAppActor::Member { org_id, user_id } = actor {
        sqlx::query(
            "INSERT INTO audit_log (org_id, app_id, user_id, action, detail)
             VALUES ($1, $2, $3, 'app.create', $4)",
        )
        .bind(org_id)
        .bind(app.id)
        .bind(user_id)
        .bind(serde_json::json!({
            "name": &app.name,
            "unlock_mode": &app.unlock_mode,
            "egress_allowlist": &app.egress_allowlist.0,
            "egress_mode": &app.egress_mode
        }))
        .execute(&mut **tx)
        .await
        .map_err(|_| CreateAppError::Db)?;
    }

    Ok(())
}

pub async fn create_app(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(body): Json<CreateAppRequest>,
) -> Result<(StatusCode, Json<AppResponse>), (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;
    ensure_management_write_allowed(&state, &auth).await?;

    let app_candidate = prepare_app_candidate(&state, &auth, &body).await?;
    let app_id = app_candidate.id;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    create_app_inner(
        &mut tx,
        CreateAppActor::Member {
            org_id: auth.org_id,
            user_id: auth.user_id,
        },
        CreateAppInput {
            app: &app_candidate,
            resource_overrides: None,
            large_vm_approved: state.large_vm_approved(),
        },
    )
    .await
    .map_err(public_create_app_error)?;
    tx.commit().await.map_err(|_| internal_server_error())?;

    let dns_fences = vec![
        crate::mutation_leases::ResourceFence::dns(&app_candidate.domain),
        crate::mutation_leases::ResourceFence::dns(
            app_candidate
                .tee_domain
                .as_deref()
                .unwrap_or(&app_candidate.domain),
        ),
    ];
    let mut dns_mutation = match crate::mutation_leases::claim(
        &state,
        app_id,
        "app_create_dns",
        app_id,
        false,
        dns_fences.clone(),
    )
    .await
    {
        Ok(mutation) => mutation,
        Err(error) => {
            // No provider future has been polled. Remove the pristine create
            // transaction under the app lane so a hostname-fence conflict or
            // closed admission queue cannot strand an undeployable name.
            let mut compensation = state
                .db
                .begin()
                .await
                .map_err(|_| internal_server_error())?;
            crate::deploy::lock_app_deployment_lane(&mut compensation, app_id)
                .await
                .map_err(|_| internal_server_error())?;
            let deleted = sqlx::query(
                "DELETE FROM apps AS app
                  WHERE app.id = $1
                    AND app.org_id = $2
                    AND app.status = 'creating'::app_status_enum
                    AND NOT EXISTS (
                        SELECT 1 FROM deployments WHERE app_id = app.id
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM dns_records WHERE app_id = app.id
                    )",
            )
            .bind(app_id)
            .bind(auth.org_id)
            .execute(&mut *compensation)
            .await
            .map_err(|_| internal_server_error())?;
            if deleted.rows_affected() != 1 {
                return Err(internal_server_error());
            }
            crate::deployment_jobs::forget_proxy_listener(&mut compensation, app_id)
                .await
                .map_err(|_| internal_server_error())?;
            compensation
                .commit()
                .await
                .map_err(|_| internal_server_error())?;
            return Err(match error {
                crate::mutation_leases::MutationLeaseError::Busy => {
                    app_mutation_busy_error(&state.db, app_id, "app_create_dns", &dns_fences).await
                }
                _ => internal_server_error(),
            });
        }
    };

    // Reacquire and hold the app generation lane across legacy DNS setup.
    // Deletion and deployment acceptance use the same lane, so neither can
    // remove or supersede this app between the provider side effect and its
    // compensating database decision.
    let mut dns_lane = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    crate::deploy::lock_app_deployment_lane(&mut dns_lane, app_id)
        .await
        .map_err(|_| internal_server_error())?;
    let setup_allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM apps
              WHERE id = $1
                AND org_id = $2
                AND status <> 'deleting'::app_status_enum
         )",
    )
    .bind(app_id)
    .bind(auth.org_id)
    .fetch_one(&mut *dns_lane)
    .await
    .map_err(|_| internal_server_error())?;
    if !setup_allowed {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "app creation was superseded"})),
        ));
    }

    if state.dns.is_some() {
        dns_mutation
            .arm_resource_scope_until_reconciled("dns_hostname")
            .await
            .map_err(|_| internal_server_error())?;
    }

    let dns_setup = dns_mutation
        .guard_provider(crate::dns::ensure_dns_pair(
            &state.db,
            &state.http_client,
            state.dns.as_ref(),
            app_id,
            &app_candidate.domain,
            app_candidate
                .tee_domain
                .as_deref()
                .unwrap_or(&app_candidate.domain),
        ))
        .await
        .map_err(|_| internal_server_error())?;
    if let Err(e) = dns_setup {
        // A provider POST can be accepted while its response is lost. An
        // immediate lookup may still be empty while that request is queued,
        // so cleanup success is not proof that no late record can appear.
        // Keep the failed app as durable reconciliation authority and retain
        // the hostname generations through quarantine; DELETE retries perform
        // provider discovery by hostname before the app can disappear.
        let _cleanup_result = dns_mutation
            .guard_provider(crate::dns::delete_managed_dns_pair_by_hostname(
                &state.db,
                &state.http_client,
                state.dns.as_ref(),
                app_id,
                &app_candidate.domain,
                app_candidate
                    .tee_domain
                    .as_deref()
                    .unwrap_or(&app_candidate.domain),
            ))
            .await
            .map_err(|_| internal_server_error())?;
        dns_mutation
            .assert_current_in_tx(&mut dns_lane)
            .await
            .map_err(|_| internal_server_error())?;
        dns_mutation
            .retain_resource_scope_until_reconciled_in_tx(&mut dns_lane, "dns_hostname")
            .await
            .map_err(|_| internal_server_error())?;
        sqlx::query(
            "UPDATE apps
                SET status = 'failed'::app_status_enum,
                    updated_at = clock_timestamp()
              WHERE id = $1 AND org_id = $2",
        )
        .bind(app_id)
        .bind(auth.org_id)
        .execute(&mut *dns_lane)
        .await
        .map_err(|_| internal_server_error())?;
        dns_lane
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        return Err(dns_error_response(e));
    }
    dns_mutation
        .finish_in_tx(&mut dns_lane)
        .await
        .map_err(|_| internal_server_error())?;
    dns_lane
        .commit()
        .await
        .map_err(|_| internal_server_error())?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?;

    Ok((StatusCode::CREATED, Json(app.into())))
}

/// GET /apps -- list apps in the current org.
pub async fn list_apps(
    auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Vec<AppResponse>>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_read(&auth)?;

    let apps: Vec<App> = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 ORDER BY name")
        .bind(auth.org_id)
        .fetch_all(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?;

    Ok(Json(
        apps.into_iter()
            .map(|app| AppResponse {
                egress_allowlist: None,
                ..app.into()
            })
            .collect(),
    ))
}

/// GET /apps/{name} -- app details.
pub async fn get_app(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
) -> Result<Json<AppResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_read(&auth)?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    Ok(Json(app.into()))
}

/// DELETE /apps/{name} -- ordered teardown.
pub async fn delete_app(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    body: axum::body::Bytes,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    let abandon_teardown = parse_abandon_teardown(&body)?;
    delete_app_before(auth, State(state), Path(app_name), None, abandon_teardown).await
}

/// Parses the optional `{"abandon_teardown": true}` request body shared by the
/// public and PaaS-internal delete surfaces: an explicit operator override to
/// finish a destroy whose confidential workload teardown cannot complete.
fn parse_abandon_teardown(body: &[u8]) -> Result<bool, (StatusCode, Json<serde_json::Value>)> {
    if body.is_empty() {
        return Ok(false);
    }
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_request_body"})),
        )
    })?;
    match value.get("abandon_teardown") {
        None => Ok(false),
        Some(serde_json::Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_abandon_teardown"})),
        )),
    }
}

pub(crate) async fn delete_app_before(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    created_before: Option<chrono::DateTime<chrono::Utc>>,
    abandon_teardown: bool,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_admin(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;
    ensure_management_write_allowed(&state, &auth).await?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    // Keep receipt recovery bound to the old incarnation. All subsequent
    // mutations use this selected UUID, including after the lane is reacquired.
    if created_before.is_some_and(|boundary| app.created_at >= boundary) {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "idempotency_resource_conflict"})),
        ));
    }

    let mut delete_resources = vec![
        crate::mutation_leases::ResourceFence::dns(&app.domain),
        crate::mutation_leases::ResourceFence::edge(&app.domain),
        crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
        crate::mutation_leases::ResourceFence::kbs_policy(),
        crate::mutation_leases::ResourceFence::edge_config(),
    ];
    let tracked_dns_hostnames: Vec<String> =
        sqlx::query_scalar("SELECT hostname FROM dns_records WHERE app_id = $1 ORDER BY hostname")
            .bind(app.id)
            .fetch_all(&state.db)
            .await
            .map_err(|_| internal_server_error())?;
    for hostname in &tracked_dns_hostnames {
        delete_resources.push(crate::mutation_leases::ResourceFence::dns(hostname));
        delete_resources.push(crate::mutation_leases::ResourceFence::edge(hostname));
    }
    if let Some(tee_domain) = app.tee_domain.as_deref() {
        delete_resources.push(crate::mutation_leases::ResourceFence::dns(tee_domain));
        delete_resources.push(crate::mutation_leases::ResourceFence::edge(tee_domain));
    }
    if let Some(custom_domain) = app.custom_domain.as_deref() {
        delete_resources.push(crate::mutation_leases::ResourceFence::dns(custom_domain));
        delete_resources.push(crate::mutation_leases::ResourceFence::edge(custom_domain));
    }
    let mut dns_fences: Vec<_> = delete_resources
        .iter()
        .filter(|fence| fence.scope == "dns_hostname")
        .cloned()
        .collect();
    dns_fences.sort();
    dns_fences.dedup();
    let mut delete_mutation = match crate::mutation_leases::claim(
        &state,
        app.id,
        "app_delete",
        app.id,
        true,
        delete_resources.clone(),
    )
    .await
    {
        Ok(mutation) => mutation,
        Err(crate::mutation_leases::MutationLeaseError::Busy) => {
            return Err(app_mutation_busy_error(
                &state.db,
                app.id,
                "app_delete",
                &delete_resources,
            )
            .await);
        }
        Err(_) => return Err(internal_server_error()),
    };
    let edge_config_generation = delete_mutation
        .resource_generation(&crate::mutation_leases::ResourceFence::edge_config())
        .ok_or_else(internal_server_error)?;
    let kubernetes_mutation_generation = delete_mutation
        .resource_generation(&crate::mutation_leases::ResourceFence::new(
            "kubernetes_namespace",
            &app.namespace,
        ))
        .ok_or_else(internal_server_error)?;

    // Name the owned ordinal-0 pod before admission when an intermediate
    // publication exists (#235). The read is not a provider mutation, and the
    // pin is not written here: a deleting retry already contributes the stored
    // pin to the selector. Replacing it before admission would change that
    // selector with no generation bump, and the budget check would treat the
    // replacement as already required. The decision is committed with the
    // deleting phase below. A failure here releases the lease without flipping
    // status or the pin. abandon_teardown must stay reachable when the cluster
    // cannot be read, and a retry whose teardown already completed must not
    // depend on it.
    let pin_applies = if app.status == AppStatus::Deleting {
        let (required, completed): (bool, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
            "SELECT workload_teardown_required, workload_teardown_completed_at
               FROM apps WHERE id = $1",
        )
        .bind(app.id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| internal_server_error())?;
        required && completed.is_none()
    } else if requires_workload_teardown(app.status) {
        true
    } else {
        sqlx::query_scalar(&format!("SELECT {TEARDOWN_SEED_EVIDENCE_EXISTS}"))
            .bind(app.id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| internal_server_error())?
    };
    let pin_decision = if !abandon_teardown && pin_applies {
        match crate::kbs::observe_teardown_live_deployment_pin(
            &state.db,
            &state.kube_client,
            app.id,
            &app.namespace,
            &app.name,
        )
        .await
        {
            Ok(decision) => Some(decision),
            Err(error) => {
                delete_mutation
                    .finish()
                    .await
                    .map_err(|_| internal_server_error())?;
                return Err(teardown_live_pod_failure(app.id, error));
            }
        }
    } else {
        None
    };

    // Persist the durable deleting phase and whether confidential teardown is
    // required before any external call. Retries must reuse that decision
    // instead of inferring it from status='deleting', which every in-flight
    // delete shares. The completion marker is monotonic: it records that the
    // wrap is erased, a fact that outlives status transitions (including the
    // teardown-failure restore below) and must never be re-cleared. The same
    // transaction terminalizes every queued or leased deployment generation
    // before releasing the app lane.
    let mut phase_tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    crate::entitlements::lock_org_entitlement_lane(&mut phase_tx, auth.org_id)
        .await
        .map_err(|_| internal_server_error())?;
    crate::signing_service::lock_org_signing_authority_lane(&mut phase_tx, auth.org_id)
        .await
        .map_err(|_| internal_server_error())?;
    let current_role = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut phase_tx,
        auth.org_id,
        auth.user_id,
    )
    .await?;
    crate::auth::scopes::require_admin_role(current_role)?;
    crate::deploy::lock_app_deployment_lane(&mut phase_tx, app.id)
        .await
        .map_err(|_| internal_server_error())?;
    let phase_app: Option<App> =
        sqlx::query_as("SELECT * FROM apps WHERE id = $1 AND org_id = $2 FOR UPDATE")
            .bind(app.id)
            .bind(auth.org_id)
            .fetch_optional(&mut *phase_tx)
            .await
            .map_err(|_| internal_server_error())?;
    let Some(phase_app) = phase_app else {
        phase_tx
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        return Ok(StatusCode::NO_CONTENT);
    };
    let current_dns_hostnames: Vec<String> =
        sqlx::query_scalar("SELECT hostname FROM dns_records WHERE app_id = $1 ORDER BY hostname")
            .bind(phase_app.id)
            .fetch_all(&mut *phase_tx)
            .await
            .map_err(|_| internal_server_error())?;
    if phase_app.domain != app.domain
        || phase_app.tee_domain != app.tee_domain
        || phase_app.custom_domain != app.custom_domain
        || phase_app.namespace != app.namespace
        || phase_app.name != app.name
        || current_dns_hostnames != tracked_dns_hostnames
    {
        delete_mutation
            .finish_in_tx(&mut phase_tx)
            .await
            .map_err(|_| internal_server_error())?;
        phase_tx
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": APP_DELETE_AUTHORITY_CHANGED_MESSAGE })),
        ));
    }
    // Recover a generation whose StatefulSet write landed but whose
    // publication stamp was lost to a crash, before the teardown unit is
    // projected. `apply_committed_at` is not proof — the live object is.
    // abandon_teardown is the operator escape when the cluster cannot be read.
    //
    // On an app that is already deleting the stamp IS the selector change
    // (the deleting arm keys on `workload_spec_published_at`), so it must
    // commit atomically with the signed-policy generation bump below: only
    // plan it here. An autocommit would leave the recovered artifact pinned
    // at an already-applied generation on any exit before that commit
    // (supersede Busy, budget refusal, DB error, crash), and the deleting
    // reconciler cannot heal an already-stamped row — its bump runs only when
    // its own UPDATE stamps. A first delete autocommits safely: the selector
    // does not change until this function's `phase_tx` commits the status
    // flip and the enqueue together.
    let recovery = if phase_app.status == AppStatus::Deleting {
        crate::deploy::plan_unpublished_workload_spec(
            &state.db,
            &state.kube_client,
            phase_app.id,
            &phase_app.namespace,
            &phase_app.name,
            crate::deploy::PublicationRecoveryMode::BeforeTeardownSelection,
        )
        .await
    } else {
        crate::deploy::recover_unpublished_workload_spec(
            &state.db,
            &state.kube_client,
            phase_app.id,
            &phase_app.namespace,
            &phase_app.name,
            crate::deploy::PublicationRecoveryMode::BeforeTeardownSelection,
        )
        .await
        .map(|()| None)
    };
    // `unclassified_publication` marks the abandon path's "the live spec
    // could not be classified" outcome: teardown authority is then selected
    // without proof either way, so the pre-delete requirement must fail
    // closed — a deployments row that entered the StatefulSet step may have
    // left a seed even when no publication stamp survived.
    let mut unclassified_publication = false;
    let pending_publication = match recovery {
        Ok(pending) => pending,
        Err(error) => {
            tracing::warn!(
                app_id = %phase_app.id,
                error = %error,
                abandon_teardown,
                "could not recover workload publication before teardown selection"
            );
            if !abandon_teardown {
                phase_tx
                    .rollback()
                    .await
                    .map_err(|_| internal_server_error())?;
                delete_mutation
                    .finish()
                    .await
                    .map_err(|_| internal_server_error())?;
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        // The sibling code is the machine-readable half of
                        // this refusal: the PaaS sanitizer forwards
                        // code-shaped tokens and collapses the free-text
                        // sentence, so the CLI (and pieces ii/iii of the
                        // silent-destroy fix) can key on the code. Valued
                        // from the refusal's own DeployError variant, never
                        // retyped.
                        "error": "live workload publication could not be verified; retry deletion. abandon_teardown skips this check and selects teardown authority without a classified live spec",
                        "code": crate::deploy::DeployError::PublicationUnclassified.public_code(),
                    })),
                ));
            }
            tracing::warn!(
                app_id = %phase_app.id,
                "abandon_teardown is selecting teardown authority without a classified live spec"
            );
            unclassified_publication = true;
            None
        }
    };
    // Evaluate seed evidence only after publication recovery: a recovered
    // stamp (pending_publication) is itself proof a pod could have booted,
    // and the predicate must see any stamp recovery just committed. An
    // unclassified live spec under abandon fails closed the same way.
    let pre_delete_teardown_required = unclassified_publication
        || teardown_required_pre_delete(&mut phase_tx, &phase_app)
            .await
            .map_err(|_| internal_server_error())?
        || pending_publication.is_some();
    // Admission control for the teardown policy pin (Codex security finding
    // 4a27950: teardown candidates can exhaust the global KBS policy budget).
    // A teardown-pending workload keeps required, retention-exempt signed
    // policy authority for as long as it can still be serving, and the byte
    // budget fail-closes the whole reconciliation when the required set
    // overflows — stacked deletions would then wedge every app's policy
    // convergence. Refuse the delete here, under the global kbs_policy fence, after the
    // live pod has been observed and before the app is marked deleting, when
    // this app's teardown unit no longer fits. The observed pin is projected
    // against the stored one and is not written until the generation bump
    // below; a refusal leaves the previous pin selected.
    // Nothing is dropped from the policy to make a delete fit. `abandon_teardown`
    // proceeds anyway: its deletion completes in this flow (the pin stays
    // transient), and the operator override must remain reachable to unwind a
    // wedged budget.
    if !abandon_teardown {
        // Mirrors the CASE below: a retry of an already-deleting app keeps
        // its pin; anything else pins exactly when teardown is required.
        // A teardown that already completed contributes no policy authority
        // (the selector requires `workload_teardown_completed_at IS NULL`),
        // so its deletion retry must bypass admission — otherwise a tight
        // budget could 409 the only operation that removes the app.
        let pin_will_apply = if phase_app.status == AppStatus::Deleting {
            let (teardown_required, teardown_completed): (
                bool,
                Option<chrono::DateTime<chrono::Utc>>,
            ) = sqlx::query_as(
                "SELECT workload_teardown_required, workload_teardown_completed_at
                   FROM apps WHERE id = $1",
            )
            .bind(phase_app.id)
            .fetch_one(&mut *phase_tx)
            .await
            .map_err(|_| internal_server_error())?;
            teardown_required && teardown_completed.is_none()
        } else {
            pre_delete_teardown_required
        };
        if pin_will_apply {
            // Project the budget against the pending recovered stamp and the
            // observed pin without committing either. `current` stays the
            // committed truth, so a stamp or pin growth that crosses the
            // budget is refused before either write exists.
            let proposal = match pin_decision {
                Some(decision) => {
                    crate::kbs::TeardownPinProposal::Replace(decision.deployment_id())
                }
                None => crate::kbs::TeardownPinProposal::Stored,
            };
            let fits = crate::kbs::teardown_unit_fits_signed_policy_budget_proposing(
                &state.db,
                state.kbs_policy.as_ref(),
                phase_app.id,
                pending_publication,
                proposal,
            )
            .await
            .map_err(|_| internal_server_error())?;
            if !fits {
                delete_mutation
                    .finish_in_tx(&mut phase_tx)
                    .await
                    .map_err(|_| internal_server_error())?;
                phase_tx
                    .commit()
                    .await
                    .map_err(|_| internal_server_error())?;
                return Err(app_delete_failure(
                    phase_app.id,
                    AppDeleteFailure::KbsPolicyBudget,
                    (),
                ));
            }
        }
    }
    sqlx::query(
        "UPDATE apps
            SET status = 'deleting'::app_status_enum,
                workload_teardown_required = CASE
                    WHEN status = 'deleting'::app_status_enum THEN workload_teardown_required
                    ELSE $2
                END,
                updated_at = clock_timestamp()
          WHERE id = $1",
    )
    .bind(phase_app.id)
    .bind(pre_delete_teardown_required)
    .execute(&mut *phase_tx)
    .await
    .map_err(|_| internal_server_error())?;
    let superseded_by_this_attempt: u64 =
        match crate::deploy::supersede_incomplete_deployments(&mut phase_tx, phase_app.id).await {
            Ok(superseded) => superseded,
            Err(crate::deploy::SupersedeDeploymentError::Busy) => {
                // A deployment mutation is still in progress, so this delete is
                // known-not-applied: only the in-transaction `status = 'deleting'`
                // transition ran, and it is discarded by the rollback below. The
                // delete mutation lease must be released too — leaving it abandoned
                // (Drop only stops the heartbeat; the lock rows persist until
                // quarantine expiry) would block a same-key retry from re-claiming
                // until then, turning the cancel disposition into a self-inflicted
                // busy loop on this app's own abandoned lease.
                phase_tx
                    .rollback()
                    .await
                    .map_err(|_| internal_server_error())?;
                delete_mutation
                    .finish()
                    .await
                    .map_err(|_| internal_server_error())?;
                return Err((
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({"error": "deployment mutation is still in progress"})),
                ));
            }
            Err(crate::deploy::SupersedeDeploymentError::Database(_)) => {
                return Err(internal_server_error());
            }
        };
    // The deleting selector and its desired generation must commit atomically.
    // A crash between these writes would otherwise strand teardown authority
    // behind an already-applied generation (same-generation body changes are
    // rejected by the policy reconciler).
    let publication_needed = if phase_app.status == AppStatus::Deleting {
        let (required, completed): (bool, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
            "SELECT workload_teardown_required, workload_teardown_completed_at
                   FROM apps WHERE id = $1",
        )
        .bind(phase_app.id)
        .fetch_one(&mut *phase_tx)
        .await
        .map_err(|_| internal_server_error())?;
        required && completed.is_none()
    } else {
        pre_delete_teardown_required
    };
    // Land the deferred recovered stamp and the generation bump in this one
    // transaction. The stamp is the selector change for an already-deleting
    // app; a rollback (supersede Busy, DB error, crash) leaves the row
    // unstamped so `recover_deleting_workload_publications` can still stamp
    // and bump together later.
    if let Some(deployment_id) = pending_publication {
        crate::deploy::record_workload_spec_published_in_tx(&mut phase_tx, deployment_id)
            .await
            .map_err(|_| internal_server_error())?;
    }
    let publish_enqueued = if publication_needed {
        // Same transaction as the generation bump. A refusal or rollback above
        // never reaches this write, so the previous pin stays selected.
        if let Some(decision) = pin_decision {
            crate::kbs::commit_teardown_live_pin(
                &mut phase_tx,
                phase_app.id,
                decision.deployment_id(),
            )
            .await
            .map_err(|_| internal_server_error())?;
        }
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut phase_tx)
            .await
            .map_err(|_| internal_server_error())?
            .is_some()
    } else {
        false
    };
    phase_tx
        .commit()
        .await
        .map_err(|_| internal_server_error())?;

    // Hold the generation lane across all external teardown steps. Workers and
    // new deployment acceptance either finish before this point or observe the
    // committed deleting phase and fail closed.
    let mut delete_lane = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    crate::deploy::lock_app_deployment_lane(&mut delete_lane, phase_app.id)
        .await
        .map_err(|_| internal_server_error())?;
    let deleting_app: Option<App> =
        sqlx::query_as("SELECT * FROM apps WHERE id = $1 AND org_id = $2")
            .bind(phase_app.id)
            .bind(auth.org_id)
            .fetch_optional(&mut *delete_lane)
            .await
            .map_err(|_| internal_server_error())?;
    let Some(deleting_app) = deleting_app else {
        delete_lane
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        return Ok(StatusCode::NO_CONTENT);
    };
    if deleting_app.status != AppStatus::Deleting {
        // Defensive: the phase transaction committed 'deleting' under this
        // lane moments ago, so this is not expected to fire. Release in the
        // held lane transaction all the same — dropping the lease here would
        // abandon the shared fences through reclaim quarantine.
        delete_mutation
            .finish_in_tx(&mut delete_lane)
            .await
            .map_err(|_| internal_server_error())?;
        delete_lane
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "app deletion phase is invalid"})),
        ));
    }

    let (teardown_required, teardown_completed_at): (bool, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT workload_teardown_required, workload_teardown_completed_at
           FROM apps
          WHERE id = $1",
        )
        .bind(deleting_app.id)
        .fetch_one(&mut *delete_lane)
        .await
        .map_err(|_| internal_server_error())?;

    // Publish the admitted teardown unit before any workload is asked to
    // erase its owner seed (Codex review on 3b168c73): with retention 1 or
    // prior byte trimming an artifact the deleting selector pins may still
    // be absent from Trustee. The phase transaction atomically enqueued the
    // selector change; converge it here under the global kbs_policy fence.
    // A reconcile
    // failure flows into the same handling as a teardown failure below
    // (restore-or-keep disposition, lease released in the lane) — except a
    // budget failure whose full teardown unit is already live, which proceeds
    // to teardown instead of demanding an over-budget republication.
    let teardown = if teardown_required && teardown_completed_at.is_none() {
        if publish_enqueued {
            match delete_mutation
                .guard_provider(crate::kbs::reconcile_pending_signed_policy_artifacts(
                    &state.db,
                    state.kbs_policy.as_ref(),
                    &state.kube_client,
                ))
                .await
                .map_err(|_| internal_server_error())?
            {
                Ok(()) => None,
                Err(error) => {
                    // A delete admitted as non-growing (its teardown unit
                    // does not grow the required set) must still reach
                    // teardown when the required set is already over budget
                    // (e.g. the byte limit was lowered below the published
                    // set): republication of the still-over-budget unit
                    // fail-closes, but the exact authority may already be
                    // live — teardown authorization is evaluated against the
                    // live policy, and the required set shrinks once
                    // teardown completes. Any other reconcile failure keeps
                    // failing the delete as before.
                    let already_published = matches!(
                        error,
                        crate::kbs::KbsPolicyError::SignedPolicyBudgetExceeded { .. }
                    ) && if let Some(config) = state.kbs_policy.as_ref() {
                        crate::kbs::teardown_unit_already_published(
                            &state.db,
                            config,
                            state.kube_client.clone(),
                            deleting_app.id,
                        )
                        .await
                        .unwrap_or(false)
                    } else {
                        false
                    };
                    if already_published {
                        tracing::warn!(
                            app_id = %deleting_app.id,
                            code = "kbs_teardown_unit_already_published",
                            "skipping over-budget republication for a non-growing delete; \
                             the live policy already carries this app's teardown unit"
                        );
                        None
                    } else {
                        Some(app_delete_failure(
                            deleting_app.id,
                            AppDeleteFailure::KbsPolicy,
                            error,
                        ))
                    }
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    let mut teardown_ownership_state: Option<String> = None;
    let teardown = if teardown.is_none()
        && teardown_required
        && teardown_completed_at.is_none()
        && !abandon_teardown
    {
        match crate::kbs::named_live_pod_is_authorized(
            &state.db,
            &state.kube_client,
            deleting_app.id,
            &deleting_app.namespace,
            &deleting_app.name,
        )
        .await
        {
            Ok(()) => teardown,
            Err(error) => Some(teardown_live_pod_failure(deleting_app.id, error)),
        }
    } else {
        teardown
    };
    let teardown = match teardown {
        Some(failure) => Err(failure),
        None => {
            let refusal = delete_mutation
                .guard_provider(request_workload_teardown(
                    &state,
                    &auth,
                    &deleting_app,
                    WorkloadTeardownDecision {
                        required: teardown_required,
                        completed: teardown_completed_at.is_some(),
                    },
                ))
                .await
                .map_err(|_| internal_server_error())?;
            // C1b: the guest's observed state rides beside the failure tuple
            // to the exit; it never enters the failure's own body.
            teardown_ownership_state = refusal
                .as_ref()
                .err()
                .and_then(|refusal| refusal.ownership_state.clone());
            refusal.map_err(TeardownRefusal::into_failure)
        }
    };
    if let Err(failure) = teardown {
        if !abandon_teardown {
            // A failed teardown exits before any fenced resource is touched:
            // the delete is atomic — restore the pre-delete status instead of
            // stranding the app in 'deleting' — but only when this attempt
            // really left the app unchanged. If the flip transaction
            // superseded a nonterminal deployment, that deployment is now
            // failed and a status flip alone would present an app whose
            // serving state cannot be reconstructed (its live operation is
            // terminal): keep 'deleting' (wired and retryable under the
            // teardown-pending rules) instead. A failure AFTER teardown keeps
            // 'deleting': its wrap is erased, and the retry (skipping teardown
            // via the monotonic completion marker) must finish the cleanup.
            // (unless it was already 'deleting' from an earlier attempt, whose
            // pre-attempt status is unknown) The disposition rides the error
            // body's `reason` so clients can tell an intact, restored app from
            // one that must finish (or abandon) its deletion.
            let restored =
                phase_app.status != AppStatus::Deleting && superseded_by_this_attempt == 0;
            if restored {
                sqlx::query(
                    "UPDATE apps
                        SET status = $2::app_status_enum,
                            updated_at = clock_timestamp()
                      WHERE id = $1
                        AND status = 'deleting'::app_status_enum",
                )
                .bind(phase_app.id)
                .bind(phase_app.status)
                .execute(&mut *delete_lane)
                .await
                .map_err(|_| internal_server_error())?;
                // The pre-teardown publication was content-bound to the
                // deleting selector. Restoring the app changes that selector;
                // enqueue a fresh generation in the same transaction so the
                // periodic reconciler can revoke deletion-only authority.
                crate::kbs::enqueue_signed_policy_revocation_if_active(&mut delete_lane)
                    .await
                    .map_err(|_| internal_server_error())?;
            }
            // Merely dropping the lease would hold the cluster-wide
            // edge_config and kbs_policy fences through reclaim quarantine
            // (~9 min), blocking every tenant's deploys until then. Nothing in
            // this attempt wrote provider state yet, so release durably in the
            // already-held lane transaction (finish() would re-take the
            // advisory lane lock and deadlock) and surface the failure for a
            // same-key retry.
            delete_mutation
                .finish_in_tx(&mut delete_lane)
                .await
                .map_err(|_| internal_server_error())?;
            let failure = teardown_failure_exit(
                TeardownRefusal {
                    failure,
                    ownership_state: teardown_ownership_state,
                },
                restored,
            );
            delete_lane
                .commit()
                .await
                .map_err(|_| internal_server_error())?;
            return Err(failure);
        }
        // Operator override: the workload is confirmed unreachable (or its
        // teardown cannot complete for good), so proceed with the deletion and
        // record the waiver on the owner binding — a future create under this
        // name will be refused until the possibly-surviving seed is erased.
        tracing::warn!(
            app_id = %deleting_app.id,
            code = "app_delete_teardown_abandoned",
            "proceeding with deletion after failed workload teardown (operator override)"
        );
        // The override must be able to unwind a wedged budget (Codex review on
        // 3b168c73): with the completion marker still NULL the deleting-app
        // selector keeps pinning this app's retention-exempt artifacts, and
        // the mandatory reconciliation below would fail with the same
        // SignedPolicyBudgetExceeded the override exists to escape. The
        // workload is confirmed unreachable, so its pin protects nothing.
        // Record the waiver explicitly first — the later owner-binding
        // soft-delete only waives while the marker is NULL, so stamping the
        // marker now would silently drop the same-name-recreate guard — then
        // stamp the marker. Both run in a short transaction committed
        // independently of the delete lane (like the teardown marker itself):
        // an open-lane write would hold the waiver row lock against the later
        // soft delete from the pool, and would stay invisible to the
        // reconciliation below until the lane commits.
        let mut abandon_tx = state
            .db
            .begin()
            .await
            .map_err(|_| internal_server_error())?;
        sqlx::query(
            "INSERT INTO kbs_owner_seed_waivers (binding_key, app_id, org_name, app_name)
             SELECT $2, app.id, org.name, app.name
               FROM apps AS app
               JOIN organizations AS org ON org.id = app.org_id
              WHERE app.id = $1
             ON CONFLICT (binding_key) DO UPDATE
                SET app_id = EXCLUDED.app_id,
                    org_name = EXCLUDED.org_name,
                    app_name = EXCLUDED.app_name,
                    waived_at = now()",
        )
        .bind(deleting_app.id)
        .bind(crate::kbs::owner_binding_key_for(
            &deleting_app.namespace,
            &deleting_app.name,
        ))
        .execute(&mut *abandon_tx)
        .await
        .map_err(|_| internal_server_error())?;
        sqlx::query(
            "UPDATE apps
                SET workload_teardown_completed_at =
                        COALESCE(workload_teardown_completed_at, clock_timestamp()),
                    updated_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(deleting_app.id)
        .execute(&mut *abandon_tx)
        .await
        .map_err(|_| internal_server_error())?;
        // The override's completed marker removes this app from the selector.
        // Do not leave that body change at the already-applied generation.
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut abandon_tx)
            .await
            .map_err(|_| internal_server_error())?;
        abandon_tx
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
    }

    // The running workload needs its current KBS authorization to erase the
    // owner seed. Revoke that authorization only after teardown has completed.
    let mut revocation_tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    let signed_policy_revocation =
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut revocation_tx)
            .await
            .map_err(|_| internal_server_error())?
            .is_some();
    revocation_tx
        .commit()
        .await
        .map_err(|_| internal_server_error())?;
    if signed_policy_revocation
        && let Err(error) = delete_mutation
            .guard_provider(crate::kbs::reconcile_pending_signed_policy_artifacts(
                &state.db,
                state.kbs_policy.as_ref(),
                &state.kube_client,
            ))
            .await
            .map_err(|_| internal_server_error())?
    {
        release_kbs_fence_after_failed_publish(&state, &mut delete_mutation, &error).await;
        return Err(app_delete_failure(
            deleting_app.id,
            AppDeleteFailure::KbsPolicy,
            error,
        ));
    }

    let org_slug: String = sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = $1")
        .bind(auth.org_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?;
    let (app_backend, tee_backend) = match (
        crate::edge::backend_name_for(&org_slug, &deleting_app.name, crate::edge::BackendTag::App),
        crate::edge::backend_name_for(&org_slug, &deleting_app.name, crate::edge::BackendTag::Tee),
    ) {
        (Ok(app_backend), Ok(tee_backend)) => (app_backend, tee_backend),
        (Err(error), _) | (_, Err(error)) => {
            // Pure in-process name computation: no provider state was touched
            // beyond the reconcile-idempotent KBS revocation enqueue, and
            // teardown already completed (the marker lets the retry skip it).
            // Release the shared fences in the held lane transaction instead
            // of abandoning them through reclaim quarantine.
            delete_mutation
                .finish_in_tx(&mut delete_lane)
                .await
                .map_err(|_| internal_server_error())?;
            delete_lane
                .commit()
                .await
                .map_err(|_| internal_server_error())?;
            return Err(app_delete_failure(
                deleting_app.id,
                AppDeleteFailure::EdgeBackend,
                error,
            ));
        }
    };
    let mut routes_to_remove: Vec<(String, String)> =
        vec![(app_backend.clone(), deleting_app.domain.clone())];
    if let Some(t) = deleting_app.tee_domain.as_deref() {
        routes_to_remove.push((tee_backend.clone(), t.to_string()));
    }
    if let Some(c) = deleting_app.custom_domain.as_deref() {
        routes_to_remove.push((app_backend.clone(), c.to_string()));
    }
    // Include every provider-tracked hostname, not only current app columns.
    // A failed custom-domain replacement can leave the old hostname tracked
    // even though `apps.custom_domain` already points elsewhere.
    for hostname in &tracked_dns_hostnames {
        let backend = if deleting_app.tee_domain.as_deref() == Some(hostname.as_str()) {
            tee_backend.clone()
        } else {
            app_backend.clone()
        };
        routes_to_remove.push((backend, hostname.clone()));
    }
    routes_to_remove.sort();
    routes_to_remove.dedup();
    delete_mutation
        .guard_provider(crate::edge::remove_haproxy_routes(
            &state.kube_client,
            &state.db,
            &crate::edge::EdgeRouteConfig::from_env(),
            Some(edge_config_generation),
            &routes_to_remove,
        ))
        .await
        .map_err(|_| internal_server_error())?
        .map_err(|error| app_delete_failure(deleting_app.id, AppDeleteFailure::EdgeRoute, error))?;
    // The shared edge config is durably reconciled: release it before the
    // bounded DNS/namespace waits so unrelated tenants can mutate routes.
    // Per-hostname edge fences stay claimed until the app row is deleted.
    let mut fence_tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    delete_mutation
        .release_resource_in_tx(
            &mut fence_tx,
            &crate::mutation_leases::ResourceFence::edge_config(),
        )
        .await
        .map_err(|_| internal_server_error())?;
    fence_tx
        .commit()
        .await
        .map_err(|_| internal_server_error())?;

    let mut dns_arm_guard = if state.dns.is_some() {
        // cap#438: this pre-arm commits `reclaim_after='infinity'` before the
        // provider delete. The guard bounds it back to the ordinary reclaim
        // quarantine if this request is dropped mid-call; explicit success and
        // the deliberate retain branches disarm it below.
        Some(
            delete_mutation
                .arm_dns_scope_cancel_safe("dns_hostname")
                .await
                .map_err(|_| internal_server_error())?,
        )
    } else {
        None
    };
    let tracked_dns_cleanup = delete_mutation
        .guard_provider(crate::dns::delete_all_dns_records_for_app(
            &state.db,
            &state.http_client,
            state.dns.as_ref(),
            deleting_app.id,
        ))
        .await
        .map_err(|_| internal_server_error())?;
    if let Err(error) = tracked_dns_cleanup {
        delete_mutation
            .retain_resource_scope_until_reconciled_in_tx(&mut delete_lane, "dns_hostname")
            .await
            .map_err(|_| internal_server_error())?;
        delete_lane
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        if let Some(guard) = dns_arm_guard.take() {
            guard.disarm();
        }
        return Err(app_delete_dns_failure(deleting_app.id, error));
    }
    let expected_dns_cleanup = delete_mutation
        .guard_provider(crate::dns::delete_managed_dns_pair_by_hostname(
            &state.db,
            &state.http_client,
            state.dns.as_ref(),
            deleting_app.id,
            &deleting_app.domain,
            deleting_app
                .tee_domain
                .as_deref()
                .unwrap_or(&deleting_app.domain),
        ))
        .await
        .map_err(|_| internal_server_error())?;
    if let Err(error) = expected_dns_cleanup {
        delete_mutation
            .retain_resource_scope_until_reconciled_in_tx(&mut delete_lane, "dns_hostname")
            .await
            .map_err(|_| internal_server_error())?;
        delete_lane
            .commit()
            .await
            .map_err(|_| internal_server_error())?;
        if let Some(guard) = dns_arm_guard.take() {
            guard.disarm();
        }
        return Err(app_delete_dns_failure(deleting_app.id, error));
    }
    // Keep the app lane held, but commit reconciled DNS fences independently
    // so a later namespace/KBS failure cannot roll back their release.
    let mut fence_tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    for fence in &dns_fences {
        delete_mutation
            .release_resource_in_tx(&mut fence_tx, fence)
            .await
            .map_err(|_| internal_server_error())?;
    }
    fence_tx
        .commit()
        .await
        .map_err(|_| internal_server_error())?;
    // The DNS scope is durably released (or deliberately retained above);
    // the cancellation fallback must not fire on the normal path.
    if let Some(guard) = dns_arm_guard.take() {
        guard.disarm();
    }
    let kubernetes_mutation_generation =
        enclava_engine::apply::generation::MutationGeneration::new(kubernetes_mutation_generation)
            .map_err(|_| internal_server_error())?;
    let kubernetes_client = state.kube_client.clone();
    let kubernetes_namespaces: kube::Api<k8s_openapi::api::core::v1::Namespace> =
        kube::Api::all(kubernetes_client);
    delete_mutation
        .arm_resource_scope_until_reconciled("kubernetes_namespace")
        .await
        .map_err(|_| internal_server_error())?;
    delete_mutation
        .guard_provider(delete_tenant_namespace(
            kubernetes_namespaces,
            &deleting_app.namespace,
            kubernetes_mutation_generation,
        ))
        .await
        .map_err(|_| internal_server_error())?
        .map_err(|error| app_delete_failure(deleting_app.id, AppDeleteFailure::Namespace, error))?;
    // Absence is confirmed. Release in a short committed transaction while
    // the existing delete_lane still serializes the app's remaining teardown.
    let mut fence_tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    delete_mutation
        .release_resource_in_tx(
            &mut fence_tx,
            &crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &deleting_app.namespace,
            ),
        )
        .await
        .map_err(|_| internal_server_error())?;
    fence_tx
        .commit()
        .await
        .map_err(|_| internal_server_error())?;
    crate::kbs::soft_delete_owner_binding(
        &state.db,
        deleting_app.id,
        &deleting_app.namespace,
        &deleting_app.name,
    )
    .await
    .map_err(|error| {
        app_delete_failure(deleting_app.id, AppDeleteFailure::KbsOwnerBinding, error)
    })?;
    crate::kbs::soft_delete_tls_binding(&state.db, state.kbs_policy.as_ref(), deleting_app.id)
        .await
        .map_err(|error| {
            app_delete_failure(deleting_app.id, AppDeleteFailure::KbsTlsBinding, error)
        })?;
    if let Err(error) = delete_mutation
        .guard_provider(crate::kbs::reconcile_policy(
            &state.db,
            state.kbs_policy.as_ref(),
            &state.kube_client,
        ))
        .await
        .map_err(|_| internal_server_error())?
    {
        release_kbs_fence_after_failed_publish(&state, &mut delete_mutation, &error).await;
        return Err(app_delete_failure(
            deleting_app.id,
            AppDeleteFailure::KbsPolicy,
            error,
        ));
    }
    // The global KBS policy is durably reconciled; release the shared fence
    // before the final publication transaction so an unrelated app's policy
    // mutation never queues behind this app's remaining row cleanup.
    let mut fence_tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    delete_mutation
        .release_resource_in_tx(
            &mut fence_tx,
            &crate::mutation_leases::ResourceFence::kbs_policy(),
        )
        .await
        .map_err(|_| internal_server_error())?;
    fence_tx
        .commit()
        .await
        .map_err(|_| internal_server_error())?;
    sqlx::query(
        "INSERT INTO audit_log (org_id, app_id, user_id, action)
         VALUES ($1, $2, $3, 'app.delete')",
    )
    .bind(auth.org_id)
    .bind(deleting_app.id)
    .bind(auth.user_id)
    .execute(&mut *delete_lane)
    .await
    .map_err(|_| internal_server_error())?;
    delete_mutation
        .finish_in_tx(&mut delete_lane)
        .await
        .map_err(|_| internal_server_error())?;
    let deleted =
        sqlx::query("DELETE FROM apps WHERE id = $1 AND status = 'deleting'::app_status_enum")
            .bind(deleting_app.id)
            .execute(&mut *delete_lane)
            .await
            .map_err(|_| internal_server_error())?;
    if deleted.rows_affected() > 0 {
        crate::deployment_jobs::forget_proxy_listener(&mut delete_lane, deleting_app.id)
            .await
            .map_err(|_| internal_server_error())?;
    }
    // The signed-policy candidate selectors ran against the pre-delete
    // world. An abandoned destroy keeps the completion marker NULL, so the
    // pre-delete reconciliation deliberately retained the app's artifact
    // (teardown-pending authorization); with the app row now cascaded away,
    // nothing would re-run publication and the stale Trustee policy would
    // keep authorizing the deleted workload until some unrelated
    // reconciliation. Enqueue the revocation generation in this delete
    // transaction itself — a separate post-commit enqueue can be lost to a
    // transient transaction failure, and the periodic reconciler only
    // advances committed generations — and best-effort run one now (the app
    // is gone, so the next candidate selection drops it), but only when CAP
    // has already entered signed-policy mode: a delete must never *activate*
    // signed mode on a legacy Rego installation (generation 0, no signed
    // artifacts), where publication would replace the Rego policy still
    // authorizing other apps with an empty artifact set. Inside this
    // transaction the deleting app's artifacts have already cascaded, so
    // the guard reads the remaining world exactly as a post-commit enqueue
    // would. A failure of the immediate run only delays the revocation (the
    // enqueue is durable and the global reconciler converges); the deletion
    // itself is complete.
    let post_delete_reconcile =
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut delete_lane)
            .await
            .map_err(|_| internal_server_error())?;
    delete_lane
        .commit()
        .await
        .map_err(|_| internal_server_error())?;
    // The delete transaction is committed and the app row is gone: drop any
    // TEE probe failure signature so a recreated app of the same name starts
    // from a clean rate-limit state instead of inheriting (and suppressing)
    // this incarnation's last failure. Cleared only after commit so a rolled
    // back deletion keeps the surviving app's suppression intact.
    crate::routes::status::clear_tee_probe_failure_state(
        &state,
        deleting_app.id,
        &deleting_app.name,
        &deleting_app.namespace,
    );
    if post_delete_reconcile.is_some()
        && let Err(_error) = crate::kbs::reconcile_pending_signed_policy_artifacts(
            &state.db,
            state.kbs_policy.as_ref(),
            &state.kube_client,
        )
        .await
    {
        tracing::warn!(
            app_id = %deleting_app.id,
            code = "app_delete_post_delete_policy_reconcile_failed",
            "app deleted but its signed-policy revocation is durably pending"
        );
    }

    Ok(StatusCode::NO_CONTENT)
}

/// A failed delete drops its app mutation lease, which leaves every fence it
/// claimed owned through the reclaim quarantine. That is right for the app's
/// own lanes, but the global `kbs_policy` fence would then block every other
/// deployment on the platform for up to 540 s. Release that one fence when
/// the KBS failure provably left no write in flight; the app lanes keep
/// their quarantine. Best effort: a failed release only restores the old
/// (quarantined) behavior.
async fn release_kbs_fence_after_failed_publish(
    state: &AppState,
    delete_mutation: &mut crate::mutation_leases::AppMutationLease,
    error: &crate::kbs::KbsPolicyError,
) {
    if error.provider_write_may_be_in_flight() {
        return;
    }
    let released: Result<(), crate::mutation_leases::MutationLeaseError> = async {
        let mut fence_tx = state.db.begin().await?;
        delete_mutation
            .release_resource_in_tx(
                &mut fence_tx,
                &crate::mutation_leases::ResourceFence::kbs_policy(),
            )
            .await?;
        fence_tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(release_error) = released {
        tracing::warn!(
            error = %release_error,
            error_code = "kbs_policy_lease_finish_failed",
            "failed to release the KBS policy fence after a failed delete publication"
        );
    }
}

/// Release the KBS fence after a failed publish whose failure provably has
/// no Kubernetes write in flight (see
/// `KbsPolicyError::provider_write_may_be_in_flight`): nothing retries inside
/// this request anymore, so do not leave the KBS fence claimed for the lease
/// quarantine window. A failure that MAY have sent a mutating request must
/// instead drop the lease untouched and keep the reclaim quarantine, so the
/// possibly in-flight write cannot overlap the next publisher.
async fn release_finished_lease(lease: crate::mutation_leases::ResourceMutationLease) {
    if let Err(error) = lease.finish().await {
        tracing::warn!(
            error = %error,
            error_code = "kbs_policy_lease_finish_failed",
            "failed to release the KBS policy fence after a failed publish"
        );
    }
}

#[derive(Debug, Deserialize)]
pub struct RotateSignerRequest {
    pub subject: String,
    pub issuer: String,
    /// Required when rotating a signer (replacing an existing identity).
    /// Optional when initially setting a signer on an app that has none --
    /// in that case we treat the call as a first-time set, not a rotation,
    /// so users created before signer-on-create shipped can self-recover.
    #[serde(default)]
    pub email_confirmation_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SignerRotationTokenRequest {
    pub subject: String,
    pub issuer: String,
}

#[derive(Debug, Serialize)]
pub struct SignerRotationTokenResponse {
    pub token: String,
    pub expires_in_seconds: u64,
}

const SIGNER_ROTATION_TOKEN_TTL_SECONDS: u64 = 600;

/// POST /apps/{name}/signer/rotation-token -- issue a short-lived token that
/// authorizes exactly one signer rotation from the currently pinned identity
/// to the requested identity. Session auth only; API keys cannot mint these
/// human-confirmation tokens.
pub async fn issue_signer_rotation_token_route(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<SignerRotationTokenRequest>,
) -> Result<Json<SignerRotationTokenResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_owner(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;

    if auth.api_key.is_some() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "session authentication required for signer rotation token"
            })),
        ));
    }
    ensure_management_write_allowed(&state, &auth).await?;

    let subject = body.subject.trim().to_string();
    let issuer = body.issuer.trim().to_string();
    if subject.is_empty() || issuer.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "subject and issuer are required"})),
        ));
    }

    let app_lookup: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| internal_server_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    crate::entitlements::lock_org_entitlement_lane(&mut tx, auth.org_id)
        .await
        .map_err(|_| internal_server_error())?;
    crate::signing_service::lock_org_signing_authority_lane(&mut tx, auth.org_id)
        .await
        .map_err(|_| internal_server_error())?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app_lookup.id)
        .await
        .map_err(|_| internal_server_error())?;
    let current_role = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut tx,
        auth.org_id,
        auth.user_id,
    )
    .await?;
    crate::auth::scopes::require_owner_role(current_role)?;
    let app: App = sqlx::query_as(
        "SELECT * FROM apps
          WHERE id = $1
            AND org_id = $2
            AND name = $3
            AND status <> 'deleting'::app_status_enum
          FOR UPDATE",
    )
    .bind(app_lookup.id)
    .bind(auth.org_id)
    .bind(&app_name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| internal_server_error())?
    .ok_or((
        StatusCode::CONFLICT,
        Json(serde_json::json!({"error": "app signer authority is unavailable"})),
    ))?;

    // Preserve the exact stored bytes: rotate_signer_commit builds its
    // expected claims from the untrimmed database values and verifies the
    // token against them byte-for-byte, so trimming the previous identity
    // here would make every issued token for a whitespace-padded stored
    // identity fail verification and strand the signer (Codex review
    // finding on #187). The None/None classification below must likewise
    // mirror rotate_signer_commit's is_initial_set check, which is also
    // based on the raw stored values.
    let previous_subject = app.signer_identity_subject.clone();
    let previous_issuer = app.signer_identity_issuer.clone();
    let (previous_subject, previous_issuer) = match (previous_subject, previous_issuer) {
        (Some(subject), Some(issuer)) => (subject, issuer),
        (None, None) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "signer identity is not set; use initial signer set first"
                })),
            ));
        }
        _ => {
            return Err((
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "app signer identity is incomplete"})),
            ));
        }
    };

    let input = SignerRotationTokenInput {
        user_id: auth.user_id,
        org_id: auth.org_id,
        app_id: app.id,
        previous_subject,
        previous_issuer,
        new_subject: subject,
        new_issuer: issuer,
    };
    let token = issue_signer_rotation_token(
        state.hmac_key.as_ref(),
        &input,
        Duration::seconds(SIGNER_ROTATION_TOKEN_TTL_SECONDS as i64),
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(
                serde_json::json!({"error": format!("failed to issue signer rotation token: {e}")}),
            ),
        )
    })?;

    sqlx::query(
        "INSERT INTO audit_log (org_id, app_id, user_id, action, detail) VALUES ($1, $2, $3, 'app.signer.rotation_token.issue', $4)",
    )
    .bind(auth.org_id)
    .bind(app.id)
    .bind(auth.user_id)
    .bind(serde_json::json!({
        "previous_subject": input.previous_subject,
        "previous_issuer":  input.previous_issuer,
        "new_subject":      input.new_subject,
        "new_issuer":       input.new_issuer,
        "expires_in_seconds": SIGNER_ROTATION_TOKEN_TTL_SECONDS,
    }))
    .execute(&mut *tx)
    .await
    .map_err(|_| internal_server_error())?;
    tx.commit().await.map_err(|_| internal_server_error())?;

    Ok(Json(SignerRotationTokenResponse {
        token,
        expires_in_seconds: SIGNER_ROTATION_TOKEN_TTL_SECONDS,
    }))
}

fn signer_publication_pending_error() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "signer_rotation_publication_pending",
            "code": SIGNER_ROTATION_PUBLICATION_PENDING_CODE,
            "message": "the signer rotation committed but its KBS policy publication is still pending; retry with the same parameters to complete publication",
            "context": "rotate_signer",
            "committed": true,
            "retryable": true,
        })),
    )
}

fn signer_rotation_superseded_error() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": SIGNER_ROTATION_SUPERSEDED_CODE,
            "code": SIGNER_ROTATION_SUPERSEDED_CODE,
            "message": "the committed signer rotation was superseded by a later authority before its publication was confirmed; the app's live signer identity is authoritative",
            "context": "rotate_signer",
            "committed": true,
            "retryable": false,
        })),
    )
}

// Release authority lanes before external KBS work; reacquire to detect
// supersession. The generation comparison catches a rotate-back (A -> B ->
// C -> B): the same identity pair returns through a NEW authority event, and
// only the generation captured with the commit distinguishes the two
// occurrences. A DB failure keeps the committed rotation pending, never
// reported as supersession.
async fn confirm_committed_signer_identity(
    state: &AppState,
    app_id: Uuid,
    expected_subject: &str,
    expected_issuer: &str,
    expected_generation: i64,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| signer_publication_pending_error())?;
    let org_id: Uuid = sqlx::query_scalar("SELECT org_id FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| signer_publication_pending_error())?
        .ok_or_else(signer_rotation_superseded_error)?;
    crate::signing_service::lock_org_signing_authority_lane(&mut tx, org_id)
        .await
        .map_err(|_| signer_publication_pending_error())?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app_id)
        .await
        .map_err(|_| signer_publication_pending_error())?;
    let live: Option<(Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer, signer_rotation_generation
           FROM apps
          WHERE id = $1
            AND status <> 'deleting'::app_status_enum",
    )
    .bind(app_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| signer_publication_pending_error())?;
    tx.rollback()
        .await
        .map_err(|_| signer_publication_pending_error())?;
    match live {
        Some((subject, issuer, generation))
            if subject.as_deref() == Some(expected_subject)
                && issuer.as_deref() == Some(expected_issuer)
                && generation == expected_generation =>
        {
            Ok(())
        }
        _ => Err(signer_rotation_superseded_error()),
    }
}

/// Recheck committed authority around publication without holding its lanes
/// across external KBS I/O.
pub(crate) async fn reconcile_signer_publication(
    state: &AppState,
    app_id: Uuid,
    expected_subject: &str,
    expected_issuer: &str,
    expected_generation: i64,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    confirm_committed_signer_identity(
        state,
        app_id,
        expected_subject,
        expected_issuer,
        expected_generation,
    )
    .await?;
    if state.kbs_policy.is_none() {
        // The shared confirm helper fails closed exactly when signed-policy
        // mode is active without configuration, and performs no write on an
        // unsigned, unconfigured install. A recorded legacy publication
        // obligation (migration 0069) is the exception: it proves a
        // signer-bearing legacy policy was rendered at least once, so
        // confirming success here would report a rotation as published
        // while that previously rendered policy can keep authorizing the
        // rotated-out signer (Codex review finding on #187). Report the
        // publication-pending error instead, exactly like the signed-mode
        // without-configuration case.
        let mut obligation_tx = state
            .db
            .begin()
            .await
            .map_err(|_| signer_publication_pending_error())?;
        // Lock the same sentinel the legacy publication critical section
        // holds, so this confirmation cannot report success while a
        // publication that read the pre-rotation bindings is still in
        // flight on a configured replica; it reports the
        // publication-pending error exactly like the signed-mode
        // without-configuration case instead.
        let sentinel_present = crate::kbs::lock_legacy_publication_sentinel(&mut *obligation_tx)
            .await
            .map_err(|_| signer_publication_pending_error())?;
        let obligation_recorded = !sentinel_present
            || crate::kbs::read_legacy_publication_obligation(&mut *obligation_tx)
                .await
                .map_err(|_| signer_publication_pending_error())?;
        obligation_tx
            .commit()
            .await
            .map_err(|_| signer_publication_pending_error())?;
        if obligation_recorded {
            tracing::warn!(
                app_id = %app_id,
                error_code = SIGNER_ROTATION_PUBLICATION_PENDING_CODE,
                "signer rotation committed; a legacy KBS publication obligation is recorded without KBS configuration"
            );
            return Err(signer_publication_pending_error());
        }
        if let Err(error) = crate::kbs::confirm_keyring_kbs_publication(state).await {
            tracing::warn!(
                app_id = %app_id,
                %error,
                error_code = SIGNER_ROTATION_PUBLICATION_PENDING_CODE,
                "signer rotation committed; KBS policy reconciliation pending"
            );
            return Err(signer_publication_pending_error());
        }
        return confirm_committed_signer_identity(
            state,
            app_id,
            expected_subject,
            expected_issuer,
            expected_generation,
        )
        .await;
    }
    let lease = match crate::mutation_leases::claim_resources(
        state,
        "kbs_signer_rotation_policy",
        Uuid::new_v4(),
        vec![crate::mutation_leases::ResourceFence::kbs_policy()],
    )
    .await
    {
        Ok(lease) => lease,
        Err(error) => {
            tracing::warn!(
                app_id = %app_id,
                error = %error,
                error_code = "kbs_policy_fence_unavailable",
                "signer rotation committed but KBS policy reconciliation fence was unavailable"
            );
            return Err(signer_publication_pending_error());
        }
    };
    match lease
        .guard_provider(crate::kbs::reconcile_policy(
            &state.db,
            state.kbs_policy.as_ref(),
            &state.kube_client,
        ))
        .await
    {
        Err(error) => {
            // guard_provider cancels the provider future when the lease
            // heartbeat dies mid-write: the Kubernetes mutating request may
            // already have reached (or may yet reach) the API server. Drop
            // the lease untouched so the fence stays owned through the
            // reclaim quarantine and that write cannot overlap the next
            // publisher; the committed rotation stays retryable and the
            // background reconciler converges once the quarantine expires.
            tracing::warn!(
                app_id = %app_id,
                error = %error,
                error_code = "kbs_policy_fence_unavailable",
                "signer rotation committed but lost the KBS policy fence during reconciliation; retaining the fence through reclaim quarantine"
            );
            return Err(signer_publication_pending_error());
        }
        Ok(Err(error)) if error.provider_write_may_be_in_flight() => {
            // An uncertain Kubernetes mutating write (bounded_kube_write
            // timeout or transport/API failure) carries the same in-flight
            // ambiguity as a lost heartbeat: drop the lease untouched instead
            // of clearing the fence a possibly in-flight write still needs.
            tracing::warn!(
                app_id = %app_id,
                error = %error,
                error_code = "kbs_policy_reconciliation_failed",
                "signer rotation committed but KBS policy reconciliation failed with an uncertain provider write; retaining the fence through reclaim quarantine"
            );
            return Err(signer_publication_pending_error());
        }
        Ok(Err(error)) => {
            // The failure provably has no provider write in flight (see
            // KbsPolicyError::provider_write_may_be_in_flight), so nothing
            // can land late: release the fence instead of holding the
            // cluster-wide kbs_policy resource through the quarantine window.
            tracing::warn!(
                app_id = %app_id,
                error = %error,
                error_code = "kbs_policy_reconciliation_failed",
                "signer rotation committed but KBS policy reconciliation failed"
            );
            release_finished_lease(lease).await;
            return Err(signer_publication_pending_error());
        }
        Ok(Ok(())) => {}
    }
    if let Err(error) = lease.finish().await {
        tracing::warn!(
            app_id = %app_id,
            error = %error,
            error_code = "kbs_policy_lease_finish_failed",
            "signer rotation reconciled KBS policy but failed to release the fence cleanly"
        );
        return Err(signer_publication_pending_error());
    }
    // Authority may change during external publication.
    confirm_committed_signer_identity(
        state,
        app_id,
        expected_subject,
        expected_issuer,
        expected_generation,
    )
    .await?;
    Ok(())
}

/// PATCH /apps/{name}/signer -- rotate the per-app cosign / Fulcio identity.
/// Owner-only. Requires an email confirmation token tied to the requesting
/// user's verified email address. The identity commits before KBS
/// publication is confirmed, so a publication failure is reported
/// explicitly as committed-but-pending, never as a rolled-back success.
pub async fn rotate_signer(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<RotateSignerRequest>,
) -> Result<Json<AppResponse>, (StatusCode, Json<serde_json::Value>)> {
    let (app, signer_rotation_generation) =
        rotate_signer_commit(auth, &state, &app_name, body).await?;
    let expected_subject = app
        .signer_identity_subject
        .as_deref()
        .ok_or_else(internal_server_error)?;
    let expected_issuer = app
        .signer_identity_issuer
        .as_deref()
        .ok_or_else(internal_server_error)?;
    reconcile_signer_publication(
        &state,
        app.id,
        expected_subject,
        expected_issuer,
        signer_rotation_generation,
    )
    .await?;
    Ok(Json(app))
}

/// Commit the signer rotation (or initial set) without confirming KBS
/// publication. Split out of the public route so the internal idempotent
/// wrapper can persist the committed result as a publication checkpoint:
/// the email confirmation token is single-use, so a same-key retry of a
/// committed rotation may only reconcile publication and replay the saved
/// result, never re-run this mutation. Returns the committed app response
/// together with the signer rotation generation established by this
/// transaction (or the current one for the read-only same-identity
/// confirmation): a deferred retry compares it against the live generation
/// so a rotate-back through a later authority event counts as superseded.
pub(crate) async fn rotate_signer_commit(
    auth: AuthContext,
    state: &AppState,
    app_name: &str,
    body: RotateSignerRequest,
) -> Result<(AppResponse, i64), (StatusCode, Json<serde_json::Value>)> {
    scopes::require_owner(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;
    ensure_management_write_allowed(state, &auth).await?;

    let subject = body.subject.trim().to_string();
    let issuer = body.issuer.trim().to_string();
    if subject.is_empty() || issuer.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "subject and issuer are required"})),
        ));
    }

    let app_lookup: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| internal_server_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| internal_server_error())?;
    crate::entitlements::lock_org_entitlement_lane(&mut tx, auth.org_id)
        .await
        .map_err(|_| internal_server_error())?;
    crate::signing_service::lock_org_signing_authority_lane(&mut tx, auth.org_id)
        .await
        .map_err(|_| internal_server_error())?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app_lookup.id)
        .await
        .map_err(|_| internal_server_error())?;
    let current_role = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut tx,
        auth.org_id,
        auth.user_id,
    )
    .await?;
    crate::auth::scopes::require_owner_role(current_role)?;
    let app: App = sqlx::query_as(
        "SELECT * FROM apps
          WHERE id = $1
            AND org_id = $2
            AND name = $3
            AND status <> 'deleting'::app_status_enum
          FOR UPDATE",
    )
    .bind(app_lookup.id)
    .bind(auth.org_id)
    .bind(app_name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| internal_server_error())?
    .ok_or((
        StatusCode::CONFLICT,
        Json(serde_json::json!({"error": "app signer authority is unavailable"})),
    ))?;

    if state.kbs_policy.is_none() {
        // Signed-mode activation must serialize with this decision, including
        // activations committed while the rotation waited for its app lane.
        let signed_policy_mode_active: bool = sqlx::query_scalar(
            "SELECT desired_generation > 0
               FROM kbs_signed_policy_reconciliation
              WHERE singleton
              FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| internal_server_error())?;
        if signed_policy_mode_active {
            let error = crate::kbs::KbsPolicyError::NotConfigured;
            tracing::warn!(
                app = %app_name,
                org_id = %auth.org_id,
                %error,
                error_code = "kbs_publication_not_configured",
                "refusing signer rotation: signed-policy mode is active without KBS configuration"
            );
            tx.rollback().await.map_err(|_| internal_server_error())?;
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "signed-policy mode is active but KBS publication is not configured; refusing to commit a signer rotation that could not be published",
                    "code": "kbs_publication_not_configured",
                })),
            ));
        }
        // A recorded legacy publication obligation (migration 0069) proves
        // this install rendered a signer-bearing legacy policy at least
        // once, so without KBS configuration the rotated-out signer could
        // stay authorized by that previously published policy while this
        // rotation reports success (Codex review finding on #187). Refuse
        // exactly like the signed-mode arm: the refusal precedes every
        // token, identity, withdrawal, and audit mutation and leaves the
        // request retryable. An install that never rendered such a policy
        // has no marker and keeps rotating exactly as before.
        // Take the publication-obligation sentinel FOR UPDATE on the
        // identity transaction: this serializes the refusal decision with
        // an in-flight legacy publication on a configured replica (the
        // reconciler holds the same lock across its binding read and
        // ConfigMap write), so a rotation cannot commit while a publication
        // that read the pre-rotation bindings is still about to write them.
        let sentinel_present = crate::kbs::lock_legacy_publication_sentinel(&mut *tx)
            .await
            .map_err(|_| internal_server_error())?;
        // Even without a signer-bearing publication marker, an unsigned
        // legacy binding may already be live. Initializing its signer changes
        // the Rego render source but owes no withdrawal generation, so an
        // unconfigured reconciler would incorrectly confirm success. Read
        // under the app lane and publication sentinel, before the identity
        // update, to exclude that unpublishable transition.
        let unsigned_binding_would_change =
            if app.signer_identity_subject.is_none() && app.signer_identity_issuer.is_none() {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM kbs_tls_bindings
                                WHERE app_id = $1 AND deleted_at IS NULL)",
                )
                .bind(app.id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| internal_server_error())?
            } else {
                false
            };
        if !sentinel_present
            || crate::kbs::read_legacy_publication_obligation(&mut *tx)
                .await
                .map_err(|_| internal_server_error())?
            || unsigned_binding_would_change
        {
            let error = crate::kbs::KbsPolicyError::NotConfigured;
            tracing::warn!(
                app = %app_name,
                org_id = %auth.org_id,
                %error,
                error_code = "kbs_publication_not_configured",
                "refusing signer rotation: a legacy KBS publication obligation is recorded without KBS configuration"
            );
            tx.rollback().await.map_err(|_| internal_server_error())?;
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "a legacy KBS publication obligation is recorded but KBS publication is not configured; refusing to commit a signer rotation that could not be published",
                    "code": "kbs_publication_not_configured",
                })),
            ));
        }
    }

    let previous_subject = app.signer_identity_subject.clone();
    let previous_issuer = app.signer_identity_issuer.clone();

    let is_initial_set = previous_subject.is_none() && previous_issuer.is_none();

    // A current-identity confirmation cannot mutate authority or consume a
    // token. Release the lanes before the caller takes the global publication
    // fence; the generation still comes from the row read under the lanes so
    // the confirmation fences rotations that commit after it.
    if previous_subject.as_deref() == Some(subject.as_str())
        && previous_issuer.as_deref() == Some(issuer.as_str())
    {
        let signer_rotation_generation = app.signer_rotation_generation;
        tx.rollback().await.map_err(|_| internal_server_error())?;
        return Ok((app.into(), signer_rotation_generation));
    }

    let confirmation_token = body
        .email_confirmation_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());

    if !is_initial_set && confirmation_token.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({"error": "email_confirmation_token is required for signer rotation"}),
            ),
        ));
    }

    // Claims of the verified rotation token; present for every non-initial
    // rotation (consumed atomically below, issue #119).
    let mut signer_rotation_claims = None;

    if !is_initial_set {
        let expected = SignerRotationTokenInput {
            user_id: auth.user_id,
            org_id: auth.org_id,
            app_id: app.id,
            previous_subject: previous_subject.clone().unwrap_or_default(),
            previous_issuer: previous_issuer.clone().unwrap_or_default(),
            new_subject: subject.clone(),
            new_issuer: issuer.clone(),
        };
        // Consume the token's jti atomically with the rotation below: a
        // token that was already used for this exact rotation is rejected
        // (issue #119).
        let claims = verify_signer_rotation_token(
            state.hmac_key.as_ref(),
            confirmation_token.expect("checked above"),
            &expected,
        )
        .map_err(|_| {
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "invalid email_confirmation_token"})),
            )
        })?;
        signer_rotation_claims = Some(claims);
    }

    sqlx::query(
        "UPDATE apps
         SET signer_identity_subject = $1,
             signer_identity_issuer  = $2,
             signer_identity_set_at  = now(),
             updated_at              = now()
         WHERE id = $3",
    )
    .bind(&subject)
    .bind(&issuer)
    .bind(app.id)
    .execute(&mut *tx)
    .await
    .map_err(|_| internal_server_error())?;

    if !is_initial_set {
        let claims = signer_rotation_claims
            .take()
            .expect("non-initial rotations verify a token above");
        // Consume the token's jti atomically with the rotation below. A jti
        // that was already consumed is a replay: roll back this transaction
        // (the signer UPDATE above has not committed) and refuse (issue
        // #119).
        let consumed = sqlx::query(
            "INSERT INTO consumed_signer_rotation_tokens (
                 jti, user_id, org_id, app_id, subject, issuer, expires_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7))
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(&claims.jti)
        .bind(auth.user_id)
        .bind(auth.org_id)
        .bind(app.id)
        .bind(&subject)
        .bind(&issuer)
        .bind(claims.exp)
        .execute(&mut *tx)
        .await
        .map_err(|_| internal_server_error())?
        .rows_affected();
        if consumed == 0 {
            tracing::warn!(
                app_id = %app.id,
                user_id = %auth.user_id,
                "rejected replayed signer rotation token"
            );
            tx.rollback().await.map_err(|_| internal_server_error())?;
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "invalid email_confirmation_token"})),
            ));
        }

        // The apps UPDATE above fired migration 0067's
        // apps_signer_rotation_withdrawal trigger inside this transaction:
        // it withdrew the retained artifacts signed under the previous
        // identity, carried the new identity into kbs_tls_bindings (the
        // legacy Rego render source), and owed one deferred
        // withdrawal_bumps_owed generation bump while signed-policy mode is
        // active (issue #119).  The jti insert above is what satisfies the
        // deferred consumption fence: a pre-0067 replica that runs only the
        // UPDATE cannot commit the rotation, so the single-use token cannot
        // be spent off-ledger and replayed after a rotate-back.  Fail-closed
        // semantics: signed artifacts are immutable, so the app leaves the
        // signed-policy set until the next deployment commits an artifact
        // signed under the new identity.
    }

    // Audit. In signed mode rotation withdraws the previous signer's
    // artifacts from KBS policy (fail-closed; the new identity becomes live
    // when the next deployment commits an artifact signed under it). In
    // legacy mode the updated kbs_tls_bindings carry the new identity into
    // the re-rendered Rego policy directly. The initial set owes no
    // revocation, but it still reconciles: an existing legacy binding of a
    // previously-unsigned app must start admitting the new identity now,
    // not at the next deployment.
    let action = if is_initial_set {
        "app.signer.set"
    } else {
        "app.signer.rotate"
    };
    sqlx::query(
        "INSERT INTO audit_log (org_id, app_id, user_id, action, detail) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(auth.org_id)
    .bind(app.id)
    .bind(auth.user_id)
    .bind(action)
    .bind(serde_json::json!({
        "previous_subject": previous_subject,
        "previous_issuer":  previous_issuer,
        "new_subject":      &subject,
        "new_issuer":       &issuer,
        "initial_set":      is_initial_set,
    }))
    .execute(&mut *tx)
    .await
    .map_err(|_| internal_server_error())?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(app.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| internal_server_error())?;
    tx.commit().await.map_err(|_| internal_server_error())?;

    let signer_rotation_generation = app.signer_rotation_generation;
    Ok((app.into(), signer_rotation_generation))
}

#[cfg(test)]
#[path = "apps/tests/mod.rs"]
mod tests;
