//! Custom-domain routes (D5 / Phase 4 mitigations).
//!
//! Flow:
//! 1. `POST /apps/{name}/domains` — caller proposes a custom domain. We
//!    validate the FQDN, reject anything inside the platform `enclava.dev`
//!    zone, mint a one-shot challenge token, and return the TXT record the
//!    caller must publish on `_enclava-challenge.<domain>`.
//! 2. `POST /apps/{name}/domains/{domain}/verify` — look up the live TXT and
//!    compare it against the stored token in constant time. On success, track
//!    the user-owned hostname, regenerate ingress when changed, publish routing,
//!    and update the app row. A live StatefulSet may only be restarted after
//!    live cluster state proves both volume claims initialized (exact Ready
//!    ordinal-0 pod); terminal deployment rows are not proof. Apps with no
//!    StatefulSet keep the DNS-only predeploy path.
//! 3. `DELETE /apps/{name}/domains/{domain}` — remove a custom domain.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use base64::Engine;
use chrono::{Duration, Utc};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{CLOUDFLARE, ResolverConfig, ResolverOpts};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::acme::DnsLookupError;
use crate::auth::middleware::AuthContext;
use crate::auth::scopes;
use crate::models::App;
use crate::state::AppState;

const CHALLENGE_LIFETIME_HOURS: i64 = 24;
const CHALLENGE_PREFIX: &str = "_enclava-challenge.";

fn dns_error_response(error: crate::dns::DnsError) -> (StatusCode, Json<serde_json::Value>) {
    let status = match &error {
        crate::dns::DnsError::OutsideManagedZone(_) => StatusCode::BAD_REQUEST,
        crate::dns::DnsError::HostnameInUse { .. } => StatusCode::CONFLICT,
        crate::dns::DnsError::NotConfigured => StatusCode::INTERNAL_SERVER_ERROR,
        crate::dns::DnsError::Cloudflare(_)
        | crate::dns::DnsError::Http(_)
        | crate::dns::DnsError::Db(_) => StatusCode::BAD_GATEWAY,
    };
    (
        status,
        Json(serde_json::json!({"error": error.to_string()})),
    )
}

/// Typed, code-shaped backend-unavailable error (cap#422): no provider
/// text, no bare 500.
fn edge_route_unavailable() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_GATEWAY,
        Json(serde_json::json!({"error": "edge_route_backend_unavailable"})),
    )
}

/// Release the claimed mutation leases durably, in the release's OWN
/// transaction, under the app deployment lane lock (the same discipline
/// `AppMutationLease::finish` uses): the caller's lane may be aborted (a
/// failed statement makes every later query on it fail) or may carry
/// staged business writes that must NOT be committed by an error path, so
/// it is rolled back first.
async fn release_mutation(
    state: &AppState,
    mutation: &mut crate::mutation_leases::AppMutationLease,
    app_id: Uuid,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let mut release_lane = state.db.begin().await.map_err(|_| internal_error())?;
    crate::deploy::lock_app_deployment_lane(&mut release_lane, app_id)
        .await
        .map_err(|_| internal_error())?;
    mutation
        .finish_in_tx(&mut release_lane)
        .await
        .map_err(|_| internal_error())?;
    release_lane.commit().await.map_err(|_| internal_error())?;
    Ok(())
}

/// cap#422: the error-path release. The pre-fix code dropped `app_lane`
/// uncommitted — no staged business write (the proof timestamp, the
/// custom-domain assignment) may survive a failed verify — so the lane is
/// ROLLED BACK first, and only then are the claimed rows released
/// durably (a PostgreSQL statement abort in the lane would make
/// finish_in_tx fail inside it, so the release runs in its own
/// transaction). This closes every post-claim error path with a SETTLED
/// outcome: a stranded lease reported `idempotency_request_in_progress`
/// until `reclaim_after` on dev. cap#427 D1'' D2' doc: the edge write
/// timeout (ProviderWriteTimeout) is the THIRD quarantined shape, not a
/// settled one — a dead client deadline says nothing about the server's
/// write — so those arms do not release here either (cap#507:
/// verify_challenge's two route-publish timeout arms join them); see the
/// quarantine helper below for all of them.
async fn release_mutation_and_rollback_lane(
    state: &AppState,
    mutation: &mut crate::mutation_leases::AppMutationLease,
    app_id: Uuid,
    app_lane: sqlx::Transaction<'static, sqlx::Postgres>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    app_lane.rollback().await.map_err(|_| internal_error())?;
    release_mutation(state, mutation, app_id).await
}

/// cap#422: renewal lost mid-provider-call — the provider write's outcome
/// is UNRESOLVED: `guard_provider` drops the local future, but a request
/// already issued to Kubernetes or the DNS provider can still complete on
/// the server, and a missing ConfigMap create has no existing version to
/// fence it. The reclaim quarantine (RECLAIM_QUARANTINE_SECONDS) exists
/// to keep the next durable generation off these resources during exactly
/// that window, so the fences are deliberately NOT released: the business
/// lane is rolled back (no staged write survives) and the leases stay
/// quarantined until reclaim, which frees them only after the quarantine
/// bound. Used on the guard's renewal-loss arms, since cap#427 D1'', on
/// the route-removal write timeout, and since cap#507 on
/// verify_challenge's route-publish write timeouts; provider failures
/// that RETURNED settled release normally.
async fn quarantine_mutation_and_rollback_lane(
    // The mutation is accepted for call-site symmetry with the releasing
    // variant and deliberately untouched: every claimed row, the shared
    // edge_config fence included, stays quarantined until reclaim_after.
    _mutation: &crate::mutation_leases::AppMutationLease,
    app_lane: sqlx::Transaction<'static, sqlx::Postgres>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    app_lane.rollback().await.map_err(|_| internal_error())?;
    Ok(())
}

/// cap#422 R2 (review T1 + round 3): the renewal-loss arms whose provider
/// write carries no SHARED edge request. Two shapes land here: writes
/// that touch Postgres or the DNS provider only (the DNS-tracking
/// record, a Cloudflare record deletion), and the APP-SCOPED
/// tenant-ingress write (the reapply SSA-applies the app's own ConfigMap
/// in its namespace and patches its own StatefulSet; no HAProxy route
/// request was ever issued) — so no later reconcile can adopt a
/// poisoned base from either. The global `edge_config` fence is
/// cross-app (deployment apply for UNRELATED apps needs it), so it is
/// RELEASED here instead of idling through the reclaim quarantine. The
/// app's own fences stay quarantined until reclaim_after. The arms that
/// stay FULLY quarantined (`quarantine_mutation_and_rollback_lane`) are
/// the SHARED edge writes — route publish and route removal: an
/// in-flight HAProxy write can still land, and a freed edge_config fence
/// would let an unrelated deployment's reconcile adopt the post-write
/// config as its base. (The tenant-ingress arm's call-site comment is
/// the arm-level reference.)
async fn quarantine_mutation_and_rollback_lane_releasing_edge_config(
    mutation: &crate::mutation_leases::AppMutationLease,
    app_lane: sqlx::Transaction<'static, sqlx::Postgres>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    app_lane.rollback().await.map_err(|_| internal_error())?;
    if let Err(error) = mutation
        .release_fences_quarantined(&[crate::mutation_leases::ResourceFence::edge_config()])
        .await
    {
        // Fail toward the old behavior: the fence stays quarantined
        // (bounded by reclaim_after) rather than blocking this path's
        // error return on a second failure.
        tracing::warn!(
            error = %error,
            "cross-app fence release after renewal loss failed; the edge_config fence stays quarantined until reclaim"
        );
    }
    Ok(())
}

/// The same-domain re-verification's decision on the app's backend
/// resolution (cap#422): deploy the route, skip the publish (the
/// first-verification rule — the app was never deployed), or surface a
/// typed backend-unavailable failure.
#[derive(Debug, PartialEq, Eq)]
enum SameDomainBackend {
    Deployed,
    NotDeployed,
    Unavailable,
}

/// cap#422: Kubernetes NotFound on the Service lookup means "not
/// deployed" — skip the route publish (the first deploy publishes it),
/// mirroring the first-verification rule. Every OTHER backend error is
/// a real failure: typed and code-shaped, never a bare 500.
fn same_domain_backend_verdict(
    resolution: &Result<String, crate::edge::EdgeRouteError>,
) -> SameDomainBackend {
    match resolution {
        Ok(_) => SameDomainBackend::Deployed,
        Err(error) if crate::edge::is_kube_not_found(error) => SameDomainBackend::NotDeployed,
        Err(_) => SameDomainBackend::Unavailable,
    }
}

fn internal_error() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error": "internal server error"})),
    )
}

/// cap#507: how `ensure_custom_domain_haproxy_route` reports a failure
/// to its two route-publish arms. Every variant carries the SAME
/// `(StatusCode, Json<..>)` response the arm returned before this split,
/// so the response body and status are unchanged. The split is exactly
/// the one fact the settle decision needs (cap#427 D1''(b), the
/// route-removal arm's established shape): the Kubernetes HAProxy write
/// exceeding its client deadline
/// (`EdgeRouteError::ProviderWriteTimeout`) is an INDETERMINATE outcome
/// — the server may still apply the replacement — and must quarantine
/// like a renewal loss, while every other failure is a settled,
/// provider-RETURNED outcome and releases exactly as before.
pub(crate) enum RoutePublishError {
    /// The shared edge write exceeded its 30 s client deadline — the
    /// outcome is indeterminate, so the fences must stay.
    ProviderWriteTimeout((StatusCode, Json<serde_json::Value>)),
    /// A settled failure (a provider response, a validation error, a
    /// database error): nothing is in flight afterwards.
    Settled((StatusCode, Json<serde_json::Value>)),
}

pub(crate) async fn ensure_custom_domain_haproxy_route(
    state: &AppState,
    org_id: Uuid,
    app: &App,
    domain: &str,
    edge_config_generation: i64,
) -> Result<String, RoutePublishError> {
    let org_slug: String = sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| RoutePublishError::Settled(internal_error()))?;
    let app_backend =
        crate::edge::backend_name_for(&org_slug, &app.name, crate::edge::BackendTag::App).map_err(
            |e| {
                RoutePublishError::Settled((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": format!("invalid app name: {e}")})),
                ))
            },
        )?;
    let app_target =
        crate::edge::resolve_backend_target(&state.kube_client, &app.name, &app.namespace, 443)
            .await
            .map_err(|e| {
                // cap#422: typed and code-shaped, never a bare 500 with
                // provider text (the cause is logged by the caller).
                tracing::error!(error = %e, "backend resolution failed for custom domain route");
                RoutePublishError::Settled(edge_route_unavailable())
            })?;
    let mut route = crate::edge::SniRoute::new(domain, &app_backend, &app_target).map_err(|e| {
        RoutePublishError::Settled((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("sni route: {e}")})),
        ))
    })?;
    // The backend is shared by every hostname of the app, so this write must
    // carry the same PROXY protocol answer as a full rebuild would.
    if state
        .attestation
        .as_ref()
        .is_some_and(|config| config.ingress_proxy_protocol.accept().is_some())
    {
        crate::edge::mark_proxy_protocol(
            &state.kube_client,
            std::slice::from_mut(&mut route),
            &app_backend,
            &app.name,
            &app.namespace,
        )
        .await;
    }
    crate::edge::ensure_haproxy_routes(
        &state.kube_client,
        &state.db,
        &crate::edge::EdgeRouteConfig::from_env(),
        Some(edge_config_generation),
        &[route],
    )
    .await
    .map_err(|e| {
        // The response body and status are identical in both cases; only
        // the settle decision differs (cap#507): the write's own 30 s
        // client deadline (ProviderWriteTimeout) says nothing about the
        // server's write, so it is carried as indeterminate.
        let response = (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("haproxy update: {e}")})),
        );
        if matches!(e, crate::edge::EdgeRouteError::ProviderWriteTimeout) {
            RoutePublishError::ProviderWriteTimeout(response)
        } else {
            RoutePublishError::Settled(response)
        }
    })?;
    Ok(app_backend)
}

#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    #[error("invalid domain: {0}")]
    InvalidDomain(String),
    #[error("domain must be outside the platform-managed zone {0}")]
    InsidePlatformZone(String),
    #[error("DNS lookup failed: {0}")]
    Lookup(String),
    #[error(
        "TXT record at {0} was not found or did not match the stored challenge; DNS changes can take a few minutes to become visible"
    )]
    MismatchedToken(String),
    #[error("no challenge for this domain")]
    NoChallenge,
    #[error("challenge has expired")]
    Expired,
}

impl DomainError {
    fn status(&self) -> StatusCode {
        match self {
            DomainError::InvalidDomain(_) | DomainError::InsidePlatformZone(_) => {
                StatusCode::BAD_REQUEST
            }
            DomainError::NoChallenge | DomainError::Expired => StatusCode::CONFLICT,
            DomainError::MismatchedToken(_) => StatusCode::PRECONDITION_FAILED,
            DomainError::Lookup(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Fail any candidate that ends with one of the platform-managed zones. The
/// platform zone list is conservative on purpose -- we'd rather over-reject
/// than allow an FQDN inside our zone to be smuggled in as a "custom"
/// domain.
fn validate_custom_domain(
    candidate: &str,
    platform_domain: &str,
    tee_domain_suffix: &str,
) -> Result<String, DomainError> {
    enclava_common::validate::validate_fqdn(candidate)
        .map_err(|e| DomainError::InvalidDomain(e.to_string()))?;
    let lower = candidate.to_ascii_lowercase();

    for forbidden in [platform_domain, tee_domain_suffix] {
        let forbidden = forbidden.trim_end_matches('.').to_ascii_lowercase();
        if lower == forbidden || lower.ends_with(&format!(".{forbidden}")) {
            return Err(DomainError::InsidePlatformZone(forbidden));
        }
    }

    Ok(lower)
}

fn mint_challenge_token() -> Result<String, rand::rngs::SysError> {
    let mut buf = [0u8; 24];
    SysRng.try_fill_bytes(&mut buf)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

#[derive(Debug, Deserialize)]
pub struct CreateChallengeRequest {
    pub domain: String,
    /// cap F1: the explicit replacement consent (the CLI's `--replace`).
    /// Absent means `false`, so older clients (and the hosted relay)
    /// keep the refusing behavior.
    #[serde(default)]
    pub replace: bool,
}

/// Query parameters for POST .../domains/<domain>/verify. Additive: no
/// parameters is the pre-F1 wire shape (`replace = false`).
#[derive(Debug, Default, Deserialize)]
pub struct VerifyParams {
    #[serde(default)]
    pub replace: bool,
}

/// cap F1: the one-custom-domain-per-app slot is occupied. Typed, stable,
/// and shaped like the file's refusals (409 + `error` code + `message`):
/// it names the current domain and the two honest ways forward. The
/// app row is never touched on this refusal.
fn custom_domain_slot_occupied(current_domain: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "custom_domain_slot_occupied",
            "current_domain": current_domain,
            "message": format!(
                "this app already serves {current_domain}; remove it first, or pass --replace; the replacement's certificate arrives on the next deploy"
            ),
        })),
    )
}

/// Whether a custom-domain action may proceed given the app's occupied
/// slot: `None` = proceed; `Some(refusal)` = refuse. The same rule guards
/// `domains add` (C1) and `domains verify` (C4): a domain that is not the
/// app's current one is refused unless `replace` was explicitly passed;
/// the current domain and a first domain always proceed.
fn custom_domain_slot_refusal(
    app: &App,
    requested_domain: &str,
    replace: bool,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    match app.custom_domain.as_deref() {
        Some(current) if current != requested_domain && !replace => {
            Some(custom_domain_slot_occupied(current))
        }
        _ => None,
    }
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub domain: String,
    pub txt_record_name: String,
    pub txt_record_value: String,
    /// The CNAME record a tenant must ALSO publish when the domain is
    /// outside the platform's managed DNS zone, so ACME DNS-01 challenges
    /// can be answered through delegation. `null` for in-zone domains
    /// (they are answered directly and need no delegation).
    pub acme_cname_name: Option<String>,
    /// The in-zone target `acme_cname_name` must point at
    /// (`<domain>.acme.<zone>`). `null` for in-zone domains.
    pub acme_cname_target: Option<String>,
    pub expires_at: chrono::DateTime<Utc>,
    pub instructions: String,
}

/// The ACME delegation record pair for a custom domain, or `(None, None)`
/// when no pair applies: in-zone domains (answered directly), and
/// deployments where the DNS-01 certificate broker is not the issuer (no
/// broker configured -- e.g. Caddy TLS-ALPN mode -- or no managed DNS
/// provider, where no DNS-01 certificate can be issued either). Demanding
/// the CNAME there would block domains a TLS-ALPN deployment serves
/// without it.
fn acme_cname_fields(
    dns: Option<&crate::dns::DnsConfig>,
    broker: Option<&crate::acme::AcmeConfig>,
    domain: &str,
) -> (Option<String>, Option<String>) {
    match (dns, broker) {
        (Some(dns), Some(_)) if !dns.manages_hostname(domain) => {
            let (name, target) =
                crate::acme::expected_acme_cname_pair(domain, &dns.cloudflare_zone_name);
            (Some(name), Some(target))
        }
        _ => (None, None),
    }
}

/// The 422 body for a missing ACME delegation on verify: the actionable
/// expected record pair travels with the error code. Provider text and
/// resolver details never appear.
fn delegation_missing_response(
    acme_cname_name: &str,
    acme_cname_target: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(serde_json::json!({
            "error": "acme_delegation_missing",
            "acme_cname_name": acme_cname_name,
            "acme_cname_target": acme_cname_target,
        })),
    )
}

/// POST /apps/{name}/domains -- create a verification challenge.
pub async fn create_challenge(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<CreateChallengeRequest>,
) -> Result<Json<ChallengeResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| internal_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let domain = validate_custom_domain(
        &body.domain,
        &state.platform_domain,
        &state.tee_domain_suffix,
    )
    .map_err(|e| {
        (
            e.status(),
            Json(serde_json::json!({"error": e.to_string()})),
        )
    })?;

    // cap F1 (C1): the per-app slot is singular. A second domain is
    // refused before anything is minted (the app row is never touched);
    // `--replace` is the explicit swap.
    if let Some(refusal) = custom_domain_slot_refusal(&app, &domain, body.replace) {
        return Err(refusal);
    }

    let token = mint_challenge_token().map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "entropy_unavailable", "detail": err.to_string()})),
        )
    })?;
    let expires_at = Utc::now() + Duration::hours(CHALLENGE_LIFETIME_HOURS);
    let id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO custom_domain_challenges (id, app_id, domain, challenge_token, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(app.id)
    .bind(&domain)
    .bind(&token)
    .bind(expires_at)
    .execute(&state.db)
    .await
    .map_err(|_| internal_error())?;

    let (acme_cname_name, acme_cname_target) =
        acme_cname_fields(state.dns.as_ref(), state.acme.as_ref(), &domain);
    let instructions = match (&acme_cname_name, &acme_cname_target) {
        (Some(cname_name), Some(cname_target)) => format!(
            "Publish BOTH records at your DNS provider: the ownership TXT record at the listed name with the listed value, and a CNAME record named {cname_name} pointing at {cname_target}, then call POST /apps/{app_name}/domains/<domain>/verify",
        ),
        _ => format!(
            "Publish a TXT record at the listed name with the listed value, then call POST /apps/{app_name}/domains/<domain>/verify",
        ),
    };
    Ok(Json(ChallengeResponse {
        txt_record_name: format!("{CHALLENGE_PREFIX}{domain}"),
        txt_record_value: format!("enclava-domain-verification={token}"),
        acme_cname_name,
        acme_cname_target,
        domain,
        expires_at,
        instructions,
    }))
}

/// Total-time bound for the same-domain re-verify readiness probe. The
/// kube client carries no default total timeout, and the receipt must not
/// be delayed behind one hung StatefulSet GET (the residual the finite
/// lease + reconciler already bound; this keeps the request path fast
/// too).
const VERIFY_ROLLOUT_PROBE_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

/// Map a rollout-settled probe outcome to the verify receipt's
/// `ingress_ready`, failing closed on every shape but a positively
/// settled rollout: probe error, missing workload (None), an in-flight
/// rollout (Some(false)), and a probe that exceeds `bound` all read as
/// not-ready.
async fn ingress_ready_from_probe<F>(probe: F, bound: std::time::Duration) -> bool
where
    F: std::future::Future<Output = Result<Option<bool>, crate::deploy::DeployError>>,
{
    match tokio::time::timeout(bound, probe).await {
        Ok(Ok(Some(true))) => true,
        Ok(Ok(Some(false))) | Ok(Ok(None)) | Ok(Err(_)) | Err(_) => false,
    }
}

#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    pub domain: String,
    pub verified_at: chrono::DateTime<Utc>,
    /// Whether the tenant ingress is provably serving this domain. `false`
    /// after a verify that SCHEDULED the restart (the pod converges on its
    /// own clock — in password mode only after the owner's unlock), for an
    /// app not yet deployed, and on same-domain re-verification while the
    /// live StatefulSet rollout has not settled. Clients learn convergence
    /// from the app's readiness surfaces (a re-verify consults the live
    /// rollout; a deploy re-renders the signed descriptor); this field is
    /// the verify-time snapshot, not a subscription.
    pub ingress_ready: bool,
}

/// Refuse the verify when this app's apply is still in progress: restarting
/// a live first-boot volume initialization can leave an unrecoverable
/// partial volume. Evaluated inside the caller's deployment-lane
/// transaction so a concurrently committing 'watching' transition cannot
/// slip past it. 'pending' deployments have produced no provider objects
/// yet and keep the predeploy verify path. Terminal rows pass THIS guard
/// only: changing the domain still requires live initialization proof before
/// restarting; same-domain DNS/edge re-verification does not restart the pod.
async fn ensure_no_apply_in_progress(
    app_lane: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let apply_in_progress: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM deployments
              WHERE app_id = $1
                AND status IN ('applying'::deploy_status_enum, 'watching'::deploy_status_enum)
         )",
    )
    .bind(app_id)
    .fetch_one(&mut **app_lane)
    .await
    .map_err(|_| internal_error())?;
    if apply_in_progress {
        Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "deployment_in_progress",
                "message": "app deployment in progress"
            })),
        ))
    } else {
        Ok(())
    }
}

/// POST /apps/{name}/domains/{domain}/verify -- verify a published TXT record.
pub async fn verify_challenge(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((app_name, domain)): Path<(String, String)>,
    Query(params): Query<VerifyParams>,
) -> Result<Json<VerifyResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;

    let mut app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| internal_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let domain = validate_custom_domain(&domain, &state.platform_domain, &state.tee_domain_suffix)
        .map_err(|e| {
            (
                e.status(),
                Json(serde_json::json!({"error": e.to_string()})),
            )
        })?;

    // cap F1 (C4): verify must never silently re-bind the app row to a
    // domain that is not the app's current one — the same rule as the add
    // path. Refused before the mutation lease is claimed, so nothing
    // persists and the row is untouched. Verifying the CURRENT domain
    // (the repair flow) proceeds unchanged.
    if let Some(refusal) = custom_domain_slot_refusal(&app, &domain, params.replace) {
        return Err(refusal);
    }

    type ChallengeRow = (
        Uuid,
        String,
        chrono::DateTime<Utc>,
        Option<chrono::DateTime<Utc>>,
    );
    let row: Option<ChallengeRow> = sqlx::query_as(
        "SELECT id, challenge_token, expires_at, verified_at
             FROM custom_domain_challenges
             WHERE app_id = $1 AND domain = $2
             ORDER BY created_at DESC
             LIMIT 1",
    )
    .bind(app.id)
    .bind(&domain)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| internal_error())?;

    let (challenge_id, token, expires_at, verified_at) = row.ok_or_else(|| {
        let e = DomainError::NoChallenge;
        (
            e.status(),
            Json(serde_json::json!({"error": e.to_string()})),
        )
    })?;

    // Expiry is absolute: a challenge past `expires_at` is refused whether or
    // not ownership was previously proven (migration 0014: "`expires_at` bounds
    // the window for the proof"). The live TXT lookup is not run, so an expired
    // challenge never re-contacts DNS.
    if Utc::now() > expires_at {
        let e = DomainError::Expired;
        return Err((
            e.status(),
            Json(serde_json::json!({"error": e.to_string()})),
        ));
    }

    // Every verify re-proves current DNS control with a live TXT lookup -- a
    // captured `verified_at` does not bypass it. The lookup runs before the
    // app-mutation lease is claimed so the lease is never held across DNS; a
    // lookup failure returns without ever claiming it. `verified_at` is not
    // persisted here -- it is written inside the apply transaction below, after
    // the CAS guard, so persist + apply commit or roll back together.
    let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
    let expected = format!("enclava-domain-verification={token}");
    let live = lookup_txt(&txt_name).await.map_err(|e| {
        let de = DomainError::Lookup(e.to_string());
        (
            de.status(),
            Json(serde_json::json!({"error": de.to_string()})),
        )
    })?;
    let mut matched = false;
    for value in &live {
        if value.as_bytes().ct_eq(expected.as_bytes()).into() {
            matched = true;
            break;
        }
    }
    if !matched {
        let e = DomainError::MismatchedToken(txt_name);
        return Err((
            e.status(),
            Json(serde_json::json!({"error": e.to_string()})),
        ));
    }

    // Every verify also re-proves the ACME CNAME delegation for out-of-zone
    // domains with a live lookup (the same shared predicate the certificate
    // pre-flight uses, so the proof and issuance cannot drift). The check
    // applies only where the DNS-01 broker is the certificate issuer:
    // in-zone domains (answered directly), broker-less deployments (e.g.
    // Caddy TLS-ALPN, which never queries _acme-challenge), and
    // deployments with no managed DNS provider are unaffected.
    if let (Some(dns), Some(acme_config)) = (state.dns.as_ref(), state.acme.as_ref())
        && !dns.manages_hostname(&domain)
        && crate::acme::verify_acme_delegation(
            &domain,
            &dns.cloudflare_zone_name,
            &crate::acme::live_cname_lookup(Some(acme_config)),
        )
        .await
        .is_err()
    {
        // Mirror the issuance path's bounded warn so an operator can see
        // refused verifies in diagnostics; no hostname or provider text.
        tracing::warn!(
            code = "acme_delegation_missing",
            "custom domain verify refused: ACME CNAME delegation missing"
        );
        // Out-of-zone with the broker configured always derives a pair;
        // the match keeps the invariant explicit instead of defaulting.
        match acme_cname_fields(Some(dns), Some(acme_config), &domain) {
            (Some(name), Some(target)) => return Err(delegation_missing_response(&name, &target)),
            _ => return Err(internal_error()),
        }
    }
    // Reuse the captured timestamp or stage a new one; it is persisted inside
    // the apply transaction below.
    let (verified_at, needs_persist) = match verified_at {
        Some(verified_at) => (verified_at, false),
        None => (Utc::now(), true),
    };

    // Domain mutation follows the same queue order as deployment apply:
    // apply-specific capacity, shared side-effect admission, then DB lanes.
    let apply_permit = state
        .deployment_apply_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| internal_error())?;
    let engine = if app.custom_domain.as_deref() != Some(domain.as_str()) {
        Some(enclava_engine::apply::engine::ApplyEngine::new(
            state.kube_client.clone(),
            enclava_engine::apply::types::ApplyConfig::default(),
        ))
    } else {
        None
    };
    let previous_custom = app.custom_domain.clone();
    let expected_namespace = app.namespace.clone();
    let mut resources = vec![
        crate::mutation_leases::ResourceFence::dns(&domain),
        crate::mutation_leases::ResourceFence::edge(&domain),
        crate::mutation_leases::ResourceFence::edge_config(),
        crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
    ];
    if let Some(old) = previous_custom.as_deref() {
        resources.push(crate::mutation_leases::ResourceFence::dns(old));
        resources.push(crate::mutation_leases::ResourceFence::edge(old));
    }
    let mutation = crate::mutation_leases::claim(
        &state,
        app.id,
        crate::mutation_leases::CUSTOM_DOMAIN_SET_OPERATION,
        challenge_id,
        false,
        resources.clone(),
    )
    .await;
    let mut mutation = match mutation {
        Ok(mutation) => mutation,
        Err(crate::mutation_leases::MutationLeaseError::Busy) => {
            return Err(crate::routes::apps::app_mutation_busy_error(
                &state.db,
                app.id,
                crate::mutation_leases::CUSTOM_DOMAIN_SET_OPERATION,
                &resources,
            )
            .await);
        }
        Err(_) => return Err(internal_error()),
    };
    // cap#422: every error path from here on releases the claimed rows —
    // a stranded lease reports as idempotency_request_in_progress until
    // reclaim_after (observed 9 minutes on dev).
    let edge_config_generation =
        match mutation.resource_generation(&crate::mutation_leases::ResourceFence::edge_config()) {
            Some(generation) => generation,
            None => {
                release_mutation(&state, &mut mutation, app.id).await?;
                return Err(internal_error());
            }
        };
    let kubernetes_mutation_generation = match mutation.resource_generation(
        &crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
    ) {
        Some(generation) => generation,
        None => {
            release_mutation(&state, &mut mutation, app.id).await?;
            return Err(internal_error());
        }
    };

    let mut app_lane = state.db.begin().await.map_err(|_| internal_error())?;
    if crate::entitlements::lock_org_entitlement_lane(&mut app_lane, auth.org_id)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }
    let current_role = match crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut app_lane,
        auth.org_id,
        auth.user_id,
    )
    .await
    {
        Ok(role) => role,
        Err(response) => {
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err(response);
        }
    };
    if let Err(response) = crate::auth::scopes::require_admin_role(current_role) {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(response);
    }
    if crate::deploy::lock_app_deployment_lane(&mut app_lane, app.id)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }
    let current_app: Option<App> = match sqlx::query_as(
        "SELECT * FROM apps
          WHERE id = $1
            AND org_id = $2
            AND status <> 'deleting'::app_status_enum
            AND custom_domain IS NOT DISTINCT FROM $3
            AND namespace = $4",
    )
    .bind(app.id)
    .bind(auth.org_id)
    .bind(previous_custom.as_deref())
    .bind(&expected_namespace)
    .fetch_optional(&mut *app_lane)
    .await
    {
        Ok(app) => app,
        Err(_) => {
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err(internal_error());
        }
    };
    let Some(current_app) = current_app else {
        mutation
            .finish_in_tx(&mut app_lane)
            .await
            .map_err(|_| internal_error())?;
        app_lane.commit().await.map_err(|_| internal_error())?;
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "app authority changed"})),
        ));
    };
    app = current_app;

    if let Err(conflict) = ensure_no_apply_in_progress(&mut app_lane, app.id).await {
        mutation
            .finish_in_tx(&mut app_lane)
            .await
            .map_err(|_| internal_error())?;
        app_lane.commit().await.map_err(|_| internal_error())?;
        return Err(conflict);
    }

    // Re-verification repairs DNS/edge only; changing the domain restarts the pod.
    if let Some(engine) = engine.as_ref() {
        let refuse = match crate::deploy::ingress_restart_verdict(engine, &app.namespace, &app.name)
            .await
        {
            Ok(crate::deploy::IngressRestartVerdict::NotDeployed)
            | Ok(crate::deploy::IngressRestartVerdict::Ready) => None,
            Ok(crate::deploy::IngressRestartVerdict::Unproven) => {
                // The strict whole-second rule exists to defend the
                // size-floor waiver against a pod predating a REPLACED
                // claim; as restart admission it refuses the FIRST domain
                // verify of every fresh app, because a StatefulSet's
                // ordinal-0 pod is normally created in the same whole
                // second as its claims (observed on dev). Adding the first
                // domain admits on the timestamp-agnostic proof instead: a
                // Ready pod that mounts both claims completed first-boot on
                // these volumes, and the residual same-second replacement
                // ambiguity is healed by the very rollout restart this
                // admits. Domain CHANGES keep the strict rule.
                if previous_custom.is_none()
                    && enclava_engine::apply::orchestrator::inspect_ready_pod_mounts_all_claims(
                        engine,
                        &app.namespace,
                        &app.name,
                    )
                    .await
                    .unwrap_or(false)
                {
                    None
                } else {
                    Some((
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({
                            "error": "volume_init_unproven",
                            "message": "volume initialization has not proven complete; recover the deployment before changing domains"
                        })),
                    ))
                }
            }
            Err(error) => {
                tracing::error!(
                    app_id = %app.id,
                    %error,
                    "domain restart admission probe failed"
                );
                Some(internal_error())
            }
        };
        if let Some(conflict) = refuse {
            mutation
                .finish_in_tx(&mut app_lane)
                .await
                .map_err(|_| internal_error())?;
            app_lane.commit().await.map_err(|_| internal_error())?;
            return Err(conflict);
        }
    }

    // Commit proof and domain assignment together, only after restart admission.
    if needs_persist
        && sqlx::query("UPDATE custom_domain_challenges SET verified_at = $1 WHERE id = $2")
            .bind(verified_at)
            .bind(challenge_id)
            .execute(&mut *app_lane)
            .await
            .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }

    let dns_record = match mutation
        .guard_provider(crate::dns::record_custom_domain(&state.db, app.id, &domain))
        .await
    {
        Ok(result) => result,
        Err(_) => {
            // Renewal lost mid-DNS-write: the request may still land
            // server-side, so the app's fences stay quarantined
            // (cap#422). No edge request was issued on this arm, so the
            // cross-app edge_config fence is released instead of idling
            // through the reclaim quarantine.
            quarantine_mutation_and_rollback_lane_releasing_edge_config(&mutation, app_lane)
                .await?;
            return Err(internal_error());
        }
    };
    if let Err(dns_error) = dns_record {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(dns_error_response(dns_error));
    }

    if app.custom_domain.as_deref() == Some(domain.as_str()) {
        // cap#422: same-domain re-verification used to publish the HAProxy
        // route unconditionally, which resolves the app Service — with no
        // live workload the lookup 500s AND (pre-fix) the just-claimed
        // mutation leases were never released. Apply the first-verification
        // rule instead: a missing Service (Kubernetes NotFound) skips the
        // route publish — the first deploy publishes it — and the verify
        // returns 200 with ingress_ready=false. Any OTHER backend error
        // stays a typed, code-shaped 502, with the mutation released.
        let backend_resolution =
            crate::edge::resolve_backend_target(&state.kube_client, &app.name, &app.namespace, 443)
                .await;
        let backend_deployed = match same_domain_backend_verdict(&backend_resolution) {
            SameDomainBackend::Deployed => true,
            SameDomainBackend::NotDeployed => {
                tracing::info!(
                    app_id = %app.id,
                    %domain,
                    "same-domain re-verification skipped the edge route publish: app not yet deployed"
                );
                false
            }
            SameDomainBackend::Unavailable => {
                tracing::error!(
                    app_id = %app.id,
                    %domain,
                    error = %backend_resolution.as_ref().expect_err("the verdict guarantees an error"),
                    "same-domain re-verification backend resolution failed"
                );
                release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
                return Err(edge_route_unavailable());
            }
        };
        if backend_deployed {
            let route_publish = match mutation
                .guard_provider(ensure_custom_domain_haproxy_route(
                    &state,
                    auth.org_id,
                    &app,
                    &domain,
                    edge_config_generation,
                ))
                .await
            {
                Ok(result) => result,
                Err(_) => {
                    // Durable renewal was lost mid-publish: the HAProxy
                    // write may still land, so the fences stay quarantined
                    // (cap#422).
                    quarantine_mutation_and_rollback_lane(&mutation, app_lane).await?;
                    return Err(internal_error());
                }
            };
            if let Err(publish_error) = route_publish {
                return Err(match publish_error {
                    // cap#507 (cap#427 D1''(b) shape, the verify half):
                    // the shared edge write exceeded its client deadline
                    // — an INDETERMINATE outcome (the server may still
                    // apply the replacement), so this arm quarantines
                    // like a renewal loss: FULL quarantine, the shared
                    // edge_config fence included. The response is the
                    // same one this arm always returned.
                    RoutePublishError::ProviderWriteTimeout(response) => {
                        quarantine_mutation_and_rollback_lane(&mutation, app_lane).await?;
                        response
                    }
                    // Any other provider-RETURNED (settled) failure
                    // releases exactly as before.
                    RoutePublishError::Settled(response) => {
                        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane)
                            .await?;
                        response
                    }
                });
            }
        }
        mutation
            .finish_in_tx(&mut app_lane)
            .await
            .map_err(|_| internal_error())?;
        app_lane.commit().await.map_err(|_| internal_error())?;
        drop(apply_permit);
        if !backend_deployed {
            return Ok(Json(VerifyResponse {
                domain,
                verified_at,
                ingress_ready: false,
            }));
        }
        // Same-domain re-verification repairs DNS/edge only — but the
        // ingress is only provably serving when the live StatefulSet has
        // converged (a restart scheduled by an earlier verify may still be
        // replacing a locked password-mode pod). Fail closed on probe
        // errors, a missing workload, or an in-flight rollout.
        let engine = enclava_engine::apply::engine::ApplyEngine::new(
            state.kube_client.clone(),
            enclava_engine::apply::types::ApplyConfig::default(),
        );
        let probe = crate::deploy::workload_rollout_settled(&engine, &app.namespace, &app.name);
        let ingress_ready = ingress_ready_from_probe(probe, VERIFY_ROLLOUT_PROBE_BOUND).await;
        return Ok(Json(VerifyResponse {
            domain,
            verified_at,
            ingress_ready,
        }));
    }

    let previous_custom = app.custom_domain.clone();

    // Re-render the tenant-ingress ConfigMap before publishing the HAProxy
    // route. Caddy does not watch its ConfigMap, so reapply_tenant_ingress
    // also restarts the StatefulSet; the restart is scheduled, not waited
    // on — the pod becomes Ready on its own clock (in password mode only
    // after the owner's unlock), and the request returns well inside the
    // hosted proxy timeout. If the app has not been deployed yet, persist
    // the verified custom domain and let the first deploy publish the route.
    let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
    let next_app = App {
        custom_domain: Some(domain.clone()),
        ..app.clone()
    };
    // `false` for the scheduled-restart and not-deployed paths: the custom
    // domain is verified and routed, but the serving ingress converges on
    // the pod's own readiness clock (the route below still publishes — the
    // backend exists in both cases; only the not-deployed path defers it).
    let mut ingress_scheduled = false;
    let tenant_ingress = match mutation
        .guard_provider(crate::deploy::reapply_tenant_ingress(
            &state.kube_client,
            &state.db,
            &next_app,
            state.attestation.as_ref(),
            &api_signing_pubkey,
            &state.api_url,
            &mutation,
            kubernetes_mutation_generation,
            // cap#436 follow-up (dual-host window): the outgoing domain of
            // the swap THIS request opens is not in a marker yet (the
            // marker is inserted below, in the same transaction as the row
            // swap), so it is passed explicitly and rendered alongside
            // the incoming domain — the TEE keeps serving the outgoing
            // through the restart instead of opening the zero-domain
            // window while the edge route still points at it.
            &previous_custom
                .as_deref()
                .filter(|outgoing| *outgoing != domain.as_str())
                .map(|outgoing| vec![outgoing.to_string()])
                .unwrap_or_default(),
        ))
        .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            // cap#422 R2 round 4 (review 4703156939): durable renewal was
            // lost mid-reapply. The tenant-ingress write is APP-SCOPED
            // state -- reapply_tenant_ingress SSA-applies the app's own
            // ConfigMap in its namespace (deploy.rs:6961-6962) and patches
            // its StatefulSet restart annotation; the shared route
            // publish starts only after this step returns, so no edge
            // request is in flight and the cross-app edge_config fence is
            // released. The app's own fences (its namespace, dns/edge for
            // its domains) stay quarantined: the uncertain ConfigMap
            // write may still land server-side and a missing-object
            // create has no version to fence it.
            quarantine_mutation_and_rollback_lane_releasing_edge_config(&mutation, app_lane)
                .await?;
            return Err(internal_error());
        }
    };
    match tenant_ingress {
        Ok(()) => {
            ingress_scheduled = true;
        }
        Err(crate::deploy::DeployError::NoContainers)
        | Err(crate::deploy::DeployError::NotDeployed(_)) => {
            tracing::info!(
                app_id = %app.id,
                %domain,
                "tenant ingress regeneration skipped: app not yet deployed"
            );
        }
        Err(e) => {
            // Codex P2: an ingress reapply whose accepted write lost CAP
            // creation evidence must durably mark the app — this path has
            // no deployment job, so without the marker a later failed
            // apply's sweep would treat the stripped object as foreign and
            // clear cleanup evidence over it.
            if matches!(
                e,
                crate::deploy::DeployError::Apply(
                    enclava_engine::apply::engine::ApplyError::CreationEvidenceLost { .. }
                )
            ) && !crate::deployment_failure_cleanup::persist_creation_evidence_loss(
                &state.db, app.id,
            )
            .await
            {
                // The marker is the only durable signal for later sweeps;
                // surface its loss distinctly instead of silently
                // continuing (the request already failed).
                tracing::error!(
                    app_id = %app.id,
                    "creation-evidence-loss marker could not be persisted; later sweeps will not know unmarked targets may be CAP-created"
                );
            }
            tracing::error!(
                app_id = %app.id,
                %domain,
                error = %e,
                "failed to regenerate tenant ingress for verified custom domain"
            );
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                // Code-shaped, provider-text-free (the DeployError display
                // carries internals); the full cause is in the log line above.
                Json(serde_json::json!({"error": "tenant_ingress_update_failed"})),
            ));
        }
    };
    if ingress_scheduled {
        // The restart is scheduled: the edge route publishes now (the
        // backend exists and serves once the rollout converges), while the
        // response's ingress_ready stays false so the client knows serving
        // is converging rather than established.
        //
        // cap F1 (C3): only the INCOMING domain's route is published here.
        // The outgoing domain's route stays in the desired set via the
        // swap marker below until the rollout settles — never at verify
        // time.
        let route_publish = match mutation
            .guard_provider(ensure_custom_domain_haproxy_route(
                &state,
                auth.org_id,
                &app,
                &domain,
                edge_config_generation,
            ))
            .await
        {
            Ok(result) => result,
            Err(_) => {
                // Renewal lost mid-publish: the write may still land, so
                // the fences stay quarantined (cap#422).
                quarantine_mutation_and_rollback_lane(&mutation, app_lane).await?;
                return Err(internal_error());
            }
        };
        if let Err(publish_error) = route_publish {
            return Err(match publish_error {
                // cap#507 (cap#427 D1''(b) shape, the verify half): the
                // shared edge write exceeded its client deadline — an
                // INDETERMINATE outcome (the server may still apply the
                // replacement), so this arm quarantines like a renewal
                // loss: FULL quarantine, the shared edge_config fence
                // included. The response is the same one this arm always
                // returned.
                RoutePublishError::ProviderWriteTimeout(response) => {
                    quarantine_mutation_and_rollback_lane(&mutation, app_lane).await?;
                    response
                }
                // Any other provider-RETURNED (settled) failure releases
                // exactly as before.
                RoutePublishError::Settled(response) => {
                    release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane)
                        .await?;
                    response
                }
            });
        }
    }

    if sqlx::query("UPDATE apps SET custom_domain = $1, updated_at = now() WHERE id = $2")
        .bind(&domain)
        .bind(app.id)
        .execute(&mut *app_lane)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }

    // cap F1 (C3): a replacement keeps the OUTGOING domain served until
    // the workload rollout settles with the new certificate — the swap
    // settler deletes this marker then, and the HAProxy reconciler removes
    // the outgoing route on its next pass. Without the marker the
    // reconciler would drop the outgoing route within one pass (30 s),
    // long before the replacement's certificate exists: a zero-domain
    // window. Same transaction as the row swap, so the desired set flips
    // from {outgoing} to {outgoing, incoming} atomically.
    // A flip-back re-activates the incoming domain: a marker left for it
    // (it was outgoing in an earlier swap) is stale by definition — the
    // domain is the row's current one, not outgoing. Drop it so the
    // settler can never treat the live serving record as outgoing
    // (review: reactivated domain loses its reservation).
    if sqlx::query("DELETE FROM custom_domain_swaps WHERE app_id = $1 AND outgoing_domain = $2")
        .bind(app.id)
        .bind(&domain)
        .execute(&mut *app_lane)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }

    if let Some(outgoing) = previous_custom.as_deref()
        && outgoing != domain.as_str()
        && sqlx::query(
            "INSERT INTO custom_domain_swaps (app_id, outgoing_domain)
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(app.id)
        .bind(outgoing)
        .execute(&mut *app_lane)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }

    mutation
        .finish_in_tx(&mut app_lane)
        .await
        .map_err(|_| internal_error())?;
    app_lane.commit().await.map_err(|_| internal_error())?;
    drop(apply_permit);

    Ok(Json(VerifyResponse {
        domain,
        verified_at,
        // Scheduled restart (or not-yet-deployed): verified and routed, but
        // serving converges with the rollout.
        ingress_ready: false,
    }))
}

/// DELETE /apps/{name}/domains/{domain} -- remove the custom domain.
pub async fn remove_custom_domain(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((app_name, domain)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_admin(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| internal_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let domain = validate_custom_domain(&domain, &state.platform_domain, &state.tee_domain_suffix)
        .map_err(|e| {
            (
                e.status(),
                Json(serde_json::json!({"error": e.to_string()})),
            )
        })?;

    let resources = vec![
        crate::mutation_leases::ResourceFence::dns(&domain),
        crate::mutation_leases::ResourceFence::edge(&domain),
        crate::mutation_leases::ResourceFence::edge_config(),
    ];
    let mutation = crate::mutation_leases::claim(
        &state,
        app.id,
        "custom_domain_remove",
        Uuid::new_v4(),
        false,
        resources.clone(),
    )
    .await;
    let mut mutation = match mutation {
        Ok(mutation) => mutation,
        Err(crate::mutation_leases::MutationLeaseError::Busy) => {
            return Err(crate::routes::apps::app_mutation_busy_error(
                &state.db,
                app.id,
                "custom_domain_remove",
                &resources,
            )
            .await);
        }
        Err(_) => return Err(internal_error()),
    };
    // cap#427 (D5): every post-claim error return below is settled before
    // its response leaves — the claimed set includes the cross-app
    // `edge_config` fence every deployment apply needs, so one unsettled
    // return would block apply for UNRELATED apps until `reclaim_after`.
    // verify_challenge is the reference exemplar for each arm treatment.
    let edge_config_generation =
        match mutation.resource_generation(&crate::mutation_leases::ResourceFence::edge_config()) {
            Some(generation) => generation,
            None => {
                // The generation read sits BEFORE db.begin, so there is no
                // lane to roll back — release the claimed rows directly.
                release_mutation(&state, &mut mutation, app.id).await?;
                return Err(internal_error());
            }
        };
    let mut app_lane = match state.db.begin().await {
        Ok(lane) => lane,
        Err(_) => {
            // No lane exists yet: release without a rollback.
            release_mutation(&state, &mut mutation, app.id).await?;
            return Err(internal_error());
        }
    };
    if crate::entitlements::lock_org_entitlement_lane(&mut app_lane, auth.org_id)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }
    if crate::deploy::lock_app_deployment_lane(&mut app_lane, app.id)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }
    let current_role = match crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut app_lane,
        auth.org_id,
        auth.user_id,
    )
    .await
    {
        Ok(role) => role,
        Err(response) => {
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err(response);
        }
    };
    if let Err(response) = crate::auth::scopes::require_admin_role(current_role) {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(response);
    }
    let current: bool = match sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM apps
              WHERE id = $1
                AND org_id = $2
                AND status <> 'deleting'::app_status_enum
                AND custom_domain = $3
         )",
    )
    .bind(app.id)
    .bind(auth.org_id)
    .bind(&domain)
    .fetch_one(&mut *app_lane)
    .await
    {
        Ok(current) => current,
        Err(_) => {
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err(internal_error());
        }
    };
    if !current {
        mutation
            .finish_in_tx(&mut app_lane)
            .await
            .map_err(|_| internal_error())?;
        app_lane.commit().await.map_err(|_| internal_error())?;
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "custom domain authority changed"})),
        ));
    }

    // cap F1: a pending swap keeps the OUTGOING domain served. Removing
    // the app's (current) domain is an explicit user action that ends the
    // swap too: the outgoing markers go, their routes go with the removed
    // domain's, and their DNS records are cleaned like the current one's.
    // An outgoing-only domain cannot be removed directly — it is not the
    // app's domain (the `custom_domain = $3` authority check above refuses
    // it); removing the current domain or waiting for the swap to settle
    // ends its service.
    let swap_outgoing: Vec<String> = match sqlx::query_scalar(
        "SELECT outgoing_domain FROM custom_domain_swaps WHERE app_id = $1 ORDER BY outgoing_domain",
    )
    .bind(app.id)
    .fetch_all(&mut *app_lane)
    .await
    {
        Ok(outgoing) => outgoing,
        Err(_) => {
            // cap#427 D5-NEW (cap#436 addition): a Postgres-only read in
            // the lane — settle like every other staged read.
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err(internal_error());
        }
    };

    // cap#427 D1' site 1 (the current domain's DNS delete) and site 2
    // (the per-outgoing loop) carry verify_challenge's exact arm
    // treatment: renewal lost mid-DNS-write (a provider-only write — no
    // edge request was issued) quarantines the app-scoped fences,
    // releases the cross-app edge_config fence and rolls the lane back;
    // a provider-RETURNED failure (settled) releases every row.
    let dns_delete = match mutation
        .guard_provider(crate::dns::delete_dns_record(
            &state.db,
            &state.http_client,
            state.dns.as_ref(),
            app.id,
            &domain,
        ))
        .await
    {
        Ok(result) => result,
        Err(_) => {
            // Renewal lost mid-DNS-delete: the record deletion may still
            // land server-side, so the app's fences stay quarantined
            // (cap#422); no edge request was issued on this arm, so the
            // cross-app edge_config fence is released instead of idling
            // through the reclaim quarantine.
            quarantine_mutation_and_rollback_lane_releasing_edge_config(&mutation, app_lane)
                .await?;
            return Err(internal_error());
        }
    };
    if let Err(dns_error) = dns_delete {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(dns_error_response(dns_error));
    }

    for outgoing in &swap_outgoing {
        let dns_delete = match mutation
            .guard_provider(crate::dns::delete_dns_record(
                &state.db,
                &state.http_client,
                state.dns.as_ref(),
                app.id,
                outgoing,
            ))
            .await
        {
            Ok(result) => result,
            Err(_) => {
                // cap#427 D1' site 2 (an outgoing swap domain): the same
                // arm treatment as the current domain's guard above.
                quarantine_mutation_and_rollback_lane_releasing_edge_config(&mutation, app_lane)
                    .await?;
                return Err(internal_error());
            }
        };
        if let Err(dns_error) = dns_delete {
            release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
            return Err(dns_error_response(dns_error));
        }
    }

    let org_slug: String =
        match sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = $1")
            .bind(auth.org_id)
            .fetch_one(&state.db)
            .await
        {
            Ok(slug) => slug,
            Err(_) => {
                release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
                return Err(internal_error());
            }
        };
    let app_backend =
        match crate::edge::backend_name_for(&org_slug, &app.name, crate::edge::BackendTag::App) {
            Ok(backend) => backend,
            Err(e) => {
                release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": format!("invalid app name: {e}")})),
                ));
            }
        };
    let edge_config = crate::edge::EdgeRouteConfig::from_env();
    let mut route_pairs = vec![(app_backend.clone(), domain.clone())];
    for outgoing in &swap_outgoing {
        route_pairs.push((app_backend.clone(), outgoing.clone()));
    }
    // cap#427 D1' site 3 (D1'' rework): the route removal is a SHARED
    // edge write — the renewal-loss arm keeps EVERY claimed row
    // quarantined (the cap#422 edge-write arm), and so does the write
    // TIMEOUT: bounded_kube_write maps the 30 s client deadline to
    // ProviderWriteTimeout, an INDETERMINATE outcome (the server may
    // still apply the replacement), so an indeterminate write is
    // quarantined like a renewal loss. A confirmed rejection — every
    // other provider-RETURNED failure, settled — releases every row.
    let edge_removal = match mutation
        .guard_provider(crate::edge::remove_haproxy_routes(
            &state.kube_client,
            &state.db,
            &edge_config,
            Some(edge_config_generation),
            &route_pairs,
        ))
        .await
    {
        Ok(result) => result,
        Err(_) => {
            // Renewal lost mid-route-removal: the HAProxy write may still
            // land server-side, so the fences stay quarantined (cap#422)
            // — the shared edge_config fence included.
            quarantine_mutation_and_rollback_lane(&mutation, app_lane).await?;
            return Err(internal_error());
        }
    };
    if let Err(err) = &edge_removal {
        match err {
            crate::edge::EdgeRouteError::ProviderWriteTimeout => {
                // D1''(b): the Kubernetes write exceeded its client
                // deadline, so its outcome is indeterminate — the server
                // may still apply the replacement. Quarantine every
                // claimed row, the shared edge_config fence included,
                // exactly like a renewal loss, with the same 502 the
                // settled arm returns.
                quarantine_mutation_and_rollback_lane(&mutation, app_lane).await?;
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({"error": "edge route reconciliation failed"})),
                ));
            }
            _ => {
                // D1''(c): the provider RETURNED a settled failure —
                // release, with the same 502 (as built).
                release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({"error": "edge route reconciliation failed"})),
                ));
            }
        }
    }

    if sqlx::query("UPDATE apps SET custom_domain = NULL, updated_at = now() WHERE id = $1 AND custom_domain = $2")
        .bind(app.id)
        .bind(&domain)
        .execute(&mut *app_lane)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }

    // The swap markers die with the slot they were keeping warm.
    // cap#427 D5-NEW (cap#436 addition): a staged Postgres-only write in
    // the lane — settle like the UPDATE above it.
    if sqlx::query("DELETE FROM custom_domain_swaps WHERE app_id = $1")
        .bind(app.id)
        .execute(&mut *app_lane)
        .await
        .is_err()
    {
        release_mutation_and_rollback_lane(&state, &mut mutation, app.id, app_lane).await?;
        return Err(internal_error());
    }

    mutation
        .finish_in_tx(&mut app_lane)
        .await
        .map_err(|_| internal_error())?;
    app_lane.commit().await.map_err(|_| internal_error())?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
pub struct DomainResponse {
    pub platform_domain: String,
    pub tee_domain: Option<String>,
    pub custom_domain: Option<String>,
}

/// GET /apps/{name}/domain -- domain summary.
pub async fn get_domain(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
) -> Result<Json<DomainResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_read(&auth)?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| internal_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    Ok(Json(DomainResponse {
        platform_domain: app.domain,
        tee_domain: app.tee_domain,
        custom_domain: app.custom_domain,
    }))
}

async fn lookup_txt(name: &str) -> Result<Vec<String>, String> {
    // Test seam: hermetic tests pin the TXT answer for a name instead of
    // resolving live (the production path below is untouched). Keyed by
    // name so only the registering test's own lookups are affected.
    #[cfg(test)]
    {
        let map = TXT_TEST_ANSWERS.lock().expect("txt test answers lock");
        if let Some(values) = map.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()) {
            return Ok(values);
        }
    }
    // Use the system resolver if configured; otherwise fall back to public
    // resolvers (Cloudflare 1.1.1.1, Google 8.8.8.8). Either way the live
    // record is fetched fresh -- not from any operator-side cache.
    let resolver = match TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
        Ok(r) => r,
        Err(_) => TokioResolver::builder_with_config(
            ResolverConfig::udp_and_tcp(&CLOUDFLARE),
            TokioRuntimeProvider::default(),
        )
        .with_options(ResolverOpts::default())
        .build()
        .map_err(|e| e.to_string())?,
    };
    let response = match resolver.txt_lookup(name).await {
        Ok(response) => response,
        // A name with no TXT record yet is the ordinary "not published or
        // not propagated" case, not a resolver failure: report it as an
        // empty answer so verify refuses with the precise 412 instead of a
        // 502 the idempotency layer turns into `idempotency_recovery_required`.
        Err(e) => return absent_txt_or_lookup_error(e),
    };
    let mut out = Vec::new();
    for record in response.answers() {
        let RData::TXT(rdata) = &record.data else {
            continue;
        };
        for chunk in rdata.txt_data.iter() {
            if let Ok(s) = std::str::from_utf8(chunk) {
                out.push(s.to_string());
            }
        }
    }
    Ok(out)
}

/// Hermetic TXT answers for `lookup_txt` (tests only). Registered by
/// name so concurrent tests do not interfere; every entry must be
/// removed by the registering test before it returns.
#[cfg(test)]
static TXT_TEST_ANSWERS: std::sync::Mutex<Vec<(String, Vec<String>)>> =
    std::sync::Mutex::new(Vec::new());

/// NXDOMAIN and NODATA mean "no TXT record here" and become an empty answer;
/// every other resolver error (SERVFAIL, timeout, transport) stays a failure.
fn absent_txt_or_lookup_error(error: NetError) -> Result<Vec<String>, String> {
    let error = DnsLookupError::from(error);
    if error.is_record_absent() {
        Ok(Vec::new())
    } else {
        Err(error.into_message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_lookup_treats_absent_records_as_empty_and_failures_as_errors() {
        use hickory_resolver::net::{DnsError, NoRecords};
        use hickory_resolver::proto::op::{Query, ResponseCode};
        use hickory_resolver::proto::rr::{Name, RecordType};
        let query = Query::query(
            Name::from_ascii("_enclava-challenge.example.com.").unwrap(),
            RecordType::TXT,
        );
        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            let error = NetError::from(NoRecords::new(query.clone(), code));
            assert_eq!(absent_txt_or_lookup_error(error), Ok(Vec::new()));
        }
        for error in [
            NetError::from(NoRecords::new(query, ResponseCode::ServFail)),
            NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
            NetError::Timeout,
            NetError::NoConnections,
        ] {
            assert!(absent_txt_or_lookup_error(error).is_err());
        }
    }

    #[test]
    fn rejects_inside_platform_zone() {
        assert!(matches!(
            validate_custom_domain("foo.enclava.dev", "enclava.dev", "tee.enclava.dev"),
            Err(DomainError::InsidePlatformZone(_))
        ));
        assert!(matches!(
            validate_custom_domain("foo.tee.enclava.dev", "enclava.dev", "tee.enclava.dev"),
            Err(DomainError::InsidePlatformZone(_))
        ));
        assert!(matches!(
            validate_custom_domain("enclava.dev", "enclava.dev", "tee.enclava.dev"),
            Err(DomainError::InsidePlatformZone(_))
        ));
    }

    fn test_app(custom_domain: Option<&str>) -> App {
        let app_id = Uuid::new_v4();
        let mut app = crate::deployment_jobs::tests::test_app(Uuid::new_v4(), app_id);
        app.custom_domain = custom_domain.map(str::to_string);
        app
    }

    #[test]
    fn second_domain_is_refused_with_the_slot_occupied_shape() {
        // cap F1 (C6 i): the fixed-shape refusal — typed code, names the
        // current domain, says both honest ways forward and when the
        // replacement's certificate arrives. The app row is never touched:
        // the decision is made from the row alone, before any write.
        let app = test_app(Some("d1.example.com"));
        let refusal =
            custom_domain_slot_refusal(&app, "d2.example.com", false).expect("must refuse");
        let (status, body) = refusal;
        assert_eq!(status, StatusCode::CONFLICT);
        let body = body.0;
        assert_eq!(body["error"], "custom_domain_slot_occupied");
        assert_eq!(body["current_domain"], "d1.example.com");
        let message = body["message"].as_str().expect("message is a string");
        assert!(
            message.contains("d1.example.com"),
            "names the current domain: {message}"
        );
        assert!(message.contains("remove it first"), "{message}");
        assert!(message.contains("--replace"), "{message}");
        assert!(
            message.contains("the replacement's certificate arrives on the next deploy"),
            "{message}"
        );
    }

    #[test]
    fn slot_refusal_allows_the_current_domain_a_first_domain_and_replace() {
        // cap F1 (C4/C2): the current domain is the repair flow (no flag);
        // an empty slot always proceeds; --replace is the explicit swap.
        let occupied = test_app(Some("d1.example.com"));
        assert!(custom_domain_slot_refusal(&occupied, "d1.example.com", false).is_none());
        assert!(custom_domain_slot_refusal(&occupied, "d2.example.com", true).is_none());
        let empty = test_app(None);
        assert!(custom_domain_slot_refusal(&empty, "d2.example.com", false).is_none());
        assert!(custom_domain_slot_refusal(&empty, "d2.example.com", true).is_none());
    }

    #[test]
    fn verify_params_default_to_no_replace() {
        // The query parameter is additive: the pre-F1 wire shape (no
        // parameters) deserializes to the refusing behavior.
        assert!(
            !serde_json::from_str::<VerifyParams>("{}")
                .expect("empty object deserializes")
                .replace
        );
        assert!(
            serde_json::from_str::<VerifyParams>(r#"{"replace":true}"#)
                .expect("replace deserializes")
                .replace
        );
        assert!(
            !serde_json::from_str::<VerifyParams>(r#"{"replace":false}"#)
                .expect("explicit false deserializes")
                .replace
        );
    }

    #[test]
    fn accepts_third_party_domain() {
        let d =
            validate_custom_domain("app.example.com", "enclava.dev", "tee.enclava.dev").unwrap();
        assert_eq!(d, "app.example.com");
    }

    #[test]
    fn rejects_invalid_fqdn() {
        for bad in ["", "a..b.com", "App.Example.com", "xn--bad.com", "a b.com"] {
            assert!(
                matches!(
                    validate_custom_domain(bad, "enclava.dev", "tee.enclava.dev"),
                    Err(DomainError::InvalidDomain(_))
                ),
                "expected invalid for {bad:?}"
            );
        }
    }

    async fn insert_guard_app(pool: &sqlx::PgPool, status: &str) -> (Uuid, Uuid) {
        let (app, deployment_id, _, _) =
            crate::deployment_jobs::tests::insert_job_fixture(pool).await;
        sqlx::query("UPDATE deployments SET status = $2::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .bind(status)
            .execute(pool)
            .await
            .expect("set guard deployment phase");
        (app.org_id, app.id)
    }

    async fn guard_verdict(
        pool: &sqlx::PgPool,
        app_id: Uuid,
    ) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
        let mut tx = pool.begin().await.expect("begin guard transaction");
        ensure_no_apply_in_progress(&mut tx, app_id).await
    }

    #[tokio::test]
    async fn in_progress_apply_blocks_domain_verify() {
        // An 'applying' or 'watching' deployment means a workload mutation —
        // possibly a first-boot volume format — is live; verification must
        // conflict instead of restarting the pod mid-initialization.
        let pool = crate::test_support::database_test_pool().await;
        for status in ["applying", "watching"] {
            let (org_id, app_id) = insert_guard_app(&pool, status).await;
            let Err((code, _)) = guard_verdict(&pool, app_id).await else {
                panic!("{status} deployment must conflict with domain verify");
            };
            assert_eq!(code, StatusCode::CONFLICT);
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn queued_or_finished_apply_allows_domain_verify() {
        // 'pending' rows produced no provider objects (the predeploy path
        // still works) and terminal rows no longer mutate anything.
        let pool = crate::test_support::database_test_pool().await;
        for status in ["pending", "healthy", "failed"] {
            let (org_id, app_id) = insert_guard_app(&pool, status).await;
            guard_verdict(&pool, app_id)
                .await
                .unwrap_or_else(|_| panic!("{status} deployment must not block domain verify"));
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn other_apps_in_progress_apply_does_not_block_verify() {
        let pool = crate::test_support::database_test_pool().await;
        let (org_id, app_id) = insert_guard_app(&pool, "pending").await;
        let (other_org, _) = insert_guard_app(&pool, "watching").await;
        guard_verdict(&pool, app_id)
            .await
            .expect("unrelated app's in-progress apply must not block verify");
        sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
            .bind(org_id)
            .bind(other_org)
            .execute(&pool)
            .await
            .unwrap();
    }

    // --- cap#412: ACME delegation response shapes ---

    fn test_dns_config(zone: &str) -> crate::dns::DnsConfig {
        crate::dns::DnsConfig {
            cloudflare_api_token: "token".to_string(),
            cloudflare_api_base_url: "https://synthetic.invalid".to_string(),
            cloudflare_zone_id: None,
            cloudflare_zone_name: zone.to_string(),
            target: "192.0.2.10".to_string(),
            required: true,
        }
    }

    fn test_acme_config() -> crate::acme::AcmeConfig {
        crate::acme::AcmeConfig {
            directory_url: "https://synthetic.invalid/dir".to_string(),
            account_credentials_path: None,
            dns_propagation_wait: std::time::Duration::from_secs(30),
            dns_lookup_prefer_system: false,
            dns_lookup_timeout: None,
        }
    }

    #[test]
    fn acme_cname_fields_pair_by_zone_membership() {
        let dns = test_dns_config("managed.test");
        let acme = test_acme_config();
        let (name, target) = acme_cname_fields(Some(&dns), Some(&acme), "app.example.com");
        assert_eq!(name.as_deref(), Some("_acme-challenge.app.example.com"));
        assert_eq!(target.as_deref(), Some("app.example.com.acme.managed.test"));

        // In-zone domains (exact or suffix) need no delegation: null pair.
        for in_zone in ["managed.test", "app.managed.test"] {
            let (name, target) = acme_cname_fields(Some(&dns), Some(&acme), in_zone);
            assert!(name.is_none(), "{in_zone}");
            assert!(target.is_none(), "{in_zone}");
        }

        // No DNS provider configured: pair stays null (no certificate can
        // be issued there either).
        let (name, target) = acme_cname_fields(None, Some(&acme), "app.example.com");
        assert!(name.is_none());
        assert!(target.is_none());

        // Broker not configured (e.g. Caddy TLS-ALPN deployments): no
        // CNAME is demanded of the tenant even with managed DNS -- the
        // ownership TXT alone remains the proof, matching that mode's
        // certificate path, which never queries _acme-challenge.
        let (name, target) = acme_cname_fields(Some(&dns), None, "app.example.com");
        assert!(name.is_none(), "TLS-ALPN mode must not demand a CNAME");
        assert!(target.is_none());
    }

    #[test]
    fn delegation_targets_strip_dotted_zone_names() {
        // A zone configured with leading/trailing dots (tolerated by
        // manages_hostname) must still derive a publishable target.
        for zone in [".managed.test", "managed.test.", ".managed.test."] {
            let (name, target) = crate::acme::expected_acme_cname_pair("app.example.com", zone);
            assert_eq!(name, "_acme-challenge.app.example.com", "{zone}");
            assert_eq!(target, "app.example.com.acme.managed.test", "{zone}");
            assert!(!target.contains(".."), "{zone}");
        }
    }

    #[test]
    fn challenge_response_serializes_the_delegation_pair_as_null_in_zone() {
        let dns = test_dns_config("managed.test");
        let acme = test_acme_config();
        let in_zone = ChallengeResponse {
            domain: "app.managed.test".to_string(),
            txt_record_name: "_enclava-challenge.app.managed.test".to_string(),
            txt_record_value: "enclava-domain-verification=tok".to_string(),
            acme_cname_name: acme_cname_fields(Some(&dns), Some(&acme), "app.managed.test").0,
            acme_cname_target: acme_cname_fields(Some(&dns), Some(&acme), "app.managed.test").1,
            expires_at: Utc::now(),
            instructions: "publish".to_string(),
        };
        let value = serde_json::to_value(&in_zone).unwrap();
        // Keys are always present; in-zone values are null, not omitted.
        assert_eq!(value["acme_cname_name"], serde_json::json!(null));
        assert_eq!(value["acme_cname_target"], serde_json::json!(null));

        let (name, target) = acme_cname_fields(Some(&dns), Some(&acme), "app.example.com");
        let out_zone = ChallengeResponse {
            domain: "app.example.com".to_string(),
            txt_record_name: "_enclava-challenge.app.example.com".to_string(),
            txt_record_value: "enclava-domain-verification=tok".to_string(),
            acme_cname_name: name.clone(),
            acme_cname_target: target.clone(),
            expires_at: Utc::now(),
            instructions: "publish".to_string(),
        };
        let value = serde_json::to_value(&out_zone).unwrap();
        assert_eq!(
            value["acme_cname_name"],
            serde_json::json!(*name.as_deref().unwrap())
        );
        assert_eq!(
            value["acme_cname_target"],
            serde_json::json!(*target.as_deref().unwrap())
        );
    }

    #[test]
    fn delegation_missing_response_carries_the_actionable_pair() {
        let (status, Json(body)) = delegation_missing_response(
            "_acme-challenge.app.example.com",
            "app.example.com.acme.managed.test",
        );
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"], serde_json::json!("acme_delegation_missing"));
        assert_eq!(
            body["acme_cname_name"],
            serde_json::json!("_acme-challenge.app.example.com")
        );
        assert_eq!(
            body["acme_cname_target"],
            serde_json::json!("app.example.com.acme.managed.test")
        );
        // Bounded shape: no detail/reason fields ever.
        let serialized = body.to_string();
        assert!(!serialized.contains("detail"));
        assert!(!serialized.contains("reason"));
    }

    // The verify receipt's ingress_ready contract (review MUST-FIX 2):
    // fail closed on every probe shape but a positively settled rollout,
    // including a probe that exceeds its bound. Run with
    // --test-threads=1 (the repo's ci.yml convention for DB-backed
    // suites; these are pure but keep the convention).
    #[tokio::test]
    async fn ingress_ready_is_true_only_for_a_settled_rollout() {
        use crate::deploy::DeployError;

        let settled = std::future::ready(Ok(Some(true)));
        assert!(ingress_ready_from_probe(settled, VERIFY_ROLLOUT_PROBE_BOUND).await);

        for not_ready in [
            std::future::ready(Ok(Some(false))),
            std::future::ready(Ok(None)),
            std::future::ready(Err(DeployError::MissingAttestationConfig)),
        ] {
            assert!(
                !ingress_ready_from_probe(not_ready, VERIFY_ROLLOUT_PROBE_BOUND).await,
                "unsettled / missing / errored probes must read not-ready"
            );
        }

        // A probe that never resolves is cut off by the bound: not-ready,
        // and the helper returns within it.
        let hung = tokio::time::timeout(
            VERIFY_ROLLOUT_PROBE_BOUND + std::time::Duration::from_secs(5),
            ingress_ready_from_probe(std::future::pending(), std::time::Duration::from_millis(20)),
        )
        .await
        .expect("the bound cuts the hung probe off");
        assert!(!hung);
    }

    /// cap#422: the NotFound classifier that separates "app not deployed"
    /// (skip the route publish, first-verification rule) from real backend
    /// failures.
    fn kube_err(code: u16, reason: &str) -> crate::edge::EdgeRouteError {
        crate::edge::EdgeRouteError::Kube(kube::Error::Api(Box::new(kube::core::Status {
            code,
            reason: reason.to_string(),
            message: "test".to_string(),
            ..Default::default()
        })))
    }

    #[test]
    fn is_kube_not_found_separates_missing_from_other_backend_errors() {
        let not_found = kube_err(404, "NotFound");
        assert!(crate::edge::is_kube_not_found(&not_found));
        let forbidden = kube_err(403, "Forbidden");
        assert!(!crate::edge::is_kube_not_found(&forbidden));
        // A database error must never read as NotFound.
        let database = crate::edge::EdgeRouteError::Database(sqlx::Error::RowNotFound);
        assert!(!crate::edge::is_kube_not_found(&database));
    }

    /// cap#422: the same-domain re-verification decision — a resolved
    /// backend deploys the route, Kubernetes NotFound skips the publish
    /// (the first-verification rule), every other backend error is a
    /// typed failure, never a bare 500.
    #[test]
    fn same_domain_backend_verdict_deploys_skips_or_fails() {
        assert_eq!(
            same_domain_backend_verdict(&Ok("10.0.0.1:443".to_string())),
            SameDomainBackend::Deployed
        );
        assert_eq!(
            same_domain_backend_verdict(&Err(kube_err(404, "NotFound"))),
            SameDomainBackend::NotDeployed
        );
        for other in [
            kube_err(403, "Forbidden"),
            kube_err(500, "InternalError"),
            crate::edge::EdgeRouteError::Database(sqlx::Error::RowNotFound),
        ] {
            assert_eq!(
                same_domain_backend_verdict(&Err(other)),
                SameDomainBackend::Unavailable,
                "only Kubernetes NotFound may skip the route publish"
            );
        }
    }

    /// cap#422: the error-path release — `release_mutation_and_rollback_lane`
    /// — must BOTH discard the lane's staged business writes (the pre-fix
    /// code dropped the lane uncommitted: no proof timestamp, no domain
    /// assignment may survive a failed verify) AND clear the claimed lease
    /// rows (the bug: stranded leases reported
    /// `idempotency_request_in_progress` until `reclaim_after`).
    #[sqlx::test]
    async fn release_rolls_back_staged_writes_and_clears_claimed_rows(pool: sqlx::PgPool) {
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        // Reuse the deployment-jobs fixture for a schema-accurate app row.
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let app_id = app.id;
        let domain = "release-test.example.com";
        let operation_id = Uuid::new_v4();
        let resources = vec![
            crate::mutation_leases::ResourceFence::dns(domain),
            crate::mutation_leases::ResourceFence::edge(domain),
            crate::mutation_leases::ResourceFence::edge_config(),
            crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
        ];
        let mut mutation = crate::mutation_leases::claim(
            &state,
            app_id,
            crate::mutation_leases::CUSTOM_DOMAIN_SET_OPERATION,
            operation_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim the domain mutation");
        // Verify the rows are owned before the release (the claim owns one
        // row per fence: dns_hostname, edge_route, edge_config and the
        // namespace fence).
        let owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_one(&pool)
        .await
        .expect("count owned rows");
        assert!(owned >= 4, "the claim must own the fence rows first");
        let mut lane = state.db.begin().await.expect("begin lane");
        crate::entitlements::lock_org_entitlement_lane(&mut lane, app.org_id)
            .await
            .expect("lock entitlement lane");
        crate::deploy::lock_app_deployment_lane(&mut lane, app_id)
            .await
            .expect("lock deployment lane");
        // Stage a business write in the lane, exactly as verify_challenge
        // does before its provider calls (the proof UPDATE, the apps
        // assignment UPDATE).
        sqlx::query("UPDATE apps SET custom_domain = $1, updated_at = now() WHERE id = $2")
            .bind("staged.example.com")
            .bind(app_id)
            .execute(&mut *lane)
            .await
            .expect("stage the domain assignment");
        release_mutation_and_rollback_lane(&state, &mut mutation, app_id, lane)
            .await
            .expect("release on the error path");
        // The staged write is rolled back, not committed by the release.
        let staged: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(
            staged, None,
            "no staged business write survives the release"
        );
        let still_owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_one(&pool)
        .await
        .expect("count owned rows after release");
        assert_eq!(still_owned, 0, "no fence rows remain owned after release");
        let app_lease_free: bool = sqlx::query_scalar(
            "SELECT owner_token IS NULL FROM app_mutation_leases WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read the app mutation lease");
        assert!(app_lease_free, "the app mutation lease is released too");
    }

    /// cap#422: a statement that ABORTS the lane must not block the
    /// release — `finish_in_tx` cannot run inside an aborted transaction,
    /// so the release rolls the lane back and finishes in its own.
    #[sqlx::test]
    async fn release_survives_an_aborted_lane(pool: sqlx::PgPool) {
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        // Reuse the deployment-jobs fixture for a schema-accurate app row.
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let app_id = app.id;
        let domain = "aborted-lane.example.com";
        let operation_id = Uuid::new_v4();
        let resources = vec![
            crate::mutation_leases::ResourceFence::dns(domain),
            crate::mutation_leases::ResourceFence::edge(domain),
            crate::mutation_leases::ResourceFence::edge_config(),
            crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
        ];
        let mut mutation = crate::mutation_leases::claim(
            &state,
            app_id,
            crate::mutation_leases::CUSTOM_DOMAIN_SET_OPERATION,
            operation_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim the domain mutation");
        let owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_one(&pool)
        .await
        .expect("count owned rows");
        assert!(owned >= 4, "the claim must own the fence rows first");
        let mut lane = state.db.begin().await.expect("begin lane");
        crate::entitlements::lock_org_entitlement_lane(&mut lane, app.org_id)
            .await
            .expect("lock entitlement lane");
        crate::deploy::lock_app_deployment_lane(&mut lane, app_id)
            .await
            .expect("lock deployment lane");
        // A failing statement puts the transaction into the aborted state:
        // every later query on it would fail, so finish_in_tx could not
        // release the leases inside it.
        let aborted = sqlx::query("SELECT 1/0").execute(&mut *lane).await;
        assert!(aborted.is_err(), "1/0 must abort the lane");
        release_mutation_and_rollback_lane(&state, &mut mutation, app_id, lane)
            .await
            .expect("release on the aborted-lane error path");
        let still_owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_one(&pool)
        .await
        .expect("count owned rows after release");
        assert_eq!(still_owned, 0, "the leases are released despite the abort");
        let app_lease_free: bool = sqlx::query_scalar(
            "SELECT owner_token IS NULL FROM app_mutation_leases WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read the app mutation lease");
        assert!(app_lease_free, "the app mutation lease is released too");
    }

    /// cap#422: renewal lost mid-provider-call — the provider write's
    /// outcome is UNRESOLVED, so the fences must stay quarantined until
    /// reclaim (RECLAIM_QUARANTINE_SECONDS) instead of being released
    /// while a Kubernetes/DNS request can still land server-side. The
    /// staged business writes are still rolled back.
    /// cap#422 R2 round 4 (review 4703156939): renewal lost mid
    /// tenant-ingress reapply, on the REAL verify path. The tenant-ingress
    /// write is the APP's OWN ConfigMap (deploy.rs:6961-6962: SSA-applied
    /// in the app's namespace) plus its StatefulSet restart annotation --
    /// not edge state; the shared route publish starts only after that
    /// step returns (domains.rs:1064-1079). So this arm releases the
    /// cross-app edge_config fence while the app-scoped ones (its
    /// namespace, dns/edge for BOTH the old and the new domain) stay
    /// quarantined until reclaim_after.
    #[sqlx::test]
    async fn tenant_ingress_renewal_loss_releases_the_cross_app_fence(pool: sqlx::PgPool) {
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let (kube, _kube_task, writes_in_flight) =
            hanging_ingress_kube(&app.name, "", FakeKubeWrite::Hang).await;
        state.kube_client = kube;

        let old_domain = "tenant-ingress-old.example-test.com";
        let domain = "tenant-ingress-new.example-test.com";
        // A CHANGED domain: the restart-admission engine is Some (its
        // kube gate passes against the fake), and the re-verify reaches
        // the tenant-ingress reapply.
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(old_domain)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app to the old domain");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'ingress-loss tester')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("insert the verifying user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("insert the owner membership");
        let token = "tenant-ingress-loss-token";
        let challenge_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
        )
        .bind(challenge_id)
        .bind(app.id)
        .bind(domain)
        .bind(token)
        .execute(&pool)
        .await
        .expect("insert the domain challenge");
        let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
        TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
            txt_name.clone(),
            vec![format!("enclava-domain-verification={token}")],
        ));

        let auth = AuthContext {
            user_id,
            org_id: app.org_id,
            org_name: format!("durable-{}", app.org_id),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };
        let app_name = app.name.clone();
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            crate::routes::domains::verify_challenge(
                auth,
                State(task_state),
                Path((app_name, domain.to_string())),
                // cap F1: the app already serves a different custom domain,
                // so the domain change rides the explicit replacement
                // consent — the silent replace this row removed.
                axum::extract::Query(crate::routes::domains::VerifyParams { replace: true }),
            )
            .await
        });

        // Wait for the handler to claim the mutation (it then runs the
        // DNS-tracking write, passes admission against the fake kube, and
        // hangs in the tenant-ingress ConfigMap apply).
        let claim_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut task = task;
        loop {
            tokio::select! {
                settled = &mut task => {
                    panic!("the verify settled before the renewal loss: {settled:?}");
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            let claimed: bool = sqlx::query_scalar(
                "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE app_id = $1",
            )
            .bind(app.id)
            .fetch_optional(&pool)
            .await
            .expect("poll the app mutation lease")
            .unwrap_or(false);
            if claimed {
                break;
            }
            assert!(
                std::time::Instant::now() < claim_deadline,
                "the verify never claimed the mutation"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // PROVE the tenant-ingress write is in flight before the renewal
        // is lost (review 4703559887): wait for the fake's ConfigMap
        // write counter, so the loss cannot fire during an earlier step.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < write_deadline,
                "the tenant-ingress ConfigMap write never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // Block the heartbeat's renewal on the app lease row past the 2s
        // test renew timeout while the ConfigMap apply is in flight.
        {
            let mut renewal_blocker = pool.begin().await.expect("begin the renewal blocker");
            sqlx::query("UPDATE app_mutation_leases SET updated_at = updated_at WHERE app_id = $1")
                .bind(app.id)
                .execute(&mut *renewal_blocker)
                .await
                .expect("lock the app mutation lease row");
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            renewal_blocker
                .rollback()
                .await
                .expect("release the renewal blocker");
        }

        // The guard aborted (renewal lost mid-tenant-ingress) and the arm
        // ran. The join is deadline-bounded.
        let response = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the verify must settle within the test deadline")
            .expect("the verify task must join")
            .expect_err("the renewal loss must fail the verify");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);

        // The lane rolled back: the staged verified_at write is gone.
        let verified_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT verified_at FROM custom_domain_challenges WHERE id = $1")
                .bind(challenge_id)
                .fetch_one(&pool)
                .await
                .expect("read the challenge row");
        assert!(
            verified_at.is_none(),
            "the staged verified_at write must roll back with the lane"
        );
        // cap#427 D3': pin that the settlement arm fired inside the
        // mid-write window this test claims to exercise. The fake's
        // counter is monotonic (fetch_add on accept, never decremented
        // — the write never completes), so a zero here means a
        // DIFFERENT arm settled, not a timing miss.
        assert!(
            writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the settlement arm must fire inside the mid-write window the test claims to exercise"
        );

        // The APP-SCOPED fences stay quarantined until reclaim_after: the
        // app's own namespace and dns/edge for BOTH the old and the new
        // domain (the uncertain ConfigMap write and the old domain's
        // cleanup are exactly what they guard).
        for (scope, key) in [
            ("kubernetes_namespace", app.namespace.clone()),
            ("dns_hostname", old_domain.to_string()),
            ("edge_route", old_domain.to_string()),
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
        ] {
            let owner: Option<Uuid> = sqlx::query_scalar(
                "SELECT owner_token FROM external_resource_mutation_leases
                  WHERE resource_scope = $1 AND resource_key = $2",
            )
            .bind(scope)
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|_| panic!("read the {scope}/{key} fence row"));
            assert!(
                owner.is_some(),
                "{scope}/{key} must stay quarantined until reclaim_after"
            );
        }

        // THE ROUND-4 PROPERTY: the tenant-ingress write is app-scoped
        // state, so the cross-app edge_config fence is RELEASED here too.
        let edge_owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .fetch_one(&pool)
        .await
        .expect("read the edge_config fence row");
        assert!(
            edge_owner.is_none(),
            "the cross-app edge_config fence must be released after the tenant-ingress renewal loss"
        );
        match crate::mutation_leases::claim_resources(
            &state,
            "deployment-apply-test",
            Uuid::new_v4(),
            vec![crate::mutation_leases::ResourceFence::edge_config()],
        )
        .await
        {
            Ok(_lease) => {}
            Err(error) => panic!(
                "an unrelated app's deployment apply must be able to claim edge_config now: {error}"
            ),
        }

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    /// cap#422 R2 round 4 (review 4703157106): the EDGE-WRITE arm —
    /// renewal lost mid HAProxy route PUBLISH, on the REAL verify path.
    /// The route publish writes the SHARED edge config (the edge
    /// namespace's HAProxy ConfigMap); the request is in flight when the
    /// renewal dies, and a freed edge_config fence would let an unrelated
    /// deployment's reconcile claim the next generation and adopt the
    /// post-write config as its base — so THIS arm keeps the full
    /// quarantine, edge_config included, and an unrelated deployment
    /// apply requeues instead of proceeding.
    #[sqlx::test]
    async fn route_publish_renewal_loss_keeps_the_shared_edge_fence(pool: sqlx::PgPool) {
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let (kube, _kube_task, writes_in_flight) =
            hanging_ingress_kube(&app.name, "", FakeKubeWrite::Hang).await;
        state.kube_client = kube;
        let domain = "route-publish-loss.example-test.com";
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(domain)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app to the same domain");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'publish-loss tester')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("insert the verifying user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("insert the owner membership");
        let token = "route-publish-loss-token";
        let challenge_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
        )
        .bind(challenge_id)
        .bind(app.id)
        .bind(domain)
        .bind(token)
        .execute(&pool)
        .await
        .expect("insert the domain challenge");
        let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
        TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
            txt_name.clone(),
            vec![format!("enclava-domain-verification={token}")],
        ));

        let auth = AuthContext {
            user_id,
            org_id: app.org_id,
            org_name: format!("durable-{}", app.org_id),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };
        let app_name = app.name.clone();
        let task_state = state.clone();
        let mut task = tokio::spawn(async move {
            crate::routes::domains::verify_challenge(
                auth,
                State(task_state),
                Path((app_name, domain.to_string())),
                axum::extract::Query(Default::default()),
            )
            .await
        });

        // Wait for the claim; the handler then runs the DNS-tracking
        // write, resolves the app Service against the fake (Deployed) and
        // hangs inside the route publish's edge ConfigMap write.
        let claim_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            tokio::select! {
                settled = &mut task => {
                    panic!("the verify settled before the renewal loss: {settled:?}");
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            let claimed: bool = sqlx::query_scalar(
                "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE app_id = $1",
            )
            .bind(app.id)
            .fetch_optional(&pool)
            .await
            .expect("poll the app mutation lease")
            .unwrap_or(false);
            if claimed {
                break;
            }
            assert!(
                std::time::Instant::now() < claim_deadline,
                "the verify never claimed the mutation"
            );
        }

        // PROVE the edge write is in flight before the renewal is lost
        // (review 4703559887): wait for the fake's ConfigMap write
        // counter, so the loss cannot fire during an earlier step.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < write_deadline,
                "the edge ConfigMap write never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // Block the heartbeat's renewal past the 2s test renew timeout
        // while the edge ConfigMap write is in flight.
        {
            let mut renewal_blocker = pool.begin().await.expect("begin the renewal blocker");
            sqlx::query("UPDATE app_mutation_leases SET updated_at = updated_at WHERE app_id = $1")
                .bind(app.id)
                .execute(&mut *renewal_blocker)
                .await
                .expect("lock the app mutation lease row");
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            renewal_blocker
                .rollback()
                .await
                .expect("release the renewal blocker");
        }

        let response = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the verify must settle within the test deadline")
            .expect("the verify task must join")
            .expect_err("the renewal loss must fail the verify");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);

        // The lane rolled back: the staged verified_at write is gone.
        let verified_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT verified_at FROM custom_domain_challenges WHERE id = $1")
                .bind(challenge_id)
                .fetch_one(&pool)
                .await
                .expect("read the challenge row");
        assert!(
            verified_at.is_none(),
            "the staged verified_at write must roll back with the lane"
        );
        // cap#427 D3': pin that the settlement arm fired inside the
        // mid-write window this test claims to exercise. The fake's
        // counter is monotonic (fetch_add on accept, never decremented
        // — the write never completes), so a zero here means a
        // DIFFERENT arm settled, not a timing miss.
        assert!(
            writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the settlement arm must fire inside the mid-write window the test claims to exercise"
        );

        // THE ROUND-4 KEEP PROPERTY: the edge write is in flight, so the
        // cross-app edge_config fence STAYS quarantined until
        // reclaim_after — an unrelated deployment apply must NOT be able
        // to claim it (it requeues, exactly as deployment apply does
        // against a held fence).
        let edge_owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .fetch_one(&pool)
        .await
        .expect("read the edge_config fence row");
        assert!(
            edge_owner.is_some(),
            "the edge_config fence must stay quarantined while the route publish is unresolved"
        );
        match crate::mutation_leases::claim_resources(
            &state,
            "deployment-apply-test",
            Uuid::new_v4(),
            vec![crate::mutation_leases::ResourceFence::edge_config()],
        )
        .await
        {
            Ok(_lease) => panic!(
                "an unrelated deployment apply must NOT claim edge_config while the route publish is unresolved"
            ),
            Err(crate::mutation_leases::MutationLeaseError::Busy) => {}
            Err(error) => panic!("the unrelated claim should be Busy, got {error}"),
        }

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    /// cap#422 R2 round 3: the EDGE-WRITE arms keep the full quarantine —
    /// an in-flight ConfigMap write can still land, and a freed
    /// edge_config fence would let an unrelated deployment's reconcile
    /// adopt the post-write config as its base (review 4702593725). The
    /// plain helper leaves every claimed row quarantined, edge_config
    /// included.
    #[sqlx::test]
    async fn edge_write_quarantine_keeps_the_shared_edge_config_fence(pool: sqlx::PgPool) {
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let domain = "edge-quarantine.example.com";
        let operation_id = Uuid::new_v4();
        let resources = vec![
            crate::mutation_leases::ResourceFence::dns(domain),
            crate::mutation_leases::ResourceFence::edge(domain),
            crate::mutation_leases::ResourceFence::edge_config(),
            crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
        ];
        let mutation = crate::mutation_leases::claim(
            &state,
            app.id,
            crate::mutation_leases::CUSTOM_DOMAIN_SET_OPERATION,
            operation_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim the domain mutation");
        let mut lane = state.db.begin().await.expect("begin lane");
        crate::entitlements::lock_org_entitlement_lane(&mut lane, app.org_id)
            .await
            .expect("lock entitlement lane");
        crate::deploy::lock_app_deployment_lane(&mut lane, app.id)
            .await
            .expect("lock deployment lane");
        quarantine_mutation_and_rollback_lane(&mutation, lane)
            .await
            .expect("roll the lane back on the edge-write arm");
        drop(mutation);
        let still_owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_one(&pool)
        .await
        .expect("count owned rows after quarantine");
        assert_eq!(
            still_owned, 4,
            "every fence stays quarantined on an edge-write arm, edge_config included"
        );
    }

    /// cap#507 V2 (one regression test per route-publish arm): the
    /// same-domain re-verification's route-publish write exceeds its
    /// CLIENT deadline with the lease renewal HEALTHY — no renewal
    /// blocker is ever taken, so bounded_kube_write maps the 30 s write
    /// deadline to ProviderWriteTimeout, an INDETERMINATE outcome (the
    /// server may still apply the HAProxy replacement). The arm
    /// quarantines like a renewal loss — FULL quarantine, the shared
    /// edge_config fence included — and returns the SAME 500 body and
    /// status the arm returned before the fix. RED pre-fix: the arm
    /// RELEASED every fence on the timeout (an in-flight edge write is
    /// exactly what must never be released).
    #[sqlx::test]
    async fn route_publish_write_timeout_quarantines_every_fence(pool: sqlx::PgPool) {
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let (kube, _kube_task, writes_in_flight) =
            hanging_ingress_kube(&app.name, "", FakeKubeWrite::Hang).await;
        state.kube_client = kube;
        let domain = "publish-timeout.example-test.com";
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(domain)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app to the same domain");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'publish-timeout tester')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("insert the verifying user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("insert the owner membership");
        let token = "publish-timeout-token";
        let challenge_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
        )
        .bind(challenge_id)
        .bind(app.id)
        .bind(domain)
        .bind(token)
        .execute(&pool)
        .await
        .expect("insert the domain challenge");
        let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
        TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
            txt_name.clone(),
            vec![format!("enclava-domain-verification={token}")],
        ));

        let auth = AuthContext {
            user_id,
            org_id: app.org_id,
            org_name: format!("publish-timeout-{}", app.org_id),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };
        let app_name = app.name.clone();
        let task_state = state.clone();
        let mut task = tokio::spawn(async move {
            crate::routes::domains::verify_challenge(
                auth,
                State(task_state),
                Path((app_name, domain.to_string())),
                axum::extract::Query(Default::default()),
            )
            .await
        });

        // PROVE the edge ConfigMap write is in flight: the fake's counter
        // counts the hanging write, and no renewal blocker is ever taken —
        // the heartbeat renewal keeps succeeding on its own schedule while
        // the write hangs, so it is the WRITE'S OWN 30 s client deadline
        // that fires (bounded_kube_write -> ProviderWriteTimeout), never
        // the guard. A verify that settles before the write means a
        // DIFFERENT arm ran — fail with its exact response.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            tokio::select! {
                settled = &mut task => {
                    panic!("the verify settled before the edge write: {settled:?}");
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            if writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < write_deadline,
                "the edge ConfigMap write never started"
            );
        }

        // 30 s + margin: the write's own deadline fires while the renewal
        // stays healthy.
        let response = tokio::time::timeout(std::time::Duration::from_secs(50), task)
            .await
            .expect("the verify must settle within the test deadline")
            .expect("the verify task must join")
            .expect_err("the write timeout must fail the verify");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            serde_json::to_string(&*response.1).expect("serialize the 500 body"),
            r#"{"error":"haproxy update: Kubernetes HAProxy mutation exceeded its 30 second deadline"}"#
        );

        // The lane rolled back: the staged verified_at write is gone.
        let verified_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT verified_at FROM custom_domain_challenges WHERE id = $1")
                .bind(challenge_id)
                .fetch_one(&pool)
                .await
                .expect("read the challenge row");
        assert!(
            verified_at.is_none(),
            "the staged verified_at write must roll back with the lane"
        );
        // cap#427 D3': pin that the settlement arm fired inside the
        // mid-write window this test claims to exercise. The fake's
        // counter is monotonic (fetch_add on accept, never decremented —
        // the write never completes), so a zero here means a DIFFERENT
        // arm settled, not a timing miss.
        assert!(
            writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the settlement arm must fire inside the mid-write window the test claims to exercise"
        );

        // THE cap#507 PROPERTY: an indeterminate write is quarantined
        // like a renewal loss — EVERY claimed fence stays until
        // reclaim_after, the shared edge_config fence included.
        for (scope, key) in [
            ("kubernetes_namespace", app.namespace.clone()),
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_some(), "{scope}/{key} must stay quarantined");
        }

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    /// cap#507 V2 (the SECOND route-publish arm — the domain-change /
    /// first-verification arm reached after the tenant-ingress reapply
    /// schedules the restart): the shared edge config write exceeds its
    /// CLIENT deadline with the lease renewal HEALTHY, so the arm
    /// quarantines like a renewal loss — FULL quarantine, edge_config
    /// included — and returns the SAME 500 body and status as before.
    /// The fake's HangEdgeOnly shape answers the app's own tenant-ingress
    /// SSA write (its request echoed back, stamped generation annotation
    /// included) so the reapply completes and the hang is exactly the
    /// shared edge write. RED pre-fix: the arm RELEASED every fence on
    /// the timeout.
    #[sqlx::test]
    async fn domain_change_route_publish_write_timeout_quarantines_every_fence(pool: sqlx::PgPool) {
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let (kube, _kube_task, writes_in_flight) =
            hanging_ingress_kube(&app.name, "", FakeKubeWrite::HangEdgeOnly).await;
        state.kube_client = kube;
        let old_domain = "publish-timeout-old.example-test.com";
        let domain = "publish-timeout-new.example-test.com";
        // A CHANGED domain: the restart-admission engine is Some (its
        // kube gate passes against the fake), the tenant-ingress reapply
        // completes (answered write), and the arm reached is the SECOND
        // route-publish site.
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(old_domain)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app to the old domain");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'swap-timeout tester')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("insert the verifying user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("insert the owner membership");
        let token = "swap-timeout-token";
        let challenge_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
        )
        .bind(challenge_id)
        .bind(app.id)
        .bind(domain)
        .bind(token)
        .execute(&pool)
        .await
        .expect("insert the domain challenge");
        let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
        TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
            txt_name.clone(),
            vec![format!("enclava-domain-verification={token}")],
        ));

        let auth = AuthContext {
            user_id,
            org_id: app.org_id,
            org_name: format!("swap-timeout-{}", app.org_id),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };
        let app_name = app.name.clone();
        let task_state = state.clone();
        let mut task = tokio::spawn(async move {
            crate::routes::domains::verify_challenge(
                auth,
                State(task_state),
                Path((app_name, domain.to_string())),
                axum::extract::Query(VerifyParams { replace: true }),
            )
            .await
        });

        // PROVE the shared edge write is in flight (the counter counts
        // exactly the hanging tenant-envoy writes) with the renewal
        // healthy — the write's own 30 s deadline is what fires. A verify
        // that settles before the write means a DIFFERENT arm ran — fail
        // with its exact response.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
        loop {
            tokio::select! {
                settled = &mut task => {
                    panic!("the verify settled before the edge write: {settled:?}");
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            if writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < write_deadline,
                "the shared edge ConfigMap write never started"
            );
        }

        let response = tokio::time::timeout(std::time::Duration::from_secs(50), task)
            .await
            .expect("the verify must settle within the test deadline")
            .expect("the verify task must join")
            .expect_err("the write timeout must fail the verify");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            serde_json::to_string(&*response.1).expect("serialize the 500 body"),
            r#"{"error":"haproxy update: Kubernetes HAProxy mutation exceeded its 30 second deadline"}"#
        );

        // The lane rolled back: the staged verified_at write is gone.
        let verified_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT verified_at FROM custom_domain_challenges WHERE id = $1")
                .bind(challenge_id)
                .fetch_one(&pool)
                .await
                .expect("read the challenge row");
        assert!(
            verified_at.is_none(),
            "the staged verified_at write must roll back with the lane"
        );
        // cap#427 D3': the settlement arm fired inside the mid-write
        // window this test claims to exercise.
        assert!(
            writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the settlement arm must fire inside the mid-write window the test claims to exercise"
        );

        // THE cap#507 PROPERTY: full quarantine — the app-scoped fences
        // for BOTH domains plus the shared edge_config fence stay
        // quarantined until reclaim_after.
        for (scope, key) in [
            ("kubernetes_namespace", app.namespace.clone()),
            ("dns_hostname", old_domain.to_string()),
            ("edge_route", old_domain.to_string()),
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_some(), "{scope}/{key} must stay quarantined");
        }

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    /// What the fake does with a ConfigMap WRITE: hold the connection
    /// open forever (the hanging-rewrite default, for the renewal-loss
    /// arms) or answer HTTP 500 (the settled provider-error arm).
    /// HangEdgeOnly (cap#507) hangs only the SHARED edge config write
    /// (the tenant-envoy namespace) and answers the app's own
    /// tenant-ingress SSA write by echoing its request back as the
    /// applied object.
    #[derive(Clone, Copy)]
    enum FakeKubeWrite {
        Hang,
        Error500,
        HangEdgeOnly,
    }

    /// A minimal kube API stand-in for driving the REAL verify path past
    /// the restart-admission gate and INTO a provider call (round 4): the
    /// StatefulSet GET answers 200 (admission verdict: Ready), the PVC
    /// list answers empty, and the tenant-ingress ConfigMap apply is
    /// never answered -- the provider future hangs mid-write, exactly
    /// where a lost renewal must abort it. `edge_config_extra` is served
    /// as extra content of the shared edge ConfigMap (the remove path
    /// only writes when a route to remove exists); `write_behavior`
    /// picks the hanging default or a settled 500.
    #[allow(clippy::type_complexity)]
    async fn hanging_ingress_kube(
        workload: &str,
        edge_config_extra: &str,
        write_behavior: FakeKubeWrite,
    ) -> (
        kube::Client,
        tokio::task::JoinHandle<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the fake kube listener");
        let port = listener.local_addr().unwrap().port();
        let workload = workload.to_string();
        let edge_config_extra = edge_config_extra.to_string();
        let writes_in_flight = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = writes_in_flight.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let workload = workload.clone();
                let edge_config_extra = edge_config_extra.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut stream = stream;
                    loop {
                        // Read one request head (and its body) so routing
                        // can look at the method and path.
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        loop {
                            match stream.readable().await {
                                Ok(()) => {}
                                Err(_) => return,
                            }
                            match stream.try_read(&mut byte) {
                                Ok(0) => return,
                                Ok(1) => {
                                    head.push(byte[0]);
                                    if head.ends_with(b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Ok(_) => {}
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    continue;
                                }
                                Err(_) => return,
                            }
                        }
                        let head_text = String::from_utf8_lossy(&head).to_string();
                        let mut lines = head_text.lines();
                        let request_line = lines.next().unwrap_or_default().to_string();
                        let mut content_length = 0usize;
                        for line in lines {
                            if let Some(value) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; content_length];
                        if content_length > 0 {
                            use tokio::io::AsyncReadExt;
                            let _ = stream.read_exact(&mut body).await;
                        }
                        let parts: Vec<&str> = request_line.split_whitespace().collect();
                        let method = parts.first().copied().unwrap_or("");
                        let path = parts.get(1).copied().unwrap_or("");
                        fn respond(status: &str, body: &str) -> String {
                            format!(
                                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nconnection: keep-alive\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        let response = if path.contains("statefulsets") && method == "GET" {
                            Some(respond(
                                "200 OK",
                                "{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSet\",\"metadata\":{\"name\":\"app\",\"resourceVersion\":\"1\"},\"spec\":{},\"status\":{}}",
                            ))
                        } else if path.contains("statefulsets") {
                            // Any StatefulSet WRITE (the tenant-ingress
                            // restart annotation patch). HangEdgeOnly
                            // (cap#507) echoes the request back — the
                            // applied object carries the stamped
                            // generation annotation the write's
                            // verify_applied_generation check reads —
                            // while the pinned variants keep the
                            // historical empty-object answer.
                            match write_behavior {
                                FakeKubeWrite::HangEdgeOnly => {
                                    let echoed = String::from_utf8_lossy(&body).to_string();
                                    Some(respond("200 OK", &echoed))
                                }
                                _ => Some(respond("200 OK", "{}")),
                            }
                        } else if path.contains("persistentvolumeclaims") && method == "GET" {
                            // A provisioned claim older than the pod below,
                            // so the pod proves it initialized (admission
                            // verdict: Ready).
                            Some(respond(
                                "200 OK",
                                "{\"apiVersion\":\"v1\",\"kind\":\"PersistentVolumeClaim\",\"metadata\":{\"name\":\"claim\",\"creationTimestamp\":\"2020-01-01T00:00:00Z\"}}",
                            ))
                        } else if path.contains("pods") {
                            let claim = enclava_engine::manifest::volumes::provisioned_claim_name(
                                "state", &workload,
                            );
                            let tls_claim =
                                enclava_engine::manifest::volumes::provisioned_claim_name(
                                    "tls-state",
                                    &workload,
                                );
                            let pod = format!(
                                "{{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{{}},\"items\":[{{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{{\"name\":\"pod\",\"creationTimestamp\":\"2021-01-01T00:00:00Z\"}},\"spec\":{{\"volumes\":[{{\"name\":\"v0\",\"persistentVolumeClaim\":{{\"claimName\":\"{claim}\"}}}},{{\"name\":\"v1\",\"persistentVolumeClaim\":{{\"claimName\":\"{tls_claim}\"}}}}]}},\"status\":{{\"conditions\":[{{\"type\":\"Ready\",\"status\":\"True\"}}]}}}}]}}"
                            );
                            Some(respond("200 OK", &pod))
                        } else if path.contains("configmaps")
                            && method == "GET"
                            && path.contains("tenant-envoy")
                        {
                            // The SHARED edge config exists and parses as
                            // an empty HAProxy config (plus whatever
                            // routes the caller staged); the write to it
                            // is what hangs (or 500s) below. The newline
                            // is embedded as a JSON escape, never a raw
                            // control byte.
                            let cfg = format!("global\n{edge_config_extra}");
                            let cfg = cfg.trim_end_matches('\n');
                            let body = format!(
                                "{{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{{\"name\":\"haproxy-tenant\",\"namespace\":\"tenant-envoy\"}},\"data\":{{\"haproxy.cfg\":\"{}\"}}}}",
                                cfg.replace('\n', "\\n")
                            );
                            Some(respond("200 OK", &body))
                        } else if path.contains("configmaps") && method == "GET" {
                            Some(respond(
                                "404 Not Found",
                                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"NotFound\",\"code\":404,\"message\":\"not found\"}",
                            ))
                        } else if path.contains("configmaps") {
                            // The tenant-ingress ConfigMap SSA apply (or
                            // the shared edge config write): the counter
                            // lets the test PROVE the write is in flight
                            // before it kills the renewal (review
                            // 4703559887).
                            match write_behavior {
                                FakeKubeWrite::Hang => {
                                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    None
                                }
                                FakeKubeWrite::Error500 => {
                                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    Some(respond(
                                        "500 Internal Server Error",
                                        "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"InternalError\",\"code\":500,\"message\":\"injected\"}",
                                    ))
                                }
                                // cap#507: only the SHARED edge config
                                // write (the tenant-envoy namespace's
                                // HAProxy ConfigMap) hangs; the app's own
                                // tenant-ingress SSA write is answered by
                                // echoing its request back as the applied
                                // object (the stamped generation
                                // annotation included). The counter
                                // counts exactly the hanging edge writes.
                                FakeKubeWrite::HangEdgeOnly if path.contains("tenant-envoy") => {
                                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    None
                                }
                                FakeKubeWrite::HangEdgeOnly => {
                                    let echoed = String::from_utf8_lossy(&body).to_string();
                                    Some(respond("200 OK", &echoed))
                                }
                            }
                        } else {
                            Some(respond("200 OK", "{}"))
                        };
                        match response {
                            Some(response) => {
                                use tokio::io::AsyncWriteExt;
                                if stream.write_all(response.as_bytes()).await.is_err() {
                                    return;
                                }
                            }
                            None => {
                                // Hold the connection open without
                                // responding until the client goes away.
                                loop {
                                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                                }
                            }
                        }
                    }
                });
            }
        });
        let client = kube::Client::try_from(kube::Config::new(
            format!("http://127.0.0.1:{port}").parse().unwrap(),
        ))
        .expect("build the fake kube client");
        (client, task, writes_in_flight)
    }

    /// cap#422 R2 (review T1 + T2): drives the REAL verify path
    /// (verify_challenge) with a renewal loss injected INSIDE the
    /// DNS-tracking step (record_custom_domain). The dns_records row is
    /// row-locked so the guard's provider future blocks mid-write; the
    /// app mutation lease row is then held under a no-op write lock past
    /// the heartbeat's renew timeout (the test build runs a 1s heartbeat
    /// with a 2s renew timeout), which is the production renewal-loss
    /// condition reached on the real path. RED on the pre-R2 head
    /// (48bc819): the global edge_config fence stayed quarantined until
    /// reclaim, so the unrelated deployment-apply claim below returned
    /// Busy and the fence-owner assertion failed.
    #[sqlx::test]
    async fn renewal_loss_mid_verification_releases_the_cross_app_fence(pool: sqlx::PgPool) {
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let domain = "renewal-loss.example-test.com";
        // Same-domain re-verification: the restart-admission engine is
        // None on this path, so the black-hole test kube client is never
        // touched before the DNS-tracking step.
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(domain)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app to the same domain");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'renewal-loss tester')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("insert the verifying user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("insert the owner membership");
        // The challenge is unexpired and unverified: needs_persist stages
        // the verified_at write in the lane the arm must roll back.
        let token = "renewal-loss-challenge-token";
        let challenge_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
        )
        .bind(challenge_id)
        .bind(app.id)
        .bind(domain)
        .bind(token)
        .execute(&pool)
        .await
        .expect("insert the domain challenge");
        let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
        TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
            txt_name.clone(),
            vec![format!("enclava-domain-verification={token}")],
        ));
        // A pre-existing dns_records row for the hostname, row-locked by a
        // held transaction: record_custom_domain's upsert blocks on it.
        let dns_row = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO dns_records
                 (id, app_id, hostname, record_type, target, is_custom, provider)
             VALUES ($1, $2, $3, 'CUSTOM', '', true, 'user')",
        )
        .bind(dns_row)
        .bind(app.id)
        .bind(domain)
        .execute(&pool)
        .await
        .expect("seed the tracked dns record");
        let mut blocker = pool.begin().await.expect("begin the dns blocker");
        sqlx::query("SELECT id FROM dns_records WHERE id = $1 FOR UPDATE")
            .bind(dns_row)
            .execute(&mut *blocker)
            .await
            .expect("lock the tracked dns record");

        let auth = AuthContext {
            user_id,
            org_id: app.org_id,
            org_name: format!("durable-{}", app.org_id),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };
        let app_name = app.name.clone();
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            crate::routes::domains::verify_challenge(
                auth,
                State(task_state),
                Path((app_name, domain.to_string())),
                axum::extract::Query(Default::default()),
            )
            .await
        });

        // Wait for the handler to claim the mutation (it then blocks in
        // record_custom_domain on the locked dns_records row).
        let claim_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let claimed: bool = sqlx::query_scalar(
                "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE app_id = $1",
            )
            .bind(app.id)
            .fetch_optional(&pool)
            .await
            .expect("poll the app mutation lease")
            .unwrap_or(false);
            if claimed {
                break;
            }
            assert!(
                std::time::Instant::now() < claim_deadline,
                "the verify never claimed the mutation"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // Block the heartbeat's renewal on the app lease row: a no-op
        // UPDATE holds the row write lock past the 2s test renew timeout,
        // so the heartbeat declares the lease lost while the provider
        // future is still blocked mid-DNS-write.
        {
            let mut renewal_blocker = pool.begin().await.expect("begin the renewal blocker");
            sqlx::query("UPDATE app_mutation_leases SET updated_at = updated_at WHERE app_id = $1")
                .bind(app.id)
                .execute(&mut *renewal_blocker)
                .await
                .expect("lock the app mutation lease row");
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            renewal_blocker
                .rollback()
                .await
                .expect("release the renewal blocker");
        }

        // The guard aborted (renewal lost mid-DNS-write) and the arm ran.
        // The join is deadline-bounded (review round 3): if the fixed
        // sleep ever misses the heartbeat timeout, the test fails here
        // instead of waiting on the still-held DNS lock forever.
        let response = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the verify must settle within the test deadline")
            .expect("the verify task must join")
            .expect_err("the renewal loss must fail the verify");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);

        // The lane rolled back: the staged verified_at write is gone.
        let verified_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT verified_at FROM custom_domain_challenges WHERE id = $1")
                .bind(challenge_id)
                .fetch_one(&pool)
                .await
                .expect("read the challenge row");
        assert!(
            verified_at.is_none(),
            "the staged verified_at write must roll back with the lane"
        );

        // The APP-SCOPED fences stay quarantined until reclaim_after.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("kubernetes_namespace", app.namespace.clone()),
        ] {
            let owner: Option<Uuid> = sqlx::query_scalar(
                "SELECT owner_token FROM external_resource_mutation_leases
                  WHERE resource_scope = $1 AND resource_key = $2",
            )
            .bind(scope)
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|_| panic!("read the {scope}/{key} fence row"));
            assert!(
                owner.is_some(),
                "{scope}/{key} must stay quarantined until reclaim_after"
            );
        }

        // THE R2 PROPERTY (review T1): the cross-app edge_config fence is
        // RELEASED on this arm — an unrelated app's deployment apply can
        // claim it immediately instead of waiting out the quarantine.
        let edge_owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .fetch_one(&pool)
        .await
        .expect("read the edge_config fence row");
        assert!(
            edge_owner.is_none(),
            "the cross-app edge_config fence must be released after the renewal loss"
        );
        match crate::mutation_leases::claim_resources(
            &state,
            "deployment-apply-test",
            Uuid::new_v4(),
            vec![crate::mutation_leases::ResourceFence::edge_config()],
        )
        .await
        {
            Ok(_lease) => {}
            Err(error) => panic!(
                "an unrelated app's deployment apply must be able to claim edge_config now: {error}"
            ),
        }

        blocker.rollback().await.expect("release the dns blocker");
        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    #[sqlx::test]
    async fn quarantine_on_renewal_loss_keeps_the_fences_and_rolls_back(pool: sqlx::PgPool) {
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        let app_id = app.id;
        let domain = "quarantine-test.example.com";
        let operation_id = Uuid::new_v4();
        let resources = vec![
            crate::mutation_leases::ResourceFence::dns(domain),
            crate::mutation_leases::ResourceFence::edge(domain),
            crate::mutation_leases::ResourceFence::edge_config(),
            crate::mutation_leases::ResourceFence::new("kubernetes_namespace", &app.namespace),
        ];
        let mutation = crate::mutation_leases::claim(
            &state,
            app_id,
            crate::mutation_leases::CUSTOM_DOMAIN_SET_OPERATION,
            operation_id,
            false,
            resources.clone(),
        )
        .await
        .expect("claim the domain mutation");
        let mut lane = state.db.begin().await.expect("begin lane");
        crate::entitlements::lock_org_entitlement_lane(&mut lane, app.org_id)
            .await
            .expect("lock entitlement lane");
        crate::deploy::lock_app_deployment_lane(&mut lane, app_id)
            .await
            .expect("lock deployment lane");
        // Stage a business write in the lane, then simulate the renewal-loss
        // error path: the lane is rolled back, the fences stay quarantined.
        sqlx::query("UPDATE apps SET custom_domain = $1, updated_at = now() WHERE id = $2")
            .bind("quarantined.example.com")
            .bind(app_id)
            .execute(&mut *lane)
            .await
            .expect("stage the domain assignment");
        quarantine_mutation_and_rollback_lane_releasing_edge_config(&mutation, lane)
            .await
            .expect("roll the lane back on renewal loss");
        drop(mutation);
        let staged: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(staged, None, "no staged business write survives");
        // The APP-SCOPED fences stay owned: a newer mutation cannot claim
        // the namespace while the unresolved write may still land. The
        // global edge_config fence is RELEASED (cap#422 R2, review T1):
        // it is cross-app, and unrelated apps' deployment apply needs it.
        let still_owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_one(&pool)
        .await
        .expect("count owned rows after quarantine");
        assert!(
            still_owned >= 3,
            "the app-scoped fences stay quarantined, not released"
        );
        let edge_config_released: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .fetch_one(&pool)
        .await
        .expect("read the edge_config fence row");
        assert!(
            edge_config_released.is_none(),
            "the cross-app edge_config fence must be released on a renewal-loss quarantine"
        );
        let app_lease_held: bool = sqlx::query_scalar(
            "SELECT owner_token IS NOT NULL FROM app_mutation_leases WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read the app mutation lease");
        assert!(app_lease_held, "the app mutation lease stays quarantined");
    }

    // cap#415 test-debt follow-up (review SHOULD-FIX 1 + Devin e2, the
    // "Fresh-domain regression skips verification handler" thread): the
    // response-replay contract is pinned through the REAL internal verify
    // route the hosted caller drives, not through the admission probes
    // called directly.

    /// Headers for the internal PaaS verify route: the idempotency key and
    /// the acting PaaS user id.
    fn paas_verify_headers(idempotency_key: &str, paas_user_id: &str) -> axum::http::HeaderMap {
        use axum::http::HeaderValue;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "idempotency-key",
            HeaderValue::from_str(idempotency_key).expect("valid idempotency key"),
        );
        headers.insert(
            "x-enclava-paas-user-id",
            HeaderValue::from_str(paas_user_id).expect("valid paas user id"),
        );
        headers
    }

    /// Map the org and a user for the internal actor context: a PaaS
    /// organization mapping, a PaaS user mapping, and an owner membership.
    async fn insert_paas_actor(pool: &sqlx::PgPool, org_id: Uuid) -> (String, String, Uuid) {
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'paas verify tester')")
            .bind(user_id)
            .execute(pool)
            .await
            .expect("insert the paas verify user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(org_id)
            .execute(pool)
            .await
            .expect("insert the owner membership");
        let paas_org_id = format!("paas-org-{}", Uuid::new_v4().simple());
        let paas_user_id = format!("paas-user-{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO paas_external_mappings
                 (resource_type, paas_external_id, cap_id, org_id)
             VALUES ('organization', $1, $2, $2)",
        )
        .bind(&paas_org_id)
        .bind(org_id)
        .execute(pool)
        .await
        .expect("map the paas organization");
        sqlx::query(
            "INSERT INTO paas_external_mappings
                 (resource_type, paas_external_id, cap_id)
             VALUES ('user', $1, $2)",
        )
        .bind(&paas_user_id)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("map the paas user");
        (paas_org_id, paas_user_id, user_id)
    }

    /// A response-map kube fake for the restart-admission probes: the
    /// StatefulSet exists, BOTH claims were created at 00:00:00Z, and the
    /// ordinal-0 pod (mounting both claims) was created in the SAME whole
    /// second — the fresh first-deploy shape whose strict verdict is
    /// Unproven. `pod_ready` decides whether the relaxed
    /// inspect_ready_pod_mounts_all_claims probe would admit.
    fn restart_admission_kube(app: &App, pod_ready: bool) -> kube::Client {
        use axum::http::{Request, Response};
        use http_body_util::BodyExt;
        use kube::client::Body;
        use tower::service_fn;

        let namespace = app.namespace.clone();
        let workload = app.name.clone();
        let ready = if pod_ready { "True" } else { "False" };
        let claim = enclava_engine::manifest::volumes::provisioned_claim_name("state", &workload);
        let tls_claim =
            enclava_engine::manifest::volumes::provisioned_claim_name("tls-state", &workload);
        let pod = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("{workload}-0"),
                "namespace": namespace,
                "creationTimestamp": "2025-01-01T00:00:00Z",
            },
            "spec": {
                "containers": [],
                "volumes": [
                    {"name": "state", "persistentVolumeClaim": {"claimName": claim}},
                    {"name": "tls-state", "persistentVolumeClaim": {"claimName": tls_claim}},
                ],
            },
            "status": {"conditions": [{"type": "Ready", "status": ready}]},
        });
        let statefulset = serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": workload, "namespace": namespace},
        });
        let state_claim = serde_json::json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": claim,
                "namespace": namespace,
                "creationTimestamp": "2025-01-01T00:00:00Z",
            },
        });
        let tls_state_claim = serde_json::json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": tls_claim,
                "namespace": namespace,
                "creationTimestamp": "2025-01-01T00:00:00Z",
            },
        });
        let mut responses: std::collections::HashMap<String, (u16, serde_json::Value)> =
            std::collections::HashMap::new();
        responses.insert(
            format!("/apis/apps/v1/namespaces/{namespace}/statefulsets/{workload}"),
            (200, statefulset),
        );
        responses.insert(
            format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim}"),
            (200, state_claim),
        );
        responses.insert(
            format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims/{tls_claim}"),
            (200, tls_state_claim),
        );
        responses.insert(
            format!("/api/v1/namespaces/{namespace}/pods"),
            (
                200,
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "PodList",
                    "items": [pod],
                }),
            ),
        );
        kube::Client::new(
            service_fn(move |request: Request<Body>| {
                let responses = responses.clone();
                async move {
                    let path = request.uri().path().to_string();
                    let _ = request.into_body().collect().await;
                    let (status, body) = responses.get(&path).cloned().unwrap_or_else(|| {
                        (
                            404,
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404,
                                "message": format!("{path} not found"),
                            }),
                        )
                    });
                    Ok::<_, std::io::Error>(
                        Response::builder()
                            .status(status)
                            .body(Body::from(serde_json::to_vec(&body).unwrap()))
                            .unwrap(),
                    )
                }
            }),
            "default",
        )
    }

    /// Stage a pending custom-domain challenge and its hermetic TXT answer.
    /// Returns the TXT name (the caller must deregister it before
    /// returning).
    async fn stage_verify_challenge(pool: &sqlx::PgPool, app_id: Uuid, domain: &str) -> String {
        let token = format!("token-{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
        )
        .bind(Uuid::new_v4())
        .bind(app_id)
        .bind(domain)
        .bind(&token)
        .execute(pool)
        .await
        .expect("insert the domain challenge");
        let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
        TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
            txt_name.clone(),
            vec![format!("enclava-domain-verification={token}")],
        ));
        txt_name
    }

    /// Drive the REAL internal PaaS verify route (the route the hosted
    /// caller hits, with its idempotency wrapper) once.
    async fn drive_paas_verify(
        state: &crate::state::AppState,
        paas_org_id: &str,
        paas_user_id: &str,
        app_name: &str,
        domain: &str,
        idempotency_key: &str,
        replace: Option<bool>,
    ) -> Result<(StatusCode, serde_json::Value), (StatusCode, serde_json::Value)> {
        crate::routes::internal::verify_paas_domain_challenge(
            crate::routes::internal::InternalAuth {
                client_san: "spiffe://paas.example.test/enclava-paas".to_string(),
            },
            axum::extract::State(state.clone()),
            axum::extract::Path((
                paas_org_id.to_string(),
                app_name.to_string(),
                domain.to_string(),
            )),
            paas_verify_headers(idempotency_key, paas_user_id),
            Json(match replace {
                Some(replace) => serde_json::json!({ "replace": replace }),
                // The omitted-flag form pins the relay's documented default
                // (absent means false) that pre-F1 callers rely on.
                None => serde_json::json!({}),
            }),
        )
        .await
        .map(|(status, Json(body))| (status, body))
        .map_err(|(status, Json(body))| (status, body))
    }

    fn paas_managed_state(pool: &sqlx::PgPool, kube: kube::Client) -> crate::state::AppState {
        let mut state = crate::test_support::lazy_state();
        state.management_mode = crate::state::CapManagementMode::PaasManaged;
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(pool);
        state.db = pool.clone();
        state.kube_client = kube;
        state
    }

    #[sqlx::test]
    async fn paas_verify_first_domain_volume_init_refusal_surfaces_and_replays(pool: sqlx::PgPool) {
        // Review cap#415 SHOULD-FIX 1 / Devin e2: a first custom-domain add
        // on a fresh deployment whose ingress restart is refused must carry
        // the code-shaped 409 (code AND the reviewed recovery message) on
        // the FIRST response AND replay the same code + message on a
        // same-key idempotency retry — driven through the REAL internal
        // verify route, never through the probes called directly.
        let (app, deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        // A settled deployment: the only refusal on this path is restart
        // admission.
        sqlx::query("UPDATE deployments SET status = 'healthy'::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("settle the deployment phase");
        // Fresh first-deploy shape: both claims and the pod share the same
        // whole second (strict verdict Unproven), and the pod is NOT Ready
        // (first-boot still formatting), so the relaxed probe refuses too.
        let state = paas_managed_state(&pool, restart_admission_kube(&app, false));
        let (paas_org_id, paas_user_id, _cap_user) = insert_paas_actor(&pool, app.org_id).await;
        let domain = "first-add.example-test.com";
        let txt_name = stage_verify_challenge(&pool, app.id, domain).await;

        let idempotency_key = format!("verify-first-{}", Uuid::new_v4().simple());
        let first = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            None,
        )
        .await;
        let (first_status, first_body) = first.expect_err(
            "the first-domain refusal must surface as the code-shaped 409, not a success",
        );
        assert_eq!(first_status, StatusCode::CONFLICT);
        assert_eq!(
            first_body["error"], "volume_init_unproven",
            "the refusal must be code-shaped: {first_body}"
        );
        assert_eq!(
            first_body["message"],
            "volume initialization has not proven complete; recover the deployment before changing domains",
            "the reviewed recovery message must reach the caller on the FIRST response: {first_body}"
        );
        assert_eq!(first_body["idempotency_disposition"], "completed");
        assert_eq!(
            first_body["retryable"], false,
            "the surfaced refusal must advertise itself as non-retryable: {first_body}"
        );

        // The same-key retry REPLAYS the cached refusal: the same status,
        // the same code, and the same message — the caller never has to
        // re-prove DNS or re-run the probe to see the recovery guidance.
        let second = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            None,
        )
        .await;
        let (second_status, second_body) = second
            .expect("a replayed completed refusal surfaces as the cached response, not a success");
        assert_eq!(second_status, StatusCode::CONFLICT);
        assert_eq!(
            second_body["error"], "volume_init_unproven",
            "the replay must carry the same code: {second_body}"
        );
        assert_eq!(
            second_body["message"],
            "volume initialization has not proven complete; recover the deployment before changing domains",
            "the replay must carry the same recovery message: {second_body}"
        );
        assert_eq!(
            second_body, first_body,
            "the replay is byte-equal to the first response"
        );

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    #[sqlx::test]
    async fn paas_verify_deployment_in_progress_re_executes_on_same_key_retry(pool: sqlx::PgPool) {
        // The other code-shaped refusal: deployment_in_progress is a
        // waitable pre-mutation conflict, so a same-key retry must
        // RE-EXECUTE the handler instead of replaying the refusal. Proven
        // by changing the blocking state between the calls: the retry then
        // runs the verification again and reaches the NEXT refusal
        // (restart admission), which a replay could never produce.
        let (app, deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        sqlx::query("UPDATE deployments SET status = 'applying'::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("stage an in-progress deployment");
        let state = paas_managed_state(&pool, restart_admission_kube(&app, false));
        let (paas_org_id, paas_user_id, _cap_user) = insert_paas_actor(&pool, app.org_id).await;
        let domain = "reexec.example-test.com";
        let txt_name = stage_verify_challenge(&pool, app.id, domain).await;

        let idempotency_key = format!("verify-reexec-{}", Uuid::new_v4().simple());
        let first = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            None,
        )
        .await;
        let (first_status, first_body) = first.expect_err("the in-progress conflict must 409");
        assert_eq!(first_status, StatusCode::CONFLICT);
        assert_eq!(
            first_body["idempotency_disposition"], "deferred",
            "a waitable conflict defers, never caches: {first_body}"
        );

        // The deployment settles between the two calls.
        sqlx::query("UPDATE deployments SET status = 'healthy'::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("settle the deployment phase");
        let second = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            None,
        )
        .await;
        let (second_status, second_body) =
            second.expect_err("the re-executed verify reaches the restart-admission refusal");
        assert_eq!(second_status, StatusCode::CONFLICT);
        assert_eq!(
            second_body["error"], "volume_init_unproven",
            "the retry RE-EXECUTED (a replay would repeat the deferred body): {second_body}"
        );
        assert_eq!(
            second_body["message"],
            "volume initialization has not proven complete; recover the deployment before changing domains",
            "the re-executed refusal carries the reviewed recovery message: {second_body}"
        );

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    #[sqlx::test]
    async fn domain_change_keeps_the_strict_restart_rule_not_the_relaxed_probe(pool: sqlx::PgPool) {
        // Review cap#415 SHOULD-FIX 2: a domain CHANGE
        // (previous_custom.is_some()) always takes the strict rule; the
        // relaxed probe (inspect_ready_pod_mounts_all_claims) is never
        // consulted for a change. The kube fake stages the exact shape the
        // relaxed probe ADMITS (a same-second Ready pod mounting both
        // claims — the fresh first-deploy shape): if the route ever widened
        // the relaxed admission to changes, this verify would be ADMITTED
        // instead of refused.
        let (app, deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        sqlx::query("UPDATE deployments SET status = 'healthy'::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("settle the deployment phase");
        // The app already owns a custom domain: the verify below is a
        // CHANGE, not a first add.
        let old_domain = "old.example-test.com";
        sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
            .bind(old_domain)
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("pin the app to the old domain");
        let kube = restart_admission_kube(&app, true);
        // Self-verifying premise: on THIS cluster shape the relaxed probe
        // itself would admit (a Ready same-second pod mounting both claims),
        // while the strict whole-second rule stays Unproven.
        {
            let engine = enclava_engine::apply::engine::ApplyEngine::new(
                kube.clone(),
                enclava_engine::apply::types::ApplyConfig::default(),
            );
            assert_eq!(
                crate::deploy::ingress_restart_verdict(&engine, &app.namespace, &app.name)
                    .await
                    .expect("verdict must resolve"),
                crate::deploy::IngressRestartVerdict::Unproven,
                "premise: the strict verdict for a same-second pod is Unproven"
            );
            assert!(
                enclava_engine::apply::orchestrator::inspect_ready_pod_mounts_all_claims(
                    &engine,
                    &app.namespace,
                    &app.name,
                )
                .await
                .expect("relaxed probe must resolve"),
                "premise: the relaxed probe WOULD admit this shape"
            );
        }
        let state = paas_managed_state(&pool, kube);
        let (paas_org_id, paas_user_id, _cap_user) = insert_paas_actor(&pool, app.org_id).await;
        let domain = "changed.example-test.com";
        let txt_name = stage_verify_challenge(&pool, app.id, domain).await;

        // cap#436's F1 contract fronts every differing-domain action with
        // the per-app slot refusal, so the reconcile pins BOTH behaviours:
        // (1) the slot refusal for the differing domain without replace
        // consent, and (2) the strict restart rule the test was written
        // for, reached through the explicit replace consent that is the
        // only sanctioned way past the slot.
        let idempotency_key = format!("verify-change-slot-{}", Uuid::new_v4().simple());
        let result = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            // Omitted consent: the relay's default for an absent flag is
            // false, so this drive also pins that default.
            None,
        )
        .await;
        let (status, body) =
            result.expect_err("a differing domain without replace consent is refused by the slot");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"], "custom_domain_slot_occupied",
            "the cap#436 F1 slot refusal fronts the domain change: {body}"
        );
        assert_eq!(
            body["current_domain"], old_domain,
            "the refusal names the occupied slot's domain: {body}"
        );

        // (2) With `replace` consent the slot admits the change and the
        // verify reaches the restart admission, where the strict rule for
        // a change (previous_custom.is_some()) still applies: the
        // same-second pod cannot admit it, exactly as cap#415 review
        // SHOULD-FIX 2 pinned.
        let idempotency_key = format!("verify-change-{}", Uuid::new_v4().simple());
        let result = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            Some(true),
        )
        .await;
        let (status, body) = result.expect_err(
            "a domain change must keep the strict rule: the same-second pod cannot admit it",
        );
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"], "volume_init_unproven",
            "the strict refusal for a domain change: {body}"
        );
        assert_eq!(
            body["message"],
            "volume initialization has not proven complete; recover the deployment before changing domains",
            "the reviewed recovery message: {body}"
        );

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    #[sqlx::test]
    async fn first_domain_add_on_admissible_fresh_pod_is_admitted_past_restart_admission(
        pool: sqlx::PgPool,
    ) {
        // Devin 4723916888: the refusal tests alone cannot tell whether the
        // relaxed first-add admission still exists - dropping the relaxed
        // rule entirely (always refuse an Unproven verdict) would also pass
        // them. This is the positive case: a FIRST add whose pod has the
        // exact admissible shape (a same-second Ready pod mounting both
        // claims - the fresh first-deploy shape, verdict Unproven) must get
        // PAST restart admission. The observable: the verify is not refused
        // with volume_init_unproven; it proceeds to the tenant-ingress
        // step, which with no attestation config staged fails
        // deterministically with the code-shaped 500 below.
        let (app, deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        sqlx::query("UPDATE deployments SET status = 'healthy'::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("settle the deployment phase");
        // The admissible shape: same-second claims + a READY pod mounting
        // both (premise asserted in the change-routing test; the verdict is
        // Unproven and the relaxed probe admits).
        let state = paas_managed_state(&pool, restart_admission_kube(&app, true));
        let (paas_org_id, paas_user_id, _cap_user) = insert_paas_actor(&pool, app.org_id).await;
        let domain = "admitted.example-test.com";
        let txt_name = stage_verify_challenge(&pool, app.id, domain).await;

        let idempotency_key = format!("verify-admit-{}", Uuid::new_v4().simple());
        let result = drive_paas_verify(
            &state,
            &paas_org_id,
            &paas_user_id,
            &app.name,
            domain,
            &idempotency_key,
            None,
        )
        .await;
        let (status, body) = result.expect_err("no attestation config is staged");
        assert_ne!(
            body["error"], "volume_init_unproven",
            "the first add on the admissible shape must NOT be refused: {body}"
        );
        // The tenant-ingress step fails (no attestation config staged),
        // and a 5xx surfaces through the internal route's fail-closed
        // receipt: 409 idempotency_recovery_required carrying the upstream
        // cause. That receipt is the PROOF the verify was admitted and ran
        // past restart admission — a refusal would carry volume_init_
        // unproven with no outcome_cause.
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"], "idempotency_recovery_required",
            "the 5xx from the admitted path surfaces as the fail-closed receipt: {body}"
        );
        assert_eq!(
            body["outcome_cause"]["error"], "tenant_ingress_update_failed",
            "the admitted verify reached the tenant-ingress step: {body}"
        );
        assert_eq!(
            body["outcome_cause"]["status"], 500,
            "the recorded upstream status: {body}"
        );

        TXT_TEST_ANSWERS
            .lock()
            .expect("txt answers lock")
            .retain(|(name, _)| name != &txt_name);
    }

    #[tokio::test]
    async fn paas_verify_route_is_registered_on_the_production_router() {
        // Devin 4723916973: the handler-level tests bypass the router, so a
        // removed or misrouted registration would pass them. The production
        // router (test_router = build_router_inner) must route the internal
        // PaaS verify POST: an unauthenticated request must be answered by
        // the route's auth layer (401), never fall through as 404.
        use tower::ServiceExt;

        let state = {
            let mut state = crate::test_support::lazy_state();
            state.management_mode = crate::state::CapManagementMode::PaasManaged;
            state.internal_auth = Some(
                crate::state::InternalAuthConfig::from_plaintext_tokens_with_proxy_secret(
                    &["cap-internal-current"],
                    &["spiffe://paas.example.test/enclava-paas"],
                    Some("cap-internal-proxy-secret"),
                ),
            );
            state
        };
        let app = crate::test_router(state);
        let uri =
            "/internal/paas/orgs/paas-org-x/apps/some-app/domains/dom.example-test.com/verify";
        let request = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(uri)
            .body(axum::body::Body::from("{}"))
            .expect("build the verify request");
        let response = app.oneshot(request).await.expect("the router answers");
        assert_ne!(
            response.status(),
            axum::http::StatusCode::NOT_FOUND,
            "the internal PaaS verify route must be registered: {uri}"
        );
        assert_eq!(
            response.status(),
            axum::http::StatusCode::UNAUTHORIZED,
            "an unauthenticated request is rejected by the route's internal auth layer"
        );
    }

    #[tokio::test]
    async fn verify_challenge_slot_refusal_writes_nothing_end_to_end() {
        // cap#436 review follow-up (1): drive verify_challenge into the
        // one-slot refusal through the route on a live DB, and assert the
        // app row and the edge desired set are unchanged — nothing
        // minted, no lease claimed, no swap marker written. The gate
        // (custom_domain_slot_refusal, C4) fires before any of those
        // writes; this pins it mechanically end-to-end.
        let pool = crate::test_support::database_test_pool().await;
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        // Unique per-run domains: the lease-table assertion below must
        // see only this fixture's fences, never another test's leftovers.
        let suffix = Uuid::new_v4().simple().to_string();
        let occupied_domain = format!("old-{suffix}.example.com");
        let foreign_domain = format!("new-{suffix}.example.com");
        sqlx::query("UPDATE apps SET custom_domain = $2 WHERE id = $1")
            .bind(app.id)
            .bind(&occupied_domain)
            .execute(&pool)
            .await
            .expect("occupy the app's custom-domain slot");

        let state = {
            let mut state = crate::test_support::lazy_state();
            state.db = pool.clone();
            state
        };
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;
        let auth = AuthContext {
            user_id: Uuid::new_v4(),
            org_id: app.org_id,
            org_name: "verify-refusal-org".to_string(),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };

        let refusal = verify_challenge(
            auth,
            State(state),
            Path((app.name.clone(), foreign_domain.clone())),
            Query(VerifyParams { replace: false }),
        )
        .await
        .expect_err("a foreign domain must be refused while the slot is occupied");
        assert_eq!(refusal.0, StatusCode::CONFLICT);
        assert_eq!(refusal.1["error"], "custom_domain_slot_occupied");
        assert_eq!(refusal.1["current_domain"], occupied_domain);
        assert_eq!(
            refusal.1["message"],
            format!(
                "this app already serves {occupied_domain}; remove it first, or pass --replace; the replacement's certificate arrives on the next deploy"
            )
        );

        // The app row is untouched: the slot keeps its domain and the
        // recorded status.
        let row: (Option<String>, crate::models::AppStatus) =
            sqlx::query_as("SELECT custom_domain, status FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("read the app row back");
        assert_eq!(row.0.as_deref(), Some(occupied_domain.as_str()));
        assert_eq!(row.1, app.status, "the recorded status must be untouched");

        // The desired set is unchanged: no challenge was minted for the
        // foreign domain, no swap marker exists, and no mutation lease or
        // fence was claimed.
        let challenges: i64 =
            sqlx::query_scalar("SELECT count(*) FROM custom_domain_challenges WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count challenges");
        assert_eq!(challenges, 0, "nothing may be minted before the gate");
        let swaps: i64 =
            sqlx::query_scalar("SELECT count(*) FROM custom_domain_swaps WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count swap markers");
        assert_eq!(swaps, 0, "the desired set may not change before the gate");
        // No mutation lease or fence was claimed for THIS app's unique
        // resources (the shared edge_config fence is not app-scoped in
        // the table, so the assertion covers the domains and the
        // namespace, which are unique to this fixture).
        let leases: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM external_resource_mutation_leases
              WHERE resource_key = ANY($1)",
        )
        .bind(vec![
            format!("dns:{foreign_domain}"),
            format!("edge:{foreign_domain}"),
            format!("dns:{occupied_domain}"),
            format!("edge:{occupied_domain}"),
            format!("kubernetes_namespace:{}", app.namespace),
        ])
        .fetch_one(&pool)
        .await
        .expect("count verify leases");
        assert_eq!(
            leases, 0,
            "no mutation lease may be claimed before the gate"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("clean up the refusal fixture");
    }
    // --- cap#427: the remove path's settlement tests (T1'a/T1'b/T2/T3/T6) ---

    /// A minimal Cloudflare stand-in for the remove path's DNS deletes:
    /// the DELETE whose path contains `hang_record_id` is accepted and
    /// NEVER answered (the provider future hangs mid-write — exactly
    /// where a lost renewal must abort it); a DELETE whose path contains
    /// `fail_record_id` answers the Cloudflare failure shape (the
    /// settled provider-error arm); every other DELETE answers success.
    async fn dns_delete_fake(
        hang_record_id: &str,
        fail_record_id: &str,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the fake DNS listener");
        let port = listener.local_addr().unwrap().port();
        let hang_record_id = hang_record_id.to_string();
        let fail_record_id = fail_record_id.to_string();
        let writes_in_flight = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = writes_in_flight.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let hang_record_id = hang_record_id.clone();
                let fail_record_id = fail_record_id.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut stream = stream;
                    loop {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        loop {
                            match stream.readable().await {
                                Ok(()) => {}
                                Err(_) => return,
                            }
                            match stream.try_read(&mut byte) {
                                Ok(0) => return,
                                Ok(1) => {
                                    head.push(byte[0]);
                                    if head.ends_with(b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Ok(_) => {}
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    continue;
                                }
                                Err(_) => return,
                            }
                        }
                        let head_text = String::from_utf8_lossy(&head).to_string();
                        let mut lines = head_text.lines();
                        let request_line = lines.next().unwrap_or_default().to_string();
                        let mut content_length = 0usize;
                        for line in lines {
                            if let Some(value) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; content_length];
                        if content_length > 0 {
                            use tokio::io::AsyncReadExt;
                            let _ = stream.read_exact(&mut body).await;
                        }
                        let parts: Vec<&str> = request_line.split_whitespace().collect();
                        let method = parts.first().copied().unwrap_or("");
                        let path = parts.get(1).copied().unwrap_or("");
                        fn cloudflare_response(status: &str, body: &str) -> String {
                            format!(
                                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nconnection: keep-alive\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        if method != "DELETE" {
                            // Not a record delete (e.g. a zone lookup):
                            // answer the Cloudflare success shape.
                            use tokio::io::AsyncWriteExt;
                            let response = cloudflare_response(
                                "200 OK",
                                "{\"result\":{},\"success\":true,\"errors\":[],\"messages\":[]}",
                            );
                            if stream.write_all(response.as_bytes()).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if !hang_record_id.is_empty() && path.contains(&hang_record_id) {
                            // Hold the connection open without responding
                            // until the client goes away: the provider
                            // future stays in flight until the renewal
                            // loss aborts it.
                            loop {
                                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                            }
                        }
                        use tokio::io::AsyncWriteExt;
                        let response = if !fail_record_id.is_empty()
                            && path.contains(&fail_record_id)
                        {
                            cloudflare_response(
                                "500 Internal Server Error",
                                "{\"success\":false,\"errors\":[{\"code\":1001,\"message\":\"injected dns failure\"}],\"messages\":[]}",
                            )
                        } else {
                            cloudflare_response(
                                "200 OK",
                                "{\"result\":{},\"success\":true,\"errors\":[],\"messages\":[]}",
                            )
                        };
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), task, writes_in_flight)
    }

    fn remove_test_dns_config(base_url: &str) -> crate::dns::DnsConfig {
        crate::dns::DnsConfig {
            cloudflare_api_token: "test-token".to_string(),
            cloudflare_api_base_url: base_url.to_string(),
            cloudflare_zone_id: None,
            cloudflare_zone_name: "example-test.com".to_string(),
            target: "192.0.2.10".to_string(),
            required: false,
        }
    }

    async fn insert_dns_delete_row(
        pool: &sqlx::PgPool,
        app_id: Uuid,
        hostname: &str,
        record_id: &str,
    ) {
        sqlx::query(
            "INSERT INTO dns_records (id, app_id, hostname, zone_id, record_id, record_type, target)
             VALUES ($1, $2, $3, 'zone-1', $4, 'TXT', '192.0.2.10')",
        )
        .bind(Uuid::new_v4())
        .bind(app_id)
        .bind(hostname)
        .bind(record_id)
        .execute(pool)
        .await
        .expect("insert the dns tracking row");
    }

    /// Drive the REAL remove path with an owner auth over a fixture app
    /// whose slot holds `domain`.
    async fn remove_test_fixture(
        pool: &sqlx::PgPool,
        domain: &str,
    ) -> (AuthContext, String, String) {
        use crate::auth::middleware::ManagementOrigin;
        use crate::models::Role;
        let (app, _deployment_id, _lease, _payload) =
            crate::deployment_jobs::tests::insert_job_fixture(pool).await;
        sqlx::query("UPDATE apps SET custom_domain = $2 WHERE id = $1")
            .bind(app.id)
            .bind(domain)
            .execute(pool)
            .await
            .expect("occupy the app's custom-domain slot");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'remove settlement tester')")
            .bind(user_id)
            .execute(pool)
            .await
            .expect("insert the removing user");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(pool)
            .await
            .expect("insert the owner membership");
        let auth = AuthContext {
            user_id,
            org_id: app.org_id,
            org_name: format!("remove-{}", app.org_id),
            role: Role::Owner,
            api_key: None,
            management_origin: ManagementOrigin::Public,
        };
        (auth, app.name.clone(), app.namespace.clone())
    }

    async fn fence_owner(pool: &sqlx::PgPool, scope: &str, key: &str) -> Option<Uuid> {
        sqlx::query_scalar(
            "SELECT owner_token FROM external_resource_mutation_leases
              WHERE resource_scope = $1 AND resource_key = $2",
        )
        .bind(scope)
        .bind(key)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|_| panic!("read the {scope}/{key} fence row"))
    }

    /// T1'a (D1' site 1): renewal lost mid-DNS-delete of the CURRENT
    /// domain -> 500, the cross-app edge_config fence RELEASED, the
    /// app-scoped fences QUARANTINED, the lane rolled back.
    #[sqlx::test]
    async fn remove_current_domain_dns_renewal_loss_releases_the_cross_app_fence(
        pool: sqlx::PgPool,
    ) {
        let domain = "t1a-remove.example-test.com";
        let (auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        let (dns_base, _dns_task, writes_in_flight) = dns_delete_fake("rec-current", "").await;
        insert_dns_delete_row(&pool, app_id, domain, "rec-current").await;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        state.dns = Some(remove_test_dns_config(&dns_base));

        let task = tokio::spawn(async move {
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string()))).await
        });

        // PROVE the DNS delete is in flight before the renewal is lost.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < write_deadline,
                "the current domain's DNS delete never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        {
            let mut renewal_blocker = pool.begin().await.expect("begin the renewal blocker");
            sqlx::query("UPDATE app_mutation_leases SET updated_at = updated_at WHERE app_id = $1")
                .bind(app_id)
                .execute(&mut *renewal_blocker)
                .await
                .expect("lock the app mutation lease row");
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            renewal_blocker
                .rollback()
                .await
                .expect("release the renewal blocker");
        }

        let response = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the remove must settle within the test deadline")
            .expect("the remove task must join")
            .expect_err("the renewal loss must fail the remove");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the settlement arm must fire inside the mid-write window the test claims to exercise"
        );

        // The lane rolled back: the staged UPDATE apps never ran, so the
        // slot still holds the domain.
        let custom: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(custom.as_deref(), Some(domain));

        // The app-scoped fences stay quarantined until reclaim_after.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_some(), "{scope}/{key} must stay quarantined");
        }
        // THE CROSS-APP PROPERTY: the edge_config fence is RELEASED, so an
        // unrelated deployment apply can proceed.
        let edge_owner = fence_owner(&pool, "edge_config", "global").await;
        assert!(
            edge_owner.is_none(),
            "the cross-app edge_config fence must be released after the DNS renewal loss"
        );
    }

    /// T1'b (D1' site 2): the per-outgoing swap loop's DNS delete hangs
    /// while the CURRENT domain's delete settled first -> 500 with the
    /// same settlement.
    #[sqlx::test]
    async fn remove_outgoing_swap_dns_renewal_loss_releases_the_cross_app_fence(
        pool: sqlx::PgPool,
    ) {
        let domain = "t1b-remove.example-test.com";
        let outgoing = "t1b-outgoing.example-test.com";
        let (auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        sqlx::query("INSERT INTO custom_domain_swaps (app_id, outgoing_domain) VALUES ($1, $2)")
            .bind(app_id)
            .bind(outgoing)
            .execute(&pool)
            .await
            .expect("stage the outgoing swap marker");
        // The current domain's tracking row: its delete settles (the fake
        // answers success). The outgoing domain's: hangs.
        let (dns_base, _dns_task, writes_in_flight) = dns_delete_fake("rec-outgoing", "").await;
        insert_dns_delete_row(&pool, app_id, domain, "rec-current").await;
        insert_dns_delete_row(&pool, app_id, outgoing, "rec-outgoing").await;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        state.dns = Some(remove_test_dns_config(&dns_base));

        let task = tokio::spawn(async move {
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string()))).await
        });

        // The first (settled) delete plus the hanging second: wait for the
        // SECOND delete to be in flight before blocking the renewal.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            assert!(
                std::time::Instant::now() < write_deadline,
                "the outgoing domain's DNS delete never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        {
            let mut renewal_blocker = pool.begin().await.expect("begin the renewal blocker");
            sqlx::query("UPDATE app_mutation_leases SET updated_at = updated_at WHERE app_id = $1")
                .bind(app_id)
                .execute(&mut *renewal_blocker)
                .await
                .expect("lock the app mutation lease row");
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            renewal_blocker
                .rollback()
                .await
                .expect("release the renewal blocker");
        }

        let response = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the remove must settle within the test deadline")
            .expect("the remove task must join")
            .expect_err("the renewal loss must fail the remove");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);

        // The lane rolled back (the staged swap-marker DELETE never ran).
        let markers: i64 =
            sqlx::query_scalar("SELECT count(*) FROM custom_domain_swaps WHERE app_id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("count swap markers");
        assert_eq!(
            markers, 1,
            "the staged swap-marker delete must roll back with the lane"
        );

        // The app-scoped fences stay quarantined until reclaim_after. The
        // claim set covers the CURRENT domain's dns/edge plus the
        // cross-app edge_config fence — the OUTGOING domains' fences
        // belong to the swap machinery (claimed at the swap's verify), so
        // only the current domain's rows are this handler's quarantine.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_some(), "{scope}/{key} must stay quarantined");
        }
        let edge_owner = fence_owner(&pool, "edge_config", "global").await;
        assert!(
            edge_owner.is_none(),
            "the cross-app edge_config fence must be released after the loop's DNS renewal loss"
        );
    }

    /// T2 (D1' site 3): renewal lost mid-route-removal (the SHARED edge
    /// write) -> 500 and EVERY claimed fence quarantined, edge_config
    /// included.
    #[sqlx::test]
    async fn remove_edge_renewal_loss_keeps_every_fence_quarantined(pool: sqlx::PgPool) {
        let domain = "t2-remove.example-test.com";
        let (auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        let org_slug: String =
            sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = (SELECT org_id FROM apps WHERE id = $1)")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the org slug");
        let app_backend =
            crate::edge::backend_name_for(&org_slug, &app_name, crate::edge::BackendTag::App)
                .expect("derive the app backend name");
        // The served edge config carries the route being removed, so the
        // removal actually writes (and hangs mid-write).
        let route_line = format!("use_backend {app_backend} if {{ req.ssl_sni -i {domain} }}");
        let (kube, _kube_task, writes_in_flight) =
            hanging_ingress_kube(&app_name, &route_line, FakeKubeWrite::Hang).await;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        state.kube_client = kube;

        let task = tokio::spawn(async move {
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string()))).await
        });

        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < write_deadline,
                "the edge route removal write never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        {
            let mut renewal_blocker = pool.begin().await.expect("begin the renewal blocker");
            sqlx::query("UPDATE app_mutation_leases SET updated_at = updated_at WHERE app_id = $1")
                .bind(app_id)
                .execute(&mut *renewal_blocker)
                .await
                .expect("lock the app mutation lease row");
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            renewal_blocker
                .rollback()
                .await
                .expect("release the renewal blocker");
        }

        let response = tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("the remove must settle within the test deadline")
            .expect("the remove task must join")
            .expect_err("the renewal loss must fail the remove");
        assert_eq!(response.0, StatusCode::INTERNAL_SERVER_ERROR);

        // The lane rolled back.
        let custom: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(custom.as_deref(), Some(domain));

        // EVERY claimed fence stays quarantined until reclaim_after — the
        // shared edge write is exactly what the full quarantine guards.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_some(), "{scope}/{key} must stay quarantined");
        }
    }

    /// T8 (cap#427 D1'' rework): the Kubernetes write exceeds its CLIENT
    /// deadline with the lease renewal HEALTHY — bounded_kube_write maps
    /// the 30 s deadline to ProviderWriteTimeout, an INDETERMINATE
    /// outcome (the server may still apply the replacement) — so the
    /// remove returns the SAME 502 body as the settled arm and EVERY
    /// claimed fence, the shared edge_config fence included, stays
    /// quarantined: an indeterminate write is quarantined like a renewal
    /// loss, never released. The write is the fake's Hang shape (never
    /// answered), so the write's own 30 s deadline is what fires — no
    /// renewal blocker is taken and the lease renewal keeps succeeding
    /// throughout.
    #[sqlx::test]
    async fn remove_edge_write_timeout_quarantines_every_fence(pool: sqlx::PgPool) {
        let domain = "t8-remove.example-test.com";
        let (auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        let org_slug: String =
            sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = (SELECT org_id FROM apps WHERE id = $1)")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the org slug");
        let app_backend =
            crate::edge::backend_name_for(&org_slug, &app_name, crate::edge::BackendTag::App)
                .expect("derive the app backend name");
        // The served edge config carries the route being removed, so the
        // removal actually writes (and hangs mid-write past the client
        // deadline).
        let route_line = format!("use_backend {app_backend} if {{ req.ssl_sni -i {domain} }}");
        let (kube, _kube_task, writes_in_flight) =
            hanging_ingress_kube(&app_name, &route_line, FakeKubeWrite::Hang).await;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        state.kube_client = kube;

        let task = tokio::spawn(async move {
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string()))).await
        });

        // The write must be IN FLIGHT (the client deadline is running), and
        // no renewal blocker is ever taken: the heartbeat renewal succeeds
        // on its own schedule while the write hangs.
        let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while writes_in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < write_deadline,
                "the edge route removal write never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // 30 s + margin: the write's own 30 s client deadline fires
        // (bounded_kube_write -> ProviderWriteTimeout) while the renewal
        // stays healthy.
        let response = tokio::time::timeout(std::time::Duration::from_secs(40), task)
            .await
            .expect("the remove must settle within the test deadline")
            .expect("the remove task must join")
            .expect_err("the write timeout must fail the remove");
        assert_eq!(response.0, StatusCode::BAD_GATEWAY);
        assert_eq!(
            serde_json::to_string(&*response.1).expect("serialize the 502 body"),
            r#"{"error":"edge route reconciliation failed"}"#
        );

        // The lane rolled back.
        let custom: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(custom.as_deref(), Some(domain));

        // EVERY claimed fence stays quarantined until reclaim_after — the
        // write's outcome is indeterminate, so nothing is released, the
        // shared edge_config fence included.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_some(), "{scope}/{key} must stay quarantined");
        }
    }

    /// T3a (D1' the settled DNS provider failure): the provider RETURNED
    /// an error -> the typed 502, the lane rolled back, ALL rows
    /// released.
    #[sqlx::test]
    async fn remove_dns_provider_error_releases_every_fence(pool: sqlx::PgPool) {
        let domain = "t3a-remove.example-test.com";
        let (auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        let (dns_base, _dns_task, _writes_in_flight) = dns_delete_fake("", "rec-current").await;
        insert_dns_delete_row(&pool, app_id, domain, "rec-current").await;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        state.dns = Some(remove_test_dns_config(&dns_base));

        let response =
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string())))
                .await
                .expect_err("the provider failure must fail the remove");
        assert_eq!(response.0, StatusCode::BAD_GATEWAY);
        assert!(
            response.1["error"]
                .as_str()
                .unwrap_or_default()
                .contains("delete record"),
            "the typed DNS error body must name the failed delete: {}",
            response.1["error"]
        );

        // The lane rolled back: the staged UPDATE never ran.
        let custom: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(custom.as_deref(), Some(domain));

        // ALL rows released — a settled provider failure leaves no
        // quarantine at all.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_none(), "{scope}/{key} must be released");
        }
    }

    /// T3b (D1' the settled edge provider failure): remove_haproxy_routes
    /// RETURNED an error -> the same 502 body, the lane rolled back, ALL
    /// rows released.
    #[sqlx::test]
    async fn remove_edge_provider_error_releases_every_fence(pool: sqlx::PgPool) {
        let domain = "t3b-remove.example-test.com";
        let (auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        let org_slug: String =
            sqlx::query_scalar("SELECT cust_slug FROM organizations WHERE id = (SELECT org_id FROM apps WHERE id = $1)")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the org slug");
        let app_backend =
            crate::edge::backend_name_for(&org_slug, &app_name, crate::edge::BackendTag::App)
                .expect("derive the app backend name");
        let route_line = format!("use_backend {app_backend} if {{ req.ssl_sni -i {domain} }}");
        let (kube, _kube_task, _writes_in_flight) =
            hanging_ingress_kube(&app_name, &route_line, FakeKubeWrite::Error500).await;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();
        state.kube_client = kube;

        let response =
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string())))
                .await
                .expect_err("the edge provider failure must fail the remove");
        assert_eq!(response.0, StatusCode::BAD_GATEWAY);
        assert_eq!(
            response.1["error"], "edge route reconciliation failed",
            "the settled edge failure keeps its body: {}",
            response.1["error"]
        );

        // The lane rolled back.
        let custom: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(custom.as_deref(), Some(domain));

        // ALL rows released.
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(owner.is_none(), "{scope}/{key} must be released");
        }
    }

    /// T6 (D5' the role re-check): a stale admin (the membership read in
    /// the lane returns a non-admin role) -> the 403 AND the lease
    /// released.
    #[sqlx::test]
    async fn remove_stale_admin_releases_the_lease(pool: sqlx::PgPool) {
        let domain = "t6-remove.example-test.com";
        let (mut auth, app_name, _namespace) = remove_test_fixture(&pool, domain).await;
        let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("read the fixture app id");
        // The lane re-reads the role from the DB: demote it after the
        // request's auth context was built (a stale admin session).
        sqlx::query("UPDATE memberships SET role = 'member' WHERE user_id = $1")
            .bind(auth.user_id)
            .execute(&pool)
            .await
            .expect("demote the membership");
        // The entry checks pass with the stale (admin) context...
        auth.role = crate::models::Role::Owner;

        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool.clone();

        let response =
            remove_custom_domain(auth, State(state), Path((app_name, domain.to_string())))
                .await
                .expect_err("the stale admin must be refused");
        assert_eq!(response.0, StatusCode::FORBIDDEN);
        assert_eq!(response.1["error"], "admin role required");

        // The lane rolled back (nothing was staged) and the lease is
        // RELEASED — the RED symptom of this arm is a still-claimed lease.
        let custom: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read the app row");
        assert_eq!(custom.as_deref(), Some(domain));
        for (scope, key) in [
            ("dns_hostname", domain.to_string()),
            ("edge_route", domain.to_string()),
            ("edge_config", "global".to_string()),
        ] {
            let owner = fence_owner(&pool, scope, &key).await;
            assert!(
                owner.is_none(),
                "{scope}/{key} must be released after the 403"
            );
        }
    }
}

/// A kube double that COMPLETES the replacement-verify flow and records
/// every write: the tenant-ingress ConfigMap SSA apply, the rollout-
/// restart StatefulSet patch, and the shared edge config write. GETs
/// answer the restart-admission shapes (StatefulSet, pods, claims,
/// Service). Used by the dual-host window tests to assert what the
/// verify path actually rendered.
#[cfg(test)]
#[allow(clippy::type_complexity)]
fn recording_ingress_kube(
    app: &App,
) -> (
    kube::Client,
    std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
) {
    use axum::http::{Request, Response};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use tower::service_fn;

    let namespace = app.namespace.clone();
    let workload = app.name.clone();
    let claim = enclava_engine::manifest::volumes::provisioned_claim_name("state", &workload);
    let tls_claim =
        enclava_engine::manifest::volumes::provisioned_claim_name("tls-state", &workload);
    let statefulset = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        // The resourceVersion matters: apply_resource preconditions the
        // restart patch on the live object's version (a real API server
        // always assigns one).
        "metadata": {
            "name": workload,
            "namespace": namespace,
            "uid": format!("sts-{workload}"),
            "resourceVersion": "1",
        },
    });
    let pod_list = serde_json::json!({
        "apiVersion": "v1",
        "kind": "PodList",
        "items": [{
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("{workload}-0"),
                "namespace": namespace,
                "creationTimestamp": "2021-01-01T00:00:00Z",
            },
            "spec": {
                "containers": [],
                "volumes": [
                    {"name": "v0", "persistentVolumeClaim": {"claimName": claim}},
                    {"name": "v1", "persistentVolumeClaim": {"claimName": tls_claim}},
                ],
            },
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }],
    });
    let pvc = serde_json::json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": claim,
            "namespace": namespace,
            "creationTimestamp": "2020-01-01T00:00:00Z",
        },
    });
    let tls_pvc = serde_json::json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": tls_claim,
            "namespace": namespace,
            "creationTimestamp": "2020-01-01T00:00:00Z",
        },
    });
    let service = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": workload, "namespace": namespace},
        "spec": {"clusterIP": "10.0.0.1"},
    });
    // The shared edge config: a haproxy.cfg whose generation the
    // daemonset already carries, so the reconcile's daemonset CAS
    // converges without a rollout (the route publish completes).
    let edge_config = "global\n";
    let edge_generation = hex::encode({
        use sha2::Digest as _;
        sha2::Sha256::digest(edge_config.as_bytes())
    });
    let edge_configmap = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "haproxy-tenant",
            "namespace": "tenant-envoy",
            "resourceVersion": "1",
        },
        "data": {"haproxy.cfg": edge_config},
    });
    let edge_daemonset = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {
            "name": "haproxy-tenant",
            "namespace": "tenant-envoy",
            "uid": "fake-haproxy-daemonset",
            "resourceVersion": "1",
            "annotations": {
                "config.enclava.dev/haproxy-sha256": edge_generation,
            },
        },
        "spec": {
            "selector": {"matchLabels": {"app": "haproxy-tenant"}},
        },
    });
    let writes: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorder = writes.clone();
    let client = kube::Client::new(
        service_fn(move |request: Request<Body>| {
            let responses_seen = [
                (
                    format!("/apis/apps/v1/namespaces/{namespace}/statefulsets/{workload}"),
                    statefulset.clone(),
                ),
                (
                    format!("/api/v1/namespaces/{namespace}/pods"),
                    pod_list.clone(),
                ),
                (
                    format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim}"),
                    pvc.clone(),
                ),
                (
                    format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims/{tls_claim}"),
                    tls_pvc.clone(),
                ),
                (
                    format!("/api/v1/namespaces/{namespace}/services/{workload}"),
                    service.clone(),
                ),
                (
                    "/configmaps/tenant-envoy/".to_string(),
                    edge_configmap.clone(),
                ),
            ]
            .into_iter()
            .collect::<std::collections::HashMap<String, serde_json::Value>>();
            let method = request.method().clone();
            let path = request.uri().path().to_string();
            let recorder = recorder.clone();
            let edge_reply = edge_configmap.clone();
            let daemonset_reply = edge_daemonset.clone();
            let sts_reply = statefulset.clone();
            let pods_path = format!("/api/v1/namespaces/{namespace}/pods");
            let pods_reply = pod_list.clone();
            async move {
                let body_bytes = request
                    .into_body()
                    .collect()
                    .await
                    .expect("collect the kube request body")
                    .to_bytes()
                    .to_vec();
                let is_write =
                    method == axum::http::Method::POST || method == axum::http::Method::PUT;
                let is_write = is_write || method == axum::http::Method::PATCH;
                // A write answers with the applied object: the request body
                // (which carries the generation and creation-evidence
                // annotations the apply stamped) plus server-assigned
                // identity, exactly as a real SSA create/patch would echo.
                let echoed = serde_json::from_slice::<serde_json::Value>(&body_bytes)
                    .map(|mut value| {
                        if let Some(object) = value.as_object_mut() {
                            let metadata = object
                                .entry("metadata")
                                .or_insert_with(|| serde_json::json!({}));
                            if let Some(meta) = metadata.as_object_mut() {
                                meta.insert(
                                    "uid".to_string(),
                                    serde_json::json!(format!("echo-{path}")),
                                );
                                meta.insert("resourceVersion".to_string(), serde_json::json!("1"));
                            }
                        }
                        value
                    })
                    .unwrap_or_else(|_| sts_reply.clone());
                let (status, payload) = if path.contains("statefulsets") {
                    if is_write {
                        recorder.lock().expect("kube write recorder lock").push((
                            format!("{method} {path}"),
                            String::from_utf8_lossy(&body_bytes).to_string(),
                        ));
                        (200u16, echoed)
                    } else {
                        (
                            200,
                            responses_seen
                                .get(&path)
                                .cloned()
                                .unwrap_or_else(|| sts_reply.clone()),
                        )
                    }
                } else if path.contains("tenant-envoy") {
                    if path.contains("daemonsets") {
                        if is_write {
                            recorder.lock().expect("kube write recorder lock").push((
                                format!("{method} {path}"),
                                String::from_utf8_lossy(&body_bytes).to_string(),
                            ));
                            (200, echoed)
                        } else {
                            (200, daemonset_reply)
                        }
                    } else if is_write {
                        recorder.lock().expect("kube write recorder lock").push((
                            format!("{method} {path}"),
                            String::from_utf8_lossy(&body_bytes).to_string(),
                        ));
                        (200, echoed)
                    } else {
                        (200, edge_reply)
                    }
                } else if path.contains("configmaps") {
                    if is_write {
                        recorder.lock().expect("kube write recorder lock").push((
                            format!("{method} {path}"),
                            String::from_utf8_lossy(&body_bytes).to_string(),
                        ));
                        (200, echoed)
                    } else {
                        (
                            404,
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404,
                            }),
                        )
                    }
                } else if let Some(payload) = responses_seen.get(&path).cloned() {
                    (200, payload)
                } else if path.contains("pods") {
                    (
                        200,
                        responses_seen
                            .get(&pods_path)
                            .cloned()
                            .unwrap_or(pods_reply),
                    )
                } else {
                    (200, serde_json::json!({}))
                };
                let response = Response::builder()
                    .status(axum::http::StatusCode::from_u16(status).expect("valid kube status"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&payload).expect("serialize the kube response"),
                    ))
                    .expect("build the kube response");
                Ok::<_, std::convert::Infallible>(response)
            }
        }),
        "default",
    );
    (client, writes)
}

/// cap#436 follow-up (dual-host window): a replacement verify renders
/// BOTH hosts in the tenant-ingress Caddyfile — the incoming domain
/// (the row's new custom_domain) AND the outgoing domain (the swap this
/// request opens; its marker is inserted only after the re-apply, so the
/// handler passes it explicitly) — so the TEE keeps serving the outgoing
/// domain through the verify restart instead of opening the ~14-minute
/// zero-domain window while the edge route still points at it.
#[sqlx::test]
async fn replacement_verify_renders_both_hosts_through_the_window(pool: sqlx::PgPool) {
    use crate::auth::middleware::ManagementOrigin;
    use crate::models::Role;

    let mut state = crate::test_support::lazy_state();
    state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
    state.db = pool.clone();
    let (app, _deployment_id, _lease, _payload) =
        crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
    let (kube, writes) = recording_ingress_kube(&app);
    state.kube_client = kube;

    let old_domain = "dualhost-old.example-test.com";
    let domain = "dualhost-new.example-test.com";
    let platform_domain: String = sqlx::query_scalar("SELECT domain FROM apps WHERE id = $1")
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("read the app's platform domain");
    sqlx::query("UPDATE apps SET custom_domain = $1 WHERE id = $2")
        .bind(old_domain)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("pin the app to the old domain");
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'dual-host tester')")
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("insert the verifying user");
    sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
        .bind(user_id)
        .bind(app.org_id)
        .execute(&pool)
        .await
        .expect("insert the owner membership");
    let token = "dual-host-window-token";
    let challenge_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO custom_domain_challenges
                 (id, app_id, domain, challenge_token, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
    )
    .bind(challenge_id)
    .bind(app.id)
    .bind(domain)
    .bind(token)
    .execute(&pool)
    .await
    .expect("insert the domain challenge");
    let txt_name = format!("{CHALLENGE_PREFIX}{domain}");
    TXT_TEST_ANSWERS.lock().expect("txt answers lock").push((
        txt_name.clone(),
        vec![format!("enclava-domain-verification={token}")],
    ));

    let auth = AuthContext {
        user_id,
        org_id: app.org_id,
        org_name: format!("dualhost-{}", app.org_id),
        role: Role::Owner,
        api_key: None,
        management_origin: ManagementOrigin::Public,
    };
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        crate::routes::domains::verify_challenge(
            auth,
            State(state),
            Path((app.name.clone(), domain.to_string())),
            axum::extract::Query(crate::routes::domains::VerifyParams { replace: true }),
        ),
    )
    .await
    .expect("the verify must settle within the test deadline")
    .expect("the replacement verify must succeed");
    assert_eq!(response.domain, domain);

    TXT_TEST_ANSWERS
        .lock()
        .expect("txt answers lock")
        .retain(|(name, _)| *name != txt_name);

    // The row moved to the incoming domain and the swap marker keeps
    // the outgoing domain served (the existing cap F1/C3 behavior).
    let row_domain: Option<String> =
        sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(&pool)
            .await
            .expect("read the app row");
    assert_eq!(row_domain.as_deref(), Some(domain));
    let marker: Option<String> =
        sqlx::query_scalar("SELECT outgoing_domain FROM custom_domain_swaps WHERE app_id = $1")
            .bind(app.id)
            .fetch_optional(&pool)
            .await
            .expect("read the swap marker");
    assert_eq!(marker.as_deref(), Some(old_domain));

    // THE WINDOW FIX: the tenant-ingress ConfigMap the verify applied
    // renders ALL THREE hosts — platform, incoming, outgoing — so the
    // replacement pod serves the outgoing domain's traffic through
    // the window.
    let recorded = writes.lock().expect("kube write recorder lock");
    // The tenant-ingress ConfigMap write: the object name lives in the
    // applied body's metadata (the URL is the collection endpoint).
    let ingress_write = recorded
        .iter()
        .find(|(request, body)| {
            request.contains("configmaps")
                && !request.contains("tenant-envoy")
                && body.contains("tenant-ingress")
        })
        .expect("the tenant-ingress ConfigMap write must be recorded");
    let applied: serde_json::Value =
        serde_json::from_str(&ingress_write.1).expect("the applied ConfigMap must be JSON");
    let caddyfile = applied
        .pointer("/data/Caddyfile")
        .and_then(serde_json::Value::as_str)
        .expect("the applied ConfigMap must carry the Caddyfile");
    assert!(
        caddyfile.contains(&platform_domain),
        "the Caddyfile must keep serving the platform domain:\n{caddyfile}"
    );
    assert!(
        caddyfile.contains(domain),
        "the Caddyfile must serve the incoming domain:\n{caddyfile}"
    );
    assert!(
        caddyfile.contains(old_domain),
        "the Caddyfile must keep serving the OUTGOING domain through the window:\n{caddyfile}"
    );
}
