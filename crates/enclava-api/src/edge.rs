use enclava_common::validate::{
    ValidateError, validate_app_name_legacy, validate_fqdn, validate_org_slug,
};
use futures::StreamExt;
use k8s_openapi::api::{
    apps::v1::{DaemonSet, StatefulSet},
    core::v1::{ConfigMap, Pod, PodSpec, Service},
};
use kube::{
    Api, Client,
    api::{ApiResource, DynamicObject, ListParams, Patch, PatchParams, PostParams},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{collections::HashSet, net::IpAddr};
use uuid::Uuid;

use crate::state::AppState;

const HAPROXY_CONFIG_GENERATION_ANNOTATION: &str = "config.enclava.dev/haproxy-sha256";
const HAPROXY_CONFIG_APPLIED_ANNOTATION: &str = "config.enclava.dev/haproxy-sha256-applied";
const HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION: &str = "config.enclava.dev/haproxy-reload-error";
const HAPROXY_MUTATION_GENERATION_ANNOTATION: &str =
    "config.enclava.dev/haproxy-mutation-generation";
const HAPROXY_CONFIGMAP_SERIALIZED_BUDGET_BYTES: usize = 900 * 1024;
const KUBERNETES_CAS_ATTEMPTS: usize = 8;
const KUBERNETES_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const HAPROXY_ROLLOUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
const HAPROXY_ROLLOUT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// The in-pod reload watcher's container name in enclava-infra's
/// haproxy-tenant substrate (the container after `haproxy-config-init`).
/// Only the substrate can put it on a pod, so a settled DaemonSet whose
/// pods all lack it never writes the stamps the rollout wait polls. Pinned
/// by test against the template's name; never read from the environment.
const WATCHER_CONTAINER: &str = "haproxy-config-watcher";
/// Inactivity limits of an app backend (cap#587). The edge's shared 60 s
/// cut every request whose answer takes longer: nothing moves on the
/// connection until the app responds. 1860 s is a 30-minute app deadline
/// plus a minute, so the app's own deadline fires first.
///
/// The probes, with `tcp-ut` on the server line, keep what the 60 s also
/// did: drop the connection about a minute after a VM vanishes without a
/// FIN. Probes cover a connection waiting for its answer; `tcp-ut` covers
/// one with unacknowledged data, on which the kernel sends no probes.
///
/// App backends only. In-VM Caddy closes idle connections (5 min) and
/// unfinished handshakes and headers (60 s) itself; attestation-proxy,
/// behind the TEE backend, has no idle timeout and relies on the edge's 60 s.
const APP_BACKEND_INACTIVITY: &str = "  timeout tunnel 1860s
  option srvtcpka
  srvtcpka-idle 30s
  srvtcpka-intvl 10s
";

#[derive(Debug, thiserror::Error)]
pub enum EdgeRouteError {
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("Kubernetes client error: {0}")]
    Kube(#[from] kube::Error),
    #[error("haproxy ConfigMap {namespace}/{name} is missing data key 'haproxy.cfg'")]
    MissingConfig { namespace: String, name: String },
    #[error("Kubernetes HAProxy mutation exceeded its 30 second deadline")]
    ProviderWriteTimeout,
    #[error("Kubernetes HAProxy compare-and-swap retries were exhausted")]
    CasExhausted,
    #[error("HAProxy ConfigMap has invalid durable mutation generation metadata")]
    InvalidMutationGeneration,
    #[error("invalid hostname for HAProxy route: {0}")]
    InvalidHostname(#[from] ValidateError),
    #[error("invalid app name for HAProxy backend: {0}")]
    InvalidAppName(String),
    #[error("failed to serialize the HAProxy ConfigMap for its size check: {0}")]
    ConfigSerialization(serde_json::Error),
    #[error(
        "HAProxy ConfigMap serialized size {actual} bytes exceeds the {limit}-byte safety budget"
    )]
    ConfigTooLarge { actual: usize, limit: usize },
    #[error("Kubernetes accepted the HAProxy ConfigMap patch without returning the desired config")]
    ConfigNotApplied,
    #[error("the edge proxy did not apply config generation {expected} (per-pod: {actual:?})")]
    GenerationNotApplied {
        expected: String,
        actual: Option<String>,
    },
    #[error(
        "HAProxy DaemonSet rollout did not converge within 5 minutes{}",
        per_pod_suffix(.observations)
    )]
    DaemonSetRolloutTimeout { observations: Vec<String> },
    #[error(
        "no tenant HAProxy pod runs the reload watcher (container {container}): the per-pod \
         reload stamps this CAP polls are never written; apply the enclava-infra \
         haproxy-tenant substrate BEFORE this CAP image (DEPLOYMENT.md, \
         \"Tenant edge HAProxy upgrade order\"), or set \
         CAP_DISABLE_EDGE_RECONCILIATION as the emergency bypass - with it, \
         route writes do not converge{}",
        per_pod_suffix(.observations)
    )]
    WatcherAbsent {
        container: String,
        observations: Vec<String>,
    },
}

/// The per-pod suffix both startup diagnostics share: ` (per-pod: [a; b; c])`
/// through the 256-byte char-boundary summariser, or the named empty form
/// when a hung poll was cancelled before any observation existed.
fn per_pod_suffix(observations: &[String]) -> String {
    if observations.is_empty() {
        return " (no per-pod observation was collected)".to_string();
    }
    format!(" (per-pod: [{}])", summarize_per_pod(observations))
}

/// One summariser for every per-pod list an operator reads: the
/// observations joined with `; `, cut to 256 bytes on a char boundary (byte
/// 256 may fall inside a multi-byte character; `String::truncate` panics
/// otherwise) and marked with an ellipsis when cut.
fn summarize_per_pod(observations: &[String]) -> String {
    let mut summary = observations.join("; ");
    if summary.len() > 256 {
        let mut end = 256;
        while end > 0 && !summary.is_char_boundary(end) {
            end -= 1;
        }
        summary.truncate(end);
        summary.push('…');
    }
    summary
}

#[derive(Debug, thiserror::Error)]
pub enum EdgeReconciliationError {
    #[error("durable edge mutation fence failed")]
    Mutation(#[from] crate::mutation_leases::MutationLeaseError),
    #[error("edge runtime reconciliation failed")]
    Edge(#[from] EdgeRouteError),
}

#[derive(Clone, Debug)]
pub struct EdgeRouteConfig {
    pub namespace: String,
    pub configmap_name: String,
    pub daemonset_name: String,
}

impl EdgeRouteConfig {
    pub fn from_env() -> Self {
        Self {
            namespace: std::env::var("TENANT_HAPROXY_NAMESPACE")
                .unwrap_or_else(|_| "tenant-envoy".to_string()),
            configmap_name: std::env::var("TENANT_HAPROXY_CONFIGMAP")
                .unwrap_or_else(|_| "haproxy-tenant".to_string()),
            daemonset_name: std::env::var("TENANT_HAPROXY_DAEMONSET")
                .unwrap_or_else(|_| "haproxy-tenant".to_string()),
        }
    }
}

/// A single SNI -> backend route to add to the tenant HAProxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniRoute {
    /// Validated SNI hostname (FQDN).
    pub host: String,
    /// Validated HAProxy backend identifier (alphanumeric + underscore only).
    pub backend_name: String,
    /// Backend target `ip_or_hostname:port` -- not user input.
    pub target: String,
    /// Prepend a PROXY protocol v2 header carrying the client address. Only
    /// for app backends whose running ingress accepts it.
    pub proxy_protocol: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct DesiredEdgeApp {
    app_id: Uuid,
    name: String,
    namespace: String,
    domain: String,
    tee_domain: Option<String>,
    custom_domain: Option<String>,
    /// Outgoing custom domains with a pending swap (cap F1): while a
    /// marker exists the desired set keeps serving them alongside the
    /// row's domain, so a replacement never opens a zero-domain window.
    /// The swap settler deletes the markers once the rollout settles.
    #[sqlx(default)]
    swap_outgoing_domains: Vec<String>,
    org_slug: String,
}

impl SniRoute {
    pub fn new(host: &str, backend_name: &str, target: &str) -> Result<Self, EdgeRouteError> {
        validate_fqdn(host)?;
        if backend_name.is_empty()
            || !backend_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(EdgeRouteError::InvalidAppName(format!(
                "invalid backend name: {backend_name}"
            )));
        }
        // Target is constructed from a Service ClusterIP / DNS name + a
        // numeric port; we still strict-validate to keep the contract clear.
        if target.is_empty()
            || target
                .bytes()
                .any(|b| !b.is_ascii() || b.is_ascii_whitespace())
        {
            return Err(EdgeRouteError::InvalidAppName(format!(
                "invalid backend target: {target}"
            )));
        }
        Ok(Self {
            host: host.to_string(),
            backend_name: backend_name.to_string(),
            target: target.to_string(),
            proxy_protocol: false,
        })
    }
}

/// Insert two SNI routes (app + TEE) for an app under a single advisory lock.
pub async fn ensure_haproxy_routes(
    client: &Client,
    pool: &PgPool,
    config: &EdgeRouteConfig,
    mutation_generation: Option<i64>,
    routes: &[SniRoute],
) -> Result<(), EdgeRouteError> {
    mutate_haproxy_config(client, pool, config, mutation_generation, |current| {
        let mut out = current.to_string();
        for r in routes {
            out = render_route_into(&out, r);
        }
        out
    })
    .await?;

    for r in routes {
        tracing::info!(host = %r.host, backend = %r.backend_name, target = %r.target, "ensured tenant HAProxy SNI route");
    }
    Ok(())
}

pub async fn remove_haproxy_routes(
    client: &Client,
    pool: &PgPool,
    config: &EdgeRouteConfig,
    mutation_generation: Option<i64>,
    routes: &[(String, String)],
) -> Result<(), EdgeRouteError> {
    let changed = mutate_haproxy_config(client, pool, config, mutation_generation, |current| {
        let mut out = current.to_string();
        for (backend, host) in routes {
            out = remove_route_from(&out, backend, host);
        }
        out
    })
    .await?;

    if changed {
        for (backend, host) in routes {
            tracing::info!(host = %host, backend = %backend, "removed tenant HAProxy SNI route");
        }
    }
    Ok(())
}

/// Rebuild every CAP-owned route from current Postgres and Kubernetes state.
pub async fn reconcile_all_haproxy_routes(
    state: &AppState,
    operation_id: Uuid,
) -> Result<(), EdgeReconciliationError> {
    let fence = crate::mutation_leases::ResourceFence::edge_config();
    let lease = crate::mutation_leases::claim_resources(
        state,
        "edge_config_reconcile",
        operation_id,
        vec![fence.clone()],
    )
    .await?;
    let generation = lease
        .resource_generation(&fence)
        .ok_or(crate::mutation_leases::MutationLeaseError::Lost)?;
    lease
        .guard_provider(reconcile_all_haproxy_routes_for_generation(
            state, generation,
        ))
        .await??;
    lease.finish().await?;
    Ok(())
}

async fn reconcile_all_haproxy_routes_for_generation(
    state: &AppState,
    generation: i64,
) -> Result<(), EdgeRouteError> {
    let client = state.kube_client.clone();
    let config = EdgeRouteConfig::from_env();
    let (routes, unanswered) = load_desired_haproxy_routes(state, client.clone()).await?;
    // This full rebuild owns the global fence and reloads authoritative state
    // on every claim, so reset authority must survive a failed first lease.
    reconcile_haproxy_config_then(
        client.clone(),
        &config,
        Some(generation),
        true,
        |current| render_authoritative_haproxy_config(current, &routes),
        || log_unanswered_listener_lookups(unanswered),
    )
    .await?;
    let expected_generation = current_haproxy_config_generation(client.clone(), &config).await?;
    wait_for_haproxy_daemonset_rollout(client, &config, &expected_generation).await?;
    Ok(())
}

/// Startup waits out only an existing bounded mutation lease. Every provider
/// or database failure remains fatal and keeps readiness false.
pub async fn reconcile_all_haproxy_routes_at_startup(
    state: &AppState,
) -> Result<(), EdgeReconciliationError> {
    // One operation id for the whole wait, so every holder line of this
    // start names the same waiter (the background reconciler mints one per
    // attempt, as before).
    let operation_id = Uuid::new_v4();
    let mut announced = false;
    loop {
        match reconcile_all_haproxy_routes(state, operation_id).await {
            Err(EdgeReconciliationError::Mutation(
                crate::mutation_leases::MutationLeaseError::Busy,
            )) => {
                startup_wait_on_busy_fence(state, operation_id, &mut announced).await;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            result => return result,
        }
    }
}

/// One Busy arm of the startup wait: says once that the wait began, then
/// names the holder at WARN through `warn_claim_busy`'s process-global 30 s
/// window (its database read runs only when that window is due, so a poll
/// every 2 s never floods the log). The holder may be a previous dead
/// start or a live other replica, hence the neutral wording.
///
/// The wait's length, from source: LEASE_SECONDS 180 + RECLAIM_QUARANTINE_SECONDS 360 = 540 s from the holder's LAST renewal. Every claim sets
/// `reclaim_after = now + 540 s` and `renew_resources` re-arms it on each
/// heartbeat; `Drop` only stops the heartbeat (the row keeps its
/// owner_token), and the next claim succeeds only on `owner_token IS NULL
/// OR reclaim_after <= clock_timestamp()`. No `owner_token = NULL` writer
/// shortens the edge_config wait and RETAINED_FENCE_SETTLE_SECONDS is not
/// in this path - so a refused start's fence is reclaimable 510-540 s
/// after its death (about 9 minutes).
async fn startup_wait_on_busy_fence(state: &AppState, operation_id: Uuid, announced: &mut bool) {
    if !*announced {
        *announced = true;
        tracing::info!(
            "startup is waiting on the edge_config mutation fence; the holder is named at most every 30 s"
        );
    }
    crate::mutation_leases::warn_claim_busy(
        &state.db,
        "edge_config_reconcile",
        operation_id,
        None,
        &[crate::mutation_leases::ResourceFence::edge_config()],
    )
    .await;
}

/// The shared 30 s cadence of the edge background loops (the HAProxy
/// reconciler and the custom-domain swap settler) — one const so they
/// cannot drift apart (review suggestion).
const EDGE_BACKGROUND_LOOP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

pub fn spawn_haproxy_reconciler(state: AppState, shutdown: tokio_util::sync::CancellationToken) {
    crate::reconciler::spawn_reconciler("haproxy-reconciler", shutdown, async move {
        loop {
            tokio::time::sleep(EDGE_BACKGROUND_LOOP_INTERVAL).await;
            match haproxy_routes_need_reconciliation(&state).await {
                Ok(false) => continue,
                Ok(true) => {}
                Err(error) => {
                    tracing::warn!(%error, "could not inspect tenant HAProxy convergence");
                    continue;
                }
            }
            match reconcile_all_haproxy_routes(&state, Uuid::new_v4()).await {
                Ok(()) => {}
                Err(EdgeReconciliationError::Mutation(
                    crate::mutation_leases::MutationLeaseError::Busy,
                )) => {}
                Err(error) => {
                    tracing::warn!(%error, "tenant HAProxy reconciliation remains pending")
                }
            }
        }
    });
}

/// cap F1: settle pending custom-domain swaps. A swap marker keeps the
/// OUTGOING domain in the desired route set (no zero-domain window while
/// the replacement's certificate arrives); the marker is deleted only
/// once the app's workload rollout has settled — the serving certificate
/// then carries the row's (incoming) domain — and the HAProxy reconciler
/// removes the outgoing route on its next pass.
pub fn spawn_custom_domain_swap_settler(
    state: AppState,
    shutdown: tokio_util::sync::CancellationToken,
) {
    crate::reconciler::spawn_reconciler("custom-domain-swap-settler", shutdown, async move {
        loop {
            tokio::time::sleep(EDGE_BACKGROUND_LOOP_INTERVAL).await;
            if let Err(error) = settle_custom_domain_swaps(&state).await {
                tracing::warn!(%error, "custom-domain swap settlement remains pending");
            }
        }
    });
}

/// Total-time bound for one swap-settlement rollout probe. The kube client
/// carries no default total timeout, and the settler must never stall
/// behind a hung StatefulSet GET (the next pass retries).
const SWAP_SETTLEMENT_PROBE_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

async fn settle_custom_domain_swaps(state: &AppState) -> Result<(), sqlx::Error> {
    // The row's domain is captured WITH the probe: the settlement proof is
    // only valid for that row state. A concurrent replacement flips the
    // row and inserts fresh markers; the DELETE is scoped to the fetched
    // list AND re-checks the row, so a stale proof can never retire a
    // newer swap's markers (review: TOCTOU between the probe and the
    // delete).
    let apps: Vec<(Uuid, String, String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT app.id, app.name, app.namespace, app.custom_domain
           FROM apps AS app
           JOIN custom_domain_swaps AS s ON s.app_id = app.id
          ORDER BY app.id",
    )
    .fetch_all(&state.db)
    .await?;
    let engine = enclava_engine::apply::engine::ApplyEngine::new(
        state.kube_client.clone(),
        enclava_engine::apply::types::ApplyConfig::default(),
    );
    for (app_id, name, namespace, probed_row_domain) in apps {
        let probe = crate::deploy::workload_rollout_settled(&engine, &namespace, &name);
        let verdict = match tokio::time::timeout(SWAP_SETTLEMENT_PROBE_BOUND, probe).await {
            Ok(verdict) => verdict,
            Err(_) => {
                tracing::warn!(
                    app_id = %app_id,
                    "swap settlement probe exceeded its bound; keeping the outgoing domain served"
                );
                continue;
            }
        };
        if !swap_settlement_verdict(verdict) {
            continue;
        }
        // The rollout has settled: the serving certificate carries the
        // row's domain. A stale proof must apply NOTHING: if the row moved
        // since the probe (a concurrent replacement or a flip-back), the
        // settlement waits for a fresh proof against the new row state —
        // releasing the outgoing DNS records while their route markers
        // survive would let another app claim the released domain while
        // this app still routes it (review: stale route for a released
        // domain).
        let outgoing: Vec<String> = sqlx::query_scalar(
            "SELECT outgoing_domain FROM custom_domain_swaps WHERE app_id = $1 ORDER BY outgoing_domain",
        )
        .bind(app_id)
        .fetch_all(&state.db)
        .await?;
        let row_domain: Option<String> =
            sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&state.db)
                .await?;
        if row_domain != probed_row_domain {
            tracing::info!(
                app_id = %app_id,
                "swap settlement proof is stale (the row moved); keeping the outgoing domain served"
            );
            continue;
        }
        // Claim the outgoing domains' dns/edge fences for the destructive
        // steps: a concurrent `verify <outgoing> --replace` (this app or
        // another) holds the same fences, so the DNS release and any
        // concurrent claim of the domain cannot interleave. Busy means a
        // request is mid-flight — skip the pass and retry.
        let mut resources = Vec::new();
        for domain in &outgoing {
            resources.push(crate::mutation_leases::ResourceFence::dns(domain));
            resources.push(crate::mutation_leases::ResourceFence::edge(domain));
        }
        let lease = match crate::mutation_leases::claim_resources(
            state,
            "custom_domain_swap_settle",
            Uuid::new_v4(),
            resources,
        )
        .await
        {
            Ok(lease) => lease,
            Err(crate::mutation_leases::MutationLeaseError::Busy) => continue,
            Err(error) => {
                tracing::warn!(
                    app_id = %app_id,
                    %error,
                    "swap settlement lease claim failed; retrying on the next pass"
                );
                continue;
            }
        };
        // Retire the outgoing domains' DNS records first (idempotent; a
        // failure keeps the markers for the next pass) and then drop the
        // fetched markers so the reconciler stops serving the outgoing
        // domains.
        let mut dns_failed = false;
        for domain in &outgoing {
            if row_domain.as_deref() == Some(domain.as_str()) {
                continue;
            }
            if let Err(error) = crate::dns::delete_dns_record(
                &state.db,
                &state.http_client,
                state.dns.as_ref(),
                app_id,
                domain,
            )
            .await
            {
                tracing::warn!(
                    app_id = %app_id,
                    domain = %domain,
                    %error,
                    "outgoing-domain DNS cleanup failed; retrying on the next settlement pass"
                );
                dns_failed = true;
            }
        }
        let removed = if dns_failed {
            0
        } else {
            // cap#436 review follow-up (2): a hard sqlx error here must
            // not propagate past the lease — `?` skipped lease.finish(),
            // stranding the outgoing domain fences on the mutation-lease
            // reclaim clock. The markers stay for the next settlement
            // pass (the same retry semantics as the DNS-failure path
            // above); the lease is released now, so a same-key fence
            // claim never waits on the reclaim clock for a failure the
            // next pass would retry anyway.
            match retire_settled_swap_markers(&state.db, app_id, &outgoing, &probed_row_domain)
                .await
            {
                Ok(removed) => removed,
                Err(error) => {
                    tracing::warn!(
                        app_id = %app_id,
                        %error,
                        "settled-swap marker retirement failed; the markers stay for the next settlement pass"
                    );
                    0
                }
            }
        };
        if let Err(error) = lease.finish().await {
            tracing::warn!(
                app_id = %app_id,
                %error,
                "swap settlement lease release failed; the reclaim clock will free the fences"
            );
        }
        tracing::info!(
            app_id = %app_id,
            removed,
            "custom-domain swap settled: the rollout serves the row's domain; outgoing route(s) may now be removed"
        );
    }
    Ok(())
}

/// Retire the swap markers the settler proved settled. The DELETE is
/// scoped to the fetched list (a marker inserted by a concurrent
/// replacement after the fetch survives with its own proof) and guarded by
/// the row state the proof was taken against (a row flip — replacement or
/// flip-back — fails the guard, so a stale proof can never retire a newer
/// swap's markers).
pub(crate) async fn retire_settled_swap_markers(
    pool: &PgPool,
    app_id: Uuid,
    outgoing: &[String],
    probed_row_domain: &Option<String>,
) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "DELETE FROM custom_domain_swaps
          WHERE app_id = $1
            AND outgoing_domain = ANY($2)
            AND (SELECT custom_domain FROM apps WHERE id = $1) IS NOT DISTINCT FROM $3",
    )
    .bind(app_id)
    .bind(outgoing)
    .bind(probed_row_domain)
    .execute(pool)
    .await
    .map(|result| result.rows_affected())
}

/// Whether a rollout probe outcome authorizes deleting a swap marker: only
/// a positively settled rollout does. A missing workload (None — not yet
/// deployed), an in-flight rollout (Some(false)), a probe error, and a
/// probe that exceeds its bound all keep the outgoing domain served.
fn swap_settlement_verdict(verdict: Result<Option<bool>, crate::deploy::DeployError>) -> bool {
    matches!(verdict, Ok(Some(true)))
}

async fn haproxy_routes_need_reconciliation(state: &AppState) -> Result<bool, EdgeRouteError> {
    let client = state.kube_client.clone();
    let config = EdgeRouteConfig::from_env();
    let (routes, unanswered) = load_desired_haproxy_routes(state, client.clone()).await?;
    let cm_api: Api<ConfigMap> = Api::namespaced(client.clone(), &config.namespace);
    let cm = cm_api.get(&config.configmap_name).await?;
    let current = cm
        .data
        .as_ref()
        .and_then(|data| data.get("haproxy.cfg"))
        .ok_or_else(|| EdgeRouteError::MissingConfig {
            namespace: config.namespace.clone(),
            name: config.configmap_name.clone(),
        })?;
    let durable_generation: Option<i64> = sqlx::query_scalar(
        "SELECT generation
           FROM external_resource_mutation_leases
          WHERE resource_scope = 'edge_config'
            AND resource_key = 'global'",
    )
    .fetch_optional(&state.db)
    .await?;
    if durable_generation != Some(configmap_mutation_generation(&cm)?)
        || render_authoritative_haproxy_config(current, &routes) != *current
    {
        return Ok(true);
    }

    let rollout =
        haproxy_daemonset_rollout_complete(client, &config, &haproxy_config_generation(current))
            .await;
    // An incomplete rollout leads to a rebuild, which reports its own count.
    // A failed read does not, so this pass reports here.
    if !matches!(&rollout, Ok(rollout) if !rollout.complete) {
        log_unanswered_listener_lookups(unanswered);
    }
    Ok(!rollout?.complete)
}

// The counts logged on this thread. Tests run in parallel, which makes
// capturing the log line itself unreliable.
#[cfg(test)]
thread_local! {
    pub(crate) static UNANSWERED_SUMMARIES: std::cell::RefCell<Vec<usize>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// One line per reconcile pass, only when some app's lookup gave no answer.
fn log_unanswered_listener_lookups(apps: usize) {
    if apps > 0 {
        #[cfg(test)]
        UNANSWERED_SUMMARIES.with_borrow_mut(|summaries| summaries.push(apps));
        tracing::warn!(
            apps,
            "apps with unanswered PROXY listener lookups on this pass (no answer, or the shared time budget ran out); this pass renders them without the PROXY protocol"
        );
    }
}

async fn load_desired_haproxy_routes(
    state: &AppState,
    client: Client,
) -> Result<(Vec<SniRoute>, usize), EdgeRouteError> {
    let apps = load_desired_edge_apps(&state.db).await?;
    let send_proxy_protocol = state
        .attestation
        .as_ref()
        .is_some_and(|config| config.ingress_proxy_protocol.accept().is_some());
    let mut routes = Vec::new();
    let mut lookups = Vec::new();
    for app in apps {
        let Some(address) =
            resolve_existing_service_address(client.clone(), &app.name, &app.namespace).await?
        else {
            tracing::warn!(
                app_id = %app.app_id,
                "excluding HAProxy route because its workload Service is absent"
            );
            continue;
        };
        let app_backend = backend_name_for(&app.org_slug, &app.name, BackendTag::App)?;
        let tee_backend = backend_name_for(&app.org_slug, &app.name, BackendTag::Tee)?;
        let first_route = routes.len();
        routes.push(SniRoute::new(
            &app.domain,
            &app_backend,
            &format!("{address}:443"),
        )?);
        if let Some(tee_domain) = app.tee_domain.as_deref() {
            routes.push(SniRoute::new(
                tee_domain,
                &tee_backend,
                &format!("{address}:8081"),
            )?);
        }
        if let Some(custom_domain) = app.custom_domain.as_deref() {
            routes.push(SniRoute::new(
                custom_domain,
                &app_backend,
                &format!("{address}:443"),
            )?);
        }
        for outgoing in &app.swap_outgoing_domains {
            // cap F1: a pending swap keeps the outgoing domain served until
            // the settler deletes the marker (the rollout has settled and
            // the serving certificate carries the row's domain by then).
            routes.push(SniRoute::new(
                outgoing,
                &app_backend,
                &format!("{address}:443"),
            )?);
        }
        if send_proxy_protocol {
            lookups.push((
                first_route..routes.len(),
                app_backend,
                app.name,
                app.namespace,
            ));
        }
    }
    // Together and under one deadline: the rebuild holds the global edge fence.
    let deadline = tokio::time::Instant::now() + PROXY_LISTENER_LOOKUP_DEADLINE;
    let mut reads = Vec::with_capacity(lookups.len());
    for (_, _, name, namespace) in &lookups {
        let (client, name, namespace) = (client.clone(), name.clone(), namespace.clone());
        reads.push(async move {
            // Its own limit, from when it starts: silent apps free their
            // slots while the shared deadline still has time for the rest.
            let own = tokio::time::Instant::now() + PROXY_LISTENER_APP_DEADLINE;
            pods_accept_proxy_protocol(client, name, namespace, deadline.min(own)).await
        });
    }
    // Unordered, so a silent lookup holds one slot and not the answers behind it.
    let mut answers = futures::stream::iter(
        reads
            .into_iter()
            .enumerate()
            .map(|(index, read)| async move { (index, read.await) }),
    )
    .buffer_unordered(16);
    let mut unanswered = 0;
    while let Some((index, accepts)) = answers.next().await {
        let (range, app_backend, _, _) = &lookups[index];
        unanswered += usize::from(accepts.is_none());
        set_proxy_protocol(
            &mut routes[range.clone()],
            app_backend,
            accepts.unwrap_or(false),
        );
    }
    Ok((routes, unanswered))
}

async fn load_desired_edge_apps(pool: &PgPool) -> Result<Vec<DesiredEdgeApp>, sqlx::Error> {
    sqlx::query_as::<_, DesiredEdgeApp>(
        "SELECT app.id AS app_id, app.name, app.namespace, app.domain,
                app.tee_domain, app.custom_domain,
                COALESCE(
                    (SELECT array_agg(s.outgoing_domain ORDER BY s.outgoing_domain)
                       FROM custom_domain_swaps AS s
                      WHERE s.app_id = app.id),
                    '{}'
                ) AS swap_outgoing_domains,
                organization.cust_slug AS org_slug
           FROM apps AS app
           JOIN organizations AS organization ON organization.id = app.org_id
           LEFT JOIN LATERAL (
                SELECT deployment.status
                  FROM deployments AS deployment
                 WHERE deployment.app_id = app.id
                   AND deployment.status IN (
                        'watching'::deploy_status_enum,
                        'healthy'::deploy_status_enum
                   )
                   AND (
                        EXISTS (
                            SELECT 1
                              FROM deployment_apply_jobs AS job
                             WHERE job.deployment_id = deployment.id
                        )
                        -- Legacy deployments predate apply jobs; a healthy
                        -- one still proves a live workload.
                        OR deployment.status = 'healthy'::deploy_status_enum
                   )
                 ORDER BY deployment.created_at DESC, deployment.id DESC
                 LIMIT 1
           ) AS latest ON true
          WHERE (
                (
                    latest.status IS NOT NULL
                    AND app.status IN (
                        'creating'::app_status_enum,
                        'running'::app_status_enum
                    )
                )
                -- Failed teardown can restore the app's prior status. Keep
                -- its routes until teardown completes so the owner can unlock
                -- the TEE before retrying deletion.
                OR (
                    app.workload_teardown_required
                    AND app.workload_teardown_completed_at IS NULL
                )
                -- A failed app whose earlier deployment is still healthy
                -- may have its previous workload live: apply/rollout
                -- failures do not stop the old TEE, and a held redeploy
                -- writes customer config to that domain. This is the same
                -- prior-healthy evidence that arms the hold.
                OR (
                    app.status = 'failed'::app_status_enum
                    AND EXISTS (
                        SELECT 1
                          FROM deployments AS earlier
                         WHERE earlier.app_id = app.id
                           AND earlier.status = 'healthy'::deploy_status_enum
                    )
                )
          )
          ORDER BY app.id",
    )
    .fetch_all(pool)
    .await
}

async fn mutate_haproxy_config<F>(
    client: &Client,
    _pool: &PgPool,
    config: &EdgeRouteConfig,
    mutation_generation: Option<i64>,
    mutate: F,
) -> Result<bool, EdgeRouteError>
where
    F: Fn(&str) -> String,
{
    // Runtime callers already own the durable global edge_config generation.
    // Do not hold a second PostgreSQL connection across Kubernetes I/O: with a
    // two-connection pool that would starve both job and mutation heartbeats.
    mutate_haproxy_config_with_client(_pool, client.clone(), config, mutation_generation, mutate)
        .await
}

async fn mutate_haproxy_config_with_client<F>(
    _pool: &PgPool,
    client: Client,
    config: &EdgeRouteConfig,
    mutation_generation: Option<i64>,
    mutate: F,
) -> Result<bool, EdgeRouteError>
where
    F: Fn(&str) -> String,
{
    reconcile_haproxy_config(client, config, mutation_generation, false, mutate).await
}

async fn reconcile_haproxy_config<F>(
    client: Client,
    config: &EdgeRouteConfig,
    mutation_generation: Option<i64>,
    allow_generation_reset: bool,
    mutate: F,
) -> Result<bool, EdgeRouteError>
where
    F: Fn(&str) -> String,
{
    reconcile_haproxy_config_then(
        client,
        config,
        mutation_generation,
        allow_generation_reset,
        mutate,
        || {},
    )
    .await
}

/// [`reconcile_haproxy_config`], calling `config_settled` once the ConfigMap
/// holds the config and before anything is asked of the DaemonSet, or when
/// every write of it lost the compare-and-swap.
async fn reconcile_haproxy_config_then<F>(
    client: Client,
    config: &EdgeRouteConfig,
    mutation_generation: Option<i64>,
    allow_generation_reset: bool,
    mutate: F,
    config_settled: impl FnOnce(),
) -> Result<bool, EdgeRouteError>
where
    F: Fn(&str) -> String,
{
    let cm_api: Api<ConfigMap> = Api::namespaced(client.clone(), &config.namespace);
    let mut changed = false;
    let mut converged = false;
    for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        let mut cm = cm_api.get(&config.configmap_name).await?;
        let current = cm
            .data
            .as_ref()
            .and_then(|data| data.get("haproxy.cfg"))
            .cloned()
            .ok_or_else(|| EdgeRouteError::MissingConfig {
                namespace: config.namespace.clone(),
                name: config.configmap_name.clone(),
            })?;
        let current_mutation_generation = configmap_mutation_generation(&cm)?;
        if let Some(expected_generation) = mutation_generation
            && current_mutation_generation > expected_generation
            && !allow_generation_reset
        {
            // This closure belongs to an older durable resource owner. Never
            // recompute it atop the newer intent after an RV conflict.
            return Ok(false);
        }
        let updated = mutate(&current);
        let mutation_generation_changed =
            mutation_generation.is_some_and(|expected| current_mutation_generation != expected);
        if updated == current && !mutation_generation_changed {
            converged = true;
            break;
        }
        let serialized_size = serialized_configmap_size_with_config(&cm, &updated)
            .map_err(EdgeRouteError::ConfigSerialization)?;
        if serialized_size > HAPROXY_CONFIGMAP_SERIALIZED_BUDGET_BYTES
            && updated.len() >= current.len()
        {
            return Err(EdgeRouteError::ConfigTooLarge {
                actual: serialized_size,
                limit: HAPROXY_CONFIGMAP_SERIALIZED_BUDGET_BYTES,
            });
        }
        cm.data
            .get_or_insert_default()
            .insert("haproxy.cfg".to_string(), updated.clone());
        if let Some(expected_generation) = mutation_generation {
            cm.metadata.annotations.get_or_insert_default().insert(
                HAPROXY_MUTATION_GENERATION_ANNOTATION.to_string(),
                expected_generation.to_string(),
            );
        }
        match bounded_kube_write(cm_api.replace(
            &config.configmap_name,
            &PostParams::default(),
            &cm,
        ))
        .await
        {
            Ok(replaced)
                if replaced
                    .data
                    .as_ref()
                    .and_then(|data| data.get("haproxy.cfg"))
                    .map(String::as_str)
                    == Some(updated.as_str()) =>
            {
                changed |= updated != current;
                converged = true;
                break;
            }
            Ok(_) => return Err(EdgeRouteError::ConfigNotApplied),
            Err(EdgeRouteError::Kube(error)) if is_kubernetes_conflict(&error) => continue,
            Err(error) => return Err(error),
        }
    }
    config_settled();
    if !converged {
        return Err(EdgeRouteError::CasExhausted);
    }

    let ds_api: Api<DaemonSet> = Api::namespaced(client, &config.namespace);
    for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        // Always derive the rollout generation from the latest ConfigMap. A
        // delayed older writer can therefore repair, but never roll back, a
        // newer ConfigMap publication.
        let cm = cm_api.get(&config.configmap_name).await?;
        let current = cm
            .data
            .as_ref()
            .and_then(|data| data.get("haproxy.cfg"))
            .ok_or_else(|| EdgeRouteError::MissingConfig {
                namespace: config.namespace.clone(),
                name: config.configmap_name.clone(),
            })?;
        let generation = haproxy_config_generation(current);
        let daemonset = ds_api.get(&config.daemonset_name).await?;
        if daemonset_config_generation(&daemonset) == Some(generation.as_str()) {
            return Ok(changed);
        }
        // C6: the DaemonSet spec belongs to ansible; CAP never replaces the
        // object, it merge-patches exactly one top-level annotation.
        // Daemonset-level annotations do not roll pods, so this write is a
        // publication, not a rollout: the in-pod watcher sidecar delivers
        // the config as a master-worker reload and stamps each pod's
        // applied hash, which the wait below polls. The patch carries the
        // object's current resourceVersion so an intervening DaemonSet
        // write is a 409 the CAS loop retries on (merge patches do not
        // otherwise compare-and-swap).
        let mut patch_metadata = serde_json::json!({
            "annotations": {
                HAPROXY_CONFIG_GENERATION_ANNOTATION: generation.clone(),
            }
        });
        if let Some(resource_version) = &daemonset.metadata.resource_version {
            patch_metadata["resourceVersion"] = serde_json::json!(resource_version);
        }
        let patch = serde_json::json!({ "metadata": patch_metadata });
        match bounded_kube_write(ds_api.patch(
            &config.daemonset_name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        ))
        .await
        {
            Ok(replaced) => {
                let applied = daemonset_config_generation(&replaced);
                if applied != Some(generation.as_str()) {
                    return Err(EdgeRouteError::GenerationNotApplied {
                        expected: generation,
                        actual: applied.map(str::to_string),
                    });
                }
                changed = true;
            }
            Err(EdgeRouteError::Kube(error)) if is_kubernetes_conflict(&error) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(EdgeRouteError::CasExhausted)
}

async fn bounded_kube_write<F, T>(future: F) -> Result<T, EdgeRouteError>
where
    F: std::future::Future<Output = Result<T, kube::Error>>,
{
    tokio::time::timeout(KUBERNETES_WRITE_TIMEOUT, future)
        .await
        .map_err(|_| EdgeRouteError::ProviderWriteTimeout)?
        .map_err(EdgeRouteError::Kube)
}

fn is_kubernetes_conflict(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(response) if response.code == 409)
}

fn haproxy_config_generation(config: &str) -> String {
    hex::encode(Sha256::digest(config.as_bytes()))
}

fn configmap_mutation_generation(configmap: &ConfigMap) -> Result<i64, EdgeRouteError> {
    configmap
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(HAPROXY_MUTATION_GENERATION_ANNOTATION))
        .map(|generation| {
            generation
                .parse::<i64>()
                .ok()
                .filter(|generation| *generation >= 0)
                .ok_or(EdgeRouteError::InvalidMutationGeneration)
        })
        .transpose()
        .map(|generation| generation.unwrap_or(0))
}

fn daemonset_config_generation(daemonset: &DaemonSet) -> Option<&str> {
    // The hash lives on the DaemonSet's own metadata (top-level): a
    // daemonset-level annotation does not roll pods, so writing it is a
    // publication, not a rollout. A stale pod-template annotation of the
    // same key may linger on live DaemonSets during the interim after the
    // substrate PR lands (old CAP kept writing it there) and must never be
    // read as the generation - which is also why this function never
    // touches spec.template.
    daemonset
        .metadata
        .annotations
        .as_ref()?
        .get(HAPROXY_CONFIG_GENERATION_ANNOTATION)
        .map(String::as_str)
}

async fn wait_for_haproxy_daemonset_rollout(
    client: Client,
    config: &EdgeRouteConfig,
    expected_generation: &str,
) -> Result<(), EdgeRouteError> {
    wait_for_haproxy_daemonset_rollout_within(
        client,
        config,
        expected_generation,
        HAPROXY_ROLLOUT_TIMEOUT,
    )
    .await
}

/// The rollout wait under a caller-given bound (the public form passes the
/// 300 s constant; tests pass shorter ones). The bound is enforced twice by
/// design: the loop returns the informative `DaemonSetRolloutTimeout` with
/// the observations of the poll it just made as soon as the NEXT poll could
/// no longer finish before the deadline, and `tokio::time::timeout` stays
/// the hard arm that cancels a hung poll - which reports the empty form,
/// since that poll's observations never existed.
async fn wait_for_haproxy_daemonset_rollout_within(
    client: Client,
    config: &EdgeRouteConfig,
    expected_generation: &str,
    limit: std::time::Duration,
) -> Result<(), EdgeRouteError> {
    let deadline = tokio::time::Instant::now() + limit;
    tokio::time::timeout(limit, async {
        loop {
            let poll =
                haproxy_daemonset_rollout_complete(client.clone(), config, expected_generation)
                    .await?;
            if poll.complete {
                return Ok(());
            }
            if tokio::time::Instant::now() + HAPROXY_ROLLOUT_POLL_INTERVAL >= deadline {
                return Err(EdgeRouteError::DaemonSetRolloutTimeout {
                    observations: poll.observations,
                });
            }
            tokio::time::sleep(HAPROXY_ROLLOUT_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| EdgeRouteError::DaemonSetRolloutTimeout {
        observations: Vec::new(),
    })?
}

async fn current_haproxy_config_generation(
    client: Client,
    config: &EdgeRouteConfig,
) -> Result<String, EdgeRouteError> {
    let configmaps: Api<ConfigMap> = Api::namespaced(client, &config.namespace);
    let configmap = configmaps.get(&config.configmap_name).await?;
    let current = configmap
        .data
        .as_ref()
        .and_then(|data| data.get("haproxy.cfg"))
        .ok_or_else(|| EdgeRouteError::MissingConfig {
            namespace: config.namespace.clone(),
            name: config.configmap_name.clone(),
        })?;
    Ok(haproxy_config_generation(current))
}

/// One poll of the rollout: the verdict, and the per-pod observations it
/// was built from (empty when the DaemonSet status itself was not complete
/// - the pods are not inspected before that).
#[derive(Debug)]
struct RolloutPoll {
    complete: bool,
    observations: Vec<String>,
}

async fn haproxy_daemonset_rollout_complete(
    client: Client,
    config: &EdgeRouteConfig,
    expected_generation: &str,
) -> Result<RolloutPoll, EdgeRouteError> {
    let daemonsets: Api<DaemonSet> = Api::namespaced(client.clone(), &config.namespace);
    let daemonset = daemonsets.get(&config.daemonset_name).await?;
    if !daemonset_rollout_status_complete(&daemonset, expected_generation) {
        return Ok(RolloutPoll {
            complete: false,
            observations: Vec::new(),
        });
    }
    let pods: Api<Pod> = Api::namespaced(client, &config.namespace);
    let pods = pods.list(&ListParams::default()).await?;
    match daemonset_pods_rollout_complete(&daemonset, &pods.items, expected_generation)? {
        DaemonSetPodsRollout::Complete => Ok(RolloutPoll {
            complete: true,
            observations: Vec::new(),
        }),
        DaemonSetPodsRollout::Incomplete { observations } => Ok(RolloutPoll {
            complete: false,
            observations,
        }),
    }
}

fn daemonset_rollout_status_complete(daemonset: &DaemonSet, expected_generation: &str) -> bool {
    if daemonset_config_generation(daemonset) != Some(expected_generation) {
        return false;
    }
    let Some(generation) = daemonset.metadata.generation else {
        return false;
    };
    let Some(status) = daemonset.status.as_ref() else {
        return false;
    };
    let desired = status.desired_number_scheduled;
    desired > 0
        && status
            .observed_generation
            .is_some_and(|observed| observed >= generation)
        && status.updated_number_scheduled == Some(desired)
        && status.number_ready == desired
        && status.number_available == Some(desired)
        && status.number_unavailable.unwrap_or_default() == 0
        && status.number_misscheduled == 0
}

/// Per-pod rollout verdict for the reload-delivery model.
///
/// `Complete` means every owned pod's applied hash equals the expected
/// generation (and the pods are Ready and not deleting). A reload-error
/// marker on any owned pod is returned as `Err(GenerationNotApplied)`
/// directly: the in-pod watcher already tried and the master rejected the
/// config, so waiting cannot converge - the caller fails fast instead of
/// polling to the 300 s timeout. `Incomplete` is every transient state
/// (reload still in flight, stamp not yet written, pod briefly not
/// Ready).
#[derive(Debug)]
enum DaemonSetPodsRollout {
    Complete,
    Incomplete { observations: Vec<String> },
}
fn daemonset_pods_rollout_complete(
    daemonset: &DaemonSet,
    pods: &[Pod],
    expected_generation: &str,
) -> Result<DaemonSetPodsRollout, EdgeRouteError> {
    let Some(uid) = daemonset.metadata.uid.as_deref() else {
        return Ok(DaemonSetPodsRollout::Incomplete {
            observations: Vec::new(),
        });
    };
    let Some(desired) = daemonset
        .status
        .as_ref()
        .map(|status| status.desired_number_scheduled)
        .filter(|desired| *desired > 0)
    else {
        return Ok(DaemonSetPodsRollout::Incomplete {
            observations: Vec::new(),
        });
    };
    let owned = pods.iter().filter(|pod| {
        pod.metadata
            .owner_references
            .as_ref()
            .is_some_and(|owners| {
                owners
                    .iter()
                    .any(|owner| owner.controller == Some(true) && owner.uid == uid)
            })
    });
    let mut count = 0;
    let mut observations: Vec<String> = Vec::new();
    let mut failed = false;
    let mut incomplete = false;
    let mut watcher_present = false;
    let mut unready_or_deleting = false;
    for pod in owned {
        count += 1;
        // Only `spec.containers` counts: the substrate's init container
        // (`haproxy-config-init`) is an initContainer, and a crashed
        // watcher keeps its place in the spec.
        if pod
            .spec
            .iter()
            .flat_map(|spec| spec.containers.iter())
            .any(|container| container.name == WATCHER_CONTAINER)
        {
            watcher_present = true;
        }
        let annotations = pod.metadata.annotations.as_ref();
        let applied = annotations
            .and_then(|annotations| annotations.get(HAPROXY_CONFIG_APPLIED_ANNOTATION))
            .map(String::as_str);
        let reload_error = annotations
            .and_then(|annotations| annotations.get(HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION))
            .map(String::as_str);
        // Freshness: the watcher prefixes the reload-error marker with the
        // sha256 of the config its failed reload attempted. A marker naming
        // a different generation is a stale failure from before this
        // publication - the correction is still in flight - so it must not
        // fail the wait (the startup reconciler publishes the correction
        // BEFORE polling; an unconditional fail-fast would abort startup on
        // the previous config's marker while the watcher is already
        // delivering the fixed one). A marker that does not parse as a
        // hash-prefixed value is likewise not treated as fresh.
        let fresh_reload_error = reload_error.is_some_and(|error| {
            error
                .split_once(' ')
                .is_some_and(|(attempted, _)| attempted == expected_generation)
        });
        // Only the watcher's runtime stamp counts: a leftover pod-template
        // annotation (same key family, written by old CAP during the
        // interim) never satisfies this check.
        let exact_generation = applied == Some(expected_generation);
        if !exact_generation {
            let name = pod.metadata.name.as_deref().unwrap_or("<unnamed>");
            let observed = match reload_error {
                Some(error) => format!("{name}: reload-error: {error}"),
                None => match applied {
                    Some(applied) => format!("{name}: applied {applied}"),
                    None => format!("{name}: no applied stamp"),
                },
            };
            observations.push(observed);
            if fresh_reload_error {
                // The watcher reported a failed reload of exactly this
                // generation: the master rejected the config and the old
                // one keeps serving. Polling cannot converge until the
                // config is fixed.
                failed = true;
            }
        }
        let ready = pod.status.as_ref().is_some_and(|status| {
            status.conditions.as_ref().is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|condition| condition.type_ == "Ready" && condition.status == "True")
            })
        });
        if !ready || pod.metadata.deletion_timestamp.is_some() {
            unready_or_deleting = true;
        }
        if !exact_generation || !ready || pod.metadata.deletion_timestamp.is_some() {
            incomplete = true;
        }
    }
    if failed {
        return Err(EdgeRouteError::GenerationNotApplied {
            expected: expected_generation.to_string(),
            actual: Some(summarize_per_pod(&observations)),
        });
    }
    // Fail fast only on a SETTLED set: count == desired, every owned pod
    // Ready and not deleting (the status was already complete on this
    // path). Every transient "not yet" - a mid-rollout status, an unready
    // or deleting pod - returns Incomplete above/below instead; a settled
    // set without the watcher container can never converge, because
    // nothing will ever write the stamps.
    if count == desired as usize && !unready_or_deleting && !watcher_present {
        return Err(EdgeRouteError::WatcherAbsent {
            container: WATCHER_CONTAINER.to_string(),
            observations,
        });
    }
    if incomplete || count != desired as usize {
        return Ok(DaemonSetPodsRollout::Incomplete { observations });
    }
    Ok(DaemonSetPodsRollout::Complete)
}

fn serialized_configmap_size_with_config(
    configmap: &ConfigMap,
    updated: &str,
) -> Result<usize, serde_json::Error> {
    let mut prospective = configmap.clone();
    prospective
        .data
        .get_or_insert_default()
        .insert("haproxy.cfg".to_string(), updated.to_string());
    serde_json::to_vec(&prospective).map(|serialized| serialized.len())
}

/// Build a backend identifier scoped by tenant `org_slug` and tagged by the
/// destination port (`app` for the workload, `tee` for the attestation
/// channel). Both inputs validate; tenant scoping prevents two orgs that pick
/// the same `app_name` from colliding on the HAProxy backend block.
pub fn backend_name_for(
    org_slug: &str,
    app_name: &str,
    tag: BackendTag,
) -> Result<String, EdgeRouteError> {
    validate_org_slug(org_slug)?;
    validate_app_name_legacy(app_name)?;
    let sanitized = app_name.replace('-', "_");
    Ok(format!("be_cap_{org_slug}_{sanitized}_{}", tag.as_str()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendTag {
    App,
    Tee,
}

impl BackendTag {
    fn as_str(self) -> &'static str {
        match self {
            BackendTag::App => "app",
            BackendTag::Tee => "tee",
        }
    }
}

/// True when the edge error is Kubernetes NotFound for the looked-up
/// object — e.g. the app's Service on an app that was never deployed
/// (cap#422: the same-domain re-verification path distinguishes
/// "not deployed" from real backend failures this way, mirroring the
/// first-verification rule). `resolve_backend_target`'s other callers are
/// unaffected.
pub fn is_kube_not_found(error: &EdgeRouteError) -> bool {
    matches!(
        error,
        EdgeRouteError::Kube(kube::Error::Api(api)) if api.code == 404
    )
}

/// Build the backend target string for a Service in the given namespace and
/// port. Inputs are validated DNS labels; the namespace and app come from
/// trusted DB rows but we still validate as defense in depth.
pub async fn resolve_backend_target(
    client: &Client,
    app_name: &str,
    namespace: &str,
    port: u16,
) -> Result<String, EdgeRouteError> {
    let service_api: Api<Service> = Api::namespaced(client.clone(), namespace);
    let service = service_api.get(app_name).await?;
    let cluster_ip = service
        .spec
        .and_then(|spec| spec.cluster_ip)
        .filter(|ip| !ip.is_empty() && ip != "None")
        .unwrap_or_else(|| format!("{app_name}.{namespace}.svc.cluster.local"));
    Ok(format!("{cluster_ip}:{port}"))
}

async fn resolve_existing_service_address(
    client: Client,
    app_name: &str,
    namespace: &str,
) -> Result<Option<String>, EdgeRouteError> {
    validate_app_name_legacy(app_name)
        .map_err(|_| EdgeRouteError::InvalidAppName(format!("invalid app name: {app_name}")))?;
    let service_api: Api<Service> = Api::namespaced(client, namespace);
    let service = match service_api.get(app_name).await {
        Ok(service) => service,
        Err(kube::Error::Api(error)) if error.code == 404 => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some(
        service
            .spec
            .and_then(|spec| spec.cluster_ip)
            .filter(|ip| !ip.is_empty() && ip != "None")
            .unwrap_or_else(|| format!("{app_name}.{namespace}.svc.cluster.local")),
    ))
}

pub(crate) const PROXY_LISTENER_LOOKUP_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(5);
const PROXY_LISTENER_APP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether a pod spec takes its Caddyfile from the ConfigMap that accepts the
/// PROXY protocol: the volume behind the ingress container's `/etc/caddy`.
fn caddy_mounts_proxy_listener(pod: &PodSpec, app_name: &str) -> bool {
    let accepting = enclava_engine::manifest::ingress::configmap_name(app_name, true);
    let Some(mount) = pod
        .containers
        .iter()
        .find(|container| container.name == "tenant-ingress")
        .and_then(|container| container.volume_mounts.as_ref())
        .and_then(|mounts| mounts.iter().find(|mount| mount.mount_path == "/etc/caddy"))
    else {
        return false;
    };
    pod.volumes.as_ref().is_some_and(|volumes| {
        volumes.iter().any(|volume| {
            volume.name == mount.name
                && volume
                    .config_map
                    .as_ref()
                    .is_some_and(|source| source.name == accepting)
        })
    })
}

/// Whether the app's live pod template mounts the accepting listener. A read
/// that outlives the deadline is an error: the caller holds fences.
pub(crate) async fn mounts_proxy_listener(
    client: &Client,
    app_name: &str,
    namespace: &str,
) -> Result<bool, kube::Error> {
    let api: Api<StatefulSet> = Api::namespaced(client.clone(), namespace);
    match tokio::time::timeout(PROXY_LISTENER_LOOKUP_DEADLINE, api.get(app_name)).await {
        Ok(Ok(statefulset)) => Ok(template_mounts_proxy_listener(&statefulset, app_name)),
        Ok(Err(kube::Error::Api(error))) if error.code == 404 => Ok(false),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(kube::Error::Service(
            "StatefulSet read exceeded its deadline".into(),
        )),
    }
}

/// Whether a pod created from this template would accept the header.
pub(crate) fn template_mounts_proxy_listener(statefulset: &StatefulSet, app_name: &str) -> bool {
    statefulset
        .spec
        .as_ref()
        .and_then(|spec| spec.template.spec.as_ref())
        .is_some_and(|pod| caddy_mounts_proxy_listener(pod, app_name))
}

/// The template accepts, and so does every pod the app's Service selects,
/// ready or not. No pod is no answer.
async fn read_proxy_protocol_acceptance(
    client: Client,
    app_name: &str,
    namespace: &str,
) -> Result<bool, kube::Error> {
    let statefulsets: Api<StatefulSet> = Api::namespaced(client.clone(), namespace);
    let statefulset = statefulsets.get(app_name).await?;
    if !template_mounts_proxy_listener(&statefulset, app_name) {
        return Ok(false);
    }
    let services: Api<Service> = Api::namespaced(client.clone(), namespace);
    let selector = services
        .get(app_name)
        .await?
        .spec
        .and_then(|spec| spec.selector)
        .unwrap_or_default()
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",");
    if selector.is_empty() {
        return Ok(false);
    }
    // A list, like every pod read here: CAP has no pod GET.
    let pods: Api<Pod> = Api::namespaced(client, namespace);
    let pods = pods.list(&ListParams::default().labels(&selector)).await?;
    Ok(!pods.items.is_empty()
        && pods.items.iter().all(|pod| {
            pod.spec
                .as_ref()
                .is_some_and(|spec| caddy_mounts_proxy_listener(spec, app_name))
        }))
}

/// The one answer to "may the edge send this app the header", for full
/// rebuilds and single route writes alike. `None` is no answer, a read that
/// failed or outlived the deadline: the app goes without the header and the
/// reconciler asks again.
async fn pods_accept_proxy_protocol(
    client: Client,
    app_name: String,
    namespace: String,
    deadline: tokio::time::Instant,
) -> Option<bool> {
    let read = read_proxy_protocol_acceptance(client, &app_name, &namespace);
    let error = match tokio::time::timeout_at(deadline, read).await {
        Ok(Ok(accepts)) => return Some(accepts),
        Ok(Err(kube::Error::Api(error))) if error.code == 404 => return Some(false),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "deadline exceeded".to_string(),
    };
    tracing::warn!(
        app = %app_name,
        %namespace,
        %error,
        "could not read the workload; routing it without the PROXY protocol for now"
    );
    None
}

/// Only the app backend takes the header. The TEE route ends at the
/// attestation proxy.
fn set_proxy_protocol(routes: &mut [SniRoute], app_backend: &str, accepts: bool) {
    for route in routes {
        route.proxy_protocol = accepts && route.backend_name == app_backend;
    }
}

pub(crate) async fn mark_proxy_protocol(
    client: &Client,
    routes: &mut [SniRoute],
    app_backend: &str,
    app_name: &str,
    namespace: &str,
) {
    let accepts = pods_accept_proxy_protocol(
        client.clone(),
        app_name.to_string(),
        namespace.to_string(),
        tokio::time::Instant::now() + PROXY_LISTENER_LOOKUP_DEADLINE,
    )
    .await;
    set_proxy_protocol(routes, app_backend, accepts.unwrap_or(false));
}

fn without_send_proxy(config: &str, backend_name: &str) -> String {
    let header = format!("backend {backend_name}");
    let mut in_backend = false;
    config
        .split_inclusive('\n')
        .map(|line| {
            if is_haproxy_section_header(line.trim_end()) {
                in_backend = line.trim_end() == header;
            }
            if in_backend {
                line.replacen(" send-proxy-v2", "", 1)
            } else {
                line.to_string()
            }
        })
        .collect()
}

/// Remove the header from one backend and look once whether every edge pod
/// runs the config without it. The caller holds the edge fence of `generation`
/// and, on `false`, releases it and comes back later.
pub(crate) async fn withdraw_proxy_protocol(
    client: &Client,
    config: &EdgeRouteConfig,
    generation: i64,
    backend_name: &str,
) -> Result<bool, EdgeRouteError> {
    reconcile_haproxy_config(client.clone(), config, Some(generation), false, |current| {
        without_send_proxy(current, backend_name)
    })
    .await?;
    let expected = current_haproxy_config_generation(client.clone(), config).await?;
    Ok(
        haproxy_daemonset_rollout_complete(client.clone(), config, &expected)
            .await?
            .complete,
    )
}

fn gateway_api_resource() -> ApiResource {
    ApiResource {
        group: "gateway.networking.k8s.io".to_string(),
        version: "v1".to_string(),
        api_version: "gateway.networking.k8s.io/v1".to_string(),
        kind: "Gateway".to_string(),
        plural: "gateways".to_string(),
    }
}

/// Resolve the in-cluster dataplane IP for an instance-scoped tenant Gateway.
///
/// This is intended for internal platform callers such as PaaS workers that
/// must preserve the tenant TEE Host/SNI while avoiding public edge hairpinning.
pub async fn resolve_gateway_address(
    client: &Client,
    app_name: &str,
    namespace: &str,
) -> Result<Option<IpAddr>, EdgeRouteError> {
    validate_app_name_legacy(app_name)
        .map_err(|_| EdgeRouteError::InvalidAppName(format!("invalid app name: {app_name}")))?;
    let api: Api<DynamicObject> =
        Api::namespaced_with(client.clone(), namespace, &gateway_api_resource());
    let gateway_name = format!("tenant-gateway-{app_name}");
    let gateway = match api.get(&gateway_name).await {
        Ok(gateway) => gateway,
        Err(kube::Error::Api(error)) if error.code == 404 => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let serialized = serde_json::to_value(&gateway).unwrap_or_else(|_| gateway.data.clone());
    Ok(gateway_resolve_ip_from_value(&serialized)
        .or_else(|| gateway_resolve_ip_from_value(&gateway.data)))
}

fn gateway_resolve_ip_from_value(value: &Value) -> Option<IpAddr> {
    value
        .pointer("/status/addresses")
        .and_then(Value::as_array)?
        .iter()
        .filter(|entry| {
            entry
                .get("type")
                .and_then(Value::as_str)
                .is_none_or(|kind| kind.eq_ignore_ascii_case("IPAddress"))
        })
        .filter_map(|entry| entry.get("value").and_then(Value::as_str))
        .find_map(|value| value.parse::<IpAddr>().ok())
}

fn render_route_into(config: &str, route: &SniRoute) -> String {
    let SniRoute {
        host,
        backend_name,
        target,
        proxy_protocol,
    } = route;
    let cleaned =
        remove_backend_block(&remove_route_from(config, backend_name, host), backend_name);
    let use_backend = format!("  use_backend {backend_name} if {{ req.ssl_sni -i {host} }}");
    let (inactivity, server_options) = if backend_name.ends_with("_app") {
        (APP_BACKEND_INACTIVITY, " tcp-ut 60s")
    } else {
        ("", "")
    };
    let send_proxy = if *proxy_protocol {
        " send-proxy-v2"
    } else {
        ""
    };
    let server = format!("  server tenant {target} check{server_options}{send_proxy}");
    let backend = format!(
        "backend {backend_name}\n  # Generated from CAP caddy-sni-route ConfigMap.\n{inactivity}{server}\n"
    );

    let mut out = cleaned;
    if !out.lines().any(|line| line.trim() == use_backend.trim())
        && let Some(index) = out.find("  default_backend be_reject")
    {
        out.insert_str(index, &format!("{use_backend}\n"));
    }

    if !out
        .lines()
        .any(|line| line.trim() == format!("backend {backend_name}"))
    {
        while out.ends_with("\n\n") {
            out.pop();
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(&backend);
    }

    out
}

fn render_authoritative_haproxy_config(config: &str, routes: &[SniRoute]) -> String {
    let mut rendered = remove_all_cap_managed_routes(config);
    for route in routes {
        rendered = render_route_into(&rendered, route);
    }
    rendered
}

fn remove_all_cap_managed_routes(config: &str) -> String {
    let lines: Vec<&str> = config.lines().collect();
    let mut managed_backends = HashSet::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(name) = line.trim().strip_prefix("backend ") else {
            continue;
        };
        let name = name.split_ascii_whitespace().next().unwrap_or_default();
        let end = lines[index + 1..]
            .iter()
            .position(|candidate| is_haproxy_section_header(candidate))
            .map_or(lines.len(), |offset| index + 1 + offset);
        let generated_marker = lines[index + 1..end]
            .iter()
            .any(|candidate| candidate.contains("Generated from CAP caddy-sni-route ConfigMap."));
        if is_cap_managed_backend_name(name) || generated_marker {
            managed_backends.insert(name.to_string());
        }
    }

    let mut out = Vec::with_capacity(lines.len());
    let mut skipping_backend = false;
    for line in lines {
        if skipping_backend {
            if is_haproxy_section_header(line) {
                skipping_backend = false;
            } else {
                continue;
            }
        }
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
        if tokens.first() == Some(&"backend")
            && tokens
                .get(1)
                .is_some_and(|backend| managed_backends.contains(*backend))
        {
            skipping_backend = true;
            continue;
        }
        if tokens.first() == Some(&"use_backend")
            && tokens
                .get(1)
                .is_some_and(|backend| managed_backends.contains(*backend))
        {
            continue;
        }
        if tokens.first() == Some(&"acl")
            && tokens
                .get(1)
                .is_some_and(|acl| acl.starts_with("acl_cap_") || acl.starts_with("acl_flowforge_"))
        {
            continue;
        }
        out.push(line);
    }

    let mut rendered = out.join("\n");
    if config.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

fn is_cap_managed_backend_name(name: &str) -> bool {
    name.starts_with("be_cap_")
        || (name.starts_with("be_flowforge_") && name.contains("_sni_route_"))
}

fn is_haproxy_section_header(line: &str) -> bool {
    let line = line.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    matches!(
        line.split_ascii_whitespace().next(),
        Some(
            "global"
                | "defaults"
                | "frontend"
                | "backend"
                | "listen"
                | "peers"
                | "resolvers"
                | "mailers"
                | "cache"
                | "program"
                | "ring"
                | "userlist"
                | "http-errors"
                | "crt-store"
                | "log-forward"
                | "log-profile"
                | "fcgi-app"
                | "namespace_list"
                | "traces"
                | "acme"
        )
    )
}

fn remove_route_from(config: &str, backend_name: &str, domain: &str) -> String {
    // First pass: remove only the SNI mapping line for this (backend, host).
    // Other hostnames may still route to the same backend (e.g. the platform
    // hostname keeps its mapping when only the custom domain is removed), so
    // tearing down the backend block here unconditionally would leave dangling
    // `use_backend` references.
    let use_backend = format!("use_backend {backend_name} if {{ req.ssl_sni -i {domain} }}");
    let pruned_lines: Vec<&str> = config
        .lines()
        .filter(|line| line.trim() != use_backend)
        .collect();

    // Second pass: only drop the `backend {name}` block if no remaining
    // `use_backend {name} ...` line references it.
    let backend_use_prefix = format!("use_backend {backend_name} ");
    let still_referenced = pruned_lines
        .iter()
        .any(|line| line.trim().starts_with(&backend_use_prefix));

    let final_lines: Vec<&str> = if still_referenced {
        pruned_lines
    } else {
        let mut out = Vec::with_capacity(pruned_lines.len());
        let mut skipping_backend = false;
        for line in pruned_lines {
            let trimmed = line.trim();
            if trimmed == format!("backend {backend_name}") {
                skipping_backend = true;
                continue;
            }
            if skipping_backend {
                if trimmed.starts_with("backend ") {
                    skipping_backend = false;
                } else {
                    continue;
                }
            }
            out.push(line);
        }
        out
    };

    let mut rendered = final_lines.join("\n");
    if config.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

fn remove_backend_block(config: &str, backend_name: &str) -> String {
    let mut out = Vec::new();
    let mut skipping_backend = false;
    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed == format!("backend {backend_name}") {
            skipping_backend = true;
            continue;
        }
        if skipping_backend {
            if trimmed.starts_with("backend ") {
                skipping_backend = false;
            } else {
                continue;
            }
        }
        out.push(line);
    }
    let mut rendered = out.join("\n");
    if config.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, Request, Response, StatusCode};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use serde_json::json;
    use std::{
        collections::VecDeque,
        io,
        sync::{Arc, Mutex},
    };
    use tower::service_fn;

    const CONFIGMAP_PATH: &str = "/api/v1/namespaces/tenant-envoy/configmaps/haproxy-tenant";
    const DAEMONSET_PATH: &str = "/apis/apps/v1/namespaces/tenant-envoy/daemonsets/haproxy-tenant";
    const PODS_PATH: &str = "/api/v1/namespaces/tenant-envoy/pods";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FakePatchOutcome {
        Success,
        FailBeforeApply,
        LoseResponseAfterApply,
    }

    #[derive(Debug)]
    struct FakeKubeState {
        config: String,
        generation: Option<String>,
        mutation_generation: Option<i64>,
        configmap_patch_outcomes: VecDeque<FakePatchOutcome>,
        daemonset_patch_outcomes: VecDeque<FakePatchOutcome>,
        configmap_patch_attempts: usize,
        daemonset_patch_attempts: usize,
        configmap_resource_version: u64,
        daemonset_resource_version: u64,
        /// T-C3 seam: when set, the next DaemonSet GET serves the CURRENT
        /// object and then silently advances the stored resourceVersion,
        /// simulating an intervening write between the read and the patch.
        bump_daemonset_resource_version_on_next_get: bool,
        /// The resourceVersion each DaemonSet PATCH actually carried, in
        /// order (T-C3's assertion that the retry re-reads the fresh one).
        daemonset_patch_resource_versions: Vec<String>,
        pause_next_configmap_replace: bool,
        configmap_replace_entered: Arc<tokio::sync::Notify>,
        configmap_replace_release: Arc<tokio::sync::Notify>,
        /// The owned pods a pod LIST serves (cap#558): a fixed set, or one
        /// set per poll from `pods_polls` while that queue is not empty.
        pods: Vec<Value>,
        pods_polls: VecDeque<Vec<Value>>,
        /// Replaces the rendered DaemonSet `status` when set (mid-rollout
        /// shapes).
        daemonset_status: Option<Value>,
        daemonset_gets: usize,
    }

    impl FakeKubeState {
        fn new(config: &str) -> Self {
            Self {
                config: config.to_string(),
                generation: Some(haproxy_config_generation(config)),
                mutation_generation: None,
                configmap_patch_outcomes: VecDeque::new(),
                daemonset_patch_outcomes: VecDeque::new(),
                configmap_patch_attempts: 0,
                daemonset_patch_attempts: 0,
                configmap_resource_version: 1,
                daemonset_resource_version: 1,
                bump_daemonset_resource_version_on_next_get: false,
                daemonset_patch_resource_versions: Vec::new(),
                pause_next_configmap_replace: false,
                configmap_replace_entered: Arc::new(tokio::sync::Notify::new()),
                configmap_replace_release: Arc::new(tokio::sync::Notify::new()),
                pods: Vec::new(),
                pods_polls: VecDeque::new(),
                daemonset_status: None,
                daemonset_gets: 0,
            }
        }

        fn configmap(&self) -> Value {
            let annotations = self.mutation_generation.map(|generation| {
                json!({ HAPROXY_MUTATION_GENERATION_ANNOTATION: generation.to_string() })
            });
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "haproxy-tenant",
                    "namespace": "tenant-envoy",
                    "resourceVersion": self.configmap_resource_version.to_string(),
                    "annotations": annotations,
                },
                "data": {
                    "haproxy.cfg": self.config,
                },
            })
        }

        fn daemonset(&self) -> Value {
            // The generation annotation lives on the DaemonSet's own
            // metadata (the reload-delivery model: daemonset-level
            // annotations do not roll pods; the pod template is static).
            let annotations = self
                .generation
                .as_ref()
                .map(|generation| json!({ HAPROXY_CONFIG_GENERATION_ANNOTATION: generation }));
            json!({
                "apiVersion": "apps/v1",
                "kind": "DaemonSet",
                "metadata": {
                    "name": "haproxy-tenant",
                    "namespace": "tenant-envoy",
                    "resourceVersion": self.daemonset_resource_version.to_string(),
                    "generation": self.daemonset_resource_version,
                    "uid": "fake-haproxy-daemonset",
                    "annotations": annotations,
                },
                "spec": {
                    "selector": { "matchLabels": { "app": "haproxy-tenant" } },
                    "template": {
                        "metadata": {
                            "labels": { "app": "haproxy-tenant" },
                        },
                        "spec": {
                            "containers": [{ "name": "haproxy", "image": "haproxy:3" }],
                        },
                    },
                },
                "status": self.daemonset_status.clone().unwrap_or_else(|| {
                    json!({
                        "currentNumberScheduled": 1,
                        "desiredNumberScheduled": 1,
                        "numberAvailable": 1,
                        "numberMisscheduled": 0,
                        "numberReady": 1,
                        "numberUnavailable": 0,
                        "observedGeneration": self.daemonset_resource_version,
                        "updatedNumberScheduled": 1,
                    })
                }),
            })
        }
    }

    fn fake_kube_client(state: Arc<Mutex<FakeKubeState>>) -> Client {
        let service =
            service_fn(move |request| handle_fake_kube_request(request, Arc::clone(&state)));
        Client::new(service, "default")
    }

    async fn handle_fake_kube_request(
        request: Request<Body>,
        state: Arc<Mutex<FakeKubeState>>,
    ) -> Result<Response<Body>, io::Error> {
        let method = request.method().clone();
        let path = request.uri().path().to_string();
        let body = request
            .into_body()
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        match (method, path.as_str()) {
            (Method::GET, CONFIGMAP_PATH) => Ok(json_response(
                state
                    .lock()
                    .expect("fake Kubernetes state poisoned")
                    .configmap(),
            )),
            (Method::GET, DAEMONSET_PATH) => {
                let response = {
                    let mut locked = state.lock().expect("fake Kubernetes state poisoned");
                    locked.daemonset_gets += 1;
                    json_response(locked.daemonset())
                };
                // One-shot intervening write (T-C3): the GET response
                // carries the old resourceVersion, and the store moves
                // forward immediately after, so a PATCH built from this
                // GET answers 409 Conflict until the CAS loop re-reads the
                // fresh one within the same call.
                if state
                    .lock()
                    .expect("fake Kubernetes state poisoned")
                    .bump_daemonset_resource_version_on_next_get
                {
                    let mut locked = state.lock().expect("fake Kubernetes state poisoned");
                    locked.bump_daemonset_resource_version_on_next_get = false;
                    locked.daemonset_resource_version += 1;
                }
                Ok(response)
            }
            (Method::GET, PODS_PATH) => {
                let mut locked = state.lock().expect("fake Kubernetes state poisoned");
                let items = match locked.pods_polls.pop_front() {
                    Some(pods) => pods,
                    None => locked.pods.clone(),
                };
                Ok(json_response(json!({
                    "apiVersion": "v1",
                    "kind": "PodList",
                    "metadata": { "resourceVersion": "1" },
                    "items": items,
                })))
            }
            (Method::PUT, CONFIGMAP_PATH) => {
                let replacement: Value =
                    serde_json::from_slice(&body).expect("valid ConfigMap replacement");
                let pause = {
                    let mut locked = state.lock().expect("fake Kubernetes state poisoned");
                    if locked.pause_next_configmap_replace {
                        locked.pause_next_configmap_replace = false;
                        Some((
                            locked.configmap_replace_entered.clone(),
                            locked.configmap_replace_release.clone(),
                        ))
                    } else {
                        None
                    }
                };
                if let Some((entered, release)) = pause {
                    entered.notify_one();
                    release.notified().await;
                }
                let mut locked = state.lock().expect("fake Kubernetes state poisoned");
                locked.configmap_patch_attempts += 1;
                let expected_resource_version = replacement
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str);
                let current_resource_version = locked.configmap_resource_version.to_string();
                if expected_resource_version != Some(current_resource_version.as_str()) {
                    return Ok(conflict_response());
                }
                let outcome = locked
                    .configmap_patch_outcomes
                    .pop_front()
                    .unwrap_or(FakePatchOutcome::Success);
                if outcome == FakePatchOutcome::FailBeforeApply {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "ConfigMap replacement failed before apply",
                    ));
                }
                locked.config = replacement
                    .pointer("/data/haproxy.cfg")
                    .and_then(Value::as_str)
                    .expect("ConfigMap replacement includes haproxy.cfg")
                    .to_string();
                locked.mutation_generation = replacement
                    .pointer(&format!(
                        "/metadata/annotations/{}",
                        HAPROXY_MUTATION_GENERATION_ANNOTATION
                            .replace('~', "~0")
                            .replace('/', "~1")
                    ))
                    .and_then(Value::as_str)
                    .and_then(|generation| generation.parse().ok());
                locked.configmap_resource_version += 1;
                if outcome == FakePatchOutcome::LoseResponseAfterApply {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "ConfigMap replacement response timed out after apply",
                    ));
                }
                Ok(json_response(locked.configmap()))
            }
            (Method::PATCH, DAEMONSET_PATH) => {
                // CAP only ever merge-patches the DaemonSet's top-level
                // annotations (never replaces the object, never touches
                // spec) - a PUT here must fail the fake loudly.
                let patch: Value =
                    serde_json::from_slice(&body).expect("valid DaemonSet merge patch");
                let mut locked = state.lock().expect("fake Kubernetes state poisoned");
                locked.daemonset_patch_attempts += 1;
                if let Some(resource_version) = patch
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str)
                {
                    locked
                        .daemonset_patch_resource_versions
                        .push(resource_version.to_string());
                }
                let outcome = locked
                    .daemonset_patch_outcomes
                    .pop_front()
                    .unwrap_or(FakePatchOutcome::Success);
                if outcome == FakePatchOutcome::FailBeforeApply {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "DaemonSet patch failed before apply",
                    ));
                }
                assert!(
                    patch.pointer("/spec").is_none(),
                    "CAP must never patch the DaemonSet spec"
                );
                // The merge patch carries the observed resourceVersion: a
                // mismatch is a conflict the CAS loop retries on.
                let expected_resource_version = patch
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str);
                let current_resource_version = locked.daemonset_resource_version.to_string();
                if expected_resource_version != Some(current_resource_version.as_str()) {
                    return Ok(conflict_response());
                }
                locked.generation = Some(
                    patch
                        .pointer(&format!(
                            "/metadata/annotations/{}",
                            HAPROXY_CONFIG_GENERATION_ANNOTATION
                                .replace('~', "~0")
                                .replace('/', "~1")
                        ))
                        .and_then(Value::as_str)
                        .expect("DaemonSet merge patch includes the HAProxy generation")
                        .to_string(),
                );
                locked.daemonset_resource_version += 1;
                if outcome == FakePatchOutcome::LoseResponseAfterApply {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "DaemonSet patch response timed out after apply",
                    ));
                }
                Ok(json_response(locked.daemonset()))
            }
            (method, path) => Err(io::Error::other(format!(
                "unexpected fake Kubernetes request: {method} {path}"
            ))),
        }
    }

    fn conflict_response() -> Response<Body> {
        Response::builder()
            .status(StatusCode::CONFLICT)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "apiVersion": "v1",
                    "kind": "Status",
                    "status": "Failure",
                    "reason": "Conflict",
                    "message": "resourceVersion conflict",
                    "code": 409,
                }))
                .expect("serialize conflict response"),
            ))
            .expect("build conflict response")
    }

    fn json_response(value: Value) -> Response<Body> {
        Response::builder()
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&value).expect("serialize response"),
            ))
            .expect("build fake Kubernetes response")
    }

    fn edge_config() -> EdgeRouteConfig {
        EdgeRouteConfig {
            namespace: "tenant-envoy".to_string(),
            configmap_name: "haproxy-tenant".to_string(),
            daemonset_name: "haproxy-tenant".to_string(),
        }
    }

    #[test]
    fn rollout_requires_observed_status_and_exact_ready_owned_pods() {
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        let ready: DaemonSet = serde_json::from_value(state.lock().unwrap().daemonset())
            .expect("valid ready DaemonSet");
        let expected = haproxy_config_generation("global\n");
        assert!(daemonset_rollout_status_complete(&ready, &expected));

        // daemonset_config_generation reads the DaemonSet's own metadata,
        // never the pod template (a stale template annotation of the same
        // key must not be read as the generation).
        let mut wrong_config = ready.clone();
        wrong_config
            .metadata
            .annotations
            .get_or_insert_default()
            .insert(
                HAPROXY_CONFIG_GENERATION_ANNOTATION.to_string(),
                "wrong".to_string(),
            );
        assert!(!daemonset_rollout_status_complete(&wrong_config, &expected));

        let mut stale = ready.clone();
        stale.status.as_mut().unwrap().observed_generation = Some(0);
        assert!(!daemonset_rollout_status_complete(&stale, &expected));

        let mut not_updated = ready.clone();
        not_updated
            .status
            .as_mut()
            .unwrap()
            .updated_number_scheduled = Some(0);
        assert!(!daemonset_rollout_status_complete(&not_updated, &expected));

        let mut not_ready = ready.clone();
        not_ready.status.as_mut().unwrap().number_ready = 0;
        assert!(!daemonset_rollout_status_complete(&not_ready, &expected));

        let mut not_available = ready.clone();
        not_available.status.as_mut().unwrap().number_available = Some(0);
        assert!(!daemonset_rollout_status_complete(
            &not_available,
            &expected
        ));

        let mut misscheduled = ready.clone();
        misscheduled.status.as_mut().unwrap().number_misscheduled = 1;
        assert!(!daemonset_rollout_status_complete(&misscheduled, &expected));

        let mut zero_desired = ready.clone();
        zero_desired
            .status
            .as_mut()
            .unwrap()
            .desired_number_scheduled = 0;
        assert!(!daemonset_rollout_status_complete(&zero_desired, &expected));

        let ready_pod: Pod = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "haproxy-ready",
                "namespace": "tenant-envoy",
                "annotations": { HAPROXY_CONFIG_APPLIED_ANNOTATION: expected },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "DaemonSet",
                    "name": "haproxy-tenant",
                    "uid": "fake-haproxy-daemonset",
                    "controller": true,
                }],
            },
            "spec": {
                "initContainers": [{ "name": "haproxy-config-init", "image": "haproxy:3" }],
                "containers": [
                    { "name": "haproxy", "image": "haproxy:3" },
                    { "name": WATCHER_CONTAINER, "image": "haproxy:3" },
                ],
            },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] },
        }))
        .expect("valid ready HAProxy pod");
        assert!(matches!(
            daemonset_pods_rollout_complete(&ready, std::slice::from_ref(&ready_pod), &expected,)
                .expect("ready pods verdict"),
            DaemonSetPodsRollout::Complete
        ));

        // The old shape must never satisfy the new wait: a pod carrying
        // only the (legacy) pod-template annotation has no applied stamp.
        let mut legacy_only = ready_pod.clone();
        legacy_only.metadata.annotations.as_mut().unwrap().insert(
            HAPROXY_CONFIG_GENERATION_ANNOTATION.to_string(),
            expected.clone(),
        );
        legacy_only
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove(HAPROXY_CONFIG_APPLIED_ANNOTATION);
        assert!(matches!(
            daemonset_pods_rollout_complete(&ready, std::slice::from_ref(&legacy_only), &expected)
                .expect("legacy-only pods verdict"),
            DaemonSetPodsRollout::Incomplete { .. }
        ));

        // A reload-error marker naming THIS generation fails fast with the
        // marker text instead of polling to the timeout: the watcher
        // already tried and the master rejected the config (the applied
        // stamp stays at the old value). The marker is hash-prefixed with
        // the config the failed reload attempted.
        let mut reload_failed = ready_pod.clone();
        reload_failed.metadata.name = Some("haproxy-reload-failed".to_string());
        let alert =
            "[ALERT] 123/5678 (54321) : config : parsing [haproxy.cfg:13] : unknown keyword";
        let marker = format!("{expected} {alert}");
        {
            let annotations = reload_failed.metadata.annotations.as_mut().unwrap();
            annotations.insert(
                HAPROXY_CONFIG_APPLIED_ANNOTATION.to_string(),
                "old".to_string(),
            );
            annotations.insert(
                HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION.to_string(),
                marker.clone(),
            );
        }
        let error = daemonset_pods_rollout_complete(
            &ready,
            std::slice::from_ref(&reload_failed),
            &expected,
        )
        .expect_err("reload-error marker fails fast");
        match error {
            EdgeRouteError::GenerationNotApplied { actual, .. } => {
                let actual = actual.expect("per-pod summary");
                assert!(actual.contains("haproxy-reload-failed"), "{actual}");
                assert!(actual.contains(alert), "{actual}");
            }
            error => panic!("expected GenerationNotApplied, got {error:?}"),
        }

        // A STALE marker - the failure of an earlier generation, still on
        // the pod while the corrected config is being delivered - must NOT
        // fail the wait: the startup reconciler publishes the correction
        // before it polls, so an unconditional fail-fast would abort
        // startup on the previous config's marker.
        let mut stale_marker = reload_failed.clone();
        stale_marker.metadata.name = Some("haproxy-stale-marker".to_string());
        let stale_generation = haproxy_config_generation("global\n  stale\n");
        stale_marker.metadata.annotations.as_mut().unwrap().insert(
            HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION.to_string(),
            format!("{stale_generation} {alert}"),
        );
        assert!(matches!(
            daemonset_pods_rollout_complete(
                &ready,
                std::slice::from_ref(&stale_marker),
                &expected,
            )
            .expect("stale-marker pods verdict"),
            DaemonSetPodsRollout::Incomplete { .. }
        ));

        // An unparseable marker (no hash prefix) is likewise not fresh.
        let mut legacy_marker = reload_failed.clone();
        legacy_marker.metadata.name = Some("haproxy-legacy-marker".to_string());
        legacy_marker.metadata.annotations.as_mut().unwrap().insert(
            HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION.to_string(),
            alert.to_string(),
        );
        assert!(matches!(
            daemonset_pods_rollout_complete(
                &ready,
                std::slice::from_ref(&legacy_marker),
                &expected,
            )
            .expect("legacy-marker pods verdict"),
            DaemonSetPodsRollout::Incomplete { .. }
        ));

        let mut old_ready = ready_pod.clone();
        old_ready.metadata.annotations.as_mut().unwrap().insert(
            HAPROXY_CONFIG_APPLIED_ANNOTATION.to_string(),
            "old".to_string(),
        );
        let mut updated_unready = ready_pod;
        updated_unready.metadata.name = Some("haproxy-updated".to_string());
        updated_unready
            .status
            .as_mut()
            .unwrap()
            .conditions
            .as_mut()
            .unwrap()[0]
            .status = "False".to_string();
        assert!(matches!(
            daemonset_pods_rollout_complete(&ready, &[old_ready, updated_unready], &expected)
                .expect("mixed pods verdict"),
            DaemonSetPodsRollout::Incomplete { .. }
        ));
    }

    // T-C2 (cap#470 review round 2, thread 4749807370): the marker shape is
    // pinned to the producer, not re-derived here. These two lines are
    // copied VERBATIM from enclava-infra @ 4733689c,
    // ansible/roles/envoy-gateway/templates/haproxy-tenant.yaml.j2:272-273
    // (the stamp_error function). If the watcher's emitted shape changes,
    // this constant is what to update - the test below fails until the
    // constant and the parsing agree with the new producer output.
    const WATCHER_STAMP_ERROR_ESCAPE_LINE: &str = r#"esc=$(printf '%s' "$text" | awk '{ gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); printf "%s", $0 }')"#;
    const WATCHER_STAMP_ERROR_PATCH_LINE: &str = r#"api_patch_pod "$(printf '{"metadata":{"annotations":{"%s":"%s %s"}}}' "$ERROR_ANN" "$hash" "$esc")""#;

    /// The awk gsub semantics of WATCHER_STAMP_ERROR_ESCAPE_LINE: the
    /// marker's text part has backslashes doubled and double quotes
    /// backslash-escaped, because it is embedded in a JSON patch payload
    /// (api_patch_pod PATCHes `{"metadata":{"annotations":{...}}}` with the
    /// value interpolated directly into the JSON string).
    fn watcher_escape(text: &str) -> String {
        text.replace('\\', "\\\\").replace('"', "\\\"")
    }

    /// The JSON string the watcher's patch payload carries is DECODED by
    /// the API server before the annotation is stored, so the value CAP
    /// reads back is the original text, not the wire form: undo exactly the
    /// two escapes the awk produced (the only escapes it can produce, so
    /// this decode is total on watcher-escaped input).
    fn decode_json_string(text: &str) -> String {
        let mut decoded = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => decoded.push('\\'),
                    Some('"') => decoded.push('"'),
                    // Not reachable for watcher-escaped input; keep the
                    // escaped byte literally rather than silently dropping
                    // it.
                    Some(other) => {
                        decoded.push('\\');
                        decoded.push(other);
                    }
                    None => decoded.push('\\'),
                }
            } else {
                decoded.push(ch);
            }
        }
        decoded
    }

    #[test]
    fn reload_error_marker_pinned_to_the_watchers_literal_emitted_shape() {
        // The annotation value the watcher writes is
        // `<sha256 of the attempted cfg> <escaped first ALERT line>` - one
        // literal space, the escaped text, nothing else. Pin that shape at
        // the producer's own printf line before consuming it.
        assert!(
            WATCHER_STAMP_ERROR_PATCH_LINE.contains("%s %s"),
            "the watcher's stamp_error printf must still emit `<hash> <text>` with one literal space"
        );
        assert!(
            WATCHER_STAMP_ERROR_ESCAPE_LINE.contains(r#"gsub(/\\/, "\\\\")"#)
                && WATCHER_STAMP_ERROR_ESCAPE_LINE.contains(r#"gsub(/"/, "\\\"")"#),
            "the watcher's stamp_error awk must still double backslashes and escape quotes"
        );

        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        let ready: DaemonSet = serde_json::from_value(state.lock().unwrap().daemonset())
            .expect("valid ready DaemonSet");
        let expected = haproxy_config_generation("global\n");
        // A realistic HAProxy alert whose text contains exactly the two
        // characters the watcher's escape transformation touches, so the
        // consumed marker is genuinely the watcher's emitted shape rather
        // than a hand-rolled plain string.
        let alert = "[ALERT] 2847/10 (812) : config : parsing [haproxy.cfg:23] : unknown keyword \"balance\\uvw\"";
        // Round-trip the watcher's wire form exactly as it travels: the
        // awk escape makes the value a valid JSON string, and Kubernetes
        // decodes the patch before storing the annotation, so the marker
        // CAP reads is the DECODED text (review thread 4750751490: the
        // fixture must exercise the value CAP reads, not the wire form).
        let wire_escaped_alert = watcher_escape(alert);
        let decoded_alert = decode_json_string(&wire_escaped_alert);
        assert_eq!(decoded_alert, alert, "the wire escape must round-trip");
        let base_pod: Pod = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "haproxy-marker-shape",
                "namespace": "tenant-envoy",
                "annotations": {
                    HAPROXY_CONFIG_APPLIED_ANNOTATION: "old",
                    HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION:
                        format!("{expected} {decoded_alert}"),
                },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "DaemonSet",
                    "name": "haproxy-tenant",
                    "uid": "fake-haproxy-daemonset",
                    "controller": true,
                }],
            },
            // The substrate's watcher rides every real pod (cap#558's
            // fail-fast reads it); the marker cases below are about the
            // stamp, not the container.
            "spec": {
                "containers": [
                    { "name": "haproxy", "image": "haproxy:3" },
                    { "name": WATCHER_CONTAINER, "image": "haproxy:3" },
                ],
            },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] },
        }))
        .expect("valid marker-shape pod");

        // Hash-matching marker in the watcher's literal emitted shape,
        // as decoded by the API server: the wait must fail fast and carry
        // the original alert text (that is what the annotation holds).
        let error =
            daemonset_pods_rollout_complete(&ready, std::slice::from_ref(&base_pod), &expected)
                .expect_err("matching-generation marker fails fast");
        match error {
            EdgeRouteError::GenerationNotApplied { actual, .. } => {
                let actual = actual.expect("per-pod summary");
                assert!(actual.contains("haproxy-marker-shape"), "{actual}");
                assert!(actual.contains(&decoded_alert), "{actual}");
            }
            error => panic!("expected GenerationNotApplied, got {error:?}"),
        }

        // Hash-mismatching marker (a stale generation's failure, still on
        // the pod while the corrected config is in flight): keep polling.
        let mut stale = base_pod.clone();
        stale.metadata.name = Some("haproxy-marker-stale".to_string());
        stale.metadata.annotations.as_mut().unwrap().insert(
            HAPROXY_CONFIG_RELOAD_ERROR_ANNOTATION.to_string(),
            format!(
                "{} {decoded_alert}",
                haproxy_config_generation("global\n  stale\n")
            ),
        );
        assert!(matches!(
            daemonset_pods_rollout_complete(&ready, std::slice::from_ref(&stale), &expected,)
                .expect("stale-shape pods verdict"),
            DaemonSetPodsRollout::Incomplete { .. }
        ));
    }

    #[tokio::test]
    async fn daemonset_patch_conflict_retries_with_fresh_resource_version_within_the_call() {
        // T-C3 (cap#470 review round 2, thread 4749807500): the first
        // DaemonSet PATCH answers 409 Conflict because an intervening
        // write advances the resourceVersion after the GET; the CAS loop
        // must re-read the fresh resourceVersion and retry WITHIN the same
        // reconcile_haproxy_config call, and the second PATCH must carry
        // that fresh resourceVersion.
        let desired = "global\n  maxconn 4096\n";
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        state
            .lock()
            .unwrap()
            .bump_daemonset_resource_version_on_next_get = true;
        let client = fake_kube_client(Arc::clone(&state));

        assert!(reconcile_to(client, desired).await.unwrap());

        let converged = state.lock().unwrap();
        assert_eq!(converged.daemonset_patch_attempts, 2);
        // The first PATCH carried the stale resourceVersion (1) and was
        // refused with 409; the second carried the fresh one (2).
        assert_eq!(converged.daemonset_patch_resource_versions, ["1", "2"]);
        assert_eq!(
            converged.generation.as_deref(),
            Some(haproxy_config_generation(desired).as_str())
        );
    }

    async fn edge_database_test_pool() -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = PgPool::connect(&database_url)
            .await
            .expect("connect edge authority test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate edge authority test database");
        pool
    }

    async fn insert_edge_deployment_job(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
        deployment_status: &str,
        job_state: &str,
    ) {
        let mut tx = pool.begin().await.expect("begin edge deployment fixture");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
             VALUES ($1, $2, $3, $4::deploy_status_enum, '{}'::jsonb)",
        )
        .bind(deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(deployment_status)
        .execute(&mut *tx)
        .await
        .expect("insert edge test deployment");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required, state
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, false, $5
             )",
        )
        .bind(deployment_id)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7_u8; 32])
        .bind(job_state)
        .execute(&mut *tx)
        .await
        .expect("insert edge test apply job");
        tx.commit().await.expect("commit edge deployment fixture");
    }

    async fn reconcile_to(client: Client, desired: &str) -> Result<bool, EdgeRouteError> {
        reconcile_haproxy_config(client, &edge_config(), Some(1), false, |_| {
            desired.to_string()
        })
        .await
    }

    #[tokio::test]
    async fn retry_reconciles_reload_after_configmap_success_and_daemonset_failure() {
        let desired = "global\n  maxconn 4096\n";
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        state
            .lock()
            .unwrap()
            .daemonset_patch_outcomes
            .push_back(FakePatchOutcome::FailBeforeApply);
        let client = fake_kube_client(Arc::clone(&state));

        assert!(reconcile_to(client.clone(), desired).await.is_err());
        {
            let after_failure = state.lock().unwrap();
            assert_eq!(after_failure.config, desired);
            assert_ne!(
                after_failure.generation.as_deref(),
                Some(haproxy_config_generation(desired).as_str())
            );
        }

        assert!(reconcile_to(client, desired).await.unwrap());
        let converged = state.lock().unwrap();
        assert_eq!(
            converged.generation.as_deref(),
            Some(haproxy_config_generation(desired).as_str())
        );
        assert_eq!(converged.configmap_patch_attempts, 1);
        assert_eq!(converged.daemonset_patch_attempts, 2);
    }

    #[tokio::test]
    async fn retry_converges_after_configmap_patch_response_is_lost() {
        let desired = "global\n  maxconn 4096\n";
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        state
            .lock()
            .unwrap()
            .configmap_patch_outcomes
            .push_back(FakePatchOutcome::LoseResponseAfterApply);
        let client = fake_kube_client(Arc::clone(&state));

        assert!(reconcile_to(client.clone(), desired).await.is_err());
        assert!(reconcile_to(client, desired).await.unwrap());

        let converged = state.lock().unwrap();
        assert_eq!(converged.config, desired);
        assert_eq!(
            converged.generation.as_deref(),
            Some(haproxy_config_generation(desired).as_str())
        );
        assert_eq!(converged.configmap_patch_attempts, 1);
        assert_eq!(converged.daemonset_patch_attempts, 1);
    }

    #[tokio::test]
    async fn retry_converges_after_daemonset_patch_response_is_lost() {
        let desired = "global\n  maxconn 4096\n";
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        state
            .lock()
            .unwrap()
            .daemonset_patch_outcomes
            .push_back(FakePatchOutcome::LoseResponseAfterApply);
        let client = fake_kube_client(Arc::clone(&state));

        assert!(reconcile_to(client.clone(), desired).await.is_err());
        assert!(!reconcile_to(client, desired).await.unwrap());

        let converged = state.lock().unwrap();
        assert_eq!(converged.configmap_patch_attempts, 1);
        assert_eq!(converged.daemonset_patch_attempts, 1);
        assert_eq!(
            converged.generation.as_deref(),
            Some(haproxy_config_generation(desired).as_str())
        );
    }

    #[tokio::test]
    async fn delayed_old_ensure_cannot_readd_route_removed_by_new_generation() {
        let route = SniRoute::new("stale.example.test", "be_stale_app", "10.0.0.1:443")
            .expect("valid stale-writer route");
        let initial = render_route_into("global\n", &route);
        let state = Arc::new(Mutex::new(FakeKubeState::new(&initial)));
        let (entered, release) = {
            let mut locked = state.lock().unwrap();
            locked.pause_next_configmap_replace = true;
            (
                locked.configmap_replace_entered.clone(),
                locked.configmap_replace_release.clone(),
            )
        };
        let old_route = route.clone();
        let old_client = fake_kube_client(Arc::clone(&state));
        let old = tokio::spawn(async move {
            reconcile_haproxy_config(old_client, &edge_config(), Some(1), false, |current| {
                render_route_into(current, &old_route)
            })
            .await
        });
        entered.notified().await;

        let new_client = fake_kube_client(Arc::clone(&state));
        reconcile_haproxy_config(new_client, &edge_config(), Some(2), false, |current| {
            remove_route_from(current, &route.backend_name, &route.host)
        })
        .await
        .expect("newer delete publishes while old ensure request is delayed");
        release.notify_one();
        let old_changed = old
            .await
            .expect("old writer joins")
            .expect("old writer observes the newer mutation generation");
        assert!(!old_changed);

        let converged = state.lock().unwrap();
        assert!(!converged.config.contains("stale.example.test"));
        assert_eq!(converged.mutation_generation, Some(2));
        assert_eq!(
            converged.generation.as_deref(),
            Some(haproxy_config_generation(&converged.config).as_str())
        );
        assert_eq!(converged.configmap_patch_attempts, 2);
    }

    #[tokio::test]
    async fn authoritative_retry_replaces_stale_configmap_after_first_lease_fails() {
        let current = "global\n  maxconn 4096\n";
        let desired = "global\n  maxconn 2048\n";
        let state = Arc::new(Mutex::new(FakeKubeState::new(current)));
        {
            let mut initial = state.lock().unwrap();
            initial.mutation_generation = Some(4);
            initial
                .configmap_patch_outcomes
                .push_back(FakePatchOutcome::FailBeforeApply);
        }
        let client = fake_kube_client(Arc::clone(&state));

        assert!(
            reconcile_haproxy_config(client.clone(), &edge_config(), Some(1), true, |_| {
                desired.to_string()
            })
            .await
            .is_err(),
            "the first durable lease can fail before changing Kubernetes"
        );
        assert!(
            reconcile_haproxy_config(client, &edge_config(), Some(2), true, |_| {
                desired.to_string()
            })
            .await
            .expect("a later authoritative retry resets stale cluster metadata")
        );

        let converged = state.lock().unwrap();
        assert_eq!(converged.config, desired);
        assert_eq!(converged.mutation_generation, Some(2));
        assert_eq!(
            converged.generation.as_deref(),
            Some(haproxy_config_generation(desired).as_str())
        );
    }

    #[tokio::test]
    async fn pending_swap_keeps_outgoing_domain_in_the_desired_route_set() {
        // cap F1 (C3): while a swap marker exists, the desired route set
        // keeps the OUTGOING domain alongside the row's (incoming) domain.
        // The marker is the only thing standing between the HAProxy
        // reconciler and a zero-domain window: without it the reconciler
        // would drop the outgoing route within one pass, long before the
        // replacement's certificate exists.
        let pool = edge_database_test_pool().await;
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("edge-{suffix}"))
            .bind(&suffix[..8])
            .execute(&pool)
            .await
            .expect("insert edge test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain,
                 custom_domain, status
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'running'
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("edge-{}", &suffix[..12]))
        .bind(format!("cap-edge-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-edge-{}-sa", &suffix[..12]))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("edge-{}.example.test", &suffix[..12]))
        .bind(format!("edge-{}.tee.example.test", &suffix[..12]))
        .bind("incoming.example.com")
        .execute(&pool)
        .await
        .expect("insert edge test app");

        insert_edge_deployment_job(
            &pool,
            org_id,
            app_id,
            Uuid::new_v4(),
            "healthy",
            "completed",
        )
        .await;

        // No swap marker: the desired set carries only the row's domain.
        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("select without a swap marker");
        let row = selected
            .iter()
            .find(|app| app.app_id == app_id)
            .expect("healthy app is routable");
        assert_eq!(row.custom_domain.as_deref(), Some("incoming.example.com"));
        assert!(row.swap_outgoing_domains.is_empty());

        // The swap lands: the outgoing domain must stay in the desired set
        // (a chained swap can leave more than one marker).
        sqlx::query(
            "INSERT INTO custom_domain_swaps (app_id, outgoing_domain)
             VALUES ($1, 'outgoing.example.com'), ($1, 'older.example.com')",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("insert swap markers");
        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("select with pending swap markers");
        let row = selected
            .iter()
            .find(|app| app.app_id == app_id)
            .expect("healthy app stays routable");
        assert_eq!(
            row.swap_outgoing_domains,
            vec![
                "older.example.com".to_string(),
                "outgoing.example.com".to_string()
            ],
            "the desired set keeps every outgoing domain until the marker is settled"
        );

        // The settler deletes the markers (the rollout settled): the
        // outgoing domains leave the desired set, and the HAProxy
        // reconciler removes their routes on its next pass.
        sqlx::query("DELETE FROM custom_domain_swaps WHERE app_id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("settle the swap markers");
        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("select after settlement");
        let row = selected
            .iter()
            .find(|app| app.app_id == app_id)
            .expect("healthy app stays routable after settlement");
        assert!(row.swap_outgoing_domains.is_empty());

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete edge swap fixture");
    }

    #[tokio::test]
    async fn settled_marker_retirement_is_scoped_and_row_guarded() {
        // cap F1 (review): the settler's DELETE must (a) retire only the
        // markers it fetched — a marker inserted by a concurrent
        // replacement after the fetch survives with its own proof — and
        // (b) fail when the row moved since the proof was taken, so a
        // stale rollout can never retire a newer swap's markers.
        let pool = edge_database_test_pool().await;
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("edge-{suffix}"))
            .bind(&suffix[..8])
            .execute(&pool)
            .await
            .expect("insert edge test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain,
                 custom_domain, status
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'running'
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("edge-{}", &suffix[..12]))
        .bind(format!("cap-edge-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-edge-{}-sa", &suffix[..12]))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("edge-{}.example.test", &suffix[..12]))
        .bind(format!("edge-{}.tee.example.test", &suffix[..12]))
        .bind("incoming.example.com")
        .execute(&pool)
        .await
        .expect("insert edge test app");
        sqlx::query(
            "INSERT INTO custom_domain_swaps (app_id, outgoing_domain)
             VALUES ($1, 'outgoing.example.com'), ($1, 'older.example.com')",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("insert swap markers");

        // (a) A row flip after the proof (a concurrent replacement, or a
        // flip-back) fails the guard: every marker survives.
        let removed = retire_settled_swap_markers(
            &pool,
            app_id,
            &[
                "older.example.com".to_string(),
                "outgoing.example.com".to_string(),
            ],
            &Some("moved-on.example.com".to_string()),
        )
        .await
        .expect("guarded retirement");
        assert_eq!(removed, 0, "a moved row must fail the retirement guard");
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM custom_domain_swaps WHERE app_id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("count markers");
        assert_eq!(remaining, 2);

        // (b) A marker NOT in the fetched list (inserted after the fetch)
        // survives even when the row matches the proof.
        sqlx::query(
            "INSERT INTO custom_domain_swaps (app_id, outgoing_domain)
             VALUES ($1, 'concurrent.example.com')",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("insert concurrent marker");
        let removed = retire_settled_swap_markers(
            &pool,
            app_id,
            &[
                "older.example.com".to_string(),
                "outgoing.example.com".to_string(),
            ],
            &Some("incoming.example.com".to_string()),
        )
        .await
        .expect("scoped retirement");
        assert_eq!(removed, 2, "only the fetched markers retire");
        let remaining: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT array_agg(outgoing_domain ORDER BY outgoing_domain)
               FROM custom_domain_swaps WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("list remaining markers");
        assert_eq!(
            remaining,
            Some(vec!["concurrent.example.com".to_string()]),
            "the concurrent replacement's marker survives with its own proof"
        );

        // (c) A REUSED domain (review: no retirement test for reused
        // domains): the retired hostname becomes an outgoing marker again
        // (a later swap back to it), the row moves, and the guard must
        // fail again — a name-based guard that had "remembered" the
        // retirement would wrongly release the reused marker.
        // The row moves ON from the concurrent replacement's landing
        // (another swap): the surviving marker is now a REUSED outgoing
        // domain, and only a fresh proof against the new row retires it.
        sqlx::query("UPDATE apps SET custom_domain = 'moved-on.example.com' WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("move the row for the reuse leg");
        let removed = retire_settled_swap_markers(
            &pool,
            app_id,
            &["concurrent.example.com".to_string()],
            &Some("moved-on.example.com".to_string()),
        )
        .await
        .expect("reuse retirement");
        assert_eq!(
            removed, 1,
            "a fresh proof against the moved row retires the reused marker"
        );
        // (d) A RECREATED marker (review: the reuse test never recreates
        // one): the hostname retired in the scoped leg becomes outgoing
        // AGAIN (a later swap away from it), and a fresh proof retires
        // the recreated row — the retirement is keyed to the proof's row
        // capture, never to the marker's history.
        sqlx::query(
            "INSERT INTO custom_domain_swaps (app_id, outgoing_domain)
             VALUES ($1, 'outgoing.example.com')",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("recreate the retired hostname's marker");
        let removed = retire_settled_swap_markers(
            &pool,
            app_id,
            &["outgoing.example.com".to_string()],
            &Some("moved-on.example.com".to_string()),
        )
        .await
        .expect("recreated-marker retirement");
        assert_eq!(removed, 1, "a fresh proof retires the recreated marker");
        let remaining: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT array_agg(outgoing_domain ORDER BY outgoing_domain)
               FROM custom_domain_swaps WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("list markers after the recreated retirement");
        assert_eq!(remaining, None, "every marker is retired by a valid proof");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete edge retirement fixture");
    }

    #[test]
    fn swap_settlement_verdict_deletes_only_on_a_settled_rollout() {
        // cap F1: only a positively settled rollout authorizes deleting a
        // swap marker. A missing workload (not yet deployed), an in-flight
        // rollout, and a probe error all keep the outgoing domain served.
        use crate::deploy::DeployError;
        assert!(swap_settlement_verdict(Ok(Some(true))));
        assert!(!swap_settlement_verdict(Ok(Some(false))));
        assert!(!swap_settlement_verdict(Ok(None)));
        assert!(!swap_settlement_verdict(Err(DeployError::NoContainers)));
    }

    #[tokio::test]
    async fn pending_replacement_keeps_latest_routable_app_selected() {
        let pool = edge_database_test_pool().await;
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("edge-{suffix}"))
            .bind(&suffix[..8])
            .execute(&pool)
            .await
            .expect("insert edge test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain, status
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'running'
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("edge-{}", &suffix[..12]))
        .bind(format!("cap-edge-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-edge-{}-sa", &suffix[..12]))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("edge-{}.example.test", &suffix[..12]))
        .bind(format!("edge-{}.tee.example.test", &suffix[..12]))
        .execute(&pool)
        .await
        .expect("insert edge test app");

        let healthy_id = Uuid::new_v4();
        insert_edge_deployment_job(&pool, org_id, app_id, healthy_id, "healthy", "completed").await;
        insert_edge_deployment_job(
            &pool,
            org_id,
            app_id,
            Uuid::new_v4(),
            "pending",
            "setup_pending",
        )
        .await;

        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("select latest routable apps");
        assert!(
            selected.iter().any(|app| app.app_id == app_id),
            "a newer pending replacement must not purge the serving route"
        );

        sqlx::query(
            "UPDATE deployments
                SET status = 'failed'::deploy_status_enum
              WHERE id = $1",
        )
        .bind(healthy_id)
        .execute(&pool)
        .await
        .expect("make old deployment non-routable");
        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("reselect without a routable deployment");
        assert!(!selected.iter().any(|app| app.app_id == app_id));
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete edge selection fixture");
    }

    #[tokio::test]
    async fn failed_app_with_prior_healthy_deployment_keeps_edge_route() {
        let pool = edge_database_test_pool().await;
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("edge-{suffix}"))
            .bind(&suffix[..8])
            .execute(&pool)
            .await
            .expect("insert edge test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain, status
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'failed'
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("edge-{}", &suffix[..12]))
        .bind(format!("cap-edge-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-edge-{}-sa", &suffix[..12]))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("edge-{}.example.test", &suffix[..12]))
        .bind(format!("edge-{}.tee.example.test", &suffix[..12]))
        .execute(&pool)
        .await
        .expect("insert failed edge test app");

        // A failed app with no healthy deployment history has no live TEE
        // to serve; its route must not be retained.
        insert_edge_deployment_job(&pool, org_id, app_id, Uuid::new_v4(), "failed", "failed").await;
        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("select routes for never-healthy failed app");
        assert!(
            !selected.iter().any(|app| app.app_id == app_id),
            "a failed app without prior healthy evidence has no live route"
        );

        // A prior healthy deployment is the same evidence that arms the
        // hold: the old TEE may still be live and the held redeploy writes
        // customer config through this route.
        insert_edge_deployment_job(
            &pool,
            org_id,
            app_id,
            Uuid::new_v4(),
            "healthy",
            "completed",
        )
        .await;
        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("reselect with prior healthy evidence");
        assert!(
            selected.iter().any(|app| app.app_id == app_id),
            "a failed app with a prior healthy workload must keep its route"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete edge selection fixture");
    }

    #[tokio::test]
    async fn failed_app_with_legacy_jobless_healthy_deployment_keeps_edge_route() {
        let pool = edge_database_test_pool().await;
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("edge-{suffix}"))
            .bind(&suffix[..8])
            .execute(&pool)
            .await
            .expect("insert edge test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain, status
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'failed'
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("edge-{}", &suffix[..12]))
        .bind(format!("cap-edge-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-edge-{}-sa", &suffix[..12]))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("edge-{}.example.test", &suffix[..12]))
        .bind(format!("edge-{}.tee.example.test", &suffix[..12]))
        .execute(&pool)
        .await
        .expect("insert failed edge test app");

        // A legacy healthy deployment predates apply jobs entirely: the
        // route selector must not require a job row to count it as live
        // evidence for a failed app.
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
             VALUES ($1, $2, $3, 'healthy', '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(org_id)
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("insert jobless healthy deployment");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
             VALUES ($1, $2, $3, 'failed', '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(org_id)
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("insert jobless failed deployment");

        let selected = load_desired_edge_apps(&pool)
            .await
            .expect("reselect with legacy healthy evidence");
        assert!(
            selected.iter().any(|app| app.app_id == app_id),
            "a failed app whose only healthy deployment predates apply jobs must keep its route"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete legacy edge selection fixture");
    }

    #[tokio::test]
    async fn pool_two_edge_reconcile_does_not_take_nested_database_connection() {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .expect("connect edge liveness database");
        let authority_lane = pool.begin().await.expect("hold caller authority lane");
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        let (entered, release) = {
            let mut locked = state.lock().unwrap();
            locked.pause_next_configmap_replace = true;
            (
                locked.configmap_replace_entered.clone(),
                locked.configmap_replace_release.clone(),
            )
        };
        let reconcile_pool = pool.clone();
        let client = fake_kube_client(Arc::clone(&state));
        let reconcile = tokio::spawn(async move {
            mutate_haproxy_config_with_client(
                &reconcile_pool,
                client,
                &edge_config(),
                Some(1),
                |_| "global\n  maxconn 4096\n".to_string(),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
            .await
            .expect("edge reaches provider without waiting for a second DB connection");
        let heartbeat_headroom: i32 = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sqlx::query_scalar("SELECT 1").fetch_one(&pool),
        )
        .await
        .expect("reserved connection remains available")
        .expect("heartbeat-style query succeeds");
        assert_eq!(heartbeat_headroom, 1);
        release.notify_one();
        reconcile
            .await
            .expect("edge task joins")
            .expect("edge reconcile succeeds");
        authority_lane
            .rollback()
            .await
            .expect("release authority lane");
    }

    #[tokio::test]
    async fn configmap_growth_over_serialized_budget_is_rejected_before_patch() {
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        let client = fake_kube_client(Arc::clone(&state));
        let oversized = "x".repeat(HAPROXY_CONFIGMAP_SERIALIZED_BUDGET_BYTES);

        let error = reconcile_to(client, &oversized).await.unwrap_err();
        assert!(matches!(
            error,
            EdgeRouteError::ConfigTooLarge {
                actual,
                limit: HAPROXY_CONFIGMAP_SERIALIZED_BUDGET_BYTES,
            } if actual > HAPROXY_CONFIGMAP_SERIALIZED_BUDGET_BYTES
        ));
        let unchanged = state.lock().unwrap();
        assert_eq!(unchanged.config, "global\n");
        assert_eq!(unchanged.configmap_patch_attempts, 0);
        assert_eq!(unchanged.daemonset_patch_attempts, 0);
    }

    #[test]
    fn backend_name_includes_tenant_slug() {
        let n = backend_name_for("abcd1234", "test-app", BackendTag::App).unwrap();
        assert_eq!(n, "be_cap_abcd1234_test_app_app");
        let n = backend_name_for("abcd1234", "test-app", BackendTag::Tee).unwrap();
        assert_eq!(n, "be_cap_abcd1234_test_app_tee");
    }

    #[test]
    fn backend_name_separates_same_app_in_different_orgs() {
        // Two orgs deploying an app called `api` must not collide.
        let a = backend_name_for("aaaaaaaa", "api", BackendTag::App).unwrap();
        let b = backend_name_for("bbbbbbbb", "api", BackendTag::App).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn backend_name_rejects_invalid_inputs() {
        assert!(backend_name_for("abcd1234", "Bad", BackendTag::App).is_err());
        assert!(backend_name_for("abcd1234", "a/b", BackendTag::App).is_err());
        assert!(backend_name_for("abcd1234", "", BackendTag::App).is_err());
        assert!(backend_name_for("ABCD1234", "ok", BackendTag::App).is_err());
        assert!(backend_name_for("abc", "ok", BackendTag::App).is_err());
        assert!(backend_name_for("", "ok", BackendTag::App).is_err());
    }

    #[test]
    fn sni_route_validates_host() {
        let r = SniRoute::new(
            "test-app.abcd1234.enclava.dev",
            "be_cap_test_app_app",
            "10.43.1.2:443",
        );
        assert!(r.is_ok());
    }

    #[test]
    fn sni_route_rejects_injection_in_host() {
        // backticks, semicolons, newlines, NUL, quotes, braces -- all blocked
        // by validate_fqdn.
        for bad in [
            "host}\n  acl evil",
            "host;\n",
            "host`",
            "host\0",
            "host'",
            "host\"",
            "host`whoami`",
            "host\nuse_backend evil",
        ] {
            assert!(
                SniRoute::new(bad, "be_cap_a_app", "10.0.0.1:443").is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn sni_route_rejects_injection_in_backend_name() {
        for bad in ["be cap", "be-cap", "be;evil", "be\nevil", ""] {
            assert!(SniRoute::new("a.b.c", bad, "10.0.0.1:443").is_err());
        }
    }

    #[test]
    fn render_inserts_use_backend_before_default() {
        let cfg =
            "frontend fe_443\n  bind :443\n  default_backend be_reject\n\nbackend be_reject\n";
        let r = SniRoute::new(
            "test-app.abcd1234.enclava.dev",
            "be_cap_test_app_app",
            "10.43.1.2:443",
        )
        .unwrap();
        let rendered = render_route_into(cfg, &r);
        let use_idx = rendered.find("use_backend be_cap_test_app_app").unwrap();
        let def_idx = rendered.find("default_backend be_reject").unwrap();
        assert!(use_idx < def_idx);
        assert!(rendered.contains("backend be_cap_test_app_app"));
        assert!(rendered.contains("server tenant 10.43.1.2:443 check"));
    }

    #[test]
    fn render_is_idempotent() {
        let cfg =
            "frontend fe_443\n  bind :443\n  default_backend be_reject\n\nbackend be_reject\n";
        let r = SniRoute::new(
            "test-app.abcd1234.enclava.dev",
            "be_cap_test_app_app",
            "10.43.1.2:443",
        )
        .unwrap();
        let once = render_route_into(cfg, &r);
        let twice = render_route_into(&once, &r);
        assert_eq!(once, twice);
    }

    #[test]
    fn render_two_routes_app_and_tee() {
        let cfg =
            "frontend fe_443\n  bind :443\n  default_backend be_reject\n\nbackend be_reject\n";
        let app =
            SniRoute::new("api.abcd1234.enclava.dev", "be_cap_api_app", "10.0.0.1:443").unwrap();
        let tee = SniRoute::new(
            "api.abcd1234.tee.enclava.dev",
            "be_cap_api_tee",
            "10.0.0.1:8081",
        )
        .unwrap();
        let mut out = cfg.to_string();
        out = render_route_into(&out, &app);
        out = render_route_into(&out, &tee);
        assert!(
            out.contains(
                "use_backend be_cap_api_app if { req.ssl_sni -i api.abcd1234.enclava.dev }"
            )
        );
        assert!(out.contains(
            "use_backend be_cap_api_tee if { req.ssl_sni -i api.abcd1234.tee.enclava.dev }"
        ));
        assert!(out.contains("server tenant 10.0.0.1:443 check"));
        assert!(out.contains("server tenant 10.0.0.1:8081 check"));
    }

    #[test]
    fn rebuild_gives_existing_app_backends_the_long_inactivity_limit() {
        // The shape every edge carries before this change: the reconciler
        // must see a difference and rewrite it without a redeploy.
        let current = "frontend fe_443\n  bind :443\n  use_backend be_cap_abcd1234_api_app if { req.ssl_sni -i api.example.test }\n  use_backend be_cap_abcd1234_api_app if { req.ssl_sni -i custom.example.test }\n  use_backend be_cap_abcd1234_api_tee if { req.ssl_sni -i api.tee.example.test }\n  default_backend be_reject\n\nbackend be_reject\n  tcp-request content reject\n\nbackend be_cap_abcd1234_api_app\n  # Generated from CAP caddy-sni-route ConfigMap.\n  # TLS termination remains inside the confidential workload.\n  server tenant 10.0.0.1:443 check\n\nbackend be_cap_abcd1234_api_tee\n  # Generated from CAP caddy-sni-route ConfigMap.\n  # TLS termination remains inside the confidential workload.\n  server tenant 10.0.0.1:8081 check\n";
        let name = |tag| backend_name_for("abcd1234", "api", tag);
        let routes = [
            (BackendTag::App, "api.example.test", "10.0.0.1:443"),
            (BackendTag::App, "custom.example.test", "10.0.0.1:443"),
            (BackendTag::Tee, "api.tee.example.test", "10.0.0.1:8081"),
        ]
        .map(|(tag, host, target)| SniRoute::new(host, &name(tag).unwrap(), target).unwrap());

        let rebuilt = render_authoritative_haproxy_config(current, &routes);

        let expected = current
            .replace("  # TLS termination remains inside the confidential workload.\n", "")
            .replace(
            "  server tenant 10.0.0.1:443 check",
            "  timeout tunnel 1860s\n  option srvtcpka\n  srvtcpka-idle 30s\n  srvtcpka-intvl 10s\n  server tenant 10.0.0.1:443 check tcp-ut 60s",
        );
        assert_eq!(rebuilt, expected);
        // An edge near the ConfigMap size budget must still start this API.
        assert!(rebuilt.len() < current.len());
        assert_eq!(
            render_authoritative_haproxy_config(&rebuilt, &routes),
            rebuilt
        );
    }

    #[test]
    fn authoritative_rebuild_repairs_routes_and_purges_retired_deployments() {
        let current = "global\n  maxconn 4096\n\nfrontend fe_443\n  bind :443\n  acl is_mgmt_sni req.ssl_sni -i management.example.test\n  acl acl_flowforge_stale req.ssl_sni -i stale.example.test\n  use_backend be_reject if is_mgmt_sni\n  use_backend be_cap_old_app if is_mgmt_sni\n  use_backend be_cap_old_app if { req.ssl_sni -i stale-cap.example.test }\n  use_backend be_flowforge_1_retired_sni_route_app if acl_flowforge_stale\n  default_backend be_reject\n\nbackend be_cap_old_app\n  # Generated from CAP caddy-sni-route ConfigMap.\n  server tenant 10.0.0.1:443 check\n\nbackend be_flowforge_1_retired_sni_route_app\n  server tenant 10.0.0.2:443 check\n\nresolvers cluster_dns\n  nameserver dns 10.43.0.10:53\n\nbackend be_reject\n  tcp-request content reject\n";
        let routes = vec![
            SniRoute::new(
                "api.abcd1234.enclava.dev",
                "be_cap_abcd1234_api_app",
                "10.43.1.2:443",
            )
            .unwrap(),
            SniRoute::new(
                "api.abcd1234.tee.enclava.dev",
                "be_cap_abcd1234_api_tee",
                "10.43.1.2:8081",
            )
            .unwrap(),
            SniRoute::new(
                "web.ef567890.enclava.dev",
                "be_cap_ef567890_web_app",
                "10.43.1.3:443",
            )
            .unwrap(),
            SniRoute::new(
                "web.ef567890.tee.enclava.dev",
                "be_cap_ef567890_web_tee",
                "10.43.1.3:8081",
            )
            .unwrap(),
        ];

        let rebuilt = render_authoritative_haproxy_config(current, &routes);

        for retired in [
            "be_cap_old_app",
            "be_flowforge_1_retired_sni_route_app",
            "acl_flowforge_stale",
            "stale-cap.example.test",
            "stale.example.test",
        ] {
            assert!(
                !rebuilt.contains(retired),
                "{retired} remained in:\n{rebuilt}"
            );
        }
        for preserved in [
            "acl is_mgmt_sni",
            "use_backend be_reject if is_mgmt_sni",
            "resolvers cluster_dns",
            "backend be_reject",
        ] {
            assert!(
                rebuilt.contains(preserved),
                "{preserved} was removed from:\n{rebuilt}"
            );
        }
        assert!(rebuilt.contains("use_backend be_cap_abcd1234_api_app"));
        assert!(rebuilt.contains("use_backend be_cap_abcd1234_api_tee"));
        let backends: Vec<&str> = rebuilt
            .lines()
            .filter_map(|line| line.strip_prefix("backend "))
            .collect();
        let mappings: Vec<&str> = rebuilt
            .lines()
            .filter_map(|line| line.trim().strip_prefix("use_backend "))
            .filter_map(|line| line.split_ascii_whitespace().next())
            .collect();
        assert_eq!(
            backends
                .iter()
                .filter(|backend| backend.starts_with("be_cap_"))
                .count(),
            4
        );
        assert_eq!(
            mappings
                .iter()
                .filter(|backend| backend.starts_with("be_cap_"))
                .count(),
            4
        );
        assert_eq!(backends.len(), 5);
        assert_eq!(mappings.len(), 5);
        assert_eq!(
            backends.iter().copied().collect::<HashSet<_>>(),
            mappings.iter().copied().collect::<HashSet<_>>()
        );
        assert_eq!(
            backends
                .iter()
                .filter(|backend| **backend == "be_reject")
                .count(),
            1
        );
        assert_eq!(
            render_authoritative_haproxy_config(&rebuilt, &routes),
            rebuilt
        );
    }

    #[test]
    fn remove_route_strips_backend_block_and_use_line() {
        let cfg = "frontend fe_443\n  bind :443\n  use_backend be_cap_x_app if { req.ssl_sni -i x.y.z }\n  default_backend be_reject\n\nbackend be_cap_x_app\n  server tenant 1.2.3.4:443 check\n\nbackend be_reject\n";
        let out = remove_route_from(cfg, "be_cap_x_app", "x.y.z");
        assert!(!out.contains("be_cap_x_app"));
        assert!(out.contains("backend be_reject"));
    }

    #[test]
    fn remove_route_keeps_shared_backend_when_other_hosts_use_it() {
        // Custom domain and platform hostname both target the same app
        // backend. Removing only the custom domain mapping must leave the
        // backend block intact so the platform hostname's `use_backend`
        // still resolves.
        let cfg = "frontend fe_443\n  bind :443\n\
            \x20\x20use_backend be_cap_x_app if { req.ssl_sni -i app.abcd1234.enclava.dev }\n\
            \x20\x20use_backend be_cap_x_app if { req.ssl_sni -i custom.example.com }\n\
            \x20\x20default_backend be_reject\n\nbackend be_cap_x_app\n  server tenant 1.2.3.4:443 check\n\nbackend be_reject\n";
        let out = remove_route_from(cfg, "be_cap_x_app", "custom.example.com");
        assert!(
            out.contains("backend be_cap_x_app"),
            "shared backend block must be preserved while another host still references it: {out}",
        );
        assert!(!out.contains("custom.example.com"));
        assert!(out.contains("app.abcd1234.enclava.dev"));
    }

    #[test]
    fn remove_route_drops_backend_only_when_last_reference_goes() {
        let cfg = "frontend fe_443\n  bind :443\n\
            \x20\x20use_backend be_cap_x_app if { req.ssl_sni -i a.host }\n\
            \x20\x20use_backend be_cap_x_app if { req.ssl_sni -i b.host }\n\
            \x20\x20default_backend be_reject\n\nbackend be_cap_x_app\n  server tenant 1.2.3.4:443 check\n\nbackend be_reject\n";
        let after_first = remove_route_from(cfg, "be_cap_x_app", "a.host");
        assert!(after_first.contains("backend be_cap_x_app"));
        let after_second = remove_route_from(&after_first, "be_cap_x_app", "b.host");
        assert!(!after_second.contains("be_cap_x_app"));
    }

    #[test]
    fn render_refreshes_shared_backend_target() {
        let cfg = "frontend fe_443\n  bind :443\n\
            \x20\x20use_backend be_cap_x_app if { req.ssl_sni -i app.abcd1234.enclava.dev }\n\
            \x20\x20use_backend be_cap_x_app if { req.ssl_sni -i custom.example.com }\n\
            \x20\x20default_backend be_reject\n\nbackend be_cap_x_app\n  server tenant 1.2.3.4:443 check\n\nbackend be_reject\n";
        let route = SniRoute::new("custom.example.com", "be_cap_x_app", "5.6.7.8:443").unwrap();

        let rendered = render_route_into(cfg, &route);

        assert!(rendered.contains("app.abcd1234.enclava.dev"));
        assert!(rendered.contains("custom.example.com"));
        assert!(rendered.contains("server tenant 5.6.7.8:443 check"));
        assert!(!rendered.contains("server tenant 1.2.3.4:443 check"));
    }

    #[test]
    fn gateway_resolve_ip_reads_gateway_status_address() {
        let gateway = json!({
            "status": {
                "addresses": [
                    {"type": "Hostname", "value": "ignored.internal"},
                    {"type": "IPAddress", "value": "10.43.77.218"}
                ]
            }
        });

        assert_eq!(
            gateway_resolve_ip_from_value(&gateway),
            Some("10.43.77.218".parse().unwrap())
        );
    }

    #[test]
    fn gateway_resolve_ip_ignores_missing_or_invalid_status_address() {
        for gateway in [
            json!({}),
            json!({"status": {"addresses": []}}),
            json!({"status": {"addresses": [{"type": "IPAddress", "value": "not-an-ip"}]}}),
        ] {
            assert_eq!(gateway_resolve_ip_from_value(&gateway), None);
        }
    }

    async fn database_test_pool() -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = PgPool::connect(&database_url)
            .await
            .expect("connect edge test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate edge test database");
        pool
    }

    async fn insert_edge_app_with_healthy_deployment(
        pool: &PgPool,
        status: &str,
    ) -> (uuid::Uuid, uuid::Uuid) {
        let org_id = uuid::Uuid::new_v4();
        let app_id = uuid::Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(format!("edge-{suffix}"))
            .bind(&suffix[..8])
            .execute(pool)
            .await
            .expect("insert edge test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, status
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::app_status_enum)",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(format!("app-{}", &suffix[..12]))
        .bind(format!("cap-{}", &suffix[..12]))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-{}-sa", &suffix[..12]))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("{}.example.test", &suffix[..12]))
        .bind(status)
        .execute(pool)
        .await
        .expect("insert edge test app");
        let deployment_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, created_at)
             VALUES ($1, $2, $3, 'healthy'::deploy_status_enum, '{}'::jsonb, $4)",
        )
        .bind(deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(chrono::Utc::now())
        .execute(pool)
        .await
        .expect("insert edge test deployment");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 log_encryption, state
             ) VALUES ($1, $2, $3, $4, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $5, false, false, NULL, 'completed')",
        )
        .bind(deployment_id)
        .bind(app_id)
        .bind(org_id)
        .bind(deployment_id)
        .bind(vec![3u8; 32])
        .execute(pool)
        .await
        .expect("insert edge test apply job");
        (org_id, app_id)
    }

    #[tokio::test]
    async fn teardown_pending_apps_keep_their_edge_routes() {
        let pool = database_test_pool().await;

        let (running_org, running_app) =
            insert_edge_app_with_healthy_deployment(&pool, "running").await;

        let (pending_org, pending_app) =
            insert_edge_app_with_healthy_deployment(&pool, "deleting").await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(pending_app)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        let (done_org, done_app) = insert_edge_app_with_healthy_deployment(&pool, "deleting").await;
        sqlx::query(
            "UPDATE apps
                SET workload_teardown_required = true,
                    workload_teardown_completed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(done_app)
        .execute(&pool)
        .await
        .expect("mark workload teardown completed");

        let (skip_org, skip_app) = insert_edge_app_with_healthy_deployment(&pool, "deleting").await;

        let desired = load_desired_edge_apps(&pool)
            .await
            .expect("load desired edge apps");
        let ids: std::collections::HashSet<_> = desired.iter().map(|app| app.app_id).collect();
        assert!(ids.contains(&running_app));
        assert!(
            ids.contains(&pending_app),
            "a deleting app with teardown still pending must keep its edge route"
        );
        assert!(
            !ids.contains(&done_app),
            "a deleting app whose teardown completed must drop out of the edge config"
        );
        assert!(
            !ids.contains(&skip_app),
            "a deleting app that never required teardown must drop out"
        );

        sqlx::query(
            "UPDATE deployments SET status = 'failed'::deploy_status_enum WHERE app_id = $1",
        )
        .bind(pending_app)
        .execute(&pool)
        .await
        .expect("fail the only deployment before teardown completes");
        let desired = load_desired_edge_apps(&pool)
            .await
            .expect("load teardown routes without a healthy deployment");
        assert!(
            desired.iter().any(|app| app.app_id == pending_app),
            "failed deployments must not remove a pending confidential teardown route"
        );

        sqlx::query("UPDATE apps SET status = 'failed'::app_status_enum WHERE id = $1")
            .bind(pending_app)
            .execute(&pool)
            .await
            .expect("restore the failed app after teardown fails");
        let desired = load_desired_edge_apps(&pool)
            .await
            .expect("load teardown routes after restoring the app status");
        assert!(
            desired.iter().any(|app| app.app_id == pending_app),
            "restoring the app status must preserve the owner's unlock route"
        );

        sqlx::query(
            "UPDATE apps SET workload_teardown_completed_at = clock_timestamp() WHERE id = $1",
        )
        .bind(pending_app)
        .execute(&pool)
        .await
        .expect("complete confidential teardown");
        let desired = load_desired_edge_apps(&pool)
            .await
            .expect("load routes after confidential teardown completes");
        assert!(
            !desired.iter().any(|app| app.app_id == pending_app),
            "a failed app without a healthy deployment must lose its route after teardown"
        );

        for cleanup_org in [running_org, pending_org, done_org, skip_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete edge fixture organization");
        }
    }

    // ---- cap#558: say which pods lack the stamp when the edge wait times out ----

    /// An owned, Ready HAProxy pod carrying the substrate's init container
    /// and the `haproxy` container only - the watcher is added by
    /// `with_watcher`.
    fn fake_owned_pod(name: &str, stamp: Option<&str>) -> Value {
        let annotations = match stamp {
            Some(stamp) => json!({ HAPROXY_CONFIG_APPLIED_ANNOTATION: stamp }),
            None => json!({}),
        };
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": "tenant-envoy",
                "annotations": annotations,
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "DaemonSet",
                    "name": "haproxy-tenant",
                    "uid": "fake-haproxy-daemonset",
                    "controller": true,
                }],
            },
            "spec": {
                "initContainers": [{ "name": "haproxy-config-init", "image": "haproxy:3" }],
                "containers": [{ "name": "haproxy", "image": "haproxy:3" }],
            },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] },
        })
    }

    fn with_watcher(mut pod: Value) -> Value {
        pod.pointer_mut("/spec/containers")
            .and_then(Value::as_array_mut)
            .expect("pod containers")
            .push(json!({ "name": WATCHER_CONTAINER, "image": "haproxy:3" }));
        pod
    }

    fn settled_fake_kube(pods: Vec<Value>) -> Arc<Mutex<FakeKubeState>> {
        let state = Arc::new(Mutex::new(FakeKubeState::new("global\n")));
        state.lock().expect("fake Kubernetes state poisoned").pods = pods;
        state
    }

    async fn rollout_poll(
        state: &Arc<Mutex<FakeKubeState>>,
    ) -> Result<RolloutPoll, EdgeRouteError> {
        let client = fake_kube_client(Arc::clone(state));
        haproxy_daemonset_rollout_complete(
            client,
            &edge_config(),
            &haproxy_config_generation("global\n"),
        )
        .await
    }

    /// A transient state must come back `Incomplete` with its observations,
    /// never as a fail-fast.
    fn expect_incomplete(poll: Result<RolloutPoll, EdgeRouteError>, case: &str) -> Vec<String> {
        match poll {
            Ok(RolloutPoll {
                complete: false,
                observations,
            }) => observations,
            Ok(RolloutPoll { complete: true, .. }) => panic!("{case}: the rollout is not complete"),
            Err(error) => panic!("{case}: a transient state is not a fail-fast, got {error:?}"),
        }
    }

    #[tokio::test]
    async fn wait_with_zero_timeout_reports_the_last_polls_observations() {
        let state = settled_fake_kube(vec![with_watcher(fake_owned_pod(
            "haproxy-unstamped",
            None,
        ))]);
        let client = fake_kube_client(Arc::clone(&state));
        let expected = haproxy_config_generation("global\n");
        match wait_for_haproxy_daemonset_rollout_within(
            client,
            &edge_config(),
            &expected,
            std::time::Duration::ZERO,
        )
        .await
        {
            Err(EdgeRouteError::DaemonSetRolloutTimeout { observations }) => {
                assert_eq!(
                    observations,
                    vec!["haproxy-unstamped: no applied stamp".to_string()]
                );
            }
            Err(error) => panic!("expected DaemonSetRolloutTimeout, got {error:?}"),
            Ok(()) => panic!("a zero bound must not report convergence"),
        }
        assert_eq!(
            state
                .lock()
                .expect("fake Kubernetes state poisoned")
                .daemonset_gets,
            1,
            "exactly one poll runs"
        );
        let text = EdgeRouteError::DaemonSetRolloutTimeout {
            observations: vec!["haproxy-unstamped: no applied stamp".to_string()],
        }
        .to_string();
        assert!(
            text.starts_with("HAProxy DaemonSet rollout did not converge within 5 minutes"),
            "{text}"
        );
        assert!(
            text.contains(" (per-pod: [haproxy-unstamped: no applied stamp])"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn wait_returns_ok_once_the_stamps_converge() {
        let expected = haproxy_config_generation("global\n");
        let unstamped = vec![with_watcher(fake_owned_pod("haproxy-converging", None))];
        let stamped = vec![with_watcher(fake_owned_pod(
            "haproxy-converging",
            Some(&expected),
        ))];
        let state = settled_fake_kube(unstamped.clone());
        state
            .lock()
            .expect("fake Kubernetes state poisoned")
            .pods_polls = VecDeque::from(vec![unstamped, stamped.clone(), stamped]);
        let client = fake_kube_client(Arc::clone(&state));
        wait_for_haproxy_daemonset_rollout_within(
            client,
            &edge_config(),
            &expected,
            HAPROXY_ROLLOUT_TIMEOUT,
        )
        .await
        .expect("a converging rollout returns Ok");
        assert_eq!(
            state
                .lock()
                .expect("fake Kubernetes state poisoned")
                .daemonset_gets,
            2,
            "the stamp appears on the second poll"
        );
    }

    #[test]
    fn rollout_timeout_summary_truncates_on_a_char_boundary() {
        assert_eq!(
            summarize_per_pod(&["a".to_string(), "b".to_string()]),
            "a; b"
        );
        // Each observation is 50 bytes and ends in a 3-byte character, so
        // observation 4 spans bytes 208..258 and its checkmark sits at
        // 255..258: byte 256 falls inside it, where a cut made without the
        // char-boundary backup panics. (The first form of this data used
        // 38-byte observations, in which byte 256 was a boundary - the cut
        // never reached a multi-byte character and a bare truncate(256)
        // stayed green.)
        let observations: Vec<String> = (0..80)
            .map(|index| format!("haproxy-tenant-{index:04}: no applied stamp: missing ✓"))
            .collect();
        assert!(
            !observations.join("; ").is_char_boundary(256),
            "the data must put a multi-byte character across byte 256"
        );
        let text = EdgeRouteError::DaemonSetRolloutTimeout { observations }.to_string();
        let prefix = "HAProxy DaemonSet rollout did not converge within 5 minutes (per-pod: [";
        assert!(text.starts_with(prefix), "{text}");
        let summary = text[prefix.len()..]
            .strip_suffix("])")
            .expect("the closing bracket");
        let body = summary.strip_suffix('…').expect("a cut list is marked");
        assert!(body.len() <= 256, "{} bytes", body.len());
        assert!(
            body.chars().all(|c| c != '�'),
            "cut on a char boundary: {body}"
        );
        assert_eq!(
            EdgeRouteError::DaemonSetRolloutTimeout {
                observations: Vec::new()
            }
            .to_string(),
            "HAProxy DaemonSet rollout did not converge within 5 minutes (no per-pod observation was collected)"
        );
    }

    #[tokio::test]
    async fn settled_pods_without_the_watcher_container_fail_fast_with_the_stamp_observations() {
        let state = settled_fake_kube(vec![fake_owned_pod("haproxy-unstamped", None)]);
        match rollout_poll(&state).await {
            Err(EdgeRouteError::WatcherAbsent {
                container,
                observations,
            }) => {
                assert_eq!(container, "haproxy-config-watcher");
                assert_eq!(
                    observations,
                    vec!["haproxy-unstamped: no applied stamp".to_string()]
                );
                let text = EdgeRouteError::WatcherAbsent {
                    container,
                    observations,
                }
                .to_string();
                assert!(
                    text.starts_with(
                        "no tenant HAProxy pod runs the reload watcher (container haproxy-config-watcher)"
                    ),
                    "{text}"
                );
                assert!(
                    text.contains("DEPLOYMENT.md, \"Tenant edge HAProxy upgrade order\""),
                    "{text}"
                );
                assert!(text.contains("CAP_DISABLE_EDGE_RECONCILIATION"), "{text}");
                assert!(text.contains("route writes do not converge"), "{text}");
                assert!(
                    text.ends_with(" (per-pod: [haproxy-unstamped: no applied stamp])"),
                    "{text}"
                );
            }
            Err(error) => panic!("expected WatcherAbsent, got {error:?}"),
            Ok(poll) => panic!("expected WatcherAbsent, got {poll:?}"),
        }
    }

    #[tokio::test]
    async fn mid_rollout_status_is_not_fail_fast() {
        let state = settled_fake_kube(vec![fake_owned_pod("haproxy-unstamped", None)]);
        {
            let mut locked = state.lock().expect("fake Kubernetes state poisoned");
            let mut status = locked
                .daemonset()
                .pointer("/status")
                .cloned()
                .expect("the fixture renders a status");
            status["updatedNumberScheduled"] = json!(0);
            status["numberReady"] = json!(0);
            status["numberAvailable"] = json!(0);
            status["numberUnavailable"] = json!(1);
            locked.daemonset_status = Some(status);
        }
        let observations = expect_incomplete(rollout_poll(&state).await, "mid-rollout status");
        assert!(
            observations.is_empty(),
            "pods are not inspected before the status is complete: {observations:?}"
        );
    }

    #[tokio::test]
    async fn unready_owned_pod_is_not_fail_fast() {
        let mut pod = fake_owned_pod("haproxy-unready", None);
        pod["status"]["conditions"] = json!([{ "type": "Ready", "status": "False" }]);
        let state = settled_fake_kube(vec![pod]);
        let observations = expect_incomplete(rollout_poll(&state).await, "unready pod");
        assert_eq!(
            observations,
            vec!["haproxy-unready: no applied stamp".to_string()]
        );
    }

    #[tokio::test]
    async fn deleting_pod_is_not_fail_fast() {
        let mut pod = fake_owned_pod("haproxy-deleting", None);
        pod["metadata"]["deletionTimestamp"] = json!("2026-12-16T00:00:00Z");
        let state = settled_fake_kube(vec![pod]);
        expect_incomplete(rollout_poll(&state).await, "deleting pod");
    }

    #[tokio::test]
    async fn crashed_watcher_container_still_counts_as_present() {
        // A crash changes containerStatuses (restartCount), never the spec:
        // the container stays listed, so the pod is merely not Ready.
        let mut pod = with_watcher(fake_owned_pod("haproxy-crashed-watcher", None));
        pod["status"]["conditions"] = json!([{ "type": "Ready", "status": "False" }]);
        let state = settled_fake_kube(vec![pod]);
        expect_incomplete(rollout_poll(&state).await, "crashed watcher");
    }

    #[tokio::test]
    async fn stale_pod_template_annotation_does_not_count_as_a_watcher() {
        // A pod created from an old CAP's pod template carries the stamp key
        // with a stale value: the key is present, the watcher is not.
        let state = settled_fake_kube(vec![fake_owned_pod("haproxy-stale-stamp", Some("old"))]);
        match rollout_poll(&state).await {
            Err(EdgeRouteError::WatcherAbsent { observations, .. }) => assert_eq!(
                observations,
                vec!["haproxy-stale-stamp: applied old".to_string()]
            ),
            other => panic!("a stale stamp is not a watcher: {other:?}"),
        }
    }

    #[test]
    fn watcher_container_name_pinned_to_the_infra_template() {
        // enclava-infra ansible/roles/envoy-gateway/templates/haproxy-tenant.yaml.j2
        // names the sidecar container `haproxy-config-watcher` (and its init
        // container `haproxy-config-init`, which the predicate never counts).
        assert_eq!(WATCHER_CONTAINER, "haproxy-config-watcher");
        assert_ne!(WATCHER_CONTAINER, "haproxy-config-init");
        let pod: Pod =
            serde_json::from_value(fake_owned_pod("haproxy-init-only", None)).expect("valid pod");
        assert!(
            !pod.spec
                .iter()
                .flat_map(|spec| spec.containers.iter())
                .any(|container| container.name == WATCHER_CONTAINER),
            "an init container alone is not the watcher"
        );
    }

    // ---- cap#558: the startup lease wait names its holder ----

    fn startup_test_state(pool: PgPool) -> AppState {
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool;
        state
    }

    async fn startup_test_pool() -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&database_url)
            .await
            .expect("connect startup-wait test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate startup-wait test database");
        pool
    }

    /// A start holding the edge fence, claimed through the production path
    /// and handed back ALIVE: the test releases it through `finish` (the
    /// holder's own release) before its assertions, because later tests in
    /// this binary claim edge_config themselves - a row left owned for
    /// LEASE_SECONDS + RECLAIM_QUARANTINE_SECONDS would refuse them.
    async fn start_holding_the_edge_fence(
        state: &AppState,
    ) -> (Uuid, crate::mutation_leases::ResourceMutationLease) {
        // The table's owner-shape constraint forbids a half-cleared row, so
        // the fixture removes the row; the production claim recreates it.
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .execute(&state.db)
        .await
        .expect("clear the edge_config fence fixture");
        let operation_id = Uuid::new_v4();
        let lease = crate::mutation_leases::claim_resources(
            state,
            "previous_start",
            operation_id,
            vec![crate::mutation_leases::ResourceFence::edge_config()],
        )
        .await
        .expect("the fixture start claims the edge fence");
        (operation_id, lease)
    }

    async fn release_edge_fence_fixture(
        lease: crate::mutation_leases::ResourceMutationLease,
        pool: &PgPool,
    ) {
        lease
            .finish()
            .await
            .expect("the fixture holder finishes its lease");
        sqlx::query(
            "DELETE FROM external_resource_mutation_leases
              WHERE resource_scope = 'edge_config' AND resource_key = 'global'",
        )
        .execute(pool)
        .await
        .expect("remove the edge_config fence fixture row");
    }

    struct CapturedStartupLogWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedStartupLogWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("captured log mutex").extend(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured_startup_logs() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer({
                let logs = Arc::clone(&logs);
                move || CapturedStartupLogWriter(Arc::clone(&logs))
            })
            .finish();
        (
            Arc::clone(&logs),
            tracing::subscriber::set_default(subscriber),
        )
    }

    fn captured_startup_log_text(logs: &Arc<Mutex<Vec<u8>>>) -> String {
        String::from_utf8(logs.lock().expect("captured log mutex").clone())
            .expect("captured logs are UTF-8")
    }

    async fn wait_for_startup_log(logs: &Arc<Mutex<Vec<u8>>>, needle: &str) -> String {
        for _ in 0..250 {
            let text = captured_startup_log_text(logs);
            if text.contains(needle) {
                return text;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        panic!(
            "no log line containing {needle:?}; captured:\n{}",
            captured_startup_log_text(logs)
        )
    }

    const STARTUP_WAIT_INFO: &str = "startup is waiting on the edge_config mutation fence";

    /// `warn_claim_busy` logs through one process-global window
    /// (`BUSY_CLAIM_LOGGED_AT`), and both leg-C tests reset and arm it at
    /// their start: run concurrently at the default thread count, the first
    /// to arm it suppressed the other's WARN. Each holds this lock for its
    /// whole body, so the two never share the window at the same time. The
    /// lock is tokio's: its guard may be held across the tests' await points
    /// (clippy's `await_holding_lock` is about `std` guards), and it
    /// serializes across the tests' separate runtimes.
    static LEG_C_LOG_WINDOW: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn startup_wait_names_the_edge_fence_holder_at_warn() {
        let _serialized = LEG_C_LOG_WINDOW.lock().await;
        crate::mutation_leases::reset_busy_claim_log_window_for_tests();
        let pool = startup_test_pool().await;
        let state = startup_test_state(pool.clone());
        let (holder, lease) = start_holding_the_edge_fence(&state).await;
        let (logs, _guard) = captured_startup_logs();
        let waiter =
            tokio::spawn(async move { reconcile_all_haproxy_routes_at_startup(&state).await });
        let text = wait_for_startup_log(&logs, "mutation_fence_busy").await;
        waiter.abort();
        release_edge_fence_fixture(lease, &pool).await;
        let warns: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("error_code=\"mutation_fence_busy\""))
            .collect();
        assert_eq!(warns.len(), 1, "one WARN names the holder:\n{text}");
        let warn = warns[0];
        assert!(
            warn.contains("fence_scope=edge_config") && warn.contains("fence_key=global"),
            "{warn}"
        );
        assert!(
            warn.contains(&format!("holder_operation_id=Some({holder})")),
            "{warn}"
        );
        assert!(warn.contains("waiter=\"edge_config_reconcile\""), "{warn}");
        let reclaimable = warn
            .split("reclaimable_in_seconds=Some(")
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .and_then(|number| number.parse::<f64>().ok())
            .expect("a numeric reclaimable_in_seconds");
        assert!((0.0..=540.0).contains(&reclaimable), "{reclaimable}");
        assert_eq!(
            text.lines()
                .filter(|line| line.contains(STARTUP_WAIT_INFO))
                .count(),
            1,
            "one INFO:\n{text}"
        );
    }

    #[tokio::test]
    async fn busy_arm_logs_at_most_once_per_thirty_seconds() {
        let _serialized = LEG_C_LOG_WINDOW.lock().await;
        crate::mutation_leases::reset_busy_claim_log_window_for_tests();
        let pool = startup_test_pool().await;
        let state = startup_test_state(pool.clone());
        let (_holder, lease) = start_holding_the_edge_fence(&state).await;
        let (logs, _guard) = captured_startup_logs();
        let mut announced = false;
        for _ in 0..20 {
            startup_wait_on_busy_fence(&state, Uuid::new_v4(), &mut announced).await;
        }
        let text = captured_startup_log_text(&logs);
        release_edge_fence_fixture(lease, &pool).await;
        let lines = text.lines().filter(|line| !line.trim().is_empty()).count();
        assert!(
            lines <= 2,
            "20 Busy polls announce once and name the holder once:\n{text}"
        );
        // "At most once" bounds the WARN that names the holder, so that WARN
        // must be present: exactly one line carrying the error code and the
        // holder fields of the leg-C contract. (Without this, a wait that
        // named no holder at all passed - QA's S5 removed the warn_claim_busy
        // call and this test stayed green.)
        let warns: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("error_code=\"mutation_fence_busy\""))
            .collect();
        assert_eq!(warns.len(), 1, "one WARN names the holder:\n{text}");
        let warn = warns[0];
        assert!(warn.contains(" WARN "), "a WARN line:\n{warn}");
        for field in [
            "waiter=\"edge_config_reconcile\"",
            "fence_scope=edge_config",
            "fence_key=global",
            "holder_operation_kind=",
            "holder_operation_id=Some(",
            "holder_generation=",
            "holder_heartbeat_live=",
            "holder_seconds_since_renewal=",
            "reclaimable_in_seconds=Some(",
        ] {
            assert!(warn.contains(field), "the WARN carries {field}:\n{warn}");
        }
        assert_eq!(
            text.lines()
                .filter(|line| line.contains(STARTUP_WAIT_INFO))
                .count(),
            1,
            "{text}"
        );
    }
}
