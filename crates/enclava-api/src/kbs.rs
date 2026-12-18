use std::collections::{BTreeMap, HashSet};

use json_patch::{AddOperation, PatchOperation, TestOperation, jsonptr::PointerBuf};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ConfigMap, Pod};
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::time::{Duration, Instant};
use uuid::Uuid;

use enclava_engine::manifest::cc_init_data::compute_cc_init_data;
use enclava_engine::types::ConfidentialApp;

const DEFAULT_SIGNED_POLICY_RETENTION: i64 = 6;
const DEFAULT_SIGNED_POLICY_MAX_BYTES: usize = 900 * 1024;
const SIGNED_POLICY_SET_SCHEMA_VERSION_V1: &str = "enclava-signed-policy-set-v1";
const SIGNED_POLICY_SET_SCHEMA_VERSION: &str = "enclava-signed-policy-set-v2";
const POLICY_GENERATION_ANNOTATION: &str = "enclava.dev/cap-policy-generation";
const POLICY_SHA256_ANNOTATION: &str = "enclava.dev/cap-policy-sha256";
const POLICY_PUBLICATION_TOKEN_ANNOTATION: &str = "enclava.dev/cap-policy-publication-token";
/// The policy body the live-reload fence PROVED, as the policy ConfigMap
/// remembers it: the sha256 of those bytes and the generation that proved
/// them (cap#439 route O2, enclava-ops-manifests#509). Never the publication
/// token — the token names the write, and the same body can be republished
/// under a new one. Written only by the fence's Proven arm, and removed by
/// every ConfigMap write that mints a new publication token. A hint, never a
/// gate: where it short-circuits a publication, ONE read of the Trustee's
/// served-policy-hash gauge confirms it first (cap#541 hardening).
const POLICY_PROVEN_SHA256_ANNOTATION: &str = "enclava.dev/cap-policy-proven-sha256";
const POLICY_PROVEN_GENERATION_ANNOTATION: &str = "enclava.dev/cap-policy-proven-generation";
const KUBERNETES_CAS_ATTEMPTS: usize = 8;

#[derive(Debug, Clone)]
pub struct KbsPolicyConfig {
    pub namespace: String,
    pub configmap_name: String,
    pub policy_key: String,
    pub deployment_name: String,
    pub required: bool,
    pub signed_policy_retention: i64,
    pub signed_policy_max_bytes: usize,
    /// Live-served-policy probe for publication convergence (cap#439 route
    /// O2): the Trustee `/metrics` endpoint on the same listener as the
    /// policy body route, where the fork's policy-reload task maintains its
    /// reload counters. `None` (the policy body URL is absent or its base
    /// not derivable) means the fence cannot run and every publication
    /// converges through the pod-template roll exactly as before (D-B).
    ///
    /// The plan checkpoint's literal fence — `GET /kbs/v0/resource-policy/
    /// resource-policy/body`, hash the served body — is not reachable from
    /// this process: that route requires an attestation-token-gated session
    /// (`kbs` `api_server.rs` verifies a TEE-pubkey JWT) and cap holds no
    /// such credential (minting one would be new trust material, D-A). The
    /// reload counters prove the same fact transitively: a reload event
    /// after a ConfigMap CAS write means the Trustee re-read and accepted
    /// the mounted file, whose content the write pinned to the desired
    /// body; the publication's ConfigMap re-read then still confirms the
    /// body is current. The counter cannot name WHICH body was reloaded, so
    /// a late kubelet sync of the previous body can advance it — the fence
    /// then records `applied_generation` up to one kubelet sync (~1 min)
    /// before the new body is live. The follow-up that closes this exactly
    /// is a fork-side applied-policy-hash gauge; it is out of scope here
    /// (D-C: no fork change in this PR). Boxed so the config struct — and
    /// every `AppState` that carries it, and every clone of either on the
    /// route call paths — stays at its pre-fence size: the api-lib test
    /// threads run close to their 2 MiB stack budget.
    pub policy_probe: Option<Box<PolicyReloadProbe>>,
    /// Stability window before writing a changed signed-policy body
    /// (burst coalescing). One tenant operation can flip an app's
    /// artifact in and out of the candidate set within a minute of the
    /// operation completing, and every body change that the live-reload
    /// fence cannot prove rolls the Trustee pod. Holding the body for
    /// this long before the ConfigMap write lets a burst settle into one
    /// publication — staging measured three publications (three rolls)
    /// for a single deploy when the window was missing. The window is
    /// opt-in: `Duration::ZERO` (the default) keeps today's inline
    /// publication latency; environments that prefer fewer Trustee rolls
    /// while the Trustee image lacks reload instrumentation set
    /// `KBS_POLICY_PUBLISH_QUIESCENCE_SECS` (staging uses 60). The
    /// reconciliation runs under the global `kbs_policy` lease, so this
    /// window extends that lease's hold by at most
    /// `POLICY_PUBLISH_QUIESCENCE_MAX_WINDOWS` windows per convergence.
    pub publish_quiescence: Duration,
}

/// The Trustee listener probe backing the live policy-reload fence.
#[derive(Debug, Clone)]
pub struct PolicyReloadProbe {
    /// Absolute `/metrics` URL on the Trustee listener.
    pub metrics_url: String,
    /// HTTPS client carrying the Trustee CA, in the shape of the main
    /// Trustee client (`build_trustee_http_client`).
    pub client: reqwest::Client,
    /// Bounded wait for one reload proof; tests shorten this.
    pub fence_timeout: Duration,
    /// Poll cadence; tests shorten this.
    pub fence_poll: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum KbsPolicyError {
    #[error("KBS policy management is required but not configured")]
    NotConfigured,
    #[error("database error")]
    Db(#[from] sqlx::Error),
    #[error("Kubernetes API error")]
    Kube(#[from] kube::Error),
    #[error("Kubernetes mutating request exceeded its 30 second deadline")]
    ProviderWriteTimeout,
    #[error("Kubernetes mutating request failed")]
    ProviderWriteFailed(#[source] kube::Error),
    #[error("resource-policy ConfigMap is missing data key '{0}'")]
    MissingPolicyKey(String),
    #[error("resource-policy.rego does not contain an owner_resource_bindings block")]
    MissingOwnerBindingsBlock,
    #[error("resource-policy.rego does not contain a resource_bindings block")]
    MissingResourceBindingsBlock,
    #[error("failed to serialize signed policy artifact: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error(
        "signed policy artifact set exceeds byte budget: required_artifacts={required_artifacts}, policy_bytes={policy_bytes}, max_policy_bytes={max_policy_bytes}"
    )]
    SignedPolicyBudgetExceeded {
        required_artifacts: usize,
        policy_bytes: usize,
        max_policy_bytes: usize,
    },
    #[error("signed KBS policy generation metadata is invalid")]
    InvalidPolicyGeneration,
    #[error(
        "signed KBS policy generation has conflicting content: existing generation {existing_generation:?} annotates {existing_hash:?}, desired generation {desired_generation} hashes {desired_hash}"
    )]
    PolicyGenerationConflict {
        existing_generation: Option<i64>,
        existing_hash: Option<String>,
        desired_generation: i64,
        desired_hash: String,
    },
    #[error("signed KBS policy artifact is not current deployment authority")]
    ArtifactNotCurrent,
    #[error("signed KBS policy publication deferred by an unreleased customer-config hold")]
    PublicationDeferredByHold,
    #[error("signed KBS policy compare-and-swap retries were exhausted")]
    PolicyCasExhausted,
    #[error(
        "resource-policy.rego splice anchor is malformed: {0} (markers/assignments must be line-anchored, outside strings, and unique)"
    )]
    MalformedManagedMarkers(String),
    #[error("Trustee deployment rollout timed out")]
    RolloutTimedOut,
    #[error("legacy publication obligation sentinel row is missing; migration invariant broken")]
    MissingPublicationSentinel,
    #[error("quarantined artifact's metadata does not identify its deployment: {0}")]
    QuarantineTargetInvalid(String),
}

#[derive(Debug, thiserror::Error)]
pub enum KbsPolicyReconciliationError {
    #[error("durable KBS mutation fence failed: {0}")]
    Mutation(#[from] crate::mutation_leases::MutationLeaseError),
    #[error("KBS policy reconciliation failed: {0}")]
    Policy(#[from] KbsPolicyError),
}

async fn bounded_kube_write<F, T>(future: F) -> Result<T, KbsPolicyError>
where
    F: std::future::Future<Output = Result<T, kube::Error>>,
{
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .map_err(|_| KbsPolicyError::ProviderWriteTimeout)?
        .map_err(KbsPolicyError::ProviderWriteFailed)
}

impl KbsPolicyError {
    /// True when the failure is a Kubernetes MUTATING request whose outcome
    /// may be unknown: `bounded_kube_write` funnels every provider write in
    /// this module, and both its timeout and its transport/API errors can
    /// leave a request that already reached (or may yet reach) the API
    /// server. Reads, client construction, database work, and serialization
    /// failures never set this: errors propagate the moment they occur and
    /// every write is awaited to a known outcome before later stages run, so
    /// any other failure proves no write is still in flight.
    pub(crate) fn provider_write_may_be_in_flight(&self) -> bool {
        matches!(
            self,
            KbsPolicyError::ProviderWriteFailed(_) | KbsPolicyError::ProviderWriteTimeout
        )
    }

    /// Return a bounded failure code safe for persistence and operator logs.
    ///
    /// The Display strings embed ConfigMap state and aggregate byte counts of
    /// other tenants' policy artifacts; those must stay internal. The budget
    /// variant gets its own code so operators can distinguish the shared
    /// signed-policy budget ceiling (#18) from other KBS authority failures
    /// without exposing the counts.
    pub fn public_code(&self) -> &'static str {
        match self {
            Self::SignedPolicyBudgetExceeded { .. } => "signed_policy_budget_exceeded",
            _ => "kbs_policy_error",
        }
    }
}

#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
struct KbsOwnerBinding {
    binding_key: String,
    repository: String,
    allowed_tags: Vec<String>,
    namespace: String,
    service_account: String,
    tenant_instance_identity_hash: String,
}

#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
pub(crate) struct KbsTlsBinding {
    pub(crate) binding_key: String,
    pub(crate) repository: String,
    pub(crate) tag: String,
    pub(crate) image_digest: Option<String>,
    pub(crate) init_data_hash: Option<Vec<u8>>,
    pub(crate) signer_identity_subject: Option<String>,
    pub(crate) signer_identity_issuer: Option<String>,
    pub(crate) namespace: String,
    pub(crate) service_account: String,
    pub(crate) tenant_instance_identity_hash: String,
}

#[derive(Debug, Serialize)]
struct SignedPolicyArtifactSet<'a> {
    schema_version: &'static str,
    artifacts: Vec<CompactSignedPolicyArtifact<'a>>,
}

#[derive(Debug, Clone, Copy)]
struct PostgresJsonb<'a>(&'a serde_json::Value);

impl Serialize for PostgresJsonb<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.0 {
            serde_json::Value::Array(values) => {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(&PostgresJsonb(value))?;
                }
                sequence.end()
            }
            serde_json::Value::Object(values) => {
                let mut entries = values.iter().collect::<Vec<_>>();
                // PostgreSQL JSONB emits object keys by byte length, then by
                // byte value. Reproduce that order only for the persisted
                // org_keyring fragment whose bytes bind the KBS policy hash.
                entries.sort_unstable_by(|(left, _), (right, _)| {
                    left.len()
                        .cmp(&right.len())
                        .then_with(|| left.as_bytes().cmp(right.as_bytes()))
                });
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    map.serialize_entry(key, &PostgresJsonb(value))?;
                }
                map.end()
            }
            value => value.serialize(serializer),
        }
    }
}

#[derive(Debug, Serialize)]
struct CompactSignedPolicyArtifact<'a> {
    metadata: &'a crate::signing_service::PolicyMetadata,
    rego_text: &'a str,
    rego_sha256: &'a str,
    agent_policy_sha256: &'a str,
    signature: &'a str,
    verify_pubkey_b64: &'a str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    org_keyring: Option<PostgresJsonb<'a>>,
}

impl<'a> From<&'a crate::signing_service::SignedPolicyArtifact>
    for CompactSignedPolicyArtifact<'a>
{
    fn from(artifact: &'a crate::signing_service::SignedPolicyArtifact) -> Self {
        Self {
            metadata: &artifact.metadata,
            rego_text: &artifact.rego_text,
            rego_sha256: &artifact.rego_sha256,
            agent_policy_sha256: &artifact.agent_policy_sha256,
            signature: &artifact.signature,
            verify_pubkey_b64: &artifact.verify_pubkey_b64,
            org_keyring: artifact.org_keyring.as_ref().map(PostgresJsonb),
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct SignedPolicyArtifactRow {
    signed_policy_artifact: serde_json::Value,
    required: bool,
}

#[derive(Debug, Clone)]
struct SignedPolicyArtifactCandidate {
    artifact: crate::signing_service::SignedPolicyArtifact,
    required: bool,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct SignedPolicyReconciliationRow {
    desired_generation: i64,
    configmap_generation: i64,
    applied_generation: i64,
    withdrawal_bumps_owed: i64,
    selector_bumps_owed: i64,
    /// The publication token under which `applied_generation` was proven
    /// (roll completed or live reload observed) — migration 0095. `None`
    /// for every record made before it, and for a bootstrap reset.
    applied_publication_token: Option<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum GenerationDecision {
    Replace,
    Current,
    Superseded,
}

pub async fn ensure_owner_binding(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    app: &ConfidentialApp,
) -> Result<(), KbsPolicyError> {
    if config.is_none() {
        return Ok(());
    }

    let binding_key = app.owner_resource_type();
    sqlx::query(
        "INSERT INTO kbs_owner_bindings (
            app_id, binding_key, repository, allowed_tags, namespace, service_account,
            tenant_instance_identity_hash, deleted_at
         )
         VALUES ($1, $2, 'default', ARRAY['seed-encrypted', 'seed-sealed'], $3, $4, $5, NULL)
         ON CONFLICT (app_id) DO UPDATE
         SET binding_key = EXCLUDED.binding_key,
             repository = EXCLUDED.repository,
             allowed_tags = EXCLUDED.allowed_tags,
             namespace = EXCLUDED.namespace,
             service_account = EXCLUDED.service_account,
             tenant_instance_identity_hash = EXCLUDED.tenant_instance_identity_hash,
             deleted_at = NULL,
             updated_at = now()",
    )
    .bind(app.app_id)
    .bind(&binding_key)
    .bind(&app.namespace)
    .bind(&app.service_account)
    .bind(&app.tenant_instance_identity_hash)
    .execute(db)
    .await?;

    Ok(())
}

pub async fn ensure_tls_binding(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    app: &ConfidentialApp,
) -> Result<(), KbsPolicyError> {
    if config.is_none() {
        return Ok(());
    }

    let binding_key = app.tls_resource_type();
    let primary = app
        .primary_container()
        .expect("app must have a primary container");
    let (_encoded, init_data_hash_hex) = compute_cc_init_data(app);
    let init_data_hash =
        hex::decode(&init_data_hash_hex).expect("cc_init_data hash must be valid hex");
    sqlx::query(
        "INSERT INTO kbs_tls_bindings (
            app_id, binding_key, repository, tag, namespace, service_account,
            tenant_instance_identity_hash, image_digest, init_data_hash,
            signer_identity_subject, signer_identity_issuer, deleted_at
         )
         VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5, $6, $7, $8, $9, NULL)
         ON CONFLICT (app_id) DO UPDATE
         SET binding_key = EXCLUDED.binding_key,
             repository = EXCLUDED.repository,
             tag = EXCLUDED.tag,
             namespace = EXCLUDED.namespace,
             service_account = EXCLUDED.service_account,
             tenant_instance_identity_hash = EXCLUDED.tenant_instance_identity_hash,
             image_digest = EXCLUDED.image_digest,
             init_data_hash = EXCLUDED.init_data_hash,
             signer_identity_subject = EXCLUDED.signer_identity_subject,
             signer_identity_issuer = EXCLUDED.signer_identity_issuer,
             deleted_at = NULL,
             updated_at = now()",
    )
    .bind(app.app_id)
    .bind(&binding_key)
    .bind(&app.namespace)
    .bind(&app.service_account)
    .bind(&app.tenant_instance_identity_hash)
    .bind(primary.image.digest_ref())
    .bind(init_data_hash)
    .bind(app.signer_identity_subject.as_deref())
    .bind(app.signer_identity_issuer.as_deref())
    .execute(db)
    .await?;

    Ok(())
}

pub async fn soft_delete_owner_binding(
    db: &PgPool,
    app_id: Uuid,
    namespace: &str,
    app_name: &str,
) -> Result<(), KbsPolicyError> {
    // Deployment history and owner bindings can outlive a running status.
    // Without a completion marker, preserve their same-name seed guard before
    // the app row and its owner bindings are removed by the deletion tail.
    sqlx::query(
        "INSERT INTO kbs_owner_seed_waivers (binding_key, app_id, org_name, app_name)
         SELECT $2, app.id, org.name, app.name
           FROM apps AS app
           JOIN organizations AS org ON org.id = app.org_id
          WHERE app.id = $1
            AND app.workload_teardown_completed_at IS NULL
            AND (
                app.workload_teardown_required
                OR EXISTS (
                    SELECT 1
                      FROM kbs_owner_bindings AS binding
                     WHERE binding.app_id = app.id
                )
                OR EXISTS (
                    SELECT 1
                      FROM deployments AS deployment
                     WHERE deployment.app_id = app.id
                )
            )
         ON CONFLICT (binding_key) DO UPDATE
            SET app_id = EXCLUDED.app_id,
                org_name = EXCLUDED.org_name,
                app_name = EXCLUDED.app_name,
                waived_at = now()",
    )
    .bind(app_id)
    .bind(owner_binding_key(namespace, app_name))
    .execute(db)
    .await?;
    sqlx::query(
        "UPDATE kbs_owner_bindings AS binding
            SET deleted_at = COALESCE(binding.deleted_at, now()),
                updated_at = now()
           WHERE binding.app_id = $1",
    )
    .bind(app_id)
    .execute(db)
    .await?;

    Ok(())
}

/// Mirrors `enclava_engine::types::ConfidentialApp::owner_resource_type`: the
/// KBS owner binding key is derived from the tenant namespace and app name, so
/// it is identical across incarnations of the same name.
fn owner_binding_key(namespace: &str, name: &str) -> String {
    format!("{namespace}-{name}-owner")
}

/// Create-path re-check helper: the same derivation, callable from the
/// routes that guard their app inserts against a recorded waiver.
pub(crate) fn owner_binding_key_for(namespace: &str, name: &str) -> String {
    owner_binding_key(namespace, name)
}

/// Whether a soft-deleted owner binding with this key was destroyed without a
/// completed confidential teardown — its owner seed may still exist in KBS,
/// and a fresh create under the same name would boot already-claimed.
/// Post-insert recheck for the create paths: `stale_owner_seed_for_binding`
/// runs before the insert transaction, and the insert's own NOT EXISTS is
/// evaluated on its statement snapshot — under READ COMMITTED, an abandoned
/// destroy that commits while the insert waits out the old row's unique
/// constraint is invisible to both. A fresh statement inside the same
/// transaction sees every waiver committed by then. Callers refuse with the
/// shared `stale_owner_seed` response when this returns true (which also
/// covers the zero-rows-inserted case: a waiver that predates the statement
/// still exists when re-read).
pub(crate) async fn owner_seed_waiver_recorded_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    namespace: &str,
    name: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM kbs_owner_seed_waivers
              WHERE binding_key = $1
         )",
    )
    .bind(owner_binding_key(namespace, name))
    .fetch_one(&mut **tx)
    .await
}

pub async fn stale_owner_seed_for_binding(
    db: &PgPool,
    namespace: &str,
    name: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM kbs_owner_seed_waivers
              WHERE binding_key = $1
         )",
    )
    .bind(owner_binding_key(namespace, name))
    .fetch_one(db)
    .await
}

pub async fn soft_delete_tls_binding(
    db: &PgPool,
    _config: Option<&KbsPolicyConfig>,
    app_id: Uuid,
) -> Result<(), KbsPolicyError> {
    sqlx::query(
        "UPDATE kbs_tls_bindings
         SET deleted_at = COALESCE(deleted_at, now()), updated_at = now()
         WHERE app_id = $1",
    )
    .bind(app_id)
    .execute(db)
    .await?;

    Ok(())
}

/// A withdrawal under the binding's signer identity closes the legacy Rego
/// path for that binding durably. Coincident image and init-data
/// measurements on a newer artifact do not prove the binding belongs to
/// that artifact, so a fresh deployment must authorize through
/// signed-policy candidates instead of readmitting the old binding.
pub(crate) async fn load_legacy_tls_bindings<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
) -> Result<Vec<KbsTlsBinding>, KbsPolicyError> {
    let bindings: Vec<KbsTlsBinding> = sqlx::query_as(
        "SELECT binding_key, repository, tag, namespace, service_account,
                tenant_instance_identity_hash, image_digest, init_data_hash,
                signer_identity_subject, signer_identity_issuer
         FROM kbs_tls_bindings AS binding
         WHERE deleted_at IS NULL
           AND NOT EXISTS (
                SELECT 1
                  FROM withdrawn_signer_artifacts AS withdrawn
                  JOIN workload_artifacts AS artifact
                    ON artifact.descriptor_core_hash = withdrawn.descriptor_core_hash
                 WHERE artifact.app_id = binding.app_id
                   AND artifact.descriptor_payload -> 'signer_identity' ->> 'subject'
                       = binding.signer_identity_subject
                   AND artifact.descriptor_payload -> 'signer_identity' ->> 'issuer'
                       = binding.signer_identity_issuer
           )
         ORDER BY binding_key",
    )
    .fetch_all(db)
    .await?;
    Ok(bindings)
}

/// Take the publication-obligation sentinel lock FOR UPDATE. Both the legacy
/// publication critical section and the signer-rotation gates take this
/// lock, which serializes the refusal decision with an in-flight legacy
/// publication: a rotation either commits before the publication reads its
/// bindings (and is carried into them) or it waits for the publication to
/// write its policy and then sees the recorded obligation and refuses.
/// Returns false when the sentinel row is missing: the migration keeps it,
/// so a missing row means that invariant is broken and fails closed.
pub(crate) async fn lock_legacy_publication_sentinel<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
) -> Result<bool, KbsPolicyError> {
    let sentinel: Option<bool> = sqlx::query_scalar(
        "SELECT true FROM legacy_publication_obligation WHERE key = 'sentinel' FOR UPDATE",
    )
    .fetch_optional(db)
    .await?;
    Ok(sentinel.unwrap_or(false))
}

/// Read the obligation marker with a fresh snapshot. Deliberately a second
/// statement after `lock_legacy_publication_sentinel`: under READ COMMITTED
/// a statement's snapshot is taken before it waits on FOR UPDATE, and the
/// sentinel row is never updated, so a combined lock+read statement would
/// keep observing the pre-publication marker even after waiting out a
/// concurrent publisher. Because the publisher commits the marker before it
/// releases the sentinel, this post-lock read is ordered after it.
pub(crate) async fn read_legacy_publication_obligation<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
) -> Result<bool, KbsPolicyError> {
    let recorded: Option<bool> = sqlx::query_scalar(
        "SELECT recorded_at IS NOT NULL
           FROM legacy_publication_obligation
          WHERE key = 'obligation'",
    )
    .fetch_optional(db)
    .await?;
    Ok(recorded.unwrap_or(true))
}

/// Record the legacy publication obligation. This is its own committed
/// write on the obligation row only, taken while the sentinel lock is held
/// but independent of the publication transaction: even a publication whose
/// ConfigMap write is lost or whose deploy later fails must keep the
/// evidence, and the write must never block on the sentinel lock the caller
/// holds. Recorded once and never cleared -- soft-deleting a binding does
/// not un-publish the policy that already carried it.
pub(crate) async fn record_legacy_publication_obligation<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
) -> Result<(), KbsPolicyError> {
    sqlx::query(
        "INSERT INTO legacy_publication_obligation (key, recorded_at) VALUES ('obligation', now())
         ON CONFLICT (key) DO UPDATE
            SET recorded_at = COALESCE(legacy_publication_obligation.recorded_at, now())",
    )
    .execute(db)
    .await?;
    Ok(())
}

/// An unchanged ConfigMap may still have an unfinished Trustee rollout.
async fn reconcile_legacy_rego_policy_with_client(
    db: &PgPool,
    config: &KbsPolicyConfig,
    client: kube::Client,
) -> Result<(), KbsPolicyError> {
    let cm_api: Api<ConfigMap> = Api::namespaced(client.clone(), &config.namespace);
    for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        // Recheck on every retry. A signed acceptance that commits after the
        // initial read must fence this legacy writer before it can retry a
        // resourceVersion conflict with stale Rego.
        if signed_policy_mode_active(db).await? {
            return reconcile_pending_signed_policy_artifacts_with_client(db, config, None, client)
                .await;
        }

        let mut configmap = cm_api.get(&config.configmap_name).await?;
        let current_policy = configmap
            .data
            .as_ref()
            .and_then(|data| data.get(&config.policy_key))
            .ok_or_else(|| KbsPolicyError::MissingPolicyKey(config.policy_key.clone()))?;
        if is_signed_policy_artifact_body(current_policy) {
            tracing::info!(
                namespace = %config.namespace,
                configmap = %config.configmap_name,
                "bootstrapping durable authority from an existing signed Trustee policy"
            );
            let mut tx = db.begin().await?;
            enqueue_signed_policy_bootstrap_if_idle(&mut tx).await?;
            tx.commit().await?;
            return reconcile_pending_signed_policy_artifacts_with_client(db, config, None, client)
                .await;
        }
        // Publication critical section: lock the publication-obligation
        // sentinel before reading authority so a signer rotation either
        // commits before this render reads the bindings (and is carried
        // into them) or waits for this publication to write its policy and
        // then sees the recorded obligation and refuses. Read authority
        // after the ConfigMap version, so a competing publication forces a
        // CAS retry and a fresh authority snapshot. The sentinel lock is
        // held across the ConfigMap write and released before the
        // convergence wait below.
        let mut publication_tx = db.begin().await?;
        // Lock and read are separate statements so the post-lock read (the
        // obligation-marker check below via the gates) observes the marker
        // with a fresh snapshot (see the helper docs). The publisher does
        // not read the marker here; it takes the lock and fails closed if
        // the sentinel row itself is gone.
        if !lock_legacy_publication_sentinel(&mut *publication_tx).await? {
            return Err(KbsPolicyError::MissingPublicationSentinel);
        }
        let bindings: Vec<KbsOwnerBinding> = sqlx::query_as(
            "SELECT binding_key, repository, allowed_tags, namespace, service_account,
                tenant_instance_identity_hash
         FROM kbs_owner_bindings
         WHERE deleted_at IS NULL
         ORDER BY binding_key",
        )
        .fetch_all(&mut *publication_tx)
        .await?;
        let tls_bindings = load_legacy_tls_bindings(&mut *publication_tx).await?;
        if tls_bindings.iter().any(|binding| {
            binding.signer_identity_subject.is_some() && binding.signer_identity_issuer.is_some()
        }) {
            // This render carries signer identities toward Trustee: record
            // the obligation as its own committed write on the pool -- not
            // the publication transaction -- so even a lost ConfigMap write
            // or a later deploy failure keeps the evidence (the render was
            // still owed and may have reached Trustee). This second
            // connection cannot deadlock against the sentinel lock held
            // above: it only touches the obligation row, which nothing ever
            // locks FOR UPDATE. Only a binding that pins a signer can keep
            // the rotated-out signer authorized; null-identity renders never
            // record it and never fence rotations.
            record_legacy_publication_obligation(db).await?;
        }
        let next_policy = replace_tls_resource_bindings_block(current_policy, &tls_bindings)?;
        let next_policy = replace_owner_bindings_block(&next_policy, &bindings)?;
        let policy_sha256_hex = hex::encode(Sha256::digest(next_policy.as_bytes()));
        let policy_token = legacy_publication_token(config, &policy_sha256_hex);
        let has_valid_publication_event = configmap
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
            .is_some_and(|token| {
                token
                    .strip_prefix(&policy_token)
                    .and_then(|suffix| suffix.strip_prefix(':'))
                    .is_some_and(|nonce| Uuid::parse_str(nonce).is_ok())
            });

        // Publish whenever the bytes change OR the ConfigMap carries no
        // valid single-use event for these bytes -- first adoption of a
        // pre-upgrade ConfigMap, or an annotation that is absent, malformed,
        // or left over from different policy bytes. Persisting a fresh nonce
        // rather than falling back to the deterministic hash token keeps
        // every adoption observable and single-use (Codex review finding on
        // #187): a Deployment retaining an older token for the same bytes
        // must not be accepted as a healthy rollout after another writer
        // published and rolled out different policy in between.
        if next_policy != *current_policy || !has_valid_publication_event {
            configmap
                .data
                .get_or_insert_with(BTreeMap::new)
                .insert(config.policy_key.clone(), next_policy);
            // Persist a new publication event with the content CAS. Restoring
            // identical bytes after an intervening write still needs a rollout.
            configmap
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(
                    POLICY_PUBLICATION_TOKEN_ANNOTATION.to_string(),
                    format!("{policy_token}:{}", Uuid::new_v4()),
                );
            match bounded_kube_write(cm_api.replace(
                &config.configmap_name,
                &PostParams::default(),
                &configmap,
            ))
            .await
            {
                Ok(_) => {}
                Err(KbsPolicyError::ProviderWriteFailed(error))
                    if is_kubernetes_conflict(&error) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        // Release the sentinel before the convergence wait: the policy
        // content is written, and a rotation may now commit (it will see
        // the recorded obligation) while the rollout converges.
        publication_tx.commit().await?;
        let publication_token = configmap
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
            .filter(|token| {
                token
                    .strip_prefix(&policy_token)
                    .and_then(|suffix| suffix.strip_prefix(':'))
                    .is_some_and(|nonce| Uuid::parse_str(nonce).is_ok())
            })
            .unwrap_or(&policy_token);

        // If signed authority committed after the ConfigMap CAS, let it
        // repair the brief legacy write before this call returns.
        if signed_policy_mode_active(db).await? {
            return reconcile_pending_signed_policy_artifacts_with_client(db, config, None, client)
                .await;
        }
        if converge_legacy_trustee_publication(
            db,
            client.clone(),
            config,
            publication_token,
            &policy_sha256_hex,
        )
        .await?
            == GenerationDecision::Superseded
        {
            continue;
        }
        if signed_policy_mode_active(db).await? {
            return reconcile_pending_signed_policy_artifacts_with_client(db, config, None, client)
                .await;
        }

        // Re-read after the rollout. A ConfigMap whose policy content changed
        // underneath it (external writer or a signed acceptance) must not be
        // reported as a converged legacy publication; re-render and converge
        // again. Metadata-only churn is not a policy change.
        let configmap_after = cm_api.get(&config.configmap_name).await?;
        let policy_after = configmap_after
            .data
            .as_ref()
            .and_then(|data| data.get(&config.policy_key))
            .ok_or_else(|| KbsPolicyError::MissingPolicyKey(config.policy_key.clone()))?;
        let expected_policy = configmap
            .data
            .as_ref()
            .and_then(|data| data.get(&config.policy_key))
            .ok_or_else(|| KbsPolicyError::MissingPolicyKey(config.policy_key.clone()))?;
        if policy_after != expected_policy
            || configmap_after
                .metadata
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
                != configmap
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
        {
            continue;
        }
        return Ok(());
    }
    Err(KbsPolicyError::PolicyCasExhausted)
}

pub async fn reconcile_policy(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    shared_client: &kube::Client,
) -> Result<(), KbsPolicyError> {
    let Some(config) = config else {
        return Err(KbsPolicyError::NotConfigured);
    };

    let client = reconcile_kube_client(shared_client);
    if signed_policy_mode_active(db).await? {
        tracing::info!(
            namespace = %config.namespace,
            configmap = %config.configmap_name,
            "durable signed KBS authority supersedes legacy marker reconciliation"
        );
        return reconcile_pending_signed_policy_artifacts_with_client(db, config, None, client)
            .await;
    }
    reconcile_legacy_rego_policy_with_client(db, config, client).await
}

/// Enqueue a signed-policy generation in the caller's authority transaction.
/// Use this for a signed deployment acceptance or any other transition known
/// to operate in signed-policy mode.
pub async fn enqueue_signed_policy_reconciliation(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<i64, KbsPolicyError> {
    let generation: i64 = sqlx::query_scalar(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = desired_generation + 1,
                updated_at = clock_timestamp()
          WHERE singleton
        RETURNING desired_generation",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(generation)
}

/// Enqueue revocation only when CAP has entered signed-policy mode.  Call this
/// before deleting the final app/artifact row so the durable intent cannot be
/// mistaken for an unsigned-only installation.
pub async fn enqueue_signed_policy_revocation_if_active(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<i64>, KbsPolicyError> {
    let generation = sqlx::query_scalar(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = desired_generation + 1,
                updated_at = clock_timestamp()
          WHERE singleton
            AND (
                desired_generation > 0
                OR EXISTS (SELECT 1 FROM workload_artifacts)
            )
        RETURNING desired_generation",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(generation)
}

async fn enqueue_signed_policy_bootstrap_if_idle(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<bool, KbsPolicyError> {
    let result = sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1,
                updated_at = clock_timestamp()
          WHERE singleton
            AND desired_generation = 0",
    )
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Stray debts must not promote a legacy unsigned install into signed mode,
/// where an empty artifact set would deny every workload.
async fn clear_stray_policy_debts(db: &PgPool) -> Result<(), KbsPolicyError> {
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET selector_bumps_owed = 0,
                withdrawal_bumps_owed = 0,
                updated_at = clock_timestamp()
          WHERE singleton
            AND desired_generation = 0
            AND (selector_bumps_owed > 0 OR withdrawal_bumps_owed > 0)",
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Commit both debts only after publishing the fully filtered ConfigMap.
///
/// Publishing first leaves old reconcilers behind its generation; committing
/// first would let them publish an unfiltered body at the owed generation.
/// The content-bound annotation also rejects stale writers after this commit.
///
/// Database triggers increment each counter in its writer's transaction.
/// Comparing the entire observed triple catches either revocation arriving
/// mid-publication. On mismatch, return `None` and retry with fresh candidates
/// at the higher generation; never consume the two counters separately.
async fn consume_deferred_policy_debts(
    db: &PgPool,
    observed_desired_generation: i64,
    observed_selector_bumps_owed: i64,
    observed_withdrawal_bumps_owed: i64,
) -> Result<Option<i64>, KbsPolicyError> {
    let committed: Option<i64> = sqlx::query_scalar(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = desired_generation
                + selector_bumps_owed + withdrawal_bumps_owed,
                selector_bumps_owed = 0,
                withdrawal_bumps_owed = 0,
                updated_at = clock_timestamp()
          WHERE singleton
            AND (selector_bumps_owed > 0 OR withdrawal_bumps_owed > 0)
            AND desired_generation > 0
            AND desired_generation = $1
            AND selector_bumps_owed = $2
            AND withdrawal_bumps_owed = $3
          RETURNING desired_generation",
    )
    .bind(observed_desired_generation)
    .bind(observed_selector_bumps_owed)
    .bind(observed_withdrawal_bumps_owed)
    .fetch_optional(db)
    .await?;
    Ok(committed)
}

async fn load_signed_policy_reconciliation(
    db: &PgPool,
) -> Result<SignedPolicyReconciliationRow, KbsPolicyError> {
    Ok(sqlx::query_as(
        "SELECT desired_generation, configmap_generation, applied_generation,
                withdrawal_bumps_owed,
                selector_bumps_owed,
                applied_publication_token
           FROM kbs_signed_policy_reconciliation
          WHERE singleton",
    )
    .fetch_one(db)
    .await?)
}

async fn signed_policy_mode_active(db: &PgPool) -> Result<bool, KbsPolicyError> {
    Ok(sqlx::query_scalar(
        "SELECT desired_generation > 0
           FROM kbs_signed_policy_reconciliation
          WHERE singleton",
    )
    .fetch_one(db)
    .await?)
}

/// An expired hold never replaced the legacy workload. Keep its policy
/// until release, stop/deletion, or a newer non-held operation takes over.
/// Published signed authority must still correlate with the held app.
async fn unreleased_signed_customer_config_hold_apps(
    db: &PgPool,
) -> Result<Vec<String>, KbsPolicyError> {
    Ok(sqlx::query_scalar(
        "SELECT job.app_id::text
           FROM deployment_apply_jobs AS job
           JOIN apps AS app ON app.id = job.app_id
          WHERE job.customer_config_hold
            AND job.customer_config_released_at IS NULL
            AND job.artifact_deployment_id IS NOT NULL
            AND app.status::text IN ('creating', 'running', 'failed')
            AND (
                 job.state = 'setup_pending'
                 OR (
                     job.state = 'failed'
                     AND job.last_error_code = 'customer_config_hold_expired'
                     AND NOT EXISTS (
                         SELECT 1
                           FROM deployment_apply_jobs AS newer
                          WHERE newer.app_id = job.app_id
                            AND newer.generation > job.generation
                            AND NOT (
                                newer.customer_config_hold
                                AND newer.customer_config_released_at IS NULL
                            )
                     )
                 )
            )",
    )
    .fetch_all(db)
    .await?)
}

/// App owners of every signed authority in a published policy body, in both
/// supported shapes: a schema-versioned artifact set and a single signed
/// artifact. A non-signed body (legacy Rego) contributes no owners.
fn published_authority_owners(policy: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(policy) else {
        return Vec::new();
    };
    let owner = |artifact: &serde_json::Value| -> Option<String> {
        artifact
            .get("metadata")?
            .get("app_id")?
            .as_str()
            .map(str::to_owned)
    };
    if let Some(artifacts) = value.get("artifacts").and_then(serde_json::Value::as_array) {
        return artifacts.iter().filter_map(owner).collect();
    }
    owner(&value).into_iter().collect()
}

/// Whether the empty-candidate deferral may protect the live holds. The
/// deferral is only legitimate when the authority converging would revoke
/// belongs to a held transition's own app: the hold is what deliberately
/// left that app's workload running (its signed authority is withheld, or,
/// with nothing signed published yet, converging would flip a legacy Rego
/// install into fail-closed signed mode and revoke that workload). A
/// dropped authority owned by an app without a live signed hold must
/// converge even while an unrelated hold is pending — revocation must not
/// wait for someone else's hold to release or expire.
fn hold_deferral_correlates(revoked_owners: &[String], hold_apps: &[String]) -> bool {
    revoked_owners
        .iter()
        .all(|owner| hold_apps.iter().any(|app| app == owner))
}

/// Select policy authority from the latest operation generation, not from the
/// historical deployment that owns an artifact.  A rollback therefore makes
/// its exact source artifact required.  The active operation is authoritative
/// even while the app row still projects the preceding failed/stopped state.
/// Failed, unsigned, or deleting latest operations contribute no authorization,
/// except that a deleting app with confidential teardown still pending keeps
/// the authorization of every workload generation it may still be running
/// under — the newest completed generation (the last workload known applied;
/// supersession never rewrites completed jobs) plus any later generation that
/// reached the apply phase (apply failures are never reverted, and the delete
/// flip itself supersedes leased work) — until the teardown completes.
/// Every candidate must still be signed by a key that is a member of the
/// org's *current* keyring generation (#130): a retained historical artifact
/// whose signer was removed by keyring rotation must not keep authorizing KBS
/// policy while its immutable row survives the retention window.  Candidates
/// fail closed when the org has no keyring row at all.
/// The prior healthy workload remains required until a replacement is healthy,
/// including when replacement setup fails without stopping the running workload.
/// the last completed workload (supersession never rewrites completed jobs)
/// plus the newest later generation that published a StatefulSet, until teardown
/// completes. Setup acceptance is not publication. Apply failures are never
/// reverted, and the delete flip itself supersedes leased work; a later
/// publication supersedes older failed attempts, bounding the authority one
/// deleting app can force into the shared policy. When teardown has named the
/// owned ordinal-0 pod (`teardown_live_deployment_pins`), that pod's published
/// generation is required too, even between those two (#235). Unpublished
/// generations and publications the pod is not running stay out. The prior
/// healthy workload remains required until a replacement is healthy, including
/// when replacement setup fails without stopping the running workload.
async fn load_signed_policy_candidates(
    db: &PgPool,
    retention: i64,
) -> Result<Vec<SignedPolicyArtifactCandidate>, KbsPolicyError> {
    load_signed_policy_candidates_for(db, retention, None, false).await
}

/// Artifacts of one app's still-required workload authority (the same
/// admission rules as the published policy, no optional retention history):
/// the identities its TEE may legitimately be running under.
pub(crate) async fn load_required_app_artifacts(
    db: &PgPool,
    app_id: Uuid,
) -> Result<Vec<crate::signing_service::SignedPolicyArtifact>, KbsPolicyError> {
    Ok(
        load_signed_policy_candidates_for(db, 0, Some(app_id), false)
            .await?
            .into_iter()
            .filter(|candidate| candidate.required)
            .map(|candidate| candidate.artifact)
            .collect(),
    )
}

/// cap#474: the same required-artifact set as
/// [`load_required_app_artifacts`] with ONE clause difference — the
/// deleting app's teardown arm admits its possibly-serving generation even
/// when a signer rotation withdrew the artifact, so the decommission
/// channel can still bind the running TEE's identity and a rotated app
/// stays destroyable. Every other arm and every other consumer of the
/// selector (the published policy, unlock transitions, config tokens,
/// tenant-side verification) keeps the current rules: a withdrawn signer
/// is never re-admitted anywhere else.
pub(crate) async fn load_required_app_artifacts_for_teardown(
    db: &PgPool,
    app_id: Uuid,
) -> Result<Vec<crate::signing_service::SignedPolicyArtifact>, KbsPolicyError> {
    Ok(load_signed_policy_candidates_for(db, 0, Some(app_id), true)
        .await?
        .into_iter()
        .filter(|candidate| candidate.required)
        .map(|candidate| candidate.artifact)
        .collect())
}

async fn load_signed_policy_candidates_for(
    db: &PgPool,
    retention: i64,
    app_id: Option<Uuid>,
    teardown_admission: bool,
) -> Result<Vec<SignedPolicyArtifactCandidate>, KbsPolicyError> {
    let rows: Vec<SignedPolicyArtifactRow> = sqlx::query_as(
        r#"
        WITH ranked_job_operations AS (
            SELECT
                job.deployment_id,
                job.app_id,
                job.org_id,
                job.generation,
                job.artifact_deployment_id,
                job.artifact_descriptor_core_hash,
                job.state AS job_state,
                deployment.status::text AS deployment_status,
                app.status::text AS app_status,
                app.workload_teardown_required,
                app.workload_teardown_completed_at,
                deployment.workload_spec_published_at,
                ROW_NUMBER() OVER (
                    PARTITION BY job.app_id
                    ORDER BY job.generation DESC
                ) AS current_operation_rank
            FROM deployment_apply_jobs AS job
            JOIN deployments AS deployment
              ON deployment.id = job.deployment_id
             AND deployment.app_id = job.app_id
             AND deployment.org_id = job.org_id
            JOIN apps AS app ON app.id = job.app_id
            -- An unreleased customer-config hold has not replaced the running
            -- workload. Leaving it as the newest operation would drop that
            -- workload's signed policy, including after the hold expires failed.
            WHERE NOT (
                job.customer_config_hold
                AND job.customer_config_released_at IS NULL
            )
              AND ($2::uuid IS NULL OR job.app_id = $2)
        ),
        -- The cast is safe at two levels: org_keyrings rows are written only
        -- by the put/rotate handlers, which serialize validated JSON, and the
        -- org_keyrings_payload_wellformed CHECK constraint (migration 0061)
        -- rejects any non-JSON or non-object payload or a non-array members
        -- entry at INSERT time, so a malformed row from a backfill script or
        -- manual psql fix can never take down candidate loading for every
        -- org at once.
        current_keyring_members AS (
            -- DISTINCT over (org_id, lower(pubkey)): an owner-signed keyring
            -- may legitimately carry two members with the same public key
            -- (PR #187 review), and every join below matches artifacts by
            -- key, not by member identity -- without the dedupe each
            -- matching artifact would be emitted once per member row and
            -- inflate the policy (SignedPolicyBudgetExceeded).
            SELECT DISTINCT latest.org_id, lower(member.value->>'pubkey') AS pubkey
              FROM (
                  SELECT DISTINCT ON (org_id)
                      org_id,
                      convert_from(keyring_payload, 'UTF8')::jsonb AS keyring
                    FROM org_keyrings
                   WHERE $2::uuid IS NULL
                      OR org_id = (SELECT org_id FROM apps WHERE id = $2)
                   ORDER BY org_id, version DESC
              ) AS latest,
              jsonb_array_elements(latest.keyring->'members') AS member
            -- Mirror the verifier's deploy-authority predicate
            -- (enclava-verifier artifacts.rs: only owner/admin/deployer
            -- members may sign policy).  A member without a string role
            -- matches neither side and is excluded here, exactly as
            -- verification would reject its artifacts -- fail closed if a
            -- non-deploy role is ever added to keyring payloads.
            WHERE (member.value->>'role') IN ('owner', 'admin', 'deployer')
        ),
        eligible_current_job_operations AS (
            SELECT *
              FROM ranked_job_operations
             WHERE (
                    (
                        current_operation_rank = 1
                        AND app_status <> 'deleting'
                        AND deployment_status IN ('pending', 'applying', 'watching', 'healthy')
                        AND job_state IN ('setup_pending', 'setting_up', 'pending', 'running', 'completed')
                    )
                    OR (
                        -- Deleting with confidential teardown still pending.
                        -- Policy-governed KBS deletes stay possible until
                        -- teardown completes.
                        --
                        -- Failed generations stack. Three arms cover the
                        -- workloads that can still be serving, and bound what
                        -- one app can force into the shared policy:
                        --   * the newest completed job is the last workload
                        --     known applied (a watching generation's job
                        --     completes; supersession does not rewrite
                        --     completed jobs);
                        --   * the newest later generation with
                        --     workload_spec_published_at set has applied a
                        --     StatefulSet. That column is written only after
                        --     apply_statefulset returns. A later
                        --     setup-accepted failure — preflight, resources
                        --     before the StatefulSet, or supersession before
                        --     that write — neither replaces the spec nor
                        --     suppresses it. The probe below uses the same
                        --     column.
                        --   * the deployment named in
                        --     teardown_live_deployment_pins, when that
                        --     generation published a StatefulSet. Delete
                        --     observes the controller-owned ordinal-0 pod's
                        --     enclava.dev/deployment-id before admission and
                        --     commits that pin only after the budget check,
                        --     in the same transaction as the generation bump.
                        --     A refusal retains the stored pin.
                        --     That label is the applying operation id
                        --     (job.deployment_id), not artifact_deployment_id:
                        --     rollback keeps the source artifact and mints a
                        --     new operation id. The pin matches the operation
                        --     and admits that job's artifact (#235). A
                        --     publication the pod is not running stays out:
                        --     publication is not proof the rollout replaced
                        --     the previous pod, and admitting every
                        --     intermediate would reopen the shared-budget
                        --     exhaustion this bound closed.
                        app_status = 'deleting'
                        AND workload_teardown_required
                        AND workload_teardown_completed_at IS NULL
                        AND (
                            (
                                job_state = 'completed'
                                AND NOT EXISTS (
                                    SELECT 1
                                      FROM deployment_apply_jobs AS newer
                                     WHERE newer.app_id = ranked_job_operations.app_id
                                       AND newer.state = 'completed'
                                       AND newer.generation
                                           > ranked_job_operations.generation
                                )
                            )
                            OR (
                                ranked_job_operations.workload_spec_published_at
                                    IS NOT NULL
                                AND NOT EXISTS (
                                    SELECT 1
                                      FROM ranked_job_operations AS newer_published
                                     WHERE newer_published.app_id
                                         = ranked_job_operations.app_id
                                       AND newer_published.generation
                                           > ranked_job_operations.generation
                                       AND newer_published.workload_spec_published_at
                                           IS NOT NULL
                                )
                                AND ranked_job_operations.generation > COALESCE(
                                       (
                                           SELECT MAX(applied.generation)
                                             FROM deployment_apply_jobs AS applied
                                            WHERE applied.app_id
                                                = ranked_job_operations.app_id
                                              AND applied.state = 'completed'
                                       ),
                                       0
                                   )
                            )
                            OR (
                                ranked_job_operations.workload_spec_published_at
                                    IS NOT NULL
                                AND EXISTS (
                                    SELECT 1
                                      FROM teardown_live_deployment_pins AS pin
                                     WHERE pin.app_id
                                         = ranked_job_operations.app_id
                                       AND pin.deployment_id
                                         = ranked_job_operations.deployment_id
                                )
                            )
                        )
                    )
               )
               AND artifact_deployment_id IS NOT NULL
               AND artifact_descriptor_core_hash IS NOT NULL
               AND EXISTS (
                   SELECT 1
                     FROM workload_artifacts AS current_artifact
                    WHERE current_artifact.app_id = ranked_job_operations.app_id
                      AND current_artifact.deploy_id = artifact_deployment_id
                      AND current_artifact.descriptor_core_hash
                          = artifact_descriptor_core_hash
                      AND NOT EXISTS (
                          SELECT 1
                            FROM withdrawn_signer_artifacts AS withdrawn
                           WHERE withdrawn.descriptor_core_hash
                              = current_artifact.descriptor_core_hash
                          -- cap#474: teardown admission binds the serving
                          -- generation's identity even after a rotation
                          -- withdrew the artifact; every other consumer
                          -- keeps the published-policy rules (a withdrawn
                          -- signer is never re-admitted anywhere else).
                          AND NOT $3::bool
                      )
                )
            UNION ALL
            -- Keep the prior healthy authority required while admitting the
            -- replacement's artifact early enough for its TEE to bootstrap.
            SELECT *
              FROM ranked_job_operations AS running
             WHERE current_operation_rank > 1
               -- A failed attempt does not prove the prior TEE stopped;
               -- only confirmed takeover or explicit stop/deletion does.
               AND app_status IN ('creating', 'running', 'failed')
               AND deployment_status = 'healthy'
               AND artifact_deployment_id IS NOT NULL
               AND artifact_descriptor_core_hash IS NOT NULL
               AND EXISTS (
                   SELECT 1
                     FROM workload_artifacts AS running_artifact
                    WHERE running_artifact.app_id = running.app_id
                      AND running_artifact.deploy_id = running.artifact_deployment_id
                      AND running_artifact.descriptor_core_hash
                          = running.artifact_descriptor_core_hash
               )
               AND NOT EXISTS (
                   SELECT 1
                     FROM ranked_job_operations AS newer_running
                    WHERE newer_running.app_id = running.app_id
                      AND newer_running.current_operation_rank
                          < running.current_operation_rank
                      AND newer_running.deployment_status = 'healthy'
               )
        ),
        job_artifact_candidates AS (
            SELECT DISTINCT ON (current.app_id, artifact.descriptor_core_hash)
                current.app_id,
                historical.generation AS operation_generation,
                artifact.created_at AS artifact_created_at,
                artifact.descriptor_core_hash,
                artifact.signed_policy_artifact,
                (
                    historical.artifact_deployment_id = current.artifact_deployment_id
                    AND historical.artifact_descriptor_core_hash
                        = current.artifact_descriptor_core_hash
                ) AS required,
                (current.app_status = 'deleting') AS retention_exempt
            FROM eligible_current_job_operations AS current
            JOIN deployment_apply_jobs AS historical
              ON historical.app_id = current.app_id
             -- Held artifacts are not authority even as retained history.
             AND NOT (
                 historical.customer_config_hold
                 AND historical.customer_config_released_at IS NULL
             )
             AND (
                  -- A deleting app contributes no optional (rollback/
                  -- retention) artifacts — there is no rollback from a
                  -- delete. Restricting the historical side to the current
                  -- row's own artifact keeps its candidate set bounded to
                  -- the admitted operations instead of cross-joining every
                  -- historical artifact, and keeps `required` deterministic
                  -- per artifact (every admitted row is its own current row).
                  current.app_status <> 'deleting'
                  OR (
                      historical.artifact_deployment_id
                          = current.artifact_deployment_id
                      AND historical.artifact_descriptor_core_hash
                          = current.artifact_descriptor_core_hash
                  )
             )
            JOIN deployments AS historical_deployment
              ON historical_deployment.id = historical.deployment_id
             AND historical_deployment.app_id = historical.app_id
             AND (
                  historical_deployment.status::text
                      IN ('pending', 'applying', 'watching', 'healthy')
                  OR (
                      current.app_status = 'deleting'
                      AND current.workload_teardown_required
                      AND current.workload_teardown_completed_at IS NULL
                  )
             )
            JOIN workload_artifacts AS artifact
              ON artifact.app_id = historical.app_id
             AND artifact.deploy_id = historical.artifact_deployment_id
             AND artifact.descriptor_core_hash
                 = historical.artifact_descriptor_core_hash
             AND NOT EXISTS (
                 SELECT 1
                   FROM withdrawn_signer_artifacts AS withdrawn
                  WHERE withdrawn.descriptor_core_hash
                      = artifact.descriptor_core_hash
                  -- cap#474: the same teardown admission as the deleting
                  -- branch's own gate — scoped to the deleting app so a
                  -- running app's withdrawn artifact stays refused even in
                  -- teardown mode. The admitted row set for a deleting app
                  -- is already bounded to its own current artifact by the
                  -- join condition above.
                  AND NOT ($3::bool AND current.app_status = 'deleting')
             )
            -- Membership is compared case-insensitively on purpose: the
            -- keyring payload is stored verbatim from the request and
            -- `hex_bytes32` deserialization is case-insensitive, so an
            -- uppercase member pubkey hex survives validation and is
            -- stored as-is.  Artifact pubkeys, by contrast, are enforced
            -- lowercase at verification.  Do not "simplify" the lower()
            -- away or uppercase keyrings would silently lose authority.
            JOIN current_keyring_members AS member
              ON member.org_id = current.org_id
             AND lower(member.pubkey) = lower(
                 artifact.signed_policy_artifact
                     ->'metadata'->>'descriptor_signing_pubkey'
             )
            ORDER BY
                current.app_id,
                artifact.descriptor_core_hash,
                -- Prefer a required row when an artifact reaches this point
                -- with both required and optional bindings: DISTINCT ON must
                -- not let an optional row displace the running workload's
                -- authorization.
                required DESC,
                historical.generation DESC
        ),
        ranked_job_artifacts AS (
            SELECT
                signed_policy_artifact,
                required,
                operation_generation,
                artifact_created_at,
                descriptor_core_hash,
                CASE
                    -- Both teardown artifacts can still be serving. Retention
                    -- must not drop either; the byte budget fail-closes.
                    WHEN retention_exempt THEN 1
                    ELSE ROW_NUMBER() OVER (
                        PARTITION BY app_id
                        ORDER BY required DESC,
                                 operation_generation DESC,
                                 artifact_created_at DESC,
                                 descriptor_core_hash
                    )
                END AS app_artifact_rank
            FROM job_artifact_candidates
        ),
        ranked_legacy_operations AS (
            SELECT
                deployment.id AS deployment_id,
                deployment.app_id,
                deployment.org_id,
                deployment.status::text AS deployment_status,
                app.status::text AS app_status,
                app.workload_teardown_required,
                app.workload_teardown_completed_at,
                deployment.created_at,
                ROW_NUMBER() OVER (
                    PARTITION BY deployment.app_id
                    ORDER BY deployment.created_at DESC, deployment.id DESC
                ) AS current_operation_rank
            FROM deployments AS deployment
            JOIN apps AS app ON app.id = deployment.app_id
            -- Legacy workloads have no job rows. Retain their authority until
            -- a durable replacement becomes healthy.
            WHERE ($2::uuid IS NULL OR deployment.app_id = $2)
              AND NOT EXISTS (
                SELECT 1
                  FROM ranked_job_operations AS operation
                 WHERE operation.app_id = deployment.app_id
                   AND operation.deployment_status = 'healthy'
            )
              AND NOT EXISTS (
                  SELECT 1
                    FROM deployment_apply_jobs AS job_row
                   WHERE job_row.deployment_id = deployment.id
              )
        ),
        legacy_artifacts AS (
            SELECT
                artifact.signed_policy_artifact,
                true AS required,
                NULL::bigint AS operation_generation,
                artifact.created_at AS artifact_created_at,
                artifact.descriptor_core_hash,
                1::bigint AS app_artifact_rank
            FROM ranked_legacy_operations AS legacy
            JOIN workload_artifacts AS artifact
              ON artifact.app_id = legacy.app_id
             AND artifact.deploy_id = legacy.deployment_id
            WHERE legacy.current_operation_rank = 1
              -- App failure alone does not retire the last healthy workload.
              AND (
                  legacy.app_status IN ('creating', 'running', 'failed')
                  OR (legacy.workload_teardown_required
                      AND legacy.workload_teardown_completed_at IS NULL)
              )
              AND legacy.deployment_status = 'healthy'
              AND NOT EXISTS (
                  SELECT 1
                    FROM withdrawn_signer_artifacts AS withdrawn
                   WHERE withdrawn.descriptor_core_hash
                       = artifact.descriptor_core_hash
                  -- cap#474: the same teardown admission as the deleting
                  -- branch, scoped to the arm's own teardown-pending
                  -- keying so a non-deleting app's withdrawn legacy
                  -- artifact stays refused even in teardown mode.
                  AND NOT (
                      $3::bool
                      AND legacy.workload_teardown_required
                      AND legacy.workload_teardown_completed_at IS NULL
                  )
              )
              -- Repeated or case-equivalent member keys must not duplicate an
              -- artifact and exhaust the serialized policy budget.
              AND EXISTS (
                  SELECT 1
                    FROM current_keyring_members AS member
                   WHERE member.org_id = legacy.org_id
                     AND lower(member.pubkey) = lower(
                         artifact.signed_policy_artifact
                             ->'metadata'->>'descriptor_signing_pubkey'
                     )
              )
        ),
        selected AS (
            -- Required artifacts are immune to retention pruning: during a
            -- handoff both authorities are mandatory, and the byte budget
            -- (not retention) is the bound that fails safe when they do not
            -- fit.
            SELECT *
              FROM ranked_job_artifacts
             WHERE app_artifact_rank <= $1
                OR required
            UNION ALL
            SELECT * FROM legacy_artifacts
        )
        SELECT signed_policy_artifact, required
          FROM selected
         ORDER BY required DESC,
                  app_artifact_rank ASC,
                  operation_generation DESC NULLS LAST,
                  artifact_created_at DESC,
                  descriptor_core_hash
        "#,
    )
    .bind(retention)
    .bind(app_id)
    .bind(teardown_admission)
    .fetch_all(db)
    .await?;

    rows.into_iter()
        .map(|row| {
            serde_json::from_value(row.signed_policy_artifact)
                .map(|artifact| SignedPolicyArtifactCandidate {
                    artifact,
                    required: row.required,
                })
                .map_err(KbsPolicyError::Serialize)
        })
        .collect()
}

/// The policy authority one app pins for confidential teardown: the newest
/// completed workload, the newest later generation that published a
/// StatefulSet, and the published generation named by
/// `teardown_live_deployment_pins` when delete has observed the owned
/// ordinal-0 pod — the same arms `load_signed_policy_candidates` admits for
/// a deleting app with teardown still pending — or the newest healthy
/// deployment's artifacts for a legacy app whose authority no job-backed
/// deployment has durably replaced (a failed job-backed replacement leaves the
/// pre-job healthy workload required, mirroring the selector's legacy
/// eligibility). The delete transition marks the app deleting and sets
/// `workload_teardown_required` together, so this projection is exactly what
/// the selector admits once that transition lands.
///
/// `pending_publication` names a deployment whose `workload_spec_published_at`
/// stamp is decided but not yet committed (delete admission defers it into
/// its authority transaction so it can land with the generation bump).
/// Projection must treat it as stamped — otherwise admission would compare a
/// post-stamp projection against it and admit a pin growth that crosses
/// `signed_policy_max_bytes`.
async fn load_teardown_policy_unit(
    db: &PgPool,
    app_id: Uuid,
    pending_publication: Option<Uuid>,
) -> Result<Vec<crate::signing_service::SignedPolicyArtifact>, KbsPolicyError> {
    load_teardown_policy_unit_proposing(
        db,
        app_id,
        pending_publication,
        TeardownPinProposal::Stored,
    )
    .await
}

async fn load_teardown_policy_unit_proposing(
    db: &PgPool,
    app_id: Uuid,
    pending_publication: Option<Uuid>,
    proposed_pin: TeardownPinProposal,
) -> Result<Vec<crate::signing_service::SignedPolicyArtifact>, KbsPolicyError> {
    let replace_pin = matches!(proposed_pin, TeardownPinProposal::Replace(_));
    let replacement_pin = match proposed_pin {
        TeardownPinProposal::Replace(deployment_id) => deployment_id,
        TeardownPinProposal::Stored => None,
    };
    let rows: Vec<serde_json::Value> = sqlx::query_scalar(
        r#"
        WITH ranked_job_operations AS (
            SELECT
                job.deployment_id,
                job.generation,
                job.state AS job_state,
                job.artifact_deployment_id,
                job.artifact_descriptor_core_hash,
                deployment.status::text AS deployment_status,
                (deployment.workload_spec_published_at IS NOT NULL
                    OR deployment.id = $2) AS spec_published
            FROM deployment_apply_jobs AS job
            JOIN deployments AS deployment
              ON deployment.id = job.deployment_id
             AND deployment.app_id = job.app_id
             AND deployment.org_id = job.org_id
            WHERE job.app_id = $1
              AND NOT (
                  job.customer_config_hold
                  AND job.customer_config_released_at IS NULL
              )
        ),
        max_completed AS (
            SELECT MAX(generation) AS generation
              FROM deployment_apply_jobs
             WHERE app_id = $1 AND state = 'completed'
        ),
        picked AS (
            SELECT artifact_deployment_id, artifact_descriptor_core_hash
              FROM ranked_job_operations
             WHERE job_state = 'completed'
               AND generation = (SELECT generation FROM max_completed)
            UNION
            SELECT artifact_deployment_id, artifact_descriptor_core_hash
              FROM ranked_job_operations
             WHERE spec_published
               AND generation > COALESCE((SELECT generation FROM max_completed), 0)
               AND generation = (
                   SELECT MAX(generation)
                     FROM ranked_job_operations
                    WHERE spec_published
               )
            UNION
            SELECT artifact_deployment_id, artifact_descriptor_core_hash
              FROM ranked_job_operations
             WHERE spec_published
               AND CASE
                     -- $3 replaces the committed pin. NULL means clear: the
                     -- comparison is unknown and this arm admits nothing.
                     -- Otherwise the stored row is the pin, including when
                     -- $4 is ignored. $2 is the not-yet-committed publication
                     -- stamp, folded into spec_published above.
                     WHEN $3::bool THEN ranked_job_operations.deployment_id = $4::uuid
                     ELSE EXISTS (
                         SELECT 1
                           FROM teardown_live_deployment_pins AS pin
                          WHERE pin.app_id = $1
                            AND pin.deployment_id = ranked_job_operations.deployment_id
                     )
                   END
        ),
        job_unit AS (
            SELECT artifact.descriptor_core_hash, artifact.signed_policy_artifact
              FROM picked
              JOIN workload_artifacts AS artifact
                ON artifact.app_id = $1
               AND artifact.deploy_id = picked.artifact_deployment_id
               AND artifact.descriptor_core_hash = picked.artifact_descriptor_core_hash
             WHERE picked.artifact_deployment_id IS NOT NULL
               AND picked.artifact_descriptor_core_hash IS NOT NULL
        ),
        ranked_legacy_operations AS (
            SELECT
                deployment.id AS deployment_id,
                deployment.status::text AS deployment_status,
                ROW_NUMBER() OVER (
                    ORDER BY deployment.created_at DESC, deployment.id DESC
                ) AS current_operation_rank
            FROM deployments AS deployment
            WHERE deployment.app_id = $1
              -- Failed or held replacements do not retire legacy authority.
              AND NOT EXISTS (
                  SELECT 1
                    FROM ranked_job_operations AS operation
                   WHERE operation.deployment_status = 'healthy'
              )
              AND NOT EXISTS (
                  SELECT 1
                    FROM deployment_apply_jobs AS own_job
                   WHERE own_job.deployment_id = deployment.id
              )
        ),
        legacy_unit AS (
            SELECT artifact.descriptor_core_hash, artifact.signed_policy_artifact
              FROM ranked_legacy_operations AS legacy
              JOIN workload_artifacts AS artifact
                ON artifact.app_id = $1
               AND artifact.deploy_id = legacy.deployment_id
             WHERE legacy.current_operation_rank = 1
               AND legacy.deployment_status = 'healthy'
        ),
        teardown_unit AS (
            SELECT descriptor_core_hash, signed_policy_artifact FROM job_unit
            UNION
            SELECT descriptor_core_hash, signed_policy_artifact FROM legacy_unit
        ),
        current_keyring AS (
            SELECT keyring_payload
              FROM org_keyrings
             WHERE org_id = (SELECT org_id FROM apps WHERE id = $1)
             ORDER BY version DESC
             LIMIT 1
        )
        SELECT unit.signed_policy_artifact
          FROM teardown_unit AS unit
         WHERE NOT EXISTS (
             SELECT 1
               FROM withdrawn_signer_artifacts AS withdrawn
              WHERE withdrawn.descriptor_core_hash = unit.descriptor_core_hash
         )
           AND EXISTS (
               SELECT 1
                 FROM current_keyring,
                 jsonb_array_elements(
                     convert_from(keyring_payload, 'UTF8')::jsonb->'members'
                 ) AS member
                WHERE member.value->>'role' IN ('owner', 'admin', 'deployer')
                  AND lower(member.value->>'pubkey') = lower(
                      unit.signed_policy_artifact
                          ->'metadata'->>'descriptor_signing_pubkey'
                  )
           )
        "#,
    )
    .bind(app_id)
    .bind(pending_publication)
    .bind(replace_pin)
    .bind(replacement_pin)
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|value| serde_json::from_value(value).map_err(KbsPolicyError::Serialize))
        .collect()
}

const TEARDOWN_POD_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const TEARDOWN_DEPLOYMENT_ID_LABEL: &str = "enclava.dev/deployment-id";

/// Identity of the controller-owned ordinal-0 pod the Service can still hit.
/// CAP renders `replicas: 1`, so that pod is the only legitimate teardown target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnedPodIdentity {
    /// No owned pod is receiving traffic.
    Absent,
    /// Label `enclava.dev/deployment-id` on the owned ordinal-0 pod.
    Named(Uuid),
    /// A pod occupies the ordinal-0 name but its controller owner or deployment
    /// label cannot be proved. Teardown must not guess.
    Unnamed,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum TeardownLivePodError {
    #[error("database error")]
    Db(#[from] sqlx::Error),
    #[error("kubernetes unavailable")]
    KubernetesUnavailable {
        /// Why the kube read failed, for the refusal log only. NEVER
        /// surfaced on the wire: the 502 code and body stay byte-identical
        /// and the stop-signal code set stays closed on its consumers.
        cause: KubeProbeCause,
    },
    #[error("owned ordinal pod has no provable deployment identity")]
    Unnamed,
    #[error("named live pod is not in the teardown unit")]
    Uncovered,
    #[error("teardown unit could not be projected")]
    Projection,
}

/// Why the pod probe's kube read failed. Carried to the refusal WARN line
/// only (tom-h's D2): the incident spent half an hour misdiagnosed as a
/// network outage because a 403 collapsed into "kubernetes unavailable".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KubeProbeCause {
    /// The apiserver answered a refusal (HTTP 403).
    Forbidden,
    /// TEARDOWN_POD_PROBE_TIMEOUT elapsed before an answer.
    Timeout,
    /// Anything else: transport failure, other API error, or an apiserver
    /// answer that cannot be a point query's result.
    Other,
}

impl KubeProbeCause {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::Timeout => "timeout",
            Self::Other => "other",
        }
    }
}

impl std::fmt::Display for KubeProbeCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classify a kube error for the refusal log. Only a 403 is "forbidden";
/// the code never branches on it (fail closed stands), it only names the
/// class at the refusal.
const fn kube_probe_cause(error: &kube::Error) -> KubeProbeCause {
    match error {
        kube::Error::Api(api_error) if api_error.code == 403 => KubeProbeCause::Forbidden,
        _ => KubeProbeCause::Other,
    }
}

/// Published generation strictly between the newest completed job and the
/// newest publication. Those are the rows the two-arm bound drops (#235).
async fn app_has_intermediate_publications(db: &PgPool, app_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1
              FROM deployment_apply_jobs AS job
              JOIN deployments AS deployment
                ON deployment.id = job.deployment_id
               AND deployment.app_id = job.app_id
               AND deployment.org_id = job.org_id
             WHERE job.app_id = $1
               AND NOT (
                   job.customer_config_hold
                   AND job.customer_config_released_at IS NULL
               )
               AND deployment.workload_spec_published_at IS NOT NULL
               AND job.generation > COALESCE((
                       SELECT MAX(completed.generation)
                         FROM deployment_apply_jobs AS completed
                        WHERE completed.app_id = $1
                          AND completed.state = 'completed'
                          AND NOT (
                              completed.customer_config_hold
                              AND completed.customer_config_released_at IS NULL
                          )
                   ), 0)
               AND job.generation < (
                       SELECT MAX(newest.generation)
                         FROM deployment_apply_jobs AS newest
                         JOIN deployments AS newest_deployment
                           ON newest_deployment.id = newest.deployment_id
                          AND newest_deployment.app_id = newest.app_id
                        WHERE newest.app_id = $1
                          AND NOT (
                              newest.customer_config_hold
                              AND newest.customer_config_released_at IS NULL
                          )
                          AND newest_deployment.workload_spec_published_at IS NOT NULL
                   )
        )
        "#,
    )
    .bind(app_id)
    .fetch_one(db)
    .await
}

/// Observed pin for this delete. Not durable until admission commits it with
/// the generation bump. `Clear` is "no pin", not "leave the stored row".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TeardownPinDecision {
    Clear,
    Pin(Uuid),
}

impl TeardownPinDecision {
    pub(crate) fn deployment_id(self) -> Option<Uuid> {
        match self {
            Self::Clear => None,
            Self::Pin(id) => Some(id),
        }
    }
}

/// Which pin a teardown-unit projection should admit.
///
/// `Stored` is the committed row. `Replace` is the pin this delete will commit
/// if admission succeeds, and must be projected separately: writing it first
/// makes the deleting selector treat the replacement as already required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TeardownPinProposal {
    Stored,
    Replace(Option<Uuid>),
}

#[cfg(test)]
async fn replace_teardown_live_pin(
    db: &PgPool,
    app_id: Uuid,
    deployment_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    commit_teardown_live_pin(&mut tx, app_id, deployment_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Replace the pin inside the caller's transaction. Delete commits this with
/// the generation bump so a rejected or crashed retry cannot change the
/// deleting selector without a publication.
pub(crate) async fn commit_teardown_live_pin(
    tx: &mut Transaction<'_, Postgres>,
    app_id: Uuid,
    deployment_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM teardown_live_deployment_pins WHERE app_id = $1")
        .bind(app_id)
        .execute(&mut **tx)
        .await?;
    if let Some(deployment_id) = deployment_id {
        sqlx::query(
            "INSERT INTO teardown_live_deployment_pins (app_id, deployment_id)
             VALUES ($1, $2)",
        )
        .bind(app_id)
        .bind(deployment_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn pod_condition_ready(pod: &Pod) -> bool {
    pod.status.as_ref().is_some_and(|status| {
        status.conditions.as_ref().is_some_and(|conditions| {
            conditions
                .iter()
                .any(|condition| condition.type_ == "Ready" && condition.status == "True")
        })
    })
}

/// Name the pod teardown's Service request can hit. The label is the applying
/// operation id. `statefulset_uid` is the live StatefulSet's metadata.uid:
/// ownerReference is client-settable, so a matching controller UID is required
/// before the label is trusted. Workload pods do not mount a service-account
/// token; this still fails closed when the set is gone or the UID does not
/// match, which is the case a same-name pod can occupy while ordinal-0 is absent.
pub(crate) fn owned_ordinal_pod_deployment_id(
    pod: &Pod,
    app_name: &str,
    statefulset_uid: &str,
) -> OwnedPodIdentity {
    let expected_name = enclava_engine::manifest::volumes::provisioned_pod_name(app_name);
    if pod.metadata.name.as_deref() != Some(expected_name.as_str()) {
        return OwnedPodIdentity::Unnamed;
    }
    let owned = pod
        .metadata
        .owner_references
        .as_ref()
        .is_some_and(|owners| {
            owners.iter().any(|owner| {
                owner.controller == Some(true)
                    && owner.kind == "StatefulSet"
                    && owner.name == app_name
                    && owner.uid == statefulset_uid
            })
        });
    if !owned {
        return OwnedPodIdentity::Unnamed;
    }
    // EndpointSlice removal lags deletionTimestamp. A not-Ready terminating
    // pod can still receive the Service POST, so do not treat it as absent
    // and do not clear its pin.
    if pod.metadata.deletion_timestamp.is_some() && !pod_condition_ready(pod) {
        return OwnedPodIdentity::Unnamed;
    }
    let label = pod
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(TEARDOWN_DEPLOYMENT_ID_LABEL));
    match label.map(|value| Uuid::parse_str(value)) {
        Some(Ok(deployment_id)) => OwnedPodIdentity::Named(deployment_id),
        Some(Err(_)) | None => OwnedPodIdentity::Unnamed,
    }
}

pub(crate) async fn observe_owned_ordinal_pod(
    client: &kube::Client,
    namespace: &str,
    app_name: &str,
) -> Result<OwnedPodIdentity, TeardownLivePodError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let sets: Api<k8s_openapi::api::apps::v1::StatefulSet> =
        Api::namespaced(client.clone(), namespace);
    let pod_name = enclava_engine::manifest::volumes::provisioned_pod_name(app_name);
    // A namespaced LIST with a metadata.name field selector is a
    // server-side point query the role already authorizes with `list`. The
    // role deliberately grants no `get` on pods: in this cluster that also
    // authorizes `get pods/log` (tenant pod logs). Same observable
    // semantics as the named GET it replaces: an empty list is the 404->None
    // equivalence, and any error fails closed.
    let list_params = ListParams::default().fields(&format!("metadata.name={pod_name}"));
    let observed = tokio::time::timeout(TEARDOWN_POD_PROBE_TIMEOUT, async {
        tokio::try_join!(pods.list(&list_params), sets.get_opt(app_name))
    })
    .await;
    match observed {
        Ok(Ok((pod_list, statefulset))) => {
            let mut pods = pod_list.items.into_iter();
            match (pods.next(), pods.next(), statefulset) {
                (None, _, _) => Ok(OwnedPodIdentity::Absent),
                // A metadata.name-selected list cannot contain two items;
                // if the apiserver ever answers otherwise, never guess.
                (Some(_), Some(_), _) => Err(TeardownLivePodError::KubernetesUnavailable {
                    cause: KubeProbeCause::Other,
                }),
                (Some(_), None, None) => Ok(OwnedPodIdentity::Unnamed),
                (Some(pod), None, Some(statefulset)) => {
                    let Some(uid) = statefulset.metadata.uid.as_deref() else {
                        return Ok(OwnedPodIdentity::Unnamed);
                    };
                    Ok(owned_ordinal_pod_deployment_id(&pod, app_name, uid))
                }
            }
        }
        Ok(Err(error)) => match &error {
            // A vanished tenant namespace answers the namespaced LIST with
            // 404 ("namespaces <ns> not found") — the named GET cap#435
            // replaced mapped that 404 to None -> Absent, so a destroy
            // retry after the namespace is already gone was admitted.
            // get_opt already swallows a set-level 404 as None, and a
            // field-selected list never 404s on an existing namespace, so
            // an Api 404 reaching this arm is exactly the namespace-gone
            // case. Every other error (403 included) still fails closed.
            kube::Error::Api(api_error) if api_error.code == 404 => Ok(OwnedPodIdentity::Absent),
            _ => Err(TeardownLivePodError::KubernetesUnavailable {
                cause: kube_probe_cause(&error),
            }),
        },
        Err(_) => Err(TeardownLivePodError::KubernetesUnavailable {
            cause: KubeProbeCause::Timeout,
        }),
    }
}

/// Observe the pin delete should commit, without writing it.
///
/// No intermediates means the two-arm set already covers every pod the
/// StatefulSet can still be serving, so the decision is `Clear` and a kube
/// read is unnecessary. When intermediates exist, an unnameable pod refuses
/// the delete instead of publishing a policy that might miss the pod the
/// Service will hit. The stored pin is left untouched: a deleting retry
/// already contributes that row to the selector, and replacing it before
/// admission changes required authority with no generation bump. Callers
/// commit the decision in the same transaction as the generation bump.
pub(crate) async fn observe_teardown_live_deployment_pin(
    db: &PgPool,
    client: &kube::Client,
    app_id: Uuid,
    namespace: &str,
    app_name: &str,
) -> Result<TeardownPinDecision, TeardownLivePodError> {
    if !app_has_intermediate_publications(db, app_id).await? {
        return Ok(TeardownPinDecision::Clear);
    }
    match observe_owned_ordinal_pod(client, namespace, app_name).await? {
        OwnedPodIdentity::Named(deployment_id) => Ok(TeardownPinDecision::Pin(deployment_id)),
        OwnedPodIdentity::Absent => Ok(TeardownPinDecision::Clear),
        OwnedPodIdentity::Unnamed => Err(TeardownLivePodError::Unnamed),
    }
}

/// The pod label is the applying operation id. Resolve it through
/// `deployment_apply_jobs.deployment_id` to that job's artifact, then test the
/// artifact hash against the projected unit. Comparing the label to
/// `metadata.deploy_id` misses a rollback, whose operation id and source
/// artifact id are different on purpose.
async fn teardown_unit_covers_operation(
    db: &PgPool,
    app_id: Uuid,
    operation_id: Uuid,
) -> Result<bool, KbsPolicyError> {
    let row: Option<(Option<Uuid>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT artifact_deployment_id, artifact_descriptor_core_hash
           FROM deployment_apply_jobs
          WHERE app_id = $1
            AND deployment_id = $2",
    )
    .bind(app_id)
    .bind(operation_id)
    .fetch_optional(db)
    .await?;
    // No such operation: the label is not a job we can authorize. Fail closed.
    // Both artifact columns null is a valid unsigned apply (customer-signed
    // deploys are optional). There is no signed-policy artifact to admit, so
    // coverage does not apply — reporting Uncovered would 502 the delete
    // forever once an intermediate publication exists. A half-set row violates
    // the insert invariant (MATCH FULL) and fails closed.
    let Some((artifact_deployment_id, artifact_hash)) = row else {
        return Ok(false);
    };
    let Some(artifact_hash) = artifact_hash else {
        return Ok(artifact_deployment_id.is_none());
    };
    if artifact_deployment_id.is_none() {
        return Ok(false);
    }
    let expected = hex::encode(artifact_hash);
    let unit = load_teardown_policy_unit(db, app_id, None).await?;
    Ok(unit.iter().any(|artifact| {
        artifact
            .metadata
            .descriptor_core_hash
            .eq_ignore_ascii_case(&expected)
    }))
}

/// Re-name the pod immediately before the teardown POST. Publication proves
/// the StatefulSet write, not that the rollout has settled, so the pod can
/// change between admission and the POST. A named operation whose artifact is
/// not in the unit just published must not receive the POST; the retry records
/// the new pin before the next publication.
pub(crate) async fn named_live_pod_is_authorized(
    db: &PgPool,
    client: &kube::Client,
    app_id: Uuid,
    namespace: &str,
    app_name: &str,
) -> Result<(), TeardownLivePodError> {
    if !app_has_intermediate_publications(db, app_id).await? {
        return Ok(());
    }
    match observe_owned_ordinal_pod(client, namespace, app_name).await? {
        OwnedPodIdentity::Absent => Ok(()),
        OwnedPodIdentity::Unnamed => Err(TeardownLivePodError::Unnamed),
        OwnedPodIdentity::Named(operation_id) => {
            let covered = teardown_unit_covers_operation(db, app_id, operation_id)
                .await
                .map_err(|error| match error {
                    KbsPolicyError::Db(source) => TeardownLivePodError::Db(source),
                    other => {
                        tracing::warn!(
                            error = %other,
                            "teardown unit coverage check failed"
                        );
                        TeardownLivePodError::Projection
                    }
                })?;
            if covered {
                Ok(())
            } else {
                Err(TeardownLivePodError::Uncovered)
            }
        }
    }
}

fn dedup_signed_policy_artifacts_by_hash(
    artifacts: Vec<crate::signing_service::SignedPolicyArtifact>,
) -> Vec<crate::signing_service::SignedPolicyArtifact> {
    let mut seen = HashSet::new();
    artifacts
        .into_iter()
        .filter(|artifact| seen.insert(artifact.metadata.descriptor_core_hash.clone()))
        .collect()
}

/// Admission control for confidential teardown (Codex security finding
/// 4a27950: teardown candidates can exhaust the global KBS policy budget).
///
/// A teardown-pending workload keeps required, retention-exempt authority in
/// the shared signed policy for as long as it can still be serving (it needs
/// that authority to erase its owner seed), and a delete can turn optional
/// retention artifacts into required pins — the only required artifacts that
/// grow without a deploy replacing them. When the required set overflows
/// `signed_policy_max_bytes`, the selection fail-closes the whole
/// reconciliation, so one tenant stacking deletions can stop every app's
/// policy from converging.
///
/// `delete_app_before` calls this under the global `kbs_policy` fence before
/// the app is marked deleting, so that overflow state is unreachable: the
/// delete is admitted only when this app's teardown unit still fits the
/// shared byte budget alongside every other required artifact. The fail-closed
/// selection stays authoritative as the backstop for anything that bypasses
/// this check, and nothing is ever dropped from the policy to make a delete
/// fit.
///
/// A delete that does not grow the required set is always admitted: an
/// already-overflowed deployment must still be able to shrink its way back.
///
/// `pending_publication` is the not-yet-committed recovered stamp delete
/// admission decided on an already-deleting app (see
/// `load_teardown_policy_unit`): the projection must count it, while
/// `current` stays the committed truth, so a pin growth that crosses the
/// budget is refused before the stamp exists.
pub async fn teardown_unit_fits_signed_policy_budget(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    app_id: Uuid,
    pending_publication: Option<Uuid>,
) -> Result<bool, KbsPolicyError> {
    teardown_unit_fits_signed_policy_budget_proposing(
        db,
        config,
        app_id,
        pending_publication,
        TeardownPinProposal::Stored,
    )
    .await
}

/// Like [`teardown_unit_fits_signed_policy_budget`], projecting `proposed_pin`
/// instead of the committed row.
///
/// Delete observes the live pod before admission and must not write that pin
/// until the generation bump commits. Passing the observation here keeps the
/// committed pin in `current` (what reconciliation already requires) and the
/// observation in `projected`. Writing first folds the replacement into
/// `current`, so a larger pin looks non-growing and a 409 leaves it selected.
pub(crate) async fn teardown_unit_fits_signed_policy_budget_proposing(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    app_id: Uuid,
    pending_publication: Option<Uuid>,
    proposed_pin: TeardownPinProposal,
) -> Result<bool, KbsPolicyError> {
    let Some(config) = config else {
        return Ok(true);
    };
    // Completed teardowns contribute no policy authority: the selector's
    // deleting-app arms require `workload_teardown_completed_at IS NULL`.
    // A deletion retry after teardown succeeded but a later cleanup step
    // failed must therefore bypass admission — projecting its unit here
    // would return a phantom 409 that blocks the app's own removal.
    let teardown_completed: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT workload_teardown_completed_at FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(db)
            .await?;
    if teardown_completed.is_some() {
        return Ok(true);
    }
    let candidates = load_signed_policy_candidates(db, config.signed_policy_retention).await?;
    let mut projected = Vec::new();
    let mut current = Vec::new();
    for candidate in candidates {
        if !candidate.required {
            continue;
        }
        if candidate.artifact.metadata.app_id != app_id.to_string() {
            projected.push(candidate.artifact.clone());
        }
        current.push(candidate.artifact);
    }
    projected.extend(
        load_teardown_policy_unit_proposing(db, app_id, pending_publication, proposed_pin).await?,
    );
    let projected = dedup_signed_policy_artifacts_by_hash(projected);
    let projected_len = signed_policy_artifact_policy_body(&projected)?.len();
    if projected_len <= config.signed_policy_max_bytes {
        return Ok(true);
    }
    let current = dedup_signed_policy_artifacts_by_hash(current);
    let current_len = signed_policy_artifact_policy_body(&current)?.len();
    Ok(projected_len <= current_len)
}

/// Whether a published signed-policy body already carries every artifact of a
/// projected teardown unit. Understands both body shapes (the artifact-set
/// document and the legacy single-artifact document); a non-JSON legacy Rego
/// body covers nothing.
fn signed_policy_body_covers_artifacts(
    policy: &str,
    artifacts: &[crate::signing_service::SignedPolicyArtifact],
) -> bool {
    if artifacts.is_empty() {
        return true;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(policy) else {
        return false;
    };
    let hash = |artifact: &serde_json::Value| {
        artifact
            .get("metadata")?
            .get("descriptor_core_hash")?
            .as_str()
            .map(str::to_owned)
    };
    let published: HashSet<String> = value
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .map(|artifacts| artifacts.iter().filter_map(hash).collect())
        .unwrap_or_else(|| hash(&value).into_iter().collect());
    artifacts
        .iter()
        .all(|artifact| published.contains(&artifact.metadata.descriptor_core_hash))
}

/// Whether the live signed policy already authorizes every artifact of the
/// app's teardown unit (Codex review on 0c678f57: let non-growing deletes
/// bypass over-budget republication). Admission deliberately admits a delete
/// whose teardown unit does not grow the required set — an already-overflowed
/// deployment (e.g. after `signed_policy_max_bytes` was lowered below the
/// published required set) must be able to shrink its way back — but
/// republication of that still-over-budget unit fail-closes in
/// `select_signed_policy_artifacts_for_policy_body`. When the exact authority
/// is already live, republication is unnecessary: teardown authorization is
/// evaluated against the live policy, so the delete may proceed to teardown
/// and the required set shrinks once teardown completes.
pub async fn teardown_unit_already_published(
    db: &PgPool,
    config: &KbsPolicyConfig,
    client: kube::Client,
    app_id: Uuid,
) -> Result<bool, KbsPolicyError> {
    // Called after the delete's phase transaction committed, so the
    // recovered stamp (if any) is already visible: no pending projection.
    let unit =
        dedup_signed_policy_artifacts_by_hash(load_teardown_policy_unit(db, app_id, None).await?);
    let applied: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT applied_generation, applied_policy_sha256
           FROM kbs_signed_policy_reconciliation
          WHERE singleton AND applied_generation > 0",
    )
    .fetch_optional(db)
    .await?;
    teardown_unit_already_published_with_applied(config, client, &unit, applied).await
}

// Accept the applied snapshot explicitly so tests can check publication
// without overwriting the shared database's global reconciliation singleton.
async fn teardown_unit_already_published_with_applied(
    config: &KbsPolicyConfig,
    client: kube::Client,
    unit: &[crate::signing_service::SignedPolicyArtifact],
    applied: Option<(i64, Vec<u8>)>,
) -> Result<bool, KbsPolicyError> {
    if unit.is_empty() {
        return Ok(true);
    }
    let cm_api: Api<ConfigMap> = Api::namespaced(client.clone(), &config.namespace);
    let configmap = cm_api.get(&config.configmap_name).await?;
    let current_policy = configmap
        .data
        .as_ref()
        .and_then(|data| data.get(&config.policy_key))
        .map(String::as_str)
        .unwrap_or_default();
    if !signed_policy_body_covers_artifacts(current_policy, unit) {
        return Ok(false);
    }
    // A ConfigMap write precedes Trustee rollout. Only an applied generation
    // proves that this particular publication made it through rollout; the
    // desired ConfigMap alone can be ahead of the serving policy.
    let Some((generation, applied_hash)) = applied else {
        return Ok(false);
    };
    let hash = hex::encode(Sha256::digest(current_policy.as_bytes()));
    let annotations = configmap.metadata.annotations.as_ref();
    if applied_hash != Sha256::digest(current_policy.as_bytes()).to_vec()
        || annotated_policy_generation(annotations)? != Some((generation, hash.as_str()))
    {
        return Ok(false);
    }
    let token = annotations
        .and_then(|a| a.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
        .filter(|token| !token.is_empty());
    let Some(token) = token else {
        return Ok(false);
    };
    let deployment: Api<Deployment> = Api::namespaced(client, &config.namespace);
    let trustee = deployment.get(&config.deployment_name).await?;
    let template = trustee
        .spec
        .as_ref()
        .and_then(|spec| spec.template.metadata.as_ref())
        .and_then(|metadata| metadata.annotations.as_ref());
    // The template keeps the generation it was last rolled at: a later
    // generation with a byte-identical body advances only the ConfigMap (see
    // `template_serves_publication`), so an older template generation with
    // this exact hash and publication token is the same serving policy.
    Ok(matches!(
        annotated_policy_generation(template)?,
        Some((template_generation, template_hash))
            if template_generation <= generation && template_hash == hash
    ) && template.and_then(|a| a.get(POLICY_PUBLICATION_TOKEN_ANNOTATION)) == Some(token))
}

pub async fn reconcile_signed_policy_artifacts(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    extra_artifact: Option<&crate::signing_service::SignedPolicyArtifact>,
    shared_client: &kube::Client,
) -> Result<(), KbsPolicyError> {
    let Some(config) = config else {
        return Err(KbsPolicyError::NotConfigured);
    };

    let mut tx = db.begin().await?;
    enqueue_signed_policy_reconciliation(&mut tx).await?;
    tx.commit().await?;
    reconcile_pending_signed_policy_artifacts_inner(db, config, extra_artifact, shared_client).await
}

/// Converge every currently pending desired generation.  This is safe to call
/// periodically and after a process restart; Kubernetes resourceVersion plus
/// monotonic generation annotations fence late older writers.
pub async fn reconcile_pending_signed_policy_artifacts(
    db: &PgPool,
    config: Option<&KbsPolicyConfig>,
    shared_client: &kube::Client,
) -> Result<(), KbsPolicyError> {
    let Some(config) = config else {
        return Err(KbsPolicyError::NotConfigured);
    };
    reconcile_pending_signed_policy_artifacts_inner(db, config, None, shared_client).await
}

pub async fn reconcile_signed_policy_once(
    state: &crate::state::AppState,
) -> Result<(), KbsPolicyReconciliationError> {
    if state.kbs_policy.is_none() {
        return Ok(());
    }
    let lease = crate::mutation_leases::claim_resources(
        state,
        "kbs_policy_reconcile",
        Uuid::new_v4(),
        vec![crate::mutation_leases::ResourceFence::kbs_policy()],
    )
    .await?;
    reconcile_pending_under_resource_lease(state, lease).await
}

/// Converge the pending signed policy under an already claimed global
/// `kbs_policy` lease and release the lease on every outcome that provably
/// leaves no Kubernetes write of this holder in flight.
///
/// The lease+quarantine horizon (540 s) exists for a holder that can no
/// longer vouch for its own writes: a crashed process, a lost heartbeat
/// (`guard_provider` cancels the future mid-request), or a mutating request
/// whose outcome is unknown (`provider_write_may_be_in_flight`). Those keep
/// the row owned by dropping the lease untouched. Every other failure — a
/// Trustee rollout that did not become Ready in time, a read error, a
/// deferred publication — returned only after each write was awaited to a
/// known outcome, and the next holder re-converges from the ConfigMap
/// annotations under resourceVersion CAS. Holding the fence there protects
/// nothing and blocks every deployment on the platform for the quarantine.
pub(crate) async fn reconcile_pending_under_resource_lease(
    state: &crate::state::AppState,
    lease: crate::mutation_leases::ResourceMutationLease,
) -> Result<(), KbsPolicyReconciliationError> {
    let outcome = lease
        .guard_provider(reconcile_pending_signed_policy_artifacts(
            &state.db,
            state.kbs_policy.as_ref(),
            &state.kube_client,
        ))
        .await?;
    match outcome {
        Ok(()) => {
            lease.finish().await?;
            Ok(())
        }
        Err(error) if error.provider_write_may_be_in_flight() => Err(error.into()),
        Err(error) => {
            if let Err(release_error) = lease.finish().await {
                tracing::warn!(
                    error = %release_error,
                    error_code = "kbs_policy_lease_finish_failed",
                    "failed to release the KBS policy fence after a failed reconciliation; \
                     it stays owned through the reclaim quarantine"
                );
            }
            Err(error.into())
        }
    }
}

/// Call after releasing the org transaction: publication claims the global KBS
/// fence, and missing provider configuration must not hide an active revocation.
pub async fn confirm_keyring_kbs_publication(
    state: &crate::state::AppState,
) -> Result<(), KbsPolicyReconciliationError> {
    if !signed_policy_mode_active(&state.db).await? {
        return Ok(());
    }
    if state.kbs_policy.is_none() {
        return Err(KbsPolicyError::NotConfigured.into());
    }
    reconcile_signed_policy_once(state).await
}

/// Converge KBS authority before readiness or deployment dispatch.
///
/// Another starting replica may briefly own the global fence, so startup
/// waits for that replica instead of crash-looping.
pub async fn reconcile_signed_policy_at_startup(
    state: &crate::state::AppState,
) -> Result<(), KbsPolicyReconciliationError> {
    let mut fence_busy_logged = false;
    let mut busy_wait_started: Option<std::time::Instant> = None;
    loop {
        match reconcile_signed_policy_once(state).await {
            Err(KbsPolicyReconciliationError::Mutation(
                err @ crate::mutation_leases::MutationLeaseError::Busy,
            )) => {
                if fence_busy_logged {
                    tracing::debug!(
                        %err,
                        "startup KBS policy reconciliation still waiting on the kbs_policy fence"
                    );
                } else {
                    // Log the Busy arm at least once: while this spins, readiness
                    // answers 503 and an operator cannot tell a recovering lease
                    // from a hung reconcile without a disambiguating line.
                    tracing::warn!(
                        %err,
                        error_code = "kbs_policy_fence_busy",
                        "startup KBS policy reconciliation is waiting on the kbs_policy fence \
                         (another replica holds it or a dead lease is awaiting its finite \
                         reclaim); readiness stays pending until it clears"
                    );
                    fence_busy_logged = true;
                    busy_wait_started = Some(std::time::Instant::now());
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            result => {
                if fence_busy_logged && result.is_ok() {
                    // Close the window the WARN opened so an operator can
                    // correlate the 503 span end-to-end without inferring its
                    // end from the generic readiness line.
                    tracing::info!(
                        error_code = "kbs_policy_fence_busy",
                        elapsed_secs = busy_wait_started
                            .map(|started| started.elapsed().as_secs())
                            .unwrap_or_default(),
                        "startup KBS policy reconciliation cleared the kbs_policy fence"
                    );
                }
                return result;
            }
        }
    }
}

/// Recover a committed desired generation after process or provider failure.
/// The resource-only lease is shared with app apply/delete paths, so this loop
/// also works after the final app row and its artifacts have cascaded away.
pub fn spawn_signed_policy_reconciler(
    state: crate::state::AppState,
    shutdown: tokio_util::sync::CancellationToken,
) {
    if state.kbs_policy.is_none() {
        return;
    }
    crate::reconciler::spawn_reconciler("signed-policy-reconciler", shutdown, async move {
        loop {
            match reconcile_signed_policy_once(&state).await {
                Ok(()) => {}
                Err(KbsPolicyReconciliationError::Mutation(
                    crate::mutation_leases::MutationLeaseError::Busy,
                )) => {}
                Err(error @ KbsPolicyReconciliationError::Mutation(_)) => tracing::warn!(
                    %error,
                    error_code = "kbs_policy_fence_unavailable",
                    "could not claim durable global KBS reconciliation"
                ),
                Err(error @ KbsPolicyReconciliationError::Policy(_)) => tracing::warn!(
                    %error,
                    error_code = "kbs_policy_reconciliation_failed",
                    "durable global KBS policy reconciliation remains pending"
                ),
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

async fn reconcile_pending_signed_policy_artifacts_inner(
    db: &PgPool,
    config: &KbsPolicyConfig,
    expected_artifact: Option<&crate::signing_service::SignedPolicyArtifact>,
    shared_client: &kube::Client,
) -> Result<(), KbsPolicyError> {
    let client = reconcile_kube_client(shared_client);
    reconcile_pending_signed_policy_artifacts_with_client(db, config, expected_artifact, client)
        .await
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_KUBE_CLIENT: kube::Client;
}
/// Capture the baseline the live-reload fence compares against, at the top
/// of a CAS iteration (before any ConfigMap write of this iteration).
async fn capture_policy_reload_baseline(config: &KbsPolicyConfig) -> PolicyReloadBaseline {
    match config.policy_probe.as_ref() {
        None => PolicyReloadBaseline::NotProbing,
        Some(probe) => match probe_policy_reload_count(probe).await {
            PolicyReloadProbeRead::Count(count) => PolicyReloadBaseline::Counts(count),
            PolicyReloadProbeRead::EndpointUnreachable => {
                PolicyReloadBaseline::Unreadable("reload probe endpoint unreachable")
            }
            PolicyReloadProbeRead::CounterAbsent => PolicyReloadBaseline::Unreadable(
                "reload counter absent from Trustee metrics (Trustee image lacks the \
                 reload instrumentation; upgrade the Trustee image for in-place reloads)",
            ),
        },
    }
}

/// True when the live ConfigMap policy body differs from the body this
/// iteration is about to publish, i.e. the convergence is about to write
/// (and possibly roll). A missing ConfigMap counts as pending — it will be
/// created by the write.
async fn publication_body_pending(
    cm_api: &Api<ConfigMap>,
    config: &KbsPolicyConfig,
    desired_policy: &str,
) -> Result<bool, KbsPolicyError> {
    let configmap = match cm_api.get(&config.configmap_name).await {
        Ok(configmap) => configmap,
        Err(error) if is_kubernetes_not_found(&error) => return Ok(true),
        Err(error) => return Err(KbsPolicyError::Kube(error)),
    };
    let current = configmap
        .data
        .as_ref()
        .and_then(|data| data.get(&config.policy_key))
        .map(String::as_str)
        .unwrap_or_default();
    Ok(current != desired_policy)
}

/// Burst coalescing stability window: recompute the desired policy body
/// from fresh candidates every poll until it has stayed byte-identical to
/// the body this iteration is about to publish for the whole window.
/// Returns `true` when the body changed mid-window — the caller must
/// re-converge from fresh state (the newest body supersedes the one held).
/// A zero window returns immediately without a DB read.
async fn wait_for_policy_body_quiescence(
    db: &PgPool,
    config: &KbsPolicyConfig,
    pending_policy_sha256_hex: &str,
) -> Result<bool, KbsPolicyError> {
    if config.publish_quiescence.is_zero() {
        return Ok(false);
    }
    let poll = (config.publish_quiescence / 4).max(Duration::from_millis(50));
    let deadline = Instant::now() + config.publish_quiescence;
    loop {
        tokio::time::sleep(poll).await;
        let candidates = quarantine_unpublishable_candidates(
            db,
            load_signed_policy_candidates(db, config.signed_policy_retention).await?,
        )
        .await?;
        let artifacts = select_signed_policy_artifacts_for_policy_body(
            candidates,
            config.signed_policy_max_bytes,
        )?;
        let body = signed_policy_artifact_policy_body(&artifacts)?;
        let sha = hex::encode(Sha256::digest(body.as_bytes()));
        if sha != pending_policy_sha256_hex {
            tracing::info!(
                "signed KBS policy body changed inside the publication stability window; \
                 re-converging on the newest body"
            );
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
    }
}

fn is_kubernetes_not_found(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(status) if status.code == 404)
}

fn reconcile_kube_client(shared_client: &kube::Client) -> kube::Client {
    #[cfg(test)]
    if let Ok(client) = TEST_KUBE_CLIENT.try_with(Clone::clone) {
        return client;
    }
    shared_client.clone()
}

async fn reconcile_pending_signed_policy_artifacts_with_client(
    db: &PgPool,
    config: &KbsPolicyConfig,
    expected_artifact: Option<&crate::signing_service::SignedPolicyArtifact>,
    client: kube::Client,
) -> Result<(), KbsPolicyError> {
    // Do not let stray debt opt an unsigned installation into signed mode.
    clear_stray_policy_debts(db).await?;
    let cm_api: Api<ConfigMap> = Api::namespaced(client.clone(), &config.namespace);
    let mut publication_recovered = false;
    // The burst-coalescing window budget sits above the CAS loop: sustained
    // churn — a body that changes inside every window — restarts CAS
    // iterations but cannot reopen the window per iteration, so the
    // `kbs_policy` lease hold stays bounded by
    // POLICY_PUBLISH_QUIESCENCE_MAX_WINDOWS windows in total.
    let mut windows_opened = 0usize;
    'publication_cas: for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        let state = load_signed_policy_reconciliation(db).await?;
        if state.desired_generation == 0 {
            // A pre-0041 installation may have deleted every artifact while a
            // stale signed policy remained live in Trustee. Do not convert a
            // genuine legacy Rego install, but durably enter signed mode when
            // the current body itself proves that signed authority existed.
            let configmap = cm_api.get(&config.configmap_name).await?;
            let current_policy = configmap
                .data
                .as_ref()
                .and_then(|data| data.get(&config.policy_key))
                .ok_or_else(|| KbsPolicyError::MissingPolicyKey(config.policy_key.clone()))?;
            if is_signed_policy_artifact_body(current_policy) {
                let mut tx = db.begin().await?;
                let bootstrapped = enqueue_signed_policy_bootstrap_if_idle(&mut tx).await?;
                tx.commit().await?;
                if bootstrapped {
                    tracing::warn!(
                        namespace = %config.namespace,
                        configmap = %config.configmap_name,
                        "recovering stale signed KBS authority into durable reconciliation"
                    );
                }
                continue;
            }
            // An acceptance may have committed while Kubernetes was read.
            // Recheck before deciding this is a genuine unsigned-only install.
            if signed_policy_mode_active(db).await? {
                continue;
            }
            // Old binaries update bindings without publishing Rego. Converge
            // them on startup and periodic passes too. Box breaks the recursive
            // future type when a concurrent acceptance switches to signed mode.
            return Box::pin(reconcile_legacy_rego_policy_with_client(db, config, client)).await;
        }
        // Keep the owed generation private until the filtered body is published.
        let generation =
            state.desired_generation + state.selector_bumps_owed + state.withdrawal_bumps_owed;
        let reset_bootstrap = state.configmap_generation == 0 && state.applied_generation == 0;
        let previously_applied = state.applied_generation >= generation;
        // cap#439 route O2: arm the live-reload fence only for steady-state
        // additive publications, and capture its baseline (via one read-only
        // metrics GET) only when it is armed. A bootstrap reset must take the
        // classic pod-template roll: it is the one path that stamps the
        // template's generation lineage, and a later publication must never
        // read a template stamped above the durable line. An
        // authority-reducing generation (a withdrawal or selector bump —
        // notably signer rotation) must not accept a delayed reload of the
        // previous body as its proof of effect: it rolls, deterministically,
        // exactly as before this change.
        let fence_eligible =
            !reset_bootstrap && state.selector_bumps_owed == 0 && state.withdrawal_bumps_owed == 0;
        // The baseline must predate this publication's ConfigMap write: the
        // reload task can observe the new body as soon as the kubelet syncs
        // the volume.
        let policy_reload_baseline = if fence_eligible {
            Box::pin(capture_policy_reload_baseline(config)).await
        } else {
            PolicyReloadBaseline::NotProbing
        };
        // A crash between StatefulSet apply and the publication stamp leaves
        // a deleting app's serving generation unpublished. Recover it from
        // the live object before the selector reads the column. Once per
        // pass: one unread namespace must not fail every app's reconciliation.
        if !publication_recovered {
            publication_recovered = true;
            match crate::deploy::recover_deleting_workload_publications(db, &client).await {
                Ok(true) => {
                    // The stamp changed the deleting selector. Do not publish
                    // that body at the generation loaded above — it may
                    // already be applied, and a same-generation body change
                    // is rejected. The bump committed with the stamp; reload
                    // it.
                    tracing::info!(
                        "recovered workload publication advanced the signed policy generation"
                    );
                    continue;
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "workload publication recovery failed before signed policy selection"
                    );
                }
            }
        }
        let candidates = quarantine_unpublishable_candidates(
            db,
            load_signed_policy_candidates(db, config.signed_policy_retention).await?,
        )
        .await?;
        // Every signed authority is withheld behind an unreleased
        // customer-config hold: publishing the empty body would flip a
        // legacy Rego install into fail-closed signed mode and revoke the
        // workload the hold deliberately left running. Defer this
        // generation until the held transition's lifecycle actually
        // advances — release, replacement, stop, or delete; expiry alone
        // leaves the workload running — but only when the revocation
        // converging would perform correlates with the held transition's
        // own app: an unrelated hold must not retain another app's
        // obsolete authority (see `hold_deferral_correlates`).
        if candidates.is_empty() {
            let hold_apps = unreleased_signed_customer_config_hold_apps(db).await?;
            if !hold_apps.is_empty() {
                let configmap = cm_api.get(&config.configmap_name).await?;
                let current_policy = configmap
                    .data
                    .as_ref()
                    .and_then(|data| data.get(&config.policy_key))
                    .map(String::as_str)
                    .unwrap_or_default();
                let revoked_owners = published_authority_owners(current_policy);
                if hold_deferral_correlates(&revoked_owners, &hold_apps) {
                    tracing::info!(
                        policy_generation = generation,
                        "deferring signed KBS policy convergence until held deployments release"
                    );
                    // The hold protects the running workload, but it does not
                    // mean this generation reached Trustee. Callers that
                    // require published withdrawal (notably signer rotation)
                    // must retain their retry checkpoint instead of returning
                    // success while the old authority remains live.
                    return Err(KbsPolicyError::PublicationDeferredByHold);
                }
            }
        }
        if let Some(expected) = expected_artifact
            && !candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == expected.metadata.descriptor_core_hash
            })
        {
            return Err(KbsPolicyError::ArtifactNotCurrent);
        }
        let candidate_count = candidates.len();
        let artifacts = select_signed_policy_artifacts_for_policy_body(
            candidates,
            config.signed_policy_max_bytes,
        )?;
        let next_policy = signed_policy_artifact_policy_body(&artifacts)?;
        let policy_sha256 = Sha256::digest(next_policy.as_bytes()).to_vec();
        let policy_sha256_hex = hex::encode(&policy_sha256);

        tracing::info!(
            policy_generation = generation,
            candidate_artifacts = candidate_count,
            selected_artifacts = artifacts.len(),
            policy_bytes = next_policy.len(),
            max_policy_bytes = config.signed_policy_max_bytes,
            "converging bounded signed KBS policy artifacts"
        );

        let cm_result = {
            // Burst coalescing: hold the changed body for a stability
            // window so an add-then-withdraw burst (one tenant op flips
            // its artifact in and out of the eligible set within a
            // minute) lands as ONE publication instead of two or three
            // Trustee rolls. A body that changes inside the window
            // restarts this CAS iteration on the newest candidates,
            // drawing from the shared window budget above.
            let mut changed_mid_window = false;
            while !changed_mid_window
                && !reset_bootstrap
                && !config.publish_quiescence.is_zero()
                && windows_opened < POLICY_PUBLISH_QUIESCENCE_MAX_WINDOWS
                && publication_body_pending(&cm_api, config, &next_policy).await?
            {
                windows_opened += 1;
                tracing::info!(
                    policy_generation = generation,
                    window = windows_opened,
                    "holding a changed signed KBS policy body for the publication stability window"
                );
                if wait_for_policy_body_quiescence(db, config, &policy_sha256_hex).await? {
                    // The body changed mid-window: re-converge from fresh
                    // state so the newest body supersedes the held one.
                    changed_mid_window = true;
                }
            }
            if changed_mid_window {
                continue 'publication_cas;
            }
            converge_signed_policy_configmap(
                &cm_api,
                config,
                generation,
                &next_policy,
                &policy_sha256_hex,
                reset_bootstrap,
            )
            .await?
        };
        let (
            configmap_replaced,
            resource_version,
            publication_token,
            proven_sha256,
            proven_generation,
            prior_proven_sha256,
        ) = match cm_result {
            ConfigMapConvergence::Current {
                resource_version,
                publication_token,
                proven_sha256,
                proven_generation,
                prior_proven_sha256,
            } => (
                false,
                resource_version,
                publication_token,
                proven_sha256,
                proven_generation,
                prior_proven_sha256,
            ),
            ConfigMapConvergence::Replaced {
                resource_version,
                publication_token,
                proven_sha256,
                proven_generation,
                prior_proven_sha256,
            } => (
                true,
                resource_version,
                publication_token,
                proven_sha256,
                proven_generation,
                prior_proven_sha256,
            ),
            ConfigMapConvergence::Superseded => continue,
        };
        // The remembered proof vouches for THIS publication only when the
        // body it proved is byte-identical to the one being published.
        let served_body_proof = proven_sha256.as_deref() == Some(policy_sha256_hex.as_str());
        // cap#561 follow-up 1: the pre-write record named ANOTHER body, so an
        // in-place reload happened since the pod template's roll and the
        // template's body hash may be stale; the template-hash arm then
        // confirms with the served-policy-hash gauge before it answers.
        let template_may_be_stale = prior_proven_sha256
            .as_deref()
            .is_some_and(|sha256| sha256 != policy_sha256_hex.as_str());
        // Commit both debts after publication. A concurrent revocation changes
        // the observed triple, so retry with fresh candidates instead of sealing
        // a stale policy generation.
        if (state.selector_bumps_owed > 0 || state.withdrawal_bumps_owed > 0)
            && consume_deferred_policy_debts(
                db,
                state.desired_generation,
                state.selector_bumps_owed,
                state.withdrawal_bumps_owed,
            )
            .await?
            .is_none()
        {
            continue;
        }
        if !reset_bootstrap
            && !record_configmap_generation(db, generation, &policy_sha256, &resource_version)
                .await?
        {
            continue;
        }

        // cap#439 route O2 (D4): a generation already recorded as applied
        // was proven on the live body (fence) or rolled — and the ConfigMap
        // re-convergence above just confirmed it still carries the same
        // body AND the same publication token as when the proof was
        // recorded (migration 0095). The template annotations are not the
        // source of truth for what the running Trustee serves, so an idle
        // pass needs no further convergence: skipping the call avoids
        // re-arming the reload fence for a body whose reload counter will
        // not advance again (a fence left to time out here would hold the
        // publication lease for the fence period on every idle pass, then
        // roll for nothing). A same-generation repair mints a fresh token,
        // so an interrupted repair never takes this shortcut: the pass
        // below converges Trustee, exactly as it did before this change.
        if previously_applied
            && !reset_bootstrap
            && !configmap_replaced
            && state.applied_publication_token.as_deref() == Some(publication_token.as_str())
        {
            return Ok(());
        }

        match Box::pin(converge_trustee_policy_generation(
            client.clone(),
            config,
            generation,
            &policy_sha256_hex,
            &publication_token,
            reset_bootstrap,
            policy_reload_baseline,
            served_body_proof,
            template_may_be_stale,
            if served_body_proof {
                proven_generation
            } else {
                None
            },
        ))
        .await?
        {
            GenerationDecision::Superseded => continue,
            GenerationDecision::Replace | GenerationDecision::Current => {}
        }

        // Re-read after rollout. If an external or newer CAP writer replaced
        // the ConfigMap while Trustee was restarting, do not mark this
        // generation applied. A same-generation replacement requires another
        // deterministic Trustee rollout; a newer generation supersedes us.
        match converge_signed_policy_configmap(
            &cm_api,
            config,
            generation,
            &next_policy,
            &policy_sha256_hex,
            reset_bootstrap,
        )
        .await?
        {
            ConfigMapConvergence::Superseded => continue,
            ConfigMapConvergence::Replaced { .. } => continue,
            ConfigMapConvergence::Current {
                publication_token: current_token,
                ..
            } if current_token == publication_token => {}
            ConfigMapConvergence::Current { .. } => continue,
        }

        if reset_bootstrap
            && !record_configmap_generation(db, generation, &policy_sha256, &resource_version)
                .await?
        {
            continue;
        }
        let applied =
            record_applied_generation(db, generation, &policy_sha256, &publication_token).await?;
        if applied {
            if !previously_applied {
                tracing::info!(
                    policy_generation = generation,
                    "signed KBS policy generation is durably applied"
                );
            }
            return Ok(());
        }
        if configmap_replaced {
            tracing::info!(
                policy_generation = generation,
                "signed KBS policy desired generation advanced during rollout"
            );
        }
    }
    Err(KbsPolicyError::PolicyCasExhausted)
}

#[derive(Debug)]
enum ConfigMapConvergence {
    Current {
        resource_version: String,
        publication_token: String,
        proven_sha256: Option<String>,
        proven_generation: Option<i64>,
        /// The record the ConfigMap carried BEFORE this call (cap#561
        /// follow-up 1): a body other than the one being published means an
        /// in-place reload happened since the pod template's roll.
        prior_proven_sha256: Option<String>,
    },
    Replaced {
        resource_version: String,
        publication_token: String,
        proven_sha256: Option<String>,
        proven_generation: Option<i64>,
        /// As `Current`: the record before the write replaced the body.
        prior_proven_sha256: Option<String>,
    },
    Superseded,
}

fn annotated_policy_generation(
    annotations: Option<&BTreeMap<String, String>>,
) -> Result<Option<(i64, &str)>, KbsPolicyError> {
    let generation = annotations.and_then(|values| values.get(POLICY_GENERATION_ANNOTATION));
    let policy_hash = annotations.and_then(|values| values.get(POLICY_SHA256_ANNOTATION));
    match (generation, policy_hash) {
        (None, None) => Ok(None),
        (Some(generation), Some(policy_hash)) => {
            let generation = generation
                .parse::<i64>()
                .ok()
                .filter(|generation| *generation >= 0)
                .ok_or(KbsPolicyError::InvalidPolicyGeneration)?;
            if policy_hash.len() != 64 || hex::decode(policy_hash).is_err() {
                return Err(KbsPolicyError::InvalidPolicyGeneration);
            }
            Ok(Some((generation, policy_hash.as_str())))
        }
        _ => Err(KbsPolicyError::InvalidPolicyGeneration),
    }
}

/// The reload-fence proof a policy ConfigMap remembers (D1, D2): the sha256
/// of the body whose live reload the fence proved, and the generation that
/// proved it. Only a well-formed pair is a proof; anything else reads as
/// none, which is today's behaviour for the next same-body generation.
fn annotated_proven_policy_reload(
    annotations: Option<&BTreeMap<String, String>>,
) -> Option<(String, i64)> {
    let annotations = annotations?;
    let sha256 = annotations.get(POLICY_PROVEN_SHA256_ANNOTATION)?;
    if sha256.len() != 64 || hex::decode(sha256).is_err() {
        return None;
    }
    let generation = annotations
        .get(POLICY_PROVEN_GENERATION_ANNOTATION)?
        .parse::<i64>()
        .ok()
        .filter(|generation| *generation >= 0)?;
    Some((sha256.clone(), generation))
}

fn generation_decision(
    existing: Option<(i64, &str)>,
    existing_content_hash: Option<&str>,
    desired_generation: i64,
    desired_hash: &str,
    allow_generation_reset: bool,
) -> Result<GenerationDecision, KbsPolicyError> {
    let Some((existing_generation, annotated_hash)) = existing else {
        return Ok(GenerationDecision::Replace);
    };
    // A new database has no durable ConfigMap or applied history. During that
    // one bootstrap, Kubernetes annotations from the retired database are not
    // authority; every later generation remains strictly monotonic.
    if existing_generation > desired_generation && !allow_generation_reset {
        return Ok(GenerationDecision::Superseded);
    }
    if existing_generation != desired_generation {
        return Ok(GenerationDecision::Replace);
    }
    if annotated_hash != desired_hash {
        return if allow_generation_reset {
            Ok(GenerationDecision::Replace)
        } else {
            Err(KbsPolicyError::PolicyGenerationConflict {
                existing_generation: Some(existing_generation),
                existing_hash: Some(annotated_hash.to_string()),
                desired_generation,
                desired_hash: desired_hash.to_string(),
            })
        };
    }
    // The generation annotation is content-bound. If a stale legacy writer
    // changed only data while preserving that annotation, the durable desired
    // hash authorizes an exact CAS repair at the same generation.
    if existing_content_hash != Some(desired_hash) {
        return Ok(GenerationDecision::Replace);
    }
    Ok(GenerationDecision::Current)
}

/// True for the one decision the remembered proof short-circuits (D4): the
/// ConfigMap remembers a fence-proved body equal to the one being published,
/// and this publication is exactly the kind that would arm the fence — a
/// steady-state generation whose reload baseline was readable. Where the
/// fence is not armed today (a bootstrap reset, a selector or withdrawal
/// bump, a probe that could not be read) the deterministic roll stays, as
/// does the second CAS iteration after the fence (#536's `continue`).
fn served_body_short_circuit_applies(
    decision: GenerationDecision,
    served_body_proof: bool,
    allow_generation_reset: bool,
    policy_reload_baseline: PolicyReloadBaseline,
) -> bool {
    decision == GenerationDecision::Replace
        && served_body_proof
        && !allow_generation_reset
        && matches!(policy_reload_baseline, PolicyReloadBaseline::Counts(_))
}

/// The two skips the served-policy-hash read confirms (cap#561 follow-up
/// 1): the remembered fence proof, and the pod template's body hash.
const REMEMBERED_PROOF_ARM: &str = "remembered proof";
const TEMPLATE_BODY_HASH_ARM: &str = "pod template body hash";

/// Consecutive served-policy-hash reads that found `/metrics` unreadable
/// after which the short-circuit is vetoed without a readable gauge (cap#561
/// follow-up 2). Why 3: one unreadable read is no evidence of anything (a
/// scrape can land in a reload window), and the short-circuit rests on a
/// record plus ONE confirming read; a Trustee whose gauge stays unreadable
/// across three same-body publications in a row is confirming nothing, so
/// the streak itself vetoes the next short-circuit and the fence (and, if
/// need be, its roll) runs as for an unproven body. Any readable read —
/// equal, absent or not equal — resets the streak.
const MAX_CONSECUTIVE_UNREADABLE_SERVED_HASH_READS: u32 = 3;

fn served_hash_read_streak() -> &'static std::sync::atomic::AtomicU32 {
    static STREAK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    &STREAK
}

/// Record one read of the served-policy-hash gauge and return the streak of
/// unreadable reads it leaves: a readable read resets it to 0, an unreadable
/// one extends it.
fn note_served_hash_read(readable: bool) -> u32 {
    let streak = served_hash_read_streak();
    if readable {
        streak.store(0, std::sync::atomic::Ordering::SeqCst);
        0
    } else {
        streak.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
    }
}

fn unreadable_streak_vetoes(streak: u32) -> bool {
    streak >= MAX_CONSECUTIVE_UNREADABLE_SERVED_HASH_READS
}

/// The pod template's body-hash arm answers only for a `Replace` on a body
/// the template names, and never twice in one converge call: a veto stays
/// vetoed through the Deployment reread after the fence, as for the
/// remembered proof (cap#561 review).
fn template_body_arm_applies(
    decision: GenerationDecision,
    template_names_this_body: bool,
    vetoed_before: bool,
) -> bool {
    decision == GenerationDecision::Replace && template_names_this_body && !vetoed_before
}

/// The remembered proof is re-validated where it is used (cap#541
/// hardening, D1a): ONE read of the Trustee's served-policy-hash gauge
/// before the short-circuit answers. `NotEqual` — the Trustee serves
/// another body right now — vetoes the short-circuit, and the publication
/// takes the reload fence and, if need be, its fallback roll exactly as an
/// unproven body does. A gauge the image does not export (`Absent`), an
/// `Equal` one, or an endpoint that cannot be read at this moment keep the
/// remembered proof's answer: the record never was a fail-closed gate, and
/// an unreadable Trustee is no evidence of anything — until it has been
/// unreadable for `MAX_CONSECUTIVE_UNREADABLE_SERVED_HASH_READS` reads in a
/// row (cap#561 follow-up 2). What the read catches is a pair that went
/// stale behind the record — a pre-#541 binary carries the two proven keys
/// across its own body changes, since it does not know them — which
/// otherwise short-circuits a same-body publication without fence and
/// without roll while the Trustee keeps serving the other body. The same
/// read confirms the pod template's body-hash arm (`arm` names which).
async fn served_hash_vetoes_the_short_circuit(
    config: &KbsPolicyConfig,
    generation: i64,
    policy_sha256_hex: &str,
    proven_generation: Option<i64>,
    arm: &'static str,
) -> bool {
    let Some(probe) = config.policy_probe.as_deref() else {
        return false;
    };
    let Some(metrics_text) = fetch_policy_metrics_text(probe).await else {
        let streak = note_served_hash_read(false);
        if unreadable_streak_vetoes(streak) {
            tracing::info!(
                policy_generation = generation,
                proven_generation,
                streak,
                arm,
                "served-policy-hash gauge unreadable {streak} reads in a row while confirming the {arm} short-circuit; it no longer answers — taking the reload fence"
            );
            return true;
        }
        tracing::info!(
            policy_generation = generation,
            proven_generation,
            arm,
            "served-policy-hash gauge unreadable while confirming the {arm} short-circuit; it rests on the record alone"
        );
        return false;
    };
    note_served_hash_read(true);
    match parse_served_policy_sha256(&metrics_text, policy_sha256_hex) {
        ServedPolicyHash::NotEqual => {
            tracing::info!(
                policy_generation = generation,
                proven_generation,
                arm,
                "{arm} short-circuit vetoed: the Trustee serves a different policy body; taking the reload fence"
            );
            true
        }
        ServedPolicyHash::Absent => {
            tracing::info!(
                policy_generation = generation,
                proven_generation,
                arm,
                "Trustee image exports no served-policy-hash gauge; the {arm} short-circuit rests on the record alone"
            );
            false
        }
        ServedPolicyHash::Equal => false,
    }
}

fn is_kubernetes_conflict(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(status) if status.code == 409)
}

async fn converge_signed_policy_configmap(
    cm_api: &Api<ConfigMap>,
    config: &KbsPolicyConfig,
    generation: i64,
    policy: &str,
    policy_sha256_hex: &str,
    allow_generation_reset: bool,
) -> Result<ConfigMapConvergence, KbsPolicyError> {
    for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        let mut configmap = cm_api.get(&config.configmap_name).await?;
        // Read the remembered proof off the object as fetched, before this
        // iteration mutates anything (D4): a same-body newer generation is a
        // Replace, so the proof must travel on that variant too.
        let proven_reload = annotated_proven_policy_reload(configmap.metadata.annotations.as_ref());
        let prior_resource_version = configmap
            .metadata
            .resource_version
            .clone()
            .ok_or(KbsPolicyError::InvalidPolicyGeneration)?;
        let current_policy = configmap
            .data
            .as_ref()
            .and_then(|data| data.get(&config.policy_key))
            .ok_or_else(|| KbsPolicyError::MissingPolicyKey(config.policy_key.clone()))?;
        let current_content_hash = hex::encode(Sha256::digest(current_policy.as_bytes()));
        let existing = annotated_policy_generation(configmap.metadata.annotations.as_ref())?;
        let existing_publication_token = configmap
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
            .filter(|token| !token.is_empty())
            .cloned();
        // A newer generation whose body is byte-identical to the published
        // one advances only the fence: the generation annotation still moves
        // forward under the same resourceVersion CAS (so older writers stay
        // superseded), but the publication token is kept. The token names
        // the ConfigMap write that last changed what Trustee must serve; a
        // pod template carrying it already runs this exact body, so
        // re-minting it would only restart Trustee for nothing.
        let retained_publication_token = match (existing, existing_publication_token.as_ref()) {
            (Some((existing_generation, annotated_hash)), Some(token))
                if !allow_generation_reset
                    && existing_generation < generation
                    && annotated_hash == policy_sha256_hex
                    && current_content_hash == policy_sha256_hex =>
            {
                Some(token.clone())
            }
            _ => None,
        };
        match generation_decision(
            existing,
            Some(&current_content_hash),
            generation,
            policy_sha256_hex,
            allow_generation_reset,
        )? {
            GenerationDecision::Current => {
                if let Some(publication_token) = existing_publication_token {
                    let proven_sha256 = proven_reload.as_ref().map(|(sha256, _)| sha256.clone());
                    let proven_generation =
                        proven_reload.map(|(_, proven_generation)| proven_generation);
                    let prior_proven_sha256 = proven_sha256.clone();
                    return Ok(ConfigMapConvergence::Current {
                        resource_version: prior_resource_version,
                        publication_token,
                        proven_sha256,
                        proven_generation,
                        prior_proven_sha256,
                    });
                }
            }
            GenerationDecision::Superseded => return Ok(ConfigMapConvergence::Superseded),
            GenerationDecision::Replace => {}
        }

        configmap
            .data
            .get_or_insert_with(BTreeMap::new)
            .insert(config.policy_key.clone(), policy.to_string());
        let annotations = configmap
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new);
        // A write that mints a new publication token changed the body, rewrote
        // it at the same generation, or reset the lineage: the remembered proof
        // then describes bytes this object no longer vouches for. Remove the
        // pair explicitly — the replace below writes this fetched map back, so
        // leaving the keys out would drop nothing. A token-retained write
        // leaves the bytes identical and keeps the pair (D3b).
        let prior_proven_sha256 = proven_reload.as_ref().map(|(sha256, _)| sha256.clone());
        let proven_reload = if retained_publication_token.is_none() {
            annotations.remove(POLICY_PROVEN_SHA256_ANNOTATION);
            annotations.remove(POLICY_PROVEN_GENERATION_ANNOTATION);
            None
        } else {
            proven_reload
        };
        annotations.insert(
            POLICY_GENERATION_ANNOTATION.to_string(),
            generation.to_string(),
        );
        annotations.insert(
            POLICY_SHA256_ANNOTATION.to_string(),
            policy_sha256_hex.to_string(),
        );
        // Kubernetes assigns the next resourceVersion only after a successful
        // CAS. Binding the publication to the version it replaces yields a
        // stable token that changes on every CAP policy publication that
        // changes (or repairs) the body, including a same-generation repair
        // after a stale legacy overwrite. resourceVersions only grow, so a
        // retained token can never collide with a later minted one.
        let publication_token = retained_publication_token.unwrap_or(prior_resource_version);
        annotations.insert(
            POLICY_PUBLICATION_TOKEN_ANNOTATION.to_string(),
            publication_token.clone(),
        );
        match bounded_kube_write(cm_api.replace(
            &config.configmap_name,
            &PostParams::default(),
            &configmap,
        ))
        .await
        {
            Ok(updated) => {
                let resource_version = updated
                    .metadata
                    .resource_version
                    .ok_or(KbsPolicyError::InvalidPolicyGeneration)?;
                let proven_sha256 = proven_reload.as_ref().map(|(sha256, _)| sha256.clone());
                let proven_generation =
                    proven_reload.map(|(_, proven_generation)| proven_generation);
                return Ok(ConfigMapConvergence::Replaced {
                    resource_version,
                    publication_token,
                    proven_sha256,
                    proven_generation,
                    prior_proven_sha256,
                });
            }
            Err(KbsPolicyError::ProviderWriteFailed(error)) if is_kubernetes_conflict(&error) => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Err(KbsPolicyError::PolicyCasExhausted)
}

async fn record_configmap_generation(
    db: &PgPool,
    generation: i64,
    policy_sha256: &[u8],
    resource_version: &str,
) -> Result<bool, KbsPolicyError> {
    let result = sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET configmap_generation = $1,
                configmap_policy_sha256 = $2,
                configmap_resource_version = $3,
                updated_at = clock_timestamp()
          WHERE singleton
            AND desired_generation = $1
            AND configmap_generation <= $1",
    )
    .bind(generation)
    .bind(policy_sha256)
    .bind(resource_version)
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn record_applied_generation(
    db: &PgPool,
    generation: i64,
    policy_sha256: &[u8],
    publication_token: &str,
) -> Result<bool, KbsPolicyError> {
    let result = sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET applied_generation = $1,
                applied_policy_sha256 = $2,
                applied_publication_token = $3,
                updated_at = clock_timestamp()
          WHERE singleton
            AND desired_generation = $1
            AND configmap_generation = $1
            AND configmap_policy_sha256 = $2",
    )
    .bind(generation)
    .bind(policy_sha256)
    .bind(publication_token)
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Converge the Trustee deployment onto one published policy generation.
///
/// `served_body_proof` says the policy ConfigMap remembers a reload-fence
/// proof of exactly this body (D4); `template_may_be_stale` says its pre-write
/// record named another body, so an in-place reload happened since the pod
/// template's roll and the template's body hash cannot be trusted alone
/// (cap#561 follow-up 1); `proven_generation` is the generation that proved
/// it, logged when that proof short-circuits the roll.
#[allow(clippy::too_many_arguments)]
async fn converge_trustee_policy_generation(
    client: kube::Client,
    config: &KbsPolicyConfig,
    generation: i64,
    policy_sha256_hex: &str,
    publication_token: &str,
    allow_generation_reset: bool,
    policy_reload_baseline: PolicyReloadBaseline,
    served_body_proof: bool,
    template_may_be_stale: bool,
    proven_generation: Option<i64>,
) -> Result<GenerationDecision, KbsPolicyError> {
    let cm_api: Api<ConfigMap> = Api::namespaced(client.clone(), &config.namespace);
    let deploy_api: Api<Deployment> = Api::namespaced(client, &config.namespace);
    // One fence attempt per converge call: an internal CAS retry after a
    // conflicting Deployment write must not re-arm the bounded reload wait
    // (the body did not change, so the counter will not advance a second
    // time — retrying would only hold the publication lock for another
    // fence period before the same fallback roll).
    let mut reload_fence_attempted = false;
    // A served-hash veto of the template body-hash arm (cap#561 follow-up 1)
    // stays vetoed through the next CAS iteration, like the fence flag.
    let mut template_arm_vetoed = false;
    for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        let mut deployment = deploy_api.get(&config.deployment_name).await?;
        let template_annotations = deployment
            .spec
            .as_ref()
            .and_then(|spec| spec.template.metadata.as_ref())
            .and_then(|metadata| metadata.annotations.as_ref());
        let existing = annotated_policy_generation(template_annotations)?;
        // The running Trustee pods already serve exactly the published body:
        // the pod template carries the body's sha256, stamped only after
        // that body's ConfigMap write succeeded, so the pods started with
        // these bytes mounted. A same-body republication — a newer
        // generation minted for an unchanged candidate set, or a
        // stale-overwrite repair that rewrote identical bytes — changes
        // nothing the pods read, whatever its publication token. Rolling
        // would restart Trustee onto the policy it is already serving.
        // Staging measured publication bursts where the add and the
        // matching withdraw of one tenant operation each forced such a
        // pointless roll (cap#439 route O2, kbs_policy_reload_fallback_rolls_total).
        // Only a bootstrap reset must roll, to restamp the template's
        // generation lineage after a retired database.
        let template_names_this_body =
            !allow_generation_reset && template_matches_body_hash(existing, policy_sha256_hex);
        let mut decision = generation_decision(
            existing,
            existing.map(|(_, policy_hash)| policy_hash),
            generation,
            policy_sha256_hex,
            allow_generation_reset,
        )?;
        if template_body_arm_applies(decision, template_names_this_body, template_arm_vetoed) {
            // cap#561 follow-up 1: the template-hash arm's answer is confirmed
            // by the same served-policy-hash read as the remembered proof
            // whenever the pre-write record named another body. The template
            // names a body a roll onto it stamped — but a later in-place
            // proven reload (route O2) leaves it naming the previous body
            // while the Trustee serves the new one, and a same-body
            // republication of that previous body would otherwise return
            // Current with the Trustee still serving the other body, unproven.
            // With no such record the template names the last written body
            // (every write either rolls or is proven in place, and a proof
            // keeps its record), so the arm answers as before, without a read.
            // A veto sends this publication on to the fence below, as for an
            // unproven body, and is not reopened by the next reread.
            if template_may_be_stale
                && served_hash_vetoes_the_short_circuit(
                    config,
                    generation,
                    policy_sha256_hex,
                    proven_generation,
                    TEMPLATE_BODY_HASH_ARM,
                )
                .await
            {
                template_arm_vetoed = true;
            } else {
                decision = GenerationDecision::Current;
            }
        }
        let same_body_already_served = template_names_this_body && !template_arm_vetoed;
        let existing_publication_token = template_annotations
            .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
            .map(String::as_str);
        if decision == GenerationDecision::Current
            && existing_publication_token != Some(publication_token)
            && !same_body_already_served
        {
            decision = GenerationDecision::Replace;
        }
        if template_serves_publication(
            existing,
            existing_publication_token,
            generation,
            policy_sha256_hex,
            publication_token,
        ) {
            // Leave the template alone: only confirm the rollout is Ready.
            decision = GenerationDecision::Current;
        }
        // Where the remembered proof would answer, confirm it first: one
        // read of the served-policy-hash gauge (cap#541 hardening). A veto
        // sends the publication on to the fence below, as for an unproven body.
        // Consulted once per converge call, before the first fence attempt: a
        // veto — or a fence that timed out after it — must not be reopened by
        // the Deployment reread of the next CAS iteration (cap#561 review).
        let mut short_circuit = !reload_fence_attempted
            && served_body_short_circuit_applies(
                decision,
                served_body_proof,
                allow_generation_reset,
                policy_reload_baseline,
            );
        if short_circuit
            && (template_arm_vetoed
                || served_hash_vetoes_the_short_circuit(
                    config,
                    generation,
                    policy_sha256_hex,
                    proven_generation,
                    REMEMBERED_PROOF_ARM,
                )
                .await)
        {
            short_circuit = false;
        }
        match decision {
            GenerationDecision::Superseded => return Ok(GenerationDecision::Superseded),
            GenerationDecision::Current => {
                return wait_for_deployment_policy_generation(
                    &deploy_api,
                    &config.deployment_name,
                    generation,
                    policy_sha256_hex,
                    publication_token,
                    allow_generation_reset,
                )
                .await;
            }
            // The pods were never rolled onto this body — the template still
            // names the previous one — but a previous publication's fence
            // proved these very bytes in place, every body-changing write of
            // THIS binary resets the proof, and the gauge read above just
            // confirmed that the Trustee still serves them. The fence could
            // only wait out its window for a reload that will not come;
            // answer directly, never through the rollout-readiness wait,
            // which would read the unstamped template as a conflict.
            GenerationDecision::Replace if short_circuit => {
                tracing::info!(
                    policy_generation = generation,
                    proven_generation,
                    "signed KBS policy body is already served: a previous publication's reload fence proved these bytes; no fence, no roll"
                );
                return Ok(GenerationDecision::Current);
            }
            GenerationDecision::Replace => {}
        }

        // cap#439 route O2: the happy path no longer patches the pod
        // template per publication. When the live-reload fence can prove the
        // running Trustee re-read and accepted the newly published body
        // (the counter advanced past the pre-write baseline AND the
        // served-policy-hash gauge, when the image exports it, reads the
        // published body's hash — cap#469 D-C), the reload IS the
        // convergence and the patch below is skipped. Every other
        // outcome — probe absent, baseline unreadable, or the bounded wait
        // elapsing without a reload — falls through to the deterministic
        // pod-template roll, so a Trustee without the reload task (or with
        // it disabled) converges exactly as before (D-B). The fallback is
        // recorded whenever a configured probe could not prove the reload.
        // The caller arms the fence only for steady-state publications: a
        // bootstrap reset must roll to stamp the template's generation
        // lineage, and an authority-reducing generation (a withdrawal or
        // selector bump — notably signer rotation) must not accept a
        // delayed reload of the previous body as its proof of effect.
        if !reload_fence_attempted {
            reload_fence_attempted = true;
            let fence_outcome = if let PolicyReloadBaseline::Counts(baseline) =
                policy_reload_baseline
                && let Some(probe) = config.policy_probe.as_deref()
            {
                Some(
                    Box::pin(wait_for_trustee_policy_reload(
                        probe,
                        baseline,
                        policy_sha256_hex,
                    ))
                    .await,
                )
            } else {
                None
            };
            if matches!(fence_outcome, Some(PolicyReloadFenceOutcome::Proven)) {
                // Remember the proved body before this publication returns,
                // so the next same-body generation needs neither fence nor
                // roll (D3a).
                record_proven_policy_reload(
                    &cm_api,
                    config,
                    generation,
                    policy_sha256_hex,
                    publication_token,
                )
                .await;
                return Ok(GenerationDecision::Current);
            }
            match policy_reload_baseline {
                PolicyReloadBaseline::NotProbing => {}
                PolicyReloadBaseline::Unreadable(reason) => {
                    record_policy_reload_fallback(reason, generation);
                }
                PolicyReloadBaseline::Counts(_) => {
                    record_policy_reload_fallback(
                        reload_fence_timeout_reason(fence_outcome),
                        generation,
                    );
                }
            }
            // The fence waited up to its full window on the copy read at the
            // top of this iteration. Re-read and re-decide before the
            // template replace below, so the full-object write cannot clobber
            // a concurrent template writer with that stale copy (observed
            // live: it reverted an external policy-body mirror patch
            // mid-fence). The fresh copy's resourceVersion still
            // conflict-serializes the replace; a further iteration re-arms
            // nothing (the fence is attempted once per converge call).
            continue;
        }

        let template = &mut deployment
            .spec
            .as_mut()
            .ok_or(KbsPolicyError::InvalidPolicyGeneration)?
            .template;
        let annotations = template
            .metadata
            .get_or_insert_with(Default::default)
            .annotations
            .get_or_insert_with(BTreeMap::new);
        annotations.insert(
            POLICY_GENERATION_ANNOTATION.to_string(),
            generation.to_string(),
        );
        annotations.insert(
            POLICY_SHA256_ANNOTATION.to_string(),
            policy_sha256_hex.to_string(),
        );
        annotations.insert(
            POLICY_PUBLICATION_TOKEN_ANNOTATION.to_string(),
            publication_token.to_string(),
        );
        match bounded_kube_write(deploy_api.replace(
            &config.deployment_name,
            &PostParams::default(),
            &deployment,
        ))
        .await
        {
            Ok(_) => {
                let readiness = wait_for_deployment_policy_generation(
                    &deploy_api,
                    &config.deployment_name,
                    generation,
                    policy_sha256_hex,
                    publication_token,
                    allow_generation_reset,
                )
                .await?;
                if readiness == GenerationDecision::Superseded {
                    return Ok(readiness);
                }
                return Ok(GenerationDecision::Replace);
            }
            Err(KbsPolicyError::ProviderWriteFailed(error)) if is_kubernetes_conflict(&error) => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Err(KbsPolicyError::PolicyCasExhausted)
}

/// Remember on the policy ConfigMap the body the live-reload fence has just
/// proved (D1-D3a): ONE JSON patch whose two `test` operations — the object
/// still carries this publication's token and body sha — gate its two `add`
/// operations. A publication superseded while its fence ran fails its test
/// and records nothing. The record never fails the publication: a failed
/// test is expected bookkeeping, any other patch error is a warning, and
/// both leave today's behaviour for the next same-body generation (the
/// fence, then its fallback roll).
async fn record_proven_policy_reload(
    cm_api: &Api<ConfigMap>,
    config: &KbsPolicyConfig,
    generation: i64,
    policy_sha256_hex: &str,
    publication_token: &str,
) {
    // JSON Pointer to one annotation; the builder encodes each token.
    let annotation = |key: &str| PointerBuf::from_tokens(["metadata", "annotations", key]);
    let patch = json_patch::Patch(vec![
        PatchOperation::Test(TestOperation {
            path: annotation(POLICY_PUBLICATION_TOKEN_ANNOTATION),
            value: publication_token.into(),
        }),
        PatchOperation::Test(TestOperation {
            path: annotation(POLICY_SHA256_ANNOTATION),
            value: policy_sha256_hex.into(),
        }),
        PatchOperation::Add(AddOperation {
            path: annotation(POLICY_PROVEN_SHA256_ANNOTATION),
            value: policy_sha256_hex.into(),
        }),
        PatchOperation::Add(AddOperation {
            path: annotation(POLICY_PROVEN_GENERATION_ANNOTATION),
            // Annotations are strings.
            value: generation.to_string().into(),
        }),
    ]);
    match bounded_kube_write(cm_api.patch(
        &config.configmap_name,
        &PatchParams::default(),
        &Patch::<()>::Json(patch),
    ))
    .await
    {
        Ok(_) => {}
        // The API server answers a JSON patch whose `test` fails with 422.
        Err(KbsPolicyError::ProviderWriteFailed(kube::Error::Api(status)))
            if status.code == 422 =>
        {
            tracing::info!(
                policy_generation = generation,
                "proven publication was superseded before its record; nothing recorded"
            );
        }
        Err(error) => {
            // The crate's error Display is redacted by design; the API
            // server's HTTP status code is not upstream detail — it names the
            // operator's next step (403: the Role lacks `patch` on the
            // ConfigMap; 5xx: the API server) — so the WARN carries it
            // (cap#561 follow-up 3).
            let status_code = match &error {
                KbsPolicyError::ProviderWriteFailed(kube::Error::Api(status)) => {
                    status.code.to_string()
                }
                _ => "none".to_string(),
            };
            tracing::warn!(
                error = %error,
                status_code = %status_code,
                policy_generation = generation,
                "recording the proven KBS policy reload on the policy ConfigMap failed; the next same-body generation takes the reload fence again"
            );
        }
    }
}

/// True when the Trustee pod template was rolled for exactly the publication
/// the ConfigMap now carries, under an older generation number.
///
/// The publication token is minted from the ConfigMap resourceVersion that
/// the body-changing write replaced and is kept only while the body stays
/// byte-identical, so `(sha256, token)` identifies one ConfigMap body. A
/// template is stamped with a token only after that ConfigMap write
/// succeeded, so its pods started with that body mounted. The template's
/// lower generation annotation is then merely stale bookkeeping; a
/// different hash or token (changed body, stale-overwrite repair, crash
/// before the template patch) never matches and still forces a roll.
fn template_serves_publication(
    template: Option<(i64, &str)>,
    template_publication_token: Option<&str>,
    desired_generation: i64,
    desired_hash: &str,
    desired_publication_token: &str,
) -> bool {
    matches!(
        template,
        Some((generation, policy_hash))
            if generation < desired_generation && policy_hash == desired_hash
    ) && template_publication_token == Some(desired_publication_token)
}

/// True when the Trustee pod template carries the published body's sha256.
///
/// The template annotation is stamped only after the ConfigMap write of
/// exactly those bytes succeeded, so pods created from the template started
/// with the published body mounted. Unlike `template_serves_publication`
/// this deliberately ignores the publication token and the generation: the
/// token names the write that stamped the template, not the bytes the pods
/// read, so a same-body republication under a fresh token (a newer
/// generation minted for an unchanged candidate set, or a stale-overwrite
/// repair that wrote identical bytes back) is already served and must not
/// roll the pod template again.
fn template_matches_body_hash(template: Option<(i64, &str)>, desired_hash: &str) -> bool {
    matches!(template, Some((_, policy_hash)) if policy_hash == desired_hash)
}

fn deployment_rollout_is_ready(deployment: &Deployment) -> bool {
    let desired = deployment
        .spec
        .as_ref()
        .and_then(|spec| spec.replicas)
        .unwrap_or(1);
    let status = deployment.status.as_ref();
    let observed = status
        .and_then(|status| status.observed_generation)
        .unwrap_or(0);
    let generation = deployment.metadata.generation.unwrap_or(0);
    let replicas = status.and_then(|status| status.replicas).unwrap_or(0);
    let updated = status
        .and_then(|status| status.updated_replicas)
        .unwrap_or(0);
    let available = status
        .and_then(|status| status.available_replicas)
        .unwrap_or(0);
    // Available replicas can still belong to the old policy's ReplicaSet.
    observed >= generation && updated >= desired && replicas == updated && available >= updated
}

async fn wait_for_deployment_policy_generation(
    deploy_api: &Api<Deployment>,
    name: &str,
    desired_generation: i64,
    desired_hash: &str,
    desired_publication_token: &str,
    allow_generation_reset: bool,
) -> Result<GenerationDecision, KbsPolicyError> {
    let start = Instant::now();
    let timeout = Duration::from_secs(180);

    loop {
        let deployment = deploy_api.get(name).await?;
        let template_annotations = deployment
            .spec
            .as_ref()
            .and_then(|spec| spec.template.metadata.as_ref())
            .and_then(|metadata| metadata.annotations.as_ref());
        let annotated = annotated_policy_generation(template_annotations)?;
        let publication_token = template_annotations
            .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
            .map(String::as_str);
        // Same-body convergence (see `template_matches_body_hash` in the
        // converge step): pods started with exactly these bytes mounted, so
        // a template at an older generation or naming a different
        // publication still serves the desired body and must not be
        // restarted nor treated as superseded.
        let same_body_already_served =
            !allow_generation_reset && template_matches_body_hash(annotated, desired_hash);
        let decision = if template_serves_publication(
            annotated,
            publication_token,
            desired_generation,
            desired_hash,
            desired_publication_token,
        ) || same_body_already_served
        {
            GenerationDecision::Current
        } else {
            generation_decision(
                annotated,
                annotated.map(|(_, policy_hash)| policy_hash),
                desired_generation,
                desired_hash,
                allow_generation_reset,
            )?
        };
        if decision == GenerationDecision::Superseded {
            return Ok(decision);
        }
        if decision == GenerationDecision::Current
            && publication_token != Some(desired_publication_token)
            && !same_body_already_served
        {
            return Ok(GenerationDecision::Superseded);
        }
        if decision != GenerationDecision::Current {
            return Err(KbsPolicyError::PolicyGenerationConflict {
                existing_generation: annotated.map(|(generation, _)| generation),
                existing_hash: annotated.map(|(_, policy_hash)| policy_hash.to_string()),
                desired_generation,
                desired_hash: desired_hash.to_string(),
            });
        }

        if deployment_rollout_is_ready(&deployment) {
            return Ok(GenerationDecision::Current);
        }
        if start.elapsed() >= timeout {
            return Err(KbsPolicyError::RolloutTimedOut);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn signed_policy_artifact_policy_body(
    artifacts: &[crate::signing_service::SignedPolicyArtifact],
) -> Result<String, KbsPolicyError> {
    let artifacts = artifacts.iter().map(Into::into).collect();
    Ok(serde_json::to_string(&SignedPolicyArtifactSet {
        schema_version: SIGNED_POLICY_SET_SCHEMA_VERSION,
        artifacts,
    })?)
}

fn select_signed_policy_artifacts_for_policy_body(
    candidates: Vec<SignedPolicyArtifactCandidate>,
    max_policy_bytes: usize,
) -> Result<Vec<crate::signing_service::SignedPolicyArtifact>, KbsPolicyError> {
    let mut selected = Vec::new();
    let mut seen = HashSet::new();

    for candidate in candidates {
        let artifact = candidate.artifact;
        if !seen.insert(artifact.metadata.descriptor_core_hash.clone()) {
            continue;
        }

        let mut candidate_selection = selected.clone();
        candidate_selection.push(artifact.clone());
        let candidate_body = signed_policy_artifact_policy_body(&candidate_selection)?;
        if candidate_body.len() <= max_policy_bytes {
            selected.push(artifact);
        } else if candidate.required {
            return Err(KbsPolicyError::SignedPolicyBudgetExceeded {
                required_artifacts: candidate_selection.len(),
                policy_bytes: candidate_body.len(),
                max_policy_bytes,
            });
        }
    }

    Ok(selected)
}

fn is_signed_policy_artifact_body(policy: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(policy) else {
        return false;
    };
    let is_single = value.get("metadata").is_some()
        && value.get("rego_text").is_some()
        && value.get("signature").is_some();
    let is_set = matches!(
        value
            .get("schema_version")
            .and_then(serde_json::Value::as_str),
        Some(SIGNED_POLICY_SET_SCHEMA_VERSION_V1 | SIGNED_POLICY_SET_SCHEMA_VERSION)
    ) && value
        .get("artifacts")
        .is_some_and(serde_json::Value::is_array);
    is_single || is_set
}

/// Structural gate on an artifact's Rego before it may enter a published
/// body: published `rego_text` must BE Rego — never an embedded artifact/set
/// JSON (the corruption class that poisons the shared policy body for every
/// tenant) — and must carry a `package` declaration so the KBS engine can
/// evaluate it. Full syntax checking stays the KBS's own reload gate.
pub(crate) fn artifact_rego_is_publishable(rego_text: &str) -> bool {
    if is_signed_policy_artifact_body(rego_text) {
        return false;
    }
    rego_text.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("package ") || line.starts_with("package\t")
    })
}

/// Quarantine candidates whose Rego fails [`artifact_rego_is_publishable`]
/// before body composition: a corrupt artifact must fail that ONE app's
/// authority, never poison the shared policy for every tenant. Quarantine
/// records a signer-withdrawal row (the selector then refuses the hash on
/// every path) plus the owning deploy's `error_message`, and drops the
/// artifact from this pass's body.
async fn quarantine_unpublishable_candidates(
    db: &PgPool,
    candidates: Vec<SignedPolicyArtifactCandidate>,
) -> Result<Vec<SignedPolicyArtifactCandidate>, KbsPolicyError> {
    let mut publishable = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if artifact_rego_is_publishable(&candidate.artifact.rego_text) {
            publishable.push(candidate);
            continue;
        }
        let artifact = &candidate.artifact;
        let reason = format!(
            "signed policy artifact rejected: rego_text is not Rego ({} bytes); \
             artifact quarantined and excluded from the published policy body",
            artifact.rego_text.len(),
        );
        let app_id: Uuid = artifact.metadata.app_id.parse().map_err(|_| {
            KbsPolicyError::QuarantineTargetInvalid(artifact.metadata.app_id.clone())
        })?;
        let deploy_id: Uuid = artifact.metadata.deploy_id.parse().map_err(|_| {
            KbsPolicyError::QuarantineTargetInvalid(artifact.metadata.deploy_id.clone())
        })?;
        let descriptor_core_hash =
            hex::decode(&artifact.metadata.descriptor_core_hash).map_err(|_| {
                KbsPolicyError::QuarantineTargetInvalid(
                    artifact.metadata.descriptor_core_hash.clone(),
                )
            })?;
        let mut tx = db.begin().await?;
        sqlx::query(
            "INSERT INTO withdrawn_signer_artifacts (descriptor_core_hash, app_id)
             VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(descriptor_core_hash)
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE deployments SET error_message = $2
              WHERE id = $1 AND (error_message IS NULL OR error_message <> $2)",
        )
        .bind(deploy_id)
        .bind(&reason)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::warn!(
            app_id = %artifact.metadata.app_id,
            deploy_id = %artifact.metadata.deploy_id,
            descriptor_core_hash = %artifact.metadata.descriptor_core_hash,
            bytes = artifact.rego_text.len(),
            "quarantined unpublishable signed policy artifact; excluded from the published body"
        );
    }
    Ok(publishable)
}

// Legacy tokens must not populate the signed generation/hash annotations.
fn legacy_publication_token(config: &KbsPolicyConfig, policy_sha256_hex: &str) -> String {
    format!(
        "legacy:{}/{}/{}:{policy_sha256_hex}",
        config.namespace, config.configmap_name, config.policy_key
    )
}

// Missing durable signed authority is a conflict, not permission to downgrade its template.
async fn converge_legacy_trustee_publication(
    db: &PgPool,
    client: kube::Client,
    config: &KbsPolicyConfig,
    publication_token: &str,
    policy_sha256_hex: &str,
) -> Result<GenerationDecision, KbsPolicyError> {
    let deploy_api: Api<Deployment> = Api::namespaced(client, &config.namespace);
    for _ in 0..KUBERNETES_CAS_ATTEMPTS {
        if signed_policy_mode_active(db).await? {
            return Ok(GenerationDecision::Superseded);
        }
        let mut deployment = deploy_api.get(&config.deployment_name).await?;
        let template_annotations = deployment
            .spec
            .as_ref()
            .and_then(|spec| spec.template.metadata.as_ref())
            .and_then(|metadata| metadata.annotations.as_ref());
        if let Some((generation, policy_hash)) = annotated_policy_generation(template_annotations)?
        {
            if signed_policy_mode_active(db).await? {
                return Ok(GenerationDecision::Superseded);
            }
            return Err(KbsPolicyError::PolicyGenerationConflict {
                existing_generation: Some(generation),
                existing_hash: Some(policy_hash.to_string()),
                desired_generation: 0,
                desired_hash: policy_sha256_hex.to_string(),
            });
        }
        let existing_token = template_annotations
            .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
            .map(String::as_str);
        if existing_token == Some(publication_token) {
            return wait_for_legacy_publication(
                &deploy_api,
                &config.deployment_name,
                publication_token,
            )
            .await;
        }
        let template = &mut deployment
            .spec
            .as_mut()
            .ok_or(KbsPolicyError::InvalidPolicyGeneration)?
            .template;
        let annotations = template
            .metadata
            .get_or_insert_with(Default::default)
            .annotations
            .get_or_insert_with(BTreeMap::new);
        annotations.insert(
            POLICY_PUBLICATION_TOKEN_ANNOTATION.to_string(),
            publication_token.to_string(),
        );
        match bounded_kube_write(deploy_api.replace(
            &config.deployment_name,
            &PostParams::default(),
            &deployment,
        ))
        .await
        {
            Ok(_) => {
                return wait_for_legacy_publication(
                    &deploy_api,
                    &config.deployment_name,
                    publication_token,
                )
                .await;
            }
            Err(KbsPolicyError::ProviderWriteFailed(error)) if is_kubernetes_conflict(&error) => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Err(KbsPolicyError::PolicyCasExhausted)
}

async fn wait_for_legacy_publication(
    deploy_api: &Api<Deployment>,
    name: &str,
    publication_token: &str,
) -> Result<GenerationDecision, KbsPolicyError> {
    let start = Instant::now();
    let timeout = Duration::from_secs(180);

    loop {
        let deployment = deploy_api.get(name).await?;
        let annotations = deployment
            .spec
            .as_ref()
            .and_then(|spec| spec.template.metadata.as_ref())
            .and_then(|metadata| metadata.annotations.as_ref());
        if annotated_policy_generation(annotations)?.is_some()
            || annotations
                .and_then(|annotations| annotations.get(POLICY_PUBLICATION_TOKEN_ANNOTATION))
                .map(String::as_str)
                != Some(publication_token)
        {
            return Ok(GenerationDecision::Superseded);
        }
        if deployment_rollout_is_ready(&deployment) {
            return Ok(GenerationDecision::Current);
        }

        if start.elapsed() >= timeout {
            return Err(KbsPolicyError::RolloutTimedOut);
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn replace_tls_resource_bindings_block(
    policy: &str,
    bindings: &[KbsTlsBinding],
) -> Result<String, KbsPolicyError> {
    let marker = "resource_bindings := {";
    let cap_begin = "# BEGIN CAP MANAGED TLS RESOURCE BINDINGS";
    let cap_end = "# END CAP MANAGED TLS RESOURCE BINDINGS";
    let states = lex_rego_states(policy);
    let start = find_binding_assignment(policy, &states, marker)?
        .ok_or(KbsPolicyError::MissingResourceBindingsBlock)?;
    replace_bindings_block(
        policy,
        &states,
        marker,
        start,
        cap_begin,
        cap_end,
        &render_cap_tls_resource_bindings_section(bindings),
    )
}

fn replace_owner_bindings_block(
    policy: &str,
    bindings: &[KbsOwnerBinding],
) -> Result<String, KbsPolicyError> {
    let marker = "owner_resource_bindings := {";
    let cap_begin = "# BEGIN CAP MANAGED OWNER BINDINGS";
    let cap_end = "# END CAP MANAGED OWNER BINDINGS";
    let states = lex_rego_states(policy);
    let start = find_binding_assignment(policy, &states, marker)?
        .ok_or(KbsPolicyError::MissingOwnerBindingsBlock)?;
    replace_bindings_block(
        policy,
        &states,
        marker,
        start,
        cap_begin,
        cap_end,
        &render_cap_owner_bindings_section(bindings),
    )
}

/// Lexical state of a byte in a Rego policy. Rego has line comments
/// (`# ...`), quoted strings (`"..."` with `\` escapes) and multi-line raw
/// strings (`` `...` ``). Line-anchored substring search alone is not
/// enough: a marker or assignment sitting on its own line *inside a raw
/// string* satisfies any whitespace-prefix check, so splice points must be
/// validated against the lexical state, not just the line shape.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RegoLexState {
    Code,
    LineComment,
    QuotedString,
    RawString,
}

/// Classify every byte of `policy`. Delimiter bytes (`#`, `"`, `` ` ``)
/// belong to the comment/string they open, and a newline inside a line
/// comment is Code again. An unterminated string or raw string leaves the
/// remainder classified as string content, which makes every lookup in it
/// invisible — malformed input fails closed downstream.
fn lex_rego_states(policy: &str) -> Vec<RegoLexState> {
    let bytes = policy.as_bytes();
    let mut states = Vec::with_capacity(bytes.len());
    let mut current = RegoLexState::Code;
    let mut escaped = false;
    for &byte in bytes {
        let mut state = current;
        match current {
            RegoLexState::Code => {
                if byte == b'#' {
                    current = RegoLexState::LineComment;
                    state = RegoLexState::LineComment;
                } else if byte == b'"' {
                    current = RegoLexState::QuotedString;
                    state = RegoLexState::QuotedString;
                    escaped = false;
                } else if byte == b'`' {
                    current = RegoLexState::RawString;
                    state = RegoLexState::RawString;
                }
            }
            RegoLexState::LineComment => {
                if byte == b'\n' {
                    current = RegoLexState::Code;
                    state = RegoLexState::Code;
                }
            }
            RegoLexState::QuotedString => {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    current = RegoLexState::Code;
                }
            }
            RegoLexState::RawString => {
                if byte == b'`' {
                    current = RegoLexState::Code;
                }
            }
        }
        states.push(state);
    }
    states
}

/// Locate `marker` only where it is the line's leading token (nothing but
/// whitespace between the previous newline and the marker) AND every byte
/// of the match is lexical code — not inside a comment, quoted string, or
/// raw string. A binding assignment quoted inside a string, trailing a
/// comment, or embedded in a multi-line raw string no longer hijacks the
/// splice, and `resource_bindings := {` no longer matches the tail of an
/// `owner_resource_bindings := {` line. More than one real assignment is
/// an ambiguous splice target and fails closed instead of first-match.
fn find_binding_assignment(
    policy: &str,
    states: &[RegoLexState],
    marker: &str,
) -> Result<Option<usize>, KbsPolicyError> {
    let mut hits: Vec<usize> = Vec::new();
    let mut from = 0;
    while let Some(relative) = policy[from..].find(marker) {
        let at = from + relative;
        from = at + marker.len();
        let line_start = policy[..at].rfind('\n').map(|index| index + 1).unwrap_or(0);
        if !policy[line_start..at].chars().all(char::is_whitespace) {
            continue;
        }
        if !states[at..at + marker.len()]
            .iter()
            .all(|state| *state == RegoLexState::Code)
        {
            continue;
        }
        hits.push(at);
    }
    match hits.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        _ => Err(KbsPolicyError::MalformedManagedMarkers(format!(
            "binding assignment `{marker}` appears {} times outside comments and strings",
            hits.len()
        ))),
    }
}

/// Locate `marker` only where it occupies a whole line (optional leading
/// indentation, nothing but whitespace after it) outside a string literal.
/// The markers themselves are Rego comment lines (`# ...`), so comments are
/// fine; what must be rejected is marker text sitting on its own line
/// inside a quoted or multi-line raw string. Returns the byte offset of
/// the marker itself, `None` when absent, and errors when the marker line
/// appears more than once — an ambiguous splice target must fail closed
/// instead of silently replacing the wrong span.
fn find_managed_marker_unique(
    haystack: &str,
    states: &[RegoLexState],
    marker: &str,
    label: &str,
) -> Result<Option<usize>, KbsPolicyError> {
    let mut hits: Vec<usize> = Vec::new();
    let mut from = 0;
    while let Some(relative) = haystack[from..].find(marker) {
        let at = from + relative;
        from = at + marker.len();
        let line_start = haystack[..at]
            .rfind('\n')
            .map(|index| index + 1)
            .unwrap_or(0);
        let line_end = haystack[at..]
            .find('\n')
            .map(|offset| at + offset)
            .unwrap_or(haystack.len());
        let occupies_whole_line = haystack[line_start..at].chars().all(char::is_whitespace)
            && haystack[at + marker.len()..line_end]
                .chars()
                .all(char::is_whitespace);
        let inside_string = states[at..at + marker.len()]
            .iter()
            .any(|state| matches!(state, RegoLexState::QuotedString | RegoLexState::RawString));
        if inside_string {
            // Codex P2 (cap#165): marker text inside a string literal is
            // string content, never a splice target — skip regardless of
            // line shape.
            continue;
        }
        if !occupies_whole_line && haystack[line_start..at].chars().all(char::is_whitespace) {
            // Codex P2 (cap#165): a line-LEADING marker with trailing
            // non-whitespace (e.g. `# BEGIN CAP MANAGED ... # note`) is a
            // malformed marker, not an absent one — treating it as absent
            // would append a second managed section and leave the stale
            // bindings in the original one active. Fail closed.
            return Err(KbsPolicyError::MalformedManagedMarkers(format!(
                "{label} appears with trailing content on its line — \
                 malformed managed marker; refusing to splice"
            )));
        }
        if occupies_whole_line {
            hits.push(at);
        }
    }
    match hits.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        _ => Err(KbsPolicyError::MalformedManagedMarkers(format!(
            "{label} appears {} times",
            hits.len()
        ))),
    }
}

fn replace_bindings_block(
    policy: &str,
    states: &[RegoLexState],
    marker: &str,
    start: usize,
    cap_begin: &str,
    cap_end: &str,
    cap_section: &str,
) -> Result<String, KbsPolicyError> {
    let open_brace = start + marker.len() - 1;
    let mut depth = 0i32;
    let mut end = None;

    // Braces inside comments, quoted strings, and raw strings do not open
    // or close the binding map; counting them yields the wrong block.
    for (offset, ch) in policy[open_brace..].char_indices() {
        if states[open_brace + offset] != RegoLexState::Code {
            continue;
        }
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(open_brace + offset + ch.len_utf8());
                    break;
                }
            }
            _ => {}
        }
    }

    let Some(end) = end else {
        return Err(if marker == "resource_bindings := {" {
            KbsPolicyError::MissingResourceBindingsBlock
        } else {
            KbsPolicyError::MissingOwnerBindingsBlock
        });
    };

    let block_body_start = open_brace + 1;
    let block_body_end = end - 1;
    let block_body = &policy[block_body_start..block_body_end];

    // Markers must sit on their own line in lexical code and appear at most
    // once inside the block; a marker string embedded mid-line in a policy
    // value, comment, or raw string is not a splice point, and a
    // half-present or inverted marker pair is a corrupted block that must
    // fail closed rather than be mis-spliced.
    let body_states = &states[block_body_start..block_body_end];
    let begin_hit = find_managed_marker_unique(
        block_body,
        body_states,
        cap_begin,
        "managed-block BEGIN marker",
    )?;
    let end_hit =
        find_managed_marker_unique(block_body, body_states, cap_end, "managed-block END marker")?;

    match (begin_hit, end_hit) {
        (None, None) => {}
        (Some(begin_rel), Some(end_rel)) if begin_rel < end_rel => {
            let begin = block_body_start + begin_rel;
            let end_marker_end = block_body_start + end_rel + cap_end.len();
            let line_end = policy[end_marker_end..]
                .find('\n')
                .map(|offset| end_marker_end + offset)
                .unwrap_or(end_marker_end);

            let mut next = String::with_capacity(policy.len() + cap_section.len());
            next.push_str(&policy[..begin]);
            next.push_str(cap_section.trim_start_matches(',').trim());
            next.push_str(&policy[line_end..]);
            return Ok(next);
        }
        _ => {
            return Err(KbsPolicyError::MalformedManagedMarkers(
                "BEGIN present without a following END marker".to_string(),
            ));
        }
    }

    let section = if block_body.trim().is_empty() {
        cap_section.trim_start_matches(',')
    } else {
        cap_section
    };
    let mut next = String::with_capacity(policy.len() + section.len());
    next.push_str(&policy[..block_body_end]);
    next.push_str(section);
    next.push_str(&policy[block_body_end..]);
    Ok(next)
}

fn render_cap_tls_resource_bindings_section(bindings: &[KbsTlsBinding]) -> String {
    let mut out = String::new();
    out.push(',');
    out.push_str("\n  # BEGIN CAP MANAGED TLS RESOURCE BINDINGS\n");
    let entries: Vec<String> = bindings
        .iter()
        .map(|binding| {
            let allowed_images = optional_string_array(binding.image_digest.as_deref());
            let allowed_init_data_hashes = optional_string_array(
                binding
                    .init_data_hash
                    .as_ref()
                    .map(hex::encode)
                    .as_deref(),
            );
            let allowed_signer_identity_subjects =
                optional_string_array(binding.signer_identity_subject.as_deref());
            let allowed_signer_identity_issuers =
                optional_string_array(binding.signer_identity_issuer.as_deref());
            format!(
                "  {key}: {{\n    \"repository\": {repo},\n    \"tag\": {tag},\n    \"allowed_images\": {allowed_images},\n    \"allowed_image_tag_prefixes\": [],\n    \"allowed_init_data_hashes\": {allowed_init_data_hashes},\n    \"allowed_signer_identity_subjects\": {allowed_signer_identity_subjects},\n    \"allowed_signer_identity_issuers\": {allowed_signer_identity_issuers},\n    \"allowed_namespaces\": [{namespace}],\n    \"allowed_service_accounts\": [{service_account}],\n    \"allowed_identity_hashes\": [{identity_hash}]\n  }}",
                key = json_string(&binding.binding_key),
                repo = json_string(&binding.repository),
                tag = json_string(&binding.tag),
                allowed_images = allowed_images,
                allowed_init_data_hashes = allowed_init_data_hashes,
                allowed_signer_identity_subjects = allowed_signer_identity_subjects,
                allowed_signer_identity_issuers = allowed_signer_identity_issuers,
                namespace = json_string(&binding.namespace),
                service_account = json_string(&binding.service_account),
                identity_hash = json_string(&binding.tenant_instance_identity_hash),
            )
        })
        .collect();
    out.push_str(&entries.join(",\n"));
    if !entries.is_empty() {
        out.push('\n');
    }
    out.push_str("  # END CAP MANAGED TLS RESOURCE BINDINGS\n");
    out
}

fn render_cap_owner_bindings_section(bindings: &[KbsOwnerBinding]) -> String {
    let mut out = String::new();
    out.push(',');
    out.push_str("\n  # BEGIN CAP MANAGED OWNER BINDINGS\n");
    let entries: Vec<String> = bindings
        .iter()
        .map(|binding| {
            format!(
                "  {key}: {{\n    \"repository\": {repo},\n    \"allowed_tags\": {tags},\n    \"allowed_namespaces\": [{namespace}],\n    \"allowed_service_accounts\": [{service_account}],\n    \"allowed_identity_hashes\": [{identity_hash}]\n  }}",
                key = json_string(&binding.binding_key),
                repo = json_string(&binding.repository),
                tags = json_string_array(&binding.allowed_tags),
                namespace = json_string(&binding.namespace),
                service_account = json_string(&binding.service_account),
                identity_hash = json_string(&binding.tenant_instance_identity_hash),
            )
        })
        .collect();
    out.push_str(&entries.join(",\n"));
    if !entries.is_empty() {
        out.push('\n');
    }
    out.push_str("  # END CAP MANAGED OWNER BINDINGS\n");
    out
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization is infallible")
}

fn json_string_array(values: &[String]) -> String {
    serde_json::to_string(values).expect("string array serialization is infallible")
}

fn optional_string_array(value: Option<&str>) -> String {
    value
        .filter(|v| !v.trim().is_empty())
        .map(|v| serde_json::to_string(&[v]).expect("string array serialization is infallible"))
        .unwrap_or_else(|| "[]".to_string())
}

pub fn config_from_env() -> anyhow::Result<Option<KbsPolicyConfig>> {
    let required = std::env::var("KBS_POLICY_MANAGEMENT_REQUIRED")
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false);
    let enabled = required
        || std::env::var("KBS_POLICY_MANAGEMENT_ENABLED")
            .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
            .unwrap_or(false);

    if !enabled {
        return Ok(None);
    }

    let quiescence_secs = match std::env::var("KBS_POLICY_PUBLISH_QUIESCENCE_SECS") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => anyhow::bail!("KBS_POLICY_PUBLISH_QUIESCENCE_SECS must be valid UTF-8"),
    };

    Ok(Some(KbsPolicyConfig {
        namespace: std::env::var("KBS_POLICY_NAMESPACE")
            .unwrap_or_else(|_| "trustee-operator-system".to_string()),
        configmap_name: std::env::var("KBS_POLICY_CONFIGMAP")
            .unwrap_or_else(|_| "resource-policy".to_string()),
        policy_key: std::env::var("KBS_POLICY_KEY").unwrap_or_else(|_| "policy.rego".to_string()),
        deployment_name: std::env::var("KBS_POLICY_DEPLOYMENT")
            .unwrap_or_else(|_| "trustee-deployment".to_string()),
        required,
        signed_policy_retention: std::env::var("KBS_SIGNED_POLICY_RETENTION")
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_SIGNED_POLICY_RETENTION),
        signed_policy_max_bytes: std::env::var("KBS_SIGNED_POLICY_MAX_BYTES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_SIGNED_POLICY_MAX_BYTES),
        policy_probe: policy_reload_probe_from_env(),
        publish_quiescence: parse_publish_quiescence_secs(quiescence_secs.as_deref())?,
    }))
}

/// `KBS_POLICY_PUBLISH_QUIESCENCE_SECS`: unset or `0` disables the
/// stability window (today's inline publication latency); a positive
/// integer arms it. Invalid values fail startup like the other duration
/// envs (e.g. `ACME_DNS_LOOKUP_TIMEOUT_SECONDS`).
fn parse_publish_quiescence_secs(value: Option<&str>) -> anyhow::Result<Duration> {
    let Some(value) = value else {
        return Ok(Duration::ZERO);
    };
    let secs = value.parse::<u64>().map_err(|_| {
        anyhow::anyhow!(
            "KBS_POLICY_PUBLISH_QUIESCENCE_SECS must be a non-negative integer number of seconds"
        )
    })?;
    Ok(Duration::from_secs(secs))
}

/// The Trustee policy body route suffix that identifies the KBS listener
/// base for the live-reload probe (cap#439 route O2).
const TRUSTEE_POLICY_BODY_URL_PATH: &str = "/kbs/v0/resource-policy/resource-policy/body";

/// Bounded wait for the live policy-reload fence: ten reload periods (the
/// fork's default 30 s reload interval). One kubelet ConfigMap volume sync
/// (~1 min typical) plus one reload interval fits with margin; a Trustee
/// without the reload task never advances the counter, so the fence
/// degrades to this bound and the publication falls back to the
/// pod-template roll.
const POLICY_RELOAD_FENCE_TIMEOUT: Duration = Duration::from_secs(10 * 30);

/// Poll cadence of the live policy-reload fence, matching
/// `wait_for_deployment_policy_generation`.
const POLICY_RELOAD_FENCE_POLL: Duration = Duration::from_secs(2);

/// Maximum stability windows per convergence pass, bounding the added
/// latency (and the `kbs_policy` lease hold) to at most four windows,
/// shared across the CAS attempts of one convergence. Staging armed the
/// window at 60 s (`KBS_POLICY_PUBLISH_QUIESCENCE_SECS=60`): generations
/// 13745, 13747 and 13748 were published within 33 s around one delete —
/// two rolls for body changes that cancelled each other.
const POLICY_PUBLISH_QUIESCENCE_MAX_WINDOWS: usize = 4;

/// Process-local count of publications that fell back to the Trustee
/// pod-template roll after the live policy-reload fence could not prove the
/// running Trustee re-read the published body (cap#439 route O2 fallback).
/// The crate has no metrics endpoint, so the observable alarm is the
/// `error_code = "kbs_policy_reload_fallback_roll"` log line; the counter
/// exists so a future exporter can lift it without touching call sites.
static KBS_POLICY_RELOAD_FALLBACK_ROLLS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Baseline of the live reload counter, captured before a ConfigMap CAS
/// write: the reload task can observe the new body as soon as the kubelet
/// syncs the volume, so the baseline must predate the write.
#[derive(Debug, Clone, Copy, PartialEq)]
enum PolicyReloadBaseline {
    /// No probe configured: publication converges via the pod-template roll
    /// exactly as before (D-B). Not a fallback event.
    NotProbing,
    /// The probe is configured but its counter could not be read: the fence
    /// cannot prove anything, so the publication takes the fallback. The
    /// reason names which of the two operator-actionable shapes it was
    /// (endpoint unreachable vs. Trustee image without the series).
    Unreadable(&'static str),
    /// Counter value observed before this iteration's ConfigMap write.
    Counts(u64),
}

/// Derive the live-reload probe from `TRUSTEE_POLICY_URL` (the policy body
/// URL every overlay already sets) plus the Trustee CA the main Trustee
/// client uses. A missing or non-matching URL means no fence — the
/// fail-closed legacy convergence, never a new required env var.
fn policy_reload_probe_from_env() -> Option<Box<PolicyReloadProbe>> {
    let body_url = std::env::var("TRUSTEE_POLICY_URL").ok()?;
    let body_url = body_url.trim();
    if body_url.is_empty() {
        return None;
    }
    let base = body_url.strip_suffix(TRUSTEE_POLICY_BODY_URL_PATH)?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        // The probe is a read-only metrics GET on the Trustee listener; hold
        // it to the same transport discipline as the Trustee client.
        .https_only(true);
    if let Some(cert_pem) = std::env::var("TRUSTEE_KBS_CA_CERT_PEM")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        let cert_pem = cert_pem.replace("\\n", "\n");
        let cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).ok()?;
        builder = builder.add_root_certificate(cert);
    }
    if let Some(cert_path) = std::env::var("TRUSTEE_KBS_CA_CERT_PATH")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        let cert_pem = std::fs::read(&cert_path).ok()?;
        let cert = reqwest::Certificate::from_pem(&cert_pem).ok()?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder.build().ok()?;
    Some(Box::new(PolicyReloadProbe {
        metrics_url: format!("{base}/metrics"),
        client,
        fence_timeout: POLICY_RELOAD_FENCE_TIMEOUT,
        fence_poll: POLICY_RELOAD_FENCE_POLL,
    }))
}

/// The read of the Trustee's served-policy-hash gauge (cap#469 D-C,
/// decision D4). The gauge line is
/// `kbs_served_policy_sha256{sha256="<64 lowercase hex>"} 1`, exported by
/// the Trustee reload task with exactly one child for the policy body its
/// storage currently serves.
///
/// `Absent` is a missing series — an old Trustee image without the gauge —
/// and means byte-for-byte today's counter-only fence: never fail closed,
/// never roll merely because the gauge is missing (D5). `Equal`/`NotEqual`
/// compare the single value-1 child's label against the published hash:
/// a present-but-different hash keeps waiting, then takes the existing
/// fallback roll with `applied` unrecorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServedPolicyHash {
    /// No `kbs_served_policy_sha256` child reads value 1 (an old Trustee
    /// image without the gauge).
    Absent,
    /// Exactly one child reads value 1 and its label equals the published
    /// policy hash.
    Equal,
    /// One child reads value 1 with a different label, more than one child
    /// reads value 1, or a matching line is malformed: the conservative
    /// reading (wait, then the existing fallback roll — never record
    /// `applied` on an ambiguous read).
    NotEqual,
}

/// Opening token of the served-policy-hash gauge line; a metric that
/// merely shares the name prefix (no `{`) or carries another label set is
/// not this series and is ignored (or malformed, per D4, when it does
/// open the brace).
const SERVED_POLICY_HASH_LINE_PREFIX: &str = "kbs_served_policy_sha256{";

/// Parse `kbs_served_policy_sha256{sha256="<64 lowercase hex>"}` from a
/// matching line's first whitespace token, returning the label hash.
/// `None` marks the line malformed (a non-`sha256` label set, a hash that
/// is not 64 lowercase hex, or trailing junk before the closing brace).
fn served_policy_hash_label(token: &str) -> Option<&str> {
    let rest = token.strip_prefix(SERVED_POLICY_HASH_LINE_PREFIX)?;
    let rest = rest.strip_suffix('}')?;
    let rest = rest.strip_prefix("sha256=\"")?;
    let label = rest.strip_suffix('"')?;
    (label.len() == 64
        && label
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(label)
}

/// Read the served-policy-hash gauge from a `/metrics` body (decision
/// D4): consider only the lines whose FIRST whitespace token starts with
/// `kbs_served_policy_sha256{`. When exactly one matching line reads
/// value 1, compare its label to the published hash; when no matching
/// line does, `Absent`; more than one value-1 line or any malformed
/// matching line reads `NotEqual` — the conservative reading. Lines of
/// other metrics (including a name that merely shares the prefix) are
/// ignored by both this reader and the counter reader.
fn parse_served_policy_sha256(
    metrics_text: &str,
    published_policy_sha256_hex: &str,
) -> ServedPolicyHash {
    let mut served: Option<&str> = None;
    let mut ambiguous = false;
    for line in metrics_text.lines() {
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if !first.starts_with(SERVED_POLICY_HASH_LINE_PREFIX) {
            continue;
        }
        let Some(value_token) = tokens.next() else {
            ambiguous = true;
            continue;
        };
        let (Some(label), Ok(value)) =
            (served_policy_hash_label(first), value_token.parse::<u64>())
        else {
            ambiguous = true;
            continue;
        };
        if value == 1 && served.replace(label).is_some() {
            // Two value-1 children: an ambiguous gauge, never a proof.
            ambiguous = true;
        }
    }
    if ambiguous {
        return ServedPolicyHash::NotEqual;
    }
    match served {
        None => ServedPolicyHash::Absent,
        Some(label) if label == published_policy_sha256_hex => ServedPolicyHash::Equal,
        Some(_) => ServedPolicyHash::NotEqual,
    }
}

/// Read the Trustee's `kbs_policy_reloads_total` counter from a `/metrics`
/// body. `None` means the counter is not observable right now (metric line
/// absent on an image without the reload task, or unparseable) — the fence
/// treats that as "no reload proven yet".
fn parse_policy_reload_count(metrics_text: &str) -> Option<u64> {
    let line = metrics_text
        .lines()
        .find(|line| line.split_whitespace().next() == Some("kbs_policy_reloads_total"))?;
    line.split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u64>().ok())
}

/// Fetch the Trustee's `/metrics` body once. `None` means the endpoint is
/// unreachable or not serving success right now — the fence treats that
/// as "no proof yet" and keeps polling within its bound.
async fn fetch_policy_metrics_text(probe: &PolicyReloadProbe) -> Option<String> {
    let response = probe.client.get(&probe.metrics_url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.text().await.ok()
}

/// Why the pre-write reload-counter baseline could not be read. The two
/// shapes call for different operator actions, so the fallback WARN names
/// them: an unreachable endpoint may be a network/TLS problem, while a
/// reachable endpoint without the series means the deployed Trustee image
/// predates the reload instrumentation and must be upgraded before the
/// fence can ever prove an in-place publication on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyReloadProbeRead {
    /// `/metrics` served the `kbs_policy_reloads_total` counter.
    Count(u64),
    /// `/metrics` did not answer with success.
    EndpointUnreachable,
    /// `/metrics` answered, but carries no `kbs_policy_reloads_total`
    /// series: the Trustee image exports only the upstream attestation and
    /// auth counters (verified on staging 2026-12-10 via port-forward:
    /// HTTP 200 with `kbs_attestation_*`/`kbs_auth_*` only).
    CounterAbsent,
}

/// One-shot read of the reload counter for the pre-write baseline
/// capture: one GET, the counter parsed from its body.
async fn probe_policy_reload_count(probe: &PolicyReloadProbe) -> PolicyReloadProbeRead {
    let Some(metrics_text) = fetch_policy_metrics_text(probe).await else {
        return PolicyReloadProbeRead::EndpointUnreachable;
    };
    match parse_policy_reload_count(&metrics_text) {
        Some(count) => PolicyReloadProbeRead::Count(count),
        None => PolicyReloadProbeRead::CounterAbsent,
    }
}

/// Outcome of the bounded live policy-reload fence wait (cap#469 D-C).
/// `Proven` = the reload counter advanced past the pre-write baseline AND
/// the served-policy-hash gauge, when present, reads equal to the
/// published hash. The two timeout shapes distinguish the fallback's
/// reason (D6): the counter never advanced, versus it advanced but the
/// served hash never equalled the published body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyReloadFenceOutcome {
    Proven,
    /// The reload counter never advanced past the baseline.
    TimedOutCounterSilent,
    /// The counter advanced but the served-policy-hash gauge never read
    /// equal to the published body (a late kubelet sync reloading the
    /// PREVIOUS body, or a stalled swap).
    TimedOutServedHashMismatch,
}

/// The fallback reason for a fence timeout (D6): one log shape, two
/// causes, so the operator can tell WHICH proof failed.
fn reload_fence_timeout_reason(outcome: Option<PolicyReloadFenceOutcome>) -> &'static str {
    match outcome {
        Some(PolicyReloadFenceOutcome::TimedOutServedHashMismatch) => {
            "reload fence timed out (served policy hash mismatch)"
        }
        _ => "reload fence timed out",
    }
}

/// Wait, bounded, for the live policy-reload fence (cap#469 D-C, D5):
/// the reload counter must advance past the pre-write baseline AND the
/// served-policy-hash gauge — when the Trustee exports it — must read
/// equal to the published hash. The counter requirement STAYS (a
/// hash-only proof would trust a startup-set gauge while the reload task
/// is dead); a missing gauge line (`Absent`, an old Trustee image) keeps
/// byte-for-byte today's counter-only proof. A present-but-different hash
/// keeps waiting until the fence timeout, then the existing fallback
/// roll, `applied` not recorded — that is the ambiguity this closes: a
/// counter advance belonging to a late kubelet sync of the PREVIOUS body
/// no longer stamps this generation applied while the old body serves.
/// One GET per poll (D4): both readers take the same body.
async fn wait_for_trustee_policy_reload(
    probe: &PolicyReloadProbe,
    baseline: u64,
    published_policy_sha256_hex: &str,
) -> PolicyReloadFenceOutcome {
    let start = Instant::now();
    let mut counter_advanced = false;
    loop {
        if let Some(metrics_text) = fetch_policy_metrics_text(probe).await {
            let current = parse_policy_reload_count(&metrics_text);
            let served = parse_served_policy_sha256(&metrics_text, published_policy_sha256_hex);
            if let Some(current) = current
                && current > baseline
            {
                counter_advanced = true;
                // The hash veto (D5): an old Trustee without the gauge
                // (Absent) keeps today's proof; a present line must read
                // the published body's hash.
                if matches!(served, ServedPolicyHash::Absent | ServedPolicyHash::Equal) {
                    return PolicyReloadFenceOutcome::Proven;
                }
            }
        }
        if start.elapsed() >= probe.fence_timeout {
            return if counter_advanced {
                PolicyReloadFenceOutcome::TimedOutServedHashMismatch
            } else {
                PolicyReloadFenceOutcome::TimedOutCounterSilent
            };
        }
        tokio::time::sleep(probe.fence_poll).await;
    }
}

/// Record one fallback to the pod-template roll: the crate's alarm shape
/// (a stable `error_code` log line) plus the process-local counter.
fn record_policy_reload_fallback(reason: &str, generation: i64) {
    KBS_POLICY_RELOAD_FALLBACK_ROLLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tracing::warn!(
        error_code = "kbs_policy_reload_fallback_roll",
        reason,
        policy_generation = generation,
        "live policy-reload fence did not prove the publication; falling back to the Trustee pod-template roll (cap#439 route O2, kbs_policy_reload_fallback_rolls_total +1)"
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::KbsPolicyProvider;
    use chrono::Utc;

    async fn reconcile_policy(
        db: &PgPool,
        config: Option<&KbsPolicyConfig>,
    ) -> Result<(), KbsPolicyError> {
        let client = TEST_KUBE_CLIENT.with(Clone::clone);
        super::reconcile_policy(db, config, &client).await
    }

    #[test]
    fn reconciliation_error_display_redacts_upstream_detail() {
        let db = KbsPolicyReconciliationError::from(KbsPolicyError::Db(sqlx::Error::Protocol(
            "tenant-sensitive database detail".to_string(),
        )));
        assert!(!db.to_string().contains("tenant-sensitive"));

        let kube = KbsPolicyReconciliationError::from(KbsPolicyError::Kube(kube::Error::Api(
            kube::core::Status::failure(
                "tenant-sensitive Kubernetes detail",
                "tenant-sensitive reason",
            )
            .with_code(500)
            .boxed(),
        )));
        assert!(!kube.to_string().contains("tenant-sensitive"));
    }

    #[test]
    fn provider_write_in_flight_classification_covers_only_mutations() {
        // The KBS fence release on a failed publication depends on this
        // classification: a mutating request's outcome can be unknown (it may
        // have reached the API server), while every other failure provably
        // precedes all provider writes and may release the fence.
        assert!(KbsPolicyError::ProviderWriteTimeout.provider_write_may_be_in_flight());
        let write_failure = KbsPolicyError::ProviderWriteFailed(kube::Error::Api(
            kube::core::Status::failure("boom", "reason")
                .with_code(500)
                .boxed(),
        ));
        assert!(write_failure.provider_write_may_be_in_flight());
        let read_failure = KbsPolicyError::Kube(kube::Error::Api(
            kube::core::Status::failure("boom", "reason")
                .with_code(404)
                .boxed(),
        ));
        assert!(!read_failure.provider_write_may_be_in_flight());
        assert!(
            !KbsPolicyError::MissingPolicyKey("data".to_string()).provider_write_may_be_in_flight()
        );
    }

    #[tokio::test]
    async fn rollout_without_policy_annotations_rejects_healthy_deployment() {
        let client = kube::Client::new(
            tower::service_fn(|_: axum::http::Request<kube::client::Body>| async {
                let deployment = serde_json::json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "trustee", "generation": 1},
                    "spec": {
                        "replicas": 1,
                        "selector": {"matchLabels": {"app": "trustee"}},
                        "template": {
                            "metadata": {"labels": {"app": "trustee"}},
                            "spec": {
                                "containers": [{"name": "trustee", "image": "trustee:test"}]
                            }
                        }
                    },
                    "status": {
                        "observedGeneration": 1,
                        "updatedReplicas": 1,
                        "availableReplicas": 1
                    }
                });
                Ok::<_, std::io::Error>(axum::http::Response::new(kube::client::Body::from(
                    serde_json::to_vec(&deployment).unwrap(),
                )))
            }),
            "default",
        );
        let deployments = Api::<Deployment>::namespaced(client, "trustee");
        let desired_hash = "cc".repeat(32);
        let error = wait_for_deployment_policy_generation(
            &deployments,
            "trustee",
            4,
            &desired_hash,
            "publication-token",
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            &error,
            KbsPolicyError::PolicyGenerationConflict {
                existing_generation: None,
                existing_hash: None,
                desired_generation: 4,
                desired_hash: hash,
            } if hash == &desired_hash
        ));
        assert!(
            KbsPolicyReconciliationError::from(error)
                .to_string()
                .contains(&desired_hash)
        );
    }

    fn binding(key: &str) -> KbsOwnerBinding {
        KbsOwnerBinding {
            binding_key: key.to_string(),
            repository: "default".to_string(),
            allowed_tags: vec!["seed-encrypted".to_string(), "seed-sealed".to_string()],
            namespace: "cap-test".to_string(),
            service_account: "cap-test-sa".to_string(),
            tenant_instance_identity_hash: "abc123".to_string(),
        }
    }

    fn tls_binding(key: &str) -> KbsTlsBinding {
        KbsTlsBinding {
            binding_key: key.to_string(),
            repository: "default".to_string(),
            tag: "workload-secret-seed".to_string(),
            image_digest: Some(
                "ghcr.io/test/app@sha256:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
                    .to_string(),
            ),
            init_data_hash: Some(vec![0xab; 32]),
            signer_identity_subject: Some(
                "https://github.com/test/app/.github/workflows/build.yml@refs/heads/main"
                    .to_string(),
            ),
            signer_identity_issuer: Some("https://token.actions.githubusercontent.com".to_string()),
            namespace: "cap-test".to_string(),
            service_account: "cap-test-sa".to_string(),
            tenant_instance_identity_hash: "abc123".to_string(),
        }
    }

    #[test]
    fn replaces_only_owner_bindings_block() {
        let policy = r#"package policy

resource_bindings := {
  "legacy": {"repository": "default"}
}

owner_resource_bindings := {
  "old-owner": {
    "repository": "default"
  }
}

allow if {
  binding := owner_resource_bindings["x"]
}
"#;

        let next = replace_owner_bindings_block(policy, &[binding("new-owner")]).unwrap();
        assert!(next.contains("\"legacy\""));
        assert!(next.contains("\"old-owner\""));
        assert!(next.contains("\"new-owner\""));
        assert!(next.contains("BEGIN CAP MANAGED OWNER BINDINGS"));
        assert!(next.contains("allow if"));
    }

    #[test]
    fn replaces_existing_cap_managed_section() {
        let policy = r#"owner_resource_bindings := {
  "legacy-owner": {
    "repository": "default"
  },
  # BEGIN CAP MANAGED OWNER BINDINGS
  "old-cap-owner": {
    "repository": "default"
  }
  # END CAP MANAGED OWNER BINDINGS
}
"#;

        let next = replace_owner_bindings_block(policy, &[binding("new-cap-owner")]).unwrap();
        assert!(next.contains("\"legacy-owner\""));
        assert!(next.contains("\"new-cap-owner\""));
        assert!(!next.contains("\"old-cap-owner\""));
    }

    #[test]
    fn managed_policy_updates_are_idempotent_and_preserve_unmanaged_bindings() {
        let render = |policy: &str, tls: &[KbsTlsBinding], owners: &[KbsOwnerBinding]| {
            let policy = replace_tls_resource_bindings_block(policy, tls).unwrap();
            replace_owner_bindings_block(&policy, owners).unwrap()
        };
        let policy = r#"package policy
resource_bindings := {"external-tls": {"repository": "default"}}
owner_resource_bindings := {"external-owner": {"repository": "default"}}
"#;
        let empty = render(policy, &[], &[]);
        assert_eq!(render(&empty, &[], &[]), empty);

        let tls = [tls_binding("new-tls")];
        let owners = [binding("new-owner")];
        let populated = render(&empty, &tls, &owners);
        assert_eq!(render(&populated, &tls, &owners), populated);
        assert!(populated.contains("\"new-tls\""));
        assert!(populated.contains("\"new-owner\""));

        let withdrawn = render(&populated, &[], &[]);
        assert_eq!(withdrawn, empty);
        assert!(withdrawn.contains("\"external-tls\""));
        assert!(withdrawn.contains("\"external-owner\""));
    }

    #[test]
    fn replaces_tls_resource_bindings_block() {
        let policy = r#"package policy

resource_bindings := {
  "legacy": {"repository": "default"}
}

owner_resource_bindings := {}
"#;

        let next = replace_tls_resource_bindings_block(policy, &[tls_binding("cap-test-app-tls")])
            .unwrap();
        assert!(next.contains("\"legacy\""));
        assert!(next.contains("\"cap-test-app-tls\""));
        assert!(next.contains("\"allowed_images\": [\"ghcr.io/test/app@sha256:abcd"));
        assert!(next.contains("\"allowed_init_data_hashes\": [\"abababab"));
        assert!(
            next.contains("\"allowed_signer_identity_subjects\": [\"https://github.com/test/app")
        );
        assert!(next.contains(
            "\"allowed_signer_identity_issuers\": [\"https://token.actions.githubusercontent.com\"]"
        ));
        assert!(next.contains("BEGIN CAP MANAGED TLS RESOURCE BINDINGS"));
        assert!(next.contains("owner_resource_bindings := {}"));
    }

    #[test]
    fn tls_splice_targets_the_resource_bindings_line_not_the_owner_suffix() {
        // `resource_bindings := {` is a suffix of
        // `owner_resource_bindings := {`; an unanchored find() splices the
        // owner block (or the wrong span) when the owner map comes first.
        let policy = r#"package policy

owner_resource_bindings := {
  "owner": {"repository": "default"}
}

resource_bindings := {
  "legacy": {"repository": "default"}
}
"#;

        let next = replace_tls_resource_bindings_block(policy, &[tls_binding("cap-tls")]).unwrap();
        // The owner block survives verbatim...
        assert!(
            next.contains(
                "owner_resource_bindings := {\n  \"owner\": {\"repository\": \"default\"}\n}"
            ),
            "owner block must survive the splice verbatim"
        );
        assert!(!next.contains("BEGIN CAP MANAGED OWNER BINDINGS"));
        // ...and nothing is spliced between the owner assignment and the
        // real `resource_bindings := {` line (the old unanchored find()
        // spliced into the owner block and still satisfied bare
        // substring-order assertions).
        let owner_pos = next.find("owner_resource_bindings := {").unwrap();
        let rb_pos = next
            .find("\nresource_bindings := {")
            .map(|index| index + 1)
            .unwrap();
        assert!(
            owner_pos < rb_pos,
            "owner block must come first for the suffix trap"
        );
        assert!(
            !next[owner_pos..rb_pos].contains("BEGIN CAP MANAGED"),
            "no CAP-managed section may land between the owner assignment and the real resource_bindings map"
        );
        // ...and the CAP TLS section lands inside resource_bindings.
        let tls_pos = next
            .find("BEGIN CAP MANAGED TLS RESOURCE BINDINGS")
            .unwrap();
        assert!(rb_pos < tls_pos);
    }

    #[test]
    fn binding_assignment_inside_raw_string_is_ignored() {
        // Rego raw strings (backticks) span lines; a line-start
        // `resource_bindings := {` inside one must not seed the brace
        // matcher. The splice targets the real map, and the raw string
        // content survives untouched.
        let policy = "package policy\n\ndocumentation := `example\nresource_bindings := {\n}`\n\nresource_bindings := {\n  \"legacy\": {\"repository\": \"default\"}\n}\n";

        let next = replace_tls_resource_bindings_block(policy, &[tls_binding("cap-tls")]).unwrap();
        assert!(
            next.contains("documentation := `example\nresource_bindings := {\n}`"),
            "raw string must survive verbatim"
        );
        assert!(next.contains("\"legacy\""));
        assert!(next.contains("\"cap-tls\""));
        let doc_pos = next.find("documentation := ").unwrap();
        let tls_pos = next
            .find("BEGIN CAP MANAGED TLS RESOURCE BINDINGS")
            .unwrap();
        let real_rb_pos = next.rfind("\nresource_bindings := {").unwrap();
        assert!(
            real_rb_pos < tls_pos,
            "CAP section must land inside the real map, not the raw string"
        );
        assert!(doc_pos < real_rb_pos);
        // The generated binding key appears exactly once: inside the real
        // map, never spliced into the raw string.
        assert_eq!(next.matches("\"cap-tls\"").count(), 1);
    }

    #[test]
    fn managed_marker_inside_raw_string_is_not_a_splice_point() {
        // Whole-line BEGIN/END markers inside a multi-line raw string value
        // in the block body are string content, not splice points; the
        // existing real managed section is what gets replaced.
        let policy = "owner_resource_bindings := {\n  \"legacy\": {\"repository\": \"default\"},\n  \"doc\": `see\n# BEGIN CAP MANAGED OWNER BINDINGS\n# END CAP MANAGED OWNER BINDINGS\nhere`,\n  # BEGIN CAP MANAGED OWNER BINDINGS\n  \"old-cap\": {\"repository\": \"default\"}\n  # END CAP MANAGED OWNER BINDINGS\n}\n";

        let next = replace_owner_bindings_block(policy, &[binding("new-owner")]).unwrap();
        // The real managed section is replaced...
        assert!(next.contains("\"new-owner\""));
        assert!(!next.contains("\"old-cap\""));
        // ...and the raw-string documentation survives verbatim (its
        // marker-shaped lines are string content and stay as text).
        assert!(next.contains("\"doc\": `see"));
        assert!(next.contains("here`"));
        // Exactly one splice happened: the fresh section's END marker is
        // followed by the map's real closing content, not the old section.
        let fresh_end = next.find("here`").unwrap();
        let old_section_probe = "\"repository\": \"default\"\n  }".to_string();
        assert!(
            !next[fresh_end..].contains(&old_section_probe),
            "the old managed section after the raw string must be gone"
        );
    }

    #[test]
    fn braces_inside_raw_string_do_not_close_the_block() {
        // A `}` inside a raw string value must not terminate the map; the
        // splice keeps the entry and the block boundary is the real brace.
        let policy = "resource_bindings := {\n  \"legacy\": {\"repository\": \"default\"},\n  \"doc\": `template with } and { inside`\n}\n";

        let next = replace_tls_resource_bindings_block(policy, &[tls_binding("cap-tls")]).unwrap();
        assert!(next.contains("\"doc\": `template with } and { inside`"));
        assert!(next.contains("\"legacy\""));
        assert!(next.contains("BEGIN CAP MANAGED TLS RESOURCE BINDINGS"));
        // The closing brace of the map is the real one, after the raw string.
        let doc_pos = next.find("\"doc\"").unwrap();
        let tls_pos = next
            .find("BEGIN CAP MANAGED TLS RESOURCE BINDINGS")
            .unwrap();
        assert!(doc_pos < tls_pos);
    }

    #[test]
    fn duplicate_real_assignments_fail_closed() {
        // Two real (line-start, code) `resource_bindings := {` assignments
        // are an ambiguous splice target; first-match must not silently win.
        let policy = "package policy\n\nresource_bindings := {\n  \"first\": {\"repository\": \"default\"}\n}\n\nresource_bindings := {\n  \"second\": {\"repository\": \"default\"}\n}\n";

        let err =
            replace_tls_resource_bindings_block(policy, &[tls_binding("cap-tls")]).unwrap_err();
        assert!(matches!(err, KbsPolicyError::MalformedManagedMarkers(_)));
    }

    #[test]
    fn marker_embedded_mid_line_is_not_a_splice_point() {
        // A marker string quoted inside a policy value or trailing a comment
        // must not be treated as the managed block; only whole-line markers
        // are splice points.
        let policy = r#"package policy

owner_resource_bindings := {
  "legacy": {"repository": "default"},
  # note: see also # BEGIN CAP MANAGED OWNER BINDINGS elsewhere
  "doc": "the string # END CAP MANAGED OWNER BINDINGS is documented"
}
"#;

        let next = replace_owner_bindings_block(policy, &[binding("new-owner")]).unwrap();
        // The legacy entries and embedded marker texts survive; the fresh CAP
        // section is inserted (no whole-line markers existed to replace).
        assert!(next.contains("\"legacy\""));
        assert!(next.contains("\"doc\""));
        assert!(next.contains("see also # BEGIN CAP MANAGED OWNER BINDINGS elsewhere"));
        assert!(next.contains("\"new-owner\""));
    }

    #[test]
    fn duplicate_whole_line_markers_fail_closed() {
        let policy = r#"owner_resource_bindings := {
  # BEGIN CAP MANAGED OWNER BINDINGS
  "first": {"repository": "default"}
  # END CAP MANAGED OWNER BINDINGS
  # BEGIN CAP MANAGED OWNER BINDINGS
  "second": {"repository": "default"}
  # END CAP MANAGED OWNER BINDINGS
}
"#;

        let err = replace_owner_bindings_block(policy, &[binding("new-owner")]).unwrap_err();
        assert!(matches!(err, KbsPolicyError::MalformedManagedMarkers(_)));
    }

    #[test]
    fn end_marker_without_begin_fails_closed() {
        let policy = r#"owner_resource_bindings := {
  "legacy": {"repository": "default"},
  # END CAP MANAGED OWNER BINDINGS
}
"#;

        let err = replace_owner_bindings_block(policy, &[binding("new-owner")]).unwrap_err();
        assert!(matches!(err, KbsPolicyError::MalformedManagedMarkers(_)));
    }

    #[test]
    fn binding_assignment_embedded_in_string_is_ignored() {
        // The assignment marker quoted inside a value must not seed the
        // brace matcher; the real line-start assignment is the splice target.
        let policy = r#"package policy

owner_resource_bindings := {
  "doc": "resource_bindings := { is documented"
}

resource_bindings := {
  "legacy": {"repository": "default"}
}
"#;

        let next = replace_tls_resource_bindings_block(policy, &[tls_binding("cap-tls")]).unwrap();
        assert!(next.contains("\"doc\""));
        assert!(next.contains("\"legacy\""));
        assert!(next.contains("\"cap-tls\""));
        // Exactly one real assignment line each, still intact (the third
        // substring match is the doc string, the owner line doubles as a
        // resource_bindings substring match).
        assert_eq!(next.matches("resource_bindings := {").count(), 3);
        assert_eq!(next.matches("owner_resource_bindings := {").count(), 1);
    }

    fn test_signed_policy_artifact(
        descriptor_hash_byte: &str,
        payload_bytes: usize,
    ) -> crate::signing_service::SignedPolicyArtifact {
        crate::signing_service::SignedPolicyArtifact {
            metadata: crate::signing_service::PolicyMetadata {
                app_id: "22222222-2222-2222-2222-222222222222".to_string(),
                deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
                descriptor_core_hash: descriptor_hash_byte.repeat(32),
                descriptor_signing_pubkey: "bb".repeat(32),
                platform_release_version: "platform-2026.04".to_string(),
                policy_template_id: "trustee-resource-policy-v1".to_string(),
                policy_template_sha256: "cc".repeat(32),
                agent_policy_sha256: "11".repeat(32),
                genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
                signed_at: "2026-04-01T12:30:00+00:00".to_string(),
                key_id: "policy-test-key-v1".to_string(),
            },
            rego_text: format!("package policy\n\n# {}\n", "x".repeat(payload_bytes)),
            rego_sha256: "dd".repeat(32),
            agent_policy_text: format!(
                "package agent_policy\n\n# {}\ndefault CreateContainerRequest := true\n",
                "y".repeat(payload_bytes)
            ),
            agent_policy_sha256: "11".repeat(32),
            signature: "ee".repeat(64),
            verify_pubkey_b64: "ZmFrZS1wdWJrZXk=".to_string(),
            org_keyring: None,
        }
    }

    fn signed_policy_candidate(
        artifact: crate::signing_service::SignedPolicyArtifact,
        required: bool,
    ) -> SignedPolicyArtifactCandidate {
        SignedPolicyArtifactCandidate { artifact, required }
    }

    #[test]
    fn signed_policy_artifact_body_is_authoritative_envelope() {
        let artifact = crate::signing_service::SignedPolicyArtifact {
            metadata: crate::signing_service::PolicyMetadata {
                app_id: "22222222-2222-2222-2222-222222222222".to_string(),
                deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
                descriptor_core_hash: "aa".repeat(32),
                descriptor_signing_pubkey: "bb".repeat(32),
                platform_release_version: "platform-2026.04".to_string(),
                policy_template_id: "trustee-resource-policy-v1".to_string(),
                policy_template_sha256: "cc".repeat(32),
                agent_policy_sha256: "11".repeat(32),
                genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
                signed_at: "2026-04-01T12:30:00+00:00".to_string(),
                key_id: "policy-test-key-v1".to_string(),
            },
            rego_text: "package policy\n\ndefault allow := false\n".to_string(),
            rego_sha256: "dd".repeat(32),
            agent_policy_text: "package agent_policy\n\ndefault CreateContainerRequest := true\n"
                .to_string(),
            agent_policy_sha256: "11".repeat(32),
            signature: "ee".repeat(64),
            verify_pubkey_b64: "ZmFrZS1wdWJrZXk=".to_string(),
            org_keyring: None,
        };

        let body = signed_policy_artifact_policy_body(std::slice::from_ref(&artifact)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["schema_version"], "enclava-signed-policy-set-v2");
        let compact = &parsed["artifacts"][0];
        assert_eq!(compact["rego_text"], artifact.rego_text);
        assert_eq!(
            compact["metadata"]["policy_template_id"],
            artifact.metadata.policy_template_id
        );
        assert!(compact.get("agent_policy_text").is_none());
        assert!(!body.contains("BEGIN CAP MANAGED"));
    }

    #[test]
    fn artifact_rego_gate_rejects_envelopes_and_packageless_text() {
        let artifact = test_signed_policy_artifact("aa", 16);
        let set_body = signed_policy_artifact_policy_body(std::slice::from_ref(&artifact)).unwrap();
        let artifact_body = serde_json::to_string(&artifact).unwrap();

        assert!(!artifact_rego_is_publishable(&set_body));
        assert!(!artifact_rego_is_publishable(&artifact_body));
        assert!(!artifact_rego_is_publishable(""));
        assert!(!artifact_rego_is_publishable(
            "# only a comment, no package\n"
        ));
        assert!(artifact_rego_is_publishable(&artifact.rego_text));
        assert!(artifact_rego_is_publishable(
            "# leading comment\n\npackage other\n\ndefault deny := true\n"
        ));
    }

    #[tokio::test]
    async fn quarantine_withdraws_unpublishable_artifact_and_marks_its_deploy() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_quarantine_rego").await;
        let (_org_id, app_id) = insert_test_app(&pool, "running").await;
        let deploy_id = Uuid::new_v4();
        let created_at = Utc::now();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, created_at)
             VALUES ($1, (SELECT org_id FROM apps WHERE id = $2), $2, 'healthy'::deploy_status_enum, '{}'::jsonb, $3)",
        )
        .bind(deploy_id)
        .bind(app_id)
        .bind(created_at)
        .execute(&pool)
        .await
        .expect("insert quarantine test deployment");

        // The corruption class: rego_text holding the published body itself.
        let mut healthy = test_signed_policy_artifact("aa", 16);
        healthy.metadata.app_id = app_id.to_string();
        healthy.metadata.deploy_id = deploy_id.to_string();
        let corrupt_deploy_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, created_at)
             VALUES ($1, (SELECT org_id FROM apps WHERE id = $2), $2, 'healthy'::deploy_status_enum, '{}'::jsonb, $3)",
        )
        .bind(corrupt_deploy_id)
        .bind(app_id)
        .bind(created_at)
        .execute(&pool)
        .await
        .expect("insert corrupt artifact test deployment");
        let mut corrupt = test_signed_policy_artifact("bb", 16);
        corrupt.metadata.app_id = app_id.to_string();
        corrupt.metadata.deploy_id = corrupt_deploy_id.to_string();
        let corrupt_body = signed_policy_artifact_policy_body(std::slice::from_ref(&healthy))
            .expect("compose corrupt rego_text");
        corrupt.rego_text = corrupt_body;
        for artifact in [&healthy, &corrupt] {
            sqlx::query(
                "INSERT INTO workload_artifacts (
                     descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                     descriptor_signature, descriptor_signing_key_id,
                     org_keyring_payload, org_keyring_signature, signed_policy_artifact
                 ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key', '{}'::jsonb, $5, $6)",
            )
            .bind(hex::decode(&artifact.metadata.descriptor_core_hash).unwrap())
            .bind(
                artifact
                    .metadata
                    .app_id
                    .parse::<Uuid>()
                    .expect("fixture app id"),
            )
            .bind(
                artifact
                    .metadata
                    .deploy_id
                    .parse::<Uuid>()
                    .expect("fixture deploy id"),
            )
            .bind(vec![1u8; 64])
            .bind(vec![2u8; 64])
            .bind(serde_json::to_value(artifact).unwrap())
            .execute(&pool)
            .await
            .expect("insert quarantine test artifact");
        }

        let candidates = vec![
            signed_policy_candidate(healthy.clone(), true),
            signed_policy_candidate(corrupt.clone(), true),
        ];
        let publishable = quarantine_unpublishable_candidates(&pool, candidates)
            .await
            .expect("quarantine candidates");
        assert_eq!(publishable.len(), 1);
        assert_eq!(
            publishable[0].artifact.metadata.descriptor_core_hash,
            healthy.metadata.descriptor_core_hash
        );

        // The corrupt hash is refused on every later selection path.
        let hash = hex::decode(&corrupt.metadata.descriptor_core_hash).unwrap();
        let withdrawn: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM withdrawn_signer_artifacts WHERE descriptor_core_hash = $1",
        )
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .expect("query withdrawal row");
        assert_eq!(withdrawn.0, 1);

        // The owning deploy carries the clear error.
        let (error_message,): (String,) =
            sqlx::query_as("SELECT error_message FROM deployments WHERE id = $1")
                .bind(corrupt_deploy_id)
                .fetch_one(&pool)
                .await
                .expect("query deploy error message");
        assert!(
            error_message.contains("rego_text is not Rego"),
            "{error_message}"
        );

        crate::test_support::drop_isolated_database("cap_quarantine_rego", pool).await;
    }

    #[test]
    fn signed_policy_body_preserves_persisted_org_keyring_order() {
        let mut artifact = test_signed_policy_artifact("aa", 16);
        artifact.org_keyring = Some(
            serde_json::from_str(
                r#"{"bravo":{"bb":[null,{"cc":3,"a":4}],"a":2},"alpha":2,"zeta":1}"#,
            )
            .unwrap(),
        );

        let ordered_keyring =
            serde_json::to_string(&PostgresJsonb(artifact.org_keyring.as_ref().unwrap())).unwrap();
        let body = signed_policy_artifact_policy_body(&[artifact]).unwrap();

        assert_eq!(
            ordered_keyring,
            r#"{"zeta":1,"alpha":2,"bravo":{"a":2,"bb":[null,{"a":4,"cc":3}]}}"#
        );
        assert!(body.contains(&format!(r#""org_keyring":{ordered_keyring}"#)));
    }

    #[test]
    fn multiple_signed_policy_artifacts_are_written_as_policy_set() {
        let artifact = crate::signing_service::SignedPolicyArtifact {
            metadata: crate::signing_service::PolicyMetadata {
                app_id: "22222222-2222-2222-2222-222222222222".to_string(),
                deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
                descriptor_core_hash: "aa".repeat(32),
                descriptor_signing_pubkey: "bb".repeat(32),
                platform_release_version: "platform-2026.04".to_string(),
                policy_template_id: "trustee-resource-policy-v1".to_string(),
                policy_template_sha256: "cc".repeat(32),
                agent_policy_sha256: "11".repeat(32),
                genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
                signed_at: "2026-04-01T12:30:00+00:00".to_string(),
                key_id: "policy-test-key-v1".to_string(),
            },
            rego_text: "package policy\n\ndefault allow := false\n".to_string(),
            rego_sha256: "dd".repeat(32),
            agent_policy_text: "package agent_policy\n\ndefault CreateContainerRequest := true\n"
                .to_string(),
            agent_policy_sha256: "11".repeat(32),
            signature: "ee".repeat(64),
            verify_pubkey_b64: "ZmFrZS1wdWJrZXk=".to_string(),
            org_keyring: None,
        };

        let body =
            signed_policy_artifact_policy_body(&[artifact.clone(), artifact.clone()]).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert_eq!(parsed["schema_version"], "enclava-signed-policy-set-v2");
        assert_eq!(parsed["artifacts"].as_array().unwrap().len(), 2);
        assert!(is_signed_policy_artifact_body(&body));
    }

    #[test]
    fn signed_policy_selection_prefers_first_artifact_and_dedupes_by_descriptor_hash() {
        let current = test_signed_policy_artifact("aa", 16);
        let duplicate_old = test_signed_policy_artifact("aa", 4096);
        let recent_other = test_signed_policy_artifact("bb", 16);

        let selected = select_signed_policy_artifacts_for_policy_body(
            vec![
                signed_policy_candidate(current.clone(), true),
                signed_policy_candidate(duplicate_old, false),
                signed_policy_candidate(recent_other.clone(), false),
            ],
            usize::MAX,
        )
        .unwrap();

        assert_eq!(selected, vec![current, recent_other]);
    }

    #[test]
    fn signed_policy_selection_keeps_artifacts_without_global_retention_cap() {
        let current = test_signed_policy_artifact("aa", 16);
        let recent_one = test_signed_policy_artifact("bb", 16);
        let recent_two = test_signed_policy_artifact("cc", 16);

        let selected = select_signed_policy_artifacts_for_policy_body(
            vec![
                signed_policy_candidate(current.clone(), true),
                signed_policy_candidate(recent_one.clone(), true),
                signed_policy_candidate(recent_two.clone(), true),
            ],
            usize::MAX,
        )
        .unwrap();

        assert_eq!(selected, vec![current, recent_one, recent_two]);
    }

    #[test]
    fn signed_policy_selection_prunes_old_artifacts_to_byte_budget() {
        let current = test_signed_policy_artifact("aa", 128);
        let old = test_signed_policy_artifact("bb", 4096);
        let current_body_len = signed_policy_artifact_policy_body(std::slice::from_ref(&current))
            .unwrap()
            .len();

        let selected = select_signed_policy_artifacts_for_policy_body(
            vec![
                signed_policy_candidate(current.clone(), true),
                signed_policy_candidate(old, false),
            ],
            current_body_len + 32,
        )
        .unwrap();

        assert_eq!(selected, vec![current]);
        let selected_body = signed_policy_artifact_policy_body(&selected).unwrap();
        assert!(selected_body.len() <= current_body_len + 32);
    }

    #[test]
    fn signed_policy_selection_fails_if_required_artifact_exceeds_budget() {
        let current = test_signed_policy_artifact("aa", 128);

        let err = select_signed_policy_artifacts_for_policy_body(
            vec![signed_policy_candidate(current, true)],
            1,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            KbsPolicyError::SignedPolicyBudgetExceeded {
                required_artifacts: 1,
                max_policy_bytes: 1,
                ..
            }
        ));
    }

    #[test]
    fn signed_policy_budget_exceeded_maps_to_its_own_public_code() {
        // cap#220: the bounded code that migration 0082, the public-code
        // allowlist, and the error emitter all pin must stay mapped through
        // the type -- the tests writing the string literal themselves would
        // not notice this arm collapsing back to `kbs_policy_error`.
        let err = KbsPolicyError::SignedPolicyBudgetExceeded {
            required_artifacts: 2,
            policy_bytes: 2048,
            max_policy_bytes: 1024,
        };
        assert_eq!(err.public_code(), "signed_policy_budget_exceeded");
        assert_eq!(
            KbsPolicyError::NotConfigured.public_code(),
            "kbs_policy_error"
        );
    }

    #[test]
    fn empty_v2_policy_set_is_a_signed_fail_closed_body() {
        let body = signed_policy_artifact_policy_body(&[]).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["schema_version"], SIGNED_POLICY_SET_SCHEMA_VERSION);
        assert_eq!(parsed["artifacts"], serde_json::json!([]));
        assert!(is_signed_policy_artifact_body(&body));
    }

    #[test]
    fn stale_signed_configmap_is_distinct_from_legacy_policy_without_db_history() {
        let stale_v1 = serde_json::json!({
            "schema_version": SIGNED_POLICY_SET_SCHEMA_VERSION_V1,
            "artifacts": [{"stale": true}],
        })
        .to_string();
        let stale_v2 = serde_json::json!({
            "schema_version": SIGNED_POLICY_SET_SCHEMA_VERSION,
            "artifacts": [],
        })
        .to_string();
        assert!(is_signed_policy_artifact_body(&stale_v1));
        assert!(is_signed_policy_artifact_body(&stale_v2));
        assert!(!is_signed_policy_artifact_body(
            "package policy\nresource_bindings := {}\nowner_resource_bindings := {}"
        ));
    }

    #[test]
    fn policy_generation_decisions_are_monotonic_and_content_bound() {
        assert_eq!(
            generation_decision(None, None, 3, &"aa".repeat(32), false).unwrap(),
            GenerationDecision::Replace
        );
        assert_eq!(
            generation_decision(
                Some((4, &"bb".repeat(32))),
                Some(&"bb".repeat(32)),
                3,
                &"aa".repeat(32),
                false,
            )
            .unwrap(),
            GenerationDecision::Superseded
        );
        assert_eq!(
            generation_decision(
                Some((4, &"bb".repeat(32))),
                Some(&"bb".repeat(32)),
                1,
                &"aa".repeat(32),
                true,
            )
            .unwrap(),
            GenerationDecision::Replace,
            "durable no-history bootstrap replaces a stale prior-cluster generation"
        );
        assert_eq!(
            generation_decision(
                Some((1, &"bb".repeat(32))),
                Some(&"bb".repeat(32)),
                1,
                &"aa".repeat(32),
                true,
            )
            .unwrap(),
            GenerationDecision::Replace,
            "reset bootstrap replaces an equal generation from a retired database"
        );
        let conflict = generation_decision(
            Some((3, &"bb".repeat(32))),
            Some(&"bb".repeat(32)),
            3,
            &"aa".repeat(32),
            false,
        )
        .unwrap_err();
        assert!(matches!(
            conflict,
            KbsPolicyError::PolicyGenerationConflict {
                existing_generation: Some(3),
                desired_generation: 3,
                ..
            }
        ));
        let message = conflict.to_string();
        assert!(
            message.contains(&"bb".repeat(32)),
            "conflict names the annotated hash: {message}"
        );
        assert!(
            message.contains(&"aa".repeat(32)),
            "conflict names the desired hash: {message}"
        );
        assert_eq!(
            generation_decision(
                Some((3, &"aa".repeat(32))),
                Some(&"bb".repeat(32)),
                3,
                &"aa".repeat(32),
                false,
            )
            .unwrap(),
            GenerationDecision::Replace,
            "a stale content-only overwrite is repaired under the durable hash"
        );
    }

    #[tokio::test]
    async fn signed_policy_bootstrap_generation_is_atomic_and_idempotent() {
        let pool = crate::test_support::database_test_pool().await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0,
                    configmap_generation = 0,
                    applied_generation = 0,
                    configmap_policy_sha256 = NULL,
                    applied_policy_sha256 = NULL,
                    configmap_resource_version = NULL
              WHERE singleton",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(
            enqueue_signed_policy_bootstrap_if_idle(&mut tx)
                .await
                .unwrap()
        );
        assert!(
            !enqueue_signed_policy_bootstrap_if_idle(&mut tx)
                .await
                .unwrap()
        );
        let desired: i64 = sqlx::query_scalar(
            "SELECT desired_generation
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(desired, 1);
        tx.rollback().await.unwrap();
    }

    /// A stateful in-memory Kubernetes stand-in for the signed-policy
    /// reconciler: serves ConfigMap get/replace and Deployment get/replace,
    /// advancing resourceVersion on every write like a real API server. The
    /// state is shared between the client and the handle so the test can
    /// assert on what the reconciler actually wrote.
    #[derive(Clone, Default)]
    struct FakeKubeInner {
        configmap: Option<ConfigMap>,
        deployment: Option<Deployment>,
        next_resource_version: u64,
        configmap_writes: usize,
        /// Every Deployment write is a pod-template change, i.e. a Trustee roll.
        deployment_writes: usize,
        /// Answer every PUT with a 500, as an API server that may or may not
        /// have persisted the write.
        fail_writes: bool,
        /// Answer only Deployment PUTs with a 500, so a test can let the
        /// ConfigMap publication land while the fallback pod-template roll
        /// cannot.
        fail_deployment_writes: bool,
        /// Deployment PUTs rejected by `fail_deployment_writes`.
        deployment_write_failures: usize,
        /// JSON patches sent to the ConfigMap — the Proven arm's record —
        /// whether the fake applied or refused them. Kept apart from
        /// `configmap_writes`, which counts PUTs only.
        configmap_proven_patches: usize,
        /// Answer every ConfigMap PATCH — the Proven arm's record — with this
        /// status code instead of applying it, as an API server answers 403
        /// where the Role lacks `patch`. The patch is still counted.
        refuse_proven_patches_with: Option<u16>,
    }

    #[derive(Clone)]
    struct FakeKubeState(std::sync::Arc<tokio::sync::Mutex<FakeKubeInner>>);

    impl FakeKubeState {
        fn new() -> Self {
            Self(std::sync::Arc::new(tokio::sync::Mutex::new(
                FakeKubeInner {
                    configmap: Some(ConfigMap {
                        metadata: kube::core::ObjectMeta {
                            name: Some("resource-policy".to_string()),
                            resource_version: Some("1".to_string()),
                            ..Default::default()
                        },
                        data: Some(BTreeMap::from([(
                            "resource-policy".to_string(),
                            "package policy\nresource_bindings := {}\nowner_resource_bindings := {}\ndefault allow := false\n".to_string(),
                        )])),
                        ..Default::default()
                    }),
                    deployment: Some(Deployment {
                        metadata: kube::core::ObjectMeta {
                            name: Some("trustee".to_string()),
                            resource_version: Some("1".to_string()),
                            generation: Some(1),
                            ..Default::default()
                        },
                        spec: Some(k8s_openapi::api::apps::v1::DeploymentSpec {
                            replicas: Some(1),
                            selector:
                                k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector {
                                    match_labels: Some(BTreeMap::from([(
                                        "app".to_string(),
                                        "trustee".to_string(),
                                    )])),
                                    ..Default::default()
                                },
                            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                                metadata: Some(kube::core::ObjectMeta {
                                    labels: Some(BTreeMap::from([(
                                        "app".to_string(),
                                        "trustee".to_string(),
                                    )])),
                                    ..Default::default()
                                }),
                                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                                    containers: vec![k8s_openapi::api::core::v1::Container {
                                        name: "trustee".to_string(),
                                        image: Some("trustee:test".to_string()),
                                        ..Default::default()
                                    }],
                                    ..Default::default()
                                }),
                            },
                            ..Default::default()
                        }),
                        status: Some(k8s_openapi::api::apps::v1::DeploymentStatus {
                            observed_generation: Some(1),
                            replicas: Some(1),
                            updated_replicas: Some(1),
                            available_replicas: Some(1),
                            ..Default::default()
                        }),
                    }),
                    next_resource_version: 2,
                    ..Default::default()
                },
            )))
        }

        fn client(&self) -> kube::Client {
            let state = self.0.clone();
            kube::Client::new(
                tower::service_fn(move |request: axum::http::Request<kube::client::Body>| {
                    let state = state.clone();
                    async move {
                        let mut state = state.lock().await;
                        let (method, path) =
                            (request.method().clone(), request.uri().path().to_string());
                        use http_body_util::BodyExt;
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .map_err(std::io::Error::other)?
                            .to_bytes();
                        let is_configmap = path.contains("/configmaps/");
                        let is_deployment = path.contains("/deployments/");
                        let resource_version = state.next_resource_version.to_string();
                        let response_json: serde_json::Value = if method == axum::http::Method::GET
                        {
                            if is_configmap {
                                serde_json::to_value(state.configmap.clone().unwrap_or_default())
                                    .map_err(std::io::Error::other)?
                            } else if is_deployment {
                                serde_json::to_value(state.deployment.clone().unwrap_or_default())
                                    .map_err(std::io::Error::other)?
                            } else {
                                unreachable!("unexpected GET {path}")
                            }
                        } else if method == axum::http::Method::PATCH {
                            // A JSON patch, as the API server applies it: either
                            // the whole patch lands on a copy of the live object
                            // or none of it does — a failed `test` answers 422
                            // and leaves the stored object untouched.
                            assert!(is_configmap, "unexpected PATCH {path}");
                            let patch: json_patch::Patch =
                                serde_json::from_slice(&body).map_err(std::io::Error::other)?;
                            state.configmap_proven_patches += 1;
                            if let Some(code) = state.refuse_proven_patches_with {
                                return Ok::<_, std::io::Error>(
                                    axum::http::Response::builder()
                                        .status(code)
                                        .body(kube::client::Body::from(
                                            serde_json::to_vec(&serde_json::json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "message": "fake patch refusal",
                                                "reason": "Forbidden",
                                                "code": code,
                                            }))
                                            .unwrap(),
                                        ))
                                        .unwrap(),
                                );
                            }
                            let mut document =
                                serde_json::to_value(state.configmap.clone().unwrap_or_default())
                                    .map_err(std::io::Error::other)?;
                            if let Err(error) = json_patch::patch(&mut document, &patch) {
                                return Ok::<_, std::io::Error>(
                                    axum::http::Response::builder()
                                        .status(422)
                                        .body(kube::client::Body::from(
                                            serde_json::to_vec(&serde_json::json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "message": error.to_string(),
                                                "reason": "Invalid",
                                                "code": 422,
                                            }))
                                            .unwrap(),
                                        ))
                                        .unwrap(),
                                );
                            }
                            document["metadata"]["resourceVersion"] =
                                serde_json::json!(resource_version);
                            state.next_resource_version += 1;
                            let updated: ConfigMap = serde_json::from_value(document.clone())
                                .map_err(std::io::Error::other)?;
                            state.configmap = Some(updated);
                            document
                        } else if method == axum::http::Method::PUT {
                            let mut value: serde_json::Value =
                                serde_json::from_slice(&body).map_err(std::io::Error::other)?;
                            // Optimistic concurrency like a real API server: a
                            // write carrying a stale resourceVersion conflicts.
                            let live_version = if is_configmap {
                                state
                                    .configmap
                                    .as_ref()
                                    .and_then(|object| object.metadata.resource_version.clone())
                            } else {
                                state
                                    .deployment
                                    .as_ref()
                                    .and_then(|object| object.metadata.resource_version.clone())
                            };
                            let stale = value["metadata"]["resourceVersion"].as_str()
                                != live_version.as_deref();
                            if state.fail_writes
                                || (state.fail_deployment_writes && is_deployment)
                                || stale
                            {
                                let code = if state.fail_writes {
                                    500
                                } else if state.fail_deployment_writes && is_deployment {
                                    state.deployment_write_failures += 1;
                                    500
                                } else {
                                    409
                                };
                                return Ok::<_, std::io::Error>(
                                    axum::http::Response::builder()
                                        .status(code)
                                        .body(kube::client::Body::from(
                                            serde_json::to_vec(&serde_json::json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "message": "fake write rejection",
                                                "reason": if code == 409 { "Conflict" } else { "InternalError" },
                                                "code": code,
                                            }))
                                            .unwrap(),
                                        ))
                                        .unwrap(),
                                );
                            }
                            if is_configmap {
                                state.configmap_writes += 1;
                            } else if is_deployment {
                                state.deployment_writes += 1;
                            }
                            value["metadata"]["resourceVersion"] =
                                serde_json::json!(resource_version);
                            state.next_resource_version += 1;
                            if is_configmap {
                                let updated: ConfigMap = serde_json::from_value(value.clone())
                                    .map_err(std::io::Error::other)?;
                                state.configmap = Some(updated);
                            } else if is_deployment {
                                let mut updated: Deployment = serde_json::from_value(value.clone())
                                    .map_err(std::io::Error::other)?;
                                // The fake API server reports the rollout done
                                // immediately: observedGeneration catches up to
                                // metadata.generation and every replica is
                                // updated and available.
                                let generation = updated.metadata.generation.unwrap_or(1);
                                updated.status =
                                    Some(k8s_openapi::api::apps::v1::DeploymentStatus {
                                        observed_generation: Some(generation),
                                        replicas: Some(1),
                                        updated_replicas: Some(1),
                                        available_replicas: Some(1),
                                        ..Default::default()
                                    });
                                state.deployment = Some(updated);
                            } else {
                                unreachable!("unexpected PUT {path}")
                            }
                            value
                        } else {
                            unreachable!("unexpected {method} {path}")
                        };
                        Ok::<_, std::io::Error>(
                            axum::http::Response::builder()
                                .status(200)
                                .body(kube::client::Body::from(
                                    serde_json::to_vec(&response_json).unwrap(),
                                ))
                                .unwrap(),
                        )
                    }
                }),
                "default",
            )
        }

        /// (generation, sha256, publication token) annotated on the ConfigMap.
        async fn configmap_publication(&self) -> (String, String, String) {
            let state = self.0.lock().await;
            publication_annotations(
                state
                    .configmap
                    .as_ref()
                    .and_then(|configmap| configmap.metadata.annotations.as_ref()),
            )
        }

        /// (generation, sha256, publication token) on the Trustee pod template.
        async fn template_publication(&self) -> (String, String, String) {
            let state = self.0.lock().await;
            publication_annotations(
                state
                    .deployment
                    .as_ref()
                    .and_then(|deployment| deployment.spec.as_ref())
                    .and_then(|spec| spec.template.metadata.as_ref())
                    .and_then(|metadata| metadata.annotations.as_ref()),
            )
        }

        async fn trustee_rolls(&self) -> usize {
            self.0.lock().await.deployment_writes
        }

        async fn configmap_writes(&self) -> usize {
            self.0.lock().await.configmap_writes
        }

        /// JSON patches the reconciler sent to the ConfigMap.
        async fn configmap_proven_patches(&self) -> usize {
            self.0.lock().await.configmap_proven_patches
        }

        /// The remembered proof on the ConfigMap, as annotated:
        /// (proven sha256, proven generation).
        async fn configmap_proven_reload(&self) -> Option<(String, String)> {
            let state = self.0.lock().await;
            let annotations = state
                .configmap
                .as_ref()
                .and_then(|configmap| configmap.metadata.annotations.as_ref())?;
            Some((
                annotations.get(POLICY_PROVEN_SHA256_ANNOTATION)?.clone(),
                annotations
                    .get(POLICY_PROVEN_GENERATION_ANNOTATION)?
                    .clone(),
            ))
        }

        /// Leave the remembered proof by hand, as a previous publication's
        /// Proven arm would have.
        async fn annotate_proven_reload(&self, sha256: &str, generation: i64) {
            let mut state = self.0.lock().await;
            let annotations = state
                .configmap
                .as_mut()
                .expect("a stored ConfigMap")
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new);
            annotations.insert(
                POLICY_PROVEN_SHA256_ANNOTATION.to_string(),
                sha256.to_string(),
            );
            annotations.insert(
                POLICY_PROVEN_GENERATION_ANNOTATION.to_string(),
                generation.to_string(),
            );
        }

        /// A superseding writer rewrites the ConfigMap's publication token —
        /// and, like the API server, its resourceVersion — while a fence
        /// waits.
        async fn rewrite_configmap_publication_token(&self, token: &str) {
            let mut state = self.0.lock().await;
            let resource_version = state.next_resource_version.to_string();
            state.next_resource_version += 1;
            let configmap = state.configmap.as_mut().expect("a stored ConfigMap");
            configmap
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(
                    POLICY_PUBLICATION_TOKEN_ANNOTATION.to_string(),
                    token.to_string(),
                );
            configmap.metadata.resource_version = Some(resource_version);
        }

        /// A stale legacy writer changes only the policy data and leaves
        /// every annotation as it was.
        async fn overwrite_configmap_policy_body(&self, policy: &str) {
            let mut state = self.0.lock().await;
            let resource_version = state.next_resource_version.to_string();
            state.next_resource_version += 1;
            let configmap = state.configmap.as_mut().expect("a stored ConfigMap");
            configmap
                .data
                .get_or_insert_with(BTreeMap::new)
                .insert("resource-policy".to_string(), policy.to_string());
            configmap.metadata.resource_version = Some(resource_version);
        }

        /// A pre-#541 binary's publication (cap#541 hardening): a full-object
        /// PUT of the fetched ConfigMap — the new body, its generation, its
        /// sha256 and a token minted for it — with every annotation that
        /// binary does not write itself carried back unchanged: the two
        /// proven keys included, stale or not.
        async fn legacy_publish_configmap(&self, generation: i64, policy: &str) {
            let mut state = self.0.lock().await;
            let resource_version = state.next_resource_version.to_string();
            state.next_resource_version += 1;
            let configmap = state.configmap.as_mut().expect("a stored ConfigMap");
            configmap
                .data
                .get_or_insert_with(BTreeMap::new)
                .insert("resource-policy".to_string(), policy.to_string());
            let annotations = configmap
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new);
            annotations.insert(
                POLICY_GENERATION_ANNOTATION.to_string(),
                generation.to_string(),
            );
            annotations.insert(POLICY_SHA256_ANNOTATION.to_string(), policy_sha(policy));
            annotations.insert(
                POLICY_PUBLICATION_TOKEN_ANNOTATION.to_string(),
                format!("legacy-{generation}"),
            );
            configmap.metadata.resource_version = Some(resource_version);
            state.configmap_writes += 1;
        }

        async fn configmap_policy(&self) -> Option<String> {
            self.0
                .lock()
                .await
                .configmap
                .as_ref()
                .and_then(|configmap| configmap.data.as_ref())
                .and_then(|data| data.get("resource-policy"))
                .cloned()
        }
    }

    fn publication_annotations(
        annotations: Option<&BTreeMap<String, String>>,
    ) -> (String, String, String) {
        let value = |key: &str| {
            annotations
                .and_then(|annotations| annotations.get(key))
                .cloned()
                .unwrap_or_default()
        };
        (
            value(POLICY_GENERATION_ANNOTATION),
            value(POLICY_SHA256_ANNOTATION),
            value(POLICY_PUBLICATION_TOKEN_ANNOTATION),
        )
    }

    fn fake_kbs_config() -> KbsPolicyConfig {
        KbsPolicyConfig {
            namespace: "trustee".to_string(),
            configmap_name: "resource-policy".to_string(),
            policy_key: "resource-policy".to_string(),
            deployment_name: "trustee".to_string(),
            required: true,
            signed_policy_retention: 1,
            signed_policy_max_bytes: 900 * 1024,
            policy_probe: None,
            publish_quiescence: std::time::Duration::ZERO,
        }
    }

    fn policy_sha(policy: &str) -> String {
        hex::encode(Sha256::digest(policy.as_bytes()))
    }

    /// The ConfigMap half of one publication, as the reconciler runs it.
    async fn publish_configmap(
        fake: &FakeKubeState,
        generation: i64,
        policy: &str,
    ) -> ConfigMapConvergence {
        let config = fake_kbs_config();
        let cm_api: Api<ConfigMap> = Api::namespaced(fake.client(), &config.namespace);
        converge_signed_policy_configmap(
            &cm_api,
            &config,
            generation,
            policy,
            &policy_sha(policy),
            false,
        )
        .await
        .expect("converge ConfigMap")
    }

    /// One full publication: ConfigMap, then the Trustee pod template.
    async fn publish(fake: &FakeKubeState, generation: i64, policy: &str) -> GenerationDecision {
        let token = match publish_configmap(fake, generation, policy).await {
            ConfigMapConvergence::Current {
                publication_token, ..
            }
            | ConfigMapConvergence::Replaced {
                publication_token, ..
            } => publication_token,
            ConfigMapConvergence::Superseded => return GenerationDecision::Superseded,
        };
        converge_trustee_policy_generation(
            fake.client(),
            &fake_kbs_config(),
            generation,
            &policy_sha(policy),
            &token,
            false,
            PolicyReloadBaseline::NotProbing,
            false,
            false,
            None,
        )
        .await
        .expect("converge Trustee")
    }

    #[tokio::test]
    async fn first_publication_stamps_configmap_and_rolls_trustee_once() {
        // A fresh ConfigMap carries no CAP annotations at all.
        let fake = FakeKubeState::new();
        assert_eq!(
            publish(&fake, 1, "policy-a").await,
            GenerationDecision::Replace
        );
        let sha = policy_sha("policy-a");
        // The token is the resourceVersion the publication replaced.
        assert_eq!(
            fake.configmap_publication().await,
            ("1".to_string(), sha.clone(), "1".to_string())
        );
        assert_eq!(
            fake.template_publication().await,
            ("1".to_string(), sha, "1".to_string())
        );
        assert_eq!(fake.trustee_rolls().await, 1);
        assert_eq!(fake.configmap_policy().await.as_deref(), Some("policy-a"));
    }

    #[tokio::test]
    async fn identical_policy_at_a_newer_generation_advances_the_fence_without_a_roll() {
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;
        let (_, sha, token) = fake.configmap_publication().await;

        // Production: 11 of 23 publications were byte-identical re-rolls.
        for generation in 2..=4 {
            assert_eq!(
                publish(&fake, generation, "policy-a").await,
                GenerationDecision::Current,
                "generation {generation} must only confirm readiness"
            );
            // The fence still moves forward on the ConfigMap, under CAS.
            assert_eq!(
                fake.configmap_publication().await,
                (generation.to_string(), sha.clone(), token.clone())
            );
            // The reconciler's post-rollout re-read agrees with what it wrote.
            assert!(matches!(
                publish_configmap(&fake, generation, "policy-a").await,
                ConfigMapConvergence::Current { publication_token, .. }
                    if publication_token == token
            ));
        }
        assert_eq!(fake.trustee_rolls().await, 1, "Trustee must not restart");
        assert_eq!(
            fake.template_publication().await,
            ("1".to_string(), sha, token),
            "the pod template is left untouched"
        );

        // The advanced generation fences out a stale writer exactly as a
        // body-changing publication would have.
        assert!(matches!(
            publish_configmap(&fake, 3, "policy-stale").await,
            ConfigMapConvergence::Superseded
        ));
        assert_eq!(fake.configmap_policy().await.as_deref(), Some("policy-a"));
        assert_eq!(fake.configmap_publication().await.0, "4");
    }

    #[tokio::test]
    async fn changed_policy_mints_a_new_token_and_rolls_trustee() {
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;
        let (_, _, first_token) = fake.configmap_publication().await;
        publish(&fake, 2, "policy-a").await;

        assert_eq!(
            publish(&fake, 3, "policy-b").await,
            GenerationDecision::Replace
        );
        let (generation, sha, token) = fake.configmap_publication().await;
        assert_eq!((generation.as_str(), sha), ("3", policy_sha("policy-b")));
        assert_ne!(token, first_token);
        assert_eq!(
            fake.template_publication().await,
            fake.configmap_publication().await
        );
        assert_eq!(fake.trustee_rolls().await, 2);
    }

    #[tokio::test]
    async fn stale_writer_with_a_lower_generation_is_rejected() {
        let fake = FakeKubeState::new();
        publish(&fake, 5, "policy-current").await;
        let before = fake.configmap_publication().await;

        assert_eq!(
            publish(&fake, 4, "policy-stale").await,
            GenerationDecision::Superseded
        );
        // Not even an identical body may move the generation backwards.
        assert_eq!(
            publish(&fake, 4, "policy-current").await,
            GenerationDecision::Superseded
        );
        assert_eq!(fake.configmap_publication().await, before);
        assert_eq!(
            fake.configmap_policy().await.as_deref(),
            Some("policy-current")
        );
        assert_eq!(fake.trustee_rolls().await, 1);

        // A stale writer cannot bypass the fence at the Trustee step either.
        let rejected = converge_trustee_policy_generation(
            fake.client(),
            &fake_kbs_config(),
            4,
            &policy_sha("policy-stale"),
            "forged-token",
            false,
            PolicyReloadBaseline::NotProbing,
            false,
            false,
            None,
        )
        .await
        .expect("stale Trustee convergence");
        assert_eq!(rejected, GenerationDecision::Superseded);
        assert_eq!(fake.trustee_rolls().await, 1);
    }

    #[tokio::test]
    async fn crash_between_configmap_write_and_trustee_patch_converges_on_the_next_pass() {
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;

        // The holder dies after the ConfigMap CAS, before patching Trustee:
        // the ConfigMap claims policy-b while the pods still run policy-a.
        assert!(matches!(
            publish_configmap(&fake, 2, "policy-b").await,
            ConfigMapConvergence::Replaced { .. }
        ));
        assert_eq!(fake.trustee_rolls().await, 1);
        assert_ne!(
            fake.template_publication().await,
            fake.configmap_publication().await
        );

        // Recovery arrives at a NEWER generation with the same body (every
        // enqueue bumps it). The generation-only fast path must not mistake
        // the unrolled template for current.
        assert_eq!(
            publish(&fake, 3, "policy-b").await,
            GenerationDecision::Replace
        );
        assert_eq!(fake.trustee_rolls().await, 2);
        assert_eq!(
            fake.template_publication().await,
            fake.configmap_publication().await
        );
        assert_eq!(fake.configmap_publication().await.1, policy_sha("policy-b"));

        // Same crash, recovered at the SAME generation.
        assert!(matches!(
            publish_configmap(&fake, 4, "policy-c").await,
            ConfigMapConvergence::Replaced { .. }
        ));
        assert_eq!(
            publish(&fake, 4, "policy-c").await,
            GenerationDecision::Replace
        );
        assert_eq!(fake.trustee_rolls().await, 3);
        assert_eq!(
            fake.template_publication().await,
            fake.configmap_publication().await
        );
    }

    #[tokio::test]
    async fn revert_to_the_template_body_under_a_fresh_token_skips_the_roll() {
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;
        let (_, _, first_token) = fake.configmap_publication().await;

        // policy-b reaches only the ConfigMap, then the desired body reverts
        // to policy-a. The template's hash matches the reverted body, and the
        // pods started with exactly these bytes mounted, so the publication
        // is already served whatever the ConfigMap said in between.
        // Deliberate tradeoff (this used to roll): a kubelet sync that
        // delivered policy-b in between is not detectable without a readable
        // reload fence; the publication stability window upstream keeps such
        // intermediate bodies from being written at all, and the reconciler's
        // next convergence repairs any residual drift.
        publish_configmap(&fake, 2, "policy-b").await;
        assert_eq!(
            publish(&fake, 3, "policy-a").await,
            GenerationDecision::Current
        );
        let (generation, sha, token) = fake.configmap_publication().await;
        let expected_sha = policy_sha("policy-a");
        assert_eq!(
            (generation.as_str(), sha.as_str()),
            ("3", expected_sha.as_str())
        );
        assert_ne!(token, first_token);
        assert_eq!(
            fake.trustee_rolls().await,
            1,
            "the same-body revert must not roll the Trustee"
        );
        assert_eq!(
            fake.template_publication().await,
            ("1".to_string(), sha, "1".to_string()),
            "the pod template is left untouched"
        );

        // A same-generation repair of a body overwritten behind CAP's
        // annotations is equally a same-body republication: no roll, the
        // template stays untouched.
        {
            let mut state = fake.0.lock().await;
            let configmap = state.configmap.as_mut().unwrap();
            configmap
                .data
                .as_mut()
                .unwrap()
                .insert("resource-policy".to_string(), "overwritten".to_string());
        }
        assert_eq!(
            publish(&fake, 4, "policy-a").await,
            GenerationDecision::Current
        );
        assert_eq!(fake.configmap_policy().await.as_deref(), Some("policy-a"));
        assert_eq!(fake.trustee_rolls().await, 1);
    }

    #[test]
    fn template_matches_body_hash_ignores_generation_and_token() {
        let hash = "aa".repeat(32);
        let other = "bb".repeat(32);
        assert!(template_matches_body_hash(Some((1, &hash)), &hash));
        assert!(template_matches_body_hash(Some((9, &hash)), &hash));
        assert!(!template_matches_body_hash(Some((9, &other)), &hash));
        assert!(!template_matches_body_hash(None, &hash));
    }

    #[test]
    fn quiescence_window_is_opt_in_and_defaults_to_zero() {
        // Unset (and explicit 0) keep today's inline publication latency;
        // only environments that arm the window pay it.
        assert_eq!(
            parse_publish_quiescence_secs(None).expect("unset"),
            Duration::ZERO
        );
        assert_eq!(
            parse_publish_quiescence_secs(Some("0")).expect("zero"),
            Duration::ZERO
        );
        assert_eq!(
            parse_publish_quiescence_secs(Some("60")).expect("staging value"),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn quiescence_window_rejects_invalid_values() {
        for invalid in ["", "60s", "1.5", "-1", "abc"] {
            assert!(
                parse_publish_quiescence_secs(Some(invalid)).is_err(),
                "{invalid} must fail startup"
            );
        }
    }

    /// One eligible app with a keyring, deployment and signed artifact:
    /// the unit a publication burst is built from.
    async fn insert_burst_app(
        pool: &PgPool,
        signer: &str,
        hash_byte: &str,
    ) -> crate::signing_service::SignedPolicyArtifact {
        let (org_id, app_id) = insert_test_app(pool, "creating").await;
        insert_test_keyring_version(pool, org_id, 1, &[signer]).await;
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(pool, org_id, app_id, deployment_id, "healthy", Utc::now()).await;
        set_test_setup_state(pool, deployment_id, "accepted").await;
        let stored = insert_test_artifact(pool, app_id, deployment_id, hash_byte).await;
        insert_test_job(
            pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            Some((deployment_id, &stored)),
        )
        .await;
        stored
    }

    async fn enqueue_burst_reconciliation(pool: &PgPool) {
        let mut tx = pool.begin().await.expect("begin enqueue transaction");
        enqueue_signed_policy_reconciliation(&mut tx)
            .await
            .expect("enqueue reconciliation");
        tx.commit().await.expect("commit enqueue");
    }

    async fn published_artifact_hashes(fake: &FakeKubeState) -> Vec<String> {
        let body = fake.configmap_policy().await.expect("published body");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("signed artifact set");
        parsed["artifacts"]
            .as_array()
            .expect("artifact set")
            .iter()
            .map(|a| {
                a["metadata"]["descriptor_core_hash"]
                    .as_str()
                    .expect("hash")
                    .to_string()
            })
            .collect()
    }

    #[tokio::test]
    async fn burst_committed_before_convergence_lands_as_one_publication() {
        // One tenant op's artifact flips in and out of the eligible set
        // within a minute of the op settling (staging 2026-12-09: three
        // publications inside 33 s, two Trustee rolls for body changes
        // that cancelled each other). With the stability window armed,
        // a burst — several candidate-set changes committing between two
        // convergences — must settle into ONE publication carrying the
        // final body. Every burst member commits before the reconcile
        // starts, so the outcome is deterministic; changes committing
        // while a convergence is already running are covered by
        // `sustained_mid_window_churn_is_bounded_by_the_shared_window_budget`.
        let (_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("kbs_publish_quiescence").await;
        let signer = "bb".repeat(32);
        let stored_first = insert_burst_app(&pool, &signer, "9c").await;
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0, configmap_generation = 0,
                    applied_generation = 0, configmap_policy_sha256 = NULL,
                    applied_policy_sha256 = NULL, configmap_resource_version = NULL
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("reset reconciliation singleton");
        enqueue_burst_reconciliation(&pool).await;
        let mut config = fake_kbs_config();
        config.publish_quiescence = Duration::from_millis(600);
        let fake = FakeKubeState::new();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("bootstrap publication");
        assert_eq!(reconciliation_state(&pool).await, (1, 1));
        let writes_after_bootstrap = fake.configmap_writes().await;

        // The burst: two more apps join the candidate set before the
        // convergence starts (what staging saw as publications 13747 and
        // 13748 landing 33 s after 13745).
        let stored_second = insert_burst_app(&pool, &signer, "9d").await;
        let stored_third = insert_burst_app(&pool, &signer, "9e").await;
        enqueue_burst_reconciliation(&pool).await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("burst converge");
        let (desired, applied) = reconciliation_state(&pool).await;
        assert_eq!(desired, applied, "the burst settles in one convergence");
        assert!(
            desired >= 3,
            "all burst enqueues advanced the durable generation: {desired}"
        );
        assert_eq!(
            fake.configmap_writes().await,
            writes_after_bootstrap + 1,
            "the burst must land as exactly one ConfigMap write"
        );
        let hashes = published_artifact_hashes(&fake).await;
        for (label, stored) in [
            ("first", &stored_first),
            ("second", &stored_second),
            ("third", &stored_third),
        ] {
            assert!(
                hashes.contains(&stored.metadata.descriptor_core_hash),
                "the published body must carry the {label} app's artifact: {hashes:?}"
            );
        }
        assert_eq!(
            hashes.len(),
            3,
            "the published body must carry the final three-app set: {hashes:?}"
        );
    }

    #[tokio::test]
    async fn sustained_mid_window_churn_is_bounded_by_the_shared_window_budget() {
        // windows_opened sits above the CAS loop: a body that changes
        // inside every window restarts CAS iterations but cannot reopen
        // the window per iteration. Under continuous churn the convergence
        // must finish within the four-window budget (~4 x 600 ms here);
        // per-iteration windows would multiply it by the 8 CAS attempts.
        let (_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("kbs_quiescence_budget").await;
        let (org_id, app_id) = insert_test_app(&pool, "creating").await;
        let signer = "bb".repeat(32);
        insert_test_keyring_version(&pool, org_id, 1, &[&signer]).await;
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, deployment_id, "healthy", Utc::now()).await;
        set_test_setup_state(&pool, deployment_id, "accepted").await;
        let stored = insert_test_artifact(&pool, app_id, deployment_id, "9c").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            Some((deployment_id, &stored)),
        )
        .await;
        let mut config = fake_kbs_config();
        // 600 ms window, 150 ms poll; the app's eligibility flips every
        // 150 ms, so every poll of every window sees a changed body and
        // every window restarts the CAS iteration.
        config.publish_quiescence = Duration::from_millis(600);
        let fake = FakeKubeState::new();
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0, configmap_generation = 0,
                    applied_generation = 0, configmap_policy_sha256 = NULL,
                    applied_policy_sha256 = NULL, configmap_resource_version = NULL
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("reset reconciliation singleton");
        let mut tx = pool.begin().await.expect("begin bootstrap transaction");
        enqueue_signed_policy_reconciliation(&mut tx)
            .await
            .expect("enqueue bootstrap reconciliation");
        tx.commit().await.expect("commit bootstrap");
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("bootstrap publication");

        // Enqueue the owed generation the churn runs against (a flip alone
        // does not advance the durable desired generation), and make the
        // first flip precede the convergence so the recomputed body starts
        // out different from the ConfigMap (a pending publication).
        sqlx::query("UPDATE deployments SET status = 'failed' WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("pre-flip eligibility");
        {
            let mut tx = pool.begin().await.expect("begin churn transaction");
            enqueue_signed_policy_reconciliation(&mut tx)
                .await
                .expect("enqueue churn reconciliation");
            tx.commit().await.expect("commit churn");
        }

        // Flip the app's eligibility forever (until aborted): the
        // recomputed body changes inside every window, exercising the
        // mid-window restart for longer than the budget could ever cover.
        let churn_pool = pool.clone();
        let churn = tokio::spawn(async move {
            // The app is 'failed' right now; the first toggle restores
            // eligibility, then eligibility flips every 150 ms — faster
            // than the poll cadence, so every window sees a change.
            let mut eligible = false;
            loop {
                tokio::time::sleep(Duration::from_millis(150)).await;
                eligible = !eligible;
                sqlx::query("UPDATE deployments SET status = $1::deploy_status_enum WHERE id = $2")
                    .bind(if eligible { "healthy" } else { "failed" })
                    .bind(deployment_id)
                    .execute(&churn_pool)
                    .await
                    .expect("flip eligibility");
            }
        });
        let started = Instant::now();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("bounded churn converge");
        let elapsed = started.elapsed();
        churn.abort();
        let _ = churn.await;
        // Hang guard only: the convergence must terminate under sustained
        // churn because the window budget (windows_opened, hoisted above
        // the CAS loop) is shared across iterations. Per-iteration windows
        // would multiply the four-window budget by the eight CAS attempts.
        // The bound is generous: CI runners stretch every DB round-trip.
        assert!(
            elapsed < Duration::from_secs(60),
            "the convergence must terminate within the shared window budget, took {elapsed:?}"
        );

        // Nothing is lost: with churn stopped, the next convergence
        // publishes the eligible body.
        sqlx::query("UPDATE deployments SET status = 'healthy' WHERE id = $1")
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("restore eligibility");
        {
            let mut tx = pool.begin().await.expect("begin final transaction");
            enqueue_signed_policy_reconciliation(&mut tx)
                .await
                .expect("enqueue final reconciliation");
            tx.commit().await.expect("commit final");
        }
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("post-churn converge");
        let (desired, applied) = reconciliation_state(&pool).await;
        assert_eq!(desired, applied, "post-churn convergence settles");
        let body = fake.configmap_policy().await.expect("published body");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let hashes: Vec<&str> = parsed["artifacts"]
            .as_array()
            .expect("artifact set")
            .iter()
            .map(|a| {
                a["metadata"]["descriptor_core_hash"]
                    .as_str()
                    .expect("hash")
            })
            .collect();
        assert_eq!(
            hashes,
            vec![stored.metadata.descriptor_core_hash.as_str()],
            "the final body must carry the eligible artifact: {hashes:?}"
        );
    }

    /// cap#561 follow-up 1: the template-hash arm answers only for a Replace
    /// on a body the template names, and never twice in one converge call.
    #[test]
    fn template_body_arm_applies_only_for_a_replace_the_template_names_without_a_prior_veto() {
        assert!(template_body_arm_applies(
            GenerationDecision::Replace,
            true,
            false
        ));
        assert!(
            !template_body_arm_applies(GenerationDecision::Current, true, false),
            "a Current decision has nothing to skip"
        );
        assert!(
            !template_body_arm_applies(GenerationDecision::Replace, false, false),
            "the template names another body: that is the remembered proof's arm"
        );
        assert!(
            !template_body_arm_applies(GenerationDecision::Replace, true, true),
            "a veto is not reopened by the reread after the fence"
        );
    }

    /// cap#561 follow-up 2: one unreadable gauge read falls through to the
    /// record, two in a row still do, the third vetoes the short-circuit — and
    /// any readable read resets the streak.
    #[test]
    fn three_unreadable_served_hash_reads_in_a_row_veto_and_a_readable_read_resets() {
        served_hash_read_streak().store(0, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !unreadable_streak_vetoes(note_served_hash_read(false)),
            "one unreadable read is no evidence of anything"
        );
        assert!(
            !unreadable_streak_vetoes(note_served_hash_read(false)),
            "two in a row still rest on the record"
        );
        assert!(
            unreadable_streak_vetoes(note_served_hash_read(false)),
            "the third unreadable read in a row vetoes the short-circuit"
        );
        assert_eq!(
            note_served_hash_read(true),
            0,
            "a readable read resets the streak"
        );
        assert!(
            !unreadable_streak_vetoes(note_served_hash_read(false)),
            "and the next unreadable read starts over"
        );
    }

    #[test]
    fn served_body_short_circuit_applies_only_where_the_fence_would_arm() {
        use PolicyReloadBaseline::{Counts, NotProbing, Unreadable};
        let applies = |decision, served_body_proof, allow_generation_reset, baseline| {
            served_body_short_circuit_applies(
                decision,
                served_body_proof,
                allow_generation_reset,
                baseline,
            )
        };

        // The one case the remembered proof exists for.
        assert!(applies(GenerationDecision::Replace, true, false, Counts(5)));
        // Nothing left to short-circuit: #533's template rule or a superseded
        // writer already decided.
        assert!(!applies(
            GenerationDecision::Current,
            true,
            false,
            Counts(5)
        ));
        assert!(!applies(
            GenerationDecision::Superseded,
            true,
            false,
            Counts(5)
        ));
        // No proof of THIS body.
        assert!(!applies(
            GenerationDecision::Replace,
            false,
            false,
            Counts(5)
        ));
        // Where the fence is not armed today, the deterministic roll stays.
        assert!(!applies(GenerationDecision::Replace, true, true, Counts(5)));
        assert!(!applies(
            GenerationDecision::Replace,
            true,
            false,
            NotProbing
        ));
        assert!(!applies(
            GenerationDecision::Replace,
            true,
            false,
            Unreadable("reload probe endpoint unreachable")
        ));
    }

    #[test]
    fn annotated_proven_policy_reload_reads_only_a_well_formed_pair() {
        let sha256 = "ab".repeat(32);
        let pair = |sha256: &str, generation: &str| {
            BTreeMap::from([
                (
                    POLICY_PROVEN_SHA256_ANNOTATION.to_string(),
                    sha256.to_string(),
                ),
                (
                    POLICY_PROVEN_GENERATION_ANNOTATION.to_string(),
                    generation.to_string(),
                ),
            ])
        };
        assert_eq!(
            annotated_proven_policy_reload(Some(&pair(&sha256, "13967"))),
            Some((sha256.clone(), 13967))
        );
        assert_eq!(annotated_proven_policy_reload(None), None);
        let only_sha256 =
            BTreeMap::from([(POLICY_PROVEN_SHA256_ANNOTATION.to_string(), sha256.clone())]);
        assert_eq!(
            annotated_proven_policy_reload(Some(&only_sha256)),
            None,
            "a sha256 without its generation is no proof"
        );
        assert_eq!(
            annotated_proven_policy_reload(Some(&pair(&"zz".repeat(32), "13967"))),
            None,
            "a non-hex sha256 is no proof"
        );
        assert_eq!(
            annotated_proven_policy_reload(Some(&pair(&sha256, "soon"))),
            None,
            "a non-numeric generation is no proof"
        );
        assert_eq!(
            annotated_proven_policy_reload(Some(&pair(&sha256, "-1"))),
            None,
            "a negative generation is no proof"
        );
    }

    #[test]
    fn template_serves_publication_requires_matching_hash_and_token() {
        let hash = "aa".repeat(32);
        let other = "bb".repeat(32);
        let serves = |template: Option<(i64, &str)>, token: Option<&str>| {
            template_serves_publication(template, token, 5, &hash, "41")
        };
        assert!(serves(Some((3, &hash)), Some("41")));
        assert!(!serves(Some((3, &other)), Some("41")), "changed body");
        assert!(!serves(Some((3, &hash)), Some("40")), "other publication");
        assert!(!serves(Some((3, &hash)), None), "pre-token template");
        assert!(!serves(None, Some("41")), "never published");
        // Equal and newer generations keep going through generation_decision
        // (Current / Superseded), never through this shortcut.
        assert!(!serves(Some((5, &hash)), Some("41")));
        assert!(!serves(Some((6, &hash)), Some("41")));
    }

    async fn kbs_fence_claimable(state: &crate::state::AppState) -> bool {
        match crate::mutation_leases::claim_resources(
            state,
            "test_probe",
            Uuid::new_v4(),
            vec![crate::mutation_leases::ResourceFence::kbs_policy()],
        )
        .await
        {
            Ok(lease) => {
                lease.finish().await.expect("release probe lease");
                true
            }
            Err(crate::mutation_leases::MutationLeaseError::Busy) => false,
            Err(error) => panic!("unexpected claim error: {error}"),
        }
    }

    /// Production 2026-11-10 09:47:34Z: a reconcile failed with `Trustee
    /// deployment rollout timed out` and the next deployment sat for exactly
    /// 540 s behind the abandoned `kbs_policy` lease. A failure that leaves
    /// no write in flight must release the fence; an uncertain write must
    /// keep the quarantine.
    #[tokio::test]
    async fn failed_reconcile_releases_the_fence_unless_a_write_may_be_in_flight() {
        let (_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("kbs_fence_release").await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.kbs_policy = Some(fake_kbs_config());
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 1, configmap_generation = 0,
                    applied_generation = 0
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("enter signed mode");

        // Read-side failure: the reconciler returns before any write.
        let fake = FakeKubeState::new();
        fake.0.lock().await.configmap.as_mut().unwrap().data = None;
        let error = TEST_KUBE_CLIENT
            .scope(fake.client(), reconcile_signed_policy_once(&state))
            .await
            .expect_err("a ConfigMap without the policy key fails");
        assert!(matches!(
            error,
            KbsPolicyReconciliationError::Policy(KbsPolicyError::MissingPolicyKey(_))
        ));
        assert!(
            kbs_fence_claimable(&state).await,
            "a failure with no write in flight must not hold the global fence"
        );

        // A write whose outcome is unknown keeps the reclaim quarantine.
        let fake = FakeKubeState::new();
        fake.0.lock().await.fail_writes = true;
        let error = TEST_KUBE_CLIENT
            .scope(fake.client(), reconcile_signed_policy_once(&state))
            .await
            .expect_err("a rejected write fails");
        assert!(matches!(
            &error,
            KbsPolicyReconciliationError::Policy(policy) if policy.provider_write_may_be_in_flight()
        ));
        assert!(
            !kbs_fence_claimable(&state).await,
            "an uncertain write must keep the fence owned through quarantine"
        );
    }

    /// #232: a pending generation must cause the reconciler to publish an
    /// eligible signed artifact, without another deployment. This uses the
    /// real database and reconciler with an in-memory Kubernetes API stand-in.
    /// It exercises the reconciler after a fixture insert, not the HTTP
    /// acceptance or customer-signature verification path. Assert both states:
    ///
    /// - No pending generation: the artifact exists but the reconciler
    ///   leaves the serving policy untouched.
    /// - Pending generation: the reconciler publishes the eligible artifact
    ///   into the serving ConfigMap policy.
    // An isolated migrated database for this test, provisioned with the
    // same DATABASE_URL fallback the shared harness uses (Codex P2, #258
    // review): `#[sqlx::test]` requires DATABASE_URL to be exported before
    // the mandated bare `cargo test --workspace` command runs, while this
    // harness keeps the default local setup runnable and still fails loud
    // when no database is reachable — never a silent skip. The
    // reconciliation singleton is shared within a database, so neither the
    // zero-generation setup nor an assertion failure can clobber other
    // tests; the guard drops the whole database when the test returns.
    #[tokio::test]
    async fn pending_generation_publishes_eligible_artifact_to_kbs_policy() {
        // Held for its Drop: migrated per-process database, cleaned up inline
        // (join-waited) and also on assertion panics.
        let (_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("kbs_signed_policy").await;
        let (org_id, app_id) = insert_test_app(&pool, "creating").await;
        // Eligibility checks the artifact signer against the org keyring
        // (signer-withdrawal machinery): keep it active for the fixture.
        let signer = "bb".repeat(32);
        insert_test_keyring_version(&pool, org_id, 1, &[&signer]).await;
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, deployment_id, "healthy", Utc::now()).await;
        set_test_setup_state(&pool, deployment_id, "accepted").await;
        let stored = insert_test_artifact(&pool, app_id, deployment_id, "9c").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            Some((deployment_id, &stored)),
        )
        .await;

        // Reset the reconciliation singleton to a pristine unsigned
        // installation, as a cluster with no prior signed deploy would have.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0, configmap_generation = 0,
                    applied_generation = 0, configmap_policy_sha256 = NULL,
                    applied_policy_sha256 = NULL, configmap_resource_version = NULL
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("reset reconciliation singleton");

        let config = KbsPolicyConfig {
            namespace: "trustee".to_string(),
            configmap_name: "resource-policy".to_string(),
            policy_key: "resource-policy".to_string(),
            deployment_name: "trustee".to_string(),
            required: true,
            signed_policy_retention: 1,
            signed_policy_max_bytes: 900 * 1024,
            policy_probe: None,
            publish_quiescence: std::time::Duration::ZERO,
        };

        // The fixture has an eligible artifact but no pending generation. The
        // mode guard keeps the artifact out of the serving policy (legacy Rego
        // convergence may normalize the base body, but nothing signed publishes).
        let fake = FakeKubeState::new();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("reconcile is a no-op on a skipped enqueue");
        let policy = fake
            .configmap_policy()
            .await
            .expect("serving policy present");
        assert!(
            !is_signed_policy_artifact_body(&policy),
            "without a pending generation, no signed artifact may reach the serving KBS policy"
        );
        let desired: i64 = sqlx::query_scalar(
            "SELECT desired_generation FROM kbs_signed_policy_reconciliation WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .expect("load desired generation");
        assert_eq!(
            desired, 0,
            "the no-op reconcile must not activate signed mode"
        );

        // Enqueue the generation, as the production acceptance branches do
        // inside their own transactions. This does not exercise acceptance.
        let mut tx = pool.begin().await.expect("begin acceptance transaction");
        enqueue_signed_policy_reconciliation(&mut tx)
            .await
            .expect("enqueue signed-policy reconciliation");
        tx.commit().await.expect("commit acceptance");

        // Convergence: with a pending generation, the same reconciler now
        // publishes the customer artifact into the serving ConfigMap policy.
        let fake = FakeKubeState::new();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("reconcile the accepted customer artifact");
        let published = fake
            .configmap_policy()
            .await
            .expect("published policy body");
        assert!(
            is_signed_policy_artifact_body(&published),
            "the serving ConfigMap policy must be a signed artifact set, got: {published}"
        );
        assert!(
            published.contains(&stored.metadata.descriptor_core_hash),
            "the eligible artifact must reach the serving KBS policy set after enqueue"
        );
        let applied: (i64, i64) = sqlx::query_as(
            "SELECT desired_generation, applied_generation
               FROM kbs_signed_policy_reconciliation WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .expect("load reconciliation state");
        assert_eq!(
            applied,
            (1, 1),
            "the reconciler must durably converge applied_generation to desired"
        );
    }

    /// One-shot HTTP server standing in for the Trustee `/metrics` endpoint:
    /// serves `kbs_policy_reloads_total <counts[n]>` for the n-th GET,
    /// repeating the last entry, so a test scripts the baseline capture
    /// (request 0, before the ConfigMap write) and any later advance. The
    /// served-policy-hash gauge line (cap#469 D-C) is scripted separately:
    /// `serve_served_policy_hashes` sets, per GET index, either a gauge
    /// child `kbs_served_policy_sha256{sha256="<hash>"} 1` or no gauge line
    /// at all (an old Trustee image); the script is settable AFTER spawn so
    /// a test can first run its fixture and compute the exact published
    /// hash the real Trustee would serve. An unset script serves no gauge
    /// line for every GET.
    struct ReloadMetricsServer {
        url: String,
        requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        served_hashes: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
    }

    impl ReloadMetricsServer {
        async fn spawn(counts: Vec<u64>) -> Self {
            assert!(!counts.is_empty(), "script at least the baseline");
            let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let served_hashes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind metrics server");
            let port = listener.local_addr().expect("metrics port").port();
            let served_requests = requests.clone();
            let served_hash_script = served_hashes.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let counts = counts.clone();
                    let requests = served_requests.clone();
                    let served_hashes = served_hash_script.clone();
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut buffer = [0u8; 2048];
                        let mut seen = Vec::new();
                        // Read until the end of the request headers; a GET has
                        // no body.
                        loop {
                            let n = socket.read(&mut buffer).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            seen.extend_from_slice(&buffer[..n]);
                            if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let index = requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let count = counts[index.min(counts.len() - 1)];
                        let served_hash = {
                            let script = served_hashes.lock().expect("served-hash script");
                            script
                                .get(index)
                                .or_else(|| script.last())
                                .cloned()
                                .flatten()
                        };
                        let mut body = format!(
                            "# HELP kbs_policy_reloads_total Total accepted policy reloads.\n\
                             # TYPE kbs_policy_reloads_total counter\n\
                             kbs_policy_reloads_total {count}\n\
                             # HELP kbs_policy_reload_failures_total Total rejected policy reload candidates.\n\
                             # TYPE kbs_policy_reload_failures_total counter\n\
                             kbs_policy_reload_failures_total 0\n"
                        );
                        if let Some(hash) = served_hash {
                            body.push_str(&format!(
                                "# HELP kbs_served_policy_sha256 The SHA-256 of the policy body the policy storage currently serves.\n\
                                 # TYPE kbs_served_policy_sha256 gauge\n\
                                 kbs_served_policy_sha256{{sha256=\"{hash}\"}} 1\n"
                            ));
                        }
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: text/plain; version=0.0.4\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                    });
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}/metrics"),
                requests,
                served_hashes,
            }
        }

        /// Script the served-policy-hash gauge line per GET index (D4/D11),
        /// repeating the last entry exactly as the counter script does:
        /// `Some(hash)` serves `kbs_served_policy_sha256{sha256="<hash>"} 1`
        /// for that GET; `None` serves no gauge line — an old Trustee image
        /// without the gauge (an empty script serves no line for every
        /// GET). Must be called before the reconcile that consults the
        /// probe.
        fn serve_served_policy_hashes(&self, script: Vec<Option<String>>) {
            *self.served_hashes.lock().expect("served-hash script") = script;
        }

        fn probe_config(&self) -> PolicyReloadProbe {
            PolicyReloadProbe {
                metrics_url: self.url.clone(),
                client: reqwest::Client::new(),
                fence_timeout: Duration::from_millis(600),
                fence_poll: Duration::from_millis(50),
            }
        }

        fn requests(&self) -> usize {
            self.requests.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    /// The steady-state publication fixture of the reload fence (cap#439
    /// route O2). Phase A publishes generation 1 through the classic
    /// pod-template roll with a probe-less config — the bootstrap reset is
    /// gated to the roll, so it stamps the template's generation lineage —
    /// landing the durable line at (desired 1, applied 1). Phase B then arms
    /// the probe, commits a second artifact under a second deployment and
    /// enqueues generation 2, so the reconciler's next pass is exactly a
    /// steady-state additive publication with a body that changed.
    async fn reload_fence_publication_fixture(
        database_name: &str,
        probe: PolicyReloadProbe,
    ) -> (
        FakeKubeState,
        KbsPolicyConfig,
        sqlx::PgPool,
        crate::test_support::IsolatedDatabaseCleanup,
    ) {
        // The served-hash unreadable streak is process-wide (cap#561
        // follow-up 2); every fixture starts it over so a test's answer never
        // depends on the reads of the test that ran before it.
        served_hash_read_streak().store(0, std::sync::atomic::Ordering::SeqCst);
        let (cleanup, pool) = crate::test_support::isolated_database_test_pool(database_name).await;
        let (org_id, app_id) = insert_test_app(&pool, "creating").await;
        let signer = "bb".repeat(32);
        insert_test_keyring_version(&pool, org_id, 1, &[&signer]).await;
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, deployment_id, "healthy", Utc::now()).await;
        set_test_setup_state(&pool, deployment_id, "accepted").await;
        let stored = insert_test_artifact(&pool, app_id, deployment_id, "9c").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            Some((deployment_id, &stored)),
        )
        .await;
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0, configmap_generation = 0,
                    applied_generation = 0, configmap_policy_sha256 = NULL,
                    applied_policy_sha256 = NULL, configmap_resource_version = NULL
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("reset reconciliation singleton");
        let mut tx = pool.begin().await.expect("begin acceptance transaction");
        enqueue_signed_policy_reconciliation(&mut tx)
            .await
            .expect("enqueue signed-policy reconciliation");
        tx.commit().await.expect("commit acceptance");
        let bootstrap_config = KbsPolicyConfig {
            namespace: "trustee".to_string(),
            configmap_name: "resource-policy".to_string(),
            policy_key: "resource-policy".to_string(),
            deployment_name: "trustee".to_string(),
            required: true,
            signed_policy_retention: 1,
            signed_policy_max_bytes: 900 * 1024,
            policy_probe: None,
            publish_quiescence: std::time::Duration::ZERO,
        };
        let fake = FakeKubeState::new();
        reconcile_pending_signed_policy_artifacts_with_client(
            &pool,
            &bootstrap_config,
            None,
            fake.client(),
        )
        .await
        .expect("bootstrap publication through the classic roll");
        assert_eq!(
            reconciliation_state(&pool).await,
            (1, 1),
            "phase A must land the durable line through the classic roll"
        );
        // Phase B: a second artifact under a second deployment grows the
        // published set, and a fresh enqueue makes it generation 2.
        let second_deployment_id = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            second_deployment_id,
            "healthy",
            Utc::now(),
        )
        .await;
        set_test_setup_state(&pool, second_deployment_id, "accepted").await;
        let second = insert_test_artifact(&pool, app_id, second_deployment_id, "9d").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            second_deployment_id,
            second_deployment_id,
            Some((second_deployment_id, &second)),
        )
        .await;
        let mut tx = pool
            .begin()
            .await
            .expect("begin second acceptance transaction");
        enqueue_signed_policy_reconciliation(&mut tx)
            .await
            .expect("enqueue second signed-policy reconciliation");
        tx.commit().await.expect("commit second acceptance");
        let config = KbsPolicyConfig {
            policy_probe: Some(Box::new(probe)),
            publish_quiescence: std::time::Duration::ZERO,
            ..bootstrap_config
        };
        (fake, config, pool, cleanup)
    }

    async fn reconciliation_state(pool: &sqlx::PgPool) -> (i64, i64) {
        sqlx::query_as(
            "SELECT desired_generation, applied_generation
               FROM kbs_signed_policy_reconciliation WHERE singleton",
        )
        .fetch_one(pool)
        .await
        .expect("load reconciliation state")
    }

    /// A fresh enqueue: the next generation over an unchanged candidate set,
    /// so the published body stays byte-identical.
    async fn enqueue_next_signed_policy_generation(pool: &sqlx::PgPool) -> i64 {
        let mut tx = pool.begin().await.expect("begin enqueue transaction");
        let generation = enqueue_signed_policy_reconciliation(&mut tx)
            .await
            .expect("enqueue signed-policy reconciliation");
        tx.commit().await.expect("commit enqueue");
        generation
    }

    /// One more artifact under one more deployment, then a fresh enqueue: the
    /// published body changes.
    async fn publish_one_more_artifact(pool: &sqlx::PgPool, glyph: &str) -> i64 {
        let (org_id, app_id): (Uuid, Uuid) =
            sqlx::query_as("SELECT org_id, app_id FROM deployments LIMIT 1")
                .fetch_one(pool)
                .await
                .expect("the fixture's app");
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(pool, org_id, app_id, deployment_id, "healthy", Utc::now()).await;
        set_test_setup_state(pool, deployment_id, "accepted").await;
        let stored = insert_test_artifact(pool, app_id, deployment_id, glyph).await;
        insert_test_job(
            pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            Some((deployment_id, &stored)),
        )
        .await;
        enqueue_next_signed_policy_generation(pool).await
    }

    /// Drive the pending generation through the production entry point and
    /// assert it was already served: one ConfigMap write, the pre-write
    /// baseline capture plus ONE confirming read of the served-policy-hash
    /// gauge and nothing else from the probe, no roll, the pair
    /// untouched, the generation recorded as applied.
    async fn assert_same_body_generation_is_already_served(
        metrics: &ReloadMetricsServer,
        fake: &FakeKubeState,
        config: &KbsPolicyConfig,
        pool: &sqlx::PgPool,
        proven: &(String, String),
        rolls_before: usize,
        generation: i64,
    ) {
        assert_eq!(
            enqueue_next_signed_policy_generation(pool).await,
            generation
        );
        let requests_before = metrics.requests();
        let writes_before = fake.configmap_writes().await;
        reconcile_pending_signed_policy_artifacts_with_client(pool, config, None, fake.client())
            .await
            .expect("the same body is already served");

        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before,
            "generation {generation}: no roll"
        );
        assert_eq!(
            fake.configmap_writes().await,
            writes_before + 1,
            "generation {generation}: the generation annotation still advances"
        );
        assert_eq!(
            metrics.requests(),
            requests_before + 2,
            "generation {generation}: the pre-write baseline capture and the one confirming read of the served-policy-hash gauge consult the probe; the fence itself is never polled"
        );
        assert_eq!(
            fake.configmap_publication().await.0,
            generation.to_string(),
            "generation {generation}: published"
        );
        assert_eq!(
            fake.configmap_proven_reload().await.as_ref(),
            Some(proven),
            "generation {generation}: the pair still present afterwards"
        );
        assert_eq!(
            reconciliation_state(pool).await,
            (generation, generation),
            "generation {generation}: recorded as applied"
        );
    }

    #[tokio::test]
    async fn same_body_generation_after_a_proven_reload_is_current_without_arming_the_fence() {
        // Index 0 is publication A's baseline, index 1 its proof.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_same_body", metrics.probe_config()).await;

        // Publication A proves in place and is remembered.
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("publication A proves through the live-reload fence");
        let proven = fake
            .configmap_proven_reload()
            .await
            .expect("the fake's ConfigMap carries the proven pair");
        let (_, published_sha256, _) = fake.configmap_publication().await;
        assert_eq!(proven.0, published_sha256, "it names the proved body");
        assert_eq!(proven.1, "2", "and the generation that proved it");
        assert_eq!(fake.configmap_proven_patches().await, 1);
        let rolls_after_proof = fake.trustee_rolls().await;

        // The same body at generation 3: a fresh enqueue, no new artifact.
        assert_same_body_generation_is_already_served(
            &metrics,
            &fake,
            &config,
            &pool,
            &proven,
            rolls_after_proof,
            3,
        )
        .await;
        assert_eq!(
            fake.configmap_proven_patches().await,
            1,
            "nothing new was proved, so nothing new was recorded"
        );
    }

    #[tokio::test]
    async fn same_body_generations_stay_current_until_the_body_changes() {
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_same_body_streak", metrics.probe_config())
                .await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("publication A proves through the live-reload fence");
        let proven = fake
            .configmap_proven_reload()
            .await
            .expect("the fake's ConfigMap carries the proven pair");
        let rolls_after_proof = fake.trustee_rolls().await;

        // Generation 3, then generation 4: each token-retained write keeps the
        // pair. This is the test that fails if the reset rule of D3(b) were
        // "absent after every write": generation 4 would then arm the fence
        // for a body the KBS already serves, wait out its window and roll.
        for generation in [3, 4] {
            assert_same_body_generation_is_already_served(
                &metrics,
                &fake,
                &config,
                &pool,
                &proven,
                rolls_after_proof,
                generation,
            )
            .await;
        }
        assert_eq!(fake.configmap_proven_patches().await, 1);
    }

    #[tokio::test]
    async fn changed_body_after_a_proven_reload_still_fences_and_proves() {
        // Request index 0 is publication A's baseline and index 1 its proof;
        // the same-body generations 3 and 4 each take two reads, a baseline
        // and the confirming gauge read (indices 2 to 5); body B's baseline is
        // index 6, its fence polls from index 7 on, and the counter advances
        // on the sixth poll.
        let mut counts = vec![6; 13];
        counts[0] = 5;
        counts[12] = 7;
        let metrics = ReloadMetricsServer::spawn(counts).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_changed_body", metrics.probe_config())
                .await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("publication A proves through the live-reload fence");
        let proven = fake
            .configmap_proven_reload()
            .await
            .expect("the fake's ConfigMap carries the proven pair");
        let rolls_after_proof = fake.trustee_rolls().await;
        for generation in [3, 4] {
            assert_same_body_generation_is_already_served(
                &metrics,
                &fake,
                &config,
                &pool,
                &proven,
                rolls_after_proof,
                generation,
            )
            .await;
        }

        // Body B, under generation 5.
        assert_eq!(publish_one_more_artifact(&pool, "9e").await, 5);
        let requests_before = metrics.requests();
        let writes_before = fake.configmap_writes().await;
        let patches_before = fake.configmap_proven_patches().await;
        let reconcile = reconcile_pending_signed_policy_artifacts_with_client(
            &pool,
            &config,
            None,
            fake.client(),
        );
        let after_the_write = async {
            while fake.configmap_writes().await == writes_before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                fake.configmap_proven_reload().await,
                None,
                "both proven keys are absent on the ConfigMap right after the body-changing write, before the fence answers"
            );
        };
        let (result, ()) = tokio::join!(reconcile, after_the_write);
        result.expect("body B proves through the fence");

        assert_eq!(fake.configmap_writes().await, writes_before + 1);
        assert!(
            metrics.requests() >= requests_before + 5,
            "the fence polled for the new body"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_after_proof,
            "proved in place: no roll"
        );
        assert_eq!(
            fake.configmap_proven_patches().await,
            patches_before + 1,
            "recorded once for body B"
        );
        let proven_b = fake
            .configmap_proven_reload()
            .await
            .expect("body B's proof is recorded");
        let (_, published_sha256, _) = fake.configmap_publication().await;
        assert_eq!(proven_b.0, published_sha256, "proven-sha256 = sha(B)");
        assert_eq!(proven_b.1, "5", "proven-generation = that generation");
        assert_ne!(proven_b, proven);
        assert_eq!(reconciliation_state(&pool).await, (5, 5));
    }

    #[tokio::test]
    async fn stale_proven_pair_does_not_short_circuit_a_different_body() {
        // Index 0 is publication A's baseline and index 1 its proof; from
        // index 2 on the counter never advances again.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_stale_pair", metrics.probe_config()).await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("publication A proves through the live-reload fence");
        assert!(
            fake.configmap_proven_reload().await.is_some(),
            "the ConfigMap carries proven-sha256 = sha(A)"
        );
        let rolls_before = fake.trustee_rolls().await;
        let fallbacks_before =
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed);

        // Body B while the pair still names body A: the production caller
        // compares the remembered sha with the body it is publishing, finds
        // them different, and the fence is armed exactly as before.
        publish_one_more_artifact(&pool, "9e").await;
        let requests_before = metrics.requests();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the fallback roll converges body B");

        assert!(
            metrics.requests() >= requests_before + 2,
            "the fence was requested"
        );
        assert_eq!(
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed),
            fallbacks_before + 1,
            "the fallback is recorded"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "exactly one roll"
        );
        assert_eq!(
            fake.configmap_proven_reload().await,
            None,
            "no proof is recorded for a body the fence did not prove"
        );
        assert_eq!(reconciliation_state(&pool).await, (3, 3));
    }

    #[tokio::test]
    async fn proven_record_is_refused_for_a_superseded_publication() {
        // Index 0 is the baseline; the counter stays put for the next four
        // polls and advances on the fifth, which leaves the test time to
        // rewrite the publication token while the fence waits.
        let metrics = ReloadMetricsServer::spawn(vec![5, 5, 5, 5, 5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_superseded", metrics.probe_config()).await;
        // As in the unproven-body test, the fallback roll cannot land: what is
        // observed is which path the reconciler took.
        fake.0.lock().await.fail_deployment_writes = true;

        let reconcile = reconcile_pending_signed_policy_artifacts_with_client(
            &pool,
            &config,
            None,
            fake.client(),
        );
        let supersede = async {
            while metrics.requests() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            fake.rewrite_configmap_publication_token("superseding-writer")
                .await;
        };
        let (result, ()) = tokio::join!(reconcile, supersede);
        assert!(
            result.is_err(),
            "the fallback roll fails, as for an unproven body"
        );

        assert_eq!(
            fake.configmap_proven_patches().await,
            1,
            "the Proven arm attempted its record exactly once"
        );
        assert_eq!(
            fake.configmap_proven_reload().await,
            None,
            "the patch's test refused it: no proven key afterwards"
        );
        assert_eq!(
            fake.0.lock().await.deployment_write_failures,
            1,
            "the publication went on to today's fallback roll exactly once: the refused record did not fail it"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 1),
            "applied stays unrecorded, as for an unproven body"
        );
    }

    #[tokio::test]
    async fn bump_and_reset_generations_ignore_the_proven_record() {
        // The post-proof shape: the ConfigMap carries generation 2 of a body
        // the pods were never rolled onto (the template still serves
        // generation 1), and it remembers a proof of that body.
        let staged = || async {
            let fake = FakeKubeState::new();
            publish(&fake, 1, "policy-a").await;
            publish_configmap(&fake, 2, "policy-b").await;
            fake.annotate_proven_reload(&policy_sha("policy-b"), 2)
                .await;
            let token = fake.configmap_publication().await.2;
            (fake, token)
        };
        let sha256 = policy_sha("policy-b");

        // A bump generation: no readable baseline, so today's immediate roll.
        let (fake, token) = staged().await;
        let decision = converge_trustee_policy_generation(
            fake.client(),
            &fake_kbs_config(),
            2,
            &sha256,
            &token,
            false,
            PolicyReloadBaseline::NotProbing,
            true,
            false,
            Some(1),
        )
        .await
        .expect("a bump generation converges");
        assert_eq!(decision, GenerationDecision::Replace);
        assert_eq!(fake.trustee_rolls().await, 2, "exactly one roll");

        // A bootstrap reset: the deterministic roll.
        let (fake, token) = staged().await;
        let decision = converge_trustee_policy_generation(
            fake.client(),
            &fake_kbs_config(),
            2,
            &sha256,
            &token,
            true,
            PolicyReloadBaseline::Counts(5),
            true,
            false,
            Some(1),
        )
        .await
        .expect("a reset generation converges");
        assert_eq!(decision, GenerationDecision::Replace);
        assert_eq!(fake.trustee_rolls().await, 2, "exactly one roll");
    }

    #[tokio::test]
    async fn proven_pair_is_kept_by_a_token_retained_replace_and_removed_by_a_reminted_write() {
        let fake = FakeKubeState::new();
        let token = match publish_configmap(&fake, 2, "policy-a").await {
            ConfigMapConvergence::Replaced {
                publication_token,
                proven_sha256,
                proven_generation,
                ..
            } => {
                assert_eq!((proven_sha256, proven_generation), (None, None));
                publication_token
            }
            _ => panic!("a first publication replaces the ConfigMap"),
        };
        let sha256 = policy_sha("policy-a");
        fake.annotate_proven_reload(&sha256, 2).await;

        // Same body, higher generation: the token is retained and the pair
        // travels on the Replaced variant.
        match publish_configmap(&fake, 3, "policy-a").await {
            ConfigMapConvergence::Replaced {
                publication_token,
                proven_sha256,
                proven_generation,
                ..
            } => {
                assert_eq!(publication_token, token, "the token is retained");
                assert_eq!(proven_sha256.as_deref(), Some(sha256.as_str()));
                assert_eq!(proven_generation, Some(2));
            }
            _ => panic!("a newer generation replaces the ConfigMap"),
        }
        assert_eq!(
            fake.configmap_proven_reload().await,
            Some((sha256.clone(), "2".to_string())),
            "the written object still carries the pair"
        );

        // An unchanged pass reads the pair back on the Current variant.
        match publish_configmap(&fake, 3, "policy-a").await {
            ConfigMapConvergence::Current {
                proven_sha256,
                proven_generation,
                ..
            } => {
                assert_eq!(proven_sha256.as_deref(), Some(sha256.as_str()));
                assert_eq!(proven_generation, Some(2));
            }
            _ => panic!("the same generation and body is Current"),
        }

        // A changed body mints a new token and removes the pair in the same
        // write.
        match publish_configmap(&fake, 4, "policy-b").await {
            ConfigMapConvergence::Replaced {
                publication_token,
                proven_sha256,
                proven_generation,
                ..
            } => {
                assert_ne!(publication_token, token, "the token is re-minted");
                assert_eq!((proven_sha256, proven_generation), (None, None));
            }
            _ => panic!("a changed body replaces the ConfigMap"),
        }
        assert_eq!(
            fake.configmap_proven_reload().await,
            None,
            "the written object carries neither key"
        );
    }

    #[tokio::test]
    async fn repair_rewrite_and_bootstrap_reset_remove_the_proven_pair() {
        // A same-generation repair: a stale legacy writer changed only the
        // data, so the converger rewrites the right bytes and mints a fresh
        // token.
        let fake = FakeKubeState::new();
        publish_configmap(&fake, 4, "policy-a").await;
        let token = fake.configmap_publication().await.2;
        fake.annotate_proven_reload(&policy_sha("policy-a"), 4)
            .await;
        fake.overwrite_configmap_policy_body("policy-legacy").await;
        match publish_configmap(&fake, 4, "policy-a").await {
            ConfigMapConvergence::Replaced {
                publication_token,
                proven_sha256,
                proven_generation,
                ..
            } => {
                assert_ne!(publication_token, token, "a repair re-mints the token");
                assert_eq!((proven_sha256, proven_generation), (None, None));
            }
            _ => panic!("a repair rewrite replaces the ConfigMap"),
        }
        assert_eq!(
            fake.configmap_proven_reload().await,
            None,
            "the repair leaves neither key"
        );

        // A bootstrap reset writes under allow_generation_reset.
        let fake = FakeKubeState::new();
        publish_configmap(&fake, 4, "policy-a").await;
        fake.annotate_proven_reload(&policy_sha("policy-a"), 4)
            .await;
        let config = fake_kbs_config();
        let cm_api: Api<ConfigMap> = Api::namespaced(fake.client(), &config.namespace);
        match converge_signed_policy_configmap(
            &cm_api,
            &config,
            1,
            "policy-a",
            &policy_sha("policy-a"),
            true,
        )
        .await
        .expect("a bootstrap reset replaces the ConfigMap")
        {
            ConfigMapConvergence::Replaced {
                proven_sha256,
                proven_generation,
                ..
            } => assert_eq!((proven_sha256, proven_generation), (None, None)),
            _ => panic!("a reset replaces the ConfigMap"),
        }
        assert_eq!(fake.configmap_publication().await.0, "1");
        assert_eq!(
            fake.configmap_proven_reload().await,
            None,
            "the reset leaves neither key"
        );
    }

    #[tokio::test]
    async fn steady_state_publication_converges_without_a_pod_template_roll_when_the_reload_fence_proves_the_live_body()
     {
        // Baseline 5 at the pre-write capture, 6 on the first post-write poll:
        // the reload task observed the newly published body.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_reload_fence_happy", metrics.probe_config())
                .await;
        let rolls_before = fake.trustee_rolls().await;
        let writes_before = fake.configmap_writes().await;

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("reconcile through the live-reload fence");

        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before,
            "the happy path must not patch the Trustee pod template (cap#439 route O2)"
        );
        assert_eq!(
            fake.configmap_writes().await,
            writes_before + 1,
            "the signed ConfigMap write is kept: exactly one publication"
        );
        assert!(
            metrics.requests() >= 2,
            "the fence must have captured the baseline and observed the advance"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "applied_generation is recorded once the live body is proven"
        );

        // The idle pass afterwards must not re-arm the fence for a body whose
        // counter will not advance again: no timeout wait, no extra write.
        let requests_before = metrics.requests();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("idle pass stays converged");
        assert_eq!(fake.trustee_rolls().await, rolls_before);
        assert_eq!(fake.configmap_writes().await, writes_before + 1);
        assert!(metrics.requests() <= requests_before + 1);
    }

    #[tokio::test]
    async fn reload_fence_wait_proves_on_counter_advance_with_equal_or_absent_served_hash() {
        // (a) The gauge-present happy path: the counter advances AND the
        // served hash equals the published body -> Proven, exactly two
        // GETs (one per poll, D4).
        let published = "aa".repeat(32);
        let previous = "11".repeat(32);
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        metrics.serve_served_policy_hashes(vec![Some(previous), Some(published.clone())]);
        let outcome = wait_for_trustee_policy_reload(&metrics.probe_config(), 5, &published).await;
        assert_eq!(
            outcome,
            PolicyReloadFenceOutcome::Proven,
            "counter advance + equal served hash must prove the reload"
        );
        assert_eq!(
            metrics.requests(),
            2,
            "one GET per poll: the first poll reads the pre-advance body, the second proves"
        );

        // (c) The gauge-ABSENT old-Trustee regression pin: the line missing,
        // the counter advances -> Proven exactly as today (the fence never
        // fails closed on a missing series, D5).
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        metrics.serve_served_policy_hashes(vec![None, None]);
        let outcome = wait_for_trustee_policy_reload(&metrics.probe_config(), 5, &published).await;
        assert_eq!(
            outcome,
            PolicyReloadFenceOutcome::Proven,
            "an old Trustee without the gauge keeps today's counter-only proof"
        );
    }

    /// A `tracing` writer that keeps what it is given, to assert the WARN a
    /// refused record must log (the crate's own idiom, as in the status
    /// route's probe tests).
    struct CapturedKbsLogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedKbsLogWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("captured log mutex").extend(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured_warn_logs() -> (
        std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        tracing::subscriber::DefaultGuard,
    ) {
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer({
                let logs = std::sync::Arc::clone(&logs);
                move || CapturedKbsLogWriter(std::sync::Arc::clone(&logs))
            })
            .finish();
        (
            std::sync::Arc::clone(&logs),
            tracing::subscriber::set_default(subscriber),
        )
    }

    /// Body B for the rollback shape: what the pre-#541 binary publishes
    /// between its two publications of body A.
    const LEGACY_BODY_B: &str = "package policy\nresource_bindings := {}\nowner_resource_bindings := {}\ndefault allow := false\n";

    /// The rollback shape's staging (cap#541 hardening): publication A proves
    /// and is remembered at generation 2. A pre-#541 binary does not know the
    /// two proven keys, so its writer — a full-object PUT of the fetched
    /// ConfigMap — carries them across its own body changes: it puts body B
    /// on the ConfigMap, then body A again, while the Trustee keeps serving
    /// B. The durable line moves to generation 4 by two enqueues over the
    /// unchanged candidate set, so this binary's next pass publishes body A
    /// at generation 4 to a ConfigMap that is already Current for it: no
    /// write of ours clears the pair first. `gauge` scripts the served hash
    /// per GET index; index 0 is publication A's baseline, index 1 its proof
    /// (the gauge absent there: the counter alone proves A), index 2 the next
    /// pass's baseline and index 3 the short-circuit's confirming read.
    #[allow(clippy::type_complexity)]
    async fn stage_rollback_shaped_stale_pair(
        fixture: &str,
        gauge: Vec<Option<String>>,
    ) -> (
        ReloadMetricsServer,
        FakeKubeState,
        KbsPolicyConfig,
        sqlx::PgPool,
        (String, String),
        String,
        usize,
        u64,
        crate::test_support::IsolatedDatabaseCleanup,
    ) {
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        metrics.serve_served_policy_hashes(gauge);
        let (fake, config, pool, cleanup) =
            reload_fence_publication_fixture(fixture, metrics.probe_config()).await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("publication A proves through the live-reload fence");
        let proven = fake
            .configmap_proven_reload()
            .await
            .expect("the ConfigMap carries the proven pair");
        let body_a = fake.configmap_policy().await.expect("the published body");
        assert_ne!(body_a, LEGACY_BODY_B);
        assert_eq!(proven.0, policy_sha(&body_a), "the pair names body A");
        let rolls_after_proof = fake.trustee_rolls().await;
        let fallbacks_before =
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed);

        assert_eq!(enqueue_next_signed_policy_generation(&pool).await, 3);
        assert_eq!(enqueue_next_signed_policy_generation(&pool).await, 4);
        fake.legacy_publish_configmap(3, LEGACY_BODY_B).await;
        fake.legacy_publish_configmap(4, &body_a).await;
        assert_eq!(
            fake.configmap_proven_reload().await,
            Some(proven.clone()),
            "the pre-#541 writer carried the pair across both body changes"
        );
        (
            metrics,
            fake,
            config,
            pool,
            proven,
            body_a,
            rolls_after_proof,
            fallbacks_before,
            cleanup,
        )
    }

    /// Drive the staged publication and assert it did NOT short-circuit: the
    /// fence was armed and timed out, the fallback roll put the Trustee on
    /// body A — exactly one roll — and the generation was recorded applied.
    #[allow(clippy::too_many_arguments)]
    async fn assert_stale_pair_takes_the_fallback_roll(
        metrics: &ReloadMetricsServer,
        fake: &FakeKubeState,
        config: &KbsPolicyConfig,
        pool: &sqlx::PgPool,
        proven: &(String, String),
        served_a: &str,
        rolls_after_proof: usize,
        fallbacks_before: u64,
    ) {
        let requests_before = metrics.requests();
        let writes_before = fake.configmap_writes().await;
        reconcile_pending_signed_policy_artifacts_with_client(pool, config, None, fake.client())
            .await
            .expect("the vetoed publication converges through the fence's fallback");

        assert_eq!(
            fake.configmap_writes().await,
            writes_before,
            "the ConfigMap was Current for this body: nothing of ours cleared the pair"
        );
        assert_eq!(
            fake.configmap_proven_reload().await,
            Some(proven.clone()),
            "the record is confirmed at use, not cleared: the stale pair is still annotated"
        );
        assert!(
            metrics.requests() >= requests_before + 3,
            "the baseline capture, the vetoing gauge read and the fence's polls consulted the probe"
        );
        assert_eq!(
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed),
            fallbacks_before + 1,
            "the fence was armed and timed out: the fallback is recorded"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_after_proof + 1,
            "must NOT short-circuit: exactly one roll put the Trustee on body A"
        );
        assert_eq!(
            fake.template_publication().await.1,
            served_a,
            "the pod template names body A"
        );
        assert_eq!(reconciliation_state(pool).await, (4, 4));
    }

    /// cap#541 hardening, the rollback shape. A pre-#541 binary does not know
    /// the two proven keys, so its writer — a full-object PUT of the fetched
    /// ConfigMap — carries them across its own body changes. It publishes body
    /// B, then body A again, while the Trustee keeps serving B; the ConfigMap
    /// that comes back reads Current for body A with a pair that vouches for
    /// A. Before this change that pair short-circuited the publication: no
    /// fence, no roll, the Trustee left on B. The confirming gauge read must
    /// veto it, and the publication must take the fence and its fallback roll.
    #[tokio::test]
    async fn rollback_shaped_stale_pair_is_vetoed_by_the_served_hash_gauge() {
        // From index 3 on — the confirming read and every fence poll — the
        // Trustee serves body B. The counter never advances again.
        let served_b = policy_sha(LEGACY_BODY_B);
        let (
            metrics,
            fake,
            config,
            pool,
            proven,
            body_a,
            rolls_after_proof,
            fallbacks_before,
            _cleanup,
        ) = stage_rollback_shaped_stale_pair(
            "kbs_proven_rollback_pair",
            vec![None, None, None, Some(served_b)],
        )
        .await;
        assert_stale_pair_takes_the_fallback_roll(
            &metrics,
            &fake,
            &config,
            &pool,
            &proven,
            &policy_sha(&body_a),
            rolls_after_proof,
            fallbacks_before,
        )
        .await;

        // The Trustee is on body A and its template says so: the next
        // same-body generation converges on #533's template rule with no
        // further roll.
        let requests_settled = metrics.requests();
        assert_eq!(enqueue_next_signed_policy_generation(&pool).await, 5);
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the next same-body generation converges");
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_after_proof + 1,
            "no second roll"
        );
        assert_eq!(
            metrics.requests(),
            requests_settled + 1,
            "only the pre-write baseline capture: the template already names this body"
        );
        assert_eq!(reconciliation_state(&pool).await, (5, 5));
    }

    /// cap#561 review: a veto stays in force for the rest of the converge
    /// call. After the mismatch the fence times out, and the Deployment
    /// reread of the next CAS iteration must not consult the record again: a
    /// gauge gone absent at that moment — or an endpoint that cannot be read
    /// — would otherwise let the same stale pair short-circuit and stamp the
    /// generation applied without the roll. The proof is evaluated once per
    /// call, before the first fence attempt.
    #[tokio::test]
    async fn a_veto_is_not_reopened_by_the_reread_after_the_fence_times_out() {
        // As in the rollback-shaped test, but the gauge is absent from the
        // fence's polls on (index 4 onwards): only the confirming read at
        // index 3 ever sees body B.
        let served_b = policy_sha(LEGACY_BODY_B);
        let (
            metrics,
            fake,
            config,
            pool,
            proven,
            body_a,
            rolls_after_proof,
            fallbacks_before,
            _cleanup,
        ) = stage_rollback_shaped_stale_pair(
            "kbs_proven_veto_sticks",
            vec![None, None, None, Some(served_b), None],
        )
        .await;
        assert_stale_pair_takes_the_fallback_roll(
            &metrics,
            &fake,
            &config,
            &pool,
            &proven,
            &policy_sha(&body_a),
            rolls_after_proof,
            fallbacks_before,
        )
        .await;
    }

    /// cap#541 hardening: a record the API server refuses with something
    /// other than the 422 of a failed `test` — here 403, the answer where the
    /// Role lacks `patch` on the policy ConfigMap. It WARNs, and the
    /// publication stays converged: the record never fails a publication.
    /// (The crate's error Display is redacted by design, so the WARN names the
    /// failure class; the API server's HTTP status code rides beside it —
    /// cap#561 follow-up 3.)
    #[tokio::test]
    async fn proven_record_refused_with_403_warns_and_the_publication_still_converges() {
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_record_403", metrics.probe_config()).await;
        fake.0.lock().await.refuse_proven_patches_with = Some(403);
        let (logs, _guard) = captured_warn_logs();
        let rolls_before = fake.trustee_rolls().await;

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("a refused record never fails the publication");

        assert_eq!(
            fake.configmap_proven_patches().await,
            1,
            "the record was attempted exactly once"
        );
        assert_eq!(
            fake.configmap_proven_reload().await,
            None,
            "nothing was recorded"
        );
        let text = String::from_utf8(logs.lock().expect("captured log mutex").clone())
            .expect("captured logs are UTF-8");
        assert!(
            text.contains("recording the proven KBS policy reload on the policy ConfigMap failed"),
            "the WARN names the failed record: {text}"
        );
        assert!(
            text.contains("error=Kubernetes mutating request failed"),
            "the WARN carries the failure, in the crate's redacted form: {text}"
        );
        assert!(
            text.contains("status_code=403"),
            "the WARN carries the API server's HTTP status code: {text}"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before,
            "proved in place: no roll"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "the publication converged and was recorded as applied"
        );
    }

    /// cap#541 hardening, end to end: a ConfigMap that is Current — no write
    /// — for the pending generation and carries the pair short-circuits
    /// through `reconcile_signed_policy_once`, the lease-wrapped entry point,
    /// and releases the global fence.
    #[tokio::test]
    async fn current_configmap_with_a_pair_short_circuits_through_reconcile_signed_policy_once() {
        // Index 0 is publication A's baseline, index 1 its proof (gauge
        // absent), index 2 the same-body generation 3's baseline and index 3
        // its confirming read; index 4 and 5 are the entry point's baseline
        // and confirming read for the same pass. From index 3 on the gauge
        // reads body A.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_proven_entry_point", metrics.probe_config())
                .await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("publication A proves through the live-reload fence");
        let proven = fake
            .configmap_proven_reload()
            .await
            .expect("the ConfigMap carries the proven pair");
        let served_a = policy_sha(&fake.configmap_policy().await.expect("the published body"));
        assert_eq!(proven.0, served_a);
        metrics.serve_served_policy_hashes(vec![None, None, None, Some(served_a.clone())]);
        let rolls_after_proof = fake.trustee_rolls().await;
        assert_same_body_generation_is_already_served(
            &metrics,
            &fake,
            &config,
            &pool,
            &proven,
            rolls_after_proof,
            3,
        )
        .await;

        // The crash window between a ConfigMap write and the convergence's
        // return: the ConfigMap is Current for generation 3 and carries the
        // pair, while the durable applied line is still at 2.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET applied_generation = 2,
                    applied_policy_sha256 = NULL,
                    applied_publication_token = NULL
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("rewind the applied line into the crash window");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.kbs_policy = Some(config);
        let requests_before = metrics.requests();
        let writes_before = fake.configmap_writes().await;

        TEST_KUBE_CLIENT
            .scope(fake.client(), reconcile_signed_policy_once(&state))
            .await
            .expect("the entry point converges the pending generation");

        assert_eq!(
            fake.configmap_writes().await,
            writes_before,
            "no write: the ConfigMap was Current"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_after_proof,
            "no roll: the pair was confirmed"
        );
        assert_eq!(
            metrics.requests(),
            requests_before + 2,
            "the baseline capture and the one confirming gauge read"
        );
        assert_eq!(reconciliation_state(&pool).await, (3, 3));
        assert!(
            kbs_fence_claimable(&state).await,
            "the lease wrapper released the global fence"
        );
    }

    /// cap#541 hardening: supersession found after the ConfigMap read wins
    /// over the remembered proof. The ConfigMap hands the pair down for the
    /// body being published, and the Deployment read that follows finds a
    /// newer generation already rolled: the publication is Superseded before
    /// the short-circuit is reached — no Current, no roll, no gauge read.
    #[tokio::test]
    async fn superseded_template_read_after_the_configmap_read_never_short_circuits() {
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;
        publish_configmap(&fake, 2, "policy-a").await;
        let sha256 = policy_sha("policy-a");
        fake.annotate_proven_reload(&sha256, 2).await;
        // This publication's ConfigMap read, before anything else wrote: it
        // hands down the pair and the token for generation 5 of body A.
        let token = fake.configmap_publication().await.2;
        // A superseding writer then publishes generation 6 of body B and
        // rolls the Trustee onto it.
        publish(&fake, 6, "policy-b").await;
        let config = KbsPolicyConfig {
            policy_probe: Some(Box::new(metrics.probe_config())),
            ..fake_kbs_config()
        };

        let decision = converge_trustee_policy_generation(
            fake.client(),
            &config,
            5,
            &sha256,
            &token,
            false,
            PolicyReloadBaseline::Counts(5),
            true,
            false,
            Some(2),
        )
        .await
        .expect("the superseded publication answers");

        assert_eq!(decision, GenerationDecision::Superseded);
        assert_eq!(
            metrics.requests(),
            0,
            "the short-circuit path was never reached: no gauge read"
        );
        assert_eq!(fake.trustee_rolls().await, 2, "no roll of ours");
    }

    /// cap#561 follow-up 1: the pod template names the body being published
    /// (a roll stamped it), but the pre-write record named ANOTHER body — an
    /// in-place reload happened since that roll — so the template-hash arm
    /// confirms with the served-policy-hash gauge before it answers. The
    /// Trustee serves that other body: the arm is vetoed and the publication
    /// takes the fence (its fallback roll here, the fence timing out), never
    /// a bare Current over a stale template.
    #[tokio::test]
    async fn a_stale_template_body_hash_is_vetoed_by_the_served_hash_gauge() {
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        metrics.serve_served_policy_hashes(vec![Some(policy_sha("policy-b"))]);
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;
        // body B in place of A, then A again under a fresh token: the
        // publication token no longer matches the template's stamp, so only
        // the template's body hash can answer for it
        publish_configmap(&fake, 2, "policy-b").await;
        publish_configmap(&fake, 3, "policy-a").await;
        let sha256 = policy_sha("policy-a");
        let token = fake.configmap_publication().await.2;
        let config = KbsPolicyConfig {
            policy_probe: Some(Box::new(metrics.probe_config())),
            ..fake_kbs_config()
        };
        let rolls_before = fake.trustee_rolls().await;

        let decision = converge_trustee_policy_generation(
            fake.client(),
            &config,
            3,
            &sha256,
            &token,
            false,
            PolicyReloadBaseline::Counts(5),
            false,
            true,
            None,
        )
        .await
        .expect("the vetoed publication answers");

        assert_eq!(
            decision,
            GenerationDecision::Replace,
            "vetoed: the fence, then its fallback roll — never a bare Current"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "exactly one roll of ours"
        );
        assert!(metrics.requests() >= 1, "the gauge was read");
    }

    /// The control for the test above: the same template and body with no
    /// record of another body before the write — the common same-body
    /// republication — answers Current as before, with no gauge read and no
    /// roll (the arm's cost stays zero where nothing can be stale).
    #[tokio::test]
    async fn a_template_body_hash_without_a_stale_record_answers_current_without_a_read() {
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let fake = FakeKubeState::new();
        publish(&fake, 1, "policy-a").await;
        // body B in place of A, then A again under a fresh token: the
        // publication token no longer matches the template's stamp, so only
        // the template's body hash can answer for it
        publish_configmap(&fake, 2, "policy-b").await;
        publish_configmap(&fake, 3, "policy-a").await;
        let sha256 = policy_sha("policy-a");
        let token = fake.configmap_publication().await.2;
        let config = KbsPolicyConfig {
            policy_probe: Some(Box::new(metrics.probe_config())),
            ..fake_kbs_config()
        };
        let rolls_before = fake.trustee_rolls().await;

        let decision = converge_trustee_policy_generation(
            fake.client(),
            &config,
            3,
            &sha256,
            &token,
            false,
            PolicyReloadBaseline::Counts(5),
            false,
            false,
            None,
        )
        .await
        .expect("the publication answers");

        assert_eq!(decision, GenerationDecision::Current);
        assert_eq!(metrics.requests(), 0, "no gauge read");
        assert_eq!(fake.trustee_rolls().await, rolls_before, "no roll");
    }

    #[tokio::test]
    async fn reload_fence_wait_with_a_present_mismatched_hash_keeps_waiting_and_names_the_mismatch()
    {
        // (b) Present mismatch: the counter advances but the served hash
        // differs (a late kubelet sync of the PREVIOUS body — the ambiguity
        // this closes) -> keeps waiting to the fence timeout, then the
        // existing fallback roll: TimedOutServedHashMismatch.
        let published = "aa".repeat(32);
        let served = "bb".repeat(32);
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        metrics.serve_served_policy_hashes(vec![Some(served)]);
        let probe = metrics.probe_config();
        let outcome = wait_for_trustee_policy_reload(&probe, 5, &published).await;
        assert_eq!(
            outcome,
            PolicyReloadFenceOutcome::TimedOutServedHashMismatch,
            "a counter advance for the previous body must not prove this publication"
        );
        // D4: ONE GET per poll — both readers take the same body. The 600 ms
        // bound with a 50 ms poll is at most ~13 polls; a double-fetching
        // loop (one GET per reader) would need twice that.
        assert!(
            metrics.requests() < 20,
            "one GET per poll expected, got {} requests",
            metrics.requests()
        );
        // The counter requirement stays (D5): without an advance the hash
        // alone proves nothing — (d) the conjunction.
        let metrics = ReloadMetricsServer::spawn(vec![5]).await;
        metrics.serve_served_policy_hashes(vec![Some(published.clone())]);
        let outcome = wait_for_trustee_policy_reload(&metrics.probe_config(), 5, &published).await;
        assert_eq!(
            outcome,
            PolicyReloadFenceOutcome::TimedOutCounterSilent,
            "a startup-set gauge reading the published hash must not prove a reload (a hash-only proof would trust a dead reload task)"
        );
    }

    #[test]
    fn reload_fence_timeout_reason_distinguishes_the_two_shapes() {
        // D6: one log shape, two causes.
        assert_eq!(
            reload_fence_timeout_reason(Some(PolicyReloadFenceOutcome::TimedOutCounterSilent)),
            "reload fence timed out"
        );
        assert_eq!(
            reload_fence_timeout_reason(Some(PolicyReloadFenceOutcome::TimedOutServedHashMismatch)),
            "reload fence timed out (served policy hash mismatch)"
        );
        // A probe-less or vanished-probe timeout keeps the plain reason.
        assert_eq!(reload_fence_timeout_reason(None), "reload fence timed out");
        assert_eq!(
            reload_fence_timeout_reason(Some(PolicyReloadFenceOutcome::Proven)),
            "reload fence timed out"
        );
    }

    #[test]
    fn served_policy_hash_reader_parses_the_exact_series_text() {
        // (e) Reader units, against the exact series text the Trustee
        // exports (D11): one value-1 child parses.
        let published = "aa".repeat(32);
        let other = "bb".repeat(32);
        let body = format!(
            "# HELP kbs_served_policy_sha256 The SHA-256 of the policy body the policy storage currently serves.\n\
             # TYPE kbs_served_policy_sha256 gauge\n\
             kbs_served_policy_sha256{{sha256=\"{published}\"}} 1\n"
        );
        assert_eq!(
            parse_served_policy_sha256(&body, &published),
            ServedPolicyHash::Equal
        );
        assert_eq!(
            parse_served_policy_sha256(&body, &other),
            ServedPolicyHash::NotEqual
        );

        // Two value-1 lines -> NotEqual (an ambiguous gauge, never a proof).
        let churned = format!(
            "kbs_served_policy_sha256{{sha256=\"{published}\"}} 1\n\
             kbs_served_policy_sha256{{sha256=\"{other}\"}} 1\n"
        );
        assert_eq!(
            parse_served_policy_sha256(&churned, &published),
            ServedPolicyHash::NotEqual
        );

        // A malformed label set (a label that is not `sha256`) -> NotEqual.
        let malformed = format!("kbs_served_policy_sha256{{digest=\"{published}\"}} 1\n");
        assert_eq!(
            parse_served_policy_sha256(&malformed, &published),
            ServedPolicyHash::NotEqual
        );

        // Uppercase hex -> NotEqual (the contract is 64 LOWERCASE hex).
        let uppercase = format!(
            "kbs_served_policy_sha256{{sha256=\"{}\"}} 1\n",
            published.to_uppercase()
        );
        assert_eq!(
            parse_served_policy_sha256(&uppercase, &published),
            ServedPolicyHash::NotEqual
        );

        // A missing value token -> NotEqual (malformed).
        let valueless = format!("kbs_served_policy_sha256{{sha256=\"{published}\"}}\n");
        assert_eq!(
            parse_served_policy_sha256(&valueless, &published),
            ServedPolicyHash::NotEqual
        );

        // No gauge line at all -> Absent (an old Trustee image).
        let gaugeless = "kbs_policy_reloads_total 7\n";
        assert_eq!(
            parse_served_policy_sha256(gaugeless, &published),
            ServedPolicyHash::Absent
        );

        // A differently named series sharing the prefix is ignored: not
        // this gauge (no brace), not the counter.
        let prefix_sharing = format!(
            "kbs_served_policy_sha256_seconds 9\n\
             kbs_policy_reloads_total_ever 5\n\
             kbs_served_policy_sha256{{sha256=\"{published}\"}} 1\n\
             kbs_policy_reloads_total 7\n"
        );
        assert_eq!(
            parse_served_policy_sha256(&prefix_sharing, &published),
            ServedPolicyHash::Equal
        );
        assert_eq!(parse_policy_reload_count(&prefix_sharing), Some(7));

        // (f) The existing counter reader is unaffected by a labeled line
        // placed before and after it (the exact-name find, byte-for-byte).
        let labeled_around = format!(
            "kbs_served_policy_sha256{{sha256=\"{published}\"}} 1\n\
             kbs_policy_reloads_total 7\n\
             kbs_served_policy_sha256{{sha256=\"{other}\"}} 1\n"
        );
        assert_eq!(parse_policy_reload_count(&labeled_around), Some(7));
    }

    #[tokio::test]
    async fn gauge_present_and_equal_proves_the_publication_without_a_roll() {
        // (a-int) The gauge-present happy path through the full reconciler:
        // counter advances AND the served hash equals the published body
        // -> Current, applied recorded, no pod-template roll, no fallback.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_gauge_happy", metrics.probe_config()).await;
        let published = expected_published_policy_sha256_hex(&pool, &config).await;
        metrics.serve_served_policy_hashes(vec![Some("11".repeat(32)), Some(published)]);
        let rolls_before = fake.trustee_rolls().await;
        let writes_before = fake.configmap_writes().await;
        let fallbacks_before =
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed);

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("reconcile through the reload fence with the served hash equal");

        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before,
            "the hash-equal proof must not patch the Trustee pod template"
        );
        assert_eq!(
            fake.configmap_writes().await,
            writes_before + 1,
            "the signed ConfigMap write is kept: exactly one publication"
        );
        assert_eq!(
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed),
            fallbacks_before,
            "a proven publication records no fallback"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "applied_generation is recorded once the served body is proven equal"
        );
    }

    #[tokio::test]
    async fn gauge_mismatch_with_the_counter_advanced_keeps_applied_unrecorded_until_the_roll() {
        // (b-int) The ambiguity this closes: the counter advances (a late
        // kubelet sync reloading the PREVIOUS body) but the served hash
        // differs -> the fence keeps waiting, times out, falls back to the
        // pod-template roll; applied_generation is recorded only after the
        // roll converges, never on the counter alone.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_gauge_mismatch", metrics.probe_config()).await;
        metrics.serve_served_policy_hashes(vec![Some("22".repeat(32))]);
        let rolls_before = fake.trustee_rolls().await;
        let writes_before = fake.configmap_writes().await;
        let fallbacks_before =
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed);

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the fallback roll converges the publication despite the veto");

        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "the veto must fall back to the existing pod-template roll"
        );
        assert_eq!(
            fake.configmap_writes().await,
            writes_before + 1,
            "the signed ConfigMap write is kept: one publication, then the fallback"
        );
        assert!(
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed)
                > fallbacks_before,
            "the mismatch timeout records the fallback (exact +1 is pinned by the counter-silent test; cap#399 lands the suite-wide serialization of this process-global counter)"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "applied_generation is recorded only after the fallback roll converged"
        );
    }

    /// The policy body the fixture's next reconcile will publish, hashed
    /// exactly as the reconciler will hash it (`policy_sha256_hex`,
    /// decision D3's cross-repo equality): the same candidate selection and
    /// the same body render over the same committed rows.
    async fn expected_published_policy_sha256_hex(
        pool: &sqlx::PgPool,
        config: &KbsPolicyConfig,
    ) -> String {
        let candidates = load_signed_policy_candidates(pool, config.signed_policy_retention)
            .await
            .expect("load signed policy candidates");
        let selected = select_signed_policy_artifacts_for_policy_body(
            candidates,
            config.signed_policy_max_bytes,
        )
        .expect("select signed policy artifacts");
        let body =
            signed_policy_artifact_policy_body(&selected).expect("render signed policy body");
        hex::encode(Sha256::digest(body.as_bytes()))
    }

    #[tokio::test]
    async fn gauge_present_and_equal_does_not_prove_a_silent_counter() {
        // (d-int) The conjunction through the full reconciler: the served
        // hash equals the published body but the counter never advances
        // (a startup-set gauge while the reload task is dead) -> timeout,
        // fallback roll, applied recorded only after the roll.
        let metrics = ReloadMetricsServer::spawn(vec![5]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_gauge_counter_silent", metrics.probe_config())
                .await;
        let published = expected_published_policy_sha256_hex(&pool, &config).await;
        metrics.serve_served_policy_hashes(vec![Some(published)]);
        let rolls_before = fake.trustee_rolls().await;

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the counter-silent timeout falls back to the roll");

        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "a hash-only proof must not skip the roll (the counter requirement stays)"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "applied_generation is recorded after the fallback roll converged"
        );
    }

    #[tokio::test]
    async fn reload_fence_timeout_falls_back_to_exactly_one_pod_template_roll_and_records_it() {
        // The counter never advances: the fence cannot prove the reload (an
        // image without the reload task, or reload disabled).
        let metrics = ReloadMetricsServer::spawn(vec![5]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_reload_fence_fallback", metrics.probe_config())
                .await;
        let rolls_before = fake.trustee_rolls().await;
        let writes_before = fake.configmap_writes().await;
        let fallbacks_before =
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed);

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the fallback roll still converges the publication");

        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "the fallback must fire the existing pod-template roll exactly once (D-B)"
        );
        assert_eq!(
            fake.configmap_writes().await,
            writes_before + 1,
            "the signed ConfigMap write is kept: one publication, then the fallback"
        );
        assert_eq!(
            KBS_POLICY_RELOAD_FALLBACK_ROLLS.load(std::sync::atomic::Ordering::Relaxed),
            fallbacks_before + 1,
            "the fallback is recorded (kbs_policy_reload_fallback_rolls_total +1)"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "applied_generation is recorded only after the fallback roll converged"
        );
    }

    #[tokio::test]
    async fn applied_generation_is_not_recorded_while_the_live_body_is_unproven_and_the_roll_fails()
    {
        // The counter never advances AND the fallback pod-template roll
        // cannot land: nothing proved the served body, so applied_generation
        // must stay at its phase-A value while the generation-2 ConfigMap
        // publication itself did land.
        let metrics = ReloadMetricsServer::spawn(vec![5]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_reload_fence_unproven", metrics.probe_config())
                .await;
        fake.0.lock().await.fail_deployment_writes = true;
        let writes_before = fake.configmap_writes().await;

        let result = reconcile_pending_signed_policy_artifacts_with_client(
            &pool,
            &config,
            None,
            fake.client(),
        )
        .await;
        assert!(
            result.is_err(),
            "a publication whose live body is unproven and whose fallback roll fails must not report success"
        );

        assert_eq!(
            fake.configmap_writes().await,
            writes_before + 1,
            "the signed ConfigMap write landed before the fence"
        );
        assert_eq!(
            fake.0.lock().await.deployment_write_failures,
            1,
            "the fallback roll was attempted exactly once and failed"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 1),
            "applied_generation is recorded only once the live body is proven or rolled"
        );
    }

    #[tokio::test]
    async fn withdrawal_bump_generations_take_the_deterministic_roll_not_the_fence() {
        // A generation carrying a withdrawal bump (signer rotation's
        // revocation) must not accept a delayed reload as its proof of
        // effect: even with a probe whose counter WOULD advance, the
        // publication rolls deterministically and the probe is never
        // consulted — not even for the baseline.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_reload_fence_withdrawal", metrics.probe_config())
                .await;
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET withdrawal_bumps_owed = 1 WHERE singleton",
        )
        .execute(&pool)
        .await
        .expect("owe one withdrawal bump");
        let requests_before = metrics.requests();
        let rolls_before = fake.trustee_rolls().await;

        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the withdrawal publication converges through the roll");

        assert_eq!(metrics.requests(), requests_before);
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "an authority-reducing generation rolls deterministically"
        );
        assert_eq!(
            reconciliation_state(&pool).await,
            (3, 3),
            "the withdrawal generation (desired 2 + one bump) is applied through the roll"
        );
    }

    #[tokio::test]
    async fn an_interrupted_same_generation_repair_reconverges_trustee_not_the_idle_shortcut() {
        // Phase B first CONVERGES through the fence: generation 2 is applied
        // with its publication token recorded (migration 0095), so the idle
        // shortcut is live. Then the ConfigMap is overwritten externally and
        // CAP's repair lands but is interrupted before Trustee convergence —
        // the repaired body carries a FRESH token, so the next pass must not
        // treat the pre-repair applied record as proof: it re-converges
        // (here: the fence times out on a flat counter, the fallback roll
        // fires) and records the new token. Removing the token check from
        // the shortcut would let this pass report success over the
        // corruption, so this test fails without it.
        let metrics = ReloadMetricsServer::spawn(vec![5, 6]).await;
        let (fake, config, pool, _cleanup) =
            reload_fence_publication_fixture("kbs_reload_fence_repair", metrics.probe_config())
                .await;
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("phase B converges through the fence before the corruption");
        let token_before: Option<String> = sqlx::query_scalar(
            "SELECT applied_publication_token
               FROM kbs_signed_policy_reconciliation WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .expect("read the applied token before the corruption");
        assert!(token_before.is_some(), "the fence proof records its token");
        let rolls_before = fake.trustee_rolls().await;
        let writes_before = fake.configmap_writes().await;

        // The desired body as the last converged publication left it (B2).
        let desired_body = {
            let state = fake.0.lock().await;
            state
                .configmap
                .as_ref()
                .and_then(|configmap| configmap.data.as_ref())
                .and_then(|data| data.get(&config.policy_key))
                .cloned()
                .expect("converged body present")
        };
        // The external overwrite: an unknown writer replaces the body behind
        // CAP's back at the same resourceVersion.
        {
            let mut state = fake.0.lock().await;
            let configmap = state.configmap.as_mut().expect("live ConfigMap");
            configmap.data.get_or_insert_with(Default::default).insert(
                "resource-policy".to_string(),
                "package policy\nresource_bindings := {}\nowner_resource_bindings := {}\n"
                    .to_string(),
            );
        }
        // CAP's repair of that overwrite, performed OUTSIDE a full reconcile
        // pass: the ConfigMap write lands (minting a fresh publication
        // token) and the process stops before Trustee convergence — the
        // interrupted repair the durable applied record must not vouch for.
        let cm_api: Api<ConfigMap> = Api::namespaced(fake.client(), &config.namespace);
        converge_signed_policy_configmap(
            &cm_api,
            &config,
            2,
            &desired_body,
            &policy_sha(&desired_body),
            false,
        )
        .await
        .expect("repair the overwritten ConfigMap outside a reconcile pass");
        // The interrupted state, made observable: the live ConfigMap carries
        // a fresh token the durable applied record does not know, and no
        // reconcile pass has touched it. If the simulated interruption were
        // removed (the repair folded into the next pass instead), this
        // assertion still holds but the pass below would repair in-pass and
        // the fence would never be consulted — pinned by the request count.
        let live_token = fake.configmap_publication().await.2;
        assert_ne!(
            token_before.as_deref(),
            Some(live_token.as_str()),
            "the interrupted repair minted a fresh token"
        );
        let requests_before_reconcile = metrics.requests();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the interrupted repair is reconverged by the next pass");
        assert!(
            metrics.requests() > requests_before_reconcile,
            "the pass consulted the fence: the shortcut was not taken over the interrupted repair"
        );

        assert!(
            fake.configmap_writes().await > writes_before,
            "the corrupted ConfigMap is repaired"
        );
        assert_eq!(
            fake.trustee_rolls().await,
            rolls_before + 1,
            "the repair pass must not take the idle shortcut: Trustee converges (fence flat -> fallback roll)"
        );
        let token_after: Option<String> = sqlx::query_scalar(
            "SELECT applied_publication_token
               FROM kbs_signed_policy_reconciliation WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .expect("read the applied token after the repair");
        assert_ne!(token_before, token_after);
        assert_eq!(
            reconciliation_state(&pool).await,
            (2, 2),
            "the repaired generation is applied with its fresh token"
        );

        // With the fresh token durably recorded and the counter flat, the
        // next idle pass takes the shortcut again: no fence wait, no write.
        let requests_after_repair = metrics.requests();
        reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, fake.client())
            .await
            .expect("the repaired state stays converged");
        assert_eq!(fake.trustee_rolls().await, rolls_before + 1);
        assert!(metrics.requests() <= requests_after_repair + 1);
    }

    pub(crate) async fn insert_test_app(pool: &PgPool, status: &str) -> (Uuid, Uuid) {
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = app_id.simple().to_string();
        sqlx::query(
            "INSERT INTO organizations (id, name, cust_slug)
             VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(format!("kbs-authority-{suffix}"))
        .bind(&suffix[..8])
        .execute(pool)
        .await
        .expect("insert KBS test organization");
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, status
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                 $11::app_status_enum
             )",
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
        .expect("insert KBS test app");
        (org_id, app_id)
    }

    pub(crate) async fn insert_test_deployment(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
        status: &str,
        created_at: chrono::DateTime<Utc>,
    ) {
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, status, spec_snapshot, created_at
             ) VALUES ($1, $2, $3, $4::deploy_status_enum, '{}'::jsonb, $5)",
        )
        .bind(deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(status)
        .bind(created_at)
        .execute(pool)
        .await
        .expect("insert KBS test deployment");
    }

    async fn insert_test_deployment_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
        status: &str,
    ) {
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, status, spec_snapshot, created_at
             ) VALUES ($1, $2, $3, $4::deploy_status_enum, '{}'::jsonb, now())",
        )
        .bind(deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(status)
        .execute(&mut **tx)
        .await
        .expect("insert KBS test deployment");
    }

    /// Stamp spec_snapshot.setup_state. Supersession never rewrites it.
    /// Setup acceptance indicates the apply phase was entered, but teardown
    /// authority does not treat 'accepted' as a published workload spec.
    pub(crate) async fn set_test_setup_state(pool: &PgPool, deployment_id: Uuid, state: &str) {
        sqlx::query(
            "UPDATE deployments
                SET spec_snapshot = jsonb_set(
                        spec_snapshot,
                        '{setup_state}',
                        to_jsonb($2::text),
                        true
                    )
              WHERE id = $1",
        )
        .bind(deployment_id)
        .bind(state)
        .execute(pool)
        .await
        .expect("stamp KBS test setup state");
    }

    pub(crate) async fn mark_test_workload_published(pool: &PgPool, deployment_id: Uuid) {
        sqlx::query(
            "UPDATE deployments
                SET workload_spec_published_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("mark KBS test workload spec published");
    }

    /// Descriptor hash for a DB fixture artifact: workload_artifacts is keyed
    /// by descriptor_core_hash globally, so a bare repeated byte collides
    /// across tests (and leaked rows) on the shared test database. The prefix
    /// byte keeps fixture intent readable; the deployment id keeps it unique.
    fn unique_test_descriptor_hash(hash_byte: &str, deployment_id: Uuid) -> String {
        hex::encode(Sha256::digest(
            [
                hex::decode(hash_byte)
                    .expect("decode fixture hash byte")
                    .as_slice(),
                deployment_id.as_bytes().as_slice(),
            ]
            .concat(),
        ))
    }

    pub(crate) async fn insert_test_artifact(
        pool: &PgPool,
        app_id: Uuid,
        deployment_id: Uuid,
        hash_byte: &str,
    ) -> crate::signing_service::SignedPolicyArtifact {
        insert_sized_test_artifact(pool, app_id, deployment_id, hash_byte, 16).await
    }

    async fn insert_sized_test_artifact(
        pool: &PgPool,
        app_id: Uuid,
        deployment_id: Uuid,
        hash_byte: &str,
        payload_bytes: usize,
    ) -> crate::signing_service::SignedPolicyArtifact {
        let mut artifact = test_signed_policy_artifact(hash_byte, payload_bytes);
        artifact.metadata.descriptor_core_hash =
            unique_test_descriptor_hash(hash_byte, deployment_id);
        artifact.metadata.app_id = app_id.to_string();
        artifact.metadata.deploy_id = deployment_id.to_string();
        artifact.metadata.descriptor_signing_pubkey = "bb".repeat(32);
        let descriptor_hash = hex::decode(&artifact.metadata.descriptor_core_hash).unwrap();
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&descriptor_hash)
        .bind(app_id)
        .bind(deployment_id)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&artifact).unwrap())
        .execute(pool)
        .await
        .expect("insert sized KBS test artifact");
        artifact
    }

    /// Like insert_test_artifact, but lets each fixture pick its descriptor
    /// signer so keyring-rotation tests can distinguish removed and remaining
    /// members.
    async fn insert_test_artifact_signed_by(
        pool: &PgPool,
        app_id: Uuid,
        deployment_id: Uuid,
        hash_byte: &str,
        signer_hex: &str,
    ) -> crate::signing_service::SignedPolicyArtifact {
        let mut artifact = test_signed_policy_artifact(hash_byte, 16);
        artifact.metadata.descriptor_core_hash =
            unique_test_descriptor_hash(hash_byte, deployment_id);
        artifact.metadata.app_id = app_id.to_string();
        artifact.metadata.deploy_id = deployment_id.to_string();
        artifact.metadata.descriptor_signing_pubkey = signer_hex.repeat(32);
        let descriptor_hash = hex::decode(&artifact.metadata.descriptor_core_hash).unwrap();
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&descriptor_hash)
        .bind(app_id)
        .bind(deployment_id)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&artifact).unwrap())
        .execute(pool)
        .await
        .expect("insert KBS test artifact");
        artifact
    }

    pub(crate) async fn insert_test_job(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
        source_deployment_id: Uuid,
        artifact: Option<(Uuid, &crate::signing_service::SignedPolicyArtifact)>,
    ) {
        let artifact_deployment_id = artifact.map(|(deployment_id, _)| deployment_id);
        let artifact_hash = artifact
            .map(|(_, artifact)| hex::decode(&artifact.metadata.descriptor_core_hash).unwrap());
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state
             ) VALUES (
                 $1, $2, $3, $4, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $5, false, $6, $7, $8, NULL, 'completed'
             )",
        )
        .bind(deployment_id)
        .bind(app_id)
        .bind(org_id)
        .bind(source_deployment_id)
        .bind(vec![3u8; 32])
        .bind(artifact.is_some())
        .bind(artifact_deployment_id)
        .bind(artifact_hash)
        .execute(pool)
        .await
        .expect("insert KBS test apply job");
    }

    /// Insert one append-only org keyring version. The first member is the
    /// owner; the raw signature bytes are irrelevant to candidate selection.
    /// Returns the ids of the user and signing key rows it created so callers
    /// can clean them up without touching other tests' fixtures.
    pub(crate) async fn insert_test_keyring_version(
        pool: &PgPool,
        org_id: Uuid,
        version: i64,
        member_pubkeys: &[&str],
    ) -> (Uuid, Uuid) {
        let members: Vec<(&str, &str)> = member_pubkeys
            .iter()
            .enumerate()
            .map(|(index, pubkey)| (*pubkey, if index == 0 { "owner" } else { "deployer" }))
            .collect();
        insert_test_keyring_with_roles(pool, org_id, version, &members).await
    }

    /// Insert one append-only org keyring version whose member roles are
    /// chosen per member, so fixtures can exercise the non-deploy-role
    /// exclusion. The first member's pubkey signs the keyring row; the raw
    /// signature bytes are irrelevant to candidate selection. Returns the
    /// ids of the user and signing key rows it created.
    async fn insert_test_keyring_with_roles(
        pool: &PgPool,
        org_id: Uuid,
        version: i64,
        members_with_roles: &[(&str, &str)],
    ) -> (Uuid, Uuid) {
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'kbs keyring member')")
            .bind(user_id)
            .execute(pool)
            .await
            .expect("insert KBS keyring user");
        let signing_key_id = Uuid::new_v4();
        sqlx::query("INSERT INTO user_signing_keys (id, user_id, pubkey) VALUES ($1, $2, $3)")
            .bind(signing_key_id)
            .bind(user_id)
            .bind(hex::decode(members_with_roles[0].0).expect("decode owner keyring pubkey"))
            .execute(pool)
            .await
            .expect("insert KBS keyring signing key");
        let members: Vec<serde_json::Value> = members_with_roles
            .iter()
            .map(|(pubkey, role)| {
                serde_json::json!({
                    "user_id": user_id,
                    "pubkey": pubkey,
                    "role": role,
                    "added_at": "2026-01-01T00:00:00Z",
                })
            })
            .collect();
        let keyring = serde_json::json!({
            "org_id": org_id,
            "version": version,
            "members": members,
            "updated_at": "2026-01-01T00:00:00Z",
        });
        sqlx::query(
            "INSERT INTO org_keyrings (
                 org_id, version, keyring_payload, signature, signing_key_id
             ) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(org_id)
        .bind(version)
        .bind(serde_json::to_vec(&keyring).expect("serialize test keyring"))
        .bind(vec![9u8; 64])
        .bind(signing_key_id)
        .execute(pool)
        .await
        .expect("insert KBS test keyring version");
        (user_id, signing_key_id)
    }

    /// A workload artifact pinned to a legacy signer identity with the given
    /// measurements, mirroring what a signed deployment leaves behind. The
    /// image_ref and init-data hash derive from the measurement so fixtures
    /// can give distinct artifacts coincident measurements.
    async fn insert_signer_identity_artifact(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        (subject, issuer): (&str, &str),
        measurement: &[u8],
        descriptor_hash: &[u8],
        created_at: chrono::DateTime<Utc>,
    ) -> crate::signing_service::SignedPolicyArtifact {
        let deploy_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, created_at)
             VALUES ($1, $2, $3, 'healthy'::deploy_status_enum, '{}'::jsonb, $4)",
        )
        .bind(deploy_id)
        .bind(org_id)
        .bind(app_id)
        .bind(created_at)
        .execute(pool)
        .await
        .expect("insert signer identity test deployment");
        let mut artifact = test_signed_policy_artifact("aa", 16);
        artifact.metadata.app_id = app_id.to_string();
        artifact.metadata.deploy_id = deploy_id.to_string();
        artifact.metadata.descriptor_core_hash = hex::encode(descriptor_hash);
        let measurement_hex = hex::encode(measurement);
        let descriptor_payload = serde_json::json!({
            "image_ref": format!("ghcr.io/acme/workload@sha256:{measurement_hex}"),
            "expected_cc_init_data_hash": measurement_hex,
            "signer_identity": {"subject": subject, "issuer": issuer},
        });
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature, signed_policy_artifact
             ) VALUES ($1, $2, $3, $4, $5, 'test-key', '{}'::jsonb, $6, $7)",
        )
        .bind(descriptor_hash)
        .bind(app_id)
        .bind(deploy_id)
        .bind(&descriptor_payload)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&artifact).unwrap())
        .execute(pool)
        .await
        .expect("insert signer identity test artifact");
        artifact
    }

    /// A legacy kbs_tls_bindings row carrying a signer identity and its
    /// committed measurements, mirroring what ensure_tls_binding leaves
    /// behind after a deployment.
    async fn insert_measured_legacy_tls_binding(
        pool: &PgPool,
        app_id: Uuid,
        subject: &str,
        issuer: &str,
        image_ref: &str,
        init_data_hash: &[u8],
    ) {
        let suffix = app_id.simple().to_string();
        sqlx::query(
            "INSERT INTO kbs_tls_bindings (
                 app_id, binding_key, repository, tag, namespace, service_account,
                 tenant_instance_identity_hash, image_digest, init_data_hash,
                 signer_identity_subject, signer_identity_issuer
             ) VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(app_id)
        .bind(format!("tls-{}", &suffix[..12]))
        .bind(format!("cap-{}", &suffix[..12]))
        .bind(format!("cap-{}-sa", &suffix[..12]))
        .bind("22".repeat(32))
        .bind(image_ref)
        .bind(init_data_hash)
        .bind(subject)
        .bind(issuer)
        .execute(pool)
        .await
        .expect("insert measured legacy tls binding");
    }

    async fn withdraw_test_artifact(pool: &PgPool, descriptor_hash: &[u8], app_id: Uuid) {
        sqlx::query(
            "INSERT INTO withdrawn_signer_artifacts (descriptor_core_hash, app_id)
             VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(descriptor_hash)
        .bind(app_id)
        .execute(pool)
        .await
        .expect("withdraw signer identity test artifact");
    }

    #[tokio::test]
    async fn selector_uses_current_operation_binding_and_legacy_fallback() {
        // Candidate selection reads every org's artifacts, so on the shared
        // test database foreign fixtures leak into the exact assertions below
        // (the all(required) check would break on another test's retained
        // historical row).  Run against a per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap130_selector_ops").await;
        let now = Utc::now();
        // test_signed_policy_artifact signs every fixture with this pubkey.
        let signer = "bb".repeat(32);

        // A rollback operation points to an older exact artifact. It must rank
        // ahead of a newer historical artifact for the same app.
        let (rollback_org, rollback_app) = insert_test_app(&pool, "running").await;
        let mut fixture_users = Vec::new();
        fixture_users.push(insert_test_keyring_version(&pool, rollback_org, 1, &[&signer]).await);
        let source = Uuid::new_v4();
        insert_test_deployment(&pool, rollback_org, rollback_app, source, "healthy", now).await;
        // A rollback operation points to an older exact artifact. It must rank
        // ahead of a newer historical artifact for the same app.
        let (rollback_org, rollback_app) = insert_test_app(&pool, "running").await;
        let mut fixture_users = Vec::new();
        fixture_users.push(insert_test_keyring_version(&pool, rollback_org, 1, &[&signer]).await);
        let source = Uuid::new_v4();
        insert_test_deployment(&pool, rollback_org, rollback_app, source, "healthy", now).await;
        let source_artifact = insert_test_artifact(&pool, rollback_app, source, "aa").await;
        insert_test_job(
            &pool,
            rollback_org,
            rollback_app,
            source,
            source,
            Some((source, &source_artifact)),
        )
        .await;
        let newer = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            rollback_org,
            rollback_app,
            newer,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let newer_artifact = insert_test_artifact(&pool, rollback_app, newer, "bb").await;
        insert_test_job(
            &pool,
            rollback_org,
            rollback_app,
            newer,
            newer,
            Some((newer, &newer_artifact)),
        )
        .await;
        let rollback = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            rollback_org,
            rollback_app,
            rollback,
            "healthy",
            now + chrono::Duration::seconds(2),
        )
        .await;
        insert_test_job(
            &pool,
            rollback_org,
            rollback_app,
            rollback,
            source,
            Some((source, &source_artifact)),
        )
        .await;

        // A pre-0038 healthy signed deployment has no job but remains current.
        let (legacy_org, legacy_app) = insert_test_app(&pool, "running").await;
        fixture_users.push(insert_test_keyring_version(&pool, legacy_org, 1, &[&signer]).await);
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, legacy_org, legacy_app, legacy, "healthy", now).await;
        let legacy_artifact = insert_test_artifact(&pool, legacy_app, legacy, "cc").await;

        // A retry is current authority even before its stale failed app
        // projection advances to creating.
        let (retry_org, retry_app) = insert_test_app(&pool, "failed").await;
        fixture_users.push(insert_test_keyring_version(&pool, retry_org, 1, &[&signer]).await);
        let retry = Uuid::new_v4();
        insert_test_deployment(&pool, retry_org, retry_app, retry, "healthy", now).await;
        let retry_artifact = insert_test_artifact(&pool, retry_app, retry, "34").await;
        insert_test_job(
            &pool,
            retry_org,
            retry_app,
            retry,
            retry,
            Some((retry, &retry_artifact)),
        )
        .await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'pending'
              WHERE deployment_id = $1",
        )
        .bind(retry)
        .execute(&pool)
        .await
        .expect("make signed retry job pending");
        sqlx::query(
            "UPDATE deployments
                SET status = 'pending'::deploy_status_enum
              WHERE id = $1",
        )
        .bind(retry)
        .execute(&pool)
        .await
        .expect("make signed retry pending");

        // Failed/deleting latest operations, and an app whose current
        // generation is unsigned, must contribute no historical authorization.
        let (failed_org, failed_app) = insert_test_app(&pool, "failed").await;
        let failed = Uuid::new_v4();
        insert_test_deployment(&pool, failed_org, failed_app, failed, "failed", now).await;
        let failed_artifact = insert_test_artifact(&pool, failed_app, failed, "dd").await;
        insert_test_job(
            &pool,
            failed_org,
            failed_app,
            failed,
            failed,
            Some((failed, &failed_artifact)),
        )
        .await;

        let (deleting_org, deleting_app) = insert_test_app(&pool, "deleting").await;
        let deleting = Uuid::new_v4();
        insert_test_deployment(&pool, deleting_org, deleting_app, deleting, "healthy", now).await;
        let deleting_artifact = insert_test_artifact(&pool, deleting_app, deleting, "ee").await;
        insert_test_job(
            &pool,
            deleting_org,
            deleting_app,
            deleting,
            deleting,
            Some((deleting, &deleting_artifact)),
        )
        .await;

        let (failed_job_org, failed_job_app) = insert_test_app(&pool, "running").await;
        let failed_job_deployment = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            failed_job_org,
            failed_job_app,
            failed_job_deployment,
            "healthy",
            now,
        )
        .await;
        let failed_job_artifact =
            insert_test_artifact(&pool, failed_job_app, failed_job_deployment, "12").await;
        insert_test_job(
            &pool,
            failed_job_org,
            failed_job_app,
            failed_job_deployment,
            failed_job_deployment,
            Some((failed_job_deployment, &failed_job_artifact)),
        )
        .await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'failed', updated_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(failed_job_deployment)
        .execute(&pool)
        .await
        .expect("terminalize failed KBS test job");

        let (unsigned_org, unsigned_app) = insert_test_app(&pool, "running").await;
        let old_signed = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            unsigned_org,
            unsigned_app,
            old_signed,
            "healthy",
            now,
        )
        .await;
        let old_artifact = insert_test_artifact(&pool, unsigned_app, old_signed, "ff").await;
        insert_test_job(
            &pool,
            unsigned_org,
            unsigned_app,
            old_signed,
            old_signed,
            Some((old_signed, &old_artifact)),
        )
        .await;
        let unsigned = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            unsigned_org,
            unsigned_app,
            unsigned,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        insert_test_job(&pool, unsigned_org, unsigned_app, unsigned, unsigned, None).await;

        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select exact KBS authority");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(hashes.contains(source_artifact.metadata.descriptor_core_hash.as_str()));
        assert!(hashes.contains(legacy_artifact.metadata.descriptor_core_hash.as_str()));
        assert!(hashes.contains(retry_artifact.metadata.descriptor_core_hash.as_str()));
        for excluded in [
            &newer_artifact,
            &failed_artifact,
            &deleting_artifact,
            &failed_job_artifact,
            &old_artifact,
        ] {
            assert!(!hashes.contains(excluded.metadata.descriptor_core_hash.as_str()));
        }
        assert!(candidates.iter().all(|candidate| candidate.required));

        for org_id in [
            rollback_org,
            legacy_org,
            retry_org,
            failed_org,
            deleting_org,
            failed_job_org,
            unsigned_org,
        ] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .expect("delete KBS selector fixture");
        }
        for (user_id, signing_key_id) in fixture_users {
            sqlx::query("DELETE FROM user_signing_keys WHERE id = $1")
                .bind(signing_key_id)
                .execute(&pool)
                .await
                .expect("delete KBS selector fixture signing key");
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("delete KBS selector fixture user");
        }
        crate::test_support::drop_isolated_database("cap130_selector_ops", pool).await;
    }

    /// Regression coverage for the #130 keyring-rotation generation bump.
    /// Migration 0061's `org_keyrings` INSERT trigger owes one selector bump
    /// per keyring write while signed-policy mode is active -- including
    /// writes committed by a PRE-0061 replica during a rolling upgrade,
    /// which is the whole point of the trigger (the old binary enqueues
    /// nothing itself).  Runs against its own uniquely named per-process
    /// database (see [`crate::test_support::isolated_database_test_pool`]):
    /// this test asserts exact `kbs_signed_policy_reconciliation` singleton
    /// values and resets them, and on the shared test database another test
    /// process (a sibling CI worktree on the same PostgreSQL server) could
    /// owe bumps between this test's insert and its exact assertion, or have
    /// its own state clobbered by this test's final reset.  The process-local
    /// `SIGNED_POLICY_SINGLETON_LOCK` cannot fence across processes.
    #[tokio::test]
    async fn keyring_rotation_owes_selector_bump_only_when_active() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap130_rotation_enqueue").await;
        let (org_id, _app_id) = insert_test_app(&pool, "running").await;

        // Unsigned-only installs must not enter signed-policy mode.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0,
                    configmap_generation = 0,
                    applied_generation = 0,
                    configmap_policy_sha256 = NULL,
                    applied_policy_sha256 = NULL,
                    configmap_resource_version = NULL
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        insert_test_keyring_version(&pool, org_id, 1, &["aa".repeat(32).as_str()]).await;
        let owed: i64 = sqlx::query_scalar(
            "SELECT selector_bumps_owed
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            owed, 0,
            "keyring write on an idle installation must owe no selector bump"
        );

        // Once signed mode is active, every keyring write owes one bump so
        // the reconciler withdraws rotated-out artifacts (#130): the changed
        // candidate set at an unchanged generation would otherwise be
        // rejected as a content conflict.  desired_generation itself must
        // stay put -- a pre-0061 replica must never see a raw bump.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 1
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        insert_test_keyring_version(&pool, org_id, 2, &["bb".repeat(32).as_str()]).await;
        insert_test_keyring_version(&pool, org_id, 3, &["cc".repeat(32).as_str()]).await;
        let (desired, owed): (i64, i64) = sqlx::query_as(
            "SELECT desired_generation, selector_bumps_owed
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(owed, 2, "each active-mode keyring insert owes one bump");
        assert_eq!(desired, 1, "the debt must not move desired_generation");

        crate::test_support::drop_isolated_database("cap130_rotation_enqueue", pool).await;
    }

    /// The deferred policy debts -- the keyring-membership and
    /// signer-withdrawal counters -- are owed in counters instead of being
    /// performed, so an old replica still reconciling during a rollout
    /// cannot consume them with its unfiltered candidate query.  Only this
    /// reconciler interprets either debt -- exactly once per observed
    /// (desired, selector_owed, withdrawal_owed) triple, and only after
    /// the fully filtered policy body is published
    /// (consume_deferred_policy_debts).  A write on either channel
    /// landing between the reconciler's state read and its consumption
    /// increments its counter, fails the single CAS, and forces
    /// republication at a strictly higher generation -- never a
    /// same-generation conflict on a stale candidate set.  Both debts are
    /// committed together, never one before the other.  Stray debts on an
    /// unsigned-only install are disarmed by clear_stray_policy_debts
    /// without entering signed-policy mode.  Runs against its own
    /// per-process database: it asserts exact singleton state that another
    /// test process could perturb through the shared server.
    #[tokio::test]
    async fn deferred_policy_debts_are_cas_committed_once_by_the_filtered_reconciler() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_policy_debt_cas").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // Pin a complete previous identity for the withdrawal channel; the
        // initial (NULL -> identity) set owes nothing.
        sqlx::query(
            "UPDATE apps
                SET signer_identity_subject = $1,
                    signer_identity_issuer  = $2
              WHERE id = $3",
        )
        .bind("old-subject")
        .bind("old-issuer")
        .bind(app_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0,
                    selector_bumps_owed = 0,
                    withdrawal_bumps_owed = 0
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();

        // Nothing owed on either channel: consuming is a no-op.
        assert_eq!(
            consume_deferred_policy_debts(&pool, 0, 0, 0).await.unwrap(),
            None
        );

        // A selector-only debt commits exactly the observed triple.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 3,
                    selector_bumps_owed = 1
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            consume_deferred_policy_debts(&pool, 3, 1, 0).await.unwrap(),
            Some(4)
        );
        let (desired, selector_owed, withdrawal_owed): (i64, i64, i64) = sqlx::query_as(
            "SELECT desired_generation, selector_bumps_owed, withdrawal_bumps_owed
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((desired, selector_owed, withdrawal_owed), (4, 0, 0));
        assert_eq!(
            consume_deferred_policy_debts(&pool, 4, 0, 0).await.unwrap(),
            None
        );

        // A withdrawal-only debt commits exactly the observed triple.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 5,
                    withdrawal_bumps_owed = 2
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            consume_deferred_policy_debts(&pool, 5, 0, 2).await.unwrap(),
            Some(7)
        );

        // Both debts at once commit together in one CAS.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 7,
                    selector_bumps_owed = 1,
                    withdrawal_bumps_owed = 1
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            consume_deferred_policy_debts(&pool, 7, 1, 1).await.unwrap(),
            Some(9)
        );

        // The review interleaving on the keyring channel: the reconciler
        // observed (9, 1, 1) and published at 11, but an old replica's
        // keyring write committed in between -- the org_keyrings trigger
        // owed that write a selector bump.  The stale CAS must fail and
        // leave every debt for the retry.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 9,
                    selector_bumps_owed = 1,
                    withdrawal_bumps_owed = 1
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        insert_test_keyring_version(&pool, org_id, 1, &["dd".repeat(32).as_str()]).await;
        assert_eq!(
            consume_deferred_policy_debts(&pool, 9, 1, 1).await.unwrap(),
            None,
            "a mid-run keyring write must fail the CAS and leave the debt"
        );
        let (desired, selector_owed, withdrawal_owed): (i64, i64, i64) = sqlx::query_as(
            "SELECT desired_generation, selector_bumps_owed, withdrawal_bumps_owed
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (desired, selector_owed, withdrawal_owed),
            (9, 2, 1),
            "the keyring debt grows and the withdrawal debt stays owed"
        );

        // The same interleaving on the withdrawal channel: a signer
        // rotation committed mid-run and the apps trigger owed it a
        // withdrawal bump.  The stale CAS fails again. The consumption
        // row is what lets the identity change commit under the 0067 fence.
        let mut rotation = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE apps
                SET signer_identity_subject = 'new-subject'
              WHERE id = $1",
        )
        .bind(app_id)
        .execute(&mut *rotation)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO consumed_signer_rotation_tokens (
                 jti, user_id, org_id, app_id, subject, issuer, expires_at
             ) VALUES ($1, $2, $3, $4, 'new-subject', 'old-issuer', now() + interval '1 hour')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4())
        .bind(org_id)
        .bind(app_id)
        .execute(&mut *rotation)
        .await
        .unwrap();
        rotation.commit().await.unwrap();
        assert_eq!(
            consume_deferred_policy_debts(&pool, 9, 2, 1).await.unwrap(),
            None,
            "a mid-run signer rotation must fail the CAS and leave the debt"
        );
        let (desired, selector_owed, withdrawal_owed): (i64, i64, i64) = sqlx::query_as(
            "SELECT desired_generation, selector_bumps_owed, withdrawal_bumps_owed
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (desired, selector_owed, withdrawal_owed),
            (9, 2, 2),
            "every debt remains owed to the retry"
        );

        // The retry observes every debt and lands them in one commit.
        assert_eq!(
            consume_deferred_policy_debts(&pool, 9, 2, 2).await.unwrap(),
            Some(13)
        );

        // Stray debts on an unsigned-only install must never push it into
        // signed-policy mode: the commit refuses to bump them (and leaves
        // them for the stray cleanup), and clear_stray_policy_debts then
        // disarms both without touching desired_generation.
        sqlx::query(
            "UPDATE kbs_signed_policy_reconciliation
                SET desired_generation = 0,
                    selector_bumps_owed = 2,
                    withdrawal_bumps_owed = 1
              WHERE singleton",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            consume_deferred_policy_debts(&pool, 0, 2, 1).await.unwrap(),
            None
        );
        clear_stray_policy_debts(&pool).await.unwrap();
        let (desired, selector_owed, withdrawal_owed): (i64, i64, i64) = sqlx::query_as(
            "SELECT desired_generation, selector_bumps_owed, withdrawal_bumps_owed
               FROM kbs_signed_policy_reconciliation
              WHERE singleton",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((desired, selector_owed, withdrawal_owed), (0, 0, 0));

        crate::test_support::drop_isolated_database("cap_policy_debt_cas", pool).await;
    }

    /// Regression for #130: a retained historical artifact must stop
    /// authorizing KBS policy as soon as its signer is no longer a member of
    /// the org's current keyring generation, even though the immutable
    /// workload_artifacts row survives the retention window.
    #[tokio::test]
    async fn selector_drops_artifacts_whose_signer_left_the_current_keyring() {
        // Same isolation as the selector operations test: candidate selection
        // is global across orgs, and the shared test database would leak other
        // tests' fixtures into these assertions.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap130_selector_rotation").await;
        let now = Utc::now();
        let signer = "bb".repeat(32);
        let remaining = "cd".repeat(32);
        let rotated_owner = "ab".repeat(32);

        // Job-backed app: the current operation binds an artifact signed by a
        // remaining member, while an older historical artifact (still inside
        // the retention window) was signed by the since-removed signer.
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        let mut fixture_users = Vec::new();
        fixture_users
            .push(insert_test_keyring_version(&pool, org_id, 1, &[&remaining, &signer]).await);
        let historical = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, historical, "healthy", now).await;
        let stale_artifact =
            insert_test_artifact_signed_by(&pool, app_id, historical, "9a", "bb").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            historical,
            historical,
            Some((historical, &stale_artifact)),
        )
        .await;
        let deployment = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            deployment,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let artifact = insert_test_artifact_signed_by(&pool, app_id, deployment, "9b", "cd").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            deployment,
            deployment,
            Some((deployment, &artifact)),
        )
        .await;

        let selected = |candidates: &Vec<SignedPolicyArtifactCandidate>| {
            candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == artifact.metadata.descriptor_core_hash
            })
        };
        let candidates = load_signed_policy_candidates(&pool, 2)
            .await
            .expect("select pre-rotation candidates");
        assert!(
            selected(&candidates),
            "artifact signed by a current keyring member must be a candidate"
        );

        // Keyring rotation removes the signer while the remaining member's
        // artifact stays live: the stale historical artifact must no longer be
        // re-admitted into the KBS policy authority set, and the remaining
        // member's artifact must survive the rotation.
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.artifact.metadata.descriptor_core_hash
                    == stale_artifact.metadata.descriptor_core_hash),
            "pre-rotation, the historical artifact inside the retention window is a candidate"
        );
        fixture_users.push(
            insert_test_keyring_version(&pool, org_id, 2, &[&remaining, &rotated_owner]).await,
        );
        let candidates = load_signed_policy_candidates(&pool, 2)
            .await
            .expect("select post-rotation candidates");
        assert!(
            !candidates
                .iter()
                .any(|candidate| candidate.artifact.metadata.descriptor_core_hash
                    == stale_artifact.metadata.descriptor_core_hash),
            "historical artifact whose signer was removed by keyring rotation must not be re-admitted"
        );
        assert!(
            selected(&candidates),
            "current artifact signed by a remaining member must survive the rotation"
        );

        // The same fence applies to pre-0038 legacy deployments without jobs.
        let (legacy_org, legacy_app) = insert_test_app(&pool, "running").await;
        fixture_users.push(insert_test_keyring_version(&pool, legacy_org, 1, &[&signer]).await);
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, legacy_org, legacy_app, legacy, "healthy", now).await;
        let legacy_artifact = insert_test_artifact(&pool, legacy_app, legacy, "9c").await;
        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select pre-rotation legacy candidates");
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.artifact.metadata.descriptor_core_hash
                    == legacy_artifact.metadata.descriptor_core_hash),
            "legacy artifact signed by a current keyring member must be a candidate"
        );
        fixture_users
            .push(insert_test_keyring_version(&pool, legacy_org, 2, &[&rotated_owner]).await);
        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select post-rotation legacy candidates");
        assert!(
            !candidates
                .iter()
                .any(|candidate| candidate.artifact.metadata.descriptor_core_hash
                    == legacy_artifact.metadata.descriptor_core_hash),
            "legacy artifact whose signer was removed must not be re-admitted"
        );

        for cleanup_org in [org_id, legacy_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete keyring rotation fixture");
        }
        for (user_id, signing_key_id) in fixture_users {
            sqlx::query("DELETE FROM user_signing_keys WHERE id = $1")
                .bind(signing_key_id)
                .execute(&pool)
                .await
                .expect("delete keyring rotation fixture signing key");
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("delete keyring rotation fixture user");
        }
        crate::test_support::drop_isolated_database("cap130_selector_rotation", pool).await;
    }

    #[tokio::test]
    async fn required_app_artifacts_follow_rollback_through_an_artifactless_failure() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_authority").await;
        let now = Utc::now();
        let signer = "bb".repeat(32);
        let at = |seconds| now + chrono::Duration::seconds(seconds);

        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_test_keyring_version(&pool, org_id, 1, &[&signer]).await;
        let (foreign_org, foreign_app) = insert_test_app(&pool, "running").await;
        insert_test_keyring_version(&pool, foreign_org, 1, &[&signer]).await;
        let foreign_deployment = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            foreign_org,
            foreign_app,
            foreign_deployment,
            "healthy",
            now,
        )
        .await;
        let foreign_artifact =
            insert_test_artifact(&pool, foreign_app, foreign_deployment, "8c").await;
        insert_test_job(
            &pool,
            foreign_org,
            foreign_app,
            foreign_deployment,
            foreign_deployment,
            Some((foreign_deployment, &foreign_artifact)),
        )
        .await;

        let old = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, old, "healthy", at(1)).await;
        let old_artifact = insert_test_artifact(&pool, app_id, old, "8a").await;
        insert_test_job(&pool, org_id, app_id, old, old, Some((old, &old_artifact))).await;
        let newer = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, newer, "healthy", at(2)).await;
        let newer_artifact = insert_test_artifact(&pool, app_id, newer, "8b").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            newer,
            newer,
            Some((newer, &newer_artifact)),
        )
        .await;
        // Rollback: a new deployment whose job is bound to the older artifact.
        let rollback = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, rollback, "healthy", at(3)).await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            rollback,
            old,
            Some((old, &old_artifact)),
        )
        .await;
        // A later artifact-less failure must not hide the serving rollback.
        let failed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, failed, "failed", at(4)).await;
        insert_test_job(&pool, org_id, app_id, failed, rollback, None).await;
        sqlx::query("UPDATE deployment_apply_jobs SET state = 'failed' WHERE deployment_id = $1")
            .bind(failed)
            .execute(&pool)
            .await
            .expect("fail the artifact-less operation");
        // An unreleased hold is not authority either.
        let held = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, held, "failed", at(5)).await;
        let held_artifact = insert_test_artifact(&pool, app_id, held, "8d").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            held,
            held,
            Some((held, &held_artifact)),
        )
        .await;
        sqlx::query(
            "WITH held_deployment AS (
                 UPDATE deployments SET status = 'pending' WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'setup_pending',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() + interval '1 hour',
                    next_attempt_at = 'infinity'::timestamptz
              WHERE deployment_id IN (SELECT id FROM held_deployment)",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("hold the replacement job");

        let hashes = load_required_app_artifacts(&pool, app_id)
            .await
            .expect("select required app artifacts")
            .into_iter()
            .map(|artifact| artifact.metadata.descriptor_core_hash)
            .collect::<Vec<_>>();
        assert_eq!(
            hashes,
            vec![old_artifact.metadata.descriptor_core_hash.clone()],
            "only the rolled-back source artifact is still-serving authority"
        );

        sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
            .bind(vec![org_id, foreign_org])
            .execute(&pool)
            .await
            .expect("delete required-artifact fixtures");
        crate::test_support::drop_isolated_database("cap_teardown_authority", pool).await;
    }

    #[tokio::test]
    async fn duplicate_keyring_members_authorize_each_legacy_artifact_once() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_pr187_duplicate_members").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, legacy, "healthy", Utc::now()).await;
        let artifact = insert_test_artifact(&pool, app_id, legacy, "77").await;
        let signer = "bb".repeat(32);
        // The same member key twice: once lowercase, once in the uppercase
        // spelling validation accepts and stores as-is.
        insert_test_keyring_version(&pool, org_id, 1, &[&signer, &signer.to_uppercase()]).await;

        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select candidates with duplicate member keys");
        let matching: Vec<_> = candidates
            .iter()
            .filter(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == artifact.metadata.descriptor_core_hash
            })
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "repeated member keys must not duplicate the authorized legacy artifact"
        );
        assert!(matching[0].required);

        let single_body_len =
            signed_policy_artifact_policy_body(std::slice::from_ref(&matching[0].artifact))
                .unwrap()
                .len();
        let selected =
            select_signed_policy_artifacts_for_policy_body(candidates, single_body_len + 32)
                .unwrap();
        assert_eq!(
            selected.len(),
            1,
            "the repeated member key must not spuriously exhaust the serialized policy budget"
        );

        crate::test_support::drop_isolated_database("cap_pr187_duplicate_members", pool).await;
    }

    /// Fail closed for #130: an org with retained artifacts but no keyring row
    /// at all must contribute no authorization -- the INNER JOIN drops it, and
    /// the deferred selector bump publishes exactly that withdrawal on upgrade.
    #[tokio::test]
    async fn selector_fails_closed_for_orgs_without_a_keyring() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap130_selector_fail_closed").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        let deployment = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, deployment, "healthy", Utc::now()).await;
        let artifact = insert_test_artifact(&pool, app_id, deployment, "42").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            deployment,
            deployment,
            Some((deployment, &artifact)),
        )
        .await;
        // No org_keyrings row is ever inserted for this org.
        let candidates = load_signed_policy_candidates(&pool, 2)
            .await
            .expect("select candidates without a keyring");
        assert!(
            !candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == artifact.metadata.descriptor_core_hash
            }),
            "artifacts of an org without any keyring row must contribute no authority"
        );
        crate::test_support::drop_isolated_database("cap130_selector_fail_closed", pool).await;
    }

    #[tokio::test]
    async fn selector_drops_artifacts_withdrawn_by_signer_rotation() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap119_withdrawal_selector").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_test_keyring_version(&pool, org_id, 1, &[&"bb".repeat(32)]).await;
        let current = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, current, "healthy", now).await;
        let current_artifact = insert_test_artifact(&pool, app_id, current, "31").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            current,
            current,
            Some((current, &current_artifact)),
        )
        .await;

        let candidates = load_signed_policy_candidates(&pool, 2)
            .await
            .expect("select pre-rotation candidates");
        assert!(candidates.iter().any(|candidate| {
            candidate.artifact.metadata.descriptor_core_hash
                == current_artifact.metadata.descriptor_core_hash
        }));

        // Signer rotation withdraws every artifact signed under the previous
        // identity (issue #119): the withdrawal row is recorded and the
        // selector must refuse the hash on every path. (The runtime
        // subject/issuer predicate itself is exercised end-to-end by the
        // rotate_signer route test.)
        let mut tx = pool.begin().await.expect("begin withdrawal tx");
        sqlx::query(
            "INSERT INTO withdrawn_signer_artifacts (descriptor_core_hash, app_id)
             SELECT descriptor_core_hash, app_id
               FROM workload_artifacts
              WHERE descriptor_core_hash = $1
              ON CONFLICT DO NOTHING",
        )
        .bind(hex::decode(&current_artifact.metadata.descriptor_core_hash).unwrap())
        .execute(&mut *tx)
        .await
        .expect("withdraw rotated-out artifact");
        tx.commit().await.expect("commit withdrawal");

        let candidates = load_signed_policy_candidates(&pool, 2)
            .await
            .expect("select post-rotation candidates");
        assert!(candidates.iter().all(|candidate| {
            candidate.artifact.metadata.descriptor_core_hash
                != current_artifact.metadata.descriptor_core_hash
        }));

        crate::test_support::drop_isolated_database("cap119_withdrawal_selector", pool).await;
    }

    /// A legacy binding whose signer's artifacts were withdrawn must
    /// not be readmitted just because a newer non-withdrawn artifact under
    /// the same identity shares the binding's image_ref and init-data
    /// measurements. Equal measurements do not prove the binding belongs to
    /// that artifact; the fresh deployment authorizes through signed-policy
    /// candidates instead.
    #[tokio::test]
    async fn withdrawn_legacy_binding_is_not_readmitted_by_coincident_measurements() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_pr187_legacy_readmission").await;
        let subject = "https://github.com/acme/workload/.github/workflows/ci.yaml@refs/heads/main";
        let issuer = "https://token.actions.githubusercontent.com";
        let measurement: Vec<u8> = (0..32u8).collect();
        let image_ref = format!("ghcr.io/acme/workload@sha256:{}", hex::encode(&measurement));
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        let now = Utc::now();
        let withdrawn_hash: Vec<u8> = (0..32u8).collect();
        let fresh_hash: Vec<u8> = (1..33u8).collect();
        insert_signer_identity_artifact(
            &pool,
            org_id,
            app_id,
            (subject, issuer),
            &measurement,
            &withdrawn_hash,
            now,
        )
        .await;
        insert_measured_legacy_tls_binding(
            &pool,
            app_id,
            subject,
            issuer,
            &image_ref,
            &measurement,
        )
        .await;

        // Baseline: the live artifact admits the binding (no withdrawal).
        let admitted = load_legacy_tls_bindings(&pool)
            .await
            .expect("load admitted legacy tls bindings");
        assert_eq!(
            admitted.len(),
            1,
            "a never-withdrawn signer must keep its legacy binding admitted"
        );

        // A -> B -> A: the original artifact is withdrawn durably while the
        // binding still carries the identity and its original measurements.
        withdraw_test_artifact(&pool, &withdrawn_hash, app_id).await;

        // A newer accepted artifact under the same identity shares the
        // binding's exact image_ref and init-data hash but is a different
        // artifact. The binding must stay denied: coincident measurements
        // are not binding provenance.
        let fresh_artifact = insert_signer_identity_artifact(
            &pool,
            org_id,
            app_id,
            (subject, issuer),
            &measurement,
            &fresh_hash,
            now + chrono::Duration::seconds(1),
        )
        .await;
        let admitted = load_legacy_tls_bindings(&pool)
            .await
            .expect("load admitted legacy tls bindings after the rotate-back");
        assert!(
            admitted.is_empty(),
            "a fresh artifact with coincident measurements must not readmit the withdrawn binding, got {admitted:?}"
        );

        // The fresh signed deployment still authorizes through valid
        // signed-policy candidates.
        insert_test_keyring_version(&pool, org_id, 1, &[&"bb".repeat(32)]).await;
        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select candidates for the fresh deployment");
        assert!(
            candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == fresh_artifact.metadata.descriptor_core_hash
            }),
            "the fresh signed artifact must remain selectable"
        );

        crate::test_support::drop_isolated_database("cap_pr187_legacy_readmission", pool).await;
    }

    #[tokio::test]
    async fn latest_deployment_prefers_jobs_then_deterministic_legacy_identity() {
        let pool = crate::test_support::database_test_pool().await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        let created_at = Utc::now();
        let older_id = Uuid::parse_str("10000000-0000-0000-0000-000000000001").unwrap();
        let larger_id = Uuid::parse_str("10000000-0000-0000-0000-000000000002").unwrap();
        insert_test_deployment(&pool, org_id, app_id, older_id, "healthy", created_at).await;
        insert_test_deployment(&pool, org_id, app_id, larger_id, "healthy", created_at).await;
        assert_eq!(
            crate::deploy::latest_deployment_id_for_app(&pool, app_id)
                .await
                .unwrap(),
            larger_id
        );
        insert_test_job(&pool, org_id, app_id, older_id, older_id, None).await;
        assert_eq!(
            crate::deploy::latest_deployment_id_for_app(&pool, app_id)
                .await
                .unwrap(),
            older_id,
            "any post-0038 job-backed generation is newer authority than legacy rows"
        );
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete latest-deployment fixture");
    }

    #[tokio::test]
    async fn receipt_authority_is_immutable_but_app_cascade_remains_available() {
        let pool = crate::test_support::database_test_pool().await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, deployment_id, "healthy", Utc::now()).await;
        let receipt_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO unlock_transition_receipts (
                 id, app_id, deployment_id, from_mode, to_mode, receipt,
                 receipt_pubkey_sha256, receipt_timestamp
             ) VALUES ($1, $2, $3, 'auto', 'password', '{}'::jsonb, $4, $5)",
        )
        .bind(receipt_id)
        .bind(app_id)
        .bind(deployment_id)
        .bind(vec![7u8; 32])
        .bind(Utc::now())
        .execute(&pool)
        .await
        .expect("insert immutable receipt");

        let update_error = sqlx::query(
            "UPDATE unlock_transition_receipts
                SET created_at = created_at + interval '1 second'
              WHERE id = $1",
        )
        .bind(receipt_id)
        .execute(&pool)
        .await
        .expect_err("receipt created_at must be immutable");
        assert_eq!(
            update_error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("23514")
        );
        let delete_error = sqlx::query("DELETE FROM unlock_transition_receipts WHERE id = $1")
            .bind(receipt_id)
            .execute(&pool)
            .await
            .expect_err("direct live receipt deletion must fail");
        assert_eq!(
            delete_error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("23503")
        );

        let (other_org, other_app) = insert_test_app(&pool, "running").await;
        let cross_deployment_id = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            cross_deployment_id,
            "healthy",
            Utc::now(),
        )
        .await;
        let cross_app_error = sqlx::query(
            "INSERT INTO unlock_transition_receipts (
                 app_id, deployment_id, from_mode, to_mode, receipt,
                 receipt_pubkey_sha256, receipt_timestamp
             ) VALUES ($1, $2, 'auto', 'password', '{}'::jsonb, $3, $4)",
        )
        .bind(other_app)
        .bind(cross_deployment_id)
        .bind(vec![8u8; 32])
        .bind(Utc::now() + chrono::Duration::seconds(1))
        .execute(&pool)
        .await
        .expect_err("cross-app receipt binding must fail");
        assert_eq!(
            cross_app_error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("23503")
        );

        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("parent app deletion cascades immutable receipt");
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE id = $1")
                .bind(receipt_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
        for cleanup_org in [org_id, other_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete receipt fixture organization");
        }
    }

    #[tokio::test]
    async fn legacy_authority_survives_while_the_only_durable_job_is_an_unreleased_hold() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, legacy, "healthy", now).await;
        let legacy_artifact = insert_test_artifact(&pool, app_id, legacy, "9a").await;

        // The app's first durable job is a held redeploy that has not been
        // released. The previous healthy deployment must stay authoritative,
        // including after the hold expires failed.
        let held = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            held,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        insert_test_job(&pool, org_id, app_id, held, held, None).await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'setup_pending',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() + interval '1 hour',
                    next_attempt_at = 'infinity'::timestamptz
              WHERE deployment_id = $1",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("hold the redeploy job");
        sqlx::query("UPDATE deployments SET status = 'pending' WHERE id = $1")
            .bind(held)
            .execute(&pool)
            .await
            .expect("mark the held deployment pending after its durable job exists");

        let held_candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority while the roll is held");
        assert!(
            held_candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == legacy_artifact.metadata.descriptor_core_hash
            }),
            "the legacy artifact stays eligible while the only durable job is an unreleased hold"
        );

        // Releasing the hold starts the replacement's delayed apply, but the
        // legacy TEE is still the running workload until that replacement is
        // healthy, so its authority must stay selected and required through
        // the handoff.
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_released_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("release the held job");
        let released_candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after the hold is released");
        assert!(
            released_candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == legacy_artifact.metadata.descriptor_core_hash
                    && candidate.required
            }),
            "the legacy artifact stays required until the released replacement is healthy"
        );

        sqlx::query(
            "WITH failed AS (
                UPDATE deployments SET status = 'failed' WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs SET state = 'failed'
              WHERE deployment_id IN (SELECT id FROM failed)",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("fail replacement before apply");
        let failed_candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after setup failure");
        assert!(failed_candidates.iter().any(|candidate| {
            candidate.artifact.metadata.descriptor_core_hash
                == legacy_artifact.metadata.descriptor_core_hash
                && candidate.required
        }));

        sqlx::query(
            "WITH healthy AS (
                UPDATE deployments SET status = 'healthy' WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs SET state = 'completed'
              WHERE deployment_id IN (SELECT id FROM healthy)",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("complete the released replacement's handoff");
        let settled_candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after the handoff");
        assert!(
            !settled_candidates.iter().any(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    == legacy_artifact.metadata.descriptor_core_hash
            }),
            "the legacy artifact stops being selected once the replacement is healthy"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete KBS hold fixture");
    }

    fn required(
        candidates: &[SignedPolicyArtifactCandidate],
        artifact: &crate::signing_service::SignedPolicyArtifact,
    ) {
        let matched = candidates.iter().find(|candidate| {
            candidate.artifact.metadata.descriptor_core_hash
                == artifact.metadata.descriptor_core_hash
        });
        assert!(
            matched.is_some_and(|candidate| candidate.required),
            "artifact {} must stay required",
            &artifact.metadata.descriptor_core_hash[..2]
        );
    }

    fn absent(
        candidates: &[SignedPolicyArtifactCandidate],
        artifact: &crate::signing_service::SignedPolicyArtifact,
    ) {
        assert!(
            candidates.iter().all(|candidate| {
                candidate.artifact.metadata.descriptor_core_hash
                    != artifact.metadata.descriptor_core_hash
            }),
            "artifact {} must not be selected",
            &artifact.metadata.descriptor_core_hash[..2]
        );
    }

    fn legacy_kbs_test_config() -> KbsPolicyConfig {
        KbsPolicyConfig {
            namespace: "kbs-test".to_string(),
            configmap_name: "resource-policy".to_string(),
            policy_key: "policy.rego".to_string(),
            deployment_name: "trustee".to_string(),
            required: true,
            signed_policy_retention: 6,
            signed_policy_max_bytes: 900 * 1024,
            policy_probe: None,
            publish_quiescence: std::time::Duration::ZERO,
        }
    }

    async fn insert_legacy_owner_binding(pool: &PgPool, app_id: Uuid, binding_key: &str) {
        sqlx::query(
            "INSERT INTO kbs_owner_bindings (
                 app_id, binding_key, repository, namespace, service_account,
                 tenant_instance_identity_hash
             ) VALUES ($1, $2, 'default', 'cap-legacy', 'cap-legacy-sa', $3)",
        )
        .bind(app_id)
        .bind(binding_key)
        .bind("ab".repeat(32))
        .execute(pool)
        .await
        .expect("insert legacy owner binding");
    }

    #[tokio::test]
    async fn rollout_waits_for_old_replicas_to_leave() {
        for signed in [false, true] {
            let mut fixture = KbsPolicyProvider::new(true);
            let token = if signed {
                "signed-publication"
            } else {
                "legacy-publication"
            };
            let hash = "ab".repeat(32);
            let mut annotations = serde_json::json!({
                POLICY_PUBLICATION_TOKEN_ANNOTATION: token,
            });
            if signed {
                annotations[POLICY_GENERATION_ANNOTATION] = serde_json::json!("1");
                annotations[POLICY_SHA256_ANNOTATION] = serde_json::json!(hash);
            }
            fixture.deployment["spec"]["template"]["metadata"]["annotations"] = annotations;
            fixture.deployment["status"]["replicas"] = serde_json::json!(2);
            fixture.deployment_gets_before_failure = Some(1);
            let provider = std::sync::Arc::new(tokio::sync::Mutex::new(fixture));
            let client = crate::test_support::kbs_policy_kube_client(provider.clone());
            let api = Api::<Deployment>::namespaced(client, "kbs-test");
            let pending = if signed {
                wait_for_deployment_policy_generation(&api, "trustee", 1, &hash, token, false).await
            } else {
                wait_for_legacy_publication(&api, "trustee", token).await
            };
            assert!(
                matches!(pending, Err(KbsPolicyError::Kube(_))),
                "the old ReplicaSet cannot satisfy publication readiness"
            );
            provider.lock().await.deployment["status"]["replicas"] = serde_json::json!(1);
            let ready = if signed {
                wait_for_deployment_policy_generation(&api, "trustee", 1, &hash, token, false).await
            } else {
                wait_for_legacy_publication(&api, "trustee", token).await
            };
            assert_eq!(ready.unwrap(), GenerationDecision::Current);
        }
    }

    #[tokio::test]
    async fn legacy_wait_rejects_another_publication() {
        let mut fixture = KbsPolicyProvider::new(true);
        fixture.deployment["spec"]["template"]["metadata"]["annotations"] = serde_json::json!({
            POLICY_PUBLICATION_TOKEN_ANNOTATION: "another-publication",
        });
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(fixture));
        let client = crate::test_support::kbs_policy_kube_client(provider);
        let api = Api::<Deployment>::namespaced(client, "kbs-test");
        assert_eq!(
            wait_for_legacy_publication(&api, "trustee", "expected-publication")
                .await
                .unwrap(),
            GenerationDecision::Superseded,
        );
    }

    #[tokio::test]
    async fn legacy_rollout_fails_closed_until_deployment_converges() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_fail_closed").await;
        let (_org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_legacy_owner_binding(&pool, app_id, "legacy-owner").await;
        let config = legacy_kbs_test_config();
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));
        provider.lock().await.deployment_put_failures = usize::MAX;
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                assert!(reconcile_policy(&pool, Some(&config)).await.is_err());
                assert!(
                    provider.lock().await.configmap["data"]["policy.rego"]
                        .as_str()
                        .unwrap()
                        .contains("legacy-owner")
                );
                assert!(
                    reconcile_policy(&pool, Some(&config)).await.is_err(),
                    "an unchanged ConfigMap with an unconverged deployment marker must fail closed"
                );
                provider.lock().await.deployment_put_failures = 0;
                reconcile_policy(&pool, Some(&config)).await.unwrap();
                reconcile_policy(&pool, Some(&config)).await.unwrap();
                reconcile_policy(&pool, Some(&config)).await.unwrap();
            })
            .await;
        let guard = provider.lock().await;
        assert_eq!(
            guard.configmap_replaces, 1,
            "recovery must reuse the persisted ConfigMap, not rewrite it"
        );
        assert_eq!(
            guard.deployment_replaces, 1,
            "converged passes must not rewrite the Trustee template"
        );
    }

    /// The legacy render records the publication obligation before any
    /// ConfigMap write whenever it carries signer identities (Codex review
    /// finding on #187): an unconfigured replica may only confirm a signer
    /// rotation while this durable evidence is absent, and a failed
    /// publication must not lose the evidence either.
    #[tokio::test]
    async fn legacy_render_with_tls_binding_records_publication_obligation() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_obligation").await;
        let (_org_id, app_id) = insert_test_app(&pool, "running").await;
        assert!(
            !lock_legacy_publication_sentinel(&pool)
                .await
                .expect("lock publication sentinel on a fresh install")
                || !read_legacy_publication_obligation(&pool)
                    .await
                    .expect("read publication obligation on a fresh install"),
            "a fresh install starts without any legacy publication obligation"
        );
        insert_measured_legacy_tls_binding(
            &pool,
            app_id,
            "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main",
            "https://token.actions.githubusercontent.com",
            "ghcr.io/enclava-labs/example@sha256:2222222222222222222222222222222222222222222222222222222222222222",
            &[0x22; 32],
        )
        .await;
        let config = legacy_kbs_test_config();
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                reconcile_policy(&pool, Some(&config)).await.unwrap();
            })
            .await;
        assert!(
            lock_legacy_publication_sentinel(&pool)
                .await
                .expect("lock publication sentinel after the legacy render")
                && read_legacy_publication_obligation(&pool)
                    .await
                    .expect("read publication obligation after the legacy render"),
            "a legacy render carrying signer identities must record the publication obligation"
        );
    }

    /// Finding-2 regression: the obligation is about policies that PIN a
    /// signer. A legacy render whose bindings carry no signer identity
    /// cannot authorize the rotated-out signer, so it must not record the
    /// obligation and must not fence rotations on an unconfigured replica.
    #[tokio::test]
    async fn legacy_render_without_signer_identity_records_no_publication_obligation() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_null_identity_obligation")
                .await;
        let (_org_id, app_id) = insert_test_app(&pool, "running").await;
        // A measured binding that pins no signer (the pre-signer-identity
        // binding shape).
        sqlx::query(
            "INSERT INTO kbs_tls_bindings (
                 app_id, binding_key, repository, tag, namespace, service_account,
                 tenant_instance_identity_hash, image_digest, init_data_hash,
                 signer_identity_subject, signer_identity_issuer
             ) VALUES ($1, 'tls-null-identity', 'default', 'workload-secret-seed',
                 'cap-null-identity', 'cap-null-identity-sa', $2, $3, $4, NULL, NULL)",
        )
        .bind(app_id)
        .bind("22".repeat(32))
        .bind("ghcr.io/enclava-labs/example@sha256:2222222222222222222222222222222222222222222222222222222222222222")
        .bind(&[0x22u8; 32][..])
        .execute(&pool)
        .await
        .expect("insert null-identity legacy tls binding");
        let config = legacy_kbs_test_config();
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                reconcile_policy(&pool, Some(&config)).await.unwrap();
            })
            .await;
        assert!(
            !lock_legacy_publication_sentinel(&pool)
                .await
                .expect("lock sentinel after the null-identity render")
                || !read_legacy_publication_obligation(&pool)
                    .await
                    .expect("read publication obligation after the null-identity render"),
            "a legacy render that pins no signer must not record the publication obligation"
        );
    }

    #[tokio::test]
    async fn legacy_marker_match_still_requires_readiness_without_new_rollout() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_readiness").await;
        let (_org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_legacy_owner_binding(&pool, app_id, "legacy-owner").await;
        let config = legacy_kbs_test_config();
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));
        provider.lock().await.deployment_gets_before_failure = Some(1);
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                assert!(reconcile_policy(&pool, Some(&config)).await.is_err());
                assert_eq!(provider.lock().await.deployment_replaces, 1);
                provider.lock().await.deployment_gets_before_failure = Some(1);
                assert!(reconcile_policy(&pool, Some(&config)).await.is_err());
                assert_eq!(provider.lock().await.deployment_replaces, 1);
                reconcile_policy(&pool, Some(&config)).await.unwrap();
            })
            .await;
        let guard = provider.lock().await;
        assert_eq!(
            guard.deployment_replaces, 1,
            "a readiness-only retry must not rewrite the Trustee template"
        );
    }

    #[tokio::test]
    async fn legacy_converged_passes_perform_no_recurring_writes() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_no_churn").await;
        let config = legacy_kbs_test_config();
        let mut fixture = KbsPolicyProvider::new(true);
        let policy = fixture.configmap["data"]["policy.rego"].as_str().unwrap();
        let policy = replace_tls_resource_bindings_block(policy, &[]).unwrap();
        let policy = replace_owner_bindings_block(&policy, &[]).unwrap();
        fixture.configmap["data"]["policy.rego"] = serde_json::json!(policy);
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(fixture));
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                reconcile_policy(&pool, Some(&config)).await.unwrap();
                reconcile_policy(&pool, Some(&config)).await.unwrap();

                // External metadata-only churn: resourceVersion, labels, and
                // an unrelated data key advance without a policy change, so
                // the converged publication must not rewrite anything.
                let mut guard = provider.lock().await;
                guard.configmap["metadata"]["resourceVersion"] = serde_json::json!("2");
                guard.configmap["metadata"]["labels"] = serde_json::json!({"team": "platform"});
                guard.configmap["data"]["unrelated.txt"] = serde_json::json!("noise");
                drop(guard);

                reconcile_policy(&pool, Some(&config)).await.unwrap();
            })
            .await;
        let guard = provider.lock().await;
        assert_eq!(
            guard.configmap_replaces, 1,
            "one adoption write to persist the publication nonce, then none"
        );
        assert_eq!(
            guard.deployment_replaces, 1,
            "one adoption rollout, then zero recurring Trustee rewrites"
        );
    }

    /// Adopting unchanged legacy bytes must persist a single-use publication
    /// event rather than leaning on the deterministic hash token (Codex
    /// review finding on #187): a pre-upgrade ConfigMap without a valid
    /// annotation gets a fresh nonce and a real rollout, so a Deployment that
    /// kept an older token for the same bytes cannot be mistaken for a
    /// healthy rollout of an intervening external publication.
    #[tokio::test]
    async fn legacy_adoption_persists_publication_nonce() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_adoption_nonce").await;
        let config = legacy_kbs_test_config();
        let mut fixture = KbsPolicyProvider::new(true);
        let policy = fixture.configmap["data"]["policy.rego"].as_str().unwrap();
        let policy = replace_tls_resource_bindings_block(policy, &[]).unwrap();
        let policy = replace_owner_bindings_block(&policy, &[]).unwrap();
        fixture.configmap["data"]["policy.rego"] = serde_json::json!(policy);
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(fixture));
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                // First adoption of the pre-upgrade ConfigMap: the bytes are
                // already correct but no publication event exists, so a
                // nonce must be persisted and rolled out.
                reconcile_policy(&pool, Some(&config)).await.unwrap();
                {
                    let guard = provider.lock().await;
                    assert_eq!(guard.configmap_replaces, 1);
                    assert_eq!(guard.deployment_replaces, 1);
                    let annotation = guard.configmap["metadata"]["annotations"]
                        [POLICY_PUBLICATION_TOKEN_ANNOTATION]
                        .as_str()
                        .expect("adoption must persist a publication token annotation");
                    assert!(
                        annotation.starts_with("legacy:kbs-test/resource-policy/policy.rego:"),
                        "the persisted token must be namespaced to this policy body, got {annotation}"
                    );
                    let nonce = annotation.rsplit(':').next().unwrap();
                    assert!(
                        Uuid::parse_str(nonce).is_ok(),
                        "the persisted token must carry a fresh single-use nonce, got {annotation}"
                    );
                }

                // An external writer restores the original bytes but strips
                // the publication event (or leaves a malformed one): the
                // adoption must be re-observed with a fresh nonce and a real
                // rollout, never accepted via the deterministic token.
                {
                    let mut guard = provider.lock().await;
                    guard.configmap["metadata"]["resourceVersion"] = serde_json::json!("3");
                    guard.configmap["metadata"]["annotations"]
                        .as_object_mut()
                        .unwrap()
                        .remove(POLICY_PUBLICATION_TOKEN_ANNOTATION);
                }
                reconcile_policy(&pool, Some(&config)).await.unwrap();
                {
                    let guard = provider.lock().await;
                    assert_eq!(
                        guard.configmap_replaces, 2,
                        "an adoption without a valid publication event must rewrite the ConfigMap"
                    );
                    assert_eq!(
                        guard.deployment_replaces, 2,
                        "the re-adoption must trigger a fresh Trustee rollout"
                    );
                }

                // Steady state: a valid event for these bytes stays put.
                reconcile_policy(&pool, Some(&config)).await.unwrap();
                let guard = provider.lock().await;
                assert_eq!(guard.configmap_replaces, 2);
                assert_eq!(guard.deployment_replaces, 2);
            })
            .await;
    }

    #[tokio::test]
    async fn legacy_rollout_reconverges_when_configmap_changes_mid_rollout() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_reconverge").await;
        let (_org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_legacy_owner_binding(&pool, app_id, "legacy-owner").await;
        let config = legacy_kbs_test_config();
        let mut fixture = KbsPolicyProvider::new(true);
        let mut replacement = fixture.configmap.clone();
        replacement["metadata"]["resourceVersion"] = serde_json::json!("external-rewrite");
        fixture.replace_configmap_on_next_deployment_get = Some(replacement);
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(fixture));
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                reconcile_policy(&pool, Some(&config)).await.unwrap();
            })
            .await;
        let guard = provider.lock().await;
        assert_eq!(
            guard.configmap_replaces, 2,
            "the externally replaced ConfigMap must be republished"
        );
        assert_eq!(
            guard.deployment_replaces, 2,
            "the new publication must trigger a fresh rollout"
        );
        assert!(
            guard.configmap["data"]["policy.rego"]
                .as_str()
                .unwrap()
                .contains("legacy-owner")
        );
    }

    #[tokio::test]
    async fn legacy_rollout_hands_off_to_signed_authority() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap187_legacy_signed_handoff").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_legacy_owner_binding(&pool, app_id, "legacy-owner").await;
        let config = legacy_kbs_test_config();
        let provider = std::sync::Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));
        provider.lock().await.deployment_gets_before_failure = Some(1);
        let client = crate::test_support::kbs_policy_kube_client(provider.clone());
        crate::kbs::TEST_KUBE_CLIENT
            .scope(client, async {
                assert!(reconcile_policy(&pool, Some(&config)).await.is_err());

                let signer = "bb".repeat(32);
                insert_test_keyring_version(&pool, org_id, 1, &[&signer]).await;
                let deployment = Uuid::new_v4();
                insert_test_deployment(&pool, org_id, app_id, deployment, "healthy", Utc::now())
                    .await;
                let artifact = insert_test_artifact(&pool, app_id, deployment, "aa").await;
                sqlx::query(
                    "UPDATE kbs_signed_policy_reconciliation
                    SET desired_generation = 1
                  WHERE singleton",
                )
                .execute(&pool)
                .await
                .expect("activate signed policy mode");

                reconcile_policy(&pool, Some(&config)).await.unwrap();
                let guard = provider.lock().await;
                let body = guard.configmap["data"]["policy.rego"].as_str().unwrap();
                assert!(
                    body.contains(&artifact.metadata.descriptor_core_hash),
                    "the signed artifact set must replace the legacy Rego body"
                );
                let annotations = &guard.deployment["spec"]["template"]["metadata"]["annotations"];
                assert_eq!(
                    annotations["enclava.dev/cap-policy-generation"]
                        .as_str()
                        .unwrap(),
                    "1"
                );
            })
            .await;
    }

    #[tokio::test]
    async fn replacement_handoff_keeps_running_authority_required_until_healthy() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();

        // A signed replacement released from its hold whose apply has not
        // completed.
        let (signed_org, signed_app) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, signed_org, 1, &["bb".repeat(32).as_str()]).await;
        let signed_running = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            signed_org,
            signed_app,
            signed_running,
            "healthy",
            now,
        )
        .await;
        let signed_running_artifact =
            insert_test_artifact(&pool, signed_app, signed_running, "0d").await;
        insert_test_job(
            &pool,
            signed_org,
            signed_app,
            signed_running,
            signed_running,
            Some((signed_running, &signed_running_artifact)),
        )
        .await;
        let signed_replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            signed_org,
            signed_app,
            signed_replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let signed_replacement_artifact =
            insert_test_artifact(&pool, signed_app, signed_replacement, "1e").await;
        insert_test_job(
            &pool,
            signed_org,
            signed_app,
            signed_replacement,
            signed_replacement,
            Some((signed_replacement, &signed_replacement_artifact)),
        )
        .await;
        sqlx::query(
            "WITH pending_deployment AS (
                 UPDATE deployments SET status = 'pending'::deploy_status_enum
                  WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'pending',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() - interval '1 second',
                    customer_config_released_at = clock_timestamp()
              WHERE deployment_id IN (SELECT id FROM pending_deployment)",
        )
        .bind(signed_replacement)
        .execute(&pool)
        .await
        .expect("release the signed replacement from its hold");

        // An unsigned replacement: the running TEE is the only signed
        // authority for this app until the handoff completes.
        let (unsigned_org, unsigned_app) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, unsigned_org, 1, &["bb".repeat(32).as_str()]).await;
        let unsigned_running = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            unsigned_org,
            unsigned_app,
            unsigned_running,
            "healthy",
            now,
        )
        .await;
        let unsigned_running_artifact =
            insert_test_artifact(&pool, unsigned_app, unsigned_running, "2f").await;
        insert_test_job(
            &pool,
            unsigned_org,
            unsigned_app,
            unsigned_running,
            unsigned_running,
            Some((unsigned_running, &unsigned_running_artifact)),
        )
        .await;
        let unsigned_replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            unsigned_org,
            unsigned_app,
            unsigned_replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        insert_test_job(
            &pool,
            unsigned_org,
            unsigned_app,
            unsigned_replacement,
            unsigned_replacement,
            None,
        )
        .await;
        sqlx::query(
            "WITH pending_deployment AS (
                 UPDATE deployments SET status = 'pending'::deploy_status_enum
                  WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'pending',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() - interval '1 second',
                    customer_config_released_at = clock_timestamp()
              WHERE deployment_id IN (SELECT id FROM pending_deployment)",
        )
        .bind(unsigned_replacement)
        .execute(&pool)
        .await
        .expect("release the unsigned replacement from its hold");

        // A replacement whose hold expired without release: the running
        // workload must stay authoritative without applying.
        let (held_org, held_app) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, held_org, 1, &["bb".repeat(32).as_str()]).await;
        let held_running = Uuid::new_v4();
        insert_test_deployment(&pool, held_org, held_app, held_running, "healthy", now).await;
        let held_running_artifact = insert_test_artifact(&pool, held_app, held_running, "3a").await;
        insert_test_job(
            &pool,
            held_org,
            held_app,
            held_running,
            held_running,
            Some((held_running, &held_running_artifact)),
        )
        .await;
        let held_replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            held_org,
            held_app,
            held_replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let held_replacement_artifact =
            insert_test_artifact(&pool, held_app, held_replacement, "4b").await;
        insert_test_job(
            &pool,
            held_org,
            held_app,
            held_replacement,
            held_replacement,
            Some((held_replacement, &held_replacement_artifact)),
        )
        .await;
        sqlx::query(
            "WITH pending_deployment AS (
                 UPDATE deployments SET status = 'pending'::deploy_status_enum
                  WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'setup_pending',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() - interval '1 second',
                    next_attempt_at = 'infinity'::timestamptz
              WHERE deployment_id IN (SELECT id FROM pending_deployment)",
        )
        .bind(held_replacement)
        .execute(&pool)
        .await
        .expect("arm the unreleased expired hold");

        let handoff = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority while applies are delayed");
        required(&handoff, &signed_running_artifact);
        required(&handoff, &signed_replacement_artifact);
        required(&handoff, &unsigned_running_artifact);
        required(&handoff, &held_running_artifact);
        absent(&handoff, &held_replacement_artifact);

        // Default retention (6) must not admit the unreleased hold's
        // pending artifact as an optional historical candidate; at
        // retention 1 the same absence is mere eviction, not exclusion.
        let default_retention =
            load_signed_policy_candidates(&pool, DEFAULT_SIGNED_POLICY_RETENTION)
                .await
                .expect("select authority at default retention");
        required(&default_retention, &held_running_artifact);
        required(&default_retention, &signed_replacement_artifact);
        absent(&default_retention, &held_replacement_artifact);

        // With a byte budget that fits only one authority, keeping both
        // required must fail the selection instead of evicting the running
        // workload's authority.
        let single_body =
            signed_policy_artifact_policy_body(std::slice::from_ref(&signed_running_artifact))
                .expect("render one authority")
                .len();
        let signed_app_id = signed_app.to_string();
        let signed_candidates: Vec<SignedPolicyArtifactCandidate> = handoff
            .iter()
            .filter(|candidate| candidate.artifact.metadata.app_id == signed_app_id)
            .map(|candidate| {
                signed_policy_candidate(candidate.artifact.clone(), candidate.required)
            })
            .collect();
        assert_eq!(
            signed_candidates.len(),
            2,
            "both the running and replacement authorities are candidates"
        );
        let tight =
            select_signed_policy_artifacts_for_policy_body(signed_candidates, single_body + 32)
                .unwrap_err();
        assert!(matches!(
            tight,
            KbsPolicyError::SignedPolicyBudgetExceeded { .. }
        ));

        for deployment_id in [signed_replacement, unsigned_replacement] {
            sqlx::query(
                "WITH failed AS (
                    UPDATE deployments SET status = 'failed' WHERE id = $1 RETURNING id
                 )
                 UPDATE deployment_apply_jobs SET state = 'failed'
                  WHERE deployment_id IN (SELECT id FROM failed)",
            )
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("fail replacement before apply");
        }
        let failed = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after setup failure");
        required(&failed, &signed_running_artifact);
        required(&failed, &unsigned_running_artifact);
        absent(&failed, &signed_replacement_artifact);

        // The handoff completes for both released replacements: the
        // replacement becomes the running workload and the old authority is
        // no longer required.
        for deployment_id in [signed_replacement, unsigned_replacement] {
            sqlx::query(
                "WITH healthy AS (
                    UPDATE deployments SET status = 'healthy' WHERE id = $1 RETURNING id
                 )
                 UPDATE deployment_apply_jobs SET state = 'completed'
                  WHERE deployment_id IN (SELECT id FROM healthy)",
            )
            .bind(deployment_id)
            .execute(&pool)
            .await
            .expect("complete the replacement handoff");
        }
        let settled = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after the handoff");
        required(&settled, &signed_replacement_artifact);
        absent(&settled, &signed_running_artifact);
        absent(&settled, &unsigned_running_artifact);

        // An expired hold never rolls: the running workload keeps its
        // required authority after the sweep fails the held deployment.
        let expired = crate::deployment_jobs::expire_customer_config_holds(&pool)
            .await
            .expect("sweep the expired hold");
        assert!(expired >= 1);
        let swept = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after the expired hold");
        required(&swept, &held_running_artifact);
        absent(&swept, &held_replacement_artifact);

        for org_id in [signed_org, unsigned_org, held_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org_id)
                .execute(&pool)
                .await
                .expect("delete KBS handoff fixture");
        }
    }

    // Mirror the committed failure state without bypassing the runner's private lease API.
    async fn fail_replacement_in_apply(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
    ) {
        let deployment = sqlx::query(
            "UPDATE deployments
                SET status = 'failed'::deploy_status_enum,
                    error_message = 'deployment_apply_failed',
                    completed_at = clock_timestamp()
              WHERE id = $1
                AND app_id = $2
                AND org_id = $3
                AND status IN ('pending', 'applying', 'watching')",
        )
        .bind(deployment_id)
        .bind(app_id)
        .bind(org_id)
        .execute(pool)
        .await
        .expect("fail the replacement deployment");
        assert_eq!(
            deployment.rows_affected(),
            1,
            "fixture replacement must be mid-apply"
        );

        let job = sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'failed',
                    lock_token = NULL,
                    locked_until = NULL,
                    last_error_code = 'deployment_apply_failed'
              WHERE deployment_id = $1
                AND state = 'running'",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("fail the replacement job");
        assert_eq!(job.rows_affected(), 1, "fixture job must be running");
    }

    // Seed the post-release apply state without violating deferred job constraints.
    async fn arm_released_replacement_job(pool: &PgPool, deployment_id: Uuid) {
        sqlx::query(
            "WITH applying AS (
                 UPDATE deployments SET status = 'applying' WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'running',
                    lock_token = gen_random_uuid(),
                    locked_until = clock_timestamp() + interval '1 minute',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() + interval '1 minute',
                    customer_config_released_at = clock_timestamp()
              WHERE deployment_id IN (SELECT id FROM applying)",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("arm the released replacement job");
    }

    #[tokio::test]
    async fn failed_replacement_keeps_running_authority_until_confirmed_takeover() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();

        // The released replacement of a signed workload fails mid-apply:
        // the publication marks the app failed while the prior healthy
        // deployment's TEE keeps running.
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        let running = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, running, "healthy", now).await;
        let running_artifact = insert_test_artifact(&pool, app_id, running, "5c").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            running,
            running,
            Some((running, &running_artifact)),
        )
        .await;
        let replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let replacement_artifact = insert_test_artifact(&pool, app_id, replacement, "6d").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            replacement,
            replacement,
            Some((replacement, &replacement_artifact)),
        )
        .await;
        arm_released_replacement_job(&pool, replacement).await;
        fail_replacement_in_apply(&pool, org_id, app_id, replacement).await;
        sqlx::query(
            "UPDATE apps
                SET status = 'failed'::app_status_enum,
                    updated_at = clock_timestamp()
              WHERE id = $1
                AND org_id = $2
                AND status <> 'deleting'::app_status_enum",
        )
        .bind(app_id)
        .bind(org_id)
        .execute(&pool)
        .await
        .expect("publish the app failure");

        // The same failed replacement against a pre-job legacy workload.
        let (legacy_org, legacy_app) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, legacy_org, 1, &["bb".repeat(32).as_str()]).await;
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, legacy_org, legacy_app, legacy, "healthy", now).await;
        let legacy_artifact = insert_test_artifact(&pool, legacy_app, legacy, "7e").await;
        let legacy_replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            legacy_org,
            legacy_app,
            legacy_replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let legacy_replacement_artifact =
            insert_test_artifact(&pool, legacy_app, legacy_replacement, "8f").await;
        insert_test_job(
            &pool,
            legacy_org,
            legacy_app,
            legacy_replacement,
            legacy_replacement,
            Some((legacy_replacement, &legacy_replacement_artifact)),
        )
        .await;
        arm_released_replacement_job(&pool, legacy_replacement).await;
        fail_replacement_in_apply(&pool, legacy_org, legacy_app, legacy_replacement).await;
        sqlx::query(
            "UPDATE apps
                SET status = 'failed'::app_status_enum,
                    updated_at = clock_timestamp()
              WHERE id = $1
                AND org_id = $2
                AND status <> 'deleting'::app_status_enum",
        )
        .bind(legacy_app)
        .bind(legacy_org)
        .execute(&pool)
        .await
        .expect("publish the legacy app failure");

        // Explicit stop and deletion override the preservation even though
        // the prior deployment stays healthy.
        let (stopped_org, stopped_app) = insert_test_app(&pool, "stopped").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, stopped_org, 1, &["bb".repeat(32).as_str()]).await;
        let stopped_running = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            stopped_org,
            stopped_app,
            stopped_running,
            "healthy",
            now,
        )
        .await;
        let stopped_artifact =
            insert_test_artifact(&pool, stopped_app, stopped_running, "a1").await;
        insert_test_job(
            &pool,
            stopped_org,
            stopped_app,
            stopped_running,
            stopped_running,
            Some((stopped_running, &stopped_artifact)),
        )
        .await;
        let stopped_replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            stopped_org,
            stopped_app,
            stopped_replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        insert_test_job(
            &pool,
            stopped_org,
            stopped_app,
            stopped_replacement,
            stopped_replacement,
            None,
        )
        .await;
        arm_released_replacement_job(&pool, stopped_replacement).await;
        fail_replacement_in_apply(&pool, stopped_org, stopped_app, stopped_replacement).await;

        let (deleting_org, deleting_app) = insert_test_app(&pool, "deleting").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, deleting_org, 1, &["bb".repeat(32).as_str()]).await;
        let deleting_running = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            deleting_org,
            deleting_app,
            deleting_running,
            "healthy",
            now,
        )
        .await;
        let deleting_artifact =
            insert_test_artifact(&pool, deleting_app, deleting_running, "b2").await;
        insert_test_job(
            &pool,
            deleting_org,
            deleting_app,
            deleting_running,
            deleting_running,
            Some((deleting_running, &deleting_artifact)),
        )
        .await;
        let deleting_replacement = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            deleting_org,
            deleting_app,
            deleting_replacement,
            "healthy",
            now + chrono::Duration::seconds(1),
        )
        .await;
        insert_test_job(
            &pool,
            deleting_org,
            deleting_app,
            deleting_replacement,
            deleting_replacement,
            None,
        )
        .await;
        arm_released_replacement_job(&pool, deleting_replacement).await;
        fail_replacement_in_apply(&pool, deleting_org, deleting_app, deleting_replacement).await;

        // A failed app with no prior healthy workload authorizes nothing.
        let (fresh_org, fresh_app) = insert_test_app(&pool, "failed").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, fresh_org, 1, &["bb".repeat(32).as_str()]).await;
        let only = Uuid::new_v4();
        insert_test_deployment(&pool, fresh_org, fresh_app, only, "failed", now).await;
        let only_artifact = insert_test_artifact(&pool, fresh_app, only, "c3").await;
        insert_test_job(
            &pool,
            fresh_org,
            fresh_app,
            only,
            only,
            Some((only, &only_artifact)),
        )
        .await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'failed', last_error_code = 'deployment_apply_failed'
              WHERE deployment_id = $1",
        )
        .bind(only)
        .execute(&pool)
        .await
        .expect("fail the only job");

        let failed = load_signed_policy_candidates(&pool, DEFAULT_SIGNED_POLICY_RETENTION)
            .await
            .expect("select authority after the failed replacement");
        required(&failed, &running_artifact);
        absent(&failed, &replacement_artifact);
        required(&failed, &legacy_artifact);
        absent(&failed, &legacy_replacement_artifact);
        absent(&failed, &stopped_artifact);
        absent(&failed, &deleting_artifact);
        absent(&failed, &only_artifact);

        // A retry of the failed app is admitted early while the prior
        // healthy authority stays required through the handoff.
        let retry = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            retry,
            "healthy",
            now + chrono::Duration::seconds(2),
        )
        .await;
        let retry_artifact = insert_test_artifact(&pool, app_id, retry, "d4").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            retry,
            retry,
            Some((retry, &retry_artifact)),
        )
        .await;
        sqlx::query(
            "WITH pending AS (
                 UPDATE deployments SET status = 'pending' WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'pending'
              WHERE deployment_id IN (SELECT id FROM pending)",
        )
        .bind(retry)
        .execute(&pool)
        .await
        .expect("make the retry pending");
        let retried = load_signed_policy_candidates(&pool, DEFAULT_SIGNED_POLICY_RETENTION)
            .await
            .expect("select authority while the retry is in flight");
        required(&retried, &running_artifact);
        required(&retried, &retry_artifact);
        absent(&retried, &replacement_artifact);

        // Healthy takeover ends mandatory retention of the prior authority.
        sqlx::query(
            "WITH healthy AS (
                 UPDATE deployments
                    SET status = 'healthy'::deploy_status_enum
                  WHERE id = $1 RETURNING id
             )
             UPDATE deployment_apply_jobs
                SET state = 'completed'
              WHERE deployment_id IN (SELECT id FROM healthy)",
        )
        .bind(retry)
        .execute(&pool)
        .await
        .expect("complete the retry takeover");
        sqlx::query(
            "UPDATE apps
                SET status = 'running'::app_status_enum,
                    updated_at = clock_timestamp()
              WHERE id = $1 AND org_id = $2",
        )
        .bind(app_id)
        .bind(org_id)
        .execute(&pool)
        .await
        .expect("restore the app to running");
        let settled = load_signed_policy_candidates(&pool, DEFAULT_SIGNED_POLICY_RETENTION)
            .await
            .expect("select authority after the confirmed takeover");
        required(&settled, &retry_artifact);
        assert!(!settled.iter().any(|candidate| {
            candidate.artifact.metadata.descriptor_core_hash
                == running_artifact.metadata.descriptor_core_hash
                && candidate.required
        }));
        absent(&settled, &replacement_artifact);

        for cleanup_org in [org_id, legacy_org, stopped_org, deleting_org, fresh_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete KBS failure fixture");
        }
    }

    #[tokio::test]
    async fn deleting_app_keeps_authorization_only_while_teardown_pending() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();

        let (pending_org, pending_app) = insert_test_app(&pool, "deleting").await;

        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, pending_org, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(pending_app)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");
        let pending_deployment = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            pending_org,
            pending_app,
            pending_deployment,
            "healthy",
            now,
        )
        .await;
        let pending_artifact =
            insert_test_artifact(&pool, pending_app, pending_deployment, "de").await;
        insert_test_job(
            &pool,
            pending_org,
            pending_app,
            pending_deployment,
            pending_deployment,
            Some((pending_deployment, &pending_artifact)),
        )
        .await;

        let (completed_org, completed_app) = insert_test_app(&pool, "deleting").await;

        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, completed_org, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query(
            "UPDATE apps
                SET workload_teardown_required = true,
                    workload_teardown_completed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(completed_app)
        .execute(&pool)
        .await
        .expect("mark workload teardown completed");
        let completed_deployment = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            completed_org,
            completed_app,
            completed_deployment,
            "healthy",
            now,
        )
        .await;
        let completed_artifact =
            insert_test_artifact(&pool, completed_app, completed_deployment, "ef").await;
        insert_test_job(
            &pool,
            completed_org,
            completed_app,
            completed_deployment,
            completed_deployment,
            Some((completed_deployment, &completed_artifact)),
        )
        .await;

        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select teardown-pending KBS authority");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            hashes.contains(pending_artifact.metadata.descriptor_core_hash.as_str()),
            "a deleting app with teardown still pending must keep its authorization"
        );
        assert!(
            !hashes.contains(completed_artifact.metadata.descriptor_core_hash.as_str()),
            "a deleting app whose teardown completed must drop out"
        );

        for cleanup_org in [pending_org, completed_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete teardown-pending fixture organization");
        }
    }

    fn teardown_budget_config(max_policy_bytes: usize) -> KbsPolicyConfig {
        KbsPolicyConfig {
            namespace: "cap-test".to_string(),
            configmap_name: "resource-policy".to_string(),
            policy_key: "resource-policy.rego".to_string(),
            deployment_name: "trustee".to_string(),
            required: false,
            signed_policy_retention: 6,
            signed_policy_max_bytes: max_policy_bytes,
            policy_probe: None,
            publish_quiescence: std::time::Duration::ZERO,
        }
    }

    /// Codex security finding 4a27950: a delete whose teardown unit would
    /// overflow the shared byte budget must be refused up front — the
    /// fail-closed selector would otherwise wedge every app's policy
    /// convergence.
    #[tokio::test]
    async fn teardown_admission_refuses_a_unit_that_exceeds_the_shared_budget() {
        // The budget check sums required candidates across every app, so a
        // sibling test's live fixtures would shift the byte math; run on a
        // per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_over_budget").await;
        let now = Utc::now();

        // Mid-upgrade delete: the unit pins the last completed workload plus
        // the newer published generation, growing the required set by the
        // older artifact.
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The teardown unit loader and the deleting selector filter artifacts
        // by current keyring membership (issue #130), so the fixture signer
        // (bb repeated) must be a current member.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        let completed_artifact = insert_test_artifact(&pool, app_id, completed, "aa").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            completed,
            completed,
            Some((completed, &completed_artifact)),
        )
        .await;
        let published = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            published,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let published_artifact = insert_test_artifact(&pool, app_id, published, "bb").await;
        insert_failed_apply_job(&pool, org_id, app_id, published, &published_artifact, 7).await;
        mark_test_workload_published(&pool, published).await;

        let unit_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                completed_artifact.clone(),
                published_artifact.clone(),
            ]))
            .expect("serialize projected teardown unit")
            .len();

        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(unit_len)),
            app_id,
            None,
        )
        .await
        .expect("admit a teardown unit that fits the shared budget");
        assert!(
            fits,
            "a teardown unit that fits the shared byte budget must be admitted"
        );

        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(unit_len - 1)),
            app_id,
            None,
        )
        .await
        .expect("refuse a teardown unit that exceeds the shared budget");
        assert!(
            !fits,
            "a teardown unit that would overflow the shared byte budget must be refused"
        );

        crate::test_support::drop_isolated_database("cap_teardown_over_budget", pool).await;
    }

    /// The recovered publication stamp that delete admission defers into its
    /// authority transaction must be projected into the budget check. On an
    /// already-deleting app the stamp grows the required pin set, so
    /// admission has to see that growth — and refuse it — before the stamp
    /// is committed.
    #[tokio::test]
    async fn teardown_admission_projects_a_pending_recovered_publication() {
        // Exact byte math on the shared candidate set: run on a per-process
        // database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_pending_stamp").await;
        let now = Utc::now();

        // The crash window: the last completed workload is stamped, the
        // newer generation wrote its StatefulSet but lost only the stamp.
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");
        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        let completed_artifact = insert_test_artifact(&pool, app_id, completed, "aa").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            completed,
            completed,
            Some((completed, &completed_artifact)),
        )
        .await;
        mark_test_workload_published(&pool, completed).await;
        let pending = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            pending,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let pending_artifact = insert_test_artifact(&pool, app_id, pending, "de").await;
        insert_failed_apply_job(&pool, org_id, app_id, pending, &pending_artifact, 7).await;

        let without_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                completed_artifact.clone(),
            ]))
            .expect("serialize the unit without the pending stamp")
            .len();
        let with_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                completed_artifact.clone(),
                pending_artifact.clone(),
            ]))
            .expect("serialize the unit with the pending stamp")
            .len();

        // The pending stamp grows the unit past the budget: refuse it while
        // `current` still lacks the artifact.
        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(without_len)),
            app_id,
            Some(pending),
        )
        .await
        .expect("project the pending recovered stamp");
        assert!(
            !fits,
            "a pending stamp that grows the pin past the byte budget must be refused"
        );

        // The committed truth alone does not grow: the same budget admits.
        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(without_len)),
            app_id,
            None,
        )
        .await
        .expect("project the committed truth");
        assert!(
            fits,
            "without the pending stamp the delete does not grow the required set"
        );

        // A pending stamp that fits is admitted like any other unit.
        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(with_len)),
            app_id,
            Some(pending),
        )
        .await
        .expect("project a pending stamp that fits the budget");
        assert!(
            fits,
            "a pending stamp within the shared byte budget must be admitted"
        );

        crate::test_support::drop_isolated_database("cap_teardown_pending_stamp", pool).await;
    }

    /// Other apps' pending teardown pins already occupy the budget: admitting
    /// another unit must count them instead of only checking this app in
    /// isolation.
    #[tokio::test]
    async fn teardown_admission_counts_other_apps_pending_pins() {
        // The budget check counts required candidates across every app, so
        // run on a per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_pin_bytes").await;
        let now = Utc::now();

        let (pin_org, pin_app) = insert_test_app(&pool, "deleting").await;
        // Both loaders filter by current keyring membership (issue #130):
        // the pin artifact stays authorized only while its fixture signer
        // (bb repeated) is a current member of the pin org's keyring.
        insert_test_keyring_version(&pool, pin_org, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(pin_app)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");
        let pin_deployment = Uuid::new_v4();
        insert_test_deployment(&pool, pin_org, pin_app, pin_deployment, "healthy", now).await;
        let pin_artifact = insert_test_artifact(&pool, pin_app, pin_deployment, "cc").await;
        insert_test_job(
            &pool,
            pin_org,
            pin_app,
            pin_deployment,
            pin_deployment,
            Some((pin_deployment, &pin_artifact)),
        )
        .await;

        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        let completed_artifact = insert_test_artifact(&pool, app_id, completed, "aa").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            completed,
            completed,
            Some((completed, &completed_artifact)),
        )
        .await;
        let published = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            published,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let published_artifact = insert_test_artifact(&pool, app_id, published, "bb").await;
        insert_failed_apply_job(&pool, org_id, app_id, published, &published_artifact, 7).await;
        mark_test_workload_published(&pool, published).await;

        let unit_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                completed_artifact,
                published_artifact,
            ]))
            .expect("serialize projected teardown unit")
            .len();
        let pin_len = signed_policy_artifact_policy_body(&[pin_artifact])
            .expect("serialize pending teardown pin")
            .len();

        // The applicant's own unit fits alone; the other app's pending pin
        // eats the headroom and must be counted.
        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(unit_len)),
            app_id,
            None,
        )
        .await
        .expect("weigh other apps' pending teardown pins");
        assert!(
            !fits,
            "another app's pending teardown pin must count against the shared byte budget"
        );

        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(pin_len + unit_len)),
            app_id,
            None,
        )
        .await
        .expect("admit a teardown unit alongside existing pins");
        assert!(
            fits,
            "a teardown unit must be admitted once every required artifact fits"
        );

        crate::test_support::drop_isolated_database("cap_teardown_pin_bytes", pool).await;
    }

    /// A delete that does not grow the required set must never be refused —
    /// even an already-overflowed deployment has to be able to shrink back,
    /// and deleting a healthy app replaces its live authority with the same
    /// artifact.
    #[tokio::test]
    async fn teardown_admission_never_refuses_a_non_growing_delete() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();

        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The teardown unit loader and the deleting selector filter artifacts
        // by current keyring membership (issue #130), so the fixture signer
        // (bb repeated) must be a current member.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        let deployment_id = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, deployment_id, "healthy", now).await;
        let artifact = insert_test_artifact(&pool, app_id, deployment_id, "dd").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            Some((deployment_id, &artifact)),
        )
        .await;

        // A budget far below anything realistic: the unit replaces this app's
        // live required artifact byte for byte, so the required set cannot
        // grow and the delete must be admitted regardless.
        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(1)),
            app_id,
            None,
        )
        .await
        .expect("admit a delete that does not grow the required set");
        assert!(
            fits,
            "a delete that does not grow the required set must never be refused"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete non-growing delete fixture organization");
    }

    /// A deletion retry after the teardown already completed must bypass
    /// admission: the selector excludes apps with
    /// `workload_teardown_completed_at` set, so projecting the unit would
    /// phantom-409 the only operation that removes the app when the budget
    /// is tight.
    #[tokio::test]
    async fn teardown_admission_bypasses_completed_teardown_retries() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();

        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;
        // Keep the fixture signer (bb repeated) in the current keyring so the
        // completed-teardown artifacts remain eligible if the bypass regresses.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query(
            "UPDATE apps
                SET workload_teardown_required = true,
                    workload_teardown_completed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("mark workload teardown completed");

        // Two historical teardown artifacts that would never fit a tiny
        // budget — exactly the phantom-pin scenario from review.
        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        let completed_artifact = insert_test_artifact(&pool, app_id, completed, "ee").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            completed,
            completed,
            Some((completed, &completed_artifact)),
        )
        .await;
        let published = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            published,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let published_artifact = insert_test_artifact(&pool, app_id, published, "ff").await;
        insert_failed_apply_job(&pool, org_id, app_id, published, &published_artifact, 9).await;
        mark_test_workload_published(&pool, published).await;

        let unit_len = signed_policy_artifact_policy_body(&[
            completed_artifact.clone(),
            published_artifact.clone(),
        ])
        .expect("serialize the would-be teardown unit")
        .len();

        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(unit_len / 2)),
            app_id,
            None,
        )
        .await
        .expect("admission check on a completed teardown");
        assert!(
            fits,
            "a deletion retry after teardown completed must bypass budget admission"
        );

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete completed-teardown fixture organization");
    }

    /// Codex review on 0c678f57 (mixed legacy authority): the app still runs a
    /// pre-job healthy deployment while a later job-backed replacement failed
    /// after publishing its workload spec. The selector keeps BOTH artifacts
    /// required while deleting, so admission must project both — excluding
    /// every legacy row merely because an apply job exists undercounts the
    /// authority the delete will actually pin.
    #[tokio::test]
    async fn teardown_admission_counts_mixed_legacy_authority() {
        // The budget check sums required candidates across every app, so
        // run on a per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_mixed").await;
        let now = Utc::now();

        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The teardown unit loader filters both the job unit and the legacy
        // unit by current keyring membership (issue #130), so the fixture
        // signer (bb repeated) must be a current member.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        // The pre-job healthy workload: a deployment with no apply job rows.
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, legacy, "healthy", now).await;
        let legacy_artifact = insert_test_artifact(&pool, app_id, legacy, "ee").await;
        // The failed job-backed replacement that still published its spec.
        let published = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            published,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let published_artifact = insert_test_artifact(&pool, app_id, published, "0f").await;
        insert_failed_apply_job(&pool, org_id, app_id, published, &published_artifact, 7).await;
        mark_test_workload_published(&pool, published).await;

        let unit_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                legacy_artifact.clone(),
                published_artifact.clone(),
            ]))
            .expect("serialize the projected mixed teardown unit")
            .len();

        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(unit_len)),
            app_id,
            None,
        )
        .await
        .expect("admit the full mixed legacy/job unit");
        assert!(
            fits,
            "the full mixed legacy/job teardown unit fits the shared byte budget"
        );

        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(unit_len - 1)),
            app_id,
            None,
        )
        .await
        .expect("refuse a mixed unit that exceeds the shared budget");
        assert!(
            !fits,
            "the legacy artifact must count against the projected teardown unit, \
             not disappear merely because an apply job exists"
        );

        crate::test_support::drop_isolated_database("cap_teardown_mixed", pool).await;
    }

    /// Selector-vs-projection regression: the admission projection must pin
    /// exactly the authority the deleting selector will require. Both sides
    /// filter by current-keyring deploy-role membership (case-insensitive)
    /// and drop withdrawn artifacts, and neither treats an unreleased
    /// customer-config hold as the newest operation — a drift in either
    /// predicate undercounts (teardown denied live authority) or inflates
    /// (phantom 409) the projected unit.
    async fn teardown_projection(pool: &PgPool, app_id: Uuid) -> HashSet<String> {
        load_teardown_policy_unit(pool, app_id, None)
            .await
            .expect("project teardown unit")
            .into_iter()
            .map(|artifact| artifact.metadata.descriptor_core_hash)
            .collect()
    }

    async fn deleting_selector_authority(pool: &PgPool, app_id: Uuid) -> HashSet<String> {
        load_signed_policy_candidates(pool, 1)
            .await
            .expect("load deleting selector candidates")
            .into_iter()
            .filter(|candidate| candidate.required)
            .filter(|candidate| candidate.artifact.metadata.app_id == app_id.to_string())
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash)
            .collect()
    }

    async fn assert_projection_matches_selector(pool: &PgPool, app_id: Uuid, label: &str) {
        assert_eq!(
            teardown_projection(pool, app_id).await,
            deleting_selector_authority(pool, app_id).await,
            "{label}: the teardown-unit projection must match the authority the deleting selector requires"
        );
    }

    async fn insert_teardown_pending_app(pool: &PgPool) -> (Uuid, Uuid) {
        let (org_id, app_id) = insert_test_app(pool, "deleting").await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(pool)
            .await
            .expect("mark workload teardown pending");
        (org_id, app_id)
    }

    /// A deleting app whose newest completed job-backed deployment carries
    /// the given signer. Returns the hash both sides must agree on.
    async fn insert_job_teardown_authority(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        signer: &str,
    ) -> crate::signing_service::SignedPolicyArtifact {
        let live = Uuid::new_v4();
        insert_test_deployment(pool, org_id, app_id, live, "healthy", Utc::now()).await;
        let artifact = insert_test_artifact_signed_by(pool, app_id, live, "aa", signer).await;
        insert_test_job(pool, org_id, app_id, live, live, Some((live, &artifact))).await;
        artifact
    }

    /// A deleting app whose only authority is a pre-job healthy deployment.
    async fn insert_legacy_teardown_authority(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        signer: &str,
    ) -> crate::signing_service::SignedPolicyArtifact {
        let legacy = Uuid::new_v4();
        insert_test_deployment(pool, org_id, app_id, legacy, "healthy", Utc::now()).await;
        insert_test_artifact_signed_by(pool, app_id, legacy, "aa", signer).await
    }

    async fn withdraw_fixture_artifact(
        pool: &PgPool,
        artifact: &crate::signing_service::SignedPolicyArtifact,
        app_id: Uuid,
    ) {
        sqlx::query(
            "INSERT INTO withdrawn_signer_artifacts (descriptor_core_hash, app_id)
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(hex::decode(&artifact.metadata.descriptor_core_hash).unwrap())
        .bind(app_id)
        .execute(pool)
        .await
        .expect("withdraw teardown artifact");
    }

    async fn delete_fixture_orgs(pool: &PgPool, orgs: &[Uuid]) {
        for org in orgs {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(org)
                .execute(pool)
                .await
                .expect("delete selector-parity fixture organization");
        }
    }

    /// Job-backed teardown authority: for every keyring shape and withdrawal
    /// state, the projected unit must equal the required set the deleting
    /// selector admits.
    #[tokio::test]
    async fn teardown_unit_projection_matches_deleting_selector_for_job_authority() {
        let pool = crate::test_support::database_test_pool().await;
        let signer = "bb";

        // Missing keyring: nothing is authorized on either side.
        let (no_keyring_org, no_keyring_app) = insert_teardown_pending_app(&pool).await;
        insert_job_teardown_authority(&pool, no_keyring_org, no_keyring_app, signer).await;

        // Current member: both sides admit the artifact.
        let (current_org, current_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, current_org, 1, &[signer.repeat(32).as_str()]).await;
        let current_artifact =
            insert_job_teardown_authority(&pool, current_org, current_app, signer).await;

        // Rotated-out signer: version 2 drops bb, so both sides drop it.
        let (rotated_org, rotated_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, rotated_org, 1, &[signer.repeat(32).as_str()]).await;
        insert_test_keyring_version(&pool, rotated_org, 2, &["ab".repeat(32).as_str()]).await;
        insert_job_teardown_authority(&pool, rotated_org, rotated_app, signer).await;

        // Non-deploy role: a 'viewer' member never authorizes artifacts.
        let (viewer_org, viewer_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_with_roles(
            &pool,
            viewer_org,
            1,
            &[(signer.repeat(32).as_str(), "viewer")],
        )
        .await;
        insert_job_teardown_authority(&pool, viewer_org, viewer_app, signer).await;

        // Uppercase member pubkey: membership compares case-insensitively,
        // so both sides still admit the lowercase-signed artifact.
        let (upper_org, upper_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, upper_org, 1, &["BB".repeat(32).as_str()]).await;
        let upper_artifact =
            insert_job_teardown_authority(&pool, upper_org, upper_app, signer).await;

        // Withdrawn artifact: both sides must refuse it.
        let (withdrawn_org, withdrawn_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, withdrawn_org, 1, &[signer.repeat(32).as_str()]).await;
        let withdrawn_artifact =
            insert_job_teardown_authority(&pool, withdrawn_org, withdrawn_app, signer).await;
        withdraw_fixture_artifact(&pool, &withdrawn_artifact, withdrawn_app).await;

        assert_projection_matches_selector(&pool, no_keyring_app, "job authority without keyring")
            .await;
        assert_eq!(teardown_projection(&pool, no_keyring_app).await.len(), 0);
        assert_projection_matches_selector(&pool, current_app, "job authority with current member")
            .await;
        assert_eq!(
            teardown_projection(&pool, current_app).await,
            HashSet::from([current_artifact.metadata.descriptor_core_hash.clone()])
        );
        assert_projection_matches_selector(&pool, rotated_app, "job authority after rotation")
            .await;
        assert_eq!(teardown_projection(&pool, rotated_app).await.len(), 0);
        assert_projection_matches_selector(&pool, viewer_app, "job authority with non-deploy role")
            .await;
        assert_eq!(teardown_projection(&pool, viewer_app).await.len(), 0);
        assert_projection_matches_selector(&pool, upper_app, "job authority with uppercase member")
            .await;
        assert_eq!(
            teardown_projection(&pool, upper_app).await,
            HashSet::from([upper_artifact.metadata.descriptor_core_hash.clone()])
        );
        assert_projection_matches_selector(&pool, withdrawn_app, "job authority withdrawn").await;
        assert_eq!(teardown_projection(&pool, withdrawn_app).await.len(), 0);

        delete_fixture_orgs(
            &pool,
            &[
                no_keyring_org,
                current_org,
                rotated_org,
                viewer_org,
                upper_org,
                withdrawn_org,
            ],
        )
        .await;
    }

    /// cap#474: a signer rotation without a redeploy withdraws a deleting
    /// app's only artifact. The current loader (the published policy's own
    /// rules, shared with unlock transitions, config tokens and tenant
    /// verification) then returns NOTHING — the live 502
    /// `app_delete_teardown_attestation` — while the teardown-only variant
    /// admits exactly the possibly-serving generation, and the publication
    /// candidate set still excludes the withdrawn artifact (D3.1) and the
    /// current loader still returns nothing (D3.6).
    #[tokio::test]
    async fn teardown_admission_readmits_a_rotated_deleting_apps_serving_generation() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap474_teardown_admission").await;
        let signer = "bb";
        let (org_id, app_id) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, org_id, 1, &[signer.repeat(32).as_str()]).await;
        let artifact = insert_job_teardown_authority(&pool, org_id, app_id, signer).await;
        withdraw_fixture_artifact(&pool, &artifact, app_id).await;

        // RED (the live 502, in-process): the current admission set is empty.
        let current = load_required_app_artifacts(&pool, app_id)
            .await
            .expect("current admission set");
        assert!(
            current.is_empty(),
            "the current rules must keep the withdrawn artifact refused: {current:?}"
        );

        // GREEN: the teardown variant admits exactly the serving generation.
        let teardown = load_required_app_artifacts_for_teardown(&pool, app_id)
            .await
            .expect("teardown admission set");
        assert_eq!(teardown.len(), 1, "{teardown:?}");
        assert_eq!(
            teardown[0].metadata.descriptor_core_hash,
            artifact.metadata.descriptor_core_hash
        );

        // D3.1: the publication candidate set still excludes it.
        let publication = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("publication candidates");
        assert!(
            publication
                .iter()
                .all(|candidate| candidate.artifact.metadata.descriptor_core_hash
                    != artifact.metadata.descriptor_core_hash),
            "a withdrawn signer is never re-admitted into the published policy"
        );
    }

    /// cap#474 negative arm: without the deleting + teardown stamps the
    /// variant is unreachable — a running app's withdrawn artifact stays
    /// refused for BOTH loaders.
    #[tokio::test]
    async fn teardown_admission_refuses_a_withdrawn_artifact_without_the_teardown_stamp() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap474_teardown_admission_no_stamp")
                .await;
        let signer = "bb";
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        insert_test_keyring_version(&pool, org_id, 1, &[signer.repeat(32).as_str()]).await;
        let artifact = insert_job_teardown_authority(&pool, org_id, app_id, signer).await;
        withdraw_fixture_artifact(&pool, &artifact, app_id).await;

        let current = load_required_app_artifacts(&pool, app_id)
            .await
            .expect("current admission set");
        assert!(current.is_empty(), "{current:?}");
        let teardown = load_required_app_artifacts_for_teardown(&pool, app_id)
            .await
            .expect("teardown admission set");
        assert!(
            teardown.is_empty(),
            "the teardown arm requires the deleting + teardown stamps: {teardown:?}"
        );
    }

    /// cap#474: every sub-condition of the deleting arm (newest-completed
    /// above, plus newest-published and the live pin here) admits a
    /// withdrawn artifact for teardown only.
    #[tokio::test]
    async fn teardown_admission_covers_the_published_and_pinned_sub_conditions() {
        let (_db_cleanup, pool) = crate::test_support::isolated_database_test_pool(
            "cap474_teardown_admission_subconditions",
        )
        .await;
        let signer = "bb";
        let now = Utc::now();

        // Newest-published: a published-but-unconfirmed generation with no
        // completed job at all.
        let (published_org, published_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, published_org, 1, &[signer.repeat(32).as_str()]).await;
        let published_deploy = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            published_org,
            published_app,
            published_deploy,
            "failed",
            now,
        )
        .await;
        set_test_setup_state(&pool, published_deploy, "accepted").await;
        mark_test_workload_published(&pool, published_deploy).await;
        let published_artifact =
            insert_test_artifact_signed_by(&pool, published_app, published_deploy, "cc", signer)
                .await;
        insert_failed_apply_job(
            &pool,
            published_org,
            published_app,
            published_deploy,
            &published_artifact,
            3,
        )
        .await;
        withdraw_fixture_artifact(&pool, &published_artifact, published_app).await;

        // Pin: the pinned generation is NOT the app's newest publication,
        // so only the live pin — not the newest-published sub-condition —
        // can admit it (the pin predicate is what the run proves).
        let (pinned_org, pinned_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, pinned_org, 1, &[signer.repeat(32).as_str()]).await;
        let pinned_deploy = Uuid::new_v4();
        insert_test_deployment(&pool, pinned_org, pinned_app, pinned_deploy, "failed", now).await;
        set_test_setup_state(&pool, pinned_deploy, "accepted").await;
        mark_test_workload_published(&pool, pinned_deploy).await;
        let pinned_artifact =
            insert_test_artifact_signed_by(&pool, pinned_app, pinned_deploy, "dd", signer).await;
        insert_failed_apply_job(
            &pool,
            pinned_org,
            pinned_app,
            pinned_deploy,
            &pinned_artifact,
            4,
        )
        .await;
        let unpinned_deploy = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            pinned_org,
            pinned_app,
            unpinned_deploy,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, unpinned_deploy, "accepted").await;
        mark_test_workload_published(&pool, unpinned_deploy).await;
        let unpinned_artifact =
            insert_test_artifact_signed_by(&pool, pinned_app, unpinned_deploy, "ee", signer).await;
        insert_failed_apply_job(
            &pool,
            pinned_org,
            pinned_app,
            unpinned_deploy,
            &unpinned_artifact,
            5,
        )
        .await;
        withdraw_fixture_artifact(&pool, &pinned_artifact, pinned_app).await;
        withdraw_fixture_artifact(&pool, &unpinned_artifact, pinned_app).await;
        // With the pin cleared, only the newest-published sub-condition
        // admits — the pinned (older) generation stays out; committing the
        // pin adds exactly that generation, proving the pin predicate.
        replace_teardown_live_pin(&pool, pinned_app, None)
            .await
            .expect("clear the teardown live pin");
        let unpinned_set = load_required_app_artifacts_for_teardown(&pool, pinned_app)
            .await
            .expect("teardown admission set without the pin");
        let unpinned_hashes: Vec<_> = unpinned_set
            .iter()
            .map(|a| a.metadata.descriptor_core_hash.clone())
            .collect();
        assert_eq!(
            unpinned_hashes,
            vec![unpinned_artifact.metadata.descriptor_core_hash.clone()],
            "only the newest publication may admit without the pin"
        );
        replace_teardown_live_pin(&pool, pinned_app, Some(pinned_deploy))
            .await
            .expect("commit the teardown live pin");

        let current = load_required_app_artifacts(&pool, published_app)
            .await
            .expect("current admission set");
        assert!(current.is_empty(), "current rules refuse: {current:?}");
        let teardown = load_required_app_artifacts_for_teardown(&pool, published_app)
            .await
            .expect("teardown admission set");
        assert_eq!(teardown.len(), 1, "{teardown:?}");
        assert_eq!(
            teardown[0].metadata.descriptor_core_hash,
            published_artifact.metadata.descriptor_core_hash
        );

        let current = load_required_app_artifacts(&pool, pinned_app)
            .await
            .expect("current admission set");
        assert!(current.is_empty(), "current rules refuse: {current:?}");
        let teardown = load_required_app_artifacts_for_teardown(&pool, pinned_app)
            .await
            .expect("teardown admission set");
        let mut teardown_hashes: Vec<_> = teardown
            .iter()
            .map(|a| a.metadata.descriptor_core_hash.clone())
            .collect();
        teardown_hashes.sort();
        let mut expected_hashes = vec![
            pinned_artifact.metadata.descriptor_core_hash.clone(),
            unpinned_artifact.metadata.descriptor_core_hash,
        ];
        expected_hashes.sort();
        assert_eq!(
            teardown_hashes, expected_hashes,
            "the pin admits the pinned generation on top of the newest publication"
        );
    }

    /// cap#474 (review round): the legacy arm — a healthy pre-job workload
    /// of a teardown-pending deleting app — admits its withdrawn artifact
    /// for teardown only; a running app's withdrawn legacy artifact stays
    /// refused for BOTH loaders.
    #[tokio::test]
    async fn teardown_admission_covers_the_legacy_authority_arm() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap474_teardown_admission_legacy")
                .await;
        let signer = "bb";

        // Teardown-pending deleting app with legacy (pre-job) authority.
        let (org_id, app_id) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, org_id, 1, &[signer.repeat(32).as_str()]).await;
        let artifact = insert_legacy_teardown_authority(&pool, org_id, app_id, signer).await;
        withdraw_fixture_artifact(&pool, &artifact, app_id).await;

        let current = load_required_app_artifacts(&pool, app_id)
            .await
            .expect("current admission set");
        assert!(current.is_empty(), "current rules refuse: {current:?}");
        let teardown = load_required_app_artifacts_for_teardown(&pool, app_id)
            .await
            .expect("teardown admission set");
        assert_eq!(teardown.len(), 1, "{teardown:?}");
        assert_eq!(
            teardown[0].metadata.descriptor_core_hash,
            artifact.metadata.descriptor_core_hash
        );

        // A running app's withdrawn legacy artifact stays refused for both.
        let (running_org, running_app) = insert_test_app(&pool, "running").await;
        insert_test_keyring_version(&pool, running_org, 1, &[signer.repeat(32).as_str()]).await;
        let running_artifact =
            insert_legacy_teardown_authority(&pool, running_org, running_app, signer).await;
        withdraw_fixture_artifact(&pool, &running_artifact, running_app).await;
        assert!(
            load_required_app_artifacts(&pool, running_app)
                .await
                .expect("current admission set")
                .is_empty()
        );
        assert!(
            load_required_app_artifacts_for_teardown(&pool, running_app)
                .await
                .expect("teardown admission set")
                .is_empty(),
            "the legacy arm's teardown admission is scoped to the teardown-pending keying"
        );
    }

    /// Legacy (pre-job) teardown authority: same selector/projection parity
    /// on the legacy arm, plus an unreleased customer-config hold, which the
    /// selector excludes before ranking and the projection must too.
    #[tokio::test]
    async fn teardown_unit_projection_matches_deleting_selector_for_legacy_authority() {
        let pool = crate::test_support::database_test_pool().await;
        let signer = "bb";

        // Missing keyring.
        let (no_keyring_org, no_keyring_app) = insert_teardown_pending_app(&pool).await;
        insert_legacy_teardown_authority(&pool, no_keyring_org, no_keyring_app, signer).await;

        // Current member.
        let (current_org, current_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, current_org, 1, &[signer.repeat(32).as_str()]).await;
        let current_artifact =
            insert_legacy_teardown_authority(&pool, current_org, current_app, signer).await;

        // Rotated-out signer.
        let (rotated_org, rotated_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, rotated_org, 1, &[signer.repeat(32).as_str()]).await;
        insert_test_keyring_version(&pool, rotated_org, 2, &["ab".repeat(32).as_str()]).await;
        insert_legacy_teardown_authority(&pool, rotated_org, rotated_app, signer).await;

        // Non-deploy role.
        let (viewer_org, viewer_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_with_roles(
            &pool,
            viewer_org,
            1,
            &[(signer.repeat(32).as_str(), "viewer")],
        )
        .await;
        insert_legacy_teardown_authority(&pool, viewer_org, viewer_app, signer).await;

        // Uppercase member pubkey.
        let (upper_org, upper_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, upper_org, 1, &["BB".repeat(32).as_str()]).await;
        let upper_artifact =
            insert_legacy_teardown_authority(&pool, upper_org, upper_app, signer).await;

        // Withdrawn artifact.
        let (withdrawn_org, withdrawn_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, withdrawn_org, 1, &[signer.repeat(32).as_str()]).await;
        let withdrawn_artifact =
            insert_legacy_teardown_authority(&pool, withdrawn_org, withdrawn_app, signer).await;
        withdraw_fixture_artifact(&pool, &withdrawn_artifact, withdrawn_app).await;

        // Unreleased hold: the only apply job is held pending, so the
        // selector ranks nothing and the projection must be empty too.
        let (held_org, held_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, held_org, 1, &[signer.repeat(32).as_str()]).await;
        let held = Uuid::new_v4();
        insert_test_deployment(&pool, held_org, held_app, held, "healthy", Utc::now()).await;
        let held_artifact =
            insert_test_artifact_signed_by(&pool, held_app, held, "aa", signer).await;
        insert_test_job(
            &pool,
            held_org,
            held_app,
            held,
            held,
            Some((held, &held_artifact)),
        )
        .await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'setup_pending',
                    customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() + interval '1 hour',
                    next_attempt_at = 'infinity'::timestamptz
              WHERE deployment_id = $1",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("hold the teardown job");
        // Nonterminal deployments require a nonterminal durable job.
        sqlx::query("UPDATE deployments SET status = 'pending' WHERE id = $1")
            .bind(held)
            .execute(&pool)
            .await
            .expect("mark the held deployment pending after its durable job exists");

        // Released hold: the same job counts again on both sides.
        let (released_org, released_app) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, released_org, 1, &[signer.repeat(32).as_str()]).await;
        let released = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            released_org,
            released_app,
            released,
            "healthy",
            Utc::now(),
        )
        .await;
        let released_artifact =
            insert_test_artifact_signed_by(&pool, released_app, released, "aa", signer).await;
        insert_test_job(
            &pool,
            released_org,
            released_app,
            released,
            released,
            Some((released, &released_artifact)),
        )
        .await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() - interval '1 hour',
                    customer_config_released_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(released)
        .execute(&pool)
        .await
        .expect("release the teardown job hold");

        assert_projection_matches_selector(
            &pool,
            no_keyring_app,
            "legacy authority without keyring",
        )
        .await;
        assert_eq!(teardown_projection(&pool, no_keyring_app).await.len(), 0);
        assert_projection_matches_selector(
            &pool,
            current_app,
            "legacy authority with current member",
        )
        .await;
        assert_eq!(
            teardown_projection(&pool, current_app).await,
            HashSet::from([current_artifact.metadata.descriptor_core_hash.clone()])
        );
        assert_projection_matches_selector(&pool, rotated_app, "legacy authority after rotation")
            .await;
        assert_eq!(teardown_projection(&pool, rotated_app).await.len(), 0);
        assert_projection_matches_selector(
            &pool,
            viewer_app,
            "legacy authority with non-deploy role",
        )
        .await;
        assert_eq!(teardown_projection(&pool, viewer_app).await.len(), 0);
        assert_projection_matches_selector(
            &pool,
            upper_app,
            "legacy authority with uppercase member",
        )
        .await;
        assert_eq!(
            teardown_projection(&pool, upper_app).await,
            HashSet::from([upper_artifact.metadata.descriptor_core_hash.clone()])
        );
        assert_projection_matches_selector(&pool, withdrawn_app, "legacy authority withdrawn")
            .await;
        assert_eq!(teardown_projection(&pool, withdrawn_app).await.len(), 0);
        assert_projection_matches_selector(&pool, held_app, "unreleased hold").await;
        assert_eq!(teardown_projection(&pool, held_app).await.len(), 0);
        assert_projection_matches_selector(&pool, released_app, "released hold").await;
        assert_eq!(
            teardown_projection(&pool, released_app).await,
            HashSet::from([released_artifact.metadata.descriptor_core_hash.clone()])
        );

        delete_fixture_orgs(
            &pool,
            &[
                no_keyring_org,
                current_org,
                rotated_org,
                viewer_org,
                upper_org,
                withdrawn_org,
                held_org,
                released_org,
            ],
        )
        .await;
    }

    /// Codex review on 0c678f57 (over-budget republication): when the required
    /// set is already over budget but the live policy carries the app's full
    /// teardown unit, the delete must be able to proceed to teardown without
    /// demanding an impossible republication.
    #[tokio::test]
    async fn teardown_unit_already_published_checks_the_live_policy_body() {
        let pool = crate::test_support::database_test_pool().await;
        let now = Utc::now();

        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The production unit loader filters by current keyring membership
        // (issue #130); the fixture signer (bb repeated) must be a member or
        // load_teardown_policy_unit below returns an empty unit.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, legacy, "healthy", now).await;
        let legacy_artifact = insert_test_artifact(&pool, app_id, legacy, "1e").await;
        let published = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            published,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        let published_artifact = insert_test_artifact(&pool, app_id, published, "2e").await;
        insert_failed_apply_job(&pool, org_id, app_id, published, &published_artifact, 7).await;
        mark_test_workload_published(&pool, published).await;

        let config = teardown_budget_config(1024 * 1024);
        let full_body =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                legacy_artifact.clone(),
                published_artifact.clone(),
            ]))
            .expect("serialize the live policy body");
        let partial_body =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(vec![
                published_artifact.clone(),
            ]))
            .expect("serialize the partial policy body");

        let client_at =
            |policy: String, deployment_token: &'static str, template_generation: &'static str| {
                kube::Client::new(
                    tower::service_fn(move |request: axum::http::Request<kube::client::Body>| {
                        let hash = hex::encode(Sha256::digest(policy.as_bytes()));
                        let annotations = serde_json::json!({
                            (POLICY_GENERATION_ANNOTATION): "7",
                            (POLICY_SHA256_ANNOTATION): hash,
                            (POLICY_PUBLICATION_TOKEN_ANNOTATION): "published",
                        });
                        let object = if request.uri().path().contains("deployments") {
                            serde_json::json!({
                                "apiVersion": "apps/v1", "kind": "Deployment",
                                "metadata": {"name": "trustee", "namespace": "cap-test"},
                                "spec": {"template": {"metadata": {"annotations": {
                                    (POLICY_GENERATION_ANNOTATION): template_generation,
                                    (POLICY_SHA256_ANNOTATION): hash,
                                    (POLICY_PUBLICATION_TOKEN_ANNOTATION): deployment_token,
                                }}}}
                            })
                        } else {
                            serde_json::json!({
                                "apiVersion": "v1", "kind": "ConfigMap",
                                "metadata": {"name": "resource-policy", "namespace": "cap-test",
                                             "resourceVersion": "3", "annotations": annotations},
                                "data": {"resource-policy.rego": policy}
                            })
                        };
                        async move {
                            Ok::<_, std::io::Error>(axum::http::Response::new(
                                kube::client::Body::from(serde_json::to_vec(&object).unwrap()),
                            ))
                        }
                    }),
                    "default",
                )
            };
        let client_for = |policy: String, deployment_token: &'static str| {
            client_at(policy, deployment_token, "7")
        };

        // Exercise the production unit loader too: the publication predicate
        // must not silently pass because the app's teardown set is empty.
        let loaded_unit = dedup_signed_policy_artifacts_by_hash(
            load_teardown_policy_unit(&pool, app_id, None)
                .await
                .expect("load teardown unit"),
        );
        assert_eq!(
            loaded_unit.len(),
            2,
            "both teardown artifacts must be loaded"
        );
        assert!(signed_policy_body_covers_artifacts(
            &signed_policy_artifact_policy_body(&loaded_unit).expect("serialize loaded unit"),
            &[legacy_artifact.clone(), published_artifact.clone()],
        ));
        let unit = loaded_unit;
        let production_covers = teardown_unit_already_published(
            &pool,
            &config,
            client_for(partial_body.clone(), "published"),
            app_id,
        )
        .await
        .expect("check production loader against partial live policy");
        assert!(
            !production_covers,
            "a missing teardown artifact must fail closed through the production entry point"
        );
        let covers = teardown_unit_already_published_with_applied(
            &config,
            client_for(full_body.clone(), "published"),
            &unit,
            None,
        )
        .await
        .expect("check pending publication");
        assert!(
            !covers,
            "ConfigMap publication alone must not authorize teardown"
        );

        let full_hash = Sha256::digest(full_body.as_bytes()).to_vec();
        let applied = Some((7, full_hash));
        let covers = teardown_unit_already_published_with_applied(
            &config,
            client_for(full_body.clone(), "published"),
            &unit,
            applied.clone(),
        )
        .await
        .expect("check applied publication");
        assert!(
            covers,
            "applied full-unit policy must let the delete proceed"
        );

        let covers = teardown_unit_already_published_with_applied(
            &config,
            client_for(full_body.clone(), "stale"),
            &unit,
            applied.clone(),
        )
        .await
        .expect("check deployment publication token");
        assert!(!covers, "a different Trustee publication must fail closed");

        // A byte-identical policy at a newer generation advances only the
        // ConfigMap; the template keeps the generation it was rolled at and
        // is still this publication. A template claiming a NEWER generation
        // than the applied one is not.
        for (template_generation, expected) in [("5", true), ("8", false)] {
            let covers = teardown_unit_already_published_with_applied(
                &config,
                client_at(full_body.clone(), "published", template_generation),
                &unit,
                applied.clone(),
            )
            .await
            .expect("check template generation");
            assert_eq!(
                covers, expected,
                "template generation {template_generation}"
            );
        }

        let covers = teardown_unit_already_published_with_applied(
            &config,
            client_for(partial_body.clone(), "published"),
            &unit,
            applied,
        )
        .await
        .expect("check partial policy body");
        assert!(!covers, "partial unit must still fail the delete");

        // The exact live body also covers a single-artifact unit, proving the
        // pure predicate handles the single-artifact body shape too.
        assert!(signed_policy_body_covers_artifacts(
            &full_body,
            std::slice::from_ref(&legacy_artifact),
        ));
        assert!(!signed_policy_body_covers_artifacts(
            "package authz\n# legacy rego\n",
            &[legacy_artifact],
        ));
        assert!(signed_policy_body_covers_artifacts("package authz", &[]));

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .expect("delete already-published fixture organization");
    }

    #[tokio::test]
    async fn teardown_pending_authorization_survives_deployment_supersession() {
        // Asserts the exact size of the global candidate set, so run on a
        // per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_supersede").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;

        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        // A long-dead historical operation (failed two generations back).
        // Its artifact must NOT re-enter the policy: nothing can still be
        // running under it, and re-admitting it would balloon the shared
        // signed-policy budget. Inserted first so its apply job gets the
        // lowest generation.
        let dead = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, dead, "failed", now).await;
        let dead_artifact = insert_test_artifact(&pool, app_id, dead, "ef").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            dead,
            dead,
            Some((dead, &dead_artifact)),
        )
        .await;

        // The still-running workload's signed deployment.
        let healthy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, healthy, "healthy", now).await;
        let healthy_artifact = insert_test_artifact(&pool, app_id, healthy, "ab").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            healthy,
            healthy,
            Some((healthy, &healthy_artifact)),
        )
        .await;

        // Setup accepted, still pending, then superseded before apply.
        // No StatefulSet was written. The three rows share one transaction:
        // a nonterminal deployment requires its apply job at INSERT time,
        // while the job's artifact binding and the artifact's deployment
        // reference are deferred FKs.
        let pending = Uuid::new_v4();
        let mut pending_artifact = test_signed_policy_artifact("cd", 16);
        pending_artifact.metadata.descriptor_core_hash = unique_test_descriptor_hash("cd", pending);
        pending_artifact.metadata.app_id = app_id.to_string();
        pending_artifact.metadata.deploy_id = pending.to_string();
        let pending_hash = hex::decode(&pending_artifact.metadata.descriptor_core_hash).unwrap();
        let mut fx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state
             ) VALUES ($1, $2, $3, $4, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $5, true, true, $4, $6, NULL, 'pending')",
        )
        .bind(pending)
        .bind(app_id)
        .bind(org_id)
        .bind(pending)
        .bind(vec![4u8; 32])
        .bind(&pending_hash)
        .execute(&mut *fx)
        .await
        .expect("insert pending apply job");
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&pending_hash)
        .bind(app_id)
        .bind(pending)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&pending_artifact).unwrap())
        .execute(&mut *fx)
        .await
        .expect("insert pending apply artifact");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, created_at)
             VALUES ($1, $2, $3, 'pending'::deploy_status_enum, '{\"setup_state\":\"accepted\"}'::jsonb, $4)",
        )
        .bind(pending)
        .bind(org_id)
        .bind(app_id)
        .bind(now + chrono::Duration::seconds(1))
        .execute(&mut *fx)
        .await
        .expect("insert pending deployment");
        fx.commit().await.unwrap();

        // The delete supersedes the unfinished operation before teardown runs:
        // its job and deployment rows are marked failed.
        let mut tx = pool.begin().await.unwrap();
        crate::deploy::supersede_incomplete_deployments(&mut tx, app_id)
            .await
            .expect("supersede incomplete deployments");
        tx.commit().await.unwrap();

        let candidates = load_signed_policy_candidates(&pool, 2)
            .await
            .expect("select teardown-pending authority after supersession");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            hashes.contains(healthy_artifact.metadata.descriptor_core_hash.as_str()),
            "the still-running workload's artifact must stay authorized through teardown"
        );
        assert!(
            !hashes.contains(pending_artifact.metadata.descriptor_core_hash.as_str()),
            "a setup-accepted job superseded before publication wrote no spec"
        );
        assert_eq!(
            hashes.len(),
            1,
            "only the last applied workload stays authorized"
        );
        assert!(
            !hashes.contains(dead_artifact.metadata.descriptor_core_hash.as_str()),
            "a long-dead historical operation's artifact must not re-enter the policy"
        );

        crate::test_support::drop_isolated_database("cap_teardown_supersede", pool).await;
    }

    async fn seed_owner_binding_for_app(pool: &PgPool, app_id: Uuid) {
        sqlx::query(
            "INSERT INTO kbs_owner_bindings (
                 app_id, binding_key, repository, allowed_tags, namespace,
                 service_account, tenant_instance_identity_hash, deleted_at
             )
             SELECT id,
                    namespace || '-' || name || '-owner',
                    'default', ARRAY['seed-encrypted', 'seed-sealed'],
                    namespace, service_account, tenant_instance_identity_hash, NULL
               FROM apps WHERE id = $1",
        )
        .bind(app_id)
        .execute(pool)
        .await
        .expect("insert owner binding fixture");
    }

    async fn owner_binding_outcome(pool: &PgPool, app_id: Uuid) -> Option<chrono::DateTime<Utc>> {
        sqlx::query_scalar("SELECT waived_at FROM kbs_owner_seed_waivers WHERE app_id = $1")
            .bind(app_id)
            .fetch_optional(pool)
            .await
            .expect("read owner binding waiver")
    }

    #[tokio::test]
    async fn soft_delete_owner_binding_records_teardown_outcome() {
        let pool = crate::test_support::database_test_pool().await;

        // The mirrored binding-key format is load-bearing for the guard: a
        // drift in either string silently disables it. Pin it against the
        // engine's own derivation.
        {
            use enclava_engine::types::{
                AttestationConfig, BindMount, ConfidentialApp, Container, DomainSpec, StorageSpec,
                VolumeSpec,
            };
            let dummy_digest = format!("sha256:{}", "a".repeat(64));
            let engine_app = ConfidentialApp {
                pod_supplemental_groups: None,
                app_id: Uuid::new_v4(),
                deployment_id: Uuid::new_v4(),
                name: "mirror".into(),
                namespace: "cap-org-mirror".into(),
                instance_id: "org-mirror".into(),
                tenant_id: "org".into(),
                bootstrap_owner_pubkey_hash: "00".repeat(32),
                tenant_instance_identity_hash: "11".repeat(32),
                service_account: "cap-mirror-sa".into(),
                image_pull_secret_name: None,
                signer_identity_subject: None,
                signer_identity_issuer: None,
                containers: vec![Container {
                    name: "mirror".into(),
                    image: enclava_common::image::ImageRef::parse(&format!(
                        "ghcr.io/enclava-labs/demo@{dummy_digest}"
                    ))
                    .unwrap(),
                    port: Some(3000),
                    command: None,
                    env: std::collections::HashMap::new(),
                    storage_paths: vec![],
                    workload_security_profile:
                        enclava_engine::types::WorkloadSecurityProfile::Restricted,
                    is_primary: true,
                }],
                storage: StorageSpec {
                    app_data: VolumeSpec {
                        size: "1Gi".into(),
                        device_path: "/dev/csi0".into(),
                        mount_path: "/data".into(),
                        durability: enclava_common::types::Durability::DurableState,
                        bootstrap_policy: enclava_common::types::BootstrapPolicy::FirstBootOnly,
                        bind_mounts: vec![BindMount {
                            source: "/data/app".into(),
                            destination: "/app/data".into(),
                        }],
                    },
                    tls_data: VolumeSpec {
                        size: "1Gi".into(),
                        device_path: "/dev/csi1".into(),
                        mount_path: "/tls".into(),
                        durability: enclava_common::types::Durability::DisposableState,
                        bootstrap_policy: enclava_common::types::BootstrapPolicy::AllowReinit,
                        bind_mounts: vec![],
                    },
                },
                unlock_mode: enclava_common::types::UnlockMode::Password,
                domain: DomainSpec {
                    platform_domain: "mirror.example.test".into(),
                    tee_domain: "mirror.tee.example.test".into(),
                    custom_domain: None,
                },
                api_signing_pubkey: String::new(),
                api_url: String::new(),
                resources: enclava_common::types::ResourceLimits {
                    cpu: "1".into(),
                    memory: "512Mi".into(),
                },
                attestation: AttestationConfig {
                    proxy_image: enclava_common::image::ImageRef::parse(&format!(
                        "ghcr.io/enclava-labs/attestation-proxy@{dummy_digest}"
                    ))
                    .unwrap(),
                    caddy_image: enclava_common::image::ImageRef::parse(&format!(
                        "ghcr.io/enclava-labs/caddy-ingress@{dummy_digest}"
                    ))
                    .unwrap(),
                    acme_ca_url: enclava_engine::types::default_acme_ca_url(),
                    caddy_tls_mode: enclava_engine::types::CaddyTlsMode::Acme,
                    trustee_policy_read_available: true,
                    workload_artifacts_url: None,
                    tls_certificate_broker_url: None,
                    amd_kds_base_url: None,
                    trustee_policy_url: None,
                    local_workload_artifacts_json: None,
                    local_trustee_policy_json: None,
                    platform_trustee_policy_pubkey_hex: None,
                    signing_service_pubkey_hex: None,
                    verification_material: None,
                },
                egress_mode: enclava_engine::types::EgressMode::Restricted,
                public_internet_egress_excluded_cidrs: vec![],
                allow_internal_egress: false,
                egress_allowlist: vec![],
                log_encryption: None,
                workload_artifact_binding: None,
                generated_agent_policy: None,
            };
            assert_eq!(
                owner_binding_key("cap-org-mirror", "mirror"),
                engine_app.owner_resource_type(),
                "kbs.rs and the engine must derive the same KBS owner binding key"
            );
        }

        async fn app_identity(pool: &PgPool, app_id: Uuid) -> (String, String) {
            sqlx::query_as("SELECT namespace, name FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(pool)
                .await
                .expect("read app identity")
        }

        // Required teardown, never completed: the wrap may survive — waived.
        let (waived_org, waived_app) = insert_test_app(&pool, "running").await;
        seed_owner_binding_for_app(&pool, waived_app).await;
        let waived_identity = app_identity(&pool, waived_app).await;
        soft_delete_owner_binding(&pool, waived_app, &waived_identity.0, &waived_identity.1)
            .await
            .expect("soft delete waived binding");
        assert!(owner_binding_outcome(&pool, waived_app).await.is_some());
        assert!(
            stale_owner_seed_for_binding(&pool, &waived_identity.0, &waived_identity.1)
                .await
                .expect("guard lookup"),
            "a waived binding must refuse recreation of the same name"
        );
        // The tombstone must survive the app row: the delete tail records the
        // waiver and then hard-deletes the app (kbs_owner_bindings cascades
        // away; the waiver table has no foreign keys by design).
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(waived_org)
            .execute(&pool)
            .await
            .expect("delete waived fixture organization (cascades the app)");
        assert!(
            stale_owner_seed_for_binding(&pool, &waived_identity.0, &waived_identity.1)
                .await
                .expect("guard lookup after cascade"),
            "the waiver must survive the app row deletion"
        );

        // A stopped app keeps its owner binding (PaaS desired-state only
        // scales the workload to zero, the seed survives) even when the
        // recorded status cannot tell the workload is gone: the binding row
        // is the seed-existence signal — waived.
        let (stopped_org, stopped_app) = insert_test_app(&pool, "stopped").await;
        seed_owner_binding_for_app(&pool, stopped_app).await;
        let stopped_identity = app_identity(&pool, stopped_app).await;
        soft_delete_owner_binding(&pool, stopped_app, &stopped_identity.0, &stopped_identity.1)
            .await
            .expect("soft delete stopped binding");
        assert!(
            owner_binding_outcome(&pool, stopped_app).await.is_some(),
            "a binding row without a completion marker means the seed may survive"
        );

        // A signed workload is teardown-required but never creates a binding
        // row: the key is name-derived either way — waived.
        let (signed_org, signed_app) = insert_test_app(&pool, "running").await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(signed_app)
            .execute(&pool)
            .await
            .expect("mark signed workload teardown required");
        let signed_identity = app_identity(&pool, signed_app).await;
        soft_delete_owner_binding(&pool, signed_app, &signed_identity.0, &signed_identity.1)
            .await
            .expect("soft delete signed binding");
        assert!(
            owner_binding_outcome(&pool, signed_app).await.is_some(),
            "a teardown-required workload waives without a binding row (signed path)"
        );

        // Required teardown, completed: nothing survives — recreate freely.
        let (done_org, done_app) = insert_test_app(&pool, "running").await;
        seed_owner_binding_for_app(&pool, done_app).await;
        sqlx::query(
            "UPDATE apps SET workload_teardown_completed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(done_app)
        .execute(&pool)
        .await
        .expect("mark teardown completed");
        let done_identity = app_identity(&pool, done_app).await;
        soft_delete_owner_binding(&pool, done_app, &done_identity.0, &done_identity.1)
            .await
            .expect("soft delete completed binding");
        assert!(owner_binding_outcome(&pool, done_app).await.is_none());

        // Never deployed: no binding, no teardown requirement, no wrap ever
        // existed — recreate freely.
        let (fresh_org, fresh_app) = insert_test_app(&pool, "creating").await;
        let fresh_identity = app_identity(&pool, fresh_app).await;
        soft_delete_owner_binding(&pool, fresh_app, &fresh_identity.0, &fresh_identity.1)
            .await
            .expect("soft delete never-deployed binding");
        assert!(owner_binding_outcome(&pool, fresh_app).await.is_none());
        let fresh_stale = stale_owner_seed_for_binding(&pool, &fresh_identity.0, &fresh_identity.1)
            .await
            .expect("guard lookup");
        assert!(!fresh_stale);

        for cleanup_org in [stopped_org, signed_org, done_org, fresh_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete teardown-outcome fixture organization");
        }
    }

    #[tokio::test]
    async fn soft_delete_owner_binding_waives_ever_deployed_workload_without_binding() {
        let pool = crate::test_support::database_test_pool().await;

        // A signed deployment leaves no owner binding row — the deployment
        // row is the only durable signal that a TEE boot may have left the
        // name-derived seed behind. The seed survives a scale-to-zero, so
        // the destroy must waive.
        let (org_id, app_id) = insert_test_app(&pool, "stopped").await;
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
             VALUES ($1, $2, $3, 'healthy'::deploy_status_enum, '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(org_id)
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("seed historical deployment row");
        let (namespace, name): (String, String) =
            sqlx::query_as("SELECT namespace, name FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read ever-deployed app identity");
        soft_delete_owner_binding(&pool, app_id, &namespace, &name)
            .await
            .expect("soft delete ever-deployed signed app");
        assert!(
            stale_owner_seed_for_binding(&pool, &namespace, &name)
                .await
                .expect("guard lookup"),
            "an ever-deployed workload without a binding row must still waive"
        );

        // The same stopped shape with no deployment row never booted a TEE:
        // no seed can exist, so recreate stays open.
        let (fresh_org, fresh_app) = insert_test_app(&pool, "stopped").await;
        let (fresh_namespace, fresh_name): (String, String) =
            sqlx::query_as("SELECT namespace, name FROM apps WHERE id = $1")
                .bind(fresh_app)
                .fetch_one(&pool)
                .await
                .expect("read never-deployed app identity");
        soft_delete_owner_binding(&pool, fresh_app, &fresh_namespace, &fresh_name)
            .await
            .expect("soft delete never-deployed app");
        assert!(
            !stale_owner_seed_for_binding(&pool, &fresh_namespace, &fresh_name)
                .await
                .expect("guard lookup"),
            "a never-deployed workload must not waive"
        );

        for cleanup_org in [org_id, fresh_org] {
            sqlx::query("DELETE FROM organizations WHERE id = $1")
                .bind(cleanup_org)
                .execute(&pool)
                .await
                .expect("delete ever-deployed fixture organization");
        }
    }

    #[tokio::test]
    async fn teardown_pending_authorization_survives_stacked_failed_generations() {
        // Asserts the exact size of the global candidate set, so run on a
        // per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_stacked").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;

        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        // The still-running workload: a watching generation's job completed,
        // and two later generations failed on top of it. Generation-count
        // bounds would rank the live workload third and drop exactly the
        // artifact the teardown needs.
        let live = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, live, "healthy", now).await;
        let live_artifact = insert_test_artifact(&pool, app_id, live, "ab").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            live,
            live,
            Some((live, &live_artifact)),
        )
        .await;

        // A failed generation that never reached the apply phase: setup
        // completes before any workload spec is written, so nothing can be
        // running under it and it contributes no authorization.
        let setup_failed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, setup_failed, "failed", now).await;
        let setup_failed_artifact = insert_test_artifact(&pool, app_id, setup_failed, "cd").await;
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, last_error_code
             ) VALUES ($1, $2, $3, $1, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $4, false, true, $1, $5, NULL, 'failed',
                       'deployment_setup_failed')",
        )
        .bind(setup_failed)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![5u8; 32])
        .bind(hex::decode(&setup_failed_artifact.metadata.descriptor_core_hash).unwrap())
        .execute(&pool)
        .await
        .expect("insert setup-failed apply job");

        // Published a StatefulSet, then failed. That spec may still be the
        // one running. Setup acceptance alone is not this signal.
        let apply_failed = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            apply_failed,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, apply_failed, "accepted").await;
        mark_test_workload_published(&pool, apply_failed).await;
        let apply_failed_artifact = insert_test_artifact(&pool, app_id, apply_failed, "de").await;
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, last_error_code
             ) VALUES ($1, $2, $3, $1, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $4, false, true, $1, $5, NULL, 'failed',
                       'deployment_apply_failed')",
        )
        .bind(apply_failed)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![6u8; 32])
        .bind(hex::decode(&apply_failed_artifact.metadata.descriptor_core_hash).unwrap())
        .execute(&pool)
        .await
        .expect("insert apply-failed apply job");

        // Newer generation reached setup accepted and failed before any
        // StatefulSet write. It must not suppress the published spec, and
        // it must not consume required policy budget.
        let latest_apply_failed = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            latest_apply_failed,
            "failed",
            now + chrono::Duration::seconds(2),
        )
        .await;
        set_test_setup_state(&pool, latest_apply_failed, "accepted").await;
        let latest_apply_failed_artifact =
            insert_test_artifact(&pool, app_id, latest_apply_failed, "ef").await;
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, last_error_code
             ) VALUES ($1, $2, $3, $1, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $4, false, true, $1, $5, NULL, 'failed',
                       'deployment_apply_failed')",
        )
        .bind(latest_apply_failed)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7u8; 32])
        .bind(hex::decode(&latest_apply_failed_artifact.metadata.descriptor_core_hash).unwrap())
        .execute(&pool)
        .await
        .expect("insert latest apply-failed apply job");

        let candidates = load_signed_policy_candidates(&pool, 6)
            .await
            .expect("select teardown-pending authority with stacked failures");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            hashes.contains(live_artifact.metadata.descriptor_core_hash.as_str()),
            "the live workload under two stacked failures must stay authorized"
        );
        assert!(
            hashes.contains(apply_failed_artifact.metadata.descriptor_core_hash.as_str()),
            "a published spec must stay authorized when a newer failure never wrote one"
        );
        assert!(
            !hashes.contains(
                latest_apply_failed_artifact
                    .metadata
                    .descriptor_core_hash
                    .as_str()
            ),
            "a setup-accepted failure that never published a spec must not be authorized"
        );
        assert!(
            !hashes.contains(setup_failed_artifact.metadata.descriptor_core_hash.as_str()),
            "a provable setup failure never wrote a workload spec and must stay excluded"
        );
        assert_eq!(hashes.len(), 2, "deletion authority must stay bounded");

        let retained = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select teardown authority at retention 1");
        let retained_hashes: HashSet<_> = retained
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            retained_hashes.contains(live_artifact.metadata.descriptor_core_hash.as_str())
                && retained_hashes
                    .contains(apply_failed_artifact.metadata.descriptor_core_hash.as_str()),
            "retention 1 must not drop either live teardown artifact: {retained_hashes:?}"
        );
        assert_eq!(retained_hashes.len(), 2);

        crate::test_support::drop_isolated_database("cap_teardown_stacked", pool).await;
    }

    #[tokio::test]
    async fn newer_published_spec_bounds_teardown_authority() {
        // Asserts the exact size of the global candidate set, so run on a
        // per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_bounded").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        let live = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, live, "healthy", now).await;
        let live_artifact = insert_test_artifact(&pool, app_id, live, "11").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            live,
            live,
            Some((live, &live_artifact)),
        )
        .await;

        let older = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, older, "failed", now).await;
        set_test_setup_state(&pool, older, "accepted").await;
        mark_test_workload_published(&pool, older).await;
        let older_artifact = insert_test_artifact(&pool, app_id, older, "22").await;
        insert_failed_apply_job(&pool, org_id, app_id, older, &older_artifact, 6).await;

        let newer = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            newer,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, newer, "accepted").await;
        mark_test_workload_published(&pool, newer).await;
        let newer_artifact = insert_test_artifact(&pool, app_id, newer, "33").await;
        insert_failed_apply_job(&pool, org_id, app_id, newer, &newer_artifact, 7).await;

        // Highest generation, setup accepted, never published. Must not be
        // the row that wins, and must not be admitted.
        let unpublished = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            unpublished,
            "failed",
            now + chrono::Duration::seconds(2),
        )
        .await;
        set_test_setup_state(&pool, unpublished, "accepted").await;
        let unpublished_artifact = insert_test_artifact(&pool, app_id, unpublished, "44").await;
        insert_failed_apply_job(&pool, org_id, app_id, unpublished, &unpublished_artifact, 8).await;

        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select bounded teardown authority");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(hashes.contains(live_artifact.metadata.descriptor_core_hash.as_str()));
        assert!(hashes.contains(newer_artifact.metadata.descriptor_core_hash.as_str()));
        assert!(!hashes.contains(older_artifact.metadata.descriptor_core_hash.as_str()));
        assert!(!hashes.contains(unpublished_artifact.metadata.descriptor_core_hash.as_str()));
        assert_eq!(
            hashes.len(),
            2,
            "only the last completed workload and the newest publication"
        );

        crate::test_support::drop_isolated_database("cap_teardown_bounded", pool).await;
    }

    fn teardown_ordinal_pod(
        app_name: &str,
        deployment_id: Option<&str>,
        ready: bool,
        terminating: bool,
    ) -> k8s_openapi::api::core::v1::Pod {
        use k8s_openapi::api::core::v1::{PodCondition, PodStatus};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference, Time};
        use std::collections::BTreeMap;

        let mut labels = BTreeMap::new();
        labels.insert("app".to_string(), app_name.to_string());
        if let Some(deployment_id) = deployment_id {
            labels.insert(
                "enclava.dev/deployment-id".to_string(),
                deployment_id.to_string(),
            );
        }
        k8s_openapi::api::core::v1::Pod {
            metadata: ObjectMeta {
                name: Some(format!("{app_name}-0")),
                labels: Some(labels),
                owner_references: Some(vec![OwnerReference {
                    api_version: "apps/v1".to_string(),
                    kind: "StatefulSet".to_string(),
                    name: app_name.to_string(),
                    uid: "sts-uid".to_string(),
                    controller: Some(true),
                    block_owner_deletion: Some(true),
                }]),
                deletion_timestamp: terminating
                    .then_some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH)),
                ..ObjectMeta::default()
            },
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "Ready".to_string(),
                    status: if ready { "True" } else { "False" }.to_string(),
                    last_probe_time: None,
                    last_transition_time: None,
                    message: None,
                    observed_generation: None,
                    reason: None,
                }]),
                ..PodStatus::default()
            }),
            ..k8s_openapi::api::core::v1::Pod::default()
        }
    }

    /// What the probe fake answers for the pods LIST. A Hang never resolves,
    /// so only the probe's own 5 s bound can end it.
    #[derive(Clone)]
    enum ProbePods {
        Items(Vec<k8s_openapi::api::core::v1::Pod>),
        Forbidden,
        NotFound,
        Hang,
    }

    /// A minimal in-memory apiserver for `observe_owned_ordinal_pod`: serves
    /// the namespaced pods LIST (the field-selected point query this change
    /// sends instead of the named GET the role deliberately does not grant)
    /// and the named statefulsets GET, recording every request's method,
    /// path, and query so the tests can pin the wire shape.
    struct ProbeFake {
        pods: ProbePods,
        statefulset: Option<k8s_openapi::api::apps::v1::StatefulSet>,
        queries: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    }

    impl ProbeFake {
        fn client(&self) -> kube::Client {
            let pods = self.pods.clone();
            let statefulset = self.statefulset.clone();
            let queries = self.queries.clone();
            kube::Client::new(
                tower::service_fn(move |request: axum::http::Request<kube::client::Body>| {
                    let pods = pods.clone();
                    let statefulset = statefulset.clone();
                    let queries = queries.clone();
                    async move {
                        let (method, path, query) = (
                            request.method().clone(),
                            request.uri().path().to_string(),
                            request.uri().query().unwrap_or_default().to_string(),
                        );
                        queries
                            .lock()
                            .await
                            .push(format!("{method} {path}?{query}"));
                        let status_json = |code: u16, reason: &str| {
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "message": "fake probe rejection",
                                "reason": reason,
                                "code": code,
                            }))
                            .unwrap()
                        };
                        let response = |code: u16, body: Vec<u8>| {
                            Ok::<_, std::io::Error>(
                                axum::http::Response::builder()
                                    .status(code)
                                    .body(kube::client::Body::from(body))
                                    .unwrap(),
                            )
                        };
                        if path.ends_with("/pods") {
                            match pods {
                                ProbePods::Items(items) => {
                                    let list = kube::core::ObjectList {
                                        items,
                                        types: kube::core::TypeMeta {
                                            kind: "PodList".to_string(),
                                            api_version: "v1".to_string(),
                                        },
                                        metadata: Default::default(),
                                    };
                                    response(
                                        200,
                                        serde_json::to_vec(&list).map_err(std::io::Error::other)?,
                                    )
                                }
                                ProbePods::Forbidden => {
                                    response(403, status_json(403, "Forbidden"))
                                }
                                ProbePods::NotFound => response(404, status_json(404, "NotFound")),
                                ProbePods::Hang => std::future::pending().await,
                            }
                        } else if path.contains("/statefulsets/") {
                            match statefulset {
                                Some(set) => response(
                                    200,
                                    serde_json::to_vec(&set).map_err(std::io::Error::other)?,
                                ),
                                None => response(404, status_json(404, "NotFound")),
                            }
                        } else {
                            unreachable!("unexpected probe request {path}")
                        }
                    }
                }),
                "default",
            )
        }
    }

    fn probe_statefulset(app_name: &str) -> k8s_openapi::api::apps::v1::StatefulSet {
        k8s_openapi::api::apps::v1::StatefulSet {
            metadata: kube::core::ObjectMeta {
                name: Some(app_name.to_string()),
                uid: Some("sts-uid".to_string()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn probe_decision(fake: &ProbeFake) -> Result<OwnedPodIdentity, TeardownLivePodError> {
        observe_owned_ordinal_pod(&fake.client(), "tenant-ns", "app-live").await
    }

    #[tokio::test]
    async fn probe_reads_the_named_pod_through_the_field_selected_list() {
        // The transport now rides `list` + fieldSelector metadata.name=<pod>
        // because the role grants pods list/watch/delete but deliberately no
        // `get` (in this cluster get pods also authorizes get pods/log).
        let deployment_id = Uuid::new_v4();
        let pod = teardown_ordinal_pod("app-live", Some(&deployment_id.to_string()), true, false);
        let fake = ProbeFake {
            pods: ProbePods::Items(vec![pod]),
            statefulset: Some(probe_statefulset("app-live")),
            queries: Default::default(),
        };
        assert!(matches!(
            probe_decision(&fake).await,
            Ok(OwnedPodIdentity::Named(named)) if named == deployment_id
        ));
        let requests = fake.queries.lock().await;
        assert!(
            requests.iter().any(|request| request
                .starts_with("GET /api/v1/namespaces/tenant-ns/pods?")
                && request.ends_with("fieldSelector=metadata.name%3Dapp-live-0")),
            "the probe must pin the field-selected LIST: {requests:?}"
        );
    }

    #[tokio::test]
    async fn probe_empty_list_is_the_absent_equivalence() {
        // The get_opt-404 -> None case: an empty list means the pod is gone.
        let fake = ProbeFake {
            pods: ProbePods::Items(Vec::new()),
            statefulset: Some(probe_statefulset("app-live")),
            queries: Default::default(),
        };
        assert!(matches!(
            probe_decision(&fake).await,
            Ok(OwnedPodIdentity::Absent)
        ));
    }

    #[tokio::test]
    async fn probe_missing_statefulset_is_unnamed() {
        // A pod without its StatefulSet cannot be proven an owned ordinal.
        let deployment_id = Uuid::new_v4();
        let pod = teardown_ordinal_pod("app-live", Some(&deployment_id.to_string()), true, false);
        let fake = ProbeFake {
            pods: ProbePods::Items(vec![pod]),
            statefulset: None,
            queries: Default::default(),
        };
        assert!(matches!(
            probe_decision(&fake).await,
            Ok(OwnedPodIdentity::Unnamed)
        ));
    }

    #[tokio::test]
    async fn probe_forbidden_list_fails_closed_and_names_its_cause() {
        // The 403 that broke dev: the delete is refused (fail closed), and
        // the cause class reaches the refusal log — the code set and the
        // 502 body stay exactly as they were.
        let fake = ProbeFake {
            pods: ProbePods::Forbidden,
            statefulset: Some(probe_statefulset("app-live")),
            queries: Default::default(),
        };
        assert!(
            matches!(
                probe_decision(&fake).await,
                Err(TeardownLivePodError::KubernetesUnavailable {
                    cause: KubeProbeCause::Forbidden
                })
            ),
            "the 403 fails closed with the forbidden cause class"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn probe_timeout_fails_closed_with_the_timeout_cause() {
        // A hanging apiserver is ended only by TEARDOWN_POD_PROBE_TIMEOUT;
        // paused tokio time fires it without a real 5 s sleep.
        let fake = ProbeFake {
            pods: ProbePods::Hang,
            statefulset: Some(probe_statefulset("app-live")),
            queries: Default::default(),
        };
        assert!(
            matches!(
                probe_decision(&fake).await,
                Err(TeardownLivePodError::KubernetesUnavailable {
                    cause: KubeProbeCause::Timeout
                })
            ),
            "the 5 s bound ends a hanging apiserver with the timeout cause"
        );
    }

    #[tokio::test]
    async fn probe_namespaced_list_404_is_the_absent_equivalence() {
        // cap#435 follow-up, defect A: a vanished tenant namespace answers
        // the namespaced pods LIST with 404. The pre-#435 named GET mapped
        // that to None -> Absent and the destroy retry was admitted; the
        // LIST's error arm must not regress it into the 502
        // app_delete_teardown_live_pod_unavailable (which would strand the
        // delete on abandon_teardown). Regression pin: Absent, NOT
        // KubernetesUnavailable.
        let fake = ProbeFake {
            pods: ProbePods::NotFound,
            statefulset: Some(probe_statefulset("app-live")),
            queries: Default::default(),
        };
        assert!(
            matches!(probe_decision(&fake).await, Ok(OwnedPodIdentity::Absent)),
            "a 404 from the namespaced LIST is the namespace-gone Absent case"
        );
    }

    #[tokio::test]
    async fn teardown_live_pin_survives_a_vanished_namespace_retry() {
        // cap#435 follow-up, defect A (the #235 selector-stability pin at
        // the decision level): a deleting retry that already stores a pin
        // re-enters with the namespace gone. The LIST's 404 must resolve
        // Clear — admitting the delete — while the stored pin row is left
        // exactly as stored: not deleted, not rewritten (Clear never
        // writes), because a deleting retry already contributes that row
        // to the admission selector and replacing it would change required
        // authority with no generation bump. The fixture carries a
        // completed live generation, a pinned intermediate publication and
        // a newest publication, so the pin decision takes the kube-read
        // path (app_has_intermediate_publications is true) and the probe
        // actually runs — asserted on the recorded request.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap435_vanished_ns_retry").await;
        let signer = "bb";
        let (org_id, app_id) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, org_id, 1, &[signer.repeat(32).as_str()]).await;
        let now = Utc::now();

        // The completed live generation.
        let live = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, live, "healthy", now).await;
        let live_artifact = insert_test_artifact_signed_by(&pool, app_id, live, "11", signer).await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            live,
            live,
            Some((live, &live_artifact)),
        )
        .await;

        // The pinned intermediate publication: the generation the retry's
        // stored pin names.
        let pinned_deploy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, pinned_deploy, "failed", now).await;
        set_test_setup_state(&pool, pinned_deploy, "accepted").await;
        mark_test_workload_published(&pool, pinned_deploy).await;
        let pinned_artifact =
            insert_test_artifact_signed_by(&pool, app_id, pinned_deploy, "ff", signer).await;
        insert_failed_apply_job(&pool, org_id, app_id, pinned_deploy, &pinned_artifact, 6).await;

        // The newest publication, so the pinned one is a true intermediate.
        let newest_deploy = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            newest_deploy,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, newest_deploy, "accepted").await;
        mark_test_workload_published(&pool, newest_deploy).await;
        let newest_artifact =
            insert_test_artifact_signed_by(&pool, app_id, newest_deploy, "33", signer).await;
        insert_failed_apply_job(&pool, org_id, app_id, newest_deploy, &newest_artifact, 7).await;

        assert!(
            app_has_intermediate_publications(&pool, app_id)
                .await
                .expect("probe the intermediate-publication flag"),
            "the fixture must take the kube-read path so the probe runs"
        );
        replace_teardown_live_pin(&pool, app_id, Some(pinned_deploy))
            .await
            .expect("store the retry's pin");

        let fake = ProbeFake {
            pods: ProbePods::NotFound,
            statefulset: None,
            queries: Default::default(),
        };
        let decision = observe_teardown_live_deployment_pin(
            &pool,
            &fake.client(),
            app_id,
            "tenant-ns",
            "app-live",
        )
        .await
        .expect("the vanished-namespace retry resolves, not refuses");
        assert_eq!(
            decision,
            TeardownPinDecision::Clear,
            "the 404->Absent decision admits the retry"
        );
        {
            let requests = fake.queries.lock().await;
            assert!(
                requests
                    .iter()
                    .any(|request| request.starts_with("GET /api/v1/namespaces/tenant-ns/pods?")),
                "the probe actually read Kubernetes: {requests:?}"
            );
        }

        let stored: (Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT app_id, deployment_id FROM teardown_live_deployment_pins WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("the stored pin row still exists");
        assert_eq!(
            stored,
            (app_id, Some(pinned_deploy)),
            "Clear never deletes or rewrites the stored pin: {stored:?}"
        );
    }

    #[tokio::test]
    async fn probe_duplicate_named_items_never_guess() {
        // A metadata.name-selected list cannot hold two items; if an
        // apiserver ever answers otherwise, fail closed rather than pick.
        let deployment_id = Uuid::new_v4();
        let pod = teardown_ordinal_pod("app-live", Some(&deployment_id.to_string()), true, false);
        let fake = ProbeFake {
            pods: ProbePods::Items(vec![pod.clone(), pod]),
            statefulset: Some(probe_statefulset("app-live")),
            queries: Default::default(),
        };
        assert!(
            matches!(
                probe_decision(&fake).await,
                Err(TeardownLivePodError::KubernetesUnavailable {
                    cause: KubeProbeCause::Other
                })
            ),
            "two items for one name is not a point query; never guess"
        );
    }

    #[test]
    fn owned_ordinal_pod_names_only_the_controller_pod() {
        let app = "app-live";
        let deployment_id = Uuid::new_v4();
        let named = teardown_ordinal_pod(app, Some(&deployment_id.to_string()), true, false);
        assert_eq!(
            owned_ordinal_pod_deployment_id(&named, app, "sts-uid"),
            OwnedPodIdentity::Named(deployment_id)
        );

        let unlabeled = teardown_ordinal_pod(app, None, true, false);
        assert_eq!(
            owned_ordinal_pod_deployment_id(&unlabeled, app, "sts-uid"),
            OwnedPodIdentity::Unnamed
        );

        let mut malformed = teardown_ordinal_pod(app, Some("not-a-uuid"), true, false);
        assert_eq!(
            owned_ordinal_pod_deployment_id(&malformed, app, "sts-uid"),
            OwnedPodIdentity::Unnamed
        );

        let mut foreign = named.clone();
        foreign.metadata.owner_references.as_mut().unwrap()[0].name = "other".to_string();
        assert_eq!(
            owned_ordinal_pod_deployment_id(&foreign, app, "sts-uid"),
            OwnedPodIdentity::Unnamed
        );

        let mut not_controller = named.clone();
        not_controller.metadata.owner_references.as_mut().unwrap()[0].controller = Some(false);
        assert_eq!(
            owned_ordinal_pod_deployment_id(&not_controller, app, "sts-uid"),
            OwnedPodIdentity::Unnamed
        );

        malformed.metadata.name = Some("app-live-1".to_string());
        assert_eq!(
            owned_ordinal_pod_deployment_id(&malformed, app, "sts-uid"),
            OwnedPodIdentity::Unnamed
        );

        let terminating_ready =
            teardown_ordinal_pod(app, Some(&deployment_id.to_string()), true, true);
        assert_eq!(
            owned_ordinal_pod_deployment_id(&terminating_ready, app, "sts-uid"),
            OwnedPodIdentity::Named(deployment_id),
            "a still-Ready terminating pod can receive the Service teardown POST"
        );
        let terminating_not_ready =
            teardown_ordinal_pod(app, Some(&deployment_id.to_string()), false, true);
        assert_eq!(
            owned_ordinal_pod_deployment_id(&terminating_not_ready, app, "sts-uid"),
            OwnedPodIdentity::Unnamed,
            "a not-Ready terminating pod may still be an endpoint; do not treat it as absent"
        );
        assert_eq!(
            owned_ordinal_pod_deployment_id(&named, app, "other-uid"),
            OwnedPodIdentity::Unnamed,
            "a claimed ownerReference uid that is not the live StatefulSet uid is not provenance"
        );
    }

    async fn candidate_hashes(pool: &PgPool) -> HashSet<String> {
        load_signed_policy_candidates(pool, 1)
            .await
            .expect("select teardown authority")
            .into_iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash)
            .collect()
    }

    #[tokio::test]
    async fn pinned_intermediate_publication_is_required_teardown_authority() {
        // The Service can still hit a published generation between the last
        // completed job and the newest publication. That artifact is required
        // only when teardown has named the owned pod; every other intermediate
        // stays out so one app cannot refill the shared byte budget.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_live_pin").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        let live = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, live, "healthy", now).await;
        let live_artifact = insert_test_artifact(&pool, app_id, live, "11").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            live,
            live,
            Some((live, &live_artifact)),
        )
        .await;

        let intermediate = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, intermediate, "failed", now).await;
        set_test_setup_state(&pool, intermediate, "accepted").await;
        mark_test_workload_published(&pool, intermediate).await;
        let intermediate_artifact = insert_test_artifact(&pool, app_id, intermediate, "22").await;
        insert_failed_apply_job(
            &pool,
            org_id,
            app_id,
            intermediate,
            &intermediate_artifact,
            6,
        )
        .await;

        let newest = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            newest,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, newest, "accepted").await;
        mark_test_workload_published(&pool, newest).await;
        let newest_artifact = insert_test_artifact(&pool, app_id, newest, "33").await;
        insert_failed_apply_job(&pool, org_id, app_id, newest, &newest_artifact, 7).await;

        let unpublished = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            unpublished,
            "failed",
            now + chrono::Duration::seconds(2),
        )
        .await;
        set_test_setup_state(&pool, unpublished, "accepted").await;
        let unpublished_artifact = insert_test_artifact(&pool, app_id, unpublished, "44").await;
        insert_failed_apply_job(&pool, org_id, app_id, unpublished, &unpublished_artifact, 8).await;

        assert!(
            app_has_intermediate_publications(&pool, app_id)
                .await
                .expect("probe intermediate publications")
        );
        let unpinned = candidate_hashes(&pool).await;
        assert!(unpinned.contains(&live_artifact.metadata.descriptor_core_hash));
        assert!(unpinned.contains(&newest_artifact.metadata.descriptor_core_hash));
        assert!(
            !unpinned.contains(&intermediate_artifact.metadata.descriptor_core_hash),
            "an unnamed intermediate publication must stay out of the shared budget"
        );

        replace_teardown_live_pin(&pool, app_id, Some(unpublished))
            .await
            .expect("pin unpublished deployment");
        let unpublished_pin = candidate_hashes(&pool).await;
        assert!(
            !unpublished_pin.contains(&unpublished_artifact.metadata.descriptor_core_hash),
            "a pin is not publication; a generation that never wrote a StatefulSet stays out"
        );
        assert!(!unpublished_pin.contains(&intermediate_artifact.metadata.descriptor_core_hash));

        let (_other_org, other_app) = insert_test_app(&pool, "deleting").await;
        replace_teardown_live_pin(&pool, other_app, Some(intermediate))
            .await
            .expect("pin another app");
        assert!(
            !candidate_hashes(&pool)
                .await
                .contains(&intermediate_artifact.metadata.descriptor_core_hash),
            "another app's pin must not admit this app's intermediate"
        );

        replace_teardown_live_pin(&pool, app_id, Some(intermediate))
            .await
            .expect("pin the live intermediate");
        let pinned = candidate_hashes(&pool).await;
        assert!(
            pinned.contains(&intermediate_artifact.metadata.descriptor_core_hash),
            "the named live pod's published generation must be required"
        );
        assert!(pinned.contains(&live_artifact.metadata.descriptor_core_hash));
        assert!(pinned.contains(&newest_artifact.metadata.descriptor_core_hash));
        assert!(!pinned.contains(&unpublished_artifact.metadata.descriptor_core_hash));
        assert_eq!(
            pinned.len(),
            3,
            "completed + named intermediate + newest publication, nothing else: {pinned:?}"
        );
        assert_projection_matches_selector(&pool, app_id, "named intermediate publication").await;

        let retained = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("retention 1 with a named intermediate");
        let retained_hashes: HashSet<_> = retained
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            retained_hashes.contains(intermediate_artifact.metadata.descriptor_core_hash.as_str()),
            "retention 1 must not drop the named live pod: {retained_hashes:?}"
        );
        assert_eq!(retained_hashes.len(), 3);

        replace_teardown_live_pin(&pool, app_id, None)
            .await
            .expect("clear pin");
        assert!(
            !candidate_hashes(&pool)
                .await
                .contains(&intermediate_artifact.metadata.descriptor_core_hash),
            "clearing the pin drops the intermediate again"
        );

        crate::test_support::drop_isolated_database("cap_teardown_live_pin", pool).await;
    }

    pub(crate) async fn insert_failed_apply_job(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
        artifact: &crate::signing_service::SignedPolicyArtifact,
        payload_byte: u8,
    ) {
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, last_error_code
             ) VALUES ($1, $2, $3, $1, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $4, false, true, $1, $5, NULL, 'failed',
                       'deployment_apply_failed')",
        )
        .bind(deployment_id)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![payload_byte; 32])
        .bind(hex::decode(&artifact.metadata.descriptor_core_hash).unwrap())
        .execute(pool)
        .await
        .expect("insert failed apply job");
    }

    async fn insert_rollback_apply_job(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        operation_id: Uuid,
        artifact: &crate::signing_service::SignedPolicyArtifact,
        payload_byte: u8,
    ) {
        let artifact_deployment_id = Uuid::parse_str(&artifact.metadata.deploy_id).unwrap();
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, last_error_code
             ) VALUES ($1, $2, $3, $4, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $5, false, true, $4, $6, NULL, 'failed',
                       'deployment_apply_failed')",
        )
        .bind(operation_id)
        .bind(app_id)
        .bind(org_id)
        .bind(artifact_deployment_id)
        .bind(vec![payload_byte; 32])
        .bind(hex::decode(&artifact.metadata.descriptor_core_hash).unwrap())
        .execute(pool)
        .await
        .expect("insert rollback apply job");
    }

    #[tokio::test]
    async fn pinned_rollback_operation_admits_its_source_artifact() {
        // Rollback mints a new operation id and keeps the target artifact.
        // The pod label is the operation id; the selector must admit the
        // source artifact, and the coverage check must resolve the same way.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_rollback_pin").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        let live = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, live, "healthy", now).await;
        let live_artifact = insert_test_artifact(&pool, app_id, live, "11").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            live,
            live,
            Some((live, &live_artifact)),
        )
        .await;

        let source = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, source, "failed", now).await;
        let source_artifact = insert_test_artifact(&pool, app_id, source, "55").await;
        let rollback = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            rollback,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, rollback, "accepted").await;
        mark_test_workload_published(&pool, rollback).await;
        insert_rollback_apply_job(&pool, org_id, app_id, rollback, &source_artifact, 6).await;

        let newest = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            newest,
            "failed",
            now + chrono::Duration::seconds(2),
        )
        .await;
        set_test_setup_state(&pool, newest, "accepted").await;
        mark_test_workload_published(&pool, newest).await;
        let newest_artifact = insert_test_artifact(&pool, app_id, newest, "33").await;
        insert_failed_apply_job(&pool, org_id, app_id, newest, &newest_artifact, 7).await;

        let back_to_live = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            back_to_live,
            "failed",
            now + chrono::Duration::seconds(3),
        )
        .await;
        insert_rollback_apply_job(&pool, org_id, app_id, back_to_live, &live_artifact, 8).await;

        replace_teardown_live_pin(&pool, app_id, Some(rollback))
            .await
            .expect("pin rollback operation");
        let pinned = candidate_hashes(&pool).await;
        assert!(
            pinned.contains(&source_artifact.metadata.descriptor_core_hash),
            "pinning the rollback operation must admit its source artifact: {pinned:?}"
        );
        assert!(pinned.contains(&live_artifact.metadata.descriptor_core_hash));
        assert!(pinned.contains(&newest_artifact.metadata.descriptor_core_hash));
        assert_projection_matches_selector(&pool, app_id, "rollback operation pin").await;
        assert!(
            teardown_unit_covers_operation(&pool, app_id, rollback)
                .await
                .expect("coverage for rollback operation")
        );
        assert!(
            teardown_unit_covers_operation(&pool, app_id, back_to_live)
                .await
                .expect("coverage for rollback onto the completed artifact"),
            "a rollback whose source is already in the two-arm unit is authorized"
        );
        assert!(
            !teardown_unit_covers_operation(&pool, app_id, Uuid::new_v4())
                .await
                .expect("unknown operation is not covered")
        );

        crate::test_support::drop_isolated_database("cap_teardown_rollback_pin", pool).await;
    }

    /// A deleting retry must measure a replacement pin against the stored pin.
    /// Writing the replacement first makes the selector treat it as already
    /// required, so a larger pin looks non-growing and a 409 would leave the
    /// over-budget set selected.
    #[tokio::test]
    async fn pin_replacement_growth_is_measured_against_the_stored_pin() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_pin_growth").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_teardown_pending_app(&pool).await;
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;

        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        let completed_artifact = insert_test_artifact(&pool, app_id, completed, "11").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            completed,
            completed,
            Some((completed, &completed_artifact)),
        )
        .await;

        let stored_pin = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, stored_pin, "failed", now).await;
        set_test_setup_state(&pool, stored_pin, "accepted").await;
        mark_test_workload_published(&pool, stored_pin).await;
        let stored_artifact = insert_test_artifact(&pool, app_id, stored_pin, "22").await;
        insert_failed_apply_job(&pool, org_id, app_id, stored_pin, &stored_artifact, 6).await;

        let replacement = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, replacement, "failed", now).await;
        set_test_setup_state(&pool, replacement, "accepted").await;
        mark_test_workload_published(&pool, replacement).await;
        let replacement_artifact =
            insert_sized_test_artifact(&pool, app_id, replacement, "66", 2048).await;
        insert_failed_apply_job(&pool, org_id, app_id, replacement, &replacement_artifact, 7).await;

        let newest = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            newest,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, newest, "accepted").await;
        mark_test_workload_published(&pool, newest).await;
        let newest_artifact = insert_test_artifact(&pool, app_id, newest, "33").await;
        insert_failed_apply_job(&pool, org_id, app_id, newest, &newest_artifact, 8).await;

        replace_teardown_live_pin(&pool, app_id, Some(stored_pin))
            .await
            .expect("commit the stored pin");
        let stored_hashes = candidate_hashes(&pool).await;
        assert!(stored_hashes.contains(&stored_artifact.metadata.descriptor_core_hash));
        assert!(
            !stored_hashes.contains(&replacement_artifact.metadata.descriptor_core_hash),
            "the replacement must not be required until it is the committed pin"
        );
        let stored_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(
                load_teardown_policy_unit(&pool, app_id, None)
                    .await
                    .expect("load stored unit"),
            ))
            .expect("serialize stored unit")
            .len();
        let proposed_len =
            signed_policy_artifact_policy_body(&dedup_signed_policy_artifacts_by_hash(
                load_teardown_policy_unit_proposing(
                    &pool,
                    app_id,
                    None,
                    TeardownPinProposal::Replace(Some(replacement)),
                )
                .await
                .expect("load proposed unit"),
            ))
            .expect("serialize proposed unit")
            .len();
        assert!(
            proposed_len > stored_len,
            "fixture must grow the unit: stored {stored_len}, proposed {proposed_len}"
        );

        let fits = teardown_unit_fits_signed_policy_budget_proposing(
            &pool,
            Some(&teardown_budget_config(stored_len)),
            app_id,
            None,
            TeardownPinProposal::Replace(Some(replacement)),
        )
        .await
        .expect("admit against the stored pin");
        assert!(
            !fits,
            "a larger replacement pin must be refused while the stored pin is still selected"
        );
        let unchanged: Uuid = sqlx::query_scalar(
            "SELECT deployment_id FROM teardown_live_deployment_pins WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("stored pin row");
        assert_eq!(
            unchanged, stored_pin,
            "admission must not commit the replacement pin"
        );

        // The same bytes admit once the replacement is already the committed
        // pin: both sides of the comparison include it, so it looks non-growing.
        replace_teardown_live_pin(&pool, app_id, Some(replacement))
            .await
            .expect("commit the replacement, as the old handler did before admission");
        let fits = teardown_unit_fits_signed_policy_budget(
            &pool,
            Some(&teardown_budget_config(stored_len)),
            app_id,
            None,
        )
        .await
        .expect("admission after the replacement was committed");
        assert!(
            fits,
            "committing the replacement before admission hides the growth; the handler must not"
        );

        crate::test_support::drop_isolated_database("cap_teardown_pin_growth", pool).await;
    }

    /// An unsigned apply has no signed artifact to authorize. Once intermediate
    /// publications exist, treating a null hash as Uncovered 502s deletion forever.
    #[tokio::test]
    async fn unsigned_operation_does_not_need_signed_policy_coverage() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_unsigned_cover").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_teardown_pending_app(&pool).await;

        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        insert_test_job(&pool, org_id, app_id, completed, completed, None).await;
        mark_test_workload_published(&pool, completed).await;

        let intermediate = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, intermediate, "failed", now).await;
        mark_test_workload_published(&pool, intermediate).await;
        insert_unsigned_failed_job(&pool, org_id, app_id, intermediate, 6).await;

        let newest = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            newest,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        mark_test_workload_published(&pool, newest).await;
        insert_unsigned_failed_job(&pool, org_id, app_id, newest, 7).await;

        assert!(
            app_has_intermediate_publications(&pool, app_id)
                .await
                .expect("probe unsigned intermediates"),
            "the fixture must be the case the coverage probe actually reaches"
        );
        assert!(
            teardown_unit_covers_operation(&pool, app_id, intermediate)
                .await
                .expect("coverage for unsigned intermediate"),
            "an unsigned operation has no signed artifact to authorize"
        );
        assert!(
            teardown_unit_covers_operation(&pool, app_id, newest)
                .await
                .expect("coverage for unsigned newest publication")
        );
        assert!(
            !teardown_unit_covers_operation(&pool, app_id, Uuid::new_v4())
                .await
                .expect("unknown operation stays uncovered")
        );

        let signed = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            signed,
            "failed",
            now + chrono::Duration::seconds(2),
        )
        .await;
        let signed_artifact = insert_test_artifact(&pool, app_id, signed, "77").await;
        insert_failed_apply_job(&pool, org_id, app_id, signed, &signed_artifact, 8).await;
        assert!(
            !teardown_unit_covers_operation(&pool, app_id, signed)
                .await
                .expect("coverage for a signed operation outside the unit"),
            "a signed operation whose artifact is not in the unit must still fail closed"
        );

        crate::test_support::drop_isolated_database("cap_teardown_unsigned_cover", pool).await;
    }

    async fn insert_unsigned_failed_job(
        pool: &PgPool,
        org_id: Uuid,
        app_id: Uuid,
        deployment_id: Uuid,
        payload_byte: u8,
    ) {
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, last_error_code
             ) VALUES ($1, $2, $3, $1, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $4, false, false, NULL, NULL, NULL, 'failed',
                       'deployment_apply_failed')",
        )
        .bind(deployment_id)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![payload_byte; 32])
        .execute(pool)
        .await
        .expect("insert unsigned failed apply job");
    }

    #[tokio::test]
    async fn teardown_pin_commit_rolls_back_with_its_transaction() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_pin_rollback").await;
        let (_org_id, app_id) = insert_test_app(&pool, "deleting").await;
        let stored = Uuid::new_v4();
        replace_teardown_live_pin(&pool, app_id, Some(stored))
            .await
            .expect("commit stored pin");
        let mut tx = pool.begin().await.expect("begin pin transaction");
        commit_teardown_live_pin(&mut tx, app_id, Some(Uuid::new_v4()))
            .await
            .expect("stage replacement pin");
        tx.rollback().await.expect("roll back replacement pin");
        let kept: Uuid = sqlx::query_scalar(
            "SELECT deployment_id FROM teardown_live_deployment_pins WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("stored pin survives rollback");
        assert_eq!(kept, stored);
        crate::test_support::drop_isolated_database("cap_teardown_pin_rollback", pool).await;
    }

    #[tokio::test]
    async fn queued_supersessions_do_not_crowd_out_live_teardown_authority() {
        // Asserts the exact size of the global candidate set, so run on a
        // per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_queued").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;

        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        // The live workload: watching generation, its apply job completed.
        let live = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, live, "healthy", now).await;
        let live_artifact = insert_test_artifact(&pool, app_id, live, "ab").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            live,
            live,
            Some((live, &live_artifact)),
        )
        .await;

        // A pile of replacement deployments superseded while still queued:
        // their setup never completed (spec_snapshot stays at the initial
        // state), so they entered no apply phase and wrote no workload spec.
        // Admitting them as required artifacts would consume the per-app
        // retention slots ahead of the live workload and could push its
        // descriptor out of the published policy.
        let mut queued_hashes = Vec::new();
        for index in 0..4u32 {
            let queued = Uuid::new_v4();
            let mut artifact = test_signed_policy_artifact(&format!("{index:x}0"), 16);
            artifact.metadata.descriptor_core_hash =
                unique_test_descriptor_hash(&format!("{index:x}0"), queued);
            artifact.metadata.app_id = app_id.to_string();
            artifact.metadata.deploy_id = queued.to_string();
            let hash = hex::decode(&artifact.metadata.descriptor_core_hash).unwrap();
            let mut fx = pool.begin().await.unwrap();
            sqlx::query(
                "INSERT INTO deployment_apply_jobs (
                     deployment_id, app_id, org_id, source_deployment_id,
                     payload_version, payload, payload_sha256,
                     cleanup_app_on_setup_failure, signed_required,
                     artifact_deployment_id, artifact_descriptor_core_hash,
                     log_encryption, state, last_error_code
                 ) VALUES ($1, $2, $3, $1, 1,
                           '{\"version\":1,\"log_encryption\":null}'::jsonb,
                           $4, false, true, $1, $5, NULL, 'failed',
                           'deployment_superseded')",
            )
            .bind(queued)
            .bind(app_id)
            .bind(org_id)
            .bind(vec![7u8 + index as u8; 32])
            .bind(&hash)
            .execute(&mut *fx)
            .await
            .expect("insert queued-superseded apply job");
            sqlx::query(
                "INSERT INTO workload_artifacts (
                     descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                     descriptor_signature, descriptor_signing_key_id,
                     org_keyring_payload, org_keyring_signature,
                     signed_policy_artifact
                 ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                           '{}'::jsonb, $5, $6)",
            )
            .bind(&hash)
            .bind(app_id)
            .bind(queued)
            .bind(vec![3u8; 64])
            .bind(vec![4u8; 64])
            .bind(serde_json::to_value(&artifact).unwrap())
            .execute(&mut *fx)
            .await
            .expect("insert queued-superseded artifact");
            sqlx::query(
                "INSERT INTO deployments (
                     id, org_id, app_id, status, spec_snapshot, created_at
                 ) VALUES ($1, $2, $3, 'failed'::deploy_status_enum,
                           '{\"setup_state\":\"dns_pending\"}'::jsonb, $4)",
            )
            .bind(queued)
            .bind(org_id)
            .bind(app_id)
            .bind(now + chrono::Duration::seconds((index + 2) as i64))
            .execute(&mut *fx)
            .await
            .expect("insert queued-superseded deployment");
            fx.commit().await.unwrap();
            queued_hashes.push(artifact.metadata.descriptor_core_hash.clone());
        }

        // Retention 1: exactly one artifact per app survives. It must be the
        // live workload's — the queued supersessions never reached the apply
        // phase and must not even be admitted, let alone win the slot.
        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select teardown-pending authority with queued supersessions");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert_eq!(
            hashes.len(),
            1,
            "with retention 1 exactly one artifact survives: {hashes:?}"
        );
        assert!(
            hashes.contains(live_artifact.metadata.descriptor_core_hash.as_str()),
            "the live workload must keep the retention slot, not a queued supersession"
        );
        for hash in &queued_hashes {
            assert!(
                !hashes.contains(hash.as_str()),
                "a queued supersession must not enter the policy"
            );
        }

        crate::test_support::drop_isolated_database("cap_teardown_queued", pool).await;
    }

    #[tokio::test]
    async fn crash_before_publication_stamp_is_recovered_from_the_live_statefulset() {
        // Generation 6 applied its StatefulSet and died before the stamp.
        // Generation 7 was superseded in preflight and never wrote one.
        // Deleting must authorize 6, and must not treat 7's apply entry as a
        // write just because apply_committed_at is set.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_crash_stamp").await;
        let now = Utc::now();
        let (org_id, app_id) = insert_test_app(&pool, "deleting").await;
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;
        sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark workload teardown pending");

        let completed = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now).await;
        mark_test_workload_published(&pool, completed).await;
        let completed_artifact = insert_test_artifact(&pool, app_id, completed, "11").await;
        insert_test_job(
            &pool,
            org_id,
            app_id,
            completed,
            completed,
            Some((completed, &completed_artifact)),
        )
        .await;

        let crashed = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            crashed,
            "failed",
            now + chrono::Duration::seconds(1),
        )
        .await;
        set_test_setup_state(&pool, crashed, "accepted").await;
        sqlx::query(
            "UPDATE deployments
                SET apply_committed_at = clock_timestamp(),
                    manifest_hash = 'crashed-spec',
                    namespace_fence_generations = ARRAY[6]::bigint[]
              WHERE id = $1",
        )
        .bind(crashed)
        .execute(&pool)
        .await
        .expect("record the crash window without a publication stamp");
        let crashed_artifact = insert_test_artifact(&pool, app_id, crashed, "22").await;
        insert_failed_apply_job(&pool, org_id, app_id, crashed, &crashed_artifact, 6).await;

        let never_wrote = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            org_id,
            app_id,
            never_wrote,
            "failed",
            now + chrono::Duration::seconds(2),
        )
        .await;
        set_test_setup_state(&pool, never_wrote, "accepted").await;
        sqlx::query(
            "UPDATE deployments
                SET apply_committed_at = clock_timestamp(),
                    manifest_hash = 'never-wrote'
              WHERE id = $1",
        )
        .bind(never_wrote)
        .execute(&pool)
        .await
        .expect("mark a later apply that entered the StatefulSet step and did not write it");
        let never_wrote_artifact = insert_test_artifact(&pool, app_id, never_wrote, "33").await;
        insert_failed_apply_job(&pool, org_id, app_id, never_wrote, &never_wrote_artifact, 7).await;

        let before = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority before recovery");
        let before_hashes: HashSet<_> = before
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            !before_hashes.contains(crashed_artifact.metadata.descriptor_core_hash.as_str()),
            "the lost stamp must be the bug this recovery closes"
        );

        crate::deploy::apply_live_publication_recovery(
            &pool,
            app_id,
            &crate::deploy::LiveWorkloadPublication {
                deployment_id: Some(crashed),
                mutation_generation: Some(6),
                manifest_hash: Some("crashed-spec".to_string()),
            },
            crate::deploy::PublicationRecoveryMode::BeforeTeardownSelection,
        )
        .await
        .expect("recover publication from the live StatefulSet");

        let candidates = load_signed_policy_candidates(&pool, 1)
            .await
            .expect("select authority after recovery");
        let hashes: HashSet<_> = candidates
            .iter()
            .map(|candidate| candidate.artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            hashes.contains(completed_artifact.metadata.descriptor_core_hash.as_str()),
            "the last completed workload stays authorized"
        );
        assert!(
            hashes.contains(crashed_artifact.metadata.descriptor_core_hash.as_str()),
            "the generation still named by the live StatefulSet must be authorized"
        );
        assert!(
            !hashes.contains(never_wrote_artifact.metadata.descriptor_core_hash.as_str()),
            "entering the StatefulSet step is not a write"
        );
        let unit = load_teardown_policy_unit(&pool, app_id, None)
            .await
            .expect("project the teardown unit");
        let unit_hashes: HashSet<_> = unit
            .iter()
            .map(|artifact| artifact.metadata.descriptor_core_hash.as_str())
            .collect();
        assert!(
            unit_hashes.contains(crashed_artifact.metadata.descriptor_core_hash.as_str()),
            "delete admission must include the recovered artifact"
        );
        assert!(!unit_hashes.contains(never_wrote_artifact.metadata.descriptor_core_hash.as_str()));

        crate::test_support::drop_isolated_database("cap_teardown_crash_stamp", pool).await;
    }

    #[tokio::test]
    async fn unreleased_signed_customer_config_hold_defers_an_empty_policy() {
        // Asserts exact emptiness on the global hold-deferral probe and the
        // global candidate set, and sweeps every app's hold, so run on a
        // per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_signed_hold_deferral").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;

        // The hold protects a still-running legacy workload: a healthy
        // job-less deployment that predates signed artifacts.
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, legacy, "healthy", Utc::now()).await;

        assert!(
            unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe hold before fixture")
                .is_empty(),
            "no held deployment exists yet"
        );

        // The first signed deployment on this app is held: the schema
        // trigger requires the job row first, then the pending deployment
        // lands in the same transaction. The held transition carries a
        // signed artifact (`artifact_deployment_id`), so its authority is
        // exactly what the candidate query withholds.
        let held = Uuid::new_v4();
        // The signed artifact the hold will withhold; its row lands in the
        // same transaction (artifact -> deployment FK is checked at commit).
        let mut artifact = test_signed_policy_artifact("09", 16);
        artifact.metadata.descriptor_core_hash = unique_test_descriptor_hash("09", held);
        artifact.metadata.app_id = app_id.to_string();
        artifact.metadata.deploy_id = held.to_string();
        let artifact_hash = hex::decode(&artifact.metadata.descriptor_core_hash).unwrap();
        let mut tx = pool.begin().await.expect("begin held fixture");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, next_attempt_at,
                 customer_config_hold, customer_config_hold_until
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, true, $1, $5, NULL, 'setup_pending',
                 'infinity'::timestamptz,
                 true, clock_timestamp() + interval '1 hour'
             )",
        )
        .bind(held)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7u8; 32])
        .bind(&artifact_hash)
        .execute(&mut *tx)
        .await
        .expect("insert held apply job");
        insert_test_deployment_in_tx(&mut tx, org_id, app_id, held, "pending").await;
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&artifact_hash)
        .bind(app_id)
        .bind(held)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&artifact).unwrap())
        .execute(&mut *tx)
        .await
        .expect("insert held signed artifact");
        tx.commit().await.expect("commit held fixture");

        assert!(
            !unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe held deployment")
                .is_empty(),
            "the unreleased hold must defer an empty policy publish"
        );
        let candidates = load_signed_policy_candidates(&pool, 8)
            .await
            .expect("load candidates under a held first deploy");
        assert!(
            candidates.is_empty(),
            "the held artifact is withheld: converging here would publish {{artifacts: []}} and revoke the legacy workload"
        );
        for status in ["stopped", "deleting"] {
            sqlx::query("UPDATE apps SET status = $2::app_status_enum WHERE id = $1")
                .bind(app_id)
                .bind(status)
                .execute(&pool)
                .await
                .unwrap();
            assert!(
                unreleased_signed_customer_config_hold_apps(&pool)
                    .await
                    .unwrap()
                    .is_empty(),
                "{status} must clear even an unexpired hold's policy deferral"
            );
        }
        sqlx::query("UPDATE apps SET status = 'running' WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .unwrap();

        // Releasing the hold ends the deferral.
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_released_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("release the hold");
        assert!(
            unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe after release")
                .is_empty(),
            "a released hold no longer defers the policy"
        );

        // A second unreleased hold that the sweeper expires: the expiry
        // deliberately leaves the legacy TEE running, so the app must keep
        // deferring the empty publish after the job turns terminal.
        let held2 = Uuid::new_v4();
        let mut artifact2 = test_signed_policy_artifact("0b", 16);
        artifact2.metadata.descriptor_core_hash = unique_test_descriptor_hash("0b", held2);
        artifact2.metadata.app_id = app_id.to_string();
        artifact2.metadata.deploy_id = held2.to_string();
        let artifact2_hash = hex::decode(&artifact2.metadata.descriptor_core_hash).unwrap();
        let mut expiry_fixture = pool.begin().await.expect("begin expiring hold fixture");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, next_attempt_at,
                 customer_config_hold, customer_config_hold_until
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, true, $1, $5, NULL, 'setup_pending',
                 'infinity'::timestamptz,
                 true, clock_timestamp() - interval '1 second'
             )",
        )
        .bind(held2)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7u8; 32])
        .bind(&artifact2_hash)
        .execute(&mut *expiry_fixture)
        .await
        .expect("insert expiring held apply job");
        insert_test_deployment_in_tx(&mut expiry_fixture, org_id, app_id, held2, "pending").await;
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&artifact2_hash)
        .bind(app_id)
        .bind(held2)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&artifact2).unwrap())
        .execute(&mut *expiry_fixture)
        .await
        .expect("insert expiring held signed artifact");
        expiry_fixture
            .commit()
            .await
            .expect("commit expiring hold fixture");

        crate::deployment_jobs::expire_customer_config_holds(&pool)
            .await
            .expect("sweep the expired hold");
        let swept_state: String =
            sqlx::query_scalar("SELECT state FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(held2)
                .fetch_one(&pool)
                .await
                .expect("read swept hold job state");
        assert_eq!(swept_state, "failed", "the sweeper terminalizes the hold");
        assert!(
            !unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe after hold expiry")
                .is_empty(),
            "an expired hold still defers while the legacy workload it preserved keeps running"
        );

        // Lifecycle exit clears the protection: once the app stops serving,
        // an empty publish revokes nothing live.
        sqlx::query("UPDATE apps SET status = 'stopped'::app_status_enum WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("stop the app");
        assert!(
            unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe after app stop")
                .is_empty(),
            "a stopped app has no workload left for the expired hold to protect"
        );
        sqlx::query("UPDATE apps SET status = 'running'::app_status_enum WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("restart the app fixture");
        sqlx::query("UPDATE apps SET status = 'deleting'::app_status_enum WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("mark the app deleting");
        assert!(
            unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe while deleting")
                .is_empty(),
            "a deleting app cannot be protected by the expired hold"
        );
        sqlx::query("UPDATE apps SET status = 'running'::app_status_enum WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("restore the app fixture");

        // A newer durable operation takes over: the expired hold is history
        // and the replacement's own operation semantics govern the policy.
        let replacement = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, replacement, "healthy", Utc::now()).await;
        insert_test_job(&pool, org_id, app_id, replacement, legacy, None).await;
        assert!(
            unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe after replacement")
                .is_empty(),
            "a newer durable operation ends the expired hold's protection"
        );

        crate::test_support::drop_isolated_database("cap_signed_hold_deferral", pool).await;
    }

    /// paas#459 fixture: a RUNNING app whose prior generation is deployed and
    /// serving (a healthy signed deployment with its completed apply job),
    /// plus a pending changed-key redeploy job for a NEWER generation
    /// (state `setup_pending`, hold NOT armed yet — the caller arms and
    /// backdates it with the sweeper's own trigger UPDATE). Composes
    /// `insert_test_app` / `insert_test_keyring_version` /
    /// `insert_test_deployment` / `insert_test_artifact` / `insert_test_job`
    /// (the running-app and prior-generation shape the hold-deferral tests
    /// use) with the held-job INSERT from the expiry fixture below.
    async fn insert_running_app_hold_expiry_fixture(
        pool: &PgPool,
        prior_hash_byte: &str,
        held_hash_byte: &str,
    ) -> HoldExpiryFixture {
        let (org_id, app_id) = insert_test_app(pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130): authorize the fixture signer.
        insert_test_keyring_version(pool, org_id, 1, &["bb".repeat(32).as_str()]).await;

        // The serving prior generation: healthy, completed, signed.
        let prior = Uuid::new_v4();
        insert_test_deployment(
            pool,
            org_id,
            app_id,
            prior,
            "healthy",
            Utc::now() - chrono::Duration::hours(1),
        )
        .await;
        let prior_artifact = insert_test_artifact(pool, app_id, prior, prior_hash_byte).await;
        insert_test_job(
            pool,
            org_id,
            app_id,
            prior,
            prior,
            Some((prior, &prior_artifact)),
        )
        .await;

        // The changed-key redeploy: a pending deployment whose apply job is
        // the newer generation, setup_pending, hold not armed (the 0060
        // CHECK allows hold=false only with both hold columns NULL; the
        // trigger UPDATE below arms it).
        let held = Uuid::new_v4();
        let mut held_artifact = test_signed_policy_artifact(held_hash_byte, 16);
        held_artifact.metadata.descriptor_core_hash =
            unique_test_descriptor_hash(held_hash_byte, held);
        held_artifact.metadata.app_id = app_id.to_string();
        held_artifact.metadata.deploy_id = held.to_string();
        let held_hash =
            hex::decode(&held_artifact.metadata.descriptor_core_hash).expect("decode held hash");
        let mut tx = pool.begin().await.expect("begin held redeploy fixture");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, true, $1, $5, NULL, 'setup_pending'
             )",
        )
        .bind(held)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7u8; 32])
        .bind(&held_hash)
        .execute(&mut *tx)
        .await
        .expect("insert pending redeploy apply job");
        insert_test_deployment_in_tx(&mut tx, org_id, app_id, held, "pending").await;
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&held_hash)
        .bind(app_id)
        .bind(held)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&held_artifact).unwrap())
        .execute(&mut *tx)
        .await
        .expect("insert held redeploy signed artifact");
        tx.commit().await.expect("commit held redeploy fixture");
        HoldExpiryFixture {
            org_id,
            app_id,
            prior,
            prior_artifact,
            held,
            held_artifact,
        }
    }

    /// The sweeper's own trigger, verbatim from the deployment_jobs unit
    /// test (`expired_customer_config_hold_fails_the_deployment`): arm the
    /// hold and backdate it past the deadline, schedule the row out of the
    /// claim window, and null the remaining selection guards.
    async fn arm_expired_hold(pool: &PgPool, deployment_id: Uuid) {
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_hold = true,
                    customer_config_hold_until = clock_timestamp() - interval '1 second',
                    next_attempt_at = 'infinity'::timestamptz,
                    customer_config_released_at = NULL,
                    lock_token = NULL
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("arm and backdate the customer-config hold");
    }

    #[tokio::test]
    async fn expired_unreleased_hold_never_rolls_the_running_workload() {
        // paas#459: the deterministic hold-expiry property on the RUNNING
        // shape. Sweeping an expired unreleased hold must terminalize the
        // redeploy WITHOUT touching the serving workload: no apply entry,
        // app status unchanged, the prior authorization stays selected, and
        // a late release stays refused. The sweeper is pool-only (it never
        // receives a cluster client), so the no-roll evidence is the
        // apply-entry columns on the deployment row (migrations 0071/0072,
        // the DEPLOY-16/17 e2e rows' evidence surface) staying NULL.
        // Asserts on the global hold-deferral probe and the global candidate
        // set, so run on a per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_hold_expiry_never_rolls").await;
        let fixture = insert_running_app_hold_expiry_fixture(&pool, "1a", "1b").await;
        arm_expired_hold(&pool, fixture.held).await;

        let expired = crate::deployment_jobs::expire_customer_config_holds(&pool)
            .await
            .expect("sweep the expired hold");
        assert_eq!(
            expired, 1,
            "exactly the fixture's hold is due in this database"
        );

        // (a) The apply job failed with the hold-expiry code.
        let (job_state, error_code): (String, String) = sqlx::query_as(
            "SELECT state, last_error_code FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(fixture.held)
        .fetch_one(&pool)
        .await
        .expect("load the swept job");
        assert_eq!(job_state, "failed");
        assert_eq!(
            error_code,
            crate::deployment_jobs::CUSTOMER_CONFIG_HOLD_EXPIRED
        );

        // (b) The deployment failed with the setup-failed state and a
        // completion stamp.
        let (deploy_status, completed, setup_state, error_message): (String, bool, Option<String>, Option<String>) =
            sqlx::query_as(
                "SELECT status::text, completed_at IS NOT NULL, spec_snapshot->>'setup_state', error_message FROM deployments WHERE id = $1",
            )
            .bind(fixture.held)
            .fetch_one(&pool)
            .await
            .expect("load the swept deployment");
        assert_eq!(deploy_status, "failed");
        assert!(completed, "the failed redeploy must be stamped completed");
        assert_eq!(
            setup_state.as_deref(),
            Some(crate::deployment_jobs::DEPLOYMENT_SETUP_FAILED)
        );
        assert_eq!(
            error_message.as_deref(),
            Some(crate::deployment_jobs::CUSTOMER_CONFIG_HOLD_EXPIRED)
        );

        // (c) The hold was never released.
        let released: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT customer_config_released_at FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(fixture.held)
                .fetch_one(&pool)
                .await
                .expect("load the release stamp");
        assert!(released.is_none(), "the expired hold must stay unreleased");

        // (d) NO roll: the apply phase was never entered — NONE of the
        // deployment row's apply-entry evidence is stamped (apply_started_at
        // is the first-Kubernetes-write marker; sts_apply_started_at marks
        // the StatefulSet step; sts_uid/sts_created_at the proven lineage;
        // apply_committed_at the workload write) — and the serving workload
        // is untouched.
        let apply_entry_recorded: bool = sqlx::query_scalar(
            "SELECT apply_started_at IS NOT NULL
                OR sts_apply_started_at IS NOT NULL
                OR sts_uid IS NOT NULL
                OR sts_created_at IS NOT NULL
                OR apply_committed_at IS NOT NULL
               FROM deployments WHERE id = $1",
        )
        .bind(fixture.held)
        .fetch_one(&pool)
        .await
        .expect("load the apply-entry evidence");
        assert!(
            !apply_entry_recorded,
            "the sweeper must not enter the apply phase: apply-entry evidence was recorded"
        );
        let app_status: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
            .bind(fixture.app_id)
            .fetch_one(&pool)
            .await
            .expect("load the app status");
        assert_eq!(
            app_status, "running",
            "the app's current status is unchanged"
        );
        let prior_status: String =
            sqlx::query_scalar("SELECT status::text FROM deployments WHERE id = $1")
                .bind(fixture.prior)
                .fetch_one(&pool)
                .await
                .expect("load the prior deployment status");
        assert_eq!(
            prior_status, "healthy",
            "the serving prior generation stays healthy"
        );

        // (e) The previous authorization stays: the failed expired unreleased
        // job is excluded from policy selection while no newer generation
        // exists, so the prior generation's policy stays selected and the
        // app stays under the hold deferral.
        let hold_apps = unreleased_signed_customer_config_hold_apps(&pool)
            .await
            .expect("probe the hold deferral after the sweep");
        assert!(
            hold_apps.contains(&fixture.app_id.to_string()),
            "the expired hold still defers while the workload it preserved keeps running"
        );
        let candidates = load_signed_policy_candidates(&pool, 8)
            .await
            .expect("select authorities after the sweep");
        required(&candidates, &fixture.prior_artifact);
        absent(&candidates, &fixture.held_artifact);
        let running_authorities = load_required_app_artifacts(&pool, fixture.app_id)
            .await
            .expect("load the running workload's required authorities");
        assert!(
            running_authorities.iter().any(|artifact| {
                artifact.metadata.descriptor_core_hash
                    == fixture.prior_artifact.metadata.descriptor_core_hash
            }),
            "the prior generation stays the workload's legitimate identity"
        );
        assert!(
            running_authorities.iter().all(|artifact| {
                artifact.metadata.descriptor_core_hash
                    != fixture.held_artifact.metadata.descriptor_core_hash
            }),
            "the expired redeploy's authority must never become legitimate"
        );

        // (f) A late release is refused.
        let late = crate::deployment_jobs::release_customer_config_hold(
            &pool,
            fixture.org_id,
            fixture.held,
        )
        .await
        .expect("late release attempt");
        assert!(matches!(
            late,
            crate::deployment_jobs::CustomerConfigHoldRelease::Unavailable(_)
        ));

        crate::test_support::drop_isolated_database("cap_hold_expiry_never_rolls", pool).await;
    }

    #[tokio::test]
    async fn expired_hold_recovery_rolls_on_a_fresh_generation() {
        // paas#459, recovery leg: after the expiry, a NEW deploy of the
        // changed config (fresh generation, hold not armed) applies and the
        // workload rolls THIS time; the new generation becomes the running
        // workload and the expired hold's protection ends. The committed
        // apply states are mirrored with the kbs fixture convention (the
        // runner's lease API is private; driving the full runner is the
        // dormant DEPLOY-17 e2e row's territory).
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_hold_expiry_recovery").await;
        let fixture = insert_running_app_hold_expiry_fixture(&pool, "2a", "2b").await;
        arm_expired_hold(&pool, fixture.held).await;
        let expired = crate::deployment_jobs::expire_customer_config_holds(&pool)
            .await
            .expect("sweep the expired hold before the recovery");
        assert_eq!(expired, 1);

        // The recovery deploy: a fresh generation, hold not armed. The
        // committed handoff state is mirrored with the kbs fixture
        // convention (a terminal deployment needs no job-first trigger, so
        // the healthy replacement lands before its completed job — the
        // hold-deferral test's replacement shape): the new generation's job
        // completed and the apply WAS entered this time (the roll evidence
        // the never-rolls test proves stays NULL on the expired one).
        let recovery = Uuid::new_v4();
        insert_test_deployment(
            &pool,
            fixture.org_id,
            fixture.app_id,
            recovery,
            "healthy",
            Utc::now(),
        )
        .await;
        let recovery_artifact = insert_test_artifact(&pool, fixture.app_id, recovery, "2c").await;
        insert_test_job(
            &pool,
            fixture.org_id,
            fixture.app_id,
            recovery,
            recovery,
            Some((recovery, &recovery_artifact)),
        )
        .await;
        sqlx::query(
            "UPDATE deployments
                SET apply_started_at = clock_timestamp() - interval '5 minutes'
              WHERE id = $1",
        )
        .bind(recovery)
        .execute(&pool)
        .await
        .expect("stamp the recovery apply entry");

        // The fresh deploy is not held back: no hold, claimable now.
        let (hold, claimable): (bool, bool) = sqlx::query_as(
            "SELECT customer_config_hold, next_attempt_at <= clock_timestamp() FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(recovery)
        .fetch_one(&pool)
        .await
        .expect("load the recovery job claim shape");
        assert!(!hold, "the recovery deploy must not arm a hold");
        assert!(
            claimable,
            "the recovery deploy must be claimable immediately"
        );

        let (recovery_state, apply_started): (String, bool) = sqlx::query_as(
            "SELECT job.state, deployment.apply_started_at IS NOT NULL FROM deployment_apply_jobs job JOIN deployments deployment ON deployment.id = job.deployment_id WHERE job.deployment_id = $1",
        )
        .bind(recovery)
        .fetch_one(&pool)
        .await
        .expect("load the recovery job state");
        assert_eq!(recovery_state, "completed");
        assert!(apply_started, "the recovery roll entered the apply phase");

        // The new generation became the running workload.
        let running_authorities = load_required_app_artifacts(&pool, fixture.app_id)
            .await
            .expect("load the recovered workload's required authorities");
        assert!(
            running_authorities.iter().any(|artifact| {
                artifact.metadata.descriptor_core_hash
                    == recovery_artifact.metadata.descriptor_core_hash
            }),
            "the recovery generation is the workload's legitimate identity"
        );
        assert!(
            running_authorities.iter().all(|artifact| {
                artifact.metadata.descriptor_core_hash
                    != fixture.held_artifact.metadata.descriptor_core_hash
            }),
            "the expired redeploy's authority stays excluded"
        );
        let hold_apps = unreleased_signed_customer_config_hold_apps(&pool)
            .await
            .expect("probe the hold deferral after the recovery");
        assert!(
            hold_apps.is_empty(),
            "a newer durable operation ends the expired hold's protection"
        );
        let app_status: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
            .bind(fixture.app_id)
            .fetch_one(&pool)
            .await
            .expect("load the app status after recovery");
        assert_eq!(app_status, "running");

        crate::test_support::drop_isolated_database("cap_hold_expiry_recovery", pool).await;
    }

    struct HoldExpiryFixture {
        org_id: Uuid,
        app_id: Uuid,
        /// The serving prior generation: a healthy deployment + its completed
        /// signed apply job.
        prior: Uuid,
        prior_artifact: crate::signing_service::SignedPolicyArtifact,
        /// The pending changed-key redeploy: setup_pending, hold armed and
        /// backdated by the caller.
        held: Uuid,
        held_artifact: crate::signing_service::SignedPolicyArtifact,
    }

    #[tokio::test]
    async fn unrelated_unsigned_hold_does_not_defer_an_empty_policy() {
        // Asserts on the global hold-deferral probe, so run on a per-process
        // database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_unsigned_hold_probe").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;
        // The candidates query filters artifacts by current keyring
        // membership (issue #130), so the fixture org needs a keyring whose
        // member set still contains the fixture signer pubkey (test_signed_
        // policy_artifact signs with bb repeated 32 times) for its artifacts
        // to stay authorized.
        insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()]).await;

        // An unrelated app's hold on an UNSIGNED transition withholds no
        // signed authority: it cannot be what made the candidate set
        // empty. A revoked artifact must converge out of the policy body
        // even while this hold stays live — deferring on it would leave the
        // revoked artifact authorized for the full hold window.
        let held = Uuid::new_v4();
        let mut tx = pool.begin().await.expect("begin unsigned held fixture");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, next_attempt_at,
                 customer_config_hold, customer_config_hold_until
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, false, NULL, NULL, NULL, 'setup_pending',
                 'infinity'::timestamptz,
                 true, clock_timestamp() + interval '2 hours'
             )",
        )
        .bind(held)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7u8; 32])
        .execute(&mut *tx)
        .await
        .expect("insert unsigned held apply job");
        insert_test_deployment_in_tx(&mut tx, org_id, app_id, held, "pending").await;
        tx.commit().await.expect("commit unsigned held fixture");

        assert!(
            unreleased_signed_customer_config_hold_apps(&pool)
                .await
                .expect("probe unsigned held deployment")
                .is_empty(),
            "an unsigned hold withholds no authority and must not defer policy convergence"
        );

        crate::test_support::drop_isolated_database("cap_unsigned_hold_probe", pool).await;
    }

    #[tokio::test]
    async fn expired_signed_hold_preserves_legacy_policy_until_lifecycle_advances() {
        // Sweeps holds and bumps the kbs_signed_policy_reconciliation
        // singleton globally, so run on a per-process database.
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_teardown_hold_sweep").await;
        let (org_id, app_id) = insert_test_app(&pool, "running").await;

        // The still-running workload the hold preserved: a healthy legacy
        // deployment with no signed artifact row.
        let legacy = Uuid::new_v4();
        insert_test_deployment(&pool, org_id, app_id, legacy, "healthy", Utc::now()).await;

        // The first signed redeploy is held past its expiry so the sweeper
        // terminalizes it without ever applying the workload.
        let held = Uuid::new_v4();
        let mut artifact = test_signed_policy_artifact("0d", 16);
        artifact.metadata.descriptor_core_hash = unique_test_descriptor_hash("0d", held);
        artifact.metadata.app_id = app_id.to_string();
        artifact.metadata.deploy_id = held.to_string();
        let artifact_hash = hex::decode(&artifact.metadata.descriptor_core_hash).unwrap();
        let mut tx = pool.begin().await.expect("begin expired hold fixture");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, next_attempt_at,
                 customer_config_hold, customer_config_hold_until
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, true, $1, $5, NULL, 'setup_pending',
                 'infinity'::timestamptz,
                 true, clock_timestamp() - interval '1 second'
             )",
        )
        .bind(held)
        .bind(app_id)
        .bind(org_id)
        .bind(vec![7u8; 32])
        .bind(&artifact_hash)
        .execute(&mut *tx)
        .await
        .expect("insert expired held apply job");
        insert_test_deployment_in_tx(&mut tx, org_id, app_id, held, "pending").await;
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key',
                       '{}'::jsonb, $5, $6)",
        )
        .bind(&artifact_hash)
        .bind(app_id)
        .bind(held)
        .bind(vec![1u8; 64])
        .bind(vec![2u8; 64])
        .bind(serde_json::to_value(&artifact).unwrap())
        .execute(&mut *tx)
        .await
        .expect("insert expired held signed artifact");
        tx.commit().await.expect("commit expired hold fixture");

        crate::deployment_jobs::expire_customer_config_holds(&pool)
            .await
            .expect("sweep the expired hold");
        let swept_state: String =
            sqlx::query_scalar("SELECT state FROM deployment_apply_jobs WHERE deployment_id = $1")
                .bind(held)
                .fetch_one(&pool)
                .await
                .expect("read swept hold job state");
        assert_eq!(swept_state, "failed", "the sweeper terminalizes the hold");

        // A pending reconciliation must keep the legacy Rego body: the
        // expired hold still protects the running workload.
        let mut gen_tx = pool.begin().await.expect("begin generation bump");
        enqueue_signed_policy_reconciliation(&mut gen_tx)
            .await
            .expect("enqueue a pending policy generation");
        gen_tx.commit().await.expect("commit generation bump");

        let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = writes.clone();
        let client = kube::Client::new(
            tower::service_fn(move |request: axum::http::Request<kube::client::Body>| {
                let seen = seen.clone();
                async move {
                    if request.method() != axum::http::Method::GET {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let status =
                            kube::core::Status::failure("write rejected by fixture", "Forbidden")
                                .with_code(403);
                        return Ok::<_, std::io::Error>(
                            axum::http::Response::builder()
                                .status(axum::http::StatusCode::FORBIDDEN)
                                .body(kube::client::Body::from(
                                    serde_json::to_vec(&status).unwrap(),
                                ))
                                .unwrap(),
                        );
                    }
                    let configmap = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {
                            "name": "resource-policy",
                            "namespace": "trustee-operator-system",
                            "resourceVersion": "7"
                        },
                        "data": {"policy.rego": "package authz\n# legacy rego\n"}
                    });
                    Ok(axum::http::Response::new(kube::client::Body::from(
                        serde_json::to_vec(&configmap).unwrap(),
                    )))
                }
            }),
            "default",
        );
        let config = KbsPolicyConfig {
            namespace: "trustee-operator-system".to_string(),
            configmap_name: "resource-policy".to_string(),
            policy_key: "policy.rego".to_string(),
            deployment_name: "trustee-deployment".to_string(),
            required: false,
            signed_policy_retention: 8,
            signed_policy_max_bytes: 1024 * 1024,
            policy_probe: None,
            publish_quiescence: std::time::Duration::ZERO,
        };

        let deferred = reconcile_pending_signed_policy_artifacts_with_client(
            &pool,
            &config,
            None,
            client.clone(),
        )
        .await;
        assert!(
            matches!(deferred, Err(KbsPolicyError::PublicationDeferredByHold)),
            "a hold must preserve the running legacy workload without falsely reporting publication success"
        );
        assert_eq!(
            writes.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the reconciliation must not publish an empty policy over the running legacy workload"
        );

        // Lifecycle exit clears the deferral: with the app stopped there is
        // no workload to protect, so the pending generation converges
        // (the fixture's 403 write rejection proves the publish was
        // attempted rather than deferred).
        sqlx::query("UPDATE apps SET status = 'stopped'::app_status_enum WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("stop the app");
        let converged =
            reconcile_pending_signed_policy_artifacts_with_client(&pool, &config, None, client)
                .await;
        assert!(
            converged.is_err(),
            "the fixture rejects the write; only the attempt matters"
        );
        assert!(
            writes.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "stopping the app must let the pending reconciliation publish"
        );

        crate::test_support::drop_isolated_database("cap_teardown_hold_sweep", pool).await;
    }

    #[test]
    fn hold_deferral_correlates_revocation_with_the_held_app() {
        // Nothing signed published yet (legacy Rego install): converging
        // would flip the mode and revoke the held app's running workload,
        // so the deferral is legitimate.
        assert!(hold_deferral_correlates(&[], &["b".to_owned()]));
        // The dropped authority belongs to the held app itself.
        assert!(hold_deferral_correlates(
            &["b".to_owned()],
            &["b".to_owned()]
        ));
        // An unrelated hold (app B) must not retain app A's obsolete
        // authority: revocation converges instead of waiting out the hold.
        assert!(!hold_deferral_correlates(
            &["a".to_owned()],
            &["b".to_owned()]
        ));
        // Mixed drops converge unless every owner is held.
        assert!(!hold_deferral_correlates(
            &["a".to_owned(), "b".to_owned()],
            &["b".to_owned()]
        ));
        assert!(hold_deferral_correlates(
            &["a".to_owned(), "b".to_owned()],
            &["b".to_owned(), "a".to_owned()]
        ));
    }

    #[test]
    fn published_authority_owners_parse_both_body_shapes() {
        assert!(published_authority_owners("package authz").is_empty());
        assert!(
            published_authority_owners("not json at all").is_empty(),
            "a non-JSON legacy body contributes no owners"
        );
        let set = serde_json::json!({
            "schema_version": "signed-policy-artifacts/v1",
            "artifacts": [
                {"metadata": {"app_id": "aaa", "deploy_id": "d1"}},
                {"metadata": {"app_id": "bbb", "deploy_id": "d2"}},
            ]
        })
        .to_string();
        assert_eq!(published_authority_owners(&set), ["aaa", "bbb"]);
        let single = serde_json::json!({
            "metadata": {"app_id": "ccc", "deploy_id": "d3"},
            "rego_text": "package authz",
            "signature": "sig"
        })
        .to_string();
        assert_eq!(published_authority_owners(&single), ["ccc"]);
    }
}
