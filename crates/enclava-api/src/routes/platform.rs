//! Platform metadata routes consumed by trusted CLIs.

use axum::{Json, extract::State, http::StatusCode};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::{middleware::AuthContext, scopes};
use crate::platform_release::PlatformReleaseEnvelope;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct DeploymentContextResponse {
    pub api_signing_pubkey: String,
    pub tls_certificate_broker_url: Option<String>,
    /// PEM trust anchors for workload TLS certificate validation, present
    /// only when the platform pins a non-public tenant ACME issuer. The
    /// signer installs the API's published value before hashing so both
    /// producers render identical cc_init_data bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_certificate_trust_anchors_pem: Option<String>,
    /// Whether this API's deployed enclava-init performs the log-spool
    /// state-PVC bind (cap#290 review): the API installs the gate from
    /// `ENCLAVA_LOG_SPOOL_STORAGE` at startup, so an absent or false flag
    /// tells signers to render claim-less cc_init_data. Deployment-context
    /// JSON tolerates unknown fields, so older CLIs ignore it.
    pub log_spool_state_bind_supported: bool,
    /// Engine-contract id of the cc_init_data byte layout this API renders.
    /// Older CLIs ignore the field. A CLI that pins a different id must
    /// refuse to sign instead of deploying into a sanitized hash rejection.
    pub cc_init_data_contract_version: u32,
    /// Contract v1 (policy-templates#23): this API deployment may
    /// discover and admit pod supplemental groups. An API DEPLOYMENT
    /// capability (cap#290 pattern): ops enables it atomically with the
    /// ENCLAVA_INIT_IMAGE pin whose descriptor parser tolerates the
    /// field — pre-change init rejects group-bearing descriptors with
    /// deny_unknown_fields, which would brick guest startup. Absent or
    /// false: signers keep the legacy single-call flow and admission
    /// rejects group-bearing descriptors.
    pub pod_supplemental_groups_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_platform_release_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_release_envelope: Option<PlatformReleaseEnvelope>,
    /// Live custom-domain swap markers for the caller's organization
    /// (cap#436 follow-up, dual-host window): for each app with a pending
    /// swap settlement, the retiring (outgoing) domain. The signer
    /// installs its own app's retiring hosts into the app model before
    /// hashing so both producers of `expected_cc_init_data_hash` (this
    /// API's marker-sourced render and the CLI's context-sourced render)
    /// render identical bytes — the same published-value pattern as
    /// `tls_certificate_trust_anchors_pem`. Listed per app in
    /// `outgoing_domain` order so the CLI renders the same sequence the
    /// API's join produces. Empty (field omitted) when no swap is in
    /// flight, keeping older CLIs and marker-free apps on unchanged
    /// renders. Deployment-context JSON tolerates unknown fields, so
    /// older CLIs ignore the list entirely.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_domain_swaps: Vec<CustomDomainSwapEntry>,
}

/// One live custom-domain swap marker as published to signers: the app
/// (by name, unique within the organization) and its retiring domain.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CustomDomainSwapEntry {
    pub app_name: String,
    pub outgoing_domain: String,
}

/// GET /platform/deployment-context -- runtime values needed for descriptor signing.
pub async fn deployment_context(
    auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<DeploymentContextResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;

    // The marker listing is an additive signing hint: a transient listing
    // failure must not take the whole endpoint (and with it every deploy's
    // signing context) down — degrade to the pre-change empty list. A
    // mid-swap signer then fails admission with the ordinary hash-mismatch
    // diagnostic instead of getting context at all, which is the same
    // failure class an older CLI produces.
    let custom_domain_swaps =
        match custom_domain_swap_entries(&state.db, std::slice::from_ref(&auth.org_id)).await {
            Ok(entries) => entries,
            Err(error) => {
                tracing::error!(
                    org_id = %auth.org_id,
                    error = %error,
                    "deployment-context custom-domain swap listing failed"
                );
                Vec::new()
            }
        };

    Ok(Json(deployment_context_response(
        &state,
        custom_domain_swaps,
    )))
}

/// The caller's live swap markers, joined to app names, ordered by app name
/// then outgoing domain (a stable sequence for both hash producers).
///
/// cap#517 round 2 (bug B fix): the caller is the ORG SET the mapped PaaS
/// user holds memberships in (the internal route passes every org the
/// user's mapping resolves to; the direct route passes its one
/// `auth.org_id` as a one-element set). The marker rows are app-keyed, so
/// extra orgs only widen the listing, never the render.
pub(crate) async fn custom_domain_swap_entries(
    db: &sqlx::PgPool,
    org_ids: &[Uuid],
) -> Result<Vec<CustomDomainSwapEntry>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.name AS app_name, s.outgoing_domain
           FROM custom_domain_swaps AS s
           JOIN apps AS a ON a.id = s.app_id
          WHERE a.org_id = ANY($1)
          ORDER BY a.name, s.outgoing_domain",
    )
    .bind(org_ids)
    .fetch_all(db)
    .await
}

/// Contract v1 (policy-templates#23): whether THIS API deployment may
/// discover and admit pod supplemental groups. An API DEPLOYMENT
/// capability, not a version constant — the cap#290
/// `log_spool_state_bind_supported` pattern: pre-change enclava-init
/// images parse the descriptor with `deny_unknown_fields`, so a
/// group-bearing descriptor would fail guest verification on every start
/// under an old ENCLAVA_INIT_IMAGE pin. Ops enables this gate atomically
/// with the field-tolerant init image pin (init-first rollout per
/// AGENTS.md); absent/false keeps signers on the legacy single-call flow
/// and admission rejects group-bearing descriptors.
pub(crate) fn pod_supplemental_groups_supported() -> bool {
    pod_supplemental_groups_supported_from(
        std::env::var("ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED")
            .as_deref()
            .ok(),
    )
}

/// Pure parse so the gate's truth table is testable without env mutation.
pub(crate) fn pod_supplemental_groups_supported_from(value: Option<&str>) -> bool {
    match value {
        Some(v) => v == "1" || v.eq_ignore_ascii_case("true"),
        None => false,
    }
}

/// Admission failure for a signed descriptor's pod supplemental groups
/// (#424): the shape rules failed (`Invalid`), or the list is well-formed
/// but this API deployment has not enabled the capability
/// (`NotSupported`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PodSupplementalGroupsAdmission {
    Invalid(String),
    NotSupported,
}

/// The shared admission decision for every signed-artifact entry point
/// (signed deploy, rollback, unlock-mode transition): the descriptor's
/// `pod_supplemental_groups` must pass the contract-v1 shape rules
/// (`enclava_common::descriptor::validate_pod_supplemental_groups`) and,
/// when present, the deployment capability gate. The capability is a
/// PARAMETER (call sites pass `pod_supplemental_groups_supported()`) so
/// this truth table is unit-testable without environment mutation.
///
/// The worker keeps its own execution-time check (deployment_jobs.rs):
/// jobs queued before a configuration change must still fail closed.
pub(crate) fn admit_pod_supplemental_groups(
    groups: Option<&[i64]>,
    supported: bool,
) -> Result<(), PodSupplementalGroupsAdmission> {
    // Shape first — the generic preflight's order: an invalid list is
    // invalid regardless of the capability.
    let owned = groups.map(<[i64]>::to_vec);
    if let Some(groups) = owned.as_ref() {
        enclava_common::descriptor::validate_pod_supplemental_groups(Some(groups))
            .map_err(PodSupplementalGroupsAdmission::Invalid)?;
    }
    if groups.is_some() && !supported {
        return Err(PodSupplementalGroupsAdmission::NotSupported);
    }
    Ok(())
}

impl PodSupplementalGroupsAdmission {
    /// The #424 refusal: 400 with the code `pod_supplemental_groups_not_supported`
    /// and one actionable sentence; a shape error answers 400 with the
    /// validation message, as the generic preflight does today. No
    /// `missing_pod_supplemental_groups` key — the CLI's merge remediation
    /// (api_client.rs) must not fire for this code: a signed descriptor
    /// cannot be merged client-side without re-signing.
    pub(crate) fn refusal(&self) -> (StatusCode, Json<serde_json::Value>) {
        match self {
            PodSupplementalGroupsAdmission::Invalid(message) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": message})),
            ),
            PodSupplementalGroupsAdmission::NotSupported => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "the signed descriptor declares pod supplemental groups, which this API deployment has not enabled (ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED); enable the capability or use a descriptor without them",
                    "code": "pod_supplemental_groups_not_supported",
                })),
            ),
        }
    }
}

pub(crate) fn deployment_context_response(
    state: &AppState,
    custom_domain_swaps: Vec<CustomDomainSwapEntry>,
) -> DeploymentContextResponse {
    DeploymentContextResponse {
        api_signing_pubkey: crate::auth::jwt::public_key_base64(&state.signing_key),
        tls_certificate_broker_url: state
            .attestation
            .as_ref()
            .and_then(|cfg| cfg.tls_certificate_broker_url.clone()),
        tls_certificate_trust_anchors_pem:
            enclava_engine::manifest::cc_init_data::tls_certificate_trust_anchors_pem(),
        log_spool_state_bind_supported:
            enclava_engine::manifest::cc_init_data::log_spool_bind_supported(),
        cc_init_data_contract_version:
            enclava_engine::manifest::cc_init_data::CC_INIT_DATA_CONTRACT_VERSION,
        pod_supplemental_groups_supported: pod_supplemental_groups_supported(),
        current_platform_release_id: state
            .platform_release_envelope
            .as_ref()
            .map(|envelope| envelope.payload.platform_release_version.clone()),
        platform_release_envelope: state.platform_release_envelope.as_deref().cloned(),
        custom_domain_swaps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt::public_key_base64;
    use crate::models::Role;
    use crate::platform_release::PlatformReleaseEnvelope;
    use crate::test_support::{auth_context, lazy_state};
    use ed25519_dalek::SigningKey;
    use enclava_engine::types::CaddyTlsMode;
    use std::sync::Arc;

    #[tokio::test]
    async fn deployment_context_returns_runtime_signing_key_and_broker_url() {
        // The response embeds a live `pod_supplemental_groups_supported()`
        // read; the #424 gate controls mutate that variable, so this test
        // shares their lock (a parallel local run would otherwise race an
        // unlocked read — serialized CI only hides it).
        let _gate_lock = crate::test_support::POD_SUPPLEMENTAL_GROUPS_GATE_LOCK
            .lock()
            .await;
        let signing_key = SigningKey::from_bytes(&[9; 32]);
        let expected_pubkey = public_key_base64(&signing_key);
        let mut state = lazy_state();
        state.signing_key = Arc::new(signing_key);
        let attestation = state.attestation.as_mut().expect("test attestation config");
        attestation.caddy_tls_mode = CaddyTlsMode::Dns01Broker;
        attestation.tls_certificate_broker_url = Some(
            "http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
                .to_string(),
        );

        let Json(response) = deployment_context(auth_context(Role::Admin, &[]), State(state))
            .await
            .expect("deployment context response");

        assert_eq!(response.api_signing_pubkey, expected_pubkey);
        assert_eq!(
            response.tls_certificate_broker_url.as_deref(),
            Some(
                "http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
            )
        );
        assert_eq!(response.current_platform_release_id, None);
        assert!(
            response.tls_certificate_trust_anchors_pem.is_none(),
            "no installed anchors means the guest stays on the public root store"
        );
        assert!(response.platform_release_envelope.is_none());
        assert_eq!(
            response.log_spool_state_bind_supported,
            enclava_engine::manifest::cc_init_data::log_spool_bind_supported(),
            "the deployment-context gate must mirror the API's installed claim"
        );
        assert_eq!(
            response.cc_init_data_contract_version,
            enclava_engine::manifest::cc_init_data::CC_INIT_DATA_CONTRACT_VERSION,
            "signers pin the contract this API actually renders"
        );
        assert_eq!(
            response.pod_supplemental_groups_supported,
            pod_supplemental_groups_supported(),
            "the deployment-context gate must mirror the API's installed capability"
        );
    }

    /// cap#436 follow-up (dual-host window): the org-scoped marker listing
    /// the deployment-context response publishes — stable ordering, org
    /// scoping, and empty for an org with no swaps.
    #[tokio::test]
    async fn custom_domain_swap_listing_is_org_scoped_and_stably_ordered() {
        let pool = crate::test_support::database_test_pool().await;
        let mut orgs = Vec::new();
        let mut apps = std::collections::HashMap::new();
        // entries 0-1 seed org 0 (both markers on alpha-app), entry 2 seeds
        // org 1 (beta-app, one marker).
        for (org_index, (app_name, outgoing)) in [
            ("alpha-app", "old-b.example.test"),
            ("alpha-app", "old-a.example.test"),
            ("beta-app", "old-b.example.test"),
        ]
        .iter()
        .enumerate()
        {
            if orgs.len() <= org_index / 2 {
                let org_id = uuid::Uuid::new_v4();
                let suffix = org_id.simple().to_string();
                sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
                    .bind(org_id)
                    .bind(format!("swap-listing-{org_id}"))
                    .bind(&suffix[..8])
                    .execute(&pool)
                    .await
                    .unwrap();
                orgs.push(org_id);
            }
            let org_id = orgs[org_index / 2];
            // Multiple markers may sit on one app: seed the app row once,
            // keyed by (org, app name), and keep the app id for every
            // marker row.
            let key = (org_index / 2, app_name.to_string());
            let app_id = if let Some(existing) = apps.get(&key) {
                *existing
            } else {
                let app_id = uuid::Uuid::new_v4();
                let suffix = app_id.simple().to_string();
                sqlx::query(
                    "INSERT INTO apps (
                     id, org_id, name, namespace, instance_id, tenant_id,
                     service_account, bootstrap_owner_pubkey_hash,
                     tenant_instance_identity_hash, unlock_mode, domain, tee_domain,
                     status, egress_allowlist, egress_mode, created_at, updated_at
                 ) VALUES (
                     $1, $2, $3, $4, $5, $6, $7, $8, $9, 'password',
                     $10, $11, 'running', '[]'::jsonb, 'restricted',
                     clock_timestamp(), clock_timestamp()
                 )",
                )
                .bind(app_id)
                .bind(org_id)
                .bind(app_name)
                .bind(format!("ns-{suffix}"))
                .bind(&suffix[..8])
                .bind(format!("swap-listing-{suffix}"))
                .bind("cap-swap-listing-sa")
                .bind("11".repeat(32))
                .bind("22".repeat(32))
                .bind(format!("ns-{suffix}.example.test"))
                .bind(format!("ns-{suffix}.tee.example.test"))
                .execute(&pool)
                .await
                .unwrap();
                apps.insert(key, app_id);
                app_id
            };
            sqlx::query(
                "INSERT INTO custom_domain_swaps (app_id, outgoing_domain) VALUES ($1::uuid, $2)",
            )
            .bind(app_id)
            .bind(outgoing)
            .execute(&pool)
            .await
            .unwrap();
        }

        // org 0 holds alpha-app with two markers: ordered by app name then
        // outgoing domain — the stable sequence both hash producers render.
        let listed = custom_domain_swap_entries(&pool, std::slice::from_ref(&orgs[0]))
            .await
            .unwrap();
        assert_eq!(
            listed
                .iter()
                .map(|entry| (entry.app_name.as_str(), entry.outgoing_domain.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("alpha-app", "old-a.example.test"),
                ("alpha-app", "old-b.example.test"),
            ]
        );

        // org 1 holds beta-app with one marker: org-scoped, never leaked.
        let listed_one = custom_domain_swap_entries(&pool, std::slice::from_ref(&orgs[1]))
            .await
            .unwrap();
        assert_eq!(
            listed_one
                .iter()
                .map(|entry| (entry.app_name.as_str(), entry.outgoing_domain.as_str()))
                .collect::<Vec<_>>(),
            vec![("beta-app", "old-b.example.test")]
        );

        // an org with no swaps lists empty (the DTO stays skip-if-empty).
        let empty_org = uuid::Uuid::new_v4();
        assert!(
            custom_domain_swap_entries(&pool, std::slice::from_ref(&empty_org))
                .await
                .unwrap()
                .is_empty()
        );

        // cap#517 round 2 (bug B fix), units (xiv)/(xv): an org SET (the
        // internal route's widened caller) lists the UNION of every org's
        // markers, still stably ordered; a one-element set (the direct
        // route's `auth.org_id`) keeps the exact org-scoped behavior of
        // round 1.
        let union = custom_domain_swap_entries(&pool, &[orgs[0], orgs[1]])
            .await
            .unwrap();
        assert_eq!(
            union
                .iter()
                .map(|entry| (entry.app_name.as_str(), entry.outgoing_domain.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("alpha-app", "old-a.example.test"),
                ("alpha-app", "old-b.example.test"),
                ("beta-app", "old-b.example.test"),
            ],
            "(xiv) the org set is the union, stably ordered"
        );
        let direct = custom_domain_swap_entries(&pool, &[orgs[0]]).await.unwrap();
        assert_eq!(
            direct
                .iter()
                .map(|entry| (entry.app_name.as_str(), entry.outgoing_domain.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("alpha-app", "old-a.example.test"),
                ("alpha-app", "old-b.example.test"),
            ],
            "(xv) a one-element set (the direct route) is org-scoped exactly as round 1"
        );
    }

    #[test]
    fn pod_supplemental_groups_gate_defaults_off_and_parses_explicit_enablement() {
        // Off unless the deployment explicitly opts in: pre-change
        // enclava-init rejects group-bearing descriptors, so the default
        // must keep every signer on the legacy flow.
        assert!(!pod_supplemental_groups_supported_from(None));
        assert!(!pod_supplemental_groups_supported_from(Some("")));
        assert!(!pod_supplemental_groups_supported_from(Some("0")));
        assert!(!pod_supplemental_groups_supported_from(Some("false")));
        assert!(!pod_supplemental_groups_supported_from(Some("yes")));
        assert!(pod_supplemental_groups_supported_from(Some("1")));
        assert!(pod_supplemental_groups_supported_from(Some("true")));
        assert!(pod_supplemental_groups_supported_from(Some("TRUE")));
    }

    #[tokio::test]
    async fn deployment_context_requires_apps_write_scope_for_api_keys() {
        let err = deployment_context(
            auth_context(Role::Admin, &["apps:read"]),
            State(lazy_state()),
        )
        .await
        .expect_err("apps:write scope should be required");

        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn deployment_context_returns_signed_platform_release_envelope_when_loaded() {
        let mut state = lazy_state();
        state.platform_release_envelope = Some(std::sync::Arc::new(
            PlatformReleaseEnvelope::load_verified().expect("test platform release"),
        ));

        let Json(response) = deployment_context(auth_context(Role::Admin, &[]), State(state))
            .await
            .expect("deployment context response");

        let envelope = response
            .platform_release_envelope
            .expect("platform release envelope");
        assert_eq!(
            response.current_platform_release_id.as_deref(),
            Some(envelope.payload.platform_release_version.as_str())
        );
        assert!(!envelope.signature.is_empty());
        assert!(!envelope.signing_pubkey.is_empty());
    }
}

#[test]
fn admit_pod_supplemental_groups_truth_table() {
    // D1's truth table, unit-level: the capability is a parameter, so no
    // environment mutation is needed. Valid = the contract-v1 shape
    // (baseline 0 and 6 present, 1..=32 entries, no reserved gids).
    let valid = [0_i64, 6];
    let invalid = [0_i64];
    for supported in [false, true] {
        // None (legacy) is always admitted, gate either way.
        assert_eq!(
            admit_pod_supplemental_groups(None, supported),
            Ok(()),
            "legacy descriptor must be admitted when supported={supported}"
        );
        // A valid list: admitted only when the capability is on.
        assert_eq!(
            admit_pod_supplemental_groups(Some(&valid), supported),
            if supported {
                Ok(())
            } else {
                Err(PodSupplementalGroupsAdmission::NotSupported)
            }
        );
        // An invalid list is invalid regardless of the capability, with
        // the shared validation message.
        assert!(matches!(
            admit_pod_supplemental_groups(Some(&invalid), supported),
            Err(PodSupplementalGroupsAdmission::Invalid(message))
                if message == "pod_supplemental_groups must contain the platform baseline 0 and 6"
        ));
    }
}

#[test]
fn admission_refusal_body_is_the_d4_contract() {
    // The gate refusal carries the actionable sentence and the code; a
    // shape error answers with the validation message alone, exactly as
    // the generic preflight does today. Neither carries a
    // missing_pod_supplemental_groups key (the CLI's merge remediation
    // must not fire).
    let (status, Json(body)) = PodSupplementalGroupsAdmission::NotSupported.refusal();
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "pod_supplemental_groups_not_supported");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED"),
        "the refusal names the enabling variable"
    );
    assert!(body.get("missing_pod_supplemental_groups").is_none());
    let (status, Json(body)) =
        PodSupplementalGroupsAdmission::Invalid("shape message".into()).refusal();
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "shape message");
    assert!(body.get("code").is_none());
    assert!(body.get("missing_pod_supplemental_groups").is_none());
}
