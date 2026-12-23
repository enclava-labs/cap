use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use enclava_common::log_encryption::public_key_sha256;
use enclava_engine::types::{LogEncryptionConfig, WorkloadSecurityProfile};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{middleware::AuthContext, scopes};
use crate::deployment_jobs::{
    DEPLOYMENT_SETUP_CLEANUP_PENDING, DEPLOYMENT_SETUP_DNS_PENDING, DEPLOYMENT_SETUP_STATE,
    DeploymentApplyJobPayload,
};
use crate::models::{App, AppContainer, AppResources, Deployment};
use crate::source_provider::{SourceProvider, validate_source_context};
use crate::state::AppState;

const PLATFORM_MANAGED_SSH_RELAY_CAPS: &[&str] =
    &["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"];
const ROOTFUL_SUDO_CAPS: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETGID",
    "SETUID",
    "AUDIT_WRITE",
];
const LOG_ENCRYPTION_ALGORITHM_X25519_HPKE_V1: &str = "x25519-hpke-v1";

fn deploy_blocked_response(
    status: StatusCode,
    reason: &str,
    message: String,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({
            "error": "deploy_blocked",
            "reason": reason,
            "message": message,
        })),
    )
}

/// Descriptor validation failures reuse the deploy validation carrier —
/// `DeployError::Validation`'s public code `deployment_validation_error` —
/// with the message in `detail`, so the CLI surfaces it through its
/// existing `code = body.code.or(body.error)` composition with no new
/// error code.
pub(crate) fn descriptor_validation_error_response(
    error: crate::deploy::DeployError,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": error.public_code(),
            "detail": error.to_string(),
        })),
    )
}

fn resource_limit_error_response(
    error: crate::entitlements::ResourceLimitError,
) -> (StatusCode, Json<serde_json::Value>) {
    match error {
        crate::entitlements::ResourceLimitError::Invalid { field, message: _ }
            if field.starts_with("entitlement.") =>
        {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid entitlement resource limit",
            )
        }
        crate::entitlements::ResourceLimitError::Invalid { message, .. } => {
            json_error(StatusCode::BAD_REQUEST, message)
        }
        crate::entitlements::ResourceLimitError::Exceeded {
            code,
            field,
            requested,
            allowed,
        } => deploy_blocked_response(
            StatusCode::FORBIDDEN,
            code,
            format!("requested {field} {requested} exceeds authoritative limit {allowed}"),
        ),
    }
}

/// Reject a CPU limit that would boot a confidential VM with an unapproved
/// SNP launch measurement (cap#392).
///
/// Kata sizes the guest from the pod's CPU limits, and the platform approves
/// the launch measurement of exactly one vCPU count. Outside it the workload
/// still attests, but the KBS resource policy denies every key release with a
/// bare `PolicyDeny`, so the deploy wedges at the first owner-seed fetch with
/// no named cause. Refuse the shape at admission instead.
pub(crate) fn validate_vm_cpu_shape(
    resources: &AppResources,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    // Startup already refused an invalid runtime class; treat a late failure
    // as the measured default rather than skipping the check.
    let default_runtime_class = enclava_engine::manifest::cc_init_data::try_runtime_class()
        .unwrap_or_else(|_| {
            enclava_engine::manifest::cc_init_data::DEFAULT_RUNTIME_CLASS.to_string()
        });
    vm_cpu_shape_for_default_class(
        resources,
        &default_runtime_class,
        enclava_engine::manifest::containers::legacy_bootstrap_enabled(),
    )
    .map_err(vm_cpu_shape_error_response)
}

/// Check the CPU shape against the RuntimeClass the pod will actually bind,
/// not the deployment default: a small-memory app always binds the measured
/// small SNP class, even on a deployment whose default is the unmeasured
/// simulated class, so it must not inherit that class's exemption.
fn vm_cpu_shape_for_default_class(
    resources: &AppResources,
    default_runtime_class: &str,
    legacy_bootstrap: bool,
) -> Result<(), enclava_engine::manifest::shape::UnapprovedVmCpuShape> {
    let bound_runtime_class = enclava_engine::manifest::shape::runtime_class_for(
        &resources.memory_limit,
        default_runtime_class,
    );
    enclava_engine::manifest::shape::check_vm_cpu_shape(
        &resources.cpu_limit,
        &bound_runtime_class,
        legacy_bootstrap,
    )
}

fn vm_cpu_shape_error_response(
    error: enclava_engine::manifest::shape::UnapprovedVmCpuShape,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "unsupported_cpu_shape",
            "message": error.to_string(),
            "cpu": error.cpu_limit,
            "vm_vcpus": error.vm_vcpus,
            "approved_vm_vcpus": error.approved_vm_vcpus,
            "max_cpu": format!("{}m", error.max_cpu_inclusive_millis),
        })),
    )
}

pub(crate) async fn enforce_authoritative_entitlement(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: Uuid,
    resources: &AppResources,
    creating_app: bool,
    fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims,
) -> Result<crate::entitlements::AuthoritativeEntitlement, (StatusCode, Json<serde_json::Value>)> {
    let authority = crate::entitlements::authoritative_entitlement_in_tx(tx, org_id)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    if !authority.decision.deploy_allowed {
        return Err(deploy_blocked_response(
            StatusCode::FORBIDDEN,
            authority
                .decision
                .deploy_block_reason
                .as_deref()
                .unwrap_or("entitlement_blocked"),
            "organization authority does not allow workload mutation".to_string(),
        ));
    }
    let limits = authority.decision.limits.as_ref().ok_or_else(|| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "authoritative entitlement limits are missing",
        )
    })?;
    crate::entitlements::validate_resource_limits(resources, limits)
        .map_err(resource_limit_error_response)?;
    validate_vm_cpu_shape(resources)?;
    // The 32 MiB LUKS2 fresh-format floor (shared with enclava-init's
    // MIN_VOLUME_BYTES), enforced per claim: only sizes that would
    // provision a NEW PVC are checked. Surviving sub-floor claims are
    // grandfathered (they activate fine) — callers derive the flags from
    // actual PVC evidence, never from render markers.
    for (fresh, field, value) in [
        (
            fresh_volume_claims.app_data,
            "storage",
            resources.app_data_size.as_str(),
        ),
        (
            fresh_volume_claims.tls_data,
            "tls_storage",
            resources.tls_data_size.as_str(),
        ),
    ] {
        if fresh {
            enclava_engine::validate::validate_persistent_volume_size_for_fresh_provisioning(
                field, value,
            )
            .map_err(|message| json_error(StatusCode::BAD_REQUEST, message))?;
        }
    }
    if creating_app {
        let app_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE org_id = $1")
            .bind(org_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
        if app_count >= limits.max_apps as i64 {
            return Err(deploy_blocked_response(
                StatusCode::FORBIDDEN,
                "entitlement_app_limit",
                format!(
                    "organization allows max {} apps and already has {app_count}",
                    limits.max_apps
                ),
            ));
        }
    }
    Ok(authority)
}

/// Which of the app's persistent-volume claims a sub-floor size would
/// provision FRESH — derived from POSITIVE initialization evidence, not
/// claim existence or render markers. `manifest_hash`/`observing_since`
/// only ever proved the StatefulSet was WRITTEN, and a surviving PVC alone
/// only ever proved the object exists: a bound-but-unformatted claim must
/// still be refused below the floor. Live Kubernetes state is the only
/// admissible evidence: the exact ordinal-0 pod non-terminating, Ready,
/// mounting the exact claim, and created in a later whole second than it.
/// Deployment history is deliberately NOT consulted — independent database
/// and Kubernetes clocks cannot order a row against a claim, and a
/// password-timeout redeploy can publish healthy without opening storage.
/// Conservative availability cost: an initialized legacy sub-floor claim
/// with no live proof is refused until the workload regains live readiness.
///
/// Sizes at/above the floor and grammar-invalid values (rejected by
/// `validate_resource_limits` upstream) short-circuit without any lookup —
/// no Kubernetes I/O at all. The workload name is `app.name` — the same
/// field `build_confidential_app_from_rows` renders into the StatefulSet —
/// and the namespace is `app.namespace`. Fails closed: an unproven legacy
/// claim keeps the floor (a refusal, never a destructive recovery), and
/// lookup errors abort the request rather than granting the waiver.
pub(crate) async fn fresh_volume_claims(
    client: &kube::Client,
    app: &App,
    resources: &AppResources,
) -> Result<enclava_engine::apply::orchestrator::FreshVolumeClaims, crate::deploy::DeployError> {
    let claims_to_check = enclava_engine::apply::orchestrator::FreshVolumeClaims {
        app_data: enclava_engine::validate::is_sub_floor_volume_size(&resources.app_data_size),
        tls_data: enclava_engine::validate::is_sub_floor_volume_size(&resources.tls_data_size),
    };
    if !claims_to_check.app_data && !claims_to_check.tls_data {
        return Ok(enclava_engine::apply::orchestrator::FreshVolumeClaims::NONE);
    }
    let engine = enclava_engine::apply::engine::ApplyEngine::new(
        client.clone(),
        enclava_engine::apply::types::ApplyConfig::default(),
    );
    enclava_engine::apply::orchestrator::inspect_fresh_volume_claims(
        &engine,
        &app.namespace,
        &app.name,
        claims_to_check,
    )
    .await
    .map_err(crate::deploy::DeployError::Apply)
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

/// Parse the signing service's typed guest-pull group error body
/// (contract v1, policy-templates#23): "<code>: missing pod supplemental
/// groups [a, b]". Returns the code and the missing groups.
pub(crate) fn parse_guest_pull_groups_error_body(body: &str) -> Option<(&'static str, Vec<i64>)> {
    let code = if body.starts_with("genpolicy_guest_pull_groups_required") {
        "genpolicy_guest_pull_groups_required"
    } else if body.starts_with("pod_supplemental_groups_insufficient") {
        "pod_supplemental_groups_insufficient"
    } else {
        return None;
    };
    let open = body.rfind('[')?;
    let close = body[open..].find(']')? + open;
    let groups = body[open + 1..close]
        .split(',')
        .map(|entry| entry.trim())
        .map(str::parse::<i64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if groups.is_empty() {
        return None;
    }
    Some((code, groups))
}

pub(crate) fn signing_error_response(
    error: crate::signing_service::SigningServiceError,
    operation_id: Option<&str>,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::signing_service::SigningServiceError;

    let (status, code) = match &error {
        SigningServiceError::PartialBlobs | SigningServiceError::ArtifactWithoutBlobs => {
            (StatusCode::BAD_REQUEST, "signed_artifacts_incomplete")
        }
        SigningServiceError::Blob(_) => (StatusCode::BAD_REQUEST, "signed_artifact_invalid"),
        SigningServiceError::Mismatch(_) => (StatusCode::BAD_REQUEST, "signed_artifact_mismatch"),
        SigningServiceError::AuthorityStatus(_) => {
            (StatusCode::BAD_GATEWAY, "signing_authority_status_invalid")
        }
        SigningServiceError::InvalidSignature => {
            (StatusCode::BAD_REQUEST, "signed_artifact_signature_invalid")
        }
        SigningServiceError::Upstream { status, body } => {
            // Contract v1 (policy-templates#23): the signing service's
            // typed guest-pull group failures arrive as 4xx plain-text
            // bodies ("genpolicy_guest_pull_groups_required: missing pod
            // supplemental groups [27]" or the insufficient-declared
            // variant). Map them to a structured 4xx carrying the missing
            // groups so the CLI can surface the remediation instead of a
            // blanket signing_service_unavailable.
            if let Some((code, groups)) = parse_guest_pull_groups_error_body(body) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": code,
                        "missing_pod_supplemental_groups": groups,
                    })),
                );
            }
            let _ = status;
            (StatusCode::BAD_GATEWAY, "signing_service_unavailable")
        }
        SigningServiceError::Http(_) => (StatusCode::BAD_GATEWAY, "signing_service_unavailable"),
        SigningServiceError::InvalidUrl(_) | SigningServiceError::InvalidTimeout(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "signing_service_configuration_invalid",
        ),
        SigningServiceError::Db(_) => (StatusCode::INTERNAL_SERVER_ERROR, "database_error"),
        SigningServiceError::Serde(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "signed_artifact_invalid")
        }
    };

    // On the idempotent routes a 5xx here is masked by the idempotency
    // layer into 409 idempotency_recovery_required with nothing else on
    // the wire — the plain-deploy 409 outage on dev (2026-11-25) spent
    // hours on exactly that blind spot. (Non-idempotent callers, e.g.
    // the hosted policy preflight, surface the 5xx directly.) Log the
    // code plus the error's Display (for Upstream it carries the
    // service's status and refusal body) so the real cause is reachable
    // from the api log. The typed guest-pull 4xx above is NOT masked and
    // stays unlogged.
    if status.is_server_error() {
        // cap#426 follow-up: carry the operation id so each refusal can be
        // matched to the idempotency receipt a masked 5xx becomes (the
        // internal wrapper's ERROR line names the same id). Non-idempotent
        // callers log the stable `none` instead of omitting the field, so
        // the line's shape never depends on the caller.
        tracing::warn!(
            code = code,
            operation_id = operation_id.unwrap_or("none"),
            error = %error,
            "signed-policy resolution failed with a server error; idempotent routes mask this as 409 idempotency_recovery_required"
        );
    }

    // Field diagnostics are server-authored (a field name, or a hash-mismatch
    // sentence over public cc_init_data measurements). Direct clients surface
    // `detail`; the hosted proxy drops it, so the CLI also carries a remedy
    // for the bare `signed_artifact_mismatch` code.
    let detail = match &error {
        SigningServiceError::Mismatch(field) => Some(bounded_signing_detail(field)),
        _ => None,
    };
    let mut body = serde_json::json!({"error": code});
    if let Some(detail) = detail {
        body["detail"] = serde_json::json!(detail);
    }
    (status, Json(body))
}

pub(crate) fn bounded_signing_detail(field: &str) -> String {
    // Spool/seal diagnostics append the hash sentence. 1024 covers both
    // 64-byte hashes plus the remedy without truncating the actionable part.
    const MAX: usize = 1024;
    let field = field.trim();
    if field.len() <= MAX {
        return field.to_string();
    }
    let mut end = MAX;
    while !field.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &field[..end])
}

pub(crate) fn customer_signed_deploy_required(
    attestation: Option<&enclava_engine::types::AttestationConfig>,
    signing_service_configured: bool,
) -> bool {
    signing_service_configured
        || attestation
            .map(|cfg| {
                cfg.trustee_policy_read_available
                    || cfg.signing_service_pubkey_hex.is_some()
                    || cfg.platform_trustee_policy_pubkey_hex.is_some()
            })
            .unwrap_or(false)
}

pub(crate) fn select_local_signed_artifact_delivery(
    attestation: &mut enclava_engine::types::AttestationConfig,
) {
    attestation.local_workload_artifacts_json = Some("{}".to_string());
    attestation.local_trustee_policy_json = Some("{}".to_string());
}

/// Acceptance-time gate mirroring the publisher's structural quarantine: a
/// deploy request whose signed artifact's `rego_text` is not Rego (notably
/// an embedded artifact/set JSON) is rejected here, on that deploy, instead
/// of being stored and poisoning the shared published policy body.
fn validate_artifact_rego_is_publishable(
    artifact: &crate::signing_service::SignedPolicyArtifact,
    operation_id: Option<&str>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if crate::kbs::artifact_rego_is_publishable(&artifact.rego_text) {
        return Ok(());
    }
    let error = crate::signing_service::SigningServiceError::Mismatch(format!(
        "signed_policy_artifact.rego_text is not Rego ({} bytes); refusing to store an artifact that would poison the published policy body",
        artifact.rego_text.len(),
    ));
    Err(signing_error_response(error, operation_id))
}

pub(crate) async fn resolve_signed_policy_artifact(
    state: &AppState,
    artifacts: &crate::signing_service::DeploymentSigningArtifacts,
    provided_artifact: Option<String>,
    signing_service_pubkey_hex: Option<&str>,
    log_encryption: Option<LogEncryptionConfig>,
    operation_id: Option<&str>,
) -> Result<crate::signing_service::SignedPolicyArtifact, (StatusCode, Json<serde_json::Value>)> {
    use crate::signing_service::validate_proof_bundle_budget;
    artifacts
        .validate_customer_authority(&state.db)
        .await
        .map_err(|e| signing_error_response(e, operation_id))?;
    // Policy artifacts are produced by the off-cluster signing service, so
    // its key is the acceptance authority (a /sign response signed with any
    // other key must be rejected here). The dedicated trustee policy key
    // (cap#118) is pinned separately in signed cc_init_data for the in-TEE
    // authority; it must not be loaded into the signing service.
    let policy_authority_pubkey_hex = signing_service_pubkey_hex.ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "platform signing-service pubkey required for signed_policy_artifact verification"
        })),
    ))?;
    let signing_service = state.signing_service.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "canonical policy validation requires the platform signing service"
        })),
    ))?;

    // The hosted preflight carries no CLI capability signal (the CLI
    // broker route is the discovery entrypoint), so it requests the
    // legacy generation: a guest-pull group failure surfaces the typed
    // structured error through signing_error_response.
    let generated = signing_service
        .agent_policy(&crate::signing_service::AgentPolicyRequest {
            descriptor: artifacts.descriptor.clone(),
            log_encryption: log_encryption.clone(),
            supports_pod_supplemental_groups: false,
        })
        .await
        .map_err(|e| signing_error_response(e, operation_id))?;

    if let Some(provided_artifact) = provided_artifact {
        let mut artifact =
            crate::signing_service::decode_optional_policy_artifact(Some(provided_artifact))
                .map_err(|e| signing_error_response(e, operation_id))?
                .ok_or_else(|| {
                    signing_error_response(
                        crate::signing_service::SigningServiceError::ArtifactWithoutBlobs,
                        operation_id,
                    )
                })?;
        match artifacts.validate_signed_artifact(&artifact, policy_authority_pubkey_hex) {
            Ok(()) => {
                validate_artifact_rego_is_publishable(&artifact, operation_id)?;
                artifacts
                    .validate_canonical_agent_policy(&artifact, &generated)
                    .map_err(|e| signing_error_response(e, operation_id))?;
                artifacts
                    .attach_customer_authority(&mut artifact)
                    .map_err(|e| signing_error_response(e, operation_id))?;
                validate_proof_bundle_budget(artifacts, &artifact)
                    .map_err(|e| signing_error_response(e, operation_id))?;
                return Ok(artifact);
            }
            // The artifact did not verify (customer-key-signed CLI
            // artifacts never verify against the platform key); the
            // platform /sign call below re-runs. This used to be silent
            // — the plain-deploy 409 outage on dev (2026-11-25) needed
            // this fork visible to diagnose.
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "provided signed_policy_artifact did not verify; falling back to the platform signing service"
                );
            }
        }
    }

    let mut artifact = signing_service
        .sign(&artifacts.sign_request(log_encryption))
        .await
        .map_err(|e| signing_error_response(e, operation_id))?;
    artifacts
        .validate_signed_artifact(&artifact, policy_authority_pubkey_hex)
        .map_err(|e| signing_error_response(e, operation_id))?;
    validate_artifact_rego_is_publishable(&artifact, operation_id)?;
    artifacts
        .validate_canonical_agent_policy(&artifact, &generated)
        .map_err(|e| signing_error_response(e, operation_id))?;
    artifacts
        .attach_customer_authority(&mut artifact)
        .map_err(|e| signing_error_response(e, operation_id))?;
    validate_proof_bundle_budget(artifacts, &artifact)
        .map_err(|e| signing_error_response(e, operation_id))?;
    Ok(artifact)
}

/// Pick the right cosign `VerificationPolicy` for a stored signer identity.
///
/// GitHub Actions OIDC subjects are URLs that contain `@` after the workflow
/// path (e.g. `https://github.com/me/repo/.github/workflows/build.yml@refs/heads/main`),
/// so the URL prefix must be checked before the `@`-as-email heuristic.
fn classify_signer_identity(subject: &str, issuer: &str) -> crate::cosign::VerificationPolicy {
    if subject.starts_with("https://") || subject.starts_with("http://") {
        crate::cosign::VerificationPolicy::FulcioUrlIdentity {
            fulcio_subject_url: subject.to_string(),
            fulcio_issuer: issuer.to_string(),
        }
    } else if subject.contains('@') {
        crate::cosign::VerificationPolicy::FulcioEmailIdentity {
            email: subject.to_string(),
            fulcio_issuer: issuer.to_string(),
        }
    } else {
        crate::cosign::VerificationPolicy::FulcioUrlIdentity {
            fulcio_subject_url: subject.to_string(),
            fulcio_issuer: issuer.to_string(),
        }
    }
}

#[cfg(test)]
#[path = "deployments/tests/classifier.rs"]
mod classifier_tests;

#[cfg(test)]
#[path = "deployments/tests/signing_errors.rs"]
mod signing_error_logging_tests;

fn validate_workload_security_profile(
    value: Option<&str>,
) -> Result<WorkloadSecurityProfile, (StatusCode, Json<serde_json::Value>)> {
    value
        .unwrap_or("restricted")
        .parse::<WorkloadSecurityProfile>()
        .map_err(|error| json_error(StatusCode::BAD_REQUEST, error))
}

pub(crate) fn signed_descriptor_profile(
    descriptor: &enclava_common::descriptor::DeploymentDescriptor,
) -> Option<WorkloadSecurityProfile> {
    let sec = &descriptor.oci_runtime_spec.security_context;
    let caps = &descriptor.oci_runtime_spec.capabilities;
    let drops_all = caps.drop.iter().any(|cap| cap.eq_ignore_ascii_case("ALL"));
    let legacy_unset_security = sec.run_as_user == 0
        && sec.run_as_group == 0
        && !sec.read_only_root_fs
        && !sec.allow_privilege_escalation
        && !sec.privileged
        && caps.add.is_empty()
        && caps.drop.is_empty();
    let restricted = sec.run_as_user == 10001
        && sec.run_as_group == 10001
        && sec.read_only_root_fs
        && !sec.allow_privilege_escalation
        && !sec.privileged
        && drops_all
        && caps.add.is_empty();
    if legacy_unset_security || restricted {
        return Some(WorkloadSecurityProfile::Restricted);
    }

    let relay = sec.run_as_user == 0
        && sec.run_as_group == 0
        && sec.read_only_root_fs
        && !sec.allow_privilege_escalation
        && !sec.privileged
        && drops_all
        && caps.add.len() == PLATFORM_MANAGED_SSH_RELAY_CAPS.len()
        && PLATFORM_MANAGED_SSH_RELAY_CAPS.iter().all(|required| {
            caps.add
                .iter()
                .any(|cap| cap.eq_ignore_ascii_case(required))
        });
    if relay {
        return Some(WorkloadSecurityProfile::PlatformManagedSshRelay);
    }

    let rootful_sudo = sec.run_as_user == 0
        && sec.run_as_group == 0
        && !sec.read_only_root_fs
        && sec.allow_privilege_escalation
        && !sec.privileged
        && drops_all
        && caps.add.len() == ROOTFUL_SUDO_CAPS.len()
        && ROOTFUL_SUDO_CAPS.iter().all(|required| {
            caps.add
                .iter()
                .any(|cap| cap.eq_ignore_ascii_case(required))
        });
    if rootful_sudo {
        Some(WorkloadSecurityProfile::RootfulSudo)
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
pub struct DeployRequest {
    pub image: String,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub resources: Option<DeployResources>,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub source_provider: Option<SourceProvider>,
    #[serde(default)]
    pub source_repository: Option<String>,
    #[serde(default)]
    pub customer_descriptor_blob: Option<String>,
    #[serde(default)]
    pub org_keyring_blob: Option<String>,
    #[serde(default)]
    pub signed_policy_artifact: Option<String>,
    #[serde(default)]
    pub workload_security_profile: Option<String>,
    #[serde(default)]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// When set on a redeploy of an app that already has a TEE domain, DNS
    /// setup and the workload roll wait until customer config is released.
    #[serde(default)]
    pub customer_config_roll_hold_seconds: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DeployResources {
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub storage: Option<String>,
    /// Absent must serialize identically to pre-field requests: the field is
    /// skipped so retried deployments still match their persisted snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_storage: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RollbackRequest {
    #[serde(default)]
    pub deployment_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct AgentPolicyRequest {
    pub descriptor: enclava_common::descriptor::DeploymentDescriptor,
    #[serde(default)]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// Contract v1 (policy-templates#23): the caller understands the
    /// pod_supplemental_groups response field and will merge + re-call.
    /// Absent on older CLIs (serde default false).
    #[serde(default)]
    pub supports_pod_supplemental_groups: bool,
    /// The caller signs whatever RuntimeClass this API answers: when the
    /// draft descriptor names another class than the app's recipe prefers,
    /// it gets `expected_runtime_class` back instead of a policy, sets it
    /// and calls again. Absent on older CLIs (serde default false), which
    /// are held to the class they drafted.
    #[serde(default)]
    pub supports_runtime_class_resolution: bool,
}

/// The preflight's answer. One of two shapes:
///
/// - a policy: the three `agent_policy`/`genpolicy` fields, as always. When
///   recipes are on and the caller supports class resolution it also echoes
///   the class and recipe the policy was generated for.
/// - a class: only `expected_runtime_class` and `workload_recipe`, sent to a
///   caller that supports class resolution and drafted another class. The
///   signing service was not called.
///
/// With recipes off, and for every caller that does not announce class
/// resolution, the serialized answer is the policy shape without the two
/// new fields, byte for byte as before.
#[derive(Debug, Serialize)]
pub struct AgentPolicyResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_policy_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_policy_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genpolicy_version_pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// Contract v1 (policy-templates#23): the effective pod-level
    /// supplemental groups when the signing service ran the guest-pull
    /// discovery. The CLI merges this into the descriptor and re-calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_supplemental_groups: Option<Vec<i64>>,
    /// The RuntimeClass the descriptor must name for this app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_runtime_class: Option<String>,
    /// The app's recipe behind that class: `standard` or `tuned`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_recipe: Option<String>,
}

fn validate_log_encryption_config(
    value: Option<LogEncryptionConfig>,
) -> Result<Option<LogEncryptionConfig>, (StatusCode, Json<serde_json::Value>)> {
    let Some(config) = value else {
        return Ok(None);
    };
    if config.algorithm != LOG_ENCRYPTION_ALGORITHM_X25519_HPKE_V1 {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "unsupported log_encryption.algorithm",
        ));
    }
    if config.key_id.trim().is_empty()
        || config.key_id.len() > 128
        || !config
            .key_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid log_encryption.key_id",
        ));
    }
    let public_key = URL_SAFE_NO_PAD
        .decode(config.public_key_base64url.as_bytes())
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "invalid log_encryption.public_key"))?;
    if public_key.len() != 32 {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid log_encryption.public_key length",
        ));
    }
    let expected_hash = public_key_sha256(&public_key);
    if config.public_key_sha256 != expected_hash {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "log_encryption.public_key_sha256 mismatch",
        ));
    }
    Ok(Some(config))
}

#[derive(Debug, Serialize)]
pub struct RollbackResponse {
    pub deployment_id: Uuid,
    pub rolled_back_to: Uuid,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct DeploymentResponse {
    pub deployment_id: Uuid,
    pub app_id: Uuid,
    pub app_domain: String,
    pub trigger: String,
    pub status: String,
    pub image_digest: Option<String>,
    pub cosign_verified: bool,
    pub error_message: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

const PUBLIC_DEPLOYMENT_ERROR_MESSAGE: &str = "deployment_error";

/// Bounded failure classifications that may cross the API boundary verbatim.
/// These are `&'static str` codes produced by `DeploymentJobError::code`,
/// `DeployError::public_code`, `ApplyError::public_code`, and the fixed
/// setup/apply constants — never free-form backend or runtime plaintext.
/// Anything not in this list is redacted to `deployment_error`.
///
/// The pull-secret pair is admitted in lockstep with the 0087 CHECK so a
/// stored row is not redacted; they are not written today
/// (`pull_secret_reconcile_deferred` is a non-terminal requeue and
/// `pull_secret_delete_conflict` is published as `deployment_apply_failed`).
const PUBLIC_DEPLOYMENT_ERROR_CODES: &[&str] = &[
    // control-plane codes
    crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR,
    crate::deployment_jobs::CUSTOMER_CONFIG_HOLD_EXPIRED,
    crate::deployment_jobs::DEPLOYMENT_SETUP_FAILED_MESSAGE,
    "deployment_apply_failed",
    "deployment_rollout_failed",
    "deployment_authority_changed",
    "deployment_validation_error",
    // provider/engine codes (ApplyError::public_code)
    "kubernetes_api_error",
    "provider_write_timeout",
    "invalid_mutation_generation",
    "invalid_live_mutation_generation",
    "stale_mutation_generation",
    "provider_generation_not_applied",
    // engine codes inherited from main's P2 evidence work (0075): both are
    // bounded ApplyError classifications and must pass through verbatim
    "creation_evidence_lost",
    "missing_resource_identity",
    "resource_not_found",
    "resource_vanished",
    "mutation_conflict_exhausted",
    "namespace_not_ready",
    "rollout_timeout",
    "rollout_failed",
    "cleanup_failed",
    "manifest_generation_error",
    "serialization_error",
    // deploy-level codes (DeployError::public_code)
    "database_error",
    "no_containers",
    "image_parse_error",
    "image_digest_required",
    "deploy_runtime_not_configured",
    "kbs_policy_error",
    "signed_policy_budget_exceeded",
    "app_not_deployed",
    "edge_route_error",
    "mutation_fence_error",
    // job-level codes (DeploymentJobError::code)
    "dns_setup_error",
    "invalid_job_payload",
    "unsupported_job_payload_version",
    "artifact_invalid",
    // #377/#392: the apply job's cc_init_data render validation publishes
    // under the sync deploy path's mismatch code so the pre-claim skew is
    // named on the durable surface too (admitted with the 0093 CHECK)
    "signed_artifact_mismatch",
    "lease_lost",
    "apply_limiter_closed",
    "side_effect_admission_closed",
    // preflight volume-evidence code (main): requeue-only today, listed so
    // the widening invariant holds if it ever terminalizes
    "volume_evidence_unavailable",
    // DNS setup codes
    "dns_not_configured",
    "dns_outside_managed_zone",
    "dns_hostname_in_use",
    "dns_provider_error",
    "dns_transport_error",
    // mutation-lease codes
    "app_mutation_busy",
    "app_mutation_lease_lost",
    "app_mutation_unavailable",
    // pull-secret codes (see the 0087 CHECK note above)
    crate::deployment_jobs::DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE,
    "pull_secret_reconcile_deferred",
    "pull_secret_delete_conflict",
];

/// Project a stored deployment error across an API boundary without exposing
/// arbitrary backend, runtime, or workload-controlled plaintext. Bounded
/// classification codes pass through verbatim so operators and users can see
/// *why* a deployment failed (#18); unknown strings are redacted.
pub(crate) fn public_deployment_error_message(error_message: Option<&str>) -> Option<String> {
    error_message.map(|error_message| {
        if PUBLIC_DEPLOYMENT_ERROR_CODES.contains(&error_message) {
            error_message.to_string()
        } else {
            PUBLIC_DEPLOYMENT_ERROR_MESSAGE.to_string()
        }
    })
}

impl DeploymentResponse {
    fn from_deployment(d: Deployment, app: &App) -> Self {
        let app_domain = app
            .custom_domain
            .clone()
            .unwrap_or_else(|| app.domain.clone());
        Self {
            deployment_id: d.id,
            app_id: d.app_id,
            app_domain,
            trigger: format!("{:?}", d.trigger).to_lowercase(),
            status: format!("{:?}", d.status).to_lowercase(),
            image_digest: d.image_digest,
            cosign_verified: d.cosign_verified,
            error_message: public_deployment_error_message(d.error_message.as_deref()),
            created_at: d.created_at,
            completed_at: d.completed_at,
        }
    }
}

mod generic;
pub(crate) use generic::create_generic_deployment_inner;
pub(crate) use generic::generic_config_token_for_issuance;
use generic::json_error;
pub use generic::{
    GenericConfigTokenResponse, GenericDeploymentApp, GenericDeploymentRequest,
    GenericDeploymentResponse, GenericDeploymentSecurity, GenericDeploymentSigning,
    GenericDeploymentSource, GenericDeploymentWorkload, create_generic_deployment,
    generate_agent_policy, generic_config_token, get_generic_deployment,
};
#[cfg(test)]
use generic::{ensure_idempotent_retry_matches, validate_external_id};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMutation {
    None,
    UpdateGenericMetadata,
    Insert,
}

pub(crate) fn runtime_reapply_status_error(
    status: crate::models::AppStatus,
) -> Option<&'static str> {
    match status {
        crate::models::AppStatus::Deleting => Some("app deletion is in progress"),
        crate::models::AppStatus::Stopped => Some("start the stopped app before deploying"),
        _ => None,
    }
}

fn deployment_setup_incomplete(deployment: &Deployment) -> bool {
    matches!(
        deployment
            .spec_snapshot
            .get(DEPLOYMENT_SETUP_STATE)
            .and_then(serde_json::Value::as_str),
        Some(DEPLOYMENT_SETUP_DNS_PENDING | DEPLOYMENT_SETUP_CLEANUP_PENDING)
    )
}

async fn app_has_incomplete_deployment_setup(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM deployments AS deployment
              WHERE deployment.app_id = $1
                AND deployment.spec_snapshot ->> 'setup_state'
                    IN ('dns_pending', 'cleanup_pending')
                AND NOT EXISTS (
                    SELECT 1
                      FROM deployment_apply_jobs AS job
                     WHERE job.deployment_id = deployment.id
                       AND job.customer_config_hold
                       AND job.customer_config_released_at IS NULL
                )
         )",
    )
    .bind(app_id)
    .fetch_one(&mut **tx)
    .await
}

/// True while an earlier deployment of this app still reports healthy — the
/// same evidence the KBS selector uses to retain a failed app's workload
/// authority. Held deployments stay `pending`, so an unreleased hold never
/// counts as live evidence, and a lost-response retry sees the same
/// deployments the first request saw. A failed app that never produced a
/// healthy deployment has no TEE to receive customer config.
async fn app_has_prior_healthy_deployment(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM deployments
              WHERE app_id = $1
                AND status = 'healthy'
         )",
    )
    .bind(app_id)
    .fetch_one(&mut **tx)
    .await
}

/// Keep recent terminal applies as conservative SQL evidence; after this
/// window the live Kubernetes probe still has to prove convergence.
fn terminal_rollout_settling_window() -> std::time::Duration {
    enclava_engine::apply::types::ApplyConfig::default().rollout_timeout
}

/// SQL interval literal for the settling window, bound as text and cast by
/// the query (`$2::interval`), matching the repo's other interval binds.
fn terminal_rollout_settling_window_sql() -> String {
    format!("{} seconds", terminal_rollout_settling_window().as_secs())
}

/// True while an earlier rollout is still in flight: supersession
/// terminalizes the job and deployment rows in SQL but cannot cancel an
/// apply already running against the cluster, so a `watching` (or
/// `pending`/`applying`) rollout may still replace or boot the TEE a held
/// redeploy is trying to write customer config into. Callers must run this
/// *before* `supersede_incomplete_deployments`, which rewrites exactly
/// these statuses to `failed`. A frozen hold has no controller rollout;
/// the shared supersession guard separately protects its config delivery.
///
/// A rollout that *terminalized on failure* (timeout or engine error) is
/// equally capable of replacing the TEE — its Kubernetes Deployment was
/// already applied and the controller keeps converging toward it — so the
/// most recent cluster-applied generation counts as in-flight for the
/// settling window above.
///
/// "Cluster-applied" is proven by ONE authoritative persisted signal: the
/// deployment's generation reached the Kubernetes workload apply (the
/// StatefulSet write). `apply_committed_at` (stamped as that write is
/// entered) is
/// that proof, with `observing_since` (0047, set at the `watching`
/// transition for rows that reached observation) accepted as its legacy
/// equivalent. The stamp is deliberately conservative: it does not depend
/// on the client observing the provider response, so an apply whose
/// response was lost to a timeout or connection error after Kubernetes
/// accepted the request still counts. `manifest_hash` is deliberately NOT
/// proof of apply: it is stored at the `'applying'` transition — before
/// KBS reconciliation and before the provider write — so a newer attempt
/// that failed before the provider call carries a hash without having
/// changed the cluster's desired state, and must not suppress the older
/// rollout's settling guard.
///
/// Post-apply failures and supersession rewrites count too: any terminal
/// row that reached the provider (`deployment_apply_failed` after the SSA
/// apply, `deployment_rollout_failed` timeouts, `deployment_superseded`
/// rewrites of watching/applying rows) leaves the same converging
/// controller behind, so the marker -- not the error class -- is the
/// settling evidence. Rows that never reached the cluster carry no
/// `apply_committed_at`/`observing_since` and are excluded.
async fn app_has_rollout_in_flight(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1
               FROM deployments AS deployment
              WHERE deployment.app_id = $1
                AND deployment.status IN ('pending', 'applying', 'watching')
                AND NOT EXISTS (
                    SELECT 1
                      FROM deployment_apply_jobs AS job
                     WHERE job.deployment_id = deployment.id
                       AND job.customer_config_hold
                       AND job.customer_config_released_at IS NULL
                )
         )
         OR EXISTS (
             SELECT 1
               FROM deployments AS failed_rollout
              WHERE failed_rollout.app_id = $1
                AND failed_rollout.status = 'failed'
                -- Any terminal error class is settling evidence as long as
                -- the generation reached the Kubernetes apply stage:
                -- rollout/apply timeouts, post-apply step failures (backend
                -- resolution or `ensure_haproxy_routes` after the SSA
                -- apply), and supersession rewrites
                -- ('deployment_superseded') alike leave a controller that
                -- SQL cannot cancel still converging toward the applied
                -- spec. Rows that failed before the Kubernetes apply carry
                -- no marker and changed nothing in-cluster.
                AND (
                    failed_rollout.apply_committed_at IS NOT NULL
                    OR failed_rollout.observing_since IS NOT NULL
                )
                AND failed_rollout.completed_at
                    > clock_timestamp() - $2::interval
                -- Only the newest cluster-applied generation's controller
                -- still acts; a later apply that actually reached the
                -- cluster superseded this one's desired state.
                AND NOT EXISTS (
                    SELECT 1
                      FROM deployments AS newer
                     WHERE newer.app_id = $1
                       AND (
                           newer.apply_committed_at IS NOT NULL
                           OR newer.observing_since IS NOT NULL
                       )
                       AND newer.created_at > failed_rollout.created_at
                )
         )",
    )
    .bind(app_id)
    .bind(terminal_rollout_settling_window_sql())
    .fetch_one(&mut **tx)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_accepted_apply_payload(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
    attestation_config: Option<enclava_engine::types::AttestationConfig>,
    api_signing_pubkey: String,
    api_url: String,
    artifact_deployment_id: Option<Uuid>,
    artifact_descriptor_core_hash: Option<[u8; 32]>,
    log_encryption: Option<LogEncryptionConfig>,
    delete_app_on_setup_failure: bool,
    render: Option<enclava_engine::manifest::shape::RenderInputs>,
) -> Result<DeploymentApplyJobPayload, sqlx::Error> {
    let accepted_app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&mut **tx)
        .await?;
    let accepted_containers: Vec<AppContainer> = sqlx::query_as(
        "SELECT * FROM app_containers WHERE app_id = $1 ORDER BY is_primary DESC, id",
    )
    .bind(app_id)
    .fetch_all(&mut **tx)
    .await?;
    let accepted_resources: AppResources =
        sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(&mut **tx)
            .await?;
    Ok(DeploymentApplyJobPayload::new(
        accepted_app,
        crate::deploy::DeploymentApplySnapshot::new(accepted_containers, accepted_resources)
            .with_render(render),
        attestation_config,
        api_signing_pubkey,
        api_url,
        artifact_deployment_id,
        artifact_descriptor_core_hash,
        log_encryption,
        delete_app_on_setup_failure,
    ))
}

async fn insert_transaction_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: Uuid,
    app_id: Uuid,
    user_id: Uuid,
    action: &str,
    detail: serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_log (org_id, app_id, user_id, action, detail)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(org_id)
    .bind(app_id)
    .bind(user_id)
    .bind(action)
    .bind(detail)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// POST /apps/{name}/deploy -- deploy or update an app.
pub async fn deploy(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<DeployRequest>,
) -> Result<(StatusCode, Json<DeploymentResponse>), (StatusCode, Json<serde_json::Value>)> {
    deploy_with_operation_id(auth, state, app_name, body, None).await
}

/// The deploy flow with an explicit operation id: the public route passes
/// `None` (no idempotency lease is in scope), the internal generic route
/// passes its lease's operation id so the signing-refusal WARN can name the
/// receipt a masked 5xx becomes.
pub(crate) async fn deploy_with_operation_id(
    auth: AuthContext,
    state: AppState,
    app_name: String,
    body: DeployRequest,
    operation_id: Option<&str>,
) -> Result<(StatusCode, Json<DeploymentResponse>), (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;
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

    // The public deploy route has no customer-config release endpoint.
    // Only the internal generic deployment path may arm a roll hold: a
    // requested hold must be rejected here rather than silently dropped,
    // or the caller would believe config-before-roll safety applied.
    if body
        .customer_config_roll_hold_seconds
        .is_some_and(|seconds| seconds > 0)
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "customer_config_roll_hold_seconds requires the internal generic deployment route; this route cannot release the hold",
        ));
    }
    deploy_app_candidate(
        auth,
        state,
        app,
        body,
        AppMutation::None,
        false,
        operation_id,
    )
    .await
}

/// What a route in this module answers: its response, or a status with a
/// JSON error body.
type RouteResult<T> = Result<T, (StatusCode, Json<serde_json::Value>)>;

/// Validate and accept one deployment of `app`.
///
/// The work is [`deploy_app_candidate_unboxed`]. Its future is by far the
/// largest in the API, and every caller used to carry it by value: on the
/// caller's stack while it was built, and inside the caller's own future
/// afterwards. In a debug build that left the route tests a few kilobytes
/// short of the default 2 MiB thread stack. Building and boxing it here
/// hands every caller a pointer instead.
fn deploy_app_candidate<'a>(
    auth: AuthContext,
    state: AppState,
    app: App,
    body: DeployRequest,
    app_mutation: AppMutation,
    honor_customer_config_roll_hold: bool,
    operation_id: Option<&'a str>,
) -> crate::workload_recipe::Boxed<'a, RouteResult<(StatusCode, Json<DeploymentResponse>)>> {
    Box::pin(deploy_app_candidate_unboxed(
        auth,
        state,
        app,
        body,
        app_mutation,
        honor_customer_config_roll_hold,
        operation_id,
    ))
}

async fn deploy_app_candidate_unboxed(
    auth: AuthContext,
    state: AppState,
    app: App,
    body: DeployRequest,
    app_mutation: AppMutation,
    honor_customer_config_roll_hold: bool,
    operation_id: Option<&str>,
) -> Result<(StatusCode, Json<DeploymentResponse>), (StatusCode, Json<serde_json::Value>)> {
    if app.unlock_mode == crate::models::UnlockMode::Auto {
        return Err(crate::routes::apps::auto_unlock_disabled_response());
    }
    if app_mutation != AppMutation::Insert
        && let Some(error) = runtime_reapply_status_error(app.status)
    {
        return Err(json_error(StatusCode::CONFLICT, error));
    }
    let workload_security_profile =
        validate_workload_security_profile(body.workload_security_profile.as_deref())?;
    let log_encryption = validate_log_encryption_config(body.log_encryption.clone())?;
    // One read per request: with the setting unset this deployment takes
    // every legacy branch below, exactly as before recipes existed.
    let recipe_image_bound = state.tuned_recipe_image_bound;

    if let (Some(provider), Some(repository)) =
        (body.source_provider, body.source_repository.as_deref())
    {
        let subject = app.signer_identity_subject.as_deref().ok_or_else(|| {
            json_error(
                StatusCode::BAD_REQUEST,
                "app has no pinned signer identity; set one before deploying",
            )
        })?;
        let issuer = app.signer_identity_issuer.as_deref().ok_or_else(|| {
            json_error(
                StatusCode::BAD_REQUEST,
                "app has no pinned signer identity; set one before deploying",
            )
        })?;
        validate_source_context(provider, repository, &body.image, subject, issuer)
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;
    } else if body.source_provider.is_some() || body.source_repository.is_some() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "source_provider and source_repository must be provided together",
        ));
    }

    let signing_artifacts = crate::signing_service::decode_optional_blobs(
        body.customer_descriptor_blob.clone(),
        body.org_keyring_blob.clone(),
    )
    .map_err(|e| signing_error_response(e, operation_id))?;
    if body.signed_policy_artifact.is_some() && signing_artifacts.is_none() {
        return Err(signing_error_response(
            crate::signing_service::SigningServiceError::ArtifactWithoutBlobs,
            operation_id,
        ));
    }
    if let Some(artifacts) = signing_artifacts.as_ref() {
        // cap#447 review thread 4729741686: a storage destination at or
        // under the reserved /state/.enclava subtree would bind app data
        // over the config store in the workload view, silently dropping
        // stored config delivery. Fail closed at descriptor validation.
        crate::deploy::validate_descriptor_storage_destinations(&artifacts.descriptor)
            .map_err(descriptor_validation_error_response)?;
        let signed_profile = signed_descriptor_profile(&artifacts.descriptor).ok_or_else(|| {
            signing_error_response(
                crate::signing_service::SigningServiceError::Mismatch(
                    "workload_security_profile".into(),
                ),
                operation_id,
            )
        })?;
        if signed_profile != workload_security_profile {
            return Err(signing_error_response(
                crate::signing_service::SigningServiceError::Mismatch(
                    "workload_security_profile".into(),
                ),
                operation_id,
            ));
        }
        // #424 admission: a group-bearing signed descriptor is refused BEFORE
        // the transaction opens (the first write is the app_resources upsert
        // far below), so a rejection leaves the database byte-identical.
        // The worker's execution-time check still fails closed for jobs
        // queued before a configuration change.
        crate::routes::platform::admit_pod_supplemental_groups(
            artifacts.descriptor.pod_supplemental_groups.as_deref(),
            crate::routes::platform::pod_supplemental_groups_supported(),
        )
        .map_err(|admission| admission.refusal())?;
    }
    let signed_required = customer_signed_deploy_required(
        state.attestation.as_ref(),
        state.signing_service.is_some() || state.require_customer_signed_policy_artifact,
    );
    if signed_required && signing_artifacts.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "signed policy deployments require customer_descriptor_blob and org_keyring_blob; use a current enclava CLI to sign the deployment descriptor before deploy"
            })),
        ));
    }

    let image_ref = enclava_common::image::ImageRef::parse(&body.image).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
    })?;

    let image_digest = if image_ref.has_digest() {
        // Digest-pinned references skip the allowlisted registry_client tag
        // resolution, but the registry host still drives the cosign/sigstore
        // egress below — so enforce the same destination policy up front
        // (issue #224): an unallowlisted or private/literal-IP registry
        // must never steer API egress, pinned digest or not.
        let (registry, _) = crate::cosign::parse_image_parts(&body.image).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("invalid image reference: {e}")})),
            )
        })?;
        let base_url = crate::registry::registry_base_url(&registry).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("unsupported registry: {e}")})),
            )
        })?;
        let url = reqwest::Url::parse(&base_url).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("invalid registry URL: {e}")})),
            )
        })?;
        state
            .cosign_egress
            .check_registry_url(&url)
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "registry_destination_not_allowed",
                        "message": e.to_string(),
                    })),
                )
            })?;
        image_ref.digest().to_string()
    } else {
        crate::registry::resolve_image_digest(&state.registry_client, &image_ref)
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(
                        serde_json::json!({"error": format!("failed to resolve image tag: {}", e)}),
                    ),
                )
            })?
    };

    let container_name = body.container_name.as_deref().unwrap_or("web");
    if enclava_common::validate::validate_dns_label(container_name).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_container_name",
                "message": "container_name must be a DNS-safe label ([a-z0-9-], max 63 chars)"
            })),
        ));
    }
    let signed_workload_command = match signing_artifacts.as_ref() {
        Some(artifacts) => {
            crate::deploy::serialize_workload_command(&artifacts.descriptor.oci_runtime_spec.args)
                .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "command serialization error"})),
                )
            })?
        }
        None => None,
    };
    let signed_container_port = signing_artifacts
        .as_ref()
        .and_then(|artifacts| crate::deploy::descriptor_primary_port(&artifacts.descriptor));
    let signed_storage_paths = signing_artifacts
        .as_ref()
        .map(|artifacts| crate::deploy::descriptor_storage_paths(&artifacts.descriptor));

    let mut candidate_containers: Vec<AppContainer> = if app_mutation == AppMutation::Insert {
        Vec::new()
    } else {
        sqlx::query_as("SELECT * FROM app_containers WHERE app_id = $1 ORDER BY is_primary DESC")
            .bind(app.id)
            .fetch_all(&state.db)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "database error"})),
                )
            })?
    };
    let base_resources: AppResources = if app_mutation == AppMutation::Insert {
        AppResources {
            app_id: app.id,
            cpu_limit: "1".to_string(),
            memory_limit: "1Gi".to_string(),
            app_data_size: "5Gi".to_string(),
            tls_data_size: "2Gi".to_string(),
        }
    } else {
        sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
            .bind(app.id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "database error"})),
                )
            })?
    };
    let existing_authority_snapshot = (app_mutation != AppMutation::Insert).then(|| {
        crate::deploy::ExistingAppAuthoritySnapshot::new(
            app.updated_at,
            candidate_containers.clone(),
            base_resources.clone(),
        )
    });
    let mut candidate_resources = base_resources;
    if let Some(resources) = body.resources.as_ref() {
        // Storage sizes render into StatefulSet volumeClaimTemplates, which
        // Kubernetes treats as immutable. Once a workload has been rendered
        // (a live/in-flight deployment, or a failed one that recorded a
        // manifest hash) changing either size would persist a candidate the
        // apply can never converge; refuse before touching anything.
        // Pre-created apps and definitively pre-apply failures can still set
        // their initial sizes.
        if app_mutation != AppMutation::Insert {
            let has_rendered_workload: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM deployments
                     WHERE app_id = $1
                       AND (status <> 'failed'::deploy_status_enum
                            OR manifest_hash IS NOT NULL))",
            )
            .bind(app.id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
            if has_rendered_workload {
                for (field, requested, persisted) in [
                    (
                        "storage",
                        resources.storage.as_deref(),
                        candidate_resources.app_data_size.as_str(),
                    ),
                    (
                        "tls_storage",
                        resources.tls_storage.as_deref(),
                        candidate_resources.tls_data_size.as_str(),
                    ),
                ] {
                    // Compare quantities numerically: "5Gi" and "5120Mi" are
                    // the same immutable claim size, not a resize.
                    let changed = requested.is_some_and(|requested| {
                        !crate::entitlements::binary_quantities_equal(requested, persisted)
                    });
                    if changed {
                        return Err(deploy_blocked_response(
                            StatusCode::CONFLICT,
                            "storage_resize_unsupported",
                            format!(
                                "changing {field} on an existing app would modify the StatefulSet volume claim template, which is immutable; create a new app instead"
                            ),
                        ));
                    }
                }
                // Volumes keep the keyslot they were formatted with, at the
                // app's first rendered deployment. If that one was on the
                // standard shape they may carry the 256-MiB Argon2id keyslot,
                // which the small shape's 128Mi enclava-init cannot open; the
                // keyslot profile is not visible outside the TEE, so the move
                // is refused for every such app, before the serving pod is
                // replaced by one that cannot unlock its storage. An app
                // first rendered on the small shape can change shape freely.
                // The limit comes from that deployment's own snapshot, not
                // from the mutable resource row; a snapshot without the
                // resolved limit predates the small shape.
                let requests_small = resources
                    .memory
                    .as_deref()
                    .is_some_and(crate::shape_admission::is_small_shape);
                // With recipes on the stored recipe answers this instead
                // (a standard app is refused below 512Mi), so the query is
                // not made.
                let downsizes_to_small = recipe_image_bound.is_none() && requests_small && {
                    let first_rendered_limit: Option<Option<String>> = sqlx::query_scalar(
                        "SELECT spec_snapshot->'resolved_resources'->>'memory'
                           FROM deployments
                          WHERE app_id = $1
                            AND (status <> 'failed'::deploy_status_enum
                                 OR manifest_hash IS NOT NULL)
                          ORDER BY created_at ASC, id ASC
                          LIMIT 1",
                    )
                    .bind(app.id)
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
                    first_rendered_limit.is_some_and(|limit| {
                        !limit
                            .as_deref()
                            .is_some_and(crate::shape_admission::is_small_shape)
                    })
                };
                if downsizes_to_small {
                    return Err(deploy_blocked_response(
                        StatusCode::CONFLICT,
                        "small_shape_downsize_unsupported",
                        format!(
                            "this app's storage was provisioned with a memory limit of {} or more; lowering it below that would start its storage sidecar with too little memory to open volumes formatted before the PBKDF2 keyslot; create a new app instead",
                            enclava_engine::manifest::shape::STANDARD_APP_MEMORY_REQUEST
                        ),
                    ));
                }
            }
        }
        if let Some(cpu) = resources.cpu.as_ref() {
            candidate_resources.cpu_limit = cpu.clone();
        }
        if let Some(memory) = resources.memory.as_ref() {
            candidate_resources.memory_limit = memory.clone();
        }
        if let Some(storage) = resources.storage.as_ref() {
            candidate_resources.app_data_size = storage.clone();
        }
        if let Some(tls_storage) = resources.tls_storage.as_ref() {
            candidate_resources.tls_data_size = tls_storage.clone();
        }
    }

    // Fail fast on malformed or over-limit candidate values. Acceptance
    // repeats this check under the entitlement lane against the latest
    // management/entitlement generation.
    // cap#545: the small shape is admitted only where the cluster lists its
    // RuntimeClass, read live here — after the candidate resources are final, before the org read, any signing and any write.
    // The standard shape makes no call.
    //
    // With recipes on, the app's stored recipe decides instead: which class
    // this deployment may be signed for, and whether the cluster and the
    // registry are read at all. Same place, same guarantee: before the org
    // read, any signing and any write.
    let resolved_recipe = match recipe_image_bound {
        None => {
            let admission = crate::shape_admission::admit_shape(
                &state.kube_client,
                &candidate_resources.memory_limit,
            )
            .await;
            if let Some(refusal) = crate::shape_admission::refusal_response(admission) {
                return Err(refusal);
            }
            None
        }
        Some(image_bound_bytes) => Some(
            crate::workload_recipe::decide(crate::workload_recipe::LiveDecision {
                state: &state,
                org_id: auth.org_id,
                app_id: (app_mutation != AppMutation::Insert).then_some(app.id),
                image_bound_bytes: u64::from(image_bound_bytes.get()),
                memory_limit: &candidate_resources.memory_limit,
                profile: workload_security_profile,
                class: match signing_artifacts.as_ref() {
                    Some(artifacts) => crate::workload_recipe::ClassRequest::Fixed(
                        &artifacts.descriptor.expected_runtime_class,
                    ),
                    None => crate::workload_recipe::ClassRequest::Unsigned,
                },
                image_ref: &body.image,
                image_digest: &image_digest,
            })
            .await
            .map_err(|error| match error {
                crate::workload_recipe::DecisionError::Database => {
                    json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
                }
                crate::workload_recipe::DecisionError::AppNotFound => {
                    json_error(StatusCode::NOT_FOUND, "app not found")
                }
                crate::workload_recipe::DecisionError::Refused(refusal) => {
                    crate::workload_recipe::refusal_response(&refusal).unwrap_or_else(|| {
                        // The signed class is not one this app accepts.
                        signing_error_response(
                            crate::signing_service::SigningServiceError::Mismatch(
                                "expected_runtime_class".into(),
                            ),
                            operation_id,
                        )
                    })
                }
            })?,
        ),
    };
    // Where this deployment's pod shape comes from, for every render below.
    let render_source = match resolved_recipe.as_deref() {
        Some((_, resolved)) => crate::deploy::RenderSource::Recorded(&resolved.render),
        None => crate::deploy::RenderSource::Legacy,
    };
    let org: crate::models::Organization =
        sqlx::query_as("SELECT * FROM organizations WHERE id = $1")
            .bind(auth.org_id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    let early_entitlement = crate::entitlements::entitlement_decision_for_org(
        &state.db,
        auth.org_id,
        &org.entitlement_class,
    )
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    if !early_entitlement.deploy_allowed {
        return Err(deploy_blocked_response(
            StatusCode::FORBIDDEN,
            early_entitlement
                .deploy_block_reason
                .as_deref()
                .unwrap_or("entitlement_blocked"),
            "organization authority does not allow deploys".to_string(),
        ));
    }
    let early_limits = early_entitlement.limits.as_ref().ok_or_else(|| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "authoritative entitlement limits are missing",
        )
    })?;
    crate::entitlements::validate_resource_limits(&candidate_resources, early_limits)
        .map_err(resource_limit_error_response)?;
    validate_vm_cpu_shape(&candidate_resources)?;
    if let Some((_, resolved)) = resolved_recipe.as_deref() {
        // The check above judges the class by the memory limit. A resolved
        // render names its class: hold the CPU shape against that one too,
        // so a tuned pod on the measured small class is never exempted with
        // an unmeasured default class.
        enclava_engine::manifest::shape::check_vm_cpu_shape(
            &candidate_resources.cpu_limit,
            &resolved.render.runtime_class,
            enclava_engine::manifest::containers::legacy_bootstrap_enabled(),
        )
        .map_err(vm_cpu_shape_error_response)?;
    }
    let candidate_container = if let Some(container) = candidate_containers
        .iter_mut()
        .find(|row| row.name == container_name)
    {
        container.image_ref = body.image.clone();
        container.image_digest = Some(image_digest.clone());
        if signed_workload_command.is_some() {
            container.command = signed_workload_command.clone();
        }
        if signed_container_port.is_some() {
            container.port = signed_container_port;
        }
        if signed_storage_paths.is_some() {
            container.storage_paths = signed_storage_paths.clone();
        }
        container.workload_security_profile = Some(workload_security_profile.as_str().to_string());
        container.clone()
    } else {
        let container = AppContainer {
            id: Uuid::new_v4(),
            app_id: app.id,
            name: container_name.to_string(),
            image_ref: body.image.clone(),
            image_digest: Some(image_digest.clone()),
            port: signed_container_port,
            command: signed_workload_command.clone(),
            storage_paths: signed_storage_paths.clone(),
            workload_security_profile: Some(workload_security_profile.as_str().to_string()),
            is_primary: true,
        };
        candidate_containers.push(container.clone());
        container
    };

    let deploy_id = signing_artifacts
        .as_ref()
        .map(|artifacts| artifacts.descriptor.deploy_id)
        .unwrap_or_else(Uuid::new_v4);
    let mut signed_policy_artifact = None;
    if let Some(artifacts) = signing_artifacts.as_ref() {
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        artifacts
            .validate_deployment_inputs(
                &app,
                &image_digest,
                &api_signing_pubkey,
                &crate::signing_service::descriptor_platform_binding_for(
                    &state,
                    &render_source
                        .descriptor_runtime_class(&state, &candidate_resources.memory_limit),
                )
                .map_err(|e| signing_error_response(e, operation_id))?,
            )
            .map_err(|e| signing_error_response(e, operation_id))?;
        let attestation = state.attestation.as_ref().ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "signed deployment artifacts require attestation runtime configuration"
            })),
        ))?;
        let signing_service_pubkey_hex = attestation.signing_service_pubkey_hex.as_deref();
        let mut app_spec = crate::deploy::build_confidential_app_from_rows(
            &app,
            deploy_id,
            attestation,
            &api_signing_pubkey,
            &state.api_url,
            &candidate_containers,
            &candidate_resources,
            render_source,
        )
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            )
        })?;
        let binding = artifacts.binding();
        app_spec.workload_artifact_binding = Some(binding.clone());
        app_spec.log_encryption = log_encryption.clone();

        // The descriptor must bind the same RuntimeClass the renderer resolves
        // for this app's shape — refuse descriptors signed for a different
        // class than what the pod will actually run under.
        let resolved_class = enclava_engine::manifest::shape::resolved_runtime_class(&app_spec);
        if artifacts.descriptor.expected_runtime_class != resolved_class {
            return Err(signing_error_response(
                crate::signing_service::SigningServiceError::Mismatch(
                    "expected_runtime_class".into(),
                ),
                operation_id,
            ));
        }

        let signed = resolve_signed_policy_artifact(
            &state,
            artifacts,
            body.signed_policy_artifact.clone(),
            signing_service_pubkey_hex,
            log_encryption.clone(),
            operation_id,
        )
        .await?;
        if let Some((_, resolved)) = resolved_recipe.as_deref()
            && !crate::workload_recipe::policy_covers_render(
                &signed.agent_policy_text,
                &resolved.render,
            )
        {
            return Err(crate::workload_recipe::signing_service_outdated_refusal());
        }
        app_spec.generated_agent_policy = Some(
            artifacts
                .generated_agent_policy(&signed)
                .map_err(|e| signing_error_response(e, operation_id))?,
        );
        select_local_signed_artifact_delivery(&mut app_spec.attestation);
        let (_encoded, cc_init_data_hash) =
            enclava_engine::manifest::cc_init_data::compute_cc_init_data(&app_spec);
        let expected_cc_init_data_hash =
            hex::encode(artifacts.descriptor.expected_cc_init_data_hash);
        // Pre-check only; validate_and_pin_cc_init_data_render below accepts
        // either the modern render (with the log_encryption_json claim) or
        // the legacy pre-claim render, so a mismatch here is NOT yet an
        // error for artifacts signed before the claim existed. Log at debug
        // to avoid flagging every legacy-artifact deploy as a hash failure.
        if expected_cc_init_data_hash != cc_init_data_hash {
            tracing::debug!(
                expected_cc_init_data_hash = %expected_cc_init_data_hash,
                actual_modern_cc_init_data_hash = %cc_init_data_hash,
                namespace = %app_spec.namespace,
                "signed deployment cc_init_data does not match the modern render; trying legacy render"
            );
        }
        // Accept either the modern render (with the log_encryption_json claim)
        // or, for artifacts signed before the claim existed, the legacy render
        // without it; a legacy match pins the app to the legacy byte layout.
        artifacts
            .validate_and_pin_cc_init_data_render(&mut app_spec)
            .map_err(|e| signing_error_response(e, operation_id))?;
        signed_policy_artifact = Some(signed);
    }

    // Signed inputs and their rendered cc-init hash are now validated against
    // the immutable candidate. Only then perform external image verification.
    let policy = match (
        app.signer_identity_subject.as_deref(),
        app.signer_identity_issuer.as_deref(),
    ) {
        (Some(subject), Some(issuer)) if !subject.is_empty() && !issuer.is_empty() => {
            classify_signer_identity(subject, issuer)
        }
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "app has no pinned signer identity; set one before deploying"
                })),
            ));
        }
    };
    // Charge this deploy's registry tunnels to the org, not the shared
    // anonymous bucket, so one tenant cannot occupy the global egress
    // budget (cap#266).
    let egress_principal = crate::egress_proxy::org_egress_principal(&auth.org_id);
    let verified = crate::cosign::verify_image(
        &state.cosign_egress,
        &egress_principal,
        &body.image,
        &image_digest,
        &policy,
    )
    .await
    .map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "cosign_verification_failed"})),
        )
    })?;
    let portable_material = crate::cosign::fetch_portable_verification_material(
        &state.cosign_egress,
        &egress_principal,
        &body.image,
        &image_digest,
        &policy,
    )
    .await
    .map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "portable_verification_material_unavailable"})),
        )
    })?;

    // Legacy .att/.sbom tags are mutable and neither the image signature nor
    // the index-bound portable provenance authenticates these independent
    // manifest responses. Do not persist or surface them as verified-adjacent
    // metadata. The portable provenance is checked separately by the offline
    // verifier; a signed/subject-bound metadata ingestion path is required
    // before these nullable fields can safely be populated again.
    let provenance: Option<serde_json::Value> = None;
    let sbom: Option<serde_json::Value> = None;

    let source_provider = body.source_provider.map(SourceProvider::as_str);
    let spec_snapshot = serde_json::json!({
        "app_name": app.name,
        "namespace": app.namespace,
        "instance_id": app.instance_id,
        "image": body.image,
        "image_digest": &image_digest,
        "container_name": container_name,
        "resources": body.resources,
        "resolved_resources": {
            "cpu": &candidate_resources.cpu_limit,
            "memory": &candidate_resources.memory_limit,
            "storage": &candidate_resources.app_data_size,
            "tls_storage": &candidate_resources.tls_data_size,
        },
        "external_id": &body.external_id,
        "source_provider": source_provider,
        "source_repository": &body.source_repository,
        "signed_descriptor_core_hash": signing_artifacts
            .as_ref()
            .map(|artifacts| hex::encode(artifacts.descriptor_core_hash)),
        "workload_security_profile": workload_security_profile.as_str(),
        "log_encryption": &log_encryption,
        "setup_state": DEPLOYMENT_SETUP_DNS_PENDING,
    });

    // Fresh-volume floor: which sub-floor claims lack positive
    // initialization evidence and would provision FRESH. Derived from live
    // cluster evidence BEFORE opening the acceptance transaction (no kube
    // I/O under the authority lanes, no I/O at all for at/above-floor
    // sizes). App INSERT always validates fresh without a lookup. A
    // concurrent authority change invalidates this estimate, but the
    // candidate tx's lane + authority checks catch that — the apply
    // worker's under-fence reinspection is the backstop either way.
    let fresh_volume_claims = if app_mutation == AppMutation::Insert {
        enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL
    } else {
        fresh_volume_claims(&state.kube_client, &app, &candidate_resources)
            .await
            .map_err(|_| {
                json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "volume provisioning state could not be verified; retry the deployment",
                )
            })?
    };

    // #402 (cap#385-1, D1): classify workload publication BEFORE the
    // authority transaction opens — the probe's kube GET is bounded by
    // WORKLOAD_PUBLICATION_PROBE_TIMEOUT (10 s), and under the old order it
    // held the app deployment lane and the row locks for that whole window
    // on the pool's second connection. The pre-tx app read (the one
    // lock_and_verify_existing_app_authority re-verifies inside the
    // transaction) is the probe's app identity. The error mapping is
    // byte-identical to the old in-tx probe's.
    let probed_publication = crate::deploy::recover_unpublished_workload_spec_for_supersession(
        &state.db,
        &state.kube_client,
        app.id,
        &app.namespace,
        &app.name,
    )
    .await
    .map_err(|error| {
        tracing::warn!(
            app_id = %app.id,
            error = %error,
            "refusing supersession until workload publication can be classified"
        );
        json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "live workload publication could not be verified; retry the deployment",
        )
    })?;

    // No requested app/container state has been persisted before this point.
    // Commit every accepted deployment row and its app/container changes as a
    // single unit so any database error rolls the candidate back completely.
    let mut tx = state.db.begin().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "database error"})),
        )
    })?;
    crate::entitlements::lock_org_entitlement_lane(&mut tx, auth.org_id)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    if signing_artifacts.is_some() {
        crate::signing_service::lock_org_signing_authority_lane(&mut tx, auth.org_id)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    }
    let current_role = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut tx,
        auth.org_id,
        auth.user_id,
    )
    .await?;
    crate::auth::scopes::require_admin_role(current_role)?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app.id)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    // A customer-config roll hold's safety contract is "write config into
    // the live TEE before the roll", so the live workload must be settled
    // before the hold is armed. SQL evidence alone cannot prove the cluster
    // stopped acting on a failed rollout: a terminal row says nothing about
    // a controller still converging toward its already-applied spec past
    // the settling window, and a config write acknowledged into the old TEE
    // cannot detect a replacement that lands afterwards. Probe the live
    // StatefulSet generation (the same convergence criterion rollout
    // observation uses) and refuse the hold while it is still converging.
    // The probe runs INSIDE the app deployment lane: a sample taken before
    // the lane lock could be invalidated by the previous lane holder (an
    // ingress restart that timed out leaves its controller replacing the
    // pod while the lane releases), and the hold must not be armed against
    // that stale sample. Probe failures fail closed like an in-flight
    // rollout: the request is rejected with the retryable conflict instead
    // of arming a hold that cannot be trusted.
    let mut cluster_workload_settled = Some(true);
    if honor_customer_config_roll_hold
        && body
            .customer_config_roll_hold_seconds
            .is_some_and(|seconds| seconds > 0)
        && app_mutation != AppMutation::Insert
        && app
            .tee_domain
            .as_deref()
            .is_some_and(|domain| !domain.trim().is_empty())
    {
        let engine = enclava_engine::apply::engine::ApplyEngine::new(
            state.kube_client.clone(),
            enclava_engine::apply::types::ApplyConfig::default(),
        );
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::deploy::workload_rollout_settled(&engine, &app.namespace, &app.name),
        )
        .await
        {
            Ok(Ok(settled)) => cluster_workload_settled = settled,
            Ok(Err(error)) => {
                tracing::warn!(
                    app_id = %app.id,
                    error = %error,
                    "could not verify live rollout settling; failing the roll hold closed"
                );
                cluster_workload_settled = Some(false);
            }
            Err(elapsed) => {
                tracing::warn!(
                    app_id = %app.id,
                    error = %elapsed,
                    "live rollout settling probe timed out; failing the roll hold closed"
                );
                cluster_workload_settled = Some(false);
            }
        }
    }
    enforce_authoritative_entitlement(
        &mut tx,
        auth.org_id,
        &candidate_resources,
        app_mutation == AppMutation::Insert,
        fresh_volume_claims,
    )
    .await?;
    if let Some(artifacts) = signing_artifacts.as_ref() {
        artifacts
            .validate_customer_authority_in_tx(&mut tx)
            .await
            .map_err(|e| signing_error_response(e, operation_id))?;
        let signed = signed_policy_artifact.as_ref().ok_or_else(|| {
            signing_error_response(
                crate::signing_service::SigningServiceError::ArtifactWithoutBlobs,
                operation_id,
            )
        })?;
        let policy_authority_pubkey_hex = state
            .attestation
            .as_ref()
            .and_then(|config| config.signing_service_pubkey_hex.as_deref())
            .ok_or_else(|| {
                json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "platform signing-service pubkey required for signed deployment verification",
                )
            })?;
        artifacts
            .validate_signed_artifact(signed, policy_authority_pubkey_hex)
            .map_err(|e| signing_error_response(e, operation_id))?;
    }
    if let Some(expected) = existing_authority_snapshot.as_ref()
        && !crate::deploy::lock_and_verify_existing_app_authority(&mut tx, app.id, expected)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
    {
        return Err(json_error(
            StatusCode::CONFLICT,
            "app deployment inputs changed while deployment was validating; retry the deployment",
        ));
    }
    let mut live_app_status = app.status;
    if app_mutation != AppMutation::Insert {
        live_app_status = sqlx::query_scalar("SELECT status FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
        if let Some(error) = runtime_reapply_status_error(live_app_status) {
            return Err(json_error(StatusCode::CONFLICT, error));
        }
        if crate::mutation_leases::desired_state_mutation_in_progress(&mut tx, app.id)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
        {
            return Err(json_error(
                StatusCode::CONFLICT,
                "app mutation already in progress",
            ));
        }
    }
    if app_has_incomplete_deployment_setup(&mut tx, app.id)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
    {
        return Err(json_error(
            StatusCode::CONFLICT,
            "an earlier deployment is still completing setup; retry after setup is reconciled",
        ));
    }

    match app_mutation {
        AppMutation::None => {}
        AppMutation::UpdateGenericMetadata => {
            let result = sqlx::query(
                "UPDATE apps
                    SET source_provider = $1,
                        source_repository = $2,
                        signer_identity_subject = $3,
                        signer_identity_issuer = $4,
                        signer_identity_set_at = COALESCE(signer_identity_set_at, now()),
                        egress_allowlist = $5,
                        egress_mode = $6,
                        updated_at = now()
                  WHERE id = $7
                    AND updated_at = $8",
            )
            .bind(app.source_provider.as_deref())
            .bind(app.source_repository.as_deref())
            .bind(app.signer_identity_subject.as_deref())
            .bind(app.signer_identity_issuer.as_deref())
            .bind(&app.egress_allowlist)
            .bind(&app.egress_mode)
            .bind(app.id)
            .bind(app.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
            if result.rows_affected() != 1 {
                return Err(json_error(
                    StatusCode::CONFLICT,
                    "app metadata changed while deployment was validating; retry the deployment",
                ));
            }
        }
        AppMutation::Insert => {
            let insert = crate::routes::apps::bind_app_insert(&app);
            let insert_result = crate::routes::apps::insert_app_if_owner_seed_fresh(
                &mut tx,
                insert,
                &app.namespace,
                &app.name,
            )
            .await
            .map_err(|error| {
                if error.to_string().contains("duplicate key")
                    || error.to_string().contains("unique")
                {
                    json_error(StatusCode::CONFLICT, "app name already taken in this org")
                } else {
                    json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
                }
            })?;
            if !insert_result {
                return Err(json_error(StatusCode::CONFLICT, "stale_owner_seed"));
            }
            insert_transaction_audit(
                &mut tx,
                auth.org_id,
                app.id,
                auth.user_id,
                "app.create",
                serde_json::json!({
                "name": &app.name,
                "unlock_mode": format!("{:?}", app.unlock_mode).to_lowercase(),
                "egress_allowlist": &app.egress_allowlist.0,
                "egress_mode": &app.egress_mode,
                }),
            )
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
        }
    }

    sqlx::query(
        "INSERT INTO app_resources (
             app_id, cpu_limit, memory_limit, app_data_size, tls_data_size
         )
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (app_id) DO UPDATE SET
             cpu_limit = EXCLUDED.cpu_limit,
             memory_limit = EXCLUDED.memory_limit,
             app_data_size = EXCLUDED.app_data_size,
             tls_data_size = EXCLUDED.tls_data_size",
    )
    .bind(candidate_resources.app_id)
    .bind(&candidate_resources.cpu_limit)
    .bind(&candidate_resources.memory_limit)
    .bind(&candidate_resources.app_data_size)
    .bind(&candidate_resources.tls_data_size)
    .execute(&mut *tx)
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    sqlx::query(
        "INSERT INTO app_containers (
            id, app_id, name, image_ref, image_digest, command, port,
            storage_paths, workload_security_profile, is_primary
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (app_id, name) DO UPDATE SET
            image_ref = EXCLUDED.image_ref,
            image_digest = EXCLUDED.image_digest,
            command = EXCLUDED.command,
            port = EXCLUDED.port,
            storage_paths = EXCLUDED.storage_paths,
            workload_security_profile = EXCLUDED.workload_security_profile",
    )
    .bind(candidate_container.id)
    .bind(candidate_container.app_id)
    .bind(&candidate_container.name)
    .bind(&candidate_container.image_ref)
    .bind(candidate_container.image_digest.as_deref())
    .bind(candidate_container.command.as_deref())
    .bind(candidate_container.port)
    .bind(candidate_container.storage_paths.as_ref())
    .bind(candidate_container.workload_security_profile.as_deref())
    .bind(candidate_container.is_primary)
    .execute(&mut *tx)
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    // The recipe was decided before this transaction, on what was stored
    // then. Under the app deployment lane nothing else can decide it: confirm
    // it is unchanged and write it if the app has none, before this
    // deployment's own row exists.
    if let Some((seen, resolved)) = resolved_recipe.as_deref()
        && !crate::workload_recipe::confirm_and_record(&mut tx, app.id, seen, resolved)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
    {
        return Err(json_error(
            StatusCode::CONFLICT,
            "app deployment inputs changed while deployment was validating; retry the deployment",
        ));
    }

    // Build the immutable worker payload from the rows actually accepted by
    // this transaction. Generic metadata updates advance apps.updated_at; a
    // payload built from the pre-transaction candidate would be rejected by
    // the worker's exact authority revalidation every time.
    let apply_payload = build_accepted_apply_payload(
        &mut tx,
        app.id,
        state.attestation.clone(),
        crate::auth::jwt::public_key_base64(&state.signing_key),
        state.api_url.clone(),
        signing_artifacts.as_ref().map(|_| deploy_id),
        signing_artifacts
            .as_ref()
            .map(|artifacts| artifacts.descriptor_core_hash),
        log_encryption,
        app_mutation == AppMutation::Insert,
        resolved_recipe
            .as_deref()
            .map(|(_, resolved)| resolved.render.clone()),
    )
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    // Capture in-flight evidence before supersession: supersede rewrites
    // those rows to `failed`, which would erase the signal this hold
    // decision depends on. The live-cluster settling probe is folded in
    // here: a converged StatefulSet generation is the only proof that no
    // earlier rollout's controller is still replacing the TEE behind the
    // held write, and an unverifiable probe fails closed the same way.
    let rollout_in_flight = cluster_workload_settled == Some(false)
        || ((app_mutation != AppMutation::Insert)
            && app_has_rollout_in_flight(&mut tx, app.id)
                .await
                .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?);
    // The requested seconds are the idempotency identity. The accepted
    // duration depends on the status read in this transaction, and apply
    // changes that status before a lost-response retry arrives.
    let customer_config_roll_hold_request = honor_customer_config_roll_hold
        .then_some(body.customer_config_roll_hold_seconds)
        .flatten();
    // A failed app can still be serving its previous workload: a failed
    // apply or rollout does not stop the old TEE, and the KBS selector keeps
    // its authority for exactly that case. Hold only when an earlier
    // deployment still reports healthy — the same evidence — so a failed app
    // that never produced a live workload is not stranded waiting for a
    // handshake no TEE can accept. `Creating` needs the same evidence: an
    // apply in flight has projected the app to `Creating` while the previous
    // workload keeps serving, and the hold decision below rejects a
    // requested hold there instead of silently dropping it. A nonterminal
    // earlier rollout means the workload is unstable: a requested hold is
    // rejected rather than armed, because that rollout could still replace
    // the TEE while this CLI writes config.
    let prior_healthy_workload = matches!(
        live_app_status,
        crate::models::AppStatus::Failed | crate::models::AppStatus::Creating
    ) && app_mutation != AppMutation::Insert
        && app_has_prior_healthy_deployment(&mut tx, app.id)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    let customer_config_hold_seconds =
        match crate::deployment_jobs::customer_config_roll_hold_decision(
            customer_config_roll_hold_request.filter(|_| cluster_workload_settled.is_some()),
            app_mutation == AppMutation::Insert,
            live_app_status,
            prior_healthy_workload,
            rollout_in_flight,
            app.tee_domain.as_deref(),
        ) {
            crate::deployment_jobs::CustomerConfigRollHoldDecision::Hold(seconds) => Some(seconds),
            crate::deployment_jobs::CustomerConfigRollHoldDecision::Unheld => None,
            crate::deployment_jobs::CustomerConfigRollHoldDecision::Conflict => {
                return Err(json_error(
                    StatusCode::CONFLICT,
                    crate::deployment_jobs::CUSTOMER_CONFIG_HOLD_IN_FLIGHT_CONFLICT,
                ));
            }
        };
    // #402 (cap#385-1, D2): the probe now runs before the transaction, so
    // restore the original invariant at the supersession point: a
    // generation that entered its StatefulSet step after the probe would be
    // terminalized unstamped (supersede's own guard only covers live
    // leases). Refuse with the probe's own 503 mapping, superseding nothing.
    crate::deploy::refuse_unprobed_publication(&mut tx, app.id, &probed_publication)
        .await
        .map_err(|error| {
            tracing::warn!(
                app_id = %app.id,
                error = %error,
                "refusing supersession until workload publication can be classified"
            );
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "live workload publication could not be verified; retry the deployment",
            )
        })?;
    crate::deploy::supersede_incomplete_deployments(&mut tx, app.id)
        .await
        .map_err(|error| match error {
            crate::deploy::SupersedeDeploymentError::Busy => json_error(
                StatusCode::CONFLICT,
                "deployment mutation is still in progress; retry after its lease completes",
            ),
            crate::deploy::SupersedeDeploymentError::Database(_) => {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
            }
        })?;

    // Create deployment record. cosign_verified is set from the actual
    // verification result, not hardcoded.
    let cosign_verified = true;
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, trigger, spec_snapshot, image_digest, cosign_verified, provenance_attestation, sbom, external_id, source_provider, source_repository, sigstore_material, provenance_oci_material)
         VALUES ($1, $2, $3, 'api', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(deploy_id)
    .bind(auth.org_id)
    .bind(app.id)
    .bind(&spec_snapshot)
    .bind(Some(&image_digest))
    .bind(cosign_verified)
    .bind(&provenance)
    .bind(&sbom)
    .bind(body.external_id.as_deref())
    .bind(source_provider)
    .bind(body.source_repository.as_deref())
    .bind(&portable_material.sigstore)
    .bind(&portable_material.provenance_oci)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if e.to_string().contains("idx_deployments_org_external_id") {
            json_error(
                StatusCode::CONFLICT,
                "deployment with external_id already exists in this org",
            )
        } else {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
        }
    })?;

    if let (Some(artifacts), Some(signed)) =
        (signing_artifacts.as_ref(), signed_policy_artifact.as_ref())
    {
        crate::signing_service::accept_signed_workload_artifacts(
            &mut tx, app.id, deploy_id, artifacts, signed,
        )
        .await
        .map_err(|error| match error {
            crate::signing_service::SignedAcceptanceError::Artifact(error) => {
                signing_error_response(error, operation_id)
            }
            crate::signing_service::SignedAcceptanceError::Policy(_) => {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
            }
        })?;
    } else {
        // An unsigned generation makes a previously-current signed artifact
        // ineligible.  Persist revocation intent atomically with acceptance;
        // this is a no-op for installations that never entered signed mode.
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    }

    sqlx::query(
        "UPDATE deployments
            SET spec_snapshot = jsonb_set(
                  jsonb_set(
                    spec_snapshot,
                    '{customer_config_roll_hold_seconds}',
                    COALESCE($2::jsonb, 'null'::jsonb),
                    true
                  ),
                  '{customer_config_roll_hold_requested_seconds}',
                  COALESCE($3::jsonb, 'null'::jsonb),
                  true
                )
          WHERE id = $1",
    )
    .bind(deploy_id)
    .bind(serde_json::json!(customer_config_hold_seconds))
    .bind(serde_json::json!(customer_config_roll_hold_request))
    .execute(&mut *tx)
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    let setup_job = crate::deployment_jobs::insert_setup_job(
        &mut tx,
        deploy_id,
        deploy_id,
        &apply_payload,
        signed_required,
        customer_config_hold_seconds,
    )
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    // Audit the image signer and, when present, the signed descriptor hash
    // persisted for workload-attested artifact fetches.
    insert_transaction_audit(
        &mut tx,
        auth.org_id,
        app.id,
        auth.user_id,
        "app.deploy",
        serde_json::json!({
            "image": &body.image,
            "deployment_id": deploy_id,
            "signer_subject": verified.signer_subject,
            "signer_issuer": verified.signer_issuer,
            "rekor_log_index": verified.rekor_log_index,
            "descriptor_core_hash": signing_artifacts
                .as_ref()
                .map(|artifacts| hex::encode(artifacts.descriptor_core_hash)),
        }),
    )
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    tx.commit()
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    // A redeploy hold keeps the current TEE serving until the CLI releases
    // the handshake. Starting setup here would race that write.
    if customer_config_hold_seconds.is_none() {
        match crate::deployment_jobs::process_setup_job(&state, setup_job).await {
            Ok(()) => {}
            Err(crate::deployment_jobs::DeploymentJobError::Dns(error)) => {
                return Err(dns_error_response(error));
            }
            Err(error) => {
                tracing::error!(
                    app_id = %app.id,
                    deployment_id = %deploy_id,
                    error_code = error.code(),
                    "durable deployment setup did not complete"
                );
                return Err(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database error",
                ));
            }
        }
    }

    let deployment: Deployment = sqlx::query_as("SELECT * FROM deployments WHERE id = $1")
        .bind(deploy_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?;

    Ok((
        StatusCode::CREATED,
        Json(DeploymentResponse::from_deployment(deployment, &app)),
    ))
}

/// GET /apps/{name}/deployments -- deployment history.
pub async fn deployment_history(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
) -> Result<Json<Vec<DeploymentResponse>>, (StatusCode, Json<serde_json::Value>)> {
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

    let deployments: Vec<Deployment> = sqlx::query_as(
        "SELECT * FROM deployments WHERE app_id = $1 ORDER BY created_at DESC LIMIT 50",
    )
    .bind(app.id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "database error"})),
        )
    })?;

    // The recorded rows only learn a terminal runtime failure (e.g. a
    // guest start error) when the apply job gives up; the live
    // deployment-scoped overlay marks exactly that row `failed` with its
    // bounded code here instead, so a waiting client observes the real
    // terminal state from this same history endpoint (cap#335).
    let observed =
        crate::routes::status::observe_app_status_for_deployment(&state, &app, None).await;

    Ok(Json(
        deployments
            .into_iter()
            .map(|d| {
                let runtime_failure = observed
                    .runtime_failure_matches_deployment(d.id)
                    .then(|| observed.runtime_failure_public_message())
                    .flatten();
                let mut response = DeploymentResponse::from_deployment(d, &app);
                if let Some(runtime_failure) = runtime_failure {
                    response.status = "failed".to_string();
                    response.error_message = Some(runtime_failure);
                }
                response
            })
            .collect(),
    ))
}

mod rollback;
pub use rollback::rollback;
pub(crate) use rollback::rollback_with_operation_id;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn signing_mismatch_response_keeps_the_allowlisted_code_and_the_diagnostic() {
        let (status, body) = signing_error_response(
            crate::signing_service::SigningServiceError::Mismatch(
                enclava_engine::manifest::cc_init_data::cc_init_data_hash_mismatch_detail(
                    "aa", "bb",
                ),
            ),
            None,
        );
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        let body = body.0;
        assert_eq!(body["error"], "signed_artifact_mismatch");
        let detail = body["detail"].as_str().expect("detail");
        assert!(detail.contains("signed aa"), "{detail}");
        assert!(detail.contains("platform rendered bb"), "{detail}");
        assert!(detail.contains("cc_init_data contract"), "{detail}");
    }

    #[test]
    fn deploy_resources_without_tls_storage_serializes_legacy_form() {
        let resources = DeployResources {
            cpu: Some("1".to_string()),
            memory: Some("128Mi".to_string()),
            storage: None,
            tls_storage: None,
        };
        let json = serde_json::to_value(&resources).expect("serialize resources");
        // Absent tls_storage must not appear; pre-upgrade persisted snapshots
        // carry no such key and retry comparisons hash this exact shape.
        assert_eq!(
            json,
            serde_json::json!({"cpu": "1", "memory": "128Mi", "storage": null})
        );

        // A pre-upgrade payload without the key still deserializes.
        let decoded: DeployResources =
            serde_json::from_value(serde_json::json!({"cpu": "1"})).expect("decode legacy");
        assert!(decoded.tls_storage.is_none());
    }

    async fn database_test_pool() -> sqlx::PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = sqlx::PgPool::connect(&database_url)
            .await
            .expect("connect deployment regression database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate deployment regression database");
        pool
    }

    async fn insert_setup_test_app(pool: &sqlx::PgPool) -> App {
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = org_id.simple().to_string();
        let org_name = format!("setup-test-{suffix}");
        let app_name = format!("app-{}", &suffix[..12]);
        sqlx::query(
            "INSERT INTO organizations (id, name, cust_slug)
             VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(org_name)
        .bind(&suffix[..8])
        .execute(pool)
        .await
        .expect("insert setup test organization");
        sqlx::query(
            "INSERT INTO apps (
                id, org_id, name, namespace, instance_id, tenant_id,
                service_account, bootstrap_owner_pubkey_hash,
                tenant_instance_identity_hash, domain, tee_domain
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(&app_name)
        .bind(format!("cap-{app_name}"))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-{app_name}-sa"))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("{app_name}.{}.enclava.dev", &suffix[..8]))
        .bind(format!("{app_name}.{}.tee.enclava.dev", &suffix[..8]))
        .execute(pool)
        .await
        .expect("insert setup test app");
        sqlx::query_as("SELECT * FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(pool)
            .await
            .expect("load setup test app")
    }

    /// #424 T1/T3 fixture: raw signed blobs for `deploy_app_candidate` whose
    /// descriptor carries `pod_supplemental_groups` (contract-v1 shape) and a
    /// restricted security context (so the signed-profile compare passes and
    /// the admission decision is the next thing the handler reaches).
    fn group_bearing_signed_blobs(app: &App) -> (String, String) {
        use ed25519_dalek::Signer as _;
        let descriptor = serde_json::json!({
            "pod_supplemental_groups": [0, 6],
            "independent_verification": true,
            "schema_version": "v1",
            "org_id": app.org_id,
            "org_slug": app.tenant_id,
            "app_id": app.id,
            "app_name": app.name,
            "deploy_id": Uuid::new_v4(),
            "created_at": chrono::Utc::now(),
            "nonce": "01".repeat(32),
            "app_domain": app.domain,
            "tee_domain": app.tee_domain.as_deref().unwrap_or(&app.domain),
            "custom_domains": [],
            "namespace": app.namespace,
            "service_account": app.service_account,
            "identity_hash": app.tenant_instance_identity_hash,
            "image_ref": format!("ghcr.io/enclava-labs/test@sha256:{}", "aa".repeat(32)),
            "image_digest": format!("sha256:{}", "aa".repeat(32)),
            "signer_identity": {
                "subject": app.signer_identity_subject.as_deref().unwrap_or_default(),
                "issuer": app.signer_identity_issuer.as_deref().unwrap_or_default(),
            },
            "oci_runtime_spec": {
                "command": [enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH],
                "args": ["/usr/local/bin/test"],
                "env": [],
                "ports": [{"container_port": 8080, "protocol": "TCP"}],
                "mounts": [],
                "capabilities": {"add": [], "drop": ["ALL"]},
                "security_context": {
                    "run_as_user": 10001,
                    "run_as_group": 10001,
                    "read_only_root_fs": true,
                    "allow_privilege_escalation": false,
                    "privileged": false,
                },
                "resources": {"requests": [], "limits": []},
            },
            "sidecars": {
                "attestation_proxy_digest": format!("sha256:{}", "11".repeat(32)),
                "caddy_digest": format!("sha256:{}", "22".repeat(32)),
            },
            "api_signing_pubkey": "test-api-signing-key",
            "expected_firmware_measurement": "03".repeat(32),
            "expected_runtime_class": "kata-qemu-snp",
            "kbs_resource_path": format!(
                "default/{}-{}-owner/seed-encrypted",
                app.namespace, app.name
            ),
            "unlock_mode": "password",
            "policy_template_id": "enclava-kbs-policy-v1",
            "policy_template_sha256": "04".repeat(32),
            "platform_release_version": "cap-test",
            "expected_agent_policy_hash": "05".repeat(32),
            "expected_cc_init_data_hash": "06".repeat(32),
            "expected_kbs_policy_hash": "07".repeat(32),
        });
        // decode_optional_blobs verifies customer signatures, so the fixture
        // signs both envelopes with real test keys (the unlock.rs fixture
        // pattern).
        let deployer_key = ed25519_dalek::SigningKey::from_bytes(&[0x09; 32]);
        let owner_key = ed25519_dalek::SigningKey::from_bytes(&[0x0b; 32]);
        let descriptor_typed: enclava_common::descriptor::DeploymentDescriptor =
            serde_json::from_value(descriptor.clone()).expect("descriptor fixture");
        let descriptor_blob = serde_json::json!({
            "descriptor": descriptor,
            "signature": hex::encode(
                deployer_key
                    .sign(&enclava_common::descriptor::descriptor_canonical_bytes(
                        &descriptor_typed
                    ))
                    .to_bytes()
            ),
            "signing_key_id": "test-deployer-key",
            "signing_pubkey": hex::encode(deployer_key.verifying_key().to_bytes()),
        })
        .to_string();
        let keyring = crate::signing_service::TestOrgKeyring {
            org_id: app.org_id,
            version: 1,
            members: vec![
                crate::signing_service::TestKeyringMember {
                    user_id: Uuid::new_v4(),
                    pubkey: deployer_key.verifying_key().to_bytes(),
                    role: crate::signing_service::TestKeyringRole::Deployer,
                    added_at: chrono::Utc::now(),
                },
                crate::signing_service::TestKeyringMember {
                    user_id: Uuid::new_v4(),
                    pubkey: owner_key.verifying_key().to_bytes(),
                    role: crate::signing_service::TestKeyringRole::Owner,
                    added_at: chrono::Utc::now(),
                },
            ],
            updated_at: chrono::Utc::now(),
        };
        let keyring_blob = serde_json::json!({
            "keyring": serde_json::to_value(&keyring).expect("keyring fixture"),
            "signature": hex::encode(
                owner_key
                    .sign(&crate::signing_service::canonical_keyring_bytes_test(&keyring))
                    .to_bytes()
            ),
            "signing_pubkey": hex::encode(owner_key.verifying_key().to_bytes()),
        })
        .to_string();
        (descriptor_blob, keyring_blob)
    }

    /// #424 T1: a stable per-app snapshot of every table a signed deploy
    /// writes before commit, so a refused admission is provably
    /// byte-identical.
    /// A deploy request for the digest-pinned fixture image with this memory
    /// limit (the shape input of cap#545).
    fn small_shape_deploy_request(memory: &str) -> DeployRequest {
        serde_json::from_value(serde_json::json!({
            "image": format!("ghcr.io/enclava-labs/test@sha256:{}", "aa".repeat(32)),
            "resources": {"cpu": "1", "memory": memory},
        }))
        .expect("decode deploy request")
    }

    fn admission_auth(app: &App, org_name: &str) -> AuthContext {
        AuthContext {
            user_id: Uuid::new_v4(),
            org_id: app.org_id,
            org_name: org_name.to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        }
    }

    // cap#545: the small shape is admitted only where the cluster lists its
    // RuntimeClass, read live before anything is signed or written.

    #[tokio::test]
    async fn small_shape_is_refused_when_the_runtime_class_is_absent() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;
        // The setup fixture writes no app_resources row; the deploy handler
        // loads it before the admission, so the test supplies it.
        sqlx::query(
            "INSERT INTO app_resources (app_id) VALUES ($1) ON CONFLICT (app_id) DO NOTHING",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("fixture app_resources row");
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            crate::shape_admission::fake::Listed::Names(vec!["kata-qemu-snp", "runc"]),
        ]);
        state.kube_client = kube;
        let before = deploy_row_snapshot(&pool, app.id).await;
        let error = deploy_app_candidate(
            admission_auth(&app, "cap545-absent-test"),
            state,
            app.clone(),
            small_shape_deploy_request("128Mi"),
            AppMutation::None,
            false,
            None,
        )
        .await
        .expect_err("a small-shape deploy must be refused where the class is absent");
        assert_eq!(error.0, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", error.1.0);
        assert_eq!(
            error.1.0["error"], "deployment_validation_error",
            "the existing validation code, no new one"
        );
        assert_eq!(error.1.0["reason"], "small_runtime_class_unavailable");
        assert_eq!(
            deploy_row_snapshot(&pool, app.id).await,
            before,
            "a refused deploy must leave every row byte-identical"
        );
        {
            let seen = seen.lock().unwrap();
            assert_eq!(
                seen.seen
                    .iter()
                    .map(|(_, path)| path.as_str())
                    .collect::<Vec<_>>(),
                vec![crate::shape_admission::fake::RUNTIME_CLASSES_PATH],
                "exactly one cluster call, the list: no namespace write, no step-1 call"
            );
        }
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn small_shape_is_refused_when_the_runtime_class_read_fails() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;
        // The setup fixture writes no app_resources row; the deploy handler
        // loads it before the admission, so the test supplies it.
        sqlx::query(
            "INSERT INTO app_resources (app_id) VALUES ($1) ON CONFLICT (app_id) DO NOTHING",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("fixture app_resources row");
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            crate::shape_admission::fake::Listed::Status(503),
        ]);
        state.kube_client = kube;
        let before = deploy_row_snapshot(&pool, app.id).await;
        let error = deploy_app_candidate(
            admission_auth(&app, "cap545-unreadable-test"),
            state,
            app.clone(),
            small_shape_deploy_request("128Mi"),
            AppMutation::None,
            false,
            None,
        )
        .await
        .expect_err("a failed read must refuse the small shape too");
        assert_eq!(error.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error.1.0["reason"], "runtime_class_unreadable");
        assert!(
            error.1.0["detail"].as_str().unwrap().contains("(HTTP 503)"),
            "the detail names the API server's status"
        );
        assert_eq!(
            deploy_row_snapshot(&pool, app.id).await,
            before,
            "a refused deploy must leave every row byte-identical"
        );
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.seen.len(), 1, "one list call, then the refusal");
        }
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn small_shape_is_accepted_when_the_class_exists() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;
        // The setup fixture writes no app_resources row; the deploy handler
        // loads it before the admission, so the test supplies it.
        sqlx::query(
            "INSERT INTO app_resources (app_id) VALUES ($1) ON CONFLICT (app_id) DO NOTHING",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("fixture app_resources row");
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            crate::shape_admission::fake::Listed::Names(vec![
                "runc",
                enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
            ]),
        ]);
        state.kube_client = kube;
        // The fixture is not a complete deploy: with the class listed the
        // request passes the admission and fails for some later reason —
        // never the admission's, and after exactly one list.
        match deploy_app_candidate(
            admission_auth(&app, "cap545-present-test"),
            state,
            app.clone(),
            small_shape_deploy_request("128Mi"),
            AppMutation::None,
            false,
            None,
        )
        .await
        {
            Ok(_) => panic!("the fixture's later stages must refuse this deploy"),
            Err((_, Json(error_body))) => {
                assert_eq!(
                    seen.lock().unwrap().seen.len(),
                    1,
                    "one list before the later stages; error body: {error_body}"
                );
                assert_ne!(
                    error_body["reason"], "small_runtime_class_unavailable",
                    "the admission passed: {error_body}"
                );
                assert_ne!(error_body["reason"], "runtime_class_unreadable");
            }
        }
        {
            let seen = seen.lock().unwrap();
            assert_eq!(
                seen.seen
                    .iter()
                    .map(|(_, path)| path.as_str())
                    .collect::<Vec<_>>(),
                vec![crate::shape_admission::fake::RUNTIME_CLASSES_PATH],
                "one list, then the later stages"
            );
        }
        delete_setup_test_org(&pool, app.org_id).await;
    }

    // Workload recipes. Every test turns the gate on through its own
    // `AppState`, never through the environment, and gives the image a size
    // under a digest of its own, so none of them can be seen by another test.

    pub(crate) const RECIPE_IMAGE_BOUND: u64 = 52_428_800;

    pub(crate) fn recipe_test_digest() -> String {
        let id = Uuid::new_v4().simple().to_string();
        format!("sha256:{id}{id}")
    }

    fn recipe_deploy_request(memory: &str, image_digest: &str) -> DeployRequest {
        serde_json::from_value(serde_json::json!({
            "image": format!("ghcr.io/enclava-labs/test@{image_digest}"),
            "resources": {"cpu": "1", "memory": memory},
        }))
        .expect("decode deploy request")
    }

    /// The fixture app with a resource row, on a state with recipes on.
    async fn recipe_test_state(pool: &sqlx::PgPool, app: &App) -> crate::state::AppState {
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;
        state.tuned_recipe_image_bound = std::num::NonZeroU32::new(RECIPE_IMAGE_BOUND as u32);
        sqlx::query(
            "INSERT INTO app_resources (app_id) VALUES ($1) ON CONFLICT (app_id) DO NOTHING",
        )
        .bind(app.id)
        .execute(pool)
        .await
        .expect("fixture app_resources row");
        state
    }

    async fn stored_recipe_columns(pool: &sqlx::PgPool, app_id: Uuid) -> (Option<String>, String) {
        sqlx::query_as("SELECT workload_recipe, storage_profile FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(pool)
            .await
            .expect("read recipe columns")
    }

    fn kube_paths(seen: &std::sync::Mutex<crate::shape_admission::fake::FakeKube>) -> Vec<String> {
        seen.lock()
            .unwrap()
            .seen
            .iter()
            .map(|(_, path)| path.clone())
            .collect()
    }

    /// With the setting unset the API answers what it answered before
    /// recipes existed: the deployment context has no new key, the preflight
    /// answer and request have their old shape, and a deploy takes the
    /// memory-derived admission (the cap#545 tests above run with the gate
    /// off and are unchanged).
    #[tokio::test]
    async fn gate_unset_is_byte_identical() {
        let state = crate::test_support::lazy_state();
        assert_eq!(state.tuned_recipe_image_bound, None);
        let context =
            serde_json::to_value(crate::routes::platform::deployment_context_response(&state))
                .expect("context json");
        let mut keys: Vec<&str> = context
            .as_object()
            .expect("context object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "api_signing_pubkey",
                "cc_init_data_contract_version",
                "log_spool_state_bind_supported",
                "pod_supplemental_groups_supported",
                "tls_certificate_broker_url",
            ],
            "no key is added while recipes are off"
        );

        let mut on = crate::test_support::lazy_state();
        on.tuned_recipe_image_bound = std::num::NonZeroU32::new(RECIPE_IMAGE_BOUND as u32);
        let context =
            serde_json::to_value(crate::routes::platform::deployment_context_response(&on))
                .expect("context json");
        assert_eq!(context["runtime_class_resolution_supported"], true);

        // The preflight's policy answer serializes exactly as before.
        let answer = AgentPolicyResponse {
            agent_policy_text: Some("package agent_policy".to_string()),
            agent_policy_sha256: Some("ab".repeat(32)),
            genpolicy_version_pin: Some("kata-containers/genpolicy@4.3.1".to_string()),
            log_encryption: None,
            pod_supplemental_groups: None,
            expected_runtime_class: None,
            workload_recipe: None,
        };
        assert_eq!(
            serde_json::to_string(&answer).expect("answer json"),
            format!(
                "{{\"agent_policy_text\":\"package agent_policy\",\
                 \"agent_policy_sha256\":\"{}\",\
                 \"genpolicy_version_pin\":\"kata-containers/genpolicy@4.3.1\"}}",
                "ab".repeat(32)
            )
        );

        // A released CLI's request, which names neither capability.
        let app = App {
            ..crate::deployment_jobs::tests::test_app(Uuid::new_v4(), Uuid::new_v4())
        };
        let request: AgentPolicyRequest = serde_json::from_value(serde_json::json!({
            "descriptor": recipe_test_descriptor(
                &app,
                "1Gi",
                "kata-qemu-snp",
                &recipe_test_digest()
            ),
        }))
        .expect("legacy preflight request");
        assert!(!request.supports_runtime_class_resolution);
        assert!(!request.supports_pod_supplemental_groups);
    }

    pub(crate) fn recipe_test_descriptor(
        app: &App,
        memory_limit: &str,
        runtime_class: &str,
        image_digest: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "schema_version": "v1",
            "org_id": app.org_id,
            "org_slug": app.tenant_id,
            "app_id": app.id,
            "app_name": app.name,
            "deploy_id": Uuid::new_v4(),
            "created_at": chrono::Utc::now(),
            "nonce": "01".repeat(32),
            "app_domain": app.domain,
            "tee_domain": app.tee_domain.as_deref().unwrap_or(&app.domain),
            "custom_domains": [],
            "namespace": app.namespace,
            "service_account": app.service_account,
            "identity_hash": app.tenant_instance_identity_hash,
            "image_ref": format!("ghcr.io/enclava-labs/test@{image_digest}"),
            "image_digest": image_digest,
            "signer_identity": {"subject": "", "issuer": ""},
            "oci_runtime_spec": {
                "command": [enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH],
                "args": ["/usr/local/bin/test"],
                "env": [],
                "ports": [{"container_port": 8080, "protocol": "TCP"}],
                "mounts": [],
                "capabilities": {"add": [], "drop": ["ALL"]},
                "security_context": {
                    "run_as_user": 10001,
                    "run_as_group": 10001,
                    "read_only_root_fs": true,
                    "allow_privilege_escalation": false,
                    "privileged": false,
                },
                "resources": {
                    "requests": [],
                    "limits": [{"name": "memory", "value": memory_limit}],
                },
            },
            "sidecars": {
                "attestation_proxy_digest": format!("sha256:{}", "11".repeat(32)),
                "caddy_digest": format!("sha256:{}", "22".repeat(32)),
            },
            "api_signing_pubkey": "test-api-signing-key",
            "expected_firmware_measurement": "03".repeat(32),
            "expected_runtime_class": runtime_class,
            "kbs_resource_path": format!(
                "default/{}-{}-owner/seed-encrypted",
                app.namespace, app.name
            ),
            "unlock_mode": "password",
            "policy_template_id": "enclava-kbs-policy-v1",
            "policy_template_sha256": "04".repeat(32),
            "platform_release_version": "cap-test",
            "expected_agent_policy_hash": "05".repeat(32),
            "expected_cc_init_data_hash": "06".repeat(32),
            "expected_kbs_policy_hash": "07".repeat(32),
        })
    }

    async fn preflight(
        state: crate::state::AppState,
        app: &App,
        memory_limit: &str,
        drafted_class: &str,
        image_digest: &str,
        supports_runtime_class_resolution: bool,
    ) -> Result<serde_json::Value, (StatusCode, serde_json::Value)> {
        let mut body = serde_json::json!({
            "descriptor": recipe_test_descriptor(app, memory_limit, drafted_class, image_digest),
        });
        if supports_runtime_class_resolution {
            body["supports_runtime_class_resolution"] = serde_json::json!(true);
        }
        generate_agent_policy(
            admission_auth(app, "recipe-preflight-test"),
            State(state),
            Path(app.name.clone()),
            Json(serde_json::from_value(body).expect("preflight request")),
        )
        .await
        .map(|Json(answer)| serde_json::to_value(answer).expect("answer json"))
        .map_err(|(status, Json(error))| (status, error))
    }

    /// A signing service that answers every preflight with `policy_text`
    /// and counts how often it was asked.
    pub(crate) async fn mock_policy_signer(
        policy_text: &'static str,
    ) -> (
        crate::signing_service::SigningServiceClient,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use sha2::{Digest, Sha256};
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = std::sync::Arc::clone(&calls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind signing service mock");
        let address = listener.local_addr().expect("mock signing service address");
        tokio::spawn(async move {
            let app = axum::Router::new().route(
                "/agent-policy",
                axum::routing::post(move || {
                    let served = std::sync::Arc::clone(&served);
                    async move {
                        served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Json(serde_json::json!({
                            "agent_policy_text": policy_text,
                            "agent_policy_sha256":
                                hex::encode(Sha256::digest(policy_text.as_bytes())),
                            "genpolicy_version_pin": "kata-containers/genpolicy@4.3.1",
                        }))
                    }
                }),
            );
            axum::serve(listener, app).await.expect("serve mock");
        });
        (
            crate::signing_service::SigningServiceClient::new(format!("http://{address}"), None)
                .expect("mock signing service client"),
            calls,
        )
    }

    pub(crate) const POLICY_WITH_BASELINE_KEY: &str = "package agent_policy\n\npolicy_data := {\"sandbox\": \
         {\"annotations\": {\"io.katacontainers.config.hypervisor.default_memory\": \"704\"}}}\n";
    const POLICY_WITHOUT_BASELINE_KEY: &str =
        "package agent_policy\n\npolicy_data := {\"sandbox\": {\"annotations\": {}}}\n";

    fn listed_small_class() -> crate::shape_admission::fake::Listed {
        crate::shape_admission::fake::Listed::Names(vec![
            "kata-qemu-snp",
            enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
        ])
    }

    /// A new app at 1Gi whose image is small: a client that follows the
    /// answer is told the small class and the recipe, and nothing else, and
    /// the signing service is not asked. With the class it was told, the
    /// same client gets its policy, with the class and recipe echoed.
    #[tokio::test]
    async fn agent_policy_answers_the_class_without_calling_the_signer() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        let (signer, signer_calls) = mock_policy_signer(POLICY_WITH_BASELINE_KEY).await;
        state.signing_service = Some(signer);
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            listed_small_class(),
            listed_small_class(),
        ]);
        state.kube_client = kube;
        let digest = recipe_test_digest();
        crate::image_size::remember_for_test(&digest, 43_264_811);

        let answer = preflight(state.clone(), &app, "1Gi", "kata-qemu-snp", &digest, true)
            .await
            .expect("the class answer is a 200");
        assert_eq!(
            answer,
            serde_json::json!({
                "expected_runtime_class": "kata-qemu-snp-small",
                "workload_recipe": "tuned",
            }),
            "only the class and the recipe"
        );
        assert_eq!(
            signer_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the signing service is not called for a class answer"
        );
        assert_eq!(
            kube_paths(&seen),
            vec![crate::shape_admission::fake::RUNTIME_CLASSES_PATH]
        );
        // A preflight decides nothing: the app is still undecided.
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (None, "unknown".to_string())
        );

        let answer = preflight(
            state,
            &app,
            "1Gi",
            enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
            &digest,
            true,
        )
        .await
        .expect("the policy answer");
        assert_eq!(signer_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(answer["agent_policy_text"], POLICY_WITH_BASELINE_KEY);
        assert_eq!(answer["expected_runtime_class"], "kata-qemu-snp-small");
        assert_eq!(answer["workload_recipe"], "tuned");
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (None, "unknown".to_string())
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// A signing service that still decides the baseline annotation from
    /// the memory limit returns, for a tuned pod at 1Gi, a policy without
    /// its key. The preflight refuses it: nothing is signed, nothing is
    /// written, and the running pod is never replaced by one Kata rejects.
    #[tokio::test]
    async fn preflight_refuses_a_tuned_policy_without_the_baseline_key() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        let (signer, signer_calls) = mock_policy_signer(POLICY_WITHOUT_BASELINE_KEY).await;
        state.signing_service = Some(signer);
        let (kube, _seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            listed_small_class(),
            listed_small_class(),
        ]);
        state.kube_client = kube;
        let digest = recipe_test_digest();
        crate::image_size::remember_for_test(&digest, 43_264_811);
        let before = deploy_row_snapshot(&pool, app.id).await;

        let (status, error) = preflight(
            state.clone(),
            &app,
            "1Gi",
            enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
            &digest,
            true,
        )
        .await
        .expect_err("a tuned policy without the baseline key is refused");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error["error"], "deployment_validation_error");
        assert_eq!(error["reason"], "signing_service_outdated");
        assert_eq!(signer_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(deploy_row_snapshot(&pool, app.id).await, before);

        // The same signing service is fine for a standard pod, which renders
        // no baseline annotation: an existing standard app keeps deploying.
        sqlx::query("UPDATE apps SET workload_recipe = 'standard' WHERE id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("store the standard recipe");
        let answer = preflight(state, &app, "1Gi", "kata-qemu-snp", &digest, true)
            .await
            .expect("a standard policy needs no baseline key");
        assert_eq!(answer["agent_policy_text"], POLICY_WITHOUT_BASELINE_KEY);
        assert_eq!(answer["expected_runtime_class"], "kata-qemu-snp");
        assert_eq!(answer["workload_recipe"], "standard");
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// The same new app, with an image over the bound or a writable root:
    /// the answer is the default class, never a refusal, and a released CLI
    /// that drafted the default class is taken to the signing service
    /// without one cluster or registry read.
    #[tokio::test]
    async fn agent_policy_keeps_a_new_app_standard_when_it_is_not_eligible() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            crate::shape_admission::fake::Listed::Names(vec![
                "kata-qemu-snp",
                enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
            ]),
        ]);
        state.kube_client = kube;
        let digest = recipe_test_digest();
        crate::image_size::remember_for_test(&digest, RECIPE_IMAGE_BOUND + 1);

        // Follows the answer, drafted the default class, image too large:
        // no class answer, straight on to the (absent) signing service.
        let (status, error) = preflight(state.clone(), &app, "1Gi", "kata-qemu-snp", &digest, true)
            .await
            .expect_err("the fixture has no signing service");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
        assert_eq!(kube_paths(&seen).len(), 1);

        // A released CLI: the default class is always accepted for a new
        // app at this size, with no read at all.
        let (status, error) = preflight(state, &app, "1Gi", "kata-qemu-snp", &digest, false)
            .await
            .expect_err("the fixture has no signing service");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
        assert_eq!(kube_paths(&seen).len(), 1, "no further cluster read");
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// The same new app while the cluster cannot list its RuntimeClasses.
    /// The recipe decided now is fixed for the life of the app, so it is not
    /// decided on a read that a retry can cure: a CLI that follows the
    /// answer is refused, retryably, before the signing service. A released
    /// CLI is standard without a read and is not affected.
    #[tokio::test]
    async fn agent_policy_does_not_decide_a_new_app_while_its_class_is_unreadable() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        let (signer, signer_calls) = mock_policy_signer(POLICY_WITH_BASELINE_KEY).await;
        state.signing_service = Some(signer);
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            crate::shape_admission::fake::Listed::Status(503),
            crate::shape_admission::fake::Listed::TransportFailure,
        ]);
        state.kube_client = kube;
        let digest = recipe_test_digest();
        crate::image_size::remember_for_test(&digest, 43_264_811);

        for attempt in 1..=2 {
            let (status, error) =
                preflight(state.clone(), &app, "1Gi", "kata-qemu-snp", &digest, true)
                    .await
                    .expect_err("an unreadable class list decides nothing");
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
            assert_eq!(error["error"], "deployment_validation_error");
            assert_eq!(error["reason"], "runtime_class_unreadable");
            assert_eq!(kube_paths(&seen).len(), attempt);
        }
        assert_eq!(signer_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let answer = preflight(state, &app, "1Gi", "kata-qemu-snp", &digest, false)
            .await
            .expect("a released CLI gets its policy for the default class");
        assert_eq!(answer["agent_policy_text"], POLICY_WITH_BASELINE_KEY);
        assert_eq!(kube_paths(&seen).len(), 2, "no further cluster read");
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (None, "unknown".to_string())
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// A tuned app at 1Gi and a CLI released before class resolution: it
    /// drafted the default class and cannot sign another, so the preflight
    /// tells its user what to do, before the signing service and before any
    /// read.
    #[tokio::test]
    async fn legacy_client_on_a_tuned_app_is_told_to_upgrade_on_the_preflight() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        sqlx::query("UPDATE apps SET workload_recipe = 'tuned' WHERE id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("store the tuned recipe");
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
        state.kube_client = kube;
        let digest = recipe_test_digest();

        let (status, error) = preflight(state, &app, "1Gi", "kata-qemu-snp", &digest, false)
            .await
            .expect_err("a class the app does not accept is refused");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error["error"], "deployment_validation_error");
        assert_eq!(error["reason"], "runtime_class_mismatch");
        assert_eq!(
            error["detail"],
            "this app runs on the RuntimeClass kata-qemu-snp-small, which this version of the \
             enclava CLI cannot sign for; upgrade the CLI and deploy again"
        );
        assert!(kube_paths(&seen).is_empty());
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// Below 512Mi the tuned recipe is the only one, so an image over the
    /// bound is refused, naming both sizes, with every row untouched and
    /// the recipe still undecided. Exactly one cluster call: the class list.
    #[tokio::test]
    async fn image_over_bound_is_refused_before_any_write() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            crate::shape_admission::fake::Listed::Names(vec![
                "kata-qemu-snp",
                enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
            ]),
        ]);
        state.kube_client = kube;
        let digest = recipe_test_digest();
        crate::image_size::remember_for_test(&digest, 104_857_600);
        let before = deploy_row_snapshot(&pool, app.id).await;

        let error = deploy_app_candidate(
            admission_auth(&app, "recipe-image-bound-test"),
            state,
            app.clone(),
            recipe_deploy_request("256Mi", &digest),
            AppMutation::None,
            false,
            None,
        )
        .await
        .expect_err("an image over the bound cannot run on the tuned recipe");
        assert_eq!(error.0, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", error.1.0);
        assert_eq!(error.1.0["error"], "deployment_validation_error");
        assert_eq!(error.1.0["reason"], "image_too_large_for_recipe");
        assert_eq!(
            error.1.0["detail"],
            "the image's linux/amd64 layers are 104857600 bytes compressed (100.0 MiB), above \
             the 52428800 bytes (50.0 MiB) this app's recipe takes; use a smaller image"
        );
        assert_eq!(deploy_row_snapshot(&pool, app.id).await, before);
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (None, "unknown".to_string())
        );
        assert_eq!(
            kube_paths(&seen),
            vec![crate::shape_admission::fake::RUNTIME_CLASSES_PATH]
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// A standard app with recipes on deploys as it always did: no cluster
    /// read and no registry read at 512Mi and up, and below 512Mi the
    /// existing refusal, decided from the stored recipe alone.
    #[tokio::test]
    async fn standard_app_deploy_with_recipes_on_makes_no_call() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        sqlx::query("UPDATE apps SET workload_recipe = 'standard' WHERE id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("store the standard recipe");
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
        state.kube_client = kube;
        // No size is known for this digest and the fixture has no egress
        // proxy: any registry read would fail the request with
        // `image_size_unreadable`.
        let digest = recipe_test_digest();

        let before = deploy_row_snapshot(&pool, app.id).await;
        let error = deploy_app_candidate(
            admission_auth(&app, "recipe-standard-downsize-test"),
            state.clone(),
            app.clone(),
            recipe_deploy_request("256Mi", &digest),
            AppMutation::None,
            false,
            None,
        )
        .await
        .expect_err("a standard app cannot go below 512Mi");
        assert_eq!(error.0, StatusCode::CONFLICT, "{:?}", error.1.0);
        assert_eq!(error.1.0["error"], "deploy_blocked");
        assert_eq!(error.1.0["reason"], "small_shape_downsize_unsupported");
        assert_eq!(deploy_row_snapshot(&pool, app.id).await, before);

        match deploy_app_candidate(
            admission_auth(&app, "recipe-standard-test"),
            state,
            app.clone(),
            recipe_deploy_request("1Gi", &digest),
            AppMutation::None,
            false,
            None,
        )
        .await
        {
            Ok(_) => panic!("the fixture's later stages must refuse this deploy"),
            Err((_, Json(error_body))) => {
                for reason in [
                    "image_size_unreadable",
                    "image_too_large_for_recipe",
                    "small_runtime_class_unavailable",
                    "runtime_class_unreadable",
                    "small_shape_downsize_unsupported",
                ] {
                    assert_ne!(error_body["reason"], reason, "{error_body}");
                }
            }
        }
        assert!(kube_paths(&seen).is_empty(), "{:?}", kube_paths(&seen));
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// Store `render` as what the fixture's deployment recorded, the way an
    /// acceptance with recipes on stores it.
    async fn record_render_on_job(
        pool: &sqlx::PgPool,
        deployment_id: Uuid,
        payload: DeploymentApplyJobPayload,
        render: enclava_engine::manifest::shape::RenderInputs,
    ) {
        let mut tx = pool.begin().await.expect("begin render fixture");
        sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *tx)
            .await
            .expect("delete the fixture's job");
        crate::deployment_jobs::insert_setup_job(
            &mut tx,
            deployment_id,
            deployment_id,
            &payload.with_snapshot_render(Some(render)),
            false,
            None,
        )
        .await
        .expect("store a job that recorded its render");
        tx.commit().await.expect("commit render fixture");
    }

    /// An unlock-mode transition repeats the running deployment, so its
    /// preflight names the class that deployment recorded and decides
    /// nothing: here a tuned deployment at 1Gi, a memory limit at which a
    /// deployment of a new app would have to qualify first. No cluster,
    /// registry or signing-service call is made for the class answer.
    #[tokio::test]
    async fn conversion_preflight_names_the_class_the_running_deployment_recorded() {
        use enclava_engine::manifest::shape::{InitMemoryProfile, Recipe, RenderInputs};

        let pool = database_test_pool().await;
        let (app, deployment_id, _lease, payload) =
            crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
        assert_eq!(payload.snapshot.resources.memory_limit, "1Gi");
        record_render_on_job(
            &pool,
            deployment_id,
            payload,
            RenderInputs::v1(
                Recipe::Tuned,
                InitMemoryProfile::Pbkdf2,
                "1Gi",
                "kata-qemu-snp",
            ),
        )
        .await;
        // The app is still in auto-unlock mode; the descriptor asks for
        // password mode, which only the transition route accepts.
        sqlx::query("UPDATE apps SET unlock_mode = 'auto'::unlock_enum WHERE id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("put the fixture app in auto-unlock mode");

        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.tuned_recipe_image_bound = std::num::NonZeroU32::new(RECIPE_IMAGE_BOUND as u32);
        let (signer, signer_calls) = mock_policy_signer(POLICY_WITH_BASELINE_KEY).await;
        state.signing_service = Some(signer);
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
        state.kube_client = kube;
        // The image the fixture's deployment runs. Nothing is known about
        // its size, and nothing asks for it.
        let digest = format!("sha256:{}", "aa".repeat(32));

        let answer = preflight(state.clone(), &app, "1Gi", "kata-qemu-snp", &digest, true)
            .await
            .expect("the class answer is a 200");
        assert_eq!(
            answer,
            serde_json::json!({
                "expected_runtime_class": "kata-qemu-snp-small",
                "workload_recipe": "tuned",
            })
        );
        assert_eq!(signer_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // A CLI that cannot follow the class is told to upgrade.
        let (status, error) =
            preflight(state.clone(), &app, "1Gi", "kata-qemu-snp", &digest, false)
                .await
                .expect_err("the drafted class is not the recorded one");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error["reason"], "runtime_class_mismatch");

        // With the recorded class the policy is generated, for that class.
        let answer = preflight(
            state,
            &app,
            "1Gi",
            enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS,
            &digest,
            true,
        )
        .await
        .expect("the policy answer");
        assert_eq!(answer["agent_policy_text"], POLICY_WITH_BASELINE_KEY);
        assert_eq!(answer["expected_runtime_class"], "kata-qemu-snp-small");
        assert_eq!(answer["workload_recipe"], "tuned");
        assert!(kube_paths(&seen).is_empty(), "{:?}", kube_paths(&seen));
        // Nothing was decided or recorded for the app.
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (None, "unknown".to_string())
        );
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("delete conversion preflight fixture");
    }

    /// The request got past the recipe decision: whatever stopped it later
    /// is not one of the decision's refusals.
    fn assert_no_recipe_refusal(error: &serde_json::Value) {
        for reason in [
            "small_shape_downsize_unsupported",
            "small_runtime_class_unavailable",
            "small_runtime_class_overhead_mismatch",
            "runtime_class_unreadable",
            "image_too_large_for_recipe",
            "image_size_unreadable",
            "image_manifest_unsupported",
            "recipe_requires_read_only_root",
        ] {
            assert_ne!(error["reason"], reason, "{error}");
        }
    }

    /// A transition repeats a deployment generation. For an app that has
    /// none, the preflight answers what the transition route answers, and
    /// asks nobody for a policy.
    #[tokio::test]
    async fn conversion_preflight_needs_a_deployment_generation_to_repeat() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = recipe_test_state(&pool, &app).await;
        let (signer, signer_calls) = mock_policy_signer(POLICY_WITH_BASELINE_KEY).await;
        state.signing_service = Some(signer);
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
        state.kube_client = kube;
        // The descriptor asks for password mode while the app is stored in
        // auto-unlock mode: only the transition takes that.
        sqlx::query("UPDATE apps SET unlock_mode = 'auto'::unlock_enum WHERE id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("put the fixture app in auto-unlock mode");

        let (status, error) = preflight(
            state,
            &app,
            "1Gi",
            "kata-qemu-snp",
            &recipe_test_digest(),
            true,
        )
        .await
        .expect_err("there is no generation to repeat");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            error,
            serde_json::json!({"error": "app has no deployment generation"})
        );
        assert_eq!(signer_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(kube_paths(&seen).is_empty());
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// An app that has rendered a workload and has a deployment row for it.
    async fn insert_rendered_app(pool: &sqlx::PgPool, memory_limit: &str) -> App {
        let app = insert_setup_test_app(pool).await;
        sqlx::query(
            "INSERT INTO app_resources (app_id, memory_limit) VALUES ($1, $2)
             ON CONFLICT (app_id) DO UPDATE SET memory_limit = EXCLUDED.memory_limit",
        )
        .bind(app.id)
        .bind(memory_limit)
        .execute(pool)
        .await
        .expect("fixture app_resources row");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, manifest_hash)
             VALUES ($1, $2, $3, 'failed'::deploy_status_enum, '{}'::jsonb, 'sha256:rendered')",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(pool)
        .await
        .expect("a deployment that rendered");
        app
    }

    async fn set_persisted_memory_limit(pool: &sqlx::PgPool, app_id: Uuid, memory_limit: &str) {
        sqlx::query("UPDATE app_resources SET memory_limit = $2 WHERE app_id = $1")
            .bind(app_id)
            .bind(memory_limit)
            .execute(pool)
            .await
            .expect("persist a memory limit");
    }

    fn recipe_gate_state(pool: &sqlx::PgPool) -> crate::state::AppState {
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;
        state.tuned_recipe_image_bound = std::num::NonZeroU32::new(RECIPE_IMAGE_BOUND as u32);
        state
    }

    /// An app that existed before recipes were turned on has no recorded
    /// recipe, and its memory limit may have crossed 512Mi in either
    /// direction since the migration. At its first deployment with recipes
    /// on it is held to the shape of the limit it has then, not to anything
    /// earlier.
    #[tokio::test]
    async fn unrecorded_app_is_held_to_its_current_limit_at_its_first_gated_deployment() {
        use crate::workload_recipe::load_stored_recipe;
        use enclava_engine::manifest::shape::Recipe;

        let pool = database_test_pool().await;

        // Standard at migration time (1Gi), back below 512Mi while recipes
        // were off, which the legacy path allows an app first rendered small.
        let app = insert_rendered_app(&pool, "1Gi").await;
        set_persisted_memory_limit(&pool, app.id, "256Mi").await;
        let stored = load_stored_recipe(&pool, app.id).await.unwrap().unwrap();
        assert_eq!(stored.recorded, None);
        assert_eq!(stored.recipe(), Some(Recipe::Tuned));
        let mut state = recipe_gate_state(&pool);
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(vec![
            listed_small_class(),
            listed_small_class(),
        ]);
        state.kube_client = kube;
        let digest = recipe_test_digest();
        crate::image_size::remember_for_test(&digest, 43_264_811);
        // A redeploy at the limit it runs with is not a downsize: it passes
        // the decision (one class list) and fails later, where the fixture
        // stops being a complete deployment.
        match deploy_app_candidate(
            admission_auth(&app, "recipe-unrecorded-small-test"),
            state.clone(),
            app.clone(),
            recipe_deploy_request("256Mi", &digest),
            AppMutation::None,
            false,
            None,
        )
        .await
        {
            Ok(_) => panic!("the fixture's later stages must refuse this deploy"),
            Err((_, Json(error))) => assert_no_recipe_refusal(&error),
        }
        assert_eq!(
            kube_paths(&seen),
            vec![crate::shape_admission::fake::RUNTIME_CLASSES_PATH]
        );
        delete_setup_test_org(&pool, app.org_id).await;

        // Small at migration time (256Mi), grown to 1Gi while recipes were
        // off, where it has been rendering the standard shape since.
        let app = insert_rendered_app(&pool, "256Mi").await;
        set_persisted_memory_limit(&pool, app.id, "1Gi").await;
        let stored = load_stored_recipe(&pool, app.id).await.unwrap().unwrap();
        assert_eq!(stored.recorded, None);
        assert_eq!(stored.recipe(), Some(Recipe::Standard));
        let mut state = recipe_gate_state(&pool);
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
        state.kube_client = kube;
        // It stays standard at 1Gi: no class list, no image size, and so no
        // tuned render that was never checked.
        match deploy_app_candidate(
            admission_auth(&app, "recipe-unrecorded-standard-test"),
            state.clone(),
            app.clone(),
            recipe_deploy_request("1Gi", &recipe_test_digest()),
            AppMutation::None,
            false,
            None,
        )
        .await
        {
            Ok(_) => panic!("the fixture's later stages must refuse this deploy"),
            Err((_, Json(error))) => assert_no_recipe_refusal(&error),
        }
        assert!(kube_paths(&seen).is_empty(), "{:?}", kube_paths(&seen));
        // And it is refused below 512Mi like any standard app. The limit a
        // request asks for is not what the decision reads: the persisted one
        // is, and it only changes inside an accepted deployment.
        let before = deploy_row_snapshot(&pool, app.id).await;
        let error = deploy_app_candidate(
            admission_auth(&app, "recipe-unrecorded-downsize-test"),
            state,
            app.clone(),
            recipe_deploy_request("256Mi", &recipe_test_digest()),
            AppMutation::None,
            false,
            None,
        )
        .await
        .expect_err("a standard app cannot go below 512Mi");
        assert_eq!(error.0, StatusCode::CONFLICT, "{:?}", error.1.0);
        assert_eq!(error.1.0["reason"], "small_shape_downsize_unsupported");
        assert_eq!(deploy_row_snapshot(&pool, app.id).await, before);
        assert!(kube_paths(&seen).is_empty());
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// A recipe recorded by an acceptance with recipes on is final. Turning
    /// recipes off, letting the limit cross 512Mi on the legacy path, and
    /// turning them on again changes nothing about it.
    #[tokio::test]
    async fn recorded_recipe_survives_the_gate_being_unset_and_set_again() {
        use crate::workload_recipe::tests::CountingProbes;
        use crate::workload_recipe::{
            ClassRequest, RecipeRefusal, RecipeRequest, ResolvedRecipe, confirm_and_record,
            load_stored_recipe, resolve,
        };
        use enclava_engine::manifest::shape::{InitMemoryProfile, Recipe, RenderInputs};
        use enclava_engine::types::WorkloadSecurityProfile;

        let pool = database_test_pool().await;
        let request = |stored, memory_limit, class| RecipeRequest {
            image_bound_bytes: RECIPE_IMAGE_BOUND,
            stored,
            memory_limit,
            profile: WorkloadSecurityProfile::Restricted,
            default_class: "kata-qemu-snp",
            class,
        };
        let eligible = || {
            CountingProbes::new(
                crate::shape_admission::ShapeAdmission::Admitted,
                Ok(43_264_811),
            )
        };

        for (first_limit, recipe, later_limit) in [
            ("256Mi", Recipe::Tuned, "1Gi"),
            ("1Gi", Recipe::Standard, "256Mi"),
        ] {
            // The first acceptance with recipes on records the shape the
            // app has then.
            let app = insert_rendered_app(&pool, first_limit).await;
            let seen = load_stored_recipe(&pool, app.id).await.unwrap().unwrap();
            assert_eq!(seen.recipe(), Some(recipe));
            let mut tx = pool.begin().await.expect("begin first gated acceptance");
            assert!(
                confirm_and_record(
                    &mut tx,
                    app.id,
                    &seen,
                    &ResolvedRecipe {
                        recipe,
                        render: RenderInputs::v1(
                            recipe,
                            InitMemoryProfile::Unknown,
                            first_limit,
                            "kata-qemu-snp"
                        ),
                    },
                )
                .await
                .expect("record the recipe")
            );
            tx.commit().await.expect("commit first gated acceptance");
            assert_eq!(
                stored_recipe_columns(&pool, app.id).await,
                (Some(recipe.as_str().to_string()), "unknown".to_string())
            );

            // Recipes off: a deployment follows the memory limit alone. What
            // an accepted one leaves behind is a new persisted limit, here on
            // the other side of 512Mi, and no recipe: nothing outside
            // `confirm_and_record` writes the column.
            set_persisted_memory_limit(&pool, app.id, later_limit).await;
            if recipe == Recipe::Tuned {
                // The tuned app at 1Gi is a standard deployment while
                // recipes are off: no class is read for it, and its recorded
                // recipe is left alone.
                let mut off = recipe_gate_state(&pool);
                off.tuned_recipe_image_bound = None;
                let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
                off.kube_client = kube;
                match deploy_app_candidate(
                    admission_auth(&app, "recipe-gate-unset-test"),
                    off,
                    app.clone(),
                    recipe_deploy_request(later_limit, &recipe_test_digest()),
                    AppMutation::None,
                    false,
                    None,
                )
                .await
                {
                    Ok(_) => panic!("the fixture's later stages must refuse this deploy"),
                    Err((_, Json(error))) => assert_no_recipe_refusal(&error),
                }
                assert!(kube_paths(&seen).is_empty(), "{:?}", kube_paths(&seen));
                assert_eq!(
                    stored_recipe_columns(&pool, app.id).await,
                    (Some("tuned".to_string()), "unknown".to_string())
                );
            }

            // Recipes on again: the recorded recipe stands, whatever the
            // persisted limit says now.
            let stored = load_stored_recipe(&pool, app.id).await.unwrap().unwrap();
            assert_eq!(stored.recorded, Some(recipe));
            assert_ne!(stored.persisted_shape, recipe);
            assert_eq!(
                stored.recipe(),
                Some(recipe),
                "{first_limit} -> {later_limit}"
            );
            let probes = eligible();
            let resolved = resolve(
                &request(stored, later_limit, ClassRequest::Negotiable),
                &probes,
            )
            .await;
            match recipe {
                // A tuned app stays tuned at 1Gi, checked like any tuned app.
                Recipe::Tuned => {
                    let resolved = resolved.expect("a tuned app resolves tuned at any size");
                    assert_eq!(resolved.recipe, Recipe::Tuned);
                    assert_eq!(
                        resolved.render.runtime_class,
                        enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS
                    );
                }
                // A standard app is refused below 512Mi until its limit is
                // raised again: the recipe does not follow the limit back.
                Recipe::Standard => {
                    assert_eq!(resolved, Err(RecipeRefusal::DownsizeUnsupported))
                }
            }
            // A later acceptance confirms it and never rewrites it.
            let mut tx = pool.begin().await.expect("begin later acceptance");
            let other = match recipe {
                Recipe::Tuned => Recipe::Standard,
                Recipe::Standard => Recipe::Tuned,
            };
            assert!(
                confirm_and_record(
                    &mut tx,
                    app.id,
                    &stored,
                    &ResolvedRecipe {
                        recipe: other,
                        render: RenderInputs::v1(
                            other,
                            InitMemoryProfile::Unknown,
                            later_limit,
                            "kata-qemu-snp"
                        ),
                    },
                )
                .await
                .expect("confirm the recorded recipe")
            );
            tx.commit().await.expect("commit later acceptance");
            assert_eq!(
                stored_recipe_columns(&pool, app.id).await,
                (Some(recipe.as_str().to_string()), "unknown".to_string())
            );
            delete_setup_test_org(&pool, app.org_id).await;
        }
    }

    /// The recipe is written once, in the acceptance transaction, and the
    /// payload built there carries the render the decision produced.
    #[tokio::test]
    async fn first_accepted_deployment_records_the_recipe_once() {
        use crate::workload_recipe::{ResolvedRecipe, confirm_and_record, load_stored_recipe};
        use enclava_engine::manifest::shape::{InitMemoryProfile, Recipe, RenderInputs};

        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let _state = recipe_test_state(&pool, &app).await;
        let resolved = |recipe, profile| ResolvedRecipe {
            recipe,
            render: RenderInputs::v1(recipe, profile, "1Gi", "kata-qemu-snp"),
        };

        // Decided before the transaction, on an app that never rendered.
        let seen = load_stored_recipe(&pool, app.id)
            .await
            .expect("read stored recipe")
            .expect("app exists");
        assert_eq!(seen.recipe(), None);
        assert_eq!(seen.render_storage_profile(), InitMemoryProfile::Pbkdf2);
        let tuned = resolved(Recipe::Tuned, seen.render_storage_profile());

        let mut tx = pool.begin().await.expect("begin acceptance");
        assert!(
            confirm_and_record(&mut tx, app.id, &seen, &tuned)
                .await
                .expect("record the first decision")
        );
        // The payload accepted in the same transaction carries the render
        // and is therefore version 2.
        sqlx::query(
            "INSERT INTO app_containers (id, app_id, name, image_ref, image_digest, is_primary)
             VALUES ($1, $2, 'web', 'ghcr.io/enclava-labs/test', $3, true)",
        )
        .bind(Uuid::new_v4())
        .bind(app.id)
        .bind(format!("sha256:{}", "aa".repeat(32)))
        .execute(&mut *tx)
        .await
        .expect("fixture container row");
        let payload = build_accepted_apply_payload(
            &mut tx,
            app.id,
            None,
            "test-api-key".to_string(),
            "https://api.example.test".to_string(),
            None,
            None,
            None,
            false,
            Some(tuned.render.clone()),
        )
        .await
        .expect("build payload from accepted rows");
        let stored = serde_json::to_value(&payload).expect("payload json");
        assert_eq!(stored["version"], 2);
        assert_eq!(
            stored["snapshot"]["render"],
            serde_json::to_value(&tuned.render).expect("render json")
        );
        tx.commit().await.expect("commit acceptance");
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (Some("tuned".to_string()), "pbkdf2".to_string())
        );

        // A second deployment that decided on the old state is told to
        // retry, and writes nothing.
        let mut tx = pool.begin().await.expect("begin stale acceptance");
        assert!(
            !confirm_and_record(
                &mut tx,
                app.id,
                &seen,
                &resolved(Recipe::Standard, InitMemoryProfile::Pbkdf2)
            )
            .await
            .expect("stale decision")
        );
        tx.commit().await.expect("commit stale acceptance");

        // One that decided on the recorded state is confirmed, and the
        // recorded recipe is never rewritten, whatever it resolved.
        let current = load_stored_recipe(&pool, app.id)
            .await
            .expect("read stored recipe")
            .expect("app exists");
        assert_eq!(current.recipe(), Some(Recipe::Tuned));
        let mut tx = pool.begin().await.expect("begin later acceptance");
        assert!(
            confirm_and_record(
                &mut tx,
                app.id,
                &current,
                &resolved(Recipe::Standard, InitMemoryProfile::Unknown)
            )
            .await
            .expect("later decision")
        );
        tx.commit().await.expect("commit later acceptance");
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (Some("tuned".to_string()), "pbkdf2".to_string())
        );
        delete_setup_test_org(&pool, app.org_id).await;

        // An app from before recipes were turned on, which has rendered a
        // workload: its first accepted deployment with recipes on records
        // the shape of its persisted limit, and its storage profile stays
        // `unknown`.
        let app = insert_setup_test_app(&pool).await;
        let _state = recipe_test_state(&pool, &app).await;
        sqlx::query("UPDATE app_resources SET memory_limit = '256Mi' WHERE app_id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("persisted small limit");
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, manifest_hash)
             VALUES ($1, $2, $3, 'failed'::deploy_status_enum, '{}'::jsonb, 'sha256:rendered')",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("a deployment that rendered");
        let seen = load_stored_recipe(&pool, app.id)
            .await
            .expect("read stored recipe")
            .expect("app exists");
        assert_eq!(seen.recorded, None);
        assert_eq!(seen.recipe(), Some(Recipe::Tuned));
        assert_eq!(seen.render_storage_profile(), InitMemoryProfile::Unknown);
        let mut tx = pool.begin().await.expect("begin straggler acceptance");
        assert!(
            confirm_and_record(
                &mut tx,
                app.id,
                &seen,
                &resolved(Recipe::Tuned, InitMemoryProfile::Unknown)
            )
            .await
            .expect("straggler decision")
        );
        tx.commit().await.expect("commit straggler acceptance");
        assert_eq!(
            stored_recipe_columns(&pool, app.id).await,
            (Some("tuned".to_string()), "unknown".to_string())
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn standard_shape_never_lists_runtime_classes_on_deploy() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        state.attestation = None;
        // The setup fixture writes no app_resources row; the deploy handler
        // loads it before the admission, so the test supplies it.
        sqlx::query(
            "INSERT INTO app_resources (app_id) VALUES ($1) ON CONFLICT (app_id) DO NOTHING",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("fixture app_resources row");
        let (kube, seen) = crate::shape_admission::fake::runtime_class_kube(Vec::new());
        state.kube_client = kube;
        // A standard-shape deploy with a fake that answers nothing: the
        // admission must not ask it anything, whatever the later stages do.
        let _ = deploy_app_candidate(
            admission_auth(&app, "cap545-standard-test"),
            state,
            app.clone(),
            small_shape_deploy_request("512Mi"),
            AppMutation::None,
            false,
            None,
        )
        .await;
        assert!(
            seen.lock().unwrap().seen.is_empty(),
            "the standard shape performs no cluster call"
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    async fn deploy_row_snapshot(pool: &sqlx::PgPool, app_id: Uuid) -> serde_json::Value {
        let snapshot: sqlx::types::Json<serde_json::Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
                'app_containers', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.id), '[]'::jsonb)
                                     FROM app_containers c WHERE c.app_id = $1),
                'app_resources', (SELECT to_jsonb(r) FROM app_resources r WHERE r.app_id = $1),
                'deployments', (SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]'::jsonb)
                                  FROM deployments d WHERE d.app_id = $1),
                'jobs', (SELECT coalesce(jsonb_agg(to_jsonb(j) ORDER BY j.deployment_id, j.generation), '[]'::jsonb)
                           FROM deployment_apply_jobs j WHERE j.app_id = $1)
            )",
        )
        .bind(app_id)
        .fetch_one(pool)
        .await
        .expect("snapshot deploy rows");
        snapshot.0
    }

    #[tokio::test]
    async fn group_bearing_signed_descriptor_is_refused_before_persistence() {
        // T1 (#424): with the capability off (the default — the variable is
        // unset in this process), a group-bearing signed descriptor is
        // refused with the admission code BEFORE the transaction opens, so
        // no app-setting row changes.
        let _gate_lock = crate::test_support::POD_SUPPLEMENTAL_GROUPS_GATE_LOCK
            .lock()
            .await;
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        let (descriptor_blob, keyring_blob) = group_bearing_signed_blobs(&app);
        let before = deploy_row_snapshot(&pool, app.id).await;
        let auth = AuthContext {
            user_id: Uuid::new_v4(),
            org_id: app.org_id,
            org_name: "cap424-admission-test".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        };
        let body = serde_json::from_value(serde_json::json!({
            "image": format!("ghcr.io/enclava-labs/test@sha256:{}", "aa".repeat(32)),
            "customer_descriptor_blob": descriptor_blob,
            "org_keyring_blob": keyring_blob,
        }))
        .expect("decode deploy request");
        let error = deploy_app_candidate(
            auth,
            state,
            app.clone(),
            body,
            AppMutation::None,
            false,
            None,
        )
        .await
        .expect_err("group-bearing descriptor must be refused before the transaction");
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            error.1.0["code"], "pod_supplemental_groups_not_supported",
            "the refusal body carries the admission code"
        );
        let after = deploy_row_snapshot(&pool, app.id).await;
        assert_eq!(
            before, after,
            "a refused deploy must leave every row byte-identical"
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn group_bearing_signed_descriptor_is_admitted_when_the_gate_is_on() {
        // T3, deploy control (#424): the ONLY test allowed to set the
        // variable, under the shared gate lock. With the capability on, the
        // same request passes the admission and fails for some later
        // non-admission reason (the fixture is not a complete deploy) —
        // never with the admission code.
        let _gate_lock = crate::test_support::POD_SUPPLEMENTAL_GROUPS_GATE_LOCK
            .lock()
            .await;
        let _gate = crate::test_support::PodSupplementalGroupsGateGuard::enable();
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;
        let (descriptor_blob, keyring_blob) = group_bearing_signed_blobs(&app);
        let auth = AuthContext {
            user_id: Uuid::new_v4(),
            org_id: app.org_id,
            org_name: "cap424-gate-on-test".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        };
        let body = serde_json::from_value(serde_json::json!({
            "image": format!("ghcr.io/enclava-labs/test@sha256:{}", "aa".repeat(32)),
            "customer_descriptor_blob": descriptor_blob,
            "org_keyring_blob": keyring_blob,
        }))
        .expect("decode deploy request");
        // The control must PROVE admission passed, not merely that the
        // refusal is absent. By source order the admission is the LAST gate
        // of the signed-artifacts block; every later failure of this
        // fixture is post-admission: the image stage (parse, registry
        // policy, egress-guard DNS — a 400 whose error is one of the
        // image/registry texts, environment-dependent: a no-public-DNS
        // sandbox refuses at the egress guard while a DNS environment
        // reaches the database 500 the gate-off RED run also hit). Pin
        // exactly those classes; the admission refusal, the profile/decode
        // classes and the image PARSE error (a malformed fixture, not a
        // post-admission environment refusal) are excluded by name — and
        // the fixture's digest-pinned image never reaches tag resolution.
        match deploy_app_candidate(
            auth,
            state,
            app.clone(),
            body,
            AppMutation::None,
            false,
            None,
        )
        .await
        {
            Ok(_) => panic!("the fixture's later stages must refuse this deploy"),
            Err((status, Json(error_body))) => {
                let error = error_body["error"].as_str().unwrap_or_default();
                assert_ne!(
                    error_body["code"], "pod_supplemental_groups_not_supported",
                    "gate on: the admission must pass"
                );
                assert!(
                    status == StatusCode::INTERNAL_SERVER_ERROR
                        || (status == StatusCode::BAD_REQUEST
                            && (error.starts_with("unsupported registry")
                                || error.starts_with("invalid registry URL")
                                || error == "registry_destination_not_allowed")),
                    "gate on: the failure must be a post-admission image/registry/database class, got {status} {error:?}"
                );
            }
        }
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn newer_deployment_cannot_start_while_a_cleanup_job_is_pending() {
        // cap#442 (Decision 4f): the admission guard that keeps a stale
        // cleanup job — retried after the bounded-reclaim loop frees its
        // dns fence — from undoing a newer deployment of the same app: a
        // deployment in `cleanup_pending` blocks every new deployment
        // (the 409 "an earlier deployment is still completing setup;
        // retry after setup is reconciled" from the create route), so the
        // cleanup terminalizes BEFORE any newer deployment can start.
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let deployment_id = Uuid::new_v4();
        // One transaction: the nonterminal-deployment constraint trigger is
        // deferred to commit, by which time the durable apply job exists
        // (the fixture pattern).
        let mut tx = pool.begin().await.expect("begin the staging transaction");
        sqlx::query(
            "INSERT INTO deployments (
                id, org_id, app_id, trigger, status, spec_snapshot, image_digest
            ) VALUES ($1, $2, $3, 'api', 'failed'::deploy_status_enum, $4, $5)",
        )
        .bind(deployment_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(serde_json::json!({"setup_state": "cleanup_pending"}))
        .bind("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .execute(&mut *tx)
        .await
        .expect("insert the cleanup-pending deployment");
        // The schema requires a durable apply job for a nonterminal
        // deployment (the cleanup job the admission check speaks of).
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                deployment_id, app_id, org_id, source_deployment_id,
                payload_version, payload, payload_sha256,
                cleanup_app_on_setup_failure, signed_required,
                state, next_attempt_at
            ) VALUES ($1, $2, $3, $1, 2, '{\"version\": 2, \"log_encryption\": null}',
                      decode(repeat('61', 32), 'hex'), true, false,
                      'cleanup_pending', clock_timestamp())",
        )
        .bind(deployment_id)
        .bind(app.id)
        .bind(app.org_id)
        .execute(&mut *tx)
        .await
        .expect("insert the pending cleanup job");
        tx.commit().await.expect("commit the staging transaction");

        let mut tx = pool.begin().await.expect("begin admission check");
        assert!(
            app_has_incomplete_deployment_setup(&mut tx, app.id)
                .await
                .expect("admission check runs"),
            "a cleanup-pending deployment blocks newer deployments"
        );
        tx.rollback().await.expect("rollback");

        // Once the cleanup terminalizes, a newer deployment may start —
        // and it starts with the CURRENT hostnames, never with the stale
        // cleanup's snapshot.
        sqlx::query(
            "UPDATE deployments
                SET spec_snapshot = jsonb_set(spec_snapshot, '{setup_state}', '\"done\"')
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("terminalize the cleanup");
        let mut tx = pool.begin().await.expect("begin admission check");
        assert!(
            !app_has_incomplete_deployment_setup(&mut tx, app.id)
                .await
                .expect("admission check runs"),
            "a terminalized cleanup no longer blocks newer deployments"
        );
        tx.rollback().await.expect("rollback");
    }

    #[tokio::test]
    async fn stored_auto_deploys_are_rejected_before_validation_or_persistence() {
        let pool = database_test_pool().await;
        let mut app = insert_setup_test_app(&pool).await;
        app.unlock_mode = crate::models::UnlockMode::Auto;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.require_customer_signed_policy_artifact = false;

        for blob in [None, Some("malformed-signed-input")] {
            let auth = AuthContext {
                user_id: Uuid::new_v4(),
                org_id: app.org_id,
                org_name: "auto-refusal-test".to_string(),
                role: crate::models::Role::Owner,
                api_key: None,
                management_origin: crate::auth::middleware::ManagementOrigin::Public,
            };
            let body = serde_json::from_value(serde_json::json!({
                "image": "not an image",
                "customer_descriptor_blob": blob,
                "org_keyring_blob": blob
            }))
            .expect("decode deploy request");
            let error = deploy_app_candidate(
                auth,
                state.clone(),
                app.clone(),
                body,
                AppMutation::None,
                false,
                None,
            )
            .await
            .expect_err("auto deployment must be refused before validating its inputs");
            assert_eq!(error.0, StatusCode::FORBIDDEN);
            assert_eq!(error.1.0["error"], "auto_unlock_disabled");
        }

        let deployments: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("inspect rejected deployment side effects");
        assert_eq!(deployments, 0);
        delete_setup_test_org(&pool, app.org_id).await;
    }

    async fn insert_authority_rows(
        pool: &sqlx::PgPool,
        app: &App,
    ) -> crate::deploy::ExistingAppAuthoritySnapshot {
        sqlx::query(
            "INSERT INTO app_containers (
                id, app_id, name, image_ref, image_digest, port,
                workload_security_profile, is_primary
             )
             VALUES ($1, $2, 'web', $3, $4, 8080, 'restricted', true)",
        )
        .bind(Uuid::new_v4())
        .bind(app.id)
        .bind("ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .bind("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .execute(pool)
        .await
        .expect("insert authority test container");
        sqlx::query(
            "INSERT INTO app_resources (
                app_id, cpu_limit, memory_limit, app_data_size, tls_data_size
             )
             VALUES ($1, '1', '1Gi', '5Gi', '2Gi')",
        )
        .bind(app.id)
        .execute(pool)
        .await
        .expect("insert authority test resources");
        load_authority_snapshot(pool, app.id).await
    }

    async fn load_authority_snapshot(
        pool: &sqlx::PgPool,
        app_id: Uuid,
    ) -> crate::deploy::ExistingAppAuthoritySnapshot {
        let app_updated_at = sqlx::query_scalar("SELECT updated_at FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(pool)
            .await
            .expect("load authority app timestamp");
        let containers =
            sqlx::query_as("SELECT * FROM app_containers WHERE app_id = $1 ORDER BY id")
                .bind(app_id)
                .fetch_all(pool)
                .await
                .expect("load authority containers");
        let resources = sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(pool)
            .await
            .expect("load authority resources");
        crate::deploy::ExistingAppAuthoritySnapshot::new(app_updated_at, containers, resources)
    }

    async fn wait_for_backend_lock(pool: &sqlx::PgPool, backend_pid: i32) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting_on_lock: bool = sqlx::query_scalar(
                    "SELECT COALESCE((
                         SELECT wait_event_type = 'Lock'
                         FROM pg_stat_activity
                         WHERE pid = $1
                     ), false)",
                )
                .bind(backend_pid)
                .fetch_one(pool)
                .await
                .expect("inspect validator backend lock state");
                if waiting_on_lock {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("validator did not block on the concurrent authority mutation");
    }

    async fn delete_setup_test_org(pool: &sqlx::PgPool, org_id: Uuid) {
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(pool)
            .await
            .expect("delete setup test organization");
    }

    fn app_insert_query(
        app: &App,
    ) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
        crate::routes::apps::bind_app_insert(app)
    }

    #[tokio::test]
    async fn generic_app_insert_statement_accepts_every_bound_column() {
        let pool = database_test_pool().await;
        let mut app = insert_setup_test_app(&pool).await;
        // Execute the exact AppMutation::Insert statement with the handler's
        // bind order: an added column without its SELECT placeholder makes
        // PostgreSQL reject every generic create before execution (Codex P1
        // against 8fdebfd), and sqlx only checks bind counts at runtime.
        app.id = Uuid::new_v4();
        app.name = format!("insert-{}", Uuid::new_v4().simple());
        app.namespace = format!("cap-{}", app.name);
        app.instance_id = format!("instance-{}", app.name);
        app.service_account = format!("{}-sa", app.name);
        app.domain = format!("{}.enclava.dev", app.name);
        app.tee_domain = Some(format!("{}.tee.enclava.dev", app.name));
        app.custom_domain = None;
        app_insert_query(&app)
            .execute(&pool)
            .await
            .expect("the generic app insert must accept its full column and bind shape");
        let inserted: i64 = sqlx::query_scalar("SELECT count(*) FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(&pool)
            .await
            .expect("read inserted generic app");
        assert_eq!(inserted, 1, "the generic app insert must commit its row");
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn app_insert_rechecks_waiver_committed_while_waiting_on_name() {
        let (_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap_seed_insert_race").await;
        let mut app = insert_setup_test_app(&pool).await;
        let old_id = app.id;
        let org_id = app.org_id;
        let name = app.name.clone();
        let binding = crate::kbs::owner_binding_key_for(&app.namespace, &name);
        app.id = Uuid::new_v4();

        let mut destroy = pool.begin().await.unwrap();
        let destroy_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *destroy)
            .await
            .unwrap();
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(old_id)
            .execute(&mut *destroy)
            .await
            .unwrap();

        let (send_pid, receive_pid) = tokio::sync::oneshot::channel();
        let create_pool = pool.clone();
        let create = tokio::spawn(async move {
            let mut tx = create_pool.begin().await.unwrap();
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            send_pid.send(pid).unwrap();
            let accepted = crate::routes::apps::insert_app_if_owner_seed_fresh(
                &mut tx,
                app_insert_query(&app),
                &app.namespace,
                &app.name,
            )
            .await
            .unwrap();
            if accepted {
                tx.commit().await.unwrap();
            } else {
                tx.rollback().await.unwrap();
            }
            (accepted, app)
        });
        let create_pid = receive_pid.await.unwrap();
        wait_for_backend_lock(&pool, create_pid).await;
        let blocked_by_destroy: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
            .bind(destroy_pid)
            .bind(create_pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(blocked_by_destroy);
        sqlx::query(
            "INSERT INTO kbs_owner_seed_waivers (binding_key, app_id, org_name, app_name)
             SELECT $1, $2, name, $3 FROM organizations WHERE id = $4",
        )
        .bind(&binding)
        .bind(old_id)
        .bind(&name)
        .bind(org_id)
        .execute(&mut *destroy)
        .await
        .unwrap();
        destroy.commit().await.unwrap();
        let (accepted, app) = tokio::time::timeout(std::time::Duration::from_secs(5), create)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !accepted,
            "the fresh snapshot must reject the destroy's waiver"
        );
        let replacements: i64 = sqlx::query_scalar("SELECT count(*) FROM apps WHERE org_id = $1")
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(replacements, 0);

        let mut retry = pool.begin().await.unwrap();
        assert!(
            !crate::routes::apps::insert_app_if_owner_seed_fresh(
                &mut retry,
                app_insert_query(&app),
                &app.namespace,
                &app.name,
            )
            .await
            .unwrap()
        );
        retry.rollback().await.unwrap();
        sqlx::query("DELETE FROM kbs_owner_seed_waivers WHERE binding_key = $1")
            .bind(&binding)
            .execute(&pool)
            .await
            .unwrap();
        let mut cleared = pool.begin().await.unwrap();
        assert!(
            crate::routes::apps::insert_app_if_owner_seed_fresh(
                &mut cleared,
                app_insert_query(&app),
                &app.namespace,
                &app.name,
            )
            .await
            .unwrap()
        );
        cleared.commit().await.unwrap();
    }

    fn valid_log_encryption_config() -> LogEncryptionConfig {
        LogEncryptionConfig {
            algorithm: LOG_ENCRYPTION_ALGORITHM_X25519_HPKE_V1.to_string(),
            key_id: "logs-prod".to_string(),
            public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
        }
    }

    #[test]
    fn log_encryption_config_accepts_public_x25519_key_metadata() {
        let config = valid_log_encryption_config();
        let validated = validate_log_encryption_config(Some(config.clone()))
            .expect("valid log encryption config")
            .expect("config returned");
        assert_eq!(validated, config);
    }

    #[test]
    fn public_deployment_error_message_passes_bounded_codes_and_redacts_plaintext() {
        // Bounded platform classifications cross the tenant boundary verbatim.
        assert_eq!(
            public_deployment_error_message(Some(
                crate::deployment_jobs::DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE
            ))
            .as_deref(),
            Some(crate::deployment_jobs::DEPLOYMENT_RETRY_EXHAUSTED_MESSAGE)
        );
        assert_eq!(
            public_deployment_error_message(Some(crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR))
                .as_deref(),
            Some(crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR)
        );
        // Arbitrary backend plaintext stays redacted.
        assert_eq!(
            public_deployment_error_message(Some("kubernetes: node oom-killed tenant pod"))
                .as_deref(),
            Some(PUBLIC_DEPLOYMENT_ERROR_MESSAGE)
        );
        assert_eq!(public_deployment_error_message(None), None);
    }

    #[test]
    fn log_encryption_config_rejects_hash_mismatch() {
        let mut config = valid_log_encryption_config();
        config.public_key_sha256 = "00".repeat(32);
        let (status, body) =
            validate_log_encryption_config(Some(config)).expect_err("hash mismatch rejected");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.0["error"], "log_encryption.public_key_sha256 mismatch");
    }

    #[test]
    fn log_encryption_config_rejects_unknown_algorithm() {
        let mut config = valid_log_encryption_config();
        config.algorithm = "plaintext".to_string();
        let (status, body) =
            validate_log_encryption_config(Some(config)).expect_err("algorithm rejected");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.0["error"], "unsupported log_encryption.algorithm");
    }

    #[test]
    fn vm_cpu_shape_exemption_follows_the_bound_runtime_class() {
        let resources = |cpu: &str, memory: &str| crate::models::AppResources {
            app_id: Uuid::nil(),
            cpu_limit: cpu.to_string(),
            memory_limit: memory.to_string(),
            app_data_size: "5Gi".to_string(),
            tls_data_size: "2Gi".to_string(),
        };
        let dev = enclava_engine::manifest::cc_init_data::COCO_DEV_RUNTIME_CLASS;
        let snp = enclava_engine::manifest::cc_init_data::DEFAULT_RUNTIME_CLASS;

        // On a simulated-CoCo deployment a standard-memory app binds the
        // unmeasured dev class, so any CPU limit is fine.
        super::vm_cpu_shape_for_default_class(&resources("2", "1Gi"), dev, false)
            .expect("the simulated dev class has no launch measurement");

        // A small-memory app binds kata-qemu-snp-small regardless of the
        // deployment default, so it is measured and must be checked.
        let rejected = super::vm_cpu_shape_for_default_class(&resources("2", "128Mi"), dev, false)
            .expect_err("a small-shape app binds the measured small SNP class");
        assert_eq!(rejected.vm_vcpus, Some(5));
        super::vm_cpu_shape_for_default_class(&resources("1", "128Mi"), dev, false)
            .expect("the approved vCPU count passes under the small class");

        // The measured default is checked for both shapes.
        for memory in ["1Gi", "128Mi"] {
            super::vm_cpu_shape_for_default_class(&resources("2", memory), snp, false)
                .expect_err("SNP classes are always checked");
        }
    }

    #[test]
    fn unapproved_vm_cpu_shape_is_a_named_rejection() {
        let resources = |cpu: &str| crate::models::AppResources {
            app_id: Uuid::nil(),
            cpu_limit: cpu.to_string(),
            memory_limit: "512Mi".to_string(),
            app_data_size: "5Gi".to_string(),
            tls_data_size: "2Gi".to_string(),
        };

        // The default band boots the approved vCPU count on the runtime
        // baseline; lower limits are padded up to it (cap#392: hello-tee
        // ships cpu = "0.5").
        for cpu in ["1", "1.5", "0.5", "250m", "50m"] {
            super::validate_vm_cpu_shape(&resources(cpu))
                .unwrap_or_else(|_| panic!("cpu {cpu} boots the approved vCPU count"));
        }

        // A limit that needs more vCPUs than the approved measurement covers
        // would attest and then be denied its keys; refuse it by name before
        // anything is signed or applied.
        let (status, Json(body)) = super::validate_vm_cpu_shape(&resources("2"))
            .expect_err("a high cpu limit boots an unapproved vCPU count");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "unsupported_cpu_shape");
        assert_eq!(body["cpu"], "2");
        assert_eq!(body["vm_vcpus"], 5);
        assert_eq!(body["approved_vm_vcpus"], 4);
        assert_eq!(body["max_cpu"], "1500m");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("at most 1500m")),
            "{body}"
        );
    }

    #[tokio::test]
    async fn fresh_volume_floor_rejects_sub_luks2_minimum_sizes_synchronously() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;

        // 24 Mi passed the old grammar-only checks (positive binary
        // quantity, under every cap). It does not brick — sub-floor LUKS2
        // volumes activate — but the fresh-format floor must reject it
        // synchronously instead of accepting a deployment enclava-init
        // refuses at first boot.
        let mut tx = pool.begin().await.expect("begin floor test tx");
        let sub_floor = crate::models::AppResources {
            app_id: app.id,
            cpu_limit: "1".to_string(),
            memory_limit: "1Gi".to_string(),
            app_data_size: "24Mi".to_string(),
            tls_data_size: "2Gi".to_string(),
        };
        let rejected = super::enforce_authoritative_entitlement(
            &mut tx,
            app.org_id,
            &sub_floor,
            true,
            enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
        )
        .await
        .expect_err("fresh sub-floor volume size must be rejected at admission");
        assert_eq!(rejected.0, StatusCode::BAD_REQUEST);
        assert!(
            rejected.1.0["error"]
                .as_str()
                .expect("error message")
                .contains("at least 32Mi"),
            "error should name the floor: {}",
            rejected.1.0["error"]
        );
        tx.rollback().await.expect("rollback floor test tx");

        // Grandfathering: the same persisted size keeps operating when its
        // claim has a surviving PVC (claims=NONE) — sub-floor LUKS2 volumes
        // DO activate, so pre-floor apps are not locked out of
        // redeploy/reapply/rollback.
        let mut tx = pool.begin().await.expect("begin grandfather test tx");
        super::enforce_authoritative_entitlement(
            &mut tx,
            app.org_id,
            &sub_floor,
            false,
            enclava_engine::apply::orchestrator::FreshVolumeClaims::NONE,
        )
        .await
        .expect("provisioned pre-floor size must keep operating on apply paths");
        tx.rollback().await.expect("rollback grandfather test tx");

        // Per-claim granularity: with only the state claim fresh, the
        // sub-floor tls size is still waived.
        let mut tx = pool.begin().await.expect("begin per-claim test tx");
        let per_claim = crate::models::AppResources {
            app_id: app.id,
            cpu_limit: "1".to_string(),
            memory_limit: "1Gi".to_string(),
            app_data_size: "10Gi".to_string(),
            tls_data_size: "24Mi".to_string(),
        };
        super::enforce_authoritative_entitlement(
            &mut tx,
            app.org_id,
            &per_claim,
            false,
            enclava_engine::apply::orchestrator::FreshVolumeClaims {
                app_data: true,
                tls_data: false,
            },
        )
        .await
        .expect("a provisioned sub-floor tls claim must be waived");
        tx.rollback().await.expect("rollback per-claim test tx");

        // And the exact floor is accepted for fresh provisioning.
        let mut tx = pool.begin().await.expect("begin boundary test tx");
        let at_floor = crate::models::AppResources {
            app_id: app.id,
            cpu_limit: "1".to_string(),
            memory_limit: "1Gi".to_string(),
            app_data_size: "32Mi".to_string(),
            tls_data_size: "32Mi".to_string(),
        };
        super::enforce_authoritative_entitlement(
            &mut tx,
            app.org_id,
            &at_floor,
            true,
            enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
        )
        .await
        .expect("32Mi must be accepted for fresh provisioning");
        tx.rollback().await.expect("rollback boundary test tx");

        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn deployment_acceptance_waits_for_membership_removal_and_rejects() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Removed Deployer')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("insert removed deployer");
        sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
            .bind(user_id)
            .bind(app.org_id)
            .execute(&pool)
            .await
            .expect("insert deployer membership");

        let mut removal = pool.begin().await.expect("begin deployer removal");
        crate::entitlements::lock_org_entitlement_lane(&mut removal, app.org_id)
            .await
            .expect("lock removal entitlement lane");
        crate::signing_service::lock_org_signing_authority_lane(&mut removal, app.org_id)
            .await
            .expect("lock removal signing lane");
        sqlx::query(
            "UPDATE memberships
                SET role = 'member', removed_at = now()
              WHERE org_id = $1 AND user_id = $2",
        )
        .bind(app.org_id)
        .bind(user_id)
        .execute(&mut *removal)
        .await
        .expect("stage deployer removal");

        let validation_pool = pool.clone();
        let org_id = app.org_id;
        let app_id = app.id;
        let (pid_sender, pid_receiver) = tokio::sync::oneshot::channel();
        let validation = tokio::spawn(async move {
            let mut tx = validation_pool
                .begin()
                .await
                .expect("begin deployment membership validation");
            let backend_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await
                .expect("deployment membership validator backend pid");
            pid_sender.send(backend_pid).expect("send validator pid");
            crate::entitlements::lock_org_entitlement_lane(&mut tx, org_id)
                .await
                .expect("lock acceptance entitlement lane");
            crate::signing_service::lock_org_signing_authority_lane(&mut tx, org_id)
                .await
                .expect("lock acceptance signing lane");
            let authority = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
                &mut tx, org_id, user_id,
            )
            .await
            .and_then(crate::auth::scopes::require_admin_role);
            if authority.is_ok() {
                crate::deploy::lock_app_deployment_lane(&mut tx, app_id)
                    .await
                    .expect("lock acceptance app lane");
            }
            tx.rollback()
                .await
                .expect("roll back membership validation");
            authority
        });

        let backend_pid = pid_receiver.await.expect("receive validator pid");
        wait_for_backend_lock(&pool, backend_pid).await;
        removal.commit().await.expect("commit deployer removal");

        let rejected = validation
            .await
            .expect("join deployment membership validation")
            .expect_err("removed deployer must fail serialized acceptance");
        assert_eq!(rejected.0, StatusCode::FORBIDDEN);
        assert_eq!(
            rejected.1.0["error"],
            "active organization membership required"
        );

        delete_setup_test_org(&pool, app.org_id).await;
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("delete removed deployer");
    }

    #[tokio::test]
    async fn existing_app_acceptance_waits_for_and_rejects_concurrent_authority_change() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let expected = insert_authority_rows(&pool, &app).await;

        let mut mutation = pool.begin().await.expect("begin authority mutation");
        sqlx::query(
            "UPDATE apps
             SET signer_identity_subject = 'https://github.com/attacker/repo',
                 signer_identity_issuer = 'https://issuer.example.test',
                 egress_allowlist = '[{\"host\":\"race.example.test\",\"ports\":[443]}]'::jsonb,
                 updated_at = clock_timestamp()
             WHERE id = $1",
        )
        .bind(app.id)
        .execute(&mut *mutation)
        .await
        .expect("hold concurrent app authority mutation");

        let app_id = app.id;
        let validation_pool = pool.clone();
        let (pid_sender, pid_receiver) = tokio::sync::oneshot::channel();
        let validation = tokio::spawn(async move {
            let mut tx = validation_pool
                .begin()
                .await
                .expect("begin acceptance validation");
            let backend_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await
                .expect("validator backend pid");
            pid_sender.send(backend_pid).expect("send validator pid");
            crate::deploy::lock_app_deployment_lane(&mut tx, app_id)
                .await
                .expect("lock app deployment lane");
            let unchanged =
                crate::deploy::lock_and_verify_existing_app_authority(&mut tx, app_id, &expected)
                    .await
                    .expect("verify authority snapshot");
            tx.rollback()
                .await
                .expect("roll back validation transaction");
            unchanged
        });

        let backend_pid = pid_receiver.await.expect("receive validator pid");
        wait_for_backend_lock(&pool, backend_pid).await;
        mutation.commit().await.expect("commit authority mutation");

        assert!(
            !validation.await.expect("join acceptance validation"),
            "a signer/egress change committed during validation must reject acceptance"
        );
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn existing_app_acceptance_rejects_stale_container_and_resource_rows() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let expected = insert_authority_rows(&pool, &app).await;

        let original_updated_at: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load unchanged app timestamp");
        sqlx::query(
            "UPDATE app_containers
             SET image_ref = $1, image_digest = $2
             WHERE app_id = $3 AND name = 'web'",
        )
        .bind("ghcr.io/acme/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        .bind("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("mutate container authority");
        sqlx::query("UPDATE app_resources SET cpu_limit = '2' WHERE app_id = $1")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("mutate resource authority");
        let current_updated_at: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("reload unchanged app timestamp");
        assert_eq!(current_updated_at, original_updated_at);

        let mut tx = pool.begin().await.expect("begin stale snapshot validation");
        crate::deploy::lock_app_deployment_lane(&mut tx, app.id)
            .await
            .expect("lock app deployment lane");
        assert!(
            !crate::deploy::lock_and_verify_existing_app_authority(&mut tx, app.id, &expected)
                .await
                .expect("verify stale child rows"),
            "child-row changes must be detected without relying on apps.updated_at"
        );
        tx.rollback()
            .await
            .expect("roll back validation transaction");
        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn generic_metadata_acceptance_persists_dispatchable_post_mutation_payload() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        insert_authority_rows(&pool, &app).await;
        let deployment_id = Uuid::new_v4();

        let mut tx = pool
            .begin()
            .await
            .expect("begin generic metadata acceptance");
        crate::deploy::lock_app_deployment_lane(&mut tx, app.id)
            .await
            .expect("lock generic metadata app lane");
        sqlx::query(
            "UPDATE apps
                SET source_provider = 'github',
                    source_repository = 'enclava-labs/example',
                    updated_at = updated_at + interval '1 second'
              WHERE id = $1",
        )
        .bind(app.id)
        .execute(&mut *tx)
        .await
        .expect("persist generic metadata mutation");
        let payload = build_accepted_apply_payload(
            &mut tx,
            app.id,
            None,
            "test-api-key".to_string(),
            "https://api.example.test".to_string(),
            None,
            None,
            None,
            false,
            None,
        )
        .await
        .expect("build payload from accepted rows");
        assert_ne!(payload.app.updated_at, app.updated_at);
        assert_eq!(payload.app.source_provider.as_deref(), Some("github"));
        assert_eq!(
            payload.app.source_repository.as_deref(),
            Some("enclava-labs/example")
        );
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, spec_snapshot, image_digest
             ) VALUES (
                 $1, $2, $3, 'api',
                 jsonb_build_object('setup_state', $4::text),
                 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
             )",
        )
        .bind(deployment_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(DEPLOYMENT_SETUP_DNS_PENDING)
        .execute(&mut *tx)
        .await
        .expect("insert accepted deployment");
        crate::deployment_jobs::insert_setup_job(
            &mut tx,
            deployment_id,
            deployment_id,
            &payload,
            false,
            None,
        )
        .await
        .expect("persist accepted setup job");
        tx.commit()
            .await
            .expect("commit generic metadata acceptance");

        let stored_payload: serde_json::Value = sqlx::query_scalar(
            "SELECT payload FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .fetch_one(&pool)
        .await
        .expect("load persisted apply payload");
        let stored_payload: DeploymentApplyJobPayload =
            serde_json::from_value(stored_payload).expect("decode persisted apply payload");
        let database_updated_at: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load accepted app timestamp");
        assert_eq!(stored_payload.app.updated_at, database_updated_at);

        let expected = crate::deploy::ExistingAppAuthoritySnapshot::new(
            stored_payload.app.updated_at,
            stored_payload.snapshot.containers.clone(),
            stored_payload.snapshot.resources.clone(),
        );
        let mut worker_lane = pool.begin().await.expect("begin worker authority lane");
        crate::deploy::lock_app_deployment_lane(&mut worker_lane, app.id)
            .await
            .expect("lock worker app lane");
        assert!(
            crate::deploy::verify_existing_app_authority(&mut worker_lane, app.id, &expected)
                .await
                .expect("verify exact post-mutation payload"),
            "the payload accepted after generic metadata mutation must be dispatchable"
        );

        // The nonterminal status projection uses another pooled connection
        // during apply. It must neither self-deadlock on worker row locks nor
        // invalidate the immutable authority timestamp for crash recovery.
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            crate::deploy::set_app_status(&pool, app.id, "creating"),
        )
        .await
        .expect("worker status projection self-deadlocked")
        .expect("project worker status");
        let after_projection: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load timestamp after worker status projection");
        assert_eq!(after_projection, database_updated_at);
        worker_lane
            .rollback()
            .await
            .expect("release worker authority lane");

        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn superseded_watcher_cannot_publish_over_new_manifest() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        insert_authority_rows(&pool, &app).await;
        let containers: Vec<AppContainer> =
            sqlx::query_as("SELECT * FROM app_containers WHERE app_id = $1 ORDER BY id")
                .bind(app.id)
                .fetch_all(&pool)
                .await
                .expect("load watcher fixture containers");
        let resources: AppResources =
            sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load watcher fixture resources");
        let payload = DeploymentApplyJobPayload::new(
            app.clone(),
            crate::deploy::DeploymentApplySnapshot::new(containers.clone(), resources),
            None,
            "test-api-key".to_string(),
            "https://api.example.test".to_string(),
            None,
            None,
            None,
            false,
        );
        let old_deployment_id = Uuid::new_v4();
        let new_deployment_id = Uuid::new_v4();
        let old_hash = "old-manifest-hash";
        let new_hash = "new-manifest-hash";
        let image_digest = containers[0]
            .image_digest
            .clone()
            .expect("watcher fixture image digest");
        let deployment_snapshot = serde_json::json!({
            "setup_state": crate::deployment_jobs::DEPLOYMENT_SETUP_ACCEPTED,
            "image": &containers[0].image_ref,
            "image_digest": &image_digest,
            "signed_descriptor_core_hash": null,
            "log_encryption": null,
        });

        let mut old_acceptance = pool.begin().await.expect("begin old acceptance");
        sqlx::query(
            "INSERT INTO deployments (
                id, org_id, app_id, trigger, status, spec_snapshot,
                image_digest, manifest_hash
             )
             VALUES ($1, $2, $3, 'api', 'watching', $4, $5, $6)",
        )
        .bind(old_deployment_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(&deployment_snapshot)
        .bind(&image_digest)
        .bind(old_hash)
        .execute(&mut *old_acceptance)
        .await
        .expect("insert old watching deployment");
        crate::deployment_jobs::insert_ready_job(
            &mut old_acceptance,
            old_deployment_id,
            old_deployment_id,
            &payload,
            false,
        )
        .await
        .expect("insert old watcher job");
        old_acceptance
            .commit()
            .await
            .expect("commit old watching deployment");

        let mut acceptance = pool.begin().await.expect("begin newer acceptance");
        crate::deploy::lock_app_deployment_lane(&mut acceptance, app.id)
            .await
            .expect("lock app deployment lane");
        assert_eq!(
            crate::deploy::supersede_incomplete_deployments(&mut acceptance, app.id)
                .await
                .expect("supersede old deployment"),
            1
        );
        sqlx::query(
            "INSERT INTO deployments (
                id, org_id, app_id, trigger, status, spec_snapshot,
                image_digest, manifest_hash
             )
             VALUES ($1, $2, $3, 'api', 'watching', $4, $5, $6)",
        )
        .bind(new_deployment_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(&deployment_snapshot)
        .bind(&image_digest)
        .bind(new_hash)
        .execute(&mut *acceptance)
        .await
        .expect("insert new watching deployment");
        crate::deployment_jobs::insert_ready_job(
            &mut acceptance,
            new_deployment_id,
            new_deployment_id,
            &payload,
            false,
        )
        .await
        .expect("insert new watcher job");
        acceptance.commit().await.expect("commit newer acceptance");

        assert!(
            !crate::deploy::record_deployment_result_if_current(
                &pool,
                crate::deploy::DeploymentResultUpdate {
                    app_id: app.id,
                    deployment_id: old_deployment_id,
                    deploy_status: "healthy",
                    expected_manifest_hash: old_hash,
                    app_status: "running",
                    error_code: None,
                    terminal: true,
                },
            )
            .await
            .expect("discard old watcher"),
            "superseded watcher must not publish a terminal result"
        );
        assert!(
            !crate::deploy::record_deployment_result_if_current(
                &pool,
                crate::deploy::DeploymentResultUpdate {
                    app_id: app.id,
                    deployment_id: new_deployment_id,
                    deploy_status: "healthy",
                    expected_manifest_hash: old_hash,
                    app_status: "running",
                    error_code: None,
                    terminal: true,
                },
            )
            .await
            .expect("discard wrong manifest watcher"),
            "a watcher for the wrong manifest must not publish"
        );

        let app_status_before: String =
            sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load app status before current watcher");
        assert_eq!(app_status_before, "creating");
        assert!(
            crate::deploy::record_deployment_result_if_current(
                &pool,
                crate::deploy::DeploymentResultUpdate {
                    app_id: app.id,
                    deployment_id: new_deployment_id,
                    deploy_status: "healthy",
                    expected_manifest_hash: new_hash,
                    app_status: "running",
                    error_code: None,
                    terminal: true,
                },
            )
            .await
            .expect("record current watcher")
        );

        let rows: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT id, status::text, error_message
             FROM deployments
             WHERE app_id = $1
             ORDER BY id",
        )
        .bind(app.id)
        .fetch_all(&pool)
        .await
        .expect("load fenced deployment results");
        let old = rows
            .iter()
            .find(|(id, _, _)| *id == old_deployment_id)
            .expect("old deployment row");
        assert_eq!(old.1, "failed");
        assert_eq!(
            old.2.as_deref(),
            Some(crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR)
        );
        let new = rows
            .iter()
            .find(|(id, _, _)| *id == new_deployment_id)
            .expect("new deployment row");
        assert_eq!(new.1, "healthy");
        assert_eq!(new.2, None);
        let app_status: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(&pool)
            .await
            .expect("load app status after current watcher");
        assert_eq!(app_status, "running");

        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn prior_healthy_deployment_evidence_distinguishes_a_live_failed_app() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        async fn has_healthy(pool: &sqlx::PgPool, app_id: Uuid) -> bool {
            let mut tx = pool.begin().await.expect("begin evidence probe");
            let result = app_has_prior_healthy_deployment(&mut tx, app_id)
                .await
                .expect("probe prior healthy deployment");
            tx.commit().await.expect("commit evidence probe");
            result
        }

        // No deployment yet: a failed app that never had a live workload
        // must not count as holding a live TEE.
        assert!(
            !has_healthy(&pool, app.id).await,
            "an app without deployments has no prior healthy workload"
        );

        // A failed-only history still has nothing live to configure.
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, trigger, status, spec_snapshot)
             VALUES ($1, $2, $3, 'api', 'failed', '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert failed deployment");
        assert!(
            !has_healthy(&pool, app.id).await,
            "failed deployments alone do not prove a live workload"
        );

        // A previously healthy deployment is exactly the evidence a failed
        // apply leaves behind while the old TEE keeps serving.
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, trigger, status, spec_snapshot)
             VALUES ($1, $2, $3, 'api', 'healthy', '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert healthy deployment");
        assert!(
            has_healthy(&pool, app.id).await,
            "a prior healthy deployment means the failed app may still be live"
        );

        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn rollout_in_flight_evidence_distinguishes_frozen_holds() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;

        async fn in_flight(pool: &sqlx::PgPool, app_id: Uuid) -> bool {
            let mut tx = pool.begin().await.expect("begin in-flight probe");
            let result = app_has_rollout_in_flight(&mut tx, app_id)
                .await
                .expect("probe in-flight rollout evidence");
            tx.commit().await.expect("commit in-flight probe");
            result
        }
        // A watching rollout is still replacing the workload and counts as
        // in flight for every later deployment. The schema trigger requires
        // the job row first; the deferred FK lets the deployment follow in
        // the same transaction.
        async fn insert_in_flight(
            pool: &sqlx::PgPool,
            app_id: Uuid,
            org_id: Uuid,
            status: &str,
            hold: bool,
        ) -> Uuid {
            let id = Uuid::new_v4();
            let mut tx = pool.begin().await.expect("begin in-flight fixture");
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
                     CASE WHEN $5 THEN 'infinity'::timestamptz ELSE now() END,
                     $5,
                     CASE WHEN $5 THEN clock_timestamp() + interval '1 hour' END
                 )",
            )
            .bind(id)
            .bind(app_id)
            .bind(org_id)
            .bind(vec![5u8; 32])
            .bind(hold)
            .execute(&mut *tx)
            .await
            .expect("insert in-flight apply job");
            sqlx::query(
                "INSERT INTO deployments (id, org_id, app_id, trigger, status, spec_snapshot)
                 VALUES ($1, $2, $3, 'api', $4::deploy_status_enum, '{}'::jsonb)",
            )
            .bind(id)
            .bind(org_id)
            .bind(app_id)
            .bind(status)
            .execute(&mut *tx)
            .await
            .expect("insert in-flight deployment");
            tx.commit().await.expect("commit in-flight fixture");
            id
        }

        let watching = insert_in_flight(&pool, app.id, app.org_id, "watching", false).await;
        assert!(
            in_flight(&pool, app.id).await,
            "a watching earlier rollout means the workload is unstable"
        );

        // Frozen config delivery has no cluster rollout; the shared
        // supersession guard protects it separately.
        sqlx::query("UPDATE deployments SET status = 'failed' WHERE id = $1")
            .bind(watching)
            .execute(&pool)
            .await
            .expect("settle watching deployment");
        let held = insert_in_flight(&pool, app.id, app.org_id, "pending", true).await;
        assert!(
            !in_flight(&pool, app.id).await,
            "a frozen unreleased hold must not count as an in-flight rollout"
        );

        // Once the hold is released its roll resumes and counts as in
        // flight again.
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET customer_config_released_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("release hold job");
        assert!(
            in_flight(&pool, app.id).await,
            "a released hold is rolling again and blocks a new hold"
        );

        // The released roll completes: the deployment reaches a terminal
        // applied state and stops counting as in flight.
        sqlx::query(
            "UPDATE deployments
                SET status = 'healthy',
                    manifest_hash = 'released-roll',
                    completed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(held)
        .execute(&pool)
        .await
        .expect("complete the released roll");
        assert!(
            !in_flight(&pool, app.id).await,
            "a completed released roll is no longer in flight"
        );

        // A rollout that terminalized on failure inside the settling
        // window still counts: its Kubernetes Deployment was applied and
        // the controller can keep replacing the TEE even though the SQL
        // rows are terminal. `observing_since` is the legacy proof that
        // the apply reached the cluster (stamped at the watching
        // transition); `apply_committed_at` is the same proof for rows
        // that failed after the provider write but before observation.
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot,
                 error_message, completed_at, manifest_hash, observing_since
             ) VALUES (
                 $1, $2, $3, 'api', 'failed', '{}'::jsonb,
                 'deployment_rollout_failed', clock_timestamp(), 'timed-out',
                 clock_timestamp()
             )",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert timed-out rollout deployment");
        assert!(
            in_flight(&pool, app.id).await,
            "a recently timed-out rollout may still replace the TEE"
        );

        // Past the settling window the failure is treated as settled.
        // The window literal is interpolated from the Rust helper (a
        // constant derived from ApplyConfig::default()) rather than bound,
        // because the test needs it inside an interval arithmetic fold.
        sqlx::query(&format!(
            "UPDATE deployments
                SET completed_at = clock_timestamp()
                    - ('{}'::interval + interval '1 second')
              WHERE app_id = $1 AND error_message = 'deployment_rollout_failed'",
            terminal_rollout_settling_window_sql(),
        ))
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("age out the timed-out rollout");
        assert!(
            !in_flight(&pool, app.id).await,
            "an aged-out timed-out rollout no longer blocks holds"
        );

        // The same fresh failure stops counting once a later deployment
        // actually committed a newer generation to the cluster: only the
        // newest cluster-applied generation's controller still acts, so
        // the timed-out one is superseded.
        sqlx::query(
            "UPDATE deployments
                SET completed_at = clock_timestamp()
              WHERE app_id = $1 AND error_message = 'deployment_rollout_failed'",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("refresh the timed-out rollout");
        assert!(
            in_flight(&pool, app.id).await,
            "a fresh timed-out rollout counts again before supersession"
        );

        // A newer attempt that stored a manifest hash but failed BEFORE
        // the provider apply (e.g. during KBS reconciliation) does NOT
        // supersede the timed-out rollout: `manifest_hash` is written at
        // the 'applying' transition, before the cluster's desired state
        // changed, so the older generation's controller is still the one
        // converging. The pre-provider failure itself carries no
        // apply-committed marker and is not settling evidence either.
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot,
                 error_message, completed_at, manifest_hash, created_at
             ) VALUES (
                 $1, $2, $3, 'api', 'failed', '{}'::jsonb,
                 'deployment_apply_failed', clock_timestamp(),
                 'kbs-reconcile-failed', clock_timestamp() + interval '1 second'
             )",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert hash-only pre-apply failure");
        assert!(
            in_flight(&pool, app.id).await,
            "a hash-only newer failure does not hide the active rollout"
        );

        // A newer deployment whose Kubernetes apply actually committed
        // (`apply_committed_at`, stamped after the SSA provider write)
        // supersedes the failed generations: its controller is the only
        // one still acting on the cluster.
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot,
                 error_message, completed_at, manifest_hash,
                 apply_committed_at, created_at
             ) VALUES (
                 $1, $2, $3, 'api', 'healthy', '{}'::jsonb,
                 NULL, clock_timestamp(), 'superseding',
                 clock_timestamp(), clock_timestamp() + interval '2 seconds'
             )",
        )
        .bind(Uuid::new_v4())
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert newer cluster-applied generation");
        assert!(
            !in_flight(&pool, app.id).await,
            "a superseded timed-out generation no longer blocks holds"
        );

        // A POST-apply failure (backend resolution or ensure_haproxy_routes
        // failing after the SSA apply committed) leaves the same converging
        // controller behind: it counts as an unsettled rollout for the
        // settling window.
        let post_apply_failure_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot,
                 error_message, completed_at, apply_committed_at, created_at
             ) VALUES (
                 $1, $2, $3, 'api', 'failed', '{}'::jsonb,
                 'deployment_apply_failed', clock_timestamp(),
                 clock_timestamp(), clock_timestamp() + interval '3 seconds'
             )",
        )
        .bind(post_apply_failure_id)
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert post-apply failure");
        assert!(
            in_flight(&pool, app.id).await,
            "a post-apply failure still owns the cluster generation"
        );

        // A supersession rewrite ('deployment_superseded') of a watching
        // generation carries the same converging-controller risk: SQL
        // cannot cancel an apply the cluster already accepted, and the
        // successor may die before its own provider write. The marker --
        // not the error class -- is the settling evidence.
        let superseded_failure_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot,
                 error_message, completed_at, apply_committed_at, created_at
             ) VALUES (
                 $1, $2, $3, 'api', 'failed', '{}'::jsonb,
                 'deployment_superseded', clock_timestamp(),
                 clock_timestamp(), clock_timestamp() + interval '4 seconds'
             )",
        )
        .bind(superseded_failure_id)
        .bind(app.org_id)
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("insert superseded applied generation");
        assert!(
            in_flight(&pool, app.id).await,
            "a superseded applied generation still counts as in-flight"
        );

        // The same failures WITHOUT the apply marker changed nothing
        // in-cluster (they failed before the provider call) and stay
        // settled — only the marker distinguishes the two.
        sqlx::query("UPDATE deployments SET apply_committed_at = NULL WHERE id = ANY($1)")
            .bind(vec![post_apply_failure_id, superseded_failure_id])
            .execute(&pool)
            .await
            .expect("strip the apply marker from the newest failures");
        assert!(
            !in_flight(&pool, app.id).await,
            "pre-provider failures never owned the cluster generation"
        );

        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn malformed_rollback_artifact_fails_before_container_or_deployment_commit() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        let target_id = Uuid::new_v4();
        let original_image = format!("ghcr.io/acme/original@sha256:{}", "aa".repeat(32));
        sqlx::query("INSERT INTO app_resources (app_id) VALUES ($1)")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("insert rollback test resources");
        sqlx::query(
            "INSERT INTO app_containers (
                id, app_id, name, image_ref, image_digest,
                workload_security_profile, is_primary
             )
             VALUES ($1, $2, 'web', $3, $4, 'restricted', true)",
        )
        .bind(Uuid::new_v4())
        .bind(app.id)
        .bind(&original_image)
        .bind(format!("sha256:{}", "aa".repeat(32)))
        .execute(&pool)
        .await
        .expect("insert rollback test container");
        sqlx::query(
            "INSERT INTO deployments (
                id, org_id, app_id, trigger, status, spec_snapshot, image_digest
             )
             VALUES ($1, $2, $3, 'api', 'healthy', $4, $5)",
        )
        .bind(target_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(serde_json::json!({
            "image": &original_image,
            "setup_state": crate::deployment_jobs::DEPLOYMENT_SETUP_ACCEPTED,
        }))
        .bind(format!("sha256:{}", "aa".repeat(32)))
        .execute(&pool)
        .await
        .expect("insert healthy rollback target");
        sqlx::query(
            "INSERT INTO workload_artifacts (
                descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                descriptor_signature, descriptor_signing_key_id,
                org_keyring_payload, org_keyring_signature, signed_policy_artifact
             )
             VALUES ($1, $2, $3, '{}'::jsonb, $4, 'malformed', '{}'::jsonb, $5, '{}'::jsonb)",
        )
        .bind(app.id.as_bytes().repeat(2))
        .bind(app.id)
        .bind(target_id)
        .bind(vec![0u8; 64])
        .bind(vec![0u8; 64])
        .execute(&pool)
        .await
        .expect("insert malformed rollback artifact");

        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        state.attestation = None;
        state.require_customer_signed_policy_artifact = false;
        let auth = crate::auth::middleware::AuthContext {
            user_id: Uuid::new_v4(),
            org_id: app.org_id,
            org_name: "rollback-test".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        };
        let error = rollback(
            auth,
            State(state),
            Path(app.name.clone()),
            Json(RollbackRequest {
                deployment_id: Some(target_id),
            }),
        )
        .await
        .expect_err("malformed rollback artifact rejected");
        assert_eq!(error.0, StatusCode::CONFLICT);

        let persisted_image: String = sqlx::query_scalar(
            "SELECT image_ref FROM app_containers WHERE app_id = $1 AND name = 'web'",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("load unchanged rollback container");
        assert_eq!(persisted_image, original_image);
        let deployment_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count rollback deployments");
        assert_eq!(deployment_count, 1);
        let job_count: i64 = sqlx::query_scalar(
            "SELECT count(*)
               FROM deployment_apply_jobs j
               JOIN deployments d ON d.id = j.deployment_id
              WHERE d.app_id = $1",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("count rollback apply jobs");
        assert_eq!(job_count, 0);

        delete_setup_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn audit_insert_failure_aborts_the_candidate_transaction() {
        let pool = database_test_pool().await;
        let app = insert_setup_test_app(&pool).await;
        insert_authority_rows(&pool, &app).await;
        let suffix = app.id.simple().to_string();
        let function_name = format!("cap_test_block_audit_{suffix}");
        let trigger_name = format!("cap_test_block_audit_trigger_{suffix}");
        sqlx::query(&format!(
            "CREATE FUNCTION {function_name}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.app_id = '{}'::uuid THEN
                 RAISE EXCEPTION 'forced audit failure';
               END IF;
               RETURN NEW;
             END
             $$",
            app.id
        ))
        .execute(&pool)
        .await
        .expect("create audit failure function");
        sqlx::query(&format!(
            "CREATE TRIGGER {trigger_name}
             BEFORE INSERT ON audit_log
             FOR EACH ROW EXECUTE FUNCTION {function_name}()"
        ))
        .execute(&pool)
        .await
        .expect("create audit failure trigger");

        let mut tx = pool.begin().await.expect("begin candidate transaction");
        sqlx::query("UPDATE organizations SET display_name = 'must-roll-back' WHERE id = $1")
            .bind(app.org_id)
            .execute(&mut *tx)
            .await
            .expect("mutate candidate transaction");
        sqlx::query(
            "UPDATE app_resources
                SET cpu_limit = '2.0000000000000000001',
                    memory_limit = '3Gi',
                    app_data_size = '7Gi'
              WHERE app_id = $1",
        )
        .bind(app.id)
        .execute(&mut *tx)
        .await
        .expect("mutate exact candidate resources");
        let audit_error = insert_transaction_audit(
            &mut tx,
            app.org_id,
            app.id,
            Uuid::new_v4(),
            "app.deploy",
            serde_json::json!({"deployment_id": Uuid::new_v4()}),
        )
        .await
        .expect_err("audit failure must propagate");
        assert!(audit_error.to_string().contains("forced audit failure"));
        tx.rollback().await.expect("roll back rejected candidate");

        let display_name: Option<String> =
            sqlx::query_scalar("SELECT display_name FROM organizations WHERE id = $1")
                .bind(app.org_id)
                .fetch_one(&pool)
                .await
                .expect("load rolled-back organization");
        assert_eq!(display_name, None);
        let persisted_resources: AppResources =
            sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load rolled-back resources");
        assert_eq!(persisted_resources.cpu_limit, "1");
        assert_eq!(persisted_resources.memory_limit, "1Gi");
        assert_eq!(persisted_resources.app_data_size, "5Gi");

        sqlx::query(&format!("DROP TRIGGER {trigger_name} ON audit_log"))
            .execute(&pool)
            .await
            .expect("drop audit failure trigger");
        sqlx::query(&format!("DROP FUNCTION {function_name}()"))
            .execute(&pool)
            .await
            .expect("drop audit failure function");
        delete_setup_test_org(&pool, app.org_id).await;
    }

    /// Contract v1 (policy-templates#23): the signing service's typed
    /// guest-pull group errors map to a structured 4xx carrying the
    /// missing groups — never a blanket 502 signing_service_unavailable.
    #[test]
    fn guest_pull_group_errors_map_to_structured_4xx() {
        use crate::signing_service::SigningServiceError;

        let cases = [
            (
                "genpolicy_guest_pull_groups_required: missing pod supplemental groups [27]",
                "genpolicy_guest_pull_groups_required",
                vec![27],
            ),
            (
                "pod_supplemental_groups_insufficient: missing pod supplemental groups [55, 27]",
                "pod_supplemental_groups_insufficient",
                vec![55, 27],
            ),
        ];
        for (body, code, groups) in cases {
            let (status, Json(value)) = signing_error_response(
                SigningServiceError::Upstream {
                    status: reqwest::StatusCode::BAD_REQUEST,
                    body: body.to_string(),
                },
                None,
            );
            assert_eq!(status, StatusCode::BAD_REQUEST, "4xx, not 502: {body}");
            assert_eq!(value["error"], code);
            assert_eq!(
                value["missing_pod_supplemental_groups"],
                serde_json::json!(groups)
            );
        }
        // Unrelated upstream bodies keep today's mapping.
        let (status, Json(value)) = signing_error_response(
            SigningServiceError::Upstream {
                status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                body: "internal signing service error".to_string(),
            },
            None,
        );
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(value["error"], "signing_service_unavailable");
    }

    /// The typed-body parser: exact codes, bracketed integer lists, and
    /// everything else parses to None (fail-closed to the legacy mapping).
    #[test]
    fn guest_pull_groups_error_body_parser_is_strict() {
        assert_eq!(
            parse_guest_pull_groups_error_body(
                "genpolicy_guest_pull_groups_required: missing pod supplemental groups [27]"
            ),
            Some(("genpolicy_guest_pull_groups_required", vec![27]))
        );
        assert_eq!(
            parse_guest_pull_groups_error_body(
                "pod_supplemental_groups_insufficient: missing pod supplemental groups [0, 6, 55]"
            ),
            Some(("pod_supplemental_groups_insufficient", vec![0, 6, 55]))
        );
        // Not a typed body.
        assert_eq!(
            parse_guest_pull_groups_error_body("genpolicy failed with status 1"),
            None
        );
        assert_eq!(
            parse_guest_pull_groups_error_body("something genpolicy_guest_pull_groups_required"),
            None
        );
        // Malformed group lists parse to None (no silent empty mapping).
        assert_eq!(
            parse_guest_pull_groups_error_body(
                "genpolicy_guest_pull_groups_required: missing pod supplemental groups []"
            ),
            None
        );
        assert_eq!(
            parse_guest_pull_groups_error_body(
                "genpolicy_guest_pull_groups_required: missing pod supplemental groups [abc]"
            ),
            None
        );
    }
}
