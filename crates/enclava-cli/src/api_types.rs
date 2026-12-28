//! Request and response types for the Platform API.
//! These mirror the API's JSON contract. They are CLI-local types,
//! not shared with the API crate (the CLI does not depend on enclava-api).

use enclava_engine::types::LogEncryptionConfig;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::IpAddr};

use crate::platform_release::PlatformReleaseEnvelope;

// --- Auth ---

#[derive(Debug, Serialize)]
pub struct SignupRequest {
    pub provider: String,
    pub email: Option<String>,
    pub password: Option<String>,
    pub npub: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginRequest {
    pub provider: String,
    pub email: Option<String>,
    pub password: Option<String>,
    pub npub: Option<String>,
    /// NIP-98 signed event (JSON string)
    pub nostr_event: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthResponse {
    pub token: String,
    pub user_id: String,
    pub org_id: String,
    pub org_name: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthDiscoveryResponse {
    #[serde(default)]
    pub api_mode: Option<String>,
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default)]
    pub cli_login_url: Option<String>,
    #[serde(default)]
    pub device_start_url: Option<String>,
    #[serde(default)]
    pub device_poll_url: Option<String>,
    pub auth_methods: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceLoginStartRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_org_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceLoginStartResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: i64,
}

#[derive(Debug, Serialize)]
pub struct DeviceLoginPollRequest {
    pub device_code: String,
}

#[derive(Debug, Deserialize)]
pub struct DeviceLoginPollResponse {
    pub status: String,
    pub interval: i64,
    pub expires_in: i64,
    pub error: Option<String>,
    pub auth: Option<AuthResponse>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CurrentUserResponse {
    pub user_id: String,
    pub display_name: String,
    pub active_org: CurrentUserOrg,
    pub orgs: Vec<CurrentUserOrg>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrentUserOrg {
    pub id: String,
    pub name: String,
    pub display_name: Option<String>,
    pub role: String,
    pub is_personal: bool,
    #[serde(default)]
    pub entitlement_class: Option<String>,
    #[serde(default)]
    pub deploy_allowed: Option<bool>,
    #[serde(default)]
    pub deploy_block_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct TemplateExpected {
    #[serde(default)]
    pub stable_ssh_endpoint: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

// --- Apps ---

#[derive(Debug, Serialize)]
pub struct CreateAppRequest {
    pub name: String,
    pub port: u16,
    pub image: Option<String>,
    pub unlock_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_pubkey_hash: Option<String>,
    pub storage_size: String,
    pub tls_storage_size: String,
    pub storage_paths: Vec<String>,
    pub cpu: String,
    pub memory: String,
    pub services: Vec<ServiceSpec>,
    pub health_path: Option<String>,
    pub health_interval: Option<u32>,
    pub health_timeout: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_identity_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_identity_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allowlist: Vec<HostedTemplateEgressRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SetSignerRequest {
    pub subject: String,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_confirmation_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SignerRotationTokenRequest {
    pub subject: String,
    pub issuer: String,
}

#[derive(Debug, Deserialize)]
pub struct SignerRotationTokenResponse {
    pub token: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Serialize)]
pub struct ServiceSpec {
    pub name: String,
    pub image: String,
    pub port: Option<u16>,
    pub storage_paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct AppResponse {
    pub id: String,
    pub name: String,
    pub namespace: String,
    pub instance_id: String,
    #[serde(default)]
    pub service_account: Option<String>,
    #[serde(default)]
    pub bootstrap_owner_pubkey_hash: Option<String>,
    #[serde(default)]
    pub tenant_instance_identity_hash: Option<String>,
    pub domain: String,
    #[serde(default)]
    pub app_domain: Option<String>,
    #[serde(default)]
    pub tee_domain: Option<String>,
    pub custom_domain: Option<String>,
    pub status: String,
    pub unlock_mode: String,
    #[serde(default)]
    pub signer_identity_subject: Option<String>,
    #[serde(default)]
    pub signer_identity_issuer: Option<String>,
    /// cap#525: the app's last hosted operation. Additive; older platforms
    /// do not send the key. AppResponse is deserialized only (no Serialize),
    /// so, unlike AppStatus, there is no serialization from which to skip it.
    #[serde(default)]
    pub operation: Option<HostedOperation>,
    #[serde(default)]
    pub template_slug: Option<String>,
    #[serde(default)]
    pub template_version: Option<String>,
    #[serde(default)]
    pub template_expected: TemplateExpected,
    pub created_at: String,
}

// --- Deploy ---

#[derive(Debug, Serialize)]
pub struct DeployRequest {
    pub image: Option<String>,
    /// Declared resource shape, re-asserted on every deploy so the persisted
    /// app resources stay bound to the signed descriptor even when
    /// `enclava.toml` changed since app creation.
    pub resources: DeployResourcesSpec,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_descriptor_blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_keyring_blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_policy_artifact: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeployResourcesSpec {
    pub cpu: String,
    pub memory: String,
    pub storage: String,
    pub tls_storage: String,
}

#[derive(Debug, Deserialize)]
pub struct DeployResponse {
    /// The CAP deployment the platform observed for this deploy. Absent in
    /// the HTTP 202 accepted body the hosted platform answers while the
    /// deploy operation is still settling: that body carries `operation_id`
    /// instead, and the identical request replays the settled outcome once
    /// it lands (see `ApiClient::deploy`).
    pub deployment_id: Option<String>,
    pub status: String,
    /// Empty in the accepted body, which reports `app_name` instead.
    #[serde(default)]
    pub app_domain: String,
}

/// The hosted platform's 202 `accepted` answer for a destroy whose durable
/// delete operation is still settling (#460, OPS-01 PR-2). The field names
/// are copied verbatim from the live body the paas sends
/// (`hosted_operation_accepted_response`, `server/src/http/cap_proxy.rs`):
/// `status`, `operation_id`, `operation_kind`, `app_name`, `message`. A body
/// carrying extra fields the struct does not know yet still parses (serde's
/// default), so the contract stays additive; `ApiClient::delete_app`
/// returns `None` for the 204 an older platform still answers.
///
/// Lane contract, re-anchored from the #292-era "destroy behind an in-flight
/// op refuses synchronously" wording: destroy during an in-flight op is
/// ACCEPTED (202) and the operator is told; the app is removed when the
/// predecessor settles, bounded by the park grace (paas#474).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DestroyAccepted {
    pub status: String,
    pub operation_id: String,
    pub operation_kind: String,
    pub app_name: String,
    pub message: String,
}

/// cap#525 (paas#460 piece iii): the app's last hosted operation as the
/// platform projects it onto the app read (`GET /apps/{name}`) and the CLI
/// status read (`GET /apps/{name}/status`), paas main
/// `last_hosted_operation_projection`. Every field is optional with a serde
/// default: an older platform sends no object at all (the `operation` key
/// stays `None` and every CLI output is byte-identical to before), and a
/// newer one may send values this CLI does not know. `state` is one of
/// `in_flight` / `settled_succeeded` / `settled_failed` at paas main; `kind`
/// is `app_delete` or `app_deploy`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedOperation {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub cap_status: Option<i64>,
    #[serde(default)]
    pub cap_error: Option<String>,
    /// Added by paas#521 (decision 7); absent on today's platform, so it is
    /// omitted rather than rendered as `null` to keep `status --json` as-is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_deferral_cause: Option<String>,
    /// Keys a newer platform sends that this CLI does not know. Kept so
    /// `status --json` renders the object as-is; never rendered as text.
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

// --- Hosted Templates ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedTemplate {
    pub slug: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub features: Vec<String>,
    pub version: String,
    pub image: String,
    #[serde(default)]
    pub source_provider: Option<String>,
    #[serde(default)]
    pub source_repository: Option<String>,
    #[serde(default)]
    pub signer_subject: Option<String>,
    #[serde(default)]
    pub signer_issuer: Option<String>,
    #[serde(default = "default_template_container_name")]
    pub container_name: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "default_template_port")]
    pub port: u16,
    #[serde(default = "default_template_unlock_mode")]
    pub unlock_mode: String,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub health_interval: Option<u32>,
    #[serde(default)]
    pub health_timeout: Option<u32>,
    #[serde(default)]
    pub resources: HostedTemplateResources,
    #[serde(default)]
    pub storage_paths: Vec<String>,
    #[serde(default)]
    pub egress_allowlist: Vec<HostedTemplateEgressRule>,
    #[serde(default = "default_template_egress_mode")]
    pub egress_mode: String,
    pub config_keys: Vec<HostedTemplateConfigKey>,
    #[serde(default)]
    pub paas_managed_config_keys: Vec<String>,
    #[serde(default)]
    pub persistence_path: Option<String>,
    #[serde(default)]
    pub workload_security_profile: Option<String>,
    #[serde(default)]
    pub security_notes: Vec<String>,
}

fn default_template_container_name() -> String {
    "web".to_string()
}

fn default_template_port() -> u16 {
    8080
}

fn default_template_unlock_mode() -> String {
    "auto".to_string()
}

fn default_template_egress_mode() -> String {
    "restricted".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedTemplateResources {
    pub cpu: String,
    pub memory: String,
    pub storage: String,
    #[serde(default = "default_hosted_tls_storage")]
    pub tls_storage: String,
}

fn default_hosted_tls_storage() -> String {
    "2Gi".to_string()
}

impl Default for HostedTemplateResources {
    fn default() -> Self {
        Self {
            cpu: "1".to_string(),
            memory: "1Gi".to_string(),
            storage: "5Gi".to_string(),
            tls_storage: default_hosted_tls_storage(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedTemplateEgressRule {
    pub host: String,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedTemplateConfigKey {
    pub key: String,
    pub label: String,
    pub description: String,
    pub input_type: String,
    pub required: bool,
    pub secret: bool,
    /// Platform-generated value (e.g. the reserved stable SSH endpoint):
    /// delivered through its dedicated flag, never customer config.
    #[serde(default)]
    pub generated: bool,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub validation: Option<HostedTemplateConfigValidation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedTemplateConfigValidation {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub example: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<u32>,
    #[serde(default)]
    pub max_items: Option<u32>,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateTemplateInstanceRequest {
    pub template_slug: String,
    pub instance_name: String,
    pub config: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_pubkey_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_descriptor_blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_keyring_blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_policy_artifact: Option<String>,
    /// Ask PaaS to hold the workload roll until customer config has been
    /// written to the current TEE. Always sent with the deploy's normalized
    /// budget so a retried request keeps one idempotency key; PaaS and CAP
    /// apply the hold only when a live workload is being replaced, so first
    /// deploys stay unheld.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_config_roll_hold_seconds: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct TemplateInstanceResponse {
    pub template: HostedTemplate,
    pub app: TemplateInstanceAppResponse,
    pub deployment: TemplateDeploymentResponse,
    pub config_token: Option<ConfigTokenResponse>,
    pub cap: serde_json::Value,
    /// The workload roll is waiting until customer config is released.
    #[serde(default)]
    pub customer_config_hold: bool,
    /// The hold deadline CAP stored when it accepted the deployment. A
    /// replayed create response carries the original expiry, not a fresh
    /// window. Diagnostic only — deadlines derive from
    /// `customer_config_hold_remaining_ms` instead, since subtracting the
    /// client wall clock from this timestamp is unsafe under clock skew.
    #[serde(default)]
    pub customer_config_hold_until: Option<String>,
    /// Milliseconds left on the stored hold, computed on CAP's database
    /// clock at response time. Derive monotonic deadlines from this instead
    /// of subtracting wall clocks; zero or negative means already expired.
    #[serde(default)]
    pub customer_config_hold_remaining_ms: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct TemplateInstanceAppResponse {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub template_expected: TemplateExpected,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct TemplateDeploymentResponse {
    #[serde(default)]
    pub cap_deployment_id: Option<String>,
    pub status: String,
    #[serde(default)]
    pub template_expected: TemplateExpected,
}

#[derive(Debug)]
pub struct SshCommandResponse {
    pub status: String,
    /// Canonical reserved stable SSH endpoint stored by PaaS for this app.
    /// Required field: present while pending and ready.
    pub stable_ssh_endpoint: String,
    /// Canonical stable SSH endpoint command derived from the stable SSH endpoint.
    /// Required nullable field: null while pending, non-null when ready.
    pub command: Option<String>,
    /// Canonical `host:port` endpoint. Required nullable field: null while
    /// pending, non-null when ready and matching the stable SSH endpoint command.
    pub endpoint: Option<String>,
    /// Public app URL backing the stable SSH endpoint command API. Required nullable field:
    /// null before CAP has returned an app URL, may be non-null while pending,
    /// non-null when ready.
    pub app_url: Option<String>,
}

impl<'de> Deserialize<'de> for SshCommandResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("SshCommandResponse must be a JSON object"))?;
        let status = object
            .get("status")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("missing string field `status`"))?
            .to_string();
        let stable_ssh_endpoint = object
            .get("stable_ssh_endpoint")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("missing string field `stable_ssh_endpoint`"))?
            .to_string();
        Ok(Self {
            status,
            stable_ssh_endpoint,
            command: required_nullable_string(object, "command")?,
            endpoint: required_nullable_string(object, "endpoint")?,
            app_url: required_nullable_string(object, "app_url")?,
        })
    }
}

fn required_nullable_string<E>(
    object: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<String>, E>
where
    E: serde::de::Error,
{
    match object.get(field) {
        Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(E::custom(format!(
            "field `{field}` must be a string or null"
        ))),
        None => Err(E::custom(format!("missing field `{field}`"))),
    }
}

#[derive(Debug, Deserialize)]
pub struct ManagedConfigDeliveryResponse {
    pub status: String,
    pub app_name: String,
    pub template_slug: String,
    /// This call's delivery receipt on PaaS versions that expose it. Poll
    /// `managed_config_delivery_status` until it reports `delivered` to
    /// prove the enqueued values reached the TEE.
    #[serde(default)]
    pub delivery_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ManagedConfigDeliveryStatusResponse {
    pub status: String,
    #[serde(default)]
    pub delivery_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentPolicyRequest {
    pub descriptor: enclava_common::descriptor::DeploymentDescriptor,
    /// Contract v1 (policy-templates#23): sent only when the API declared
    /// the capability (deployment-context), so requests against older APIs
    /// stay byte-for-byte legacy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_pod_supplemental_groups: bool,
}

#[derive(Debug, Deserialize)]
pub struct AgentPolicyResponse {
    pub agent_policy_text: String,
    pub agent_policy_sha256: String,
    pub genpolicy_version_pin: String,
    #[serde(default)]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// Contract v1 (policy-templates#23): present only when the signing
    /// service ran the guest-pull group discovery. The CLI canonicalizes
    /// (sorted unique), sets it on the descriptor, and re-calls.
    #[serde(default)]
    pub pod_supplemental_groups: Option<Vec<i64>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeploymentContextResponse {
    pub api_signing_pubkey: String,
    #[serde(default)]
    pub tls_certificate_broker_url: Option<String>,
    /// PEM trust anchors for workload TLS certificate validation, present
    /// only when the platform pins a non-public tenant ACME issuer.
    #[serde(default)]
    pub tls_certificate_trust_anchors_pem: Option<String>,
    /// Whether the API's deployed enclava-init performs the log-spool
    /// state-PVC bind (cap#290 review). An API deployment capability, not
    /// release metadata: absent on older APIs, which default to false so
    /// they keep producing claim-less signed renders.
    #[serde(default)]
    pub log_spool_state_bind_supported: bool,
    /// Engine-contract id of the cc_init_data byte layout the API renders.
    /// Absent on older APIs. Absence is not skew: failing closed would brick
    /// this CLI against every platform that has not rolled the field out.
    /// A present value that differs from the CLI pin is skew.
    #[serde(default)]
    pub cc_init_data_contract_version: Option<u32>,
    /// Contract v1 (policy-templates#23): this API understands the
    /// descriptor's pod_supplemental_groups field and relays the signing
    /// service's discovery response. Absent on older APIs, which default
    /// to false so the CLI keeps the single-call legacy flow.
    #[serde(default)]
    pub pod_supplemental_groups_supported: bool,
    #[serde(default)]
    pub current_platform_release_id: Option<String>,
    #[serde(default)]
    pub platform_release_envelope: Option<PlatformReleaseEnvelope>,
    /// Live custom-domain swap markers for the caller's organization
    /// (cap#436 follow-up, dual-host window), one per app with a pending
    /// swap settlement: the retiring (outgoing) domain. The signer installs
    /// its own app's retiring hosts into the app model before hashing so
    /// both producers of `expected_cc_init_data_hash` (the API's
    /// marker-sourced render and this context-sourced render) render
    /// identical bytes. Absent/empty on older APIs and marker-free orgs —
    /// the render is then byte-identical to the pre-change layout.
    #[serde(default)]
    pub custom_domain_swaps: Vec<CustomDomainSwapEntry>,
}

/// One live custom-domain swap marker as published to signers: the app
/// (by name, unique within the organization) and its retiring domain.
#[derive(Debug, Clone, Deserialize)]
pub struct CustomDomainSwapEntry {
    pub app_name: String,
    pub outgoing_domain: String,
}

// --- Status ---

#[derive(Debug, Serialize, Deserialize)]
pub struct AppStatusObservation {
    pub state: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub last_reconciliation_attempted_at: Option<String>,
    #[serde(default)]
    pub last_successful_reconciled_at: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub drifted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AppStatus {
    pub app_name: String,
    pub status: String,
    pub pod_phase: Option<String>,
    pub tee_status: Option<String>,
    pub unlock_status: Option<String>,
    pub domain: String,
    pub last_deployed: Option<String>,
    #[serde(default)]
    pub tee_error: Option<String>,
    /// The init's failing step (cap#428), exact-match revalidated against
    /// the CLI's local vocabulary before render or `--json`. Older API
    /// instances do not send the key: it deserializes to `None`. Unlike the
    /// API wire (key omitted when absent), the `--json` payload carries the
    /// key always, `null` when absent — the documented convention of
    /// `status_json_payload`, which serializes the whole status object.
    #[serde(default)]
    pub failed_step: Option<String>,
    #[serde(default)]
    pub observation: Option<AppStatusObservation>,
    /// Durable lifecycle diagnosis for the active deployment (#90).
    /// Additive; older API instances do not send it.
    #[serde(default)]
    pub deployment: Option<DeploymentDiagnostics>,
    /// The app's last hosted operation (cap#525). Additive; older platforms
    /// do not send the key. Unlike `failed_step` this key is OMITTED from
    /// the `--json` payload when absent, because cap#525 pins that payload
    /// byte-identical to before for a platform without the object; when
    /// present it is rendered as-is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<HostedOperation>,
}

/// Owner-facing lifecycle projection of the active deployment (#90):
/// normalized phase, condition, redacted reason code, and retry/lease
/// timing. Rendered by `enclava status` as one actionable block.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeploymentDiagnostics {
    pub phase: String,
    pub condition: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub last_progress_at: Option<String>,
    #[serde(default)]
    pub attempts: Option<i64>,
    #[serde(default)]
    pub next_retry_at: Option<String>,
    #[serde(default)]
    pub blocked_until: Option<String>,
    #[serde(default)]
    pub blocking_operation: Option<String>,
    #[serde(default)]
    pub observing_since: Option<String>,
}

#[cfg(test)]
mod app_status_contract_tests {
    use super::{AppStatus, DeploymentDiagnostics};

    #[test]
    fn app_status_accepts_deployment_lifecycle_diagnostics() {
        // The #90 first-slice contract: a normalized phase, a condition, a
        // redacted reason code, and retry/lease timing. Older API instances
        // omit the block entirely and must keep parsing.
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "deploying",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null,
            "deployment": {
                "phase": "watching",
                "condition": "waiting_external",
                "reason": null,
                "deployment_id": "00000000-0000-0000-0000-00000000090",
                "started_at": "2026-10-13T08:00:00Z",
                "last_progress_at": "2026-10-13T08:01:02Z",
                "attempts": 4,
                "next_retry_at": "2026-10-13T08:01:07Z",
                "blocked_until": "2026-10-13T08:03:00Z",
                "blocking_operation": "app_delete",
                "observing_since": "2026-10-13T07:44:00Z"
            }
        }))
        .expect("parse deployment diagnostics block");

        let deployment = status.deployment.expect("deployment diagnostics");
        assert_eq!(deployment.phase, "watching");
        assert_eq!(deployment.condition, "waiting_external");
        // Deliberate watch pacing carries no fault reason.
        assert_eq!(deployment.reason, None);
        assert_eq!(deployment.attempts, Some(4));
        assert!(deployment.next_retry_at.is_some());
        assert_eq!(deployment.blocking_operation.as_deref(), Some("app_delete"));
    }

    #[test]
    fn app_status_parses_terminal_rollout_failure_shape() {
        // Terminal rollout publish: job completed, deployment failed — the
        // deployment row is what distinguishes failure from health.
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "failed",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null,
            "deployment": {
                "phase": "failed",
                "condition": "terminal",
                "reason": "deployment_rollout_failed",
                "deployment_id": "00000000-0000-0000-0000-00000000090",
                "started_at": "2026-10-13T08:00:00Z",
                "last_progress_at": "2026-10-13T08:11:02Z",
                "attempts": 3,
                "next_retry_at": null,
                "observing_since": null
            }
        }))
        .expect("parse failed-rollout diagnostics");

        let deployment = status.deployment.expect("deployment diagnostics");
        assert_eq!(deployment.phase, "failed");
        assert_eq!(deployment.condition, "terminal");
        assert_eq!(
            deployment.reason.as_deref(),
            Some("deployment_rollout_failed")
        );
        assert_eq!(deployment.next_retry_at, None);
    }

    #[test]
    fn app_status_parses_blocked_by_operation_shape() {
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "deploying",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null,
            "deployment": {
                "phase": "queued",
                "condition": "blocked_by_operation",
                "reason": "mutation_lease_held_by_operation",
                "deployment_id": "00000000-0000-0000-0000-00000000090",
                "attempts": 2,
                "blocked_until": "2026-10-13T08:03:00Z",
                "blocking_operation": "app_delete"
            }
        }))
        .expect("parse blocked diagnostics");

        let deployment = status.deployment.expect("deployment diagnostics");
        assert_eq!(deployment.condition, "blocked_by_operation");
        assert_eq!(deployment.blocking_operation.as_deref(), Some("app_delete"));
        assert!(deployment.blocked_until.is_some());
    }

    #[test]
    fn app_status_still_parses_without_deployment_diagnostics() {
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "running",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null
        }))
        .expect("parse legacy status without deployment block");
        assert!(status.deployment.is_none());
    }

    #[test]
    fn deployment_diagnostics_minimal_block_parses() {
        let deployment: DeploymentDiagnostics = serde_json::from_value(serde_json::json!({
            "phase": "unknown",
            "condition": "unknown"
        }))
        .expect("parse minimal diagnostics");
        assert_eq!(deployment.phase, "unknown");
        assert!(deployment.reason.is_none());
        assert!(deployment.attempts.is_none());
    }

    #[test]
    fn app_status_accepts_explicit_freshness_and_drift_contract() {
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "drifted",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null,
            "observation": {
                "state": "mismatched",
                "reason": "deployment_id_mismatch",
                "observed_at": "2026-07-15T12:00:00Z",
                "last_reconciliation_attempted_at": "2026-07-15T12:00:05Z",
                "last_successful_reconciled_at": "2026-07-15T12:00:05Z",
                "deployment_id": "00000000-0000-0000-0000-000000000222",
                "status": "healthy",
                "drifted": true
            }
        }))
        .expect("parse hosted status observation");

        let observation = status.observation.expect("observation");
        assert_eq!(observation.state, "mismatched");
        assert!(observation.drifted);
        assert_eq!(
            observation.reason.as_deref(),
            Some("deployment_id_mismatch")
        );
    }

    #[test]
    fn app_status_remains_compatible_with_legacy_hosted_response() {
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "creating",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null
        }))
        .expect("parse legacy hosted status");

        assert!(status.observation.is_none());
    }

    #[test]
    fn app_status_captures_tee_error_when_present() {
        let status: AppStatus = serde_json::from_value(serde_json::json!({
            "app_name": "demo",
            "status": "failed",
            "pod_phase": null,
            "tee_status": null,
            "unlock_status": null,
            "domain": "demo.example.test",
            "last_deployed": null,
            "tee_error": "enclava_init_failed:last_stage=binding workload mount namespaces"
        }))
        .expect("parse status with tee error");

        assert_eq!(
            status.tee_error.as_deref(),
            Some("enclava_init_failed:last_stage=binding workload mount namespaces")
        );
    }
}

// --- Logs ---

#[derive(Debug, Deserialize)]
pub struct LogLine {
    pub timestamp: String,
    pub container: String,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterLogEncryptionKeyRequest {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_base64url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub activate_for_app: bool,
}

#[derive(Debug, Deserialize)]
pub struct LogEncryptionKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_base64url: String,
    pub public_key_sha256: String,
    pub label: Option<String>,
    pub status: String,
    pub active_for_app: bool,
    pub selected_at: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LogEncryptionKeyList {
    pub app_name: String,
    pub active_key_id: Option<String>,
    pub keys: Vec<LogEncryptionKey>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeLogEncryptionKeyResponse {
    pub key_id: String,
    pub status: String,
    pub active_for_app: bool,
    pub revoked_at: Option<String>,
    pub cleared_app_selections: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct OrgLogEncryptionKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_base64url: String,
    pub public_key_sha256: String,
    pub label: Option<String>,
    pub status: String,
    pub selected_by_count: i64,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OrgLogEncryptionKeyList {
    pub keys: Vec<OrgLogEncryptionKey>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeOrgLogEncryptionKeyResponse {
    pub key_id: String,
    pub status: String,
    pub revoked_at: Option<String>,
    pub cleared_app_selections: Option<u64>,
}

// --- Config ---

#[derive(Debug, Deserialize)]
pub struct ConfigTokenResponse {
    pub token: String,
    #[serde(default)]
    pub tee_url: Option<String>,
    #[serde(default)]
    pub tee_resolve_ip: Option<IpAddr>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub expires_in_seconds: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct UnlockStatusResponse {
    pub unlock_mode: String,
    pub tee_url: String,
    pub ownership_state: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UpdateUnlockModeRequest {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transition_receipt: Option<SignedReceiptResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transition_attestation: Option<TransitionReceiptAttestation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_descriptor_blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_keyring_blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_policy_artifact: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUnlockModeResponse {
    pub app_name: String,
    pub unlock_mode: String,
    pub deployment_id: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReceiptResponse {
    pub operation: String,
    pub payload: ReceiptPayloadView,
    pub receipt: ReceiptEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptPayloadView {
    pub purpose: String,
    pub app_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_quote_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_value_sha256: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptEnvelope {
    pub pubkey: String,
    pub pubkey_sha256: String,
    pub payload_canonical_bytes: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionReceiptAttestation {
    pub tee_domain: String,
    pub nonce: String,
    pub leaf_spki_sha256: String,
    pub receipt_pubkey_sha256: String,
    pub attestation_evidence_sha256: String,
    /// Raw AMD SNP quote and DER chain the CLI verified, submitted so the API
    /// can independently verify the TEE launch evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<TransitionSnpQuote>,
}

/// Raw AMD SNP launch evidence for an unlock-mode transition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionSnpQuote {
    /// Raw 1184-byte AMD SNP attestation report, standard base64.
    pub report_b64: String,
    /// ARK certificate DER, standard base64.
    pub ark_der_b64: String,
    /// ASK certificate DER, standard base64.
    pub ask_der_b64: String,
    /// VCEK certificate DER, standard base64.
    pub vcek_der_b64: String,
    /// ARK-signed AMD product CRL DER, standard base64, fetched fresh from
    /// AMD KDS. The API's revocation gate requires it: a transition whose
    /// endorsement chain has no revocation collateral fails closed.
    pub crl_der_b64: String,
}

#[derive(Debug)]
pub struct ConfigKeysResponse {
    pub keys: Vec<ConfigKeyMeta>,
}

impl<'de> Deserialize<'de> for ConfigKeysResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Wrapped { keys: Vec<ConfigKeyMeta> },
            Bare(Vec<ConfigKeyMeta>),
        }

        match Wire::deserialize(deserializer)? {
            Wire::Wrapped { keys } | Wire::Bare(keys) => Ok(Self { keys }),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConfigKeyMeta {
    pub key: String,
    pub updated_at: String,
}

// --- Domains ---

#[derive(Debug, Serialize)]
pub struct CreateChallengeRequest {
    pub domain: String,
    /// cap F1: the explicit replacement consent. Absent means `false`
    /// (the server refuses a second domain without it).
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeResponse {
    pub domain: String,
    pub txt_record_name: String,
    pub txt_record_value: String,
    /// CNAME record the tenant must also publish when the domain is
    /// outside the platform's managed DNS zone (ACME DNS-01 delegation).
    /// Absent on older API responses; `null` for in-zone domains.
    #[serde(default)]
    pub acme_cname_name: Option<String>,
    /// The in-zone target `acme_cname_name` must point at. Absent on older
    /// API responses; `null` for in-zone domains.
    #[serde(default)]
    pub acme_cname_target: Option<String>,
    pub expires_at: String,
    pub instructions: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyResponse {
    pub domain: String,
    pub verified_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DomainResponse {
    pub platform_domain: String,
    pub tee_domain: Option<String>,
    pub custom_domain: Option<String>,
}

// --- Rollback ---

#[derive(Debug, Serialize)]
pub struct RollbackRequest {
    pub deployment_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RollbackResponse {
    pub deployment_id: String,
    pub rolled_back_to: String,
    pub status: String,
}

// --- Deployments ---

#[derive(Debug, Deserialize)]
pub struct DeploymentEntry {
    #[serde(alias = "deployment_id")]
    pub id: String,
    pub status: String,
    pub image_digest: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub template_slug: Option<String>,
    #[serde(default)]
    pub template_version: Option<String>,
    #[serde(default)]
    pub template_expected: TemplateExpected,
    pub created_at: String,
    pub completed_at: Option<String>,
    /// Stored deployment-row status, when the server sends it. Distinct from
    /// `status`, which may be a freshness projection (`stale`, `partial`).
    #[serde(default)]
    pub reconciled_status: Option<String>,
}

// --- Orgs ---

#[derive(Debug, Serialize)]
pub struct CreateOrgRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct OrgResponse {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub display_name: Option<String>,
    pub entitlement_class: String,
    pub is_personal: bool,
}

#[derive(Debug, Serialize)]
pub struct InviteRequest {
    pub identifier: String,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterPublicKeyRequest {
    pub public_key: String,
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterPublicKeyResponse {
    pub id: String,
    pub public_key: String,
}

#[derive(Debug, Serialize)]
pub struct PutOrgKeyringRequest {
    pub version: u64,
    pub keyring_payload: serde_json::Value,
    pub signature: String,
    pub signing_pubkey: String,
}

#[derive(Debug, Deserialize)]
pub struct OrgKeyringResponse {
    pub org_id: String,
    pub version: u64,
    pub keyring_payload: serde_json::Value,
    pub signature: String,
    pub signing_pubkey: String,
    pub fingerprint: String,
    /// Creation witness of this keyring version (server-assigned at
    /// insertion). Owner-rotation directives bind it to prove post-version
    /// creation; the exact stored value is what gets signed.
    /// Optional for pre-#188 servers: an API that predates the witness
    /// simply omits the field, and keyring reads must keep decoding —
    /// only the owner-rotation directive (which the old server cannot
    /// verify anyway) needs it and fails with a clear message instead
    /// of a decode error (cap#382 review round 1).
    #[serde(default)]
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Serialize)]
pub struct BootstrapSigningServiceRequest {
    pub owner_pubkey_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapSigningServiceResponse {
    pub org_id: String,
    pub state: String,
    pub owner_pubkey_fingerprint: String,
}

#[derive(Debug, Serialize)]
pub struct RotateOrgOwnerRequest {
    pub version: u64,
    pub keyring_payload: serde_json::Value,
    pub signature: String,
    pub replacement_signing_pubkey: String,
    pub current_signing_pubkey: String,
    /// Directive binding (issue #188): the keyring version the rotation
    /// supersedes and its creation witness, exactly as bound into the
    /// signed directive bytes. The RFC3339 rendering sent here is the
    /// same string the signature covers.
    pub base_keyring_version: i64,
    pub base_keyring_created_at: String,
    pub signed_at: String,
    pub reason: String,
    pub rotation_signature: String,
}

#[derive(Debug, Deserialize)]
pub struct RotateOrgOwnerResponse {
    pub org_id: String,
    pub state: String,
    pub keyring_version: u64,
    pub owner_fingerprint: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberResponse {
    pub user_id: String,
    pub display_name: Option<String>,
    pub role: String,
}

// --- Unlock ---

#[derive(Debug, Deserialize)]
pub struct UnlockEndpointResponse {
    pub tee_url: String,
    #[serde(default)]
    pub tee_resolve_ip: Option<IpAddr>,
    pub unlock_endpoint: String,
    pub claim_endpoint: String,
    /// The org's current owner-signed keyring. Untrusted until verified
    /// against the locally pinned org owner key.
    #[serde(default)]
    pub org_keyring: Option<SignedOrgKeyring>,
    /// Signed deployments the app's TEE may be running. Untrusted until
    /// verified under that keyring (`descriptor::verify_signed_deployments`).
    #[serde(default)]
    pub signed_deployments: Vec<SignedDeployment>,
    /// The platform could not load the two fields above: empty for a
    /// platform fault, not because the organization signed nothing.
    #[serde(default)]
    pub signed_evidence_unavailable: bool,
}

/// The org's current keyring as its owner signed it, relayed by the platform
/// API.
#[derive(Debug, Clone, Deserialize)]
pub struct SignedOrgKeyring {
    pub keyring_payload: serde_json::Value,
    /// Org owner's Ed25519 signature over the canonical keyring bytes, hex.
    pub signature: String,
}

/// One deployment as its deployer signed it, relayed by the platform API.
#[derive(Debug, Clone, Deserialize)]
pub struct SignedDeployment {
    pub descriptor_payload: serde_json::Value,
    /// Ed25519 signature over the canonical descriptor bytes, hex.
    pub descriptor_signature: String,
}

// --- Errors ---

#[derive(Debug, Deserialize)]
pub struct ApiErrorBody {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    pub message: Option<String>,
    pub detail: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Fixed, CAP-authored deferral cause (e.g. a locked confidential
    /// workload blocking app delete). Never tenant-controlled data.
    #[serde(default)]
    pub cause: Option<String>,
    /// Server-clock lease hints from CAP's lane-etiquette contract: the
    /// operation kind holding the app lane, and whole seconds until a
    /// same-key retry can re-execute. Absent on old servers and on errors
    /// with no known window -- never invented client-side.
    #[serde(default)]
    pub held_by: Option<String>,
    #[serde(default)]
    pub retry_after: Option<i64>,
    /// Expected ACME delegation records carried by the API's
    /// `acme_delegation_missing` error so the CLI can print the exact
    /// pair to publish. Absent on older servers and other errors.
    #[serde(default)]
    pub acme_cname_name: Option<String>,
    #[serde(default)]
    pub acme_cname_target: Option<String>,
    /// Missing pod supplemental groups carried by the API's typed
    /// guest-pull errors (genpolicy_guest_pull_groups_required /
    /// pod_supplemental_groups_insufficient, contract v1,
    /// policy-templates#23) so the CLI can print the exact remediation.
    /// Absent on older servers and other errors.
    #[serde(default)]
    pub missing_pod_supplemental_groups: Option<Vec<i64>>,
    /// CAP/PaaS idempotency completion stamp. `completed` means this key is
    /// consumed for the replay window; `deferred` means retry the same key.
    /// Absent on pre-handler and legacy bodies. PaaS keeps only those two
    /// values; anything else is ignored by the client.
    #[serde(default)]
    pub idempotency_disposition: Option<String>,
    /// CAP's upstream-failure receipt (cap#422): the status and code-shaped
    /// error of the 5xx that the idempotency layer converted into a
    /// recovery-required 409. Absent on older servers and on errors that
    /// were not masked.
    #[serde(default)]
    pub outcome_cause: Option<ApiOutcomeCause>,
}

/// The upstream cause carried by an `idempotency_recovery_required` body:
/// the masked 5xx's status plus its code-shaped error. Provider text never
/// travels here (the API degrades it to a fixed code).
#[derive(Debug, Deserialize)]
pub struct ApiOutcomeCause {
    pub status: u16,
    #[serde(default)]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn org_keyring_response_decodes_without_the_creation_witness() {
        // Pre-#188 servers omit created_at. Keyring reads must keep
        // decoding (cap#382 review round 1: a missing witness turned a
        // successful read — and a successful upload's response — into a
        // decode error, blocking signed deploys against older APIs).
        let legacy: crate::api_types::OrgKeyringResponse =
            serde_json::from_value(serde_json::json!({
                "org_id": "018f3f61-0000-7000-8000-000000000001",
                "version": 3,
                "keyring_payload": {"members": []},
                "signature": "aa".repeat(64),
                "signing_pubkey": "bb".repeat(32),
                "fingerprint": "cc".repeat(32),
            }))
            .unwrap();
        assert!(legacy.created_at.is_none());

        let current: crate::api_types::OrgKeyringResponse =
            serde_json::from_value(serde_json::json!({
                "org_id": "018f3f61-0000-7000-8000-000000000001",
                "version": 4,
                "keyring_payload": {"members": []},
                "signature": "aa".repeat(64),
                "signing_pubkey": "bb".repeat(32),
                "fingerprint": "cc".repeat(32),
                "created_at": "2026-11-20T12:00:00Z",
            }))
            .unwrap();
        assert_eq!(
            current.created_at.map(|witness| witness.to_rfc3339()),
            Some("2026-11-20T12:00:00+00:00".to_string())
        );
    }

    #[test]
    fn challenge_response_acme_cname_fields_are_backward_compatible() {
        use super::ChallengeResponse;
        let legacy: ChallengeResponse = serde_json::from_value(serde_json::json!({
            "domain": "app.example.com",
            "txt_record_name": "_enclava-challenge.app.example.com",
            "txt_record_value": "enclava-domain-verification=tok",
            "expires_at": "2026-11-23T12:00:00Z",
            "instructions": "publish"
        }))
        .unwrap();
        assert!(legacy.acme_cname_name.is_none());
        assert!(legacy.acme_cname_target.is_none());

        let delegated: ChallengeResponse = serde_json::from_value(serde_json::json!({
            "domain": "app.example.com",
            "txt_record_name": "_enclava-challenge.app.example.com",
            "txt_record_value": "enclava-domain-verification=tok",
            "acme_cname_name": "_acme-challenge.app.example.com",
            "acme_cname_target": "app.example.com.acme.managed.test",
            "expires_at": "2026-11-23T12:00:00Z",
            "instructions": "publish BOTH"
        }))
        .unwrap();
        assert_eq!(
            delegated.acme_cname_name.as_deref(),
            Some("_acme-challenge.app.example.com")
        );
        assert_eq!(
            delegated.acme_cname_target.as_deref(),
            Some("app.example.com.acme.managed.test")
        );

        // In-zone: keys present but null.
        let in_zone: ChallengeResponse = serde_json::from_value(serde_json::json!({
            "domain": "app.managed.test",
            "txt_record_name": "_enclava-challenge.app.managed.test",
            "txt_record_value": "enclava-domain-verification=tok",
            "acme_cname_name": null,
            "acme_cname_target": null,
            "expires_at": "2026-11-23T12:00:00Z",
            "instructions": "publish"
        }))
        .unwrap();
        assert!(in_zone.acme_cname_name.is_none());
        assert!(in_zone.acme_cname_target.is_none());
    }

    use super::{ConfigKeysResponse, ConfigTokenResponse, SshCommandResponse};

    #[test]
    fn config_token_accepts_live_api_shape() {
        let parsed: ConfigTokenResponse = serde_json::from_value(serde_json::json!({
            "token": "jwt",
            "tee_url": "https://app.example/.well-known/confidential/config",
            "tee_resolve_ip": "95.217.56.248",
            "expires_in_seconds": 300,
        }))
        .expect("live config-token response should decode");

        assert_eq!(parsed.token, "jwt");
        assert_eq!(
            parsed.tee_url.as_deref(),
            Some("https://app.example/.well-known/confidential/config")
        );
        assert_eq!(
            parsed.tee_resolve_ip,
            Some("95.217.56.248".parse().unwrap())
        );
        assert_eq!(parsed.expires_in_seconds, Some(300));
        assert_eq!(parsed.expires_at, None);
    }

    #[test]
    fn deployment_context_defaults_spool_bind_gate_to_unsupported() {
        let parsed: super::DeploymentContextResponse = serde_json::from_value(serde_json::json!({
            "api_signing_pubkey": "pub"
        }))
        .expect("deployment context without the gate field should decode");
        assert!(!parsed.log_spool_state_bind_supported);

        let parsed: super::DeploymentContextResponse = serde_json::from_value(serde_json::json!({
            "api_signing_pubkey": "pub",
            "log_spool_state_bind_supported": true
        }))
        .expect("deployment context with the gate field should decode");
        assert!(parsed.log_spool_state_bind_supported);
        assert!(
            parsed.cc_init_data_contract_version.is_none(),
            "an older deployment-context omits the contract and must stay decodable"
        );

        let parsed: super::DeploymentContextResponse = serde_json::from_value(serde_json::json!({
            "api_signing_pubkey": "pub",
            "cc_init_data_contract_version": 1
        }))
        .expect("deployment context with the contract field should decode");
        assert_eq!(parsed.cc_init_data_contract_version, Some(1));
    }

    #[test]
    fn config_keys_accepts_live_api_array_shape() {
        let parsed: ConfigKeysResponse = serde_json::from_value(serde_json::json!([
            {
                "key": "DATABASE_URL",
                "updated_at": "2026-05-09T17:00:00Z"
            }
        ]))
        .expect("live config key list response should decode");

        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.keys[0].key, "DATABASE_URL");
    }

    #[test]
    fn config_keys_accepts_wrapped_shape() {
        let parsed: ConfigKeysResponse = serde_json::from_value(serde_json::json!({
            "keys": [
                {
                    "key": "DATABASE_URL",
                    "updated_at": "2026-05-09T17:00:00Z"
                }
            ]
        }))
        .expect("wrapped config key list response should decode");

        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.keys[0].key, "DATABASE_URL");
    }

    #[test]
    fn ssh_command_response_accepts_required_nullable_pending_fields() {
        let parsed: SshCommandResponse = serde_json::from_value(serde_json::json!({
            "status": "pending",
            "stable_ssh_endpoint": "6.tcp.eu.ngrok.io:17958",
            "command": null,
            "endpoint": null,
            "app_url": null
        }))
        .expect("pending SSH command response should decode with required nullable fields");

        assert_eq!(parsed.status, "pending");
        assert_eq!(parsed.stable_ssh_endpoint, "6.tcp.eu.ngrok.io:17958");
        assert_eq!(parsed.command, None);
        assert_eq!(parsed.endpoint, None);
        assert_eq!(parsed.app_url, None);

        let parsed: SshCommandResponse = serde_json::from_value(serde_json::json!({
            "status": "pending",
            "stable_ssh_endpoint": "6.tcp.eu.ngrok.io:17958",
            "command": null,
            "endpoint": null,
            "app_url": "https://shell.enclava.dev"
        }))
        .expect("pending SSH command response may include a known app URL");

        assert_eq!(parsed.status, "pending");
        assert_eq!(parsed.stable_ssh_endpoint, "6.tcp.eu.ngrok.io:17958");
        assert_eq!(parsed.command, None);
        assert_eq!(parsed.endpoint, None);
        assert_eq!(parsed.app_url.as_deref(), Some("https://shell.enclava.dev"));
    }

    #[test]
    fn ssh_command_response_rejects_omitted_required_nullable_fields() {
        let error = serde_json::from_value::<SshCommandResponse>(serde_json::json!({
            "status": "pending",
            "command": null,
            "endpoint": null,
            "app_url": null
        }))
        .expect_err("missing stable_ssh_endpoint field must fail the hosted SSH contract");

        assert!(
            error
                .to_string()
                .contains("missing string field `stable_ssh_endpoint`")
        );

        let error = serde_json::from_value::<SshCommandResponse>(serde_json::json!({
            "status": "pending",
            "stable_ssh_endpoint": "6.tcp.eu.ngrok.io:17958",
            "endpoint": null,
            "app_url": null
        }))
        .expect_err("missing command field must fail the hosted SSH contract");

        assert!(error.to_string().contains("missing field `command`"));
    }

    #[test]
    fn ssh_command_response_rejects_wrong_required_nullable_field_type() {
        let error = serde_json::from_value::<SshCommandResponse>(serde_json::json!({
            "status": "pending",
            "stable_ssh_endpoint": "6.tcp.eu.ngrok.io:17958",
            "command": [],
            "endpoint": null,
            "app_url": null
        }))
        .expect_err("non-string command field must fail the hosted SSH contract");

        assert!(error.to_string().contains("must be a string or null"));
    }
}
