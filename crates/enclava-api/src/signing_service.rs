//! Client and persistence adapter for the platform policy signing service.
//!
//! CAP does not author Rego here. It forwards the customer-signed deployment
//! descriptor and owner-signed org keyring to the signing service, then stores
//! the returned signed policy artifact for workload-attested fetches.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use enclava_common::canonical::{ce_v1_bytes, ce_v1_hash};
use enclava_common::descriptor::{DeploymentDescriptor, descriptor_core_hash};
use enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH;
use enclava_engine::manifest::volumes::policy_selects_tenant_ingress_reload;
use enclava_engine::types::{GeneratedAgentPolicy, LogEncryptionConfig, WorkloadArtifactBinding};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Executor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::App;
use crate::platform_release::PlatformRelease;
use enclava_engine::manifest::shape::runtime_class_for;
use enclava_engine::types::AttestationConfig;

/// Platform-authoritative values a signed descriptor must agree with.
///
/// `validate_deployment_inputs` binds the descriptor to the app row; this
/// binding pins the platform-derived descriptor fields to what this API
/// instance actually runs: the loaded signed platform release (version,
/// policy template, firmware measurement expectation, default runtime class)
/// and the attestation sidecar digests (proxy / caddy ingress). `None` fields
/// have no configured source of truth in this deployment mode and are
/// skipped; every field is cross-checked whenever its source of truth exists.
#[derive(Debug, Clone, Default)]
pub struct DescriptorPlatformBinding {
    pub platform_release_version: Option<String>,
    pub policy_template_id: Option<String>,
    pub policy_template_sha256: Option<[u8; 32]>,
    /// The measurement the app's own VM size reports: the release's standard
    /// one, or its large-VM one for a CPU limit that needs that VM.
    pub expected_firmware_measurement: Option<[u8; 32]>,
    pub expected_runtime_class: Option<String>,
    pub attestation_proxy_digest: Option<String>,
    pub caddy_digest: Option<String>,
    /// The app's effective CPU limit, which the pod is rendered from. The
    /// descriptor's own limit must give the same VM.
    pub cpu_limit: Option<String>,
    /// Whether the release approves the large VM at all. Not a descriptor
    /// field: admission reads it to check an app's CPU limit.
    pub large_vm_approved: bool,
}

impl DescriptorPlatformBinding {
    /// A binding with no configured sources of truth: every platform-field
    /// cross-check is skipped except the canonical `kbs_resource_path` shape,
    /// which is always derived from the app row's namespace/name (never the
    /// descriptor's own copies of those fields).
    pub const EMPTY: Self = Self {
        platform_release_version: None,
        policy_template_id: None,
        policy_template_sha256: None,
        expected_firmware_measurement: None,
        expected_runtime_class: None,
        attestation_proxy_digest: None,
        caddy_digest: None,
        cpu_limit: None,
        large_vm_approved: false,
    };

    /// Derive the binding from the API runtime: the verified platform release
    /// (when enabled) plus the attestation sidecar configuration.
    /// `runtime_class` is the class the pod is rendered with; the caller
    /// resolves it the same way the renderer does. Together with `cpu_limit`
    /// it decides which VM size, and so which approved measurement, the
    /// descriptor must name. Like every release-backed field both are only
    /// enforced when a release is configured.
    pub fn from_runtime(
        release: Option<&PlatformRelease>,
        attestation: Option<&AttestationConfig>,
        runtime_class: &str,
        cpu_limit: &str,
    ) -> Result<Self, SigningServiceError> {
        let decode = |field: &'static str, value: Result<[u8; 32], _>| {
            value.map_err(|err| SigningServiceError::Blob(format!("{field}: {err}")))
        };
        Ok(Self {
            platform_release_version: release
                .map(|release| release.platform_release_version.clone()),
            policy_template_id: release.map(|release| release.policy_template_id.clone()),
            policy_template_sha256: match release {
                Some(release) => Some(decode(
                    "platform_release.policy_template_sha256",
                    release.policy_template_sha256_bytes(),
                )?),
                None => None,
            },
            expected_firmware_measurement: match release {
                Some(release) => Some(decode(
                    "platform_release.expected_firmware_measurement",
                    release.app_firmware_measurement_bytes(
                        cpu_limit,
                        runtime_class,
                        enclava_engine::manifest::containers::legacy_bootstrap_enabled(),
                    ),
                )?),
                None => None,
            },
            expected_runtime_class: release.map(|_| runtime_class.to_string()),
            attestation_proxy_digest: attestation
                .map(|config| config.proxy_image.digest().to_string()),
            caddy_digest: attestation.map(|config| config.caddy_image.digest().to_string()),
            cpu_limit: release.map(|_| cpu_limit.to_string()),
            large_vm_approved: release
                .is_some_and(|release| release.large_vm_measurement.is_some()),
        })
    }
}

const DEFAULT_SIGNING_SERVICE_TIMEOUT_SECONDS: u64 = 120;
pub(crate) const ORG_SIGNING_AUTHORITY_LANE_DOMAIN: i32 = 0x5349_474e;

/// The class formula 0 expects a signed descriptor to name: the release's
/// default class, or the small class for a memory limit below 512Mi. With no
/// release configured the class is not enforced, and the platform default
/// stands in so the function stays total.
pub fn legacy_descriptor_runtime_class(
    release: Option<&PlatformRelease>,
    memory_limit: &str,
) -> String {
    runtime_class_for(
        memory_limit,
        release.map_or(
            enclava_engine::manifest::cc_init_data::DEFAULT_RUNTIME_CLASS,
            |release| release.expected_runtime_class.as_str(),
        ),
    )
}

impl DescriptorPlatformBinding {
    /// Whether the descriptor was signed for the VM this app's pod boots:
    /// its launch measurement, its RuntimeClass and its `default_vcpus`
    /// annotation. The signing service derives that annotation from the
    /// descriptor's CPU limit while the pod gets it from the app's, and the
    /// agent policy refuses a pod whose annotation differs.
    pub(crate) fn validate_vm(
        &self,
        descriptor: &DeploymentDescriptor,
    ) -> Result<(), SigningServiceError> {
        use enclava_engine::manifest::{cc_init_data::COCO_DEV_RUNTIME_CLASS, containers, shape};
        let mismatch = |field: &'static str| SigningServiceError::Mismatch(field.into());
        if let Some(expected) = self.expected_firmware_measurement
            && descriptor.expected_firmware_measurement.as_bytes() != expected.as_slice()
        {
            return Err(mismatch("expected_firmware_measurement"));
        }
        if let Some(expected) = self.expected_runtime_class.as_deref()
            && descriptor.expected_runtime_class != expected
        {
            return Err(mismatch("expected_runtime_class"));
        }
        if let Some(cpu_limit) = self.cpu_limit.as_deref()
            && descriptor.expected_runtime_class != COCO_DEV_RUNTIME_CLASS
        {
            // A descriptor without a CPU limit gets no annotation.
            let signed = descriptor
                .oci_runtime_spec
                .resources
                .limits
                .iter()
                .find(|limit| limit.name == "cpu")
                .map_or("", |limit| limit.value.as_str());
            let annotation = |cpu: &str| {
                shape::vm_vcpu_baseline_annotation(cpu, containers::legacy_bootstrap_enabled())
            };
            if annotation(signed) != annotation(cpu_limit) {
                return Err(mismatch("oci_runtime_spec.resources.limits.cpu"));
            }
        }
        Ok(())
    }
}

/// Build the platform binding for descriptor validation from the API runtime
/// state, the RuntimeClass the deployment renders with
/// ([`crate::deploy::RenderSource::descriptor_runtime_class`]) and the app's
/// CPU limit.
pub fn descriptor_platform_binding_for(
    state: &crate::state::AppState,
    runtime_class: &str,
    cpu_limit: &str,
) -> Result<DescriptorPlatformBinding, SigningServiceError> {
    DescriptorPlatformBinding::from_runtime(
        state
            .platform_release_envelope
            .as_ref()
            .map(|envelope| &envelope.payload),
        state.attestation.as_ref(),
        runtime_class,
        cpu_limit,
    )
}

pub(crate) fn org_signing_advisory_key(id: Uuid) -> i32 {
    let bytes = id.as_bytes();
    let a = u32::from_be_bytes(bytes[0..4].try_into().expect("UUID word"));
    let b = u32::from_be_bytes(bytes[4..8].try_into().expect("UUID word"));
    let c = u32::from_be_bytes(bytes[8..12].try_into().expect("UUID word"));
    let d = u32::from_be_bytes(bytes[12..16].try_into().expect("UUID word"));
    (a ^ b ^ c ^ d) as i32
}

/// Serialize owner keyring rotation with signed deployment acceptance.
///
/// Callers that also depend on hosted entitlements must acquire the
/// entitlement lane first, then this lane, then the app deployment lane.
pub async fn lock_org_signing_authority_lane(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(ORG_SIGNING_AUTHORITY_LANE_DOMAIN)
        .bind(org_signing_advisory_key(org_id))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Acquire the signing-authority lane and return the authoritative
/// "now" observed strictly after the lock is held.
///
/// The lane is a blocking advisory lock: callers can queue behind other
/// signing-authority writers (which perform signing-service requests while
/// holding it) for longer than any freshness window. A reference time
/// captured before locking therefore describes the past, not the moment
/// the caller's own checks run. This reads clock_timestamp() from the
/// already-locked transaction so freshness bounds use the post-acquisition
/// instant on the same clock that witnesses org_keyrings.created_at
/// (migration 0063).
pub async fn lock_org_signing_authority_lane_now(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<DateTime<Utc>, sqlx::Error> {
    lock_org_signing_authority_lane(tx, org_id).await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    Ok(now)
}

#[derive(Debug, thiserror::Error)]
pub enum SigningServiceError {
    #[error("customer_descriptor_blob and org_keyring_blob must be provided together")]
    PartialBlobs,
    #[error("signed_policy_artifact requires customer_descriptor_blob and org_keyring_blob")]
    ArtifactWithoutBlobs,
    #[error("invalid signing service URL: {0}")]
    InvalidUrl(String),
    #[error("invalid signing service timeout: {0}")]
    InvalidTimeout(String),
    #[error("blob decode error: {0}")]
    Blob(String),
    #[error("signing artifact does not match deployment: {0}")]
    Mismatch(String),
    #[error("signing authority status is invalid: {0}")]
    AuthorityStatus(String),
    #[error("signed policy artifact signature verification failed")]
    InvalidSignature,
    #[error("signing service HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("signing service rejected request with status {status}: {body}")]
    Upstream {
        status: reqwest::StatusCode,
        body: String,
    },
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// How the signing service's 400 body starts when it will not emit the reload
/// script. Its `signing-service/src/genpolicy.rs` (policy-templates) pins the
/// same text: change both together.
pub(crate) const RELOAD_NOT_SUPPORTED_REFUSAL: &str = "tenant_ingress_reload_not_supported:";

/// The signing service's `/sign` refusal when the policy it generated is not the
/// one the descriptor was signed over (400, plain text). Nothing was signed.
pub(crate) const AGENT_POLICY_HASH_REFUSAL: &str =
    "descriptor expected_agent_policy_hash does not match generated agent policy";

#[derive(Clone)]
pub struct SigningServiceClient {
    base_url: Url,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

/// Plain-http is only acceptable for loopback or cluster-internal service
/// hosts: see `enclava_common::hostnames::plain_http_host_allowed`.
pub(crate) fn plain_http_host_allowed(host: Option<&str>) -> bool {
    enclava_common::hostnames::plain_http_host_allowed(host)
}

impl SigningServiceClient {
    pub fn new(
        base_url: String,
        bearer_token: Option<String>,
    ) -> Result<Self, SigningServiceError> {
        let timeout = signing_service_timeout_from_env()?;
        Self::new_with_timeout(base_url, bearer_token, timeout)
    }

    pub fn new_with_timeout(
        base_url: String,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, SigningServiceError> {
        let mut base_url = Url::parse(&base_url)
            .map_err(|err| SigningServiceError::InvalidUrl(err.to_string()))?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(SigningServiceError::InvalidUrl(
                "scheme must be http or https".to_string(),
            ));
        }
        // The bearer token must not transit cleartext off-cluster, wherever
        // the URL came from (env or signed platform release): this
        // constructor is the single choke point. Plain http survives only
        // for loopback and cluster-internal `.svc` hosts -- shipped
        // releases legitimately sign in-cluster service URLs.
        if base_url.scheme() == "http" && !plain_http_host_allowed(base_url.host_str()) {
            return Err(SigningServiceError::InvalidUrl(
                "signing service URL must be https outside loopback/cluster-internal hosts"
                    .to_string(),
            ));
        }
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()?;
        Ok(Self {
            base_url,
            bearer_token,
            http,
        })
    }

    pub async fn sign(
        &self,
        request: &SignRequest,
    ) -> Result<SignedPolicyArtifact, SigningServiceError> {
        let url = self
            .base_url
            .join("sign")
            .map_err(|err| SigningServiceError::InvalidUrl(err.to_string()))?;
        let mut builder = self.http.post(url).json(request);
        if let Some(token) = self.bearer_token.as_deref() {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningServiceError::Upstream { status, body });
        }
        Ok(response.json().await?)
    }

    pub async fn agent_policy(
        &self,
        request: &AgentPolicyRequest,
    ) -> Result<AgentPolicyResponse, SigningServiceError> {
        let url = self
            .base_url
            .join("agent-policy")
            .map_err(|err| SigningServiceError::InvalidUrl(err.to_string()))?;
        let mut builder = self.http.post(url).json(request);
        if let Some(token) = self.bearer_token.as_deref() {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningServiceError::Upstream { status, body });
        }
        Ok(response.json().await?)
    }

    /// Regenerate the policy to compare a deploy's artifact with, asking for
    /// the variant the submitted artifact carries (`submitted_reload`).
    /// `request` is left stating what was asked for, for [`Self::sign_for_artifact`].
    ///
    /// The variant is stated only when a reload marker is involved: a marked
    /// artifact asks for it, and an unmarked one asks again without it when
    /// the service's default turned out to be marked. Without any marker the
    /// request is the same as before the field existed.
    pub async fn agent_policy_for_artifact(
        &self,
        request: &mut AgentPolicyRequest,
        submitted_reload: Option<bool>,
    ) -> Result<AgentPolicyResponse, SigningServiceError> {
        request.tenant_ingress_reload = submitted_reload.filter(|reload| *reload);
        let generated = self.agent_policy(request).await?;
        if submitted_reload != Some(false)
            || !policy_selects_tenant_ingress_reload(&generated.agent_policy_text)
        {
            return Ok(generated);
        }
        request.tenant_ingress_reload = Some(false);
        self.agent_policy(request).await
    }

    /// Regenerate the policy for a descriptor submitted without an artifact,
    /// whose variant only its signed policy hash tells: the service's default
    /// first, and the other variant once if that one does not match. Returns
    /// the matching policy and whether it selects the reload script. When
    /// neither matches, the default is returned with `None` and `request`
    /// states nothing.
    pub async fn agent_policy_for_descriptor(
        &self,
        request: &mut AgentPolicyRequest,
    ) -> Result<(AgentPolicyResponse, Option<bool>), SigningServiceError> {
        let expected = request.descriptor.expected_agent_policy_hash;
        let matches = |response: &AgentPolicyResponse| {
            <[u8; 32]>::from(Sha256::digest(response.agent_policy_text.as_bytes())) == expected
        };
        request.tenant_ingress_reload = None;
        let generated = self.agent_policy(request).await?;
        let variant = |response: AgentPolicyResponse| {
            let reload = policy_selects_tenant_ingress_reload(&response.agent_policy_text);
            (response, Some(reload))
        };
        if matches(&generated) {
            return Ok(variant(generated));
        }
        request.tenant_ingress_reload = Some(!policy_selects_tenant_ingress_reload(
            &generated.agent_policy_text,
        ));
        match self.agent_policy(request).await {
            Ok(other) if matches(&other) => return Ok(variant(other)),
            Ok(_) => {}
            // No reload variant exists for this descriptor.
            Err(SigningServiceError::Upstream { status, body })
                if status == reqwest::StatusCode::BAD_REQUEST
                    && body.starts_with(RELOAD_NOT_SUPPORTED_REFUSAL) => {}
            Err(error) => return Err(error),
        }
        request.tenant_ingress_reload = None;
        Ok((generated, None))
    }

    /// `/sign` for the same deployment, whose variant is `reload` when known.
    /// A request that stated none is signed again, once, stating it when the
    /// service refuses the descriptor's policy hash: during a rollout the
    /// signing replica may have another setting than the generating one.
    pub async fn sign_for_artifact(
        &self,
        request: &mut SignRequest,
        reload: Option<bool>,
    ) -> Result<SignedPolicyArtifact, SigningServiceError> {
        match self.sign(request).await {
            Err(SigningServiceError::Upstream { status, body })
                if reload.is_some()
                    && request.tenant_ingress_reload.is_none()
                    && status == reqwest::StatusCode::BAD_REQUEST
                    && body == AGENT_POLICY_HASH_REFUSAL =>
            {
                request.tenant_ingress_reload = reload;
                self.sign(request).await
            }
            result => result,
        }
    }

    pub async fn bootstrap_org(
        &self,
        request: &BootstrapOrgRequest,
    ) -> Result<BootstrapOrgResponse, SigningServiceError> {
        let url = self
            .base_url
            .join("bootstrap-org")
            .map_err(|err| SigningServiceError::InvalidUrl(err.to_string()))?;
        let mut builder = self.http.post(url).json(request);
        if let Some(token) = self.bearer_token.as_deref() {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningServiceError::Upstream { status, body });
        }
        Ok(response.json().await?)
    }

    pub async fn owner_status(
        &self,
        org_id: Uuid,
    ) -> Result<OwnerStatusResponse, SigningServiceError> {
        let url = self
            .base_url
            .join(&format!("orgs/{org_id}/owner"))
            .map_err(|err| SigningServiceError::InvalidUrl(err.to_string()))?;
        let mut builder = self.http.get(url);
        if let Some(token) = self.bearer_token.as_deref() {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningServiceError::Upstream { status, body });
        }
        Ok(response.json().await?)
    }

    pub async fn rotate_owner(
        &self,
        request: &RotateOwnerRequest,
    ) -> Result<RotateOwnerResponse, SigningServiceError> {
        let url = self
            .base_url
            .join("rotate-owner")
            .map_err(|err| SigningServiceError::InvalidUrl(err.to_string()))?;
        let mut builder = self.http.post(url).json(request);
        if let Some(token) = self.bearer_token.as_deref() {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigningServiceError::Upstream { status, body });
        }
        Ok(response.json().await?)
    }
}

fn signing_service_timeout_from_env() -> Result<Duration, SigningServiceError> {
    parse_signing_service_timeout(std::env::var("PLATFORM_SIGNING_SERVICE_TIMEOUT_SECONDS").ok())
}

fn parse_signing_service_timeout(raw: Option<String>) -> Result<Duration, SigningServiceError> {
    let Some(raw) = raw else {
        return Ok(Duration::from_secs(DEFAULT_SIGNING_SERVICE_TIMEOUT_SECONDS));
    };
    let seconds = raw.parse::<u64>().map_err(|err| {
        SigningServiceError::InvalidTimeout(format!(
            "PLATFORM_SIGNING_SERVICE_TIMEOUT_SECONDS must be an integer number of seconds: {err}"
        ))
    })?;
    if seconds == 0 {
        return Err(SigningServiceError::InvalidTimeout(
            "PLATFORM_SIGNING_SERVICE_TIMEOUT_SECONDS must be greater than zero".to_string(),
        ));
    }
    Ok(Duration::from_secs(seconds))
}

#[derive(Debug, Serialize)]
pub struct AgentPolicyRequest {
    pub descriptor: DeploymentDescriptor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// Contract v1 (policy-templates#23): relayed unchanged from the CLI
    /// request. False is omitted on the wire so a legacy relay against an
    /// older signing service stays byte-for-byte.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_pod_supplemental_groups: bool,
    /// The tenant-ingress variant of a submitted artifact, so the service
    /// regenerates that one whatever its own setting. `None` (omitted) takes
    /// the service's default; older services ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_ingress_reload: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPolicyResponse {
    pub agent_policy_text: String,
    pub agent_policy_sha256: String,
    pub genpolicy_version_pin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// Contract v1 (policy-templates#23): present only when the signing
    /// service ran the guest-pull group discovery — the effective
    /// sorted-unique list for the CLI to merge into the descriptor and
    /// re-call. Absent on legacy services (serde default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_supplemental_groups: Option<Vec<i64>>,
}

#[derive(Debug, Serialize)]
pub struct BootstrapOrgRequest {
    pub org_id: Uuid,
    pub owner_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapOrgResponse {
    pub org_id: Uuid,
    pub state: String,
    /// CROSS-REPO CONTRACT (policy-signing-service): despite the name, this is
    /// hex(raw 32-byte owner Ed25519 public key) — NOT a SHA-256 digest. Every
    /// in-repo "fingerprint" IS a digest (see `owner_key_fingerprint` in
    /// routes/orgs.rs). Consumers byte-compare it against hex::encode(pubkey);
    /// if the service ever emits a real digest those checks fail closed.
    /// Renaming or changing the encoding is a coordinated contract change per
    /// the AGENTS.md blocking rules.
    pub owner_pubkey_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerStatusResponse {
    pub org_id: Uuid,
    pub state: String,
    pub version: Option<i64>,
    pub owner_pubkey_hex: Option<String>,
    pub last_changed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct RotateOwnerRequest {
    pub org_id: Uuid,
    pub replacement_owner_pubkey_b64: String,
    /// Directive binding: the keyring version the rotation supersedes and
    /// its creation witness. The service re-derives
    /// `owner_rotation_directive_bytes` verbatim over these fields when
    /// verifying `signature_b64` (coordinated contract change per
    /// AGENTS.md; see enclava-common::crypto).
    pub base_keyring_version: i64,
    pub base_keyring_created_at: DateTime<Utc>,
    pub signed_at: DateTime<Utc>,
    pub reason: String,
    pub signing_pubkey_b64: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RotateOwnerResponse {
    pub org_id: Uuid,
    pub version: u64,
    /// Same cross-repo contract as `BootstrapOrgResponse::owner_pubkey_fingerprint`:
    /// hex(raw pubkey), not a digest.
    pub owner_pubkey_fingerprint: String,
    pub rotated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct SignRequest {
    pub app_id: Uuid,
    pub deploy_id: Uuid,
    pub platform_release_version: String,
    pub customer_descriptor_blob: String,
    pub org_keyring_blob: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// Same as [`AgentPolicyRequest::tenant_ingress_reload`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_ingress_reload: Option<bool>,
}

// NOTE: deny_unknown_fields is deliberately NOT set on SignedPolicyArtifact /
// PolicyMetadata: this struct also deserializes HTTP responses from the
// policy-signing-service (separate repo, coordinated rollout per AGENTS.md),
// so unknown-field strictness here would fail deployments whenever the
// service ships an additive field. Customer-supplied artifacts are bounded
// by the decode_json_blob cap and validate_signed_artifact_field_caps.

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPolicyArtifact {
    pub metadata: PolicyMetadata,
    pub rego_text: String,
    pub rego_sha256: String,
    pub agent_policy_text: String,
    pub agent_policy_sha256: String,
    pub signature: String,
    pub verify_pubkey_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_keyring: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyMetadata {
    pub app_id: String,
    pub deploy_id: String,
    pub descriptor_core_hash: String,
    pub descriptor_signing_pubkey: String,
    pub platform_release_version: String,
    pub policy_template_id: String,
    pub policy_template_sha256: String,
    pub agent_policy_sha256: String,
    pub genpolicy_version_pin: String,
    pub signed_at: String,
    pub key_id: String,
}

#[derive(Debug, Clone)]
pub struct DeploymentSigningArtifacts {
    pub customer_descriptor_blob: String,
    pub org_keyring_blob: String,
    pub org_keyring_envelope: serde_json::Value,
    pub descriptor: DeploymentDescriptor,
    pub descriptor_signature: [u8; 64],
    pub descriptor_signing_key_id: String,
    pub descriptor_signing_pubkey: [u8; 32],
    pub descriptor_core_hash: [u8; 32],
    pub org_keyring: OrgKeyring,
    pub org_keyring_signature: [u8; 64],
    pub org_keyring_signing_pubkey: [u8; 32],
    pub org_keyring_fingerprint: [u8; 32],
}

impl DeploymentSigningArtifacts {
    pub fn binding(&self) -> WorkloadArtifactBinding {
        WorkloadArtifactBinding {
            descriptor_core_hash: self.descriptor_core_hash,
            descriptor_signing_pubkey: self.descriptor_signing_pubkey,
            org_keyring_fingerprint: self.org_keyring_fingerprint,
            omit_log_encryption_claim: false,
            legacy_collapsed_trustee_key: false,
            omit_luks2_header_seal_claim: false,
            omit_log_spool_bind_claim: false,
            omit_app_health_claim: false,
        }
    }

    pub fn sign_request(&self, log_encryption: Option<LogEncryptionConfig>) -> SignRequest {
        SignRequest {
            app_id: self.descriptor.app_id,
            deploy_id: self.descriptor.deploy_id,
            platform_release_version: self.descriptor.platform_release_version.clone(),
            customer_descriptor_blob: self.customer_descriptor_blob.clone(),
            org_keyring_blob: self.org_keyring_blob.clone(),
            log_encryption,
            tenant_ingress_reload: None,
        }
    }

    pub fn validate_deployment_inputs(
        &self,
        app: &App,
        image_digest: &str,
        api_signing_pubkey: &str,
        platform: &DescriptorPlatformBinding,
    ) -> Result<(), SigningServiceError> {
        self.validate_workload_runtime_spec()?;
        if self.descriptor.org_id != app.org_id {
            return Err(SigningServiceError::Mismatch("org_id".into()));
        }
        if self.descriptor.app_id != app.id {
            return Err(SigningServiceError::Mismatch("app_id".into()));
        }
        if self.descriptor.app_name != app.name {
            return Err(SigningServiceError::Mismatch("app_name".into()));
        }
        if self.descriptor.namespace != app.namespace {
            return Err(SigningServiceError::Mismatch("namespace".into()));
        }
        if self.descriptor.service_account != app.service_account {
            return Err(SigningServiceError::Mismatch("service_account".into()));
        }
        if self.descriptor.app_domain != app.domain {
            return Err(SigningServiceError::Mismatch("app_domain".into()));
        }
        if self.descriptor.tee_domain
            != app.tee_domain.clone().unwrap_or_else(|| app.domain.clone())
        {
            return Err(SigningServiceError::Mismatch("tee_domain".into()));
        }
        let app_custom_domains: Vec<&str> = app.custom_domain.as_deref().into_iter().collect();
        if self.descriptor.custom_domains != app_custom_domains {
            return Err(SigningServiceError::Mismatch("custom_domains".into()));
        }
        if self.descriptor.identity_hash
            != decode_hex32(
                "tenant_instance_identity_hash",
                &app.tenant_instance_identity_hash,
            )?
        {
            return Err(SigningServiceError::Mismatch(
                "tenant_instance_identity_hash".into(),
            ));
        }
        if self.descriptor.image_digest != image_digest {
            return Err(SigningServiceError::Mismatch("image_digest".into()));
        }
        if self.descriptor.api_signing_pubkey != api_signing_pubkey {
            return Err(SigningServiceError::Mismatch("api_signing_pubkey".into()));
        }
        if !self.descriptor.independent_verification {
            return Err(SigningServiceError::Mismatch(
                "independent_verification".into(),
            ));
        }
        if self.descriptor.unlock_mode != app.unlock_mode.as_str() {
            return Err(SigningServiceError::Mismatch("unlock_mode".into()));
        }
        if self.descriptor.signer_identity.subject
            != app.signer_identity_subject.clone().unwrap_or_default()
        {
            return Err(SigningServiceError::Mismatch(
                "signer_identity.subject".into(),
            ));
        }
        if self.descriptor.signer_identity.issuer
            != app.signer_identity_issuer.clone().unwrap_or_default()
        {
            return Err(SigningServiceError::Mismatch(
                "signer_identity.issuer".into(),
            ));
        }
        if self.org_keyring.org_id != app.org_id {
            return Err(SigningServiceError::Mismatch("org_keyring.org_id".into()));
        }
        self.validate_platform_binding(app, platform)?;
        Ok(())
    }

    /// Cross-check the platform-derived descriptor fields against the values
    /// this API instance actually runs (issue #129): the descriptor's
    /// customer-signed platform fields must match the loaded signed platform
    /// release and the configured attestation sidecar digests, and the KBS
    /// owner resource path must match the canonical path derived from the
    /// app row itself so a descriptor cannot self-authorize access to
    /// another app's owner resources.
    fn validate_platform_binding(
        &self,
        app: &App,
        platform: &DescriptorPlatformBinding,
    ) -> Result<(), SigningServiceError> {
        let mismatch = |field: &'static str| SigningServiceError::Mismatch(field.into());
        if let Some(expected) = platform.platform_release_version.as_deref()
            && self.descriptor.platform_release_version != expected
        {
            return Err(mismatch("platform_release_version"));
        }
        if let Some(expected) = platform.policy_template_id.as_deref()
            && self.descriptor.policy_template_id != expected
        {
            return Err(mismatch("policy_template_id"));
        }
        if let Some(expected) = platform.policy_template_sha256
            && self.descriptor.policy_template_sha256 != expected
        {
            return Err(mismatch("policy_template_sha256"));
        }
        platform.validate_vm(&self.descriptor)?;
        if let Some(expected) = platform.attestation_proxy_digest.as_deref()
            && self.descriptor.sidecars.attestation_proxy_digest != expected
        {
            return Err(mismatch("sidecars.attestation_proxy_digest"));
        }
        if let Some(expected) = platform.caddy_digest.as_deref()
            && self.descriptor.sidecars.caddy_digest != expected
        {
            return Err(mismatch("sidecars.caddy_digest"));
        }
        // Derived from the app row, not the descriptor's own copy of the
        // same fields: this stays a cross-check even if the descriptor
        // equality checks above are ever relaxed or reordered.
        let expected_kbs_resource_path = format!(
            "default/{}-{}-owner/seed-encrypted",
            app.namespace, app.name
        );
        if self.descriptor.kbs_resource_path != expected_kbs_resource_path {
            return Err(mismatch("kbs_resource_path"));
        }
        Ok(())
    }

    fn validate_workload_runtime_spec(&self) -> Result<(), SigningServiceError> {
        let command = &self.descriptor.oci_runtime_spec.command;
        if command.len() != 1 || command[0] != ENCLAVA_WAIT_EXEC_PATH {
            return Err(SigningServiceError::Mismatch(
                "oci_runtime_spec.command".into(),
            ));
        }
        if self.descriptor.oci_runtime_spec.args.is_empty() {
            return Err(SigningServiceError::Mismatch(
                "oci_runtime_spec.args".into(),
            ));
        }
        if self
            .descriptor
            .oci_runtime_spec
            .args
            .iter()
            .any(|arg| arg.is_empty())
        {
            return Err(SigningServiceError::Mismatch(
                "oci_runtime_spec.args".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_rendered_cc_init_data_hash(
        &self,
        actual_hash_hex: &str,
    ) -> Result<(), SigningServiceError> {
        let expected = hex::encode(self.descriptor.expected_cc_init_data_hash);
        if expected != actual_hash_hex {
            return Err(SigningServiceError::Mismatch(
                enclava_engine::manifest::cc_init_data::cc_init_data_hash_mismatch_detail(
                    &expected,
                    actual_hash_hex,
                ),
            ));
        }
        Ok(())
    }

    /// Validate the cc_init_data hash rendered from `app` against this
    /// artifact's signed expectation, accepting any legacy byte layout
    /// artifacts were historically signed over:
    ///
    /// - the modern render (with the `log_encryption_json` claim and the
    ///   split cap#118 policy keys),
    /// - the pre-claim render without the `log_encryption_json` claim,
    /// - the pre-cap#118 collapsed render (trustee slot = signing-service
    ///   key), with or without the claim.
    ///
    /// When only a legacy render matches, the app's artifact binding is
    /// pinned to that layout so every downstream consumer (statefulset,
    /// enclava-init ConfigMap, KBS policy/TLS bindings) renders the exact
    /// bytes the artifact was signed over. The artifact then boots exactly
    /// as it did when it was signed: a pre-claim match runs with encrypted
    /// logging OFF (the legacy render carries no claim, so init publishes
    /// the explicit disabled marker and prod-strict wait-exec never falls
    /// back to env-supplied key material; logs are discarded, not emitted in
    /// plaintext), and a collapsed match reproduces the collapsed trustee
    /// claim until the app is re-signed. This is backwards compatibility,
    /// not a trust downgrade; fresh signings always match the modern render.
    pub fn validate_and_pin_cc_init_data_render(
        &self,
        app: &mut enclava_engine::types::ConfidentialApp,
    ) -> Result<(), SigningServiceError> {
        // Every accept and stored re-render passes here with the artifact's
        // policy and this API's renderer settings on `app`.
        if enclava_engine::manifest::containers::reload_selection_is_not_rendered(app) {
            return Err(SigningServiceError::Mismatch(
                enclava_engine::validate::ValidationError::ReloadSelectionNotRendered.to_string(),
            ));
        }
        let expected = hex::encode(self.descriptor.expected_cc_init_data_hash);
        // cap#244 review: the claim-less seal renders exist ONLY for
        // artifacts signed before the `luks2_header_seal` claim existed,
        // under the rollout-window ("adopt") policy. Once the ACTIVE
        // signed platform release sets sealing to `required`, accepting a
        // claim-less render would let enclava-init default the missing
        // claim to `adopt` — a hostile host could replay an unsealed
        // header and have it adopted despite the fleet-wide release
        // rejecting that rollback. Affected artifacts must be re-signed.
        let seal_required =
            enclava_engine::manifest::cc_init_data::luks2_header_seal_claim() == "required";
        // cap#290 review: the `log_spool_storage` claim may only be
        // accepted/emitted once this API deployment declares the bind
        // capability (installed at startup from its deployment
        // environment, reported to signers via deployment-context). While
        // the deployment does not declare it, claim-bearing artifacts are
        // rejected with a re-sign diagnostic.
        let spool_bind_supported =
            enclava_engine::manifest::cc_init_data::log_spool_bind_supported();
        pin_matching_cc_init_data_render(app, &expected, seal_required, spool_bind_supported)
    }

    /// `signing_service_pubkey_hex` is the public key of the off-cluster
    /// signing service that produced the artifact: policy artifacts come
    /// from `/sign`, so the acceptance authority is the signing-service key
    /// (a response signed with any other key is rejected). The platform
    /// trustee policy key (cap#118) is a separate, in-TEE trust domain and
    /// must never be loaded into the signing service.
    pub fn validate_signed_artifact(
        &self,
        artifact: &SignedPolicyArtifact,
        policy_authority_pubkey_hex: &str,
    ) -> Result<(), SigningServiceError> {
        // Field caps, then the platform signature over the canonical blob,
        // then semantic payload compares (#128). Hashing rego_text to build
        // the signing input is unavoidable pre-verify work; every semantic
        // mismatch diagnostic is gated behind a valid platform signature.
        validate_signed_artifact_field_caps(artifact)?;
        let rego_hash: [u8; 32] = Sha256::digest(artifact.rego_text.as_bytes()).into();
        verify_signed_policy_artifact(artifact, &rego_hash, policy_authority_pubkey_hex)?;
        self.validate_signed_artifact_common(artifact, &rego_hash)?;
        Ok(())
    }

    pub async fn validate_customer_authority(
        &self,
        pool: &PgPool,
    ) -> Result<(), SigningServiceError> {
        self.validate_customer_authority_signatures()?;
        self.verify_matches_latest_cap_keyring(pool).await?;
        Ok(())
    }

    /// Repeat customer-authority validation inside the serialized acceptance
    /// transaction immediately before committing signed workload artifacts.
    pub async fn validate_customer_authority_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(), SigningServiceError> {
        self.validate_customer_authority_signatures()?;
        self.verify_matches_latest_cap_keyring(&mut **tx).await?;
        Ok(())
    }

    fn validate_customer_authority_signatures(&self) -> Result<(), SigningServiceError> {
        self.verify_keyring_signature()?;
        self.verify_descriptor_signature()?;
        if !self.descriptor_signing_key_is_authorized() {
            return Err(SigningServiceError::Mismatch(
                "descriptor_signing_pubkey not authorized by org_keyring".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_canonical_agent_policy(
        &self,
        artifact: &SignedPolicyArtifact,
        generated: &AgentPolicyResponse,
    ) -> Result<(), SigningServiceError> {
        let generated_hash = decode_hex32(
            "generated_agent_policy.agent_policy_sha256",
            &generated.agent_policy_sha256,
        )?;
        let generated_actual: [u8; 32] =
            Sha256::digest(generated.agent_policy_text.as_bytes()).into();
        if generated_hash != generated_actual {
            return Err(SigningServiceError::Mismatch(
                "generated_agent_policy.agent_policy_sha256".into(),
            ));
        }
        if self.descriptor.expected_agent_policy_hash != generated_hash {
            return Err(SigningServiceError::Mismatch(
                "generated_agent_policy.expected_agent_policy_hash".into(),
            ));
        }
        if artifact.agent_policy_sha256 != generated.agent_policy_sha256 {
            return Err(SigningServiceError::Mismatch(
                "canonical_agent_policy_sha256".into(),
            ));
        }
        if artifact.agent_policy_text != generated.agent_policy_text {
            return Err(SigningServiceError::Mismatch(
                "canonical_agent_policy_text".into(),
            ));
        }
        if artifact.metadata.genpolicy_version_pin != generated.genpolicy_version_pin {
            return Err(SigningServiceError::Mismatch(
                "canonical_genpolicy_version_pin".into(),
            ));
        }
        Ok(())
    }

    pub fn attach_customer_authority(
        &self,
        artifact: &mut SignedPolicyArtifact,
    ) -> Result<(), SigningServiceError> {
        if let Some(existing) = artifact.org_keyring.as_ref() {
            let existing: OrgKeyringEnvelope = parse_org_keyring_envelope_tolerant(existing)?;
            if keyring_fingerprint(&existing.keyring) != self.org_keyring_fingerprint {
                return Err(SigningServiceError::Mismatch(
                    "artifact.org_keyring does not match deployment org_keyring".into(),
                ));
            }
            if existing.signature != self.org_keyring_signature {
                return Err(SigningServiceError::Mismatch(
                    "artifact.org_keyring.signature".into(),
                ));
            }
            if existing.signing_pubkey != self.org_keyring_signing_pubkey {
                return Err(SigningServiceError::Mismatch(
                    "artifact.org_keyring.signing_pubkey".into(),
                ));
            }
            // #128: the matched envelope may carry unknown-field padding from
            // a customer-supplied artifact (the platform signature does not
            // cover org_keyring). Replace it with the normalized envelope so
            // only the typed schema is persisted and forwarded to the
            // proof bundle / in-enclave parse path.
            artifact.org_keyring = Some(self.org_keyring_envelope.clone());
            return Ok(());
        }

        artifact.org_keyring = Some(self.org_keyring_envelope.clone());
        Ok(())
    }

    fn validate_signed_artifact_common(
        &self,
        artifact: &SignedPolicyArtifact,
        rego_hash: &[u8; 32],
    ) -> Result<(), SigningServiceError> {
        let metadata = &artifact.metadata;
        if metadata.app_id != self.descriptor.app_id.to_string() {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.app_id".into(),
            ));
        }
        if metadata.deploy_id != self.descriptor.deploy_id.to_string() {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.deploy_id".into(),
            ));
        }
        if metadata.descriptor_core_hash != hex::encode(self.descriptor_core_hash) {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.descriptor_core_hash".into(),
            ));
        }
        if metadata.descriptor_signing_pubkey != hex::encode(self.descriptor_signing_pubkey) {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.descriptor_signing_pubkey".into(),
            ));
        }
        if metadata.platform_release_version != self.descriptor.platform_release_version {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.platform_release_version".into(),
            ));
        }
        if metadata.policy_template_id != self.descriptor.policy_template_id {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.policy_template_id".into(),
            ));
        }
        if metadata.policy_template_sha256 != hex::encode(self.descriptor.policy_template_sha256) {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.policy_template_sha256".into(),
            ));
        }
        if metadata.agent_policy_sha256 != artifact.agent_policy_sha256 {
            return Err(SigningServiceError::Mismatch(
                "artifact.metadata.agent_policy_sha256".into(),
            ));
        }

        let artifact_rego_hash = decode_hex32("rego_sha256", &artifact.rego_sha256)?;
        if artifact_rego_hash != *rego_hash {
            return Err(SigningServiceError::Mismatch("artifact.rego_sha256".into()));
        }
        if self.descriptor.expected_kbs_policy_hash != *rego_hash {
            return Err(SigningServiceError::Mismatch(
                "expected_kbs_policy_hash".into(),
            ));
        }
        let agent_policy_hash: [u8; 32] =
            Sha256::digest(artifact.agent_policy_text.as_bytes()).into();
        let artifact_agent_policy_hash =
            decode_hex32("agent_policy_sha256", &artifact.agent_policy_sha256)?;
        if artifact_agent_policy_hash != agent_policy_hash {
            return Err(SigningServiceError::Mismatch(
                "artifact.agent_policy_sha256".into(),
            ));
        }
        if self.descriptor.expected_agent_policy_hash != agent_policy_hash {
            return Err(SigningServiceError::Mismatch(
                "expected_agent_policy_hash".into(),
            ));
        }
        Ok(())
    }

    fn verify_keyring_signature(&self) -> Result<(), SigningServiceError> {
        // #128: run the ed25519 check before the owner-membership lookup so an
        // unauthenticated keyring surfaces InvalidSignature (not a semantic
        // Mismatch) regardless of which check would fail.
        let verifying_key = VerifyingKey::from_bytes(&self.org_keyring_signing_pubkey)
            .map_err(|_| SigningServiceError::Mismatch("org_keyring.signing_pubkey".into()))?;
        let signature = Signature::from_bytes(&self.org_keyring_signature);
        verifying_key
            .verify(&canonical_keyring_bytes(&self.org_keyring), &signature)
            .map_err(|_| SigningServiceError::InvalidSignature)?;
        if !self.org_keyring.members.iter().any(|member| {
            member.pubkey == self.org_keyring_signing_pubkey
                && matches!(member.role, KeyringRole::Owner)
        }) {
            return Err(SigningServiceError::Mismatch(
                "org_keyring.signing_pubkey owner member".into(),
            ));
        }
        Ok(())
    }

    fn verify_descriptor_signature(&self) -> Result<(), SigningServiceError> {
        let verifying_key = VerifyingKey::from_bytes(&self.descriptor_signing_pubkey)
            .map_err(|_| SigningServiceError::Mismatch("descriptor.signing_pubkey".into()))?;
        let signature = Signature::from_bytes(&self.descriptor_signature);
        verifying_key
            .verify(
                &enclava_common::descriptor::descriptor_canonical_bytes(&self.descriptor),
                &signature,
            )
            .map_err(|_| SigningServiceError::InvalidSignature)
    }

    fn descriptor_signing_key_is_authorized(&self) -> bool {
        self.org_keyring
            .members
            .iter()
            .any(|member| member.pubkey == self.descriptor_signing_pubkey && member.allows_deploy())
    }

    async fn verify_matches_latest_cap_keyring<'e, E>(
        &self,
        executor: E,
    ) -> Result<(), SigningServiceError>
    where
        E: Executor<'e, Database = Postgres>,
    {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT ok.keyring_payload, ok.signature, usk.pubkey
             FROM org_keyrings ok
             JOIN user_signing_keys usk ON usk.id = ok.signing_key_id
             WHERE ok.org_id = $1
             ORDER BY ok.version DESC
             LIMIT 1",
        )
        .bind(self.org_keyring.org_id)
        .fetch_optional(executor)
        .await?;

        let Some((payload, signature, signing_pubkey)) = row else {
            return Err(SigningServiceError::Mismatch(
                "org_keyring not registered with CAP".into(),
            ));
        };
        // #128: rows registered before normalization stored the raw request
        // JSON; parse tolerantly (known fields only) so legacy rows keep
        // re-verifying. The fingerprint compare below still pins the exact
        // keyring content the customer authority was checked against.
        let stored: OrgKeyring = {
            let value: serde_json::Value =
                serde_json::from_slice(&payload).map_err(SigningServiceError::Serde)?;
            parse_org_keyring_tolerant(&value)?
        };
        if keyring_fingerprint(&stored) != self.org_keyring_fingerprint {
            return Err(SigningServiceError::Mismatch(
                "org_keyring does not match latest CAP keyring".into(),
            ));
        }
        if signature.as_slice() != self.org_keyring_signature.as_slice() {
            return Err(SigningServiceError::Mismatch(
                "org_keyring.signature does not match latest CAP keyring".into(),
            ));
        }
        if signing_pubkey.as_slice() != self.org_keyring_signing_pubkey.as_slice() {
            return Err(SigningServiceError::Mismatch(
                "org_keyring.signing_pubkey does not match latest CAP keyring".into(),
            ));
        }
        Ok(())
    }

    pub fn generated_agent_policy(
        &self,
        artifact: &SignedPolicyArtifact,
    ) -> Result<GeneratedAgentPolicy, SigningServiceError> {
        let policy_sha256 = decode_hex32("agent_policy_sha256", &artifact.agent_policy_sha256)?;
        let actual: [u8; 32] = Sha256::digest(artifact.agent_policy_text.as_bytes()).into();
        if actual != policy_sha256 {
            return Err(SigningServiceError::Mismatch(
                "artifact.agent_policy_sha256".into(),
            ));
        }
        if self.descriptor.expected_agent_policy_hash != policy_sha256 {
            return Err(SigningServiceError::Mismatch(
                "expected_agent_policy_hash".into(),
            ));
        }
        Ok(GeneratedAgentPolicy {
            policy_text: artifact.agent_policy_text.clone(),
            policy_sha256,
            genpolicy_version_pin: artifact.metadata.genpolicy_version_pin.clone(),
        })
    }
}

/// Per-field byte caps for customer-supplied signed policy artifacts (#128).
/// Even though the request body limit bounds total size, each policy field is
/// capped independently so a signed-or-unsigned artifact cannot carry
/// multi-megabyte policy text into hashing, storage, or in-enclave parsing.
/// Caps are enforced on the JSON-ESCAPED length (see json_escaped_len): the
/// composed proof-bundle budgets charge the escaped form, and quotes,
/// backslashes, or control characters can inflate a field up to 6x its raw
/// byte length. rego_text must fit alone inside the 49,152-byte
/// trustee_policy_json
/// proof-bundle field (it also carries metadata, signature, and the attached
/// keyring envelope); 24 KiB leaves headroom for those. agent_policy_text is
/// capped at 160 KiB: the signing service's genpolicy output measures ~116 KiB
/// raw / ~125 KiB JSON-escaped for ordinary apps (mostly fixed agent-policy
/// boilerplate), so the 48 KiB cap this replaced rejected every deployment at
/// ingress. This cap bounds per-field DoS cost only; the composed
/// workload_artifacts_json budget (196_608, enforced by
/// validate_proof_bundle_budget at ingress and again at dispatch) is the
/// authoritative launchability bound and rejects field combinations whose
/// composition overflows. The escaped-length measurement (up to 6x raw for
/// quote/backslash-heavy input) is what makes this a true cost bound.
pub(crate) const MAX_POLICY_TEXT_BYTES: usize = 160 * 1024;
pub(crate) const MAX_REGO_TEXT_BYTES: usize = 24 * 1024;
pub(crate) const MAX_POLICY_METADATA_FIELD_BYTES: usize = 256;
pub(crate) const MAX_POLICY_SIGNATURE_FIELD_BYTES: usize = 128;

/// Length a string occupies inside a serde_json-serialized value (quotes,
/// backslashes, and control characters escaped). #128 review follow-up: this
/// is the length the composed proof-bundle budgets actually charge, so the
/// per-field caps above must be checked in escaped form.
fn json_escaped_len(value: &str) -> usize {
    // serde_json::to_string yields "escaped" including the surrounding quote
    // pair; drop it so the cap measures the escaped CONTENT — escape
    // inflation (quotes/backslashes/control chars, up to 6x) is what matters
    // against the budgets, and fixed 2-byte overhead would make a legal
    // 128-hex-char signature measure 130 against a 128 cap.
    serde_json::to_string(value)
        .map(|escaped| escaped.len().saturating_sub(2))
        .unwrap_or(usize::MAX)
}

/// #128 review follow-up (P1): enforce the enveloped `org_keyring_blob`
/// budget at registration time (put_keyring / rotate_org_owner), not only at
/// deploy time. A registered keyring that the CLI later wraps into an
/// envelope larger than MAX_ORG_KEYRING_BLOB_BYTES would make every signed
/// deployment fail decode_optional_blobs even though CAP already made that
/// keyring authoritative. The check composes the exact envelope the CLI
/// builds from a GET /orgs/{name}/keyring response (typed keyring payload,
/// hex signature, hex signing pubkey) so accepted authority stays deployable.
pub(crate) fn validate_org_keyring_registration_budget(
    keyring_json_len: usize,
    signature: &[u8],
    signing_pubkey: &[u8],
) -> Result<(), SigningServiceError> {
    // serde_json::to_string of the CLI envelope:
    // {"keyring":<keyring_json>,"signature":"<128 hex>","signing_pubkey":"<64 hex>"}
    let envelope_len = keyring_json_len
        .saturating_add("{\"keyring\":".len())
        .saturating_add(",\"signature\":\"".len())
        .saturating_add(signature.len() * 2)
        .saturating_add("\",\"signing_pubkey\":\"".len())
        .saturating_add(signing_pubkey.len() * 2)
        .saturating_add("\"}".len());
    if envelope_len > MAX_ORG_KEYRING_BLOB_BYTES {
        return Err(SigningServiceError::Blob(format!(
            "org keyring envelope exceeds {MAX_ORG_KEYRING_BLOB_BYTES}-byte deploy-time budget \
             (enveloped size {envelope_len} bytes); reduce keyring members"
        )));
    }
    Ok(())
}

/// Proof-bundle field budgets mirrored from deploy.rs build_verification_material
/// and enclava-verifier bundle.rs; the ingress caps above are derived from them.
pub(crate) const MAX_TRUSTEE_POLICY_JSON_BYTES: usize = 49_152;
pub(crate) const MAX_WORKLOAD_ARTIFACTS_JSON_BYTES: usize = 196_608;

/// Composed proof-bundle budget check (#128): the exact JSON the deploy
/// pipeline stores and forwards into the verifier proof bundle
/// (workload_artifacts_json 196_608 B / trustee_policy_json 49_152 B) is
/// composed here and rejected at ingress with a 400, instead of failing at
/// apply time with a generic "verification material field exceeds v1 limit"
/// after the deployment row was already committed. The composed value is the
/// authoritative one: after attach_customer_authority the artifact embeds the
/// normalized typed keyring envelope, so padding cannot ride in via
/// artifact.org_keyring either.
pub(crate) fn validate_proof_bundle_budget(
    artifacts: &DeploymentSigningArtifacts,
    signed_policy_artifact: &SignedPolicyArtifact,
) -> Result<(), SigningServiceError> {
    let workload = workload_artifacts_json(artifacts, signed_policy_artifact)?;
    if workload.len() > MAX_WORKLOAD_ARTIFACTS_JSON_BYTES {
        return Err(SigningServiceError::Blob(format!(
            "workload_artifacts_json exceeds {MAX_WORKLOAD_ARTIFACTS_JSON_BYTES}-byte proof-bundle field budget (got {})",
            workload.len()
        )));
    }
    let trustee = trustee_policy_json(signed_policy_artifact)?;
    if trustee.len() > MAX_TRUSTEE_POLICY_JSON_BYTES {
        return Err(SigningServiceError::Blob(format!(
            "trustee_policy_json exceeds {MAX_TRUSTEE_POLICY_JSON_BYTES}-byte proof-bundle field budget (got {})",
            trustee.len()
        )));
    }
    Ok(())
}

/// #128 review follow-up (Codex P2): dispatch forwards the RAW stored
/// strings — LoadedWorkloadArtifacts::workload_artifacts_json and
/// ::trustee_policy_json are composed from row.signed_policy_artifact
/// verbatim — and build_verification_material charges those exact bytes.
/// validate_proof_bundle_budget alone measures the NORMALIZED artifact
/// (attach_customer_authority strips unknown-field padding from
/// artifact.org_keyring), so a legacy row whose raw stored org_keyring
/// padding blows a budget would pass that check and still fail at apply
/// time. This checks the exact strings that will be forwarded.
pub(crate) fn validate_forwarded_proof_bundle_budget(
    workload_artifacts_json: &str,
    trustee_policy_json: &str,
) -> Result<(), SigningServiceError> {
    if workload_artifacts_json.len() > MAX_WORKLOAD_ARTIFACTS_JSON_BYTES {
        return Err(SigningServiceError::Blob(format!(
            "stored workload_artifacts_json exceeds {MAX_WORKLOAD_ARTIFACTS_JSON_BYTES}-byte proof-bundle field budget (got {})",
            workload_artifacts_json.len()
        )));
    }
    if trustee_policy_json.len() > MAX_TRUSTEE_POLICY_JSON_BYTES {
        return Err(SigningServiceError::Blob(format!(
            "stored trustee_policy_json exceeds {MAX_TRUSTEE_POLICY_JSON_BYTES}-byte proof-bundle field budget (got {})",
            trustee_policy_json.len()
        )));
    }
    Ok(())
}

pub(crate) fn validate_signed_artifact_field_caps(
    artifact: &SignedPolicyArtifact,
) -> Result<(), SigningServiceError> {
    // #128 review follow-up: caps measure the JSON-escaped length — the form
    // the composed proof-bundle budgets actually see. A rego/agent-policy
    // text made of quotes, backslashes, or control characters serializes up
    // to 6x its raw byte length, so a raw-length cap could accept a field
    // whose escaped form blows the trustee_policy_json budget.
    fn cap(name: &'static str, value: &str, max: usize) -> Result<(), SigningServiceError> {
        let escaped = json_escaped_len(value);
        if escaped > max {
            return Err(SigningServiceError::Blob(format!(
                "{name} exceeds {max} bytes (JSON-escaped length {escaped})"
            )));
        }
        Ok(())
    }
    let metadata = &artifact.metadata;
    cap(
        "artifact.rego_text",
        &artifact.rego_text,
        MAX_REGO_TEXT_BYTES,
    )?;
    cap(
        "artifact.agent_policy_text",
        &artifact.agent_policy_text,
        MAX_POLICY_TEXT_BYTES,
    )?;
    cap(
        "artifact.rego_sha256",
        &artifact.rego_sha256,
        MAX_POLICY_SIGNATURE_FIELD_BYTES,
    )?;
    cap(
        "artifact.agent_policy_sha256",
        &artifact.agent_policy_sha256,
        MAX_POLICY_SIGNATURE_FIELD_BYTES,
    )?;
    cap(
        "artifact.signature",
        &artifact.signature,
        MAX_POLICY_SIGNATURE_FIELD_BYTES,
    )?;
    cap(
        "artifact.verify_pubkey_b64",
        &artifact.verify_pubkey_b64,
        MAX_POLICY_SIGNATURE_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.app_id",
        &metadata.app_id,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.deploy_id",
        &metadata.deploy_id,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.descriptor_core_hash",
        &metadata.descriptor_core_hash,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.descriptor_signing_pubkey",
        &metadata.descriptor_signing_pubkey,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.platform_release_version",
        &metadata.platform_release_version,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.policy_template_id",
        &metadata.policy_template_id,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.policy_template_sha256",
        &metadata.policy_template_sha256,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.agent_policy_sha256",
        &metadata.agent_policy_sha256,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.genpolicy_version_pin",
        &metadata.genpolicy_version_pin,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.signed_at",
        &metadata.signed_at,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    cap(
        "artifact.metadata.key_id",
        &metadata.key_id,
        MAX_POLICY_METADATA_FIELD_BYTES,
    )?;
    // The attached org keyring envelope is a free-form serde_json::Value on
    // the wire; bound its serialized size so it cannot carry padding into
    // storage, the verifier proof bundle, or the in-enclave parse path.
    if let Some(org_keyring) = artifact.org_keyring.as_ref() {
        let len = serde_json::to_string(org_keyring)
            .map_err(SigningServiceError::Serde)?
            .len();
        if len > MAX_ORG_KEYRING_BLOB_BYTES {
            return Err(SigningServiceError::Blob(format!(
                "artifact.org_keyring exceeds {MAX_ORG_KEYRING_BLOB_BYTES} bytes (got {len})"
            )));
        }
    }
    Ok(())
}

fn verify_signed_policy_artifact(
    artifact: &SignedPolicyArtifact,
    rego_hash: &[u8; 32],
    signing_service_pubkey_hex: &str,
) -> Result<(), SigningServiceError> {
    let expected_pubkey = decode_hex32("signing_service_pubkey_hex", signing_service_pubkey_hex)?;
    verify_signed_policy_artifact_with_pubkey(
        artifact,
        rego_hash,
        &expected_pubkey,
        "artifact.verify_pubkey_b64",
    )
}

fn verify_signed_policy_artifact_with_pubkey(
    artifact: &SignedPolicyArtifact,
    rego_hash: &[u8; 32],
    expected_pubkey: &[u8; 32],
    pubkey_field: &'static str,
) -> Result<(), SigningServiceError> {
    // The ed25519 check runs first (#128): verify_pubkey_b64 is a diagnostic
    // echo, not part of policy_artifact_signing_input, so an artifact with a
    // bad signature must surface InvalidSignature even when the echoed pubkey
    // also disagrees — no semantic signal before the crypto check.
    let verifying_key = VerifyingKey::from_bytes(expected_pubkey)
        .map_err(|_| SigningServiceError::Mismatch(pubkey_field.into()))?;
    // A weak (small-order) key verifies zero-signature forgeries under
    // verify(); reject before the crypto check (cap#218 follow-up).
    if verifying_key.is_weak() {
        return Err(SigningServiceError::Mismatch(pubkey_field.into()));
    }
    let signature = Signature::from_bytes(&decode_signature(&artifact.signature)?);
    // #128: building the signing input parses attacker-controlled metadata
    // (UUID/hex fields). A malformed field must surface the same error as a
    // failed crypto check — InvalidSignature — so the response does not
    // distinguish "bad signature" from "signature over unparsable metadata".
    let signing_input = policy_artifact_signing_input(&artifact.metadata, rego_hash)
        .map_err(|_| SigningServiceError::InvalidSignature)?;
    verifying_key
        .verify(&signing_input, &signature)
        .map_err(|_| SigningServiceError::InvalidSignature)?;
    let diagnostic_pubkey = decode_pubkey_b64("verify_pubkey_b64", &artifact.verify_pubkey_b64)?;
    if &diagnostic_pubkey != expected_pubkey {
        return Err(SigningServiceError::Mismatch(pubkey_field.into()));
    }
    Ok(())
}

fn canonical_policy_metadata_hash(
    metadata: &PolicyMetadata,
) -> Result<[u8; 32], SigningServiceError> {
    let app_id = Uuid::parse_str(&metadata.app_id)
        .map_err(|err| SigningServiceError::Blob(format!("parsing metadata.app_id: {err}")))?;
    let deploy_id = Uuid::parse_str(&metadata.deploy_id)
        .map_err(|err| SigningServiceError::Blob(format!("parsing metadata.deploy_id: {err}")))?;
    let descriptor_core_hash = decode_hex32(
        "metadata.descriptor_core_hash",
        &metadata.descriptor_core_hash,
    )?;
    let descriptor_signing_pubkey = decode_hex32(
        "metadata.descriptor_signing_pubkey",
        &metadata.descriptor_signing_pubkey,
    )?;
    let policy_template_sha256 = decode_hex32(
        "metadata.policy_template_sha256",
        &metadata.policy_template_sha256,
    )?;
    let agent_policy_sha256 = decode_hex32(
        "metadata.agent_policy_sha256",
        &metadata.agent_policy_sha256,
    )?;

    Ok(ce_v1_hash(&[
        ("app_id", app_id.as_bytes().as_slice()),
        ("deploy_id", deploy_id.as_bytes().as_slice()),
        ("descriptor_core_hash", &descriptor_core_hash),
        ("descriptor_signing_pubkey", &descriptor_signing_pubkey),
        (
            "platform_release_version",
            metadata.platform_release_version.as_bytes(),
        ),
        ("policy_template_id", metadata.policy_template_id.as_bytes()),
        ("policy_template_sha256", &policy_template_sha256),
        ("agent_policy_sha256", &agent_policy_sha256),
        (
            "genpolicy_version_pin",
            metadata.genpolicy_version_pin.as_bytes(),
        ),
        ("signed_at", metadata.signed_at.as_bytes()),
        ("key_id", metadata.key_id.as_bytes()),
    ]))
}

fn policy_artifact_signing_input(
    metadata: &PolicyMetadata,
    rego_hash: &[u8; 32],
) -> Result<Vec<u8>, SigningServiceError> {
    let metadata_hash = canonical_policy_metadata_hash(metadata)?;
    Ok(ce_v1_bytes(&[
        ("purpose", b"enclava-policy-artifact-v1"),
        ("metadata", &metadata_hash),
        ("rego_sha256", rego_hash),
    ]))
}

pub fn decode_optional_blobs(
    customer_descriptor_blob: Option<String>,
    org_keyring_blob: Option<String>,
) -> Result<Option<DeploymentSigningArtifacts>, SigningServiceError> {
    let (customer_descriptor_blob, org_keyring_blob) =
        match (customer_descriptor_blob, org_keyring_blob) {
            (Some(customer_descriptor_blob), Some(org_keyring_blob)) => {
                (customer_descriptor_blob, org_keyring_blob)
            }
            (None, None) => return Ok(None),
            _ => return Err(SigningServiceError::PartialBlobs),
        };

    let descriptor_envelope: DeploymentDescriptorEnvelope = decode_json_blob(
        "customer_descriptor_blob",
        &customer_descriptor_blob,
        MAX_DESCRIPTOR_BLOB_BYTES,
    )?;
    let keyring_envelope: OrgKeyringEnvelope = decode_json_blob(
        "org_keyring_blob",
        &org_keyring_blob,
        MAX_ORG_KEYRING_BLOB_BYTES,
    )?;
    // Verify both customer signatures immediately after the capped decode,
    // BEFORE descriptor_core_hash/keyring_fingerprint work and before any
    // caller-side semantic comparison (#128): an unauthenticated descriptor
    // or keyring must fail as InvalidSignature, not leak which descriptor
    // fields disagree with server state.
    let artifact = DeploymentSigningArtifacts {
        customer_descriptor_blob,
        org_keyring_blob,
        org_keyring_envelope: serde_json::to_value(&keyring_envelope)?,
        descriptor: descriptor_envelope.descriptor,
        descriptor_signature: descriptor_envelope.signature,
        descriptor_signing_key_id: descriptor_envelope.signing_key_id,
        descriptor_signing_pubkey: descriptor_envelope.signing_pubkey,
        descriptor_core_hash: [0; 32],
        org_keyring: keyring_envelope.keyring,
        org_keyring_signature: keyring_envelope.signature,
        org_keyring_signing_pubkey: keyring_envelope.signing_pubkey,
        org_keyring_fingerprint: [0; 32],
    };
    artifact.verify_keyring_signature()?;
    artifact.verify_descriptor_signature()?;
    let artifact = DeploymentSigningArtifacts {
        descriptor_core_hash: descriptor_core_hash(&artifact.descriptor),
        org_keyring_fingerprint: keyring_fingerprint(&artifact.org_keyring),
        ..artifact
    };

    Ok(Some(artifact))
}

pub fn decode_optional_policy_artifact(
    signed_policy_artifact: Option<String>,
) -> Result<Option<SignedPolicyArtifact>, SigningServiceError> {
    signed_policy_artifact
        .map(|artifact| {
            decode_json_blob(
                "signed_policy_artifact",
                &artifact,
                MAX_SIGNED_POLICY_ARTIFACT_BLOB_BYTES,
            )
        })
        .transpose()
}

#[derive(Debug, sqlx::FromRow)]
struct StoredCustomerAuthorityRow {
    descriptor_core_hash: Vec<u8>,
    descriptor_payload: serde_json::Value,
    descriptor_signature: Vec<u8>,
    descriptor_signing_key_id: String,
    org_keyring_payload: serde_json::Value,
    org_keyring_signature: Vec<u8>,
    signed_policy_artifact: serde_json::Value,
}

/// Reconstruct the customer authority persisted for one historical deployment.
/// The signing owner pubkey is intentionally taken from the latest CAP keyring;
/// subsequent validation therefore fails closed after a keyring rotation.
pub async fn load_stored_customer_authority_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    app_id: Uuid,
    deployment_id: Uuid,
) -> Result<Option<DeploymentSigningArtifacts>, SigningServiceError> {
    let row = sqlx::query_as::<_, StoredCustomerAuthorityRow>(
        "SELECT descriptor_core_hash, descriptor_payload, descriptor_signature,
                descriptor_signing_key_id, org_keyring_payload,
                org_keyring_signature, signed_policy_artifact
           FROM workload_artifacts
          WHERE app_id = $1 AND deploy_id = $2",
    )
    .bind(app_id)
    .bind(deployment_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };

    let descriptor: DeploymentDescriptor = serde_json::from_value(row.descriptor_payload)?;
    let descriptor_core_hash = descriptor_core_hash(&descriptor);
    if row.descriptor_core_hash.as_slice() != descriptor_core_hash {
        return Err(SigningServiceError::Mismatch(
            "stored descriptor_core_hash".to_string(),
        ));
    }
    let signed_policy_artifact: SignedPolicyArtifact =
        serde_json::from_value(row.signed_policy_artifact)?;
    if signed_policy_artifact.metadata.app_id != app_id.to_string()
        || signed_policy_artifact.metadata.deploy_id != deployment_id.to_string()
        || signed_policy_artifact.metadata.descriptor_core_hash != hex::encode(descriptor_core_hash)
    {
        return Err(SigningServiceError::Mismatch(
            "stored signed policy artifact identity".to_string(),
        ));
    }
    let descriptor_signing_pubkey = decode_hex32(
        "artifact.metadata.descriptor_signing_pubkey",
        &signed_policy_artifact.metadata.descriptor_signing_pubkey,
    )?;
    let org_keyring: OrgKeyring = serde_json::from_value(row.org_keyring_payload.clone())?;
    let latest_signing_pubkey: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT usk.pubkey
           FROM org_keyrings ok
           JOIN user_signing_keys usk ON usk.id = ok.signing_key_id
          WHERE ok.org_id = $1
          ORDER BY ok.version DESC
          LIMIT 1",
    )
    .bind(org_keyring.org_id)
    .fetch_optional(&mut **tx)
    .await?;
    let latest_signing_pubkey: [u8; 32] = latest_signing_pubkey
        .ok_or_else(|| {
            SigningServiceError::Mismatch("org_keyring not registered with CAP".to_string())
        })?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            SigningServiceError::Blob(format!(
                "latest org keyring signing pubkey must be 32 bytes, got {}",
                bytes.len()
            ))
        })?;
    let descriptor_signature: [u8; 64] =
        row.descriptor_signature
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                SigningServiceError::Blob(format!(
                    "stored descriptor signature must be 64 bytes, got {}",
                    bytes.len()
                ))
            })?;
    let org_keyring_signature: [u8; 64] =
        row.org_keyring_signature
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                SigningServiceError::Blob(format!(
                    "stored org keyring signature must be 64 bytes, got {}",
                    bytes.len()
                ))
            })?;
    let org_keyring_envelope = serde_json::json!({
        "keyring": &row.org_keyring_payload,
        "signature": hex::encode(org_keyring_signature),
        "signing_pubkey": hex::encode(latest_signing_pubkey),
    });

    Ok(Some(DeploymentSigningArtifacts {
        customer_descriptor_blob: String::new(),
        org_keyring_blob: String::new(),
        org_keyring_envelope,
        descriptor,
        descriptor_signature,
        descriptor_signing_key_id: row.descriptor_signing_key_id,
        descriptor_signing_pubkey,
        descriptor_core_hash,
        org_keyring_fingerprint: keyring_fingerprint(&org_keyring),
        org_keyring,
        org_keyring_signature,
        org_keyring_signing_pubkey: latest_signing_pubkey,
    }))
}

// Keep raw insertion private so production acceptance always schedules reconciliation.
async fn insert_workload_artifact_row(
    executor: &mut sqlx::PgConnection,
    app_id: Uuid,
    deploy_id: Uuid,
    artifacts: &DeploymentSigningArtifacts,
    signed_policy_artifact: &SignedPolicyArtifact,
) -> Result<(), SigningServiceError> {
    let descriptor_payload = serde_json::to_value(&artifacts.descriptor)?;
    let org_keyring_payload = serde_json::to_value(&artifacts.org_keyring)?;
    let signed_policy_artifact = serde_json::to_value(signed_policy_artifact)?;

    sqlx::query(
        "INSERT INTO workload_artifacts (
             descriptor_core_hash, app_id, deploy_id, descriptor_payload,
             descriptor_signature, descriptor_signing_key_id, org_keyring_payload,
             org_keyring_signature, signed_policy_artifact
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(artifacts.descriptor_core_hash.to_vec())
    .bind(app_id)
    .bind(deploy_id)
    .bind(descriptor_payload)
    .bind(artifacts.descriptor_signature.to_vec())
    .bind(&artifacts.descriptor_signing_key_id)
    .bind(org_keyring_payload)
    .bind(artifacts.org_keyring_signature.to_vec())
    .bind(signed_policy_artifact)
    .execute(executor)
    .await?;

    Ok(())
}

/// Test fixtures that stage pre-existing artifact rows (never new
/// acceptances) may insert the row directly.
#[cfg(test)]
pub(crate) async fn insert_workload_artifact_fixture(
    executor: &mut sqlx::PgConnection,
    app_id: Uuid,
    deploy_id: Uuid,
    artifacts: &DeploymentSigningArtifacts,
    signed_policy_artifact: &SignedPolicyArtifact,
) -> Result<(), SigningServiceError> {
    insert_workload_artifact_row(
        executor,
        app_id,
        deploy_id,
        artifacts,
        signed_policy_artifact,
    )
    .await
}

// Callers expose different errors for artifact validation and policy scheduling.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SignedAcceptanceError {
    #[error(transparent)]
    Artifact(SigningServiceError),
    #[error(transparent)]
    Policy(crate::kbs::KbsPolicyError),
}

/// Persist new signed artifacts and schedule reconciliation in the caller's transaction.
pub(crate) async fn accept_signed_workload_artifacts(
    tx: &mut Transaction<'_, Postgres>,
    app_id: Uuid,
    deploy_id: Uuid,
    artifacts: &DeploymentSigningArtifacts,
    signed_policy_artifact: &SignedPolicyArtifact,
) -> Result<i64, SignedAcceptanceError> {
    insert_workload_artifact_row(tx, app_id, deploy_id, artifacts, signed_policy_artifact)
        .await
        .map_err(SignedAcceptanceError::Artifact)?;
    crate::kbs::enqueue_signed_policy_reconciliation(tx)
        .await
        .map_err(SignedAcceptanceError::Policy)
}

/// Test-support re-exports: canonical keyring bytes and keyring types for
/// fixtures that must produce a validly signed org keyring envelope (#128:
/// decode_optional_blobs now verifies customer signatures).
#[cfg(test)]
pub(crate) use keyring::{
    KeyringMember as TestKeyringMember, KeyringRole as TestKeyringRole,
    OrgKeyring as TestOrgKeyring, canonical_keyring_bytes_test,
};

pub fn workload_artifacts_json(
    artifacts: &DeploymentSigningArtifacts,
    signed_policy_artifact: &SignedPolicyArtifact,
) -> Result<String, SigningServiceError> {
    let value = serde_json::json!({
        "descriptor_payload": serde_json::to_value(&artifacts.descriptor)?,
        "descriptor_signature": hex::encode(artifacts.descriptor_signature),
        "descriptor_signing_key_id": artifacts.descriptor_signing_key_id,
        "org_keyring_payload": serde_json::to_value(&artifacts.org_keyring)?,
        "org_keyring_signature": hex::encode(artifacts.org_keyring_signature),
        "signed_policy_artifact": serde_json::to_value(signed_policy_artifact)?,
    });
    Ok(serde_json::to_string(&value)?)
}

pub fn trustee_policy_json(
    signed_policy_artifact: &SignedPolicyArtifact,
) -> Result<String, SigningServiceError> {
    let mut value = serde_json::to_value(signed_policy_artifact)?;
    value
        .as_object_mut()
        .expect("SignedPolicyArtifact serializes as an object")
        .remove("agent_policy_text");
    Ok(serde_json::to_string(&value)?)
}

#[derive(Debug, sqlx::FromRow)]
struct StoredWorkloadArtifactsJsonRow {
    descriptor_payload: serde_json::Value,
    descriptor_signature: Vec<u8>,
    descriptor_signing_key_id: String,
    org_keyring_payload: serde_json::Value,
    org_keyring_signature: Vec<u8>,
    signed_policy_artifact: serde_json::Value,
}

#[derive(Debug)]
pub struct LoadedWorkloadArtifacts {
    pub descriptor_core_hash: [u8; 32],
    pub descriptor: DeploymentDescriptor,
    pub binding: WorkloadArtifactBinding,
    pub signed_policy_artifact: SignedPolicyArtifact,
    pub workload_artifacts_json: String,
    pub trustee_policy_json: String,
    signing_artifacts: DeploymentSigningArtifacts,
}

impl LoadedWorkloadArtifacts {
    /// Revalidate every stored cryptographic relationship at dispatch time.
    /// Acceptance-time checks are not enough for a durable queue: the org's
    /// latest keyring and the platform signing key may have changed while a
    /// job waited or a stored JSON value may have been corrupted.
    pub async fn validate_stored_authority(
        &self,
        pool: &PgPool,
        app: &App,
        image_digest: &str,
        api_signing_pubkey: &str,
        signing_service_pubkey_hex: &str,
        platform: &DescriptorPlatformBinding,
    ) -> Result<(), SigningServiceError> {
        self.signing_artifacts.validate_deployment_inputs(
            app,
            image_digest,
            api_signing_pubkey,
            platform,
        )?;
        self.signing_artifacts
            .validate_customer_authority(pool)
            .await?;
        self.signing_artifacts
            .validate_signed_artifact(&self.signed_policy_artifact, signing_service_pubkey_hex)?;
        // This also ensures the stored policy's attached keyring, signature,
        // and signing key are the authority used for descriptor verification.
        let mut artifact = self.signed_policy_artifact.clone();
        self.signing_artifacts
            .attach_customer_authority(&mut artifact)?;
        // #128: the composed proof-bundle budgets must hold for stored rows
        // too — rows accepted before the caps, or tampered storage, fail
        // dispatch with the specific budget error rather than the generic
        // apply-time "verification material field exceeds v1 limit".
        validate_proof_bundle_budget(&self.signing_artifacts, &artifact)?;
        // #128 review follow-up (Codex P2): the check above measures the
        // NORMALIZED artifact — attach_customer_authority strips unknown-field
        // padding from artifact.org_keyring — but dispatch forwards the RAW
        // stored strings: self.workload_artifacts_json / self.trustee_policy_json
        // are composed from row.signed_policy_artifact verbatim in
        // decode_loaded_workload_artifacts, and build_verification_material
        // charges those exact bytes. A legacy row whose stored org_keyring
        // padding blows a budget would pass the normalized check and still
        // fail at apply time, so measure the exact forwarded strings too.
        validate_forwarded_proof_bundle_budget(
            &self.workload_artifacts_json,
            &self.trustee_policy_json,
        )?;
        Ok(())
    }

    pub fn validate_rendered_cc_init_data_hash(
        &self,
        actual_hash_hex: &str,
    ) -> Result<(), SigningServiceError> {
        self.signing_artifacts
            .validate_rendered_cc_init_data_hash(actual_hash_hex)
    }

    pub fn validate_and_pin_cc_init_data_render(
        &self,
        app: &mut enclava_engine::types::ConfidentialApp,
    ) -> Result<(), SigningServiceError> {
        self.signing_artifacts
            .validate_and_pin_cc_init_data_render(app)
    }
}

/// Pure core of [`DeploymentSigningArtifacts::validate_and_pin_cc_init_data_render`]
/// (cap#244 review): try the render-compatibility combinations, newest
/// layout first, and pin the exact one the artifact was signed over so
/// every downstream consumer (statefulset, KBS policy, TLS binding,
/// ConfigMap transport) renders identical bytes. The legacy flags
/// cover artifacts signed before the `log_encryption_json` claim
/// (cap#204-era), before the cap#118 policy-key split (collapsed
/// trustee key), and before the `luks2_header_seal` rollout claim
/// (cap#242) existed; a claim-less seal render keeps the guest-side
/// rollout-window ("adopt") default, so those artifacts boot exactly
/// as they did pre-change.
///
/// When `seal_required` (the ACTIVE signed release sets
/// `luks2_header_seal: required`), the claim-less seal combinations are
/// skipped entirely: enclava-init defaults a missing claim to `adopt`, so
/// accepting one would let a hostile host replay an unsealed header and
/// have it adopted despite the fleet-wide release rejecting that rollback.
/// Affected artifacts must be re-signed against the current release.
///
/// `spool_bind_supported` (this API's deployment gate declares
/// `log_spool_storage: state-bind-v1`, cap#290 review) is the init-first
/// rollout gate: a claim-bearing spool render is only legitimate once the
/// deployed enclava-init performs the state-PVC bind, so while the
/// deployment does not declare the capability such renders must not be
/// accepted — a pre-bind init would parse the ConfigMap key yet leave the
/// spool on the RAM mountpoint. An artifact matching ONLY a claim-bearing
/// render gets a re-sign diagnostic instead of a generic hash mismatch.
fn pin_matching_cc_init_data_render(
    app: &mut enclava_engine::types::ConfidentialApp,
    expected_hash_hex: &str,
    seal_required: bool,
    spool_bind_supported: bool,
) -> Result<(), SigningServiceError> {
    // Set when a claim-bearing spool render reproduced the signed hash
    // while this deployment does not declare the `log_spool_storage` bind.
    let mut claim_bearing_spool_match = false;
    // A signer that predates the health claim (or was not asked for it) hashed
    // a render without it; such a deployment has no health check.
    let health_layouts: &[bool] = if app.health_check.is_some() {
        &[false, true]
    } else {
        &[false]
    };
    for omit_seal in [false, true] {
        if omit_seal && seal_required {
            continue;
        }
        for collapsed_trustee in [false, true] {
            for omit_log in [false, true] {
                for (omit_spool_bind, omit_health) in [false, true]
                    .into_iter()
                    .flat_map(|spool| health_layouts.iter().map(move |health| (spool, *health)))
                {
                    if let Some(binding) = app.workload_artifact_binding.as_mut() {
                        binding.omit_app_health_claim = omit_health;
                        binding.omit_log_encryption_claim = omit_log;
                        binding.omit_luks2_header_seal_claim = omit_seal;
                        binding.legacy_collapsed_trustee_key = collapsed_trustee;
                        binding.omit_log_spool_bind_claim = omit_spool_bind;
                    }
                    let (_, hash) =
                        enclava_engine::manifest::cc_init_data::compute_cc_init_data(app);
                    if hash == expected_hash_hex {
                        // Claim-bearing spool renders are only acceptable
                        // once the deployment declares the deployed init
                        // understands the claim.
                        if !omit_spool_bind && !spool_bind_supported {
                            claim_bearing_spool_match = true;
                            continue;
                        }
                        return Ok(());
                    }
                }
            }
        }
    }
    if let Some(binding) = app.workload_artifact_binding.as_mut() {
        binding.omit_log_encryption_claim = false;
        binding.omit_luks2_header_seal_claim = false;
        binding.legacy_collapsed_trustee_key = false;
        binding.omit_log_spool_bind_claim = false;
        binding.omit_app_health_claim = false;
    }
    let (_, rendered_hash) = enclava_engine::manifest::cc_init_data::compute_cc_init_data(app);
    let hashes = enclava_engine::manifest::cc_init_data::cc_init_data_hash_mismatch_detail(
        expected_hash_hex,
        &rendered_hash,
    );
    if claim_bearing_spool_match {
        return Err(SigningServiceError::Mismatch(format!(
            "expected_cc_init_data_hash (artifact was signed over a \
             log_spool_storage claim-bearing render but this API deployment \
             does not declare the log_spool_storage state-bind capability; \
             re-sign the artifact after the init rollout ships an \
             enclava-init that understands the claim). {hashes}"
        )));
    }
    if seal_required {
        return Err(SigningServiceError::Mismatch(format!(
            "expected_cc_init_data_hash (artifact predates the luks2_header_seal \
             claim while the active signed platform release requires sealing; \
             re-sign the artifact against the current release). {hashes}"
        )));
    }
    Err(SigningServiceError::Mismatch(hashes))
}

#[derive(Debug, sqlx::FromRow)]
struct LoadedWorkloadArtifactsRow {
    descriptor_core_hash: Vec<u8>,
    descriptor_payload: serde_json::Value,
    descriptor_signature: Vec<u8>,
    descriptor_signing_key_id: String,
    org_keyring_payload: serde_json::Value,
    org_keyring_signature: Vec<u8>,
    signed_policy_artifact: serde_json::Value,
}

fn decode_loaded_workload_artifacts(
    row: LoadedWorkloadArtifactsRow,
    app_id: Uuid,
    deploy_id: Uuid,
) -> Result<LoadedWorkloadArtifacts, SigningServiceError> {
    let stored_descriptor_core_hash: [u8; 32] =
        row.descriptor_core_hash
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                SigningServiceError::Blob(format!(
                    "descriptor_core_hash must be 32 bytes, got {}",
                    bytes.len()
                ))
            })?;
    let descriptor: DeploymentDescriptor = serde_json::from_value(row.descriptor_payload.clone())?;
    if descriptor.app_id != app_id {
        return Err(SigningServiceError::Mismatch(
            "stored descriptor app_id".into(),
        ));
    }
    if descriptor.deploy_id != deploy_id {
        return Err(SigningServiceError::Mismatch(
            "stored descriptor deploy_id".into(),
        ));
    }
    if descriptor_core_hash(&descriptor) != stored_descriptor_core_hash {
        return Err(SigningServiceError::Mismatch(
            "stored descriptor_core_hash".into(),
        ));
    }

    let org_keyring: OrgKeyring = serde_json::from_value(row.org_keyring_payload.clone())?;
    let signed_policy_artifact: SignedPolicyArtifact =
        serde_json::from_value(row.signed_policy_artifact.clone())?;
    let descriptor_signing_pubkey = decode_hex32(
        "artifact.metadata.descriptor_signing_pubkey",
        &signed_policy_artifact.metadata.descriptor_signing_pubkey,
    )?;
    let attached_keyring: OrgKeyringEnvelope = parse_org_keyring_envelope_tolerant(
        signed_policy_artifact
            .org_keyring
            .as_ref()
            .ok_or_else(|| SigningServiceError::Mismatch("artifact.org_keyring missing".into()))?,
    )?;
    let descriptor_signature: [u8; 64] =
        row.descriptor_signature
            .clone()
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                SigningServiceError::Blob(format!(
                    "descriptor_signature must be 64 bytes, got {}",
                    bytes.len()
                ))
            })?;
    let org_keyring_signature: [u8; 64] =
        row.org_keyring_signature
            .clone()
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                SigningServiceError::Blob(format!(
                    "org_keyring_signature must be 64 bytes, got {}",
                    bytes.len()
                ))
            })?;
    if keyring_fingerprint(&attached_keyring.keyring) != keyring_fingerprint(&org_keyring)
        || attached_keyring.signature != org_keyring_signature
    {
        return Err(SigningServiceError::Mismatch(
            "artifact.org_keyring does not match stored authority".into(),
        ));
    }
    let org_keyring_fingerprint = keyring_fingerprint(&org_keyring);
    let org_keyring_envelope = serde_json::to_value(&attached_keyring)?;
    let signing_artifacts = DeploymentSigningArtifacts {
        customer_descriptor_blob: String::new(),
        org_keyring_blob: String::new(),
        org_keyring_envelope,
        descriptor: descriptor.clone(),
        descriptor_signature,
        descriptor_signing_key_id: row.descriptor_signing_key_id.clone(),
        descriptor_signing_pubkey,
        descriptor_core_hash: stored_descriptor_core_hash,
        org_keyring: org_keyring.clone(),
        org_keyring_signature,
        org_keyring_signing_pubkey: attached_keyring.signing_pubkey,
        org_keyring_fingerprint,
    };
    let artifacts_json = serde_json::json!({
        "descriptor_payload": row.descriptor_payload,
        "descriptor_signature": hex::encode(row.descriptor_signature),
        "descriptor_signing_key_id": row.descriptor_signing_key_id,
        "org_keyring_payload": row.org_keyring_payload,
        "org_keyring_signature": hex::encode(row.org_keyring_signature),
        "signed_policy_artifact": row.signed_policy_artifact,
    });

    Ok(LoadedWorkloadArtifacts {
        descriptor_core_hash: stored_descriptor_core_hash,
        descriptor,
        binding: WorkloadArtifactBinding {
            omit_app_health_claim: false,
            descriptor_core_hash: stored_descriptor_core_hash,
            descriptor_signing_pubkey,
            org_keyring_fingerprint,
            omit_log_encryption_claim: false,
            legacy_collapsed_trustee_key: false,
            omit_luks2_header_seal_claim: false,
            omit_log_spool_bind_claim: false,
        },
        trustee_policy_json: trustee_policy_json(&signed_policy_artifact)?,
        workload_artifacts_json: serde_json::to_string(&artifacts_json)?,
        signed_policy_artifact,
        signing_artifacts,
    })
}

/// Load the single authoritative artifact row for a deployment. The unique
/// `(app_id, deploy_id)` constraint makes absence or malformed content
/// unambiguous during rollback preparation.
pub async fn load_workload_artifacts_for_deployment(
    pool: &PgPool,
    app_id: Uuid,
    deploy_id: Uuid,
) -> Result<Option<LoadedWorkloadArtifacts>, SigningServiceError> {
    let row = sqlx::query_as::<_, LoadedWorkloadArtifactsRow>(
        "SELECT descriptor_core_hash, descriptor_payload, descriptor_signature,
                descriptor_signing_key_id, org_keyring_payload,
                org_keyring_signature, signed_policy_artifact
           FROM workload_artifacts
          WHERE app_id = $1 AND deploy_id = $2",
    )
    .bind(app_id)
    .bind(deploy_id)
    .fetch_optional(pool)
    .await?;
    row.map(|row| decode_loaded_workload_artifacts(row, app_id, deploy_id))
        .transpose()
}

/// Reload an accepted job's exact immutable artifact row. All three identity
/// components are required so neither a colliding core hash nor a repointed
/// app/deployment binding can be mixed into the apply payload.
pub async fn load_workload_artifacts_exact(
    pool: &PgPool,
    app_id: Uuid,
    deploy_id: Uuid,
    expected_descriptor_core_hash: [u8; 32],
) -> Result<Option<LoadedWorkloadArtifacts>, SigningServiceError> {
    let row = sqlx::query_as::<_, LoadedWorkloadArtifactsRow>(
        "SELECT descriptor_core_hash, descriptor_payload, descriptor_signature,
                descriptor_signing_key_id, org_keyring_payload,
                org_keyring_signature, signed_policy_artifact
           FROM workload_artifacts
          WHERE descriptor_core_hash = $1
            AND app_id = $2
            AND deploy_id = $3",
    )
    .bind(expected_descriptor_core_hash.to_vec())
    .bind(app_id)
    .bind(deploy_id)
    .fetch_optional(pool)
    .await?;
    row.map(|row| decode_loaded_workload_artifacts(row, app_id, deploy_id))
        .transpose()
}

pub async fn load_workload_artifacts_json(
    pool: &PgPool,
    app_id: Uuid,
    deploy_id: Uuid,
) -> Result<Option<(String, String)>, SigningServiceError> {
    let Some(row) = sqlx::query_as::<_, StoredWorkloadArtifactsJsonRow>(
        "SELECT descriptor_payload, descriptor_signature, descriptor_signing_key_id,
                org_keyring_payload, org_keyring_signature, signed_policy_artifact
         FROM workload_artifacts
         WHERE app_id = $1 AND deploy_id = $2",
    )
    .bind(app_id)
    .bind(deploy_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };

    let artifacts = serde_json::json!({
        "descriptor_payload": row.descriptor_payload,
        "descriptor_signature": hex::encode(row.descriptor_signature),
        "descriptor_signing_key_id": row.descriptor_signing_key_id,
        "org_keyring_payload": row.org_keyring_payload,
        "org_keyring_signature": hex::encode(row.org_keyring_signature),
        "signed_policy_artifact": row.signed_policy_artifact,
    });
    let policy: SignedPolicyArtifact = serde_json::from_value(
        artifacts
            .get("signed_policy_artifact")
            .cloned()
            .ok_or_else(|| SigningServiceError::Blob("signed_policy_artifact missing".into()))?,
    )?;
    Ok(Some((
        serde_json::to_string(&artifacts)?,
        trustee_policy_json(&policy)?,
    )))
}

pub async fn load_workload_descriptor(
    pool: &PgPool,
    app_id: Uuid,
    deploy_id: Uuid,
) -> Result<Option<DeploymentDescriptor>, SigningServiceError> {
    let Some(descriptor_payload) = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT descriptor_payload
         FROM workload_artifacts
         WHERE app_id = $1 AND deploy_id = $2",
    )
    .bind(app_id)
    .bind(deploy_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };

    Ok(Some(serde_json::from_value(descriptor_payload)?))
}

#[derive(Debug, sqlx::FromRow)]
struct StoredWorkloadArtifactRow {
    descriptor_core_hash: Vec<u8>,
    org_keyring_payload: serde_json::Value,
    signed_policy_artifact: serde_json::Value,
}

pub async fn load_workload_artifact_binding(
    pool: &PgPool,
    app_id: Uuid,
    deploy_id: Uuid,
) -> Result<Option<(WorkloadArtifactBinding, SignedPolicyArtifact)>, SigningServiceError> {
    let Some(row) = sqlx::query_as::<_, StoredWorkloadArtifactRow>(
        "SELECT descriptor_core_hash, org_keyring_payload, signed_policy_artifact
         FROM workload_artifacts
         WHERE app_id = $1 AND deploy_id = $2",
    )
    .bind(app_id)
    .bind(deploy_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };

    let descriptor_core_hash: [u8; 32] =
        row.descriptor_core_hash
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                SigningServiceError::Blob(format!(
                    "descriptor_core_hash must be 32 bytes, got {}",
                    bytes.len()
                ))
            })?;
    let org_keyring: OrgKeyring = serde_json::from_value(row.org_keyring_payload)?;
    let signed_policy_artifact: SignedPolicyArtifact =
        serde_json::from_value(row.signed_policy_artifact)?;
    let descriptor_signing_pubkey = decode_hex32(
        "artifact.metadata.descriptor_signing_pubkey",
        &signed_policy_artifact.metadata.descriptor_signing_pubkey,
    )?;

    Ok(Some((
        WorkloadArtifactBinding {
            omit_app_health_claim: false,
            descriptor_core_hash,
            descriptor_signing_pubkey,
            org_keyring_fingerprint: keyring_fingerprint(&org_keyring),
            omit_log_encryption_claim: false,
            legacy_collapsed_trustee_key: false,
            omit_luks2_header_seal_claim: false,
            omit_log_spool_bind_claim: false,
        },
        signed_policy_artifact,
    )))
}

mod keyring;
use keyring::{
    DeploymentDescriptorEnvelope, KeyringRole, MAX_DESCRIPTOR_BLOB_BYTES,
    MAX_ORG_KEYRING_BLOB_BYTES, MAX_SIGNED_POLICY_ARTIFACT_BLOB_BYTES, OrgKeyring,
    OrgKeyringEnvelope, canonical_keyring_bytes, decode_hex32, decode_json_blob, decode_pubkey_b64,
    decode_signature, keyring_fingerprint, parse_org_keyring_envelope_tolerant,
    parse_org_keyring_tolerant,
};

#[cfg(test)]
#[path = "signing_service/tests/mod.rs"]
mod tests;
