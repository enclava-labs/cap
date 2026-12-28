use enclava_common::image::ImageRef;
use enclava_common::types::{BootstrapPolicy, Durability, ResourceLimits, UnlockMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const TENANT_INSTANCE_ANNOTATION: &str = "tenant.enclava.dev/instance";
pub const LEGACY_TENANT_INSTANCE_ANNOTATION: &str = "tenant.flowforge.sh/instance";

/// Complete specification for a confidential application deployment.
/// This is the sole input to the engine's manifest generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfidentialApp {
    /// Stable UUID, used in KBS paths.
    pub app_id: Uuid,
    /// CAP deployment UUID for binding encrypted log frames to one rollout.
    pub deployment_id: Uuid,
    /// Human-readable name (unique within org).
    pub name: String,
    /// Kubernetes namespace (immutable after create).
    pub namespace: String,
    /// Stable identity for key derivation (immutable).
    /// OID-6: instance_id = "{tenant_id}-{app_id_short}".
    pub instance_id: String,
    /// Org identifier for identity hash computation (immutable).
    /// OID-6: tenant_id = org name.
    pub tenant_id: String,
    /// Hex SHA256 of the claim public key. Present for ALL apps:
    /// - Auto-unlock: platform generates the keypair and holds the private key
    /// - Password: user generates the keypair and holds the private key
    pub bootstrap_owner_pubkey_hash: String,
    /// SHA256(tenant_id:instance_id:pubkey_hash). Present for ALL apps.
    /// Used as the identity binding in KBS owner_resource_bindings Rego.
    pub tenant_instance_identity_hash: String,
    /// Kubernetes ServiceAccount name for this app.
    pub service_account: String,
    /// Optional Kubernetes image-pull secret attached to the ServiceAccount.
    /// The referenced Secret is created by the control plane in the tenant
    /// namespace and is only used by the kubelet for registry authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_secret_name: Option<String>,
    /// Customer-controlled signer identity bound into KBS policy when present.
    pub signer_identity_subject: Option<String>,
    pub signer_identity_issuer: Option<String>,
    /// User's application containers.
    pub containers: Vec<Container>,
    /// Encrypted storage configuration (two volumes).
    pub storage: StorageSpec,
    /// How the app's storage is unlocked.
    pub unlock_mode: UnlockMode,
    /// Domain configuration.
    pub domain: DomainSpec,
    /// API's Ed25519 public key for config JWT verification (embedded in cc_init_data).
    pub api_signing_pubkey: String,
    /// API URL for config metadata sync.
    pub api_url: String,
    /// CPU and memory limits.
    pub resources: ResourceLimits,
    /// Attestation proxy and ingress sidecar configuration.
    pub attestation: AttestationConfig,
    /// Tenant egress posture. Default is restricted: no broad public internet
    /// egress, only platform-required routes and explicit FQDN allowlist rules.
    #[serde(default)]
    pub egress_mode: EgressMode,
    /// Declared pod-level supplemental groups (contract v1,
    /// policy-templates#23): the descriptor's signed list, rendered into
    /// the real StatefulSet's pod securityContext so the CRI passes the
    /// DECLARED groups into the OCI spec regardless of pull mode. Absent
    /// = legacy: the platform baseline [0, 6].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_supplemental_groups: Option<Vec<i64>>,
    /// Additional IPv4 CIDRs excluded from `public_internet` egress. Operators
    /// use this to block cluster/node public ranges that are not covered by
    /// private RFC1918 exclusions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_internet_egress_excluded_cidrs: Vec<String>,
    /// Operator-approved access to private address space for explicit FQDN
    /// allowlist entries. Metadata and link-local ranges remain denied.
    #[serde(default)]
    pub allow_internal_egress: bool,
    /// Per-app FQDN egress allowlist (Phase 11). Default: empty -> no
    /// FQDN rules emitted. Each rule is rendered as a Cilium `toFQDNs`
    /// egress entry restricted to the listed TCP ports.
    #[serde(default)]
    pub egress_allowlist: Vec<EgressRule>,
    /// Tenant public log encryption key selected by PaaS for this deployment.
    /// This is public metadata only. Tenant private decryption material must
    /// never be passed to CAP, enclava-init, Kubernetes, or GitOps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_encryption: Option<LogEncryptionConfig>,
    /// The app's HTTP health check, observed in the guest. Reaches the guest
    /// only through signed cc_init_data; absent by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<enclava_common::app_health::HealthCheck>,
    /// Customer-signed descriptor/keyring values that must be carried in
    /// cc_init_data so enclava-init can fetch and verify workload artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_artifact_binding: Option<WorkloadArtifactBinding>,
    /// Kata agent policy generated by the pinned platform genpolicy release.
    /// When present this is the authoritative `policy.rego` body embedded in
    /// cc_init_data; the legacy local policy builder is only a fallback for
    /// unsigned/dev paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_agent_policy: Option<GeneratedAgentPolicy>,
    /// The pod shape this deployment recorded: class, VM baseline, container
    /// memory and quota overhead, rendered verbatim. Absent for a deployment
    /// that recorded none; it then renders formula 0, derived from the memory
    /// limit and the process's default class. Read it through
    /// [`ConfidentialApp::render_inputs`], never directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render: Option<crate::manifest::shape::RenderInputs>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadArtifactBinding {
    #[serde(with = "hex_bytes32")]
    pub descriptor_core_hash: [u8; 32],
    #[serde(with = "hex_bytes32")]
    pub descriptor_signing_pubkey: [u8; 32],
    #[serde(with = "hex_bytes32")]
    pub org_keyring_fingerprint: [u8; 32],
    /// Render-compatibility pin for pre-claim signed artifacts. Artifacts
    /// signed before the `log_encryption_json` cc_init_data claim existed
    /// carry an `expected_cc_init_data_hash` computed over a render without
    /// the claim. When artifact validation detects that only that legacy
    /// render matches, it sets this flag so every downstream consumer
    /// (statefulset, KBS policy/TLS binding) renders the exact bytes the
    /// artifact was signed over. Freshly signed artifacts always render the
    /// modern layout (`false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_log_encryption_claim: bool,
    /// Render-compatibility pin for artifacts signed before the cap#118
    /// policy-key split. Pre-split renders filled the platform trustee
    /// policy slot with the signing-service key (the collapsed default), so
    /// a descriptor signed back then carries an `expected_cc_init_data_hash`
    /// over that collapsed layout. When artifact validation detects that
    /// only the collapsed render matches, it sets this flag so every
    /// downstream consumer (statefulset, enclava-init ConfigMap, KBS
    /// policy/TLS binding) renders the exact bytes the artifact was signed
    /// over — the artifact boots exactly as it did pre-split until it is
    /// re-signed. Freshly signed artifacts always render the split layout
    /// (`false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_collapsed_trustee_key: bool,
    /// Render-compatibility pin for pre-seal-rollout signed artifacts
    /// (cap#242): artifacts signed before the `luks2_header_seal` claim
    /// existed carry an `expected_cc_init_data_hash` computed over a render
    /// without the claim. Same mechanism as `omit_log_encryption_claim`;
    /// the guest treats a claim-less render as the rollout-window default
    /// ("adopt"), so those artifacts keep their original semantics.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_luks2_header_seal_claim: bool,
    /// Render-compatibility pin for artifacts signed before the
    /// `log_spool_storage` cc_init_data claim existed (cap#289): they carry
    /// an `expected_cc_init_data_hash` computed over a render without the
    /// claim. Same mechanism as `omit_log_encryption_claim`; a claim-less
    /// render keeps the pre-v2 disk-backed log spool semantics, so those
    /// artifacts boot exactly as they did pre-change.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_log_spool_bind_claim: bool,
    /// The signer did not put the app's health check into cc_init_data (an
    /// older CLI, or enclava.toml did not ask for the stored check): render
    /// neither the claim nor the report route.
    #[serde(default)]
    pub omit_app_health_claim: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeneratedAgentPolicy {
    pub policy_text: String,
    #[serde(with = "hex_bytes32")]
    pub policy_sha256: [u8; 32],
    pub genpolicy_version_pin: String,
}

mod hex_bytes32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(D::Error::custom)?;
        bytes.try_into().map_err(|_| D::Error::custom("len != 32"))
    }
}

/// One world-egress allowance. Hosts must validate as FQDNs (see
/// `enclava_common::validate::validate_fqdn`); ports are TCP only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressRule {
    pub host: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogEncryptionConfig {
    pub algorithm: String,
    pub key_id: String,
    pub public_key_base64url: String,
    pub public_key_sha256: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    #[default]
    Restricted,
    PublicInternet,
}

impl EgressMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restricted => "restricted",
            Self::PublicInternet => "public_internet",
        }
    }
}

impl std::str::FromStr for EgressMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "restricted" => Ok(Self::Restricted),
            "public_internet" | "public-internet" => Ok(Self::PublicInternet),
            other => Err(format!(
                "invalid egress_mode {other:?}; expected restricted or public_internet"
            )),
        }
    }
}

/// Tenant Caddy TLS issuer mode.
///
/// Production uses ACME TLS-ALPN-01. Internal mode is intended for fast
/// development/live-smoke loops where clients already run with `curl -k` or
/// CAP's staging/insecure TLS mode and external ACME would only add latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CaddyTlsMode {
    #[default]
    Acme,
    Dns01Broker,
    Internal,
}

impl CaddyTlsMode {
    pub fn is_default(mode: &Self) -> bool {
        *mode == Self::Acme
    }
}

impl std::str::FromStr for CaddyTlsMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "acme" => Ok(Self::Acme),
            "dns01-broker" | "dns-01-broker" | "broker" => Ok(Self::Dns01Broker),
            "internal" => Ok(Self::Internal),
            other => Err(format!(
                "invalid tenant Caddy TLS mode {other:?}; expected acme, dns01-broker, or internal"
            )),
        }
    }
}

/// Whether tenant ingress takes the client address from a PROXY protocol
/// header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProxyProtocol {
    /// Unset: plain TLS listener, and CAP reads and writes nothing about it.
    #[default]
    Unset,
    /// Turned off again after having been on: deployments go back to the plain
    /// listener, after taking the header off the edge.
    Withdraw,
    /// The listener also accepts a header, and uses its client address when
    /// the peer is in these CIDRs (none: from nobody).
    Accept(Vec<String>),
}

impl ProxyProtocol {
    /// The trusted ranges, if the listener accepts the header.
    pub fn accept(&self) -> Option<&[String]> {
        match self {
            Self::Accept(ranges) => Some(ranges),
            Self::Unset | Self::Withdraw => None,
        }
    }
}

/// Attestation proxy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationConfig {
    /// Attestation proxy image reference (digest-pinned).
    pub proxy_image: ImageRef,
    /// Caddy tenant-ingress image reference (digest-pinned).
    pub caddy_image: ImageRef,
    /// ACME directory URL used by tenant Caddy for TLS-ALPN-01 issuance.
    #[serde(default = "default_acme_ca_url")]
    pub acme_ca_url: String,
    /// TLS issuer mode for tenant Caddy.
    #[serde(default, skip_serializing_if = "CaddyTlsMode::is_default")]
    pub caddy_tls_mode: CaddyTlsMode,
    /// The installation's PROXY protocol setting. Resolved when a manifest is
    /// applied, so it is never stored with a job.
    #[serde(skip)]
    pub ingress_proxy_protocol: ProxyProtocol,
    /// Enables in-TEE Trustee policy verification once the Trustee workload
    /// policy-read and CAP workload-artifact endpoints are deployed.
    #[serde(default)]
    pub trustee_policy_read_available: bool,
    /// CAP API workload-attested artifact endpoint reachable from the workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_artifacts_url: Option<String>,
    /// CAP API workload-attested DNS-01 certificate broker endpoint. In
    /// broker mode, enclava-init generates the tenant TLS key inside the TEE,
    /// submits a CSR over this endpoint, and writes the returned chain into
    /// Caddy's shared runtime directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_certificate_broker_url: Option<String>,
    /// AMD KDS-compatible endorsement relay used by proof-producing workloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amd_kds_base_url: Option<String>,
    /// Trustee workload-attested active policy body endpoint for this platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trustee_policy_url: Option<String>,
    /// Local workload artifact bundle JSON to mount into enclava-init when
    /// direct in-TEE egress to CAP is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_workload_artifacts_json: Option<String>,
    /// Local policy artifact JSON to mount into enclava-init when direct
    /// in-TEE egress to Trustee is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_trustee_policy_json: Option<String>,
    /// Platform Ed25519 public key for Trustee policy artifacts, hex encoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_trustee_policy_pubkey_hex: Option<String>,
    /// Signing-service Ed25519 public key for descriptor/keyring authorization,
    /// hex encoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_service_pubkey_hex: Option<String>,
    /// Bounded CE-v1 evidence mounted only into attestation-proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_material: Option<Vec<u8>>,
}

pub fn default_acme_ca_url() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

/// A user-defined container in the app pod.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Container {
    /// Container name (e.g., "web", "redis").
    pub name: String,
    /// OCI image reference. Must have digest for deployment (enforced at validation time).
    pub image: ImageRef,
    /// Port the container listens on.
    pub port: Option<u16>,
    /// Override command.
    pub command: Option<Vec<String>>,
    /// Non-secret environment variables.
    pub env: std::collections::HashMap<String, String>,
    /// Paths to bind-mount from the app-data LUKS volume.
    pub storage_paths: Vec<String>,
    /// Runtime security profile for the workload container. The default
    /// restricted profile runs the container as the workload user. Platform
    /// templates that need a root-owned supervisor or tenant sudo opt into a
    /// named profile.
    #[serde(default, skip_serializing_if = "WorkloadSecurityProfile::is_default")]
    pub workload_security_profile: WorkloadSecurityProfile,
    /// Whether this is the primary container (gets domain routing).
    pub is_primary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadSecurityProfile {
    #[default]
    Restricted,
    PlatformManagedSshRelay,
    RootfulSudo,
}

impl WorkloadSecurityProfile {
    pub fn is_default(profile: &Self) -> bool {
        *profile == Self::Restricted
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restricted => "restricted",
            Self::PlatformManagedSshRelay => "platform-managed-ssh-relay",
            Self::RootfulSudo => "rootful-sudo",
        }
    }
}

impl std::str::FromStr for WorkloadSecurityProfile {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "" | "restricted" => Ok(Self::Restricted),
            "platform-managed-ssh-relay" => Ok(Self::PlatformManagedSshRelay),
            "rootful-sudo" => Ok(Self::RootfulSudo),
            other => Err(format!(
                "unsupported workload_security_profile {other:?}; expected restricted, platform-managed-ssh-relay, or rootful-sudo"
            )),
        }
    }
}

/// Two-volume storage specification.
///
/// App data is owner-seed backed. TLS data keeps the legacy KBS seed model so
/// Caddy can start with persisted certificates before app-data is claimed or
/// unlocked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSpec {
    pub app_data: VolumeSpec,
    pub tls_data: VolumeSpec,
}

impl StorageSpec {
    /// Create default storage spec with given sizes.
    pub fn new(app_data_size: &str, tls_data_size: &str) -> Self {
        Self {
            app_data: VolumeSpec {
                size: app_data_size.to_string(),
                device_path: "/dev/csi0".to_string(),
                mount_path: "/data".to_string(),
                durability: Durability::DurableState,
                bootstrap_policy: BootstrapPolicy::FirstBootOnly,
                bind_mounts: Vec::new(),
            },
            tls_data: VolumeSpec {
                size: tls_data_size.to_string(),
                device_path: "/dev/csi1".to_string(),
                mount_path: "/tls-data".to_string(),
                durability: Durability::DisposableState,
                bootstrap_policy: BootstrapPolicy::AllowReinit,
                bind_mounts: Vec::new(),
            },
        }
    }
}

/// Configuration for a single LUKS-encrypted block volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeSpec {
    /// Volume size (e.g., "10Gi").
    pub size: String,
    /// Block device path inside the container (e.g., "/dev/csi0").
    pub device_path: String,
    /// Mount point for the decrypted filesystem (e.g., "/data").
    pub mount_path: String,
    /// Durability class.
    pub durability: Durability,
    /// Bootstrap policy for LUKS initialization.
    pub bootstrap_policy: BootstrapPolicy,
    /// Bind mounts from subdirectories to container paths.
    pub bind_mounts: Vec<BindMount>,
}

/// A bind mount from a LUKS volume subdirectory to a container path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindMount {
    /// Source path within the LUKS volume (e.g., "/data/postgresql").
    pub source: String,
    /// Destination path in the container (e.g., "/var/lib/postgresql/data").
    pub destination: String,
}

/// Domain configuration for an app. Per D1 (two-hostname model) every app
/// has both a user-facing app hostname and a TEE-facing hostname.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainSpec {
    /// App hostname `<app>.<orgSlug>.<platform_domain>`.
    pub platform_domain: String,
    /// TEE hostname `<app>.<orgSlug>.<tee_domain_suffix>`.
    #[serde(default)]
    pub tee_domain: String,
    /// Optional custom domain (e.g., "app.example.com").
    pub custom_domain: Option<String>,
    /// Retiring custom domains (cap#436 follow-up, dual-host window):
    /// hosts kept serving through a custom-domain swap while a
    /// `custom_domain_swaps` marker is live. Empty except mid-swap, so
    /// renders are byte-identical to the pre-change layout whenever no
    /// swap is in flight. Rendered into the Caddyfile site list and the
    /// TLS certificate hostname lists (the signed cc_init_data claim and
    /// the enclava-init CSR list) so the outgoing domain's certificate is
    /// provisioned for as long as the marker lives; sourced ONLY from the
    /// marker rows (the CAP side performs the join; this model never reads
    /// a database) and validated with the same `validate_fqdn` as every
    /// other host.
    #[serde(default)]
    pub retiring_hosts: Vec<String>,
}

impl ConfidentialApp {
    /// The health check the customer-signed cc_init_data of this render
    /// carries. `None` without signed artifacts: nothing authorizes one.
    pub fn signed_health_check(&self) -> Option<&enclava_common::app_health::HealthCheck> {
        self.workload_artifact_binding
            .as_ref()
            .filter(|binding| !binding.omit_app_health_claim)?;
        self.health_check.as_ref()
    }

    /// The one place a manifest reads its shape from: the inputs this
    /// deployment recorded, or formula 0 when it recorded none.
    pub fn render_inputs(&self) -> crate::manifest::shape::RenderInputs {
        match &self.render {
            Some(render) => render.clone(),
            None => crate::manifest::shape::RenderInputs::legacy(
                &self.resources.memory,
                &crate::manifest::cc_init_data::runtime_class(),
            ),
        }
    }

    /// Returns the primary container (the one that gets domain routing).
    pub fn primary_container(&self) -> Option<&Container> {
        self.containers.iter().find(|c| c.is_primary)
    }

    /// Returns the app's primary domain (custom if set, platform otherwise).
    pub fn primary_domain(&self) -> &str {
        self.domain
            .custom_domain
            .as_deref()
            .unwrap_or(&self.domain.platform_domain)
    }

    /// KBS owner ciphertext path for this app.
    /// E.g., "default/{namespace}-{name}-owner/seed-encrypted"
    pub fn owner_resource_path(&self) -> String {
        format!("default/{}/seed-encrypted", self.owner_resource_type())
    }

    /// Stable owner-resource instance name used by the attestation proxy.
    ///
    /// The live Trustee policy derives owner resource access from the attested
    /// Kubernetes namespace and the tenant instance annotation, so CAP uses the
    /// namespace and app name for the KBS owner path.
    pub fn owner_instance_id(&self) -> String {
        format!("{}-{}", self.namespace, self.name)
    }

    /// KBS owner resource type for `owner_resource_bindings`.
    pub fn owner_resource_type(&self) -> String {
        format!("{}-owner", self.owner_instance_id())
    }

    /// KBS TLS resource path used by tenant-ingress Caddy.
    pub fn tls_resource_path(&self) -> String {
        format!("default/{}/workload-secret-seed", self.tls_resource_type())
    }

    /// KBS TLS resource type for generic `resource_bindings`.
    pub fn tls_resource_type(&self) -> String {
        format!("{}-tls", self.owner_instance_id())
    }

    /// Platform trustee policy key as it must appear in rendered manifests
    /// (cc_init_data TOML and the enclava-init ConfigMap, which enclava-init
    /// cross-checks against each other).
    ///
    /// Artifacts pinned to [`WorkloadArtifactBinding::legacy_collapsed_trustee_key`]
    /// were signed over a pre-cap#118 render whose trustee slot held the
    /// signing-service key, so their renders reproduce that collapsed value
    /// — the exact bytes the artifact was signed over. Unpinned (fresh)
    /// renders use the dedicated trustee policy key.
    pub fn rendered_platform_trustee_policy_pubkey_hex(&self) -> Option<&str> {
        if self
            .workload_artifact_binding
            .as_ref()
            .is_some_and(|binding| binding.legacy_collapsed_trustee_key)
        {
            // The pin is only set once a render that included the
            // signing-service key matched the artifact's signed hash, so the
            // signing key is always present here. The `.or(...)` fallback is
            // unreachable in practice; it only keeps the helper total — it
            // cannot reproduce a signed value that never contained the
            // trustee key.
            return self
                .attestation
                .signing_service_pubkey_hex
                .as_deref()
                .or(self
                    .attestation
                    .platform_trustee_policy_pubkey_hex
                    .as_deref());
        }
        self.attestation
            .platform_trustee_policy_pubkey_hex
            .as_deref()
    }
}
