//! cc_init_data generation: TOML + gzip + base64.
//!
//! Ports the Python implementation at platform_api/manifests/init_data.py.
//! The SHA256 hash is computed on the uncompressed TOML string.
//!
//! `CC_INIT_DATA_CONTRACT_VERSION` is the CLI↔platform handshake for this
//! byte layout. Bump it in the same change that alters `build_toml` bytes
//! in a way the legacy render matrix does not absorb. A platform-release
//! version does not move with every engine-contract change; this id does.

use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::OnceLock;

use crate::types::ConfidentialApp;

pub const DEFAULT_KBS_URL: &str =
    "http://kbs-service.trustee-operator-system.svc.cluster.local:8080";

/// Monotonic id of the `cc_init_data` byte contract the CLI and the API
/// both compute. The API publishes it on deployment-context; the CLI pins
/// this constant before signing.
///
/// Absence of the published field means an older platform that does not
/// speak the handshake. That is not a mismatch: failing closed would brick
/// every new CLI against every API that has not rolled out yet.
pub const CC_INIT_DATA_CONTRACT_VERSION: u32 = 1;

/// Compare the CLI's compiled contract to the version the platform
/// published. `None` is an older platform and is compatible. A published
/// version that differs is a hard skew: signing would produce a hash the
/// platform cannot accept, and the hosted proxy drops the field diagnostic.
pub fn require_compatible_cc_init_data_contract(
    platform_version: Option<u32>,
) -> Result<(), String> {
    match platform_version {
        None => Ok(()),
        Some(platform) if platform == CC_INIT_DATA_CONTRACT_VERSION => Ok(()),
        Some(platform) => Err(cc_init_data_contract_skew_message(
            CC_INIT_DATA_CONTRACT_VERSION,
            platform,
        )),
    }
}

/// Actionable skew error. Names both versions and which side to move.
/// The version is a diagnostic handshake, not a trust anchor: a hostile
/// deployment-context can lie, and the server hash check remains the gate.
pub fn cc_init_data_contract_skew_message(cli_version: u32, platform_version: u32) -> String {
    let remedy = if cli_version < platform_version {
        "this CLI is older than the platform; upgrade this CLI from a trusted source"
    } else if cli_version > platform_version {
        "this CLI is newer than the platform; wait for the platform rollout, or use a CLI built for the platform contract"
    } else {
        "both sides advertise the same contract; do not treat this as skew"
    };
    format!(
        "engine-contract skew: this CLI pins cc_init_data contract {cli_version} but the platform reports {platform_version}; {remedy}"
    )
}

/// Hash-mismatch diagnostic for a signed `expected_cc_init_data_hash`.
/// Both values are public measurements of cc_init_data TOML, not secrets.
/// The leading field name stays stable for log grep.
pub fn cc_init_data_hash_mismatch_detail(
    expected_hash_hex: &str,
    rendered_hash_hex: &str,
) -> String {
    format!(
        "expected_cc_init_data_hash mismatch: signed {expected_hash_hex}, platform rendered {rendered_hash_hex}, platform cc_init_data contract {CC_INIT_DATA_CONTRACT_VERSION}; upgrade this CLI from a trusted source if the platform was upgraded, or wait for the platform rollout if you upgraded the CLI first",
    )
}

/// Trustee KBS base URL written into Kata guest components config.
///
/// Production deployments should set this to the HTTPS KBS service URL and
/// provide `TRUSTEE_KBS_CA_CERT_PEM` so AA/CDH can verify the KBS server cert.
pub fn trustee_kbs_url() -> String {
    nonempty_env("TRUSTEE_KBS_URL").unwrap_or_else(|| DEFAULT_KBS_URL.to_string())
}

/// Optional PEM root used by AA/CDH to trust the Trustee KBS HTTPS listener.
pub fn trustee_kbs_ca_cert_pem() -> Option<String> {
    nonempty_env("TRUSTEE_KBS_CA_CERT_PEM").map(|value| value.replace("\\n", "\n"))
}

pub fn trustee_kbs_resource_url() -> String {
    format!(
        "{}/kbs/v0/resource",
        trustee_kbs_url().trim_end_matches('/')
    )
}

/// LUKS2 header-seal rollout claim rendered into the signed cc_init_data
/// (cap#242): "adopt" during the migration window (legacy pre-seal volumes
/// are adopted after the passphrase gate), "required" once the fleet has
/// migrated (an unsealed header is rejected as rollback). One-way rollout:
/// the value lives in the *signed platform release metadata*
/// (`luks2_header_seal`, cap#244 review) and is installed here at startup,
/// so every producer of `expected_cc_init_data_hash` (enclava-api render,
/// hosted/local CLI signing) hashes identical bytes. It must never be
/// sourced from a producer's private environment: a CLI without the
/// setting would hash a different render than the API and every deploy
/// would fail on `expected_cc_init_data_hash` mismatch — or worse, the
/// signed hash would fail to commit to the actual rollout state. The
/// environment variable remains only as a release-less dev/test fallback,
/// and enclava-api refuses to start when it conflicts with the signed
/// value.
static LUKS2_HEADER_SEAL_CLAIM: OnceLock<String> = OnceLock::new();

/// PEM trust anchors for workload TLS certificate validation, rendered
/// into the signed cc_init_data AND the workload ConfigMap as
/// `tls_certificate_trust_anchors_pem`. Sourced from the API's
/// `TLS_CERTIFICATE_TRUST_ANCHORS_PEM` env (operator configuration,
/// reviewed in the platform's GitOps surface). Producers of
/// `expected_cc_init_data_hash` must render identical bytes — the same
/// rule as [`set_luks2_header_seal_claim`]: the CLI installs the API's
/// published (deployment-context) value before hashing instead of relying
/// on its own environment. Absent/empty leaves the guest on the public
/// webpki-roots store (publicly trusted tenant issuers).
static TLS_CERTIFICATE_TRUST_ANCHORS_PEM: OnceLock<Option<String>> = OnceLock::new();

/// Normalize the anchor bundle: the escaped-newline form decodes to real
/// newlines, and the decoded bundle is trimmed. The single normalized
/// form is what both producers hash, so API and CLI renders cannot
/// diverge on trailing whitespace.
fn normalize_anchor_pem(raw: &str) -> String {
    raw.replace("\\n", "\n").trim().to_string()
}

/// Install the platform's anchor set before rendering (called by
/// producers that must hash identical cc_init_data bytes — see
/// [`tls_certificate_trust_anchors_pem`]). `None` records "the platform
/// pins no anchors" explicitly and disables the env fallback, so a
/// producer's local environment can never diverge from the API's render.
/// A present-but-blank value is preserved (not filtered): the guest
/// rejects it fail-closed instead of silently widening trust to the
/// public store.
pub fn set_tls_certificate_trust_anchors_pem(value: Option<&str>) {
    let _ = TLS_CERTIFICATE_TRUST_ANCHORS_PEM.set(value.map(normalize_anchor_pem));
}

/// The anchors rendered into cc_init_data and the ConfigMap: the
/// installed value when set (including the explicit "none" record), else
/// the `TLS_CERTIFICATE_TRUST_ANCHORS_PEM` env fallback. Absent leaves
/// the guest on the public webpki-roots store; a present-but-empty value
/// is preserved so the guest fails closed.
pub fn tls_certificate_trust_anchors_pem() -> Option<String> {
    match TLS_CERTIFICATE_TRUST_ANCHORS_PEM.get() {
        Some(value) => value.clone(),
        None => match std::env::var("TLS_CERTIFICATE_TRUST_ANCHORS_PEM") {
            Ok(value) => Some(normalize_anchor_pem(&value)),
            Err(_) => None,
        },
    }
}

/// Install the release-sourced rollout claim (called once at process
/// startup by producers that have verified a signed platform release).
pub fn set_luks2_header_seal_claim(value: &str) {
    let value = validate_luks2_header_seal_claim(value);
    // First write wins; startup runs this exactly once per process.
    let _ = LUKS2_HEADER_SEAL_CLAIM.set(value);
}

/// The claim value rendered into cc_init_data: the release-installed value
/// when set, else the dev/test environment fallback, else "adopt".
pub fn luks2_header_seal_claim() -> String {
    resolve_luks2_header_seal_claim(
        LUKS2_HEADER_SEAL_CLAIM.get().map(String::as_str),
        std::env::var("ENCLAVA_LUKS2_HEADER_SEAL")
            .ok()
            .as_deref()
            .map(str::trim),
    )
}

/// Pure precedence rule, testable without process-global state.
fn resolve_luks2_header_seal_claim(release_value: Option<&str>, env_value: Option<&str>) -> String {
    if let Some(value) = release_value {
        return validate_luks2_header_seal_claim(value.trim());
    }
    match env_value {
        Some(value) if !value.trim().is_empty() => validate_luks2_header_seal_claim(value.trim()),
        _ => "adopt".to_string(),
    }
}

/// Validate an explicit claim value; testable without process-global env
/// mutation (edition 2024 makes `set_var` unsafe, and env mutation races
/// parallel tests anyway).
#[cfg_attr(not(test), allow(dead_code))]
pub fn validate_luks2_header_seal_claim(value: &str) -> String {
    match value {
        "adopt" | "required" => value.to_string(),
        other => panic!(
            "invalid ENCLAVA_LUKS2_HEADER_SEAL {other:?}: expected \"adopt\" or \"required\""
        ),
    }
}

/// Log-spool state-bind deployment claim rendered into cc_init_data
/// (cap#290 review): "state-bind-v1" once the API deployment declares that
/// its deployed enclava-init understands the claim and performs the
/// state-PVC bind, empty otherwise. The gate is deliberately NOT signed
/// platform-release metadata — a canonical signed field would break
/// release-signature verification on previously released CLIs; it is an
/// API deployment capability that affects availability/persistence only.
/// enclava-api installs the gate at startup from its deployment
/// environment (which ops sets atomically with the bind-capable init-image
/// pin) so every producer of `expected_cc_init_data_hash` renders
/// identical bytes; the environment variable is only a release-less
/// dev/test fallback, and under an installed gate the env is not consulted.
static LOG_SPOOL_STORAGE_CLAIM: OnceLock<String> = OnceLock::new();

/// Install the deployment-gate spool-storage claim (called once at API
/// startup by producers running under a signed platform release). An empty
/// value is the unsupported sentinel for deployments that did not opt in.
pub fn set_log_spool_storage_claim(value: &str) {
    let value = validate_log_spool_storage_claim(value);
    // First write wins; startup runs this exactly once per process.
    let _ = LOG_SPOOL_STORAGE_CLAIM.set(value);
}

/// The claim value rendered into cc_init_data: the startup-installed value
/// (including the empty unsupported sentinel) when set, else the dev/test
/// environment fallback, else "state-bind-v1" for release-less dev.
pub fn log_spool_storage_claim() -> String {
    resolve_log_spool_storage_claim(
        LOG_SPOOL_STORAGE_CLAIM.get().map(String::as_str),
        std::env::var("ENCLAVA_LOG_SPOOL_STORAGE")
            .ok()
            .as_deref()
            .map(str::trim),
    )
}

/// Pure precedence rule, testable without process-global state.
fn resolve_log_spool_storage_claim(
    installed_value: Option<&str>,
    env_value: Option<&str>,
) -> String {
    if let Some(value) = installed_value {
        return validate_log_spool_storage_claim(value.trim());
    }
    match env_value {
        Some(value) if !value.trim().is_empty() => validate_log_spool_storage_claim(value.trim()),
        _ => crate::manifest::enclava_init_config::LOG_SPOOL_STORAGE_STATE_BIND.to_string(),
    }
}

/// Validate an explicit claim value; testable without process-global env
/// mutation (edition 2024 makes `set_var` unsafe, and env mutation races
/// parallel tests anyway).
#[cfg_attr(not(test), allow(dead_code))]
pub fn validate_log_spool_storage_claim(value: &str) -> String {
    match value {
        "" | "state-bind-v1" => value.to_string(),
        other => panic!(
            "invalid ENCLAVA_LOG_SPOOL_STORAGE {other:?}: expected \"\" or \"state-bind-v1\""
        ),
    }
}

/// Whether the API deployment declares that its deployed enclava-init
/// understands the `log_spool_storage` claim and performs the state-PVC
/// bind (deployment-context rollout gate, cap#290 review).
pub fn log_spool_bind_supported() -> bool {
    log_spool_storage_claim() == crate::manifest::enclava_init_config::LOG_SPOOL_STORAGE_STATE_BIND
}

#[derive(Debug, Clone)]
pub struct CcInitDataOptions {
    pub kbs_url: String,
    pub kbs_ca_cert_pem: Option<String>,
    pub runtime_class: String,
    /// LUKS2 header-seal rollout claim (cap#242): part of the deterministic
    /// render options so every producer of `expected_cc_init_data_hash`
    /// (enclava-api render, hosted/local CLI signing) renders identical
    /// bytes instead of each process reading its private environment.
    pub luks2_header_seal: String,
    /// Log-spool state-bind claim (cap#289, deployment gate): same
    /// render-option reasoning as `luks2_header_seal`; empty means the
    /// serving API's deployment does not declare the capability and no
    /// claim may be emitted.
    pub log_spool_storage: String,
}

impl CcInitDataOptions {
    pub fn from_env() -> Self {
        Self {
            kbs_url: trustee_kbs_url(),
            kbs_ca_cert_pem: trustee_kbs_ca_cert_pem(),
            runtime_class: runtime_class(),
            luks2_header_seal: luks2_header_seal_claim(),
            log_spool_storage: log_spool_storage_claim(),
        }
    }
}

/// Build the cc_init_data TOML string for a ConfidentialApp.
///
/// The TOML structure follows the Python template in init_data.py, with all
/// interpolated scalar values emitted through a TOML-safe string encoder.
/// A byte-layout change that the legacy render matrix does not absorb must
/// bump `CC_INIT_DATA_CONTRACT_VERSION` in the same change.
/// It contains:
/// - policy.rego: agent policy with image digest and namespace
/// - aa.toml: attestation agent config pointing to KBS
/// - cdh.toml: confidential data hub config pointing to KBS
/// - identity.toml: tenant/instance identity for ownership binding
pub fn build_toml(app: &ConfidentialApp) -> String {
    let mut options = CcInitDataOptions::from_env();
    // The RuntimeClass bound into cc_init_data is the per-app resolved class:
    // small-shape apps hash a different class than the deployment default.
    options.runtime_class = crate::manifest::shape::resolved_runtime_class(app);
    build_toml_with_options(app, &options)
}

pub fn build_toml_with_options(app: &ConfidentialApp, options: &CcInitDataOptions) -> String {
    let kbs_url = options.kbs_url.clone();
    let kbs_ca_cert_pem = options.kbs_ca_cert_pem.clone();
    let runtime_class = options.runtime_class.clone();
    let primary = app
        .primary_container()
        .expect("app must have a primary container");
    let image_digest = primary.image.digest_ref();
    let signer_identity_subject = required_claim(
        "signer_identity_subject",
        app.signer_identity_subject.as_deref(),
    );
    let signer_identity_issuer = required_claim(
        "signer_identity_issuer",
        app.signer_identity_issuer.as_deref(),
    );
    assert_non_empty("image_digest", &image_digest);
    assert_non_empty("namespace", &app.namespace);
    assert_non_empty("service_account", &app.service_account);
    assert_non_empty("identity_hash", &app.tenant_instance_identity_hash);
    assert_non_empty("runtime_class", &runtime_class);
    assert_non_empty(
        "sidecar_digests.attestation_proxy",
        app.attestation.proxy_image.digest(),
    );
    assert_non_empty(
        "sidecar_digests.caddy_ingress",
        app.attestation.caddy_image.digest(),
    );

    let identity_toml = build_identity_toml(
        &app.namespace,
        &app.name,
        &app.owner_resource_type(),
        &app.bootstrap_owner_pubkey_hash,
        &app.tenant_instance_identity_hash,
    );

    // Keep this layout stable: descriptor signatures commit to the resulting
    // cc_init_data hash.
    let mut toml = String::new();
    toml.push_str("version = \"0.1.0\"\nalgorithm = \"sha256\"\n");
    toml.push('\n');
    toml.push_str("[data]\n");
    push_toml_string(&mut toml, "image_digest", &image_digest);
    push_toml_string(&mut toml, "runtime_class", &runtime_class);
    push_toml_string(&mut toml, "namespace", &app.namespace);
    push_toml_string(&mut toml, "service_account", &app.service_account);
    push_toml_string(
        &mut toml,
        "argon2_salt_hex",
        &crate::manifest::enclava_init_config::argon2_salt_hex(app),
    );
    push_toml_string(
        &mut toml,
        "kbs_url",
        crate::manifest::enclava_init_config::LOCAL_OWNER_SEED_RESOURCE_URL,
    );
    push_toml_string(&mut toml, "kbs_resource_path", &app.owner_resource_path());
    push_toml_string(
        &mut toml,
        "kbs_attestation_token_url",
        crate::manifest::enclava_init_config::LOCAL_KBS_ATTESTATION_TOKEN_URL,
    );
    push_toml_string(
        &mut toml,
        "mode",
        crate::manifest::enclava_init_config::unlock_mode_claim(app.unlock_mode),
    );
    push_toml_string(&mut toml, "state_device", &app.storage.app_data.device_path);
    push_toml_string(
        &mut toml,
        "state_mapping_name",
        crate::manifest::enclava_init_config::STATE_MAPPING_NAME,
    );
    push_toml_string(
        &mut toml,
        "state_mount_path",
        crate::manifest::enclava_init_config::STATE_MOUNT_PATH,
    );
    push_toml_string(
        &mut toml,
        "state_hkdf_info",
        crate::manifest::enclava_init_config::STATE_HKDF_INFO,
    );
    push_toml_string(
        &mut toml,
        "tls_state_device",
        &app.storage.tls_data.device_path,
    );
    push_toml_string(
        &mut toml,
        "tls_state_mapping_name",
        crate::manifest::enclava_init_config::TLS_STATE_MAPPING_NAME,
    );
    push_toml_string(
        &mut toml,
        "tls_state_mount_path",
        crate::manifest::enclava_init_config::TLS_STATE_MOUNT_PATH,
    );
    push_toml_string(
        &mut toml,
        "tls_state_hkdf_info",
        crate::manifest::enclava_init_config::TLS_STATE_HKDF_INFO,
    );
    // cap#242 render compatibility: artifacts signed before this claim
    // existed hash a render without it; the binding pin reproduces those
    // exact bytes. A claim-less render means the rollout-window ("adopt")
    // default on the guest side.
    let omit_seal_claim = app
        .workload_artifact_binding
        .as_ref()
        .is_some_and(|binding| binding.omit_luks2_header_seal_claim);
    if !omit_seal_claim {
        push_toml_string(
            &mut toml,
            "luks2_header_seal",
            &validate_luks2_header_seal_claim(&options.luks2_header_seal),
        );
    }
    push_toml_string(
        &mut toml,
        "unlock_socket",
        crate::manifest::enclava_init_config::UNLOCK_SOCKET,
    );
    push_toml_string(
        &mut toml,
        "attempts_path",
        crate::manifest::enclava_init_config::ATTEMPTS_PATH,
    );
    push_toml_string(
        &mut toml,
        "state_root",
        crate::manifest::enclava_init_config::STATE_ROOT,
    );
    push_toml_u32_string(
        &mut toml,
        "app_uid",
        crate::manifest::enclava_init_config::primary_app_uid(app),
    );
    push_toml_u32_string(
        &mut toml,
        "app_gid",
        crate::manifest::enclava_init_config::primary_app_gid(app),
    );
    push_toml_u32_string(
        &mut toml,
        "caddy_uid",
        crate::manifest::enclava_init_config::CADDY_UID,
    );
    push_toml_u32_string(
        &mut toml,
        "caddy_gid",
        crate::manifest::enclava_init_config::CADDY_GID,
    );
    if crate::manifest::enclava_init_config::primary_uses_root_workload_identity(app) {
        push_toml_u32_string(
            &mut toml,
            "managed_config_gid",
            crate::manifest::enclava_init_config::ROOT_GID,
        );
        // Decimal rendering: the consumer parses base-10, so the 0o700
        // source constant must serialize as "448", not "700".
        push_toml_u32_string(
            &mut toml,
            "managed_config_dir_mode",
            crate::manifest::enclava_init_config::ROOT_ONLY_MANAGED_CONFIG_DIR_MODE,
        );
    }
    push_toml_string(
        &mut toml,
        "app_bind_mounts",
        &crate::manifest::enclava_init_config::app_bind_mounts_json(app),
    );
    push_toml_string(
        &mut toml,
        "trustee_policy_read_available",
        crate::manifest::enclava_init_config::trustee_policy_read_available_claim(
            app.attestation.trustee_policy_read_available,
        ),
    );
    if app.attestation.trustee_policy_read_available {
        if let Some(url) = app
            .attestation
            .local_workload_artifacts_json
            .as_ref()
            .map(|_| "file:///etc/enclava-init/workload-artifacts.json")
            .or(app.attestation.workload_artifacts_url.as_deref())
        {
            push_toml_string(&mut toml, "workload_artifacts_url", url);
        }
        if let Some(url) = app.attestation.tls_certificate_broker_url.as_deref() {
            push_toml_string(&mut toml, "tls_certificate_broker_url", url);
            let (required_hosts, retiring_hosts) =
                crate::manifest::enclava_init_config::required_and_retiring_hosts(app);
            push_toml_string(
                &mut toml,
                "tls_certificate_hostnames",
                &serde_json::to_string(&required_hosts)
                    .expect("hostname list serialization is infallible"),
            );
            // R3-D1/R3-A3 (cap#517 round 3): the retiring hosts ride the
            // signed TOML under their OWN key so the digest still covers
            // them (D5) while the init can treat them as best-effort; the
            // key is OMITTED when the list is empty so every non-window
            // deployment's TOML stays byte-identical to the pre-split
            // render.
            if !retiring_hosts.is_empty() {
                push_toml_string(
                    &mut toml,
                    "tls_certificate_retiring_hostnames",
                    &serde_json::to_string(&retiring_hosts)
                        .expect("hostname list serialization is infallible"),
                );
            }
            if let Some(anchors) = tls_certificate_trust_anchors_pem() {
                push_toml_string(&mut toml, "tls_certificate_trust_anchors_pem", &anchors);
            }
        }
        if let Some(url) = app
            .attestation
            .local_trustee_policy_json
            .as_ref()
            .map(|_| "file:///etc/enclava-init/trustee-policy.json")
            .or(app.attestation.trustee_policy_url.as_deref())
        {
            push_toml_string(&mut toml, "trustee_policy_url", url);
        }
        // Pre-cap#118 artifacts pinned to the legacy collapsed render carry
        // the signing-service key in the trustee slot (see
        // WorkloadArtifactBinding::legacy_collapsed_trustee_key); both this
        // TOML and the enclava-init ConfigMap must render the same value.
        if let Some(pubkey) = app.rendered_platform_trustee_policy_pubkey_hex() {
            push_toml_string(&mut toml, "platform_trustee_policy_pubkey_hex", pubkey);
        }
        if let Some(pubkey) = &app.attestation.signing_service_pubkey_hex {
            push_toml_string(&mut toml, "signing_service_pubkey_hex", pubkey);
        }
    }
    push_toml_string(
        &mut toml,
        "identity_hash",
        &app.tenant_instance_identity_hash,
    );
    // The encrypted-log recipient must be bound to the measured cc_init_data:
    // enclava-init re-publishes this claim as the trusted in-guest handoff for
    // enclava-wait-exec, so a tampered host cannot swap the recipient key (and
    // thereby capture workload log plaintext) through pod env or ConfigMap.
    // The claim carries the key material plus the two rollback-stable frame
    // labels (org_id, app_name): both are constants of the app across the
    // re-renders that reuse one signed artifact (rollback, unlock transition,
    // queued-job replay), so the cc_init_data hash of those operations stays
    // identical to the signed expectation. deployment_id is deliberately
    // excluded — every such operation renders under a fresh deployment UUID —
    // so prod-strict wait-exec takes it from the pod env, where it is a
    // non-trust-bearing routing label only (key material still comes
    // exclusively from this signed claim). `omit_log_encryption_claim` on the
    // workload artifact binding reproduces the pre-claim byte layout for
    // artifacts signed before this field existed.
    let omit_claim = app
        .workload_artifact_binding
        .as_ref()
        .is_some_and(|binding| binding.omit_log_encryption_claim);
    if let Some(log_encryption) = &app.log_encryption
        && !omit_claim
    {
        let handoff = serde_json::json!({
            "algorithm": log_encryption.algorithm,
            "key_id": log_encryption.key_id,
            "public_key_base64url": log_encryption.public_key_base64url,
            "public_key_sha256": log_encryption.public_key_sha256,
            "org_id": app.tenant_id,
            "app_name": app.name,
        });
        push_toml_string(&mut toml, "log_encryption_json", &handoff.to_string());
    }
    // cap#289: under the v2 layout the spool lives on the encrypted state
    // PVC; the claim pins that storage mode so the guest enables the bind
    // only for signed renders, never from host-controlled ConfigMap alone.
    // `omit_log_spool_bind_claim` reproduces the pre-claim byte layout for
    // artifacts signed before this field existed. The claim is emitted only
    // when the active signed release declares the deployed enclava-init
    // understands it (init-first rollout, cap#290 review): an older init
    // parses the additive ConfigMap key but never performs the bind, so a
    // pre-field release must render claim-less bytes.
    if crate::manifest::enclava_init_config::log_spool_state_bind(app)
        && options.log_spool_storage
            == crate::manifest::enclava_init_config::LOG_SPOOL_STORAGE_STATE_BIND
    {
        push_toml_string(
            &mut toml,
            "log_spool_storage",
            crate::manifest::enclava_init_config::LOG_SPOOL_STORAGE_STATE_BIND,
        );
    }
    if let Some(check) = app.signed_health_check() {
        let claim = enclava_common::app_health::SignedHealthCheck {
            host: app.domain.platform_domain.clone(),
            interval_seconds: check.interval_seconds,
            path: check.path.clone(),
            port: app.primary_container().and_then(|c| c.port).unwrap_or(8080),
            timeout_seconds: check.timeout_seconds,
        };
        push_toml_string(
            &mut toml,
            enclava_common::app_health::APP_HEALTH_CLAIM,
            &serde_json::to_string(&claim).expect("health claim serialization is infallible"),
        );
    }
    push_toml_string(
        &mut toml,
        "signer_identity_subject",
        signer_identity_subject,
    );
    push_toml_string(&mut toml, "signer_identity_issuer", signer_identity_issuer);
    if let Some(binding) = &app.workload_artifact_binding {
        toml.push_str(&format!(
            "descriptor_core_hash = \"{}\"\n",
            hex::encode(binding.descriptor_core_hash)
        ));
        toml.push_str(&format!(
            "descriptor_signing_pubkey = \"{}\"\n",
            hex::encode(binding.descriptor_signing_pubkey)
        ));
        toml.push_str(&format!(
            "org_keyring_fingerprint = \"{}\"\n",
            hex::encode(binding.org_keyring_fingerprint)
        ));
    }
    toml.push('\n');

    if let Some(agent_policy) = &app.generated_agent_policy {
        let actual_hash: [u8; 32] = Sha256::digest(agent_policy.policy_text.as_bytes()).into();
        assert_eq!(
            actual_hash, agent_policy.policy_sha256,
            "generated_agent_policy.policy_sha256 must match policy_text"
        );
        assert_non_empty(
            "generated_agent_policy.genpolicy_version_pin",
            &agent_policy.genpolicy_version_pin,
        );
        push_toml_multiline_string(&mut toml, "\"policy.rego\"", &agent_policy.policy_text);
    } else {
        push_toml_multiline_string(
            &mut toml,
            "\"policy.rego\"",
            &build_agent_policy(
                &image_digest,
                &app.namespace,
                &app.service_account,
                &app.name,
            ),
        );
    }
    toml.push('\n');

    let mut aa_toml = String::new();
    aa_toml.push_str("[token_configs]\n");
    aa_toml.push_str("[token_configs.kbs]\n");
    push_toml_string(&mut aa_toml, "url", &kbs_url);
    if let Some(cert) = &kbs_ca_cert_pem {
        push_toml_string(&mut aa_toml, "cert", cert.trim());
    }
    push_toml_multiline_string(&mut toml, "\"aa.toml\"", &aa_toml);
    toml.push('\n');

    let mut cdh_toml = String::new();
    cdh_toml.push_str("[kbc]\n");
    cdh_toml.push_str("name = \"cc_kbc\"\n");
    push_toml_string(&mut cdh_toml, "url", &kbs_url);
    if let Some(cert) = &kbs_ca_cert_pem {
        push_toml_string(&mut cdh_toml, "kbs_cert", cert.trim());
    }
    push_toml_multiline_string(&mut toml, "\"cdh.toml\"", &cdh_toml);

    // identity.toml (always present per OID-1)
    toml.push('\n');
    push_toml_multiline_string(&mut toml, "\"identity.toml\"", &identity_toml);

    let sidecar_digests = serde_json::json!({
        "attestation_proxy": app.attestation.proxy_image.digest(),
        "caddy_ingress": app.attestation.caddy_image.digest(),
    })
    .to_string();
    push_toml_string(&mut toml, "sidecar_digests", &sidecar_digests);

    toml
}

/// The SNP runtime class CAP requires by default. enclava-init reads this from
/// cc_init_data at boot and refuses to start if the rendered Pod's
/// `runtimeClassName` differs.
pub const DEFAULT_RUNTIME_CLASS: &str = "kata-qemu-snp";
pub const COCO_DEV_RUNTIME_CLASS: &str = "kata-qemu-coco-dev";
pub const RUNTIME_CLASS_ENV: &str = "CAP_RUNTIME_CLASS";
pub const ALLOW_DEV_RUNTIME_CLASS_ENV: &str = "CAP_ALLOW_DEV_RUNTIME_CLASS";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuntimeClassConfigError {
    #[error("unsupported CAP_RUNTIME_CLASS `{0}`")]
    Unsupported(String),
    #[error(
        "CAP_RUNTIME_CLASS=kata-qemu-coco-dev is for local simulated CoCo only; set CAP_ALLOW_DEV_RUNTIME_CLASS=true to use it in release builds"
    )]
    DevRuntimeClassInRelease,
}

pub fn try_runtime_class() -> Result<String, RuntimeClassConfigError> {
    resolve_runtime_class_with_env(cfg!(debug_assertions), |name| std::env::var(name).ok())
}

pub fn runtime_class() -> String {
    try_runtime_class().unwrap_or_else(|err| panic!("{err}"))
}

pub fn resolve_runtime_class_with_env(
    debug_assertions: bool,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, RuntimeClassConfigError> {
    let Some(raw) = lookup(RUNTIME_CLASS_ENV) else {
        return Ok(DEFAULT_RUNTIME_CLASS.to_string());
    };
    let requested = raw.trim();
    if requested.is_empty() || requested == DEFAULT_RUNTIME_CLASS {
        return Ok(DEFAULT_RUNTIME_CLASS.to_string());
    }
    if requested != COCO_DEV_RUNTIME_CLASS {
        return Err(RuntimeClassConfigError::Unsupported(requested.to_string()));
    }
    let release_escape_hatch = lookup(ALLOW_DEV_RUNTIME_CLASS_ENV)
        .is_some_and(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
    if debug_assertions || release_escape_hatch {
        // The hatch is a deliberate, release-legal operator opt-out (unlike the
        // debug-only envs rejected by the API's env gates), so it must be
        // loudly observable every time it takes effect: workload Pods scheduled
        // under this class run without a real TEE.
        if release_escape_hatch {
            tracing::warn!(
                "CAP_RUNTIME_CLASS={} resolved via CAP_ALLOW_DEV_RUNTIME_CLASS: simulated CoCo runtime in use; workloads have no real TEE and attestation against signed releases will fail",
                COCO_DEV_RUNTIME_CLASS
            );
        }
        return Ok(COCO_DEV_RUNTIME_CLASS.to_string());
    }
    Err(RuntimeClassConfigError::DevRuntimeClassInRelease)
}

fn required_claim<'a>(name: &str, value: Option<&'a str>) -> &'a str {
    let value = value.unwrap_or_else(|| panic!("cc_init_data requires non-empty {name}"));
    assert_non_empty(name, value);
    value
}

fn assert_non_empty(name: &str, value: &str) {
    assert!(!value.is_empty(), "cc_init_data requires non-empty {name}");
}

fn nonempty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn push_toml_string(toml: &mut String, key: &str, value: &str) {
    toml.push_str(key);
    toml.push_str(" = ");
    toml.push_str(&toml_string(value));
    toml.push('\n');
}

fn push_toml_u32_string(toml: &mut String, key: &str, value: u32) {
    push_toml_string(toml, key, &value.to_string());
}

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization is infallible")
}

fn build_agent_policy(
    image_digest: &str,
    namespace: &str,
    service_account: &str,
    instance: &str,
) -> String {
    let policy_data = serde_json::json!({
        "containers": [{
            "OCI": {
                "Annotations": {
                    "io.kubernetes.cri.image-name": image_digest,
                    "io.kubernetes.pod.namespace": namespace,
                    "io.kubernetes.pod.service-account.name": service_account,
                    crate::types::TENANT_INSTANCE_ANNOTATION: instance,
                    crate::types::LEGACY_TENANT_INSTANCE_ANNOTATION: instance
                }
            },
            "image_name": image_digest
        }]
    });

    let mut rego = String::new();
    rego.push_str("package agent_policy\n\n");
    rego.push_str("default AddARPNeighborsRequest := false\n");
    rego.push_str("default AddSwapRequest := false\n");
    rego.push_str("default CloseStdinRequest := true\n");
    rego.push_str("default CopyFileRequest := false\n");
    rego.push_str("default CreateContainerRequest := false\n");
    rego.push_str("default CreateSandboxRequest := true\n");
    rego.push_str("default DestroySandboxRequest := true\n");
    rego.push_str("default ExecProcessRequest := false\n");
    rego.push_str("default GetOOMEventRequest := true\n");
    rego.push_str("default GuestDetailsRequest := true\n");
    rego.push_str("default ListInterfacesRequest := false\n");
    rego.push_str("default ListRoutesRequest := false\n");
    rego.push_str("default MemHotplugByProbeRequest := false\n");
    rego.push_str("default OnlineCPUMemRequest := true\n");
    rego.push_str("default PauseContainerRequest := false\n");
    rego.push_str("default ReadStreamRequest := false\n");
    rego.push_str("default RemoveContainerRequest := true\n");
    rego.push_str("default RemoveStaleVirtiofsShareMountsRequest := true\n");
    rego.push_str("default ReseedRandomDevRequest := false\n");
    rego.push_str("default ResumeContainerRequest := false\n");
    rego.push_str("default SetGuestDateTimeRequest := false\n");
    rego.push_str("default SetPolicyRequest := false\n");
    rego.push_str("default SignalProcessRequest := true\n");
    rego.push_str("default StartContainerRequest := true\n");
    rego.push_str("default StartTracingRequest := false\n");
    rego.push_str("default StatsContainerRequest := true\n");
    rego.push_str("default StopTracingRequest := false\n");
    rego.push_str("default TtyWinResizeRequest := true\n");
    rego.push_str("default UpdateContainerRequest := false\n");
    rego.push_str("default UpdateEphemeralMountsRequest := false\n");
    rego.push_str("default UpdateInterfaceRequest := false\n");
    rego.push_str("default UpdateRoutesRequest := false\n");
    rego.push_str("default WaitProcessRequest := true\n");
    rego.push_str("default WriteStreamRequest := false\n\n");
    rego.push_str("default AllowRequestsFailingPolicy := false\n\n");
    rego.push_str("CreateContainerRequest {\n");
    rego.push_str(&format!(
        "  input.OCI.Annotations[\"io.kubernetes.cri.image-name\"] == {}\n",
        rego_string(image_digest)
    ));
    rego.push_str(&format!(
        "  input.OCI.Annotations[\"io.kubernetes.pod.namespace\"] == {}\n",
        rego_string(namespace)
    ));
    rego.push_str(&format!(
        "  input.OCI.Annotations[\"io.kubernetes.pod.service-account.name\"] == {}\n",
        rego_string(service_account)
    ));
    rego.push_str("  tenant_instance_matches\n");
    rego.push_str("}\n\n");
    rego.push_str("tenant_instance_matches {\n");
    rego.push_str(&format!(
        "  input.OCI.Annotations[{}] == {}\n",
        rego_string(crate::types::TENANT_INSTANCE_ANNOTATION),
        rego_string(instance)
    ));
    rego.push_str("}\n\n");
    rego.push_str("tenant_instance_matches {\n");
    rego.push_str(&format!(
        "  input.OCI.Annotations[{}] == {}\n",
        rego_string(crate::types::LEGACY_TENANT_INSTANCE_ANNOTATION),
        rego_string(instance)
    ));
    rego.push_str("}\n\n");
    rego.push_str(&format!("policy_data := {policy_data}\n"));
    rego
}

fn rego_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization is infallible")
}

/// Append `key = '''…'''` with `body` embedded as a TOML multi-line literal
/// string.
///
/// The signed `generated_agent_policy.policy_text` flows in here, so the
/// embedding must not be breakable by file content: if the body contains a
/// `'''` terminator sequence, fall back to a single-line basic string (JSON
/// encoding is a valid TOML basic string body) instead of a literal block the
/// content could escape from. Benign bodies keep the historical byte layout
/// because descriptor signatures commit to the SHA256 of the exact TOML.
fn push_toml_multiline_string(toml: &mut String, key: &str, body: &str) {
    toml.push_str(key);
    toml.push_str(" = ");
    // Literal blocks forbid raw control characters (C0 except tab/LF) and
    // DEL (0x7F), and ''' would terminate the block early. A raw CR is also
    // excluded: TOML multi-line strings normalize CRLF to LF, so a body
    // containing CR cannot round-trip to the signed bytes on the literal
    // path (and a lone CR is invalid TOML outright). Any of these forces
    // the escaped basic-string fallback.
    let needs_escaping = body.contains("'''")
        || body
            .bytes()
            .any(|b| b == b'\r' || b == 0x7F || (b < 0x20 && b != b'\t' && b != b'\n'));
    if needs_escaping {
        // Basic-string fallback. Emit a TOML basic string with full control
        // character escaping: JSON escaping (serde_json) leaves raw DEL
        // (0x7F) unescaped, which TOML basic strings forbid, so escape
        // explicitly via toml::Value (which serializes bare strings when
        // given a table containing the value).
        let mut table = toml::map::Map::new();
        table.insert("v".to_string(), toml::Value::from(body));
        let encoded = toml::to_string(&table).expect("TOML string serialization is infallible");
        // to_string yields `v = "<escaped>"\n`; keep only the value part.
        let value = encoded
            .strip_prefix("v = ")
            .and_then(|rest| rest.strip_suffix('\n'))
            .expect("serialized table has the expected shape");
        toml.push_str(value);
        toml.push('\n');
    } else {
        toml.push_str("'''\n");
        toml.push_str(body);
        // Byte-exact round-trip (round-19 review P2): TOML trims only the
        // first newline AFTER the opening delimiter — nothing before the
        // closing one. A body ending in '\n' therefore keeps its own LF
        // with the delimiter on the next line, and a body with NO final LF
        // gets the delimiter DIRECTLY after it. The historical layout
        // inserted an LF before the delimiter, so `data.policy.rego`
        // parsed back as policy_text + "\n" — not the exact signed bytes,
        // failing enclava-init's sha256 trustee verification of
        // no-final-newline Rego (which is valid without one).
        toml.push_str("'''\n");
    }
}

/// Build the identity.toml content.
fn build_identity_toml(
    tenant_id: &str,
    instance_id: &str,
    owner_resource_type: &str,
    bootstrap_owner_pubkey_hash: &str,
    identity_hash: &str,
) -> String {
    let mut out = String::new();
    push_toml_string(&mut out, "tenant_id", tenant_id);
    push_toml_string(&mut out, "instance_id", instance_id);
    push_toml_string(&mut out, "owner_resource_type", owner_resource_type);
    push_toml_string(
        &mut out,
        "bootstrap_owner_pubkey_hash",
        bootstrap_owner_pubkey_hash,
    );
    push_toml_string(&mut out, "tenant_instance_identity_hash", identity_hash);
    out
}

/// Compute SHA256 hex digest of the TOML string.
/// This hash is used in the `storage.enclava.dev/secure-pv-init-data-sha256` annotation.
pub fn sha256_hex(toml: &str) -> String {
    let hash = Sha256::digest(toml.as_bytes());
    hex::encode(hash)
}

/// gzip compress (mtime=0) then base64 encode the TOML string.
/// Matches the Python `gzip.compress(data, mtime=0)` + `base64.b64encode()`.
pub fn encode_cc_init_data(toml: &str) -> String {
    let header = flate2::GzBuilder::new().mtime(0);
    let mut encoder = header.write(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(toml.as_bytes())
        .expect("gzip write failed");
    let compressed = encoder.finish().expect("gzip finish failed");

    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(&compressed)
}

/// Convenience: build TOML, compute hash, and encode in one call.
/// Returns (encoded_base64, sha256_hash).
pub fn compute_cc_init_data(app: &ConfidentialApp) -> (String, String) {
    let toml = build_toml(app);
    encode_and_hash_toml(&toml)
}

pub fn compute_cc_init_data_with_options(
    app: &ConfidentialApp,
    options: &CcInitDataOptions,
) -> (String, String) {
    let toml = build_toml_with_options(app, options);
    encode_and_hash_toml(&toml)
}

fn encode_and_hash_toml(toml: &str) -> (String, String) {
    let hash = sha256_hex(toml);
    let encoded = encode_cc_init_data(toml);
    (encoded, hash)
}

/// Verify that the rendered StatefulSet's `runtimeClassName` matches what
/// cc_init_data binds. Phase 11: deploy fails fast if the chain breaks.
/// The expected class is per-app: standard workloads keep the deployment
/// default, small-shape workloads resolve to the dedicated small class.
pub fn verify_runtime_class_binding(
    sts: &k8s_openapi::api::apps::v1::StatefulSet,
    app: &crate::types::ConfidentialApp,
) -> Result<(), String> {
    let expected = crate::manifest::shape::resolved_runtime_class(app);
    let actual = sts
        .spec
        .as_ref()
        .and_then(|s| s.template.spec.as_ref())
        .and_then(|p| p.runtime_class_name.as_deref());
    match actual {
        Some(name) if name == expected => Ok(()),
        Some(other) => Err(format!(
            "rendered Pod runtimeClassName is `{other}`, expected `{expected}`"
        )),
        None => Err("rendered Pod has no runtimeClassName".to_string()),
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::normalize_anchor_pem;

    #[test]
    fn normalization_unescapes_then_trims_on_every_path() {
        // The API render (env path) and the CLI render (installed path)
        // must hash identical bytes: an escaped bundle with a trailing
        // newline converges to the trimmed decoded form.
        assert_eq!(
            normalize_anchor_pem(
                "-----BEGIN CERTIFICATE-----\\nYQ==\\n-----END CERTIFICATE-----\\n"
            ),
            "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----"
        );
        assert_eq!(normalize_anchor_pem("  pem  "), "pem");
        // Escaped-newline-only bundles normalize to empty and are
        // preserved as present-but-empty: the guest rejects them
        // fail-closed instead of silently widening trust.
        assert_eq!(normalize_anchor_pem("\\n\\n"), "");
    }
}

#[cfg(test)]
mod seal_claim_tests {
    use super::{luks2_header_seal_claim, resolve_luks2_header_seal_claim};

    /// Pure precedence: the release-installed value always wins; the env
    /// fallback applies only when no release value is installed (release-
    /// less dev/test), and absence of both is the rollout-window default.
    #[test]
    fn resolve_prefers_the_release_value_over_environment() {
        assert_eq!(
            resolve_luks2_header_seal_claim(Some("required"), Some("adopt")),
            "required"
        );
        assert_eq!(
            resolve_luks2_header_seal_claim(Some("adopt"), Some("required")),
            "adopt"
        );
        assert_eq!(
            resolve_luks2_header_seal_claim(None, Some("required")),
            "required"
        );
        assert_eq!(resolve_luks2_header_seal_claim(None, None), "adopt");
        assert_eq!(
            resolve_luks2_header_seal_claim(None, Some("  ")),
            "adopt",
            "blank env values fall back to the default"
        );
        assert_eq!(
            resolve_luks2_header_seal_claim(None, Some(" required ")),
            "required",
            "env values are trimmed"
        );
    }

    /// The claim rendered into cc_init_data is always one of the two
    /// rollout values, even with a hostile environment.
    #[test]
    fn rendered_claim_is_always_a_valid_value() {
        let value = luks2_header_seal_claim();
        assert!(value == "adopt" || value == "required", "got {value}");
    }
}

#[cfg(test)]
mod spool_claim_tests {
    use super::{log_spool_storage_claim, resolve_log_spool_storage_claim};

    /// Pure precedence: the release-installed value always wins — including
    /// the empty unsupported sentinel, which must NOT fall through to the
    /// env/default (a pre-field release under a dev env must still render
    /// claim-less). The env fallback applies only when no release value is
    /// installed (release-less dev/test), and absence of both is the
    /// supported default.
    #[test]
    fn resolve_prefers_the_release_value_over_environment() {
        assert_eq!(
            resolve_log_spool_storage_claim(Some("state-bind-v1"), Some("")),
            "state-bind-v1"
        );
        assert_eq!(
            resolve_log_spool_storage_claim(Some(""), Some("state-bind-v1")),
            "",
            "the installed empty sentinel overrides the environment"
        );
        assert_eq!(
            resolve_log_spool_storage_claim(None, Some("state-bind-v1")),
            "state-bind-v1"
        );
        assert_eq!(resolve_log_spool_storage_claim(None, None), "state-bind-v1");
        assert_eq!(
            resolve_log_spool_storage_claim(None, Some("  ")),
            "state-bind-v1",
            "blank env values fall back to the default"
        );
        assert_eq!(
            resolve_log_spool_storage_claim(None, Some(" state-bind-v1 ")),
            "state-bind-v1",
            "env values are trimmed"
        );
    }

    /// The claim rendered into cc_init_data is always a known value, even
    /// with a hostile environment.
    #[test]
    fn rendered_claim_is_always_a_valid_value() {
        let value = log_spool_storage_claim();
        assert!(
            value.is_empty() || value == "state-bind-v1",
            "got {value:?}"
        );
    }
}

#[cfg(test)]
mod round19_tests {
    use super::push_toml_multiline_string;

    /// Byte-exactness invariant of the literal-block path (round-19 review
    /// P2): whatever the caller's final byte, parsing the emitted TOML must
    /// yield EXACTLY the input body — descriptor signatures commit to the
    /// sha256 of these bytes and enclava-init verifies that hash.
    #[test]
    fn multiline_literal_round_trips_with_and_without_final_newline() {
        for body in [
            "package enclava\n\ndefault allow := false\n",
            "package enclava\n\ndefault allow := false", // no final LF
            "x",                                         // single line, no LF
            "a\r\nb\r\n",                                // CRLF forces fallback
            "contains ''' delimiter",                    // forces fallback
        ] {
            let mut toml = String::new();
            push_toml_multiline_string(&mut toml, "\"policy.rego\"", body);
            let parsed: std::collections::BTreeMap<String, String> =
                toml::from_str(&toml).expect("emitted TOML must parse");
            assert_eq!(
                parsed.get("policy.rego").map(String::as_str),
                Some(body),
                "round-trip must be byte-exact for {body:?}; emitted: {toml:?}"
            );
        }
    }
}

#[cfg(test)]
mod contract_version_tests {
    use super::{
        CC_INIT_DATA_CONTRACT_VERSION, cc_init_data_contract_skew_message,
        cc_init_data_hash_mismatch_detail, require_compatible_cc_init_data_contract,
    };

    #[test]
    fn absent_platform_contract_does_not_brick_a_newer_cli() {
        require_compatible_cc_init_data_contract(None)
            .expect("an older platform that omits the field must stay deployable");
        require_compatible_cc_init_data_contract(Some(CC_INIT_DATA_CONTRACT_VERSION))
            .expect("matching contract");
    }

    #[test]
    fn skew_names_both_versions_and_which_side_to_move() {
        let older =
            require_compatible_cc_init_data_contract(Some(CC_INIT_DATA_CONTRACT_VERSION + 1))
                .expect_err("platform ahead of this CLI");
        assert!(
            older.contains(&CC_INIT_DATA_CONTRACT_VERSION.to_string()),
            "{older}"
        );
        assert!(
            older.contains(&(CC_INIT_DATA_CONTRACT_VERSION + 1).to_string()),
            "{older}"
        );
        assert!(
            older.contains("this CLI is older than the platform"),
            "{older}"
        );
        assert!(
            older.contains("upgrade this CLI from a trusted source"),
            "{older}"
        );

        let newer = cc_init_data_contract_skew_message(2, 1);
        assert!(
            newer.contains("this CLI is newer than the platform"),
            "{newer}"
        );
        assert!(newer.contains("wait for the platform rollout"), "{newer}");
    }

    #[test]
    fn hash_mismatch_detail_carries_both_hashes_and_the_contract() {
        let detail = cc_init_data_hash_mismatch_detail("aa", "bb");
        assert!(detail.starts_with("expected_cc_init_data_hash"), "{detail}");
        assert!(detail.contains("signed aa"), "{detail}");
        assert!(detail.contains("platform rendered bb"), "{detail}");
        assert!(
            detail.contains(&format!(
                "platform cc_init_data contract {CC_INIT_DATA_CONTRACT_VERSION}"
            )),
            "{detail}"
        );
        assert!(
            detail.contains("upgrade this CLI from a trusted source"),
            "{detail}"
        );
        assert!(detail.contains("wait for the platform rollout"), "{detail}");
    }
}
