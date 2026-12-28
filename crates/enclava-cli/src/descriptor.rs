//! Customer-signed deployment descriptor (Phase 7 — D10 / D11 rev14).
//!
//! Descriptor types and CE-v1 canonicalisation live in `enclava-common` so the
//! CLI signer, signing service, and in-TEE verifier share one byte layout.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
pub use enclava_common::descriptor::{
    Capabilities, DeploymentDescriptor, EnvVar, FirmwareMeasurement, Mount, OciRuntimeSpec, Port,
    Resources, SecurityContext, Sidecars, SignerIdentity, canonical_oci_spec_bytes,
    canonical_sidecar_map_bytes, canonical_signer_bytes, descriptor_canonical_bytes,
    descriptor_core_canonical_bytes, descriptor_core_hash,
};
use rand::Rng;
use rand::rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::keys::UserSigningKey;

#[derive(Debug, Clone)]
pub struct DeploymentDescriptorBuildInput {
    pub org_id: uuid::Uuid,
    pub org_slug: String,
    pub app_id: uuid::Uuid,
    pub app_name: String,
    pub deploy_id: uuid::Uuid,
    pub created_at: DateTime<Utc>,
    pub app_domain: String,
    pub tee_domain: String,
    pub custom_domains: Vec<String>,
    pub namespace: String,
    pub service_account: String,
    pub identity_hash: [u8; 32],
    pub image_ref: String,
    pub image_digest: String,
    pub signer_identity: SignerIdentity,
    pub oci_runtime_spec: OciRuntimeSpec,
    pub sidecars: Sidecars,
    pub api_signing_pubkey: String,
    pub independent_verification: bool,
    pub expected_firmware_measurement: [u8; 32],
    pub expected_runtime_class: String,
    pub kbs_resource_path: String,
    pub unlock_mode: String,
    pub policy_template_id: String,
    pub policy_template_sha256: [u8; 32],
    pub platform_release_version: String,
    pub expected_agent_policy_hash: [u8; 32],
    pub expected_cc_init_data_hash: [u8; 32],
    pub expected_kbs_policy_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct CapAppOciRuntimeSpecInput {
    pub container_name: String,
    pub port: u16,
    pub workload_command: Vec<String>,
    pub storage_paths: Vec<String>,
    pub workload_security_profile: enclava_engine::types::WorkloadSecurityProfile,
    pub cpu_limit: String,
    pub memory_limit: String,
}

pub const CAP_WAIT_EXEC_PATH: &str = "/enclava-tools/enclava-wait-exec";
pub const CAP_APP_SEED_PATH: &str = "/state/app/seed";
pub const CAP_APP_UID: u32 = 10001;
pub const CAP_APP_GID: u32 = 10001;
pub const CAP_APP_MEMORY_REQUEST: &str = "512Mi";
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

fn storage_subdir(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "-")
}

fn named_value(name: &str, value: &str) -> EnvVar {
    EnvVar {
        name: name.to_string(),
        value: value.to_string(),
    }
}

/// Build the customer descriptor OCI subset for CAP's current non-legacy app
/// container shape.
///
/// The API remains the source of truth for the final manifest. This helper
/// mirrors only deterministic fields available to the CLI today: wait-exec
/// wrapping, app container env, port, app UID/GID/security flags, fixed
/// resource requests, caller-supplied limits, and storage path destinations.
/// Exact parity for API-only fields such as persisted primary container
/// command/name/resource overrides needs API-side descriptor generation.
pub fn cap_app_oci_runtime_spec(input: CapAppOciRuntimeSpecInput) -> OciRuntimeSpec {
    let mut mounts = vec![Mount {
        source: "state-mount".to_string(),
        destination: "/state".to_string(),
        mount_type: "kubernetes-volume".to_string(),
        options: vec!["rw".to_string()],
    }];
    mounts.extend(input.storage_paths.iter().map(|path| Mount {
        source: format!("state-mount:{}", storage_subdir(path)),
        destination: path.clone(),
        mount_type: "kubernetes-volume-subpath".to_string(),
        options: vec!["rw".to_string()],
    }));

    let (capabilities, security_context) = match input.workload_security_profile {
        enclava_engine::types::WorkloadSecurityProfile::PlatformManagedSshRelay => (
            Capabilities {
                add: PLATFORM_MANAGED_SSH_RELAY_CAPS
                    .iter()
                    .map(|cap| (*cap).to_string())
                    .collect(),
                drop: vec!["ALL".to_string()],
            },
            SecurityContext {
                run_as_user: 0,
                run_as_group: 0,
                read_only_root_fs: true,
                allow_privilege_escalation: false,
                privileged: false,
            },
        ),
        enclava_engine::types::WorkloadSecurityProfile::RootfulSudo => (
            Capabilities {
                add: ROOTFUL_SUDO_CAPS
                    .iter()
                    .map(|cap| (*cap).to_string())
                    .collect(),
                drop: vec!["ALL".to_string()],
            },
            SecurityContext {
                run_as_user: 0,
                run_as_group: 0,
                read_only_root_fs: false,
                allow_privilege_escalation: true,
                privileged: false,
            },
        ),
        enclava_engine::types::WorkloadSecurityProfile::Restricted => (
            Capabilities {
                add: Vec::new(),
                drop: vec!["ALL".to_string()],
            },
            SecurityContext {
                run_as_user: CAP_APP_UID,
                run_as_group: CAP_APP_GID,
                read_only_root_fs: true,
                allow_privilege_escalation: false,
                privileged: false,
            },
        ),
    };

    OciRuntimeSpec {
        command: vec![CAP_WAIT_EXEC_PATH.to_string()],
        args: input.workload_command,
        env: vec![
            named_value("APP_SEED_PATH", CAP_APP_SEED_PATH),
            named_value("VOLUME_MOUNT_POINT", "/state"),
            named_value("ENCLAVA_CONTAINER_NAME", &input.container_name),
            named_value("ENCLAVA_STARTED_DIR", "/run/enclava/containers"),
            named_value("ENCLAVA_INIT_READY_FILE", "/run/enclava/init-ready"),
        ],
        ports: vec![Port {
            container_port: input.port.into(),
            protocol: "TCP".to_string(),
        }],
        mounts,
        capabilities,
        security_context,
        resources: Resources {
            requests: vec![
                named_value(
                    "cpu",
                    &enclava_engine::manifest::shape::app_cpu_request(&input.cpu_limit),
                ),
                named_value(
                    "memory",
                    &enclava_engine::manifest::shape::app_memory_request(&input.memory_limit),
                ),
            ],
            limits: vec![
                named_value("cpu", &input.cpu_limit),
                named_value("memory", &input.memory_limit),
            ],
        },
    }
}

#[derive(Debug, Error)]
pub enum DescriptorError {
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("home directory not available")]
    NoHome,
    #[error("hex: {0}")]
    Hex(#[from] hex::FromHexError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentDescriptorEnvelope {
    pub descriptor: DeploymentDescriptor,
    #[serde(with = "hex_sig")]
    pub signature: Signature,
    pub signing_key_id: String,
    #[serde(with = "hex_pubkey")]
    pub signing_pubkey: VerifyingKey,
}

mod hex_sig {
    use ed25519_dalek::Signature;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(sig: &Signature, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(sig.to_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(D::Error::custom)?;
        let arr: [u8; 64] = bytes
            .try_into()
            .map_err(|_| D::Error::custom("len != 64"))?;
        Ok(Signature::from_bytes(&arr))
    }
}

mod hex_pubkey {
    use ed25519_dalek::VerifyingKey;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(k: &VerifyingKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(k.to_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VerifyingKey, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(D::Error::custom)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| D::Error::custom("len != 32"))?;
        VerifyingKey::from_bytes(&arr).map_err(D::Error::custom)
    }
}

/// Locally trusted deployment expectation captured from the final signed
/// descriptor before its blobs are moved into a deploy request. CAP records
/// `deploy_id`, renders the final candidate, and validates
/// `expected_cc_init_data_hash` (revalidated again at apply), and the PaaS
/// forwards the descriptor unchanged while preserving the returned CAP
/// deployment id -- so a TEE whose verified SNP HOST_DATA equals the launch
/// hash is exactly this deployment's TEE. This is the only evidence that may
/// authorize attributing a terminal bootstrap diagnostic to the deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedDeploymentExpectation {
    pub deploy_id: String,
    pub expected_cc_init_data_hash: [u8; 32],
    pub expected_firmware_measurement: FirmwareMeasurement,
    /// When the descriptor was signed. The newest-first launch selection
    /// (`commands::ownership::org_signed_launch`) orders by this, and the
    /// per-app deploy high-water records it, so an older deployment of the
    /// same app cannot silently re-authorize a TEE after a newer deploy.
    pub created_at: DateTime<Utc>,
}

/// The newest deployment this machine signed for an app: the `deploy_id`
/// plus the descriptor's `created_at` (deploy ids are random UUIDs, so the
/// timestamp is the order). Recorded at deploy time and enforced by the
/// launch selection's high-water gate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeployHighWater {
    pub deploy_id: String,
    pub created_at: DateTime<Utc>,
}

impl TrustedDeploymentExpectation {
    /// The high-water mark this deployment establishes for its app.
    pub fn deploy_high_water(&self) -> DeployHighWater {
        DeployHighWater {
            deploy_id: self.deploy_id.clone(),
            created_at: self.created_at,
        }
    }
}

/// Capture the trusted deployment identity from the final signed descriptor.
pub fn trusted_deployment_expectation_from_descriptor(
    descriptor: &DeploymentDescriptor,
) -> TrustedDeploymentExpectation {
    TrustedDeploymentExpectation {
        deploy_id: descriptor.deploy_id.to_string(),
        expected_cc_init_data_hash: descriptor.expected_cc_init_data_hash,
        expected_firmware_measurement: descriptor.expected_firmware_measurement.clone(),
        created_at: descriptor.created_at,
    }
}

/// Recover the trusted deployment identity from a persisted descriptor blob
/// so a resumed template deploy can still bind a terminal bootstrap diagnostic
/// to the deployment it is waiting on.
pub fn trusted_deployment_expectation_from_descriptor_blob(
    blob: &str,
) -> Result<TrustedDeploymentExpectation, DescriptorError> {
    Ok(trusted_deployment_expectation_from_descriptor(
        &descriptor_from_blob(blob)?.descriptor,
    ))
}

/// Verify the signed deployments the platform API relayed for an app and
/// return the launch identity each one authorizes.
///
/// The API is not trusted here. `keyring` must be the org's current keyring,
/// already verified against the locally pinned org owner key
/// (`keyring::verify_relayed_keyring`). An entry counts only when its
/// descriptor names that org and this app and is signed by a member the
/// keyring allows to deploy today, which is the rule KBS admission applies:
/// a deployer the owner has removed authorizes nothing, and an owner
/// rotation that keeps a deployer keeps that deployer's deployments. Entries
/// that fail are dropped, so a caller that gets an empty list has no
/// deployment to bind a TEE to and must not send a secret.
/// cap#466 D4: the app comparison folds BOTH sides' case (never the org
/// id): the typed `--app` name may differ in case from the lowercase name
/// the platform recorded and the descriptor signed for, and a case fold is
/// not a trust reduction (the org id and the deployer signatures are the
/// binding). Defend here as well as at the command entry, so no caller can
/// reach this comparison with a raw name and drop an org-signed deployment
/// over casing alone.
pub fn verify_signed_deployments(
    signed: &[crate::api_types::SignedDeployment],
    keyring: &crate::keyring::OrgKeyring,
    app_name: &str,
) -> Vec<TrustedDeploymentExpectation> {
    signed
        .iter()
        .filter_map(|entry| verify_signed_deployment(entry, keyring, app_name))
        .collect()
}

fn verify_signed_deployment(
    entry: &crate::api_types::SignedDeployment,
    keyring: &crate::keyring::OrgKeyring,
    app_name: &str,
) -> Option<TrustedDeploymentExpectation> {
    let descriptor: DeploymentDescriptor =
        serde_json::from_value(entry.descriptor_payload.clone()).ok()?;
    // cap#466 D4: case-folded app comparison; the org id stays exact (see
    // the note on `verify_signed_deployments`).
    if descriptor.org_id != keyring.org_id || !descriptor.app_name.eq_ignore_ascii_case(app_name) {
        return None;
    }
    let signature: [u8; 64] = hex::decode(&entry.descriptor_signature)
        .ok()?
        .try_into()
        .ok()?;
    let signature = Signature::from_bytes(&signature);
    let descriptor_bytes = descriptor_canonical_bytes(&descriptor);
    keyring
        .members
        .iter()
        .filter(|member| crate::keyring::member_allows_deploy(keyring, &member.pubkey))
        .any(|member| member.pubkey.verify(&descriptor_bytes, &signature).is_ok())
        .then(|| trusted_deployment_expectation_from_descriptor(&descriptor))
}

/// Unlock mode baked into the signed descriptor. A resumed template deploy
/// must follow this, not a catalog row fetched on the retry.
pub fn unlock_mode_from_descriptor_blob(blob: &str) -> Result<String, DescriptorError> {
    Ok(descriptor_from_blob(blob)?.descriptor.unlock_mode)
}

pub fn custom_domains_from_descriptor_blob(blob: &str) -> Result<Vec<String>, DescriptorError> {
    Ok(descriptor_from_blob(blob)?.descriptor.custom_domains)
}

fn descriptor_from_blob(blob: &str) -> Result<DeploymentDescriptorEnvelope, DescriptorError> {
    Ok(serde_json::from_str(blob)?)
}

pub fn sign(
    deployer: &UserSigningKey,
    descriptor: DeploymentDescriptor,
    signing_key_id: String,
) -> DeploymentDescriptorEnvelope {
    let bytes = descriptor_canonical_bytes(&descriptor);
    let signature = deployer.sign(&bytes);
    DeploymentDescriptorEnvelope {
        descriptor,
        signature,
        signing_key_id,
        signing_pubkey: deployer.public,
    }
}

pub fn build_descriptor(input: DeploymentDescriptorBuildInput) -> DeploymentDescriptor {
    let mut nonce = [0u8; 32];
    rng().fill_bytes(&mut nonce);
    DeploymentDescriptor {
        pod_supplemental_groups: None,
        schema_version: "v1".to_string(),
        org_id: input.org_id,
        org_slug: input.org_slug,
        app_id: input.app_id,
        app_name: input.app_name,
        deploy_id: input.deploy_id,
        created_at: input.created_at,
        nonce,
        app_domain: input.app_domain,
        tee_domain: input.tee_domain,
        custom_domains: input.custom_domains,
        namespace: input.namespace,
        service_account: input.service_account,
        identity_hash: input.identity_hash,
        image_ref: input.image_ref,
        image_digest: input.image_digest,
        signer_identity: input.signer_identity,
        oci_runtime_spec: input.oci_runtime_spec,
        sidecars: input.sidecars,
        api_signing_pubkey: input.api_signing_pubkey,
        independent_verification: input.independent_verification,
        expected_firmware_measurement: input.expected_firmware_measurement.into(),
        expected_runtime_class: input.expected_runtime_class,
        kbs_resource_path: input.kbs_resource_path,
        unlock_mode: input.unlock_mode,
        policy_template_id: input.policy_template_id,
        policy_template_sha256: input.policy_template_sha256,
        platform_release_version: input.platform_release_version,
        expected_agent_policy_hash: input.expected_agent_policy_hash,
        expected_cc_init_data_hash: input.expected_cc_init_data_hash,
        expected_kbs_policy_hash: input.expected_kbs_policy_hash,
    }
}

pub fn verify<'e>(
    envelope: &'e DeploymentDescriptorEnvelope,
    expected_pubkey: &VerifyingKey,
) -> Result<&'e DeploymentDescriptor, DescriptorError> {
    if envelope.signing_pubkey.to_bytes() != expected_pubkey.to_bytes() {
        return Err(DescriptorError::Verify(
            "signing pubkey mismatch".to_string(),
        ));
    }
    let bytes = descriptor_canonical_bytes(&envelope.descriptor);
    expected_pubkey
        .verify(&bytes, &envelope.signature)
        .map_err(|e| DescriptorError::Verify(e.to_string()))?;
    Ok(&envelope.descriptor)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    pub(crate) fn fixed_descriptor() -> DeploymentDescriptor {
        DeploymentDescriptor {
            pod_supplemental_groups: None,
            schema_version: "v1".to_string(),
            org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            org_slug: "abcd1234".to_string(),
            app_id: Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
            app_name: "demo".to_string(),
            deploy_id: Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
            created_at: Utc.with_ymd_and_hms(2026, 4, 1, 12, 0, 0).unwrap(),
            nonce: [7; 32],
            app_domain: "demo.abcd1234.enclava.dev".to_string(),
            tee_domain: "demo.abcd1234.tee.enclava.dev".to_string(),
            custom_domains: vec!["app.example.com".to_string()],
            namespace: "cap-abcd1234-demo".to_string(),
            service_account: "cap-demo-sa".to_string(),
            identity_hash: [9; 32],
            image_ref: "ghcr.io/enclava-labs/demo@sha256:aaaa".to_string(),
            image_digest: "sha256:aaaa".to_string(),
            signer_identity: SignerIdentity {
                subject: "https://github.com/x/y/.github/workflows/build.yml".to_string(),
                issuer: "https://token.actions.githubusercontent.com".to_string(),
            },
            oci_runtime_spec: OciRuntimeSpec {
                command: vec!["/app".to_string()],
                args: vec!["--serve".to_string()],
                env: vec![
                    EnvVar {
                        name: "B".to_string(),
                        value: "2".to_string(),
                    },
                    EnvVar {
                        name: "A".to_string(),
                        value: "1".to_string(),
                    },
                ],
                ports: vec![Port {
                    container_port: 3000,
                    protocol: "TCP".to_string(),
                }],
                mounts: vec![],
                capabilities: Capabilities::default(),
                security_context: SecurityContext::default(),
                resources: Resources::default(),
            },
            sidecars: Sidecars {
                attestation_proxy_digest: "sha256:1111".to_string(),
                caddy_digest: "sha256:2222".to_string(),
            },
            api_signing_pubkey: "test-api-signing-pubkey".to_string(),
            independent_verification: false,
            expected_firmware_measurement: [3; 32].into(),
            expected_runtime_class: "kata-qemu-snp".to_string(),
            kbs_resource_path: "default/cap-abcd1234-demo-tls-owner".to_string(),
            unlock_mode: "password".to_string(),
            policy_template_id: "kbs-release-policy-v3".to_string(),
            policy_template_sha256: [4; 32],
            platform_release_version: "platform-2026.04".to_string(),
            expected_agent_policy_hash: [7; 32],
            expected_cc_init_data_hash: [5; 32],
            expected_kbs_policy_hash: [6; 32],
        }
    }

    #[test]
    fn trusted_expectation_mirrors_the_signed_descriptor() {
        let descriptor = fixed_descriptor();
        let expectation = trusted_deployment_expectation_from_descriptor(&descriptor);
        assert_eq!(expectation.deploy_id, descriptor.deploy_id.to_string());
        assert_eq!(
            expectation.expected_cc_init_data_hash,
            descriptor.expected_cc_init_data_hash
        );
        assert_eq!(
            expectation.expected_firmware_measurement,
            descriptor.expected_firmware_measurement
        );
    }

    fn org_keyring(
        org_id: Uuid,
        version: u64,
        members: &[(&UserSigningKey, crate::keyring::Role)],
    ) -> crate::keyring::OrgKeyring {
        let at = Utc.with_ymd_and_hms(2026, 4, 1, 12, 0, 0).unwrap();
        crate::keyring::OrgKeyring {
            org_id,
            version,
            members: members
                .iter()
                .map(|(key, role)| crate::keyring::Member {
                    user_id: key.user_id,
                    pubkey: key.public,
                    role: role.clone(),
                    added_at: at,
                })
                .collect(),
            updated_at: at,
        }
    }

    /// The relayed form of one deployment as `deployer` signed it.
    fn relayed_deployment(
        deployer: &UserSigningKey,
        descriptor: DeploymentDescriptor,
    ) -> crate::api_types::SignedDeployment {
        let envelope = sign(deployer, descriptor, format!("cli:{}", deployer.user_id));
        crate::api_types::SignedDeployment {
            descriptor_payload: serde_json::to_value(&envelope.descriptor).unwrap(),
            descriptor_signature: hex::encode(envelope.signature.to_bytes()),
        }
    }

    #[test]
    fn signed_deployment_verifies_only_for_the_keyrings_org_and_the_named_app() {
        use crate::keyring::Role;
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        let descriptor = fixed_descriptor();
        let org_id = descriptor.org_id;
        let keyring = org_keyring(
            org_id,
            1,
            &[(&owner, Role::Owner), (&deployer, Role::Deployer)],
        );
        let relayed = relayed_deployment(&deployer, descriptor.clone());

        assert_eq!(
            verify_signed_deployments(std::slice::from_ref(&relayed), &keyring, "demo"),
            vec![trusted_deployment_expectation_from_descriptor(&descriptor)]
        );
        // Another app, or another org's keyring listing the same deployer, is
        // not this app's deployment.
        assert!(
            verify_signed_deployments(std::slice::from_ref(&relayed), &keyring, "other").is_empty()
        );
        let other_org = org_keyring(
            Uuid::new_v4(),
            1,
            &[(&owner, Role::Owner), (&deployer, Role::Deployer)],
        );
        assert!(
            verify_signed_deployments(std::slice::from_ref(&relayed), &other_org, "demo")
                .is_empty()
        );
    }

    /// cap#466 D6(e): the status path binds a mixed-case `--app` to the
    /// lowercase name the descriptor was signed for (a case fold is not a
    /// trust reduction), and an org mismatch is still refused under any
    /// casing. RED before the fix: the mixed-case name matched nothing
    /// (left [] / right [expectation]).
    #[test]
    fn a_mixed_case_app_name_binds_and_an_org_mismatch_still_refuses() {
        use crate::keyring::Role;
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        let descriptor = fixed_descriptor();
        let org_id = descriptor.org_id;
        let keyring = org_keyring(
            org_id,
            1,
            &[(&owner, Role::Owner), (&deployer, Role::Deployer)],
        );
        let relayed = relayed_deployment(&deployer, descriptor.clone());

        // The typed name's casing differs from the lowercase name the
        // platform recorded and the descriptor signed for: it must still
        // bind (QA symptom: "no deployment for Cd466S5Path ... (1 offered)").
        assert_eq!(
            verify_signed_deployments(std::slice::from_ref(&relayed), &keyring, "DeMo"),
            vec![trusted_deployment_expectation_from_descriptor(&descriptor)],
            "a mixed-case --app binds the descriptor's lowercase name (left/right)"
        );

        // The org id comparison is NEVER folded: a descriptor from another
        // org stays refused under the same mixed-case name.
        let mut other_org = keyring.clone();
        other_org.org_id = Uuid::new_v4();
        assert!(
            verify_signed_deployments(std::slice::from_ref(&relayed), &other_org, "DeMo")
                .is_empty(),
            "an org mismatch is still refused under any casing"
        );
        // And the app name is still a real comparison: another app is not
        // this app even when the case would fold together.
        assert!(
            verify_signed_deployments(std::slice::from_ref(&relayed), &keyring, "deux").is_empty()
        );
    }

    #[test]
    fn signed_deployment_follows_the_current_keyring_membership() {
        use crate::keyring::Role;
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        let descriptor = fixed_descriptor();
        let org_id = descriptor.org_id;
        let relayed = relayed_deployment(&deployer, descriptor.clone());
        let verified = |keyring: &crate::keyring::OrgKeyring| {
            verify_signed_deployments(std::slice::from_ref(&relayed), keyring, "demo")
        };

        // An owner rotation that keeps the deployer keeps the deployment.
        let new_owner = UserSigningKey::generate(Uuid::new_v4());
        let rotated = org_keyring(
            org_id,
            2,
            &[(&new_owner, Role::Owner), (&deployer, Role::Deployer)],
        );
        assert_eq!(
            verified(&rotated),
            vec![trusted_deployment_expectation_from_descriptor(&descriptor)]
        );

        // A deployer the owner removed authorizes nothing, however valid
        // the old signature is.
        let removed = org_keyring(org_id, 3, &[(&new_owner, Role::Owner)]);
        assert!(verified(&removed).is_empty());
    }

    #[test]
    fn signed_deployment_rejects_tampering_and_unlisted_signers() {
        use crate::keyring::Role;
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        let descriptor = fixed_descriptor();
        let keyring = org_keyring(
            descriptor.org_id,
            1,
            &[(&owner, Role::Owner), (&deployer, Role::Deployer)],
        );

        // Swapping the launch hash after signing must not yield an
        // expectation for the attacker's TEE.
        let mut relaunched = relayed_deployment(&deployer, descriptor.clone());
        relaunched.descriptor_payload["expected_cc_init_data_hash"] =
            serde_json::Value::String(hex::encode([0xee; 32]));
        assert!(
            verify_signed_deployments(std::slice::from_ref(&relaunched), &keyring, "demo")
                .is_empty()
        );

        // A descriptor signed by a key the keyring does not list is not an
        // org deployment.
        let outsider = UserSigningKey::generate(Uuid::new_v4());
        let outsider_signed = relayed_deployment(&outsider, descriptor);
        assert!(
            verify_signed_deployments(std::slice::from_ref(&outsider_signed), &keyring, "demo")
                .is_empty()
        );

        // One bad entry does not hide a good one.
        let good = relayed_deployment(&deployer, fixed_descriptor());
        assert_eq!(
            verify_signed_deployments(&[relaunched, good], &keyring, "demo").len(),
            1
        );
    }

    #[test]
    fn signing_round_trips() {
        let key = UserSigningKey::generate(Uuid::new_v4());
        let env = sign(&key, fixed_descriptor(), "key-1".to_string());
        verify(&env, &key.public).unwrap();
    }

    #[test]
    fn descriptor_core_excludes_chain_anchors() {
        let mut d = fixed_descriptor();
        let h1 = descriptor_core_hash(&d);
        d.expected_agent_policy_hash = [0xEE; 32];
        d.expected_cc_init_data_hash = [0xFF; 32];
        d.expected_kbs_policy_hash = [0xFE; 32];
        let h2 = descriptor_core_hash(&d);
        assert_eq!(h1, h2, "core hash must NOT include expected_*_hash fields");
    }

    #[test]
    fn descriptor_measurement_reader_accepts_legacy_and_full_values() {
        let descriptor = fixed_descriptor();
        let mut value = serde_json::to_value(&descriptor).unwrap();
        value["expected_firmware_measurement"] = serde_json::Value::String("03".repeat(32));
        let legacy: DeploymentDescriptor = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            legacy.expected_firmware_measurement,
            FirmwareMeasurement::Legacy([3; 32])
        );

        value["expected_firmware_measurement"] = serde_json::Value::String("03".repeat(48));
        let full: DeploymentDescriptor = serde_json::from_value(value).unwrap();
        assert_eq!(
            full.expected_firmware_measurement,
            FirmwareMeasurement::Full([3; 48])
        );
    }

    #[test]
    fn descriptor_v2_canonical_bytes_bind_all_measurement_bytes() {
        let mut original = fixed_descriptor();
        original.schema_version = "v2".into();
        original.expected_firmware_measurement = [3; 48].into();
        let mut changed = original.clone();
        changed.expected_firmware_measurement = [4; 48].into();
        assert_ne!(
            descriptor_canonical_bytes(&original),
            descriptor_canonical_bytes(&changed)
        );
    }

    #[test]
    fn canonical_bytes_include_image_ref() {
        let mut d_a = fixed_descriptor();
        let mut d_b = d_a.clone();
        d_b.image_ref = "ghcr.io/enclava-labs/other@sha256:aaaa".to_string();

        assert_ne!(
            descriptor_core_canonical_bytes(&d_a),
            descriptor_core_canonical_bytes(&d_b),
            "core bytes must bind the full digest-pinned image reference"
        );
        assert_ne!(
            descriptor_canonical_bytes(&d_a),
            descriptor_canonical_bytes(&d_b),
            "signed bytes must bind the full digest-pinned image reference"
        );

        d_a.image_ref = d_b.image_ref.clone();
        assert_eq!(
            descriptor_core_canonical_bytes(&d_a),
            descriptor_core_canonical_bytes(&d_b)
        );
        assert_eq!(
            descriptor_canonical_bytes(&d_a),
            descriptor_canonical_bytes(&d_b)
        );
    }

    #[test]
    fn full_signature_changes_when_chain_anchor_changes() {
        let mut d_a = fixed_descriptor();
        let mut d_b = d_a.clone();
        d_b.expected_agent_policy_hash = [0xEE; 32];
        assert_ne!(
            descriptor_canonical_bytes(&d_a),
            descriptor_canonical_bytes(&d_b)
        );
        d_a.expected_agent_policy_hash = [0xEE; 32];
        assert_eq!(
            descriptor_canonical_bytes(&d_a),
            descriptor_canonical_bytes(&d_b)
        );
        d_b.expected_cc_init_data_hash = [0xFF; 32];
        assert_ne!(
            descriptor_canonical_bytes(&d_a),
            descriptor_canonical_bytes(&d_b)
        );
        d_a.expected_cc_init_data_hash = [0xFF; 32];
        assert_eq!(
            descriptor_canonical_bytes(&d_a),
            descriptor_canonical_bytes(&d_b)
        );
    }

    #[test]
    fn env_canonicalization_is_name_sorted() {
        let oci_a = OciRuntimeSpec {
            command: vec![],
            args: vec![],
            env: vec![
                EnvVar {
                    name: "B".into(),
                    value: "2".into(),
                },
                EnvVar {
                    name: "A".into(),
                    value: "1".into(),
                },
            ],
            ports: vec![],
            mounts: vec![],
            capabilities: Capabilities::default(),
            security_context: SecurityContext::default(),
            resources: Resources::default(),
        };
        let oci_b = OciRuntimeSpec {
            command: vec![],
            args: vec![],
            env: vec![
                EnvVar {
                    name: "A".into(),
                    value: "1".into(),
                },
                EnvVar {
                    name: "B".into(),
                    value: "2".into(),
                },
            ],
            ports: vec![],
            mounts: vec![],
            capabilities: Capabilities::default(),
            security_context: SecurityContext::default(),
            resources: Resources::default(),
        };
        assert_eq!(
            canonical_oci_spec_bytes(&oci_a),
            canonical_oci_spec_bytes(&oci_b),
            "env must canonicalize regardless of input order"
        );
    }

    #[test]
    fn json_round_trip_preserves_canonical_hash() {
        let d = fixed_descriptor();
        let h1 = descriptor_core_hash(&d);
        let json = serde_json::to_string(&d).unwrap();
        let d2: DeploymentDescriptor = serde_json::from_str(&json).unwrap();
        let h2 = descriptor_core_hash(&d2);
        assert_eq!(h1, h2);
    }
}
