use super::*;
use ed25519_dalek::{Signer, SigningKey};
use enclava_common::descriptor::{
    Capabilities, EnvVar, Mount, OciRuntimeSpec, Port, Resources, SecurityContext, Sidecars,
    SignerIdentity,
};
use enclava_common::image::ImageRef;
use enclava_common::types::{Durability, ResourceLimits, UnlockMode};
use enclava_engine::types::{
    AttestationConfig, BindMount, ConfidentialApp, Container, DomainSpec, StorageSpec, VolumeSpec,
    WorkloadArtifactBinding, WorkloadSecurityProfile,
};

#[test]
fn signing_service_timeout_defaults_to_genpolicy_friendly_value() {
    assert_eq!(
        parse_signing_service_timeout(None).unwrap(),
        Duration::from_secs(DEFAULT_SIGNING_SERVICE_TIMEOUT_SECONDS)
    );
    assert_eq!(
        parse_signing_service_timeout(Some("180".to_string())).unwrap(),
        Duration::from_secs(180)
    );
}

#[test]
fn signing_service_timeout_rejects_invalid_values() {
    assert!(matches!(
        parse_signing_service_timeout(Some("0".to_string())).unwrap_err(),
        SigningServiceError::InvalidTimeout(_)
    ));
    assert!(matches!(
        parse_signing_service_timeout(Some("abc".to_string())).unwrap_err(),
        SigningServiceError::InvalidTimeout(_)
    ));
}

fn descriptor() -> DeploymentDescriptor {
    DeploymentDescriptor {
        pod_supplemental_groups: None,
            schema_version: "v1".to_string(),
            org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            org_slug: "abcd1234".to_string(),
            app_id: Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
            app_name: "demo".to_string(),
            deploy_id: Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
            created_at: "2026-04-01T00:00:00Z".parse().unwrap(),
            nonce: [1; 32],
            app_domain: "demo.abcd1234.enclava.dev".to_string(),
            tee_domain: "demo.abcd1234.tee.enclava.dev".to_string(),
            custom_domains: vec![],
            namespace: "cap-abcd1234-demo".to_string(),
            service_account: "cap-demo-sa".to_string(),
            identity_hash: [2; 32],
            image_ref:
                "ghcr.io/enclava-labs/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            signer_identity: SignerIdentity {
                subject:
                    "https://github.com/example/repo/.github/workflows/deploy.yml@refs/heads/main"
                        .to_string(),
                issuer: "https://token.actions.githubusercontent.com".to_string(),
            },
            oci_runtime_spec: OciRuntimeSpec {
                command: vec![ENCLAVA_WAIT_EXEC_PATH.to_string()],
                args: vec!["/usr/local/bin/app".to_string()],
                env: vec![EnvVar {
                    name: "RUST_LOG".to_string(),
                    value: "info".to_string(),
                }],
                ports: vec![Port {
                    container_port: 3000,
                    protocol: "TCP".to_string(),
                }],
                mounts: vec![Mount {
                    source: "/data/app".to_string(),
                    destination: "/app/data".to_string(),
                    mount_type: "bind".to_string(),
                    options: vec!["rw".to_string()],
                }],
                capabilities: Capabilities::default(),
                security_context: SecurityContext::default(),
                resources: Resources::default(),
            },
            sidecars: Sidecars {
                attestation_proxy_digest:
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                        .to_string(),
                caddy_digest:
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_string(),
            },
            api_signing_pubkey: "test-api-signing-pubkey".to_string(),
            independent_verification: true,
            expected_firmware_measurement: [3; 32].into(),
            expected_runtime_class: "kata-qemu-snp".to_string(),
            kbs_resource_path: "default/cap-abcd1234-demo-demo-owner/seed-encrypted".to_string(),
            unlock_mode: "password".to_string(),
            policy_template_id: "enclava-kbs-policy-v1".to_string(),
            policy_template_sha256: [4; 32],
            platform_release_version: "cap-test".to_string(),
            expected_agent_policy_hash: Sha256::digest(
                b"package agent_policy\n\ndefault CreateContainerRequest := true\n",
            )
            .into(),
            expected_cc_init_data_hash: [5; 32],
            expected_kbs_policy_hash: Sha256::digest(b"package policy\n\ndefault allow := false\n")
                .into(),
        }
}

/// Platform binding matching the fixture descriptor: the sidecar digests and
/// runtime class this fake platform runs, mirroring how a real API instance
/// derives them from its attestation config and platform release.
fn platform_binding() -> DescriptorPlatformBinding {
    DescriptorPlatformBinding {
        platform_release_version: Some("cap-test".to_string()),
        policy_template_id: Some("enclava-kbs-policy-v1".to_string()),
        policy_template_sha256: Some([4; 32]),
        expected_firmware_measurement: Some([3; 32]),
        expected_runtime_class: Some("kata-qemu-snp".to_string()),
        attestation_proxy_digest: Some(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        ),
        caddy_digest: Some(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".to_string(),
        ),
        cpu_limit: None,
        large_vm_approved: false,
    }
}

fn signing_artifacts(descriptor: DeploymentDescriptor) -> DeploymentSigningArtifacts {
    DeploymentSigningArtifacts {
        customer_descriptor_blob: "{}".to_string(),
        org_keyring_blob: "{}".to_string(),
        org_keyring_envelope: serde_json::json!({
            "keyring": {
                "org_id": "11111111-1111-1111-1111-111111111111",
                "version": 1,
                "members": [],
                "updated_at": "2026-04-01T00:00:00Z"
            },
            "signature": "cc".repeat(64),
            "signing_pubkey": "dd".repeat(32)
        }),
        descriptor_core_hash: descriptor_core_hash(&descriptor),
        descriptor,
        descriptor_signature: [0xaa; 64],
        descriptor_signing_key_id: "deployer-key-1".to_string(),
        descriptor_signing_pubkey: [0xbb; 32],
        org_keyring: OrgKeyring {
            org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            version: 1,
            members: vec![],
            updated_at: "2026-04-01T00:00:00Z".parse().unwrap(),
        },
        org_keyring_signature: [0xcc; 64],
        org_keyring_signing_pubkey: [0xdd; 32],
        org_keyring_fingerprint: [0xdd; 32],
    }
}

fn api_app_for_descriptor(
    descriptor: &DeploymentDescriptor,
    unlock_mode: crate::models::UnlockMode,
) -> App {
    App {
        health_check: None,
        id: descriptor.app_id,
        org_id: descriptor.org_id,
        name: descriptor.app_name.clone(),
        namespace: descriptor.namespace.clone(),
        instance_id: "demo-instance".to_string(),
        tenant_id: descriptor.org_slug.clone(),
        service_account: descriptor.service_account.clone(),
        bootstrap_owner_pubkey_hash: "aa".repeat(32),
        tenant_instance_identity_hash: hex::encode(descriptor.identity_hash),
        unlock_mode,
        domain: descriptor.app_domain.clone(),
        tee_domain: Some(descriptor.tee_domain.clone()),
        custom_domain: None,
        status: crate::models::AppStatus::Creating,
        signer_identity_subject: Some(descriptor.signer_identity.subject.clone()),
        signer_identity_issuer: Some(descriptor.signer_identity.issuer.clone()),
        signer_identity_set_at: Some("2026-04-01T00:00:00Z".parse().unwrap()),
        signer_rotation_generation: 1,
        source_provider: None,
        source_repository: None,
        egress_allowlist: sqlx::types::Json(Vec::new()),
        egress_mode: "restricted".to_string(),
        created_at: "2026-04-01T00:00:00Z".parse().unwrap(),
        updated_at: "2026-04-01T00:00:00Z".parse().unwrap(),
    }
}

fn signed_policy_artifact(
    artifacts: &DeploymentSigningArtifacts,
    signing_key: &SigningKey,
) -> SignedPolicyArtifact {
    signed_policy_artifact_with(
        artifacts,
        signing_key,
        "package agent_policy\n\ndefault CreateContainerRequest := true\n".to_string(),
    )
}

fn signed_policy_artifact_with(
    artifacts: &DeploymentSigningArtifacts,
    signing_key: &SigningKey,
    agent_policy_text: String,
) -> SignedPolicyArtifact {
    let rego_text = "package policy\n\ndefault allow := false\n".to_string();
    let rego_hash: [u8; 32] = Sha256::digest(rego_text.as_bytes()).into();
    let agent_policy_hash: [u8; 32] = Sha256::digest(agent_policy_text.as_bytes()).into();
    let metadata = PolicyMetadata {
        app_id: artifacts.descriptor.app_id.to_string(),
        deploy_id: artifacts.descriptor.deploy_id.to_string(),
        descriptor_core_hash: hex::encode(artifacts.descriptor_core_hash),
        descriptor_signing_pubkey: hex::encode(artifacts.descriptor_signing_pubkey),
        platform_release_version: artifacts.descriptor.platform_release_version.clone(),
        policy_template_id: artifacts.descriptor.policy_template_id.clone(),
        policy_template_sha256: hex::encode(artifacts.descriptor.policy_template_sha256),
        agent_policy_sha256: hex::encode(agent_policy_hash),
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
        signed_at: "2026-04-01T12:30:00+00:00".to_string(),
        key_id: "policy-test-key-v1".to_string(),
    };
    let signing_input = policy_artifact_signing_input(&metadata, &rego_hash).unwrap();
    let signature = signing_key.sign(&signing_input);
    SignedPolicyArtifact {
        metadata,
        rego_text,
        rego_sha256: hex::encode(rego_hash),
        agent_policy_text,
        agent_policy_sha256: hex::encode(agent_policy_hash),
        signature: hex::encode(signature.to_bytes()),
        verify_pubkey_b64: B64.encode(signing_key.verifying_key().to_bytes()),
        org_keyring: None,
    }
}

fn agent_policy_response_for(artifact: &SignedPolicyArtifact) -> AgentPolicyResponse {
    AgentPolicyResponse {
        pod_supplemental_groups: None,
        agent_policy_text: artifact.agent_policy_text.clone(),
        agent_policy_sha256: artifact.agent_policy_sha256.clone(),
        genpolicy_version_pin: artifact.metadata.genpolicy_version_pin.clone(),
        log_encryption: None,
    }
}

#[test]
fn decodes_descriptor_and_keyring_blobs() {
    // #128: decode verifies the customer signatures, so both envelopes are
    // signed with real keys (descriptor: deployer key, keyring: owner key).
    let deployer_key = SigningKey::from_bytes(&[0xbb; 32]);
    let owner_key = SigningKey::from_bytes(&[0xdd; 32]);
    let descriptor = descriptor();
    let descriptor_blob = serde_json::json!({
        "descriptor": descriptor,
        "signature": hex::encode(
            deployer_key
                .sign(&enclava_common::descriptor::descriptor_canonical_bytes(&descriptor))
                .to_bytes()
        ),
        "signing_key_id": "deployer-key-1",
        "signing_pubkey": hex::encode(deployer_key.verifying_key().to_bytes()),
    })
    .to_string();
    let keyring = OrgKeyring {
        org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        version: 1,
        members: vec![
            TestKeyringMember {
                user_id: Uuid::parse_str("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap(),
                pubkey: deployer_key.verifying_key().to_bytes(),
                role: KeyringRole::Deployer,
                added_at: "2026-04-01T00:00:00Z".parse().unwrap(),
            },
            TestKeyringMember {
                user_id: Uuid::parse_str("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap(),
                pubkey: owner_key.verifying_key().to_bytes(),
                role: KeyringRole::Owner,
                added_at: "2026-04-01T00:00:00Z".parse().unwrap(),
            },
        ],
        updated_at: "2026-04-01T00:00:00Z".parse().unwrap(),
    };
    let keyring_blob = serde_json::json!({
        "keyring": keyring,
        "signature": hex::encode(
            owner_key
                .sign(&canonical_keyring_bytes(&keyring))
                .to_bytes()
        ),
        "signing_pubkey": hex::encode(owner_key.verifying_key().to_bytes()),
    })
    .to_string();

    let decoded = decode_optional_blobs(Some(descriptor_blob), Some(keyring_blob))
        .unwrap()
        .unwrap();
    assert_eq!(
        decoded.descriptor_core_hash,
        descriptor_core_hash(&decoded.descriptor)
    );
    assert_eq!(
        decoded.descriptor_signing_pubkey,
        deployer_key.verifying_key().to_bytes()
    );
    assert_ne!(decoded.org_keyring_fingerprint, [0; 32]);
}

#[test]
fn rejects_descriptor_unlock_mode_that_does_not_match_app() {
    let mut descriptor = descriptor();
    descriptor.unlock_mode = "auto".to_string();
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let err = artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();

    assert!(matches!(err, SigningServiceError::Mismatch(field) if field == "unlock_mode"));
}

#[test]
fn rejects_descriptor_for_different_api_signing_key() {
    let descriptor = descriptor();
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let err = artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            "other-api-signing-pubkey",
            &platform_binding(),
        )
        .unwrap_err();

    assert!(matches!(err, SigningServiceError::Mismatch(field) if field == "api_signing_pubkey"));
}

#[test]
fn rejects_descriptor_without_independent_verification_contract() {
    let mut descriptor = descriptor();
    descriptor.independent_verification = false;
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let err = artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();

    assert!(
        matches!(err, SigningServiceError::Mismatch(field) if field == "independent_verification")
    );
}

#[test]
fn rejects_descriptor_for_different_app_signer_and_image() {
    let descriptor = descriptor();
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let mut different_app = descriptor.clone();
    different_app.app_id = Uuid::new_v4();
    let err = signing_artifacts(different_app)
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();
    assert!(matches!(err, SigningServiceError::Mismatch(field) if field == "app_id"));

    let mut different_signer = descriptor.clone();
    different_signer.signer_identity.subject = "https://example.test/attacker".to_string();
    let err = signing_artifacts(different_signer)
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Mismatch(field) if field == "signer_identity.subject")
    );

    let err = signing_artifacts(descriptor.clone())
        .validate_deployment_inputs(
            &app,
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();
    assert!(matches!(err, SigningServiceError::Mismatch(field) if field == "image_digest"));
}

#[test]
fn rejects_descriptor_without_workload_command() {
    let mut descriptor = descriptor();
    descriptor.oci_runtime_spec.args.clear();
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let err = artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();

    assert!(
        matches!(err, SigningServiceError::Mismatch(field) if field == "oci_runtime_spec.args")
    );
}

#[test]
fn accepts_descriptor_matching_platform_binding() {
    let descriptor = descriptor();
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .expect("descriptor matching the app row and platform binding validates");
}

#[test]
fn rejects_descriptor_platform_fields_not_matching_platform_runtime() {
    let base = descriptor();
    let app = api_app_for_descriptor(&base, crate::models::UnlockMode::Password);
    type DescriptorMutation = Box<dyn Fn(&mut DeploymentDescriptor)>;
    let cases: Vec<(&'static str, DescriptorMutation)> = vec![
        (
            "platform_release_version",
            Box::new(|d: &mut DeploymentDescriptor| d.platform_release_version = "old".into()),
        ),
        (
            "policy_template_id",
            Box::new(|d: &mut DeploymentDescriptor| d.policy_template_id = "other".into()),
        ),
        (
            "policy_template_sha256",
            Box::new(|d: &mut DeploymentDescriptor| d.policy_template_sha256 = [0xee; 32]),
        ),
        (
            "expected_firmware_measurement",
            Box::new(|d: &mut DeploymentDescriptor| {
                d.expected_firmware_measurement = [0xee; 32].into();
            }),
        ),
        (
            "expected_runtime_class",
            Box::new(|d: &mut DeploymentDescriptor| {
                d.expected_runtime_class = "kata-qemu-coco-dev".into();
            }),
        ),
        (
            "sidecars.attestation_proxy_digest",
            Box::new(|d: &mut DeploymentDescriptor| {
                d.sidecars.attestation_proxy_digest =
                    "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                        .into();
            }),
        ),
        (
            "sidecars.caddy_digest",
            Box::new(|d: &mut DeploymentDescriptor| {
                d.sidecars.caddy_digest =
                    "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                        .into();
            }),
        ),
        (
            "kbs_resource_path",
            Box::new(|d: &mut DeploymentDescriptor| {
                // Point at another app's owner resources.
                d.kbs_resource_path = "default/cap-abcd1234-victim-owner/seed-encrypted".into();
            }),
        ),
    ];
    for (expected_field, mutate) in cases {
        let mut descriptor = base.clone();
        mutate(&mut descriptor);
        let artifacts = signing_artifacts(descriptor.clone());
        let err = artifacts
            .validate_deployment_inputs(
                &app,
                &descriptor.image_digest,
                &descriptor.api_signing_pubkey,
                &platform_binding(),
            )
            .unwrap_err();
        assert!(
            matches!(&err, SigningServiceError::Mismatch(field) if field == expected_field),
            "expected Mismatch({expected_field}), got {err:?}"
        );
    }
}

#[test]
fn rejects_descriptor_custom_domains_not_matching_app_row() {
    let mut descriptor = descriptor();
    descriptor.custom_domains = vec!["app.example.com".to_string()];
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let err = artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();
    assert!(matches!(err, SigningServiceError::Mismatch(field) if field == "custom_domains"));

    // The same descriptor is accepted once the app row carries the domain.
    let mut app_with_domain = app;
    app_with_domain.custom_domain = Some("app.example.com".to_string());
    signing_artifacts(descriptor.clone())
        .validate_deployment_inputs(
            &app_with_domain,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .expect("descriptor custom domain matching the app row validates");

    // Pin the empty-string semantics: the CLI signer maps a Some("") app row
    // to custom_domains [""] (no empty filter), so [] must not match it.
    // Guards against reintroducing a filter that would silently accept a
    // descriptor whose custom_domains list is empty.
    let mut app_empty_domain =
        api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);
    app_empty_domain.custom_domain = Some(String::new());
    let mut empty_list_descriptor = descriptor.clone();
    empty_list_descriptor.custom_domains = Vec::new();
    let err = signing_artifacts(empty_list_descriptor)
        .validate_deployment_inputs(
            &app_empty_domain,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();
    assert!(matches!(err, SigningServiceError::Mismatch(field) if field == "custom_domains"));
}

#[test]
fn rejects_full_width_firmware_measurement_under_v1_release() {
    // The v1 platform release carries a 32-byte measurement; a v2 descriptor
    // with a 48-byte measurement must be rejected (fail-closed) until the
    // release format grows a full-width value and an explicit width policy.
    let mut descriptor = descriptor();
    descriptor.expected_firmware_measurement =
        enclava_common::descriptor::FirmwareMeasurement::Full([3; 48]);
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    let err = artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform_binding(),
        )
        .unwrap_err();
    assert!(
        matches!(&err, SigningServiceError::Mismatch(field) if field == "expected_firmware_measurement"),
        "48-byte measurement must not silently match the 32-byte release prefix, got {err:?}"
    );
}

fn test_platform_release() -> crate::platform_release::PlatformRelease {
    serde_json::from_str::<crate::platform_release::PlatformReleaseEnvelope>(include_str!(
        "../../../../enclava-cli/platform-release.json"
    ))
    .unwrap()
    .payload
}

fn test_attestation_config() -> AttestationConfig {
    AttestationConfig {
        ingress_proxy_protocol: Default::default(),
        proxy_image: ImageRef::parse(
            "ghcr.io/enclava-labs/attestation-proxy@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap(),
        caddy_image: ImageRef::parse(
            "ghcr.io/enclava-labs/caddy-ingress@sha256:2222222222222222222222222222222222222222222222222222222222222222",
        )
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
    }
}

#[test]
fn from_runtime_resolves_sidecar_and_release_fields() {
    let release = test_platform_release();
    let attestation = test_attestation_config();
    let binding = DescriptorPlatformBinding::from_runtime(
        Some(&release),
        Some(&attestation),
        &legacy_descriptor_runtime_class(Some(&release), "1Gi"),
        "1",
    )
    .unwrap();
    assert_eq!(
        binding.attestation_proxy_digest.as_deref(),
        Some(attestation.proxy_image.digest())
    );
    assert_eq!(
        binding.caddy_digest.as_deref(),
        Some(attestation.caddy_image.digest())
    );
    assert_eq!(
        binding.platform_release_version.as_deref(),
        Some(release.platform_release_version.as_str())
    );
    assert_eq!(
        binding.policy_template_sha256,
        Some(release.policy_template_sha256_bytes().unwrap())
    );
    // 1Gi is a standard shape: the release default class applies.
    assert_eq!(
        binding.expected_runtime_class.as_deref(),
        Some(release.expected_runtime_class.as_str())
    );
}

#[test]
fn from_runtime_small_memory_limit_selects_small_runtime_class() {
    let release = test_platform_release();
    let binding = DescriptorPlatformBinding::from_runtime(
        Some(&release),
        None,
        &legacy_descriptor_runtime_class(Some(&release), "256Mi"),
        "1",
    )
    .unwrap();
    assert_eq!(
        binding.expected_runtime_class.as_deref(),
        Some(enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS)
    );
    // No attestation config: sidecar digests are skipped, release fields stay.
    assert_eq!(binding.attestation_proxy_digest, None);
    assert_eq!(binding.caddy_digest, None);
    assert_eq!(
        binding.platform_release_version.as_deref(),
        Some(release.platform_release_version.as_str())
    );
}

/// cap#586: the descriptor must name the measurement of the VM size its CPU
/// limit boots, so a standard measurement signed for a large app is refused.
#[test]
fn from_runtime_binds_the_measurement_of_the_apps_vm_size() {
    let class = "kata-qemu-snp";
    let mut release = test_platform_release();
    let standard = release.expected_firmware_measurement_bytes().unwrap();
    let bind = |release: &crate::platform_release::PlatformRelease, cpu: &str| {
        DescriptorPlatformBinding::from_runtime(Some(release), None, class, cpu)
    };

    assert!(!bind(&release, "1.5").unwrap().large_vm_approved);
    assert!(matches!(
        bind(&release, "2"),
        Err(SigningServiceError::Blob(message)) if message.contains("approves no 8-vCPU VM")
    ));

    release.large_vm_measurement = Some([8; 32]);
    let small = bind(&release, "1.5").unwrap();
    assert_eq!(small.expected_firmware_measurement, Some(standard));
    let large = bind(&release, "2").unwrap();
    assert_eq!(large.expected_firmware_measurement, Some([8; 32]));
    assert!(large.large_vm_approved);

    let mut platform = platform_binding();
    platform.expected_firmware_measurement = Some([8; 32]);
    let descriptor = descriptor();
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);
    let err = signing_artifacts(descriptor.clone())
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &platform,
        )
        .unwrap_err();
    assert!(
        matches!(&err, SigningServiceError::Mismatch(field) if field == "expected_firmware_measurement"),
        "{err:?}"
    );
}

/// cap#586 review: 2 and 4 CPUs share the large VM's measurement but not its
/// `default_vcpus` annotation, so the measurement alone does not catch a
/// descriptor signed for one and rendered for the other.
#[test]
fn descriptor_cpu_limit_must_give_the_rendered_vm() {
    let mut release = test_platform_release();
    release.large_vm_measurement = Some([8; 32]);
    let validate = |signed: Option<&str>, app_cpu: &str, class: &str| {
        let platform =
            DescriptorPlatformBinding::from_runtime(Some(&release), None, class, app_cpu).unwrap();
        let mut descriptor = descriptor();
        descriptor.expected_runtime_class = class.to_string();
        descriptor.expected_firmware_measurement =
            enclava_common::descriptor::FirmwareMeasurement::Legacy(
                platform.expected_firmware_measurement.unwrap(),
            );
        descriptor.oci_runtime_spec.resources.limits = signed
            .map(|value| enclava_common::descriptor::EnvVar {
                name: "cpu".to_string(),
                value: value.to_string(),
            })
            .into_iter()
            .collect();
        platform.validate_vm(&descriptor)
    };
    let snp = "kata-qemu-snp";
    for (signed, app_cpu) in [
        (Some("2"), "2"),
        (Some("2000m"), "2"),
        (Some("1"), "1.5"),
        (None, "1"),
    ] {
        validate(signed, app_cpu, snp).unwrap_or_else(|err| panic!("{signed:?} {app_cpu}: {err}"));
    }
    for (signed, app_cpu) in [(Some("4"), "2"), (Some("2"), "4"), (Some("250m"), "1")] {
        assert!(
            matches!(
                validate(signed, app_cpu, snp),
                Err(SigningServiceError::Mismatch(field))
                    if field == "oci_runtime_spec.resources.limits.cpu"
            ),
            "{signed:?} {app_cpu}"
        );
    }
    validate(
        Some("4"),
        "2",
        enclava_engine::manifest::cc_init_data::COCO_DEV_RUNTIME_CLASS,
    )
    .expect("the simulated dev class carries no annotation");
}

/// The binding names the class it is given, whatever any memory limit would
/// select, and only enforces it when a release is configured.
#[test]
fn from_runtime_binds_the_class_it_is_given() {
    let release = test_platform_release();
    let small = enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS;
    let binding =
        DescriptorPlatformBinding::from_runtime(Some(&release), None, small, "1").unwrap();
    assert_eq!(binding.expected_runtime_class.as_deref(), Some(small));

    let unbound = DescriptorPlatformBinding::from_runtime(None, None, small, "1").unwrap();
    assert_eq!(unbound.expected_runtime_class, None);

    // Formula 0 stays total without a release; its value is then unused.
    assert_eq!(
        legacy_descriptor_runtime_class(None, "1Gi"),
        enclava_engine::manifest::cc_init_data::DEFAULT_RUNTIME_CLASS
    );
    assert_eq!(legacy_descriptor_runtime_class(None, "256Mi"), small);
    assert_eq!(
        legacy_descriptor_runtime_class(Some(&release), "512Mi"),
        release.expected_runtime_class
    );
}

#[test]
fn platform_binding_skips_unconfigured_fields() {
    let descriptor = descriptor();
    let artifacts = signing_artifacts(descriptor.clone());
    let app = api_app_for_descriptor(&descriptor, crate::models::UnlockMode::Password);

    // No platform release and no attestation config: only the canonical
    // kbs_resource_path check applies; the hand-rolled descriptor still
    // passes because its path is canonical.
    artifacts
        .validate_deployment_inputs(
            &app,
            &descriptor.image_digest,
            &descriptor.api_signing_pubkey,
            &DescriptorPlatformBinding::default(),
        )
        .expect("unconfigured platform fields are skipped, canonical path still enforced");
}

#[test]
fn rejects_partial_blobs() {
    let err = decode_optional_blobs(Some("{}".to_string()), None).unwrap_err();
    assert!(matches!(err, SigningServiceError::PartialBlobs));
}

#[test]
fn rejects_oversized_signing_blobs_before_parsing() {
    // #128: per-blob byte caps must reject oversized payloads before any
    // base64 decoding or JSON parsing, regardless of content validity.
    let mut descriptor = descriptor();
    descriptor.app_name = "x".repeat(300 * 1024);
    let descriptor_blob = serde_json::json!({
        "descriptor": descriptor,
        "signature": "aa".repeat(64),
        "signing_key_id": "deployer-key-1",
        "signing_pubkey": "bb".repeat(32)
    })
    .to_string();
    assert!(descriptor_blob.len() > MAX_DESCRIPTOR_BLOB_BYTES);

    let err = decode_optional_blobs(Some(descriptor_blob), Some(valid_keyring_blob())).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg)
            if msg.contains("customer_descriptor_blob") && msg.contains("exceeds")),
        "got: {err:?}"
    );

    let mut keyring_value: serde_json::Value = serde_json::from_str(&valid_keyring_blob()).unwrap();
    keyring_value["keyring"].as_object_mut().unwrap().insert(
        "padding".to_string(),
        serde_json::json!("e".repeat(300 * 1024)),
    );
    let err = decode_optional_blobs(
        Some(valid_descriptor_blob()),
        Some(keyring_value.to_string()),
    )
    .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg)
            if msg.contains("org_keyring_blob") && msg.contains("exceeds")),
        "got: {err:?}"
    );
}

#[test]
fn blob_cap_boundary_is_exact() {
    // #128: a blob at exactly the cap is not rejected as oversized (it then
    // fails signature checks, which is fine); one byte over is rejected as
    // oversized before parsing.
    let mut blob: String = "{".to_string();
    blob.push_str(&" ".repeat(MAX_ORG_KEYRING_BLOB_BYTES - 2));
    blob.push('}');
    assert_eq!(blob.len(), MAX_ORG_KEYRING_BLOB_BYTES);
    let err = decode_optional_blobs(Some(valid_descriptor_blob()), Some(blob.clone())).unwrap_err();
    assert!(
        !matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("exceeds")),
        "at-cap blob must not be rejected as oversized: {err:?}"
    );
    // Grow INSIDE the trimmed region (trailing whitespace is trimmed).
    blob.insert(blob.len() - 1, ' ');
    assert!(blob.trim().len() > MAX_ORG_KEYRING_BLOB_BYTES);
    let err = decode_optional_blobs(Some(valid_descriptor_blob()), Some(blob)).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("exceeds")),
        "got: {err:?}"
    );
}

fn valid_descriptor_blob() -> String {
    serde_json::json!({
        "descriptor": descriptor(),
        "signature": "aa".repeat(64),
        "signing_key_id": "deployer-key-1",
        "signing_pubkey": "bb".repeat(32)
    })
    .to_string()
}

/// Build a fully signed blob pair (descriptor signed by the deployer key,
/// keyring signed by the owner key) for decode-path tests (#128).
fn signed_blob_pair() -> (String, String, SigningKey, SigningKey) {
    let deployer_key = SigningKey::from_bytes(&[0xbb; 32]);
    let owner_key = SigningKey::from_bytes(&[0xdd; 32]);
    let descriptor = descriptor();
    let descriptor_blob = serde_json::json!({
        "descriptor": descriptor,
        "signature": hex::encode(
            deployer_key
                .sign(&enclava_common::descriptor::descriptor_canonical_bytes(&descriptor))
                .to_bytes()
        ),
        "signing_key_id": "deployer-key-1",
        "signing_pubkey": hex::encode(deployer_key.verifying_key().to_bytes()),
    })
    .to_string();
    let keyring = OrgKeyring {
        org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        version: 1,
        members: vec![TestKeyringMember {
            user_id: Uuid::parse_str("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap(),
            pubkey: owner_key.verifying_key().to_bytes(),
            role: TestKeyringRole::Owner,
            added_at: "2026-04-01T00:00:00Z".parse().unwrap(),
        }],
        updated_at: "2026-04-01T00:00:00Z".parse().unwrap(),
    };
    let keyring_blob = serde_json::json!({
        "keyring": keyring,
        "signature": hex::encode(
            owner_key
                .sign(&canonical_keyring_bytes_test(&keyring))
                .to_bytes()
        ),
        "signing_pubkey": hex::encode(owner_key.verifying_key().to_bytes()),
    })
    .to_string();
    (descriptor_blob, keyring_blob, deployer_key, owner_key)
}

#[test]
fn decode_rejects_tampered_customer_signatures() {
    // #128 (review warning 2): the decode-time customer-signature verify
    // must actually bite — a tampered signature surfaces InvalidSignature
    // from decode_optional_blobs itself, before any hash/fingerprint work
    // or caller-side semantic comparison.
    let (descriptor_blob, keyring_blob, _deployer_key, _owner_key) = signed_blob_pair();
    // Sanity: the untampered pair decodes.
    assert!(
        decode_optional_blobs(Some(descriptor_blob.clone()), Some(keyring_blob.clone()))
            .unwrap()
            .is_some()
    );

    // Tampered descriptor signature.
    let mut value: serde_json::Value = serde_json::from_str(&descriptor_blob).unwrap();
    value["signature"] = serde_json::json!(hex::encode([0x99; 64]));
    let err =
        decode_optional_blobs(Some(value.to_string()), Some(keyring_blob.clone())).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::InvalidSignature),
        "tampered descriptor signature must fail as InvalidSignature, got: {err:?}"
    );

    // Tampered keyring signature.
    let mut value: serde_json::Value = serde_json::from_str(&keyring_blob).unwrap();
    value["signature"] = serde_json::json!(hex::encode([0x99; 64]));
    let err = decode_optional_blobs(Some(descriptor_blob), Some(value.to_string())).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::InvalidSignature),
        "tampered keyring signature must fail as InvalidSignature, got: {err:?}"
    );

    // Tampered keyring whose embedded signing_pubkey is NOT an owner member
    // must still surface InvalidSignature (crypto first), not a semantic
    // Mismatch("org_keyring.signing_pubkey owner member").
    let stray_key = SigningKey::from_bytes(&[0xee; 32]);
    let mut keyring_value: serde_json::Value = serde_json::from_str(&keyring_blob).unwrap();
    keyring_value["signature"] = serde_json::json!(hex::encode(
        stray_key
            .sign(&canonical_keyring_bytes_test(&valid_keyring()))
            .to_bytes()
    ));
    keyring_value["signing_pubkey"] =
        serde_json::json!(hex::encode(stray_key.verifying_key().to_bytes()));
    let err = decode_optional_blobs(Some(signed_blob_pair().0), Some(keyring_value.to_string()))
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::InvalidSignature),
        "bad keyring signature under a non-owner pubkey must fail as InvalidSignature, got: {err:?}"
    );
}

fn valid_keyring() -> OrgKeyring {
    OrgKeyring {
        org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        version: 1,
        members: vec![],
        updated_at: "2026-04-01T00:00:00Z".parse().unwrap(),
    }
}

#[test]
fn max_legal_caps_compose_under_proof_bundle_budgets() {
    // #128 (review warning 1): a max-legal combination (rego at
    // MAX_REGO_TEXT_BYTES, agent policy at MAX_POLICY_TEXT_BYTES) with the
    // small fixtures here composes under the downstream verifier field
    // budgets. At max-size descriptor/keyring siblings the composition can
    // exceed them; validate_proof_bundle_budget (enforced at ingress in
    // resolve_signed_policy_artifact and again at dispatch) is then the
    // authoritative bound — the field caps only bound per-field DoS cost.
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x11; 32]));
    artifact.rego_text = "r".repeat(MAX_REGO_TEXT_BYTES);
    artifact.agent_policy_text = "a".repeat(MAX_POLICY_TEXT_BYTES);
    // The stored row carries the attached keyring envelope.
    artifacts.attach_customer_authority(&mut artifact).unwrap();

    let workload = workload_artifacts_json(&artifacts, &artifact).unwrap();
    assert!(
        workload.len() <= MAX_WORKLOAD_ARTIFACTS_JSON_BYTES,
        "max-legal compose produced workload_artifacts_json of {} bytes (budget {})",
        workload.len(),
        MAX_WORKLOAD_ARTIFACTS_JSON_BYTES
    );
    let trustee = trustee_policy_json(&artifact).unwrap();
    assert!(
        trustee.len() <= MAX_TRUSTEE_POLICY_JSON_BYTES,
        "max-legal compose produced trustee_policy_json of {} bytes (budget {})",
        trustee.len(),
        MAX_TRUSTEE_POLICY_JSON_BYTES
    );
    // The exact-budget check accepts the max-legal composition.
    validate_proof_bundle_budget(&artifacts, &artifact).unwrap();
}

#[test]
fn genpolicy_sized_agent_policy_passes_ingress_decode_caps_and_budgets() {
    // Regression: the signing service's genpolicy output is ~116 KiB raw /
    // ~125 KiB JSON-escaped for ordinary apps (serialized artifact ~134 KiB),
    // which both the whole-artifact decode cap (MAX_SIGNED_POLICY_ARTIFACT_
    // BLOB_BYTES, formerly 128 KiB) and the field cap (MAX_POLICY_TEXT_BYTES,
    // formerly 48 KiB) rejected at ingress — no deployment could succeed.
    // The serialized artifact must decode, pass the field caps, and compose
    // under the budgets: the real ingress sequence.
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x22; 32]));
    // "a" escapes to itself, so raw == escaped: 130 KiB covers the ~125 KiB
    // measured escaped size of real genpolicy output with headroom.
    artifact.agent_policy_text = "a".repeat(130 * 1024);
    artifact.rego_text = "r".repeat(7 * 1024);
    let blob = serde_json::to_string(&artifact).unwrap();
    let mut artifact = decode_optional_policy_artifact(Some(blob))
        .unwrap()
        .unwrap();
    artifacts.attach_customer_authority(&mut artifact).unwrap();
    validate_signed_artifact_field_caps(&artifact).unwrap();
    validate_proof_bundle_budget(&artifacts, &artifact).unwrap();
}

#[test]
fn base64_artifact_form_decodes_within_the_payload_budget() {
    // decode_json_blob accepts the base64 form and must bound the DECODED
    // payload: the 4/3 encoded-input inflation must not reject a valid
    // near-cap artifact (#213 review).
    use base64::Engine as _;
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x23; 32]));
    artifact.agent_policy_text = "a".repeat(MAX_POLICY_TEXT_BYTES);
    artifact.rego_text = "r".repeat(MAX_REGO_TEXT_BYTES);
    let raw = serde_json::to_string(&artifact).unwrap();
    assert!(raw.len() < super::keyring::MAX_SIGNED_POLICY_ARTIFACT_BLOB_BYTES);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
    assert!(
        encoded.len() > super::keyring::MAX_SIGNED_POLICY_ARTIFACT_BLOB_BYTES,
        "test must exercise the encoded-input inflation case"
    );
    let decoded = decode_optional_policy_artifact(Some(encoded))
        .unwrap()
        .unwrap();
    assert_eq!(decoded.agent_policy_text.len(), MAX_POLICY_TEXT_BYTES);
}

#[test]
fn base64_decoded_size_is_capped_exactly() {
    // The rounded encoded-input allowance can decode 1-2 bytes over
    // max_bytes; the decoded size must be checked exactly (#213 review).
    use base64::Engine as _;
    let max_bytes = 16 * 1024;
    // Decodes to max_bytes + 1 while staying inside the encoded allowance.
    let raw = serde_json::to_string(&"x".repeat(max_bytes - 1)).unwrap();
    assert_eq!(raw.len(), max_bytes + 1);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
    assert!(encoded.len() <= (max_bytes / 3 + 1) * 4);
    let err = super::keyring::decode_json_blob::<serde_json::Value>("blob", &encoded, max_bytes)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("exceeds")),
        "got: {err:?}"
    );
    // Within the cap it decodes.
    let raw_ok = serde_json::to_string(&"x".repeat(max_bytes - 8)).unwrap();
    let ok = super::keyring::decode_json_blob::<serde_json::Value>(
        "blob",
        &base64::engine::general_purpose::STANDARD.encode(&raw_ok),
        max_bytes,
    )
    .unwrap();
    assert!(ok.is_string());
}

#[test]
fn legacy_padded_stored_artifact_is_rejected_at_dispatch() {
    // #128 review follow-up (Codex P2): a legacy row whose stored
    // signed_policy_artifact carries unknown-field padding inside
    // org_keyring normalizes cleanly in attach_customer_authority (so
    // validate_proof_bundle_budget passes on the normalized clone), but
    // dispatch forwards the RAW stored strings and
    // build_verification_material charges those exact bytes at apply time.
    // The dispatch-time revalidation must therefore reject the raw
    // forwarded strings too.
    // Simulate the legacy stored row: the padded envelope (matching
    // fingerprint/signature/pubkey) plus unknown-field padding that blows
    // the trustee_policy_json budget only in its raw serialized form. The
    // fixture's org_keyring_envelope must carry the REAL fingerprint of
    // artifacts.org_keyring for attach_customer_authority's matches to hold.
    let mut artifacts = signing_artifacts(descriptor());
    artifacts.org_keyring_fingerprint = keyring_fingerprint(&artifacts.org_keyring);
    let signing_key = SigningKey::from_bytes(&[0x11; 32]);
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    artifacts.attach_customer_authority(&mut artifact).unwrap();
    let mut padded_envelope = artifacts.org_keyring_envelope.clone();
    padded_envelope.as_object_mut().unwrap().insert(
        "legacy_padding".to_string(),
        serde_json::json!("p".repeat(MAX_TRUSTEE_POLICY_JSON_BYTES)),
    );
    let mut stored_artifact = artifact.clone();
    stored_artifact.org_keyring = Some(padded_envelope);

    // The normalized compose stays within budget: attach_customer_authority
    // replaces the padded envelope before validate_proof_bundle_budget.
    let mut normalized = stored_artifact.clone();
    artifacts
        .attach_customer_authority(&mut normalized)
        .unwrap();
    validate_proof_bundle_budget(&artifacts, &normalized).unwrap();

    // But the raw stored strings — what decode_loaded_workload_artifacts
    // composes and forwards — exceed the budget and must be rejected.
    let raw_workload = workload_artifacts_json(&artifacts, &stored_artifact).unwrap();
    let raw_trustee = trustee_policy_json(&stored_artifact).unwrap();
    assert!(
        raw_trustee.len() > MAX_TRUSTEE_POLICY_JSON_BYTES,
        "fixture must push the raw trustee string over budget, got {}",
        raw_trustee.len()
    );
    let err = validate_forwarded_proof_bundle_budget(&raw_workload, &raw_trustee).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("trustee_policy_json")),
        "expected raw trustee budget rejection, got: {err:?}"
    );

    // And a legal row (no padding) passes both checks.
    let workload = workload_artifacts_json(&artifacts, &artifact).unwrap();
    let trustee = trustee_policy_json(&artifact).unwrap();
    validate_forwarded_proof_bundle_budget(&workload, &trustee).unwrap();
}

#[test]
fn over_budget_composition_is_rejected_at_ingress() {
    // #128: validate_proof_bundle_budget itself must reject compositions
    // over either proof-bundle budget. The per-field caps are derived so a
    // capped artifact cannot reach these budgets (asserted above); this test
    // pins the guard that fires if the caps and budgets ever drift apart
    // (e.g. someone raises MAX_REGO_TEXT_BYTES without re-deriving).
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x11; 32]));
    // Uncapped rego text that alone exceeds the trustee budget.
    artifact.rego_text = "r".repeat(MAX_TRUSTEE_POLICY_JSON_BYTES + 1024);
    artifacts.attach_customer_authority(&mut artifact).unwrap();
    let err = validate_proof_bundle_budget(&artifacts, &artifact).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("trustee_policy_json")),
        "expected trustee budget rejection, got: {err:?}"
    );

    // Workload-budget rejection: everything within field caps except a
    // descriptor payload large enough to blow the 196_608-byte composed
    // budget (descriptor blob cap is per-ingress-blob; the stored payload
    // path composes descriptor + keyring + policy).
    let mut artifacts = signing_artifacts(descriptor());
    let mut padded = descriptor();
    padded.oci_runtime_spec.env = vec![EnvVar {
        name: "PAD".to_string(),
        value: "v".repeat(200 * 1024),
    }];
    artifacts.descriptor = padded;
    let mut artifact = signed_policy_artifact(
        &signing_artifacts(descriptor()),
        &SigningKey::from_bytes(&[0x11; 32]),
    );
    artifacts.attach_customer_authority(&mut artifact).unwrap();
    let err = validate_proof_bundle_budget(&artifacts, &artifact).unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("workload_artifacts_json")),
        "expected workload budget rejection, got: {err:?}"
    );
}

fn valid_keyring_blob() -> String {
    serde_json::json!({
        "keyring": {
            "org_id": "11111111-1111-1111-1111-111111111111",
            "version": 1,
            "members": [],
            "updated_at": "2026-04-01T00:00:00Z"
        },
        "signature": "cc".repeat(64),
        "signing_pubkey": "dd".repeat(32)
    })
    .to_string()
}

#[test]
fn rego_cap_accounts_for_json_escaping() {
    // #128 review follow-up (P2): the per-field caps must measure the
    // JSON-escaped length — the form trustee_policy_json actually charges.
    // A rego text of raw quotes at the old raw-length cap would serialize to
    // ~2x and blow the 49,152-byte budget even though the raw length passed.
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    // 12 KiB of raw quote chars: raw length well under the 24 KiB cap, but
    // the escaped form is ~24 KiB + overhead — at the cap boundary. Push it
    // decisively over: raw 20 KiB of quotes escapes to ~40 KiB > 24 KiB cap.
    artifact.rego_text = "\"".repeat(20 * 1024);
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("artifact.rego_text")),
        "escaped-length rego over cap must be rejected, got: {err:?}"
    );

    // Sanity: the same raw length of a non-escaping char is accepted by the
    // cap (then fails later signature checks, which is fine).
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    artifact.rego_text = "r".repeat(20 * 1024);
    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        !matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("artifact.rego_text")),
        "raw 20 KiB rego must pass the escaped-length cap, got: {err:?}"
    );
}

#[test]
fn max_legal_escaped_compose_under_trustee_budget() {
    // #128 review follow-up (P2): the worst legal escaped payload must still
    // fit the trustee budget: rego at the cap composed entirely of a char
    // that doubles when escaped.
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x11; 32]));
    // MAX_REGO_TEXT_BYTES measured in escaped form; use backslashes (escape
    // to double) so the raw text is half the cap.
    artifact.rego_text = "\\".repeat(MAX_REGO_TEXT_BYTES / 2);
    artifacts.attach_customer_authority(&mut artifact).unwrap();
    let trustee = trustee_policy_json(&artifact).unwrap();
    assert!(
        trustee.len() <= MAX_TRUSTEE_POLICY_JSON_BYTES,
        "escaped-rego compose produced trustee_policy_json of {} bytes (budget {})",
        trustee.len(),
        MAX_TRUSTEE_POLICY_JSON_BYTES
    );
    validate_proof_bundle_budget(&artifacts, &artifact).unwrap();
}

#[test]
fn org_keyring_registration_budget_rejects_oversized_envelopes() {
    // #128 review follow-up (P1): a bare keyring_payload accepted by
    // put_keyring/rotate must fit the enveloped org_keyring_blob budget the
    // deploy path enforces, so accepted authority stays deployable.
    let signature = [0xcc; 64];
    let signing_pubkey = [0xdd; 32];
    // A minimal typed keyring is comfortably inside.
    let small = serde_json::to_vec(&OrgKeyring {
        org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        version: 1,
        members: vec![],
        updated_at: "2026-04-01T00:00:00Z".parse().unwrap(),
    })
    .unwrap();
    assert!(
        validate_org_keyring_registration_budget(small.len(), &signature, &signing_pubkey).is_ok()
    );

    // A keyring whose envelope exceeds 16 KiB is rejected at registration.
    let big = "x".repeat(MAX_ORG_KEYRING_BLOB_BYTES);
    let err = validate_org_keyring_registration_budget(big.len(), &signature, &signing_pubkey)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("org keyring envelope")),
        "oversized envelope must be rejected, got: {err:?}"
    );
}

#[test]
fn rejects_unknown_fields_in_signing_envelopes() {
    // #128: envelopes must not accept unbounded JSON padding via unknown
    // fields; only the exact envelope schema is accepted.
    let mut descriptor_value = serde_json::json!({
        "descriptor": descriptor(),
        "signature": "aa".repeat(64),
        "signing_key_id": "deployer-key-1",
        "signing_pubkey": "bb".repeat(32)
    });
    descriptor_value
        .as_object_mut()
        .unwrap()
        .insert("padding".to_string(), serde_json::json!("p".repeat(4096)));
    let err = decode_optional_blobs(
        Some(descriptor_value.to_string()),
        Some(
            serde_json::json!({
                "keyring": {
                    "org_id": "11111111-1111-1111-1111-111111111111",
                    "version": 1,
                    "members": [],
                    "updated_at": "2026-04-01T00:00:00Z"
                },
                "signature": "cc".repeat(64),
                "signing_pubkey": "dd".repeat(32)
            })
            .to_string(),
        ),
    )
    .unwrap_err();
    assert!(matches!(err, SigningServiceError::Blob(_)), "got: {err:?}");

    let mut keyring_value = serde_json::json!({
        "keyring": {
            "org_id": "11111111-1111-1111-1111-111111111111",
            "version": 1,
            "members": [],
            "updated_at": "2026-04-01T00:00:00Z"
        },
        "signature": "cc".repeat(64),
        "signing_pubkey": "dd".repeat(32)
    });
    keyring_value
        .as_object_mut()
        .unwrap()
        .insert("padding".to_string(), serde_json::json!("p".repeat(4096)));
    let err = decode_optional_blobs(
        Some(valid_descriptor_blob()),
        Some(keyring_value.to_string()),
    )
    .unwrap_err();
    assert!(matches!(err, SigningServiceError::Blob(_)), "got: {err:?}");
}

#[test]
fn verifies_signature_before_payload_comparisons() {
    // #128: an artifact with BOTH an invalid signature and mismatched
    // payload metadata must fail with InvalidSignature, not a semantic
    // Mismatch — the platform signature over the canonical blob is checked
    // before any payload parsing/comparison work.
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let mut artifacts = signing_artifacts(descriptor());
    // Point the descriptor signing pubkey at the artifact key so the payload
    // comparison path would engage on mismatched metadata.
    artifacts.descriptor_signing_pubkey = signing_key.verifying_key().to_bytes();
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    // Tamper: invalid signature AND mismatched payload metadata.
    artifact.signature = "11".repeat(64);
    artifact.metadata.app_id = Uuid::new_v4().to_string();
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::InvalidSignature),
        "expected InvalidSignature before payload compares, got: {err:?}"
    );

    // The diagnostic pubkey compare also runs only after the crypto check:
    // an invalid signature plus a mismatched verify_pubkey_b64 echo must
    // still surface InvalidSignature, not Mismatch("artifact.verify_pubkey_b64").
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    artifact.signature = "11".repeat(64);
    artifact.verify_pubkey_b64 = B64.encode([0x44; 32]);
    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::InvalidSignature),
        "expected InvalidSignature before the diagnostic pubkey compare, got: {err:?}"
    );
}

#[test]
fn rejects_signed_artifact_fields_exceeding_caps() {
    // #128: per-field byte caps run before signature verification and
    // before hashing of the oversized text. The mutated fields invalidate
    // the signature, so this proves ordering (caps before verify), not that
    // a still-valid signature is rejected.
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifacts = signing_artifacts(descriptor());
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    artifact.metadata.key_id = "k".repeat(MAX_POLICY_METADATA_FIELD_BYTES + 1);
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("artifact.metadata.key_id")),
        "got: {err:?}"
    );

    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    artifact.rego_text = "x".repeat(MAX_POLICY_TEXT_BYTES + 1);
    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Blob(ref msg) if msg.contains("artifact.rego_text")),
        "got: {err:?}"
    );
}

#[test]
fn policy_artifact_signing_input_matches_rev14_vector() {
    let metadata = PolicyMetadata {
        app_id: "22222222-2222-2222-2222-222222222222".to_string(),
        deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
        descriptor_core_hash: "0de9db2fd278a795754120604b68a1fae95d1ba19a66ed9a1df3a76df76f0eea"
            .to_string(),
        descriptor_signing_pubkey:
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0".to_string(),
        key_id: "policy-test-key-v1".to_string(),
        platform_release_version: "platform-2026.04".to_string(),
        policy_template_id: "trustee-resource-policy-v1".to_string(),
        policy_template_sha256: "e808dd6a40402bad50ea9522cdcd60b6739b78e21006942f4072a08355a24f10"
            .to_string(),
        agent_policy_sha256: "749bf91b70ba77fff6ad79581c0b3319cbff946e8f3783f8a44517fa50d470e9"
            .to_string(),
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
        signed_at: "2026-04-01T12:30:00+00:00".to_string(),
    };
    let rego_hash: [u8; 32] =
        hex::decode("244b1092b2392d188d72f06ac69347b7c8ae89777619a8e95f523a041f6e5372")
            .unwrap()
            .try_into()
            .unwrap();

    assert_eq!(
        hex::encode(canonical_policy_metadata_hash(&metadata).unwrap()),
        "364f70ca857400a41077c5e875579ef5bd2aafe2f373ffa17ac4d7cc621f0a83"
    );
    assert_eq!(
        hex::encode(policy_artifact_signing_input(&metadata, &rego_hash).unwrap()),
        "0007707572706f73650000001a656e636c6176612d706f6c6963792d61727469666163742d763100086d6574616461746100000020364f70ca857400a41077c5e875579ef5bd2aafe2f373ffa17ac4d7cc621f0a83000b7265676f5f73686132353600000020244b1092b2392d188d72f06ac69347b7c8ae89777619a8e95f523a041f6e5372"
    );
}

#[test]
fn validates_signed_policy_artifact_with_configured_key() {
    let artifacts = signing_artifacts(descriptor());
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifact = signed_policy_artifact(&artifacts, &signing_key);
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap();
}

#[test]
fn sign_response_verifies_against_signing_service_pin_and_not_a_trustee_pin() {
    // cap#118 producer contract: policy artifacts come from the signing
    // service's /sign endpoint (verify_pubkey_b64 = the service key's public
    // half). Acceptance verifies them against SIGNING_SERVICE_PUBKEY_HEX; a
    // distinct platform trustee policy key is a separate in-TEE authority
    // and must never be loaded into the signing service, so the same
    // artifact is rejected when checked against the trustee pin.
    let artifacts = signing_artifacts(descriptor());
    let signing_service_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifact = signed_policy_artifact(&artifacts, &signing_service_key);
    let service_pubkey_hex = hex::encode(signing_service_key.verifying_key().to_bytes());
    artifacts
        .validate_signed_artifact(&artifact, &service_pubkey_hex)
        .expect("/sign output verifies against the signing-service pin");

    let trustee_key = SigningKey::from_bytes(&[0x44; 32]);
    let trustee_pubkey_hex = hex::encode(trustee_key.verifying_key().to_bytes());
    let err = artifacts
        .validate_signed_artifact(&artifact, &trustee_pubkey_hex)
        .unwrap_err();
    // The ed25519 check runs first (#128), so a wrong pin surfaces
    // InvalidSignature — the artifact does not verify against the trustee
    // pin, which is the cap#118 producer contract.
    assert!(
        matches!(err, SigningServiceError::InvalidSignature),
        "/sign output must not verify against a different pin, got: {err:?}"
    );
}

#[test]
fn validates_customer_supplied_policy_artifact_with_platform_key() {
    let artifacts = signing_artifacts(descriptor());
    let platform_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifact = signed_policy_artifact(&artifacts, &platform_key);
    let platform_pubkey_hex = hex::encode(platform_key.verifying_key().to_bytes());

    artifacts
        .validate_signed_artifact(&artifact, &platform_pubkey_hex)
        .unwrap();
}

#[test]
fn rejects_descriptor_key_signed_customer_supplied_policy_artifact() {
    let descriptor_key = SigningKey::from_bytes(&[0x33; 32]);
    let platform_key = SigningKey::from_bytes(&[0x44; 32]);
    let mut artifacts = signing_artifacts(descriptor());
    artifacts.descriptor_signing_pubkey = descriptor_key.verifying_key().to_bytes();
    let artifact = signed_policy_artifact(&artifacts, &descriptor_key);
    let platform_pubkey_hex = hex::encode(platform_key.verifying_key().to_bytes());

    let err = artifacts
        .validate_signed_artifact(&artifact, &platform_pubkey_hex)
        .unwrap_err();
    // #128: InvalidSignature precedes the diagnostic pubkey compare; the
    // descriptor key cannot produce a platform-valid signature.
    assert!(matches!(err, SigningServiceError::InvalidSignature));
}

#[test]
fn validates_customer_artifact_against_canonical_agent_policy() {
    let artifacts = signing_artifacts(descriptor());
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifact = signed_policy_artifact(&artifacts, &signing_key);
    let generated = agent_policy_response_for(&artifact);

    artifacts
        .validate_canonical_agent_policy(&artifact, &generated)
        .unwrap();
}

#[test]
fn rejects_customer_artifact_when_descriptor_policy_hash_is_stale() {
    let artifacts = signing_artifacts(descriptor());
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let artifact = signed_policy_artifact(&artifacts, &signing_key);
    let agent_policy_text =
        "package agent_policy\n\ndefault CreateContainerRequest := false\n".to_string();
    let generated = AgentPolicyResponse {
        pod_supplemental_groups: None,
        agent_policy_sha256: hex::encode(Sha256::digest(agent_policy_text.as_bytes())),
        agent_policy_text,
        genpolicy_version_pin: artifact.metadata.genpolicy_version_pin.clone(),
        log_encryption: None,
    };

    let err = artifacts
        .validate_canonical_agent_policy(&artifact, &generated)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Mismatch(field) if field == "generated_agent_policy.expected_agent_policy_hash")
    );
}

#[test]
fn rejects_customer_supplied_policy_artifact_from_unconfigured_key() {
    let platform_key = SigningKey::from_bytes(&[0x33; 32]);
    let other_key = SigningKey::from_bytes(&[0x44; 32]);
    let artifacts = signing_artifacts(descriptor());
    let artifact = signed_policy_artifact(&artifacts, &other_key);
    let platform_pubkey_hex = hex::encode(platform_key.verifying_key().to_bytes());

    let err = artifacts
        .validate_signed_artifact(&artifact, &platform_pubkey_hex)
        .unwrap_err();
    // #128: the ed25519 check runs before the diagnostic pubkey compare, so
    // an artifact signed by an unconfigured key surfaces InvalidSignature
    // (the echoed verify_pubkey_b64 disagreement is only reported for a
    // properly signed artifact, as Mismatch).
    assert!(matches!(err, SigningServiceError::InvalidSignature));
}

#[test]
fn rejects_signed_policy_artifact_with_wrong_expected_kbs_hash() {
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let mut artifacts = signing_artifacts(descriptor());
    artifacts.descriptor.expected_kbs_policy_hash = [0xee; 32];
    artifacts.descriptor_signing_pubkey = signing_key.verifying_key().to_bytes();
    let artifact = signed_policy_artifact(&artifacts, &signing_key);
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(
        matches!(err, SigningServiceError::Mismatch(field) if field == "expected_kbs_policy_hash")
    );
}

#[test]
fn rejects_signed_policy_artifact_random_signature() {
    let artifacts = signing_artifacts(descriptor());
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let mut artifact = signed_policy_artifact(&artifacts, &signing_key);
    artifact.signature = "11".repeat(64);
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let err = artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap_err();
    assert!(matches!(err, SigningServiceError::InvalidSignature));
}

#[test]
fn signed_artifact_agent_policy_drives_cc_init_data_hash() {
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let mut artifacts = signing_artifacts(descriptor());
    let artifact = signed_policy_artifact(&artifacts, &signing_key);
    let configured_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    artifacts
        .validate_signed_artifact(&artifact, &configured_pubkey_hex)
        .unwrap();

    let generated = artifacts.generated_agent_policy(&artifact).unwrap();
    let mut app = confidential_app_for_descriptor(&artifacts.descriptor);
    app.workload_artifact_binding = Some(artifacts.binding());
    app.generated_agent_policy = Some(generated);

    let toml = enclava_engine::manifest::cc_init_data::build_toml(&app);
    assert!(toml.contains(&format!(
        "\"policy.rego\" = '''\n{}'''",
        artifact.agent_policy_text
    )));

    artifacts.descriptor.expected_cc_init_data_hash = Sha256::digest(toml.as_bytes()).into();
    let (_encoded, hash_hex) = enclava_engine::manifest::cc_init_data::compute_cc_init_data(&app);
    artifacts
        .validate_rendered_cc_init_data_hash(&hash_hex)
        .unwrap();
}

#[test]
fn trustee_policy_copy_omits_only_duplicated_agent_policy_text() {
    let artifacts = signing_artifacts(descriptor());
    let artifact = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x33; 32]));
    let mut expected = serde_json::to_value(&artifact).unwrap();
    expected
        .as_object_mut()
        .unwrap()
        .remove("agent_policy_text");

    let actual: serde_json::Value =
        serde_json::from_str(&super::trustee_policy_json(&artifact).unwrap()).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn rejects_rendered_cc_init_data_hash_mismatch() {
    let artifacts = signing_artifacts(descriptor());
    let err = artifacts
        .validate_rendered_cc_init_data_hash(&"00".repeat(32))
        .unwrap_err();

    assert!(
        matches!(err, SigningServiceError::Mismatch(field) if field.contains("expected_cc_init_data_hash")
            && field.contains(&"00".repeat(32))
            && field.contains("platform rendered")
            && field.contains("cc_init_data contract"))
    );
}

fn confidential_app_for_descriptor(descriptor: &DeploymentDescriptor) -> ConfidentialApp {
    let image = format!("ghcr.io/enclava-labs/demo@{}", descriptor.image_digest);
    ConfidentialApp {
        health_check: None,
        render: None,
        pod_supplemental_groups: None,
        app_id: descriptor.app_id,
        deployment_id: descriptor.deploy_id,
        name: descriptor.app_name.clone(),
        namespace: descriptor.namespace.clone(),
        instance_id: "demo-instance".to_string(),
        tenant_id: descriptor.org_slug.clone(),
        bootstrap_owner_pubkey_hash: "aa".repeat(32),
        tenant_instance_identity_hash: hex::encode(descriptor.identity_hash),
        service_account: descriptor.service_account.clone(),
        image_pull_secret_name: None,
        signer_identity_subject: Some(descriptor.signer_identity.subject.clone()),
        signer_identity_issuer: Some(descriptor.signer_identity.issuer.clone()),
        containers: vec![Container {
            name: descriptor.app_name.clone(),
            image: ImageRef::parse(&image).unwrap(),
            port: Some(3000),
            command: None,
            env: std::collections::HashMap::new(),
            storage_paths: vec!["/app/data".to_string()],
            workload_security_profile: WorkloadSecurityProfile::Restricted,
            is_primary: true,
        }],
        storage: StorageSpec {
            app_data: VolumeSpec {
                size: "10Gi".to_string(),
                device_path: "/dev/csi0".to_string(),
                mount_path: "/data".to_string(),
                durability: Durability::DurableState,
                bootstrap_policy: enclava_common::types::BootstrapPolicy::FirstBootOnly,
                bind_mounts: vec![BindMount {
                    source: "/data/app".to_string(),
                    destination: "/app/data".to_string(),
                }],
            },
            tls_data: VolumeSpec {
                size: "1Gi".to_string(),
                device_path: "/dev/csi1".to_string(),
                mount_path: "/tls".to_string(),
                durability: Durability::DisposableState,
                bootstrap_policy: enclava_common::types::BootstrapPolicy::AllowReinit,
                bind_mounts: vec![],
            },
        },
        unlock_mode: UnlockMode::Password,
        domain: DomainSpec {
            platform_domain: descriptor.app_domain.clone(),
            tee_domain: descriptor.tee_domain.clone(),
            custom_domain: None,
            retiring_hosts: Vec::new(),
        },
        api_signing_pubkey: String::new(),
        api_url: String::new(),
        resources: ResourceLimits {
            cpu: "1".to_string(),
            memory: "512Mi".to_string(),
        },
        attestation: AttestationConfig {
            ingress_proxy_protocol: Default::default(),
            proxy_image: ImageRef::parse(&format!(
                "ghcr.io/enclava-labs/attestation-proxy@{}",
                descriptor.sidecars.attestation_proxy_digest
            ))
            .unwrap(),
            caddy_image: ImageRef::parse(&format!(
                "ghcr.io/enclava-labs/caddy-ingress@{}",
                descriptor.sidecars.caddy_digest
            ))
            .unwrap(),
            acme_ca_url: enclava_engine::types::default_acme_ca_url(),
            caddy_tls_mode: enclava_engine::types::CaddyTlsMode::Acme,
            trustee_policy_read_available: true,
            workload_artifacts_url: Some("https://api.example.test/artifacts".to_string()),
            tls_certificate_broker_url: None,
            amd_kds_base_url: None,
            trustee_policy_url: Some("https://kbs.example.test/policy".to_string()),
            local_workload_artifacts_json: None,
            local_trustee_policy_json: None,
            platform_trustee_policy_pubkey_hex: Some("bb".repeat(32)),
            signing_service_pubkey_hex: Some("bb".repeat(32)),
            verification_material: None,
        },
        egress_mode: enclava_engine::types::EgressMode::Restricted,
        public_internet_egress_excluded_cidrs: Vec::new(),
        allow_internal_egress: false,
        egress_allowlist: vec![],
        log_encryption: None,
        workload_artifact_binding: None,
        generated_agent_policy: None,
    }
}

fn log_encryption_config() -> enclava_engine::types::LogEncryptionConfig {
    enclava_engine::types::LogEncryptionConfig {
        algorithm: enclava_common::log_encryption::LOG_ENCRYPTION_ALGORITHM.to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    }
}

fn pinned_app_for_descriptor(descriptor: &DeploymentDescriptor) -> ConfidentialApp {
    let mut app = confidential_app_for_descriptor(descriptor);
    app.log_encryption = Some(log_encryption_config());
    app.workload_artifact_binding = Some(WorkloadArtifactBinding {
        omit_app_health_claim: false,
        descriptor_core_hash: [1; 32],
        descriptor_signing_pubkey: [2; 32],
        org_keyring_fingerprint: [3; 32],
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: false,
    });
    app
}

fn artifacts_with_expected_hash(
    descriptor: &DeploymentDescriptor,
    expected_hash: [u8; 32],
) -> DeploymentSigningArtifacts {
    let mut artifacts = signing_artifacts(descriptor.clone());
    artifacts.descriptor.expected_cc_init_data_hash = expected_hash;
    artifacts
}

#[test]
fn modern_render_match_clears_the_legacy_pins() {
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    // Stale pins from a previously validated artifact must not survive a
    // modern match.
    {
        let binding = app.workload_artifact_binding.as_mut().unwrap();
        binding.omit_log_encryption_claim = true;
        binding.legacy_collapsed_trustee_key = true;
    }
    // The artifact was signed over the true modern render (all pins clear);
    // the stale pins on the app must not affect which render matches.
    let mut modern_app = app.clone();
    {
        let binding = modern_app.workload_artifact_binding.as_mut().unwrap();
        binding.omit_log_encryption_claim = false;
        binding.legacy_collapsed_trustee_key = false;
    }
    let (_, modern_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&modern_app);
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(modern_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("modern render must validate");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(
        !binding.omit_log_encryption_claim,
        "a modern match must explicitly clear a stale legacy pin"
    );
    assert!(
        !binding.legacy_collapsed_trustee_key,
        "a modern match must explicitly clear a stale collapsed pin"
    );
}

#[test]
fn pre_split_collapsed_trustee_render_match_pins_the_binding() {
    // cap#118 review follow-up: descriptors signed before the policy-key
    // split carry an expected_cc_init_data_hash over a render whose trustee
    // slot held the signing-service key (the collapsed default). The split
    // must not strand their rollback/unlock/replay re-validation: the
    // collapsed render is accepted and pinned so every consumer renders the
    // exact signed bytes until the app is re-signed.
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    // Post-split deployment config: two distinct keys.
    app.attestation.platform_trustee_policy_pubkey_hex = Some("33".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("bb".repeat(32));
    let mut collapsed_app = app.clone();
    collapsed_app
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .legacy_collapsed_trustee_key = true;
    let (_, collapsed_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&collapsed_app);
    let (_, modern_hash) = enclava_engine::manifest::cc_init_data::compute_cc_init_data(&app);
    assert_ne!(
        collapsed_hash, modern_hash,
        "the collapsed layout must differ from the split layout"
    );
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(collapsed_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("pre-split collapsed render must validate");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(
        binding.legacy_collapsed_trustee_key,
        "a collapsed-only match must pin the binding to the collapsed render"
    );
    assert!(!binding.omit_log_encryption_claim);
    // Every downstream render reproduces the signed bytes: the trustee slot
    // renders the signing-service key, exactly as the pre-split API did.
    let signing_key = "bb".repeat(32);
    assert_eq!(
        app.rendered_platform_trustee_policy_pubkey_hex(),
        Some(signing_key.as_str())
    );
}

#[test]
fn collapsed_and_pre_claim_render_match_pins_both() {
    // The oldest legacy layout predates both the log_encryption_json claim
    // and the policy-key split; both pins must be set when that render is
    // the only match.
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    app.attestation.platform_trustee_policy_pubkey_hex = Some("33".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("bb".repeat(32));
    let mut historical_app = app.clone();
    {
        let binding = historical_app.workload_artifact_binding.as_mut().unwrap();
        binding.legacy_collapsed_trustee_key = true;
        binding.omit_log_encryption_claim = true;
    }
    let (_, historical_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&historical_app);
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(historical_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("oldest legacy layout must validate");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(binding.legacy_collapsed_trustee_key);
    assert!(binding.omit_log_encryption_claim);
}

#[test]
fn legacy_render_match_pins_the_binding() {
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    let mut legacy_app = app.clone();
    legacy_app
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_log_encryption_claim = true;
    let (_, legacy_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&legacy_app);
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(legacy_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("legacy render must validate");
    assert!(
        app.workload_artifact_binding
            .as_ref()
            .unwrap()
            .omit_log_encryption_claim,
        "a legacy-only match must pin the binding to the legacy render"
    );
}

#[test]
fn render_mismatch_resets_the_pin_and_errors() {
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    // Stale pins from a previous artifact must not survive a failure.
    {
        let binding = app.workload_artifact_binding.as_mut().unwrap();
        binding.omit_log_encryption_claim = true;
        binding.legacy_collapsed_trustee_key = true;
    }
    let artifacts = artifacts_with_expected_hash(&descriptor, [0xaa; 32]);
    let err = artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect_err("neither render matches");
    assert!(matches!(err, SigningServiceError::Mismatch(_)));
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(
        !binding.omit_log_encryption_claim,
        "a failed validation must not leave the legacy pin set"
    );
    assert!(
        !binding.legacy_collapsed_trustee_key,
        "a failed validation must not leave the collapsed pin set"
    );
}

// --- luks2_header_seal render compatibility (cap#242) ---

#[test]
fn pre_seal_claim_render_match_pins_the_binding() {
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    // An artifact signed before the luks2_header_seal claim existed hashes a
    // render without it.
    let mut pre_seal_app = app.clone();
    pre_seal_app
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_luks2_header_seal_claim = true;
    let (_, pre_seal_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&pre_seal_app);
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(pre_seal_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("pre-seal render must validate");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(
        binding.omit_luks2_header_seal_claim,
        "a pre-seal-only match must pin the binding to the claim-less render"
    );
    assert!(
        !binding.omit_log_encryption_claim,
        "the log-encryption pin must stay modern when only the seal claim differs"
    );
}

#[test]
fn seal_claim_render_without_log_encryption_also_matches() {
    // The (log legacy, seal legacy) combination must validate for artifacts
    // predating both claims.
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    let mut both_legacy = app.clone();
    both_legacy
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_log_encryption_claim = true;
    both_legacy
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_luks2_header_seal_claim = true;
    let (_, both_hash) = enclava_engine::manifest::cc_init_data::compute_cc_init_data(&both_legacy);
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(both_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("both-legacy render must validate");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(binding.omit_log_encryption_claim);
    assert!(binding.omit_luks2_header_seal_claim);
}

// --- log_spool_storage render compatibility (cap#289) ---

#[test]
fn pre_spool_bind_claim_render_match_pins_the_binding() {
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    // The claim only exists under the v2 signed layout; give the app a v2
    // policy so the pin changes the render.
    let policy_text =
        "# enclava-cap-volume-layout: guest-memory-v2\npackage agent_policy\n".to_string();
    app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_sha256: Sha256::digest(policy_text.as_bytes()).into(),
        policy_text,
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    // An artifact signed before the log_spool_storage claim existed hashes
    // a render without it.
    let mut pre_spool_app = app.clone();
    pre_spool_app
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_log_spool_bind_claim = true;
    let (_, pre_spool_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&pre_spool_app);
    let artifacts = artifacts_with_expected_hash(
        &descriptor,
        hex::decode(pre_spool_hash).unwrap().try_into().unwrap(),
    );
    artifacts
        .validate_and_pin_cc_init_data_render(&mut app)
        .expect("pre-spool-claim render must validate");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(
        binding.omit_log_spool_bind_claim,
        "a pre-claim-only match must pin the binding to the claim-less render"
    );
    assert!(
        !binding.omit_log_encryption_claim,
        "the log-encryption pin must stay modern when only the spool claim differs"
    );
}

#[test]
fn spool_gate_unsupported_rejects_claim_bearing_artifacts() {
    // cap#290 review (init-first rollout): while this API deployment does
    // not declare the `log_spool_storage` bind capability, an artifact
    // signed over a claim-bearing render must be REJECTED — a pre-bind
    // enclava-init parses the additive ConfigMap key but never performs the
    // state-PVC bind, leaving the spool on the RAM mountpoint. The distinct
    // diagnostic directs the operator to re-sign after the init rollout.
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    // The claim only exists under the v2 signed layout.
    let policy_text =
        "# enclava-cap-volume-layout: guest-memory-v2\npackage agent_policy\n".to_string();
    app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_sha256: Sha256::digest(policy_text.as_bytes()).into(),
        policy_text,
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    let (_, claim_bearing_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&app);
    let err = crate::signing_service::pin_matching_cc_init_data_render(
        &mut app,
        &claim_bearing_hash,
        false,
        false, // deployment does not declare log_spool_storage state-bind
    )
    .expect_err("claim-bearing artifact must be rejected while the gate is unsupported");
    assert!(
        matches!(&err, SigningServiceError::Mismatch(msg) if msg.contains("log_spool_storage") && msg.contains("re-sign") && msg.contains("platform rendered") && msg.contains("cc_init_data contract")),
        "expected a re-sign diagnostic naming log_spool_storage, got: {err:?}"
    );
    assert!(
        !app.workload_artifact_binding
            .as_ref()
            .unwrap()
            .omit_log_spool_bind_claim,
        "a rejected artifact must not keep any legacy pin"
    );
}

// --- claim-less artifacts once sealing is required (cap#244 review) ---

#[test]
fn required_seal_policy_rejects_claim_less_artifacts() {
    // An artifact signed before the seal claim existed (claim-less render)
    // must be REJECTED once the active signed release requires sealing —
    // enclava-init would default the missing claim to `adopt`, letting a
    // hostile host replay an unsealed header. The artifact must be
    // re-signed instead.
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    let mut pre_seal_app = app.clone();
    pre_seal_app
        .workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_luks2_header_seal_claim = true;
    let (_, pre_seal_hash) =
        enclava_engine::manifest::cc_init_data::compute_cc_init_data(&pre_seal_app);
    let err = crate::signing_service::pin_matching_cc_init_data_render(
        &mut app,
        &pre_seal_hash,
        true, // active signed release: luks2_header_seal = required
        true, // deployment declares log_spool_storage = state-bind-v1
    )
    .expect_err("claim-less artifact must be rejected under a required seal");
    assert!(
        matches!(err, SigningServiceError::Mismatch(ref msg) if msg.contains("requires sealing")),
        "expected a re-sign diagnostic, got: {err:?}"
    );
    assert!(
        !app.workload_artifact_binding
            .as_ref()
            .unwrap()
            .omit_luks2_header_seal_claim,
        "a rejected artifact must not keep any legacy pin"
    );
}

#[test]
fn required_seal_policy_still_accepts_modern_render() {
    // Under a required seal, an artifact signed over the full modern render
    // (with the claim) keeps validating.
    let descriptor = descriptor();
    let mut app = pinned_app_for_descriptor(&descriptor);
    let (_, modern_hash) = enclava_engine::manifest::cc_init_data::compute_cc_init_data(&app);
    crate::signing_service::pin_matching_cc_init_data_render(
        &mut app,
        &modern_hash,
        true, // active signed release: luks2_header_seal = required
        true, // deployment declares log_spool_storage = state-bind-v1
    )
    .expect("modern render must still validate under a required seal");
    let binding = app.workload_artifact_binding.as_ref().unwrap();
    assert!(!binding.omit_luks2_header_seal_claim);
    assert!(!binding.omit_log_encryption_claim);
}

#[test]
fn the_signed_init_data_decides_whether_a_health_check_is_rendered() {
    use enclava_common::app_health::HealthCheck;
    let descriptor = descriptor();
    let mut stored = pinned_app_for_descriptor(&descriptor);
    stored.health_check = Some(HealthCheck {
        path: "/readyz".to_string(),
        interval_seconds: 30,
        timeout_seconds: 5,
    });
    let hash =
        |app: &ConfidentialApp| enclava_engine::manifest::cc_init_data::compute_cc_init_data(app).1;
    let pin = |app: &mut ConfidentialApp, expected: &str| {
        crate::signing_service::pin_matching_cc_init_data_render(app, expected, false, true)
    };

    // Signed with the claim: it is rendered.
    let mut app = stored.clone();
    pin(&mut app, &hash(&stored)).expect("claim-bearing render");
    assert_eq!(app.signed_health_check(), stored.health_check.as_ref());

    // Signed without it (an older CLI): the deployment has no check.
    let mut without = stored.clone();
    without.health_check = None;
    let mut app = stored.clone();
    pin(&mut app, &hash(&without)).expect("render without the claim");
    assert_eq!(app.signed_health_check(), None);
    assert_eq!(hash(&app), hash(&without));

    // The customer signed another path than the one stored: refused.
    let mut other = stored.clone();
    other.health_check.as_mut().unwrap().path = "/other".to_string();
    let mut app = stored.clone();
    pin(&mut app, &hash(&other)).expect_err("stored and signed checks differ");
}

async fn insert_acceptance_test_deployment(pool: &sqlx::PgPool, descriptor: &DeploymentDescriptor) {
    let suffix = descriptor.org_id.simple().to_string();
    sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
        .bind(descriptor.org_id)
        .bind(format!("acceptance-test-{suffix}"))
        .bind(&suffix[..8])
        .execute(pool)
        .await
        .expect("insert acceptance test organization");
    sqlx::query(
        "INSERT INTO apps (
             id, org_id, name, namespace, instance_id, tenant_id,
             service_account, bootstrap_owner_pubkey_hash,
             tenant_instance_identity_hash, domain, tee_domain
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(descriptor.app_id)
    .bind(descriptor.org_id)
    .bind(&descriptor.app_name)
    .bind(&descriptor.namespace)
    .bind(format!("instance-{suffix}"))
    .bind(&descriptor.org_slug)
    .bind(&descriptor.service_account)
    .bind("11".repeat(32))
    .bind("22".repeat(32))
    .bind(&descriptor.app_domain)
    .bind(&descriptor.tee_domain)
    .execute(pool)
    .await
    .expect("insert acceptance test app");
    // A historical terminal row needs no unrelated durable apply-job fixture.
    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, status, spec_snapshot, image_digest
         ) VALUES ($1, $2, $3, 'api', 'failed', $4, $5)",
    )
    .bind(descriptor.deploy_id)
    .bind(descriptor.org_id)
    .bind(descriptor.app_id)
    .bind(serde_json::json!({"image": &descriptor.image_ref}))
    .bind(&descriptor.image_digest)
    .execute(pool)
    .await
    .expect("insert acceptance test deployment");
}

fn acceptance_test_artifacts(
    descriptor: &DeploymentDescriptor,
) -> (DeploymentSigningArtifacts, SignedPolicyArtifact) {
    let artifacts = signing_artifacts(descriptor.clone());
    let signed = signed_policy_artifact(&artifacts, &SigningKey::from_bytes(&[0x77; 32]));
    (artifacts, signed)
}

async fn accepted_counts(pool: &sqlx::PgPool, app_id: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM workload_artifacts WHERE app_id = $1),
                (SELECT desired_generation FROM kbs_signed_policy_reconciliation
                  WHERE singleton)",
    )
    .bind(app_id)
    .fetch_one(pool)
    .await
    .expect("count accepted artifacts and desired generation")
}

#[tokio::test]
async fn signed_acceptance_commits_artifact_and_generation_together() {
    let _singleton = crate::test_support::SIGNED_POLICY_SINGLETON_LOCK
        .lock()
        .await;
    let (_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap340_accept_commit").await;
    let descriptor = descriptor();
    insert_acceptance_test_deployment(&pool, &descriptor).await;
    let (artifacts, signed) = acceptance_test_artifacts(&descriptor);

    let mut tx = pool.begin().await.expect("begin acceptance");
    let generation = accept_signed_workload_artifacts(
        &mut tx,
        descriptor.app_id,
        descriptor.deploy_id,
        &artifacts,
        &signed,
    )
    .await
    .expect("accept signed artifacts");
    assert_eq!(generation, 1, "fresh singleton starts at generation one");
    tx.commit().await.expect("commit acceptance");

    assert_eq!(
        accepted_counts(&pool, descriptor.app_id).await,
        (1, 1),
        "artifact row and reconciliation generation must commit as one"
    );

    crate::test_support::drop_isolated_database("cap340_accept_commit", pool).await;
}

#[tokio::test]
async fn signed_acceptance_rolls_back_artifact_and_generation_together() {
    let _singleton = crate::test_support::SIGNED_POLICY_SINGLETON_LOCK
        .lock()
        .await;
    let (_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap340_accept_rollback").await;
    let descriptor = descriptor();
    insert_acceptance_test_deployment(&pool, &descriptor).await;
    let (artifacts, signed) = acceptance_test_artifacts(&descriptor);

    let mut tx = pool.begin().await.expect("begin acceptance");
    accept_signed_workload_artifacts(
        &mut tx,
        descriptor.app_id,
        descriptor.deploy_id,
        &artifacts,
        &signed,
    )
    .await
    .expect("accept signed artifacts");
    tx.rollback().await.expect("abort acceptance");

    assert_eq!(
        accepted_counts(&pool, descriptor.app_id).await,
        (0, 0),
        "an aborted acceptance must leave neither the artifact row nor the bump"
    );

    crate::test_support::drop_isolated_database("cap340_accept_rollback", pool).await;
}

fn reload_variant_policy_text(reload: bool) -> String {
    let marker = if reload {
        "# enclava-cap-tenant-ingress: reload-v1\n"
    } else {
        ""
    };
    format!(
        "# enclava-cap-volume-layout: guest-memory-v2\n{marker}package agent_policy\n\n\
         default CreateContainerRequest := true\n"
    )
}

/// A signing service whose two routes each have their own reload setting, as
/// two replicas during a rollout do. `/sign` checks the descriptor envelope as
/// the real one does. `honors_request` is the service that reads
/// `tenant_ingress_reload`; without it, an older one.
#[derive(Clone)]
struct ReloadSigner {
    generation_setting: bool,
    signing_setting: bool,
    honors_request: bool,
    artifacts: DeploymentSigningArtifacts,
    requests: std::sync::Arc<std::sync::Mutex<Vec<(&'static str, serde_json::Value)>>>,
}

impl ReloadSigner {
    fn generate(&self, path: &'static str, request: serde_json::Value) -> String {
        let requested = request["tenant_ingress_reload"].as_bool();
        self.requests.lock().unwrap().push((path, request));
        let setting = if path == "/sign" {
            self.signing_setting
        } else {
            self.generation_setting
        };
        reload_variant_policy_text(requested.filter(|_| self.honors_request).unwrap_or(setting))
    }

    fn sign(
        &self,
        request: serde_json::Value,
    ) -> Result<axum::Json<SignedPolicyArtifact>, (axum::http::StatusCode, String)> {
        let blob = |name: &str| -> serde_json::Value {
            serde_json::from_str(request[name].as_str().unwrap()).expect("a signed envelope")
        };
        let envelope = blob("customer_descriptor_blob");
        let keyring_envelope = blob("org_keyring_blob");
        let descriptor: DeploymentDescriptor =
            serde_json::from_value(envelope["descriptor"].clone()).unwrap();
        let keyring: OrgKeyring =
            serde_json::from_value(keyring_envelope["keyring"].clone()).unwrap();
        let key = |value: &serde_json::Value| {
            VerifyingKey::from_bytes(
                &hex::decode(value.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap()
        };
        let signature = |value: &serde_json::Value| {
            ed25519_dalek::Signature::from_slice(&hex::decode(value.as_str().unwrap()).unwrap())
                .unwrap()
        };
        assert_eq!(descriptor.org_id, keyring.org_id);
        // The bootstrapped owner of the fixture org.
        let owner = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
        assert_eq!(key(&keyring_envelope["signing_pubkey"]), owner);
        owner
            .verify_strict(
                &canonical_keyring_bytes_test(&keyring),
                &signature(&keyring_envelope["signature"]),
            )
            .expect("keyring signature");
        let deployer = key(&envelope["signing_pubkey"]);
        assert!(
            keyring
                .members
                .iter()
                .any(|member| member.pubkey == deployer.to_bytes()),
            "descriptor signer is a keyring member"
        );
        deployer
            .verify_strict(
                &enclava_common::descriptor::descriptor_canonical_bytes(&descriptor),
                &signature(&envelope["signature"]),
            )
            .expect("descriptor signature");
        let text = self.generate("/sign", request);
        if descriptor.expected_agent_policy_hash != <[u8; 32]>::from(Sha256::digest(&text)) {
            return Err((
                axum::http::StatusCode::BAD_REQUEST,
                "descriptor expected_agent_policy_hash does not match generated agent policy"
                    .to_string(),
            ));
        }
        Ok(axum::Json(signed_policy_artifact_with(
            &self.artifacts,
            &SigningKey::from_bytes(&[0x52; 32]),
            text,
        )))
    }

    async fn spawn(self) -> SigningServiceClient {
        use axum::{Json, Router, extract::State, routing::post};
        let router =
            Router::new()
                .route(
                    "/agent-policy",
                    post(
                        |State(signer): State<ReloadSigner>,
                         Json(request): Json<serde_json::Value>| async move {
                            let text = signer.generate("/agent-policy", request);
                            Json(AgentPolicyResponse {
                                agent_policy_sha256: hex::encode(Sha256::digest(text.as_bytes())),
                                agent_policy_text: text,
                                genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test"
                                    .to_string(),
                                log_encryption: None,
                                pod_supplemental_groups: None,
                            })
                        },
                    ),
                )
                .route(
                    "/sign",
                    post(
                        |State(signer): State<ReloadSigner>,
                         Json(request): Json<serde_json::Value>| async move {
                            signer.sign(request)
                        },
                    ),
                )
                .with_state(self);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        SigningServiceClient::new(url, None).unwrap()
    }
}

/// The variant of a submitted artifact survives a signing service whose
/// `TENANT_INGRESS_RELOAD_MARKER` says otherwise, on both of its routes.
#[tokio::test]
async fn submitted_artifact_selects_the_reload_variant_across_the_signer_setting() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_reload_variant").await;
    let (app, deployment_id, _setup_handle, payload) =
        crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    crate::deployment_jobs::tests::replace_job_with_valid_signed_binding(
        &pool,
        deployment_id,
        payload,
        &mut state,
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    let stored = load_stored_customer_authority_in_tx(&mut tx, app.id, deployment_id)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    // The fixture's deployer and platform signing-service keys.
    let deployer = SigningKey::from_bytes(&[0x41; 32]);
    let platform_pubkey_hex = hex::encode(
        SigningKey::from_bytes(&[0x52; 32])
            .verifying_key()
            .to_bytes(),
    );

    // (artifact marked, generation setting, signing setting, signer reads the
    //  field, accepted, what each request states)
    let (yes, no) = (Some(true), Some(false));
    let with_artifact = [
        (false, false, false, true, true, &[None, None][..]),
        (false, false, false, false, true, &[None, None]),
        (true, false, false, true, true, &[yes, yes]),
        (true, true, true, true, true, &[yes, yes]),
        (true, true, false, true, true, &[yes, yes]),
        (true, false, true, true, true, &[yes, yes]),
        (false, true, true, true, true, &[None, no, no]),
        // The setting toggles between generation and signing, both ways.
        (false, false, true, true, true, &[None, None, no]),
        (false, true, false, true, true, &[None, no, no]),
        // An older service ignores the field: at most one retry, then refusal.
        (true, false, false, false, false, &[yes, yes]),
        (false, true, true, false, false, &[None, no, no]),
        (false, false, true, false, false, &[None, None, no]),
    ];
    // A descriptor and keyring alone: only the signed hash tells the variant.
    let descriptor_only = [
        (false, false, false, true, true, &[None, None][..]),
        (true, true, true, true, true, &[None, None]),
        (true, false, false, true, true, &[None, yes, yes]),
        (false, true, true, true, true, &[None, no, no]),
        (true, true, false, true, true, &[None, None, yes]),
        (false, false, true, true, true, &[None, None, no]),
        // An older service: two generations, one signing request, refused.
        (true, false, false, false, false, &[None, yes, None]),
        (false, true, true, false, false, &[None, no, None]),
    ];
    for (
        submits_artifact,
        (marked, generation_setting, signing_setting, honors_request, accepted, stated),
    ) in with_artifact
        .into_iter()
        .map(|case| (true, case))
        .chain(descriptor_only.into_iter().map(|case| (false, case)))
    {
        let case = format!(
            "marked={marked} generation={generation_setting} signing={signing_setting} \
             honors={honors_request} artifact={submits_artifact}"
        );
        let text = reload_variant_policy_text(marked);
        let mut artifacts = stored.clone();
        artifacts.descriptor.expected_agent_policy_hash = Sha256::digest(text.as_bytes()).into();
        artifacts.descriptor_core_hash = descriptor_core_hash(&artifacts.descriptor);
        artifacts.descriptor_signature = deployer
            .sign(&enclava_common::descriptor::descriptor_canonical_bytes(
                &artifacts.descriptor,
            ))
            .to_bytes();
        artifacts.customer_descriptor_blob = serde_json::json!({
            "descriptor": artifacts.descriptor,
            "signature": hex::encode(artifacts.descriptor_signature),
            "signing_key_id": "durable-owner",
            "signing_pubkey": hex::encode(deployer.verifying_key().to_bytes()),
        })
        .to_string();
        artifacts.org_keyring_blob = artifacts.org_keyring_envelope.to_string();
        // Signed by the customer, so CAP has the platform sign its own copy.
        let submitted = signed_policy_artifact_with(&artifacts, &deployer, text.clone());
        let signer = ReloadSigner {
            generation_setting,
            signing_setting,
            honors_request,
            artifacts: artifacts.clone(),
            requests: Default::default(),
        };
        let requests = signer.requests.clone();
        state.signing_service = Some(signer.spawn().await);

        let result = crate::routes::deployments::resolve_signed_policy_artifact(
            &state,
            &artifacts,
            submits_artifact.then(|| serde_json::to_string(&submitted).unwrap()),
            Some(&platform_pubkey_hex),
            None,
            None,
        )
        .await;
        match result {
            Ok(artifact) => {
                assert!(accepted, "{case}");
                assert_eq!(artifact.agent_policy_text, text, "{case}");
            }
            Err((_, body)) => assert!(!accepted, "{case}: {body:?}"),
        }
        let requests = requests.lock().unwrap();
        let sent: Vec<Option<bool>> = requests
            .iter()
            .map(|(_, request)| {
                request
                    .get("tenant_ingress_reload")
                    .map(|value| value.as_bool().unwrap())
            })
            .collect();
        assert_eq!(sent, stated, "{case}");
        // The customer-signed artifact always ends at /sign, last.
        assert_eq!(requests.last().unwrap().0, "/sign", "{case}");
    }

    // A present but undecodable artifact: one generation, then its own error,
    // even where the default does not match the signed hash.
    let mut artifacts = stored.clone();
    artifacts.descriptor.expected_agent_policy_hash =
        Sha256::digest(reload_variant_policy_text(false).as_bytes()).into();
    artifacts.descriptor_core_hash = descriptor_core_hash(&artifacts.descriptor);
    artifacts.descriptor_signature = deployer
        .sign(&enclava_common::descriptor::descriptor_canonical_bytes(
            &artifacts.descriptor,
        ))
        .to_bytes();
    let signer = ReloadSigner {
        generation_setting: true,
        signing_setting: true,
        honors_request: true,
        artifacts: artifacts.clone(),
        requests: Default::default(),
    };
    let requests = signer.requests.clone();
    state.signing_service = Some(signer.spawn().await);
    let (status, body) = crate::routes::deployments::resolve_signed_policy_artifact(
        &state,
        &artifacts,
        Some("{not an artifact".to_string()),
        Some(&platform_pubkey_hex),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(body.0["error"], "signed_artifact_invalid");
    assert_eq!(requests.lock().unwrap().len(), 1);
    crate::test_support::drop_isolated_database("cap_reload_variant", pool).await;
}

/// Only the descriptor-hash refusal is retried.
#[tokio::test]
async fn sign_for_artifact_does_not_retry_other_refusals() {
    use axum::{Router, http::StatusCode, routing::post};
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let router = Router::new().route(
        "/sign",
        post(move || async move {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (
                StatusCode::BAD_REQUEST,
                "descriptor signature verification failed",
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = SigningServiceClient::new(url, None).unwrap();
    let mut request = signing_artifacts(descriptor()).sign_request(None);

    assert!(
        client
            .sign_for_artifact(&mut request, Some(false))
            .await
            .is_err()
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(request.tenant_ingress_reload, None);
}

/// On the alternate generation too, only the service's 400 means that no
/// reload variant exists.
#[tokio::test]
async fn alternate_generation_refusal_counts_only_as_a_bad_request() {
    use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
    for refusal_status in [StatusCode::BAD_REQUEST, StatusCode::INTERNAL_SERVER_ERROR] {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let router = Router::new().route(
            "/agent-policy",
            post(move || async move {
                if counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                    return (refusal_status, RELOAD_NOT_SUPPORTED_REFUSAL).into_response();
                }
                let text = reload_variant_policy_text(false);
                Json(AgentPolicyResponse {
                    agent_policy_sha256: hex::encode(Sha256::digest(text.as_bytes())),
                    agent_policy_text: text,
                    genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
                    log_encryption: None,
                    pod_supplemental_groups: None,
                })
                .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = SigningServiceClient::new(url, None).unwrap();
        let mut descriptor = descriptor();
        descriptor.expected_agent_policy_hash = [0; 32];
        let mut request = AgentPolicyRequest {
            descriptor,
            log_encryption: None,
            supports_pod_supplemental_groups: false,
            tenant_ingress_reload: None,
        };

        let result = client.agent_policy_for_descriptor(&mut request).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        if refusal_status == StatusCode::BAD_REQUEST {
            assert_eq!(result.unwrap().1, None);
        } else {
            assert!(matches!(
                result,
                Err(SigningServiceError::Upstream { status, .. }) if status == refusal_status
            ));
        }
    }
}

/// A marked policy is refused when this API's renderer would not run the reload
/// script, both at acceptance (and stored re-render) and before an apply.
#[test]
fn marked_policy_is_refused_unless_the_renderer_takes_the_reload_script() {
    use enclava_engine::types::CaddyTlsMode;
    let mut app = confidential_app_for_descriptor(&descriptor());
    let text = reload_variant_policy_text(true);
    app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_sha256: Sha256::digest(text.as_bytes()).into(),
        policy_text: text,
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });

    app.attestation.caddy_tls_mode = CaddyTlsMode::Acme;
    let error = signing_artifacts(descriptor())
        .validate_and_pin_cc_init_data_render(&mut app)
        .unwrap_err();
    let (status, body) = crate::routes::deployments::signing_error_response(error, None);
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(body.0["error"], "tenant_ingress_reload_not_supported");
    assert!(matches!(
        enclava_engine::validate::validate_app(&app),
        Err(enclava_engine::validate::ValidationError::ReloadSelectionNotRendered)
    ));

    app.attestation.caddy_tls_mode = CaddyTlsMode::Dns01Broker;
    assert!(!enclava_engine::manifest::containers::reload_selection_is_not_rendered(&app));
}

/// The preflight refuses a marked policy this API would not render, before the
/// CLI acts on it.
#[tokio::test]
async fn preflight_refuses_a_marked_policy_this_api_does_not_render() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_reload_preflight").await;
    let (app, deployment_id, _setup_handle, payload) =
        crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    crate::deployment_jobs::tests::replace_job_with_valid_signed_binding(
        &pool,
        deployment_id,
        payload,
        &mut state,
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    let artifacts = load_stored_customer_authority_in_tx(&mut tx, app.id, deployment_id)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();

    use enclava_engine::types::CaddyTlsMode;
    // (TLS mode, marked, stored app: auto-unlock, stored profile, accepted)
    for (tls_mode, marked, stored_unlock, stored_profile, accepted) in [
        (CaddyTlsMode::Acme, true, "password", "restricted", false),
        (CaddyTlsMode::Acme, false, "password", "restricted", true),
        (
            CaddyTlsMode::Dns01Broker,
            true,
            "password",
            "restricted",
            true,
        ),
        // A deploy replaces the stored profile with the descriptor's.
        (
            CaddyTlsMode::Dns01Broker,
            true,
            "password",
            "rootful-sudo",
            true,
        ),
        // The auto-unlock conversion redeploys with the stored one.
        (CaddyTlsMode::Dns01Broker, true, "auto", "restricted", true),
        (
            CaddyTlsMode::Dns01Broker,
            true,
            "auto",
            "rootful-sudo",
            false,
        ),
        (
            CaddyTlsMode::Dns01Broker,
            false,
            "auto",
            "rootful-sudo",
            true,
        ),
    ] {
        let case = format!("{tls_mode:?} marked={marked} {stored_unlock} stored={stored_profile}");
        sqlx::query("UPDATE apps SET unlock_mode = $2::unlock_enum WHERE id = $1")
            .bind(app.id)
            .bind(stored_unlock)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE app_containers SET workload_security_profile = $2 WHERE app_id = $1")
            .bind(app.id)
            .bind(stored_profile)
            .execute(&pool)
            .await
            .unwrap();
        state.attestation.as_mut().unwrap().caddy_tls_mode = tls_mode;
        let signer = ReloadSigner {
            generation_setting: marked,
            signing_setting: marked,
            honors_request: true,
            artifacts: artifacts.clone(),
            requests: Default::default(),
        };
        state.signing_service = Some(signer.spawn().await);
        let auth = crate::auth::middleware::AuthContext {
            user_id: Uuid::new_v4(),
            org_id: app.org_id,
            org_name: "org".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        };
        let result = crate::routes::deployments::generate_agent_policy(
            auth,
            axum::extract::State(state.clone()),
            axum::extract::Path(app.name.clone()),
            axum::Json(crate::routes::deployments::AgentPolicyRequest {
                descriptor: artifacts.descriptor.clone(),
                log_encryption: None,
                supports_pod_supplemental_groups: false,
            }),
        )
        .await;
        match result {
            Ok(_) => assert!(accepted, "{case}"),
            Err((status, body)) => {
                assert!(!accepted, "{case}: {body:?}");
                assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
                assert_eq!(body.0["error"], "tenant_ingress_reload_not_supported");
            }
        }
    }
    crate::test_support::drop_isolated_database("cap_reload_preflight", pool).await;
}
