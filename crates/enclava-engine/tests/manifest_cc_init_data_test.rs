use enclava_engine::manifest::cc_init_data::{
    ALLOW_DEV_RUNTIME_CLASS_ENV, CC_INIT_DATA_CONTRACT_VERSION, COCO_DEV_RUNTIME_CLASS,
    CcInitDataOptions, DEFAULT_RUNTIME_CLASS, RUNTIME_CLASS_ENV, RuntimeClassConfigError,
    build_toml, build_toml_with_options, cc_init_data_hash_mismatch_detail, encode_cc_init_data,
    resolve_runtime_class_with_env, set_tls_certificate_trust_anchors_pem, sha256_hex,
    validate_luks2_header_seal_claim,
};
use enclava_engine::manifest::enclava_init_config::generate_enclava_init_configmap;
use enclava_engine::testutil::sample_app;
use enclava_engine::types::{
    GeneratedAgentPolicy, WorkloadArtifactBinding, WorkloadSecurityProfile,
};
use sha2::{Digest, Sha256};

#[test]
fn toml_contains_policy_rego() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("package agent_policy"));
    assert!(toml.contains("AllowRequestsFailingPolicy"));
}

#[test]
fn toml_embeds_generated_agent_policy_when_present() {
    let mut app = sample_app();
    let policy_text = "package agent_policy\n\ndefault CreateContainerRequest := true\n";
    app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_text: policy_text.to_string(),
        policy_sha256: Sha256::digest(policy_text.as_bytes()).into(),
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });

    let toml = build_toml(&app);
    let parsed: toml::Value = toml::from_str(&toml).unwrap();
    let embedded = parsed
        .get("data")
        .and_then(toml::Value::as_table)
        .and_then(|data| data.get("policy.rego"))
        .and_then(toml::Value::as_str)
        .unwrap();

    assert_eq!(embedded, policy_text);
    assert!(!embedded.contains("AllowRequestsFailingPolicy"));
}

#[test]
fn agent_policy_fails_closed() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("default AllowRequestsFailingPolicy := false"));
    assert!(toml.contains("default CreateContainerRequest := false"));
    assert!(toml.contains("default ExecProcessRequest := false"));
    assert!(toml.contains("default CopyFileRequest := false"));
    assert!(toml.contains("default WriteStreamRequest := false"));
    assert!(!toml.contains("default AllowRequestsFailingPolicy := true"));
}

#[test]
fn agent_policy_create_container_is_bound_to_workload_identity() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("CreateContainerRequest {"));
    assert!(toml.contains(
        "input.OCI.Annotations[\"io.kubernetes.cri.image-name\"] == \"ghcr.io/test/app@sha256:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234\""
    ));
    assert!(toml.contains(
        "input.OCI.Annotations[\"io.kubernetes.pod.namespace\"] == \"cap-test-org-test-app\""
    ));
    assert!(toml.contains(
        "input.OCI.Annotations[\"io.kubernetes.pod.service-account.name\"] == \"cap-test-app-sa\""
    ));
    assert!(
        toml.contains("input.OCI.Annotations[\"tenant.enclava.dev/instance\"] == \"test-app\"")
    );
    assert!(
        toml.contains("input.OCI.Annotations[\"tenant.flowforge.sh/instance\"] == \"test-app\"")
    );
}

#[test]
fn toml_contains_image_digest() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains(
        "image_digest = \"ghcr.io/test/app@sha256:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234\""
    ));
    assert!(toml.contains(
        "ghcr.io/test/app@sha256:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
    ));
}

#[test]
fn toml_contains_namespace() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("cap-test-org-test-app"));
}

#[test]
fn toml_contains_service_account() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("cap-test-app-sa"));
}

#[test]
fn data_claims_include_required_rego_descriptor_anchors() {
    let app = sample_app();
    let toml = build_toml(&app);
    let value: toml::Value = toml::from_str(&toml).unwrap();
    let data = value.get("data").and_then(toml::Value::as_table).unwrap();

    for key in [
        "image_digest",
        "signer_identity_subject",
        "signer_identity_issuer",
        "namespace",
        "service_account",
        "identity_hash",
        "argon2_salt_hex",
        "kbs_url",
        "kbs_resource_path",
        "kbs_attestation_token_url",
        "mode",
        "runtime_class",
        "state_device",
        "state_mapping_name",
        "state_mount_path",
        "state_hkdf_info",
        "tls_state_device",
        "tls_state_mapping_name",
        "tls_state_mount_path",
        "tls_state_hkdf_info",
        "unlock_socket",
        "attempts_path",
        "state_root",
        "app_bind_mounts",
        "trustee_policy_read_available",
    ] {
        let value = data.get(key).and_then(toml::Value::as_str).unwrap();
        assert!(!value.is_empty(), "{key} must be non-empty");
    }

    assert_eq!(
        data["image_digest"].as_str().unwrap(),
        app.primary_container().unwrap().image.digest_ref()
    );
    assert_eq!(
        data["signer_identity_subject"].as_str().unwrap(),
        app.signer_identity_subject.as_deref().unwrap()
    );
    assert_eq!(
        data["signer_identity_issuer"].as_str().unwrap(),
        app.signer_identity_issuer.as_deref().unwrap()
    );
    assert_eq!(data["namespace"].as_str().unwrap(), app.namespace);
    assert_eq!(
        data["service_account"].as_str().unwrap(),
        app.service_account
    );
    assert_eq!(
        data["identity_hash"].as_str().unwrap(),
        app.tenant_instance_identity_hash
    );
    assert_eq!(
        data["argon2_salt_hex"].as_str().unwrap(),
        cm_argon2_salt_hex(&app)
    );
    assert_eq!(
        data["kbs_resource_path"].as_str().unwrap(),
        app.owner_resource_path()
    );
    assert_eq!(
        data["kbs_url"].as_str().unwrap(),
        "http://127.0.0.1:8081/internal/owner-seed"
    );
    assert_eq!(
        data["kbs_attestation_token_url"].as_str().unwrap(),
        "http://127.0.0.1:8006/aa/token?token_type=kbs"
    );
    assert_eq!(data["mode"].as_str().unwrap(), "password");
    assert_eq!(
        data["runtime_class"].as_str().unwrap(),
        DEFAULT_RUNTIME_CLASS
    );
    assert_eq!(data["state_device"].as_str().unwrap(), "/dev/csi0");
    assert_eq!(data["state_mapping_name"].as_str().unwrap(), "cap-state");
    assert_eq!(data["state_mount_path"].as_str().unwrap(), "/state");
    assert_eq!(data["state_hkdf_info"].as_str().unwrap(), "state-luks-key");
    assert_eq!(data["tls_state_device"].as_str().unwrap(), "/dev/csi1");
    assert_eq!(
        data["tls_state_mapping_name"].as_str().unwrap(),
        "cap-tls-state"
    );
    assert_eq!(
        data["tls_state_mount_path"].as_str().unwrap(),
        "/state/tls-state"
    );
    assert_eq!(
        data["tls_state_hkdf_info"].as_str().unwrap(),
        "tls-state-luks-key"
    );
    assert_eq!(
        data["unlock_socket"].as_str().unwrap(),
        "/run/enclava-unlock/unlock.sock"
    );
    assert_eq!(
        data["attempts_path"].as_str().unwrap(),
        "/run/enclava-unlock/unlock-attempts"
    );
    assert_eq!(data["state_root"].as_str().unwrap(), "/state");
    assert_eq!(data["app_uid"].as_str(), Some("10001"));
    assert_eq!(data["app_gid"].as_str(), Some("10001"));
    assert_eq!(data["caddy_uid"].as_str(), Some("10002"));
    assert_eq!(data["caddy_gid"].as_str(), Some("10002"));
    assert!(data.get("managed_config_gid").is_none());
    assert!(data.get("managed_config_dir_mode").is_none());
    assert_eq!(
        data["app_bind_mounts"].as_str().unwrap(),
        r#"[{"subdir":"app-data","mount_path":"/app/data"}]"#
    );
    assert_eq!(
        data["trustee_policy_read_available"].as_str().unwrap(),
        "false"
    );

    let sidecars: serde_json::Value = serde_json::from_str(
        data.get("sidecar_digests")
            .and_then(toml::Value::as_str)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sidecars["attestation_proxy"].as_str().unwrap(),
        app.attestation.proxy_image.digest()
    );
    assert_eq!(
        sidecars["caddy_ingress"].as_str().unwrap(),
        app.attestation.caddy_image.digest()
    );
}

fn cm_argon2_salt_hex(app: &enclava_engine::types::ConfidentialApp) -> String {
    let cm = enclava_engine::manifest::enclava_init_config::generate_enclava_init_configmap(app);
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    toml::from_str::<toml::Value>(toml_text)
        .unwrap()
        .get("argon2-salt-hex")
        .and_then(toml::Value::as_str)
        .unwrap()
        .to_string()
}

fn options_with_runtime_class(runtime_class: &str) -> CcInitDataOptions {
    CcInitDataOptions {
        kbs_url: "https://kbs.example.test".to_string(),
        kbs_ca_cert_pem: None,
        runtime_class: runtime_class.to_string(),
        luks2_header_seal: "adopt".to_string(),
        log_spool_storage: "state-bind-v1".to_string(),
    }
}

#[test]
fn data_claims_bind_root_workload_identity_and_trustee_flag() {
    let mut app = sample_app();
    app.containers[0].workload_security_profile = WorkloadSecurityProfile::PlatformManagedSshRelay;
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());

    let toml = build_toml(&app);
    let value: toml::Value = toml::from_str(&toml).unwrap();
    let data = value.get("data").and_then(toml::Value::as_table).unwrap();

    assert_eq!(data["app_uid"].as_str(), Some("0"));
    assert_eq!(data["app_gid"].as_str(), Some("0"));
    assert_eq!(data["managed_config_gid"].as_str(), Some("0"));
    assert_eq!(data["managed_config_dir_mode"].as_str(), Some("448"));
    assert_eq!(
        data["trustee_policy_read_available"].as_str().unwrap(),
        "true"
    );
}

#[test]
fn toml_serializes_adversarial_claim_values_without_breakout() {
    let mut app = sample_app();
    app.signer_identity_subject = Some("subject\"with\nnewline\rbackslash\\'''\"\"\"".to_string());
    app.signer_identity_issuer = Some("issuer] [data]\npolicy.rego = true".to_string());
    app.namespace = "cap-test-org-test-app".to_string();
    app.service_account = "cap-test-app-sa".to_string();

    let toml = build_toml(&app);
    let parsed: toml::Value = toml::from_str(&toml).expect("cc_init_data TOML must parse");
    let data = parsed.get("data").and_then(toml::Value::as_table).unwrap();

    assert_eq!(
        data["signer_identity_subject"].as_str(),
        app.signer_identity_subject.as_deref()
    );
    assert_eq!(
        data["signer_identity_issuer"].as_str(),
        app.signer_identity_issuer.as_deref()
    );
    assert!(
        data.get("policy.rego")
            .and_then(toml::Value::as_str)
            .is_some()
    );
}

#[test]
fn toml_contains_policy_instance_annotation() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("\"tenant.enclava.dev/instance\":\"test-app\""));
    assert!(toml.contains("\"tenant.flowforge.sh/instance\":\"test-app\""));
}

#[test]
fn toml_contains_workload_artifact_binding_when_present() {
    let mut app = sample_app();
    app.workload_artifact_binding = Some(WorkloadArtifactBinding {
        omit_app_health_claim: false,
        descriptor_core_hash: [0xab; 32],
        descriptor_signing_pubkey: [0xcd; 32],
        org_keyring_fingerprint: [0xef; 32],
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: false,
    });
    let toml = build_toml(&app);
    assert!(toml.contains(&format!("descriptor_core_hash = \"{}\"", "ab".repeat(32))));
    assert!(toml.contains(&format!(
        "descriptor_signing_pubkey = \"{}\"",
        "cd".repeat(32)
    )));
    assert!(toml.contains(&format!(
        "org_keyring_fingerprint = \"{}\"",
        "ef".repeat(32)
    )));
}

#[test]
fn toml_contains_aa_toml() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("[token_configs]"));
    assert!(toml.contains("[token_configs.kbs]"));
    assert!(toml.contains("http://kbs-service.trustee-operator-system.svc.cluster.local:8080"));
}

#[test]
fn toml_contains_cdh_toml() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("[kbc]"));
    assert!(toml.contains("cc_kbc"));
}

#[test]
fn toml_contains_identity_toml() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains("identity.toml"));
    assert!(toml.contains(&format!("tenant_id = \"{}\"", app.namespace)));
    assert!(toml.contains(&format!("instance_id = \"{}\"", app.name)));
    assert!(toml.contains(&format!(
        "owner_resource_type = \"{}\"",
        app.owner_resource_type()
    )));
    assert!(toml.contains(&format!(
        "bootstrap_owner_pubkey_hash = \"{}\"",
        app.bootstrap_owner_pubkey_hash
    )));
    assert!(toml.contains(&format!(
        "tenant_instance_identity_hash = \"{}\"",
        app.tenant_instance_identity_hash
    )));
}

#[test]
fn sha256_hex_is_64_lowercase_hex() {
    let app = sample_app();
    let toml = build_toml(&app);
    let hash = sha256_hex(&toml);
    assert_eq!(hash.len(), 64);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hash, hash.to_lowercase());
}

#[test]
fn sha256_hex_is_deterministic() {
    let app = sample_app();
    let toml = build_toml(&app);
    let h1 = sha256_hex(&toml);
    let h2 = sha256_hex(&toml);
    assert_eq!(h1, h2);
}

#[test]
fn encode_produces_valid_base64() {
    let app = sample_app();
    let toml = build_toml(&app);
    let encoded = encode_cc_init_data(&toml);
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .expect("must be valid base64");
    // Decoded is gzip data -- first two bytes are the gzip magic number
    assert_eq!(decoded[0], 0x1f);
    assert_eq!(decoded[1], 0x8b);
}

#[test]
fn encode_roundtrips_through_gzip() {
    let app = sample_app();
    let toml = build_toml(&app);
    let encoded = encode_cc_init_data(&toml);

    use base64::Engine;
    use std::io::Read;
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .unwrap();
    let mut decoder = flate2::read::GzDecoder::new(&compressed[..]);
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();

    assert_eq!(decompressed, toml);
}

#[test]
fn encode_gzip_has_zero_mtime() {
    // gzip header: magic(2) + method(1) + flags(1) + mtime(4) + ...
    // mtime is at bytes 4-7 and must be all zeros.
    let app = sample_app();
    let toml = build_toml(&app);
    let encoded = encode_cc_init_data(&toml);

    use base64::Engine;
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .unwrap();
    assert_eq!(compressed[4], 0, "mtime byte 0 must be zero");
    assert_eq!(compressed[5], 0, "mtime byte 1 must be zero");
    assert_eq!(compressed[6], 0, "mtime byte 2 must be zero");
    assert_eq!(compressed[7], 0, "mtime byte 3 must be zero");
}

#[test]
fn toml_structure_matches_python_template() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.starts_with("version = \"0.1.0\"\nalgorithm = \"sha256\""));
}

#[test]
fn toml_binds_runtime_class() {
    let app = sample_app();
    let toml = build_toml(&app);
    assert!(toml.contains(&format!("runtime_class = \"{DEFAULT_RUNTIME_CLASS}\"")));
}

/// The class written into the signed init-data is the deployment's recorded
/// class, whatever the memory limit says. Nothing else in the document moves.
#[test]
fn toml_binds_the_recorded_runtime_class() {
    use enclava_engine::manifest::cc_init_data::verify_runtime_class_binding;
    use enclava_engine::manifest::shape::{
        InitMemoryProfile, Recipe, RenderInputs, SMALL_RUNTIME_CLASS,
    };

    let mut app = sample_app();
    assert_eq!(app.resources.memory, "1Gi");
    let legacy = build_toml(&app);
    assert!(legacy.contains(&format!("runtime_class = \"{DEFAULT_RUNTIME_CLASS}\"")));

    app.render = Some(RenderInputs::v1(
        Recipe::Tuned,
        InitMemoryProfile::Pbkdf2,
        "1Gi",
        DEFAULT_RUNTIME_CLASS,
    ));
    let tuned = build_toml(&app);
    assert_eq!(
        tuned,
        legacy.replace(
            &format!("runtime_class = \"{DEFAULT_RUNTIME_CLASS}\""),
            &format!("runtime_class = \"{SMALL_RUNTIME_CLASS}\""),
        )
    );
    let manifests = enclava_engine::manifest::generate_all_manifests(&app);
    verify_runtime_class_binding(&manifests.statefulset, &app)
        .expect("the pod binds the recorded class");

    // A recorded standard render hashes exactly like the legacy one.
    app.render = Some(RenderInputs::v1(
        Recipe::Standard,
        InitMemoryProfile::Unknown,
        "1Gi",
        DEFAULT_RUNTIME_CLASS,
    ));
    assert_eq!(build_toml(&app), legacy);
}

#[test]
fn toml_binds_coco_dev_runtime_class_when_explicitly_selected() {
    let app = sample_app();
    let toml = build_toml_with_options(&app, &options_with_runtime_class(COCO_DEV_RUNTIME_CLASS));
    assert!(toml.contains(&format!("runtime_class = \"{COCO_DEV_RUNTIME_CLASS}\"")));
}

#[test]
fn toml_binds_sidecar_digests() {
    let app = sample_app();
    let toml = build_toml(&app);
    let parsed: toml::Value = toml::from_str(&toml).unwrap();
    let data = parsed.get("data").and_then(toml::Value::as_table).unwrap();
    let sidecars: serde_json::Value =
        serde_json::from_str(data["sidecar_digests"].as_str().unwrap()).unwrap();
    assert_eq!(
        sidecars["attestation_proxy"].as_str().unwrap(),
        "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    );
    assert_eq!(
        sidecars["caddy_ingress"].as_str().unwrap(),
        "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    );
    assert!(!toml.contains("[data.sidecar_digests]"));
}

#[test]
fn verify_runtime_class_binding_passes_for_default_render() {
    use enclava_engine::manifest::cc_init_data::verify_runtime_class_binding;
    let app = sample_app();
    let manifests = enclava_engine::manifest::generate_all_manifests(&app);
    verify_runtime_class_binding(&manifests.statefulset, &app)
        .expect("default app must bind runtime class");
}

#[test]
fn runtime_class_defaults_to_snp() {
    let resolved = resolve_runtime_class_with_env(true, |_| None).unwrap();
    assert_eq!(resolved, DEFAULT_RUNTIME_CLASS);
}

#[test]
fn runtime_class_accepts_coco_dev_in_debug_builds() {
    let resolved = resolve_runtime_class_with_env(true, |name| match name {
        RUNTIME_CLASS_ENV => Some(COCO_DEV_RUNTIME_CLASS.to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(resolved, COCO_DEV_RUNTIME_CLASS);
}

#[test]
fn runtime_class_requires_escape_hatch_for_coco_dev_in_release_builds() {
    let err = resolve_runtime_class_with_env(false, |name| match name {
        RUNTIME_CLASS_ENV => Some(COCO_DEV_RUNTIME_CLASS.to_string()),
        _ => None,
    })
    .unwrap_err();
    assert_eq!(err, RuntimeClassConfigError::DevRuntimeClassInRelease);
}

#[test]
fn runtime_class_accepts_coco_dev_in_release_builds_with_escape_hatch() {
    let resolved = resolve_runtime_class_with_env(false, |name| match name {
        RUNTIME_CLASS_ENV => Some(COCO_DEV_RUNTIME_CLASS.to_string()),
        ALLOW_DEV_RUNTIME_CLASS_ENV => Some("true".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(resolved, COCO_DEV_RUNTIME_CLASS);
}

#[test]
fn runtime_class_rejects_unknown_values() {
    let err = resolve_runtime_class_with_env(true, |name| match name {
        RUNTIME_CLASS_ENV => Some("kata-qemu-tdx".to_string()),
        _ => None,
    })
    .unwrap_err();
    assert_eq!(
        err,
        RuntimeClassConfigError::Unsupported("kata-qemu-tdx".to_string())
    );
}

#[test]
fn log_encryption_claim_is_bound_to_cc_init_data() {
    let mut app = sample_app();
    app.log_encryption = Some(enclava_engine::types::LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });
    let toml = build_toml(&app);
    let value: toml::Value = toml::from_str(&toml).unwrap();
    let data = value.get("data").and_then(toml::Value::as_table).unwrap();
    let handoff: serde_json::Value = serde_json::from_str(
        data.get("log_encryption_json")
            .and_then(toml::Value::as_str)
            .expect("log_encryption_json claim"),
    )
    .unwrap();
    assert_eq!(handoff["algorithm"], "x25519-hpke-v1");
    assert_eq!(handoff["key_id"], "logs-prod");
    assert_eq!(
        handoff["public_key_base64url"],
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    assert_eq!(
        handoff["public_key_sha256"],
        "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU"
    );
    // Rollback-stable frame labels (org_id, app_name) are part of the
    // measured claim: both are constants of the app across the re-renders
    // that reuse one signed artifact (rollback, unlock transition, queued-
    // job replay), so their presence does not break hash reuse.
    assert_eq!(handoff["org_id"], "test-org");
    assert_eq!(handoff["app_name"], "test-app");
    // deployment_id deliberately stays OUT: those operations render under a
    // fresh deployment UUID, so including it would break signed hash reuse.
    assert!(
        handoff.get("deployment_id").is_none(),
        "deployment_id must not be part of the measured log_encryption_json claim"
    );

    // `omit_log_encryption_claim` reproduces the pre-claim byte layout for
    // artifacts signed before this field existed (legacy render pin).
    let mut legacy = app.clone();
    legacy.workload_artifact_binding = Some(WorkloadArtifactBinding {
        omit_app_health_claim: false,
        descriptor_core_hash: [0u8; 32],
        descriptor_signing_pubkey: [0u8; 32],
        org_keyring_fingerprint: [0u8; 32],
        omit_log_encryption_claim: true,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: false,
    });
    let legacy_toml = build_toml(&legacy);
    let legacy_value: toml::Value = toml::from_str(&legacy_toml).unwrap();
    let legacy_data = legacy_value
        .get("data")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert!(
        legacy_data.get("log_encryption_json").is_none(),
        "omit_log_encryption_claim must reproduce the pre-claim byte layout"
    );

    // Absent when log encryption is not configured.
    let plain = build_toml(&sample_app());
    let value: toml::Value = toml::from_str(&plain).unwrap();
    let data = value.get("data").and_then(toml::Value::as_table).unwrap();
    assert!(data.get("log_encryption_json").is_none());
}

#[test]
fn data_claims_carry_luks2_header_seal_rollout_gate() {
    let app = sample_app();
    let toml = build_toml(&app);
    let value: toml::Value = toml::from_str(&toml).unwrap();
    let data = value.get("data").and_then(toml::Value::as_table).unwrap();

    // Default rollout window: legacy adoption stays allowed.
    assert_eq!(
        data.get("luks2_header_seal").and_then(toml::Value::as_str),
        Some("adopt")
    );

    // The claim value is validated by the engine-side helper; "required" is
    // the operator's one-way flip after fleet migration. (The env read is
    // process-global and edition-2024 `set_var` is unsafe, so the "required"
    // variant is asserted through the validator rather than a second full
    // build.)
    assert_eq!(validate_luks2_header_seal_claim("required"), "required");
    assert_eq!(validate_luks2_header_seal_claim("adopt"), "adopt");
}

#[test]
fn v2_log_spool_storage_claim_is_bound_to_cc_init_data() {
    let mut app = sample_app();
    let policy_text = "# enclava-cap-volume-layout: guest-memory-v2\npackage agent_policy\n";
    app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_text: policy_text.to_string(),
        policy_sha256: Sha256::digest(policy_text.as_bytes()).into(),
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    app.log_encryption = Some(enclava_engine::types::LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });
    let toml = build_toml(&app);
    let value: toml::Value = toml::from_str(&toml).unwrap();
    let data = value.get("data").and_then(toml::Value::as_table).unwrap();
    assert_eq!(
        data.get("log_spool_storage").and_then(toml::Value::as_str),
        Some("state-bind-v1"),
        "v2 + encrypted logging binds the spool to the encrypted state PVC"
    );

    // `omit_log_spool_bind_claim` reproduces the pre-claim byte layout for
    // artifacts signed before this field existed.
    let mut legacy = app.clone();
    legacy.workload_artifact_binding = Some(WorkloadArtifactBinding {
        omit_app_health_claim: false,
        descriptor_core_hash: [0u8; 32],
        descriptor_signing_pubkey: [0u8; 32],
        org_keyring_fingerprint: [0u8; 32],
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: true,
    });
    let legacy_toml = build_toml(&legacy);
    let legacy_value: toml::Value = toml::from_str(&legacy_toml).unwrap();
    let legacy_data = legacy_value
        .get("data")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert!(
        legacy_data.get("log_spool_storage").is_none(),
        "omit_log_spool_bind_claim must reproduce the pre-claim byte layout"
    );

    // Absent for older layouts and for v2 without encrypted logging.
    let mut v1_app = app.clone();
    let v1_text =
        "# enclava-cap-volume-layout: guest-memory-v1\npackage agent_policy\n".to_string();
    v1_app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_sha256: Sha256::digest(v1_text.as_bytes()).into(),
        policy_text: v1_text,
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    let v1_toml = build_toml(&v1_app);
    let v1_value: toml::Value = toml::from_str(&v1_toml).unwrap();
    let v1_data = v1_value
        .get("data")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert!(v1_data.get("log_spool_storage").is_none());

    let mut no_log = app.clone();
    no_log.log_encryption = None;
    let no_log_toml = build_toml(&no_log);
    let no_log_value: toml::Value = toml::from_str(&no_log_toml).unwrap();
    let no_log_data = no_log_value
        .get("data")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert!(no_log_data.get("log_spool_storage").is_none());
}

#[test]
fn configured_anchors_render_into_both_guest_documents() {
    // Regression (PR #354 round 1): the anchors reached the signed claim
    // but not the ConfigMap the guest reads — the guest never saw them.
    // Both documents are runtime outputs of the production renderers. The
    // install is process-global (first-set-wins), harmless here: every
    // other test in this binary asserts positive content or hash
    // properties, never key absence.
    set_tls_certificate_trust_anchors_pem(Some(
        "-----BEGIN CERTIFICATE-----\nQUFBQQ==\n-----END CERTIFICATE-----",
    ));
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.tls_certificate_broker_url = Some("https://broker.example.test".to_string());
    app.attestation.trustee_policy_url = Some("https://broker.example.test/policy".to_string());
    app.attestation.workload_artifacts_url =
        Some("https://broker.example.test/artifacts".to_string());

    let claim = build_toml(&app);
    assert!(
        claim.contains("tls_certificate_trust_anchors_pem"),
        "the signed claim must carry the anchors"
    );
    assert!(
        claim.contains("QUFBQQ=="),
        "the claim must carry the anchor bytes"
    );

    let configmap = generate_enclava_init_configmap(&app);
    let config = configmap
        .data
        .as_ref()
        .expect("configmap data")
        .get("config.toml")
        .expect("config.toml rendered");
    assert!(
        config.contains("tls-certificate-trust-anchors-pem"),
        "the ConfigMap the guest reads must carry the anchors"
    );
    assert!(
        config.contains("QUFBQQ=="),
        "the ConfigMap must carry the anchor bytes"
    );
}

// --- cap#436 follow-up: the dual-host swap window (retiring hosts) ---

#[test]
fn tls_certificate_hostnames_claim_splits_required_and_retiring() {
    // cap#517 round 3 (R3-D1): while a swap marker is live, the signed
    // cc_init_data carries the REQUIRED list (platform + incoming custom,
    // exactly what the descriptor covers) under
    // tls_certificate_hostnames, and the retiring domain under its OWN
    // tls_certificate_retiring_hostnames key. The retiring list still
    // rides the signed TOML (D5: it still moves the signed digest), but
    // the init can treat it as best-effort (R3-D2). serde_json serializes
    // each list; push_toml_string wraps each as a TOML string.
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.domain.custom_domain = Some("new.example.com".to_string());
    app.domain.retiring_hosts = vec!["old.example.com".to_string()];
    let toml = build_toml(&app);
    assert!(
        toml.contains(
            "tls_certificate_hostnames = \"[\\\"test-app.abcd1234.enclava.dev\\\",\\\"new.example.com\\\"]\""
        ),
        "the required hostname claim must list platform and the incoming custom host only: {toml}"
    );
    assert!(
        toml.contains("tls_certificate_retiring_hostnames = \"[\\\"old.example.com\\\"]\""),
        "the retiring hostname claim must carry the outgoing host under its own key: {toml}"
    );
    // The unioned three-host line must NOT exist anywhere — the split is
    // real, not additive.
    assert!(
        !toml.contains(
            "tls_certificate_hostnames = \"[\\\"test-app.abcd1234.enclava.dev\\\",\\\"new.example.com\\\",\\\"old.example.com\\\"]\""
        ),
        "the retiring host must not ride the required list: {toml}"
    );
}

#[test]
fn retiring_hosts_change_the_signed_hash() {
    // D5: the cert-carrying deploy's signed list contains both hosts, and
    // the per-deployment hash changes as every deploy's does — the retiring
    // list is part of the hashed bytes while a marker is live.
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.domain.custom_domain = Some("new.example.com".to_string());
    let without = sha256_hex(&build_toml(&app));
    app.domain.retiring_hosts = vec!["old.example.com".to_string()];
    let with = sha256_hex(&build_toml(&app));
    assert_ne!(without, with);
    // The hash-mismatch diagnostic contract is unchanged: it reports the
    // two hashes and the contract version, nothing hostname-specific.
    let detail = cc_init_data_hash_mismatch_detail(&without, &with);
    assert!(detail.starts_with("expected_cc_init_data_hash mismatch:"));
    assert!(detail.contains(&without));
    assert!(detail.contains(&with));
    assert!(detail.contains(&CC_INIT_DATA_CONTRACT_VERSION.to_string()));
}

#[test]
fn empty_retiring_hosts_leave_the_toml_unchanged() {
    // The marker-retired render is byte-identical to the pre-change layout:
    // an empty retiring list never moves the signed bytes.
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.domain.custom_domain = Some("new.example.com".to_string());
    let baseline = build_toml(&app);
    app.domain.retiring_hosts = Vec::new();
    assert_eq!(baseline, build_toml(&app));
    assert!(!baseline.contains("old.example.com"));
}
