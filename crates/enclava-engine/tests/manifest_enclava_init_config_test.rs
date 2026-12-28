//! enclava-init ConfigMap (Phase 5).

use enclava_engine::manifest::cc_init_data;
use enclava_engine::manifest::enclava_init_config::generate_enclava_init_configmap;
use enclava_engine::testutil::sample_app;
use enclava_engine::types::{
    LogEncryptionConfig, WorkloadArtifactBinding, WorkloadSecurityProfile,
};
use sha2::{Digest, Sha256};

#[test]
fn cm_name_is_per_app() {
    let cm = generate_enclava_init_configmap(&sample_app());
    assert_eq!(cm.metadata.name.as_deref(), Some("test-app-enclava-init"));
}

#[test]
fn config_toml_has_both_volume_blocks() {
    let cm = generate_enclava_init_configmap(&sample_app());
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    assert!(toml_text.contains("[state]"));
    assert!(toml_text.contains("[tls-state]"));
    assert!(toml_text.contains("state-root = \"/state\""));
    assert!(toml_text.contains("unlock-socket = \"/run/enclava-unlock/unlock.sock\""));
    assert!(toml_text.contains("attempts-path = \"/run/enclava-unlock/unlock-attempts\""));
    assert!(toml_text.contains("mount-path = \"/state\""));
    assert!(toml_text.contains("mount-path = \"/state/tls-state\""));
    assert!(toml_text.contains("hkdf-info = \"state-luks-key\""));
    assert!(toml_text.contains("hkdf-info = \"tls-state-luks-key\""));
}

#[test]
fn config_toml_has_runtime_ownership_and_app_bind_mounts() {
    let cm = generate_enclava_init_configmap(&sample_app());
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    assert!(toml_text.contains("app-uid = 10001"));
    assert!(toml_text.contains("app-gid = 10001"));
    assert!(toml_text.contains("caddy-uid = 10002"));
    assert!(toml_text.contains("caddy-gid = 10002"));
    assert!(toml_text.contains("[[app-bind-mounts]]"));
    assert!(toml_text.contains("subdir = \"app-data\""));
    assert!(toml_text.contains("mount-path = \"/app/data\""));
}

#[test]
fn config_toml_uses_root_app_identity_for_platform_ssh_relay() {
    let mut app = sample_app();
    app.containers[0].workload_security_profile = WorkloadSecurityProfile::PlatformManagedSshRelay;
    let cm = generate_enclava_init_configmap(&app);
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();

    assert!(toml_text.contains("app-uid = 0"));
    assert!(toml_text.contains("app-gid = 0"));
    assert!(toml_text.contains("managed-config-gid = 0"));
    assert!(toml_text.contains("managed-config-dir-mode = 448"));
    assert!(!toml_text.contains("app-uid = 10001"));
    assert!(!toml_text.contains("app-gid = 10001"));
}

#[test]
fn config_toml_uses_root_app_identity_for_rootful_sudo() {
    let mut app = sample_app();
    app.containers[0].workload_security_profile = WorkloadSecurityProfile::RootfulSudo;
    let cm = generate_enclava_init_configmap(&app);
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();

    assert!(toml_text.contains("app-uid = 0"));
    assert!(toml_text.contains("app-gid = 0"));
    assert!(toml_text.contains("managed-config-gid = 0"));
    assert!(toml_text.contains("managed-config-dir-mode = 448"));
    assert!(!toml_text.contains("app-uid = 10001"));
    assert!(!toml_text.contains("app-gid = 10001"));
}

#[test]
fn config_toml_has_required_unlock_inputs() {
    let cm = generate_enclava_init_configmap(&sample_app());
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    assert!(toml_text.contains("argon2-salt-hex = \""));
    // Password mode never fetches an owner seed over KBS: the auto-unlock
    // bootstrap inputs must not render.
    assert!(!toml_text.contains("kbs-url"));
    assert!(!toml_text.contains("kbs-resource-path"));
    assert!(!toml_text.contains("workload-secret-seed"));
}

#[test]
fn config_toml_parses() {
    let cm = generate_enclava_init_configmap(&sample_app());
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    let _: toml::Value = toml::from_str(toml_text).expect("config.toml must parse");
}

#[test]
fn config_toml_renders_public_log_encryption_metadata_only() {
    let mut app = sample_app();
    app.log_encryption = Some(LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });
    let cm = generate_enclava_init_configmap(&app);
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    let parsed: toml::Value = toml::from_str(toml_text).expect("config.toml must parse");
    let log_encryption = parsed
        .get("log-encryption")
        .and_then(toml::Value::as_table)
        .expect("log-encryption table");

    assert_eq!(
        log_encryption
            .get("required")
            .and_then(toml::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        log_encryption
            .get("algorithm")
            .and_then(toml::Value::as_str),
        Some("x25519-hpke-v1")
    );
    assert_eq!(
        log_encryption.get("key-id").and_then(toml::Value::as_str),
        Some("logs-prod")
    );
    assert_eq!(
        log_encryption
            .get("public-key-base64url")
            .and_then(toml::Value::as_str),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    assert_eq!(
        log_encryption
            .get("public-key-sha256")
            .and_then(toml::Value::as_str),
        Some("sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU")
    );
    let rendered_log_table = format!("{log_encryption:?}").to_ascii_lowercase();
    for forbidden in ["private", "secret", "seed", "mnemonic"] {
        assert!(
            !rendered_log_table.contains(forbidden),
            "log encryption config must not render private material hint {forbidden}"
        );
    }
}

#[test]
fn config_toml_renders_spool_storage_only_for_v2_state_bind() {
    // cap#289: under the v2 signed layout + encrypted logging the spool
    // re-binds onto the encrypted state PVC; the section carries
    // spool-storage so enclava-init can cross-check it against the signed
    // log_spool_storage claim. Any other layout omits the key.
    let mut app = sample_app();
    app.log_encryption = Some(LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });

    let rendered = |app: &enclava_engine::types::ConfidentialApp| {
        let cm = generate_enclava_init_configmap(app);
        let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
        let parsed: toml::Value = toml::from_str(toml_text).unwrap();
        parsed
            .get("log-encryption")
            .and_then(|s| s.get("spool-storage"))
            .and_then(toml::Value::as_str)
            .map(str::to_string)
    };

    // No signed policy: legacy layout keeps the disk spool, no key.
    assert_eq!(rendered(&app), None);

    // v1 layout: Memory bootstrap emptyDirs, still the disk spool.
    let mut v1 = app.clone();
    let v1_text =
        "# enclava-cap-volume-layout: guest-memory-v1\npackage agent_policy\n".to_string();
    v1.generated_agent_policy = Some(enclava_engine::types::GeneratedAgentPolicy {
        policy_text: v1_text.clone(),
        policy_sha256: Sha256::digest(v1_text.as_bytes()).into(),
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    assert_eq!(rendered(&v1), None);

    // v2 layout + encrypted logging: state-bind-v1.
    let mut v2 = app.clone();
    let v2_text =
        "# enclava-cap-volume-layout: guest-memory-v2\npackage agent_policy\n".to_string();
    v2.generated_agent_policy = Some(enclava_engine::types::GeneratedAgentPolicy {
        policy_text: v2_text.clone(),
        policy_sha256: Sha256::digest(v2_text.as_bytes()).into(),
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    assert_eq!(rendered(&v2).as_deref(), Some("state-bind-v1"));

    // v2 without encrypted logging: no section at all.
    let mut v2_no_log = v2.clone();
    v2_no_log.log_encryption = None;
    assert_eq!(rendered(&v2_no_log), None);

    // Pinned to a pre-claim render: the section matches the signed bytes.
    v2.workload_artifact_binding = Some(WorkloadArtifactBinding {
        omit_app_health_claim: false,
        descriptor_core_hash: [0u8; 32],
        descriptor_signing_pubkey: [0u8; 32],
        org_keyring_fingerprint: [0u8; 32],
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: true,
    });
    assert_eq!(rendered(&v2), None);
}

#[test]
fn config_toml_places_runtime_keys_at_document_root() {
    let cm = generate_enclava_init_configmap(&sample_app());
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    let parsed: toml::Value = toml::from_str(toml_text).expect("config.toml must parse");
    let root = parsed.as_table().expect("config.toml root must be a table");
    let tls_state = root
        .get("tls-state")
        .and_then(toml::Value::as_table)
        .expect("tls-state must be a table");

    assert_eq!(
        root.get("kbs-url").and_then(toml::Value::as_str),
        None,
        "password mode must not render the KBS owner-seed bootstrap inputs"
    );
    assert_eq!(root.get("kbs-resource-path"), None);
    assert_eq!(
        root.get("trustee-policy-read-available")
            .and_then(toml::Value::as_bool),
        Some(false)
    );
    assert!(!tls_state.contains_key("kbs-url"));
    assert!(!tls_state.contains_key("kbs-resource-path"));
    assert!(!tls_state.contains_key("trustee-policy-read-available"));
}

#[test]
fn config_toml_defaults_trustee_policy_read_to_false() {
    // Phase 3 patches haven't shipped; verification stays SKIPPED until then.
    let cm = generate_enclava_init_configmap(&sample_app());
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();
    assert!(toml_text.contains("trustee-policy-read-available = false"));
    assert!(!data.contains_key("cc-init-data.toml"));
}

#[test]
fn config_toml_renders_trustee_policy_read_settings_when_enabled() {
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());
    app.attestation.platform_trustee_policy_pubkey_hex = Some("11".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("11".repeat(32));

    let cm = generate_enclava_init_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();
    let cc_toml = data.get("cc-init-data.toml").unwrap();

    assert!(toml_text.contains("trustee-policy-read-available = true"));
    assert!(toml_text.contains("cc-init-data-path = \"/etc/enclava-init/cc-init-data.toml\""));
    assert!(toml_text.contains(
        "workload-artifacts-url = \"http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts\""
    ));
    assert!(toml_text.contains(
        "tls-certificate-broker-url = \"http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate\""
    ));
    assert!(toml_text.contains("tls-certificate-hostnames = [\"test-app.abcd1234.enclava.dev\"]"));
    assert!(
        toml_text.contains(
            "trustee-policy-url = \"http://kbs.trustee.svc/resource-policy/default/body\""
        )
    );
    assert!(
        toml_text.contains(
            "kbs-attestation-token-url = \"http://127.0.0.1:8006/aa/token?token_type=kbs\""
        )
    );
    assert!(toml_text.contains(&format!(
        "platform-trustee-policy-pubkey-hex = \"{}\"",
        "11".repeat(32)
    )));
    assert!(toml_text.contains(&format!(
        "signing-service-pubkey-hex = \"{}\"",
        "11".repeat(32)
    )));
    assert_eq!(cc_toml, &cc_init_data::build_toml(&app));

    let parsed: toml::Value = toml::from_str(toml_text).expect("config.toml must parse");
    let root = parsed.as_table().expect("config.toml root must be a table");
    assert_eq!(
        root.get("trustee-policy-read-available")
            .and_then(toml::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        root.get("workload-artifacts-url")
            .and_then(toml::Value::as_str),
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts")
    );
    assert_eq!(
        root.get("tls-certificate-broker-url")
            .and_then(toml::Value::as_str),
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate")
    );
    assert_eq!(
        root.get("tls-certificate-hostnames")
            .and_then(toml::Value::as_array)
            .map(|hosts| hosts
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()),
        Some(vec!["test-app.abcd1234.enclava.dev"])
    );
    assert_eq!(
        root.get("trustee-policy-url").and_then(toml::Value::as_str),
        Some("http://kbs.trustee.svc/resource-policy/default/body")
    );
    assert!(
        !root
            .get("tls-state")
            .and_then(toml::Value::as_table)
            .unwrap()
            .contains_key("trustee-policy-read-available")
    );
}

#[test]
fn config_toml_prefers_local_verification_artifacts_when_present() {
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());
    app.attestation.local_workload_artifacts_json = Some("{\"bundle\":true}".to_string());
    app.attestation.local_trustee_policy_json = Some("{\"policy\":true}".to_string());

    let cm = generate_enclava_init_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();

    assert_eq!(
        data.get("workload-artifacts.json").map(String::as_str),
        Some("{\"bundle\":true}")
    );
    assert_eq!(
        data.get("trustee-policy.json").map(String::as_str),
        Some("{\"policy\":true}")
    );
    assert!(
        toml_text.contains(
            "workload-artifacts-url = \"file:///etc/enclava-init/workload-artifacts.json\""
        )
    );
    assert!(
        toml_text.contains("trustee-policy-url = \"file:///etc/enclava-init/trustee-policy.json\"")
    );
}

#[test]
fn legacy_collapsed_trustee_pin_renders_the_signing_key_consistently() {
    // cap#118 review follow-up: artifacts pinned to the pre-split collapsed
    // layout carry the signing-service key in the trustee slot of their
    // signed cc_init_data bytes. Both the measured cc_init_data and the
    // enclava-init ConfigMap must render that exact value — init
    // cross-checks the ConfigMap section against the signed claims, so any
    // divergence between the two renderers would brick the boot.
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());
    app.attestation.platform_trustee_policy_pubkey_hex = Some("33".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("bb".repeat(32));
    app.workload_artifact_binding = Some(WorkloadArtifactBinding {
        omit_app_health_claim: false,
        descriptor_core_hash: [0u8; 32],
        descriptor_signing_pubkey: [0u8; 32],
        org_keyring_fingerprint: [0u8; 32],
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: true,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: false,
    });

    let collapsed = "bb".repeat(32);
    let split = "33".repeat(32);
    let cm = generate_enclava_init_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();
    let cc_toml = data.get("cc-init-data.toml").unwrap();
    assert!(toml_text.contains(&format!(
        "platform-trustee-policy-pubkey-hex = \"{collapsed}\""
    )));
    assert!(!toml_text.contains(&split));
    assert!(cc_toml.contains(&format!(
        "platform_trustee_policy_pubkey_hex = \"{collapsed}\""
    )));
    assert!(!cc_toml.contains(&split));
    assert_eq!(cc_toml, &cc_init_data::build_toml(&app));

    // Unpinned renders keep using the dedicated trustee policy key.
    app.workload_artifact_binding = None;
    let cm = generate_enclava_init_configmap(&app);
    let toml_text = cm.data.as_ref().unwrap().get("config.toml").unwrap();
    assert!(toml_text.contains(&format!("platform-trustee-policy-pubkey-hex = \"{split}\"")));
}

// --- cap#436 follow-up: the dual-host swap window (retiring hosts) ---

#[test]
fn config_toml_splits_required_and_retiring_certificate_hostnames() {
    // cap#517 round 3 (R3-D1): while a swap marker is live the
    // enclava-init ConfigMap carries the REQUIRED hostname list (platform
    // + incoming custom — exactly what the descriptor covers) under
    // `tls-certificate-hostnames`, and the window's OUTGOING host under
    // its own `tls-certificate-retiring-hostnames` key. The retiring list
    // still rides the signed render (D5) but the init can treat it as
    // best-effort (R3-D2). The embedded signed cc-init-data claim splits
    // identically (the render sites must agree byte-for-byte).
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());
    app.attestation.platform_trustee_policy_pubkey_hex = Some("11".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("11".repeat(32));
    app.domain.custom_domain = Some("new.example.com".to_string());
    app.domain.retiring_hosts = vec!["old.example.com".to_string()];

    let cm = generate_enclava_init_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();
    let cc_toml = data.get("cc-init-data.toml").unwrap();
    assert_eq!(cc_toml, &cc_init_data::build_toml(&app));

    let parsed: toml::Value = toml::from_str(toml_text).expect("config.toml must parse");
    let root = parsed.as_table().expect("config.toml root must be a table");
    assert_eq!(
        root.get("tls-certificate-hostnames")
            .and_then(toml::Value::as_array)
            .map(|hosts| hosts
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()),
        Some(vec!["test-app.abcd1234.enclava.dev", "new.example.com"])
    );
    assert_eq!(
        root.get("tls-certificate-retiring-hostnames")
            .and_then(toml::Value::as_array)
            .map(|hosts| hosts
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()),
        Some(vec!["old.example.com"])
    );
    // The retiring list is NOT in the required list (the split).
    assert!(!toml_text.contains(
        "tls-certificate-hostnames = [\"test-app.abcd1234.enclava.dev\", \"new.example.com\", \"old.example.com\"]"
    ));
    // And the required list equals the descriptor's own coverage — with
    // the split, a 403 hostname_not_attested can only name a retiring
    // host by construction (R3-D3's proof duty).
    let cc_parsed: toml::Value = toml::from_str(cc_toml).expect("cc-init-data.toml must parse");
    let cc_root = cc_parsed
        .get("data")
        .and_then(toml::Value::as_table)
        .expect("cc-init-data must nest its claims under [data]");
    let cc_required = cc_root
        .get("tls_certificate_hostnames")
        .and_then(toml::Value::as_str)
        .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
        .expect("required hostnames claim must be a JSON array string");
    assert_eq!(
        cc_required,
        vec![
            "test-app.abcd1234.enclava.dev".to_string(),
            "new.example.com".to_string()
        ]
    );
    let cc_retiring = cc_root
        .get("tls_certificate_retiring_hostnames")
        .and_then(toml::Value::as_str)
        .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
        .expect("retiring hostnames claim must be a JSON array string");
    assert_eq!(cc_retiring, vec!["old.example.com".to_string()]);
}

#[test]
fn config_toml_retiring_list_is_deduped_against_required_and_within_itself() {
    // R3-D1: the retiring list dedupes against the required list and
    // within itself; empty entries are skipped — the CSR's SAN set stays
    // exact.
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());
    app.attestation.platform_trustee_policy_pubkey_hex = Some("11".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("11".repeat(32));
    app.domain.custom_domain = Some("new.example.com".to_string());
    app.domain.retiring_hosts = vec![
        "old.example.com".to_string(),
        // duplicated within the retiring list
        "old.example.com".to_string(),
        // duplicated against the required list (platform)
        "test-app.abcd1234.enclava.dev".to_string(),
        // skipped
        String::new(),
        "other.example.com".to_string(),
    ];

    let cm = generate_enclava_init_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();
    let parsed: toml::Value = toml::from_str(toml_text).expect("config.toml must parse");
    let root = parsed.as_table().expect("config.toml root must be a table");
    assert_eq!(
        root.get("tls-certificate-retiring-hostnames")
            .and_then(toml::Value::as_array)
            .map(|hosts| hosts
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()),
        Some(vec!["old.example.com", "other.example.com"])
    );
    assert_eq!(
        root.get("tls-certificate-hostnames")
            .and_then(toml::Value::as_array)
            .map(|hosts| hosts
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()),
        Some(vec!["test-app.abcd1234.enclava.dev", "new.example.com"])
    );
}

#[test]
fn config_toml_without_retiring_hosts_omits_the_new_key_and_stays_byte_identical() {
    // R3-A3: every non-window deployment's TOML must stay byte-identical
    // to the pre-split render — the new key is OMITTED (not emitted
    // empty) when the retiring list is empty, in BOTH render sites, and
    // the required list is exactly the pre-#517 union shape for a
    // window-less app.
    let mut app = sample_app();
    app.attestation.trustee_policy_read_available = true;
    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/artifacts".to_string());
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate".to_string(),
    );
    app.attestation.trustee_policy_url =
        Some("http://kbs.trustee.svc/resource-policy/default/body".to_string());
    app.attestation.platform_trustee_policy_pubkey_hex = Some("11".repeat(32));
    app.attestation.signing_service_pubkey_hex = Some("11".repeat(32));
    app.domain.custom_domain = Some("new.example.com".to_string());
    app.domain.retiring_hosts = Vec::new();

    let cm = generate_enclava_init_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let toml_text = data.get("config.toml").unwrap();
    let cc_toml = data.get("cc-init-data.toml").unwrap();
    // No retiring key anywhere, in either naming.
    assert!(!toml_text.contains("tls-certificate-retiring-hostnames"));
    assert!(!cc_toml.contains("tls_certificate_retiring_hostnames"));
    // The required list is the full descriptor coverage (platform +
    // custom) — the same bytes the pre-split union produced for a
    // window-less app.
    assert!(toml_text.contains(
        "tls-certificate-hostnames = [\"test-app.abcd1234.enclava.dev\", \"new.example.com\"]"
    ));
    // Byte-identity: the same app rendered with a retire-list that was
    // never set produces the identical bytes.
    let cc_parsed: toml::Value = toml::from_str(cc_toml).expect("cc-init-data.toml must parse");
    let cc_root = cc_parsed
        .get("data")
        .and_then(toml::Value::as_table)
        .expect("cc-init-data must nest its claims under [data]");
    assert!(!cc_root.contains_key("tls_certificate_retiring_hostnames"));
    let cc_required = cc_root
        .get("tls_certificate_hostnames")
        .and_then(toml::Value::as_str)
        .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
        .expect("required hostnames claim must be a JSON array string");
    assert_eq!(
        cc_required,
        vec![
            "test-app.abcd1234.enclava.dev".to_string(),
            "new.example.com".to_string()
        ]
    );
}
