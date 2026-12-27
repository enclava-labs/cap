use enclava_engine::manifest::resource_quota::generate_resource_quota;
use enclava_engine::testutil::sample_app;
use enclava_engine::types::LogEncryptionConfig;

#[test]
fn resource_quota_name_and_namespace() {
    let app = sample_app();
    let rq = generate_resource_quota(&app);
    assert_eq!(rq.metadata.name.as_deref(), Some("tenant-quota"));
    assert_eq!(
        rq.metadata.namespace.as_deref(),
        Some("cap-test-org-test-app")
    );
}

#[test]
fn resource_quota_has_memory_limits() {
    let app = sample_app();
    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    assert_eq!(hard.get("requests.memory").unwrap().0, "4928Mi");
    // 6400Mi: sum includes shape::STANDARD_INIT_MEMORY_LIMIT (768Mi) — raised from
    // 512Mi so two concurrent volume pipelines fit their argon2id budgets.
    assert_eq!(hard.get("limits.memory").unwrap().0, "6400Mi");
}

#[test]
fn resource_quota_is_unchanged_by_encrypted_log_relay() {
    let mut app = sample_app();
    app.log_encryption = Some(LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });

    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    assert_eq!(hard.get("requests.memory").unwrap().0, "4928Mi");
    // 6400Mi: sum includes shape::STANDARD_INIT_MEMORY_LIMIT (768Mi) — raised from
    // 512Mi so two concurrent volume pipelines fit their argon2id budgets.
    assert_eq!(hard.get("limits.memory").unwrap().0, "6400Mi");
}

#[test]
fn resource_quota_has_storage() {
    let app = sample_app();
    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    assert_eq!(hard.get("requests.storage").unwrap().0, "12Gi");
    assert!(hard.contains_key("persistentvolumeclaims"));
}

#[test]
fn resource_quota_blocks_loadbalancers_and_nodeports() {
    let app = sample_app();
    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    let lb = hard.get("services.loadbalancers").unwrap();
    let np = hard.get("services.nodeports").unwrap();
    assert_eq!(lb.0, "0");
    assert_eq!(np.0, "0");
}

#[test]
fn resource_quota_has_pods_services_secrets_configmaps() {
    let app = sample_app();
    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    assert!(hard.contains_key("pods"));
    assert!(hard.contains_key("services"));
    assert!(hard.contains_key("secrets"));
    assert!(hard.contains_key("configmaps"));
}

#[test]
fn resource_quota_serializes_to_yaml() {
    let app = sample_app();
    let rq = generate_resource_quota(&app);
    let yaml = serde_yaml::to_string(&rq).unwrap();
    assert!(yaml.contains("tenant-quota"));
    assert!(yaml.contains("services.loadbalancers"));
}

/// The quota is summed from the deployment's recorded render inputs, not
/// re-derived from the memory limit: a tuned app at 1Gi is charged the small
/// class's overhead and what each container pins.
#[test]
fn resource_quota_follows_recorded_render_inputs() {
    use enclava_engine::manifest::shape::{InitMemoryProfile, Recipe, RenderInputs};

    let mut app = sample_app();
    assert_eq!(app.resources.memory, "1Gi");
    app.render = Some(RenderInputs::v1(
        Recipe::Tuned,
        InitMemoryProfile::Pbkdf2,
        "1Gi",
        "kata-qemu-snp",
    ));
    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    // 1024 + 128 + 128 + 128 + 704, requested and limited alike.
    assert_eq!(hard.get("requests.memory").unwrap().0, "2112Mi");
    assert_eq!(hard.get("limits.memory").unwrap().0, "2112Mi");

    // The same app on the standard recipe keeps today's sums.
    app.render = Some(RenderInputs::v1(
        Recipe::Standard,
        InitMemoryProfile::Unknown,
        "1Gi",
        "kata-qemu-snp",
    ));
    let rq = generate_resource_quota(&app);
    let hard = rq.spec.as_ref().unwrap().hard.as_ref().unwrap();
    assert_eq!(hard.get("requests.memory").unwrap().0, "4928Mi");
    assert_eq!(hard.get("limits.memory").unwrap().0, "6400Mi");
}
