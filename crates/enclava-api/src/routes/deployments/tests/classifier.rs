use super::*;
use crate::cosign::VerificationPolicy;
use crate::models::{App, AppStatus, DeployStatus, Deployment, Role, Trigger, UnlockMode};
use enclava_common::image::ImageRef;
use enclava_engine::types::AttestationConfig;

fn idempotency_app() -> App {
    App {
        health_check: None,
        id: Uuid::parse_str("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap(),
        org_id: Uuid::parse_str("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap(),
        name: "customer-app".to_string(),
        namespace: "cap-test-customer-app".to_string(),
        instance_id: "test-customer-app".to_string(),
        tenant_id: "test".to_string(),
        service_account: "cap-customer-app-sa".to_string(),
        bootstrap_owner_pubkey_hash: "11".repeat(32),
        tenant_instance_identity_hash: "22".repeat(32),
        unlock_mode: UnlockMode::Auto,
        domain: "customer-app.test.enclava.dev".to_string(),
        tee_domain: Some("customer-app.test.tee.enclava.dev".to_string()),
        custom_domain: None,
        status: AppStatus::Creating,
        signer_identity_subject: Some(
            "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main"
                .to_string(),
        ),
        signer_identity_issuer: Some("https://token.actions.githubusercontent.com".to_string()),
        signer_identity_set_at: Some(chrono::Utc::now()),
        signer_rotation_generation: 1,
        source_provider: Some("github".to_string()),
        source_repository: Some("acme/confidential-app".to_string()),
        egress_allowlist: sqlx::types::Json(Vec::new()),
        egress_mode: "restricted".to_string(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

fn idempotency_deployment(app: &App) -> Deployment {
    Deployment {
        id: Uuid::parse_str("cccccccc-cccc-cccc-cccc-cccccccccccc").unwrap(),
        org_id: Some(app.org_id),
        app_id: app.id,
        trigger: Trigger::Api,
        status: DeployStatus::Pending,
        spec_snapshot: serde_json::json!({
            "app_name": app.name,
            "namespace": app.namespace,
            "instance_id": app.instance_id,
            "image": "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "container_name": "app",
            "resources": null,
            "external_id": "deploy-123",
            "source_provider": "github",
            "source_repository": "acme/confidential-app",
        }),
        manifest_hash: None,
        image_digest: Some(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ),
        error_message: None,
        created_at: chrono::Utc::now(),
        completed_at: None,
        cosign_verified: true,
        provenance_attestation: None,
        sbom: None,
        external_id: Some("deploy-123".to_string()),
        source_provider: Some("github".to_string()),
        source_repository: Some("acme/confidential-app".to_string()),
    }
}

#[test]
fn runtime_reapply_rejects_stopped_and_deleting_apps() {
    assert_eq!(
        runtime_reapply_status_error(AppStatus::Stopped),
        Some("start the stopped app before deploying")
    );
    assert_eq!(
        runtime_reapply_status_error(AppStatus::Deleting),
        Some("app deletion is in progress")
    );
    assert_eq!(runtime_reapply_status_error(AppStatus::Running), None);
}

#[test]
fn generic_deployment_response_reports_current_app_status_separately() {
    let mut app = idempotency_app();
    app.status = AppStatus::Running;
    let response = GenericDeploymentResponse::from_deployment(idempotency_deployment(&app), &app);

    assert_eq!(response.status, "pending");
    assert_eq!(response.app_status, "running");
    let observation = serde_json::to_value(&response.observation).expect("serialize observation");
    assert_eq!(observation["state"], "partial");
    assert_eq!(observation["reason"], "not_observed");
    assert!(observation["deployment_id"].is_null());
}

#[test]
fn generic_deployment_response_carries_failed_step() {
    // The D2b wire: this response is the only CAP body the PaaS worker
    // stores, so the projected init step rides here for the hosted
    // snapshot. `from_deployment` has no live observation (None); the
    // status route assigns the observed step beside `last_init_stage`.
    // Key omitted when None - never `null`, never a fallback string.
    let app = idempotency_app();
    let mut response =
        GenericDeploymentResponse::from_deployment(idempotency_deployment(&app), &app);
    assert_eq!(response.failed_step, None);
    let absent = serde_json::to_value(&response).expect("serializes");
    assert!(
        absent.get("failed_step").is_none(),
        "key must be omitted when None: {absent}"
    );

    response.failed_step = Some("bind_target_create_failed");
    let present = serde_json::to_value(&response).expect("serializes");
    assert_eq!(present["failed_step"], "bind_target_create_failed");
}

#[test]
fn generic_config_token_response_exposes_whole_second_signed_lifetime_contract() {
    let issued_at = chrono::DateTime::parse_from_rfc3339("2026-07-18T12:30:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let response = GenericConfigTokenResponse {
        deployment_id: Uuid::parse_str("cccccccc-cccc-cccc-cccc-cccccccccccc").unwrap(),
        token: "compact.jwt.signature".to_string(),
        tee_url: "https://customer-app.test.tee.enclava.dev/.well-known/confidential/config"
            .to_string(),
        tee_resolve_ip: Some("192.0.2.77".parse().unwrap()),
        expires_in_seconds: 299,
        issued_at,
        expires_at: issued_at + chrono::Duration::seconds(300),
    };
    let json = serde_json::to_value(response).unwrap();

    assert_eq!(json["issued_at"], "2026-07-18T12:30:00Z");
    assert_eq!(json["expires_at"], "2026-07-18T12:35:00Z");
    assert_eq!(json["expires_in_seconds"], 299);
    assert_eq!(json["tee_resolve_ip"], "192.0.2.77");
}

#[test]
fn incomplete_setup_marker_blocks_idempotent_success() {
    let app = idempotency_app();
    let mut deployment = idempotency_deployment(&app);

    assert!(
        !deployment_setup_incomplete(&deployment),
        "legacy accepted deployments without a setup marker remain retryable"
    );
    deployment.spec_snapshot["setup_state"] = serde_json::json!("dns_pending");
    assert!(deployment_setup_incomplete(&deployment));
    deployment.spec_snapshot["setup_state"] = serde_json::json!("cleanup_pending");
    assert!(deployment_setup_incomplete(&deployment));
    deployment.spec_snapshot["setup_state"] = serde_json::json!("accepted");
    assert!(!deployment_setup_incomplete(&deployment));
    deployment.spec_snapshot["setup_state"] = serde_json::json!("failed");
    assert!(
        !deployment_setup_incomplete(&deployment),
        "a terminal setup failure on an existing app must not block future deploys"
    );
}

#[test]
fn stored_error_plaintext_is_redacted_from_public_and_generic_responses() {
    const STORED_SECRET: &str = "pod 'tenant-pod' container 'tenant-app' last terminated with StartError exit 128: secret=private-key";
    let app = idempotency_app();

    let mut generic_deployment = idempotency_deployment(&app);
    generic_deployment.error_message = Some(STORED_SECRET.to_string());
    let generic = GenericDeploymentResponse::from_deployment(generic_deployment, &app);

    let mut public_deployment = idempotency_deployment(&app);
    public_deployment.error_message = Some(STORED_SECRET.to_string());
    let public = DeploymentResponse::from_deployment(public_deployment, &app);

    for response in [
        serde_json::to_value(generic).expect("serialize generic response"),
        serde_json::to_value(public).expect("serialize public response"),
    ] {
        let serialized = serde_json::to_string(&response).expect("serialize response value");
        assert_eq!(response["error_message"], "deployment_error");
        assert!(!serialized.contains(STORED_SECRET));
        assert!(!serialized.contains("private-key"));
    }
}

#[test]
fn bounded_error_codes_cross_the_public_projection() {
    // #18: bounded classification codes (e.g. a KBS signed-policy budget
    // rejection classified as `signed_policy_budget_exceeded`) must reach
    // the user instead of collapsing to the opaque `deployment_error`.
    let app = idempotency_app();

    for code in [
        "signed_policy_budget_exceeded",
        "kbs_policy_error",
        "deployment_setup_failed",
        "deployment_apply_failed",
        "rollout_timeout",
        "kubernetes_api_error",
    ] {
        let mut public_deployment = idempotency_deployment(&app);
        public_deployment.error_message = Some(code.to_string());
        let public = DeploymentResponse::from_deployment(public_deployment, &app);
        assert_eq!(
            serde_json::to_value(&public).unwrap()["error_message"],
            code,
            "bounded code {code} must be preserved across the public projection"
        );

        let mut generic_deployment = idempotency_deployment(&app);
        generic_deployment.error_message = Some(code.to_string());
        let generic = GenericDeploymentResponse::from_deployment(generic_deployment, &app);
        assert_eq!(
            serde_json::to_value(&generic).unwrap()["error_message"],
            code,
            "bounded code {code} must be preserved across the generic projection"
        );
    }
}

#[test]
fn unknown_error_plaintext_still_collapses_to_deployment_error() {
    let app = idempotency_app();

    let mut public_deployment = idempotency_deployment(&app);
    public_deployment.error_message =
        Some("signed policy artifact set exceeds byte budget: 937481 > 921600".to_string());
    let public = DeploymentResponse::from_deployment(public_deployment, &app);
    let serialized = serde_json::to_string(&public).unwrap();
    assert_eq!(
        serde_json::to_value(&public).unwrap()["error_message"],
        "deployment_error"
    );
    assert!(!serialized.contains("937481"));
}

#[test]
fn control_plane_supersession_code_is_preserved_across_deployment_responses() {
    let app = idempotency_app();

    let mut generic_deployment = idempotency_deployment(&app);
    generic_deployment.error_message = Some(crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR.to_string());
    let generic = GenericDeploymentResponse::from_deployment(generic_deployment, &app);

    let mut public_deployment = idempotency_deployment(&app);
    public_deployment.error_message = Some(crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR.to_string());
    let public = DeploymentResponse::from_deployment(public_deployment, &app);

    for response in [
        serde_json::to_value(generic).expect("serialize generic response"),
        serde_json::to_value(public).expect("serialize public response"),
    ] {
        assert_eq!(
            response["error_message"],
            crate::deploy::DEPLOYMENT_SUPERSEDED_ERROR
        );
    }
}

#[test]
fn pull_secret_error_codes_pass_through_public_projection() {
    let app = idempotency_app();
    for code in [
        "pull_secret_reconcile_deferred",
        "pull_secret_delete_conflict",
    ] {
        assert!(
            super::PUBLIC_DEPLOYMENT_ERROR_CODES.contains(&code),
            "missing public allowlist entry `{code}`"
        );
        let mut deployment = idempotency_deployment(&app);
        deployment.error_message = Some(code.to_string());
        let public = DeploymentResponse::from_deployment(deployment, &app);
        assert_eq!(public.error_message.as_deref(), Some(code));
    }
}

fn idempotency_request(app_name: &str) -> GenericDeploymentRequest {
    GenericDeploymentRequest {
            external_id: Some("deploy-123".to_string()),
            app: GenericDeploymentApp {
                name: app_name.to_string(),
                create_if_missing: true,
                unlock_mode: "auto".to_string(),
                bootstrap_pubkey_hash: None,
                egress_allowlist: Some(Some(Vec::new())),
                egress_mode: Some(Some("restricted".to_string())),
            },
            source: GenericDeploymentSource {
                provider: SourceProvider::GitHub,
                repository: "acme/confidential-app".to_string(),
            },
            workload: GenericDeploymentWorkload {
                image: "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                container_name: Some("app".to_string()),
                resources: None,
            },
            signing: GenericDeploymentSigning {
                subject: "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main"
                    .to_string(),
                issuer: "https://token.actions.githubusercontent.com".to_string(),
            },
            security: GenericDeploymentSecurity::default(),
            customer_config_roll_hold_seconds: None,
        }
}

fn attestation_config() -> AttestationConfig {
    AttestationConfig {
            ingress_proxy_protocol: Default::default(),
            proxy_image: ImageRef::parse("ghcr.io/enclava-labs/attestation-proxy@sha256:996c32b0726a90d82c08ae095b4bfbe01e47617cf929dc1eed3bd981f4e8155d")
                .unwrap(),
            caddy_image: ImageRef::parse("ghcr.io/enclava-labs/caddy-ingress@sha256:31a43cbfce0399cc83d22aabcb25346badcddfb46f4984eccd410c22e691ca6f")
                .unwrap(),
            acme_ca_url: enclava_engine::types::default_acme_ca_url(),
            caddy_tls_mode: enclava_engine::types::CaddyTlsMode::Acme,
            trustee_policy_read_available: false,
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

fn deployment_descriptor_for_security_profile_tests()
-> enclava_common::descriptor::DeploymentDescriptor {
    use chrono::TimeZone;
    use enclava_common::descriptor::{
        Capabilities, DeploymentDescriptor, OciRuntimeSpec, Port, Resources, SecurityContext,
        Sidecars, SignerIdentity,
    };

    DeploymentDescriptor {
        pod_supplemental_groups: None,
        schema_version: "v1".to_string(),
        org_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        org_slug: "org".to_string(),
        app_id: Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
        app_name: "app".to_string(),
        deploy_id: Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
        created_at: chrono::Utc
            .with_ymd_and_hms(2026, 6, 29, 0, 0, 0)
            .unwrap(),
        nonce: [7; 32],
        app_domain: "app.org.enclava.dev".to_string(),
        tee_domain: "app.org.tee.enclava.dev".to_string(),
        custom_domains: Vec::new(),
        namespace: "cap-org-app".to_string(),
        service_account: "cap-app-sa".to_string(),
        identity_hash: [9; 32],
        image_ref: "ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        signer_identity: SignerIdentity {
            subject: "https://github.com/acme/app/.github/workflows/build.yml@refs/heads/main"
                .to_string(),
            issuer: "https://token.actions.githubusercontent.com".to_string(),
        },
        oci_runtime_spec: OciRuntimeSpec {
            command: vec!["/enclava-tools/enclava-wait-exec".to_string()],
            args: vec!["/usr/local/bin/app".to_string()],
            env: Vec::new(),
            ports: vec![Port {
                container_port: 8080,
                protocol: "TCP".to_string(),
            }],
            mounts: Vec::new(),
            capabilities: Capabilities {
                add: Vec::new(),
                drop: vec!["ALL".to_string()],
            },
            security_context: SecurityContext {
                run_as_user: 10001,
                run_as_group: 10001,
                read_only_root_fs: true,
                allow_privilege_escalation: false,
                privileged: false,
            },
            resources: Resources::default(),
        },
        sidecars: Sidecars {
            attestation_proxy_digest: "sha256:1111".to_string(),
            caddy_digest: "sha256:2222".to_string(),
        },
        api_signing_pubkey: "api-pubkey".to_string(),
        independent_verification: true,
        expected_firmware_measurement: [3; 32].into(),
        expected_runtime_class: "kata-qemu-snp".to_string(),
        kbs_resource_path: "default/cap-org-app-app-owner/seed-encrypted".to_string(),
        unlock_mode: "password".to_string(),
        policy_template_id: "kbs-release-policy-v3".to_string(),
        policy_template_sha256: [4; 32],
        platform_release_version: "platform-2026.06".to_string(),
        expected_agent_policy_hash: [5; 32],
        expected_cc_init_data_hash: [6; 32],
        expected_kbs_policy_hash: [8; 32],
    }
}

#[test]
fn signed_descriptor_profile_accepts_only_known_security_shapes() {
    use enclava_common::descriptor::{Capabilities, SecurityContext};

    let restricted = deployment_descriptor_for_security_profile_tests();
    assert_eq!(
        signed_descriptor_profile(&restricted),
        Some(WorkloadSecurityProfile::Restricted)
    );

    let mut legacy_unset = deployment_descriptor_for_security_profile_tests();
    legacy_unset.oci_runtime_spec.security_context = SecurityContext::default();
    legacy_unset.oci_runtime_spec.capabilities = Capabilities::default();
    assert_eq!(
        signed_descriptor_profile(&legacy_unset),
        Some(WorkloadSecurityProfile::Restricted)
    );

    let mut relay = deployment_descriptor_for_security_profile_tests();
    relay.oci_runtime_spec.security_context = SecurityContext {
        run_as_user: 0,
        run_as_group: 0,
        read_only_root_fs: true,
        allow_privilege_escalation: false,
        privileged: false,
    };
    relay.oci_runtime_spec.capabilities = Capabilities {
        drop: vec!["ALL".to_string()],
        add: PLATFORM_MANAGED_SSH_RELAY_CAPS
            .iter()
            .map(|cap| (*cap).to_string())
            .collect(),
    };
    assert_eq!(
        signed_descriptor_profile(&relay),
        Some(WorkloadSecurityProfile::PlatformManagedSshRelay)
    );

    let mut rootful_sudo = deployment_descriptor_for_security_profile_tests();
    rootful_sudo.oci_runtime_spec.security_context = SecurityContext {
        run_as_user: 0,
        run_as_group: 0,
        read_only_root_fs: false,
        allow_privilege_escalation: true,
        privileged: false,
    };
    rootful_sudo.oci_runtime_spec.capabilities = Capabilities {
        drop: vec!["ALL".to_string()],
        add: ROOTFUL_SUDO_CAPS
            .iter()
            .map(|cap| (*cap).to_string())
            .collect(),
    };
    assert_eq!(
        signed_descriptor_profile(&rootful_sudo),
        Some(WorkloadSecurityProfile::RootfulSudo)
    );

    let mut malformed = deployment_descriptor_for_security_profile_tests();
    malformed.oci_runtime_spec.security_context = relay.oci_runtime_spec.security_context;
    malformed.oci_runtime_spec.capabilities = Capabilities {
        drop: vec!["ALL".to_string()],
        add: vec!["SETUID".to_string()],
    };
    assert_eq!(signed_descriptor_profile(&malformed), None);
}

#[test]
fn github_actions_oidc_url_with_at_is_url_policy() {
    let policy = classify_signer_identity(
        "https://github.com/me/repo/.github/workflows/build.yml@refs/heads/main",
        "https://token.actions.githubusercontent.com",
    );
    assert!(matches!(
        policy,
        VerificationPolicy::FulcioUrlIdentity { .. }
    ));
}

#[test]
fn email_subject_is_email_policy() {
    let policy = classify_signer_identity("alice@example.com", "https://accounts.google.com");
    assert!(matches!(
        policy,
        VerificationPolicy::FulcioEmailIdentity { .. }
    ));
}

#[test]
fn http_url_subject_is_url_policy() {
    let policy = classify_signer_identity(
        "http://gitlab.example.com/foo@v1",
        "https://gitlab.example.com",
    );
    assert!(matches!(
        policy,
        VerificationPolicy::FulcioUrlIdentity { .. }
    ));
}

#[test]
fn signed_deploy_required_when_policy_signing_boundary_is_configured() {
    assert!(!customer_signed_deploy_required(None, false));
    assert!(customer_signed_deploy_required(None, true));

    let mut cfg = attestation_config();
    assert!(!customer_signed_deploy_required(Some(&cfg), false));

    cfg.signing_service_pubkey_hex = Some("11".repeat(32));
    assert!(customer_signed_deploy_required(Some(&cfg), false));

    cfg.signing_service_pubkey_hex = None;
    cfg.platform_trustee_policy_pubkey_hex = Some("22".repeat(32));
    assert!(customer_signed_deploy_required(Some(&cfg), false));

    cfg.platform_trustee_policy_pubkey_hex = None;
    cfg.trustee_policy_read_available = true;
    assert!(customer_signed_deploy_required(Some(&cfg), false));
}

#[test]
fn signed_deploy_hash_validation_uses_local_artifact_delivery_mode() {
    let mut cfg = attestation_config();
    cfg.trustee_policy_read_available = true;
    cfg.workload_artifacts_url = Some("https://api.example.test/workload-artifacts".into());
    cfg.trustee_policy_url = Some("https://kbs.example.test/resource-policy/body".into());

    select_local_signed_artifact_delivery(&mut cfg);

    assert_eq!(cfg.local_workload_artifacts_json.as_deref(), Some("{}"));
    assert_eq!(cfg.local_trustee_policy_json.as_deref(), Some("{}"));
}

#[test]
fn idempotent_retry_requires_same_deployment_payload() {
    let app = idempotency_app();
    let deployment = idempotency_deployment(&app);

    ensure_idempotent_retry_matches(&deployment, &app, &idempotency_request(&app.name), None)
        .unwrap();

    let err = ensure_idempotent_retry_matches(
        &deployment,
        &app,
        &idempotency_request("different-app"),
        None,
    )
    .unwrap_err();

    assert_eq!(err.0, StatusCode::CONFLICT);
    assert_eq!(
        err.1.0["error"].as_str(),
        Some("external_id already exists with different app.name")
    );
}

#[test]
fn idempotent_hold_retry_matches_after_the_app_leaves_running() {
    let mut app = idempotency_app();
    app.status = AppStatus::Running;
    let mut deployment = idempotency_deployment(&app);
    deployment.spec_snapshot["customer_config_roll_hold_seconds"] = serde_json::json!(600);
    deployment.spec_snapshot["customer_config_roll_hold_requested_seconds"] =
        serde_json::json!(600);

    for status in [AppStatus::Running, AppStatus::Creating] {
        app.status = status;
        assert_hold_retry(&deployment, &app, Some(600));
    }

    app.status = AppStatus::Creating;
    assert_hold_conflict(&deployment, &app, Some(1_200));
    assert_hold_conflict(&deployment, &app, None);

    // A first deploy can record the request while accepting no hold. The
    // same retry still matches after that app is running.
    app.status = AppStatus::Running;
    deployment.spec_snapshot["customer_config_roll_hold_seconds"] = serde_json::Value::Null;
    deployment.spec_snapshot["customer_config_roll_hold_requested_seconds"] =
        serde_json::json!(600);
    assert_hold_retry(&deployment, &app, Some(600));

    // An unheld deployment does not adopt a retry that asks for a hold,
    // including after apply has left the app un-running.
    app.status = AppStatus::Creating;
    deployment.spec_snapshot["customer_config_roll_hold_requested_seconds"] =
        serde_json::Value::Null;
    assert_hold_conflict(&deployment, &app, Some(600));
    assert_hold_conflict(&deployment, &app, Some(0));
    assert_hold_retry(&deployment, &app, None);

    deployment.spec_snapshot["customer_config_roll_hold_requested_seconds"] = serde_json::json!(0);
    assert_hold_retry(&deployment, &app, Some(0));
}

#[test]
fn idempotent_hold_retry_without_requested_seconds_uses_the_accepted_duration() {
    let mut app = idempotency_app();
    app.status = AppStatus::Creating;
    let mut deployment = idempotency_deployment(&app);
    deployment.spec_snapshot["customer_config_roll_hold_seconds"] = serde_json::json!(30);

    assert_hold_retry(&deployment, &app, Some(10));
    assert_hold_retry(&deployment, &app, Some(30));
    assert_hold_conflict(&deployment, &app, Some(90));
    assert_hold_conflict(&deployment, &app, None);

    deployment
        .spec_snapshot
        .as_object_mut()
        .expect("snapshot object")
        .remove("customer_config_roll_hold_seconds");
    assert_hold_conflict(&deployment, &app, Some(600));
    assert_hold_retry(&deployment, &app, None);
    assert_hold_retry(&deployment, &app, Some(0));
}

fn assert_hold_retry(deployment: &Deployment, app: &App, seconds: Option<u32>) {
    let mut request = idempotency_request(&app.name);
    request.customer_config_roll_hold_seconds = seconds;
    ensure_idempotent_retry_matches(deployment, app, &request, None)
        .expect("same customer-config hold request");
}

fn assert_hold_conflict(deployment: &Deployment, app: &App, seconds: Option<u32>) {
    let mut request = idempotency_request(&app.name);
    request.customer_config_roll_hold_seconds = seconds;
    let err = ensure_idempotent_retry_matches(deployment, app, &request, None)
        .expect_err("different customer-config hold request");
    assert_eq!(err.0, StatusCode::CONFLICT);
    assert_eq!(
        err.1.0["error"].as_str(),
        Some("external_id already exists with different customer_config_roll_hold_seconds")
    );
}

#[test]
fn idempotent_retry_preserves_none_partial_and_full_resource_requests() {
    let app = idempotency_app();

    let cases = [
        None,
        Some(DeployResources {
            cpu: Some("750m".to_string()),
            memory: None,
            storage: None,
            tls_storage: None,
        }),
        Some(DeployResources {
            cpu: Some("2".to_string()),
            memory: Some("3Gi".to_string()),
            storage: Some("7Gi".to_string()),
            tls_storage: Some("4Gi".to_string()),
        }),
    ];

    for requested in cases {
        let mut deployment = idempotency_deployment(&app);
        deployment.spec_snapshot["resources"] =
            serde_json::to_value(&requested).expect("serialize requested resources");
        deployment.spec_snapshot["resolved_resources"] = serde_json::json!({
            "cpu": requested
                .as_ref()
                .and_then(|resources| resources.cpu.as_deref())
                .unwrap_or("1"),
            "memory": requested
                .as_ref()
                .and_then(|resources| resources.memory.as_deref())
                .unwrap_or("1Gi"),
            "storage": requested
                .as_ref()
                .and_then(|resources| resources.storage.as_deref())
                .unwrap_or("5Gi"),
            "tls_storage": "2Gi",
        });
        let mut request = idempotency_request(&app.name);
        request.workload.resources = requested;

        ensure_idempotent_retry_matches(&deployment, &app, &request, None)
            .expect("response-loss retry matches the original resource request");
    }
}

#[test]
fn external_id_rejects_empty_or_padded_values() {
    validate_external_id(Some("deploy-123")).unwrap();

    for value in ["", " deploy-123", "deploy-123 "] {
        let err = validate_external_id(Some(value)).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn deploy_rejects_member_before_database_access() {
    let result = deploy(
        crate::test_support::auth_context(Role::Member, &[]),
        State(crate::test_support::lazy_state()),
        Path("demo".to_string()),
        Json(DeployRequest {
            image: "ghcr.io/example/demo:latest".to_string(),
            container_name: None,
            resources: None,
            external_id: None,
            source_provider: None,
            source_repository: None,
            customer_descriptor_blob: None,
            org_keyring_blob: None,
            signed_policy_artifact: None,
            workload_security_profile: None,
            log_encryption: None,
            customer_config_roll_hold_seconds: None,
        }),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("member deploy unexpectedly passed authorization"),
        Err(err) => err,
    };

    assert_eq!(err.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn rollback_rejects_unscoped_api_key_before_database_access() {
    let result = rollback(
        crate::test_support::auth_context(Role::Admin, &["apps:read"]),
        State(crate::test_support::lazy_state()),
        Path("demo".to_string()),
        Json(RollbackRequest {
            deployment_id: Some(Uuid::new_v4()),
        }),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("unscoped rollback unexpectedly passed authorization"),
        Err(err) => err,
    };

    assert_eq!(err.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn generic_config_token_rejects_unscoped_api_key_before_database_access() {
    let result = generic_config_token(
        crate::test_support::auth_context(Role::Admin, &["apps:read"]),
        State(crate::test_support::lazy_state()),
        Path(Uuid::new_v4()),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("unscoped generic config token unexpectedly passed authorization"),
        Err(err) => err,
    };

    assert_eq!(err.0, StatusCode::FORBIDDEN);
}

fn generic_roll_hold_boundary_request() -> GenericDeploymentRequest {
    GenericDeploymentRequest {
        external_id: None,
        app: GenericDeploymentApp {
            name: format!("hold-boundary-{}", Uuid::new_v4().simple()),
            create_if_missing: false,
            unlock_mode: "password".to_string(),
            bootstrap_pubkey_hash: None,
            egress_allowlist: Some(Some(Vec::new())),
            egress_mode: Some(Some("restricted".to_string())),
        },
        source: GenericDeploymentSource {
            provider: SourceProvider::GitHub,
            repository: "acme/confidential-app".to_string(),
        },
        workload: GenericDeploymentWorkload {
            image: "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            container_name: None,
            resources: None,
        },
        signing: GenericDeploymentSigning {
            subject: "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main"
                .to_string(),
            issuer: "https://token.actions.githubusercontent.com".to_string(),
        },
        security: GenericDeploymentSecurity::default(),
        customer_config_roll_hold_seconds: None,
    }
}

#[tokio::test]
async fn public_generic_deployment_route_rejects_roll_hold_requests() {
    let mut held = generic_roll_hold_boundary_request();
    held.customer_config_roll_hold_seconds = Some(600);
    let rejection = create_generic_deployment(
        crate::test_support::auth_context(Role::Owner, &[]),
        State(crate::test_support::lazy_state()),
        Json(held),
    )
    .await
    .expect_err("a public deployment request must not arm a customer-config hold");
    assert_eq!(rejection.0, StatusCode::BAD_REQUEST);
    assert!(
        rejection.1.0["error"]
            .as_str()
            .expect("hold rejection names its field")
            .contains("customer_config_roll_hold_seconds")
    );
}

#[tokio::test]
async fn internal_generic_deployment_rejects_member_before_database_access() {
    let mut request = generic_roll_hold_boundary_request();
    request.customer_config_roll_hold_seconds = Some(600);
    let rejection = create_generic_deployment_inner(
        crate::test_support::auth_context(Role::Member, &[]),
        crate::test_support::lazy_state(),
        request,
        true,
        None,
    )
    .await
    .expect_err("a roll hold must not bypass deployment authorization");

    assert_eq!(rejection.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn external_id_replay_rejects_an_unreleased_terminal_hold() {
    let pool = crate::test_support::database_test_pool().await;
    let (app, _, _, payload) = crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
    let deployment_id = Uuid::new_v4();
    let mut request = idempotency_request(&app.name);
    request.external_id = Some(deployment_id.to_string());
    request.customer_config_roll_hold_seconds = Some(600);
    let mut snapshot = idempotency_deployment(&app).spec_snapshot;
    snapshot["customer_config_roll_hold_requested_seconds"] = serde_json::json!(600);
    snapshot["customer_config_roll_hold_seconds"] = serde_json::json!(600);
    sqlx::query(
        "UPDATE apps SET signer_identity_subject = $2, signer_identity_issuer = $3
          WHERE id = $1",
    )
    .bind(app.id)
    .bind(&request.signing.subject)
    .bind(&request.signing.issuer)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, external_id,
             source_provider, source_repository, spec_snapshot
         ) VALUES ($1, $2, $3, 'api', $4, 'github', $5, $6)",
    )
    .bind(deployment_id)
    .bind(app.org_id)
    .bind(app.id)
    .bind(&request.external_id)
    .bind(&request.source.repository)
    .bind(snapshot)
    .execute(&mut *tx)
    .await
    .unwrap();
    crate::deployment_jobs::insert_setup_job(
        &mut tx,
        deployment_id,
        deployment_id,
        &payload,
        false,
        Some(600),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut auth = crate::test_support::auth_context(Role::Owner, &[]);
    auth.org_id = app.org_id;
    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let (status, Json(open)) =
        create_generic_deployment_inner(auth.clone(), state.clone(), request, true, None)
            .await
            .expect("replay the open hold");
    assert_eq!(status, StatusCode::OK);
    assert!(open.customer_config_hold);
    assert!(open.customer_config_hold_remaining_ms.unwrap() > 0);

    sqlx::query("UPDATE deployments SET status = 'failed' WHERE id = $1")
        .bind(deployment_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed', next_attempt_at = clock_timestamp(),
                last_error_code = 'customer_config_hold_expired'
          WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .execute(&pool)
    .await
    .unwrap();
    let mut retry = idempotency_request(&app.name);
    retry.external_id = Some(deployment_id.to_string());
    retry.customer_config_roll_hold_seconds = Some(600);
    let error = create_generic_deployment_inner(auth, state, retry, true, None)
        .await
        .expect_err("terminal hold must not replay as an unheld deployment");
    assert_eq!(error.0, StatusCode::GONE);
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(app.org_id)
        .execute(&pool)
        .await
        .unwrap();
}
#[tokio::test]
async fn public_error_codes_are_persistable_job_codes() {
    // #18: PUBLIC_DEPLOYMENT_ERROR_CODES must stay a subset of the codes the
    // deployment_apply_jobs.last_error_code CHECK constraint accepts, or the
    // classified failure published by publish_apply_failure_with_mutation is
    // rejected by the database and the real reason never survives. The
    // constraint list lives in migrations/0082 (widening 0038); this test
    // fails if either side drifts.
    let pool = crate::test_support::database_test_pool().await;
    let constraint_def: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid)
           FROM pg_constraint
          WHERE conname = 'deployment_apply_jobs_last_error_code_check'
            AND conrelid = 'deployment_apply_jobs'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("load last_error_code constraint definition");
    for code in PUBLIC_DEPLOYMENT_ERROR_CODES {
        let needle = format!("'{code}'");
        assert!(
            constraint_def.contains(&needle),
            "PUBLIC_DEPLOYMENT_ERROR_CODES entry `{code}` is rejected by the \
             deployment_apply_jobs_last_error_code_check constraint; widen \
             migrations/0082_widen_deployment_apply_jobs_last_error_code.sql",
        );
    }
}

/// cap#595: a deployment that sends neither egress field keeps the app's
/// settings; one that sends either gets the default for the other.
#[test]
fn generic_deployment_changes_egress_only_for_fields_it_sends() {
    use enclava_engine::types::EgressRule;

    let rule = |host: &str| EgressRule {
        host: host.to_string(),
        ports: vec![443],
    };
    let stored = vec![rule("api.stripe.com")];
    let other = serde_json::json!([{"host": "relay.enclava.me"}]);
    // (stored mode, fields sent, expected mode, expected allowlist)
    let cases = [
        (
            "public_internet",
            serde_json::json!({}),
            "public_internet",
            stored.clone(),
        ),
        (
            "restricted",
            serde_json::json!({}),
            "restricted",
            stored.clone(),
        ),
        (
            "public_internet",
            serde_json::json!({"egress_mode": "public_internet", "egress_allowlist": [{"host": "api.stripe.com"}]}),
            "public_internet",
            stored.clone(),
        ),
        (
            "public_internet",
            serde_json::json!({"egress_mode": "restricted", "egress_allowlist": other}),
            "restricted",
            vec![rule("relay.enclava.me")],
        ),
        (
            "public_internet",
            serde_json::json!({"egress_allowlist": other}),
            "restricted",
            vec![rule("relay.enclava.me")],
        ),
        (
            "public_internet",
            serde_json::json!({"egress_mode": "restricted"}),
            "restricted",
            Vec::new(),
        ),
        (
            "restricted",
            serde_json::json!({"egress_mode": "public_internet"}),
            "public_internet",
            Vec::new(),
        ),
    ];

    for (stored_mode, mut sent, mode, allowlist) in cases {
        let case = sent.to_string();
        sent["name"] = serde_json::json!("customer-app");
        let requested: GenericDeploymentApp = serde_json::from_value(sent).expect("decode app");
        let mut app = idempotency_app();
        app.egress_mode = stored_mode.to_string();
        app.egress_allowlist = sqlx::types::Json(stored.clone());
        let subject = app.signer_identity_subject.clone().unwrap();
        let issuer = app.signer_identity_issuer.clone().unwrap();

        let updated = ensure_generic_app_metadata(
            app,
            GenericAppMetadata {
                provider: SourceProvider::GitHub,
                repository: "acme/confidential-app",
                subject: &subject,
                issuer: &issuer,
                egress: requested_egress(&requested).expect("valid egress").as_ref(),
            },
        )
        .expect("metadata matches the app");

        assert_eq!(updated.egress_mode, mode, "{case}");
        assert_eq!(updated.egress_allowlist.0, allowlist, "{case}");
    }
}

#[tokio::test]
async fn generic_deployment_rejects_null_egress_fields() {
    let app = idempotency_app();
    for field in ["egress_mode", "egress_allowlist"] {
        let mut body = idempotency_request(&app.name);
        let mut sent = serde_json::json!({"name": app.name});
        sent[field] = serde_json::Value::Null;
        body.app = serde_json::from_value(sent).expect("decode app");

        let error = create_generic_deployment(
            crate::test_support::auth_context(Role::Owner, &[]),
            State(crate::test_support::lazy_state()),
            Json(body),
        )
        .await
        .expect_err("null egress is refused");
        assert_eq!(error.0, StatusCode::BAD_REQUEST, "{field}");
        assert!(
            error.1.0["error"]
                .as_str()
                .unwrap()
                .contains("must not be null"),
            "{field}: {}",
            error.1.0
        );
    }
}
