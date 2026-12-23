use super::*;
use crate::commands::app::signing::platform_release_from_deployment_context_with_verifier;
use enclava_cli::app_config::{AppSection, ResourcesSection, StorageSection, UnlockSection};
use enclava_cli::platform_release::PlatformReleaseEnvelope;
#[tokio::test]
async fn stalled_pre_claim_org_read_stops_at_the_hold_deadline_without_claiming() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled pre-claim fixture");
    let addr = listener
        .local_addr()
        .expect("stalled pre-claim fixture addr");
    let (connections, mut seen) = tokio::sync::mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = connections.send(());
            tokio::spawn(async move {
                let mut request = [0_u8; 1024];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                std::future::pending::<()>().await;
                drop(stream);
            });
        }
    });
    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let directory = tempfile::tempdir().expect("fixture state directory");
    let paths = CliPaths::from_root(directory.path().to_path_buf()).expect("fixture state root");
    let storage_password = StoragePasswordInput::from_file_option(None)
        .expect("interactive storage password input for the fixture");

    let deadline = Instant::now() + Duration::from_millis(300);
    let started = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(2),
        claim_initial_ownership(
            &api,
            &paths,
            "shell",
            DeploymentWait::trusted("deploy-1", None),
            &storage_password,
            MnemonicCapture::Store,
            Some(deadline),
        ),
    )
    .await
    .expect("ownership preparation must respect the hold deadline")
    .expect_err("a stalled pre-claim org read must stop without claiming");

    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "the claim flow must run until the deadline, returned after {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the stalled pre-claim read must stop at the hold deadline instead of the 900s request cap, took {:?}",
        started.elapsed()
    );
    tokio::time::timeout(Duration::from_secs(1), seen.recv())
        .await
        .expect("the stalled org lookup must have been recorded")
        .expect("the fixture must stay alive for the assertion");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), seen.recv())
            .await
            .is_err(),
        "no TEE attestation, challenge, or claim connection may follow the stalled pre-claim read"
    );
}

fn test_release() -> PlatformRelease {
    PlatformRelease {
            schema_version: "v1".to_string(),
            platform_release_version: "test".to_string(),
            signing_service_url: "https://signing.example.test".to_string(),
            signing_service_pubkey_hex: "11".repeat(32),
            platform_trustee_policy_pubkey_hex: "33".repeat(32),
            policy_template_id: "trustee-resource-policy-v1".to_string(),
            policy_template_sha256: "22".repeat(32),
            policy_template_text: "package policy\n".to_string(),
            attestation_proxy_image:
                "ghcr.io/enclava-labs/attestation-proxy@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            caddy_ingress_image:
                "ghcr.io/enclava-labs/caddy-ingress@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
            trustee_kbs_url: "https://kbs.example.test:8080".to_string(),
            trustee_kbs_ca_cert_pem: String::new(),
            tenant_caddy_tls_mode: "internal".to_string(),
            tenant_caddy_acme_ca: "https://acme-staging-v02.api.letsencrypt.org/directory"
                .to_string(),
            expected_firmware_measurement: "00".repeat(32),
            expected_runtime_class: "kata-qemu-snp".to_string(),
            genpolicy_version: "test-genpolicy".to_string(),
            luks2_header_seal: "adopt".to_string(),
            created_at: "2026-05-09T00:00:00Z".to_string(),
        }
}

fn test_app_response() -> AppResponse {
    AppResponse {
        id: "22222222-2222-2222-2222-222222222222".to_string(),
        name: "demo".to_string(),
        namespace: "cap-org-demo".to_string(),
        instance_id: "org-22222222".to_string(),
        service_account: Some("cap-demo-sa".to_string()),
        bootstrap_owner_pubkey_hash: Some("33".repeat(32)),
        tenant_instance_identity_hash: Some("44".repeat(32)),
        domain: "demo.org.enclava.dev".to_string(),
        app_domain: None,
        tee_domain: Some("demo.org.tee.enclava.dev".to_string()),
        custom_domain: None,
        status: "created".to_string(),
        unlock_mode: "password".to_string(),
        signer_identity_subject: Some(
            "https://github.com/acme/demo/.github/workflows/image.yml@refs/heads/main".to_string(),
        ),
        signer_identity_issuer: Some("https://token.actions.githubusercontent.com".to_string()),
        template_slug: None,
        template_version: None,
        template_expected: TemplateExpected::default(),
        created_at: "2026-05-09T00:00:00Z".to_string(),
    }
}

fn test_app_config() -> AppConfig {
    AppConfig {
        app: AppSection {
            name: "demo".to_string(),
            port: 3338,
            command: vec!["/bin/demo".to_string()],
        },
        storage: StorageSection {
            paths: vec!["/data".to_string()],
            size: "1Gi".to_string(),
            tls_size: "1Gi".to_string(),
        },
        unlock: UnlockSection {
            mode: "password".to_string(),
        },
        services: HashMap::new(),
        resources: ResourcesSection {
            cpu: "1".to_string(),
            memory: "1Gi".to_string(),
        },
        health: None,
        egress: Default::default(),
        unknown: HashMap::new(),
    }
}

fn test_deployment_context() -> DeploymentContextResponse {
    DeploymentContextResponse {
        api_signing_pubkey: "test-api-signing-pubkey".to_string(),
        tls_certificate_broker_url: None,
        tls_certificate_trust_anchors_pem: None,
        current_platform_release_id: None,
        platform_release_envelope: None,
        log_spool_state_bind_supported: false,
        cc_init_data_contract_version: None,
        pod_supplemental_groups_supported: false,
        runtime_class_resolution_supported: false,
    }
}

#[test]
fn create_unlock_mode_validation_rejects_auto() {
    // auto is hard-disabled: no enable path exists to turn a first-deploy
    // auto app operational, so create-time validation refuses with the
    // stable code.
    let err = validate_create_unlock_mode("auto").unwrap_err();
    assert!(
        err.starts_with("auto_unlock_disabled"),
        "refusal must carry the stable code: {err}",
    );
    assert!(validate_create_unlock_mode("password").is_ok());
}

#[test]
fn optional_app_name_uses_loaded_config() {
    let app_name = optional_app_name_from_config_result(Ok(test_app_config()))
        .expect("valid config")
        .expect("app name");
    assert_eq!(app_name, "demo");
}

#[test]
fn destroy_queued_report_prints_the_message_verbatim_then_the_operation_id() {
    // #460, OPS-01 PR-2: the 202 answer's queue message travels to the
    // operator verbatim, and the operation id follows on its own line for
    // the status read.
    let accepted = enclava_cli::api_types::DestroyAccepted {
        status: "accepted".to_string(),
        operation_id: "op_202".to_string(),
        operation_kind: "app_delete".to_string(),
        app_name: "demo".to_string(),
        message: "Hosted operation accepted and is still settling; the app's status read reports its progress, and retrying the same request after it settles replays the settled outcome".to_string(),
    };
    let report = super::destroy_queued_report(&accepted);
    assert_eq!(
        report,
        "Hosted operation accepted and is still settling; the app's status read reports its progress, and retrying the same request after it settles replays the settled outcome\noperation id: op_202"
    );
}

#[test]
fn optional_app_name_suppresses_only_missing_enclava_toml() {
    let app_name = optional_app_name_from_config_result(Err(AppConfigError::ReadFile {
        path: "/tmp/project/enclava.toml".to_string(),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
    }))
    .expect("a genuinely missing enclava.toml enables org scope");
    assert_eq!(app_name, None);

    let current_dir_error = optional_app_name_from_config_result(Err(AppConfigError::ReadFile {
        path: ".".to_string(),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "cwd unavailable"),
    }))
    .expect_err("current-directory errors must not be hidden");
    assert!(matches!(current_dir_error, AppConfigError::ReadFile { .. }));
}

#[test]
fn optional_app_name_propagates_malformed_and_invalid_config() {
    let parse_error = optional_app_name_from_config_result(AppConfig::parse("["))
        .expect_err("malformed enclava.toml must fail closed");
    assert!(matches!(parse_error, AppConfigError::Parse(_)));

    let validation_error = optional_app_name_from_config_result(Err(AppConfigError::Validation(
        "invalid app config".to_string(),
    )))
    .expect_err("invalid enclava.toml must fail closed");
    assert!(matches!(validation_error, AppConfigError::Validation(_)));
}

#[test]
fn deployment_context_platform_release_is_verified_and_selected() {
    let envelope = PlatformReleaseEnvelope {
        payload: test_release(),
        signature: "33".repeat(64),
        signing_pubkey: "44".repeat(32),
    };
    let expected_release_id = envelope.payload.platform_release_version.clone();
    let deployment_context = DeploymentContextResponse {
        api_signing_pubkey: "test-api-signing-pubkey".to_string(),
        tls_certificate_broker_url: None,
        tls_certificate_trust_anchors_pem: None,
        current_platform_release_id: Some(expected_release_id.clone()),
        platform_release_envelope: Some(envelope),
        log_spool_state_bind_supported: false,
        cc_init_data_contract_version: None,
        pod_supplemental_groups_supported: false,
        runtime_class_resolution_supported: false,
    };

    let release =
        platform_release_from_deployment_context_with_verifier(&deployment_context, |envelope| {
            Ok::<_, &'static str>(envelope.payload)
        })
        .expect("context release verifies")
        .expect("context release present");

    assert_eq!(release.platform_release_version, expected_release_id);
}

#[test]
fn deployment_context_platform_release_tampering_fails_closed() {
    let envelope = PlatformReleaseEnvelope {
        payload: test_release(),
        signature: "33".repeat(64),
        signing_pubkey: "44".repeat(32),
    };
    let deployment_context = DeploymentContextResponse {
        api_signing_pubkey: "test-api-signing-pubkey".to_string(),
        tls_certificate_broker_url: None,
        tls_certificate_trust_anchors_pem: None,
        current_platform_release_id: Some(envelope.payload.platform_release_version.clone()),
        platform_release_envelope: Some(envelope),
        log_spool_state_bind_supported: false,
        cc_init_data_contract_version: None,
        pod_supplemental_groups_supported: false,
        runtime_class_resolution_supported: false,
    };

    let err =
        platform_release_from_deployment_context_with_verifier(&deployment_context, |_envelope| {
            Err::<PlatformRelease, _>("bad signature")
        })
        .expect_err("invalid context release must not fall back to bundled release")
        .to_string();

    assert!(
        err.contains("invalid platform_release_envelope"),
        "unexpected error: {err}"
    );
}

#[test]
fn cc_hash_refuses_published_engine_contract_skew_with_a_named_remedy() {
    let mut context = test_deployment_context();
    context.cc_init_data_contract_version = Some(cc_init_data::CC_INIT_DATA_CONTRACT_VERSION + 1);
    let err = confidential_app_for_cc_hash(
        &test_app_response(),
        &test_app_config(),
        ConfidentialAppForCcHash {
            pod_supplemental_groups: None,
            image: enclava_common::image::ImageRef::parse(
                "ghcr.io/acme/demo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            )
            .unwrap(),
            deployment_id: uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
            release: &test_release(),
            workload_artifact_binding: WorkloadArtifactBinding {
                descriptor_core_hash: [1; 32],
                descriptor_signing_pubkey: [2; 32],
                org_keyring_fingerprint: [3; 32],
                omit_log_encryption_claim: false,
                legacy_collapsed_trustee_key: false,
                omit_luks2_header_seal_claim: false,
                omit_log_spool_bind_claim: false,
            },
            generated_agent_policy: GeneratedAgentPolicy {
                policy_text: "package agent_policy\n".to_string(),
                policy_sha256: Sha256::digest(b"package agent_policy\n").into(),
                genpolicy_version_pin: "test-genpolicy".to_string(),
            },
            deployment_context: context,
            unlock_mode: "password",
            tenant_id: "org".to_string(),
            tenant_instance_identity_hash: [4; 32],
            bootstrap_owner_pubkey_hash: "33".repeat(32),
            workload_security_profile: WorkloadSecurityProfile::Restricted,
            log_encryption: None,
        },
    )
    .expect_err("a published contract ahead of this CLI must refuse before hashing");
    let err = err.to_string();
    assert!(err.contains("engine-contract skew"), "{err}");
    assert!(err.contains("this CLI is older than the platform"), "{err}");
    assert!(
        err.contains("upgrade this CLI from a trusted source"),
        "{err}"
    );
    assert!(
        err.contains(&cc_init_data::CC_INIT_DATA_CONTRACT_VERSION.to_string()),
        "{err}"
    );
}

#[test]
fn signed_cc_hash_app_uses_local_artifact_urls_like_live_apply() {
    let app = confidential_app_for_cc_hash(
            &test_app_response(),
            &test_app_config(),
            ConfidentialAppForCcHash {
                pod_supplemental_groups: None,
                image: enclava_common::image::ImageRef::parse(
                    "ghcr.io/acme/demo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                )
                .unwrap(),
                deployment_id: uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555")
                    .unwrap(),
                release: &test_release(),
                workload_artifact_binding: WorkloadArtifactBinding {
                    descriptor_core_hash: [1; 32],
                    descriptor_signing_pubkey: [2; 32],
                    org_keyring_fingerprint: [3; 32],
                    omit_log_encryption_claim: false,
                    legacy_collapsed_trustee_key: false,
                    omit_luks2_header_seal_claim: false,
                    omit_log_spool_bind_claim: false,
                },
                generated_agent_policy: GeneratedAgentPolicy {
                    policy_text: "package agent_policy\n".to_string(),
                    policy_sha256: Sha256::digest(b"package agent_policy\n").into(),
                    genpolicy_version_pin: "test-genpolicy".to_string(),
                },
                deployment_context: {
                    let mut context = test_deployment_context();
                    context.cc_init_data_contract_version =
                        Some(cc_init_data::CC_INIT_DATA_CONTRACT_VERSION);
                    context
                },
                unlock_mode: "password",
                tenant_id: "org".to_string(),
                tenant_instance_identity_hash: [4; 32],
                bootstrap_owner_pubkey_hash: "33".repeat(32),
                workload_security_profile: WorkloadSecurityProfile::Restricted,
                log_encryption: None,
            },
        )
        .unwrap();
    assert_eq!(app.api_signing_pubkey, "test-api-signing-pubkey");

    let cc_toml = cc_init_data::build_toml_with_options(
        &app,
        &cc_init_data::CcInitDataOptions {
            kbs_url: "https://kbs.example.test:8080".to_string(),
            kbs_ca_cert_pem: None,
            runtime_class: cc_init_data::DEFAULT_RUNTIME_CLASS.to_string(),
            luks2_header_seal: "adopt".to_string(),
            log_spool_storage: "state-bind-v1".to_string(),
        },
    );

    assert!(
        cc_toml.contains(
            "workload_artifacts_url = \"file:///etc/enclava-init/workload-artifacts.json\""
        )
    );
    assert!(
        cc_toml.contains("trustee_policy_url = \"file:///etc/enclava-init/trustee-policy.json\"")
    );
}

#[test]
fn signed_cc_hash_app_uses_api_deployment_context_without_env_exports() {
    let mut release = test_release();
    release.tenant_caddy_tls_mode = "dns01-broker".to_string();
    let deployment_context = DeploymentContextResponse {
        api_signing_pubkey: "context-api-signing-pubkey".to_string(),
        tls_certificate_broker_url: Some(
            "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
                .to_string(),
        ),
        tls_certificate_trust_anchors_pem: None,
        current_platform_release_id: None,
        platform_release_envelope: None,
        log_spool_state_bind_supported: false,
        cc_init_data_contract_version: None,
        pod_supplemental_groups_supported: false,
        runtime_class_resolution_supported: false,
    };

    let app = confidential_app_for_cc_hash(
            &test_app_response(),
            &test_app_config(),
            ConfidentialAppForCcHash {
                pod_supplemental_groups: None,
                image: enclava_common::image::ImageRef::parse(
                    "ghcr.io/acme/demo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                )
                .unwrap(),
                deployment_id: uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555")
                    .unwrap(),
                release: &release,
                workload_artifact_binding: WorkloadArtifactBinding {
                    descriptor_core_hash: [1; 32],
                    descriptor_signing_pubkey: [2; 32],
                    org_keyring_fingerprint: [3; 32],
                    omit_log_encryption_claim: false,
                    legacy_collapsed_trustee_key: false,
                    omit_luks2_header_seal_claim: false,
                    omit_log_spool_bind_claim: false,
                },
                generated_agent_policy: GeneratedAgentPolicy {
                    policy_text: "package agent_policy\n".to_string(),
                    policy_sha256: Sha256::digest(b"package agent_policy\n").into(),
                    genpolicy_version_pin: "test-genpolicy".to_string(),
                },
                deployment_context,
                unlock_mode: "password",
                tenant_id: "org".to_string(),
                tenant_instance_identity_hash: [4; 32],
                bootstrap_owner_pubkey_hash: "33".repeat(32),
                workload_security_profile: WorkloadSecurityProfile::Restricted,
                log_encryption: None,
            },
        )
        .unwrap();
    assert_eq!(app.api_signing_pubkey, "context-api-signing-pubkey");

    let cc_toml = cc_init_data::build_toml_with_options(
        &app,
        &cc_init_data::CcInitDataOptions {
            kbs_url: "https://kbs.example.test:8080".to_string(),
            kbs_ca_cert_pem: None,
            runtime_class: cc_init_data::DEFAULT_RUNTIME_CLASS.to_string(),
            luks2_header_seal: "adopt".to_string(),
            log_spool_storage: "state-bind-v1".to_string(),
        },
    );

    assert!(cc_toml.contains(
            "tls_certificate_broker_url = \"http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate\""
        ));
    assert!(cc_toml.contains("tls_certificate_hostnames = \"[\\\"demo.org.enclava.dev\\\"]\""));
}

#[test]
fn deploy_unlocks_existing_password_storage_before_config_push() {
    assert!(deploy_should_unlock_before_config(true, false, true));
    assert!(!deploy_should_unlock_before_config(true, true, true));
    assert!(deploy_should_unlock_before_config(true, false, false));
    assert!(!deploy_should_unlock_before_config(false, false, true));
}

#[test]
fn deploy_unlocks_existing_password_storage_even_without_config_push() {
    assert!(deploy_should_unlock_before_config(true, false, false));
}

#[test]
fn template_version_matches_registry_requires_exact_deployed_version() {
    assert!(template_version_matches_registry(Some("1.0.0"), "1.0.0"));
    assert!(!template_version_matches_registry(Some("1.0.0"), "2.0.0"));
    assert!(!template_version_matches_registry(None, "1.0.0"));
}

#[test]
fn missing_required_config_keys_reports_only_undelivered_keys() {
    assert_eq!(
        missing_required_config_keys(
            vec![
                "DEBIAN_SSH_AUTHORIZED_KEYS".to_string(),
                "FRP_SERVER_ADDR".to_string(),
            ],
            vec!["FRP_SERVER_ADDR".to_string()],
        ),
        vec!["DEBIAN_SSH_AUTHORIZED_KEYS".to_string()]
    );
    assert!(
        missing_required_config_keys(
            vec!["FRP_SERVER_ADDR".to_string()],
            vec![
                "DEBIAN_SSH_AUTHORIZED_KEYS".to_string(),
                "FRP_SERVER_ADDR".to_string(),
            ],
        )
        .is_empty()
    );
}

#[test]
fn missing_required_config_keys_is_sorted_and_deduplicated() {
    assert_eq!(
        missing_required_config_keys(
            vec!["B".to_string(), "A".to_string(), "B".to_string()],
            std::iter::empty::<String>(),
        ),
        vec!["A".to_string(), "B".to_string()]
    );
}

#[test]
fn stable_ssh_endpoint_from_app_requires_debian_ssh_template_metadata() {
    let mut app = test_app_response();
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::NotStableTemplate
    );

    app.template_slug = Some("mini-enclava-go".to_string());
    app.template_expected.stable_ssh_endpoint = Some("6.tcp.eu.ngrok.io:17958".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::NotStableTemplate
    );

    app.template_slug = Some("debian-ssh-ngrok".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Ready("6.tcp.eu.ngrok.io:17958".to_string())
    );

    app.template_expected.stable_ssh_endpoint = None;
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Missing
    );

    app.template_expected.stable_ssh_endpoint = Some("   ".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Missing
    );

    app.template_expected.stable_ssh_endpoint =
        Some(" TCP://6.TCP.EU.NGROK.IO.:00123 ".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Invalid
    );

    app.template_expected.stable_ssh_endpoint = Some("example.com:22".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Invalid
    );
}

#[test]
fn status_projects_ready_frp_stable_ssh_endpoint() {
    let mut app = test_app_response();
    app.template_slug = Some("debian-ssh-frp".to_string());
    app.template_expected.stable_ssh_endpoint = Some("relay.enclava.me:20001".to_string());

    let state = stable_ssh_endpoint_state_from_app(&app);
    assert_eq!(
        state,
        StableSshEndpointState::Ready("relay.enclava.me:20001".to_string())
    );

    let status = enclava_cli::api_types::AppStatus {
        app_name: "demo".to_string(),
        status: "running".to_string(),
        pod_phase: None,
        tee_status: None,
        unlock_status: None,
        domain: "demo.example".to_string(),
        last_deployed: None,
        tee_error: None,
        failed_step: None,
        observation: None,
        deployment: None,
    };
    let payload = status_json_payload(&status, &state, None, None).expect("serializes");
    assert_eq!(payload["stable_ssh_endpoint"]["state"], "ready");
    assert_eq!(
        payload["stable_ssh_endpoint"]["endpoint"],
        "relay.enclava.me:20001"
    );

    app.template_expected.stable_ssh_endpoint = None;
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Missing
    );

    app.template_expected.stable_ssh_endpoint = Some("   ".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Missing
    );

    app.template_expected.stable_ssh_endpoint = Some(" TCP://Relay.Enclava.Me:020001 ".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Invalid
    );

    app.template_expected.stable_ssh_endpoint = Some("example.com:22".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Invalid
    );

    app.template_expected.stable_ssh_endpoint = Some("6.tcp.eu.ngrok.io:17958".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Ready("6.tcp.eu.ngrok.io:17958".to_string()),
        "an FRP slug accepts a canonical ngrok host, matching ssh-command"
    );

    app.template_slug = Some("debian-ssh-ngrok".to_string());
    app.template_expected.stable_ssh_endpoint = Some("relay.enclava.me:20001".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::Ready("relay.enclava.me:20001".to_string()),
        "an ngrok slug accepts a canonical FRP relay, matching ssh-command"
    );

    // A non-SSH template stays not_stable_template even with an FRP-shaped
    // endpoint. The slug gate is the same one ssh-command uses
    // (`is_supported_stable_ssh_template`), not a deploy-only check.
    app.template_slug = Some("mini-enclava-go".to_string());
    app.template_expected.stable_ssh_endpoint = Some("relay.enclava.me:20001".to_string());
    assert_eq!(
        stable_ssh_endpoint_state_from_app(&app),
        StableSshEndpointState::NotStableTemplate
    );
}

#[test]
fn deploy_claims_fresh_created_password_app_when_unlock_status_is_unavailable() {
    assert!(deploy_needs_initial_claim(true, None, "creating"));
}

#[test]
fn deploy_gate_follows_live_ownership_outside_creating() {
    // A failed first deploy leaves the app `failed` + unclaimed: the gate
    // must fire on the live ownership state, not on the status alone.
    assert!(deploy_needs_initial_claim(
        true,
        Some("unclaimed"),
        "failed"
    ));
    assert!(!deploy_needs_initial_claim(true, Some("locked"), "failed"));
    assert!(!deploy_needs_initial_claim(true, None, "failed"));
}

#[test]
fn deploy_preflight_gate_fails_closed_on_unresolved_ownership() {
    // The preflight status read is a TEE query: unresolved ownership must
    // gate before submission (the strand this gate exists to prevent), while
    // the post-submit predicate keeps its None fallback (above) so claimed
    // redeploys never loop into the claim wait.
    assert!(deploy_preflight_needs_claim(true, None, "failed"));
    assert!(deploy_preflight_needs_claim(true, None, "creating"));
    assert!(!deploy_preflight_needs_claim(false, None, "failed"));
    assert!(deploy_preflight_needs_claim(
        true,
        Some("unclaimed"),
        "failed"
    ));
    assert!(!deploy_preflight_needs_claim(
        true,
        Some("locked"),
        "failed"
    ));
}

fn lost_destroy_lookup_error(status: u16) -> ApiError {
    ApiError::Api {
        status,
        code: None,
        message: String::new(),
        idempotency_disposition: None,
    }
}

/// Runs the checks on paused time: one check per second for `seconds`.
async fn lost_destroy_outcome(
    answers: Vec<Result<(), ApiError>>,
    seconds: u64,
) -> (LostDestroyOutcome, u32) {
    let mut answers = VecDeque::from(answers);
    let mut asked = 0;
    let outcome = outcome_after_lost_destroy_response(
        || {
            asked += 1;
            let answer = answers.pop_front().unwrap_or(Ok(()));
            async move { answer }
        },
        Duration::from_secs(seconds),
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .await;
    (outcome, asked)
}

#[tokio::test(start_paused = true)]
async fn lost_destroy_response_is_resolved_only_by_what_the_server_says() {
    // Still there, then a server error, then gone: resolved on the third check.
    let (outcome, asked) = lost_destroy_outcome(
        vec![
            Ok(()),
            Err(lost_destroy_lookup_error(503)),
            Err(lost_destroy_lookup_error(404)),
        ],
        10,
    )
    .await;
    assert_eq!(outcome, LostDestroyOutcome::Gone);
    assert_eq!(asked, 3);

    // An app that never goes away is reported as still present when the window ends.
    let (outcome, asked) = lost_destroy_outcome(Vec::new(), 4).await;
    assert_eq!(outcome, LostDestroyOutcome::StillPresent);
    assert_eq!(asked, 4);

    // Seen once, but the final check got no answer: presence is not claimed.
    let (outcome, asked) =
        lost_destroy_outcome(vec![Ok(()), Err(lost_destroy_lookup_error(503))], 2).await;
    assert_eq!(outcome, LostDestroyOutcome::Unverified);
    assert_eq!(asked, 2);

    // A credential that cannot read the app stops the checks at once.
    for refused in [
        lost_destroy_lookup_error(403),
        lost_destroy_lookup_error(401),
        ApiError::NotAuthenticated,
    ] {
        let (outcome, asked) = lost_destroy_outcome(vec![Ok(()), Err(refused)], 9).await;
        assert_eq!(outcome, LostDestroyOutcome::Unverified);
        assert_eq!(asked, 2);
    }
}

#[tokio::test(start_paused = true)]
async fn lost_destroy_checks_that_hang_end_with_the_window() {
    let started = tokio::time::Instant::now();
    let mut asked = 0;
    let outcome = outcome_after_lost_destroy_response(
        || {
            asked += 1;
            std::future::pending::<Result<(), ApiError>>()
        },
        Duration::from_secs(300),
        Duration::from_secs(5),
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(outcome, LostDestroyOutcome::Unverified);
    // 15 s per hung check plus 5 s between them: 15 checks, and never past the window.
    assert_eq!(asked, 15);
    assert!(started.elapsed() <= Duration::from_secs(300));
}

#[test]
fn lost_destroy_hint_only_claims_the_app_exists_when_the_server_said_so() {
    let present = lost_destroy_hint(&LostDestroyOutcome::StillPresent, "shell");
    assert!(present.contains("'shell' still existed"));
    assert!(present.contains("`enclava destroy --app shell`"));
    let unverified = lost_destroy_hint(&LostDestroyOutcome::Unverified, "shell");
    assert!(unverified.contains("could not confirm whether 'shell' still exists"));
    assert!(unverified.contains("`enclava status --app shell`"));
}

#[test]
fn destroy_failure_hint_covers_teardown_live_pod_refusals() {
    // One block per #375 arm: each 502 answers with the bare code (no
    // reason, no message), so the hint is the only operator prose the
    // CLI offers for these refusals.
    let unavailable = destroy_failure_hint(
        Some("app_delete_teardown_live_pod_unavailable"),
        "",
        "shell",
    )
    .expect("the unavailable live-pod refusal gets operator prose");
    assert!(
        unavailable.contains("refused before any teardown")
            && unavailable.contains("retry destroy"),
        "got: {unavailable}"
    );
    // cap#477 follow-up, re-targeted on the landed admission: a vanished
    // namespace no longer surfaces as this code (the probe admits it —
    // the namespaced LIST 404 reads as the absent-pod case), so this arm
    // must NOT carry the vanished-workload note; the note lives on the
    // teardown-POST refusal (`app_delete_teardown_unavailable`) only.
    // Keeping it here would tell an operator with a genuinely unreadable
    // cluster that retrying cannot converge — wrong advice for every
    // cause this code still fires for.
    assert!(
        !unavailable.contains("workload (its namespace) has already been deleted")
            && !unavailable.contains("retrying will not succeed"),
        "the vanished-workload note must not ride the live-pod arm post-admission: {unavailable}"
    );
    assert!(
        unavailable.contains("the cause class is on the cap-api log"),
        "got: {unavailable}"
    );
    assert!(
        unavailable.contains("contact the operator"),
        "got: {unavailable}"
    );
    assert!(
        unavailable.contains("--abandon-teardown"),
        "got: {unavailable}"
    );

    let unnamed = destroy_failure_hint(Some("app_delete_teardown_live_pod_unnamed"), "", "shell")
        .expect("the unnamed live-pod refusal gets operator prose");
    assert!(
        unnamed.contains("refused to guess") && unnamed.contains("publication"),
        "got: {unnamed}"
    );
    assert!(unnamed.contains("retry destroy"), "got: {unnamed}");
    assert!(unnamed.contains("contact the operator"), "got: {unnamed}");
    assert!(unnamed.contains("--abandon-teardown"), "got: {unnamed}");

    let uncovered =
        destroy_failure_hint(Some("app_delete_teardown_live_pod_uncovered"), "", "shell")
            .expect("the uncovered live-pod refusal gets operator prose");
    assert!(
        uncovered.contains("teardown unit") && uncovered.contains("publication"),
        "got: {uncovered}"
    );
    assert!(uncovered.contains("retry destroy"), "got: {uncovered}");
    assert!(
        uncovered.contains("contact the operator"),
        "got: {uncovered}"
    );
    assert!(uncovered.contains("--abandon-teardown"), "got: {uncovered}");

    // The code set is closed: an unknown teardown_live_pod code still
    // falls through to None instead of half-matching an arm.
    let unknown = destroy_failure_hint(Some("app_delete_teardown_live_pod_collider"), "", "shell");
    assert_eq!(unknown, None, "got: {unknown:?}");

    // The override names the app (a bare destroy would resolve the app
    // from local configuration and could pick a different one).
    assert!(
        unnamed.contains("enclava destroy --app shell --abandon-teardown"),
        "got: {unnamed}"
    );

    // The authorization site's refusals carry the disposition marker, and
    // the first site's (plus older servers) do not: the suffix appears
    // only when the server sent it, on every code.
    let restored = destroy_failure_hint(
        Some("app_delete_teardown_live_pod_unavailable"),
        "app_delete_teardown_live_pod_unavailable (app_restored)",
        "shell",
    )
    .expect("restored disposition gets the suffix");
    assert!(
        restored.contains("restored to its previous state"),
        "got: {restored}"
    );
    let kept = destroy_failure_hint(
        Some("app_delete_teardown_live_pod_unnamed"),
        "app_delete_teardown_live_pod_unnamed (app_kept_deleting)",
        "shell",
    )
    .expect("kept-deleting disposition gets the suffix");
    assert!(
        kept.contains("remains in the deleting state"),
        "got: {kept}"
    );
    // Uncovered guidance must not assume a pending publication: a retry
    // is the fix in both the pending and the changed-pod shapes.
    assert!(
        uncovered.contains("records the new pin"),
        "got: {uncovered}"
    );

    // Uncovered is produced only by the authorization probe, whose caller
    // always appends the disposition (kbs.rs:2079 is its sole source; the
    // pin probe never yields it) -- so the realistic fixture carries the
    // marker, and the suffix must appear on the uncovered arm too.
    let uncovered_restored = destroy_failure_hint(
        Some("app_delete_teardown_live_pod_uncovered"),
        "app_delete_teardown_live_pod_uncovered (app_restored)",
        "shell",
    )
    .expect("the realistic uncovered refusal gets operator prose");
    assert!(
        uncovered_restored.contains("records the new pin")
            && uncovered_restored.contains("restored to its previous state"),
        "got: {uncovered_restored}"
    );
}

#[test]
fn abandon_teardown_success_note_states_the_recorded_waiver() {
    // cap#477 follow-up: the note must match the abandon flow's actual
    // behaviour (apps.rs: the kbs_owner_seed_waivers insert is
    // unconditional, the completed marker is stamped, a signed-policy
    // revocation is enqueued when active) — the previous wording claimed
    // no waiver is recorded when the workload was already gone.
    let note = abandon_teardown_success_note("shell");
    assert!(note.contains("--abandon-teardown"), "got: {note}");
    assert!(
        note.contains("A KBS owner-seed waiver is recorded"),
        "got: {note}"
    );
    assert!(note.contains("the owner binding of 'shell'"), "got: {note}");
    assert!(note.contains("stamped completed"), "got: {note}");
    assert!(
        note.contains("recreating 'shell' is refused until an operator"),
        "got: {note}"
    );
    assert!(
        !note.contains("no waiver is recorded"),
        "the false claim must be gone: {note}"
    );
    assert!(note.contains("DEPLOYMENT.md"), "got: {note}");
}

#[test]
fn destroy_failure_hint_covers_lane_conflicts_and_teardown_failures() {
    let busy = destroy_failure_hint(
        Some("app mutation already in progress"),
        "app mutation already in progress (held by: app_delete) (retry after ~30s)",
        "shell",
    )
    .expect("busy 409 gets operator prose");
    assert!(busy.contains("mutation lane"), "got: {busy}");

    let deferred = destroy_failure_hint(Some("idempotency_request_in_progress"), "", "shell")
        .expect("deferred 409 gets operator prose");
    assert!(deferred.contains("idempotency lease"), "got: {deferred}");

    let locked = destroy_failure_hint(Some("app_delete_teardown_locked"), "", "shell")
        .expect("locked teardown gets operator prose");
    assert!(
        locked.contains("enclava unlock --app shell"),
        "got: {locked}"
    );
    // The prescribed unlock is impossible when the wedged workload never
    // stood up its TEE serving endpoint — the hint must offer the abandon
    // path for that case (#292 field evidence: unlock fails with a TEE TLS
    // handshake error while the workload stays 0/4), framed as a last
    // resort with its owner-seed consequence spelled out.
    assert!(locked.contains("last resort"), "got: {locked}");
    assert!(locked.contains("--abandon-teardown"), "got: {locked}");
    assert!(
        locked.contains("blocks recreating this app name"),
        "got: {locked}"
    );
    // Hosted deferrals carry the locked cause only in-band.
    let locked_in_band = destroy_failure_hint(
        Some("app mutation already in progress"),
        "cause: app_delete_teardown_locked",
        "shell",
    )
    .expect("in-band cause gets operator prose");
    assert!(locked_in_band.contains("enclava unlock --app shell"));

    let unavailable = destroy_failure_hint(Some("app_delete_teardown_unavailable"), "", "shell")
        .expect("failed teardown gets operator prose");
    assert!(
        unavailable.contains("did not complete") && unavailable.contains("retry destroy"),
        "got: {unavailable}"
    );
    // cap#477 follow-up: the vanished-workload corner rides this code —
    // the vanished-namespace admission has landed (#477), the probe
    // admits a vanished namespace and the refusal surfaces at this
    // teardown POST transport failure: the hint names the recovery and
    // keeps the retry advice for the reachable case.
    assert!(
        unavailable.contains("workload (its namespace) has already been deleted")
            && unavailable.contains("retrying will not succeed"),
        "got: {unavailable}"
    );
    assert!(
        unavailable.contains("`destroy --abandon-teardown`, which records a KBS owner-seed waiver"),
        "got: {unavailable}"
    );
    let restored = destroy_failure_hint(
        Some("app_delete_teardown_unavailable"),
        "app_delete_teardown_unavailable (app_restored)",
        "shell",
    )
    .expect("restored disposition gets operator prose");
    assert!(
        restored.contains("restored to its previous state"),
        "got: {restored}"
    );
    let kept = destroy_failure_hint(
        Some("app_delete_teardown_unavailable"),
        "app_delete_teardown_unavailable (app_kept_deleting)",
        "shell",
    )
    .expect("kept-deleting disposition gets operator prose");
    assert!(
        kept.contains("remains in the deleting state"),
        "got: {kept}"
    );

    assert!(destroy_failure_hint(Some("other_error"), "", "shell").is_none());
    assert!(destroy_failure_hint(None, "", "shell").is_none());
}

#[test]
fn signer_deferred_hint_pins_the_committed_rotation_wording() {
    // A deferred 409 that survives the client's bounded same-key retries
    // means the identity change is already COMMITTED and only the KBS policy
    // publication is pending. The hint must carry the load-bearing facts:
    // committed-and-authoritative (in signed-policy mode the new signer
    // takes effect at the next deploy, which must be signed by it),
    // publication completes WITHOUT user action (next deploy / next CAP
    // restart), and a re-run is a NEW rotation, not a publication retry — it
    // replaces the current signer (rework of the original wording: a re-run
    // was presented as the remedy).
    let hint = signer_deferred_hint_for(Some("signer_rotation_publication_pending"));
    assert!(hint.contains("IS COMMITTED"), "got: {hint}");
    assert!(hint.contains("new signer is authoritative"), "got: {hint}");
    assert!(hint.contains("must be signed by it"), "got: {hint}");
    assert!(!hint.contains("is live"), "got: {hint}");
    assert!(hint.contains("KBS policy publication"), "got: {hint}");
    assert!(hint.contains("pending"), "got: {hint}");
    assert!(hint.contains("next deploy"), "got: {hint}");
    assert!(hint.contains("next CAP restart"), "got: {hint}");
    assert!(hint.contains("no action is needed"), "got: {hint}");
    assert!(hint.contains("NEW rotation"), "got: {hint}");
    assert!(hint.contains("fresh confirmation token"), "got: {hint}");
    assert!(hint.contains("replaces the current signer"), "got: {hint}");
    assert!(
        hint.contains("does not only retry publication"),
        "got: {hint}"
    );
    assert!(!hint.contains("safe to re-run"), "got: {hint}");
    assert!(!hint.contains("still settling"), "got: {hint}");

    // A cause-less deferral (an older server that does not stamp the
    // cause) keeps the committed wording: the publication checkpoint case
    // is the deferral this contract was designed around.
    let causeless = signer_deferred_hint_for(None);
    assert_eq!(causeless, signer_deferred_hint());

    // The preflight rejection carries the same deferred 409 but releases
    // the lease as known-not-applied: NOTHING was committed, and the
    // committed wording would be a lie (review follow-up on PR #437).
    let rejected = signer_deferred_hint_for(Some("kbs_publication_not_configured"));
    assert!(rejected.contains("NOT applied"), "got: {rejected}");
    assert!(rejected.contains("not configured"), "got: {rejected}");
    assert!(rejected.contains("previous signer"), "got: {rejected}");
    assert!(
        rejected.contains("no confirmation token was consumed"),
        "got: {rejected}"
    );
    assert!(!rejected.contains("COMMITTED"), "got: {rejected}");
}

#[test]
fn deferred_cause_of_reads_the_in_band_cause_from_the_composed_message() {
    let with_cause = ApiError::Api {
        status: 409,
        code: Some("idempotency_request_in_progress".to_string()),
        message: "idempotency_request_in_progress (cause: kbs_publication_not_configured) (retry after ~5s)".to_string(),
        idempotency_disposition: Some("deferred".to_string()),
    };
    assert_eq!(
        deferred_cause_of(&with_cause),
        Some("kbs_publication_not_configured")
    );

    let without_cause = ApiError::Api {
        status: 409,
        code: Some("idempotency_request_in_progress".to_string()),
        message: "idempotency_request_in_progress (retry after ~5s)".to_string(),
        idempotency_disposition: Some("deferred".to_string()),
    };
    assert_eq!(deferred_cause_of(&without_cause), None);
    assert_eq!(deferred_cause_of(&ApiError::NotAuthenticated), None);
}

#[test]
fn destroy_removes_the_template_deploy_resume_file_for_that_name() {
    let dir = tempfile::tempdir().unwrap();
    let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
    let cli_config = config::CliConfig {
        api_url: "https://api.example".to_string(),
        org: Some("beta".to_string()),
        org_id: Some("org-1".to_string()),
    };
    let creds = config::Credentials {
        active_org_id: Some("org-1".to_string()),
        active_org_name: Some("acme".to_string()),
        ..config::Credentials::default()
    };
    let origin = "https://api.example/v1";
    let other = "https://api.example/v2";
    let scope = enclava_cli::template_deploy_retry::template_deploy_scope(
        creds.active_org_id.as_deref(),
        cli_config.org_id.as_deref(),
        creds.active_org_name.as_deref(),
        cli_config.org.as_deref(),
        origin,
    );
    let other_scope = enclava_cli::template_deploy_retry::template_deploy_scope(
        creds.active_org_id.as_deref(),
        cli_config.org_id.as_deref(),
        creds.active_org_name.as_deref(),
        cli_config.org.as_deref(),
        other,
    );
    let request = CreateTemplateInstanceRequest {
        template_slug: "debian-ssh-frp".to_string(),
        instance_name: "shell".to_string(),
        config: serde_json::json!({}),
        bootstrap_pubkey_hash: None,
        customer_descriptor_blob: Some("descriptor-a".to_string()),
        org_keyring_blob: Some("keyring-a".to_string()),
        signed_policy_artifact: Some("policy-a".to_string()),
        customer_config_roll_hold_seconds: Some(600),
    };
    enclava_cli::template_deploy_retry::save_template_deploy_attempt(
        &paths,
        &scope,
        "app-uuid",
        "deploy-1",
        &request,
        &enclava_cli::template_deploy_retry::NewTemplateDeployAttempt {
            org_id: None,
            deploy_high_water: None,
            custom_domain: None,
            unlock_mode: "password".to_string(),
            paas_managed_config_keys: Vec::new(),
            customer_config_keys: Vec::new(),
            log_key_id: None,
            log_private_key_file: None,
            signed_log_key_id: None,
        },
    )
    .unwrap();
    enclava_cli::template_deploy_retry::save_template_deploy_attempt(
        &paths,
        &other_scope,
        "app-uuid",
        "deploy-1",
        &request,
        &enclava_cli::template_deploy_retry::NewTemplateDeployAttempt {
            org_id: None,
            deploy_high_water: None,
            custom_domain: None,
            unlock_mode: "password".to_string(),
            paas_managed_config_keys: Vec::new(),
            customer_config_keys: Vec::new(),
            log_key_id: None,
            log_private_key_file: None,
            signed_log_key_id: None,
        },
    )
    .unwrap();
    forget_destroyed_app_template_deploy(&paths, &scope, "shell").unwrap();
    assert!(matches!(
        enclava_cli::template_deploy_retry::load_template_deploy_attempt(&paths, &scope, "shell"),
        enclava_cli::template_deploy_retry::LoadedTemplateDeployAttempt::Absent
    ));
    assert!(
        matches!(
            enclava_cli::template_deploy_retry::load_template_deploy_attempt(
                &paths,
                &other_scope,
                "shell"
            ),
            enclava_cli::template_deploy_retry::LoadedTemplateDeployAttempt::Ready(_)
        ),
        "destroying against one API base path must not clear another path's resume file"
    );
    // A second destroy of an already-cleared name is not an error.
    forget_destroyed_app_template_deploy(&paths, &scope, "shell").unwrap();
    enclava_cli::template_deploy_retry::save_template_deploy_attempt(
        &paths,
        &scope,
        "app-uuid",
        "deploy-1",
        &request,
        &enclava_cli::template_deploy_retry::NewTemplateDeployAttempt {
            org_id: None,
            deploy_high_water: None,
            custom_domain: None,
            unlock_mode: "password".to_string(),
            paas_managed_config_keys: Vec::new(),
            customer_config_keys: Vec::new(),
            log_key_id: None,
            log_private_key_file: None,
            signed_log_key_id: None,
        },
    )
    .unwrap();
    forget_destroyed_app_template_deploy(&paths, &scope, "Shell").unwrap();
    assert!(
        matches!(
            enclava_cli::template_deploy_retry::load_template_deploy_attempt(
                &paths, &scope, "shell"
            ),
            enclava_cli::template_deploy_retry::LoadedTemplateDeployAttempt::Absent
        ),
        "destroy sends the slug PaaS and template deploy use, so Shell must clear shell's resume file"
    );
    assert_eq!(template_resume_instance_name("Shell"), "shell");
    assert_eq!(template_resume_instance_name(" shell "), "shell");
    assert_eq!(
        template_resume_instance_name("Not A Slug"),
        "Not A Slug",
        "a name template deploy would reject must not be rewritten onto another app's file"
    );
}

/// cap#487: `enclava destroy` removes the current org's local deploy-binding
/// record once the platform confirmed the destroy — the 200 arm and the
/// already-gone 404 arm — and only then: a platform-refused destroy leaves
/// the record exactly as it was, so a record can never outlive the app it
/// bound and keep refusing a same-name app of another org (cap#465's org
/// gate) from this machine.
#[tokio::test]
async fn destroy_removes_the_orgs_deploy_binding_record_after_a_confirmed_destroy() {
    use crate::commands::deploy_binding::{
        advance_deploy_high_water, enforce_org_binding, record_org_binding,
    };
    use std::sync::atomic::{AtomicU8, Ordering};

    let org_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    // 0 = the platform refuses the delete (500); 1 = confirmed (200);
    // 2 = already gone (404).
    let mode = std::sync::Arc::new(AtomicU8::new(0));
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let stub_mode = mode.clone();
    let address = spawn_json_api_stub(requests.clone(), move |path| match path {
        "/users/me" => (
            200,
            serde_json::json!({
                "user_id": user_id.to_string(),
                "display_name": "tester",
                "active_org": {
                    "id": org_id.to_string(),
                    "name": "org-a",
                    "display_name": null,
                    "role": "owner",
                    "is_personal": false,
                },
                "orgs": [],
            }),
        ),
        "/apps/demo" => match stub_mode.load(Ordering::SeqCst) {
            0 => (
                500,
                serde_json::json!({"error": "deletion stalled after the delete request ended"}),
            ),
            1 => (200, serde_json::json!({})),
            _ => (404, serde_json::json!({})),
        },
        _ => (404, serde_json::json!({})),
    })
    .await;
    let _env = isolated_state_env(&format!("http://{address}"), false);
    let paths = CliPaths::resolve().unwrap();
    record_org_binding(&paths, &org_id, "demo").unwrap();
    let high_water = enclava_cli::descriptor::DeployHighWater {
        deploy_id: Uuid::new_v4().to_string(),
        created_at: chrono::Utc::now(),
    };
    advance_deploy_high_water(&paths, &org_id, "demo", &high_water).unwrap();
    let record_path = paths
        .root
        .join("state")
        .join(org_id.to_string())
        .join("apps")
        .join("demo.json");
    assert!(record_path.exists(), "the record must start present");

    // A destroy the platform refused: the command fails and the record —
    // mark and all — is left untouched, because nothing was destroyed.
    destroy(DestroyArgs {
        app: Some("demo".to_string()),
        force: true,
        abandon_teardown: false,
    })
    .await
    .expect_err("the platform refused this destroy");
    assert_eq!(
        enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
        Some(high_water),
        "a refused destroy must not remove the deploy record"
    );
    assert!(record_path.exists());

    // A confirmed destroy: the record is REMOVED (no tombstone, no
    // mark-only clear — the whole file is gone).
    mode.store(1, Ordering::SeqCst);
    destroy(DestroyArgs {
        app: Some("demo".to_string()),
        force: true,
        abandon_teardown: false,
    })
    .await
    .expect("the platform destroyed the app");
    assert_eq!(
        enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
        None,
        "a confirmed destroy must remove the deploy record"
    );
    assert!(
        !record_path.exists(),
        "the record file itself must be gone, not emptied or rewritten"
    );

    // An already-gone destroy (a dashboard or API-side destroy answering
    // 404) is a confirmed destroy for this purpose: the 404 arm must drop
    // a record that re-appeared, exactly like it drops the resume file.
    record_org_binding(&paths, &org_id, "demo").unwrap();
    assert!(record_path.exists());
    mode.store(2, Ordering::SeqCst);
    destroy(DestroyArgs {
        app: Some("demo".to_string()),
        force: true,
        abandon_teardown: false,
    })
    .await
    .expect_err("a 404 destroy surfaces the not-found error");
    assert!(
        !record_path.exists(),
        "an already-gone destroy must remove the deploy record too"
    );
}

/// cap#489 round 2 (tom-h's ruling on the round-1 review finding
/// 4814634977): the foreign-org scan must not read a record the ruling
/// says it must not. Under a matching `--org` with a valid own record the
/// own record governs BEFORE any scan — a damaged foreign record cannot
/// block a confirmed unlock, exactly like main; without the flag (or
/// without an own record) the scan still runs and a damaged record still
/// refuses naming the file, so the #485 never-quietly-absent discipline
/// stands there.
#[test]
fn an_org_selected_unlock_reads_the_own_record_before_the_foreign_scan() {
    use crate::commands::deploy_binding::{
        advance_deploy_high_water, enforce_org_binding, record_org_binding,
    };

    let _env = isolated_state_env("http://127.0.0.1:1", false);
    let paths = CliPaths::resolve().unwrap();
    let org = Uuid::new_v4();
    let foreign_org = Uuid::new_v4();
    record_org_binding(&paths, &org, "demo").unwrap();
    let high_water = enclava_cli::descriptor::DeployHighWater {
        deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
        created_at: chrono::Utc::now(),
    };
    advance_deploy_high_water(&paths, &org, "demo", &high_water).unwrap();

    let foreign_path = paths
        .root
        .join("state")
        .join(foreign_org.to_string())
        .join("apps")
        .join("demo.json");
    std::fs::create_dir_all(foreign_path.parent().unwrap()).unwrap();

    // (a) Own record valid + a DAMAGED foreign record + --org: the own
    // record governs, the scan never reads the damaged file — Ok with the
    // own high-water, no error.
    std::fs::write(&foreign_path, "{ not json").unwrap();
    assert_eq!(
        enforce_org_binding(&paths, "demo", &org, true).unwrap(),
        Some(high_water.clone()),
        "(a) a confirmed unlock must not read a damaged foreign record at all"
    );

    // (b) Own record valid + the damaged foreign record + NO flag: the
    // ambiguity scan runs, reads it, and refuses naming the file (the
    // never-quietly-absent discipline is unchanged).
    let refusal = enforce_org_binding(&paths, "demo", &org, false)
        .expect_err("(b) the no-flag scan must still read and refuse the damaged record");
    assert!(
        refusal.contains(&foreign_path.display().to_string()) && refusal.contains("damaged"),
        "(b) the refusal names the damaged file: {refusal}"
    );

    // (c) Own record ABSENT + a damaged foreign record + --org: the scan
    // still runs (there is no own record to govern), and the damaged
    // record refuses naming the file. A second app name keeps demo's own
    // record out of the case.
    let moved_damaged = paths
        .root
        .join("state")
        .join(foreign_org.to_string())
        .join("apps")
        .join("moved.json");
    std::fs::write(&moved_damaged, "{ not json").unwrap();
    let refusal = enforce_org_binding(&paths, "moved", &org, true)
        .expect_err("(c) with no own record the scan runs even under --org");
    assert!(
        refusal.contains(&moved_damaged.display().to_string()),
        "(c) the refusal names the damaged file: {refusal}"
    );

    // (d) Own record valid + a VALID foreign record + --org: Ok with the
    // own high-water (the ambiguity is resolved by the flag, so the other
    // org's record does not refuse). The damaged foreign file from (a) is
    // replaced by a valid record first.
    std::fs::remove_file(&foreign_path).unwrap();
    record_org_binding(&paths, &foreign_org, "demo").unwrap();
    assert_eq!(
        enforce_org_binding(&paths, "demo", &org, true).unwrap(),
        Some(high_water),
        "(d) a confirmed two-org machine keeps the own record's high-water"
    );
    // And without the flag the ambiguity refusal still stands on this
    // machine (round 1's behavior, unchanged).
    assert!(
        enforce_org_binding(&paths, "demo", &org, false).is_err(),
        "round 1's ambiguity refusal is unchanged without the flag"
    );
}

#[test]
fn deploy_accepts_storage_password_file_flag() {
    use clap::Parser as _;

    let cli = crate::commands::Cli::try_parse_from([
        "enclava",
        "deploy",
        "--image",
        "ghcr.io/acme/demo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "--storage-password-file",
        "/tmp/enclava-password",
    ])
    .expect("deploy should accept storage password file");

    let crate::commands::Command::Deploy(args) = cli.command else {
        panic!("expected deploy command");
    };
    assert_eq!(
        args.storage_password_file.as_deref(),
        Some(std::path::Path::new("/tmp/enclava-password"))
    );
}

#[test]
fn deployment_failure_message_includes_api_error_code_detail() {
    let deployment = DeploymentEntry {
        id: "deploy-123".to_string(),
        status: "failed".to_string(),
        image_digest: None,
        // Bounded classification codes now cross the CAP projection
        // allowlist verbatim (#18): a KBS signed-policy budget rejection
        // surfaces as its own code, not opaque plaintext.
        error_message: Some("signed_policy_budget_exceeded".to_string()),
        template_slug: None,
        template_version: None,
        template_expected: Default::default(),
        created_at: "2026-07-03T15:48:25Z".to_string(),
        completed_at: None,
        reconciled_status: None,
    };

    assert_eq!(
        template_deployment_failure_message(&deployment, "deploy-123"),
        "deployment deploy-123 failed: signed_policy_budget_exceeded"
    );
}

#[test]
fn deployment_failure_message_names_the_engine_contract_for_render_mismatch() {
    // #377/#392: the durable apply job catches a signed-vs-rendered
    // cc_init_data hash skew pre-claim and publishes the bare
    // `signed_artifact_mismatch` code (the projection redacts anything
    // else); the failure text must carry the skew family and the remedy.
    let deployment = DeploymentEntry {
        id: "deploy-123".to_string(),
        status: "failed".to_string(),
        image_digest: None,
        reconciled_status: None,
        error_message: Some("signed_artifact_mismatch".to_string()),
        template_slug: None,
        template_version: None,
        template_expected: Default::default(),
        created_at: "2026-07-03T15:48:25Z".to_string(),
        completed_at: None,
    };

    let message = template_deployment_failure_message(&deployment, "deploy-123");
    assert!(
        message.starts_with("deployment deploy-123 failed: signed_artifact_mismatch"),
        "{message}"
    );
    assert!(message.contains("cc_init_data contract"), "{message}");
    assert!(
        message.contains("upgrade this CLI from a trusted source"),
        "{message}"
    );
    assert!(
        message.contains("wait for the platform rollout"),
        "{message}"
    );

    // Unknown strings still render unchanged — the remedy is keyed on the
    // exact code, never on free-form text.
    let other = DeploymentEntry {
        error_message: Some("kbs_policy_error".to_string()),
        ..deployment
    };
    assert_eq!(
        template_deployment_failure_message(&other, "deploy-123"),
        "deployment deploy-123 failed: kbs_policy_error"
    );
}

#[test]
fn wait_attempt_budget_is_finite_and_bounded_by_the_wait() {
    // Far deadline: the per-attempt budget is finite (so a stalled attempt is
    // cut and the loop retries) and comfortably long (so slow-but-valid
    // responses are observed).
    let far = std::time::Instant::now() + std::time::Duration::from_secs(600);
    assert_eq!(wait_attempt_budget(far), WAIT_ATTEMPT_BUDGET);
    assert_eq!(WAIT_ATTEMPT_BUDGET, std::time::Duration::from_secs(60));
    // Nearly exhausted wait: only the remaining time may be used.
    let nearly_exhausted = std::time::Instant::now() + std::time::Duration::from_millis(300);
    let budget = wait_attempt_budget(nearly_exhausted);
    assert!(budget > std::time::Duration::ZERO);
    assert!(budget <= std::time::Duration::from_millis(300));
    // Exhausted wait: no request may start at all.
    assert!(wait_attempt_budget(std::time::Instant::now()).is_zero());
    let past = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .unwrap_or_else(std::time::Instant::now);
    assert!(wait_attempt_budget(past).is_zero());
}

fn deploy_observation(
    state: &str,
    reason: Option<&str>,
    deployment_id: Option<&str>,
    drifted: bool,
) -> AppStatusObservation {
    AppStatusObservation {
        state: state.to_string(),
        reason: reason.map(str::to_string),
        observed_at: None,
        last_reconciliation_attempted_at: None,
        last_successful_reconciled_at: None,
        deployment_id: deployment_id.map(str::to_string),
        status: None,
        drifted,
    }
}

#[test]
fn deploy_runtime_direct_tee_fallback_accepts_matching_partial_observation() {
    let expected_deployment_id = "22222222-2222-2222-2222-222222222222";
    for reason in [
        "tee_unavailable",
        "tee_malformed",
        "tee_evidence_incomplete",
    ] {
        let observation =
            deploy_observation("partial", Some(reason), Some(expected_deployment_id), false);

        assert!(observation_allows_direct_tee_fallback(
            Some(&observation),
            expected_deployment_id
        ));
        assert!(!observation_is_fresh_for_deployment(
            Some(&observation),
            expected_deployment_id
        ));
    }
}

#[test]
fn deploy_runtime_direct_tee_fallback_rejects_pod_gaps_wrong_or_drifted_deployment() {
    let expected_deployment_id = "22222222-2222-2222-2222-222222222222";
    let wrong = deploy_observation(
        "partial",
        Some("tee_unavailable"),
        Some("33333333-3333-3333-3333-333333333333"),
        false,
    );
    let drifted = deploy_observation(
        "partial",
        Some("tee_unavailable"),
        Some(expected_deployment_id),
        true,
    );

    assert!(!observation_allows_direct_tee_fallback(
        Some(&wrong),
        expected_deployment_id
    ));
    assert!(!observation_allows_direct_tee_fallback(
        Some(&drifted),
        expected_deployment_id
    ));

    for reason in [
        None,
        Some("pod_evidence_incomplete"),
        Some("evidence_mismatch"),
        Some("not_observed"),
    ] {
        let observation =
            deploy_observation("partial", reason, Some(expected_deployment_id), false);
        assert!(
            !observation_allows_direct_tee_fallback(Some(&observation), expected_deployment_id),
            "partial observation reason {reason:?} must retain the pod-evidence fence"
        );
    }
}

#[test]
fn deploy_config_retries_only_locked_tee_responses() {
    assert!(should_retry_deploy_config(&TeeError::Tee {
        status: 423,
        message: "init_not_ready".to_string()
    }));
    assert!(!should_retry_deploy_config(&TeeError::Tee {
        status: 401,
        message: "unauthorized".to_string()
    }));
}

#[test]
fn direct_tee_status_prefers_current_unlock_state() {
    let status = serde_json::json!({
        "state": "unlocked",
        "unlock_state": "error",
        "ownership_state": "locked"
    });

    assert_eq!(tee_unlock_state(&status), "error");
}

#[test]
fn direct_tee_status_accepts_matching_or_omitted_supplemental_fields() {
    for status in [
        serde_json::json!({
            "unlock_state": "unlocked",
            "pod_status": "Running",
            "tee_status": "READY",
            "storage_status": "Unlocked"
        }),
        serde_json::json!({
            "state": "locked",
            "tee_status": "ready",
            "storage_status": "locked"
        }),
        serde_json::json!({"state": "unlocked"}),
        serde_json::json!({
            "state": "unlocked",
            "tee_status": null,
            "storage_status": null
        }),
    ] {
        assert!(tee_supplemental_fields_are_consistent(&status), "{status}");
    }
}

#[test]
fn direct_tee_status_rejects_errors_mismatches_and_malformed_fields() {
    for status in [
        serde_json::json!({"state": "unlocked", "tee_status": "error"}),
        serde_json::json!({"state": "unlocked", "storage_status": "error"}),
        serde_json::json!({"state": "locked", "storage_status": "unlocked"}),
        serde_json::json!({"state": "unlocked", "pod_status": "Pending"}),
        serde_json::json!({"state": "unlocked", "pod_status": 1}),
        serde_json::json!({"state": "unlocked", "tee_status": 1}),
        serde_json::json!({"state": "unlocked", "storage_status": ["unlocked"]}),
    ] {
        assert!(!tee_supplemental_fields_are_consistent(&status), "{status}");
    }
}

#[test]
fn log_output_sanitizer_removes_terminal_control_sequences() {
    let raw = "ok \u{1b}[31mred\u{1b}[0m \u{1b}]0;title\u{7} done\r";
    let sanitized = super::sanitize_log_output(raw);

    assert_eq!(sanitized, "ok red  done?");
    assert!(!sanitized.contains('\u{1b}'));
}

#[tokio::test]
async fn followed_log_lines_are_bounded_without_consuming_the_next_frame() {
    let limit = enclava_cli::api_client::MAX_API_RESPONSE_BODY_BYTES;
    let mut input = vec![b'x'; limit - 1];
    input.extend_from_slice(b"\nnext\n");
    let mut reader = tokio::io::BufReader::new(input.as_slice());
    let mut line = String::new();
    assert_eq!(
        super::read_bounded_log_line(&mut reader, &mut line)
            .await
            .unwrap(),
        limit
    );
    assert_eq!(
        super::read_bounded_log_line(&mut reader, &mut line)
            .await
            .unwrap(),
        5
    );
    assert_eq!(line, "next\n");
    assert_eq!(
        super::read_bounded_log_line(&mut reader, &mut line)
            .await
            .unwrap(),
        0
    );

    let oversized = vec![b'x'; limit + 1];
    let mut reader = tokio::io::BufReader::new(oversized.as_slice());
    let error = super::read_bounded_log_line(&mut reader, &mut line)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<enclava_cli::api_client::ApiError>(),
        Some(enclava_cli::api_client::ApiError::ResponseTooLarge(size)) if *size == limit
    ));
}

/// A raw log-stream stub for cap#483: one fixed NDJSON body served with the
/// `x-enclava-log-format` header the CLI's encrypted-logs check reads. The
/// body is written in small chunks so the follow path's line reader sees
/// lines arrive as a stream, the way the relay delivers them.
async fn spawn_log_stream_stub(body: Vec<u8>) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nx-enclava-log-format: encrypted-jsonl\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            for piece in body.chunks(48) {
                let _ = stream.write_all(piece).await;
            }
            let _ = stream.shutdown().await;
        }
    });
    address
}

/// The cap#483 fixture: one real encrypted frame line + its private key.
async fn log_frame_line_and_key() -> (String, String) {
    use enclava_common::log_encryption::{
        LogFrameContext, encrypt_log_frame, generate_log_keypair, validate_public_key,
    };
    let keypair = generate_log_keypair().expect("log keypair entropy");
    let recipient = validate_public_key(
        "logs-selected",
        &keypair.public_key_base64url,
        &keypair.public_key_sha256,
    )
    .unwrap();
    let context = LogFrameContext {
        org_id: "org-123".to_string(),
        app_name: "secure-app".to_string(),
        deployment_id: "deploy-123".to_string(),
    };
    let frame = encrypt_log_frame(
        &recipient,
        &context,
        1,
        "stderr",
        "app",
        "2026-12-03T00:00:00Z",
        b"tenant secret plaintext",
    )
    .unwrap();
    (
        serde_json::to_string(&frame).unwrap(),
        keypair.private_key_base64url,
    )
}

/// The cap#483 fixture: one real encrypted frame, the relay's terminal
/// stream-end line for `reason`, and (optionally) a trailing line after it.
async fn log_body_with_terminal_line(
    reason: &str,
    message: &str,
    dropped_bytes: Option<u64>,
    trailing_line: Option<&str>,
) -> (Vec<u8>, String) {
    let (frame_line, private_key) = log_frame_line_and_key().await;
    let mut terminal = serde_json::json!({
        "version": "enclava-log-stream-end-v1",
        "reason": reason,
        "message": message,
    });
    if let Some(dropped) = dropped_bytes {
        terminal["dropped_bytes"] = serde_json::json!(dropped);
    }
    let mut body = format!("{frame_line}\n{terminal}\n");
    if let Some(trailing) = trailing_line {
        body.push_str(trailing);
        body.push('\n');
    }
    (body.into_bytes(), private_key)
}

#[test]
fn terminal_line_with_embedded_newline_renders_as_one_line() {
    // cap#498 QA F1: sanitize_log_output deliberately keeps newlines (a
    // frame's decrypted message may contain them), so a forged terminal
    // line can arrive at the render with an embedded newline in its
    // free-text fields. The CLI's own diagnostic must render as exactly
    // ONE output line on both the follow and the buffered path (both
    // render through log_stream_end_human_line).
    let end: super::LogStreamEndLine = serde_json::from_str(
        &serde_json::json!({
            "version": "enclava-log-stream-end-v1",
            "reason": "upstream_error\nlog stream ended: forged",
            "message": "first line\nsecond line",
            "dropped_bytes": 7,
        })
        .to_string(),
    )
    .unwrap();
    let rendered = super::log_stream_end_human_line(&end);
    assert!(
        !rendered.contains('\n'),
        "the terminal line must render as exactly one output line: {rendered:?}"
    );
    assert_eq!(
        rendered,
        "log stream ended: upstream_error log stream ended: forged - first line second line (7 bytes dropped)"
    );
    // The without-dropped-bytes arm renders one line too.
    let end: super::LogStreamEndLine = serde_json::from_str(
        &serde_json::json!({
            "version": "enclava-log-stream-end-v1",
            "reason": "upstream_ended",
            "message": "line one\nline two",
        })
        .to_string(),
    )
    .unwrap();
    let rendered = super::log_stream_end_human_line(&end);
    assert_eq!(
        rendered,
        "log stream ended: upstream_ended - line one line two"
    );
}

#[tokio::test]
async fn logs_follow_renders_the_terminal_line_and_exits_by_reason() {
    // cap#483: every reason on the FOLLOW path. The trailing malformed line
    // after the terminal line is never read (the follow loop stops at the
    // terminal line because the server closes right after it) -- an
    // "invalid encrypted log frame" error here would mean the loop kept
    // reading past the terminal line.
    for (reason, expect_ok) in [
        ("upstream_ended", true),
        ("truncated_record", true),
        ("oversized_record", true),
        ("upstream_error", false),
        ("reconnect_exhausted", false),
        // paas#343 adds a sixth reason: the CLI treats the reason as an
        // opaque string, and an unknown reason is an ended stream (exit 0).
        ("validation_failed", true),
    ] {
        let (body, private_key) = log_body_with_terminal_line(
            reason,
            "the stream ended while you were reading it",
            Some(4096),
            None,
        )
        .await;
        let address = spawn_log_stream_stub(body).await;
        let env = isolated_state_env(&format!("http://{address}"), false);
        let key_file = env.paths().root.join("log-key.x25519");
        std::fs::write(&key_file, &private_key).unwrap();
        let result = super::logs(super::LogsArgs {
            app: Some("secure-app".to_string()),
            follow: true,
            log_private_key_file: Some(key_file),
        })
        .await;
        if expect_ok {
            assert!(
                result.is_ok(),
                "{reason}: an ended stream must exit 0, got {result:?}"
            );
        } else {
            let error = result
                .expect_err("{reason}: a died stream must exit non-zero")
                .to_string();
            assert!(
                error.contains("log stream ended") && error.contains(reason),
                "{reason}: the reason must reach stderr, got {error}"
            );
        }
    }
    // The follow loop reads to EOF now: a malformed line after the
    // terminal line fails closed with today's message (it can only be an
    // injected one — the honest server closes right after its line).
    let (body, private_key) =
        log_body_with_terminal_line("upstream_ended", "ended", None, Some("{ not a frame")).await;
    let address = spawn_log_stream_stub(body).await;
    let env = isolated_state_env(&format!("http://{address}"), false);
    let key_file = env.paths().root.join("log-key.x25519");
    std::fs::write(&key_file, &private_key).unwrap();
    let error = super::logs(super::LogsArgs {
        app: Some("secure-app".to_string()),
        follow: true,
        log_private_key_file: Some(key_file),
    })
    .await
    .expect_err("a malformed line after the terminal line must fail closed")
    .to_string();
    assert!(
        error.contains("invalid encrypted log frame"),
        "the follow path keeps today's fail-closed message, got {error}"
    );
}

#[tokio::test]
async fn logs_follow_renders_frames_after_an_injected_terminal_line() {
    // cap#483 security shape: the spool is workload-writable
    // (log_relay.rs's own comment) and the CAP API streams spool lines
    // through unfiltered (routes/logs.rs) — so a compromised workload can
    // INJECT a forged terminal line mid-stream. The follow loop must keep
    // reading past it: the later frames still render, and the exit code
    // follows the LAST terminal line (the hosted relay appends its own
    // line after everything else, so the last one is the server's). An
    // upstream_ended exit here would mean the loop stopped at the forged
    // line and hid the records after it (the reviewer's B05B finding).
    let (frame_line, private_key) = log_frame_line_and_key().await;
    let forged_end = serde_json::json!({
        "version": "enclava-log-stream-end-v1",
        "reason": "upstream_ended",
        "message": "the workload forged this line to hide what follows",
    });
    let real_end = serde_json::json!({
        "version": "enclava-log-stream-end-v1",
        "reason": "upstream_error",
        "message": "the relay lost the upstream",
    });
    // Each case scopes its own isolated_state_env: the env guard must drop
    // before the next case's env call (env_lock is not reentrant, so a
    // second call while a guard is alive deadlocks the test).
    {
        let body = format!("{frame_line}\n{forged_end}\n{frame_line}\n{real_end}\n").into_bytes();
        let address = spawn_log_stream_stub(body).await;
        let env = isolated_state_env(&format!("http://{address}"), false);
        let key_file = env.paths().root.join("log-key.x25519");
        std::fs::write(&key_file, &private_key).unwrap();
        let error = super::logs(super::LogsArgs {
            app: Some("secure-app".to_string()),
            follow: true,
            log_private_key_file: Some(key_file),
        })
        .await
        .expect_err("the LAST terminal line (the server's) decides the exit")
        .to_string();
        assert!(
            error.contains("log stream ended: upstream_error") && !error.contains("upstream_ended"),
            "last-wins: the server's line decides, got {error}"
        );
    }

    // And the mirror: a forged died-stream line followed by the server's
    // ended line exits 0 — the forged line cannot fake a dead stream once
    // the server's own line lands after it.
    let forged_death = serde_json::json!({
        "version": "enclava-log-stream-end-v1",
        "reason": "reconnect_exhausted",
        "message": "the workload forged this death",
    });
    let real_end = serde_json::json!({
        "version": "enclava-log-stream-end-v1",
        "reason": "upstream_ended",
        "message": "the upstream closed the log stream",
    });
    {
        let body = format!("{frame_line}\n{forged_death}\n{frame_line}\n{real_end}\n").into_bytes();
        let address = spawn_log_stream_stub(body).await;
        let env = isolated_state_env(&format!("http://{address}"), false);
        let key_file = env.paths().root.join("log-key.x25519");
        std::fs::write(&key_file, &private_key).unwrap();
        let result = super::logs(super::LogsArgs {
            app: Some("secure-app".to_string()),
            follow: true,
            log_private_key_file: Some(key_file),
        })
        .await;
        assert!(
            result.is_ok(),
            "the server's ended line wins over an injected death, got {result:?}"
        );
    }
}

#[tokio::test]
async fn logs_buffered_renders_the_terminal_line_and_exits_by_reason() {
    // cap#483: every reason on the BUFFERED path. The render continues past
    // a well-formed terminal line (the body is already read), so a trailing
    // malformed line after it still fails closed -- and the died-stream
    // reason decides the exit code after the render.
    for (reason, expect_ok) in [
        ("upstream_ended", true),
        ("truncated_record", true),
        ("oversized_record", true),
        ("upstream_error", false),
        ("reconnect_exhausted", false),
        ("validation_failed", true),
    ] {
        let (body, private_key) =
            log_body_with_terminal_line(reason, "the stream ended", None, None).await;
        let address = spawn_log_stream_stub(body).await;
        let env = isolated_state_env(&format!("http://{address}"), false);
        let key_file = env.paths().root.join("log-key.x25519");
        std::fs::write(&key_file, &private_key).unwrap();
        let result = super::logs(super::LogsArgs {
            app: Some("secure-app".to_string()),
            follow: false,
            log_private_key_file: Some(key_file),
        })
        .await;
        if expect_ok {
            assert!(
                result.is_ok(),
                "{reason}: an ended stream must exit 0, got {result:?}"
            );
        } else {
            let error = result
                .expect_err("{reason}: a died stream must exit non-zero")
                .to_string();
            assert!(
                error.contains("log stream ended") && error.contains(reason),
                "{reason}: the reason must reach stderr, got {error}"
            );
        }
    }
    // The buffered path CONTINUES past the terminal line: a malformed line
    // after it fails closed with today's message.
    let (body, private_key) = log_body_with_terminal_line(
        "upstream_ended",
        "the stream ended",
        None,
        Some("{ not a frame"),
    )
    .await;
    let address = spawn_log_stream_stub(body).await;
    let env = isolated_state_env(&format!("http://{address}"), false);
    let key_file = env.paths().root.join("log-key.x25519");
    std::fs::write(&key_file, &private_key).unwrap();
    let error = super::logs(super::LogsArgs {
        app: Some("secure-app".to_string()),
        follow: false,
        log_private_key_file: Some(key_file),
    })
    .await
    .expect_err("a malformed line after the terminal line must fail closed")
    .to_string();
    assert!(
        error.contains("invalid encrypted log frame"),
        "the buffered path keeps today's fail-closed message, got {error}"
    );
}

#[test]
fn log_stream_end_line_renders_one_human_line_and_discriminates_by_envelope() {
    // cap#483, the render contract: the envelope `version` slot
    // discriminates the terminal line from a frame BEFORE any frame
    // deserialisation; the human line is `log stream ended: <reason> -
    // <message>` plus the dropped byte count when present; the reason is
    // an opaque string.
    let end = r#"{"version":"enclava-log-stream-end-v1","reason":"upstream_ended","message":"the upstream closed the log stream"}"#;
    let line = super::decrypted_log_line("any", end).unwrap();
    match line {
        super::DecryptedLogLine::StreamEnd(end) => {
            assert_eq!(
                super::log_stream_end_human_line(&end),
                "log stream ended: upstream_ended - the upstream closed the log stream"
            );
        }
        other => panic!("the envelope discriminates: {other:?}"),
    }
    let end_with_drop = r#"{"version":"enclava-log-stream-end-v1","reason":"truncated_record","message":"a record was cut","dropped_bytes":4096}"#;
    match super::decrypted_log_line("any", end_with_drop).unwrap() {
        super::DecryptedLogLine::StreamEnd(end) => {
            assert_eq!(
                super::log_stream_end_human_line(&end),
                "log stream ended: truncated_record - a record was cut (4096 bytes dropped)"
            );
        }
        other => panic!("the envelope discriminates: {other:?}"),
    }
    // A frame envelope stays a frame (the peek does not swallow it).
    let frame_envelope = r#"{"version":"enclava-log-frame-v1","rest":"of the frame"}"#;
    match super::decrypted_log_line("any", frame_envelope) {
        Err(error) => assert!(
            error.to_string().contains("invalid encrypted log frame"),
            "a frame line keeps failing closed with today's message, got {error}"
        ),
        Ok(other) => panic!("a non-frame line must fail closed, got {other:?}"),
    }
    // The terminal line's free text is workload-influenced (the spool is
    // workload-writable and the CAP API streams spool lines unfiltered):
    // reason and message are sanitized at parse time, the frame path's
    // own discipline — no escapes, no control characters.
    let forged_escapes = r#"{"version":"enclava-log-stream-end-v1","reason":"upstream_ended\u001b[2J","message":"\u001b]0;evil\u0007 wiped your terminal"}"#;
    match super::decrypted_log_line("any", forged_escapes).unwrap() {
        super::DecryptedLogLine::StreamEnd(end) => {
            let human = super::log_stream_end_human_line(&end);
            assert!(
                !human.contains('\u{1b}') && !human.contains('\u{7}'),
                "escapes are stripped: {human:?}"
            );
            assert!(
                human.contains("upstream_ended") && human.contains("wiped your terminal"),
                "the sanitized text stays readable: {human:?}"
            );
        }
        other => panic!("the envelope discriminates: {other:?}"),
    }
    // A malformed terminal envelope (version matches, fields missing)
    // fails closed too -- never a silent clean end.
    let malformed_end = r#"{"version":"enclava-log-stream-end-v1"}"#;
    match super::decrypted_log_line("any", malformed_end) {
        Err(error) => assert!(
            error.to_string().contains("invalid log stream end line"),
            "a malformed terminal line fails closed naming it, got {error}"
        ),
        Ok(other) => panic!("a malformed terminal line must fail closed, got {other:?}"),
    }
    // The exit rule: ended reasons (and any future one) exit 0, the two
    // died-stream reasons exit non-zero with the reason.
    for reason in [
        "upstream_ended",
        "truncated_record",
        "oversized_record",
        "unknown_future",
    ] {
        assert!(
            super::stream_end_exit(reason).is_ok(),
            "{reason}: an ended stream exits 0"
        );
    }
    for reason in ["upstream_error", "reconnect_exhausted"] {
        let error = super::stream_end_exit(reason)
            .expect_err("a died stream exits non-zero")
            .to_string();
        assert_eq!(error, format!("log stream ended: {reason}"));
    }
}

#[test]
fn logs_command_decrypts_encrypted_frames_locally() {
    use enclava_common::log_encryption::{
        LogFrameContext, encrypt_log_frame, generate_log_keypair, validate_public_key,
    };

    let keypair = generate_log_keypair().expect("log keypair entropy");
    let recipient = validate_public_key(
        "logs-selected",
        &keypair.public_key_base64url,
        &keypair.public_key_sha256,
    )
    .unwrap();
    let context = LogFrameContext {
        org_id: "org-123".to_string(),
        app_name: "secure-app".to_string(),
        deployment_id: "deploy-123".to_string(),
    };
    let frame = encrypt_log_frame(
        &recipient,
        &context,
        1,
        "stderr",
        "app",
        "2026-07-05T00:00:00Z",
        b"tenant secret plaintext",
    )
    .unwrap();
    let line = serde_json::to_string(&frame).unwrap();

    let output = super::decrypted_log_frame_output(&keypair.private_key_base64url, &line)
        .unwrap()
        .unwrap();
    assert_eq!(
        super::decrypted_log_frame_output(&keypair.private_key_base64url, "\n").unwrap(),
        None
    );

    assert_eq!(
        output,
        "2026-07-05T00:00:00Z app stderr tenant secret plaintext"
    );
    assert!(!line.contains("tenant secret plaintext"));
}

#[test]
fn default_log_private_key_path_sanitizes_components() {
    let paths =
        enclava_cli::config::CliPaths::from_root(std::path::PathBuf::from("/tmp/enclava")).unwrap();

    let path = super::default_log_private_key_path(&paths, "../app/name", "logs/../../key");

    assert_eq!(
        path,
        std::path::PathBuf::from("/tmp/enclava/keys/logs/.._app_name-logs_.._.._key.x25519")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn generated_log_key_registration_keeps_private_material_local() {
    use base64::Engine as _;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let request_body = request.split("\r\n\r\n").nth(1).unwrap();
        let payload: serde_json::Value = serde_json::from_str(request_body).unwrap();
        let public_key = payload["public_key_base64url"].as_str().unwrap();
        let public_key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(public_key)
            .unwrap();
        let body = serde_json::json!({
            "key_id": "shell-logs",
            "algorithm": "x25519-hpke-v1",
            "public_key_base64url": public_key,
            "public_key_sha256": enclava_common::log_encryption::public_key_sha256(&public_key_bytes),
            "label": "Hosted template app shell",
            "status": "active",
            "active_for_app": true,
            "selected_at": "2026-07-14T00:00:00Z",
            "created_at": "2026-07-14T00:00:00Z",
            "revoked_at": null
        })
        .to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        request
    });

    let temp = tempfile::tempdir().unwrap();
    let paths = CliPaths::from_root(temp.path().join("cli")).unwrap();
    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let generated = generate_log_key_for_app(
        &api,
        &paths,
        "shell",
        "shell-logs",
        Some("Hosted template app shell".to_string()),
        None,
        true,
    )
    .await
    .unwrap();
    let private_key = std::fs::read_to_string(&generated.private_key_file).unwrap();
    let request = handle.join().unwrap();

    assert!(request.starts_with("POST /apps/shell/logs/keys "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert!(request.contains(r#""key_id":"shell-logs""#));
    assert!(request.contains(r#""activate_for_app":true"#));
    assert!(!request.contains(private_key.trim()));
    assert_eq!(
        std::fs::metadata(&generated.private_key_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn generated_log_key_retry_reuses_matching_registered_key() {
    use enclava_common::log_encryption::generate_log_keypair;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let keypair = generate_log_keypair().expect("log keypair entropy");
    let response_public_key = keypair.public_key_base64url.clone();
    let response_public_key_sha256 = keypair.public_key_sha256.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = serde_json::json!({
            "app_name": "shell",
            "active_key_id": "shell-logs",
            "keys": [{
                "key_id": "shell-logs",
                "algorithm": "x25519-hpke-v1",
                "public_key_base64url": response_public_key,
                "public_key_sha256": response_public_key_sha256,
                "label": "Hosted template app shell",
                "status": "active",
                "active_for_app": true,
                "selected_at": "2026-07-14T00:00:00Z",
                "created_at": "2026-07-14T00:00:00Z",
                "revoked_at": null
            }]
        })
        .to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let temp = tempfile::tempdir().unwrap();
    let paths = CliPaths::from_root(temp.path().join("cli")).unwrap();
    paths.ensure_dirs().unwrap();
    let private_key_file = temp.path().join("shell-logs.x25519");
    super::write_private_log_key(&private_key_file, &keypair.private_key_base64url).unwrap();
    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));

    let generated = generate_log_key_for_app(
        &api,
        &paths,
        "shell",
        "shell-logs",
        Some("Hosted template app shell".to_string()),
        Some(private_key_file.clone()),
        true,
    )
    .await
    .unwrap();
    let request = handle.join().unwrap();

    assert!(request.starts_with("GET /apps/shell/logs/keys "));
    assert_eq!(generated.key.key_id, "shell-logs");
    assert_eq!(generated.private_key_file, private_key_file);
    assert_eq!(
        std::fs::read_to_string(&private_key_file).unwrap().trim(),
        keypair.private_key_base64url
    );
}

#[tokio::test]
async fn generated_log_key_rejects_mismatched_registration_response() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = serde_json::json!({
            "key_id": "shell-logs",
            "algorithm": "x25519-hpke-v1",
            "public_key_base64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "public_key_sha256": "sha256:stale",
            "label": null,
            "status": "active",
            "active_for_app": true,
            "selected_at": "2026-07-15T00:00:00Z",
            "created_at": "2026-07-15T00:00:00Z",
            "revoked_at": null
        })
        .to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let temp = tempfile::tempdir().unwrap();
    let paths = CliPaths::from_root(temp.path().join("cli")).unwrap();
    let private_key_file = temp.path().join("shell-logs.x25519");
    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));

    let error = match generate_log_key_for_app(
        &api,
        &paths,
        "shell",
        "shell-logs",
        None,
        Some(private_key_file.clone()),
        true,
    )
    .await
    {
        Ok(_) => panic!("mismatched registration response must be rejected"),
        Err(error) => error.to_string(),
    };
    handle.join().unwrap();

    assert!(error.contains("does not match API log key `shell-logs`"));
    assert!(
        private_key_file.exists(),
        "local key remains available for a safe retry"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn generated_log_key_retry_rejects_loose_private_key_permissions() {
    use enclava_common::log_encryption::generate_log_keypair;
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let paths = CliPaths::from_root(temp.path().join("cli")).unwrap();
    paths.ensure_dirs().unwrap();
    let private_key_file = temp.path().join("shell-logs.x25519");
    let keypair = generate_log_keypair().expect("log keypair entropy");
    super::write_private_log_key(&private_key_file, &keypair.private_key_base64url).unwrap();
    std::fs::set_permissions(&private_key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let api = ApiClient::new("http://127.0.0.1:1", Some("test-token".to_string()));

    let error = match generate_log_key_for_app(
        &api,
        &paths,
        "shell",
        "shell-logs",
        None,
        Some(private_key_file),
        true,
    )
    .await
    {
        Ok(_) => panic!("loosely permissioned private key must be rejected"),
        Err(error) => error.to_string(),
    };

    assert!(error.contains("has insecure permissions 0644"));
    assert!(error.contains("chmod 600"));
}

#[test]
fn attested_locked_state_overrides_running_and_partial_status() {
    assert_eq!(
        status_with_attested_tee_state("running", "locked"),
        "locked"
    );
    // The platform observation of a locked guest is `partial` (its live probe
    // cannot classify one) — the attested TEE state must still surface as
    // `locked`, the owner-actionable word.
    assert_eq!(
        status_with_attested_tee_state("partial", "locked"),
        "locked"
    );
    assert_eq!(
        status_with_attested_tee_state("creating", "locked"),
        "creating"
    );
    assert_eq!(status_with_attested_tee_state("failed", "locked"), "failed");
    // A locked TEE mid-deploy is expected, not a parked app.
    assert_eq!(
        status_with_attested_tee_state("deploying", "locked"),
        "deploying"
    );
    // Freshness is a separate axis from lock state.
    assert_eq!(
        status_with_attested_tee_state("partial", "unlocked"),
        "partial"
    );
}

#[test]
fn evidence_line_qualifies_only_the_locked_probe_gap() {
    // A locked guest cannot answer the platform's live probe; the TEE state
    // in the report came from the CLI's own attested read.
    assert_eq!(
        evidence_line("locked", "tee_unavailable"),
        "tee_unavailable (platform probe inconclusive; the TEE state above is attested)"
    );
    // Every other observation reason prints verbatim.
    assert_eq!(
        evidence_line("locked", "pod_evidence_incomplete"),
        "pod_evidence_incomplete"
    );
    assert_eq!(
        evidence_line("partial", "tee_unavailable"),
        "tee_unavailable"
    );
}

#[test]
fn status_json_names_the_unlock_action_for_locked() {
    let state = StableSshEndpointState::NotStableTemplate;
    let mut status = enclava_cli::api_types::AppStatus {
        app_name: "demo".to_string(),
        status: "locked".to_string(),
        pod_phase: None,
        tee_status: Some("locked".to_string()),
        unlock_status: Some("locked".to_string()),
        domain: "demo.example".to_string(),
        last_deployed: None,
        tee_error: None,
        failed_step: None,
        observation: None,
        deployment: None,
    };
    let payload = status_json_payload(&status, &state, None, None).expect("serializes");
    assert_eq!(payload["status"], "locked");
    assert_eq!(
        payload["next_actions"],
        serde_json::json!(["enclava unlock --app demo"]),
        "a locked app names the fix"
    );

    status.status = "running".to_string();
    let payload = status_json_payload(&status, &state, None, None).expect("serializes");
    assert_eq!(
        payload["next_actions"],
        serde_json::json!([]),
        "the key is always present; nothing needs the owner"
    );
}

#[test]
fn deploy_health_timeout_covers_generated_readiness_delay() {
    let deploy_health_timeout = Duration::from_secs(DEPLOY_HEALTH_TIMEOUT_SECONDS);
    let generated_readiness_delay_with_jitter = Duration::from_secs(240);

    assert!(
        deploy_health_timeout >= generated_readiness_delay_with_jitter,
        "deploy health timeout must cover the 180s generated readiness delay plus rollout jitter"
    );
}

#[test]
fn parse_config_inputs_refuses_reserved_keys_before_any_io() {
    // cap#410 C4: the deploy --set path refuses reserved keys with the
    // name in the message; an ordinary key still passes.
    let err = parse_config_inputs(&["LD_PRELOAD=/tmp/evil.so".to_string()], &[]).unwrap_err();
    assert!(err.to_string().contains("LD_PRELOAD"), "{err}");
    assert!(err.to_string().contains("reserved"), "{err}");
    assert!(!err.to_string().contains("/tmp/evil.so"), "{err}");
    let ok = parse_config_inputs(&["FEATURE_FLAG=enabled".to_string()], &[]).unwrap();
    assert_eq!(
        ok,
        vec![("FEATURE_FLAG".to_string(), "enabled".to_string())]
    );
}

#[test]
fn parse_config_inputs_reports_reserved_keys_over_earlier_io_failures() {
    // Review 4729741722: a reserved key later in the list must be
    // reported even when an earlier --set-file entry's path is missing.
    let err = parse_config_inputs(
        &[],
        &[
            "FEATURE_FLAG=/nonexistent/earlier".to_string(),
            "CAP_IMAGE=/also/missing".to_string(),
        ],
    )
    .unwrap_err();
    assert!(err.to_string().contains("CAP_IMAGE"), "{err}");
    assert!(err.to_string().contains("reserved"), "{err}");
}

#[test]
fn parse_config_inputs_refuses_reserved_keys_from_files_before_reading() {
    // The --set-file key is validated before the file is opened: the
    // sentinel path never exists, so reading it would fail with an IO
    // error if the refusal did not come first.
    let err =
        parse_config_inputs(&[], &["ENCLAVA_SECRET=/nonexistent/path".to_string()]).unwrap_err();
    assert!(err.to_string().contains("ENCLAVA_SECRET"), "{err}");
    assert!(err.to_string().contains("reserved"), "{err}");
}

#[test]
fn parse_config_inputs_reads_values_from_files() {
    let temp = tempfile::tempdir().unwrap();
    let secret_path = temp.path().join("spark-api-key");
    std::fs::write(&secret_path, "secret-value\n").unwrap();

    let pairs = parse_config_inputs(
        &["MINT_BACKEND_BOLT11_SAT=SparkWallet".to_string()],
        &[format!("MINT_SPARK_API_KEY={}", secret_path.display())],
    )
    .unwrap();

    assert_eq!(
        pairs,
        vec![
            (
                "MINT_BACKEND_BOLT11_SAT".to_string(),
                "SparkWallet".to_string()
            ),
            ("MINT_SPARK_API_KEY".to_string(), "secret-value".to_string()),
        ]
    );
}

#[test]
fn storage_password_file_trims_newlines_and_rejects_empty() {
    let temp = tempfile::tempdir().unwrap();
    let password_path = temp.path().join("storage-password");
    std::fs::write(&password_path, "secret value\r\n").unwrap();
    assert_eq!(
        read_storage_password_file(&password_path).unwrap(),
        "secret value"
    );

    let empty_path = temp.path().join("empty-password");
    std::fs::write(&empty_path, "\n").unwrap();
    assert!(
        read_storage_password_file(&empty_path)
            .unwrap_err()
            .to_string()
            .contains("is empty")
    );
}

#[tokio::test]
async fn list_org_log_keys_hits_org_endpoint() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = serde_json::json!({ "keys": [] }).to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let list = api.list_org_log_keys().await.unwrap();
    let request = handle.join().unwrap();

    assert!(request.starts_with("GET /log-keys "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert!(list.keys.is_empty());
}

#[tokio::test]
async fn revoke_org_log_key_hits_org_endpoint() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = serde_json::json!({
            "key_id": "team-logs",
            "status": "revoked",
            "revoked_at": "2026-07-15T00:00:00Z",
            "cleared_app_selections": 2
        })
        .to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let resp = api.revoke_org_log_key("team-logs").await.unwrap();
    let request = handle.join().unwrap();

    assert!(request.starts_with("DELETE /log-keys/team-logs "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert_eq!(resp.key_id, "team-logs");
    assert_eq!(resp.status, "revoked");
    assert_eq!(resp.cleared_app_selections, Some(2));
}

// --- shared local-network fixtures ------------------------------------------
//
// Plain-HTTP API stubs, a local-TLS TEE stub, and the isolated CLI-state env
// shared by the command-flow tests here and in sibling command modules
// (crate::commands::config, crate::commands::ownership).

// Public synthetic localhost fixture (same key material as the transport
// test in tee_client/tls.rs); used only for local TLS test servers.
pub(crate) const SYNTHETIC_LOCALHOST_CERT_B64: &str = "MIIBfzCCASWgAwIBAgIUDvNchz/4kjYNIUZPbhErYcJcQEkwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDkwNjE1NTgyM1oYDzIxMjYwODEzMTU1ODIzWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASTrTE27CrHezsrQig5SJS3khO5zrEB7SYnpJj05SOwGHPQCBpYHg38VRS9fdnyKI2JdkuAePfnhVJULAcTmrkuo1MwUTAdBgNVHQ4EFgQUW41obMczsiP/amwMRntTfO2u2g0wHwYDVR0jBBgwFoAUW41obMczsiP/amwMRntTfO2u2g0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBFGRlU//+3JyhVqXNcpWw7QR9N9pEoiRVpgFc0Dxg+uwIhAIO8kzgeVzlTSTS7/2jE2EuVXtAxL3Mcbd62YjrqNtaG";
pub(crate) const SYNTHETIC_LOCALHOST_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1eONjcC4FaH2HqTDcwYCUym2nm332NQ/GN4WxJafrU+hRANCAASTrTE27CrHezsrQig5SJS3khO5zrEB7SYnpJj05SOwGHPQCBpYHg38VRS9fdnyKI2JdkuAePfnhVJULAcTmrku";

/// Serves one static JSON body per request path over local TLS, recording
/// every received request line ("METHOD target").
pub(crate) async fn spawn_local_tls_server(
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    respond: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let certificate = base64::engine::general_purpose::STANDARD
        .decode(SYNTHETIC_LOCALHOST_CERT_B64)
        .unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(SYNTHETIC_LOCALHOST_KEY_B64)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(certificate)],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            let headers_end = loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break request.len(),
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        if let Some(at) =
                            request.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            break at + 4;
                        }
                    }
                    Err(_) => break request.len(),
                }
            };
            if request.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(&request);
            let mut lines = text.split("\r\n");
            let request_line = lines.next().unwrap_or_default().to_string();
            let mut parts = request_line.split_whitespace();
            let (method, path) = (
                parts.next().unwrap_or("?").to_string(),
                parts.next().unwrap_or("/").to_string(),
            );
            let content_length: usize = lines
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse().ok())
                })
                .unwrap_or(0);
            let mut body_bytes = request.len().saturating_sub(headers_end);
            while body_bytes < content_length {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        body_bytes += read;
                    }
                    Err(_) => break,
                }
            }
            let body = String::from_utf8_lossy(&request[headers_end..]).to_string();
            requests
                .lock()
                .unwrap()
                .push(format!("{method} {path} {body}"));
            let (status, reason, body) = match respond(&path) {
                (200, body) => (200, "OK", body),
                (404, body) => (404, "Not Found", body),
                (423, body) => (423, "Locked", body),
                (500, body) => (500, "Internal Server Error", body),
                _ => (404, "Not Found", "{}".to_string()),
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    address
}

/// Plain-HTTP JSON stub for `ApiClient` routes, recording every received
/// request as "METHOD target body". `respond` answers `(status, body)` per
/// request path.
pub(crate) async fn spawn_json_api_stub(
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    respond: impl Fn(&str) -> (u16, serde_json::Value) + Send + Sync + 'static,
) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    serve_json_api(listener, requests, respond).await
}

/// Like [`spawn_json_api_stub`], but serves on a caller-bound listener so a
/// test can pin the API origin to a profile-trusted port (the bundled dev
/// release profile only trusts 127.0.0.1/localhost :3000 and :4000, so a
/// random port would fail `release_profiles::bundled().for_api`).
pub(crate) async fn serve_json_api(
    listener: tokio::net::TcpListener,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    respond: impl Fn(&str) -> (u16, serde_json::Value) + Send + Sync + 'static,
) -> std::net::SocketAddr {
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            let headers_end = loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break request.len(),
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        if let Some(at) =
                            request.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            break at + 4;
                        }
                    }
                    Err(_) => break request.len(),
                }
            };
            let text = String::from_utf8_lossy(&request);
            let mut lines = text.split("\r\n");
            let request_line = lines.next().unwrap_or_default().to_string();
            let mut parts = request_line.split_whitespace();
            let (method, path) = (
                parts.next().unwrap_or("?").to_string(),
                parts.next().unwrap_or("/").to_string(),
            );
            let content_length: usize = lines
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse().ok())
                })
                .unwrap_or(0);
            let mut body_bytes = request.len().saturating_sub(headers_end);
            while body_bytes < content_length {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        body_bytes += read;
                    }
                    Err(_) => break,
                }
            }
            let body = String::from_utf8_lossy(&request[headers_end..]).to_string();
            requests
                .lock()
                .unwrap()
                .push(format!("{method} {path} {body}"));
            let (status, value) = respond(&path);
            let response_body = value.to_string();
            let response = format!(
                "HTTP/1.1 {status} S\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    address
}

/// The development JSON-only attestation path (debug builds only) lets a
/// local TLS stub answer `attest_receipt_key` with `report_data` evidence
/// computed from the request's nonce and leaf pin -- no AMD hardware needed.
/// Callers must hold `crate::commands::env_lock()` (typically via
/// `isolated_state_env`): this writes a shared environment variable.
pub(crate) fn enable_dev_json_attestation() {
    unsafe {
        std::env::set_var("ENCLAVA_TEE_DEV_ALLOW_JSON_REPORT_DATA_ONLY", "1");
    }
}

/// Build the `/attestation` answer that satisfies the development JSON
/// report-data check for the client's echoed nonce, domain, and leaf pin.
pub(crate) fn dev_json_attestation_body(request_target: &str) -> String {
    let url = reqwest::Url::parse(&format!("https://localhost{request_target}")).unwrap();
    let param = |name: &str| -> String {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .expect("attestation request carries all binding params")
    };
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(param("nonce"))
        .unwrap();
    let leaf_spki_sha256: [u8; 32] = hex::decode(param("leaf_spki_sha256"))
        .unwrap()
        .try_into()
        .unwrap();
    let receipt_pubkey_sha256 = "11".repeat(32);
    let transcript = enclava_cli::attestation::tee_tls_transcript_hash(
        &param("domain"),
        nonce.as_slice().try_into().unwrap(),
        &leaf_spki_sha256,
    );
    let binding = enclava_common::canonical::ce_v1_hash(&[
        ("purpose", b"enclava-tee-report-data-v1"),
        ("transcript_hash", &transcript),
        (
            "receipt_pubkey_sha256",
            hex::decode(&receipt_pubkey_sha256).unwrap().as_slice(),
        ),
    ]);
    serde_json::json!({
        "nonce": param("nonce"),
        "runtime_data_binding": {
            "domain": param("domain"),
            "leaf_spki_sha256": param("leaf_spki_sha256"),
            "receipt_pubkey_sha256": receipt_pubkey_sha256,
        },
        "evidence": {
            "payload_b64": "",
            "json": { "report_data": hex::encode(hex::encode(binding)) }
        }
    })
    .to_string()
}

/// An isolated CLI state directory: config.toml + credentials.toml pointing
/// at a stub API, `ENCLAVA_STATE_DIR` set, and optionally the process CWD
/// moved into the directory. State, attestation/TLS settings and CWD are restored on drop.
pub(crate) struct IsolatedStateEnv {
    _guard: std::sync::MutexGuard<'static, ()>,
    _dir: tempfile::TempDir,
    prev_state_dir: Option<std::ffi::OsString>,
    prev_dev_attestation: Option<std::ffi::OsString>,
    prev_tee_tls_mode: Option<std::ffi::OsString>,
    prev_tee_accept_invalid_certs: Option<std::ffi::OsString>,
    prev_cwd: Option<std::path::PathBuf>,
}

impl IsolatedStateEnv {
    /// The CLI state paths under the isolated root.
    pub(crate) fn paths(&self) -> CliPaths {
        CliPaths::from_root(self._dir.path().to_path_buf()).unwrap()
    }

    fn restore_var(name: &str, previous: Option<std::ffi::OsString>) {
        unsafe {
            match previous {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

impl Drop for IsolatedStateEnv {
    fn drop(&mut self) {
        Self::restore_var("ENCLAVA_STATE_DIR", self.prev_state_dir.take());
        Self::restore_var(
            "ENCLAVA_TEE_DEV_ALLOW_JSON_REPORT_DATA_ONLY",
            self.prev_dev_attestation.take(),
        );
        Self::restore_var("ENCLAVA_TEE_TLS_MODE", self.prev_tee_tls_mode.take());
        Self::restore_var(
            "ENCLAVA_TEE_ACCEPT_INVALID_CERTS",
            self.prev_tee_accept_invalid_certs.take(),
        );
        if let Some(cwd) = self.prev_cwd.take() {
            let _ = std::env::set_current_dir(cwd);
        }
    }
}

/// Isolate CLI state under a fresh temp directory with credentials for
/// `api_url`. `cwd_to_root` also moves the process CWD there (so
/// `AppConfig::find_and_load` sees the directory's `enclava.toml`).
pub(crate) fn isolated_state_env(api_url: &str, cwd_to_root: bool) -> IsolatedStateEnv {
    let guard = crate::commands::env_lock();
    let dir = tempfile::tempdir().unwrap();
    let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
    paths.ensure_dirs().unwrap();
    enclava_cli::config::save_config(
        &paths,
        &enclava_cli::config::CliConfig {
            api_url: api_url.to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    enclava_cli::config::save_credentials(
        &paths,
        &enclava_cli::config::Credentials {
            api_key: Some("test-token".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let prev_state_dir = std::env::var_os("ENCLAVA_STATE_DIR");
    let prev_dev_attestation = std::env::var_os("ENCLAVA_TEE_DEV_ALLOW_JSON_REPORT_DATA_ONLY");
    let prev_tee_tls_mode = std::env::var_os("ENCLAVA_TEE_TLS_MODE");
    let prev_tee_accept_invalid_certs = std::env::var_os("ENCLAVA_TEE_ACCEPT_INVALID_CERTS");
    unsafe {
        std::env::set_var("ENCLAVA_STATE_DIR", dir.path());
    }
    let prev_cwd = if cwd_to_root {
        let cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();
        Some(cwd)
    } else {
        None
    };
    IsolatedStateEnv {
        _guard: guard,
        _dir: dir,
        prev_state_dir,
        prev_dev_attestation,
        prev_tee_tls_mode,
        prev_tee_accept_invalid_certs,
        prev_cwd,
    }
}

// --- terminal bootstrap diagnostics -------------------------------------------

mod terminal_diagnostics {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SYNTHETIC_SECRET_MARKER: &str = "SECRET-MARKER-9a41e7";

    /// Plain-HTTP stub for `ApiClient::get_unlock_endpoint`.
    async fn spawn_unlock_endpoint_stub(tee_base_url: String) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(read) => {
                            request.extend_from_slice(&chunk[..read]);
                            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = serde_json::json!({
                    "tee_url": format!("{tee_base_url}/config"),
                    "tee_resolve_ip": "127.0.0.1",
                    "unlock_endpoint": format!("{tee_base_url}/unlock"),
                    "claim_endpoint": format!("{tee_base_url}/bootstrap/claim"),
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        address
    }

    /// Plain-HTTP `/deployments` stub for the detached history probe: each
    /// connection answers after `delay` with `answer_by_connection(nth)`
    /// (1-based connection number).
    async fn spawn_history_stub(
        delay: std::time::Duration,
        answer_by_connection: impl Fn(usize) -> serde_json::Value + Send + Sync + 'static,
    ) -> SocketAddr {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let answer_by_connection = std::sync::Arc::new(answer_by_connection);
        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let nth = connections.fetch_add(1, Ordering::SeqCst) + 1;
                let answer_by_connection = answer_by_connection.clone();
                tokio::spawn(async move {
                    let mut sink = [0_u8; 4096];
                    let _ = stream.read(&mut sink).await;
                    tokio::time::sleep(delay).await;
                    let body = answer_by_connection(nth).to_string();
                    let _ = stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        address
    }

    /// Plain-HTTP `/deployments` stub that reads requests and never answers,
    /// counting requests seen (`accepted`) and connections the client closed
    /// again (`closed`).
    async fn spawn_stalled_history_stub(
        accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        closed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> SocketAddr {
        use std::sync::atomic::Ordering;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let accepted = accepted.clone();
                let closed = closed.clone();
                tokio::spawn(async move {
                    let mut sink = [0_u8; 4096];
                    let mut seen = false;
                    loop {
                        match stream.read(&mut sink).await {
                            Ok(0) | Err(_) => {
                                closed.fetch_add(1, Ordering::SeqCst);
                                break;
                            }
                            Ok(_) => {
                                if !seen {
                                    seen = true;
                                    accepted.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                        }
                    }
                });
            }
        });
        address
    }

    /// TLS server writing fully caller-controlled response bytes (no framing
    /// assumptions), recording request paths. A `None` response accepts the
    /// TLS handshake, reads the request, and then stalls forever.
    async fn spawn_local_tls_raw_server(
        requests: std::sync::Arc<Mutex<Vec<String>>>,
        respond: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> SocketAddr {
        let certificate = base64::engine::general_purpose::STANDARD
            .decode(SYNTHETIC_LOCALHOST_CERT_B64)
            .unwrap();
        let key = base64::engine::general_purpose::STANDARD
            .decode(SYNTHETIC_LOCALHOST_KEY_B64)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(certificate)],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(read) => {
                            request.extend_from_slice(&chunk[..read]);
                            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let path = String::from_utf8_lossy(&request)
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                requests.lock().unwrap().push(path.clone());
                match respond(&path) {
                    Some(response) => {
                        let _ = stream.write_all(&response).await;
                        let _ = stream.shutdown().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }
        });
        address
    }

    fn test_expectation(
        deploy_id: &str,
        launch_hash: [u8; 32],
    ) -> crate::commands::app::TrustedDeploymentExpectation {
        crate::commands::app::TrustedDeploymentExpectation {
            deploy_id: deploy_id.to_string(),
            expected_cc_init_data_hash: launch_hash,
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: chrono::Utc::now(),
        }
    }

    const OLD_TEE_LAUNCH_HASH: [u8; 32] = [0x07; 32];
    const NEW_EXPECTED_LAUNCH_HASH: [u8; 32] = [0x09; 32];
    /// Measurement carried by test_expectation (FirmwareMeasurement::Full).
    const EXPECTED_FIRMWARE_MEASUREMENT: [u8; 48] = [0x11; 48];
    const WRONG_FIRMWARE_MEASUREMENT: [u8; 48] = [0x22; 48];

    fn deployment_entry_json(id: &str, status: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "status": status,
            "image_digest": null,
            "created_at": "2026-09-09T00:00:00Z",
            "completed_at": null,
        })
    }

    /// Serializes staging-env mutation among these tests. The guard is only
    /// held across synchronous set/build and clear windows, never across an
    /// await; clients read the env at build time, so later clears are inert.
    fn tls_env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::commands::env_lock()
    }

    fn local_tee_client(address: SocketAddr) -> TeeClient {
        TeeClient::new_with_resolve_ip(
            &format!("https://localhost:{}", address.port()),
            Some(address.ip()),
        )
    }

    #[test]
    fn terminal_failure_message_prints_only_code_and_validated_deadline() {
        let diagnostic =
            enclava_cli::tee_client::parse_terminal_bootstrap_error(&serde_json::json!({
                "bootstrap_error": {
                    "error": "acme_rate_limited",
                    "terminal": true,
                    "retry_after": "2027-01-01T12:00:00+00:00",
                    "detail": SYNTHETIC_SECRET_MARKER,
                }
            }))
            .unwrap();
        let message = terminal_bootstrap_failure_message("demo", &diagnostic);
        assert_eq!(
            message,
            "terminal bootstrap failure for app demo: acme_rate_limited (retry_after 2027-01-01T12:00:00Z); run `enclava status --app demo` for the latest state"
        );
        assert!(!message.contains(SYNTHETIC_SECRET_MARKER));
    }

    #[test]
    fn terminal_failure_message_without_deadline_prints_only_the_code() {
        let diagnostic = enclava_cli::tee_client::parse_terminal_bootstrap_error(
            &serde_json::json!({
                "bootstrap_error": { "error": "enclava_init_failed", "terminal": true, "retry_after": null }
            }),
        )
        .unwrap();
        assert_eq!(
            terminal_bootstrap_failure_message("demo", &diagnostic),
            "terminal bootstrap failure for app demo: enclava_init_failed; run `enclava status --app demo` for the latest state"
        );
    }

    #[test]
    fn bootstrap_endpoint_decision_never_masks_terminal_with_claimed_state() {
        let terminal = enclava_cli::tee_client::TeeBootstrapStatus {
            claimed: true,
            terminal_bootstrap_error: enclava_cli::tee_client::parse_terminal_bootstrap_error(
                &serde_json::json!({
                    "bootstrap_error": { "error": "acme_rate_limited", "terminal": true, "retry_after": null }
                }),
            ),
        };
        assert!(matches!(
            bootstrap_endpoint_status_decision(&terminal),
            BootstrapEndpointStatusDecision::Terminal
        ));

        let claimed = enclava_cli::tee_client::TeeBootstrapStatus {
            claimed: true,
            terminal_bootstrap_error: None,
        };
        assert!(matches!(
            bootstrap_endpoint_status_decision(&claimed),
            BootstrapEndpointStatusDecision::AlreadyClaimed
        ));

        let waiting = enclava_cli::tee_client::TeeBootstrapStatus {
            claimed: false,
            terminal_bootstrap_error: None,
        };
        assert!(matches!(
            bootstrap_endpoint_status_decision(&waiting),
            BootstrapEndpointStatusDecision::Waiting
        ));
    }

    #[test]
    fn terminal_diagnostic_probe_spacing_keeps_probes_prompt_but_bounded() {
        let mut last = None;
        assert!(
            tee_terminal_diagnostic_probe_due(&mut last),
            "first probe is due"
        );
        assert!(
            !tee_terminal_diagnostic_probe_due(&mut last),
            "immediate re-probe must wait out the spacing interval"
        );
    }

    #[tokio::test]
    async fn unlock_wait_fails_closed_without_verified_launch_identity() {
        // Without a verified launch identity the loop never attributes a
        // terminal diagnostic: it keeps its own state handling (here: the
        // locked arm ends the wait with the unlock error, not a terminal
        // message). The client stands in for the attested channel; the
        // ordering check below proves the predicate gates the read.
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_server(requests, |path| {
            let body = if path.ends_with("/status") {
                serde_json::json!({
                    "unlock_state": "locked",
                    "bootstrap_error": { "error": "acme_rate_limited", "terminal": true, "retry_after": null }
                })
                .to_string()
            } else {
                "{}".to_string()
            };
            (200, body)
        })
        .await;
        let tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let api = ApiClient::new("http://127.0.0.1:1", Some("test".to_string()));
        let expectation = test_expectation("expected-1", NEW_EXPECTED_LAUNCH_HASH);
        let error = wait_for_deploy_unlock_completion(
            &api,
            &tee,
            "demo",
            crate::commands::app::DeploymentWait::trusted("expected-1", Some(&expectation)),
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("unlock did not complete"),
            "unexpected error: {message}"
        );
        assert!(!message.contains("terminal bootstrap failure"));
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[tokio::test]
    async fn unlock_wait_progresses_normally_when_diagnostics_absent_or_stale() {
        for body in [
            // Healthy status: diagnostic absent.
            serde_json::json!({ "unlock_state": "unlocked" }),
            // A stale diagnostic must not preempt a satisfied unlock.
            serde_json::json!({
                "unlock_state": "unlocked",
                "bootstrap_error": { "error": "acme_rate_limited", "terminal": true, "retry_after": null }
            }),
        ] {
            let address =
                spawn_local_tls_server(std::sync::Arc::new(Mutex::new(Vec::new())), move |path| {
                    let body = if path.ends_with("/status") {
                        body.to_string()
                    } else {
                        "{}".to_string()
                    };
                    (200, body)
                })
                .await;
            let tee = {
                let _guard = tls_env_lock();
                unsafe {
                    std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
                }
                local_tee_client(address)
            };
            let api = ApiClient::new("http://127.0.0.1:1", Some("test".to_string()));
            wait_for_deploy_unlock_completion(
                &api,
                &tee,
                "demo",
                crate::commands::app::DeploymentWait::new("expected-1"),
            )
            .await
            .expect("satisfied unlock must permit normal progress");
            let _guard = tls_env_lock();
            unsafe {
                std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
            }
        }
    }

    #[tokio::test]
    async fn bounded_status_read_rejects_oversized_terminal_bodies() {
        let oversized = serde_json::json!({
            "unlock_state": "unlocking",
            "bootstrap_error": { "error": "acme_rate_limited", "terminal": true, "retry_after": null },
            "padding": "x".repeat(80 * 1024),
        })
        .to_string();
        let address =
            spawn_local_tls_server(std::sync::Arc::new(Mutex::new(Vec::new())), move |path| {
                let body = if path.ends_with("/status") {
                    oversized.clone()
                } else {
                    "{}".to_string()
                };
                (200, body)
            })
            .await;
        let client = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let error = client.bootstrap_status().await.unwrap_err();
        {
            let _guard = tls_env_lock();
            unsafe {
                std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
            }
        }
        assert!(
            error.to_string().contains("bounded read limit"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn unverified_status_response_cannot_authorize_a_terminal_decision() {
        // The TLS server happily reports a terminal bootstrap error on
        // /status, but never answers /attestation: without a verified
        // attestation (SPKI-pinned client from attest_receipt_key), the
        // diagnostic probe must yield None and never stop a wait.
        let tee_requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(tee_requests, |path| {
            let body = if path.starts_with("/.well-known/confidential/attestation") {
                "{}".to_string()
            } else {
                serde_json::json!({
                    "unlock_state": "locked",
                    "bootstrap_error": { "error": "enclava_init_failed", "terminal": true, "retry_after": null }
                })
                .to_string()
            };
            (200, body)
        })
        .await;
        let api_address =
            spawn_unlock_endpoint_stub(format!("https://localhost:{}", tee_address.port())).await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));

        let expectation = test_expectation("expected-1", NEW_EXPECTED_LAUNCH_HASH);
        assert!(
            deployment_bound_terminal_bootstrap_error(
                &api,
                "demo",
                crate::commands::app::DeploymentWait::trusted("expected-1", Some(&expectation)),
                std::time::Instant::now() + std::time::Duration::from_secs(5)
            )
            .await
            .is_none(),
            "an unattested /status response must never authorize a terminal decision"
        );
    }

    #[tokio::test]
    async fn bounded_status_rejects_error_responses_without_reading_bodies() {
        // A non-success /status must be rejected by status code alone: the
        // response body (arbitrary size, arbitrary content) is never read.
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_server(requests, move |path| {
            let body = if path.ends_with("/status") {
                format!(
                    "{{\"leak\": \"{SYNTHETIC_SECRET_MARKER}\", \"padding\": \"{}\"}}",
                    "y".repeat(128 * 1024)
                )
            } else {
                "{}".to_string()
            };
            (500, body)
        })
        .await;
        let client = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let error = client.bounded_status_json().await.unwrap_err();
        {
            let _guard = tls_env_lock();
            unsafe {
                std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
            }
        }
        let message = error.to_string();
        assert!(message.contains("500"), "unexpected error: {message}");
        assert!(!message.contains(SYNTHETIC_SECRET_MARKER));
    }

    #[test]
    fn direct_runtime_outcome_prefers_terminal_over_ready_states() {
        // A locked or unlocked TEE carrying a recognized terminal diagnostic
        // must classify as Terminal, never as a direct-fallback success.
        for unlock_state in ["locked", "unlocked", "unlocking"] {
            let status = serde_json::json!({
                "unlock_state": unlock_state,
                "bootstrap_error": { "error": "acme_certificate_issuance_failed", "terminal": true, "retry_after": null }
            });
            assert_eq!(
                direct_tee_runtime_outcome(&status),
                DirectTeeRuntimeOutcome::Terminal(
                    enclava_cli::tee_client::parse_terminal_bootstrap_error(&status).unwrap()
                ),
                "{unlock_state} must not mask a terminal diagnostic"
            );
        }
        assert_eq!(
            direct_tee_runtime_outcome(&serde_json::json!({ "unlock_state": "locked" })),
            DirectTeeRuntimeOutcome::Locked
        );
        assert_eq!(
            direct_tee_runtime_outcome(&serde_json::json!({ "unlock_state": "unlocked" })),
            DirectTeeRuntimeOutcome::Unlocked
        );
        assert_eq!(
            direct_tee_runtime_outcome(&serde_json::json!({ "unlock_state": "unlocking" })),
            DirectTeeRuntimeOutcome::Waiting
        );
        // Unknown diagnostics never classify as terminal.
        assert_eq!(
            direct_tee_runtime_outcome(&serde_json::json!({
                "unlock_state": "locked",
                "bootstrap_error": { "error": "acme_dns_failed", "terminal": true, "retry_after": null }
            })),
            DirectTeeRuntimeOutcome::Locked
        );
    }

    #[tokio::test]
    async fn set_deploy_config_ignores_terminal_diagnostics_without_verified_identity() {
        // The write is refused once (423, terminal diagnostic present on
        // /status) but the client carries no verified launch identity: the
        // probe must not attribute the terminal failure, the retry must
        // proceed, and no /status read may happen through the probe.
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_server(requests.clone(), {
            let attempts = attempts.clone();
            move |path| {
                if path.ends_with("/status") {
                    (
                        200,
                        serde_json::json!({
                            "unlock_state": "locked",
                            "bootstrap_error": { "error": "enclava_init_failed", "terminal": true, "retry_after": null }
                        })
                        .to_string(),
                    )
                } else if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    (423, "{}".to_string())
                } else {
                    (200, "{}".to_string())
                }
            }
        })
        .await;
        let tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let api = ApiClient::new("http://127.0.0.1:1", Some("test".to_string()));
        let expectation = test_expectation("expected-1", NEW_EXPECTED_LAUNCH_HASH);
        set_deploy_config(
            &api,
            &tee,
            "demo",
            crate::commands::app::DeploymentWait::trusted("expected-1", Some(&expectation)),
            "K",
            "V",
            "token",
        )
        .await
        .expect("an unverified endpoint must not block config retries");
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.ends_with("/status")),
            "no /status read may happen before the launch-identity predicate passes"
        );
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[tokio::test]
    async fn set_deploy_config_succeeds_without_diagnostic_probe() {
        // A successful write must not trigger any status probe.
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_server(requests.clone(), |path| {
            let (status, body) = if path.ends_with("/status") {
                (
                    200,
                    serde_json::json!({ "unlock_state": "locked" }).to_string(),
                )
            } else {
                (200, "{}".to_string())
            };
            (status, body)
        })
        .await;
        let tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let api = ApiClient::new("http://127.0.0.1:1", Some("test".to_string()));
        set_deploy_config(
            &api,
            &tee,
            "demo",
            crate::commands::app::DeploymentWait::new("expected-1"),
            "K",
            "V",
            "token",
        )
        .await
        .expect("successful config write must not consult diagnostics");
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.ends_with("/status")),
            "no /status probe may accompany a successful write"
        );
        {
            let _guard = tls_env_lock();
            unsafe {
                std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
            }
        }
    }

    #[tokio::test]
    async fn terminal_probe_reads_no_status_without_verified_launch_identity() {
        // Fail-closed integration: an endpoint reporting a terminal failure is
        // never read through the diagnostic probe unless the client carries a
        // verified launch identity matching the wait's expectation (the pure
        // launch_identity_binding_fixtures cover hash/masurement mismatch).
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_server(requests.clone(), |path| {
            let body = if path.ends_with("/status") {
                serde_json::json!({
                    "unlock_state": "locked",
                    "bootstrap_error": { "error": "acme_rate_limited", "terminal": true, "retry_after": null }
                })
                .to_string()
            } else {
                "{}".to_string()
            };
            (200, body)
        })
        .await;
        let tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let api = ApiClient::new("http://127.0.0.1:1", Some("test".to_string()));
        let expectation = test_expectation("new-1", NEW_EXPECTED_LAUNCH_HASH);
        let deployment = crate::commands::app::DeploymentWait::trusted("new-1", Some(&expectation));

        assert!(
            deployment_bound_terminal_bootstrap_error_on_channel(
                &api,
                "demo",
                deployment,
                &tee,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .is_none()
        );
        assert!(
            requests.lock().unwrap().is_empty(),
            "no /status read may happen before the launch-identity predicate passes"
        );
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[test]
    fn launch_identity_binding_fixtures() {
        use crate::commands::app::DeploymentWait;
        use enclava_cli::tee_client::{
            VerifiedSnpLaunchIdentity, launch_identity_binds_deployment,
        };
        use enclava_common::descriptor::FirmwareMeasurement;

        let expected_measurement = FirmwareMeasurement::Full(EXPECTED_FIRMWARE_MEASUREMENT);
        let fully_verified = VerifiedSnpLaunchIdentity {
            host_data: NEW_EXPECTED_LAUNCH_HASH,
            firmware_measurement: EXPECTED_FIRMWARE_MEASUREMENT,
        };
        let expectation = test_expectation("new-1", NEW_EXPECTED_LAUNCH_HASH);
        let deployment = DeploymentWait::trusted("new-1", Some(&expectation));
        assert!(deployment.matches_launch_identity(Some(&fully_verified)));
        assert!(!deployment.matches_launch_identity(None));
        assert!(
            !DeploymentWait::trusted("new-1", None).matches_launch_identity(Some(&fully_verified))
        );
        assert!(
            !DeploymentWait::trusted("old-1", Some(&expectation))
                .matches_launch_identity(Some(&fully_verified))
        );
        assert!(
            !deployment.matches_launch_identity(Some(&VerifiedSnpLaunchIdentity {
                host_data: OLD_TEE_LAUNCH_HASH,
                firmware_measurement: EXPECTED_FIRMWARE_MEASUREMENT,
            }))
        );

        // Positive: same fully verified client (hash AND measurement match).
        assert!(launch_identity_binds_deployment(
            Some(&fully_verified),
            &NEW_EXPECTED_LAUNCH_HASH,
            &expected_measurement
        ));
        // Old TEE launch hash vs the new deployment's expected hash: no bind.
        assert!(!launch_identity_binds_deployment(
            Some(&VerifiedSnpLaunchIdentity {
                host_data: OLD_TEE_LAUNCH_HASH,
                firmware_measurement: EXPECTED_FIRMWARE_MEASUREMENT,
            }),
            &NEW_EXPECTED_LAUNCH_HASH,
            &expected_measurement
        ));
        // Matching HOST_DATA with a WRONG firmware measurement: HOST_DATA
        // alone is hypervisor-supplied launch input and must never authorize.
        assert!(!launch_identity_binds_deployment(
            Some(&VerifiedSnpLaunchIdentity {
                host_data: NEW_EXPECTED_LAUNCH_HASH,
                firmware_measurement: WRONG_FIRMWARE_MEASUREMENT,
            }),
            &NEW_EXPECTED_LAUNCH_HASH,
            &expected_measurement
        ));
        // Legacy 32-byte measurement expectation still matches its prefix.
        assert!(launch_identity_binds_deployment(
            Some(&VerifiedSnpLaunchIdentity {
                host_data: NEW_EXPECTED_LAUNCH_HASH,
                firmware_measurement: EXPECTED_FIRMWARE_MEASUREMENT,
            }),
            &NEW_EXPECTED_LAUNCH_HASH,
            &FirmwareMeasurement::Legacy(EXPECTED_FIRMWARE_MEASUREMENT[..32].try_into().unwrap())
        ));
        // Missing verified identity (unattested client or development JSON
        // evidence) never binds.
        assert!(!launch_identity_binds_deployment(
            None,
            &NEW_EXPECTED_LAUNCH_HASH,
            &expected_measurement
        ));
    }

    #[tokio::test]
    async fn malformed_nested_attestation_fields_never_leak_content() {
        // Review regression: an otherwise well-shaped attestation response
        // that echoes the requested nonce, domain, and leaf SPKI but carries
        // a malformed receipt_pubkey_sha256 must fail with a fixed message --
        // hex decode errors interpolate the offending response bytes, and
        // this field is parsed before SNP authentication completes.
        use x509_cert::der::{Decode as _, Encode as _};
        let certificate = base64::engine::general_purpose::STANDARD
            .decode(SYNTHETIC_LOCALHOST_CERT_B64)
            .unwrap();
        let spki_der = x509_cert::Certificate::from_der(&certificate)
            .unwrap()
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        use sha2::Digest as _;
        let leaf_spki_sha256 = hex::encode(sha2::Sha256::digest(&spki_der));

        for malformed in [
            // Invalid hex carrying the secret marker.
            format!("{SYNTHETIC_SECRET_MARKER}-ZZ"),
            // Valid hex, wrong length.
            "aa".repeat(31),
        ] {
            let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
            let leaf_spki_sha256 = leaf_spki_sha256.clone();
            let address = spawn_local_tls_raw_server(requests, move |path| {
                // Echo the client's nonce so the response passes the
                // nonce/domain/SPKI equality checks and reaches the
                // receipt-pubkey hex parse.
                let nonce = path
                    .split('?')
                    .nth(1)
                    .and_then(|query| {
                        query.split('&').find_map(|pair| {
                            let (key, value) = pair.split_once('=')?;
                            (key == "nonce").then_some(value.to_string())
                        })
                    })
                    .unwrap_or_default();
                let body = serde_json::json!({
                    "nonce": nonce,
                    "runtime_data_binding": {
                        "domain": "localhost",
                        "leaf_spki_sha256": leaf_spki_sha256,
                        "receipt_pubkey_sha256": malformed.clone(),
                    },
                    "evidence": { "payload_b64": "" },
                });
                let mut response =
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n"
                        .to_vec();
                response.extend_from_slice(body.to_string().as_bytes());
                Some(response)
            })
            .await;
            let tee = TeeClient::new_with_resolve_ip(
                &format!("https://localhost:{}", address.port()),
                Some(address.ip()),
            );
            let error = match tee.attest_receipt_key().await {
                Ok(_) => panic!("malformed receipt_pubkey_sha256 must be rejected"),
                Err(error) => error.to_string(),
            };
            assert!(
                error.contains("receipt_pubkey_sha256"),
                "unexpected error: {error}"
            );
            assert!(
                error.contains("is not valid hex") || error.contains("must be 32 bytes"),
                "unexpected error: {error}"
            );
            assert!(
                !error.contains(SYNTHETIC_SECRET_MARKER),
                "hex/length errors must never echo response bytes"
            );
            assert!(
                !error.contains("Invalid character"),
                "raw hex decode errors must never surface"
            );
        }
    }

    #[tokio::test]
    async fn malformed_attestation_response_never_leaks_content() {
        // A type-mismatched (malformed) attestation body must produce a fixed
        // error message: serde type errors can interpolate the offending
        // value, and this response is unauthenticated at that point.
        // Answer every request with the malformed body (the TLS leaf fetch
        // sends no HTTP request and simply disconnects; answering all paths
        // keeps the sequential server loop accepting).
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_raw_server(requests, move |_path| {
            let mut response =
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n"
                    .to_vec();
            // A bare JSON string: valid JSON, wrong type for
            // AttestationResponse, and carrying the secret marker.
            response.extend_from_slice(format!("\"{SYNTHETIC_SECRET_MARKER}\"").as_bytes());
            Some(response)
        })
        .await;
        let tee = TeeClient::new_with_resolve_ip(
            &format!("https://localhost:{}", address.port()),
            Some(address.ip()),
        );
        let error = match tee.attest_receipt_key().await {
            Ok(_) => panic!("malformed attestation body must be rejected"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("attestation body is malformed"),
            "unexpected error: {error}"
        );
        assert!(
            !error.contains(SYNTHETIC_SECRET_MARKER),
            "malformed-response errors must never carry response content"
        );
    }

    #[tokio::test]
    async fn terminal_probe_budget_caps_stalled_cap_lookup() {
        // A CAP lookup that accepts TCP but never responds must not stall the
        // enclosing wait: the whole probe is cut at its budget.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                // Accept and stall: read nothing, write nothing.
                let mut sink = [0_u8; 1024];
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => std::future::pending::<()>().await,
                    }
                }
            }
        });
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));

        let started = std::time::Instant::now();
        assert!(
            terminal_diagnostic_probe_with_budget(
                &api,
                "demo",
                crate::commands::app::DeploymentWait::trusted(
                    "expected-1",
                    Some(&test_expectation("expected-1", NEW_EXPECTED_LAUNCH_HASH)),
                ),
                None,
                std::time::Duration::from_millis(250),
            )
            .await
            .is_none()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[tokio::test]
    async fn terminal_failure_check_never_blocks_on_stalled_history() {
        // The terminal-failure check's history lookup is a non-blocking
        // pickup from the detached probe (cap#220 review follow-ups): a
        // `/deployments` endpoint that accepts TCP but never responds cannot
        // spend the enclosing wait's budget before the readiness polls behind
        // the check run (the 30s-template-wait scenario), and once the
        // wait's deadline has passed no request is issued at all.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted_by_server = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                accepted_by_server.fetch_add(1, Ordering::SeqCst);
                // Accept and stall: read nothing, write nothing.
                let mut sink = [0_u8; 1024];
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => std::future::pending::<()>().await,
                    }
                }
            }
        });
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let mut history = DeploymentHistoryProbe::new();

        // Deadline already passed: no request may be issued at all.
        fail_if_template_deployment_failed(
            &api,
            "demo",
            "deploy-1",
            std::time::Instant::now(),
            &mut history,
        )
        .await
        .expect("an exhausted wait budget must not turn a stalled lookup into an error");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "a passed wait deadline must skip the history lookup entirely"
        );

        // Non-blocking: against a stalled endpoint the check returns at
        // once, leaving the wait's whole budget to the readiness polls.
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fail_if_template_deployment_failed(
                &api,
                "demo",
                "deploy-1",
                std::time::Instant::now() + std::time::Duration::from_millis(250),
                &mut history,
            ),
        )
        .await
        .expect("the failure check must return without blocking on the history endpoint");
        outcome.expect("a stalled history lookup must read as no failure observed");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "the failure check must not consume the wait's budget on a stalled history endpoint"
        );
    }

    #[tokio::test]
    async fn slow_terminal_failure_is_surfaced_when_it_lands() {
        // Issue #18 fail-fast survives the non-blocking pickup (cap#220
        // review follow-ups): a history answer carrying the terminal
        // failure is observed however long it takes to land -- including
        // slower than any per-attempt budget -- so a manifest-apply rejection
        // still fails fast instead of hiding behind a wait timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut sink = [0_u8; 4096];
                    let _ = stream.read(&mut sink).await;
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    let body = serde_json::json!([{
                        "deployment_id": "deploy-1",
                        "status": "failed",
                        "error_message": "signed_policy_budget_exceeded",
                        "image_digest": null,
                        "created_at": "2026-10-13T00:00:00Z",
                        "completed_at": "2026-10-13T00:01:00Z",
                    }])
                    .to_string();
                    let _ = stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let mut history = DeploymentHistoryProbe::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        // Nothing has landed yet: no failure observed, and no blocking.
        fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect("an in-flight lookup must not error");

        // The slow answer lands: the next check surfaces the real rejection.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let error =
            fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
                .await
                .expect_err("a landed terminal failure must fail the wait");
        assert!(
            error
                .to_string()
                .contains("deployment deploy-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn state_lookup_observes_slow_history_responses_whenever_they_land() {
        // cap#220 review follow-ups: the apply-start and health waits learn
        // deployment state only through `find_deployment_entry`, so its
        // request must survive past any per-attempt budget. A response that
        // lands after an earlier pickup returned nothing is still observed
        // (the request is detached, not cancelled): the slow-but-valid
        // `healthy` case completes the wait instead of reporting a false
        // timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    // Read the request, then answer slowly (slower than one
                    // pickup interval) but well within the wait.
                    let mut sink = [0_u8; 4096];
                    let _ = stream.read(&mut sink).await;
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    let body = serde_json::json!([{
                        "deployment_id": "deploy-1",
                        "status": "healthy",
                        "image_digest": null,
                        "created_at": "2026-10-13T00:00:00Z",
                        "completed_at": "2026-10-13T00:01:00Z",
                    }])
                    .to_string();
                    let _ = stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let mut history = DeploymentHistoryProbe::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        // First pickup: the request was just issued, nothing has landed.
        assert!(
            find_deployment_entry(&api, "demo", "deploy-1", deadline, &mut history)
                .await
                .expect("a slow-but-valid history response must not error")
                .is_none(),
            "no observation has landed yet"
        );

        // The request is not cancelled when a pickup returns nothing: the
        // slow answer is observed when it lands.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let entry = find_deployment_entry(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect("a slow-but-valid history response must not error")
            .expect("the state lookup must observe the slow response whenever it lands");
        assert_eq!(entry.id, "deploy-1");
        assert_eq!(entry.status, "healthy");
    }

    #[tokio::test]
    async fn stalled_history_request_is_superseded_and_a_fresh_request_observes_the_recovery() {
        // cap#220 review follow-up #2: one stalled history request must
        // neither consume the wait nor block retries. The probe keeps it in
        // flight but refreshes alongside it once its refresh window passes,
        // so a fresh request observes the recovered endpoint -- exactly the
        // apply-start/health loop behavior.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections_by_server = connections.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let nth = connections_by_server.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut sink = [0_u8; 4096];
                    let _ = stream.read(&mut sink).await;
                    if nth == 1 {
                        // First request stalls: accept and never answer.
                        std::future::pending::<()>().await;
                    }
                    // The endpoint has recovered: answer promptly.
                    let body = serde_json::json!([{
                        "deployment_id": "deploy-1",
                        "status": "healthy",
                        "image_digest": null,
                        "created_at": "2026-10-13T00:00:00Z",
                        "completed_at": "2026-10-13T00:01:00Z",
                    }])
                    .to_string();
                    let _ = stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .as_bytes(),
                            )
                            .await;
                });
            }
        });
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        // A short refresh window stands in for WAIT_ATTEMPT_BUDGET so the
        // supersession path is exercised without waiting out the real one.
        let mut history =
            DeploymentHistoryProbe::with_refresh_age(std::time::Duration::from_millis(50));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        // Pump 1: the stalled request is issued; no observation lands.
        assert!(
            find_deployment_entry(&api, "demo", "deploy-1", deadline, &mut history)
                .await
                .expect("a stalled lookup must not error")
                .is_none(),
            "the stalled attempt must read as no observation"
        );

        // The refresh window passes with the first request still stalled: a
        // fresh request goes out alongside it (the stalled one is kept, not
        // consuming anything) and the recovered endpoint answers.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            find_deployment_entry(&api, "demo", "deploy-1", deadline, &mut history)
                .await
                .expect("a stalled lookup must not error")
                .is_none(),
            "the refresh request has just been issued"
        );
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let entry = find_deployment_entry(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect("the retry must not error")
            .expect("the refreshed request must observe the recovered endpoint");
        assert_eq!(entry.id, "deploy-1");
        assert_eq!(entry.status, "healthy");
        assert!(
            connections.load(Ordering::SeqCst) >= 2,
            "the probe must refresh alongside the stalled request instead of waiting it out"
        );
    }

    #[tokio::test]
    async fn success_gate_recovers_when_an_older_request_stalls_and_the_endpoint_recovers() {
        // cap#220 review follow-up: a request issued before the gate stalls,
        // then the history endpoint recovers. The gate consumes its own
        // fresh healthy answers, which keeps the queue below the depth
        // limit, so the stalled request can only be retired by age: without
        // the age bound every later gate stays `Inconclusive` (a pending
        // request blocks the settle) and the ready deployment runs out its
        // whole wait -- the review's reported bug.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections_by_server = connections.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let nth = connections_by_server.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut sink = [0_u8; 4096];
                    let _ = stream.read(&mut sink).await;
                    if nth == 1 {
                        // The pre-gate request stalls: accept, never answer.
                        std::future::pending::<()>().await;
                    }
                    // Every later request sees the deployment healthy.
                    let body = serde_json::json!([{
                        "id": "deploy-1",
                        "status": "healthy",
                        "image_digest": null,
                        "created_at": "2026-10-13T00:00:00Z",
                        "completed_at": "2026-10-13T00:01:00Z",
                    }])
                    .to_string();
                    let _ = stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .as_bytes(),
                            )
                            .await;
                });
            }
        });
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        // A short refresh window stands in for WAIT_ATTEMPT_BUDGET so the
        // age bound (refresh_age * HISTORY_MAX_IN_FLIGHT) is exercised
        // without waiting out the real ~3 minutes.
        let refresh_age = std::time::Duration::from_millis(40);
        let mut history = DeploymentHistoryProbe::with_refresh_age(refresh_age);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        // Issue the request that stalls (it is the probe's only one, so the
        // depth policy can never retire it).
        history.ensure_request(&api, "demo", deadline);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // A gate immediately after: its own fresh request answers healthy,
        // but the stalled one is still inside the age bound, so the settle
        // must expire inconclusive -- the safe side of the gate.
        let settled_budget = std::time::Duration::from_millis(200);
        let entry_at = std::time::Instant::now();
        history.force_request(&api, "demo", deadline);
        let settled = history
            .take_settled_within(settled_budget, |_, _| true)
            .await;
        assert!(
            !settled,
            "a pending request inside the age bound keeps the gate inconclusive"
        );

        // The age bound passes and the next pump retires the stalled request
        // (below the depth limit): the gate then settles on its fresh
        // answer and confirms the ready deployment.
        let age_bound = refresh_age * 3;
        let waited = entry_at + age_bound - std::time::Instant::now();
        if waited > std::time::Duration::ZERO {
            tokio::time::sleep(waited).await;
        }
        history.ensure_request(&api, "demo", deadline); // applies the age bound
        let gate = reconcile_success_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            deadline,
            &mut history,
        )
        .await
        .expect("the gate must not error on a healthy recovered endpoint");
        assert_eq!(
            gate,
            SuccessGate::Confirmed,
            "the retired stalled request must no longer block the gate: the review's ready-deployment timeout"
        );
    }

    #[tokio::test]
    async fn success_exit_surfaces_a_failed_deployment_landing_after_readiness() {
        // cap#220 review follow-up: readiness answered long before history.
        // The exit must consume the failure when its response lands and
        // report the terminal error instead of letting the ready endpoint
        // mask a failed deployment (the review's example: history records
        // `failed`, its response arrives seconds after the ready endpoint).
        let address = spawn_history_stub(std::time::Duration::from_millis(300), |_| {
            serde_json::json!([{
                "id": "deploy-1",
                "status": "failed",
                "error_message": "signed_policy_budget_exceeded",
                "image_digest": null,
                "created_at": "2026-10-13T00:00:00Z",
                "completed_at": "2026-10-13T00:01:00Z",
            }])
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let mut history = DeploymentHistoryProbe::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        let started = std::time::Instant::now();
        let error = reconcile_success_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            deadline,
            &mut history,
        )
        .await
        .expect_err("a ready endpoint must not mask a failed deployment");
        assert!(
            error
                .to_string()
                .contains("deployment deploy-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the exit must consume the answer when it lands, not wait out the budget first"
        );
    }

    #[tokio::test]
    async fn rollout_gate_rejects_a_deployment_cap_has_not_rolled_yet() {
        // Production 2026-11-10: a redeploy's stable SSH endpoint answered
        // ready from the OLD pod in 237 ms, the CLI exited 0, and CAP applied
        // the StatefulSet 14 s later. An accepted-but-unrolled deployment is
        // not authority for a readiness signal the previous pod can produce.
        for status in ["pending", "applying", "watching"] {
            let address = spawn_history_stub(std::time::Duration::ZERO, move |_| {
                serde_json::json!([deployment_entry_json("deploy-1", status)])
            })
            .await;
            let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut history = DeploymentHistoryProbe::new();
            assert_eq!(
                reconcile_rollout_with_deployment_history(
                    &api,
                    "demo",
                    "deploy-1",
                    deadline,
                    &mut history,
                )
                .await
                .expect("an in-flight roll is not an error"),
                SuccessGate::Inconclusive,
                "status {status} must keep the readiness wait running"
            );
            // The plain gate keeps its meaning for waits that only need to
            // rule out a failed deployment.
            assert_eq!(
                reconcile_success_with_deployment_history(
                    &api,
                    "demo",
                    "deploy-1",
                    deadline,
                    &mut history,
                )
                .await
                .expect("non-failed observation"),
                SuccessGate::Confirmed
            );
        }
    }

    #[tokio::test]
    async fn rollout_gate_confirms_a_settled_roll_and_reports_a_failed_one() {
        let address = spawn_history_stub(std::time::Duration::ZERO, |_| {
            serde_json::json!([deployment_entry_json("deploy-1", "healthy")])
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut history = DeploymentHistoryProbe::new();
        assert_eq!(
            reconcile_rollout_with_deployment_history(
                &api,
                "demo",
                "deploy-1",
                deadline,
                &mut history
            )
            .await
            .expect("healthy deployment"),
            SuccessGate::Confirmed
        );
        // An unbound wait (no deployment id) keeps its previous behavior.
        assert_eq!(
            reconcile_rollout_with_deployment_history(
                &api,
                "demo",
                "pending",
                deadline,
                &mut history
            )
            .await
            .expect("unbound wait"),
            SuccessGate::Confirmed
        );

        let address = spawn_history_stub(std::time::Duration::ZERO, |_| {
            serde_json::json!([{
                "id": "deploy-1",
                "status": "failed",
                "error_message": "pod_failed",
                "image_digest": null,
                "created_at": "2026-11-10T00:00:00Z",
                "completed_at": "2026-11-10T00:01:00Z",
            }])
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let mut history = DeploymentHistoryProbe::new();
        let error = reconcile_rollout_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            deadline,
            &mut history,
        )
        .await
        .expect_err("a failed deployment stays a terminal error");
        assert!(error.to_string().contains("deployment deploy-1 failed"));
    }

    #[tokio::test]
    async fn success_exit_accepts_a_non_failed_observation() {
        // The reconciliation is not a failure trap: an observation showing
        // the deployment is fine passes the exit -- both when it lands
        // during the pickup and when the exit finds one already landed (the
        // gate still asks for a current observation first and consumes its
        // answer as soon as it lands, without waiting out the budget).
        let address = spawn_history_stub(std::time::Duration::from_millis(100), |_| {
            serde_json::json!([deployment_entry_json("deploy-1", "healthy")])
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        let mut history = DeploymentHistoryProbe::new();
        reconcile_success_with_deployment_history(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect("a non-failed observation must pass the exit gate");

        // An answer has already landed before the exit: drained at once,
        // and the gate's fresh answer is consumed as soon as it lands.
        history.ensure_request(&api, "demo", deadline);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let started = std::time::Instant::now();
        reconcile_success_with_deployment_history(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect("a landed non-failed observation must pass the exit gate");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(300),
            "the exit must consume the fresh answer as soon as it lands, not wait out the budget"
        );
    }

    #[tokio::test]
    async fn success_exit_waits_for_the_fresh_request_when_a_stale_answer_already_landed() {
        // cap#220 review self-check: a stale non-failure answer must not
        // authorize success while a newer request is still in flight -- that
        // request supersedes the stale answer and its failure must be
        // observed before the exit. (The scenario: a slow iteration ages the
        // newest lookup past the refresh window; the gate issues a fresh
        // request whose response would show the failure.)
        let address = spawn_history_stub(std::time::Duration::from_millis(100), |nth| match nth {
            1 => serde_json::json!([deployment_entry_json("deploy-1", "applying")]),
            _ => serde_json::json!([{
                "id": "deploy-1",
                "status": "failed",
                "error_message": "signed_policy_budget_exceeded",
                "image_digest": null,
                "created_at": "2026-10-13T00:00:00Z",
                "completed_at": "2026-10-13T00:01:00Z",
            }]),
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        // The stale answer lands first ("applying" before the failure).
        let mut history =
            DeploymentHistoryProbe::with_refresh_age(std::time::Duration::from_millis(50));
        history.ensure_request(&api, "demo", deadline);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;

        // The gate's refresh issues the fresh request showing the failure
        // and must wait for it instead of letting the stale answer decide.
        let error = reconcile_success_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            deadline,
            &mut history,
        )
        .await
        .expect_err("a stale non-failure must not mask a fresh request showing the failure");
        assert!(
            error
                .to_string()
                .contains("deployment deploy-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn success_exit_reasks_instead_of_authorizing_on_a_young_landed_answer() {
        // cap#220 self-check: a landed non-failure is not a current
        // observation -- the deployment may have failed after that answer
        // was served. Even when the newest answer is younger than the
        // refresh window (the common case: the failure check ran at the top
        // of the loop, then readiness arrived while the answer aged), the
        // exit must ask again and report the fresh answer's failure instead
        // of letting the pre-gate answer authorize success.
        let address = spawn_history_stub(std::time::Duration::from_millis(100), |nth| match nth {
            1 => serde_json::json!([deployment_entry_json("deploy-1", "healthy")]),
            _ => serde_json::json!([{
                "id": "deploy-1",
                "status": "failed",
                "error_message": "signed_policy_budget_exceeded",
                "image_digest": null,
                "created_at": "2026-10-13T00:00:00Z",
                "completed_at": "2026-10-13T00:01:00Z",
            }]),
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        // The pre-gate answer lands and stays well within the refresh
        // window (the default one is a full attempt budget).
        let mut history = DeploymentHistoryProbe::new();
        history.ensure_request(&api, "demo", deadline);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;

        let error = reconcile_success_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            deadline,
            &mut history,
        )
        .await
        .expect_err(
            "a pre-gate non-failure must not authorize success without a fresh observation",
        );
        assert!(
            error
                .to_string()
                .contains("deployment deploy-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn success_exit_consumes_a_landed_failure_behind_an_earlier_answer() {
        // A failure answer that landed before the exit must be consumed even
        // when an earlier answer landed first: taking only one answer would
        // drop the error unobserved.
        let address = spawn_history_stub(std::time::Duration::from_millis(100), |nth| match nth {
            1 => serde_json::json!([deployment_entry_json("deploy-1", "applying")]),
            _ => serde_json::json!([{
                "id": "deploy-1",
                "status": "failed",
                "error_message": "signed_policy_budget_exceeded",
                "image_digest": null,
                "created_at": "2026-10-13T00:00:00Z",
                "completed_at": "2026-10-13T00:01:00Z",
            }]),
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        // A short refresh window stands in for WAIT_ATTEMPT_BUDGET so two
        // requests land before the exit without waiting out the real one.
        let mut history =
            DeploymentHistoryProbe::with_refresh_age(std::time::Duration::from_millis(50));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        history.ensure_request(&api, "demo", deadline);
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        history.ensure_request(&api, "demo", deadline);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let error = reconcile_success_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            deadline,
            &mut history,
        )
        .await
        .expect_err("a landed failure must be consumed even behind an earlier answer");
        assert!(
            error
                .to_string()
                .contains("deployment deploy-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn success_exit_reconciles_pending_with_success_and_stays_bounded() {
        // cap#220 review follow-up: a stalled history endpoint must neither
        // block the exit (let alone the whole wait) nor turn readiness into
        // a failure -- the pending request is reconciled with the success
        // once the bounded pickup budget is gone, and a passed deadline
        // issues no request at all.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let closed = std::sync::Arc::new(AtomicUsize::new(0));
        let address = spawn_stalled_history_stub(accepted.clone(), closed.clone()).await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let mut history = DeploymentHistoryProbe::new();

        // Deadline already passed: no request may be issued at all.
        reconcile_success_with_deployment_history(
            &api,
            "demo",
            "deploy-1",
            std::time::Instant::now(),
            &mut history,
        )
        .await
        .expect("an exhausted wait budget must not turn a stalled lookup into an error");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "a passed wait deadline must skip the history lookup entirely"
        );

        // Live deadline: the exit waits at most its (clamped) budget for the
        // pending answer, then reconciles it with the success.
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reconcile_success_with_deployment_history(
                &api,
                "demo",
                "deploy-1",
                std::time::Instant::now() + std::time::Duration::from_millis(500),
                &mut history,
            ),
        )
        .await
        .expect("the exit gate must stay within its bounded pickup budget");
        outcome.expect("a stalled history endpoint must not fail a ready deployment");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the exit must be bounded by the reconcile budget, never the stalled endpoint"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "the gate must probe once while budget remains"
        );
    }

    #[tokio::test]
    async fn abort_on_drop_handle_cancels_its_task_instead_of_detaching() {
        // cap#220 review follow-up: a dropped JoinHandle DETACHES its task.
        // The wrapper must abort instead, so no request outlives its owner.
        use std::sync::atomic::{AtomicBool, Ordering};
        struct CancelFlag(std::sync::Arc<AtomicBool>);
        impl Drop for CancelFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let handle = AbortOnDropHandle::new(tokio::spawn(async move {
            let _flag = CancelFlag(flag);
            std::future::pending::<()>().await;
        }));
        // Let the task start and park on its pending future first: a guard
        // inside a never-polled task could not observe its own cancellation.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "the task must still be running before the handle drops"
        );
        drop(handle);
        for _ in 0..200 {
            if cancelled.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("dropping the handle must abort its task, not detach it");
    }

    #[tokio::test]
    async fn dropping_the_probe_cancels_pending_history_requests() {
        // cap#220 review follow-up: a wait that returns (success, error, or
        // timeout) drops its probe with requests still in flight. Those
        // requests must be cancelled -- a detached one would keep its
        // connection open until the client's 900-second request timeout
        // after the CLI has moved on or returned.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let closed = std::sync::Arc::new(AtomicUsize::new(0));
        let address = spawn_stalled_history_stub(accepted.clone(), closed.clone()).await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        let mut history = DeploymentHistoryProbe::new();
        history.ensure_request(&api, "demo", deadline);
        for _ in 0..200 {
            if accepted.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "the request must reach the stalled endpoint"
        );

        drop(history);
        for _ in 0..200 {
            if closed.load(Ordering::SeqCst) >= 1 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("dropping the probe must cancel the pending request's connection");
    }

    #[tokio::test]
    async fn budgeted_status_read_cuts_stalled_responses() {
        // The standalone budgeted read (used by the unlock wait, runtime
        // direct fallback, and bootstrap fallback arms) must cut a stalled
        // response at its budget instead of holding the enclosing wait open
        // up to the client's own request timeout.
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let address = spawn_local_tls_raw_server(requests, |_path| None).await;
        let tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            local_tee_client(address)
        };
        let started = std::time::Instant::now();
        let error = tee
            .bounded_status_json_within(std::time::Duration::from_millis(250))
            .await
            .unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(
            error.to_string().contains("exceeded its budget"),
            "unexpected error: {error}"
        );
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[tokio::test]
    async fn attestation_reads_are_bounded_before_authentication() {
        // /attestation responses are read through the bounded safe path for
        // both success and failure bodies, before SNP verification
        // authenticates the peer.
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let oversized: Vec<u8> = {
            let mut body =
                br#"{"nonce":"a","runtime_data_binding":{},"evidence":{"payload_b64":""}}"#
                    .to_vec();
            body.extend_from_slice(&vec![b' '; 300 * 1024]);
            body
        };
        let error_body: Vec<u8> = format!("leak {SYNTHETIC_SECRET_MARKER} ",).into_bytes();
        let address = spawn_local_tls_raw_server(requests, move |path| {
            if path.starts_with("/.well-known/confidential/attestation") {
                // Streaming success body without a declared length: only the
                // per-chunk cap can reject it.
                let mut response = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n".to_vec();
                response.extend_from_slice(&oversized);
                Some(response)
            } else {
                let mut response = b"HTTP/1.1 500 Internal Server Error\r\nconnection: close\r\n\r\n".to_vec();
                response.extend_from_slice(&error_body);
                Some(response)
            }
        })
        .await;

        // The SPKI-pinned attestation fetch needs no staging env: the TLS
        // leaf fetch uses its own verifier and the pinned client pins the
        // synthetic certificate.
        let tee = TeeClient::new_with_resolve_ip(
            &format!("https://localhost:{}", address.port()),
            Some(address.ip()),
        );
        let error = match tee.attest_receipt_key().await {
            Ok(_) => panic!("oversized attestation body must be rejected"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("bounded read limit"),
            "oversized streaming attestation body must be rejected: {error}"
        );
        assert!(!error.contains(SYNTHETIC_SECRET_MARKER));
    }

    #[tokio::test]
    async fn health_wait_keeps_existing_deadline_when_probe_cannot_authenticate() {
        // Real caller control flow: the health wait consults the
        // deployment-bound probe, but without a verified attestation the
        // probe authorizes nothing and the wait keeps its own deadline
        // semantics (here: the timeout error).
        let api_address = spawn_json_api_stub(
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            |path| {
                if path.ends_with("/deployments") {
                    (
                        200,
                        serde_json::json!([deployment_entry_json("expected-1", "watching")]),
                    )
                } else {
                    (404, serde_json::json!({}))
                }
            },
        )
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let error = wait_for_deployment_completion(
            &api,
            "demo",
            crate::commands::app::DeploymentWait::new("expected-1"),
            std::time::Duration::from_millis(120),
            std::time::Duration::from_millis(20),
            &ProgressBar::hidden(),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("did not become healthy"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn healthy_exit_reasks_history_instead_of_dropping_a_newer_failure() {
        // cap#220 self-check: the health wait's "healthy" answer may be
        // stale -- the deployment can fail after that answer was served, and
        // the exit used to return success on it at once (a false "Deployed
        // and healthy"). The success exit must reconcile the
        // deployment-state observation first: the fresh request shows the
        // failure and it is reported instead of masked.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let deployments = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = deployments.clone();
        let api_address = spawn_json_api_stub(
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            move |path| {
                if !path.ends_with("/deployments") {
                    return (404, serde_json::json!({}));
                }
                let nth = seen.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    200,
                    match nth {
                        1 => serde_json::json!([deployment_entry_json("expected-1", "healthy")]),
                        _ => serde_json::json!([{
                            "id": "expected-1",
                            "status": "failed",
                            "error_message": "signed_policy_budget_exceeded",
                            "image_digest": null,
                            "created_at": "2026-10-13T00:00:00Z",
                            "completed_at": "2026-10-13T00:01:00Z",
                        }]),
                    },
                )
            },
        )
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let error = wait_for_deployment_completion(
            &api,
            "demo",
            crate::commands::app::DeploymentWait::new("expected-1"),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(50),
            &ProgressBar::hidden(),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("deployment expected-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn apply_start_exit_reasks_history_instead_of_dropping_a_newer_failure() {
        // cap#220 self-check: the same staleness at the apply-start wait's
        // success exit -- acting on the oldest landed answer and returning
        // dropped a newer failure (already landed or in flight). The exit
        // must reconcile the deployment-state observation first.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let deployments = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = deployments.clone();
        let api_address = spawn_json_api_stub(
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            move |path| {
                if !path.ends_with("/deployments") {
                    return (404, serde_json::json!({}));
                }
                let nth = seen.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    200,
                    match nth {
                        1 => serde_json::json!([deployment_entry_json("expected-1", "applying")]),
                        _ => serde_json::json!([{
                            "id": "expected-1",
                            "status": "failed",
                            "error_message": "signed_policy_budget_exceeded",
                            "image_digest": null,
                            "created_at": "2026-10-13T00:00:00Z",
                            "completed_at": "2026-10-13T00:01:00Z",
                        }]),
                    },
                )
            },
        )
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let error = wait_for_deployment_apply_start(
            &api,
            "demo",
            "expected-1",
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(50),
            &ProgressBar::hidden(),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("deployment expected-1 failed: signed_policy_budget_exceeded"),
            "unexpected error: {error}"
        );
    }
}

// --- command-flow regression coverage ---------------------------------------

#[test]
fn password_redeploy_runtime_target_rejects_stale_unlocked_states() {
    // A password-mode redeploy must not accept the old pod's unlocked/running
    // state: only a fresh `locked` observation can satisfy the wait.
    assert!(!super::DeployRuntimeTarget::PasswordLocked.accepts_direct_unlocked());
    assert!(!super::DeployRuntimeTarget::PasswordLocked.accepts_running_pod_phase());
    assert!(super::DeployRuntimeTarget::PasswordLocked.accepts_api_status("locked"));
    assert!(!super::DeployRuntimeTarget::PasswordLocked.accepts_api_status("running"));
    assert!(!super::DeployRuntimeTarget::PasswordLocked.accepts_api_status("unlocked"));
}

#[tokio::test]
async fn deploy_verifies_password_input_before_remote_side_effects() {
    // A password-mode deploy whose storage password source cannot be read
    // must stop before signing and before any remote mutation: the only
    // request allowed is the read-only app lookup that precedes the input
    // check.
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let api_address = spawn_json_api_stub(events.clone(), |path| {
        if path == "/apps/shell" {
            (
                200,
                serde_json::json!({
                    "id": "11111111-2222-3333-4444-555555555555",
                    "name": "shell",
                    "namespace": "team",
                    "instance_id": "inst-1",
                    "domain": "shell.enclava.dev",
                    "status": "running",
                    "unlock_mode": "password",
                    "created_at": "2026-10-01T00:00:00Z"
                }),
            )
        } else {
            (404, serde_json::json!({}))
        }
    })
    .await;
    let env = isolated_state_env(&format!("http://{api_address}"), true);
    std::fs::write(
        env.paths().root.join("enclava.toml"),
        "[app]\nname = \"shell\"\nport = 8080\n",
    )
    .unwrap();

    let result = super::deploy(super::DeployArgs {
        image: "ghcr.io/acme/demo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            .to_string(),
        config_vars: vec![],
        config_file_vars: vec![],
        storage_password_file: Some(env.paths().root.join("missing-password")),
        store_mnemonic: false,
        no_store_mnemonic: false,
        accept_deployment: None,
    })
    .await;

    assert!(
        result.is_err(),
        "unreadable password input must fail the deploy"
    );
    assert_eq!(
        events.lock().unwrap().as_slice(),
        ["GET /apps/shell "],
        "only the read-only app lookup may run before password input is verified"
    );
}

#[tokio::test]
async fn bootstrap_endpoint_wait_attests_before_probing_the_claim_endpoint() {
    // The ownership readiness probe may only query the claim challenge over
    // the SPKI-pinned channel produced by attestation: the recorded request
    // order must show /attestation before /bootstrap/challenge.
    let _env = isolated_state_env("http://127.0.0.1:1", false);
    enable_dev_json_attestation();
    let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_address = spawn_local_tls_server(tee_requests.clone(), |path| {
        if path.starts_with("/.well-known/confidential/attestation") {
            (200, dev_json_attestation_body(path))
        } else if path.ends_with("/bootstrap/challenge") {
            (
                200,
                serde_json::json!({ "nonce": "challenge-nonce", "expires_in_seconds": 30 })
                    .to_string(),
            )
        } else {
            (404, "{}".to_string())
        }
    })
    .await;
    let api_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let api_address = spawn_json_api_stub(api_requests, move |path| {
        if path.ends_with("/unlock/endpoint") {
            (200, serde_json::json!({
                "tee_url": format!("https://localhost:{}", tee_address.port()),
                "tee_resolve_ip": "127.0.0.1",
                "unlock_endpoint": format!("https://localhost:{}/unlock", tee_address.port()),
                "claim_endpoint": format!("https://localhost:{}/bootstrap/claim", tee_address.port()),
            }))
        } else if path.ends_with("/deployments") {
            (
                200,
                serde_json::json!([{
                    "id": "deploy-1",
                    "status": "applying",
                    "image_digest": null,
                    "created_at": "2026-10-01T00:00:00Z",
                    "completed_at": null
                }]),
            )
        } else {
            (404, serde_json::json!({}))
        }
    })
    .await;

    let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
    let ready = wait_for_bootstrap_endpoint(
        &api,
        "shell",
        DeploymentWait::new("deploy-1"),
        Duration::from_secs(15),
        Duration::from_millis(20),
        &ProgressBar::hidden(),
    )
    .await
    .expect("the readiness probe must pass against the stub TEE");
    assert!(ready);

    let recorded = tee_requests.lock().unwrap();
    let attestation = recorded
        .iter()
        .position(|request| request.starts_with("GET /.well-known/confidential/attestation"))
        .expect("the wait must attest the TEE leaf first");
    let challenge = recorded
        .iter()
        .position(|request| {
            request.starts_with("POST /.well-known/confidential/bootstrap/challenge")
        })
        .expect("the wait must probe the claim challenge");
    assert!(
        attestation < challenge,
        "attestation must precede the claim-endpoint probe: {recorded:?}"
    );
}

// --- lost claim response -> attested recovery-mnemonic re-export (cap#404) ---
//
// The claim response is the only delivery of the one-time recovery mnemonic.
// When it is lost after the TEE committed ownership, the CLI must re-obtain
// the SAME mnemonic over the attested re-export (challenge signed by the
// bootstrap key + unlock password) instead of halting without it. Synthetic,
// publicly-documented BIP39 test vector; never a real secret.
const REEXPORT_TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Stub TEE for the claim/re-export flows. `claim_status` simulates the lost
/// claim response (any non-2xx makes the CLI treat it as lost after checking
/// `/status`); `export_status` selects the re-export surface (200 serves the
/// mnemonic, 404 stands in for a proxy build without the route).
#[cfg(unix)]
fn reexport_tee_stub(
    claim_status: u16,
    export_status: u16,
) -> impl Fn(&str) -> (u16, String) + Send + Sync + 'static {
    move |path| {
        if path.starts_with("/.well-known/confidential/attestation") {
            (200, dev_json_attestation_body(path))
        } else if path.ends_with("/bootstrap/challenge") {
            (
                200,
                serde_json::json!({
                    "challenge": "cmVwb3J0LW5vbmNl",
                    "nonce": "cmVwb3J0LW5vbmNl",
                    "expires_in_seconds": 300
                })
                .to_string(),
            )
        } else if path.ends_with("/bootstrap/claim") {
            (claim_status, "{\"error\":\"claim_failed\"}".to_string())
        } else if path.ends_with("/bootstrap/mnemonic") {
            if export_status == 200 {
                (
                    200,
                    serde_json::json!({
                        "status": "MNEMONIC_EXPORTED",
                        "owner_public_key": "test-owner-pubkey",
                        "owner_seed_mnemonic": REEXPORT_TEST_MNEMONIC,
                    })
                    .to_string(),
                )
            } else {
                (export_status, "{\"error\":\"not_found\"}".to_string())
            }
        } else if path.ends_with("/status") {
            (
                200,
                serde_json::json!({
                    "ownership_state": "unlocked",
                    "unlock_state": "unlocked",
                    "auto_unlock_enabled": false,
                })
                .to_string(),
            )
        } else {
            (404, "{}".to_string())
        }
    }
}

/// Stub CAP API for the claim/re-export flows: user/org lookup and the
/// ownership endpoint resolution, pointing at `tee_base`.
#[cfg(unix)]
fn reexport_api_stub(
    tee_base: String,
    relayed_org: serde_json::Value,
    signed_deployment: serde_json::Value,
) -> impl Fn(&str) -> (u16, serde_json::Value) + Send + Sync + 'static {
    move |path| {
        if path == "/users/me" {
            (
                200,
                serde_json::json!({
                    "user_id": "user-1",
                    "display_name": "Test User",
                    "active_org": {
                        "id": "22222222-2222-2222-2222-222222222222",
                        "name": "test-org",
                        "display_name": null,
                        "role": "owner",
                        "is_personal": false
                    },
                    "orgs": []
                }),
            )
        } else if path.ends_with("/unlock/endpoint") {
            (
                200,
                serde_json::json!({
                    "tee_url": tee_base,
                    "tee_resolve_ip": "127.0.0.1",
                    "unlock_endpoint": format!("{tee_base}/unlock"),
                    "claim_endpoint": format!("{tee_base}/bootstrap/claim"),
                    "org_keyring": relayed_org,
                    "signed_deployments": [signed_deployment],
                }),
            )
        } else {
            (404, serde_json::json!({}))
        }
    }
}

/// The org the re-export tests claim under, and a fixture that satisfies
/// main's org-signed-launch relay surface: an owner key trusted on this
/// machine, the org's owner-signed single-member keyring, and one
/// deployment signed by that owner for the app under test.
#[cfg(unix)]
fn reexport_org_fixture() -> (uuid::Uuid, enclava_cli::keys::UserSigningKey) {
    let org_id = uuid::Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
    let owner = enclava_cli::keys::UserSigningKey::generate(uuid::Uuid::new_v4());
    (org_id, owner)
}

#[cfg(unix)]
fn reexport_relayed_keyring(
    org_id: uuid::Uuid,
    owner: &enclava_cli::keys::UserSigningKey,
) -> serde_json::Value {
    let keyring = enclava_cli::keyring::sign_keyring(
        owner,
        enclava_cli::keyring::single_member_keyring(
            org_id,
            1,
            owner,
            enclava_cli::keyring::Role::Owner,
            chrono::Utc::now(),
        ),
    );
    serde_json::json!({
        "keyring_payload": keyring.keyring,
        "signature": hex::encode(keyring.signature.to_bytes()),
    })
}

#[cfg(unix)]
fn reexport_signed_deployment(
    org_id: uuid::Uuid,
    owner: &enclava_cli::keys::UserSigningKey,
) -> (serde_json::Value, String) {
    let descriptor = enclava_cli::descriptor::build_descriptor(
        enclava_cli::descriptor::DeploymentDescriptorBuildInput {
            org_id,
            org_slug: "test-org".to_string(),
            app_id: uuid::Uuid::new_v4(),
            app_name: "shell".to_string(),
            deploy_id: uuid::Uuid::new_v4(),
            created_at: chrono::Utc::now(),
            app_domain: "shell.example".to_string(),
            tee_domain: "tee.shell.example".to_string(),
            custom_domains: Vec::new(),
            namespace: "ns".to_string(),
            service_account: "sa".to_string(),
            identity_hash: [0x11; 32],
            image_ref: "ghcr.io/test/shell".to_string(),
            image_digest: format!("sha256:{}", "22".repeat(32)),
            signer_identity: enclava_cli::descriptor::SignerIdentity {
                subject: "s".to_string(),
                issuer: "i".to_string(),
            },
            oci_runtime_spec: reexport_oci_runtime_spec(),
            sidecars: enclava_cli::descriptor::Sidecars {
                attestation_proxy_digest: format!("sha256:{}", "33".repeat(32)),
                caddy_digest: format!("sha256:{}", "44".repeat(32)),
            },
            api_signing_pubkey: "pub".to_string(),
            independent_verification: true,
            expected_firmware_measurement: [0x55; 32],
            expected_runtime_class: "rc".to_string(),
            kbs_resource_path: "default/x/seed".to_string(),
            unlock_mode: "password".to_string(),
            policy_template_id: "pt".to_string(),
            policy_template_sha256: [0x66; 32],
            platform_release_version: "v9".to_string(),
            expected_agent_policy_hash: [0x77; 32],
            expected_cc_init_data_hash: [0x88; 32],
            expected_kbs_policy_hash: [0x99; 32],
        },
    );
    let envelope = enclava_cli::descriptor::sign(owner, descriptor, "fixture-key".to_string());
    (
        serde_json::to_value(&envelope.descriptor).unwrap(),
        hex::encode(envelope.signature.to_bytes()),
    )
}

#[cfg(unix)]
fn reexport_oci_runtime_spec() -> enclava_cli::descriptor::OciRuntimeSpec {
    serde_json::from_value(serde_json::json!({
        "command": [], "args": [], "env": [], "ports": [], "mounts": [],
        "capabilities": {"add": [], "drop": []},
        "security_context": {"run_as_user": 10001, "run_as_group": 10001, "read_only_root_fs": true, "allow_privilege_escalation": false, "privileged": false},
        "resources": {}
    }))
    .expect("oci runtime spec fixture")
}

/// The launch-bound TEE client the post-binding tests use: built exactly as
/// the commands build it - attest against the stub TLS server, which yields
/// the SPKI-pinned client - then pin the debug-only launch identity the
/// development-JSON attestation path cannot provide (it yields none by
/// design; the production prelude refuses there).
#[cfg(unix)]
async fn reexport_launch_bound_tee_client(
    tee_address: std::net::SocketAddr,
) -> enclava_cli::tee_client::TeeClient {
    let tee = enclava_cli::tee_client::TeeClient::new_for_ownership_with_resolve_ip(
        &format!("https://localhost:{}", tee_address.port()),
        Some("127.0.0.1".parse().expect("stub resolve ip")),
    );
    let (_attestation, tee) = tee
        .attest_receipt_key()
        .await
        .expect("attest the stub TEE (SPKI-pinned client)");
    tee.with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48])
}

/// Parse the recorded request body of the one re-export POST and prove the
/// ownership proof is real: a signature over the challenge bytes that verifies
/// against the bootstrap key, and the unlock password that unwraps the TEE's
/// owner-seed envelope.
#[cfg(unix)]
fn assert_valid_reexport_proof(recorded: &[String]) {
    use base64::Engine as _;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let export_request = recorded
        .iter()
        .find(|request| request.starts_with("POST /.well-known/confidential/bootstrap/mnemonic "))
        .expect("the re-export must reach the TEE");
    let body: serde_json::Value =
        serde_json::from_str(export_request.splitn(3, ' ').nth(2).unwrap_or("{}"))
            .expect("re-export request body");
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let challenge_bytes = engine
        .decode(body["challenge"].as_str().expect("challenge"))
        .expect("challenge bytes");
    let signature = Signature::from_slice(
        &engine
            .decode(body["signature"].as_str().expect("signature"))
            .expect("signature bytes"),
    )
    .expect("signature shape");
    let pubkey_bytes = engine
        .decode(body["bootstrap_pubkey"].as_str().expect("pubkey"))
        .expect("pubkey bytes");
    let verifying_key =
        VerifyingKey::from_bytes(pubkey_bytes.as_slice().try_into().expect("pubkey length"))
            .expect("pubkey shape");
    verifying_key
        .verify(&challenge_bytes, &signature)
        .expect("the re-export signature must verify against the bootstrap key");
    assert_eq!(
        body["password"], "storage-password",
        "the re-export must carry the unlock password factor"
    );
}

/// QA S6 on cap#404/#405: the never-printed invariant. An `eprintln!` of the
/// re-exported mnemonic (or the unlock password, or the bootstrap key) passes
/// every other test in the crate - they only prove the keystore write. Each
/// pin runs the flow in a CHILD harness process whose stdout/stderr are
/// pipes owned by the parent test: the test harness's in-process output
/// capture cannot reach a child process (proved by a probe on this toolchain:
/// with capture on, even threads spawned inside the test are swallowed), so
/// every `println!`/`eprintln!` of the flow is observed verbatim on the
/// pipes. The child is the test binary itself - the only build that carries
/// the debug-only launch-identity pin the stub TEE needs - so this is the
/// "subprocess whose stdout/stderr you own" shape the row names, disclosed
/// in the PR body.
#[cfg(unix)]
fn run_stdio_worker(worker: &str) -> (String, String, bool) {
    use std::io::Read as _;

    let exe = std::env::current_exe().expect("the test binary path");
    let mut child = std::process::Command::new(exe)
        .arg("--exact")
        .arg("--ignored")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .arg(worker)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the stdio worker harness");
    // Drain both pipes concurrently while waiting, so the child can never
    // block on a full pipe.
    let mut child_stdout = child.stdout.take().expect("piped stdout");
    let mut child_stderr = child.stderr.take().expect("piped stderr");
    let stdout_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = child_stdout.read_to_string(&mut text);
        text
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = child_stderr.read_to_string(&mut text);
        text
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the stdio worker") {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("the stdio worker did not finish within 180s: {worker}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let stdout = stdout_reader.join().expect("read the worker's stdout");
    let stderr = stderr_reader.join().expect("read the worker's stderr");
    (stdout, stderr, status.success())
}

/// The S6 clean-room: neither the re-exported mnemonic, the unlock password,
/// nor the app bootstrap key may appear anywhere in the worker's owned
/// stdout/stderr. Whitespace-flattened on both sides: a wrapped print of the
/// 12-word mnemonic (newlines between words) is still a print of the mnemonic.
#[cfg(unix)]
fn assert_no_secret_material_on_stdio(stdout: &str, stderr: &str) {
    let combined = format!("{stdout}{stderr}");
    let flattened: String = combined.split_whitespace().collect::<Vec<_>>().join(" ");
    let mnemonic: String = REEXPORT_TEST_MNEMONIC
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !flattened.contains(&mnemonic),
        "QA S6: the recovery mnemonic must never be printed to stdout/stderr: {combined}"
    );
    assert!(
        !combined.contains("storage-password"),
        "QA S6: the unlock password must never be printed to stdout/stderr: {combined}"
    );
    let bootstrap_key_hex = hex::encode([7u8; 32]);
    assert!(
        !combined.contains(&bootstrap_key_hex),
        "QA S6: the app bootstrap key must never be printed to stdout/stderr: {combined}"
    );
}

/// The full re-export fixture stack (stub TEE + API + keyring + bootstrap
/// key + password file) shared by the two S6 stdio workers.
#[cfg(unix)]
struct ReexportStdioFixture {
    tee_requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    tee_address: std::net::SocketAddr,
    reexport_org: uuid::Uuid,
    paths: enclava_cli::config::CliPaths,
    /// Held alive for the fixture's lifetime so the isolated environment
    /// (env vars and their restore) outlives the flow; never read directly.
    #[allow(dead_code)]
    env: IsolatedStateEnv,
    password_file: std::path::PathBuf,
}

#[cfg(unix)]
async fn reexport_stdio_fixture() -> ReexportStdioFixture {
    let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_address =
        spawn_local_tls_server(tee_requests.clone(), reexport_tee_stub(500, 200)).await;
    let (reexport_org, reexport_owner) = reexport_org_fixture();
    let relayed = reexport_relayed_keyring(reexport_org, &reexport_owner);
    let (descriptor_payload, descriptor_signature) =
        reexport_signed_deployment(reexport_org, &reexport_owner);
    let reexport_signed = serde_json::json!({
        "descriptor_payload": descriptor_payload,
        "descriptor_signature": descriptor_signature,
    });
    let api_address = spawn_json_api_stub(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        reexport_api_stub(
            format!("https://localhost:{}", tee_address.port()),
            relayed,
            reexport_signed,
        ),
    )
    .await;

    let env = pinned_tee_env(&format!("http://{api_address}"));
    let paths = env.paths();
    enclava_cli::keyring::store_trusted_owner(&reexport_org, &reexport_owner.public)
        .expect("org owner trust fixture");
    enclava_cli::config::save_bootstrap_key(&paths, "test-org", "shell", &hex::encode([7u8; 32]))
        .expect("bootstrap key fixture");
    let password_file = paths.keys_dir.join("claim-password.txt");
    std::fs::write(&password_file, "storage-password\n").unwrap();
    ReexportStdioFixture {
        tee_requests,
        tee_address,
        reexport_org,
        paths,
        env,
        password_file,
    }
}

#[cfg(unix)]
#[test]
fn export_mnemonic_reexport_prints_no_secret_material_on_stdio() {
    // S6, export arm: `export-mnemonic` re-obtains the one-time mnemonic and
    // persists it - and neither the mnemonic, the unlock password, nor the
    // bootstrap key may ever reach stdout/stderr on that path.
    let (stdout, stderr, worker_passed) =
        run_stdio_worker("commands::app::tests::export_mnemonic_stdio_worker");
    assert!(
        worker_passed,
        "the worker must pass its own functional gates: {stdout}{stderr}"
    );
    assert_no_secret_material_on_stdio(&stdout, &stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("Re-exporting the recovery mnemonic"),
        "the worker's real operator prose must appear on the owned pipes          (the window is live): {combined}"
    );
}

/// The S6 export-arm worker: runs in a child harness (--nocapture, pipes
/// owned by the parent test) so its prints are observable. Drives the full
/// post-binding flow with the same stub TEE, SPKI-pinned client and
/// debug-only launch identity pin as the neighboring tests, and passes only
/// if the re-export completes and persists.
#[cfg(unix)]
#[tokio::test]
#[ignore = "driven by export_mnemonic_reexport_prints_no_secret_material_on_stdio"]
async fn export_mnemonic_stdio_worker() {
    let fixture = reexport_stdio_fixture().await;

    let tee = reexport_launch_bound_tee_client(fixture.tee_address).await;
    crate::commands::ownership::export_mnemonic_over_launch_bound_tee(
        &tee,
        &fixture.paths,
        "test-org",
        fixture.reexport_org,
        "shell",
        Some(&fixture.password_file),
    )
    .await
    .expect("the standalone re-export must complete under the stdio pins");

    assert_eq!(
        enclava_cli::keys::load_app_mnemonic(&fixture.paths, "test-org", "shell").unwrap(),
        Some(REEXPORT_TEST_MNEMONIC.to_string()),
        "the re-exported mnemonic must be persisted to the protected keystore"
    );
    let recorded = fixture.tee_requests.lock().unwrap().clone();
    assert!(
        !recorded
            .iter()
            .any(|request| request.starts_with("POST /.well-known/confidential/bootstrap/claim ")),
        "export-mnemonic must never send a claim: {recorded:?}"
    );
    assert_valid_reexport_proof(&recorded);
}

#[cfg(unix)]
#[test]
fn claim_recovery_reexport_prints_no_secret_material_on_stdio() {
    // S6, lost-claim recovery arm: when the claim response is lost after the
    // TEE committed ownership, the mnemonic is re-obtained over the attested
    // re-export and persisted - and neither the mnemonic, the unlock
    // password, nor the bootstrap key may ever reach stdout/stderr on that
    // path either.
    let (stdout, stderr, worker_passed) =
        run_stdio_worker("commands::app::tests::claim_recovery_stdio_worker");
    assert!(
        worker_passed,
        "the worker must pass its own functional gates: {stdout}{stderr}"
    );
    assert_no_secret_material_on_stdio(&stdout, &stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("The claim response was lost after the TEE committed"),
        "the worker's real recovery prose must appear on the owned pipes          (the window is live): {combined}"
    );
}

/// The S6 lost-claim recovery-arm worker: same child-harness shape as the
/// export worker. Drives the claim whose response is lost after the TEE
/// commits ownership, so the mnemonic arrives through the attested
/// re-export, and passes only if the recovery completes and persists.
#[cfg(unix)]
#[tokio::test]
#[ignore = "driven by claim_recovery_reexport_prints_no_secret_material_on_stdio"]
async fn claim_recovery_stdio_worker() {
    let fixture = reexport_stdio_fixture().await;

    let tee = reexport_launch_bound_tee_client(fixture.tee_address).await;
    crate::commands::ownership::claim_over_launch_bound_tee(
        &tee,
        &fixture.paths,
        "test-org",
        fixture.reexport_org,
        "shell",
        Some(&fixture.password_file),
    )
    .await
    .expect("a lost claim response must be recovered through the attested re-export");

    assert_eq!(
        enclava_cli::keys::load_app_mnemonic(&fixture.paths, "test-org", "shell").unwrap(),
        Some(REEXPORT_TEST_MNEMONIC.to_string()),
        "the recovered mnemonic must be persisted to the protected keystore"
    );
    let recorded = fixture.tee_requests.lock().unwrap().clone();
    event_position(
        &recorded,
        "POST /.well-known/confidential/bootstrap/challenge {\"purpose\":\"export-mnemonic\"}",
    );
    assert_valid_reexport_proof(&recorded);
}

#[cfg(unix)]
#[tokio::test]
async fn export_mnemonic_refuses_on_an_unbound_development_json_tee() {
    // The export command's twin of main's claim refusal test: on the
    // development-JSON attestation path there is no verified launch
    // identity, so the binding prelude must refuse BEFORE the unlock
    // password is read or sent - the stub records only the attestation
    // reads, never a purpose-tagged export challenge or a mnemonic POST.
    let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_address =
        spawn_local_tls_server(tee_requests.clone(), reexport_tee_stub(500, 200)).await;
    let (reexport_org, reexport_owner) = reexport_org_fixture();
    let relayed = reexport_relayed_keyring(reexport_org, &reexport_owner);
    let (descriptor_payload, descriptor_signature) =
        reexport_signed_deployment(reexport_org, &reexport_owner);
    let reexport_signed = serde_json::json!({
        "descriptor_payload": descriptor_payload,
        "descriptor_signature": descriptor_signature,
    });
    let api_address = spawn_json_api_stub(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        reexport_api_stub(
            format!("https://localhost:{}", tee_address.port()),
            relayed,
            reexport_signed,
        ),
    )
    .await;

    let env = pinned_tee_env(&format!("http://{api_address}"));
    let paths = env.paths();
    enclava_cli::keyring::store_trusted_owner(&reexport_org, &reexport_owner.public)
        .expect("org owner trust fixture");
    enclava_cli::config::save_bootstrap_key(&paths, "test-org", "shell", &hex::encode([7u8; 32]))
        .expect("bootstrap key fixture");
    let password_file = paths.keys_dir.join("claim-password.txt");
    std::fs::write(&password_file, "storage-password\n").unwrap();

    let error = crate::commands::ownership::export_mnemonic(
        crate::commands::ownership::ExportMnemonicArgs {
            app: Some("shell".to_string()),
            password_file: Some(password_file),
        },
    )
    .await
    .expect_err("the export must refuse on an unbound TEE");
    let message = error.to_string();
    assert!(
        message.contains("TEE launch binding refused"),
        "the refusal must carry main's binding wording: {message}"
    );
    assert!(
        message.contains(
            "TEE launch identity does not match any deployment signed by your organization"
        ),
        "the refusal must be the launch-identity refusal: {message}"
    );
    assert!(
        message.contains("Nothing was sent to the TEE."),
        "the refusal must state nothing was sent: {message}"
    );
    assert!(
        !message.contains("storage-password"),
        "the refusal must not leak the unlock password"
    );

    let recorded = tee_requests.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|request| request.starts_with("GET /.well-known/confidential/attestation")),
        "the prelude attests the TEE first: {recorded:?}"
    );
    assert!(
        !recorded.iter().any(
            |request| request.starts_with("POST /.well-known/confidential/bootstrap/challenge")
        ),
        "no challenge may be minted on an unbound TEE: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|request| request.starts_with("POST /.well-known/confidential/bootstrap/mnemonic")),
        "the mnemonic endpoint must never be reached on an unbound TEE: {recorded:?}"
    );
    assert!(
        enclava_cli::keys::load_app_mnemonic(&paths, "test-org", "shell")
            .unwrap()
            .is_none(),
        "nothing may be persisted under the refusal"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn claim_recovers_a_lost_response_via_the_attested_mnemonic_reexport() {
    // A claim response lost after the TEE committed ownership (transport cut)
    // must recover the one-time mnemonic through the attested re-export and
    // persist it -- not halt without it.
    let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_address =
        spawn_local_tls_server(tee_requests.clone(), reexport_tee_stub(500, 200)).await;
    let (reexport_org, reexport_owner) = reexport_org_fixture();
    let relayed = reexport_relayed_keyring(reexport_org, &reexport_owner);
    let (descriptor_payload, descriptor_signature) =
        reexport_signed_deployment(reexport_org, &reexport_owner);
    let reexport_signed = serde_json::json!({
        "descriptor_payload": descriptor_payload,
        "descriptor_signature": descriptor_signature,
    });
    let api_address = spawn_json_api_stub(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        reexport_api_stub(
            format!("https://localhost:{}", tee_address.port()),
            relayed,
            reexport_signed,
        ),
    )
    .await;

    let env = pinned_tee_env(&format!("http://{api_address}"));
    let paths = env.paths();
    enclava_cli::keyring::store_trusted_owner(&reexport_org, &reexport_owner.public)
        .expect("org owner trust fixture");
    enclava_cli::config::save_bootstrap_key(&paths, "test-org", "shell", &hex::encode([7u8; 32]))
        .expect("bootstrap key fixture");
    let password_file = paths.keys_dir.join("claim-password.txt");
    std::fs::write(&password_file, "storage-password\n").unwrap();

    // The post-binding half is this test's subject: build the client exactly
    // as the command does (attest against the stub, SPKI-pinned) and pin the
    // debug-only launch identity the development-JSON path cannot provide.
    let tee = reexport_launch_bound_tee_client(tee_address).await;
    crate::commands::ownership::claim_over_launch_bound_tee(
        &tee,
        &paths,
        "test-org",
        reexport_org,
        "shell",
        Some(&password_file),
    )
    .await
    .expect("a lost claim response must be recovered through the attested re-export");

    assert_eq!(
        enclava_cli::keys::load_app_mnemonic(&paths, "test-org", "shell").unwrap(),
        Some(REEXPORT_TEST_MNEMONIC.to_string()),
        "the re-exported mnemonic must be persisted to the protected keystore"
    );

    let recorded = tee_requests.lock().unwrap().clone();
    event_position(&recorded, "POST /.well-known/confidential/bootstrap/claim ");
    event_position(
        &recorded,
        "POST /.well-known/confidential/bootstrap/challenge {\"purpose\":\"export-mnemonic\"}",
    );
    let claim = event_position(&recorded, "POST /.well-known/confidential/bootstrap/claim ");
    let reexport_challenge = event_position(
        &recorded,
        "POST /.well-known/confidential/bootstrap/challenge {\"purpose\":\"export-mnemonic\"}",
    );
    let reexport = event_position(
        &recorded,
        "POST /.well-known/confidential/bootstrap/mnemonic ",
    );
    assert!(
        claim < reexport_challenge && reexport_challenge < reexport,
        "the re-export must mint its own purpose-tagged challenge after the lost claim: {recorded:?}"
    );
    assert_valid_reexport_proof(&recorded);
}

#[cfg(unix)]
#[tokio::test]
async fn claim_loss_without_a_reexport_surface_halts_with_the_incomplete_backup_error() {
    // Old proxy builds (no /bootstrap/mnemonic route): the halt remains, but
    // it must name the manual remedy and must never embed the mnemonic.
    let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_address =
        spawn_local_tls_server(tee_requests.clone(), reexport_tee_stub(500, 404)).await;
    let (reexport_org, reexport_owner) = reexport_org_fixture();
    let relayed = reexport_relayed_keyring(reexport_org, &reexport_owner);
    let (descriptor_payload, descriptor_signature) =
        reexport_signed_deployment(reexport_org, &reexport_owner);
    let reexport_signed = serde_json::json!({
        "descriptor_payload": descriptor_payload,
        "descriptor_signature": descriptor_signature,
    });
    let api_address = spawn_json_api_stub(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        reexport_api_stub(
            format!("https://localhost:{}", tee_address.port()),
            relayed,
            reexport_signed,
        ),
    )
    .await;

    let env = pinned_tee_env(&format!("http://{api_address}"));
    let paths = env.paths();
    enclava_cli::keyring::store_trusted_owner(&reexport_org, &reexport_owner.public)
        .expect("org owner trust fixture");
    enclava_cli::config::save_bootstrap_key(&paths, "test-org", "shell", &hex::encode([7u8; 32]))
        .expect("bootstrap key fixture");
    let password_file = paths.keys_dir.join("claim-password.txt");
    std::fs::write(&password_file, "storage-password\n").unwrap();

    let tee = reexport_launch_bound_tee_client(tee_address).await;
    let error = crate::commands::ownership::claim_over_launch_bound_tee(
        &tee,
        &paths,
        "test-org",
        reexport_org,
        "shell",
        Some(&password_file),
    )
    .await
    .expect_err("without a re-export surface the incomplete-backup halt must remain")
    .to_string();

    assert!(
        error.starts_with("ownership_committed_recovery_backup_incomplete"),
        "the halt must keep its stable code: {error}"
    );
    assert!(
        error.contains("never received"),
        "unexpected error: {error}"
    );
    assert!(
        error.contains("enclava export-mnemonic"),
        "the halt must name the manual remedy: {error}"
    );
    assert!(
        !error.contains(REEXPORT_TEST_MNEMONIC),
        "halt leaked mnemonic"
    );
    assert!(
        enclava_cli::keys::load_app_mnemonic(&paths, "test-org", "shell")
            .unwrap()
            .is_none(),
        "nothing may be persisted under the halt"
    );

    // The re-export was genuinely attempted before halting.
    let recorded = tee_requests.lock().unwrap().clone();
    event_position(
        &recorded,
        "POST /.well-known/confidential/bootstrap/mnemonic ",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn export_mnemonic_command_reexports_over_the_attested_channel_and_persists() {
    // The standalone remedy named by the halt: `enclava export-mnemonic`
    // re-obtains the one-time mnemonic later (e.g. the operator walked away
    // from the halt) and persists it exactly like a claim.
    let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_address =
        spawn_local_tls_server(tee_requests.clone(), reexport_tee_stub(500, 200)).await;
    let (reexport_org, reexport_owner) = reexport_org_fixture();
    let relayed = reexport_relayed_keyring(reexport_org, &reexport_owner);
    let (descriptor_payload, descriptor_signature) =
        reexport_signed_deployment(reexport_org, &reexport_owner);
    let reexport_signed = serde_json::json!({
        "descriptor_payload": descriptor_payload,
        "descriptor_signature": descriptor_signature,
    });
    let api_address = spawn_json_api_stub(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        reexport_api_stub(
            format!("https://localhost:{}", tee_address.port()),
            relayed,
            reexport_signed,
        ),
    )
    .await;

    let env = pinned_tee_env(&format!("http://{api_address}"));
    let paths = env.paths();
    enclava_cli::keyring::store_trusted_owner(&reexport_org, &reexport_owner.public)
        .expect("org owner trust fixture");
    enclava_cli::config::save_bootstrap_key(&paths, "test-org", "shell", &hex::encode([7u8; 32]))
        .expect("bootstrap key fixture");
    let password_file = paths.keys_dir.join("claim-password.txt");
    std::fs::write(&password_file, "storage-password\n").unwrap();

    let tee = reexport_launch_bound_tee_client(tee_address).await;
    crate::commands::ownership::export_mnemonic_over_launch_bound_tee(
        &tee,
        &paths,
        "test-org",
        reexport_org,
        "shell",
        Some(&password_file),
    )
    .await
    .expect("the standalone re-export must complete");

    assert_eq!(
        enclava_cli::keys::load_app_mnemonic(&paths, "test-org", "shell").unwrap(),
        Some(REEXPORT_TEST_MNEMONIC.to_string()),
        "the re-exported mnemonic must be persisted to the protected keystore"
    );

    let recorded = tee_requests.lock().unwrap().clone();
    assert!(
        !recorded
            .iter()
            .any(|request| request.starts_with("POST /.well-known/confidential/bootstrap/claim ")),
        "export-mnemonic must never send a claim: {recorded:?}"
    );
    event_position(
        &recorded,
        "POST /.well-known/confidential/bootstrap/challenge {\"purpose\":\"export-mnemonic\"}",
    );
    assert_valid_reexport_proof(&recorded);
}

#[test]
fn status_json_payload_carries_diagnostics_with_stable_shape() {
    let status = enclava_cli::api_types::AppStatus {
        app_name: "demo".to_string(),
        status: "running".to_string(),
        pod_phase: None,
        tee_status: Some("unlocked".to_string()),
        unlock_status: Some("unlocked".to_string()),
        domain: "demo.example".to_string(),
        last_deployed: None,
        tee_error: None,
        failed_step: None,
        observation: None,
        deployment: None,
    };

    let missing = vec!["DEBIAN_SSH_AUTHORIZED_KEYS".to_string()];
    let payload = status_json_payload(
        &status,
        &StableSshEndpointState::Ready("ssh://endpoint".to_string()),
        Some("12s"),
        Some(&missing),
    )
    .expect("serializes");
    assert_eq!(payload["app_name"], "demo");
    assert_eq!(payload["tee_status"], "unlocked");
    assert_eq!(payload["stable_ssh_endpoint"]["state"], "ready");
    assert_eq!(payload["stable_ssh_endpoint"]["endpoint"], "ssh://endpoint");
    assert_eq!(payload["tee_acme_retry_after"], "12s");
    assert_eq!(
        payload["missing_config_keys"][0],
        "DEBIAN_SSH_AUTHORIZED_KEYS"
    );
    assert!(payload["tee_error"].is_null(), "absent fields stay null");

    // Every non-ready state keeps the endpoint key as explicit null, and an
    // unverified completeness check must not read as verified-complete ([]).
    for (state, name) in [
        (StableSshEndpointState::Missing, "missing"),
        (StableSshEndpointState::Invalid, "invalid"),
        (
            StableSshEndpointState::NotStableTemplate,
            "not_stable_template",
        ),
        (StableSshEndpointState::Unknown, "unknown"),
    ] {
        let payload = status_json_payload(&status, &state, None, None).expect("serializes");
        assert_eq!(payload["stable_ssh_endpoint"]["state"], name);
        assert!(
            payload["stable_ssh_endpoint"]
                .get("endpoint")
                .is_some_and(|value| value.is_null()),
            "{name} keeps the endpoint key as null"
        );
        assert!(
            payload["missing_config_keys"].is_null(),
            "{name}: an unverified completeness check serializes as null"
        );
        assert!(payload["tee_acme_retry_after"].is_null());
    }

    let payload = status_json_payload(
        &status,
        &StableSshEndpointState::NotStableTemplate,
        None,
        Some(&[]),
    )
    .expect("serializes");
    assert_eq!(
        payload["missing_config_keys"],
        serde_json::json!([]),
        "[] means the check ran and found none missing"
    );
}

#[test]
fn bounded_tee_error_strips_controls_and_caps_length() {
    assert_eq!(
        bounded_tee_error(Some("enclava_init_failed:\u{1b}[31mred\u{7}")).as_deref(),
        Some("enclava_init_failed:[31mred")
    );
    assert_eq!(
        bounded_tee_error(Some(&"x".repeat(2000)))
            .as_deref()
            .unwrap()
            .len(),
        512
    );
    assert_eq!(bounded_tee_error(Some("\u{1b}\u{7}\u{0}")), None);
    assert_eq!(bounded_tee_error(None), None);
    assert_eq!(
        bounded_tee_error(Some("storage_error: enclava_init_failed")).as_deref(),
        Some("storage_error: enclava_init_failed")
    );
}

// --- attested-channel deploy phases ------------------------------------------
//
// The deploy flow may only read /status and deliver passwords/config over the
// SPKI-pinned client `attest_receipt_key` returns; the raw token/ownership
// client is untrusted. With no TLS-bypass env, only the pinned client can
// reach the stub TEE at all, so these tests fail if a phase skips attestation
// (missing tee:attest) or mutates over the raw client (TLS leaf check fails).

/// Isolated state with dev-JSON attestation enabled and any ambient
/// TLS-bypass env scrubbed while the shared env lock is held.
pub(crate) fn pinned_tee_env(api_url: &str) -> IsolatedStateEnv {
    let env = isolated_state_env(api_url, false);
    enable_dev_json_attestation();
    unsafe {
        std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        std::env::remove_var("ENCLAVA_TEE_ACCEPT_INVALID_CERTS");
    }
    env
}

/// Attestation answers for the failure variants: a refused endpoint, or a
/// valid-looking attestation bound to a domain the client never asked about
/// (wrong identity).
fn failing_attestation_response(path: &str, refused: bool) -> (u16, String) {
    if refused {
        return (500, "{}".to_string());
    }
    let mut body: serde_json::Value =
        serde_json::from_str(&dev_json_attestation_body(path)).unwrap();
    body["runtime_data_binding"]["domain"] = serde_json::json!("forged.example.test");
    (200, body.to_string())
}

fn event_position(recorded: &[String], needle: &str) -> usize {
    recorded
        .iter()
        .position(|event| event.contains(needle))
        .unwrap_or_else(|| panic!("{needle} missing from {recorded:?}"))
}

#[tokio::test]
async fn deploy_config_push_attests_before_writing_and_syncs_each_key() {
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_events = events.clone();
    let tee_address = spawn_local_tls_server(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        move |path| {
            if path.starts_with("/.well-known/confidential/attestation") {
                tee_events.lock().unwrap().push("tee:attest".to_string());
                (200, dev_json_attestation_body(path))
            } else if path.starts_with("/.well-known/confidential/config/") {
                tee_events.lock().unwrap().push(format!("tee:put {path}"));
                (200, "{}".to_string())
            } else {
                (404, "{}".to_string())
            }
        },
    )
    .await;
    let api_address = spawn_json_api_stub(events.clone(), move |path| {
        if path == "/apps/shell/config-token" {
            (
                200,
                serde_json::json!({
                    "token": "config-jwt",
                    "tee_url": format!("https://localhost:{}", tee_address.port()),
                    "tee_resolve_ip": "127.0.0.1"
                }),
            )
        } else if path == "/apps/shell/config/sync" {
            (200, serde_json::json!({}))
        } else {
            (404, serde_json::json!({}))
        }
    })
    .await;

    let _env = pinned_tee_env(&format!("http://{api_address}"));
    let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
    let pairs = vec![
        ("K1".to_string(), "v1".to_string()),
        ("K2".to_string(), "v2".to_string()),
    ];
    push_deploy_config(
        &api,
        "unused.example",
        "shell",
        DeploymentWait::new("deploy-1"),
        &pairs,
        &ProgressBar::hidden(),
    )
    .await
    .expect("config push over the attested channel");

    let recorded = events.lock().unwrap().clone();
    let attest = event_position(&recorded, "tee:attest");
    let k1_put = event_position(&recorded, "tee:put /.well-known/confidential/config/K1");
    let k1_sync = event_position(&recorded, "\"key_name\":\"K1\"");
    let k2_put = event_position(&recorded, "tee:put /.well-known/confidential/config/K2");
    let k2_sync = event_position(&recorded, "\"key_name\":\"K2\"");
    assert!(
        event_position(&recorded, "POST /apps/shell/config-token") < attest
            && attest < k1_put
            && k1_put < k1_sync
            && k1_sync < k2_put
            && k2_put < k2_sync,
        "the token fetch and attestation must precede every TEE write, and each write precedes its sync: {recorded:?}"
    );
}

#[tokio::test]
async fn deploy_config_push_writes_nothing_when_attestation_fails() {
    for refused in [true, false] {
        let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(tee_requests.clone(), move |path| {
            if path.starts_with("/.well-known/confidential/attestation") {
                failing_attestation_response(path, refused)
            } else {
                (200, "{}".to_string())
            }
        })
        .await;
        let api_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let api_address = spawn_json_api_stub(api_requests.clone(), move |path| {
            if path == "/apps/shell/config-token" {
                (
                    200,
                    serde_json::json!({
                        "token": "config-jwt",
                        "tee_url": format!("https://localhost:{}", tee_address.port()),
                        "tee_resolve_ip": "127.0.0.1"
                    }),
                )
            } else {
                (200, serde_json::json!({}))
            }
        })
        .await;

        let _env = pinned_tee_env(&format!("http://{api_address}"));
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let pairs = vec![("K".to_string(), "v".to_string())];
        let result = push_deploy_config(
            &api,
            "unused.example",
            "shell",
            DeploymentWait::new("deploy-1"),
            &pairs,
            &ProgressBar::hidden(),
        )
        .await;

        assert!(
            result.is_err(),
            "failed attestation (refused={refused}) must fail the config push"
        );
        {
            let requests = tee_requests.lock().unwrap();
            assert!(
                requests.len() == 1
                    && requests[0].starts_with("GET /.well-known/confidential/attestation"),
                "exactly the failed attestation may reach the TEE; no mutation (refused={refused}): {requests:?}"
            );
        }
        assert!(
            !api_requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.contains("/config/sync")),
            "no config sync may follow a failed attestation (refused={refused})"
        );
    }
}

#[tokio::test]
async fn deploy_unlock_withholds_the_password_from_a_tee_it_cannot_bind_to_the_deployment() {
    // Development JSON evidence proves the TLS channel but carries no SNP
    // report, so there is no launch identity to bind to the signed
    // deployment: the status read may happen, the password must not leave.
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let tee_events = events.clone();
    let unlocked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tee_unlocked = unlocked.clone();
    let tee_address = spawn_local_tls_server(
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        move |path| {
            if path.starts_with("/.well-known/confidential/attestation") {
                tee_events.lock().unwrap().push("tee:attest".to_string());
                (200, dev_json_attestation_body(path))
            } else if path.ends_with("/status") {
                tee_events.lock().unwrap().push("tee:status".to_string());
                let state = if tee_unlocked.load(std::sync::atomic::Ordering::SeqCst) {
                    "unlocked"
                } else {
                    "locked"
                };
                (
                    200,
                    serde_json::json!({ "unlock_state": state }).to_string(),
                )
            } else if path.ends_with("/unlock") {
                tee_unlocked.store(true, std::sync::atomic::Ordering::SeqCst);
                tee_events.lock().unwrap().push("tee:unlock".to_string());
                (200, "{}".to_string())
            } else {
                (404, "{}".to_string())
            }
        },
    )
    .await;
    // The platform relays the org's owner-signed keyring and no deployment.
    let org_id = Uuid::new_v4();
    let owner = enclava_cli::keys::UserSigningKey::generate(Uuid::new_v4());
    let keyring = enclava_cli::keyring::sign_keyring(
        &owner,
        enclava_cli::keyring::single_member_keyring(
            org_id,
            1,
            &owner,
            enclava_cli::keyring::Role::Owner,
            chrono::Utc::now(),
        ),
    );
    let relayed_keyring = serde_json::json!({
        "keyring_payload": keyring.keyring,
        "signature": hex::encode(keyring.signature.to_bytes()),
    });
    let api_address = spawn_json_api_stub(events.clone(), move |path| {
        if path == "/apps/shell/unlock/endpoint" {
            (
                200,
                serde_json::json!({
                    "tee_url": format!("https://localhost:{}", tee_address.port()),
                    "tee_resolve_ip": "127.0.0.1",
                    "unlock_endpoint": format!("https://localhost:{}/unlock", tee_address.port()),
                    "claim_endpoint": format!("https://localhost:{}/bootstrap/claim", tee_address.port()),
                    "org_keyring": relayed_keyring,
                    "signed_deployments": [],
                }),
            )
        } else if path == "/users/me" {
            (
                200,
                serde_json::json!({
                    "user_id": owner.user_id,
                    "display_name": "owner",
                    "active_org": {
                        "id": org_id,
                        "name": "acme",
                        "display_name": null,
                        "role": "owner",
                        "is_personal": false,
                    },
                    "orgs": [],
                }),
            )
        } else {
            (404, serde_json::json!({}))
        }
    })
    .await;

    let env = pinned_tee_env(&format!("http://{api_address}"));
    let password_file = env.paths().root.join("storage-password");
    std::fs::write(&password_file, "hunter2\n").unwrap();
    let storage_password = StoragePasswordInput::from_file_option(Some(&password_file)).unwrap();
    let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
    let expectation = TrustedDeploymentExpectation {
        deploy_id: "deploy-1".to_string(),
        expected_cc_init_data_hash: [0x22; 32],
        expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
            [0x11; 48],
        ),
        created_at: chrono::Utc::now(),
    };
    for (deployment, pin_owner, refusal) in [
        // Signed by this command: nothing further is fetched.
        (
            DeploymentWait::trusted("deploy-1", Some(&expectation)),
            false,
            "TEE launch identity does not match any deployment signed by your organization",
        ),
        // Resumed wait on a machine that never pinned the org owner key.
        (
            DeploymentWait::new("deploy-1"),
            false,
            "org owner key is not trusted on this machine",
        ),
        // Resumed wait with the owner pinned: the relayed keyring verifies,
        // and the platform offers no deployment signed under it.
        (
            DeploymentWait::new("deploy-1"),
            true,
            "no deployment for shell signed by a current deployer of your organization (0 offered)",
        ),
    ] {
        if pin_owner {
            enclava_cli::keyring::store_trusted_owner(&org_id, &owner.public).unwrap();
        }
        events.lock().unwrap().clear();
        let error = ensure_password_storage_unlocked_for_config(
            &api,
            "shell",
            deployment,
            &ProgressBar::hidden(),
            &storage_password,
            None,
        )
        .await
        .expect_err("an unbound TEE must not be unlocked")
        .to_string();
        assert!(error.contains(refusal), "unexpected refusal: {error}");
        assert!(
            error.to_lowercase().contains("nothing was sent to the tee"),
            "unexpected refusal: {error}"
        );

        let recorded = events.lock().unwrap().clone();
        let attest = event_position(&recorded, "tee:attest");
        let status = event_position(&recorded, "tee:status");
        assert!(
            event_position(&recorded, "GET /apps/shell/unlock/endpoint") < attest
                && attest < status,
            "attestation must precede the status read: {recorded:?}"
        );
        assert!(
            !recorded.iter().any(|event| event == "tee:unlock"),
            "the password must not reach a TEE without a bound launch identity: {recorded:?}"
        );
    }
    assert!(!unlocked.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn deploy_unlock_touches_nothing_when_attestation_fails() {
    for refused in [true, false] {
        let tee_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(tee_requests.clone(), move |path| {
            if path.starts_with("/.well-known/confidential/attestation") {
                failing_attestation_response(path, refused)
            } else {
                (200, "{}".to_string())
            }
        })
        .await;
        let api_address = spawn_json_api_stub(
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            move |path| {
                if path == "/apps/shell/unlock/endpoint" {
                    (
                        200,
                        serde_json::json!({
                            "tee_url": format!("https://localhost:{}", tee_address.port()),
                            "tee_resolve_ip": "127.0.0.1",
                            "unlock_endpoint": format!("https://localhost:{}/unlock", tee_address.port()),
                            "claim_endpoint": format!("https://localhost:{}/bootstrap/claim", tee_address.port()),
                        }),
                    )
                } else {
                    (404, serde_json::json!({}))
                }
            },
        )
        .await;

        let env = pinned_tee_env(&format!("http://{api_address}"));
        let password_file = env.paths().root.join("storage-password");
        std::fs::write(&password_file, "hunter2\n").unwrap();
        let storage_password =
            StoragePasswordInput::from_file_option(Some(&password_file)).unwrap();
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let result = ensure_password_storage_unlocked_for_config(
            &api,
            "shell",
            DeploymentWait::new("deploy-1"),
            &ProgressBar::hidden(),
            &storage_password,
            None,
        )
        .await;

        assert!(
            result.is_err(),
            "failed attestation (refused={refused}) must fail the unlock phase"
        );
        {
            let requests = tee_requests.lock().unwrap();
            assert!(
                requests.len() == 1
                    && requests[0].starts_with("GET /.well-known/confidential/attestation"),
                "exactly the failed attestation may reach the TEE; no status read or unlock (refused={refused}): {requests:?}"
            );
        }
    }
}

#[test]
fn log_key_json_entries_share_one_stable_shape_across_scopes() {
    let app_key = LogEncryptionKey {
        key_id: "logs-a".to_string(),
        algorithm: "x25519".to_string(),
        public_key_base64url: "pub".to_string(),
        public_key_sha256: "sha".to_string(),
        label: Some("laptop".to_string()),
        status: "active".to_string(),
        active_for_app: true,
        selected_at: Some("2026-01-01T00:00:00Z".to_string()),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        revoked_at: None,
    };
    let org_key = OrgLogEncryptionKey {
        key_id: "logs-b".to_string(),
        algorithm: "x25519".to_string(),
        public_key_base64url: "pub".to_string(),
        public_key_sha256: "sha".to_string(),
        label: None,
        status: "active".to_string(),
        selected_by_count: 2,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        revoked_at: None,
    };

    let app_payload = log_key_list_json_payload(
        "app",
        Some("demo"),
        Some("logs-a"),
        vec![app_log_key_json(&app_key)],
    );
    let org_payload =
        log_key_list_json_payload("org", None, None, vec![org_log_key_json(&org_key)]);

    // Envelope: every key always present in both scopes; scope-inapplicable
    // fields are null, never missing.
    for (payload, scope) in [(&app_payload, "app"), (&org_payload, "org")] {
        assert_eq!(payload["scope"], serde_json::json!(scope));
        for field in ["app_name", "active_key_id"] {
            assert!(
                payload.get(field).is_some(),
                "{scope}: {field} must be present"
            );
        }
    }
    assert_eq!(app_payload["app_name"], serde_json::json!("demo"));
    assert_eq!(org_payload["app_name"], serde_json::Value::Null);
    assert_eq!(org_payload["active_key_id"], serde_json::Value::Null);

    // Entries: one shape for both modes — same 11 fields, mode-only fields null.
    let app_entry = &app_payload["keys"][0];
    let org_entry = &org_payload["keys"][0];
    for entry in [app_entry, org_entry] {
        for field in [
            "key_id",
            "algorithm",
            "public_key_base64url",
            "public_key_sha256",
            "label",
            "status",
            "created_at",
            "revoked_at",
            "active_for_app",
            "selected_at",
            "selected_by_count",
        ] {
            assert!(
                entry.get(field).is_some(),
                "entry field {field} must be present"
            );
        }
    }
    assert_eq!(app_entry["active_for_app"], serde_json::json!(true));
    assert_eq!(
        app_entry["selected_at"],
        serde_json::json!("2026-01-01T00:00:00Z")
    );
    assert_eq!(app_entry["selected_by_count"], serde_json::Value::Null);
    assert_eq!(org_entry["active_for_app"], serde_json::Value::Null);
    assert_eq!(org_entry["selected_at"], serde_json::Value::Null);
    assert_eq!(org_entry["selected_by_count"], serde_json::json!(2));
}

// ---------------------------------------------------------------------------
// Contract v1 (policy-templates#23): guest-pull pod-supplemental-group
// discovery in the CLI signing flow.
// ---------------------------------------------------------------------------

pub(crate) fn pod_groups_descriptor_fixture() -> enclava_cli::descriptor::DeploymentDescriptor {
    serde_json::from_value(serde_json::json!({
        "schema_version": "v1",
        "org_id": "11111111-1111-1111-1111-111111111111",
        "org_slug": "golden-org",
        "app_id": "22222222-2222-2222-2222-222222222222",
        "app_name": "golden-app",
        "deploy_id": "33333333-3333-3333-3333-333333333333",
        "created_at": "2026-01-01T00:00:00Z",
        "nonce": "00".repeat(32),
        "app_domain": "golden.example",
        "tee_domain": "tee.golden.example",
        "custom_domains": [],
        "namespace": "ns",
        "service_account": "sa",
        "identity_hash": "11".repeat(32),
        "image_ref": "ghcr.io/acme/golden",
        "image_digest": format!("sha256:{}", "22".repeat(32)),
        "signer_identity": {"subject": "s", "issuer": "i"},
        "oci_runtime_spec": {
            "command": [], "args": [], "env": [], "ports": [], "mounts": [],
            "capabilities": {"add": [], "drop": []},
            "security_context": {"run_as_user": 10001, "run_as_group": 10001, "read_only_root_fs": true, "allow_privilege_escalation": false, "privileged": false},
            "resources": {}
        },
        "sidecars": {
            "attestation_proxy_digest": format!("sha256:{}", "33".repeat(32)),
            "caddy_digest": format!("sha256:{}", "44".repeat(32))
        },
        "api_signing_pubkey": "pub",
        "independent_verification": true,
        "expected_firmware_measurement": "55".repeat(32),
        "expected_runtime_class": "rc",
        "kbs_resource_path": "default/x/seed",
        "unlock_mode": "password",
        "policy_template_id": "pt",
        "policy_template_sha256": "66".repeat(32),
        "platform_release_version": "v9",
        "expected_agent_policy_hash": "77".repeat(32),
        "expected_cc_init_data_hash": "88".repeat(32),
        "expected_kbs_policy_hash": "99".repeat(32),
    }))
    .expect("parse descriptor fixture")
}

/// Read one full HTTP request: headers, then exactly Content-Length body
/// bytes. A single `read` can return a partial request, which would make
/// the JSON assertions pass vacuously.
async fn read_full_http_request(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut request = Vec::new();
    let mut byte_buf = [0u8; 4096];
    let headers_end = loop {
        let n = stream.read(&mut byte_buf).await.unwrap();
        assert!(n > 0, "the client must send a request");
        request.extend_from_slice(&byte_buf[..n]);
        if let Some(pos) = find_subsequence(&request, b"\r\n\r\n") {
            break pos;
        }
    };
    let headers = String::from_utf8_lossy(&request[..headers_end]).to_string();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let total = headers_end + 4 + content_length;
    while request.len() < total {
        let n = stream.read(&mut byte_buf).await.unwrap();
        assert!(n > 0, "the request body must arrive complete");
        request.extend_from_slice(&byte_buf[..n]);
    }
    String::from_utf8_lossy(&request).to_string()
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A single-request HTTP fixture for /agent-policy: records the raw request
/// body, replies with `policy_text` (hash computed locally) plus optional
/// discovered groups, and returns the captured request for assertions.
async fn agent_policy_fixture(
    policy_text: &str,
    pod_supplemental_groups: Option<Vec<i64>>,
) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use sha2::Digest;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let text = policy_text.to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_full_http_request(&mut stream).await;
            let _ = tx.send(request);
            let mut policy = text.clone();
            let sha: String = hex::encode(sha2::Sha256::digest(policy.as_bytes()));
            if let Some(groups) = &pod_supplemental_groups {
                policy = serde_json::json!({
                    "agent_policy_text": policy,
                    "agent_policy_sha256": sha,
                    "genpolicy_version_pin": "test-genpolicy",
                    "log_encryption": null,
                    "pod_supplemental_groups": groups,
                })
                .to_string();
            } else {
                policy = serde_json::json!({
                    "agent_policy_text": policy,
                    "agent_policy_sha256": sha,
                    "genpolicy_version_pin": "test-genpolicy",
                })
                .to_string();
            }
            let body = policy;
            use tokio::io::AsyncWriteExt;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    // The first request is drained by the CALLER after the fetch: awaiting
    // it here would deadlock (nothing has sent a request yet).
    (format!("http://{addr}"), rx)
}

#[tokio::test]
async fn discovery_merges_canonicalizes_and_re_calls_before_any_hash() {
    // (e) The discovery loop: first call reports [27, 6, 0, 27] (unsorted,
    // duplicated); the CLI canonicalizes to [0, 6, 27], sets it on the
    // descriptor, and RE-CALLS; only the re-call's policy is used. The
    // request bodies prove the re-call carried the declared groups.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    let first_policy = "package agent_policy\n// first\n".to_string();
    let second_policy = "package agent_policy\n// final (re-call)\n".to_string();
    let discovered = vec![27, 6, 0, 27];
    let first_policy_wire = first_policy.clone();
    let second_policy_wire = second_policy.clone();
    tokio::spawn(async move {
        let mut round = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_full_http_request(&mut stream).await;
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let payload: serde_json::Value = serde_json::from_str(&body).unwrap();
            let _ = tx.send(payload.clone());
            round += 1;
            let policy_text = if round == 1 {
                first_policy_wire.clone()
            } else {
                second_policy_wire.clone()
            };
            let groups = if round == 1 {
                Some(discovered.clone())
            } else {
                None
            };
            let sha: String = hex::encode(sha2::Sha256::digest(policy_text.as_bytes()));
            let mut response = serde_json::json!({
                "agent_policy_text": policy_text,
                "agent_policy_sha256": sha,
                "genpolicy_version_pin": "test-genpolicy",
            });
            if let Some(groups) = groups {
                response["pod_supplemental_groups"] = serde_json::json!(groups);
            }
            let body = response.to_string();
            use tokio::io::AsyncWriteExt;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let release = test_release();
    let mut descriptor = pod_groups_descriptor_fixture();
    let pre_hash = enclava_cli::descriptor::descriptor_core_hash(&descriptor);

    // Bounded: fail fast instead of hanging if a mock never answers.
    let (policy, log_encryption) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch_policy_with_group_discovery(
            &api,
            &release,
            &mut descriptor,
            PreflightCapabilities {
                pod_supplemental_groups: true,
                runtime_class_resolution: false,
            },
        ),
    )
    .await
    .expect("the discovery flow must complete")
    .expect("discovery flow");

    let first_request = rx.recv().await.expect("first request");
    let second_request = rx.recv().await.expect("re-call request");
    assert_eq!(
        first_request["supports_pod_supplemental_groups"],
        serde_json::json!(true)
    );
    assert!(
        first_request["descriptor"]
            .get("pod_supplemental_groups")
            .is_none(),
        "the FIRST call carries no declared groups"
    );
    assert_eq!(
        second_request["descriptor"]["pod_supplemental_groups"],
        serde_json::json!([0, 6, 27]),
        "the re-call carries the CANONICAL declared groups"
    );
    assert_eq!(
        second_request["supports_pod_supplemental_groups"],
        serde_json::json!(true)
    );
    assert_eq!(descriptor.pod_supplemental_groups, Some(vec![0, 6, 27]));
    assert_eq!(policy.policy_text, second_policy);
    assert!(log_encryption.is_none());
    // (e) The hash is computed AFTER the merge: the descriptor mutated by
    // the loop is the one the caller hashes, and it differs from the
    // pre-discovery hash.
    let post_hash = enclava_cli::descriptor::descriptor_core_hash(&descriptor);
    assert_ne!(
        pre_hash, post_hash,
        "the merged groups change the core hash"
    );
    assert_eq!(
        policy.policy_sha256.as_slice(),
        &sha2::Sha256::digest(second_policy.as_bytes())[..]
    );
}

#[tokio::test]
async fn discovery_is_disabled_without_the_capability() {
    // (f) Capability false: a single call, the request carries NEITHER the
    // capability flag NOR the descriptor field (legacy bytes), and a
    // response with discovered groups is ignored (no merge, no re-call).
    let (base, mut captured_rx) =
        agent_policy_fixture("package agent_policy\n// legacy\n", Some(vec![27])).await;
    let api = ApiClient::new(&base, Some("test-token".to_string()));
    let release = test_release();
    let mut descriptor = pod_groups_descriptor_fixture();
    // Bounded: a mock that never answers must fail fast, not hang.
    let fetched = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch_policy_with_group_discovery(
            &api,
            &release,
            &mut descriptor,
            PreflightCapabilities {
                pod_supplemental_groups: false,
                runtime_class_resolution: false,
            },
        ),
    )
    .await
    .expect("the legacy single call must complete");
    let (policy, _) = fetched.expect("legacy single call");
    let captured = captured_rx
        .recv()
        .await
        .expect("the fixture captured exactly one request");
    assert!(!captured.contains("supports_pod_supplemental_groups"));
    assert!(!captured.contains("pod_supplemental_groups"));
    // The fixture's server task keeps the sender alive, so "no second
    // request" is asserted with a bounded wait, not an unbounded recv.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), captured_rx.recv())
            .await
            .is_err(),
        "exactly ONE request, no re-call"
    );
    assert_eq!(policy.policy_text, "package agent_policy\n// legacy\n");
    assert_eq!(descriptor.pod_supplemental_groups, None);
}

#[tokio::test]
async fn discovery_fails_closed_on_invalid_discovered_groups() {
    // A discovered list missing the platform baseline 6 fails closed; the
    // descriptor is NOT mutated.
    let (base, _captured) =
        agent_policy_fixture("package agent_policy\n// x\n", Some(vec![0, 27])).await;
    let api = ApiClient::new(&base, Some("test-token".to_string()));
    let release = test_release();
    let mut descriptor = pod_groups_descriptor_fixture();
    // Bounded: fail fast instead of hanging if the fixture never answers.
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch_policy_with_group_discovery(
            &api,
            &release,
            &mut descriptor,
            PreflightCapabilities {
                pod_supplemental_groups: true,
                runtime_class_resolution: false,
            },
        ),
    )
    .await
    .expect("the invalid-groups call must complete")
    .expect_err("invalid discovered groups fail closed");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("discovered pod_supplemental_groups"));
    assert_eq!(descriptor.pod_supplemental_groups, None);
}

/// A platform that answers each /agent-policy call with the next scripted
/// body and hands every request body back to the test.
async fn scripted_agent_policy_api(
    answers: Vec<serde_json::Value>,
) -> (
    ApiClient,
    tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    tokio::spawn(async move {
        let mut answers = answers.into_iter();
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_full_http_request(&mut stream).await;
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let _ = tx.send(serde_json::from_str(&body).unwrap());
            let body = answers
                .next()
                .expect("the CLI made a call the platform script does not answer")
                .to_string();
            use tokio::io::AsyncWriteExt;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (
        ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string())),
        rx,
    )
}

fn scripted_policy_answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "agent_policy_text": text,
        "agent_policy_sha256": hex::encode(sha2::Sha256::digest(text.as_bytes())),
        "genpolicy_version_pin": "test-genpolicy",
    })
}

/// The golden descriptor as the CLI drafts it for a 1Gi app: the release's
/// class, and the fixed 512Mi request under the 1Gi limit.
fn drafted_1gi_descriptor(
    release: &PlatformRelease,
) -> enclava_cli::descriptor::DeploymentDescriptor {
    let mut descriptor = pod_groups_descriptor_fixture();
    descriptor.expected_runtime_class = release.expected_runtime_class.clone();
    let named = |name: &str, value: &str| enclava_common::descriptor::EnvVar {
        name: name.to_string(),
        value: value.to_string(),
    };
    descriptor.oci_runtime_spec.resources = enclava_common::descriptor::Resources {
        requests: vec![named("cpu", "250m"), named("memory", "512Mi")],
        limits: vec![named("cpu", "1"), named("memory", "1Gi")],
    };
    descriptor
}

const RESOLVES_CLASS: PreflightCapabilities = PreflightCapabilities {
    pod_supplemental_groups: false,
    runtime_class_resolution: true,
};

#[tokio::test]
async fn follows_the_resolved_class_in_descriptor_and_init_data() {
    // The platform decided the small class for a 1Gi app. The CLI drafted
    // the release's class, is told the other one, sets it together with the
    // memory request, and calls again; only that call's policy is used, and
    // every hash is computed afterwards over the final descriptor.
    let release = test_release();
    let mut descriptor = drafted_1gi_descriptor(&release);
    let drafted = descriptor.clone();
    let final_policy = "package agent_policy\n// for the small class\n";
    let mut echoed = scripted_policy_answer(final_policy);
    echoed["expected_runtime_class"] = serde_json::json!("kata-qemu-snp-small");
    echoed["workload_recipe"] = serde_json::json!("tuned");
    let (api, mut requests) = scripted_agent_policy_api(vec![
        serde_json::json!({
            "expected_runtime_class": "kata-qemu-snp-small",
            "workload_recipe": "tuned",
        }),
        echoed,
    ])
    .await;

    let (policy, _log_encryption) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch_policy_with_group_discovery(&api, &release, &mut descriptor, RESOLVES_CLASS),
    )
    .await
    .expect("the class flow must complete")
    .expect("class flow");
    assert_eq!(policy.policy_text, final_policy);

    let first = requests.recv().await.unwrap();
    assert_eq!(first["supports_runtime_class_resolution"], true);
    assert_eq!(
        first["descriptor"]["expected_runtime_class"],
        "kata-qemu-snp"
    );
    let second = requests.recv().await.unwrap();
    assert_eq!(second["supports_runtime_class_resolution"], true);
    assert_eq!(
        second["descriptor"]["expected_runtime_class"],
        "kata-qemu-snp-small"
    );
    assert!(requests.try_recv().is_err(), "exactly two calls");

    // The descriptor that gets signed: the small class, requesting its whole
    // limit, and nothing else moved.
    assert_eq!(descriptor.expected_runtime_class, "kata-qemu-snp-small");
    let memory = |entries: &[enclava_common::descriptor::EnvVar]| {
        entries
            .iter()
            .find(|entry| entry.name == "memory")
            .map(|entry| entry.value.clone())
    };
    assert_eq!(
        memory(&descriptor.oci_runtime_spec.resources.requests).as_deref(),
        Some("1Gi")
    );
    assert_eq!(
        memory(&descriptor.oci_runtime_spec.resources.limits).as_deref(),
        Some("1Gi")
    );
    let mut reverted = descriptor.clone();
    reverted.expected_runtime_class = drafted.expected_runtime_class.clone();
    reverted.oci_runtime_spec.resources = drafted.oci_runtime_spec.resources.clone();
    assert_eq!(
        enclava_cli::descriptor::descriptor_canonical_bytes(&reverted),
        enclava_cli::descriptor::descriptor_canonical_bytes(&drafted)
    );

    // The signed init-data binds the class on the descriptor, where the
    // memory limit alone would still say the release's class.
    assert_eq!(
        crate::commands::app::signing::init_data_runtime_class(true, &descriptor, "1Gi"),
        "kata-qemu-snp-small"
    );
    assert_eq!(
        crate::commands::app::signing::init_data_runtime_class(false, &descriptor, "1Gi"),
        "kata-qemu-snp"
    );
}

#[tokio::test]
async fn legacy_platform_keeps_the_single_call_flow() {
    // A platform that does not declare class resolution: one call, the
    // request is the legacy body with neither capability field, and the
    // descriptor is signed exactly as drafted.
    let release = test_release();
    let mut descriptor = drafted_1gi_descriptor(&release);
    let before = enclava_cli::descriptor::descriptor_canonical_bytes(&descriptor);
    let policy_text = "package agent_policy\n// legacy\n";
    let (api, mut requests) =
        scripted_agent_policy_api(vec![scripted_policy_answer(policy_text)]).await;

    let legacy = PreflightCapabilities::of(&test_deployment_context());
    assert_eq!(
        legacy,
        PreflightCapabilities {
            pod_supplemental_groups: false,
            runtime_class_resolution: false,
        }
    );
    let (policy, _) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch_policy_with_group_discovery(&api, &release, &mut descriptor, legacy),
    )
    .await
    .expect("the legacy flow must complete")
    .expect("legacy flow");
    assert_eq!(policy.policy_text, policy_text);

    let request = requests.recv().await.unwrap();
    let keys: Vec<&str> = request
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["descriptor"], "the legacy request body");
    assert!(requests.try_recv().is_err(), "exactly one call");
    assert_eq!(
        enclava_cli::descriptor::descriptor_canonical_bytes(&descriptor),
        before
    );
    // And the init-data class is derived from the memory limit, as always.
    assert_eq!(
        crate::commands::app::signing::init_data_runtime_class(false, &descriptor, "1Gi"),
        "kata-qemu-snp"
    );
    assert_eq!(
        crate::commands::app::signing::init_data_runtime_class(false, &descriptor, "256Mi"),
        "kata-qemu-snp-small"
    );

    // A class answer to a CLI that did not ask for one is not followed.
    let mut descriptor = drafted_1gi_descriptor(&release);
    let (api, _requests) = scripted_agent_policy_api(vec![serde_json::json!({
        "expected_runtime_class": "kata-qemu-snp-small",
    })])
    .await;
    let error = fetch_policy_with_group_discovery(&api, &release, &mut descriptor, legacy)
        .await
        .expect_err("an unrequested class answer fails closed");
    assert!(error.to_string().contains("did not ask it to resolve"));
    assert_eq!(
        enclava_cli::descriptor::descriptor_canonical_bytes(&descriptor),
        before
    );
}

#[tokio::test]
async fn unknown_class_is_refused() {
    // The CLI signs only for the two classes a release runs: its own and
    // the small one. Anything else is refused before another call, with
    // the descriptor untouched.
    let release = test_release();
    for answered in ["kata-qemu-coco-dev", "runc", ""] {
        let mut descriptor = drafted_1gi_descriptor(&release);
        let before = enclava_cli::descriptor::descriptor_canonical_bytes(&descriptor);
        let (api, mut requests) = scripted_agent_policy_api(vec![serde_json::json!({
            "expected_runtime_class": answered,
            "workload_recipe": "tuned",
        })])
        .await;
        let error =
            fetch_policy_with_group_discovery(&api, &release, &mut descriptor, RESOLVES_CLASS)
                .await
                .expect_err("an unknown class is refused");
        assert!(
            error
                .to_string()
                .contains("which the signed platform release does not run"),
            "{error}"
        );
        assert!(requests.recv().await.is_some());
        assert!(requests.try_recv().is_err(), "no second call");
        assert_eq!(
            enclava_cli::descriptor::descriptor_canonical_bytes(&descriptor),
            before
        );
    }

    // A platform that keeps answering a class after the descriptor names
    // it, or echoes another class next to the policy, is refused too.
    let mut descriptor = drafted_1gi_descriptor(&release);
    let (api, _requests) = scripted_agent_policy_api(vec![
        serde_json::json!({"expected_runtime_class": "kata-qemu-snp-small"}),
        serde_json::json!({"expected_runtime_class": "kata-qemu-snp"}),
    ])
    .await;
    let error = fetch_policy_with_group_discovery(&api, &release, &mut descriptor, RESOLVES_CLASS)
        .await
        .expect_err("a second class answer fails closed");
    assert!(
        error.to_string().contains("where a policy was expected"),
        "{error}"
    );

    let mut descriptor = drafted_1gi_descriptor(&release);
    let mut echoed = scripted_policy_answer("package agent_policy\n");
    echoed["expected_runtime_class"] = serde_json::json!("kata-qemu-snp-small");
    let (api, _requests) = scripted_agent_policy_api(vec![echoed]).await;
    let error = fetch_policy_with_group_discovery(&api, &release, &mut descriptor, RESOLVES_CLASS)
        .await
        .expect_err("a policy generated for another class is refused");
    assert!(
        error
            .to_string()
            .contains("generated the policy for the runtime class"),
        "{error}"
    );

    // Applying the release's own class restores the standard request.
    let mut descriptor = drafted_1gi_descriptor(&release);
    apply_resolved_runtime_class(&mut descriptor, &release, "kata-qemu-snp-small").unwrap();
    apply_resolved_runtime_class(&mut descriptor, &release, "kata-qemu-snp").unwrap();
    assert_eq!(
        enclava_cli::descriptor::descriptor_canonical_bytes(&descriptor),
        enclava_cli::descriptor::descriptor_canonical_bytes(&drafted_1gi_descriptor(&release))
    );
}

#[test]
fn apply_discovered_pod_groups_canonicalizes_and_validates() {
    let mut descriptor = pod_groups_descriptor_fixture();
    apply_discovered_pod_groups(&mut descriptor, vec![27, 6, 0, 27]).unwrap();
    assert_eq!(descriptor.pod_supplemental_groups, Some(vec![0, 6, 27]));
    // Invalid lists (missing 6) fail without mutating.
    let mut invalid = pod_groups_descriptor_fixture();
    assert!(apply_discovered_pod_groups(&mut invalid, vec![0, 27]).is_err());
    assert_eq!(invalid.pod_supplemental_groups, None);
}

#[test]
fn deploy_config_load_reports_invalid_file_instead_of_missing() {
    let invalid = AppConfig::parse("[app]\nname = \"demo\"\nport = 1\n\n[extra]\nkey = 1\n");
    let err = load_deploy_app_config(invalid).unwrap_err().to_string();
    assert!(err.contains("'extra'"), "{err}");
    assert!(!err.contains("no enclava.toml found"), "{err}");

    let missing = AppConfig::load(std::path::Path::new("/nonexistent-dir/enclava.toml"));
    let err = load_deploy_app_config(missing).unwrap_err().to_string();
    assert!(err.contains("no enclava.toml found"), "{err}");
}

#[test]
fn terminal_failure_message_with_bind_stage_adds_the_storage_hint() {
    // The plain-path contract's failure mode: the init died at the
    // workload-mount bind stage. The first line stays the stable
    // PaaS-matchable form; the hint names the most common cause (the binder
    // has other failure modes and RootfulSudo runs a writable rootfs, so
    // the hint must not claim a diagnosis).
    let diagnostic = enclava_cli::tee_client::parse_terminal_bootstrap_error(&serde_json::json!({
        "bootstrap_error": {
            "error": "enclava_init_failed",
            "terminal": true,
            "retry_after": null,
            "last_init_stage": "binding workload mount namespaces",
        }
    }))
    .unwrap();
    let message = terminal_bootstrap_failure_message("demo", &diagnostic);
    assert_eq!(
        message,
        "terminal bootstrap failure for app demo: enclava_init_failed \
             (init stage: binding workload mount namespaces); \
             run `enclava status --app demo` for the latest state\n\
             hint: a common cause of a failure at this stage is a [storage] paths entry \
             the image does not contain -- the restricted profile runs a read-only root \
             filesystem, so the bind stage cannot create it"
    );
}

#[test]
fn terminal_failure_message_with_other_stage_has_no_hint() {
    // Any other init stage (or none) keeps the single-line message: the
    // hint is specific to the storage-path bind failure mode.
    for stage in [
        Some("provisioning static tls certificate"),
        Some("waiting for owner seed"),
        None,
    ] {
        let mut bootstrap_error = serde_json::json!({
            "error": "enclava_init_failed",
            "terminal": true,
            "retry_after": null,
        });
        if let Some(stage) = stage {
            bootstrap_error["last_init_stage"] = serde_json::json!(stage);
        }
        let diagnostic = enclava_cli::tee_client::parse_terminal_bootstrap_error(
            &serde_json::json!({ "bootstrap_error": bootstrap_error }),
        )
        .unwrap();
        let message = terminal_bootstrap_failure_message("demo", &diagnostic);
        assert!(
            !message.contains("hint:"),
            "stage {stage:?} must not carry the storage hint"
        );
        assert!(
            message.starts_with("terminal bootstrap failure for app demo: enclava_init_failed")
        );
        assert!(!message.contains('\n'));
    }
}

#[test]
fn default_storage_path_warning_fires_only_for_the_default() {
    // D3: the warning is value-based -- the serde default and an explicit
    // "/data" are the same contract; any other paths (including a
    // template image's /state/app-data) do not warn.
    let default_config =
        enclava_cli::app_config::AppConfig::parse("[app]\nname = \"demo\"\nport = 3000\n").unwrap();
    assert!(default_storage_path_in_play(&default_config));

    let explicit_default = enclava_cli::app_config::AppConfig::parse(
        "[app]\nname = \"demo\"\nport = 3000\n\n[storage]\npaths = [\"/data\"]\n",
    )
    .unwrap();
    assert!(default_storage_path_in_play(&explicit_default));

    let template_paths = enclava_cli::app_config::AppConfig::parse(
        "[app]\nname = \"demo\"\nport = 3000\n\n[storage]\npaths = [\"/state/app-data\"]\n",
    )
    .unwrap();
    assert!(!default_storage_path_in_play(&template_paths));

    let empty_paths = enclava_cli::app_config::AppConfig::parse(
        "[app]\nname = \"demo\"\nport = 3000\n\n[storage]\npaths = []\n",
    )
    .unwrap();
    assert!(!default_storage_path_in_play(&empty_paths));
}
#[test]
fn terminal_failure_message_with_a_step_keeps_the_pinned_prefix_and_shape() {
    // The message prefix a verifier matches stays byte-identical; the step
    // rides the stable summary after the stage, and the bind-stage hint is
    // unchanged.
    let diagnostic = enclava_cli::tee_client::parse_terminal_bootstrap_error(&serde_json::json!({
        "bootstrap_error": {
            "error": "enclava_init_failed",
            "terminal": true,
            "retry_after": null,
            "last_init_stage": "binding workload mount namespaces",
            "failed_step": "bind_target_create_failed",
        }
    }))
    .unwrap();
    let message = terminal_bootstrap_failure_message("demo", &diagnostic);
    assert!(
        message.starts_with("terminal bootstrap failure for app demo: enclava_init_failed"),
        "the verifier-matched prefix is unchanged: {message}"
    );
    assert_eq!(
        message,
        "terminal bootstrap failure for app demo: enclava_init_failed \
             (init stage: binding workload mount namespaces) \
             (failed step: bind_target_create_failed); \
             run `enclava status --app demo` for the latest state\n\
             hint: a common cause of a failure at this stage is a [storage] paths entry \
             the image does not contain -- the restricted profile runs a read-only root \
             filesystem, so the bind stage cannot create it"
    );
}

/// cap#465: a signed rollback runs the target's original (older) signed
/// descriptor, which the unlock high-water would refuse. `enclava rollback`
/// therefore drops this machine's newest-deployment mark once the platform
/// accepted the rollback -- and only then -- while the org binding stays.
#[tokio::test]
async fn rollback_clears_the_deploy_high_water_and_keeps_the_org_binding() {
    use crate::commands::deploy_binding::{
        advance_deploy_high_water, enforce_org_binding, record_org_binding,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let org_id = Uuid::new_v4();
    let other_org = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let target = Uuid::new_v4().to_string();
    let accept = std::sync::Arc::new(AtomicBool::new(false));
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (stub_accept, stub_target) = (accept.clone(), target.clone());
    let address = spawn_json_api_stub(requests.clone(), move |path| match path {
        "/users/me" => (
            200,
            serde_json::json!({
                "user_id": user_id.to_string(),
                "display_name": "tester",
                "active_org": {
                    "id": org_id.to_string(),
                    "name": "org-a",
                    "display_name": null,
                    "role": "owner",
                    "is_personal": false,
                },
                "orgs": [],
            }),
        ),
        "/apps/demo/rollback" if stub_accept.load(Ordering::SeqCst) => (
            200,
            serde_json::json!({
                "deployment_id": Uuid::new_v4().to_string(),
                "rolled_back_to": stub_target,
                "status": "pending",
            }),
        ),
        "/apps/demo/rollback" => (
            409,
            serde_json::json!({"error": "rollback target is not healthy"}),
        ),
        _ => (404, serde_json::json!({})),
    })
    .await;
    let _env = isolated_state_env(&format!("http://{address}"), false);
    let paths = CliPaths::resolve().unwrap();
    record_org_binding(&paths, &org_id, "demo").unwrap();
    let high_water = enclava_cli::descriptor::DeployHighWater {
        deploy_id: Uuid::new_v4().to_string(),
        created_at: chrono::Utc::now(),
    };
    advance_deploy_high_water(&paths, &org_id, "demo", &high_water).unwrap();

    // A rollback the platform refused changed nothing, so the mark stays.
    rollback(RollbackArgs {
        app: Some("demo".to_string()),
        to: Some(target.clone()),
    })
    .await
    .expect_err("the platform refused this rollback");
    assert_eq!(
        enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
        Some(high_water),
        "a refused rollback must not clear the mark"
    );

    // An accepted rollback drops the mark: the rolled-back (older) workload
    // can be unlocked from this machine again.
    accept.store(true, Ordering::SeqCst);
    rollback(RollbackArgs {
        app: Some("demo".to_string()),
        to: Some(target.clone()),
    })
    .await
    .expect("the platform accepted this rollback");
    assert_eq!(
        enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
        None,
        "an accepted rollback must clear the mark"
    );
    // The org binding is kept: another org reported by /users/me is still
    // refused for this app.
    let refusal = enforce_org_binding(&paths, "demo", &other_org, false)
        .expect_err("the org binding must survive the rollback");
    assert!(
        refusal.contains(&org_id.to_string()) && refusal.contains(&other_org.to_string()),
        "the refusal names both orgs: {refusal}"
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request.starts_with(&format!(
                "POST /apps/demo/rollback {{\"deployment_id\":\"{target}\"}}"
            ))),
        "the rollback went to the requested target: {:?}",
        requests.lock().unwrap()
    );
}

// --- cap#467 follow-up: the fresh-request-key guidance for a stuck first delete ---

mod destroy_authority_receipt {
    use super::*;

    #[test]
    fn first_receipt_prints_no_extra_line_and_replay_prints_the_fresh_key_line() {
        // First receipt: no guidance -- the error alone, exactly as today.
        assert!(destroy_authority_replay_guidance(false, "shell").is_none());
        // Replayed same receipt: the one guidance line the owner's option B
        // rules, naming the app and the only remedy that works.
        let line = destroy_authority_replay_guidance(true, "shell").unwrap();
        assert!(
            line.contains("retried destroy of `shell`"),
            "the line names the app: {line}"
        );
        assert!(
            line.contains("retry with a fresh request key"),
            "the line names the remedy: {line}"
        );
        assert!(
            line.contains("new attempt under the app's new authority"),
            "the line carries the ruling's wording: {line}"
        );
    }

    #[test]
    fn receipt_marker_is_per_scope_and_app_and_clears_with_the_incarnation() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        paths.ensure_dirs().unwrap();
        let scope = "https://api.example.test";
        let app = "shell";

        assert!(!destroy_authority_receipt_previously_seen(
            &paths, scope, app
        ));
        record_destroy_authority_receipt(&paths, scope, app);
        assert!(destroy_authority_receipt_previously_seen(
            &paths, scope, app
        ));

        // The marker is keyed to the same scope+name pair as the deploy
        // resume file: another app or another API scope never reads it.
        assert!(!destroy_authority_receipt_previously_seen(
            &paths, scope, "other"
        ));
        assert!(!destroy_authority_receipt_previously_seen(
            &paths,
            "https://other.example.test",
            app
        ));

        // A completed destroy clears it, so a newly created app with the
        // same name starts from a first-receipt state, not a replay.
        clear_destroy_authority_receipt(&paths, scope, app);
        assert!(!destroy_authority_receipt_previously_seen(
            &paths, scope, app
        ));

        // The recorded body is the receipt sentence, for debugging the
        // state, not a secret.
        record_destroy_authority_receipt(&paths, scope, app);
        let body =
            std::fs::read_to_string(destroy_authority_receipt_path(&paths, scope, app)).unwrap();
        assert!(body.contains(APP_DELETE_AUTHORITY_CHANGED_RECEIPT));
        assert!(body.contains("\"app\":\"shell\""));
    }
}

#[tokio::test]
async fn a_destroy_that_finds_the_app_already_gone_clears_the_authority_receipt_marker() {
    // cap#467 follow-up, devin's stale-marker finding: the 404 arm of
    // `destroy` must clear the receipt marker exactly like a completed
    // destroy, or a recreated app with the same name inherits a replay
    // label for its own first receipt.
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let api_address = spawn_json_api_stub(requests.clone(), |path| {
        // Any request other than the delete resolves as an empty 404; the
        // destroy only needs the DELETE to answer 404.
        let _ = path;
        (404, serde_json::json!({}))
    })
    .await;
    let env = isolated_state_env(&format!("http://{api_address}"), false);
    // Pin the org in the saved state so the resume scope resolves locally
    // (no /me round-trip on the stub).
    enclava_cli::config::save_config(
        &env.paths(),
        &enclava_cli::config::CliConfig {
            api_url: format!("http://{api_address}"),
            org: Some("acme".to_string()),
            org_id: Some("org-1".to_string()),
        },
    )
    .unwrap();
    let scope = crate::commands::template::template_deploy_resume_scope(
        &ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        ),
        &enclava_cli::config::load_credentials(&env.paths()).unwrap(),
        &enclava_cli::config::load_config(&env.paths()).unwrap(),
    )
    .await
    .unwrap();

    // A previous destroy of this app returned the authority-changed receipt.
    let app_name = "shell";
    record_destroy_authority_receipt(&env.paths(), &scope, app_name);
    assert!(destroy_authority_receipt_previously_seen(
        &env.paths(),
        &scope,
        app_name
    ));

    let error = destroy(DestroyArgs {
        app: Some(app_name.to_string()),
        force: true,
        abandon_teardown: false,
    })
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("API error (404)"),
        "expected the 404 to surface, got: {error}"
    );
    // The marker is gone: a recreated `shell` starts from a first receipt.
    assert!(!destroy_authority_receipt_previously_seen(
        &env.paths(),
        &scope,
        app_name
    ));
}

#[test]
fn transport_setup_errors_classify_for_retry() {
    use enclava_cli::tee_client::{TeeError, is_tee_transport_setup_error};
    for message in [
        "TEE TCP connect failed: connection refused",
        "TEE TCP connect timed out",
        "TEE TLS handshake failed: tls handshake eof",
        "TEE TLS handshake timed out",
    ] {
        assert!(
            is_tee_transport_setup_error(&TeeError::Attestation(message.to_string())),
            "a transport setup failure must retry: {message}"
        );
    }
    for error in [
        // The TEE answered: retrying cannot change the answer.
        TeeError::Attestation("nonce mismatch".to_string()),
        TeeError::Tee {
            status: 503,
            message: "unavailable".to_string(),
        },
    ] {
        assert!(
            !is_tee_transport_setup_error(&error),
            "a TEE-answered or semantic error must never retry"
        );
    }
}

/// The incident replay: the tenant edge accepts the TCP link, then drops it
/// before any TLS byte (its backend health check still holds the fresh boot
/// down), so the first handshake dies with "tls handshake eof". The very
/// next attempt must ride the window out and attest.
#[tokio::test]
async fn attest_receipt_key_rides_out_a_dropped_handshake() {
    use enclava_cli::tee_client::TEE_SETUP_RETRY_INTERVAL;
    // IsolatedStateEnv carries the env lock so no raw MutexGuard is held across
    // the awaits below.
    let _env = isolated_state_env("http://127.0.0.1:1", false);
    enable_dev_json_attestation();

    let certificate = base64::engine::general_purpose::STANDARD
        .decode(SYNTHETIC_LOCALHOST_CERT_B64)
        .unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(SYNTHETIC_LOCALHOST_KEY_B64)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(certificate)],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_count = accepts.clone();
    tokio::spawn(async move {
        let mut connections = 0usize;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            connections += 1;
            accept_count.store(connections, std::sync::atomic::Ordering::SeqCst);
            if connections == 1 {
                // Edge accepted; backend still down; the link dies before the
                // handshake completes.
                drop(stream);
                continue;
            }
            let Ok(mut tls) = acceptor.accept(stream).await else {
                continue;
            };
            use tokio::io::AsyncReadExt as _;
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => {
                        request.extend_from_slice(&chunk[..read]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let path = String::from_utf8_lossy(&request)
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            if path.starts_with("/.well-known/confidential/attestation") {
                let body = dev_json_attestation_body(&path);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                use tokio::io::AsyncWriteExt as _;
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        }
    });

    let tee = TeeClient::new_with_resolve_ip(
        &format!("https://localhost:{}", address.port()),
        Some(address.ip()),
    );
    let started = std::time::Instant::now();
    tee.attest_receipt_key()
        .await
        .expect("a dropped first handshake must ride out the connection-setup retry");
    // One retry interval passed between the dropped handshake and the
    // successful attempt, which used exactly two connections: the leaf SPKI
    // fetch and the attestation GET.
    assert!(started.elapsed() >= TEE_SETUP_RETRY_INTERVAL);
    assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test]
async fn attest_receipt_key_setup_retry_is_bounded() {
    use enclava_cli::tee_client::TEE_SETUP_RETRY_ATTEMPTS;
    // IsolatedStateEnv carries the env lock so no raw MutexGuard is held across
    // the awaits below.
    let _env = isolated_state_env("http://127.0.0.1:1", false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_count = accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            accept_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    let tee = TeeClient::new_with_resolve_ip(
        &format!("https://localhost:{}", address.port()),
        Some(address.ip()),
    );
    let error = match tee.attest_receipt_key().await {
        Ok(_) => panic!("a permanently dropped endpoint must fail"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("TEE TLS handshake failed"),
        "unexpected error: {error}"
    );
    // Exactly one connection per attempt: the bound holds, no runaway.
    assert_eq!(
        accepts.load(std::sync::atomic::Ordering::SeqCst),
        TEE_SETUP_RETRY_ATTEMPTS as usize
    );
}
// ---- cap#547 (plan B1 + B3) ------------------------------------------

/// A landed history answer inside the probe, without a server: the
/// request is fresh, so the next pump issues nothing, and its task has
/// finished before the helper returns (a spawned task is not polled until
/// the caller yields).
async fn landed_history_answer(
    history: &mut DeploymentHistoryProbe,
    result: Result<Vec<DeploymentEntry>, ApiError>,
) {
    let handle = AbortOnDropHandle::new(tokio::spawn(async move { result }));
    while !handle.is_finished() {
        tokio::task::yield_now().await;
    }
    history.in_flight.push_back(HistoryRequest {
        issued_at: std::time::Instant::now(),
        handle,
    });
}

fn unreadable_record_error(status: u16, code: &str) -> ApiError {
    ApiError::Api {
        status,
        code: Some(code.to_string()),
        message: "the platform could not read the deployment record".to_string(),
        idempotency_disposition: None,
    }
}

fn history_entry(id: &str, status: &str, code: Option<&str>) -> DeploymentEntry {
    DeploymentEntry {
        id: id.to_string(),
        status: status.to_string(),
        image_digest: None,
        error_message: code.map(str::to_string),
        template_slug: None,
        template_version: None,
        template_expected: Default::default(),
        created_at: "2026-12-14T20:00:00Z".to_string(),
        completed_at: Some("2026-12-14T20:01:00Z".to_string()),
        reconciled_status: None,
    }
}

fn failed_history_entry(id: &str, code: &str) -> DeploymentEntry {
    history_entry(id, "failed", Some(code))
}

#[tokio::test]
async fn swallowed_probe_error_is_logged_once() {
    let api = ApiClient::new("http://127.0.0.1:9", Some("test".to_string()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut history = DeploymentHistoryProbe::new();

    // The issue #547 case: the record read lands as a retryable error.
    landed_history_answer(
        &mut history,
        Err(unreadable_record_error(503, "kubernetes_api_error")),
    )
    .await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .expect("a retryable read error is swallowed, never the wait's verdict");
    assert_eq!(
        history
            .take_warning()
            .expect("the swallowed error is named once"),
        "WARNING: deployment record unreadable: kubernetes_api_error; still waiting"
    );
    assert!(
        history.take_warning().is_none(),
        "nothing is pending until another error is swallowed"
    );

    // The same code again, for the whole window: no second line.
    landed_history_answer(
        &mut history,
        Err(unreadable_record_error(503, "kubernetes_api_error")),
    )
    .await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .unwrap();
    assert!(
        history.take_warning().is_none(),
        "the same error code is logged once per wait"
    );

    // A different failure is a different line: a status without a code,
    // then a transport failure by its class.
    landed_history_answer(&mut history, Err(unreadable_record_error(429, ""))).await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .unwrap();
    assert_eq!(
        history.take_warning().unwrap(),
        "WARNING: deployment record unreadable: http_429; still waiting"
    );
    // A real transport failure from this reqwest: a refused connect.
    let transport = reqwest::get("http://127.0.0.1:9/")
        .await
        .expect_err("nothing listens on port 9");
    landed_history_answer(&mut history, Err(ApiError::Http(transport))).await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .unwrap();
    assert_eq!(
        history.take_warning().unwrap(),
        "WARNING: deployment record unreadable: transport_error; still waiting"
    );
}

#[tokio::test]
async fn deployment_history_failure_ends_the_wait_on_a_failed_record() {
    let api = ApiClient::new("http://127.0.0.1:9", Some("test".to_string()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut history = DeploymentHistoryProbe::new();
    // The redeploy cases of issue #547: the row is `failed` with the
    // apply failure's code, for the id the wait expects.
    landed_history_answer(
        &mut history,
        Ok(vec![
            failed_history_entry("deploy-1", "kubernetes_api_error"),
            failed_history_entry("deploy-0", "kubernetes_api_error"),
        ]),
    )
    .await;
    let error =
        fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect_err("a failed record for the waited id ends the wait");
    assert_eq!(
        error.to_string(),
        "deployment deploy-1 failed: kubernetes_api_error"
    );
    assert!(
        history.take_warning().is_none(),
        "a terminal record is a verdict, not a swallowed error"
    );
}

#[tokio::test]
async fn non_retryable_read_error_is_neither_swallowed_nor_named() {
    let api = ApiClient::new("http://127.0.0.1:9", Some("test".to_string()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut history = DeploymentHistoryProbe::new();
    landed_history_answer(
        &mut history,
        Err(unreadable_record_error(400, "bad_request")),
    )
    .await;
    assert!(
        fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .is_err(),
        "a non-retryable error is the wait's verdict, as before"
    );
    assert!(history.take_warning().is_none());
}

#[tokio::test]
async fn success_gate_names_the_read_error_it_swallows() {
    // The gate forces a fresh request of its own; a listener that accepts
    // and never answers keeps that one in flight for the whole test, so the
    // only landed answer is the swallowed error below.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
    let api = ApiClient::new(&format!("http://{address}"), Some("test".to_string()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut history = DeploymentHistoryProbe::new();
    landed_history_answer(
        &mut history,
        Err(unreadable_record_error(503, "kubernetes_api_error")),
    )
    .await;
    let gate =
        reconcile_success_with_deployment_history(&api, "demo", "deploy-1", deadline, &mut history)
            .await
            .expect("a retryable read error leaves the gate inconclusive, not failed");
    assert_eq!(gate, SuccessGate::Inconclusive);
    assert_eq!(
        history.take_warning().unwrap(),
        "WARNING: deployment record unreadable: kubernetes_api_error; still waiting"
    );
}

#[test]
fn status_names_the_newest_deployments_recorded_failure() {
    // B3: the newest entry is failed - the issue's redeploy cases.
    let line = latest_deployment_failure_line(&[
        failed_history_entry("deploy-7", "kubernetes_api_error"),
        history_entry("deploy-6", "succeeded", None),
    ])
    .expect("a failed newest deployment is named");
    assert_eq!(
        line,
        "Deployment: latest deployment deploy-7: failed - kubernetes_api_error"
    );
    // Only the newest counts: an older failure behind a healthy or
    // rolling newest deployment adds nothing (history, not current state).
    assert!(
        latest_deployment_failure_line(&[
            history_entry("deploy-7", "succeeded", None),
            failed_history_entry("deploy-6", "signed_policy_budget_exceeded"),
        ])
        .is_none()
    );
    assert!(
        latest_deployment_failure_line(&[
            history_entry("deploy-7", "watching", None),
            failed_history_entry("deploy-6", "signed_policy_budget_exceeded"),
        ])
        .is_none()
    );
    assert!(latest_deployment_failure_line(&[]).is_none());
    // A failed record without a message still names the failure.
    let mut bare = history_entry("deploy-8", "failed", None);
    bare.completed_at = None;
    assert_eq!(
        latest_deployment_failure_line(&[bare]).unwrap(),
        "Deployment: latest deployment deploy-8: failed - deployment failed"
    );
    // Bounded like every rendered field: controls stripped, length capped.
    let mut hostile = failed_history_entry("deploy-9", "kubernetes_api_error");
    hostile.id = "deploy-9\u{1b}[31m".to_string();
    hostile.error_message = Some("x".repeat(TEE_ERROR_MAX_CHARS + 40));
    let line = latest_deployment_failure_line(&[hostile]).unwrap();
    assert!(line.contains("deploy-9[31m: failed - "));
    assert_eq!(line.matches('x').count(), TEE_ERROR_MAX_CHARS);
}

#[tokio::test]
async fn swallowed_probe_errors_are_reported_in_note_order() {
    // cap#552 return round (S1): two distinct codes noted before one
    // print - the success gate's back-to-back loop is exactly this shape -
    // both print, in note order; neither prints again in this wait.
    let api = ApiClient::new("http://127.0.0.1:9", Some("test".to_string()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut history = DeploymentHistoryProbe::new();
    landed_history_answer(
        &mut history,
        Err(unreadable_record_error(503, "kubernetes_api_error")),
    )
    .await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .unwrap();
    let transport = reqwest::get("http://127.0.0.1:9/")
        .await
        .expect_err("nothing listens on port 9");
    landed_history_answer(&mut history, Err(ApiError::Http(transport))).await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .unwrap();
    assert_eq!(
        history.take_warning().unwrap(),
        "WARNING: deployment record unreadable: kubernetes_api_error; still waiting"
    );
    assert_eq!(
        history.take_warning().unwrap(),
        "WARNING: deployment record unreadable: transport_error; still waiting"
    );
    assert!(
        history.take_warning().is_none(),
        "the queue holds one line per distinct code"
    );
    // A repeat of either code: nothing more in this wait.
    landed_history_answer(
        &mut history,
        Err(unreadable_record_error(503, "kubernetes_api_error")),
    )
    .await;
    fail_if_template_deployment_failed(&api, "demo", "deploy-1", deadline, &mut history)
        .await
        .unwrap();
    assert!(history.take_warning().is_none());
}

fn deployment_record_answer(status: &str) -> String {
    http_answer(
        "200 OK",
        &format!(
            "[{{\"id\":\"deploy-1\",\"status\":\"{status}\",\"created_at\":\"2026-12-14T20:00:00Z\"}}]"
        ),
    )
}

fn unreadable_record_answer(status: u16, code: &str) -> String {
    http_answer(
        &format!("{status} Error"),
        &format!(
            "{{\"error\":\"{code}\",\"message\":\"the platform could not read the deployment record\"}}"
        ),
    )
}

fn http_answer(status_line: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A loopback API whose `/apps/demo/deployments` answers from `answers`, in
/// order (then 404), and answers 404 to every other path - the diagnostic
/// probe of the health wait reads that as "no terminal diagnostic".
async fn spawn_deployment_record_stub(mut answers: std::collections::VecDeque<String>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let path = head.split_whitespace().nth(1).unwrap_or("");
            let answer =
                if path.starts_with("/apps/demo/deployments") && !path.contains("/diagnostics") {
                    answers
                        .pop_front()
                        .unwrap_or_else(|| unreadable_record_answer(404, "not_found"))
                } else {
                    unreadable_record_answer(404, "not_found")
                };
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    format!("http://{address}")
}

fn wait_progress_bar() -> indicatif::ProgressBar {
    indicatif::ProgressBar::hidden()
}

const RETRY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const RETRY_POLL: std::time::Duration = std::time::Duration::from_millis(5);

async fn run_apply_start_wait(
    api: &ApiClient,
    pb: &indicatif::ProgressBar,
) -> Result<(), Box<dyn std::error::Error>> {
    wait_for_deployment_apply_start(api, "demo", "deploy-1", RETRY_WAIT, RETRY_POLL, pb).await
}

async fn run_completion_wait(
    api: &ApiClient,
    pb: &indicatif::ProgressBar,
) -> Result<(), Box<dyn std::error::Error>> {
    wait_for_deployment_completion(
        api,
        "demo",
        DeploymentWait::new("deploy-1"),
        RETRY_WAIT,
        RETRY_POLL,
        pb,
    )
    .await
}

const GATE_WARNING: &str =
    "WARNING: deployment record unreadable: kubernetes_api_error; still waiting";

/// Scenario runner for both `enclava deploy` waits (cap#552 return round,
/// S2): the answers are what the record read returns, iteration by
/// iteration; the last answer is always a failed record so the wait ends in
/// a verdict. Yields the WARN lines printed and the error. (The progress
/// line is not observable after the wait: the waits pick answers up without
/// blocking, so the line set on any one iteration is overwritten by the
/// next iteration's "waiting for record" before the verdict - the retrying
/// line itself is unit-tested in `retrying_line_names_a_retryable_code_once`.)
macro_rules! deploy_wait_scenario {
    ($run:ident, [$($answer:expr),* $(,)?] $(,)?) => {{
        let mut answers: Vec<String> = vec![$($answer),*];
        answers.push(deployment_record_answer("failed"));
        let base = spawn_deployment_record_stub(answers.into()).await;
        let api = ApiClient::new(&base, Some("test".to_string()));
        let pb = wait_progress_bar();
        let _ = take_reported_warnings();
        let error = $run(&api, &pb)
            .await
            .expect_err("the failed record ends every scenario");
        (take_reported_warnings(), error.to_string())
    }};
}

#[tokio::test]
async fn apply_start_wait_reports_the_gates_swallowed_error_once() {
    let (warnings, error) = deploy_wait_scenario!(
        run_apply_start_wait,
        [
            deployment_record_answer("applying"),
            unreadable_record_answer(503, "kubernetes_api_error"),
        ],
    );
    assert_eq!(
        error,
        "deployment deploy-1 failed: deployment failed before apply"
    );
    assert_eq!(
        warnings,
        vec![GATE_WARNING],
        "the gate's line prints exactly once"
    );
}

#[tokio::test]
async fn apply_start_wait_names_a_retryable_read_error_once() {
    // One retryable 503: named on the retrying line, and the WARN line
    // prints once.
    let (warnings, _) = deploy_wait_scenario!(
        run_apply_start_wait,
        [unreadable_record_answer(503, "kubernetes_api_error")],
    );
    assert_eq!(warnings, vec![GATE_WARNING]);
    // The same code again on the next check: no second line, and the
    // retrying line is the bare one again.
    let (warnings, _) = deploy_wait_scenario!(
        run_apply_start_wait,
        [
            unreadable_record_answer(503, "kubernetes_api_error"),
            unreadable_record_answer(503, "kubernetes_api_error"),
        ],
    );
    assert_eq!(warnings, vec![GATE_WARNING], "once per code per wait");
}

#[tokio::test]
async fn apply_start_wait_keeps_the_bare_line_for_a_non_retryable_error() {
    let (warnings, _) = deploy_wait_scenario!(
        run_apply_start_wait,
        [unreadable_record_answer(400, "bad_request")],
    );
    assert!(warnings.is_empty(), "a non-retryable error is not named");
}

#[tokio::test]
async fn completion_wait_reports_the_gates_swallowed_error_once() {
    let (warnings, error) = deploy_wait_scenario!(
        run_completion_wait,
        [
            deployment_record_answer("healthy"),
            unreadable_record_answer(503, "kubernetes_api_error"),
        ],
    );
    assert_eq!(error, "deployment deploy-1 failed: deployment failed");
    assert_eq!(
        warnings,
        vec![GATE_WARNING],
        "the gate's line prints exactly once"
    );
}

#[tokio::test]
async fn completion_wait_names_a_retryable_read_error_once() {
    let (warnings, _) = deploy_wait_scenario!(
        run_completion_wait,
        [unreadable_record_answer(503, "kubernetes_api_error")],
    );
    assert_eq!(warnings, vec![GATE_WARNING]);
    let (warnings, _) = deploy_wait_scenario!(
        run_completion_wait,
        [
            unreadable_record_answer(503, "kubernetes_api_error"),
            unreadable_record_answer(503, "kubernetes_api_error"),
        ],
    );
    assert_eq!(warnings, vec![GATE_WARNING], "once per code per wait");
}

#[tokio::test]
async fn completion_wait_keeps_the_bare_line_for_a_non_retryable_error() {
    let (warnings, _) = deploy_wait_scenario!(
        run_completion_wait,
        [unreadable_record_answer(400, "bad_request")],
    );
    assert!(warnings.is_empty(), "a non-retryable error is not named");
}

#[test]
fn retrying_line_names_a_retryable_code_once() {
    // The two `enclava deploy` waits' retrying line (cap#552 return round,
    // S2): a retryable read error is named by code, once per wait; a repeat
    // of the code and a non-retryable error keep the bare line.
    let mut history = DeploymentHistoryProbe::new();
    let prefix = "Applying deployment: status check retrying";
    assert_eq!(
        deployment_status_retrying_line(
            prefix,
            &unreadable_record_error(503, "kubernetes_api_error"),
            &mut history
        ),
        "Applying deployment: status check retrying (deployment record unreadable: kubernetes_api_error)"
    );
    assert_eq!(
        history.take_warning().unwrap(),
        "WARNING: deployment record unreadable: kubernetes_api_error; still waiting",
        "the same note feeds the WARN line"
    );
    assert_eq!(
        deployment_status_retrying_line(
            prefix,
            &unreadable_record_error(503, "kubernetes_api_error"),
            &mut history
        ),
        prefix,
        "the same code again: the bare line, and nothing new queued"
    );
    assert!(history.take_warning().is_none());
    assert_eq!(
        deployment_status_retrying_line(
            prefix,
            &unreadable_record_error(400, "bad_request"),
            &mut history
        ),
        prefix,
        "a non-retryable error is neither named nor queued"
    );
    assert!(history.take_warning().is_none());
}
