use super::{
    AppDeleteFailure, CreateAppRequest, EgressAllowlistAuditReason, RotateSignerRequest,
    SignerRotationTokenRequest, TeardownRefusal, WorkloadTeardownDecision, app_delete_failure,
    create_app, delete_tenant_namespace_with_timeouts, derive_identity,
    egress_allowlist_host_audit_reasons, issue_signer_rotation_token_route, list_apps,
    post_workload_teardown, request_workload_teardown, requires_workload_teardown, rotate_signer,
    teardown_failure_exit, teardown_live_pod_failure, validate_egress_allowlist,
    validate_egress_mode, workload_teardown_http_failure, workload_teardown_instance_id,
};
use crate::auth::jwt::SignerRotationTokenInput;
use crate::auth::middleware::{AuthContext, ManagementOrigin};
use crate::models::{App, AppStatus, Role, UnlockMode};
use crate::test_support::{KbsPolicyProvider, kbs_policy_kube_client};

/// A per-test admin identity: unlike the fixed `test_support::auth_context`
/// organization, concurrent tests (the default workspace test run is
/// parallel) cannot collide on — or cascade away — each other's fixtures.
fn unique_admin_auth() -> AuthContext {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    AuthContext {
        user_id: uuid::Uuid::new_v4(),
        org_id: uuid::Uuid::new_v4(),
        org_name: format!("del-{suffix}"),
        role: Role::Admin,
        api_key: None,
        management_origin: ManagementOrigin::Public,
    }
}
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{Request, Response, StatusCode};
use kube::client::Body;
use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration,
};
use tower::service_fn;

struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("captured log mutex").extend(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn captured_warn_logs() -> (Arc<Mutex<Vec<u8>>>, tracing::dispatcher::DefaultGuard) {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::WARN)
        .with_writer({
            let logs = Arc::clone(&logs);
            move || CapturedLogWriter(Arc::clone(&logs))
        })
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (logs, guard)
}

fn captured_log_text(logs: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(logs.lock().expect("captured log mutex").clone())
        .expect("captured logs are UTF-8")
}

fn teardown_test_app(auth: &AuthContext, status: AppStatus, domain: &str) -> App {
    App {
        health_check: None,
        id: uuid::Uuid::new_v4(),
        org_id: auth.org_id,
        name: "secret-app-name-sentinel".to_string(),
        namespace: "secret-namespace-sentinel".to_string(),
        instance_id: "a826eb13-12345678".to_string(),
        tenant_id: "a826eb13".to_string(),
        service_account: "cap-demo-sa".to_string(),
        bootstrap_owner_pubkey_hash: "00".repeat(32),
        tenant_instance_identity_hash: "11".repeat(32),
        unlock_mode: UnlockMode::Password,
        domain: domain.to_string(),
        tee_domain: Some(domain.to_string()),
        custom_domain: None,
        status,
        signer_identity_subject: None,
        signer_identity_issuer: None,
        signer_identity_set_at: None,
        signer_rotation_generation: 0,
        source_provider: None,
        source_repository: None,
        egress_allowlist: sqlx::types::Json(Vec::new()),
        egress_mode: "restricted".to_string(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

fn unreachable_tee_state() -> crate::state::AppState {
    let mut state = crate::test_support::lazy_state();
    state.tee_http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(200))
        // The per-request teardown timeout overrides the client timeout, so
        // bound the connect/DNS phase explicitly against resolver stalls.
        .connect_timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    state
}

#[test]
fn create_request_defaults_to_password_unlock() {
    let body: CreateAppRequest = serde_json::from_value(serde_json::json!({
        "name": "demo",
    }))
    .unwrap();

    assert_eq!(body.unlock_mode, "password");
    assert_eq!(body.egress_mode, "restricted");
    assert!(body.egress_allowlist.is_empty());
}

#[test]
fn egress_mode_accepts_restricted_and_public_internet() {
    assert_eq!(
        validate_egress_mode("restricted").unwrap().as_str(),
        "restricted"
    );
    assert_eq!(
        validate_egress_mode("public_internet").unwrap().as_str(),
        "public_internet"
    );
    assert!(validate_egress_mode("cluster").is_err());
}

#[test]
fn egress_allowlist_defaults_omitted_ports_to_https() {
    let body: CreateAppRequest = serde_json::from_value(serde_json::json!({
        "name": "demo",
        "egress_allowlist": [
            { "host": "relay.enclava.me", "ports": [20000] },
            { "host": "rekor.sigstore.dev" }
        ]
    }))
    .unwrap();

    let rules = validate_egress_allowlist(&body.egress_allowlist).unwrap();
    assert_eq!(rules[0].host, "relay.enclava.me");
    assert_eq!(rules[0].ports, vec![20000]);
    assert_eq!(rules[1].host, "rekor.sigstore.dev");
    assert_eq!(rules[1].ports, vec![443]);
}

#[test]
fn egress_allowlist_rejects_ip_hosts_and_empty_ports() {
    let ip_host: CreateAppRequest = serde_json::from_value(serde_json::json!({
        "name": "demo",
        "egress_allowlist": [{ "host": "1.2.3.4", "ports": [443] }]
    }))
    .unwrap();
    assert!(validate_egress_allowlist(&ip_host.egress_allowlist).is_err());

    let empty_ports: CreateAppRequest = serde_json::from_value(serde_json::json!({
        "name": "demo",
        "egress_allowlist": [{ "host": "relay.enclava.me", "ports": [] }]
    }))
    .unwrap();
    assert!(validate_egress_allowlist(&empty_ports.egress_allowlist).is_err());
}

#[test]
fn egress_allowlist_warn_only_audit_classifies_internal_and_rebinding_hosts() {
    assert_eq!(
        egress_allowlist_host_audit_reasons("metadata.google.internal"),
        vec![
            EgressAllowlistAuditReason::Metadata,
            EgressAllowlistAuditReason::InternalDnsSuffix
        ]
    );
    assert_eq!(
        egress_allowlist_host_audit_reasons("kubernetes.default.svc.cluster.local"),
        vec![
            EgressAllowlistAuditReason::KubernetesService,
            EgressAllowlistAuditReason::InternalDnsSuffix
        ]
    );
    assert_eq!(
        egress_allowlist_host_audit_reasons("169.254.169.254.nip.io"),
        vec![EgressAllowlistAuditReason::RebindingHelper]
    );
    assert!(egress_allowlist_host_audit_reasons("api.stripe.com").is_empty());
}

#[test]
fn egress_allowlist_rejects_internal_and_rebinding_hosts() {
    let body: CreateAppRequest = serde_json::from_value(serde_json::json!({
        "name": "demo",
        "egress_allowlist": [
            { "host": "metadata.google.internal", "ports": [80] },
            { "host": "kubernetes.default.svc.cluster.local", "ports": [443] },
            { "host": "169.254.169.254.nip.io", "ports": [8080] }
        ]
    }))
    .unwrap();

    let err = validate_egress_allowlist(&body.egress_allowlist)
        .expect_err("internal/rebinding hosts must be rejected");
    assert!(err.contains("metadata.google.internal"));
    assert!(err.contains("metadata"));
}

#[test]
fn egress_allowlist_internal_hosts_still_validate_public_hosts() {
    let body: CreateAppRequest = serde_json::from_value(serde_json::json!({
        "name": "demo",
        "egress_allowlist": [
            { "host": "api.stripe.com", "ports": [443] },
            { "host": "objects.githubusercontent.com" }
        ]
    }))
    .unwrap();

    let rules = validate_egress_allowlist(&body.egress_allowlist).unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].host, "api.stripe.com");
    assert_eq!(rules[0].ports, vec![443]);
    assert_eq!(rules[1].ports, vec![443]);
}

#[test]
fn internal_egress_release_mode_requires_production_ack() {
    use crate::routes::apps::internal_egress_enabled_from;
    // Release: flag alone must stay disarmed; both flags arm it.
    assert!(!internal_egress_enabled_from(true, false, false));
    assert!(internal_egress_enabled_from(true, true, false));
    assert!(!internal_egress_enabled_from(false, true, false));
    assert!(!internal_egress_enabled_from(false, false, false));
}

#[test]
fn internal_egress_debug_mode_ignores_production_ack() {
    use crate::routes::apps::internal_egress_enabled_from;
    assert!(internal_egress_enabled_from(true, false, true));
    assert!(!internal_egress_enabled_from(false, true, true));
}

#[test]
fn internal_egress_truthy_parsing_matches_env_gates_helper() {
    // The runtime path parses both env vars with env_gates::flag_is_truthy;
    // drift between that set and any other parser would arm internal egress
    // without tripping the startup gate.
    use crate::env_gates::flag_is_truthy;
    for truthy in ["1", "true", "TRUE", "yes", "YES", " true "] {
        assert!(flag_is_truthy(truthy), "{truthy:?} must parse truthy");
    }
    for falsy in ["", "0", "false", "FALSE", "no", "off", "True", "yes please"] {
        assert!(!flag_is_truthy(falsy), "{falsy:?} must parse falsy");
    }
}

#[test]
fn initial_set_call_omits_token() {
    let body: RotateSignerRequest = serde_json::from_value(serde_json::json!({
        "subject": "repo:me/app:ref:refs/heads/main",
        "issuer":  "https://token.actions.githubusercontent.com",
    }))
    .expect("token must be optional");
    assert!(body.email_confirmation_token.is_none());
}

#[test]
fn rotation_call_carries_token() {
    let body: RotateSignerRequest = serde_json::from_value(serde_json::json!({
        "subject": "repo:me/app:ref:refs/heads/main",
        "issuer":  "https://token.actions.githubusercontent.com",
        "email_confirmation_token": "tok-123",
    }))
    .unwrap();
    assert_eq!(body.email_confirmation_token.as_deref(), Some("tok-123"));
}

#[test]
fn whitespace_only_token_is_treated_as_absent_by_handler_logic() {
    // The handler trims and filters; reproduce that exact predicate so
    // future refactors that drop the trim/filter trip a unit test.
    let token: Option<String> = Some("   ".to_string());
    let normalized = token.as_deref().map(str::trim).filter(|t| !t.is_empty());
    assert!(normalized.is_none());
}

#[test]
fn teardown_token_instance_id_matches_attestation_proxy_owner_instance_id() {
    let app = App {
        health_check: None,
        id: uuid::Uuid::new_v4(),
        org_id: uuid::Uuid::new_v4(),
        name: "demo".to_string(),
        namespace: "cap-a826eb13-demo".to_string(),
        instance_id: "a826eb13-12345678".to_string(),
        tenant_id: "a826eb13".to_string(),
        service_account: "cap-demo-sa".to_string(),
        bootstrap_owner_pubkey_hash: "00".repeat(32),
        tenant_instance_identity_hash: "11".repeat(32),
        unlock_mode: UnlockMode::Password,
        domain: "demo.a826eb13.enclava.dev".to_string(),
        tee_domain: Some("demo.a826eb13.tee.enclava.dev".to_string()),
        custom_domain: None,
        status: AppStatus::Running,
        signer_identity_subject: None,
        signer_identity_issuer: None,
        signer_identity_set_at: None,
        signer_rotation_generation: 0,
        source_provider: None,
        source_repository: None,
        egress_allowlist: sqlx::types::Json(Vec::new()),
        egress_mode: "restricted".to_string(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };

    assert_eq!(
        workload_teardown_instance_id(&app),
        "cap-a826eb13-demo-demo"
    );
}

#[test]
fn running_apps_require_workload_teardown_endpoint() {
    assert!(requires_workload_teardown(AppStatus::Running));
    assert!(!requires_workload_teardown(AppStatus::Deleting));
    assert!(!requires_workload_teardown(AppStatus::Creating));
    assert!(!requires_workload_teardown(AppStatus::Failed));
    assert!(!requires_workload_teardown(AppStatus::Stopped));
}

#[tokio::test]
async fn tenant_namespace_delete_succeeds_when_already_absent() {
    // Both the initial GET and a raced DELETE can report absence. Neither
    // permits another GET (which could fail after teardown already succeeded).
    for absent_on_delete in [false, true] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let client = kube::Client::new(
            service_fn(move |request: Request<Body>| {
                let call = observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    assert_eq!(request.uri().path(), "/api/v1/namespaces/absent-delete");
                    let (status, body) = if absent_on_delete && call == 0 {
                        assert_eq!(request.method(), "GET");
                        (
                            StatusCode::OK,
                            serde_json::json!({
                                "apiVersion": "v1", "kind": "Namespace",
                                "metadata": {"name": "absent-delete", "uid": "old", "resourceVersion": "1"}
                            }),
                        )
                    } else {
                        assert_eq!(call, usize::from(absent_on_delete));
                        assert_eq!(
                            request.method().as_str(),
                            if absent_on_delete { "DELETE" } else { "GET" }
                        );
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::json!({
                                "apiVersion": "v1", "kind": "Status", "status": "Failure",
                                "reason": "NotFound", "message": "absent", "code": 404
                            }),
                        )
                    };
                    Ok::<_, io::Error>(
                        Response::builder()
                            .status(status)
                            .body(Body::from(body.to_string().into_bytes()))
                            .unwrap(),
                    )
                }
            }),
            "default",
        );
        delete_tenant_namespace_with_timeouts(
            kube::Api::all(client),
            "absent-delete",
            enclava_engine::apply::generation::MutationGeneration::new(1).unwrap(),
            Duration::from_millis(10),
            Duration::from_secs(1),
        )
        .await
        .expect("confirmed absence converges immediately");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1 + usize::from(absent_on_delete)
        );
    }
}

#[tokio::test]
async fn tenant_namespace_delete_is_bounded_when_provider_read_hangs() {
    let client = kube::Client::new(
        service_fn(|_request: Request<Body>| async move {
            std::future::pending::<Result<Response<Body>, io::Error>>().await
        }),
        "default",
    );
    let namespaces = kube::Api::all(client);
    let error = tokio::time::timeout(
        Duration::from_secs(1),
        delete_tenant_namespace_with_timeouts(
            namespaces,
            "bounded-delete",
            enclava_engine::apply::generation::MutationGeneration::new(1).unwrap(),
            Duration::from_millis(10),
            Duration::from_millis(20),
        ),
    )
    .await
    .expect("test guard: provider operation deadline did not fire")
    .expect_err("hung provider read must hit the outer operation deadline");

    assert!(matches!(
        error,
        enclava_engine::apply::engine::ApplyError::CleanupStepFailed { step, detail }
            if step == "delete_namespace"
                && detail == "namespace deletion provider operation timed out"
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn unreachable_running_workload_teardown_blocks_deletion_and_diagnostics_are_bounded() {
    const SECRET_APP_NAME: &str = "secret-app-name-sentinel";
    const SECRET_NAMESPACE: &str = "secret-namespace-sentinel";
    const SECRET_DOMAIN: &str = "secret-teardown-host.invalid";

    let mut state = crate::test_support::lazy_state();
    state.tee_http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(200))
        // The per-request teardown timeout overrides the client timeout, so
        // bound the connect/DNS phase explicitly against resolver stalls.
        .connect_timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let auth = crate::test_support::auth_context(Role::Admin, &["apps:write"]);
    let app = App {
        health_check: None,
        id: uuid::Uuid::new_v4(),
        org_id: auth.org_id,
        name: SECRET_APP_NAME.to_string(),
        namespace: SECRET_NAMESPACE.to_string(),
        instance_id: "a826eb13-12345678".to_string(),
        tenant_id: "a826eb13".to_string(),
        service_account: "cap-demo-sa".to_string(),
        bootstrap_owner_pubkey_hash: "00".repeat(32),
        tenant_instance_identity_hash: "11".repeat(32),
        unlock_mode: UnlockMode::Password,
        domain: SECRET_DOMAIN.to_string(),
        tee_domain: Some(SECRET_DOMAIN.to_string()),
        custom_domain: None,
        status: AppStatus::Running,
        signer_identity_subject: None,
        signer_identity_issuer: None,
        signer_identity_set_at: None,
        signer_rotation_generation: 0,
        source_provider: None,
        source_repository: None,
        egress_allowlist: sqlx::types::Json(Vec::new()),
        egress_mode: "restricted".to_string(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };

    let (logs, guard) = captured_warn_logs();
    let refusal = request_workload_teardown(
        &state,
        &auth,
        &app,
        WorkloadTeardownDecision {
            required: true,
            completed: false,
        },
    )
    .await
    .expect_err("unreachable workload teardown endpoint must block deletion");
    drop(guard);
    let (status, Json(body)) = refusal.failure;
    assert_eq!(
        refusal.ownership_state, None,
        "a transport failure reads no state"
    );

    let diagnostics = captured_log_text(&logs);
    let response = serde_json::to_string(&body).expect("delete error response serializes");
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["error"], "app_delete_teardown_unavailable");
    assert!(diagnostics.contains(&app.id.to_string()));
    assert!(diagnostics.contains("app_delete_teardown_unavailable"));
    assert!(
        diagnostics.contains("category="),
        "transport failures must log a coarse category"
    );
    for secret in [SECRET_APP_NAME, SECRET_NAMESPACE, SECRET_DOMAIN] {
        assert!(
            !diagnostics.contains(secret),
            "tenant-controlled teardown data escaped into diagnostics"
        );
        assert!(
            !response.contains(secret),
            "tenant-controlled teardown data escaped into the delete error response"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn failed_and_creating_apps_skip_unreachable_workload_teardown() {
    let state = unreachable_tee_state();
    let auth = crate::test_support::auth_context(Role::Admin, &["apps:write"]);

    for status in [AppStatus::Creating, AppStatus::Failed, AppStatus::Stopped] {
        let app = teardown_test_app(&auth, status, "secret-teardown-host.invalid");
        let (logs, guard) = captured_warn_logs();
        request_workload_teardown(
            &state,
            &auth,
            &app,
            WorkloadTeardownDecision {
                required: requires_workload_teardown(status),
                completed: false,
            },
        )
        .await
        .unwrap_or_else(|_| panic!("{status:?} app delete must not require TEE teardown"));
        drop(guard);
        let diagnostics = captured_log_text(&logs);
        assert!(
            !diagnostics.contains("app_delete_teardown_unavailable"),
            "{status:?} app delete contacted an unreachable TEE"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn completed_workload_teardown_skips_unreachable_retry() {
    let state = unreachable_tee_state();
    let auth = crate::test_support::auth_context(Role::Admin, &["apps:write"]);
    let app = teardown_test_app(&auth, AppStatus::Deleting, "secret-teardown-host.invalid");

    let (logs, guard) = captured_warn_logs();
    request_workload_teardown(
        &state,
        &auth,
        &app,
        WorkloadTeardownDecision {
            required: true,
            completed: true,
        },
    )
    .await
    .expect("retry after successful teardown must proceed while the TEE is gone");
    drop(guard);

    let diagnostics = captured_log_text(&logs);
    assert!(!diagnostics.contains("app_delete_teardown_unavailable"));
}

#[tokio::test]
async fn deletion_retry_preserves_teardown_requirement_before_policy_revocation() {
    let (_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_delete_teardown_retry").await;
    let (org_id, user_id, app_id) = insert_signer_rotation_app(&pool, None, None).await;
    let descriptor_hash: Vec<u8> = (0..32).collect();
    let deploy_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot,
                             workload_spec_published_at)
         VALUES ($1, $2, $3, 'healthy', '{}'::jsonb, clock_timestamp())",
    )
    .bind(deploy_id)
    .bind(org_id)
    .bind(app_id)
    .execute(&pool)
    .await
    .unwrap();
    let artifact = serde_json::json!({
        "metadata": {
            "app_id": app_id,
            "deploy_id": deploy_id,
            "descriptor_core_hash": hex::encode(&descriptor_hash),
            "descriptor_signing_pubkey": "bb".repeat(32),
            "platform_release_version": "platform-test",
            "policy_template_id": "trustee-resource-policy-v1",
            "policy_template_sha256": "cc".repeat(32),
            "agent_policy_sha256": "11".repeat(32),
            "genpolicy_version_pin": "kata-containers/genpolicy@3.28.0+test",
            "signed_at": "2026-04-01T12:30:00+00:00",
            "key_id": "policy-test-key"
        },
        "rego_text": "package policy\n",
        "rego_sha256": "dd".repeat(32),
        "agent_policy_text": "package agent_policy\n",
        "agent_policy_sha256": "11".repeat(32),
        "signature": "ee".repeat(64),
        "verify_pubkey_b64": "ZmFrZS1wdWJrZXk="
    });
    sqlx::query(
        "INSERT INTO workload_artifacts (
             descriptor_core_hash, app_id, deploy_id, descriptor_payload,
             descriptor_signature, descriptor_signing_key_id,
             org_keyring_payload, org_keyring_signature, signed_policy_artifact
         ) VALUES ($1, $2, $3, '{}'::jsonb, $4, 'test-key', '{}'::jsonb, $5, $6)",
    )
    .bind(&descriptor_hash)
    .bind(app_id)
    .bind(deploy_id)
    .bind(vec![1_u8; 64])
    .bind(vec![2_u8; 64])
    .bind(&artifact)
    .execute(&pool)
    .await
    .unwrap();
    let signing_key_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO user_signing_keys (id, user_id, pubkey) VALUES ($1, $2, $3)")
        .bind(signing_key_id)
        .bind(user_id)
        .bind(vec![0xbb_u8; 32])
        .execute(&pool)
        .await
        .unwrap();
    let keyring = serde_json::json!({
        "org_id": org_id,
        "version": 1,
        "members": [{
            "user_id": user_id,
            "pubkey": "bb".repeat(32),
            "role": "owner",
            "added_at": "2026-01-01T00:00:00Z"
        }],
        "updated_at": "2026-01-01T00:00:00Z"
    });
    sqlx::query("INSERT INTO org_keyrings (org_id, version, keyring_payload, signature, signing_key_id) VALUES ($1, 1, $2, $3, $4)")
        .bind(org_id)
        .bind(serde_json::to_vec(&keyring).unwrap())
        .bind(vec![9_u8; 64])
        .bind(signing_key_id)
        .execute(&pool)
        .await
        .unwrap();
    let provider = Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app_name: String =
        sqlx::query_scalar("UPDATE apps SET tee_domain = $2 WHERE id = $1 RETURNING name")
            .bind(app_id)
            .bind(address.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation SET desired_generation = 1 WHERE singleton",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut state = unreachable_tee_state();
    state.db = pool.clone();
    state.kbs_policy = Some(test_kbs_policy_config());
    crate::kbs::TEST_KUBE_CLIENT
        .scope(
            kbs_policy_kube_client(provider.clone()),
            crate::kbs::reconcile_pending_signed_policy_artifacts(
                &pool,
                state.kbs_policy.as_ref(),
                &state.kube_client,
            ),
        )
        .await
        .expect("publish the running workload's authority");
    let policy_before = provider.lock().await.configmap["data"]["policy.rego"].clone();
    let published: serde_json::Value =
        serde_json::from_str(policy_before.as_str().unwrap()).unwrap();
    assert_eq!(published["artifacts"].as_array().unwrap().len(), 1);
    assert_eq!(published["artifacts"][0]["metadata"], artifact["metadata"]);
    let mut auth = crate::test_support::auth_context(Role::Owner, &["apps:write"]);
    auth.org_id = org_id;
    auth.user_id = user_id;

    for _ in 0..2 {
        let (status, Json(body)) = tokio::time::timeout(
            Duration::from_secs(3),
            crate::kbs::TEST_KUBE_CLIENT.scope(
                kbs_policy_kube_client(provider.clone()),
                super::delete_app(
                    auth.clone(),
                    State(state.clone()),
                    Path(app_name.clone()),
                    axum::body::Bytes::new(),
                ),
            ),
        )
        .await
        .expect("deletion must release its lanes after teardown fails")
        .expect_err("an unavailable TEE must block both deletion attempts");
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body["error"], "app_delete_teardown_unavailable");
        // The fixture has no signed deployment descriptor to bind SNP
        // evidence. Deletion must fail before contacting the TEE or issuing
        // its protected bearer, while preserving authority for a retry.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "teardown must not contact an unauthenticated TEE"
        );
        let app_status: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        // A failed teardown without supersession restores the running app.
        assert_eq!(app_status, "running");
        assert_eq!(
            provider.lock().await.configmap["data"]["policy.rego"],
            policy_before,
            "failed confidential teardown must not revoke the workload's KBS authority"
        );
        let withdrawn: i64 =
            sqlx::query_scalar("SELECT count(*) FROM withdrawn_signer_artifacts WHERE app_id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(withdrawn, 0, "failed teardown must not withdraw authority");
        let teardown_state: (bool, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
            "SELECT workload_teardown_required, workload_teardown_completed_at FROM apps WHERE id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(teardown_state, (true, None));
    }
    crate::test_support::drop_isolated_database("cap_delete_teardown_retry", pool).await;
}

#[test]
fn locked_running_workload_teardown_blocks_deletion_and_diagnostics_are_bounded() {
    const SECRET: &str = "upstream-locked-body-sentinel";
    let app_id = uuid::Uuid::new_v4();
    let (logs, guard) = captured_warn_logs();
    let (status, Json(body)) = workload_teardown_http_failure(app_id, StatusCode::LOCKED);
    drop(guard);

    let diagnostics = captured_log_text(&logs);
    let response = serde_json::to_string(&body).expect("delete error response serializes");
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "app_delete_teardown_locked");
    assert!(diagnostics.contains(&app_id.to_string()));
    assert!(diagnostics.contains("app_delete_teardown_locked"));
    assert!(!diagnostics.contains(SECRET));
    assert!(!response.contains(SECRET));
}

#[tokio::test]
async fn locked_running_workload_teardown_http_status_fails_destroy() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = axum::Router::new().route(
        "/.well-known/confidential/teardown",
        axum::routing::post(|| async { StatusCode::LOCKED }),
    );
    let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });

    let mut state = crate::test_support::lazy_state();
    state.tee_http_client = reqwest::Client::builder().no_proxy().build().unwrap();
    let auth = crate::test_support::auth_context(Role::Admin, &["apps:write"]);
    let app = teardown_test_app(&auth, AppStatus::Running, "secret-teardown-host.invalid");
    let url = format!("http://{address}/.well-known/confidential/teardown");

    let (logs, guard) = captured_warn_logs();
    let refusal = post_workload_teardown(&state, &app, "teardown-token", &url)
        .await
        .expect_err("locked password-mode TEE must block destroy");
    drop(guard);
    task.abort();

    let (status, Json(body)) = refusal.failure;
    assert_eq!(
        refusal.ownership_state, None,
        "a guest whose status route is absent reads no state"
    );

    let diagnostics = captured_log_text(&logs);
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "app_delete_teardown_locked");
    assert!(diagnostics.contains(&app.id.to_string()));
    assert!(!diagnostics.contains("secret-app-name-sentinel"));
    assert!(!diagnostics.contains("secret-namespace-sentinel"));
    assert!(!diagnostics.contains("secret-teardown-host.invalid"));
    assert!(!diagnostics.contains(&url));
}

#[test]
fn teardown_live_pod_unavailable_body_is_untouched_by_the_probe_cause() {
    // tom-h's D2: the 403's status class rides the WARN line only. The wire
    // answer stays byte-identical to the pre-change refusal — same 502, same
    // {"error": "app_delete_teardown_live_pod_unavailable"} body — because
    // the stop-signal code set is closed on its consumers.
    let app_id = uuid::Uuid::new_v4();
    let (logs, guard) = captured_warn_logs();
    let (status, Json(body)) = teardown_live_pod_failure(
        app_id,
        crate::kbs::TeardownLivePodError::KubernetesUnavailable {
            cause: crate::kbs::KubeProbeCause::Forbidden,
        },
    );
    drop(guard);

    assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(
        serde_json::to_string(&body).expect("delete error response serializes"),
        r#"{"error":"app_delete_teardown_live_pod_unavailable"}"#
    );
    let diagnostics = captured_log_text(&logs);
    assert!(
        diagnostics.contains("kube_cause") && diagnostics.contains("forbidden"),
        "the refusal WARN names the kube read's status class: {diagnostics}"
    );
}

#[test]
fn app_delete_failure_discards_secret_source_diagnostics() {
    const SECRET: &str = "upstream-secret-error-sentinel";

    struct SecretDiagnostic;

    impl std::fmt::Display for SecretDiagnostic {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(SECRET)
        }
    }

    let app_id = uuid::Uuid::new_v4();
    let (logs, guard) = captured_warn_logs();
    let (status, Json(body)) =
        app_delete_failure(app_id, AppDeleteFailure::EdgeRoute, SecretDiagnostic);
    drop(guard);

    let diagnostics = captured_log_text(&logs);
    let response = serde_json::to_string(&body).expect("delete error response serializes");
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["error"], "app_delete_edge_unavailable");
    assert!(diagnostics.contains(&app_id.to_string()));
    assert!(diagnostics.contains("app_delete_edge_unavailable"));
    assert!(!diagnostics.contains(SECRET));
    assert!(!response.contains(SECRET));
}

#[tokio::test]
async fn create_app_rejects_member_before_database_access() {
    let result = create_app(
        crate::test_support::auth_context(Role::Member, &[]),
        State(crate::test_support::lazy_state()),
        Json(CreateAppRequest {
            health_check_enabled: false,
            health_interval: None,
            health_path: None,
            health_timeout: None,
            name: "demo".to_string(),
            unlock_mode: "password".to_string(),
            bootstrap_pubkey_hash: None,
            signer_identity_subject: None,
            signer_identity_issuer: None,
            source_provider: None,
            source_repository: None,
            egress_allowlist: Vec::new(),
            egress_mode: "restricted".to_string(),
        }),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("member app creation unexpectedly passed authorization"),
        Err(err) => err,
    };

    assert_eq!(err.0, StatusCode::FORBIDDEN);
}

#[test]
fn derive_identity_rejects_oversized_generated_namespace() {
    let error = derive_identity(
        &"o".repeat(40),
        uuid::Uuid::nil(),
        &"a".repeat(20),
        "password",
        Some(&"00".repeat(32)),
    )
    .unwrap_err();

    assert!(error.contains("namespace longer than 63 characters"));
}

#[test]
fn derive_identity_refuses_auto_unlock_and_generates_no_bootstrap_key() {
    // Shared create authority: public, hosted, and generic create-if-missing
    // all derive identity here, so an explicit auto request must be refused
    // with the stable code instead of generating a platform bootstrap key.
    for mode in ["auto", "auto-unlock"] {
        let error = derive_identity("org", uuid::Uuid::nil(), "app", mode, None).unwrap_err();
        assert!(
            error.starts_with("auto_unlock_disabled"),
            "refusal must carry the stable code: {error}"
        );
    }
    assert!(
        derive_identity("org", uuid::Uuid::nil(), "app", "password", None)
            .unwrap_err()
            .contains("bootstrap_pubkey_hash required")
    );
}

#[tokio::test]
async fn list_apps_rejects_unscoped_api_key_before_database_access() {
    let result = list_apps(
        crate::test_support::auth_context(Role::Member, &["config:write"]),
        State(crate::test_support::lazy_state()),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("unscoped app list unexpectedly passed authorization"),
        Err(err) => err,
    };

    assert_eq!(err.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn signer_rotation_token_rejects_api_key_before_database_access() {
    let result = issue_signer_rotation_token_route(
        crate::test_support::auth_context(Role::Owner, &["apps:write"]),
        State(crate::test_support::lazy_state()),
        Path("demo".to_string()),
        Json(SignerRotationTokenRequest {
            subject: "repo:me/app:ref:refs/heads/main".to_string(),
            issuer: "https://token.actions.githubusercontent.com".to_string(),
        }),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("API key minted signer rotation token"),
        Err(err) => err,
    };

    assert_eq!(err.0, StatusCode::FORBIDDEN);
}

/// Fixture for the signer-rotation regressions: an org, an owner user, and
/// a running app pinned to the given signer identity (or none, for the
/// initial-set cases).
async fn insert_signer_rotation_app(
    pool: &sqlx::PgPool,
    signer_subject: Option<&str>,
    signer_issuer: Option<&str>,
) -> (uuid::Uuid, uuid::Uuid, uuid::Uuid) {
    let org_id = uuid::Uuid::new_v4();
    let user_id = uuid::Uuid::new_v4();
    let app_id = uuid::Uuid::new_v4();
    let suffix = app_id.simple().to_string();
    sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
        .bind(org_id)
        .bind(format!("signer-rotation-{suffix}"))
        .bind(&suffix[..8])
        .execute(pool)
        .await
        .expect("insert signer rotation organization");
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'rotation owner')")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("insert signer rotation user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, created_at, removed_at)
         VALUES ($1, $2, 'owner', now(), NULL)",
    )
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert signer rotation membership");
    sqlx::query(
        "INSERT INTO apps (
             id, org_id, name, namespace, instance_id, tenant_id,
             service_account, bootstrap_owner_pubkey_hash,
             tenant_instance_identity_hash, domain, status,
             signer_identity_subject, signer_identity_issuer
         ) VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
             'running'::app_status_enum, $11, $12
         )",
    )
    .bind(app_id)
    .bind(org_id)
    .bind(format!("app-{}", &suffix[..12]))
    .bind(format!("cap-{}", &suffix[..12]))
    .bind(format!("instance-{suffix}"))
    .bind(&suffix[..8])
    .bind(format!("cap-{}-sa", &suffix[..12]))
    .bind("11".repeat(32))
    .bind("22".repeat(32))
    .bind(format!("{}.example.test", &suffix[..12]))
    .bind(signer_subject)
    .bind(signer_issuer)
    .execute(pool)
    .await
    .expect("insert signer rotation app");
    (org_id, user_id, app_id)
}

/// Commit an identity change the way the new writer does: update apps, then
/// insert the token jti, in one transaction. Production order matters — the
/// consumption fence is a deferred constraint trigger and must see the insert
/// at commit, not before the update.
async fn commit_rotation_with_token(
    pool: &sqlx::PgPool,
    org_id: uuid::Uuid,
    app_id: uuid::Uuid,
    subject: &str,
    issuer: &str,
) {
    let mut tx = pool.begin().await.expect("begin fenced signer rotation");
    sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer  = $2,
                signer_identity_set_at  = now(),
                updated_at              = now()
          WHERE id = $3",
    )
    .bind(subject)
    .bind(issuer)
    .bind(app_id)
    .execute(&mut *tx)
    .await
    .expect("identity update before token consumption");
    sqlx::query(
        "INSERT INTO consumed_signer_rotation_tokens (
             jti, user_id, org_id, app_id, subject, issuer, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6, now() + interval '1 hour')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4())
    .bind(org_id)
    .bind(app_id)
    .bind(subject)
    .bind(issuer)
    .execute(&mut *tx)
    .await
    .expect("consume rotation token in the identity transaction");
    tx.commit().await.expect("commit fenced signer rotation");
}

/// A retained workload artifact whose signed descriptor carries the given
/// signer identity: exactly what a rotated-out signer leaves behind.
async fn insert_signed_artifact_for_identity(
    pool: &sqlx::PgPool,
    org_id: uuid::Uuid,
    app_id: uuid::Uuid,
    subject: &str,
    issuer: &str,
) -> Vec<u8> {
    let descriptor_core_hash: Vec<u8> = (0..32u8).collect();
    insert_signed_artifact_for_identity_with_hash(
        pool,
        org_id,
        app_id,
        subject,
        issuer,
        &descriptor_core_hash,
    )
    .await;
    descriptor_core_hash
}

/// [`insert_signed_artifact_for_identity`] with an explicit descriptor hash,
/// for tests that need several distinct artifacts under one identity.
async fn insert_signed_artifact_for_identity_with_hash(
    pool: &sqlx::PgPool,
    org_id: uuid::Uuid,
    app_id: uuid::Uuid,
    subject: &str,
    issuer: &str,
    descriptor_core_hash: &[u8],
) {
    let deploy_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
         VALUES ($1, $2, $3, 'healthy'::deploy_status_enum, '{}'::jsonb)",
    )
    .bind(deploy_id)
    .bind(org_id)
    .bind(app_id)
    .execute(pool)
    .await
    .expect("insert signer rotation deployment");
    let measurement_hex = hex::encode(descriptor_core_hash);
    let descriptor_payload = serde_json::json!({
        "image_ref": format!("ghcr.io/acme/workload@sha256:{measurement_hex}"),
        "expected_cc_init_data_hash": measurement_hex,
        "signer_identity": {
            "subject": subject,
            "issuer": issuer,
        }
    });
    sqlx::query(
        "INSERT INTO workload_artifacts (
             descriptor_core_hash, app_id, deploy_id, descriptor_payload,
             descriptor_signature, descriptor_signing_key_id,
             org_keyring_payload, org_keyring_signature, signed_policy_artifact
         ) VALUES ($1, $2, $3, $4, $5, 'test-key', '{}'::jsonb, $6, '{}'::jsonb)",
    )
    .bind(descriptor_core_hash)
    .bind(app_id)
    .bind(deploy_id)
    .bind(&descriptor_payload)
    .bind(vec![1u8; 64])
    .bind(vec![2u8; 64])
    .execute(pool)
    .await
    .expect("insert rotated-out workload artifact");
}

/// A legacy kbs_tls_bindings row: the Rego render source on unsigned
/// installs, which rotation must carry the new identity into.
async fn insert_legacy_tls_binding(
    pool: &sqlx::PgPool,
    app_id: uuid::Uuid,
    subject: &str,
    issuer: &str,
) {
    let suffix = app_id.simple().to_string();
    sqlx::query(
        "INSERT INTO kbs_tls_bindings (
             app_id, binding_key, repository, tag, namespace, service_account,
             tenant_instance_identity_hash, signer_identity_subject,
             signer_identity_issuer
         ) VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5, $6, $7)
         ON CONFLICT (app_id) DO NOTHING",
    )
    .bind(app_id)
    .bind(format!("tls-{}", &suffix[..12]))
    .bind(format!("cap-{}", &suffix[..12]))
    .bind(format!("cap-{}-sa", &suffix[..12]))
    .bind("22".repeat(32))
    .bind(subject)
    .bind(issuer)
    .execute(pool)
    .await
    .expect("insert legacy tls binding");
}

async fn read_withdrawal_reconciliation_state(pool: &sqlx::PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT desired_generation, selector_bumps_owed, withdrawal_bumps_owed
           FROM kbs_signed_policy_reconciliation WHERE singleton",
    )
    .fetch_one(pool)
    .await
    .expect("read signed policy reconciliation singleton")
}

fn test_kbs_policy_config() -> crate::kbs::KbsPolicyConfig {
    crate::kbs::KbsPolicyConfig {
        namespace: "kbs-test".to_string(),
        configmap_name: "resource-policy".to_string(),
        policy_key: "policy.rego".to_string(),
        deployment_name: "trustee".to_string(),
        required: true,
        signed_policy_retention: 6,
        signed_policy_max_bytes: 900 * 1024,
        policy_probe: None,
        publish_quiescence: std::time::Duration::ZERO,
    }
}

/// Rotating back to the previous identity must not make its consumed token
/// replayable or let a rejected replay change the published generation. The
/// token stays unusable for transitions (A -> B -> A -> B reuses no token),
/// but presenting the consumed A -> B token while B is current is an
/// owner-authorized read-only confirmation of the committed identity: it
/// must not mutate authority, consume a jti, audit, withdraw, or republish.
#[tokio::test]
async fn signer_rotation_token_is_single_use_and_owes_a_deferred_withdrawal_bump() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_rotation_single_use").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    let descriptor_core_hash = insert_signed_artifact_for_identity(
        &pool,
        org_id,
        app_id,
        previous_subject,
        previous_issuer,
    )
    .await;
    // Signed mode is durable at generation 1: the deployment acceptance
    // that committed the artifact enqueued it.
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1
          WHERE singleton",
    )
    .execute(&pool)
    .await
    .expect("enter signed-policy mode");

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let hmac_key = [7u8; 32];
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "signer-rotation-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };

    // PR #187 review: active signed mode without KBS provider configuration
    // must fail closed BEFORE the rotation commits -- the withdrawal and the
    // deferred generation bump would otherwise strand the old policy live
    // with no convergence path (the periodic reconciler also refuses to
    // start without configuration). The token JTI must stay unconsumed so
    // the same token can drive the rotation once configuration returns.
    let unconfigured_token = crate::auth::jwt::issue_signer_rotation_token(
        &hmac_key,
        &SignerRotationTokenInput {
            user_id,
            org_id,
            app_id,
            previous_subject: previous_subject.to_string(),
            previous_issuer: previous_issuer.to_string(),
            new_subject: new_subject.to_string(),
            new_issuer: new_issuer.to_string(),
        },
        chrono::Duration::seconds(600),
    )
    .expect("issue unconfigured-refusal token");
    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load app name");
    let unconfigured = rotate_signer(
        clone_auth(&auth),
        State(state.clone()),
        Path(app_name.clone()),
        Json(RotateSignerRequest {
            subject: new_subject.to_string(),
            issuer: new_issuer.to_string(),
            email_confirmation_token: Some(unconfigured_token),
        }),
    )
    .await
    .expect_err("signed mode without KBS configuration must refuse the rotation");
    assert_eq!(unconfigured.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unconfigured.1.0["code"], "kbs_publication_not_configured");
    let unconfigured_subject: Option<String> =
        sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load app subject after unconfigured refusal");
    assert_eq!(
        unconfigured_subject.as_deref(),
        Some(previous_subject),
        "the unconfigured refusal must not have committed any rotation"
    );
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 0),
        "the unconfigured refusal must owe no withdrawal debt"
    );
    let jti_rows_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count consumed jti rows after unconfigured refusal");
    assert_eq!(
        jti_rows_before, 0,
        "the unconfigured refusal must leave the rotation token unconsumed"
    );

    // Configure the KBS provider: the rotation can now commit and its
    // withdrawal must publish before success is reported.
    state.kbs_policy = Some(test_kbs_policy_config());
    let provider = Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(true)));

    let token = crate::auth::jwt::issue_signer_rotation_token(
        &hmac_key,
        &SignerRotationTokenInput {
            user_id,
            org_id,
            app_id,
            previous_subject: previous_subject.to_string(),
            previous_issuer: previous_issuer.to_string(),
            new_subject: new_subject.to_string(),
            new_issuer: new_issuer.to_string(),
        },
        chrono::Duration::seconds(600),
    )
    .expect("issue signer rotation token");

    crate::kbs::TEST_KUBE_CLIENT
        .scope(kbs_policy_kube_client(provider.clone()), async {
            let Json(rotated) = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: Some(token.clone()),
                }),
            )
            .await
            .expect("first rotation succeeds");
            assert_eq!(
                rotated.signer_identity_subject.as_deref(),
                Some(new_subject)
            );

            // The rotated-out artifact is withdrawn from KBS policy.
            let withdrawn: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM withdrawn_signer_artifacts
          WHERE descriptor_core_hash = $1 AND app_id = $2",
            )
            .bind(&descriptor_core_hash)
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count withdrawn artifacts");
            assert_eq!(
                withdrawn, 1,
                "rotation must withdraw the old-signer artifact"
            );
            // The owed withdrawal bump is consumed only by the fenced reconciler
            // AFTER the filtered ConfigMap replace succeeded (migration 0052): the
            // route reports success only once the generation is live, so the debt
            // is settled, never performed inside the rotation transaction.
            assert_eq!(
                read_withdrawal_reconciliation_state(&pool).await,
                (2, 0, 0),
                "success must mean the owed withdrawal bump was published and consumed"
            );
            {
                let provider = provider.lock().await;
                assert_eq!(
                    provider.published_generation(),
                    Some(2),
                    "the withdrawal generation must be live in the ConfigMap before success"
                );
            }
            // The consumed jti ledger row is committed with the rotation.
            let jti_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count consumed jti rows");
            assert_eq!(jti_rows, 1, "rotation must record the consumed jti");

            // Rotate back so the original token's claims (previous=old, new=new)
            // match again, then replay it: the jti was consumed, so the replay
            // must be refused and the whole transaction -- including the trigger's
            // withdrawal and owed bump -- rolled back.
            let rotate_back_token = crate::auth::jwt::issue_signer_rotation_token(
                &hmac_key,
                &SignerRotationTokenInput {
                    user_id,
                    org_id,
                    app_id,
                    previous_subject: new_subject.to_string(),
                    previous_issuer: new_issuer.to_string(),
                    new_subject: previous_subject.to_string(),
                    new_issuer: previous_issuer.to_string(),
                },
                chrono::Duration::seconds(600),
            )
            .expect("issue rotate-back token");
            let Json(_) = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: previous_subject.to_string(),
                    issuer: previous_issuer.to_string(),
                    email_confirmation_token: Some(rotate_back_token),
                }),
            )
            .await
            .expect("rotate back succeeds");
            // Every rotation owes one bump -- even when the artifact was already
            // withdrawn -- and success means the reconciler published and consumed
            // it (generation advances again).
            assert_eq!(
                read_withdrawal_reconciliation_state(&pool).await,
                (3, 0, 0),
                "rotating an already-withdrawn artifact must publish and consume another bump"
            );

            let replay = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: Some(token.clone()),
                }),
            )
            .await;
            let err = match replay {
                Ok(_) => panic!("consumed signer rotation token was replayable"),
                Err(err) => err,
            };
            assert_eq!(err.0, StatusCode::FORBIDDEN);
            // The rejected replay must not have committed any part of the rotation.
            let replayed_subject: Option<String> =
                sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
                    .bind(app_id)
                    .fetch_one(&pool)
                    .await
                    .expect("load app subject after rejected replay");
            assert_eq!(
                replayed_subject.as_deref(),
                Some(previous_subject),
                "rejected replay must roll back the signer update"
            );
            assert_eq!(
                read_withdrawal_reconciliation_state(&pool).await,
                (3, 0, 0),
                "rejected replay must leave the published generation untouched"
            );
            let jti_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count consumed jti rows after replay");
            assert_eq!(jti_rows, 2, "the rejected replay must not add a jti row");

            // A consumed token cannot rotate A again, but it can confirm B
            // after a different, fresh token has legitimately committed B.
            let state_before_second_rotation =
                read_withdrawal_reconciliation_state(&pool).await;
            let jti_rows_before_second_rotation: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count consumed jti rows before the second genuine rotation");
            let second_rotation_token = crate::auth::jwt::issue_signer_rotation_token(
                &hmac_key,
                &SignerRotationTokenInput {
                    user_id,
                    org_id,
                    app_id,
                    previous_subject: previous_subject.to_string(),
                    previous_issuer: previous_issuer.to_string(),
                    new_subject: new_subject.to_string(),
                    new_issuer: new_issuer.to_string(),
                },
                chrono::Duration::seconds(600),
            )
            .expect("issue second genuine rotation token");
            let Json(rotated_again) = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: Some(second_rotation_token),
                }),
            )
            .await
            .expect("genuine second A->B rotation must commit with a fresh bound token");
            assert_eq!(
                rotated_again.signer_identity_subject.as_deref(),
                Some(new_subject)
            );
            let state_after_second_rotation =
                read_withdrawal_reconciliation_state(&pool).await;
            assert!(
                state_after_second_rotation.0 > state_before_second_rotation.0,
                "the genuine second rotation must advance the published generation"
            );
            assert_eq!(
                (state_after_second_rotation.1, state_after_second_rotation.2),
                (0, 0),
                "the genuine second rotation must settle its withdrawal debt before success"
            );
            let jti_rows_after_second_rotation: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count consumed jti rows after the second genuine rotation");
            assert_eq!(
                jti_rows_after_second_rotation, jti_rows_before_second_rotation + 1,
                "the genuine second rotation must consume its own fresh jti"
            );

            let state_before_confirmation =
                read_withdrawal_reconciliation_state(&pool).await;
            type ConfirmationSnapshot = (
                Option<String>,
                Option<String>,
                Option<chrono::DateTime<chrono::Utc>>,
                i64,
                i64,
                i64,
            );
            let confirmation_snapshot_sql =
                "SELECT signer_identity_subject, signer_identity_issuer, signer_identity_set_at,
                    (SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1),
                    (SELECT count(*) FROM audit_log
                      WHERE org_id = $2 AND action = 'app.signer.rotate'),
                    (SELECT count(*) FROM withdrawn_signer_artifacts
                      WHERE app_id = $1 AND descriptor_core_hash = $3)
                 FROM apps WHERE id = $1";
            let before_confirmation: ConfirmationSnapshot =
                sqlx::query_as(confirmation_snapshot_sql)
                    .bind(app_id)
                    .bind(org_id)
                    .bind(&descriptor_core_hash)
                    .fetch_one(&pool)
                    .await
                    .expect("read authority before confirmation");
            {
                let provider = provider.lock().await;
                assert_eq!(
                    provider.published_generation(),
                    Some(state_after_second_rotation.0),
                    "the genuine second rotation must leave its generation live before the confirmation"
                );
            }
            let Json(confirmed) = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: Some(token),
                }),
            )
            .await
            .expect("consumed A->B token is an accepted read-only confirmation while B is current");
            assert_eq!(
                confirmed.signer_identity_subject.as_deref(),
                Some(new_subject),
                "the confirmation reports the committed identity"
            );
            let Json(confirmed_without_token) = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: None,
                }),
            )
            .await
            .expect("the current owner may confirm the committed identity without a token");
            assert_eq!(
                confirmed_without_token.signer_identity_subject.as_deref(),
                Some(new_subject)
            );
            let after_confirmation: ConfirmationSnapshot =
                sqlx::query_as(confirmation_snapshot_sql)
                    .bind(app_id)
                    .bind(org_id)
                    .bind(&descriptor_core_hash)
                    .fetch_one(&pool)
                    .await
                    .expect("read authority after confirmation");
            assert_eq!(
                after_confirmation, before_confirmation,
                "confirmation must preserve identity, commit time, tokens, audit, and withdrawals"
            );
            assert_eq!(
                read_withdrawal_reconciliation_state(&pool).await,
                state_before_confirmation,
                "the confirmation must not bump or owe any generation"
            );
            {
                let provider = provider.lock().await;
                assert_eq!(
                    provider.published_generation(),
                    Some(state_before_confirmation.0),
                    "the confirmation must leave the published generation untouched"
                );
            }

            crate::test_support::drop_isolated_database("cap119_rotation_single_use", pool).await;
        })
        .await;
}

#[tokio::test]
async fn initial_signer_set_with_unsigned_legacy_binding_without_kbs_fails_closed() {
    let (_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_initial_legacy_binding").await;
    let (org_id, user_id, app_id) = insert_signer_rotation_app(&pool, None, None).await;
    let suffix = app_id.simple().to_string();
    sqlx::query(
        "INSERT INTO kbs_tls_bindings
            (app_id, binding_key, repository, tag, namespace, service_account,
             tenant_instance_identity_hash)
         VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5)",
    )
    .bind(app_id)
    .bind(format!("tls-{}", &suffix[..12]))
    .bind(format!("cap-{}", &suffix[..12]))
    .bind(format!("cap-{}-sa", &suffix[..12]))
    .bind("33".repeat(32))
    .execute(&pool)
    .await
    .expect("seed unsigned legacy binding");
    assert!(
        !crate::kbs::read_legacy_publication_obligation(&pool)
            .await
            .expect("read legacy obligation"),
        "the regression requires an unsigned binding without a signer-bearing marker"
    );
    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read app name");
    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "initial-legacy-binding-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    let refused = rotate_signer(
        auth,
        State(state),
        Path(app_name),
        Json(RotateSignerRequest {
            subject: "new-subject".to_string(),
            issuer: "new-issuer".to_string(),
            email_confirmation_token: None,
        }),
    )
    .await
    .expect_err("a live unsigned binding requires KBS to publish its new signer");
    assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.1.0["code"], "kbs_publication_not_configured");
    let (subject, binding_subject): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT app.signer_identity_subject, binding.signer_identity_subject
           FROM apps AS app JOIN kbs_tls_bindings AS binding ON binding.app_id = app.id
          WHERE app.id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("read unchanged identities");
    assert_eq!((subject, binding_subject), (None, None));
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.signer.set'",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("read audits");
    assert_eq!(audits, 0);
    crate::test_support::drop_isolated_database("cap119_initial_legacy_binding", pool).await;
}

#[tokio::test]
async fn initial_signer_set_in_signed_mode_without_kbs_config_fails_closed() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_initial_set_pending").await;
    let new_subject = "https://github.com/acme/first/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://first-issuer.example.test";
    let (org_id, user_id, app_id) = insert_signer_rotation_app(&pool, None, None).await;
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1
          WHERE singleton",
    )
    .execute(&pool)
    .await
    .expect("enter signed-policy mode");

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "signer-initial-set-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load app name");

    let pending = rotate_signer(
        clone_auth(&auth),
        State(state),
        Path(app_name),
        Json(RotateSignerRequest {
            subject: new_subject.to_string(),
            issuer: new_issuer.to_string(),
            email_confirmation_token: None,
        }),
    )
    .await
    .expect_err("initial set in signed mode without KBS config must not report success");
    assert_eq!(pending.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(pending.1.0["code"], "kbs_publication_not_configured");
    let committed_subject: Option<String> =
        sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load app subject after rejected initial set");
    assert!(committed_subject.is_none());
    let set_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = 'app.signer.set'",
    )
    .bind(org_id)
    .fetch_one(&pool)
    .await
    .expect("count initial set audits");
    assert_eq!(set_audits, 0);

    crate::test_support::drop_isolated_database("cap119_initial_set_pending", pool).await;
}

/// Issue #119 regression: rotating a signer on an unsigned-only install
/// (desired_generation = 0, no workload artifacts) must keep the install
/// unsigned -- entering signed mode with an empty artifact set would deny
/// every workload -- while still carrying the new identity into
/// kbs_tls_bindings, the legacy Rego render source.  Runs against its own
/// per-process database so the singleton starts at the exact
/// unsigned-only state and no concurrent test can bump it mid-assertion.
#[tokio::test]
async fn signer_rotation_never_flips_an_unsigned_install_into_signed_mode() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_unsigned_rotation").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let (org_id, user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    insert_legacy_tls_binding(&pool, app_id, previous_subject, previous_issuer).await;
    // The isolated database migrates empty, so the singleton starts at the
    // unsigned-only state (migration 0041 seeds desired_generation = 0).
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (0, 0, 0),
        "the isolated database must start unsigned"
    );

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let hmac_key = [7u8; 32];
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "unsigned-rotation-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";

    let token = crate::auth::jwt::issue_signer_rotation_token(
        &hmac_key,
        &SignerRotationTokenInput {
            user_id,
            org_id,
            app_id,
            previous_subject: previous_subject.to_string(),
            previous_issuer: previous_issuer.to_string(),
            new_subject: new_subject.to_string(),
            new_issuer: new_issuer.to_string(),
        },
        chrono::Duration::seconds(600),
    )
    .expect("issue unsigned rotation token");

    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load unsigned app name");

    let Json(rotated) = rotate_signer(
        clone_auth(&auth),
        State(state.clone()),
        Path(app_name),
        Json(RotateSignerRequest {
            subject: new_subject.to_string(),
            issuer: new_issuer.to_string(),
            email_confirmation_token: Some(token),
        }),
    )
    .await
    .expect("unsigned rotation succeeds");
    assert_eq!(
        rotated.signer_identity_subject.as_deref(),
        Some(new_subject)
    );

    // The legacy binding must carry the new identity into the next Rego
    // render.
    let (binding_subject, binding_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load tls binding identity after rotation");
    assert_eq!(
        binding_subject.as_deref(),
        Some(new_subject),
        "rotation must update the legacy Rego binding signer subject"
    );
    assert_eq!(
        binding_issuer.as_deref(),
        Some(new_issuer),
        "rotation must update the legacy Rego binding signer issuer"
    );

    // The install must still be unsigned: rotation neither enters signed
    // mode nor owes any debt there.
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (0, 0, 0),
        "rotation on an unsigned-only install must not enter signed mode"
    );

    crate::test_support::drop_isolated_database("cap119_unsigned_rotation", pool).await;
}

/// Codex review finding on #187: the rotation-token route must embed the
/// exact stored previous identity in its claims. `rotate_signer_commit`
/// verifies the claims against the untrimmed database values, so trimming
/// them at issuance made every token for a whitespace-padded stored
/// identity fail verification and the signer could never be rotated. The
/// route is exercised directly (not the jwt helper) because the trimming
/// lived in the route; the token it hands out must drive a rotation.
#[tokio::test]
async fn signer_rotation_token_preserves_whitespace_padded_stored_identity() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_padded_identity_rotation").await;
    let stored_subject =
        "  https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main  ";
    let stored_issuer = "  https://token.actions.githubusercontent.com  ";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(stored_subject), Some(stored_issuer)).await;
    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "padded-identity-rotation-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load padded app name");

    let Json(token_response) = issue_signer_rotation_token_route(
        clone_auth(&auth),
        State(state.clone()),
        Path(app_name.clone()),
        Json(SignerRotationTokenRequest {
            subject: new_subject.to_string(),
            issuer: new_issuer.to_string(),
        }),
    )
    .await
    .expect("token issuance must accept a whitespace-padded stored identity");

    let Json(rotated) = rotate_signer(
        clone_auth(&auth),
        State(state.clone()),
        Path(app_name),
        Json(RotateSignerRequest {
            subject: new_subject.to_string(),
            issuer: new_issuer.to_string(),
            email_confirmation_token: Some(token_response.token),
        }),
    )
    .await
    .expect("the issued token must drive the rotation despite padded stored bytes");
    assert_eq!(
        rotated.signer_identity_subject.as_deref(),
        Some(new_subject)
    );
    assert_eq!(rotated.signer_identity_issuer.as_deref(), Some(new_issuer));

    crate::test_support::drop_isolated_database("cap119_padded_identity_rotation", pool).await;
}

/// Codex review finding on #187: when a legacy publication obligation is
/// recorded (migration 0069: a signer-bearing legacy policy was rendered at
/// least once) but KBS publication is unconfigured, the rotation must be
/// refused inside the identity-change transaction instead of committing and
/// then confirming success while the previously published legacy policy can
/// keep authorizing the rotated-out signer. The refusal precedes every
/// token, identity, withdrawal, and audit mutation and leaves the request
/// retryable. The no-obligation positive case stays pinned by
/// signer_rotation_never_flips_an_unsigned_install_into_signed_mode.
#[tokio::test]
async fn signer_rotation_refuses_when_legacy_publication_obligation_lacks_kbs_config() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_legacy_obligation_refusal").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let (org_id, user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    insert_legacy_tls_binding(&pool, app_id, previous_subject, previous_issuer).await;
    crate::kbs::record_legacy_publication_obligation(&pool)
        .await
        .expect("record legacy publication obligation");

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let hmac_key = [7u8; 32];
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "legacy-obligation-refusal-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let token = crate::auth::jwt::issue_signer_rotation_token(
        &hmac_key,
        &SignerRotationTokenInput {
            user_id,
            org_id,
            app_id,
            previous_subject: previous_subject.to_string(),
            previous_issuer: previous_issuer.to_string(),
            new_subject: new_subject.to_string(),
            new_issuer: new_issuer.to_string(),
        },
        chrono::Duration::seconds(600),
    )
    .expect("issue rotation token");
    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load app name");

    let refused = rotate_signer(
        clone_auth(&auth),
        State(state.clone()),
        Path(app_name),
        Json(RotateSignerRequest {
            subject: new_subject.to_string(),
            issuer: new_issuer.to_string(),
            email_confirmation_token: Some(token),
        }),
    )
    .await
    .expect_err(
        "rotation must be refused while a legacy publication obligation lacks KBS configuration",
    );
    assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.1.0["code"], "kbs_publication_not_configured");

    // Nothing mutated: identity, binding, token, and audit are untouched.
    let (subject, issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer FROM apps WHERE id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load app identity after refused rotation");
    assert_eq!(subject.as_deref(), Some(previous_subject));
    assert_eq!(issuer.as_deref(), Some(previous_issuer));
    let (binding_subject, binding_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load tls binding identity after refused rotation");
    assert_eq!(binding_subject.as_deref(), Some(previous_subject));
    assert_eq!(binding_issuer.as_deref(), Some(previous_issuer));
    let consumed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count consumed rotation tokens after refused rotation");
    assert_eq!(consumed, 0, "the refusal must leave the token unconsumed");
    let rotate_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = 'app.signer.rotate'",
    )
    .bind(org_id)
    .fetch_one(&pool)
    .await
    .expect("count rotation audits after refused rotation");
    assert_eq!(rotate_audits, 0);

    crate::test_support::drop_isolated_database("cap119_legacy_obligation_refusal", pool).await;
}

/// Codex review finding on #187: the committed-rotation confirmation path
/// must not report success for an unconfigured install with a recorded
/// legacy publication obligation -- a previously rendered legacy policy can
/// keep authorizing the rotated-out signer. It reports the same
/// publication-pending error as the signed-mode-without-configuration case
/// so the caller retries once KBS publication is configured again.
#[tokio::test]
async fn signer_publication_confirmation_pends_for_legacy_obligation_without_kbs_config() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_legacy_obligation_pending").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let (_org_id, _user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    insert_legacy_tls_binding(&pool, app_id, previous_subject, previous_issuer).await;
    crate::kbs::record_legacy_publication_obligation(&pool)
        .await
        .expect("record legacy publication obligation");

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();

    let pending = crate::routes::apps::reconcile_signer_publication(
        &state,
        app_id,
        previous_subject,
        previous_issuer,
        0,
    )
    .await
    .expect_err(
        "unconfigured confirmation with a recorded legacy obligation must not report success",
    );
    assert_eq!(pending.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        pending.1.0["code"],
        crate::routes::apps::SIGNER_ROTATION_PUBLICATION_PENDING_CODE
    );

    crate::test_support::drop_isolated_database("cap119_legacy_obligation_pending", pool).await;
}

/// Issue #119 rollout-window regression: between migration 0052 applying
/// and the new binary replacing the old one, a pre-0052 replica's
/// rotate_signer rewrites only the apps row -- it inserts no withdrawal
/// rows, consumes no jti, and enqueues no generation.  Migration 0052's
/// apps_signer_rotation_withdrawal trigger fences that writer inside the
/// database: the identity change itself withdraws the rotated-out
/// artifacts, carries the new identity into the legacy binding, and owes
/// the deferred generation bump while signed-policy mode is active.  The
/// direct UPDATE below is exactly the statement a pre-0052 binary runs.
#[tokio::test]
async fn old_binary_signer_rotation_via_direct_sql_is_fenced_by_the_apps_trigger() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_old_binary_rotation").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, _user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    let descriptor_core_hash = insert_signed_artifact_for_identity(
        &pool,
        org_id,
        app_id,
        previous_subject,
        previous_issuer,
    )
    .await;
    insert_legacy_tls_binding(&pool, app_id, previous_subject, previous_issuer).await;
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1
          WHERE singleton",
    )
    .execute(&pool)
    .await
    .expect("enter signed-policy mode");

    // The pre-0067 rotation: a bare apps identity rewrite, nothing else.
    // The consumption fence must reject it. A committed token-less rotation
    // would let the same jti be accepted again after a rotate-back.
    let rejected = sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer  = $2,
                signer_identity_set_at  = now(),
                updated_at              = now()
          WHERE id = $3",
    )
    .bind(new_subject)
    .bind(new_issuer)
    .bind(app_id)
    .execute(&pool)
    .await;
    let rejection = rejected.expect_err("a token-less rotation must not commit");
    assert!(
        rejection
            .to_string()
            .contains("atomic rotation-token consumption"),
        "unexpected rejection: {rejection}"
    );
    let unchanged_subject: Option<String> =
        sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load subject after the rejected rotation");
    assert_eq!(unchanged_subject.as_deref(), Some(previous_subject));
    let withdrawn_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM withdrawn_signer_artifacts WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count withdrawals after the rejected rotation");
    assert_eq!(
        withdrawn_before, 0,
        "a rejected rotation must withdraw nothing"
    );

    // The new writer updates apps and then inserts the jti. The deferred
    // fence sees that insert at commit, and the withdrawal trigger still
    // runs for the committed change.
    commit_rotation_with_token(&pool, org_id, app_id, new_subject, new_issuer).await;

    let withdrawn: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM withdrawn_signer_artifacts
          WHERE descriptor_core_hash = $1 AND app_id = $2",
    )
    .bind(&descriptor_core_hash)
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count withdrawn artifacts after old-binary rotation");
    assert_eq!(
        withdrawn, 1,
        "the trigger must withdraw the old-signer artifact for ANY writer"
    );
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 1),
        "the trigger must owe the deferred bump without moving desired_generation"
    );
    let (binding_subject, binding_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load tls binding identity after old-binary rotation");
    assert_eq!(
        binding_subject.as_deref(),
        Some(new_subject),
        "the trigger must carry the new identity into the legacy Rego binding"
    );
    assert_eq!(
        binding_issuer.as_deref(),
        Some(new_issuer),
        "the trigger must carry the new issuer into the legacy Rego binding"
    );

    // An apps update that does not change the identity owes nothing.
    sqlx::query("UPDATE apps SET updated_at = now() WHERE id = $1")
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("non-identity apps update");
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 1),
        "non-identity updates must not owe anything"
    );

    // The initial set (NULL -> identity) owes nothing: no artifact can be
    // signed under a missing identity, and the app's first binding insert
    // carries the identity anyway. The trigger still fires so a binding
    // that already exists (created by an earlier unsigned deployment)
    // carries the newly committed identity immediately.
    let (_org_id2, _user_id2, app_id2) = insert_signer_rotation_app(&pool, None, None).await;
    let binding2_suffix = app_id2.simple().to_string();
    sqlx::query(
        "INSERT INTO kbs_tls_bindings (
             app_id, binding_key, repository, tag, namespace, service_account,
             tenant_instance_identity_hash
         ) VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5)
         ON CONFLICT (app_id) DO NOTHING",
    )
    .bind(app_id2)
    .bind(format!("tls-{}", &binding2_suffix[..12]))
    .bind(format!("cap-{}", &binding2_suffix[..12]))
    .bind(format!("cap-{}-sa", &binding2_suffix[..12]))
    .bind("33".repeat(32))
    .execute(&pool)
    .await
    .expect("insert unsigned-era tls binding");
    sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer  = $2,
                signer_identity_set_at  = now()
          WHERE id = $3",
    )
    .bind(new_subject)
    .bind(new_issuer)
    .bind(app_id2)
    .execute(&pool)
    .await
    .expect("initial signer set");
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 1),
        "the initial signer set must owe nothing"
    );
    let withdrawn_app2: i64 =
        sqlx::query_scalar("SELECT count(*) FROM withdrawn_signer_artifacts WHERE app_id = $1")
            .bind(app_id2)
            .fetch_one(&pool)
            .await
            .expect("count withdrawn artifacts for the initial-set app");
    assert_eq!(withdrawn_app2, 0, "initial set must withdraw nothing");
    let (binding2_subject, binding2_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id2)
    .fetch_one(&pool)
    .await
    .expect("load unsigned-era binding after the initial set");
    assert_eq!(
        binding2_subject.as_deref(),
        Some(new_subject),
        "the initial set must carry the new identity into an existing legacy binding"
    );
    assert_eq!(
        binding2_issuer.as_deref(),
        Some(new_issuer),
        "the initial set must carry the new issuer into an existing legacy binding"
    );

    crate::test_support::drop_isolated_database("cap119_old_binary_rotation", pool).await;
}

/// Pre-migration rotations left kbs_tls_bindings holding the rotated-out
/// signer, and the legacy Rego render keeps authorizing that stale identity.
/// Migration 0052's backfill must align every live binding with the app's
/// committed identity, not just withdraw the old signer's artifacts.
#[tokio::test]
async fn migration_backfill_repairs_stale_legacy_tls_bindings() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_stale_binding_backfill").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, _user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    let descriptor_core_hash = insert_signed_artifact_for_identity(
        &pool,
        org_id,
        app_id,
        previous_subject,
        previous_issuer,
    )
    .await;
    insert_legacy_tls_binding(&pool, app_id, previous_subject, previous_issuer).await;
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1
          WHERE singleton",
    )
    .execute(&pool)
    .await
    .expect("enter signed-policy mode");

    // Recreate the pre-0052 world, then rotate with old-binary semantics:
    // the apps row changes, the binding does not.
    sqlx::raw_sql(
        "DROP TRIGGER apps_signer_rotation_withdrawal ON apps;
         DROP TRIGGER IF EXISTS apps_signer_rotation_token_consumption ON apps;
         DROP FUNCTION enforce_signer_rotation_withdrawal();
         DROP FUNCTION IF EXISTS enforce_signer_rotation_token_consumption();
         DROP TABLE consumed_signer_rotation_tokens;
         DROP TABLE withdrawn_signer_artifacts;
         ALTER TABLE kbs_signed_policy_reconciliation DROP COLUMN withdrawal_bumps_owed;",
    )
    .execute(&pool)
    .await
    .expect("restore schema before the withdrawal migration");
    sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer  = $2,
                signer_identity_set_at  = now(),
                updated_at              = now()
          WHERE id = $3",
    )
    .bind(new_subject)
    .bind(new_issuer)
    .bind(app_id)
    .execute(&pool)
    .await
    .expect("pre-0052 signer rotation");
    let (stale_subject, stale_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load binding before the migration");
    assert_eq!(stale_subject.as_deref(), Some(previous_subject));
    assert_eq!(stale_issuer.as_deref(), Some(previous_issuer));

    sqlx::raw_sql(include_str!(
        "../../../../migrations/0067_signer_rotation_jti_and_policy.sql"
    ))
    .execute(&pool)
    .await
    .expect("execute production withdrawal migration");

    let (repaired_subject, repaired_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load binding after the migration");
    assert_eq!(
        repaired_subject.as_deref(),
        Some(new_subject),
        "the backfill must repair the stale legacy binding to the app's identity"
    );
    assert_eq!(
        repaired_issuer.as_deref(),
        Some(new_issuer),
        "the backfill must repair the stale legacy binding to the app's issuer"
    );
    let withdrawn: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM withdrawn_signer_artifacts
          WHERE descriptor_core_hash = $1 AND app_id = $2",
    )
    .bind(&descriptor_core_hash)
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count withdrawn artifacts after the migration");
    assert_eq!(
        withdrawn, 1,
        "the backfill must still withdraw the rotated-out signer's artifacts"
    );
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 1),
        "the backfill must owe the deferred withdrawal bump"
    );

    crate::test_support::drop_isolated_database("cap119_stale_binding_backfill", pool).await;
}

/// A rotate-back must not resurrect legacy KBS admission for the
/// rotated-out signer: the B -> A rotation carries A back into
/// kbs_tls_bindings (the binding tracks the committed identity), but the
/// A -> B step withdrew A's deployed artifacts and that withdrawal is
/// durable. Coincident image and init-data measurements do not prove a
/// new workload instance, so the legacy Rego render excludes the binding
/// permanently; a fresh deployment must authorize through signed-policy
/// candidates instead.
#[tokio::test]
async fn rotate_back_to_withheld_signer_fails_closed_permanently() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_rotate_back_legacy").await;
    let subject_a = "https://github.com/acme/retired/.github/workflows/ci.yaml@refs/heads/main";
    let issuer_a = "https://token.actions.githubusercontent.com";
    let subject_b = "https://github.com/acme/active/.github/workflows/ci.yaml@refs/heads/main";
    let issuer_b = "https://new-issuer.example.test";
    let (org_id, _user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(subject_a), Some(issuer_a)).await;
    let old_measurement: Vec<u8> = (0..32u8).collect();
    let new_measurement: Vec<u8> = (1..33u8).collect();
    let old_image = format!(
        "ghcr.io/acme/workload@sha256:{}",
        hex::encode(&old_measurement)
    );
    let new_image = format!(
        "ghcr.io/acme/workload@sha256:{}",
        hex::encode(&new_measurement)
    );
    insert_signed_artifact_for_identity_with_hash(
        &pool,
        org_id,
        app_id,
        subject_a,
        issuer_a,
        &old_measurement,
    )
    .await;
    insert_legacy_tls_binding(&pool, app_id, subject_a, issuer_a).await;
    sqlx::query(
        "UPDATE kbs_tls_bindings SET image_digest = $2, init_data_hash = $3 WHERE app_id = $1",
    )
    .bind(app_id)
    .bind(&old_image)
    .bind(&old_measurement)
    .execute(&pool)
    .await
    .unwrap();

    // Baseline: the live artifact admits the binding.
    let admitted = crate::kbs::load_legacy_tls_bindings(&pool)
        .await
        .expect("load admitted legacy tls bindings");
    assert_eq!(admitted.len(), 1, "the live signer must start admitted");

    // A token-less rotate-back is the migration-window replay: an old writer
    // already changed the identity without recording the jti, so the new
    // binary would accept that jti again. The consumption fence rejects it
    // before any withdrawal or binding change.
    let rejected = sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer  = $2,
                signer_identity_set_at  = now(),
                updated_at              = now()
          WHERE id = $3",
    )
    .bind(subject_b)
    .bind(issuer_b)
    .bind(app_id)
    .execute(&pool)
    .await;
    let rejection = rejected.expect_err("a token-less rotation must not commit");
    assert!(
        rejection
            .to_string()
            .contains("atomic rotation-token consumption"),
        "unexpected rejection: {rejection}"
    );
    let still_a: Option<String> =
        sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load subject after the rejected rotate");
    assert_eq!(still_a.as_deref(), Some(subject_a));

    // A -> B, then the rotate-back B -> A, each with a same-transaction token
    // consumption (the new writer's order). The withdrawal trigger still
    // performs the artifact withdrawal and the binding carry on both changes.
    for (subject, issuer) in [(subject_b, issuer_b), (subject_a, issuer_a)] {
        commit_rotation_with_token(&pool, org_id, app_id, subject, issuer).await;
    }

    // The binding tracks the committed identity ...
    let (binding_subject, binding_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer
           FROM kbs_tls_bindings WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load tls binding after the rotate-back");
    assert_eq!(binding_subject.as_deref(), Some(subject_a));
    assert_eq!(binding_issuer.as_deref(), Some(issuer_a));

    // ... A's artifact is withdrawn (durably) ...
    let withdrawn: i64 =
        sqlx::query_scalar("SELECT count(*) FROM withdrawn_signer_artifacts WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count withdrawn artifacts after the rotate-back");
    assert_eq!(
        withdrawn, 1,
        "the A -> B rotation must withdraw A's artifact"
    );

    // ... and the legacy render fails closed: no live artifact under A
    // exists, so the burned workload must not regain admission.
    let admitted = crate::kbs::load_legacy_tls_bindings(&pool)
        .await
        .expect("load admitted legacy tls bindings after the rotate-back");
    assert!(
        admitted.is_empty(),
        "a rotated-out signer must not regain legacy admission without a fresh artifact, got {admitted:?}"
    );

    insert_signed_artifact_for_identity_with_hash(
        &pool,
        org_id,
        app_id,
        subject_a,
        issuer_a,
        &new_measurement,
    )
    .await;
    assert!(
        crate::kbs::load_legacy_tls_bindings(&pool)
            .await
            .unwrap()
            .is_empty(),
        "artifact acceptance must not readmit the previous workload's binding"
    );
    for (image, init_data_hash) in [
        (&new_image, &old_measurement),
        (&old_image, &new_measurement),
    ] {
        sqlx::query(
            "UPDATE kbs_tls_bindings SET image_digest = $2, init_data_hash = $3 WHERE app_id = $1",
        )
        .bind(app_id)
        .bind(image)
        .bind(init_data_hash)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            crate::kbs::load_legacy_tls_bindings(&pool)
                .await
                .unwrap()
                .is_empty(),
            "both the image reference and init-data measurement must match live authority"
        );
    }
    sqlx::query(
        "UPDATE kbs_tls_bindings SET image_digest = $2, init_data_hash = $3 WHERE app_id = $1",
    )
    .bind(app_id)
    .bind(&new_image)
    .bind(&new_measurement)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        crate::kbs::load_legacy_tls_bindings(&pool)
            .await
            .expect("load admitted legacy tls bindings after the refreshed measurements")
            .is_empty(),
        "matching image and init-data measurements do not prove a new workload instance; the withdrawn binding must never be readmitted"
    );

    crate::test_support::drop_isolated_database("cap119_rotate_back_legacy", pool).await;
}

/// The withdrawal filter must not over-reach: identities that were never
/// rotated out still admit immediately (the initial set carries the identity
/// into an existing legacy binding without waiting for a deployment), and
/// unsigned (NULL identity) bindings keep rendering exactly as before.
#[tokio::test]
async fn never_withdrawn_signer_identities_still_admit_immediately_in_legacy_mode() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_legacy_fresh_identity").await;

    // A genuine unsigned install: NULL-identity bindings render unchanged.
    let (_org_id1, _user_id1, app_id1) = insert_signer_rotation_app(&pool, None, None).await;
    let suffix1 = app_id1.simple().to_string();
    sqlx::query(
        "INSERT INTO kbs_tls_bindings (
             app_id, binding_key, repository, tag, namespace, service_account,
             tenant_instance_identity_hash
         ) VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5)",
    )
    .bind(app_id1)
    .bind(format!("tls-{}-unsigned", &suffix1[..12]))
    .bind(format!("cap-{}", &suffix1[..12]))
    .bind(format!("cap-{}-sa", &suffix1[..12]))
    .bind("22".repeat(32))
    .execute(&pool)
    .await
    .expect("insert unsigned legacy tls binding");

    // An unsigned-era app whose owner performs the initial signer set: the
    // fresh identity admits immediately (no artifact and no withdrawal rows
    // exist for it, so nothing can have been burned under it).
    let (_org_id2, _user_id2, app_id2) = insert_signer_rotation_app(&pool, None, None).await;
    let suffix2 = app_id2.simple().to_string();
    sqlx::query(
        "INSERT INTO kbs_tls_bindings (
             app_id, binding_key, repository, tag, namespace, service_account,
             tenant_instance_identity_hash
         ) VALUES ($1, $2, 'default', 'workload-secret-seed', $3, $4, $5)",
    )
    .bind(app_id2)
    .bind(format!("tls-{}-initial", &suffix2[..12]))
    .bind(format!("cap-{}", &suffix2[..12]))
    .bind(format!("cap-{}-sa", &suffix2[..12]))
    .bind("33".repeat(32))
    .execute(&pool)
    .await
    .expect("insert unsigned-era legacy tls binding");
    let fresh_subject = "https://github.com/acme/fresh/.github/workflows/ci.yaml@refs/heads/main";
    let fresh_issuer = "https://fresh-issuer.example.test";
    sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer  = $2,
                signer_identity_set_at  = now(),
                updated_at              = now()
          WHERE id = $3",
    )
    .bind(fresh_subject)
    .bind(fresh_issuer)
    .bind(app_id2)
    .execute(&pool)
    .await
    .expect("initial signer set via direct sql");

    let admitted = crate::kbs::load_legacy_tls_bindings(&pool)
        .await
        .expect("load admitted legacy tls bindings");
    let mut admitted_keys: Vec<String> = admitted
        .iter()
        .map(|binding| binding.binding_key.clone())
        .collect();
    admitted_keys.sort();
    let mut expected_keys = vec![
        format!("tls-{}-unsigned", &suffix1[..12]),
        format!("tls-{}-initial", &suffix2[..12]),
    ];
    expected_keys.sort();
    assert_eq!(
        admitted_keys, expected_keys,
        "unsigned bindings and never-withdrawn identities must both render"
    );
    let initial_binding = admitted
        .iter()
        .find(|binding| binding.binding_key == format!("tls-{}-initial", &suffix2[..12]))
        .expect("the initial-set binding must be admitted");
    assert_eq!(
        initial_binding.signer_identity_subject.as_deref(),
        Some(fresh_subject)
    );
    assert_eq!(
        initial_binding.signer_identity_issuer.as_deref(),
        Some(fresh_issuer)
    );

    crate::test_support::drop_isolated_database("cap119_legacy_fresh_identity", pool).await;
}

// Pause the production migration after its backfill, before trigger installation.
// An old signer writer must wait on the migration lock, then fail closed: after
// 0067 commits, a token-less identity update is rejected.
#[tokio::test]
async fn migration_backfill_window_is_fenced_by_the_apps_write_exclusion_lock() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_backfill_window").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, _user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    let descriptor_core_hash = insert_signed_artifact_for_identity(
        &pool,
        org_id,
        app_id,
        previous_subject,
        previous_issuer,
    )
    .await;
    insert_legacy_tls_binding(&pool, app_id, previous_subject, previous_issuer).await;
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1
          WHERE singleton",
    )
    .execute(&pool)
    .await
    .expect("enter signed-policy mode");

    sqlx::raw_sql(
        "DROP TRIGGER apps_signer_rotation_withdrawal ON apps;
         DROP TRIGGER IF EXISTS apps_signer_rotation_token_consumption ON apps;
         DROP FUNCTION enforce_signer_rotation_withdrawal();
         DROP FUNCTION IF EXISTS enforce_signer_rotation_token_consumption();
         DROP TABLE consumed_signer_rotation_tokens;
         DROP TABLE withdrawn_signer_artifacts;
         ALTER TABLE kbs_signed_policy_reconciliation DROP COLUMN withdrawal_bumps_owed;",
    )
    .execute(&pool)
    .await
    .expect("restore schema before the withdrawal migration");

    async fn wait_for_blocker(pool: &sqlx::PgPool, waiting: i32, blocking: i32) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let blocked: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                    .bind(blocking)
                    .bind(waiting)
                    .fetch_one(pool)
                    .await
                    .unwrap();
                if blocked {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("expected database lock dependency did not appear");
    }

    // This table lock pauses the migration's ALTER TABLE after the backfill,
    // leaving the exact unsafe window open without rewriting the migration.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT singleton FROM kbs_signed_policy_reconciliation FOR UPDATE")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();

    let mut existing_writer = pool.begin().await.unwrap();
    sqlx::query("UPDATE apps SET updated_at = clock_timestamp() WHERE id = $1")
        .bind(app_id)
        .execute(&mut *existing_writer)
        .await
        .unwrap();
    let existing_writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *existing_writer)
        .await
        .unwrap();
    let mut migration = pool.begin().await.unwrap();
    let migration_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *migration)
        .await
        .unwrap();
    let migration = tokio::spawn(async move {
        sqlx::Executor::execute(
            &mut *migration,
            include_str!("../../../../migrations/0067_signer_rotation_jti_and_policy.sql"),
        )
        .await
        .expect("execute production withdrawal migration");
        migration.commit().await.unwrap();
    });
    wait_for_blocker(&pool, migration_pid, existing_writer_pid).await;
    // Deploy transactions take apps before workload_artifacts. Migration must
    // not hold the artifact FK lock while waiting for an existing app writer.
    sqlx::query("LOCK TABLE workload_artifacts IN ROW EXCLUSIVE MODE NOWAIT")
        .execute(&mut *existing_writer)
        .await
        .expect("migration must preserve app-before-artifact lock ordering");
    existing_writer.commit().await.unwrap();
    wait_for_blocker(&pool, migration_pid, gate_pid).await;

    let mut writer_connection = pool.acquire().await.unwrap();
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer_connection)
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        sqlx::query(
            "UPDATE apps
                SET signer_identity_subject = $1,
                    signer_identity_issuer = $2,
                    signer_identity_set_at = now(),
                    updated_at = now()
              WHERE id = $3",
        )
        .bind(new_subject)
        .bind(new_issuer)
        .bind(app_id)
        .execute(&mut *writer_connection)
        .await
    });
    wait_for_blocker(&pool, writer_pid, migration_pid).await;
    gate.commit().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), migration)
        .await
        .expect("migration finishes once its gate opens")
        .expect("migration task panics propagate");

    let writer_result = tokio::time::timeout(std::time::Duration::from_secs(5), writer)
        .await
        .expect("blocked rotation finishes after the migration commits")
        .expect("rotation task panics propagate");
    let rejection =
        writer_result.expect_err("a token-less rotation queued across 0067 must be rejected");
    assert!(
        rejection
            .to_string()
            .contains("atomic rotation-token consumption"),
        "unexpected rejection: {rejection}"
    );
    let rotated_subject: Option<String> =
        sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load app subject after the rejected rotation");
    assert_eq!(
        rotated_subject.as_deref(),
        Some(previous_subject),
        "the rotation behind the lock must not commit without a token"
    );
    let withdrawn: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM withdrawn_signer_artifacts
          WHERE descriptor_core_hash = $1 AND app_id = $2",
    )
    .bind(&descriptor_core_hash)
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count withdrawn artifacts after the rejected rotation");
    assert_eq!(
        withdrawn, 0,
        "a rejected rotation must not withdraw the live signer"
    );
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 0),
        "a rejected rotation must not owe a withdrawal bump"
    );

    crate::test_support::drop_isolated_database("cap119_backfill_window", pool).await;
}

fn clone_auth(auth: &AuthContext) -> AuthContext {
    AuthContext {
        user_id: auth.user_id,
        org_id: auth.org_id,
        org_name: auth.org_name.clone(),
        role: auth.role,
        api_key: auth.api_key.clone(),
        management_origin: auth.management_origin,
    }
}

#[tokio::test]
async fn signer_rotation_publication_failure_reports_pending_and_retry_confirms() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap119_rotation_pending_retry").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    insert_signed_artifact_for_identity(&pool, org_id, app_id, previous_subject, previous_issuer)
        .await;
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation SET desired_generation = 1 WHERE singleton",
    )
    .execute(&pool)
    .await
    .expect("enter signed-policy mode");

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let hmac_key = [7u8; 32];
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "rotation-pending-test".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    state.kbs_policy = Some(test_kbs_policy_config());
    let provider = std::sync::Arc::new(tokio::sync::Mutex::new(KbsPolicyProvider::new(false)));

    let token = crate::auth::jwt::issue_signer_rotation_token(
        &hmac_key,
        &SignerRotationTokenInput {
            user_id,
            org_id,
            app_id,
            previous_subject: previous_subject.to_string(),
            previous_issuer: previous_issuer.to_string(),
            new_subject: new_subject.to_string(),
            new_issuer: new_issuer.to_string(),
        },
        chrono::Duration::seconds(600),
    )
    .expect("issue signer rotation token");

    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load app name");

    crate::kbs::TEST_KUBE_CLIENT
        .scope(kbs_policy_kube_client(provider.clone()), async {
            // First attempt: the rotation commits, but the provider is down, so
            // the fenced publication cannot be confirmed.
            let pending = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: Some(token.clone()),
                }),
            )
            .await
            .expect_err("failed publication must not report success");
            assert_eq!(pending.0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                pending.1.0["code"],
                crate::routes::apps::SIGNER_ROTATION_PUBLICATION_PENDING_CODE,
                "the failure must be the explicit committed-pending error, not a bare 500"
            );
            assert_eq!(pending.1.0["committed"], true);

            // The rotation itself is durable exactly once: identity, jti,
            // withdrawal, and the owed bump.
            let committed_subject: Option<String> =
                sqlx::query_scalar("SELECT signer_identity_subject FROM apps WHERE id = $1")
                    .bind(app_id)
                    .fetch_one(&pool)
                    .await
                    .expect("load committed subject");
            assert_eq!(committed_subject.as_deref(), Some(new_subject));
            let jti_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count consumed jti rows");
            assert_eq!(jti_rows, 1, "the rotation token was consumed exactly once");
            let audit_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = 'app.signer.rotate'",
            )
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .expect("count rotation audit rows");
            assert_eq!(audit_rows, 1, "exactly one rotation was committed");
            assert_eq!(
                read_withdrawal_reconciliation_state(&pool).await,
                (1, 0, 1),
                "the withdrawal debt stays owed until publication succeeds"
            );

            // Same-request retry (the consumed token cannot be replayed): the
            // committed identity equals the target, so the route CONFIRMS the
            // rotation -- no token path, no second mutation -- and re-drives the
            // KBS publication under the fence.
            {
                let mut provider = provider.lock().await;
                provider.healthy = true;
            }
            // The failed publication path released its fence (fail-open between
            // retries; the periodic reconciler owns convergence), so the
            // confirmation retry can claim it immediately.
            let Json(confirmed) = rotate_signer(
                clone_auth(&auth),
                State(state.clone()),
                Path(app_name.clone()),
                Json(RotateSignerRequest {
                    subject: new_subject.to_string(),
                    issuer: new_issuer.to_string(),
                    email_confirmation_token: Some(token.clone()),
                }),
            )
            .await
            .expect("confirmation retry must succeed once publication is confirmed");
            assert_eq!(
                confirmed.signer_identity_subject.as_deref(),
                Some(new_subject)
            );

            // The confirmation added NO second mutation: same single audit row,
            // same single jti, and the debt is now published and consumed.
            let audit_rows_after: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = 'app.signer.rotate'",
            )
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .expect("count rotation audit rows after confirmation");
            assert_eq!(
                audit_rows_after, 1,
                "the confirmation must not rotate again"
            );
            let jti_rows_after: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("count consumed jti rows after confirmation");
            assert_eq!(jti_rows_after, 1);
            assert_eq!(
                read_withdrawal_reconciliation_state(&pool).await,
                (2, 0, 0),
                "the confirmation retry must publish and consume the owed bump"
            );
            {
                let provider = provider.lock().await;
                assert_eq!(
                    provider.published_generation(),
                    Some(2),
                    "the owed generation must be live before success is reported"
                );
            }
        })
        .await;

    crate::test_support::drop_isolated_database("cap119_rotation_pending_retry", pool).await;
}

#[tokio::test]
async fn signer_rotation_refuses_when_signed_mode_activates_while_it_waits_for_the_app_lane() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap187_rotation_activation_race").await;
    let previous_subject = "https://github.com/acme/old/.github/workflows/ci.yaml@refs/heads/main";
    let previous_issuer = "https://token.actions.githubusercontent.com";
    let new_subject = "https://github.com/acme/new/.github/workflows/ci.yaml@refs/heads/main";
    let new_issuer = "https://new-issuer.example.test";
    let (org_id, user_id, app_id) =
        insert_signer_rotation_app(&pool, Some(previous_subject), Some(previous_issuer)).await;
    let descriptor_core_hash = insert_signed_artifact_for_identity(
        &pool,
        org_id,
        app_id,
        previous_subject,
        previous_issuer,
    )
    .await;
    // Activation happens only after the rotation is blocked on the app lane.

    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    let auth = AuthContext {
        user_id,
        org_id,
        org_name: "rotation-activation-race".to_string(),
        role: Role::Owner,
        api_key: None,
        management_origin: crate::auth::middleware::ManagementOrigin::Public,
    };
    let token = crate::auth::jwt::issue_signer_rotation_token(
        &[7u8; 32],
        &SignerRotationTokenInput {
            user_id,
            org_id,
            app_id,
            previous_subject: previous_subject.to_string(),
            previous_issuer: previous_issuer.to_string(),
            new_subject: new_subject.to_string(),
            new_issuer: new_issuer.to_string(),
        },
        chrono::Duration::seconds(600),
    )
    .expect("issue rotation token for the activation race");
    let app_name = sqlx::query_scalar::<_, String>("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load app name");

    let mut lane = pool.begin().await.expect("begin app lane hold");
    crate::deploy::lock_app_deployment_lane(&mut lane, app_id)
        .await
        .expect("hold app deployment lane");
    let lane_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lane)
        .await
        .expect("read lane holder pid");

    let rotation = tokio::spawn(async move {
        rotate_signer(
            clone_auth(&auth),
            State(state),
            Path(app_name),
            Json(RotateSignerRequest {
                subject: new_subject.to_string(),
                issuer: new_issuer.to_string(),
                email_confirmation_token: Some(token),
            }),
        )
        .await
    });

    // Observe the lock wait rather than assuming the rotation reached the lane.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                  WHERE wait_event_type = 'Lock'
                    AND wait_event = 'advisory'
                    AND $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(lane_pid)
            .fetch_optional(&pool)
            .await
            .expect("poll for the rotation blocked on the app lane");
            if waiting.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the rotation must block on the held app deployment lane");

    let mut activation = pool.begin().await.expect("begin signed-mode activation");
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 1
          WHERE singleton",
    )
    .execute(&mut *activation)
    .await
    .expect("activate signed-policy mode");
    activation.commit().await.expect("commit activation");
    lane.commit().await.expect("release app deployment lane");

    let refused = tokio::time::timeout(Duration::from_secs(5), rotation)
        .await
        .expect("the rotation settles once the lane opens")
        .expect("rotation task panics propagate");
    let err = match refused {
        Ok(_) => {
            panic!("an unconfigured rotation must refuse once signed mode activated mid-flight")
        }
        Err(err) => err,
    };
    assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        err.1.0["code"], "kbs_publication_not_configured",
        "the refusal must be the retryable pre-commit gate, not a committed-but-pending report"
    );

    let (signer_subject, signer_issuer): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT signer_identity_subject, signer_identity_issuer FROM apps WHERE id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("load signer identity after the refusal");
    assert_eq!(signer_subject.as_deref(), Some(previous_subject));
    assert_eq!(signer_issuer.as_deref(), Some(previous_issuer));
    let jti_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM consumed_signer_rotation_tokens WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count consumed jti rows after the refusal");
    assert_eq!(jti_rows, 0, "the refusal must leave the token unconsumed");
    let audit_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = 'app.signer.rotate'",
    )
    .bind(org_id)
    .fetch_one(&pool)
    .await
    .expect("count rotation audit rows after the refusal");
    assert_eq!(
        audit_rows, 0,
        "the refusal must not write a rotation audit row"
    );
    let withdrawn: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM withdrawn_signer_artifacts
          WHERE descriptor_core_hash = $1 AND app_id = $2",
    )
    .bind(&descriptor_core_hash)
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("count withdrawn artifacts after the refusal");
    assert_eq!(withdrawn, 0, "the refusal must not withdraw the old signer");
    assert_eq!(
        read_withdrawal_reconciliation_state(&pool).await,
        (1, 0, 0),
        "only the activation may have touched the reconciliation singleton: no withdrawal debt"
    );

    crate::test_support::drop_isolated_database("cap187_rotation_activation_race", pool).await;
}

#[tokio::test]
async fn abandon_teardown_proceeds_past_unreachable_workload() {
    // An isolated per-test database: the shared test database's global
    // kbs_signed_policy_reconciliation singleton and kbs_policy/edge_config
    // fences are mutated by other tests (and sibling CI worktrees sharing
    // the PostgreSQL server), which would fail the delete at the KBS
    // publication step before teardown is ever attempted.
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_abandon_teardown_delete").await;
    let auth = unique_admin_auth();
    // Unique slug (not the historic fixed one): the app domain — and with it
    // the dns/edge mutation fences — derives from it, so concurrent tests
    // cannot fence each other out.
    let slug = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO organizations (id, name, cust_slug)
         VALUES ($1, $2, $3)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(auth.org_id)
    .bind(format!("abandon-test-org-{}", &slug[..8]))
    .bind(&slug[..8])
    .execute(&pool)
    .await
    .expect("insert abandon test organization");
    sqlx::query(
        "INSERT INTO users (id, display_name)
         VALUES ($1, 'Abandon Teardown Test')
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(auth.user_id)
    .execute(&pool)
    .await
    .expect("insert abandon test user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)
         ON CONFLICT (user_id, org_id) DO UPDATE
            SET role = EXCLUDED.role, removed_at = NULL",
    )
    .bind(auth.user_id)
    .bind(auth.org_id)
    .execute(&pool)
    .await
    .expect("insert abandon test membership");
    let app_id = uuid::Uuid::new_v4();
    let suffix = app_id.simple().to_string();
    let app_name = format!("abandon-{}", &suffix[..8]);
    let namespace = format!("cap-{}", &suffix[..8]);
    sqlx::query(
        "INSERT INTO apps (
             id, org_id, name, namespace, instance_id, tenant_id,
             service_account, bootstrap_owner_pubkey_hash,
             tenant_instance_identity_hash, domain, tee_domain, status
         ) VALUES ($1, $2, $5, $6, $7, $7, 'cap-abandon-sa',
                   $3, $4, 'abandon-test.example.test',
                   'abandon-test.tee.example.test',
                   'running'::app_status_enum)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(app_id)
    .bind(auth.org_id)
    .bind("00".repeat(32))
    .bind("11".repeat(32))
    .bind(&app_name)
    .bind(&namespace)
    .bind(&suffix)
    .execute(&pool)
    .await
    .expect("insert abandon test app");
    // Keep the signed-policy reconciliation idle so the abandoned attempt
    // proceeds deterministically to the provider (edge) step.
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 0, configmap_generation = 0,
                applied_generation = 0",
    )
    .execute(&pool)
    .await
    .expect("reset signed policy reconciliation");

    // The app has a live (watching) deployment, so the delete's flip
    // transaction supersedes something: an unreachable teardown must NOT
    // claim the delete was atomic by restoring the status — the superseded
    // operation cannot be reconstructed. The app stays 'deleting' (wired and
    // retryable under the teardown-pending rules). Insert the apply job
    // before the deployment: a nonterminal deployment requires its job row
    // (schema trigger), while the job's deployment reference is deferred.
    let live_deployment = uuid::Uuid::new_v4();
    let mut fx = pool.begin().await.expect("begin live deployment fixture");
    sqlx::query(
        "INSERT INTO deployment_apply_jobs (
             deployment_id, app_id, org_id, source_deployment_id,
             payload_version, payload, payload_sha256,
             cleanup_app_on_setup_failure, signed_required,
             artifact_deployment_id, artifact_descriptor_core_hash,
             log_encryption, state
         ) VALUES ($1, $2, $3, $1, 1,
                   '{\"version\":1,\"log_encryption\":null}'::jsonb,
                   $4, true, false, NULL, NULL, NULL, 'pending')",
    )
    .bind(live_deployment)
    .bind(app_id)
    .bind(auth.org_id)
    .bind(vec![5u8; 32])
    .execute(&mut *fx)
    .await
    .expect("insert live apply job");
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot,
                             workload_spec_published_at)
         VALUES ($1, $2, $3, 'watching'::deploy_status_enum, '{}'::jsonb, clock_timestamp())",
    )
    .bind(live_deployment)
    .bind(auth.org_id)
    .bind(app_id)
    .execute(&mut *fx)
    .await
    .expect("insert live watching deployment");
    fx.commit().await.expect("commit live deployment fixture");

    let mut state = unreachable_tee_state();
    state.db = pool.clone();

    // Without the override, an unreachable teardown fails atomically and
    // restores the app.
    let (status, body) = crate::routes::apps::delete_app_before(
        auth.clone(),
        State(state.clone()),
        Path(app_name.clone()),
        None,
        false,
    )
    .await
    .expect_err("unreachable teardown must fail the delete");
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{:?}", body.0);
    assert_eq!(body.0["error"], "app_delete_teardown_unavailable");
    let post_failure: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        post_failure, "deleting",
        "a teardown failure after this attempt superseded the watching deployment must not \
         restore the status: the app is no longer unchanged"
    );
    let superseded_live: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM deployments WHERE id = $1 AND status = 'failed'")
            .bind(live_deployment)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        superseded_live, 1,
        "the watching deployment was superseded by the delete flip"
    );

    // The first attempt's failure released its leases into finite reclaim
    // quarantine; expire them so the abandoned attempt can re-claim (mirrors
    // the idempotency lane's expiry).
    for statement in [
        "DELETE FROM app_mutation_leases WHERE app_id = $1",
        "UPDATE external_resource_mutation_leases
            SET locked_until = clock_timestamp() - interval '2 seconds',
                reclaim_after = clock_timestamp() - interval '1 second'
          WHERE operation_id = $1 AND reclaim_after <> 'infinity'::timestamptz",
    ] {
        sqlx::query(statement)
            .bind(app_id)
            .execute(&pool)
            .await
            .expect("expire first-attempt lease quarantine");
    }

    // With the override, the delete proceeds past the failed teardown (and
    // then fails at the provider step, since no Kubernetes cluster is
    // reachable from tests) and no longer restores the app.
    let (status, body) = crate::routes::apps::delete_app_before(
        auth.clone(),
        State(state.clone()),
        Path(app_name.clone()),
        None,
        true,
    )
    .await
    .expect_err("provider step fails without a cluster, but past teardown");
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_ne!(
        body.0["error"], "app_delete_teardown_unavailable",
        "the abandoned attempt must proceed past the teardown step"
    );
    let abandoned: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(abandoned, "deleting");

    crate::test_support::drop_isolated_database("cap_abandon_teardown_delete", pool).await;
}

#[tokio::test]
async fn teardown_failure_after_supersede_keeps_deleting() {
    // Same shared-database exposure as the abandon test above: another
    // test's signed-policy singleton bump or global fence would fail the
    // delete at the KBS publication step before the teardown is reached.
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_supersede_teardown_delete").await;
    let auth = unique_admin_auth();
    let org_id = auth.org_id;
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO users (id, display_name)
         VALUES ($1, 'Supersede Restore Test') ON CONFLICT (id) DO NOTHING",
    )
    .bind(auth.user_id)
    .execute(&pool)
    .await
    .expect("insert user");
    sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
        .bind(org_id)
        .bind(format!("supersede-{}", &suffix[..8]))
        .bind(&suffix[..8])
        .execute(&pool)
        .await
        .expect("insert organization");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert membership");

    let app_id = uuid::Uuid::new_v4();
    let app_name = format!("supersede-{}", &suffix[..8]);
    let namespace = format!("cap-{}", &suffix[..8]);
    let domain = format!("{}-sp.example.test", &suffix[..8]);
    let tee_domain = format!("{}-sp.tee.example.test", &suffix[..8]);
    sqlx::query(
        "INSERT INTO apps (
             id, org_id, name, namespace, instance_id, tenant_id,
             service_account, bootstrap_owner_pubkey_hash,
             tenant_instance_identity_hash, domain, tee_domain, status
         ) VALUES ($1, $2, $5, $6, $7, $7, 'cap-supersede-sa',
                   $3, $4, $8, $9, 'running'::app_status_enum)",
    )
    .bind(app_id)
    .bind(org_id)
    .bind("00".repeat(32))
    .bind("11".repeat(32))
    .bind(&app_name)
    .bind(&namespace)
    .bind(&suffix)
    .bind(&domain)
    .bind(&tee_domain)
    .execute(&pool)
    .await
    .expect("insert app");

    // A live (watching) deployment with its queued apply job: the delete's
    // flip transaction will supersede it. A nonterminal deployment requires
    // its apply job row at INSERT time (schema trigger), while the job's
    // deployment reference is deferred.
    let live_deployment = uuid::Uuid::new_v4();
    let mut fx = pool.begin().await.expect("begin deployment fixture");
    sqlx::query(
        "INSERT INTO deployment_apply_jobs (
             deployment_id, app_id, org_id, source_deployment_id,
             payload_version, payload, payload_sha256,
             cleanup_app_on_setup_failure, signed_required,
             artifact_deployment_id, artifact_descriptor_core_hash,
             log_encryption, state
         ) VALUES ($1, $2, $3, $1, 1,
                   '{\"version\":1,\"log_encryption\":null}'::jsonb,
                   $4, true, false, NULL, NULL, NULL, 'pending')",
    )
    .bind(live_deployment)
    .bind(app_id)
    .bind(org_id)
    .bind(vec![5u8; 32])
    .execute(&mut *fx)
    .await
    .expect("insert apply job");
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot,
                             workload_spec_published_at)
         VALUES ($1, $2, $3, 'watching'::deploy_status_enum, '{}'::jsonb, clock_timestamp())",
    )
    .bind(live_deployment)
    .bind(org_id)
    .bind(app_id)
    .execute(&mut *fx)
    .await
    .expect("insert watching deployment");
    fx.commit().await.expect("commit deployment fixture");

    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 0, configmap_generation = 0,
                applied_generation = 0",
    )
    .execute(&pool)
    .await
    .expect("reset signed policy reconciliation");

    let mut state = unreachable_tee_state();
    state.db = pool.clone();

    let (status, body) = crate::routes::apps::delete_app_before(
        auth.clone(),
        State(state),
        Path(app_name),
        None,
        false,
    )
    .await
    .expect_err("unreachable teardown must fail the delete");
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{:?}", body.0);
    assert_eq!(body.0["error"], "app_delete_teardown_unavailable");
    assert_eq!(
        body.0["reason"], "app_kept_deleting",
        "a superseding attempt must tell the client the app was not restored"
    );
    let post_failure: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read post-failure status");
    assert_eq!(
        post_failure, "deleting",
        "a teardown failure after this attempt superseded the watching deployment must not \
         restore the status: the app is no longer unchanged"
    );
    let superseded_live: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM deployments WHERE id = $1 AND status = 'failed'")
            .bind(live_deployment)
            .fetch_one(&pool)
            .await
            .expect("read superseded deployment status");
    assert_eq!(
        superseded_live, 1,
        "the watching deployment was superseded by the delete flip"
    );

    crate::test_support::drop_isolated_database("cap_supersede_teardown_delete", pool).await;
}

/// Delete admission on an already-deleting app must not autocommit the
/// recovered publication stamp (cap#234): the stamp IS the deleting-selector
/// change, and committing it before the signed-policy generation bump leaves
/// the recovered artifact pinned at an already-applied generation whenever
/// the attempt exits early. The budget-refusal exit must leave the row
/// unstamped and the policy generation unmoved, so the deleting reconciler
/// can still stamp and bump in one transaction.
#[tokio::test]
async fn delete_admission_does_not_autocommit_a_recovered_publication_stamp() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_delete_recovery_stamp").await;
    let (org_id, app_id) = crate::kbs::tests::insert_test_app(&pool, "deleting").await;
    let mut auth = unique_admin_auth();
    auth.org_id = org_id;
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Delete Recovery Test')")
        .bind(auth.user_id)
        .execute(&pool)
        .await
        .expect("insert delete recovery user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert delete recovery membership");
    crate::kbs::tests::insert_test_keyring_version(&pool, org_id, 1, &["bb".repeat(32).as_str()])
        .await;
    sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("mark workload teardown pending");

    // The last completed workload is stamped; the newer generation is the
    // crash window — its StatefulSet write landed and only the publication
    // stamp was lost.
    let now = chrono::Utc::now();
    let completed = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(&pool, org_id, app_id, completed, "healthy", now)
        .await;
    let completed_artifact =
        crate::kbs::tests::insert_test_artifact(&pool, app_id, completed, "aa").await;
    crate::kbs::tests::insert_test_job(
        &pool,
        org_id,
        app_id,
        completed,
        completed,
        Some((completed, &completed_artifact)),
    )
    .await;
    crate::kbs::tests::mark_test_workload_published(&pool, completed).await;
    let crashed = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(
        &pool,
        org_id,
        app_id,
        crashed,
        "failed",
        now + chrono::Duration::seconds(1),
    )
    .await;
    sqlx::query(
        "UPDATE deployments
            SET apply_committed_at = clock_timestamp(),
                manifest_hash = 'written',
                namespace_fence_generations = ARRAY[4]::bigint[]
          WHERE id = $1",
    )
    .bind(crashed)
    .execute(&pool)
    .await
    .expect("open the crash window");
    let crashed_artifact =
        crate::kbs::tests::insert_test_artifact(&pool, app_id, crashed, "de").await;
    crate::kbs::tests::insert_failed_apply_job(
        &pool,
        org_id,
        app_id,
        crashed,
        &crashed_artifact,
        7,
    )
    .await;

    // Trustee already applied the policy generation that lacks the live
    // artifact — a recovered selector published at this generation would
    // collide with it.
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 5, configmap_generation = 5, applied_generation = 5",
    )
    .execute(&pool)
    .await
    .expect("pin the applied policy generation");

    let mut state = unreachable_tee_state();
    state.db = pool.clone();
    state.kube_client = crate::deploy::tests::publication_statefulset_client(crashed, false);
    // A pin growth that crosses the byte budget must be refused before the
    // stamp exists.
    state.kbs_policy = Some(crate::kbs::KbsPolicyConfig {
        namespace: "cap-test".to_string(),
        configmap_name: "resource-policy".to_string(),
        policy_key: "policy.rego".to_string(),
        deployment_name: "trustee".to_string(),
        required: false,
        signed_policy_retention: 6,
        signed_policy_max_bytes: 1,
        policy_probe: None,
        publish_quiescence: std::time::Duration::ZERO,
    });

    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture app name");
    let (status, body) = crate::routes::apps::delete_app_before(
        auth,
        State(state.clone()),
        Path(app_name),
        None,
        false,
    )
    .await
    .expect_err("a pin growth past the byte budget must refuse the delete");
    assert_eq!(status, StatusCode::CONFLICT, "{:?}", body.0);
    assert_eq!(body.0["error"], "app_delete_kbs_policy_budget_exceeded");

    let (stamped, generation): (bool, i64) = sqlx::query_as(
        "SELECT deployment.workload_spec_published_at IS NOT NULL,
                reconciliation.desired_generation
           FROM deployments AS deployment
           CROSS JOIN kbs_signed_policy_reconciliation AS reconciliation
          WHERE deployment.id = $1
            AND reconciliation.singleton",
    )
    .bind(crashed)
    .fetch_one(&pool)
    .await
    .expect("read stamp and policy generation");
    assert!(
        !stamped,
        "the budget refusal must leave the recovered stamp uncommitted"
    );
    assert_eq!(
        generation, 5,
        "the refusal must not move the policy generation"
    );

    // The refusal left the row healable: the deleting reconciler stamps and
    // bumps in one transaction, so the recovered selector publishes at a new
    // generation instead of colliding with the applied one.
    let healed = crate::deploy::recover_deleting_workload_publications(&pool, &state.kube_client)
        .await
        .expect("heal the deferred publication stamp");
    assert!(healed, "the reconciler must pick the deferred stamp up");
    let (stamped, generation): (bool, i64) = sqlx::query_as(
        "SELECT deployment.workload_spec_published_at IS NOT NULL,
                reconciliation.desired_generation
           FROM deployments AS deployment
           CROSS JOIN kbs_signed_policy_reconciliation AS reconciliation
          WHERE deployment.id = $1
            AND reconciliation.singleton",
    )
    .bind(crashed)
    .fetch_one(&pool)
    .await
    .expect("read healed stamp and policy generation");
    assert!(
        stamped,
        "the reconciler must stamp the recovered generation"
    );
    assert_eq!(
        generation, 6,
        "the reconciler must bump the generation together with the stamp"
    );

    crate::test_support::drop_isolated_database("cap_delete_recovery_stamp", pool).await;
}

/// A fake kube client for the destroy-classifier admission path (cap piece
/// i of the silent-destroy fix): serves the namespaced pods LIST (the
/// field-selected point query the live-pod probe uses) with one ordinal-0
/// pod owned by the statefulset and labeled with the live deployment id,
/// and the statefulset GET with the publication identity (label, mutation
/// generation 4, manifest hash "written") plus the uid the pod's owner
/// reference carries. Every other request fails closed with a 404.
async fn classifier_kube_client(
    namespace: &str,
    app_name: &str,
    statefulset_uid: &str,
    live_deployment_id: uuid::Uuid,
) -> kube::Client {
    use axum::http::{Request, Response};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use tower::service_fn;

    let pod_list = serde_json::json!({
        "apiVersion": "v1",
        "kind": "PodList",
        "items": [{
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("{app_name}-0"),
                "namespace": namespace,
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "StatefulSet",
                    "name": app_name,
                    "uid": statefulset_uid,
                    "controller": true,
                }],
                "labels": {
                    "enclava.dev/deployment-id": live_deployment_id.to_string(),
                },
            },
            "spec": { "containers": [{ "name": "app" }] },
        }],
    });
    let statefulset = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": app_name,
            "namespace": namespace,
            "uid": statefulset_uid,
            "annotations": {
                "enclava.dev/cap-provider-mutation-generation": "4",
                "enclava.dev/manifest-hash": "written",
            },
        },
        "spec": {
            "replicas": 1,
            "template": {
                "metadata": {
                    "labels": {
                        (enclava_engine::manifest::DEPLOYMENT_ID_LABEL):
                            live_deployment_id.to_string(),
                    },
                },
            },
        },
    });
    let pods_path = format!("/api/v1/namespaces/{namespace}/pods");
    let sets_path = format!("/apis/apps/v1/namespaces/{namespace}/statefulsets/{app_name}");
    kube::Client::new(
        service_fn(move |request: Request<Body>| {
            let pod_list = pod_list.clone();
            let statefulset = statefulset.clone();
            let pods_path = pods_path.clone();
            let sets_path = sets_path.clone();
            async move {
                let path = request.uri().path().to_string();
                let _ = request.into_body().collect().await;
                let (status, body) = if path == pods_path {
                    (200, pod_list)
                } else if path == sets_path {
                    (200, statefulset)
                } else {
                    (404, serde_json::json!({"kind": "Status", "code": 404}))
                };
                Ok::<_, std::io::Error>(
                    Response::builder()
                        .status(status)
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
            }
        }),
        "default",
    )
}

/// Seed one already-deleting app with the destroy-classifier's diagnosed
/// shape: a PUBLISHED label row whose manifest hash agrees with the live
/// object, plus an unpublished competitor claiming the live generation.
/// `competitor_entered` opens the crash window (apply_committed_at set);
/// leaving it false is the diagnosed fixture — the competitor completed
/// out of band WITHOUT the pod ever running its spec.
#[allow(clippy::too_many_arguments)]
async fn seed_classifier_wedge(
    pool: &sqlx::PgPool,
    competitor_status: &str,
    competitor_job_state: &str,
    competitor_entered: bool,
) -> (AuthContext, uuid::Uuid, uuid::Uuid, uuid::Uuid) {
    let (org_id, app_id) = crate::kbs::tests::insert_test_app(pool, "deleting").await;
    let mut auth = unique_admin_auth();
    auth.org_id = org_id;
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Classifier Test')")
        .bind(auth.user_id)
        .execute(pool)
        .await
        .expect("insert classifier user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert classifier membership");
    sqlx::query("UPDATE apps SET workload_teardown_required = true WHERE id = $1")
        .bind(app_id)
        .execute(pool)
        .await
        .expect("mark workload teardown pending");

    let now = chrono::Utc::now();
    // Unsigned apply jobs throughout (artifact columns null): the fixture
    // needs no workload_artifacts rows, which keeps the signed-policy
    // revocation enqueue inactive so the admission can run its teardown
    // stage against the unreachable TEE.

    // The intermediate-publication ladder the teardown pin probe keys on:
    // a completed generation 1, then the label watching at generation 2,
    // then a newer published generation 3. The live pod runs the label.
    let completed_old = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(pool, org_id, app_id, completed_old, "healthy", now)
        .await;
    crate::kbs::tests::insert_test_job(pool, org_id, app_id, completed_old, completed_old, None)
        .await;
    crate::kbs::tests::mark_test_workload_published(pool, completed_old).await;

    // The label: the recorded writer. Published, hash agreeing with the
    // live object, fence 2 (the live generation 4 is the competitor's
    // claim).
    let label = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(pool, org_id, app_id, label, "healthy", now).await;
    crate::kbs::tests::insert_test_job(pool, org_id, app_id, label, label, None).await;
    sqlx::query(
        "UPDATE deployments
            SET manifest_hash = 'written',
                namespace_fence_generations = ARRAY[2]::bigint[]
          WHERE id = $1",
    )
    .bind(label)
    .execute(pool)
    .await
    .expect("seed the label row");
    crate::kbs::tests::mark_test_workload_published(pool, label).await;

    // A newer published generation, so the label is an intermediate
    // publication (completed gen 1 < label gen 2 < newest gen 3): the pin
    // probe must read the live pod and pin the generation it runs.
    let newer = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(
        pool,
        org_id,
        app_id,
        newer,
        "healthy",
        now + chrono::Duration::seconds(1),
    )
    .await;
    crate::kbs::tests::insert_test_job(pool, org_id, app_id, newer, newer, None).await;
    crate::kbs::tests::mark_test_workload_published(pool, newer).await;

    // The competitor: a redeploy whose CLI call dropped mid-flight. Claims
    // the live generation 4; unpublished; entered only when the fixture
    // asks for the crash window. A nonterminal status needs its durable
    // apply job to exist first (the require_nonterminal trigger), so the
    // row lands terminal and the pending fixture flips it after the job.
    let competitor = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(
        pool,
        org_id,
        app_id,
        competitor,
        "failed",
        now + chrono::Duration::seconds(2),
    )
    .await;
    crate::kbs::tests::insert_test_job(pool, org_id, app_id, competitor, competitor, None).await;
    sqlx::query(
        "UPDATE deployments
            SET manifest_hash = NULL,
                namespace_fence_generations = ARRAY[4]::bigint[]
          WHERE id = $1",
    )
    .bind(competitor)
    .execute(pool)
    .await
    .expect("seed the competitor row");
    if competitor_entered {
        sqlx::query(
            "UPDATE deployments
                SET apply_committed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(competitor)
        .execute(pool)
        .await
        .expect("open the crash window on the competitor");
    }

    // The apply jobs' identity generations follow the insertion ladder
    // (the column is GENERATED ALWAYS): 1 completed, the label pending at
    // 2, the newer published pending at 3, and the competitor at 4 in the
    // given terminal/in-flight state. A pending (never completed) job is
    // exactly the intermediate-publication shape the pin probe exists for.
    for (deployment_id, state) in [
        (completed_old, "completed"),
        (label, "pending"),
        (newer, "pending"),
        (competitor, competitor_job_state),
    ] {
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = $2
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .bind(state)
        .execute(pool)
        .await
        .expect("space the apply job ladder");
    }
    // Flip the competitor's deployment to its in-flight status only now:
    // the nonterminal trigger requires its durable apply job (the ladder
    // above set it) to exist first.
    if competitor_status != "failed" {
        sqlx::query("UPDATE deployments SET status = $2::deploy_status_enum WHERE id = $1")
            .bind(competitor)
            .bind(competitor_status)
            .execute(pool)
            .await
            .expect("flip the competitor to its in-flight status");
    }

    (auth, app_id, label, competitor)
}

/// The admission path of the destroy-classifier override (cap piece i of
/// the silent-destroy fix). The diagnosed shape — a published label whose
/// hash agrees with the live object, plus a competitor that completed out
/// of band without ever entering the StatefulSet step — must PROCEED past
/// the publication recovery: the phase transaction commits, the teardown
/// pin selects the label's artifact, and supersede_incomplete_deployments
/// terminalizes only a pending competitor (a completed one is untouched).
/// A competitor that DID enter still gets the 503, now carrying the
/// machine-readable sibling code.
#[tokio::test]
async fn delete_admission_admits_the_diagnosed_wedge_and_pins_the_label() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_destroy_classifier").await;

    // Fixture A: the diagnosed shape, the competitor completed out of band.
    let (auth, app_id, label, competitor) =
        seed_classifier_wedge(&pool, "failed", "failed", false).await;
    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture app name");
    let namespace: String = sqlx::query_scalar("SELECT namespace FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture namespace");
    let statefulset_uid = format!("uid-{}", uuid::Uuid::new_v4().simple());
    let mut state = unreachable_tee_state();
    state.db = pool.clone();
    state.kube_client =
        classifier_kube_client(&namespace, &app_name, &statefulset_uid, label).await;

    // The admission proceeds past the publication recovery into the
    // teardown stage against the unreachable TEE: whatever THAT stage
    // answers — Ok, or its own teardown refusal — is never the
    // publication-recovery 503 that wedged the destroy forever.
    let publication_refusal = "live workload publication could not be verified; retry deletion. abandon_teardown skips this check and selects teardown authority without a classified live spec";
    match crate::routes::apps::delete_app_before(
        auth,
        State(state.clone()),
        Path(app_name.clone()),
        None,
        false,
    )
    .await
    {
        Ok(status) => assert_ne!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "an admitted delete never answers the publication 503"
        ),
        Err((status, body)) => assert!(
            !(status == StatusCode::SERVICE_UNAVAILABLE && body.0["error"] == publication_refusal),
            "the diagnosed shape must not 503 on publication: {status} {:?}",
            body.0
        ),
    }
    // The phase transaction committed: the teardown pin selects the LABEL's
    // artifact (the live pod still runs the label's spec — the competitor
    // never wrote).
    let pinned: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT deployment_id FROM teardown_live_deployment_pins WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("read the teardown pin");
    assert_eq!(
        pinned,
        Some(label),
        "the teardown pin must select the label's artifact"
    );
    // The completed-but-unpublished competitor is untouched: supersede only
    // terminalizes in-flight rows, and the completed one already is.
    let competitor_status: String =
        sqlx::query_scalar("SELECT status::text FROM deployments WHERE id = $1")
            .bind(competitor)
            .fetch_one(&pool)
            .await
            .expect("read competitor status");
    assert_eq!(
        competitor_status, "failed",
        "the completed competitor is untouched by supersede"
    );

    // Fixture B: the competitor is PENDING (in flight) — same admission,
    // and supersede_incomplete_deployments terminalizes it failed.
    let (auth_b, app_id_b, label_b, competitor_b) =
        seed_classifier_wedge(&pool, "pending", "pending", false).await;
    let app_name_b: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id_b)
        .fetch_one(&pool)
        .await
        .expect("read fixture b app name");
    let namespace_b: String = sqlx::query_scalar("SELECT namespace FROM apps WHERE id = $1")
        .bind(app_id_b)
        .fetch_one(&pool)
        .await
        .expect("read fixture b namespace");
    let statefulset_uid_b = format!("uid-{}", uuid::Uuid::new_v4().simple());
    let mut state_b = unreachable_tee_state();
    state_b.db = pool.clone();
    state_b.kube_client =
        classifier_kube_client(&namespace_b, &app_name_b, &statefulset_uid_b, label_b).await;
    match crate::routes::apps::delete_app_before(
        auth_b,
        State(state_b),
        Path(app_name_b),
        None,
        false,
    )
    .await
    {
        Ok(status_b) => assert_ne!(
            status_b,
            StatusCode::SERVICE_UNAVAILABLE,
            "an admitted delete never answers the publication 503"
        ),
        Err((status_b, body_b)) => assert!(
            !(status_b == StatusCode::SERVICE_UNAVAILABLE
                && body_b.0["error"] == publication_refusal),
            "the pending-competitor shape must not 503 on publication: {status_b} {:?}",
            body_b.0
        ),
    }
    let (pinned_b, superseded_b): (Option<uuid::Uuid>, i64) = sqlx::query_as(
        "SELECT (SELECT deployment_id FROM teardown_live_deployment_pins WHERE app_id = $2),
                (SELECT COUNT(*) FROM deployments
                  WHERE id = $1 AND status::text = 'failed')",
    )
    .bind(competitor_b)
    .bind(app_id_b)
    .fetch_one(&pool)
    .await
    .expect("read fixture b pin and supersede");
    assert_eq!(
        pinned_b,
        Some(label_b),
        "fixture b pins the label's artifact"
    );
    assert_eq!(
        superseded_b, 1,
        "the pending competitor is terminalized failed by supersede"
    );
}

/// The competing-ENTERED fixture: a competitor that DID enter the
/// StatefulSet step keeps the ambiguous answer, and the 503 carries BOTH
/// keys — the byte-identical error sentence and the machine-readable
/// sibling code the PaaS sanitizer forwards.
#[tokio::test]
async fn delete_admission_refuses_a_competing_entered_row_with_both_keys() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_destroy_classifier_refused").await;
    let (auth, app_id, label, _competitor) =
        seed_classifier_wedge(&pool, "failed", "failed", true).await;
    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture app name");
    let namespace: String = sqlx::query_scalar("SELECT namespace FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture namespace");
    let statefulset_uid = format!("uid-{}", uuid::Uuid::new_v4().simple());
    let mut state = unreachable_tee_state();
    state.db = pool.clone();
    state.kube_client =
        classifier_kube_client(&namespace, &app_name, &statefulset_uid, label).await;

    let (status, body) =
        crate::routes::apps::delete_app_before(auth, State(state), Path(app_name), None, false)
            .await
            .expect_err("a competing ENTERED row must keep the 503 refusal");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body.0["error"],
        "live workload publication could not be verified; retry deletion. abandon_teardown skips this check and selects teardown authority without a classified live spec",
        "the error sentence stays byte-identical"
    );
    assert_eq!(
        body.0["code"],
        crate::deploy::DeployError::PublicationUnclassified.public_code(),
        "the sibling code is the refusal's own public code"
    );
    // The refusal rolled the phase transaction back: no pin was written.
    let pinned: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT deployment_id FROM teardown_live_deployment_pins WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_optional(&pool)
    .await
    .expect("read the teardown pin");
    assert_eq!(pinned, None, "the refusal writes no pin");
}

#[tokio::test]
async fn non_running_app_with_seed_evidence_requires_teardown_on_destroy() {
    // Regression for the stale_owner_seed-on-normal-destroy defect: the
    // durable `workload_teardown_required` flag used to record
    // `status == running` only, so a fully deployed workload whose recorded
    // status was 'failed' or 'creating' (e.g. a redeploy left the app row
    // non-running while its TEE stayed live, or a destroy landing mid-boot)
    // skipped the confidential teardown, deleted the namespace, and reported
    // success while `soft_delete_owner_binding` recorded a waiver — blocking
    // every same-name recreate with 409 stale_owner_seed.
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_seed_evidence_delete").await;
    let auth = unique_admin_auth();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO users (id, display_name)
         VALUES ($1, 'Seed Evidence Delete Test') ON CONFLICT (id) DO NOTHING",
    )
    .bind(auth.user_id)
    .execute(&pool)
    .await
    .expect("insert user");
    sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
        .bind(auth.org_id)
        .bind(format!("seed-evidence-{}", &suffix[..8]))
        .bind(&suffix[..8])
        .execute(&pool)
        .await
        .expect("insert organization");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(auth.org_id)
    .execute(&pool)
    .await
    .expect("insert membership");
    sqlx::query(
        "UPDATE kbs_signed_policy_reconciliation
            SET desired_generation = 0, configmap_generation = 0,
                applied_generation = 0",
    )
    .execute(&pool)
    .await
    .expect("reset signed policy reconciliation");

    let mut state = unreachable_tee_state();
    state.db = pool.clone();

    let teardown_state = |app_id: uuid::Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (bool, Option<chrono::DateTime<chrono::Utc>>)>(
                "SELECT workload_teardown_required, workload_teardown_completed_at
                   FROM apps WHERE id = $1",
            )
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("read teardown state")
        }
    };

    for recorded_status in ["failed", "creating", "stopped"] {
        let app_id = uuid::Uuid::new_v4();
        let app_suffix = app_id.simple().to_string();
        let app_name = format!("seed-ev-{}", &app_suffix[..8]);
        let namespace = format!("cap-{}", &app_suffix[..8]);
        let domain = format!("{}-se.example.test", &app_suffix[..8]);
        let tee_domain = format!("{}-se.tee.example.test", &app_suffix[..8]);
        sqlx::query(
            "INSERT INTO apps (
                 id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain, status
             ) VALUES ($1, $2, $5, $6, $7, $7, 'cap-seed-sa',
                       $3, $4, $8, $9, $10::app_status_enum)",
        )
        .bind(app_id)
        .bind(auth.org_id)
        .bind("00".repeat(32))
        .bind("11".repeat(32))
        .bind(&app_name)
        .bind(&namespace)
        .bind(&app_suffix)
        .bind(&domain)
        .bind(&tee_domain)
        .bind(recorded_status)
        .execute(&pool)
        .await
        .expect("insert non-running app");
        // Seed evidence: a terminal deployment row means this app's owner
        // seed may already exist in KBS even though the recorded status is
        // not 'running'.
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot,
                             workload_spec_published_at)
             VALUES ($1, $2, $3, 'healthy'::deploy_status_enum, '{}'::jsonb, clock_timestamp())",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(auth.org_id)
        .bind(app_id)
        .execute(&pool)
        .await
        .expect("insert healthy deployment row");

        for attempt in 0..2 {
            let Err((status, body)) = crate::routes::apps::delete_app_before(
                auth.clone(),
                State(state.clone()),
                Path(app_name.clone()),
                None,
                false,
            )
            .await
            else {
                panic!(
                    "{recorded_status} attempt {attempt}: destroy of an app with \
                     seed evidence returned success — it must fail on \
                     confidential teardown instead of recording a waiver"
                );
            };
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{:?}", body.0);
            assert_eq!(
                body.0["error"], "app_delete_teardown_unavailable",
                "teardown must be attempted (and fail here) rather than skipped"
            );
            assert_eq!(
                body.0["reason"], "app_restored",
                "a nothing-touched failure restores the pre-delete status"
            );
            let app_status: String =
                sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
                    .bind(app_id)
                    .fetch_one(&pool)
                    .await
                    .expect("read post-failure status");
            assert_eq!(app_status, recorded_status);
            assert_eq!(
                teardown_state(app_id).await,
                (true, None),
                "{recorded_status} attempt {attempt}: seed evidence must persist \
                 workload_teardown_required for every retry"
            );
            let waivers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM kbs_owner_seed_waivers")
                .fetch_one(&pool)
                .await
                .expect("count waivers");
            assert_eq!(
                waivers, 0,
                "a normal destroy must never record a waiver without --abandon-teardown"
            );
        }
    }

    // Control: a non-running app with NO deployment or binding rows has no
    // seed to erase, so its destroy still skips teardown — it proceeds to the
    // provider steps and fails there (no cluster in tests), proving the
    // skip is now evidence-based, not status-based.
    let fresh_app_id = uuid::Uuid::new_v4();
    let app_suffix = fresh_app_id.simple().to_string();
    let app_name = format!("seed-nv-{}", &app_suffix[..8]);
    let fresh_domain = format!("{}-nv.example.test", &app_suffix[..8]);
    sqlx::query(
        "INSERT INTO apps (
             id, org_id, name, namespace, instance_id, tenant_id,
             service_account, bootstrap_owner_pubkey_hash,
             tenant_instance_identity_hash, domain, tee_domain, status
         ) VALUES ($1, $2, $5, $6, $7, $7, 'cap-seed-sa',
                   $3, $4, $8, $9, 'failed'::app_status_enum)",
    )
    .bind(fresh_app_id)
    .bind(auth.org_id)
    .bind("00".repeat(32))
    .bind("11".repeat(32))
    .bind(&app_name)
    .bind(format!("cap-{}", &app_suffix[..8]))
    .bind(&app_suffix)
    .bind(&fresh_domain)
    .bind(format!("{}-nv.tee.example.test", &app_suffix[..8]))
    .execute(&pool)
    .await
    .expect("insert never-deployed app");

    let (status, body) =
        crate::routes::apps::delete_app_before(auth, State(state), Path(app_name), None, false)
            .await
            .expect_err("a never-deployed app fails later, at the provider steps");
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{:?}", body.0);
    assert_ne!(
        body.0["error"], "app_delete_teardown_unavailable",
        "a never-deployed app must still skip the unreachable TEE teardown"
    );
    assert_eq!(
        teardown_state(fresh_app_id).await,
        (false, None),
        "never-deployed apps keep teardown_required=false"
    );
    // The stranded DNS fence reconciler (cap#438) resolves a fence's owning
    // app by `operation_id`. Its own fixtures stage that shape by hand, so
    // pin it on the real route: a destroy that stops at a provider step
    // leaves its hostname fence owned as `app_delete` with the app id.
    let dns_fence_owner: (Option<String>, Option<uuid::Uuid>) = sqlx::query_as(
        "SELECT operation_kind, operation_id
           FROM external_resource_mutation_leases
          WHERE resource_scope = 'dns_hostname' AND resource_key = $1",
    )
    .bind(&fresh_domain)
    .fetch_one(&pool)
    .await
    .expect("read the destroy's dns_hostname fence");
    assert_eq!(
        dns_fence_owner,
        (Some("app_delete".to_string()), Some(fresh_app_id)),
        "the delete route must claim its DNS fences as app_delete with the app id"
    );

    crate::test_support::drop_isolated_database("cap_seed_evidence_delete", pool).await;
}

/// A kube client for a namespace that was never written: every request —
/// the StatefulSet publication probe included — answers 404, which the
/// recovery path maps to "spec not written".
async fn missing_namespace_kube_client() -> kube::Client {
    use axum::http::{Request, Response};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use tower::service_fn;

    kube::Client::new(
        service_fn(|request: Request<Body>| async move {
            let _ = request.into_body().collect().await;
            Ok::<_, std::io::Error>(
                Response::builder()
                    .status(404)
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "kind": "Status", "code": 404,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
        }),
        "default",
    )
}

/// Regression for the OPS-01 nightly wedge: a destroy that lands while the
/// first deployment is still in flight must not require confidential
/// teardown. A `deployments` row exists from acceptance, but a generation
/// superseded before its StatefulSet write never ran a pod, so no owner seed
/// can exist — and teardown attestation has no signed identity to bind, so
/// requiring it wedged the delete behind `app_delete_teardown_unavailable`
/// retries forever. Seed evidence is a PUBLISHED spec (or an owner binding
/// row), not the deployment row itself.
#[tokio::test]
async fn delete_of_never_published_deployment_skips_teardown() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_never_published_delete").await;
    let mut state = unreachable_tee_state();
    state.db = pool.clone();

    // (b) Control: the same superseded-deployment shape WITH the publication
    // stamp still requires teardown — a pod could have booted and claimed
    // the owner seed before the delete landed.
    let (org_id_b, app_id_b) = crate::kbs::tests::insert_test_app(&pool, "creating").await;
    let mut auth_b = unique_admin_auth();
    auth_b.org_id = org_id_b;
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Never Published Control')")
        .bind(auth_b.user_id)
        .execute(&pool)
        .await
        .expect("insert fixture b user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth_b.user_id)
    .bind(org_id_b)
    .execute(&pool)
    .await
    .expect("insert fixture b membership");
    let app_name_b: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id_b)
        .fetch_one(&pool)
        .await
        .expect("read fixture b app name");
    let deployment_b = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(
        &pool,
        org_id_b,
        app_id_b,
        deployment_b,
        "failed",
        chrono::Utc::now(),
    )
    .await;
    crate::kbs::tests::insert_test_job(&pool, org_id_b, app_id_b, deployment_b, deployment_b, None)
        .await;
    sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed', last_error_code = 'deployment_apply_failed'
          WHERE deployment_id = $1",
    )
    .bind(deployment_b)
    .execute(&pool)
    .await
    .expect("fail fixture b apply job");
    crate::kbs::tests::mark_test_workload_published(&pool, deployment_b).await;

    let Err((status_b, body_b)) = crate::routes::apps::delete_app_before(
        auth_b,
        State(state.clone()),
        Path(app_name_b),
        None,
        false,
    )
    .await
    else {
        panic!("a published spec is seed evidence: destroy must attempt teardown");
    };
    assert_eq!(status_b, StatusCode::BAD_GATEWAY, "{:?}", body_b.0);
    assert_eq!(
        body_b.0["error"], "app_delete_teardown_unavailable",
        "the published generation's teardown is attempted and fails here"
    );
    assert_eq!(body_b.0["reason"], "app_restored");
    let (status_after, required_b): (String, bool) =
        sqlx::query_as("SELECT status::text, workload_teardown_required FROM apps WHERE id = $1")
            .bind(app_id_b)
            .fetch_one(&pool)
            .await
            .expect("read fixture b post-failure state");
    assert_eq!(
        status_after, "creating",
        "nothing was superseded: status restores"
    );
    assert!(
        required_b,
        "the published spec keeps teardown required for the retry"
    );
    // (a) The diagnosed shape: app mid-first-deploy ('creating'), one
    // deployment the delete itself supersedes — pending at flip time,
    // terminal 'failed' after, workload_spec_published_at NULL, unsigned
    // apply job. Before the fix the bare deployments row forced
    // teardown_required=true and every attempt died at attestation with
    // "no signed deployment identity to bind TEE evidence".
    let (org_id, app_id) = crate::kbs::tests::insert_test_app(&pool, "creating").await;
    let mut auth = unique_admin_auth();
    auth.org_id = org_id;
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Never Published Test')")
        .bind(auth.user_id)
        .execute(&pool)
        .await
        .expect("insert fixture user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert fixture membership");
    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture app name");
    // The publication probe reads the live StatefulSet: a cluster where the
    // namespace/spec was never written answers 404, which recovery maps to
    // "not written" — the same answer DEV gave for the wedged app.
    state.kube_client = missing_namespace_kube_client().await;

    // A nonterminal deployment needs its durable apply job in a nonterminal
    // state (deferred require_nonterminal trigger): insert the deployment
    // pending and the job pending in one transaction — the state
    // supersede_incomplete_deployments terminalizes inside the flip.
    let deployment_id = uuid::Uuid::new_v4();
    let mut tx = pool.begin().await.expect("begin fixture tx");
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, created_at)
         VALUES ($1, $2, $3, 'pending'::deploy_status_enum, '{}'::jsonb, clock_timestamp())",
    )
    .bind(deployment_id)
    .bind(org_id)
    .bind(app_id)
    .execute(&mut *tx)
    .await
    .expect("insert pending deployment");
    sqlx::query(
        "INSERT INTO deployment_apply_jobs (
             deployment_id, app_id, org_id, source_deployment_id,
             payload_version, payload, payload_sha256,
             cleanup_app_on_setup_failure, signed_required,
             log_encryption, state
         ) VALUES ($1, $2, $3, $1, 1,
                   '{\"version\":1,\"log_encryption\":null}'::jsonb,
                   $4, false, false, NULL, 'pending')",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .bind(vec![7u8; 32])
    .execute(&mut *tx)
    .await
    .expect("insert pending apply job");
    tx.commit().await.expect("commit fixture tx");

    let (status, body) = crate::routes::apps::delete_app_before(
        auth.clone(),
        State(state.clone()),
        Path(app_name.clone()),
        None,
        false,
    )
    .await
    .expect_err("the delete still fails later, at a provider step");
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{:?}", body.0);
    assert_ne!(
        body.0["error"], "app_delete_teardown_unavailable",
        "a never-published deployment is not seed evidence: teardown must be skipped"
    );

    // The flip committed with teardown NOT required, the in-flight
    // deployment was superseded, and no same-name waiver was recorded — the
    // name is reusable as soon as the provider steps finish on a retry.
    let (app_status, required, completed): (String, bool, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT status::text, workload_teardown_required, workload_teardown_completed_at
           FROM apps WHERE id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read post-delete app state");
    assert_eq!(app_status, "deleting");
    assert!(
        !required,
        "no published spec and no binding: no seed to erase"
    );
    assert_eq!(completed, None);
    let (deployment_status, job_state): (String, String) = sqlx::query_as(
        "SELECT deployment.status::text, job.state
           FROM deployments AS deployment
           JOIN deployment_apply_jobs AS job ON job.deployment_id = deployment.id
          WHERE deployment.id = $1",
    )
    .bind(deployment_id)
    .fetch_one(&pool)
    .await
    .expect("read superseded deployment state");
    assert_eq!(deployment_status, "failed");
    assert_eq!(job_state, "failed");
    let waivers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM kbs_owner_seed_waivers")
        .fetch_one(&pool)
        .await
        .expect("count waivers");
    assert_eq!(
        waivers, 0,
        "no seed ever existed: no waiver may be recorded"
    );

    crate::test_support::drop_isolated_database("cap_never_published_delete", pool).await;
}

/// A kube client whose API answers every request with a server error — the
/// publication probe cannot tell whether a spec was written, which recovery
/// reports as unclassified rather than "not written".
async fn unreadable_kube_client() -> kube::Client {
    use axum::http::{Request, Response};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use tower::service_fn;

    kube::Client::new(
        service_fn(|request: Request<Body>| async move {
            let _ = request.into_body().collect().await;
            Ok::<_, std::io::Error>(
                Response::builder()
                    .status(500)
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "kind": "Status", "code": 500,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
        }),
        "default",
    )
}

/// A kube client serving a live StatefulSet that carries none of CAP's
/// publication identity: no deployment-id pod label, no mutation-generation
/// or manifest-hash annotations. Recovery cannot attribute it to any
/// deployment row of the app.
async fn foreign_statefulset_kube_client(namespace: &str, app_name: &str) -> kube::Client {
    use axum::http::{Request, Response};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use tower::service_fn;

    let statefulset = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": app_name,
            "namespace": namespace,
            "uid": "foreign-sts-uid",
        },
        "spec": {
            "replicas": 1,
            "template": {
                "metadata": {
                    "labels": {},
                },
            },
        },
    });
    let sets_path = format!("/apis/apps/v1/namespaces/{namespace}/statefulsets/{app_name}");
    kube::Client::new(
        service_fn(move |request: Request<Body>| {
            let statefulset = statefulset.clone();
            let sets_path = sets_path.clone();
            async move {
                let path = request.uri().path().to_string();
                let _ = request.into_body().collect().await;
                let (status, body) = if path == sets_path {
                    (200, statefulset)
                } else {
                    (404, serde_json::json!({"kind": "Status", "code": 404}))
                };
                Ok::<_, std::io::Error>(
                    Response::builder()
                        .status(status)
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
            }
        }),
        "default",
    )
}

/// Companion to `delete_of_never_published_deployment_skips_teardown`: a
/// deployment that REACHED the StatefulSet step keeps teardown required even
/// when the namespace is already gone. `sts_apply_started_at` is stamped
/// first-writer-wins around the StatefulSet call and is never reset, so its
/// presence is proof a pod could have booted and claimed the owner seed —
/// the same answer a published spec gives. Teardown then fails at
/// attestation (no signed identity to bind) exactly like the published
/// control, and `--abandon-teardown` records the waiver.
#[tokio::test]
async fn delete_of_sts_entered_deployment_requires_teardown() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_sts_entered_delete").await;
    let mut state = unreachable_tee_state();
    state.db = pool.clone();
    // The namespace was never written (or was removed by failure cleanup):
    // the publication probe answers 404, so the stamp columns alone carry
    // the evidence.
    state.kube_client = missing_namespace_kube_client().await;

    async fn seed_sts_entered_app(
        pool: &sqlx::PgPool,
        state: &crate::state::AppState,
        user_name: &str,
    ) -> (uuid::Uuid, AuthContext, String, uuid::Uuid) {
        let (org_id, app_id) = crate::kbs::tests::insert_test_app(pool, "creating").await;
        let mut auth = unique_admin_auth();
        auth.org_id = org_id;
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, $2)")
            .bind(auth.user_id)
            .bind(user_name)
            .execute(pool)
            .await
            .expect("insert fixture user");
        sqlx::query(
            "INSERT INTO memberships (user_id, org_id, role, removed_at)
             VALUES ($1, $2, 'admin'::role_enum, NULL)",
        )
        .bind(auth.user_id)
        .bind(org_id)
        .execute(pool)
        .await
        .expect("insert fixture membership");
        let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(pool)
            .await
            .expect("read fixture app name");
        let deployment_id = uuid::Uuid::new_v4();
        crate::kbs::tests::insert_test_deployment(
            pool,
            org_id,
            app_id,
            deployment_id,
            "failed",
            chrono::Utc::now(),
        )
        .await;
        crate::kbs::tests::insert_test_job(
            pool,
            org_id,
            app_id,
            deployment_id,
            deployment_id,
            None,
        )
        .await;
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'failed', last_error_code = 'deployment_apply_failed'
              WHERE deployment_id = $1",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("fail fixture apply job");
        // The crash window the reviews named: the StatefulSet write was
        // attempted (stamp set) but the publication stamp and every later
        // marker were lost — e.g. the apply died before ensure_haproxy_routes
        // or failure cleanup removed the namespace afterwards.
        sqlx::query(
            "UPDATE deployments
                SET sts_apply_started_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(deployment_id)
        .execute(pool)
        .await
        .expect("stamp the StatefulSet step");
        let _ = state;
        (app_id, auth, app_name, deployment_id)
    }

    // Plain destroy: teardown is required, attestation has no signed
    // identity, and the delete refuses without touching the app.
    let (app_id, auth, app_name, _deployment_id) =
        seed_sts_entered_app(&pool, &state, "STS Entered Test").await;
    let Err((status, body)) = crate::routes::apps::delete_app_before(
        auth.clone(),
        State(state.clone()),
        Path(app_name.clone()),
        None,
        false,
    )
    .await
    else {
        panic!("a deployment that entered the StatefulSet step is seed evidence");
    };
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{:?}", body.0);
    assert_eq!(
        body.0["error"], "app_delete_teardown_unavailable",
        "teardown is attempted and fails at attestation, like the published control"
    );
    assert_eq!(body.0["reason"], "app_restored");
    let (app_status, required): (String, bool) =
        sqlx::query_as("SELECT status::text, workload_teardown_required FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("read post-refusal app state");
    assert_eq!(app_status, "creating");
    assert!(
        required,
        "the StatefulSet-step stamp keeps teardown required"
    );

    // Operator override: the failed teardown records the waiver and the
    // completion marker before the provider steps fail — the same-name
    // guard survives the abandon.
    let (app_id2, auth2, app_name2, _d2) =
        seed_sts_entered_app(&pool, &state, "STS Entered Abandon").await;
    let _ = crate::routes::apps::delete_app_before(
        auth2,
        State(state.clone()),
        Path(app_name2),
        None,
        true,
    )
    .await;
    let (waived, completed): (bool, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM kbs_owner_seed_waivers WHERE app_id = $1),
                workload_teardown_completed_at
           FROM apps WHERE id = $1",
    )
    .bind(app_id2)
    .fetch_one(&pool)
    .await
    .expect("read abandon outcome");
    assert!(
        waived,
        "abandoning a required teardown must record the same-name waiver"
    );
    assert!(
        completed.is_some(),
        "abandon stamps workload_teardown_completed_at"
    );

    crate::test_support::drop_isolated_database("cap_sts_entered_delete", pool).await;
}

/// `--abandon-teardown` must not turn an UNCLASSIFIED live spec into a
/// seedless delete: when the publication probe cannot reach the cluster,
/// recovery reports unclassified, the operator override still selects
/// teardown authority, the teardown attempt fails at attestation, and the
/// abandon branch records the waiver + completion marker. Before the fix
/// the narrowed predicate read "no seed evidence", skipped teardown
/// entirely, and recorded neither — silently dropping the same-name guard.
#[tokio::test]
async fn abandon_teardown_with_unclassified_spec_records_waiver() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_abandon_unclassified").await;
    let mut state = unreachable_tee_state();
    state.db = pool.clone();
    state.kube_client = unreadable_kube_client().await;

    let (org_id, app_id) = crate::kbs::tests::insert_test_app(&pool, "creating").await;
    let mut auth = unique_admin_auth();
    auth.org_id = org_id;
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Unclassified Abandon')")
        .bind(auth.user_id)
        .execute(&pool)
        .await
        .expect("insert fixture user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert fixture membership");
    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture app name");
    // An unstamped deployment row: without the unclassified flag the seed
    // predicate reads false and teardown would be skipped under abandon.
    let deployment_id = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(
        &pool,
        org_id,
        app_id,
        deployment_id,
        "failed",
        chrono::Utc::now(),
    )
    .await;
    crate::kbs::tests::insert_test_job(&pool, org_id, app_id, deployment_id, deployment_id, None)
        .await;
    sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed', last_error_code = 'deployment_apply_failed'
          WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .execute(&pool)
    .await
    .expect("fail fixture apply job");

    // Plain destroy refuses: the live spec could not be classified.
    let Err((status, body)) = crate::routes::apps::delete_app_before(
        auth.clone(),
        State(state.clone()),
        Path(app_name.clone()),
        None,
        false,
    )
    .await
    else {
        panic!("an unreadable cluster must refuse the delete, not skip the check");
    };
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", body.0);
    assert_eq!(body.0["code"], "workload_publication_unclassified");

    // The operator override proceeds, still selects teardown authority, and
    // the failed teardown records the waiver before provider steps fail.
    let _ = crate::routes::apps::delete_app_before(
        auth,
        State(state.clone()),
        Path(app_name),
        None,
        true,
    )
    .await;
    let (waived, completed, app_status): (bool, Option<chrono::DateTime<chrono::Utc>>, String) =
        sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM kbs_owner_seed_waivers WHERE app_id = $1),
                workload_teardown_completed_at,
                status::text
           FROM apps WHERE id = $1",
        )
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read abandon outcome");
    assert!(
        waived,
        "abandon over an unclassified spec must still record the same-name waiver"
    );
    assert!(completed.is_some(), "abandon stamps the completion marker");
    assert_eq!(app_status, "deleting");

    crate::test_support::drop_isolated_database("cap_abandon_unclassified", pool).await;
}

/// A live StatefulSet that no deployment row can own is not proof of
/// "never wrote": teardown selection must fail closed with
/// `workload_publication_unclassified` instead of reading the app as
/// seedless. Before the fix `NotWritten` mapped to `Ok(None)`, the narrowed
/// predicate then found no evidence, and the delete proceeded as if no pod
/// could ever have claimed the owner seed.
#[tokio::test]
async fn unattributed_live_statefulset_refuses_delete() {
    let (_db_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_unattributed_sts").await;
    let mut state = unreachable_tee_state();
    state.db = pool.clone();

    let (org_id, app_id) = crate::kbs::tests::insert_test_app(&pool, "creating").await;
    let mut auth = unique_admin_auth();
    auth.org_id = org_id;
    sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'Unattributed STS')")
        .bind(auth.user_id)
        .execute(&pool)
        .await
        .expect("insert fixture user");
    sqlx::query(
        "INSERT INTO memberships (user_id, org_id, role, removed_at)
         VALUES ($1, $2, 'admin'::role_enum, NULL)",
    )
    .bind(auth.user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert fixture membership");
    let app_name: String = sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture app name");
    // The diagnosed shape minus every stamp: an unstamped deployment row
    // plus a live StatefulSet carrying no CAP publication identity.
    let deployment_id = uuid::Uuid::new_v4();
    crate::kbs::tests::insert_test_deployment(
        &pool,
        org_id,
        app_id,
        deployment_id,
        "failed",
        chrono::Utc::now(),
    )
    .await;
    crate::kbs::tests::insert_test_job(&pool, org_id, app_id, deployment_id, deployment_id, None)
        .await;
    sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed', last_error_code = 'deployment_apply_failed'
          WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .execute(&pool)
    .await
    .expect("fail fixture apply job");
    let namespace: String = sqlx::query_scalar("SELECT namespace FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("read fixture namespace");
    state.kube_client = foreign_statefulset_kube_client(&namespace, &app_name).await;

    let Err((status, body)) = crate::routes::apps::delete_app_before(
        auth,
        State(state.clone()),
        Path(app_name),
        None,
        false,
    )
    .await
    else {
        panic!("an unattributed live StatefulSet must not read as seedless");
    };
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", body.0);
    assert_eq!(body.0["code"], "workload_publication_unclassified");
    let (app_status, required): (String, bool) =
        sqlx::query_as("SELECT status::text, workload_teardown_required FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("read post-refusal app state");
    assert_eq!(app_status, "creating", "the refusal rolls the flip back");
    assert!(!required);

    crate::test_support::drop_isolated_database("cap_unattributed_sts", pool).await;
}

// paas#521 (CAP half): the teardown-failure exit's `unclaimed` key, C1a'.
// Every test drives the path from the POST issuer as cap-api runs it — the
// real `post_workload_teardown` against a mock guest on an isolated database,
// then the real exit — because the client selection in
// `request_workload_teardown` is attested or Gateway-resolved and cannot be
// pointed at a plain listener here; that selection is unchanged by this
// change.
macro_rules! unclaimed_app_lane {
    ($name:literal, $pool:ident, $lane:ident, $app_id:ident) => {
        let (_cleanup, $pool) = crate::test_support::isolated_database_test_pool($name).await;
        let (_, _, $app_id) = insert_signer_rotation_app(&$pool, None, None).await;
        sqlx::query("DELETE FROM kbs_owner_bindings WHERE app_id = $1")
            .bind($app_id)
            .execute(&$pool)
            .await
            .unwrap();
        // enclava-paas#521's fixture: a signed app — a deployments row makes
        // the delete teardown-required through `EXISTS(deployments)` — whose
        // TEE never claimed the owner seed, so no legacy binding row exists.
        let org_id: uuid::Uuid = sqlx::query_scalar("SELECT org_id FROM apps WHERE id = $1")
            .bind($app_id)
            .fetch_one(&$pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO deployments
                 (id, org_id, app_id, trigger, status, spec_snapshot)
             VALUES ($1, $2, $3, 'api', 'healthy', '{}'::jsonb)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(org_id)
        .bind($app_id)
        .execute(&$pool)
        .await
        .unwrap();
        let (bindings, deployments): (i64, i64) = sqlx::query_as(
            "SELECT (
                 SELECT count(*) FROM kbs_owner_bindings WHERE app_id = $1
             ), (
                 SELECT count(*) FROM deployments WHERE app_id = $1
             )",
        )
        .bind($app_id)
        .fetch_one(&$pool)
        .await
        .unwrap();
        assert_eq!(bindings, 0, "the never-claimed shape: no KBS owner binding");
        assert_eq!(
            deployments, 1,
            "a signed app: its deployments row is present"
        );
        let mut $lane = $pool.begin().await.unwrap();
        let _ = &_cleanup;
    };
}

/// What the mock guest answers `GET /.well-known/confidential/status`.
#[derive(Clone, Debug)]
enum GuestStatus {
    Json(StatusCode, serde_json::Value),
    Raw(StatusCode, &'static str),
    Stall,
}

/// The mock guest: the teardown POST answers `teardown_status`; the status
/// route answers `status`. Both routes count their requests.
struct MockGuest {
    url: String,
    teardown_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    status_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

async fn spawn_mock_guest(teardown_status: StatusCode, status: GuestStatus) -> MockGuest {
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let teardown_requests = std::sync::Arc::new(AtomicUsize::new(0));
    let status_requests = std::sync::Arc::new(AtomicUsize::new(0));
    let teardown_seen = teardown_requests.clone();
    let status_seen = status_requests.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = axum::Router::new()
        .route(
            "/.well-known/confidential/teardown",
            axum::routing::post(move || {
                let seen = teardown_seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    teardown_status
                }
            }),
        )
        .route(
            "/.well-known/confidential/status",
            axum::routing::get(move || {
                let seen = status_seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    match status {
                        GuestStatus::Json(status, body) => {
                            (status, axum::Json(body)).into_response()
                        }
                        GuestStatus::Raw(status, body) => {
                            (status, body.to_string()).into_response()
                        }
                        GuestStatus::Stall => {
                            std::future::pending::<axum::response::Response>().await
                        }
                    }
                }
            }),
        );
    let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    MockGuest {
        url: format!("http://{address}/.well-known/confidential/teardown"),
        teardown_requests,
        status_requests,
        task,
    }
}

/// The refusal the real POST issuer returns after meeting the mock guest.
async fn mock_teardown_refusal(
    pool: &sqlx::PgPool,
    app_id: uuid::Uuid,
    guest: &MockGuest,
) -> TeardownRefusal {
    let auth = crate::test_support::auth_context(Role::Admin, &["apps:write"]);
    let mut app = teardown_test_app(&auth, AppStatus::Running, "secret-teardown-host.invalid");
    app.id = app_id;
    let mut state = crate::test_support::lazy_state();
    state.tee_http_client = reqwest::Client::builder().no_proxy().build().unwrap();
    state.db = pool.clone();
    post_workload_teardown(&state, &app, "teardown-token", &guest.url)
        .await
        .expect_err("the mock guest refuses the teardown")
}

/// main's LOCKED deferral as the exit answered it before this change: the
/// 423 failure with `reason` and nothing else added.
fn locked_deferral_without_the_key(app_id: uuid::Uuid, restored: bool) -> (StatusCode, String) {
    let (status, Json(mut body)) = workload_teardown_http_failure(app_id, StatusCode::LOCKED);
    body["reason"] = serde_json::json!(if restored {
        "app_restored"
    } else {
        "app_kept_deleting"
    });
    (status, serde_json::to_string(&body).unwrap())
}

fn request_counts(guest: &MockGuest) -> (usize, usize) {
    use std::sync::atomic::Ordering;
    (
        guest.teardown_requests.load(Ordering::SeqCst),
        guest.status_requests.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn locked_teardown_reads_the_unclaimed_signal_from_the_guest_status() {
    unclaimed_app_lane!("cap_unclaimed_signal_positive", pool, lane, app_id);
    // Positive: the legacy `state` key and the `ownership_state` key, each on
    // the issue's fixture, in both dispositions.
    for body in [
        serde_json::json!({"state": "unclaimed"}),
        serde_json::json!({"ownership_state": "unclaimed"}),
    ] {
        for restored in [true, false] {
            let guest = spawn_mock_guest(
                StatusCode::LOCKED,
                GuestStatus::Json(StatusCode::OK, body.clone()),
            )
            .await;
            let refusal = mock_teardown_refusal(&pool, app_id, &guest).await;
            guest.task.abort();
            assert_eq!(refusal.ownership_state.as_deref(), Some("unclaimed"));
            let (status, Json(out)) = teardown_failure_exit(refusal, restored);
            let expected_reason = if restored {
                "app_restored"
            } else {
                "app_kept_deleting"
            };
            assert_eq!(status, StatusCode::LOCKED, "the status is unchanged");
            assert_eq!(
                out["error"], "app_delete_teardown_locked",
                "the code is unchanged"
            );
            assert_eq!(out["reason"], expected_reason);
            assert_eq!(
                out["unclaimed"], true,
                "{body}: the guest's own state reads the key"
            );
            // `unclaimed` is the only addition beside `reason`.
            let (plain_status, plain) = locked_deferral_without_the_key(app_id, restored);
            let mut expected: serde_json::Value = serde_json::from_str(&plain).unwrap();
            expected["unclaimed"] = serde_json::json!(true);
            assert_eq!(
                (status, serde_json::to_string(&out).unwrap()),
                (plain_status, serde_json::to_string(&expected).unwrap())
            );
            assert_eq!(request_counts(&guest), (1, 1), "one POST, one status read");
        }
    }
    sqlx::query("SELECT 1").execute(&mut *lane).await.unwrap();
    lane.rollback().await.unwrap();
    crate::test_support::drop_isolated_database("cap_unclaimed_signal_positive", pool).await;
}

#[tokio::test]
async fn any_other_guest_state_carries_no_unclaimed_key() {
    unclaimed_app_lane!("cap_unclaimed_signal_other_states", pool, lane, app_id);
    // `locked` is Devin's regression on cap#542: a claimed signed workload has
    // no legacy binding row either, and its 423 must read NO key.
    for body in [
        serde_json::json!({"ownership_state": "locked"}),
        serde_json::json!({"state": "locked"}),
        serde_json::json!({"ownership_state": "unlocking"}),
        serde_json::json!({"ownership_state": "unlocked"}),
        serde_json::json!({"ownership_state": "error", "error": "kbs_unreachable"}),
    ] {
        let guest = spawn_mock_guest(
            StatusCode::LOCKED,
            GuestStatus::Json(StatusCode::OK, body.clone()),
        )
        .await;
        let refusal = mock_teardown_refusal(&pool, app_id, &guest).await;
        guest.task.abort();
        assert_eq!(
            refusal.ownership_state.as_deref(),
            body["ownership_state"].as_str().or(body["state"].as_str())
        );
        let (status, Json(out)) = teardown_failure_exit(refusal, true);
        let expected = locked_deferral_without_the_key(app_id, true);
        assert_eq!(
            (status, serde_json::to_string(&out).unwrap()),
            expected,
            "{body}: byte-identical to main's LOCKED deferral"
        );
        assert!(out.get("unclaimed").is_none(), "{body}: no key");
        assert_eq!(request_counts(&guest), (1, 1));
    }
    // The read left the delete lane usable for the statement after it.
    sqlx::query("SELECT 1").execute(&mut *lane).await.unwrap();
    lane.rollback().await.unwrap();
    crate::test_support::drop_isolated_database("cap_unclaimed_signal_other_states", pool).await;
}

#[tokio::test]
async fn unreadable_guest_status_carries_no_unclaimed_key() {
    unclaimed_app_lane!("cap_unclaimed_signal_unreadable", pool, lane, app_id);
    for status in [
        GuestStatus::Json(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "owner_seed_refresh_unavailable"}),
        ),
        GuestStatus::Json(
            StatusCode::NOT_FOUND,
            serde_json::json!({"error": "not_found"}),
        ),
        GuestStatus::Raw(StatusCode::OK, "not json"),
        GuestStatus::Json(StatusCode::OK, serde_json::json!({})),
    ] {
        let guest = spawn_mock_guest(StatusCode::LOCKED, status.clone()).await;
        let refusal = mock_teardown_refusal(&pool, app_id, &guest).await;
        guest.task.abort();
        assert_eq!(
            refusal.ownership_state, None,
            "{status:?}: no state was read"
        );
        let (got, Json(out)) = teardown_failure_exit(refusal, true);
        let expected = locked_deferral_without_the_key(app_id, true);
        assert_eq!(
            (got, serde_json::to_string(&out).unwrap()),
            expected,
            "{status:?}: byte-identical to main's LOCKED deferral"
        );
        assert_eq!(request_counts(&guest), (1, 1));
    }
    // The read left the delete lane usable for the statement after it.
    sqlx::query("SELECT 1").execute(&mut *lane).await.unwrap();
    lane.rollback().await.unwrap();
    crate::test_support::drop_isolated_database("cap_unclaimed_signal_unreadable", pool).await;
}

#[tokio::test]
async fn stalled_guest_status_is_bounded_and_leaves_the_lane_usable() {
    unclaimed_app_lane!("cap_unclaimed_signal_stalled", pool, lane, app_id);
    let guest = spawn_mock_guest(StatusCode::LOCKED, GuestStatus::Stall).await;
    let started = std::time::Instant::now();
    let refusal = mock_teardown_refusal(&pool, app_id, &guest).await;
    let elapsed = started.elapsed();
    guest.task.abort();
    assert_eq!(
        refusal.ownership_state, None,
        "a status that never answers reads no state"
    );
    let (status, Json(out)) = teardown_failure_exit(refusal, true);
    let expected = locked_deferral_without_the_key(app_id, true);
    assert_eq!(
        (status, serde_json::to_string(&out).unwrap()),
        expected,
        "byte-identical to main's LOCKED deferral"
    );
    assert!(
        std::time::Duration::from_secs(10) <= elapsed
            && elapsed < std::time::Duration::from_secs(20),
        "the delete path returned at the 10 s bound: {elapsed:?}"
    );
    // The bounded read held nothing: a later lane statement still succeeds.
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *lane)
        .await
        .unwrap();
    assert_eq!(
        one, 1,
        "the delete lane is still usable after the bounded read"
    );
    lane.commit().await.unwrap();
    crate::test_support::drop_isolated_database("cap_unclaimed_signal_stalled", pool).await;
}

#[tokio::test]
async fn guest_status_is_read_only_after_a_locked_refusal() {
    unclaimed_app_lane!("cap_unclaimed_signal_counter", pool, lane, app_id);
    let auth = crate::test_support::auth_context(Role::Admin, &["apps:write"]);
    let mut app = teardown_test_app(&auth, AppStatus::Running, "secret-teardown-host.invalid");
    app.id = app_id;
    let mut state = crate::test_support::lazy_state();
    state.tee_http_client = reqwest::Client::builder().no_proxy().build().unwrap();
    state.db = pool.clone();
    let unclaimed = || {
        GuestStatus::Json(
            StatusCode::OK,
            serde_json::json!({"ownership_state": "unclaimed"}),
        )
    };

    // A 2xx teardown: the wrap is erased and nothing is read, even though the
    // guest would answer `unclaimed`.
    let guest = spawn_mock_guest(StatusCode::OK, unclaimed()).await;
    post_workload_teardown(&state, &app, "teardown-token", &guest.url)
        .await
        .expect("a 2xx teardown completes the delete step");
    guest.task.abort();
    assert_eq!(
        request_counts(&guest),
        (1, 0),
        "ZERO status requests after a 2xx teardown"
    );

    // A non-LOCKED refusal (502 / 503 / 500): the key never, and nothing read.
    for status in [
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let guest = spawn_mock_guest(status, unclaimed()).await;
        let refusal = mock_teardown_refusal(&pool, app_id, &guest).await;
        guest.task.abort();
        assert_eq!(refusal.ownership_state, None, "{status}: no state was read");
        let expected_status = refusal.failure.0;
        let (got, Json(body)) = teardown_failure_exit(refusal, true);
        assert_eq!(got, expected_status, "{status}: the status is unchanged");
        assert_eq!(body["reason"], "app_restored");
        assert!(
            body.get("unclaimed").is_none(),
            "{status}: only the LOCKED refusal can carry the key"
        );
        assert_eq!(
            request_counts(&guest),
            (1, 0),
            "{status}: ZERO status requests after a non-LOCKED refusal"
        );
    }

    // The LOCKED refusal: exactly one status read for the one teardown POST.
    let guest = spawn_mock_guest(StatusCode::LOCKED, unclaimed()).await;
    let refusal = mock_teardown_refusal(&pool, app_id, &guest).await;
    guest.task.abort();
    let (status, Json(body)) = teardown_failure_exit(refusal, true);
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["unclaimed"], true);
    assert_eq!(request_counts(&guest), (1, 1));
    // The read left the delete lane usable for the statement after it.
    sqlx::query("SELECT 1").execute(&mut *lane).await.unwrap();
    lane.rollback().await.unwrap();
    crate::test_support::drop_isolated_database("cap_unclaimed_signal_counter", pool).await;
}
