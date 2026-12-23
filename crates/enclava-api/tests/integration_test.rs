//! Integration tests for API routes using testcontainers.

use axum::{
    Extension, Json as AxumJson, Router,
    extract::State as AxumState,
    http::{Method, Request, Response, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use enclava_api::{
    auth::jwt::issue_session_token,
    deploy::DeploymentApplySnapshot,
    deployment_jobs::{DeploymentApplyJobPayload, insert_ready_job, insert_setup_job},
    models::{App, AppContainer, AppResources},
    signing_service::{AgentPolicyResponse, PolicyMetadata, SignedPolicyArtifact},
    state::{AppState, CapManagementMode, InternalAuthConfig},
    test_router,
};
use enclava_common::{
    canonical::{ce_v1_bytes, ce_v1_hash},
    descriptor::{
        Capabilities, DeploymentDescriptor, EnvVar, OciRuntimeSpec, Port, Resources,
        SecurityContext, Sidecars, SignerIdentity, descriptor_canonical_bytes,
        descriptor_core_hash,
    },
    image::ImageRef,
};
use enclava_engine::{manifest::network_policy::generate_network_policy, types::AttestationConfig};
use http_body_util::BodyExt;
use kube::client::Body;
use rand::rng;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    io,
    sync::{Arc, Mutex},
};
use tower::service_fn;
use uuid::Uuid;

const TEST_KBS_POLICY: &str = "package policy\n\ndefault allow := false\n";
const TEST_AGENT_POLICY: &str = "package agent_policy\n\ndefault CreateContainerRequest := true\n";
const TEST_GENPOLICY_PIN: &str = "kata-containers/genpolicy@3.28.0+test";

#[derive(Clone)]
struct TestPolicyService {
    signing_key: Arc<SigningKey>,
    /// How many /sign requests the deployed-behavior fake refused —
    /// lets the reproduction test prove the refusal path was reached.
    sign_refusals: Arc<std::sync::atomic::AtomicUsize>,
}

/// Contract v1 (policy-templates#23) fixture: records the upstream request
/// and answers with the given discovered groups, so the CLI-facing broker's
/// pass-through can be asserted in both directions.
async fn recording_agent_policy(
    AxumState(recorder): AxumState<Arc<std::sync::Mutex<Vec<serde_json::Value>>>>,
    body: String,
) -> (StatusCode, String) {
    let payload: serde_json::Value = serde_json::from_str(&body).unwrap();
    let supports = payload["supports_pod_supplemental_groups"]
        .as_bool()
        .unwrap_or(false);
    recorder.lock().unwrap().push(payload);
    if supports {
        let text = "package agent_policy\n\ndefault CreateContainerRequest := true\n";
        (
            StatusCode::OK,
            serde_json::json!({
                "agent_policy_text": text,
                "agent_policy_sha256": hex::encode(Sha256::digest(text.as_bytes())),
                "genpolicy_version_pin": TEST_GENPOLICY_PIN,
                "pod_supplemental_groups": [27, 6, 0, 27],
            })
            .to_string(),
        )
    } else {
        // The typed legacy error shape the signing service emits for a
        // guest-pull group failure without the capability.
        (
            StatusCode::BAD_REQUEST,
            "genpolicy_guest_pull_groups_required: missing pod supplemental groups [27]"
                .to_string(),
        )
    }
}

async fn test_agent_policy() -> AxumJson<AgentPolicyResponse> {
    AxumJson(AgentPolicyResponse {
        pod_supplemental_groups: None,
        agent_policy_text: TEST_AGENT_POLICY.to_string(),
        agent_policy_sha256: hex::encode(Sha256::digest(TEST_AGENT_POLICY.as_bytes())),
        genpolicy_version_pin: TEST_GENPOLICY_PIN.to_string(),
        log_encryption: None,
    })
}

async fn test_sign_policy(
    AxumState(service): AxumState<TestPolicyService>,
    AxumJson(request): AxumJson<Value>,
) -> AxumJson<SignedPolicyArtifact> {
    let descriptor_envelope: Value = serde_json::from_str(
        request["customer_descriptor_blob"]
            .as_str()
            .expect("customer descriptor blob"),
    )
    .expect("descriptor envelope JSON");
    let descriptor: DeploymentDescriptor =
        serde_json::from_value(descriptor_envelope["descriptor"].clone())
            .expect("deployment descriptor");
    let descriptor_signing_pubkey = descriptor_envelope["signing_pubkey"]
        .as_str()
        .expect("descriptor signing pubkey");
    let rego_hash: [u8; 32] = Sha256::digest(TEST_KBS_POLICY.as_bytes()).into();
    let agent_policy_hash: [u8; 32] = Sha256::digest(TEST_AGENT_POLICY.as_bytes()).into();
    let metadata = PolicyMetadata {
        app_id: descriptor.app_id.to_string(),
        deploy_id: descriptor.deploy_id.to_string(),
        descriptor_core_hash: hex::encode(descriptor_core_hash(&descriptor)),
        descriptor_signing_pubkey: descriptor_signing_pubkey.to_string(),
        platform_release_version: descriptor.platform_release_version.clone(),
        policy_template_id: descriptor.policy_template_id.clone(),
        policy_template_sha256: hex::encode(descriptor.policy_template_sha256),
        agent_policy_sha256: hex::encode(agent_policy_hash),
        genpolicy_version_pin: TEST_GENPOLICY_PIN.to_string(),
        signed_at: "2026-07-15T00:00:00+00:00".to_string(),
        key_id: "test-policy-key-v1".to_string(),
    };
    let metadata_hash = test_policy_metadata_hash(&metadata);
    let signing_input = ce_v1_bytes(&[
        ("purpose", b"enclava-policy-artifact-v1"),
        ("metadata", &metadata_hash),
        ("rego_sha256", &rego_hash),
    ]);

    AxumJson(SignedPolicyArtifact {
        metadata,
        rego_text: TEST_KBS_POLICY.to_string(),
        rego_sha256: hex::encode(rego_hash),
        agent_policy_text: TEST_AGENT_POLICY.to_string(),
        agent_policy_sha256: hex::encode(agent_policy_hash),
        signature: hex::encode(service.signing_key.sign(&signing_input).to_bytes()),
        verify_pubkey_b64: B64.encode(service.signing_key.verifying_key().to_bytes()),
        org_keyring: None,
    })
}

/// The /sign behavior of the DEPLOYED policy-templates build 2c83d1ea:
/// `verify_signing_inputs` checks the deployer's descriptor signature over
/// the SERVICE's canonical bytes, and those bytes still predate the
/// `pod_supplemental_groups` record that enclava-common (cap#421) added to
/// its own canonicalization. A descriptor that DECLARES groups therefore
/// fails the check and /sign refuses before generation — the shape of the
/// 2026-11-25 plain-deploy 409 outage on dev.
async fn deployed_service_sign_policy(
    AxumState(service): AxumState<TestPolicyService>,
    AxumJson(request): AxumJson<Value>,
) -> axum::response::Response {
    let envelope: Value = serde_json::from_str(
        request["customer_descriptor_blob"]
            .as_str()
            .expect("customer descriptor blob"),
    )
    .expect("descriptor envelope JSON");
    let descriptor: DeploymentDescriptor =
        serde_json::from_value(envelope["descriptor"].clone()).expect("deployment descriptor");
    if descriptor.pod_supplemental_groups.is_some() {
        // 2c83d1ea's descriptor_canonical_bytes carries no pod record:
        // verify over the stripped form — the exact bytes it hashes.
        let mut stripped = descriptor.clone();
        stripped.pod_supplemental_groups = None;
        let bytes = descriptor_canonical_bytes(&stripped);
        let pubkey: [u8; 32] = hex::decode(
            envelope["signing_pubkey"]
                .as_str()
                .expect("descriptor signing pubkey"),
        )
        .expect("pubkey hex")
        .try_into()
        .expect("pubkey length");
        let signature: [u8; 64] = hex::decode(
            envelope["signature"]
                .as_str()
                .expect("descriptor signature"),
        )
        .expect("signature hex")
        .try_into()
        .expect("signature length");
        let verifying = VerifyingKey::from_bytes(&pubkey).expect("verifying key from envelope");
        match verifying.verify(&bytes, &Signature::from_bytes(&signature)) {
            // The CLI signs over the WITH-groups bytes, so this arm is
            // unreachable for the production fixture: kept so the
            // emulation stays honest (a signature that really verified
            // over the stripped bytes would sign normally).
            Ok(()) => {}
            Err(_) => {
                service
                    .sign_refusals
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // 2c83d1ea maps any AppError to (400, message): the real
                // refusal is a 400, not a 422.
                return (
                    StatusCode::BAD_REQUEST,
                    "descriptor signature verification failed: ed25519 signature",
                )
                    .into_response();
            }
        }
    }
    test_sign_policy(AxumState(service), AxumJson(request))
        .await
        .into_response()
}

fn test_policy_metadata_hash(metadata: &PolicyMetadata) -> [u8; 32] {
    let app_id = Uuid::parse_str(&metadata.app_id).expect("metadata app id");
    let deploy_id = Uuid::parse_str(&metadata.deploy_id).expect("metadata deploy id");
    let descriptor_core_hash =
        hex::decode(&metadata.descriptor_core_hash).expect("descriptor core hash");
    let descriptor_signing_pubkey =
        hex::decode(&metadata.descriptor_signing_pubkey).expect("descriptor signing pubkey");
    let policy_template_sha256 =
        hex::decode(&metadata.policy_template_sha256).expect("policy template hash");
    let agent_policy_sha256 =
        hex::decode(&metadata.agent_policy_sha256).expect("agent policy hash");

    ce_v1_hash(&[
        ("app_id", app_id.as_bytes().as_slice()),
        ("deploy_id", deploy_id.as_bytes().as_slice()),
        ("descriptor_core_hash", descriptor_core_hash.as_slice()),
        (
            "descriptor_signing_pubkey",
            descriptor_signing_pubkey.as_slice(),
        ),
        (
            "platform_release_version",
            metadata.platform_release_version.as_bytes(),
        ),
        ("policy_template_id", metadata.policy_template_id.as_bytes()),
        ("policy_template_sha256", policy_template_sha256.as_slice()),
        ("agent_policy_sha256", agent_policy_sha256.as_slice()),
        (
            "genpolicy_version_pin",
            metadata.genpolicy_version_pin.as_bytes(),
        ),
        ("signed_at", metadata.signed_at.as_bytes()),
        ("key_id", metadata.key_id.as_bytes()),
    ])
}

async fn setup_test_db() -> PgPool {
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
    let pool = sqlx::PgPool::connect(&database_url)
        .await
        .expect("failed to connect to test db");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("migrations failed");

    pool
}

async fn setup_test_state_with_mode(management_mode: CapManagementMode) -> (AppState, PgPool) {
    let pool = setup_test_db().await;
    let signing_key = Arc::new(SigningKey::generate(&mut rng()));
    let hmac_key = Arc::new([0u8; 32]); // Test HMAC key
    unsafe {
        std::env::set_var(
            "API_KEY_HMAC_PEPPER",
            "cap-test-api-key-hmac-pepper-with-at-least-32-bytes",
        );
    }

    let side_effect_admission = enclava_api::state::side_effect_admission_for_pool(&pool);
    let state = AppState {
        db: pool.clone(),
        kube_client: kube::Client::try_from(kube::Config::new(
            "http://127.0.0.1:9".parse().expect("static test url"),
        ))
        .expect("test kube client"),
        management_mode,
        deployment_dispatch_enabled: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        startup_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        signing_key,
        hmac_key,
        api_url: "http://localhost:3000".to_string(),
        dashboard_url: Some("https://console.example.test".to_string()),
        platform_domain: "enclava.dev".to_string(),
        tee_domain_suffix: "tee.enclava.dev".to_string(),
        http_client: reqwest::Client::new(),
        outbound_body_limit: enclava_api::clients::ClientConfig::from_env().body_limit_bytes,
        registry_client: enclava_api::clients::RegistryClient::new(
            enclava_api::clients::ClientConfig::from_env(),
            enclava_api::clients::AllowList::from_env_or_default(None),
        )
        .unwrap(),
        cosign_egress: enclava_api::clients::EgressGuard::from_env(),
        trustee_http_client: reqwest::Client::new(),
        tee_http_client: reqwest::Client::new(),
        recent_tee_probe_failures: Arc::new(std::sync::Mutex::new(
            enclava_api::state::TeeProbeFailureCache::default(),
        )),
        attestation: Some(AttestationConfig {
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
        }),
        platform_release_envelope: None,
        dns: None,
        acme: None,
        kbs_policy: None,
        trustee_attestation_verify_url: None,
        trustee_attestation_verify_bearer_token: None,
        signing_service: None,
        require_customer_signed_policy_artifact: false,
        tuned_recipe_image_bound: None,
        deployment_apply_permits: Arc::new(tokio::sync::Semaphore::new(1)),
        side_effect_admission,
        internal_auth: Some(InternalAuthConfig::from_plaintext_tokens_with_proxy_secret(
            &["cap-internal-current", "cap-internal-next"],
            &["spiffe://paas.example.test/enclava-paas"],
            Some("cap-internal-proxy-secret"),
        )),
    };

    (state, pool)
}

async fn setup_test_state() -> (AppState, PgPool) {
    setup_test_state_with_mode(CapManagementMode::Standalone).await
}

async fn setup_paas_managed_test_state() -> (AppState, PgPool) {
    setup_test_state_with_mode(CapManagementMode::PaasManaged).await
}

fn add_internal_headers(
    request: axum_test::TestRequest,
    idempotency_key: &str,
) -> axum_test::TestRequest {
    request
        .add_header("authorization", "Bearer cap-internal-current")
        .add_header(
            "x-enclava-internal-proxy-secret",
            "cap-internal-proxy-secret",
        )
        .add_header(
            "x-enclava-internal-client-san",
            "spiffe://paas.example.test/enclava-paas",
        )
        .add_header("idempotency-key", idempotency_key)
}

fn add_internal_actor_headers(
    request: axum_test::TestRequest,
    idempotency_key: &str,
    paas_user_id: &str,
) -> axum_test::TestRequest {
    add_internal_headers(request, idempotency_key)
        .add_header("x-enclava-paas-user-id", paas_user_id)
}

async fn signup_owner(server: &axum_test::TestServer, prefix: &str) -> (String, Uuid) {
    let suffix = Uuid::new_v4().simple().to_string();
    let signup = server
        .post("/auth/signup")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": format!("{prefix}-{suffix}@example.test"),
            "password": "correct horse battery staple",
            "display_name": format!("{prefix} Owner"),
        }))
        .await;
    signup.assert_status(StatusCode::CREATED);
    let auth: Value = signup.json();
    let session_token = auth["token"].as_str().expect("session token").to_string();
    let org_id = Uuid::parse_str(auth["org_id"].as_str().expect("org id")).expect("uuid org id");
    (session_token, org_id)
}

fn generic_deployment_body(
    external_id: &str,
    app_name: &str,
    provider: &str,
    repository: &str,
    image: &str,
    subject: &str,
    issuer: &str,
) -> Value {
    serde_json::json!({
        "external_id": external_id,
        "app": {
            "name": app_name,
            "create_if_missing": true,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000"
        },
        "source": {
            "provider": provider,
            "repository": repository
        },
        "workload": {
            "image": image,
            "container_name": "app"
        },
        "signing": {
            "subject": subject,
            "issuer": issuer
        }
    })
}

async fn persisted_app_snapshot(pool: &PgPool, org_id: Uuid, app_name: &str) -> Option<Value> {
    sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(a)
           FROM apps a
          WHERE org_id = $1 AND name = $2",
    )
    .bind(org_id)
    .bind(app_name)
    .fetch_optional(pool)
    .await
    .expect("persisted app snapshot")
}

async fn app_deployment_rows_snapshot(pool: &PgPool, app_id: Uuid) -> (Value, Value) {
    let containers = sqlx::query_scalar::<_, Value>(
        "SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.id), '[]'::jsonb)
           FROM app_containers c
          WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(pool)
    .await
    .expect("app container snapshot");
    let deployments = sqlx::query_scalar::<_, Value>(
        "SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]'::jsonb)
           FROM deployments d
          WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(pool)
    .await
    .expect("deployment snapshot");
    (containers, deployments)
}

async fn persisted_app_id(pool: &PgPool, org_id: Uuid, app_name: &str) -> Option<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id
           FROM apps
          WHERE org_id = $1 AND name = $2",
    )
    .bind(org_id)
    .bind(app_name)
    .fetch_optional(pool)
    .await
    .expect("persisted app id")
}

async fn bootstrap_paas_internal_org(
    server: &axum_test::TestServer,
    suffix: &str,
    paas_org_id: &str,
    paas_user_id: &str,
    org_name: &str,
) {
    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("hosted-org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "Hosted Deploy Org",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("hosted-member-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "Hosted Deploy User",
        "role": "owner",
        "active": true,
        "version": 1,
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("hosted-entitlement-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 1,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await
    .assert_status_ok();
}

fn github_signer_subject() -> &'static str {
    "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main"
}

fn github_signer_issuer() -> &'static str {
    "https://token.actions.githubusercontent.com"
}

fn signed_deployment_descriptor(
    app: &enclava_api::models::App,
    image: &str,
    api_signing_pubkey: &str,
) -> DeploymentDescriptor {
    DeploymentDescriptor {
        pod_supplemental_groups: None,
        schema_version: "v1".to_string(),
        org_id: app.org_id,
        org_slug: app.tenant_id.clone(),
        app_id: app.id,
        app_name: app.name.clone(),
        deploy_id: Uuid::new_v4(),
        created_at: Utc::now(),
        nonce: [7; 32],
        app_domain: app.domain.clone(),
        tee_domain: app.tee_domain.clone().unwrap_or_else(|| app.domain.clone()),
        custom_domains: vec![],
        namespace: app.namespace.clone(),
        service_account: app.service_account.clone(),
        identity_hash: hex::decode(&app.tenant_instance_identity_hash)
            .expect("identity hash hex")
            .try_into()
            .expect("identity hash length"),
        image_ref: image.to_string(),
        image_digest: image
            .split_once('@')
            .expect("digest-pinned test image")
            .1
            .to_string(),
        signer_identity: SignerIdentity {
            subject: app
                .signer_identity_subject
                .clone()
                .expect("test app signer subject"),
            issuer: app
                .signer_identity_issuer
                .clone()
                .expect("test app signer issuer"),
        },
        oci_runtime_spec: OciRuntimeSpec {
            command: vec![enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH.to_string()],
            args: vec!["/usr/local/bin/app".to_string()],
            env: vec![],
            ports: vec![Port {
                container_port: 8080,
                protocol: "TCP".to_string(),
            }],
            mounts: vec![],
            capabilities: Capabilities::default(),
            security_context: SecurityContext::default(),
            resources: Resources::default(),
        },
        sidecars: Sidecars {
            attestation_proxy_digest:
                "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            caddy_digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                .to_string(),
        },
        api_signing_pubkey: api_signing_pubkey.to_string(),
        independent_verification: true,
        expected_firmware_measurement: [3; 32].into(),
        expected_runtime_class: "kata-qemu-snp".to_string(),
        kbs_resource_path: format!(
            "default/{}-{}-owner/seed-encrypted",
            app.namespace, app.name
        ),
        unlock_mode: format!("{:?}", app.unlock_mode).to_lowercase(),
        policy_template_id: "enclava-kbs-policy-v1".to_string(),
        policy_template_sha256: [4; 32],
        platform_release_version: "cap-test".to_string(),
        expected_agent_policy_hash: [5; 32],
        expected_cc_init_data_hash: [6; 32],
        expected_kbs_policy_hash: [7; 32],
    }
}

async fn register_test_customer_authority(
    pool: &PgPool,
    org_id: Uuid,
    customer_key: &SigningKey,
) -> Value {
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM memberships WHERE org_id = $1 AND role = 'owner'")
            .bind(org_id)
            .fetch_one(pool)
            .await
            .expect("organization owner");
    let signing_key_id: Uuid = sqlx::query_scalar(
        "INSERT INTO user_signing_keys (id, user_id, pubkey)
         VALUES ($1, $2, $3)
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(customer_key.verifying_key().to_bytes().to_vec())
    .fetch_one(pool)
    .await
    .expect("customer signing key");

    let added_at = Utc::now();
    let updated_at = added_at;
    let pubkey = customer_key.verifying_key().to_bytes();
    let added_at_text = added_at.to_rfc3339();
    let member_hash = ce_v1_hash(&[
        ("user_id", user_id.as_bytes().as_slice()),
        ("pubkey", pubkey.as_slice()),
        ("role", b"owner"),
        ("added_at", added_at_text.as_bytes()),
    ]);
    let user_id_label = user_id.to_string();
    let members_hash = ce_v1_hash(&[(user_id_label.as_str(), member_hash.as_slice())]);
    let version = 1_u64.to_be_bytes();
    let updated_at_text = updated_at.to_rfc3339();
    let keyring_canonical = ce_v1_bytes(&[
        ("purpose", b"enclava-org-keyring-v1"),
        ("org_id", org_id.as_bytes().as_slice()),
        ("version", &version),
        ("members", &members_hash),
        ("updated_at", updated_at_text.as_bytes()),
    ]);
    let signature = customer_key.sign(&keyring_canonical).to_bytes();
    let keyring = serde_json::json!({
        "org_id": org_id,
        "version": 1,
        "members": [{
            "user_id": user_id,
            "pubkey": hex::encode(pubkey),
            "role": "owner",
            "added_at": added_at,
        }],
        "updated_at": updated_at,
    });

    sqlx::query(
        "INSERT INTO org_keyrings (
            org_id, version, keyring_payload, signature, signing_key_id
         )
         VALUES ($1, 1, $2, $3, $4)",
    )
    .bind(org_id)
    .bind(serde_json::to_vec(&keyring).expect("keyring payload"))
    .bind(signature.to_vec())
    .bind(signing_key_id)
    .execute(pool)
    .await
    .expect("registered org keyring");

    serde_json::json!({
        "keyring": keyring,
        "signature": hex::encode(signature),
        "signing_pubkey": hex::encode(pubkey),
    })
}

fn signed_test_artifact_blobs(
    descriptor: DeploymentDescriptor,
    customer_key: &SigningKey,
    org_keyring_envelope: &Value,
) -> (String, String) {
    let descriptor_signature = customer_key.sign(&descriptor_canonical_bytes(&descriptor));
    let customer_descriptor_blob = serde_json::json!({
        "descriptor": descriptor,
        "signature": hex::encode(descriptor_signature.to_bytes()),
        "signing_key_id": "test-deployer-key",
        "signing_pubkey": hex::encode(customer_key.verifying_key().to_bytes()),
    })
    .to_string();
    let org_keyring_blob = org_keyring_envelope.to_string();
    (customer_descriptor_blob, org_keyring_blob)
}

fn device_code_hash(code: &str) -> Vec<u8> {
    // Must mirror the test state's session HMAC key ([0u8; 32], see
    // setup_test_state_with_mode) and the server's keyed hash.
    enclava_api::routes::auth::device_code_hash(code, &[0u8; 32])
}

#[tokio::test]
async fn health_endpoint_returns_ok() {
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);

    let server = axum_test::TestServer::builder().http_transport().build(app);

    let response = server
        .get("/health")
        .add_header("x-forwarded-for", "127.0.0.1")
        .await;

    response.assert_status_ok();
    response.assert_text("ok");
}

#[tokio::test]
async fn device_login_approval_issues_cli_session_and_users_me_works() {
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let (session_token, org_id) = signup_owner(&server, "device-login").await;

    let start = server
        .post("/auth/device/start")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    start.assert_status_ok();
    let start_body: Value = start.json();
    let device_code = start_body["device_code"].as_str().expect("device_code");
    let user_code = start_body["user_code"].as_str().expect("user_code");
    assert!(
        start_body["verification_uri"]
            .as_str()
            .unwrap()
            .contains("/cli/login")
    );

    let pending = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    pending.assert_status_ok();
    let pending_body: Value = pending.json();
    assert_eq!(pending_body["status"], "pending");

    let slow_down = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    slow_down.assert_status_ok();
    let slow_down_body: Value = slow_down.json();
    assert_eq!(slow_down_body["status"], "slow_down");

    let approve = server
        .post("/auth/device/approve")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "user_code": user_code,
            "org_id": org_id,
        }))
        .await;
    approve.assert_status_ok();
    let approve_body: Value = approve.json();
    assert_eq!(approve_body["status"], "approved");
    assert_eq!(approve_body["org_id"], org_id.to_string());

    let approved = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    approved.assert_status_ok();
    let approved_body: Value = approved.json();
    assert_eq!(approved_body["status"], "approved");
    let cli_token = approved_body["auth"]["token"]
        .as_str()
        .expect("approved poll returns session token");

    let me = server
        .get("/users/me")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(cli_token)
        .await;
    me.assert_status_ok();
    let me_body: Value = me.json();
    assert_eq!(me_body["active_org"]["id"], org_id.to_string());
    assert_eq!(me_body["active_org"]["entitlement_class"], "core");
    assert_eq!(me_body["active_org"]["deploy_allowed"], true);
    assert_eq!(me_body["active_org"]["deploy_block_reason"], Value::Null);
    assert_eq!(me_body["orgs"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn device_login_approved_code_is_single_use_and_still_expires() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let (session_token, org_id) = signup_owner(&server, "device-login-reuse").await;

    let start = server
        .post("/auth/device/start")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    start.assert_status_ok();
    let start_body: Value = start.json();
    let device_code = start_body["device_code"].as_str().expect("device_code");
    let user_code = start_body["user_code"].as_str().expect("user_code");

    let approve = server
        .post("/auth/device/approve")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "user_code": user_code,
            "org_id": org_id,
        }))
        .await;
    approve.assert_status_ok();

    let first_poll = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    first_poll.assert_status_ok();
    let first_body: Value = first_poll.json();
    assert_eq!(first_body["status"], "approved");
    assert!(first_body["auth"]["token"].is_string());

    let second_poll = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    second_poll.assert_status_ok();
    let second_body: Value = second_poll.json();
    assert_eq!(second_body["status"], "expired");
    assert_eq!(second_body["auth"], Value::Null);

    let expired_start = server
        .post("/auth/device/start")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    expired_start.assert_status_ok();
    let expired_start_body: Value = expired_start.json();
    let expired_device_code = expired_start_body["device_code"]
        .as_str()
        .expect("expired device_code");
    let expired_user_code = expired_start_body["user_code"]
        .as_str()
        .expect("expired user_code");

    let approve_expired = server
        .post("/auth/device/approve")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "user_code": expired_user_code,
            "org_id": org_id,
        }))
        .await;
    approve_expired.assert_status_ok();

    sqlx::query("UPDATE device_login_sessions SET expires_at = $1 WHERE device_code_hash = $2")
        .bind(Utc::now() - Duration::minutes(1))
        .bind(device_code_hash(expired_device_code))
        .execute(&pool)
        .await
        .expect("expire approved device code");

    let expired_poll = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": expired_device_code }))
        .await;
    expired_poll.assert_status_ok();
    let expired_body: Value = expired_poll.json();
    assert_eq!(expired_body["status"], "expired");
    assert_eq!(expired_body["auth"], Value::Null);
}

#[tokio::test]
async fn device_login_sessions_with_legacy_hash_remain_pollable_and_approvable() {
    // Rollout transition: sessions created by the previous binary store the
    // plain SHA-256 digest of the codes. Until they expire (10-minute TTL),
    // poll must still find them by device code and approve by user code.
    let (state, pool) = setup_test_state().await;
    let app = test_router(state.clone());
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let (session_token, org_id) = signup_owner(&server, "legacy-hash").await;

    let start = server
        .post("/auth/device/start")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    start.assert_status_ok();
    let start_body: Value = start.json();
    let device_code = start_body["device_code"].as_str().expect("device_code");
    let user_code = start_body["user_code"].as_str().expect("user_code");

    // Rewrite the row as the previous binary would have stored it (plain
    // SHA-256 of the code; the old code_hash had no normalization beyond
    // what start_device_login already applied to the user code).
    let legacy_device = Sha256::digest(device_code.as_bytes()).to_vec();
    let normalized_user: String = user_code
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_uppercase)
        .collect();
    let legacy_user = Sha256::digest(normalized_user.as_bytes()).to_vec();
    sqlx::query(
        "UPDATE device_login_sessions SET device_code_hash = $1 WHERE device_code_hash = $2",
    )
    .bind(&legacy_device)
    .bind(device_code_hash(device_code))
    .execute(&pool)
    .await
    .expect("rewrite device hash to legacy format");
    sqlx::query("UPDATE device_login_sessions SET user_code_hash = $1 WHERE device_code_hash = $2")
        .bind(&legacy_user)
        .bind(&legacy_device)
        .execute(&pool)
        .await
        .expect("rewrite user hash to legacy format");

    // Poll finds the legacy row and reports pending.
    let pending = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    pending.assert_status_ok();
    let pending_body: Value = pending.json();
    assert_eq!(pending_body["status"], "pending");

    // Approve finds the legacy row by user code and flips it to approved.
    let approve = server
        .post("/auth/device/approve")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "user_code": user_code,
            "org_id": org_id,
        }))
        .await;
    approve.assert_status_ok();
    let approve_body: Value = approve.json();
    assert_eq!(approve_body["status"], "approved");

    // Redeeming poll still works against the legacy row and issues a token.
    // (Poll interval is 5s; the first poll above set last_polled_at.)
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let approved = server
        .post("/auth/device/poll")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({ "device_code": device_code }))
        .await;
    approved.assert_status_ok();
    let approved_body: Value = approved.json();
    assert_eq!(approved_body["status"], "approved");
    assert!(approved_body["auth"]["token"].as_str().is_some());

    // Cleanup: remove this test's row (legacy digest).
    sqlx::query("DELETE FROM device_login_sessions WHERE device_code_hash = $1")
        .bind(&legacy_device)
        .execute(&pool)
        .await
        .expect("cleanup legacy-hash row");
}

#[tokio::test]
async fn device_login_codes_are_stored_with_keyed_hash_and_uri_hides_user_code() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state.clone());
    let server = axum_test::TestServer::builder().http_transport().build(app);

    let start = server
        .post("/auth/device/start")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    start.assert_status_ok();
    let start_body: Value = start.json();
    let device_code = start_body["device_code"].as_str().expect("device_code");
    let user_code = start_body["user_code"].as_str().expect("user_code");

    // The test state's session HMAC key is [0u8; 32]; the helper mirrors it.
    let expected_device_hash = enclava_api::routes::auth::device_code_hash(device_code, &[0u8; 32]);
    let plain_hash: Vec<u8> = Sha256::digest(device_code.as_bytes()).to_vec();

    let stored: (Vec<u8>, String) = sqlx::query_as(
        "SELECT device_code_hash, verification_uri_complete FROM device_login_sessions WHERE device_code_hash = $1",
    )
    .bind(&expected_device_hash)
    .fetch_one(&pool)
    .await
    .expect("session stored under keyed device code hash");

    assert_ne!(
        stored.0, plain_hash,
        "device code must not be stored as unsalted SHA-256"
    );
    assert!(
        !stored.1.contains(user_code),
        "persisted verification_uri_complete must not carry the plaintext user code: {}",
        stored.1
    );

    let normalized_user_code: String = user_code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let expected_user_hash =
        enclava_api::routes::auth::user_code_hash(&normalized_user_code, &[0u8; 32]);
    let user_row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT user_code_hash FROM device_login_sessions WHERE user_code_hash = $1",
    )
    .bind(&expected_user_hash)
    .fetch_optional(&pool)
    .await
    .expect("user code hash lookup");
    assert!(
        user_row.is_some(),
        "user code must be stored under keyed hash"
    );
}

#[tokio::test]
async fn device_login_start_is_rate_limited_per_ip() {
    let (state, _pool) = setup_test_state().await;
    // build_router (unlike test_router) enables the governor layers. The
    // governor keys on the peer IP, so the app must carry ConnectInfo the
    // same way main.rs serves it.
    let app = enclava_api::build_router(state)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    let server = axum_test::TestServer::builder().http_transport().build(app);

    // The first request must succeed (compliant single CLI start), then a
    // sustained burst from the same IP must hit the tighter device-auth
    // budget. Exact burst boundaries are not asserted: the governor refills
    // at 1 r/s, so the cut-off point depends on elapsed test time.
    let first = server
        .post("/auth/device/start")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    first.assert_status_ok();

    let mut saw_too_many_requests = false;
    for _ in 0..15 {
        let response = server
            .post("/auth/device/start")
            .add_header("x-forwarded-for", "127.0.0.1")
            .json(&serde_json::json!({}))
            .await;
        if response.status_code() == StatusCode::TOO_MANY_REQUESTS {
            saw_too_many_requests = true;
            break;
        }
    }
    assert!(
        saw_too_many_requests,
        "burst of /auth/device/start requests must eventually be rate limited"
    );
}

#[tokio::test]
async fn device_login_poll_and_approve_are_not_in_start_rate_limit_bucket() {
    let (state, _pool) = setup_test_state().await;
    let app = enclava_api::build_router(state)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    let server = axum_test::TestServer::builder().http_transport().build(app);

    // Exhaust the tight /auth/device/start budget for this peer IP, then
    // prove poll (and approve's route check, which requires a session
    // token) still answer from the generic governor budget rather than
    // sharing the exhausted device-start bucket. Approve without a token
    // must yield 401, never 429.
    let mut start_throttled = false;
    for _ in 0..15 {
        let response = server
            .post("/auth/device/start")
            .add_header("x-forwarded-for", "127.0.0.1")
            .json(&serde_json::json!({}))
            .await;
        if response.status_code() == StatusCode::TOO_MANY_REQUESTS {
            start_throttled = true;
            break;
        }
    }
    assert!(start_throttled, "start burst must exhaust the start bucket");

    for _ in 0..12 {
        let poll = server
            .post("/auth/device/poll")
            .add_header("x-forwarded-for", "127.0.0.1")
            .json(&serde_json::json!({ "device_code": "nonexistent" }))
            .await;
        assert_eq!(
            poll.status_code(),
            StatusCode::BAD_REQUEST,
            "poll must stay out of the exhausted start bucket (any 429 here means the routes share a governor)"
        );
    }

    let approve = server
        .post("/auth/device/approve")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        approve.status_code(),
        StatusCode::UNAUTHORIZED,
        "approve must be auth-gated (401), not starved by the start bucket (429)"
    );
}

#[tokio::test]
async fn email_auth_enumeration_hardening() {
    // Regression test for issue #121. Login is fully closed: the
    // unknown-email path runs the same Argon2 decoy work and returns the
    // exact same 401 body as a wrong password. Signup and org invite are
    // PARTIALLY hardened: their duplicate/unknown paths no longer state
    // the reason ("email already registered" / "user not found"), but the
    // HTTP status still differs (201-vs-400, 200-vs-403) — an accepted
    // residual documented in the code; fully closing them needs
    // out-of-band email verification / a pending-invite model.
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);

    let suffix = Uuid::new_v4().simple().to_string();
    let known = format!("known-{suffix}@example.test");
    let unknown = format!("unknown-{suffix}@example.test");

    // Sign up the known account.
    let signup = server
        .post("/auth/signup")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": known,
            "password": "correct horse battery staple",
        }))
        .await;
    signup.assert_status(StatusCode::CREATED);

    // Duplicate signup (existing email) must not say "email already
    // registered"; it returns the generic "signup failed" message.
    let dup = server
        .post("/auth/signup")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": known,
            "password": "some other password",
        }))
        .await;
    assert_eq!(dup.status_code(), StatusCode::BAD_REQUEST);
    let dup_body: Value = dup.json();
    assert_eq!(dup_body["error"].as_str().unwrap(), "signup failed");

    // Login with wrong password (known email) vs login with any password
    // (unknown email): same status, same body, AND comparable server-side
    // work — the unknown-email path must perform a real Argon2
    // verification (issue #121 timing oracle), which takes tens of
    // milliseconds with default parameters vs well under 1 ms when
    // skipped.
    let wrong_pw_start = std::time::Instant::now();
    let wrong_pw = server
        .post("/auth/login")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": known,
            "password": "wrong password",
        }))
        .await;
    let wrong_pw_elapsed = wrong_pw_start.elapsed();
    assert_eq!(wrong_pw.status_code(), StatusCode::UNAUTHORIZED);
    let wrong_pw_body: Value = wrong_pw.json();

    let unknown_email_start = std::time::Instant::now();
    let unknown_email = server
        .post("/auth/login")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": unknown,
            "password": "wrong password",
        }))
        .await;
    let unknown_email_elapsed = unknown_email_start.elapsed();
    assert_eq!(unknown_email.status_code(), StatusCode::UNAUTHORIZED);
    let unknown_body: Value = unknown_email.json();

    assert_eq!(
        wrong_pw_body, unknown_body,
        "login responses for known-wrong-password and unknown-email must be identical"
    );
    assert!(
        unknown_email_elapsed.as_millis() >= 5,
        "unknown-email login must perform real Argon2 work (took {unknown_email_elapsed:?}, \
         known-email wrong-password took {wrong_pw_elapsed:?}) — timing oracle is back"
    );
    assert!(
        wrong_pw_elapsed.as_millis() >= 5,
        "known-email wrong-password login must also perform Argon2 work (took {wrong_pw_elapsed:?})"
    );
    // The unknown-email path must cost the same order of Argon2 work as the
    // known-email wrong-password path (both ~tens of ms; allow a wide 10x
    // band for scheduler noise, but catch a skipped/degraded decoy verify).
    let ratio = unknown_email_elapsed.as_secs_f64() / wrong_pw_elapsed.as_secs_f64().max(1e-9);
    assert!(
        ratio > 0.1,
        "unknown-email login was {ratio:.3}x the cost of a known-email wrong-password \
         login — the decoy Argon2 verify is missing or degraded"
    );

    // Correct login still works for the known account.
    let ok = server
        .post("/auth/login")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": known,
            "password": "correct horse battery staple",
        }))
        .await;
    assert_eq!(ok.status_code(), StatusCode::OK);

    // Org invite: unknown email must not 404 "user not found". It gets a
    // generic 403 "invite not permitted" (distinct from the owner-gate
    // 403 a disallowed privileged invite of a known user returns — an
    // accepted residual, see the comment in routes/orgs.rs). An owner
    // inviting a KNOWN email as member still succeeds, so the endpoint
    // remains usable.
    let (session_token, _org_id) = signup_owner(&server, "invite-oracle").await;
    // Look up the owner's org name via /users/me.
    let me = server
        .get("/users/me")
        .add_header("authorization", format!("Bearer {session_token}"))
        .await;
    me.assert_status_ok();
    let me_body: Value = me.json();
    let org_name = me_body["orgs"][0]["name"]
        .as_str()
        .expect("org name")
        .to_string();

    let invite_unknown = server
        .post(format!("/orgs/{org_name}/invite").as_str())
        .add_header("authorization", format!("Bearer {session_token}"))
        .json(&serde_json::json!({ "email": unknown, "role": "member" }))
        .await;
    assert_eq!(
        invite_unknown.status_code(),
        StatusCode::FORBIDDEN,
        "unknown-email invite must not leak existence (no 404, no fake 200)"
    );
    let invite_body: Value = invite_unknown.json();
    assert_eq!(
        invite_body["error"].as_str().unwrap(),
        "invite not permitted"
    );

    // A real (known) invitee for comparison: sign up directly so the
    // email address is known to the test.
    let invitee_suffix = Uuid::new_v4().simple().to_string();
    let invitee_email = format!("invitee-real-{invitee_suffix}@example.test");
    let invitee_signup = server
        .post("/auth/signup")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": invitee_email,
            "password": "correct horse battery staple",
        }))
        .await;
    invitee_signup.assert_status(StatusCode::CREATED);

    // The role validation must fire identically for known and unknown
    // emails (before any account lookup branching).
    let bad_role_unknown = server
        .post(format!("/orgs/{org_name}/invite").as_str())
        .add_header("authorization", format!("Bearer {session_token}"))
        .json(&serde_json::json!({ "email": unknown, "role": "not-a-role" }))
        .await;
    let bad_role_known = server
        .post(format!("/orgs/{org_name}/invite").as_str())
        .add_header("authorization", format!("Bearer {session_token}"))
        .json(&serde_json::json!({ "email": invitee_email, "role": "not-a-role" }))
        .await;
    assert_eq!(
        bad_role_unknown.status_code(),
        bad_role_known.status_code(),
        "invalid role must fail identically for unknown and known emails"
    );
    assert_eq!(bad_role_unknown.status_code(), StatusCode::BAD_REQUEST);

    // Owner inviting a known user as member still works.
    let invite_known_ok = server
        .post(format!("/orgs/{org_name}/invite").as_str())
        .add_header("authorization", format!("Bearer {session_token}"))
        .json(&serde_json::json!({ "email": invitee_email, "role": "member" }))
        .await;
    assert_eq!(
        invite_known_ok.status_code(),
        StatusCode::OK,
        "owner inviting a known user as member must keep working"
    );
}

#[tokio::test]
async fn purge_expired_device_login_sessions_removes_only_long_expired_rows() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);

    let mut kept_code = String::new();
    let mut purged_code = String::new();
    for slot in 0..2 {
        let start = server
            .post("/auth/device/start")
            .add_header("x-forwarded-for", "127.0.0.1")
            .json(&serde_json::json!({}))
            .await;
        start.assert_status_ok();
        let code: String = start.json::<Value>()["device_code"]
            .as_str()
            .unwrap()
            .to_string();
        if slot == 0 {
            kept_code = code;
        } else {
            purged_code = code;
        }
    }

    sqlx::query("UPDATE device_login_sessions SET expires_at = now() - interval '25 hours' WHERE device_code_hash = $1")
        .bind(device_code_hash(&purged_code))
        .execute(&pool)
        .await
        .expect("age out purge candidate");

    // A persistent local test database may contain older stale rows from
    // other tests/runs that the purge is equally entitled to remove, so
    // the global return count is not deterministic. What must hold: this
    // test's long-expired row is gone and its fresh row survives.
    let purged = enclava_api::routes::auth::purge_expired_device_login_sessions(&pool)
        .await
        .expect("purge runs");
    assert!(
        purged >= 1,
        "the long-expired session must be deleted (got {purged})"
    );

    let purged_row: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM device_login_sessions WHERE device_code_hash = $1")
            .bind(device_code_hash(&purged_code))
            .fetch_optional(&pool)
            .await
            .expect("purged lookup");
    assert_eq!(purged_row, None, "long-expired session is purged");

    let kept: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM device_login_sessions WHERE device_code_hash = $1")
            .bind(device_code_hash(&kept_code))
            .fetch_optional(&pool)
            .await
            .expect("kept lookup");
    // SELECT 1 returns i64=1 when present.
    assert_eq!(kept, Some(1), "recent session survives the purge");

    // Clean up test rows to avoid polluting other tests' purge assertions.
    sqlx::query("DELETE FROM device_login_sessions WHERE device_code_hash IN ($1, $2)")
        .bind(device_code_hash(&kept_code))
        .bind(device_code_hash(&purged_code))
        .execute(&pool)
        .await
        .expect("test cleanup");
}

#[tokio::test]
async fn paas_internal_org_member_and_entitlement_sync_are_idempotent() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("paas-{}", &suffix[..16]);

    let missing_san = server
        .put(&format!("/internal/paas/orgs/{paas_org_id}"))
        .add_header("authorization", "Bearer cap-internal-current")
        .add_header("idempotency-key", format!("org-missing-san-{suffix}"))
        .json(&serde_json::json!({
            "name": org_name,
            "display_name": "PaaS Managed",
            "status": "active",
        }))
        .await;
    missing_san.assert_status(StatusCode::UNAUTHORIZED);

    // A direct caller holding the bearer token cannot assert the SAN itself:
    // only the mTLS proxy knows the secret it injects.
    for proxy_secret in [None, Some("forged-proxy-secret")] {
        let mut forged = server
            .put(&format!("/internal/paas/orgs/{paas_org_id}"))
            .add_header("authorization", "Bearer cap-internal-current")
            .add_header(
                "x-enclava-internal-client-san",
                "spiffe://paas.example.test/enclava-paas",
            )
            .add_header("idempotency-key", format!("org-forged-san-{suffix}"));
        if let Some(secret) = proxy_secret {
            forged = forged.add_header("x-enclava-internal-proxy-secret", secret);
        }
        forged
            .json(&serde_json::json!({
                "name": org_name,
                "display_name": "PaaS Managed",
                "status": "active",
            }))
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    let create_org = add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "PaaS Managed",
        "status": "active",
    }))
    .await;
    create_org.assert_status(StatusCode::CREATED);
    let created_body: Value = create_org.json();
    let cap_org_id =
        Uuid::parse_str(created_body["cap_org_id"].as_str().expect("cap org id")).unwrap();
    assert_eq!(created_body["paas_org_id"], paas_org_id);

    let replay = add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "PaaS Managed",
        "status": "active",
    }))
    .await;
    replay.assert_status(StatusCode::CREATED);
    let replay_body: Value = replay.json();
    assert_eq!(replay_body["cap_org_id"], cap_org_id.to_string());

    let mismatch = add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": format!("paas-different-{}", &suffix[..8]),
        "display_name": "PaaS Managed",
        "status": "active",
    }))
    .await;
    mismatch.assert_status(StatusCode::CONFLICT);
    let mismatch_body: Value = mismatch.json();
    assert_eq!(mismatch_body["error"], "idempotency_key_reused");

    let sync_member = add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("member-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "PaaS User",
        "role": "owner",
        "active": true,
        "version": 7,
    }))
    .await;
    sync_member.assert_status_ok();
    let member_body: Value = sync_member.json();
    let cap_user_id =
        Uuid::parse_str(member_body["cap_user_id"].as_str().expect("cap user id")).unwrap();
    assert_eq!(member_body["role"], "owner");

    let sync_entitlement = add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("entitlement-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 3,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await;
    sync_entitlement.assert_status_ok();

    let management: (String, String) =
        sqlx::query_as("SELECT mode, status FROM organization_management WHERE org_id = $1")
            .bind(cap_org_id)
            .fetch_one(&pool)
            .await
            .expect("organization management row");
    assert_eq!(
        management,
        ("paas_managed".to_string(), "active".to_string())
    );

    let member: (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT role::text, removed_at FROM memberships WHERE org_id = $1 AND user_id = $2",
    )
    .bind(cap_org_id)
    .bind(cap_user_id)
    .fetch_one(&pool)
    .await
    .expect("synced membership");
    assert_eq!(member.0, "owner");
    assert_eq!(member.1, None);

    let entitlement: (i64, bool, Value) = sqlx::query_as(
        "SELECT version, deploy_allowed, limits FROM organization_entitlements WHERE org_id = $1",
    )
    .bind(cap_org_id)
    .fetch_one(&pool)
    .await
    .expect("synced entitlement");
    assert_eq!(entitlement.0, 3);
    assert!(entitlement.1);
    assert_eq!(entitlement.2["max_apps"], 2);
}

#[tokio::test]
async fn paas_managed_internal_routes_fail_closed_without_proxy_secret_config() {
    let (mut state, _pool) = setup_paas_managed_test_state().await;
    state.internal_auth = Some(InternalAuthConfig::from_plaintext_token_strings(
        vec!["cap-internal-current".to_string()],
        vec!["spiffe://paas.example.test/enclava-paas".to_string()],
        None,
    ));
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);

    add_internal_headers(
        server.put("/internal/paas/orgs/unproxied-config-check"),
        "unproxied-config-check",
    )
    .json(&serde_json::json!({
        "name": "unproxied-config-check",
        "display_name": "Unproxied Config Check",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn standalone_cap_does_not_mount_paas_internal_routes() {
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);

    let response = add_internal_headers(
        server.put("/internal/paas/orgs/standalone-route-check"),
        "standalone-route-check",
    )
    .json(&serde_json::json!({
        "name": "standalone-route-check",
        "display_name": "Standalone Route Check",
        "status": "active",
    }))
    .await;

    response.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn paas_managed_orgs_fail_closed_and_block_public_writes() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let hmac_key = state.hmac_key.clone();
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("guard-{}", &suffix[..16]);

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("guard-org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "Guarded Org",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("guard-member-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "Guarded User",
        "role": "owner",
        "active": true,
        "version": 1,
    }))
    .await
    .assert_status_ok();

    let cap_user_id: Uuid = sqlx::query_scalar(
        "SELECT cap_id FROM paas_external_mappings WHERE resource_type = 'user' AND paas_external_id = $1",
    )
    .bind(&paas_user_id)
    .fetch_one(&pool)
    .await
    .expect("cap user mapping");
    let session_token = issue_session_token(&hmac_key, cap_user_id).expect("session token");

    let missing_entitlement = server
        .get("/users/me")
        .add_header("x-forwarded-for", "127.0.0.1")
        .add_header("x-enclava-org", &org_name)
        .authorization_bearer(&session_token)
        .await;
    missing_entitlement.assert_status_ok();
    let missing_body: Value = missing_entitlement.json();
    assert_eq!(missing_body["active_org"]["deploy_allowed"], false);
    assert_eq!(
        missing_body["active_org"]["deploy_block_reason"],
        "paas_managed_entitlement_missing"
    );

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("guard-entitlement-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 1,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await
    .assert_status_ok();

    let entitled = server
        .get("/users/me")
        .add_header("x-forwarded-for", "127.0.0.1")
        .add_header("x-enclava-org", &org_name)
        .authorization_bearer(&session_token)
        .await;
    entitled.assert_status_ok();
    let entitled_body: Value = entitled.json();
    assert_eq!(entitled_body["active_org"]["deploy_allowed"], true);
    assert_eq!(
        entitled_body["active_org"]["deploy_block_reason"],
        Value::Null
    );

    let public_create = server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .add_header("x-enclava-org", &org_name)
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": format!("blocked-{}", &suffix[..8]),
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await;
    public_create.assert_status(StatusCode::FORBIDDEN);
    let public_body: Value = public_create.json();
    assert_eq!(public_body["error"], "paas_managed_instance");
}

#[tokio::test]
async fn paas_internal_domain_challenge_does_not_reenter_public_write_guard() {
    let (state, _pool) = setup_paas_managed_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("domain-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);
    let domain = format!("dashboard-{}.example.com", &suffix[..12]);

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("domain-org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "Domain Bridge Org",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("domain-member-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "Domain Bridge User",
        "role": "owner",
        "active": true,
        "version": 1,
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("domain-entitlement-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 1,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("domain-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let challenge = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/domains"
        )),
        &format!("domain-challenge-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({ "domain": domain }))
    .await;
    challenge.assert_status_ok();
    let challenge_body: Value = challenge.json();
    assert_eq!(challenge_body["domain"], domain);
    assert!(
        challenge_body["txt_record_value"]
            .as_str()
            .is_some_and(|value| value.starts_with("enclava-domain-verification="))
    );
}

#[tokio::test]
async fn paas_internal_config_sync_bypasses_public_paas_managed_write_guard() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("cfg-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("config-org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "Config Sync Org",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("config-member-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "Config Sync User",
        "role": "owner",
        "active": true,
        "version": 1,
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("config-entitlement-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 1,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await
    .assert_status_ok();

    let create_app = add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("config-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
    }))
    .await;
    create_app.assert_status(StatusCode::CREATED);
    let create_app_body: Value = create_app.json();
    let cap_app_id =
        Uuid::parse_str(create_app_body["cap_app_id"].as_str().expect("cap app id")).unwrap();

    let sync = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/config/sync"
        )),
        &format!("config-sync-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({
        "key_name": "SMOKE_SECRET",
    }))
    .await;
    sync.assert_status_ok();
    let sync_body: Value = sync.json();
    assert_eq!(sync_body["status"], "synced");

    let key: String = sqlx::query_scalar("SELECT key_name FROM config_metadata WHERE app_id = $1")
        .bind(cap_app_id)
        .fetch_one(&pool)
        .await
        .expect("config metadata row");
    assert_eq!(key, "SMOKE_SECRET");

    let delete = add_internal_actor_headers(
        server.delete(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/config/SMOKE_SECRET/meta"
        )),
        &format!("config-delete-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({}))
    .await;
    delete.assert_status(StatusCode::NO_CONTENT);

    let remaining: Option<String> =
        sqlx::query_scalar("SELECT key_name FROM config_metadata WHERE app_id = $1")
            .bind(cap_app_id)
            .fetch_optional(&pool)
            .await
            .expect("config metadata lookup after delete");
    assert_eq!(remaining, None);
}

#[tokio::test]
async fn paas_internal_create_app_persists_cli_signer_identity() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let attestation = state.attestation.clone().expect("test attestation config");
    let api_signing_pubkey = enclava_api::auth::jwt::public_key_base64(&state.signing_key);
    let api_url = state.api_url.clone();
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("pins-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;

    let create = add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("hosted-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "signer_identity_subject": github_signer_subject(),
        "signer_identity_issuer": github_signer_issuer(),
        "egress_allowlist": [
            { "host": "relay.enclava.me", "ports": [20000] },
            { "host": "rekor.sigstore.dev" }
        ],
    }))
    .await;
    create.assert_status(StatusCode::CREATED);
    let create_body: Value = create.json();

    let pinned: (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Value,
    ) = sqlx::query_as(
        "SELECT namespace,
                  instance_id,
                  service_account,
                  bootstrap_owner_pubkey_hash,
                  tenant_instance_identity_hash,
                  signer_identity_subject,
                  signer_identity_issuer,
                  egress_allowlist
           FROM apps
          WHERE name = $1",
    )
    .bind(&app_name)
    .fetch_one(&pool)
    .await
    .expect("app signer pins");
    assert_eq!(pinned.5.as_deref(), Some(github_signer_subject()));
    assert_eq!(pinned.6.as_deref(), Some(github_signer_issuer()));
    assert_eq!(create_body["namespace"], pinned.0);
    assert_eq!(create_body["instance_id"], pinned.1);
    assert_eq!(create_body["service_account"], pinned.2);
    assert_eq!(create_body["bootstrap_owner_pubkey_hash"], pinned.3);
    assert_eq!(create_body["tenant_instance_identity_hash"], pinned.4);
    assert_eq!(
        pinned.7,
        serde_json::json!([
            { "host": "relay.enclava.me", "ports": [20000] },
            { "host": "rekor.sigstore.dev", "ports": [443] }
        ])
    );

    let cap_app_id =
        Uuid::parse_str(create_body["cap_app_id"].as_str().expect("cap app id")).unwrap();
    sqlx::query(
        "INSERT INTO app_containers (id, app_id, name, image_ref, image_digest, port, is_primary)
         VALUES ($1, $2, 'web', $3, $4, 8080, true)",
    )
    .bind(Uuid::new_v4())
    .bind(cap_app_id)
    .bind("ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    .bind("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    .execute(&pool)
    .await
    .expect("insert test app container");
    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE id = $1")
            .bind(cap_app_id)
            .fetch_one(&pool)
            .await
            .expect("persisted app");
    let app_spec = enclava_api::deploy::build_confidential_app(
        &pool,
        &persisted_app,
        Uuid::nil(),
        &attestation,
        &api_signing_pubkey,
        &api_url,
        enclava_api::deploy::RenderSource::Legacy,
    )
    .await
    .expect("confidential app spec");
    let network_policy = generate_network_policy(&app_spec);
    let egress = network_policy["spec"]["egress"]
        .as_array()
        .expect("egress array");
    let relay_rule = egress
        .iter()
        .find(|rule| rule["toFQDNs"][0]["matchName"].as_str() == Some("relay.enclava.me"))
        .expect("relay egress rule");
    assert_eq!(relay_rule["toPorts"][0]["ports"][0]["port"], "20000");
}

#[tokio::test]
async fn paas_internal_desired_state_contract_is_authenticated_mapped_and_idempotent() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let runtime = Arc::new(Mutex::new(desired_statefulset(0)));
    let engine = Arc::new(enclava_engine::apply::engine::ApplyEngine::new(
        desired_state_kube_client(Arc::clone(&runtime)),
        Default::default(),
    ));
    let app = test_router(state).layer(Extension(engine));
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("state-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;
    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("desired-state-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "00".repeat(32),
    }))
    .await
    .assert_status(StatusCode::CREATED);
    sqlx::query(
        "UPDATE apps
            SET status = 'stopped'::app_status_enum,
                signer_identity_subject = $2,
                signer_identity_issuer = $3,
                signer_identity_set_at = now()
          WHERE name = $1",
    )
    .bind(&app_name)
    .bind(github_signer_subject())
    .bind(github_signer_issuer())
    .execute(&pool)
    .await
    .expect("mark app stopped");

    let deploy_while_stopped = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/deploy"
        )),
        &format!("deploy-stopped-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({
        "image": "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }))
    .await;
    deploy_while_stopped.assert_status(StatusCode::CONFLICT);
    assert_eq!(
        deploy_while_stopped.json::<Value>()["error"],
        "start the stopped app before deploying"
    );

    let path = format!("/internal/paas/orgs/{paas_org_id}/apps/{app_name}/desired-state");
    server
        .put(&path)
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": format!("missing-auth-{suffix}"),
        }))
        .await
        .assert_status(StatusCode::UNAUTHORIZED);

    let operation_id = format!("stop-{suffix}");
    let stopped = add_internal_headers(server.put(&path), "ignored-header-key")
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": operation_id,
        }))
        .await;
    stopped.assert_status_ok();
    let stopped_body: Value = stopped.json();
    assert_eq!(
        stopped_body,
        serde_json::json!({
            "operation_id": operation_id,
            "desired_state": "stopped",
            "runtime_state": "stopped",
        })
    );
    assert_eq!(runtime.lock().unwrap()["metadata"]["resourceVersion"], "1");

    let replay = add_internal_headers(server.put(&path), "another-ignored-header-key")
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": operation_id,
        }))
        .await;
    replay.assert_status_ok();
    assert_eq!(replay.json::<Value>(), stopped_body);

    let conflict = add_internal_headers(server.put(&path), "ignored-conflict-header")
        .json(&serde_json::json!({
            "desired_state": "running",
            "operation_id": operation_id,
        }))
        .await;
    conflict.assert_status(StatusCode::CONFLICT);
    assert_eq!(conflict.json::<Value>()["error"], "idempotency_key_reused");

    let leaked_field = add_internal_headers(server.put(&path), "ignored-leak-header")
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": format!("leak-{suffix}"),
            "plan": "pro",
        }))
        .await;
    leaked_field.assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    let unmapped = add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/unmapped-{suffix}/apps/{app_name}/desired-state"
        )),
        "ignored-unmapped-header",
    )
    .json(&serde_json::json!({
        "desired_state": "stopped",
        "operation_id": format!("unmapped-{suffix}"),
    }))
    .await;
    unmapped.assert_status(StatusCode::NOT_FOUND);

    sqlx::query("UPDATE apps SET status = 'running'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app running");
    *runtime.lock().unwrap() = desired_statefulset(1);
    let running = add_internal_headers(server.put(&path), "ignored-running-header")
        .json(&serde_json::json!({
            "desired_state": "running",
            "operation_id": format!("running-{suffix}"),
        }))
        .await;
    running.assert_status_ok();
    assert_eq!(running.json::<Value>()["runtime_state"], "running");

    sqlx::query("UPDATE apps SET status = 'failed'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app failed");
    let failed_start = add_internal_headers(server.put(&path), "ignored-failed-header")
        .json(&serde_json::json!({
            "desired_state": "running",
            "operation_id": format!("failed-{suffix}"),
        }))
        .await;
    failed_start.assert_status(StatusCode::CONFLICT);
    assert_eq!(
        failed_start.json::<Value>()["error"],
        "failed applications require a successful redeployment before changing desired state"
    );
}

#[tokio::test]
async fn paas_internal_stop_waits_for_pending_deployment_observation() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let runtime = Arc::new(Mutex::new(desired_statefulset(1)));
    let engine = Arc::new(enclava_engine::apply::engine::ApplyEngine::new(
        desired_state_kube_client(Arc::clone(&runtime)),
        Default::default(),
    ));
    let server = axum_test::TestServer::builder()
        .http_transport()
        .build(test_router(state).layer(Extension(engine)));
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("stop-pending-{}", &suffix[..12]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;
    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("desired-state-pending-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "00".repeat(32),
    }))
    .await
    .assert_status(StatusCode::CREATED);
    sqlx::query("UPDATE apps SET status = 'running'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app running");
    let app: App = sqlx::query_as("SELECT * FROM apps WHERE name = $1")
        .bind(&app_name)
        .fetch_one(&pool)
        .await
        .expect("load pending-deployment app");
    let deployment_id = Uuid::new_v4();
    let image = "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let payload = DeploymentApplyJobPayload::new(
        app.clone(),
        DeploymentApplySnapshot::new(
            vec![AppContainer {
                id: Uuid::new_v4(),
                app_id: app.id,
                name: "app".to_string(),
                image_ref: image.to_string(),
                image_digest: Some(format!("sha256:{}", "aa".repeat(32))),
                port: None,
                command: None,
                storage_paths: None,
                workload_security_profile: Some("restricted".to_string()),
                is_primary: true,
            }],
            AppResources {
                app_id: app.id,
                cpu_limit: "1".to_string(),
                memory_limit: "1Gi".to_string(),
                app_data_size: "5Gi".to_string(),
                tls_data_size: "2Gi".to_string(),
            },
        ),
        None,
        "integration-test-api-pubkey".to_string(),
        "https://api.example.test".to_string(),
        None,
        None,
        None,
        false,
    );
    let mut tx = pool.begin().await.expect("begin pending deployment seed");
    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, status, spec_snapshot, image_digest, manifest_hash
         ) VALUES (
             $1, $2, $3, 'api', 'watching', $4, $5, 'pending-observation-manifest'
         )",
    )
    .bind(deployment_id)
    .bind(app.org_id)
    .bind(app.id)
    .bind(serde_json::json!({
        "image": image,
        "image_digest": format!("sha256:{}", "aa".repeat(32)),
        "log_encryption": null,
    }))
    .bind(format!("sha256:{}", "aa".repeat(32)))
    .execute(&mut *tx)
    .await
    .expect("insert watching deployment");
    insert_ready_job(&mut tx, deployment_id, deployment_id, &payload, false)
        .await
        .expect("insert pending observation job");
    tx.commit().await.expect("commit pending deployment seed");

    let path = format!("/internal/paas/orgs/{paas_org_id}/apps/{app_name}/desired-state");
    let operation_id = format!("stop-pending-{suffix}");
    let body = serde_json::json!({
        "desired_state": "stopped",
        "operation_id": operation_id,
    });
    let deferred = add_internal_headers(server.put(&path), "ignored-stop-pending-key")
        .json(&body)
        .await;
    deferred.assert_status(StatusCode::CONFLICT);
    assert_eq!(
        deferred.json::<Value>()["error"],
        "idempotency_request_in_progress"
    );
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 1);
    let recorded_state: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("load state after deferred stop");
    assert_eq!(recorded_state, "running");

    sqlx::query(
        "UPDATE deployments
            SET status = 'healthy'::deploy_status_enum, completed_at = clock_timestamp()
          WHERE id = $1",
    )
    .bind(deployment_id)
    .execute(&pool)
    .await
    .expect("complete watching deployment");
    sqlx::query("UPDATE deployment_apply_jobs SET state = 'completed' WHERE deployment_id = $1")
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("complete pending observation job");

    let stopped = add_internal_headers(server.put(&path), "ignored-stop-retry-key")
        .json(&body)
        .await;
    stopped.assert_status_ok();
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 0);
}

fn desired_statefulset(replicas: i32) -> Value {
    serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": "desired-state",
            "namespace": "desired-state-test",
            "uid": "22222222-2222-2222-2222-222222222222",
            "resourceVersion": "1",
            "annotations": {
                "enclava.dev/cap-provider-mutation-generation": "1",
                "retained": "true",
            },
        },
        "spec": {
            "replicas": replicas,
            "serviceName": "desired-state",
            "selector": {"matchLabels": {"app": "desired-state"}},
            "template": {
                "metadata": {"labels": {"app": "desired-state"}},
                "spec": {"containers": [{"name": "app", "image": "example.test/app:current"}]},
            },
            "volumeClaimTemplates": [{
                "metadata": {"name": "retained-data"},
                "spec": {"accessModes": ["ReadWriteOnce"]},
            }],
        },
        "status": {
            "currentReplicas": replicas,
            "readyReplicas": replicas,
            "updatedReplicas": replicas,
        },
    })
}

fn merge_json(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(target), Value::Object(patch)) => {
            for (key, value) in patch {
                merge_json(target.entry(key).or_insert(Value::Null), value);
            }
        }
        (target, patch) => *target = patch.clone(),
    }
}

fn desired_state_kube_response(status: StatusCode, body: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string().into_bytes()))
        .expect("fake Kubernetes response")
}

fn desired_state_kube_client(state: Arc<Mutex<Value>>) -> kube::Client {
    desired_state_kube_client_with_readiness(state, true)
}

/// `simulate_readiness=false` keeps `readyReplicas` at zero while the pod
/// exists — the password-mode locked-TEE shape the start gate must ride out.
fn desired_state_kube_client_with_readiness(
    state: Arc<Mutex<Value>>,
    simulate_readiness: bool,
) -> kube::Client {
    kube::Client::new(
        service_fn(move |request: Request<Body>| {
            let state = Arc::clone(&state);
            async move {
                let method = request.method().clone();
                if method == Method::GET {
                    let resource = state.lock().expect("fake state poisoned").clone();
                    if resource.is_null() {
                        return Ok::<_, io::Error>(desired_state_kube_response(
                            StatusCode::NOT_FOUND,
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404,
                            }),
                        ));
                    }
                    return Ok::<_, io::Error>(desired_state_kube_response(
                        StatusCode::OK,
                        resource,
                    ));
                }
                if method != Method::PATCH {
                    return Err(io::Error::other("unexpected fake Kubernetes request"));
                }
                let patch: Value = serde_json::from_slice(
                    &request
                        .into_body()
                        .collect()
                        .await
                        .map_err(io::Error::other)?
                        .to_bytes(),
                )
                .map_err(io::Error::other)?;
                let mut resource = state.lock().expect("fake state poisoned");
                if resource.is_null() {
                    return Ok(desired_state_kube_response(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Status",
                            "status": "Failure",
                            "reason": "NotFound",
                            "code": 404,
                        }),
                    ));
                }
                merge_json(&mut resource, &patch);
                let replicas = resource["spec"]["replicas"].as_i64().unwrap_or_default();
                resource["metadata"]["resourceVersion"] = Value::String(
                    (resource["metadata"]["resourceVersion"]
                        .as_str()
                        .unwrap_or("1")
                        .parse::<u64>()
                        .unwrap_or(1)
                        + 1)
                    .to_string(),
                );
                resource["status"] = serde_json::json!({
                    "currentReplicas": replicas,
                    "readyReplicas": if simulate_readiness { replicas } else { 0 },
                    "updatedReplicas": replicas,
                });
                Ok(desired_state_kube_response(
                    StatusCode::OK,
                    resource.clone(),
                ))
            }
        }),
        "default",
    )
}

#[tokio::test]
async fn paas_internal_stale_desired_state_replay_does_not_undo_newer_intent() {
    use enclava_engine::apply::engine::ApplyEngine;

    let (state, pool) = setup_paas_managed_test_state().await;
    let runtime = Arc::new(Mutex::new(desired_statefulset(1)));
    let engine = Arc::new(ApplyEngine::new(
        desired_state_kube_client(Arc::clone(&runtime)),
        Default::default(),
    ));
    let app = test_router(state).layer(Extension(engine));
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("stale-replay-{}", &suffix[..12]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;
    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("desired-state-stale-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "00".repeat(32),
    }))
    .await
    .assert_status(StatusCode::CREATED);
    sqlx::query("UPDATE apps SET status = 'stopped'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app stopped");

    let path = format!("/internal/paas/orgs/{paas_org_id}/apps/{app_name}/desired-state");
    let operation_id = format!("stop-before-resume-{suffix}");
    let stopped = add_internal_headers(server.put(&path), "ignored-header-key")
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": operation_id,
        }))
        .await;
    stopped.assert_status_ok();
    let stopped_body: Value = stopped.json();
    assert_eq!(stopped_body["runtime_state"], "stopped");
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 0);

    let running_operation_id = format!("resume-after-stop-{suffix}");
    let running = add_internal_headers(server.put(&path), "ignored-running-key")
        .json(&serde_json::json!({
            "desired_state": "running",
            "operation_id": running_operation_id,
        }))
        .await;
    running.assert_status_ok();
    assert_eq!(running.json::<Value>()["runtime_state"], "running");
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 1);

    let stale_replay = add_internal_headers(server.put(&path), "ignored-stale-replay-key")
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": operation_id,
        }))
        .await;
    stale_replay.assert_status_ok();
    assert_eq!(stale_replay.json::<Value>(), stopped_body);
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 1);
    let recorded_state: String =
        sqlx::query_scalar("SELECT status::text FROM apps WHERE name = $1")
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("load current desired state");
    assert_eq!(recorded_state, "running");
}

#[tokio::test]
async fn paas_internal_desired_state_contention_retries_with_the_same_operation_id() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let runtime = Arc::new(Mutex::new(desired_statefulset(0)));
    let engine = Arc::new(enclava_engine::apply::engine::ApplyEngine::new(
        desired_state_kube_client(Arc::clone(&runtime)),
        Default::default(),
    ));
    let server = axum_test::TestServer::builder()
        .http_transport()
        .build(test_router(state).layer(Extension(engine)));
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("contention-{}", &suffix[..12]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;
    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("desired-state-contention-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "00".repeat(32),
    }))
    .await
    .assert_status(StatusCode::CREATED);
    let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
        .bind(&app_name)
        .fetch_one(&pool)
        .await
        .expect("load app id");
    sqlx::query(
        "INSERT INTO app_mutation_leases (
             app_id, owner_token, operation_kind, operation_id, locked_until, reclaim_after
         ) VALUES (
             $1, $2, 'test_contention', $3,
             clock_timestamp() + interval '5 minutes',
             clock_timestamp() + interval '10 minutes'
         )",
    )
    .bind(app_id)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("hold durable app mutation lease");

    let path = format!("/internal/paas/orgs/{paas_org_id}/apps/{app_name}/desired-state");
    let operation_id = format!("retry-contention-{suffix}");
    let first = add_internal_headers(server.put(&path), "ignored-first-key")
        .json(&serde_json::json!({
            "desired_state": "running",
            "operation_id": operation_id,
        }))
        .await;
    first.assert_status(StatusCode::CONFLICT);
    let first_body: Value = first.json();
    assert_eq!(first_body["error"], "idempotency_request_in_progress");
    assert_eq!(first_body["idempotency_disposition"], "deferred");

    sqlx::query(
        "UPDATE app_mutation_leases
            SET owner_token = NULL,
                operation_kind = NULL,
                operation_id = NULL,
                locked_until = NULL,
                reclaim_after = NULL
          WHERE app_id = $1",
    )
    .bind(app_id)
    .execute(&pool)
    .await
    .expect("release test mutation lease");

    let retry = add_internal_headers(server.put(&path), "ignored-retry-key")
        .json(&serde_json::json!({
            "desired_state": "running",
            "operation_id": operation_id,
        }))
        .await;
    retry.assert_status_ok();
    assert_eq!(retry.json::<Value>()["runtime_state"], "running");
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 1);
}

#[tokio::test]
async fn paas_internal_desired_state_rechecks_failed_status_after_claim() {
    let (mut state, pool) = setup_paas_managed_test_state().await;
    let application_name = format!("desired-state-failed-race-{}", Uuid::new_v4());
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
    let options = database_url
        .parse::<sqlx::postgres::PgConnectOptions>()
        .expect("parse regression database URL")
        .application_name(&application_name);
    state.db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .expect("connect named desired-state pool");

    let runtime = Arc::new(Mutex::new(desired_statefulset(0)));
    let engine = Arc::new(enclava_engine::apply::engine::ApplyEngine::new(
        desired_state_kube_client(Arc::clone(&runtime)),
        Default::default(),
    ));
    let server = Arc::new(
        axum_test::TestServer::builder()
            .http_transport()
            .build(test_router(state).layer(Extension(engine))),
    );
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("failed-race-{}", &suffix[..12]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;
    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("desired-state-race-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "00".repeat(32),
    }))
    .await
    .assert_status(StatusCode::CREATED);
    sqlx::query("UPDATE apps SET status = 'stopped'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app stopped");

    let path = format!("/internal/paas/orgs/{paas_org_id}/apps/{app_name}/desired-state");
    let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
        .bind(&app_name)
        .fetch_one(&pool)
        .await
        .expect("load app id");
    let (high, low) = app_id.as_u64_pair();
    let mut opposite = pool.begin().await.expect("begin opposite mutation");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind((high ^ low) as i64)
        .execute(&mut *opposite)
        .await
        .expect("hold app mutation lane");

    let request_server = Arc::clone(&server);
    let request_path = path.clone();
    let operation_id = format!("failed-race-{suffix}");
    let request = tokio::spawn(async move {
        add_internal_headers(request_server.put(&request_path), "ignored-race-key")
            .json(&serde_json::json!({
                "desired_state": "running",
                "operation_id": operation_id,
            }))
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM pg_stat_activity
                      WHERE datname = current_database()
                        AND application_name = $1
                        AND wait_event_type = 'Lock'
                 )",
            )
            .bind(&application_name)
            .fetch_one(&pool)
            .await
            .expect("inspect desired-state lock state");
            if waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("desired-state request did not pause between lookup and mutation claim");

    sqlx::query("UPDATE apps SET status = 'failed'::app_status_enum WHERE id = $1")
        .bind(app_id)
        .execute(&mut *opposite)
        .await
        .expect("publish failed deployment state");
    opposite
        .commit()
        .await
        .expect("commit failed deployment state");

    let response = request.await.expect("join desired-state request");
    response.assert_status(StatusCode::CONFLICT);
    assert_eq!(
        response.json::<Value>()["error"],
        "failed applications require a successful redeployment before changing desired state"
    );
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 0);
    let recorded_state: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load recorded state");
    assert_eq!(recorded_state, "failed");
    let lease_released: bool =
        sqlx::query_scalar("SELECT owner_token IS NULL FROM app_mutation_leases WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("inspect desired-state mutation lease");
    assert!(lease_released);
}

/// Same fake as [`desired_state_kube_client`], but every PATCH parks until
/// the test releases it, so a desired-state request can be inspected while
/// its Kubernetes convergence is in flight.
fn desired_state_gated_patch_kube_client(
    state: Arc<Mutex<Value>>,
    patch_started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
) -> kube::Client {
    kube::Client::new(
        service_fn(move |request: Request<Body>| {
            let state = Arc::clone(&state);
            let patch_started = Arc::clone(&patch_started);
            let release = Arc::clone(&release);
            async move {
                let method = request.method().clone();
                if method == Method::GET {
                    let resource = state.lock().expect("fake state poisoned").clone();
                    return Ok::<_, io::Error>(desired_state_kube_response(
                        StatusCode::OK,
                        resource,
                    ));
                }
                assert_eq!(method, Method::PATCH, "unexpected fake Kubernetes request");
                let patch: Value = serde_json::from_slice(
                    &request
                        .into_body()
                        .collect()
                        .await
                        .map_err(io::Error::other)?
                        .to_bytes(),
                )
                .map_err(io::Error::other)?;
                // notify_one stores a permit, so the wakeup survives even if
                // the test task has not registered its Notified future yet.
                patch_started.notify_one();
                release.notified().await;
                let mut resource = state.lock().expect("fake state poisoned");
                merge_json(&mut resource, &patch);
                let replicas = resource["spec"]["replicas"].as_i64().unwrap_or_default();
                resource["metadata"]["resourceVersion"] = Value::String(
                    (resource["metadata"]["resourceVersion"]
                        .as_str()
                        .unwrap_or("1")
                        .parse::<u64>()
                        .unwrap_or(1)
                        + 1)
                    .to_string(),
                );
                resource["status"] = serde_json::json!({
                    "currentReplicas": replicas,
                    "readyReplicas": replicas,
                    "updatedReplicas": replicas,
                });
                Ok(desired_state_kube_response(
                    StatusCode::OK,
                    resource.clone(),
                ))
            }
        }),
        "default",
    )
}

#[tokio::test]
async fn paas_internal_desired_state_convergence_releases_the_deployment_lane() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let runtime = Arc::new(Mutex::new(desired_statefulset(1)));
    let patch_started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let engine = Arc::new(enclava_engine::apply::engine::ApplyEngine::new(
        desired_state_gated_patch_kube_client(
            Arc::clone(&runtime),
            Arc::clone(&patch_started),
            Arc::clone(&release),
        ),
        Default::default(),
    ));
    let server = Arc::new(
        axum_test::TestServer::builder()
            .http_transport()
            .build(test_router(state).layer(Extension(engine))),
    );
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("lane-release-{}", &suffix[..12]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;
    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("desired-state-lane-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "00".repeat(32),
    }))
    .await
    .assert_status(StatusCode::CREATED);
    sqlx::query("UPDATE apps SET status = 'running'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app running");
    let app_id: Uuid = sqlx::query_scalar("SELECT id FROM apps WHERE name = $1")
        .bind(&app_name)
        .fetch_one(&pool)
        .await
        .expect("load app id");

    let path = format!("/internal/paas/orgs/{paas_org_id}/apps/{app_name}/desired-state");
    let request_server = Arc::clone(&server);
    let request_path = path.clone();
    let stop_operation = format!("lane-release-{suffix}");
    let stop = tokio::spawn(async move {
        add_internal_headers(
            request_server.put(&request_path),
            "ignored-lane-release-key",
        )
        .json(&serde_json::json!({
            "desired_state": "stopped",
            "operation_id": stop_operation,
        }))
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), patch_started.notified())
        .await
        .expect("stop request never reached StatefulSet convergence");

    // While convergence is in flight the mutation lease must fence a second
    // stop with a fast busy conflict. claim() acquires the app deployment
    // lane before it can observe Busy, so a prompt 409 also proves the lane
    // advisory lock and the phase-one connection were released (#95).
    let second = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        add_internal_headers(Arc::clone(&server).put(&path), "ignored-second-stop-key")
            .json(&serde_json::json!({
                "desired_state": "stopped",
                "operation_id": format!("lane-release-second-{suffix}"),
            }))
            .await
    })
    .await
    .expect("second stop parked on the deployment lane during convergence");
    second.assert_status(StatusCode::CONFLICT);
    // The busy conflict is classified known-not-applied, so the idempotency
    // layer surfaces it as idempotency_request_in_progress to the caller.
    assert_eq!(
        second.json::<Value>()["error"],
        "idempotency_request_in_progress"
    );

    // A failure published while the lane is released (for example a worker
    // terminalizing an in-flight deployment) must not be overwritten by the
    // desired state's terminal publish.
    sqlx::query("UPDATE apps SET status = 'failed'::app_status_enum WHERE name = $1")
        .bind(&app_name)
        .execute(&pool)
        .await
        .expect("mark app failed during convergence");
    release.notify_one();
    let stopped = stop.await.expect("join stop request");
    stopped.assert_status(StatusCode::CONFLICT);
    assert_eq!(
        stopped.json::<Value>()["error"],
        "application authority changed"
    );
    assert_eq!(runtime.lock().unwrap()["spec"]["replicas"], 0);
    let recorded_state: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load recorded state");
    assert_eq!(recorded_state, "failed");
    // The publish was rejected before finish_in_tx, so the lease stays
    // owned through its reclaim quarantine instead of being released.
    let lease_released: bool =
        sqlx::query_scalar("SELECT owner_token IS NULL FROM app_mutation_leases WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("inspect desired-state mutation lease");
    assert!(!lease_released);
}

#[tokio::test]
async fn desired_state_replica_convergence_stops_resumes_and_retains_configuration() {
    use enclava_engine::apply::{
        cleanup::set_statefulset_desired_replicas, engine::ApplyEngine,
        generation::MutationGeneration,
    };

    let state = Arc::new(Mutex::new(desired_statefulset(1)));
    let engine = ApplyEngine::new(
        desired_state_kube_client(Arc::clone(&state)),
        Default::default(),
    );

    set_statefulset_desired_replicas(
        &engine,
        "desired-state-test",
        "desired-state",
        0,
        std::time::Duration::from_secs(1),
        MutationGeneration::new(2).unwrap(),
        true,
    )
    .await
    .expect("stop converges");
    {
        let stopped = state.lock().unwrap();
        assert_eq!(stopped["spec"]["replicas"], 0);
        assert_eq!(
            stopped["metadata"]["annotations"]["enclava.dev/cap-provider-mutation-generation"],
            "2"
        );
        assert_eq!(stopped["metadata"]["annotations"]["retained"], "true");
        assert_eq!(
            stopped["spec"]["volumeClaimTemplates"][0]["metadata"]["name"],
            "retained-data"
        );
    }

    set_statefulset_desired_replicas(
        &engine,
        "desired-state-test",
        "desired-state",
        0,
        std::time::Duration::from_secs(1),
        MutationGeneration::new(3).unwrap(),
        true,
    )
    .await
    .expect("no-op stop advances generation fence");
    assert_eq!(
        state.lock().unwrap()["metadata"]["annotations"]["enclava.dev/cap-provider-mutation-generation"],
        "3"
    );

    set_statefulset_desired_replicas(
        &engine,
        "desired-state-test",
        "desired-state",
        1,
        std::time::Duration::from_secs(1),
        MutationGeneration::new(4).unwrap(),
        true,
    )
    .await
    .expect("resume converges");
    assert_eq!(state.lock().unwrap()["status"]["readyReplicas"], 1);
}

#[tokio::test]
async fn desired_state_start_settles_while_a_password_tee_parks_locked() {
    // A password-mode start cannot wait for readiness: the restarted TEE
    // parks locked until the owner's unlock, which arrives after the start
    // op settles. With the pod up but never Ready, the unlocked gate
    // (require_ready=false) must settle and the readiness gate must keep
    // failing — the staging P8 start-after-stop deadlock (Dec 11).
    use enclava_engine::apply::{
        cleanup::set_statefulset_desired_replicas, engine::ApplyEngine,
        generation::MutationGeneration,
    };

    let state = Arc::new(Mutex::new(desired_statefulset(0)));
    let engine = ApplyEngine::new(
        desired_state_kube_client_with_readiness(Arc::clone(&state), false),
        Default::default(),
    );

    set_statefulset_desired_replicas(
        &engine,
        "desired-state-test",
        "desired-state",
        1,
        std::time::Duration::from_secs(1),
        MutationGeneration::new(2).unwrap(),
        false,
    )
    .await
    .expect("locked-TEE start settles once the pod exists");
    {
        let started = state.lock().unwrap();
        assert_eq!(started["spec"]["replicas"], 1);
        assert_eq!(started["status"]["readyReplicas"], 0);
    }

    let still_waiting = set_statefulset_desired_replicas(
        &engine,
        "desired-state-test",
        "desired-state",
        1,
        std::time::Duration::from_millis(20),
        MutationGeneration::new(2).unwrap(),
        true,
    )
    .await;
    let error = still_waiting.expect_err("readiness gate must keep waiting on the unlock");
    assert!(
        matches!(
            error,
            enclava_engine::apply::engine::ApplyError::CleanupStepFailed { .. }
        ),
        "unexpected gate error: {error:?}"
    );
}

#[tokio::test]
async fn paas_internal_deploy_reuses_signed_deploy_gate() {
    let (mut state, pool) = setup_paas_managed_test_state().await;
    state.require_customer_signed_policy_artifact = true;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("deploy-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("hosted-deploy-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "1111111111111111111111111111111111111111111111111111111111111111",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    sqlx::query(
        "UPDATE apps
            SET signer_identity_subject = $1,
                signer_identity_issuer = $2,
                signer_identity_set_at = now()
          WHERE name = $3",
    )
    .bind(github_signer_subject())
    .bind(github_signer_issuer())
    .bind(&app_name)
    .execute(&pool)
    .await
    .expect("set signer pins");

    let response = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/deploy"
        )),
        &format!("hosted-deploy-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({
        "image": "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }))
    .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("signed policy deployments require"),
        "unexpected response body: {body}"
    );
}

#[tokio::test]
async fn rejected_signed_deployments_leave_existing_and_candidate_container_rows_unchanged() {
    let (mut state, pool) = setup_test_state().await;
    let policy_signing_key = Arc::new(SigningKey::from_bytes(&[0x33; 32]));
    let policy_service = Router::new()
        .route("/agent-policy", post(test_agent_policy))
        .route("/sign", post(test_sign_policy))
        .with_state(TestPolicyService {
            signing_key: policy_signing_key.clone(),
            sign_refusals: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
    let policy_server = axum_test::TestServer::builder()
        .http_transport()
        .build(policy_service);
    state.signing_service = Some(
        enclava_api::signing_service::SigningServiceClient::new(
            policy_server
                .server_url("/")
                .expect("policy service URL")
                .to_string(),
            None,
        )
        .expect("policy signing service client"),
    );
    state
        .attestation
        .as_mut()
        .expect("test attestation config")
        .signing_service_pubkey_hex =
        Some(hex::encode(policy_signing_key.verifying_key().to_bytes()));
    let api_signing_pubkey = enclava_api::auth::jwt::public_key_base64(&state.signing_key);
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("signed-{}", &suffix[..12]);
    let (session_token, org_id) = signup_owner(&server, "signed-rollback").await;
    let image = "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
            "signer_identity_subject": github_signer_subject(),
            "signer_identity_issuer": github_signer_issuer(),
        }))
        .await
        .assert_status(StatusCode::CREATED);

    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("created signed deployment app");
    sqlx::query(
        "INSERT INTO app_containers (
            id, app_id, name, image_ref, image_digest, command, port,
            storage_paths, workload_security_profile, is_primary
         )
         VALUES ($1, $2, 'web', $3, $4, $5, 8080, $6, 'restricted', true)",
    )
    .bind(Uuid::new_v4())
    .bind(persisted_app.id)
    .bind("ghcr.io/acme/confidential-app:previous")
    .bind("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    .bind("[\"/usr/local/bin/previous\"]")
    .bind(vec!["/previous-state"])
    .execute(&pool)
    .await
    .expect("insert existing app container");

    let app_before = persisted_app_snapshot(&pool, org_id, &app_name)
        .await
        .expect("app before invalid deploys");
    let rows_before = app_deployment_rows_snapshot(&pool, persisted_app.id).await;
    let customer_key = SigningKey::from_bytes(&[0x44; 32]);
    let org_keyring_envelope = register_test_customer_authority(&pool, org_id, &customer_key).await;
    let mut base_descriptor =
        signed_deployment_descriptor(&persisted_app, image, &api_signing_pubkey);
    base_descriptor.expected_agent_policy_hash =
        Sha256::digest(TEST_AGENT_POLICY.as_bytes()).into();
    base_descriptor.expected_kbs_policy_hash = Sha256::digest(TEST_KBS_POLICY.as_bytes()).into();

    let mut invalid_signer = base_descriptor.clone();
    invalid_signer.signer_identity.subject =
        "https://github.com/attacker/repo/.github/workflows/build.yml@refs/heads/main".to_string();
    let mut invalid_app = base_descriptor.clone();
    invalid_app.app_id = Uuid::new_v4();
    let mut invalid_digest = base_descriptor;
    invalid_digest.image_digest =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();

    let mut invalid_policy = invalid_digest.clone();
    invalid_policy.image_digest = image
        .split_once('@')
        .expect("digest-pinned test image")
        .1
        .to_string();
    invalid_policy.expected_kbs_policy_hash = [0xee; 32];

    let mut invalid_cc_init = invalid_policy.clone();
    invalid_cc_init.expected_kbs_policy_hash = Sha256::digest(TEST_KBS_POLICY.as_bytes()).into();
    invalid_cc_init.expected_cc_init_data_hash = [0xdd; 32];

    for (expected_field, container_name, descriptor) in [
        ("signer_identity.subject", "web", invalid_signer),
        ("app_id", "worker", invalid_app),
        ("image_digest", "web", invalid_digest),
        ("expected_kbs_policy_hash", "web", invalid_policy),
        ("expected_cc_init_data_hash", "worker", invalid_cc_init),
    ] {
        let (customer_descriptor_blob, org_keyring_blob) =
            signed_test_artifact_blobs(descriptor, &customer_key, &org_keyring_envelope);
        let response = server
            .post(&format!("/apps/{app_name}/deploy"))
            .add_header("x-forwarded-for", "127.0.0.1")
            .authorization_bearer(&session_token)
            .json(&serde_json::json!({
                "image": image,
                "container_name": container_name,
                "customer_descriptor_blob": customer_descriptor_blob,
                "org_keyring_blob": org_keyring_blob,
            }))
            .await;

        response.assert_status(StatusCode::BAD_REQUEST);
        let body: Value = response.json();
        assert_eq!(
            body["error"], "signed_artifact_mismatch",
            "unexpected rejection for {expected_field}: {body}"
        );
        assert_eq!(
            persisted_app_snapshot(&pool, org_id, &app_name).await,
            Some(app_before.clone()),
            "invalid {expected_field} changed the app row"
        );
        assert_eq!(
            app_deployment_rows_snapshot(&pool, persisted_app.id).await,
            rows_before,
            "invalid {expected_field} changed container or deployment rows"
        );
    }
}

#[tokio::test]
async fn paas_internal_agent_policy_route_reaches_cap_policy_broker() {
    let (state, pool) = setup_paas_managed_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("policy-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("hosted-policy-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "signer_identity_subject": github_signer_subject(),
        "signer_identity_issuer": github_signer_issuer(),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let (
        cap_org_id,
        org_slug,
        cap_app_id,
        domain,
        tee_domain,
        namespace,
        service_account,
        identity_hash_hex,
    ): (
        Uuid,
        String,
        Uuid,
        String,
        Option<String>,
        String,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT o.id,
                o.cust_slug,
                a.id,
                a.domain,
                a.tee_domain,
                a.namespace,
                a.service_account,
                a.tenant_instance_identity_hash
           FROM apps a
           JOIN organizations o ON o.id = a.org_id
          WHERE a.name = $1",
    )
    .bind(&app_name)
    .fetch_one(&pool)
    .await
    .expect("app descriptor inputs");
    let identity_hash: [u8; 32] = hex::decode(identity_hash_hex)
        .expect("decode identity hash")
        .try_into()
        .expect("identity hash length");
    let descriptor = DeploymentDescriptor {
        pod_supplemental_groups: None,
        schema_version: "v1".to_string(),
        org_id: cap_org_id,
        org_slug,
        app_id: cap_app_id,
        app_name: app_name.clone(),
        deploy_id: Uuid::new_v4(),
        created_at: Utc::now(),
        nonce: [7; 32],
        app_domain: domain,
        tee_domain: tee_domain.expect("tee domain"),
        custom_domains: vec![],
        namespace: namespace.clone(),
        service_account,
        identity_hash,
        image_ref: "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        signer_identity: SignerIdentity {
            subject: github_signer_subject().to_string(),
            issuer: github_signer_issuer().to_string(),
        },
        oci_runtime_spec: OciRuntimeSpec {
            command: vec![],
            args: vec!["/usr/local/bin/app".to_string()],
            env: vec![EnvVar {
                name: "RUST_LOG".to_string(),
                value: "info".to_string(),
            }],
            ports: vec![Port {
                container_port: 8000,
                protocol: "TCP".to_string(),
            }],
            mounts: vec![],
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
        kbs_resource_path: format!("default/{namespace}-{app_name}-owner/seed-encrypted"),
        unlock_mode: "password".to_string(),
        policy_template_id: "enclava-kbs-policy-v1".to_string(),
        policy_template_sha256: [4; 32],
        platform_release_version: "cap-test".to_string(),
        expected_agent_policy_hash: [5; 32],
        expected_cc_init_data_hash: [6; 32],
        expected_kbs_policy_hash: [7; 32],
    };

    let response = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/agent-policy"
        )),
        &format!("hosted-agent-policy-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({ "descriptor": descriptor }))
    .await;

    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = response.json();
    assert_eq!(body["error"], "platform signing service is not configured");
}

#[tokio::test]
async fn paas_internal_generic_deployment_uses_synced_entitlement_and_signer_preconditions() {
    let (mut state, pool) = setup_paas_managed_test_state().await;
    state.require_customer_signed_policy_artifact = true;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("generic-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);
    let external_id = format!("deploy-{suffix}");

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("generic-org-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "Generic Deploy Org",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("generic-member-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "Generic Deploy User",
        "role": "owner",
        "active": true,
        "version": 1,
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("generic-entitlement-sync-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 1,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("generic-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let cap_org_id: Uuid = sqlx::query_scalar(
        "SELECT cap_id FROM paas_external_mappings WHERE resource_type = 'organization' AND paas_external_id = $1",
    )
    .bind(&paas_org_id)
    .fetch_one(&pool)
    .await
    .expect("cap org mapping");
    let app_before = persisted_app_snapshot(&pool, cap_org_id, &app_name)
        .await
        .expect("created app snapshot");
    let app_id = persisted_app_id(&pool, cap_org_id, &app_name)
        .await
        .expect("created app id");
    let rows_before = app_deployment_rows_snapshot(&pool, app_id).await;

    let mut deploy_body = generic_deployment_body(
        &external_id,
        &app_name,
        "github",
        "acme/confidential-app",
        "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main",
        "https://token.actions.githubusercontent.com",
    );
    deploy_body["app"]["egress_allowlist"] = serde_json::json!([
        { "host": "relay.enclava.me", "ports": [20000] }
    ]);

    let response = add_internal_actor_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/deployments")),
        &format!("generic-deploy-{suffix}"),
        &paas_user_id,
    )
    .json(&deploy_body)
    .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("signed policy deployments require"),
        "unexpected response body: {body}"
    );

    assert_eq!(
        persisted_app_snapshot(&pool, cap_org_id, &app_name).await,
        Some(app_before),
        "rejected first generic deployment must not pin app metadata"
    );
    assert_eq!(
        app_deployment_rows_snapshot(&pool, app_id).await,
        rows_before,
        "rejected first generic deployment must not add containers or deployments"
    );
}

#[tokio::test]
async fn app_logs_fail_closed_until_encrypted_streaming_exists() {
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("logs-{}", &suffix[..12]);
    let (session_token, _org_id) = signup_owner(&server, "logs-unavailable").await;

    let create = server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
            "signer_identity_subject": "repo:enclava/logs:ref:refs/heads/main",
            "signer_identity_issuer": "https://token.actions.githubusercontent.com"
        }))
        .await;
    create.assert_status(StatusCode::CREATED);

    let logs = server
        .get(&format!("/apps/{app_name}/logs"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    logs.assert_status(StatusCode::NOT_IMPLEMENTED);
    assert_eq!(logs.headers()["cache-control"], "no-store");
    let body: Value = logs.json();
    assert_eq!(body["error"], "encrypted_logs_required");
    assert_eq!(body["code"], "encrypted_logs_required");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("encrypted log streaming is required")
    );
    assert_eq!(body["status"], "creating");
}

#[tokio::test]
async fn paas_internal_app_logs_fail_closed_after_actor_validation() {
    let (state, _pool) = setup_paas_managed_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("logs-{}", &suffix[..16]);
    let app_name = format!("logs-{}", &suffix[..12]);

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}")),
        &format!("internal-logs-org-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": org_name,
        "display_name": "Internal Logs Org",
        "status": "active",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    add_internal_headers(
        server.put(&format!(
            "/internal/paas/orgs/{paas_org_id}/members/{paas_user_id}"
        )),
        &format!("internal-logs-member-{suffix}"),
    )
    .json(&serde_json::json!({
        "display_name": "Internal Logs User",
        "role": "owner",
        "active": true,
        "version": 1,
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.put(&format!("/internal/paas/orgs/{paas_org_id}/entitlements")),
        &format!("internal-logs-entitlement-{suffix}"),
    )
    .json(&serde_json::json!({
        "version": 1,
        "deploy_allowed": true,
        "block_reason": null,
        "limits": {
            "name": "starter",
            "max_apps": 2,
            "max_cpu": "2",
            "max_memory": "4Gi",
            "max_storage": "20Gi"
        }
    }))
    .await
    .assert_status_ok();

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("internal-logs-app-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let logs = add_internal_actor_headers(
        server.get(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/logs?tail_lines=1"
        )),
        &format!("internal-logs-get-{suffix}"),
        &paas_user_id,
    )
    .await;
    logs.assert_status(StatusCode::NOT_IMPLEMENTED);
    assert_eq!(logs.headers()["cache-control"], "no-store");
    assert_eq!(logs.headers()["pragma"], "no-cache");
    let body: Value = logs.json();
    assert_eq!(body["error"], "encrypted_logs_required");
    assert_eq!(body["code"], "encrypted_logs_required");
}

#[tokio::test]
async fn custom_domain_verified_challenge_cannot_replay_after_expiry() {
    // Expiry is absolute: a challenge past `expires_at` is refused even when
    // `verified_at` was already captured, and the live TXT lookup never runs
    // (this env has no DNS, so a 409 -- not a 502 -- proves the lookup was
    // skipped). No domain is attached and no DNS record is tracked.
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("domain-{}", &suffix[..12]);
    let domain = format!("stale-{}.example.com", &suffix[..12]);
    let (session_token, _org_id) = signup_owner(&server, "domain-replay").await;

    let create = server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await;
    create.assert_status(StatusCode::CREATED);
    let create_body: Value = create.json();
    let app_id = Uuid::parse_str(create_body["id"].as_str().expect("app id")).unwrap();

    sqlx::query(
        "INSERT INTO custom_domain_challenges (
             id, app_id, domain, challenge_token, expires_at, verified_at
         )
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(app_id)
    .bind(&domain)
    .bind("historically-valid-token")
    .bind(Utc::now() - Duration::hours(1))
    .bind(Utc::now() - Duration::hours(2))
    .execute(&pool)
    .await
    .expect("insert stale verified domain challenge");

    let verify = server
        .post(&format!("/apps/{app_name}/domains/{domain}/verify"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    verify.assert_status(StatusCode::CONFLICT);
    let body: Value = verify.json();
    assert_eq!(body["error"], "challenge has expired");

    let custom_domain: Option<String> =
        sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load app custom domain");
    assert_eq!(custom_domain, None);

    let tracked_dns: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM dns_records WHERE app_id = $1 AND hostname = $2")
            .bind(app_id)
            .bind(&domain)
            .fetch_optional(&pool)
            .await
            .expect("load tracked custom DNS row");
    assert_eq!(tracked_dns, None);
}

#[tokio::test]
async fn custom_domain_verified_challenge_rechecks_txt_within_window() {
    // Regression guard against re-introducing a verified-skip: a challenge that
    // already holds `verified_at` but is still within its window MUST re-run the
    // live TXT lookup -- it may not skip straight to applying the domain. The
    // test domain has no TXT record, so the lookup either finds nothing (412)
    // or, with no working resolver, fails (502) -- never a 200 skip-to-apply --
    // and no domain is attached.
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("recheck-{}", &suffix[..12]);
    let domain = format!("recheck-{}.example.com", &suffix[..12]);
    let (session_token, _org_id) = signup_owner(&server, "domain-recheck").await;

    let create = server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await;
    create.assert_status(StatusCode::CREATED);
    let create_body: Value = create.json();
    let app_id = Uuid::parse_str(create_body["id"].as_str().expect("app id")).unwrap();

    // Postgres `timestamptz` stores microsecond precision; truncate the planted
    // value so the round-trip through the DB compares exactly.
    let planted_verified_at = chrono::DateTime::from_timestamp_micros(
        (Utc::now() - Duration::hours(1)).timestamp_micros(),
    )
    .unwrap();
    sqlx::query(
        "INSERT INTO custom_domain_challenges (
             id, app_id, domain, challenge_token, expires_at, verified_at
         )
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(app_id)
    .bind(&domain)
    .bind("historically-valid-token")
    .bind(Utc::now() + Duration::hours(1))
    .bind(planted_verified_at)
    .execute(&pool)
    .await
    .expect("insert verified in-window domain challenge");

    let verify = server
        .post(&format!("/apps/{app_name}/domains/{domain}/verify"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    // The live TXT lookup ran and did not find the token -- proof that a
    // captured `verified_at` did not bypass it. A resolver that answers
    // NXDOMAIN gives 412; an environment with no resolver gives 502.
    let status = verify.status_code();
    assert!(
        status == StatusCode::PRECONDITION_FAILED || status == StatusCode::BAD_GATEWAY,
        "expected 412 or 502 from the live TXT recheck, got {status}"
    );

    // No apply, no re-persist: the domain is not attached and the proof stands
    // unchanged.
    let custom_domain: Option<String> =
        sqlx::query_scalar("SELECT custom_domain FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(&pool)
            .await
            .expect("load app custom domain");
    assert_eq!(custom_domain, None);

    let verified_at: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        "SELECT verified_at FROM custom_domain_challenges WHERE app_id = $1 AND domain = $2",
    )
    .bind(app_id)
    .bind(&domain)
    .fetch_one(&pool)
    .await
    .expect("load verified_at");
    assert_eq!(verified_at, Some(planted_verified_at));
}

#[tokio::test]
async fn generic_github_deployment_validates_and_reaches_strict_deploy_gate() {
    let (mut state, pool) = setup_test_state().await;
    state.require_customer_signed_policy_artifact = true;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("github-{}", &suffix[..12]);
    let external_id = format!("deploy-{suffix}");
    let (session_token, org_id) = signup_owner(&server, "generic-github").await;

    let response = server
        .post("/deployments")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&generic_deployment_body(
            &external_id,
            &app_name,
            "github",
            "acme/confidential-app",
            "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main",
            "https://token.actions.githubusercontent.com",
        ))
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("signed policy deployments require"),
        "unexpected response body: {body}"
    );
    assert_eq!(persisted_app_snapshot(&pool, org_id, &app_name).await, None);
}

#[tokio::test]
async fn generic_gitlab_deployment_validates_and_reaches_strict_deploy_gate() {
    let (mut state, pool) = setup_test_state().await;
    state.require_customer_signed_policy_artifact = true;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("gitlab-{}", &suffix[..12]);
    let external_id = format!("deploy-{suffix}");
    let (session_token, org_id) = signup_owner(&server, "generic-gitlab").await;

    let response = server
        .post("/deployments")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&generic_deployment_body(
            &external_id,
            &app_name,
            "gitlab",
            "acme/platform/confidential-app",
            "registry.gitlab.com/acme/platform/confidential-app/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://gitlab.com/acme/platform/confidential-app/-/blob/main/.gitlab-ci.yml@refs/heads/main",
            "https://gitlab.com",
        ))
        .await;

    response.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("signed policy deployments require"),
        "unexpected response body: {body}"
    );
    assert_eq!(persisted_app_snapshot(&pool, org_id, &app_name).await, None);
}

#[tokio::test]
async fn generic_deployment_external_id_is_idempotent_and_conflict_checked() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("idem-{}", &suffix[..12]);
    let external_id = format!("deploy-{suffix}");
    let (session_token, org_id) = signup_owner(&server, "generic-idem").await;
    let app_id = Uuid::new_v4();
    let deployment_id = Uuid::new_v4();
    let image = "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let subject =
        "https://github.com/acme/confidential-app/.github/workflows/build.yml@refs/heads/main";
    let issuer = "https://token.actions.githubusercontent.com";

    sqlx::query(
        "INSERT INTO apps (
            id, org_id, name, namespace, instance_id, tenant_id, service_account,
            bootstrap_owner_pubkey_hash, tenant_instance_identity_hash, unlock_mode,
            domain, tee_domain, signer_identity_subject, signer_identity_issuer,
            signer_identity_set_at, source_provider, source_repository
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'auto'::unlock_enum, $10, $11, $12, $13, now(), $14, $15)",
    )
    .bind(app_id)
    .bind(org_id)
    .bind(&app_name)
    .bind(format!("cap-{app_name}"))
    .bind(format!("tenant-{}", &suffix[..12]))
    .bind("test")
    .bind(format!("cap-{app_name}-sa"))
    .bind("11".repeat(32))
    .bind("22".repeat(32))
    .bind(format!("{app_name}.enclava.dev"))
    .bind(format!("{app_name}.tee.enclava.dev"))
    .bind(subject)
    .bind(issuer)
    .bind("github")
    .bind("acme/confidential-app")
    .execute(&pool)
    .await
    .expect("insert idempotency app");

    let accepted_app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_one(&pool)
        .await
        .expect("load idempotency app snapshot");
    let payload = DeploymentApplyJobPayload::new(
        accepted_app,
        DeploymentApplySnapshot::new(
            vec![AppContainer {
                id: Uuid::new_v4(),
                app_id,
                name: "app".to_string(),
                image_ref: image.to_string(),
                image_digest: Some(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_string(),
                ),
                port: None,
                command: None,
                storage_paths: None,
                workload_security_profile: Some("restricted".to_string()),
                is_primary: true,
            }],
            AppResources {
                app_id,
                cpu_limit: "1".to_string(),
                memory_limit: "1Gi".to_string(),
                app_data_size: "5Gi".to_string(),
                tls_data_size: "2Gi".to_string(),
            },
        ),
        None,
        "integration-test-api-pubkey".to_string(),
        "https://api.example.test".to_string(),
        None,
        None,
        None,
        false,
    );
    let mut deployment_tx = pool.begin().await.expect("begin idempotency deployment");
    sqlx::query(
        "INSERT INTO deployments (
            id, org_id, app_id, trigger, status, spec_snapshot, image_digest,
            cosign_verified, external_id, source_provider, source_repository
         )
         VALUES ($1, $2, $3, 'api'::trigger_enum, 'pending'::deploy_status_enum, $4, $5, true, $6, $7, $8)",
    )
    .bind(deployment_id)
    .bind(org_id)
    .bind(app_id)
    .bind(serde_json::json!({
        "app_name": app_name,
        "namespace": format!("cap-{app_name}"),
        "instance_id": format!("tenant-{}", &suffix[..12]),
        "image": image,
        "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "container_name": "app",
        "resources": null,
        "external_id": external_id,
        "source_provider": "github",
        "source_repository": "acme/confidential-app",
    }))
    .bind("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    .bind(&external_id)
    .bind("github")
    .bind("acme/confidential-app")
    .execute(&mut *deployment_tx)
    .await
    .expect("insert idempotency deployment");
    insert_setup_job(
        &mut deployment_tx,
        deployment_id,
        deployment_id,
        &payload,
        false,
        None,
    )
    .await
    .expect("insert idempotency deployment durable job");
    deployment_tx
        .commit()
        .await
        .expect("commit idempotency deployment and durable job");

    let retry = server
        .post("/deployments")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&generic_deployment_body(
            &external_id,
            &app_name,
            "github",
            "acme/confidential-app",
            image,
            subject,
            issuer,
        ))
        .await;
    retry.assert_status_ok();
    let retry_body: Value = retry.json();
    let expected_deployment_id = deployment_id.to_string();
    assert_eq!(
        retry_body["deployment_id"].as_str(),
        Some(expected_deployment_id.as_str())
    );
    assert_eq!(retry_body["status"], "pending");
    assert_eq!(retry_body["app_status"], "creating");

    let conflict = server
        .post("/deployments")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&generic_deployment_body(
            &external_id,
            "different-app",
            "github",
            "acme/confidential-app",
            image,
            subject,
            issuer,
        ))
        .await;
    conflict.assert_status(StatusCode::CONFLICT);
    let conflict_body: Value = conflict.json();
    assert_eq!(
        conflict_body["error"].as_str(),
        Some("external_id already exists with different app.name")
    );

    let mut incomplete_tx = pool
        .begin()
        .await
        .expect("begin incomplete setup transition");
    sqlx::query(
        "UPDATE deployments
            SET status = 'failed'::deploy_status_enum,
                spec_snapshot = jsonb_set(spec_snapshot, '{setup_state}', '\"cleanup_pending\"'::jsonb, true),
                error_message = 'deployment DNS setup failed'
          WHERE id = $1",
    )
    .bind(deployment_id)
    .execute(&mut *incomplete_tx)
    .await
    .expect("mark deployment setup incomplete");
    sqlx::query(
        "UPDATE deployment_apply_jobs
            SET state = 'failed', next_attempt_at = clock_timestamp()
          WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .execute(&mut *incomplete_tx)
    .await
    .expect("terminalize incomplete setup job");
    incomplete_tx
        .commit()
        .await
        .expect("commit incomplete setup transition");

    let incomplete_retry = server
        .post("/deployments")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&generic_deployment_body(
            &external_id,
            &app_name,
            "github",
            "acme/confidential-app",
            image,
            subject,
            issuer,
        ))
        .await;
    incomplete_retry.assert_status(StatusCode::CONFLICT);
    let incomplete_body: Value = incomplete_retry.json();
    assert_eq!(
        incomplete_body["error"].as_str(),
        Some("external_id belongs to a deployment whose setup did not complete")
    );
}

#[tokio::test]
async fn api_key_creation_cannot_escalate_scopes_end_to_end() {
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();

    let signup = server
        .post("/auth/signup")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": format!("api-key-owner-{suffix}@example.test"),
            "password": "correct horse battery staple",
            "display_name": format!("Owner {suffix}"),
        }))
        .await;
    signup.assert_status(StatusCode::CREATED);
    let auth: Value = signup.json();
    let session_token = auth["token"].as_str().expect("session token");

    let limited_key = server
        .post("/auth/api-keys")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(session_token)
        .json(&serde_json::json!({
            "name": "read-admin",
            "scopes": ["org:admin", "apps:read"],
        }))
        .await;
    limited_key.assert_status(StatusCode::CREATED);
    let limited_key_body: Value = limited_key.json();
    let raw_limited_key = limited_key_body["raw_key"].as_str().expect("raw API key");

    let escalation = server
        .post("/auth/api-keys")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(raw_limited_key)
        .json(&serde_json::json!({
            "name": "write-key",
            "scopes": ["apps:write"],
        }))
        .await;
    escalation.assert_status(StatusCode::FORBIDDEN);

    let same_scope = server
        .post("/auth/api-keys")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(raw_limited_key)
        .json(&serde_json::json!({
            "name": "read-child",
            "scopes": ["apps:read"],
        }))
        .await;
    same_scope.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn signer_rotation_token_rotates_signer_end_to_end() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();

    let signup = server
        .post("/auth/signup")
        .add_header("x-forwarded-for", "127.0.0.1")
        .json(&serde_json::json!({
            "provider": "email",
            "email": format!("signer-owner-{suffix}@example.test"),
            "password": "correct horse battery staple",
            "display_name": format!("Signer {suffix}"),
        }))
        .await;
    signup.assert_status(StatusCode::CREATED);
    let auth: Value = signup.json();
    let session_token = auth["token"].as_str().expect("session token");
    let org_id = Uuid::parse_str(auth["org_id"].as_str().expect("org id")).expect("uuid org id");

    let app_id = Uuid::new_v4();
    let app_name = format!("signer-{suffix}");
    let previous_subject = format!("repo:enclava/{suffix}:ref:refs/heads/main");
    let previous_issuer = "https://token.actions.githubusercontent.com";
    sqlx::query(
        "INSERT INTO apps (
            id, org_id, name, namespace, instance_id, tenant_id, service_account,
            bootstrap_owner_pubkey_hash, tenant_instance_identity_hash, unlock_mode,
            domain, tee_domain, signer_identity_subject, signer_identity_issuer, signer_identity_set_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::unlock_enum, $11, $12, $13, $14, now())",
    )
    .bind(app_id)
    .bind(org_id)
    .bind(&app_name)
    .bind(format!("cap-test-{suffix}"))
    .bind(format!("tenant-{suffix}"))
    .bind(format!("tenant-{suffix}"))
    .bind(format!("sa-{suffix}"))
    .bind("bootstrap-hash")
    .bind("identity-hash")
    .bind("password")
    .bind(format!("{app_name}.enclava.dev"))
    .bind(format!("{app_name}.tee.enclava.dev"))
    .bind(&previous_subject)
    .bind(previous_issuer)
    .execute(&pool)
    .await
    .expect("insert signer app");

    let new_subject = format!("repo:enclava/{suffix}:ref:refs/heads/release");
    let issued = server
        .post(&format!("/apps/{app_name}/signer/rotation-token"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(session_token)
        .json(&serde_json::json!({
            "subject": new_subject,
            "issuer": previous_issuer,
        }))
        .await;
    issued.assert_status_ok();
    let issued_body: Value = issued.json();
    let confirmation_token = issued_body["token"]
        .as_str()
        .expect("signer rotation token");

    let invalid_rotation = server
        .patch(&format!("/apps/{app_name}/signer"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(session_token)
        .json(&serde_json::json!({
            "subject": new_subject,
            "issuer": previous_issuer,
            "email_confirmation_token": "tok-123",
        }))
        .await;
    invalid_rotation.assert_status(StatusCode::FORBIDDEN);

    let rotation = server
        .patch(&format!("/apps/{app_name}/signer"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(session_token)
        .json(&serde_json::json!({
            "subject": new_subject,
            "issuer": previous_issuer,
            "email_confirmation_token": confirmation_token,
        }))
        .await;
    rotation.assert_status_ok();
    let rotated: Value = rotation.json();
    assert_eq!(
        rotated["signer_identity_subject"].as_str(),
        Some(new_subject.as_str())
    );
    assert_eq!(
        rotated["signer_identity_issuer"].as_str(),
        Some(previous_issuer)
    );
}

#[tokio::test]
async fn existing_app_storage_resize_is_refused_before_persistence() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("resize-{}", &suffix[..12]);
    let (session_token, org_id) = signup_owner(&server, "storage-resize").await;
    let image = "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);

    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("created app");

    // Seed a rendered workload: a healthy deployment with a recorded manifest
    // hash marks the app as having applied volumeClaimTemplates.
    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, status, spec_snapshot, image_digest, manifest_hash
         ) VALUES (
             $1, $2, $3, 'api', 'healthy', '{}'::jsonb, $4, 'seeded-manifest-hash'
         )",
    )
    .bind(Uuid::new_v4())
    .bind(org_id)
    .bind(persisted_app.id)
    .bind("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    .execute(&pool)
    .await
    .expect("seed rendered deployment");

    for resources in [
        serde_json::json!({ "tls_storage": "4Gi" }),
        serde_json::json!({ "storage": "6Gi" }),
    ] {
        let response = server
            .post(&format!("/apps/{app_name}/deploy"))
            .add_header("x-forwarded-for", "127.0.0.1")
            .authorization_bearer(&session_token)
            .json(&serde_json::json!({ "image": image, "resources": resources }))
            .await;
        response.assert_status(StatusCode::CONFLICT);
        let body: Value = response.json();
        assert_eq!(
            body["reason"], "storage_resize_unsupported",
            "expected storage_resize_unsupported for {resources}: {body}"
        );
    }

    // A rendered standard-shape app may hold Argon2id-keyslot volumes that
    // the small shape's enclava-init cannot open: lowering its memory limit
    // below the standard request is refused before anything is written.
    let downsize = server
        .post(&format!("/apps/{app_name}/deploy"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({ "image": image, "resources": { "memory": "256Mi" } }))
        .await;
    downsize.assert_status(StatusCode::CONFLICT);
    let downsize_body: Value = downsize.json();
    assert_eq!(
        downsize_body["reason"], "small_shape_downsize_unsupported",
        "expected small_shape_downsize_unsupported: {downsize_body}"
    );

    // The shape is read from the app's first rendered deployment, where its
    // volumes were formatted, not from the resource row or from later
    // deployments: neither an unapplied candidate that raised the row nor a
    // later standard deployment (upsize, then rollback) makes a small-born
    // app's own limit a downsize.
    let small_app_name = format!("small-{}", &suffix[..12]);
    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": small_app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);
    let small_app_id: Uuid =
        sqlx::query_scalar("SELECT id FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&small_app_name)
            .fetch_one(&pool)
            .await
            .expect("small app");
    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, status, spec_snapshot, image_digest, manifest_hash
         ) VALUES (
             $1, $2, $3, 'api', 'healthy',
             '{\"resolved_resources\": {\"memory\": \"256Mi\"}}'::jsonb, $4, 'seeded-small-hash'
         )",
    )
    .bind(Uuid::new_v4())
    .bind(org_id)
    .bind(small_app_id)
    .bind("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    .execute(&pool)
    .await
    .expect("seed rendered small deployment");
    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, status, spec_snapshot, image_digest, manifest_hash,
             created_at
         ) VALUES (
             $1, $2, $3, 'api', 'healthy',
             '{\"resolved_resources\": {\"memory\": \"1Gi\"}}'::jsonb, $4, 'seeded-upsize-hash',
             now() + interval '1 second'
         )",
    )
    .bind(Uuid::new_v4())
    .bind(org_id)
    .bind(small_app_id)
    .bind("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    .execute(&pool)
    .await
    .expect("seed a later standard deployment");
    sqlx::query("UPDATE app_resources SET memory_limit = '1Gi' WHERE app_id = $1")
        .bind(small_app_id)
        .execute(&pool)
        .await
        .expect("leave an unapplied standard candidate in the resource row");
    let small_redeploy = server
        .post(&format!("/apps/{small_app_name}/deploy"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({ "image": image, "resources": { "memory": "256Mi" } }))
        .await;
    let small_redeploy_body: Value = small_redeploy.json();
    assert_ne!(
        small_redeploy_body["reason"], "small_shape_downsize_unsupported",
        "a small app's own limit was refused as a downsize: {small_redeploy_body}"
    );

    // Numerically equal quantities are not resizes and must pass the guard.
    let same_size = server
        .post(&format!("/apps/{app_name}/deploy"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "image": image,
            "resources": { "tls_storage": "2048Mi" },
        }))
        .await;
    let same_size_body: Value = same_size.json();
    assert_ne!(
        same_size_body["reason"], "storage_resize_unsupported",
        "equal TLS quantity was refused as a resize: {same_size_body}"
    );

    // An app without a rendered workload can still set its initial sizes.
    let fresh_app_name = format!("fresh-{}", &suffix[..12]);
    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": fresh_app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);
    let first_deploy = server
        .post(&format!("/apps/{fresh_app_name}/deploy"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "image": image,
            "resources": { "storage": "6Gi", "tls_storage": "4Gi" },
        }))
        .await;
    let first_deploy_body: Value = first_deploy.json();
    assert_ne!(
        first_deploy_body["reason"], "storage_resize_unsupported",
        "initial size selection was refused as a resize: {first_deploy_body}"
    );
}

// --- #90 owner-facing deployment lifecycle diagnostics ---

#[allow(clippy::too_many_arguments)]
async fn seed_diagnostics_fixture(
    pool: &sqlx::PgPool,
    org_id: Uuid,
    app_id: Uuid,
    deployment_id: Uuid,
    deployment_status: &str,
    job_state: &str,
    job_lock_token: Option<Uuid>,
    next_attempt_at: Option<chrono::DateTime<chrono::Utc>>,
    attempts: i32,
) {
    // The schema requires a non-terminal deployment to carry its durable
    // apply job atomically (require_nonterminal_deployment_apply_job), so
    // both rows are seeded in one transaction.
    let mut tx = pool.begin().await.expect("begin diagnostics fixture tx");

    sqlx::query(
        "INSERT INTO deployments (
             id, org_id, app_id, trigger, status, spec_snapshot,
             image_digest, cosign_verified
         ) VALUES (
             $1, $2, $3, 'api', $5::deploy_status_enum, $4,
             'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', true
         )",
    )
    .bind(deployment_id)
    .bind(org_id)
    .bind(app_id)
    .bind(serde_json::json!({"setup_state": "applied"}))
    .bind(deployment_status)
    .execute(&mut *tx)
    .await
    .expect("seed deployment row");

    sqlx::query(
        "INSERT INTO deployment_apply_jobs (
             deployment_id, app_id, org_id, source_deployment_id,
             payload_version, payload, payload_sha256,
             cleanup_app_on_setup_failure, signed_required,
             state, lock_token, locked_until, attempts, next_attempt_at
         ) VALUES (
             $1, $2, $3, $1,
             1, $4, $5,
             false, false,
             $6, $7, $8, $9, $10
         )",
    )
    .bind(deployment_id)
    .bind(app_id)
    .bind(org_id)
    .bind(serde_json::json!({"version": 1, "log_encryption": null}))
    .bind(vec![0u8; 32])
    .bind(job_state)
    .bind(job_lock_token)
    .bind(job_lock_token.map(|_| chrono::Utc::now() + chrono::Duration::minutes(5)))
    .bind(attempts)
    .bind(next_attempt_at.unwrap_or_else(chrono::Utc::now))
    .execute(&mut *tx)
    .await
    .expect("seed apply job row");
    tx.commit().await.expect("commit diagnostics fixture");
}

#[tokio::test]
async fn deployment_diagnostics_projects_live_apply_job_over_http() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("diag-{}", &suffix[..12]);
    let (session_token, org_id) = signup_owner(&server, "diag").await;

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);

    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("created diagnostics app");

    // A worker holds the job lease and is mid-apply (schema: `running`
    // requires a live lock token): the owner must see progressing, not a
    // bare `deploying`.
    let deployment_id = Uuid::new_v4();
    seed_diagnostics_fixture(
        &pool,
        org_id,
        persisted_app.id,
        deployment_id,
        "applying",
        "running",
        Some(Uuid::new_v4()),
        None,
        3,
    )
    .await;

    let response = server
        .get(&format!("/apps/{app_name}/deployment/diagnostics"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    response.assert_status(StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["phase"], "applying", "diagnostics body: {body}");
    assert_eq!(body["condition"], "progressing", "diagnostics body: {body}");
    assert_eq!(
        body["attempts"], 3,
        "attempts must decode from int4: {body}"
    );
    assert_eq!(body["deployment_id"], deployment_id.to_string());

    // The additive status block carries the same projection.
    let status = server
        .get(&format!("/apps/{app_name}/status"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    status.assert_status(StatusCode::OK);
    let status_body: Value = status.json();
    assert_eq!(
        status_body["deployment"]["phase"], "applying",
        "status deployment block: {status_body}"
    );
    assert_eq!(status_body["deployment"]["attempts"], 3);

    // Lease-expired retry: worker gone, dispatcher rescheduled the job.
    let retry_deployment_id = Uuid::new_v4();
    // ... but only one deployment per app is active; supersede by updating rows.
    sqlx::query("UPDATE deployments SET status = 'failed'::deploy_status_enum WHERE id = $1")
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("terminalize first deployment");
    sqlx::query("DELETE FROM deployment_apply_jobs WHERE deployment_id = $1")
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("remove first job");

    seed_diagnostics_fixture(
        &pool,
        org_id,
        persisted_app.id,
        retry_deployment_id,
        "applying",
        "pending",
        None,
        Some(chrono::Utc::now() + chrono::Duration::seconds(30)),
        7,
    )
    .await;

    let retry_response = server
        .get(&format!("/apps/{app_name}/deployment/diagnostics"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    retry_response.assert_status(StatusCode::OK);
    let retry_body: Value = retry_response.json();
    assert_eq!(retry_body["phase"], "applying");
    assert_eq!(retry_body["condition"], "waiting_external");
    assert_eq!(
        retry_body["reason"],
        Value::Null,
        "deliberate dispatch pacing carries no fault reason: {retry_body}"
    );
    assert_eq!(retry_body["attempts"], 7);
    assert!(retry_body["next_retry_at"].is_string());
}

#[tokio::test]
async fn deployment_diagnostics_no_deployment_app_is_unknown_not_500() {
    let (state, _pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("diagnd-{}", &suffix[..12]);
    let (session_token, _org_id) = signup_owner(&server, "diagnd").await;

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);

    // Fresh app, no deployment rows at all: the endpoint must degrade to
    // unknown with a null deployment id, never a 500.
    let response = server
        .get(&format!("/apps/{app_name}/deployment/diagnostics"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    response.assert_status(StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["phase"], "unknown", "no-deployment body: {body}");
    assert_eq!(body["deployment_id"], Value::Null);
    assert_eq!(body["reason"], "no_apply_job_recorded");
    assert_eq!(body["attempts"], 0);
}

#[tokio::test]
async fn deployment_diagnostics_terminal_rollout_failure_is_failed_not_healthy() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("diagrf-{}", &suffix[..12]);
    let (session_token, org_id) = signup_owner(&server, "diagrf").await;

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);

    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("created diagnostics app");

    // Terminal rollout-failure publish shape: job `completed` with the
    // error code cleared, deployment `failed`.
    let deployment_id = Uuid::new_v4();
    seed_diagnostics_fixture(
        &pool,
        org_id,
        persisted_app.id,
        deployment_id,
        "failed",
        "completed",
        None,
        None,
        3,
    )
    .await;

    let response = server
        .get(&format!("/apps/{app_name}/deployment/diagnostics"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    response.assert_status(StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["phase"], "failed", "rollout-failure body: {body}");
    assert_eq!(body["condition"], "terminal");
    assert_eq!(body["reason"], "deployment_rollout_failed");
}

#[tokio::test]
async fn deployment_diagnostics_watch_slice_gap_is_watching_not_queued() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("diagws-{}", &suffix[..12]);
    let (session_token, org_id) = signup_owner(&server, "diagws").await;

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);

    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("created diagnostics app");

    // Between 90s observation slices: job released to `pending` with a 30s
    // retry, deployment stays `watching`.
    let deployment_id = Uuid::new_v4();
    seed_diagnostics_fixture(
        &pool,
        org_id,
        persisted_app.id,
        deployment_id,
        "watching",
        "pending",
        None,
        Some(chrono::Utc::now() + chrono::Duration::seconds(25)),
        5,
    )
    .await;
    sqlx::query("UPDATE deployments SET observing_since = clock_timestamp() - interval '3 minutes' WHERE id = $1")
        .bind(deployment_id)
        .execute(&pool)
        .await
        .expect("anchor watch observation");

    let response = server
        .get(&format!("/apps/{app_name}/deployment/diagnostics"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    response.assert_status(StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["phase"], "watching", "watch-slice body: {body}");
    assert_eq!(body["condition"], "waiting_external");
    assert_eq!(body["reason"], Value::Null);
    assert!(body["next_retry_at"].is_string());
    assert!(body["observing_since"].is_string());
}

#[tokio::test]
async fn deployment_diagnostics_reports_foreign_lease_blocker() {
    let (state, pool) = setup_test_state().await;
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let app_name = format!("diagblk-{}", &suffix[..12]);
    let (session_token, org_id) = signup_owner(&server, "diagblk").await;

    server
        .post("/apps")
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .json(&serde_json::json!({
            "name": app_name,
            "unlock_mode": "password",
            "bootstrap_pubkey_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        }))
        .await
        .assert_status(StatusCode::CREATED);

    let persisted_app: enclava_api::models::App =
        sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
            .bind(org_id)
            .bind(&app_name)
            .fetch_one(&pool)
            .await
            .expect("created diagnostics app");

    let deployment_id = Uuid::new_v4();
    seed_diagnostics_fixture(
        &pool,
        org_id,
        persisted_app.id,
        deployment_id,
        "applying",
        "pending",
        None,
        None,
        2,
    )
    .await;

    // A foreign operation (e.g. an in-flight destroy) owns the app mutation
    // lease: the owner must see who is blocking and until when.
    sqlx::query(
        "INSERT INTO app_mutation_leases (app_id) VALUES ($1)
         ON CONFLICT (app_id) DO UPDATE
            SET generation = app_mutation_leases.generation + 1,
                owner_token = $2,
                operation_kind = 'app_delete',
                operation_id = $3,
                locked_until = $4,
                reclaim_after = $5",
    )
    .bind(persisted_app.id)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(chrono::Utc::now() + chrono::Duration::minutes(2))
    .bind(chrono::Utc::now() + chrono::Duration::minutes(3))
    .execute(&pool)
    .await
    .expect("seed foreign mutation lease");

    let response = server
        .get(&format!("/apps/{app_name}/deployment/diagnostics"))
        .add_header("x-forwarded-for", "127.0.0.1")
        .authorization_bearer(&session_token)
        .await;
    response.assert_status(StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["phase"], "applying");
    assert_eq!(body["condition"], "blocked_by_operation");
    assert_eq!(
        body["reason"], "mutation_lease_held_by_operation",
        "blocked diagnostics body: {body}"
    );
    assert_eq!(body["blocking_operation"], "app_delete");
    assert!(body["blocked_until"].is_string());
}

#[tokio::test]
async fn agent_policy_broker_relays_the_capability_and_discovered_groups_both_ways() {
    // Contract v1 (policy-templates#23): the CLI-facing /agent-policy
    // broker relays supports_pod_supplemental_groups to the signing service
    // and pod_supplemental_groups back to the caller; without the capability
    // the flag is NOT sent (legacy bytes) and the service's typed
    // guest-pull error maps to a structured 4xx carrying the missing
    // groups — never a 502.
    let (mut state, pool) = setup_paas_managed_test_state().await;
    let recorder: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let policy_service = Router::new()
        .route("/agent-policy", post(recording_agent_policy))
        .with_state(recorder.clone());
    let policy_server = axum_test::TestServer::builder()
        .http_transport()
        .build(policy_service);
    state.signing_service = Some(
        enclava_api::signing_service::SigningServiceClient::new(
            policy_server
                .server_url("/")
                .expect("policy service URL")
                .to_string(),
            None,
        )
        .expect("policy signing service client"),
    );
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("groups-{}", &suffix[..16]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("groups-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "signer_identity_subject": github_signer_subject(),
        "signer_identity_issuer": github_signer_issuer(),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let (cap_org_id, org_slug, cap_app_id, domain, tee_domain, namespace, service_account, identity_hash_hex): (
        Uuid, String, Uuid, String, Option<String>, String, String, String,
    ) = sqlx::query_as(
        "SELECT o.id, o.cust_slug, a.id, a.domain, a.tee_domain, a.namespace, a.service_account, a.tenant_instance_identity_hash
           FROM apps a JOIN organizations o ON o.id = a.org_id WHERE a.name = $1",
    )
    .bind(&app_name)
    .fetch_one(&pool)
    .await
    .expect("app descriptor inputs");

    let descriptor = serde_json::json!({
        "schema_version": "v1",
        "org_id": cap_org_id,
        "org_slug": org_slug,
        "app_id": cap_app_id,
        "app_name": app_name,
        "deploy_id": Uuid::new_v4(),
        "created_at": Utc::now().to_rfc3339(),
        "nonce": "07".repeat(32),
        "app_domain": domain,
        "tee_domain": tee_domain,
        "custom_domains": [],
        "namespace": namespace,
        "service_account": service_account,
        "identity_hash": identity_hash_hex,
        "image_ref": "ghcr.io/acme/confidential-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "signer_identity": {"subject": github_signer_subject(), "issuer": github_signer_issuer()},
        "oci_runtime_spec": {
            "command": [], "args": [], "env": [], "ports": [], "mounts": [],
            "capabilities": {"add": [], "drop": []},
            "security_context": {"run_as_user": 10001, "run_as_group": 10001, "read_only_root_fs": true, "allow_privilege_escalation": false, "privileged": false},
            "resources": {}
        },
        "sidecars": {
            "attestation_proxy_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "caddy_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        },
        "api_signing_pubkey": "test-api-signing-pubkey",
        "independent_verification": true,
        "expected_firmware_measurement": "03".repeat(32),
        "expected_runtime_class": "kata-qemu-snp",
        "kbs_resource_path": format!("default/{namespace}-{app_name}-owner/seed-encrypted"),
        "unlock_mode": "password",
        "policy_template_id": "enclava-kbs-policy-v1",
        "policy_template_sha256": "04".repeat(32),
        "platform_release_version": "cap-test",
        "expected_agent_policy_hash": "05".repeat(32),
        "expected_cc_init_data_hash": "06".repeat(32),
        "expected_kbs_policy_hash": "07".repeat(32),
    });

    // Gate OFF (the env is unset): the relay never asks the service for
    // discovery even when the caller declares the capability — the typed
    // legacy error surfaces instead, mapped to the structured 4xx.
    let response = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/agent-policy"
        )),
        &format!("groups-agent-policy-gate-off-{suffix}"),
        &paas_user_id,
    )
    .json(
        &serde_json::json!({ "descriptor": descriptor, "supports_pod_supplemental_groups": true }),
    )
    .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert_eq!(body["error"], "genpolicy_guest_pull_groups_required");
    assert_eq!(
        body["missing_pod_supplemental_groups"],
        serde_json::json!([27])
    );

    // Gate ON: ops enabled the deployment capability atomically with the
    // field-tolerant init image pin.
    unsafe {
        std::env::set_var("ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED", "1");
    }

    // Capability direction: the request flag reaches the signing service.
    let response = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/agent-policy"
        )),
        &format!("groups-agent-policy-capable-{suffix}"),
        &paas_user_id,
    )
    .json(
        &serde_json::json!({ "descriptor": descriptor, "supports_pod_supplemental_groups": true }),
    )
    .await;
    response.assert_status(StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(
        body["pod_supplemental_groups"],
        serde_json::json!([27, 6, 0, 27])
    );

    // Legacy direction: no flag on the wire at all, and the typed error
    // maps to a structured 4xx with the missing groups.
    let response = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/agent-policy"
        )),
        &format!("groups-agent-policy-legacy-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({ "descriptor": descriptor }))
    .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert_eq!(body["error"], "genpolicy_guest_pull_groups_required");
    assert_eq!(
        body["missing_pod_supplemental_groups"],
        serde_json::json!([27])
    );

    let requests = recorder.lock().unwrap();
    // gate-off request, capable request, legacy request.
    assert_eq!(requests.len(), 3);
    assert!(
        requests[0]
            .get("supports_pod_supplemental_groups")
            .is_none(),
        "gate off: the relay forces the capability off: {}",
        requests[0]
    );
    assert_eq!(
        requests[1]["supports_pod_supplemental_groups"],
        serde_json::json!(true)
    );
    assert!(
        requests[2]
            .get("supports_pod_supplemental_groups")
            .is_none(),
        "false is OMITTED on the relay wire (legacy bytes): {}",
        requests[2]
    );
    // The descriptor itself round-trips through the relay unchanged.
    assert_eq!(
        requests[1]["descriptor"]["policy_template_id"],
        serde_json::json!("enclava-kbs-policy-v1")
    );
}

/// cap#425-adjacent (cd plain-deploy 409, 2026-11-25): a plain hosted CLI
/// deploy of a guest-pull image that DECLARES pod_supplemental_groups was
/// refused with 409 idempotency_recovery_required on dev, deterministically,
/// with no WARN/ERROR anywhere. Root cause (reproduced here end to end):
/// the CLI signs its descriptor envelope over enclava-common's canonical
/// bytes (which include the pod record since cap#421), while the deployed
/// policy-templates 2c83d1ea service verifies over its own canonical bytes
/// (which still exclude the record) — so /sign refuses the signature before
/// generation, CAP masks the refusal as 502 signing_service_unavailable,
/// and the idempotency layer turns that 5xx into the fail-closed 409. The
/// WARN added to signing_error_response (and the ERROR at the
/// OutcomeUnknown arm) is what makes the service's refusal body reachable.
#[tokio::test]
async fn hosted_plain_deploy_with_declared_pod_groups_reproduces_the_masked_409() {
    let (mut state, pool) = setup_paas_managed_test_state().await;
    // The policy service behaves exactly like the deployed 2c83d1ea build.
    let policy_signing_key = Arc::new(SigningKey::from_bytes(&[0x33; 32]));
    let sign_refusals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let policy_service = Router::new()
        .route("/agent-policy", post(test_agent_policy))
        .route("/sign", post(deployed_service_sign_policy))
        .with_state(TestPolicyService {
            signing_key: policy_signing_key.clone(),
            sign_refusals: sign_refusals.clone(),
        });
    let policy_server = axum_test::TestServer::builder()
        .http_transport()
        .build(policy_service);
    state.signing_service = Some(
        enclava_api::signing_service::SigningServiceClient::new(
            policy_server
                .server_url("/")
                .expect("policy service URL")
                .to_string(),
            None,
        )
        .expect("policy signing service client"),
    );
    state
        .attestation
        .as_mut()
        .expect("test attestation config")
        .signing_service_pubkey_hex =
        Some(hex::encode(policy_signing_key.verifying_key().to_bytes()));

    let api_signing_pubkey = enclava_api::auth::jwt::public_key_base64(&state.signing_key);
    let app = test_router(state);
    let server = axum_test::TestServer::builder().http_transport().build(app);
    let suffix = Uuid::new_v4().simple().to_string();
    let paas_org_id = format!("paas-org-{suffix}");
    let paas_user_id = format!("paas-user-{suffix}");
    let org_name = format!("masked409-{}", &suffix[..12]);
    let app_name = format!("app-{}", &suffix[..12]);

    bootstrap_paas_internal_org(&server, &suffix, &paas_org_id, &paas_user_id, &org_name).await;

    add_internal_headers(
        server.post(&format!("/internal/paas/orgs/{paas_org_id}/apps")),
        &format!("masked409-app-create-{suffix}"),
    )
    .json(&serde_json::json!({
        "name": app_name,
        "unlock_mode": "password",
        "bootstrap_pubkey_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "signer_identity_subject": github_signer_subject(),
        "signer_identity_issuer": github_signer_issuer(),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let (cap_org_id, _org_slug, cap_app_id, domain, tee_domain, namespace, service_account, identity_hash_hex): (
        Uuid, String, Uuid, String, Option<String>, String, String, String,
    ) = sqlx::query_as(
        "SELECT o.id, o.cust_slug, a.id, a.domain, a.tee_domain, a.namespace, a.service_account, a.tenant_instance_identity_hash
           FROM apps a JOIN organizations o ON o.id = a.org_id
          WHERE a.name = $1",
    )
    .bind(&app_name)
    .fetch_one(&pool)
    .await
    .expect("app descriptor inputs");

    // Register the customer authority the way the CLI's org keyring does.
    let customer_key = SigningKey::from_bytes(&[0x44; 32]);
    let org_keyring_envelope =
        register_test_customer_authority(&pool, cap_org_id, &customer_key).await;

    // The descriptor the NEW CLI sends: the discovered pod supplemental
    // groups are DECLARED (the guest-pull group discovery merged them), and
    // the envelope is signed over enclava-common's canonical bytes, which
    // include the pod record.
    let identity_hash: [u8; 32] = hex::decode(identity_hash_hex)
        .expect("decode identity hash")
        .try_into()
        .expect("identity hash length");
    let descriptor = DeploymentDescriptor {
        pod_supplemental_groups: Some(vec![0, 6, 27]),
        schema_version: "v1".to_string(),
        org_id: cap_org_id,
        org_slug: format!("masked-{suffix}"),
        app_id: cap_app_id,
        app_name: app_name.clone(),
        deploy_id: Uuid::new_v4(),
        created_at: Utc::now(),
        nonce: [7; 32],
        app_domain: domain,
        tee_domain: tee_domain.expect("tee domain"),
        custom_domains: vec![],
        namespace: namespace.clone(),
        service_account,
        identity_hash,
        image_ref: "ghcr.io/enclava-labs/debian-ssh-frp@sha256:c5e0f9f8912cca5727e45dd8a397de37a338282ec37a785ad4d7e6aef52edaff".to_string(),
        image_digest: "sha256:c5e0f9f8912cca5727e45dd8a397de37a338282ec37a785ad4d7e6aef52edaff".to_string(),
        signer_identity: SignerIdentity {
            subject: github_signer_subject().to_string(),
            issuer: github_signer_issuer().to_string(),
        },
        oci_runtime_spec: OciRuntimeSpec {
            command: vec![enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH.to_string()],
            args: vec!["/usr/local/bin/app".to_string()],
            env: vec![],
            ports: vec![Port {
                container_port: 8000,
                protocol: "TCP".to_string(),
            }],
            mounts: vec![],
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
        api_signing_pubkey: api_signing_pubkey.clone(),
        independent_verification: true,
        expected_firmware_measurement: [3; 32].into(),
        expected_runtime_class: "kata-qemu-snp".to_string(),
        kbs_resource_path: format!("default/{namespace}-{app_name}-owner/seed-encrypted"),
        unlock_mode: "password".to_string(),
        policy_template_id: "enclava-kbs-policy-v1".to_string(),
        policy_template_sha256: [4; 32],
        platform_release_version: "cap-test".to_string(),
        expected_agent_policy_hash: Sha256::digest(TEST_AGENT_POLICY.as_bytes()).into(),
        expected_cc_init_data_hash: [6; 32],
        expected_kbs_policy_hash: Sha256::digest(TEST_KBS_POLICY.as_bytes()).into(),
    };
    // The CLI re-signs the envelope after merging the groups.
    let (customer_descriptor_blob, org_keyring_blob) =
        signed_test_artifact_blobs(descriptor.clone(), &customer_key, &org_keyring_envelope);

    // The CLI-built signed_policy_artifact: customer-key-signed over the
    // same signing input the platform service uses (it never verifies
    // against the platform key — CAP is expected to fall back to /sign).
    let rego_hash: [u8; 32] = Sha256::digest(TEST_KBS_POLICY.as_bytes()).into();
    let agent_policy_hash: [u8; 32] = Sha256::digest(TEST_AGENT_POLICY.as_bytes()).into();
    let metadata = PolicyMetadata {
        app_id: descriptor.app_id.to_string(),
        deploy_id: descriptor.deploy_id.to_string(),
        descriptor_core_hash: hex::encode(descriptor_core_hash(&descriptor)),
        descriptor_signing_pubkey: hex::encode(customer_key.verifying_key().to_bytes()),
        platform_release_version: descriptor.platform_release_version.clone(),
        policy_template_id: descriptor.policy_template_id.clone(),
        policy_template_sha256: hex::encode(descriptor.policy_template_sha256),
        agent_policy_sha256: hex::encode(agent_policy_hash),
        genpolicy_version_pin: TEST_GENPOLICY_PIN.to_string(),
        signed_at: "2026-11-25T19:24:39+00:00".to_string(),
        key_id: "cli-deployer-key".to_string(),
    };
    let signing_input = ce_v1_bytes(&[
        ("purpose", b"enclava-policy-artifact-v1"),
        ("metadata", &test_policy_metadata_hash(&metadata)),
        ("rego_sha256", &rego_hash),
    ]);
    let cli_artifact = SignedPolicyArtifact {
        metadata,
        rego_text: TEST_KBS_POLICY.to_string(),
        rego_sha256: hex::encode(rego_hash),
        agent_policy_text: TEST_AGENT_POLICY.to_string(),
        agent_policy_sha256: hex::encode(agent_policy_hash),
        signature: hex::encode(customer_key.sign(&signing_input).to_bytes()),
        verify_pubkey_b64: B64.encode(customer_key.verifying_key().to_bytes()),
        org_keyring: None,
    };

    let response = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/deploy"
        )),
        &format!("masked409-deploy-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({
        "image": descriptor.image_ref,
        "customer_descriptor_blob": customer_descriptor_blob,
        "org_keyring_blob": org_keyring_blob,
        "signed_policy_artifact": serde_json::to_string(&cli_artifact).expect("artifact JSON"),
    }))
    .await;

    // The production symptom, reproduced: the underlying /sign refusal is
    // masked by the idempotency layer into the fail-closed receipt.
    response.assert_status(StatusCode::CONFLICT);
    let body: Value = response.json();
    assert_eq!(
        body["error"], "idempotency_recovery_required",
        "unexpected receipt: {body}"
    );
    assert_eq!(body["retryable"], false);

    // Nothing was applied: no deployment rows, the app never left creating
    // (the observed dev state).
    let deployments: i64 = sqlx::query_scalar("SELECT count(*) FROM deployments WHERE app_id = $1")
        .bind(cap_app_id)
        .fetch_one(&pool)
        .await
        .expect("count deployments");
    assert_eq!(deployments, 0, "no deployment rows may exist");
    let status: String = sqlx::query_scalar("SELECT status::text FROM apps WHERE id = $1")
        .bind(cap_app_id)
        .fetch_one(&pool)
        .await
        .expect("app status");
    assert_eq!(status, "creating");

    // The receipt is terminal: a same-key retry replays it instead of
    // re-running the (9.7 s on dev) generation.
    let replay = add_internal_actor_headers(
        server.post(&format!(
            "/internal/paas/orgs/{paas_org_id}/apps/{app_name}/deploy"
        )),
        &format!("masked409-deploy-{suffix}"),
        &paas_user_id,
    )
    .json(&serde_json::json!({
        "image": descriptor.image_ref,
        "customer_descriptor_blob": customer_descriptor_blob,
        "org_keyring_blob": org_keyring_blob,
        "signed_policy_artifact": serde_json::to_string(&cli_artifact).expect("artifact JSON"),
    }))
    .await;
    replay.assert_status(StatusCode::CONFLICT);
    let replay_body: Value = replay.json();
    assert_eq!(replay_body["error"], "idempotency_recovery_required");

    // The refusal was reached exactly once and the replay did NOT re-run
    // /sign: the first request was refused by the deployed-behavior fake
    // (a transport error on /agent-policy would leave the counter at zero),
    // and the terminal receipt replays without a second refusal.
    assert_eq!(
        sign_refusals.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly one /sign refusal: the first request, never the replay"
    );
}

/// Migration 0097 gives every app that has rendered a workload the recipe it
/// renders today. That is the engine's shape rule, and the rule lives twice
/// (Rust for rendering, SQL for the backfill), so this test runs both over
/// the limits the API admits and requires them to agree. An app that never
/// rendered stays undecided, and every existing app's storage profile is
/// `unknown`.
#[tokio::test]
async fn migration_0097_backfill_matches_the_engine_shape_rule() {
    use enclava_engine::manifest::shape::{WorkloadShape, shape_for_memory_limit};

    // An own database: migrate to 0096, seed, then apply the rest.
    let migrations_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let pre_dir = std::env::temp_dir().join(format!(
        "cap-migrations-pre-0097-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&pre_dir).expect("create pre-0097 migration dir");
    for entry in std::fs::read_dir(&migrations_dir).expect("read migrations") {
        let entry = entry.expect("migration entry");
        let name = entry.file_name().to_string_lossy().to_string();
        let version: Option<i64> = name.get(..4).and_then(|version| version.parse().ok());
        if name.ends_with(".sql") && version.is_some_and(|version| version < 97) {
            std::fs::copy(entry.path(), pre_dir.join(&name)).expect("copy migration");
        }
    }
    let pre_0097 = sqlx::migrate::Migrator::new(pre_dir.clone())
        .await
        .expect("pre-0097 migrator");

    let base_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
    let db_name = format!("cap_migration_0097_{}", Uuid::new_v4().simple());
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .expect("connect admin");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&admin)
        .await
        .expect("create migration database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(
            base_url
                .parse::<sqlx::postgres::PgConnectOptions>()
                .expect("database url")
                .database(&db_name),
        )
        .await
        .expect("connect migration database");
    pre_0097.run(&pool).await.expect("migrate to 0096");
    let before: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .expect("max version");
    assert_eq!(before, 96);

    let org_id = Uuid::new_v4();
    sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, $2, $3)")
        .bind(org_id)
        .bind(format!("recipe-{org_id}"))
        .bind(&org_id.simple().to_string()[..8])
        .execute(&pool)
        .await
        .expect("insert organization");

    // What an app's deployments look like, and whether that counts as
    // having rendered a workload.
    #[derive(Clone, Copy, Debug)]
    enum History {
        None,
        FailedBeforeRender,
        FailedAfterRender,
        Pending,
        Healthy,
        FailedBeforeRenderThenHealthy,
    }
    impl History {
        fn rendered(self) -> bool {
            !matches!(self, Self::None | Self::FailedBeforeRender)
        }
        fn deployments(self) -> &'static [(&'static str, Option<&'static str>)] {
            match self {
                Self::None => &[],
                Self::FailedBeforeRender => &[("failed", None)],
                Self::FailedAfterRender => &[("failed", Some("sha256:rendered"))],
                Self::Pending => &[("pending", None)],
                Self::Healthy => &[("healthy", Some("sha256:rendered"))],
                Self::FailedBeforeRenderThenHealthy => {
                    &[("failed", None), ("healthy", Some("sha256:rendered"))]
                }
            }
        }
    }
    let limits = [
        "64Mi",
        "128Mi",
        "256Mi",
        "256MiB",
        "300.5Mi",
        "511Mi",
        "511.999Mi",
        "512Mi",
        "512.0Mi",
        "512MiB",
        "513Mi",
        "0.25Gi",
        "0.4999Gi",
        "0.5Gi",
        "0.5GiB",
        "1Gi",
        "1.5Gi",
        "2Gi",
        "8Gi",
        "0.0001Ti",
        "0.00048828125Ti",
        "1Ti",
        "1TiB",
        // Outside the API's grammar: the engine renders these standard.
        "128M",
        "lots",
        "",
    ];
    let histories = [
        History::None,
        History::FailedBeforeRender,
        History::FailedAfterRender,
        History::Pending,
        History::Healthy,
        History::FailedBeforeRenderThenHealthy,
    ];
    // A nonterminal deployment normally needs its durable apply job (a
    // trigger enforces it). The backfill reads only deployment rows, so the
    // seed writes those alone, with that trigger off in this scratch database
    // and back on before the migration runs.
    sqlx::query("ALTER TABLE deployments DISABLE TRIGGER USER")
        .execute(&pool)
        .await
        .expect("disable deployment triggers for seeding");
    let mut seeded = Vec::new();
    for (index, limit) in limits.iter().enumerate() {
        for (variant, history) in histories.iter().enumerate() {
            let app_id = Uuid::new_v4();
            let slug = format!("r{index}h{variant}");
            sqlx::query(
                "INSERT INTO apps (
                     id, org_id, name, namespace, instance_id, tenant_id,
                     service_account, bootstrap_owner_pubkey_hash,
                     tenant_instance_identity_hash, unlock_mode, domain
                 )
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'password'::unlock_enum, $10)",
            )
            .bind(app_id)
            .bind(org_id)
            .bind(&slug)
            .bind(format!("cap-recipe-{slug}"))
            .bind(format!("recipe-{slug}"))
            .bind("recipe")
            .bind(format!("cap-{slug}-sa"))
            .bind("11".repeat(32))
            .bind("22".repeat(32))
            .bind(format!("{slug}.enclava.dev"))
            .execute(&pool)
            .await
            .expect("insert app");
            sqlx::query("INSERT INTO app_resources (app_id, memory_limit) VALUES ($1, $2)")
                .bind(app_id)
                .bind(limit)
                .execute(&pool)
                .await
                .expect("insert app resources");
            for (status, manifest_hash) in history.deployments() {
                sqlx::query(
                    "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot, manifest_hash)
                     VALUES ($1, $2, $3, $4::deploy_status_enum, '{}'::jsonb, $5)",
                )
                .bind(Uuid::new_v4())
                .bind(org_id)
                .bind(app_id)
                .bind(status)
                .bind(manifest_hash)
                .execute(&pool)
                .await
                .expect("insert deployment");
            }
            seeded.push((app_id, *limit, *history));
        }
    }
    // An app without a resource row cannot have rendered; it stays undecided.
    let bare_app = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO apps (
             id, org_id, name, namespace, instance_id, tenant_id, service_account,
             bootstrap_owner_pubkey_hash, tenant_instance_identity_hash, unlock_mode, domain
         )
         VALUES ($1, $2, 'bare', 'cap-recipe-bare', 'recipe-bare', 'recipe', 'cap-bare-sa',
                 $3, $4, 'password'::unlock_enum, 'bare.enclava.dev')",
    )
    .bind(bare_app)
    .bind(org_id)
    .bind("11".repeat(32))
    .bind("22".repeat(32))
    .execute(&pool)
    .await
    .expect("insert bare app");

    sqlx::query("ALTER TABLE deployments ENABLE TRIGGER USER")
        .execute(&pool)
        .await
        .expect("re-enable deployment triggers");

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("apply 0097 on the seeded database");

    let mut tuned = 0;
    let mut standard = 0;
    for (app_id, limit, history) in seeded {
        let (recipe, storage_profile): (Option<String>, String) =
            sqlx::query_as("SELECT workload_recipe, storage_profile FROM apps WHERE id = $1")
                .bind(app_id)
                .fetch_one(&pool)
                .await
                .expect("read backfilled app");
        let expected = history
            .rendered()
            .then(|| match shape_for_memory_limit(limit) {
                WorkloadShape::Small => "tuned",
                WorkloadShape::Standard => "standard",
            });
        assert_eq!(
            recipe.as_deref(),
            expected,
            "limit={limit:?} history={history:?}"
        );
        assert_eq!(
            storage_profile, "unknown",
            "limit={limit:?} history={history:?}"
        );
        match recipe.as_deref() {
            Some("tuned") => tuned += 1,
            Some("standard") => standard += 1,
            _ => {}
        }
    }
    // Both arms of the rule were exercised.
    assert!(
        tuned > 0 && standard > 0,
        "tuned={tuned} standard={standard}"
    );
    let (recipe, storage_profile): (Option<String>, String) =
        sqlx::query_as("SELECT workload_recipe, storage_profile FROM apps WHERE id = $1")
            .bind(bare_app)
            .fetch_one(&pool)
            .await
            .expect("read bare app");
    assert_eq!(recipe, None);
    assert_eq!(storage_profile, "unknown");

    // The columns accept only their vocabulary.
    for statement in [
        "UPDATE apps SET workload_recipe = 'small'",
        "UPDATE apps SET storage_profile = 'argon2id'",
        "UPDATE apps SET storage_profile = NULL",
    ] {
        assert!(
            sqlx::query(statement).execute(&pool).await.is_err(),
            "{statement} must violate a constraint"
        );
    }

    // The `App` row that is serialized into job payloads does not grow.
    let app: enclava_api::models::App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(bare_app)
        .fetch_one(&pool)
        .await
        .expect("App decodes from a row with the new columns");
    let serialized = serde_json::to_value(&app).expect("serialize app");
    assert!(serialized.get("workload_recipe").is_none());
    assert!(serialized.get("storage_profile").is_none());

    pool.close().await;
    sqlx::query(&format!(
        "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
    ))
    .execute(&admin)
    .await
    .expect("drop migration database");
    admin.close().await;
    std::fs::remove_dir_all(&pre_dir).expect("remove pre-0097 migration dir");
}
