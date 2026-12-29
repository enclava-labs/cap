//! cap#425-adjacent (cd plain-deploy 409, 2026-11-25): the signing-path
//! server errors that the idempotency layer masks as 409 must be visible
//! in the api log, with the signing service's own refusal text for
//! Upstream responses.

use ed25519_dalek::Signer;

use super::signing_error_response;
use crate::signing_service::SigningServiceError;
use axum::http::StatusCode;
use std::io::Write;
use std::sync::{Arc, Mutex};

struct CapturedWarnWriter(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedWarnWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("captured log mutex").extend(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_warn_logs() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::WARN)
        .with_writer({
            let logs = Arc::clone(&logs);
            move || CapturedWarnWriter(Arc::clone(&logs))
        })
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (logs, guard)
}

fn captured_warn_text(logs: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(logs.lock().expect("captured log mutex").clone())
        .expect("captured logs are UTF-8")
}

#[test]
fn signing_service_5xx_responses_log_the_refusal_body() {
    // The exact shape of the 2026-11-25 outage: the service refused /sign
    // before generation (descriptor signature verification failed against
    // its canonical bytes — a 400 at 2c83d1ea, whose AppError mapping is
    // (StatusCode::BAD_REQUEST, message)), CAP masked the refusal as 502
    // signing_service_unavailable, and the idempotency layer turned that
    // into 409 idempotency_recovery_required. The WARN is the only place
    // the service's refusal body survives.
    let (logs, _guard) = captured_warn_logs();
    let (status, body) = signing_error_response(
        SigningServiceError::Upstream {
            status: reqwest::StatusCode::BAD_REQUEST,
            body: "descriptor signature verification failed: ed25519 signature".to_string(),
        },
        Some("01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d"),
    );
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body.0["error"], "signing_service_unavailable");
    let text = captured_warn_text(&logs);
    assert!(
        text.contains("signing_service_unavailable"),
        "the code is logged: {text}"
    );
    // cap#426 follow-up: the WARN names the operation id so the refusal
    // can be matched to the receipt a masked 5xx becomes.
    assert!(
        text.contains("operation_id=\"01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d\""),
        "the operation id is on the line: {text}"
    );
    assert!(
        text.contains("descriptor signature verification failed"),
        "the service's refusal body is logged: {text}"
    );
    assert!(
        text.contains("idempotency_recovery_required"),
        "the masking is named so the operator knows to look here: {text}"
    );
}

#[test]
fn upstream_4xx_of_any_shape_logs_the_refusal_body() {
    // The masking does not depend on the service's exact status code: any
    // non-2xx /sign answer becomes Upstream and is masked the same way.
    for status in [
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        reqwest::StatusCode::FORBIDDEN,
    ] {
        let (logs, _guard) = captured_warn_logs();
        let (mapped, _) = signing_error_response(
            SigningServiceError::Upstream {
                status,
                body: "descriptor signature verification failed: ed25519 signature".to_string(),
            },
            Some("01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d"),
        );
        assert_eq!(mapped, StatusCode::BAD_GATEWAY);
        assert!(
            captured_warn_text(&logs).contains("descriptor signature verification failed"),
            "the refusal body is logged for {status}"
        );
    }
}

#[test]
fn signing_service_database_and_serialization_errors_log_too() {
    for error in [
        SigningServiceError::Db(sqlx::Error::RowNotFound),
        SigningServiceError::Serde(
            serde_json::from_str::<serde_json::Value>("{")
                .expect_err("a malformed body must fail to parse"),
        ),
    ] {
        let (logs, _guard) = captured_warn_logs();
        let (status, _) = signing_error_response(error, None);
        assert!(status.is_server_error());
        assert!(
            !captured_warn_text(&logs).is_empty(),
            "every 5xx signing error logs a WARN"
        );
    }
}

#[test]
fn typed_4xx_signing_errors_do_not_log() {
    // Mismatch/InvalidSignature are typed 4xx the CLI prints verbatim;
    // they are not masked and must not add log noise.
    for error in [
        SigningServiceError::Mismatch("artifact.metadata.app_id".into()),
        SigningServiceError::InvalidSignature,
    ] {
        let (logs, _guard) = captured_warn_logs();
        let (status, _) = signing_error_response(error, None);
        assert!(!status.is_server_error());
        assert!(
            captured_warn_text(&logs).is_empty(),
            "4xx signing errors stay unlogged"
        );
    }
}

#[test]
fn signing_refusal_warn_marks_non_idempotent_callers_none() {
    // The rule for sites with no idempotency lease in scope (the hosted
    // policy preflight, the generic/rollback/unlock/orgs routes): the
    // field is the stable `none`, never omitted, so the line's shape does
    // not depend on the caller.
    let (logs, _guard) = captured_warn_logs();
    let (status, _) = signing_error_response(
        SigningServiceError::Upstream {
            status: reqwest::StatusCode::BAD_GATEWAY,
            body: "internal signing service error".to_string(),
        },
        None,
    );
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let text = captured_warn_text(&logs);
    assert!(text.contains("operation_id=\"none\""), "{text}");
}

/// cap#426 follow-up: the shared helper threads its operation id onto the
/// WARN. The artifacts are signature-valid (decode_optional_blobs verifies
/// both envelopes), so the refusal comes from the keyring database lookup
/// against a lazy pool that has no server — a database_error 5xx, exactly
/// the class the idempotency layer masks into a 409 receipt.
#[tokio::test]
async fn resolve_helper_threads_the_operation_id_onto_the_warn() {
    let deployer_key = ed25519_dalek::SigningKey::from_bytes(&[0x09; 32]);
    let owner_key = ed25519_dalek::SigningKey::from_bytes(&[0x0b; 32]);
    let descriptor = serde_json::json!({
        "schema_version": "v1",
        "org_id": "11111111-1111-1111-1111-111111111111",
        "org_slug": "8f346820",
        "app_id": "22222222-2222-2222-2222-222222222222",
        "app_name": "warn-app",
        "deploy_id": "33333333-3333-3333-3333-333333333333",
        "created_at": "2026-11-29T08:00:00Z",
        "nonce": "01".repeat(32),
        "app_domain": "warn-app.8f346820.enclava.dev",
        "tee_domain": "warn-app.8f346820.tee.enclava.dev",
        "custom_domains": [],
        "namespace": "cap-demo-org-warn-app",
        "service_account": "cap-warn-app-sa",
        "identity_hash": "02".repeat(32),
        "image_ref": "ghcr.io/acme/warn-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "signer_identity": {"subject": "https://github.com/acme/warn-app", "issuer": "https://token.actions.githubusercontent.com"},
        "oci_runtime_spec": {
            "command": ["/usr/local/bin/enclava-wait-exec"],
            "args": ["/usr/local/bin/app"],
            "env": [],
            "ports": [{"container_port": 8080, "protocol": "TCP"}],
            "mounts": [],
            "capabilities": {"add": [], "drop": []},
            "security_context": {
                "run_as_user": 1000,
                "run_as_group": 1000,
                "read_only_root_fs": true,
                "allow_privilege_escalation": false,
                "privileged": false
            },
            "resources": {"requests": [], "limits": []}
        },
        "sidecars": {
            "attestation_proxy_digest": format!("sha256:{}", "11".repeat(32)),
            "caddy_digest": format!("sha256:{}", "22".repeat(32))
        },
        "api_signing_pubkey": "test-api-signing-pubkey",
        "expected_firmware_measurement": "03".repeat(32),
        "expected_runtime_class": "kata-qemu-snp",
        "kbs_resource_path": "default/cap-demo-org-warn-app-owner/seed-encrypted",
        "unlock_mode": "password",
        "policy_template_id": "enclava-kbs-policy-v1",
        "policy_template_sha256": "04".repeat(32),
        "platform_release_version": "cap-test",
        "expected_agent_policy_hash": "05".repeat(32),
        "expected_cc_init_data_hash": "06".repeat(32),
        "expected_kbs_policy_hash": "07".repeat(32)
    });
    let descriptor_typed: enclava_common::descriptor::DeploymentDescriptor =
        serde_json::from_value(descriptor.clone()).expect("descriptor fixture");
    let keyring = crate::signing_service::TestOrgKeyring {
        org_id: uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        version: 1,
        members: vec![
            crate::signing_service::TestKeyringMember {
                user_id: uuid::Uuid::new_v4(),
                pubkey: deployer_key.verifying_key().to_bytes(),
                role: crate::signing_service::TestKeyringRole::Deployer,
                added_at: chrono::Utc::now(),
            },
            crate::signing_service::TestKeyringMember {
                user_id: uuid::Uuid::new_v4(),
                pubkey: owner_key.verifying_key().to_bytes(),
                role: crate::signing_service::TestKeyringRole::Owner,
                added_at: chrono::Utc::now(),
            },
        ],
        updated_at: chrono::Utc::now(),
    };
    let descriptor_blob = serde_json::json!({
        "descriptor": descriptor,
        "signature": hex::encode(
            deployer_key
                .sign(&enclava_common::descriptor::descriptor_canonical_bytes(
                    &descriptor_typed
                ))
                .to_bytes()
        ),
        "signing_key_id": "test-deployer-key",
        "signing_pubkey": hex::encode(deployer_key.verifying_key().to_bytes()),
    })
    .to_string();
    let keyring_blob = serde_json::json!({
        "keyring": serde_json::to_value(&keyring).expect("keyring fixture"),
        "signature": hex::encode(
            owner_key
                .sign(&crate::signing_service::canonical_keyring_bytes_test(&keyring))
                .to_bytes()
        ),
        "signing_pubkey": hex::encode(owner_key.verifying_key().to_bytes()),
    })
    .to_string();
    let artifacts =
        crate::signing_service::decode_optional_blobs(Some(descriptor_blob), Some(keyring_blob))
            .expect("decode test signing artifacts")
            .expect("test signing artifacts present");

    // Deterministic 5xx on every machine, without opening a connection or
    // depending on any port: the closed-pool fixture from the deployment
    // jobs tests (both the keyring lookup and any state.db read fail fast).
    let unavailable = sqlx::PgPool::connect_lazy("postgresql://unused.invalid/test").unwrap();
    unavailable.close().await;
    let mut state = crate::test_support::lazy_state();
    state.db = unavailable;

    let (logs, _guard) = captured_warn_logs();
    let result = super::resolve_signed_policy_artifact(
        &state,
        &artifacts,
        None,
        None,
        None,
        Some("01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d"),
    )
    .await;
    assert!(
        result.is_err(),
        "the closed pool makes the keyring lookup a database_error 5xx"
    );
    let text = captured_warn_text(&logs);
    assert!(
        text.contains("operation_id=\"01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d\""),
        "the helper threads the operation id onto the WARN: {text}"
    );
    assert!(
        text.contains("code=\"database_error\""),
        "the refusal is the database_error 5xx: {text}"
    );
}

/// cap#449's third lease-holding sibling: the rollback flow threads its
/// caller's operation id onto the signing-refusal WARN, so a masked 5xx can
/// be matched to the idempotency receipt. The internal rollback route is the
/// caller that passes the lease's id (`rollback_paas_app`); this test drives
/// the flow directly with one, exactly the way the helper-level tests pin
/// the other two siblings. The stored binding points at workload_artifacts
/// and the table is gone, so the exact load answers a database_error 5xx —
/// the class the idempotency layer masks into a 409 receipt.
#[tokio::test]
async fn rollback_threads_the_operation_id_onto_the_warn() {
    let (_cleanup, pool) =
        crate::test_support::isolated_database_test_pool("cap_rollback_opid_warn").await;
    let (app, source_id, _lease, mut payload) =
        crate::deployment_jobs::tests::insert_job_fixture(&pool).await;
    let mut state = crate::test_support::lazy_state();
    state.db = pool.clone();
    payload.api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
    payload.api_url = state.api_url.clone();
    let (_accepted_payload, _authority) =
        crate::deployment_jobs::tests::replace_job_with_valid_signed_binding(
            &pool, source_id, payload, &mut state,
        )
        .await;
    let mut tx = pool.begin().await.expect("begin healthy target");
    for (statement, bind) in [
        (
            "UPDATE deployments SET status = 'healthy', completed_at = now() WHERE id = $1",
            source_id,
        ),
        (
            "UPDATE deployment_apply_jobs SET state = 'completed' WHERE deployment_id = $1",
            source_id,
        ),
        ("UPDATE apps SET status = 'running' WHERE id = $1", app.id),
    ] {
        sqlx::query(statement)
            .bind(bind)
            .execute(&mut *tx)
            .await
            .expect("mark the fixture target healthy");
    }
    tx.commit().await.expect("commit healthy target");
    sqlx::query("DROP TABLE workload_artifacts CASCADE")
        .execute(&pool)
        .await
        .expect("sabotage the artifact table");

    let (logs, _guard) = captured_warn_logs();
    let result = super::rollback_with_operation_id(
        crate::auth::middleware::AuthContext {
            user_id: uuid::Uuid::new_v4(),
            org_id: app.org_id,
            org_name: "rollback-opid-warn".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        },
        state,
        app.name.clone(),
        super::RollbackRequest {
            deployment_id: Some(source_id),
        },
        Some("01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d"),
    )
    .await;
    // The refusal is the database_error 5xx with the byte-identical mapping;
    // only the WARN gains the operation id.
    let (status, body) = match result {
        Ok(_) => panic!("the sabotaged artifact load must refuse the rollback"),
        Err(err) => err,
    };
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body.0["error"], "database_error");
    let text = captured_warn_text(&logs);
    assert!(
        text.contains("operation_id=\"01978a2e-6f0c-7f1a-9b2d-3c8e4a5b6c7d\""),
        "the rollback flow threads the operation id onto the WARN: {text}"
    );
    assert!(
        text.contains("code=\"database_error\""),
        "the refusal is the database_error 5xx: {text}"
    );
}

#[test]
fn acceptance_refuses_artifacts_whose_rego_text_is_not_rego() {
    let healthy = crate::signing_service::SignedPolicyArtifact {
        metadata: crate::signing_service::PolicyMetadata {
            app_id: "22222222-2222-2222-2222-222222222222".to_string(),
            deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
            descriptor_core_hash: "aa".repeat(32),
            descriptor_signing_pubkey: "bb".repeat(32),
            platform_release_version: "platform-2026.04".to_string(),
            policy_template_id: "trustee-resource-policy-v1".to_string(),
            policy_template_sha256: "cc".repeat(32),
            agent_policy_sha256: "11".repeat(32),
            genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
            signed_at: "2026-04-01T12:30:00+00:00".to_string(),
            key_id: "policy-test-key-v1".to_string(),
        },
        rego_text: "package policy\n\ndefault allow := false\n".to_string(),
        rego_sha256: "dd".repeat(32),
        agent_policy_text: "package agent_policy\n\ndefault CreateContainerRequest := true\n"
            .to_string(),
        agent_policy_sha256: "11".repeat(32),
        signature: "ee".repeat(64),
        verify_pubkey_b64: "ZmFrZS1wdWJrZXk=".to_string(),
        org_keyring: None,
    };
    assert!(matches!(
        super::validate_artifact_rego_is_publishable(&healthy, None),
        Ok(())
    ));

    // The corruption class: rego_text holding a signed artifact/set JSON.
    let mut corrupt = healthy.clone();
    corrupt.rego_text = serde_json::to_string(&corrupt).unwrap();
    let (status, body) = super::validate_artifact_rego_is_publishable(&corrupt, None)
        .expect_err("an envelope-valued rego_text must refuse acceptance");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body.0["error"], "signed_artifact_mismatch");
    assert!(
        body.0["detail"]
            .as_str()
            .unwrap()
            .contains("rego_text is not Rego"),
        "{}",
        body.0["detail"]
    );
}

/// A reload marker the signing service would never emit is the caller's
/// artifact at fault, not an unavailable service.
#[test]
fn impossible_reload_variant_is_a_clear_client_error() {
    // The literal the signing service pins in its table test
    // (policy-templates, `signing-service/src/genpolicy.rs`).
    assert_eq!(
        crate::signing_service::RELOAD_NOT_SUPPORTED_REFUSAL,
        "tenant_ingress_reload_not_supported:"
    );
    let (status, body) = signing_error_response(
        SigningServiceError::Upstream {
            status: reqwest::StatusCode::BAD_REQUEST,
            body: "tenant_ingress_reload_not_supported: the reload script needs \
                   TENANT_CADDY_TLS_MODE=dns01-broker and the restricted profile"
                .to_string(),
        },
        None,
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body.0["error"], "tenant_ingress_reload_not_supported");
}

/// `sign_for_artifact` matches this `/sign` refusal by equality.
#[test]
fn agent_policy_hash_refusal_matches_the_signing_service() {
    // The literal the signing service returns and pins in its test
    // (policy-templates, `signing-service/src/policy.rs`: the production
    // `bail!` and its pinning test).
    assert_eq!(
        crate::signing_service::AGENT_POLICY_HASH_REFUSAL,
        "descriptor expected_agent_policy_hash does not match generated agent policy"
    );
}

/// Only the service's 400 is that refusal: the same text under another status
/// is the service failing.
#[test]
fn reload_refusal_text_on_a_server_error_stays_a_gateway_error() {
    let (status, body) = signing_error_response(
        SigningServiceError::Upstream {
            status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            body: format!(
                "{} crashed while checking",
                crate::signing_service::RELOAD_NOT_SUPPORTED_REFUSAL
            ),
        },
        None,
    );
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body.0["error"], "signing_service_unavailable");
}
