use super::*;
use crate::routes::status::{LiveObservation, observe_app_status_for_deployment};

#[derive(Debug, Deserialize)]
pub struct GenericDeploymentRequest {
    #[serde(default)]
    pub external_id: Option<String>,
    pub app: GenericDeploymentApp,
    pub source: GenericDeploymentSource,
    pub workload: GenericDeploymentWorkload,
    pub signing: GenericDeploymentSigning,
    #[serde(default)]
    pub security: GenericDeploymentSecurity,
    /// Holds the workload roll until customer config is released. Only the
    /// internal PaaS route may send it; the public route rejects it, and CAP
    /// applies it only for a redeploy of an app with a live TEE.
    #[serde(default)]
    pub customer_config_roll_hold_seconds: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct GenericDeploymentApp {
    pub name: String,
    #[serde(default)]
    pub create_if_missing: bool,
    #[serde(default = "default_generic_unlock_mode")]
    pub unlock_mode: String,
    #[serde(default)]
    pub bootstrap_pubkey_hash: Option<String>,
    /// Outbound access. With both fields absent an existing app keeps what it
    /// has. With either present, both are applied by this deployment and the
    /// absent one takes its default (restricted, empty allowlist). The outer
    /// `Option` is presence; `Some(None)` is an explicit `null`, refused.
    #[serde(default, deserialize_with = "present")]
    pub egress_allowlist: Option<Option<Vec<crate::routes::apps::CreateEgressAllowRule>>>,
    #[serde(default, deserialize_with = "present")]
    pub egress_mode: Option<Option<String>>,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

fn default_generic_unlock_mode() -> String {
    "password".to_string()
}

#[derive(Debug, Deserialize)]
pub struct GenericDeploymentSource {
    pub provider: SourceProvider,
    pub repository: String,
}

#[derive(Debug, Deserialize)]
pub struct GenericDeploymentWorkload {
    pub image: String,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub resources: Option<DeployResources>,
}

#[derive(Debug, Deserialize)]
pub struct GenericDeploymentSigning {
    pub subject: String,
    pub issuer: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct GenericDeploymentSecurity {
    #[serde(default)]
    pub customer_descriptor_blob: Option<String>,
    #[serde(default)]
    pub org_keyring_blob: Option<String>,
    #[serde(default)]
    pub signed_policy_artifact: Option<String>,
    #[serde(default)]
    pub workload_security_profile: Option<String>,
    #[serde(default)]
    pub log_encryption: Option<LogEncryptionConfig>,
}

#[derive(Debug, Serialize)]
pub struct GenericDeploymentResponse {
    pub deployment_id: Uuid,
    pub app_id: Uuid,
    pub app_name: String,
    pub app_domain: String,
    pub tee_url: Option<String>,
    pub image: Option<String>,
    pub image_digest: Option<String>,
    pub source_provider: Option<String>,
    pub source_repository: Option<String>,
    pub status: String,
    /// Current status of the app that owns this deployment.
    ///
    /// This is intentionally distinct from `status`, which describes the
    /// requested deployment and may refer to an older deployment.
    pub app_status: String,
    pub error_message: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// True when this deployment's roll is waiting for the customer-config
    /// handshake. Absent when the roll was not held.
    #[serde(default, skip_serializing_if = "is_false")]
    pub customer_config_hold: bool,
    /// The hold's stored expiry. A lost-response retry replays this same
    /// deadline, so a retried create must not budget a fresh window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_config_hold_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Milliseconds until the stored expiry, computed from the database
    /// clock at response time. Clients must derive monotonic deadlines from
    /// this duration rather than subtracting wall clocks, so clock skew
    /// cannot abandon a valid hold or push a release past expiry. Negative
    /// means the hold already expired; it is never a fresh window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_config_hold_remaining_ms: Option<i64>,
    /// Explicit live evidence. The lifecycle fields above remain database
    /// projections; consumers must use this observation to decide whether a
    /// healthy/running projection is current.
    pub observation: LiveObservation,
    /// The sidecar's last recorded fixed bootstrap phase while not ready,
    /// exact-matched against the fixed init-stage vocabulary at the TEE
    /// probe trust boundary. Diagnostic only: absent when unreported,
    /// unrecognized, or ready, and it never influences status or readiness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_init_stage: Option<&'static str>,
    /// The init's failing step (cap#428), projected from the live TEE
    /// observation. This response is the only CAP body the PaaS worker
    /// stores, so the step rides here for the hosted snapshot; absent when
    /// the observation carries no recognized step, never `null`, never a
    /// fallback string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct GenericConfigTokenResponse {
    pub deployment_id: Uuid,
    pub token: String,
    pub tee_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tee_resolve_ip: Option<std::net::IpAddr>,
    pub expires_in_seconds: u64,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// The PaaS-internal config-token response: the token plus the launch
/// identities a TEE serving the deployment's app may attest to. PaaS delivers
/// managed config only into a TEE that attests one of them.
#[derive(Debug, Serialize)]
pub struct PaasConfigTokenResponse {
    #[serde(flatten)]
    pub token: GenericConfigTokenResponse,
    pub launch_identities: Vec<enclava_common::descriptor::LaunchIdentity>,
}

impl GenericDeploymentResponse {
    pub(super) fn from_deployment(deployment: Deployment, app: &App) -> Self {
        let app_domain = app
            .custom_domain
            .clone()
            .unwrap_or_else(|| app.domain.clone());
        let tee_url = app
            .tee_domain
            .as_ref()
            .map(|domain| format!("https://{domain}"));
        let image = deployment
            .spec_snapshot
            .get("image")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let error_message = public_deployment_error_message(deployment.error_message.as_deref());
        Self {
            deployment_id: deployment.id,
            app_id: app.id,
            app_name: app.name.clone(),
            app_domain,
            tee_url,
            image,
            image_digest: deployment.image_digest,
            source_provider: deployment
                .source_provider
                .or_else(|| app.source_provider.clone()),
            source_repository: deployment
                .source_repository
                .or_else(|| app.source_repository.clone()),
            status: deployment.status.as_str().to_string(),
            app_status: app.status.as_str().to_string(),
            error_message,
            created_at: deployment.created_at,
            completed_at: deployment.completed_at,
            customer_config_hold: false,
            customer_config_hold_until: None,
            customer_config_hold_remaining_ms: None,
            observation: LiveObservation::not_observed(),
            last_init_stage: None,
            failed_step: None,
        }
    }

    fn with_observation(mut self, observation: LiveObservation) -> Self {
        self.observation = observation;
        self
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub(super) fn json_error(
    status: StatusCode,
    message: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({"error": message.into()})))
}

/// POST /apps/{name}/agent-policy -- authenticated genpolicy preflight broker.
pub async fn generate_agent_policy(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<AgentPolicyRequest>,
) -> Result<Json<AgentPolicyResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let log_encryption = validate_log_encryption_config(body.log_encryption.clone())?;
    let descriptor = body.descriptor;
    // #424: the shared admission decision — but this preflight's response is
    // pinned byte-identical (D5), so the error mapping stays local: a shape
    // error answers with the validation message and the gate refusal with
    // the original init-first rollout guard text, no `code` key.
    match crate::routes::platform::admit_pod_supplemental_groups(
        descriptor.pod_supplemental_groups.as_deref(),
        crate::routes::platform::pod_supplemental_groups_supported(),
    ) {
        Err(crate::routes::platform::PodSupplementalGroupsAdmission::Invalid(message)) => {
            return Err(json_error(StatusCode::BAD_REQUEST, message));
        }
        Err(crate::routes::platform::PodSupplementalGroupsAdmission::NotSupported) => {
            // Init-first rollout guard (policy-templates#23): a group-bearing
            // descriptor only reaches a field-tolerant init image when the
            // deployment capability is enabled; otherwise admission fails closed
            // here instead of the guest failing verification on every start.
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                "pod_supplemental_groups requires an init image that tolerates the field, \
                 which this API deployment has not enabled",
            ));
        }
        Ok(()) => {}
    }
    let expected_identity_hash = hex::decode(&app.tenant_instance_identity_hash).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "stored app identity hash is invalid"})),
        )
    })?;
    if descriptor.org_id != auth.org_id
        || descriptor.app_id != app.id
        || descriptor.app_name != app.name
        || descriptor.namespace != app.namespace
        || descriptor.service_account != app.service_account
        || descriptor.identity_hash.as_slice() != expected_identity_hash.as_slice()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "descriptor does not match the authenticated app"
            })),
        ));
    }

    // The CLI removes auto-unlock inside the guest after this call and only
    // then asks for the mode change, which keeps the deployed resources. A
    // descriptor signed for another VM size would be refused too late there.
    // It also keeps the stored workload profile, not the descriptor's.
    let mut render_profile = signed_descriptor_profile(&descriptor);
    if app.unlock_mode == crate::models::UnlockMode::Auto && descriptor.unlock_mode == "password" {
        let stored_profile: Option<Option<String>> = sqlx::query_scalar(
            "SELECT workload_security_profile FROM app_containers
              WHERE app_id = $1 AND is_primary",
        )
        .bind(app.id)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
        render_profile = stored_profile
            .and_then(|profile| profile.as_deref().unwrap_or("restricted").parse().ok());
        let resources: AppResources =
            sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&state.db)
                .await
                .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
        crate::signing_service::descriptor_platform_binding_for(
            &state,
            &crate::deploy::RenderSource::Legacy
                .descriptor_runtime_class(&state, &resources.memory_limit),
            &resources.cpu_limit,
        )
        .and_then(|platform| platform.validate_vm(&descriptor))
        .map_err(|error| {
            json_error(
                StatusCode::BAD_REQUEST,
                format!(
                    "an unlock-mode change keeps the deployed resources (cpu {}, memory {}), \
                     but the descriptor was signed for another VM size: {error}. Set \
                     [resources] in enclava.toml back to the deployed values and retry",
                    resources.cpu_limit, resources.memory_limit
                ),
            )
        })?;
    }

    let signing_service = state.signing_service.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"error": "platform signing service is not configured"})),
    ))?;
    // Whether a marked policy could be deployed here at all.
    let renders_reload =
        state
            .attestation
            .as_ref()
            .zip(render_profile)
            .is_some_and(|(attestation, profile)| {
                enclava_engine::manifest::containers::renders_reload_when_signed(
                    attestation.caddy_tls_mode,
                    profile,
                )
            });
    let response = signing_service
        .agent_policy(&crate::signing_service::AgentPolicyRequest {
            descriptor,
            log_encryption: log_encryption.clone(),
            // Defense in depth for the init-first rollout: never ask the
            // signing service for discovery unless THIS API deployment
            // enabled pod supplemental groups (a group-bearing descriptor
            // would fail verification under a pre-change init image).
            supports_pod_supplemental_groups: body.supports_pod_supplemental_groups
                && crate::routes::platform::pod_supplemental_groups_supported(),
            // A new policy: the service's default decides the variant.
            tenant_ingress_reload: None,
        })
        .await
        .map_err(|e| signing_error_response(e, None))?;

    // Refuse here: the CLI acts on this answer (auto-unlock conversion) before
    // the deployment that would refuse it.
    if !renders_reload
        && enclava_engine::manifest::volumes::policy_selects_tenant_ingress_reload(
            &response.agent_policy_text,
        )
    {
        return Err(signing_error_response(
            crate::signing_service::SigningServiceError::Mismatch(
                enclava_engine::validate::ValidationError::ReloadSelectionNotRendered.to_string(),
            ),
            None,
        ));
    }

    Ok(Json(AgentPolicyResponse {
        agent_policy_text: response.agent_policy_text,
        agent_policy_sha256: response.agent_policy_sha256,
        genpolicy_version_pin: response.genpolicy_version_pin,
        log_encryption,
        pod_supplemental_groups: response.pod_supplemental_groups,
    }))
}

/// POST /deployments -- generic provider-aware deployment entrypoint.
///
/// Public callers have no route to release a customer-config hold (only the
/// internal PaaS path proxies one), so a request that asks for a hold is
/// rejected here instead of arming a roll nothing outside PaaS can release.
pub async fn create_generic_deployment(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(body): Json<GenericDeploymentRequest>,
) -> Result<(StatusCode, Json<GenericDeploymentResponse>), (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;
    if body.customer_config_roll_hold_seconds.is_some() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "customer_config_roll_hold_seconds is only accepted on the internal PaaS deployment route",
        ));
    }
    create_generic_deployment_inner(auth, state, body, false, None).await
}

/// Shared body of the generic deployment entrypoint. The internal PaaS
/// route is the only caller that may honor a customer-config hold, because
/// it is the only path paired with a release route.
pub(crate) async fn create_generic_deployment_inner(
    auth: AuthContext,
    state: AppState,
    body: GenericDeploymentRequest,
    honor_customer_config_roll_hold: bool,
    operation_id: Option<&str>,
) -> Result<(StatusCode, Json<GenericDeploymentResponse>), (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_write(&auth)?;
    if matches!(body.app.egress_allowlist, Some(None)) || matches!(body.app.egress_mode, Some(None))
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "app.egress_mode and app.egress_allowlist must not be null; omit both to keep the app's egress settings",
        ));
    }
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;
    validate_external_id(body.external_id.as_deref())?;

    validate_source_context(
        body.source.provider,
        &body.source.repository,
        &body.workload.image,
        &body.signing.subject,
        &body.signing.issuer,
    )
    .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;

    if let Some(external_id) = body.external_id.as_deref()
        && let Some((deployment, app)) =
            fetch_deployment_by_external_id(&state, auth.org_id, external_id).await?
    {
        let open_hold = match crate::deployment_jobs::customer_config_hold_replay_state(
            &state.db,
            deployment.id,
        )
        .await
        .map_err(|_| {
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "the customer-config hold state could not be re-read for replay; retry the deployment",
            )
        })? {
            crate::deployment_jobs::CustomerConfigHoldReplay::Open(hold) => Some(hold),
            crate::deployment_jobs::CustomerConfigHoldReplay::EndedUnreleased => {
                return Err(json_error(
                    StatusCode::GONE,
                    "the customer-config roll hold ended without a release and the deployment failed without rolling; start a new deploy instead of retrying this one",
                ));
            }
            crate::deployment_jobs::CustomerConfigHoldReplay::Released
            | crate::deployment_jobs::CustomerConfigHoldReplay::NotHeld => None,
        };
        if super::deployment_setup_incomplete(&deployment) && open_hold.is_none() {
            return Err(json_error(
                StatusCode::CONFLICT,
                "external_id belongs to a deployment whose setup did not complete",
            ));
        }
        let accepted_egress = accepted_egress(&state.db, deployment.id)
            .await
            .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
        ensure_idempotent_retry_matches(&deployment, &app, &body, accepted_egress.as_ref())?;
        let mut response = GenericDeploymentResponse::from_deployment(deployment, &app);
        // Replay the stored expiry and the database-clock remainder so a
        // lost-response retry keeps the original deadline instead of a
        // fresh hold window.
        response.customer_config_hold = open_hold.is_some();
        response.customer_config_hold_until = open_hold.map(|hold| hold.until);
        response.customer_config_hold_remaining_ms = open_hold.map(|hold| hold.remaining_ms);
        return Ok((StatusCode::OK, Json(response)));
    }

    let egress = requested_egress(&body.app)?;

    let (app, app_mutation) = match fetch_app_by_name(&state, auth.org_id, &body.app.name).await? {
        Some(app) => (
            ensure_generic_app_metadata(
                app,
                GenericAppMetadata {
                    provider: body.source.provider,
                    repository: &body.source.repository,
                    subject: &body.signing.subject,
                    issuer: &body.signing.issuer,
                    egress: egress.as_ref(),
                },
            )?,
            super::AppMutation::UpdateGenericMetadata,
        ),
        None if body.app.create_if_missing => {
            let create = crate::routes::apps::CreateAppRequest {
                health_check_enabled: false,
                name: body.app.name.clone(),
                unlock_mode: body.app.unlock_mode.clone(),
                bootstrap_pubkey_hash: body.app.bootstrap_pubkey_hash.clone(),
                signer_identity_subject: Some(body.signing.subject.clone()),
                signer_identity_issuer: Some(body.signing.issuer.clone()),
                source_provider: Some(body.source.provider),
                source_repository: Some(body.source.repository.clone()),
                egress_allowlist: body
                    .app
                    .egress_allowlist
                    .clone()
                    .flatten()
                    .unwrap_or_default(),
                egress_mode: egress
                    .map(|egress| egress.mode)
                    .unwrap_or_default()
                    .as_str()
                    .to_string(),
                health_path: None,
                health_interval: None,
                health_timeout: None,
            };
            (
                crate::routes::apps::prepare_app_candidate(&state, &auth, &create).await?,
                super::AppMutation::Insert,
            )
        }
        None => {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                "app not found; set app.create_if_missing to true to create it",
            ));
        }
    };

    let deploy_request = DeployRequest {
        image: body.workload.image,
        container_name: body.workload.container_name,
        resources: body.workload.resources,
        external_id: body.external_id,
        source_provider: Some(body.source.provider),
        source_repository: Some(body.source.repository),
        customer_descriptor_blob: body.security.customer_descriptor_blob,
        org_keyring_blob: body.security.org_keyring_blob,
        signed_policy_artifact: body.security.signed_policy_artifact,
        workload_security_profile: body.security.workload_security_profile,
        log_encryption: body.security.log_encryption.clone(),
        customer_config_roll_hold_seconds: body.customer_config_roll_hold_seconds,
    };
    let org_id = auth.org_id;
    let (status, Json(deployed)) = super::deploy_app_candidate(
        auth,
        state.clone(),
        app,
        deploy_request,
        app_mutation,
        honor_customer_config_roll_hold,
        operation_id,
    )
    .await?;
    let (deployment, app) = fetch_deployment_with_app(&state, org_id, deployed.deployment_id)
        .await?
        .ok_or_else(|| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    let open_hold = crate::deployment_jobs::customer_config_open_hold(&state.db, deployment.id)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    let mut response = GenericDeploymentResponse::from_deployment(deployment, &app);
    response.customer_config_hold = open_hold.is_some();
    response.customer_config_hold_until = open_hold.map(|hold| hold.until);
    response.customer_config_hold_remaining_ms = open_hold.map(|hold| hold.remaining_ms);

    Ok((status, Json(response)))
}

/// GET /deployments/{deployment_id} -- generic deployment status/details.
pub async fn get_generic_deployment(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(deployment_id): Path<Uuid>,
) -> Result<Json<GenericDeploymentResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_read(&auth)?;
    let (deployment, app) = fetch_deployment_with_app(&state, auth.org_id, deployment_id)
        .await?
        .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "deployment not found"))?;

    let observed = observe_app_status_for_deployment(&state, &app, Some(deployment.id)).await;
    let runtime_failure = observed
        .runtime_failure_matches_deployment(deployment.id)
        .then(|| observed.runtime_failure_public_message())
        .flatten();
    let observation = observed.observation;
    let mut response =
        GenericDeploymentResponse::from_deployment(deployment, &app).with_observation(observation);
    response.last_init_stage = observed.last_init_stage;
    response.failed_step = observed.failed_step;
    if let Some(runtime_failure) = runtime_failure {
        response.status = "failed".to_string();
        response.app_status = "failed".to_string();
        response.error_message = Some(runtime_failure);
    }
    let open_hold = crate::deployment_jobs::customer_config_open_hold(&state.db, deployment_id)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;
    response.customer_config_hold = open_hold.is_some();
    response.customer_config_hold_until = open_hold.map(|hold| hold.until);
    response.customer_config_hold_remaining_ms = open_hold.map(|hold| hold.remaining_ms);
    Ok(Json(response))
}

/// POST /deployments/{deployment_id}/config-token -- generic config-token bridge.
pub async fn generic_config_token(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(deployment_id): Path<Uuid>,
) -> Result<Json<GenericConfigTokenResponse>, (StatusCode, Json<serde_json::Value>)> {
    let (token, _app) = generic_config_token_inner(auth, state, deployment_id, None).await?;
    Ok(Json(token))
}

pub(crate) async fn generic_config_token_for_issuance(
    auth: AuthContext,
    state: AppState,
    deployment_id: Uuid,
    issuance: crate::auth::jwt::ConfigTokenIssuance,
) -> Result<Json<PaasConfigTokenResponse>, (StatusCode, Json<serde_json::Value>)> {
    let db = state.db.clone();
    let (token, app) =
        generic_config_token_inner(auth, state, deployment_id, Some(issuance)).await?;
    let launch_identities = crate::tee_attestation::load_admissible_launch_identities(&db, &app)
        .await
        .map_err(|error| {
            tracing::warn!(
                %deployment_id,
                category = error.category(),
                reason = error.reason(),
                "launch identities unavailable for config token"
            );
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "launch identity unavailable",
            )
        })?;
    Ok(Json(PaasConfigTokenResponse {
        token,
        launch_identities,
    }))
}

async fn generic_config_token_inner(
    auth: AuthContext,
    state: AppState,
    deployment_id: Uuid,
    issuance: Option<crate::auth::jwt::ConfigTokenIssuance>,
) -> Result<(GenericConfigTokenResponse, App), (StatusCode, Json<serde_json::Value>)> {
    scopes::require_admin(&auth)?;
    scopes::require_scope(&auth, "config:write")?;

    let (_deployment, app) = fetch_deployment_with_app(&state, auth.org_id, deployment_id)
        .await?
        .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "deployment not found"))?;
    let Json(token) = match issuance {
        Some(issuance) => {
            crate::routes::config::issue_config_token_route_for_issuance(
                auth,
                state,
                app.name.clone(),
                issuance,
            )
            .await?
        }
        None => {
            crate::routes::config::issue_config_token_route(
                auth,
                State(state),
                Path(app.name.clone()),
            )
            .await?
        }
    };

    Ok((
        GenericConfigTokenResponse {
            deployment_id,
            token: token.token,
            tee_url: token.tee_url,
            tee_resolve_ip: token.tee_resolve_ip,
            expires_in_seconds: token.expires_in_seconds,
            issued_at: token.issued_at,
            expires_at: token.expires_at,
        },
        app,
    ))
}

async fn fetch_app_by_name(
    state: &AppState,
    org_id: Uuid,
    app_name: &str,
) -> Result<Option<App>, (StatusCode, Json<serde_json::Value>)> {
    sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(org_id)
        .bind(app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))
}

async fn fetch_app_by_id(
    state: &AppState,
    org_id: Uuid,
    app_id: Uuid,
) -> Result<App, (StatusCode, Json<serde_json::Value>)> {
    sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(app_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
        .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "app not found"))
}

async fn fetch_deployment_with_app(
    state: &AppState,
    org_id: Uuid,
    deployment_id: Uuid,
) -> Result<Option<(Deployment, App)>, (StatusCode, Json<serde_json::Value>)> {
    let Some(deployment) = sqlx::query_as::<_, Deployment>(
        "SELECT d.*
           FROM deployments d
           JOIN apps a ON a.id = d.app_id
          WHERE d.id = $1
            AND a.org_id = $2",
    )
    .bind(deployment_id)
    .bind(org_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
    else {
        return Ok(None);
    };
    let app = fetch_app_by_id(state, org_id, deployment.app_id).await?;
    Ok(Some((deployment, app)))
}

async fn fetch_deployment_by_external_id(
    state: &AppState,
    org_id: Uuid,
    external_id: &str,
) -> Result<Option<(Deployment, App)>, (StatusCode, Json<serde_json::Value>)> {
    let Some(deployment) = sqlx::query_as::<_, Deployment>(
        "SELECT d.*
           FROM deployments d
           JOIN apps a ON a.id = d.app_id
          WHERE a.org_id = $1
            AND d.external_id = $2
          ORDER BY d.created_at DESC
          LIMIT 1",
    )
    .bind(org_id)
    .bind(external_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
    else {
        return Ok(None);
    };
    let app = fetch_app_by_id(state, org_id, deployment.app_id).await?;
    Ok(Some((deployment, app)))
}

pub(super) fn validate_external_id(
    external_id: Option<&str>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let Some(external_id) = external_id else {
        return Ok(());
    };
    if external_id.trim() != external_id || external_id.is_empty() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "external_id must not be empty or padded with whitespace",
        ));
    }
    Ok(())
}

pub(super) fn ensure_idempotent_retry_matches(
    deployment: &Deployment,
    app: &App,
    body: &GenericDeploymentRequest,
    accepted: Option<&(String, Vec<enclava_engine::types::EgressRule>)>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if app.name != body.app.name {
        return Err(idempotency_conflict("app.name"));
    }
    let expected_provider = body.source.provider.as_str();
    let existing_provider = deployment
        .source_provider
        .as_deref()
        .or(app.source_provider.as_deref());
    if existing_provider != Some(expected_provider) {
        return Err(idempotency_conflict("source.provider"));
    }
    let existing_repository = deployment
        .source_repository
        .as_deref()
        .or(app.source_repository.as_deref());
    if existing_repository != Some(body.source.repository.as_str()) {
        return Err(idempotency_conflict("source.repository"));
    }
    if app.signer_identity_subject.as_deref() != Some(body.signing.subject.as_str()) {
        return Err(idempotency_conflict("signing.subject"));
    }
    if app.signer_identity_issuer.as_deref() != Some(body.signing.issuer.as_str()) {
        return Err(idempotency_conflict("signing.issuer"));
    }
    // Egress is compared with what this deployment recorded at acceptance, not
    // with the app, which a later deployment may have changed. Deployments
    // without a job row fall back to the app.
    let current = (app.egress_mode.as_str(), app.egress_allowlist.0.as_slice());
    let recorded = accepted.map(|(mode, rules)| (mode.as_str(), rules.as_slice()));
    let requested =
        requested_egress(&body.app).map_err(|_| idempotency_conflict("app.egress_mode"))?;
    let (expected_mode, expected_rules) = match &requested {
        Some(egress) => (egress.mode.as_str(), egress.allowlist.as_slice()),
        None => current,
    };
    let (mode, rules) = recorded.unwrap_or(current);
    if mode != expected_mode {
        return Err(idempotency_conflict("app.egress_mode"));
    }
    if rules != expected_rules {
        return Err(idempotency_conflict("app.egress_allowlist"));
    }
    if deployment
        .spec_snapshot
        .get("image")
        .and_then(serde_json::Value::as_str)
        != Some(body.workload.image.as_str())
    {
        return Err(idempotency_conflict("workload.image"));
    }
    let requested_container = body.workload.container_name.as_deref().unwrap_or("web");
    let existing_container = deployment
        .spec_snapshot
        .get("container_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("web");
    if existing_container != requested_container {
        return Err(idempotency_conflict("workload.container_name"));
    }
    let existing_resources = deployment
        .spec_snapshot
        .get("resources")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let requested_resources =
        serde_json::to_value(&body.workload.resources).unwrap_or(serde_json::Value::Null);
    if existing_resources != requested_resources {
        return Err(idempotency_conflict("workload.resources"));
    }
    let existing_profile = deployment
        .spec_snapshot
        .get("workload_security_profile")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("restricted");
    let requested_profile = body
        .security
        .workload_security_profile
        .as_deref()
        .unwrap_or("restricted");
    if existing_profile != requested_profile {
        return Err(idempotency_conflict("security.workload_security_profile"));
    }
    let existing_log_encryption = deployment
        .spec_snapshot
        .get("log_encryption")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let requested_log_encryption =
        serde_json::to_value(&body.security.log_encryption).unwrap_or(serde_json::Value::Null);
    if existing_log_encryption != requested_log_encryption {
        return Err(idempotency_conflict("security.log_encryption"));
    }
    if !customer_config_roll_hold_idempotency_matches(
        &deployment.spec_snapshot,
        body.customer_config_roll_hold_seconds,
    ) {
        return Err(idempotency_conflict("customer_config_roll_hold_seconds"));
    }
    Ok(())
}

/// Compare the caller's requested hold, not a duration recomputed from the
/// app's current status. Apply moves a running app to `creating` before a
/// lost response is retried, and that later status would turn the same
/// request into a conflict.
fn customer_config_roll_hold_idempotency_matches(
    spec_snapshot: &serde_json::Value,
    requested_seconds: Option<u32>,
) -> bool {
    let requested = serde_json::json!(requested_seconds);
    if let Some(stored_requested) = spec_snapshot.get("customer_config_roll_hold_requested_seconds")
    {
        return stored_requested == &requested;
    }
    // Rows accepted before the requested seconds were stored. A recorded
    // duration means the hold applied, so clamp without reading app status.
    // A missing duration only matches a retry that does not ask for a hold.
    let stored_hold = spec_snapshot
        .get("customer_config_roll_hold_seconds")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    if stored_hold.is_number() {
        let requested_hold = serde_json::json!(
            crate::deployment_jobs::normalize_customer_config_roll_hold_seconds(
                requested_seconds,
                true,
            )
        );
        return stored_hold == requested_hold;
    }
    requested_seconds.is_none_or(|seconds| seconds == 0)
}

fn idempotency_conflict(field: &'static str) -> (StatusCode, Json<serde_json::Value>) {
    json_error(
        StatusCode::CONFLICT,
        format!("external_id already exists with different {field}"),
    )
}

/// The egress settings a deployment states, validated.
pub(super) struct RequestedEgress {
    pub(super) allowlist: Vec<enclava_engine::types::EgressRule>,
    pub(super) mode: enclava_engine::types::EgressMode,
}

/// `None` when the request sends neither field.
pub(super) fn requested_egress(
    app: &GenericDeploymentApp,
) -> Result<Option<RequestedEgress>, (StatusCode, Json<serde_json::Value>)> {
    if app.egress_allowlist.is_none() && app.egress_mode.is_none() {
        return Ok(None);
    }
    let bad_request = |e: String| json_error(StatusCode::BAD_REQUEST, e);
    let allowlist = app.egress_allowlist.as_ref().and_then(Option::as_deref);
    let mode = app.egress_mode.as_ref().and_then(Option::as_deref);
    Ok(Some(RequestedEgress {
        allowlist: crate::routes::apps::validate_egress_allowlist(allowlist.unwrap_or_default())
            .map_err(bad_request)?,
        mode: match mode {
            Some(mode) => crate::routes::apps::validate_egress_mode(mode).map_err(bad_request)?,
            None => Default::default(),
        },
    }))
}

/// The egress a deployment was accepted with: its apply job's app snapshot.
async fn accepted_egress(
    pool: &sqlx::PgPool,
    deployment_id: Uuid,
) -> Result<Option<(String, Vec<enclava_engine::types::EgressRule>)>, sqlx::Error> {
    let row: Option<(
        String,
        sqlx::types::Json<Vec<enclava_engine::types::EgressRule>>,
    )> = sqlx::query_as(
        "SELECT payload->'app'->>'egress_mode', payload->'app'->'egress_allowlist'
           FROM deployment_apply_jobs
          WHERE deployment_id = $1
            AND payload->'app' ? 'egress_mode'
            AND payload->'app' ? 'egress_allowlist'",
    )
    .bind(deployment_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(mode, rules)| (mode, rules.0)))
}

pub(super) struct GenericAppMetadata<'a> {
    pub(super) provider: SourceProvider,
    pub(super) repository: &'a str,
    pub(super) subject: &'a str,
    pub(super) issuer: &'a str,
    pub(super) egress: Option<&'a RequestedEgress>,
}

pub(super) fn ensure_generic_app_metadata(
    mut app: App,
    metadata: GenericAppMetadata<'_>,
) -> Result<App, (StatusCode, Json<serde_json::Value>)> {
    let provider_str = metadata.provider.as_str();
    if let Some(existing) = app.source_provider.as_deref()
        && existing != provider_str
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "app source_provider does not match deployment source provider",
        ));
    }
    if let Some(existing) = app.source_repository.as_deref()
        && existing != metadata.repository
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "app source_repository does not match deployment source repository",
        ));
    }
    match (
        app.signer_identity_subject.as_deref(),
        app.signer_identity_issuer.as_deref(),
    ) {
        (Some(existing_subject), Some(existing_issuer))
            if existing_subject == metadata.subject && existing_issuer == metadata.issuer => {}
        (None, None) => {}
        _ => {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                "app pinned signer identity does not match deployment signing identity",
            ));
        }
    }

    app.source_provider = Some(provider_str.to_string());
    app.source_repository = Some(metadata.repository.to_string());
    app.signer_identity_subject = Some(metadata.subject.to_string());
    app.signer_identity_issuer = Some(metadata.issuer.to_string());
    if let Some(egress) = metadata.egress {
        app.egress_allowlist = sqlx::types::Json(egress.allowlist.clone());
        app.egress_mode = egress.mode.as_str().to_string();
    }
    Ok(app)
}
