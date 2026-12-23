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
    #[serde(default)]
    pub egress_allowlist: Vec<crate::routes::apps::CreateEgressAllowRule>,
    #[serde(default = "crate::routes::apps::default_egress_mode")]
    pub egress_mode: String,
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
            status: format!("{:?}", deployment.status).to_lowercase(),
            app_status: format!("{:?}", app.status).to_lowercase(),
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

/// The app's persisted memory limit, boxed like every other read the
/// preflight gained (see [`crate::workload_recipe::Boxed`]).
fn persisted_memory_limit(
    db: &sqlx::PgPool,
    app_id: Uuid,
) -> crate::workload_recipe::Boxed<'_, super::RouteResult<String>> {
    Box::pin(async move {
        Ok(
            sqlx::query_scalar("SELECT memory_limit FROM app_resources WHERE app_id = $1")
                .bind(app_id)
                .fetch_optional(db)
                .await
                .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
                .unwrap_or_else(|| "1Gi".to_string()),
        )
    })
}

/// The pod shape a preflighted descriptor is held to, with recipes on.
struct PreflightShape {
    /// The RuntimeClass the descriptor must name.
    runtime_class: String,
    recipe: enclava_engine::manifest::shape::Recipe,
    /// The recorded render inputs the deployment will carry: this
    /// preflight's decision, or the ones of the deployment it repeats.
    /// `None` when it will render formula 0, like the deployment it repeats.
    recorded: Option<enclava_engine::manifest::shape::RenderInputs>,
}

/// Decide what one preflighted descriptor is held to.
///
/// A descriptor whose unlock mode differs from the app's stored one can only
/// be meant for the unlock-mode transition: a deploy refuses it. That route
/// repeats the app's newest deployment generation, same image and same
/// resources, with the render inputs that generation recorded, and resolves
/// nothing. The preflight does the same for it: no recipe is decided, the
/// image is not sized, and neither the cluster nor the registry is read. A
/// transition descriptor for another image than that generation runs is
/// refused, as the route refuses it.
///
/// Every other descriptor is for a deployment, which decides
/// ([`crate::workload_recipe::decide`]).
///
/// Boxed in the callee (see [`crate::workload_recipe::Boxed`]).
fn preflight_shape<'a>(
    state: &'a AppState,
    app: &'a App,
    descriptor: &'a enclava_common::descriptor::DeploymentDescriptor,
    follows_class_answer: bool,
    image_bound: std::num::NonZeroU32,
) -> crate::workload_recipe::Boxed<'a, super::RouteResult<Box<PreflightShape>>> {
    Box::pin(async move {
        if descriptor.unlock_mode != crate::signing_service::app_unlock_mode(app.unlock_mode) {
            let Some((source_deployment_id, _, source_image_digest, _)) =
                crate::routes::unlock::newest_deployment_generation(&state.db, app.id)
                    .await
                    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?
            else {
                return Err(json_error(
                    StatusCode::CONFLICT,
                    "app has no deployment generation",
                ));
            };
            // The transition repeats that generation's image. A descriptor
            // for another digest is one no route accepts, so it gets here
            // the answer the transition route gives it, before the caller
            // acts on a policy for it.
            if source_image_digest.as_deref() != Some(descriptor.image_digest.as_str()) {
                return Err(signing_error_response(
                    crate::signing_service::SigningServiceError::Mismatch("image_digest".into()),
                    None,
                ));
            }
            let carried = crate::deployment_jobs::load_stored_render(
                &state.db,
                source_deployment_id,
                app.id,
                app.org_id,
            )
            .await
            .map_err(|error| match error {
                crate::deployment_jobs::DeploymentJobError::Db(_) => {
                    json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
                }
                _ => json_error(
                    StatusCode::CONFLICT,
                    "current deployment generation has no readable apply payload",
                ),
            })?;
            return Ok(Box::new(match carried {
                Some(render) => PreflightShape {
                    runtime_class: render.runtime_class.clone(),
                    recipe: render.recipe,
                    recorded: Some(render),
                },
                // The generation recorded nothing: the transition renders
                // formula 0 from the persisted limit, as that generation
                // did, and holds its descriptor to that class.
                None => {
                    let limit = persisted_memory_limit(&state.db, app.id).await?;
                    let runtime_class =
                        crate::deploy::RenderSource::Legacy.descriptor_runtime_class(state, &limit);
                    PreflightShape {
                        recipe: enclava_engine::manifest::shape::RenderInputs::legacy(
                            &limit,
                            &runtime_class,
                        )
                        .recipe,
                        runtime_class,
                        recorded: None,
                    }
                }
            }));
        }

        // The limit this deployment would run with: the descriptor's own,
        // or the app's persisted one when the draft names none.
        let memory_limit = match descriptor
            .oci_runtime_spec
            .resources
            .limits
            .iter()
            .find(|limit| limit.name == "memory")
        {
            Some(limit) => limit.value.clone(),
            None => persisted_memory_limit(&state.db, app.id).await?,
        };
        let decided = crate::workload_recipe::decide(crate::workload_recipe::LiveDecision {
            state,
            org_id: app.org_id,
            app_id: Some(app.id),
            image_bound_bytes: u64::from(image_bound.get()),
            memory_limit: &memory_limit,
            // A security context that matches no profile is not a read-only
            // root; the signing service judges it next.
            profile: super::signed_descriptor_profile(descriptor)
                .unwrap_or(enclava_engine::types::WorkloadSecurityProfile::RootfulSudo),
            class: if follows_class_answer {
                crate::workload_recipe::ClassRequest::Negotiable
            } else {
                crate::workload_recipe::ClassRequest::Fixed(&descriptor.expected_runtime_class)
            },
            image_ref: &descriptor.image_ref,
            image_digest: &descriptor.image_digest,
        })
        .await
        .map_err(|error| match error {
            crate::workload_recipe::DecisionError::Database => {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
            }
            crate::workload_recipe::DecisionError::AppNotFound => {
                json_error(StatusCode::NOT_FOUND, "app not found")
            }
            crate::workload_recipe::DecisionError::Refused(
                crate::workload_recipe::RecipeRefusal::ClassNotAccepted { expected },
            ) => crate::workload_recipe::legacy_client_class_refusal(&expected),
            crate::workload_recipe::DecisionError::Refused(refusal) => {
                crate::workload_recipe::refusal_response(&refusal)
                    .expect("every other refusal has a response")
            }
        })?;
        // A preflight records nothing: only the decision is read.
        let (_, resolved) = *decided;
        Ok(Box::new(PreflightShape {
            runtime_class: resolved.render.runtime_class.clone(),
            recipe: resolved.recipe,
            recorded: Some(resolved.render),
        }))
    })
}

/// POST /apps/{name}/agent-policy -- authenticated genpolicy preflight broker.
///
/// The future is built and boxed here, so the router and the internal relay
/// hold a pointer to it rather than the future itself (see
/// [`crate::workload_recipe::Boxed`]).
pub fn generate_agent_policy(
    auth: AuthContext,
    state: State<AppState>,
    app_name: Path<String>,
    body: Json<AgentPolicyRequest>,
) -> crate::workload_recipe::Boxed<'static, super::RouteResult<Json<AgentPolicyResponse>>> {
    Box::pin(generate_agent_policy_unboxed(auth, state, app_name, body))
}

async fn generate_agent_policy_unboxed(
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

    // With recipes on, the descriptor is held to the pod shape its
    // deployment will render with ([`preflight_shape`]). A caller that
    // follows the answer is told the class when it drafted another one,
    // before the signing service is called; a caller that does not is held
    // to its draft. With recipes off nothing here runs and the preflight is
    // what it always was.
    let shape = match state.tuned_recipe_image_bound {
        None => None,
        Some(image_bound) => Some(
            preflight_shape(
                &state,
                &app,
                &descriptor,
                body.supports_runtime_class_resolution,
                image_bound,
            )
            .await?,
        ),
    };
    if let Some(shape) = shape.as_deref()
        && descriptor.expected_runtime_class != shape.runtime_class
    {
        if !body.supports_runtime_class_resolution {
            return Err(crate::workload_recipe::legacy_client_class_refusal(
                &shape.runtime_class,
            ));
        }
        return Ok(Json(AgentPolicyResponse {
            agent_policy_text: None,
            agent_policy_sha256: None,
            genpolicy_version_pin: None,
            log_encryption: None,
            pod_supplemental_groups: None,
            expected_runtime_class: Some(shape.runtime_class.clone()),
            workload_recipe: Some(shape.recipe.as_str().to_string()),
        }));
    }

    let signing_service = state.signing_service.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"error": "platform signing service is not configured"})),
    ))?;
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
        })
        .await
        .map_err(|e| signing_error_response(e, None))?;

    // A signing service that still follows the memory limit returns, for a
    // tuned pod at 512Mi and up, a policy Kata would refuse the pod under.
    // Say so here, while nothing is signed and the running pod is untouched.
    if let Some(render) = shape.as_deref().and_then(|shape| shape.recorded.as_ref())
        && !crate::workload_recipe::policy_covers_render(&response.agent_policy_text, render)
    {
        return Err(crate::workload_recipe::signing_service_outdated_refusal());
    }
    // Only a caller that announced class resolution reads the echo; every
    // other caller gets the answer it always got.
    let echo = shape
        .as_deref()
        .filter(|_| body.supports_runtime_class_resolution);

    Ok(Json(AgentPolicyResponse {
        agent_policy_text: Some(response.agent_policy_text),
        agent_policy_sha256: Some(response.agent_policy_sha256),
        genpolicy_version_pin: Some(response.genpolicy_version_pin),
        log_encryption,
        pod_supplemental_groups: response.pod_supplemental_groups,
        expected_runtime_class: echo.map(|shape| shape.runtime_class.clone()),
        workload_recipe: echo.map(|shape| shape.recipe.as_str().to_string()),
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
        ensure_idempotent_retry_matches(&deployment, &app, &body)?;
        let mut response = GenericDeploymentResponse::from_deployment(deployment, &app);
        // Replay the stored expiry and the database-clock remainder so a
        // lost-response retry keeps the original deadline instead of a
        // fresh hold window.
        response.customer_config_hold = open_hold.is_some();
        response.customer_config_hold_until = open_hold.map(|hold| hold.until);
        response.customer_config_hold_remaining_ms = open_hold.map(|hold| hold.remaining_ms);
        return Ok((StatusCode::OK, Json(response)));
    }

    let normalized_egress_allowlist =
        crate::routes::apps::validate_egress_allowlist(&body.app.egress_allowlist)
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, e))?;
    let normalized_egress_mode = crate::routes::apps::validate_egress_mode(&body.app.egress_mode)
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, e))?;

    let (app, app_mutation) = match fetch_app_by_name(&state, auth.org_id, &body.app.name).await? {
        Some(app) => (
            ensure_generic_app_metadata(
                app,
                GenericAppMetadata {
                    provider: body.source.provider,
                    repository: &body.source.repository,
                    subject: &body.signing.subject,
                    issuer: &body.signing.issuer,
                    egress_allowlist: &normalized_egress_allowlist,
                    egress_mode: normalized_egress_mode,
                },
            )?,
            super::AppMutation::UpdateGenericMetadata,
        ),
        None if body.app.create_if_missing => {
            let create = crate::routes::apps::CreateAppRequest {
                name: body.app.name.clone(),
                unlock_mode: body.app.unlock_mode.clone(),
                bootstrap_pubkey_hash: body.app.bootstrap_pubkey_hash.clone(),
                signer_identity_subject: Some(body.signing.subject.clone()),
                signer_identity_issuer: Some(body.signing.issuer.clone()),
                source_provider: Some(body.source.provider),
                source_repository: Some(body.source.repository.clone()),
                egress_allowlist: body.app.egress_allowlist.clone(),
                egress_mode: normalized_egress_mode.as_str().to_string(),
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
    let requested_egress =
        crate::routes::apps::validate_egress_allowlist(&body.app.egress_allowlist)
            .map_err(|_| idempotency_conflict("app.egress_allowlist"))?;
    if app.egress_allowlist.0 != requested_egress {
        return Err(idempotency_conflict("app.egress_allowlist"));
    }
    let requested_egress_mode = crate::routes::apps::validate_egress_mode(&body.app.egress_mode)
        .map_err(|_| idempotency_conflict("app.egress_mode"))?;
    if app.egress_mode != requested_egress_mode.as_str() {
        return Err(idempotency_conflict("app.egress_mode"));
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

struct GenericAppMetadata<'a> {
    provider: SourceProvider,
    repository: &'a str,
    subject: &'a str,
    issuer: &'a str,
    egress_allowlist: &'a [enclava_engine::types::EgressRule],
    egress_mode: enclava_engine::types::EgressMode,
}

fn ensure_generic_app_metadata(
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
    app.egress_allowlist = sqlx::types::Json(metadata.egress_allowlist.to_vec());
    app.egress_mode = metadata.egress_mode.as_str().to_string();
    Ok(app)
}
