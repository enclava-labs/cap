use super::*;

/// The server's app `id` must be a UUID; a non-UUID (observed: the app name
/// served for rows without a CAP identity yet) otherwise surfaces as a raw
/// uuid crate error with no field or remediation context.
fn parse_app_id(id: &str) -> Result<Uuid, Box<dyn std::error::Error>> {
    Uuid::parse_str(id).map_err(|err| {
        format!(
            "app id returned by the platform is not a UUID (got {id:?}; {err}) -- the app row may be incomplete; retry the deploy once any app quota or in-flight operation clears, or contact the operator if it persists"
        )
        .into()
    })
}

fn parse_hex32(name: &str, value: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(value.trim())?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{name} must be 32 bytes, got {}", bytes.len()).into())
}

fn env_hex32(name: &str) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    std::env::var(name)
        .ok()
        .map(|value| parse_hex32(name, &value))
        .transpose()
}

fn confirmed_bootstrap_state(state: &str) -> bool {
    matches!(state, "bootstrapped" | "already-bootstrapped")
}

pub(crate) fn platform_release_from_deployment_context(
    deployment_context: &DeploymentContextResponse,
    api_url: &str,
) -> Result<Option<PlatformRelease>, Box<dyn std::error::Error>> {
    let profile = enclava_common::release_profiles::bundled()?.for_api(api_url)?;
    platform_release_from_deployment_context_with_verifier(deployment_context, |envelope| {
        verify_envelope(envelope, profile)
    })
}

pub(crate) async fn fetch_verified_platform_release(
    api: &ApiClient,
    paths: &enclava_cli::config::CliPaths,
) -> Result<(DeploymentContextResponse, PlatformRelease), Box<dyn std::error::Error>> {
    enclava_common::release_profiles::bundled()?.for_api(api.origin())?;
    let deployment_context = api.deployment_context().await?;
    let release = verified_platform_release(&deployment_context, api.origin(), paths)?;
    Ok((deployment_context, release))
}

/// Verify the release a deployment context carries for `api_origin`: the
/// whole of [`fetch_verified_platform_release`] after the context is read.
pub(crate) fn verified_platform_release(
    deployment_context: &DeploymentContextResponse,
    api_origin: &str,
    paths: &enclava_cli::config::CliPaths,
) -> Result<PlatformRelease, Box<dyn std::error::Error>> {
    let release = match platform_release_from_deployment_context(deployment_context, api_origin)? {
        Some(release) => {
            enclava_cli::platform_release::enforce_release_not_older_than_last_accepted(
                &paths.api_release_baseline,
                api_origin,
                &release,
            )?;
            release
        }
        None => {
            // Once this API has served a signed release, omitting the
            // envelope is a compromise signal, not a normal fallback: fail
            // closed instead of signing against the bundled release (whose
            // measurements may not match what the cluster runs).
            if enclava_cli::platform_release::api_served_release_before(
                &paths.api_release_baseline,
                api_origin,
            )? {
                return Err(format!(
                    "platform API previously served a signed release but now omits it; refusing to fall back. \
                     If the API intentionally stopped serving releases, remove {} after verifying with the operator.",
                    paths.api_release_baseline.display()
                )
                .into());
            }
            PlatformRelease::load_verified(api_origin)?
        }
    };
    // cap#196: refuse to sign against a platform whose cc_init_data byte
    // contract this CLI does not pin. Absence (older platform, or the hosted
    // fallback that omits the field) is compatible — failing closed would
    // brick every new CLI until the API rolls out. The hosted proxy forwards
    // this JSON raw (`cli_deployment_context` returns the CAP body unchanged),
    // so a published skew reaches hosted signers without a PaaS schema change.
    enclava_engine::manifest::cc_init_data::require_compatible_cc_init_data_contract(
        deployment_context.cc_init_data_contract_version,
    )
    .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
    Ok(release)
}

pub(crate) fn platform_release_from_deployment_context_with_verifier<Verify, Err>(
    deployment_context: &DeploymentContextResponse,
    verify: Verify,
) -> Result<Option<PlatformRelease>, Box<dyn std::error::Error>>
where
    Verify: FnOnce(PlatformReleaseEnvelope) -> Result<PlatformRelease, Err>,
    Err: std::fmt::Display,
{
    let Some(envelope) = deployment_context.platform_release_envelope.clone() else {
        return Ok(None);
    };
    let release = verify(envelope).map_err(|err| {
        format!("platform deployment context included an invalid platform_release_envelope: {err}")
    })?;
    let expected_release_id = deployment_context
        .current_platform_release_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(expected) = expected_release_id
        .filter(|expected| *expected != release.platform_release_version.as_str())
    {
        return Err(format!(
            "platform deployment context release id `{expected}` does not match signed release `{}`",
            release.platform_release_version
        )
        .into());
    }
    Ok(Some(release))
}

fn parse_pubkey(hex_in: &str) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_in)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "pubkey must decode to 32 bytes")?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

fn keyring_envelope_from_response(
    response: OrgKeyringResponse,
) -> Result<OrgKeyringEnvelope, Box<dyn std::error::Error>> {
    let sig_bytes: [u8; 64] = hex::decode(response.signature)?
        .try_into()
        .map_err(|_| "API returned org keyring signature with invalid length")?;
    Ok(OrgKeyringEnvelope {
        keyring: serde_json::from_value(response.keyring_payload)?,
        signature: ed25519_dalek::Signature::from_bytes(&sig_bytes),
        signing_pubkey: parse_pubkey(&response.signing_pubkey)?,
    })
}

pub(crate) struct ActiveUserOrg {
    pub(crate) user_id: Uuid,
    pub(crate) org_id: Uuid,
    pub(crate) org_name: String,
}

pub(crate) async fn resolve_current_user_org(
    api: &ApiClient,
) -> Result<ActiveUserOrg, Box<dyn std::error::Error>> {
    let me = api.get_current_user().await?;
    Ok(ActiveUserOrg {
        user_id: Uuid::parse_str(&me.user_id)?,
        org_id: Uuid::parse_str(&me.active_org.id)?,
        org_name: me.active_org.name,
    })
}

async fn register_public_key(
    api: &ApiClient,
    public: &VerifyingKey,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = api
        .register_public_key(&RegisterPublicKeyRequest {
            public_key: hex::encode(public.to_bytes()),
            label: Some("enclava-cli-owner".to_string()),
        })
        .await?;
    Ok(())
}

pub(crate) async fn ensure_manual_deploy_keyring(
    api: &ApiClient,
    paths: &CliPaths,
    require_signing_service: bool,
) -> Result<(Uuid, String, keys::UserSigningKey), Box<dyn std::error::Error>> {
    let active = resolve_current_user_org(api).await?;
    let user_id = active.user_id;
    let org_id = active.org_id;
    let org_name = active.org_name.clone();
    let seed = keys::load_recovery_seed(paths)?.ok_or(
        "signing authority is not set up; run `enclava key setup --backup-out <offline-backup.json>` first",
    )?;
    let owner_key = keys::derive_org_owner_key(user_id, org_id, &seed)?;
    register_public_key(api, &owner_key.public).await?;

    let trusted_owner = load_trusted_owner(&org_id)?;
    if let (Some(trusted_owner), Ok(local_envelope)) =
        (trusted_owner.as_ref(), load_keyring_envelope(&org_id))
    {
        verify_keyring(&local_envelope, trusted_owner)?;
    }

    match api.get_org_keyring(&org_name).await {
        Ok(response) => {
            let envelope = keyring_envelope_from_response(response)?;
            if trusted_owner.is_none()
                && envelope.signing_pubkey.to_bytes() != owner_key.public.to_bytes()
            {
                return Err(
                    "remote org keyring is owned by a different key; restore the matching recovery seed or use org keyring commands"
                        .into(),
                );
            }
            let keyring = verify_keyring(
                &envelope,
                trusted_owner.as_ref().unwrap_or(&owner_key.public),
            )?;
            if !member_allows_deploy(keyring, &owner_key.public) {
                return Err(
                    "current CLI signing key is not an owner/admin/deployer in the org keyring"
                        .into(),
                );
            }
            if trusted_owner.is_none() {
                store_trusted_owner(&org_id, &owner_key.public)?;
            }
            store_keyring_envelope(&org_id, &envelope)?;
        }
        Err(enclava_cli::api_client::ApiError::Api { status: 404, .. }) => {
            return Err(
                "organization signing authority is missing; run `enclava key setup --backup-out <offline-backup.json>` first"
                    .into(),
            );
        }
        Err(err) => return Err(err.into()),
    }

    let signing_owner = match api
        .bootstrap_signing_service_owner(
            &org_name,
            &BootstrapSigningServiceRequest {
                owner_pubkey_hex: hex::encode(owner_key.public.to_bytes()),
            },
        )
        .await
    {
        Ok(response) => Some(response),
        Err(enclava_cli::api_client::ApiError::Api { status: 503, .. })
            if !require_signing_service =>
        {
            None
        }
        Err(err) => return Err(err.into()),
    };
    let Some(signing_owner) = signing_owner else {
        return Ok((org_id, org_name, owner_key));
    };
    if signing_owner.org_id != org_id.to_string()
        || !confirmed_bootstrap_state(&signing_owner.state)
        // `owner_pubkey_fingerprint` is hex(raw pubkey) by cross-repo contract
        // (see enclava-api signing_service.rs docs) — not a digest.
        || signing_owner.owner_pubkey_fingerprint != hex::encode(owner_key.public.to_bytes())
    {
        return Err(
            "policy signing service did not confirm the expected organization owner authority"
                .into(),
        );
    }
    Ok((org_id, org_name, owner_key))
}

fn render_trustee_policy(
    template: &str,
    descriptor: &enclava_cli::descriptor::DeploymentDescriptor,
) -> Result<String, Box<dyn std::error::Error>> {
    let replacements = [
        (
            "{{init_data_hash}}",
            hex::encode(descriptor.expected_cc_init_data_hash),
        ),
        ("{{image_digest}}", descriptor.image_digest.clone()),
        (
            "{{signer_subject}}",
            descriptor.signer_identity.subject.clone(),
        ),
        (
            "{{signer_issuer}}",
            descriptor.signer_identity.issuer.clone(),
        ),
        ("{{namespace}}", descriptor.namespace.clone()),
        ("{{service_account}}", descriptor.service_account.clone()),
        ("{{identity_hash}}", hex::encode(descriptor.identity_hash)),
        (
            "{{kbs_resource_path}}",
            descriptor.kbs_resource_path.clone(),
        ),
    ];

    let mut rendered = template.to_string();
    for (needle, value) in replacements {
        if value.is_empty()
            || value
                .bytes()
                .any(|byte| matches!(byte, b'"' | b'\\' | b'\n' | b'\r'))
        {
            return Err(format!("invalid Rego template slot value for {needle}").into());
        }
        rendered = rendered.replace(needle, &value);
    }
    if rendered.contains("{{") {
        return Err("unrendered Rego template slot remains in platform release".into());
    }
    Ok(rendered)
}

pub(crate) struct ConfidentialAppForCcHash<'a> {
    pub(crate) image: enclava_common::image::ImageRef,
    /// The (post-discovery-merge) descriptor's declared pod supplemental
    /// groups (contract v1, policy-templates#23).
    pub(crate) pod_supplemental_groups: Option<Vec<i64>>,
    pub(crate) deployment_id: Uuid,
    pub(crate) release: &'a PlatformRelease,
    pub(crate) workload_artifact_binding: WorkloadArtifactBinding,
    pub(crate) generated_agent_policy: GeneratedAgentPolicy,
    pub(crate) deployment_context: DeploymentContextResponse,
    pub(crate) unlock_mode: &'a str,
    pub(crate) tenant_id: String,
    pub(crate) tenant_instance_identity_hash: [u8; 32],
    pub(crate) bootstrap_owner_pubkey_hash: String,
    pub(crate) workload_security_profile: WorkloadSecurityProfile,
    pub(crate) log_encryption: Option<LogEncryptionConfig>,
}

pub(crate) fn confidential_app_for_cc_hash(
    app: &AppResponse,
    app_config: &AppConfig,
    params: ConfidentialAppForCcHash<'_>,
) -> Result<ConfidentialApp, Box<dyn std::error::Error>> {
    let ConfidentialAppForCcHash {
        image,
        pod_supplemental_groups,
        deployment_id,
        release,
        workload_artifact_binding,
        generated_agent_policy,
        deployment_context,
        unlock_mode,
        tenant_id,
        tenant_instance_identity_hash,
        bootstrap_owner_pubkey_hash,
        workload_security_profile,
        log_encryption,
    } = params;
    // cap#196: every producer of expected_cc_init_data_hash must refuse a
    // published engine-contract skew before hashing. Sibling of the check in
    // fetch_verified_platform_release, for callers that already hold a context.
    enclava_engine::manifest::cc_init_data::require_compatible_cc_init_data_contract(
        deployment_context.cc_init_data_contract_version,
    )
    .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
    // Trust-anchor parity (the seal-claim rule): the anchors are rendered
    // into cc_init_data from the platform's installed value, so install
    // the API's published value — absence included, the deployment context
    // is authoritative for both — before hashing or producers of
    // `expected_cc_init_data_hash` diverge.
    enclava_engine::manifest::cc_init_data::set_tls_certificate_trust_anchors_pem(
        deployment_context
            .tls_certificate_trust_anchors_pem
            .as_deref(),
    );
    let api_signing_pubkey = deployment_context.api_signing_pubkey.trim().to_string();
    if api_signing_pubkey.is_empty() {
        return Err("platform deployment context did not include api_signing_pubkey".into());
    }

    let unlock_mode = match unlock_mode {
        "password" => UnlockMode::Password,
        "auto" | "auto-unlock" => UnlockMode::Auto,
        other => return Err(format!("unsupported unlock mode {other}").into()),
    };

    Ok(ConfidentialApp {
        render: None,
        app_id: parse_app_id(&app.id)?,
        deployment_id,
        name: app.name.clone(),
        namespace: app.namespace.clone(),
        instance_id: app.instance_id.clone(),
        tenant_id,
        bootstrap_owner_pubkey_hash,
        tenant_instance_identity_hash: hex::encode(tenant_instance_identity_hash),
        service_account: app
            .service_account
            .clone()
            .unwrap_or_else(|| format!("cap-{}-sa", app.name)),
        image_pull_secret_name: None,
        signer_identity_subject: app.signer_identity_subject.clone(),
        signer_identity_issuer: app.signer_identity_issuer.clone(),
        containers: vec![Container {
            name: "web".to_string(),
            image,
            port: Some(app_config.app.port),
            command: None,
            env: HashMap::new(),
            storage_paths: app_config.storage.paths.clone(),
            workload_security_profile,
            is_primary: true,
        }],
        storage: StorageSpec::new(&app_config.storage.size, &app_config.storage.tls_size),
        unlock_mode,
        domain: DomainSpec {
            platform_domain: app.domain.clone(),
            tee_domain: app.tee_domain.clone().unwrap_or_else(|| app.domain.clone()),
            custom_domain: app.custom_domain.clone(),
        },
        api_signing_pubkey,
        api_url: String::new(),
        resources: ResourceLimits {
            cpu: app_config.resources.cpu.clone(),
            memory: app_config.resources.memory.clone(),
        },
        attestation: AttestationConfig {
            proxy_image: enclava_common::image::ImageRef::parse(&release.attestation_proxy_image)?,
            caddy_image: enclava_common::image::ImageRef::parse(&release.caddy_ingress_image)?,
            acme_ca_url: release.tenant_caddy_acme_ca.clone(),
            caddy_tls_mode: release
                .tenant_caddy_tls_mode
                .parse::<enclava_engine::types::CaddyTlsMode>()
                .map_err(|err| format!("platform release tenant_caddy_tls_mode: {err}"))?,
            trustee_policy_read_available: true,
            workload_artifacts_url: None,
            tls_certificate_broker_url: tls_certificate_broker_url_for_cc_hash(
                release,
                &deployment_context,
            )?,
            amd_kds_base_url: None,
            trustee_policy_url: None,
            local_workload_artifacts_json: Some("{}".to_string()),
            local_trustee_policy_json: Some("{}".to_string()),
            platform_trustee_policy_pubkey_hex: Some(
                release.platform_trustee_policy_pubkey_hex.clone(),
            ),
            signing_service_pubkey_hex: Some(release.signing_service_pubkey_hex.clone()),
            verification_material: None,
        },
        egress_mode: enclava_engine::types::EgressMode::Restricted,
        pod_supplemental_groups,
        public_internet_egress_excluded_cidrs: Vec::new(),
        allow_internal_egress: false,
        egress_allowlist: Vec::new(),
        log_encryption,
        workload_artifact_binding: Some(workload_artifact_binding),
        generated_agent_policy: Some(generated_agent_policy),
    })
}

fn tls_certificate_broker_url_for_cc_hash(
    release: &PlatformRelease,
    deployment_context: &DeploymentContextResponse,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let mode = release
        .tenant_caddy_tls_mode
        .parse::<enclava_engine::types::CaddyTlsMode>()
        .map_err(|err| format!("platform release tenant_caddy_tls_mode: {err}"))?;
    if mode != enclava_engine::types::CaddyTlsMode::Dns01Broker {
        return Ok(None);
    }

    let url = deployment_context
        .tls_certificate_broker_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or("platform deployment context did not include tls_certificate_broker_url for dns01-broker release")?;
    Ok(Some(url.to_string()))
}

/// What the two preflight capabilities of a deployment context allow this
/// CLI to announce. Both false is the legacy single-call flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreflightCapabilities {
    pub(crate) pod_supplemental_groups: bool,
    pub(crate) runtime_class_resolution: bool,
}

impl PreflightCapabilities {
    pub(crate) fn of(context: &DeploymentContextResponse) -> Self {
        Self {
            pod_supplemental_groups: context.pod_supplemental_groups_supported,
            runtime_class_resolution: context.runtime_class_resolution_supported,
        }
    }

    pub(crate) fn request(
        self,
        descriptor: enclava_cli::descriptor::DeploymentDescriptor,
    ) -> AgentPolicyRequest {
        AgentPolicyRequest {
            descriptor,
            supports_pod_supplemental_groups: self.pod_supplemental_groups,
            supports_runtime_class_resolution: self.runtime_class_resolution,
        }
    }
}

async fn fetch_agent_policy_answer(
    api: &ApiClient,
    release: &PlatformRelease,
    descriptor: &enclava_cli::descriptor::DeploymentDescriptor,
    capabilities: PreflightCapabilities,
) -> Result<AgentPolicyAnswer, Box<dyn std::error::Error>> {
    let response = api
        .generate_agent_policy(
            &descriptor.app_name,
            &capabilities.request(descriptor.clone()),
        )
        .await?;
    verified_agent_policy_answer(response, release)
}

/// One verified /agent-policy answer.
pub(crate) enum AgentPolicyAnswer {
    Policy(GeneratedAgentPolicyFetch),
    /// The API decided another RuntimeClass than the descriptor names. No
    /// policy was generated: set the class and ask again.
    RuntimeClass(String),
}

/// Check one /agent-policy answer against the verified release.
pub(crate) fn verified_agent_policy_answer(
    response: AgentPolicyResponse,
    release: &PlatformRelease,
) -> Result<AgentPolicyAnswer, Box<dyn std::error::Error>> {
    let (agent_policy_text, agent_policy_sha256, genpolicy_version_pin) = match (
        response.agent_policy_text,
        response.agent_policy_sha256,
        response.genpolicy_version_pin,
    ) {
        (Some(text), Some(sha256), Some(pin)) => (text, sha256, pin),
        (None, None, None) => {
            return match response.expected_runtime_class {
                Some(class) => Ok(AgentPolicyAnswer::RuntimeClass(class)),
                None => Err(
                    "the agent-policy answer carries neither a policy nor a runtime class".into(),
                ),
            };
        }
        _ => return Err("the agent-policy answer carries an incomplete policy".into()),
    };
    if genpolicy_version_pin != release.genpolicy_version {
        return Err(format!(
            "policy signing service genpolicy version {} does not match signed platform release {}",
            genpolicy_version_pin, release.genpolicy_version
        )
        .into());
    }
    let policy_sha256: [u8; 32] =
        hex::decode(&agent_policy_sha256)?
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                format!("agent_policy_sha256 must be 32 bytes, got {}", bytes.len())
            })?;
    let actual: [u8; 32] = Sha256::digest(agent_policy_text.as_bytes()).into();
    if actual != policy_sha256 {
        return Err("policy signing service returned agent_policy_sha256 that does not match agent_policy_text".into());
    }
    Ok(AgentPolicyAnswer::Policy(GeneratedAgentPolicyFetch {
        policy: GeneratedAgentPolicy {
            policy_text: agent_policy_text,
            policy_sha256,
            genpolicy_version_pin,
        },
        log_encryption: response.log_encryption,
        pod_supplemental_groups: response.pod_supplemental_groups,
        runtime_class: response.expected_runtime_class,
    }))
}

/// The class written into the signed init-data. Where the API resolves the
/// class, it is the one on the descriptor: the API renders the pod with
/// exactly that class, so both producers hash the same bytes. Every other
/// API re-derives the class from the memory limit, and so does this CLI,
/// exactly as before.
pub(crate) fn init_data_runtime_class(
    api_resolves_runtime_class: bool,
    descriptor: &enclava_cli::descriptor::DeploymentDescriptor,
    memory_limit: &str,
) -> String {
    if api_resolves_runtime_class {
        descriptor.expected_runtime_class.clone()
    } else {
        enclava_engine::manifest::shape::runtime_class_for(
            memory_limit,
            &cc_init_data::runtime_class(),
        )
    }
}

/// Set the RuntimeClass the API decided for the app on the descriptor, so
/// everything signed afterwards binds it. Only the two classes a platform
/// release can run are taken: the release's own, and the small class. On the
/// small class the pod requests its whole memory limit (the VM pins it), so
/// the signed memory request becomes the limit; on the release class it is
/// what it always was.
pub(crate) fn apply_resolved_runtime_class(
    descriptor: &mut enclava_cli::descriptor::DeploymentDescriptor,
    release: &PlatformRelease,
    runtime_class: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let small = enclava_engine::manifest::shape::SMALL_RUNTIME_CLASS;
    if runtime_class != release.expected_runtime_class && runtime_class != small {
        return Err(format!(
            "the platform answered the runtime class {runtime_class:?}, which the signed \
             platform release does not run; refusing to sign for it"
        )
        .into());
    }
    let resources = &mut descriptor.oci_runtime_spec.resources;
    let memory_limit = resources
        .limits
        .iter()
        .find(|limit| limit.name == "memory")
        .map(|limit| limit.value.clone())
        .ok_or("the descriptor declares no memory limit")?;
    let memory_request = if runtime_class == small {
        memory_limit
    } else {
        enclava_engine::manifest::shape::app_memory_request(&memory_limit)
    };
    match resources
        .requests
        .iter_mut()
        .find(|request| request.name == "memory")
    {
        Some(request) => request.value = memory_request,
        None => return Err("the descriptor declares no memory request".into()),
    }
    descriptor.expected_runtime_class = runtime_class.to_string();
    Ok(())
}

/// One /agent-policy call's verified outcome.
pub(crate) struct GeneratedAgentPolicyFetch {
    pub(crate) policy: GeneratedAgentPolicy,
    pub(crate) log_encryption: Option<LogEncryptionConfig>,
    /// Contract v1 (policy-templates#23): Some ONLY when the signing
    /// service ran the guest-pull group discovery for this call.
    pub(crate) pod_supplemental_groups: Option<Vec<i64>>,
    /// The RuntimeClass the API says this policy was generated for, when it
    /// echoes one.
    pub(crate) runtime_class: Option<String>,
}

impl GeneratedAgentPolicyFetch {
    /// A policy generated for another class than the descriptor names would
    /// be signed over a pod it does not describe: refuse it.
    pub(crate) fn for_descriptor(
        self,
        descriptor: &enclava_cli::descriptor::DeploymentDescriptor,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match self.runtime_class.as_deref() {
            Some(class) if class != descriptor.expected_runtime_class => Err(format!(
                "the platform generated the policy for the runtime class {class:?}, not the \
                 {:?} the descriptor names",
                descriptor.expected_runtime_class
            )
            .into()),
            _ => Ok(self),
        }
    }
}

/// One preflight call that must answer a policy for the descriptor as it
/// stands.
async fn fetch_generated_agent_policy(
    api: &ApiClient,
    release: &PlatformRelease,
    descriptor: &enclava_cli::descriptor::DeploymentDescriptor,
    capabilities: PreflightCapabilities,
) -> Result<GeneratedAgentPolicyFetch, Box<dyn std::error::Error>> {
    match fetch_agent_policy_answer(api, release, descriptor, capabilities).await? {
        AgentPolicyAnswer::Policy(fetched) => fetched.for_descriptor(descriptor),
        AgentPolicyAnswer::RuntimeClass(_) => {
            Err("the platform answered a runtime class where a policy was expected".into())
        }
    }
}

/// Fetch the generated agent policy for the FINAL descriptor, following the
/// platform's two preflight answers that change it first:
///
/// - Class resolution: when the platform decided another RuntimeClass than
///   the descriptor names, it answers only that class. The CLI sets it
///   ([`apply_resolved_runtime_class`]) and RE-CALLS.
/// - Contract v1 (policy-templates#23): when the signing service reports
///   discovered guest-pull groups, canonicalize + validate them, set them on
///   the descriptor, and RE-CALL.
///
/// Only the last call's policy is returned (its agent_policy_sha256 is
/// verified on the way in); the caller computes every hash AFTER this
/// function so the signed artifacts bind the final descriptor. With both
/// capabilities false this is the legacy single call and neither field is
/// ever sent.
pub(crate) async fn fetch_policy_with_group_discovery(
    api: &ApiClient,
    release: &PlatformRelease,
    descriptor: &mut enclava_cli::descriptor::DeploymentDescriptor,
    capabilities: PreflightCapabilities,
) -> Result<(GeneratedAgentPolicy, Option<LogEncryptionConfig>), Box<dyn std::error::Error>> {
    let first = match fetch_agent_policy_answer(api, release, descriptor, capabilities).await? {
        AgentPolicyAnswer::Policy(fetched) => fetched.for_descriptor(descriptor)?,
        AgentPolicyAnswer::RuntimeClass(runtime_class) => {
            if !capabilities.runtime_class_resolution {
                return Err(
                    "the platform answered a runtime class this CLI did not ask it to resolve"
                        .into(),
                );
            }
            apply_resolved_runtime_class(descriptor, release, &runtime_class)?;
            // The re-call NAMES the class, so the platform must answer a
            // policy; anything else fails closed.
            fetch_generated_agent_policy(api, release, descriptor, capabilities).await?
        }
    };
    // Legacy capability: a single call, and any stray groups field on the
    // response is ignored — the descriptor bytes (and their core hash)
    // stay exactly legacy.
    let Some(discovered) = first
        .pod_supplemental_groups
        .filter(|_| capabilities.pod_supplemental_groups)
    else {
        return Ok((first.policy, first.log_encryption));
    };
    if descriptor.pod_supplemental_groups.is_some() {
        return Err(
            "signing service reported pod_supplemental_groups for a descriptor that already declares them"
                .into(),
        );
    }
    apply_discovered_pod_groups(descriptor, discovered)?;
    // The re-call DECLARES the groups, so the service must generate without
    // further discovery; anything else fails closed.
    let second = fetch_generated_agent_policy(api, release, descriptor, capabilities).await?;
    if second.pod_supplemental_groups.is_some() {
        return Err(
            "signing service still reports pod_supplemental_groups after the descriptor declares them"
                .into(),
        );
    }
    Ok((second.policy, second.log_encryption))
}

/// Canonicalize (sorted unique) + admission-validate the discovered list,
/// then set it on the descriptor. Invalid lists fail closed.
pub(crate) fn apply_discovered_pod_groups(
    descriptor: &mut enclava_cli::descriptor::DeploymentDescriptor,
    discovered: Vec<i64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut canonical = discovered;
    canonical.sort_unstable();
    canonical.dedup();
    enclava_common::descriptor::validate_pod_supplemental_groups(Some(&canonical))
        .map_err(|message| format!("discovered pod_supplemental_groups: {message}"))?;
    descriptor.pod_supplemental_groups = Some(canonical);
    Ok(())
}

fn bootstrap_identity_hash(
    paths: &CliPaths,
    org_name: &str,
    org_id: Uuid,
    app_name: &str,
    tenant_id: &str,
    instance_id: &str,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    let Some(private_key_bytes) =
        load_or_derive_bootstrap_private_key(paths, org_name, org_id, app_name)?
    else {
        return Ok(None);
    };
    let signing_key = SigningKey::from_bytes(&private_key_bytes);
    let public_key_hash = hex::encode(Sha256::digest(signing_key.verifying_key().to_bytes()));
    let identity_hash =
        enclava_common::crypto::compute_identity_hash(tenant_id, instance_id, &public_key_hash);
    Ok(Some(parse_hex32(
        "tenant_instance_identity_hash",
        &identity_hash,
    )?))
}

fn bootstrap_public_key_hash(
    paths: &CliPaths,
    org_name: &str,
    org_id: Uuid,
    app_name: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(private_key_bytes) =
        load_or_derive_bootstrap_private_key(paths, org_name, org_id, app_name)?
    else {
        return Ok(None);
    };
    let signing_key = SigningKey::from_bytes(&private_key_bytes);
    Ok(Some(hex::encode(Sha256::digest(
        signing_key.verifying_key().to_bytes(),
    ))))
}

pub(crate) fn load_or_derive_bootstrap_private_key(
    paths: &CliPaths,
    org_name: &str,
    org_id: Uuid,
    app_name: &str,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    let key_path = paths.bootstrap_key_path(org_name, app_name);
    if key_path.exists() {
        let private_key_hex = std::fs::read_to_string(&key_path)?;
        let private_key_bytes: [u8; 32] = hex::decode(private_key_hex.trim())?
            .try_into()
            .map_err(|_| "bootstrap key must be 32 bytes (64 hex chars)")?;
        return Ok(Some(private_key_bytes));
    }

    let Some(seed) = keys::load_recovery_seed(paths)? else {
        return Ok(None);
    };
    let app_seed = keys::derive_app_bootstrap_seed(org_id, app_name, &seed)?;
    config::save_bootstrap_key(paths, org_name, app_name, &hex::encode(app_seed))?;
    Ok(Some(app_seed))
}

pub(crate) struct SignedDeployBlobParams<'a> {
    pub api: &'a ApiClient,
    pub paths: &'a CliPaths,
    pub cli_config: &'a config::CliConfig,
    pub creds: &'a config::Credentials,
    pub app: &'a AppResponse,
    pub app_config: &'a AppConfig,
    pub image: &'a str,
    pub target_unlock_mode: Option<&'a str>,
    pub workload_security_profile: WorkloadSecurityProfile,
}

pub(crate) struct SignedDeployBlobs {
    pub customer_descriptor_blob: String,
    pub org_keyring_blob: String,
    pub signed_policy_artifact: String,
    pub log_encryption: Option<LogEncryptionConfig>,
    /// The org this deploy was signed under (the `/users/me` org at signing
    /// time). Recorded locally at deploy time as the app's org binding.
    pub org_id: Uuid,
    /// Locally trusted deployment identity captured from the signed
    /// descriptor BEFORE the blobs are moved into the deploy request: the
    /// deploy id, the final launch (cc init data) hash, and the existing
    /// firmware measurement expectation. CAP takes `descriptor.deploy_id`,
    /// renders the final candidate, and validates this hash (revalidated
    /// again at apply), and the PaaS forwards the descriptor unchanged while
    /// preserving the returned CAP deployment id -- so a TEE whose verified
    /// SNP HOST_DATA equals this launch hash is exactly this deployment's
    /// TEE. This is the only evidence that may authorize attributing a
    /// terminal bootstrap diagnostic to the deployment.
    pub deployment: TrustedDeploymentExpectation,
}

pub(crate) async fn build_signed_deploy_blobs(
    params: SignedDeployBlobParams<'_>,
) -> Result<SignedDeployBlobs, Box<dyn std::error::Error>> {
    let SignedDeployBlobParams {
        api,
        paths,
        cli_config: _cli_config,
        creds: _creds,
        app,
        app_config,
        image,
        target_unlock_mode,
        workload_security_profile,
    } = params;
    let image_ref = enclava_common::image::ImageRef::parse(image)?;
    let image_ref = if image_ref.has_digest() {
        image_ref
    } else {
        // Tags work as documented: resolve to a content digest before the
        // descriptor binds it. The server re-resolves body.image and refuses
        // any digest disagreement (signing_service.rs).
        let digest = enclava_cli::registry::resolve_image_digest(&image_ref)
            .await
            .map_err(|err| {
                format!(
                    "could not resolve image tag to a digest ({err}); \
                     pass a digest-pinned reference --image <image>@sha256:<digest>"
                )
            })?;
        enclava_common::image::ImageRef::parse(&format!(
            "{}/{}@{}",
            image_ref.registry(),
            image_ref.repository(),
            digest
        ))?
    };
    let deploy_unlock_mode = target_unlock_mode.unwrap_or(app.unlock_mode.as_str());
    require_workload_command(app_config)?;

    let (deployment_context, release) = fetch_verified_platform_release(api, paths).await?;

    let anchors = release_anchors(&deployment_context, &release)?;

    let (org_id, org_name, deployer_key) = ensure_manual_deploy_keyring(api, paths, true).await?;

    let mut unsigned = unsigned_deploy(UnsignedDeployParams {
        paths,
        app,
        app_config,
        image_ref,
        deploy_unlock_mode,
        workload_security_profile,
        deployment_context,
        release,
        anchors,
        org_id,
        key_org: &org_name,
        org_name: org_name.clone(),
        deployer_key,
        // Per-deployment identity, not per-retry. A template-deploy retry must
        // replay the already-signed request (cap#292) rather than call this
        // again: a fresh id and timestamp here change the idempotency key and
        // start a second deployment beside the one still in flight.
        deploy_id: Uuid::new_v4(),
        created_at: Utc::now(),
    })?;

    // Contract v1 (policy-templates#23): fetch the generated policy BEFORE
    // hashing the descriptor, merging any discovered guest-pull groups and
    // re-calling, so the core hash, cc-init-data and signatures bind the
    // FINAL descriptor (groups included). Only the re-call's policy is
    // used. Capability false = legacy single call, byte-for-byte.
    //
    // Class resolution rides the same call: where the API declares it, the
    // API decides the RuntimeClass and this CLI signs the one it is told.
    let capabilities = PreflightCapabilities::of(&unsigned.deployment_context);
    let (generated_agent_policy, log_encryption) = fetch_policy_with_group_discovery(
        api,
        &unsigned.release,
        &mut unsigned.descriptor,
        capabilities,
    )
    .await?;
    sign_deploy(unsigned, generated_agent_policy, log_encryption, Utc::now())
}

/// Same refusal for every signer: a deploy needs the workload argv.
pub(crate) fn require_workload_command(
    app_config: &AppConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    if app_config.app.command.is_empty() {
        return Err(
            "app.command in enclava.toml must specify the workload argv, for example [\"/usr/local/bin/app\"]"
                .into(),
        );
    }
    Ok(())
}

/// What the signed artifacts take from the verified release and the
/// deployment context. Checked before any organization state is read.
pub(crate) struct ReleaseAnchors {
    log_spool_state_bind_supported: bool,
    policy_template_sha256: [u8; 32],
    proxy_image: enclava_common::image::ImageRef,
    caddy_image: enclava_common::image::ImageRef,
    api_signing_pubkey: String,
}

pub(crate) fn release_anchors(
    deployment_context: &DeploymentContextResponse,
    release: &PlatformRelease,
) -> Result<ReleaseAnchors, Box<dyn std::error::Error>> {
    // cap#290 review (version-skew): the log-spool bind gate is an API
    // DEPLOYMENT capability read from deployment-context, deliberately NOT
    // signed release metadata — a canonical signed field would break
    // release-signature verification on every previously released CLI, so
    // ops declares it in the API environment (atomically with the
    // bind-capable ENCLAVA_INIT_IMAGE pin) and it affects
    // availability/persistence only. Older APIs omit the field and default
    // to false; their pre-bind init cannot act on the claim anyway.
    let log_spool_state_bind_supported = deployment_context.log_spool_state_bind_supported;
    let policy_template_sha256 = release.policy_template_sha256_bytes()?;
    let _signing_service_pubkey = release.signing_service_pubkey_bytes()?;
    let proxy_image = enclava_common::image::ImageRef::parse(&release.attestation_proxy_image)?;
    let caddy_image = enclava_common::image::ImageRef::parse(&release.caddy_ingress_image)?;
    if !proxy_image.has_digest() || !caddy_image.has_digest() {
        return Err("platform release sidecar anchors must be digest-pinned".into());
    }
    let api_signing_pubkey = deployment_context.api_signing_pubkey.trim().to_string();
    if api_signing_pubkey.is_empty() {
        return Err("platform deployment context did not include api_signing_pubkey".into());
    }
    Ok(ReleaseAnchors {
        log_spool_state_bind_supported,
        policy_template_sha256,
        proxy_image,
        caddy_image,
        api_signing_pubkey,
    })
}

/// Everything a deploy signs once the platform and the organization's
/// signing key have been read. `deploy` and `template deploy` fill it from
/// the API; `partner sign-deploy` fills it from files.
pub(crate) struct UnsignedDeployParams<'a> {
    pub paths: &'a CliPaths,
    pub app: &'a AppResponse,
    pub app_config: &'a AppConfig,
    /// Digest-pinned.
    pub image_ref: enclava_common::image::ImageRef,
    pub deploy_unlock_mode: &'a str,
    pub workload_security_profile: WorkloadSecurityProfile,
    pub deployment_context: DeploymentContextResponse,
    pub release: PlatformRelease,
    pub anchors: ReleaseAnchors,
    pub org_id: Uuid,
    pub org_name: String,
    /// Directory under `keys/` that holds this organization's bootstrap keys.
    pub key_org: &'a str,
    pub deployer_key: keys::UserSigningKey,
    pub deploy_id: Uuid,
    pub created_at: chrono::DateTime<Utc>,
}

/// A deploy's descriptor before the agent policy is known, with what
/// [`sign_deploy`] needs to finish it.
pub(crate) struct UnsignedDeploy<'a> {
    pub descriptor: enclava_cli::descriptor::DeploymentDescriptor,
    pub release: PlatformRelease,
    pub deployment_context: DeploymentContextResponse,
    app: &'a AppResponse,
    app_config: &'a AppConfig,
    image_ref: enclava_common::image::ImageRef,
    deploy_unlock_mode: &'a str,
    workload_security_profile: WorkloadSecurityProfile,
    log_spool_state_bind_supported: bool,
    deployer_key: keys::UserSigningKey,
    keyring_envelope: OrgKeyringEnvelope,
    org_keyring_fingerprint: [u8; 32],
    tenant_id: String,
    identity_hash: [u8; 32],
    pub bootstrap_pubkey_hash: String,
    /// The org this deploy was signed under (the `/users/me` org at signing
    /// time) — recorded with the local deploy binding at deploy time.
    pub org_id: Uuid,
}

pub(crate) fn unsigned_deploy(
    params: UnsignedDeployParams<'_>,
) -> Result<UnsignedDeploy<'_>, Box<dyn std::error::Error>> {
    let UnsignedDeployParams {
        paths,
        app,
        app_config,
        image_ref,
        deploy_unlock_mode,
        workload_security_profile,
        deployment_context,
        release,
        anchors,
        org_id,
        org_name,
        key_org,
        deployer_key,
        deploy_id,
        created_at,
    } = params;
    let ReleaseAnchors {
        log_spool_state_bind_supported,
        policy_template_sha256,
        proxy_image,
        caddy_image,
        api_signing_pubkey,
    } = anchors;
    let app_id = parse_app_id(&app.id)?;
    let trusted_owner = load_trusted_owner(&org_id)?
        .ok_or("org owner pubkey is not trusted; run `enclava org keyring trust` or `enclava org keyring init`")?;
    let keyring_envelope = load_keyring_envelope(&org_id).map_err(|err| {
        format!(
            "org keyring for {org_id} is not available locally: {err}; run `enclava org keyring init` or import the owner-signed keyring"
        )
    })?;
    let verified_keyring = verify_keyring(&keyring_envelope, &trusted_owner)?;
    if !member_allows_deploy(verified_keyring, &deployer_key.public) {
        return Err(
            "current CLI signing key is not an owner/admin/deployer in the org keyring".into(),
        );
    }
    let org_keyring_fingerprint = keyring_fingerprint(verified_keyring);

    let tenant_id = org_name.clone();
    let identity_hash = if let Some(value) = app.tenant_instance_identity_hash.as_deref() {
        parse_hex32("tenant_instance_identity_hash", value)?
    } else if let Some(value) = env_hex32("ENCLAVA_TENANT_INSTANCE_IDENTITY_HASH")? {
        value
    } else if deploy_unlock_mode == "password" {
        match bootstrap_identity_hash(
            paths,
            key_org,
            org_id,
            &app.name,
            &tenant_id,
            &app.instance_id,
        )? {
            Some(hash) => hash,
            None => {
                return Err(
                    "bootstrap key is missing and no recovery seed is available; run `enclava key restore <backup>`"
                        .into(),
                );
            }
        }
    } else {
        return Err(
            "auto_unlock_disabled: only password-mode apps can be signed for deploy; \
             convert the auto-unlock app with `enclava auto-unlock disable`"
                .into(),
        );
    };
    let bootstrap_pubkey_hash = if let Some(value) = app.bootstrap_owner_pubkey_hash.clone() {
        value
    } else if let Some(value) = bootstrap_public_key_hash(paths, key_org, org_id, &app.name)? {
        value
    } else {
        std::env::var("ENCLAVA_BOOTSTRAP_OWNER_PUBKEY_HASH")
            .map_err(|_| "bootstrap owner pubkey hash is required to derive cc_init_data hash; run `enclava key restore <backup>` or recreate the password-mode app")?
    };

    let signer_identity = match (
        app.signer_identity_subject.clone(),
        app.signer_identity_issuer.clone(),
    ) {
        (Some(subject), Some(issuer)) if !subject.is_empty() && !issuer.is_empty() => {
            SignerIdentity { subject, issuer }
        }
        _ => {
            return Err(
                "app signer identity must be pinned before deploy; run `enclava signer set <subject> --issuer <issuer>` or pass `--signer-subject` when creating the app"
                    .into(),
            );
        }
    };

    let descriptor = build_descriptor(DeploymentDescriptorBuildInput {
        org_id,
        org_slug: org_name.clone(),
        app_id,
        app_name: app.name.clone(),
        deploy_id,
        created_at,
        app_domain: app.domain.clone(),
        tee_domain: app.tee_domain.clone().unwrap_or_else(|| app.domain.clone()),
        custom_domains: app.custom_domain.clone().into_iter().collect(),
        namespace: app.namespace.clone(),
        service_account: app
            .service_account
            .clone()
            .unwrap_or_else(|| format!("cap-{}-sa", app.name)),
        identity_hash,
        image_ref: image_ref.digest_ref(),
        image_digest: image_ref.digest().to_string(),
        signer_identity,
        oci_runtime_spec: cap_app_oci_runtime_spec(CapAppOciRuntimeSpecInput {
            container_name: "web".to_string(),
            port: app_config.app.port,
            workload_command: app_config.app.command.clone(),
            storage_paths: app_config.storage.paths.clone(),
            workload_security_profile,
            cpu_limit: app_config.resources.cpu.clone(),
            memory_limit: app_config.resources.memory.clone(),
        }),
        sidecars: Sidecars {
            attestation_proxy_digest: proxy_image.digest().to_string(),
            caddy_digest: caddy_image.digest().to_string(),
        },
        api_signing_pubkey,
        independent_verification: true,
        expected_firmware_measurement: release.expected_firmware_measurement_bytes()?,
        expected_runtime_class: enclava_engine::manifest::shape::runtime_class_for(
            &app_config.resources.memory,
            &release.expected_runtime_class,
        ),
        kbs_resource_path: format!(
            "default/{}-{}-owner/seed-encrypted",
            app.namespace, app.name
        ),
        unlock_mode: deploy_unlock_mode.to_string(),
        policy_template_id: release.policy_template_id.clone(),
        policy_template_sha256,
        platform_release_version: release.platform_release_version.clone(),
        expected_agent_policy_hash: [0; 32],
        expected_cc_init_data_hash: [0; 32],
        expected_kbs_policy_hash: [0; 32],
    });

    Ok(UnsignedDeploy {
        descriptor,
        release,
        deployment_context,
        app,
        app_config,
        image_ref,
        deploy_unlock_mode,
        workload_security_profile,
        log_spool_state_bind_supported,
        deployer_key,
        keyring_envelope,
        org_keyring_fingerprint,
        tenant_id,
        identity_hash,
        bootstrap_pubkey_hash,
        org_id,
    })
}

/// Bind the agent policy into the descriptor and sign the three artifacts.
pub(crate) fn sign_deploy(
    unsigned: UnsignedDeploy<'_>,
    generated_agent_policy: GeneratedAgentPolicy,
    log_encryption: Option<LogEncryptionConfig>,
    signed_at: chrono::DateTime<Utc>,
) -> Result<SignedDeployBlobs, Box<dyn std::error::Error>> {
    let UnsignedDeploy {
        mut descriptor,
        release,
        deployment_context,
        app,
        app_config,
        image_ref,
        deploy_unlock_mode,
        workload_security_profile,
        log_spool_state_bind_supported,
        deployer_key,
        keyring_envelope,
        org_keyring_fingerprint,
        tenant_id,
        identity_hash,
        bootstrap_pubkey_hash,
        org_id,
    } = unsigned;
    let descriptor_core_hash = enclava_cli::descriptor::descriptor_core_hash(&descriptor);
    let init_data_runtime_class = init_data_runtime_class(
        deployment_context.runtime_class_resolution_supported,
        &descriptor,
        &app_config.resources.memory,
    );
    // cap#244 review (version-skew): when the VERIFIED release predates the
    // `luks2_header_seal` field (empty), the still-pre-change API this CLI
    // may deploy against can only render claim-less cc_init_data TOML. Pin
    // the binding to the claim-less render so both producers hash identical
    // bytes; the guest side defaults a missing claim to the rollout-window
    // ("adopt") semantics. Releases carrying the field sign the full render.
    // The `log_spool_storage` claim follows the deployment-context gate
    // (cap#290 review): an API whose deployment does not declare the
    // state-bind capability renders claim-less cc_init_data, so the signed
    // render must omit the claim AND the ConfigMap enablement to hash
    // identical bytes.
    let release_carries_seal_claim = !release.luks2_header_seal.is_empty();
    let workload_artifact_binding = WorkloadArtifactBinding {
        descriptor_core_hash,
        descriptor_signing_pubkey: deployer_key.public.to_bytes(),
        org_keyring_fingerprint,
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: !release_carries_seal_claim,
        omit_log_spool_bind_claim: !log_spool_state_bind_supported,
    };
    descriptor.expected_agent_policy_hash = generated_agent_policy.policy_sha256;
    let cc_app = confidential_app_for_cc_hash(
        app,
        app_config,
        ConfidentialAppForCcHash {
            image: image_ref.clone(),
            pod_supplemental_groups: descriptor.pod_supplemental_groups.clone(),
            deployment_id: descriptor.deploy_id,
            release: &release,
            workload_artifact_binding,
            generated_agent_policy: generated_agent_policy.clone(),
            deployment_context,
            unlock_mode: deploy_unlock_mode,
            tenant_id,
            tenant_instance_identity_hash: identity_hash,
            bootstrap_owner_pubkey_hash: bootstrap_pubkey_hash,
            workload_security_profile,
            log_encryption: log_encryption.clone(),
        },
    )?;
    let cc_init_options = cc_init_data::CcInitDataOptions {
        kbs_url: release.trustee_kbs_url.clone(),
        kbs_ca_cert_pem: (!release.trustee_kbs_ca_cert_pem.trim().is_empty())
            .then(|| release.trustee_kbs_ca_cert_pem.clone()),
        runtime_class: init_data_runtime_class,
        // Sourced from the VERIFIED release (cap#244 review), never from
        // this process's environment: the API re-renders from the same
        // signed value, so the signed expected_cc_init_data_hash can only
        // match when both producers agree by construction.
        luks2_header_seal: release.luks2_header_seal_claim(),
        // Same deployment-context sourcing as the binding flag: empty means
        // the serving API's deployment does not declare the bind capability
        // and no log_spool_storage claim is rendered.
        log_spool_storage: if log_spool_state_bind_supported {
            "state-bind-v1".to_string()
        } else {
            String::new()
        },
    };
    let cc_init_data_hash: [u8; 32] =
        Sha256::digest(cc_init_data::build_toml_with_options(&cc_app, &cc_init_options).as_bytes())
            .into();
    descriptor.expected_cc_init_data_hash = cc_init_data_hash;
    let rendered_policy = render_trustee_policy(&release.policy_template_text, &descriptor)?;
    descriptor.expected_kbs_policy_hash = Sha256::digest(rendered_policy.as_bytes()).into();
    let signing_key_id = format!("cli:{}", deployer_key.user_id);
    let signed_policy_artifact = enclava_cli::policy_artifact::sign_policy_artifact(
        &descriptor,
        &deployer_key,
        signing_key_id.clone(),
        rendered_policy,
        &generated_agent_policy,
        Some(serde_json::to_value(&keyring_envelope)?),
        signed_at,
    );

    // Capture the trusted deployment identity before `descriptor` is moved
    // into the signing envelope and the blobs are handed to the deploy
    // request: the waits must compare against exactly what was signed.
    let deployment =
        enclava_cli::descriptor::trusted_deployment_expectation_from_descriptor(&descriptor);
    let descriptor_envelope =
        enclava_cli::descriptor::sign(&deployer_key, descriptor, signing_key_id);

    Ok(SignedDeployBlobs {
        customer_descriptor_blob: serde_json::to_string(&descriptor_envelope)?,
        org_keyring_blob: serde_json::to_string(&keyring_envelope)?,
        signed_policy_artifact: serde_json::to_string(&signed_policy_artifact)?,
        log_encryption,
        deployment,
        // The org this deploy was signed under, for the deploy-binding
        // record (`commands::deploy_binding`): the org the platform
        // reported at deploy time, against which a later unlock's
        // `/users/me` answer is checked (cap#465 gap 1).
        org_id,
    })
}

#[cfg(test)]
mod bootstrap_tests {
    use super::*;
    use enclava_cli::keyring::{Role, sign_keyring, single_member_keyring};
    use enclava_cli::keys;
    use std::sync::{Arc, Mutex};

    #[test]
    fn accepts_only_policy_service_bootstrap_success_states() {
        assert!(confirmed_bootstrap_state("bootstrapped"));
        assert!(confirmed_bootstrap_state("already-bootstrapped"));
        assert!(!confirmed_bootstrap_state("ready"));
        assert!(!confirmed_bootstrap_state("failed"));
    }

    const TEST_USER_ID: Uuid = Uuid::from_u128(0x11111111_1111_1111_1111_111111111111);
    const TEST_ORG_ID: Uuid = Uuid::from_u128(0x22222222_2222_3333_4444_555555555555);
    const TEST_SEED: [u8; 32] = [7u8; 32];

    fn test_owner() -> keys::UserSigningKey {
        keys::derive_org_owner_key(TEST_USER_ID, TEST_ORG_ID, &TEST_SEED).unwrap()
    }

    fn keyring_response() -> serde_json::Value {
        let owner = test_owner();
        let keyring = single_member_keyring(TEST_ORG_ID, 1, &owner, Role::Owner, Utc::now());
        let envelope = serde_json::to_value(sign_keyring(&owner, keyring)).unwrap();
        serde_json::json!({
            "org_id": TEST_ORG_ID.to_string(),
            "version": 1,
            "keyring_payload": envelope["keyring"].clone(),
            "signature": envelope["signature"].clone(),
            "signing_pubkey": hex::encode(owner.public.to_bytes()),
            "fingerprint": hex::encode(owner.public.to_bytes()),
            "created_at": Utc::now(),
        })
    }

    fn bootstrap_state(status: u16) -> serde_json::Value {
        serde_json::json!({
            "org_id": TEST_ORG_ID.to_string(),
            "state": if status == 200 { "bootstrapped" } else { "unavailable" },
            "owner_pubkey_fingerprint": hex::encode(test_owner().public.to_bytes()),
        })
    }

    /// API stub serving the whole ensure_manual_deploy_keyring surface;
    /// `bootstrap_status` controls the signing-service bootstrap answer.
    async fn spawn_keyring_api(
        events: Arc<Mutex<Vec<String>>>,
        bootstrap_status: u16,
    ) -> std::net::SocketAddr {
        let keyring = keyring_response();
        crate::commands::app::tests::spawn_json_api_stub(events, move |path| {
            if path == "/users/me" {
                (
                    200,
                    serde_json::json!({
                        "user_id": TEST_USER_ID.to_string(),
                        "display_name": "tester",
                        "active_org": {
                            "id": TEST_ORG_ID.to_string(),
                            "name": "team",
                            "display_name": null,
                            "role": "owner",
                            "is_personal": false
                        },
                        "orgs": []
                    }),
                )
            } else if path == "/users/me/public-keys" {
                (
                    200,
                    serde_json::json!({
                        "id": "key-1",
                        "public_key": hex::encode(test_owner().public.to_bytes())
                    }),
                )
            } else if path == "/orgs/team/keyring" {
                (200, keyring.clone())
            } else if path == "/orgs/team/keyring/bootstrap-signing-service" {
                (bootstrap_status, bootstrap_state(bootstrap_status))
            } else {
                (404, serde_json::json!({}))
            }
        })
        .await
    }

    #[tokio::test]
    async fn manual_deploy_keyring_checks_remote_state_then_bootstraps_the_service() {
        use crate::commands::app::tests::isolated_state_env;

        let events = Arc::new(Mutex::new(Vec::new()));
        let api_address = spawn_keyring_api(events.clone(), 200).await;
        let env = isolated_state_env(&format!("http://{api_address}"), false);
        keys::store_seed_at(&env.paths().recovery_seed, &TEST_SEED, false).unwrap();
        let api = ApiClient::new(&format!("http://{api_address}"), Some("t".to_string()));

        let (org_id, org_name, owner_key) = ensure_manual_deploy_keyring(&api, &env.paths(), true)
            .await
            .expect("keyring bootstrap against the stub API");
        assert_eq!(org_id, TEST_ORG_ID);
        assert_eq!(org_name, "team");
        assert_eq!(owner_key.public.to_bytes(), test_owner().public.to_bytes());

        // The remote keyring check must come before the signing-service
        // bootstrap and must run even with a warm local cache: a second call
        // re-fetches the remote keyring instead of trusting the stored one.
        ensure_manual_deploy_keyring(&api, &env.paths(), true)
            .await
            .expect("a second call still checks remote state");
        let recorded = events.lock().unwrap().clone();
        let remote_checks = recorded
            .iter()
            .filter(|request| request.starts_with("GET /orgs/team/keyring "))
            .count();
        assert_eq!(
            remote_checks, 2,
            "every call must check remote state: {recorded:?}"
        );
        let first_remote = recorded
            .iter()
            .position(|request| request.starts_with("GET /orgs/team/keyring "))
            .unwrap();
        let first_bootstrap = recorded
            .iter()
            .position(|request| {
                request.starts_with("POST /orgs/team/keyring/bootstrap-signing-service")
            })
            .expect("the signing service must be bootstrapped");
        assert!(
            first_remote < first_bootstrap,
            "the remote keyring check must precede the signing-service bootstrap: {recorded:?}"
        );
    }

    #[tokio::test]
    async fn manual_deploy_keyring_503_signing_service_is_required_only_for_deployment() {
        use crate::commands::app::tests::isolated_state_env;

        let events = Arc::new(Mutex::new(Vec::new()));
        let api_address = spawn_keyring_api(events.clone(), 503).await;
        let env = isolated_state_env(&format!("http://{api_address}"), false);
        keys::store_seed_at(&env.paths().recovery_seed, &TEST_SEED, false).unwrap();
        let api = ApiClient::new(&format!("http://{api_address}"), Some("t".to_string()));

        ensure_manual_deploy_keyring(&api, &env.paths(), false)
            .await
            .expect("a tolerated 503 still yields the deploy keyring");
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|request| request
                    .starts_with("POST /orgs/team/keyring/bootstrap-signing-service")),
            "the signing service is always attempted before tolerance is decided"
        );
        ensure_manual_deploy_keyring(&api, &env.paths(), true)
            .await
            .expect_err("deployment requires the signing service");
    }

    #[tokio::test]
    async fn manual_deploy_keyring_requires_an_existing_recovery_seed() {
        use crate::commands::app::tests::isolated_state_env;

        let events = Arc::new(Mutex::new(Vec::new()));
        let api_address = spawn_keyring_api(events.clone(), 200).await;
        let env = isolated_state_env(&format!("http://{api_address}"), false);
        let api = ApiClient::new(&format!("http://{api_address}"), Some("t".to_string()));

        let error = ensure_manual_deploy_keyring(&api, &env.paths(), true)
            .await
            .expect_err("deployment must require a recoverable signing seed");
        assert!(
            error.to_string().contains("enclava key setup"),
            "unexpected error: {error}"
        );
        assert_eq!(
            events.lock().unwrap().as_slice(),
            ["GET /users/me "],
            "nothing but the org lookup may run without a seed"
        );
    }
}
