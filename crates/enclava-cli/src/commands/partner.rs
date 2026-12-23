//! `enclava partner`: the signing, claim, unlock and config steps of the
//! partner API flow, for a backend that holds an organization's keys.
//!
//! Nothing here uses a login session or calls the platform API. `--keys-dir`
//! becomes the CLI state root, so the key material, the pinned owner key and
//! the keyring floor live there in the formats `enclava key setup` writes.
//! What the interactive commands fetch from the platform is read from files
//! the caller supplies and is verified the same way.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use enclava_cli::api_client::ApiClient;
use enclava_cli::api_types::{
    AgentPolicyRequest, AgentPolicyResponse, AppResponse, ConfigTokenResponse,
    DeploymentContextResponse, HostedTemplate, PutOrgKeyringRequest, UnlockEndpointResponse,
};
use enclava_cli::config::{self, CliPaths};
use enclava_cli::descriptor::{DeploymentDescriptor, descriptor_canonical_bytes};
use enclava_cli::keyring::{self, KeyringError, OrgKeyringEnvelope, Role};
use enclava_cli::keys::{self, UserSigningKey};
use enclava_cli::tee_client::TeeClient;
use enclava_common::image::ImageRef;

use super::app::{
    AgentPolicyAnswer, PreflightCapabilities, UnsignedDeployParams, apply_discovered_pod_groups,
    apply_resolved_runtime_class, load_or_derive_bootstrap_private_key, release_anchors,
    require_workload_command, sign_deploy, unsigned_deploy, verified_agent_policy_answer,
    verified_platform_release,
};
use super::config::validate_config_key;
use super::ownership::{
    MnemonicCapture, attest_endpoint_org_bound_tee, ownership_committed_recovery_backup_incomplete,
    prepare_recovery_mnemonic_sink, store_recovery_mnemonic_after_claim,
    wait_for_unlock_completion,
};
use super::template::{template_app_config, template_workload_security_profile};

type CommandResult<T> = Result<T, Box<dyn std::error::Error>>;

const NO_KEYS: &str = "no key material in --keys-dir; run `enclava partner init-keys` first";

#[derive(Subcommand)]
pub enum PartnerCommand {
    /// Create an organization's key material in a new keys directory
    InitKeys(InitKeysArgs),
    /// Write the keyring registration body, with the service user as the only owner
    Keyring(KeyringArgs),
    /// Write the bootstrap public key hash an instance is reserved with
    BootstrapKey(BootstrapKeyArgs),
    /// Sign the three deploy artifacts from a file of platform answers
    SignDeploy(SignDeployArgs),
    /// First-boot ownership claim, sent directly to the attested TEE
    Claim(TeeArgs),
    /// Unlock storage after a restart, sent directly to the attested TEE
    Unlock(TeeArgs),
    /// Store config values in the attested TEE with a platform config token
    ConfigSet(ConfigSetArgs),
}

#[derive(Args)]
pub struct InitKeysArgs {
    /// Directory to create the key material in; one per organization
    #[arg(long)]
    pub keys_dir: PathBuf,
}

#[derive(Args)]
pub struct OrgKeysArgs {
    /// Directory holding the organization's key material (`partner init-keys`)
    #[arg(long)]
    pub keys_dir: PathBuf,
    /// Organization id as CAP knows it: the id the keyring and every descriptor are signed for
    #[arg(long)]
    pub org_id: Uuid,
}

#[derive(Args)]
pub struct KeyringArgs {
    #[command(flatten)]
    pub org: OrgKeysArgs,
    /// CAP user id of the organization's service user, the keyring's only member
    #[arg(long)]
    pub service_user_id: Uuid,
    /// File to write the keyring registration body to
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Args)]
pub struct BootstrapKeyArgs {
    #[command(flatten)]
    pub org: OrgKeysArgs,
    /// Instance name
    #[arg(long)]
    pub app: String,
    /// File to write the bootstrap public key hash to
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Args)]
pub struct SignDeployArgs {
    #[command(flatten)]
    pub org: OrgKeysArgs,
    /// JSON file with the platform answers the artifacts are derived from
    #[arg(long)]
    pub inputs: PathBuf,
    /// File to write the agent-policy request or the signed artifacts to
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Args)]
pub struct TeeArgs {
    #[command(flatten)]
    pub org: OrgKeysArgs,
    /// Instance name
    #[arg(long)]
    pub app: String,
    /// The instance's TEE endpoint
    #[arg(long)]
    pub tee_url: String,
    /// Address to reach the TEE endpoint at instead of resolving its host
    #[arg(long)]
    pub tee_resolve_ip: Option<IpAddr>,
    /// Body of the platform's unlock read for the instance: the organization keyring and the signed deployments the TEE's launch is checked against
    #[arg(long)]
    pub deployment: PathBuf,
    /// File holding the storage password (trailing newline trimmed)
    #[arg(long)]
    pub password_file: PathBuf,
}

#[derive(Args)]
pub struct ConfigSetArgs {
    #[command(flatten)]
    pub org: OrgKeysArgs,
    /// Instance name
    #[arg(long)]
    pub app: String,
    /// Body of the platform's unlock read for the instance (as for `partner claim`)
    #[arg(long)]
    pub deployment: PathBuf,
    /// Body of the platform's config-token answer for the instance
    #[arg(long)]
    pub config_token: PathBuf,
    /// JSON object of the config keys and values to store
    #[arg(long)]
    pub values: PathBuf,
    /// File to write the stored key names to
    #[arg(long)]
    pub out: PathBuf,
}

pub async fn run(cmd: PartnerCommand) -> CommandResult<()> {
    let output = match cmd {
        PartnerCommand::InitKeys(args) => init_keys(&args.keys_dir)?,
        PartnerCommand::Keyring(args) => keyring_body(&args)?,
        PartnerCommand::BootstrapKey(args) => bootstrap_key(&args)?,
        PartnerCommand::SignDeploy(args) => sign_deploy_file(&args)?,
        PartnerCommand::Claim(args) => claim(&args).await?,
        PartnerCommand::Unlock(args) => unlock(&args).await?,
        PartnerCommand::ConfigSet(args) => config_set(&args).await?,
    };
    println!("{output}");
    Ok(())
}

/// Make `keys_dir` the CLI state root for the rest of this process.
fn use_keys_dir(keys_dir: &Path) -> CommandResult<CliPaths> {
    config::set_state_root(Some(keys_dir.to_path_buf()));
    Ok(CliPaths::from_root(keys_dir.to_path_buf())?)
}

/// Owner-only and replaced atomically: these files become signed requests.
fn write_out(path: &Path, value: &impl Serialize) -> CommandResult<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    Ok(keys::write_secret_file(path, &bytes)?)
}

fn init_keys(keys_dir: &Path) -> CommandResult<serde_json::Value> {
    let paths = use_keys_dir(keys_dir)?;
    if paths.recovery_seed.exists() {
        return Err(format!(
            "{} already holds key material; refusing to overwrite it",
            keys_dir.display()
        )
        .into());
    }
    // The seed a human owner gets from `enclava key setup`: the owner key,
    // which also signs deploys, and each instance's bootstrap key derive
    // from it. The directory becomes owner-only with the file.
    let seed = keys::generate_recovery_seed()?;
    keys::store_seed_at(&paths.recovery_seed, &seed, false)?;
    Ok(json!({
        "keys_dir": keys_dir.display().to_string(),
        "recovery_seed": paths.recovery_seed.display().to_string(),
    }))
}
/// One keys directory serves one organization. Every key that matters here
/// (the owner key that signs deploys, each instance's bootstrap key) derives
/// from the directory's recovery seed, so a second organization would put
/// both behind that one seed and one leak would expose both. The first
/// command that uses the directory for an organization binds it; any other
/// organization is refused (partner API security review, finding 2).
fn bind_keys_dir(paths: &CliPaths, org_id: Uuid) -> CommandResult<()> {
    let marker = paths.root.join("partner-org");
    match std::fs::read_to_string(&marker) {
        Ok(bound) if bound.trim() == org_id.to_string() => Ok(()),
        Ok(bound) => Err(format!(
            "{} is bound to organization {}; create a new directory with \
             `enclava partner init-keys` for organization {}",
            paths.root.display(),
            bound.trim(),
            org_id
        )
        .into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(keys::write_secret_file(
            &marker,
            org_id.to_string().as_bytes(),
        )?),
        Err(error) => Err(error.into()),
    }
}

/// The organization's owner key, which also signs its deploys.
fn owner_key(paths: &CliPaths, org_id: Uuid, user_id: Uuid) -> CommandResult<UserSigningKey> {
    let seed = keys::load_recovery_seed(paths)?.ok_or(NO_KEYS)?;
    bind_keys_dir(paths, org_id)?;
    Ok(keys::derive_org_owner_key(user_id, org_id, &seed)?)
}

fn stored_keyring(org_id: Uuid) -> CommandResult<OrgKeyringEnvelope> {
    let envelope = keyring::load_keyring_envelope(&org_id).map_err(|error| {
        format!(
            "no keyring for {org_id} in --keys-dir ({error}); \
             run `enclava partner keyring` first"
        )
    })?;
    Ok(envelope)
}

fn keyring_body(args: &KeyringArgs) -> CommandResult<serde_json::Value> {
    let paths = use_keys_dir(&args.org.keys_dir)?;
    let org_id = args.org.org_id;
    let owner = owner_key(&paths, org_id, args.service_user_id)?;
    let envelope = match keyring::load_keyring_envelope(&org_id) {
        // Replayed as stored: signing again would stamp a new time and
        // conflict with the version the platform already holds.
        Ok(stored) => stored,
        Err(KeyringError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            let new_keyring =
                keyring::single_member_keyring(org_id, 1, &owner, Role::Owner, Utc::now());
            let envelope = keyring::sign_keyring(&owner, new_keyring);
            keyring::store_trusted_owner(&org_id, &owner.public)?;
            keyring::store_keyring_envelope(&org_id, &envelope)?;
            envelope
        }
        Err(error) => return Err(error.into()),
    };
    keyring::verify_keyring(&envelope, &owner.public)?;
    let owner_public = owner.public.to_bytes();
    if !envelope.keyring.members.iter().any(|member| {
        member.user_id == args.service_user_id
            && member.role == Role::Owner
            && member.pubkey.to_bytes() == owner_public
    }) {
        return Err("the keyring in --keys-dir names another owner than --service-user-id".into());
    }
    let body = PutOrgKeyringRequest {
        version: envelope.keyring.version,
        keyring_payload: serde_json::to_value(&envelope.keyring)?,
        signature: hex::encode(envelope.signature.to_bytes()),
        signing_pubkey: hex::encode(owner_public),
    };
    write_out(&args.out, &body)?;
    Ok(json!({
        "out": args.out.display().to_string(),
        "org_id": org_id.to_string(),
        "version": body.version,
        "signing_pubkey": body.signing_pubkey,
    }))
}

/// The instance's bootstrap key seed, kept under `keys/<org id>/`.
fn bootstrap_seed(paths: &CliPaths, org_id: Uuid, app: &str) -> CommandResult<[u8; 32]> {
    bind_keys_dir(paths, org_id)?;
    // `--app` becomes a file name.
    enclava_common::validate::validate_app_name_legacy(app)
        .map_err(|error| format!("invalid --app: {error}"))?;
    let org = org_id.to_string();
    let seed = load_or_derive_bootstrap_private_key(paths, &org, org_id, app)?;
    let seed = seed.ok_or(NO_KEYS)?;
    bind_keys_dir(paths, org_id)?;
    Ok(seed)
}

fn bootstrap_key(args: &BootstrapKeyArgs) -> CommandResult<serde_json::Value> {
    let paths = use_keys_dir(&args.org.keys_dir)?;
    let seed = bootstrap_seed(&paths, args.org.org_id, &args.app)?;
    let public = SigningKey::from_bytes(&seed).verifying_key();
    let hash = hex::encode(Sha256::digest(public.to_bytes()));
    write_out(&args.out, &json!({ "bootstrap_pubkey_hash": hash }))?;
    Ok(json!({ "out": args.out.display().to_string() }))
}

/// `sign-deploy --inputs`: what `template deploy` reads from the platform
/// before it signs. The nested objects are the platform's own answers, parsed
/// as the interactive commands parse them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignDeployInputs {
    /// API origin the release trust profile is bundled for (the CLI's `api_url`).
    api_url: String,
    org_id: Uuid,
    /// The organization's name in CAP: the descriptor's `org_slug`.
    org_slug: String,
    app: AppResponse,
    template: HostedTemplate,
    deployment_context: DeploymentContextResponse,
    /// Deployment id to sign for; a new one is minted when absent.
    deploy_id: Option<Uuid>,
    /// The request the previous round wrote, with the platform's answer to it.
    agent_policy_request: Option<AgentPolicyRequest>,
    agent_policy: Option<AgentPolicyResponse>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum SignDeployOutput {
    /// Relay this to the agent-policy route, then run `sign-deploy` again
    /// with it and the answer.
    AgentPolicyRequest {
        agent_policy_request: Box<AgentPolicyRequest>,
    },
    Signed {
        customer_descriptor_blob: String,
        org_keyring_blob: String,
        signed_policy_artifact: String,
        bootstrap_pubkey_hash: String,
    },
}

impl SignDeployOutput {
    fn request(descriptor: DeploymentDescriptor, capabilities: PreflightCapabilities) -> Self {
        Self::AgentPolicyRequest {
            agent_policy_request: Box::new(capabilities.request(descriptor)),
        }
    }
}

/// One round of `sign-deploy`. The agent policy is generated for a descriptor
/// only this side can build, so the first round returns the request and a
/// later one, given the answer, signs.
fn sign_deploy_round(
    paths: &CliPaths,
    org_id: Uuid,
    inputs: SignDeployInputs,
    now: DateTime<Utc>,
) -> CommandResult<SignDeployOutput> {
    if inputs.org_id != org_id {
        return Err("inputs org_id does not match --org-id".into());
    }
    let app = &inputs.app;
    let template = &inputs.template;
    let image_ref = ImageRef::parse(&template.image)?;
    if !image_ref.has_digest() {
        return Err("template image must be digest-pinned".into());
    }
    let app_config = template_app_config(template, &app.name);
    let workload_security_profile = template_workload_security_profile(template)?;
    require_workload_command(&app_config)?;

    let api_origin = ApiClient::new(&inputs.api_url, None).origin().to_string();
    let release = verified_platform_release(&inputs.deployment_context, &api_origin, paths)?;
    let anchors = release_anchors(&inputs.deployment_context, &release)?;

    // The key as the keyring lists it: the member's user id labels signatures.
    let mut deployer_key = owner_key(paths, org_id, Uuid::nil())?;
    let public = deployer_key.public.to_bytes();
    deployer_key.user_id = stored_keyring(org_id)?
        .keyring
        .members
        .iter()
        .find(|member| member.pubkey.to_bytes() == public)
        .ok_or("the keyring in --keys-dir does not list this directory's key")?
        .user_id;

    let key_org = org_id.to_string();
    let requested = inputs.agent_policy_request.as_ref().map(|r| &r.descriptor);
    let deploy_id = match (inputs.deploy_id, requested) {
        (Some(deploy_id), _) => deploy_id,
        (None, Some(descriptor)) => descriptor.deploy_id,
        (None, None) => Uuid::new_v4(),
    };
    let created_at = requested.map_or(now, |descriptor| descriptor.created_at);
    let mut unsigned = unsigned_deploy(UnsignedDeployParams {
        paths,
        app,
        app_config: &app_config,
        image_ref,
        deploy_unlock_mode: &template.unlock_mode,
        workload_security_profile,
        deployment_context: inputs.deployment_context,
        release,
        anchors,
        org_id,
        org_name: inputs.org_slug,
        key_org: &key_org,
        deployer_key,
        deploy_id,
        created_at,
    })?;
    let capabilities = PreflightCapabilities::of(&unsigned.deployment_context);
    let supports_groups = capabilities.pod_supplemental_groups;

    let Some(request) = inputs.agent_policy_request else {
        if inputs.agent_policy.is_some() {
            return Err("agent_policy needs the agent_policy_request it answers".into());
        }
        return Ok(SignDeployOutput::request(unsigned.descriptor, capabilities));
    };
    let Some(answer) = inputs.agent_policy else {
        return Err("agent_policy_request needs the platform's answer in agent_policy".into());
    };

    // The nonce is random, and the runtime class and the groups came from
    // earlier answers: take the three from the request, then require
    // everything else to be what these inputs produce, so the policy is the
    // one generated for what is signed. A class the platform release does
    // not run is refused here like anywhere else.
    unsigned.descriptor.nonce = request.descriptor.nonce;
    let class_was_resolved = capabilities.runtime_class_resolution
        && request.descriptor.expected_runtime_class != unsigned.descriptor.expected_runtime_class;
    if class_was_resolved {
        apply_resolved_runtime_class(
            &mut unsigned.descriptor,
            &unsigned.release,
            &request.descriptor.expected_runtime_class,
        )?;
    }
    if let Some(groups) = request.descriptor.pod_supplemental_groups.clone() {
        apply_discovered_pod_groups(&mut unsigned.descriptor, groups)?;
    }
    let rebuilt = descriptor_canonical_bytes(&unsigned.descriptor);
    if request.supports_pod_supplemental_groups != supports_groups
        || request.supports_runtime_class_resolution != capabilities.runtime_class_resolution
        || descriptor_canonical_bytes(&request.descriptor) != rebuilt
    {
        return Err("agent_policy_request does not match these inputs; start a new round".into());
    }

    let fetched = match verified_agent_policy_answer(answer, &unsigned.release)? {
        AgentPolicyAnswer::Policy(fetched) => fetched.for_descriptor(&unsigned.descriptor)?,
        // The platform decided another class than the one drafted: one more
        // round, with the descriptor naming it.
        AgentPolicyAnswer::RuntimeClass(runtime_class) => {
            if !capabilities.runtime_class_resolution {
                return Err(
                    "the platform answered a runtime class this request did not ask it to resolve"
                        .into(),
                );
            }
            if class_was_resolved {
                return Err("runtime class answered again after being set".into());
            }
            apply_resolved_runtime_class(
                &mut unsigned.descriptor,
                &unsigned.release,
                &runtime_class,
            )?;
            return Ok(SignDeployOutput::request(unsigned.descriptor, capabilities));
        }
    };
    let discovered = fetched.pod_supplemental_groups.filter(|_| supports_groups);
    if let Some(discovered) = discovered {
        if unsigned.descriptor.pod_supplemental_groups.is_some() {
            return Err("pod_supplemental_groups reported again after being declared".into());
        }
        apply_discovered_pod_groups(&mut unsigned.descriptor, discovered)?;
        return Ok(SignDeployOutput::request(unsigned.descriptor, capabilities));
    }

    let bootstrap_pubkey_hash = unsigned.bootstrap_pubkey_hash.clone();
    let signed = sign_deploy(unsigned, fetched.policy, fetched.log_encryption, now)?;
    Ok(SignDeployOutput::Signed {
        customer_descriptor_blob: signed.customer_descriptor_blob,
        org_keyring_blob: signed.org_keyring_blob,
        signed_policy_artifact: signed.signed_policy_artifact,
        bootstrap_pubkey_hash,
    })
}

fn sign_deploy_file(args: &SignDeployArgs) -> CommandResult<serde_json::Value> {
    let paths = use_keys_dir(&args.org.keys_dir)?;
    let inputs = serde_json::from_slice(&std::fs::read(&args.inputs)?)
        .map_err(|error| format!("invalid --inputs: {error}"))?;
    let output = sign_deploy_round(&paths, args.org.org_id, inputs, Utc::now())?;
    write_out(&args.out, &output)?;
    let result = match output {
        SignDeployOutput::AgentPolicyRequest { .. } => "agent_policy_request",
        SignDeployOutput::Signed { .. } => "signed",
    };
    Ok(json!({ "out": args.out.display().to_string(), "result": result }))
}

/// Attest the instance's TEE and require it to run a deployment this
/// organization signed, as `enclava claim` and `enclava unlock` do. What they
/// read from the platform comes from `--deployment` and is trusted no more:
/// the keyring must verify under the owner key pinned in `--keys-dir`, and
/// each descriptor under that keyring. `address` replaces where that answer
/// says the TEE is.
async fn attested_tee(
    org_id: Uuid,
    app: &str,
    deployment: &Path,
    address: Option<(String, Option<IpAddr>)>,
) -> CommandResult<TeeClient> {
    let relayed = std::fs::read(deployment)?;
    let mut endpoint: UnlockEndpointResponse = serde_json::from_slice(&relayed)
        .map_err(|error| format!("invalid --deployment: {error}"))?;
    if let Some((tee_url, tee_resolve_ip)) = address {
        endpoint.tee_url = tee_url;
        endpoint.tee_resolve_ip = tee_resolve_ip;
    }
    attest_endpoint_org_bound_tee(org_id, app, &endpoint, None, None).await
}

impl TeeArgs {
    async fn attested_tee(&self) -> CommandResult<TeeClient> {
        let address = (self.tee_url.clone(), self.tee_resolve_ip);
        attested_tee(self.org.org_id, &self.app, &self.deployment, Some(address)).await
    }
}

async fn claim(args: &TeeArgs) -> CommandResult<serde_json::Value> {
    let paths = use_keys_dir(&args.org.keys_dir)?;
    let org = args.org.org_id.to_string();
    stored_keyring(args.org.org_id)?;
    let bootstrap = bootstrap_seed(&paths, args.org.org_id, &args.app)?;
    let password = keys::read_secret_file(&args.password_file, "password")?;
    // Before the TEE is contacted: it returns the recovery mnemonic once.
    prepare_recovery_mnemonic_sink(&paths, &org, &args.app, MnemonicCapture::Store, true)?;
    let tee = args.attested_tee().await?;
    claim_over_attested_tee(&tee, &paths, &org, &args.app, &bootstrap, &password).await?;
    let mnemonic_file = keys::app_mnemonic_path(&paths, &org, &args.app);
    Ok(json!({
        "app": args.app,
        "org_id": org,
        "state": "claimed",
        "recovery_mnemonic_file": mnemonic_file.display().to_string(),
    }))
}

/// The claim exchange of `enclava claim`, on a TEE already attested and bound
/// to an organization-signed deployment. Kept apart from that command only
/// because it prints its progress on stdout.
async fn claim_over_attested_tee(
    tee: &TeeClient,
    paths: &CliPaths,
    org: &str,
    app: &str,
    bootstrap: &[u8; 32],
    password: &str,
) -> CommandResult<()> {
    let challenge = tee.bootstrap_challenge().await?;
    let signing_key = SigningKey::from_bytes(bootstrap);
    // The challenge is base64url bytes; the TEE verifies the decoded bytes.
    let challenge_bytes = URL_SAFE_NO_PAD
        .decode(challenge.nonce.as_bytes())
        .map_err(|error| format!("invalid bootstrap challenge encoding: {error}"))?;
    let signature = URL_SAFE_NO_PAD.encode(signing_key.sign(&challenge_bytes).to_bytes());
    let bootstrap_pubkey = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    let result = match tee
        .bootstrap_claim(&challenge.nonce, &bootstrap_pubkey, &signature, password)
        .await
    {
        Ok(result) => result,
        // Ownership committed but the answer carrying the one-time mnemonic
        // was lost: never retry the claim.
        Err(_) if tee.claim_state_is_successful().await.unwrap_or(false) => {
            return Err(ownership_committed_recovery_backup_incomplete(
                "the claim response was lost after the TEE committed ownership, so the \
                 one-time recovery mnemonic was never received"
                    .to_string(),
            ));
        }
        Err(error) => return Err(error.into()),
    };
    let mnemonic = result.mnemonic.ok_or_else(|| {
        ownership_committed_recovery_backup_incomplete(
            "the TEE's claim response contained no recovery mnemonic".to_string(),
        )
    })?;
    store_recovery_mnemonic_after_claim(paths, org, app, &mnemonic)
}

async fn unlock(args: &TeeArgs) -> CommandResult<serde_json::Value> {
    use_keys_dir(&args.org.keys_dir)?;
    stored_keyring(args.org.org_id)?;
    let password = keys::read_secret_file(&args.password_file, "password")?;
    let tee = args.attested_tee().await?;
    unlock_over_attested_tee(&tee, &password).await?;
    Ok(json!({
        "app": args.app,
        "org_id": args.org.org_id.to_string(),
        "state": "unlocked",
    }))
}

async fn unlock_over_attested_tee(tee: &TeeClient, password: &str) -> CommandResult<()> {
    tee.unlock(password).await?;
    wait_for_unlock_completion(tee).await
}

async fn config_set(args: &ConfigSetArgs) -> CommandResult<serde_json::Value> {
    use_keys_dir(&args.org.keys_dir)?;
    stored_keyring(args.org.org_id)?;
    // No parser detail in either refusal: it could quote a token or a value.
    let token = std::fs::read(&args.config_token)?;
    let token: ConfigTokenResponse = serde_json::from_slice(&token)
        .map_err(|_| "invalid --config-token: not a config token answer")?;
    let values = std::fs::read(&args.values)?;
    let values: BTreeMap<String, String> = serde_json::from_slice(&values)
        .map_err(|_| "invalid --values: expected a JSON object of string values")?;
    for key in values.keys() {
        validate_config_key(key)?;
    }
    // The token names the config endpoint; the client takes the base above it.
    let address = token.tee_url.as_deref().map(|url| {
        let url = url.trim_end_matches('/');
        let base = url.strip_suffix("/config").unwrap_or(url);
        (base.to_string(), token.tee_resolve_ip)
    });
    let tee = attested_tee(args.org.org_id, &args.app, &args.deployment, address).await?;
    let stored = store_config(&tee, &values, &token.token).await?;
    write_out(&args.out, &json!({ "stored": stored }))?;
    Ok(json!({ "out": args.out.display().to_string(), "stored": stored }))
}

/// The writes of `enclava config set`, on a TEE already attested and bound.
/// Returns the keys stored; the caller reports each to the platform.
async fn store_config<'v>(
    tee: &TeeClient,
    values: &'v BTreeMap<String, String>,
    token: &str,
) -> CommandResult<Vec<&'v str>> {
    let mut stored = Vec::new();
    for (key, value) in values {
        tee.config_set(key, value, token).await.map_err(|error| {
            format!("storing {key} failed: {error}; stored before it: {stored:?}")
        })?;
        stored.push(key.as_str());
    }
    Ok(stored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::app::tests::{
        IsolatedStateEnv, dev_json_attestation_body, pinned_tee_env, spawn_local_tls_server,
    };
    use crate::commands::ownership::{org_signed_deployments, org_signed_launch};
    use enclava_cli::api_types::SignedDeployment;
    use enclava_cli::descriptor::DeploymentDescriptorEnvelope;
    use enclava_cli::platform_release::PlatformRelease;
    use enclava_cli::policy_artifact::{SignedPolicyArtifact, policy_artifact_signing_input};
    use enclava_cli::tee_client::VerifiedSnpLaunchIdentity;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    const ORG_ID: Uuid = Uuid::from_u128(0x11111111_2222_3333_4444_555555555555);
    const SERVICE_USER_ID: Uuid = Uuid::from_u128(0x66666666_7777_8888_9999_aaaaaaaaaaaa);
    const APP: &str = "demo";
    const PASSWORD: &str = "correct-horse-battery-staple";
    const POLICY: &str = "package agent_policy\n";
    const CONFIG_TOKEN: &str = "config-token-for-one-instance";
    const CONFIG_VALUE: &str = "config-value-kept-in-the-tee";
    // Publicly documented BIP39 test vector, never a real secret.
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    // An origin of the bundled dev trust profile: a deployment context
    // without an envelope then selects that profile's signed baseline.
    const API_URL: &str = "http://localhost:3000";

    /// A keys directory under an isolated CLI state root. Dropping it clears
    /// the state-root override before the shared env lock is released.
    struct KeysDir {
        env: IsolatedStateEnv,
    }

    impl Drop for KeysDir {
        fn drop(&mut self) {
            config::set_state_root(None);
        }
    }

    impl KeysDir {
        /// A new keys directory with the organization's keyring written.
        fn new() -> Self {
            let keys = Self {
                env: pinned_tee_env("http://127.0.0.1:1"),
            };
            init_keys(&keys.dir()).expect("init-keys in a new directory");
            keys.write_keyring().expect("keyring body");
            keys
        }

        fn dir(&self) -> PathBuf {
            self.env.paths().root.join("partner-keys")
        }

        fn paths(&self) -> CliPaths {
            CliPaths::from_root(self.dir()).unwrap()
        }

        fn org(&self) -> OrgKeysArgs {
            OrgKeysArgs {
                keys_dir: self.dir(),
                org_id: ORG_ID,
            }
        }

        fn keyring_file(&self) -> PathBuf {
            self.dir().join("keyring-body.json")
        }

        fn write_keyring(&self) -> CommandResult<serde_json::Value> {
            keyring_body(&KeyringArgs {
                org: self.org(),
                service_user_id: SERVICE_USER_ID,
                out: self.keyring_file(),
            })
        }

        fn owner(&self) -> UserSigningKey {
            owner_key(&self.paths(), ORG_ID, SERVICE_USER_ID).unwrap()
        }

        /// Every secret this directory and these tests hold, as printed.
        fn secrets(&self) -> Vec<String> {
            let seed = keys::load_recovery_seed(&self.paths()).unwrap().unwrap();
            let owner = keys::derive_ed25519_seed(&seed, &format!("org-owner/{ORG_ID}")).unwrap();
            let bootstrap = keys::derive_app_bootstrap_seed(ORG_ID, APP, &seed).unwrap();
            let mut secrets: Vec<String> = [PASSWORD, MNEMONIC, CONFIG_TOKEN, CONFIG_VALUE]
                .map(String::from)
                .into();
            secrets.extend([seed, owner, bootstrap].map(hex::encode));
            secrets
        }

        fn assert_no_secret(&self, printed: &str) {
            for secret in self.secrets() {
                assert!(
                    !printed.contains(&secret),
                    "a secret was printed: {printed}"
                );
            }
        }
    }

    fn inputs_json() -> serde_json::Value {
        json!({
            "api_url": API_URL,
            "org_id": ORG_ID,
            "org_slug": "acme",
            "app": {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": APP,
                "namespace": "cap-acme-demo",
                "instance_id": "acme-22222222",
                "service_account": "cap-demo-sa",
                "bootstrap_owner_pubkey_hash": "33".repeat(32),
                "tenant_instance_identity_hash": "44".repeat(32),
                "domain": "demo.acme.enclava.dev",
                "tee_domain": "demo.acme.tee.enclava.dev",
                "custom_domain": null,
                "status": "created",
                "unlock_mode": "password",
                "signer_identity_subject":
                    "https://github.com/acme/demo/.github/workflows/image.yml@refs/heads/main",
                "signer_identity_issuer": "https://token.actions.githubusercontent.com",
                "created_at": "2026-05-09T00:00:00Z",
            },
            "template": {
                "slug": "demo",
                "name": "Demo",
                "description": "demo",
                "version": "1",
                "image": format!("ghcr.io/acme/demo@sha256:{}", "c".repeat(64)),
                "command": ["/bin/demo"],
                "port": 3338,
                "unlock_mode": "password",
                "resources": {
                    "cpu": "1", "memory": "1Gi", "storage": "1Gi", "tls_storage": "1Gi"
                },
                "storage_paths": ["/data"],
                "config_keys": [],
            },
            "deployment_context": {
                "api_signing_pubkey": "test-api-signing-pubkey",
                "tls_certificate_broker_url":
                    "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate",
            },
        })
    }

    fn policy_answer(text: &str) -> serde_json::Value {
        let release = PlatformRelease::load_verified(API_URL).unwrap();
        json!({
            "agent_policy_text": text,
            "agent_policy_sha256": hex::encode(Sha256::digest(text.as_bytes())),
            "genpolicy_version_pin": release.genpolicy_version,
        })
    }

    fn now() -> DateTime<Utc> {
        "2026-07-14T09:30:00Z".parse().unwrap()
    }

    fn round(keys: &KeysDir, inputs: serde_json::Value) -> CommandResult<SignDeployOutput> {
        let inputs = serde_json::from_value(inputs).expect("inputs parse");
        sign_deploy_round(&keys.paths(), ORG_ID, inputs, now())
    }

    fn request_of(output: SignDeployOutput) -> serde_json::Value {
        match output {
            SignDeployOutput::AgentPolicyRequest {
                agent_policy_request,
            } => serde_json::to_value(agent_policy_request).unwrap(),
            SignDeployOutput::Signed { .. } => panic!("signed before an agent policy was given"),
        }
    }

    /// The artifacts as (descriptor, keyring, policy) blobs.
    fn signed_of(output: SignDeployOutput) -> (String, String, String) {
        match output {
            SignDeployOutput::Signed {
                customer_descriptor_blob,
                org_keyring_blob,
                signed_policy_artifact,
                bootstrap_pubkey_hash,
            } => {
                assert_eq!(bootstrap_pubkey_hash, "33".repeat(32));
                (
                    customer_descriptor_blob,
                    org_keyring_blob,
                    signed_policy_artifact,
                )
            }
            SignDeployOutput::AgentPolicyRequest { .. } => panic!("another round was requested"),
        }
    }

    /// Both rounds, as a caller relaying the agent policy drives them.
    fn sign(keys: &KeysDir) -> (String, String, String) {
        let mut second = inputs_json();
        second["agent_policy_request"] = request_of(round(keys, inputs_json()).unwrap());
        second["agent_policy"] = policy_answer(POLICY);
        signed_of(round(keys, second).unwrap())
    }

    /// The unlock read a platform would relay for artifacts it accepted.
    fn deployment_file(keys: &KeysDir, descriptor_blob: &str, keyring_blob: &str) -> PathBuf {
        let descriptor: serde_json::Value = serde_json::from_str(descriptor_blob).unwrap();
        let keyring: serde_json::Value = serde_json::from_str(keyring_blob).unwrap();
        let path = keys.dir().join("unlock-read.json");
        let body = json!({
            "state": "locked",
            "tee_url": "https://tee.example.test",
            "unlock_endpoint": "https://tee.example.test/unlock",
            "claim_endpoint": "https://tee.example.test/bootstrap/claim",
            "org_keyring": {
                "keyring_payload": keyring["keyring"],
                "signature": keyring["signature"],
            },
            "signed_deployments": [{
                "descriptor_payload": descriptor["descriptor"],
                "descriptor_signature": descriptor["signature"],
            }],
        });
        std::fs::write(&path, body.to_string()).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn init_keys_makes_owner_only_key_material_and_refuses_to_overwrite_it() {
        use std::os::unix::fs::PermissionsExt;

        let keys = KeysDir::new();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&keys.dir()), 0o700);
        assert_eq!(mode(&keys.paths().recovery_seed), 0o600);
        assert_eq!(mode(&keys.keyring_file()), 0o600);

        let seed = std::fs::read(keys.paths().recovery_seed).unwrap();
        let refused = init_keys(&keys.dir())
            .expect_err("a second init-keys must not replace the keys")
            .to_string();
        assert!(refused.contains("refusing to overwrite"), "{refused}");
        assert_eq!(std::fs::read(keys.paths().recovery_seed).unwrap(), seed);
        keys.assert_no_secret(&refused);
    }

    #[test]
    fn one_keys_directory_serves_one_organization() {
        let keys = KeysDir::new();
        // First use binds the directory, so one leaked recovery seed can
        // only ever expose the single organization made from it.
        assert_eq!(
            std::fs::read_to_string(keys.dir().join("partner-org")).unwrap(),
            ORG_ID.to_string()
        );
        let other = Uuid::from_u128(0x99999999_9999_9999_9999_999999999999);
        let refused = keyring_body(&KeyringArgs {
            org: OrgKeysArgs {
                keys_dir: keys.dir(),
                org_id: other,
            },
            service_user_id: SERVICE_USER_ID,
            out: keys.dir().join("other-org.json"),
        })
        .expect_err("a second organization must not share a keys directory")
        .to_string();
        assert!(refused.contains("is bound to organization"), "{refused}");
        let refused_bootstrap = bootstrap_seed(&keys.paths(), other, APP)
            .expect_err("bootstrap keys stay with the bound organization")
            .to_string();
        assert!(
            refused_bootstrap.contains("is bound to organization"),
            "{refused_bootstrap}"
        );
        assert!(!keys.dir().join("other-org.json").exists());

        // The bound organization keeps working, and no secret was printed.
        let printed = keys.write_keyring().unwrap().to_string();
        keys.assert_no_secret(&refused);
        keys.assert_no_secret(&refused_bootstrap);
        keys.assert_no_secret(&printed);
    }

    #[test]
    fn keyring_body_verifies_and_is_replayed_unchanged() {
        let keys = KeysDir::new();
        let owner = keys.owner();
        let first = std::fs::read(keys.keyring_file()).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&first).unwrap();

        // What CAP checks on registration, and what an unlock later checks
        // on the keyring the platform relays back.
        assert_eq!(body["version"], 1);
        assert_eq!(body["signing_pubkey"], hex::encode(owner.public.to_bytes()));
        let relayed = serde_json::from_value(json!({
            "keyring_payload": body["keyring_payload"],
            "signature": body["signature"],
        }))
        .unwrap();
        let verified = keyring::verify_relayed_keyring(&relayed, &owner.public, ORG_ID).unwrap();
        let [member] = verified.keyring.members.as_slice() else {
            panic!("exactly the service user is a member");
        };
        assert_eq!(member.user_id, SERVICE_USER_ID);
        assert_eq!(member.role, Role::Owner);
        assert_eq!(member.pubkey.to_bytes(), owner.public.to_bytes());

        // The state lives in the keys directory, not the ambient state root.
        let stored = keys.dir().join("state").join(ORG_ID.to_string());
        assert!(stored.join("org_keyring.json").exists());
        assert!(stored.join("owner_pubkey").exists());
        assert!(!keys.env.paths().root.join("state").exists());

        let printed = keys.write_keyring().unwrap().to_string();
        assert_eq!(std::fs::read(keys.keyring_file()).unwrap(), first);
        keys.assert_no_secret(&printed);
        keys.assert_no_secret(&String::from_utf8(first).unwrap());

        let other_user = keyring_body(&KeyringArgs {
            org: keys.org(),
            service_user_id: Uuid::from_u128(1),
            out: keys.dir().join("other.json"),
        })
        .expect_err("the stored keyring names another service user")
        .to_string();
        assert!(other_user.contains("--service-user-id"), "{other_user}");
    }

    #[test]
    fn signed_artifacts_verify_and_match_the_interactive_path_byte_for_byte() {
        let keys = KeysDir::new();
        let owner = keys.owner();
        let paths = keys.paths();

        // What `template deploy` does once it has read the platform: the
        // same answers, the same key, a fixed id and clock.
        let mut answers = inputs_json();
        let app: AppResponse = serde_json::from_value(answers["app"].take()).unwrap();
        let template: HostedTemplate = serde_json::from_value(answers["template"].take()).unwrap();
        let context: DeploymentContextResponse =
            serde_json::from_value(answers["deployment_context"].take()).unwrap();
        let app_config = template_app_config(&template, APP);
        let release = PlatformRelease::load_verified(API_URL).unwrap();
        let anchors = release_anchors(&context, &release).unwrap();
        let interactive = unsigned_deploy(UnsignedDeployParams {
            paths: &paths,
            app: &app,
            app_config: &app_config,
            image_ref: ImageRef::parse(&template.image).unwrap(),
            deploy_unlock_mode: &template.unlock_mode,
            workload_security_profile: template_workload_security_profile(&template).unwrap(),
            deployment_context: context,
            release,
            anchors,
            org_id: ORG_ID,
            org_name: "acme".to_string(),
            key_org: "acme",
            deployer_key: keys.owner(),
            deploy_id: Uuid::from_u128(7),
            created_at: now(),
        })
        .unwrap();
        let request = AgentPolicyRequest {
            descriptor: interactive.descriptor.clone(),
            supports_pod_supplemental_groups: false,
            supports_runtime_class_resolution: false,
        };
        let answer = serde_json::from_value(policy_answer(POLICY)).unwrap();
        let AgentPolicyAnswer::Policy(policy) =
            verified_agent_policy_answer(answer, &interactive.release).unwrap()
        else {
            panic!("a policy answer");
        };
        let expected =
            sign_deploy(interactive, policy.policy, policy.log_encryption, now()).unwrap();

        let mut second = inputs_json();
        second["agent_policy_request"] = serde_json::to_value(&request).unwrap();
        second["agent_policy"] = policy_answer(POLICY);
        let signed = round(&keys, second).unwrap();
        let (descriptor_blob, keyring_blob, policy_blob) = signed_of(signed);
        assert_eq!(descriptor_blob, expected.customer_descriptor_blob);
        assert_eq!(keyring_blob, expected.org_keyring_blob);
        assert_eq!(policy_blob, expected.signed_policy_artifact);

        // And they verify with the helpers used for human-signed artifacts.
        let descriptor: DeploymentDescriptorEnvelope =
            serde_json::from_str(&descriptor_blob).unwrap();
        enclava_cli::descriptor::verify(&descriptor, &owner.public).unwrap();
        assert_eq!(descriptor.signing_key_id, format!("cli:{SERVICE_USER_ID}"));
        let keyring_envelope: OrgKeyringEnvelope = serde_json::from_str(&keyring_blob).unwrap();
        let org_keyring = keyring::verify_keyring(&keyring_envelope, &owner.public).unwrap();
        let artifact: SignedPolicyArtifact = serde_json::from_str(&policy_blob).unwrap();
        let rego_hash: [u8; 32] = Sha256::digest(artifact.rego_text.as_bytes()).into();
        let signature = hex::decode(&artifact.signature).unwrap();
        UserSigningKey::verify(
            &owner.public,
            &policy_artifact_signing_input(&artifact.metadata, &rego_hash),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .unwrap();
        assert_eq!(artifact.agent_policy_text, POLICY);
        let policy_hash: [u8; 32] = Sha256::digest(POLICY.as_bytes()).into();
        assert_eq!(
            descriptor.descriptor.expected_agent_policy_hash,
            policy_hash
        );

        // The check a claim or unlock makes on what the platform relays back.
        let relayed: Vec<SignedDeployment> = serde_json::from_value(json!([{
            "descriptor_payload": descriptor.descriptor,
            "descriptor_signature": hex::encode(descriptor.signature.to_bytes()),
        }]))
        .unwrap();
        let authorized =
            enclava_cli::descriptor::verify_signed_deployments(&relayed, org_keyring, APP);
        assert_eq!(authorized.len(), 1);

        for printed in [&descriptor_blob, &keyring_blob, &policy_blob] {
            keys.assert_no_secret(printed);
        }
    }

    #[test]
    fn sign_deploy_refuses_inputs_it_would_not_bind() {
        let keys = KeysDir::new();
        let refusal = |inputs: serde_json::Value| {
            round(&keys, inputs)
                .expect_err("these inputs must be refused")
                .to_string()
        };

        let mut unknown = inputs_json();
        unknown["instance_name"] = json!(APP);
        let unknown = serde_json::from_value::<SignDeployInputs>(unknown)
            .expect_err("an unknown field is rejected")
            .to_string();
        assert!(
            unknown.contains("unknown field `instance_name`"),
            "{unknown}"
        );

        let mut other_org = inputs_json();
        other_org["org_id"] = json!(Uuid::from_u128(9));
        assert!(refusal(other_org).contains("does not match --org-id"));

        let mut tagged = inputs_json();
        tagged["template"]["image"] = json!("ghcr.io/acme/demo:latest");
        assert!(refusal(tagged).contains("digest-pinned"));

        // An answer generated for one descriptor never signs another.
        let request = request_of(round(&keys, inputs_json()).unwrap());
        let mut changed = inputs_json();
        changed["app"]["domain"] = json!("other.acme.enclava.dev");
        changed["agent_policy_request"] = request.clone();
        changed["agent_policy"] = policy_answer(POLICY);
        assert!(refusal(changed).contains("does not match these inputs"));

        // Nor does an answer whose text is not the one it hashes.
        let mut forged = inputs_json();
        forged["agent_policy_request"] = request.clone();
        forged["agent_policy"] = policy_answer(POLICY);
        forged["agent_policy"]["agent_policy_text"] = json!("package other\n");
        assert!(refusal(forged).contains("does not match agent_policy_text"));

        let mut unanswered = inputs_json();
        unanswered["agent_policy_request"] = request;
        assert!(refusal(unanswered).contains("needs the platform's answer"));
    }

    #[test]
    fn discovered_pod_groups_take_one_more_round_and_are_signed() {
        let keys = KeysDir::new();
        let mut base = inputs_json();
        base["deployment_context"]["pod_supplemental_groups_supported"] = json!(true);

        let first = request_of(round(&keys, base.clone()).unwrap());
        assert_eq!(first["supports_pod_supplemental_groups"], true);
        let mut second = base.clone();
        second["agent_policy_request"] = first;
        second["agent_policy"] = policy_answer(POLICY);
        second["agent_policy"]["pod_supplemental_groups"] = json!([6, 0, 6]);
        let declared = request_of(round(&keys, second).unwrap());
        assert_eq!(
            declared["descriptor"]["pod_supplemental_groups"],
            json!([0, 6])
        );

        let mut third = base;
        third["agent_policy_request"] = declared;
        third["agent_policy"] = policy_answer(POLICY);
        let (descriptor_blob, _, _) = signed_of(round(&keys, third).unwrap());
        let descriptor: DeploymentDescriptorEnvelope =
            serde_json::from_str(&descriptor_blob).unwrap();
        enclava_cli::descriptor::verify(&descriptor, &keys.owner().public).unwrap();
        assert_eq!(
            descriptor.descriptor.pod_supplemental_groups,
            Some(vec![0, 6])
        );
    }

    #[test]
    fn resolved_runtime_class_takes_one_more_round_and_is_signed() {
        let keys = KeysDir::new();
        let mut base = inputs_json();
        base["deployment_context"]["runtime_class_resolution_supported"] = json!(true);
        let memory = |descriptor: &serde_json::Value, side: &str| {
            descriptor["oci_runtime_spec"]["resources"][side]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == "memory")
                .map(|entry| entry["value"].as_str().unwrap().to_string())
                .unwrap()
        };

        // Round one drafts the class as always and announces the capability.
        let first = request_of(round(&keys, base.clone()).unwrap());
        assert_eq!(first["supports_runtime_class_resolution"], true);
        let drafted_class = first["descriptor"]["expected_runtime_class"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(drafted_class, "kata-qemu-snp-small");
        let limit = memory(&first["descriptor"], "limits");

        // The platform answers the class instead of a policy: one more
        // round, whose request names it and requests the whole limit.
        let mut second = base.clone();
        second["agent_policy_request"] = first.clone();
        second["agent_policy"] = json!({
            "expected_runtime_class": "kata-qemu-snp-small",
            "workload_recipe": "tuned",
        });
        let resolved = request_of(round(&keys, second).unwrap());
        assert_eq!(
            resolved["descriptor"]["expected_runtime_class"],
            "kata-qemu-snp-small"
        );
        assert_eq!(memory(&resolved["descriptor"], "requests"), limit);
        assert_eq!(memory(&resolved["descriptor"], "limits"), limit);
        assert_eq!(
            resolved["descriptor"]["nonce"],
            first["descriptor"]["nonce"]
        );
        assert_eq!(
            resolved["descriptor"]["deploy_id"],
            first["descriptor"]["deploy_id"]
        );

        // The policy generated for that descriptor is signed.
        let mut third = base.clone();
        third["agent_policy_request"] = resolved.clone();
        third["agent_policy"] = policy_answer(POLICY);
        third["agent_policy"]["expected_runtime_class"] = json!("kata-qemu-snp-small");
        third["agent_policy"]["workload_recipe"] = json!("tuned");
        let (descriptor_blob, _, _) = signed_of(round(&keys, third).unwrap());
        let descriptor: DeploymentDescriptorEnvelope =
            serde_json::from_str(&descriptor_blob).unwrap();
        enclava_cli::descriptor::verify(&descriptor, &keys.owner().public).unwrap();
        assert_eq!(
            descriptor.descriptor.expected_runtime_class,
            "kata-qemu-snp-small"
        );
        let signed = serde_json::to_value(&descriptor.descriptor).unwrap();
        assert_eq!(memory(&signed, "requests"), limit);

        // A class the release does not run is refused, as is a class
        // answered again after the descriptor names one, a policy generated
        // for another class, and a class answer nobody asked for.
        let refusal = |inputs: serde_json::Value| match round(&keys, inputs) {
            Ok(_) => panic!("the round must be refused"),
            Err(error) => error.to_string(),
        };
        let mut unknown = base.clone();
        unknown["agent_policy_request"] = first.clone();
        unknown["agent_policy"] = json!({"expected_runtime_class": "kata-qemu-coco-dev"});
        assert!(refusal(unknown).contains("platform release does not run"));

        let mut again = base.clone();
        again["agent_policy_request"] = resolved.clone();
        again["agent_policy"] = json!({"expected_runtime_class": drafted_class});
        assert!(refusal(again).contains("runtime class answered again"));

        let mut other_class = base.clone();
        other_class["agent_policy_request"] = resolved;
        other_class["agent_policy"] = policy_answer(POLICY);
        other_class["agent_policy"]["expected_runtime_class"] = json!(drafted_class);
        assert!(refusal(other_class).contains("generated the policy for the runtime class"));

        let legacy_first = request_of(round(&keys, inputs_json()).unwrap());
        assert!(
            legacy_first
                .get("supports_runtime_class_resolution")
                .is_none()
        );
        let mut unasked = inputs_json();
        unasked["agent_policy_request"] = legacy_first;
        unasked["agent_policy"] = json!({"expected_runtime_class": "kata-qemu-snp-small"});
        assert!(refusal(unasked).contains("did not ask it to resolve"));
    }

    fn tee_args(keys: &KeysDir, tee: SocketAddr, deployment: PathBuf) -> TeeArgs {
        let password_file = keys.dir().join("storage-password");
        std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
        TeeArgs {
            org: keys.org(),
            app: APP.to_string(),
            tee_url: format!("https://localhost:{}", tee.port()),
            tee_resolve_ip: Some(tee.ip()),
            deployment,
            password_file,
        }
    }

    fn config_args(
        keys: &KeysDir,
        tee: SocketAddr,
        deployment: PathBuf,
        key: &str,
    ) -> ConfigSetArgs {
        let port = tee.port();
        let config_url = format!("https://localhost:{port}/.well-known/confidential/config");
        let config_token = keys.dir().join("config-token.json");
        let token = json!({
            "token": CONFIG_TOKEN,
            "tee_url": config_url,
            "tee_resolve_ip": tee.ip(),
            "expires_in_seconds": 300,
        });
        std::fs::write(&config_token, token.to_string()).unwrap();
        let values = keys.dir().join("config-values.json");
        std::fs::write(&values, json!({ key: CONFIG_VALUE }).to_string()).unwrap();
        ConfigSetArgs {
            org: keys.org(),
            app: APP.to_string(),
            deployment,
            config_token,
            values,
            out: keys.dir().join("config-stored.json"),
        }
    }

    /// A TEE double: attests as `attestation` says, then serves the
    /// ownership and config routes.
    async fn spawn_tee(
        requests: Arc<Mutex<Vec<String>>>,
        attestation: fn(&str) -> (u16, String),
    ) -> SocketAddr {
        spawn_local_tls_server(requests, move |path| {
            let body = if path.starts_with("/.well-known/confidential/attestation") {
                return attestation(path);
            } else if path.ends_with("/bootstrap/challenge") {
                json!({ "nonce": URL_SAFE_NO_PAD.encode([7u8; 32]), "ttl_seconds": 60 })
            } else if path.ends_with("/bootstrap/claim") {
                json!({ "status": "claimed", "owner_seed_mnemonic": MNEMONIC })
            } else if path.ends_with("/unlock") || path.contains("/config/") {
                json!({})
            } else if path.ends_with("/status") {
                json!({ "unlock_state": "unlocked" })
            } else {
                return (404, "{}".to_string());
            };
            (200, body.to_string())
        })
        .await
    }

    fn no_evidence(_: &str) -> (u16, String) {
        (500, "{}".to_string())
    }

    /// Evidence bound to a host the client never asked about.
    fn evidence_for_another_host(path: &str) -> (u16, String) {
        let mut body: serde_json::Value =
            serde_json::from_str(&dev_json_attestation_body(path)).unwrap();
        body["runtime_data_binding"]["domain"] = json!("forged.example.test");
        (200, body.to_string())
    }

    /// Evidence that proves the channel but carries no launch identity.
    fn evidence_without_a_launch(path: &str) -> (u16, String) {
        (200, dev_json_attestation_body(path))
    }

    // Unix-only premise: the claim prepares the one-time recovery-mnemonic
    // sink, and production fails closed on platforms without proven
    // secret-rename durability (keys.rs prepare_app_mnemonic_sink) before
    // any attestation refusal is reachable.
    #[cfg(unix)]
    #[tokio::test]
    async fn claim_and_unlock_refuse_a_tee_that_is_not_attested_to_a_signed_launch() {
        let keys = KeysDir::new();
        let (descriptor_blob, keyring_blob, _) = sign(&keys);
        let deployment = deployment_file(&keys, &descriptor_blob, &keyring_blob);

        type Evidence = (fn(&str) -> (u16, String), &'static str);
        let cases: [Evidence; 3] = [
            (no_evidence, "TEE attestation request failed"),
            (evidence_for_another_host, "domain mismatch"),
            (
                evidence_without_a_launch,
                "TEE launch identity does not match any deployment signed by your organization",
            ),
        ];
        for (attestation, expected) in cases {
            let requests = Arc::new(Mutex::new(Vec::new()));
            let tee = spawn_tee(requests.clone(), attestation).await;
            let args = tee_args(&keys, tee, deployment.clone());
            let config = config_args(&keys, tee, deployment.clone(), "API_KEY");
            let refusals = [
                claim(&args).await.expect_err("must be refused"),
                unlock(&args).await.expect_err("must be refused"),
                config_set(&config).await.expect_err("must be refused"),
            ];
            for refused in refusals.map(|refused| refused.to_string()) {
                assert!(refused.contains(expected), "{refused}");
                keys.assert_no_secret(&refused);
            }
            assert!(!config.out.exists());
            let requests = requests.lock().unwrap().clone();
            assert_eq!(requests.len(), 3, "{requests:?}");
            assert!(
                requests
                    .iter()
                    .all(|request| request.contains("/confidential/attestation")),
                "only the three attestation reads may reach the TEE: {requests:?}"
            );
        }

        // Evidence the organization did not sign stops before the TEE is
        // contacted at all.
        let stranger = UserSigningKey::generate(Uuid::from_u128(3));
        let descriptor: DeploymentDescriptorEnvelope =
            serde_json::from_str(&descriptor_blob).unwrap();
        let forged = enclava_cli::descriptor::sign(&stranger, descriptor.descriptor, "x".into());
        let forged = serde_json::to_string(&forged).unwrap();
        let forged = deployment_file(&keys, &forged, &keyring_blob);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let tee = spawn_tee(requests.clone(), evidence_without_a_launch).await;
        let refused = claim(&tee_args(&keys, tee, forged))
            .await
            .expect_err("a descriptor signed by a stranger authorizes nothing")
            .to_string();
        assert!(refused.contains("nothing was sent to the TEE"), "{refused}");
        assert!(requests.lock().unwrap().is_empty());

        // A platform-reserved config key is refused before that, too.
        let reserved = config_args(&keys, tee, deployment, "ENCLAVA_INIT_IMAGE");
        let refused = config_set(&reserved)
            .await
            .expect_err("a reserved key is never stored")
            .to_string();
        assert!(refused.contains("is reserved"), "{refused}");
        keys.assert_no_secret(&refused);
        assert!(requests.lock().unwrap().is_empty());
    }

    // Unix-only premise: the claim prepares the one-time recovery-mnemonic
    // sink, and production fails closed on platforms without proven
    // secret-rename durability (keys.rs prepare_app_mnemonic_sink) before
    // any attestation refusal is reachable.
    #[cfg(unix)]
    #[tokio::test]
    async fn claim_and_unlock_succeed_on_a_tee_attested_to_the_signed_launch() {
        let keys = KeysDir::new();
        let paths = keys.paths();
        let (descriptor_blob, keyring_blob, _) = sign(&keys);
        let deployment = deployment_file(&keys, &descriptor_blob, &keyring_blob);
        let descriptor: DeploymentDescriptorEnvelope =
            serde_json::from_str(&descriptor_blob).unwrap();
        let descriptor = descriptor.descriptor;

        // The launch check: only an SNP report carrying the signed launch
        // hash and firmware measurement binds. The double's development
        // evidence has no report, so the identity a good report yields is
        // supplied here and the double's channel stands in for the pinned one.
        let relayed = std::fs::read(&deployment).unwrap();
        let endpoint = serde_json::from_slice(&relayed).unwrap();
        let deployments = org_signed_deployments(ORG_ID, APP, &endpoint).unwrap();
        let mut firmware_measurement = [0u8; 48];
        let expected = descriptor.expected_firmware_measurement.as_bytes();
        firmware_measurement[..expected.len()].copy_from_slice(expected);
        let attested = VerifiedSnpLaunchIdentity {
            host_data: descriptor.expected_cc_init_data_hash,
            firmware_measurement,
        };
        let bound = org_signed_launch(Some(&attested), &deployments, None, None, None)
            .expect("the signed launch");
        assert_eq!(bound.deploy_id, descriptor.deploy_id.to_string());
        let other_launch = VerifiedSnpLaunchIdentity {
            host_data: [0xee; 32],
            ..attested
        };
        assert!(org_signed_launch(Some(&other_launch), &deployments, None, None, None).is_err());
        assert!(org_signed_launch(None, &deployments, None, None, None).is_err());

        let requests = Arc::new(Mutex::new(Vec::new()));
        let address = spawn_tee(requests.clone(), no_evidence).await;
        // Read when the client is built; the env guard restores it.
        unsafe { std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging") };
        let url = format!("https://localhost:{}", address.port());
        let tee = TeeClient::new_with_resolve_ip(&url, Some(address.ip()));
        let org = ORG_ID.to_string();
        let bootstrap = bootstrap_seed(&paths, ORG_ID, APP).unwrap();
        prepare_recovery_mnemonic_sink(&paths, &org, APP, MnemonicCapture::Store, true).unwrap();
        claim_over_attested_tee(&tee, &paths, &org, APP, &bootstrap, PASSWORD)
            .await
            .expect("claim over the attested channel");
        unlock_over_attested_tee(&tee, PASSWORD)
            .await
            .expect("unlock over the attested channel");
        let values: BTreeMap<String, String> = ["DB_URL", "API_KEY"]
            .map(|key| (key.to_string(), CONFIG_VALUE.to_string()))
            .into();
        let stored = store_config(&tee, &values, CONFIG_TOKEN)
            .await
            .expect("config over the attested channel");
        assert_eq!(stored, ["API_KEY", "DB_URL"]);

        // The one-time mnemonic is kept in the keys directory.
        let mnemonic = keys::load_app_mnemonic(&paths, &org, APP).unwrap();
        assert_eq!(mnemonic.as_deref(), Some(MNEMONIC));
        let requests = requests.lock().unwrap().clone();
        let position = |route: &str| {
            requests
                .iter()
                // The recorder writes "METHOD path body": match the path
                // token, not the line tail (an empty body leaves a space).
                .position(|request| {
                    request
                        .split(' ')
                        .nth(1)
                        .is_some_and(|path| path.ends_with(route))
                })
                .unwrap_or_else(|| panic!("{route} missing from {requests:?}"))
        };
        assert!(position("/bootstrap/challenge") < position("/bootstrap/claim"));
        assert!(position("/bootstrap/claim") < position("/unlock"));
        assert!(position("/unlock") < position("/status"));
        assert!(position("/status") < position("/config/API_KEY"));
        assert!(position("/config/API_KEY") < position("/config/DB_URL"));
    }
}
