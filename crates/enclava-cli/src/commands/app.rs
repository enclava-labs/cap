use clap::Args;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use futures::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::commands::ownership::{MnemonicCapture, mnemonic_capture_from_flags};
use crate::commands::{counted_progress, format_duration, timed_progress};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use clap::Subcommand;
use enclava_cli::api_client::{ApiClient, ApiError, is_deferred_idempotency_in_progress};
use enclava_cli::api_types::*;
use enclava_cli::app_config::{AppConfig, AppConfigError};
use enclava_cli::config::{self, CliPaths};
use enclava_cli::descriptor::{
    CapAppOciRuntimeSpecInput, DeploymentDescriptorBuildInput, Sidecars, SignerIdentity,
    build_descriptor, cap_app_oci_runtime_spec,
};
use enclava_cli::keyring::{
    OrgKeyringEnvelope, keyring_fingerprint, load_keyring_envelope, load_trusted_owner,
    member_allows_deploy, store_keyring_envelope, store_trusted_owner, verify_keyring,
};
use enclava_cli::keys;
use enclava_cli::platform_release::{PlatformRelease, PlatformReleaseEnvelope, verify_envelope};
use enclava_cli::tee_client::TERMINAL_BOOTSTRAP_FAILED_STEPS;
use enclava_cli::tee_client::{
    BIND_MOUNT_NAMESPACES_STAGE, TeeBootstrapStatus, TeeClient, TeeError, TerminalBootstrapError,
    parse_terminal_bootstrap_error,
};
use enclava_common::log_encryption::{
    EncryptedLogFrame, LOG_ENCRYPTION_ALGORITHM, decrypt_log_frame, generate_log_keypair,
    log_keypair_from_private_key,
};
use enclava_common::types::{ResourceLimits, UnlockMode};
use enclava_engine::manifest::cc_init_data;
use enclava_engine::types::{
    AttestationConfig, ConfidentialApp, Container, DomainSpec, GeneratedAgentPolicy,
    LogEncryptionConfig, StorageSpec, WorkloadArtifactBinding, WorkloadSecurityProfile,
};
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;

use crate::commands::template::{
    is_supported_stable_ssh_template, normalize_stable_ssh_endpoint,
    should_retry_api_transport_error,
};

const DEPLOY_HEALTH_TIMEOUT_SECONDS: u64 = 900;

/// Resolve app name from --app flag or enclava.toml.
fn resolve_app_name(explicit: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(name) = explicit {
        return Ok(name.clone());
    }
    let config = AppConfig::find_and_load()?;
    Ok(config.app.name)
}

/// Like `resolve_app_name`, but returns `Ok(None)` when neither `--app` nor an
/// `enclava.toml` is present, so org-level `list`/`revoke` can fall back to the
/// org-scoped endpoints. `select`/`generate` keep using `resolve_app_name`.
fn resolve_optional_app_name(
    explicit: &Option<String>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(name) = explicit {
        return Ok(Some(name.clone()));
    }
    Ok(optional_app_name_from_config_result(
        AppConfig::find_and_load(),
    )?)
}

fn optional_app_name_from_config_result(
    result: Result<AppConfig, AppConfigError>,
) -> Result<Option<String>, AppConfigError> {
    match result {
        Ok(config) => Ok(Some(config.app.name)),
        Err(AppConfigError::ReadFile { path, source })
            if source.kind() == std::io::ErrorKind::NotFound
                && Path::new(&path).file_name().and_then(|name| name.to_str())
                    == Some("enclava.toml") =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Only a missing `enclava.toml` gets the "run `enclava init`" hint; a file
/// that exists but fails to parse or validate reports its own error, so the
/// user learns which key to fix.
fn load_deploy_app_config(
    result: Result<AppConfig, AppConfigError>,
) -> Result<AppConfig, Box<dyn std::error::Error>> {
    match result {
        Ok(config) => Ok(config),
        Err(AppConfigError::ReadFile { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Err("no enclava.toml found -- run `enclava init` or specify --app".into())
        }
        Err(error) => Err(error.into()),
    }
}

/// Build an authenticated API client from stored config/credentials.
fn build_api_client() -> Result<(ApiClient, CliPaths, config::CliConfig), Box<dyn std::error::Error>>
{
    let paths = CliPaths::resolve()?;
    let cli_config = config::load_config(&paths)?;
    let creds = config::load_credentials(&paths)?;
    let api = ApiClient::from_config(&cli_config, &creds);
    Ok((api, paths, cli_config))
}

/// Parse KEY=VALUE pairs from --set flags. Reserved keys are refused here
/// (cap#410 C4), before any network call or file read.
fn parse_config_vars(vars: &[String]) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    vars.iter()
        .map(|v| {
            let (key, value) = v
                .split_once('=')
                .ok_or_else(|| format!("invalid config format '{v}': expected KEY=VALUE"))?;
            crate::commands::config::validate_config_key(key)?;
            Ok((key.to_string(), value.to_string()))
        })
        .collect()
}

pub(crate) fn parse_config_inputs(
    vars: &[String],
    file_vars: &[String],
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    // Key-only preflight (cap#410 C4, review 4729741722): every key —
    // inline and file — is validated before any file is opened, so a
    // reserved key later in the list is reported even when an earlier
    // --set-file entry's path is missing or unreadable.
    for entry in file_vars {
        let (key, _) = entry
            .split_once('=')
            .ok_or_else(|| format!("invalid config file format '{entry}': expected KEY=PATH"))?;
        crate::commands::config::validate_config_key(key)?;
    }
    let mut pairs = parse_config_vars(vars)?;
    for entry in file_vars {
        let (key, path) = entry
            .split_once('=')
            .ok_or_else(|| format!("invalid config file format '{entry}': expected KEY=PATH"))?;
        let value = std::fs::read_to_string(path)
            .map_err(|err| format!("failed to read config file for {key} at {path}: {err}"))?;
        pairs.push((
            key.to_string(),
            value.trim_end_matches(['\r', '\n']).to_string(),
        ));
    }
    Ok(pairs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoragePasswordInput {
    value: Option<String>,
}

impl StoragePasswordInput {
    pub(crate) fn from_file_option(
        path: Option<&PathBuf>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match path {
            Some(path) => Ok(Self {
                value: Some(read_storage_password_file(path)?),
            }),
            None => Ok(Self { value: None }),
        }
    }

    pub(crate) fn ensure_available_for_password_mode(
        &self,
        action: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if self.value.is_some() || storage_password_prompt_available() {
            return Ok(());
        }
        Err(format!(
            "{action} requires an interactive terminal or --storage-password-file <PATH> before changing remote resources"
        )
        .into())
    }

    pub(crate) fn is_from_file(&self) -> bool {
        self.value.is_some()
    }

    fn initial_claim_password(&self) -> Result<String, Box<dyn std::error::Error>> {
        match &self.value {
            Some(value) => Ok(value.clone()),
            None => {
                super::interactive::require_prompt(
                    "pass --storage-password-file <PATH> to provide the storage password non-interactively",
                )?;
                // A pty with no stdin feeder blocks here forever (nohup
                // script-class runs), so name the non-interactive path in
                // whatever log the operator will eventually read.
                eprintln!(
                    "Reading the initial storage password from the terminal; \
                     unattended runs must pass --storage-password-file <PATH>."
                );
                Ok(dialoguer::Password::new()
                    .with_prompt("Set initial storage password")
                    .with_confirmation("Confirm initial storage password", "Passwords don't match")
                    .interact()?)
            }
        }
    }

    fn unlock_password(&self) -> Result<String, Box<dyn std::error::Error>> {
        match &self.value {
            Some(value) => Ok(value.clone()),
            None => {
                super::interactive::require_prompt(
                    "pass --storage-password-file <PATH> to provide the storage password non-interactively",
                )?;
                eprintln!(
                    "Reading the unlock password from the terminal; \
                     unattended runs must pass --storage-password-file <PATH>."
                );
                Ok(dialoguer::Password::new()
                    .with_prompt("Unlock password")
                    .interact()?)
            }
        }
    }
}

fn read_storage_password_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(enclava_cli::keys::read_secret_file(
        path,
        "storage password",
    )?)
}

fn storage_password_prompt_available() -> bool {
    // Both terminals, mirroring secret_from_file_or_prompt's prompted path:
    // dialoguer renders password prompts on stderr, so a piped stderr cannot
    // host the prompt. Recorded-output runs (`2>&1 | tee`) use the file flags.
    super::interactive::prompts_available()
}

fn deploy_should_unlock_before_config(
    is_password_mode: bool,
    needs_initial_claim: bool,
    _has_config_pairs: bool,
) -> bool {
    is_password_mode && !needs_initial_claim
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeployRuntimeTarget {
    AnyReady,
    PasswordLocked,
}

impl DeployRuntimeTarget {
    fn accepts_api_status(self, status: &str) -> bool {
        match self {
            Self::AnyReady => matches!(status, "running" | "locked"),
            Self::PasswordLocked => status == "locked",
        }
    }

    fn accepts_running_pod_phase(self) -> bool {
        matches!(self, Self::AnyReady)
    }

    fn accepts_direct_unlocked(self) -> bool {
        matches!(self, Self::AnyReady)
    }
}

pub(crate) fn deploy_needs_initial_claim(
    is_password_mode: bool,
    ownership_state: Option<&str>,
    app_status: &str,
) -> bool {
    if !is_password_mode {
        return false;
    }
    match ownership_state {
        Some("unclaimed") => true,
        Some(_) => false,
        None => app_status == "creating",
    }
}

/// Unresolved ownership requires claim-ready password input before submission,
/// so a first deployment cannot be stranded by a missing password prompt.
pub(crate) fn deploy_preflight_needs_claim(
    is_password_mode: bool,
    ownership_state: Option<&str>,
    app_status: &str,
) -> bool {
    match ownership_state {
        None => is_password_mode,
        Some(state) => deploy_needs_initial_claim(is_password_mode, Some(state), app_status),
    }
}

mod signing;
pub(crate) use enclava_cli::descriptor::TrustedDeploymentExpectation;
#[cfg(test)]
pub(crate) use signing::{
    ConfidentialAppForCcHash, authorized_health_check, confidential_app_for_cc_hash,
    fetch_policy_with_group_discovery,
};
pub(crate) use signing::{
    SignedDeployBlobParams, UnsignedDeployParams, apply_discovered_pod_groups,
    build_signed_deploy_blobs, ensure_manual_deploy_keyring, fetch_verified_platform_release,
    load_or_derive_bootstrap_private_key, release_anchors, require_workload_command,
    resolve_current_user_org, sign_deploy, unsigned_deploy, verified_agent_policy,
    verified_platform_release,
};

#[derive(Args)]
pub struct CreateArgs {
    /// Container image to deploy (tag resolved to digest automatically)
    #[arg(long)]
    pub image: Option<String>,
    /// Cosign Fulcio identity subject for image-signature verification.
    /// Examples: GitHub Actions OIDC subject
    /// (`https://github.com/<org>/<repo>/.github/workflows/<wf>.yml@refs/heads/<branch>`),
    /// or a maintainer email tied to the keyless OIDC issuer.
    #[arg(long = "signer-subject")]
    pub signer_subject: Option<String>,
    /// Cosign Fulcio issuer URL for the signer identity. Defaults to
    /// the GitHub Actions OIDC issuer when omitted.
    #[arg(
        long = "signer-issuer",
        default_value = "https://token.actions.githubusercontent.com"
    )]
    pub signer_issuer: String,
}

/// Auto-unlock is hard-disabled platform-wide: the CLI no longer implements
/// `auto-unlock enable`, the proxy refuses to arm the seal, and init no
/// longer auto-releases seeds. `unlock.mode = "auto"` can never succeed, so
/// fail fast instead of letting the deploy hit server-side rejection.
fn validate_create_unlock_mode(mode: &str) -> Result<(), &'static str> {
    match mode {
        "auto" => Err(
            "auto_unlock_disabled: auto-unlock cannot be created anymore. \
             Set `unlock.mode = \"password\"` — password apps stay unlockable \
             with `enclava unlock`, and `enclava auto-unlock disable` converts \
             a legacy auto-unlock app.",
        ),
        _ => Ok(()),
    }
}

pub async fn create(args: CreateArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_config = AppConfig::find_and_load()?;
    validate_create_unlock_mode(&app_config.unlock.mode)?;
    let (api, paths, _cli_config) = build_api_client()?;

    let bootstrap_key = if app_config.unlock.mode == "password" {
        let (org_id, org, _) = ensure_manual_deploy_keyring(&api, &paths, false).await?;
        let seed = keys::load_or_create_recovery_seed(&paths)?;
        let app_seed = keys::derive_app_bootstrap_seed(org_id, &app_config.app.name, &seed)?;
        let signing_key = SigningKey::from_bytes(&app_seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let public_key_hash = hex::encode(Sha256::digest(public_key));
        Some((org, hex::encode(app_seed), public_key_hash))
    } else {
        None
    };

    let services: Vec<ServiceSpec> = app_config
        .services
        .iter()
        .map(|(name, svc)| ServiceSpec {
            name: name.clone(),
            image: svc.image.clone(),
            port: svc.port,
            storage_paths: svc.storage_paths.clone().unwrap_or_default(),
        })
        .collect();

    let signer_identity_subject = args.signer_subject.clone();
    let signer_identity_issuer = signer_identity_subject
        .as_ref()
        .map(|_| args.signer_issuer.clone());

    let req = CreateAppRequest {
        name: app_config.app.name.clone(),
        port: app_config.app.port,
        image: args.image,
        unlock_mode: app_config.unlock.mode.clone(),
        bootstrap_pubkey_hash: bootstrap_key
            .as_ref()
            .map(|(_, _, public_key_hash)| public_key_hash.clone()),
        storage_size: app_config.storage.size.clone(),
        tls_storage_size: app_config.storage.tls_size.clone(),
        storage_paths: app_config.storage.paths.clone(),
        cpu: app_config.resources.cpu.clone(),
        memory: app_config.resources.memory.clone(),
        services,
        health_check_enabled: app_config.health.is_some(),
        health_path: app_config.health.as_ref().map(|h| h.path.clone()),
        health_interval: app_config.health.as_ref().map(|h| h.interval),
        health_timeout: app_config.health.as_ref().map(|h| h.timeout),
        signer_identity_subject,
        signer_identity_issuer,
        egress_allowlist: app_config.egress.allowlist_for_request(),
        egress_mode: app_config.egress.mode_for_request(),
    };

    let spinner = ProgressBar::new_spinner();
    spinner.set_style(ProgressStyle::default_spinner().template("{spinner:.green} {msg}")?);
    spinner.set_message("Creating app...");
    spinner.enable_steady_tick(Duration::from_millis(100));

    let resp = api.create_app(&req).await?;

    if let Some((org, private_key_hex, _)) = bootstrap_key {
        let key_path =
            config::save_bootstrap_key(&paths, &org, &app_config.app.name, &private_key_hex)?;
        println!("Bootstrap key saved: {}", key_path.display());
    }

    spinner.finish_with_message(format!("App '{}' created.", resp.name));
    println!();
    println!("  Domain:    {}", resp.domain);
    println!("  Namespace: {}", resp.namespace);
    println!("  Status:    {}", resp.status);
    println!("  Unlock:    {}", resp.unlock_mode);
    println!();
    println!("Next: run `enclava deploy --image <image>@sha256:<digest>` to deploy.");
    if resp.unlock_mode == "password" {
        println!(
            "During deploy, you will be prompted for the initial storage password inside the TEE claim flow."
        );
    }

    Ok(())
}

#[derive(Args)]
pub struct DeployArgs {
    /// Container image to deploy and bind into the customer-signed descriptor.
    /// A tag is resolved to its content digest first.
    #[arg(long)]
    pub image: String,
    /// Set config key=value pairs delivered to TEE after boot
    #[arg(long = "set", value_name = "KEY=VALUE")]
    pub config_vars: Vec<String>,
    /// Set config key from a local file without exposing the value in process arguments.
    #[arg(long = "set-file", value_name = "KEY=PATH")]
    pub config_file_vars: Vec<String>,
    /// File containing the storage password for non-interactive password-mode deploys.
    #[arg(long = "storage-password-file", value_name = "PATH")]
    pub storage_password_file: Option<PathBuf>,
    /// Persist the recovery mnemonic to the protected local keystore so `enclava key backup` can back it up (default).
    #[arg(long, conflicts_with = "no_store_mnemonic")]
    pub store_mnemonic: bool,
    /// Unsupported for password-mode first deploys (which auto-claim): rejected before the deployment is submitted.
    #[arg(long, conflicts_with = "store_mnemonic")]
    pub no_store_mnemonic: bool,
    /// Accept the TEE's deployment even when it is older than the newest deployment this machine recorded for the app (for example after a rollback performed from another machine or the console). The deployment must still be org-signed and bind the TEE, and the id must name exactly the TEE's deployment; accepting clears this machine's newest-deployment mark for the app.
    #[arg(long, value_name = "DEPLOY_ID")]
    pub accept_deployment: Option<String>,
}

/// D3: whether the app's storage paths are the default in play -- the serde
/// default and an explicit "/data" are the same contract.
pub(crate) fn default_storage_path_in_play(app_config: &AppConfig) -> bool {
    app_config.storage.paths == enclava_cli::app_config::default_storage_paths()
}

/// D3: the plain-path storage contract, said at the moment it matters: the
/// default `/data` is only usable when the image ships the directory, because
/// the restricted profile runs a read-only root filesystem. One warning
/// line, value-based, purely informational -- no behaviour change, no new
/// flag.
pub(crate) fn warn_when_default_storage_path_in_play(app_config: &AppConfig) {
    if default_storage_path_in_play(app_config) {
        eprintln!(
            "warning: default storage path /data -- the image must contain it \
             (the restricted profile runs a read-only root filesystem)"
        );
    }
}

pub async fn deploy(args: DeployArgs) -> Result<(), Box<dyn std::error::Error>> {
    let deploy_started = Instant::now();
    let app_config = load_deploy_app_config(AppConfig::find_and_load())?;
    let app_name = app_config.app.name.clone();
    warn_when_default_storage_path_in_play(&app_config);

    let config_pairs = parse_config_inputs(&args.config_vars, &args.config_file_vars)?;
    let (api, paths, cli_config) = build_api_client()?;
    let creds = config::load_credentials(&paths)?;
    let app = api.get_app(&app_name).await?;
    let is_password_mode = app.unlock_mode == "password";
    let storage_password =
        StoragePasswordInput::from_file_option(args.storage_password_file.as_ref())?;
    if is_password_mode {
        storage_password.ensure_available_for_password_mode("password-mode deploy")?;
    }
    // Pre-mutation claim-session gate: a fresh password-mode deploy auto-claims
    // on first boot; refusing a session that cannot claim BEFORE submitting
    // keeps the abort side-effect-free (the post-mutation refusal strands a
    // server-side deployment nothing terminalizes client-side). Live ownership
    // is read first and fed to the same decision the post-submit claim uses
    // (a failed first deploy leaves the app unclaimed outside `creating`);
    // unresolved ownership fails closed -- see `deploy_preflight_needs_claim`.
    let preflight_ownership = api
        .get_unlock_status(&app_name)
        .await
        .ok()
        .and_then(|status| status.ownership_state);
    let preflight_needs_claim = deploy_preflight_needs_claim(
        is_password_mode,
        preflight_ownership.as_deref(),
        &app.status,
    );
    if preflight_needs_claim {
        crate::commands::ownership::ensure_claim_session_now(storage_password.is_from_file())?;
    }
    let capture = mnemonic_capture_from_flags(args.no_store_mnemonic);
    // A fresh password-mode deploy auto-claims ownership on first boot; refuse the
    // no-store sink mode before submitting anything, while the run can still stop
    // without side effects. (The authoritative pre-claim gate also re-checks this
    // inside `claim_initial_ownership`.)
    if capture == MnemonicCapture::Skip && preflight_needs_claim {
        crate::commands::ownership::validate_recovery_mnemonic_sink_mode(capture)?;
    }
    let pb = ProgressBar::new(5);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{bar:30.cyan/blue}] {msg}")?
            .progress_chars("=> "),
    );
    // Polls redraw this bar with real state. A steady ticker would race the
    // password, unlock, and one-time recovery-mnemonic terminal prompts.
    pb.set_message("Preparing signed deployment...");
    let signed_blobs = build_signed_deploy_blobs(SignedDeployBlobParams {
        api: &api,
        paths: &paths,
        cli_config: &cli_config,
        creds: &creds,
        app: &app,
        app_config: &app_config,
        image: &args.image,
        target_unlock_mode: None,
        workload_security_profile: WorkloadSecurityProfile::Restricted,
    })
    .await?;
    // Locally trusted deployment identity, captured before the signed blobs
    // are moved into the deploy request.
    let trusted_deployment = signed_blobs.deployment;

    let req = DeployRequest {
        image: Some(args.image.clone()),
        resources: DeployResourcesSpec {
            cpu: app_config.resources.cpu.clone(),
            memory: app_config.resources.memory.clone(),
            storage: app_config.storage.size.clone(),
            tls_storage: app_config.storage.tls_size.clone(),
        },
        customer_descriptor_blob: Some(signed_blobs.customer_descriptor_blob),
        org_keyring_blob: Some(signed_blobs.org_keyring_blob),
        signed_policy_artifact: Some(signed_blobs.signed_policy_artifact),
    };

    // Phase 1: Deploy
    pb.set_message("Submitting deployment...");
    let resp = api
        .deploy(
            &app_name,
            &req,
            enclava_cli::api_client::DEPLOY_SETTLE_RETRY_WINDOW,
            enclava_cli::api_client::DEPLOY_SETTLE_RETRY_INTERVAL,
        )
        .await?;
    // Bind the app to the org this machine deployed it under the moment the
    // platform accepted the signed request (also on the 202 still-settling
    // arm below), arming the `/users/me` agreement check (cap#465 gap 1).
    // The deployment high-water is advanced only at this command's success
    // tail, once the new deployment has taken over: a workload still serving
    // while the roll is in flight must stay unlockable. The platform has
    // accepted the deploy, so a local write failure is a warning: failing
    // here would skip the wait, config delivery and hold release below.
    if let Some(warning) = crate::commands::deploy_binding::record_org_binding_after_acceptance(
        &paths,
        &signed_blobs.org_id,
        &app_name,
    ) {
        pb.suspend(|| eprintln!("{warning}"));
    }
    // The platform may still be settling the deploy operation past the
    // client's settle-replay window (HTTP 202 accepted, no deployment id).
    // The operation is durable: nothing can be tracked from here without
    // the deployment id, so end the command cleanly instead of failing.
    let Some(deployment_id) = resp.deployment_id.as_deref() else {
        pb.finish_with_message("Deployment accepted, still settling");
        println!();
        println!("  App:    {app_name}");
        println!("  Status: accepted (the platform is still settling the deployment)");
        println!("  Next:   `enclava status --app {app_name}` reports live state. Do not");
        println!("          re-run this deploy until it settles: the signed request is");
        println!("          per-invocation, so a re-run starts a second deployment.");
        return Ok(());
    };
    pb.set_position(1);
    pb.set_message("Manifests applied");

    // Phase 2: Wait for TEE boot (poll status)
    pb.set_position(2);
    pb.set_message("Waiting for TEE boot...");

    let max_wait = Duration::from_secs(DEPLOY_HEALTH_TIMEOUT_SECONDS);
    let poll_interval = Duration::from_secs(3);
    wait_for_deployment_apply_start(&api, &app_name, deployment_id, max_wait, poll_interval, &pb)
        .await?;

    // Phase 3: First ownership claim for password-mode apps.
    //
    // On first boot the app container is intentionally unhealthy until the
    // owner claims storage, so waiting for app-level readiness deadlocks.
    // Instead, wait for the TEE bootstrap endpoint and claim directly.
    let ownership_state = api
        .get_unlock_status(&app_name)
        .await
        .ok()
        .and_then(|status| status.ownership_state);
    let needs_initial_claim =
        deploy_needs_initial_claim(is_password_mode, ownership_state.as_deref(), &app.status);

    if needs_initial_claim {
        pb.set_position(3);
        pb.set_message("Waiting for ownership claim endpoint...");
        if wait_for_bootstrap_endpoint(
            &api,
            &app_name,
            DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
            max_wait,
            poll_interval,
            &pb,
        )
        .await?
        {
            claim_initial_ownership(
                &api,
                &paths,
                &app_name,
                DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
                &storage_password,
                capture,
                None,
            )
            .await?;
            pb.set_message("Ownership claimed");
        } else {
            let runtime_target = if deploy_should_unlock_before_config(
                is_password_mode,
                false,
                !config_pairs.is_empty(),
            ) {
                DeployRuntimeTarget::PasswordLocked
            } else {
                DeployRuntimeTarget::AnyReady
            };
            wait_for_deploy_runtime(
                &api,
                &app_name,
                DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
                max_wait,
                poll_interval,
                &pb,
                runtime_target,
            )
            .await?;
            if deploy_should_unlock_before_config(is_password_mode, false, !config_pairs.is_empty())
            {
                ensure_password_storage_unlocked_for_config(
                    &api,
                    &app_name,
                    DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
                    &pb,
                    &storage_password,
                    args.accept_deployment.as_deref(),
                )
                .await?;
            }
        }
    } else {
        let runtime_target = if deploy_should_unlock_before_config(
            is_password_mode,
            false,
            !config_pairs.is_empty(),
        ) {
            DeployRuntimeTarget::PasswordLocked
        } else {
            DeployRuntimeTarget::AnyReady
        };
        wait_for_deploy_runtime(
            &api,
            &app_name,
            DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
            max_wait,
            poll_interval,
            &pb,
            runtime_target,
        )
        .await?;
        if deploy_should_unlock_before_config(is_password_mode, false, !config_pairs.is_empty()) {
            ensure_password_storage_unlocked_for_config(
                &api,
                &app_name,
                DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
                &pb,
                &storage_password,
                args.accept_deployment.as_deref(),
            )
            .await?;
        }
    }

    // Phase 4: Push config if --set was used
    push_deploy_config(
        &api,
        &resp.app_domain,
        &app_name,
        DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
        &config_pairs,
        &pb,
    )
    .await?;

    // Phase 4: Health check
    pb.set_position(5);
    pb.set_message("Waiting for health check...");

    let health_timeout = Duration::from_secs(DEPLOY_HEALTH_TIMEOUT_SECONDS);
    wait_for_deployment_completion(
        &api,
        &app_name,
        DeploymentWait::trusted(deployment_id, Some(&trusted_deployment)),
        health_timeout,
        Duration::from_secs(2),
        &pb,
    )
    .await?;
    pb.finish_with_message(format!(
        "Deployed and healthy in {}",
        format_duration(deploy_started.elapsed())
    ));

    println!();
    println!("  App:    {app_name}");
    println!("  URL:    https://{}", resp.app_domain);
    println!("  Deploy: {deployment_id}");
    println!("  Duration: {}", format_duration(deploy_started.elapsed()));
    if !config_pairs.is_empty() {
        println!("  Config: {} key(s) set", config_pairs.len());
    }

    // The deployment this machine signed is deployed and healthy: record it
    // as the app's high-water (cap#465 gap 3). Until this point the
    // still-serving previous workload stays unlockable. The deploy succeeded,
    // so a local write failure is a warning, not a failed command.
    if let Some(warning) = crate::commands::deploy_binding::advance_deploy_high_water_after_takeover(
        &paths,
        &signed_blobs.org_id,
        &app_name,
        &trusted_deployment.deploy_high_water(),
    ) {
        eprintln!("{warning}");
    }
    Ok(())
}

/// Deploy-time config delivery: fetch the config token, attest the TEE, then
/// push every `--set` pair over the SPKI-pinned channel `attest_receipt_key`
/// returns. The raw token/ownership client is never used for mutations.
async fn push_deploy_config(
    api: &ApiClient,
    app_domain: &str,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    config_pairs: &[(String, String)],
    pb: &ProgressBar,
) -> Result<(), Box<dyn std::error::Error>> {
    if config_pairs.is_empty() {
        return Ok(());
    }
    pb.set_position(4);
    pb.set_message(counted_progress("Customer config", 0, config_pairs.len()));

    let token_resp = api.get_config_token(app_name).await?;
    let tee = token_resp
        .tee_url
        .as_deref()
        .map(|tee_url| {
            TeeClient::from_config_url_with_resolve_ip(tee_url, token_resp.tee_resolve_ip)
        })
        .unwrap_or_else(|| TeeClient::new_with_resolve_ip(app_domain, token_resp.tee_resolve_ip));
    let (_attestation, tee) = tee.attest_receipt_key().await?;

    for (index, (key, value)) in config_pairs.iter().enumerate() {
        set_deploy_config(
            api,
            &tee,
            app_name,
            deployment,
            key,
            value,
            &token_resp.token,
        )
        .await?;
        api.sync_config_key(app_name, key, false).await?;
        pb.set_message(counted_progress(
            "Customer config",
            index + 1,
            config_pairs.len(),
        ));
    }
    Ok(())
}

async fn set_deploy_config(
    api: &ApiClient,
    tee: &TeeClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    key: &str,
    value: &str,
    token: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // First-boot encrypted storage can still be initializing after the ownership claim.
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        match tee.config_set(key, value, token).await {
            Err(error) if should_retry_deploy_config(&error) && Instant::now() < deadline => {
                // The attested channel that just refused the write also
                // carries any terminal bootstrap diagnostic: stop promptly
                // instead of retrying into the deadline, but only when CAP's
                // evidence connects the endpoint to the expected deployment,
                // and under a probe budget capped to the remaining deadline.
                if let Some(diagnostic) = deployment_bound_terminal_bootstrap_error_on_channel(
                    api, app_name, deployment, tee, deadline,
                )
                .await
                {
                    return Err(terminal_bootstrap_failure_message(app_name, &diagnostic).into());
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            result => return result.map_err(|error| error.into()),
        }
    }
}

fn should_retry_deploy_config(error: &TeeError) -> bool {
    matches!(error, TeeError::Tee { status: 423, .. })
}

/// Stable, provider-detail-free message for an authenticated terminal
/// bootstrap failure: the recognized error code plus the optional validated
/// retry deadline, in a form a PaaS verifier can safely match later (the
/// code stays immediately after the colon; the stage and the advice suffix
/// follow it, so a prefix match on `terminal bootstrap failure for app X:
/// <code>` is unchanged). A terminal failure whose init stage is the
/// workload-mount bind stage gets one extra hint line naming the most
/// common cause of that stage's failure -- NOT a diagnosis: the binder can
/// fail with existing directories too, and the `RootfulSudo` profile runs
/// a writable root filesystem.
pub(crate) fn terminal_bootstrap_failure_message(
    app_name: &str,
    diagnostic: &TerminalBootstrapError,
) -> String {
    let mut message = format!(
        "terminal bootstrap failure for app {app_name}: {}; run `enclava status --app {app_name}` for the latest state",
        diagnostic.stable_summary()
    );
    if diagnostic.last_init_stage() == Some(BIND_MOUNT_NAMESPACES_STAGE) {
        message.push_str(
            "\nhint: a common cause of a failure at this stage is a [storage] paths entry the image does not contain \
             -- the restricted profile runs a read-only root filesystem, so the bind stage cannot create it",
        );
    }
    message
}

/// Minimum spacing between terminal-diagnostic TEE probes inside long
/// API-only wait loops: bounds attestation cost while keeping the stop
/// prompt after a terminal failure.
const TEE_TERMINAL_DIAGNOSTIC_PROBE_INTERVAL: Duration = Duration::from_secs(10);

/// Whether a terminal-diagnostic TEE probe is due in a long wait loop.
pub(crate) fn tee_terminal_diagnostic_probe_due(last: &mut Option<Instant>) -> bool {
    if last
        .as_ref()
        .is_some_and(|probed_at| probed_at.elapsed() < TEE_TERMINAL_DIAGNOSTIC_PROBE_INTERVAL)
    {
        return false;
    }
    *last = Some(Instant::now());
    true
}

/// Deployment identity for a wait: the CAP record id the wait is bound to
/// (deployment-failure checks, messages, deadlines) plus the locally trusted
/// expectation captured at signing time. The expectation is present only for
/// fresh signed deploys whose returned deployment id equals the signed
/// descriptor's `deploy_id`; resumed or rollback paths carry `None` and keep
/// existing timeout behavior -- they must never attribute exact execution
/// terminal.
#[derive(Clone, Copy)]
pub(crate) struct DeploymentWait<'a> {
    pub deployment_id: &'a str,
    pub expectation: Option<&'a TrustedDeploymentExpectation>,
}

impl<'a> DeploymentWait<'a> {
    pub(crate) fn new(deployment_id: &'a str) -> Self {
        Self {
            deployment_id,
            expectation: None,
        }
    }

    /// Bind a wait to a signed deployment, but only when CAP (or the PaaS
    /// forwarding to CAP) returned exactly the deployment id the signed
    /// descriptor carries. A mismatched returned id invalidates the trusted
    /// expectation: the wait falls back to untrusted timeout behavior.
    pub(crate) fn trusted(
        deployment_id: &'a str,
        expectation: Option<&'a TrustedDeploymentExpectation>,
    ) -> Self {
        Self {
            deployment_id,
            expectation: expectation.filter(|expectation| {
                !deployment_id.is_empty()
                    && deployment_id != "pending"
                    && expectation.deploy_id == deployment_id
            }),
        }
    }

    pub(crate) fn matches_launch_identity(
        self,
        identity: Option<&enclava_cli::tee_client::VerifiedSnpLaunchIdentity>,
    ) -> bool {
        self.expectation.is_some_and(|expectation| {
            enclava_cli::tee_client::launch_identity_binds_deployment(
                identity,
                &expectation.expected_cc_init_data_hash,
                &expectation.expected_firmware_measurement,
            )
        })
    }
}

/// Hard cap on one complete terminal-diagnostic probe (CAP endpoint lookup,
/// attested read), so stalled CAP lookups, slow attestation, or KDS retry
/// storms can never exceed the enclosing wait.
const TERMINAL_DIAGNOSTIC_PROBE_BUDGET: Duration = Duration::from_secs(15);

/// Budget for one terminal-diagnostic probe: the hard cap, never more than
/// the enclosing wait's remaining time.
pub(crate) fn terminal_diagnostic_budget(wait_deadline: Option<Instant>) -> Duration {
    TERMINAL_DIAGNOSTIC_PROBE_BUDGET.min(match wait_deadline {
        Some(deadline) => deadline.saturating_duration_since(Instant::now()),
        None => TERMINAL_DIAGNOSTIC_PROBE_BUDGET,
    })
}

/// One complete terminal-diagnostic probe under a hard budget.
///
/// Authorization requires the locally trusted deployment expectation and a
/// verified endpoint-to-deployment binding: the SNP HOST_DATA (launch
/// measurement) verified over the SAME SPKI-pinned client used for the
/// `/status` read must equal the expectation's cc-init-data hash. The proxy
/// `/attestation` binds nonce + TLS leaf SPKI pre-ACME, the AMD chain
/// authenticates the report, and CAP validates the signed descriptor's hash
/// when rendering the deployment (revalidated at apply), so matching
/// HOST_DATA proves the responding TEE executes this deployment's launch
/// configuration and the SPKI pin keeps the status read on that TEE.
///
/// Fresh-observation and deployment-history checks are deliberately NOT used
/// as authorization: they cannot prove which TEE serves the endpoint. Any
/// failure -- missing expectation, unattested client, HOST_DATA mismatch
/// (e.g. an old deployment's TEE still serving), stalled lookup or read --
/// yields no diagnostic, and the caller's existing deadline governs.
pub(crate) async fn terminal_diagnostic_probe_with_budget(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    attested: Option<&TeeClient>,
    budget: Duration,
) -> Option<TerminalBootstrapError> {
    bound_tee_status_probe_with_budget(api, app_name, deployment, attested, budget)
        .await
        .and_then(|body| parse_terminal_bootstrap_error(&body))
}

/// Attested, deployment-bound `/status` read shared by the wait-loop probes:
/// the terminal-diagnostic probe's launch-identity binding discipline, but
/// returning the bounded status body so callers can also act on runtime
/// state (e.g. a password-mode relock) from the same read.
async fn bound_tee_status_probe_with_budget(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    attested: Option<&TeeClient>,
    budget: Duration,
) -> Option<serde_json::Value> {
    if budget.is_zero() {
        return None;
    }
    tokio::time::timeout(budget, async {
        let expectation = deployment.expectation?;
        match attested {
            Some(attested) => bound_tee_status_on_attested(attested, expectation).await,
            None => {
                let endpoint = api.get_unlock_endpoint(app_name).await.ok()?;
                let tee = TeeClient::new_for_ownership_probe_with_resolve_ip(
                    &endpoint.tee_url,
                    endpoint.tee_resolve_ip,
                );
                let (_attestation, attested_tee) = tee.attest_receipt_key().await.ok()?;
                bound_tee_status_on_attested(&attested_tee, expectation).await
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// Read the bounded `/status` body over an attested (SPKI-pinned) client, but
/// only when the client's verified SNP HOST_DATA binds it to the expected
/// deployment's launch hash.
async fn bound_tee_status_on_attested(
    attested: &TeeClient,
    expectation: &TrustedDeploymentExpectation,
) -> Option<serde_json::Value> {
    // HOST_DATA alone is hypervisor-supplied launch input: the authenticated
    // firmware measurement must match the existing expectation as well, or
    // the endpoint is not proven to execute this deployment's expected
    // firmware.
    if !enclava_cli::tee_client::launch_identity_binds_deployment(
        attested.verified_launch_identity().as_ref(),
        &expectation.expected_cc_init_data_hash,
        &expectation.expected_firmware_measurement,
    ) {
        return None;
    }
    attested.bounded_status_json().await.ok()
}

/// Deployment-bound attested `/status` read for waits that must act on
/// runtime state beyond terminal diagnostics (e.g. a password-mode relock in
/// the template SSH wait). An unbound, unreadable, or timed-out endpoint
/// yields `None` and the caller keeps waiting — never a guessed state.
pub(crate) async fn deployment_bound_tee_status(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    wait_deadline: Instant,
) -> Option<serde_json::Value> {
    bound_tee_status_probe_with_budget(
        api,
        app_name,
        deployment,
        None,
        terminal_diagnostic_budget(Some(wait_deadline)),
    )
    .await
}

/// Deployment-bound terminal-diagnostic probe for waits that do not hold an
/// attested client: the probe attests the app endpoint itself, entirely under
/// the budget derived from the enclosing wait's deadline.
pub(crate) async fn deployment_bound_terminal_bootstrap_error(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    wait_deadline: Instant,
) -> Option<TerminalBootstrapError> {
    terminal_diagnostic_probe_with_budget(
        api,
        app_name,
        deployment,
        None,
        terminal_diagnostic_budget(Some(wait_deadline)),
    )
    .await
}

/// Deployment-bound terminal-diagnostic probe over an attested channel a
/// caller already holds, entirely under the budget derived from the enclosing
/// wait's deadline.
pub(crate) async fn deployment_bound_terminal_bootstrap_error_on_channel(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    attested: &TeeClient,
    wait_deadline: Instant,
) -> Option<TerminalBootstrapError> {
    terminal_diagnostic_probe_with_budget(
        api,
        app_name,
        deployment,
        Some(attested),
        terminal_diagnostic_budget(Some(wait_deadline)),
    )
    .await
}

/// Classification of one attested direct-TEE `/status` body in the runtime
/// wait. A recognized terminal diagnostic outranks the direct-fallback
/// success states: a TEE whose storage is locked or unlocked but whose
/// bootstrap failed terminally is never reported as ready.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DirectTeeRuntimeOutcome {
    Terminal(TerminalBootstrapError),
    Locked,
    Unlocked,
    Waiting,
}

pub(crate) fn direct_tee_runtime_outcome(status: &serde_json::Value) -> DirectTeeRuntimeOutcome {
    if let Some(diagnostic) = parse_terminal_bootstrap_error(status) {
        return DirectTeeRuntimeOutcome::Terminal(diagnostic);
    }
    match tee_unlock_state(status) {
        "locked" => DirectTeeRuntimeOutcome::Locked,
        "unlocked" => DirectTeeRuntimeOutcome::Unlocked,
        _ => DirectTeeRuntimeOutcome::Waiting,
    }
}

impl DirectTeeRuntimeOutcome {
    /// The recognized terminal diagnostic, when this outcome is terminal.
    pub(crate) fn terminal_diagnostic(&self) -> Option<TerminalBootstrapError> {
        match self {
            DirectTeeRuntimeOutcome::Terminal(diagnostic) => Some(diagnostic.clone()),
            _ => None,
        }
    }
}

/// Decision from one safe [`TeeBootstrapStatus`] read in the bootstrap
/// endpoint waits. A terminal diagnostic outranks an already-claimed state so
/// a claimed-but-not-ready failure is never reported as success.
pub(crate) enum BootstrapEndpointStatusDecision {
    /// A recognized terminal failure is present: the caller must confirm the
    /// endpoint-to-deployment binding before stopping with the stable code.
    Terminal,
    /// Ownership already claimed; the initial-claim flow may be skipped.
    AlreadyClaimed,
    /// No terminal failure and not claimed: keep waiting.
    Waiting,
}

pub(crate) fn bootstrap_endpoint_status_decision(
    status: &TeeBootstrapStatus,
) -> BootstrapEndpointStatusDecision {
    if status.terminal_bootstrap_error.is_some() {
        BootstrapEndpointStatusDecision::Terminal
    } else if status.claimed {
        BootstrapEndpointStatusDecision::AlreadyClaimed
    } else {
        BootstrapEndpointStatusDecision::Waiting
    }
}

pub(crate) async fn wait_for_bootstrap_endpoint(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    max_wait: Duration,
    poll_interval: Duration,
    pb: &ProgressBar,
) -> Result<bool, Box<dyn std::error::Error>> {
    let deployment_id = deployment.deployment_id;
    let mut tee = None;
    let start = std::time::Instant::now();
    let mut history = DeploymentHistoryProbe::new();

    loop {
        // Check the wait deadline before polling deployment history: once
        // the budget is gone the wait must return instead of issuing one
        // more request that could outlive it (cap#220 review).
        if start.elapsed() > max_wait {
            pb.abandon_with_message("TEE ownership timed out");
            return Err(format!(
                "TEE ownership for app {app_name} did not become ready within {}; run `enclava status --app {app_name}` for the latest state",
                format_duration(max_wait)
            )
            .into());
        }
        // Poll the terminal-failure check before any endpoint fetch: a
        // rejected deployment must fail fast rather than block on a
        // request whose response would never satisfy it (#18). Every
        // synchronous request in this loop is cut at the finite per-attempt
        // budget, so a stalled response can never consume the wait
        // (cap#220 review); the history lookups themselves run detached on
        // the probe and never block the poll.
        fail_if_template_deployment_failed(
            api,
            app_name,
            deployment_id,
            start + max_wait,
            &mut history,
        )
        .await?;
        report_swallowed_probe_error(&mut history, pb);

        pb.set_message(timed_progress(
            "TEE ownership: waiting for attested endpoint",
            start.elapsed(),
            max_wait,
        ));
        if tee.is_none() {
            match bounded_wait_attempt(start + max_wait, api.get_unlock_endpoint(app_name)).await {
                Some(Ok(endpoint)) => {
                    tee = Some(TeeClient::new_for_ownership_probe_with_resolve_ip(
                        &endpoint.tee_url,
                        endpoint.tee_resolve_ip,
                    ));
                }
                Some(Err(error)) => {
                    // Same retry predicate as the template wait: transient
                    // transport/5xx/rate-limit conditions retry; auth,
                    // decode, and 404-class failures surface immediately
                    // instead of burning the whole wait budget.
                    let error: ApiError = error;
                    if !crate::commands::template::should_retry_template_bootstrap_endpoint_error(
                        &error,
                    ) {
                        return Err(error.into());
                    }
                    pb.set_message(timed_progress(
                        "TEE ownership: waiting for endpoint",
                        start.elapsed(),
                        max_wait,
                    ));
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }
                // The attempt outlived its per-attempt budget (cap#220
                // review): a stalled endpoint must not consume the wait, so
                // retry on the next tick.
                None => {
                    pb.set_message(timed_progress(
                        "TEE ownership: waiting for endpoint",
                        start.elapsed(),
                        max_wait,
                    ));
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }
            }
        }
        let tee = tee.as_ref().expect("tee client was just acquired");
        // Attestation and the bootstrap challenge run under the same finite
        // per-attempt budget as every other request in this loop (cap#220
        // review follow-up #3): the ownership-probe client's own 15s request
        // timeout bounds them, but the per-attempt guarantee must hold
        // structurally -- clamped to the wait's remaining time -- instead of
        // relying on client configuration.
        match bounded_wait_attempt(start + max_wait, tee.attest_receipt_key()).await {
            Some(Ok((_attestation, attested_tee))) => {
                match bounded_wait_attempt(start + max_wait, attested_tee.bootstrap_challenge())
                    .await
                {
                    Some(Ok(_)) => {
                        // A terminal diagnostic read over this attested,
                        // SPKI-pinned channel outranks a reachable challenge
                        // endpoint: stop before attempting any claim, but only
                        // when CAP's evidence connects this endpoint to the
                        // expected deployment.
                        if let Some(diagnostic) =
                            deployment_bound_terminal_bootstrap_error_on_channel(
                                api,
                                app_name,
                                deployment,
                                &attested_tee,
                                start + max_wait,
                            )
                            .await
                        {
                            pb.abandon_with_message("TEE bootstrap failed");
                            return Err(
                                terminal_bootstrap_failure_message(app_name, &diagnostic).into()
                            );
                        }
                        // Readiness alone must not end the wait (cap#220
                        // review follow-up): the success must be authorized
                        // by a current deployment-state observation, and an
                        // inconclusive one keeps the wait running (the
                        // enclosing deadline governs).
                        if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                            api,
                            app_name,
                            deployment_id,
                            start + max_wait,
                            &mut history,
                        )
                        .await?
                        {
                            pb.set_message("Ownership claim endpoint ready");
                            return Ok(true);
                        }
                        pb.set_message(timed_progress(
                            "TEE ownership: confirming deployment state",
                            start.elapsed(),
                            max_wait,
                        ));
                    }
                    Some(Err(_)) | None => {
                        // One safe status read decides the challenge-failure
                        // fallback: a terminal diagnostic is never masked by a
                        // claimed ownership state. The read runs under a
                        // budget capped to the wait's remaining time.
                        match attested_tee
                            .bootstrap_status_within(terminal_diagnostic_budget(Some(
                                start + max_wait,
                            )))
                            .await
                        {
                            Ok(status) => match bootstrap_endpoint_status_decision(&status) {
                                BootstrapEndpointStatusDecision::Terminal => {
                                    if let Some(diagnostic) =
                                        deployment_bound_terminal_bootstrap_error_on_channel(
                                            api,
                                            app_name,
                                            deployment,
                                            &attested_tee,
                                            start + max_wait,
                                        )
                                        .await
                                    {
                                        pb.abandon_with_message("TEE bootstrap failed");
                                        return Err(terminal_bootstrap_failure_message(
                                            app_name,
                                            &diagnostic,
                                        )
                                        .into());
                                    }
                                    // Binding unproven: never authorize the
                                    // stop; the wait deadline governs.
                                    pb.set_message(timed_progress(
                                        "TEE ownership: waiting for claim endpoint",
                                        start.elapsed(),
                                        max_wait,
                                    ));
                                }
                                BootstrapEndpointStatusDecision::AlreadyClaimed => {
                                    if let SuccessGate::Confirmed =
                                        reconcile_success_with_deployment_history(
                                            api,
                                            app_name,
                                            deployment_id,
                                            start + max_wait,
                                            &mut history,
                                        )
                                        .await?
                                    {
                                        pb.set_message("Ownership already claimed");
                                        return Ok(false);
                                    }
                                    pb.set_message(timed_progress(
                                        "TEE ownership: confirming deployment state",
                                        start.elapsed(),
                                        max_wait,
                                    ));
                                }
                                BootstrapEndpointStatusDecision::Waiting => {
                                    pb.set_message(timed_progress(
                                        "TEE ownership: waiting for claim endpoint",
                                        start.elapsed(),
                                        max_wait,
                                    ));
                                }
                            },
                            Err(_) => {
                                pb.set_message(timed_progress(
                                    "TEE ownership: waiting for claim endpoint",
                                    start.elapsed(),
                                    max_wait,
                                ));
                            }
                        }
                    }
                }
            }
            Some(Err(_)) | None => {
                pb.set_message(timed_progress(
                    "TEE ownership: waiting for attested endpoint",
                    start.elapsed(),
                    max_wait,
                ));
            }
        }

        tokio::time::sleep(poll_interval).await;
    }
}

async fn wait_for_deploy_runtime(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    max_wait: Duration,
    poll_interval: Duration,
    pb: &ProgressBar,
    target: DeployRuntimeTarget,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected_deployment_id = deployment.deployment_id;
    let start = std::time::Instant::now();
    let mut terminal_probe_at: Option<Instant> = None;
    let mut history = DeploymentHistoryProbe::new();

    loop {
        // Check the wait deadline before polling deployment history: once
        // the budget is gone the wait must return instead of issuing one
        // more request that could outlive it (cap#220 review).
        if start.elapsed() > max_wait {
            pb.abandon_with_message("TEE boot timed out");
            return Err(format!(
                "deployment {expected_deployment_id} for app {app_name} did not reach a ready TEE within {}; run `enclava status --app {app_name}` for the latest state",
                format_duration(max_wait)
            )
            .into());
        }
        // Fail fast on a terminalized deployment before any readiness poll
        // (#18). Every synchronous request in this loop is cut at the finite
        // per-attempt budget, so a stalled response can never consume the
        // wait and make a healthy deployment report a boot timeout
        // (cap#220 review); the history lookups themselves run detached on
        // the probe and never block the poll.
        fail_if_template_deployment_failed(
            api,
            app_name,
            expected_deployment_id,
            start + max_wait,
            &mut history,
        )
        .await?;
        report_swallowed_probe_error(&mut history, pb);

        pb.set_message(timed_progress(
            "TEE boot: waiting for runtime",
            start.elapsed(),
            max_wait,
        ));
        let observation_is_fresh;
        let direct_tee_allowed =
            match bounded_wait_attempt(start + max_wait, api.get_status(app_name)).await {
                Some(Ok(status)) => {
                    observation_is_fresh = observation_is_fresh_for_deployment(
                        status.observation.as_ref(),
                        expected_deployment_id,
                    );
                    let direct_tee_allowed = status.status != "failed"
                        && observation_allows_direct_tee_fallback(
                            status.observation.as_ref(),
                            expected_deployment_id,
                        );
                    if observation_is_fresh && target.accepts_api_status(status.status.as_str()) {
                        // Readiness alone must not end the wait (cap#220
                        // review follow-up): the success must be authorized
                        // by a current deployment-state observation, and an
                        // inconclusive one keeps the wait running (the
                        // enclosing deadline governs).
                        if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                            api,
                            app_name,
                            expected_deployment_id,
                            start + max_wait,
                            &mut history,
                        )
                        .await?
                        {
                            pb.set_position(3);
                            pb.set_message(match status.status.as_str() {
                                "locked" => "TEE running, storage locked",
                                _ => "TEE running, attestation complete",
                            });
                            return Ok(());
                        }
                    }

                    let pod_phase_is_verified = observation_is_fresh && status.status != "failed";
                    match status.pod_phase.as_deref() {
                        Some("Running")
                            if pod_phase_is_verified && target.accepts_running_pod_phase() =>
                        {
                            if let SuccessGate::Confirmed =
                                reconcile_success_with_deployment_history(
                                    api,
                                    app_name,
                                    expected_deployment_id,
                                    start + max_wait,
                                    &mut history,
                                )
                                .await?
                            {
                                pb.set_position(3);
                                pb.set_message("TEE running, attestation complete");
                                return Ok(());
                            }
                            pb.set_message(timed_progress(
                                "TEE boot: confirming deployment state",
                                start.elapsed(),
                                max_wait,
                            ));
                        }
                        Some(phase) => {
                            pb.set_message(timed_progress(
                                &format!("TEE boot: Pod {phase}"),
                                start.elapsed(),
                                max_wait,
                            ));
                        }
                        None => {}
                    }
                    direct_tee_allowed
                }
                // Ok(Err): the API call failed. None: the attempt outlived
                // its per-attempt budget (cap#220 review) -- a stalled status
                // call must not consume the wait. Either way: the direct
                // endpoint is app-bound rather than deployment-bound. Without
                // a current CAP observation there is no pod/deployment
                // evidence proving it belongs to this deploy, so retry CAP and
                // do not let an old TEE satisfy a replacement rollout.
                Some(Err(_)) | None => false,
            };

        // A terminal bootstrap diagnostic from the attested app TEE stops the
        // wait, but only when CAP's live observation proves the endpoint
        // belongs to the expected deployment before and after the probe, so
        // a stale diagnostic from a replaced TEE cannot abort a replacement
        // rollout. No automatic certificate or bootstrap retry happens here.
        if tee_terminal_diagnostic_probe_due(&mut terminal_probe_at)
            && let Some(diagnostic) = deployment_bound_terminal_bootstrap_error(
                api,
                app_name,
                deployment,
                start + max_wait,
            )
            .await
        {
            pb.abandon_with_message("TEE bootstrap failed");
            return Err(terminal_bootstrap_failure_message(app_name, &diagnostic).into());
        }

        if direct_tee_allowed
            && let Some(Ok(endpoint)) =
                bounded_wait_attempt(start + max_wait, api.get_unlock_endpoint(app_name)).await
            && let tee = TeeClient::new_for_ownership_with_resolve_ip(
                &endpoint.tee_url,
                endpoint.tee_resolve_ip,
            )
            && let Some(Ok((_attestation, attested_tee))) =
                bounded_wait_attempt(start + max_wait, tee.attest_receipt_key()).await
            && let Ok(status) = attested_tee
                .bounded_status_json_within(terminal_diagnostic_budget(Some(start + max_wait)))
                .await
        {
            // A terminal diagnostic in this attested status body outranks both
            // direct-fallback success states -- but it may only stop the wait
            // once CAP's evidence connects this endpoint to the expected
            // deployment, rechecked after the read.
            let outcome = direct_tee_runtime_outcome(&status);
            let terminal_diagnostic = outcome.terminal_diagnostic();
            if terminal_diagnostic.is_some()
                && let Some(diagnostic) = deployment_bound_terminal_bootstrap_error_on_channel(
                    api,
                    app_name,
                    deployment,
                    &attested_tee,
                    start + max_wait,
                )
                .await
            {
                pb.abandon_with_message("TEE bootstrap failed");
                return Err(terminal_bootstrap_failure_message(app_name, &diagnostic).into());
            }
            if tee_supplemental_fields_are_consistent(&status) {
                match outcome {
                    DirectTeeRuntimeOutcome::Locked => {
                        if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                            api,
                            app_name,
                            expected_deployment_id,
                            start + max_wait,
                            &mut history,
                        )
                        .await?
                        {
                            pb.set_position(3);
                            pb.set_message("TEE running, storage locked");
                            return Ok(());
                        }
                        pb.set_message(timed_progress(
                            "TEE boot: confirming deployment state",
                            start.elapsed(),
                            max_wait,
                        ));
                    }
                    DirectTeeRuntimeOutcome::Unlocked if target.accepts_direct_unlocked() => {
                        if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                            api,
                            app_name,
                            expected_deployment_id,
                            start + max_wait,
                            &mut history,
                        )
                        .await?
                        {
                            pb.set_position(3);
                            pb.set_message("TEE running, attestation complete");
                            return Ok(());
                        }
                        pb.set_message(timed_progress(
                            "TEE boot: confirming deployment state",
                            start.elapsed(),
                            max_wait,
                        ));
                    }
                    DirectTeeRuntimeOutcome::Unlocked => {
                        pb.set_message(timed_progress(
                            "TEE boot: waiting for replacement storage lock",
                            start.elapsed(),
                            max_wait,
                        ));
                    }
                    DirectTeeRuntimeOutcome::Waiting | DirectTeeRuntimeOutcome::Terminal(_) => {}
                }
            } else {
                pb.set_message(timed_progress(
                    "TEE boot: waiting for consistent status",
                    start.elapsed(),
                    max_wait,
                ));
            }
        }

        tokio::time::sleep(poll_interval).await;
    }
}

fn observation_is_fresh_for_deployment(
    observation: Option<&AppStatusObservation>,
    expected_deployment_id: &str,
) -> bool {
    observation.is_none_or(|observation| {
        observation.state == "fresh"
            && !observation.drifted
            && observation.deployment_id.as_deref() == Some(expected_deployment_id)
    })
}

fn observation_allows_direct_tee_fallback(
    observation: Option<&AppStatusObservation>,
    expected_deployment_id: &str,
) -> bool {
    observation.is_none_or(|observation| {
        let pod_evidence_allows_fallback = match observation.state.as_str() {
            "fresh" => observation.reason.is_none(),
            "partial" => matches!(
                observation.reason.as_deref(),
                Some("tee_unavailable" | "tee_malformed" | "tee_evidence_incomplete")
            ),
            _ => false,
        };

        pod_evidence_allows_fallback
            && !observation.drifted
            && observation.deployment_id.as_deref() == Some(expected_deployment_id)
    })
}

/// Per-attempt budget for the synchronous requests a wait loop makes (the
/// readiness polls: unlock endpoint, runtime status, config keys, SSH
/// command). The shared HTTP client's per-request timeout is generous (it
/// also covers slow deploy/setup calls), so without a cap a single stalled
/// request can hold the loop for up to that timeout and consume the
/// enclosing wait's entire budget (cap#220 review). 60s is the tradeoff the
/// reviews converged on: finite and shorter than any wait (a stalled attempt
/// is cut and the loop retries once the endpoint recovers), and never more
/// than the wait's remaining time (a passed deadline yields zero budget and
/// issues no request at all, so no request can outlive its wait).
///
/// Deployment-history lookups deliberately do NOT cut at this budget: their
/// answers are the wait loops' source of truth, and cutting a request at a
/// fixed budget discards valid responses slower than it (cap#220 review
/// follow-up: a history endpoint consistently answering after 70s must
/// still be observed, not cancelled at 60s). They run as detached requests
/// through [`DeploymentHistoryProbe`], for which this budget is only the
/// refresh cadence.
const WAIT_ATTEMPT_BUDGET: Duration = Duration::from_secs(60);

fn wait_attempt_budget(wait_deadline: Instant) -> Duration {
    WAIT_ATTEMPT_BUDGET.min(wait_deadline.saturating_duration_since(Instant::now()))
}

/// One bounded request attempt inside a wait loop (cap#220 review). `None`
/// means the attempt could not land within `wait_attempt_budget` -- either
/// the wait's deadline has passed (no request is issued at all) or the
/// request stalled and was cut -- so the caller retries on the next tick
/// instead of letting the request consume the wait.
pub(crate) async fn bounded_wait_attempt<T>(
    wait_deadline: Instant,
    request: impl std::future::Future<Output = T>,
) -> Option<T> {
    let budget = wait_attempt_budget(wait_deadline);
    if budget.is_zero() {
        // The wait's deadline has already passed: a response arriving now
        // could only land after the budget is gone, so skip the request.
        return None;
    }
    tokio::time::timeout(budget, request).await.ok()
}

/// A [`tokio::task::JoinHandle`] that aborts its task when dropped
/// (cap#220 review follow-up): a dropped `JoinHandle` detaches its task, so
/// a plain handle would let a stalled history lookup hold its connection
/// until the API client's 900-second request timeout after the enclosing
/// wait has already returned. Every exit from a request -- supersession,
/// a dropped `take_landed` join, or the probe dropping with its wait --
/// therefore cancels the lookup instead of orphaning it.
struct AbortOnDropHandle<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDropHandle<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn is_finished(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    fn abort(&self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }

    /// Await the task's outcome. The handle stays inside the wrapper while
    /// joining, so a dropped or cancelled join still aborts the task through
    /// [`Drop`] instead of detaching it.
    async fn join(&mut self) -> Option<Result<T, tokio::task::JoinError>> {
        Some(self.0.as_mut()?.await)
    }
}

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// One detached deployment-history request ([`DeploymentHistoryProbe`]): the
/// handle stays in flight across wait-loop iterations, so a slow answer is
/// still observed when it lands instead of being cancelled at a budget.
struct HistoryRequest {
    issued_at: Instant,
    handle: AbortOnDropHandle<Result<Vec<DeploymentEntry>, ApiError>>,
}

/// Supersession depth for detached history requests: a request stays in
/// flight across at most this many [`WAIT_ATTEMPT_BUDGET`] refresh windows
/// before a newer one may replace it. That bounds sockets on a stalled
/// endpoint while still observing any response slower than the attempt
/// budget (see [`DeploymentHistoryProbe`]).
const HISTORY_MAX_IN_FLIGHT: usize = 3;

/// Polling granularity for the successful-exit pickup
/// ([`DeploymentHistoryProbe::take_landed_within`]): how often a pending
/// handle is checked while the exit waits, bounded by the pickup budget.
const LANDED_PICKUP_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Detached deployment-history observation for the wait loops (cap#220
/// review follow-ups).
///
/// Deployment history is the source of truth for the apply-start, health,
/// and terminal-failure checks, so its answers must be observed however slow
/// they are -- but no single request may consume the enclosing wait, and the
/// wait must keep retrying after the endpoint recovers. One synchronous
/// request cannot satisfy all three (the reviews alternated between "cut at
/// a small budget", which discards valid slower answers, and "wait up to the
/// deadline", which lets one stalled request block every retry), so history
/// requests are detached from the wait loop instead:
///
/// - a pump issues at most one new request per [`WAIT_ATTEMPT_BUDGET`] window
///   while older ones keep running, so an answer slower than the attempt
///   budget (e.g. 70s) is observed whenever it lands instead of being
///   cancelled at 60s -- any response arriving within
///   [`HISTORY_MAX_IN_FLIGHT`] refresh windows (~3 minutes) of its request
///   start is observed, and older pending requests are superseded;
/// - landed answers are returned to exactly one caller, whenever they land,
///   and a pump never blocks waiting for one, so a stalled history endpoint
///   cannot spend the wait's budget before the readiness polls behind the
///   check run (cap#220 review follow-up #2: a 30s template wait must still
///   poll its ready TEE endpoint);
/// - requests are only issued while the wait still has budget (a passed
///   deadline issues nothing), a landed answer is never dropped (a request
///   is only ever superseded while still pending), and the probe -- with
///   every request it holds -- is dropped when the wait returns.
///   `GET /apps/{name}/deployments` projects the server's live overlay:
///   a terminal runtime failure (e.g. a guest start error) marks the
///   exact deployment's row `failed` with its bounded code long before
///   the apply job's recorded verdict (cap#335), so one request is
///   authority in both direct and hosted modes.
pub(crate) struct DeploymentHistoryProbe {
    in_flight: VecDeque<HistoryRequest>,
    refresh_age: Duration,
    /// cap#547 (plan B1): the codes of the history read errors this wait has
    /// swallowed and named so far - each distinct code is reported once per
    /// wait, so an endpoint failing for the whole window costs one line.
    swallowed_error_codes: Vec<String>,
    /// The WARN lines the next progress update prints (B1), oldest first:
    /// a queue, so two distinct codes noted before one print both print
    /// (cap#552 return round, S1).
    pending_warnings: VecDeque<String>,
}

impl DeploymentHistoryProbe {
    pub(crate) fn new() -> Self {
        Self::with_refresh_age(WAIT_ATTEMPT_BUDGET)
    }

    /// A probe with a non-default refresh window (tests exercise the
    /// supersession behavior without waiting out the real budget).
    fn with_refresh_age(refresh_age: Duration) -> Self {
        Self {
            in_flight: VecDeque::new(),
            refresh_age,
            swallowed_error_codes: Vec::new(),
            pending_warnings: VecDeque::new(),
        }
    }

    /// Name a swallowed history read error (cap#547, plan B1): a relying
    /// user could not tell "no failure recorded" from "could not read the
    /// record". Each distinct error code is reported once per wait; the
    /// caller prints the line through [`report_swallowed_probe_error`].
    /// Returns whether the code was new to this wait (and a line queued).
    fn note_swallowed_error(&mut self, error: &ApiError) -> bool {
        let code = swallowed_probe_error_code(error);
        if self.swallowed_error_codes.contains(&code) {
            return false;
        }
        self.swallowed_error_codes.push(code.clone());
        self.pending_warnings.push_back(format!(
            "WARNING: deployment record unreadable: {code}; still waiting"
        ));
        true
    }

    /// Take the oldest pending B1 warning, if any.
    fn take_warning(&mut self) -> Option<String> {
        self.pending_warnings.pop_front()
    }

    /// Keep the observation current: issue a detached request when none is
    /// in flight or the newest one is a refresh window old, applying the
    /// overflow supersession policy. A passed wait deadline issues nothing.
    ///
    /// The supersession check runs on *every* pump, not only when a refresh
    /// is due (cap#220 review follow-up): the successful-exit gate issues
    /// and consumes a fresh request per iteration, which keeps the newest
    /// request younger than the refresh window -- so a pump that only
    /// retired stale requests when issuing new ones would never retire a
    /// request that stalled before the gate.
    fn ensure_request(&mut self, api: &ApiClient, app_name: &str, wait_deadline: Instant) {
        if wait_attempt_budget(wait_deadline).is_zero() {
            return;
        }
        self.supersede_overflow();
        let refresh_due = self
            .in_flight
            .back()
            .is_none_or(|request| request.issued_at.elapsed() >= self.refresh_age);
        if !refresh_due {
            return;
        }
        self.push_request(api, app_name);
        self.supersede_overflow();
    }

    /// Issue a detached request now, ignoring the refresh cadence
    /// (cap#220 review follow-up): a successful exit needs a *current*
    /// observation, and the newest answer the probe already holds may
    /// predate the deployment's failure -- a pre-gate non-failure is not
    /// authority. This never supersedes older pending lookups (cap#220
    /// review): at a successful exit any of them may be the request about to
    /// report the failure, so they get their full chance to land inside the
    /// gate's settle budget; only the wait loop's next pump applies the
    /// overflow policy, after that budget has passed. A passed wait deadline
    /// issues nothing.
    fn force_request(&mut self, api: &ApiClient, app_name: &str, wait_deadline: Instant) {
        if wait_attempt_budget(wait_deadline).is_zero() {
            return;
        }
        self.push_request(api, app_name);
    }

    /// One detached lookup.
    fn push_request(&mut self, api: &ApiClient, app_name: &str) {
        let api = api.clone();
        let app_name = app_name.to_owned();
        self.in_flight.push_back(HistoryRequest {
            issued_at: Instant::now(),
            handle: AbortOnDropHandle::new(tokio::spawn(async move {
                api.list_deployments(&app_name).await
            })),
        });
    }

    /// The pump's overflow policy: bound sockets on a stalled endpoint while
    /// still observing any response slower than the refresh cadence.
    ///
    /// Requests are superseded by *age*, not just by count (cap#220 review
    /// follow-up): a stalled request only ever hits the depth limit when the
    /// endpoint stays silent, but the successful-exit gate consumes every
    /// fresh answer it issues, so a healthy endpoint keeps the queue below
    /// the depth limit indefinitely -- and a request that stalled *before*
    /// the gate would then survive forever, blocking every later gate with
    /// `Inconclusive` until the wait's deadline (the exact bug the review
    /// reported). Aging out at [`HISTORY_MAX_IN_FLIGHT`] refresh windows
    /// gives every request the same bounded lifetime (~3 minutes) the depth
    /// policy intended, independently of how often answers land, while the
    /// landed-answer guard still applies: a finished request is never
    /// superseded (its answer is picked up unobserved-dropping-free by the
    /// next `take_landed`), and aborting a task that already finished is a
    /// no-op anyway.
    fn supersede_overflow(&mut self) {
        let max_age = self.refresh_age * (HISTORY_MAX_IN_FLIGHT as u32);
        while let Some(front) = self.in_flight.front() {
            // Never supersede a landed answer: its result would be dropped
            // unobserved. A finished request is picked up on the next
            // `take_landed`, one per call, before any further supersession.
            if front.handle.is_finished() {
                break;
            }
            // Age bound (cap#220 review follow-up): a request older than
            // `HISTORY_MAX_IN_FLIGHT` refresh windows is retired even below
            // the depth limit. The depth check alone never fires while the
            // successful-exit gate keeps consuming the fresh answers it
            // issues, so a request that stalled before the gate would
            // otherwise stay pending forever and hold every later gate at
            // `Inconclusive` until the wait's deadline.
            let over_depth = self.in_flight.len() > HISTORY_MAX_IN_FLIGHT;
            let expired = front.issued_at.elapsed() >= max_age;
            if !over_depth && !expired {
                break;
            }
            if let Some(superseded) = self.in_flight.pop_front() {
                superseded.handle.abort();
            }
        }
    }

    /// Consume one landed observation, without blocking: `None` means no
    /// answer has landed since the previous call (still in flight, or the
    /// request was cancelled/panicked -- indistinguishable from "no
    /// observation", so the caller keeps waiting and the wait's own deadline
    /// governs).
    async fn take_landed(&mut self) -> Option<(Instant, Result<Vec<DeploymentEntry>, ApiError>)> {
        let index = self
            .in_flight
            .iter()
            .position(|request| request.handle.is_finished())?;
        let mut request = self.in_flight.remove(index)?;
        // A cancelled or panicked task surfaces as `Err` and reads as "no
        // observation", exactly like `take_landed`'s `None`.
        match request.handle.join().await {
            Some(Ok(result)) => Some((request.issued_at, result)),
            Some(Err(_)) | None => None,
        }
    }

    /// Consume observations for a successful wait exit (cap#220 review
    /// follow-up): every answer that lands within `budget`, waiting while
    /// requests are still in flight. Two properties the exit gate needs:
    ///
    /// - a landed answer is never dropped unobserved -- `on_landed` sees it
    ///   the moment it lands (with the request's issue time, so the gate can
    ///   tell a current answer from a stale one), so a failure answer is
    ///   reported right away instead of after the rest settles;
    /// - a pending request keeps the exit waiting, so a stale non-failure
    ///   answer can never authorize success while the request that would
    ///   show the current state is still in flight.
    ///
    /// `on_landed` returns `false` to stop the settle immediately (a
    /// terminal failure needs no further observation). `budget` expires
    /// with requests still pending (a stalled history endpoint): the
    /// returned `bool` says whether everything settled (`true`) or the
    /// budget ran out with answers still pending (`false`) -- the caller
    /// must treat the latter as an inconclusive observation, never as
    /// authority for success.
    async fn take_settled_within(
        &mut self,
        budget: Duration,
        mut on_landed: impl FnMut(Instant, Result<Vec<DeploymentEntry>, ApiError>) -> bool,
    ) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            while let Some((issued_at, result)) = self.take_landed().await {
                if !on_landed(issued_at, result) {
                    return false;
                }
            }
            if self.in_flight.is_empty() {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            tokio::time::sleep(remaining.min(LANDED_PICKUP_POLL_INTERVAL)).await;
        }
    }
}

impl Default for DeploymentHistoryProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// Fail fast when CAP has already terminalized the deployment we are waiting
/// on (#18): a manifest-apply rejection (e.g. the KBS signed-policy byte
/// budget) otherwise surfaces only as an opaque wait timeout ~10 minutes
/// later. Shared by the standalone `app deploy` waits and the hosted
/// template deploy flow. The history lookup is a non-blocking pickup from
/// the detached probe (cap#220 review follow-ups): the check issues a
/// request and consumes an answer only if one has landed, so it can never
/// spend the enclosing wait's budget on a stalled history endpoint before
/// the readiness polls behind it run -- while a slow-but-valid answer (the
/// one that carries the #18 rejection) is still observed when it lands.
pub(crate) async fn fail_if_template_deployment_failed(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    wait_deadline: Instant,
    history: &mut DeploymentHistoryProbe,
) -> Result<(), Box<dyn std::error::Error>> {
    if deployment_id == "pending" {
        return Ok(());
    }
    match template_deployment_failure(api, app_name, deployment_id, wait_deadline, history).await {
        Ok(Some(message)) => Err(message.into()),
        Ok(None) => Ok(()),
        Err(error) if should_retry_template_deployment_status_error(&error) => {
            history.note_swallowed_error(&error);
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Print the probe's pending swallowed-read warnings, oldest first, on the
/// progress line (cap#547, plan B1); called right after every probe check so
/// the lines land while the wait is still running, never after its verdict.
/// Every queued line prints: two distinct codes noted before one print are
/// two lines, in note order (cap#552 return round, S1).
pub(crate) fn report_swallowed_probe_error(history: &mut DeploymentHistoryProbe, pb: &ProgressBar) {
    while let Some(warning) = history.take_warning() {
        #[cfg(test)]
        REPORTED_WARNINGS.with(|lines| lines.borrow_mut().push(warning.clone()));
        pb.suspend(|| eprintln!("{warning}"));
    }
}

// Test-only: the lines `report_swallowed_probe_error` printed on this
// thread. Stderr is not readable from inside the process, and the deploy
// waits' tests must assert what the user saw (cap#552 return round, S2).
#[cfg(test)]
thread_local! {
    pub(crate) static REPORTED_WARNINGS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Test-only: take the lines printed on this thread so far (see
/// [`REPORTED_WARNINGS`]).
#[cfg(test)]
pub(crate) fn take_reported_warnings() -> Vec<String> {
    REPORTED_WARNINGS.with(|lines| std::mem::take(&mut *lines.borrow_mut()))
}

/// The progress line for a failed deployment-status check in the two
/// `enclava deploy` waits (cap#552 return round, S2). A retryable read
/// error is swallowed like the probe check swallows it - and named, once
/// per code per wait like the WARN line, by code only; any other error
/// keeps the bare line.
fn deployment_status_retrying_line(
    prefix: &str,
    error: &ApiError,
    history: &mut DeploymentHistoryProbe,
) -> String {
    if should_retry_template_deployment_status_error(error) && history.note_swallowed_error(error) {
        format!(
            "{prefix} (deployment record unreadable: {})",
            swallowed_probe_error_code(error)
        )
    } else {
        prefix.to_string()
    }
}

/// The short, stable code a swallowed history read error is named by (B1):
/// the API's error code when it sent one, else its status; a transport,
/// decode or size failure by its class. Never the message text.
fn swallowed_probe_error_code(error: &ApiError) -> String {
    match error {
        ApiError::Api {
            status,
            code: Some(code),
            ..
        } if !code.is_empty() => code.clone(),
        ApiError::Api { status, .. } => format!("http_{status}"),
        ApiError::Http(_) => "transport_error".to_string(),
        ApiError::Decode(_) => "decode_error".to_string(),
        ApiError::ResponseTooLarge(_) => "response_too_large".to_string(),
        ApiError::NotAuthenticated => "not_authenticated".to_string(),
    }
}

/// Classify one deployment-history answer for `deployment_id`: `Ok(Some)` is
/// the terminal-failure message when the answer records the deployment as
/// `failed`. Shared by the per-iteration failure check and the
/// successful-exit reconciliation (cap#220 review follow-up) so both report
/// exactly the same terminal error.
fn deployment_history_failure(
    result: Result<Vec<DeploymentEntry>, ApiError>,
    deployment_id: &str,
) -> Result<Option<String>, ApiError> {
    let deployment = result?
        .into_iter()
        .find(|deployment| deployment.id == deployment_id);
    Ok(deployment
        .as_ref()
        .filter(|deployment| deployment.status == "failed")
        .map(|deployment| template_deployment_failure_message(deployment, deployment_id)))
}

async fn template_deployment_failure(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    wait_deadline: Instant,
    history: &mut DeploymentHistoryProbe,
) -> Result<Option<String>, ApiError> {
    // Non-blocking pickup from the detached history probe (cap#220 review
    // follow-ups): the request runs past any per-attempt budget, so a
    // slow-but-valid answer -- including the issue #18 rejection -- is
    // observed when it lands, while a stalled endpoint costs this check
    // nothing and the readiness polls still run every iteration.
    history.ensure_request(api, app_name, wait_deadline);
    let Some((_issued_at, result)) = history.take_landed().await else {
        return Ok(None);
    };
    deployment_history_failure(result, deployment_id)
}

fn template_deployment_failure_message(
    deployment: &DeploymentEntry,
    deployment_id: &str,
) -> String {
    let detail = deployment
        .error_message
        .as_deref()
        .unwrap_or("deployment failed");
    // The durable apply job publishes the pre-claim cc_init_data render skew
    // (#392, named by #377) as the bare `signed_artifact_mismatch` code —
    // the public projection redacts any non-code string, so the hashes stay
    // in the operator log. Name the skew family and the remedy here, the
    // same way compose_api_error does for the sync 400 path.
    if detail == "signed_artifact_mismatch" {
        let pinned = enclava_engine::manifest::cc_init_data::CC_INIT_DATA_CONTRACT_VERSION;
        return format!(
            "deployment {deployment_id} failed: {detail} \
             (the signed workload artifact does not match the platform's \
             cc_init_data render; this CLI pins cc_init_data contract \
             {pinned}. If this deploy failed after a CLI or platform \
             upgrade, the usual cause is engine-contract skew: upgrade this \
             CLI from a trusted source if the platform was upgraded, or wait \
             for the platform rollout if you upgraded the CLI first)"
        );
    }
    format!("deployment {deployment_id} failed: {detail}")
}

pub(crate) fn should_retry_template_deployment_status_error(error: &ApiError) -> bool {
    match error {
        ApiError::Http(error) => should_retry_api_transport_error(error),
        // A malformed or oversized body will not improve on retry.
        ApiError::Decode(_) | ApiError::ResponseTooLarge(_) => false,
        ApiError::Api { status, code, .. } => {
            if matches!(
                code.as_deref(),
                Some("cap_response_invalid" | "not_implemented_hosted")
            ) {
                return false;
            }
            matches!(*status, 404 | 408 | 409 | 425 | 429 | 500..=599)
        }
        ApiError::NotAuthenticated => false,
    }
}

/// Outcome of the successful-exit gate
/// ([`reconcile_success_with_deployment_history`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SuccessGate {
    /// A *current* observation (a request issued at the gate) landed and
    /// shows this deployment present and not failed, with every pending
    /// lookup settled: the success is authorized.
    Confirmed,
    /// No conclusive current observation: the fresh request never landed
    /// within the settle budget, or landed without this deployment's row, or
    /// its lookup failed transiently. The caller keeps the wait running and
    /// the enclosing deadline governs (cap#220 review follow-up): a stalled
    /// or flaky history endpoint may delay a ready deploy to its deadline --
    /// the safe side of the bug this gate exists for -- but success is never
    /// claimed without the observation that rules out a failed deployment.
    Inconclusive,
}

/// Gate a wait's successful exit on deployment history (cap#220 review
/// follow-up). Readiness alone must not end a wait: a failed deployment can
/// otherwise proceed to ownership handling before its history answer lands
/// and the terminal error is never reported. Success is authorized only on a
/// conclusive current observation; the gate settles the probe's requests
/// before returning its three-way verdict:
///
/// - it always asks for a *current* observation first: the newest answer
///   the probe already holds may predate the deployment's failure (a
///   pre-gate non-failure is not authority), so a fresh request goes out at
///   the exit regardless of the refresh cadence;
/// - every landed answer is consumed and reported the moment it lands -- a
///   landed failure is never dropped unobserved and never waits on the rest;
/// - a pending request keeps the exit waiting, so a stale non-failure
///   answer can never authorize success while the request that would show
///   the current state is still in flight;
/// - [`SuccessGate::Confirmed`] requires the fresh answer to land showing
///   the deployment present and not failed, with nothing else pending.
///   Pending, a missing row, a transient lookup error, or budget expiry is
///   [`SuccessGate::Inconclusive`]: the caller keeps the wait and its probe
///   running (nothing is aborted) and the enclosing deadline produces the
///   timeout. The settle is bounded by one per-attempt budget
///   ([`wait_attempt_budget`], 60 seconds, min'd with the wait's remaining
///   time), so an inconclusive exit never consumes more than one attempt.
pub(crate) async fn reconcile_success_with_deployment_history(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    wait_deadline: Instant,
    history: &mut DeploymentHistoryProbe,
) -> Result<SuccessGate, Box<dyn std::error::Error>> {
    reconcile_with_deployment_history(api, app_name, deployment_id, wait_deadline, history, false)
        .await
}

/// A deployment CAP has accepted but whose workload roll has not finished:
/// the previous pod may still be the one answering for the app.
///
/// `healthy`, `failed` and `rolled_back` are settled. `rolled_back`
/// intentionally confirms, as in the non-rollout gate: CAP has finished
/// with this deployment and the workload it restored is the one serving, so
/// it will not roll (or relock) behind the user after the wait exits.
pub(crate) fn deployment_rollout_in_flight(status: &str) -> bool {
    matches!(status, "pending" | "applying" | "watching")
}

/// [`reconcile_success_with_deployment_history`] for readiness signals the
/// *previous* workload can also produce (the stable SSH endpoint): the fresh
/// observation must additionally show the deployment's roll settled.
/// Without that, a redeploy reads the old pod's readiness as its own while
/// CAP has not applied the new StatefulSet yet, exits 0, and the app then
/// rolls (and, in password mode, relocks) behind the user's back. An
/// in-flight status is [`SuccessGate::Inconclusive`]: the wait keeps running
/// and observes the roll, its relock stop, or its deadline.
pub(crate) async fn reconcile_rollout_with_deployment_history(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    wait_deadline: Instant,
    history: &mut DeploymentHistoryProbe,
) -> Result<SuccessGate, Box<dyn std::error::Error>> {
    reconcile_with_deployment_history(api, app_name, deployment_id, wait_deadline, history, true)
        .await
}

async fn reconcile_with_deployment_history(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    wait_deadline: Instant,
    history: &mut DeploymentHistoryProbe,
    require_settled_rollout: bool,
) -> Result<SuccessGate, Box<dyn std::error::Error>> {
    if deployment_id == "pending" {
        return Ok(SuccessGate::Confirmed);
    }
    let entry_at = Instant::now();
    history.force_request(api, app_name, wait_deadline);
    let mut failure: Option<Box<dyn std::error::Error>> = None;
    let mut fresh_confirmed = false;
    // cap#547 (B1): the retryable read errors this gate swallows are named
    // on the progress line like the per-iteration probe's.
    let mut swallowed: Vec<ApiError> = Vec::new();
    let settled = history
        .take_settled_within(wait_attempt_budget(wait_deadline), |issued_at, result| {
            let current = issued_at >= entry_at;
            match result {
                Ok(entries) => match entries.into_iter().find(|d| d.id == deployment_id) {
                    Some(deployment) if deployment.status == "failed" => {
                        failure = Some(
                            template_deployment_failure_message(&deployment, deployment_id).into(),
                        );
                        false
                    }
                    Some(deployment) => {
                        // Only the fresh request's non-failure is authority;
                        // a stale one may predate the failure.
                        fresh_confirmed |= current
                            && !(require_settled_rollout
                                && deployment_rollout_in_flight(&deployment.status));
                        true
                    }
                    // A missing row is never authority (cap#220 review
                    // follow-up): without the entry we cannot rule out that
                    // this deployment is the failed one.
                    None => true,
                },
                // A transient lookup error reads as "no observation", the
                // same retry predicate as the per-iteration check -- but it
                // can never authorize success either (cap#220 review
                // follow-up): a conclusive exit needs a landed non-failure
                // for this deployment id.
                Err(error) if should_retry_template_deployment_status_error(&error) => {
                    swallowed.push(error);
                    true
                }
                Err(error) => {
                    failure = Some(error.into());
                    false
                }
            }
        })
        .await;
    for error in &swallowed {
        history.note_swallowed_error(error);
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(if fresh_confirmed && settled {
            SuccessGate::Confirmed
        } else {
            SuccessGate::Inconclusive
        }),
    }
}

async fn find_deployment_entry(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    wait_deadline: Instant,
    history: &mut DeploymentHistoryProbe,
) -> Result<Option<DeploymentEntry>, ApiError> {
    // Non-blocking pickup from the detached history probe (cap#220 review
    // follow-ups): the apply-start and health waits learn deployment state
    // only through this lookup, so its request must survive past any
    // per-attempt budget -- a slow-but-valid `healthy` answer is observed
    // when it lands instead of being cancelled and turning the wait into a
    // false timeout.
    history.ensure_request(api, app_name, wait_deadline);
    let Some((_issued_at, result)) = history.take_landed().await else {
        return Ok(None);
    };
    Ok(result?
        .into_iter()
        .find(|deployment| deployment.id == deployment_id))
}

async fn wait_for_deployment_apply_start(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    max_wait: Duration,
    poll_interval: Duration,
    pb: &ProgressBar,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut history = DeploymentHistoryProbe::new();
    let mut last_observed = String::from("no deployment record observed");
    loop {
        if start.elapsed() > max_wait {
            pb.abandon_with_message("Deployment apply timed out");
            return Err(format!(
                "deployment {deployment_id} for app {app_name} did not start applying within {} (last deployment status: {last_observed}); run `enclava status --app {app_name}` for the latest state",
                format_duration(max_wait)
            )
            .into());
        }

        match find_deployment_entry(api, app_name, deployment_id, start + max_wait, &mut history)
            .await
        {
            Ok(Some(deployment)) => match remember_status(&mut last_observed, &deployment.status) {
                "pending" => pb.set_message(timed_progress(
                    "Applying deployment: pending",
                    start.elapsed(),
                    max_wait,
                )),
                "failed" => {
                    let detail = deployment
                        .error_message
                        .as_deref()
                        .unwrap_or("deployment failed before apply");
                    return Err(format!("deployment {deployment_id} failed: {detail}").into());
                }
                _ => {
                    // A success exit must be authorized by a current
                    // deployment-state observation (cap#220 review
                    // follow-up): acting on the oldest landed answer and
                    // returning would drop a newer failure already landed or
                    // in flight, and an inconclusive observation keeps the
                    // wait running (the enclosing deadline governs).
                    if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                        api,
                        app_name,
                        deployment_id,
                        start + max_wait,
                        &mut history,
                    )
                    .await?
                    {
                        report_swallowed_probe_error(&mut history, pb);
                        return Ok(());
                    }
                    pb.set_message(timed_progress(
                        "Applying deployment: confirming state",
                        start.elapsed(),
                        max_wait,
                    ));
                }
            },
            Ok(None) => pb.set_message(timed_progress(
                "Applying deployment: waiting for record",
                start.elapsed(),
                max_wait,
            )),
            Err(error) => pb.set_message(timed_progress(
                &deployment_status_retrying_line(
                    "Applying deployment: status check retrying",
                    &error,
                    &mut history,
                ),
                start.elapsed(),
                max_wait,
            )),
        }
        // cap#552 return round (S2): a line the success gate queued prints
        // here, before the next check - this loop has no probe check.
        report_swallowed_probe_error(&mut history, pb);

        tokio::time::sleep(poll_interval).await;
    }
}

/// Records the status a wait loop last saw, so a timeout can report it.
fn remember_status<'a>(last_observed: &mut String, status: &'a str) -> &'a str {
    last_observed.clear();
    last_observed.push_str(status);
    status
}

/// Timeout text for the unlock waits: names the state the wait stopped in,
/// then the caller's next step (the command families differ: see
/// [`unlock_next_step`] and `enclava partner unlock`).
pub(crate) fn unlock_wait_timeout_message(last_state: &str, next_step: &str) -> String {
    format!(
        "timed out waiting for unlock completion (last TEE storage state: {last_state}); {next_step}"
    )
}

/// Next step after an unlock wait times out, for the `enclava` app commands.
pub(crate) fn unlock_next_step(app_name: &str) -> String {
    format!(
        "run `enclava status --app {app_name}` for the current state, then `enclava unlock --app {app_name}` if it reports locked"
    )
}

async fn wait_for_deployment_completion(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    max_wait: Duration,
    poll_interval: Duration,
    pb: &ProgressBar,
) -> Result<(), Box<dyn std::error::Error>> {
    let deployment_id = deployment.deployment_id;
    let start = Instant::now();
    let mut terminal_probe_at: Option<Instant> = None;
    let mut history = DeploymentHistoryProbe::new();
    let mut last_observed = String::from("no deployment record observed");
    loop {
        if start.elapsed() > max_wait {
            pb.abandon_with_message("Workload health timed out");
            return Err(format!(
                "deployment {deployment_id} for app {app_name} did not become healthy within {} (last deployment status: {last_observed}); run `enclava status --app {app_name}` for the latest state",
                format_duration(max_wait)
            )
            .into());
        }

        // Post-claim health wait: a terminal bootstrap diagnostic, bound to
        // this deployment via CAP before and after the attested probe, stops
        // the wait instead of polling to the deadline.
        if tee_terminal_diagnostic_probe_due(&mut terminal_probe_at)
            && let Some(diagnostic) = deployment_bound_terminal_bootstrap_error(
                api,
                app_name,
                deployment,
                start + max_wait,
            )
            .await
        {
            pb.abandon_with_message("TEE bootstrap failed");
            return Err(terminal_bootstrap_failure_message(app_name, &diagnostic).into());
        }

        match find_deployment_entry(api, app_name, deployment_id, start + max_wait, &mut history)
            .await
        {
            Ok(Some(deployment)) => match remember_status(&mut last_observed, &deployment.status) {
                "healthy" => {
                    // The final "Deployed and healthy" exit must be
                    // authorized by a current deployment-state observation
                    // (cap#220 review follow-up): acting on the oldest
                    // landed answer and returning would drop a newer failure
                    // already landed or in flight -- a false success, not
                    // just a delayed one -- and an inconclusive observation
                    // keeps the wait running (the enclosing deadline
                    // governs).
                    if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                        api,
                        app_name,
                        deployment_id,
                        start + max_wait,
                        &mut history,
                    )
                    .await?
                    {
                        report_swallowed_probe_error(&mut history, pb);
                        return Ok(());
                    }
                    pb.set_message(timed_progress(
                        "Workload health: confirming state",
                        start.elapsed(),
                        max_wait,
                    ));
                }
                "failed" => {
                    let detail = deployment
                        .error_message
                        .as_deref()
                        .unwrap_or("deployment failed");
                    return Err(format!("deployment {deployment_id} failed: {detail}").into());
                }
                // Terminal on the server (DeployStatus::RolledBack): it will
                // never turn healthy, so do not poll to the deadline. Same
                // error exit this wait already reached by timing out. The
                // readiness gates (`deployment_rollout_in_flight`) ask a
                // different question -- whether the roll has settled -- and
                // there `rolled_back` confirms.
                "rolled_back" => {
                    return Err(format!(
                        "deployment {deployment_id} for app {app_name} was rolled back; run `enclava status --app {app_name}` for the current deployment"
                    )
                    .into());
                }
                "pending" | "applying" | "watching" => {
                    pb.set_message(timed_progress(
                        &format!("Workload health: {}", deployment.status),
                        start.elapsed(),
                        max_wait,
                    ));
                }
                other => {
                    pb.set_message(timed_progress(
                        &format!("Workload health: {other}"),
                        start.elapsed(),
                        max_wait,
                    ));
                }
            },
            Ok(None) => pb.set_message(timed_progress(
                "Workload health: waiting for deployment record",
                start.elapsed(),
                max_wait,
            )),
            Err(error) => pb.set_message(timed_progress(
                &deployment_status_retrying_line(
                    "Workload health: status check retrying",
                    &error,
                    &mut history,
                ),
                start.elapsed(),
                max_wait,
            )),
        }
        // cap#552 return round (S2): as in the apply-start wait above.
        report_swallowed_probe_error(&mut history, pb);

        tokio::time::sleep(poll_interval).await;
    }
}

async fn ensure_password_storage_unlocked_for_config(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    pb: &ProgressBar,
    storage_password: &StoragePasswordInput,
    accept_deployment: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the API lookup, the descriptor comparison and
    // the record key see below (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(app_name);
    let endpoint = api.get_unlock_endpoint(&app_key).await?;
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await?;
    let status = tee.status_json().await?;
    let state = tee_unlock_state(&status);

    match state {
        "unlocked" => Ok(()),
        "locked" => {
            // The password leaves this machine here, so the attested TEE
            // must first be shown to run a deployment this org signed: the
            // one this command just signed when the wait carries it, else
            // the org-signed deployments the platform relays.
            let (deployments, high_water, binding_state) = match deployment.expectation {
                Some(expectation) => (vec![expectation.clone()], None, None),
                None => {
                    let org_id = resolve_current_user_org(api).await?.org_id;
                    // The org `/users/me` reports must agree with the org
                    // this machine deployed the app under (cap#465 gap 1):
                    // this command's password is an unlock secret too.
                    let state_paths = CliPaths::resolve()?;
                    let high_water = crate::commands::deploy_binding::enforce_org_binding(
                        &state_paths,
                        &app_key,
                        &org_id,
                        // The deploy-time secret path exposes no --org
                        // (cap#489): the ambiguity refusal's remedy is the
                        // stale-record removal, like the foreign refusal.
                        false,
                    )
                    .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
                    (
                        crate::commands::ownership::org_signed_deployments(
                            org_id, &app_key, &endpoint,
                        )?,
                        high_water,
                        Some((state_paths, org_id)),
                    )
                }
            };
            // cap#488: `--accept-deployment` reaches the refusal here too —
            // an older TEE deployment can meet this command between deploys.
            // The wait-carried arm has no local gate (its high-water is
            // None), so no refusal can fire there and no binding is built.
            let launch_binding = binding_state.as_ref().map(|(state_paths, org_id)| {
                crate::commands::ownership::LaunchBinding {
                    paths: state_paths,
                    org_id,
                    app_name: &app_key,
                    accept_deployment,
                }
            });
            crate::commands::ownership::require_org_signed_launch(
                &tee,
                &deployments,
                high_water.as_ref(),
                launch_binding.as_ref(),
            )?;
            pb.set_message("Unlocking storage before config delivery...");
            let password = storage_password.unlock_password()?;
            tee.unlock(&password).await?;
            wait_for_deploy_unlock_completion(api, &tee, app_name, deployment).await?;
            Ok(())
        }
        "unclaimed" => {
            Err("storage ownership is unclaimed; claim ownership before setting config".into())
        }
        "error" => {
            let detail = status
                .get("error")
                .and_then(|value| value.as_str())
                .unwrap_or("storage unlock failed");
            Err(detail.to_string().into())
        }
        _ => Ok(()),
    }
}

pub(crate) fn tee_unlock_state(status: &serde_json::Value) -> &str {
    status
        .get("unlock_state")
        .or_else(|| status.get("state"))
        .or_else(|| status.get("ownership_state"))
        .and_then(|value| value.as_str())
        .unwrap_or("unknown")
}

pub(crate) fn tee_supplemental_fields_are_consistent(status: &serde_json::Value) -> bool {
    let live_state = tee_unlock_state(status);
    let optional_field_matches = |name: &str, expected: &str| match status.get(name) {
        None | Some(serde_json::Value::Null) => true,
        Some(value) => value
            .as_str()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected)),
    };

    optional_field_matches("pod_status", "running")
        && optional_field_matches("tee_status", "ready")
        && optional_field_matches("storage_status", live_state)
}

async fn wait_for_deploy_unlock_completion(
    api: &ApiClient,
    tee: &TeeClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(300);
    // Kept across iterations: the read that hits the deadline can fail, and
    // the timeout should still name the last state a read did return.
    let mut last_state: Option<String> = None;
    loop {
        // The read runs under a budget capped to the remaining deadline: the
        // ownership client's own request timeout (900 s) must not be able to
        // hold this 300 s wait open.
        let status = match tee
            .bounded_status_json_within(terminal_diagnostic_budget(Some(deadline)))
            .await
        {
            Ok(status) => status,
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err(unlock_wait_timeout_message(
                        last_state.as_deref().unwrap_or("status unreadable"),
                        &unlock_next_step(app_name),
                    )
                    .into());
                }
                return Err(error.into());
            }
        };
        last_state = Some(tee_unlock_state(&status).to_string());
        // An already-satisfied unlock wins over a stale terminal diagnostic;
        // otherwise a recognized terminal diagnostic parsed from this same
        // bounded status read over the attested channel stops the wait with
        // the stable code instead of spinning to the deadline -- but only
        // when CAP's evidence connects the endpoint to the expected
        // deployment.
        if tee_unlock_state(&status) != "unlocked"
            && let Some(diagnostic) = deployment_bound_terminal_bootstrap_error_on_channel(
                api, app_name, deployment, tee, deadline,
            )
            .await
        {
            return Err(terminal_bootstrap_failure_message(app_name, &diagnostic).into());
        }
        match tee_unlock_state(&status) {
            "unlocked" => return Ok(()),
            "error" => {
                let detail = status
                    .get("error")
                    .and_then(|value| value.as_str())
                    .unwrap_or("unlock failed");
                return Err(detail.to_string().into());
            }
            "locked" => {
                let detail = status
                    .get("error")
                    .and_then(|value| value.as_str())
                    .unwrap_or("unlock did not complete");
                return Err(detail.to_string().into());
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(unlock_wait_timeout_message(
                tee_unlock_state(&status),
                &unlock_next_step(app_name),
            )
            .into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub(crate) async fn bounded_request<T>(
    deadline: Option<Instant>,
    request: impl Future<Output = T>,
) -> Option<T> {
    match deadline {
        None => Some(request.await),
        // A zero-duration timeout can still poll a ready request.
        Some(deadline) if deadline <= Instant::now() => None,
        Some(deadline) => {
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), request)
                .await
                .ok()
        }
    }
}

pub(crate) async fn claim_initial_ownership(
    api: &ApiClient,
    paths: &CliPaths,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    storage_password: &StoragePasswordInput,
    capture: MnemonicCapture,
    deadline: Option<Instant>,
) -> Result<(), Box<dyn std::error::Error>> {
    let active = match bounded_request(deadline, resolve_current_user_org(api)).await {
        Some(active) => active?,
        None => {
            return Err(
                "customer-config roll hold deadline reached with the org lookup still in \
                 flight; no ownership was claimed and the running workload was left unchanged"
                    .into(),
            );
        }
    };

    // Sink gate, before anything touches the TEE: the TEE returns the one-time
    // recovery mnemonic exactly once and rejects a second claim, so an unsafe
    // sink mode, an unattended session, or an unwritable keystore must abort
    // here, while the claim can still be cancelled without side effects. This
    // gates both `enclava deploy` and `enclava template deploy` auto-claims.
    crate::commands::ownership::prepare_recovery_mnemonic_sink(
        paths,
        &active.org_name,
        app_name,
        capture,
        storage_password.is_from_file(),
    )?;

    let endpoint = match bounded_request(deadline, api.get_unlock_endpoint(app_name)).await {
        Some(endpoint) => endpoint?,
        None => {
            return Err(
                "customer-config roll hold deadline reached with the ownership endpoint read \
                 still in flight; no ownership was claimed and the running workload was left \
                 unchanged"
                    .into(),
            );
        }
    };
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = match bounded_request(deadline, tee.attest_receipt_key()).await {
        Some(attestation) => attestation?,
        None => {
            return Err(
                "customer-config roll hold deadline reached with the TEE attestation still in \
                 flight; no ownership was claimed and the running workload was left unchanged"
                    .into(),
            );
        }
    };
    if !deployment.matches_launch_identity(tee.verified_launch_identity().as_ref()) {
        return Err(
            "TEE launch identity does not match the signed deployment; no ownership was claimed; retry the deployment"
                .into(),
        );
    }

    let challenge = match bounded_request(deadline, tee.bootstrap_challenge()).await {
        Some(challenge) => challenge?,
        None => {
            return Err(
                "customer-config roll hold deadline reached with the bootstrap challenge still \
                 in flight; no ownership was claimed and the running workload was left unchanged"
                    .into(),
            );
        }
    };

    let private_key_bytes =
        load_or_derive_bootstrap_private_key(paths, &active.org_name, active.org_id, app_name)?
            .ok_or("bootstrap key is missing and no recovery seed is available; run `enclava key restore <backup>`")?;
    let signing_key = SigningKey::from_bytes(&private_key_bytes);
    let verifying_key = signing_key.verifying_key();
    let challenge_bytes = URL_SAFE_NO_PAD
        .decode(challenge.nonce.as_bytes())
        .map_err(|e| format!("invalid bootstrap challenge encoding: {e}"))?;
    let signature = URL_SAFE_NO_PAD.encode(signing_key.sign(&challenge_bytes).to_bytes());
    let bootstrap_pubkey = URL_SAFE_NO_PAD.encode(verifying_key.to_bytes());

    let password = storage_password.initial_claim_password()?;

    // Never cancel an in-flight claim: its one-time mnemonic must be received
    // and persisted even if the hold expires. Check expiry again after saving.
    if deadline.is_some_and(|deadline| deadline <= Instant::now()) {
        return Err(
            "customer-config roll hold expired before the ownership claim was sent; no \
             ownership was claimed and the running workload was left unchanged"
                .into(),
        );
    }

    let mnemonic = match tee
        .bootstrap_claim(&challenge.nonce, &bootstrap_pubkey, &signature, &password)
        .await
    {
        Ok(result) => match result.mnemonic {
            Some(mnemonic) => mnemonic,
            None => {
                match crate::commands::ownership::reexport_recovery_mnemonic(
                    &tee,
                    &signing_key,
                    &password,
                )
                .await
                {
                    Ok(mnemonic) => mnemonic,
                    Err(reexport_error) => {
                        return Err(
                            crate::commands::ownership::ownership_committed_recovery_backup_incomplete(
                                format!(
                                    "the TEE's claim response contained no recovery mnemonic, \
                                     and the immediate attested re-export did not complete \
                                     ({reexport_error})"
                                ),
                            ),
                        );
                    }
                }
            }
        },
        Err(error) => {
            // One safe status read decides the indeterminate-claim fallback:
            // an already-committed claim keeps the recovery-mnemonic halt (it
            // outranks everything, including a terminal diagnostic), while a
            // recognized terminal diagnostic replaces the raw transport
            // error. Never retry the claim and never regenerate identity.
            match tee
                .bootstrap_status_within(terminal_diagnostic_budget(deadline))
                .await
            {
                Ok(status) if status.claimed => {
                    // Ownership is committed and stays committed; re-obtain
                    // the SAME mnemonic over the attested re-export instead
                    // of halting without it. The re-export is not cancelled
                    // at the hold deadline either: it is the one-time
                    // mnemonic delivery itself.
                    match crate::commands::ownership::reexport_recovery_mnemonic(
                        &tee,
                        &signing_key,
                        &password,
                    )
                    .await
                    {
                        Ok(mnemonic) => {
                            eprintln!(
                                "The claim response was lost after the TEE committed ownership; \
                                 the one-time recovery mnemonic was re-exported over the \
                                 attested ownership channel."
                            );
                            mnemonic
                        }
                        Err(reexport_error) => {
                            return Err(
                                crate::commands::ownership::ownership_committed_recovery_backup_incomplete(
                                    format!(
                                        "the claim response was lost after the TEE committed \
                                         ownership, so the one-time recovery mnemonic was \
                                         never received, and the immediate attested re-export \
                                         did not complete ({reexport_error})"
                                    ),
                                ),
                            );
                        }
                    }
                }
                Ok(status) => {
                    if status.terminal_bootstrap_error.is_some()
                        && let Some(diagnostic) =
                            deployment_bound_terminal_bootstrap_error_on_channel(
                                api,
                                app_name,
                                deployment,
                                &tee,
                                deadline.unwrap_or_else(|| {
                                    Instant::now() + TERMINAL_DIAGNOSTIC_PROBE_BUDGET
                                }),
                            )
                            .await
                    {
                        return Err(
                            terminal_bootstrap_failure_message(app_name, &diagnostic).into()
                        );
                    }
                    // Binding unproven: surface the original claim error
                    // rather than an unauthorized terminal decision.
                    return Err(error.into());
                }
                Err(_) => return Err(error.into()),
            }
        }
    };

    // Persist the one-time mnemonic to the prepared protected sink. The mnemonic
    // is never written to stdout/stderr; on failure this returns the
    // ownership-committed/incomplete-backup error and the deploy/template flow
    // halts rather than proceeding past a claim whose backup is incomplete.
    crate::commands::ownership::store_recovery_mnemonic_after_claim(
        paths,
        &active.org_name,
        app_name,
        &mnemonic,
    )?;

    if deadline.is_some_and(|deadline| deadline <= Instant::now()) {
        return Err(
            "customer-config roll hold expired after the ownership claim committed and the \
             recovery mnemonic was stored; the customer-config roll was not released"
                .into(),
        );
    }
    Ok(())
}

#[derive(Args)]
pub struct StatusArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Print machine-readable JSON on stdout instead of the human report
    #[arg(long)]
    pub json: bool,
}

fn status_with_attested_tee_state(api_status: &str, tee_state: &str) -> String {
    match tee_state {
        // `partial` is the platform observation of a locked guest (its live
        // probe cannot classify one) — the attested TEE state is the stronger
        // evidence, and `locked` is the word that names the owner action.
        "locked" if matches!(api_status, "running" | "partial") => "locked".to_string(),
        "unlocked" if api_status == "running" => api_status.to_string(),
        "unclaimed" if api_status == "failed" => "creating".to_string(),
        _ => api_status.to_string(),
    }
}

/// The owner-actionable unlock command; shared by the human report and
/// `--json` `next_actions` so the two can never drift.
fn unlock_command(app_name: &str) -> String {
    format!("enclava unlock --app {app_name}")
}

/// The `Evidence:` line for a platform observation. A locked app's probe is
/// inconclusive by nature; qualify the token instead of printing a bare
/// failure word next to an attested `TEE: locked`.
fn evidence_line(status: &str, reason: &str) -> String {
    if status == "locked" && reason == "tee_unavailable" {
        "tee_unavailable (platform probe inconclusive; the TEE state above is attested)".to_string()
    } else {
        reason.to_string()
    }
}

/// Machine-readable status payload: the API status object plus the CLI-derived
/// diagnostics, with a stable shape — every key is always present and absent or
/// unverified values are `null` (never a value that reads as a verified result).
fn status_json_payload(
    status: &enclava_cli::api_types::AppStatus,
    stable_ssh_endpoint: &StableSshEndpointState,
    tee_acme_retry_after: Option<&str>,
    missing_config_keys: Option<&[String]>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut out = serde_json::to_value(status)?;
    out["stable_ssh_endpoint"] = match stable_ssh_endpoint {
        StableSshEndpointState::Ready(endpoint) => {
            serde_json::json!({"state": "ready", "endpoint": endpoint})
        }
        StableSshEndpointState::Missing => {
            serde_json::json!({"state": "missing", "endpoint": null})
        }
        StableSshEndpointState::Invalid => {
            serde_json::json!({"state": "invalid", "endpoint": null})
        }
        StableSshEndpointState::NotStableTemplate => {
            serde_json::json!({"state": "not_stable_template", "endpoint": null})
        }
        StableSshEndpointState::Unknown => {
            serde_json::json!({"state": "unknown", "endpoint": null})
        }
    };
    out["tee_acme_retry_after"] = match tee_acme_retry_after {
        Some(retry_after) => serde_json::json!(retry_after),
        None => serde_json::Value::Null,
    };
    // `null` means the completeness check did not run (non-template app or a
    // metadata lookup failed); only `[]` means verified complete.
    out["missing_config_keys"] = match missing_config_keys {
        Some(keys) => serde_json::json!(keys),
        None => serde_json::Value::Null,
    };
    // Always present: agents act on this instead of parsing prose.
    out["next_actions"] = match status.status.as_str() {
        "locked" => serde_json::json!([unlock_command(&status.app_name)]),
        _ => serde_json::json!([]),
    };
    Ok(out)
}

/// Same bound as `enclava-api`'s `sanitize_tee_error`: the attested `/status`
/// probe and an older API response are untrusted at this render boundary.
/// Control characters (terminal escapes included) are stripped and the value
/// is capped; empty after stripping is absent. The detail stays free-form —
/// `last_init_stage` is the fixed-vocabulary channel.
const TEE_ERROR_MAX_CHARS: usize = 512;

/// The `destroy --abandon-teardown` success note, as the abandon flow
/// actually behaves (apps.rs `abandon_teardown` arm): the waiver is
/// recorded on the app's owner binding unconditionally, the teardown
/// completed marker is stamped, and a signed-policy revocation is
/// enqueued when one is active. The same-name recreation guard stays in
/// force until an operator erases the possibly-surviving owner seed and
/// clears the recorded waiver. (cap#477 follow-up: the previous note
/// claimed no waiver is recorded when the workload was already gone —
/// false, the insert is unconditional.)
fn abandon_teardown_success_note(app_name: &str) -> String {
    format!(
        "Note: destroy completed with --abandon-teardown, which proceeds past a failed workload teardown. A KBS owner-seed waiver is recorded on the owner binding of '{app_name}' and the teardown is stamped completed, so recreating '{app_name}' is refused until an operator erases the possibly-surviving owner seed and clears the recorded waiver (see DEPLOYMENT.md)."
    )
}

/// Re-validate the API-reported failing init step at the CLI trust
/// boundary (cap#428): exact match against the producer vocabulary the
/// CLI already pins for the probe path. An unknown, lookalike, prefixed,
/// or overlong step is dropped here — before the render and before
/// `--json` — and can never reach operator plaintext.
fn validated_failed_step(step: Option<&str>) -> Option<&'static str> {
    step.and_then(|step| {
        TERMINAL_BOOTSTRAP_FAILED_STEPS
            .iter()
            .find(|known| **known == step)
            .copied()
    })
}

/// The `enclava status` line for the app's health check.
fn app_health_line(health: &enclava_cli::api_types::AppHealth) -> String {
    use enclava_cli::api_types::AppHealthState;
    let state = match health.state {
        AppHealthState::Passing => "passing",
        AppHealthState::Failing => "failing",
        AppHealthState::Unknown => return "Health:   unknown (no current sample)".to_string(),
    };
    let answer = match health.status_code {
        Some(code) => format!("HTTP {code}"),
        None => "no response".to_string(),
    };
    match health.checked_at {
        Some(at) => format!(
            "Health:   {state} ({answer}, checked {})",
            at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
        None => format!("Health:   {state} ({answer})"),
    }
}

/// The `enclava status` lines for what was configured at create, as far as
/// the app answer carries it.
fn configured_settings_lines(app: &AppResponse) -> Vec<String> {
    let plain = |raw: &str| -> String { raw.chars().filter(|c| !c.is_control()).collect() };
    let mut lines = Vec::new();
    if let Some(Some(check)) = &app.health_check {
        lines.push(format!(
            "Stored health check: GET {} every {}s, timeout {}s",
            plain(&check.path),
            check.interval_seconds,
            check.timeout_seconds
        ));
    }
    if let Some(mode) = &app.egress_mode {
        lines.push(format!("Egress: {}", plain(mode)));
    }
    if let Some(rules) = app.egress_allowlist.as_ref().filter(|r| !r.is_empty()) {
        // The API does not cap the number of rules, so the line does.
        const SHOWN: usize = 32;
        let hosts: Vec<String> = rules.iter().take(SHOWN).map(|r| plain(&r.host)).collect();
        let more = match rules.len().saturating_sub(SHOWN) {
            0 => String::new(),
            n => format!(" (+{n} more, see --json)"),
        };
        lines.push(format!("Egress allowlist: {}{more}", hosts.join(", ")));
    }
    lines
}

/// The same settings for `enclava status --json`. The keys are always there,
/// `null` when there is none or it could not be read.
fn add_configured_settings(
    payload: &mut serde_json::Value,
    app: Option<&AppResponse>,
) -> Result<(), serde_json::Error> {
    payload["health_check"] =
        serde_json::to_value(app.and_then(|app| app.health_check.as_ref()?.as_ref()))?;
    payload["egress_mode"] = serde_json::to_value(app.and_then(|app| app.egress_mode.as_ref()))?;
    payload["egress_allowlist"] =
        serde_json::to_value(app.and_then(|app| app.egress_allowlist.as_ref()))?;
    Ok(())
}

/// The terminal init diagnostic's human render. `tee_error` keeps its
/// bounded free-form channel and gains the step in parentheses (the
/// cap#434 summary wording); a step with no `tee_error` renders its own
/// fixed-label line — the hosted flow's status body carries no `tee_error`
/// today, so a suffix-only render would stay silent exactly where the
/// step arrives alone. No step: byte-identical to the previous render.
fn init_diagnostic_line(tee_error: Option<&str>, failed_step: Option<&str>) -> Option<String> {
    use colored::Colorize;
    match (tee_error, failed_step) {
        (Some(tee_error), Some(step)) => Some(format!(
            "TEE error: {} (failed step: {step})",
            tee_error.red()
        )),
        // The no-step arm: byte-identical to the previous render.
        (Some(tee_error), None) => Some(format!("TEE error: {}", tee_error.red())),
        (None, Some(step)) => Some(format!("Init step: failed {step}")),
        (None, None) => None,
    }
}

/// The one line `enclava status` adds for a failed newest deployment
/// (cap#547, plan B3): `Deployment: latest deployment <id>: failed -
/// <message>`. Only the newest entry (the history route orders newest
/// first) is named, and only when it is `failed`; a healthy or rolling
/// newest deployment adds nothing. The message is the API's public
/// projection already; controls and over-long text are bounded here as for
/// every other rendered field.
fn latest_deployment_failure_line(deployments: &[DeploymentEntry]) -> Option<String> {
    let latest = deployments.first()?;
    if latest.status != "failed" {
        return None;
    }
    let bound = |raw: &str, max: usize| -> String {
        raw.chars().filter(|c| !c.is_control()).take(max).collect()
    };
    let id = bound(&latest.id, 120);
    let message = bound(
        latest
            .error_message
            .as_deref()
            .unwrap_or("deployment failed"),
        TEE_ERROR_MAX_CHARS,
    );
    Some(format!(
        "Deployment: latest deployment {id}: failed - {message}"
    ))
}

fn bounded_tee_error(raw: Option<&str>) -> Option<String> {
    let clean: String = raw?
        .chars()
        .filter(|c| !c.is_control())
        .take(TEE_ERROR_MAX_CHARS)
        .collect();
    if clean.is_empty() { None } else { Some(clean) }
}

pub async fn status(args: StatusArgs) -> Result<(), Box<dyn std::error::Error>> {
    use colored::Colorize;

    let app_name = resolve_app_name(&args.app)?;
    let (api, _paths, _cli_config) = build_api_client()?;

    let mut status = api.get_status(&app_name).await?;
    // Re-apply the API bound so an older API, or the direct probe below,
    // cannot inject terminal escapes into the render or `--json` output.
    status.tee_error = bounded_tee_error(status.tee_error.as_deref());
    // Same trust boundary for the failing init step: exact-match against
    // the local vocabulary, dropped before the render or `--json`.
    status.failed_step = validated_failed_step(status.failed_step.as_deref()).map(str::to_string);
    let app_metadata = api.get_app(&app_name).await.ok();
    let stable_ssh_endpoint = app_metadata
        .as_ref()
        .map(stable_ssh_endpoint_state_from_app)
        .unwrap_or(StableSshEndpointState::Unknown);
    let mut tee_acme_retry_after: Option<String> = None;
    if let Ok(endpoint) = api.get_unlock_endpoint(&app_name).await {
        let tee = TeeClient::new_for_ownership_with_resolve_ip(
            &endpoint.tee_url,
            endpoint.tee_resolve_ip,
        );
        if let Ok((_attestation, attested_tee)) = tee.attest_receipt_key().await
            && let Ok(tee_status_json) = attested_tee.status_json().await
        {
            tee_acme_retry_after = tee_status_json
                .get("acme_retry_after")
                .and_then(|value| value.as_str())
                .map(str::to_string);
            let state = tee_unlock_state(&tee_status_json);
            status.status = status_with_attested_tee_state(&status.status, state);
            if status.tee_status.is_none() {
                status.tee_status = Some(state.to_string());
            }
            if status.unlock_status.is_none() {
                status.unlock_status = Some(state.to_string());
            }
            if status.pod_phase.is_none() {
                status.pod_phase = tee_status_json
                    .get("pod_status")
                    .and_then(|value| value.as_str())
                    .map(str::to_string);
            }
            if status.tee_error.is_none() {
                status.tee_error = bounded_tee_error(
                    tee_status_json
                        .get("error")
                        .and_then(|value| value.as_str()),
                );
            }
        }
    }

    // Config completeness per platform metadata: a template deploy's
    // customer-config phase is CLI-driven and does not resume on its own, so an
    // interrupted deploy can leave the guest waiting on a required key while
    // this status reads healthy. Compare the template's required customer keys
    // against the platform's config metadata and name the recovery.
    let missing_config_keys = match app_metadata.as_ref() {
        Some(app) => template_missing_config_keys(&api, app, &app_name).await,
        None => None,
    };

    if args.json {
        let mut payload = status_json_payload(
            &status,
            &stable_ssh_endpoint,
            tee_acme_retry_after.as_deref(),
            missing_config_keys.as_deref(),
        )?;
        add_configured_settings(&mut payload, app_metadata.as_ref())?;
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let status_colored = match status.status.as_str() {
        "running" | "ready" | "healthy" => status.status.green().to_string(),
        // `locked` is attention, not failure: the owner can fix it with one
        // command.
        "creating" | "deploying" | "applying" | "pending" | "locked" | "partial" | "deleting" => {
            status.status.yellow().to_string()
        }
        "failed" | "stopped" | "unavailable" => status.status.red().to_string(),
        _ => status.status.clone(),
    };

    println!("App:      {}", status.app_name);
    println!("Status:   {status_colored}");
    println!("Domain:   https://{}", status.domain);
    match stable_ssh_endpoint {
        StableSshEndpointState::Ready(endpoint) => {
            println!("Stable SSH endpoint: {endpoint}");
            println!("Validate:  enclava template ssh-command --name {app_name} --wait");
        }
        StableSshEndpointState::Missing => {
            println!(
                "Stable SSH endpoint metadata missing; redeploy the template so PaaS reserves a stable SSH endpoint"
            );
        }
        StableSshEndpointState::Invalid => {
            println!(
                "Stable SSH endpoint metadata invalid; redeploy the template so PaaS reserves a stable SSH endpoint"
            );
        }
        StableSshEndpointState::NotStableTemplate | StableSshEndpointState::Unknown => {}
    }
    if let Some(phase) = &status.pod_phase {
        println!("Pod:      {phase}");
    }
    if let Some(tee) = &status.tee_status {
        println!("TEE:      {tee}");
    }
    if let Some(unlock) = &status.unlock_status {
        println!("Unlock:   {unlock}");
    }
    if let Some(health) = &status.app_health {
        println!("{}", app_health_line(health));
    }
    for line in app_metadata
        .as_ref()
        .map(configured_settings_lines)
        .unwrap_or_default()
    {
        println!("{line}");
    }
    // Already passed through `bounded_tee_error` (controls stripped, capped)
    // and the step through `validated_failed_step` (exact vocabulary match).
    if let Some(line) =
        init_diagnostic_line(status.tee_error.as_deref(), status.failed_step.as_deref())
    {
        println!("{line}");
    }
    if status.status == "locked" {
        println!(
            "Next:    {} (add --password-file PATH for unattended runs)",
            unlock_command(&status.app_name)
        );
    }
    if let Some(retry_after) = &tee_acme_retry_after {
        println!("TEE wait:  acme_rate_limited, retrying after {retry_after}");
    }
    if let Some(deployed) = &status.last_deployed {
        println!("Deployed: {deployed}");
    }
    if let Some(observation) = &status.observation {
        println!("Freshness: {}", observation.state);
        if observation.drifted {
            println!("Drift:    deployment identity mismatch");
        }
        if let Some(observed_at) = &observation.observed_at {
            println!("Observed: {observed_at}");
        }
        if let Some(reason) = &observation.reason {
            println!("Evidence: {}", evidence_line(&status.status, reason));
        }
    }
    // cap#547 (plan B3): name the newest deployment's recorded failure - the
    // history route's public projection, overlay-classified on the API side -
    // instead of leaving `drifted` as the only trace of it. An unreadable
    // record is said, not swallowed (the same honesty as B1).
    match api.list_deployments(&app_name).await {
        Ok(deployments) => {
            if let Some(line) = latest_deployment_failure_line(&deployments) {
                println!("{line}");
            }
        }
        Err(error) => println!(
            "Deployment: record unreadable ({})",
            swallowed_probe_error_code(&error)
        ),
    }
    if let Some(missing) = &missing_config_keys
        && !missing.is_empty()
    {
        println!("Config:   {}", "INCOMPLETE (per platform metadata)".red());
        println!("Missing:  {}", missing.join(", "));
        println!(
            "          the deploy's config delivery is client-driven and does not resume on its own;"
        );
        println!(
            "          if no deploy is in progress, re-run it to finish delivery (also heals a"
        );
        println!("          key stored in the TEE whose platform-metadata sync failed)");
    }

    if let Some(deployment) = &status.deployment {
        print_deployment_diagnostics(deployment);
    }

    Ok(())
}

/// One owner-facing sentence for the common lifecycle states (#90). The
/// strings are fixed tokens from the API contract; only timing context is
/// appended, never provider or workload text.
fn deployment_condition_action(
    condition: &str,
    phase: Option<&str>,
    reason: Option<&str>,
) -> &'static str {
    if phase == Some("destroying") {
        // Deletion has no durable background job: the API distinguishes
        // finite lease quarantine (app_deleting) from poisoned fences
        // (app_deletion_blocked_by_poisoned_fence). Use the reason to
        // select the correct action.
        return match (condition, reason) {
            ("blocked_by_operation", _) => {
                "deletion stalled after the delete request ended; run the delete again to resume teardown"
            }
            ("waiting_external", Some("app_deletion_blocked_by_poisoned_fence")) => {
                "deletion blocked by a poisoned resource fence; contact support to clear namespace finalizers"
            }
            ("waiting_external", Some("app_deletion_abandoned_waiting_on_foreign_fence")) => {
                "deletion request expired while a foreign operation still holds the namespace; wait for the Blocked: deadline to pass, then re-run delete to resume"
            }
            ("waiting_external", _) => {
                "deletion in progress; wait for teardown to complete before creating it again"
            }
            _ => "the app is being deleted; wait for teardown to complete before creating it again",
        };
    }
    match condition {
        "progressing" => "wait; the deployment is making progress",
        "waiting_external" => {
            "wait; the platform will pick this deployment up automatically at the scheduled time"
        }
        "blocked_by_operation" => {
            "another operation owns this app's mutation lane; wait for it to finish or retry after it completes"
        }
        "stalled" => "no worker or retry schedule is recorded; contact support if this persists",
        "terminal" => match phase {
            Some("healthy") => "the deployment completed successfully",
            Some("cancelled") => "the deployment was superseded by a newer deployment",
            Some("rolled_back") => "the deployment was rolled back to a previous version",
            Some("failed") => {
                "the deployment failed; wait for any rollback to finish, then redeploy to try again"
            }
            _ => "the deployment failed; redeploy to try again",
        },
        _ => "lifecycle details are unavailable from this API instance",
    }
}

/// "3m ago" / "in 25s" style relative age for owner-facing timestamps.
/// Falls back to the raw timestamp when it cannot be parsed.
fn relative_time(timestamp: &str) -> String {
    let parsed = chrono::DateTime::parse_from_rfc3339(timestamp)
        .map(|parsed| parsed.with_timezone(&chrono::Utc));
    match parsed {
        Ok(parsed) => {
            let delta = chrono::Utc::now().signed_duration_since(parsed);
            let seconds = delta.num_seconds();
            if seconds >= 0 {
                if seconds < 60 {
                    format!("{timestamp} ({seconds}s ago)")
                } else if seconds < 3600 {
                    format!("{timestamp} ({}m ago)", seconds / 60)
                } else {
                    format!("{timestamp} ({}h ago)", seconds / 3600)
                }
            } else {
                let seconds = -seconds;
                if seconds < 60 {
                    format!("{timestamp} (in {seconds}s)")
                } else if seconds < 3600 {
                    format!("{timestamp} (in {}m)", seconds / 60)
                } else {
                    format!("{timestamp} (in {}h)", seconds / 3600)
                }
            }
        }
        Err(_) => timestamp.to_string(),
    }
}

fn print_deployment_diagnostics(deployment: &DeploymentDiagnostics) {
    use colored::Colorize;
    let phase_colored = match deployment.condition.as_str() {
        "terminal" if deployment.phase == "failed" => deployment.phase.red().to_string(),
        "terminal" if deployment.phase == "healthy" => deployment.phase.green().to_string(),
        "progressing" | "waiting_external" => deployment.phase.yellow().to_string(),
        "stalled" | "blocked_by_operation" => deployment.phase.red().to_string(),
        _ => deployment.phase.yellow().to_string(),
    };
    println!("Deploy:   {phase_colored} ({})", deployment.condition);
    if let Some(reason) = &deployment.reason {
        println!("Reason:   {reason}");
    }
    if let Some(last_progress_at) = &deployment.last_progress_at {
        println!("Progress: {}", relative_time(last_progress_at));
    }
    if let Some(attempts) = deployment.attempts {
        println!("Attempts: {attempts}");
    }
    if let Some(next_retry_at) = &deployment.next_retry_at {
        println!("Retry:    {}", relative_time(next_retry_at));
    }
    if let Some(blocked_until) = &deployment.blocked_until {
        println!(
            "Blocked:  mutation lane admits retries after {}",
            relative_time(blocked_until)
        );
    }
    if let Some(blocking_operation) = &deployment.blocking_operation {
        println!("Holder:   {blocking_operation}");
    }
    if let Some(observing_since) = &deployment.observing_since {
        println!(
            "Watching: observing since {}",
            relative_time(observing_since)
        );
    }
    println!(
        "Action:   {}",
        deployment_condition_action(
            &deployment.condition,
            Some(&deployment.phase),
            deployment.reason.as_deref()
        )
    );
}

#[derive(Debug, PartialEq, Eq)]
enum StableSshEndpointState {
    NotStableTemplate,
    Ready(String),
    Missing,
    Invalid,
    /// App metadata could not be read, so the endpoint state is unknown.
    Unknown,
}

/// Required template config keys that the app's platform config metadata does
/// not record as set. `None` when inapplicable or a lookup fails — this
/// advisory check must never fail `status`. Note the comparison is against
/// metadata, not an authoritative TEE key read: a key stored in the TEE whose
/// metadata sync failed shows as missing here (the printed recovery heals
/// that case too).
async fn template_missing_config_keys(
    api: &ApiClient,
    app: &AppResponse,
    app_name: &str,
) -> Option<Vec<String>> {
    let template_slug = app.template_slug.as_deref()?;
    let templates = api.list_templates().await.ok()?;
    let template = templates.iter().find(|entry| entry.slug == template_slug)?;
    if !template_version_matches_registry(app.template_version.as_deref(), &template.version) {
        return None;
    }
    let delivered = api.list_config_keys(app_name).await.ok()?;
    // Customer-channel keys only (same cut as the template deploy's
    // customer-vs-managed split): managed keys are delivered by a durable
    // server-side event that retries on its own, so only customer keys can
    // strand when the deploy client dies before writing them.
    Some(missing_required_config_keys(
        template
            .config_keys
            .iter()
            .filter(|entry| {
                entry.required && !template.paas_managed_config_keys.contains(&entry.key)
            })
            .map(|entry| entry.key.clone()),
        delivered.keys.into_iter().map(|entry| entry.key),
    ))
}

/// The advisory compares against the registry's CURRENT required keys, which
/// are only in force for apps deployed on exactly that template version;
/// historical requirements are not available, so other versions are skipped.
fn template_version_matches_registry(
    app_template_version: Option<&str>,
    registry_version: &str,
) -> bool {
    app_template_version == Some(registry_version)
}

/// Sorted, deduplicated set difference of required minus delivered keys.
fn missing_required_config_keys(
    required: impl IntoIterator<Item = String>,
    delivered: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let delivered: std::collections::HashSet<String> = delivered.into_iter().collect();
    let mut missing: Vec<String> = required
        .into_iter()
        .filter(|key| !delivered.contains(key))
        .collect();
    missing.sort();
    missing.dedup();
    missing
}

fn stable_ssh_endpoint_state_from_app(app: &AppResponse) -> StableSshEndpointState {
    // Same slug allowlist and host shapes as `enclava template ssh-command`.
    // A ngrok-only check reports a reserved FRP endpoint as not_stable_template.
    if app
        .template_slug
        .as_deref()
        .is_none_or(|slug| !is_supported_stable_ssh_template(slug))
    {
        return StableSshEndpointState::NotStableTemplate;
    }
    let Some(endpoint) = app.template_expected.stable_ssh_endpoint.as_deref() else {
        return StableSshEndpointState::Missing;
    };
    if endpoint.trim().is_empty() {
        return StableSshEndpointState::Missing;
    }
    match normalize_stable_ssh_endpoint(endpoint) {
        Ok(normalized) if endpoint == normalized => StableSshEndpointState::Ready(normalized),
        _ => StableSshEndpointState::Invalid,
    }
}

#[derive(Args)]
pub struct LogsArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Follow log output
    #[arg(short, long)]
    pub follow: bool,
    /// Tenant-held X25519 private log key file created by `enclava log-key generate`
    #[arg(long = "log-private-key-file")]
    pub log_private_key_file: Option<PathBuf>,
}

pub async fn logs(args: LogsArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    let (api, _paths, _cli_config) = build_api_client()?;

    let resp = match api.get_logs(&app_name, args.follow).await {
        Ok(resp) => resp,
        Err(ApiError::Api {
            status: 501,
            message,
            ..
        }) => {
            println!("{message}");
            return Ok(());
        }
        Err(ApiError::Api {
            status: 403,
            code: Some(code),
            message,
            ..
        }) if code == "missing_scope" && message.contains("apps:logs") => {
            return Err(format!(
                "{message}\nRun `enclava login --approve-logs` and approve the new session to read workload logs."
            )
            .into());
        }
        Err(err) => return Err(err.into()),
    };

    if !response_is_encrypted_logs(&resp) {
        return Err(
            "log response was not encrypted; refusing to print plaintext workload logs".into(),
        );
    }
    let private_key = load_log_private_key(args.log_private_key_file.as_ref())?;

    if args.follow {
        let stream = resp.bytes_stream();
        let reader = tokio_util::io::StreamReader::new(
            stream.map(|result| result.map_err(std::io::Error::other)),
        );
        let mut reader = tokio::io::BufReader::new(reader);
        let mut line = String::new();
        let mut last_stream_end_reason: Option<String> = None;
        while read_bounded_log_line(&mut reader, &mut line).await? != 0 {
            match decrypted_log_line(&private_key, &line)? {
                DecryptedLogLine::Frame(output) => {
                    if let Some(output) = output {
                        println!("{output}");
                    }
                }
                // cap#483: the relay's terminal stream-end line. Print the
                // one human line and keep reading: the server closes right
                // after ITS terminal line, so the honest wire ends at EOF
                // either way — but a terminal line arriving mid-stream can
                // only be an injected one (the spool is workload-writable,
                // log_relay.rs), and the frames after it must still render.
                // The exit code follows the LAST terminal line seen: the
                // hosted relay appends its own line after everything else,
                // so on the honest wire the last one is the server's. A
                // died stream (upstream_error / reconnect_exhausted) exits
                // non-zero with the reason on stderr so scripts can tell
                // it from an ended one.
                DecryptedLogLine::StreamEnd(end) => {
                    println!("{}", log_stream_end_human_line(&end));
                    last_stream_end_reason = Some(end.reason);
                }
            }
        }
        if let Some(reason) = last_stream_end_reason {
            return stream_end_exit(&reason);
        }
    } else {
        // A hostile API must not turn a buffered log read into unbounded memory use.
        let bytes = enclava_cli::api_client::read_bounded_body(
            resp,
            enclava_cli::api_client::MAX_API_RESPONSE_BODY_BYTES,
        )
        .await?;
        let body = String::from_utf8_lossy(&bytes);
        // The terminal line renders and the render continues past it (the
        // body is already fully read); the LAST terminal line's reason
        // decides the exit code after the render (the hosted relay
        // appends its own line after everything else, so the last one is
        // the server's), with the reason on stderr.
        let mut last_stream_end_reason: Option<String> = None;
        for line in body.lines() {
            match decrypted_log_line(&private_key, line)? {
                DecryptedLogLine::Frame(output) => {
                    if let Some(output) = output {
                        println!("{output}");
                    }
                }
                DecryptedLogLine::StreamEnd(end) => {
                    println!("{}", log_stream_end_human_line(&end));
                    last_stream_end_reason = Some(end.reason);
                }
            }
        }
        if let Some(reason) = last_stream_end_reason {
            return stream_end_exit(&reason);
        }
    }

    Ok(())
}

async fn read_bounded_log_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut String,
) -> Result<usize, Box<dyn std::error::Error>> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    let limit = enclava_cli::api_client::MAX_API_RESPONSE_BODY_BYTES;
    line.clear();
    let read = reader.take((limit + 1) as u64).read_line(line).await?;
    if read > limit {
        return Err(enclava_cli::api_client::ApiError::ResponseTooLarge(limit).into());
    }
    Ok(read)
}

fn response_is_encrypted_logs(resp: &reqwest::Response) -> bool {
    resp.headers()
        .get("x-enclava-log-format")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("encrypted-jsonl"))
}

fn load_log_private_key(path: Option<&PathBuf>) -> Result<String, Box<dyn std::error::Error>> {
    let value = match path {
        Some(path) => std::fs::read_to_string(path).map_err(|err| {
            format!(
                "failed to read log private key file {}: {err}",
                path.display()
            )
        })?,
        None => std::env::var("ENCLAVA_LOG_PRIVATE_KEY_BASE64URL")
            .map_err(|_| "set ENCLAVA_LOG_PRIVATE_KEY_BASE64URL or pass --log-private-key-file")?,
    };
    let value = value.trim().to_string();
    if value.is_empty() {
        Err("log private key is empty".into())
    } else {
        Ok(value)
    }
}

/// The relay's terminal stream-end line (enclava-paas server/src/logs.rs
/// `log_stream_end_line`), appended on every abnormal end. The envelope
/// `version` slot discriminates it from a frame — `enclava-log-stream-end-v1`
/// vs the frame's `enclava-log-frame-v1` — "so a client can discriminate the
/// two by the envelope alone" (the server comment). `reason` stays an opaque
/// string, not an enum: enclava-paas#343 adds a sixth value.
#[derive(Debug, serde::Deserialize)]
struct LogStreamEndLine {
    #[allow(dead_code)]
    version: String,
    reason: String,
    message: String,
    dropped_bytes: Option<u64>,
}

/// One parsed log line: a (rendered) frame, or the terminal stream-end line.
#[derive(Debug)]
enum DecryptedLogLine {
    Frame(Option<String>),
    StreamEnd(LogStreamEndLine),
}

/// The envelope peek: only the `version` slot, before any frame
/// deserialisation. Anything that fails here (not JSON, no version, a
/// non-string version) falls through to the frame parse and fails closed
/// with today's message.
#[derive(serde::Deserialize)]
struct LogEnvelopePeek {
    version: String,
}

/// cap#483: discriminate by the envelope before deserialising a frame. A
/// well-formed terminal stream-end line is handled as a clean end (one human
/// line), never as `invalid encrypted log frame`; any other non-frame line
/// keeps failing closed with today's message.
fn decrypted_log_line(
    private_key: &str,
    line: &str,
) -> Result<DecryptedLogLine, Box<dyn std::error::Error>> {
    if line.trim().is_empty() {
        return Ok(DecryptedLogLine::Frame(None));
    }
    if let Ok(peek) = serde_json::from_str::<LogEnvelopePeek>(line)
        && peek.version == "enclava-log-stream-end-v1"
    {
        let mut end: LogStreamEndLine = serde_json::from_str(line)
            .map_err(|err| format!("invalid log stream end line: {err}"))?;
        // The relay serves spool lines verbatim (log_relay.rs: the spool
        // directory is workload-writable), and the CAP API streams them
        // through unfiltered (routes/logs.rs: Body::from_stream) — so the
        // terminal line's free text is workload-influenced, exactly like a
        // frame's decrypted message. Sanitize at parse time: every
        // downstream use (the human line, the exit error) is then escape-
        // and control-safe, the same discipline the frame path applies.
        end.reason = sanitize_log_output(&end.reason);
        end.message = sanitize_log_output(&end.message);
        return Ok(DecryptedLogLine::StreamEnd(end));
    }
    Ok(DecryptedLogLine::Frame(decrypted_log_frame_output(
        private_key,
        line,
    )?))
}

/// The terminal line's human render: `log stream ended: <reason> - <message>`
/// plus the dropped byte count when the relay reported one.
fn log_stream_end_human_line(end: &LogStreamEndLine) -> String {
    // cap#498 QA F1: `sanitize_log_output` deliberately keeps newlines (a
    // frame's decrypted message may contain them), so a forged terminal
    // line can carry an embedded newline in its free-text fields. The
    // terminal line is the CLI's own diagnostic and must render as exactly
    // ONE output line on both the follow and the buffered path — both
    // render through this one function — so the two rendered fields are
    // newline-replaced here. The exit code stays keyed on the sanitized
    // `reason` alone, unchanged.
    let reason = end.reason.replace('\n', " ");
    let message = end.message.replace('\n', " ");
    match end.dropped_bytes {
        Some(dropped) => {
            format!("log stream ended: {reason} - {message} ({dropped} bytes dropped)")
        }
        None => format!("log stream ended: {reason} - {message}"),
    }
}

/// A terminal reason that means the stream DIED rather than ended: scripts
/// must be able to tell them apart (cap#483). Every other reason — including
/// any future one — is an ended stream and exits 0.
fn stream_end_reason_is_failure(reason: &str) -> bool {
    reason == "upstream_error" || reason == "reconnect_exhausted"
}

/// The terminal line's exit rule: 0 for ended streams (upstream_ended /
/// truncated_record / oversized_record and any future reason), non-zero with
/// the reason on stderr for upstream_error / reconnect_exhausted.
fn stream_end_exit(reason: &str) -> Result<(), Box<dyn std::error::Error>> {
    if stream_end_reason_is_failure(reason) {
        Err(format!("log stream ended: {reason}").into())
    } else {
        Ok(())
    }
}

fn decrypted_log_frame_output(
    private_key: &str,
    line: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let frame: EncryptedLogFrame =
        serde_json::from_str(line).map_err(|err| format!("invalid encrypted log frame: {err}"))?;
    let plaintext = decrypt_log_frame(private_key, &frame).map_err(|err| {
        format!(
            "failed to decrypt log frame for key {}: {err}",
            frame.key_id
        )
    })?;
    let message = String::from_utf8_lossy(&plaintext);
    Ok(Some(format!(
        "{} {} {} {}",
        frame.timestamp,
        frame.container,
        frame.stream,
        sanitize_log_output(message.trim_end())
    )))
}

#[derive(Subcommand)]
pub enum LogKeyCommand {
    /// Generate a tenant-held private key and register only its public key
    Generate(LogKeyGenerateArgs),
    /// List public log keys registered for an app
    List(LogKeyAppArgs),
    /// Select an existing public log key for future deploys
    Select(LogKeySelectArgs),
    /// Revoke a public log key
    Revoke(LogKeySelectArgs),
}

#[derive(Args)]
pub struct LogKeyGenerateArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Stable tenant key id, for example logs-laptop-2026q3
    #[arg(long = "key-id")]
    pub key_id: String,
    /// Optional label stored server-side with the public key
    #[arg(long)]
    pub label: Option<String>,
    /// Where to write the tenant-held private key
    #[arg(long = "private-key-file")]
    pub private_key_file: Option<PathBuf>,
    /// Register the key without selecting it for the app
    #[arg(long = "no-activate")]
    pub no_activate: bool,
}

#[derive(Args)]
pub struct LogKeyAppArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Print machine-readable JSON on stdout instead of the human report
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct LogKeySelectArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Registered log key id
    #[arg(long = "key-id")]
    pub key_id: String,
}

pub async fn log_key(cmd: LogKeyCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        LogKeyCommand::Generate(args) => generate_log_key(args).await,
        LogKeyCommand::List(args) => list_log_keys(args).await,
        LogKeyCommand::Select(args) => select_log_key(args).await,
        LogKeyCommand::Revoke(args) => revoke_log_key(args).await,
    }
}

async fn generate_log_key(args: LogKeyGenerateArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    let (api, paths, _cli_config) = build_api_client()?;
    let generated = generate_log_key_for_app(
        &api,
        &paths,
        &app_name,
        &args.key_id,
        args.label,
        args.private_key_file,
        !args.no_activate,
    )
    .await?;
    println!("Registered log key: {}", generated.key.key_id);
    println!("Public key hash: {}", generated.key.public_key_sha256);
    println!("Private key file: {}", generated.private_key_file.display());
    Ok(())
}

pub(crate) struct GeneratedLogKey {
    pub key: LogEncryptionKey,
    pub private_key_file: PathBuf,
}

pub(crate) async fn generate_log_key_for_app(
    api: &ApiClient,
    paths: &CliPaths,
    app_name: &str,
    key_id: &str,
    label: Option<String>,
    private_key_file: Option<PathBuf>,
    activate_for_app: bool,
) -> Result<GeneratedLogKey, Box<dyn std::error::Error>> {
    paths.ensure_dirs()?;
    let private_key_file =
        private_key_file.unwrap_or_else(|| default_log_private_key_path(paths, app_name, key_id));
    if private_key_file.exists() {
        verify_private_log_key_permissions(&private_key_file)?;
        let private_key = std::fs::read_to_string(&private_key_file).map_err(|err| {
            format!(
                "failed to read existing log private key {}: {err}",
                private_key_file.display()
            )
        })?;
        let keypair = log_keypair_from_private_key(private_key.trim()).map_err(|err| {
            format!(
                "existing log private key {} is invalid: {err}",
                private_key_file.display()
            )
        })?;
        let registered = api
            .list_log_keys(app_name)
            .await?
            .keys
            .into_iter()
            .find(|key| key.key_id == key_id);
        let key = match registered {
            Some(key) => {
                verify_registered_log_key_matches_private(
                    &key,
                    key_id,
                    &keypair,
                    &private_key_file,
                    false,
                )?;
                if activate_for_app && !key.active_for_app {
                    let selected = api.select_log_key(app_name, key_id).await?;
                    verify_registered_log_key_matches_private(
                        &selected,
                        key_id,
                        &keypair,
                        &private_key_file,
                        true,
                    )?;
                    selected
                } else {
                    key
                }
            }
            None => {
                let registered =
                    register_log_keypair(api, app_name, key_id, label, activate_for_app, &keypair)
                        .await?;
                verify_registered_log_key_matches_private(
                    &registered,
                    key_id,
                    &keypair,
                    &private_key_file,
                    activate_for_app,
                )?;
                registered
            }
        };
        return Ok(GeneratedLogKey {
            key,
            private_key_file,
        });
    }

    let keypair = generate_log_keypair()?;
    write_private_log_key(&private_key_file, &keypair.private_key_base64url)?;
    let key =
        register_log_keypair(api, app_name, key_id, label, activate_for_app, &keypair).await?;
    verify_registered_log_key_matches_private(
        &key,
        key_id,
        &keypair,
        &private_key_file,
        activate_for_app,
    )?;
    Ok(GeneratedLogKey {
        key,
        private_key_file,
    })
}

async fn register_log_keypair(
    api: &ApiClient,
    app_name: &str,
    key_id: &str,
    label: Option<String>,
    activate_for_app: bool,
    keypair: &enclava_common::log_encryption::LogEncryptionKeyPair,
) -> Result<LogEncryptionKey, ApiError> {
    api.register_log_key(
        app_name,
        &RegisterLogEncryptionKeyRequest {
            key_id: key_id.to_string(),
            algorithm: LOG_ENCRYPTION_ALGORITHM.to_string(),
            public_key_base64url: keypair.public_key_base64url.clone(),
            label,
            activate_for_app,
        },
    )
    .await
}

fn verify_registered_log_key_matches_private(
    key: &LogEncryptionKey,
    expected_key_id: &str,
    keypair: &enclava_common::log_encryption::LogEncryptionKeyPair,
    private_key_file: &Path,
    require_active_for_app: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if key.key_id != expected_key_id {
        return Err(format!(
            "log-key API returned key `{}` instead of requested key `{expected_key_id}`",
            key.key_id
        )
        .into());
    }
    if key.status != "active" {
        return Err(format!(
            "log key `{expected_key_id}` is not active; choose a new --generate-log-key id"
        )
        .into());
    }
    if key.algorithm != LOG_ENCRYPTION_ALGORITHM
        || key.public_key_base64url != keypair.public_key_base64url
        || key.public_key_sha256 != keypair.public_key_sha256
    {
        return Err(format!(
            "log private key {} does not match API log key `{expected_key_id}`; choose a new key id or restore the matching private key",
            private_key_file.display(),
        )
        .into());
    }
    if require_active_for_app && !key.active_for_app {
        return Err(format!(
            "log-key API did not confirm requested key `{expected_key_id}` as active for the app"
        )
        .into());
    }
    Ok(())
}

fn verify_private_log_key_permissions(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let metadata = std::fs::metadata(path).map_err(|err| {
        format!(
            "failed to inspect existing log private key {}: {err}",
            path.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "existing log private key {} is not a regular file",
            path.display()
        )
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "existing log private key {} has insecure permissions {mode:04o}; restrict it to owner-only access (for example, chmod 600)",
                path.display()
            )
            .into());
        }
    }
    #[cfg(windows)]
    enclava_cli::keys::verify_owner_only_acl(path).map_err(|err| {
        format!(
            "existing log private key {} is readable by other users ({err}); restrict it to owner-only access (icacls <path> /inheritance:r /grant:r <user>:F)",
            path.display()
        )
    })?;
    Ok(())
}

/// Machine-readable log-key listing: one stable shape for both scopes (the
/// human listing mixes app and org views). Every key always present;
/// scope-inapplicable fields are `null`. A unified key entry keeps automation
/// on one parser for both modes.
fn log_key_list_json_payload(
    scope: &str,
    app_name: Option<&str>,
    active_key_id: Option<&str>,
    keys: Vec<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "scope": scope,
        "app_name": app_name,
        "active_key_id": active_key_id,
        "keys": keys,
    })
}

fn app_log_key_json(key: &LogEncryptionKey) -> serde_json::Value {
    serde_json::json!({
        "key_id": key.key_id,
        "algorithm": key.algorithm,
        "public_key_base64url": key.public_key_base64url,
        "public_key_sha256": key.public_key_sha256,
        "label": key.label,
        "status": key.status,
        "created_at": key.created_at,
        "revoked_at": key.revoked_at,
        "active_for_app": key.active_for_app,
        "selected_at": key.selected_at,
        "selected_by_count": serde_json::Value::Null,
    })
}

fn org_log_key_json(key: &OrgLogEncryptionKey) -> serde_json::Value {
    serde_json::json!({
        "key_id": key.key_id,
        "algorithm": key.algorithm,
        "public_key_base64url": key.public_key_base64url,
        "public_key_sha256": key.public_key_sha256,
        "label": key.label,
        "status": key.status,
        "created_at": key.created_at,
        "revoked_at": key.revoked_at,
        "active_for_app": serde_json::Value::Null,
        "selected_at": serde_json::Value::Null,
        "selected_by_count": key.selected_by_count,
    })
}

async fn list_log_keys(args: LogKeyAppArgs) -> Result<(), Box<dyn std::error::Error>> {
    let (api, _paths, _cli_config) = build_api_client()?;
    match resolve_optional_app_name(&args.app)? {
        Some(app_name) => {
            let list = api.list_log_keys(&app_name).await?;
            if args.json {
                let keys = list.keys.iter().map(app_log_key_json).collect();
                let payload = log_key_list_json_payload(
                    "app",
                    Some(&list.app_name),
                    list.active_key_id.as_deref(),
                    keys,
                );
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Ok(());
            }
            println!("App: {}", list.app_name);
            println!(
                "Active key: {}",
                list.active_key_id.as_deref().unwrap_or("-")
            );
            for key in list.keys {
                let active = if key.active_for_app { "active" } else { "-" };
                println!(
                    "{} {} {} {}",
                    key.key_id, key.status, active, key.public_key_sha256
                );
            }
        }
        None => {
            let list = api.list_org_log_keys().await?;
            if args.json {
                let keys = list.keys.iter().map(org_log_key_json).collect();
                let payload = log_key_list_json_payload("org", None, None, keys);
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Ok(());
            }
            for key in list.keys {
                println!(
                    "{} {} selected-by={} {}",
                    key.key_id, key.status, key.selected_by_count, key.public_key_sha256
                );
            }
        }
    }
    Ok(())
}

async fn select_log_key(args: LogKeySelectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    let (api, _paths, _cli_config) = build_api_client()?;
    let key = api.select_log_key(&app_name, &args.key_id).await?;
    println!("Selected log key: {}", key.key_id);
    Ok(())
}

async fn revoke_log_key(args: LogKeySelectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let (api, _paths, _cli_config) = build_api_client()?;
    if let Some(app_name) = resolve_optional_app_name(&args.app)? {
        let key = api.revoke_log_key(&app_name, &args.key_id).await?;
        println!("Revoked log key: {}", key.key_id);
    } else {
        let key = api.revoke_org_log_key(&args.key_id).await?;
        println!("Revoked log key (org): {}", key.key_id);
    }
    Ok(())
}

fn default_log_private_key_path(paths: &CliPaths, app_name: &str, key_id: &str) -> PathBuf {
    let app_component = log_private_key_path_component(app_name);
    let key_component = log_private_key_path_component(key_id);
    paths
        .keys_dir
        .join("logs")
        .join(format!("{app_component}-{key_component}.x25519"))
}

fn log_private_key_path_component(input: &str) -> String {
    let component: String = input
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if component.is_empty() {
        "key".to_string()
    } else {
        component
    }
}

fn write_private_log_key(path: &Path, key: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.open(path)
    }
    .map_err(|err| format!("failed to create log private key {}: {err}", path.display()))?;
    // Owner-only from the very first instant (DACL applied in the CreateFile
    // call), verified before the key material is written.
    #[cfg(windows)]
    let mut file = enclava_cli::keys::create_secret_file(path)
        .map_err(|err| format!("failed to create log private key {}: {err}", path.display()))?;
    use std::io::Write as _;
    writeln!(file, "{key}")?;
    Ok(())
}

fn sanitize_log_output(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    let mut saw_escape = false;
                    for next in chars.by_ref() {
                        if next == '\u{7}' {
                            break;
                        }
                        if saw_escape && next == '\\' {
                            break;
                        }
                        saw_escape = next == '\u{1b}';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        match ch {
            '\n' | '\t' => output.push(ch),
            ch if ch.is_control() => output.push('?'),
            ch => output.push(ch),
        }
    }
    output
}

#[derive(Args)]
pub struct RollbackArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Deployment ID to rollback to (defaults to previous)
    #[arg(long)]
    pub to: Option<String>,
}

pub async fn rollback(args: RollbackArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    let (api, paths, _cli_config) = build_api_client()?;
    // The org whose local deploy record this rollback updates (cap#465),
    // resolved before anything changes on the platform.
    let org_id = resolve_current_user_org(&api).await?.org_id;

    let deployment_id = if let Some(id) = args.to.clone() {
        id
    } else {
        let deployments = api.list_deployments(&app_name).await?;
        if deployments.len() < 2 {
            return Err("no previous deployment to roll back to".into());
        }

        println!("Recent deployments for {app_name}:");
        for (i, d) in deployments.iter().enumerate() {
            let marker = if i == 0 { " (current)" } else { "" };
            println!(
                "  {} | {} | {} | {}{}",
                &d.id[..8],
                d.status,
                d.image_digest.as_deref().unwrap_or("n/a"),
                d.created_at,
                marker,
            );
        }

        // Default to the immediately previous deployment
        let previous = &deployments[1];
        super::interactive::require_prompt(
            "pass --to <deployment-id> to roll back without confirmation",
        )?;
        let confirm = dialoguer::Confirm::new()
            .with_prompt(format!("Roll back to deployment {}?", &previous.id[..8]))
            .default(true)
            .interact()?;

        if !confirm {
            println!("Rollback cancelled.");
            return Ok(());
        }

        previous.id.clone()
    };

    let req = RollbackRequest {
        deployment_id: Some(deployment_id),
    };

    let spinner = ProgressBar::new_spinner();
    spinner.set_style(ProgressStyle::default_spinner().template("{spinner:.green} {msg}")?);
    spinner.set_message(format!("Rolling back {app_name}..."));
    spinner.enable_steady_tick(Duration::from_millis(100));

    let resp = api.rollback(&app_name, &req).await?;

    spinner.finish_with_message(format!("Rolled back to deployment {}", resp.rolled_back_to));
    println!("New deployment: {}", resp.deployment_id);

    // A signed rollback runs the target's original signed descriptor, which
    // is older than the newest deployment this machine recorded for the app,
    // so the unlock high-water (cap#465 gap 3) would refuse the workload the
    // user just rolled back to. The user asked for exactly this, from this
    // machine: drop the mark and keep the org binding. The next deploy that
    // takes over records a new mark. The rollback has already happened, so a
    // local write failure is a warning, not a failed command.
    match crate::commands::deploy_binding::clear_deploy_high_water(&paths, &org_id, &app_name) {
        Ok(true) => println!(
            "Cleared this machine's newest-deployment mark for {app_name} so the rolled-back \
             workload can be unlocked; the next deploy from this machine records it again."
        ),
        Ok(false) => {}
        Err(error) => eprintln!(
            "warning: could not clear this machine's newest-deployment mark for {app_name} \
             ({error}); `enclava unlock` from this machine will refuse the rolled-back \
             workload as older than the recorded deployment until the next deploy"
        ),
    }

    Ok(())
}

// ---- Signer identity (set / rotate) ----

#[derive(Subcommand)]
pub enum SignerCommand {
    /// Set the signer identity for an app that has none yet (initial set).
    /// No email confirmation token is required for the first set.
    Set {
        /// Cosign Fulcio identity subject. Examples:
        /// `https://github.com/<org>/<repo>/.github/workflows/deploy.yml@refs/heads/main`
        /// or an email.
        subject: String,
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Cosign Fulcio issuer URL.
        #[arg(long, default_value = "https://token.actions.githubusercontent.com")]
        issuer: String,
    },
    /// Rotate an existing signer identity. If omitted, the confirmation token
    /// is issued by the platform for this exact rotation request.
    Rotate {
        /// New cosign Fulcio identity subject.
        subject: String,
        /// Short-lived confirmation token issued by the platform.
        #[arg(long = "confirmation-token")]
        confirmation_token: Option<String>,
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Cosign Fulcio issuer URL.
        #[arg(long, default_value = "https://token.actions.githubusercontent.com")]
        issuer: String,
    },
}

pub async fn signer(cmd: SignerCommand) -> Result<(), Box<dyn std::error::Error>> {
    let (api, _paths, _cli_config) = build_api_client()?;
    match cmd {
        SignerCommand::Set {
            subject,
            issuer,
            app,
        } => {
            let app_name = resolve_app_name(&app)?;
            let req = SetSignerRequest {
                subject: subject.clone(),
                issuer: issuer.clone(),
                email_confirmation_token: None,
            };
            let _ = set_signer_explaining(&api, &app_name, &req).await?;
            println!("Signer identity set for {app_name}.");
            println!("  Subject: {subject}");
            println!("  Issuer:  {issuer}");
        }
        SignerCommand::Rotate {
            subject,
            issuer,
            confirmation_token,
            app,
        } => {
            let app_name = resolve_app_name(&app)?;
            let confirmation_token = match confirmation_token {
                Some(token) => token,
                None => {
                    let issued = api
                        .issue_signer_rotation_token(
                            &app_name,
                            &SignerRotationTokenRequest {
                                subject: subject.clone(),
                                issuer: issuer.clone(),
                            },
                        )
                        .await?;
                    println!(
                        "Signer rotation confirmation token issued; expires in {} seconds.",
                        issued.expires_in_seconds
                    );
                    issued.token
                }
            };
            let req = SetSignerRequest {
                subject: subject.clone(),
                issuer: issuer.clone(),
                email_confirmation_token: Some(confirmation_token),
            };
            let _ = set_signer_explaining(&api, &app_name, &req).await?;
            println!("Signer identity rotated for {app_name}.");
            println!("  Subject: {subject}");
            println!("  Issuer:  {issuer}");
        }
    }
    Ok(())
}

#[derive(Args)]
pub struct DestroyArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Skip confirmation prompt
    #[arg(long)]
    pub force: bool,
    /// Finish the destroy even if the confidential workload teardown cannot
    /// complete. The previous owner seed may remain in KBS; recreating this
    /// app name will be refused until it is erased.
    #[arg(long)]
    pub abandon_teardown: bool,
}

pub async fn destroy(args: DestroyArgs) -> Result<(), Box<dyn std::error::Error>> {
    let requested = resolve_app_name(&args.app)?;
    // Template deploy lowercases before it locks and saves. PaaS does the
    // same in `validate_slug` before DELETE, so `Shell` deletes `shell` and
    // returns success. An exact-match API 404s on `Shell` and leaves `shell`.
    // Either way the resume file and the lock are under the slug. Send that
    // slug, and confirm it, so a 404 or a success is about the same app whose
    // file we clear. A name that is not a slug is sent unchanged and only its
    // own key is touched.
    let app_name = template_resume_instance_name(&requested);
    let paths = CliPaths::resolve()?;
    let cli_config = config::load_config(&paths)?;
    let creds = config::load_credentials(&paths)?;
    let api = ApiClient::from_config(&cli_config, &creds);

    if !args.force {
        super::interactive::require_prompt("pass --force to destroy without confirmation")?;
        let confirm = dialoguer::Confirm::new()
            .with_prompt(format!(
                "This will permanently destroy '{app_name}' and all its data. Continue?"
            ))
            .default(false)
            .interact()?;

        if !confirm {
            println!("Destroy cancelled.");
            return Ok(());
        }

        // Double confirmation: type the app name
        let typed_name: String = dialoguer::Input::new()
            .with_prompt(format!("Type '{app_name}' to confirm"))
            .interact_text()?;

        if typed_name != app_name {
            println!("Name did not match. Destroy cancelled.");
            return Ok(());
        }
    }

    let scope =
        crate::commands::template::template_deploy_resume_scope(&api, &creds, &cli_config).await?;
    // Same per-app lock as `template deploy`, held across deletion and resume
    // cleanup. `app_name` is already the slug that deploy locks, and it is the
    // name this delete sends.
    let _deploy_lock =
        enclava_cli::template_deploy_retry::lock_template_deploy(&paths, &scope, &app_name).await?;

    let spinner = ProgressBar::new_spinner();
    spinner.set_style(ProgressStyle::default_spinner().template("{spinner:.red} {msg}")?);
    spinner.set_message(format!("Destroying {app_name}..."));
    spinner.enable_steady_tick(Duration::from_millis(100));

    let result = api
        .delete_app_with_options(&app_name, args.abandon_teardown)
        .await;
    if let Err(ApiError::Api { code, message, .. }) = &result
        && let Some(hint) = destroy_failure_hint(code.as_deref(), message, &app_name)
    {
        spinner.finish_with_message(format!("Destroy of '{app_name}' did not complete."));
        eprintln!("Hint: {hint}");
    }
    // cap#467 follow-up, option B: the receipt the server fix cannot revive
    // is the PRE-fix terminalized one, and a same-key replay of it returns
    // this same receipt forever. The first receipt only records the marker;
    // the same receipt coming back on a later destroy is that replay, and
    // the one remedy that works is a fresh request. The forward path (a
    // post-fix same-key replay re-executes and revives) never lands here,
    // so its message is unchanged.
    if matches!(
        &result,
        Err(ApiError::Api { code, .. })
            if code.as_deref() == Some(APP_DELETE_AUTHORITY_CHANGED_RECEIPT)
    ) {
        match destroy_authority_replay_guidance(
            destroy_authority_receipt_previously_seen(&paths, &scope, &app_name),
            &app_name,
        ) {
            Some(line) => eprintln!("Hint: {line}"),
            None => record_destroy_authority_receipt(&paths, &scope, &app_name),
        }
    }
    // A destroy can outlast a connection: when the response is lost in
    // transit the server still finishes the teardown. Ask the server what
    // happened instead of reporting a failure for an app that is gone.
    let result = match result {
        Err(ApiError::Http(error)) => {
            spinner.set_message(format!(
                "Lost the connection while destroying {app_name}; checking whether it finished..."
            ));
            let outcome = outcome_after_lost_destroy_response(
                || async { api.get_app(&app_name).await.map(|_| ()) },
                DESTROY_LOST_RESPONSE_WINDOW,
                DESTROY_LOST_RESPONSE_INTERVAL,
                DESTROY_LOST_RESPONSE_CHECK_TIMEOUT,
            )
            .await;
            if outcome == LostDestroyOutcome::Gone {
                Ok(None)
            } else {
                spinner.finish_with_message(format!(
                    "Destroy of '{app_name}' was sent, but its outcome is unknown."
                ));
                eprintln!("Hint: {}", lost_destroy_hint(&outcome, &app_name));
                Err(ApiError::Http(error))
            }
        }
        other => other,
    };
    let already_gone = matches!(&result, Err(ApiError::Api { status: 404, .. }));
    // #460, OPS-01 PR-2: keep the 202 body for the queue report below.
    // Every Err path below returns inside its own block, so the clone here
    // is only paid on the success path.
    let queued = result.as_ref().ok().cloned().flatten();
    if let Err(error) = result {
        if !already_gone {
            return Err(error.into());
        }
        // The app is already absent. The unreadable-resume refusal tells the
        // user to destroy and deploy again; a dashboard destroy leaves the
        // local file, so a 404 must still remove it.
        // cap#487: an already-gone app is a confirmed destroy, so the current
        // org's local deploy record for the name is stale exactly like the
        // resume file: remove it, or the record keeps refusing a same-name
        // app of another org (cap#465's org gate) from this machine.
        if let Some(warning) =
            warn_forget_destroyed_app_deploy_binding(&api, &paths, &app_name).await
        {
            spinner.suspend(|| eprintln!("{warning}"));
        }
        // cap#467 follow-up: the marker clears here too -- a recreated app
        // with this name must start from a first-receipt state, not a
        // replay (and the resume-removal failure below must not skip it).
        clear_destroy_authority_receipt(&paths, &scope, &app_name);
        return Err(forget_destroyed_app_template_deploy(&paths, &scope, &app_name)
        .map(|()| {
            format!(
                "{error}. The stored template deploy request for `{app_name}` was removed, so deploying this name again will not replay or refuse on it."
            )
        })
        .unwrap_or_else(|clear_error| {
            format!("{error}; also failed to remove the stored template deploy request: {clear_error}")
        })
        .into());
    }

    // The app (this incarnation) is gone, so a later authority-changed
    // receipt for the name belongs to a newly created app: it starts from a
    // first-receipt state, not a replay. Cleared before the resume-file
    // cleanup so that cleanup's own failure cannot leave a stale marker.
    clear_destroy_authority_receipt(&paths, &scope, &app_name);
    forget_destroyed_app_template_deploy(&paths, &scope, &app_name)
        .map_err(|err| {
            format!(
                "app '{app_name}' was destroyed, but the stored template deploy request could not be removed: {err}. Remove that file before deploying this name again."
            )
        })?;

    // cap#487: the platform confirmed the destroy, so this org's local
    // deploy record for the name is stale: the app it bound is gone, and
    // the record's org check (cap#465) would keep refusing a same-name app
    // of another org from this machine. A failed removal is a warning in
    // the resume-file removal's shape, never a failed command: the destroy
    // is already done on the platform.
    if let Some(warning) = warn_forget_destroyed_app_deploy_binding(&api, &paths, &app_name).await {
        spinner.suspend(|| eprintln!("{warning}"));
    }

    // #460, OPS-01 PR-2: a 202 answer means the destroy is accepted and
    // queued, not done -- the app is removed when the in-flight predecessor
    // settles, bounded by the park grace. The 204 answer (older platforms)
    // stays the silent success it always was.
    if let Some(accepted) = &queued {
        spinner.finish_with_message(format!(
            "Destroy of '{app_name}' queued (operation {}).",
            accepted.operation_id
        ));
    } else {
        spinner.finish_with_message(format!("App '{app_name}' destroyed."));
    }

    if args.abandon_teardown {
        println!("{}", abandon_teardown_success_note(&app_name));
    }

    if let Some(accepted) = queued {
        // The queue message, verbatim from the accepted body, then the
        // operation id the status read keys on.
        println!("{}", destroy_queued_report(&accepted));
    }

    Ok(())
}

/// #460, OPS-01 PR-2: the queue report for a 202-accepted destroy -- the
/// platform's queue message verbatim, then the operation id the status read
/// keys on. Kept as one pure function so the printed contract is pinned by
/// a unit test.
fn destroy_queued_report(accepted: &DestroyAccepted) -> String {
    format!(
        "{}\noperation id: {}",
        accepted.message, accepted.operation_id
    )
}

#[cfg(test)]
#[path = "app/tests/mod.rs"]
pub(crate) mod tests;

/// The one line cap#467's owner ruling (option B) asks for: printed only
/// when the same authority-changed receipt has already come back for a
/// previous destroy of this app (the pre-fix terminalized receipt a
/// same-key replay cannot revive). The first receipt returns `None`, so
/// its message is exactly today's.
fn destroy_authority_replay_guidance(previously_seen: bool, app_name: &str) -> Option<String> {
    previously_seen.then(|| {
        format!(
            "the same authority-changed receipt came back on this retried destroy of `{app_name}`; a same-key replay cannot revive it -- retry with a fresh request key (a new attempt under the app's new authority)"
        )
    })
}

/// cap#467 follow-up (option B): local marker recording that a destroy of
/// this app (scope + name, the same key the template-deploy resume file
/// uses) already returned the authority-changed receipt. Advisory only: a
/// failed write or a missing marker degrades to no guidance line, never to
/// a failed destroy.
fn destroy_authority_receipt_path(paths: &CliPaths, scope: &str, app_name: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update((scope.len() as u64).to_be_bytes());
    hasher.update(scope.as_bytes());
    hasher.update((app_name.len() as u64).to_be_bytes());
    hasher.update(app_name.as_bytes());
    let digest = hex::encode(hasher.finalize());
    paths
        .sessions_dir
        .join(format!("destroy-authority-changed-{}.json", &digest[..32]))
}

fn destroy_authority_receipt_previously_seen(
    paths: &CliPaths,
    scope: &str,
    app_name: &str,
) -> bool {
    destroy_authority_receipt_path(paths, scope, app_name).exists()
}

fn record_destroy_authority_receipt(paths: &CliPaths, scope: &str, app_name: &str) {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0);
    let _ = std::fs::write(
        destroy_authority_receipt_path(paths, scope, app_name),
        serde_json::json!({
            "app": app_name,
            "receipt": APP_DELETE_AUTHORITY_CHANGED_RECEIPT,
            "at": at,
        })
        .to_string(),
    );
}

fn clear_destroy_authority_receipt(paths: &CliPaths, scope: &str, app_name: &str) {
    let _ = std::fs::remove_file(destroy_authority_receipt_path(paths, scope, app_name));
}

/// cap#428 follow-up phase 1: the `enclava status` step projection pins.
/// A sibling module so cap#434's `tests/mod.rs` stays untouched apart from
/// the mechanical `failed_step: None` field on existing literals.
#[cfg(test)]
mod status_step_tests;

/// Slug template deploy locks and PaaS deletes.
///
/// Both fold the instance name to lowercase before they store or delete.
/// Destroy must send, lock, and clear that same slug. Clearing it after a
/// delete of the raw name is wrong: PaaS has already deleted the slug, and
/// an exact-match API has not. A name that is not a slug was never a
/// template-deploy key, so it is left unchanged.
fn template_resume_instance_name(app_name: &str) -> String {
    crate::commands::template::normalize_slug(app_name).unwrap_or_else(|_| app_name.to_string())
}

/// Drop the local template-deploy resume file after the named app is gone.
///
/// The file is keyed by the exact app name sent to the API and by the
/// normalized API base. Leaving it makes the next deploy of that name replay
/// a descriptor signed for the destroyed app, or refuse forever when the file
/// cannot be read. `app destroy` is the recovery those refusals document, so
/// it has to remove the file for the name it actually deleted. The caller
/// holds the template-deploy lock for this name; clearing without that lock
/// races a deploy that is about to save or stamp the file.
fn forget_destroyed_app_template_deploy(
    paths: &CliPaths,
    scope: &str,
    app_name: &str,
) -> Result<(), String> {
    enclava_cli::template_deploy_retry::clear_template_deploy_attempt(
        paths,
        scope,
        &template_resume_instance_name(app_name),
    )
}

/// cap#487: remove the current org's local deploy-binding record for an app
/// the platform just confirmed destroyed (the success and already-gone arms
/// of `destroy`; a platform-refused destroy never reaches this). The record
/// lives at `<state>/<org-id>/apps/<app>.json` next to the org's keyring
/// trust state (deploy_binding.rs); a stale one is what #487 filed: the
/// record's org check keeps refusing a same-name app of another org from
/// this machine after the app it bound is gone. The file is REMOVED — no
/// tombstone, no format change (BINDING_VERSION untouched): a later deploy
/// of the same name records it fresh. The path rule mirrors the deploy-time
/// write's (deploy_binding.rs): a name that cannot be a record file name
/// cannot have a record, so removing it is a no-op.
fn forget_destroyed_app_deploy_binding(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
) -> Result<(), String> {
    if app_name.is_empty()
        || app_name.contains('/')
        || app_name.contains('\\')
        || app_name.contains("..")
    {
        return Ok(());
    }
    let path = paths
        .root
        .join("state")
        .join(org_id.to_string())
        .join("apps")
        .join(format!("{app_name}.json"));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        // No record under this org: already the goal state.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "could not remove the app deploy record {}: {error}",
            path.display()
        )),
    }
}

/// The cap#487 half of a confirmed destroy: resolve the current org
/// (`/users/me`, the same resolution `rollback` uses for its local record
/// update) and drop its deploy record for the destroyed name. Returns the
/// warning to print when the record could not be removed — in the
/// resume-file removal's shape — because the platform destroy already
/// succeeded and must not be reported as a failed command.
async fn warn_forget_destroyed_app_deploy_binding(
    api: &ApiClient,
    paths: &CliPaths,
    app_name: &str,
) -> Option<String> {
    let org_id = match resolve_current_user_org(api).await {
        Ok(active) => active.org_id,
        Err(error) => {
            return Some(format!(
                "app '{app_name}' was destroyed, but the local deploy record for this \
                 organization could not be removed: the current organization could not \
                 be resolved ({error}). Until the record at \
                 ~/.enclava/state/<org-id>/apps/{app_name}.json is removed by hand, \
                 unlocking a same-name app of another organization from this machine \
                 will keep being refused"
            ));
        }
    };
    forget_destroyed_app_deploy_binding(paths, &org_id, app_name)
        .err()
        .map(|error| {
            format!(
                "app '{app_name}' was destroyed, but the local deploy record for this \
                 organization could not be removed: {error}. Until it is removed, \
                 unlocking a same-name app of another organization from this machine \
                 will keep being refused"
            )
        })
}

/// What to tell the user when a lost destroy response could not be resolved.
fn lost_destroy_hint(outcome: &LostDestroyOutcome, app_name: &str) -> String {
    match outcome {
        LostDestroyOutcome::StillPresent => format!(
            "the connection dropped before the server answered, and '{app_name}' still existed after 5 minutes of checking. The teardown may still be running: check `enclava status --app {app_name}`, and run `enclava destroy --app {app_name}` again if the app is still there."
        ),
        _ => format!(
            "the connection dropped before the server answered, and the CLI could not confirm whether '{app_name}' still exists. Check `enclava status --app {app_name}`; if the app is still there, run `enclava destroy --app {app_name}` again."
        ),
    }
}

/// How long destroy keeps asking whether the app is gone after the delete
/// response was lost: a check every 5 seconds for 5 minutes in total, the time
/// the hosted route allows a delete to run. Each check is cut off after 15
/// seconds, and the 5 minutes include the time the checks themselves take.
const DESTROY_LOST_RESPONSE_WINDOW: Duration = Duration::from_secs(300);
const DESTROY_LOST_RESPONSE_INTERVAL: Duration = Duration::from_secs(5);
const DESTROY_LOST_RESPONSE_CHECK_TIMEOUT: Duration = Duration::from_secs(15);

/// What the server says about an app whose destroy response never arrived.
#[derive(Debug, PartialEq, Eq)]
enum LostDestroyOutcome {
    /// The server answered "no such app" (404).
    Gone,
    /// The final check got an answer, and it still showed the app.
    StillPresent,
    /// The final check produced no answer, or the credential cannot read the app.
    Unverified,
}

/// After a destroy whose response never arrived, ask the server whether the
/// app is gone. Only a 404 counts as gone. A lookup the credential is not
/// allowed to make (a delete-only key, an expired session) ends the checks at
/// once, since repeating it cannot answer the question.
async fn outcome_after_lost_destroy_response<F, Fut>(
    mut lookup: F,
    window: Duration,
    interval: Duration,
    check_timeout: Duration,
) -> LostDestroyOutcome
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), ApiError>>,
{
    let deadline = tokio::time::Instant::now() + window;
    let mut outcome;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(check_timeout.min(remaining), lookup()).await {
            Ok(Ok(())) => outcome = LostDestroyOutcome::StillPresent,
            Ok(Err(ApiError::Api { status: 404, .. })) => return LostDestroyOutcome::Gone,
            Ok(Err(ApiError::NotAuthenticated))
            | Ok(Err(ApiError::Api {
                status: 401 | 403, ..
            })) => return LostDestroyOutcome::Unverified,
            // A failed or timed-out check says nothing about the app now.
            Ok(Err(_)) | Err(_) => outcome = LostDestroyOutcome::Unverified,
        }
        if tokio::time::Instant::now() + interval >= deadline {
            return outcome;
        }
        tokio::time::sleep(interval).await;
    }
}

/// Operator guidance for a failed destroy, keyed on the stable API code (or
/// the in-band cause text hosted deferrals carry). Pure so the prose mapping
/// stays pinned by unit tests before other surfaces match on it.
/// cap#467 follow-up (owner's option B, 2026-12-01): the destroy
/// pre-flight's authority-changed receipt sentence, carried verbatim as the
/// CLI's error code (compose_api_error falls back to the body's `error`
/// string when no code field exists, and the hosted relay's sanitizer
/// admits this exact sentence). Mirrors cap's
/// `APP_DELETE_AUTHORITY_CHANGED_MESSAGE` without importing it: the CLI
/// matches server sentences as strings elsewhere too
/// ("app mutation already in progress").
const APP_DELETE_AUTHORITY_CHANGED_RECEIPT: &str = "app resource authority changed; retry deletion";

fn destroy_failure_hint(code: Option<&str>, message: &str, app_name: &str) -> Option<String> {
    // Teardown failures either restore the app to its pre-delete state (the
    // delete is atomic) or leave it marked deleting when restoring would
    // misrepresent an app whose live operation was superseded; the error
    // body's `reason` tells the two apart (older servers without it get the
    // neutral wording). Without this hint the raw API code is the only
    // signal an operator gets. A hosted delete surfaces the locked teardown
    // only as the deferral cause on a generic in-progress error, so the
    // message carries it too.
    let teardown_cause = code == Some("app_delete_teardown_locked")
        || message.contains("app_delete_teardown_locked");
    if teardown_cause {
        return Some(format!(
            "the confidential workload is locked and the app remains intact; unlock it with its storage password (`enclava unlock --app {app_name}`), then retry destroy. If the unlock cannot reach the workload at all (the TEE endpoint never came up, e.g. every attempt fails the TEE TLS handshake -- not a transient network error), retrying will not help: contact the operator, or as a last resort `destroy --abandon-teardown` (it leaves the previous owner seed in KBS, which blocks recreating this app name until an operator cleans it up)"
        ));
    }
    // cap#477 follow-up: the vanished-workload corner. A teardown-required
    // app whose namespace is already gone can never reach its teardown
    // endpoint. cap#477's vanished-namespace admission has landed: the
    // live-pod probe admits a vanished namespace (its namespaced LIST 404
    // reads as the absent-pod case, kbs.rs observe_owned_ordinal_pod), so
    // this refusal no longer surfaces as the probe's unreadable-cluster
    // code (app_delete_teardown_live_pod_unavailable) — it surfaces at the
    // teardown POST itself (app_delete_teardown_unavailable, the transport
    // failure after admission), and the note lives on that arm only.
    // Retry never converges: the workload is not coming back. The
    // supported recovery is the abandon override, which records a KBS
    // owner-seed waiver.
    let vanished_workload_note = "If the app's workload (its namespace) has already been deleted, the teardown endpoint cannot be reached and retrying will not succeed; the supported recovery is `destroy --abandon-teardown`, which records a KBS owner-seed waiver (see DEPLOYMENT.md).";
    // Teardown-live-pod disposition (#375): the authorization site's
    // refusals carry the reason marker (apps.rs:2464-2475), the first
    // site's and older servers' do not, so the suffix is empty there.
    let live_pod_disposition = if message.contains("(app_restored)") {
        " (the app was restored to its previous state)"
    } else if message.contains("(app_kept_deleting)") {
        " (the app remains in the deleting state; the destroy stays retryable)"
    } else {
        ""
    };
    match code {
        Some("app_delete_teardown_unavailable") => {
            let base = if message.contains("(app_restored)") {
                "the confidential workload teardown did not complete and the app was restored to its previous state -- retry destroy when the workload becomes reachable, or contact the operator if it keeps failing".to_string()
            } else if message.contains("(app_kept_deleting)") {
                "the confidential workload teardown did not complete and the app remains in the deleting state -- it stays wired and the destroy is retryable once the workload becomes reachable, or use `destroy --abandon-teardown` once recovery is ruled out".to_string()
            } else {
                "the confidential workload teardown did not complete -- retry destroy when the workload becomes reachable, or contact the operator if it keeps failing".to_string()
            };
            Some(format!("{base} {vanished_workload_note}"))
        }
        // Teardown-live-pod refusals (#375): the first probe site (the pin
        // observation) answers with `{"error": <code>}` only, but the
        // authorization site's refusals carry a `reason` marker
        // (app_restored / app_kept_deleting, apps.rs:2464-2475) that
        // compose_api_error folds into `message` -- so the disposition
        // suffix is appended when the server sent it and the prose stays
        // neutral when it did not. All three refusals happen before any
        // teardown act, at one of the two probe sites the delete route
        // guards with `!abandon_teardown`, so the retry is always safe and
        // the abandon override genuinely skips the refusing probe
        // (verified: the pin probe at apps.rs:1914 and the authorization
        // probe at :2377 are both behind that guard). The override names
        // the app so a bare `destroy --abandon-teardown` cannot silently
        // pick a different app from the local configuration.
        Some("app_delete_teardown_live_pod_unavailable") => Some(format!(
            "the live-pod probe could not read the cluster, so the destroy was refused before any teardown -- retry destroy once the cluster API answers, or contact the operator if it keeps failing (the cause class is on the cap-api log, not on the wire){live_pod_disposition}; as a last resort `enclava destroy --app {app_name} --abandon-teardown` skips this probe"
        )),
        Some("app_delete_teardown_live_pod_unnamed") => Some(format!(
            "a pod holds the app's ordinal-0 name but its deployment identity cannot be proved, so the teardown refused to guess -- retry destroy once the publication settles, or contact the operator{live_pod_disposition}; as a last resort `enclava destroy --app {app_name} --abandon-teardown` skips this probe"
        )),
        // The uncovered refusal also fires when the pod changed AFTER the
        // last publication (kbs.rs: publication proves the StatefulSet
        // write, not that the rollout settled -- the retry records the new
        // pin before the next one), so the guidance must not assume a
        // pending publication: a retry is the fix in both shapes.
        Some("app_delete_teardown_live_pod_uncovered") => Some(format!(
            "the live pod's artifact is not in the published teardown unit, so the destroy was refused -- retry destroy (it re-observes the live pod and records the new pin before the next publication), or contact the operator{live_pod_disposition}; as a last resort `enclava destroy --app {app_name} --abandon-teardown` skips this probe"
        )),
        // Lane etiquette (#83/#194): the 409 answers either carry the
        // server's lease hints in `message` (held by / retry after) or
        // come from an older server without them -- the prose stays
        // neutral so both read correctly.
        Some("app mutation already in progress") => Some(
            "another operation holds this app's mutation lane (a deploy or an earlier delete); it retries automatically once free -- retry destroy shortly".to_string(),
        ),
        Some("idempotency_request_in_progress") => Some(
            "a previous destroy attempt is still settling its idempotency lease; retry destroy with the same command shortly".to_string(),
        ),
        _ => None,
    }
}

/// `signer set` and `signer rotate` share the PATCH; a deferred-409 that
/// survives the client's same-key retries means one of two server cases,
/// told apart only by the in-band `cause` the deferral body carries (the
/// same convention `destroy_failure_hint` matches on):
/// `signer_rotation_publication_pending` (or a cause-less deferral from an
/// older server) - the identity change is COMMITTED and only its KBS key
/// publication is settling; `kbs_publication_not_configured` - the request
/// was rejected by preflight and NOTHING was committed. Explain which on
/// stderr before the error propagates (the command still exits non-zero),
/// the same pattern as `destroy_failure_hint`: without it the raw API code
/// is the only signal an operator gets.
async fn set_signer_explaining(
    api: &ApiClient,
    app_name: &str,
    req: &SetSignerRequest,
) -> Result<serde_json::Value, ApiError> {
    match api.set_signer(app_name, req).await {
        Ok(value) => Ok(value),
        Err(error) if is_deferred_idempotency_in_progress(&error) => {
            eprintln!(
                "Hint: {}",
                signer_deferred_hint_for(deferred_cause_of(&error))
            );
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// The in-band `cause` a deferred signer 409 carries, if any (the composed
/// message renders it as "(cause: <cause>)").
fn deferred_cause_of(error: &ApiError) -> Option<&str> {
    let ApiError::Api { message, .. } = error else {
        return None;
    };
    message
        .split("(cause: ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
}

fn signer_deferred_hint_for(cause: Option<&str>) -> String {
    match cause {
        // Preflight rejection: CAP released the idempotency lease as
        // known-not-applied -- the original signer stands and no token was
        // consumed. Saying "COMMITTED" here would be a lie.
        Some("kbs_publication_not_configured") =>
            "the signer identity change was NOT applied: KBS key publication is not configured for this app, so CAP rejected the request before committing; configure KBS publication, then re-run (the app still has its previous signer and no confirmation token was consumed)".to_string(),
        // The publication checkpoint case (and a cause-less deferral from
        // an older server): committed, only publication settling.
        _ => signer_deferred_hint(),
    }
}

/// Pure so the exact wording stays pinned by unit tests before other
/// surfaces match on it.
fn signer_deferred_hint() -> String {
    "the signer rotation IS COMMITTED and the new signer is authoritative (in signed-policy mode it takes effect at the next deploy, which must be signed by it); the KBS policy publication is pending and completes on the next deploy or the next CAP restart (the startup KBS reconciliation clears the fence) - no action is needed for publication; running `signer rotate` again starts a NEW rotation (fresh confirmation token) and replaces the current signer, it does not only retry publication".to_string()
}

// ---- TEE chip pin (cap#379) ----

#[derive(Subcommand)]
pub enum TeeChipPinCommand {
    /// Clear the app's pinned TEE chip so the next attested unlock-mode
    /// transition re-pins it (owner authorization of a node/chip change).
    Clear {
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
    },
}

/// Thin wrapper over DELETE /apps/{name}/tee-chip-pin: the owner authorizes
/// the NEXT attested transition to re-pin; the owner never sources a
/// chip_id.
pub async fn tee_chip_pin(cmd: TeeChipPinCommand) -> Result<(), Box<dyn std::error::Error>> {
    let (api, _paths, _cli_config) = build_api_client()?;
    match cmd {
        TeeChipPinCommand::Clear { app } => {
            let app_name = resolve_app_name(&app)?;
            api.clear_tee_chip_pin(&app_name).await?;
            println!(
                "TEE chip pin cleared for {app_name}: the next attested unlock-mode \
                 transition re-pins the reporting chip."
            );
            Ok(())
        }
    }
}
