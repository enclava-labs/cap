use std::{
    collections::HashMap,
    fs,
    io::Write as _,
    path::PathBuf,
    time::{Duration, Instant},
};

use base64::Engine as _;
use clap::{Args, Subcommand};
use ed25519_dalek::SigningKey;
use indicatif::{ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};

#[cfg(test)]
use enclava_cli::api_types::DeploymentEntry;
use enclava_cli::{
    api_client::{ApiClient, ApiError, hosted_mutation_idempotency_key, read_bounded_body},
    api_types::{
        AppResponse, ConfigTokenResponse, CreateAppRequest, CreateTemplateInstanceRequest,
        HostedTemplate, HostedTemplateConfigKey, ServiceSpec, SshCommandResponse,
        TemplateInstanceResponse,
    },
    app_config::{AppConfig, AppSection, ResourcesSection, StorageSection, UnlockSection},
    config::{self, CliPaths},
    keys,
    tee_client::{TeeClient, TeeError, parse_terminal_bootstrap_error},
};
use enclava_engine::types::WorkloadSecurityProfile;

use crate::commands::app::{
    BootstrapEndpointStatusDecision, DeploymentHistoryProbe, DeploymentWait,
    SignedDeployBlobParams, StoragePasswordInput, SuccessGate, bootstrap_endpoint_status_decision,
    bounded_request, bounded_wait_attempt, build_signed_deploy_blobs, claim_initial_ownership,
    deploy_preflight_needs_claim, deployment_bound_tee_status,
    deployment_bound_terminal_bootstrap_error,
    deployment_bound_terminal_bootstrap_error_on_channel, ensure_manual_deploy_keyring,
    fail_if_template_deployment_failed, fetch_verified_platform_release, generate_log_key_for_app,
    parse_config_inputs, reconcile_rollout_with_deployment_history,
    reconcile_success_with_deployment_history, report_swallowed_probe_error,
    resolve_current_user_org, tee_supplemental_fields_are_consistent,
    tee_terminal_diagnostic_probe_due, tee_unlock_state, terminal_bootstrap_failure_message,
    terminal_diagnostic_budget, terminal_diagnostic_probe_with_budget,
};
use crate::commands::config::CONFIG_APPLICATION_NOTE;
use crate::commands::ownership::{MnemonicCapture, mnemonic_capture_from_flags};
use crate::commands::{counted_progress, format_duration, timed_progress};

const DEBIAN_SSH_NGROK_TEMPLATE: &str = "debian-ssh-ngrok";
const DEBIAN_SSH_FRP_TEMPLATE: &str = "debian-ssh-frp";
const DEFAULT_DEBIAN_SSH_TEMPLATE: &str = DEBIAN_SSH_FRP_TEMPLATE;
const FRP_RELAY_HOST: &str = "relay.enclava.me";
const DEFAULT_TEMPLATE_DEPLOY_TIMEOUT_SECONDS: u64 = 1800;
const DEFAULT_SSH_TIMEOUT_SECONDS: u64 = 600;
const TEMPLATE_CONFIG_DELIVERY_ATTEMPTS: usize = 121;
const TEMPLATE_CONFIG_DELIVERY_RETRY_SECONDS: u64 = 2;
/// Terminal marker when the owner-wait deadline cuts an in-flight request.
/// Typed (not string-boxed) so the undelivered-config report can classify
/// it as owner-blocked — the exact scenario the unlock recovery targets —
/// without pattern-matching message text.
const OWNER_WAIT_DEADLINE_EXCEEDED_MESSAGE: &str =
    "owner-wait deadline reached with the TEE request still in flight";

#[derive(Debug)]
struct OwnerWaitDeadlineExceeded;

impl std::fmt::Display for OwnerWaitDeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(OWNER_WAIT_DEADLINE_EXCEEDED_MESSAGE)
    }
}

impl std::error::Error for OwnerWaitDeadlineExceeded {}

/// Terminal message when the delivery deadline passes while `enclava-init`
/// is still preparing the encrypted volumes. Distinct from
/// `OwnerWaitDeadlineExceeded`: the app is unlocked, so unlocking it again
/// is not the recovery.
const INIT_NOT_READY_DEADLINE_MESSAGE: &str = "the TEE was still preparing its encrypted storage (init_not_ready) when the config delivery deadline passed";
/// How long a password-mode TEE must keep reporting `423 locked` before the
/// delivery treats it as an owner-blocked relock (unlock guidance + extended
/// wait) instead of rollout noise. Must exceed the claim/unlock window of a
/// first deploy.
const TEMPLATE_CONFIG_LOCKED_GUIDANCE_DELAY: Duration = Duration::from_secs(30);
const MAX_SSH_COMMAND_BYTES: usize = 256;

#[derive(Subcommand)]
pub enum TemplateCommand {
    /// List hosted templates available to the active organization
    List(TemplateListArgs),
    /// Deploy a hosted template instance
    Deploy(Box<TemplateDeployArgs>),
    /// Fetch and validate the PaaS-rendered stable SSH endpoint command for a hosted Debian SSH app
    SshCommand(TemplateSshCommandArgs),
}

#[derive(Args)]
pub struct TemplateDeployArgs {
    /// Template slug to deploy
    #[arg(default_value = DEFAULT_DEBIAN_SSH_TEMPLATE)]
    pub template: String,
    /// Instance/app name to create
    #[arg(long)]
    pub name: String,
    /// SSH public key line to authorize. Can be passed more than once.
    #[arg(long = "ssh-public-key", value_name = "PUBLIC_KEY")]
    pub ssh_public_keys: Vec<String>,
    /// File containing one or more SSH public keys.
    #[arg(long = "ssh-public-key-file", value_name = "PATH")]
    pub ssh_public_key_files: Vec<PathBuf>,
    /// Customer config entry to deliver to the TEE config channel (KEY=VALUE),
    /// same as `deploy --set`.
    #[arg(long = "set", value_name = "KEY=VALUE")]
    pub set: Vec<String>,
    /// Customer config entry whose value is read from a file (KEY=PATH), same
    /// as `deploy --set-file`. Use for secrets; values never belong on argv.
    #[arg(long = "set-file", value_name = "KEY=PATH")]
    pub set_file: Vec<String>,
    /// Existing reserved stable SSH endpoint to import instead of letting PaaS reserve one.
    #[arg(
        long = "stable-ssh-endpoint",
        visible_alias = "ngrok-tcp-url",
        value_name = "HOST:PORT"
    )]
    pub ngrok_tcp_url: Option<String>,
    /// Do not wait for stable SSH endpoint command readiness after config delivery.
    #[arg(long)]
    pub no_wait: bool,
    /// Seconds to wait for each TEE boot, platform config (including the password-mode
    /// config-delivery owner wait when a redeploy relocks the TEE), and stable SSH readiness phase.
    #[arg(long, default_value_t = DEFAULT_TEMPLATE_DEPLOY_TIMEOUT_SECONDS)]
    pub ssh_timeout_seconds: u64,
    /// File containing the initial storage password for non-interactive password-mode template deploys.
    #[arg(long = "storage-password-file", value_name = "PATH")]
    pub storage_password_file: Option<PathBuf>,
    /// Select an existing organization log-encryption key before the first deployment.
    #[arg(
        long = "log-key",
        value_name = "KEY_ID",
        conflicts_with = "generate_log_key"
    )]
    pub log_key: Option<String>,
    /// Generate, register, and select a tenant-held log-encryption key before the first deployment.
    #[arg(long = "generate-log-key", value_name = "KEY_ID")]
    pub generate_log_key: Option<String>,
    /// Where to write the generated tenant-held log private key.
    #[arg(
        long = "log-private-key-file",
        value_name = "PATH",
        requires = "generate_log_key"
    )]
    pub log_private_key_file: Option<PathBuf>,
    /// Print machine-readable JSON with deployment, stable SSH endpoint, and stable SSH endpoint command details.
    #[arg(long)]
    pub json: bool,
    /// Emit deployment phase timing JSONL on stderr (SSH command readiness, not login).
    /// Best-effort: process signals (including Ctrl-C) may omit terminal records.
    #[arg(long)]
    pub timings: bool,
    /// Persist the recovery mnemonic to the protected local keystore so `enclava key backup` can back it up (default).
    #[arg(long, conflicts_with = "no_store_mnemonic")]
    pub store_mnemonic: bool,
    /// Unsupported for password-mode template deploys (which auto-claim): rejected before the instance is created.
    #[arg(long, conflicts_with = "store_mnemonic")]
    pub no_store_mnemonic: bool,
}

#[derive(Args)]
pub struct TemplateSshCommandArgs {
    /// Instance/app name to inspect
    #[arg(long)]
    pub name: String,
    /// Reserved stable SSH endpoint expected for this app.
    #[arg(
        long = "stable-ssh-endpoint",
        visible_alias = "ngrok-tcp-url",
        value_name = "HOST:PORT"
    )]
    pub ngrok_tcp_url: Option<String>,
    /// Wait until PaaS reports the stable SSH endpoint command as ready.
    #[arg(long)]
    pub wait: bool,
    /// Seconds to wait for the stable SSH endpoint command when --wait is set.
    #[arg(long, default_value_t = DEFAULT_SSH_TIMEOUT_SECONDS)]
    pub ssh_timeout_seconds: u64,
    /// Print machine-readable JSON including the stable SSH endpoint command and parsed stable SSH endpoint.
    #[arg(long)]
    pub json: bool,
}

struct TemplateApiContext {
    api: ApiClient,
    paths: CliPaths,
    cli_config: config::CliConfig,
    creds: config::Credentials,
}

fn build_api_context() -> Result<TemplateApiContext, Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let cli_config = config::load_config(&paths)?;
    let creds = config::load_credentials(&paths)?;
    let api = ApiClient::from_config(&cli_config, &creds);
    Ok(TemplateApiContext {
        api,
        paths,
        cli_config,
        creds,
    })
}

fn build_api_client() -> Result<ApiClient, Box<dyn std::error::Error>> {
    Ok(build_api_context()?.api)
}

pub async fn run(cmd: TemplateCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        TemplateCommand::List(args) => list(args).await,
        TemplateCommand::Deploy(args) => deploy(*args).await,
        TemplateCommand::SshCommand(args) => ssh_command(args).await,
    }
}

#[derive(Args)]
pub struct TemplateListArgs {
    /// Print machine-readable JSON on stdout instead of the human report
    #[arg(long)]
    pub json: bool,
}

async fn list(args: TemplateListArgs) -> Result<(), Box<dyn std::error::Error>> {
    let api = build_api_client()?;
    let templates = api.list_templates().await?;
    if args.json {
        // Stable shape: the template DTOs as-is under `templates` (the raw
        // contract — the human summaries derive from it); `[]` means none.
        let payload = serde_json::json!({
            "templates": serde_json::to_value(&templates)?,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }
    if templates.is_empty() {
        println!("No hosted templates are available.");
        return Ok(());
    }

    println!("Hosted templates:");
    for template in templates {
        println!("  {} ({})", template.slug, template.version);
        println!("    {}", template.description);
        if !template.features.is_empty() {
            println!("    Features: {}", template.features.join(", "));
        }
        if let Some(summary) = template_required_inputs(&template) {
            println!("    Required inputs: {summary}");
        }
        if let Some(summary) = template_optional_inputs(&template) {
            println!("    Optional inputs: {summary}");
        }
        if let Some(summary) = template_paas_managed_config_summary(&template) {
            println!("    PaaS-managed config: {summary}");
        }
        if let Some(hint) = stable_ssh_endpoint_hint(&template) {
            println!("    Stable SSH endpoint: {hint}");
        }
        if let Some(path) = template.persistence_path {
            println!("    Persistent path: {path}");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum DeployPhase {
    Total,
    DeployRequest,
    BootstrapWait,
    BootstrapEndpointAcquisition,
    BootstrapAttestation,
    BootstrapChallenge,
    BootstrapStateFallback,
    BootstrapPollSleep,
    Ownership,
    ManagedConfigEnqueue,
    ManagedConfigWait,
    CustomerConfigAttestation,
    CustomerConfigWrite,
    SshCommandReadiness,
}

struct DeployTimings<F: Fn(&[u8]) -> std::io::Result<()>> {
    enabled: bool,
    run_id: uuid::Uuid,
    sink: F,
}

impl<F: Fn(&[u8]) -> std::io::Result<()>> DeployTimings<F> {
    fn new(enabled: bool, sink: F) -> Self {
        Self {
            enabled,
            run_id: uuid::Uuid::new_v4(),
            sink,
        }
    }

    async fn run<T, E>(
        &self,
        phase: DeployPhase,
        work: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let mut timer = DeployTimer {
            timings: self,
            phase,
            start: Instant::now(),
            outcome: "cancelled",
        };
        let result = work.await;
        timer.outcome = if result.is_ok() { "success" } else { "error" };
        result
    }

    async fn ssh_command<T, E>(
        &self,
        no_wait: bool,
        work: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<Option<T>, E> {
        if no_wait {
            Ok(None)
        } else {
            self.run(DeployPhase::SshCommandReadiness, work)
                .await
                .map(Some)
        }
    }
}

struct DeployTimer<'a, F: Fn(&[u8]) -> std::io::Result<()>> {
    timings: &'a DeployTimings<F>,
    phase: DeployPhase,
    start: Instant,
    outcome: &'static str,
}

impl<F: Fn(&[u8]) -> std::io::Result<()>> Drop for DeployTimer<'_, F> {
    fn drop(&mut self) {
        if !self.timings.enabled {
            return;
        }
        // Fixed phase categories deliberately exclude error messages and deployment data.
        // Total encloses all phases; bootstrap_wait also encloses repeated per-poll
        // subphases. Nested durations must not be summed with their parent.
        // Cancellation here means a dropped future, not process termination:
        // preserve the CLI's existing SIGINT/SIGTERM behavior (no unwinding).
        let category = match self.outcome {
            "error" => serde_json::json!(self.phase),
            "cancelled" => serde_json::json!("cancelled"),
            _ => serde_json::Value::Null,
        };
        let record = serde_json::json!({
            "event": "template_deploy_timing",
            "run_id": self.timings.run_id,
            "phase": self.phase,
            "elapsed_ms": self.start.elapsed().as_secs_f64() * 1000.0,
            "outcome": self.outcome,
            "error_category": category,
        });
        if let Ok(mut line) = serde_json::to_vec(&record) {
            line.push(b'\n');
            let _ = (self.timings.sink)(&line);
        }
    }
}

async fn deploy(args: TemplateDeployArgs) -> Result<(), Box<dyn std::error::Error>> {
    deploy_to_timing_sink(args, |line| std::io::stderr().lock().write_all(line)).await
}

async fn deploy_to_timing_sink(
    args: TemplateDeployArgs,
    sink: impl Fn(&[u8]) -> std::io::Result<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let timings = DeployTimings::new(args.timings, sink);
    timings
        .run(DeployPhase::Total, deploy_with_timings(args, &timings))
        .await
}

async fn deploy_with_timings(
    args: TemplateDeployArgs,
    timings: &DeployTimings<impl Fn(&[u8]) -> std::io::Result<()>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let deploy_started = Instant::now();
    let instance_name = normalize_slug(&args.name)?;
    let explicit_stable_endpoint = args
        .ngrok_tcp_url
        .as_deref()
        .map(normalize_stable_ssh_endpoint)
        .transpose()?;
    if args.template == DEBIAN_SSH_FRP_TEMPLATE && explicit_stable_endpoint.is_some() {
        return Err(
            "--stable-ssh-endpoint is not supported for debian-ssh-frp; PaaS allocates the FRP relay port"
                .into(),
        );
    }

    // cap#410 C4 (review 4729741722): parse the --set/--set-file inputs
    // BEFORE any network call, so a reserved config key is refused with
    // its message instead of a credential or catalog error masking it.
    let set_pairs = parse_config_inputs(&args.set, &args.set_file)?;
    let ctx = build_api_context()?;
    let api = &ctx.api;
    let templates = api.list_templates().await?;
    // A removed catalog entry, or one that no longer exposes SSH-key metadata,
    // must not abort before the resume file is selected. An already accepted
    // deployment can finish from the signed request. A fresh sign still
    // requires the live entry, after selection.
    let catalog = templates
        .iter()
        .find(|template| template.slug == args.template)
        .cloned();

    let ssh_key_metadata = catalog
        .as_ref()
        .and_then(|template| template_key(template, DEBIAN_SSH_CONFIG_KEY));
    // A catalog entry that declares no SSH key deploys without keys; a
    // missing entry (removed template, replay) keeps the historical
    // SSH-centric behavior so removed SSH templates still deploy and replay.
    let takes_ssh_keys = ssh_key_metadata.is_some() || catalog.is_none();
    let has_ssh_input = !args.ssh_public_keys.is_empty() || !args.ssh_public_key_files.is_empty();
    let public_keys = if takes_ssh_keys || has_ssh_input {
        read_ssh_public_keys(&args.ssh_public_keys, &args.ssh_public_key_files)?
    } else {
        String::new()
    };
    if takes_ssh_keys || has_ssh_input {
        validate_ssh_public_keys(&public_keys, ssh_key_metadata)?;
    }
    reject_inline_secret_config_keys(catalog.as_ref(), &args.set)?;
    let customer_config_pairs =
        template_customer_config_pairs(catalog.as_ref(), &public_keys, &set_pairs)?;
    if explicit_stable_endpoint.is_some() && !takes_ssh_keys {
        return Err("--stable-ssh-endpoint is only supported for SSH endpoint templates".into());
    }
    let storage_password =
        StoragePasswordInput::from_file_option(args.storage_password_file.as_ref())?;
    let capture = mnemonic_capture_from_flags(args.no_store_mnemonic);
    // Authenticate platform authority before keyring registration or app creation.
    fetch_verified_platform_release(api, &ctx.paths).await?;
    let scope = template_deploy_resume_scope(api, &ctx.creds, &ctx.cli_config).await?;
    // Hold this until the command returns, including completion. Dropping it
    // after the POST lets a second invocation save a new attempt that this
    // command would then stamp completed.
    let _deploy_lock = enclava_cli::template_deploy_retry::lock_template_deploy(
        &ctx.paths,
        &scope,
        &instance_name,
    )
    .await?;
    let loaded = enclava_cli::template_deploy_retry::load_template_deploy_attempt(
        &ctx.paths,
        &scope,
        &instance_name,
    );
    let pb = if args.json || args.timings {
        ProgressBar::hidden()
    } else {
        ProgressBar::new(5)
    };
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{bar:30.cyan/blue}] {msg}")?
            .progress_chars("=> "),
    );
    // Polls redraw this bar with real state. A steady ticker would race the
    // password and one-time recovery-mnemonic terminal prompts.
    pb.set_message("Preparing template app...");

    // Select before any catalog password work. Deriving a bootstrap key
    // registers a keyring, requires a recovery seed, and overwrites the local
    // key. An in-flight auto deploy must resume without that, and a rotated
    // seed must not be written before we know the old descriptor will not be
    // replayed.
    let existing_app = match api.get_app(&instance_name).await {
        Ok(app) => Some(app),
        Err(ApiError::Api { status: 404, .. }) => None,
        Err(error) => return Err(error.into()),
    };
    let deployments = if existing_app.is_some() {
        match api.list_deployments(&instance_name).await {
            Ok(entries) => enclava_cli::template_deploy_retry::DeploymentListing::Listed(
                entries
                    .into_iter()
                    .map(
                        |entry| enclava_cli::template_deploy_retry::ObservedTemplateDeployment {
                            id: entry.id,
                            status: entry.status,
                            reconciled_status: entry.reconciled_status,
                        },
                    )
                    .collect(),
            ),
            Err(ApiError::Api { status, .. }) => {
                enclava_cli::template_deploy_retry::deployment_listing_for_list_error(
                    &loaded,
                    Some(status),
                )
            }
            Err(_) => {
                enclava_cli::template_deploy_retry::deployment_listing_for_list_error(&loaded, None)
            }
        }
    } else {
        // The name is gone. A 404 is not an empty history of a live app when
        // a resume file exists; the selector already treats that as unavailable.
        enclava_cli::template_deploy_retry::deployment_listing_for_list_error(&loaded, Some(404))
    };
    let peeked = if enclava_cli::template_deploy_retry::loaded_attempt_is_password(&loaded) {
        let stored_hash = enclava_cli::template_deploy_retry::loaded_bootstrap_pubkey_hash(&loaded);
        match peek_password_bootstrap_key(api, &ctx.paths, &instance_name, stored_hash).await {
            Ok(peeked) => peeked,
            Err(error)
                if catalog
                    .as_ref()
                    .is_none_or(|template| template.unlock_mode == "password") =>
            {
                return Err(format!(
                    "could not compare the password bootstrap key with the stored template deploy request for `{instance_name}`: {error}. The stored request was not sent, and the local bootstrap key was not replaced."
                )
                .into());
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let now_unix = enclava_cli::template_deploy_retry::unix_now();
    let current_app = match &existing_app {
        Some(app) => enclava_cli::template_deploy_retry::CurrentTemplateApp {
            id: app.id.clone(),
            created_at_unix: template_app_created_at_unix(&app.created_at),
        },
        None => enclava_cli::template_deploy_retry::current_app_when_name_is_absent(now_unix),
    };
    // The hold budget is normalized so a retry *can* keep one idempotency key.
    // The signed blobs cannot: they embed a fresh deploy id and timestamp, so
    // the key is only stable if this run replays the request already signed
    // for the in-flight deployment (cap#292). A password-to-password retry
    // matches the saved bootstrap key, then the hash the current seed would
    // derive, without saving that key. Any other stored request matches the
    // hash it was signed with, so a catalog unlock-mode change does not
    // reject a live replay. A missing catalog entry is not that change.
    let roll_hold_seconds = customer_config_roll_hold_seconds(args.ssh_timeout_seconds);
    let catalog_unlock_mode = enclava_cli::template_deploy_retry::catalog_unlock_mode_for_resume(
        catalog
            .as_ref()
            .map(|template| template.unlock_mode.as_str()),
        &loaded,
    );
    let mut stable = enclava_cli::template_deploy_retry::StableTemplateDeployInputs {
        template_slug: args.template.clone(),
        instance_name: instance_name.clone(),
        config: template_create_config(explicit_stable_endpoint.as_deref()),
        // The same fresh `get_app` read above: the descriptor embeds the
        // domain at signing time, so a domain change must retire a stored
        // attempt rather than replay it (cap#419).
        custom_domain: existing_app
            .as_ref()
            .and_then(|app| app.custom_domain.clone()),
        bootstrap_pubkey_hash: enclava_cli::template_deploy_retry::bootstrap_hash_for_resume_match(
            &loaded,
            &catalog_unlock_mode,
            peeked.as_ref().map(|peeked| peeked.hash.clone()),
        ),
    };
    let attempt = enclava_cli::template_deploy_retry::select_template_deploy_attempt(
        loaded,
        &stable,
        &current_app,
        &deployments,
        now_unix,
    );
    let is_fresh = matches!(
        attempt,
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Fresh
    );
    if is_fresh && catalog.is_none() {
        return Err(format!("template '{}' is not available", args.template).into());
    }
    if is_fresh {
        // Fresh deploys must satisfy the live catalog's required keys; a
        // resume/replay replays the accepted request and must not be
        // blocked by requirements the catalog gained after it was accepted.
        let missing = missing_required_config_keys(catalog.as_ref(), &set_pairs);
        if !missing.is_empty() {
            return Err(format!(
                "missing required config keys: {}. Pass each with --set KEY=VALUE or \
                 --set-file KEY=PATH",
                missing.join(", ")
            )
            .into());
        }
    }
    // Replay overwrites unlock mode and managed keys from the signed request.
    // A stub is only reached when the catalog entry is gone and selection
    // already chose Replay (Fresh returned above).
    let mut template = catalog.unwrap_or_else(|| resume_catalog_stub(&args.template));
    let expects_password_preflight =
        enclava_cli::template_deploy_retry::attempt_expects_password_preflight(
            &attempt,
            &template.unlock_mode,
        );
    let output_log_key: Option<OutputLogKey>;
    let mut resume_unlock_mode: Option<String> = None;
    let mut resume_managed_keys: Option<Vec<String>> = None;
    let (trusted_deployment, request, binding_org, binding_high_water) = match attempt {
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Refuse(message) => {
            return Err(message.into());
        }
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Replay {
            request,
            deploy_id,
            workflow,
            log_key,
            customer_config_keys,
            signed_log_key_id,
            stored_org_id,
            stored_deploy_high_water,
        } => {
            // The accepted request kept only key names; the values live in
            // this invocation. A retry that drops an original key would
            // release the roll with the workload unconfigured.
            let missing =
                missing_replayed_config_keys(&customer_config_keys, &customer_config_pairs);
            if !missing.is_empty() {
                return Err(format!(
                    "retry is missing config keys the original deploy delivered: {}. Re-supply \
                     the same --set/--set-file entries (values are never stored).",
                    missing.join(", ")
                )
                .into());
            }
            // The replayed request is byte-identical to the signed one, so
            // this run's log-key flags cannot change it. Compare against the
            // key the policy response signed, not only an explicit flag:
            // PaaS injects an already-active key even when the original
            // command passed none (#403). --generate-log-key also promises
            // a private-key file the replay will not create, so it resumes
            // only when that file was already recorded for this key and the
            // retry does not name a different path.
            let compared_log_key = enclava_cli::template_deploy_retry::signed_log_key_id_for_replay(
                signed_log_key_id.as_deref(),
                log_key.as_ref().map(|key| key.key_id.as_str()),
            );
            enclava_cli::template_deploy_retry::replay_log_key_flag_conflict(
                compared_log_key,
                args.log_key.as_deref(),
                args.generate_log_key.as_deref(),
                enclava_cli::template_deploy_retry::recorded_generated_private_key_file(
                    compared_log_key,
                    log_key.as_ref(),
                ),
                args.log_private_key_file.as_deref(),
            )?;
            let request = *request;
            pb.set_position(1);
            pb.set_message("Resuming in-flight template deployment...");
            let trusted = trusted_deployment_for_resumed_request(&request, &deploy_id)?;
            let blob = request.customer_descriptor_blob.as_deref().ok_or(
                "stored template deploy request is missing its signed descriptor; destroy the app before deploying again",
            )?;
            let signed_unlock =
                enclava_cli::descriptor::unlock_mode_from_descriptor_blob(blob).map_err(|err| {
                    format!(
                        "stored template deploy request could not be read ({err}); destroy the app before deploying again"
                    )
                })?;
            if signed_unlock == "password" || expects_password_preflight {
                // Replay is confirmed. Restore the key the descriptor was
                // signed with when this seed still derives it, so a previous
                // overwrite cannot make ownership claim use a different key.
                // Do not write a key that does not match the descriptor.
                if signed_unlock == "password"
                    && let Some(peeked) = peeked.as_ref()
                    && request.bootstrap_pubkey_hash.as_deref() == Some(peeked.hash.as_str())
                {
                    config::save_bootstrap_key(
                        &ctx.paths,
                        &peeked.org_name,
                        &instance_name,
                        &peeked.private_key_hex,
                    )?;
                }
                ensure_password_mode_preflight(api, &instance_name, &storage_password, capture)
                    .await?;
            }
            // The signed descriptor is what the platform accepted. Catalog
            // `unlock_mode` fetched on this retry must not skip the ownership
            // claim or switch password-mode config delivery.
            resume_unlock_mode = Some(signed_unlock);
            resume_managed_keys = workflow.map(|stored| stored.paas_managed_config_keys);
            output_log_key = log_key.map(|key| OutputLogKey {
                key_id: key.key_id,
                private_key_file: key.private_key_file.map(PathBuf::from),
            });
            // The stored attempt's org and high-water (the replayed
            // request was signed under it); absent on legacy files, whose
            // binding record is left untouched (the gates stay opt-in by
            // record presence).
            let binding_org = stored_org_id.as_deref().and_then(|org| org.parse().ok());
            (
                trusted,
                request,
                binding_org,
                stored_deploy_high_water.map(|water| *water),
            )
        }
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Fresh => {
            // Gates follow this fresh sign, not a finished password file.
            // Preflight runs before the key write and before app creation.
            if expects_password_preflight {
                ensure_password_mode_preflight(api, &instance_name, &storage_password, capture)
                    .await?;
            }
            let app = match existing_app {
                Some(app) => app,
                None => {
                    let discovered = fresh_app_after_absence(
                        api,
                        &ctx.paths,
                        &template,
                        &instance_name,
                        &scope,
                        &stable,
                    )
                    .await?;
                    // The descriptor below signs `discovered`'s custom
                    // domain; the stable inputs must mirror it so a later
                    // retry compares the domain that was actually signed.
                    // A 404 can race an app appearing WITH a domain: leaving
                    // the stable domain-less would store a resume record
                    // that disagrees with the signed descriptor.
                    stable.custom_domain = discovered.custom_domain.clone();
                    discovered
                }
            };
            // The app's history was selected as Fresh. Saving the bootstrap
            // key now cannot overwrite the key of a descriptor we are about
            // to replay.
            let catalog_bootstrap_pubkey_hash =
                template_bootstrap_pubkey_hash(api, &ctx.paths, &template, &instance_name).await?;
            let prepared_log_key = prepare_template_log_key(
                api,
                &ctx.paths,
                &instance_name,
                args.log_key.as_deref(),
                args.generate_log_key.as_deref(),
                args.log_private_key_file.clone(),
                &pb,
            )
            .await?;
            pb.set_position(1);
            pb.set_message("Signing deployment descriptor...");
            let app_config = template_app_config(&template, &instance_name);
            let workload_security_profile = template_workload_security_profile(&template)?;
            let signed_blobs = build_signed_deploy_blobs(SignedDeployBlobParams {
                api,
                paths: &ctx.paths,
                cli_config: &ctx.cli_config,
                creds: &ctx.creds,
                app: &app,
                app_config: &app_config,
                image: &template.image,
                target_unlock_mode: Some(template.unlock_mode.as_str()),
                workload_security_profile,
            })
            .await?;
            verify_signed_template_log_key(
                prepared_log_key.as_ref(),
                signed_blobs.log_encryption.as_ref(),
            )?;
            // Locally trusted deployment identity, captured before the signed
            // blobs are moved into the template instance request.
            let trusted_deployment = signed_blobs.deployment.clone();
            let request = CreateTemplateInstanceRequest {
                template_slug: stable.template_slug.clone(),
                instance_name: stable.instance_name.clone(),
                config: stable.config.clone(),
                bootstrap_pubkey_hash: catalog_bootstrap_pubkey_hash.clone(),
                customer_descriptor_blob: Some(signed_blobs.customer_descriptor_blob),
                org_keyring_blob: Some(signed_blobs.org_keyring_blob),
                signed_policy_artifact: Some(signed_blobs.signed_policy_artifact),
                // Hold the roll only when customer config must land before the
                // workload replaces: a no-config deploy has nothing to sequence.
                customer_config_roll_hold_seconds: (!customer_config_pairs.is_empty())
                    .then_some(roll_hold_seconds),
            };
            // Persist before the POST so a client death during the request
            // retries the same bytes instead of signing a second deployment.
            enclava_cli::template_deploy_retry::save_template_deploy_attempt(
                &ctx.paths,
                &scope,
                &app.id,
                &trusted_deployment.deploy_id,
                &request,
                &enclava_cli::template_deploy_retry::NewTemplateDeployAttempt {
                    custom_domain: stable.custom_domain.clone(),
                    unlock_mode: template.unlock_mode.clone(),
                    paas_managed_config_keys: template.paas_managed_config_keys.clone(),
                    customer_config_keys: customer_config_pairs
                        .iter()
                        .map(|(key, _)| (*key).to_string())
                        .collect(),
                    log_key_id: prepared_log_key
                        .as_ref()
                        .map(|prepared| prepared.config.key_id.clone()),
                    log_private_key_file: prepared_log_key.as_ref().and_then(|prepared| {
                        prepared
                            .private_key_file
                            .as_ref()
                            .map(|path| path.to_string_lossy().into_owned())
                    }),
                    // The policy response's key, including an already-active
                    // key PaaS injected when this command passed no flag.
                    // Retry flag checks compare against this, not only the
                    // explicit preparation above (#403).
                    signed_log_key_id: signed_blobs
                        .log_encryption
                        .as_ref()
                        .map(|signed| signed.key_id.clone()),
                    // The org and the newest deployment this request
                    // establishes, so a resume re-applies the binding record
                    // when its replayed POST is accepted (cap#465 gaps 1/3).
                    org_id: Some(signed_blobs.org_id.to_string()),
                    deploy_high_water: Some(trusted_deployment.deploy_high_water()),
                },
            )
            .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
            output_log_key = prepared_log_key.map(|prepared| OutputLogKey {
                key_id: prepared.config.key_id,
                private_key_file: prepared.private_key_file,
            });
            let fresh_high_water = trusted_deployment.deploy_high_water();
            (
                trusted_deployment,
                request,
                Some(signed_blobs.org_id),
                Some(fresh_high_water),
            )
        }
    };
    pb.set_position(2);
    pb.set_message("Creating template instance...");

    // CAP arms the hold when it accepts the request below. The deadline
    // anchor starts here, not at deploy_started, so preflight time above
    // (discovery, app creation, key preparation, signing) does not consume
    // the hold. The server-quoted remainder is anchored at this instant:
    // CAP measured it after the request was sent, so anchoring at send can
    // only shorten the window, never extend it. A replayed response carries
    // the original remaining time, so this anchor does not extend that hold.
    let hold_armed_at = Instant::now();
    let sent_hold_seconds = request
        .customer_config_roll_hold_seconds
        .unwrap_or(roll_hold_seconds);
    let response = match timings
        .run(
            DeployPhase::DeployRequest,
            api.create_template_instance(&request),
        )
        .await
    {
        Ok(response) => {
            // Record acceptance separately from CLI completion. A later
            // history outage must not treat "config delivery did not finish"
            // as "this key was never sent".
            enclava_cli::template_deploy_retry::mark_template_deploy_attempt_posted(
                &ctx.paths,
                &scope,
                &instance_name,
            )
            .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
            // The platform accepted the signed request: bind the app to
            // the org this machine deployed it under (cap#465 gap 1). A
            // replay uses the stored attempt's org; a legacy replay without
            // it skips the write (the gate stays off). The deployment
            // high-water is advanced only at this command's success tail,
            // once the new workload has taken over — a customer-config hold
            // keeps the previous workload serving until then, and its unlock
            // must not be refused as superseded mid-roll. The platform has
            // accepted the request, so a local write failure is a warning:
            // failing here would skip config delivery and the hold release.
            if let Some(warning) = binding_org.as_ref().and_then(|binding_org| {
                crate::commands::deploy_binding::record_org_binding_after_acceptance(
                    &ctx.paths,
                    binding_org,
                    &instance_name,
                )
            }) {
                pb.suspend(|| eprintln!("{warning}"));
            }
            response
        }
        Err(error) => {
            // A completed rejection is stored server-side under this key for
            // the replay window. Drop the local copy so the next attempt can
            // sign a new key once the deployment is no longer in flight.
            if enclava_cli::template_deploy_retry::template_instance_rejection_retires_attempt(
                &error,
            ) && let Err(clear_error) =
                enclava_cli::template_deploy_retry::clear_template_deploy_attempt(
                    &ctx.paths,
                    &scope,
                    &instance_name,
                )
            {
                return Err(format!(
                    "{error}; also failed to discard the stored template deploy request, so the next retry may replay this rejection: {clear_error}"
                )
                .into());
            }
            return Err(template_instance_create_api_error(error));
        }
    };
    let stable_endpoint = if takes_ssh_keys {
        stored_stable_endpoint_from_template_instance_response(
            &response,
            explicit_stable_endpoint.as_deref(),
        )?
    } else {
        String::new()
    };
    if let Some(mode) = resume_unlock_mode {
        template.unlock_mode = mode;
    }
    if let Some(keys) = resume_managed_keys {
        template.paas_managed_config_keys = keys;
    }
    let customer_config_hold = response.customer_config_hold;
    let customer_config_hold_remaining_ms = response.customer_config_hold_remaining_ms;
    // cap#220 review: a missing `cap_deployment_id` must not become a
    // permanent "pending" exemption -- that silently disables every
    // terminal-failure check (including the #18 signed-policy rejection)
    // for the rest of the flow. CAP records the signed descriptor's
    // `deploy_id` as the deployment id for a fresh deploy (the PaaS
    // forwards the descriptor unchanged), so the signed id is the
    // authoritative fallback; if CAP substituted a different id, lookups
    // for the signed id simply observe nothing -- exactly the pre-fix
    // behavior -- and can never misattribute another rollout's failure.
    let deployment_id = response
        .deployment
        .cap_deployment_id
        .as_deref()
        .filter(|id| !id.is_empty() && *id != "pending")
        .unwrap_or(&trusted_deployment.deploy_id)
        .to_string();
    if customer_config_hold && deployment_id == "pending" {
        return Err("PaaS held the workload roll but did not return a deployment id".into());
    }
    // Anchor CAP's server-clock remainder before transit; delayed replays
    // must not extend the original hold.
    let hold_expires_at = customer_config_hold
        .then(|| {
            hold_expiry_instant(
                customer_config_hold_remaining_ms,
                response.customer_config_hold_until.as_deref(),
                hold_armed_at,
                sent_hold_seconds,
            )
        })
        .transpose()?;
    let pre_release_deadline = hold_expires_at.map(hold_pre_release_deadline);
    let phase_budget =
        |requested: u64| bounded_phase(pre_release_deadline, Duration::from_secs(requested));
    if customer_config_hold
        && pre_release_deadline.is_some_and(|deadline| deadline <= Instant::now())
    {
        return Err(
            "customer-config roll hold expired before config delivery started; the running workload was left unchanged"
                .into(),
        );
    }
    pb.set_position(3);
    // The PaaS forwards the signed descriptor unchanged and preserves the
    // returned CAP deployment id, so the trusted expectation is valid only
    // when that returned id equals the signed descriptor's deploy id.
    let deployment = DeploymentWait::trusted(&deployment_id, Some(&trusted_deployment));
    if template.unlock_mode == "password" {
        pb.set_message("Waiting for ownership claim endpoint...");
        if timings
            .run(
                DeployPhase::BootstrapWait,
                wait_for_template_bootstrap_endpoint(
                    api,
                    &instance_name,
                    deployment,
                    phase_budget(args.ssh_timeout_seconds),
                    pre_release_deadline,
                    &pb,
                    timings,
                ),
            )
            .await?
        {
            timings
                .run(
                    DeployPhase::Ownership,
                    claim_initial_ownership(
                        api,
                        &ctx.paths,
                        &instance_name,
                        deployment,
                        &storage_password,
                        capture,
                        pre_release_deadline,
                    ),
                )
                .await?;
        }
    }
    // Phase order is the cap#314 contract (`template_config_phase_order`):
    // unheld deploys store customer config after the durable enqueue and
    // before the long managed wait. Held redeploys keep the historical
    // order so an abandoned deploy does not mutate the live TEE volume.
    let mut managed_enqueued: Option<ManagedConfigEnqueueState> = None;
    let mut customer_config_stored = false;
    for phase in template_config_phase_order(customer_config_hold) {
        match phase {
            TemplateConfigPhase::ManagedEnqueue => {
                if template.paas_managed_config_keys.is_empty() {
                    continue;
                }
                managed_enqueued = Some(
                    enqueue_managed_template_config(
                        api,
                        timings,
                        &instance_name,
                        phase_budget(args.ssh_timeout_seconds),
                        &pb,
                    )
                    .await?,
                );
            }
            TemplateConfigPhase::CustomerWrite => {
                deliver_customer_template_config(
                    api,
                    timings,
                    response.config_token.as_ref(),
                    &instance_name,
                    deployment,
                    template.unlock_mode == "password",
                    args.ssh_timeout_seconds,
                    pre_release_deadline,
                    &pb,
                    args.timings,
                    &customer_config_pairs,
                    customer_config_hold,
                    &deployment_id,
                    hold_expires_at,
                )
                .await?;
                customer_config_stored = true;
            }
            TemplateConfigPhase::ManagedWait => {
                let Some(enqueued) = managed_enqueued.take() else {
                    continue;
                };
                pb.set_message("Waiting for platform-managed config...");
                timings
                    .run(
                        DeployPhase::ManagedConfigWait,
                        wait_for_paas_managed_config_keys(
                            api,
                            &instance_name,
                            &template.paas_managed_config_keys,
                            deployment,
                            phase_budget(args.ssh_timeout_seconds),
                            pre_release_deadline,
                            &enqueued.baseline,
                            enqueued.delivered_receipt,
                            enqueued.delivery_id.as_deref(),
                            &pb,
                            customer_config_stored,
                        ),
                    )
                    .await?;
            }
        }
    }
    pb.set_position(4);

    let mut app_url = app_url_from_template_response_cap(&response.cap)?;

    let ssh_response = if takes_ssh_keys {
        timings
            .ssh_command(args.no_wait, async {
                pb.set_position(4);
                pb.set_message("Waiting for stable SSH endpoint command...");
                wait_for_paas_ssh_command(
                    api,
                    &instance_name,
                    deployment,
                    template.unlock_mode == "password",
                    stable_endpoint.as_str(),
                    app_url.as_str(),
                    Duration::from_secs(args.ssh_timeout_seconds),
                    &pb,
                )
                .await
            })
            .await?
    } else {
        None
    };
    let (ssh_command, ssh_endpoint) = if let Some(response) = ssh_response {
        if let Some(url) = response.app_url {
            app_url = normalize_paas_ssh_command_app_url(&url)?;
        }
        (response.command, response.endpoint)
    } else {
        (None, None)
    };
    pb.set_position(5);
    pb.finish_with_message(format!(
        "Template deployed in {}",
        format_duration(deploy_started.elapsed())
    ));

    print!(
        "{}",
        deploy_response_output(DeployResponseOutput {
            template_slug: &response.template.slug,
            instance_name: &instance_name,
            app_url: &app_url,
            deployment_id: &deployment_id,
            stable_endpoint: (!stable_endpoint.is_empty()).then_some(stable_endpoint.as_str()),
            ssh_command: ssh_command.as_deref(),
            ssh_endpoint: ssh_endpoint.as_deref(),
            log_key_id: output_log_key.as_ref().map(|key| key.key_id.as_str()),
            log_private_key_file: output_log_key
                .as_ref()
                .and_then(|key| key.private_key_file.as_deref()),
            json: args.json,
        })?
    );
    if !args.json {
        println!(
            "  Duration:   {}",
            format_duration(deploy_started.elapsed())
        );
    }
    enclava_cli::template_deploy_retry::mark_template_deploy_attempt_completed(
        &ctx.paths,
        &scope,
        &instance_name,
        &trusted_deployment.deploy_id,
    )
    .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
    // The deployment this machine signed has taken over: record it as the
    // app's high-water (cap#465 gap 3). Until this point the still-serving
    // previous workload stays unlockable. The deploy succeeded, so a local
    // write failure is a warning, not a failed command.
    if let Some(binding_org) = binding_org.as_ref() {
        let high_water = binding_high_water
            .clone()
            .unwrap_or_else(|| trusted_deployment.deploy_high_water());
        if let Some(warning) =
            crate::commands::deploy_binding::advance_deploy_high_water_after_takeover(
                &ctx.paths,
                binding_org,
                &instance_name,
                &high_water,
            )
        {
            eprintln!("{warning}");
        }
    }
    Ok(())
}

struct OutputLogKey {
    key_id: String,
    private_key_file: Option<PathBuf>,
}

struct PreparedTemplateLogKey {
    config: enclava_engine::types::LogEncryptionConfig,
    private_key_file: Option<PathBuf>,
}

impl PreparedTemplateLogKey {
    fn from_api_key(
        key: enclava_cli::api_types::LogEncryptionKey,
        private_key_file: Option<PathBuf>,
    ) -> Self {
        Self {
            config: enclava_engine::types::LogEncryptionConfig {
                algorithm: key.algorithm,
                key_id: key.key_id,
                public_key_base64url: key.public_key_base64url,
                public_key_sha256: key.public_key_sha256,
            },
            private_key_file,
        }
    }
}

async fn prepare_template_log_key(
    api: &ApiClient,
    paths: &CliPaths,
    instance_name: &str,
    existing_key_id: Option<&str>,
    generated_key_id: Option<&str>,
    private_key_file: Option<PathBuf>,
    pb: &ProgressBar,
) -> Result<Option<PreparedTemplateLogKey>, Box<dyn std::error::Error>> {
    match (existing_key_id, generated_key_id) {
        (Some(_), Some(_)) => {
            Err("--log-key and --generate-log-key cannot be used together".into())
        }
        (Some(key_id), None) => {
            pb.set_message("Selecting tenant log-encryption key...");
            let key = api.select_log_key(instance_name, key_id).await?;
            verify_selected_template_log_key(key_id, &key)?;
            Ok(Some(PreparedTemplateLogKey::from_api_key(key, None)))
        }
        (None, Some(key_id)) => {
            pb.set_message("Generating tenant log-encryption key...");
            let generated = generate_log_key_for_app(
                api,
                paths,
                instance_name,
                key_id,
                Some(format!("Hosted template app {instance_name}")),
                private_key_file,
                true,
            )
            .await?;
            Ok(Some(PreparedTemplateLogKey::from_api_key(
                generated.key,
                Some(generated.private_key_file),
            )))
        }
        (None, None) => Ok(None),
    }
}

fn verify_selected_template_log_key(
    requested_key_id: &str,
    selected: &enclava_cli::api_types::LogEncryptionKey,
) -> Result<(), Box<dyn std::error::Error>> {
    if selected.key_id != requested_key_id {
        return Err(format!(
            "log-key selection returned key `{}` instead of requested key `{requested_key_id}`",
            selected.key_id
        )
        .into());
    }
    if selected.status != "active" || !selected.active_for_app {
        return Err(format!(
            "log-key selection did not confirm requested key `{requested_key_id}` as active for the app"
        )
        .into());
    }
    Ok(())
}

fn verify_signed_template_log_key(
    prepared: Option<&PreparedTemplateLogKey>,
    signed: Option<&enclava_engine::types::LogEncryptionConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(prepared) = prepared else {
        return Ok(());
    };
    match signed {
        Some(signed) if signed == &prepared.config => Ok(()),
        Some(signed) => Err(format!(
            "signed deployment log-encryption key `{}` does not match requested key `{}`; retry after the platform key selection is consistent",
            signed.key_id, prepared.config.key_id
        )
        .into()),
        None => Err(format!(
            "signed deployment omitted requested log-encryption key `{}`; retry after the platform supports pre-deploy key selection",
            prepared.config.key_id
        )
        .into()),
    }
}

async fn ssh_command(args: TemplateSshCommandArgs) -> Result<(), Box<dyn std::error::Error>> {
    let instance_name = normalize_slug(&args.name)?;
    let explicit_stable_endpoint = args
        .ngrok_tcp_url
        .as_deref()
        .map(normalize_stable_ssh_endpoint)
        .transpose()?;
    let api = build_api_client()?;
    let app = api.get_app(&instance_name).await?;
    let stored_stable_endpoint = stored_stable_endpoint_from_app(&app)?;
    let stable_endpoint =
        ssh_command_stable_endpoint(explicit_stable_endpoint.as_deref(), &stored_stable_endpoint)?;
    let expected_app_url = app_url_from_app_response(&app)?;
    let latest_deployment_id = if args.wait {
        latest_deployment_id(&api, &instance_name)
            .await?
            .unwrap_or_else(|| "pending".to_string())
    } else {
        "pending".to_string()
    };
    let response = if args.wait {
        let pb = if args.json {
            ProgressBar::hidden()
        } else {
            ProgressBar::new_spinner()
        };
        pb.set_style(ProgressStyle::default_spinner().template("{spinner:.green} {msg}")?);
        if !args.json {
            pb.enable_steady_tick(Duration::from_millis(100));
        }
        pb.set_message("Waiting for stable SSH endpoint command...");
        match wait_for_paas_ssh_command(
            &api,
            &instance_name,
            DeploymentWait::new(&latest_deployment_id),
            app.unlock_mode == "password",
            stable_endpoint,
            expected_app_url.as_str(),
            Duration::from_secs(args.ssh_timeout_seconds),
            &pb,
        )
        .await
        {
            Ok(response) => {
                pb.finish_with_message("Stable SSH endpoint command ready");
                response
            }
            Err(error) => {
                pb.abandon_with_message("Stable SSH endpoint command unavailable");
                return Err(error);
            }
        }
    } else {
        let response = match api.get_template_ssh_command(&instance_name).await {
            Ok(response) => response,
            Err(error) => return Err(paas_ssh_command_api_error(error)),
        };
        validate_ssh_command_response(&response, stable_endpoint, expected_app_url.as_str())?;
        response
    };
    print!(
        "{}",
        ssh_command_response_output(
            &instance_name,
            &response,
            stable_endpoint,
            expected_app_url.as_str(),
            args.json,
        )?
    );
    Ok(())
}

const CUSTOMER_CONFIG_ROLL_HOLD_MIN_SECONDS: u64 = 30;
const CUSTOMER_CONFIG_ROLL_HOLD_MAX_SECONDS: u64 = 7_200;
/// Work that happens after CAP arms the hold and before the release call:
/// the PaaS config-token handoff (240s), untimed TEE attestation retries
/// (121 attempts * 2s), and a release round trip. Four ssh-timeout-sized
/// waits can run serially inside the window: the bootstrap wait, the
/// managed-config enqueue block, managed-config delivery, and the
/// password-mode owner wait.
const CUSTOMER_CONFIG_ROLL_HOLD_PREFIX_SECONDS: u64 = 240 + (121 * 2) + 60;

/// Cap the budget for this request, not the authority of an older replay.
fn hold_expiry(armed_at: Instant, hold_seconds: u32) -> Instant {
    armed_at + Duration::from_secs(u64::from(hold_seconds))
}

/// Use only CAP's server-clock remainder: a client wall clock or a fresh
/// local budget can extend an almost-expired replay.
fn hold_expiry_instant(
    remaining_ms: Option<i64>,
    hold_until: Option<&str>,
    armed_at: Instant,
    hold_seconds: u32,
) -> Result<Instant, Box<dyn std::error::Error>> {
    let Some(remaining_ms) = remaining_ms else {
        return Err(format!(
            "PaaS held the workload roll (customer_config_hold_until: {}) but returned no customer_config_hold_remaining_ms; the hold deadline cannot be derived safely. Upgrade CAP and PaaS before retrying `template deploy`; the hold expires on its own and this CLI has not delivered customer config or released the roll.",
            hold_until.unwrap_or("absent")
        )
        .into());
    };
    // Saturate absurd remainders at the documented hold maximum; the
    // requested budget caps whatever remains.
    let bounded = remaining_ms.clamp(0, (CUSTOMER_CONFIG_ROLL_HOLD_MAX_SECONDS * 1_000) as i64);
    Ok((armed_at + Duration::from_millis(bounded as u64)).min(hold_expiry(armed_at, hold_seconds)))
}

/// Leave 30 seconds for release after config delivery.
fn hold_pre_release_deadline(expires_at: Instant) -> Instant {
    expires_at
        .checked_sub(Duration::from_secs(30))
        .unwrap_or_else(Instant::now)
}

/// Cap a pre-release wait at the hold deadline. Unheld deploys keep the
/// requested budget.
fn bounded_phase(deadline: Option<Instant>, requested: Duration) -> Duration {
    match deadline {
        Some(deadline) => requested.min(deadline.saturating_duration_since(Instant::now())),
        None => requested,
    }
}

fn release_outcome_is_unknown(error: &ApiError) -> bool {
    match error {
        ApiError::Http(_) => true,
        // 408/425/429 are transient rejections, not definitive outcomes:
        // the idempotent release may still succeed, and treating them as
        // terminal strands a stored-config deployment until the hold
        // expires.
        ApiError::Api { status, .. } => *status >= 500 || matches!(*status, 408 | 425 | 429),
        ApiError::Decode(_) | ApiError::ResponseTooLarge(_) => true,
        ApiError::NotAuthenticated => false,
    }
}

const CUSTOMER_CONFIG_RELEASE_MAX_ATTEMPTS: u8 = 3;

#[derive(Debug, thiserror::Error)]
enum CustomerConfigReleaseError {
    #[error("{0}")]
    OutcomeUnknown(String),
    #[error("{0}")]
    Rejected(String),
}

/// Release a held workload roll, bounded by the estimated hold expiry:
/// every in-flight call and retry sleep is capped at the remaining window
/// (the API client's own 900 s timeout would otherwise let one stalled
/// call run past the hold).
async fn release_customer_config_roll_with_retry(
    api: &ApiClient,
    instance_name: &str,
    deployment_id: &str,
    hold_expiry: Instant,
) -> Result<(), CustomerConfigReleaseError> {
    let mut attempt = 0u8;
    let mut outcome_unknown = false;
    loop {
        let remaining = hold_expiry.saturating_duration_since(Instant::now());
        // An abandoned request may have released the roll before expiry.
        if remaining.is_zero() {
            return Err(release_failure_message(
                instance_name,
                attempt,
                "the roll-hold window expired before the release could be confirmed",
                true,
            ));
        }
        attempt += 1;
        // Early attempts get half the remaining window so one stalled call
        // still leaves time for a retry before the hold expires.
        let budget = if attempt < CUSTOMER_CONFIG_RELEASE_MAX_ATTEMPTS {
            remaining / 2
        } else {
            remaining
        };
        let result = tokio::time::timeout(
            budget,
            api.release_template_customer_config_roll(instance_name, deployment_id),
        )
        .await;
        let (description, unknown) = match result {
            Ok(Ok(())) => return Ok(()),
            // A locally abandoned request may still reach CAP, so the
            // outcome is exactly as ambiguous as a transport error.
            Err(_abandoned) => (
                format!("release request abandoned after {budget:?} without a response"),
                true,
            ),
            Ok(Err(error)) => (error.to_string(), release_outcome_is_unknown(&error)),
        };
        outcome_unknown |= unknown;
        if unknown && attempt < CUSTOMER_CONFIG_RELEASE_MAX_ATTEMPTS {
            let remaining = hold_expiry.saturating_duration_since(Instant::now());
            tokio::time::sleep(Duration::from_secs(1).min(remaining / 2)).await;
            continue;
        }
        return Err(release_failure_message(
            instance_name,
            attempt,
            &description,
            outcome_unknown,
        ));
    }
}

fn release_failure_message(
    instance_name: &str,
    attempts: u8,
    error: &str,
    outcome_unknown: bool,
) -> CustomerConfigReleaseError {
    if outcome_unknown {
        CustomerConfigReleaseError::OutcomeUnknown(format!(
            "customer config was stored, but the roll-release result is unknown after {attempts} attempts: {error}. The roll may already be released; check `enclava status --app {instance_name}` before assuming the running workload is unchanged."
        ))
    } else {
        CustomerConfigReleaseError::Rejected(format!(
            "customer config was stored, but the workload roll was not released: {error}. The running workload was left unchanged."
        ))
    }
}

/// Config-delivery phases for one template deploy.
///
/// `ManagedEnqueue` is always first: that outbox event survives client
/// death. `ManagedWait` is the long, interruptible poll. Unheld deploys
/// write customer config between those two so a kill during the poll cannot
/// strand the guest on `waiting_for_config`. Held redeploys keep customer
/// config last: the write lands in the still-running TEE, and an abandoned
/// deploy must not mutate that volume before the roll is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplateConfigPhase {
    ManagedEnqueue,
    CustomerWrite,
    ManagedWait,
}

fn template_config_phase_order(customer_config_hold: bool) -> &'static [TemplateConfigPhase] {
    if customer_config_hold {
        // The write targets the still-running TEE. Doing it before the wait
        // would mutate that volume even if this deploy is later abandoned
        // and the hold expires without rolling.
        &[
            TemplateConfigPhase::ManagedEnqueue,
            TemplateConfigPhase::ManagedWait,
            TemplateConfigPhase::CustomerWrite,
        ]
    } else {
        // No live workload to protect. Enqueue first so managed delivery
        // survives client death, then store customer keys before the long
        // poll. A kill during that poll is the cap#314 strand: the guest
        // is already up and loops `waiting_for_config` on the missing key.
        &[
            TemplateConfigPhase::ManagedEnqueue,
            TemplateConfigPhase::CustomerWrite,
            TemplateConfigPhase::ManagedWait,
        ]
    }
}

/// Clause embedded in managed-wait failures.
///
/// `delivery_continues` is false when the receipt is terminal (`exhausted`
/// or `cancelled`): managed delivery will not finish on its own, so the
/// clause must not say that it will.
fn managed_wait_customer_config_clause(
    customer_config_stored: bool,
    delivery_continues: bool,
) -> &'static str {
    match (customer_config_stored, delivery_continues) {
        (false, _) => "this command did not deliver customer config",
        (true, true) => {
            "customer config is already in the TEE; platform-managed delivery continues on its own"
        }
        (true, false) => "customer config is already in the TEE",
    }
}

struct ManagedConfigEnqueueState {
    baseline: HashMap<String, Option<String>>,
    delivered_receipt: bool,
    delivery_id: Option<String>,
}

async fn enqueue_managed_template_config<F>(
    api: &ApiClient,
    timings: &DeployTimings<F>,
    instance_name: &str,
    phase_budget: Duration,
    progress: &ProgressBar,
) -> Result<ManagedConfigEnqueueState, Box<dyn std::error::Error>>
where
    F: Fn(&[u8]) -> std::io::Result<()>,
{
    progress.set_message("Delivering platform-managed config...");
    let (baseline, delivered_receipt, delivery_id) = timings
        .run(DeployPhase::ManagedConfigEnqueue, async {
            // These pre-release reads obey the same deadline as the waits
            // below: the tighter of the roll hold and the requested phase
            // budget, so a stalled request cannot run past a shorter
            // `--ssh-timeout-seconds` and eat the release reserve from the
            // far end of the hold.
            let deadline = Some(Instant::now() + phase_budget);
            // Snapshot each expected key's `updated_at` before the enqueue:
            // config metadata persists across deployments, so key presence
            // alone can prove only that the *previous* value reached the TEE.
            let baseline = snapshot_managed_key_updates(api, instance_name, deadline).await?;
            // The enqueue is a held pre-release request: bound it by the same
            // deadline so a stalled response cannot consume the release
            // reserve either.
            let managed = match bounded_request(
                deadline,
                api.deliver_managed_template_config(instance_name),
            )
            .await
            {
                Some(result) => result,
                None => {
                    return Err("this phase's deadline was reached with the managed-config delivery request still in flight".into());
                }
            };
            let managed = managed.map_err(managed_template_config_api_error)?;
            if !matches!(managed.status.as_str(), "queued" | "delivered") {
                return Err(format!(
                    "PaaS managed config delivery returned unexpected status `{}`",
                    managed.status
                )
                .into());
            }
            // A `delivered` response is this call's delivery receipt and
            // satisfies the keys it covers; `queued` proves nothing reached
            // the TEE, so the wait below needs fresh metadata.
            let delivered_receipt = managed.status == "delivered";
            Ok::<_, Box<dyn std::error::Error>>((baseline, delivered_receipt, managed.delivery_id))
        })
        .await?;
    Ok(ManagedConfigEnqueueState {
        baseline,
        delivered_receipt,
        delivery_id,
    })
}

#[allow(clippy::too_many_arguments)]
async fn deliver_customer_template_config<F>(
    api: &ApiClient,
    timings: &DeployTimings<F>,
    token: Option<&ConfigTokenResponse>,
    instance_name: &str,
    deployment: DeploymentWait<'_>,
    password_mode: bool,
    ssh_timeout_seconds: u64,
    pre_release_deadline: Option<Instant>,
    progress: &ProgressBar,
    timings_mode: bool,
    customer_config_pairs: &[(&str, String)],
    customer_config_hold: bool,
    deployment_id: &str,
    hold_expires_at: Option<Instant>,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: Fn(&[u8]) -> std::io::Result<()>,
{
    // Main's customer-config machinery: the pairs are the template-declared
    // keys merged with `--set`/`--set-file` entries and the SSH keys
    // (`template_customer_config_pairs`); an empty set skips the TEE write
    // entirely and the held roll is still released.
    if !customer_config_pairs.is_empty() {
        progress.set_message("Delivering config to TEE...");
        // Main required the token only for a nonempty customer-config batch;
        // a configless deploy (and its held-roll release) must not need one.
        let token = token.ok_or("PaaS did not return a TEE config token")?;
        let tee_url = token
            .tee_url
            .as_deref()
            .ok_or("PaaS did not return a TEE config URL")?;
        let tee_url = template_config_endpoint_url(tee_url)?;
        let mut tee_resolve_ip = token.tee_resolve_ip;
        let tee = TeeClient::from_config_url_with_resolve_ip(&tee_url, tee_resolve_ip);
        // A held redeploy must stop attestation before CAP expires the hold.
        // Unheld deploys keep the unbounded retry loop.
        let mut tee = timings
            .run(
                DeployPhase::CustomerConfigAttestation,
                attest_template_config_tee_with_retry(tee, pre_release_deadline),
            )
            .await?;
        let mut tee_url = tee_url;
        let mut config_token = token.token.clone();
        progress.set_message(counted_progress(
            "Customer config",
            0,
            customer_config_pairs.len(),
        ));
        let delivered = timings
            .run(
                DeployPhase::CustomerConfigWrite,
                deliver_template_config_with_retry(
                    api,
                    DeliverTemplateConfigTarget {
                        instance_name,
                        deployment,
                        password_mode,
                        owner_wait_budget: bounded_phase(
                            pre_release_deadline,
                            Duration::from_secs(ssh_timeout_seconds),
                        ),
                        hold_deadline: pre_release_deadline,
                        progress,
                        timings_mode,
                    },
                    &mut tee,
                    &mut config_token,
                    &mut tee_url,
                    &mut tee_resolve_ip,
                    customer_config_pairs,
                ),
            )
            .await;
        if let Err(error) = delivered {
            let values_stored = error
                .downcast_ref::<TemplateConfigStoredSyncFailed>()
                .is_some();
            if customer_config_hold && values_stored {
                progress.set_message("Customer config stored; releasing workload roll...");
                release_customer_config_roll_with_retry(
                    api,
                    instance_name,
                    deployment_id,
                    hold_expires_at.expect("a held roll always resolves an expiry"),
                )
                .await?;
                return Err(error);
            }
            if customer_config_hold {
                return Err(format!(
                "{error}\nThe workload roll was not released, so this deployment will not replace the running workload."
            )
            .into());
            }
            return Err(error);
        }
    }
    if customer_config_hold {
        if customer_config_pairs.is_empty() {
            progress.set_message("No customer config to store; releasing workload roll...");
        } else {
            progress.set_message("Customer config stored; releasing workload roll...");
        }
        release_customer_config_roll_with_retry(
            api,
            instance_name,
            deployment_id,
            hold_expires_at.expect("a held roll always resolves an expiry"),
        )
        .await?;
    }
    progress.set_message(counted_progress(
        "Customer config",
        customer_config_pairs.len(),
        customer_config_pairs.len(),
    ));
    Ok(())
}

fn customer_config_roll_hold_seconds(ssh_timeout_seconds: u64) -> u32 {
    // Every pre-release phase that gets its own `ssh_timeout_seconds`
    // budget runs serially inside the hold: the bootstrap wait, the
    // managed-config enqueue block, managed-config delivery, and the
    // password-mode owner wait. Reserving fewer would let an in-budget
    // sequence of slow phases exhaust CAP's deadline before the release.
    let budget = ssh_timeout_seconds
        .saturating_mul(4)
        .saturating_add(CUSTOMER_CONFIG_ROLL_HOLD_PREFIX_SECONDS)
        .clamp(
            CUSTOMER_CONFIG_ROLL_HOLD_MIN_SECONDS,
            CUSTOMER_CONFIG_ROLL_HOLD_MAX_SECONDS,
        );
    u32::try_from(budget).unwrap_or(u32::MAX)
}

/// Password-mode gates that must run before a password deploy mutates remote
/// state. A replay of a non-password signed request does not call this: the
/// catalog's current unlock mode is not the mode that request was signed for.
async fn ensure_password_mode_preflight(
    api: &ApiClient,
    instance_name: &str,
    storage_password: &StoragePasswordInput,
    capture: MnemonicCapture,
) -> Result<(), Box<dyn std::error::Error>> {
    storage_password.ensure_available_for_password_mode("password-mode template deploy")?;
    // Pre-mutation claim-session gate (same rationale as the deploy path).
    // The post-submit flow auto-claims only while ownership is unclaimed;
    // unresolved ownership fails closed the same way, since password templates
    // auto-claim on first boot.
    let preflight_ownership = api
        .get_unlock_status(instance_name)
        .await
        .ok()
        .and_then(|status| status.ownership_state);
    if deploy_preflight_needs_claim(true, preflight_ownership.as_deref(), "creating") {
        crate::commands::ownership::ensure_claim_session_now(storage_password.is_from_file())?;
    }
    // Password-mode template deploys auto-claim on first boot; refuse the
    // no-store sink mode before creating anything. The ownership module
    // re-checks this before the auto-claim fires.
    if capture == MnemonicCapture::Skip {
        crate::commands::ownership::validate_recovery_mnemonic_sink_mode(capture)?;
    }
    Ok(())
}

fn template_app_created_at_unix(created_at: &str) -> Option<u64> {
    chrono::DateTime::parse_from_rfc3339(created_at.trim())
        .ok()
        .and_then(|parsed| u64::try_from(parsed.timestamp()).ok())
}

/// The name was absent when selection returned Fresh. Create it, then select
/// again: a 409 can return an app that appeared in between, and signing
/// against that history without looking would start a second deployment.
///
/// Password bootstrap state is not written here. The caller saves the key
/// only after this returns, which is only when the second selection is Fresh.
async fn fresh_app_after_absence(
    api: &ApiClient,
    paths: &CliPaths,
    template: &HostedTemplate,
    instance_name: &str,
    scope: &str,
    stable: &enclava_cli::template_deploy_retry::StableTemplateDeployInputs,
) -> Result<AppResponse, Box<dyn std::error::Error>> {
    let app = match api.get_app(instance_name).await {
        Ok(app) => app,
        Err(ApiError::Api { status: 404, .. }) => {
            // Still gone. A password create needs the hash, but the key file
            // stays untouched until the caller knows this sign is fresh.
            let hash = if template.unlock_mode == "password" {
                Some(
                    derive_template_bootstrap_key(api, paths, instance_name)
                        .await?
                        .hash,
                )
            } else {
                None
            };
            ensure_template_app(api, template, instance_name, hash.as_deref()).await?
        }
        Err(error) => return Err(error.into()),
    };
    let loaded = enclava_cli::template_deploy_retry::load_template_deploy_attempt(
        paths,
        scope,
        instance_name,
    );
    let deployments = match api.list_deployments(instance_name).await {
        Ok(entries) => enclava_cli::template_deploy_retry::DeploymentListing::Listed(
            entries
                .into_iter()
                .map(
                    |entry| enclava_cli::template_deploy_retry::ObservedTemplateDeployment {
                        id: entry.id,
                        status: entry.status,
                        reconciled_status: entry.reconciled_status,
                    },
                )
                .collect(),
        ),
        Err(ApiError::Api { status, .. }) => {
            enclava_cli::template_deploy_retry::deployment_listing_for_list_error(
                &loaded,
                Some(status),
            )
        }
        Err(_) => {
            enclava_cli::template_deploy_retry::deployment_listing_for_list_error(&loaded, None)
        }
    };
    // Compare against the app just read: `stable` was built while the name
    // was absent and carries no domain.
    let mut stable = stable.clone();
    stable.custom_domain = app.custom_domain.clone();
    let again = enclava_cli::template_deploy_retry::select_template_deploy_attempt(
        loaded,
        &stable,
        &enclava_cli::template_deploy_retry::CurrentTemplateApp {
            id: app.id.clone(),
            created_at_unix: template_app_created_at_unix(&app.created_at),
        },
        &deployments,
        enclava_cli::template_deploy_retry::unix_now(),
    );
    match again {
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Fresh => Ok(app),
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Refuse(message) => {
            Err(message.into())
        }
        enclava_cli::template_deploy_retry::TemplateDeployAttempt::Replay { .. } => Err(
            format!(
                "the app `{instance_name}` appeared while this deploy was starting and already has a deployment to resume. A new deployment was not started, and the local bootstrap key was not replaced. Retry this command to resume it."
            )
            .into(),
        ),
    }
}

async fn ensure_template_app(
    api: &ApiClient,
    template: &HostedTemplate,
    instance_name: &str,
    bootstrap_pubkey_hash: Option<&str>,
) -> Result<AppResponse, Box<dyn std::error::Error>> {
    match api.get_app(instance_name).await {
        Ok(app) => return Ok(app),
        Err(ApiError::Api { status: 404, .. }) => {}
        Err(error) => return Err(error.into()),
    }

    match api
        .create_app(&template_create_app_request(
            template,
            instance_name,
            bootstrap_pubkey_hash,
        )?)
        .await
    {
        Ok(app) => Ok(app),
        // A 409 is the "name already taken" idempotent fallback; only a
        // not-found lookup proves the app absent, and then the original
        // rejection (e.g. a permanent create refusal) is the real outcome.
        // Any other lookup failure leads (it is the immediate blocker) but
        // the create refusal is kept as context — a permanent rejection and
        // its remediation must not vanish behind a transient outage (incl.
        // transport/decode failures, not just HTTP status errors).
        Err(error @ ApiError::Api { status: 409, .. }) => match api.get_app(instance_name).await {
            Ok(app) => Ok(app),
            Err(ApiError::Api { status: 404, .. }) => Err(error.into()),
            Err(lookup_error) => Err(match lookup_error {
                ApiError::Api {
                    status,
                    code,
                    message,
                    idempotency_disposition,
                } => ApiError::Api {
                    status,
                    code,
                    message: format!("{message} (earlier create attempt: {error})"),
                    idempotency_disposition,
                }
                .into(),
                other => format!("{other} (earlier create attempt: {error})").into(),
            }),
        },
        Err(error) => Err(error.into()),
    }
}

/// Catalog stand-in for a replay whose template was removed from `/templates`.
///
/// Selection has already chosen Replay. Ownership and managed-config delivery
/// use the signed descriptor and the stored workflow, which overwrite
/// `unlock_mode` and `paas_managed_config_keys` before they are read. The
/// other fields are not used on that path.
fn resume_catalog_stub(slug: &str) -> HostedTemplate {
    HostedTemplate {
        slug: slug.to_string(),
        name: slug.to_string(),
        description: String::new(),
        features: Vec::new(),
        version: String::new(),
        image: String::new(),
        source_provider: None,
        source_repository: None,
        signer_subject: None,
        signer_issuer: None,
        container_name: "web".to_string(),
        command: Vec::new(),
        port: 8080,
        unlock_mode: "auto".to_string(),
        health_path: None,
        health_interval: None,
        health_timeout: None,
        resources: enclava_cli::api_types::HostedTemplateResources::default(),
        storage_paths: Vec::new(),
        egress_allowlist: Vec::new(),
        egress_mode: "restricted".to_string(),
        config_keys: Vec::new(),
        paas_managed_config_keys: Vec::new(),
        persistence_path: None,
        workload_security_profile: None,
        security_notes: Vec::new(),
    }
}

/// Resume-file scope for this command.
///
/// Credentials that already name an org keep that scope, so an existing file
/// still matches. An API-key record with no org metadata is scoped by the
/// authenticated org and user. Sharing `org:unknown` would let the next key
/// overwrite the first account's in-flight request.
pub(crate) async fn template_deploy_resume_scope(
    api: &ApiClient,
    creds: &config::Credentials,
    cli_config: &config::CliConfig,
) -> Result<String, Box<dyn std::error::Error>> {
    if !enclava_cli::template_deploy_retry::template_deploy_identity_is_empty(
        creds.active_org_id.as_deref(),
        cli_config.org_id.as_deref(),
        creds.active_org_name.as_deref(),
        cli_config.org.as_deref(),
    ) {
        return Ok(enclava_cli::template_deploy_retry::template_deploy_scope(
            creds.active_org_id.as_deref(),
            cli_config.org_id.as_deref(),
            creds.active_org_name.as_deref(),
            cli_config.org.as_deref(),
            api.api_base(),
        ));
    }
    let me = api.get_current_user().await.map_err(|err| {
        format!(
            "could not resolve the authenticated org for template-deploy resume state, so this API key was not given a shared scope: {err}"
        )
    })?;
    let identity = enclava_cli::template_deploy_retry::AuthenticatedResumeIdentity {
        org_id: Some(me.active_org.id.as_str()),
        org_name: Some(me.active_org.name.as_str()),
        user_id: Some(me.user_id.as_str()),
    };
    enclava_cli::template_deploy_retry::template_deploy_scope_for_credentials(
        creds.active_org_id.as_deref(),
        cli_config.org_id.as_deref(),
        creds.active_org_name.as_deref(),
        cli_config.org.as_deref(),
        Some(&identity),
        api.api_base(),
    )
    .map_err(|err| err.into())
}

fn template_create_app_request(
    template: &HostedTemplate,
    instance_name: &str,
    bootstrap_pubkey_hash: Option<&str>,
) -> Result<CreateAppRequest, Box<dyn std::error::Error>> {
    let signer_identity_subject =
        required_template_value(template.signer_subject.as_deref(), "signer_subject")?;
    let signer_identity_issuer =
        required_template_value(template.signer_issuer.as_deref(), "signer_issuer")?;
    Ok(CreateAppRequest {
        name: instance_name.to_string(),
        port: template.port,
        image: None,
        unlock_mode: template.unlock_mode.clone(),
        bootstrap_pubkey_hash: bootstrap_pubkey_hash.map(str::to_string),
        storage_size: template.resources.storage.clone(),
        tls_storage_size: template.resources.tls_storage.clone(),
        storage_paths: template.storage_paths.clone(),
        cpu: template.resources.cpu.clone(),
        memory: template.resources.memory.clone(),
        services: Vec::<ServiceSpec>::new(),
        health_check_enabled: false,
        health_path: template.health_path.clone(),
        health_interval: template.health_interval,
        health_timeout: template.health_timeout,
        signer_identity_subject: Some(signer_identity_subject),
        signer_identity_issuer: Some(signer_identity_issuer),
        egress_allowlist: template.egress_allowlist.clone(),
        egress_mode: Some(template.egress_mode.clone()),
    })
}

struct PeekedBootstrapKey {
    hash: String,
    private_key_hex: String,
    org_name: String,
}

/// Hash the key ownership claim will use, without creating a seed, registering
/// a keyring, or writing the bootstrap key.
///
/// The saved per-app key is preferred when its hash is the one in the signed
/// request: claim reads that file before it derives from the recovery seed, so
/// a removed or replaced seed must not hide a key that can still finish the
/// deploy. A saved key that does not match falls back to the seed, so a
/// previous overwrite can still be restored. `None` means neither source can
/// be read. That must not be treated as a match, and it must not mint a new
/// seed before selection decides whether the old descriptor will be replayed.
async fn peek_password_bootstrap_key(
    api: &ApiClient,
    paths: &CliPaths,
    instance_name: &str,
    stored_hash: Option<&str>,
) -> Result<Option<PeekedBootstrapKey>, Box<dyn std::error::Error>> {
    let active = resolve_current_user_org(api).await?;
    let saved = read_saved_bootstrap_peek(paths, &active.org_name, instance_name)?;
    // The seed may be broken, removed, or replaced. That error must not
    // pre-empt a saved key answering the signed request: the source decision
    // below prefers the saved file in exactly that case (#402).
    let derived = derive_peek_from_seed(paths, active.org_id, &active.org_name, instance_name);
    let source = enclava_cli::template_deploy_retry::password_resume_key_source_seed_fallible(
        saved.as_ref().map(|key| key.hash.as_str()),
        derived
            .as_ref()
            .ok()
            .and_then(|key| key.as_ref())
            .map(|key| key.hash.as_str()),
        derived.is_err(),
        stored_hash,
    );
    let source = match source {
        Ok(source) => source,
        // Neither a matching saved key nor a readable seed answers the
        // signed request; surface the seed error.
        Err(enclava_cli::template_deploy_retry::SeedError) => {
            return Err(match derived {
                Err(error) => error,
                Ok(_) => "recovery seed derivation failed".into(),
            });
        }
    };
    Ok(match source {
        Some(enclava_cli::template_deploy_retry::PasswordResumeKeySource::Saved) => saved,
        Some(enclava_cli::template_deploy_retry::PasswordResumeKeySource::Derived) => {
            derived.ok().flatten()
        }
        None => None,
    })
}

fn read_saved_bootstrap_peek(
    paths: &CliPaths,
    org_name: &str,
    instance_name: &str,
) -> Result<Option<PeekedBootstrapKey>, Box<dyn std::error::Error>> {
    let key_path = paths.bootstrap_key_path(org_name, instance_name);
    if !key_path.exists() {
        return Ok(None);
    }
    let private_key_hex = std::fs::read_to_string(&key_path)?;
    let private_key_bytes: [u8; 32] = hex::decode(private_key_hex.trim())?
        .try_into()
        .map_err(|_| "bootstrap key must be 32 bytes (64 hex chars)")?;
    Ok(Some(peeked_from_seed(
        org_name,
        private_key_bytes,
        private_key_hex.trim(),
    )))
}

fn derive_peek_from_seed(
    paths: &CliPaths,
    org_id: uuid::Uuid,
    org_name: &str,
    instance_name: &str,
) -> Result<Option<PeekedBootstrapKey>, Box<dyn std::error::Error>> {
    let Some(seed) = keys::load_recovery_seed(paths)? else {
        return Ok(None);
    };
    let app_seed = keys::derive_app_bootstrap_seed(org_id, instance_name, &seed)?;
    Ok(Some(peeked_from_seed(
        org_name,
        app_seed,
        &hex::encode(app_seed),
    )))
}

fn peeked_from_seed(
    org_name: &str,
    app_seed: [u8; 32],
    private_key_hex: &str,
) -> PeekedBootstrapKey {
    let signing_key = SigningKey::from_bytes(&app_seed);
    PeekedBootstrapKey {
        hash: hex::encode(Sha256::digest(signing_key.verifying_key().to_bytes())),
        private_key_hex: private_key_hex.to_string(),
        org_name: org_name.to_string(),
    }
}

async fn derive_template_bootstrap_key(
    api: &ApiClient,
    paths: &CliPaths,
    instance_name: &str,
) -> Result<PeekedBootstrapKey, Box<dyn std::error::Error>> {
    let (org_id, org_name, _) = ensure_manual_deploy_keyring(api, paths, false).await?;
    let seed = keys::load_or_create_recovery_seed(paths)?;
    let app_seed = keys::derive_app_bootstrap_seed(org_id, instance_name, &seed)?;
    let signing_key = SigningKey::from_bytes(&app_seed);
    Ok(PeekedBootstrapKey {
        hash: hex::encode(Sha256::digest(signing_key.verifying_key().to_bytes())),
        private_key_hex: hex::encode(app_seed),
        org_name,
    })
}

async fn template_bootstrap_pubkey_hash(
    api: &ApiClient,
    paths: &CliPaths,
    template: &HostedTemplate,
    instance_name: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if template.unlock_mode != "password" {
        return Ok(None);
    }
    let derived = derive_template_bootstrap_key(api, paths, instance_name).await?;
    config::save_bootstrap_key(
        paths,
        &derived.org_name,
        instance_name,
        &derived.private_key_hex,
    )?;
    Ok(Some(derived.hash))
}

pub(crate) fn template_app_config(template: &HostedTemplate, instance_name: &str) -> AppConfig {
    AppConfig {
        app: AppSection {
            name: instance_name.to_string(),
            port: template.port,
            command: template.command.clone(),
        },
        storage: StorageSection {
            unknown: Default::default(),
            paths: template.storage_paths.clone(),
            size: template.resources.storage.clone(),
            tls_size: template.resources.tls_storage.clone(),
        },
        unlock: UnlockSection {
            mode: template.unlock_mode.clone(),
        },
        services: HashMap::new(),
        resources: ResourcesSection {
            unknown: Default::default(),
            cpu: template.resources.cpu.clone(),
            memory: template.resources.memory.clone(),
        },
        // This config is signed for `template deploy` and `partner`. A
        // catalogue default is not the customer's own choice, so it carries
        // no health check; only the customer's enclava.toml does.
        health: None,
        // Template egress travels on the template deploy request, not here.
        egress: Default::default(),
        unknown: HashMap::new(),
    }
}

pub(crate) fn template_workload_security_profile(
    template: &HostedTemplate,
) -> Result<WorkloadSecurityProfile, Box<dyn std::error::Error>> {
    template
        .workload_security_profile
        .as_deref()
        .unwrap_or("restricted")
        .parse()
        .map_err(|error: String| error.into())
}

fn required_template_value(
    value: Option<&str>,
    field: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("template metadata is missing required `{field}`").into())
}

fn template_key<'a>(
    template: &'a HostedTemplate,
    key: &str,
) -> Option<&'a HostedTemplateConfigKey> {
    template_customer_config_keys(template).find(|entry| entry.key == key)
}

fn template_customer_config_keys<'a>(
    template: &'a HostedTemplate,
) -> impl Iterator<Item = &'a HostedTemplateConfigKey> + 'a {
    template.config_keys.iter().filter(|entry| {
        !template
            .paas_managed_config_keys
            .iter()
            .any(|managed| managed == &entry.key)
    })
}

fn template_required_inputs(template: &HostedTemplate) -> Option<String> {
    template_input_summary(template, true)
}

fn template_optional_inputs(template: &HostedTemplate) -> Option<String> {
    template_input_summary(template, false)
}

fn template_paas_managed_config_summary(template: &HostedTemplate) -> Option<String> {
    if template.paas_managed_config_keys.is_empty() {
        None
    } else {
        Some(
            template
                .paas_managed_config_keys
                .iter()
                .map(|key| {
                    if key == "NGROK_AUTHTOKEN" {
                        "NGROK_AUTHTOKEN (PaaS-owned; sourced from PaaS deployment env DEBIAN_SSH_NGROK_AUTHTOKEN)"
                            .to_string()
                    } else {
                        key.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(", "),
        )
    }
}

fn template_input_summary(template: &HostedTemplate, required: bool) -> Option<String> {
    let labels = template_customer_config_keys(template)
        .filter(|entry| entry.required == required)
        .map(template_input_label)
        .collect::<Vec<_>>();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(", "))
    }
}

fn template_input_label(entry: &HostedTemplateConfigKey) -> String {
    if entry
        .validation
        .as_ref()
        .and_then(|validation| validation.example.as_ref())
        .is_some()
        && entry
            .validation
            .as_ref()
            .and_then(|validation| validation.format.as_deref())
            == Some("ngrok_tcp_url")
    {
        return format!(
            "{} (auto-reserved; optional --stable-ssh-endpoint)",
            entry.label
        );
    }
    entry.label.clone()
}

fn stored_stable_endpoint_from_app(
    app: &AppResponse,
) -> Result<String, Box<dyn std::error::Error>> {
    if !app
        .template_slug
        .as_deref()
        .is_some_and(is_supported_stable_ssh_template)
    {
        return Err(
            "Stable SSH endpoint command lookup is only available for Debian SSH apps with stable SSH endpoints".into(),
        );
    }
    let Some(endpoint) = app.template_expected.stable_ssh_endpoint.as_deref() else {
        return Err(
            "Hosted Debian SSH app is missing its stored stable SSH endpoint expectation; redeploy the template so PaaS reserves a stable SSH endpoint"
                .into(),
        );
    };
    if endpoint.trim().is_empty() {
        return Err(
            "Hosted Debian SSH app is missing its stored stable SSH endpoint expectation; redeploy the template so PaaS reserves a stable SSH endpoint"
                .into(),
        );
    }
    match normalize_stable_ssh_endpoint(endpoint) {
        Ok(normalized) if endpoint == normalized => Ok(normalized),
        _ => Err(
            "Hosted Debian SSH app has invalid stored stable SSH endpoint expectation; redeploy the template so PaaS reserves a stable SSH endpoint"
                .into(),
        ),
    }
}

fn stored_stable_endpoint_from_template_instance_response(
    response: &TemplateInstanceResponse,
    submitted_endpoint: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let endpoint = response
        .app
        .template_expected
        .stable_ssh_endpoint
        .as_deref()
        .ok_or(
            "PaaS template response did not include its stored stable SSH endpoint expectation",
        )?;
    if endpoint.trim().is_empty() {
        return Err(
            "PaaS template response did not include its stored stable SSH endpoint expectation"
                .into(),
        );
    }
    let normalized = normalize_stable_ssh_endpoint(endpoint)
        .map_err(|_| "PaaS template response included an invalid stored stable SSH endpoint")?;
    if endpoint != normalized {
        return Err(
            "PaaS template response included a non-canonical stored stable SSH endpoint".into(),
        );
    }
    if let Some(submitted_endpoint) = submitted_endpoint {
        let submitted = normalize_stable_ssh_endpoint(submitted_endpoint)
            .map_err(|_| "submitted stable SSH endpoint is invalid")?;
        if normalized != submitted {
            return Err(format!(
                "PaaS stored stable SSH endpoint {normalized} does not match submitted --stable-ssh-endpoint {submitted}"
            )
            .into());
        }
    }
    Ok(normalized)
}

fn stable_ssh_endpoint_hint(template: &HostedTemplate) -> Option<String> {
    let entry = template_customer_config_keys(template).find(|entry| {
        entry.key == "NGROK_TCP_URL"
            || entry
                .validation
                .as_ref()
                .and_then(|validation| validation.format.as_deref())
                == Some("ngrok_tcp_url")
    })?;
    let example = entry
        .validation
        .as_ref()
        .and_then(|validation| validation.example.as_deref())
        .unwrap_or("6.tcp.eu.ngrok.io:17958");
    Some(format!(
        "PaaS reserves one automatically; pass --stable-ssh-endpoint {example} only to import an existing reserved endpoint"
    ))
}

fn ssh_command_stable_endpoint<'a>(
    explicit: Option<&'a str>,
    stored: &'a str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    let Some(explicit) = explicit else {
        return Ok(stored);
    };
    if explicit == stored {
        return Ok(stored);
    }
    Err(format!(
        "--stable-ssh-endpoint {explicit} does not match the PaaS-stored stable SSH endpoint {stored}; omit --stable-ssh-endpoint to use the stored expectation or redeploy with the intended endpoint"
    )
    .into())
}

pub(crate) fn normalize_slug(value: &str) -> Result<String, Box<dyn std::error::Error>> {
    let slug = value.trim().to_ascii_lowercase();
    if slug.len() < 2
        || slug.len() > 63
        || !slug.bytes().any(|byte| byte.is_ascii_lowercase())
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || slug.starts_with('-')
        || slug.ends_with('-')
    {
        Err("instance name must be 2-63 letters, numbers, or hyphens".into())
    } else {
        Ok(slug)
    }
}

pub(crate) fn is_supported_stable_ssh_template(slug: &str) -> bool {
    matches!(slug, DEBIAN_SSH_NGROK_TEMPLATE | DEBIAN_SSH_FRP_TEMPLATE)
}

fn template_create_config(explicit_stable_endpoint: Option<&str>) -> serde_json::Value {
    match explicit_stable_endpoint {
        Some(endpoint) => serde_json::json!({ "NGROK_TCP_URL": endpoint }),
        None => serde_json::json!({}),
    }
}

const DEBIAN_SSH_CONFIG_KEY: &str = "DEBIAN_SSH_AUTHORIZED_KEYS";

/// Build the customer config pairs a template deploy delivers to the TEE
/// config channel: the SSH key (dedicated flags, kept first) plus every
/// `--set`/`--set-file` entry, validated against the template's declared
/// customer config keys. With no catalog entry (a removed template replayed
/// from its stored request) entries pass through unvalidated.
fn template_customer_config_pairs<'a>(
    template: Option<&HostedTemplate>,
    public_keys: &'a str,
    set_pairs: &'a [(String, String)],
) -> Result<Vec<(&'a str, String)>, Box<dyn std::error::Error>> {
    let declared_ssh = template.is_none_or(|t| template_key(t, DEBIAN_SSH_CONFIG_KEY).is_some());
    if !declared_ssh && !public_keys.trim().is_empty() {
        return Err(
            "this template does not take SSH public keys; pass its config keys with --set/--set-file"
                .into(),
        );
    }
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if declared_ssh && (template.is_some() || !public_keys.is_empty()) {
        pairs.push((DEBIAN_SSH_CONFIG_KEY, public_keys.to_string()));
    }
    for (key, value) in set_pairs {
        if key.trim().is_empty() {
            return Err("config key must not be empty".into());
        }
        if pairs.iter().any(|(existing, _)| existing == key) {
            return Err(format!("config key {key} passed more than once").into());
        }
        if let Some(entry) = template.and_then(|t| template_key(t, key)) {
            if entry.generated {
                return Err(format!(
                    "config key {key} is platform-generated and delivered by the platform; use \
                     its dedicated flag instead (stable SSH endpoints: --stable-ssh-endpoint)"
                )
                .into());
            }
            if entry.input_type == "ssh_public_keys" {
                validate_ssh_public_keys(value, Some(entry))?;
            } else {
                // A bare key with no metadata still gets a sane ceiling so a
                // malformed --set cannot flood the TEE config channel.
                let max_bytes = entry
                    .validation
                    .as_ref()
                    .and_then(|v| v.max_bytes)
                    .unwrap_or(32 * 1024);
                if value.len() > max_bytes as usize {
                    return Err(format!("{key} must be {max_bytes} bytes or smaller").into());
                }
                if let Some(max_items) = entry.validation.as_ref().and_then(|v| v.max_items) {
                    let lines = value.lines().filter(|line| !line.trim().is_empty()).count();
                    if lines > max_items as usize {
                        return Err(format!("{key} must have at most {max_items} entries").into());
                    }
                }
            }
        } else if template.is_some() {
            return Err(format!("template does not declare config key {key}").into());
        }
        pairs.push((key.as_str(), value.clone()));
    }
    Ok(pairs)
}

/// Declared customer keys a fresh deploy must supply: required, not
/// generated, no declared default. PaaS-managed keys are excluded (the
/// platform delivers those) and the SSH key is excluded (its own flags
/// enforce it). A resume/replay is checked against the accepted request
/// instead — the live catalog may have grown requirements since.
fn missing_required_config_keys<'a>(
    template: Option<&'a HostedTemplate>,
    set_pairs: &[(String, String)],
) -> Vec<&'a str> {
    let Some(template) = template else {
        return Vec::new();
    };
    template_customer_config_keys(template)
        .filter(|entry| {
            entry.required
                && !entry.generated
                && entry.default_value.is_none()
                && entry.key != DEBIAN_SSH_CONFIG_KEY
                && !set_pairs.iter().any(|(key, _)| key == &entry.key)
        })
        .map(|entry| entry.key.as_str())
        .collect()
}

/// Config keys the accepted deploy delivered but this retry omits. The
/// stored request keeps key names, never values, so a resumed redeploy must
/// re-supply the same keys or the replacement workload comes up without
/// them. Keys the catalog gained after acceptance are Fresh-only and are
/// not demanded here.
fn missing_replayed_config_keys(stored_keys: &[String], pairs: &[(&str, String)]) -> Vec<String> {
    stored_keys
        .iter()
        .filter(|key| !pairs.iter().any(|(pair_key, _)| pair_key == key))
        .cloned()
        .collect()
}

/// Fail closed when a `secret: true` config key is passed inline: `--set`
/// values land in shell history and process listings. Secrets are
/// file-sourced (`--set-file KEY=PATH`), matching the secrets protocol.
fn reject_inline_secret_config_keys(
    template: Option<&HostedTemplate>,
    inline_set_entries: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in inline_set_entries {
        let (key, _) = entry
            .split_once('=')
            .ok_or_else(|| format!("invalid config format '{entry}': expected KEY=VALUE"))?;
        if let Some(config_key) = template.and_then(|t| template_key(t, key))
            && config_key.secret
        {
            return Err(format!(
                "config key {key} is marked secret; pass it with --set-file {key}=<PATH> so the \
                 value never touches the command line"
            )
            .into());
        }
    }
    Ok(())
}

/// Wait for the password-mode TEE bootstrap endpoint to accept a claim.
///
/// `hold_deadline` bounds the whole loop and each poll sleep on a held
/// redeploy so the release reserve survives. Every in-flight PaaS request
/// and TEE probe is bounded by `wait_deadline` — the tighter of the roll
/// hold and `max_wait` — matching the channel probes below: the API
/// client's own 900 s cap and the probe client's timeout would otherwise
/// let one stalled call run past the roll hold or a shorter requested
/// budget. A cut is never a failure outcome; the wait's own expiry reports
/// the timeout. `None` on unheld deploys keeps the unbounded loop bound.
async fn wait_for_template_bootstrap_endpoint(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    max_wait: Duration,
    hold_deadline: Option<Instant>,
    pb: &ProgressBar,
    timings: &DeployTimings<impl Fn(&[u8]) -> std::io::Result<()>>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let poll_interval = Duration::from_secs(3);
    let deployment_id = deployment.deployment_id;
    let start = Instant::now();
    // The hold deadline caps the whole wait, not just in-flight requests,
    // so the release reserve survives; unheld deploys keep start + max_wait.
    let wait_deadline = hold_deadline.map_or(start + max_wait, |hold| hold.min(start + max_wait));
    let mut tee = None;
    let mut history = DeploymentHistoryProbe::new();

    loop {
        // Check the wait deadline before polling deployment history: once
        // the budget is gone the wait must return instead of issuing one
        // more request that could outlive it (cap#220 review).
        if Instant::now() >= wait_deadline {
            pb.abandon_with_message("TEE ownership timed out");
            return Err(format!(
                "TEE ownership for app {app_name} did not become ready within {}; run `enclava status --app {app_name}` for the latest state",
                format_duration(max_wait)
            )
            .into());
        }
        // Fail fast on a terminalized deployment before any endpoint fetch
        // (#18). Every request in this loop is cut at the finite per-attempt
        // budget, so a stalled response can never consume the wait (cap#220
        // review).
        fail_if_template_deployment_failed(
            api,
            app_name,
            deployment_id,
            wait_deadline,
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
            // A deadline cut is indistinguishable from a transient failure:
            // the loop's own expiry check reports the wait timeout.
            let acquired = match bounded_wait_attempt(
                wait_deadline,
                timings.run(
                    DeployPhase::BootstrapEndpointAcquisition,
                    api.get_unlock_endpoint(app_name),
                ),
            )
            .await
            {
                Some(Ok(endpoint)) => Some(endpoint),
                Some(Err(error)) if should_retry_template_bootstrap_endpoint_error(&error) => None,
                Some(Err(error)) => return Err(error.into()),
                None => None,
            };
            match acquired {
                Some(endpoint) => {
                    tee = Some(TeeClient::new_for_ownership_probe_with_resolve_ip(
                        &endpoint.tee_url,
                        endpoint.tee_resolve_ip,
                    ));
                }
                None => {
                    pb.set_message(timed_progress(
                        "TEE ownership: waiting for claim endpoint",
                        start.elapsed(),
                        max_wait,
                    ));
                    let _ = timings
                        .run(DeployPhase::BootstrapPollSleep, async {
                            tokio::time::sleep(bounded_phase(Some(wait_deadline), poll_interval))
                                .await;
                            Ok::<(), std::convert::Infallible>(())
                        })
                        .await;
                    continue;
                }
            }
        }

        let tee = tee
            .as_ref()
            .expect("TEE client must exist after endpoint acquisition");
        match bounded_wait_attempt(
            wait_deadline,
            timings.run(DeployPhase::BootstrapAttestation, tee.attest_receipt_key()),
        )
        .await
        {
            Some(Ok((_attestation, attested_tee))) => {
                match bounded_wait_attempt(
                    wait_deadline,
                    timings.run(
                        DeployPhase::BootstrapChallenge,
                        attested_tee.bootstrap_challenge(),
                    ),
                )
                .await
                {
                    Some(Ok(_))
                        if deployment.matches_launch_identity(
                            attested_tee.verified_launch_identity().as_ref(),
                        ) =>
                    {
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
                                wait_deadline,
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
                    }
                    Some(Err(_)) => {
                        // One safe status read decides the challenge-failure
                        // fallback: a terminal diagnostic is never masked by a
                        // claimed ownership state.
                        match timings
                            .run(
                                DeployPhase::BootstrapStateFallback,
                                attested_tee.bootstrap_status_within(terminal_diagnostic_budget(
                                    Some(wait_deadline),
                                )),
                            )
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
                                            wait_deadline,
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
                    // An old unclaimed guest or an expired read must not authorize a new claim.
                    Some(Ok(_)) | None => {
                        pb.set_message(timed_progress(
                            "TEE ownership: waiting for claim endpoint",
                            start.elapsed(),
                            max_wait,
                        ));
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

        let _ = timings
            .run(DeployPhase::BootstrapPollSleep, async {
                tokio::time::sleep(bounded_phase(Some(wait_deadline), poll_interval)).await;
                Ok::<(), std::convert::Infallible>(())
            })
            .await;
    }
}

pub(crate) fn should_retry_template_bootstrap_endpoint_error(error: &ApiError) -> bool {
    match error {
        ApiError::Http(error) => should_retry_api_transport_error(error),
        // A body that fails to decode or breaches the size cap will not
        // improve on retry: the API response itself is bad.
        ApiError::Decode(_) | ApiError::ResponseTooLarge(_) => false,
        ApiError::Api { status, code, .. } => match (*status, code.as_deref()) {
            (409, Some("cap_app_sync_pending")) => true,
            (
                _,
                Some("cap_app_sync_pending" | "cap_response_invalid" | "not_implemented_hosted"),
            ) => false,
            (status, _) => matches!(status, 408 | 425 | 429 | 500..=599),
        },
        ApiError::NotAuthenticated => false,
    }
}

pub(crate) fn should_retry_api_transport_error(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect() || error.is_request()
}

/// Deployment identity for template config delivery.
struct DeliverTemplateConfigTarget<'a> {
    instance_name: &'a str,
    deployment: DeploymentWait<'a>,
    /// Caller-supplied deploy metadata: a password-mode TEE that relocked
    /// during the roll is waiting on the owner, so the delivery extends its
    /// budget and says so instead of surfacing a raw 423. Auto-unlock apps
    /// self-unlock and keep the default budget.
    password_mode: bool,
    owner_wait_budget: Duration,
    /// Absolute deadline for a held redeploy: every request the delivery
    /// makes is bounded by it, so a stalled write cannot outlive the roll
    /// hold — including auto-unlock deliveries and password-mode requests
    /// before the first lock response, which the owner-wait alone does not
    /// bound. `None` on unheld deploys.
    hold_deadline: Option<Instant>,
    progress: &'a ProgressBar,
    /// Output mode for operator notices: `--timings` owns stderr as a
    /// JSONL stream, so notices ride it as structured events instead of
    /// free-form text. Caller-supplied deploy metadata.
    timings_mode: bool,
}

async fn deliver_template_config_with_retry(
    api: &ApiClient,
    target: DeliverTemplateConfigTarget<'_>,
    tee: &mut TeeClient,
    config_token: &mut String,
    tee_url: &mut String,
    tee_resolve_ip: &mut Option<std::net::IpAddr>,
    pairs: &[(&str, String)],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut delivery = TemplateConfigDeliveryState {
        api,
        tee,
        instance_name: target.instance_name,
        deployment: target.deployment,
        config_token,
        tee_url,
        tee_resolve_ip,
        terminal_probe_at: None,
        locked_since: None,
        password_mode: target.password_mode,
        owner_wait_budget: target.owner_wait_budget,
        hold_deadline: target.hold_deadline,
        delivery_started: Instant::now(),
        progress: target.progress,
        owner_wait_announced: false,
        post_lock_note_printed: false,
        timings_mode: target.timings_mode,
        observed_lock: false,
        engaged_deadline: None,
        init_preparing: false,
    };
    // Phase 1: every value reaches the TEE store before any metadata sync,
    // so a slow or failing sync cannot consume the write budget of the keys
    // behind it.
    for (index, (key, value)) in pairs.iter().enumerate() {
        if let Err(error) = delivery.set_key(key, value).await {
            // The unlock prescription follows the error that terminated the
            // delivery, not the (sticky) wait history: a terminal 403 from a
            // token refresh or an attestation failure is not repaired by
            // unlocking, and prescribing it would bury the real cause.
            let owner_blocked = delivery.password_mode
                && (error
                    .downcast_ref::<TeeError>()
                    .is_some_and(is_locked_template_config_error)
                    || (error.downcast_ref::<OwnerWaitDeadlineExceeded>().is_some()
                        && delivery.owner_wait_ever_engaged()));
            // Values already stored still get their metadata sync so
            // `config get` reflects them; the write error stays primary and
            // an incomplete batch still must not release the roll.
            for (stored_key, _) in &pairs[..index] {
                let _ = sync_template_config_key_with_retry(
                    api,
                    target.instance_name,
                    stored_key,
                    delivery.request_deadline(),
                )
                .await;
            }
            return Err(undelivered_template_config_error(
                target.instance_name,
                &pairs[index..],
                error.as_ref(),
                owner_blocked,
            )
            .into());
        }
    }
    // Phase 2: platform metadata for the stored values. Failures are
    // collected: every value is already in the TEE store, so the caller's
    // release decision is safe with the whole batch done.
    let mut sync_failures: Vec<String> = Vec::new();
    for (key, _) in pairs.iter() {
        if let Err(error) = sync_template_config_key_with_retry(
            api,
            target.instance_name,
            key,
            delivery.request_deadline(),
        )
        .await
        {
            // Distinct failure class from an undelivered value: the value is
            // in the TEE store; only the platform's key metadata lags.
            sync_failures.push(format!("{key}: {error}"));
        }
    }
    if !sync_failures.is_empty() {
        return Err(TemplateConfigStoredSyncFailed(format!(
            "config values delivered to the TEE store, but the platform key sync failed for {}. \
             The platform may not report these keys as managed until a later sync succeeds.",
            sync_failures.join("; ")
        ))
        .into());
    }
    Ok(())
}

/// Name every key the terminal failure abandons, with the recovery path.
/// The deployment itself keeps running on the previous config, so the
/// operator must know exactly what did not land and how to re-deliver it.
/// The unlock prescription is reserved for an owner-blocked (persistent
/// password-mode lock) failure; other causes get the plain re-delivery path
/// so the reported error stays the actionable signal.
#[derive(Debug)]
struct TemplateConfigStoredSyncFailed(String);

impl std::fmt::Display for TemplateConfigStoredSyncFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for TemplateConfigStoredSyncFailed {}

fn undelivered_template_config_error(
    instance_name: &str,
    undelivered: &[(&str, String)],
    source: &(dyn std::error::Error + '_),
    owner_blocked: bool,
) -> String {
    let keys = undelivered
        .iter()
        .map(|(key, _)| *key)
        .collect::<Vec<_>>()
        .join(", ");
    let recovery = if owner_blocked {
        format!(
            "Unlock the TEE (`enclava unlock --app {instance_name}`), then re-deliver with \
             `enclava config set --app {instance_name} <KEY>=<VALUE>`."
        )
    } else {
        format!(
            "Once the reported cause is resolved, re-deliver with \
             `enclava config set --app {instance_name} <KEY>=<VALUE>`."
        )
    };
    format!(
        "customer config NOT delivered: {keys}. The deployment continues without them \
         (a redeploy keeps running its previous config; a first deploy stores no values \
         at all). {recovery} {CONFIG_APPLICATION_NOTE} Last error: {source}"
    )
}

struct TemplateConfigDeliveryState<'a> {
    api: &'a ApiClient,
    tee: &'a mut TeeClient,
    instance_name: &'a str,
    deployment: DeploymentWait<'a>,
    config_token: &'a mut String,
    tee_url: &'a mut String,
    tee_resolve_ip: &'a mut Option<std::net::IpAddr>,
    terminal_probe_at: Option<Instant>,
    /// When the TEE last started reporting `423 locked` without interruption
    /// before the owner-wait engaged. Cleared by non-locked outcomes while
    /// still unengaged (flapping rollout noise must not accumulate
    /// persistence); sticky once engaged.
    locked_since: Option<Instant>,
    password_mode: bool,
    owner_wait_budget: Duration,
    delivery_started: Instant,
    progress: &'a ProgressBar,
    owner_wait_announced: bool,
    post_lock_note_printed: bool,
    timings_mode: bool,
    /// Whether ANY locked response was observed this delivery, independent of
    /// the consecutive-lock window: a success after a lock raced the
    /// workload's boot regardless of intervening transient errors.
    observed_lock: bool,
    /// The phase deadline captured when the owner-wait first engaged.
    /// Sticky for the delivery: a successful write clears the lock window
    /// but must not discard the deadline the post-write sync still needs.
    engaged_deadline: Option<Instant>,
    /// The TEE last reported `423 init_not_ready`: it is unlocked and
    /// `enclava-init` is still formatting or opening the encrypted volumes,
    /// which takes minutes on a first boot. Bounds the delivery by
    /// `owner_wait_budget` instead of the attempt count. Survives transport
    /// and token errors; cleared by a locked response or a successful write.
    init_preparing: bool,
    /// Absolute deadline of a held redeploy's roll hold. Bounds every
    /// request the delivery makes, including auto-unlock deliveries and
    /// password-mode requests before the first lock response. `None` on
    /// unheld deploys.
    hold_deadline: Option<Instant>,
}

impl TemplateConfigDeliveryState<'_> {
    /// Stop the config-delivery retry loop promptly when the TEE this state
    /// is already attested to reports a terminal bootstrap failure. CAP must
    /// corroborate the expected deployment as the app's current one before
    /// and after the bounded status read, so a replaced TEE cannot abort a
    /// newer deployment's delivery; a failed read authorizes nothing.
    async fn terminal_bootstrap_stop(&mut self) -> Option<String> {
        if !tee_terminal_diagnostic_probe_due(&mut self.terminal_probe_at) {
            return None;
        }
        let diagnostic = terminal_diagnostic_probe_with_budget(
            self.api,
            self.instance_name,
            self.deployment,
            Some(self.tee),
            terminal_diagnostic_budget(self.request_deadline()),
        )
        .await?;
        Some(terminal_bootstrap_failure_message(
            self.instance_name,
            &diagnostic,
        ))
    }

    /// Whether the owner-wait applies (see
    /// `template_config_owner_wait_engaged`). Sticky for the phase once
    /// true: the TEE was verifiably owner-blocked, and a transport or
    /// token-refresh blip must not retract the guidance or end the wait.
    fn owner_wait_engaged(&self, now: Instant) -> bool {
        template_config_owner_wait_engaged(self.password_mode, self.locked_since, now)
    }

    /// Whether the owner-wait ever engaged during this delivery (the
    /// captured deadline is sticky). A candidate-only lock that never
    /// crossed the persistence threshold must not select unlock recovery.
    fn owner_wait_ever_engaged(&self) -> bool {
        self.engaged_deadline.is_some()
    }

    /// The delivery keeps retrying through the default attempt budget, and
    /// beyond it while the owner-wait is engaged and its budget lasts. A
    /// password-mode lock candidate that appeared late in the default
    /// window (e.g. transient rollout errors consumed most of it) gets
    /// grace to reach the persistence threshold rather than dying with the
    /// attempt budget mid-window. A TEE still preparing its storage is
    /// making progress, so it gets the same clock-bounded wait; `error` is
    /// consulted directly because it has not been noted yet.
    fn delivery_continues(&self, attempt: usize, error: &TeeError) -> bool {
        let now = Instant::now();
        let engaged = self.owner_wait_engaged(now);
        template_config_delivery_continues(
            attempt,
            engaged,
            self.delivery_started.elapsed() < self.owner_wait_budget,
            (self.password_mode && self.locked_since.is_some() && !engaged)
                || self.init_preparing
                || is_init_not_ready_template_config_error(error),
        )
    }

    /// An operator notice on a channel that never corrupts a machine
    /// stream: the bar when visible; under `--timings` stderr is the timing
    /// JSONL stream, so the notice rides it as a structured JSON event —
    /// kind plus a static, identifier-free action string. The operator-
    /// facing text embeds the deployment identifier the stream is designed
    /// to exclude, so it stays off it; the action still tells the operator
    /// how to unblock delivery (works for `--json --timings` too, where
    /// stdout holds the final JSON document); with a hidden bar and no
    /// `--timings`, stderr is free-form text.
    fn announce(&self, kind: &str, action: &str, line: &str) {
        if !self.progress.is_hidden() {
            self.progress.println(line);
        } else if self.timings_mode {
            let record = serde_json::json!({
                "event": "template_deploy_notice",
                "kind": kind,
                "action": action,
            });
            eprintln!("{record}");
        } else {
            eprintln!("{line}");
        }
    }

    /// Track locked persistence, and while the owner-wait is engaged keep a
    /// clocked guidance message on the progress bar (the same elapsed/total
    /// format every other wait phase renders — a silent retry loop is
    /// indistinguishable from an instant failure). Hidden bars never render
    /// `set_message`, so the engagement is also announced once on a free
    /// channel: the operator action must stay visible in non-interactive
    /// modes too.
    fn note_delivery_error(&mut self, error: &TeeError) {
        if is_init_not_ready_template_config_error(error) {
            // Positive evidence that the TEE is unlocked: end the lock
            // window, even an engaged one, so the unlock guidance goes away.
            self.init_preparing = true;
            self.locked_since = None;
        } else if is_locked_template_config_error(error) {
            self.init_preparing = false;
        }
        if self.init_preparing {
            self.progress.set_message(timed_progress(
                "Customer config: waiting for encrypted storage to be prepared",
                self.delivery_started.elapsed(),
                self.owner_wait_budget,
            ));
            return;
        }
        self.observed_lock |= is_locked_template_config_error(error);
        self.locked_since = template_config_next_locked_since(
            error,
            self.locked_since,
            self.owner_wait_engaged(Instant::now()),
        );
        self.update_guidance_surface();
    }

    /// Render the unlock guidance (clocked bar message + one announce)
    /// when the owner-wait is engaged. Called between retries and at the
    /// lock-persistence threshold wake, so a stalled in-flight request
    /// cannot leave the guidance invisible while the threshold passes.
    fn update_guidance_surface(&mut self) {
        if !self.owner_wait_engaged(Instant::now()) {
            return;
        }
        if self.engaged_deadline.is_none() {
            self.engaged_deadline = self.delivery_started.checked_add(self.owner_wait_budget);
        }
        let label = format!(
            "Customer config: TEE locked (password mode) — run `enclava unlock --app {}`",
            self.instance_name
        );
        self.progress.set_message(timed_progress(
            &label,
            self.delivery_started.elapsed(),
            self.owner_wait_budget,
        ));
        if !self.owner_wait_announced {
            self.owner_wait_announced = true;
            self.announce(
                "owner_wait_guidance",
                "run `enclava unlock --app <app>`; config delivery continues automatically",
                &format!("{label} — config delivery continues automatically."),
            );
        }
    }

    /// While a password-mode lock is still a candidate (persistence window
    /// running, not yet engaged), the instant the guidance threshold
    /// expires — the delivery wakes there even if the in-flight request is
    /// stalled.
    fn guidance_wake(&self) -> Option<Instant> {
        if !self.password_mode || self.engaged_deadline.is_some() {
            return None;
        }
        self.locked_since
            .map(|locked_since| locked_since + TEMPLATE_CONFIG_LOCKED_GUIDANCE_DELAY)
    }

    /// A write that succeeds after any `423 locked` observation may have
    /// missed the workload's boot: the operator's unlock starts the
    /// workload, and container creation races this delivery. The delivered
    /// value is guaranteed only from the NEXT boot, so say so once on a
    /// free channel.
    fn report_post_lock_delivery(&mut self) {
        if !self.observed_lock || self.post_lock_note_printed {
            return;
        }
        self.post_lock_note_printed = true;
        self.announce(
            "post_lock_boot_note",
            "delivered values apply at the workload's next boot",
            &format!("Config delivered while the TEE was unlocking: {CONFIG_APPLICATION_NOTE}"),
        );
    }

    /// The phase deadline for in-flight requests and nested retry helpers
    /// (token refresh, re-attestation, key-metadata sync): active while a
    /// password-mode lock is even a candidate (a stalled request must not
    /// outlive the budget waiting for the persistence threshold) and
    /// retained for the rest of the delivery once engaged — a successful
    /// write clears the lock window but not this deadline. A TEE still
    /// preparing its storage is bounded by the same budget. A held redeploy
    /// additionally bounds every request by the absolute hold deadline, so
    /// a stalled write cannot outlive the roll hold even while no
    /// password-mode lock state exists. Deliveries with neither pass `None`
    /// and keep today's exact behavior.
    fn request_deadline(&self) -> Option<Instant> {
        let owner_blocked =
            self.password_mode && (self.locked_since.is_some() || self.engaged_deadline.is_some());
        let owner_wait = if owner_blocked || self.init_preparing {
            self.engaged_deadline
                .or_else(|| self.delivery_started.checked_add(self.owner_wait_budget))
        } else {
            None
        };
        match (self.hold_deadline, owner_wait) {
            (Some(hold), Some(owner_wait)) => Some(hold.min(owner_wait)),
            (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
            (None, None) => None,
        }
    }

    async fn set_key(&mut self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            // The phase deadline bounds the in-flight request too (the API
            // client's own 900s cap would otherwise let one stalled write run
            // far past the phase budget), and while a lock is still a
            // candidate the loop also wakes when the guidance threshold
            // expires, so a stalled request cannot leave the unlock guidance
            // invisible while the threshold passes.
            let deadline = self.request_deadline();
            let wake = match (deadline, self.guidance_wake()) {
                (Some(deadline), Some(wake)) => Some(deadline.min(wake)),
                (deadline, wake) => deadline.or(wake),
            };
            let config_set = self.tee.config_set(key, value, self.config_token);
            let result = match wake {
                Some(wake) => match tokio::time::timeout(
                    wake.saturating_duration_since(Instant::now()),
                    config_set,
                )
                .await
                {
                    Ok(result) => result,
                    Err(_elapsed) => {
                        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                            if self.init_preparing {
                                return Err(INIT_NOT_READY_DEADLINE_MESSAGE.into());
                            }
                            return Err(OwnerWaitDeadlineExceeded.into());
                        }
                        // Threshold wake: surface the guidance, then re-issue
                        // the write (the stalled attempt is abandoned, not
                        // resumed).
                        self.update_guidance_surface();
                        template_config_sleep_until_retry(deadline).await;
                        continue;
                    }
                },
                None => config_set.await,
            };
            match result {
                Ok(()) => {
                    self.report_post_lock_delivery();
                    // A success is a non-locked outcome: the persistence
                    // window must not leak into the next key's delivery.
                    self.locked_since = None;
                    self.init_preparing = false;
                    return Ok(());
                }
                Err(error) if should_refresh_template_config_token(&error) => {
                    if !self.delivery_continues(attempt, &error) {
                        return Err(error.into());
                    }
                    self.note_delivery_error(&error);
                    let nested_deadline = self.request_deadline();
                    let refreshed = refresh_template_config_token_with_retry(
                        self.api,
                        self.instance_name,
                        key,
                        nested_deadline,
                    )
                    .await?;
                    let refreshed_tee_url =
                        refreshed_template_config_endpoint_url(&refreshed, self.tee_url)?;
                    let refreshed_tee_resolve_ip =
                        refreshed.tee_resolve_ip.or(*self.tee_resolve_ip);
                    if refreshed_tee_url != *self.tee_url
                        || refreshed_tee_resolve_ip != *self.tee_resolve_ip
                    {
                        let refreshed_tee = TeeClient::from_config_url_with_resolve_ip(
                            &refreshed_tee_url,
                            refreshed_tee_resolve_ip,
                        );
                        *self.tee =
                            attest_template_config_tee_with_retry(refreshed_tee, nested_deadline)
                                .await?;
                        *self.tee_url = refreshed_tee_url;
                        *self.tee_resolve_ip = refreshed_tee_resolve_ip;
                    }
                    *self.config_token = refreshed.token;
                    if let Some(message) = self.terminal_bootstrap_stop().await {
                        return Err(message.into());
                    }
                    template_config_sleep_until_retry(deadline).await;
                }
                Err(error) if should_retry_template_config_tee_error(&error) => {
                    if !self.delivery_continues(attempt, &error) {
                        return Err(error.into());
                    }
                    self.note_delivery_error(&error);
                    if let Some(message) = self.terminal_bootstrap_stop().await {
                        return Err(message.into());
                    }
                    template_config_sleep_until_retry(deadline).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

async fn attest_template_config_tee_with_retry(
    tee: TeeClient,
    deadline: Option<Instant>,
) -> Result<TeeClient, Box<dyn std::error::Error>> {
    let mut attempt = 0usize;
    let mut slow_connect_attempts = 0usize;
    loop {
        attempt += 1;
        // The deadline bounds the in-flight attestation too, not just
        // whether another iteration starts.
        let attest = tee.attest_receipt_key();
        let result = match deadline {
            Some(deadline) => match tokio::time::timeout(
                deadline.saturating_duration_since(Instant::now()),
                attest,
            )
            .await
            {
                Ok(result) => result,
                Err(_elapsed) => {
                    return Err(
                        "customer-config attestation deadline reached with the request still in flight"
                            .into(),
                    );
                }
            },
            None => attest.await,
        };
        match result {
            Ok((_attestation, attested_tee)) => return Ok(attested_tee),
            Err(error)
                if should_retry_template_config_tee_error(&error)
                    && template_config_nested_retry_continues(attempt, deadline) =>
            {
                // Slow connect attempts have their own, smaller budget so a
                // silently unreachable endpoint cannot stretch the loop past
                // the nominal window; fast-failure classes keep the full
                // attempt budget.
                if is_slow_template_config_attest_attempt(&error) {
                    slow_connect_attempts += 1;
                    if slow_connect_attempts >= TEMPLATE_CONFIG_SLOW_CONNECT_ATTEMPT_CAP {
                        return Err(error.into());
                    }
                }
                template_config_sleep_until_retry(deadline).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn sync_template_config_key_with_retry(
    api: &ApiClient,
    instance_name: &str,
    key: &str,
    deadline: Option<Instant>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        // The deadline bounds iteration and the in-flight request alike, so
        // a stalled sync cannot hold the deploy open past the phase budget
        // once the value is already stored.
        let sync = api.sync_config_key(instance_name, key, false);
        let result = match deadline {
            Some(deadline) => {
                match tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), sync)
                    .await
                {
                    Ok(result) => result,
                    Err(_elapsed) => {
                        return Err(format!(
                        "owner-wait deadline reached while syncing config key metadata for {key}"
                    )
                    .into());
                    }
                }
            }
            None => sync.await,
        };
        match result {
            Ok(()) => return Ok(()),
            Err(error)
                if should_retry_template_config_sync_error(&error)
                    && template_config_nested_retry_continues(attempt, deadline) =>
            {
                template_config_sleep_until_retry(deadline).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn managed_config_progress_message(
    ready: usize,
    total: usize,
    elapsed: Duration,
    timeout: Duration,
    receipt_pending: bool,
) -> String {
    // Receipt mode proves delivery only when the receipt lands (strict
    // receipt keeps every key unready), so a frozen 0/N counter is the
    // honest state — say what is pending instead of counting keys.
    let counted = if receipt_pending {
        "Platform config: delivering (awaiting this deploy's delivery receipt)".to_string()
    } else {
        counted_progress("Platform config", ready, total)
    };
    timed_progress(&counted, elapsed, timeout)
}

/// Snapshot each expected managed config key's stored `updated_at` before
/// the enqueue call. The freshness check in
/// `wait_for_paas_managed_config_keys` compares against this baseline; an
/// absent baseline entry marks the key as previously missing, so its first
/// appearance is fresh.
async fn snapshot_managed_key_updates(
    api: &ApiClient,
    instance_name: &str,
    deadline: Option<Instant>,
) -> Result<HashMap<String, Option<String>>, Box<dyn std::error::Error>> {
    let mut last_error = String::new();
    for _attempt in 0..3 {
        match bounded_request(deadline, api.list_config_keys(instance_name)).await {
            Some(Ok(response)) => {
                return Ok(response
                    .keys
                    .into_iter()
                    .map(|entry| (entry.key, Some(entry.updated_at)))
                    .collect());
            }
            Some(Err(error)) if should_retry_template_config_sync_error(&error) => {
                last_error = error.to_string();
                template_config_sleep_until_retry(deadline).await;
            }
            Some(Err(error)) => return Err(error.into()),
            None => {
                return Err("this phase's deadline was reached while snapshotting the platform-managed config keys; this command did not deliver customer config".into());
            }
        }
    }
    Err(format!(
        "platform-managed config status did not become available for the pre-enqueue snapshot: {last_error}; this command did not deliver customer config"
    )
    .into())
}

/// True when the observed `updated_at` is strictly newer than the
/// pre-enqueue snapshot. Equal timestamps cannot prove this deploy's value
/// arrived: the previous write stays indistinguishable and does not count.
/// Parseable timestamps compare as instants; unparseable values fall back
/// to a byte-level difference so a changed timestamp is still recognized.
fn managed_key_timestamp_is_newer(current: &str, previous: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(current),
        chrono::DateTime::parse_from_rfc3339(previous),
    ) {
        (Ok(current), Ok(previous)) => current > previous,
        _ => current != previous,
    }
}

/// Decide whether an observed managed key proves this call's delivery.
/// `delivered_receipt` is an authoritative receipt for this call — either
/// the enqueue response's own `delivered` status or a matching polled
/// `delivery_id` reporting `delivered`. A `queued` enqueue response never
/// satisfies a key. When `strict_receipt` is set (the enqueue returned a
/// `delivery_id`), only a matching receipt may release the key: an
/// unchanged or newly bumped `updated_at` cannot, because an older
/// in-flight delivery finishing after this call's enqueue would otherwise
/// release the hold with stale values.
fn managed_key_is_fresh(
    key: &str,
    baseline: &HashMap<String, Option<String>>,
    observed: &HashMap<String, String>,
    delivered_receipt: bool,
    strict_receipt: bool,
) -> bool {
    if delivered_receipt {
        return true;
    }
    if strict_receipt {
        return false;
    }
    match (
        baseline.get(key).and_then(Option::as_deref),
        observed.get(key),
    ) {
        // Absent before, present after: the write this call enqueued.
        (None, Some(_)) => true,
        // Present before: only a strictly newer timestamp counts.
        (Some(previous), Some(current)) => managed_key_timestamp_is_newer(current, previous),
        // Still absent, or a vanished baseline row — not fresh.
        _ => false,
    }
}

/// Wait for the PaaS to report every platform-managed config key freshly
/// delivered by this deploy's enqueue.
///
/// `baseline` is the pre-enqueue `updated_at` snapshot and
/// `delivered_receipt` is the enqueue response's `delivered` status; a key
/// is ready only when a receipt for this call covers it, it was absent
/// before and is present now, or its `updated_at` is strictly newer than
/// the snapshot. A pre-existing key whose timestamp did not change must
/// not satisfy the wait — that value predates this deploy and releasing on
/// it would roll the workload without the new config.
///
/// `delivery_id` is the enqueue response's delivery receipt. When PaaS
/// returns one, only this call's delivery reaching `delivered` may satisfy
/// a key: the timestamp fallback is disabled because an older in-flight
/// delivery finishing after this enqueue would bump `updated_at` with
/// values this call did not enqueue. `exhausted` or `cancelled` receipts
/// fail the wait immediately.
///
/// `hold_deadline` bounds the whole loop and each retry sleep on a held
/// redeploy: the API client's own 900 s cap would otherwise let one stalled
/// read run past the roll hold. Each in-flight read is bounded by this
/// wait's own `deadline` — the tighter of the roll hold and the requested
/// phase budget — so a stalled request cannot run past the hold or a
/// shorter `--ssh-timeout-seconds` and block the loop's expiry check. A cut
/// read surfaces this wait's own not-available timeout.
#[allow(clippy::too_many_arguments)]
async fn wait_for_paas_managed_config_keys(
    api: &ApiClient,
    instance_name: &str,
    expected_keys: &[String],
    deployment: DeploymentWait<'_>,
    timeout: Duration,
    hold_deadline: Option<Instant>,
    baseline: &HashMap<String, Option<String>>,
    delivered_receipt: bool,
    delivery_id: Option<&str>,
    progress: &ProgressBar,
    customer_config_stored: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let pending_customer_clause = managed_wait_customer_config_clause(customer_config_stored, true);
    let terminal_customer_clause =
        managed_wait_customer_config_clause(customer_config_stored, false);
    let deployment_id = deployment.deployment_id;
    let start = Instant::now();
    let deadline = hold_deadline.map_or(start + timeout, |hold| hold.min(start + timeout));
    let mut history = DeploymentHistoryProbe::new();
    let expected = expected_keys
        .iter()
        .map(|key| key.trim())
        .filter(|key| !key.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if expected.is_empty() {
        // Nothing to wait for -- but readiness alone must not end the wait
        // (cap#220 review follow-up): the success must be authorized by a
        // current deployment-state observation. Keep asking until one lands
        // or the wait deadline governs.
        loop {
            match reconcile_success_with_deployment_history(
                api,
                instance_name,
                deployment_id,
                deadline,
                &mut history,
            )
            .await?
            {
                SuccessGate::Confirmed => break,
                SuccessGate::Inconclusive => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "deployment state for app {instance_name} could not be confirmed within {}; inspect progress with `enclava status --app {instance_name}`",
                            format_duration(timeout)
                        )
                        .into());
                    }
                    tokio::time::sleep(template_config_delivery_retry_delay()).await;
                }
            }
        }
        return Ok(());
    }
    // The hold deadline caps the whole wait so a budget larger than the
    // remaining hold still stops at the hold, preserving the release
    // reserve. Unheld deploys keep start + timeout.
    // Bound every in-flight read in this loop by the wait's own `deadline`
    // — the tighter of the roll hold and the requested phase budget —
    // matching the terminal-diagnostic probe below. Bounding by the hold
    // alone lets a stalled request run until nearly the end of the hold
    // before the loop can enforce a shorter `--ssh-timeout-seconds`.
    let read_deadline = Some(deadline);
    let mut terminal_probe_at: Option<Instant> = None;
    let mut delivered_receipt = delivered_receipt;
    // Last observation, kept for the expiry report: reads are bounded by
    // `deadline`, so at the deadline the loop can no longer poll for fresh
    // counts before it must answer.
    let mut last_missing = expected.clone();

    progress.set_message(managed_config_progress_message(
        0,
        expected.len(),
        start.elapsed(),
        timeout,
        delivery_id.is_some() && !delivered_receipt,
    ));
    loop {
        // Enforce the phase deadline before each read: once reads are bounded
        // by `deadline`, a cut at the deadline is indistinguishable from an
        // expiry, so the expiry is reported here — with the last
        // observation's counts — and a cut read keeps its own in-flight
        // message.
        if Instant::now() >= deadline {
            return Err(format!(
                "platform config for app {instance_name} timed out after {} ({}/{} ready); {pending_customer_clause}; missing entries: {}; inspect progress with `enclava config get --app {instance_name}`",
                format_duration(timeout),
                expected.len() - last_missing.len(),
                expected.len(),
                last_missing.join(", ")
            )
            .into());
        }
        // Bounded by the wait's remaining budget (cap#220 review); the loop
        // deadline above already guarantees the budget is positive here.
        fail_if_template_deployment_failed(
            api,
            instance_name,
            deployment_id,
            deadline,
            &mut history,
        )
        .await?;
        report_swallowed_probe_error(&mut history, progress);

        // TLS provisioning starts around the claim, so a terminal bootstrap
        // diagnostic must stop this post-claim wait promptly. The probe is
        // bound to the expected deployment via CAP before and after the
        // attested read (an old deployment's TEE cannot abort a replacement),
        // only a verified attested read can authorize the stop, and no
        // automatic retry happens here.
        if tee_terminal_diagnostic_probe_due(&mut terminal_probe_at)
            && let Some(diagnostic) =
                deployment_bound_terminal_bootstrap_error(api, instance_name, deployment, deadline)
                    .await
        {
            progress.abandon_with_message("TEE bootstrap failed");
            return Err(terminal_bootstrap_failure_message(instance_name, &diagnostic).into());
        }
        // Poll this call's delivery receipt first: a matching `delivered`
        // satisfies every expected key regardless of metadata timestamps.
        if !delivered_receipt && let Some(receipt) = delivery_id {
            match poll_managed_delivery_status(api, instance_name, receipt, deadline).await? {
                ManagedDeliveryPoll::Delivered => delivered_receipt = true,
                ManagedDeliveryPoll::Pending => {}
                ManagedDeliveryPoll::Failed(status) => {
                    return Err(format!(
                        "platform config delivery for app {instance_name} reported `{status}`; {terminal_customer_clause}; redeploy to enqueue a fresh delivery"
                    )
                    .into());
                }
            }
        }
        match bounded_wait_attempt(deadline, api.list_config_keys(instance_name)).await {
            Some(Ok(response)) => {
                let observed = response
                    .keys
                    .into_iter()
                    .map(|entry| (entry.key, entry.updated_at))
                    .collect::<HashMap<_, _>>();
                let missing = expected
                    .iter()
                    .filter(|key| {
                        !managed_key_is_fresh(
                            key,
                            baseline,
                            &observed,
                            delivered_receipt,
                            delivery_id.is_some(),
                        )
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                let ready = expected.len() - missing.len();
                last_missing = missing.clone();
                progress.set_message(managed_config_progress_message(
                    ready,
                    expected.len(),
                    start.elapsed(),
                    timeout,
                    delivery_id.is_some() && !delivered_receipt,
                ));
                if missing.is_empty() {
                    // Readiness alone must not end the wait (cap#220 review
                    // follow-up): the success must be authorized by a
                    // current deployment-state observation, and an
                    // inconclusive one keeps the wait running (the
                    // enclosing deadline governs).
                    if let SuccessGate::Confirmed = reconcile_success_with_deployment_history(
                        api,
                        instance_name,
                        deployment_id,
                        deadline,
                        &mut history,
                    )
                    .await?
                    {
                        return Ok(());
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "platform config for app {instance_name} timed out after {} ({ready}/{} ready); {pending_customer_clause}; missing entries: {}; inspect progress with `enclava config get --app {instance_name}`",
                        format_duration(timeout),
                        expected.len(),
                        missing.join(", ")
                    )
                    .into());
                }
            }
            Some(Err(error)) if should_retry_template_config_sync_error(&error) => {
                progress.set_message(timed_progress(
                    "Platform config: status check retrying",
                    start.elapsed(),
                    timeout,
                ));
                if Instant::now() >= deadline {
                    return Err(format!(
                        "platform config status for app {instance_name} did not become available within {}: {error}; {pending_customer_clause}; retry `enclava config get --app {instance_name}`",
                        format_duration(timeout)
                    )
                    .into());
                }
            }
            Some(Err(error)) => return Err(error.into()),
            None if Instant::now() < deadline => {
                // The read was cut at the per-attempt budget with wait time
                // remaining (cap#220 review follow-up): a single stalled
                // read must not fail the whole wait, so retry on the next
                // tick exactly like a retryable transport error.
                progress.set_message(timed_progress(
                    "Platform config: status check retrying",
                    start.elapsed(),
                    timeout,
                ));
            }
            None => {
                return Err(format!(
                    "platform config status for app {instance_name} did not become available within {}: this wait's deadline was reached with the status read still in flight; {pending_customer_clause}; retry `enclava config get --app {instance_name}`",
                    format_duration(timeout)
                )
                .into());
            }
        }
        progress.tick();
        template_config_sleep_until_retry(read_deadline).await;
    }
}

/// One poll of this call's managed-config delivery receipt.
enum ManagedDeliveryPoll {
    /// The enqueued delivery reached the TEE: it satisfies every key.
    Delivered,
    /// Still queued or processing — keep waiting.
    Pending,
    /// The delivery exhausted or was cancelled; carries the status name.
    Failed(&'static str),
}

/// Read this call's delivery receipt once. Unknown or not-yet-observed
/// receipts are treated as still pending so a replica lag cannot stall the
/// wait, while retryable transport failures keep waiting under the normal
/// deadline handling. `deadline` bounds this read like every other
/// synchronous request in the wait: cut at the 60s per-attempt budget and
/// never beyond the wait's remaining time (cap#220 review follow-up — a
/// stalled delivery-status read must not hold the loop until the client's
/// 900s request timeout). A read cut at the per-attempt budget with wait
/// time remaining is reported as pending: the caller's loop deadline
/// reports the timeout, not one stalled read.
async fn poll_managed_delivery_status(
    api: &ApiClient,
    instance_name: &str,
    delivery_id: &str,
    deadline: Instant,
) -> Result<ManagedDeliveryPoll, Box<dyn std::error::Error>> {
    match bounded_wait_attempt(
        deadline,
        api.managed_config_delivery_status(instance_name, delivery_id),
    )
    .await
    {
        Some(Ok(status)) => {
            if status
                .delivery_id
                .as_deref()
                .is_some_and(|echoed| echoed == delivery_id)
            {
                match status.status.as_str() {
                    "delivered" => Ok(ManagedDeliveryPoll::Delivered),
                    "exhausted" => Ok(ManagedDeliveryPoll::Failed("exhausted")),
                    "cancelled" => Ok(ManagedDeliveryPoll::Failed("cancelled")),
                    _ => Ok(ManagedDeliveryPoll::Pending),
                }
            } else {
                // A mismatched echo can never satisfy this call's receipt.
                Ok(ManagedDeliveryPoll::Pending)
            }
        }
        Some(Err(error)) if matches!(&error, ApiError::Api { status: 404, .. }) => {
            Ok(ManagedDeliveryPoll::Pending)
        }
        Some(Err(error)) if should_retry_template_config_sync_error(&error) => {
            Ok(ManagedDeliveryPoll::Pending)
        }
        Some(Err(error)) => Err(error.into()),
        None if Instant::now() < deadline => {
            // Cut at the per-attempt budget with the wait still open: treat
            // as pending and let the caller's deadline check decide expiry.
            Ok(ManagedDeliveryPoll::Pending)
        }
        None => Err(
            "this wait's deadline was reached with the delivery status read still in flight".into(),
        ),
    }
}

async fn refresh_template_config_token_with_retry(
    api: &ApiClient,
    instance_name: &str,
    key: &str,
    deadline: Option<Instant>,
) -> Result<enclava_cli::api_types::ConfigTokenResponse, Box<dyn std::error::Error>> {
    let mut attempt = 0usize;
    // One Idempotency-Key per logical token refresh: every bounded retry
    // below reuses it, so a deferred (checkpointed) issuance is reclaimed
    // under the same lease instead of restarted -- CAP's config-token
    // preflight and receipt fallback both look the request up by key.
    let idempotency_key = hosted_mutation_idempotency_key("config-token");
    loop {
        attempt += 1;
        // The deadline bounds the in-flight token request too, so a
        // stalled response cannot run past the phase budget.
        let token = api.get_config_token_with_idempotency_key(instance_name, &idempotency_key);
        let response = match deadline {
            Some(deadline) => {
                match tokio::time::timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    token,
                )
                .await
                {
                    Ok(response) => response,
                    Err(_elapsed) => {
                        return Err(format!(
                            "owner-wait deadline reached while refreshing the config token for {key}"
                        )
                        .into());
                    }
                }
            }
            None => token.await,
        };
        match response {
            Ok(response) => return Ok(response),
            Err(error)
                if should_retry_template_config_sync_error(&error)
                    && template_config_nested_retry_continues(attempt, deadline) =>
            {
                template_config_sleep_until_retry(deadline).await;
            }
            Err(error) => {
                return Err(format!(
                    "TEE config token expired while writing {key}, and PaaS could not issue a replacement token: {error}"
                )
                .into());
            }
        }
    }
}

fn refreshed_template_config_endpoint_url(
    response: &enclava_cli::api_types::ConfigTokenResponse,
    current_tee_url: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match response.tee_url.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => template_config_endpoint_url(value),
        _ => Ok(current_tee_url.to_string()),
    }
}

fn template_config_delivery_retry_delay() -> Duration {
    Duration::from_secs(TEMPLATE_CONFIG_DELIVERY_RETRY_SECONDS)
}

/// Pace a retry sleep, never past a supplied deadline: a retry admitted
/// just before the deadline must not sleep the full delay beyond the
/// remaining budget before the next iteration can observe expiry.
async fn template_config_sleep_until_retry(deadline: Option<Instant>) {
    let delay = match deadline {
        Some(deadline) => template_config_delivery_retry_delay()
            .min(deadline.saturating_duration_since(Instant::now())),
        None => template_config_delivery_retry_delay(),
    };
    tokio::time::sleep(delay).await;
}

fn should_refresh_template_config_token(error: &TeeError) -> bool {
    matches!(error, TeeError::Tee { status: 401, .. })
}

fn should_retry_template_config_tee_error(error: &TeeError) -> bool {
    match error {
        TeeError::Http(_) => true,
        TeeError::Tee { status, .. } => {
            matches!(*status, 408 | 409 | 423 | 425 | 429) || *status >= 500
        }
        TeeError::Attestation(message) => is_transient_template_config_attestation_error(message),
        TeeError::InvalidHeader(_) => false,
    }
}

/// Cap for attempts in the slow connect-timeout class. One attest attempt
/// can burn up to two sequential 10s connects (configured-IP connect, then
/// the DNS fallback when a resolve IP was supplied), so 10 attempts x
/// (2 x 10s + 2s sleep) spans the nominal delivery window: the retryable
/// timeout class cannot stretch an unreachable endpoint past the phase's
/// documented budget. Fast-failure classes keep the full 121-attempt budget.
const TEMPLATE_CONFIG_SLOW_CONNECT_ATTEMPT_CAP: usize = 10;

/// The one slow class among the retryable attestation failures: an exact TCP
/// connect timeout (its io-error sibling usually fails fast).
fn is_slow_template_config_attest_attempt(error: &TeeError) -> bool {
    matches!(
        error,
        TeeError::Attestation(message) if message == "TEE TCP connect timed out"
    )
}

fn is_transient_template_config_attestation_error(message: &str) -> bool {
    message.starts_with("TEE TCP connect failed:")
        || message == "TEE TCP connect timed out"
        || message.starts_with("TEE TLS handshake failed:")
        || message == "TEE TLS handshake timed out"
        || message == "TEE did not present a certificate"
        || message == "TEE certificate chain is empty"
}

/// A `423 locked` from the TEE config endpoint: the replacement workload
/// booted password-locked and is waiting on the owner. The ownership gate
/// emits `error` and `state` as `"locked"` together in the 423 body; the
/// match is quote-delimited so the 202 `"state":"unlocking"` shape (the
/// claim/unlock window of a first deploy) cannot substring-match as locked.
fn is_locked_template_config_error(error: &TeeError) -> bool {
    match error {
        TeeError::Tee {
            status: 423,
            message,
        } => message.contains("\"error\":\"locked\"") || message.contains("\"state\":\"locked\""),
        _ => false,
    }
}

/// A `423 init_not_ready` from the TEE config endpoint: the TEE is unlocked
/// and `enclava-init` has not finished preparing the decrypted storage.
fn is_init_not_ready_template_config_error(error: &TeeError) -> bool {
    matches!(
        error,
        TeeError::Tee { status: 423, message }
            if message.contains("\"error\":\"init_not_ready\"")
    )
}

/// Password mode plus an uninterrupted `423 locked` window of at least the
/// guidance delay: rollout noise and first-deploy claim/unlock races settle
/// well inside it, an owner-blocked relock does not.
fn template_config_owner_wait_engaged(
    password_mode: bool,
    locked_since: Option<Instant>,
    now: Instant,
) -> bool {
    password_mode
        && locked_since.is_some_and(|locked_since| {
            now.duration_since(locked_since) >= TEMPLATE_CONFIG_LOCKED_GUIDANCE_DELAY
        })
}

fn template_config_delivery_continues(
    attempt: usize,
    owner_wait_engaged: bool,
    before_deadline: bool,
    wait_pending: bool,
) -> bool {
    // `wait_pending` is a password-mode lock candidate or a TEE still
    // preparing its encrypted storage. Either, or an engaged owner-wait, is
    // bounded by the owner-wait budget regardless of the attempt count — an expired
    // budget terminates it even before the persistence threshold would
    // engage (short --ssh-timeout-seconds). A candidate is inherently
    // short-lived: it either crosses the threshold (still budget-bounded)
    // or a non-locked outcome clears it. Without either, the ordinary
    // attempt budget governs (rollout-coverage, unchanged).
    if owner_wait_engaged || wait_pending {
        return before_deadline;
    }
    attempt < TEMPLATE_CONFIG_DELIVERY_ATTEMPTS
}

/// Nested retry helpers (token refresh, re-attestation, key-metadata sync):
/// without a deadline they keep their default attempt budget; a supplied
/// deadline REPLACES that budget — retries continue until it, never past
/// it, so fast-failing responses cannot sleep-loop to attempt 121 after
/// the phase budget has elapsed (an in-flight timeout cannot cut a future
/// that is already ready).
fn template_config_nested_retry_continues(attempt: usize, deadline: Option<Instant>) -> bool {
    match deadline {
        Some(deadline) => Instant::now() < deadline,
        None => attempt < TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
    }
}

/// Next value of the locked-persistence window: a locked response keeps or
/// starts it, any other outcome clears it unless the owner-wait already
/// engaged (sticky), so a transport blip mid-wait cannot end the wait.
fn template_config_next_locked_since(
    error: &TeeError,
    locked_since: Option<Instant>,
    engaged: bool,
) -> Option<Instant> {
    if is_locked_template_config_error(error) {
        Some(locked_since.unwrap_or_else(Instant::now))
    } else if engaged {
        locked_since
    } else {
        None
    }
}

fn should_retry_template_config_sync_error(error: &ApiError) -> bool {
    match error {
        ApiError::Http(_) => true,
        // A malformed or oversized body will not improve on retry.
        ApiError::Decode(_) | ApiError::ResponseTooLarge(_) => false,
        ApiError::Api { status, .. } => matches!(*status, 408 | 409 | 425 | 429) || *status >= 500,
        ApiError::NotAuthenticated => false,
    }
}

fn read_ssh_public_keys(
    direct: &[String],
    files: &[PathBuf],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut lines = Vec::new();
    for value in direct {
        lines.push(value.trim().to_string());
    }
    for path in files {
        let content = fs::read_to_string(path).map_err(|err| {
            format!(
                "failed to read SSH public key file {}: {err}",
                path.display()
            )
        })?;
        lines.push(content.trim().to_string());
    }
    let value = lines
        .into_iter()
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if value.trim().is_empty() {
        Err("at least one SSH public key is required; pass --ssh-public-key or --ssh-public-key-file".into())
    } else {
        Ok(value)
    }
}

fn validate_ssh_public_keys(
    value: &str,
    metadata: Option<&HostedTemplateConfigKey>,
) -> Result<(), Box<dyn std::error::Error>> {
    if value.contains("-----BEGIN") || value.to_ascii_uppercase().contains("PRIVATE KEY") {
        return Err("do not pass a private key; use an SSH public key".into());
    }
    let max_bytes = metadata
        .and_then(|entry| entry.validation.as_ref())
        .and_then(|validation| validation.max_bytes)
        .unwrap_or(32_768) as usize;
    let max_items = metadata
        .and_then(|entry| entry.validation.as_ref())
        .and_then(|validation| validation.max_items)
        .unwrap_or(10) as usize;
    let allowed = metadata
        .and_then(|entry| entry.validation.as_ref())
        .map(|validation| validation.allowed_algorithms.as_slice())
        .filter(|algorithms| !algorithms.is_empty());
    let default_allowed = [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ];

    if value.len() > max_bytes {
        return Err(format!("SSH public keys must be {max_bytes} bytes or smaller").into());
    }
    let mut count = 0usize;
    for (index, raw) in value.replace('\r', "").lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        count += 1;
        if count > max_items {
            return Err(format!("enter at most {max_items} SSH public keys").into());
        }
        if raw.chars().any(|ch| ch.is_control()) {
            return Err(format!("line {} contains control characters", index + 1).into());
        }
        let mut fields = line.split_whitespace();
        let algorithm = fields.next().unwrap_or_default();
        let body = fields.next().unwrap_or_default();
        let allowed_match = allowed
            .map(|algorithms| algorithms.iter().any(|value| value == algorithm))
            .unwrap_or_else(|| default_allowed.contains(&algorithm));
        if !allowed_match {
            return Err(format!("line {} uses an unsupported SSH key algorithm", index + 1).into());
        }
        if body.is_empty()
            || !body
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=')
        {
            return Err(format!("line {} has a malformed SSH public key", index + 1).into());
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| format!("line {} has a malformed SSH public key", index + 1))?;
        if !ssh_public_key_blob_matches_algorithm(algorithm, &decoded) {
            return Err(format!("line {} has a malformed SSH public key", index + 1).into());
        }
    }
    if count == 0 {
        Err("at least one SSH public key is required".into())
    } else {
        Ok(())
    }
}

fn ssh_public_key_blob_matches_algorithm(algorithm: &str, blob: &[u8]) -> bool {
    let Some((blob_algorithm, offset)) = read_ssh_string(blob, 0) else {
        return false;
    };
    if !ssh_key_algorithm_matches(algorithm, blob_algorithm) {
        return false;
    }
    match algorithm {
        "ssh-ed25519" => {
            let Some((key, offset)) = read_ssh_bytes(blob, offset) else {
                return false;
            };
            key.len() == 32 && offset == blob.len()
        }
        "ecdsa-sha2-nistp256" => {
            let Some((curve, offset)) = read_ssh_string(blob, offset) else {
                return false;
            };
            let Some((point, offset)) = read_ssh_bytes(blob, offset) else {
                return false;
            };
            curve == "nistp256" && !point.is_empty() && offset == blob.len()
        }
        "rsa-sha2-256" | "rsa-sha2-512" => {
            let Some((exponent, offset)) = read_ssh_bytes(blob, offset) else {
                return false;
            };
            let Some((modulus, offset)) = read_ssh_bytes(blob, offset) else {
                return false;
            };
            !exponent.is_empty() && !modulus.is_empty() && offset == blob.len()
        }
        _ => false,
    }
}

fn ssh_key_algorithm_matches(algorithm: &str, blob_algorithm: &str) -> bool {
    algorithm == blob_algorithm
        || matches!(algorithm, "rsa-sha2-256" | "rsa-sha2-512") && blob_algorithm == "ssh-rsa"
}

fn read_ssh_string(blob: &[u8], offset: usize) -> Option<(&str, usize)> {
    let (value, offset) = read_ssh_bytes(blob, offset)?;
    std::str::from_utf8(value).ok().map(|value| (value, offset))
}

fn read_ssh_bytes(blob: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    let length_end = offset.checked_add(4)?;
    let length_bytes: [u8; 4] = blob.get(offset..length_end)?.try_into().ok()?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    let start = length_end;
    let end = start.checked_add(length)?;
    let value = blob.get(start..end)?;
    Some((value, end))
}

#[cfg(test)]
pub(crate) fn normalize_ngrok_tcp_url(value: &str) -> Result<String, Box<dyn std::error::Error>> {
    normalize_reserved_endpoint(value, is_ngrok_tcp_host)
        .map_err(|_| "reserved stable SSH endpoint must look like 6.tcp.eu.ngrok.io:17958".into())
}

pub(crate) fn normalize_stable_ssh_endpoint(
    value: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    normalize_reserved_endpoint(value, |host| is_ngrok_tcp_host(host) || is_frp_relay_host(host))
        .map_err(|_| {
            format!(
                "reserved stable SSH endpoint must look like 6.tcp.eu.ngrok.io:17958 or {FRP_RELAY_HOST}:20001"
            )
            .into()
        })
}

fn normalize_reserved_endpoint(
    value: &str,
    valid_host: impl Fn(&str) -> bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let trimmed = value.trim();
    let address = if trimmed
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tcp://"))
    {
        &trimmed[6..]
    } else {
        trimmed
    }
    .to_ascii_lowercase();
    let Some((host, port_text)) = address.rsplit_once(':') else {
        return Err("reserved stable SSH endpoint must include host and port".into());
    };
    let host = host.trim_end_matches('.');
    let port = parse_tcp_port(port_text)
        .ok_or("reserved stable SSH endpoint must include a valid TCP port")?;
    if port == 0 || !valid_host(host) {
        return Err("reserved stable SSH endpoint host is invalid".into());
    }
    Ok(format!("{host}:{port}"))
}

fn template_config_endpoint_url(value: &str) -> Result<String, Box<dyn std::error::Error>> {
    let value = value.trim();
    if value.is_empty() {
        return Err("TEE config URL is empty".into());
    }
    if raw_template_config_host(value)
        .as_deref()
        .is_some_and(is_ambiguous_numeric_template_config_host)
    {
        return Err("TEE config URL host is invalid".into());
    }
    let mut url = reqwest::Url::parse(value)
        .map_err(|error| format!("TEE config URL is invalid: {error}"))?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(
            "TEE config URL must use http or https and must not include credentials".into(),
        );
    }
    let host = url.host_str().unwrap_or_default();
    let canonical_host = host.trim_end_matches('.').to_ascii_lowercase();
    if canonical_host.is_empty() {
        return Err("TEE config URL must include a host".into());
    }
    if !is_valid_template_config_host(&canonical_host) {
        return Err("TEE config URL host is invalid".into());
    }
    let is_local_host = is_local_template_config_host(&canonical_host);
    if url.scheme() == "http" && !is_local_host {
        return Err("TEE config URL must use https for public endpoints".into());
    }
    if url.port().is_some() && !is_local_host {
        return Err("TEE config URL must use the default port for public endpoints".into());
    }
    if canonical_host != host {
        url.set_host(Some(&canonical_host))
            .map_err(|_| "TEE config URL is invalid")?;
    }
    match url.path().trim_end_matches('/') {
        "" | "/" => url.set_path("/.well-known/confidential/config"),
        "/.well-known/confidential" => url.set_path("/.well-known/confidential/config"),
        "/.well-known/confidential/config" => url.set_path("/.well-known/confidential/config"),
        _ => return Err("TEE config URL must point to /.well-known/confidential/config".into()),
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

fn is_reserved_template_config_host(host: &str) -> bool {
    matches!(host, "example.com" | "example.net" | "example.org")
        || host.ends_with(".example.com")
        || host.ends_with(".example.net")
        || host.ends_with(".example.org")
        || host.ends_with(".test")
        || host.ends_with(".example")
        || host.ends_with(".invalid")
}

fn raw_template_config_host(value: &str) -> Option<String> {
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest)?
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        return Some(authority[..=end].to_ascii_lowercase());
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|ch| ch.is_ascii_digit()))
        .map(|(host, _)| host)
        .unwrap_or(authority);
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn is_ambiguous_numeric_template_config_host(host: &str) -> bool {
    host.split('.')
        .all(|label| !label.is_empty() && label.chars().all(|ch| ch.is_ascii_digit()))
        && !is_valid_ipv4_host(host)
}

fn is_local_template_config_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "[::1]"
        || host == "::1"
        || host
            .parse::<std::net::IpAddr>()
            .map(|addr| addr.is_loopback())
            .unwrap_or(false)
}

fn is_valid_template_config_host(host: &str) -> bool {
    if is_local_template_config_host(host) {
        return true;
    }
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || !host.chars().any(|ch| ch.is_ascii_alphabetic())
        || is_reserved_template_config_host(host)
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

fn is_ngrok_tcp_host(host: &str) -> bool {
    let labels = host.split('.').collect::<Vec<_>>();
    if !matches!(labels.len(), 4 | 5) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    }) && labels[1] == "tcp"
        && labels[labels.len() - 2] == "ngrok"
        && matches!(labels[labels.len() - 1], "io" | "app")
}

fn is_frp_relay_host(host: &str) -> bool {
    host == FRP_RELAY_HOST
}

fn app_url_from_app_domain(app_domain: &str) -> Result<String, Box<dyn std::error::Error>> {
    let app_domain = app_domain.trim();
    if app_domain.is_empty() {
        return Err("template response included an empty app_domain".into());
    }
    normalize_app_url(app_domain).map_err(|error| {
        format!("template response included an invalid app_domain: {error}").into()
    })
}

fn app_url_from_template_response_cap(
    cap: &serde_json::Value,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(app_domain) = cap
        .get("app_domain")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        return app_url_from_app_domain(app_domain);
    }

    if let Some(domain) = cap
        .get("domain")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        let domain = domain.trim();
        return normalize_app_url(domain).map_err(|error| {
            format!("template response included an invalid domain: {error}").into()
        });
    }

    Err("template response did not include app_domain or domain".into())
}

fn app_url_from_app_response(app: &AppResponse) -> Result<String, Box<dyn std::error::Error>> {
    let app_domain = app
        .app_domain
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(app.domain.as_str());
    app_url_from_app_domain(app_domain)
}

fn normalize_app_url(value: &str) -> Result<String, Box<dyn std::error::Error>> {
    normalize_app_url_with_policy(value, true)
}

fn normalize_app_url_for_noncanonical_error(
    value: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    normalize_app_url_with_policy(value, false)
}

fn normalize_app_url_with_policy(
    value: &str,
    require_root_url: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let value = value.trim();
    if value.is_empty() {
        return Err("app URL is empty".into());
    }
    let base = if value.contains("://") {
        value.to_string()
    } else {
        format!("https://{value}")
    };
    let raw_host = raw_http_app_host(&base).ok_or("app URL is invalid")?;
    if is_ambiguous_numeric_host(&raw_host) {
        return Err("app URL is invalid".into());
    }
    let mut url =
        reqwest::Url::parse(&base).map_err(|error| format!("app URL is invalid: {error}"))?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err("app URL must use http or https and must not include credentials".into());
    }
    if require_root_url && (url.path() != "/" || url.query().is_some() || url.fragment().is_some())
    {
        return Err("app URL must be a canonical root URL".into());
    }
    let host = url.host_str().unwrap_or_default();
    let canonical_host = host.trim_end_matches('.').to_ascii_lowercase();
    if !is_valid_http_app_host(&canonical_host) {
        return Err("app URL is invalid".into());
    }
    if canonical_host != host {
        url.set_host(Some(&canonical_host))
            .map_err(|_| "app URL is invalid")?;
    }
    url.set_path("");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string().trim_end_matches('/').to_string())
}

fn raw_http_app_host(value: &str) -> Option<String> {
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(value)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        return Some(authority[..=end].to_ascii_lowercase());
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|ch| ch.is_ascii_digit()))
        .map(|(host, _)| host)
        .unwrap_or(authority);
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn is_ambiguous_numeric_host(host: &str) -> bool {
    host.split('.')
        .all(|label| !label.is_empty() && label.chars().all(|ch| ch.is_ascii_digit()))
        && !is_valid_ipv4_host(host)
}

fn is_valid_ipv4_host(host: &str) -> bool {
    let parts = host.split('.').collect::<Vec<_>>();
    parts.len() == 4
        && parts.iter().all(|part| {
            matches!(part.len(), 1..=3)
                && part.chars().all(|ch| ch.is_ascii_digit())
                && part
                    .parse::<u8>()
                    .map(|value| value.to_string() == *part || !part.starts_with('0'))
                    .unwrap_or(false)
        })
}

fn is_valid_http_app_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host == "localhost" || host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if is_reserved_http_app_host(host) {
        return false;
    }
    if !host.contains('.') {
        return false;
    }
    if !host.chars().any(|ch| ch.is_ascii_alphabetic()) {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

fn is_reserved_http_app_host(host: &str) -> bool {
    matches!(host, "example.com" | "example.net" | "example.org")
        || host.ends_with(".example.com")
        || host.ends_with(".example.net")
        || host.ends_with(".example.org")
        || host.ends_with(".test")
        || host.ends_with(".example")
        || host.ends_with(".invalid")
}

/// Wait for the PaaS to report a stable SSH endpoint command for an app.
///
/// `password_mode` is the app's unlock mode as the CALLER already knows it
/// (the deploy flow from the hosted template config, `ssh_command` from its
/// own `get_app`): the wait must not look it up itself — a one-shot lookup
/// here would either freeze a transient API failure into "non-password" for
/// the whole wait or stall past the wait's own deadline on the shared 900s
/// request timeout. The deploy-time mode is authoritative for this rollout;
/// mid-wait mode changes are not re-sampled.
///
/// The relock stop requires a trusted deployment expectation: the deploy
/// flow has one, while the standalone `template ssh-command --wait`
/// resumption deliberately passes none, so that path retains the full-timeout
/// behavior (a stale TEE's state must never be attributed to an unbound wait).
#[allow(clippy::too_many_arguments)]
async fn wait_for_paas_ssh_command(
    api: &ApiClient,
    app_name: &str,
    deployment: DeploymentWait<'_>,
    password_mode: bool,
    stable_endpoint: &str,
    expected_app_url: &str,
    timeout: Duration,
    progress: &ProgressBar,
) -> Result<SshCommandResponse, Box<dyn std::error::Error>> {
    let deployment_id = deployment.deployment_id;
    let start = Instant::now();
    let mut history = DeploymentHistoryProbe::new();
    let mut terminal_probe_at: Option<Instant> = None;
    while start.elapsed() < timeout {
        progress.set_message(timed_progress(
            "Stable SSH endpoint: waiting for readiness",
            start.elapsed(),
            timeout,
        ));
        // Post-release on the deploy flow and unheld on the standalone
        // resumption: the wait budget still bounds the history request.
        fail_if_template_deployment_failed(
            api,
            app_name,
            deployment_id,
            start + timeout,
            &mut history,
        )
        .await?;
        report_swallowed_probe_error(&mut history, progress);
        // Post-claim wait: one deployment-bound attested status read covers
        // both stop conditions -- a terminal bootstrap diagnostic, and a
        // password-mode relock (the pod rolled, the TEE came back locked, and
        // no server-side process will unlock it; only `enclava unlock`
        // converges the deployment). The read binds the endpoint to the
        // expected deployment first, so a stale TEE's state is never
        // attributed to this rollout; a `pending`/unknown deployment id never
        // binds, so the probe is skipped rather than guessing.
        if tee_terminal_diagnostic_probe_due(&mut terminal_probe_at)
            && let Some(status) =
                deployment_bound_tee_status(api, app_name, deployment, start + timeout).await
        {
            if let Some(diagnostic) = parse_terminal_bootstrap_error(&status) {
                progress.abandon_with_message("TEE bootstrap failed");
                return Err(terminal_bootstrap_failure_message(app_name, &diagnostic).into());
            }
            if password_mode
                && tee_supplemental_fields_are_consistent(&status)
                && tee_unlock_state(&status) == "locked"
            {
                progress.abandon_with_message("TEE relocked (password mode): unlock required");
                return Err(format!(
                    "app {app_name} relocked after the update (password mode): run `enclava unlock --app {app_name}` to finish, then `enclava template ssh-command --name {app_name} --wait`"
                )
                .into());
            }
        }
        let response =
            match bounded_wait_attempt(start + timeout, api.get_template_ssh_command(app_name))
                .await
            {
                Some(Ok(response)) => response,
                Some(Err(error)) if should_retry_paas_ssh_command_error(&error) => {
                    progress.set_message(timed_progress(
                        "Stable SSH endpoint: status check retrying",
                        start.elapsed(),
                        timeout,
                    ));
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
                // The attempt outlived its per-attempt budget (cap#220 review):
                // retry instead of letting a stalled endpoint consume the wait.
                None => {
                    progress.set_message(timed_progress(
                        "Stable SSH endpoint: status check retrying",
                        start.elapsed(),
                        timeout,
                    ));
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
                Some(Err(error)) => return Err(paas_ssh_command_api_error(error)),
            };
        validate_ssh_command_response(&response, stable_endpoint, expected_app_url)?;
        if response.status == "ready" {
            // Readiness alone must not end the wait (cap#220 review
            // follow-up): the success must be authorized by a current
            // deployment-state observation, and an inconclusive one keeps
            // the wait running (the enclosing deadline governs).
            //
            // The stable endpoint outlives a redeploy, so the previous pod
            // reports it ready too: the observation must also show this
            // deployment's roll settled, or the wait would end before CAP
            // applies the new workload.
            if let SuccessGate::Confirmed = reconcile_rollout_with_deployment_history(
                api,
                app_name,
                deployment_id,
                start + timeout,
                &mut history,
            )
            .await?
            {
                return Ok(response);
            }
        } else if let Some(response) =
            fetch_direct_ssh_command_response(&response, stable_endpoint, expected_app_url).await?
            // `/ssh.txt` is unauthenticated and unbound: whichever pod is
            // behind the app URL answers it. It only counts once the bound
            // deployment's roll has settled, i.e. the old pod is gone.
            && let SuccessGate::Confirmed = reconcile_rollout_with_deployment_history(
                api,
                app_name,
                deployment_id,
                start + timeout,
                &mut history,
            )
            .await?
        {
            return Ok(response);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Err(ssh_command_wait_timeout_message(app_name, password_mode, timeout).into())
}

fn ssh_command_wait_timeout_message(
    app_name: &str,
    password_mode: bool,
    timeout: Duration,
) -> String {
    let mut message = format!(
        "stable SSH endpoint for app {app_name} did not become ready within {}; run `enclava template ssh-command --name {app_name} --wait` to continue waiting",
        format_duration(timeout)
    );
    if password_mode {
        // A password-mode app comes back locked after every roll and no
        // server-side process unlocks it; the deployment-bound relock stop
        // above cannot fire on an unbound wait, so say it here too.
        message.push_str(&format!(
            "\nIf the app relocked after the update (password mode), run `enclava unlock --app {app_name}` first"
        ));
    }
    message
}

async fn latest_deployment_id(api: &ApiClient, app_name: &str) -> Result<Option<String>, ApiError> {
    Ok(api
        .list_deployments(app_name)
        .await?
        .into_iter()
        .next()
        .map(|deployment| deployment.id))
}

/// Test fixture for the legacy synchronous history read. Production template
/// waits use the shared detached `DeploymentHistoryProbe`; the held wait's
/// deadline also bounds its readiness requests.
#[cfg(test)]
async fn fail_if_held_template_deployment_failed(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
    deadline: Option<Instant>,
) -> Result<(), Box<dyn std::error::Error>> {
    if deployment_id == "pending" {
        return Ok(());
    }
    match bounded_request(
        deadline,
        template_deployment_failure(api, app_name, deployment_id),
    )
    .await
    {
        Some(Ok(Some(message))) => Err(message.into()),
        Some(Ok(None)) => Ok(()),
        Some(Err(error)) if should_retry_template_deployment_status_error(&error) => Ok(()),
        Some(Err(error)) => Err(error.into()),
        None => Ok(()),
    }
}

#[cfg(test)]
async fn template_deployment_failure(
    api: &ApiClient,
    app_name: &str,
    deployment_id: &str,
) -> Result<Option<String>, ApiError> {
    let deployment = api
        .list_deployments(app_name)
        .await?
        .into_iter()
        .find(|deployment| deployment.id == deployment_id);
    Ok(deployment
        .as_ref()
        .filter(|deployment| deployment.status == "failed")
        .map(|deployment| template_deployment_failure_message(deployment, deployment_id)))
}

#[cfg(test)]
fn template_deployment_failure_message(
    deployment: &DeploymentEntry,
    deployment_id: &str,
) -> String {
    let detail = deployment
        .error_message
        .as_deref()
        .unwrap_or("deployment failed");
    format!("deployment {deployment_id} failed: {detail}")
}

#[cfg(test)]
fn should_retry_template_deployment_status_error(error: &ApiError) -> bool {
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

async fn fetch_direct_ssh_command_response(
    response: &SshCommandResponse,
    stable_endpoint: &str,
    expected_app_url: &str,
) -> Result<Option<SshCommandResponse>, Box<dyn std::error::Error>> {
    if response.status != "pending" {
        return Ok(None);
    }
    let Some(app_url) = response.app_url.as_deref() else {
        return Ok(None);
    };
    let app_url =
        normalize_app_url(app_url).map_err(|_| "PaaS /ssh-command response app_url is invalid")?;
    let expected_app_url =
        normalize_app_url(expected_app_url).map_err(|_| "expected app URL is invalid")?;
    if app_url != expected_app_url {
        return Err(format!(
            "PaaS /ssh-command app_url {app_url} does not match expected app URL {expected_app_url}"
        )
        .into());
    }
    let ssh_url = ssh_txt_url_from_app_url(&app_url)?;
    let command = match fetch_direct_ssh_command(&ssh_url).await? {
        Some(command) => command,
        None => return Ok(None),
    };
    ensure_ssh_command_matches_endpoint(&command, stable_endpoint)?;
    let endpoint = ssh_endpoint_string(&command)
        .ok_or_else(|| format!("could not parse stable SSH endpoint command: {command}"))?;
    let ready = SshCommandResponse {
        status: "ready".to_string(),
        stable_ssh_endpoint: normalize_stable_ssh_endpoint(stable_endpoint)?,
        command: Some(command),
        endpoint: Some(endpoint),
        app_url: Some(app_url),
    };
    validate_ssh_command_response(&ready, stable_endpoint, expected_app_url.as_str())?;
    Ok(Some(ready))
}

fn ssh_txt_url_from_app_url(app_url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut url = reqwest::Url::parse(app_url)?;
    url.set_path("/ssh.txt");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

async fn fetch_direct_ssh_command(
    ssh_url: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        // The app command is non-secret and is validated against the PaaS-reserved endpoint.
        // TLS verification is only relaxed under the same debug-gated env vars that govern
        // every other TEE channel (see accepts_invalid_tee_certs); release builds verify
        // normally and simply lose this readiness fallback when the relay presents an
        // untrusted (e.g. Let's Encrypt staging) chain.
        .danger_accept_invalid_certs(enclava_cli::tee_client::accepts_invalid_tee_certs())
        .build()?;
    let response = match client
        .get(ssh_url)
        .header(reqwest::header::ACCEPT, "text/plain")
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return Ok(None),
    };
    if !response.status().is_success() {
        return Ok(None);
    }
    // Bounded read: the declared content-length alone is not trustworthy
    // (a hostile relay can stream chunked bodies without one), so every
    // chunk is checked against the cap, mirroring the API client's
    // `read_bounded_body`.
    let body = match read_bounded_body(response, MAX_SSH_COMMAND_BYTES).await {
        Ok(body) => body,
        Err(ApiError::ResponseTooLarge(_)) => {
            return Err("stable SSH endpoint command response is too large".into());
        }
        Err(_) => return Ok(None),
    };
    let body = std::str::from_utf8(&body)
        .map_err(|_| "stable SSH endpoint command response is not UTF-8")?;
    let command = ssh_command_body_line(body)
        .ok_or("stable SSH endpoint command response must contain exactly one command line")?;
    if !valid_ssh_command(command) {
        return Err(format!("invalid stable SSH endpoint command: {command}").into());
    }
    Ok(Some(command.to_string()))
}

fn ssh_command_body_line(body: &str) -> Option<&str> {
    if let Some(line) = body.strip_suffix('\n') {
        if line.contains('\n') || line.ends_with('\r') {
            return None;
        }
        return Some(line);
    }
    if body.contains('\n') {
        return None;
    }
    Some(body)
}

fn validate_ssh_command_response(
    response: &SshCommandResponse,
    stable_endpoint: &str,
    expected_app_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let stable_endpoint = normalize_stable_ssh_endpoint(stable_endpoint)
        .map_err(|_| "expected stable SSH endpoint is invalid")?;
    let api_stable_endpoint = normalize_stable_ssh_endpoint(&response.stable_ssh_endpoint)
        .map_err(|_| "PaaS /ssh-command stable_ssh_endpoint is invalid")?;
    if response.stable_ssh_endpoint != api_stable_endpoint {
        return Err(format!(
            "PaaS /ssh-command stable_ssh_endpoint {api_stable_endpoint} is not canonical"
        )
        .into());
    }
    if api_stable_endpoint != stable_endpoint {
        return Err(format!(
            "PaaS /ssh-command stable_ssh_endpoint {api_stable_endpoint} does not match expected stable SSH endpoint {stable_endpoint}"
        )
        .into());
    }
    validate_ssh_command_app_url(response, expected_app_url)?;
    if response.status != "ready" {
        if response.command.is_some() || response.endpoint.is_some() {
            return Err("PaaS /ssh-command response included ready-only stable SSH endpoint command fields while status was not ready".into());
        }
        if response.status == "pending" {
            return Ok(());
        }
        return Err(format!(
            "PaaS /ssh-command response returned unknown status: {}",
            response.status
        )
        .into());
    }

    let command = response
        .command
        .as_deref()
        .ok_or("PaaS reported stable SSH endpoint command ready without a command")?;
    if !valid_ssh_command(command) {
        return Err(
            format!("PaaS returned an invalid stable SSH endpoint command: {command}").into(),
        );
    }
    let reported_endpoint = response.endpoint.as_deref().ok_or(
        "PaaS /ssh-command response did not include endpoint for ready stable SSH endpoint command",
    )?;
    ensure_reported_ssh_endpoint_matches_command(command, reported_endpoint)?;
    ensure_ssh_command_matches_endpoint(command, &stable_endpoint)?;
    Ok(())
}

fn validate_ssh_command_app_url(
    response: &SshCommandResponse,
    expected_app_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected =
        normalize_app_url(expected_app_url).map_err(|_| "expected app URL is invalid")?;
    let Some(raw_app_url) = response.app_url.as_deref() else {
        if response.status == "ready" {
            return Err(
                "PaaS /ssh-command response did not include app_url for ready stable SSH endpoint command".into(),
            );
        }
        return Ok(());
    };
    let app_url = raw_app_url.trim();
    let actual = normalize_app_url_for_noncanonical_error(app_url)
        .map_err(|_| "PaaS /ssh-command response app_url is invalid")?;
    if raw_app_url != app_url || app_url != actual {
        return Err(format!("PaaS /ssh-command response app_url {actual} is not canonical").into());
    }
    if actual != expected {
        return Err(format!(
            "PaaS /ssh-command app_url {actual} does not match expected app URL {expected}"
        )
        .into());
    }
    Ok(())
}

struct DeployResponseOutput<'a> {
    template_slug: &'a str,
    instance_name: &'a str,
    app_url: &'a str,
    deployment_id: &'a str,
    stable_endpoint: Option<&'a str>,
    ssh_command: Option<&'a str>,
    ssh_endpoint: Option<&'a str>,
    log_key_id: Option<&'a str>,
    log_private_key_file: Option<&'a std::path::Path>,
    json: bool,
}

fn deploy_response_output(
    output: DeployResponseOutput<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    let DeployResponseOutput {
        template_slug,
        instance_name,
        app_url,
        deployment_id,
        stable_endpoint,
        ssh_command,
        ssh_endpoint,
        log_key_id,
        log_private_key_file,
        json,
    } = output;
    let app_url = normalize_paas_ssh_command_app_url(app_url)?;
    let stable_endpoint = stable_endpoint
        .map(normalize_stable_ssh_endpoint)
        .transpose()
        .map_err(|_| "stable SSH endpoint output is invalid")?;
    let endpoint = display_ssh_endpoint(ssh_command, ssh_endpoint)?;
    if json {
        let output = serde_json::json!({
            "template": template_slug,
            "instance": instance_name,
            "app_url": app_url.as_str(),
            "deployment_id": deployment_id,
            "stable_ssh_endpoint": stable_endpoint.as_deref(),
            "stable_endpoint": stable_endpoint.as_deref(),
            "ssh_command_status": if ssh_command.is_some() { "ready" } else { "pending" },
            "command": ssh_command,
            "endpoint": endpoint,
            "ssh_command_path": format!("/apps/{instance_name}/ssh-command"),
            "log_key_id": log_key_id,
            "log_private_key_file": log_private_key_file.map(|path| path.display().to_string()),
        });
        return Ok(format!("{}\n", serde_json::to_string_pretty(&output)?));
    }

    let mut lines = vec![
        String::new(),
        format!("  Template:   {template_slug}"),
        format!("  Instance:   {instance_name}"),
        format!("  URL:        {}", app_url),
        format!("  Deploy:     {deployment_id}"),
    ];
    if let Some(endpoint) = stable_endpoint.as_deref() {
        lines.push(format!("  Stable SSH endpoint: {endpoint}"));
    }
    if let Some(command) = ssh_command {
        lines.push(format!("  Stable SSH endpoint command: {command}"));
    } else {
        lines.push(format!(
            "  Stable SSH endpoint command: pending via PaaS /apps/{instance_name}/ssh-command"
        ));
    }
    if let Some(key_id) = log_key_id {
        lines.push(format!("  Log key:    {key_id}"));
    }
    if let Some(path) = log_private_key_file {
        lines.push(format!("  Log private key: {}", path.display()));
    }
    Ok(format!("{}\n", lines.join("\n")))
}

fn ssh_command_response_output(
    instance_name: &str,
    response: &SshCommandResponse,
    stable_endpoint: &str,
    expected_app_url: &str,
    json: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let stable_endpoint = normalize_stable_ssh_endpoint(stable_endpoint)?;
    validate_ssh_command_response(response, &stable_endpoint, expected_app_url)?;
    let endpoint = display_ssh_endpoint(response.command.as_deref(), response.endpoint.as_deref())?;
    let app_url = response_app_url_for_output(response)?;
    if json {
        let output = serde_json::json!({
            "app_name": instance_name,
            "status": response.status.as_str(),
            "app_url": app_url.as_deref(),
            "stable_ssh_endpoint": stable_endpoint.as_str(),
            "stable_endpoint": stable_endpoint.as_str(),
            "command": response.command.as_deref(),
            "endpoint": endpoint,
        });
        return Ok(format!("{}\n", serde_json::to_string_pretty(&output)?));
    }

    let mut lines = vec![format!("  Status:     {}", response.status)];
    if let Some(app_url) = app_url.as_deref() {
        lines.push(format!("  URL:        {app_url}"));
    }
    lines.push(format!("  Stable SSH endpoint: {stable_endpoint}"));
    if let Some(command) = response.command.as_deref() {
        lines.push(format!("  Stable SSH endpoint command: {command}"));
    } else {
        lines.push(format!(
            "  Stable SSH endpoint command: pending via PaaS /apps/{instance_name}/ssh-command"
        ));
    }
    Ok(format!("{}\n", lines.join("\n")))
}

fn response_app_url_for_output(
    response: &SshCommandResponse,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    response
        .app_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(normalize_paas_ssh_command_app_url)
        .transpose()
}

fn normalize_paas_ssh_command_app_url(app_url: &str) -> Result<String, Box<dyn std::error::Error>> {
    normalize_app_url(app_url).map_err(|_| "PaaS /ssh-command response app_url is invalid".into())
}

fn should_retry_paas_ssh_command_error(error: &ApiError) -> bool {
    match error {
        ApiError::Http(_) => true,
        // A malformed or oversized body will not improve on retry.
        ApiError::Decode(_) | ApiError::ResponseTooLarge(_) => false,
        ApiError::Api { status, code, .. } => {
            if matches!(
                code.as_deref(),
                Some(
                    "unauthenticated"
                        | "org_permission_denied"
                        | "app_not_found"
                        | "ssh_command_not_available"
                        | "stable_ssh_endpoint_missing"
                        | "stable_ssh_endpoint_invalid"
                        | "cap_response_invalid"
                        | "not_implemented_hosted"
                )
            ) {
                return false;
            }
            matches!(*status, 408 | 425 | 429 | 500..=599)
        }
        ApiError::NotAuthenticated => false,
    }
}

fn paas_ssh_command_api_error(error: ApiError) -> Box<dyn std::error::Error> {
    if let Some(message) = paas_ssh_command_api_error_message(&error) {
        message.into()
    } else {
        error.into()
    }
}

fn trusted_deployment_for_resumed_request(
    request: &CreateTemplateInstanceRequest,
    deploy_id: &str,
) -> Result<enclava_cli::descriptor::TrustedDeploymentExpectation, Box<dyn std::error::Error>> {
    let blob = request.customer_descriptor_blob.as_deref().ok_or(
        "stored template deploy request is missing its signed descriptor; destroy the app before deploying again",
    )?;
    let trusted =
        enclava_cli::descriptor::trusted_deployment_expectation_from_descriptor_blob(blob).map_err(
            |err| {
                format!(
                    "stored template deploy request could not be read ({err}); destroy the app before deploying again"
                )
            },
        )?;
    if trusted.deploy_id != deploy_id {
        return Err(
            "stored template deploy request does not match its signed descriptor; destroy the app before deploying again"
                .into(),
        );
    }
    Ok(trusted)
}

fn template_instance_create_api_error(error: ApiError) -> Box<dyn std::error::Error> {
    if let Some(message) = stable_ssh_managed_ngrok_setup_error_message(&error) {
        message.into()
    } else {
        error.into()
    }
}

fn managed_template_config_api_error(error: ApiError) -> Box<dyn std::error::Error> {
    match &error {
        ApiError::Api {
            code: Some(code),
            message,
            ..
        } if code == "managed_config_delivery_failed" => {
            format!(
                "PaaS could not deliver platform-managed template config after ownership claim: {message}"
            )
            .into()
        }
        _ => error.into(),
    }
}

fn stable_ssh_managed_ngrok_setup_error_message(error: &ApiError) -> Option<String> {
    let ApiError::Api { code, message, .. } = error else {
        return None;
    };
    if matches!(
        code.as_deref(),
        Some(
            "ngrok_api_key_required"
                | "ngrok_api_key_invalid"
                | "ngrok_api_key_unavailable"
                | "ngrok_tcp_reservation_failed"
        )
    ) || message.contains("NGROK_API_KEY")
    {
        return Some(
            "Stable SSH endpoint reservation is unavailable because PaaS is missing or cannot use its ngrok management API key. Platform operators must inject NGROK_API_KEY in the PaaS deployment environment, then retry. Do not pass an ngrok API key through the CLI, local text/token file, or release env."
                .to_string(),
        );
    }
    if code.as_deref() == Some("service_unavailable")
        && message.contains("DEBIAN_SSH_NGROK_AUTHTOKEN")
    {
        return Some(
            "Stable SSH setup is unavailable because PaaS is missing its managed ngrok authtoken. Platform operators must inject DEBIAN_SSH_NGROK_AUTHTOKEN through the PaaS deployment environment, then retry. Do not pass an ngrok token through the CLI, local text/token file, or release env."
                .to_string(),
        );
    }
    None
}

fn paas_ssh_command_api_error_message(error: &ApiError) -> Option<String> {
    let ApiError::Api { code, .. } = error else {
        return None;
    };
    let message = match code.as_deref()? {
        "stable_ssh_endpoint_missing" => {
            "Stable SSH endpoint metadata is missing. Redeploy the template so PaaS reserves a stable SSH endpoint."
        }
        "stable_ssh_endpoint_invalid" => {
            "Stable SSH endpoint metadata is invalid. Redeploy the template so PaaS reserves a stable SSH endpoint."
        }
        "cap_response_invalid" => {
            "Stable SSH endpoint API rejected malformed, non-canonical, or mismatched workload output. Redeploy the template if this app was created before stable SSH endpoint metadata was stored. Support must fix non-canonical stable SSH endpoint API or workload output at the template boundary."
        }
        _ => return None,
    };
    Some(message.to_string())
}

fn valid_ssh_command(command: &str) -> bool {
    parse_ssh_endpoint(command).is_some()
}

fn ssh_endpoint_string(command: &str) -> Option<String> {
    let (host, port) = parse_ssh_endpoint(command)?;
    let port = port.parse::<u16>().ok()?;
    Some(format!("{host}:{port}"))
}

fn display_ssh_endpoint(
    command: Option<&str>,
    reported_endpoint: Option<&str>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(command) = command else {
        return Ok(None);
    };
    let command_endpoint = ssh_endpoint_string(command)
        .ok_or_else(|| format!("could not parse stable SSH endpoint command: {command}"))?;
    let reported_endpoint = reported_endpoint.ok_or(
        "PaaS /ssh-command response did not include endpoint for ready stable SSH endpoint command",
    )?;
    ensure_reported_ssh_endpoint_matches_command(command, reported_endpoint)?;
    Ok(Some(command_endpoint))
}

fn parse_ssh_endpoint(command: &str) -> Option<(&str, &str)> {
    let parts = command.split(' ').collect::<Vec<_>>();
    if parts.len() != 4 || parts[0] != "ssh" || parts[1] != "-p" {
        return None;
    }
    parse_canonical_tcp_port(parts[2])?;
    let host = parts[3].strip_prefix("user@")?;
    if !is_canonical_stable_ssh_host(host) {
        return None;
    }
    Some((host, parts[2]))
}

fn parse_canonical_tcp_port(port_text: &str) -> Option<u16> {
    if port_text.len() > 1 && port_text.starts_with('0') {
        return None;
    }
    parse_tcp_port(port_text).filter(|port| *port > 0)
}

fn parse_tcp_port(port_text: &str) -> Option<u16> {
    if matches!(port_text.len(), 1..=5) && port_text.chars().all(|ch| ch.is_ascii_digit()) {
        port_text.parse::<u16>().ok()
    } else {
        None
    }
}

fn is_canonical_stable_ssh_host(host: &str) -> bool {
    host == host.trim_end_matches('.')
        && host == host.to_ascii_lowercase()
        && (is_ngrok_tcp_ssh_host(host) || is_frp_relay_host(host))
}

fn is_ngrok_tcp_ssh_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    let labels = normalized.split('.').collect::<Vec<_>>();
    if !matches!(labels.len(), 4 | 5) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    }) && labels[1] == "tcp"
        && labels[labels.len() - 2] == "ngrok"
        && matches!(labels[labels.len() - 1], "io" | "app")
}

fn ensure_reported_ssh_endpoint_matches_command(
    command: &str,
    reported_endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let command_endpoint = ssh_endpoint_string(command)
        .ok_or_else(|| format!("could not parse stable SSH endpoint command: {command}"))?;
    let raw_reported_endpoint = reported_endpoint.trim();
    let normalized_reported_endpoint = normalize_stable_ssh_endpoint(raw_reported_endpoint)
        .map_err(|_| "PaaS /ssh-command response endpoint is not a reserved stable SSH endpoint")?;
    if reported_endpoint != raw_reported_endpoint
        || raw_reported_endpoint != normalized_reported_endpoint
    {
        return Err(format!(
            "PaaS /ssh-command response endpoint {normalized_reported_endpoint} is not canonical"
        )
        .into());
    }
    if normalized_reported_endpoint == command_endpoint {
        return Ok(());
    }
    Err(format!(
        "PaaS stable SSH endpoint {normalized_reported_endpoint} does not match endpoint parsed from stable SSH endpoint command {command_endpoint}"
    )
    .into())
}

fn ensure_ssh_command_matches_endpoint(
    command: &str,
    endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let actual = ssh_endpoint_string(command)
        .ok_or_else(|| format!("could not parse stable SSH endpoint command: {command}"))?;
    let expected = normalize_stable_ssh_endpoint(endpoint)?;
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "Stable SSH endpoint command resolves to {actual}, which does not match reserved endpoint {expected}"
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::app::should_retry_template_deployment_status_error;
    use std::io::{Read, Write};

    #[test]
    fn template_set_path_refuses_reserved_config_keys() {
        // cap#410 C4: the template deploy's --set path goes through the
        // shared parse_config_inputs, so a reserved key is refused there
        // too — before any network call — with the key name in the
        // message.
        let err = parse_config_inputs(&["CAP_IMAGE=x".to_string()], &[]).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("CAP_IMAGE"), "{message}");
        assert!(message.contains("reserved"), "{message}");
        assert!(!message.contains("=x"), "values must not appear: {message}");
    }
    use terminal_delivery_support::deployment_entry_json;

    #[tokio::test]
    async fn bootstrap_subphase_timings_are_nested_fixed_and_opt_in() {
        let phases = [
            (
                DeployPhase::BootstrapEndpointAcquisition,
                "bootstrap_endpoint_acquisition",
            ),
            (DeployPhase::BootstrapAttestation, "bootstrap_attestation"),
            (DeployPhase::BootstrapChallenge, "bootstrap_challenge"),
            (
                DeployPhase::BootstrapStateFallback,
                "bootstrap_state_fallback",
            ),
            (DeployPhase::BootstrapPollSleep, "bootstrap_poll_sleep"),
        ];
        for (phase, label) in phases {
            let disabled = DeployTimings::new(false, |_: &[u8]| -> std::io::Result<()> {
                panic!("disabled nested timing wrote output")
            });
            assert_eq!(disabled.run(phase, async { Ok::<_, &str>(7) }).await, Ok(7));

            let output = std::cell::RefCell::new(Vec::new());
            let timings = DeployTimings::new(true, |line: &[u8]| {
                output.borrow_mut().extend_from_slice(line);
                Ok(())
            });
            let result = timings
                .run(DeployPhase::BootstrapWait, async {
                    timings.run(phase, async { Ok::<_, &str>(7) }).await?;
                    timings
                        .run(phase, async {
                            Err::<(), _>("SECRET endpoint token evidence")
                        })
                        .await
                })
                .await;
            assert_eq!(result, Err("SECRET endpoint token evidence"));
            let mut pending = Box::pin(timings.run(
                DeployPhase::BootstrapWait,
                timings.run(phase, std::future::pending::<Result<(), &str>>()),
            ));
            assert!(futures::poll!(pending.as_mut()).is_pending());
            drop(pending);

            let output = String::from_utf8(output.into_inner()).unwrap();
            assert!(!output.contains("SECRET"));
            let records: Vec<serde_json::Value> = output
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records.len(), 5);
            for (index, outcome) in ["success", "error", "error", "cancelled", "cancelled"]
                .iter()
                .enumerate()
            {
                let record = &records[index];
                assert_eq!(record.as_object().unwrap().len(), 6);
                assert_eq!(record["event"], "template_deploy_timing");
                assert_eq!(
                    record["phase"],
                    if index == 2 || index == 4 {
                        "bootstrap_wait"
                    } else {
                        label
                    }
                );
                assert_eq!(record["outcome"], *outcome);
                assert_eq!(record["run_id"], records[0]["run_id"]);
                let elapsed = record["elapsed_ms"].as_f64().unwrap();
                assert!(elapsed.is_finite() && elapsed >= 0.0);
            }
            assert!(records[0]["error_category"].is_null());
            assert_eq!(records[1]["error_category"], label);
            assert_eq!(records[3]["error_category"], "cancelled");
        }
    }

    #[tokio::test]
    async fn timing_records_success_error_cancel_and_redacts() {
        let output = std::cell::RefCell::new(Vec::new());
        let timings = DeployTimings::new(true, |line: &[u8]| {
            output.borrow_mut().extend_from_slice(line);
            Ok(())
        });
        assert_eq!(
            timings
                .run(DeployPhase::DeployRequest, async { Ok::<_, &str>(7) })
                .await,
            Ok(7)
        );
        assert_eq!(
            timings
                .run(DeployPhase::Ownership, async {
                    Err::<(), _>("SECRET-token-password-config")
                })
                .await,
            Err("SECRET-token-password-config")
        );
        let mut pending = Box::pin(timings.run(
            DeployPhase::BootstrapWait,
            std::future::pending::<Result<(), &str>>(),
        ));
        assert!(futures::poll!(pending.as_mut()).is_pending());
        drop(pending);
        let output = String::from_utf8(output.into_inner()).unwrap();
        assert!(!output.contains("SECRET"));
        let records: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 3);
        for (record, outcome) in records.iter().zip(["success", "error", "cancelled"]) {
            assert_eq!(record["event"], "template_deploy_timing");
            assert_eq!(record["outcome"], outcome);
            assert!(record["elapsed_ms"].is_number());
            assert_eq!(record["run_id"], records[0]["run_id"]);
        }
        assert_eq!(records[1]["error_category"], "ownership");
        assert_eq!(records[2]["error_category"], "cancelled");
    }

    #[tokio::test]
    async fn timing_opt_out_and_sink_failure_do_not_affect_results() {
        let timings = DeployTimings::new(false, |_: &[u8]| -> std::io::Result<()> {
            panic!("disabled timing wrote output")
        });
        assert!(
            timings
                .run(DeployPhase::Total, async { Ok::<_, &str>(()) })
                .await
                .is_ok()
        );
        let timings = DeployTimings::new(true, |_: &[u8]| {
            Err(std::io::Error::other("SECRET sink error"))
        });
        assert!(
            timings
                .run(DeployPhase::Total, async { Ok::<_, &str>(()) })
                .await
                .is_ok()
        );
    }

    #[test]
    fn timing_flag_defaults_off_and_combines_with_json_no_wait() {
        use clap::Parser as _;
        for enabled in [false, true] {
            let mut argv = vec![
                "enclava",
                "template",
                "deploy",
                "--name",
                "shell",
                "--json",
                "--no-wait",
            ];
            if enabled {
                argv.push("--timings");
            }
            let cli = crate::commands::Cli::try_parse_from(argv).unwrap();
            let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command
            else {
                panic!("deploy expected")
            };
            assert_eq!(args.timings, enabled);
            assert!(args.json && args.no_wait);
        }
    }

    #[tokio::test]
    async fn timing_no_wait_never_polls_or_reports_ssh_work() {
        let output = std::cell::RefCell::new(Vec::new());
        let timings = DeployTimings::new(true, |line: &[u8]| {
            output.borrow_mut().extend_from_slice(line);
            Ok(())
        });
        let result = timings
            .ssh_command(true, async {
                panic!("no-wait polled SSH work");
                #[allow(unreachable_code)]
                Ok::<(), &str>(())
            })
            .await;
        assert_eq!(result, Ok(None));
        assert!(output.borrow().is_empty());
        assert_eq!(
            timings.ssh_command(false, async { Ok::<_, &str>(7) }).await,
            Ok(Some(7))
        );
        let record: serde_json::Value = serde_json::from_slice(&output.borrow()).unwrap();
        assert_eq!(record["phase"], "ssh_command_readiness");
        assert_eq!(record["outcome"], "success");
    }

    #[tokio::test]
    async fn timing_total_captures_validation_failure_without_remote_access() {
        use clap::Parser as _;
        for enabled in [false, true] {
            let mut argv = vec![
                "enclava",
                "template",
                "deploy",
                "--name",
                "SECRET/invalid",
                "--json",
            ];
            if enabled {
                argv.push("--timings");
            }
            let cli = crate::commands::Cli::try_parse_from(argv).unwrap();
            let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command
            else {
                panic!("deploy expected")
            };
            let output = std::cell::RefCell::new(Vec::new());
            assert!(
                deploy_to_timing_sink(*args, |line| {
                    output.borrow_mut().extend_from_slice(line);
                    Ok(())
                })
                .await
                .is_err()
            );
            if enabled {
                let record: serde_json::Value = serde_json::from_slice(&output.borrow()).unwrap();
                assert_eq!(record["phase"], "total");
                assert_eq!(record["outcome"], "error");
                assert!(
                    !String::from_utf8(output.into_inner())
                        .unwrap()
                        .contains("SECRET")
                );
            } else {
                assert!(output.borrow().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn timing_does_not_change_stdout_json() {
        let stderr = std::cell::RefCell::new(Vec::new());
        let timings = DeployTimings::new(true, |line: &[u8]| {
            stderr.borrow_mut().extend_from_slice(line);
            Ok(())
        });
        let render = || {
            deploy_response_output(DeployResponseOutput {
                template_slug: "debian-ssh-ngrok",
                instance_name: "SECRET-instance",
                app_url: "https://shell.enclava.dev",
                deployment_id: "SECRET-deployment",
                stable_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
                ssh_command: None,
                ssh_endpoint: None,
                log_key_id: None,
                log_private_key_file: None,
                json: true,
            })
        };
        let expected = render().unwrap();
        let stdout = timings
            .run(DeployPhase::Total, async { render() })
            .await
            .unwrap();
        assert_eq!(stdout, expected);
        let _: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert!(!stdout.contains("template_deploy_timing"));
        let stderr = String::from_utf8(stderr.into_inner()).unwrap();
        assert!(!stderr.contains("SECRET"));
        let _: serde_json::Value = serde_json::from_str(&stderr).unwrap();
    }
    use enclava_cli::api_types::{
        ConfigTokenResponse, HostedTemplateConfigValidation, HostedTemplateEgressRule,
        HostedTemplateResources,
    };
    const VALID_ED25519_PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOlL21WHthjyXNuxzes5bVqCCqgyWDuMvXcWhOxRGL1P cli-test@example";

    #[test]
    fn template_deploy_default_covers_managed_config_delivery() {
        use clap::Parser as _;

        let cli = crate::commands::Cli::try_parse_from([
            "enclava", "template", "deploy", "--name", "shell",
        ])
        .expect("template deploy arguments should parse");
        let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command else {
            panic!("expected template deploy command");
        };
        assert_eq!(args.ssh_timeout_seconds, 1800);
    }

    #[test]
    fn unheld_template_deploy_stores_customer_config_before_the_managed_wait() {
        let order = template_config_phase_order(false);
        let customer = order
            .iter()
            .position(|phase| *phase == TemplateConfigPhase::CustomerWrite)
            .expect("customer config is always delivered");
        let wait = order
            .iter()
            .position(|phase| *phase == TemplateConfigPhase::ManagedWait)
            .expect("managed delivery is waited out");
        let enqueue = order
            .iter()
            .position(|phase| *phase == TemplateConfigPhase::ManagedEnqueue)
            .expect("managed delivery is enqueued");
        assert!(
            enqueue < customer && customer < wait,
            "an unheld deploy must enqueue managed config, store customer config, then wait; killing the client during the wait is otherwise a permanent waiting_for_config loop. order={order:?}"
        );
    }

    #[test]
    fn held_template_deploy_keeps_customer_config_after_the_managed_wait() {
        let order = template_config_phase_order(true);
        assert_eq!(
            order,
            &[
                TemplateConfigPhase::ManagedEnqueue,
                TemplateConfigPhase::ManagedWait,
                TemplateConfigPhase::CustomerWrite,
            ]
        );
    }

    #[test]
    fn managed_wait_failure_does_not_claim_customer_config_is_missing_after_it_was_stored() {
        for continues in [true, false] {
            let stored = managed_wait_customer_config_clause(true, continues);
            assert!(
                !stored.contains("did not deliver customer config"),
                "a wait failure after the TEE write must not tell the operator the customer key is missing: {stored}"
            );
        }
        let terminal = managed_wait_customer_config_clause(true, false);
        assert!(
            !terminal.contains("continues on its own"),
            "an exhausted managed delivery does not continue: {terminal}"
        );
        assert_eq!(
            managed_wait_customer_config_clause(false, true),
            "this command did not deliver customer config"
        );
        assert_eq!(
            managed_wait_customer_config_clause(false, false),
            "this command did not deliver customer config"
        );
    }

    #[tokio::test]
    async fn managed_config_wait_names_already_stored_customer_config_on_timeout() {
        let api = ApiClient::new("http://127.0.0.1:1", Some("test-token".to_string()));
        let error = wait_for_paas_managed_config_keys(
            &api,
            "shell",
            &["MANAGED_KEY".to_string()],
            DeploymentWait::trusted("deploy-1", None),
            Duration::from_secs(0),
            None,
            &HashMap::new(),
            false,
            None,
            &ProgressBar::hidden(),
            true,
        )
        .await
        .expect_err("a zero budget must time the wait out immediately");
        let message = error.to_string();
        assert!(
            message.contains("already in the TEE"),
            "stored customer config must be named: {message}"
        );
        assert!(
            !message.contains("did not deliver customer config"),
            "the timeout must not claim the customer key is missing: {message}"
        );
    }

    #[tokio::test]
    async fn configless_deploys_need_no_tee_token() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Devin, thread at 2026-12-04T01:12:04Z: the phase-loop arm required
        // the TEE config token unconditionally, so a configless deploy (no
        // customer keys, `config_token: null`) failed with a missing-token
        // error instead of completing - and a HELD configless deploy never
        // reached its roll release. Main required the token only for a
        // nonempty customer-config batch; the helper keeps that scope.
        let timings = DeployTimings::new(false, |_line: &[u8]| Ok(()));
        let api = ApiClient::new("http://127.0.0.1:1", Some("test-token".to_string()));
        deliver_customer_template_config(
            &api,
            &timings,
            None,
            "shell",
            DeploymentWait::trusted("deploy-1", None),
            false,
            1,
            None,
            &ProgressBar::hidden(),
            false,
            &[],
            false,
            "deploy-1",
            None,
        )
        .await
        .expect("a configless unheld deploy must not require a TEE config token");

        // A held configless deploy still releases its roll without a token.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind configless release fixture");
        let addr = listener
            .local_addr()
            .expect("configless release fixture addr");
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0_u8; 1024];
                let read = stream.read(&mut request).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request[..read]).to_string());
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                    .await
                    .expect("write release response");
            }
        });
        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
        deliver_customer_template_config(
            &api,
            &timings,
            None,
            "shell",
            DeploymentWait::trusted("deploy-1", None),
            false,
            1,
            None,
            &ProgressBar::hidden(),
            false,
            &[],
            true,
            "deploy-1",
            Some(Instant::now() + Duration::from_secs(60)),
        )
        .await
        .expect("a configless held deploy must release its roll without a TEE config token");
        {
            let requests = requests.lock().unwrap();
            assert_eq!(
                requests.len(),
                1,
                "the held roll must be released exactly once: {requests:?}"
            );
            assert!(
                requests[0]
                    .contains("POST /apps/shell/deployments/deploy-1/customer-config-released"),
                "unexpected release request: {requests:?}"
            );
        }

        // A deploy WITH customer config still requires the token (main's
        // guard, now scoped to the nonempty batch).
        let error = deliver_customer_template_config(
            &api,
            &timings,
            None,
            "shell",
            DeploymentWait::trusted("deploy-1", None),
            false,
            1,
            None,
            &ProgressBar::hidden(),
            false,
            &[("SSH_PUBLIC_KEYS", "key-material".to_string())],
            false,
            "deploy-1",
            None,
        )
        .await
        .expect_err("a deploy with customer config must still require the TEE token");
        assert_eq!(error.to_string(), "PaaS did not return a TEE config token");
    }

    #[test]
    fn managed_config_progress_reports_safe_counts() {
        assert_eq!(
            managed_config_progress_message(
                7,
                13,
                Duration::from_secs(372),
                Duration::from_secs(1800),
                false,
            ),
            "[06:12 / 30:00] Platform config: 7/13"
        );
        // Receipt mode keeps every key unready until the receipt lands: the
        // surface must say so instead of rendering a frozen counter.
        let pending = managed_config_progress_message(
            0,
            13,
            Duration::from_secs(372),
            Duration::from_secs(1800),
            true,
        );
        assert!(pending.contains("delivery receipt"), "{pending}");
        assert!(!pending.contains("0/13"), "{pending}");
    }

    fn hosted_template_with_stable_ssh() -> HostedTemplate {
        HostedTemplate {
            slug: "debian-ssh-ngrok".to_string(),
            name: "Debian Stable SSH Endpoint".to_string(),
            description: "SSH template".to_string(),
            features: vec![
                "SSH over a stable SSH endpoint".to_string(),
                "PaaS-provisioned ngrok TCP address".to_string(),
            ],
            version: "2026-06-18".to_string(),
            image: "ghcr.io/enclava-labs/debian-ssh-ngrok-template@sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff".to_string(),
            source_provider: Some("github".to_string()),
            source_repository: Some("enclava-labs/debian-ssh-ngrok-template".to_string()),
            signer_subject: Some("https://github.com/enclava-labs/enclava-paas/.github/workflows/debian-ssh-ngrok-template-image.yml@refs/heads/main".to_string()),
            signer_issuer: Some("https://token.actions.githubusercontent.com".to_string()),
            workload_security_profile: Some("restricted".to_string()),
            container_name: "web".to_string(),
            command: vec![
                "/bin/sh".to_string(),
                "-lc".to_string(),
                "exec /usr/local/bin/debian-ssh-entrypoint".to_string(),
            ],
            port: 8080,
            unlock_mode: "password".to_string(),
            health_path: Some("/healthz".to_string()),
            health_interval: Some(30),
            health_timeout: Some(5),
            resources: HostedTemplateResources {
                cpu: "1".to_string(),
                memory: "1Gi".to_string(),
                storage: "10Gi".to_string(),
                tls_storage: "2Gi".to_string(),
            },
            storage_paths: vec![],
            egress_allowlist: vec![HostedTemplateEgressRule {
                host: "6.tcp.eu.ngrok.io".to_string(),
                ports: vec![17958],
            }],
            egress_mode: "restricted".to_string(),
            paas_managed_config_keys: vec!["NGROK_AUTHTOKEN".to_string()],
            config_keys: vec![
                HostedTemplateConfigKey {
                    key: "NGROK_TCP_URL".to_string(),
                    label: "Stable SSH endpoint".to_string(),
                    description: "Optional existing reserved stable SSH endpoint.".to_string(),
                    input_type: "text".to_string(),
                    required: false,
                    secret: false,
                    generated: true,
                    default_value: None,
                    validation: Some(HostedTemplateConfigValidation {
                        format: Some("ngrok_tcp_url".to_string()),
                        example: Some("6.tcp.eu.ngrok.io:17958".to_string()),
                        max_bytes: Some(255),
                        max_items: None,
                        allowed_algorithms: vec![],
                    }),
                },
                HostedTemplateConfigKey {
                    key: "DEBIAN_SSH_AUTHORIZED_KEYS".to_string(),
                    label: "SSH public keys".to_string(),
                    description: "One SSH public key per line.".to_string(),
                    input_type: "ssh_public_keys".to_string(),
                    required: true,
                    secret: false,
                    generated: false,
                    default_value: None,
                    validation: None,
                },
            ],
            persistence_path: Some("/state".to_string()),
            security_notes: vec![],
        }
    }

    #[test]
    fn ngrok_tcp_url_normalizes_tcp_scheme() {
        assert_eq!(
            normalize_ngrok_tcp_url("tcp://6.tcp.eu.ngrok.io:17958").unwrap(),
            "6.tcp.eu.ngrok.io:17958"
        );
        assert_eq!(
            normalize_ngrok_tcp_url("TCP://6.TCP.EU.NGROK.IO:17958").unwrap(),
            "6.tcp.eu.ngrok.io:17958"
        );
        assert_eq!(
            normalize_ngrok_tcp_url("TCP://6.TCP.EU.NGROK.IO.:17958").unwrap(),
            "6.tcp.eu.ngrok.io:17958"
        );
        assert_eq!(
            normalize_ngrok_tcp_url("1.tcp.ngrok.io:22222").unwrap(),
            "1.tcp.ngrok.io:22222"
        );
    }

    #[test]
    fn ngrok_tcp_url_rejects_non_ngrok_hosts() {
        assert!(normalize_ngrok_tcp_url("example.com:22").is_err());
        assert!(normalize_ngrok_tcp_url("relay.enclava.me:20001").is_err());
        assert!(normalize_ngrok_tcp_url("tcp.eu.ngrok.io:17958").is_err());
        assert!(normalize_ngrok_tcp_url("6.foo.eu.ngrok.io:17958").is_err());
        assert!(normalize_ngrok_tcp_url("6.tcp.eu.extra.ngrok.io:17958").is_err());
        assert!(normalize_ngrok_tcp_url("6.tcp.eu.ngrok.example:17958").is_err());
        assert!(
            normalize_ngrok_tcp_url(&format!("{}.tcp.eu.ngrok.io:17958", "a".repeat(64))).is_err()
        );
    }

    #[test]
    fn ngrok_tcp_url_rejects_non_decimal_ports() {
        assert!(normalize_ngrok_tcp_url("6.tcp.eu.ngrok.io:+123").is_err());
        assert!(normalize_ngrok_tcp_url("6.tcp.eu.ngrok.io:1e2").is_err());
        assert!(normalize_ngrok_tcp_url("6.tcp.eu.ngrok.io:000123").is_err());
    }

    #[test]
    fn stable_ssh_endpoint_accepts_frp_relay_host() {
        assert_eq!(
            normalize_stable_ssh_endpoint("tcp://Relay.Enclava.Me:20001").unwrap(),
            "relay.enclava.me:20001"
        );
    }

    #[test]
    fn tee_config_url_normalizes_confidential_endpoint() {
        assert_eq!(
            template_config_endpoint_url("https://TEE.Enclava.Dev./").unwrap(),
            "https://tee.enclava.dev/.well-known/confidential/config"
        );
        assert_eq!(
            template_config_endpoint_url("https://tee.enclava.dev/.well-known/confidential")
                .unwrap(),
            "https://tee.enclava.dev/.well-known/confidential/config"
        );
        assert_eq!(
            template_config_endpoint_url(
                "https://tee.enclava.dev/.well-known/confidential/config?ignored=true#frag",
            )
            .unwrap(),
            "https://tee.enclava.dev/.well-known/confidential/config"
        );
        assert_eq!(
            template_config_endpoint_url("http://localhost:8080/.well-known/confidential").unwrap(),
            "http://localhost:8080/.well-known/confidential/config"
        );
        assert_eq!(
            template_config_endpoint_url("http://127.0.0.1:8080/.well-known/confidential").unwrap(),
            "http://127.0.0.1:8080/.well-known/confidential/config"
        );
        assert_eq!(
            template_config_endpoint_url("http://[::1]:8080/.well-known/confidential").unwrap(),
            "http://[::1]:8080/.well-known/confidential/config"
        );
    }

    #[test]
    fn tee_config_url_rejects_credentials_and_custom_paths() {
        for url in [
            "",
            "file:///tmp/config",
            "http://tee.enclava.dev/.well-known/confidential/config",
            "https://user:pass@tee.enclava.dev/.well-known/confidential/config",
            "https://tee.enclava.dev:8443/.well-known/confidential/config",
            "https://tee.enclava.dev/custom/config",
            "https://-tee.enclava.dev/.well-known/confidential/config",
            "https://tee-.enclava.dev/.well-known/confidential/config",
            "https://123.456/.well-known/confidential/config",
            "https://8.8.8.8/.well-known/confidential/config",
            "http://8.8.8.8:8080/.well-known/confidential/config",
            "https://tee.example.test/.well-known/confidential/config",
            "https://tee.example.com/.well-known/confidential/config",
        ] {
            assert!(
                template_config_endpoint_url(url).is_err(),
                "expected {url:?} to be rejected"
            );
        }
    }

    #[test]
    fn deploy_omits_stable_endpoint_by_default_and_accepts_optional_import() {
        assert_eq!(template_create_config(None), serde_json::json!({}));
        assert_eq!(
            template_create_config(Some("6.tcp.eu.ngrok.io:17958")),
            serde_json::json!({
                "NGROK_TCP_URL": "6.tcp.eu.ngrok.io:17958"
            })
        );
        assert_eq!(
            normalize_ngrok_tcp_url("tcp://6.TCP.EU.NGROK.IO:17958").unwrap(),
            "6.tcp.eu.ngrok.io:17958"
        );
    }

    #[test]
    fn deploy_cli_defers_stable_endpoint_requirement_to_debian_ssh_runtime_and_accepts_legacy_alias()
     {
        use clap::Parser as _;

        let cli = crate::commands::Cli::try_parse_from([
            "enclava", "template", "deploy", "--name", "shell",
        ])
        .expect("template deploy should parse without making every template SSH-specific");

        let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command else {
            panic!("expected template deploy command");
        };
        assert_eq!(args.template, DEBIAN_SSH_FRP_TEMPLATE);
        assert_eq!(args.ngrok_tcp_url, None);
        assert_eq!(
            template_create_config(args.ngrok_tcp_url.as_deref()),
            serde_json::json!({})
        );

        let cli = crate::commands::Cli::try_parse_from([
            "enclava",
            "template",
            "deploy",
            "--name",
            "shell",
            "--ngrok-tcp-url",
            "6.tcp.eu.ngrok.io:17958",
        ])
        .expect("legacy ngrok endpoint flag must remain accepted");
        let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command else {
            panic!("expected template deploy command");
        };
        assert_eq!(
            args.ngrok_tcp_url.as_deref(),
            Some("6.tcp.eu.ngrok.io:17958")
        );

        let cli = crate::commands::Cli::try_parse_from([
            "enclava",
            "template",
            "deploy",
            "--name",
            "shell",
            "--storage-password-file",
            "/tmp/enclava-password",
        ])
        .expect("template deploy should accept storage password file");
        let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command else {
            panic!("expected template deploy command");
        };
        assert_eq!(
            args.storage_password_file.as_deref(),
            Some(std::path::Path::new("/tmp/enclava-password"))
        );
    }

    #[test]
    fn deploy_help_names_stable_ssh_endpoint_and_legacy_alias() {
        use clap::Parser as _;

        let help =
            match crate::commands::Cli::try_parse_from(["enclava", "template", "deploy", "--help"])
            {
                Ok(_) => panic!("help should exit through clap"),
                Err(error) => error.to_string(),
            };

        assert!(
            help.contains("Existing reserved stable SSH endpoint"),
            "template deploy help should frame --stable-ssh-endpoint as an optional import path: {help}"
        );
        assert!(
            help.contains("--stable-ssh-endpoint <HOST:PORT>"),
            "template deploy help should lead with --stable-ssh-endpoint: {help}"
        );
        assert!(
            help.contains("--ngrok-tcp-url"),
            "template deploy help should keep the legacy --ngrok-tcp-url alias visible: {help}"
        );
        assert!(
            help.contains("stable SSH endpoint command readiness"),
            "template deploy help should frame --no-wait around stable SSH endpoint command readiness: {help}"
        );
        assert!(
            help.contains("stable SSH endpoint command details"),
            "template deploy JSON help should name the stable SSH endpoint command: {help}"
        );
        assert!(
            help.contains("--storage-password-file <PATH>"),
            "template deploy help should expose non-interactive password-mode deploy support: {help}"
        );
        assert!(
            help.contains("--log-key <KEY_ID>")
                && help.contains("--generate-log-key <KEY_ID>")
                && help.contains("--log-private-key-file <PATH>"),
            "template deploy help should expose pre-deploy tenant log-encryption setup: {help}"
        );
        let command_centric_hint = ["for a stable SSH", " command"].concat();
        assert!(
            !help.contains(&command_centric_hint),
            "template deploy help should not frame the reserved endpoint as merely command-oriented: {help}"
        );
    }

    #[test]
    fn deploy_cli_accepts_predeploy_log_encryption_options() {
        use clap::Parser as _;

        let cli = crate::commands::Cli::try_parse_from([
            "enclava",
            "template",
            "deploy",
            "--name",
            "shell",
            "--log-key",
            "team-logs",
        ])
        .expect("template deploy should accept an existing log key");
        let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command else {
            panic!("expected template deploy command");
        };
        assert_eq!(args.log_key.as_deref(), Some("team-logs"));
        assert_eq!(args.generate_log_key, None);

        let cli = crate::commands::Cli::try_parse_from([
            "enclava",
            "template",
            "deploy",
            "--name",
            "shell",
            "--generate-log-key",
            "shell-logs",
            "--log-private-key-file",
            "/tmp/shell-logs.x25519",
        ])
        .expect("template deploy should generate and store a new log key");
        let crate::commands::Command::Template(TemplateCommand::Deploy(args)) = cli.command else {
            panic!("expected template deploy command");
        };
        assert_eq!(args.generate_log_key.as_deref(), Some("shell-logs"));
        assert_eq!(args.log_key, None);
        assert_eq!(
            args.log_private_key_file.as_deref(),
            Some(std::path::Path::new("/tmp/shell-logs.x25519"))
        );

        assert!(
            crate::commands::Cli::try_parse_from([
                "enclava",
                "template",
                "deploy",
                "--name",
                "shell",
                "--log-key",
                "team-logs",
                "--generate-log-key",
                "shell-logs",
            ])
            .is_err(),
            "existing and generated log-key choices must conflict"
        );
        assert!(
            crate::commands::Cli::try_parse_from([
                "enclava",
                "template",
                "deploy",
                "--name",
                "shell",
                "--log-private-key-file",
                "/tmp/shell-logs.x25519",
            ])
            .is_err(),
            "a private-key path without key generation must be rejected"
        );
    }

    #[test]
    fn template_deploy_requires_requested_log_key_in_signed_policy() {
        let config = enclava_engine::types::LogEncryptionConfig {
            algorithm: "x25519-hpke-v1".to_string(),
            key_id: "shell-logs".to_string(),
            public_key_base64url: "public-key".to_string(),
            public_key_sha256: "sha256:public-key".to_string(),
        };
        let prepared = PreparedTemplateLogKey {
            config: config.clone(),
            private_key_file: None,
        };

        verify_signed_template_log_key(Some(&prepared), Some(&config)).unwrap();
        verify_signed_template_log_key(None, None).unwrap();

        let mut different = config.clone();
        different.key_id = "other-key".to_string();
        let mismatch = verify_signed_template_log_key(Some(&prepared), Some(&different))
            .unwrap_err()
            .to_string();
        assert!(mismatch.contains("does not match requested key `shell-logs`"));

        let missing = verify_signed_template_log_key(Some(&prepared), None)
            .unwrap_err()
            .to_string();
        assert!(missing.contains("omitted requested log-encryption key `shell-logs`"));
    }

    #[test]
    fn template_deploy_validates_log_key_selection_response() {
        let selected = enclava_cli::api_types::LogEncryptionKey {
            key_id: "shell-logs".to_string(),
            algorithm: "x25519-hpke-v1".to_string(),
            public_key_base64url: "public-key".to_string(),
            public_key_sha256: "sha256:public-key".to_string(),
            label: None,
            status: "active".to_string(),
            active_for_app: true,
            selected_at: Some("2026-07-15T00:00:00Z".to_string()),
            created_at: "2026-07-15T00:00:00Z".to_string(),
            revoked_at: None,
        };

        verify_selected_template_log_key("shell-logs", &selected).unwrap();

        let mut stale = selected;
        stale.key_id = "stale-key".to_string();
        let mismatch = verify_selected_template_log_key("shell-logs", &stale)
            .unwrap_err()
            .to_string();
        assert!(
            mismatch.contains("returned key `stale-key` instead of requested key `shell-logs`")
        );

        stale.key_id = "shell-logs".to_string();
        stale.active_for_app = false;
        let inactive = verify_selected_template_log_key("shell-logs", &stale)
            .unwrap_err()
            .to_string();
        assert!(inactive.contains("did not confirm requested key `shell-logs` as active"));

        stale.active_for_app = true;
        stale.status = "revoked".to_string();
        let revoked = verify_selected_template_log_key("shell-logs", &stale)
            .unwrap_err()
            .to_string();
        assert!(revoked.contains("did not confirm requested key `shell-logs` as active"));
    }

    #[test]
    fn ssh_command_help_names_stable_ssh_endpoint_and_legacy_alias() {
        use clap::Parser as _;

        let help = match crate::commands::Cli::try_parse_from([
            "enclava",
            "template",
            "ssh-command",
            "--help",
        ]) {
            Ok(_) => panic!("help should exit through clap"),
            Err(error) => error.to_string(),
        };

        assert!(
            help.contains("Reserved stable SSH endpoint expected for this app"),
            "template ssh-command help should frame --stable-ssh-endpoint as a stable SSH endpoint assertion: {help}"
        );
        assert!(
            help.contains("--stable-ssh-endpoint <HOST:PORT>"),
            "template ssh-command help should lead with --stable-ssh-endpoint: {help}"
        );
        assert!(
            help.contains("--ngrok-tcp-url"),
            "template ssh-command help should keep the legacy --ngrok-tcp-url alias visible: {help}"
        );
        assert!(
            help.contains("stable SSH endpoint command as ready"),
            "template ssh-command help should describe waiting for stable SSH endpoint command readiness: {help}"
        );
        assert!(
            help.contains("stable SSH endpoint command and parsed stable SSH endpoint"),
            "template ssh-command JSON help should describe endpoint-first JSON output: {help}"
        );
        let command_centric_hint = ["returned stable SSH", " command"].concat();
        assert!(
            !help.contains(&command_centric_hint),
            "template ssh-command help should not frame the reserved endpoint as merely command-oriented: {help}"
        );
    }

    #[test]
    fn template_help_names_ssh_command_as_stable_ssh_endpoint_recovery() {
        use clap::Parser as _;

        let help = match crate::commands::Cli::try_parse_from(["enclava", "template", "--help"]) {
            Ok(_) => panic!("help should exit through clap"),
            Err(error) => error.to_string(),
        };

        assert!(
            help.contains("Fetch and validate the PaaS-rendered stable SSH endpoint command"),
            "template help should make ssh-command discoverable as stable SSH endpoint recovery: {help}"
        );
    }

    #[tokio::test]
    async fn unknown_templates_are_resolved_by_paas_before_ssh_validation() {
        let err = deploy(TemplateDeployArgs {
            template: "future-template".to_string(),
            name: "shell".to_string(),
            ssh_public_keys: vec![],
            ssh_public_key_files: vec![],
            set: vec![],
            set_file: vec![],
            ngrok_tcp_url: None,
            no_wait: false,
            timings: false,
            ssh_timeout_seconds: DEFAULT_TEMPLATE_DEPLOY_TIMEOUT_SECONDS,
            storage_password_file: None,
            log_key: None,
            generate_log_key: None,
            log_private_key_file: None,
            json: false,
            store_mnemonic: false,
            no_store_mnemonic: false,
        })
        .await
        .expect_err("unknown templates should fail before stable SSH endpoint validation");

        let message = err.to_string();
        assert!(
            !message.contains("stored stable SSH endpoint")
                && !message.contains("PaaS template response")
                && !message.contains("submitted stable SSH endpoint"),
            "unknown template errors must not come from stable SSH endpoint validation: {message}"
        );
    }

    #[test]
    fn template_customer_config_pairs_reject_generated_keys() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys[0] = HostedTemplateConfigKey {
            key: "NGROK_TCP_URL".to_string(),
            label: "Stable SSH endpoint".to_string(),
            description: "Optional existing reserved stable SSH endpoint.".to_string(),
            input_type: "text".to_string(),
            required: false,
            secret: false,
            generated: true,
            default_value: None,
            validation: None,
        };
        let set_pairs = vec![(
            "NGROK_TCP_URL".to_string(),
            "6.tcp.eu.ngrok.io:17958".to_string(),
        )];
        let err = template_customer_config_pairs(Some(&template), "", &set_pairs)
            .expect_err("platform-generated keys must not ride --set");
        let message = err.to_string();
        assert!(message.contains("NGROK_TCP_URL"), "{message}");
        assert!(message.contains("--stable-ssh-endpoint"), "{message}");
    }

    #[test]
    fn missing_required_config_keys_gates_fresh_deploys_only() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.push(HostedTemplateConfigKey {
            key: "API_TOKEN".to_string(),
            label: "API token".to_string(),
            description: "token".to_string(),
            input_type: "password".to_string(),
            required: true,
            secret: true,
            generated: false,
            default_value: None,
            validation: None,
        });
        assert_eq!(
            missing_required_config_keys(Some(&template), &[]),
            vec!["API_TOKEN"],
            "the SSH key is satisfied by its flags; API_TOKEN is not"
        );
        let provided = vec![("API_TOKEN".to_string(), "t".to_string())];
        assert!(missing_required_config_keys(Some(&template), &provided).is_empty());
        template.config_keys.last_mut().unwrap().default_value = Some("x".to_string());
        assert!(
            missing_required_config_keys(Some(&template), &[]).is_empty(),
            "a declared default satisfies the requirement"
        );
        // PaaS-managed keys are the platform's job even when required.
        template.config_keys.last_mut().unwrap().default_value = None;
        template
            .paas_managed_config_keys
            .push("API_TOKEN".to_string());
        assert!(missing_required_config_keys(Some(&template), &[]).is_empty());
    }

    #[test]
    fn template_customer_config_pairs_default_size_cap() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.push(HostedTemplateConfigKey {
            key: "NOTE".to_string(),
            label: "Note".to_string(),
            description: "note".to_string(),
            input_type: "text".to_string(),
            required: false,
            secret: false,
            generated: false,
            default_value: None,
            validation: None,
        });
        let big = vec![("NOTE".to_string(), "x".repeat(32 * 1024 + 1))];
        assert!(template_customer_config_pairs(Some(&template), "", &big).is_err());
        let ok = vec![("NOTE".to_string(), "x".repeat(32 * 1024))];
        assert!(template_customer_config_pairs(Some(&template), "", &ok).is_ok());
    }

    #[test]
    fn reject_inline_secret_config_keys_requires_file_sourcing() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.push(HostedTemplateConfigKey {
            key: "API_TOKEN".to_string(),
            label: "API token".to_string(),
            description: "token".to_string(),
            input_type: "password".to_string(),
            required: true,
            secret: true,
            generated: false,
            default_value: None,
            validation: None,
        });
        let inline = vec!["API_TOKEN=abc".to_string()];
        let err = reject_inline_secret_config_keys(Some(&template), &inline).unwrap_err();
        assert!(err.to_string().contains("--set-file"), "{err}");
        assert!(
            reject_inline_secret_config_keys(Some(&template), &["NOTE=hi".into()]).is_ok(),
            "non-secret keys stay inline-friendly"
        );
    }

    #[test]
    fn missing_replayed_config_keys_demands_the_original_batch() {
        let stored = vec!["REGION".to_string(), "API_TOKEN".to_string()];
        let supplied = vec![("REGION", "eu".to_string())];
        assert_eq!(
            missing_replayed_config_keys(&stored, &supplied),
            vec!["API_TOKEN".to_string()]
        );
        let complete = vec![("REGION", "eu".to_string()), ("API_TOKEN", "t".to_string())];
        assert!(missing_replayed_config_keys(&stored, &complete).is_empty());
        // Keys the catalog gained after acceptance are Fresh-only: the
        // replayed batch is checked against the stored names only.
        assert!(missing_replayed_config_keys(&["REGION".to_string()], &supplied).is_empty());
    }

    #[test]
    fn template_instance_name_uses_server_slug_rules() {
        assert_eq!(normalize_slug(" Shell-01 ").unwrap(), "shell-01");
        assert!(normalize_slug("1234").is_err());
        assert!(normalize_slug("-shell").is_err());
        assert!(normalize_slug("shell_01").is_err());
    }

    #[test]
    fn a_template_health_default_is_not_signed() {
        let mut template = hosted_template_with_stable_ssh();
        template.health_path = Some("/healthz".to_string());
        let mut app = stable_ssh_app_response(None);
        app.health_check = Some(Some(enclava_common::app_health::HealthCheck {
            path: "/healthz".to_string(),
            interval_seconds: 30,
            timeout_seconds: 5,
        }));
        let config = template_app_config(&template, "shell-x");
        assert_eq!(
            crate::commands::app::authorized_health_check(&app, &config),
            None
        );
    }

    #[test]
    fn a_template_create_does_not_ask_for_a_stored_health_check() {
        let mut template = hosted_template_with_stable_ssh();
        template.health_path = Some("/healthz".to_string());
        let request = template_create_app_request(&template, "shell-x", None).unwrap();
        assert!(!request.health_check_enabled);
        let body = serde_json::to_value(&request).unwrap();
        assert!(body.get("health_check_enabled").is_none(), "{body}");
    }

    fn stable_ssh_app_response(endpoint: Option<&str>) -> AppResponse {
        AppResponse {
            egress_mode: None,
            egress_allowlist: None,
            health_check: None,
            id: "app-1".to_string(),
            name: "shell".to_string(),
            namespace: "ns-shell".to_string(),
            instance_id: "instance-1".to_string(),
            service_account: None,
            bootstrap_owner_pubkey_hash: None,
            tenant_instance_identity_hash: None,
            domain: "shell.enclava.dev".to_string(),
            app_domain: None,
            tee_domain: None,
            custom_domain: None,
            status: "running".to_string(),
            unlock_mode: "password".to_string(),
            signer_identity_subject: None,
            signer_identity_issuer: None,
            template_slug: Some(DEBIAN_SSH_NGROK_TEMPLATE.to_string()),
            template_version: Some("2026-06-18".to_string()),
            template_expected: enclava_cli::api_types::TemplateExpected {
                stable_ssh_endpoint: endpoint.map(str::to_string),
                ..Default::default()
            },
            created_at: "2026-06-24T00:00:00Z".to_string(),
        }
    }

    #[tokio::test]
    async fn template_create_rejection_surfaces_the_create_error_not_the_fallback_404() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for (status_line, body) in [
                ("404 Not Found", r#"{"error":"app_not_found"}"#),
                ("409 Conflict", r#"{"error":"stale_owner_seed"}"#),
                ("404 Not Found", r#"{"error":"app_not_found"}"#),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
            seen
        });

        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
        let err = ensure_template_app(&api, &hosted_template_with_stable_ssh(), "shell-x", None)
            .await
            .expect_err("a permanent create rejection must surface");
        let message = err.to_string();
        assert!(message.contains("stale_owner_seed"), "{message}");
        assert!(!message.contains("404"), "{message}");
        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("GET /apps/shell-x "), "{}", seen[0]);
        assert!(seen[1].starts_with("POST /apps "), "{}", seen[1]);
        assert!(seen[2].starts_with("GET /apps/shell-x "), "{}", seen[2]);
    }

    #[tokio::test]
    async fn a_discovered_app_with_a_domain_mirrors_the_domain_into_the_saved_attempt() {
        // cap#464 reviewer item 3 (this row): the command-level mirror
        // regression test for the Fresh branch's post-404 discovery. The
        // outer get_app 404s (the name is absent), then the fresh-app
        // re-read observes the app APPEARED with a custom domain — the
        // 404-race bb97f79b guards. The signed descriptor embeds the
        // discovered domain, and the saved attempt must mirror it so a
        // later retry compares the domain that was actually signed; a
        // domain-less stored record would disagree with the signed
        // descriptor. The POST is made to fail (500, a non-retiring code)
        // so the saved attempt survives exactly as a client death during
        // the request would leave it.
        use chrono::Utc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const INSTANCE: &str = "mirror-app";
        const DISCOVERED_DOMAIN: &str = "app.example.test";
        const TEST_USER_ID: uuid::Uuid =
            uuid::Uuid::from_u128(0x11111111_1111_1111_1111_111111111111);
        const TEST_ORG_ID: uuid::Uuid =
            uuid::Uuid::from_u128(0x22222222_2222_3333_4444_555555555555);
        const TEST_SEED: [u8; 32] = [7u8; 32];

        // The bundled dev release profile only trusts 127.0.0.1:3000/4000
        // (and localhost:3000/4000) as API origins, so the stub serves on
        // the loopback :3000 and the isolated CLI config points at it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
            .await
            .expect("bind the profile-trusted API stub port 127.0.0.1:3000");
        let api_url = "http://127.0.0.1:3000";

        let release = enclava_cli::platform_release::PlatformRelease::load_verified(api_url)
            .expect("the bundled dev profile serves the release baseline");
        let agent_policy_text = "package agent_policy\n\ndefault CreateContainerRequest := true\n";
        let agent_policy_sha256 = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(agent_policy_text.as_bytes()))
        };

        let owner_key = {
            use enclava_cli::keys;
            keys::derive_org_owner_key(TEST_USER_ID, TEST_ORG_ID, &TEST_SEED).unwrap()
        };
        let keyring_response = {
            use enclava_cli::keyring::{Role, sign_keyring, single_member_keyring};
            let keyring =
                single_member_keyring(TEST_ORG_ID, 1, &owner_key, Role::Owner, Utc::now());
            let envelope = serde_json::to_value(sign_keyring(&owner_key, keyring)).unwrap();
            serde_json::json!({
                "org_id": TEST_ORG_ID.to_string(),
                "version": 1,
                "keyring_payload": envelope["keyring"].clone(),
                "signature": envelope["signature"].clone(),
                "signing_pubkey": hex::encode(owner_key.public.to_bytes()),
                "fingerprint": hex::encode(owner_key.public.to_bytes()),
                "created_at": Utc::now(),
            })
        };

        let catalog = serde_json::json!([{
            "slug": "debian-ssh-frp",
            "name": "Debian SSH (FRP)",
            "description": "SSH template over the PaaS FRP relay",
            "version": "2026-12-01",
            "image": format!("ghcr.io/enclava-labs/debian-ssh-frp@sha256:{}", "aa".repeat(32)),
            "signer_subject": "mirror-subject",
            "signer_issuer": "mirror-issuer",
            "container_name": "web",
            "command": ["/usr/sbin/sshd", "-D"],
            "port": 22,
            "unlock_mode": "password",
            "resources": {"cpu": "1", "memory": "1Gi", "storage": "5Gi", "tls_storage": "2Gi"},
            "config_keys": [{
                "key": "DEBIAN_SSH_AUTHORIZED_KEYS",
                "label": "Authorized SSH keys",
                "description": "Public keys allowed to log in",
                "input_type": "ssh_public_keys",
                "required": true,
                "secret": false,
            }],
        }]);
        let discovered_app = serde_json::json!({
            "id": "44444444-4444-4444-4444-444444444444",
            "name": INSTANCE,
            "namespace": format!("cap-{INSTANCE}"),
            "instance_id": format!("instance-{INSTANCE}"),
            "service_account": format!("cap-{INSTANCE}-sa"),
            "bootstrap_owner_pubkey_hash": "33".repeat(32),
            "tenant_instance_identity_hash": "44".repeat(32),
            "domain": format!("{INSTANCE}.tee.enclava.dev"),
            "tee_domain": format!("{INSTANCE}.tee.enclava.dev"),
            "custom_domain": DISCOVERED_DOMAIN,
            "status": "creating",
            "unlock_mode": "password",
            "signer_identity_subject": "mirror-subject",
            "signer_identity_issuer": "mirror-issuer",
            "created_at": "2026-12-02T10:00:00Z",
        });

        // get_app is read twice: the outer read 404s (the name is absent),
        // the fresh-app re-read inside `fresh_app_after_absence` observes
        // the app that appeared WITH a domain.
        let app_reads = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let counter_clone = app_reads.clone();
        let app_json = discovered_app.clone();
        let keyring_json = keyring_response.clone();
        let genpolicy_pin = release.genpolicy_version.clone();
        let address = crate::commands::app::tests::serve_json_api(
            listener,
            requests.clone(),
            move |path: &str| {
                if path == "/templates" {
                    (200, catalog.clone())
                } else if path == "/platform/deployment-context" {
                    (
                        200,
                        serde_json::json!({
                            "api_signing_pubkey": "11".repeat(32),
                            "tls_certificate_broker_url": "http://broker.example.test",
                            "log_spool_state_bind_supported": false,
                        }),
                    )
                } else if path == "/users/me" {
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
                                "is_personal": false,
                            },
                            "orgs": [],
                        }),
                    )
                } else if path == "/users/me/public-keys" {
                    (
                        200,
                        serde_json::json!({
                            "id": "key-1",
                            "public_key": hex::encode(owner_key.public.to_bytes()),
                        }),
                    )
                } else if path == "/orgs/team/keyring" {
                    (200, keyring_json.clone())
                } else if path == "/orgs/team/keyring/bootstrap-signing-service" {
                    (
                        200,
                        serde_json::json!({
                            "org_id": TEST_ORG_ID.to_string(),
                            "state": "bootstrapped",
                            "owner_pubkey_fingerprint": hex::encode(owner_key.public.to_bytes()),
                        }),
                    )
                } else if path == "/template-instances" {
                    // A non-retiring failure: the saved attempt must survive
                    // the POST error exactly as a client death would leave it.
                    (500, serde_json::json!({}))
                } else if path == format!("/apps/{INSTANCE}/deployments") {
                    (200, serde_json::json!([]))
                } else if path == format!("/apps/{INSTANCE}/unlock-status") {
                    (404, serde_json::json!({}))
                } else if path == format!("/apps/{INSTANCE}/agent-policy") {
                    (
                        200,
                        serde_json::json!({
                            "agent_policy_text": agent_policy_text,
                            "agent_policy_sha256": agent_policy_sha256,
                            "genpolicy_version_pin": genpolicy_pin.clone(),
                        }),
                    )
                } else if path == format!("/apps/{INSTANCE}") {
                    let seen = counter_clone.fetch_add(1, Ordering::SeqCst);
                    if seen == 0 {
                        (404, serde_json::json!({}))
                    } else {
                        (200, app_json.clone())
                    }
                } else {
                    (404, serde_json::json!({}))
                }
            },
        )
        .await;
        assert_eq!(
            address.port(),
            3000,
            "the stub must serve the trusted origin"
        );

        let env = crate::commands::app::tests::isolated_state_env(api_url, false);
        enclava_cli::keys::store_seed_at(&env.paths().recovery_seed, &TEST_SEED, false).unwrap();

        let ssh_key_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut ssh_key_file.as_file(),
            VALID_ED25519_PUBLIC_KEY.as_bytes(),
        )
        .unwrap();
        let password_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut password_file.as_file(),
            b"storage-password-for-mirror-test\n",
        )
        .unwrap();

        let timings = DeployTimings::new(false, |_line: &[u8]| Ok(()));
        let args = TemplateDeployArgs {
            template: "debian-ssh-frp".to_string(),
            name: INSTANCE.to_string(),
            ssh_public_keys: Vec::new(),
            ssh_public_key_files: vec![ssh_key_file.path().to_path_buf()],
            set: Vec::new(),
            set_file: Vec::new(),
            ngrok_tcp_url: None,
            no_wait: false,
            ssh_timeout_seconds: 1800,
            storage_password_file: Some(password_file.path().to_path_buf()),
            log_key: None,
            generate_log_key: None,
            log_private_key_file: None,
            json: true,
            timings: false,
            store_mnemonic: false,
            no_store_mnemonic: false,
        };
        let deploy_result = deploy_with_timings(args, &timings).await;
        let error = deploy_result.expect_err("the POST failure must surface, after the save");
        let message = error.to_string();
        assert!(
            message.contains("500"),
            "the POST error must surface: {message}"
        );

        // The saved attempt: same scope the command computed, same file-name
        // contract as template_deploy_retry::attempt_path (recomputed here so
        // the test reads the stored record without touching production
        // accessors).
        let api = ApiClient::new(api_url, Some("test-token".to_string()));
        let cli_config = config::load_config(&env.paths()).unwrap();
        let creds = config::load_credentials(&env.paths()).unwrap();
        let scope = template_deploy_resume_scope(&api, &creds, &cli_config)
            .await
            .expect("the resume scope the command used");
        let attempt_file = {
            use sha2::Digest;
            let mut hasher = sha2::Sha256::new();
            hasher.update((scope.len() as u64).to_be_bytes());
            hasher.update(scope.as_bytes());
            hasher.update((INSTANCE.len() as u64).to_be_bytes());
            hasher.update(INSTANCE.as_bytes());
            let digest = hex::encode(hasher.finalize());
            env.paths()
                .sessions_dir
                .join(format!("template-deploy-{}.json", &digest[..32]))
        };
        let stored: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&attempt_file)
                .expect("the attempt must be saved before the POST failure"),
        )
        .expect("the saved attempt must be valid JSON");
        assert_eq!(
            stored["custom_domain"], DISCOVERED_DOMAIN,
            "the saved attempt must mirror the discovered app's custom domain"
        );
        assert_eq!(
            stored["custom_domain_recorded"], true,
            "the saved attempt must record that the domain reflects what was signed"
        );
        // The mirror's other half: the signed descriptor in the saved
        // request carries the SAME domain, so a retry comparing the stored
        // domain against the app compares the domain that was signed.
        let descriptor_blob: serde_json::Value = serde_json::from_str(
            stored["customer_descriptor_blob"]
                .as_str()
                .expect("the saved attempt carries the signed descriptor blob"),
        )
        .expect("the signed descriptor blob must be valid JSON");
        assert_eq!(
            descriptor_blob["descriptor"]["custom_domains"],
            serde_json::json!([DISCOVERED_DOMAIN]),
            "the signed descriptor embeds the discovered app's custom domain"
        );

        // The two get_app reads really raced: the first 404, the second the
        // app with the domain (otherwise the mirror is trivially untested).
        let recorded = requests.lock().unwrap().clone();
        let app_reads: Vec<&String> = recorded
            .iter()
            .filter(|request| request.starts_with(&format!("GET /apps/{INSTANCE} ")))
            .collect();
        assert_eq!(
            app_reads.len(),
            2,
            "the outer read and the fresh-app re-read: {recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|request| request.starts_with("POST /template-instances ")),
            "the deploy POST must have been attempted: {recorded:?}"
        );
    }

    #[tokio::test]
    async fn a_rediscovered_app_with_the_signed_domain_is_not_a_domain_change() {
        use enclava_cli::template_deploy_retry::{
            NewTemplateDeployAttempt, StableTemplateDeployInputs, save_template_deploy_attempt,
        };
        let address = terminal_delivery_support::spawn_json_api_stub(|path| match path {
            "/apps/shell" => Some(serde_json::json!({
                "id": "app-1", "name": "shell", "namespace": "ns", "instance_id": "i-1",
                "domain": "shell.example", "custom_domain": "app.example.com",
                "status": "running", "unlock_mode": "password",
                "created_at": "2026-06-24T00:00:00Z",
            })),
            "/apps/shell/deployments" => Some(serde_json::json!([])),
            _ => None,
        })
        .await;
        let api = ApiClient::new(&format!("http://{address}"), Some("test-token".to_string()));
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        paths.ensure_dirs().unwrap();
        let stable = StableTemplateDeployInputs {
            template_slug: "debian-ssh-frp".to_string(),
            instance_name: "shell".to_string(),
            config: serde_json::json!({}),
            bootstrap_pubkey_hash: None,
            custom_domain: None,
        };
        save_template_deploy_attempt(
            &paths,
            "scope",
            "app-1",
            "deploy-1",
            &CreateTemplateInstanceRequest {
                template_slug: stable.template_slug.clone(),
                instance_name: stable.instance_name.clone(),
                config: stable.config.clone(),
                bootstrap_pubkey_hash: None,
                customer_descriptor_blob: Some("descriptor".to_string()),
                org_keyring_blob: Some("keyring".to_string()),
                signed_policy_artifact: Some("policy".to_string()),
                customer_config_roll_hold_seconds: None,
            },
            &NewTemplateDeployAttempt {
                custom_domain: Some("app.example.com".to_string()),
                unlock_mode: "password".to_string(),
                paas_managed_config_keys: Vec::new(),
                customer_config_keys: Vec::new(),
                log_key_id: None,
                log_private_key_file: None,
                signed_log_key_id: None,
                org_id: None,
                deploy_high_water: None,
            },
        )
        .unwrap();

        let error = fresh_app_after_absence(
            &api,
            &paths,
            &hosted_template_with_stable_ssh(),
            "shell",
            "scope",
            &stable,
        )
        .await
        .expect_err("the stored request is there to resume");
        let message = error.to_string();
        assert!(
            message.contains("Retry this command to resume it"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn template_create_name_conflict_still_falls_back_to_the_existing_app() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for (status_line, body) in [
                ("404 Not Found", r#"{"error":"app_not_found"}"#),
                ("409 Conflict", r#"{"error":"app_name_conflict"}"#),
                (
                    "200 OK",
                    r#"{"id":"app-1","name":"shell","namespace":"ns","instance_id":"i-1","domain":"shell.example","custom_domain":null,"status":"running","unlock_mode":"password","created_at":"2026-06-24T00:00:00Z"}"#,
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let _ = &buf[..n];
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
        let app = ensure_template_app(&api, &hosted_template_with_stable_ssh(), "shell-x", None)
            .await
            .expect("a name-conflict 409 still resolves the existing app");
        assert_eq!(app.id, "app-1");
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn template_create_refusal_surfaces_lookup_outage_with_refusal_context() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for (status_line, body) in [
                ("404 Not Found", r#"{"error":"app_not_found"}"#),
                ("409 Conflict", r#"{"error":"stale_owner_seed"}"#),
                (
                    "503 Service Unavailable",
                    r#"{"error":"backend_unavailable"}"#,
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let _ = &buf[..n];
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
        let err = ensure_template_app(&api, &hosted_template_with_stable_ssh(), "shell-x", None)
            .await
            .expect_err("a failed fallback lookup must surface");
        let message = err.to_string();
        // The lookup outage leads (it is the immediate blocker) …
        assert!(
            message.starts_with("API error (503): backend_unavailable"),
            "{message}"
        );
        // … but the permanent create refusal and its remediation survive as context.
        assert!(message.contains("stale_owner_seed"), "{message}");
        assert!(message.contains("erase the stale owner seed"), "{message}");
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn template_create_refusal_context_survives_transport_failures() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for (status_line, body) in [
                ("404 Not Found", Some(r#"{"error":"app_not_found"}"#)),
                ("409 Conflict", Some(r#"{"error":"stale_owner_seed"}"#)),
                // Third connection: accept and drop — a transport failure,
                // not an HTTP status error.
                ("", None),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let _ = &buf[..n];
                if let Some(body) = body {
                    let response = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                }
            }
        });

        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
        let err = ensure_template_app(&api, &hosted_template_with_stable_ssh(), "shell-x", None)
            .await
            .expect_err("a transport-failed fallback lookup must surface");
        let message = err.to_string();
        assert!(message.starts_with("HTTP error:"), "{message}");
        assert!(message.contains("earlier create attempt"), "{message}");
        assert!(message.contains("stale_owner_seed"), "{message}");
        assert!(message.contains("erase the stale owner seed"), "{message}");
        handle.join().unwrap();
    }

    #[test]
    fn ssh_command_uses_stored_stable_endpoint_from_app_metadata() {
        let app = stable_ssh_app_response(Some("6.tcp.eu.ngrok.io:123"));
        assert_eq!(
            stored_stable_endpoint_from_app(&app).unwrap(),
            "6.tcp.eu.ngrok.io:123"
        );

        let mut non_template = stable_ssh_app_response(Some("6.tcp.eu.ngrok.io:17958"));
        non_template.template_slug = Some("mini-enclava-go".to_string());
        assert!(
            stored_stable_endpoint_from_app(&non_template)
                .unwrap_err()
                .to_string()
                .contains("only available for Debian SSH apps")
        );

        let mut frp_app = stable_ssh_app_response(Some("relay.enclava.me:20001"));
        frp_app.template_slug = Some(DEBIAN_SSH_FRP_TEMPLATE.to_string());
        assert_eq!(
            stored_stable_endpoint_from_app(&frp_app).unwrap(),
            "relay.enclava.me:20001"
        );

        for endpoint in [None, Some("   ")] {
            let app = stable_ssh_app_response(endpoint);
            assert!(
                stored_stable_endpoint_from_app(&app)
                    .unwrap_err()
                    .to_string()
                    .contains("missing its stored stable SSH endpoint expectation")
            );
        }

        for endpoint in [
            "tcp://6.tcp.eu.ngrok.io:123",
            "6.TCP.EU.NGROK.IO:123",
            "6.tcp.eu.ngrok.io.:123",
            "6.tcp.eu.ngrok.io:00123",
            " tcp://6.TCP.EU.NGROK.IO.:00123 ",
            "example.com:22",
        ] {
            let app = stable_ssh_app_response(Some(endpoint));
            assert!(
                stored_stable_endpoint_from_app(&app)
                    .unwrap_err()
                    .to_string()
                    .contains("invalid stored stable SSH endpoint expectation"),
                "{endpoint} must be treated as corrupt stored metadata"
            );
        }
    }

    fn template_instance_response_with_stored_endpoint(
        endpoint: Option<&str>,
    ) -> TemplateInstanceResponse {
        TemplateInstanceResponse {
            template: hosted_template_with_stable_ssh(),
            app: enclava_cli::api_types::TemplateInstanceAppResponse {
                name: Some("shell".to_string()),
                template_expected: enclava_cli::api_types::TemplateExpected {
                    stable_ssh_endpoint: endpoint.map(str::to_string),
                    ..Default::default()
                },
                ..Default::default()
            },
            deployment: enclava_cli::api_types::TemplateDeploymentResponse {
                cap_deployment_id: Some("deploy-123".to_string()),
                status: "pending".to_string(),
                template_expected: enclava_cli::api_types::TemplateExpected {
                    stable_ssh_endpoint: endpoint.map(str::to_string),
                    ..Default::default()
                },
            },
            config_token: None,
            cap: serde_json::json!({
                "app_domain": "shell.enclava.dev"
            }),
            customer_config_hold: false,
            customer_config_hold_until: None,
            customer_config_hold_remaining_ms: None,
        }
    }

    #[test]
    fn deploy_uses_server_stored_stable_endpoint_from_template_instance_response() {
        let response =
            template_instance_response_with_stored_endpoint(Some("6.tcp.eu.ngrok.io:17958"));

        assert_eq!(
            stored_stable_endpoint_from_template_instance_response(
                &response,
                Some("tcp://6.TCP.EU.NGROK.IO:17958")
            )
            .unwrap(),
            "6.tcp.eu.ngrok.io:17958"
        );
        assert_eq!(
            stored_stable_endpoint_from_template_instance_response(&response, None).unwrap(),
            "6.tcp.eu.ngrok.io:17958"
        );

        let missing = template_instance_response_with_stored_endpoint(None);
        assert!(
            stored_stable_endpoint_from_template_instance_response(
                &missing,
                Some("6.tcp.eu.ngrok.io:17958")
            )
            .unwrap_err()
            .to_string()
            .contains("did not include its stored stable SSH endpoint expectation")
        );

        for endpoint in [
            "6.TCP.EU.NGROK.IO:17958",
            "tcp://6.tcp.eu.ngrok.io:17958",
            "6.tcp.eu.ngrok.io:00123",
            "example.com:22",
        ] {
            let response = template_instance_response_with_stored_endpoint(Some(endpoint));
            assert!(
                stored_stable_endpoint_from_template_instance_response(
                    &response,
                    Some("6.tcp.eu.ngrok.io:17958")
                )
                .unwrap_err()
                .to_string()
                .contains("stored stable SSH endpoint"),
                "{endpoint} must not be accepted as stored endpoint authority"
            );
        }

        let mismatch =
            template_instance_response_with_stored_endpoint(Some("6.tcp.eu.ngrok.io:17959"));
        assert!(
            stored_stable_endpoint_from_template_instance_response(
                &mismatch,
                Some("6.tcp.eu.ngrok.io:17958")
            )
            .unwrap_err()
            .to_string()
            .contains("does not match submitted --stable-ssh-endpoint")
        );
    }

    #[test]
    fn customer_config_roll_hold_covers_both_wait_budgets() {
        // Four serial ssh-timeout-sized phases can run inside the window:
        // bootstrap wait, managed-config enqueue, managed-config delivery,
        // and the password-mode owner wait.
        assert_eq!(customer_config_roll_hold_seconds(1_800), 7_200);
        assert_eq!(customer_config_roll_hold_seconds(10), 582);
        assert_eq!(customer_config_roll_hold_seconds(10_000), 7_200);
    }

    #[tokio::test]
    async fn stalled_release_call_is_bounded_and_retried_within_the_hold() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled release fixture");
        let addr = listener.local_addr().expect("stalled release fixture addr");
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            let mut stalled = true;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0_u8; 1024];
                let read = stream.read(&mut request).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request[..read]).to_string());
                if stalled {
                    stalled = false;
                    // Hold the connection open without a response.
                    let _ = stream.read(&mut [0_u8; 1]).await;
                } else {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                        .await
                        .expect("write release response");
                    break;
                }
            }
        });
        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));

        let expiry = Instant::now() + Duration::from_secs(6);
        let started = Instant::now();
        release_customer_config_roll_with_retry(&api, "shell", "deploy-1", expiry)
            .await
            .expect("the retry must release the roll inside the hold");

        let requests = requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            2,
            "a stalled release call must be retried, saw {requests:?}"
        );
        for request in requests.iter() {
            assert!(
                request.contains("POST /apps/shell/deployments/deploy-1/customer-config-released"),
                "unexpected release request: {request}"
            );
        }
        drop(requests);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(6),
            "release must complete inside the hold window, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn exhausted_hold_deadline_reports_unknown_release_promptly() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling release fixture");
        let addr = listener
            .local_addr()
            .expect("stalling release fixture addr");
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = accepted.clone();
        tokio::spawn(async move {
            // Wait for cancellation without responding.
            while let Ok((mut stream, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut request = [0_u8; 1024];
                let _ = stream.read(&mut request).await;
                let _ = stream.read(&mut [0_u8; 1]).await;
            }
        });
        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));

        let expiry = Instant::now() + Duration::from_secs(2);
        let started = Instant::now();
        let error = release_customer_config_roll_with_retry(&api, "shell", "deploy-1", expiry)
            .await
            .expect_err("an expired hold must not report a released roll");

        assert!(matches!(
            error,
            CustomerConfigReleaseError::OutcomeUnknown(_)
        ));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "must return at the hold expiry instead of the 900s request cap, took {:?}",
            started.elapsed()
        );
        assert!(
            accepted.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "a short hold must still leave time for a retry"
        );
    }

    #[tokio::test]
    async fn transient_release_status_retries_within_the_hold() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind transient release fixture");
        let addr = listener
            .local_addr()
            .expect("transient release fixture addr");
        let requests = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let captured = requests.clone();
        tokio::spawn(async move {
            let mut first = true;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0_u8; 1024];
                let read = stream.read(&mut request).await.unwrap_or(0);
                captured
                    .lock()
                    .push(String::from_utf8_lossy(&request[..read]).to_string());
                if first {
                    first = false;
                    stream
                        .write_all(
                            b"HTTP/1.1 429 Too Many Requests\r\ncontent-type: application/json\r\ncontent-length: 16\r\n\r\n{\"error\":\"busy\"}",
                        )
                        .await
                        .expect("write transient release response");
                } else {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                        .await
                        .expect("write release response");
                    break;
                }
            }
        });
        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));

        let expiry = Instant::now() + Duration::from_secs(6);
        release_customer_config_roll_with_retry(&api, "shell", "deploy-1", expiry)
            .await
            .expect("a transient release status must retry inside the hold");

        let requests = requests.lock();
        assert_eq!(
            requests.len(),
            2,
            "a 429 release response must be retried, saw {requests:?}"
        );
    }

    async fn stalled_api_endpoint(
        suffix: &'static str,
    ) -> (ApiClient, tokio::sync::oneshot::Receiver<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stalled, seen) = tokio::sync::oneshot::channel();
        let deployments = serde_json::json!([terminal_delivery_support::deployment_entry_json(
            "deploy-1", "watching"
        )])
        .to_string();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let mut buffer = [0_u8; 1024];
                    let count = stream.read(&mut buffer).await.unwrap();
                    assert!(count > 0, "fixture request ended before its headers");
                    request.extend_from_slice(&buffer[..count]);
                    assert!(request.len() <= 8192);
                }
                let request = String::from_utf8(request).unwrap();
                let path = request.split_whitespace().nth(1).unwrap();
                if path.ends_with(suffix) {
                    let _ = stalled.send(());
                    std::future::pending::<()>().await;
                    drop(stream);
                    return;
                }
                let (status, body) = if path.ends_with("/deployments") {
                    ("200 OK", deployments.as_str())
                } else {
                    (
                        "404 Not Found",
                        r#"{"message":"fixture route unavailable"}"#,
                    )
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        (
            ApiClient::new(&format!("http://{address}"), Some("test-token".to_string())),
            seen,
        )
    }

    #[tokio::test]
    async fn stalled_deployment_status_read_stops_at_the_pre_release_deadline() {
        let (api, mut seen) = stalled_api_endpoint("/deployments").await;

        let deadline = Instant::now() + Duration::from_millis(300);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            fail_if_held_template_deployment_failed(&api, "shell", "deploy-1", Some(deadline)),
        )
        .await
        .expect("deployment status must respect the hold deadline")
        .expect("a cut status read is unreadable, never a guessed failure");
        seen.try_recv()
            .expect("the deployment status read must start");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the status read must run until the deadline, returned after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stalled status read must stop at the pre-release deadline instead of the 900s request cap, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn stalled_bootstrap_endpoint_wait_stops_at_the_pre_release_deadline() {
        let (api, mut seen) = stalled_api_endpoint("/unlock/endpoint").await;
        let timings = DeployTimings::new(false, |_line: &[u8]| Ok(()));
        let progress = ProgressBar::hidden();

        let hold = Instant::now() + Duration::from_millis(300);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_template_bootstrap_endpoint(
                &api,
                "shell",
                DeploymentWait::trusted("deploy-1", None),
                Duration::from_secs(600),
                Some(hold),
                &progress,
                &timings,
            ),
        )
        .await
        .expect("bootstrap endpoint must respect the hold deadline")
        .expect_err("a stalled endpoint must not report readiness");
        seen.try_recv()
            .expect("the unlock endpoint read must start");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the wait must run until the deadline, returned after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stalled wait must stop at the pre-release deadline instead of the 600s budget, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn stalled_bootstrap_tee_probe_stops_at_the_pre_release_deadline() {
        use terminal_delivery_support::*;

        // Keep the TLS handshake open without returning any attestation.
        let tee_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled TEE fixture");
        let tee_address = tee_listener.local_addr().expect("stalled TEE fixture addr");
        let (connected, mut seen) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut stream, _) = tee_listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let _ = connected.send(());
            std::future::pending::<()>().await;
            drop(stream);
        });
        let api_address = spawn_json_api_stub(move |path| {
            if path.ends_with("/unlock/endpoint") {
                Some(serde_json::json!({
                    "tee_url": format!("https://localhost:{}", tee_address.port()),
                    "tee_resolve_ip": "127.0.0.1",
                    "unlock_endpoint": format!("https://localhost:{}/unlock", tee_address.port()),
                    "claim_endpoint": format!(
                        "https://localhost:{}/bootstrap/claim",
                        tee_address.port()
                    ),
                }))
            } else if path.ends_with("/deployments") {
                Some(serde_json::json!([deployment_entry_json(
                    "deploy-1", "watching"
                )]))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        );
        let timings = DeployTimings::new(false, |_line: &[u8]| Ok(()));
        let progress = ProgressBar::hidden();

        let hold = Instant::now() + Duration::from_millis(300);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_template_bootstrap_endpoint(
                &api,
                "shell",
                DeploymentWait::trusted("deploy-1", None),
                Duration::from_secs(600),
                Some(hold),
                &progress,
                &timings,
            ),
        )
        .await
        .expect("TEE probe must respect the hold deadline")
        .expect_err("a stalled TEE probe must not report readiness");
        seen.try_recv().expect("the TEE handshake must start");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the wait must run until the deadline, returned after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stalled TEE probe must stop at the pre-release deadline instead of the probe client timeout, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn stalled_managed_config_read_stops_at_the_pre_release_deadline() {
        let (api, mut seen) = stalled_api_endpoint("/config").await;
        let progress = ProgressBar::hidden();

        let hold = Instant::now() + Duration::from_millis(300);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_paas_managed_config_keys(
                &api,
                "shell",
                &["MANAGED_KEY".to_string()],
                DeploymentWait::trusted("deploy-1", None),
                Duration::from_secs(600),
                Some(hold),
                &HashMap::new(),
                false,
                None,
                &progress,
                false,
            ),
        )
        .await
        .expect("managed config must respect the hold deadline")
        .expect_err("a stalled config read must not report readiness");
        seen.try_recv().expect("the managed config read must start");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the wait must run until the deadline, returned after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stalled wait must stop at the pre-release deadline instead of the 600s budget, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn stalled_managed_config_read_stops_at_the_phase_deadline() {
        let (api, mut seen) = stalled_api_endpoint("/config").await;
        let progress = ProgressBar::hidden();

        // A long hold with a short requested budget: the effective deadline
        // is `start + 300 ms`, not the hold. A stalled read bounded only by
        // the hold would block past the budget for the rest of the hold
        // window before the loop could enforce the phase timeout.
        let hold = Instant::now() + Duration::from_secs(30);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_paas_managed_config_keys(
                &api,
                "shell",
                &["MANAGED_KEY".to_string()],
                DeploymentWait::trusted("deploy-1", None),
                Duration::from_millis(300),
                Some(hold),
                &HashMap::new(),
                false,
                None,
                &progress,
                false,
            ),
        )
        .await
        .expect("managed config must respect the phase deadline")
        .expect_err("a stalled config read must not report readiness");
        seen.try_recv().expect("the managed config read must start");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the wait must run until the phase deadline, returned after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stalled read must stop at the phase deadline instead of the 30s hold, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn stalled_bootstrap_endpoint_wait_stops_at_the_phase_deadline() {
        let (api, mut seen) = stalled_api_endpoint("/unlock/endpoint").await;
        let timings = DeployTimings::new(false, |_line: &[u8]| Ok(()));
        let progress = ProgressBar::hidden();

        // Same shape as the managed-config loop: a long hold with a short
        // requested budget must stop the stalled endpoint read at the phase
        // deadline rather than run until nearly the end of the hold.
        let hold = Instant::now() + Duration::from_secs(30);
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_template_bootstrap_endpoint(
                &api,
                "shell",
                DeploymentWait::trusted("deploy-1", None),
                Duration::from_millis(300),
                Some(hold),
                &progress,
                &timings,
            ),
        )
        .await
        .expect("bootstrap endpoint must respect the phase deadline")
        .expect_err("a stalled endpoint must not report readiness");
        seen.try_recv()
            .expect("the unlock endpoint read must start");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the wait must run until the phase deadline, returned after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the stalled endpoint read must stop at the phase deadline instead of the 30s hold, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn replayed_hold_deadline_comes_from_the_stored_expiry() {
        let armed_at = Instant::now();
        // A replayed create carries the remaining duration CAP computed on
        // its database clock. Anchored at the request send, a retry deep
        // into a two-hour hold sees only the leftover window, and client
        // clock skew cannot stretch it.
        let expiry = hold_expiry_instant(
            Some(5_400_000), // 90 minutes left on the original hold
            Some("2099-01-01T00:00:00Z"),
            armed_at,
            CUSTOMER_CONFIG_ROLL_HOLD_MAX_SECONDS as u32,
        )
        .unwrap();
        let expected = armed_at + Duration::from_millis(5_400_000);
        let skew = expiry
            .checked_duration_since(expected)
            .or_else(|| expected.checked_duration_since(expiry))
            .unwrap_or_default();
        assert!(
            skew < Duration::from_secs(1),
            "the server-quoted remainder must drive the deadline, skew {skew:?}"
        );

        // Zero and negative remainders are already expired: the monotonic
        // deadline is now, never a fresh window.
        for expired in [0_i64, -1, -60_000] {
            let deadline =
                hold_expiry_instant(Some(expired), Some("2099-01-01T00:00:00Z"), armed_at, 7_200)
                    .unwrap();
            assert!(
                deadline <= Instant::now() + Duration::from_millis(10),
                "remaining_ms={expired} must be an expired hold"
            );
        }

        // Transit consumes the quoted remainder: CAP measured it at
        // response time, so a nearly expired replay whose response spent
        // longer in transit than the remainder itself arrives with no
        // delivery window — even when the request asked for the full
        // hold budget.
        let late_armed = Instant::now()
            .checked_sub(Duration::from_secs(45))
            .unwrap_or_else(Instant::now);
        for remainder in [0_i64, 15_000, 44_999] {
            let deadline = hold_expiry_instant(
                Some(remainder),
                Some("2099-01-01T00:00:00Z"),
                late_armed,
                CUSTOMER_CONFIG_ROLL_HOLD_MAX_SECONDS as u32,
            )
            .unwrap();
            assert!(
                deadline <= Instant::now() + Duration::from_millis(10),
                "a 45s transit over a {remainder}ms remainder must leave no window"
            );
        }

        // Short of full consumption, transit still shrinks the window
        // instead of re-granting the whole remainder at receipt.
        let drifted = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        let shrunk =
            hold_expiry_instant(Some(15_000), Some("2099-01-01T00:00:00Z"), drifted, 7_200)
                .unwrap();
        assert!(
            shrunk <= Instant::now() + Duration::from_secs(6),
            "10s of transit must consume the quoted 15s remainder, got {shrunk:?}"
        );

        // A remainder quoting more than the requested budget is capped at
        // the pre-request estimate, never at a fresh window.
        let capped =
            hold_expiry_instant(Some(7_200_000), Some("2099-01-01T00:00:00Z"), armed_at, 120)
                .unwrap();
        assert_eq!(capped, hold_expiry(armed_at, 120));

        // The pre-release deadline keeps the 30s release reserve inside the
        // stored window and never goes below now.
        let reserve = hold_pre_release_deadline(Instant::now() + Duration::from_secs(90));
        assert!(
            reserve <= Instant::now() + Duration::from_secs(61)
                && reserve >= Instant::now() + Duration::from_secs(55),
            "pre-release deadline must be expiry - 30s"
        );
    }

    #[test]
    fn held_response_without_server_remainder_fails_closed() {
        let armed_at = Instant::now();
        // A held response must never derive its deadline from the absolute
        // timestamp or the local estimate: subtracting the client wall
        // clock can extend a nearly expired replay. Whether or not
        // `customer_config_hold_until` accompanies it, the missing
        // remainder is an actionable error, not a fallback window.
        for hold_until in [None, Some("2099-01-01T00:00:00Z")] {
            let error = hold_expiry_instant(None, hold_until, armed_at, 7_200)
                .expect_err("a held response without remaining_ms must not authorize writes");
            let message = error.to_string();
            assert!(
                message.contains("customer_config_hold_remaining_ms"),
                "the error must name the missing field: {message}"
            );
        }
    }

    #[test]
    fn managed_key_freshness_requires_this_enqueues_write() {
        let baseline = HashMap::from([
            (
                "STALE_KEY".to_string(),
                Some("2026-10-12T10:00:00Z".to_string()),
            ),
            (
                "CHANGED_KEY".to_string(),
                Some("2026-10-12T10:00:00Z".to_string()),
            ),
            ("UNPARSEABLE".to_string(), Some("not-a-time".to_string())),
        ]);
        let observed = HashMap::from([
            // Same timestamp as the snapshot: the previous value, not fresh.
            ("STALE_KEY".to_string(), "2026-10-12T10:00:00Z".to_string()),
            // Strictly newer timestamp: this enqueue's write landed.
            (
                "CHANGED_KEY".to_string(),
                "2026-10-12T10:00:01Z".to_string(),
            ),
            // Absent before enqueue, present after.
            ("NEW_KEY".to_string(), "2026-10-12T10:00:00Z".to_string()),
            // A changed unparseable timestamp still counts as fresher.
            ("UNPARSEABLE".to_string(), "also-not-a-time".to_string()),
            // An older timestamp does not count.
            ("REGRESSED".to_string(), "2026-10-12T09:00:00Z".to_string()),
        ]);
        let baseline = {
            let mut baseline = baseline;
            baseline.insert(
                "REGRESSED".to_string(),
                Some("2026-10-12T10:00:00Z".to_string()),
            );
            baseline
        };
        assert!(managed_key_is_fresh(
            "NEW_KEY", &baseline, &observed, false, false
        ));
        assert!(managed_key_is_fresh(
            "CHANGED_KEY",
            &baseline,
            &observed,
            false,
            false
        ));
        assert!(managed_key_is_fresh(
            "UNPARSEABLE",
            &baseline,
            &observed,
            false,
            false
        ));
        assert!(!managed_key_is_fresh(
            "STALE_KEY",
            &baseline,
            &observed,
            false,
            false
        ));
        assert!(!managed_key_is_fresh(
            "REGRESSED",
            &baseline,
            &observed,
            false,
            false
        ));
        // A key still absent after the enqueue is not fresh.
        assert!(!managed_key_is_fresh(
            "MISSING_KEY",
            &baseline,
            &observed,
            false,
            false
        ));
        // The enqueue's `delivered` receipt satisfies every expected key.
        assert!(managed_key_is_fresh(
            "STALE_KEY",
            &baseline,
            &observed,
            true,
            false
        ));
        assert!(managed_key_is_fresh(
            "MISSING_KEY",
            &baseline,
            &observed,
            true,
            false
        ));
        // `queued` is not a receipt.
        assert!(!managed_key_is_fresh(
            "STALE_KEY",
            &baseline,
            &observed,
            false,
            false
        ));
        // With a delivery receipt issued, timestamps alone can never
        // release the key — only this call's delivery may.
        assert!(!managed_key_is_fresh(
            "NEW_KEY", &baseline, &observed, false, true
        ));
        assert!(!managed_key_is_fresh(
            "CHANGED_KEY",
            &baseline,
            &observed,
            false,
            true
        ));
        assert!(managed_key_is_fresh(
            "STALE_KEY",
            &baseline,
            &observed,
            true,
            true
        ));
    }

    #[tokio::test]
    async fn managed_config_wait_rejects_an_unchanged_pre_enqueue_timestamp() {
        use terminal_delivery_support::spawn_json_api_stub;

        // The key persists across deployments at the same updated_at: the
        // wait must keep polling instead of releasing on the previous value.
        let stale_polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let polls = stale_polls.clone();
        let api_address = spawn_json_api_stub(move |path| {
            if path.ends_with("/config") {
                polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(serde_json::json!({
                    "keys": [{
                        "key": "MANAGED_KEY",
                        "updated_at": "2026-10-12T10:00:00Z"
                    }]
                }))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        );
        let progress = ProgressBar::hidden();
        let baseline = HashMap::from([(
            "MANAGED_KEY".to_string(),
            Some("2026-10-12T10:00:00Z".to_string()),
        )]);

        let started = Instant::now();
        let error = wait_for_paas_managed_config_keys(
            &api,
            "shell",
            &["MANAGED_KEY".to_string()],
            DeploymentWait::trusted("deploy-1", None),
            Duration::from_secs(6),
            None,
            &baseline,
            false,
            None,
            &progress,
            false,
        )
        .await
        .expect_err("an unchanged timestamp must never release the wait");
        assert!(
            error.to_string().contains("timed out"),
            "unexpected wait outcome: {error}"
        );
        assert!(
            started.elapsed() >= Duration::from_secs(6),
            "the stale key must keep the wait open, returned after {:?}",
            started.elapsed()
        );
        assert!(
            stale_polls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "the wait must poll rather than trust the first stale read"
        );
    }

    #[tokio::test]
    async fn managed_config_wait_accepts_a_newer_timestamp_and_delivered_receipt() {
        use terminal_delivery_support::spawn_json_api_stub;

        // Strictly newer updated_at satisfies a queued enqueue.
        let api_address = spawn_json_api_stub(|path| {
            if path.ends_with("/config") {
                Some(serde_json::json!({
                    "keys": [{
                        "key": "MANAGED_KEY",
                        "updated_at": "2026-10-12T10:00:01Z"
                    }]
                }))
            } else if path.ends_with("/deployments") {
                Some(serde_json::json!([deployment_entry_json(
                    "deploy-1", "healthy"
                )]))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        );
        let progress = ProgressBar::hidden();
        let baseline = HashMap::from([(
            "MANAGED_KEY".to_string(),
            Some("2026-10-12T10:00:00Z".to_string()),
        )]);
        wait_for_paas_managed_config_keys(
            &api,
            "shell",
            &["MANAGED_KEY".to_string()],
            DeploymentWait::trusted("deploy-1", None),
            Duration::from_secs(30),
            None,
            &baseline,
            false,
            None,
            &progress,
            false,
        )
        .await
        .expect("a strictly newer timestamp proves the enqueued write landed");

        // A `delivered` receipt satisfies the key even when the follow-up
        // read still shows the pre-enqueue timestamp.
        let api_address = spawn_json_api_stub(|path| {
            if path.ends_with("/config") {
                Some(serde_json::json!({
                    "keys": [{
                        "key": "MANAGED_KEY",
                        "updated_at": "2026-10-12T10:00:00Z"
                    }]
                }))
            } else if path.ends_with("/deployments") {
                Some(serde_json::json!([deployment_entry_json(
                    "deploy-1", "healthy"
                )]))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        );
        wait_for_paas_managed_config_keys(
            &api,
            "shell",
            &["MANAGED_KEY".to_string()],
            DeploymentWait::trusted("deploy-1", None),
            Duration::from_secs(30),
            None,
            &baseline,
            true,
            None,
            &progress,
            false,
        )
        .await
        .expect("the enqueue's delivered receipt satisfies the key");
    }

    #[tokio::test]
    async fn managed_config_wait_accepts_a_matching_delivery_receipt() {
        use terminal_delivery_support::spawn_json_api_stub;

        // The enqueue returned a delivery receipt. The config key stays at
        // its pre-enqueue timestamp forever — only this call's delivery
        // reporting `delivered` may release the wait.
        let api_address = spawn_json_api_stub(|path| {
            if let Some(id) = path.strip_prefix("/apps/shell/managed-config/delivery/") {
                Some(serde_json::json!({
                    "status": "delivered",
                    "delivery_id": id,
                }))
            } else if path.ends_with("/config") {
                Some(serde_json::json!({
                    "keys": [{
                        "key": "MANAGED_KEY",
                        "updated_at": "2026-10-12T10:00:00Z"
                    }]
                }))
            } else if path.ends_with("/deployments") {
                Some(serde_json::json!([deployment_entry_json(
                    "deploy-1", "healthy"
                )]))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        );
        let progress = ProgressBar::hidden();
        let baseline = HashMap::from([(
            "MANAGED_KEY".to_string(),
            Some("2026-10-12T10:00:00Z".to_string()),
        )]);
        wait_for_paas_managed_config_keys(
            &api,
            "shell",
            &["MANAGED_KEY".to_string()],
            DeploymentWait::trusted("deploy-1", None),
            Duration::from_secs(30),
            None,
            &baseline,
            false,
            Some("11111111-2222-3333-4444-555555555555"),
            &progress,
            false,
        )
        .await
        .expect("a matching delivered receipt satisfies the key");
    }

    #[tokio::test]
    async fn managed_config_wait_rejects_an_exhausted_delivery_receipt() {
        use terminal_delivery_support::spawn_json_api_stub;

        // A terminal delivery failure must fail the wait fast instead of
        // holding the roll open until the budget expires.
        let api_address = spawn_json_api_stub(|path| {
            if path.contains("/managed-config/delivery/") {
                Some(serde_json::json!({
                    "status": "exhausted",
                    "delivery_id": "11111111-2222-3333-4444-555555555555",
                }))
            } else if path.ends_with("/config") {
                Some(serde_json::json!({
                    "keys": [{
                        "key": "MANAGED_KEY",
                        "updated_at": "2026-10-12T10:00:00Z"
                    }]
                }))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(
            &format!("http://{api_address}"),
            Some("test-token".to_string()),
        );
        let progress = ProgressBar::hidden();
        let baseline = HashMap::from([(
            "MANAGED_KEY".to_string(),
            Some("2026-10-12T10:00:00Z".to_string()),
        )]);
        let error = wait_for_paas_managed_config_keys(
            &api,
            "shell",
            &["MANAGED_KEY".to_string()],
            DeploymentWait::trusted("deploy-1", None),
            Duration::from_secs(30),
            None,
            &baseline,
            false,
            Some("11111111-2222-3333-4444-555555555555"),
            &progress,
            false,
        )
        .await
        .expect_err("an exhausted delivery must fail the wait");
        assert!(
            error.to_string().contains("exhausted"),
            "unexpected wait outcome: {error}"
        );
    }
    #[tokio::test]
    async fn abandoned_release_stays_unknown_when_the_retry_is_rejected() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind rejected retry fixture");
        let addr = listener.local_addr().expect("rejected retry fixture addr");
        let server = tokio::spawn(async move {
            // First connection stalls and is abandoned; the retry gets a
            // definitive 4xx rejection.
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await;
            let _ = stream.read(&mut [0_u8; 1]).await;

            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await;
            let body = r#"{"message":"roll is not held"}"#;
            let response = format!(
                "HTTP/1.1 409 Conflict\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write rejected release response");
        });
        let api = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));

        let expiry = Instant::now() + Duration::from_secs(4);
        let started = Instant::now();
        let error = release_customer_config_roll_with_retry(&api, "shell", "deploy-1", expiry)
            .await
            .expect_err("a rejected retry must fail the release");

        assert!(matches!(
            error,
            CustomerConfigReleaseError::OutcomeUnknown(_)
        ));
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the rejection must surface inside the hold window, took {:?}",
            started.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("the retry must reach the service")
            .expect("the release fixture must respond");
    }

    #[test]
    fn held_roll_deadline_bounds_all_delivery_requests() {
        let api = ApiClient::new("https://api.example.test", Some("test".to_string()));
        let mut tee = TeeClient::new("shell.example.test");
        let mut config_token = "token".to_string();
        let mut tee_url = "https://shell.example.test/config".to_string();
        let mut tee_resolve_ip = None;
        let progress = ProgressBar::hidden();
        let mut state = TemplateConfigDeliveryState {
            api: &api,
            tee: &mut tee,
            instance_name: "shell",
            deployment: DeploymentWait::trusted("expected-1", None),
            config_token: &mut config_token,
            tee_url: &mut tee_url,
            tee_resolve_ip: &mut tee_resolve_ip,
            terminal_probe_at: None,
            locked_since: None,
            password_mode: false,
            owner_wait_budget: Duration::from_secs(1_800),
            hold_deadline: None,
            delivery_started: Instant::now(),
            progress: &progress,
            owner_wait_announced: false,
            post_lock_note_printed: false,
            timings_mode: false,
            observed_lock: false,
            engaged_deadline: None,
            init_preparing: false,
        };

        // Auto-unlock deliveries and password-mode deliveries before the
        // first lock response have no owner-wait deadline; a held redeploy
        // must still bound every request by the absolute hold deadline.
        let hold = Instant::now() + Duration::from_secs(60);
        state.hold_deadline = Some(hold);
        assert_eq!(state.request_deadline(), Some(hold));
        state.password_mode = true;
        assert_eq!(state.request_deadline(), Some(hold));

        // An engaged owner-wait keeps its own deadline; the request stops at
        // whichever comes first.
        let later = Instant::now() + Duration::from_secs(120);
        state.locked_since = Some(Instant::now());
        state.engaged_deadline = Some(later);
        assert_eq!(state.request_deadline(), Some(hold));
        let earlier = Instant::now() + Duration::from_secs(10);
        state.engaged_deadline = Some(earlier);
        assert_eq!(state.request_deadline(), Some(earlier));

        // Unheld deploys keep today's behavior: only the engaged
        // owner-wait deadline applies, and no lock state means none.
        state.hold_deadline = None;
        assert_eq!(state.request_deadline(), Some(earlier));
        state.engaged_deadline = None;
        state.locked_since = None;
        assert_eq!(state.request_deadline(), None);
    }

    #[test]
    fn init_not_ready_delivery_is_bounded_by_the_deadline_not_the_attempts() {
        let tee_error = |body: &str| TeeError::Tee {
            status: 423,
            message: body.to_string(),
        };
        // The attestation proxy's live body.
        let init_not_ready = tee_error(
            "{\"detail\":\"enclava-init has not finished preparing decrypted config storage\",\"error\":\"init_not_ready\"}",
        );
        let locked = tee_error("{\"error\":\"locked\",\"state\":\"locked\"}");
        let blip = TeeError::Attestation("TEE TCP connect timed out".to_string());
        assert!(is_init_not_ready_template_config_error(&init_not_ready));
        assert!(!is_init_not_ready_template_config_error(&locked));
        assert!(!is_locked_template_config_error(&init_not_ready));

        let api = ApiClient::new("https://api.example.test", Some("test".to_string()));
        let mut tee = TeeClient::new("shell.example.test");
        let mut config_token = "token".to_string();
        let mut tee_url = "https://shell.example.test/config".to_string();
        let mut tee_resolve_ip = None;
        let progress = ProgressBar::hidden();
        let started = Instant::now();
        let budget = Duration::from_secs(600);
        let mut state = TemplateConfigDeliveryState {
            api: &api,
            tee: &mut tee,
            instance_name: "shell",
            deployment: DeploymentWait::trusted("expected-1", None),
            config_token: &mut config_token,
            tee_url: &mut tee_url,
            tee_resolve_ip: &mut tee_resolve_ip,
            terminal_probe_at: None,
            locked_since: None,
            password_mode: true,
            owner_wait_budget: budget,
            hold_deadline: None,
            delivery_started: started,
            progress: &progress,
            owner_wait_announced: false,
            post_lock_note_printed: false,
            timings_mode: false,
            observed_lock: false,
            engaged_deadline: None,
            init_preparing: false,
        };
        let past_attempts = TEMPLATE_CONFIG_DELIVERY_ATTEMPTS + 1;

        // Other errors keep the attempt budget; the first init_not_ready
        // extends it even on the last attempt.
        assert!(!state.delivery_continues(past_attempts, &blip));
        assert!(state.delivery_continues(past_attempts, &init_not_ready));
        state.note_delivery_error(&init_not_ready);
        assert_eq!(state.request_deadline(), Some(started + budget));
        assert!(!state.owner_wait_ever_engaged());

        // A transport blip does not end the wait.
        state.note_delivery_error(&blip);
        assert!(state.delivery_continues(past_attempts, &blip));

        // A held redeploy stops at the hold deadline.
        let hold = started + Duration::from_secs(60);
        state.hold_deadline = Some(hold);
        assert_eq!(state.request_deadline(), Some(hold));
        state.hold_deadline = None;

        // init_not_ready ends an engaged owner-wait: the owner has unlocked.
        state.init_preparing = false;
        state.locked_since = started.checked_sub(TEMPLATE_CONFIG_LOCKED_GUIDANCE_DELAY);
        assert!(state.owner_wait_engaged(Instant::now()));
        state.note_delivery_error(&init_not_ready);
        assert!(!state.owner_wait_engaged(Instant::now()));

        // The deadline ends the wait.
        state.owner_wait_budget = Duration::ZERO;
        assert!(!state.delivery_continues(1, &init_not_ready));
    }

    #[tokio::test]
    async fn expired_init_not_ready_delivery_does_not_prescribe_unlock() {
        use terminal_delivery_support::*;

        let requests = std::sync::Arc::new(TestMutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(requests.clone(), |_| {
            (423, "{\"error\":\"init_not_ready\"}".to_string())
        })
        .await;
        let api_address = spawn_json_api_stub(|_| None).await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let mut tee_url = format!(
            "https://localhost:{}/.well-known/confidential/config",
            tee_address.port()
        );
        let mut tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            TeeClient::from_config_url_with_resolve_ip(&tee_url, Some(tee_address.ip()))
        };
        let mut config_token = "token".to_string();
        let mut tee_resolve_ip = Some(tee_address.ip());
        let progress = ProgressBar::hidden();
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            deliver_template_config_with_retry(
                &api,
                DeliverTemplateConfigTarget {
                    instance_name: "shell",
                    deployment: DeploymentWait::trusted("expected-1", None),
                    password_mode: true,
                    owner_wait_budget: Duration::from_secs(3),
                    hold_deadline: None,
                    progress: &progress,
                    timings_mode: false,
                },
                &mut tee,
                &mut config_token,
                &mut tee_url,
                &mut tee_resolve_ip,
                &[("SKEY", "1".to_string())],
            ),
        )
        .await
        .expect("the delivery must stop at its deadline")
        .expect_err("storage never became ready")
        .to_string();
        assert!(error.contains("NOT delivered: SKEY"), "{error}");
        assert!(error.contains("init_not_ready"), "{error}");
        assert!(!error.contains("enclava unlock"), "{error}");
        assert!(requests.lock().unwrap().len() >= 2);
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[test]
    fn template_bootstrap_endpoint_retries_only_transient_api_errors() {
        let api_error = |status, code: Option<&str>| ApiError::Api {
            status,
            code: code.map(str::to_string),
            message: "test error".to_string(),
            idempotency_disposition: None,
        };
        let endpoint_retries =
            |status, code| should_retry_template_bootstrap_endpoint_error(&api_error(status, code));
        let status_retries =
            |status| should_retry_template_deployment_status_error(&api_error(status, None));

        assert!(endpoint_retries(409, Some("cap_app_sync_pending")));
        for status in [408, 425, 429, 500, 503] {
            assert!(endpoint_retries(status, None));
        }
        for (status, code) in [
            (401, "cap_app_sync_pending"),
            (403, "cap_app_sync_pending"),
            (500, "cap_app_sync_pending"),
            (401, "unauthenticated"),
            (403, "org_permission_denied"),
            (404, "app_not_found"),
            (409, "hosted_operation_failed_drift"),
            (502, "cap_response_invalid"),
            (501, "not_implemented_hosted"),
        ] {
            assert!(!endpoint_retries(status, Some(code)));
        }
        assert!(!should_retry_template_bootstrap_endpoint_error(
            &ApiError::NotAuthenticated
        ));
        for status in [404, 409, 425] {
            assert!(status_retries(status));
        }
        for status in [400, 401, 403, 422] {
            assert!(!status_retries(status));
        }
    }

    #[tokio::test]
    async fn template_bootstrap_endpoint_rejects_decode_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 8\r\n\r\nnot-json",
                )
                .await
                .unwrap();
        });

        let error = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()))
            .get_unlock_endpoint("shell")
            .await
            .unwrap_err();
        // Decode failures surface as the dedicated ApiError::Decode variant
        // (bounded-body read + serde decode) rather than a raw reqwest
        // transport error.
        assert!(matches!(&error, ApiError::Decode(_)));
        assert!(!should_retry_template_bootstrap_endpoint_error(&error));
        assert!(!should_retry_template_deployment_status_error(&error));
    }

    #[test]
    fn ssh_command_endpoint_assertion_must_match_stored_metadata() {
        assert_eq!(
            ssh_command_stable_endpoint(None, "6.tcp.eu.ngrok.io:123").unwrap(),
            "6.tcp.eu.ngrok.io:123"
        );
        assert_eq!(
            ssh_command_stable_endpoint(Some("6.tcp.eu.ngrok.io:123"), "6.tcp.eu.ngrok.io:123")
                .unwrap(),
            "6.tcp.eu.ngrok.io:123"
        );

        let err =
            ssh_command_stable_endpoint(Some("6.tcp.eu.ngrok.io:124"), "6.tcp.eu.ngrok.io:123")
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match the PaaS-stored stable SSH endpoint"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn ssh_command_endpoint_match_requires_reserved_address() {
        ensure_ssh_command_matches_endpoint(
            "ssh -p 17958 user@6.tcp.eu.ngrok.io",
            "tcp://6.tcp.eu.ngrok.io:17958",
        )
        .unwrap();
        assert!(
            ensure_ssh_command_matches_endpoint(
                "ssh -p 17959 user@6.tcp.eu.ngrok.io",
                "6.tcp.eu.ngrok.io:17958",
            )
            .is_err()
        );
        assert!(
            ensure_ssh_command_matches_endpoint(
                "ssh -p 17958 user@6.tcp.eu.ngrok.io",
                "example.com:22",
            )
            .is_err()
        );
    }

    #[test]
    fn app_url_normalizes_domain_and_root_url() {
        assert_eq!(
            app_url_from_app_domain("shell.enclava.dev").unwrap(),
            "https://shell.enclava.dev"
        );
        assert_eq!(
            app_url_from_app_domain("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            app_url_from_app_domain("https://Shell.Enclava.Dev./").unwrap(),
            "https://shell.enclava.dev"
        );
    }

    #[test]
    fn app_url_from_app_response_prefers_cap_app_domain_for_stable_ssh_lookup() {
        let mut app = stable_ssh_app_response(Some("6.tcp.eu.ngrok.io:17958"));
        app.domain = "legacy-shell.enclava.dev".to_string();
        app.app_domain = Some("shell.enclava.dev".to_string());

        assert_eq!(
            app_url_from_app_response(&app).unwrap(),
            "https://shell.enclava.dev"
        );

        app.app_domain = None;
        assert_eq!(
            app_url_from_app_response(&app).unwrap(),
            "https://legacy-shell.enclava.dev"
        );
    }

    #[test]
    fn app_url_from_template_response_cap_prefers_app_domain_and_falls_back_to_domain() {
        let both = serde_json::json!({
            "app_domain": "shell.enclava.dev",
            "domain": "legacy-shell.enclava.dev"
        });
        assert_eq!(
            app_url_from_template_response_cap(&both).unwrap(),
            "https://shell.enclava.dev"
        );

        let fallback = serde_json::json!({
            "domain": "legacy-shell.enclava.dev"
        });
        assert_eq!(
            app_url_from_template_response_cap(&fallback).unwrap(),
            "https://legacy-shell.enclava.dev"
        );

        let blank_app_domain = serde_json::json!({
            "app_domain": " ",
            "domain": "legacy-shell.enclava.dev"
        });
        assert_eq!(
            app_url_from_template_response_cap(&blank_app_domain).unwrap(),
            "https://legacy-shell.enclava.dev"
        );

        let missing = serde_json::json!({});
        assert!(
            app_url_from_template_response_cap(&missing)
                .unwrap_err()
                .to_string()
                .contains("app_domain or domain")
        );

        let invalid_domain = serde_json::json!({
            "domain": "https://shell.enclava.dev/path"
        });
        assert!(
            app_url_from_template_response_cap(&invalid_domain)
                .unwrap_err()
                .to_string()
                .contains("invalid domain")
        );
    }

    #[test]
    fn app_url_rejects_invalid_app_domains() {
        for domain in [
            "",
            "ftp://shell.enclava.dev",
            "https://user:pass@shell.enclava.dev",
            "not a host",
            "https://-shell.enclava.dev",
            "https://shell-.example.test",
            "https://shell.example_test.com",
            "https://metadata",
            "https://shell.example.test",
            "https://shell.example",
            "https://shell.invalid",
            "https://shell.example.com",
            "https://999.999.999.999",
            "https://123.456",
            "http://0127.0.0.1:8080/ssh.txt",
            "https://shell.enclava.dev/ssh.txt",
            "https://shell.enclava.dev?ignored=true",
            "https://shell.enclava.dev#frag",
            "http://localhost:8080/path?ignored=true",
        ] {
            assert!(
                app_url_from_app_domain(domain).is_err(),
                "{domain} should be rejected"
            );
        }
        assert_eq!(
            app_url_from_app_domain("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            app_url_from_app_domain("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn ssh_command_parser_requires_nonzero_tcp_port() {
        assert!(valid_ssh_command("ssh -p 17958 user@6.tcp.eu.ngrok.io"));
        assert!(valid_ssh_command("ssh -p 20001 user@relay.enclava.me"));
        assert!(!valid_ssh_command("ssh -p 17958 user@6.TCP.EU.NGROK.IO."));
        assert!(!valid_ssh_command("ssh -p 20001 user@Relay.Enclava.Me"));
        assert!(!valid_ssh_command("ssh -p 20001 user@relay.enclava.me."));
        assert!(!valid_ssh_command("ssh -p 00123 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command(" ssh -p 17958 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh  -p 17958 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh -p 17958 user@6.tcp.eu.ngrok.io "));
        assert!(!valid_ssh_command("ssh -p nope user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh -p 0 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh -p +123 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh -p 1e2 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh -p 000123 user@6.tcp.eu.ngrok.io"));
        assert!(!valid_ssh_command("ssh -p 17958 user@"));
        assert!(!valid_ssh_command("ssh -p 17958 user@example.com"));
        assert!(!valid_ssh_command("ssh -p 17958 user@6.tcp.example.com"));
        assert!(!valid_ssh_command("ssh -p 17958 user@6.foo.eu.ngrok.io"));
        assert!(!valid_ssh_command(
            "ssh -p 17958 user@6.tcp.eu.extra.ngrok.io"
        ));
        assert!(!valid_ssh_command(
            "ssh -p 17958 user@6.tcp.eu.ngrok.example"
        ));
    }

    #[test]
    fn paas_ssh_command_poll_retries_only_transient_api_errors() {
        for status in [408, 425, 429, 500, 502, 503, 504] {
            assert!(should_retry_paas_ssh_command_error(&ApiError::Api {
                status,
                code: None,
                message: "temporary".to_string(),
                idempotency_disposition: None,
            }));
        }

        for status in [400, 401, 403, 404, 409, 422] {
            assert!(!should_retry_paas_ssh_command_error(&ApiError::Api {
                status,
                code: None,
                message: "permanent".to_string(),
                idempotency_disposition: None,
            }));
        }
        assert!(!should_retry_paas_ssh_command_error(&ApiError::Api {
            status: 502,
            code: Some("cap_response_invalid".to_string()),
            message: "CAP app response included an invalid app domain".to_string(),
            idempotency_disposition: None,
        }));
        assert!(!should_retry_paas_ssh_command_error(&ApiError::Api {
            status: 502,
            code: Some("stable_ssh_endpoint_missing".to_string()),
            message: "Hosted Debian SSH app is missing its stored stable SSH endpoint expectation"
                .to_string(),
            idempotency_disposition: None,
        }));
        assert!(!should_retry_paas_ssh_command_error(&ApiError::Api {
            status: 502,
            code: Some("stable_ssh_endpoint_invalid".to_string()),
            message: "Hosted Debian SSH app has invalid stored stable SSH endpoint expectation"
                .to_string(),
            idempotency_disposition: None,
        }));
        assert!(!should_retry_paas_ssh_command_error(
            &ApiError::NotAuthenticated
        ));
    }

    #[test]
    fn paas_ssh_command_api_errors_are_actionable_for_stable_ssh_contract_failures() {
        let missing = paas_ssh_command_api_error_message(&ApiError::Api {
            status: 502,
            code: Some("stable_ssh_endpoint_missing".to_string()),
            message: "stored endpoint missing".to_string(),
            idempotency_disposition: None,
        })
        .unwrap();
        assert!(missing.contains("Stable SSH endpoint metadata is missing"));
        assert!(missing.contains("Redeploy the template"));

        let invalid = paas_ssh_command_api_error_message(&ApiError::Api {
            status: 502,
            code: Some("stable_ssh_endpoint_invalid".to_string()),
            message: "stored endpoint invalid".to_string(),
            idempotency_disposition: None,
        })
        .unwrap();
        assert!(invalid.contains("Stable SSH endpoint metadata is invalid"));
        assert!(invalid.contains("Redeploy the template"));

        let cap_invalid = paas_ssh_command_api_error_message(&ApiError::Api {
            status: 502,
            code: Some("cap_response_invalid".to_string()),
            message: "CAP app /ssh.txt returned an invalid stable SSH endpoint command".to_string(),
            idempotency_disposition: None,
        })
        .unwrap();
        assert!(cap_invalid.contains(
            "Stable SSH endpoint API rejected malformed, non-canonical, or mismatched workload output"
        ));
        assert!(cap_invalid.contains(
            "Support must fix non-canonical stable SSH endpoint API or workload output at the template boundary"
        ));
        assert!(!cap_invalid.contains(&["Stable SSH", " broker rejected"].join("")));
        assert!(!cap_invalid.contains(&["stable", "endpoint metadata was stored"].join(" ")));

        assert!(
            paas_ssh_command_api_error_message(&ApiError::Api {
                status: 425,
                code: Some("ssh_command_not_available".to_string()),
                message: "pending".to_string(),
                idempotency_disposition: None,
            })
            .is_none()
        );
    }

    #[test]
    fn stable_ssh_template_create_errors_are_actionable_for_missing_managed_ngrok_env() {
        let missing = stable_ssh_managed_ngrok_setup_error_message(&ApiError::Api {
            status: 503,
            code: Some("service_unavailable".to_string()),
            message: "service_unavailable: DEBIAN_SSH_NGROK_AUTHTOKEN is not configured"
                .to_string(),
            idempotency_disposition: None,
        })
        .unwrap();

        assert!(missing.contains("PaaS is missing its managed ngrok authtoken"));
        assert!(missing.contains("inject DEBIAN_SSH_NGROK_AUTHTOKEN"));
        assert!(missing.contains(
            "Do not pass an ngrok token through the CLI, local text/token file, or release env"
        ));

        assert!(
            stable_ssh_managed_ngrok_setup_error_message(&ApiError::Api {
                status: 502,
                code: Some("cap_write_failed".to_string()),
                message: "CAP write failed".to_string(),
                idempotency_disposition: None,
            })
            .is_none()
        );
    }

    #[test]
    fn ssh_command_response_validation_allows_pending_and_validates_ready() {
        let expected_endpoint = "6.tcp.eu.ngrok.io:17958";
        let expected_app_url = "https://shell.enclava.dev";
        let pending = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: None,
            endpoint: None,
            app_url: None,
        };
        validate_ssh_command_response(&pending, expected_endpoint, expected_app_url).unwrap();
        let err = validate_ssh_command_response(&pending, "example.com:22", expected_app_url)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("expected stable SSH endpoint is invalid")
        );
        let err = validate_ssh_command_response(&pending, expected_endpoint, "").unwrap_err();
        assert!(err.to_string().contains("expected app URL is invalid"));

        let noncanonical_api_stable_endpoint = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "tcp://6.TCP.EU.NGROK.IO.:17958".to_string(),
            command: None,
            endpoint: None,
            app_url: None,
        };
        let err = validate_ssh_command_response(
            &noncanonical_api_stable_endpoint,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(err.to_string().contains("stable_ssh_endpoint"));
        assert!(err.to_string().contains("is not canonical"));

        let mismatched_api_stable_endpoint = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17959".to_string(),
            command: None,
            endpoint: None,
            app_url: None,
        };
        let err = validate_ssh_command_response(
            &mismatched_api_stable_endpoint,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(err.to_string().contains(
            "stable_ssh_endpoint 6.tcp.eu.ngrok.io:17959 does not match expected stable SSH endpoint"
        ));

        let pending_with_app_url = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: None,
            endpoint: None,
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        validate_ssh_command_response(
            &pending_with_app_url,
            expected_endpoint,
            "shell.enclava.dev",
        )
        .unwrap();

        let pending_with_blank_app_url = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: None,
            endpoint: None,
            app_url: Some(" ".to_string()),
        };
        let err = validate_ssh_command_response(
            &pending_with_blank_app_url,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(err.to_string().contains("response app_url is invalid"));

        let pending_with_command = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(
            &pending_with_command,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(err.to_string().contains(
            "included ready-only stable SSH endpoint command fields while status was not ready"
        ));

        let unknown = SshCommandResponse {
            status: "degraded".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: None,
            endpoint: None,
            app_url: None,
        };
        let err = validate_ssh_command_response(&unknown, expected_endpoint, expected_app_url)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("returned unknown status: degraded")
        );

        let ready = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        validate_ssh_command_response(
            &ready,
            "tcp://6.tcp.eu.ngrok.io:17958",
            "https://shell.enclava.dev/",
        )
        .unwrap();

        let noncanonical_command = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.TCP.EU.NGROK.IO.".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(
            &noncanonical_command,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid stable SSH endpoint command")
        );

        let noncanonical_reported_endpoint = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("tcp://6.TCP.EU.NGROK.IO.:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(
            &noncanonical_reported_endpoint,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(err.to_string().contains("response endpoint"));
        assert!(err.to_string().contains("is not canonical"));

        let missing_reported_endpoint = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: None,
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(
            &missing_reported_endpoint,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("did not include endpoint for ready stable SSH endpoint command")
        );

        let mismatched_reported_endpoint = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17959".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(
            &mismatched_reported_endpoint,
            expected_endpoint,
            expected_app_url,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match endpoint parsed from stable SSH endpoint command")
        );

        let overlong_host_label = "a".repeat(64);
        let overlong_host = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some(format!(
                "ssh -p 17958 user@{overlong_host_label}.tcp.eu.ngrok.io"
            )),
            endpoint: Some(format!("{overlong_host_label}.tcp.eu.ngrok.io:17958")),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err =
            validate_ssh_command_response(&overlong_host, expected_endpoint, expected_app_url)
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid stable SSH endpoint command")
        );

        let mismatched = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17959 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17959".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(&mismatched, expected_endpoint, expected_app_url)
            .unwrap_err();
        assert!(err.to_string().contains("does not match reserved endpoint"));

        let noncanonical_app_url = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://Shell.Enclava.Dev/ssh.txt?ignored=true#frag".to_string()),
        };
        let err = validate_ssh_command_response(
            &noncanonical_app_url,
            expected_endpoint,
            "shell.enclava.dev",
        )
        .unwrap_err();
        assert!(err.to_string().contains("response app_url"));
        assert!(err.to_string().contains("is not canonical"));

        let mismatched_app_url = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://wrong.enclava.dev".to_string()),
        };
        let err =
            validate_ssh_command_response(&mismatched_app_url, expected_endpoint, expected_app_url)
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("app_url https://wrong.enclava.dev does not match expected app URL")
        );

        let invalid_app_url = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("ssh://shell.enclava.dev".to_string()),
        };
        let err =
            validate_ssh_command_response(&invalid_app_url, expected_endpoint, expected_app_url)
                .unwrap_err();
        assert!(err.to_string().contains("response app_url is invalid"));

        let missing_app_url = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: None,
        };
        let err =
            validate_ssh_command_response(&missing_app_url, expected_endpoint, expected_app_url)
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("did not include app_url for ready stable SSH endpoint command")
        );

        let missing = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: None,
            endpoint: None,
            app_url: Some("https://shell.enclava.dev".to_string()),
        };
        let err = validate_ssh_command_response(&missing, expected_endpoint, expected_app_url)
            .unwrap_err();
        assert!(err.to_string().contains("ready without a command"));
    }

    #[tokio::test]
    async fn pending_paas_ssh_command_can_be_confirmed_from_public_app_url() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind direct ssh command fixture");
        let addr = listener.local_addr().expect("direct ssh command addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("accept direct ssh command request");
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = "ssh -p 20051 user@relay.enclava.me\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write direct ssh command response");
        });
        let app_url = format!("http://{addr}");
        let pending = SshCommandResponse {
            status: "pending".to_string(),
            stable_ssh_endpoint: "relay.enclava.me:20051".to_string(),
            command: None,
            endpoint: None,
            app_url: Some(app_url.clone()),
        };

        let ready = fetch_direct_ssh_command_response(&pending, "relay.enclava.me:20051", &app_url)
            .await
            .expect("direct app URL fallback should not fail")
            .expect("direct app URL should confirm readiness");

        assert_eq!(ready.status, "ready");
        assert_eq!(
            ready.command.as_deref(),
            Some("ssh -p 20051 user@relay.enclava.me")
        );
        assert_eq!(ready.endpoint.as_deref(), Some("relay.enclava.me:20051"));
        assert_eq!(ready.app_url.as_deref(), Some(app_url.as_str()));
    }

    #[tokio::test]
    async fn chunked_oversized_ssh_txt_body_is_rejected_without_waiting_for_the_stream_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind chunked ssh command fixture");
        let addr = listener.local_addr().expect("chunked ssh command addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("accept chunked ssh command request");
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            // No content-length: a chunked body that exceeds the cap and
            // never terminates. The per-chunk bound check must reject it as
            // too large instead of buffering until the request timeout.
            let mut response =
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n"
                    .to_string();
            for _ in 0..6 {
                response.push_str("64\r\n");
                response.push_str(&"x".repeat(0x64));
                response.push_str("\r\n");
            }
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write chunked ssh command response");
            // Hold the connection open: no terminal zero-length chunk.
            let _ = stream.read(&mut [0_u8; 1]).await;
        });

        let err = fetch_direct_ssh_command(&format!("http://{addr}/ssh.txt"))
            .await
            .expect_err("oversized chunked body must be rejected, not treated as a fallback");
        assert!(
            err.to_string()
                .contains("stable SSH endpoint command response is too large"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn deploy_output_surfaces_stable_ssh_details_for_humans() {
        let output = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://shell.enclava.dev",
            deployment_id: "deploy-123",
            stable_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            ssh_command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io"),
            ssh_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            log_key_id: Some("shell-logs"),
            log_private_key_file: Some(std::path::Path::new("/tmp/shell-logs.x25519")),
            json: false,
        })
        .unwrap();

        assert!(output.contains("  Template:   debian-ssh-ngrok"));
        assert!(output.contains("  Instance:   shell"));
        assert!(output.contains("  URL:        https://shell.enclava.dev"));
        assert!(output.contains("  Deploy:     deploy-123"));
        assert!(output.contains("  Stable SSH endpoint: 6.tcp.eu.ngrok.io:17958"));
        assert!(
            output.contains("  Stable SSH endpoint command: ssh -p 17958 user@6.tcp.eu.ngrok.io")
        );
        assert!(output.contains("  Log key:    shell-logs"));
        assert!(output.contains("  Log private key: /tmp/shell-logs.x25519"));
        assert!(!output.contains("Verified stable SSH endpoint"));
    }

    #[test]
    fn deploy_output_json_is_machine_readable() {
        let output = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://shell.enclava.dev",
            deployment_id: "deploy-123",
            stable_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            ssh_command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io"),
            ssh_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            log_key_id: Some("shell-logs"),
            log_private_key_file: Some(std::path::Path::new("/tmp/shell-logs.x25519")),
            json: true,
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();

        assert_eq!(
            value,
            serde_json::json!({
                "template": "debian-ssh-ngrok",
                "instance": "shell",
                "app_url": "https://shell.enclava.dev",
                "deployment_id": "deploy-123",
                "stable_ssh_endpoint": "6.tcp.eu.ngrok.io:17958",
                "stable_endpoint": "6.tcp.eu.ngrok.io:17958",
                "ssh_command_status": "ready",
                "command": "ssh -p 17958 user@6.tcp.eu.ngrok.io",
                "endpoint": "6.tcp.eu.ngrok.io:17958",
                "ssh_command_path": "/apps/shell/ssh-command",
                "log_key_id": "shell-logs",
                "log_private_key_file": "/tmp/shell-logs.x25519"
            })
        );
    }

    #[test]
    fn deploy_output_canonicalizes_and_validates_stable_endpoint() {
        let output = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://shell.enclava.dev",
            deployment_id: "deploy-123",
            stable_endpoint: Some("tcp://6.TCP.EU.NGROK.IO.:00123"),
            ssh_command: None,
            ssh_endpoint: None,
            log_key_id: None,
            log_private_key_file: None,
            json: true,
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["stable_ssh_endpoint"], "6.tcp.eu.ngrok.io:123");
        assert_eq!(value["stable_endpoint"], "6.tcp.eu.ngrok.io:123");
        assert_eq!(value["ssh_command_status"], "pending");
        assert_eq!(value["endpoint"], serde_json::Value::Null);

        let err = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://shell.enclava.dev",
            deployment_id: "deploy-123",
            stable_endpoint: Some("example.com:22"),
            ssh_command: None,
            ssh_endpoint: None,
            log_key_id: None,
            log_private_key_file: None,
            json: true,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("stable SSH endpoint output is invalid")
        );
    }

    #[test]
    fn deploy_output_normalizes_app_url_for_stable_ssh_handoff() {
        let human = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://Shell.Enclava.Dev./",
            deployment_id: "deploy-123",
            stable_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            ssh_command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io"),
            ssh_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            log_key_id: None,
            log_private_key_file: None,
            json: false,
        })
        .unwrap();
        assert!(human.contains("  URL:        https://shell.enclava.dev"));
        assert!(!human.contains("Shell.Enclava.Dev"));
        assert!(!human.contains("/ssh.txt"));

        let json = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://Shell.Enclava.Dev./",
            deployment_id: "deploy-123",
            stable_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            ssh_command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io"),
            ssh_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            log_key_id: None,
            log_private_key_file: None,
            json: true,
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["app_url"], "https://shell.enclava.dev");
    }

    #[test]
    fn deploy_output_rejects_mismatched_endpoint_api_endpoint() {
        let err = deploy_response_output(DeployResponseOutput {
            template_slug: "debian-ssh-ngrok",
            instance_name: "shell",
            app_url: "https://shell.enclava.dev",
            deployment_id: "deploy-123",
            stable_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            ssh_command: Some("ssh -p 17959 user@6.tcp.eu.ngrok.io"),
            ssh_endpoint: Some("6.tcp.eu.ngrok.io:17958"),
            log_key_id: None,
            log_private_key_file: None,
            json: false,
        })
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("does not match endpoint parsed from stable SSH endpoint command")
        );
    }

    #[test]
    fn ssh_command_output_surfaces_endpoint_for_humans() {
        let response = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };

        let output = ssh_command_response_output(
            "shell",
            &response,
            "tcp://6.TCP.EU.NGROK.IO.:17958",
            "https://shell.enclava.dev",
            false,
        )
        .unwrap();

        assert!(output.contains("  Status:     ready"));
        assert!(output.contains("  URL:        https://shell.enclava.dev"));
        assert!(output.contains("  Stable SSH endpoint: 6.tcp.eu.ngrok.io:17958"));
        assert!(
            output.contains("  Stable SSH endpoint command: ssh -p 17958 user@6.tcp.eu.ngrok.io")
        );
        assert!(!output.contains("Verified stable SSH endpoint"));
    }

    #[test]
    fn ssh_command_output_json_is_machine_readable() {
        let response = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };

        let output = ssh_command_response_output(
            "shell",
            &response,
            "tcp://6.TCP.EU.NGROK.IO.:17958",
            "https://shell.enclava.dev",
            true,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();

        assert_eq!(
            value,
            serde_json::json!({
                "app_name": "shell",
                "status": "ready",
                "app_url": "https://shell.enclava.dev",
                "stable_ssh_endpoint": "6.tcp.eu.ngrok.io:17958",
                "stable_endpoint": "6.tcp.eu.ngrok.io:17958",
                "command": "ssh -p 17958 user@6.tcp.eu.ngrok.io",
                "endpoint": "6.tcp.eu.ngrok.io:17958"
            })
        );
    }

    #[test]
    fn ssh_command_output_rejects_noncanonical_app_url() {
        let response = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://Shell.Enclava.Dev./ssh.txt?ignored=true#frag".to_string()),
        };

        let err = ssh_command_response_output(
            "shell",
            &response,
            "6.tcp.eu.ngrok.io:17958",
            "https://shell.enclava.dev",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("response app_url"));
        assert!(err.to_string().contains("is not canonical"));
    }

    #[test]
    fn ssh_command_output_rejects_mismatched_endpoint_api_app_url() {
        let response = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17958 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://wrong.enclava.dev".to_string()),
        };

        let err = ssh_command_response_output(
            "shell",
            &response,
            "6.tcp.eu.ngrok.io:17958",
            "https://shell.enclava.dev",
            false,
        )
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("app_url https://wrong.enclava.dev does not match expected app URL")
        );
    }

    #[test]
    fn ssh_command_output_rejects_mismatched_endpoint_api_endpoint() {
        let response = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17959 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17958".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };

        let err = ssh_command_response_output(
            "shell",
            &response,
            "6.tcp.eu.ngrok.io:17958",
            "https://shell.enclava.dev",
            true,
        )
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("does not match endpoint parsed from stable SSH endpoint command")
        );
    }

    #[test]
    fn ssh_command_output_rejects_reserved_endpoint_mismatch() {
        let response = SshCommandResponse {
            status: "ready".to_string(),
            stable_ssh_endpoint: "6.tcp.eu.ngrok.io:17958".to_string(),
            command: Some("ssh -p 17959 user@6.tcp.eu.ngrok.io".to_string()),
            endpoint: Some("6.tcp.eu.ngrok.io:17959".to_string()),
            app_url: Some("https://shell.enclava.dev".to_string()),
        };

        let err = ssh_command_response_output(
            "shell",
            &response,
            "6.tcp.eu.ngrok.io:17958",
            "https://shell.enclava.dev",
            true,
        )
        .unwrap_err();

        assert!(err.to_string().contains("does not match reserved endpoint"));
    }

    #[test]
    fn template_input_summary_surfaces_stable_ssh_endpoint() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.push(HostedTemplateConfigKey {
            key: "NGROK_AUTHTOKEN".to_string(),
            label: "ngrok auth token".to_string(),
            description: "Malformed registry response that exposes a managed key.".to_string(),
            input_type: "password".to_string(),
            required: true,
            secret: true,
            generated: false,
            default_value: None,
            validation: Some(HostedTemplateConfigValidation {
                format: Some("single_token".to_string()),
                example: None,
                max_bytes: Some(4096),
                max_items: None,
                allowed_algorithms: vec![],
            }),
        });

        assert_eq!(
            template_required_inputs(&template).as_deref(),
            Some("SSH public keys")
        );
        assert_eq!(
            template_optional_inputs(&template).as_deref(),
            Some("Stable SSH endpoint (auto-reserved; optional --stable-ssh-endpoint)")
        );
        assert_eq!(
            template_paas_managed_config_summary(&template).as_deref(),
            Some(
                "NGROK_AUTHTOKEN (PaaS-owned; sourced from PaaS deployment env DEBIAN_SSH_NGROK_AUTHTOKEN)"
            )
        );
        assert_eq!(
            stable_ssh_endpoint_hint(&template).as_deref(),
            Some(
                "PaaS reserves one automatically; pass --stable-ssh-endpoint 6.tcp.eu.ngrok.io:17958 only to import an existing reserved endpoint"
            )
        );
    }

    #[test]
    fn template_customer_config_pairs_only_write_customer_owned_keys() {
        let template = hosted_template_with_stable_ssh();
        let pairs =
            template_customer_config_pairs(Some(&template), "ssh-ed25519 AAAA", &[]).unwrap();

        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "DEBIAN_SSH_AUTHORIZED_KEYS");
    }

    #[test]
    fn template_customer_config_pairs_merge_set_entries_after_ssh_keys() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.push(HostedTemplateConfigKey {
            key: "NOTE".to_string(),
            label: "Note".to_string(),
            description: "note".to_string(),
            input_type: "text".to_string(),
            required: false,
            secret: false,
            generated: false,
            default_value: None,
            validation: None,
        });
        let sets = vec![("NOTE".to_string(), "hi".to_string())];
        let pairs =
            template_customer_config_pairs(Some(&template), "ssh-ed25519 AAAA", &sets).unwrap();

        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].0, "DEBIAN_SSH_AUTHORIZED_KEYS");
        assert_eq!(pairs[1].0, "NOTE");
    }

    #[test]
    fn template_customer_config_pairs_reject_undeclared_duplicate_and_empty_keys() {
        let template = hosted_template_with_stable_ssh();
        let undeclared = vec![("TYPO".to_string(), "x".to_string())];
        assert!(
            template_customer_config_pairs(Some(&template), "", &undeclared).is_err(),
            "undeclared keys must fail closed"
        );
        let duplicate = vec![
            ("NGROK_TCP_URL".to_string(), "a".to_string()),
            ("NGROK_TCP_URL".to_string(), "b".to_string()),
        ];
        assert!(template_customer_config_pairs(Some(&template), "", &duplicate).is_err());
        let empty_key = vec![(String::new(), "x".to_string())];
        assert!(template_customer_config_pairs(Some(&template), "", &empty_key).is_err());
    }

    #[test]
    fn template_customer_config_pairs_reject_ssh_keys_for_configless_templates() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.clear();
        assert!(
            template_customer_config_pairs(Some(&template), "ssh-ed25519 AAAA", &[]).is_err(),
            "a template without the SSH key must reject --ssh-public-key input"
        );
        assert!(
            template_customer_config_pairs(Some(&template), "", &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn template_customer_config_pairs_pass_through_without_catalog() {
        let sets = vec![("ANY_KEY".to_string(), "v".to_string())];
        let pairs = template_customer_config_pairs(None, "ssh-ed25519 AAAA", &sets).unwrap();
        assert_eq!(pairs.len(), 2);
        assert!(
            template_customer_config_pairs(None, "", &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn template_customer_config_pairs_enforce_value_limits() {
        let mut template = hosted_template_with_stable_ssh();
        template.config_keys.push(HostedTemplateConfigKey {
            key: "NOTE".to_string(),
            label: "Note".to_string(),
            description: "note".to_string(),
            input_type: "text".to_string(),
            required: false,
            secret: false,
            generated: false,
            default_value: None,
            validation: Some(HostedTemplateConfigValidation {
                format: None,
                example: None,
                max_bytes: Some(4),
                max_items: None,
                allowed_algorithms: vec![],
            }),
        });
        let ok = vec![("NOTE".to_string(), "1234".to_string())];
        assert!(template_customer_config_pairs(Some(&template), "", &ok).is_ok());
        let oversized = vec![("NOTE".to_string(), "12345".to_string())];
        assert!(template_customer_config_pairs(Some(&template), "", &oversized).is_err());
    }

    #[test]
    fn stable_ssh_template_config_delivery_retries_only_transient_failures() {
        assert!(should_refresh_template_config_token(&TeeError::Tee {
            status: 401,
            message: "expired token".to_string(),
        }));
        assert!(!should_retry_template_config_tee_error(&TeeError::Tee {
            status: 401,
            message: "expired token".to_string(),
        }));
        for status in [408, 409, 423, 425, 429, 500, 503] {
            assert!(should_retry_template_config_tee_error(&TeeError::Tee {
                status,
                message: "transient".to_string(),
            }));
        }
        for status in [408, 409, 425, 429, 500, 503] {
            assert!(should_retry_template_config_sync_error(&ApiError::Api {
                status,
                code: Some("transient".to_string()),
                message: "transient".to_string(),
                idempotency_disposition: None,
            }));
        }
        assert!(
            should_retry_template_config_sync_error(&ApiError::Api {
                status: 503,
                code: None,
                message: "proxy unavailable while refreshing config token".to_string(),
                idempotency_disposition: None,
            }),
            "config token refresh uses the same transient PaaS retry classifier"
        );
        for message in [
            "TEE TCP connect failed: failed to lookup address information: Name or service not known",
            "TEE TCP connect timed out",
            "TEE TLS handshake failed: tls handshake eof",
            "TEE TLS handshake timed out",
            "TEE did not present a certificate",
            "TEE certificate chain is empty",
        ] {
            assert!(should_retry_template_config_tee_error(
                &TeeError::Attestation(message.to_string())
            ));
        }
        for message in [
            "TEE URL must be https",
            "TEE host is not a valid DNS name",
            "certificate parse failed: bad certificate",
            "SNP report validation failed",
            "unknown attestation failure",
            "TEE TLS handshake timed out: unrecognized detail",
        ] {
            assert!(!should_retry_template_config_tee_error(
                &TeeError::Attestation(message.to_string())
            ));
        }
        for status in [400, 403, 404, 422] {
            assert!(!should_retry_template_config_tee_error(&TeeError::Tee {
                status,
                message: "permanent".to_string(),
            }));
            assert!(!should_retry_template_config_sync_error(&ApiError::Api {
                status,
                code: Some("permanent".to_string()),
                message: "permanent".to_string(),
                idempotency_disposition: None,
            }));
        }
        assert!(!should_retry_template_config_sync_error(
            &ApiError::NotAuthenticated
        ));
    }

    #[test]
    fn template_config_locked_error_detection_is_quote_delimited() {
        let locked_body = "{\"error\":\"locked\",\"message\":\"Pod is locked. POST /unlock with password to proceed.\",\"state\":\"locked\"}";

        // The observed live body and its individual quoted forms.
        assert!(is_locked_template_config_error(&TeeError::Tee {
            status: 423,
            message: locked_body.to_string(),
        }));
        for message in ["{\"error\":\"locked\"}", "{\"state\":\"locked\"}"] {
            assert!(is_locked_template_config_error(&TeeError::Tee {
                status: 423,
                message: message.to_string(),
            }));
        }

        // An unlocking TEE reports a 202 body with only
        // `"state":"unlocking"" (the ownership gate itself always emits
        // error+state as "locked" together); the quote-delimited match must
        // not substring-match it as locked.
        assert!(!is_locked_template_config_error(&TeeError::Tee {
            status: 423,
            message: "{\"state\":\"unlocking\"}".to_string(),
        }));
        assert!(!is_locked_template_config_error(&TeeError::Tee {
            status: 423,
            message: "Pod is locked. POST /unlock with password to proceed.".to_string(),
        }));
        assert!(!is_locked_template_config_error(&TeeError::Tee {
            status: 423,
            message: "{\"error\":\"rate_limited\"}".to_string(),
        }));
        for status in [409, 429, 500] {
            assert!(!is_locked_template_config_error(&TeeError::Tee {
                status,
                message: locked_body.to_string(),
            }));
        }
        assert!(!is_locked_template_config_error(&TeeError::Attestation(
            "locked".to_string()
        )));
    }

    #[test]
    fn template_config_owner_wait_engages_only_on_persistent_password_mode_lock() {
        let now = Instant::now();

        assert!(template_config_owner_wait_engaged(
            true,
            Some(now - TEMPLATE_CONFIG_LOCKED_GUIDANCE_DELAY),
            now
        ));
        assert!(!template_config_owner_wait_engaged(
            true,
            Some(now - TEMPLATE_CONFIG_LOCKED_GUIDANCE_DELAY + Duration::from_secs(1)),
            now
        ));
        assert!(!template_config_owner_wait_engaged(true, None, now));
        // Auto-unlock apps self-unlock: the owner-wait never engages.
        assert!(!template_config_owner_wait_engaged(
            false,
            Some(now - Duration::from_secs(600)),
            now
        ));
    }

    #[test]
    fn template_config_delivery_continues_past_default_budget_only_when_engaged() {
        let none = (false, false, false);
        let engaged = (true, true, false);
        assert!(template_config_delivery_continues(
            1, none.0, none.1, none.2
        ));
        assert!(template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS - 1,
            none.0,
            none.1,
            none.2
        ));
        assert!(template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            engaged.0,
            engaged.1,
            engaged.2
        ));
        assert!(template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS * 10,
            engaged.0,
            engaged.1,
            engaged.2
        ));
        assert!(!template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            false,
            true,
            false
        ));
        assert!(!template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            true,
            false,
            false
        ));
        // An engaged wait is budget-bounded even inside the ordinary attempt
        // count (a short --ssh-timeout-seconds must be honored), and so is a
        // not-yet-engaged password-mode lock candidate.
        assert!(!template_config_delivery_continues(1, true, false, false));
        assert!(!template_config_delivery_continues(1, false, false, true));
        // A password-mode lock candidate that appeared late in the default
        // window gets grace to cross the persistence threshold even though
        // the attempt budget expired mid-window — while the budget lasts.
        assert!(template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            false,
            true,
            true
        ));
        // Without a candidate or engagement, the ordinary attempt budget
        // governs regardless of the clock (rollout coverage is
        // attempt-based).
        assert!(template_config_delivery_continues(1, false, false, false));
        assert!(!template_config_delivery_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            false,
            true,
            false
        ));
    }

    #[test]
    fn template_config_locked_persistence_is_sticky_once_engaged() {
        let locked = || TeeError::Tee {
            status: 423,
            message: "{\"error\":\"locked\",\"state\":\"locked\"}".to_string(),
        };
        let transport = || TeeError::Attestation("TEE TCP connect timed out".to_string());
        let since = Instant::now();

        // A locked response starts (or keeps) the window.
        assert!(template_config_next_locked_since(&locked(), None, false).is_some());
        assert_eq!(
            template_config_next_locked_since(&locked(), Some(since), false),
            Some(since)
        );
        // Non-locked outcomes clear an unengaged window (flapping noise must
        // not accumulate persistence) but cannot end an engaged wait.
        assert_eq!(
            template_config_next_locked_since(&transport(), Some(since), false),
            None
        );
        assert_eq!(
            template_config_next_locked_since(&transport(), Some(since), true),
            Some(since)
        );
    }

    #[test]
    fn undelivered_template_config_error_names_keys_and_recovery() {
        let pairs = [
            ("DEBIAN_SSH_AUTHORIZED_KEYS", "value-a".to_string()),
            ("EXTRA_FLAG", "value-b".to_string()),
        ];
        let source = TeeError::Tee {
            status: 423,
            message: "{\"error\":\"locked\"}".to_string(),
        };

        // Owner-blocked failure: prescribe the unlock, then a re-delivery
        // command that actually parses (`config set` takes KEY=VALUE pairs
        // and must be pointed at the hosted app — there is no local
        // enclava.toml to default from).
        let message = undelivered_template_config_error("shell", &pairs[..], &source, true);

        assert!(message.contains("NOT delivered: DEBIAN_SSH_AUTHORIZED_KEYS, EXTRA_FLAG"));
        assert!(message.contains("enclava unlock --app shell"));
        assert!(message.contains("enclava config set --app shell <KEY>=<VALUE>"));
        assert!(message.contains(CONFIG_APPLICATION_NOTE));
        assert!(message.contains("Last error: TEE error (423)"));
        assert!(message.contains("The deployment continues without them"));
        assert!(message.contains("a first deploy stores no values"));

        // Other failures keep the reported error as the actionable signal —
        // no unlock prescription.
        let generic = undelivered_template_config_error("shell", &pairs[..], &source, false);
        assert!(generic.contains("enclava config set --app shell <KEY>=<VALUE>"));
        assert!(!generic.contains("Unlock the TEE"));

        let from_second_key =
            undelivered_template_config_error("shell", &pairs[1..], &source, true);
        assert!(from_second_key.contains("EXTRA_FLAG"));
        assert!(!from_second_key.contains("DEBIAN_SSH_AUTHORIZED_KEYS"));
    }

    #[test]
    fn template_config_slow_connect_class_and_cap() {
        assert!(is_slow_template_config_attest_attempt(
            &TeeError::Attestation("TEE TCP connect timed out".to_string())
        ));
        // Fast-failure classes are not slow attempts.
        for message in [
            "TEE TCP connect failed: Connection refused",
            "TEE TLS handshake timed out",
            "TEE did not present a certificate",
        ] {
            assert!(!is_slow_template_config_attest_attempt(
                &TeeError::Attestation(message.to_string())
            ));
        }
        assert!(!is_slow_template_config_attest_attempt(&TeeError::Tee {
            status: 423,
            message: "{\"error\":\"locked\"}".to_string(),
        }));
        // The slow cap spans, but does not exceed, the nominal delivery
        // window (sleep budget plus one in-flight attempt), counting BOTH
        // connects of the resolve-IP fallback path per attempt.
        let slow_worst_case = TEMPLATE_CONFIG_SLOW_CONNECT_ATTEMPT_CAP as u64
            * (2 * 10 + TEMPLATE_CONFIG_DELIVERY_RETRY_SECONDS);
        let nominal_window = TEMPLATE_CONFIG_DELIVERY_ATTEMPTS.saturating_sub(1) as u64
            * TEMPLATE_CONFIG_DELIVERY_RETRY_SECONDS
            + 10;
        assert!(slow_worst_case <= nominal_window);
    }

    #[test]
    fn template_config_nested_retry_continues_honors_deadline() {
        // Default budget first, deadline-bounded extension only while one is
        // supplied and unexpired.
        assert!(template_config_nested_retry_continues(1, None));
        assert!(template_config_nested_retry_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS - 1,
            None
        ));
        assert!(template_config_nested_retry_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            Some(Instant::now() + Duration::from_secs(60))
        ));
        assert!(!template_config_nested_retry_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            None
        ));
        assert!(!template_config_nested_retry_continues(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS,
            Some(Instant::now() - Duration::from_secs(1))
        ));
        // A supplied deadline replaces the attempt budget: an expired
        // deadline stops the loop even with attempts remaining, so
        // fast-failing responses cannot outlive the phase budget.
        assert!(!template_config_nested_retry_continues(
            1,
            Some(Instant::now() - Duration::from_secs(1))
        ));
    }

    #[test]
    fn template_config_delivery_retry_budget_covers_live_rollout_delay() {
        let generated_readiness_delay_with_jitter = Duration::from_secs(240);
        let retry_budget = Duration::from_secs(
            TEMPLATE_CONFIG_DELIVERY_ATTEMPTS.saturating_sub(1) as u64
                * TEMPLATE_CONFIG_DELIVERY_RETRY_SECONDS,
        );

        assert!(
            retry_budget >= generated_readiness_delay_with_jitter,
            "template config delivery must cover the 180s generated readiness delay plus rollout jitter"
        );
    }

    #[test]
    fn config_token_refresh_honors_replacement_tee_url() {
        let current = "https://old.enclava.dev/.well-known/confidential/config";
        let refreshed = ConfigTokenResponse {
            token: "next-token".to_string(),
            tee_url: Some("https://NEW.Enclava.Dev./.well-known/confidential".to_string()),
            tee_resolve_ip: Some("95.217.56.248".parse().unwrap()),
            expires_at: None,
            expires_in_seconds: None,
        };

        assert_eq!(
            refreshed_template_config_endpoint_url(&refreshed, current).unwrap(),
            "https://new.enclava.dev/.well-known/confidential/config"
        );

        let without_tee_url = ConfigTokenResponse {
            token: "next-token".to_string(),
            tee_url: None,
            tee_resolve_ip: None,
            expires_at: None,
            expires_in_seconds: None,
        };
        assert_eq!(
            refreshed_template_config_endpoint_url(&without_tee_url, current).unwrap(),
            current
        );
    }

    #[test]
    fn ssh_public_key_validation_requires_public_key_blob() {
        validate_ssh_public_keys(VALID_ED25519_PUBLIC_KEY, None).unwrap();

        let err = validate_ssh_public_keys("ssh-ed25519 cmFuZG9tLWJhc2U2NA==", None).unwrap_err();

        assert!(err.to_string().contains("malformed SSH public key"));
    }

    fn template_test_expectation(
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

    mod terminal_delivery_support {
        use base64::Engine as _;
        use std::net::SocketAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        pub(crate) use std::sync::Mutex as TestMutex;

        // Public synthetic localhost fixture (same key material as the
        // transport test in tee_client/tls.rs); used only for local TLS test
        // servers.
        const SYNTHETIC_LOCALHOST_CERT_B64: &str = "MIIBfzCCASWgAwIBAgIUDvNchz/4kjYNIUZPbhErYcJcQEkwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDkwNjE1NTgyM1oYDzIxMjYwODEzMTU1ODIzWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASTrTE27CrHezsrQig5SJS3khO5zrEB7SYnpJj05SOwGHPQCBpYHg38VRS9fdnyKI2JdkuAePfnhVJULAcTmrkuo1MwUTAdBgNVHQ4EFgQUW41obMczsiP/amwMRntTfO2u2g0wHwYDVR0jBBgwFoAUW41obMczsiP/amwMRntTfO2u2g0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBFGRlU//+3JyhVqXNcpWw7QR9N9pEoiRVpgFc0Dxg+uwIhAIO8kzgeVzlTSTS7/2jE2EuVXtAxL3Mcbd62YjrqNtaG";
        const SYNTHETIC_LOCALHOST_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1eONjcC4FaH2HqTDcwYCUym2nm332NQ/GN4WxJafrU+hRANCAASTrTE27CrHezsrQig5SJS3khO5zrEB7SYnpJj05SOwGHPQCBpYHg38VRS9fdnyKI2JdkuAePfnhVJULAcTmrku";

        /// Serves one JSON body per request path over local TLS, recording
        /// every received request path.
        pub(crate) async fn spawn_local_tls_server(
            requests: std::sync::Arc<TestMutex<Vec<String>>>,
            respond: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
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
                    let (status, reason, body) = match respond(&path) {
                        (200, body) => (200, "OK", body),
                        (404, body) => (404, "Not Found", body),
                        (423, body) => (423, "Locked", body),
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

        /// Plain-HTTP JSON stub for `ApiClient` GET routes; unmatched paths
        /// 404.
        pub(crate) async fn spawn_json_api_stub(
            respond: impl Fn(&str) -> Option<serde_json::Value> + Send + Sync + 'static,
        ) -> SocketAddr {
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
                    let path = String::from_utf8_lossy(&request)
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let (status, body) = match respond(&path) {
                        Some(value) => ("200 OK", value.to_string()),
                        None => ("404 Not Found", "{}".to_string()),
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
            address
        }

        pub(crate) fn tls_env_lock() -> std::sync::MutexGuard<'static, ()> {
            crate::commands::env_lock()
        }

        pub(crate) fn deployment_entry_json(id: &str, status: &str) -> serde_json::Value {
            serde_json::json!({
                "id": id,
                "status": status,
                "image_digest": null,
                "created_at": "2026-09-09T00:00:00Z",
                "completed_at": null,
            })
        }
    }

    #[tokio::test]
    async fn template_config_delivery_continues_after_a_metadata_sync_failure() {
        use terminal_delivery_support::*;

        // Every value must reach the TEE store even when one key's platform
        // metadata sync terminally fails: a held roll only releases on the
        // stored-sync error, so a mid-batch stop would release the workload
        // with the remaining values missing. Writes must also all precede
        // the syncs so a slow sync cannot eat the write budget.
        let order = std::sync::Arc::new(TestMutex::new(Vec::new()));
        let tee_requests = std::sync::Arc::new(TestMutex::new(Vec::new()));
        let tee_order = order.clone();
        let tee_address = spawn_local_tls_server(tee_requests.clone(), move |_| {
            tee_order.lock().unwrap().push("write");
            (200, "{}".to_string())
        })
        .await;
        let sync_calls = std::sync::Arc::new(TestMutex::new(0usize));
        let sync_seen = sync_calls.clone();
        let sync_order = order.clone();
        let api_address = spawn_json_api_stub(move |path| {
            if path.ends_with("/deployments") {
                Some(deployment_entry_json("expected-1", "watching"))
                    .map(|entry| serde_json::json!([entry]))
            } else if path.ends_with("/config/sync") {
                sync_order.lock().unwrap().push("sync");
                let mut calls = sync_seen.lock().unwrap();
                *calls += 1;
                // First sync fails terminally (404 is not retried); the rest
                // succeed.
                if *calls == 1 {
                    None
                } else {
                    Some(serde_json::json!({}))
                }
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));

        let tee_url = format!(
            "https://localhost:{}/.well-known/confidential/config",
            tee_address.port()
        );
        let mut tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            TeeClient::from_config_url_with_resolve_ip(&tee_url, Some(tee_address.ip()))
        };
        let expectation = template_test_expectation("expected-1", [0x09; 32]);
        let mut config_token = "token".to_string();
        let mut tee_url = tee_url;
        let mut tee_resolve_ip: Option<std::net::IpAddr> = Some(tee_address.ip());
        let progress = ProgressBar::hidden();
        let target = DeliverTemplateConfigTarget {
            instance_name: "shell",
            deployment: DeploymentWait::trusted("expected-1", Some(&expectation)),
            password_mode: false,
            owner_wait_budget: Duration::from_secs(1800),
            hold_deadline: None,
            progress: &progress,
            timings_mode: false,
        };
        let pairs = [
            ("SKEY-1", "1".to_string()),
            ("SKEY-2", "2".to_string()),
            ("SKEY-3", "3".to_string()),
        ];
        let error = deliver_template_config_with_retry(
            &api,
            target,
            &mut tee,
            &mut config_token,
            &mut tee_url,
            &mut tee_resolve_ip,
            &pairs,
        )
        .await
        .expect_err("a terminal sync failure must surface");
        assert!(
            error
                .downcast_ref::<TemplateConfigStoredSyncFailed>()
                .is_some(),
            "a sync-only failure must stay release-eligible, got: {error}"
        );
        assert!(error.to_string().contains("SKEY-1"), "{error}");
        assert_eq!(
            *sync_calls.lock().unwrap(),
            3,
            "every key's metadata must be attempted"
        );
        assert_eq!(
            *order.lock().unwrap(),
            vec!["write", "write", "write", "sync", "sync", "sync"],
            "every value must be written before any metadata sync"
        );
        let tee_requests = tee_requests.lock().unwrap();
        let writes = tee_requests
            .iter()
            .filter(|path| !path.ends_with("/status"))
            .count();
        assert_eq!(
            writes, 3,
            "every value must reach the TEE store: {tee_requests:?}"
        );
        drop(tee_requests);
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[tokio::test]
    async fn template_config_delivery_syncs_stored_values_after_a_write_failure() {
        use terminal_delivery_support::*;

        // A write failure must still sync the metadata of the values that
        // landed, or `config get` hides them. The write error stays primary
        // and the incomplete batch must not be release-eligible.
        let tee_requests = std::sync::Arc::new(TestMutex::new(Vec::new()));
        let writes = std::sync::Arc::new(TestMutex::new(0usize));
        let writes_seen = writes.clone();
        let tee_address = spawn_local_tls_server(tee_requests.clone(), move |path| {
            if path.ends_with("/status") {
                return (200, "{}".to_string());
            }
            let mut count = writes_seen.lock().unwrap();
            *count += 1;
            if *count == 1 {
                (200, "{}".to_string())
            } else {
                (400, "{}".to_string())
            }
        })
        .await;
        let sync_calls = std::sync::Arc::new(TestMutex::new(0usize));
        let sync_seen = sync_calls.clone();
        let api_address = spawn_json_api_stub(move |path| {
            if path.ends_with("/deployments") {
                Some(deployment_entry_json("expected-1", "watching"))
                    .map(|entry| serde_json::json!([entry]))
            } else if path.ends_with("/config/sync") {
                *sync_seen.lock().unwrap() += 1;
                Some(serde_json::json!({}))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));

        let tee_url = format!(
            "https://localhost:{}/.well-known/confidential/config",
            tee_address.port()
        );
        let mut tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            TeeClient::from_config_url_with_resolve_ip(&tee_url, Some(tee_address.ip()))
        };
        let expectation = template_test_expectation("expected-1", [0x09; 32]);
        let mut config_token = "token".to_string();
        let mut tee_url = tee_url;
        let mut tee_resolve_ip: Option<std::net::IpAddr> = Some(tee_address.ip());
        let progress = ProgressBar::hidden();
        let target = DeliverTemplateConfigTarget {
            instance_name: "shell",
            deployment: DeploymentWait::trusted("expected-1", Some(&expectation)),
            password_mode: false,
            owner_wait_budget: Duration::from_secs(1800),
            hold_deadline: None,
            progress: &progress,
            timings_mode: false,
        };
        let pairs = [
            ("SKEY-1", "1".to_string()),
            ("SKEY-2", "2".to_string()),
            ("SKEY-3", "3".to_string()),
        ];
        let error = deliver_template_config_with_retry(
            &api,
            target,
            &mut tee,
            &mut config_token,
            &mut tee_url,
            &mut tee_resolve_ip,
            &pairs,
        )
        .await
        .expect_err("a terminal write failure must surface");
        assert!(
            error
                .downcast_ref::<TemplateConfigStoredSyncFailed>()
                .is_none(),
            "an incomplete batch must not be release-eligible: {error}"
        );
        assert!(error.to_string().contains("SKEY-2"), "{error}");
        assert_eq!(
            *sync_calls.lock().unwrap(),
            1,
            "the one stored value's metadata must still sync"
        );
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }

    #[tokio::test]
    async fn template_config_delivery_ignores_terminal_diagnostics_without_verified_identity() {
        use terminal_delivery_support::*;

        // Real control flow of the config-delivery retry loop: the write is
        // refused once (423) with a terminal diagnostic on /status, but the
        // attested channel carries no verified launch identity (synthetic
        // trust construction is test-support only and lives in the lib
        // tests). The probe must attribute nothing, the retry proceeds, and
        // no /status read happens through the probe; the pure predicate
        // fixtures in commands::app::tests cover hash/measurement binding.
        let attempts = std::sync::Arc::new(TestMutex::new(0usize));
        let requests = std::sync::Arc::new(TestMutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(requests.clone(), {
            let attempts = attempts.clone();
            move |path| {
                if path.ends_with("/status") {
                    (
                        200,
                        serde_json::json!({
                            "unlock_state": "locked",
                            "bootstrap_error": { "error": "acme_certificate_issuance_failed", "terminal": true, "retry_after": null }
                        })
                        .to_string(),
                    )
                } else {
                    let mut attempts = attempts.lock().unwrap();
                    *attempts += 1;
                    if *attempts == 1 {
                        (423, "{}".to_string())
                    } else {
                        (200, "{}".to_string())
                    }
                }
            }
        })
        .await;
        let api_address = spawn_json_api_stub(|path| {
            if path.ends_with("/deployments") {
                Some(deployment_entry_json("expected-1", "watching"))
                    .map(|entry| serde_json::json!([entry]))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));

        let tee_url = format!(
            "https://localhost:{}/.well-known/confidential/config",
            tee_address.port()
        );
        let mut tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            TeeClient::from_config_url_with_resolve_ip(&tee_url, Some(tee_address.ip()))
        };
        let expectation = template_test_expectation("expected-1", [0x09; 32]);
        let mut config_token = "token".to_string();
        let mut tee_url = tee_url;
        let mut tee_resolve_ip: Option<std::net::IpAddr> = Some(tee_address.ip());
        let progress = ProgressBar::hidden();
        let mut state = TemplateConfigDeliveryState {
            api: &api,
            tee: &mut tee,
            instance_name: "shell",
            deployment: DeploymentWait::trusted("expected-1", Some(&expectation)),
            config_token: &mut config_token,
            tee_url: &mut tee_url,
            tee_resolve_ip: &mut tee_resolve_ip,
            terminal_probe_at: None,
            locked_since: None,
            password_mode: false,
            owner_wait_budget: Duration::from_secs(1800),
            delivery_started: Instant::now(),
            progress: &progress,
            owner_wait_announced: false,
            post_lock_note_printed: false,
            timings_mode: false,
            observed_lock: false,
            engaged_deadline: None,
            init_preparing: false,
            hold_deadline: None,
        };
        state
            .set_key("SKEY", "value")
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
    async fn template_config_delivery_probe_skips_unverified_identity() {
        use terminal_delivery_support::*;

        // The delivery probe attributes nothing unless the channel carries a
        // verified launch identity: None here (and zero TEE status reads),
        // regardless of what the endpoint would report.
        let tee_requests = std::sync::Arc::new(TestMutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(tee_requests.clone(), |_path| {
            (
                200,
                serde_json::json!({
                    "unlock_state": "locked",
                    "bootstrap_error": { "error": "acme_rate_limited", "terminal": true, "retry_after": null }
                })
                .to_string(),
            )
        })
        .await;
        let api_address = spawn_json_api_stub(|path| {
            if path.ends_with("/deployments") {
                Some(serde_json::json!([
                    deployment_entry_json("replacement-7", "applying"),
                    deployment_entry_json("expected-1", "watching"),
                ]))
            } else {
                None
            }
        })
        .await;
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));

        let tee_url = format!(
            "https://localhost:{}/.well-known/confidential/config",
            tee_address.port()
        );
        let mut tee = {
            let _guard = tls_env_lock();
            unsafe {
                std::env::set_var("ENCLAVA_TEE_TLS_MODE", "staging");
            }
            TeeClient::from_config_url_with_resolve_ip(&tee_url, Some(tee_address.ip()))
        };
        let expectation = template_test_expectation("expected-1", [0x09; 32]);
        let mut config_token = "token".to_string();
        let mut tee_url = tee_url;
        let mut tee_resolve_ip: Option<std::net::IpAddr> = Some(tee_address.ip());
        let progress = ProgressBar::hidden();
        let mut state = TemplateConfigDeliveryState {
            api: &api,
            tee: &mut tee,
            instance_name: "shell",
            deployment: DeploymentWait::trusted("expected-1", Some(&expectation)),
            config_token: &mut config_token,
            tee_url: &mut tee_url,
            tee_resolve_ip: &mut tee_resolve_ip,
            terminal_probe_at: None,
            locked_since: None,
            password_mode: false,
            owner_wait_budget: Duration::from_secs(1800),
            delivery_started: Instant::now(),
            progress: &progress,
            owner_wait_announced: false,
            post_lock_note_printed: false,
            timings_mode: false,
            observed_lock: false,
            engaged_deadline: None,
            init_preparing: false,
            hold_deadline: None,
        };
        assert!(
            state.terminal_bootstrap_stop().await.is_none(),
            "an unverified channel must never authorize a stop"
        );
        assert!(
            tee_requests.lock().unwrap().is_empty(),
            "no TEE read may happen before the launch-identity predicate passes"
        );
        let _guard = tls_env_lock();
        unsafe {
            std::env::remove_var("ENCLAVA_TEE_TLS_MODE");
        }
    }
}
