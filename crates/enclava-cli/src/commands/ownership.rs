use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Args, Subcommand};
use dialoguer::{Confirm, Input, Password};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use enclava_cli::api_client::{ApiClient, ApiError};
use enclava_cli::api_types::{
    UnlockEndpointResponse, UnlockLockedGeneration, UnlockStatusResponse, UpdateUnlockModeRequest,
    UpdateUnlockModeResponse,
};
use enclava_cli::app_config::{
    AppConfig, AppConfigError, AppSection, ResourcesSection, StorageSection, UnlockSection,
};
use enclava_cli::config::{self, CliPaths};
use enclava_cli::descriptor::TrustedDeploymentExpectation;
use enclava_cli::keys;
use enclava_cli::tee_client::{TeeClient, TeeError, VerifiedSnpLaunchIdentity};
use enclava_engine::types::WorkloadSecurityProfile;
use uuid::Uuid;

#[derive(Args)]
pub struct ClaimArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Read the initial unlock password from a file (non-interactive; trailing newline trimmed). Replaces the password prompt and its confirmation; you are responsible for observing the claim result — the one-time recovery mnemonic is stored to the protected local keystore, never printed.
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    /// Persist the recovery mnemonic to the protected local keystore so `enclava key backup` can back it up (default).
    #[arg(long, conflicts_with = "no_store_mnemonic")]
    pub store_mnemonic: bool,
    /// Unsupported for claims: rejected before the claim is sent (the mnemonic is never printed; use `enclava key backup` for deliberate export).
    #[arg(long, conflicts_with = "store_mnemonic")]
    pub no_store_mnemonic: bool,
    /// Accept the TEE's deployment even when it is older than the newest deployment this machine recorded for the app (for example after a rollback performed from another machine or the console). The deployment must still be org-signed and bind the TEE, and the id must name exactly the TEE's deployment; accepting clears this machine's newest-deployment mark for the app.
    #[arg(long, value_name = "DEPLOY_ID")]
    pub accept_deployment: Option<String>,
    /// Confirm the organization before any secret is sent. Must match the organization /users/me reports (a disagreement refuses, naming both). Also resolves the case where this machine holds deploy records for the app under more than one organization.
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
}

#[derive(Args)]
pub struct UnlockArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Read the unlock password from a file (non-interactive; trailing newline trimmed).
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    /// Accept the TEE's deployment even when it is older than the newest deployment this machine recorded for the app (for example after a rollback performed from another machine or the console). The deployment must still be org-signed and bind the TEE, and the id must name exactly the TEE's deployment; accepting clears this machine's newest-deployment mark for the app.
    #[arg(long, value_name = "DEPLOY_ID")]
    pub accept_deployment: Option<String>,
    /// Confirm the organization before any secret is sent. Must match the organization /users/me reports (a disagreement refuses, naming both). Also resolves the case where this machine holds deploy records for the app under more than one organization.
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
}

#[derive(Args)]
pub struct RecoverArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Read the recovery mnemonic from a file (non-interactive; BIP39, whitespace-trimmed).
    #[arg(long)]
    pub mnemonic_file: Option<PathBuf>,
    /// Read the new unlock password from a file (non-interactive; trailing newline trimmed).
    #[arg(long)]
    pub new_password_file: Option<PathBuf>,
    /// Accept the TEE's deployment even when it is older than the newest deployment this machine recorded for the app (for example after a rollback performed from another machine or the console). The deployment must still be org-signed and bind the TEE, and the id must name exactly the TEE's deployment; accepting clears this machine's newest-deployment mark for the app.
    #[arg(long, value_name = "DEPLOY_ID")]
    pub accept_deployment: Option<String>,
    /// Confirm the organization before any secret is sent. Must match the organization /users/me reports (a disagreement refuses, naming both). Also resolves the case where this machine holds deploy records for the app under more than one organization.
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
}

#[derive(Args)]
pub struct ChangePasswordArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Read the current password from a file (non-interactive; trailing newline trimmed).
    #[arg(long)]
    pub current_password_file: Option<PathBuf>,
    /// Read the new password from a file (non-interactive; trailing newline trimmed).
    #[arg(long)]
    pub new_password_file: Option<PathBuf>,
    /// Accept the TEE's deployment even when it is older than the newest deployment this machine recorded for the app (for example after a rollback performed from another machine or the console). The deployment must still be org-signed and bind the TEE, and the id must name exactly the TEE's deployment; accepting clears this machine's newest-deployment mark for the app.
    #[arg(long, value_name = "DEPLOY_ID")]
    pub accept_deployment: Option<String>,
    /// Confirm the organization before any secret is sent. Must match the organization /users/me reports (a disagreement refuses, naming both). Also resolves the case where this machine holds deploy records for the app under more than one organization.
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
}

#[derive(Args)]
pub struct ExportMnemonicArgs {
    /// App name (defaults to enclava.toml app.name)
    #[arg(long)]
    pub app: Option<String>,
    /// Read the unlock password from a file (non-interactive; trailing newline trimmed).
    #[arg(long)]
    pub password_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum AutoUnlockCommand {
    /// Removed: auto-unlock cannot be enabled anymore (refuses immediately)
    Enable {
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Digest-pinned container image to bind into the signed redeploy descriptor.
        #[arg(long)]
        image: String,
        /// Read the unlock password from a file (non-interactive; trailing newline trimmed).
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Remove the KBS-gated seed wrap and require a password on restart.
    /// Signs the stored primary from unlock status `locked_generation`
    /// (`source = apply_job_generation`), which hosted platforms proxy.
    /// A local enclava.toml is not required and is not signed. A deployment
    /// list is not that generation. Enable stays refused.
    Disable {
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Digest-pinned container image to bind into the signed redeploy descriptor.
        #[arg(long)]
        image: String,
        /// Read the unlock password from a file (non-interactive; trailing newline trimmed).
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Accept the TEE's deployment even when it is older than the newest deployment this machine recorded for the app (for example after a rollback performed from another machine or the console). The deployment must still be org-signed and bind the TEE, and the id must name exactly the TEE's deployment; accepting clears this machine's newest-deployment mark for the app.
        #[arg(long, value_name = "DEPLOY_ID")]
        accept_deployment: Option<String>,
    },
}

/// Resolve app name from --app flag or enclava.toml.
fn resolve_app_name(explicit: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(name) = explicit {
        return Ok(name.clone());
    }
    let config = AppConfig::find_and_load()?;
    Ok(config.app.name)
}

/// Get the TEE endpoint for an app by querying the API.
async fn resolve_tee_endpoint(
    api: &ApiClient,
    app_name: &str,
) -> Result<UnlockEndpointResponse, Box<dyn std::error::Error>> {
    Ok(api.get_unlock_endpoint(app_name).await?)
}

/// The org's current keyring as the platform relayed it, usable only once it
/// verifies under the owner key pinned on this machine and is no older than
/// the newest keyring this machine has seen. The error is a short reason.
pub(crate) fn relayed_org_keyring(
    org_id: Uuid,
    endpoint: &UnlockEndpointResponse,
) -> Result<enclava_cli::keyring::OrgKeyring, String> {
    use enclava_cli::keyring::{self, KeyringError};

    if endpoint.signed_evidence_unavailable {
        return Err(
            "the platform could not load your organization's signed deployments (a platform \
             fault, not a missing deployment); retry shortly"
                .to_string(),
        );
    }
    let trusted_owner = keyring::load_trusted_owner(&org_id)
        .map_err(|error| format!("pinned org owner key is unreadable: {error}"))?
        .ok_or_else(|| {
            format!(
                "org owner key is not trusted on this machine; run `enclava org keyring trust \
                 --org-id {org_id} <owner-pubkey-hex>` with the owner pubkey confirmed out of band"
            )
        })?;
    let relayed = endpoint
        .org_keyring
        .as_ref()
        .ok_or("the platform relayed no organization keyring")?;
    let envelope =
        keyring::verify_relayed_keyring(relayed, &trusted_owner, org_id).map_err(|error| {
            match error {
                // Only a keyring that is well formed and signed by some other
                // key looks like a rotation. Anything else is a malformed relay,
                // and must not prompt anyone to replace a pin.
                KeyringError::Verify(_) | KeyringError::TofuMismatch => format!(
                    "the organization keyring the platform relayed is not signed by the owner key \
                 trusted on this machine; if the owner key was rotated, confirm the new key \
                 out of band and pin it with `enclava org keyring trust --org-id {org_id} \
                 --replace <owner-pubkey-hex>`"
                ),
                KeyringError::OtherOrg => {
                    "the organization keyring the platform relayed belongs to another organization"
                        .to_string()
                }
                _ => "the organization keyring the platform relayed is malformed".to_string(),
            }
        })?;
    // Records the high-water mark, so a platform cannot later replay an
    // older owner-signed keyring that still lists a removed deployer.
    match keyring::store_keyring_envelope(&org_id, &envelope) {
        Ok(_) => Ok(envelope.keyring),
        Err(KeyringError::Rollback { cached, incoming }) => Err(format!(
            "the platform relayed organization keyring v{incoming}, older than v{cached} \
             already seen on this machine"
        )),
        Err(KeyringError::Divergent { version }) => Err(format!(
            "the platform relayed organization keyring v{version} with different content than \
             the v{version} already seen on this machine"
        )),
        Err(KeyringError::BelowFloor { floor, incoming }) => Err(format!(
            "the platform relayed organization keyring v{incoming}, below the minimum version \
             v{floor} trusted on this machine for this organization (recorded by \
             `enclava org keyring trust --min-version {floor}`)"
        )),
        Err(error) => Err(format!(
            "organization keyring state on this machine is unusable: {error}"
        )),
    }
}

/// Verify, before the TEE is contacted, which deployments this organization
/// authorizes for the app today. The platform API only relays them: the
/// keyring is checked against the org owner key pinned on this machine and
/// each descriptor against a deploy-authorized member of that keyring.
pub(crate) fn org_signed_deployments(
    org_id: Uuid,
    app_name: &str,
    endpoint: &UnlockEndpointResponse,
) -> Result<Vec<TrustedDeploymentExpectation>, Box<dyn std::error::Error>> {
    let keyring = relayed_org_keyring(org_id, endpoint).map_err(|reason| {
        format!(
            "the TEE for {app_name} cannot be bound to a deployment your organization signed: \
             {reason}. Nothing was sent to the TEE."
        )
    })?;
    let deployments = enclava_cli::descriptor::verify_signed_deployments(
        &endpoint.signed_deployments,
        &keyring,
        app_name,
    );
    if deployments.is_empty() {
        return Err(format!(
            "the platform returned no deployment for {app_name} signed by a current deployer of \
             your organization ({} offered); nothing was sent to the TEE. Redeploy the app from \
             a machine holding a signing key in the organization keyring.",
            endpoint.signed_deployments.len()
        )
        .into());
    }
    Ok(deployments)
}

/// The deployment, among those verified by [`org_signed_deployments`], that
/// an attested TEE's verified launch identity runs.
///
/// Selection is newest-first: of the deployments whose launch identity binds
/// the TEE, the one with the newest descriptor `created_at` wins (deploy ids
/// are random UUIDs, so the timestamp is the order; the id breaks exact
/// ties). A platform that relays an older org-signed deployment first can
/// no longer make the first match silently win.
///
/// When `high_water` is present (the app's deploy-time record), the chosen
/// deployment must not be older than it: the TEE is then running a deployment
/// this machine superseded, and the password must not go to it. `None` for
/// `high_water` keeps today's behavior for apps without a record.
///
/// The error is the operator-facing refusal: the launch mismatch text
/// (nothing binds), or the high-water refusal naming both the recorded mark
/// and the TEE's actual deployment.
/// cap#488: the local binding state the launch selection needs. The
/// high-water refusal prints the REAL record path (via the deploy-binding
/// path helper) instead of the old placeholder, and an accepted
/// `--accept-deployment` clears the mark through the existing
/// `clear_deploy_high_water` — so the selection needs the CLI paths, the
/// org, and the app name beside the override itself.
pub(crate) struct LaunchBinding<'a> {
    pub(crate) paths: &'a enclava_cli::config::CliPaths,
    pub(crate) org_id: &'a Uuid,
    pub(crate) app_name: &'a str,
    pub(crate) accept_deployment: Option<&'a str>,
}

/// True when the explicit `--accept-deployment` override accepts `chosen`
/// past the high-water refusal: the flag names EXACTLY the TEE's
/// deployment — the selection only ever returns org-signed deployments
/// that bind the TEE, so both checks still ran — and that deployment is
/// older than the recorded mark BY MORE THAN the clock tolerance, the
/// refusal's exact cutoff: the override is for an older deployment only
/// one the tolerance does not already admit. A within-tolerance
/// deployment is accepted without any override, so nothing was
/// overridden and the mark must stay. Shared by the selection (the
/// accept) and the wrapper (the mark clear) so the two cannot drift.
fn accept_override_fires(
    accept_deployment: Option<&str>,
    chosen: &TrustedDeploymentExpectation,
    high_water: Option<&enclava_cli::descriptor::DeployHighWater>,
) -> bool {
    accept_deployment == Some(chosen.deploy_id.as_str())
        && high_water.is_some_and(|mark| {
            // The refusal's strict cutoff, not "older at all": sharing it
            // keeps the clear on the refusal arm (devin on PR #497,
            // tom-h's ruling 2026-12-03).
            chosen.created_at + DEPLOY_HIGH_WATER_CLOCK_TOLERANCE < mark.created_at
        })
}

/// The wrong-id note for the refusal: `--accept-deployment` was given but
/// does not name the TEE's deployment, so nothing was accepted.
fn accept_mismatch_note(
    accept_deployment: Option<&str>,
    chosen: &TrustedDeploymentExpectation,
) -> String {
    match accept_deployment {
        Some(given) if given != chosen.deploy_id => format!(
            " The given --accept-deployment {given} did not match the TEE's deployment \
             {}, so the older deployment was not accepted.",
            chosen.deploy_id
        ),
        _ => String::new(),
    }
}

/// cap#486: `created_at` is `Utc::now()` on whichever machine signed the
/// deploy (`commands/app/signing.rs`), so a newer deployment signed on a
/// slow-clock machine can read as older than the recorded high-water. A
/// deployment older than the mark only by up to this window is accepted;
/// the refusal fires only when the running deployment is older by MORE
/// than the window. Accepting a within-window deployment never moves the
/// mark: this function writes nothing, and `advance_deploy_high_water`
/// is forward-only (deploy_binding.rs).
const DEPLOY_HIGH_WATER_CLOCK_TOLERANCE: chrono::Duration = chrono::Duration::minutes(5);

pub(crate) fn org_signed_launch<'a>(
    identity: Option<&VerifiedSnpLaunchIdentity>,
    deployments: &'a [TrustedDeploymentExpectation],
    high_water: Option<&enclava_cli::descriptor::DeployHighWater>,
    record_path: Option<&std::path::Path>,
    accept_deployment: Option<&str>,
) -> Result<&'a TrustedDeploymentExpectation, String> {
    let binding = deployments.iter().filter(|deployment| {
        enclava_cli::tee_client::launch_identity_binds_deployment(
            identity,
            &deployment.expected_cc_init_data_hash,
            &deployment.expected_firmware_measurement,
        )
    });
    let Some(chosen) =
        binding.max_by(|a, b| (&a.created_at, &a.deploy_id).cmp(&(&b.created_at, &b.deploy_id)))
    else {
        return Err(
            "TEE launch identity does not match any deployment signed by your organization; \
             nothing was sent to the TEE. If a deploy is still rolling out, retry once it settles."
                .to_string(),
        );
    };
    if let Some(high_water) = high_water
        && chosen.created_at + DEPLOY_HIGH_WATER_CLOCK_TOLERANCE < high_water.created_at
    {
        // cap#488: the explicit human override. The signature and binding
        // checks already ran (the selection only returns org-signed,
        // TEE-bound deployments); the flag accepts exactly the TEE's
        // deployment past this refusal. The caller clears the mark.
        if accept_override_fires(accept_deployment, chosen, Some(high_water)) {
            return Ok(chosen);
        }
        return Err(format!(
            "the TEE runs deployment {} (signed {}), older than deployment {} (signed {}) \
             this machine recorded for this app at deploy time by more than the \
             {}-minute clock tolerance (created_at is the signing machine's clock); \
             nothing was sent to the TEE. The record lives at {}. If the older \
             deployment is intended (for example a rollback performed from another \
             machine or the console), re-run this command with --accept-deployment {} \
             to accept it and clear this machine's newest-deployment mark; otherwise \
             re-deploy the app from this machine to advance the record.{}",
            chosen.deploy_id,
            chosen.created_at.to_rfc3339(),
            high_water.deploy_id,
            high_water.created_at.to_rfc3339(),
            DEPLOY_HIGH_WATER_CLOCK_TOLERANCE.num_minutes(),
            // cap#488: the REAL record path when the caller knows it (every
            // command-path caller does); the documented default location
            // only as a last resort for callers with no local record at
            // all, which cannot reach this refusal.
            record_path
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "~/.enclava/state/<org-id>/apps/<app>.json".to_string()),
            chosen.deploy_id,
            accept_mismatch_note(accept_deployment, chosen),
        ));
    }
    Ok(chosen)
}

/// The launch-bound output line for a verified deployment: the chosen
/// deploy id is printed on every unlock/claim, so the operator can see
/// which org-signed deployment received the secret.
pub(crate) fn launch_bound_line(deploy_id: &str) -> String {
    format!("bound to org-signed deployment {deploy_id} (newest verified for this app)")
}

/// Refuse to continue unless the attested TEE runs one of the deployments
/// verified by [`org_signed_deployments`]. Attestation alone proves a genuine
/// SNP guest holds the TLS key; this proves it is this organization's
/// workload, so an ownership secret cannot be sent to a different guest the
/// endpoint was pointed at. Returns the chosen (newest) deployment, and
/// prints its deploy id.
pub(crate) fn require_org_signed_launch<'a>(
    tee: &TeeClient,
    deployments: &'a [TrustedDeploymentExpectation],
    high_water: Option<&enclava_cli::descriptor::DeployHighWater>,
    binding: Option<&LaunchBinding<'_>>,
) -> Result<&'a TrustedDeploymentExpectation, Box<dyn std::error::Error>> {
    // `None` only from the path whose wait carries this command's own
    // signed deployment (its high-water gate is None by construction), so
    // no refusal can fire there and neither the record path nor the
    // override is ever consulted; every command-path caller with a local
    // record passes Some.
    let (record_path, accept_deployment, binding) = match binding {
        Some(binding) => {
            // The REAL record path (the deploy-binding helper that also
            // governs where the record is written and cleared), not the
            // placeholder the old refusal carried (cap#488).
            let path = crate::commands::deploy_binding::binding_path(
                binding.paths,
                binding.org_id,
                binding.app_name,
            )
            .map_err(|reason| {
                format!(
                    "TEE launch binding refused: could not resolve the local deploy record path \
                     for {}: {reason}. Nothing was sent to the TEE.",
                    binding.app_name
                )
            })?;
            (Some(path), binding.accept_deployment, Some(binding))
        }
        None => (None, None, None),
    };
    let chosen = org_signed_launch(
        tee.verified_launch_identity().as_ref(),
        deployments,
        high_water,
        record_path.as_deref(),
        accept_deployment,
    )
    .map_err(|reason| {
        format!("TEE launch binding refused: {reason}. Nothing was sent to the TEE.")
    })?;
    println!("{}", launch_bound_line(&chosen.deploy_id));
    if let (Some(binding), true) = (
        binding,
        accept_override_fires(accept_deployment, chosen, high_water),
    ) {
        // cap#488, tom-h's correction: after an accepted older deployment
        // the mark is CLEARED through the existing clear_deploy_high_water
        // — the same effect a rollback from this machine has — NOT
        // "advanced" to the older value: advance_deploy_high_water never
        // moves backwards, so advancing would make the flag a no-op the
        // user must repeat on every unlock.
        match crate::commands::deploy_binding::clear_deploy_high_water(
            binding.paths,
            binding.org_id,
            binding.app_name,
        ) {
            Ok(_) => println!(
                "Cleared this machine's newest-deployment mark for {} (accepted deployment \
                 {}); the next deploy from this machine records it again.",
                binding.app_name, chosen.deploy_id
            ),
            Err(error) => eprintln!(
                "warning: could not clear this machine's newest-deployment mark for {} ({}); \
                 the next unlock from this machine will refuse the accepted deployment until \
                 the mark is cleared",
                binding.app_name, error
            ),
        }
    }
    Ok(chosen)
}

/// True only for the hosted placeholder answer (`501 not_implemented_hosted`).
/// Every other outcome (implemented surface, auth error, unknown app, invalid
/// transition) belongs to the real flow and must not abort here.
fn is_unimplemented_hosted(err: &ApiError) -> bool {
    matches!(
        err,
        ApiError::Api {
            status: 501,
            code: Some(code),
            ..
        } if code == "not_implemented_hosted"
    )
}

/// Capability preflight before any TEE mutation (the seal at
/// `tee.disable_auto_unlock` must never run before this passes —
/// enclava-paas#189's half-enabled residue is exactly what this guards).
///
/// The probe carries an intentionally invalid mode, so it can never be a
/// valid mutation: every handler lineage parses the mode string before
/// touching the app (the receipt-gated `update_unlock_mode` and the
/// pre-receipt legacy one alike), answering `400` with zero side effects.
/// Only that exact shape passes. The hosted placeholder ignores the body and
/// answers `501 not_implemented_hosted`, which becomes the honest "not
/// implemented" error; every other answer (auth, management-write freeze
/// gates, transport) propagates instead of being swallowed — a preflight that
/// cannot prove the surface is safe must not let the TEE seal proceed.
async fn ensure_unlock_mode_change_supported(
    api: &ApiClient,
    app_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let probe = UpdateUnlockModeRequest {
        mode: "__capability_probe__".to_string(),
        transition_receipt: None,
        transition_attestation: None,
        customer_descriptor_blob: None,
        org_keyring_blob: None,
        signed_policy_artifact: None,
        validate_only: false,
    };
    println!("Checking unlock-mode support for {app_name}...");
    match api.update_unlock_mode(app_name, &probe).await {
        Err(ApiError::Api { status: 400, .. }) => Ok(()),
        Err(err) if is_unimplemented_hosted(&err) => {
            Err("unlock-mode switching is not implemented on this platform \
             (the apps route answers not_implemented_hosted); no TEE changes were made"
                .into())
        }
        Err(err) => Err(err.into()),
        Ok(_) => Err(
            "unlock-mode capability probe got an unexpected success; refusing to touch the TEE"
                .into(),
        ),
    }
}

/// Build an authenticated API client from stored config/credentials.
fn build_api_client() -> Result<(ApiClient, CliPaths), Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let cli_config = config::load_config(&paths)?;
    let creds = config::load_credentials(&paths)?;
    let api = ApiClient::from_config(&cli_config, &creds);
    Ok((api, paths))
}

fn load_or_derive_bootstrap_private_key(
    paths: &CliPaths,
    org_name: &str,
    org_id: Uuid,
    app_name: &str,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let key_path = paths.bootstrap_key_path(org_name, app_name);
    if key_path.exists() {
        let private_key_hex = std::fs::read_to_string(&key_path)?;
        return hex::decode(private_key_hex.trim())
            .map_err(|e| format!("invalid bootstrap key format: {e}"))?
            .try_into()
            .map_err(|_| "bootstrap key must be 32 bytes (64 hex chars)".into());
    }

    let seed = keys::load_recovery_seed(paths)?.ok_or(
        "bootstrap key is missing and no recovery seed is available; run `enclava key restore <backup>`",
    )?;
    let app_seed = keys::derive_app_bootstrap_seed(org_id, app_name, &seed)?;
    config::save_bootstrap_key(paths, org_name, app_name, &hex::encode(app_seed))?;
    Ok(app_seed)
}

pub async fn claim(args: ClaimArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the gates and the record key see below
    // (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(&app_name);
    let capture = mnemonic_capture_from_flags(args.no_store_mnemonic);
    let (api, paths) = build_api_client()?;
    let me = api.get_current_user().await?;

    // Validate the recovery destination before the TEE can commit ownership.
    prepare_recovery_mnemonic_sink(
        &paths,
        &me.active_org.name,
        &app_name,
        capture,
        args.password_file.is_some(),
    )?;

    let org_id = Uuid::parse_str(&me.active_org.id)?;
    // cap#489: an explicit --org must agree with the organization
    // /users/me reports before anything is sent (a disagreement is a
    // refusal naming both orgs, never a silent override).
    reconcile_org_flag(args.org.as_deref(), org_id)?;
    // The org this machine deployed the app under must agree with the org
    // `/users/me` reports before anything reaches the TEE (cap#465 gap 1).
    // The flag (already reconciled) resolves the two-org ambiguity.
    let high_water = crate::commands::deploy_binding::enforce_org_binding(
        &paths,
        &app_key,
        &org_id,
        args.org.is_some(),
    )
    .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
    let endpoint = resolve_tee_endpoint(&api, &app_key).await?;
    let deployments = org_signed_deployments(org_id, &app_key, &endpoint)?;
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await?;
    require_org_signed_launch(
        &tee,
        &deployments,
        high_water.as_ref(),
        Some(&LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: &app_key,
            accept_deployment: args.accept_deployment.as_deref(),
        }),
    )?;

    claim_over_launch_bound_tee(
        &tee,
        &paths,
        &me.active_org.name,
        org_id,
        &app_name,
        args.password_file.as_deref(),
    )
    .await
}

/// Post-binding half of [`claim`]: the challenge / claim / lost-response
/// re-export / persist flow, over a TEE client whose launch identity has
/// already been bound to an org-signed deployment.
///
/// PRECONDITION: the caller ran [`require_org_signed_launch`] on this exact
/// client (org binding -> endpoint -> org-signed deployments ->
/// `attest_receipt_key` -> the launch binding). The only production caller is
/// [`claim`]; tests pin the identity with the debug-only
/// [`TeeClient::with_verified_launch_identity_for_tests`] and call this
/// directly, because the development-JSON attestation path yields no
/// verified launch identity by design.
pub(crate) async fn claim_over_launch_bound_tee(
    tee: &TeeClient,
    paths: &enclava_cli::config::CliPaths,
    org_name: &str,
    org_id: Uuid,
    app_name: &str,
    password_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Claiming ownership of {app_name}...");

    let challenge = tee.bootstrap_challenge().await?;
    println!("Challenge received (expires in {}s)", challenge.ttl_seconds);

    let private_key_bytes =
        load_or_derive_bootstrap_private_key(paths, org_name, org_id, app_name)?;

    let signing_key = SigningKey::from_bytes(&private_key_bytes);
    let verifying_key = signing_key.verifying_key();

    // The TEE challenge is base64url-encoded bytes. Sign the decoded challenge
    // bytes, matching the attestation-proxy verifier.
    let challenge_bytes = URL_SAFE_NO_PAD
        .decode(challenge.nonce.as_bytes())
        .map_err(|e| format!("invalid bootstrap challenge encoding: {e}"))?;
    let signature_bytes = signing_key.sign(&challenge_bytes);

    let bootstrap_pubkey = URL_SAFE_NO_PAD.encode(verifying_key.to_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature_bytes.to_bytes());

    let password = secret_from_file_or_prompt(
        password_file,
        "password",
        "Set unlock password",
        Some(("Confirm password", "Passwords don't match")),
        "--password-file",
    )?;

    let result = match tee
        .bootstrap_claim(&challenge.nonce, &bootstrap_pubkey, &signature, &password)
        .await
    {
        Ok(result) => result,
        Err(_) if tee.claim_state_is_successful().await.unwrap_or(false) => {
            // Ownership committed server-side but the response (which carries the
            // one-time mnemonic) was lost. Never retry the claim, never imply
            // rollback, never print secrets: re-obtain the SAME mnemonic over the
            // attested re-export, and halt with the incomplete-backup error if
            // that cannot complete either.
            let mnemonic = match reexport_recovery_mnemonic(tee, &signing_key, &password).await {
                Ok(mnemonic) => mnemonic,
                Err(reexport_error) => {
                    return Err(ownership_committed_recovery_backup_incomplete(format!(
                        "the claim response was lost after the TEE committed ownership, so the \
                         one-time recovery mnemonic was never received, and the immediate \
                         attested re-export did not complete ({reexport_error})"
                    )));
                }
            };
            eprintln!(
                "The claim response was lost after the TEE committed ownership; the one-time \
                 recovery mnemonic was re-exported over the attested ownership channel."
            );
            store_recovery_mnemonic_after_claim(paths, org_name, app_name, &mnemonic)?;
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };

    println!("Ownership claimed.");

    // Persist the one-time mnemonic to the prepared protected sink. The
    // mnemonic is never written to stdout/stderr; on failure this returns the
    // ownership-committed/incomplete-backup error and halts.
    let mnemonic = match result.mnemonic {
        Some(mnemonic) => mnemonic,
        None => match reexport_recovery_mnemonic(tee, &signing_key, &password).await {
            Ok(mnemonic) => mnemonic,
            Err(reexport_error) => {
                return Err(ownership_committed_recovery_backup_incomplete(format!(
                    "the TEE's claim response contained no recovery mnemonic, and the immediate \
                     attested re-export did not complete ({reexport_error})"
                )));
            }
        },
    };
    store_recovery_mnemonic_after_claim(paths, org_name, app_name, &mnemonic)?;
    Ok(())
}

/// Re-export the one-time recovery mnemonic over the attested ownership
/// channel into the protected local keystore (enclava-labs/cap#404).
///
/// Covers "the claim response was lost before the mnemonic was received":
/// the owner proves claim-time authority again (a fresh challenge signed by
/// the bootstrap key pinned in the workload identity, plus the unlock
/// password) and the TEE re-derives the SAME mnemonic from its owner-seed
/// envelope. The mnemonic is never printed; it is persisted exactly like a
/// claim's, so `enclava key backup` can back it up.
pub async fn export_mnemonic(args: ExportMnemonicArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the gates and the record key see below
    // (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(&app_name);
    let (api, paths) = build_api_client()?;
    let me = api.get_current_user().await?;

    // Same pre-network gate as claims: nothing is re-exported unless the
    // protected keystore can persist it.
    prepare_recovery_mnemonic_sink(
        &paths,
        &me.active_org.name,
        &app_name,
        MnemonicCapture::Store,
        args.password_file.is_some(),
    )?;

    // The same binding prelude as claim: the org this machine deployed the
    // app under must agree with the org `/users/me` reports (cap#465 gap 1),
    // and the attested TEE must run a deployment the organization signed
    // before the unlock password is read or sent. On the development-JSON
    // attestation path this refuses, exactly as it does for claims.
    let org_id = Uuid::parse_str(&me.active_org.id)?;
    // export_mnemonic exposes no --org (cap#489): the ambiguity refusal
    // fires with no flag to resolve it, so the remedy is the stale-record
    // removal — the same recovery path the foreign-org refusal offers.
    let high_water =
        crate::commands::deploy_binding::enforce_org_binding(&paths, &app_key, &org_id, false)
            .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
    let endpoint = resolve_tee_endpoint(&api, &app_key).await?;
    let deployments = org_signed_deployments(org_id, &app_key, &endpoint)?;
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await?;
    require_org_signed_launch(
        &tee,
        &deployments,
        high_water.as_ref(),
        Some(&LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: &app_key,
            // export_mnemonic exposes no --accept-deployment: the re-export
            // of a lost mnemonic never overrides the high-water gate, so an
            // old org-signed deployment still refuses, exactly as a claim
            // without the flag does.
            accept_deployment: None,
        }),
    )?;

    export_mnemonic_over_launch_bound_tee(
        &tee,
        &paths,
        &me.active_org.name,
        org_id,
        &app_name,
        args.password_file.as_deref(),
    )
    .await
}

/// Post-binding half of [`export_mnemonic`]: the re-export and persist flow,
/// over a TEE client whose launch identity has already been bound to an
/// org-signed deployment.
///
/// PRECONDITION: the caller ran [`require_org_signed_launch`] on this exact
/// client (org binding -> endpoint -> org-signed deployments ->
/// `attest_receipt_key` -> the launch binding). The only production caller is
/// [`export_mnemonic`]; tests pin the identity with the debug-only
/// [`TeeClient::with_verified_launch_identity_for_tests`] and call this
/// directly, because the development-JSON attestation path yields no
/// verified launch identity by design.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn export_mnemonic_over_launch_bound_tee(
    tee: &TeeClient,
    paths: &enclava_cli::config::CliPaths,
    org_name: &str,
    org_id: Uuid,
    app_name: &str,
    password_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let private_key_bytes =
        load_or_derive_bootstrap_private_key(paths, org_name, org_id, app_name)?;
    let signing_key = SigningKey::from_bytes(&private_key_bytes);

    let password = secret_from_file_or_prompt(
        password_file,
        "password",
        "Unlock password",
        None,
        "--password-file",
    )?;

    println!(
        "Re-exporting the recovery mnemonic for {app_name} over the attested ownership channel..."
    );
    let mnemonic = reexport_recovery_mnemonic(tee, &signing_key, &password).await?;
    store_recovery_mnemonic_after_claim(paths, org_name, app_name, &mnemonic)?;
    Ok(())
}

/// Operator's choice on whether to persist a freshly-observed recovery mnemonic.
/// `Skip` (`--no-store-mnemonic`) is rejected by
/// [`validate_recovery_mnemonic_sink_mode`] before any claim is sent: the
/// mnemonic is never printed to stdout/stderr, so an unpersisted mnemonic is
/// stranded until `enclava export-mnemonic` re-obtains it from the TEE (which
/// needs the bootstrap key and the unlock password) — claims still always
/// persist it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MnemonicCapture {
    /// Persist to the protected local keystore so `key backup` can back it up.
    Store,
    /// Do not persist. Rejected pre-claim; kept so the flag still parses and
    /// fails with actionable guidance instead of a clap unknown-argument error.
    Skip,
}

/// Map the `--no-store-mnemonic` flag to the capture mode shared by every claim
/// caller (explicit `enclava claim`, `enclava deploy`, `enclava template deploy`).
pub(crate) fn mnemonic_capture_from_flags(no_store_mnemonic: bool) -> MnemonicCapture {
    if no_store_mnemonic {
        MnemonicCapture::Skip
    } else {
        MnemonicCapture::Store
    }
}

/// Stable, greppable error code for: the TEE already committed ownership, but
/// the one-time recovery mnemonic is not safely persisted in the local keystore.
pub(crate) const OWNERSHIP_COMMITTED_RECOVERY_BACKUP_INCOMPLETE: &str =
    "ownership_committed_recovery_backup_incomplete";

/// Bounded retry budget for persisting the same in-memory mnemonic to the
/// prepared private sink after the claim committed ownership.
const MNEMONIC_PERSIST_ATTEMPTS: u32 = 3;

/// Reject unsafe sink modes before any claim is sent. `--no-store-mnemonic` used
/// to display the mnemonic once on stdout/stderr; that display path is gone
/// (transcripts and CI artifacts captured it, evidence E11). An unpersisted
/// mnemonic is only recoverable through `enclava export-mnemonic` (bootstrap
/// key and unlock password, live owner-seed envelope), so claims still refuse
/// to skip persistence before the TEE mints anything.
pub(crate) fn validate_recovery_mnemonic_sink_mode(
    capture: MnemonicCapture,
) -> Result<(), Box<dyn std::error::Error>> {
    if capture == MnemonicCapture::Skip {
        return Err(
            "--no-store-mnemonic is not allowed for ownership claims: the recovery mnemonic is \
             never printed to stdout/stderr, so an unpersisted mnemonic would be stranded \
             until `enclava export-mnemonic` re-obtains it (bootstrap key + unlock password). \
             Omit the flag - the mnemonic is stored in the protected local keystore, and \
             `enclava key backup` performs the deliberate encrypted export."
                .into(),
        );
    }
    Ok(())
}

/// Reject missing password input before creating server-side deployment state.
pub(crate) fn ensure_claim_session_now(
    password_from_file: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    ensure_claim_session_for(
        super::interactive::stdin_interactive(),
        super::interactive::stderr_interactive(),
        password_from_file,
    )
}

fn ensure_claim_session_for(
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
    password_from_file: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if password_from_file || (stdin_is_terminal && stderr_is_terminal) {
        return Ok(());
    }
    Err(
        "ownership claim password input requires terminal stdin and stderr; \
         for noninteractive runs pass --password-file <PATH> to `enclava claim`, \
         or --storage-password-file <PATH> to `enclava deploy` / `enclava template deploy`."
            .into(),
    )
}

/// Prove the protected recovery destination is writable before requesting a claim.
pub(crate) fn prepare_recovery_mnemonic_sink(
    paths: &CliPaths,
    org: &str,
    app: &str,
    capture: MnemonicCapture,
    password_from_file: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    prepare_recovery_mnemonic_sink_for_session(
        paths,
        org,
        app,
        capture,
        super::interactive::stdin_interactive(),
        super::interactive::stderr_interactive(),
        password_from_file,
    )
}

/// Testable core of [`prepare_recovery_mnemonic_sink`] with the session
/// terminals and password source supplied by the caller.
pub(crate) fn prepare_recovery_mnemonic_sink_for_session(
    paths: &CliPaths,
    org: &str,
    app: &str,
    capture: MnemonicCapture,
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
    password_from_file: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_recovery_mnemonic_sink_mode(capture)?;
    ensure_claim_session_for(stdin_is_terminal, stderr_is_terminal, password_from_file)?;
    keys::prepare_app_mnemonic_sink(paths, org, app)
        .map_err(|e| format!("recovery mnemonic sink is not ready for the claim: {e}").into())
}

/// Persist the one-time recovery mnemonic to the prepared protected sink after
/// the TEE has committed ownership. The same in-memory result is retried a
/// bounded number of times; on failure the error carries
/// [`OWNERSHIP_COMMITTED_RECOVERY_BACKUP_INCOMPLETE`], never the mnemonic
/// itself, and callers must propagate it so dependent actions halt (ownership
/// is committed and is NOT rolled back).
pub(crate) fn store_recovery_mnemonic_after_claim(
    paths: &CliPaths,
    org: &str,
    app: &str,
    mnemonic: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut last_error = String::new();
    for attempt in 1..=MNEMONIC_PERSIST_ATTEMPTS {
        match keys::store_app_mnemonic(paths, org, app, mnemonic) {
            Ok(()) => {
                eprintln!(
                    "Recovery mnemonic stored in the protected local keystore ({}). Run `enclava key backup` and keep that file off this machine - the local copy is lost if this machine is lost.",
                    keys::app_mnemonic_path(paths, org, app).display()
                );
                return Ok(());
            }
            Err(err) => {
                last_error = err.to_string();
                if attempt < MNEMONIC_PERSIST_ATTEMPTS {
                    eprintln!(
                        "Storing the recovery mnemonic failed (attempt {attempt}/{MNEMONIC_PERSIST_ATTEMPTS}); retrying."
                    );
                    std::thread::sleep(Duration::from_millis(200 * u64::from(attempt)));
                }
            }
        }
    }
    Err(ownership_committed_recovery_backup_incomplete(format!(
        "persisting the one-time recovery mnemonic to the protected keystore failed \
         after {MNEMONIC_PERSIST_ATTEMPTS} attempts: {last_error}"
    )))
}

/// Re-obtain the one-time recovery mnemonic over the attested ownership
/// channel (enclava-labs/cap#404) after the claim response was lost or came
/// back without it.
///
/// The proof repeats the claim's authority level exactly: a fresh single-use
/// bootstrap challenge signed by the pinned bootstrap key, plus the unlock
/// password that unwraps the TEE's owner-seed envelope. The TEE re-derives
/// the SAME mnemonic (never a fresh seed) and returns it over the
/// SPKI-pinned channel; the caller persists it with
/// [`store_recovery_mnemonic_after_claim`]. On any failure the caller's
/// incomplete-backup halt remains the fallback -- and `enclava export-mnemonic`
/// can retry the same path later.
pub(crate) async fn reexport_recovery_mnemonic(
    tee: &TeeClient,
    signing_key: &SigningKey,
    password: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let challenge = tee.bootstrap_mnemonic_challenge().await?;
    // The TEE challenge is base64url-encoded bytes. Sign the decoded challenge
    // bytes, matching the attestation-proxy verifier.
    let challenge_bytes = URL_SAFE_NO_PAD
        .decode(challenge.nonce.as_bytes())
        .map_err(|e| format!("invalid bootstrap challenge encoding: {e}"))?;
    let signature_bytes = signing_key.sign(&challenge_bytes);
    let bootstrap_pubkey = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature_bytes.to_bytes());
    let result = tee
        .bootstrap_mnemonic_export(&challenge.nonce, &bootstrap_pubkey, &signature, password)
        .await?;
    result
        .mnemonic
        .ok_or_else(|| "the TEE's mnemonic export response contained no recovery mnemonic".into())
}

/// Build the post-commit incomplete-backup error. `detail` must describe the
/// failure without embedding the mnemonic or any other secret.
pub(crate) fn ownership_committed_recovery_backup_incomplete(
    detail: String,
) -> Box<dyn std::error::Error> {
    format!(
        "{OWNERSHIP_COMMITTED_RECOVERY_BACKUP_INCOMPLETE}: the TEE accepted ownership and it is \
         NOT rolled back, but {detail}. The mnemonic is never printed; `enclava export-mnemonic` \
         re-obtains it from the TEE over the attested ownership channel (proof: the bootstrap \
         key and the unlock password). Until it is re-exported and stored, keep the unlock \
         password safe - without the mnemonic, lost-password recovery for this app's encrypted \
         storage is impossible. Dependent actions were halted."
    )
    .into()
}

/// Attest the app's TEE over an SPKI-pinned channel and require it to run a
/// deployment this organization signed. The returned client is the only one
/// an unlock password may be sent over.
///
/// The org `/users/me` reported for this command must agree with the org
/// this machine deployed the app under (cap#465 gap 1): a platform that
/// answers a different active org is refused before the endpoint is even
/// read, naming both orgs. Apps without a local record keep today's
/// behavior.
/// cap#489: reconcile an explicit `--org <org-id>` with the organization
/// `/users/me` reports. The flag never overrides the reported org — it is a
/// confirmation, so a disagreement refuses before any secret is read or
/// sent, naming both organizations.
pub(crate) fn reconcile_org_flag(flag: Option<&str>, org_id: Uuid) -> Result<(), String> {
    let Some(flag) = flag else {
        return Ok(());
    };
    let flagged = flag
        .parse::<Uuid>()
        .map_err(|_| format!("--org expects an organization id (a UUID); got {flag}"))?;
    if flagged != org_id {
        return Err(format!(
            "the --org flag names organization {flagged}, but the platform reports the active \
             organization is {org_id}; nothing was sent to the TEE."
        ));
    }
    Ok(())
}

pub(crate) async fn attest_org_bound_tee(
    api: &ApiClient,
    org_id: Uuid,
    app_name: &str,
    accept_deployment: Option<&str>,
    org_selected: bool,
) -> Result<TeeClient, Box<dyn std::error::Error>> {
    let paths = enclava_cli::config::CliPaths::resolve()?;
    let high_water = crate::commands::deploy_binding::enforce_org_binding(
        &paths,
        app_name,
        &org_id,
        org_selected,
    )
    .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
    let endpoint = resolve_tee_endpoint(api, app_name).await?;
    let binding = LaunchBinding {
        paths: &paths,
        org_id: &org_id,
        app_name,
        accept_deployment,
    };
    attest_endpoint_org_bound_tee(
        org_id,
        app_name,
        &endpoint,
        high_water.as_ref(),
        Some(&binding),
    )
    .await
}

/// [`attest_org_bound_tee`] for an endpoint answer already in hand: the
/// partner flow attests against a deployment answer it read from disk, so it
/// carries no local high-water record and no override (binding `None`).
pub(crate) async fn attest_endpoint_org_bound_tee(
    org_id: Uuid,
    app_name: &str,
    endpoint: &UnlockEndpointResponse,
    high_water: Option<&enclava_cli::descriptor::DeployHighWater>,
    binding: Option<&LaunchBinding<'_>>,
) -> Result<TeeClient, Box<dyn std::error::Error>> {
    let deployments = org_signed_deployments(org_id, app_name, endpoint)?;
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await?;
    require_org_signed_launch(&tee, &deployments, high_water, binding)?;
    Ok(tee)
}

pub async fn unlock(args: UnlockArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the gates and the record key see below
    // (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(&app_name);
    let (api, _paths) = build_api_client()?;
    let org_id = super::app::resolve_current_user_org(&api).await?.org_id;
    // cap#489: the explicit --org must agree with /users/me before any
    // password is read or sent; the flag also resolves the two-org
    // ambiguity inside the org binding gate.
    reconcile_org_flag(args.org.as_deref(), org_id)?;
    let tee = attest_org_bound_tee(
        &api,
        org_id,
        &app_key,
        args.accept_deployment.as_deref(),
        args.org.is_some(),
    )
    .await?;

    let password = secret_from_file_or_prompt(
        args.password_file.as_deref(),
        "password",
        "Unlock password",
        None,
        "--password-file",
    )?;

    println!("Unlocking {app_name}...");
    tee.unlock(&password).await?;
    wait_for_unlock_completion(&tee).await?;
    println!("Storage unlocked. App is starting.");
    Ok(())
}

pub(crate) async fn wait_for_unlock_completion(
    tee: &TeeClient,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let status = tee.status_json().await?;
        let state = status
            .get("state")
            .or_else(|| status.get("unlock_state"))
            .and_then(|value| value.as_str())
            .unwrap_or("unknown");
        match state {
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
            return Err("timed out waiting for unlock completion".into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub async fn recover(args: RecoverArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the gates and the record key see below
    // (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(&app_name);
    let (api, paths) = build_api_client()?;
    let me = api.get_current_user().await?;
    let org_id = Uuid::parse_str(&me.active_org.id)?;
    // cap#489: an explicit --org must agree with /users/me first.
    reconcile_org_flag(args.org.as_deref(), org_id)?;
    // Same binding check as claim: the secret goes to the TEE only under
    // the org this machine deployed the app under (cap#465 gap 1).
    let high_water = crate::commands::deploy_binding::enforce_org_binding(
        &paths,
        &app_key,
        &org_id,
        args.org.is_some(),
    )
    .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
    let endpoint = resolve_tee_endpoint(&api, &app_key).await?;
    let deployments = org_signed_deployments(org_id, &app_key, &endpoint)?;
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await?;
    require_org_signed_launch(
        &tee,
        &deployments,
        high_water.as_ref(),
        Some(&LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: &app_key,
            accept_deployment: args.accept_deployment.as_deref(),
        }),
    )?;

    let is_tty = super::interactive::stdin_interactive();

    // An explicit file must take priority even when local state is unreadable.
    let mnemonic = match load_recovery_mnemonic(
        &paths,
        &me.active_org.name,
        &app_name,
        args.mnemonic_file.as_deref(),
    )? {
        Some(stored_or_file) if is_tty && args.mnemonic_file.is_none() => {
            let use_stored = Confirm::new()
                .with_prompt(format!("Use the stored recovery mnemonic for {app_name}?"))
                .default(true)
                .interact()?;
            if use_stored {
                stored_or_file
            } else {
                prompt_recovery_mnemonic()?
            }
        }
        Some(stored_or_file) => stored_or_file,
        None if is_tty => prompt_recovery_mnemonic()?,
        None => {
            return Err(format!(
                "no stored recovery mnemonic for {app_name}; pass --mnemonic-file, run `enclava key restore <backup>` first, or run this command in an interactive shell"
            )
            .into());
        }
    };

    let new_password = secret_from_file_or_prompt(
        args.new_password_file.as_deref(),
        "new password",
        "New unlock password",
        Some(("Confirm password", "Passwords don't match")),
        "--new-password-file",
    )?;

    println!("Recovering {app_name}...");
    if let Err(err) = tee.recover(&mnemonic, &new_password).await {
        if let Some(guidance) = recovery_restart_guidance(&err) {
            return Err(format!("{guidance} ({err})").into());
        }
        return Err(err.into());
    }

    if let Err(err) =
        persist_verified_recovery_mnemonic(&paths, &me.active_org.name, &app_name, &mnemonic)
    {
        eprintln!(
            "WARNING: recovery succeeded, but the verified mnemonic could not be stored locally: {err}"
        );
    } else {
        eprintln!(
            "Verified recovery mnemonic stored locally. Run `enclava key backup` and keep that file off this machine."
        );
    }
    println!("Recovery complete. Use the new password to unlock.");
    Ok(())
}

fn load_recovery_mnemonic(
    paths: &CliPaths,
    org: &str,
    app: &str,
    mnemonic_file: Option<&Path>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = mnemonic_file {
        return Ok(Some(read_mnemonic_file(path)?));
    }
    Ok(keys::load_app_mnemonic(paths, org, app)?)
}

fn persist_verified_recovery_mnemonic(
    paths: &CliPaths,
    org: &str,
    app: &str,
    mnemonic: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    keys::store_app_mnemonic(paths, org, app, mnemonic)
        .map_err(|err| format!("failed to store recovery mnemonic: {err}").into())
}

/// Read a BIP39 mnemonic from a file, trimming surrounding whitespace.
fn read_mnemonic_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("mnemonic file {} is empty", path.display()).into());
    }
    Ok(trimmed)
}

/// Read the new unlock password from a file, trimming a single trailing newline. Mirrors
fn recovery_restart_guidance(err: &TeeError) -> Option<&'static str> {
    if matches!(
        err,
        TeeError::Tee {
            status: 409,
            message,
        } if message.contains("recover_verification_unavailable")
            || message.contains("recovery_requires_locked_init_verifier")
    ) {
        return Some(
            "recovery requires the app to be locked so its storage can verify the mnemonic; restart the app, wait for the locked state, then run `enclava recover` again",
        );
    }
    if matches!(err, TeeError::Tee { message, .. } if message.contains("restart_required")) {
        return Some(
            "the mnemonic was verified, but the new password could not be saved; restart the app, wait for the locked state, then run `enclava recover` again",
        );
    }
    None
}

/// Resolve a secret from a file, or from a terminal prompt: a provided file
/// replaces the prompt and any confirmation prompt with it (the caller
/// confirms by providing the file). Prompting requires a terminal on BOTH
/// stdin and stderr — dialoguer renders password prompts on stderr and
/// errors on a non-terminal stderr — so having neither a file nor both
/// terminals is a hard error that names the flag, mirroring how
/// `deploy --storage-password-file` behaves for non-interactive sessions.
pub(crate) fn secret_from_file_or_prompt(
    file: Option<&Path>,
    kind: &str,
    prompt: &str,
    confirmation: Option<(&str, &str)>,
    flag: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    secret_from_file_or_prompt_for_session(
        file,
        kind,
        prompt,
        confirmation,
        flag,
        super::interactive::stdin_interactive(),
        super::interactive::stderr_interactive(),
    )
}

/// Testable core of [`secret_from_file_or_prompt`] with the session
/// terminals supplied by the caller.
pub(crate) fn secret_from_file_or_prompt_for_session(
    file: Option<&Path>,
    kind: &str,
    prompt: &str,
    confirmation: Option<(&str, &str)>,
    flag: &str,
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(path) = file {
        return Ok(keys::read_secret_file(path, kind)?);
    }
    if !(stdin_is_terminal && stderr_is_terminal) {
        return Err(format!(
            "an interactive terminal or {flag} <PATH> is required to provide the {kind} non-interactively"
        )
        .into());
    }
    let mut password = Password::new().with_prompt(prompt);
    if let Some((confirmation_prompt, mismatch)) = confirmation {
        password = password.with_confirmation(confirmation_prompt, mismatch);
    }
    Ok(password.interact()?)
}

fn prompt_recovery_mnemonic() -> Result<String, Box<dyn std::error::Error>> {
    Ok(Input::new()
        .with_prompt("Recovery mnemonic (BIP39)")
        .interact_text()?)
}

pub async fn change_password(args: ChangePasswordArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_name = resolve_app_name(&args.app)?;
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the gates and the record key see below
    // (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(&app_name);
    let (api, paths) = build_api_client()?;
    let org_id = super::app::resolve_current_user_org(&api).await?.org_id;
    // cap#489: an explicit --org must agree with /users/me first.
    reconcile_org_flag(args.org.as_deref(), org_id)?;
    // Same binding check as unlock/claim (cap#465 gap 1): the current
    // password must not be sent under a different org's trust state.
    let high_water = crate::commands::deploy_binding::enforce_org_binding(
        &paths,
        &app_key,
        &org_id,
        args.org.is_some(),
    )
    .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
    let endpoint = resolve_tee_endpoint(&api, &app_key).await?;
    let deployments = org_signed_deployments(org_id, &app_key, &endpoint)?;
    let tee = TeeClient::new_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await?;
    require_org_signed_launch(
        &tee,
        &deployments,
        high_water.as_ref(),
        Some(&LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: &app_key,
            accept_deployment: args.accept_deployment.as_deref(),
        }),
    )?;

    let current = secret_from_file_or_prompt(
        args.current_password_file.as_deref(),
        "current password",
        "Current password",
        None,
        "--current-password-file",
    )?;

    let new_password = secret_from_file_or_prompt(
        args.new_password_file.as_deref(),
        "new password",
        "New password",
        Some(("Confirm new password", "Passwords don't match")),
        "--new-password-file",
    )?;

    println!("Changing password for {app_name}...");
    tee.change_password(&current, &new_password).await?;
    println!("Password changed.");
    Ok(())
}

const LOCKED_GENERATION_SOURCE: &str = "apply_job_generation";

#[derive(Debug)]
struct SignedDisableShape {
    app_config: AppConfig,
    workload_security_profile: WorkloadSecurityProfile,
    container_name: String,
    image_ref: String,
    generation: UnlockLockedGeneration,
    log_encryption: Option<enclava_engine::types::LogEncryptionConfig>,
}

/// A local project file is not the signed shape. A name mismatch or an
/// unreadable file refuses; a missing file is the hosted path.
fn guard_local_project_file(
    app_name: &str,
    local: Result<AppConfig, AppConfigError>,
) -> Result<(), String> {
    match local {
        Ok(config) if config.app.name != app_name => Err(format!(
            "enclava.toml app name '{}' does not match {app_name}; refusing to sign that \
             project file. Run from a directory without an enclava.toml",
            config.app.name
        )),
        Ok(_) => Ok(()),
        Err(AppConfigError::ReadFile { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(())
        }
        Err(err) => Err(err.to_string()),
    }
}

fn image_ref_pinned_to(image_ref: &str, digest: &str) -> bool {
    let Some(repository) = image_ref.strip_suffix(&format!("@{digest}")) else {
        return false;
    };
    !repository.is_empty()
        && !repository.ends_with('@')
        && enclava_common::validate::validate_image_digest(digest).is_ok()
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|item| !item.trim().is_empty())
}

/// Accept only the generation the unlock handler locks.
///
/// A missing field is the old server, or a proxy that did not forward it.
/// `GET /apps/{name}/deployments` is not consulted: for a hosted app that
/// list is not this generation.
fn require_signable_generation(
    status: &UnlockStatusResponse,
    image: &str,
) -> Result<SignedDisableShape, String> {
    let Some(generation) = status.locked_generation.clone() else {
        return Err(
            "unlock status did not include locked_generation (source apply_job_generation). \
             A hosted deployment list is not the generation the unlock handler locks, so \
             auto-unlock disable will not remove the guest wrap"
                .into(),
        );
    };
    if generation.source != LOCKED_GENERATION_SOURCE {
        return Err(format!(
            "unlock status locked_generation.source is {:?}, not {LOCKED_GENERATION_SOURCE}; \
             refusing to treat another deployment list as the locked generation",
            generation.source
        ));
    }
    if !generation.acceptable {
        let reason = generation
            .refusal
            .as_deref()
            .unwrap_or("generation is not acceptable");
        return Err(format!(
            "the CAP apply generation the unlock handler locks is not signable ({reason}); \
             the guest wrap was not removed"
        ));
    }
    let image_ref = generation.image_ref.clone().ok_or_else(|| {
        "locked generation omitted image_ref; refusing to sign a different reference".to_string()
    })?;
    let digest = generation.image_digest.clone().ok_or_else(|| {
        "locked generation omitted image_digest; refusing to remove the guest wrap".to_string()
    })?;
    let requested = enclava_common::image::ImageRef::parse(image).map_err(|err| {
        format!(
            "auto-unlock disable requires a digest-pinned --image (<registry>/<repo>@sha256:<hex>); {err}"
        )
    })?;
    if !requested.has_digest() {
        return Err(
            "auto-unlock disable requires a digest-pinned --image; a tag is not checked against \
             the locked generation before the guest mutation"
                .into(),
        );
    }
    if requested.digest() != digest {
        return Err(format!(
            "--image digest {} does not match locked generation digest {digest}; refusing to \
             remove the guest wrap for an image the control plane will reject",
            requested.digest()
        ));
    }
    if !image_ref_pinned_to(&image_ref, &digest) {
        return Err(
            "locked generation image_ref is not digest-pinned to image_digest; refusing to sign \
             a substituted reference"
                .into(),
        );
    }
    let port = generation
        .port
        .filter(|port| *port > 0)
        .ok_or_else(|| "locked generation omitted port; refusing to assume 8080".to_string())?;
    let command = generation
        .command
        .clone()
        .filter(|argv| !argv.is_empty() && argv.iter().all(|arg| !arg.is_empty()))
        .ok_or_else(|| "locked generation omitted command".to_string())?;
    let Some(paths) = generation.storage_paths.clone() else {
        return Err("locked generation omitted storage paths".into());
    };
    if paths.iter().any(|path| path.is_empty()) {
        return Err("locked generation storage paths contain an empty path".into());
    }
    // Match the server: /state is the platform mount, and an empty remainder
    // is a valid no-extra-mount workload.
    let storage_paths: Vec<String> = paths.into_iter().filter(|path| path != "/state").collect();
    let resources = generation
        .resources
        .clone()
        .ok_or_else(|| "locked generation omitted resources".to_string())?;
    for (name, value) in [
        ("cpu", &resources.cpu),
        ("memory", &resources.memory),
        ("storage", &resources.storage),
        ("tls_storage", &resources.tls_storage),
    ] {
        if value.is_empty() {
            return Err(format!("locked generation resources.{name} is empty"));
        }
    }
    let profile_raw = generation
        .workload_security_profile
        .clone()
        .ok_or_else(|| "locked generation omitted workload_security_profile".to_string())?;
    let workload_security_profile = profile_raw.parse().map_err(|err: String| {
        format!("locked generation workload_security_profile is unsupported: {err}")
    })?;
    let container_name = non_empty(generation.container_name.clone())
        .ok_or_else(|| "locked generation omitted container_name".to_string())?;
    if generation.deployment_id.as_deref().unwrap_or("").is_empty() {
        return Err("locked generation omitted deployment_id".into());
    }
    let app_identity = generation.app.clone().ok_or_else(|| {
        "locked generation omitted the CAP app identity; refusing to sign a hosted projection"
            .to_string()
    })?;
    if app_identity.id.trim().is_empty()
        || app_identity.name.trim().is_empty()
        || app_identity.namespace.trim().is_empty()
        || app_identity.service_account.trim().is_empty()
        || app_identity.domain.trim().is_empty()
        || app_identity.tee_domain.trim().is_empty()
        || app_identity.tenant_instance_identity_hash.trim().is_empty()
        || app_identity.bootstrap_owner_pubkey_hash.trim().is_empty()
        || app_identity.signer_identity_subject.trim().is_empty()
        || app_identity.signer_identity_issuer.trim().is_empty()
    {
        return Err(
            "locked generation CAP app identity is incomplete; refusing to sign a hosted projection"
                .into(),
        );
    }
    let log_encryption = generation.log_encryption.clone().ok_or_else(|| {
        "locked generation omitted log_encryption; refusing to sign a pre-claim descriptor that \
         would drop a stored log recipient"
            .to_string()
    })?;
    Ok(SignedDisableShape {
        app_config: AppConfig {
            app: AppSection {
                name: String::new(),
                port,
                command,
            },
            storage: StorageSection {
                paths: storage_paths,
                size: resources.storage,
                tls_size: resources.tls_storage,
            },
            unlock: UnlockSection {
                mode: "password".to_string(),
            },
            services: HashMap::new(),
            resources: ResourcesSection {
                cpu: resources.cpu,
                memory: resources.memory,
            },
            health: None,
            // The locked generation carries no egress section on this wire;
            // none is signed (the same empty default template deploys use).
            egress: Default::default(),
            unknown: HashMap::new(),
        },
        workload_security_profile,
        container_name,
        image_ref,
        generation,
        log_encryption,
    })
}

/// Replace a hosted app projection with the CAP identity the unlock handler
/// compares. The projection is not signed.
fn apply_locked_app_identity(
    app: &mut enclava_cli::api_types::AppResponse,
    generation: &UnlockLockedGeneration,
    unlock_mode: &str,
) -> Result<(), String> {
    let identity = generation.app.as_ref().ok_or_else(|| {
        "locked generation omitted the CAP app identity; refusing to sign a hosted projection"
            .to_string()
    })?;
    app.id = identity.id.clone();
    app.name = identity.name.clone();
    app.namespace = identity.namespace.clone();
    app.service_account = Some(identity.service_account.clone());
    app.domain = identity.domain.clone();
    app.tee_domain = Some(identity.tee_domain.clone());
    app.app_domain = Some(identity.domain.clone());
    app.custom_domain = identity.custom_domain.clone();
    app.tenant_instance_identity_hash = Some(identity.tenant_instance_identity_hash.clone());
    app.bootstrap_owner_pubkey_hash = Some(identity.bootstrap_owner_pubkey_hash.clone());
    app.signer_identity_subject = Some(identity.signer_identity_subject.clone());
    app.signer_identity_issuer = Some(identity.signer_identity_issuer.clone());
    app.unlock_mode = unlock_mode.to_string();
    Ok(())
}

/// Preview must confirm CAP still has the app in auto mode. The status
/// field is not part of locked_generation, so a proxy can rewrite it and
/// the receipt from_mode would not match the stored mode after the wrap
/// is gone.
fn require_auto_preview(preview: &UpdateUnlockModeResponse, app_name: &str) -> Result<(), String> {
    if preview.status != "validated" || preview.app_name != app_name {
        return Err(format!(
            "CAP did not accept the signed unlock descriptor (status {}); the guest wrap was not removed",
            preview.status
        ));
    }
    if preview.unlock_mode != "auto" {
        return Err(format!(
            "CAP unlock mode is {:?}, not auto; the guest wrap was not removed",
            preview.unlock_mode
        ));
    }
    Ok(())
}

/// The password prompt and descriptor signing are not a safe window. The
/// generation read immediately before `tee.disable_auto_unlock` must still
/// be the one that was signed.
fn require_same_locked_generation(
    signed: &UnlockLockedGeneration,
    latest: &UnlockStatusResponse,
) -> Result<(), String> {
    match latest.locked_generation.as_ref() {
        Some(current) if current == signed => Ok(()),
        Some(_) => Err(
            "the locked CAP apply generation changed before the guest wrap could be removed; \
             refusing"
                .into(),
        ),
        None => Err(
            "unlock status dropped locked_generation before the guest wrap could be removed; \
             refusing"
                .into(),
        ),
    }
}

pub async fn auto_unlock(cmd: AutoUnlockCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        AutoUnlockCommand::Enable { .. } => Err(
            "auto_unlock_disabled: auto-unlock enable is no longer available; \
             apps use password unlock, and `enclava auto-unlock disable` converts \
             a legacy auto-unlock app"
                .into(),
        ),
        AutoUnlockCommand::Disable {
            app,
            image,
            password_file,
            accept_deployment,
        } => {
            let app_name = resolve_app_name(&app)?;
            // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
            // resolved key is the only name the gates and the record key see below
            // (messages keep the user's input).
            let app_key = crate::commands::deploy_binding::ownership_app_key(&app_name);
            let (api, paths) = build_api_client()?;
            ensure_unlock_mode_change_supported(&api, &app_name).await?;
            // Probe first. A missing project file is the hosted path; a
            // mismatched or unreadable one still refuses, and is never signed.
            guard_local_project_file(&app_name, AppConfig::find_and_load())?;
            if let Ok(config) = AppConfig::find_and_load()
                && config.app.name == app_name
            {
                eprintln!(
                    "Found enclava.toml for {app_name}; it is not signed. The stored CAP \
                     generation is the workload that will be signed."
                );
            }
            let cli_config = config::load_config(&paths)?;
            let creds = config::load_credentials(&paths)?;
            let mut app_meta = api.get_app(&app_name).await?;
            let status = api.get_unlock_status(&app_name).await?;
            let signed = require_signable_generation(&status, &image)?;
            let identity_name = signed
                .generation
                .app
                .as_ref()
                .map(|identity| identity.name.clone())
                .unwrap_or_default();
            // cap#466 D2: the resolved key (trim + ASCII lowercase) is the name
            // the gates compare; the message keeps the user's input.
            if identity_name != app_key {
                return Err(format!(
                    "locked generation app name '{identity_name}' does not match {app_name}; \
                     refusing to sign a different app"
                )
                .into());
            }
            apply_locked_app_identity(&mut app_meta, &signed.generation, &status.unlock_mode)?;
            let mut app_config = signed.app_config;
            app_config.app.name = identity_name;
            eprintln!(
                "Signing password-mode redeploy for {app_name}: image={}, container={}, \
                 port={}, command={:?}, storage_paths={:?}, profile={}, cpu={}, memory={}, \
                 storage={}, tls_storage={}",
                signed.image_ref,
                signed.container_name,
                app_config.app.port,
                app_config.app.command,
                app_config.storage.paths,
                signed.workload_security_profile.as_str(),
                app_config.resources.cpu,
                app_config.resources.memory,
                app_config.storage.size,
                app_config.storage.tls_size,
            );
            // Resolve the local password source before any remote mutation:
            // blob signing bootstraps the org keyring/signing authority, and a
            // missing or unreadable --password-file must not leave that
            // half-done for a command that never ran.
            let password = secret_from_file_or_prompt(
                password_file.as_deref(),
                "password",
                "Unlock password (to remove auto-unlock wrapping)",
                None,
                "--password-file",
            )?;
            println!("Signing password-mode redeploy descriptor for {app_name}...");
            let signed_blobs =
                super::app::build_signed_deploy_blobs(super::app::SignedDeployBlobParams {
                    api: &api,
                    paths: &paths,
                    cli_config: &cli_config,
                    creds: &creds,
                    app: &app_meta,
                    app_config: &app_config,
                    image: &signed.image_ref,
                    target_unlock_mode: Some("password"),
                    workload_security_profile: signed.workload_security_profile,
                    container_name: signed.container_name.as_str(),
                    log_encryption: signed.log_encryption.clone(),
                    pin_log_encryption: true,
                })
                .await?;
            let org_id = super::app::resolve_current_user_org(&api).await?.org_id;
            // Same binding check as unlock (cap#465 gap 1): the password
            // sealed by this transition stays under the deploy-time org.
            // auto_unlock disable exposes no --org (cap#489), like its
            // --accept-deployment: the ambiguity refusal's remedy is the
            // stale-record removal.
            let high_water = crate::commands::deploy_binding::enforce_org_binding(
                &paths, &app_key, &org_id, false,
            )
            .map_err(|reason| format!("{reason}. Nothing was sent to the TEE."))?;
            let endpoint = resolve_tee_endpoint(&api, &app_key).await?;
            let deployments = org_signed_deployments(org_id, &app_key, &endpoint)?;
            let tee = TeeClient::new_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
            let (mut transition_attestation, tee) = tee.attest_receipt_key().await?;
            require_org_signed_launch(
                &tee,
                &deployments,
                high_water.as_ref(),
                Some(&LaunchBinding {
                    paths: &paths,
                    org_id: &org_id,
                    app_name: &app_key,
                    accept_deployment: accept_deployment.as_deref(),
                }),
            )?;
            // CRL collateral is transition-specific: fetch it here, not in
            // the shared attestation path, so ordinary TEE operations keep
            // working through a KDS outage.
            tee.complete_transition_quote_crl(&mut transition_attestation)
                .await?;
            // Re-read after the password prompt and signing. The CAP preview below
            // is what must pass before the guest wrap is removed.
            let latest = api.get_unlock_status(&app_name).await?;
            require_same_locked_generation(&signed.generation, &latest)?;

            // CAP must accept the signed descriptor before the wrap is removed.
            // A proxy that rewrote both status reads fails here, with the guest
            // wrap still in place.
            let preview = api
                .update_unlock_mode(
                    &app_name,
                    &UpdateUnlockModeRequest {
                        mode: "password".to_string(),
                        transition_receipt: None,
                        transition_attestation: None,
                        customer_descriptor_blob: Some(
                            signed_blobs.customer_descriptor_blob.clone(),
                        ),
                        org_keyring_blob: Some(signed_blobs.org_keyring_blob.clone()),
                        signed_policy_artifact: Some(signed_blobs.signed_policy_artifact.clone()),
                        validate_only: true,
                    },
                )
                .await?;
            if let Err(reason) = require_auto_preview(&preview, &app_key) {
                return Err(reason.into());
            }
            // The receipt from_mode must be the mode CAP just confirmed, not
            // the earlier status read. A proxy can rewrite that field without
            // touching locked_generation or this PUT response.
            app_meta.unlock_mode = preview.unlock_mode;

            println!("Disabling auto-unlock for {app_name}...");
            tee.disable_auto_unlock(&password).await?;
            println!("KBS-gated seed wrap removed inside the TEE.");

            let transition_receipt = tee
                .sign_unlock_mode_transition(
                    &app_meta.id,
                    &app_meta.unlock_mode,
                    "password",
                    &transition_attestation,
                )
                .await?;
            let transition = api
                .update_unlock_mode(
                    &app_name,
                    &UpdateUnlockModeRequest {
                        mode: "password".to_string(),
                        transition_receipt: Some(transition_receipt),
                        transition_attestation: Some(transition_attestation),
                        customer_descriptor_blob: Some(signed_blobs.customer_descriptor_blob),
                        org_keyring_blob: Some(signed_blobs.org_keyring_blob),
                        signed_policy_artifact: Some(signed_blobs.signed_policy_artifact),
                        validate_only: false,
                    },
                )
                .await?;
            match transition.deployment_id {
                Some(id) => println!(
                    "CAP unlock mode updated to {}. Redeploy started: {id}",
                    transition.unlock_mode
                ),
                None => println!("CAP unlock mode already set to {}.", transition.unlock_mode),
            }
            println!("Auto-unlock disabled. Restarts require the password.");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic, publicly-documented BIP39 test vector; never a real secret.
    const SYNTHETIC_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn a_relayed_org_keyring_must_verify_under_the_pin_and_never_go_backwards() {
        use enclava_cli::keyring::{
            Role, sign_keyring, single_member_keyring, store_trusted_owner,
        };
        use enclava_cli::keys::UserSigningKey;

        let _env = crate::commands::app::tests::isolated_state_env("http://127.0.0.1:1", false);
        let org_id = Uuid::new_v4();
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let endpoint = |signer: &UserSigningKey, version: u64| -> UnlockEndpointResponse {
            let envelope = sign_keyring(
                signer,
                single_member_keyring(org_id, version, signer, Role::Owner, chrono::Utc::now()),
            );
            serde_json::from_value(serde_json::json!({
                "tee_url": "https://tee.example.test",
                "unlock_endpoint": "https://tee.example.test/unlock",
                "claim_endpoint": "https://tee.example.test/bootstrap/claim",
                "org_keyring": {
                    "keyring_payload": envelope.keyring,
                    "signature": hex::encode(envelope.signature.to_bytes()),
                },
            }))
            .unwrap()
        };
        let refusal = |endpoint: &UnlockEndpointResponse| {
            relayed_org_keyring(org_id, endpoint).expect_err("keyring must be refused")
        };

        // No pin: nothing the platform relays can be trusted.
        assert!(refusal(&endpoint(&owner, 2)).contains("not trusted on this machine"));
        store_trusted_owner(&org_id, &owner.public).unwrap();

        // A keyring signed by any other key is refused, as is no keyring.
        let other_owner = UserSigningKey::generate(Uuid::new_v4());
        assert!(refusal(&endpoint(&other_owner, 2)).contains("not signed by the owner key"));
        let mut without_keyring = endpoint(&owner, 2);
        without_keyring.org_keyring = None;
        assert!(refusal(&without_keyring).contains("relayed no organization keyring"));
        // A malformed relay is called that, and never suggests a re-pin.
        let mut malformed = endpoint(&owner, 2);
        malformed.org_keyring.as_mut().unwrap().signature = "not-hex".to_string();
        let malformed = refusal(&malformed);
        assert!(malformed.contains("is malformed"), "{malformed}");
        assert!(!malformed.contains("--replace"), "{malformed}");

        // The pinned owner's keyring is accepted and becomes the floor: an
        // older owner-signed keyring, where a since-removed deployer may
        // still be listed, is a replay.
        assert_eq!(
            relayed_org_keyring(org_id, &endpoint(&owner, 2))
                .unwrap()
                .version,
            2
        );
        assert!(refusal(&endpoint(&owner, 1)).contains("v1, older than v2"));
        assert_eq!(
            relayed_org_keyring(org_id, &endpoint(&owner, 3))
                .unwrap()
                .version,
            3
        );

        // The owner key is rotated on another machine. This one still pins
        // the old key, is told how to re-pin, and keeps its floor through
        // the re-pin: the new owner's keyring is accepted only at or above it.
        let rotated = refusal(&endpoint(&other_owner, 4));
        assert!(
            rotated.contains(&format!(
                "enclava org keyring trust --org-id {org_id} --replace"
            )),
            "{rotated}"
        );
        assert!(
            crate::commands::org::pin_trusted_owner(&org_id, None, &other_owner.public).is_err(),
            "a different pin is never replaced implicitly"
        );
        crate::commands::org::pin_trusted_owner(&org_id, Some(&owner.public), &other_owner.public)
            .unwrap();
        assert!(refusal(&endpoint(&other_owner, 2)).contains("v2, older than v3"));
        assert_eq!(
            relayed_org_keyring(org_id, &endpoint(&other_owner, 4))
                .unwrap()
                .version,
            4
        );
        assert!(refusal(&endpoint(&owner, 5)).contains("not signed by the owner key"));

        // A platform that could not load the evidence says so, and the
        // client reports that instead of a missing deployment.
        let mut unavailable = endpoint(&other_owner, 4);
        unavailable.org_keyring = None;
        unavailable.signed_evidence_unavailable = true;
        assert!(refusal(&unavailable).contains("a platform fault, not a missing deployment"));
    }

    /// The whole relay, as the platform sends it: an owner-signed keyring
    /// that lists a deployer, and a descriptor that deployer signed.
    #[test]
    fn a_relayed_keyring_authorizes_its_deployers_deployment_for_a_matching_launch() {
        use enclava_cli::keyring::{Member, OrgKeyring, Role, sign_keyring, store_trusted_owner};
        use enclava_cli::keys::UserSigningKey;

        let _env = crate::commands::app::tests::isolated_state_env("http://127.0.0.1:1", false);
        let descriptor = crate::commands::app::tests::pod_groups_descriptor_fixture();
        let org_id = descriptor.org_id;
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        let outsider = UserSigningKey::generate(Uuid::new_v4());
        store_trusted_owner(&org_id, &owner.public).unwrap();
        let at = chrono::Utc::now();
        let keyring = sign_keyring(
            &owner,
            OrgKeyring {
                org_id,
                version: 1,
                members: [(&owner, Role::Owner), (&deployer, Role::Deployer)]
                    .into_iter()
                    .map(|(key, role)| Member {
                        user_id: key.user_id,
                        pubkey: key.public,
                        role,
                        added_at: at,
                    })
                    .collect(),
                updated_at: at,
            },
        );
        let endpoint = |signer: &UserSigningKey| -> UnlockEndpointResponse {
            let signed =
                enclava_cli::descriptor::sign(signer, descriptor.clone(), "cli:test".to_string());
            serde_json::from_value(serde_json::json!({
                "tee_url": "https://tee.example.test",
                "unlock_endpoint": "https://tee.example.test/unlock",
                "claim_endpoint": "https://tee.example.test/bootstrap/claim",
                "org_keyring": {
                    "keyring_payload": keyring.keyring,
                    "signature": hex::encode(keyring.signature.to_bytes()),
                },
                "signed_deployments": [{
                    "descriptor_payload": signed.descriptor,
                    "descriptor_signature": hex::encode(signed.signature.to_bytes()),
                    "descriptor_signing_key_id": "cli:test",
                }],
            }))
            .unwrap()
        };

        let deployments =
            org_signed_deployments(org_id, &descriptor.app_name, &endpoint(&deployer)).unwrap();
        assert_eq!(
            deployments,
            vec![
                enclava_cli::descriptor::trusted_deployment_expectation_from_descriptor(
                    &descriptor
                )
            ]
        );
        // Only a TEE that launched exactly that deployment is bound to it.
        let expected_firmware = descriptor.expected_firmware_measurement.as_bytes();
        let mut firmware_measurement = [0u8; 48];
        firmware_measurement[..expected_firmware.len()].copy_from_slice(expected_firmware);
        let launched = VerifiedSnpLaunchIdentity {
            host_data: descriptor.expected_cc_init_data_hash,
            firmware_measurement,
        };
        assert_eq!(
            org_signed_launch(Some(&launched), &deployments, None, None, None)
                .ok()
                .map(|d| d.deploy_id.as_str()),
            Some(descriptor.deploy_id.to_string().as_str())
        );
        let elsewhere = VerifiedSnpLaunchIdentity {
            host_data: [0xee; 32],
            ..launched
        };
        assert!(org_signed_launch(Some(&elsewhere), &deployments, None, None, None).is_err());
        assert!(org_signed_launch(None, &deployments, None, None, None).is_err());

        // The same descriptor signed by a key the keyring does not list is
        // refused before the TEE is contacted.
        let refused = org_signed_deployments(org_id, &descriptor.app_name, &endpoint(&outsider))
            .expect_err("an unlisted signer authorizes nothing")
            .to_string();
        assert!(
            refused.contains("signed by a current deployer of your organization (1 offered)"),
            "{refused}"
        );
    }

    /// cap#465 gap 1: a `/users/me` org that disagrees with the org this
    /// machine deployed the app under is refused before the endpoint is
    /// even read, naming both orgs and the recovery path.
    /// cap#489: `--org <org-id>` is a confirmation, never an override: a
    /// flag naming an organization /users/me does NOT report refuses before
    /// any secret is read or sent, naming both; a flag that agrees passes
    /// through to the ordinary checks; an absent flag changes nothing.
    #[test]
    fn the_org_flag_must_agree_with_the_org_users_me_reports() {
        let org_reported = Uuid::new_v4();
        let org_flagged = Uuid::new_v4();

        // Disagreement: the refusal names both organizations.
        let refusal = reconcile_org_flag(Some(&org_flagged.to_string()), org_reported)
            .expect_err("a disagreeing --org must refuse");
        assert!(
            refusal.contains(&org_flagged.to_string())
                && refusal.contains(&org_reported.to_string()),
            "the refusal names both organizations: {refusal}"
        );
        assert!(
            refusal.contains("nothing was sent"),
            "the refusal states that nothing was sent: {refusal}"
        );

        // Agreement: passes.
        assert!(reconcile_org_flag(Some(&org_reported.to_string()), org_reported).is_ok());
        // Absent: changes nothing.
        assert!(reconcile_org_flag(None, org_reported).is_ok());
        // Not a UUID: a parse refusal, not a panic.
        let parse = reconcile_org_flag(Some("not-a-uuid"), org_reported)
            .expect_err("a non-UUID --org must refuse");
        assert!(
            parse.contains("organization id"),
            "the parse refusal explains the expected form: {parse}"
        );
    }

    #[tokio::test]
    async fn unlock_refuses_a_users_me_org_that_disagrees_with_the_recorded_org() {
        use crate::commands::app::tests::{isolated_state_env, spawn_json_api_stub};

        let org_deployed_under = Uuid::new_v4();
        let org_reported_by_users_me = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let address = spawn_json_api_stub(requests.clone(), move |path| {
            if path == "/users/me" {
                (
                    200,
                    serde_json::json!({
                        "user_id": user_id.to_string(),
                        "display_name": "tester",
                        "active_org": {
                            "id": org_reported_by_users_me.to_string(),
                            "name": "org-b",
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
        let _env = isolated_state_env(&format!("http://{address}"), false);
        let paths = enclava_cli::config::CliPaths::resolve().unwrap();
        // The deploy-time org binding (an org-only record suffices: the
        // /users/me agreement check needs exactly that).
        crate::commands::deploy_binding::record_org_binding(&paths, &org_deployed_under, "demo")
            .unwrap();

        let password_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(password_file.path(), "hunter2\n").unwrap();
        let error = unlock(UnlockArgs {
            app: Some("demo".to_string()),
            password_file: Some(password_file.path().to_path_buf()),
            accept_deployment: None,
            org: None,
        })
        .await
        .expect_err("a disagreeing /users/me org must be refused");

        let message = error.to_string();
        assert!(
            message.contains(&org_deployed_under.to_string())
                && message.contains(&org_reported_by_users_me.to_string()),
            "the refusal must name both organizations: {message}"
        );
        assert!(
            message.contains("re-deploy") && message.contains("stale record"),
            "the refusal must carry the explicit recovery path: {message}"
        );
        // The refusal precedes any platform endpoint read: the platform never
        // gets to steer this machine to the other org's trust state.
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.starts_with("GET /apps/demo/unlock/endpoint")),
            "no unlock-endpoint read may precede the org-binding refusal: {:?}",
            requests.lock().unwrap()
        );
    }

    /// cap#465 gap 2: a first contact whose relayed owner-signed keyring is
    /// below the version this machine explicitly trusts is refused, before
    /// any deployment or TEE is consulted.
    #[tokio::test]
    async fn unlock_refuses_a_first_contact_keyring_below_the_trust_floor() {
        use crate::commands::app::tests::{isolated_state_env, spawn_json_api_stub};
        use enclava_cli::keyring::{
            Role, sign_keyring, single_member_keyring, store_keyring_floor, store_trusted_owner,
        };
        use enclava_cli::keys::UserSigningKey;

        let org_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let owner = UserSigningKey::generate(user_id);
        // Pinning and the floor land in the isolated state root, set below
        // before either write (keyring paths resolve at call time).
        let relayed_v3 = {
            let envelope = sign_keyring(
                &owner,
                single_member_keyring(org_id, 3, &owner, Role::Owner, chrono::Utc::now()),
            );
            serde_json::json!({
                "keyring_payload": envelope.keyring,
                "signature": hex::encode(envelope.signature.to_bytes()),
            })
        };
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let relayed = relayed_v3.clone();
        let address = spawn_json_api_stub(requests.clone(), move |path| {
            if path == "/users/me" {
                (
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
                )
            } else if path == "/apps/demo/unlock/endpoint" {
                (
                    200,
                    serde_json::json!({
                        "tee_url": "http://127.0.0.1:9",
                        "unlock_endpoint": "http://127.0.0.1:9/unlock",
                        "claim_endpoint": "http://127.0.0.1:9/bootstrap/claim",
                        "org_keyring": relayed,
                        "signed_deployments": [],
                    }),
                )
            } else {
                (404, serde_json::json!({}))
            }
        })
        .await;
        let _env = isolated_state_env(&format!("http://{address}"), false);
        // The pin exists but no keyring was ever cached: first contact.
        store_trusted_owner(&org_id, &owner.public).unwrap();
        // The out-of-band floor: anything below v5 is not this org's current
        // keyring as far as this machine is concerned.
        store_keyring_floor(&org_id, 5).unwrap();

        let password_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(password_file.path(), "hunter2\n").unwrap();
        let error = unlock(UnlockArgs {
            app: Some("demo".to_string()),
            password_file: Some(password_file.path().to_path_buf()),
            accept_deployment: None,
            org: None,
        })
        .await
        .expect_err("a keyring below the trust floor must be refused");

        let message = error.to_string();
        assert!(
            message.contains("v3") && message.contains("v5"),
            "the refusal must name the relayed version and the floor: {message}"
        );
        assert!(
            message.contains("minimum version"),
            "the refusal must say the floor refused it: {message}"
        );
        // First contact stays unpoisoned: the below-floor keyring was never
        // stored, so a later legitimate relay has nothing to roll back from.
        assert!(enclava_cli::keyring::load_keyring_envelope(&org_id).is_err());
    }

    /// cap#465 gap 3: the launch selection is newest-first over the
    /// verified set, and the recorded high-water refuses a TEE running a
    /// deployment this machine superseded.
    #[test]
    fn org_signed_launch_selects_the_newest_deployment_and_respects_the_recorded_high_water() {
        use enclava_cli::descriptor::DeployHighWater;
        use enclava_cli::tee_client::TeeClient;

        // The G4 constructor: a command-layer test can now drive a client
        // whose attestation is trusted to have verified this launch identity.
        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let identity = tee.verified_launch_identity();
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let binding = |deploy_id: &str, created_at| TrustedDeploymentExpectation {
            deploy_id: deploy_id.to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at,
        };
        let old = binding("11111111-1111-1111-1111-111111111111", at(1000));
        let new = binding("22222222-2222-2222-2222-222222222222", at(2000));
        // The wire order relays the older deployment first: a first-match
        // selection would silently pick it.
        let deployments = vec![old.clone(), new.clone()];

        // Newest-first: the newer deployment wins regardless of wire order.
        let chosen = org_signed_launch(identity.as_ref(), &deployments, None, None, None)
            .expect("both deployments bind the TEE");
        assert_eq!(
            chosen.deploy_id, new.deploy_id,
            "the newest binding deployment must win, not the first relayed"
        );

        // The high-water gate: the only binding deployment is older than the
        // one this machine recorded at deploy time, so the TEE runs a
        // deployment the owner superseded. The refusal names both.
        let high_water = DeployHighWater {
            deploy_id: new.deploy_id.clone(),
            created_at: new.created_at,
        };
        let refusal = org_signed_launch(
            identity.as_ref(),
            std::slice::from_ref(&old),
            Some(&high_water),
            None,
            None,
        )
        .expect_err("an older deployment than the recorded high-water must be refused");
        assert!(
            refusal.contains(&old.deploy_id) && refusal.contains(&new.deploy_id),
            "the refusal must name the TEE's deployment and the recorded one: {refusal}"
        );

        // The newest deployment at the high-water is accepted (a TEE rolled
        // forward is exactly what the record expects).
        org_signed_launch(
            identity.as_ref(),
            &deployments,
            Some(&high_water),
            None,
            None,
        )
        .expect("the newest deployment matches the recorded high-water");
    }

    /// cap#488: the high-water refusal prints the REAL record path (the
    /// same path helper that governs where the record is written and
    /// cleared), not the old placeholder, and replaces the nonexistent
    /// `refresh` guidance with the --accept-deployment escape hatch.
    #[test]
    fn the_high_water_refusal_prints_the_real_record_path_and_the_override_guidance() {
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let identity = tee.verified_launch_identity();
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let binding = |deploy_id: &str, created_at| TrustedDeploymentExpectation {
            deploy_id: deploy_id.to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at,
        };
        let old = binding("11111111-1111-1111-1111-111111111111", at(1000));
        let high_water = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        let record_path =
            crate::commands::deploy_binding::binding_path(&paths, &org_id, "demo").unwrap();

        let refusal = org_signed_launch(
            identity.as_ref(),
            std::slice::from_ref(&old),
            Some(&high_water),
            Some(record_path.as_path()),
            None,
        )
        .expect_err("an older deployment than the recorded high-water must be refused");
        let printed = record_path.display().to_string();
        assert!(
            refusal.contains(&printed),
            "the refusal must print the REAL record path {printed}: {refusal}"
        );
        assert!(
            !refusal.contains("<org-id>") && !refusal.contains("refresh"),
            "the placeholder path and the nonexistent refresh guidance are gone: {refusal}"
        );
        assert!(
            refusal.contains("--accept-deployment 11111111-1111-1111-1111-111111111111"),
            "the refusal names the flag with the TEE's deployment id: {refusal}"
        );
        // A wrong-id note belongs to the refusal, never the accept path.
        let mismatch = org_signed_launch(
            identity.as_ref(),
            std::slice::from_ref(&old),
            Some(&high_water),
            Some(record_path.as_path()),
            Some("99999999-9999-9999-9999-999999999999"),
        )
        .expect_err("a wrong id must not accept the older deployment");
        assert!(
            mismatch.contains("did not match the TEE's deployment"),
            "the refusal notes the wrong id: {mismatch}"
        );
        assert!(
            mismatch.contains("99999999-9999-9999-9999-999999999999"),
            "the note names the given id: {mismatch}"
        );
    }

    /// cap#488: `--accept-deployment` naming exactly the TEE's (org-signed,
    /// TEE-bound) deployment accepts it past the high-water refusal — and
    /// CLEARS the mark through the existing clear path (tom-h's
    /// correction), the same effect a rollback from this machine has, so
    /// the next unlock does not repeat the refusal. The org binding
    /// survives: only the mark is dropped.
    #[test]
    fn accept_deployment_accepts_the_older_deployment_and_clears_the_mark() {
        use crate::commands::deploy_binding::{
            advance_deploy_high_water, enforce_org_binding, record_org_binding,
        };
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let older = TrustedDeploymentExpectation {
            deploy_id: "11111111-1111-1111-1111-111111111111".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: at(1000),
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        record_org_binding(&paths, &org_id, "demo").unwrap();
        let high_water = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };
        advance_deploy_high_water(&paths, &org_id, "demo", &high_water).unwrap();

        let binding = LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: "demo",
            accept_deployment: Some(&older.deploy_id),
        };
        let chosen = require_org_signed_launch(
            &tee,
            std::slice::from_ref(&older),
            Some(&high_water),
            Some(&binding),
        )
        .expect("the explicit override accepts the TEE's org-signed older deployment");
        assert_eq!(chosen.deploy_id, older.deploy_id);
        // The mark is CLEARED, not advanced: enforce reports NO high-water
        // (an advance to the older value would be a no-op — the mark never
        // moves backwards — that the user must repeat on every unlock).
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
            None,
            "after acceptance the app has no recorded high-water"
        );
        // The org binding survives (the /users/me agreement check stays
        // armed): the record file still exists.
        let record_path =
            crate::commands::deploy_binding::binding_path(&paths, &org_id, "demo").unwrap();
        assert!(
            record_path.exists(),
            "the org binding record survives the mark clear"
        );
    }

    /// cap#488 (devin on PR #497, tom-h's ruling): the override is for an
    /// older deployment ONLY one the clock tolerance does not already
    /// admit. A within-tolerance deployment with a MATCHING flag is
    /// accepted — but nothing was overridden, so the mark stays; later
    /// unlocks keep the age check.
    #[test]
    fn accept_deployment_within_tolerance_keeps_the_mark() {
        use crate::commands::deploy_binding::{
            advance_deploy_high_water, enforce_org_binding, record_org_binding,
        };
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        // Two minutes older than the mark: inside the five-minute
        // tolerance, so the deployment is admitted with or without any
        // flag.
        let older = TrustedDeploymentExpectation {
            deploy_id: "11111111-1111-1111-1111-111111111111".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: at(2000 - 120),
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        record_org_binding(&paths, &org_id, "demo").unwrap();
        let high_water = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };
        advance_deploy_high_water(&paths, &org_id, "demo", &high_water).unwrap();

        let binding = LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: "demo",
            accept_deployment: Some(&older.deploy_id),
        };
        let chosen = require_org_signed_launch(
            &tee,
            std::slice::from_ref(&older),
            Some(&high_water),
            Some(&binding),
        )
        .expect("a within-tolerance deployment is accepted with no refusal to override");
        assert_eq!(chosen.deploy_id, older.deploy_id);
        // Nothing was overridden, so the mark is STILL PRESENT: later
        // unlocks keep the age check that refuses much older deployments.
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
            Some(high_water),
            "a within-tolerance acceptance with a matching flag keeps the mark"
        );
    }

    /// The exact cutoff: a gap equal to the tolerance is WITHIN (the
    /// refusal is strictly older-than-tolerance), and one millisecond more
    /// crosses into the refusal — where a matching flag overrides and the
    /// mark clears.
    #[test]
    fn accept_deployment_boundary_is_the_tolerance_edge() {
        use crate::commands::deploy_binding::{
            advance_deploy_high_water, enforce_org_binding, record_org_binding,
        };
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let at = |seconds: i64, nanos: u32| {
            chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, nanos).unwrap()
        };
        let expectation = |created_at| TrustedDeploymentExpectation {
            deploy_id: "11111111-1111-1111-1111-111111111111".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at,
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        record_org_binding(&paths, &org_id, "demo").unwrap();
        let mark = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000, 0),
        };

        // Gap == the tolerance exactly (five minutes): not strictly older
        // than the tolerance, so no refusal fired, nothing was overridden,
        // and the mark stays.
        let at_the_edge = expectation(at(2000 - 300, 0));
        advance_deploy_high_water(&paths, &org_id, "demo", &mark).unwrap();
        let binding = LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: "demo",
            accept_deployment: Some(&at_the_edge.deploy_id),
        };
        require_org_signed_launch(
            &tee,
            std::slice::from_ref(&at_the_edge),
            Some(&mark),
            Some(&binding),
        )
        .expect("a gap exactly at the tolerance is still within it");
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
            Some(mark.clone()),
            "the tolerance edge keeps the mark"
        );

        // One millisecond beyond the tolerance: the refusal would fire
        // without the flag, so the matching flag IS overriding it — the
        // mark clears.
        let just_beyond = expectation(at(1699, 999_000_000));
        advance_deploy_high_water(&paths, &org_id, "demo", &mark).unwrap();
        let binding = LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: "demo",
            accept_deployment: Some(&just_beyond.deploy_id),
        };
        require_org_signed_launch(
            &tee,
            std::slice::from_ref(&just_beyond),
            Some(&mark),
            Some(&binding),
        )
        .expect("one millisecond beyond the tolerance with a matching flag overrides");
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
            None,
            "one millisecond beyond the tolerance clears the mark through the override"
        );
    }

    /// cap#488: the override names EXACTLY the TEE's deployment. Any other
    /// id is refused with a note naming the given id, and nothing is
    /// cleared or sent.
    #[test]
    fn accept_deployment_with_a_wrong_id_is_refused_and_clears_nothing() {
        use crate::commands::deploy_binding::{
            advance_deploy_high_water, enforce_org_binding, record_org_binding,
        };
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let older = TrustedDeploymentExpectation {
            deploy_id: "11111111-1111-1111-1111-111111111111".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: at(1000),
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        record_org_binding(&paths, &org_id, "demo").unwrap();
        let high_water = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };
        advance_deploy_high_water(&paths, &org_id, "demo", &high_water).unwrap();

        let binding = LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: "demo",
            accept_deployment: Some("99999999-9999-9999-9999-999999999999"),
        };
        let error = require_org_signed_launch(
            &tee,
            std::slice::from_ref(&older),
            Some(&high_water),
            Some(&binding),
        )
        .expect_err("a wrong id must not accept the older deployment")
        .to_string();
        assert!(
            error.contains("did not match the TEE's deployment")
                && error.contains("99999999-9999-9999-9999-999999999999"),
            "the refusal names the given id: {error}"
        );
        // Refused means nothing moved: the mark is still there.
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
            Some(high_water),
            "a wrong id clears nothing"
        );
    }

    /// cap#486: `created_at` is the signing machine's clock, so a newer
    /// deployment signed on a slow-clock machine can read as older than
    /// the recorded mark. The compare tolerates the documented window:
    /// within it the deployment is accepted (and nothing is written, so
    /// the mark cannot move); beyond it the refusal fires and names the
    /// window.
    #[test]
    fn org_signed_launch_tolerates_clock_skew_within_the_documented_window() {
        use enclava_cli::descriptor::DeployHighWater;
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let identity = tee.verified_launch_identity();
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let binding = |deploy_id: &str, created_at| TrustedDeploymentExpectation {
            deploy_id: deploy_id.to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at,
        };
        // The mark this machine recorded at deploy time.
        let high_water = DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };

        // Two minutes older than the mark: inside the tolerance, the TEE's
        // deployment is accepted (a slow-clock signer made a newer deploy
        // read as slightly older). The selection writes nothing, so the
        // recorded mark is unchanged by this acceptance.
        let within_window = binding("11111111-1111-1111-1111-111111111111", at(2000 - 120));
        // No local record and no --accept-deployment here (the cap#486
        // tolerance arms do not use either), so both cap#488 additions
        // stay at their None defaults.
        let chosen = org_signed_launch(
            identity.as_ref(),
            std::slice::from_ref(&within_window),
            Some(&high_water),
            None,
            None,
        )
        .expect("a deployment within the clock tolerance must be accepted");
        assert_eq!(chosen.deploy_id, within_window.deploy_id);

        // Ten minutes older than the mark: beyond the tolerance, the
        // refusal fires and states the window.
        let beyond_window = binding("33333333-3333-3333-3333-333333333333", at(2000 - 600));
        let refusal = org_signed_launch(
            identity.as_ref(),
            std::slice::from_ref(&beyond_window),
            Some(&high_water),
            None,
            None,
        )
        .expect_err("a deployment older than the clock tolerance must be refused");
        assert!(
            refusal.contains("5-minute clock tolerance"),
            "the refusal must state the window: {refusal}"
        );
        assert!(
            refusal.contains(&beyond_window.deploy_id) && refusal.contains(&high_water.deploy_id),
            "the refusal must still name both deployments: {refusal}"
        );
    }

    /// cap#465 gap 4: a bin-side test constructor pins a verified launch
    /// identity, and the bound command path reports the chosen deployment.
    #[test]
    fn require_org_signed_launch_reports_the_verified_deployment_via_the_test_constructor() {
        use enclava_cli::tee_client::TeeClient;

        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let deployment = TrustedDeploymentExpectation {
            deploy_id: "33333333-3333-3333-3333-333333333333".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: chrono::Utc::now(),
        };
        let chosen = require_org_signed_launch(&tee, std::slice::from_ref(&deployment), None, None)
            .expect("the constructed identity binds the deployment");
        assert_eq!(chosen.deploy_id, deployment.deploy_id);
        // The launch-bound output line the unlock/claim paths print names the
        // chosen deploy id.
        let line = launch_bound_line(&chosen.deploy_id);
        assert!(
            line.contains(&deployment.deploy_id) && line.contains("org-signed deployment"),
            "the launch-bound line must name the chosen deployment: {line}"
        );
    }

    /// cap#465: the org binds at acceptance, the high-water only once the
    /// deployment took over — so a workload still serving while a roll is in
    /// flight (a customer-config hold) stays unlockable.
    #[test]
    fn the_org_binding_arms_without_a_high_water_until_the_deploy_takes_over() {
        use crate::commands::app::tests::isolated_state_env;
        use enclava_cli::descriptor::DeployHighWater;

        let _env = isolated_state_env("http://127.0.0.1:1", false);
        let paths = enclava_cli::config::CliPaths::resolve().unwrap();
        let org = Uuid::new_v4();
        crate::commands::deploy_binding::record_org_binding(&paths, &org, "demo").unwrap();

        // Acceptance arms the /users/me agreement but records no high-water:
        // the still-serving previous workload is not yet superseded.
        assert_eq!(
            crate::commands::deploy_binding::enforce_org_binding(&paths, "demo", &org, false)
                .unwrap(),
            None
        );

        // The deploy took over: the high-water is recorded and gates.
        let high_water = DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: chrono::Utc::now(),
        };
        let recorded = high_water.clone();
        crate::commands::deploy_binding::advance_deploy_high_water(
            &paths,
            &org,
            "demo",
            &high_water,
        )
        .unwrap();
        assert_eq!(
            crate::commands::deploy_binding::enforce_org_binding(&paths, "demo", &org, false)
                .unwrap(),
            Some(high_water)
        );

        // An older deployment never lowers the recorded mark.
        let older = DeployHighWater {
            deploy_id: "11111111-1111-1111-1111-111111111111".to_string(),
            created_at: chrono::Utc::now() - chrono::Duration::seconds(3600),
        };
        crate::commands::deploy_binding::advance_deploy_high_water(&paths, &org, "demo", &older)
            .unwrap();
        assert_eq!(
            crate::commands::deploy_binding::enforce_org_binding(&paths, "demo", &org, false)
                .unwrap(),
            Some(recorded)
        );
    }

    #[test]
    fn unimplemented_hosted_classification_is_exact() {
        // False positives abort a working transition; false negatives leave
        // the half-applied TEE seal (enclava-paas#189). Pin both directions.
        let err = |status, code: Option<&str>| ApiError::Api {
            status,
            code: code.map(str::to_string),
            message: String::new(),
            idempotency_disposition: None,
        };
        assert!(is_unimplemented_hosted(&err(
            501,
            Some("not_implemented_hosted")
        )));
        assert!(!is_unimplemented_hosted(&err(501, Some("other_code"))));
        assert!(!is_unimplemented_hosted(&err(501, None)));
        assert!(!is_unimplemented_hosted(&err(
            400,
            Some("not_implemented_hosted")
        )));
    }

    #[tokio::test]
    async fn enable_subcommand_refuses_before_any_remote_call() {
        // The refusal must not depend on a local enclava.toml, stored
        // credentials, or network reachability: dummy args must fail with the
        // stable code before any resolution step runs.
        let error = auto_unlock(AutoUnlockCommand::Enable {
            app: Some("never-resolved".to_string()),
            image: "ghcr.io/acme/app@sha256:".to_string() + &"a".repeat(64),
            password_file: None,
        })
        .await
        .expect_err("enable must refuse");
        assert!(
            error.to_string().starts_with("auto_unlock_disabled"),
            "refusal must carry the stable code: {error}"
        );
    }

    fn digest() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    fn acceptable_status(port: u16) -> UnlockStatusResponse {
        let digest = digest();
        UnlockStatusResponse {
            unlock_mode: "auto".to_string(),
            tee_url: "https://app.example/.well-known/confidential".to_string(),
            ownership_state: Some("unlocked".to_string()),
            locked_generation: Some(UnlockLockedGeneration {
                source: LOCKED_GENERATION_SOURCE.to_string(),
                acceptable: true,
                refusal: None,
                deployment_id: Some("33333333-3333-3333-3333-333333333333".to_string()),
                status: Some("healthy".to_string()),
                image_digest: Some(digest.clone()),
                image_ref: Some(format!("ghcr.io/acme/app@{digest}")),
                container_name: Some("app".to_string()),
                port: Some(port),
                command: Some(vec!["/bin/app".to_string()]),
                storage_paths: Some(vec!["/data".to_string()]),
                workload_security_profile: Some("rootful-sudo".to_string()),
                resources: Some(enclava_cli::api_types::UnlockLockedGenerationResources {
                    cpu: "1".to_string(),
                    memory: "1Gi".to_string(),
                    storage: "5Gi".to_string(),
                    tls_storage: "2Gi".to_string(),
                }),
                app: Some(enclava_cli::api_types::UnlockLockedGenerationApp {
                    id: "11111111-1111-1111-1111-111111111111".to_string(),
                    name: "hosted-app".to_string(),
                    namespace: "cap-hosted-app".to_string(),
                    service_account: "cap-hosted-app-sa".to_string(),
                    domain: "hosted-app.example".to_string(),
                    tee_domain: "hosted-app.tee.example".to_string(),
                    custom_domain: None,
                    tenant_instance_identity_hash: "22".repeat(32),
                    bootstrap_owner_pubkey_hash: "33".repeat(32),
                    signer_identity_subject: "cosign-subject".to_string(),
                    signer_identity_issuer: "https://token.actions.githubusercontent.com"
                        .to_string(),
                }),
                log_encryption: Some(None),
            }),
        }
    }

    #[test]
    fn hosted_deployment_list_does_not_authorize_disable() {
        let digest = digest();
        let old_status = serde_json::json!({
            "unlock_mode": "auto",
            "tee_url": "https://app.example/.well-known/confidential",
            "ownership_state": "unlocked"
        });
        let parsed: UnlockStatusResponse = serde_json::from_value(old_status).unwrap();
        let image = format!("ghcr.io/acme/app@{digest}");
        let missing = require_signable_generation(&parsed, &image).unwrap_err();
        assert!(
            missing.contains("apply_job_generation"),
            "a status without the locked generation must refuse: {missing}"
        );
        assert!(
            missing.contains("hosted deployment list"),
            "the refusal must say the deployment list is not the lock: {missing}"
        );

        let hosted_row = serde_json::json!({
            "id": "hosted-1",
            "status": "healthy",
            "image_digest": digest,
            "created_at": "2026-01-01T00:00:00Z",
            "source": "hosted_deployments"
        });
        let as_generation = serde_json::from_value::<UnlockLockedGeneration>(hosted_row);
        assert!(
            as_generation.is_err(),
            "a hosted deployment row must not deserialize as the locked generation"
        );

        let mut wrong_source = acceptable_status(8080);
        wrong_source.locked_generation.as_mut().unwrap().source = "hosted_deployments".to_string();
        let wrong = require_signable_generation(&wrong_source, &image).unwrap_err();
        assert!(wrong.contains("hosted_deployments"), "{wrong}");
    }

    #[test]
    fn disable_signs_locked_generation_port_and_refuses_a_changed_reread() {
        let digest = digest();
        let image = format!("ghcr.io/other/app@{digest}");
        let status = acceptable_status(9090);
        let signed = require_signable_generation(&status, &image).unwrap();
        assert_eq!(signed.app_config.app.port, 9090);
        assert_eq!(signed.image_ref, format!("ghcr.io/acme/app@{digest}"));
        assert_eq!(
            signed.workload_security_profile,
            WorkloadSecurityProfile::RootfulSudo
        );
        assert_eq!(signed.container_name, "app");
        assert_eq!(signed.app_config.resources.cpu, "1");
        assert_eq!(
            signed
                .generation
                .app
                .as_ref()
                .map(|identity| identity.id.as_str()),
            Some("11111111-1111-1111-1111-111111111111")
        );
        require_same_locked_generation(&signed.generation, &status).unwrap();

        let mut changed = status;
        changed.locked_generation.as_mut().unwrap().status = Some("pending".to_string());
        let drifted = require_same_locked_generation(&signed.generation, &changed).unwrap_err();
        assert!(drifted.contains("changed"), "{drifted}");

        let mut omitted_port = acceptable_status(9090);
        omitted_port.locked_generation.as_mut().unwrap().port = None;
        let omitted = require_signable_generation(&omitted_port, &image).unwrap_err();
        assert!(omitted.contains("8080"), "{omitted}");

        let tag = require_signable_generation(&acceptable_status(9090), "ghcr.io/acme/app:latest")
            .unwrap_err();
        assert!(tag.contains("digest-pinned"), "{tag}");

        let mut no_identity = acceptable_status(9090);
        no_identity.locked_generation.as_mut().unwrap().app = None;
        let missing_identity = require_signable_generation(&no_identity, &image).unwrap_err();
        assert!(
            missing_identity.contains("hosted projection"),
            "{missing_identity}"
        );

        let mut unpinned = acceptable_status(9090);
        unpinned.locked_generation.as_mut().unwrap().image_ref =
            Some("ghcr.io/acme/app:latest".to_string());
        let substituted = require_signable_generation(&unpinned, &image).unwrap_err();
        assert!(substituted.contains("digest-pinned"), "{substituted}");

        let mut omitted_log = acceptable_status(9090);
        omitted_log
            .locked_generation
            .as_mut()
            .unwrap()
            .log_encryption = None;
        let dropped = require_signable_generation(&omitted_log, &image).unwrap_err();
        assert!(dropped.contains("log_encryption"), "{dropped}");

        require_auto_preview(
            &UpdateUnlockModeResponse {
                app_name: "hosted-app".to_string(),
                unlock_mode: "auto".to_string(),
                deployment_id: None,
                status: "validated".to_string(),
            },
            "hosted-app",
        )
        .unwrap();
        let refused = require_auto_preview(
            &UpdateUnlockModeResponse {
                app_name: "hosted-app".to_string(),
                unlock_mode: "password".to_string(),
                deployment_id: None,
                status: "validated".to_string(),
            },
            "hosted-app",
        )
        .unwrap_err();
        assert!(refused.contains("not auto"), "{refused}");

        let mut empty_paths = acceptable_status(9090);
        empty_paths
            .locked_generation
            .as_mut()
            .unwrap()
            .storage_paths = Some(Vec::new());
        let empty = require_signable_generation(&empty_paths, &image).unwrap();
        assert!(empty.app_config.storage.paths.is_empty());
    }

    fn acceptable_generation_json(log_encryption: Option<serde_json::Value>) -> serde_json::Value {
        let digest = digest();
        let mut generation = serde_json::json!({
            "source": LOCKED_GENERATION_SOURCE,
            "acceptable": true,
            "deployment_id": "33333333-3333-3333-3333-333333333333",
            "status": "healthy",
            "image_digest": digest,
            "image_ref": format!("ghcr.io/acme/app@{digest}"),
            "container_name": "app",
            "port": 9090,
            "command": ["/bin/app"],
            "storage_paths": ["/data"],
            "workload_security_profile": "rootful-sudo",
            "resources": {
                "cpu": "1",
                "memory": "1Gi",
                "storage": "5Gi",
                "tls_storage": "2Gi"
            },
            "app": {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "hosted-app",
                "namespace": "cap-hosted-app",
                "service_account": "cap-hosted-app-sa",
                "domain": "hosted-app.example",
                "tee_domain": "hosted-app.tee.example",
                "custom_domain": null,
                "tenant_instance_identity_hash": "22".repeat(32),
                "bootstrap_owner_pubkey_hash": "33".repeat(32),
                "signer_identity_subject": "cosign-subject",
                "signer_identity_issuer": "https://token.actions.githubusercontent.com"
            }
        });
        if let Some(value) = log_encryption {
            generation["log_encryption"] = value;
        }
        serde_json::json!({
            "unlock_mode": "auto",
            "tee_url": "https://app.example/.well-known/confidential",
            "ownership_state": "unlocked",
            "locked_generation": generation
        })
    }

    #[test]
    fn null_log_encryption_is_a_signable_no_recipient_generation() {
        let digest = digest();
        let image = format!("ghcr.io/acme/app@{digest}");
        let absent: UnlockStatusResponse =
            serde_json::from_value(acceptable_generation_json(None)).unwrap();
        let omitted = require_signable_generation(&absent, &image).unwrap_err();
        assert!(
            omitted.contains("omitted log_encryption"),
            "a missing field must stay a refusal: {omitted}"
        );

        let null: UnlockStatusResponse =
            serde_json::from_value(acceptable_generation_json(Some(serde_json::Value::Null)))
                .unwrap();
        assert_eq!(
            null.locked_generation
                .as_ref()
                .and_then(|generation| generation.log_encryption.clone()),
            Some(None)
        );
        let signed = require_signable_generation(&null, &image).unwrap();
        assert!(
            signed.log_encryption.is_none(),
            "explicit null is a no-recipient generation, not an omit"
        );

        let recipient = serde_json::json!({
            "algorithm": "x25519-hpke-v1",
            "key_id": "logs",
            "public_key_base64url": "abc",
            "public_key_sha256": "sha256:abc"
        });
        let present: UnlockStatusResponse =
            serde_json::from_value(acceptable_generation_json(Some(recipient))).unwrap();
        let signed = require_signable_generation(&present, &image).unwrap();
        assert_eq!(
            signed
                .log_encryption
                .as_ref()
                .map(|config| config.key_id.as_str()),
            Some("logs")
        );
    }

    #[test]
    fn stray_project_file_is_not_signed_over_a_hosted_app() {
        let mismatch = AppConfig {
            app: AppSection {
                name: "other-app".to_string(),
                port: 8080,
                command: Vec::new(),
            },
            storage: StorageSection::default(),
            unlock: UnlockSection::default(),
            services: HashMap::new(),
            resources: ResourcesSection::default(),
            health: None,
            egress: Default::default(),
            unknown: HashMap::new(),
        };
        let err = guard_local_project_file("hosted-app", Ok(mismatch)).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        let missing = AppConfigError::ReadFile {
            path: "enclava.toml".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
        };
        guard_local_project_file("hosted-app", Err(missing)).unwrap();
    }

    #[test]
    fn claim_session_accepts_password_file_without_a_terminal() {
        for (stdin, stderr, password_file, accepted) in [
            (true, true, false, true),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, false, false),
            (true, true, true, true),
            (true, false, true, true),
            (false, true, true, true),
            (false, false, true, true),
        ] {
            assert_eq!(
                ensure_claim_session_for(stdin, stderr, password_file).is_ok(),
                accepted,
                "stdin={stdin}, stderr={stderr}, password_file={password_file}"
            );
        }
    }

    #[test]
    fn preclaim_gate_rejects_unsafe_mode_before_touching_the_keystore() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();

        let err = prepare_recovery_mnemonic_sink_for_session(
            &paths,
            "org-a",
            "shell1",
            MnemonicCapture::Skip,
            false,
            false,
            true,
        )
        .expect_err("unsafe sink mode must be rejected pre-claim");

        assert!(err.to_string().contains("--no-store-mnemonic"));
        // Rejected before any sink preparation side effects.
        assert!(!paths.keys_dir.join("org-a").exists());
    }

    #[test]
    fn preclaim_gate_rejects_missing_password_input() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();

        prepare_recovery_mnemonic_sink_for_session(
            &paths,
            "org-a",
            "shell1",
            MnemonicCapture::Store,
            false,
            false,
            false,
        )
        .expect_err("missing password input must be rejected before preparing the sink");

        assert!(!paths.keys_dir.join("org-a").exists());
    }

    #[test]
    fn preclaim_gate_rejects_unwritable_sink() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
        // A directory squatting on the REAL atomic-write temp name makes the
        // post-claim store fail on any uid (root would bypass permission-based
        // setups); the gate must reject it before the claim is sent.
        let org_dir = paths.keys_dir.join("org-a");
        std::fs::create_dir_all(org_dir.join("shell1.tmp")).unwrap();

        let err = prepare_recovery_mnemonic_sink_for_session(
            &paths,
            "org-a",
            "shell1",
            MnemonicCapture::Store,
            false,
            false,
            true,
        )
        .expect_err("unwritable sink must be rejected before the claim");

        let msg = err.to_string();
        assert!(msg.contains("sink is not ready"));
        assert!(!msg.contains(SYNTHETIC_MNEMONIC));
    }

    #[test]
    fn preclaim_gate_rejects_directory_at_either_real_destination_path() {
        // The store persists to `{app}.mnemonic` via an atomic rename from
        // `{app}.tmp`; a directory at either REAL path guarantees the post-claim
        // store fails, so the pre-claim gate must reject both — behavioral
        // preflight failure, no mocks needed.
        for blocked in ["shell1.mnemonic", "shell1.tmp"] {
            let tmp = tempfile::tempdir().unwrap();
            let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
            std::fs::create_dir_all(paths.keys_dir.join("org-a").join(blocked)).unwrap();

            let err = prepare_recovery_mnemonic_sink_for_session(
                &paths,
                "org-a",
                "shell1",
                MnemonicCapture::Store,
                true,
                true,
                false,
            )
            .expect_err("blocked real destination must be rejected before the claim");

            let msg = err.to_string();
            assert!(
                msg.contains("sink is not ready"),
                "gate must report the sink failure for {blocked}: {msg}"
            );
            assert!(
                !msg.contains(SYNTHETIC_MNEMONIC),
                "preflight failure must not leak the mnemonic for {blocked}"
            );
            // Rejected pre-claim: the blocking directory is untouched.
            assert!(paths.keys_dir.join("org-a").join(blocked).is_dir());
        }
    }

    #[test]
    fn preclaim_gate_rejection_preserves_existing_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
        keys::store_app_mnemonic(&paths, "org-a", "shell1", "prior backup mnemonic").unwrap();
        // Force preflight failure via the temp path while a valid backup exists.
        std::fs::create_dir_all(paths.keys_dir.join("org-a").join("shell1.tmp")).unwrap();

        prepare_recovery_mnemonic_sink_for_session(
            &paths,
            "org-a",
            "shell1",
            MnemonicCapture::Store,
            true,
            true,
            false,
        )
        .expect_err("blocked temp path must fail preflight");

        // The prior mnemonic backup survives the rejected preflight untouched.
        assert_eq!(
            keys::load_app_mnemonic(&paths, "org-a", "shell1").unwrap(),
            Some("prior backup mnemonic".to_string())
        );
    }

    #[test]
    fn preclaim_gate_prepares_sink_on_success() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();

        if keys::secret_rename_durability_supported() {
            prepare_recovery_mnemonic_sink_for_session(
                &paths,
                "org-a",
                "shell1",
                MnemonicCapture::Store,
                true,
                true,
                false,
            )
            .expect("interactive store-mode sink must be prepared");

            assert!(paths.keys_dir.join("org-a").is_dir());
            assert!(!paths.keys_dir.join("org-a").join("shell1.tmp").exists());
        } else {
            // Deliberate fail-closed behavior: without proven secret-rename
            // durability the pre-claim gate refuses instead of preparing a
            // sink whose post-claim write cannot be proven durable -- and it
            // refuses before any path work, so the claim is never sent with
            // an unprovable sink (the before-any-network ordering itself is
            // pinned by the claim_recovery_sink_tests source contracts).
            let err = prepare_recovery_mnemonic_sink_for_session(
                &paths,
                "org-a",
                "shell1",
                MnemonicCapture::Store,
                true,
                true,
                false,
            )
            .expect_err("non-Unix must refuse sink preparation before the claim");
            assert!(
                err.to_string()
                    .contains("claim sink preparation is unsupported on this platform"),
                "unexpected error: {err}"
            );
            assert!(
                !paths.keys_dir.join("org-a").exists(),
                "the non-Unix refusal must precede any filesystem mutation"
            );
        }
    }

    #[test]
    fn store_after_claim_success_persists_to_protected_keystore() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();

        store_recovery_mnemonic_after_claim(&paths, "org-a", "shell1", SYNTHETIC_MNEMONIC)
            .expect("post-claim persistence must succeed on a prepared sink");

        assert_eq!(
            keys::load_app_mnemonic(&paths, "org-a", "shell1").unwrap(),
            Some(SYNTHETIC_MNEMONIC.to_string())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(keys::app_mnemonic_path(&paths, "org-a", "shell1"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "stored mnemonic must be owner-only");
        }
    }

    #[test]
    fn store_after_claim_forced_failure_is_incomplete_and_never_leaks() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
        // Block every store attempt on any uid: a directory squatting on the
        // atomic-write temp name for the real mnemonic file.
        let org_dir = paths.keys_dir.join("org-a");
        std::fs::create_dir_all(org_dir.join("shell1.tmp")).unwrap();

        let err =
            store_recovery_mnemonic_after_claim(&paths, "org-a", "shell1", SYNTHETIC_MNEMONIC)
                .expect_err("forced storage failure must surface after the claim committed");

        let msg = err.to_string();
        assert!(
            msg.starts_with(OWNERSHIP_COMMITTED_RECOVERY_BACKUP_INCOMPLETE),
            "error must carry the stable incomplete-backup code: {msg}"
        );
        assert!(msg.contains("NOT rolled back"));
        assert!(msg.contains("Dependent actions were halted"));
        assert!(
            !msg.contains(SYNTHETIC_MNEMONIC),
            "incomplete-backup error must never embed the mnemonic"
        );
        // Nothing may have been persisted under the failure.
        assert!(
            keys::load_app_mnemonic(&paths, "org-a", "shell1")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn response_loss_and_missing_mnemonic_errors_are_incomplete_and_secret_free() {
        let response_lost = ownership_committed_recovery_backup_incomplete(
            "the claim response was lost after the TEE committed ownership, so the one-time recovery mnemonic was never received".to_string(),
        )
        .to_string();
        assert!(response_lost.starts_with(OWNERSHIP_COMMITTED_RECOVERY_BACKUP_INCOMPLETE));
        assert!(response_lost.contains("never received"));
        assert!(response_lost.contains("NOT rolled back"));
        assert!(
            response_lost.contains("enclava export-mnemonic"),
            "the halt must name the attested re-export remedy: {response_lost}"
        );
        assert!(!response_lost.contains(SYNTHETIC_MNEMONIC));

        let missing = ownership_committed_recovery_backup_incomplete(
            "the TEE's claim response contained no recovery mnemonic".to_string(),
        )
        .to_string();
        assert!(missing.starts_with(OWNERSHIP_COMMITTED_RECOVERY_BACKUP_INCOMPLETE));
        assert!(!missing.contains(SYNTHETIC_MNEMONIC));
    }

    #[test]
    fn read_mnemonic_file_trims_and_rejects_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("m.txt");
        std::fs::write(&path, "  abandon abandon abandon  \n").unwrap();
        assert_eq!(
            read_mnemonic_file(&path).unwrap(),
            "abandon abandon abandon"
        );

        let empty = tmp.path().join("empty.txt");
        std::fs::write(&empty, "   \n").unwrap();
        assert!(read_mnemonic_file(&empty).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn mnemonic_file_takes_priority_over_unreadable_local_state() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().join("state")).unwrap();
        keys::store_app_mnemonic(&paths, "org-a", "shell1", "stale mnemonic").unwrap();
        let local_path = keys::app_mnemonic_path(&paths, "org-a", "shell1");
        std::fs::set_permissions(&local_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let supplied = tmp.path().join("mnemonic.txt");
        std::fs::write(&supplied, "verified mnemonic\n").unwrap();
        assert_eq!(
            load_recovery_mnemonic(&paths, "org-a", "shell1", Some(&supplied)).unwrap(),
            Some("verified mnemonic".to_string())
        );
        assert!(load_recovery_mnemonic(&paths, "org-a", "shell1", None).is_err());
    }

    #[test]
    fn verified_recovery_mnemonic_replaces_stale_local_value() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
        keys::store_app_mnemonic(&paths, "org-a", "shell1", "stale mnemonic").unwrap();

        persist_verified_recovery_mnemonic(&paths, "org-a", "shell1", "verified mnemonic").unwrap();

        assert_eq!(
            keys::load_app_mnemonic(&paths, "org-a", "shell1").unwrap(),
            Some("verified mnemonic".to_string())
        );
    }

    #[test]
    fn recovery_restart_guidance_covers_locked_and_persistence_failures() {
        let locked = TeeError::Tee {
            status: 409,
            message: "{\"error\":\"recover_verification_unavailable\",\"detail\":\"recovery_requires_locked_init_verifier\"}".into(),
        };
        let persistence = TeeError::Tee {
            status: 500,
            message: "{\"error\":\"recover_failed\",\"retry\":\"restart_required\"}".into(),
        };
        let other_conflict = TeeError::Tee {
            status: 409,
            message: "{\"error\":\"other\"}".into(),
        };

        assert!(
            recovery_restart_guidance(&locked)
                .unwrap()
                .contains("locked")
        );
        assert!(
            recovery_restart_guidance(&persistence)
                .unwrap()
                .contains("could not be saved")
        );
        assert!(recovery_restart_guidance(&other_conflict).is_none());
    }

    #[test]
    fn read_secret_file_trims_trailing_newline_and_rejects_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pw.txt");
        std::fs::write(&path, "s3cret-pw\n").unwrap();
        assert_eq!(
            keys::read_secret_file(&path, "new password").unwrap(),
            "s3cret-pw"
        );

        // interior/leading whitespace preserved; only trailing newline trimmed
        std::fs::write(&path, "  lead keep \r\n").unwrap();
        assert_eq!(
            keys::read_secret_file(&path, "new password").unwrap(),
            "  lead keep "
        );

        let empty = tmp.path().join("empty.txt");
        std::fs::write(&empty, "\n").unwrap();
        assert!(keys::read_secret_file(&empty, "new password").is_err());
    }

    #[test]
    fn secret_from_file_or_prompt_reads_file_and_names_flag_without_terminal() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pw.txt");
        std::fs::write(&path, "from-file\n").unwrap();
        assert_eq!(
            secret_from_file_or_prompt(
                Some(&path),
                "password",
                "Unlock password",
                None,
                "--password-file",
            )
            .unwrap(),
            "from-file"
        );

        // No file and no terminal on the prompt path: hard error naming the
        // flag. Redirected stderr alone is also refused — dialoguer renders
        // password prompts on stderr and errors on a non-terminal stderr.
        for (stdin_is_terminal, stderr_is_terminal) in [(false, false), (true, false)] {
            let err = secret_from_file_or_prompt_for_session(
                None,
                "password",
                "Unlock password",
                None,
                "--password-file",
                stdin_is_terminal,
                stderr_is_terminal,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("--password-file"),
                "error should name the flag: {err}"
            );
        }
    }

    // Runtime coverage for the probe contract the removed source-text pins
    // used to assert: the capability preflight carries an intentionally
    // invalid mode (never a valid mutation), runs before the manifest load
    // and before any TEE seal, and propagates every answer but the
    // side-effect-free 400 (enclava-paas#189).

    #[tokio::test]
    async fn unlock_mode_probe_accepts_only_the_side_effect_free_400() {
        use crate::commands::app::tests::{isolated_state_env, spawn_json_api_stub};

        for (status, ok) in [(400u16, true), (501, false), (403, false), (200, false)] {
            let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let api_address =
                spawn_json_api_stub(events.clone(), move |_| (status, serde_json::json!({}))).await;
            let _env = isolated_state_env(&format!("http://{api_address}"), false);
            let api = ApiClient::new(&format!("http://{api_address}"), Some("t".to_string()));

            let result = ensure_unlock_mode_change_supported(&api, "shell").await;
            assert_eq!(result.is_ok(), ok, "status {status}: {result:?}");

            let recorded = events.lock().unwrap().clone();
            assert_eq!(recorded.len(), 1, "exactly one probe request: {recorded:?}");
            assert!(
                recorded[0].starts_with("PUT /apps/shell/unlock/mode "),
                "the probe must hit the unlock-mode route: {recorded:?}"
            );
            assert!(
                recorded[0].contains("__capability_probe__"),
                "the probe must carry an invalid mode so it can never be a valid mutation: {recorded:?}"
            );
            assert!(
                !recorded[0].contains("\"transition_receipt\":"),
                "the probe must not carry a transition receipt: {recorded:?}"
            );
        }
    }

    #[tokio::test]
    async fn auto_unlock_preflight_runs_before_manifest_load_and_tee_seals() {
        use crate::commands::app::tests::{isolated_state_env, spawn_json_api_stub};

        // Enable refuses up front (see enable_subcommand_refuses_above); for
        // Disable, a hosted placeholder answer (501) aborts the command before
        // the enclava.toml load and before any TEE contact: with no manifest
        // in the isolated CWD and no TEE stub at all, the run must fail with
        // the probe's answer, not a file or connection error.
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let api_address = spawn_json_api_stub(events.clone(), |path| {
            if path == "/apps/shell/unlock/mode" {
                (501, serde_json::json!({ "code": "not_implemented_hosted" }))
            } else {
                (404, serde_json::json!({}))
            }
        })
        .await;
        let _env = isolated_state_env(&format!("http://{api_address}"), true);

        let error = auto_unlock(AutoUnlockCommand::Disable {
            app: Some("shell".to_string()),
            image: "img".to_string(),
            password_file: None,
            accept_deployment: None,
        })
        .await
        .expect_err("the hosted placeholder must abort the command")
        .to_string();
        assert!(
            error.contains("not implemented on this platform"),
            "unexpected error: {error}"
        );

        let recorded = events.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            1,
            "the command probes exactly once: {recorded:?}"
        );
        assert!(
            recorded.iter().all(
                |request| request.starts_with("PUT /apps/shell/unlock/mode ")
                    && request.contains("__capability_probe__")
            ),
            "the command probes once and stops: no app lookup, no manifest, no TEE seal — {recorded:?}"
        );
    }

    /// cap#466 D6(a): the QA symptom end to end on the gate chain, with a
    /// mixed-case `--app` naming the lowercase record the platform name
    /// implies. The mixed-case name must BIND (the record is found and its
    /// mark governs), a much older org-signed deployment must still be
    /// refused past the mark (the cap#373/#488 rollback case), and a
    /// descriptor from another org must still be refused. RED before the
    /// fix: the gates read "no record" for the mixed-case name and went
    /// OFF (left None / right Some(mark)).
    #[test]
    fn mixed_case_app_binds_the_lowercase_record_and_keeps_the_mark_and_org_gates() {
        use crate::commands::deploy_binding::{
            advance_deploy_high_water, enforce_org_binding, record_org_binding,
        };
        use enclava_cli::keyring::{Member, OrgKeyring, Role, sign_keyring, store_trusted_owner};
        use enclava_cli::keys::UserSigningKey;
        use enclava_cli::tee_client::TeeClient;

        let _env = crate::commands::app::tests::isolated_state_env("http://127.0.0.1:1", false);
        let tee = TeeClient::from_config_url("https://tee.example.test/config")
            .with_verified_launch_identity_for_tests([0x22; 32], [0x11; 48]);
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();

        // The record the platform name implies: lowercase (the platform
        // lowercases app names), plus its mark.
        let mut descriptor = crate::commands::app::tests::pod_groups_descriptor_fixture();
        descriptor.app_name = "cd466s5path".to_string();
        let org_id = descriptor.org_id;
        record_org_binding(&paths, &org_id, "cd466s5path").unwrap();
        let mark = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };
        advance_deploy_high_water(&paths, &org_id, "cd466s5path", &mark).unwrap();

        // (i) the mixed-case name BINDS the lowercase record: the gate is
        // ON and the record's mark governs (red: Ok(None) - gates off).
        assert_eq!(
            enforce_org_binding(&paths, "Cd466S5Path", &org_id, false).unwrap(),
            Some(mark.clone()),
            "a mixed-case --app binds the lowercase record; the mark governs (left/right)"
        );

        // (ii) the mark is enforced through the same mixed-case name: a
        // much older org-signed deployment is refused (cap#373/#488).
        let older = TrustedDeploymentExpectation {
            deploy_id: "11111111-1111-1111-1111-111111111111".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: at(1000),
        };
        let binding = LaunchBinding {
            paths: &paths,
            org_id: &org_id,
            app_name: "Cd466S5Path",
            accept_deployment: None,
        };
        let refused = require_org_signed_launch(
            &tee,
            std::slice::from_ref(&older),
            Some(&mark),
            Some(&binding),
        )
        .expect_err("an older deployment is refused past the mark")
        .to_string();
        assert!(
            refused.contains("22222222-2222-2222-2222-222222222222"),
            "the refusal names the recorded mark: {refused}"
        );

        // (iii) the org-signed deployments the unlock looks up under the
        // mixed-case name: OUR descriptor binds (QA symptom reversed: "1
        // offered" becomes a binding), and a descriptor from another org is
        // still refused under the same name.
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        store_trusted_owner(&org_id, &owner.public).unwrap();
        let now = chrono::Utc::now();
        let keyring = sign_keyring(
            &owner,
            OrgKeyring {
                org_id,
                version: 1,
                members: [(&owner, Role::Owner), (&deployer, Role::Deployer)]
                    .into_iter()
                    .map(|(key, role)| Member {
                        user_id: key.user_id,
                        pubkey: key.public,
                        role,
                        added_at: now,
                    })
                    .collect(),
                updated_at: now,
            },
        );
        let endpoint = |descriptor: &enclava_cli::descriptor::DeploymentDescriptor| {
            let signed = enclava_cli::descriptor::sign(
                &deployer,
                descriptor.clone(),
                "cli:test".to_string(),
            );
            serde_json::from_value::<enclava_cli::api_types::UnlockEndpointResponse>(
                serde_json::json!({
                    "tee_url": "https://tee.example.test",
                    "unlock_endpoint": "https://tee.example.test/unlock",
                    "claim_endpoint": "https://tee.example.test/bootstrap/claim",
                    "org_keyring": {
                        "keyring_payload": keyring.keyring,
                        "signature": hex::encode(keyring.signature.to_bytes()),
                    },
                    "signed_deployments": [{
                        "descriptor_payload": signed.descriptor,
                        "descriptor_signature": hex::encode(signed.signature.to_bytes()),
                        "descriptor_signing_key_id": "cli:test",
                    }],
                }),
            )
            .unwrap()
        };
        let bound = org_signed_deployments(org_id, "Cd466S5Path", &endpoint(&descriptor)).unwrap();
        assert_eq!(
            bound,
            vec![
                enclava_cli::descriptor::trusted_deployment_expectation_from_descriptor(
                    &descriptor
                )
            ],
            "the mixed-case name binds the org-signed descriptor (left/right)"
        );
        let mut foreign = descriptor.clone();
        foreign.org_id = Uuid::new_v4();
        let refused = org_signed_deployments(org_id, "Cd466S5Path", &endpoint(&foreign))
            .expect_err("a descriptor from another org is refused")
            .to_string();
        assert!(
            refused.contains("no deployment for Cd466S5Path"),
            "the refusal names the app and the offered deployments: {refused}"
        );
    }
}
