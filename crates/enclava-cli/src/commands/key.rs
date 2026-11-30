use clap::{Args, Subcommand};
use ed25519_dalek::{Signature, VerifyingKey};
use enclava_common::crypto::owner_rotation_directive_bytes;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use super::ownership::secret_from_file_or_prompt;
use enclava_cli::api_client::ApiClient;
use enclava_cli::api_types::{
    BootstrapSigningServiceRequest, CurrentUserResponse, OrgKeyringResponse, PutOrgKeyringRequest,
    RegisterPublicKeyRequest, RotateOrgOwnerRequest,
};
use enclava_cli::config::{self, CliPaths};
use enclava_cli::keyring::{
    OrgKeyringEnvelope, Role, fingerprint, load_trusted_owner, rotate_trusted_owner, sign_keyring,
    single_member_keyring, store_keyring_envelope, store_trusted_owner, verify_keyring,
};
use enclava_cli::keys;

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Show local recovery and deploy key status
    Status(KeyStatusArgs),
    /// Export an encrypted recovery-seed backup
    Backup {
        /// Backup file path
        #[arg(long = "out", visible_alias = "output")]
        output: PathBuf,
        /// Organization name to use for backup metadata
        #[arg(long)]
        org: Option<String>,
        /// Overwrite an existing backup file
        #[arg(long)]
        force: bool,
        /// Read the passphrase for the new backup from a file (non-interactive; trailing newline trimmed). Replaces the passphrase prompt and its confirmation.
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
    },
    /// Restore an encrypted recovery-seed backup
    Restore {
        /// Backup file path
        input: Option<PathBuf>,
        /// Backup file path (legacy flag form)
        #[arg(long = "input")]
        input_file: Option<PathBuf>,
        /// Overwrite an existing local recovery seed
        #[arg(long)]
        force: bool,
        /// Read the passphrase of the existing backup from a file (non-interactive; trailing newline trimmed).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Create recoverable organization signing authority
    Setup {
        /// Encrypted recovery backup written before any remote authority change
        #[arg(long)]
        backup_out: PathBuf,
        /// Organization name or ID; defaults to the active organization
        #[arg(long)]
        org: Option<String>,
        /// Read the passphrase of an existing backup at --backup-out from a file (non-interactive; trailing newline trimmed).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read the passphrase for a newly written backup from a file (non-interactive; trailing newline trimmed). Replaces the passphrase prompt and its confirmation.
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
    },
    /// Rotate the organization owner key with an encrypted replacement backup
    RotateOwner {
        /// Encrypted replacement recovery backup (reused to retry an interrupted rotation)
        #[arg(long)]
        backup_out: PathBuf,
        /// Organization name or ID; defaults to the active organization
        #[arg(long)]
        org: Option<String>,
        /// Audit reason recorded with the rotation
        #[arg(long, default_value = "routine owner rotation")]
        reason: String,
        /// Skip the final interactive confirmation
        #[arg(long)]
        yes: bool,
        /// Read the passphrase of an existing replacement backup at --backup-out from a file (non-interactive; trailing newline trimmed).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read the passphrase for a newly written replacement backup from a file (non-interactive; trailing newline trimmed). Replaces the passphrase prompt and its confirmation.
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
    },
}

pub async fn run(cmd: KeyCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        KeyCommand::Status(args) => status(args).await,
        KeyCommand::Backup {
            output,
            org,
            force,
            new_passphrase_file,
        } => backup(output, org, force, new_passphrase_file.as_deref()).await,
        KeyCommand::Restore {
            input,
            input_file,
            force,
            passphrase_file,
        } => {
            let input = input.or(input_file).ok_or(
                "backup file is required, for example `enclava key restore enclava-recovery.json`",
            )?;
            restore(input, force, passphrase_file.as_deref()).await
        }
        KeyCommand::Setup {
            backup_out,
            org,
            passphrase_file,
            new_passphrase_file,
        } => {
            setup(
                backup_out,
                org,
                passphrase_file.as_deref(),
                new_passphrase_file.as_deref(),
            )
            .await
        }
        KeyCommand::RotateOwner {
            backup_out,
            org,
            reason,
            yes,
            passphrase_file,
            new_passphrase_file,
        } => {
            rotate_owner(
                backup_out,
                org,
                reason,
                yes,
                passphrase_file.as_deref(),
                new_passphrase_file.as_deref(),
            )
            .await
        }
    }
}

async fn current_user(
    paths: &CliPaths,
) -> Result<Option<(ApiClient, CurrentUserResponse)>, Box<dyn std::error::Error>> {
    let cli_config = config::load_config(paths)?;
    let creds = config::load_credentials(paths)?;
    if creds.auth_token().is_none() {
        return Ok(None);
    }
    let api = ApiClient::from_config(&cli_config, &creds);
    let me = api.get_current_user().await?;
    Ok(Some((api, me)))
}

fn parse_pubkey(hex_in: &str) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_in)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "pubkey must decode to 32 bytes")?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

fn keyring_envelope_from_response(
    response: &OrgKeyringResponse,
) -> Result<OrgKeyringEnvelope, Box<dyn std::error::Error>> {
    let sig_bytes: [u8; 64] = hex::decode(&response.signature)?
        .try_into()
        .map_err(|_| "API returned org keyring signature with invalid length")?;
    Ok(OrgKeyringEnvelope {
        keyring: serde::Deserialize::deserialize(&response.keyring_payload)?,
        signature: Signature::from_bytes(&sig_bytes),
        signing_pubkey: parse_pubkey(&response.signing_pubkey)?,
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

async fn upload_keyring(
    api: &ApiClient,
    org_name: &str,
    envelope: &OrgKeyringEnvelope,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = api
        .put_org_keyring(
            org_name,
            &PutOrgKeyringRequest {
                version: envelope.keyring.version,
                keyring_payload: serde_json::to_value(&envelope.keyring)?,
                signature: hex::encode(envelope.signature.to_bytes()),
                signing_pubkey: hex::encode(envelope.signing_pubkey.to_bytes()),
            },
        )
        .await?;
    Ok(())
}

/// Re-upload the exact fields the server previously accepted. The typed
/// envelope round-trip can drop unsigned unknown fields or change
/// pubkey/timestamp encodings, which the PUT existing-version check then
/// rejects as a conflict even though the keyring is semantically identical.
async fn replay_accepted_keyring(
    api: &ApiClient,
    org_name: &str,
    accepted: OrgKeyringResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = api
        .put_org_keyring(
            org_name,
            &PutOrgKeyringRequest {
                version: accepted.version,
                keyring_payload: accepted.keyring_payload,
                signature: accepted.signature,
                signing_pubkey: accepted.signing_pubkey,
            },
        )
        .await?;
    Ok(())
}

// Preserve setup on installations where the optional signing service returns
// 503; completing key setup does not certify signing-service readiness.
async fn bootstrap_signing_service(
    api: &ApiClient,
    org_name: &str,
    signing_pubkey: &VerifyingKey,
) -> Result<(), Box<dyn std::error::Error>> {
    match api
        .bootstrap_signing_service_owner(
            org_name,
            &BootstrapSigningServiceRequest {
                owner_pubkey_hex: hex::encode(signing_pubkey.to_bytes()),
            },
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(enclava_cli::api_client::ApiError::Api { status: 503, .. }) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn keyring_has_owner(envelope: &OrgKeyringEnvelope, public: &VerifyingKey) -> bool {
    let public = public.to_bytes();
    envelope
        .keyring
        .members
        .iter()
        .any(|member| member.pubkey.to_bytes() == public && matches!(member.role, Role::Owner))
}

async fn verify_or_initialize_remote_keyring(
    api: &ApiClient,
    me: &CurrentUserResponse,
    seed: &[u8; 32],
    require_write_confirmation: bool,
) -> Result<(Uuid, String, String), Box<dyn std::error::Error>> {
    let user_id = Uuid::parse_str(&me.user_id)?;
    let org_id = Uuid::parse_str(&me.active_org.id)?;
    let org_name = me.active_org.name.clone();
    let owner = keys::derive_org_owner_key(user_id, org_id, seed)?;
    register_public_key(api, &owner.public).await?;

    match api.get_org_keyring(&org_name).await {
        Ok(response) => {
            let envelope = keyring_envelope_from_response(&response)?;
            verify_keyring(&envelope, &envelope.signing_pubkey)?;
            if !keyring_has_owner(&envelope, &owner.public) {
                return Err(format!(
                    "restored seed derives owner key {}, but that key is not an owner in the remote keyring for {org_name} ({org_id})",
                    fingerprint(&owner.public)
                )
                .into());
            }
            // Restoring verified key material must not require keyring write authority.
            // Setup confirms keyring publication before persisting local authority.
            if require_write_confirmation {
                replay_accepted_keyring(api, &org_name, response).await?;
                // Bootstrap the envelope's signing owner: with a shared
                // keyring the local key can be another authorized owner.
                bootstrap_signing_service(api, &org_name, &envelope.signing_pubkey).await?;
            }
            store_trusted_owner(&org_id, &envelope.signing_pubkey)?;
            store_keyring_envelope(&org_id, &envelope)?;
            Ok((org_id, org_name, fingerprint(&owner.public)))
        }
        Err(enclava_cli::api_client::ApiError::Api { status: 404, .. }) => {
            if me.active_org.role != "owner" {
                return Err("only an organization owner can create a missing org keyring".into());
            }
            let keyring = single_member_keyring(org_id, 1, &owner, Role::Owner, chrono::Utc::now());
            let envelope = sign_keyring(&owner, keyring);
            upload_keyring(api, &org_name, &envelope).await?;
            bootstrap_signing_service(api, &org_name, &envelope.signing_pubkey).await?;
            // Pin only authority CAP accepted. A concurrent team owner may win
            // the first upload, in which case this setup must leave no losing
            // local trust state behind.
            store_trusted_owner(&org_id, &owner.public)?;
            store_keyring_envelope(&org_id, &envelope)?;
            Ok((org_id, org_name, fingerprint(&owner.public)))
        }
        Err(err) => Err(err.into()),
    }
}

#[derive(Args)]
pub struct KeyStatusArgs {
    /// Print machine-readable JSON on stdout instead of the human report
    #[arg(long)]
    pub json: bool,
}

/// Machine-readable local key status with a stable shape — every key always
/// present; values whose check did not run (no seed, no session, lookup
/// failed) are `null`, never a value that reads as a verified result (the
/// `status --json` contract).
fn key_status_json_payload(
    seed_present: bool,
    seed_fingerprint: Option<String>,
    active_org: Option<(String, String)>,
    owner_key_fingerprint: Option<String>,
    keyring_trust: Option<&str>,
    stored_mnemonics: Option<(usize, Vec<String>)>,
) -> serde_json::Value {
    serde_json::json!({
        "recovery_seed": { "present": seed_present, "fingerprint": seed_fingerprint },
        "active_org": active_org.map(|(name, id)| serde_json::json!({ "name": name, "id": id })),
        "owner_key_fingerprint": owner_key_fingerprint,
        "keyring_trust": keyring_trust,
        "stored_recovery_mnemonics": stored_mnemonics.map(|(count, apps)| {
            serde_json::json!({ "count": count, "apps": apps })
        }),
    })
}

async fn status(args: KeyStatusArgs) -> Result<(), Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let seed = keys::load_recovery_seed(&paths)?;

    if args.json {
        let seed_fingerprint = seed.as_ref().map(keys::seed_fingerprint);
        let mut active_org = None;
        let mut owner_key_fingerprint = None;
        let mut keyring_trust = None;
        let mut stored_mnemonics = None;
        if let Some(seed) = &seed
            && let Some((_api, me)) = current_user(&paths).await?
        {
            let user_id = Uuid::parse_str(&me.user_id)?;
            let org_id = Uuid::parse_str(&me.active_org.id)?;
            let org_name = me.active_org.name.clone();
            let owner = keys::derive_org_owner_key(user_id, org_id, seed)?;
            active_org = Some((org_name.clone(), me.active_org.id.clone()));
            owner_key_fingerprint = Some(fingerprint(&owner.public));
            if let Some(trusted) = load_trusted_owner(&org_id)? {
                keyring_trust = Some(if trusted.to_bytes() == owner.public.to_bytes() {
                    "matches_local_trusted_owner"
                } else {
                    "does_not_match_local_trusted_owner"
                });
            }
            stored_mnemonics = keys::list_app_mnemonics(&paths, &org_name)
                .ok()
                .map(|mnemonics| {
                    let apps: Vec<String> = mnemonics.iter().map(|(a, _)| a.clone()).collect();
                    (apps.len(), apps)
                });
        }
        let payload = key_status_json_payload(
            seed.is_some(),
            seed_fingerprint,
            active_org,
            owner_key_fingerprint,
            keyring_trust,
            stored_mnemonics,
        );
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    match seed {
        Some(seed) => {
            println!("Recovery seed: present");
            println!("Seed fingerprint: {}", keys::seed_fingerprint(&seed));
            if let Some((_api, me)) = current_user(&paths).await? {
                let user_id = Uuid::parse_str(&me.user_id)?;
                let org_id = Uuid::parse_str(&me.active_org.id)?;
                let org_name = me.active_org.name;
                let owner = keys::derive_org_owner_key(user_id, org_id, &seed)?;
                println!("Active org: {org_name} ({org_id})");
                println!("Owner key fingerprint: {}", fingerprint(&owner.public));
                if let Some(trusted) = load_trusted_owner(&org_id)? {
                    let state = if trusted.to_bytes() == owner.public.to_bytes() {
                        "matches local trusted owner"
                    } else {
                        "does not match local trusted owner"
                    };
                    println!("Keyring trust: {state}");
                }
                let stored_mnemonics =
                    keys::list_app_mnemonics(&paths, &org_name).unwrap_or_default();
                if stored_mnemonics.is_empty() {
                    println!("Stored recovery mnemonics: none");
                } else {
                    let apps: Vec<&str> =
                        stored_mnemonics.iter().map(|(a, _)| a.as_str()).collect();
                    println!(
                        "Stored recovery mnemonics: {} app(s) — {}",
                        stored_mnemonics.len(),
                        apps.join(", ")
                    );
                }
            }
            println!(
                "Note: `key backup` covers deploy keys plus any mnemonics stored at deploy/claim time (default). Keep the backup off this machine and create a new one after each claim."
            );
        }
        None => {
            println!("Recovery seed: missing");
            println!(
                "Run `enclava key backup --output <file>` after login or deploy setup to create one."
            );
        }
    }
    Ok(())
}

fn logged_out_backup_metadata(
    org: Option<String>,
) -> (keys::RecoveryBackupMetadata, Option<String>) {
    (
        keys::RecoveryBackupMetadata {
            org_name: org.clone(),
            ..keys::RecoveryBackupMetadata::default()
        },
        org,
    )
}

fn ensure_backup_org_matches_active_org(
    backup_org_id: Option<&str>,
    backup_org_name: Option<&str>,
    active_org_id: &str,
    active_org_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(backup_org_id) = backup_org_id
        && backup_org_id != active_org_id
    {
        return Err(format!(
            "backup is for org {backup_org_id}, but active org is {active_org_name} ({active_org_id})"
        )
        .into());
    }
    if let Some(backup_org_name) = backup_org_name
        && backup_org_name != active_org_name
    {
        return Err(format!(
            "backup is for org {backup_org_name}, but active org is {active_org_name} ({active_org_id})"
        )
        .into());
    }
    Ok(())
}

fn ensure_mnemonic_restore_will_not_overwrite(
    paths: &CliPaths,
    org_name: &str,
    mnemonics: &[keys::RecoveryBackupMnemonic],
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if force {
        return Ok(());
    }

    for mnemonic in mnemonics {
        if let Some(existing) = keys::load_app_mnemonic(paths, org_name, &mnemonic.app)?
            && existing != mnemonic.mnemonic
        {
            let path = keys::app_mnemonic_path(paths, org_name, &mnemonic.app);
            return Err(format!(
                "{} already contains a different recovery mnemonic for {}; pass --force to overwrite it after verifying this backup is current",
                path.display(),
                mnemonic.app
            )
            .into());
        }
    }
    Ok(())
}

fn restore_app_mnemonics(
    paths: &CliPaths,
    org_name: &str,
    mnemonics: &[keys::RecoveryBackupMnemonic],
) -> Result<(), Box<dyn std::error::Error>> {
    for mnemonic in mnemonics {
        keys::store_app_mnemonic(paths, org_name, &mnemonic.app, &mnemonic.mnemonic)?;
    }
    Ok(())
}

async fn backup(
    output: PathBuf,
    org: Option<String>,
    force: bool,
    new_passphrase_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if output.exists() && !force {
        return Err(format!(
            "backup file {} already exists; pass --force to overwrite it",
            output.display()
        )
        .into());
    }
    let paths = CliPaths::resolve()?;
    let seed = keys::load_or_create_recovery_seed(&paths)?;
    let (metadata, backup_org_name) = if let Some((_api, me)) = current_user(&paths).await? {
        if let Some(requested_org) = org.as_deref()
            && requested_org != me.active_org.name
            && requested_org != me.active_org.id
        {
            return Err(format!(
                "requested backup org {requested_org} does not match active org {} ({})",
                me.active_org.name, me.active_org.id
            )
            .into());
        }
        let user_id = Uuid::parse_str(&me.user_id)?;
        let org_id = Uuid::parse_str(&me.active_org.id)?;
        let owner = keys::derive_org_owner_key(user_id, org_id, &seed)?;
        let active_name = me.active_org.name.clone();
        (
            keys::RecoveryBackupMetadata {
                org_id: Some(me.active_org.id),
                org_name: Some(active_name.clone()),
                owner_fingerprint: Some(fingerprint(&owner.public)),
            },
            Some(active_name),
        )
    } else {
        if org.is_none() {
            let mnemonic_orgs = keys::list_app_mnemonic_orgs(&paths)?;
            if !mnemonic_orgs.is_empty() {
                return Err(format!(
                    "stored recovery mnemonics exist for org(s) {}; run `enclava key backup --org <org>` or login before backing up so they are not omitted",
                    mnemonic_orgs.join(", ")
                )
                .into());
            }
        }
        logged_out_backup_metadata(org)
    };
    let mnemonics: Vec<keys::RecoveryBackupMnemonic> = match backup_org_name.as_deref() {
        Some(org_name) => keys::list_app_mnemonics(&paths, org_name)?
            .into_iter()
            .map(|(app, mnemonic)| keys::RecoveryBackupMnemonic { app, mnemonic })
            .collect(),
        None => Vec::new(),
    };
    let passphrase = secret_from_file_or_prompt(
        new_passphrase_file,
        "passphrase",
        "Backup passphrase",
        Some(("Confirm backup passphrase", "Passphrases do not match")),
        "--new-passphrase-file",
    )?;
    let backup =
        keys::encrypt_recovery_backup_with_metadata(&seed, &passphrase, metadata, &mnemonics)?;
    let raw = serde_json::to_vec_pretty(&backup)?;
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Owner-only from birth on every platform; the parent directory is the
    // user's chosen output location and is deliberately left untouched.
    keys::write_secret_file(&output, &raw)?;
    println!("Encrypted recovery backup written to {}", output.display());
    println!("Seed fingerprint: {}", keys::seed_fingerprint(&seed));
    if mnemonics.is_empty() {
        println!(
            "Note: no recovery mnemonics are stored locally; this backup covers deploy keys only. Store a mnemonic at deploy/claim time (default) to back it up too."
        );
    } else {
        let apps: Vec<&str> = mnemonics.iter().map(|m| m.app.as_str()).collect();
        println!(
            "This backup covers deploy keys plus storage recovery for {} app(s): {}",
            mnemonics.len(),
            apps.join(", ")
        );
    }
    Ok(())
}

async fn restore(
    input: PathBuf,
    force: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let raw = std::fs::read_to_string(&input)?;
    let backup: keys::RecoveryBackup = serde_json::from_str(&raw)?;
    let passphrase = secret_from_file_or_prompt(
        passphrase_file,
        "passphrase",
        "Backup passphrase",
        None,
        "--passphrase-file",
    )?;
    let keys::DecryptedBackup { seed, mnemonics } =
        keys::decrypt_recovery_backup(&backup, &passphrase)?;
    let existing_seed = keys::load_recovery_seed(&paths)?;
    if let Some(existing) = existing_seed
        && existing != seed
        && !force
    {
        return Err(format!(
            "{} already contains a different recovery seed; pass --force to overwrite it after verifying this backup is the one you intend to use",
            paths.recovery_seed.display()
        )
        .into());
    }
    let (api, me) = current_user(&paths)
        .await?
        .ok_or("restore requires an active platform session; run `enclava login` first")?;
    ensure_backup_org_matches_active_org(
        backup.org_id.as_deref(),
        backup.org_name.as_deref(),
        &me.active_org.id,
        &me.active_org.name,
    )?;
    let (_org_id, org_name, owner_fingerprint) =
        verify_or_initialize_remote_keyring(&api, &me, &seed, false).await?;
    ensure_mnemonic_restore_will_not_overwrite(&paths, &org_name, &mnemonics, force)?;

    if existing_seed == Some(seed) {
        println!(
            "Recovery seed already present at {}",
            paths.recovery_seed.display()
        );
    } else {
        keys::store_seed_at(&paths.recovery_seed, &seed, force)?;
        println!(
            "Recovery seed restored to {}",
            paths.recovery_seed.display()
        );
    }
    println!("Seed fingerprint: {}", keys::seed_fingerprint(&seed));
    println!("Verified owner key for {org_name}: {owner_fingerprint}");
    if mnemonics.is_empty() {
        println!("Note: this backup contained no stored recovery mnemonics (deploy keys only).");
    } else {
        restore_app_mnemonics(&paths, &org_name, &mnemonics)?;
        let apps: Vec<&str> = mnemonics.iter().map(|m| m.app.as_str()).collect();
        println!(
            "Restored storage recovery mnemonic(s) for {} app(s): {}",
            mnemonics.len(),
            apps.join(", ")
        );
    }
    Ok(())
}

fn active_org_matches(
    requested: Option<&str>,
    me: &CurrentUserResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(requested) = requested
        && requested != me.active_org.name
        && requested != me.active_org.id
    {
        return Err(format!(
            "requested org {requested} does not match active org {} ({})",
            me.active_org.name, me.active_org.id
        )
        .into());
    }
    Ok(())
}

fn stored_mnemonics(
    paths: &CliPaths,
    org_name: &str,
) -> Result<Vec<keys::RecoveryBackupMnemonic>, Box<dyn std::error::Error>> {
    Ok(keys::list_app_mnemonics(paths, org_name)?
        .into_iter()
        .map(|(app, mnemonic)| keys::RecoveryBackupMnemonic { app, mnemonic })
        .collect())
}

fn write_encrypted_backup(
    output: &Path,
    seed: &[u8; 32],
    passphrase: &str,
    me: &CurrentUserResponse,
    owner: &VerifyingKey,
    mnemonics: &[keys::RecoveryBackupMnemonic],
) -> Result<(), Box<dyn std::error::Error>> {
    let backup = keys::encrypt_recovery_backup_with_metadata(
        seed,
        passphrase,
        keys::RecoveryBackupMetadata {
            org_id: Some(me.active_org.id.clone()),
            org_name: Some(me.active_org.name.clone()),
            owner_fingerprint: Some(fingerprint(owner)),
        },
        mnemonics,
    )?;
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    keys::write_secret_file(output, &serde_json::to_vec_pretty(&backup)?)?;
    Ok(())
}

async fn setup(
    backup_out: PathBuf,
    org: Option<String>,
    passphrase_file: Option<&Path>,
    new_passphrase_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let (api, me) = current_user(&paths)
        .await?
        .ok_or("signing setup requires an active platform session; run `enclava login` first")?;
    active_org_matches(org.as_deref(), &me)?;
    if me.active_org.role != "owner" {
        return Err("only an organization owner can create signing authority".into());
    }
    let user_id = Uuid::parse_str(&me.user_id)?;
    let org_id = Uuid::parse_str(&me.active_org.id)?;
    let existing_seed = keys::load_recovery_seed(&paths)?;
    let seed = if backup_out.exists() {
        let backup: keys::RecoveryBackup =
            serde_json::from_str(&std::fs::read_to_string(&backup_out)?)?;
        ensure_backup_org_matches_active_org(
            backup.org_id.as_deref(),
            backup.org_name.as_deref(),
            &me.active_org.id,
            &me.active_org.name,
        )?;
        // An interrupted first run leaves the just-written backup here; it was
        // encrypted with --new-passphrase-file, so a retry that only repeats
        // that flag can still decrypt it (crash-safe retry for automation).
        let passphrase = secret_from_file_or_prompt(
            passphrase_file.or(new_passphrase_file),
            "passphrase",
            "Backup passphrase",
            None,
            "--passphrase-file",
        )?;
        keys::decrypt_recovery_backup(&backup, &passphrase)?.seed
    } else {
        let seed = match existing_seed {
            Some(seed) => seed,
            None => keys::generate_recovery_seed()?,
        };
        let owner = keys::derive_org_owner_key(user_id, org_id, &seed)?;
        let passphrase = secret_from_file_or_prompt(
            new_passphrase_file,
            "passphrase",
            "Backup passphrase",
            Some(("Confirm backup passphrase", "Passphrases do not match")),
            "--new-passphrase-file",
        )?;
        write_encrypted_backup(
            &backup_out,
            &seed,
            &passphrase,
            &me,
            &owner.public,
            &stored_mnemonics(&paths, &me.active_org.name)?,
        )?;
        println!(
            "Encrypted recovery backup written to {}",
            backup_out.display()
        );
        seed
    };
    if existing_seed.is_some_and(|existing| existing != seed) {
        return Err(format!(
            "{} contains a different recovery seed; use a backup of the current seed or move the local state aside after verifying it",
            paths.recovery_seed.display()
        )
        .into());
    }
    let (_, org_name, owner_fingerprint) =
        verify_or_initialize_remote_keyring(&api, &me, &seed, true).await?;
    if existing_seed.is_none() {
        // Install restored/new authority only after the remote keyring accepts it.
        // A stale backup must not poison local state and block a corrected retry.
        keys::store_seed_at(&paths.recovery_seed, &seed, false)?;
    }
    println!("Signing authority is ready for {org_name}.");
    println!("Owner fingerprint: {owner_fingerprint}");
    println!(
        "Keep {} offline; Enclava cannot reconstruct this authority.",
        backup_out.display()
    );
    Ok(())
}

fn finalize_local_owner_rotation(
    paths: &CliPaths,
    org_id: Uuid,
    current: &VerifyingKey,
    replacement: &VerifyingKey,
    replacement_seed: &[u8; 32],
    envelope: &OrgKeyringEnvelope,
) -> Result<(), Box<dyn std::error::Error>> {
    match load_trusted_owner(&org_id)? {
        Some(trusted) if trusted.to_bytes() == current.to_bytes() => {
            rotate_trusted_owner(&org_id, current, replacement)?;
        }
        Some(trusted) if trusted.to_bytes() == replacement.to_bytes() => {}
        _ => return Err("local trusted owner does not match current or replacement key".into()),
    }
    store_keyring_envelope(&org_id, envelope)?;
    // Persist the seed last. An interrupted command can retry with the replacement backup.
    keys::store_seed_at(&paths.recovery_seed, replacement_seed, true)?;
    Ok(())
}

async fn rotate_owner(
    backup_out: PathBuf,
    org: Option<String>,
    reason: String,
    yes: bool,
    passphrase_file: Option<&Path>,
    new_passphrase_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if reason.trim().is_empty() {
        return Err("rotation reason cannot be empty".into());
    }
    let paths = CliPaths::resolve()?;
    let current_seed = keys::load_recovery_seed(&paths)?.ok_or(
        "owner rotation requires a local recovery seed; restore your current backup first",
    )?;
    let (api, me) = current_user(&paths)
        .await?
        .ok_or("owner rotation requires an active platform session; run `enclava login` first")?;
    active_org_matches(org.as_deref(), &me)?;
    let user_id = Uuid::parse_str(&me.user_id)?;
    let org_id = Uuid::parse_str(&me.active_org.id)?;
    let current_owner = keys::derive_org_owner_key(user_id, org_id, &current_seed)?;

    let replacement_seed = if backup_out.exists() {
        let backup: keys::RecoveryBackup =
            serde_json::from_str(&std::fs::read_to_string(&backup_out)?)?;
        ensure_backup_org_matches_active_org(
            backup.org_id.as_deref(),
            backup.org_name.as_deref(),
            &me.active_org.id,
            &me.active_org.name,
        )?;
        // Same crash-safe retry as setup: an interrupted rotation leaves the
        // replacement backup, encrypted with --new-passphrase-file.
        let passphrase = secret_from_file_or_prompt(
            passphrase_file.or(new_passphrase_file),
            "passphrase",
            "Backup passphrase",
            None,
            "--passphrase-file",
        )?;
        keys::decrypt_recovery_backup(&backup, &passphrase)?.seed
    } else {
        let seed = keys::generate_recovery_seed()?;
        let replacement = keys::derive_org_owner_key(user_id, org_id, &seed)?;
        let passphrase = secret_from_file_or_prompt(
            new_passphrase_file,
            "passphrase",
            "Backup passphrase",
            Some(("Confirm backup passphrase", "Passphrases do not match")),
            "--new-passphrase-file",
        )?;
        write_encrypted_backup(
            &backup_out,
            &seed,
            &passphrase,
            &me,
            &replacement.public,
            &stored_mnemonics(&paths, &me.active_org.name)?,
        )?;
        println!(
            "Encrypted replacement recovery backup written to {}",
            backup_out.display()
        );
        seed
    };
    let replacement_owner = keys::derive_org_owner_key(user_id, org_id, &replacement_seed)?;
    let remote_response = api.get_org_keyring(&me.active_org.name).await?;
    let remote = keyring_envelope_from_response(&remote_response)?;
    if current_owner.public == replacement_owner.public {
        verify_keyring(&remote, &current_owner.public)?;
        if !keyring_has_owner(&remote, &current_owner.public) {
            return Err(
                "remote keyring does not contain the owner derived from this backup".into(),
            );
        }
        replay_accepted_keyring(&api, &me.active_org.name, remote_response).await?;
        println!(
            "The backup and active owner already match; no rotation was needed. Use a new backup path to start another rotation."
        );
        return Ok(());
    }
    if remote.signing_pubkey == replacement_owner.public {
        verify_keyring(&remote, &replacement_owner.public)?;
        if !keyring_has_owner(&remote, &replacement_owner.public) {
            return Err("remote keyring does not contain the replacement owner".into());
        }
        replay_accepted_keyring(&api, &me.active_org.name, remote_response).await?;
        finalize_local_owner_rotation(
            &paths,
            org_id,
            &current_owner.public,
            &replacement_owner.public,
            &replacement_seed,
            &remote,
        )?;
        println!("Owner rotation was already accepted; local recovery state is now current.");
        return Ok(());
    }
    verify_keyring(&remote, &current_owner.public)?;
    if load_trusted_owner(&org_id)?.map(|key| key.to_bytes())
        != Some(current_owner.public.to_bytes())
    {
        return Err("current owner does not match the locally pinned owner".into());
    }

    let owner_members: Vec<_> = remote
        .keyring
        .members
        .iter()
        .filter(|member| {
            member.pubkey == current_owner.public && matches!(member.role, Role::Owner)
        })
        .collect();
    if owner_members.len() != 1 {
        return Err("current keyring does not contain exactly one pinned owner entry".into());
    }
    if !yes {
        super::interactive::require_prompt(
            "pass --yes to rotate the owner key without confirmation",
        )?;
        if !dialoguer::Confirm::new()
            .with_prompt(format!(
                "Rotate owner key for {}? The encrypted replacement backup must remain available",
                me.active_org.name
            ))
            .default(false)
            .interact()?
        {
            return Err("owner rotation cancelled; no remote authority was changed".into());
        }
    }

    // The witness requirement is checked BEFORE the replacement key is
    // registered (round-2 review): registration persists the public key on
    // the account, and a rotation rejected for the missing witness would
    // otherwise leave a registered key the owner never rotated to.
    let base_keyring_version = i64::try_from(remote_response.version)?;
    let base_keyring_created_at = remote_response.created_at.ok_or_else(|| {
        anyhow::anyhow!(
            "the server did not report the base keyring's creation witness: the API \
             predates the owner-rotation directive contract (#188), so it cannot verify \
             this rotation — upgrade the server, then retry"
        )
    })?;
    register_public_key(&api, &replacement_owner.public).await?;
    let mut next = remote.keyring.clone();
    next.version += 1;
    next.updated_at = chrono::Utc::now();
    for member in &mut next.members {
        if member.pubkey == current_owner.public && matches!(member.role, Role::Owner) {
            member.pubkey = replacement_owner.public;
        }
    }
    let next = sign_keyring(&replacement_owner, next);
    // Directive binding (issue #188): the superseded keyring version and
    // its creation witness, exactly as the API stored and reported them.
    // The witness is server-assigned at version insertion, so a directive
    // covering it provably post-dates the version it supersedes.
    let signed_at = chrono::Utc::now();
    let directive = owner_rotation_directive_bytes(
        org_id,
        &current_owner.public.to_bytes(),
        &replacement_owner.public.to_bytes(),
        base_keyring_version,
        base_keyring_created_at,
        signed_at,
        reason.trim(),
    );
    let response = api
        .rotate_org_owner(
            &me.active_org.name,
            &RotateOrgOwnerRequest {
                version: next.keyring.version,
                keyring_payload: serde_json::to_value(&next.keyring)?,
                signature: hex::encode(next.signature.to_bytes()),
                replacement_signing_pubkey: hex::encode(replacement_owner.public.to_bytes()),
                current_signing_pubkey: hex::encode(current_owner.public.to_bytes()),
                base_keyring_version,
                base_keyring_created_at: base_keyring_created_at.to_rfc3339(),
                signed_at: signed_at.to_rfc3339(),
                reason: reason.trim().to_string(),
                rotation_signature: hex::encode(current_owner.sign(&directive).to_bytes()),
            },
        )
        .await?;
    let expected_fingerprint = hex::encode(Sha256::digest(replacement_owner.public.to_bytes()));
    if response.org_id != me.active_org.id
        || response.state != "ready"
        || response.keyring_version != next.keyring.version
        || response.owner_fingerprint != expected_fingerprint
    {
        return Err("rotation response did not confirm the requested replacement owner".into());
    }
    finalize_local_owner_rotation(
        &paths,
        org_id,
        &current_owner.public,
        &replacement_owner.public,
        &replacement_seed,
        &next,
    )?;
    println!("Owner key rotated for {}.", me.active_org.name);
    println!("Replacement owner fingerprint: {expected_fingerprint}");
    println!(
        "Keep {} and your previous backup offline until a fresh login and deploy both succeed.",
        backup_out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_status_json_payload_is_stable_with_nulls_for_unrun_checks() {
        // Logged out, no seed: every check that did not run reads `null`,
        // never as a verified result.
        let payload = key_status_json_payload(false, None, None, None, None, None);
        assert_eq!(
            payload["recovery_seed"]["present"],
            serde_json::json!(false)
        );
        assert_eq!(
            payload["recovery_seed"]["fingerprint"],
            serde_json::Value::Null
        );
        assert_eq!(payload["active_org"], serde_json::Value::Null);
        assert_eq!(payload["owner_key_fingerprint"], serde_json::Value::Null);
        assert_eq!(payload["keyring_trust"], serde_json::Value::Null);
        assert_eq!(
            payload["stored_recovery_mnemonics"],
            serde_json::Value::Null
        );

        // Full state: all keys present, empty mnemonic list is verified empty.
        let payload = key_status_json_payload(
            true,
            Some("fp".to_string()),
            Some(("org".to_string(), "id".to_string())),
            Some("owner-fp".to_string()),
            Some("matches_local_trusted_owner"),
            Some((0, vec![])),
        );
        assert_eq!(payload["recovery_seed"]["present"], serde_json::json!(true));
        assert_eq!(
            payload["recovery_seed"]["fingerprint"],
            serde_json::json!("fp")
        );
        assert_eq!(payload["active_org"]["name"], serde_json::json!("org"));
        assert_eq!(payload["active_org"]["id"], serde_json::json!("id"));
        assert_eq!(
            payload["keyring_trust"],
            serde_json::json!("matches_local_trusted_owner")
        );
        assert_eq!(
            payload["stored_recovery_mnemonics"],
            serde_json::json!({ "count": 0, "apps": [] })
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_mnemonics_requires_force_before_overwriting_different_existing_value() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
        keys::store_app_mnemonic(&paths, "org-a", "shell", "newer mnemonic").unwrap();
        let mnemonics = vec![keys::RecoveryBackupMnemonic {
            app: "shell".to_string(),
            mnemonic: "older mnemonic".to_string(),
        }];

        assert!(
            ensure_mnemonic_restore_will_not_overwrite(&paths, "org-a", &mnemonics, false).is_err()
        );
        assert_eq!(
            keys::load_app_mnemonic(&paths, "org-a", "shell").unwrap(),
            Some("newer mnemonic".to_string())
        );

        ensure_mnemonic_restore_will_not_overwrite(&paths, "org-a", &mnemonics, true).unwrap();
        restore_app_mnemonics(&paths, "org-a", &mnemonics).unwrap();
        assert_eq!(
            keys::load_app_mnemonic(&paths, "org-a", "shell").unwrap(),
            Some("older mnemonic".to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_mnemonics_allows_matching_existing_value_without_force() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().to_path_buf()).unwrap();
        keys::store_app_mnemonic(&paths, "org-a", "shell", "same mnemonic").unwrap();
        let mnemonics = vec![keys::RecoveryBackupMnemonic {
            app: "shell".to_string(),
            mnemonic: "same mnemonic".to_string(),
        }];

        ensure_mnemonic_restore_will_not_overwrite(&paths, "org-a", &mnemonics, false).unwrap();
        restore_app_mnemonics(&paths, "org-a", &mnemonics).unwrap();
        assert_eq!(
            keys::load_app_mnemonic(&paths, "org-a", "shell").unwrap(),
            Some("same mnemonic".to_string())
        );
    }

    #[test]
    fn restore_rejects_backup_org_name_mismatch() {
        assert!(
            ensure_backup_org_matches_active_org(
                None,
                Some("org-a"),
                "22222222-2222-2222-2222-222222222222",
                "org-b",
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_mnemonics_reject_invalid_app_name_before_writing() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(tmp.path().join("state")).unwrap();
        let mnemonics = vec![keys::RecoveryBackupMnemonic {
            app: "../escape".to_string(),
            mnemonic: "older mnemonic".to_string(),
        }];

        assert!(restore_app_mnemonics(&paths, "org-a", &mnemonics).is_err());
        assert!(!tmp.path().join("state/keys/escape.mnemonic").exists());
        assert!(!tmp.path().join("escape.mnemonic").exists());
    }
}
