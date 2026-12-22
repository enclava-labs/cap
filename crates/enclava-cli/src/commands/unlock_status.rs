//! `enclava unlock-status`: which apps are locked, and how far this machine
//! can prove it.
//!
//! The lock state comes from the app's TEE, read over an attested channel.
//! A row is `verified` only when that TEE also runs a deployment the
//! organization signed, which is the same proof `enclava unlock` requires
//! before it sends a password. Anything weaker is still shown, marked
//! unverified with the reason, so a locked app is not hidden by a missing
//! owner-key pin or an unreachable TEE.

use std::time::Duration;

use clap::Args;
use futures::StreamExt as _;
use serde::Serialize;
use uuid::Uuid;

use enclava_cli::api_client::ApiClient;
use enclava_cli::api_types::UnlockEndpointResponse;
use enclava_cli::config::{self, CliPaths};
use enclava_cli::descriptor::TrustedDeploymentExpectation;
use enclava_cli::tee_client::{TeeClient, VerifiedSnpLaunchIdentity};

/// One app's TEE read (attestation plus `/status`) may take this long before
/// the row falls back to what the platform reports; that read gets as long.
const READ_BUDGET: Duration = Duration::from_secs(30);
/// Attestation fetches AMD certificates per app, so a large organization is
/// read a few apps at a time.
const CONCURRENT_APPS: usize = 4;
const NOTE_MAX_CHARS: usize = 240;

#[derive(Args)]
pub struct UnlockStatusArgs {
    /// App to report (repeatable). Defaults to every app in the organization.
    #[arg(long = "app", value_name = "NAME")]
    pub apps: Vec<String>,
    /// Print machine-readable JSON on stdout instead of the table
    #[arg(long)]
    pub json: bool,
}

/// The attestation proxy's ownership vocabulary. Anything else, from the TEE
/// or the platform, renders as `unknown`, so a remote string never reaches
/// the terminal as a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum LockState {
    Locked,
    Unlocking,
    Unlocked,
    Unclaimed,
    Error,
    Unknown,
}

impl LockState {
    fn parse(raw: &str) -> Self {
        match raw {
            "locked" => Self::Locked,
            "unlocking" => Self::Unlocking,
            "unlocked" => Self::Unlocked,
            "unclaimed" => Self::Unclaimed,
            "error" => Self::Error,
            _ => Self::Unknown,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Unlocking => "unlocking",
            Self::Unlocked => "unlocked",
            Self::Unclaimed => "unclaimed",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Source {
    /// Read from the TEE over an attested channel.
    Tee,
    /// The platform's own read of the TEE, relayed by the API.
    Platform,
}

/// One app's row. Every key is always present in `--json`; `verified` is the
/// only field that says the state is proven.
#[derive(Debug, Serialize)]
struct AppLockStatus {
    app: String,
    state: LockState,
    /// True only when `state` was read from an attested TEE that runs a
    /// deployment signed by this organization.
    verified: bool,
    source: Option<Source>,
    /// The org-signed deployment the TEE runs, when verified.
    deploy_id: Option<String>,
    /// Why the state is unverified or unknown.
    reason: Option<String>,
    /// The command that resolves a verified state needing the owner.
    action: Option<String>,
}

#[derive(Debug, Serialize)]
struct UnlockStatusReport {
    org: String,
    org_id: Uuid,
    owner_key_trusted: bool,
    apps: Vec<AppLockStatus>,
}

/// Bound remote or error text before it is rendered: control characters
/// (terminal escapes included) are dropped and the length is capped.
fn plain(text: impl std::fmt::Display) -> String {
    text.to_string()
        .chars()
        .filter(|c| !c.is_control())
        .take(NOTE_MAX_CHARS)
        .collect()
}

pub async fn run(args: UnlockStatusArgs) -> Result<(), Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let api = ApiClient::from_config(
        &config::load_config(&paths)?,
        &config::load_credentials(&paths)?,
    );
    let org = super::app::resolve_current_user_org(&api).await?;
    let owner_key_trusted = enclava_cli::keyring::load_trusted_owner(&org.org_id)?.is_some();

    let mut known: Vec<String> = api
        .list_apps()
        .await?
        .into_iter()
        .map(|app| app.name)
        .collect();
    known.sort();
    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the lookup, the descriptor comparison and
    // the record key see; the report labels use it too (ownership's own output).
    let names = if args.apps.is_empty() {
        known
    } else {
        let mut names: Vec<String> = args
            .apps
            .iter()
            .map(|name| crate::commands::deploy_binding::ownership_app_key(name))
            .collect();
        names.sort();
        names.dedup();
        if let Some(missing) = names.iter().find(|name| !known.contains(name)) {
            return Err(format!(
                "app {} not found in organization {}",
                plain(missing),
                org.org_name
            )
            .into());
        }
        names
    };

    let apps = futures::stream::iter(names)
        .map(|name| {
            let api = &api;
            async move { app_lock_status(api, org.org_id, owner_key_trusted, name).await }
        })
        .buffered(CONCURRENT_APPS)
        .collect()
        .await;
    let report = UnlockStatusReport {
        org: org.org_name,
        org_id: org.org_id,
        owner_key_trusted,
        apps,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            render(&report, colored::control::SHOULD_COLORIZE.should_colorize())
        );
    }
    Ok(())
}

async fn app_lock_status(
    api: &ApiClient,
    org_id: Uuid,
    owner_key_trusted: bool,
    app: String,
) -> AppLockStatus {
    let tee_read = match tokio::time::timeout(
        READ_BUDGET,
        read_from_tee(api, org_id, owner_key_trusted, &app),
    )
    .await
    {
        Ok(read) => read,
        Err(_) => Err(format!(
            "TEE did not answer within {}s",
            READ_BUDGET.as_secs()
        )),
    };
    let platform = match &tee_read {
        Ok(_) => None,
        Err(_) => platform_report(api, &app).await,
    };
    lock_status_row(app, tee_read, platform)
}

/// What one TEE read established: the lock state, and the org-signed
/// deployment that TEE runs (`Ok(deploy_id)`) or why that is unproven.
type TeeRead = (LockState, Result<String, String>);

/// The platform reads the TEE from inside the cluster, so it can still
/// answer when this machine cannot reach it. Its answer is a hint, never a
/// verified state, and it gets the same budget as the direct read so a slow
/// platform cannot hold the report.
async fn platform_report(api: &ApiClient, app: &str) -> Option<LockState> {
    let status = tokio::time::timeout(READ_BUDGET, api.get_unlock_status(app))
        .await
        .ok()?
        .ok()?;
    status.ownership_state.map(|state| LockState::parse(&state))
}

fn lock_status_row(
    app: String,
    tee_read: Result<TeeRead, String>,
    platform: Option<LockState>,
) -> AppLockStatus {
    match tee_read {
        Ok((state, Ok(deploy_id))) => AppLockStatus {
            action: owner_action(state, &app),
            app,
            state,
            verified: true,
            source: Some(Source::Tee),
            deploy_id: Some(deploy_id),
            reason: (state == LockState::Unknown)
                .then(|| "TEE reported a state this CLI does not recognize".to_string()),
        },
        Ok((state, Err(unbound))) => AppLockStatus {
            app,
            state,
            verified: false,
            source: Some(Source::Tee),
            deploy_id: None,
            reason: Some(unbound),
            action: None,
        },
        Err(unreachable) => AppLockStatus {
            app,
            state: platform.unwrap_or(LockState::Unknown),
            verified: false,
            source: platform.map(|_| Source::Platform),
            deploy_id: None,
            reason: Some(unreachable),
            action: None,
        },
    }
}

/// The TEE's lock state over an attested channel, and whether that TEE runs
/// an org-signed deployment. No secret is involved, so unlike
/// `enclava unlock` the read happens before the binding is settled.
async fn read_from_tee(
    api: &ApiClient,
    org_id: Uuid,
    owner_key_trusted: bool,
    app: &str,
) -> Result<TeeRead, String> {
    let endpoint = api
        .get_unlock_endpoint(app)
        .await
        .map_err(|error| plain(format!("platform returned no TEE endpoint: {error}")))?;
    let tee =
        TeeClient::new_for_ownership_with_resolve_ip(&endpoint.tee_url, endpoint.tee_resolve_ip);
    let (_attestation, tee) = tee.attest_receipt_key().await.map_err(plain)?;
    let status = tee
        .bounded_status_json()
        .await
        .map_err(|error| plain(format!("TEE status read failed: {error}")))?;

    let binding = org_binding(
        org_id,
        owner_key_trusted,
        &endpoint,
        tee.verified_launch_identity().as_ref(),
        app,
    );
    Ok((lock_state(&status), binding))
}

/// The deployment this organization authorizes today that a TEE with this
/// verified launch identity runs (`Ok(deploy_id)`), judged from the evidence
/// the platform relayed, or why none is proven.
fn org_binding(
    org_id: Uuid,
    owner_key_trusted: bool,
    endpoint: &UnlockEndpointResponse,
    identity: Option<&VerifiedSnpLaunchIdentity>,
    app: &str,
) -> Result<String, String> {
    if !owner_key_trusted {
        // The header already carries the command that pins the owner key.
        return Err("org owner key is not trusted on this machine".to_string());
    }
    let keyring = super::ownership::relayed_org_keyring(org_id, endpoint)?;
    launch_binding(
        identity,
        &enclava_cli::descriptor::verify_signed_deployments(
            &endpoint.signed_deployments,
            &keyring,
            app,
        ),
        endpoint.signed_deployments.len(),
    )
}

/// The lock state in a TEE `/status` body. The attestation proxy reports one
/// `state`; bodies that split it report ownership and storage separately,
/// and there an unclaimed app reads `locked` storage. No password exists
/// before the claim, so `unclaimed` ownership outranks the storage answer.
fn lock_state(status: &serde_json::Value) -> LockState {
    if status
        .get("ownership_state")
        .and_then(|state| state.as_str())
        == Some("unclaimed")
    {
        return LockState::Unclaimed;
    }
    LockState::parse(super::app::tee_unlock_state(status))
}

/// The deployment (`deployments`, already verified under the org's current
/// keyring out of `offered` relayed ones) that the TEE's verified launch
/// identity runs, or why none is proven.
fn launch_binding(
    identity: Option<&VerifiedSnpLaunchIdentity>,
    deployments: &[TrustedDeploymentExpectation],
    offered: usize,
) -> Result<String, String> {
    // cap#488: the status projection carries no local high-water gate
    // (None), so the selection can never hit the refusal the record path
    // and the override serve; both stay None.
    match super::ownership::org_signed_launch(identity, deployments, None, None, None) {
        Ok(deployment) => Ok(deployment.deploy_id.clone()),
        Err(_) if deployments.is_empty() => Err(format!(
            "platform relayed no deployment signed by a current deployer of your organization \
             ({offered} offered)"
        )),
        Err(_) => {
            Err("TEE launch identity matches no deployment signed by your organization".to_string())
        }
    }
}

/// The command a verified state calls for. The name is pasted into a shell,
/// so only a well-formed app name becomes a command.
fn owner_action(state: LockState, app: &str) -> Option<String> {
    enclava_common::validate::validate_app_name_legacy(app).ok()?;
    match state {
        LockState::Locked => Some(format!("enclava unlock --app {app}")),
        LockState::Unclaimed => Some(format!("enclava claim --app {app}")),
        LockState::Error => Some(format!("enclava status --app {app}")),
        LockState::Unlocking | LockState::Unlocked | LockState::Unknown => None,
    }
}

fn render(report: &UnlockStatusReport, color: bool) -> String {
    use colored::Colorize;
    use std::fmt::Write as _;

    let paint = |text: String, style: fn(colored::ColoredString) -> colored::ColoredString| {
        if color {
            style(text.as_str().into()).to_string()
        } else {
            text
        }
    };
    let mut out = String::new();
    let _ = writeln!(out, "Organization: {}", plain(&report.org));
    if report.owner_key_trusted {
        let _ = writeln!(out, "Owner key:    trusted on this machine");
    } else {
        let _ = writeln!(
            out,
            "Owner key:    {}",
            paint("not trusted on this machine".to_string(), |s| s.yellow())
        );
        let _ = writeln!(
            out,
            "              No state below can be verified, and `enclava unlock` will refuse.\n\
             \x20             Run `enclava org keyring trust --org-id {} <owner-pubkey-hex>`\n\
             \x20             with the owner pubkey confirmed out of band.",
            report.org_id
        );
    }
    if report.apps.is_empty() {
        let _ = writeln!(out, "\nNo apps in this organization.");
        return out;
    }

    // App names come from the platform like every other remote string.
    let apps: Vec<String> = report.apps.iter().map(|row| plain(&row.app)).collect();
    let app_width = apps
        .iter()
        .map(|app| app.chars().count())
        .max()
        .unwrap_or(0)
        .max("APP".len());
    let _ = writeln!(
        out,
        "\n{:<app_width$}  {:<9}  {:<8}  NOTE",
        "APP", "STATE", "VERIFIED"
    );
    for (row, app) in report.apps.iter().zip(&apps) {
        let state = paint(
            format!("{:<9}", row.state.as_str()),
            match row.state {
                LockState::Locked | LockState::Error => |s| s.red().bold(),
                LockState::Unlocked => |s| s.green(),
                LockState::Unlocking | LockState::Unclaimed => |s| s.yellow(),
                LockState::Unknown => |s| s.dimmed(),
            },
        );
        let verified = if row.verified {
            paint(format!("{:<8}", "yes"), |s| s.green())
        } else {
            paint(format!("{:<8}", "no"), |s| s.yellow())
        };
        let note = match (&row.action, &row.reason, row.source) {
            (Some(action), _, _) => format!("run `{action}`"),
            (None, Some(reason), Some(Source::Platform)) => {
                format!("reported by the platform; {reason}")
            }
            (None, Some(reason), _) => reason.clone(),
            (None, None, _) => String::new(),
        };
        let line = format!("{app:<app_width$}  {state}  {verified}  {note}");
        let _ = writeln!(out, "{}", line.trim_end());
    }

    let names = |keep: fn(&AppLockStatus) -> bool| {
        report
            .apps
            .iter()
            .zip(&apps)
            .filter(|(row, _)| keep(row))
            .map(|(_, app)| app.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let locked = names(|row| row.state == LockState::Locked);
    let unverified = names(|row| !row.verified);
    let mut summary = Vec::new();
    if report
        .apps
        .iter()
        .all(|row| row.verified && row.state == LockState::Unlocked)
    {
        summary.push("All apps are unlocked.".to_string());
    }
    if !locked.is_empty() {
        summary.push(format!("Locked: {locked}"));
    }
    if !unverified.is_empty() {
        summary.push(format!("Not verified: {unverified}"));
    }
    if !summary.is_empty() {
        let _ = writeln!(out, "\n{}", summary.join("\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::app::tests::{
        dev_json_attestation_body, pinned_tee_env, spawn_json_api_stub, spawn_local_tls_server,
    };

    fn row(app: &str, state: LockState, verified: bool, reason: Option<&str>) -> AppLockStatus {
        AppLockStatus {
            app: app.to_string(),
            state,
            verified,
            source: Some(Source::Tee),
            deploy_id: verified.then(|| "deploy-1".to_string()),
            reason: reason.map(str::to_string),
            action: verified.then(|| owner_action(state, app)).flatten(),
        }
    }

    fn report(owner_key_trusted: bool, apps: Vec<AppLockStatus>) -> UnlockStatusReport {
        UnlockStatusReport {
            org: "acme".to_string(),
            org_id: Uuid::nil(),
            owner_key_trusted,
            apps,
        }
    }

    #[test]
    fn a_remote_state_outside_the_vocabulary_is_unknown() {
        for known in ["locked", "unlocking", "unlocked", "unclaimed", "error"] {
            assert_eq!(LockState::parse(known).as_str(), known);
        }
        for foreign in ["", "LOCKED", "unlocked\x1b[2J", "ready"] {
            assert_eq!(LockState::parse(foreign), LockState::Unknown, "{foreign:?}");
        }
        assert_eq!(plain("a\x1b[31mb\nc"), "a[31mbc");
        assert_eq!(plain("x".repeat(1000)).len(), NOTE_MAX_CHARS);
    }

    #[test]
    fn table_names_the_unlock_command_and_separates_unverified_rows() {
        let mut platform_only = row("cache", LockState::Locked, false, Some("TEE unreachable"));
        platform_only.source = Some(Source::Platform);
        let rendered = render(
            &report(
                true,
                vec![
                    row("api", LockState::Locked, true, None),
                    platform_only,
                    row(
                        "db",
                        LockState::Unlocked,
                        false,
                        Some(
                            "TEE launch identity matches no deployment signed by your organization",
                        ),
                    ),
                    row("worker", LockState::Unlocked, true, None),
                ],
            ),
            false,
        );
        assert_eq!(
            rendered,
            "Organization: acme\n\
             Owner key:    trusted on this machine\n\
             \n\
             APP     STATE      VERIFIED  NOTE\n\
             api     locked     yes       run `enclava unlock --app api`\n\
             cache   locked     no        reported by the platform; TEE unreachable\n\
             db      unlocked   no        TEE launch identity matches no deployment signed by your organization\n\
             worker  unlocked   yes\n\
             \n\
             Locked: api, cache\n\
             Not verified: cache, db\n"
        );

        let all_clear = render(
            &report(true, vec![row("api", LockState::Unlocked, true, None)]),
            false,
        );
        assert!(
            all_clear.ends_with("\n\nAll apps are unlocked.\n"),
            "{all_clear}"
        );
    }

    #[test]
    fn an_untrusted_owner_key_is_explained_once_with_the_command_that_fixes_it() {
        let rendered = render(
            &report(
                false,
                vec![row(
                    "api",
                    LockState::Locked,
                    false,
                    Some("org owner key is not trusted on this machine"),
                )],
            ),
            false,
        );
        assert!(
            rendered.contains(
                "enclava org keyring trust --org-id 00000000-0000-0000-0000-000000000000 \
                 <owner-pubkey-hex>"
            ),
            "{rendered}"
        );
        assert!(!rendered.contains("run `enclava unlock"), "{rendered}");
        assert!(
            rendered.ends_with("Locked: api\nNot verified: api\n"),
            "{rendered}"
        );
    }

    #[test]
    fn json_keeps_every_key_and_marks_only_bound_states_verified() {
        let json = serde_json::to_value(report(
            true,
            vec![
                row("api", LockState::Locked, true, None),
                row("db", LockState::Locked, false, Some("unbound")),
            ],
        ))
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "org": "acme",
                "org_id": "00000000-0000-0000-0000-000000000000",
                "owner_key_trusted": true,
                "apps": [
                    {
                        "app": "api", "state": "locked", "verified": true, "source": "tee",
                        "deploy_id": "deploy-1", "reason": null,
                        "action": "enclava unlock --app api",
                    },
                    {
                        "app": "db", "state": "locked", "verified": false, "source": "tee",
                        "deploy_id": null, "reason": "unbound", "action": null,
                    },
                ],
            })
        );
    }

    #[test]
    fn a_launch_identity_matching_an_org_signed_deployment_verifies_the_row() {
        let deployment = TrustedDeploymentExpectation {
            deploy_id: "deploy-1".to_string(),
            expected_cc_init_data_hash: [0x22; 32],
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x11; 48],
            ),
            created_at: chrono::Utc::now(),
        };
        let deployments = std::slice::from_ref(&deployment);
        let running = VerifiedSnpLaunchIdentity {
            host_data: [0x22; 32],
            firmware_measurement: [0x11; 48],
        };

        let binding = launch_binding(Some(&running), deployments, 1);
        assert_eq!(binding.as_deref(), Ok("deploy-1"));
        let verified = lock_status_row("api".into(), Ok((LockState::Locked, binding)), None);
        assert!(verified.verified);
        assert_eq!(verified.source, Some(Source::Tee));
        assert_eq!(verified.deploy_id.as_deref(), Some("deploy-1"));
        assert_eq!(verified.reason, None);
        assert_eq!(verified.action.as_deref(), Some("enclava unlock --app api"));

        // Anything short of both halves of the launch identity stays unverified.
        let other_workload = VerifiedSnpLaunchIdentity {
            host_data: [0x33; 32],
            ..running
        };
        let other_firmware = VerifiedSnpLaunchIdentity {
            firmware_measurement: [0x12; 48],
            ..running
        };
        for (identity, deployments, reason) in [
            (
                Some(&other_workload),
                deployments,
                "TEE launch identity matches no deployment signed by your organization",
            ),
            (
                Some(&other_firmware),
                deployments,
                "TEE launch identity matches no deployment signed by your organization",
            ),
            (
                None,
                deployments,
                "TEE launch identity matches no deployment signed by your organization",
            ),
            (
                Some(&running),
                &[][..],
                "platform relayed no deployment signed by a current deployer of your \
                 organization (1 offered)",
            ),
        ] {
            let binding = launch_binding(identity, deployments, 1);
            assert_eq!(binding, Err(reason.to_string()));
            let row = lock_status_row("api".into(), Ok((LockState::Locked, binding)), None);
            assert!(!row.verified);
            assert_eq!((row.deploy_id, row.action), (None, None));
        }
    }

    /// From the relay as the platform sends it to a row: an owner-signed
    /// keyring listing a deployer, a descriptor that deployer signed, and a
    /// TEE whose launch identity is that deployment's.
    #[test]
    fn a_relayed_keyring_and_deployment_verify_the_row_of_the_tee_that_runs_it() {
        use enclava_cli::keyring::{Member, OrgKeyring, Role, sign_keyring, store_trusted_owner};
        use enclava_cli::keys::UserSigningKey;

        let _env = crate::commands::app::tests::isolated_state_env("http://127.0.0.1:1", false);
        let descriptor = crate::commands::app::tests::pod_groups_descriptor_fixture();
        let (org_id, app) = (descriptor.org_id, descriptor.app_name.clone());
        let owner = UserSigningKey::generate(Uuid::new_v4());
        let deployer = UserSigningKey::generate(Uuid::new_v4());
        store_trusted_owner(&org_id, &owner.public).unwrap();
        let at = chrono::Utc::now();
        let keyring = |version: u64, members: &[(&UserSigningKey, Role)]| {
            let signed = sign_keyring(
                &owner,
                OrgKeyring {
                    org_id,
                    version,
                    members: members
                        .iter()
                        .map(|(key, role)| Member {
                            user_id: key.user_id,
                            pubkey: key.public,
                            role: role.clone(),
                            added_at: at,
                        })
                        .collect(),
                    updated_at: at,
                },
            );
            serde_json::json!({
                "keyring_payload": signed.keyring,
                "signature": hex::encode(signed.signature.to_bytes()),
            })
        };
        let signed = enclava_cli::descriptor::sign(&deployer, descriptor.clone(), "cli:d".into());
        let endpoint = |org_keyring: serde_json::Value| -> UnlockEndpointResponse {
            serde_json::from_value(serde_json::json!({
                "tee_url": "https://tee.example.test",
                "unlock_endpoint": "https://tee.example.test/unlock",
                "claim_endpoint": "https://tee.example.test/bootstrap/claim",
                "org_keyring": org_keyring,
                "signed_deployments": [{
                    "descriptor_payload": signed.descriptor,
                    "descriptor_signature": hex::encode(signed.signature.to_bytes()),
                }],
            }))
            .unwrap()
        };
        let expected_firmware = descriptor.expected_firmware_measurement.as_bytes();
        let mut firmware_measurement = [0u8; 48];
        firmware_measurement[..expected_firmware.len()].copy_from_slice(expected_firmware);
        let running = VerifiedSnpLaunchIdentity {
            host_data: descriptor.expected_cc_init_data_hash,
            firmware_measurement,
        };

        let with_deployer = endpoint(keyring(
            1,
            &[(&owner, Role::Owner), (&deployer, Role::Deployer)],
        ));
        let binding = org_binding(org_id, true, &with_deployer, Some(&running), &app);
        assert_eq!(binding, Ok(descriptor.deploy_id.to_string()));
        let row = lock_status_row(app.clone(), Ok((LockState::Locked, binding)), None);
        assert!(row.verified);
        assert_eq!(row.deploy_id, Some(descriptor.deploy_id.to_string()));
        assert_eq!(row.action, Some(format!("enclava unlock --app {app}")));

        // The same evidence proves nothing about a TEE that launched
        // something else, or to a machine without the owner key pinned.
        let elsewhere = VerifiedSnpLaunchIdentity {
            host_data: [0xee; 32],
            ..running
        };
        assert_eq!(
            org_binding(org_id, true, &with_deployer, Some(&elsewhere), &app),
            Err("TEE launch identity matches no deployment signed by your organization".into())
        );
        assert_eq!(
            org_binding(org_id, false, &with_deployer, Some(&running), &app),
            Err("org owner key is not trusted on this machine".into())
        );

        // Once the owner removes the deployer, that deployment stops
        // verifying, and the older keyring cannot be played back.
        let without_deployer = endpoint(keyring(2, &[(&owner, Role::Owner)]));
        assert_eq!(
            org_binding(org_id, true, &without_deployer, Some(&running), &app),
            Err(
                "platform relayed no deployment signed by a current deployer of your \
                 organization (1 offered)"
                    .into()
            )
        );
        let replayed = org_binding(org_id, true, &with_deployer, Some(&running), &app)
            .expect_err("an older keyring is a replay");
        assert!(replayed.contains("v1, older than v2"), "{replayed}");
    }

    #[test]
    fn an_unclaimed_app_is_told_to_claim_even_when_its_storage_reads_locked() {
        let split = serde_json::json!({"ownership_state": "unclaimed", "unlock_state": "locked"});
        assert_eq!(lock_state(&split), LockState::Unclaimed);
        assert_eq!(
            owner_action(lock_state(&split), "api").as_deref(),
            Some("enclava claim --app api")
        );
        for (body, state) in [
            (serde_json::json!({"state": "locked"}), LockState::Locked),
            (
                serde_json::json!({"state": "unclaimed"}),
                LockState::Unclaimed,
            ),
            (
                serde_json::json!({"ownership_state": "locked", "unlock_state": "unlocked"}),
                LockState::Unlocked,
            ),
            (serde_json::json!({}), LockState::Unknown),
        ] {
            assert_eq!(lock_state(&body), state, "{body}");
        }
    }

    #[test]
    fn a_hostile_app_name_is_neither_rendered_raw_nor_turned_into_a_command() {
        let hostile = "api\x1b[2J; rm -rf ~";
        let row = lock_status_row(
            hostile.into(),
            Ok((LockState::Locked, Ok("deploy-1".to_string()))),
            None,
        );
        assert!(row.verified);
        assert_eq!(row.action, None);
        let rendered = render(&report(true, vec![row]), false);
        assert!(!rendered.contains('\x1b'), "{rendered:?}");
        assert!(rendered.contains("api[2J; rm -rf ~  locked"), "{rendered}");
        assert!(
            rendered.ends_with("\nLocked: api[2J; rm -rf ~\n"),
            "{rendered}"
        );
    }

    /// A stub API for app `shell`: its unlock endpoint points at `tee_port`,
    /// and the platform's own status read reports `platform_state`.
    async fn stub_api(tee_port: u16, platform_state: &'static str) -> std::net::SocketAddr {
        spawn_json_api_stub(Default::default(), move |path| match path {
            "/apps/shell/unlock/endpoint" => (
                200,
                serde_json::json!({
                    "tee_url": format!("https://localhost:{tee_port}"),
                    "tee_resolve_ip": "127.0.0.1",
                    "unlock_endpoint": format!("https://localhost:{tee_port}/unlock"),
                    "claim_endpoint": format!("https://localhost:{tee_port}/bootstrap/claim"),
                }),
            ),
            "/apps/shell/unlock/status" => (
                200,
                serde_json::json!({
                    "unlock_mode": "password",
                    "tee_url": format!("https://localhost:{tee_port}"),
                    "ownership_state": platform_state,
                }),
            ),
            _ => (404, serde_json::json!({})),
        })
        .await
    }

    #[tokio::test]
    async fn an_attested_tee_without_a_bound_launch_identity_is_shown_unverified() {
        // Development JSON evidence proves the TLS channel but carries no
        // launch identity, so the TEE's answer is shown and never verified.
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let tee_address = spawn_local_tls_server(requests.clone(), |path| {
            if path.starts_with("/.well-known/confidential/attestation") {
                (200, dev_json_attestation_body(path))
            } else if path.ends_with("/status") {
                (200, r#"{"unlock_state":"locked"}"#.to_string())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let api_address = stub_api(tee_address.port(), "unlocked").await;
        let _env = pinned_tee_env(&format!("http://{api_address}"));
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let owner = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        enclava_cli::keyring::store_trusted_owner(&Uuid::nil(), &owner).unwrap();

        for (owner_key_trusted, reason) in [
            (false, "org owner key is not trusted on this machine"),
            // Pinned, but this platform relays no keyring to verify.
            (true, "the platform relayed no organization keyring"),
        ] {
            let status =
                app_lock_status(&api, Uuid::nil(), owner_key_trusted, "shell".into()).await;
            assert_eq!(status.state, LockState::Locked);
            assert_eq!(status.source, Some(Source::Tee));
            assert!(!status.verified);
            assert_eq!(status.reason.as_deref(), Some(reason));
            assert_eq!(status.action, None);
        }
        assert!(
            !requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.starts_with("POST")),
            "a status read must not write to the TEE"
        );
    }

    #[tokio::test]
    async fn an_unreachable_tee_falls_back_to_the_platform_report_unverified() {
        let tee_address =
            spawn_local_tls_server(Default::default(), |_| (500, "{}".to_string())).await;
        let api_address = stub_api(tee_address.port(), "locked").await;
        let _env = pinned_tee_env(&format!("http://{api_address}"));
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));

        let status = app_lock_status(&api, Uuid::nil(), false, "shell".into()).await;
        assert_eq!(status.state, LockState::Locked);
        assert_eq!(status.source, Some(Source::Platform));
        assert!(!status.verified);
        let reason = status.reason.expect("the failed TEE read is explained");
        assert!(reason.starts_with("TEE "), "{reason}");

        let missing = app_lock_status(&api, Uuid::nil(), false, "absent".into()).await;
        assert_eq!(missing.state, LockState::Unknown);
        assert_eq!(missing.source, None);
        let reason = missing.reason.expect("the failed lookup is explained");
        assert!(
            reason.starts_with("platform returned no TEE endpoint: "),
            "{reason}"
        );
    }
}
