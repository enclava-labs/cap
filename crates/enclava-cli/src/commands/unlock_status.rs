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
use ed25519_dalek::VerifyingKey;
use futures::StreamExt as _;
use serde::Serialize;
use uuid::Uuid;

use enclava_cli::api_client::ApiClient;
use enclava_cli::config::{self, CliPaths};
use enclava_cli::tee_client::TeeClient;

/// One app's TEE read (attestation plus `/status`) may take this long before
/// the row falls back to what the platform reports.
const TEE_READ_BUDGET: Duration = Duration::from_secs(30);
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
    let trusted_owner = enclava_cli::keyring::load_trusted_owner(&org.org_id)?;

    let mut known: Vec<String> = api
        .list_apps()
        .await?
        .into_iter()
        .map(|app| app.name)
        .collect();
    known.sort();
    let names = if args.apps.is_empty() {
        known
    } else {
        let mut names = args.apps;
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
            let (api, trusted_owner) = (&api, trusted_owner.as_ref());
            async move { app_lock_status(api, org.org_id, trusted_owner, name).await }
        })
        .buffered(CONCURRENT_APPS)
        .collect()
        .await;
    let report = UnlockStatusReport {
        org: org.org_name,
        org_id: org.org_id,
        owner_key_trusted: trusted_owner.is_some(),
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
    trusted_owner: Option<&VerifyingKey>,
    app: String,
) -> AppLockStatus {
    let tee_read = tokio::time::timeout(
        TEE_READ_BUDGET,
        read_from_tee(api, org_id, trusted_owner, &app),
    )
    .await
    .unwrap_or_else(|_| {
        Err(format!(
            "TEE did not answer within {}s",
            TEE_READ_BUDGET.as_secs()
        ))
    });
    match tee_read {
        Ok((state, Ok(deploy_id))) => AppLockStatus {
            action: owner_action(state, &app),
            app,
            state,
            verified: true,
            source: Some(Source::Tee),
            deploy_id: Some(deploy_id),
            reason: None,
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
        Err(unreachable) => {
            // The platform reads the TEE from inside the cluster, so it can
            // still answer when this machine cannot reach it. Its answer is
            // a hint, never a verified state.
            let reported = api
                .get_unlock_status(&app)
                .await
                .ok()
                .and_then(|status| status.ownership_state)
                .map(|state| LockState::parse(&state));
            AppLockStatus {
                app,
                state: reported.unwrap_or(LockState::Unknown),
                verified: false,
                source: reported.map(|_| Source::Platform),
                deploy_id: None,
                reason: Some(unreachable),
                action: None,
            }
        }
    }
}

/// The TEE's lock state over an attested channel, and whether that TEE runs
/// an org-signed deployment (`Ok(deploy_id)`) or why that is unproven. No
/// secret is involved, so unlike `enclava unlock` the read happens before
/// the binding is settled.
async fn read_from_tee(
    api: &ApiClient,
    org_id: Uuid,
    trusted_owner: Option<&VerifyingKey>,
    app: &str,
) -> Result<(LockState, Result<String, String>), String> {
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
    let state = LockState::parse(super::app::tee_unlock_state(&status));

    let binding = match trusted_owner {
        None => Err("org owner key is not trusted on this machine".to_string()),
        Some(trusted_owner) => {
            let deployments = enclava_cli::descriptor::verify_signed_deployments(
                &endpoint.signed_deployments,
                trusted_owner,
                org_id,
                app,
            );
            match super::ownership::org_signed_launch(&tee, &deployments) {
                Some(deployment) => Ok(deployment.deploy_id.clone()),
                None if deployments.is_empty() => Err(format!(
                    "platform relayed no deployment signed by your organization ({} offered)",
                    endpoint.signed_deployments.len()
                )),
                None => Err(
                    "TEE launch identity matches no deployment signed by your organization"
                        .to_string(),
                ),
            }
        }
    };
    Ok((state, binding))
}

fn owner_action(state: LockState, app: &str) -> Option<String> {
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

    let app_width = report
        .apps
        .iter()
        .map(|row| row.app.chars().count())
        .max()
        .unwrap_or(0)
        .max("APP".len());
    let _ = writeln!(
        out,
        "\n{:<app_width$}  {:<9}  {:<8}  NOTE",
        "APP", "STATE", "VERIFIED"
    );
    for row in &report.apps {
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
        let line = format!("{:<app_width$}  {state}  {verified}  {note}", row.app);
        let _ = writeln!(out, "{}", line.trim_end());
    }

    let names = |keep: fn(&AppLockStatus) -> bool| {
        report
            .apps
            .iter()
            .filter(|row| keep(row))
            .map(|row| row.app.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let locked = names(|row| row.state == LockState::Locked);
    let unverified = names(|row| !row.verified);
    out.push('\n');
    if locked.is_empty() && unverified.is_empty() {
        let _ = writeln!(out, "No app needs unlocking.");
    }
    if !locked.is_empty() {
        let _ = writeln!(out, "Locked: {locked}");
    }
    if !unverified.is_empty() {
        let _ = writeln!(out, "Not verified: {unverified}");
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
            all_clear.ends_with("\nNo app needs unlocking.\n"),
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

        for (trusted_owner, reason) in [
            (None, "org owner key is not trusted on this machine"),
            (
                Some(&owner),
                "platform relayed no deployment signed by your organization (0 offered)",
            ),
        ] {
            let status = app_lock_status(&api, Uuid::nil(), trusted_owner, "shell".into()).await;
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

        let status = app_lock_status(&api, Uuid::nil(), None, "shell".into()).await;
        assert_eq!(status.state, LockState::Locked);
        assert_eq!(status.source, Some(Source::Platform));
        assert!(!status.verified);
        let reason = status.reason.expect("the failed TEE read is explained");
        assert!(reason.starts_with("TEE "), "{reason}");

        let missing = app_lock_status(&api, Uuid::nil(), None, "absent".into()).await;
        assert_eq!(missing.state, LockState::Unknown);
        assert_eq!(missing.source, None);
        let reason = missing.reason.expect("the failed lookup is explained");
        assert!(
            reason.starts_with("platform returned no TEE endpoint: "),
            "{reason}"
        );
    }
}
