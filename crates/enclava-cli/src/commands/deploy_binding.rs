//! The app's local deploy-binding record: which organization an app was
//! deployed under from this machine, and the newest deployment it
//! established. Written at deploy time; read on the unlock-secret path.
//!
//! This closes cap#465's gap 1 (the organization used to verify the unlock
//! endpoint came from `/users/me` every time, so a compromised API could
//! steer the password to another org's guest) and gap 3 (an older
//! org-signed deployment of the same app still authorized the TEE).
//!
//! Storage lives beside the org's keyring trust state:
//! `<state>/<org_id>/apps/<app_name>.json`. The directory name IS the
//! recorded org (the file repeats it; a disagreement between the two is
//! corrupt local state and the record is treated as absent — local state is
//! inside this machine's trust boundary exactly like the owner pin, and no
//! new refusal class is invented for it). Absent record = today's behavior:
//! every gate in this module is opt-in by record presence, never by default.

use std::path::PathBuf;

use uuid::Uuid;

use enclava_cli::config::CliPaths;
use enclava_cli::descriptor::DeployHighWater;

const BINDING_VERSION: u32 = 1;

/// The app's deploy-time binding as stored on disk.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct StoredAppDeployBinding {
    version: u32,
    /// The org this app was deployed under. Must equal the state directory
    /// the file lives in (validated on read; a mismatch is ignored).
    org_id: String,
    app_name: String,
    /// The newest deployment this machine established for the app. `None`
    /// only for records that predate the field (never written by this CLI).
    #[serde(default)]
    deploy_high_water: Option<DeployHighWater>,
}

/// Bind the app to `org_id` the moment the platform accepted the signed
/// deploy request. An org-only record: it arms the `/users/me` agreement
/// check immediately, but records no deployment high-water yet — while the
/// deploy is still rolling, the app's still-serving workload must stay
/// unlockable (a customer-config hold keeps the previous workload serving
/// until the new one replaces it, and its unlock must not be refused as
/// "superseded" before the replacement actually takes over). An existing
/// record under this org is left exactly as it is.
pub(crate) fn record_org_binding(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
) -> Result<(), String> {
    let path = binding_path(paths, org_id, app_name)?;
    if read_binding(&path)?.is_some() {
        return Ok(());
    }
    write_binding(
        &path,
        StoredAppDeployBinding {
            version: BINDING_VERSION,
            org_id: org_id.to_string(),
            app_name: app_name.to_string(),
            deploy_high_water: None,
        },
    )
}

/// Advance the app's deploy high-water once the deployment this machine
/// signed has actually taken over (the deploy command's success tail). The
/// high-water only ever moves forward: a write that would lower it (an
/// out-of-order or re-run older deploy, or a rollback) keeps the recorded
/// mark. Two concurrent deploys of one app from one machine are already
/// refused by the template-deploy resume machinery, so the read-compare-write
/// needs no cross-process lock; the atomic rename keeps a crash from leaving
/// a partial file. A deploy that fails or is abandoned mid-roll simply never
/// reaches this call, which is exactly the guarantee the gate needs: only a
/// deployment that took over can retire an older one.
pub(crate) fn advance_deploy_high_water(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
    deploy_high_water: &DeployHighWater,
) -> Result<(), String> {
    let path = binding_path(paths, org_id, app_name)?;
    if let Some(existing) = read_binding(&path)?
        && existing
            .deploy_high_water
            .as_ref()
            .is_some_and(|recorded| recorded.created_at > deploy_high_water.created_at)
    {
        // Never move the high-water mark backwards.
        return Ok(());
    }
    write_binding(
        &path,
        StoredAppDeployBinding {
            version: BINDING_VERSION,
            org_id: org_id.to_string(),
            app_name: app_name.to_string(),
            deploy_high_water: Some(deploy_high_water.clone()),
        },
    )
}

/// Drop the app's deploy high-water after the user rolled the app back from
/// this machine. A signed rollback reuses the target's historical descriptor,
/// whose `created_at` predates the recorded mark, so the high-water would
/// refuse to unlock the workload the user just asked for. The org binding
/// stays (the `/users/me` agreement check keeps applying); the next deploy
/// that takes over records a new high-water. Returns whether a mark was
/// cleared. No record under `org_id`, or a record with no mark, is a no-op.
pub(crate) fn clear_deploy_high_water(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
) -> Result<bool, String> {
    let path = binding_path(paths, org_id, app_name)?;
    let Some(mut existing) = read_binding(&path)? else {
        return Ok(false);
    };
    if existing.deploy_high_water.take().is_none() {
        return Ok(false);
    }
    write_binding(&path, existing)?;
    Ok(true)
}

/// [`record_org_binding`] for the deploy commands, which call it after the
/// platform accepted the deploy. A local write failure must not turn an
/// accepted deploy into a failed command: the command would stop before its
/// wait, its config delivery and the release of a customer-config hold, and
/// a re-run would sign a second deployment. Returns the warning to print,
/// `None` when the record was written.
pub(crate) fn record_org_binding_after_acceptance(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
) -> Option<String> {
    record_org_binding(paths, org_id, app_name)
        .err()
        .map(|error| {
            format!(
                "warning: could not record that {app_name} was deployed under organization \
                 {org_id} ({error}); until a later deploy records it, this machine does not \
                 check the organization the platform reports for {app_name} before unlocking"
            )
        })
}

/// [`advance_deploy_high_water`] for the deploy commands' success tails: the
/// deployment already took over, so a local write failure is a warning, not
/// a failed command. Returns the warning to print, `None` when recorded.
pub(crate) fn advance_deploy_high_water_after_takeover(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
    deploy_high_water: &DeployHighWater,
) -> Option<String> {
    advance_deploy_high_water(paths, org_id, app_name, deploy_high_water)
        .err()
        .map(|error| {
            format!(
                "warning: could not record deployment {} as the newest for {app_name} \
                 ({error}); until a later deploy records one, unlock from this machine does \
                 not refuse a TEE running an older deployment of {app_name} than this one",
                deploy_high_water.deploy_id
            )
        })
}

fn write_binding(path: &std::path::Path, stored: StoredAppDeployBinding) -> Result<(), String> {
    let failed = |error: std::io::Error| {
        format!(
            "could not write the app deploy record {}: {error}",
            path.display()
        )
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(failed)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(&stored).map_err(|error| error.to_string())?,
    )
    .map_err(failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(failed)?;
    Ok(())
}

/// Enforce the org binding before any secret is sent: the org `/users/me`
/// reports must agree with the org this machine deployed the app under.
///
/// Returns the app's recorded high-water when a record exists under
/// `current_org` (the gate for the launch selection), `None` when the app
/// has no record under any org (today's behavior: every gate stays off).
/// A record under a different org is a refusal naming both orgs and the
/// explicit recovery path — never silent acceptance (the secret would go to
/// the other org's trust state), never a silent hard pin (a legitimate org
/// move must stay recoverable).
///
/// cap#489: `org_selected` is the command-level `--org` confirmation (the
/// flag already had to agree with the organization `/users/me` reports
/// before this runs). With the confirmation AND a record under the
/// reported org, that record governs and the foreign-org scan is skipped
/// — the flag resolved the ambiguity by definition, and a damaged record
/// under another org is surfaced by the next command run WITHOUT the flag.
/// Without the confirmation, records for the app under more than one org
/// are an ambiguity this machine cannot resolve on its own — the same app
/// name deployed from two orgs would otherwise pass the check for either
/// org's trust state — so the gate refuses and lists every org that holds
/// a record, a record under another org only keeps today's refusal, and a
/// damaged record anywhere the scan reads refuses naming the file. With no
/// record under any org, every gate stays off.
pub(crate) fn enforce_org_binding(
    paths: &CliPaths,
    app_name: &str,
    current_org: &Uuid,
    org_selected: bool,
) -> Result<Option<DeployHighWater>, String> {
    let own = read_binding(&binding_path(paths, current_org, app_name)?)?;
    // cap#489 round 2 (tom-h's ruling on the round-1 review finding): with
    // the --org confirmation and a valid own record the foreign-org scan is
    // SKIPPED — the flag resolved the ambiguity by definition and the own
    // record is the one the secret belongs to; a damaged foreign record is
    // surfaced by the next command run WITHOUT the flag (the #485
    // never-quietly-absent discipline stands there). Without the flag, and
    // whenever the own record is absent, the scan runs below.
    if org_selected && let Some(binding) = own {
        return Ok(binding.deploy_high_water);
    }
    let foreign = foreign_org_records(paths, app_name, current_org)?;
    if let Some(binding) = own {
        if !org_selected && !foreign.is_empty() {
            // cap#489: the ambiguity refusal. List every org that holds a
            // record for the app name, with the one /users/me reports first.
            let mut orgs = vec![*current_org];
            orgs.extend(foreign.iter().map(|(org, _)| *org));
            let listed = orgs
                .iter()
                .map(Uuid::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "the app {app_name} has local deploy records under more than one organization \
                 from this machine ({listed}), so the org check alone cannot tell which trust \
                 state a secret belongs to; nothing was sent to the TEE. Pass --org <org-id> on \
                 the command to confirm the organization (it must match the organization \
                 /users/me reports), or remove the record(s) you know are stale under {}",
                paths.root.join("state").display()
            ));
        }
        return Ok(binding.deploy_high_water);
    }
    let Some((recorded_org, path)) = foreign.first() else {
        return Ok(None);
    };
    let others = foreign.len() - 1;
    Err(format!(
        "the app {app_name} was deployed from this machine under organization {recorded_org}, \
         but the platform now reports the active organization is {current_org}; nothing was \
         sent to the TEE. If the app really moved to {current_org}, re-deploy it from \
         {current_org} (which re-binds the record), or, after confirming the move out of band, \
         remove the stale record at {}{}",
        path.display(),
        if others > 0 {
            format!(" (and {} more org record(s) for this app)", others)
        } else {
            String::new()
        }
    ))
}

/// Every org OTHER than `current_org` that holds a deploy record for
/// `app_name` on this machine (cap#489 hoisted the scan so the ambiguity
/// refusal and the foreign-org refusal read the same records).
fn foreign_org_records(
    paths: &CliPaths,
    app_name: &str,
    current_org: &Uuid,
) -> Result<Vec<(Uuid, PathBuf)>, String> {
    let mut foreign: Vec<(Uuid, PathBuf)> = Vec::new();
    let state_root = paths.root.join("state");
    if let Ok(entries) = std::fs::read_dir(&state_root) {
        for entry in entries.flatten() {
            let Ok(org_id) = entry.file_name().to_string_lossy().parse::<Uuid>() else {
                continue;
            };
            if org_id == *current_org {
                continue;
            }
            let path = app_binding_path(&state_root, &org_id, app_name)?;
            if path.exists() && read_binding(&path)?.is_some() {
                foreign.push((org_id, path));
            }
        }
    }
    Ok(foreign)
}

/// cap#488: the record's path, shared by the deploy-time write, the
/// rollback clear, and (since the #488 refusal prints the REAL path
/// instead of a placeholder) the launch selection's refusal message.
pub(crate) fn binding_path(
    paths: &CliPaths,
    org_id: &Uuid,
    app_name: &str,
) -> Result<PathBuf, String> {
    let state_root = paths.root.join("state");
    app_binding_path(&state_root, org_id, app_name)
}

/// cap#466: the ONE key an ownership command resolves its `--app` through
/// before any lookup - the CASE STEP of `normalize_slug` (trim + ASCII
/// lower) and NOT its shape rules. The shape rules are excluded
/// deliberately: they refuse single-character and all-digit names at
/// template admission, but a name that already names an app must still
/// resolve through the ownership gates - folding must never be the step
/// that fails a lookup. The key is lowercase by construction, so the API
/// lookup, the descriptor comparison and the record key cannot disagree
/// on casing; `validate_app_name` (init admission) and
/// `validate_app_name_legacy` (rendering) keep their roles unchanged.
pub(crate) fn ownership_app_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn app_binding_path(
    state_root: &std::path::Path,
    org_id: &Uuid,
    app_name: &str,
) -> Result<PathBuf, String> {
    // The app name becomes a file name: refuse anything that could escape
    // the org's directory. Real app names are DNS-safe slugs.
    if app_name.is_empty()
        || app_name.contains('/')
        || app_name.contains('\\')
        || app_name.contains("..")
    {
        return Err(format!(
            "invalid app name for a local deploy record: {app_name}"
        ));
    }
    let apps_dir = state_root.join(org_id.to_string()).join("apps");
    let exact = apps_dir.join(format!("{app_name}.json"));
    // cap#466 D3: existing-state tolerance at the record lookup, never a
    // rename. The exact path is the record this machine writes. When it is
    // absent, ONE read of the org's `apps` directory looks for entries
    // whose file name, ASCII-folded, is the key's record file name - the
    // record under a differently-cased name an older version (or a
    // pre-fold write) may have left. Exactly one match is the record, read
    // in place (nothing is renamed, rewritten or migrated); zero matches
    // is today's "no record" behaviour (every gate stays off); two
    // distinct matches are refused by name: the gate must never pick one
    // on its own.
    if exact.exists() {
        return Ok(exact);
    }
    let want = format!("{app_name}.json").to_ascii_lowercase();
    let mut matches: Vec<PathBuf> = Vec::new();
    match std::fs::read_dir(&apps_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().to_ascii_lowercase() == want {
                    matches.push(entry.path());
                }
            }
        }
        // No `apps` directory at all is the everyday "no record" case;
        // anything else is an obstruction, not an absent record (the
        // never-quietly-absent discipline: the gates must not read a
        // record that exists but cannot be seen as "no record").
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "cannot read the deploy record directory {}: {error} (remove the \
                 obstruction; nothing was sent to the TEE)",
                apps_dir.display()
            ));
        }
    }
    match matches.len() {
        0 => Ok(exact),
        1 => Ok(matches.remove(0)),
        _ => {
            let listed = matches
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "ambiguous deploy record for app {app_name}: {listed} all name this app's \
                 record on this machine; remove the one(s) you know are stale before re-running \
                 (nothing was sent to the TEE)"
            ))
        }
    }
}

/// Read and validate one binding file.
///
/// A file that exists but cannot be read or parsed is an error naming the
/// file and the way out: this is a security record, and quietly treating a
/// damaged one as absent would switch the org and deployment checks off for
/// the app. A parseable file with another format version (one a newer CLI
/// wrote), or whose `org_id` disagrees with the directory it sits in (one
/// copied between orgs), is ignored.
fn read_binding(path: &std::path::Path) -> Result<Option<StoredAppDeployBinding>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "could not read the app deploy record {}: {error}",
                path.display()
            ));
        }
    };
    let stored: StoredAppDeployBinding = serde_json::from_str(&raw).map_err(|error| {
        format!(
            "the app deploy record {} is damaged ({error}); repair it, or remove it, which \
             drops this machine's organization and newest-deployment checks for the app until \
             the next deploy records them again",
            path.display()
        )
    })?;
    let dir_org = path
        .ancestors()
        .nth(2)
        .and_then(|ancestor| ancestor.file_name())
        .and_then(|name| name.to_str())
        .and_then(|name| name.parse::<Uuid>().ok());
    if stored.version != BINDING_VERSION
        || dir_org.is_none_or(|org| org.to_string() != stored.org_id)
    {
        return Ok(None);
    }
    Ok(Some(stored))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::app::tests::isolated_state_env;

    /// cap#489: the same app name deployed from two orgs off this machine
    /// must not pass the org check for either org's trust state on the
    /// org check alone. Without the command-level --org confirmation the
    /// gate refuses and LISTS every org that holds a record (the one
    /// /users/me reports first); with the confirmation (already reconciled
    /// against /users/me at the command level) the active org's record
    /// wins, exactly as today.
    #[test]
    fn two_org_records_refuse_without_the_org_flag_and_list_both() {
        let _env = isolated_state_env("http://127.0.0.1:1", false);
        let paths = CliPaths::resolve().unwrap();
        let org_a = Uuid::new_v4();
        let org_b = Uuid::new_v4();
        record_org_binding(&paths, &org_a, "demo").unwrap();
        record_org_binding(&paths, &org_b, "demo").unwrap();
        let high_water = DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: chrono::Utc::now(),
        };
        advance_deploy_high_water(&paths, &org_b, "demo", &high_water).unwrap();

        // No flag: the ambiguity refusal lists BOTH orgs (either order of
        // reporting org) and names the --org remedy.
        for active_org in [org_a, org_b] {
            let refusal = enforce_org_binding(&paths, "demo", &active_org, false)
                .expect_err("two org records without --org must refuse");
            assert!(
                refusal.contains(&org_a.to_string()) && refusal.contains(&org_b.to_string()),
                "the ambiguity refusal lists every org holding a record: {refusal}"
            );
            assert!(
                refusal.contains("--org"),
                "the refusal tells the user to pass --org: {refusal}"
            );
            assert!(
                refusal.contains("more than one organization"),
                "the refusal names the ambiguity: {refusal}"
            );
        }

        // With the flag (reconciled at the command level): today's
        // behavior — the active org's own record governs.
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_a, true).unwrap(),
            None,
            "org A's record has no high-water"
        );
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_b, true).unwrap(),
            Some(high_water),
            "org B's record keeps its high-water"
        );

        // A single record under one org: unchanged, with or without a flag.
        let org_c = Uuid::new_v4();
        record_org_binding(&paths, &org_c, "solo").unwrap();
        assert!(enforce_org_binding(&paths, "solo", &org_c, false).is_ok());
        assert!(enforce_org_binding(&paths, "solo", &org_c, true).is_ok());
        // And zero records: the gate stays off, with or without a flag.
        assert_eq!(
            enforce_org_binding(&paths, "ghost", &org_c, false).unwrap(),
            None
        );
    }

    /// A damaged record is refused, naming the file and the way out, both
    /// under the active org and when found under another org: it is never
    /// quietly treated as absent (that would switch the checks off).
    #[test]
    fn a_damaged_record_is_refused_naming_the_file() {
        let _env = isolated_state_env("http://127.0.0.1:1", false);
        let paths = CliPaths::resolve().unwrap();
        let recorded_org = Uuid::new_v4();
        let path = binding_path(&paths, &recorded_org, "demo").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{ not json").unwrap();

        for active_org in [recorded_org, Uuid::new_v4()] {
            let refusal = enforce_org_binding(&paths, "demo", &active_org, false)
                .expect_err("a damaged record must not read as absent");
            assert!(
                refusal.contains(&path.display().to_string())
                    && refusal.contains("damaged")
                    && refusal.contains("remove it"),
                "the refusal names the file and the way out: {refusal}"
            );
        }
    }

    /// After the platform accepted a deploy, a record that cannot be written
    /// is a warning naming the app and the file, never an error that would
    /// abort the deploy command.
    #[test]
    fn a_record_write_failure_after_acceptance_is_a_warning() {
        let _env = isolated_state_env("http://127.0.0.1:1", false);
        let paths = CliPaths::resolve().unwrap();
        let org = Uuid::new_v4();
        let high_water = DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: chrono::Utc::now(),
        };

        // Writable state: nothing to warn about.
        assert_eq!(
            record_org_binding_after_acceptance(&paths, &org, "demo"),
            None
        );
        assert_eq!(
            advance_deploy_high_water_after_takeover(&paths, &org, "demo", &high_water),
            None
        );

        // A file where the org's `apps` directory belongs makes every write
        // under it fail.
        let blocked = Uuid::new_v4();
        let apps_dir = paths
            .root
            .join("state")
            .join(blocked.to_string())
            .join("apps");
        std::fs::create_dir_all(apps_dir.parent().unwrap()).unwrap();
        std::fs::write(&apps_dir, "not a directory").unwrap();

        let warning = record_org_binding_after_acceptance(&paths, &blocked, "demo")
            .expect("a failed write is reported");
        assert!(
            warning.starts_with("warning:")
                && warning.contains("demo")
                && warning.contains(&apps_dir.display().to_string()),
            "the warning names the app and the file: {warning}"
        );
        let warning =
            advance_deploy_high_water_after_takeover(&paths, &blocked, "demo", &high_water)
                .expect("a failed write is reported");
        assert!(
            warning.starts_with("warning:")
                && warning.contains(&high_water.deploy_id)
                && warning.contains(&apps_dir.display().to_string()),
            "the warning names the deployment and the file: {warning}"
        );
    }

    /// cap#466 D6(b): existing state - a record under a MIXED-CASE file
    /// name - is found by the folded key and the gates are ON. The record
    /// is read in place: nothing is renamed, rewritten or migrated.
    #[test]
    fn a_mixed_case_record_on_disk_is_found_and_the_gates_are_on() {
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        record_org_binding(&paths, &org_id, "Demo").unwrap();
        let at =
            |seconds: i64| chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0).unwrap();
        let mark = enclava_cli::descriptor::DeployHighWater {
            deploy_id: "22222222-2222-2222-2222-222222222222".to_string(),
            created_at: at(2000),
        };
        advance_deploy_high_water(&paths, &org_id, "Demo", &mark).unwrap();
        let record = binding_path(&paths, &org_id, "Demo").unwrap();
        let before = std::fs::read(&record).unwrap();

        // The folded key finds the mixed-case record: the gates are ON and
        // the mark governs.
        assert_eq!(
            enforce_org_binding(&paths, "demo", &org_id, false).unwrap(),
            Some(mark.clone()),
            "the folded key binds the mixed-case record (left/right)"
        );
        // The raw mixed-case name binds it too (the lookup folds both
        // sides on disk), and NOTHING was renamed or rewritten.
        assert_eq!(
            enforce_org_binding(&paths, "DeMo", &org_id, false).unwrap(),
            Some(mark),
            "the raw mixed-case name binds the same record (left/right)"
        );
        assert!(record.exists(), "the record stays at its own path");
        assert_eq!(
            std::fs::read(&record).unwrap(),
            before,
            "the record is read in place: never a rename, rewrite or migration"
        );
    }

    /// cap#466 D6(c): two distinct files folding to the same key are
    /// refused by name - the gate must never pick one on its own.
    #[test]
    fn two_record_files_folding_to_one_key_are_refused_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        record_org_binding(&paths, &org_id, "Demo").unwrap();
        let apps_dir = dir
            .path()
            .join("state")
            .join(org_id.to_string())
            .join("apps");
        std::fs::copy(apps_dir.join("Demo.json"), apps_dir.join("DEMO.json")).unwrap();

        for key in ["demo", "DeMo"] {
            let refusal = enforce_org_binding(&paths, key, &org_id, false)
                .expect_err("two distinct files folding to one key refuse")
                .to_string();
            assert!(refusal.contains("ambiguous deploy record"), "{refusal}");
            assert!(refusal.contains("Demo.json"), "{refusal}");
            assert!(refusal.contains("DEMO.json"), "{refusal}");
        }
    }

    /// cap#466 D6(d): no record under any case - the gates stay off,
    /// unchanged.
    #[test]
    fn no_record_under_any_case_keeps_the_gates_off() {
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        assert_eq!(
            enforce_org_binding(&paths, "ghost", &org_id, false).unwrap(),
            None
        );
        assert_eq!(
            enforce_org_binding(&paths, "Ghost", &org_id, false).unwrap(),
            None
        );
    }

    /// cap#466 D6(f): the key is the CASE STEP only - a single-character
    /// and an all-digit name resolve (normalize_slug's shape rules would
    /// refuse both at template admission, and that is not this function's
    /// job).
    #[test]
    fn single_character_and_all_digit_names_still_resolve_through_the_key() {
        assert_eq!(ownership_app_key("a"), "a");
        assert_eq!(ownership_app_key("123"), "123");
        assert_eq!(ownership_app_key(" DeMo "), "demo");
        assert_eq!(ownership_app_key("Cd466S5Path"), "cd466s5path");
    }

    /// cap#466 D6(g): the path-escape refusal is unchanged.
    #[test]
    fn the_path_escape_refusal_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let paths = enclava_cli::config::CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let org_id = Uuid::new_v4();
        for hostile in ["../evil", "a/b", "a\\b", ""] {
            let refusal = binding_path(&paths, &org_id, hostile)
                .expect_err("a path escape is refused")
                .to_string();
            assert!(
                refusal.contains("invalid app name for a local deploy record"),
                "{refusal}"
            );
        }
    }

    /// cap#466 D6(h): one source-text pin per D2 call site - the resolved
    /// key (never the raw argument) reaches `enforce_org_binding`,
    /// `get_unlock_endpoint`, `org_signed_deployments` (whose chain ends
    /// in `verify_signed_deployments`) and the `LaunchBinding` record key,
    /// at claim, export-mnemonic, recover, change-password, auto-unlock,
    /// unlock, unlock status, the unlock agent's `name`
    /// (unlock_agent.rs:450) and the deploy-time secret path (app.rs:2505).
    #[test]
    fn ownership_app_key_reaches_every_d2_call_site() {
        fn region<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
            let from = src
                .find(start)
                .unwrap_or_else(|| panic!("missing region start: {start}"));
            let len = src[from..]
                .find(end)
                .unwrap_or_else(|| panic!("missing region end: {end}"));
            &src[from..from + len]
        }
        fn no_ws(text: &str) -> String {
            text.chars().filter(|c| !c.is_whitespace()).collect()
        }
        // Pins every gate call inside `scope` takes the key, and none takes
        // the raw argument.
        fn site(scope: &str, label: &str, needles: &[&str], raw: &str) {
            let scope = no_ws(scope);
            for needle in needles {
                let needle = no_ws(needle);
                assert!(
                    scope.contains(&needle),
                    "D2 call site {label}: the resolved key must reach `{needle}`"
                );
            }
            assert!(
                !scope.contains(&no_ws(raw)),
                "D2 call site {label}: the raw argument must NOT reach `{raw}`"
            );
        }

        let ownership = include_str!("ownership.rs");
        let app = include_str!("app.rs");
        let unlock_agent = include_str!("unlock_agent.rs");
        let unlock_status = include_str!("unlock_status.rs");

        // 1. claim.
        site(
            region(
                ownership,
                "pub async fn claim(",
                "claim_over_launch_bound_tee(",
            ),
            "claim",
            &[
                "ownership_app_key(&app_name)",
                "enforce_org_binding(&paths, &app_key,",
                "resolve_tee_endpoint(&api, &app_key)",
                "org_signed_deployments(org_id, &app_key, &endpoint)",
                "app_name: &app_key",
            ],
            "enforce_org_binding(&paths, &app_name,",
        );
        // 2. export-mnemonic.
        site(
            region(
                ownership,
                "pub async fn export_mnemonic(",
                "export_mnemonic_over_launch_bound_tee(",
            ),
            "export-mnemonic",
            &[
                "ownership_app_key(&app_name)",
                "enforce_org_binding(&paths, &app_key, &org_id, false)",
                "resolve_tee_endpoint(&api, &app_key)",
                "org_signed_deployments(org_id, &app_key, &endpoint)",
                "app_name: &app_key",
            ],
            "enforce_org_binding(&paths, &app_name,",
        );
        // 3. recover.
        site(
            region(
                ownership,
                "pub async fn recover(",
                "let is_tty = super::interactive::stdin_interactive();",
            ),
            "recover",
            &[
                "ownership_app_key(&app_name)",
                "enforce_org_binding(&paths, &app_key,",
                "resolve_tee_endpoint(&api, &app_key)",
                "org_signed_deployments(org_id, &app_key, &endpoint)",
                "app_name: &app_key",
            ],
            "enforce_org_binding(&paths, &app_name,",
        );
        // 4. change-password.
        site(
            region(
                ownership,
                "pub async fn change_password(",
                "let current = secret_from_file_or_prompt(",
            ),
            "change-password",
            &[
                "ownership_app_key(&app_name)",
                "enforce_org_binding(&paths, &app_key,",
                "resolve_tee_endpoint(&api, &app_key)",
                "org_signed_deployments(org_id, &app_key, &endpoint)",
                "app_name: &app_key",
            ],
            "enforce_org_binding(&paths, &app_name,",
        );
        // 5. auto-unlock.
        site(
            region(
                ownership,
                "let app_name = resolve_app_name(&app)?;",
                "tee.complete_transition_quote_crl",
            ),
            "auto-unlock",
            &[
                "ownership_app_key(&app_name)",
                "enforce_org_binding(&paths, &app_key, &org_id, false,",
                "resolve_tee_endpoint(&api, &app_key)",
                "org_signed_deployments(org_id, &app_key, &endpoint)",
                "app_name: &app_key",
            ],
            "enforce_org_binding(&paths, &app_name,",
        );
        // 6. unlock (the shared attest path holds the gates; unlock hands
        //    it the key).
        site(
            region(ownership, "pub async fn unlock(", "pub async fn recover("),
            "unlock",
            &[
                "ownership_app_key(&app_name)",
                "attest_org_bound_tee(&api, org_id, &app_key,",
            ],
            "attest_org_bound_tee(&api, org_id, &app_name,",
        );
        // 7. unlock status: the fold at entry, and the key the descriptor
        //    comparison receives through the chain.
        site(
            region(
                unlock_status,
                "pub async fn run(",
                "async fn app_lock_status(",
            ),
            "unlock status (entry)",
            &[
                "ownership_app_key(name)",
                "app_lock_status(api, org.org_id, owner_key_trusted, name)",
            ],
            "ownership_app_key(args.apps",
        );
        site(
            region(unlock_status, "fn org_binding(", "fn launch_binding("),
            "unlock status (descriptor comparison)",
            &["verify_signed_deployments(&endpoint.signed_deployments, &keyring, app,"],
            "verify_signed_deployments(&endpoint.signed_deployments, &keyring, raw",
        );
        // 8. the unlock agent's `name` (unlock_agent.rs:450).
        site(
            region(
                unlock_agent,
                "async fn unlock_if_locked(",
                "fn parse_webhook_secret(",
            ),
            "unlock agent",
            &[
                "ownership_app_key(name)",
                "attest_org_bound_tee(api, org_id, &app_key, None, org_selected)",
            ],
            "attest_org_bound_tee(api, org_id, name, None, org_selected)",
        );
        // 9. the deploy-time secret path (app.rs:2505 and its companions).
        site(
            region(
                app,
                "async fn ensure_password_storage_unlocked_for_config(",
                "wait_for_deploy_unlock_completion(api",
            ),
            "deploy-time secret path",
            &[
                "ownership_app_key(app_name)",
                "get_unlock_endpoint(&app_key)",
                "enforce_org_binding(&state_paths, &app_key,",
                "org_signed_deployments(org_id, &app_key, &endpoint,",
                "app_name: &app_key",
            ],
            "enforce_org_binding(&state_paths, app_name,",
        );
    }
}
