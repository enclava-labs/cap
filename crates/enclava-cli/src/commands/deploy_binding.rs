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

fn write_binding(path: &std::path::Path, stored: StoredAppDeployBinding) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("could not write the app deploy binding: {error}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(&stored).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("could not write the app deploy binding: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
        .map_err(|error| format!("could not write the app deploy binding: {error}"))?;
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
pub(crate) fn enforce_org_binding(
    paths: &CliPaths,
    app_name: &str,
    current_org: &Uuid,
) -> Result<Option<DeployHighWater>, String> {
    let own = read_binding(&binding_path(paths, current_org, app_name)?)?;
    if let Some(binding) = own {
        return Ok(binding.deploy_high_water);
    }
    // No record under the active org. Look for one under any other org: the
    // platform cannot be allowed to silently redirect the org this machine
    // pinned at deploy time.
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

fn binding_path(paths: &CliPaths, org_id: &Uuid, app_name: &str) -> Result<PathBuf, String> {
    let state_root = paths.root.join("state");
    app_binding_path(&state_root, org_id, app_name)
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
    Ok(state_root
        .join(org_id.to_string())
        .join("apps")
        .join(format!("{app_name}.json")))
}

/// Read and validate one binding file. Corrupt or version-mismatched state
/// is treated as absent (never a new refusal class); a file whose `org_id`
/// disagrees with its directory is ignored for the same reason.
fn read_binding(path: &std::path::Path) -> Result<Option<StoredAppDeployBinding>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("could not read the app deploy binding: {error}")),
    };
    let stored: StoredAppDeployBinding =
        serde_json::from_str(&raw).map_err(|error| error.to_string())?;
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
