//! Resume an in-flight template deploy instead of signing a second one.
//!
//! `template deploy` derives its `Idempotency-Key` from the signed blobs. Those
//! blobs embed a fresh `deploy_id` and `created_at` on every signing, so a
//! retry of an interrupted deploy used to POST a new key and race the
//! deployment already in flight (cap#292). The hold budget is already
//! normalized so a retry *can* keep one key; this module is what actually
//! keeps the signed request byte-stable until that deployment is terminal.
//!
//! A fresh deploy id remains correct once the previous deployment has reached
//! a terminal status — an intentional redeploy, or a retry after a definitive
//! rejection, must not replay the old operation. An empty history list is not
//! that evidence while the saved request is still inside PaaS's replay window:
//! the first POST can be running before its row appears.
//!
//! A list outage is also not evidence the key is still replayable. PaaS keeps
//! a hosted-operation replay for 24h (`replay_expires_at = now() + interval
//! '24 hours'`). Replaying past that window starts another rollout with the
//! original signed deployment id, so an attempt with no in-window timestamp
//! fails closed when history cannot be listed.
//!
//! A destroy-and-recreate keeps the app name and replaces the id. The stored
//! descriptor is bound to the old id and must not be replayed against the
//! replacement. An id change that is not proof of a new row is also not proof
//! the first POST settled, so that case refuses until the deployment is listed
//! or the replay window has passed.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::api_client::template_instance_idempotency_key;
use crate::api_types::CreateTemplateInstanceRequest;
use crate::config::{self, CliPaths};

const STORED_ATTEMPT_VERSION: u32 = 1;

/// Stay an hour inside PaaS's 24h replay window so client/server clock skew
/// cannot turn a forgotten key into a new rollout.
///
/// The window bounds only an absent or settled row. An in-flight row may be
/// replayed at any age because idempotency retention extends for live rows
/// (#402, verified against both servers): enclava-paas keeps a
/// `hosted_operation_intents` row replayable while it is `pending`/
/// `token_pending` (`replay_active` in `server/src/hosted_operations.rs`)
/// and only starts its 24h `replay_expires_at` window at terminalization,
/// while CAP's reservation for a still-retried operation is refreshed by
/// every lease. A reservation quiet for a day is terminalized by the reaper
/// (`IDEMPOTENCY_REAP_HORIZON_SECONDS` in
/// `crates/enclava-api/src/routes/internal.rs`) as `abandoned`, which the
/// route's recovery policy settles as `idempotency_recovery_required` for
/// fail-closed mutations — already retired by
/// [`template_instance_rejection_retires_attempt`]. An over-age replay thus
/// re-posts the original signed bytes into the original key's fate; it never
/// signs a second deployment.
pub const TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS: u64 = 23 * 60 * 60;

/// Settings that identify "the same template deploy command". The signed blobs
/// are deliberately not part of this: they are the volatile half the retry
/// must reuse, not a reason to start over.
#[derive(Debug, Clone, PartialEq)]
pub struct StableTemplateDeployInputs {
    pub template_slug: String,
    pub instance_name: String,
    pub config: serde_json::Value,
    pub bootstrap_pubkey_hash: Option<String>,
    /// The app's current custom domain from the same fresh app read the
    /// command already performs (`None` = no domain). The descriptor embeds
    /// `custom_domains` at signing time, so a stored attempt signed while
    /// the app had a different domain must not replay (cap#419).
    pub custom_domain: Option<String>,
}

/// One row from `GET /apps/{name}/deployments`.
///
/// `reconciled_status` is the stored row status. `status` may be a projection
/// (`stale`, `partial`, …) that does not mean the rollout is still live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedTemplateDeployment {
    pub id: String,
    pub status: String,
    pub reconciled_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentListing {
    Listed(Vec<ObservedTemplateDeployment>),
    /// The list call failed. Do not treat that as "nothing is in flight".
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedTemplateDeployAttempt {
    Absent,
    /// A file exists but cannot be trusted (corrupt, wrong version, wrong app).
    Unreadable,
    Ready(Box<StoredTemplateDeployAttempt>),
}

/// Workflow the CLI must repeat on replay. The create response echoes the
/// catalog at response time, which can change while a deployment is in flight.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredTemplateWorkflow {
    pub unlock_mode: String,
    pub paas_managed_config_keys: Vec<String>,
}

/// Explicit `--log-key` / `--generate-log-key` output from the invocation
/// that signed the request. A retry that died before printing still has to
/// report a generated private-key path. This is not the key the descriptor
/// was signed with: PaaS injects an already-active key even when no flag
/// was passed, and that id is [`NewTemplateDeployAttempt::signed_log_key_id`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredTemplateLogKey {
    pub key_id: String,
    pub private_key_file: Option<String>,
}

/// Metadata captured with a newly signed request. Not part of the POST body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTemplateDeployAttempt {
    /// The app's custom domain this request was signed with (`None` = the
    /// descriptor was signed without a domain).
    pub custom_domain: Option<String>,
    pub unlock_mode: String,
    pub paas_managed_config_keys: Vec<String>,
    /// Key names of the customer config batch being delivered (names only).
    pub customer_config_keys: Vec<String>,
    /// Explicit flag preparation only. Absent when the command passed no
    /// log-key flag, even if the signed request carries an active key.
    pub log_key_id: Option<String>,
    pub log_private_key_file: Option<String>,
    /// Key id baked into the signed deployment (`signed_blobs.log_encryption`).
    /// Distinct from [`Self::log_key_id`]: retry flag checks compare against
    /// this, while output keeps the explicit preparation (including a
    /// generated private-key path).
    pub signed_log_key_id: Option<String>,
    /// The org this request is signed under (the `/users/me` org at signing
    /// time). Stored on the attempt so a resume knows which org the signed
    /// artifacts belong to.
    pub org_id: Option<String>,
    /// The newest deployment this request establishes for the app. Stored
    /// on the attempt and re-applied to the app's binding record when the
    /// replayed POST is accepted.
    pub deploy_high_water: Option<crate::descriptor::DeployHighWater>,
}

/// What this run should POST.
#[derive(Debug)]
pub enum TemplateDeployAttempt {
    /// No in-flight deployment to resume. Sign a new descriptor.
    Fresh,
    /// Re-POST this exact request so the idempotency key hits the in-flight operation.
    Replay {
        request: Box<CreateTemplateInstanceRequest>,
        deploy_id: String,
        workflow: Option<StoredTemplateWorkflow>,
        /// Explicit flag output (generated private-key path). Not the
        /// comparison key — that is `signed_log_key_id` on this variant.
        log_key: Option<StoredTemplateLogKey>,
        customer_config_keys: Vec<String>,
        /// Key id in the signed request. `None` on files that predate the
        /// field; callers fall back to `log_key.key_id`, which was verified
        /// equal to the signed key when a flag was passed.
        signed_log_key_id: Option<String>,
        /// The org the stored request was signed under. `None` on files that
        /// predate the field: no binding record is written for those.
        stored_org_id: Option<String>,
        /// The newest deployment the stored request established. `None` on
        /// files that predate the field. Boxed to keep the enum's variants
        /// close in size.
        stored_deploy_high_water: Option<Box<crate::descriptor::DeployHighWater>>,
    },
    /// A second signed request would race an in-flight deployment. Do not POST.
    Refuse(String),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredTemplateDeployAttempt {
    version: u32,
    scope: String,
    app_id: String,
    deploy_id: String,
    template_slug: String,
    instance_name: String,
    config: serde_json::Value,
    bootstrap_pubkey_hash: Option<String>,
    /// The app's custom domain when this request was signed (`None` = the
    /// descriptor was signed without a domain).
    #[serde(default)]
    custom_domain: Option<String>,
    /// Whether `custom_domain` reflects what was actually signed. Absent on
    /// files written before this field: a missing `custom_domain` there
    /// does not mean None, so the retry selector compares the domains in the
    /// stored signed descriptor instead. Always `true` on files this CLI
    /// writes.
    #[serde(default)]
    custom_domain_recorded: bool,
    customer_descriptor_blob: String,
    org_keyring_blob: String,
    signed_policy_artifact: String,
    customer_config_roll_hold_seconds: Option<u32>,
    /// Key names of the customer config batch this request was signed with
    /// (names only — values are never stored). A retry must re-supply them.
    #[serde(default)]
    customer_config_keys: Vec<String>,
    /// Unix seconds when the request was signed, before the POST. `0` means
    /// the file predates this field and must not be replayed without a live row.
    #[serde(default)]
    created_at_unix: u64,
    /// Set once the POST returned success, even if later CLI steps did not finish.
    #[serde(default)]
    post_accepted: bool,
    #[serde(default)]
    post_accepted_at_unix: Option<u64>,
    /// Catalog workflow used when this request was signed. Absent on files
    /// written before this field existed.
    #[serde(default)]
    workflow: Option<StoredTemplateWorkflow>,
    #[serde(default)]
    log_key: Option<StoredTemplateLogKey>,
    /// Key id the policy response baked into the signed deployment. Absent
    /// on files written before this field; those fall back to `log_key`,
    /// which matches the signed key when a flag was passed and is absent
    /// when it was not (the signed id is then unknown).
    #[serde(default)]
    signed_log_key_id: Option<String>,
    /// The org this request was signed under (`/users/me` at signing time).
    /// Absent on files written before this field: nothing may be inferred
    /// for those, and every org-binding gate stays off.
    #[serde(default)]
    org_id: Option<String>,
    /// The newest deployment this request established for the app (deploy
    /// id + the descriptor's `created_at`). Absent on files written before
    /// this field: the high-water gate stays off for the app.
    #[serde(default)]
    deploy_high_water: Option<crate::descriptor::DeployHighWater>,
    /// Set only after this command finished. A later list outage must not
    /// replay a finished request into a new server generation.
    #[serde(default)]
    completed: bool,
}

impl StoredTemplateDeployAttempt {
    pub fn deploy_id(&self) -> &str {
        &self.deploy_id
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    fn matches_inputs(&self, stable: &StableTemplateDeployInputs) -> bool {
        self.template_slug == stable.template_slug
            && self.instance_name == stable.instance_name
            && self.config == stable.config
            && self.bootstrap_pubkey_hash == stable.bootstrap_pubkey_hash
            // cap#419: the domain the request was signed with is a stable
            // input. A legacy file (marker false) has no `custom_domain`
            // key to compare, so read what was signed from the stored
            // descriptor (cap#466). Deliberately not gated on
            // `custom_domain.is_none()`: a NEW file stored with None (signed
            // without a domain) must still refuse when the app has a domain
            // now (a domain was added since signing).
            && self.signed_domain_matches(stable.custom_domain.as_deref())
    }

    /// The custom domains the stored request was signed with. `None` for a
    /// legacy file whose descriptor cannot be read: that says nothing about
    /// the domain, and the resume path reports it when it parses the blob.
    fn signed_domains(&self) -> Option<Vec<String>> {
        if self.custom_domain_recorded {
            return Some(self.custom_domain.iter().cloned().collect());
        }
        crate::descriptor::custom_domains_from_descriptor_blob(&self.customer_descriptor_blob).ok()
    }

    fn signed_domain_matches(&self, current: Option<&str>) -> bool {
        self.signed_domains()
            .is_none_or(|signed| signed.iter().map(String::as_str).eq(current))
    }

    /// Whether every stable input except the custom domain matches, used to
    /// name the domain change as a refusal's cause when it is the only
    /// difference.
    fn matches_inputs_except_domain(&self, stable: &StableTemplateDeployInputs) -> bool {
        self.template_slug == stable.template_slug
            && self.instance_name == stable.instance_name
            && self.config == stable.config
            && self.bootstrap_pubkey_hash == stable.bootstrap_pubkey_hash
    }

    fn into_request(self) -> CreateTemplateInstanceRequest {
        CreateTemplateInstanceRequest {
            template_slug: self.template_slug,
            instance_name: self.instance_name,
            config: self.config,
            bootstrap_pubkey_hash: self.bootstrap_pubkey_hash,
            customer_descriptor_blob: Some(self.customer_descriptor_blob),
            org_keyring_blob: Some(self.org_keyring_blob),
            signed_policy_artifact: Some(self.signed_policy_artifact),
            customer_config_roll_hold_seconds: self.customer_config_roll_hold_seconds,
        }
    }
}

/// Exclusive lock covering load/list/sign/save/POST for one app. Dropping it
/// releases the lock, including on process death.
///
/// A path-based scope also holds the origin-keyed lock an older CLI still
/// takes, so that CLI cannot write the file this process is migrating.
#[must_use = "dropping the guard releases the template deploy lock"]
pub struct TemplateDeployLock {
    _guard: crate::fslock::FileLockGuard,
    _legacy: Option<crate::fslock::FileLockGuard>,
}

/// Scope the on-disk attempt so two orgs, two API hosts, or two base paths
/// on one host cannot resume each other's signed request for the same app name.
///
/// `selected_org` is `CliConfig::org`, the name `X-Enclava-Org` actually
/// sends. `org switch` updates that name and leaves the credential org id
/// pointing at the previous login, so the id alone must not be the scope.
///
/// `api_base` is the normalized API base (`ApiClient::api_base`), including a
/// discovered path such as `https://host/v1`. The field is still labeled
/// `origin` so a path-less base keeps the same file as before this included
/// the path. `https://host/v1` and `https://host/v2` must not share a file.
pub fn template_deploy_scope(
    active_org_id: Option<&str>,
    config_org_id: Option<&str>,
    active_org_name: Option<&str>,
    selected_org: Option<&str>,
    api_base: &str,
) -> String {
    let org_id = [active_org_id, config_org_id]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .unwrap_or("unknown");
    let selected = [selected_org, active_org_name]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .unwrap_or("-");
    // The base is always part of the scope: two API URLs can share an org id,
    // and two base paths on one host are different APIs. The selected name is
    // always part of it too: a switch must not reuse the previous org's resume
    // file just because the credential id is stale.
    format!("org:{org_id}\nselected:{selected}\norigin:{api_base}")
}

fn nonempty_scope_part(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

/// True when [`template_deploy_scope`] would use the shared `org:unknown` /
/// `selected:-` fallback. An API key with no saved org must not take that
/// path: every such key would share one resume file.
pub fn template_deploy_identity_is_empty(
    active_org_id: Option<&str>,
    config_org_id: Option<&str>,
    active_org_name: Option<&str>,
    selected_org: Option<&str>,
) -> bool {
    nonempty_scope_part(active_org_id)
        .or(nonempty_scope_part(config_org_id))
        .is_none()
        && nonempty_scope_part(selected_org)
            .or(nonempty_scope_part(active_org_name))
            .is_none()
}

/// Org and user from `GET /users/me`, used only when the credential record
/// has no org id and no selected org name.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedResumeIdentity<'a> {
    pub org_id: Option<&'a str>,
    pub org_name: Option<&'a str>,
    pub user_id: Option<&'a str>,
}

/// Resume scope for a deploy or destroy.
///
/// A credential that already has an org id or a selected org keeps today's
/// scope, so files written before this lookup still match. An API-key record
/// with every identity field empty must take the authenticated org and user
/// instead of `org:unknown`. Two keys on one machine otherwise overwrite
/// each other's in-flight request for the same app name. A missing
/// authenticated org or user is an error, not a shared directory.
pub fn template_deploy_scope_for_credentials(
    active_org_id: Option<&str>,
    config_org_id: Option<&str>,
    active_org_name: Option<&str>,
    selected_org: Option<&str>,
    authenticated: Option<&AuthenticatedResumeIdentity<'_>>,
    api_base: &str,
) -> Result<String, &'static str> {
    if !template_deploy_identity_is_empty(
        active_org_id,
        config_org_id,
        active_org_name,
        selected_org,
    ) {
        return Ok(template_deploy_scope(
            active_org_id,
            config_org_id,
            active_org_name,
            selected_org,
            api_base,
        ));
    }
    let Some(authenticated) = authenticated else {
        return Err(
            "authenticated identity is required when credentials have no org; refusing to share template-deploy resume state across API keys",
        );
    };
    let Some(org_id) = nonempty_scope_part(authenticated.org_id) else {
        return Err(
            "authenticated identity has no org id; refusing to share template-deploy resume state across API keys",
        );
    };
    let Some(user_id) = nonempty_scope_part(authenticated.user_id) else {
        return Err(
            "authenticated identity has no user id; refusing to share template-deploy resume state across API keys",
        );
    };
    let selected = nonempty_scope_part(authenticated.org_name).unwrap_or("-");
    // `user:` is only on this fallback. Session credentials already carry an
    // org id, and adding a user line to those scopes would hide their files.
    Ok(format!(
        "org:{org_id}\nuser:{user_id}\nselected:{selected}\norigin:{api_base}"
    ))
}

/// Origin-keyed scope an older CLI wrote before the API base path was part
/// of the key. `None` when this scope is already origin-keyed.
///
/// A path-based API and this legacy scope must be locked together. The older
/// CLI still locks and writes the origin-keyed file, and a retry that cannot
/// see that file signs a second deployment.
pub fn legacy_origin_scope(scope: &str) -> Option<String> {
    let (prefix, api_base) = scope.rsplit_once("\norigin:")?;
    let origin = origin_of_api_base(api_base)?;
    if origin == api_base {
        return None;
    }
    Some(format!("{prefix}\norigin:{origin}"))
}

/// Same canonical origin [`crate::api_client::ApiClient::origin`] stored
/// before the base path was included. Derived from the already-normalized
/// base so `https://example.com/v1` maps back to `https://example.com`.
fn origin_of_api_base(api_base: &str) -> Option<String> {
    let url = reqwest::Url::parse(api_base).ok()?;
    url.host()?;
    Some(url.origin().ascii_serialization())
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The app this command will sign for.
///
/// A destroy-and-recreate keeps the name and replaces the id. A still-live
/// deploy can also change the id the platform serves before its row is listed.
/// Those are not the same decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentTemplateApp {
    pub id: String,
    /// Platform `created_at` as unix seconds. `None` when it could not be parsed.
    pub created_at_unix: Option<u64>,
}

/// Server clock ahead of this machine must not look like a new app row.
/// A replacement row is created when the user destroys and recreates, which
/// is later than this margin. A same-row id change is not.
const APP_RECREATE_SKEW_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredAppIdentity {
    Same,
    /// This app row was created after the stored request. The descriptor is
    /// bound to a destroyed app and must not be replayed.
    Recreated,
    /// Ids differ, but this may still be a presentation change on the same
    /// row while the first POST is in flight.
    Unproven,
}

fn stored_app_identity(
    stored: &StoredTemplateDeployAttempt,
    current: &CurrentTemplateApp,
) -> StoredAppIdentity {
    if stored.app_id == current.id {
        return StoredAppIdentity::Same;
    }
    // An undated file cannot prove the row is newer. Fail closed.
    if let Some(created) = current.created_at_unix
        && stored.created_at_unix != 0
        && created
            > stored
                .created_at_unix
                .saturating_add(APP_RECREATE_SKEW_SECS)
    {
        return StoredAppIdentity::Recreated;
    }
    StoredAppIdentity::Unproven
}

/// Whether the stored request was signed for password mode.
///
/// Files written before `workflow` existed are password mode only when they
/// carry a bootstrap hash. Auto mode stores no hash.
pub fn loaded_attempt_is_password(loaded: &LoadedTemplateDeployAttempt) -> bool {
    match loaded {
        LoadedTemplateDeployAttempt::Ready(stored) => stored
            .workflow
            .as_ref()
            .map(|workflow| workflow.unlock_mode == "password")
            .unwrap_or(stored.bootstrap_pubkey_hash.is_some()),
        _ => false,
    }
}

/// Hash to compare against a stored request.
///
/// A catalog unlock-mode change must not reject a live replay: match the hash
/// the request was signed with, and let the replay branch restore that mode.
/// Password-to-password is different. That hash is derived from the local
/// recovery seed or read from the saved per-app bootstrap key. Substituting
/// the stored hash would replay a descriptor after the seed rotated, while
/// ownership claim uses the newly derived key.
///
/// `current_password_hash` is that comparison hash, computed without writing
/// the bootstrap key. Pass it only when the catalog is password mode, or when
/// the catalog entry is gone and the stored request is itself password (see
/// [`catalog_unlock_mode_for_resume`]). `None` means it was not derived. A
/// password stored request then does not match, so a missing key cannot
/// resume a descriptor it cannot claim.
pub fn bootstrap_hash_for_resume_match(
    loaded: &LoadedTemplateDeployAttempt,
    catalog_unlock_mode: &str,
    current_password_hash: Option<String>,
) -> Option<String> {
    let LoadedTemplateDeployAttempt::Ready(stored) = loaded else {
        return current_password_hash;
    };
    if loaded_attempt_is_password(loaded) && catalog_unlock_mode == "password" {
        current_password_hash
    } else {
        stored.bootstrap_pubkey_hash.clone()
    }
}

/// Unlock mode to use when matching a stored request.
///
/// A live catalog entry wins, including a password-to-auto change that must
/// keep the hash the request was signed with. A missing catalog entry is not
/// that change: a stored password request still has to be compared against
/// the saved or derived bootstrap key, or a removed template would replay a
/// descriptor this machine can no longer claim. An absent catalog and a
/// non-password stored request match the stored hash.
pub fn catalog_unlock_mode_for_resume(
    catalog_unlock_mode: Option<&str>,
    loaded: &LoadedTemplateDeployAttempt,
) -> String {
    if let Some(mode) = nonempty_scope_part(catalog_unlock_mode) {
        return mode.to_string();
    }
    if loaded_attempt_is_password(loaded) {
        "password".to_string()
    } else {
        String::new()
    }
}

/// Bootstrap hash stored with this attempt, if the file could be read.
pub fn loaded_bootstrap_pubkey_hash(loaded: &LoadedTemplateDeployAttempt) -> Option<&str> {
    match loaded {
        LoadedTemplateDeployAttempt::Ready(stored) => stored.bootstrap_pubkey_hash.as_deref(),
        _ => None,
    }
}

/// Which local key to hash when deciding whether a password replay can still
/// be claimed.
///
/// Ownership claim reads the per-app bootstrap key before it derives one from
/// the recovery seed. A seed that was removed or replaced must not hide that
/// saved key: if its hash is the one in the signed request, the replay is
/// still completable. A saved key that does not match falls back to the seed,
/// so a previous overwrite can still be restored when the seed derives the
/// signed hash. Neither match refuses the replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordResumeKeySource {
    Saved,
    Derived,
}

pub fn password_resume_key_source(
    saved_hash: Option<&str>,
    derived_hash: Option<&str>,
    stored_hash: Option<&str>,
) -> Option<PasswordResumeKeySource> {
    let saved_matches = saved_hash.is_some_and(|hash| stored_hash == Some(hash));
    if saved_matches {
        return Some(PasswordResumeKeySource::Saved);
    }
    let derived_matches = derived_hash.is_some_and(|hash| stored_hash == Some(hash));
    if derived_matches || (saved_hash.is_none() && derived_hash.is_some()) {
        return Some(PasswordResumeKeySource::Derived);
    }
    if saved_hash.is_some() {
        return Some(PasswordResumeKeySource::Saved);
    }
    None
}

/// Marker for [`password_resume_key_source_seed_fallible`]'s error arm: the
/// recovery-seed failure must surface to the caller instead of being
/// swallowed as "no key".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedError;

/// [`password_resume_key_source`] for runs where deriving from the recovery
/// seed failed ([`SeedError`] must surface the seed error).
///
/// A seed error must not pre-empt a saved per-app key that answers the signed
/// request (#402): ownership claim reads the saved file before it derives
/// from the seed, so a broken, removed, or replaced seed cannot hide a key
/// that can still finish the deploy. The error surfaces only when no saved
/// key matches — an unreadable source is not a match.
pub fn password_resume_key_source_seed_fallible(
    saved_hash: Option<&str>,
    derived_hash: Option<&str>,
    seed_error: bool,
    stored_hash: Option<&str>,
) -> Result<Option<PasswordResumeKeySource>, SeedError> {
    if !seed_error {
        return Ok(password_resume_key_source(
            saved_hash,
            derived_hash,
            stored_hash,
        ));
    }
    if saved_hash.is_some_and(|hash| stored_hash == Some(hash)) {
        return Ok(Some(PasswordResumeKeySource::Saved));
    }
    Err(SeedError)
}

/// A resumed deploy re-posts the stored request byte-identically, so this
/// run's `--log-key` / `--generate-log-key` cannot change what it carries.
/// A retry naming different flags is diverging and must refuse instead of
/// silently ignoring them (#402).
///
/// `stored_key_id` is the key the request was signed with
/// ([`signed_log_key_id_for_replay`]), not only an explicit flag. PaaS
/// injects an already-active key into agent-policy even when the original
/// command passed no flag, and that key enters the signed deployment.
///
/// `--log-key` naming that signed id resumes: it does not promise a new
/// file. `--generate-log-key` does. A replay never calls key generation, so
/// generation is permitted only when this attempt already recorded a
/// private key for that id ([`recorded_generated_private_key_file`]) and the
/// retry does not ask to write a different path. Otherwise the command
/// would succeed without writing the file the flag promises (#403).
pub fn replay_log_key_flag_conflict(
    stored_key_id: Option<&str>,
    log_key: Option<&str>,
    generate_log_key: Option<&str>,
    stored_private_key_file: Option<&str>,
    requested_private_key_file: Option<&std::path::Path>,
) -> Result<(), String> {
    if log_key.is_some() && generate_log_key.is_some() {
        return Err("--log-key and --generate-log-key cannot be used together".to_string());
    }
    let Some(requested) = log_key.or(generate_log_key) else {
        // No flags: the replay keeps the stored key, identical by design.
        return Ok(());
    };
    if stored_key_id != Some(requested) {
        let flag = if log_key.is_some() {
            "--log-key"
        } else {
            "--generate-log-key"
        };
        let stored = match stored_key_id {
            Some(key_id) => format!("log key `{key_id}`"),
            None => "no log-encryption key".to_string(),
        };
        return Err(format!(
            "the template deploy being resumed re-posts the request signed on this machine byte-identically, so {flag} `{requested}` would be silently ignored: that request was signed with {stored}. A new deployment was not started. Retry the original command to resume that deployment, or destroy the app and deploy again.",
        ));
    }
    // The id matches. Naming it with --log-key does not promise a file.
    if generate_log_key.is_none() {
        return Ok(());
    }
    // --generate-log-key promises a private key the replay will not create.
    let Some(stored_path) = nonempty_private_key_path(stored_private_key_file) else {
        let file = match requested_private_key_file {
            Some(path) => format!("`{}`", path.display()),
            None => "a private-key file".to_string(),
        };
        return Err(format!(
            "the template deploy being resumed re-posts the request signed on this machine byte-identically, so --generate-log-key `{requested}` would not generate a private key or write {file}: that request was signed with log key `{requested}` and no private key was generated on this machine. A new deployment was not started. Retry the original command without --generate-log-key to resume that deployment, or destroy the app and deploy again.",
        ));
    };
    if let Some(requested_path) = requested_private_key_file
        && !private_key_paths_consistent(stored_path, requested_path)
    {
        return Err(format!(
            "the template deploy being resumed re-posts the request signed on this machine byte-identically, so --log-private-key-file `{}` would not be written: the private key was already written to `{stored_path}`. A new deployment was not started. Retry with --log-private-key-file `{stored_path}`, or omit --log-private-key-file, to resume that deployment.",
            requested_path.display(),
        ));
    }
    Ok(())
}

/// Private-key path recorded for `stored_key_id`, if this attempt generated
/// one. A path stored under a different explicit key id is not evidence that
/// this signed key was generated on this machine.
pub fn recorded_generated_private_key_file<'a>(
    stored_key_id: Option<&str>,
    stored_log_key: Option<&'a StoredTemplateLogKey>,
) -> Option<&'a str> {
    let key = stored_log_key?;
    if stored_key_id != Some(key.key_id.as_str()) {
        return None;
    }
    nonempty_private_key_path(key.private_key_file.as_deref())
}

fn nonempty_private_key_path(path: Option<&str>) -> Option<&str> {
    path.map(str::trim).filter(|path| !path.is_empty())
}

/// The retry did not ask for a different file. Omitting
/// `--log-private-key-file` is consistent: output reports the stored path.
/// A named path must be the path already written. Component equality only —
/// a different spelling (`./`, relative vs absolute) refuses, and the error
/// names the stored path.
fn private_key_paths_consistent(stored: &str, requested: &std::path::Path) -> bool {
    std::path::Path::new(stored) == requested
}

/// Key id the resumed request was signed with.
///
/// `signed_log_key_id` is the policy response's key, persisted separately
/// from explicit `--log-key` / `--generate-log-key` output. Files written
/// before that field fall back to the explicit key, which was verified
/// equal to the signed key when a flag was passed. Absent both, the
/// signed key is unknown and a retry flag must refuse.
pub fn signed_log_key_id_for_replay<'a>(
    signed_log_key_id: Option<&'a str>,
    explicit_log_key_id: Option<&'a str>,
) -> Option<&'a str> {
    signed_log_key_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .or(explicit_log_key_id)
}

/// Whether this attempt must satisfy password-mode gates.
///
/// A stored password workflow is not a gate by itself. Selection returns
/// Fresh when that deployment is terminal, completed, or the template
/// differs, and a fresh auto-mode deploy must not be rejected for a missing
/// password. A replay uses the signed unlock mode. A fresh sign uses the
/// catalog. A refusal deploys nothing.
pub fn attempt_expects_password_preflight(
    attempt: &TemplateDeployAttempt,
    catalog_unlock_mode: &str,
) -> bool {
    match attempt {
        TemplateDeployAttempt::Replay { workflow, .. } => workflow
            .as_ref()
            .is_some_and(|workflow| workflow.unlock_mode == "password"),
        TemplateDeployAttempt::Fresh => catalog_unlock_mode == "password",
        TemplateDeployAttempt::Refuse(_) => false,
    }
}

/// Identity to pass selection when this name has no app.
///
/// An empty id cannot equal a stored app id: load rejects an empty id. The
/// timestamp is the moment this command observed the absence. A stored
/// request older than the recreate skew is a destroyed app and may sign
/// fresh. A newer one is unproven: do not replay it, and do not replace it
/// until it is listed or the replay window has passed.
pub fn current_app_when_name_is_absent(now_unix: u64) -> CurrentTemplateApp {
    CurrentTemplateApp {
        id: String::new(),
        created_at_unix: Some(now_unix),
    }
}

pub fn select_template_deploy_attempt(
    loaded: LoadedTemplateDeployAttempt,
    stable: &StableTemplateDeployInputs,
    current_app: &CurrentTemplateApp,
    deployments: &DeploymentListing,
    now_unix: u64,
) -> TemplateDeployAttempt {
    let unreadable = matches!(loaded, LoadedTemplateDeployAttempt::Unreadable);
    let usable = match loaded {
        LoadedTemplateDeployAttempt::Ready(stored)
            if stored.instance_name == stable.instance_name =>
        {
            Some(stored)
        }
        _ => None,
    };

    let Some(rows) = listed_rows(deployments) else {
        return attempt_without_listing(usable, unreadable, stable, current_app, now_unix);
    };

    let inflight: Vec<&ObservedTemplateDeployment> = rows
        .iter()
        .filter(|deployment| deployment_is_in_flight(deployment))
        .collect();

    if let Some(stored) = usable {
        return select_stored_attempt(stored, stable, current_app, rows, &inflight, now_unix);
    }

    // The deploy id is inside the file. Without it, a settled row can be an
    // older rollout while the interrupted POST is still missing from history.
    // A list outage already refuses this case; a successful list must too.
    if unreadable {
        if let Some(deployment) = inflight.first().copied() {
            return TemplateDeployAttempt::Refuse(inflight_refuse_message(
                stable,
                deployment,
                "the stored signed request on this machine is unreadable, so it cannot be resumed. A new deployment was not started. Retry from the machine that started it, wait for it to finish, or destroy the app and deploy again. Destroying the app removes the stored request.",
            ));
        }
        return TemplateDeployAttempt::Refuse(format!(
            "the stored template deploy request for `{}` is unreadable, so it is not safe to sign a new one. A new deployment was not started. Retry when that request can be read, or destroy the app and deploy again. Destroying the app removes the stored request.",
            stable.instance_name
        ));
    }

    if let Some(deployment) = inflight.first().copied() {
        return TemplateDeployAttempt::Refuse(inflight_refuse_message(
            stable,
            deployment,
            "this machine does not have the original signed request to resume it. A new deployment was not started. Retry from the machine that started it, wait for it to finish, or destroy the app and deploy again.",
        ));
    }
    TemplateDeployAttempt::Fresh
}

fn select_stored_attempt(
    stored: Box<StoredTemplateDeployAttempt>,
    stable: &StableTemplateDeployInputs,
    current_app: &CurrentTemplateApp,
    rows: &[ObservedTemplateDeployment],
    inflight: &[&ObservedTemplateDeployment],
    now_unix: u64,
) -> TemplateDeployAttempt {
    // `deliver_managed_template_config` is app-scoped. Continuing the stored
    // workflow while a different deployment is live can enqueue the old
    // template's configuration for the newer rollout. Refuse even when the
    // stored row is also still in flight.
    if let Some(deployment) = inflight
        .iter()
        .copied()
        .find(|deployment| deployment.id != stored.deploy_id)
    {
        return TemplateDeployAttempt::Refuse(inflight_refuse_message(
            stable,
            deployment,
            "another deployment is in flight, so the stored request was not sent. Resuming it could apply this template's configuration to the newer rollout, and a new deployment was not started. Wait for every in-flight deployment to finish, or destroy the app, then deploy again.",
        ));
    }

    match stored_app_identity(&stored, current_app) {
        StoredAppIdentity::Recreated => TemplateDeployAttempt::Fresh,
        StoredAppIdentity::Unproven => {
            select_unproven_app_mismatch(stored, stable, current_app, rows, now_unix)
        }
        StoredAppIdentity::Same => select_same_app_attempt(stored, stable, rows, now_unix),
    }
}

fn select_same_app_attempt(
    stored: Box<StoredTemplateDeployAttempt>,
    stable: &StableTemplateDeployInputs,
    rows: &[ObservedTemplateDeployment],
    now_unix: u64,
) -> TemplateDeployAttempt {
    let our_row = rows
        .iter()
        .find(|deployment| deployment.id == stored.deploy_id);
    let ours_inflight = our_row.is_some_and(deployment_is_in_flight);

    // A visible row that is not live is not "absent". Replaying it after the
    // server forgets the key restarts a deployment the user cancelled or that
    // a projection already shows as stale. A competing in-flight row was
    // already refused above, so nothing else is rolling out.
    if our_row.is_some() && !ours_inflight {
        return TemplateDeployAttempt::Fresh;
    }

    if stored.matches_inputs(stable) {
        if stored.completed && !ours_inflight {
            return TemplateDeployAttempt::Fresh;
        }
        // A live row is affirmative evidence the operation still exists.
        // An absent row may replay only while the key is still inside the
        // server window; after that, the same key opens a new generation.
        if ours_inflight || replay_within_window(&stored, now_unix) {
            return replay(stored);
        }
        if !replay_window_known(&stored) {
            return TemplateDeployAttempt::Refuse(format!(
                "the stored template deploy request for `{}` has no timestamp and its deployment is not visible yet. Replaying or replacing it could race the original request. A new deployment was not started. Retry once that deployment is listed, or destroy the app and deploy again.",
                stable.instance_name
            ));
        }
        return TemplateDeployAttempt::Fresh;
    }

    if let Some(deployment) = our_row.filter(|_| ours_inflight) {
        return TemplateDeployAttempt::Refuse(inflight_refuse_message(
            stable,
            deployment,
            inflight_mismatch_reason(&stored, stable),
        ));
    }
    // Nothing visible is in flight and the stored request does not match this
    // command. An empty list is not proof the previous POST settled: the row
    // can still be missing while that request runs. Keep the saved attempt
    // authoritative until it is past the replay window.
    if !stored.completed
        && (replay_within_window(&stored, now_unix) || !replay_window_known(&stored))
        && stored.matches_inputs_except_domain(stable)
    {
        return TemplateDeployAttempt::Refuse(unlisted_domain_change_message(
            &stored,
            stable,
            &DeploymentListing::Listed(Vec::new()),
            now_unix,
        ));
    }
    if !stored.completed && replay_within_window(&stored, now_unix) {
        return TemplateDeployAttempt::Refuse(format!(
            "a previous template deploy for `{}` was signed on this machine and is not visible in deployment history yet. This command's settings differ from that signed request, so a new deployment was not started (the first request may still be running). Retry the original command to resume it.",
            stable.instance_name
        ));
    }
    if !stored.completed && !replay_window_known(&stored) {
        return TemplateDeployAttempt::Refuse(format!(
            "a previous template deploy for `{}` is stored on this machine without a timestamp, and deployment history does not show it. This command's settings differ, so a new deployment was not started. Retry the original command, or destroy the app and deploy again.",
            stable.instance_name
        ));
    }
    TemplateDeployAttempt::Fresh
}

fn select_unproven_app_mismatch(
    stored: Box<StoredTemplateDeployAttempt>,
    stable: &StableTemplateDeployInputs,
    current_app: &CurrentTemplateApp,
    rows: &[ObservedTemplateDeployment],
    now_unix: u64,
) -> TemplateDeployAttempt {
    let our_row = rows
        .iter()
        .find(|deployment| deployment.id == stored.deploy_id);
    let ours_inflight = our_row.is_some_and(deployment_is_in_flight);

    // The signed deployment is on this app, so the id change is a presentation
    // change during a live operation, not a recreate. Resume it.
    if ours_inflight && stored.matches_inputs(stable) {
        return replay(stored);
    }
    if let Some(deployment) = our_row.filter(|_| ours_inflight) {
        return TemplateDeployAttempt::Refuse(inflight_refuse_message(
            stable,
            deployment,
            inflight_mismatch_reason(&stored, stable),
        ));
    }
    if our_row.is_some() {
        return TemplateDeployAttempt::Fresh;
    }
    // Not listed on this app. Do not replay a descriptor bound to a different
    // id (the platform can return the old operation's cached response). Do not
    // sign fresh while that request may still be running on this row.
    if !stored.completed
        && (replay_within_window(&stored, now_unix) || !replay_window_known(&stored))
    {
        return TemplateDeployAttempt::Refuse(absent_or_unproven_message(
            stable,
            &stored,
            current_app,
        ));
    }
    TemplateDeployAttempt::Fresh
}

/// Refusal for a stored request that differs only in the custom domain and
/// is not in deployment history. Each variant names only what can release it:
/// restoring the domain does not help once the request has no usable window.
fn unlisted_domain_change_message(
    stored: &StoredTemplateDeployAttempt,
    stable: &StableTemplateDeployInputs,
    deployments: &DeploymentListing,
    now_unix: u64,
) -> String {
    let name = |domains: &[String]| match domains {
        [] => "no custom domain".to_string(),
        domains => format!("`{}`", domains.join("`, `")),
    };
    let signed = stored.signed_domains().unwrap_or_default();
    let current: Vec<String> = stable.custom_domain.iter().cloned().collect();
    let changed = format!(
        "the app's custom domain changed since the stored template deploy request for `{}` was signed on this machine (signed with {}, the app now has {}).",
        stable.instance_name,
        name(&signed),
        name(&current),
    );
    let history = match deployments {
        DeploymentListing::Listed(_) => "That request is not visible in deployment history yet",
        DeploymentListing::Unavailable => "Deployment history could not be read",
    };

    if !stored.completed && !replay_window_known(stored) {
        return format!(
            "{changed} {history}, and the stored request has no date, so a new deployment was not started and waiting alone will not release it. Run this command again once deployment history shows deployment `{}` finished. If it never appears there, destroy the app and deploy again; destroying deletes the app and its data.",
            stored.deploy_id
        );
    }
    if stored.completed || !replay_within_window(stored, now_unix) {
        return format!(
            "{changed} {history}, so a new deployment was not started. Run this command again once it can be read: a new deployment can be signed if it shows no deployment still running."
        );
    }

    let until = stored
        .created_at_unix
        .saturating_add(TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS);
    let until = i64::try_from(until)
        .ok()
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(|time| time.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("unix time {until}"));
    let restore = match (signed.as_slice(), current.as_slice()) {
        ([domain], current) => {
            let routed = match current {
                [now] => format!("routing for `{now}`"),
                _ => "the app's routing".to_string(),
            };
            format!(
                " Restoring `{domain}` may let the stored request resume sooner, but it changes {routed} immediately, and the request can still be refused; if it is, wait as above."
            )
        }
        ([], [domain]) => format!(
            " Removing `{domain}` may let the stored request resume sooner, but `{domain}` stops being routed immediately, and the request can still be refused; if it is, wait as above."
        ),
        _ => String::new(),
    };
    format!(
        "{changed} {history} and the request may still be running, so a new deployment was not started. Wait until after {until}, then run this command again: a new deployment can be signed once deployment history can be read and shows no deployment still running.{restore}"
    )
}

fn absent_or_unproven_message(
    stable: &StableTemplateDeployInputs,
    stored: &StoredTemplateDeployAttempt,
    current_app: &CurrentTemplateApp,
) -> String {
    if current_app.id.is_empty() {
        return format!(
            "app `{}` was not found, and a stored template deploy request signed for app id `{}` is still on this machine. The stored request was not sent, and a new deployment was not started. Retry when that app is listed, or destroy the name and deploy again. Destroying the app removes the stored request.",
            stable.instance_name, stored.app_id
        );
    }
    format!(
        "the stored template deploy request for `{}` was signed for app id `{}`, but this app's id is `{}` and deployment `{}` is not listed. The stored request was not sent, and a new deployment was not started. Retry once that deployment is listed, or destroy the app and deploy again.",
        stable.instance_name, stored.app_id, current_app.id, stored.deploy_id
    )
}

fn attempt_without_listing(
    usable: Option<Box<StoredTemplateDeployAttempt>>,
    unreadable: bool,
    stable: &StableTemplateDeployInputs,
    current_app: &CurrentTemplateApp,
    now_unix: u64,
) -> TemplateDeployAttempt {
    if let Some(stored) = usable {
        match stored_app_identity(&stored, current_app) {
            // The replacement app has no stored attempt of its own. A list
            // outage must not block that first deploy, and the old descriptor
            // must not be replayed against it.
            StoredAppIdentity::Recreated => return TemplateDeployAttempt::Fresh,
            StoredAppIdentity::Unproven => {
                if current_app.id.is_empty() {
                    return TemplateDeployAttempt::Refuse(absent_or_unproven_message(
                        stable,
                        &stored,
                        current_app,
                    ));
                }
                return TemplateDeployAttempt::Refuse(format!(
                    "could not list deployments for `{}`, and the stored template deploy request was signed for app id `{}` while this app's id is `{}`. The stored request was not sent, and a new deployment was not started. Retry when deployment status is available, or destroy the app and deploy again.",
                    stable.instance_name, stored.app_id, current_app.id
                ));
            }
            StoredAppIdentity::Same => {}
        }
        if stored.matches_inputs(stable) {
            if stored.completed {
                return TemplateDeployAttempt::Refuse(format!(
                    "the previous template deploy for `{}` already finished on this machine, and deployments could not be listed to confirm it is safe to start another. A new deployment was not started. Retry when deployment status is available.",
                    stable.instance_name
                ));
            }
            if replay_within_window(&stored, now_unix) {
                return replay(stored);
            }
            let accepted = if stored.post_accepted {
                " The platform already accepted this request."
            } else {
                ""
            };
            return TemplateDeployAttempt::Refuse(format!(
                "the stored template deploy request for `{}` is outside the platform's replay window, or it has no timestamp, and deployments could not be listed. Replaying it could start another rollout with the original deployment id.{accepted} A new deployment was not started. Retry when deployment status is available.",
                stable.instance_name
            ));
        }
        if stored.matches_inputs_except_domain(stable) {
            return TemplateDeployAttempt::Refuse(unlisted_domain_change_message(
                &stored,
                stable,
                &DeploymentListing::Unavailable,
                now_unix,
            ));
        }
        return TemplateDeployAttempt::Refuse(format!(
            "could not list deployments for `{}` to confirm the previous template deploy finished, and this command's settings differ from the stored request. Retry the original command to resume it. A new deployment was not started.",
            stable.instance_name
        ));
    }
    if unreadable {
        return TemplateDeployAttempt::Refuse(format!(
            "could not list deployments for `{}`, and the stored template deploy request is unreadable. A new deployment was not started. Retry when deployment status is available, or destroy the app and deploy again. Destroying the app removes the stored request.",
            stable.instance_name
        ));
    }
    // No local attempt to resume. A list outage must not block a first deploy.
    TemplateDeployAttempt::Fresh
}

fn replay(stored: Box<StoredTemplateDeployAttempt>) -> TemplateDeployAttempt {
    let deploy_id = stored.deploy_id.clone();
    let workflow = stored.workflow.clone();
    let log_key = stored.log_key.clone();
    let customer_config_keys = stored.customer_config_keys.clone();
    let signed_log_key_id = nonempty_key_id(stored.signed_log_key_id.as_deref());
    let stored_org_id = stored.org_id.clone();
    let stored_deploy_high_water = stored.deploy_high_water.clone().map(Box::new);
    TemplateDeployAttempt::Replay {
        request: Box::new((*stored).into_request()),
        deploy_id,
        workflow,
        log_key,
        customer_config_keys,
        signed_log_key_id,
        stored_org_id,
        stored_deploy_high_water,
    }
}

fn replay_window_known(stored: &StoredTemplateDeployAttempt) -> bool {
    stored.created_at_unix != 0
}

fn replay_within_window(stored: &StoredTemplateDeployAttempt, now_unix: u64) -> bool {
    let created = stored.created_at_unix;
    created != 0 && now_unix.saturating_sub(created) <= TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS
}

fn listed_rows(deployments: &DeploymentListing) -> Option<&[ObservedTemplateDeployment]> {
    match deployments {
        DeploymentListing::Listed(rows) => Some(rows),
        DeploymentListing::Unavailable => None,
    }
}

/// The refusal cause for a stored request whose stable inputs no longer
/// match. A domain-only difference names the domain change and its remedy
/// (cap#419); any other difference keeps the template-settings wording.
fn inflight_mismatch_reason(
    stored: &StoredTemplateDeployAttempt,
    stable: &StableTemplateDeployInputs,
) -> &'static str {
    if stored.matches_inputs_except_domain(stable) {
        "the app's custom domain changed since this deployment was signed, and the in-flight deployment keeps the descriptor signed for the previous domain. Wait for it to finish, then run `enclava template deploy` again so this CLI signs afresh with the current domain."
    } else {
        "this command's template settings differ from the signed request that started it. Retry the original command to resume that deployment. Destroy the app before changing the template, endpoint, or bootstrap settings."
    }
}

fn inflight_refuse_message(
    stable: &StableTemplateDeployInputs,
    deployment: &ObservedTemplateDeployment,
    why: &str,
) -> String {
    format!(
        "a template deployment for `{}` is still in flight ({}); {why}",
        stable.instance_name,
        describe_deployment(deployment),
    )
}

fn describe_deployment(deployment: &ObservedTemplateDeployment) -> String {
    let status = lifecycle_status(deployment);
    if deployment.id.is_empty() {
        format!("status {status}")
    } else {
        format!("deployment {}, status {status}", deployment.id)
    }
}

/// Stored row status when the server sent one; otherwise the projected status.
pub fn lifecycle_status(deployment: &ObservedTemplateDeployment) -> &str {
    deployment
        .reconciled_status
        .as_deref()
        .map(str::trim)
        .filter(|status| !status.is_empty())
        .unwrap_or(deployment.status.as_str())
}

/// Every row status this CLI classifies as a settled rollout, pinned against
/// the fixture in `tests/fixtures/template_deployment_status_vocabulary.json`.
/// A server-side status addition must update the fixture and these sets
/// together — `deployment_status_vocabulary_stays_classified` fails otherwise.
pub const TERMINAL_STATUSES: &[&str] = &[
    "healthy",
    "failed",
    "rolled_back",
    "superseded",
    "cancelled",
];

/// Every row status this CLI classifies as evidence of a live rollout.
/// Same fixture contract as [`TERMINAL_STATUSES`] (#402).
pub const IN_FLIGHT_STATUSES: &[&str] =
    &["pending", "applying", "watching", "creating", "deploying"];

pub fn deployment_is_terminal(deployment: &ObservedTemplateDeployment) -> bool {
    TERMINAL_STATUSES.contains(&lifecycle_status(deployment))
}

/// True only when the row is evidence of a live rollout a second POST would race.
///
/// A projected `stale`/`partial` status with no reconciled row status is not
/// that evidence: a healthy app often looks stale when observation lags, and
/// treating it as in-flight would block an intentional redeploy.
pub fn deployment_is_in_flight(deployment: &ObservedTemplateDeployment) -> bool {
    if deployment_is_terminal(deployment) {
        return false;
    }
    // Allowlist, not "anything that is not terminal". A future stored status
    // this CLI does not know (PaaS today only stores pending/applying/healthy/
    // failed) must not block an intentional redeploy forever. The pinned
    // vocabulary fixture in `tests/fixtures/` is what makes such an addition
    // visible here instead of failing open silently (#402).
    IN_FLIGHT_STATUSES.contains(&lifecycle_status(deployment))
}

/// A consumed template-deploy key must not be replayed: PaaS stores that
/// rejection and serves it again for the replay window. A failed placeholder
/// row has no `cap_deployment_id`, so the next run would otherwise Replay the
/// dead key.
///
/// There is no shared source of truth for these rules across the repos
/// (#402): this allowlist mirrors enclava-paas
/// `server/src/hosted_operations.rs::is_permanent_cap_rejection` (the
/// status-code arm) and `record_permanent_rejection` (which stamps the
/// `idempotency_disposition` this function trusts and replays the rejection
/// from `hosted_operation_intents` for the 24h `replay_expires_at` window).
/// Any edit here must land there too: drift in either direction deletes a
/// replayable resume file or wedges the name until the replay window passes.
///
/// Retire when the body says the key is consumed (`idempotency_disposition =
/// completed`), or when the code is a terminal rejection PaaS replays even
/// without that stamp. Keep the stored request on `deferred`, and on the
/// pre-handler gates (401, `invalid_cli_session`, `email_not_verified`,
/// `deploy_apps`) even if a confused body also carries a stamp — those are
/// raised before any rejection is recorded. `deploy_blocked` /
/// `entitlement_blocked` retire only when stamped `completed`: a pre-lease
/// 403 must not delete the resume file.
pub fn template_instance_rejection_retires_attempt(error: &crate::api_client::ApiError) -> bool {
    use crate::api_client::ApiError;
    let ApiError::Api {
        status,
        code,
        idempotency_disposition,
        ..
    } = error
    else {
        return false;
    };
    if *status == 401
        || matches!(
            code.as_deref(),
            Some("invalid_cli_session" | "email_not_verified" | "deploy_apps")
        )
    {
        return false;
    }
    match idempotency_disposition.as_deref() {
        Some("completed") => return true,
        Some("deferred") => return false,
        _ => {}
    }
    // The sanitizer rewrites every non-allowlisted code to this bucket,
    // including 403s and 503s that PaaS does not record as a rejection.
    // Retire it only on the statuses `is_permanent_cap_rejection` stores.
    if code.as_deref() == Some("cap_operation_rejected") {
        return unstamped_cap_rejection_is_permanent(*status);
    }
    // No stamp. Only codes PaaS stores and replays as a consumed key.
    // Unknown codes and in-progress conflicts stay. Unstamped
    // `deploy_blocked` / `entitlement_blocked` also stay: those 403s are
    // pre-lease unless the body says `completed`.
    matches!(
        code.as_deref(),
        Some(
            "entitlement_app_limit"
                | "entitlement_app_limit_exceeded"
                | "idempotency_recovery_required"
                | "idempotency_conflict"
                | "idempotency_key_reused"
                | "idempotency_capability_expired"
                | "idempotency_resource_conflict"
                | "hosted_operation_failed_drift"
                | "template_policy_rejected"
                | "deployment_policy_rejected"
                | "signed_artifact_mismatch"
                | "app_name_conflict"
                | "app name already taken in this org"
                | "start the stopped app before deploying"
                | "stale_owner_seed"
        )
    )
}

/// Statuses for which PaaS records an unstamped CAP rejection and replays it.
/// Mirrors `is_permanent_cap_rejection` (enclava-paas
/// `server/src/hosted_operations.rs`, see
/// [`template_instance_rejection_retires_attempt`]) when the body has no
/// disposition: 400-499, except the pre-lease and retryable statuses.
fn unstamped_cap_rejection_is_permanent(status: u16) -> bool {
    (400..500).contains(&status) && !matches!(status, 401 | 403 | 408 | 425 | 429)
}

/// A 404 is "no deployments" only when this machine has nothing stored.
/// With a stored or unreadable attempt, 404 is not evidence the rollout is
/// absent — current PaaS returns 200 [] for an app with no rows.
pub fn deployment_listing_for_list_error(
    loaded: &LoadedTemplateDeployAttempt,
    status: Option<u16>,
) -> DeploymentListing {
    if status == Some(404) && matches!(loaded, LoadedTemplateDeployAttempt::Absent) {
        return DeploymentListing::Listed(Vec::new());
    }
    DeploymentListing::Unavailable
}

pub fn try_acquire_template_deploy_lock(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<Option<TemplateDeployLock>, String> {
    paths.ensure_dirs().map_err(|err| err.to_string())?;
    let Some(guard) = try_lock_scope(paths, scope, instance_name)? else {
        return Ok(None);
    };
    let legacy = match lock_legacy_scope(paths, scope, instance_name, false)? {
        LegacyLock::None => None,
        LegacyLock::Held(legacy) => Some(legacy),
        LegacyLock::Busy => {
            drop(guard);
            return Ok(None);
        }
    };
    Ok(Some(TemplateDeployLock {
        _guard: guard,
        _legacy: legacy,
    }))
}

pub fn acquire_template_deploy_lock(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<TemplateDeployLock, String> {
    paths.ensure_dirs().map_err(|err| err.to_string())?;
    let guard = acquire_lock_scope(paths, scope, instance_name)?;
    let legacy = match lock_legacy_scope(paths, scope, instance_name, true)? {
        LegacyLock::Held(legacy) => Some(legacy),
        LegacyLock::None => None,
        LegacyLock::Busy => {
            return Err(lock_error(
                instance_name,
                &std::io::Error::other(
                    "legacy template deploy lock was busy during a blocking acquire",
                ),
            ));
        }
    };
    Ok(TemplateDeployLock {
        _guard: guard,
        _legacy: legacy,
    })
}

/// Block until this app's template-deploy lock is free, without stalling the
/// async runtime. `template deploy` and `app destroy` must share this lock:
/// a destroy that clears the resume file while a deploy is between load and
/// save, or between POST and the acceptance stamp, leaves a signed request
/// for a deleted app or drops the state of an accepted one.
pub async fn lock_template_deploy(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<TemplateDeployLock, String> {
    let paths_for_try = paths.clone();
    let scope_for_try = scope.to_string();
    let name_for_try = instance_name.to_string();
    let immediate = tokio::task::spawn_blocking(move || {
        try_acquire_template_deploy_lock(&paths_for_try, &scope_for_try, &name_for_try)
    })
    .await
    .map_err(|err| format!("template deploy lock task failed: {err}"))??;
    if let Some(guard) = immediate {
        return Ok(guard);
    }
    eprintln!(
        "another template deploy or destroy for `{instance_name}` is in progress on this machine; waiting for it"
    );
    let paths = paths.clone();
    let scope = scope.to_string();
    let instance_name = instance_name.to_string();
    tokio::task::spawn_blocking(move || {
        acquire_template_deploy_lock(&paths, &scope, &instance_name)
    })
    .await
    .map_err(|err| format!("template deploy lock task failed: {err}"))?
}

fn lock_error(instance_name: &str, err: &std::io::Error) -> String {
    format!("could not lock template deploy state for `{instance_name}`: {err}")
}

enum LegacyLock {
    None,
    Held(crate::fslock::FileLockGuard),
    Busy,
}

fn try_lock_scope(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<Option<crate::fslock::FileLockGuard>, String> {
    crate::fslock::try_acquire_file_lock(&lock_path(paths, scope, instance_name))
        .map_err(|err| lock_error(instance_name, &err))
}

fn acquire_lock_scope(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<crate::fslock::FileLockGuard, String> {
    crate::fslock::acquire_file_lock(&lock_path(paths, scope, instance_name))
        .map_err(|err| lock_error(instance_name, &err))
}

/// Lock the origin-keyed path an older CLI still uses. Current scope is
/// always taken first, then this one, so two new CLIs cannot deadlock. An
/// older CLI holds only the legacy lock.
fn lock_legacy_scope(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
    blocking: bool,
) -> Result<LegacyLock, String> {
    let Some(legacy) = legacy_origin_scope(scope) else {
        return Ok(LegacyLock::None);
    };
    if blocking {
        return acquire_lock_scope(paths, &legacy, instance_name).map(LegacyLock::Held);
    }
    match try_lock_scope(paths, &legacy, instance_name)? {
        Some(guard) => Ok(LegacyLock::Held(guard)),
        None => Ok(LegacyLock::Busy),
    }
}

pub fn save_template_deploy_attempt(
    paths: &CliPaths,
    scope: &str,
    app_id: &str,
    deploy_id: &str,
    request: &CreateTemplateInstanceRequest,
    record: &NewTemplateDeployAttempt,
) -> Result<(), String> {
    let (customer_descriptor_blob, org_keyring_blob, signed_policy_artifact) = match (
        request.customer_descriptor_blob.as_deref(),
        request.org_keyring_blob.as_deref(),
        request.signed_policy_artifact.as_deref(),
    ) {
        (Some(descriptor), Some(keyring), Some(policy))
            if !descriptor.is_empty() && !keyring.is_empty() && !policy.is_empty() =>
        {
            (descriptor, keyring, policy)
        }
        _ => {
            return Err(
                "refusing to store a template deploy request that is missing signed artifacts"
                    .to_string(),
            );
        }
    };
    let stored = StoredTemplateDeployAttempt {
        version: STORED_ATTEMPT_VERSION,
        scope: scope.to_string(),
        app_id: app_id.to_string(),
        deploy_id: deploy_id.to_string(),
        template_slug: request.template_slug.clone(),
        instance_name: request.instance_name.clone(),
        config: request.config.clone(),
        bootstrap_pubkey_hash: request.bootstrap_pubkey_hash.clone(),
        custom_domain: record.custom_domain.clone(),
        custom_domain_recorded: true,
        customer_descriptor_blob: customer_descriptor_blob.to_string(),
        org_keyring_blob: org_keyring_blob.to_string(),
        signed_policy_artifact: signed_policy_artifact.to_string(),
        customer_config_roll_hold_seconds: request.customer_config_roll_hold_seconds,
        customer_config_keys: record.customer_config_keys.clone(),
        created_at_unix: unix_now(),
        post_accepted: false,
        post_accepted_at_unix: None,
        workflow: Some(StoredTemplateWorkflow {
            unlock_mode: record.unlock_mode.clone(),
            paas_managed_config_keys: record.paas_managed_config_keys.clone(),
        }),
        log_key: stored_log_key(record),
        signed_log_key_id: nonempty_key_id(record.signed_log_key_id.as_deref()),
        org_id: record
            .org_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        deploy_high_water: record.deploy_high_water.clone(),
        completed: false,
    };
    write_stored(paths, &stored)
}

fn stored_log_key(record: &NewTemplateDeployAttempt) -> Option<StoredTemplateLogKey> {
    let key_id = nonempty_key_id(record.log_key_id.as_deref())?;
    Some(StoredTemplateLogKey {
        key_id,
        private_key_file: record
            .log_private_key_file
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(str::to_string),
    })
}

fn nonempty_key_id(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

pub fn load_template_deploy_attempt(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> LoadedTemplateDeployAttempt {
    match read_attempt_file(paths, scope, instance_name) {
        LoadedTemplateDeployAttempt::Absent => {
            adopt_legacy_origin_attempt(paths, scope, instance_name)
        }
        other => other,
    }
}

/// Move an origin-keyed file into this path-based scope without changing the
/// signed request. Called only when the path-keyed file is absent, and only
/// while the caller holds both locks (see [`TemplateDeployLock`]).
///
/// The pre-upgrade file is shared by every path on that origin. The first
/// path that resumes adopts it. Two paths cannot be told apart after the
/// fact; leaving the file invisible would sign a second deployment instead.
fn adopt_legacy_origin_attempt(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> LoadedTemplateDeployAttempt {
    let Some(legacy) = legacy_origin_scope(scope) else {
        return LoadedTemplateDeployAttempt::Absent;
    };
    match read_attempt_file(paths, &legacy, instance_name) {
        LoadedTemplateDeployAttempt::Absent => LoadedTemplateDeployAttempt::Absent,
        // An unreadable origin file is not "no request". Signing fresh could
        // race the deployment the older CLI saved.
        LoadedTemplateDeployAttempt::Unreadable => LoadedTemplateDeployAttempt::Unreadable,
        LoadedTemplateDeployAttempt::Ready(mut stored) => {
            stored.scope = scope.to_string();
            if write_stored(paths, &stored).is_err() {
                return LoadedTemplateDeployAttempt::Unreadable;
            }
            let _ = std::fs::remove_file(attempt_path(paths, &legacy, instance_name));
            LoadedTemplateDeployAttempt::Ready(stored)
        }
    }
}

fn read_attempt_file(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> LoadedTemplateDeployAttempt {
    let path = attempt_path(paths, scope, instance_name);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return LoadedTemplateDeployAttempt::Absent;
        }
        Err(_) => return LoadedTemplateDeployAttempt::Unreadable,
    };
    match serde_json::from_slice::<StoredTemplateDeployAttempt>(&bytes) {
        Ok(stored)
            if stored.version == STORED_ATTEMPT_VERSION
                && stored.scope == scope
                && stored.instance_name == instance_name
                && !stored.deploy_id.is_empty()
                && !stored.app_id.is_empty() =>
        {
            LoadedTemplateDeployAttempt::Ready(Box::new(stored))
        }
        _ => LoadedTemplateDeployAttempt::Unreadable,
    }
}

pub fn clear_template_deploy_attempt(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<(), String> {
    let current = remove_attempt_file(paths, scope, instance_name);
    // A destroy that only clears the path-keyed file leaves the pre-upgrade
    // file for the next resume to adopt, which replays a destroyed app.
    // Every path on this origin shared that one file, so clearing it is
    // fail-closed: better to drop an ambiguous pre-upgrade request than to
    // replay it after the app is gone.
    let legacy = match legacy_origin_scope(scope) {
        Some(legacy) => remove_attempt_file(paths, &legacy, instance_name),
        None => Ok(()),
    };
    current?;
    legacy
}

fn remove_attempt_file(paths: &CliPaths, scope: &str, instance_name: &str) -> Result<(), String> {
    let path = attempt_path(paths, scope, instance_name);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "could not discard the stored template deploy request at {}: {err}",
            path.display()
        )),
    }
}

/// Remember that the platform accepted the POST, separately from the CLI
/// finishing config delivery. A later history outage must not treat "the
/// command did not finish" as "the key was never sent".
pub fn mark_template_deploy_attempt_posted(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
) -> Result<(), String> {
    let LoadedTemplateDeployAttempt::Ready(mut stored) =
        load_template_deploy_attempt(paths, scope, instance_name)
    else {
        return Err(
            "template deploy was accepted but the stored request is missing, so a retry cannot resume it safely"
                .to_string(),
        );
    };
    if stored.post_accepted {
        return Ok(());
    }
    stored.post_accepted = true;
    stored.post_accepted_at_unix = Some(unix_now());
    write_stored(paths, &stored)
}

/// Remember that this command finished, so a later list outage does not
/// replay the finished request into a new server generation.
pub fn mark_template_deploy_attempt_completed(
    paths: &CliPaths,
    scope: &str,
    instance_name: &str,
    deploy_id: &str,
) -> Result<(), String> {
    let LoadedTemplateDeployAttempt::Ready(mut stored) =
        load_template_deploy_attempt(paths, scope, instance_name)
    else {
        return Ok(());
    };
    // A later invocation may have replaced this file after our POST. Stamping
    // that newer attempt completed would make the next retry sign a fresh key
    // while its row is still invisible.
    if stored.deploy_id != deploy_id {
        return Ok(());
    }
    stored.completed = true;
    write_stored(paths, &stored)
}

fn write_stored(paths: &CliPaths, stored: &StoredTemplateDeployAttempt) -> Result<(), String> {
    let bytes = serde_json::to_vec(stored).map_err(|err| err.to_string())?;
    paths.ensure_dirs().map_err(|err| err.to_string())?;
    config::write_secret_atomic(
        &attempt_path(paths, &stored.scope, &stored.instance_name),
        &bytes,
    )
    .map_err(|err| err.to_string())
}

fn attempt_path(paths: &CliPaths, scope: &str, instance_name: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update((scope.len() as u64).to_be_bytes());
    hasher.update(scope.as_bytes());
    hasher.update((instance_name.len() as u64).to_be_bytes());
    hasher.update(instance_name.as_bytes());
    let digest = hex::encode(hasher.finalize());
    paths
        .sessions_dir
        .join(format!("template-deploy-{}.json", &digest[..32]))
}

fn lock_path(paths: &CliPaths, scope: &str, instance_name: &str) -> PathBuf {
    attempt_path(paths, scope, instance_name).with_extension("lock")
}

/// Same key the CLI sends. Exposed for the resume tests; production signing
/// still goes through `ApiClient::create_template_instance`.
pub fn idempotency_key_for_request(request: &CreateTemplateInstanceRequest) -> String {
    template_instance_idempotency_key(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::ApiError;

    const NOW: u64 = 1_700_000_000;

    fn stable() -> StableTemplateDeployInputs {
        StableTemplateDeployInputs {
            template_slug: "debian-ssh-frp".to_string(),
            instance_name: "shell".to_string(),
            config: serde_json::json!({}),
            bootstrap_pubkey_hash: Some("ab".repeat(32)),
            custom_domain: None,
        }
    }

    fn request_from(
        stable: &StableTemplateDeployInputs,
        descriptor: &str,
    ) -> CreateTemplateInstanceRequest {
        CreateTemplateInstanceRequest {
            template_slug: stable.template_slug.clone(),
            instance_name: stable.instance_name.clone(),
            config: stable.config.clone(),
            bootstrap_pubkey_hash: stable.bootstrap_pubkey_hash.clone(),
            customer_descriptor_blob: Some(descriptor.to_string()),
            org_keyring_blob: Some("keyring-a".to_string()),
            signed_policy_artifact: Some("policy-a".to_string()),
            customer_config_roll_hold_seconds: Some(600),
        }
    }

    fn stored(stable: &StableTemplateDeployInputs, deploy_id: &str) -> StoredTemplateDeployAttempt {
        let request = request_from(stable, "descriptor-a");
        StoredTemplateDeployAttempt {
            org_id: None,
            deploy_high_water: None,
            version: STORED_ATTEMPT_VERSION,
            scope: "org:org-1".to_string(),
            app_id: "app-uuid".to_string(),
            deploy_id: deploy_id.to_string(),
            template_slug: request.template_slug,
            instance_name: request.instance_name,
            config: request.config,
            bootstrap_pubkey_hash: request.bootstrap_pubkey_hash,
            custom_domain: stable.custom_domain.clone(),
            custom_domain_recorded: true,
            customer_descriptor_blob: request.customer_descriptor_blob.unwrap(),
            org_keyring_blob: request.org_keyring_blob.unwrap(),
            signed_policy_artifact: request.signed_policy_artifact.unwrap(),
            customer_config_roll_hold_seconds: request.customer_config_roll_hold_seconds,
            customer_config_keys: vec![],
            created_at_unix: NOW,
            post_accepted: false,
            post_accepted_at_unix: None,
            workflow: Some(StoredTemplateWorkflow {
                unlock_mode: "password".to_string(),
                paas_managed_config_keys: vec!["NGROK_AUTHTOKEN".to_string()],
            }),
            log_key: Some(StoredTemplateLogKey {
                key_id: "shell-logs".to_string(),
                private_key_file: Some("/keys/shell-logs.x25519".to_string()),
            }),
            signed_log_key_id: Some("shell-logs".to_string()),
            completed: false,
        }
    }

    fn row(id: &str, status: &str, reconciled: Option<&str>) -> ObservedTemplateDeployment {
        ObservedTemplateDeployment {
            id: id.to_string(),
            status: status.to_string(),
            reconciled_status: reconciled.map(str::to_string),
        }
    }

    fn listed(rows: Vec<ObservedTemplateDeployment>) -> DeploymentListing {
        DeploymentListing::Listed(rows)
    }

    fn current_app() -> CurrentTemplateApp {
        CurrentTemplateApp {
            id: "app-uuid".to_string(),
            // Well before any stored attempt in these tests, so an id mismatch
            // is not mistaken for a recreate.
            created_at_unix: Some(NOW - 86_400),
        }
    }

    fn select(
        loaded: LoadedTemplateDeployAttempt,
        stable: &StableTemplateDeployInputs,
        deployments: &DeploymentListing,
    ) -> TemplateDeployAttempt {
        select_for(loaded, stable, &current_app(), deployments)
    }

    fn select_for(
        loaded: LoadedTemplateDeployAttempt,
        stable: &StableTemplateDeployInputs,
        current: &CurrentTemplateApp,
        deployments: &DeploymentListing,
    ) -> TemplateDeployAttempt {
        select_template_deploy_attempt(loaded, stable, current, deployments, NOW)
    }

    fn record() -> NewTemplateDeployAttempt {
        NewTemplateDeployAttempt {
            org_id: None,
            deploy_high_water: None,
            custom_domain: None,
            unlock_mode: "password".to_string(),
            paas_managed_config_keys: vec!["NGROK_AUTHTOKEN".to_string()],
            customer_config_keys: Vec::new(),
            log_key_id: Some("shell-logs".to_string()),
            log_private_key_file: Some("/keys/shell-logs.x25519".to_string()),
            signed_log_key_id: Some("shell-logs".to_string()),
        }
    }

    #[test]
    fn in_flight_retry_reuses_the_signed_request_and_its_idempotency_key() {
        let stable = stable();
        let stored = stored(&stable, "deploy-1");
        let original = stored.clone().into_request();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        let TemplateDeployAttempt::Replay {
            request,
            deploy_id,
            workflow,
            log_key,
            customer_config_keys: _,
            signed_log_key_id,
            stored_org_id: _,
            stored_deploy_high_water: _,
        } = attempt
        else {
            panic!("in-flight retry must replay the stored request, not sign a new one");
        };
        let request = *request;
        assert_eq!(deploy_id, "deploy-1");
        assert_eq!(
            workflow
                .expect("replay must keep the signed workflow")
                .unlock_mode,
            "password"
        );
        assert_eq!(
            log_key.expect("replay must keep the signed log key").key_id,
            "shell-logs"
        );
        assert_eq!(signed_log_key_id.as_deref(), Some("shell-logs"));
        assert_eq!(
            idempotency_key_for_request(&request),
            idempotency_key_for_request(&original),
            "replay must keep the idempotency key of the in-flight request"
        );
        let mut resigned = original.clone();
        resigned.customer_descriptor_blob = Some("descriptor-b".to_string());
        assert_ne!(
            idempotency_key_for_request(&original),
            idempotency_key_for_request(&resigned),
            "a freshly signed descriptor must not collide with the in-flight key"
        );
    }

    #[test]
    fn retry_before_any_deployment_row_is_visible_still_reuses_the_request() {
        let stable = stable();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &listed(vec![]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Replay { .. }));
    }

    #[test]
    fn terminal_deployment_signs_a_new_request() {
        let stable = stable();
        for status in [
            "healthy",
            "failed",
            "rolled_back",
            "superseded",
            "cancelled",
        ] {
            let attempt = select(
                LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
                &stable,
                &listed(vec![row("deploy-1", status, Some(status))]),
            );
            assert!(
                matches!(attempt, TemplateDeployAttempt::Fresh),
                "{status} must not replay"
            );
        }
    }

    #[test]
    fn stale_observation_of_a_healthy_row_does_not_block_redeploy() {
        let stable = stable();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &listed(vec![row("deploy-1", "stale", Some("healthy"))]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn visible_inactive_row_signs_fresh_instead_of_replaying() {
        let stable = stable();
        for (status, reconciled) in [("cancelled", None), ("stale", None), ("partial", None)] {
            let attempt = select(
                LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
                &stable,
                &listed(vec![row("deploy-1", status, reconciled)]),
            );
            assert!(
                matches!(attempt, TemplateDeployAttempt::Fresh),
                "{status} is visible and not live, so it must not be replayed"
            );
        }
    }

    #[test]
    fn in_flight_without_a_stored_request_is_refused() {
        let stable = stable();
        let attempt = select(
            LoadedTemplateDeployAttempt::Absent,
            &stable,
            &listed(vec![row("deploy-9", "pending", None)]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("missing stored request must not start a second deployment");
        };
        assert!(message.contains("deploy-9"), "{message}");
        assert!(message.contains("was not started"), "{message}");
    }

    #[test]
    fn changed_settings_do_not_race_an_in_flight_deployment() {
        let stable = stable();
        let mut changed = stable.clone();
        changed.config = serde_json::json!({"NGROK_TCP_URL": "6.tcp.eu.ngrok.io:1"});
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &changed,
            &listed(vec![row("other-id", "watching", Some("watching"))]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Refuse(_)));
    }

    #[test]
    fn changed_settings_with_an_unseen_recent_request_do_not_sign_fresh() {
        let stable = stable();
        let mut changed = stable.clone();
        changed.bootstrap_pubkey_hash = Some("cd".repeat(32));
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &changed,
            &listed(vec![]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("changed settings must not replace a request whose row is not visible yet");
        };
        assert!(message.contains("not visible"), "{message}");
        assert!(message.contains("was not started"), "{message}");
    }

    #[test]
    fn changed_settings_may_sign_fresh_once_the_unseen_request_is_past_the_replay_window() {
        let stable = stable();
        let mut changed = stable.clone();
        changed.bootstrap_pubkey_hash = Some("cd".repeat(32));
        let mut stored = stored(&stable, "deploy-1");
        stored.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS - 1;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &changed,
            &listed(vec![]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn expired_matching_request_with_an_empty_list_signs_fresh_instead_of_replaying() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS - 1;
        stored.post_accepted = true;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &listed(vec![]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn app_id_flip_before_the_row_is_visible_does_not_replay_or_sign_fresh() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.app_id = "cap-app-uuid".to_string();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &listed(vec![]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("an unproven app id change must not replay the old descriptor or sign fresh");
        };
        assert!(message.contains("cap-app-uuid"), "{message}");
        assert!(message.contains("was not sent"), "{message}");
        assert!(message.contains("was not started"), "{message}");
    }

    #[test]
    fn app_id_flip_with_the_signed_deployment_in_flight_still_replays() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.app_id = "cap-app-uuid".to_string();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        assert!(
            matches!(attempt, TemplateDeployAttempt::Replay { .. }),
            "a live row for the signed deployment is an id transition, not a recreate"
        );
    }

    #[test]
    fn recreated_app_does_not_replay_the_previous_descriptor() {
        let stable = stable();
        let current = CurrentTemplateApp {
            id: "new-app-uuid".to_string(),
            created_at_unix: Some(NOW + APP_RECREATE_SKEW_SECS + 1),
        };
        let attempt = select_for(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &current,
            &listed(vec![]),
        );
        assert!(
            matches!(attempt, TemplateDeployAttempt::Fresh),
            "a row created after the stored request must not replay the destroyed app's descriptor"
        );
        let during_outage = select_for(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &current,
            &DeploymentListing::Unavailable,
        );
        assert!(
            matches!(during_outage, TemplateDeployAttempt::Fresh),
            "a recreated app's first deploy must not be blocked by a list outage"
        );
    }

    #[test]
    fn recreated_app_within_clock_skew_does_not_replay() {
        let stable = stable();
        let current = CurrentTemplateApp {
            id: "new-app-uuid".to_string(),
            created_at_unix: Some(NOW + APP_RECREATE_SKEW_SECS),
        };
        let attempt = select_for(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &current,
            &listed(vec![]),
        );
        assert!(
            matches!(attempt, TemplateDeployAttempt::Refuse(_)),
            "a created_at inside the skew margin is not proof of a new row"
        );
    }

    #[test]
    fn same_app_id_replays_even_if_created_at_is_later() {
        let stable = stable();
        let current = CurrentTemplateApp {
            id: "app-uuid".to_string(),
            created_at_unix: Some(NOW + 86_400),
        };
        let attempt = select_for(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &current,
            &listed(vec![]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Replay { .. }));
    }

    #[test]
    fn app_id_mismatch_past_the_replay_window_may_sign_fresh() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.app_id = "old-app-uuid".to_string();
        stored.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS - 1;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &listed(vec![]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn unreadable_resume_file_does_not_sign_fresh_beside_a_settled_row() {
        let stable = stable();
        for deployments in [
            listed(vec![]),
            listed(vec![row("older", "healthy", Some("healthy"))]),
        ] {
            let attempt = select(
                LoadedTemplateDeployAttempt::Unreadable,
                &stable,
                &deployments,
            );
            let TemplateDeployAttempt::Refuse(message) = attempt else {
                panic!("an unreadable resume file must not be treated as absent");
            };
            assert!(message.contains("unreadable"), "{message}");
            assert!(message.contains("was not started"), "{message}");
        }
    }

    #[test]
    fn list_outage_replays_a_matching_stored_request_and_does_not_block_a_first_deploy() {
        let stable = stable();
        let replay = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &DeploymentListing::Unavailable,
        );
        assert!(matches!(replay, TemplateDeployAttempt::Replay { .. }));
        let first = select(
            LoadedTemplateDeployAttempt::Absent,
            &stable,
            &DeploymentListing::Unavailable,
        );
        assert!(matches!(first, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn list_outage_refuses_an_attempt_outside_the_replay_window() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS - 1;
        stored.post_accepted = true;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &DeploymentListing::Unavailable,
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("an expired key must not be replayed while history is unavailable");
        };
        assert!(message.contains("replay window"), "{message}");
        assert!(message.contains("already accepted"), "{message}");
        assert!(message.contains("was not started"), "{message}");
    }

    #[test]
    fn list_outage_refuses_a_stored_request_with_no_timestamp() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.created_at_unix = 0;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &DeploymentListing::Unavailable,
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Refuse(_)));
    }

    #[test]
    fn projected_stale_without_a_row_status_is_not_in_flight() {
        let deployment = row("deploy-1", "stale", None);
        assert!(!deployment_is_in_flight(&deployment));
        assert!(deployment_is_in_flight(&row("deploy-1", "watching", None)));
    }

    fn api_rejection(status: u16, code: &str, disposition: Option<&str>) -> ApiError {
        ApiError::Api {
            status,
            code: Some(code.to_string()),
            message: code.to_string(),
            idempotency_disposition: disposition.map(str::to_string),
        }
    }

    #[test]
    fn definitive_rejection_retires_the_stored_request_but_in_progress_does_not() {
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            403,
            "entitlement_app_limit",
            None
        )));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(409, "idempotency_request_in_progress", None)
        ));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            409,
            "idempotency_recovery_required",
            None
        )));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            409,
            "idempotency_conflict",
            None
        )));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(401, "invalid_cli_session", None)
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(403, "email_not_verified", None)
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(403, "deploy_apps", None)
        ));
        // A stray completed stamp on a pre-handler gate must not delete the file.
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(401, "invalid_cli_session", Some("completed"))
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &ApiError::NotAuthenticated
        ));
    }

    #[test]
    fn consumed_key_retires_and_deferred_body_keeps_the_attempt() {
        // PaaS-local / unsanitized terminals that have no disposition.
        for code in [
            "template_policy_rejected",
            "deployment_policy_rejected",
            "signed_artifact_mismatch",
            "app_name_conflict",
            "app name already taken in this org",
            "cap_operation_rejected",
            "hosted_operation_failed_drift",
            "stale_owner_seed",
        ] {
            assert!(
                template_instance_rejection_retires_attempt(&api_rejection(422, code, None)),
                "{code} without a stamp must retire"
            );
        }
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            409,
            "start the stopped app before deploying",
            Some("completed")
        )));
        // Disposition wins over the code allowlist.
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(422, "template_policy_rejected", Some("deferred"))
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(409, "cap_operation_rejected", Some("deferred"))
        ));
        // Unstamped entitlement blocks are pre-lease unless the server says
        // the key was consumed.
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(403, "deploy_blocked", None)
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(403, "entitlement_blocked", None)
        ));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            403,
            "deploy_blocked",
            Some("completed")
        )));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            403,
            "entitlement_blocked",
            Some("completed")
        )));
        // An unknown code with no stamp is not evidence the key was consumed.
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(422, "something_new", None)
        ));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            422,
            "something_new",
            Some("completed")
        )));
        // `cap_operation_rejected` is the sanitizer's rewrite bucket, not a
        // terminal code by itself. A 403/503 with that code is not recorded.
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(403, "cap_operation_rejected", None)
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(503, "cap_operation_rejected", None)
        ));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            422,
            "cap_operation_rejected",
            None
        )));
        assert!(template_instance_rejection_retires_attempt(&api_rejection(
            403,
            "cap_operation_rejected",
            Some("completed")
        )));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(408, "cap_operation_rejected", None)
        ));
        assert!(!template_instance_rejection_retires_attempt(
            &api_rejection(429, "cap_operation_rejected", None)
        ));
    }

    #[test]
    fn stored_request_does_not_replay_beside_a_different_in_flight_deployment() {
        let stable = stable();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &listed(vec![row("deploy-2", "applying", Some("applying"))]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("a stored request must not be sent beside a different in-flight deployment");
        };
        assert!(message.contains("deploy-2"), "{message}");
        assert!(message.contains("was not sent"), "{message}");
        assert!(
            message.contains("another deployment is in flight"),
            "{message}"
        );
    }

    #[test]
    fn stored_request_is_not_replayed_when_another_deployment_is_also_in_flight() {
        let stable = stable();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &listed(vec![
                row("deploy-1", "applying", Some("applying")),
                row("deploy-2", "pending", Some("pending")),
            ]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("a competing in-flight row must not replay the stored request");
        };
        assert!(message.contains("deploy-2"), "{message}");
        assert!(message.contains("was not sent"), "{message}");
        assert!(message.contains("was not started"), "{message}");
    }

    #[test]
    fn resume_match_uses_the_derived_hash_when_both_sides_are_password() {
        let stable = stable();
        let derived = Some("ff".repeat(32));
        let loaded = LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1")));
        assert_eq!(
            bootstrap_hash_for_resume_match(&loaded, "password", derived.clone()),
            derived,
            "a rotated seed must not match the hash stored with the old descriptor"
        );
        assert_eq!(
            bootstrap_hash_for_resume_match(&loaded, "auto", derived.clone()),
            Some("ab".repeat(32)),
            "a catalog mode change must keep the hash the request was signed with"
        );
        let mut auto = stored(&stable, "deploy-1");
        auto.bootstrap_pubkey_hash = None;
        auto.workflow = Some(StoredTemplateWorkflow {
            unlock_mode: "auto".to_string(),
            paas_managed_config_keys: Vec::new(),
        });
        assert_eq!(
            bootstrap_hash_for_resume_match(
                &LoadedTemplateDeployAttempt::Ready(Box::new(auto)),
                "password",
                derived.clone()
            ),
            None,
            "an auto-mode stored request must not match a password-mode catalog hash"
        );
        assert_eq!(
            bootstrap_hash_for_resume_match(
                &LoadedTemplateDeployAttempt::Absent,
                "password",
                derived.clone()
            ),
            derived
        );
    }

    #[test]
    fn rotated_bootstrap_hash_does_not_replay_an_in_flight_request() {
        let stable = stable();
        let mut rotated = stable.clone();
        rotated.bootstrap_pubkey_hash = Some("cd".repeat(32));
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &rotated,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("a rotated bootstrap hash must not replay the stored descriptor");
        };
        assert!(message.contains("differ"), "{message}");
        assert!(message.contains("still in flight"), "{message}");
    }

    #[test]
    fn password_gates_follow_the_selected_attempt_not_the_stored_file() {
        let stable = stable();
        let mut finished = stored(&stable, "deploy-1");
        finished.completed = true;
        let fresh = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(finished)),
            &stable,
            &listed(vec![]),
        );
        assert!(matches!(fresh, TemplateDeployAttempt::Fresh));
        assert!(
            !attempt_expects_password_preflight(&fresh, "auto"),
            "a finished password deploy must not block a fresh auto redeploy"
        );
        assert!(attempt_expects_password_preflight(&fresh, "password"));

        let replay = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        assert!(matches!(replay, TemplateDeployAttempt::Replay { .. }));
        assert!(
            attempt_expects_password_preflight(&replay, "auto"),
            "a password replay still requires password gates when the catalog is auto"
        );

        let mut auto_stable = stable.clone();
        auto_stable.bootstrap_pubkey_hash = None;
        let mut auto = stored(&auto_stable, "deploy-1");
        auto.bootstrap_pubkey_hash = None;
        auto.workflow = Some(StoredTemplateWorkflow {
            unlock_mode: "auto".to_string(),
            paas_managed_config_keys: Vec::new(),
        });
        let auto_replay = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(auto)),
            &auto_stable,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        assert!(matches!(auto_replay, TemplateDeployAttempt::Replay { .. }));
        assert!(
            !attempt_expects_password_preflight(&auto_replay, "password"),
            "an auto replay must not require password gates when the catalog is password"
        );
    }

    #[test]
    fn missing_app_does_not_replay_a_recent_stored_request_or_an_old_one() {
        let stable = stable();
        let recent = select_for(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1"))),
            &stable,
            &current_app_when_name_is_absent(NOW),
            &DeploymentListing::Unavailable,
        );
        let TemplateDeployAttempt::Refuse(message) = recent else {
            panic!("a recent stored request must not be replayed or replaced when the app is gone");
        };
        assert!(message.contains("was not found"), "{message}");
        assert!(message.contains("was not sent"), "{message}");
        assert!(message.contains("was not started"), "{message}");
        assert!(
            !message.contains("this app's id is"),
            "a missing app must not be reported as a blank id: {message}"
        );

        let mut old = stored(&stable, "deploy-1");
        old.created_at_unix = NOW - 86_400;
        let replaced = select_for(
            LoadedTemplateDeployAttempt::Ready(Box::new(old)),
            &stable,
            &current_app_when_name_is_absent(NOW),
            &DeploymentListing::Unavailable,
        );
        assert!(
            matches!(replaced, TemplateDeployAttempt::Fresh),
            "a stored request older than the recreate skew is a destroyed app"
        );
    }

    #[test]
    fn list_404_is_empty_only_when_nothing_is_stored() {
        assert!(matches!(
            deployment_listing_for_list_error(&LoadedTemplateDeployAttempt::Absent, Some(404)),
            DeploymentListing::Listed(rows) if rows.is_empty()
        ));
        assert!(matches!(
            deployment_listing_for_list_error(&LoadedTemplateDeployAttempt::Unreadable, Some(404)),
            DeploymentListing::Unavailable
        ));
        assert!(matches!(
            deployment_listing_for_list_error(
                &LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable(), "deploy-1"))),
                Some(404)
            ),
            DeploymentListing::Unavailable
        ));
    }

    #[test]
    fn finished_attempt_is_not_replayed_when_the_list_is_unavailable() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.completed = true;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &DeploymentListing::Unavailable,
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Refuse(_)));
    }

    #[test]
    fn finished_attempt_with_no_rows_signs_fresh_instead_of_replaying() {
        let stable = stable();
        let mut stored = stored(&stable, "deploy-1");
        stored.completed = true;
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored)),
            &stable,
            &listed(vec![]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn unknown_reconciled_status_does_not_count_as_in_flight() {
        assert!(!deployment_is_in_flight(&row(
            "deploy-1",
            "cancelled",
            Some("cancelled")
        )));
    }

    #[test]
    fn stored_request_round_trips_without_changing_the_idempotency_key_or_body() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let stable = stable();
        let request = request_from(&stable, "descriptor-a");
        let body = serde_json::to_vec(&request).unwrap();
        save_template_deploy_attempt(
            &paths,
            "org:org-1",
            "app-uuid",
            "deploy-1",
            &request,
            &record(),
        )
        .unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("stored request must load");
        };
        assert!(stored.created_at_unix != 0, "a saved attempt must be dated");
        assert!(!stored.post_accepted);
        let restored = (*stored).into_request();
        assert_eq!(
            idempotency_key_for_request(&restored),
            idempotency_key_for_request(&request)
        );
        assert_eq!(serde_json::to_vec(&restored).unwrap(), body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = attempt_path(&paths, "org:org-1", "shell");
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "stored signed request must be owner-only");
        }
        mark_template_deploy_attempt_posted(&paths, "org:org-1", "shell").unwrap();
        let LoadedTemplateDeployAttempt::Ready(posted) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("posted request must still load");
        };
        assert!(posted.post_accepted);
        assert!(posted.post_accepted_at_unix.is_some());
        assert_eq!(
            serde_json::to_vec(&posted.clone().into_request()).unwrap(),
            body,
            "recording POST acceptance must not change the signed request"
        );
        clear_template_deploy_attempt(&paths, "org:org-1", "shell").unwrap();
        assert!(matches!(
            load_template_deploy_attempt(&paths, "org:org-1", "shell"),
            LoadedTemplateDeployAttempt::Absent
        ));
    }

    #[test]
    fn completion_does_not_stamp_a_newer_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let stable = stable();
        let request = request_from(&stable, "descriptor-a");
        save_template_deploy_attempt(
            &paths,
            "org:org-1",
            "app-uuid",
            "deploy-1",
            &request,
            &record(),
        )
        .unwrap();
        save_template_deploy_attempt(
            &paths,
            "org:org-1",
            "app-uuid",
            "deploy-2",
            &request,
            &record(),
        )
        .unwrap();
        mark_template_deploy_attempt_completed(&paths, "org:org-1", "shell", "deploy-1").unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("newer attempt must still load");
        };
        assert_eq!(stored.deploy_id, "deploy-2");
        assert!(!stored.completed);
        mark_template_deploy_attempt_completed(&paths, "org:org-1", "shell", "deploy-2").unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("completed attempt must still load");
        };
        assert!(stored.completed);
    }

    #[test]
    fn scope_includes_the_selected_org_and_the_api_origin() {
        assert_eq!(
            template_deploy_scope(
                Some("org-1"),
                None,
                Some("acme"),
                None,
                "https://api.example"
            ),
            "org:org-1\nselected:acme\norigin:https://api.example"
        );
        assert_eq!(
            template_deploy_scope(
                Some("org-1"),
                None,
                Some("acme"),
                Some("beta"),
                "https://api.example"
            ),
            "org:org-1\nselected:beta\norigin:https://api.example"
        );
        assert_ne!(
            template_deploy_scope(
                Some("org-1"),
                None,
                Some("acme"),
                Some("beta"),
                "https://api.example"
            ),
            template_deploy_scope(
                Some("org-1"),
                None,
                Some("acme"),
                Some("acme"),
                "https://api.example"
            ),
            "org switch must not reuse the previous org's resume file"
        );
        assert_ne!(
            template_deploy_scope(Some("org-1"), None, None, None, "https://a.example"),
            template_deploy_scope(Some("org-1"), None, None, None, "https://b.example")
        );
        assert_ne!(
            template_deploy_scope(Some("org-1"), None, None, None, "https://api.example/v1"),
            template_deploy_scope(Some("org-1"), None, None, None, "https://api.example/v2"),
            "two API base paths on one host must not share a resume file"
        );
        assert_eq!(
            template_deploy_scope(None, None, None, None, "https://api.example"),
            "org:unknown\nselected:-\norigin:https://api.example"
        );
    }

    #[test]
    fn template_deploy_lock_serializes_a_second_acquire() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let first = acquire_template_deploy_lock(&paths, "org:1", "shell").unwrap();
        assert!(
            try_acquire_template_deploy_lock(&paths, "org:1", "shell")
                .unwrap()
                .is_none(),
            "a second acquire of the same app must not proceed while the first holds the lock"
        );
        assert!(
            try_acquire_template_deploy_lock(&paths, "org:1", "other")
                .unwrap()
                .is_some(),
            "a different app must not share the lock"
        );
        drop(first);
        assert!(
            try_acquire_template_deploy_lock(&paths, "org:1", "shell")
                .unwrap()
                .is_some()
        );
    }

    fn path_scope() -> String {
        template_deploy_scope(
            Some("org-1"),
            None,
            None,
            Some("beta"),
            "https://api.example/v1",
        )
    }

    fn origin_scope() -> String {
        template_deploy_scope(
            Some("org-1"),
            None,
            None,
            Some("beta"),
            "https://api.example",
        )
    }

    #[test]
    fn path_scope_adopts_an_origin_keyed_file_without_changing_signed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let legacy = origin_scope();
        let current = path_scope();
        assert_eq!(
            legacy_origin_scope(&current).as_deref(),
            Some(legacy.as_str())
        );
        assert!(legacy_origin_scope(&legacy).is_none());
        let stable = stable();
        let request = request_from(&stable, "descriptor-legacy");
        save_template_deploy_attempt(
            &paths,
            &legacy,
            "app-uuid",
            "deploy-legacy",
            &request,
            &record(),
        )
        .unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, &current, "shell")
        else {
            panic!("a path-scoped retry must adopt the origin-keyed request");
        };
        assert_eq!(stored.deploy_id, "deploy-legacy");
        assert_eq!(stored.customer_descriptor_blob, "descriptor-legacy");
        assert_eq!(stored.org_keyring_blob, "keyring-a");
        assert_eq!(stored.signed_policy_artifact, "policy-a");
        assert_eq!(
            idempotency_key_for_request(&stored.clone().into_request()),
            idempotency_key_for_request(&request),
            "adopting the file must not change the idempotency key"
        );
        assert!(
            matches!(
                load_template_deploy_attempt(&paths, &legacy, "shell"),
                LoadedTemplateDeployAttempt::Absent
            ),
            "the origin-keyed file is moved, not copied"
        );
        let other_path = template_deploy_scope(
            Some("org-1"),
            None,
            None,
            Some("beta"),
            "https://api.example/v2",
        );
        assert!(
            matches!(
                load_template_deploy_attempt(&paths, &other_path, "shell"),
                LoadedTemplateDeployAttempt::Absent
            ),
            "once adopted, the other base path must not see the origin file"
        );
    }

    #[test]
    fn path_scope_does_not_replace_an_existing_path_keyed_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let stable = stable();
        let request = request_from(&stable, "descriptor-a");
        save_template_deploy_attempt(
            &paths,
            &origin_scope(),
            "app-uuid",
            "deploy-old",
            &request,
            &record(),
        )
        .unwrap();
        save_template_deploy_attempt(
            &paths,
            &path_scope(),
            "app-uuid",
            "deploy-new",
            &request,
            &record(),
        )
        .unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, &path_scope(), "shell")
        else {
            panic!("the path-keyed file is authoritative when it exists");
        };
        assert_eq!(stored.deploy_id, "deploy-new");
        assert!(matches!(
            load_template_deploy_attempt(&paths, &origin_scope(), "shell"),
            LoadedTemplateDeployAttempt::Ready(_)
        ));
    }

    #[test]
    fn unreadable_origin_file_is_not_treated_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let legacy = origin_scope();
        paths.ensure_dirs().unwrap();
        std::fs::write(attempt_path(&paths, &legacy, "shell"), b"not-json").unwrap();
        assert!(
            matches!(
                load_template_deploy_attempt(&paths, &path_scope(), "shell"),
                LoadedTemplateDeployAttempt::Unreadable
            ),
            "a corrupt origin-keyed file must not look like permission to sign fresh"
        );
    }

    #[test]
    fn clear_removes_the_origin_keyed_file_for_a_path_scope() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let stable = stable();
        let request = request_from(&stable, "descriptor-a");
        let other = template_deploy_scope(
            Some("org-1"),
            None,
            None,
            Some("beta"),
            "https://api.example/v2",
        );
        save_template_deploy_attempt(
            &paths,
            &origin_scope(),
            "app-uuid",
            "deploy-old",
            &request,
            &record(),
        )
        .unwrap();
        save_template_deploy_attempt(&paths, &other, "app-uuid", "deploy-v2", &request, &record())
            .unwrap();
        clear_template_deploy_attempt(&paths, &path_scope(), "shell").unwrap();
        assert!(matches!(
            load_template_deploy_attempt(&paths, &origin_scope(), "shell"),
            LoadedTemplateDeployAttempt::Absent
        ));
        assert!(
            matches!(
                load_template_deploy_attempt(&paths, &other, "shell"),
                LoadedTemplateDeployAttempt::Ready(_)
            ),
            "clearing one base path must not remove another path's own file"
        );
    }

    #[test]
    fn path_scope_lock_also_holds_the_origin_lock() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let held = acquire_template_deploy_lock(&paths, &path_scope(), "shell").unwrap();
        assert!(
            try_acquire_template_deploy_lock(&paths, &origin_scope(), "shell")
                .unwrap()
                .is_none(),
            "an older CLI locking the origin must wait while the path scope is held"
        );
        drop(held);
        assert!(
            try_acquire_template_deploy_lock(&paths, &origin_scope(), "shell")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn api_key_identity_does_not_share_the_unknown_scope() {
        let alpha = AuthenticatedResumeIdentity {
            org_id: Some("org-a"),
            org_name: Some("alpha"),
            user_id: Some("user-a"),
        };
        let beta = AuthenticatedResumeIdentity {
            org_id: Some("org-a"),
            org_name: Some("alpha"),
            user_id: Some("user-b"),
        };
        let scope_a = template_deploy_scope_for_credentials(
            None,
            None,
            None,
            None,
            Some(&alpha),
            "https://api.example",
        )
        .unwrap();
        let scope_b = template_deploy_scope_for_credentials(
            None,
            None,
            None,
            None,
            Some(&beta),
            "https://api.example",
        )
        .unwrap();
        assert_ne!(scope_a, scope_b, "two users must not share a resume file");
        assert!(!scope_a.contains("unknown"));
        assert_eq!(
            template_deploy_scope_for_credentials(
                Some("org-1"),
                None,
                None,
                Some("beta"),
                Some(&alpha),
                "https://api.example"
            )
            .unwrap(),
            template_deploy_scope(
                Some("org-1"),
                None,
                None,
                Some("beta"),
                "https://api.example"
            ),
            "a saved org id must keep the existing scope so its resume file still matches"
        );
        assert!(
            template_deploy_scope_for_credentials(
                None,
                None,
                None,
                None,
                None,
                "https://api.example"
            )
            .is_err(),
            "missing identity must not fall back to the shared unknown scope"
        );
    }

    #[test]
    fn missing_catalog_still_compares_a_password_bootstrap_key() {
        let stable = stable();
        let loaded = LoadedTemplateDeployAttempt::Ready(Box::new(stored(&stable, "deploy-1")));
        assert_eq!(
            catalog_unlock_mode_for_resume(None, &loaded),
            "password",
            "a removed catalog entry must not skip the password-key comparison"
        );
        assert_eq!(
            catalog_unlock_mode_for_resume(Some("auto"), &loaded),
            "auto",
            "a live catalog mode change still wins"
        );
        let mut auto = stored(&stable, "deploy-1");
        auto.bootstrap_pubkey_hash = None;
        auto.workflow = Some(StoredTemplateWorkflow {
            unlock_mode: "auto".to_string(),
            paas_managed_config_keys: Vec::new(),
        });
        assert_eq!(
            catalog_unlock_mode_for_resume(
                None,
                &LoadedTemplateDeployAttempt::Ready(Box::new(auto))
            ),
            ""
        );
    }

    #[test]
    fn password_replay_hashes_the_saved_key_before_the_recovery_seed() {
        let stored = "ab".repeat(32);
        let saved = stored.clone();
        let replaced_seed = "ff".repeat(32);
        assert_eq!(
            password_resume_key_source(Some(&saved), None, Some(&stored)),
            Some(PasswordResumeKeySource::Saved),
            "a removed recovery seed must not hide the saved bootstrap key"
        );
        assert_eq!(
            password_resume_key_source(Some(&saved), Some(&replaced_seed), Some(&stored)),
            Some(PasswordResumeKeySource::Saved),
            "a replaced seed must not win over the saved key that still matches"
        );
        assert_eq!(
            password_resume_key_source(Some(&replaced_seed), Some(&saved), Some(&stored)),
            Some(PasswordResumeKeySource::Derived),
            "a saved key that does not match falls back to the seed that does"
        );
        assert_eq!(
            password_resume_key_source(None, Some(&saved), Some(&stored)),
            Some(PasswordResumeKeySource::Derived)
        );
        assert_eq!(password_resume_key_source(None, None, Some(&stored)), None);
    }

    #[test]
    fn deployment_status_vocabulary_stays_classified() {
        // The fixture in tests/fixtures/ pins the servers' status vocabulary
        // (checked by scripts/gen-template-deployment-status-vocabulary.sh).
        // A server-side status addition must reach this fixture AND the
        // classifier sets together: either drifting alone fails here (#402).
        #[derive(serde::Deserialize)]
        struct Fixture {
            statuses: Vec<Entry>,
        }
        #[derive(serde::Deserialize)]
        struct Entry {
            status: String,
            class: String,
        }
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../tests/fixtures/template_deployment_status_vocabulary.json"
        ))
        .expect("the pinned status vocabulary fixture parses");
        let mut fixture_in_flight = std::collections::BTreeSet::new();
        let mut fixture_terminal = std::collections::BTreeSet::new();
        for entry in &fixture.statuses {
            let observed = row("deploy-1", "projected", Some(entry.status.as_str()));
            match entry.class.as_str() {
                "in_flight" => {
                    assert!(
                        deployment_is_in_flight(&observed),
                        "{} must classify as in_flight",
                        entry.status
                    );
                    assert!(!deployment_is_terminal(&observed));
                    fixture_in_flight.insert(entry.status.clone());
                }
                "terminal" => {
                    assert!(
                        deployment_is_terminal(&observed),
                        "{} must classify as terminal",
                        entry.status
                    );
                    assert!(!deployment_is_in_flight(&observed));
                    fixture_terminal.insert(entry.status.clone());
                }
                "folded" => {
                    assert!(
                        !deployment_is_in_flight(&observed) && !deployment_is_terminal(&observed),
                        "{} is folded before storage and must fall through to the fail-open default",
                        entry.status
                    );
                }
                other => panic!("fixture class `{other}` is not in_flight/terminal/folded"),
            }
        }
        let code_in_flight: std::collections::BTreeSet<String> =
            IN_FLIGHT_STATUSES.iter().map(|s| s.to_string()).collect();
        let code_terminal: std::collections::BTreeSet<String> =
            TERMINAL_STATUSES.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            fixture_in_flight, code_in_flight,
            "the fixture and IN_FLIGHT_STATUSES must pin the same vocabulary"
        );
        assert_eq!(
            fixture_terminal, code_terminal,
            "the fixture and TERMINAL_STATUSES must pin the same vocabulary"
        );
    }

    #[test]
    fn diverging_log_key_flags_refuse_a_replay() {
        // A replay re-posts the stored request byte-identically: flags that
        // match what it was signed with resume, diverging flags refuse
        // naming the flag instead of being silently ignored (#402).
        assert!(replay_log_key_flag_conflict(Some("shell-logs"), None, None, None, None).is_ok());
        assert!(
            replay_log_key_flag_conflict(Some("shell-logs"), Some("shell-logs"), None, None, None)
                .is_ok()
        );
        // Matching --generate-log-key is not an id match. The replay does not
        // generate a key, so it resumes only when a private key was already
        // recorded and the retry does not name a different path.
        let error = replay_log_key_flag_conflict(
            Some("shell-logs"),
            None,
            Some("shell-logs"),
            None,
            Some(std::path::Path::new("/tmp/shell.key")),
        )
        .expect_err("generate without a recorded private key must refuse");
        assert!(error.contains("--generate-log-key"), "{error}");
        assert!(error.contains("/tmp/shell.key"), "{error}");
        assert!(
            replay_log_key_flag_conflict(
                Some("shell-logs"),
                None,
                Some("shell-logs"),
                Some("/tmp/shell.key"),
                Some(std::path::Path::new("/tmp/shell.key")),
            )
            .is_ok()
        );
        assert!(
            replay_log_key_flag_conflict(
                Some("shell-logs"),
                None,
                Some("shell-logs"),
                Some("/tmp/shell.key"),
                None,
            )
            .is_ok(),
            "omitting --log-private-key-file does not ask for a different file"
        );
        let error = replay_log_key_flag_conflict(
            Some("shell-logs"),
            None,
            Some("shell-logs"),
            Some("/tmp/shell.key"),
            Some(std::path::Path::new("/tmp/other.key")),
        )
        .expect_err("a different private-key path must refuse");
        assert!(error.contains("/tmp/shell.key"), "{error}");
        assert!(error.contains("/tmp/other.key"), "{error}");
        assert!(replay_log_key_flag_conflict(None, None, None, None, None).is_ok());

        let error =
            replay_log_key_flag_conflict(Some("shell-logs"), Some("audit-logs"), None, None, None)
                .expect_err("a diverging --log-key must refuse");
        assert!(error.contains("--log-key"), "{error}");
        assert!(error.contains("audit-logs"), "{error}");

        let error = replay_log_key_flag_conflict(
            Some("shell-logs"),
            None,
            Some("audit-logs"),
            Some("/tmp/shell.key"),
            None,
        )
        .expect_err("a diverging --generate-log-key must refuse");
        assert!(error.contains("--generate-log-key"), "{error}");

        let error = replay_log_key_flag_conflict(None, Some("shell-logs"), None, None, None)
            .expect_err("a flag naming a key the request was not signed with must refuse");
        assert!(error.contains("--log-key"), "{error}");

        let error =
            replay_log_key_flag_conflict(Some("shell-logs"), Some("a"), Some("b"), None, None)
                .expect_err("both flags at once still refuses");
        assert!(error.contains("cannot be used together"), "{error}");
    }

    #[test]
    fn matching_active_log_key_resumes_when_no_flag_was_prepared() {
        // PaaS injects an already-active key into agent-policy even when the
        // original command passed no flag, and that key enters the signed
        // request. The resume file must remember that id, or a retry naming
        // the same --log-key is refused as a divergence (#403). Output
        // metadata stays absent: there is no generated private-key path.
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let stable = stable();
        let request = request_from(&stable, "descriptor-a");
        save_template_deploy_attempt(
            &paths,
            "org:org-1",
            "app-uuid",
            "deploy-1",
            &request,
            &NewTemplateDeployAttempt {
                org_id: None,
                deploy_high_water: None,
                custom_domain: None,
                unlock_mode: "password".to_string(),
                paas_managed_config_keys: vec!["NGROK_AUTHTOKEN".to_string()],
                customer_config_keys: Vec::new(),
                log_key_id: None,
                log_private_key_file: None,
                signed_log_key_id: Some("audit".to_string()),
            },
        )
        .unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("stored request must load");
        };
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(stored),
            &stable,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        let TemplateDeployAttempt::Replay {
            log_key,
            signed_log_key_id,
            ..
        } = attempt
        else {
            panic!("in-flight retry must replay the signed request");
        };
        assert!(
            log_key.is_none(),
            "no explicit preparation must not invent output metadata"
        );
        let compared = signed_log_key_id_for_replay(
            signed_log_key_id.as_deref(),
            log_key.as_ref().map(|key| key.key_id.as_str()),
        );
        assert_eq!(compared, Some("audit"));
        assert!(replay_log_key_flag_conflict(compared, Some("audit"), None, None, None).is_ok());
        assert!(replay_log_key_flag_conflict(compared, None, None, None, None).is_ok());
        let error = replay_log_key_flag_conflict(compared, Some("other"), None, None, None)
            .expect_err("a different key still refuses");
        assert!(error.contains("audit"), "{error}");
        // The same fixture used to let --generate-log-key audit through,
        // because the check treated it as an id match. The replay never
        // generates a key, and this attempt recorded no private-key path.
        let error = replay_log_key_flag_conflict(
            compared,
            None,
            Some("audit"),
            recorded_generated_private_key_file(compared, log_key.as_ref()),
            Some(std::path::Path::new("/tmp/audit.key")),
        )
        .expect_err("generate against an injected active key must refuse before posting");
        assert!(error.contains("--generate-log-key"), "{error}");
        assert!(error.contains("/tmp/audit.key"), "{error}");
        assert!(
            recorded_generated_private_key_file(compared, log_key.as_ref()).is_none(),
            "no explicit preparation must not invent a generated private-key path"
        );

        // Files written before signed_log_key_id fall back to the explicit
        // key (verified equal to the signed key when a flag was passed).
        assert_eq!(
            signed_log_key_id_for_replay(None, Some("shell-logs")),
            Some("shell-logs")
        );
        assert_eq!(
            signed_log_key_id_for_replay(Some("  "), Some("shell-logs")),
            Some("shell-logs")
        );
        assert_eq!(
            signed_log_key_id_for_replay(Some("audit"), Some("shell-logs")),
            Some("audit")
        );

        // A file written before the field still loads, and comparison falls
        // back to the explicit key rather than refusing the resume file.
        let path = attempt_path(&paths, "org:org-1", "shell");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("signed_log_key_id");
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let LoadedTemplateDeployAttempt::Ready(legacy) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("a pre-field resume file must still load");
        };
        assert!(legacy.signed_log_key_id.is_none());
        assert_eq!(
            signed_log_key_id_for_replay(
                legacy.signed_log_key_id.as_deref(),
                legacy.log_key.as_ref().map(|key| key.key_id.as_str()),
            ),
            None,
            "no explicit key and no signed id stays unknown, so a new flag refuses"
        );
    }

    #[test]
    fn generate_log_key_on_retry_requires_the_recorded_private_key() {
        // A replay never generates a key. --generate-log-key resumes only
        // when this attempt already wrote a private key for the signed id
        // and the retry does not name a different path. The path comes from
        // the stored explicit preparation, the same fields the command passes.
        let dir = tempfile::tempdir().unwrap();
        let paths = CliPaths::from_root(dir.path().to_path_buf()).unwrap();
        let stable = stable();
        let request = request_from(&stable, "descriptor-a");
        save_template_deploy_attempt(
            &paths,
            "org:org-1",
            "app-uuid",
            "deploy-1",
            &request,
            &NewTemplateDeployAttempt {
                org_id: None,
                deploy_high_water: None,
                custom_domain: None,
                unlock_mode: "password".to_string(),
                paas_managed_config_keys: vec!["NGROK_AUTHTOKEN".to_string()],
                customer_config_keys: Vec::new(),
                log_key_id: Some("audit".to_string()),
                log_private_key_file: Some(" /tmp/audit.key ".to_string()),
                signed_log_key_id: Some("audit".to_string()),
            },
        )
        .unwrap();
        let LoadedTemplateDeployAttempt::Ready(stored) =
            load_template_deploy_attempt(&paths, "org:org-1", "shell")
        else {
            panic!("stored request must load");
        };
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(stored),
            &stable,
            &listed(vec![row("deploy-1", "applying", Some("applying"))]),
        );
        let TemplateDeployAttempt::Replay {
            log_key,
            signed_log_key_id,
            ..
        } = attempt
        else {
            panic!("in-flight retry must replay the signed request");
        };
        let compared = signed_log_key_id_for_replay(
            signed_log_key_id.as_deref(),
            log_key.as_ref().map(|key| key.key_id.as_str()),
        );
        let recorded = recorded_generated_private_key_file(compared, log_key.as_ref());
        assert_eq!(recorded, Some("/tmp/audit.key"));
        assert!(
            replay_log_key_flag_conflict(
                compared,
                None,
                Some("audit"),
                recorded,
                Some(std::path::Path::new("/tmp/audit.key")),
            )
            .is_ok()
        );
        assert!(
            replay_log_key_flag_conflict(compared, None, Some("audit"), recorded, None).is_ok(),
            "omitting the path still reports the stored file"
        );
        let error = replay_log_key_flag_conflict(
            compared,
            None,
            Some("audit"),
            recorded,
            Some(std::path::Path::new("/tmp/other.key")),
        )
        .expect_err("a different path must refuse before posting");
        assert!(error.contains("/tmp/audit.key"), "{error}");
        assert!(error.contains("/tmp/other.key"), "{error}");
        // A private key recorded under a different explicit id is not
        // evidence that the signed key was generated here.
        assert_eq!(
            recorded_generated_private_key_file(
                Some("audit"),
                Some(&StoredTemplateLogKey {
                    key_id: "other".to_string(),
                    private_key_file: Some("/tmp/other.key".to_string()),
                }),
            ),
            None
        );
    }

    #[test]
    fn a_seed_error_does_not_pre_empt_a_matching_saved_key() {
        let saved = Some("hash-a");
        let stored = Some("hash-a");
        // The regression: the recovery-seed error used to propagate before
        // the saved per-app key was tried. A saved key matching the signed
        // request answers it even when the seed cannot be read (#402).
        assert_eq!(
            password_resume_key_source_seed_fallible(saved, None, true, stored),
            Ok(Some(PasswordResumeKeySource::Saved)),
            "a broken seed must not hide the saved bootstrap key that matches"
        );
        // The seed error surfaces only when no saved key answers.
        assert_eq!(
            password_resume_key_source_seed_fallible(Some("hash-b"), None, true, stored),
            Err(SeedError),
            "a non-matching saved key cannot absorb the seed error"
        );
        assert_eq!(
            password_resume_key_source_seed_fallible(None, None, true, stored),
            Err(SeedError)
        );
        // Without a seed error the original selection rules apply unchanged.
        assert_eq!(
            password_resume_key_source_seed_fallible(saved, Some("hash-b"), false, stored),
            Ok(Some(PasswordResumeKeySource::Saved))
        );
        assert_eq!(
            password_resume_key_source_seed_fallible(None, Some("hash-a"), false, stored),
            Ok(Some(PasswordResumeKeySource::Derived))
        );
        assert_eq!(
            password_resume_key_source_seed_fallible(None, Some("hash-b"), false, stored),
            Ok(Some(PasswordResumeKeySource::Derived))
        );
        assert_eq!(
            password_resume_key_source_seed_fallible(None, None, false, stored),
            Ok(None)
        );
    }

    // ---- cap#419: the custom domain joins the stable template-deploy inputs ----

    #[test]
    fn a_settled_row_with_a_changed_domain_signs_fresh() {
        // (1) The settled-row branch returns Fresh before the stable inputs
        // are even consulted: a domain added after a settled deployment
        // retires nothing — the next deploy signs afresh with it.
        let stored_domainless = stored(&stable(), "deploy-1");
        let mut with_domain = stable();
        with_domain.custom_domain = Some("app.example.com".to_string());
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored_domainless)),
            &with_domain,
            &listed(vec![row("deploy-1", "healthy", None)]),
        );
        assert!(matches!(attempt, TemplateDeployAttempt::Fresh));
    }

    #[test]
    fn an_in_flight_row_with_a_changed_domain_is_refused_not_replayed() {
        // (2) The stored request was signed domain-less; the app now has a
        // domain. The in-flight deployment keeps the signed descriptor, and
        // replaying it would hit cap's signed_artifact_mismatch — refuse and
        // name the domain change and its remedy.
        let stored_domainless = stored(&stable(), "deploy-1");
        let mut with_domain = stable();
        with_domain.custom_domain = Some("app.example.com".to_string());
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored_domainless)),
            &with_domain,
            &listed(vec![row("deploy-1", "watching", Some("watching"))]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("a domain change must not replay the in-flight request");
        };
        assert!(message.contains("custom domain changed"), "{message}");
        assert!(message.contains("in flight"), "{message}");
        assert!(message.contains("signs afresh"), "{message}");
    }

    #[test]
    fn an_in_flight_row_with_a_removed_domain_is_refused_not_replayed() {
        // (3) Domain removal (Some -> None) follows the same branch.
        let mut with_domain = stable();
        with_domain.custom_domain = Some("app.example.com".to_string());
        let stored_with_domain = stored(&with_domain, "deploy-1");
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored_with_domain)),
            &stable(),
            &listed(vec![row("deploy-1", "watching", Some("watching"))]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("a domain removal must not replay the in-flight request");
        };
        assert!(message.contains("custom domain changed"), "{message}");
    }

    #[test]
    fn an_unseen_recent_request_with_a_changed_domain_does_not_sign_fresh() {
        // (4) Row absent inside the replay window: refuse exactly like a
        // changed config — never sign fresh beside an unproven request.
        let stored_domainless = stored(&stable(), "deploy-1");
        let mut with_domain = stable();
        with_domain.custom_domain = Some("app.example.com".to_string());
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored_domainless)),
            &with_domain,
            &listed(vec![]),
        );
        let TemplateDeployAttempt::Refuse(message) = attempt else {
            panic!("a domain change must not replace an unproven request");
        };
        assert!(message.contains("not visible"), "{message}");
        assert!(message.contains("was not started"), "{message}");
    }

    #[test]
    fn an_unchanged_domain_replays_the_stored_request_bytes() {
        // (5) Regression guard for the resume path: the same domain (here
        // both Some) still replays the stored request byte-for-byte.
        let mut with_domain = stable();
        with_domain.custom_domain = Some("app.example.com".to_string());
        let stored_with_domain = stored(&with_domain, "deploy-1");
        let deploy_id = stored_with_domain.deploy_id().to_string();
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(stored_with_domain)),
            &with_domain,
            &listed(vec![row("deploy-1", "watching", Some("watching"))]),
        );
        let TemplateDeployAttempt::Replay {
            request,
            deploy_id: replayed,
            ..
        } = attempt
        else {
            panic!("an unchanged domain must replay the stored request");
        };
        assert_eq!(replayed, deploy_id);
        assert_eq!(
            request.customer_descriptor_blob.as_deref(),
            Some("descriptor-a"),
            "the replayed request must be the stored one, not a fresh signature"
        );
    }

    fn with_domain_stable() -> StableTemplateDeployInputs {
        let mut stable = stable();
        stable.custom_domain = Some("app.example.com".to_string());
        stable
    }

    /// A file as an older CLI wrote it: neither `custom_domain` nor
    /// `custom_domain_recorded` present.
    fn legacy_file(stored: StoredTemplateDeployAttempt) -> StoredTemplateDeployAttempt {
        let mut json = serde_json::to_value(&stored).unwrap();
        let object = json.as_object_mut().unwrap();
        assert!(object.remove("custom_domain").is_some());
        assert!(object.remove("custom_domain_recorded").is_some());
        serde_json::from_value(json).expect("an older CLI's file must still load")
    }

    #[test]
    fn a_stored_file_without_the_domain_field_loads_as_none() {
        // (6) Files written by older CLIs have neither `custom_domain` nor
        // `custom_domain_recorded`; they must deserialize, load the domain
        // as `None`, and not be compared against that `None`. With a
        // descriptor that cannot be read, the domain stays unknown.
        let legacy = legacy_file(stored(&stable(), "deploy-1"));
        assert_eq!(legacy.custom_domain, None);
        assert!(!legacy.custom_domain_recorded);
        assert!(
            legacy.matches_inputs(&with_domain_stable()),
            "a missing domain field must not be read as None"
        );
        assert!(legacy.matches_inputs(&stable()));
    }

    /// A legacy file holding a real signed descriptor, under that
    /// descriptor's deploy id as the resume path requires.
    fn legacy_signed_file(domains: &[&str]) -> StoredTemplateDeployAttempt {
        let mut descriptor = crate::descriptor::tests::fixed_descriptor();
        descriptor.custom_domains = domains.iter().map(|d| d.to_string()).collect();
        let deploy_id = descriptor.deploy_id.to_string();
        let key = crate::keys::UserSigningKey::from_seed(uuid::Uuid::nil(), [1; 32]);
        let mut file = legacy_file(stored(&stable(), &deploy_id));
        file.customer_descriptor_blob =
            serde_json::to_string(&crate::descriptor::sign(&key, descriptor, "k".to_string()))
                .unwrap();
        file
    }

    fn select_file(
        file: StoredTemplateDeployAttempt,
        app: &StableTemplateDeployInputs,
        deployments: &DeploymentListing,
    ) -> TemplateDeployAttempt {
        select(
            LoadedTemplateDeployAttempt::Ready(Box::new(file)),
            app,
            deployments,
        )
    }

    #[test]
    fn a_legacy_file_is_compared_on_its_signed_domain() {
        // cap#466: a file without the domain fields still carries the signed
        // descriptor, so a domain swap since signing is visible there.
        let run = |signed: &[&str], app: &StableTemplateDeployInputs| {
            let file = legacy_signed_file(signed);
            let deploy_id = file.deploy_id.clone();
            select_file(
                file,
                app,
                &listed(vec![row(&deploy_id, "watching", Some("watching"))]),
            )
        };
        let app = with_domain_stable();
        for (signed, now) in [
            (&["old.example.com"][..], &app),
            (&[][..], &app),
            (&["app.example.com"][..], &stable()),
            (&["app.example.com", "old.example.com"][..], &app),
            (&["App.Example.com"][..], &app),
        ] {
            let TemplateDeployAttempt::Refuse(message) = run(signed, now) else {
                panic!("signed {signed:?}: a domain change must not replay");
            };
            assert!(message.contains("custom domain changed"), "{message}");
        }
        assert!(matches!(
            run(&["app.example.com"], &app),
            TemplateDeployAttempt::Replay { .. }
        ));
        assert!(matches!(
            run(&[], &stable()),
            TemplateDeployAttempt::Replay { .. }
        ));
    }

    #[test]
    fn a_never_submitted_request_with_a_changed_domain_names_the_way_out() {
        // The CLI stopped before the POST, then the domain changed. The file
        // looks the same as one whose POST outcome is unknown, so it blocks
        // until the window ends and the refusal says so.
        let app = with_domain_stable();
        let file = legacy_signed_file(&["old.example.com"]);
        // NOW (2023-11-14 22:13:20) plus the 23 h window.
        let wait = "Wait until after 2023-11-15 21:13:20 UTC, then run this command again: a new deployment can be signed once deployment history can be read and shows no deployment still running.";
        for (deployments, history) in [
            (listed(vec![]), "not visible in deployment history yet"),
            (
                DeploymentListing::Unavailable,
                "Deployment history could not be read",
            ),
        ] {
            let message = refusal(file.clone(), &app, &deployments);
            for part in [
                "custom domain changed",
                "signed with `old.example.com`, the app now has `app.example.com`",
                history,
                wait,
                // Restoring is offered after waiting, and not promised: a
                // domain that was swapped away and back can still be refused.
                "Restoring `old.example.com` may let the stored request resume sooner",
                "changes routing for `app.example.com` immediately",
                "can still be refused; if it is, wait as above.",
            ] {
                assert!(message.contains(part), "{part}: {message}");
            }
            assert!(message.find(wait) < message.find("Restoring"), "{message}");
        }
        // Signed without a domain: the way back is removing the new one.
        let message = refusal(legacy_signed_file(&[]), &app, &listed(vec![]));
        assert!(
            message.contains("`app.example.com` stops being routed immediately"),
            "{message}"
        );
        // A to B to A: the CLI replays; only the platform can accept it.
        let mut restored = stable();
        restored.custom_domain = Some("old.example.com".to_string());
        assert!(matches!(
            select_file(file.clone(), &restored, &listed(vec![])),
            TemplateDeployAttempt::Replay { .. }
        ));
        // Exactly at the boundary it still blocks; a second later it does not.
        let mut boundary = file.clone();
        boundary.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS;
        assert!(refusal(boundary, &app, &listed(vec![])).contains("Wait until after"));
        let mut expired = file;
        expired.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS - 1;
        assert!(matches!(
            select_file(expired, &app, &listed(vec![])),
            TemplateDeployAttempt::Fresh
        ));
    }

    fn refusal(
        file: StoredTemplateDeployAttempt,
        app: &StableTemplateDeployInputs,
        deployments: &DeploymentListing,
    ) -> String {
        let TemplateDeployAttempt::Refuse(message) = select_file(file, app, deployments) else {
            panic!("an unproven request must stay blocking");
        };
        message
    }

    #[test]
    fn an_expired_or_undated_domain_mismatch_does_not_advise_a_retry_that_cannot_work() {
        let app = with_domain_stable();
        let mut expired = legacy_signed_file(&["old.example.com"]);
        expired.created_at_unix = NOW - TEMPLATE_DEPLOY_REPLAY_WINDOW_SECS - 1;
        let message = refusal(expired, &app, &DeploymentListing::Unavailable);
        assert!(
            message.ends_with("Deployment history could not be read, so a new deployment was not started. Run this command again once it can be read: a new deployment can be signed if it shows no deployment still running."),
            "{message}"
        );

        let mut undated = legacy_signed_file(&["old.example.com"]);
        undated.created_at_unix = 0;
        for deployments in [listed(vec![]), DeploymentListing::Unavailable] {
            let message = refusal(undated.clone(), &app, &deployments);
            for part in [
                "custom domain changed",
                "waiting alone will not release it",
                "shows deployment `33333333-3333-3333-3333-333333333333` finished",
                "destroy the app and deploy again",
            ] {
                assert!(message.contains(part), "{part}: {message}");
            }
            assert!(!message.contains("original command"), "{message}");
            assert!(!message.contains("Restoring"), "{message}");
        }
    }

    #[test]
    fn a_legacy_file_with_a_domain_on_the_app_replays() {
        // The stored descriptor here cannot be read, so the domain it was
        // signed with is unknown and the file keeps the legacy resume
        // semantics rather than reporting a domain change.
        let legacy = legacy_file(stored(&stable(), "deploy-1"));
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(legacy)),
            &with_domain_stable(),
            &listed(vec![row("deploy-1", "watching", Some("watching"))]),
        );
        let TemplateDeployAttempt::Replay { request, .. } = attempt else {
            panic!("a legacy file must keep the pre-fix resume semantics (replay)");
        };
        assert_eq!(
            request.customer_descriptor_blob.as_deref(),
            Some("descriptor-a"),
            "the replayed request must be the stored one"
        );
    }

    #[test]
    fn a_legacy_file_without_a_domain_on_the_app_replays() {
        // (8) The domain-less legacy mirror: no domain on the app, no domain
        // fields on the file — the plain legacy resume.
        let legacy = legacy_file(stored(&stable(), "deploy-1"));
        let attempt = select(
            LoadedTemplateDeployAttempt::Ready(Box::new(legacy)),
            &stable(),
            &listed(vec![row("deploy-1", "watching", Some("watching"))]),
        );
        let TemplateDeployAttempt::Replay { request, .. } = attempt else {
            panic!("a legacy file must replay when nothing changed");
        };
        assert_eq!(
            request.customer_descriptor_blob.as_deref(),
            Some("descriptor-a"),
            "the replayed request must be the stored one"
        );
    }
}
