//! `enclava unlock-agent`: unattended unlock that keeps the password with the
//! tenant.
//!
//! A password-mode app boots locked after every guest restart. This agent
//! runs wherever the tenant keeps the unlock password and re-unlocks the app
//! over the same attested, org-bound channel as `enclava unlock`. It learns
//! that an app is locked two ways: a signed `app.locked` webhook from the
//! platform (fast) and a periodic status check (so a missed delivery is not
//! fatal).
//!
//! Neither signal is trusted. A webhook or a status answer only decides when
//! to look; the agent then attests the TEE itself, requires it to run a
//! deployment the organization signed, reads the lock state over that
//! channel, and only then sends the password.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::Args;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::mpsc;
use uuid::Uuid;

use enclava_cli::api_client::ApiClient;
use enclava_cli::config::{self, CliPaths};
use enclava_cli::keys;

/// A delivery older or newer than this is rejected, bounding replay of a
/// captured request. A replay inside the window costs one more attested read
/// of the TEE's own lock state; it never carries or releases the password.
const WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS: u64 = 300;
const WEBHOOK_MAX_BODY_BYTES: usize = 64 * 1024;
/// Signatures checked per delivery. A sender signs once, twice while it
/// rotates its secret; the cap keeps an unauthenticated request from buying
/// an HMAC over the body per header entry.
const WEBHOOK_MAX_SIGNATURES: usize = 8;
/// The TEE allows five failed unlock attempts per minute. A wrong password
/// must not spend that budget on every check, so failures after the password
/// was sent back off from one minute up to this cap.
const UNLOCK_BACKOFF_CAP: Duration = Duration::from_secs(30 * 60);
/// The platform's lock-state hint is only worth a short wait: a lock notice
/// for the app queues behind it, and without an answer the TEE is checked
/// directly anyway.
const PLATFORM_HINT_BUDGET: Duration = Duration::from_secs(30);
/// One check of one app (attestation, status read, unlock, wait for the
/// unlock to settle) is abandoned after this long, so a TEE that stops
/// answering mid-check is looked at again instead of holding its watcher.
const CHECK_BUDGET: Duration = Duration::from_secs(10 * 60);

#[derive(Args)]
pub struct UnlockAgentArgs {
    /// App to keep unlocked and the file holding its unlock password, as
    /// NAME=PASSWORD_FILE (repeatable). The file is read at each unlock, so
    /// it can be rotated without restarting the agent.
    #[arg(long = "app", value_name = "NAME=PASSWORD_FILE", required = true, value_parser = parse_app_password)]
    pub apps: Vec<(String, PathBuf)>,
    /// Address to receive platform `app.locked` webhooks on, e.g.
    /// 0.0.0.0:8787 (plain HTTP: terminate TLS in front of it). Without it
    /// the agent relies on the periodic check alone.
    #[arg(long, requires = "webhook_secret_file")]
    pub listen: Option<SocketAddr>,
    /// File holding the webhook signing secret (`whsec_...`) shown when the
    /// webhook endpoint was created.
    #[arg(long, requires = "listen")]
    pub webhook_secret_file: Option<PathBuf>,
    /// Seconds between lock checks of every app.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(10..))]
    pub poll_interval: u64,
    /// Confirm the organization before any password is sent. Must match the organization /users/me reports (a disagreement refuses at startup, naming both). Also resolves the case where this machine holds deploy records for a managed app under more than one organization.
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
}

fn parse_app_password(value: &str) -> Result<(String, PathBuf), String> {
    match value.split_once('=') {
        Some((name, path)) if !name.is_empty() && !path.is_empty() => {
            Ok((name.to_string(), PathBuf::from(path)))
        }
        _ => Err(format!(
            "invalid --app '{value}': expected NAME=PASSWORD_FILE"
        )),
    }
}

struct ManagedApp {
    password_file: PathBuf,
    /// Consecutive failures after the password was sent.
    failures: u32,
    retry_at: Option<Instant>,
}

enum UnlockOutcome {
    Unlocked,
    /// The attested TEE reported a state an unlock request cannot clear.
    NotLocked(String),
}

enum UnlockFailure {
    /// Failed before the password left this machine: safe to retry at the
    /// next check.
    BeforePassword(String),
    /// The password was sent and the unlock did not complete.
    AfterPassword(String),
}

fn log(message: impl std::fmt::Display) {
    println!(
        "{} {message}",
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
}

pub async fn run(args: UnlockAgentArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut apps = BTreeMap::new();
    for (name, password_file) in args.apps {
        // Fail at startup, not at 3am, when a password file is missing.
        keys::read_secret_file(&password_file, "password")?;
        let duplicate = apps.insert(
            name.clone(),
            ManagedApp {
                password_file,
                failures: 0,
                retry_at: None,
            },
        );
        if duplicate.is_some() {
            return Err(format!("--app {name} was given more than once").into());
        }
    }

    let paths = CliPaths::resolve()?;
    let api = ApiClient::from_config(
        &config::load_config(&paths)?,
        &config::load_credentials(&paths)?,
    );
    let org = super::app::resolve_current_user_org(&api).await?;
    // cap#489: an explicit --org must agree with the organization
    // /users/me reports before any password file is read for an unlock;
    // the flag also resolves a two-org ambiguity for the managed apps.
    super::ownership::reconcile_org_flag(args.org.as_deref(), org.org_id)?;
    if enclava_cli::keyring::load_trusted_owner(&org.org_id)?.is_none() {
        return Err(format!(
            "org owner key is not trusted on this machine; run `enclava org keyring trust \
             --org-id {} <owner-pubkey-hex>` with the owner pubkey confirmed out of band, then \
             start the agent again",
            org.org_id
        )
        .into());
    }

    // One watcher per app. A full notice slot means a check of that app is
    // already queued, so a second notice adds nothing.
    let mut notices = BTreeMap::new();
    let mut watchers = Vec::new();
    let managed: Vec<String> = apps.keys().cloned().collect();
    let names = managed.join(", ");
    for (name, app) in apps {
        let (notice_tx, notice_rx) = mpsc::channel(1);
        notices.insert(name.clone(), notice_tx);
        watchers.push(watch_app(
            &api,
            org.org_id,
            args.org.is_some(),
            name,
            app,
            notice_rx,
            Duration::from_secs(args.poll_interval),
        ));
    }
    let notices = std::sync::Arc::new(notices);

    if let (Some(listen), Some(secret_file)) = (args.listen, args.webhook_secret_file.as_ref()) {
        let secret = parse_webhook_secret(&keys::read_secret_file(secret_file, "webhook secret")?)?;
        let receiver = WebhookReceiver {
            secret: secret.into(),
            notices: notices.clone(),
        };
        let listener = tokio::net::TcpListener::bind(listen).await?;
        log(format!(
            "listening for webhooks on http://{}",
            listener.local_addr()?
        ));
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, webhook_router(receiver)).await {
                log(format!("webhook listener stopped: {error}"));
            }
        });
    }

    log(format!(
        "watching {names} in organization {} every {}s",
        org.org_name, args.poll_interval
    ));
    // The apps are watched concurrently, so a slow unlock of one never
    // delays the check of another, and the interrupt listener is polled for
    // the whole life of the agent, checks in flight included.
    tokio::select! {
        _ = futures::future::join_all(watchers) => {}
        _ = keep_keyring_floor(&api, org.org_id, &managed, Duration::from_secs(args.poll_interval)) => {}
        _ = tokio::signal::ctrl_c() => log("stopping"),
    }
    Ok(())
}

/// Check one app on every tick and on every lock notice, one check at a time.
async fn watch_app(
    api: &ApiClient,
    org_id: Uuid,
    org_selected: bool,
    name: String,
    mut app: ManagedApp,
    mut notices: mpsc::Receiver<()>,
    poll_interval: Duration,
) {
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let notified = tokio::select! {
            _ = ticker.tick() => false,
            Some(()) = notices.recv() => true,
        };
        check_app(api, org_id, org_selected, &name, &mut app, notified).await;
    }
}

/// Record the organization keyring once per interval, also while every app
/// is healthy, so that by the time a password is needed an older keyring,
/// which may still list a since-removed deployer, is already refused as a
/// replay. The keyring is the organization's and every app's endpoint relays
/// the same one, so the first app that supplies it is enough: a fleet costs
/// one extra platform request per interval, and an app whose lookup fails
/// does not keep the others from supplying it.
async fn keep_keyring_floor(
    api: &ApiClient,
    org_id: Uuid,
    names: &[String],
    poll_interval: Duration,
) {
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        record_keyring_from_first_app(api, org_id, names, PLATFORM_HINT_BUDGET).await;
    }
}

/// The app whose endpoint supplied the keyring, if any did.
async fn record_keyring_from_first_app<'a>(
    api: &ApiClient,
    org_id: Uuid,
    names: &'a [String],
    budget: Duration,
) -> Option<&'a str> {
    for name in names {
        if refresh_keyring_floor(api, org_id, name, budget).await {
            return Some(name);
        }
    }
    None
}

/// Whether a periodic check goes on to the TEE, given what the platform
/// reports. The platform's answer only saves an attestation when it names a
/// state an unlock request cannot clear. No state at all (a guest the platform cannot
/// read, a failed or unanswered request) is not "unlocked", and an app must
/// not stay locked for it.
fn platform_hint_calls_for_tee_check(ownership_state: Option<&str>) -> bool {
    ownership_state.is_none_or(tee_state_takes_the_password)
}

/// The TEE states an unlock request can clear. `locked` is the state after a
/// restart. `error` is what the TEE latches when it could not reach its key
/// service while starting; it re-probes only when an unlock request arrives,
/// so an agent that waited for `locked` would leave that app down for good.
fn tee_state_takes_the_password(state: &str) -> bool {
    matches!(state, "locked" | "error")
}

/// Run the keyring one app's endpoint relays through the check an unlock
/// makes, which advances this machine's keyring floor. False when the
/// endpoint supplied no keyring to check.
async fn refresh_keyring_floor(
    api: &ApiClient,
    org_id: Uuid,
    name: &str,
    budget: Duration,
) -> bool {
    let Ok(Ok(endpoint)) = tokio::time::timeout(budget, api.get_unlock_endpoint(name)).await else {
        return false;
    };
    if endpoint.org_keyring.is_none() {
        return false;
    }
    if let Err(reason) = super::ownership::relayed_org_keyring(org_id, &endpoint) {
        log(format!("{name}: {reason}"));
    }
    true
}

/// One lock check of one app. `notified` is true when a verified webhook
/// said the app is locked; the periodic check asks the platform first.
async fn check_app(
    api: &ApiClient,
    org_id: Uuid,
    org_selected: bool,
    name: &str,
    app: &mut ManagedApp,
    notified: bool,
) {
    check_app_within(
        api,
        org_id,
        org_selected,
        name,
        app,
        notified,
        PLATFORM_HINT_BUDGET,
    )
    .await
}

async fn check_app_within(
    api: &ApiClient,
    org_id: Uuid,
    org_selected: bool,
    name: &str,
    app: &mut ManagedApp,
    notified: bool,
    hint_budget: Duration,
) {
    if let Some(retry_at) = app.retry_at
        && Instant::now() < retry_at
    {
        if notified {
            log(format!(
                "{name}: lock notice ignored, backing off after {} failed unlock(s)",
                app.failures
            ));
        }
        return;
    }
    if !notified {
        let hinted = match tokio::time::timeout(hint_budget, api.get_unlock_status(name)).await {
            Ok(Ok(status)) => status.ownership_state,
            Ok(Err(error)) => {
                log(format!(
                    "{name}: lock status unavailable ({error}); checking the TEE directly"
                ));
                None
            }
            Err(_) => {
                log(format!(
                    "{name}: lock status not answered within {}s; checking the TEE directly",
                    hint_budget.as_secs()
                ));
                None
            }
        };
        if !platform_hint_calls_for_tee_check(hinted.as_deref()) {
            return;
        }
    }
    let password_sent = std::cell::Cell::new(false);
    let outcome = match tokio::time::timeout(
        CHECK_BUDGET,
        unlock_if_locked(
            api,
            org_id,
            org_selected,
            name,
            &app.password_file,
            &password_sent,
        ),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            let stalled = format!("no result within {}s", CHECK_BUDGET.as_secs());
            Err(if password_sent.get() {
                UnlockFailure::AfterPassword(stalled)
            } else {
                UnlockFailure::BeforePassword(stalled)
            })
        }
    };
    match outcome {
        Ok(UnlockOutcome::Unlocked) => {
            app.failures = 0;
            app.retry_at = None;
            log(format!("{name}: unlocked"));
        }
        Ok(UnlockOutcome::NotLocked(state)) => {
            app.failures = 0;
            app.retry_at = None;
            if notified || state != "unlocked" {
                log(format!(
                    "{name}: not locked (TEE reports {state}); nothing sent"
                ));
            }
        }
        Err(UnlockFailure::BeforePassword(error)) => {
            log(format!("{name}: unlock not attempted: {error}"));
        }
        Err(UnlockFailure::AfterPassword(error)) => {
            app.failures += 1;
            let delay = unlock_backoff(app.failures);
            app.retry_at = Some(Instant::now() + delay);
            log(format!(
                "{name}: unlock failed: {error}; next attempt in {}s",
                delay.as_secs()
            ));
        }
    }
}

fn unlock_backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    Duration::from_secs(60 * (1u64 << doublings)).min(UNLOCK_BACKOFF_CAP)
}

/// `password_sent` is set just before the password leaves this machine, so
/// a check cut short by its budget is still classified correctly.
async fn unlock_if_locked(
    api: &ApiClient,
    org_id: Uuid,
    org_selected: bool,
    name: &str,
    password_file: &std::path::Path,
    password_sent: &std::cell::Cell<bool>,
) -> Result<UnlockOutcome, UnlockFailure> {
    let before =
        |error: Box<dyn std::error::Error>| UnlockFailure::BeforePassword(error.to_string());
    // cap#488: the agent daemon takes no per-app --accept-deployment
    // override (a daemon has no human in the loop to confirm one); an
    // older-deployment refusal surfaces in the log with the flag's
    // guidance, and the override is exercised from the interactive
    // commands (unlock, claim, recover, change-password, auto-unlock
    // disable, deploy).

    // cap#466 D2: one fold at entry (see deploy_binding::ownership_app_key): the
    // resolved key is the only name the API lookup, the descriptor comparison and
    // the record key see below (messages keep the user's input).
    let app_key = crate::commands::deploy_binding::ownership_app_key(name);
    let tee = super::ownership::attest_org_bound_tee(api, org_id, &app_key, None, org_selected)
        .await
        .map_err(before)?;
    let status = tee
        .bounded_status_json()
        .await
        .map_err(|error| before(error.into()))?;
    let state = super::app::tee_unlock_state(&status);
    if !tee_state_takes_the_password(state) {
        return Ok(UnlockOutcome::NotLocked(state.to_string()));
    }
    let password =
        keys::read_secret_file(password_file, "password").map_err(|error| before(error.into()))?;
    password_sent.set(true);
    tee.unlock(&password)
        .await
        .map_err(|error| UnlockFailure::AfterPassword(error.to_string()))?;
    super::ownership::wait_for_unlock_completion(&tee, &super::app::unlock_next_step(name))
        .await
        .map_err(|error| UnlockFailure::AfterPassword(error.to_string()))?;
    Ok(UnlockOutcome::Unlocked)
}

// --- Webhook receiver ---
//
// Deliveries follow the Standard Webhooks signing scheme: headers
// `webhook-id`, `webhook-timestamp` (unix seconds) and `webhook-signature`
// (space-separated `v1,<base64>` entries), where each signature is
// HMAC-SHA256 over `{id}.{timestamp}.{body}` keyed with the bytes encoded in
// the `whsec_<base64>` secret. The body the agent acts on is
// `{"type":"app.locked","data":{"app":"<name>"}}`; other types are
// acknowledged and ignored.

#[derive(Clone)]
struct WebhookReceiver {
    secret: std::sync::Arc<[u8]>,
    /// The notice slot of each managed app's watcher.
    notices: std::sync::Arc<BTreeMap<String, mpsc::Sender<()>>>,
}

fn parse_webhook_secret(secret: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let key = secret
        .trim()
        .strip_prefix("whsec_")
        .and_then(|encoded| B64.decode(encoded).ok())
        .filter(|key| !key.is_empty())
        .ok_or("webhook secret must be `whsec_` followed by base64")?;
    Ok(key)
}

fn webhook_router(receiver: WebhookReceiver) -> Router {
    Router::new()
        .route("/", post(receive_webhook))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(WEBHOOK_MAX_BODY_BYTES))
        .with_state(receiver)
}

async fn receive_webhook(
    State(receiver): State<WebhookReceiver>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let (Some(id), Some(timestamp), Some(signatures)) = (
        header("webhook-id"),
        header("webhook-timestamp"),
        header("webhook-signature"),
    ) else {
        return StatusCode::BAD_REQUEST;
    };
    let now = chrono::Utc::now().timestamp();
    if !webhook_signature_is_valid(&receiver.secret, id, timestamp, signatures, &body, now) {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(app) = locked_app_from_event(&body) else {
        // Authentic, but not a lock notice (ping, app.unlocked, ...).
        return StatusCode::NO_CONTENT;
    };
    let Some(notice) = receiver.notices.get(&app) else {
        log(format!("lock notice for {app} ignored: not a managed app"));
        return StatusCode::NO_CONTENT;
    };
    // A full slot already holds a notice for this app: nothing is lost.
    let _ = notice.try_send(());
    StatusCode::NO_CONTENT
}

fn webhook_signature_is_valid(
    secret: &[u8],
    id: &str,
    timestamp: &str,
    signatures: &str,
    body: &[u8],
    now_unix_seconds: i64,
) -> bool {
    let Ok(sent_at) = timestamp.parse::<i64>() else {
        return false;
    };
    // `abs_diff`: the timestamp is unauthenticated here and may be any i64.
    if now_unix_seconds.abs_diff(sent_at) > WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS {
        return false;
    }
    signatures
        .split_ascii_whitespace()
        .take(WEBHOOK_MAX_SIGNATURES)
        .filter_map(|entry| entry.strip_prefix("v1,"))
        .filter_map(|encoded| B64.decode(encoded).ok())
        .any(|signature| {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .expect("HMAC-SHA256 accepts a key of any length");
            mac.update(id.as_bytes());
            mac.update(b".");
            mac.update(timestamp.as_bytes());
            mac.update(b".");
            mac.update(body);
            // Constant-time comparison.
            mac.verify_slice(&signature).is_ok()
        })
}

fn locked_app_from_event(body: &[u8]) -> Option<String> {
    let event: serde_json::Value = serde_json::from_slice(body).ok()?;
    if event.get("type")?.as_str()? != "app.locked" {
        return None;
    }
    Some(event.get("data")?.get("app")?.as_str()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"an-example-webhook-signing-key!!";

    fn sign(secret: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(format!("{id}.{timestamp}.").as_bytes());
        mac.update(body);
        format!("v1,{}", B64.encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn app_argument_needs_a_name_and_a_password_file() {
        assert_eq!(
            parse_app_password("shell=/run/secrets/shell").unwrap(),
            ("shell".to_string(), PathBuf::from("/run/secrets/shell"))
        );
        for invalid in ["shell", "shell=", "=/run/secrets/shell"] {
            assert!(parse_app_password(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn webhook_secret_is_the_whsec_base64_key() {
        let encoded = format!("whsec_{}\n", B64.encode(SECRET));
        assert_eq!(parse_webhook_secret(&encoded).unwrap(), SECRET);
        for invalid in ["", "whsec_", "whsec_not base64", &B64.encode(SECRET)] {
            assert!(parse_webhook_secret(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn signature_binds_id_timestamp_and_body_within_the_tolerance() {
        let body = br#"{"type":"app.locked","data":{"app":"shell"}}"#;
        let now = 1_800_000_000;
        let timestamp = now.to_string();
        let signature = sign(SECRET, "msg_1", &timestamp, body);
        let valid = |id: &str, timestamp: &str, signatures: &str, body: &[u8], now: i64| {
            webhook_signature_is_valid(SECRET, id, timestamp, signatures, body, now)
        };

        assert!(valid("msg_1", &timestamp, &signature, body, now));
        // A rotated secret is delivered as several signatures; one match is enough.
        let rotated = format!("v1,{} {signature}", B64.encode([0u8; 32]));
        assert!(valid("msg_1", &timestamp, &rotated, body, now));

        assert!(!valid("msg_2", &timestamp, &signature, body, now));
        assert!(!valid("msg_1", &timestamp, &signature, b"{}", now));
        let other_key = sign(b"some-other-key", "msg_1", &timestamp, body);
        assert!(!valid("msg_1", &timestamp, &other_key, body, now));
        assert!(!valid("msg_1", &timestamp, "v2,AAAA", body, now));
        assert!(!valid("msg_1", "not-a-number", &signature, body, now));
        // A captured delivery stops working once it leaves the window.
        let late = now + WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS as i64 + 1;
        assert!(!valid("msg_1", &timestamp, &signature, body, late));
        // The timestamp is checked before the signature, so any i64 an
        // unauthenticated sender picks must be refused without overflowing.
        for extreme in [i64::MIN, i64::MAX] {
            let timestamp = extreme.to_string();
            let signature = sign(SECRET, "msg_1", &timestamp, body);
            assert!(!valid("msg_1", &timestamp, &signature, body, now));
            assert!(!valid("msg_1", &timestamp, &signature, body, -now));
        }
        // Only the first few signatures are checked.
        let padding = format!("v1,{} ", B64.encode([0u8; 32]));
        let within = format!("{}{signature}", padding.repeat(WEBHOOK_MAX_SIGNATURES - 1));
        assert!(valid("msg_1", &timestamp, &within, body, now));
        let beyond = format!("{}{signature}", padding.repeat(WEBHOOK_MAX_SIGNATURES));
        assert!(!valid("msg_1", &timestamp, &beyond, body, now));
    }

    #[test]
    fn a_periodic_check_reaches_the_tee_unless_the_platform_names_another_state() {
        // No state from the platform is not "unlocked": the guest is checked.
        assert!(platform_hint_calls_for_tee_check(None));
        assert!(platform_hint_calls_for_tee_check(Some("locked")));
        // A latched `error` clears only on an unlock request, so it is
        // checked, and unlocked, like `locked`.
        assert!(platform_hint_calls_for_tee_check(Some("error")));
        assert!(tee_state_takes_the_password("locked"));
        assert!(tee_state_takes_the_password("error"));
        for settled in ["unlocked", "unlocking", "unclaimed"] {
            assert!(!tee_state_takes_the_password(settled), "{settled}");
            assert!(
                !platform_hint_calls_for_tee_check(Some(settled)),
                "{settled}"
            );
        }
    }

    /// A platform that reports no lock state must not keep the agent from
    /// looking: the periodic check goes on to the unlock endpoint lookup.
    #[tokio::test]
    async fn a_periodic_check_without_a_platform_state_goes_on_to_the_tee() {
        use crate::commands::app::tests::{isolated_state_env, spawn_json_api_stub};

        for (ownership_state, checked) in [
            (serde_json::Value::Null, true),
            (serde_json::json!("locked"), true),
            (serde_json::json!("unlocked"), false),
            // A failing status route answers with no state either.
            (serde_json::json!("status-route-fails"), true),
        ] {
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let reported = ownership_state.clone();
            let api_address = spawn_json_api_stub(requests.clone(), move |path| {
                if path == "/apps/shell/unlock/status" && reported == "status-route-fails" {
                    (500, serde_json::json!({"error": "database error"}))
                } else if path == "/apps/shell/unlock/status" {
                    (
                        200,
                        serde_json::json!({
                            "unlock_mode": "password",
                            "tee_url": "https://tee.example.test",
                            "ownership_state": reported,
                        }),
                    )
                } else {
                    (404, serde_json::json!({}))
                }
            })
            .await;
            let env = isolated_state_env(&format!("http://{api_address}"), false);
            let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
            let mut app = ManagedApp {
                password_file: env.paths().root.join("password"),
                failures: 0,
                retry_at: None,
            };

            check_app(&api, Uuid::nil(), false, "shell", &mut app, false).await;

            let looked = requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.starts_with("GET /apps/shell/unlock/endpoint"));
            assert_eq!(looked, checked, "platform state {ownership_state}");
            // The lookup fails here, before any password is read or sent.
            assert_eq!((app.failures, app.retry_at), (0, None));
        }
    }

    #[test]
    fn only_lock_notices_name_an_app() {
        let app = |body: &str| locked_app_from_event(body.as_bytes());
        assert_eq!(
            app(r#"{"type":"app.locked","data":{"app":"shell"}}"#).as_deref(),
            Some("shell")
        );
        assert_eq!(
            app(r#"{"type":"app.unlocked","data":{"app":"shell"}}"#),
            None
        );
        assert_eq!(app(r#"{"type":"ping"}"#), None);
        assert_eq!(app("not json"), None);
    }

    #[test]
    fn failed_unlocks_back_off_from_a_minute_to_the_cap() {
        assert_eq!(unlock_backoff(1), Duration::from_secs(60));
        assert_eq!(unlock_backoff(2), Duration::from_secs(120));
        assert_eq!(unlock_backoff(5), Duration::from_secs(960));
        assert_eq!(unlock_backoff(6), UNLOCK_BACKOFF_CAP);
        assert_eq!(unlock_backoff(u32::MAX), UNLOCK_BACKOFF_CAP);
    }

    /// The refresh is what makes a later replay fail: once the agent has
    /// recorded keyring v2 while the app was healthy, an unlock endpoint
    /// that relays v1 is refused.
    #[tokio::test]
    async fn a_recorded_keyring_becomes_the_floor_for_a_later_unlock() {
        use crate::commands::app::tests::{isolated_state_env, spawn_json_api_stub};
        use enclava_cli::keyring::{Role, sign_keyring, single_member_keyring};

        let org_id = Uuid::new_v4();
        let owner = keys::UserSigningKey::generate(Uuid::new_v4());
        let endpoint = |version: u64| {
            let signed = sign_keyring(
                &owner,
                single_member_keyring(org_id, version, &owner, Role::Owner, chrono::Utc::now()),
            );
            serde_json::json!({
                "tee_url": "https://tee.example.test",
                "unlock_endpoint": "https://tee.example.test/unlock",
                "claim_endpoint": "https://tee.example.test/bootstrap/claim",
                "org_keyring": {
                    "keyring_payload": signed.keyring,
                    "signature": hex::encode(signed.signature.to_bytes()),
                },
            })
        };
        let current = endpoint(2);
        let api_address = spawn_json_api_stub(Default::default(), move |path| {
            // `absent` has no endpoint and `bare` relays no keyring.
            if path == "/apps/shell/unlock/endpoint" {
                (200, current.clone())
            } else if path == "/apps/bare/unlock/endpoint" {
                let mut bare = current.clone();
                bare["org_keyring"] = serde_json::Value::Null;
                (200, bare)
            } else {
                (404, serde_json::json!({}))
            }
        })
        .await;
        let _env = isolated_state_env(&format!("http://{api_address}"), false);
        enclava_cli::keyring::store_trusted_owner(&org_id, &owner.public).unwrap();
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let replayed = serde_json::from_value(endpoint(1)).unwrap();

        // An app that cannot supply the keyring must not keep the fleet from
        // recording it: the next app that can is used.
        let budget = Duration::from_secs(5);
        let unhelpful = ["absent".to_string(), "bare".to_string()];
        assert_eq!(
            record_keyring_from_first_app(&api, org_id, &unhelpful, budget).await,
            None
        );
        let fleet = [
            "absent".to_string(),
            "bare".to_string(),
            "shell".to_string(),
        ];
        assert_eq!(
            record_keyring_from_first_app(&api, org_id, &fleet, budget).await,
            Some("shell")
        );

        let refused = crate::commands::ownership::relayed_org_keyring(org_id, &replayed)
            .expect_err("an older keyring is a replay once a newer one was recorded");
        assert!(refused.contains("v1, older than v2"), "{refused}");
    }

    /// A platform that never answers the hint must not keep the agent from
    /// the guest: after the hint budget the periodic check goes on to the
    /// unlock endpoint lookup, as it does when the platform reports no state.
    #[tokio::test]
    async fn a_stalled_platform_hint_does_not_keep_the_agent_from_the_tee() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_address = listener.local_addr().unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        tokio::spawn(async move {
            // Status requests are read and then held open, never answered.
            let mut stalled = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                // Read the whole header block: one `read` may return only
                // part of the request line.
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(read) if read > 0 => request.extend_from_slice(&chunk[..read]),
                        _ => break,
                    }
                }
                let request_line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                recorded.lock().unwrap().push(request_line.clone());
                if request_line.contains("/unlock/status") {
                    stalled.push(stream);
                    continue;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\n\
                          content-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });
        let env = crate::commands::app::tests::isolated_state_env(
            &format!("http://{api_address}"),
            false,
        );
        let api = ApiClient::new(&format!("http://{api_address}"), Some("test".to_string()));
        let mut app = ManagedApp {
            password_file: env.paths().root.join("password"),
            failures: 0,
            retry_at: None,
        };

        check_app_within(
            &api,
            Uuid::nil(),
            false,
            "shell",
            &mut app,
            false,
            Duration::from_millis(200),
        )
        .await;

        let requests = requests.lock().unwrap().clone();
        let hint = requests
            .iter()
            .position(|request| request.contains("/apps/shell/unlock/status"))
            .expect("the hint was asked for");
        assert!(
            requests[hint..]
                .iter()
                .any(|request| request.contains("/apps/shell/unlock/endpoint")),
            "the TEE check must still start: {requests:?}"
        );
        assert_eq!((app.failures, app.retry_at), (0, None));
    }

    /// Drives the real listener over TCP: only an authentic lock notice for
    /// a managed app reaches the unlock queue.
    #[tokio::test]
    async fn receiver_queues_only_authentic_lock_notices_for_managed_apps() {
        let (notice, mut queued) = mpsc::channel(1);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let router = webhook_router(WebhookReceiver {
            secret: SECRET.into(),
            notices: std::sync::Arc::new(BTreeMap::from([("shell".to_string(), notice)])),
        });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let http = reqwest::Client::new();
        let deliver = |secret: &'static [u8], body: &'static str| {
            let timestamp = chrono::Utc::now().timestamp().to_string();
            let request = http
                .post(&url)
                .header("webhook-id", "msg_1")
                .header("webhook-timestamp", &timestamp)
                .header(
                    "webhook-signature",
                    sign(secret, "msg_1", &timestamp, body.as_bytes()),
                )
                .body(body);
            async move { request.send().await.unwrap().status().as_u16() }
        };

        let locked = r#"{"type":"app.locked","data":{"app":"shell"}}"#;
        assert_eq!(deliver(b"forged-key", locked).await, 401);
        assert_eq!(
            http.post(&url).body(locked).send().await.unwrap().status(),
            400
        );
        assert_eq!(
            deliver(SECRET, r#"{"type":"app.locked","data":{"app":"other"}}"#).await,
            204
        );
        assert_eq!(deliver(SECRET, r#"{"type":"ping"}"#).await, 204);
        assert!(
            queued.try_recv().is_err(),
            "nothing above may queue an unlock"
        );

        // A second notice while one is queued is acknowledged and adds
        // nothing: one check of the app is already pending.
        assert_eq!(deliver(SECRET, locked).await, 204);
        assert_eq!(deliver(SECRET, locked).await, 204);
        assert_eq!(queued.recv().await, Some(()));
        assert!(queued.try_recv().is_err());
    }
}
