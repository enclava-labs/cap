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
/// captured request. A replay inside the window only triggers one more
/// status check.
const WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS: i64 = 300;
const WEBHOOK_MAX_BODY_BYTES: usize = 64 * 1024;
const WEBHOOK_QUEUE_DEPTH: usize = 64;
/// The TEE allows five failed unlock attempts per minute. A wrong password
/// must not spend that budget on every check, so failures after the password
/// was sent back off from one minute up to this cap.
const UNLOCK_BACKOFF_CAP: Duration = Duration::from_secs(30 * 60);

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
    /// The attested TEE reported a state other than `locked`.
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
    if enclava_cli::keyring::load_trusted_owner(&org.org_id)?.is_none() {
        return Err(format!(
            "org owner key is not trusted on this machine; run `enclava org keyring trust \
             --org-id {} <owner-pubkey-hex>` with the owner pubkey confirmed out of band, then \
             start the agent again",
            org.org_id
        )
        .into());
    }

    let (trigger_tx, mut trigger_rx) = mpsc::channel::<String>(WEBHOOK_QUEUE_DEPTH);
    if let (Some(listen), Some(secret_file)) = (args.listen, args.webhook_secret_file.as_ref()) {
        let secret = parse_webhook_secret(&keys::read_secret_file(secret_file, "webhook secret")?)?;
        let receiver = WebhookReceiver {
            secret: secret.into(),
            apps: apps.keys().cloned().collect::<Vec<_>>().into(),
            trigger: trigger_tx.clone(),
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
        "watching {} in organization {} every {}s",
        apps.keys().cloned().collect::<Vec<_>>().join(", "),
        org.org_name,
        args.poll_interval
    ));
    let mut ticker = tokio::time::interval(Duration::from_secs(args.poll_interval));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                for (name, app) in &mut apps {
                    check_app(&api, org.org_id, name, app, false).await;
                }
            }
            Some(name) = trigger_rx.recv() => {
                if let Some(app) = apps.get_mut(&name) {
                    check_app(&api, org.org_id, &name, app, true).await;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                log("stopping");
                return Ok(());
            }
        }
    }
}

/// One lock check of one app. `notified` is true when a verified webhook
/// said the app is locked; the periodic check asks the platform first so an
/// unlocked app costs one cheap read instead of an attestation.
async fn check_app(
    api: &ApiClient,
    org_id: Uuid,
    name: &str,
    app: &mut ManagedApp,
    notified: bool,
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
        match api.get_unlock_status(name).await {
            Ok(status) if status.ownership_state.as_deref() == Some("locked") => {}
            Ok(_) => return,
            Err(error) => {
                log(format!("{name}: lock status unavailable: {error}"));
                return;
            }
        }
    }
    match unlock_if_locked(api, org_id, name, &app.password_file).await {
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

async fn unlock_if_locked(
    api: &ApiClient,
    org_id: Uuid,
    name: &str,
    password_file: &std::path::Path,
) -> Result<UnlockOutcome, UnlockFailure> {
    let before =
        |error: Box<dyn std::error::Error>| UnlockFailure::BeforePassword(error.to_string());
    let tee = super::ownership::attest_org_bound_tee(api, org_id, name)
        .await
        .map_err(before)?;
    let status = tee
        .bounded_status_json()
        .await
        .map_err(|error| before(error.into()))?;
    let state = super::app::tee_unlock_state(&status);
    if state != "locked" {
        return Ok(UnlockOutcome::NotLocked(state.to_string()));
    }
    let password =
        keys::read_secret_file(password_file, "password").map_err(|error| before(error.into()))?;
    tee.unlock(&password)
        .await
        .map_err(|error| UnlockFailure::AfterPassword(error.to_string()))?;
    super::ownership::wait_for_unlock_completion(&tee)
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
    apps: std::sync::Arc<[String]>,
    trigger: mpsc::Sender<String>,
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
    if !receiver.apps.contains(&app) {
        log(format!("lock notice for {app} ignored: not a managed app"));
        return StatusCode::NO_CONTENT;
    }
    match receiver.trigger.try_send(app) {
        Ok(()) => StatusCode::NO_CONTENT,
        // Ask the sender to redeliver rather than drop the notice.
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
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
    if (now_unix_seconds - sent_at).abs() > WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS {
        return false;
    }
    signatures
        .split_ascii_whitespace()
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
        let late = now + WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS + 1;
        assert!(!valid("msg_1", &timestamp, &signature, body, late));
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

    /// Drives the real listener over TCP: only an authentic lock notice for
    /// a managed app reaches the unlock queue.
    #[tokio::test]
    async fn receiver_queues_only_authentic_lock_notices_for_managed_apps() {
        let (trigger, mut queued) = mpsc::channel(WEBHOOK_QUEUE_DEPTH);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let router = webhook_router(WebhookReceiver {
            secret: SECRET.into(),
            apps: vec!["shell".to_string()].into(),
            trigger,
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

        assert_eq!(deliver(SECRET, locked).await, 204);
        assert_eq!(queued.recv().await.as_deref(), Some("shell"));
    }
}
