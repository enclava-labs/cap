//! Static TLS certificate provisioning through the workload-attested broker.
//!
//! Trust model (review fix on top of the retained-state validation):
//!
//! * Every chain — retained on disk or freshly returned by the broker — is
//!   validated with webpki [`EndEntityCert::verify_for_usage`] for
//!   `serverAuth` against the independently trusted public root store
//!   (`webpki-roots`, the Mozilla CA certificate programme). Only that store
//!   is trusted in production; there is no configuration switch that adds,
//!   downloads, or extends roots.
//! * Certificates carried inside a chain never extend the trust store: a
//!   trailing self-signed root, a root sent in the same broker response, or a
//!   leaf-only chain all fail closed unless the chain independently leads to
//!   a configured trust anchor. Signature linkage, issuer validity windows,
//!   CA basic constraints/path lengths, name constraints, and serverAuth EKU
//!   are all enforced by webpki during path building.
//! * The public store deliberately does not contain the Let's Encrypt
//!   *staging* roots, so staging-issued chains are rejected by default. A
//!   future staging deployment needs explicit, separately reviewed trust
//!   support; it is never inferred from URLs, chain contents, or broker
//!   responses (see `TLS_CERTIFICATE_VALIDATION.md`).
//!
//! Retained-state policy: reuse is only permitted when the retained
//! certificate and key are regular files and the full anchored validation
//! passes. Anything else — non-regular files, symlinks (including dangling
//! ones), unreadable state, malformed/expired-otherwise-invalid/untrusted
//! chains, key mismatches, and un-parseable configured hostnames — aborts
//! provisioning without ordering a replacement certificate and without
//! replacing the retained private key. A pure hostname-coverage miss on an
//! otherwise-trustworthy chain re-orders with the retained key (the
//! configured set can grow after the first deploy; see
//! `TLS_CERTIFICATE_VALIDATION.md`).
//! Only an actually absent certificate (ENOENT) starts issuance; a
//! certificate-less retained key is reused for the new CSR so an
//! interrupted first issuance retries with the same key.
//!
//! A certificate and key that a boot left in a directory on the state
//! volume are carried over into the store on the tls-state volume before
//! this step runs: when this policy keeps the pair and that store has no
//! certificate or one this policy fails closed on, or when the pair can
//! serve as it is and that store's certificate cannot, or was used earlier
//! while the pair is not due for renewal. This step runs only when nothing
//! was left there or the carry-over is settled ([`carry_over`]).
//!
//! Renewal: a retained certificate that is still valid but whose remaining
//! lifetime is under one third of its total validity — or that is expired
//! but validates against its own validity window — is due for renewal. A
//! due certificate is reordered through the same broker path, with the CSR
//! built from the retained private key and the configured hostnames (the
//! exact identifier set, so the CA counts it as a renewal). The broker
//! response passes the same anchored validation before `tls.crt` is
//! replaced atomically; the retained key is never rotated. A failed
//! renewal keeps an unexpired retained certificate serving (the failure is
//! logged and retried at the next check); a failed renewal of an expired
//! retained certificate stays terminal.
//!
//! Failure contract: broker responses are consumed with a bounded body
//! read, and terminal issuance failures are reduced to the broker's safe
//! bounded contract (`{"error","terminal","retry_after"}`) carried in the
//! typed [`TlsBrokerFailure`] error. Raw response bytes, HTTP detail, and
//! provider prose never enter any error, log, or file; unknown, malformed,
//! or unbounded bodies degrade to the generic safe issuance failure.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use chrono::{DateTime, TimeDelta, Utc};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, SigningKey};
use rustls_pki_types::{
    CertificateDer, ServerName, SignatureVerificationAlgorithm, TrustAnchor, UnixTime,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webpki::{EndEntityCert, KeyUsage};
use webpki_roots::TLS_SERVER_ROOTS;
use x509_parser::prelude::FromDer;

use crate::config::Config;
use crate::safe_diagnostics::{InitFailedStep, InitStepError};
use crate::safe_diagnostics::{SafeBootstrapDiagnostic, SafeDiagnosticCode};
use crate::{trustee_verify, writes};

pub mod carry_over;

pub const CERT_RELATIVE_PATH: &str = "certificates/tls.crt";
pub const KEY_RELATIVE_PATH: &str = "certificates/tls.key";

/// Signature algorithms accepted during chain validation. Covers the
/// algorithm families used by public WebPKI issuers (and therefore by the
/// broker's ACME provider).
const SUPPORTED_SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P256_SHA384,
    webpki::ring::ECDSA_P384_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
    webpki::ring::ED25519,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    // Private PKIs commonly sign with RSA-PSS — the configured-anchor
    // path must verify those issuer signatures too.
    webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];

/// Reuse clock tolerance for `notBefore`: broker-issued certificates can
/// carry an issuance timestamp slightly ahead of the workload clock. When a
/// chain is not valid yet by at most this much, path validation is retried
/// at the certificate's own `notBefore` time; expiry stays strict.
const NOT_BEFORE_TOLERANCE_SECS: u64 = 300;

/// Fixed message signed with the retained/generated TLS private key to prove
/// the certificate leaf was issued for exactly that key.
const TLS_KEY_BINDING_PROBE: &[u8] = b"enclava-init tls certificate key binding probe";

/// Maximum TLS certificate broker response body bytes ever buffered, for
/// failures and successes alike. Successful PEM chains are a few KiB and
/// the terminal-failure contract is far smaller; anything larger is
/// treated as an unbounded (malformed) body and never read into memory.
const MAX_BROKER_RESPONSE_BYTES: usize = 64 * 1024;

/// Farthest a single honored ACME `retry_after` deadline may lie in the
/// future. A broker deadline beyond this is not waited on: provisioning
/// fails terminally with the preserved diagnostic instead of parking the
/// bootstrap for an operator-invisible span. Four hours comfortably covers
/// the Let's Encrypt rate-limit windows observed in production telemetry
/// (~40-minute order spacing) while still bounding the certificate phase.
/// Overall clock-time budget for retrying the broker POST on TRANSPORT
/// errors only (cap#471): connect refused, reset, or timed out — never a
/// broker-returned failure body. Sized to ride out a cap-api rollout stop
/// (observed 1-4 minutes of producer downtime on every ops-manifests
/// merge) without killing the app's first boot.
const TLS_BROKER_TRANSPORT_RETRY_BUDGET_SECS: i64 = 300;
/// Connect timeout for the broker POST: a refused or unroutable broker
/// must fail in seconds, not eat the 180 s request timeout, so the retry
/// loop gets its attempts inside the budget.
const TLS_BROKER_CONNECT_TIMEOUT_SECS: u64 = 5;
/// Backoff between transport attempts: exponential from
/// [`TLS_BROKER_TRANSPORT_RETRY_BACKOFF_START_SECS`], doubling up to
/// [`TLS_BROKER_TRANSPORT_RETRY_BACKOFF_MAX_SECS`].
const TLS_BROKER_TRANSPORT_RETRY_BACKOFF_START_SECS: i64 = 1;
const TLS_BROKER_TRANSPORT_RETRY_BACKOFF_MAX_SECS: i64 = 15;

const ACME_RETRY_MAX_WAIT_SECS: i64 = 4 * 60 * 60;

/// Most rate-limit waits honored per provisioning call. A provider that
/// keeps answering `acme_rate_limited` cannot hold the workload in the
/// certificate phase forever.
const ACME_RETRY_MAX_ROUNDS: u32 = 12;

/// Farthest a `retry_after` deadline may lie in the future and still be
/// persisted for the no-wait runtime renewal policy. No-wait never sleeps,
/// so the honored horizon must cover the provider's longest rate-limit
/// windows — eight days covers Let's Encrypt's weekly new-order limits —
/// otherwise a long cooldown would be forgotten and the next renewal check
/// would re-order inside the same limit.
const ACME_RETRY_MAX_DEFER_SECS: i64 = 8 * 24 * 60 * 60;
/// Bounded backoff persisted when a coverage re-order fails for a
/// non-waitable reason (broker 5xx, ACME rejection, delegation CNAME
/// removed after verify): the retained certificate still serves, so
/// init keeps booting on it and the re-order is retried at most once
/// per window instead of once per pod start and per renewal tick.
const ACME_COVERAGE_REISSUE_BACKOFF_SECS: i64 = 30 * 60;

/// The stay-alive renewal tick cadence used by the bin's broker-mode
/// loop. Lives here (not in main.rs) so the coverage re-order backoff
/// horizon below can derive from the SAME definition — one constant,
/// no duplicated literal.
pub const TLS_RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// D7: the shortest remaining certificate lifetime for which the
/// coverage re-order backoff may arm — the backoff window plus one
/// renewal tick. Derived from [`TLS_RENEWAL_CHECK_INTERVAL`], so a
/// backoff marker can never still be pending when the certificate that
/// armed it has expired: the marker expires a full tick before the
/// certificate does.
fn coverage_reissue_backoff_horizon_secs() -> i64 {
    ACME_COVERAGE_REISSUE_BACKOFF_SECS + TLS_RENEWAL_CHECK_INTERVAL.as_secs() as i64
}

/// Location of the persisted rate-limit deadline relative to the
/// confidential persistent root, next to the retained key. Surviving a pod
/// restart is the whole point: a restarted init resumes the honored wait
/// instead of submitting a fresh ACME order and compounding the limit.
const ACME_RETRY_RELATIVE_PATH: &str = "certificates/acme-retry.json";

/// Bound on the persisted marker size; the marker is a three-field JSON
/// document and anything larger is treated as corrupt.
const MAX_ACME_RETRY_MARKER_BYTES: u64 = 4 * 1024;

/// Clock/sleep seam for the ACME rate-limit wait. Production uses the
/// real clock and thread sleep; tests inject a deterministic fake so the
/// wait logic is exercised without wall-clock delays.
pub(crate) struct AcmeWait {
    /// Runtime marker file the attestation proxy polls so a certificate
    /// cooldown never degrades into an `unlock_timeout` ownership error.
    /// Best-effort: observability only, never a provisioning failure.
    pub cooldown_file: PathBuf,
    pub now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    pub sleep_until: Box<dyn Fn(DateTime<Utc>) + Send + Sync>,
    /// How many rate-limit waits this call may honor. Boot provisioning
    /// uses [`ACME_RETRY_MAX_ROUNDS`]; runtime renewal uses 0 so the
    /// stay-alive loop never parks on a cooldown and readiness keeps being
    /// re-evaluated — a needed wait defers to the next check instead
    /// (the deadline is still persisted so later attempts respect it).
    pub max_wait_rounds: u32,
}

impl AcmeWait {
    fn production(cooldown_file: &Path) -> Self {
        Self {
            cooldown_file: cooldown_file.to_path_buf(),
            now: Box::new(Utc::now),
            sleep_until: Box::new(|deadline| {
                loop {
                    let remaining = deadline - Utc::now();
                    let Ok(remaining) = remaining.to_std() else {
                        return;
                    };
                    // Chunk the wait so clock adjustments settle and shutdown
                    // signals are observed reasonably promptly.
                    std::thread::sleep(remaining.min(Duration::from_secs(60)));
                }
            }),
            max_wait_rounds: ACME_RETRY_MAX_ROUNDS,
        }
    }
}

/// Persisted rate-limit deadline, bound to the exact request it was
/// issued for so stale markers never suppress a different request's
/// issuance. The fingerprint hashes the retained key and the configured
/// hostnames — not the CSR DER, whose signature is not deterministic
/// across serializations.
#[derive(Debug, Serialize, Deserialize)]
struct AcmeRetryMarker {
    version: u32,
    request_sha256: String,
    retry_after: String,
}

/// Stable fingerprint of the issuance request a persisted deadline
/// applies to: the private key PEM and the exact configured hostname list.
fn acme_request_fingerprint(key_pem: &str, hostnames: &[String]) -> String {
    let mut input = key_pem.as_bytes().to_vec();
    input.push(0);
    for hostname in hostnames {
        input.extend_from_slice(hostname.as_bytes());
        input.push(0);
    }
    hex::encode(Sha256::digest(&input))
}

fn acme_retry_marker_path(persistent_root: &Path) -> PathBuf {
    persistent_root.join(ACME_RETRY_RELATIVE_PATH)
}

/// Read the persisted cooldown deadline for this CSR, honoring the same
/// bounds as a live broker response: UTC-only RFC 3339, still in the
/// future, and no farther out than the defer horizon
/// [`ACME_RETRY_MAX_DEFER_SECS`] — marker validity is policy-independent,
/// so a deadline deferred under the no-wait runtime policy also
/// suppresses a new order when a restart takes the boot policy. Corrupt,
/// oversized, mismatched, expired, or over-horizon markers are removed
/// and ignored — a fresh order is then the correct recovery.
fn persisted_retry_deadline(
    persistent_root: &Path,
    request_sha256: &str,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let path = acme_retry_marker_path(persistent_root);
    let drop_marker = |why: &str| {
        if let Err(err) = std::fs::remove_file(&path) {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                reason = why,
                "failed to remove unusable persisted ACME retry marker"
            );
        }
        None
    };
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return drop_marker("unreadable"),
    };
    if !metadata.is_file() || metadata.len() > MAX_ACME_RETRY_MARKER_BYTES {
        return drop_marker("invalid");
    }
    let body = match std::fs::read_to_string(&path) {
        Ok(body) => body,
        Err(_) => return drop_marker("unreadable"),
    };
    let marker = match serde_json::from_str::<AcmeRetryMarker>(&body) {
        Ok(marker) => marker,
        Err(_) => return drop_marker("malformed"),
    };
    if marker.version != 1 || marker.request_sha256 != request_sha256 {
        return drop_marker("mismatched");
    }
    let deadline = SafeBootstrapDiagnostic::parse_retry_after(&marker.retry_after, now)
        .filter(|deadline| *deadline > now)
        .filter(|deadline| (*deadline - now).num_seconds() <= ACME_RETRY_MAX_DEFER_SECS);
    match deadline {
        Some(deadline) => Some(deadline),
        None => drop_marker("expired-or-out-of-bounds"),
    }
}

/// Best-effort persist of the coverage re-order backoff: the v1 marker
/// under the same request sha (D3), a warn naming the backoff and
/// retry_after, and — per D4 — a failed write is logged and never masks
/// the broker/transport failure or fails provisioning by itself.
///
/// D8: the write never SHORTENS a deadline already persisted for the same
/// request sha — a longer broker deadline persisted earlier in this call
/// (or by a previous call) stays in force; the marker written is
/// `max(existing, now + backoff)`. No existing or an expired marker means
/// `now + backoff`.
fn persist_coverage_reissue_backoff(
    persistent_root: &Path,
    request_sha256: &str,
    now: DateTime<Utc>,
    backoff: TimeDelta,
    retained_chain_pem: &str,
) {
    // D7 re-checked at write time: the call-site gate used the clock at
    // call start, but a live rate-limit wait inside this call can have
    // advanced the clock past that gate's margin. Re-read the retained
    // leaf's own expiry from disk and skip the write entirely when the
    // marker could still be pending at expiry — a skipped backoff only
    // degrades to today's per-tick cadence, never to a gated recovery.
    if let Ok((_, not_after)) = leaf_validity_secs(retained_chain_pem) {
        // deadline (now + backoff) plus one renewal tick must still be
        // inside the leaf's validity — the same form as the call-site
        // gate, evaluated at the write clock.
        let horizon = now + TimeDelta::seconds(coverage_reissue_backoff_horizon_secs());
        if horizon.timestamp() >= not_after {
            tracing::info!(
                not_after,
                "coverage re-order failed near certificate expiry; skipping the backoff write so the marker can never outlive the certificate"
            );
            return;
        }
    }
    let deadline = now + backoff;
    let deadline = persisted_retry_deadline(persistent_root, request_sha256, now)
        .map_or(deadline, |existing| existing.max(deadline));
    if let Err(error) = persist_retry_deadline(persistent_root, request_sha256, deadline) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to persist the coverage re-order backoff; the broker failure is unchanged"
        );
    } else {
        tracing::warn!(
            backoff_secs = backoff.num_seconds(),
            retry_after = %deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "coverage re-order failed; bounding re-orders with a persisted backoff"
        );
    }
}

fn persist_retry_deadline(
    persistent_root: &Path,
    request_sha256: &str,
    deadline: DateTime<Utc>,
) -> Result<()> {
    let marker = AcmeRetryMarker {
        version: 1,
        request_sha256: request_sha256.to_string(),
        retry_after: deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    let body = serde_json::to_vec(&marker).context("encoding ACME retry marker")?;
    let path = acme_retry_marker_path(persistent_root);
    writes::atomic_write(&path, &body, 0o600).context("persisting ACME retry deadline")?;
    // The rename is durable only once the parent directory entry is
    // fsynced — otherwise a crash can lose a marker the broker expects us
    // to honor.
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("ACME retry marker path has no parent"))?;
    std::fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .context("syncing ACME retry marker directory")
}

fn clear_persisted_retry_deadline(persistent_root: &Path) {
    let path = acme_retry_marker_path(persistent_root);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to clear persisted ACME retry deadline"
        ),
    }
}

/// Publish the non-terminal cooldown marker consumed by the attestation
/// proxy's init-ready watch: `{"error":"acme_rate_limited","terminal":false,
/// "retry_after":<UTC>,"retry_after_unix":<secs>}`. The proxy uses the
/// integer deadline to extend its wait instead of degrading the
/// certificate cooldown into a terminal ownership error, and surfaces the
/// RFC 3339 field on the attested status endpoint for operators.
fn write_acme_cooldown_marker(path: &Path, deadline: DateTime<Utc>) {
    let body = serde_json::json!({
        "error": "acme_rate_limited",
        "terminal": false,
        "retry_after": deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "retry_after_unix": deadline.timestamp(),
    })
    .to_string();
    if let Err(err) = writes::atomic_write(path, format!("{body}\n").as_bytes(), 0o644) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to write ACME cooldown marker"
        );
    }
}

fn clear_acme_cooldown_marker(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to clear ACME cooldown marker"
        ),
    }
}

/// A broker diagnostic is an actionable rate-limit cooldown only when it
/// is the exact typed code carrying a validated deadline that is still in
/// the future and within `max_secs` (the single-wait bound for boot, the
/// defer horizon for runtime renewal). Missing, elapsed, or over-horizon
/// deadlines stay terminal.
fn waitable_rate_limit(
    diagnostic: &SafeBootstrapDiagnostic,
    now: DateTime<Utc>,
    max_secs: i64,
) -> Option<DateTime<Utc>> {
    if diagnostic.code != SafeDiagnosticCode::AcmeRateLimited {
        return None;
    }
    diagnostic
        .retry_after
        .filter(|deadline| *deadline > now)
        .filter(|deadline| (*deadline - now).num_seconds() <= max_secs)
}

/// Typed terminal TLS broker failure carrying only the safe, bounded
/// diagnostic — never raw response text, HTTP detail, or provider prose.
///
/// The type propagates unchanged through the contextual anyhow wrappers
/// between here and the init binary's failure reporting, which recovers it
/// by typed downcast (`anyhow::Error::downcast_ref`), not string scraping.
/// Its `Display` text is itself safe: it renders only the diagnostic code
/// and the validated deadline.
#[derive(Debug, thiserror::Error)]
#[error(
    "TLS certificate broker issuance failed: code {}, retry_after {}",
    diagnostic.code.as_str(),
    diagnostic.retry_after_rfc3339().as_deref().unwrap_or("null")
)]
pub struct TlsBrokerFailure {
    pub diagnostic: SafeBootstrapDiagnostic,
}

#[derive(Debug, Serialize)]
struct CertificateRequest<'a> {
    hostnames: &'a [String],
    csr_der_base64: String,
    cc_init_data_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CertificateResponse {
    certificate_chain_pem: String,
}

/// Wire shape of the broker's bounded terminal-failure contract:
/// `{"error":"acme_rate_limited"|"acme_certificate_issuance_failed",
/// "terminal":true,"retry_after":null|RFC3339 UTC}`. Unknown fields are
/// ignored and never echoed anywhere.
#[derive(Debug, Deserialize)]
struct BrokerFailureBody {
    error: String,
    terminal: bool,
    retry_after: Option<String>,
}

/// Consume a broker failure body into the safe diagnostic.
///
/// Only the exact recognized contract is honored: a known code with
/// `terminal: true` keeps its code and its validated UTC deadline. Unknown
/// codes, malformed JSON, non-terminal bodies, and absent/malformed/
/// out-of-bounds deadlines all degrade to the generic safe terminal
/// `acme_certificate_issuance_failed` with a null deadline. The body bytes
/// are never included in any error, log, or returned value.
fn broker_failure_diagnostic(body: &[u8], now: DateTime<Utc>) -> SafeBootstrapDiagnostic {
    let Ok(parsed) = serde_json::from_slice::<BrokerFailureBody>(body) else {
        return SafeBootstrapDiagnostic::acme_failed();
    };
    if !parsed.terminal {
        return SafeBootstrapDiagnostic::acme_failed();
    }
    let Some(code) = SafeDiagnosticCode::from_broker_code(&parsed.error) else {
        return SafeBootstrapDiagnostic::acme_failed();
    };
    SafeBootstrapDiagnostic::new(
        code,
        parsed
            .retry_after
            .as_deref()
            .and_then(|value| SafeBootstrapDiagnostic::parse_retry_after(value, now)),
    )
}

/// Read at most `limit` bytes of a blocking response body. Returns `None`
/// when the body is larger than the limit or cannot be read, so unbounded
/// bodies are never buffered.
fn read_response_body_bounded(
    response: &mut reqwest::blocking::Response,
    limit: usize,
) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = response.read(&mut chunk).ok()?;
        if read == 0 {
            return Some(body);
        }
        if body.len() + read > limit {
            return None;
        }
        body.extend_from_slice(&chunk[..read]);
    }
}

/// Provision the static TLS certificate, waiting through bounded ACME
/// rate-limit cooldowns instead of failing terminally on the first
/// `acme_rate_limited` response.
///
/// `cooldown_file` is the runtime marker the attestation proxy polls
/// (e.g. `/run/enclava/init-acme-cooldown`): while a rate-limit wait is in
/// progress it carries `{"error":"acme_rate_limited","terminal":false,
/// "retry_after":...}` so the proxy's init-ready watch extends its own
/// deadline instead of degrading the wait into an ownership error, and the
/// attested status endpoint can surface the pending retry to operators.
pub fn provision_static_tls_certificate(
    cfg: &Config,
    persistent_root: &Path,
    cooldown_file: &Path,
) -> Result<()> {
    // A configured anchor bundle replaces the public store entirely: the
    // platform pins the issuers it expects (TLS_CERTIFICATE_VALIDATION.md)
    // and trust is never inferred from URLs, chain contents, or broker
    // responses. A malformed or empty bundle fails closed — no
    // public-store fallback (see `configured_trust_anchor_ders`).
    match configured_trust_anchor_ders(cfg.tls_certificate_trust_anchors_pem.as_deref())? {
        Some(ders) => provision_with_policy(
            cfg,
            persistent_root,
            &trust_anchors_from_ders(&ders)?,
            &AcmeWait::production(cooldown_file),
        ),
        None => provision_with_policy(
            cfg,
            persistent_root,
            TLS_SERVER_ROOTS,
            &AcmeWait::production(cooldown_file),
        ),
    }
}

/// Runtime variant of [`provision_static_tls_certificate`] used by the
/// stay-alive renewal tick: it never sleeps on an ACME rate-limit
/// cooldown. A still-pending persisted deadline returns an error before
/// any broker request is sent; a fresh broker rate-limit response has its
/// deadline persisted exactly like a waitable one and then returns the
/// rate-limit failure. The renewal defers to a later check so the loop's
/// readiness re-evaluation is never parked behind a cooldown.
pub fn renew_static_tls_certificate_without_waiting(
    cfg: &Config,
    persistent_root: &Path,
    cooldown_file: &Path,
) -> Result<()> {
    let mut wait = AcmeWait::production(cooldown_file);
    wait.max_wait_rounds = 0;
    // Same anchor selection as the boot path — a pinned issuer must renew.
    match configured_trust_anchor_ders(cfg.tls_certificate_trust_anchors_pem.as_deref())? {
        Some(ders) => provision_with_policy(
            cfg,
            persistent_root,
            &trust_anchors_from_ders(&ders)?,
            &wait,
        ),
        None => provision_with_policy(cfg, persistent_root, TLS_SERVER_ROOTS, &wait),
    }
}

/// Same as [`provision_static_tls_certificate`], with the trust anchor set
/// injected by the in-module tests (synthetic independently trusted
/// anchors) and a wait policy that panics if code under test tries to
/// sleep — tests exercising the retry path call
/// [`provision_with_policy`] with a fake clock instead. Production callers
/// reach this only through [`provision_static_tls_certificate`], which
/// always passes the public `webpki-roots` store; there is no
/// configuration path that alters anchors.
#[cfg(test)]
fn provision_with_trust_anchors(
    cfg: &Config,
    persistent_root: &Path,
    trust_anchors: &[TrustAnchor<'_>],
) -> Result<()> {
    provision_with_policy(
        cfg,
        persistent_root,
        trust_anchors,
        &AcmeWait {
            cooldown_file: persistent_root.join("init-acme-cooldown"),
            now: Box::new(Utc::now),
            sleep_until: Box::new(|deadline| {
                panic!("unexpected ACME rate-limit wait for {deadline}")
            }),
            max_wait_rounds: ACME_RETRY_MAX_ROUNDS,
        },
    )
}

fn provision_with_policy(
    cfg: &Config,
    persistent_root: &Path,
    trust_anchors: &[TrustAnchor<'_>],
    wait: &AcmeWait,
) -> Result<()> {
    let Some(broker_url) = cfg.tls_certificate_broker_url.as_deref() else {
        return Ok(());
    };
    if cfg.tls_certificate_hostnames.is_empty() {
        return Err(anyhow!(
            "tls-certificate-broker-url requires tls-certificate-hostnames"
        ));
    }

    let cert_path = cert_path(persistent_root);
    let key_path = key_path(persistent_root);
    if retained_path_is_regular_file(&cert_path)
        .with_context(|| format!("checking retained TLS certificate {}", cert_path.display()))
        .context(InitStepError(InitFailedStep::TlsDecodeFailed))?
    {
        // Retained state stays fail-closed: an incomplete, malformed,
        // untrusted, or mismatched certificate never reaches the broker and
        // the retained private key is never replaced. Two legitimate exits
        // re-order with the retained key: renewal (expired but otherwise
        // valid, or valid inside its last third of lifetime), and a pure
        // hostname-coverage miss — the configured set grew after the first
        // deploy (custom domain on an already-deployed app).
        if !retained_path_is_regular_file(&key_path)
            .with_context(|| format!("checking retained TLS private key {}", key_path.display()))
            .context(InitStepError(InitFailedStep::TlsDecodeFailed))?
        {
            return Err(anyhow!(
                "retained TLS certificate {} exists but private key {} is missing; \
                 refusing to order a replacement certificate or replace the private key",
                cert_path.display(),
                key_path.display()
            )
            .context(InitStepError(InitFailedStep::TlsDecodeFailed)));
        }
        let chain_pem = std::fs::read_to_string(&cert_path)
            .with_context(|| format!("reading retained TLS certificate {}", cert_path.display()))
            .context(InitStepError(InitFailedStep::TlsDecodeFailed))?;
        let key_pem = std::fs::read_to_string(&key_path)
            .with_context(|| format!("reading retained TLS private key {}", key_path.display()))
            .context(InitStepError(InitFailedStep::TlsDecodeFailed))?;
        let key_pair = KeyPair::from_pem(&key_pem)
            .with_context(|| format!("parsing retained TLS private key {}", key_path.display()))
            .context(InitStepError(InitFailedStep::TlsDecodeFailed))?;

        let RetainedPair {
            expired,
            not_after: retained_not_after,
            due,
            coverage_reissue,
        } = classify_retained_pair(
            &chain_pem,
            &key_pair,
            &cfg.tls_certificate_hostnames,
            trust_anchors,
            &*wait.now,
        )?;
        if coverage_reissue {
            tracing::info!(
                cert = %cert_path.display(),
                "retained static TLS certificate does not cover the configured hostname set; re-ordering with the retained key"
            );
        }
        if !due {
            tracing::info!(
                cert = %cert_path.display(),
                key = %key_path.display(),
                "retained static TLS certificate validated; skipping issuance"
            );
            return Ok(());
        }
        tracing::info!(
            cert = %cert_path.display(),
            expired,
            "retained static TLS certificate is due for renewal with the retained key"
        );
        match issue_via_broker(
            cfg,
            broker_url,
            persistent_root,
            &key_pair,
            trust_anchors,
            wait,
            // Only a coverage re-issue of a not-expired retained certificate
            // with MORE than the backoff plus one renewal tick of life
            // arms the failure backoff (D7): exactly the arm below whose
            // failure keeps the retained certificate and lets init
            // continue, and never a certificate whose backoff could still
            // be pending at expiry — the expired path's cadence is
            // unchanged in every case. A certificate inside its last
            // backoff-plus-tick of life keeps today's behaviour on this
            // arm: it orders on every tick and restart, nothing persisted.
            //
            // The DEFER signal is the same arm without the D7 life
            // requirement: a sub-horizon certificate still never sleeps
            // out a marker an earlier call armed (D2).
            coverage_reissue && !expired,
            (!expired
                && coverage_reissue
                && retained_not_after.is_some_and(|not_after| {
                    (wait.now)().timestamp() + coverage_reissue_backoff_horizon_secs() < not_after
                }))
            .then(|| TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS)),
        ) {
            Ok(()) => {
                tracing::info!(
                    cert = %cert_path.display(),
                    "renewed static TLS certificate persisted"
                );
                return Ok(());
            }
            Err(err) if !expired => {
                // The retained certificate still serves: keep it and retry
                // the renewal at the next boot or stay-alive check.
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "TLS certificate renewal failed; continuing with the retained certificate"
                );
                return Ok(());
            }
            Err(err) => {
                return Err(err.context(if coverage_reissue {
                    "re-ordering retained static TLS certificate for the grown hostname set"
                } else {
                    "renewing expired retained static TLS certificate"
                }));
            }
        }
    }

    let key_pair = load_or_generate_key(&key_path)?;
    issue_via_broker(
        cfg,
        broker_url,
        persistent_root,
        &key_pair,
        trust_anchors,
        wait,
        // First issuance: no coverage defer, no failure backoff.
        false,
        None,
    )
}

/// How the provisioning step proceeds with a retained certificate chain
/// and private key it does not fail closed on.
struct RetainedPair {
    /// The leaf's `notAfter` has passed and the chain validated at the
    /// start of the leaf's own window.
    expired: bool,
    /// The leaf's `notAfter` in unix seconds, when it could be parsed.
    not_after: Option<i64>,
    /// A renewal, or a re-order for the configured hostname set, is due.
    due: bool,
    /// The chain is otherwise valid but does not cover the configured
    /// hostname set.
    coverage_reissue: bool,
}

/// Classify a retained certificate chain and private key: `Ok` when the
/// provisioning step reuses the pair, renews it, or re-orders with the
/// same key; `Err` when it fails closed on it.
///
/// One decision for the provisioning step and for the carry-over of a
/// store left on the state volume ([`carry_over`]), so both keep exactly
/// the same state. `now` is the clock the caller's wait policy uses.
fn classify_retained_pair(
    chain_pem: &str,
    key_pair: &KeyPair,
    hostnames: &[String],
    trust_anchors: &[TrustAnchor<'_>],
    now: &dyn Fn() -> DateTime<Utc>,
) -> Result<RetainedPair> {
    let validity = leaf_validity_secs(chain_pem);
    let expired = validity
        .as_ref()
        .is_ok_and(|(_, not_after)| now().timestamp() > *not_after);
    // Captured before the `due` match consumes `validity`: the caller's D7
    // arm gate reads the retained leaf's own expiry.
    let not_after = validity.as_ref().ok().map(|(_, not_after)| *not_after);
    let at = if expired {
        // The certificate is expired, but renewal applies only when the
        // chain was otherwise trustworthy: re-run the full anchored
        // validation at the start of the leaf's own window. Any other
        // defect — malformed, untrusted, hostname- or key-mismatched —
        // fails here exactly like the current-time check does.
        let not_before = validity
            .as_ref()
            .map(|(not_before, _)| *not_before)
            .unwrap_or_default();
        UnixTime::since_unix_epoch(Duration::from_secs((not_before + 1).max(0) as u64))
    } else {
        UnixTime::now()
    };
    let validated = validate_certificate_chain(chain_pem, key_pair, hostnames, trust_anchors, at);
    let mut coverage_reissue = false;
    let due = match (validated, validity) {
        (Ok(()), Ok((not_before, not_after))) => {
            let now_secs = now().timestamp();
            renewal_due(now_secs, not_before, not_after)
        }
        (Ok(()), Err(_)) => {
            return Err(anyhow!(
                "validated TLS certificate leaf validity could not be re-parsed"
            ));
        }
        (Err(err), Ok(_)) => {
            // A retained chain that is otherwise trustworthy — PEM
            // shape, key binding, anchored path at the same instant —
            // but does not cover the configured hostname set is a
            // legitimate re-order with the retained key: the set can
            // legitimately change after the first deploy (a custom
            // domain verified on an already-deployed app rides the
            // next redeploy's descriptor). Re-validate with the
            // hostname check removed: only a pure coverage miss
            // re-orders; any other defect keeps the original error
            // and fails closed.
            let hostnames_parse = hostnames
                .iter()
                .all(|hostname| ServerName::try_from(hostname.as_str()).is_ok());
            let coverage_only_miss = hostnames_parse
                && validate_certificate_chain(chain_pem, key_pair, &[], trust_anchors, at).is_ok();
            if !coverage_only_miss {
                return Err(err
                    .context(InitStepError(InitFailedStep::TlsValidateFailed))
                    .context("validating retained static TLS certificate"));
            }
            coverage_reissue = true;
            true
        }
        (Err(err), Err(_)) => {
            return Err(err
                .context(InitStepError(InitFailedStep::TlsValidateFailed))
                .context("validating retained static TLS certificate"));
        }
    };
    Ok(RetainedPair {
        expired,
        not_after,
        due,
        coverage_reissue,
    })
}

/// How the provisioning step would treat `chain_pem` and `key_pem` as
/// retained state: `Ok` with its classification when it would reuse the
/// pair, renew it, or re-order with the same key; `Err` when it would fail
/// closed on it, or does not provision a certificate for this
/// configuration.
///
/// Applies the trust anchors, clock and checks of
/// [`provision_static_tls_certificate`] to bytes already in memory:
/// nothing is read or written and the broker is not contacted.
fn retained_pair_would_be_kept(
    cfg: &Config,
    chain_pem: &str,
    key_pem: &str,
) -> Result<RetainedPair> {
    if cfg.tls_certificate_broker_url.is_none() || cfg.tls_certificate_hostnames.is_empty() {
        return Err(anyhow!(
            "static TLS certificate provisioning is not configured"
        ));
    }
    let key_pair = KeyPair::from_pem(key_pem).context("parsing TLS private key")?;
    let hostnames = &cfg.tls_certificate_hostnames;
    match configured_trust_anchor_ders(cfg.tls_certificate_trust_anchors_pem.as_deref())? {
        Some(ders) => classify_retained_pair(
            chain_pem,
            &key_pair,
            hostnames,
            &trust_anchors_from_ders(&ders)?,
            &Utc::now,
        ),
        None => {
            classify_retained_pair(chain_pem, &key_pair, hostnames, TLS_SERVER_ROOTS, &Utc::now)
        }
    }
}

/// Whether the anchored path of `chain_pem` validates at this moment for
/// the trust anchors the provisioning step uses: every certificate on the
/// path is inside its validity now, without the `notBefore` tolerance of
/// [`verify_anchored_path`]. Nothing else is checked; the caller has
/// classified the pair with [`retained_pair_would_be_kept`].
fn retained_chain_is_valid_now(cfg: &Config, chain_pem: &str) -> bool {
    let Ok(blocks) = pem::parse_many(chain_pem) else {
        return false;
    };
    let certs: Vec<CertificateDer<'static>> = blocks
        .iter()
        .map(|block| CertificateDer::from(block.contents().to_vec()))
        .collect();
    let Some((leaf, intermediates)) = certs.split_first() else {
        return false;
    };
    let Ok(end_entity) = EndEntityCert::try_from(leaf) else {
        return false;
    };
    let valid_now = |trust_anchors: &[TrustAnchor<'_>]| {
        end_entity
            .verify_for_usage(
                SUPPORTED_SIG_ALGS,
                trust_anchors,
                intermediates,
                UnixTime::now(),
                KeyUsage::server_auth(),
                None,
                None,
            )
            .is_ok()
    };
    match configured_trust_anchor_ders(cfg.tls_certificate_trust_anchors_pem.as_deref()) {
        Ok(Some(ders)) => trust_anchors_from_ders(&ders).is_ok_and(|anchors| valid_now(&anchors)),
        Ok(None) => valid_now(TLS_SERVER_ROOTS),
        Err(_) => false,
    }
}

/// Whether the provisioning step would use `key_pem` when it finds it
/// without a certificate: `Ok` when it would build the first order's CSR
/// from it and could accept the answer for it; `Err` when it could not
/// parse it, could not check a certificate against it, or does not
/// provision a certificate for this configuration.
fn retained_key_would_be_reused(cfg: &Config, key_pem: &str) -> Result<()> {
    if cfg.tls_certificate_broker_url.is_none() || cfg.tls_certificate_hostnames.is_empty() {
        return Err(anyhow!(
            "static TLS certificate provisioning is not configured"
        ));
    }
    let key_pair = KeyPair::from_pem(key_pem).context("parsing TLS private key")?;
    verification_algorithm_for_key(&key_pair).map(|_| ())
}

/// Order a certificate chain from the broker for `key_pair`, honoring the
/// persisted and live ACME rate-limit cooldowns, validate the response
/// with the same anchored checks, and atomically replace the retained
/// `tls.crt`. Used for first issuance and for renewals alike; the caller
/// guarantees `key_pair` is the retained workload key on renewal.
///
/// cap#517 round 3 (R3-D2/R3-D4): the RETIRING names are best-effort.
/// Attempt 1 requests the full set (`tls_certificate_hostnames` plus
/// `tls_certificate_retiring_hostnames`, deduped — the window behavior:
/// while the delegation exists the full certificate issues and the
/// outgoing name keeps its coverage). When the broker answers with one of
/// the two droppable-name codes — `acme_delegation_missing` (the 502
/// whole-order delegation preflight refusal) or `hostname_not_attested`
/// (the 403 allowlist refusal, including the broker's claimed-elsewhere
/// filter) — AND retiring names were requested, the init makes EXACTLY
/// ONE fallback with the required-only CSR (the same retained key, never
/// replaced). A fallback that succeeds is not a failure: no failure-file
/// write, no backoff marker, one bounded info line with the COUNT of
/// dropped names (R3-A4: any other code, a second failure, or a request
/// without retiring names keeps today's discipline — terminal, or the
/// rate-limit wait). Renewal always tries the full set first, so the
/// retiring coverage self-heals if the world allows the name again.
#[allow(clippy::too_many_arguments)]
fn issue_via_broker(
    cfg: &Config,
    broker_url: &str,
    persistent_root: &Path,
    key_pair: &KeyPair,
    trust_anchors: &[TrustAnchor<'_>],
    wait: &AcmeWait,
    coverage_reissue_defer: bool,
    coverage_reissue_backoff: Option<TimeDelta>,
) -> Result<()> {
    let required = cfg.tls_certificate_hostnames.clone();
    let mut full = required.clone();
    for host in &cfg.tls_certificate_retiring_hostnames {
        if !host.is_empty() && !full.iter().any(|existing| existing == host) {
            full.push(host.clone());
        }
    }
    if full == required {
        // No retiring names requested: today's discipline, exactly.
        return issue_via_broker_once(
            cfg,
            broker_url,
            persistent_root,
            key_pair,
            trust_anchors,
            wait,
            &required,
            coverage_reissue_defer,
            coverage_reissue_backoff,
        );
    }
    match issue_via_broker_once(
        cfg,
        broker_url,
        persistent_root,
        key_pair,
        trust_anchors,
        wait,
        &full,
        coverage_reissue_defer,
        coverage_reissue_backoff,
    ) {
        Ok(()) => Ok(()),
        Err(err) => {
            let droppable_code = err
                .downcast_ref::<TlsBrokerFailure>()
                .map(|failure| failure.diagnostic.code)
                .filter(|code| {
                    matches!(
                        code,
                        SafeDiagnosticCode::AcmeDelegationMissing
                            | SafeDiagnosticCode::HostnameNotAttested
                    )
                });
            let Some(code) = droppable_code else {
                return Err(err);
            };
            // Exactly one fallback (R3-A4). The first attempt's terminal
            // path may have persisted the coverage backoff for the
            // FULL-set fingerprint; a fallback that succeeds must leave no
            // marker — a stale one would defer a later renewal of the
            // same full set — so the marker file is cleared before the
            // retry (the success path clears it again; the required-set
            // fingerprint differs, so the fallback never honors the full
            // set's deadline either way).
            clear_persisted_retry_deadline(persistent_root);
            tracing::info!(
                code = code.as_str(),
                dropped_hostnames = cfg.tls_certificate_retiring_hostnames.len(),
                "TLS certificate broker refused the retiring hostname names;                  retrying once with the required hostname set only"
            );
            issue_via_broker_once(
                cfg,
                broker_url,
                persistent_root,
                key_pair,
                trust_anchors,
                wait,
                &required,
                coverage_reissue_defer,
                coverage_reissue_backoff,
            )
        }
    }
}

// Nine parameters: the two coverage-reissue signals (D2 defer + D7 arm)
// stay explicit rather than folded into a combined call-kind type, which
// is a named follow-up. Repo precedent: see enclava-api deploy.rs.
#[allow(clippy::too_many_arguments)]
fn issue_via_broker_once(
    cfg: &Config,
    broker_url: &str,
    persistent_root: &Path,
    key_pair: &KeyPair,
    trust_anchors: &[TrustAnchor<'_>],
    wait: &AcmeWait,
    hostnames: &[String],
    // True for a coverage re-issue of a NOT-expired retained certificate:
    // the arm whose failure keeps the retained certificate and lets init
    // continue. Gates the D2 defer on a persisted deadline — independently
    // of the arm-eligibility below, so a certificate inside its last
    // backoff-plus-tick of life still DEFERS (never sleeps) on a marker an
    // earlier call armed while it had life left.
    coverage_reissue_defer: bool,
    // `Some(backoff)` marks the same arm AND enough remaining certificate
    // life (D7: more than the backoff plus one renewal tick at call
    // start, re-checked at write time against the retained leaf on disk):
    // a non-waitable or transport failure then persists `now + backoff`
    // (the v1 marker, the same request sha) so pod restarts and renewal
    // ticks inside the window defer instead of re-ordering. First
    // issuance, renewal, and the expired path pass `None` and keep
    // today's behaviour.
    coverage_reissue_backoff: Option<TimeDelta>,
) -> Result<()> {
    let cert_path = cert_path(persistent_root);
    // The retained chain (when one exists) for the write-time D7
    // re-check: the certificate this call would keep serving on failure.
    let retained_chain_pem = std::fs::read_to_string(&cert_path).unwrap_or_default();
    let csr_der = build_csr_der(hostnames, key_pair)?;
    let request_sha256 = acme_request_fingerprint(&key_pair.serialize_pem(), hostnames);

    // The persisted deadline is honored policy-independently up to the
    // defer horizon. Resuming it waits only when this call may actually
    // sleep and the remaining cooldown fits a single honored wait; every
    // other case — the no-wait runtime policy, or boot facing a cooldown
    // longer than one wait — defers instead of ordering inside the limit.
    if let Some(deadline) = persisted_retry_deadline(persistent_root, &request_sha256, (wait.now)())
    {
        tracing::info!(
            retry_after = %deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "resuming persisted ACME rate-limit cooldown"
        );
        write_acme_cooldown_marker(&wait.cooldown_file, deadline);
        let remaining = (deadline - (wait.now)()).num_seconds();
        // A coverage re-issue never sleeps out a persisted deadline — not
        // at boot, not on the renewal tick: the workload boots on the
        // retained certificate and the re-order is tried again once the
        // deadline passes. Waiting the 30-minute backoff (or any other
        // persisted deadline) out at boot would park the workload for the
        // whole window on every pod start.
        if wait.max_wait_rounds == 0
            || remaining > ACME_RETRY_MAX_WAIT_SECS
            || coverage_reissue_defer
        {
            // Defer to a later check instead of sleeping or ordering; the
            // persisted deadline stays in force.
            return Err(anyhow::Error::new(TlsBrokerFailure {
                diagnostic: SafeBootstrapDiagnostic::new(
                    SafeDiagnosticCode::AcmeRateLimited,
                    Some(deadline),
                ),
            }));
        }
        (wait.sleep_until)(deadline);
    } else {
        // A container restart inside the same pod keeps /run/enclava; a
        // cooldown marker left by a previous run whose persisted deadline
        // is gone or unusable must not keep extending the proxy's watch.
        clear_acme_cooldown_marker(&wait.cooldown_file);
    }

    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(TLS_BROKER_CONNECT_TIMEOUT_SECS))
        // Per-attempt request timeout: the client-level default stays the
        // 180 s contract; each transport attempt narrows it to the retry
        // budget's remainder so one hung send cannot eat the whole window.
        .timeout(Duration::from_secs(180))
        .build()
        .context("building TLS certificate broker client")?;
    let request = CertificateRequest {
        hostnames,
        csr_der_base64: base64::engine::general_purpose::STANDARD.encode(&csr_der),
        cc_init_data_hash: local_cc_init_data_hash(cfg)?,
    };
    let mut rate_limit_rounds = 0u32;
    let body = loop {
        // The attestation token is resolved per attempt: it can expire
        // while a cooldown is being waited out.
        let token = trustee_verify::resolve_kbs_attestation_token(
            crate::env_override("KBS_ATTESTATION_TOKEN").as_deref(),
            &cfg.kbs_attestation_token_url,
            Duration::from_secs(15),
        )
        .context("resolving KBS attestation token for TLS certificate broker")?;
        // Bounded transport-only retry (cap#471): a broker restart under
        // the POST used to be a terminal generic failure that killed the
        // app's first boot mid-rollout. Transport errors (refused, reset,
        // timeout) are retried inside one shared clock-time budget; a
        // broker-ANSWERED failure (the loop's body handling below) is
        // never retried here, and the coverage re-order arm keeps its own
        // immediate persist-and-defer so its volume bound is unchanged.
        let transport_started = (wait.now)();
        let transport_deadline =
            transport_started + TimeDelta::seconds(TLS_BROKER_TRANSPORT_RETRY_BUDGET_SECS);
        let mut transport_attempts: u32 = 0;
        let mut transport_backoff_secs = TLS_BROKER_TRANSPORT_RETRY_BACKOFF_START_SECS;
        let mut response = loop {
            let now = (wait.now)();
            let remaining_secs = (transport_deadline - now).num_seconds();
            if remaining_secs <= 0 {
                // Budget exhausted with no broker answer at all.
                let elapsed_ms = ((now - transport_started).num_milliseconds()).max(0) as u64;
                return Err(anyhow::Error::new(TlsBrokerFailure {
                    diagnostic: SafeBootstrapDiagnostic::transport_failed(
                        transport_attempts,
                        elapsed_ms,
                    ),
                }));
            }
            transport_attempts += 1;
            let attempt_timeout = Duration::from_secs(remaining_secs.clamp(1, 180) as u64);
            match client
                .post(broker_url)
                .header("Authorization", format!("Attestation {token}"))
                .json(&request)
                .timeout(attempt_timeout)
                .send()
            {
                Ok(response) => break response,
                Err(error) => {
                    tracing::warn!(
                        error_code = "tls_broker_transport_attempt_failed",
                        attempt = transport_attempts,
                        backoff_secs = transport_backoff_secs,
                        remaining_secs = remaining_secs,
                        "TLS certificate broker unreachable at the transport layer; retrying"
                    );
                    // A transport failure (timeout, refused, reset) can land
                    // AFTER the broker already created the ACME order — only
                    // the response never arrived. The coverage re-order arm
                    // persists its backoff here too, so the volume bound
                    // holds for transport failures as well, not only
                    // answered ones, and never sleeps the window out at boot.
                    if let Some(backoff) = coverage_reissue_backoff {
                        persist_coverage_reissue_backoff(
                            persistent_root,
                            &request_sha256,
                            (wait.now)(),
                            backoff,
                            &retained_chain_pem,
                        );
                        return Err(anyhow::Error::new(error)
                            .context("requesting TLS certificate from broker"));
                    }
                    let now = (wait.now)();
                    if now + TimeDelta::seconds(transport_backoff_secs) >= transport_deadline {
                        let elapsed_ms =
                            ((now - transport_started).num_milliseconds()).max(0) as u64;
                        return Err(anyhow::Error::new(TlsBrokerFailure {
                            diagnostic: SafeBootstrapDiagnostic::transport_failed(
                                transport_attempts,
                                elapsed_ms,
                            ),
                        }));
                    }
                    // Sleep the backoff through the same injectable wait
                    // the rate-limit rounds use (tests drive it with a fake
                    // clock), then back off exponentially up to the cap.
                    (wait.sleep_until)(now + TimeDelta::seconds(transport_backoff_secs));
                    transport_backoff_secs = (transport_backoff_secs * 2)
                        .min(TLS_BROKER_TRANSPORT_RETRY_BACKOFF_MAX_SECS);
                }
            }
        };
        let status = response.status();
        let body = read_response_body_bounded(&mut response, MAX_BROKER_RESPONSE_BYTES);
        if status.is_success() {
            break body;
        }
        // Broker failure: consume the bounded body as the safe contract.
        // Unknown, malformed, or unbounded bodies degrade to the generic
        // safe issuance failure; the raw body, the HTTP status, and any
        // provider detail never enter the error, the log, or the typed
        // diagnostic.
        let diagnostic = match body.as_deref() {
            Some(bytes) => broker_failure_diagnostic(bytes, (wait.now)()),
            None => SafeBootstrapDiagnostic::acme_failed(),
        };
        let now = (wait.now)();
        // Live responses keep the policy bound: boot waits only deadlines
        // inside a single honored wait; the no-wait policy persists and
        // defers out to the defer horizon. A waitable rate limit counts
        // against the wait budget — except under the no-wait policy, whose
        // runtime renewal defers on every waitable response below instead
        // of taking this terminal path.
        let retry_bound_secs = if wait.max_wait_rounds == 0 {
            ACME_RETRY_MAX_DEFER_SECS
        } else {
            ACME_RETRY_MAX_WAIT_SECS
        };
        let Some(deadline) = waitable_rate_limit(&diagnostic, now, retry_bound_secs)
            .filter(|_| wait.max_wait_rounds == 0 || rate_limit_rounds < wait.max_wait_rounds)
        else {
            clear_acme_cooldown_marker(&wait.cooldown_file);
            // A failed coverage re-issue of a not-expired retained
            // certificate persists a bounded backoff: the certificate still
            // serves, so re-order volume is capped at one broker order per
            // window instead of one per pod start and per renewal tick.
            if let Some(backoff) = coverage_reissue_backoff {
                persist_coverage_reissue_backoff(
                    persistent_root,
                    &request_sha256,
                    now,
                    backoff,
                    &retained_chain_pem,
                );
            }
            tracing::warn!(
                error = diagnostic.code.as_str(),
                terminal = true,
                retry_after = diagnostic.retry_after_rfc3339().as_deref(),
                "static TLS certificate broker issuance attempt failed"
            );
            return Err(anyhow::Error::new(TlsBrokerFailure { diagnostic }));
        };
        // Waitable cooldown: persist the deadline so a pod restart resumes
        // it instead of burning another order, publish the non-terminal
        // marker the proxy's init-ready watch honors, then wait — or, under
        // the no-wait policy, defer the retry to a later check.
        persist_retry_deadline(persistent_root, &request_sha256, deadline)
            .context("recording ACME rate-limit cooldown")?;
        write_acme_cooldown_marker(&wait.cooldown_file, deadline);
        if wait.max_wait_rounds == 0 {
            tracing::warn!(
                error = diagnostic.code.as_str(),
                terminal = true,
                retry_after = %deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "ACME rate limit honored; deferring certificate issuance retry"
            );
            return Err(anyhow::Error::new(TlsBrokerFailure { diagnostic }));
        }
        rate_limit_rounds += 1;
        tracing::warn!(
            error = diagnostic.code.as_str(),
            terminal = false,
            retry_after = %deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            round = rate_limit_rounds,
            "ACME rate limit honored; waiting before certificate issuance retry"
        );
        (wait.sleep_until)(deadline);
    };
    clear_acme_cooldown_marker(&wait.cooldown_file);
    clear_persisted_retry_deadline(persistent_root);
    // A success status still has to decode as the bounded certificate
    // response; an unbounded or malformed body is a failed issuance.
    let body: CertificateResponse = body
        .as_deref()
        .and_then(|bytes| serde_json::from_slice(bytes).ok())
        .ok_or_else(|| {
            anyhow::Error::new(TlsBrokerFailure {
                diagnostic: SafeBootstrapDiagnostic::acme_failed(),
            })
        })?;
    validate_certificate_chain(
        &body.certificate_chain_pem,
        key_pair,
        hostnames,
        trust_anchors,
        UnixTime::now(),
    )
    .context(InitStepError(InitFailedStep::TlsValidateFailed))
    .context("validating TLS certificate broker response")?;
    writes::atomic_write(&cert_path, body.certificate_chain_pem.as_bytes(), 0o644)
        .with_context(|| format!("writing {}", cert_path.display()))
        .context(InitStepError(InitFailedStep::TlsWriteFailed))?;
    Ok(())
}

pub fn cert_path(persistent_root: &Path) -> PathBuf {
    persistent_root.join(CERT_RELATIVE_PATH)
}

pub fn key_path(persistent_root: &Path) -> PathBuf {
    persistent_root.join(KEY_RELATIVE_PATH)
}

/// Classify retained TLS state fail-closed: `Ok(true)` for a regular file,
/// `Ok(false)` only for a confirmed missing path (ENOENT). Directories,
/// symlinks (including dangling ones and links to regular files), other
/// non-regular inodes, and stat errors are hard errors — none of them may
/// silently start issuance or be overwritten.
fn retained_path_is_regular_file(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err(anyhow!(
                    "{} is a symbolic link; refusing to use or replace it as retained TLS state",
                    path.display()
                ));
            }
            if !file_type.is_file() {
                return Err(anyhow!(
                    "{} is not a regular file; refusing to use or replace it as retained TLS state",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(anyhow!("reading metadata of {}: {error}", path.display())),
    }
}

/// Whether the leaf of `chain_pem` is within its validity window at `now_secs`
/// (with the same notBefore skew tolerance as chain validation).
pub fn leaf_valid_at(chain_pem: &str, now_secs: i64) -> bool {
    leaf_validity_secs(chain_pem).is_ok_and(|(not_before, not_after)| {
        now_secs.saturating_add(NOT_BEFORE_TOLERANCE_SECS as i64) >= not_before
            && now_secs <= not_after
    })
}

/// `(notBefore, notAfter)` of the leaf certificate, in unix seconds.
///
/// Reads the first PEM block only: the same value
/// `validate_certificate_chain` treats as `certs[0]`. Used to pick the
/// validation instant for an expired retained chain and to compute whether
/// the retained certificate is due for renewal.
fn leaf_validity_secs(chain_pem: &str) -> Result<(i64, i64)> {
    let block = pem::parse(chain_pem).context("parsing TLS certificate chain PEM")?;
    if block.tag() != "CERTIFICATE" {
        return Err(anyhow!(
            "unexpected PEM block {:?} at position 0 in TLS certificate chain",
            block.tag()
        ));
    }
    let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(block.contents())
        .map_err(|_| anyhow!("parsing TLS leaf certificate"))?;
    let validity = leaf.validity();
    Ok((
        validity.not_before.to_datetime().unix_timestamp(),
        validity.not_after.to_datetime().unix_timestamp(),
    ))
}

/// Whether the retained certificate is due for renewal at `now_secs`: its
/// remaining lifetime is under one third of its total validity
/// (`notAfter - notBefore`). Degenerate (zero/negative-validity) and
/// expired certificates are always due.
fn renewal_due(now_secs: i64, not_before_secs: i64, not_after_secs: i64) -> bool {
    let remaining = not_after_secs - now_secs;
    if remaining <= 0 {
        return true;
    }
    let total = not_after_secs - not_before_secs;
    total <= 0 || remaining.saturating_mul(3) < total
}

/// The configured trust-anchor bundle as parsed DERs: `None` when the
/// platform pins nothing (the public webpki-roots store applies), `Err`
/// for a present-but-empty or malformed bundle — the fail-closed contract
/// (`TLS_CERTIFICATE_VALIDATION.md`), never a silent fallback to the
/// public store. Shared by the provisioning, renewal, and served-probe
/// paths so the anchor set is one decision everywhere.
pub fn configured_trust_anchor_ders(
    pem: Option<&str>,
) -> Result<Option<Vec<CertificateDer<'static>>>> {
    let Some(raw) = pem else {
        return Ok(None);
    };
    Ok(Some(parse_anchor_ders(raw)?))
}

/// Parse a configured PEM trust-anchor bundle into DER certificates.
///
/// Fails closed: an empty bundle or any non-certificate PEM block is an
/// error — a misconfigured anchor set must never silently fall back to the
/// public root store.
fn parse_anchor_ders(anchor_pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pems = pem::parse_many(anchor_pem).context("parsing tls_certificate_trust_anchors_pem")?;
    if pems.is_empty() {
        return Err(anyhow!(
            "tls_certificate_trust_anchors_pem contains no PEM blocks"
        ));
    }
    pems.iter()
        .enumerate()
        .map(|(index, block)| {
            if block.tag() != "CERTIFICATE" {
                return Err(anyhow!(
                    "unexpected PEM block {:?} at position {index} in \
                     tls_certificate_trust_anchors_pem",
                    block.tag()
                ));
            }
            Ok(CertificateDer::from(block.contents().to_vec()))
        })
        .collect()
}

/// Build webpki trust anchors from parsed DER certificates.
fn trust_anchors_from_ders<'a>(
    ders: &'a [CertificateDer<'static>],
) -> Result<Vec<TrustAnchor<'a>>> {
    ders.iter()
        .map(|der| {
            webpki::anchor_from_trusted_cert(der)
                .map_err(|error| anyhow!("parsing trust anchor certificate: {error}"))
        })
        .collect()
}

/// Validate a PEM certificate chain against the retained private key, the
/// configured hostnames, and the given trust anchors.
///
/// Checks: PEM blocks are all certificates; the leaf is issued for exactly
/// the retained private key (signature probe verified with the leaf's public
/// key); the leaf covers every configured hostname; and the full chain is
/// anchored via webpki `verify_for_usage` for `serverAuth`, which enforces
/// per-certificate signature verification, issuer validity windows, CA basic
/// constraints and path lengths, name constraints, and serverAuth EKU.
/// Trust derives exclusively from `trust_anchors`; certificates inside the
/// chain (including any trailing self-signed root) never add trust.
fn validate_certificate_chain(
    chain_pem: &str,
    key_pair: &KeyPair,
    hostnames: &[String],
    trust_anchors: &[TrustAnchor<'_>],
    at: UnixTime,
) -> Result<()> {
    let pems = pem::parse_many(chain_pem).context("parsing TLS certificate chain PEM")?;
    if pems.is_empty() {
        return Err(anyhow!("TLS certificate chain contains no PEM blocks"));
    }
    for (index, block) in pems.iter().enumerate() {
        if block.tag() != "CERTIFICATE" {
            return Err(anyhow!(
                "unexpected PEM block {:?} at position {index} in TLS certificate chain",
                block.tag()
            ));
        }
    }
    let certs: Vec<CertificateDer<'static>> = pems
        .iter()
        .map(|block| CertificateDer::from(block.contents().to_vec()))
        .collect();
    let intermediates = &certs[1..];
    let leaf = &certs[0];

    let end_entity = EndEntityCert::try_from(leaf)
        .map_err(|error| anyhow!("parsing TLS leaf certificate: {error}"))?;

    // Leaf/key binding: a signature made with the retained private key must
    // verify under the leaf's public key.
    let signature = key_pair
        .sign(TLS_KEY_BINDING_PROBE)
        .map_err(|error| anyhow!("signing TLS key binding probe: {error}"))?;
    end_entity
        .verify_signature(
            verification_algorithm_for_key(key_pair)?,
            TLS_KEY_BINDING_PROBE,
            &signature,
        )
        .map_err(|_| {
            anyhow!("TLS certificate chain leaf does not match the retained TLS private key")
        })?;

    for hostname in hostnames {
        let server_name = ServerName::try_from(hostname.as_str())
            .with_context(|| format!("interpreting configured TLS hostname {hostname:?}"))?;
        end_entity
            .verify_is_valid_for_subject_name(&server_name)
            .with_context(|| {
                format!("TLS certificate does not cover configured hostname {hostname}")
            })?;
    }

    verify_anchored_path(&end_entity, intermediates, trust_anchors, at)
}

/// Anchored path validation with a bounded `notBefore` clock-skew retry,
/// evaluated as of `at` — the current time for live reuse and broker
/// responses, or the start of the leaf's own window when judging whether
/// an expired retained chain was otherwise trustworthy.
fn verify_anchored_path(
    end_entity: &EndEntityCert<'_>,
    intermediates: &[CertificateDer<'static>],
    trust_anchors: &[TrustAnchor<'_>],
    at: UnixTime,
) -> Result<()> {
    match end_entity.verify_for_usage(
        SUPPORTED_SIG_ALGS,
        trust_anchors,
        intermediates,
        at,
        KeyUsage::server_auth(),
        None,
        None,
    ) {
        Ok(_) => Ok(()),
        // Bounded clock-skew tolerance: if the chain becomes valid within
        // NOT_BEFORE_TOLERANCE_SECS, re-run validation at the certificate's
        // own notBefore time. Expiry remains strict at `at`.
        Err(webpki::Error::CertNotValidYet { not_before, .. })
            if at.as_secs().saturating_add(NOT_BEFORE_TOLERANCE_SECS) >= not_before.as_secs() =>
        {
            end_entity
                .verify_for_usage(
                    SUPPORTED_SIG_ALGS,
                    trust_anchors,
                    intermediates,
                    not_before,
                    KeyUsage::server_auth(),
                    None,
                    None,
                )
                .map(|_| ())
                .map_err(|_| {
                    anyhow!(
                        "TLS certificate is not valid before unix time {}",
                        not_before.as_secs()
                    )
                })
        }
        Err(webpki::Error::CertExpired { not_after, .. }) => Err(anyhow!(
            "TLS certificate chain expired at unix time {}",
            not_after.as_secs()
        )),
        Err(error) => Err(anyhow!(
            "anchored TLS certificate chain validation failed: {error}"
        )),
    }
}

/// Map the retained TLS key's signature algorithm to a webpki verification
/// algorithm for the key-binding probe. Only algorithms rcgen itself can
/// sign with are accepted; every other key family fails closed.
fn verification_algorithm_for_key(
    key_pair: &KeyPair,
) -> Result<&'static dyn SignatureVerificationAlgorithm> {
    let algorithm = key_pair.algorithm();
    if algorithm == &rcgen::PKCS_ED25519 {
        Ok(webpki::ring::ED25519)
    } else if algorithm == &rcgen::PKCS_ECDSA_P256_SHA256 {
        Ok(webpki::ring::ECDSA_P256_SHA256)
    } else if algorithm == &rcgen::PKCS_ECDSA_P384_SHA384 {
        Ok(webpki::ring::ECDSA_P384_SHA384)
    } else {
        Err(anyhow!(
            "unsupported TLS private key signature algorithm {algorithm:?}"
        ))
    }
}

fn load_or_generate_key(path: &Path) -> Result<KeyPair> {
    if retained_path_is_regular_file(path)
        .with_context(|| format!("checking TLS private key {}", path.display()))?
    {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("reading TLS private key {}", path.display()))?;
        return KeyPair::from_pem(&pem)
            .with_context(|| format!("parsing TLS private key {}", path.display()));
    }
    let key_pair = KeyPair::generate().context("generating TLS private key")?;
    writes::atomic_write(path, key_pair.serialize_pem().as_bytes(), 0o600)
        .with_context(|| format!("writing TLS private key {}", path.display()))
        .context(InitStepError(InitFailedStep::TlsWriteFailed))?;
    Ok(key_pair)
}

fn build_csr_der(hostnames: &[String], key_pair: &KeyPair) -> Result<Vec<u8>> {
    let mut params =
        CertificateParams::new(hostnames.to_vec()).context("building TLS CSR parameters")?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params
        .serialize_request(key_pair)
        .context("serializing TLS CSR")?;
    Ok(csr.der().as_ref().to_vec())
}

fn local_cc_init_data_hash(cfg: &Config) -> Result<Option<String>> {
    let Some(path) = cfg.cc_init_data_path.as_deref() else {
        return Ok(None);
    };
    let bytes = std::fs::read(path).with_context(|| format!("reading cc_init_data from {path}"))?;
    Ok(Some(hex::encode(Sha256::digest(&bytes))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use rcgen::{BasicConstraints, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer};
    use serde_json::json;
    use std::io::Write as _;
    use std::net::TcpListener;
    use tempfile::tempdir;

    pub(super) const TEST_HOSTNAMES: &[&str] = &["app.example.test", "www.example.test"];
    /// RSA-PSS fixture root (openssl-minted 2026-11; rcgen cannot sign PSS).
    const PSS_ROOT_PEM: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIDnzCCAlOgAwIBAgIUR/6yf3ZDwzFRSdequRlBxqV2V+cwQQYJKoZIhvcNAQEK\n",
        "MDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF\n",
        "AKIDAgEgMCMxITAfBgNVBAMMGEVuY2xhdmEgVGVzdCBQU1MgUm9vdCBDQTAeFw0y\n",
        "NjExMDUxNzIxMTRaFw00NjEwMzExNzIxMTRaMCMxITAfBgNVBAMMGEVuY2xhdmEg\n",
        "VGVzdCBQU1MgUm9vdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\n",
        "ALQeO16Ku5SLPWKTakkNZKglblNumk4yUp4XNa9KhK/BBdWSKRyaaacE5HN4aDbA\n",
        "/40rb0xKdrENSdb8K5TGgshmBynHUCF3v3gCa2USFZ63uz9QWt2AbsnWNH//KKx4\n",
        "tVJc3j7UPZlI8Ve4OGEOLpa5mtimFtPxTZnYp0KgVzqW/k/Uohlexud3/2YuABrK\n",
        "ce4ZWFpX128g6v6FGzt6GAOumbMv+cG2i0cIA+I/WY+ulBbvxOIYQrTAZOExNqro\n",
        "vzBCh4V2LkLUlNVCC3Af35/bv+nEshdniNTw/nYZagoZxDn1+emto2Qy/cN1TiAl\n",
        "WKFl69bdB5FdNgBs4fvc3IMCAwEAAaNjMGEwHQYDVR0OBBYEFF4sBRiUTjo9SuXn\n",
        "Nqsok6CbZEupMB8GA1UdIwQYMBaAFF4sBRiUTjo9SuXnNqsok6CbZEupMA8GA1Ud\n",
        "EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMEEGCSqGSIb3DQEBCjA0oA8wDQYJ\n",
        "YIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOC\n",
        "AQEAANl3/ntDKXnO4aDRRYKpKewlcRC5CNfquGH7PV6Q5DLE/o6Wm6UjZ8fdYwwu\n",
        "lJ0GqvZHBGRuk4cACykrwcXBdULDrz+vj/Yylr61kUt0xaU4HSl+PZxr76JZX4OK\n",
        "TvixCNqDv3Oi1QVcqCHeltHSE6mi9v4T5gNpVp3Xh/q+tE8hout7y1lIz5PDSJPc\n",
        "ozOZa5MdT0gUHFNyExNof0kvZ7aX1/p6sFOSNeVTWtSvqFksoRLwj2spxN7ZfzWG\n",
        "BSVjZtqkljHZxH9gbHmzht3iFRJJ4byb/fFmaNie5u35A0KwCgf7gbDGARbghhTT\n",
        "caoaqN7Mc9PBdzkarAIzdQHGVQ==\n",
        "-----END CERTIFICATE-----\n"
    );
    /// Fixture chain: ECDSA leaf issued under the RSA-PSS root.
    const PSS_CHAIN_PEM: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIC2jCCAY6gAwIBAgIUO1pzyQElpxKtryZRLeozvDY++oswQQYJKoZIhvcNAQEK\n",
        "MDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF\n",
        "AKIDAgEgMCMxITAfBgNVBAMMGEVuY2xhdmEgVGVzdCBQU1MgUm9vdCBDQTAeFw0y\n",
        "NjExMDUxNzIxMTRaFw00NjEwMzExNzIxMTRaMBsxGTAXBgNVBAMMEGFwcC5leGFt\n",
        "cGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS1mnN9EwJiEnkxNpR6\n",
        "5pITeFjZnVd+fBsEtSKV9qFVdzEassr4mE95Fk+edPyBJ8VpRaPwmCS+TEOrnzIv\n",
        "8YcIo3EwbzAtBgNVHREEJjAkghBhcHAuZXhhbXBsZS50ZXN0ghB3d3cuZXhhbXBs\n",
        "ZS50ZXN0MB0GA1UdDgQWBBSEXGIMv1DO4gQEDZmcgnxXc01kHzAfBgNVHSMEGDAW\n",
        "gBReLAUYlE46PUrl5zarKJOgm2RLqTBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFl\n",
        "AwQCAQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASADggEBAC0h\n",
        "nPft2HGBRf+b6CEmGdcvG+vuzSfs07RmrXglFFYJPwe26FuEElemdgCfYurTh5W7\n",
        "kwtR/Mu4yFqHNWl4PFUpy2pKtslS/vP9St9MpoT0cSkDYmxmgVqdP1ks+REH0D9Y\n",
        "th34GblFJNwsDxL/nogawg0+FPBZVrxZPTtbu8bOlJU4/nA0phGou5n+Y6mW6AkF\n",
        "0r11MOJ+tsku4s0qdnmINZoTgyH5Ngf3L6RcBKJMn1zwNvtu1zR6LnrZWKSSVCKZ\n",
        "kG0d85Skr/sj2LEcI6+EZediclmOp9tSBU5gJZMkfDbAsbGfJBnGIFoaqxt5wlbk\n",
        "+fKrpwYw60qgwqqfcHw=\n",
        "-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n",
        "MIIDnzCCAlOgAwIBAgIUR/6yf3ZDwzFRSdequRlBxqV2V+cwQQYJKoZIhvcNAQEK\n",
        "MDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF\n",
        "AKIDAgEgMCMxITAfBgNVBAMMGEVuY2xhdmEgVGVzdCBQU1MgUm9vdCBDQTAeFw0y\n",
        "NjExMDUxNzIxMTRaFw00NjEwMzExNzIxMTRaMCMxITAfBgNVBAMMGEVuY2xhdmEg\n",
        "VGVzdCBQU1MgUm9vdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\n",
        "ALQeO16Ku5SLPWKTakkNZKglblNumk4yUp4XNa9KhK/BBdWSKRyaaacE5HN4aDbA\n",
        "/40rb0xKdrENSdb8K5TGgshmBynHUCF3v3gCa2USFZ63uz9QWt2AbsnWNH//KKx4\n",
        "tVJc3j7UPZlI8Ve4OGEOLpa5mtimFtPxTZnYp0KgVzqW/k/Uohlexud3/2YuABrK\n",
        "ce4ZWFpX128g6v6FGzt6GAOumbMv+cG2i0cIA+I/WY+ulBbvxOIYQrTAZOExNqro\n",
        "vzBCh4V2LkLUlNVCC3Af35/bv+nEshdniNTw/nYZagoZxDn1+emto2Qy/cN1TiAl\n",
        "WKFl69bdB5FdNgBs4fvc3IMCAwEAAaNjMGEwHQYDVR0OBBYEFF4sBRiUTjo9SuXn\n",
        "Nqsok6CbZEupMB8GA1UdIwQYMBaAFF4sBRiUTjo9SuXnNqsok6CbZEupMA8GA1Ud\n",
        "EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMEEGCSqGSIb3DQEBCjA0oA8wDQYJ\n",
        "YIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOC\n",
        "AQEAANl3/ntDKXnO4aDRRYKpKewlcRC5CNfquGH7PV6Q5DLE/o6Wm6UjZ8fdYwwu\n",
        "lJ0GqvZHBGRuk4cACykrwcXBdULDrz+vj/Yylr61kUt0xaU4HSl+PZxr76JZX4OK\n",
        "TvixCNqDv3Oi1QVcqCHeltHSE6mi9v4T5gNpVp3Xh/q+tE8hout7y1lIz5PDSJPc\n",
        "ozOZa5MdT0gUHFNyExNof0kvZ7aX1/p6sFOSNeVTWtSvqFksoRLwj2spxN7ZfzWG\n",
        "BSVjZtqkljHZxH9gbHmzht3iFRJJ4byb/fFmaNie5u35A0KwCgf7gbDGARbghhTT\n",
        "caoaqN7Mc9PBdzkarAIzdQHGVQ==\n",
        "-----END CERTIFICATE-----\n"
    );
    /// Fixture leaf key (synthetic ECDSA, test-only).
    const PSS_LEAF_KEY_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdgkT67+tK2XAYGUo\n",
        "tcgBxqu33lMuILIkp/QsCZa+euChRANCAAS1mnN9EwJiEnkxNpR65pITeFjZnVd+\n",
        "fBsEtSKV9qFVdzEassr4mE95Fk+edPyBJ8VpRaPwmCS+TEOrnzIv8YcI\n",
        "-----END PRIVATE KEY-----\n",
    );
    /// Synthetic provider secret planted in raw/malformed broker bodies; it
    /// must never reach any error chain, log field, or written file.
    const SYNTHETIC_PROVIDER_SENTINEL: &str = "SYNTHETIC-PROVIDER-SECRET";

    pub(super) struct TestRoot {
        pub(super) params: CertificateParams,
        pub(super) key: KeyPair,
        pub(super) cert: rcgen::Certificate,
        der: CertificateDer<'static>,
    }

    impl TestRoot {
        fn anchor(&self) -> TrustAnchor<'_> {
            webpki::anchor_from_trusted_cert(&self.der)
                .expect("synthetic root parses as trust anchor")
        }
    }

    fn mint_root(name: &str) -> TestRoot {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        TestRoot {
            params,
            key,
            cert,
            der,
        }
    }

    pub(super) struct TestChain {
        pub(super) chain_pem: String,
        pub(super) leaf_key_pem: String,
    }

    pub(super) fn mint_leaf(
        issuer_params: &CertificateParams,
        issuer_key: &KeyPair,
        hostnames: &[&str],
        tweak_leaf: impl FnOnce(&mut CertificateParams),
    ) -> TestChain {
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params =
            CertificateParams::new(hostnames.iter().map(|h| h.to_string()).collect::<Vec<_>>())
                .unwrap();
        tweak_leaf(&mut leaf_params);
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(issuer_params, issuer_key))
            .unwrap();
        TestChain {
            chain_pem: leaf_cert.pem(),
            leaf_key_pem: leaf_key.serialize_pem(),
        }
    }

    pub(super) fn mint_test_chain(
        hostnames: &[&str],
        tweak_leaf: impl FnOnce(&mut CertificateParams),
    ) -> (TestRoot, TestChain) {
        let root = mint_root("Enclava Test Root CA");
        let chain = mint_leaf(&root.params, &root.key, hostnames, tweak_leaf);
        (root, chain)
    }

    pub(super) fn broker_config(dir: &Path, hostnames: &[&str]) -> Config {
        broker_config_with_endpoints(
            dir,
            hostnames,
            "http://127.0.0.1:9/",
            "http://127.0.0.1:8006/aa/token?token_type=kbs",
        )
    }

    /// Broker config whose attestation-token and broker endpoints both
    /// point at a local test server, so provisioning reaches the real HTTP
    /// response handling without any external service.
    fn broker_config_with_endpoints(
        dir: &Path,
        hostnames: &[&str],
        broker_url: &str,
        token_url: &str,
    ) -> Config {
        let cfg_path = dir.join("config.toml");
        let hostnames_list = hostnames
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(", ");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
mode = "autounlock"
tls-certificate-broker-url = "{broker_url}"
tls-certificate-hostnames = [{hostnames_list}]
kbs-attestation-token-url = "{token_url}"

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state/app-data"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#
            ),
        )
        .unwrap();
        Config::load(&cfg_path).unwrap()
    }

    /// Minimal local HTTP server: `GET .../kbs-token` serves an attestation
    /// token, every other request (the broker POST) gets the given status
    /// line and body. Handles one connection at a time until the test
    /// process drops it.
    fn spawn_local_broker(
        token_status_line: &str,
        broker_status_line: &str,
        broker_body: String,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let token_status_line = token_status_line.to_string();
        let broker_status_line = broker_status_line.to_string();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => head.push(byte[0]),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let content_length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request_body = vec![0u8; content_length];
                if content_length > 0 {
                    stream.read_exact(&mut request_body).ok();
                }
                let (status_line, body) = if head.starts_with("GET /kbs-token") {
                    (
                        token_status_line.clone(),
                        "{\"token\":\"test-token\"}".to_string(),
                    )
                } else {
                    (broker_status_line.clone(), broker_body.clone())
                };
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).ok();
                stream.flush().ok();
            }
        });
        (base, handle)
    }

    pub(super) fn write_retained_state(dir: &Path, chain_pem: &str, key_pem: &str) -> PathBuf {
        let persistent = dir.join("persistent");
        writes::atomic_write(&cert_path(&persistent), chain_pem.as_bytes(), 0o644).unwrap();
        writes::atomic_write(&key_path(&persistent), key_pem.as_bytes(), 0o600).unwrap();
        persistent
    }

    /// Full leaf -> (optional intermediate) -> root chain PEM, including the
    /// root itself, exactly like ACME providers deliver chains.
    pub(super) fn full_chain_pem(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn certificate_paths_match_caddyfile_static_tls_paths() {
        let root = Path::new("/state/tls-state/tenant-ingress");
        assert_eq!(
            cert_path(root),
            PathBuf::from("/state/tls-state/tenant-ingress/certificates/tls.crt")
        );
        assert_eq!(
            key_path(root),
            PathBuf::from("/state/tls-state/tenant-ingress/certificates/tls.key")
        );
    }

    #[test]
    fn generated_key_is_persisted_and_reused_for_csrs() {
        let dir = tempdir().unwrap();
        let key_path = key_path(dir.path());
        let hosts = vec!["app.example.test".to_string()];

        let first_key = load_or_generate_key(&key_path).unwrap();
        let first_pem = std::fs::read_to_string(&key_path).unwrap();
        let first_csr = build_csr_der(&hosts, &first_key).unwrap();
        let second_key = load_or_generate_key(&key_path).unwrap();
        let second_pem = std::fs::read_to_string(&key_path).unwrap();
        let second_csr = build_csr_der(&hosts, &second_key).unwrap();

        assert!(KeyPair::from_pem(&first_pem).is_ok());
        assert_eq!(first_pem, second_pem);
        assert!(!first_csr.is_empty());
        assert!(!second_csr.is_empty());
    }

    #[test]
    fn dual_host_window_csr_requests_every_configured_san() {
        // cap#436 follow-up (dual-host window): while a custom-domain swap
        // marker is live the enclava-init config carries platform, the
        // incoming domain AND the retiring (outgoing) domain; the CSR the
        // broker flow builds must request every configured hostname so the
        // outgoing domain's certificate keeps being provisioned through
        // the window.
        let dir = tempdir().unwrap();
        let key = load_or_generate_key(&key_path(dir.path())).unwrap();
        let hosts = vec![
            "test-app.abcd1234.enclava.dev".to_string(),
            "new.example.com".to_string(),
            "old.example.com".to_string(),
        ];
        let csr_der = build_csr_der(&hosts, &key).unwrap();
        use x509_parser::certification_request::X509CertificationRequest;
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        use x509_parser::prelude::FromDer;
        let (_, csr) =
            X509CertificationRequest::from_der(&csr_der).expect("parsing the window CSR");
        let mut requested: Vec<String> = csr
            .requested_extensions()
            .into_iter()
            .flatten()
            .filter_map(|extension| match extension {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .flat_map(|san| san.general_names.iter())
            .filter_map(|name| match name {
                GeneralName::DNSName(dns) => Some(dns.to_string()),
                _ => None,
            })
            .collect();
        requested.sort();
        assert_eq!(
            requested,
            vec![
                "new.example.com".to_string(),
                "old.example.com".to_string(),
                "test-app.abcd1234.enclava.dev".to_string(),
            ],
            "the dual-host window CSR must request all three configured SANs"
        );
    }

    // ── cap#517 round 3 (R3-D2): the retiring list is best-effort ───────

    /// Broker config carrying the SPLIT hostname lists (R3-D1): required
    /// under `tls-certificate-hostnames`, retiring under
    /// `tls-certificate-retiring-hostnames`.
    fn window_broker_config_with_endpoints(
        dir: &Path,
        required: &[&str],
        retiring: &[&str],
        broker_url: &str,
        token_url: &str,
    ) -> Config {
        let cfg_path = dir.join("config.toml");
        let quote = |names: &[&str]| {
            names
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let required_list = quote(required);
        let retiring_line = if retiring.is_empty() {
            String::new()
        } else {
            format!(
                "tls-certificate-retiring-hostnames = [{}]\n",
                quote(retiring)
            )
        };
        std::fs::write(
            &cfg_path,
            format!(
                r#"
mode = "autounlock"
tls-certificate-broker-url = "{broker_url}"
tls-certificate-hostnames = [{required_list}]
{retiring_line}kbs-attestation-token-url = "{token_url}"

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state/app-data"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#
            ),
        )
        .unwrap();
        Config::load(&cfg_path).unwrap()
    }

    /// Scripted broker that RECORDS every POST body: the responses are
    /// served in script order (status line + body); a POST beyond the
    /// script gets the generic terminal failure. The token endpoint
    /// always answers.
    /// The recorded broker POST bodies, in request order.
    type RecordedPosts = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    fn spawn_recording_scripted_broker(
        script: Vec<(String, String)>,
    ) -> (String, std::thread::JoinHandle<()>, RecordedPosts) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let script = std::sync::Arc::new(std::sync::Mutex::new(
            script
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        ));
        let posts: RecordedPosts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let posts_recorder = posts.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => head.push(byte[0]),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let content_length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request_body = vec![0u8; content_length];
                if content_length > 0 {
                    stream.read_exact(&mut request_body).ok();
                }
                if head.starts_with("GET /kbs-token") {
                    let body = "{\"token\":\"test-token\"}".to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).ok();
                    stream.flush().ok();
                    continue;
                }
                posts_recorder.lock().unwrap().push(request_body);
                let (status_line, body) = {
                    let mut script = script.lock().unwrap();
                    match script.len() {
                        0 => (
                            "502 Bad Gateway".to_string(),
                            "{\"error\":\"acme_certificate_issuance_failed\",\"terminal\":true,\"retry_after\":null}"
                                .to_string(),
                        ),
                        _ => script.pop_front().unwrap(),
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).ok();
                stream.flush().ok();
            }
        });
        (base, handle, posts)
    }

    /// The `hostnames` array of a recorded broker POST body.
    fn recorded_request_hostnames(post: &[u8]) -> Vec<String> {
        serde_json::from_slice::<serde_json::Value>(post)
            .expect("broker POST body must be JSON")
            .get("hostnames")
            .and_then(serde_json::Value::as_array)
            .expect("broker POST body must carry hostnames")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect()
    }

    fn delegation_missing_body() -> String {
        json!({
            "error": "acme_delegation_missing",
            "terminal": true,
            "retry_after": null,
        })
        .to_string()
    }

    fn hostname_not_attested_body() -> String {
        json!({
            "error": "hostname_not_attested",
            "terminal": true,
            "retry_after": null,
        })
        .to_string()
    }

    fn generic_issuance_failure_body() -> String {
        json!({
            "error": "acme_certificate_issuance_failed",
            "terminal": true,
            "retry_after": null,
        })
        .to_string()
    }

    #[test]
    fn delegation_missing_falls_back_once_to_the_required_set() {
        // R3-D2/R3-A4 (and the first-boot-after-delegation-loss shape,
        // test 8): a window-admitted config (required + retiring) whose
        // first full-set request is refused with 502
        // acme_delegation_missing retries EXACTLY ONCE with the
        // required-only CSR (the retained key, never replaced), writes
        // the reduced certificate, and leaves NO marker — a fallback that
        // succeeds is not a failure (no cooldown file, no persisted ACME
        // retry deadline).
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, chain_pem, persistent) = seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let success_body = json!({"certificate_chain_pem": chain_pem}).to_string();
        let (base, _server, posts) = spawn_recording_scripted_broker(vec![
            ("502 Bad Gateway".to_string(), delegation_missing_body()),
            ("200 OK".to_string(), success_body),
        ]);
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &["old.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(cooldown.clone(), start, events.clone());
        let key_before = std::fs::read(key_path(&persistent)).unwrap();

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        // Exactly two POSTs: the full set, then the required set.
        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2, "exactly one fallback attempt");
        assert_eq!(
            recorded_request_hostnames(&posts[0]),
            vec![
                "app.example.test".to_string(),
                "www.example.test".to_string(),
                "old.example.test".to_string(),
            ],
            "attempt 1 requests the full window set"
        );
        assert_eq!(
            recorded_request_hostnames(&posts[1]),
            vec![
                "app.example.test".to_string(),
                "www.example.test".to_string(),
            ],
            "the fallback requests the required set only"
        );
        // The reduced certificate landed and the retained key never moved.
        assert_eq!(
            std::fs::read(cert_path(&persistent)).unwrap(),
            chain_pem.into_bytes()
        );
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
        // A successful fallback leaves no marker of any kind.
        assert!(!cooldown.exists());
        assert!(!persistent.join(ACME_RETRY_RELATIVE_PATH).exists());
    }

    #[test]
    fn hostname_not_attested_falls_back_once_to_the_required_set() {
        // R3-D2/R3-A4, the F3 shape (test 4): the 403 allowlist refusal
        // (including the broker's claimed-elsewhere filter) is the second
        // droppable-name code — same single required-only fallback.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, chain_pem, persistent) = seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let success_body = json!({"certificate_chain_pem": chain_pem}).to_string();
        let (base, _server, posts) = spawn_recording_scripted_broker(vec![
            ("403 Forbidden".to_string(), hostname_not_attested_body()),
            ("200 OK".to_string(), success_body),
        ]);
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &["old.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(cooldown.clone(), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2, "exactly one fallback attempt");
        assert_eq!(
            recorded_request_hostnames(&posts[1]),
            vec![
                "app.example.test".to_string(),
                "www.example.test".to_string(),
            ],
            "the fallback requests the required set only"
        );
        assert!(cert_path(&persistent).exists());
        assert!(!cooldown.exists());
        assert!(!persistent.join(ACME_RETRY_RELATIVE_PATH).exists());
    }

    #[test]
    fn droppable_code_without_retiring_names_stays_terminal() {
        // R3-A4: with NO retiring names requested, a
        // delegation-missing refusal keeps today's terminal discipline —
        // no fallback attempt at all (dropping a name from a list the
        // TOML calls required is unsafe).
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, _chain_pem, persistent) =
            seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let (base, _server, posts) = spawn_recording_scripted_broker(vec![(
            "502 Bad Gateway".to_string(),
            delegation_missing_body(),
        )]);
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &[],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(cooldown.clone(), start, events.clone());

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 1, "no fallback without retiring names");
        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("the failure must stay the typed broker failure");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeDelegationMissing
        );
        assert!(!cert_path(&persistent).exists());
    }

    #[test]
    fn fallback_second_failure_is_terminal() {
        // R3-A4: the fallback is EXACTLY ONE attempt — a second
        // droppable-code failure is terminal with the typed code, and no
        // third request is made.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, _chain_pem, persistent) =
            seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let (base, _server, posts) = spawn_recording_scripted_broker(vec![
            ("502 Bad Gateway".to_string(), delegation_missing_body()),
            ("502 Bad Gateway".to_string(), delegation_missing_body()),
        ]);
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &["old.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(cooldown.clone(), start, events.clone());

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2, "exactly one fallback, never a third");
        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("the second failure must stay the typed broker failure");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeDelegationMissing
        );
        assert!(!cert_path(&persistent).exists());
    }

    #[test]
    fn other_failure_codes_never_fall_back() {
        // R3-A4: only the two droppable-name codes fall back; the generic
        // issuance failure with retiring names requested keeps today's
        // terminal discipline (no second POST).
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, _chain_pem, persistent) =
            seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let (base, _server, posts) = spawn_recording_scripted_broker(vec![(
            "502 Bad Gateway".to_string(),
            generic_issuance_failure_body(),
        )]);
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &["old.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(cooldown.clone(), start, events.clone());

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 1, "no fallback for a non-droppable code");
        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("the failure must stay the typed broker failure");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeCertificateIssuanceFailed
        );
    }

    #[test]
    fn retained_certificate_lacking_retiring_names_is_not_a_coverage_miss() {
        // R3-D2 (test 6): with the split, the coverage invariant checks the
        // REQUIRED list only — a retained certificate that covers the
        // required set but not the retiring list is NOT a coverage miss,
        // never forces a re-order, and provisioning succeeds with zero
        // broker contact (the broker URL is unroutable: any request would
        // fail the test).
        let dir = tempdir().unwrap();
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &["old.example.test"],
            "http://127.0.0.1:9/",
            "http://127.0.0.1:8006/aa/token?token_type=kbs",
        );

        provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap();

        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
    }

    #[test]
    fn renewal_fallback_keeps_the_workload_serving() {
        // R3-D2 (test 9, the Devin 4815301757 scenario): the retained
        // certificate covers {platform, old}; the TOML's required set is
        // {platform, new} with retiring {old}; the delegation for old is
        // gone. The coverage miss triggers the re-order; attempt 1 (the
        // full set) is refused with acme_delegation_missing; the fallback
        // issues {platform, new} — the workload keeps serving (no
        // terminal, no forced outage), and no marker is left behind.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let root = mint_root("Enclava Test Root CA");
        let retained_key = KeyPair::generate().unwrap();
        let retained_hosts = ["app.example.test", "old.example.test"];
        let retained_chain = full_chain_pem(&[
            &mint_leaf_for_key(&root.params, &root.key, &retained_key, &retained_hosts),
            &root.cert.pem(),
        ]);
        let persistent =
            write_retained_state(dir.path(), &retained_chain, &retained_key.serialize_pem());
        let anchors = [root.anchor()];
        let renewed_hosts = ["app.example.test", "www.example.test"];
        let renewed_pem = full_chain_pem(&[
            &mint_leaf_for_key(&root.params, &root.key, &retained_key, &renewed_hosts),
            &root.cert.pem(),
        ]);
        let success_body = json!({"certificate_chain_pem": renewed_pem}).to_string();
        let (base, _server, posts) = spawn_recording_scripted_broker(vec![
            ("502 Bad Gateway".to_string(), delegation_missing_body()),
            ("200 OK".to_string(), success_body),
        ]);
        let cfg = window_broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &["old.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(cooldown.clone(), start, events.clone());
        let key_before = std::fs::read(key_path(&persistent)).unwrap();

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2);
        assert_eq!(
            recorded_request_hostnames(&posts[0]),
            vec![
                "app.example.test".to_string(),
                "www.example.test".to_string(),
                "old.example.test".to_string(),
            ],
            "renewal attempt 1 always tries the full set first"
        );
        assert_eq!(
            recorded_request_hostnames(&posts[1]),
            vec![
                "app.example.test".to_string(),
                "www.example.test".to_string(),
            ],
            "the renewal fallback requests the required set only"
        );
        assert_eq!(
            std::fs::read(cert_path(&persistent)).unwrap(),
            renewed_pem.into_bytes(),
            "the reduced certificate replaced the retained one"
        );
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
        assert!(!cooldown.exists());
        assert!(!persistent.join(ACME_RETRY_RELATIVE_PATH).exists());
    }

    #[test]
    fn local_cc_init_data_hash_reads_signed_runtime_toml() {
        let dir = tempdir().unwrap();
        let cc_path = dir.path().join("cc-init-data.toml");
        std::fs::write(&cc_path, b"descriptor_core_hash = \"abc\"\n").unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
mode = "autounlock"
cc-init-data-path = "{}"

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state/app-data"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#,
                cc_path.display()
            ),
        )
        .unwrap();
        let cfg = Config::load(&cfg_path).unwrap();

        assert_eq!(
            local_cc_init_data_hash(&cfg).unwrap(),
            Some(hex::encode(Sha256::digest(
                b"descriptor_core_hash = \"abc\"\n"
            )))
        );
    }

    #[test]
    fn retained_valid_anchored_certificate_is_reused_repeatedly_without_broker_calls() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let key_before = std::fs::read(key_path(&persistent)).unwrap();

        // The broker URL points at an unroutable address: any broker contact
        // makes provisioning fail, so two clean runs prove zero broker calls.
        provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap();
        provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap();

        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
    }

    #[test]
    fn retained_valid_chain_with_intermediate_and_root_validates_anchored() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);

        let root = mint_root("Enclava Test Root CA");
        let intermediate_key = KeyPair::generate().unwrap();
        let mut intermediate_params = CertificateParams::default();
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate_cert = intermediate_params
            .signed_by(
                &intermediate_key,
                &Issuer::from_params(&root.params, &root.key),
            )
            .unwrap();
        let chain = mint_leaf(
            &intermediate_params,
            &intermediate_key,
            TEST_HOSTNAMES,
            |_| {},
        );
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &intermediate_cert.pem(), &root.cert.pem()]),
            &chain.leaf_key_pem,
        );

        provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap();
    }

    #[test]
    fn leaf_valid_at_tracks_the_validity_window() {
        let (_root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let not_before = 946_684_800; // 2000-01-01T00:00:00Z
        let not_after = 978_307_200; // 2001-01-01T00:00:00Z
        let tolerance = NOT_BEFORE_TOLERANCE_SECS as i64;
        assert!(leaf_valid_at(&chain.chain_pem, not_after));
        assert!(!leaf_valid_at(&chain.chain_pem, not_after + 1));
        assert!(leaf_valid_at(&chain.chain_pem, not_before - tolerance));
        assert!(!leaf_valid_at(&chain.chain_pem, not_before - tolerance - 1));
        assert!(!leaf_valid_at("not a certificate", not_before));
    }

    #[test]
    fn retained_expired_certificate_renews_through_broker_with_retained_key() {
        // An expired retained certificate that was otherwise valid is due:
        // the broker re-orders for the retained key (same CSR identifier
        // set), the renewed chain replaces tls.crt, and the key is never
        // touched.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let retained_key = KeyPair::from_pem(&chain.leaf_key_pem).unwrap();
        let renewed_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let renewed_chain = full_chain_pem(&[&renewed_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": renewed_chain}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            renewed_chain
        );
        assert_eq!(
            std::fs::read_to_string(key_path(&persistent)).unwrap(),
            chain.leaf_key_pem
        );
    }

    #[test]
    fn retained_expired_certificate_renewal_failure_stays_terminal() {
        // The retained certificate no longer serves, so a failed renewal is
        // the provisioning error — there is nothing to keep serving.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(None),
            )],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        assert!(error.downcast_ref::<TlsBrokerFailure>().is_some());
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        assert_eq!(
            std::fs::read_to_string(key_path(&persistent)).unwrap(),
            chain.leaf_key_pem
        );
    }

    #[test]
    fn retained_expired_certificate_renewal_200_invalid_body_fails_and_keeps_certificate() {
        // QA S4 / review F-2: a 200 response whose body does not validate —
        // here a chain that covers the configured set and anchors to the
        // test root but was minted for a DIFFERENT key than the retained
        // one — must be rejected BEFORE tls.crt is written. The retained
        // certificate is expired, so the failed renewal stays terminal, and
        // the retained file must be byte-identical afterwards (no partial
        // or garbage write).
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let key_before = std::fs::read(key_path(&persistent)).unwrap();
        // The invalid success body: a well-formed, anchored, full-coverage
        // replacement minted for the WRONG key. Only the leaf/key binding
        // check distinguishes it from a legitimate response.
        let wrong_key = KeyPair::generate().unwrap();
        let wrong_leaf = mint_leaf_for_key(&root.params, &root.key, &wrong_key, TEST_HOSTNAMES);
        let wrong_chain = full_chain_pem(&[&wrong_leaf, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": wrong_chain}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("validating TLS certificate broker response"),
            "the response must be validated before any write: {rendered}"
        );
        assert!(
            rendered.contains("leaf does not match the retained TLS private key"),
            "the wrong-key body is what fails validation: {rendered}"
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["post"],
            "the broker was called"
        );
        assert_eq!(
            std::fs::read(cert_path(&persistent)).unwrap(),
            cert_before,
            "an invalid broker response must never write tls.crt"
        );
        assert_eq!(
            std::fs::read(key_path(&persistent)).unwrap(),
            key_before,
            "the retained private key is never touched"
        );
    }

    #[test]
    fn retained_due_but_valid_certificate_renews_with_retained_key() {
        // A retained certificate inside its last third of validity is due:
        // the renewal order goes out while the old certificate still
        // serves. The window below stays valid and due for decades
        // (remaining < total/3 for the whole run of this codebase).
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(1990, 1, 1);
            params.not_after = rcgen::date_time_ymd(2043, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let retained_key = KeyPair::from_pem(&chain.leaf_key_pem).unwrap();
        let renewed_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let renewed_chain = full_chain_pem(&[&renewed_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": renewed_chain}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            renewed_chain
        );
        assert_eq!(
            std::fs::read_to_string(key_path(&persistent)).unwrap(),
            chain.leaf_key_pem
        );
    }

    #[test]
    fn renewal_failure_while_retained_certificate_is_valid_keeps_serving_it() {
        // A due but unexpired retained certificate tolerates a failed
        // renewal: provisioning reports success, the certificate stays
        // untouched, and the next check retries.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(1990, 1, 1);
            params.not_after = rcgen::date_time_ymd(2043, 1, 1);
        });
        let anchors = [root.anchor()];
        let retained_chain = full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &retained_chain, &chain.leaf_key_pem);
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(None),
            )],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            retained_chain
        );
        assert_eq!(
            std::fs::read_to_string(key_path(&persistent)).unwrap(),
            chain.leaf_key_pem
        );
    }

    #[test]
    fn retained_expired_untrusted_chain_fails_closed_without_reissue() {
        // An expired chain that never validated against the anchors is not
        // "valid except for being expired": it still fails closed and no
        // broker order is placed.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (trusted_root, _) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let (untrusted_root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [trusted_root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &untrusted_root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        // The validation failure precedes any broker contact: the unroutable
        // broker URL would surface token-resolution errors otherwise.
    }

    #[test]
    fn renewal_due_boundary_is_exactly_one_third_of_total_validity() {
        // remaining >= total/3 is not due; remaining < total/3 is.
        assert!(!renewal_due(0, 0, 90));
        assert!(!renewal_due(60, 0, 90));
        assert!(renewal_due(61, 0, 90));
        assert!(renewal_due(89, 0, 90));
        // Expired and degenerate windows are always due.
        assert!(renewal_due(90, 0, 90));
        assert!(renewal_due(100, 0, 90));
        assert!(renewal_due(0, 90, 90));
        assert!(renewal_due(0, 90, 10));
        // Not-yet-valid certificates are not due by this predicate alone
        // (retained not-yet-valid state fails closed before renewal).
        assert!(!renewal_due(0, 90, 180));
        // Non-divisible totals: due once remaining*3 < total (remaining
        // strictly below total/3).
        assert!(!renewal_due(60, 0, 91));
        assert!(renewal_due(61, 0, 91));
        assert!(renewal_due(62, 0, 91));
    }

    #[test]
    fn retained_not_yet_valid_certificate_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(3000, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed") || message.contains("not valid"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn retained_key_mismatch_fails_closed_without_key_replacement() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let unrelated_key_pem = KeyPair::generate().unwrap().serialize_pem();
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &unrelated_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let key_before = std::fs::read(key_path(&persistent)).unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("does not match the retained TLS private key"),
            "unexpected error: {message}"
        );
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
    }

    #[test]
    fn retained_hostname_mismatch_reorders_and_keeps_retained_on_broker_failure() {
        // F-D changed this contract: an otherwise-trustworthy retained
        // chain that does not cover a configured hostname is a legitimate
        // re-order with the retained key (the configured set can grow
        // after the first deploy), NOT a fail-closed abort. The broker
        // here is unroutable, so the re-order fails and provisioning keeps
        // the retained certificate (renewal-failure semantics: it still
        // serves the hostnames it covers; the next boot retries).
        let dir = tempdir().unwrap();
        let (root, chain) = mint_test_chain(&["other.example.test"], |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let key_before = std::fs::read(key_path(&persistent)).unwrap();

        // The re-order must reach the BROKER (not die at token resolution):
        // a scripted broker that answers 500 proves the POST happened and
        // the failure keeps the retained certificate.
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (base, _server) = spawn_scripted_broker(
            vec![("500 Internal Server Error".to_string(), String::new())],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            &["app.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["post"],
            "the re-order must reach the broker POST"
        );
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
    }

    #[test]
    fn retained_leaf_only_chain_missing_intermediate_fails_closed() {
        // A lone leaf whose issuer (an intermediate) is not delivered cannot
        // reach a trust anchor on its own; the old adjacency loop accepted
        // leaf-only chains without any issuer verification.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);

        let root = mint_root("Enclava Test Root CA");
        let intermediate_key = KeyPair::generate().unwrap();
        let mut intermediate_params = CertificateParams::default();
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let _intermediate_cert = intermediate_params
            .signed_by(
                &intermediate_key,
                &Issuer::from_params(&root.params, &root.key),
            )
            .unwrap();
        let chain = mint_leaf(
            &intermediate_params,
            &intermediate_key,
            TEST_HOSTNAMES,
            |_| {},
        );
        let anchors = [root.anchor()];
        // Chain delivers the leaf only, without the issuing intermediate.
        let persistent = write_retained_state(dir.path(), &chain.chain_pem, &chain.leaf_key_pem);
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
    }

    #[test]
    fn retained_self_signed_leaf_chain_fails_closed() {
        // A self-signed leaf is its own issuer; without the issuing key being
        // a configured anchor this must fail closed.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, _) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];

        let self_signed_key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(
            TEST_HOSTNAMES
                .iter()
                .map(|h| h.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let self_signed = params.self_signed(&self_signed_key).unwrap();
        let persistent = write_retained_state(
            dir.path(),
            &self_signed.pem(),
            &self_signed_key.serialize_pem(),
        );

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn retained_chain_from_untrusted_root_fails_closed() {
        // Chain is fully valid internally but rooted at a CA that is not in
        // the configured anchor set: no trust, no reuse.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (trusted_root, _) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let (untrusted_root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [trusted_root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &untrusted_root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
    }

    #[test]
    fn retained_chain_missing_its_intermediate_fails_closed() {
        // Leaf issued by an intermediate, chain carries the root but not the
        // intermediate: the gap must not be bridged by trusting the chain's
        // own last certificate.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);

        let root = mint_root("Enclava Test Root CA");
        let intermediate_key = KeyPair::generate().unwrap();
        let mut intermediate_params = CertificateParams::default();
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let _intermediate_cert = intermediate_params
            .signed_by(
                &intermediate_key,
                &Issuer::from_params(&root.params, &root.key),
            )
            .unwrap();
        let chain = mint_leaf(
            &intermediate_params,
            &intermediate_key,
            TEST_HOSTNAMES,
            |_| {},
        );
        let anchors = [root.anchor()];
        // Chain delivers leaf + root, skipping the issuing intermediate.
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn retained_expired_intermediate_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);

        let root = mint_root("Enclava Test Root CA");
        let intermediate_key = KeyPair::generate().unwrap();
        let mut intermediate_params = CertificateParams::default();
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        intermediate_params.not_after = rcgen::date_time_ymd(2000, 1, 1);
        let intermediate_cert = intermediate_params
            .signed_by(
                &intermediate_key,
                &Issuer::from_params(&root.params, &root.key),
            )
            .unwrap();
        let chain = mint_leaf(
            &intermediate_params,
            &intermediate_key,
            TEST_HOSTNAMES,
            |_| {},
        );
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &intermediate_cert.pem(), &root.cert.pem()]),
            &chain.leaf_key_pem,
        );

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("expired"), "unexpected error: {message}");
    }

    #[test]
    fn retained_wrong_eku_leaf_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn production_public_roots_reject_synthetic_and_staging_like_chains() {
        // The production entry has no anchor parameter: it always validates
        // against the public webpki-roots store. Any chain not leading to a
        // public root — including synthetic CAs and, by the same mechanism,
        // Let's Encrypt staging chains whose roots are absent from the
        // public store — is rejected by default.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (synthetic_root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let synthetic_chain = full_chain_pem(&[&chain.chain_pem, &synthetic_root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &synthetic_chain, &chain.leaf_key_pem);

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn configured_anchors_accept_rsa_pss_issuer_chains() {
        // Private PKIs commonly sign with RSA-PSS; the anchor path must
        // verify those issuer signatures (PR #354 review). Fixture minted
        // with openssl (rsassaPss issuer signature) because rcgen 0.14
        // cannot sign PSS; regenerate the fixture after 2046.
        let dir = tempdir().unwrap();
        let persistent = write_retained_state(dir.path(), PSS_CHAIN_PEM, PSS_LEAF_KEY_PEM);

        let mut cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        cfg.tls_certificate_trust_anchors_pem = Some(PSS_ROOT_PEM.to_string());
        provision_static_tls_certificate(&cfg, &persistent, &dir.path().join("init-acme-cooldown"))
            .expect("the anchor path must verify RSA-PSS issuer signatures");
    }

    #[test]
    fn configured_trust_anchors_accept_pinned_issuer_chains() {
        // The staging/private-PKI path (TLS_CERTIFICATE_VALIDATION.md): the
        // platform pins its reviewed anchors and the guest validates
        // against them instead of the public store. Same synthetic chain
        // the default path rejects above — the positive control for it.
        let dir = tempdir().unwrap();
        let (synthetic_root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let synthetic_chain = full_chain_pem(&[&chain.chain_pem, &synthetic_root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &synthetic_chain, &chain.leaf_key_pem);

        let mut cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        cfg.tls_certificate_trust_anchors_pem = Some(synthetic_root.cert.pem());
        provision_static_tls_certificate(&cfg, &persistent, &dir.path().join("init-acme-cooldown"))
            .expect("the configured anchors accept the pinned-issuer chain");
    }

    #[test]
    fn configured_trust_anchors_reject_other_issuers() {
        // The configured set replaces the public store entirely — a chain
        // from any other root is rejected exactly like an untrusted chain.
        let dir = tempdir().unwrap();
        let (chain_root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let (other_root, _) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let chain_pem = full_chain_pem(&[&chain.chain_pem, &chain_root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &chain_pem, &chain.leaf_key_pem);

        let mut cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        cfg.tls_certificate_trust_anchors_pem = Some(other_root.cert.pem());
        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("validation failed"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn malformed_configured_trust_anchors_fail_closed() {
        // A malformed bundle must fail at parsing — and must never fall
        // back to the public store, where the pinned-issuer chain would be
        // rejected and hide the misconfiguration.
        let dir = tempdir().unwrap();
        let (synthetic_root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let synthetic_chain = full_chain_pem(&[&chain.chain_pem, &synthetic_root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &synthetic_chain, &chain.leaf_key_pem);

        for garbage in [
            "not a PEM bundle",
            "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----",
        ] {
            let mut cfg = broker_config(dir.path(), TEST_HOSTNAMES);
            cfg.tls_certificate_trust_anchors_pem = Some(garbage.to_string());
            let error = provision_static_tls_certificate(
                &cfg,
                &persistent,
                &dir.path().join("init-acme-cooldown"),
            )
            .unwrap_err();
            let message = format!("{error:#}");
            assert!(
                !message.contains("validation failed"),
                "malformed anchors must fail at parsing, not fall through to chain \
                 validation: {message}"
            );
        }
    }

    #[test]
    fn explicitly_empty_configured_trust_anchors_fail_closed() {
        // A present-but-empty bundle is a configuration error (the
        // fail-closed contract), never a silent fallback to the public
        // store; absent stays on the public-store default.
        let error = configured_trust_anchor_ders(Some(" \n ")).unwrap_err();
        assert!(
            error.to_string().contains("contains no PEM blocks"),
            "present-but-empty must fail as a parse error: {error}"
        );
        assert!(configured_trust_anchor_ders(None).unwrap().is_none());
    }

    #[test]
    fn renewal_entry_point_honors_configured_trust_anchors() {
        // Regression (PR #354 review): the renewal tick passed the public
        // store unconditionally, so a pinned-issuer retained certificate
        // failed validation on every tick and could never renew.
        let dir = tempdir().unwrap();
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let chain_pem = full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &chain_pem, &chain.leaf_key_pem);

        let mut cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        cfg.tls_certificate_trust_anchors_pem = Some(root.cert.pem());
        renew_static_tls_certificate_without_waiting(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .expect("the retained pinned-issuer chain must pass the renewal entry's validation");
    }

    #[test]
    fn retained_certificate_without_private_key_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = dir.path().join("persistent");
        writes::atomic_write(
            &cert_path(&persistent),
            full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]).as_bytes(),
            0o644,
        )
        .unwrap();
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("private key") && message.contains("missing"),
            "unexpected error: {message}"
        );
        assert!(!key_path(&persistent).exists());
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
    }

    #[test]
    fn retained_malformed_certificate_chain_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, valid_chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let full = full_chain_pem(&[&valid_chain.chain_pem, &root.cert.pem()]);

        for malformed in [
            "not a pem certificate".to_string(),
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(b"junk not der")
            ),
            String::new(),
            full[..full.find("-----END CERTIFICATE-----").unwrap()].to_string(),
        ] {
            let persistent =
                write_retained_state(dir.path(), &malformed, &valid_chain.leaf_key_pem);
            assert!(
                provision_with_trust_anchors(&cfg, &persistent, &anchors).is_err(),
                "expected failure for malformed chain: {malformed}"
            );
        }
    }

    #[test]
    fn directory_at_cert_path_never_reaches_broker() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let persistent = dir.path().join("persistent");
        std::fs::create_dir_all(cert_path(&persistent)).unwrap();

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("not a regular file"),
            "unexpected error: {message}"
        );
        // No issuance side effects: the key was never generated.
        assert!(!key_path(&persistent).exists());
    }

    #[test]
    fn dangling_symlink_at_cert_path_never_reaches_broker() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let persistent = dir.path().join("persistent");
        std::fs::create_dir_all(cert_path(&persistent).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(
            persistent.join("does-not-exist.crt"),
            cert_path(&persistent),
        )
        .unwrap();

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("symbolic link"),
            "unexpected error: {message}"
        );
        assert!(!key_path(&persistent).exists());
    }

    #[test]
    fn symlink_to_regular_certificate_is_rejected() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let real = dir.path().join("real.crt");
        std::fs::write(&real, full_chain_pem(&[&chain.chain_pem, &root.cert.pem()])).unwrap();
        let persistent = dir.path().join("persistent");
        std::fs::create_dir_all(cert_path(&persistent).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, cert_path(&persistent)).unwrap();

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("symbolic link"),
            "unexpected error: {message}"
        );
        assert!(!key_path(&persistent).exists());
    }

    #[test]
    fn directory_at_key_path_with_retained_certificate_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        std::fs::remove_file(key_path(&persistent)).unwrap();
        std::fs::create_dir_all(key_path(&persistent)).unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("not a regular file"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn dangling_symlink_at_key_path_with_retained_certificate_fails_closed() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        std::fs::remove_file(key_path(&persistent)).unwrap();
        std::os::unix::fs::symlink(persistent.join("does-not-exist.key"), key_path(&persistent))
            .unwrap();

        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("symbolic link"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn missing_cert_with_retained_key_retries_issuance_with_same_key() {
        // Interrupted-initial-issuance semantics: only a genuinely missing
        // certificate (ENOENT) starts issuance, and the retained key is
        // reused for the new CSR. No KBS runs locally and the broker URL is
        // unroutable, so the issuance attempt surfaces at the attestation
        // token step — after the CSR was built from the retained key — and
        // the key file is provably unchanged.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let key_pem = KeyPair::generate().unwrap().serialize_pem();
        let persistent = dir.path().join("persistent");
        writes::atomic_write(&key_path(&persistent), key_pem.as_bytes(), 0o600).unwrap();

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("KBS attestation token"),
            "unexpected error: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(key_path(&persistent)).unwrap(),
            key_pem
        );
        assert!(!cert_path(&persistent).exists());
    }

    #[test]
    fn symlink_at_key_path_blocks_issuance_before_broker_contact() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let persistent = dir.path().join("persistent");
        std::fs::create_dir_all(key_path(&persistent).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(persistent.join("does-not-exist.key"), key_path(&persistent))
            .unwrap();

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("symbolic link"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn broker_failure_contract_keeps_rate_limit_code_and_validated_deadline() {
        let now = chrono::SubsecRound::trunc_subsecs(Utc::now(), 0);
        let deadline = now + TimeDelta::hours(3);
        let body = json!({
            "error": "acme_rate_limited",
            "terminal": true,
            "retry_after": deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })
        .to_string();

        let diagnostic = broker_failure_diagnostic(body.as_bytes(), now);

        assert_eq!(diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(diagnostic.retry_after, Some(deadline));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&diagnostic.render_json()).unwrap(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "failed_stage": null,
                "failed_step": serde_json::Value::Null,
                "transport_attempts": serde_json::Value::Null,
                "transport_elapsed_ms": serde_json::Value::Null,
                "broker_refusal_code": serde_json::Value::Null,
            })
        );
    }

    #[test]
    fn elapsed_broker_deadline_keeps_terminal_rate_limit_failure() {
        // Contract coordination: an elapsed (past) bounded deadline does not
        // erase the terminal failure — the code and timestamp are preserved
        // and rendered, and no automatic certificate retry happens here.
        let now = chrono::SubsecRound::trunc_subsecs(Utc::now(), 0);
        let elapsed = now - TimeDelta::hours(2);
        let body = json!({
            "error": "acme_rate_limited",
            "terminal": true,
            "retry_after": elapsed.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })
        .to_string();

        let diagnostic = broker_failure_diagnostic(body.as_bytes(), now);

        assert_eq!(diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(diagnostic.retry_after, Some(elapsed));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&diagnostic.render_json()).unwrap(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": elapsed.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "failed_stage": null,
                "failed_step": serde_json::Value::Null,
                "transport_attempts": serde_json::Value::Null,
                "transport_elapsed_ms": serde_json::Value::Null,
                "broker_refusal_code": serde_json::Value::Null,
            })
        );
    }

    #[test]
    fn broker_failure_contract_generic_code_has_null_deadline() {
        let now = Utc::now();
        for body in [
            json!({
                "error": "acme_certificate_issuance_failed",
                "terminal": true,
                "retry_after": null,
            })
            .to_string(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": null,
            })
            .to_string(),
        ] {
            let diagnostic = broker_failure_diagnostic(body.as_bytes(), now);
            assert_eq!(diagnostic.retry_after, None);
        }
    }

    #[test]
    fn unknown_malformed_and_secret_bearing_broker_bodies_fail_safe() {
        let now = Utc::now();
        let valid_deadline =
            (now + TimeDelta::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        // Bodies that must degrade to the generic safe terminal failure.
        for body in [
            // Raw provider prose instead of the contract.
            format!("provider said {SYNTHETIC_PROVIDER_SENTINEL}: quota exhausted"),
            // Unknown error code carrying provider detail.
            json!({
                "error": "brand_new_provider_code",
                "terminal": true,
                "detail": SYNTHETIC_PROVIDER_SENTINEL,
            })
            .to_string(),
            // Recognized code but non-terminal contract.
            json!({
                "error": "acme_rate_limited",
                "terminal": false,
                "retry_after": valid_deadline,
            })
            .to_string(),
            // Missing terminal field.
            json!({
                "error": "acme_rate_limited",
                "retry_after": valid_deadline,
            })
            .to_string(),
            // Wrong-typed fields.
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": 42,
            })
            .to_string(),
            // Not JSON at all / empty.
            String::new(),
            "<<html>502</html>".to_string(),
        ] {
            let diagnostic = broker_failure_diagnostic(body.as_bytes(), now);
            assert_eq!(
                diagnostic.code,
                SafeDiagnosticCode::AcmeCertificateIssuanceFailed,
                "unknown/malformed body must degrade to the safe terminal issuance failure: {body}"
            );
            assert_eq!(diagnostic.retry_after, None, "no deadline from: {body}");
            let rendered = diagnostic.render_json();
            assert!(
                !rendered.contains(SYNTHETIC_PROVIDER_SENTINEL),
                "rendered diagnostic leaked provider text: {rendered}"
            );
        }

        // Recognized codes with an absent, malformed, non-UTC, or
        // out-of-bounds deadline keep their code and lose the deadline.
        for body in [
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": SYNTHETIC_PROVIDER_SENTINEL,
            })
            .to_string(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": "2026-09-10T09:30:00+02:00",
            })
            .to_string(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": "9999-12-31T23:59:59Z",
            })
            .to_string(),
            json!({
                "error": "acme_certificate_issuance_failed",
                "terminal": true,
                "retry_after": "not-a-date",
            })
            .to_string(),
        ] {
            let diagnostic = broker_failure_diagnostic(body.as_bytes(), now);
            assert_eq!(
                diagnostic.retry_after, None,
                "unusable deadline must be absent: {body}"
            );
            let rendered = diagnostic.render_json();
            assert!(
                !rendered.contains(SYNTHETIC_PROVIDER_SENTINEL),
                "rendered diagnostic leaked provider text: {rendered}"
            );
        }
    }

    #[test]
    fn broker_terminal_failure_reaches_provisioning_error_as_typed_diagnostic() {
        let dir = tempdir().unwrap();
        // Beyond the honored single-wait bound: the diagnostic is preserved
        // but the production wait policy must not actually sleep here.
        let deadline = Utc::now() + TimeDelta::seconds(ACME_RETRY_MAX_WAIT_SECS + 3600);
        let deadline_rfc3339 = deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let body = json!({
            "error": "acme_rate_limited",
            "terminal": true,
            "retry_after": deadline_rfc3339,
            // Unknown contract fields must never surface anywhere.
            "detail": SYNTHETIC_PROVIDER_SENTINEL,
        })
        .to_string();
        let (base, _server) = spawn_local_broker("200 OK", "502 Bad Gateway", body);
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();

        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("terminal broker failure must be the typed error");
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(
            failure
                .diagnostic
                .retry_after
                .map(|deadline| deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            Some(deadline_rfc3339)
        );
        // Even the full anyhow chain (what failure reporting used to print)
        // carries no provider detail.
        let chain = format!("{error:#}");
        assert!(!chain.contains(SYNTHETIC_PROVIDER_SENTINEL));
        assert!(!cert_path(&persistent).exists());
    }

    #[test]
    fn broker_raw_failure_text_never_reaches_error_or_files() {
        let dir = tempdir().unwrap();
        let body = format!("upstream ACME problem: {SYNTHETIC_PROVIDER_SENTINEL}");
        let (base, _server) = spawn_local_broker("200 OK", "502 Bad Gateway", body);
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();

        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("terminal broker failure must be the typed error");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeCertificateIssuanceFailed
        );
        assert_eq!(failure.diagnostic.retry_after, None);
        let chain = format!("{error:#}");
        assert!(!chain.contains(SYNTHETIC_PROVIDER_SENTINEL));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&failure.diagnostic.render_json()).unwrap(),
            json!({
                "error": "acme_certificate_issuance_failed",
                "terminal": true,
                "retry_after": null,
                "failed_stage": null,
                "failed_step": serde_json::Value::Null,
                "transport_attempts": serde_json::Value::Null,
                "transport_elapsed_ms": serde_json::Value::Null,
                "broker_refusal_code": serde_json::Value::Null,
            })
        );
    }

    #[test]
    fn broker_success_status_with_malformed_body_is_safe_terminal_failure() {
        let dir = tempdir().unwrap();
        let body = format!("not json {SYNTHETIC_PROVIDER_SENTINEL}");
        let (base, _server) = spawn_local_broker("200 OK", "200 OK", body);
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();

        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("malformed success body must be a typed broker failure");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeCertificateIssuanceFailed
        );
        assert_eq!(failure.diagnostic.retry_after, None);
        assert!(!format!("{error:#}").contains(SYNTHETIC_PROVIDER_SENTINEL));
        assert!(!cert_path(&persistent).exists());
    }

    #[test]
    fn oversized_broker_body_is_rejected_before_buffering_or_surfacing() {
        let dir = tempdir().unwrap();
        let mut body = format!("{{\"error\":\"{SYNTHETIC_PROVIDER_SENTINEL}\"");
        body.push_str(&"x".repeat(MAX_BROKER_RESPONSE_BYTES));
        let (base, _server) = spawn_local_broker("200 OK", "502 Bad Gateway", body);
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");

        let error = provision_static_tls_certificate(
            &cfg,
            &persistent,
            &dir.path().join("init-acme-cooldown"),
        )
        .unwrap_err();

        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("unbounded body must be a typed broker failure");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeCertificateIssuanceFailed
        );
        assert_eq!(failure.diagnostic.retry_after, None);
        assert!(!format!("{error:#}").contains(SYNTHETIC_PROVIDER_SENTINEL));
    }

    /// Scripted variant of [`spawn_local_broker`]: `GET /kbs-token` always
    /// serves a token; every other request (broker POST) pops the next
    /// `(status_line, body)` response, repeating the last one when the
    /// script is exhausted. `events` records `"post"` for each broker POST
    /// so tests can assert ordering against waits.
    pub(super) fn spawn_scripted_broker(
        broker_script: Vec<(String, String)>,
        events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let (base, handle, _bodies) =
            spawn_scripted_broker_with_body_capture(broker_script, events, None);
        (base, handle)
    }

    /// One step of a transport-scripted broker: either answer the POST with
    /// a scripted HTTP response, or accept the request and close the
    /// connection WITHOUT answering — a transport-layer failure the client
    /// sees as a connection error, exactly the cap#471 failure mode.
    enum TransportStep {
        Drop,
        Respond(String, String),
    }

    /// Scripted broker for the cap#471 transport-retry tests: every POST
    /// either gets its scripted response or is dropped at the transport
    /// layer; the token GET is always answered. Records `post` events so
    /// tests can assert the exact attempt count, and counts drops.
    fn spawn_transport_scripted_broker(
        script: Vec<TransportStep>,
        events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> (
        String,
        std::thread::JoinHandle<()>,
        std::sync::Arc<std::sync::Mutex<usize>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let script = std::sync::Arc::new(std::sync::Mutex::new(
            script
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        ));
        let drops = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let drops_counter = drops.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => head.push(byte[0]),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let content_length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request_body = vec![0u8; content_length];
                if content_length > 0 {
                    stream.read_exact(&mut request_body).ok();
                }
                if head.starts_with("GET /kbs-token") {
                    let body = "{\"token\":\"test-token\"}".to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).ok();
                    stream.flush().ok();
                    continue;
                }
                events.lock().unwrap().push("post".to_string());
                let step = {
                    let mut script = script.lock().unwrap();
                    match script.len() {
                        0 => TransportStep::Respond(
                            "503 Service Unavailable".to_string(),
                            "{\"error\":\"acme_certificate_issuance_failed\",\"terminal\":true,\"retry_after\":null}".to_string(),
                        ),
                        _ => script.pop_front().unwrap(),
                    }
                };
                match step {
                    TransportStep::Drop => {
                        *drops_counter.lock().unwrap() += 1;
                        // No response bytes: the client sees a transport error.
                        drop(stream);
                    }
                    TransportStep::Respond(status_line, body) => {
                        let response = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        stream.write_all(response.as_bytes()).ok();
                        stream.flush().ok();
                    }
                }
            }
        });
        (base, handle, drops)
    }

    /// Scripted broker that ALSO captures every POSTed request body, so a
    /// test can decode the re-order request (`csr_der_base64`) the way the
    /// real broker sees it.
    #[allow(clippy::type_complexity)]
    fn spawn_scripted_broker_with_body_capture(
        broker_script: Vec<(String, String)>,
        events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        bodies: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    ) -> (
        String,
        std::thread::JoinHandle<()>,
        Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let script = std::sync::Arc::new(std::sync::Mutex::new(
            broker_script
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        ));
        let captured_bodies = bodies.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => head.push(byte[0]),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let content_length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request_body = vec![0u8; content_length];
                if content_length > 0 {
                    stream.read_exact(&mut request_body).ok();
                }
                let (status_line, body) = if head.starts_with("GET /kbs-token") {
                    (
                        "200 OK".to_string(),
                        "{\"token\":\"test-token\"}".to_string(),
                    )
                } else {
                    events.lock().unwrap().push("post".to_string());
                    if let Some(bodies) = &captured_bodies {
                        bodies
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&request_body).into_owned());
                    }
                    let mut script = script.lock().unwrap();
                    match script.len() {
                        0 => panic!("broker script exhausted"),
                        1 => script.front().unwrap().clone(),
                        _ => script.pop_front().unwrap(),
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).ok();
                stream.flush().ok();
            }
        });
        (base, handle, bodies)
    }

    /// Mint a leaf for an explicitly supplied key — needed when the broker
    /// success response must validate against the retained workload key.
    fn mint_leaf_for_key(
        issuer_params: &CertificateParams,
        issuer_key: &KeyPair,
        leaf_key: &KeyPair,
        hostnames: &[&str],
    ) -> String {
        let leaf_params =
            CertificateParams::new(hostnames.iter().map(|h| h.to_string()).collect::<Vec<_>>())
                .unwrap();
        leaf_params
            .signed_by(leaf_key, &Issuer::from_params(issuer_params, issuer_key))
            .unwrap()
            .pem()
    }

    /// Deterministic ACME wait: a fake clock that `sleep_until` advances
    /// to the deadline, recording each requested wake time and an event.
    struct FakeClock {
        now: std::sync::Mutex<DateTime<Utc>>,
        sleeps: std::sync::Mutex<Vec<DateTime<Utc>>>,
    }

    fn fake_wait(
        cooldown_file: PathBuf,
        start: DateTime<Utc>,
        events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> (AcmeWait, std::sync::Arc<FakeClock>) {
        let clock = std::sync::Arc::new(FakeClock {
            now: std::sync::Mutex::new(start),
            sleeps: std::sync::Mutex::new(Vec::new()),
        });
        let now_clock = clock.clone();
        let sleep_clock = clock.clone();
        (
            AcmeWait {
                cooldown_file,
                now: Box::new(move || *now_clock.now.lock().unwrap()),
                sleep_until: Box::new(move |deadline| {
                    events.lock().unwrap().push("sleep".to_string());
                    sleep_clock.sleeps.lock().unwrap().push(deadline);
                    *sleep_clock.now.lock().unwrap() = deadline;
                }),
                max_wait_rounds: ACME_RETRY_MAX_ROUNDS,
            },
            clock,
        )
    }

    fn rate_limited_body(retry_after: Option<DateTime<Utc>>) -> String {
        json!({
            "error": "acme_rate_limited",
            "terminal": true,
            "retry_after": retry_after
                .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        })
        .to_string()
    }

    /// Workload key + a valid anchored chain minted for it, with only the
    /// key retained on the persistent root (interrupted-first-issuance
    /// state): issuance must POST and then succeed with the chain.
    fn seed_retained_key_and_chain(dir: &Path, hostnames: &[&str]) -> (TestRoot, String, PathBuf) {
        let root = mint_root("Enclava Test Root CA");
        let leaf_key = KeyPair::generate().unwrap();
        let chain_pem = mint_leaf_for_key(&root.params, &root.key, &leaf_key, hostnames);
        let persistent = dir.join("persistent");
        writes::atomic_write(
            &key_path(&persistent),
            leaf_key.serialize_pem().as_bytes(),
            0o600,
        )
        .unwrap();
        let full_chain = full_chain_pem(&[&chain_pem, &root.cert.pem()]);
        (root, full_chain, persistent)
    }

    #[test]
    fn transport_retry_rides_out_a_broker_restart_then_succeeds() {
        // cap#471 (a): two transport failures (connection dropped with no
        // response) inside the bounded window, then the broker answers —
        // the issuance succeeds and no terminal error is raised.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, chain_pem, persistent) = seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let success_body = json!({"certificate_chain_pem": chain_pem}).to_string();
        let (base, _server, drops) = spawn_transport_scripted_broker(
            vec![
                TransportStep::Drop,
                TransportStep::Drop,
                TransportStep::Respond("200 OK".to_string(), success_body),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, clock) = fake_wait(cooldown.clone(), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        // Three broker POSTs (two dropped, one answered) with exactly the
        // two transport backoffs between them.
        assert_eq!(*drops.lock().unwrap(), 2);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["post", "sleep", "post", "sleep", "post"]
        );
        assert_eq!(clock.sleeps.lock().unwrap().len(), 2);
        // The certificate landed and the cooldown marker never appeared.
        assert!(cert_path(&persistent).exists());
        assert!(!cooldown.exists());
    }

    #[test]
    fn transport_retry_exhaustion_is_typed_never_generic() {
        // cap#471 (b): the broker stays unreachable past the whole bounded
        // window — the failure is `tls_broker_transport_failed` with the
        // attempt count and elapsed time, never the generic
        // `enclava_init_failed`.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, _chain_pem, persistent) =
            seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let drops: Vec<TransportStep> = (0..40).map(|_| TransportStep::Drop).collect();
        let (base, _server, drop_count) = spawn_transport_scripted_broker(drops, events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events);

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error
            .downcast_ref::<TlsBrokerFailure>()
            .expect("the exhaustion must be the typed broker failure");
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::TlsBrokerTransportFailed
        );
        assert_ne!(
            failure.diagnostic.code,
            SafeDiagnosticCode::EnclavaInitFailed
        );
        // The recorded attempt count matches the dropped POSTs exactly.
        assert_eq!(
            failure.diagnostic.transport_attempts(),
            Some(*drop_count.lock().unwrap() as u32)
        );
        // The elapsed clock time is inside the bounded window (the last
        // backoff would have carried the clock past the deadline, so the
        // failure is raised just short of it).
        let elapsed = failure
            .diagnostic
            .transport_elapsed_ms()
            .expect("elapsed recorded");
        assert!(
            (280_000..300_000).contains(&elapsed),
            "elapsed {elapsed} must sit inside the bounded window"
        );
        // Every sleep advanced the fake clock; the total stayed under the
        // budget by construction.
        let sleeps = clock.sleeps.lock().unwrap().clone();
        assert!(
            sleeps
                .iter()
                .all(|wake| *wake < start + TimeDelta::seconds(300))
        );
    }

    #[test]
    fn broker_answered_failure_is_never_transport_retried() {
        // cap#471 (c): a broker-RETURNED failure body (an `acme_*` code) is
        // terminal on the first answer — zero transport retries, the
        // mapping is the unchanged acme code.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, _chain_pem, persistent) =
            seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let body = json!({
            "error": "acme_certificate_issuance_failed",
            "terminal": true,
            "retry_after": null,
        })
        .to_string();
        let (base, _server, drops) = spawn_transport_scripted_broker(
            vec![TransportStep::Respond(
                "503 Service Unavailable".to_string(),
                body,
            )],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, _clock) = fake_wait(
            cooldown,
            DateTime::from_timestamp(1789000000, 0).unwrap(),
            events.clone(),
        );

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(
            failure.diagnostic.code,
            SafeDiagnosticCode::AcmeCertificateIssuanceFailed
        );
        // Exactly one POST, no drops, no sleeps: the answered-body path
        // never entered the transport retry arm.
        assert_eq!(
            *events.lock().unwrap(),
            vec!["post"],
            "an answered failure body must not be retried"
        );
        assert_eq!(*drops.lock().unwrap(), 0);
        assert_eq!(failure.diagnostic.transport_attempts(), None);
        assert_eq!(failure.diagnostic.transport_elapsed_ms(), None);
    }

    #[test]
    fn transport_failure_shape_carries_only_allowlisted_fields() {
        // cap#471 (e): the safe diagnostic for the new code renders the
        // exact allowlisted key set with two small integers — no URL, host,
        // or provider bytes can appear, because none exist on the type.
        let diagnostic = SafeBootstrapDiagnostic::transport_failed(23, 285_000);
        let rendered = diagnostic.render_json();
        let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(
            value,
            json!({
                "error": "tls_broker_transport_failed",
                "terminal": true,
                "retry_after": null,
                "failed_stage": null,
                "failed_step": null,
                "transport_attempts": serde_json::Value::Null,
                "transport_elapsed_ms": serde_json::Value::Null,
                "broker_refusal_code": serde_json::Value::Null,
                "transport_attempts": 23,
                "transport_elapsed_ms": 285_000,
            })
        );
        // The broker-body parser never recognizes the new code: it is
        // init-local, never produced from a broker answer.
        assert_eq!(
            SafeDiagnosticCode::from_broker_code("tls_broker_transport_failed"),
            None
        );
    }

    #[test]
    fn rate_limited_cooldown_waits_then_retries_to_success() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(30);
        let (root, chain_pem, persistent) = seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        let success_body = json!({"certificate_chain_pem": chain_pem}).to_string();
        let (base, _server) = spawn_scripted_broker(
            vec![
                (
                    "503 Service Unavailable".to_string(),
                    rate_limited_body(Some(deadline)),
                ),
                ("200 OK".to_string(), success_body),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (wait, clock) = fake_wait(cooldown.clone(), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*clock.sleeps.lock().unwrap(), vec![deadline]);
        assert_eq!(*events.lock().unwrap(), vec!["post", "sleep", "post"]);
        // The certificate landed and both markers were cleared.
        assert!(cert_path(&persistent).exists());
        assert!(!acme_retry_marker_path(&persistent).exists());
        assert!(!cooldown.exists());
    }

    #[test]
    fn rate_limited_without_deadline_stays_terminal_without_waiting() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(None),
            )],
            events,
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");
        // The cfg(test) seam panics on any attempted wait — a regression
        // that turns this into a cooldown fails loudly.
        let root = mint_root("R");
        let error = provision_with_trust_anchors(&cfg, &persistent, &[root.anchor()]).unwrap_err();
        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(failure.diagnostic.retry_after, None);
    }

    #[test]
    fn rate_limited_beyond_wait_bound_stays_terminal() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        // One second past the single-wait bound.
        let deadline = start + TimeDelta::seconds(ACME_RETRY_MAX_WAIT_SECS + 1);
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(Some(deadline)),
            )],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        let root = mint_root("R");
        let anchors = [root.anchor()];

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(failure.diagnostic.retry_after, Some(deadline));
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
    }

    /// Broker that answers every POST with `acme_rate_limited` carrying a
    /// deadline `period_secs` ahead of the injected clock — used to prove
    /// the retry-rounds bound against a provider that never stops
    /// rate-limiting.
    fn spawn_rate_limited_broker(
        now: std::sync::Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
        period_secs: i64,
        events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => head.push(byte[0]),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let content_length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request_body = vec![0u8; content_length];
                if content_length > 0 {
                    stream.read_exact(&mut request_body).ok();
                }
                let (status_line, body) = if head.starts_with("GET /kbs-token") {
                    (
                        "200 OK".to_string(),
                        "{\"token\":\"test-token\"}".to_string(),
                    )
                } else {
                    events.lock().unwrap().push("post".to_string());
                    let deadline = now() + TimeDelta::seconds(period_secs);
                    (
                        "503 Service Unavailable".to_string(),
                        rate_limited_body(Some(deadline)),
                    )
                };
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).ok();
                stream.flush().ok();
            }
        });
        (base, handle)
    }

    #[test]
    fn rate_limited_rounds_are_bounded_then_terminal() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let persistent = dir.path().join("persistent");
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        let now_fn = {
            let clock = clock.clone();
            move || *clock.now.lock().unwrap()
        };
        let (base, _server) =
            spawn_rate_limited_broker(std::sync::Arc::new(now_fn), 1800, events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let root = mint_root("R");
        let anchors = [root.anchor()];

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        // Every round is honored, then the cap converts the last
        // diagnostic into a terminal failure — the provider can never
        // hold the certificate phase open forever.
        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(
            clock.sleeps.lock().unwrap().len() as u32,
            ACME_RETRY_MAX_ROUNDS
        );
        assert_eq!(
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| *e == "post")
                .count() as u32,
            ACME_RETRY_MAX_ROUNDS + 1
        );
        // The final diagnostic keeps the provider's last deadline.
        assert_eq!(
            failure.diagnostic.retry_after,
            Some(start + TimeDelta::seconds(1800 * (ACME_RETRY_MAX_ROUNDS as i64 + 1)))
        );
    }

    #[test]
    fn waitable_rate_limit_predicate_is_exact() {
        let now = DateTime::from_timestamp(1789000000, 0).unwrap();
        let fresh = SafeBootstrapDiagnostic::new(
            SafeDiagnosticCode::AcmeRateLimited,
            Some(now + TimeDelta::minutes(30)),
        );
        assert_eq!(
            waitable_rate_limit(&fresh, now, ACME_RETRY_MAX_WAIT_SECS),
            Some(now + TimeDelta::minutes(30))
        );
        // A deadline beyond the given bound is not actionable under it:
        // out of the boot wait bound, inside the no-wait defer bound.
        let long = SafeBootstrapDiagnostic::new(
            SafeDiagnosticCode::AcmeRateLimited,
            Some(now + TimeDelta::seconds(ACME_RETRY_MAX_DEFER_SECS)),
        );
        assert_eq!(
            waitable_rate_limit(&long, now, ACME_RETRY_MAX_WAIT_SECS),
            None
        );
        assert_eq!(
            waitable_rate_limit(&long, now, ACME_RETRY_MAX_DEFER_SECS),
            Some(now + TimeDelta::seconds(ACME_RETRY_MAX_DEFER_SECS))
        );
        // Elapsed, absent, and out-of-bounds deadlines are not waitable.
        for retry_after in [
            Some(now - TimeDelta::minutes(1)),
            None,
            Some(now + TimeDelta::seconds(ACME_RETRY_MAX_WAIT_SECS + 1)),
        ] {
            let diagnostic =
                SafeBootstrapDiagnostic::new(SafeDiagnosticCode::AcmeRateLimited, retry_after);
            assert_eq!(
                waitable_rate_limit(&diagnostic, now, ACME_RETRY_MAX_WAIT_SECS),
                None
            );
        }
        // Non-rate-limit codes are never waitable.
        let other = SafeBootstrapDiagnostic::acme_failed();
        assert_eq!(
            waitable_rate_limit(&other, now, ACME_RETRY_MAX_WAIT_SECS),
            None
        );
    }

    #[test]
    fn persisted_deadline_resumes_wait_before_new_order() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(45);
        let (root, chain_pem, persistent) = seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        // Bind the persisted marker to the exact request the retained key
        // and configured hostnames produce.
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let success_body = json!({"certificate_chain_pem": chain_pem}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        // The wait resumed before any broker POST: no order was burned.
        assert_eq!(*clock.sleeps.lock().unwrap(), vec![deadline]);
        assert_eq!(*events.lock().unwrap(), vec!["sleep", "post"]);
        assert!(cert_path(&persistent).exists());
        assert!(!acme_retry_marker_path(&persistent).exists());
    }

    #[test]
    fn no_wait_policy_defers_before_broker_when_persisted_deadline_pending() {
        // The runtime renewal policy never resumes a persisted cooldown:
        // a due (here expired) retained certificate returns the deferred
        // rate-limit error promptly, before any broker request, and the
        // persisted deadline stays in force for the next check.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(45);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let success_body = json!({"certificate_chain_pem": "unused"}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (mut wait, clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        wait.max_wait_rounds = 0;

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(failure.diagnostic.retry_after, Some(deadline));
        // No sleep and no broker POST; the deadline persists for later checks.
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert!(events.lock().unwrap().is_empty());
        assert!(acme_retry_marker_path(&persistent).exists());
    }

    #[test]
    fn no_wait_policy_persists_broker_deadline_without_sleeping() {
        // A fresh broker rate-limit response under the runtime policy is
        // persisted exactly like a waitable one, then returned immediately
        // — the renewal defers to a later check instead of sleeping.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(30);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cooldown = dir.path().join("init-acme-cooldown");
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(Some(deadline)),
            )],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (mut wait, clock) = fake_wait(cooldown.clone(), start, events.clone());
        wait.max_wait_rounds = 0;

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(failure.diagnostic.retry_after, Some(deadline));
        // One POST, zero sleeps; the broker's deadline is persisted and the
        // non-terminal cooldown marker stays published for the proxy.
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert!(acme_retry_marker_path(&persistent).exists());
        assert!(cooldown.exists());
    }

    #[test]
    fn no_wait_policy_defers_long_cooldown_and_honors_it_next_check() {
        // A broker deadline beyond the boot wait bound but inside the
        // defer horizon is still persisted under the runtime policy:
        // the check returns the deferred error without sleeping, and the
        // next check honors the marker without touching the broker.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::days(2);
        assert!(deadline - start > TimeDelta::seconds(ACME_RETRY_MAX_WAIT_SECS));
        assert!(deadline - start <= TimeDelta::seconds(ACME_RETRY_MAX_DEFER_SECS));
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(Some(deadline)),
            )],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (mut wait, clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        wait.max_wait_rounds = 0;

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(failure.diagnostic.retry_after, Some(deadline));
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert!(acme_retry_marker_path(&persistent).exists());

        // The next 15-minute check hits the persisted deadline — inside the
        // defer bound even though it exceeds the boot wait bound — and
        // defers again without a broker request.
        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();
        assert!(error.downcast_ref::<TlsBrokerFailure>().is_some());
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(clock.sleeps.lock().unwrap().is_empty());
    }

    #[test]
    fn boot_policy_defers_persisted_cooldown_beyond_single_wait() {
        // A marker the runtime policy persisted with a deadline beyond the
        // single boot wait is honored policy-independently: the boot path
        // returns the deferred error before any broker request instead of
        // re-ordering inside the provider's cooldown.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::days(2);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let success_body = json!({"certificate_chain_pem": "unused"}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        // Boot policy: the full wait budget is available, yet the cooldown
        // is longer than a single honored wait, so it defers.
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap_err();

        let failure = error.downcast_ref::<TlsBrokerFailure>().unwrap();
        assert_eq!(failure.diagnostic.code, SafeDiagnosticCode::AcmeRateLimited);
        assert_eq!(failure.diagnostic.retry_after, Some(deadline));
        assert!(events.lock().unwrap().is_empty());
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert!(acme_retry_marker_path(&persistent).exists());
    }

    #[test]
    fn boot_policy_deferral_keeps_due_but_valid_certificate_serving() {
        // Same deferral with a due-but-unexpired retained certificate:
        // provisioning reports success (the retained certificate still
        // serves), the marker is kept, and no broker request goes out.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::days(2);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(1990, 1, 1);
            params.not_after = rcgen::date_time_ymd(2043, 1, 1);
        });
        let anchors = [root.anchor()];
        let retained_chain = full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]);
        let persistent = write_retained_state(dir.path(), &retained_chain, &chain.leaf_key_pem);
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let success_body = json!({"certificate_chain_pem": "unused"}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert!(events.lock().unwrap().is_empty());
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            retained_chain
        );
        assert!(acme_retry_marker_path(&persistent).exists());
    }

    #[test]
    fn mismatched_persisted_deadline_is_dropped_and_ignored() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(45);
        let (root, chain_pem, persistent) = seed_retained_key_and_chain(dir.path(), TEST_HOSTNAMES);
        let anchors = [root.anchor()];
        // A marker bound to a different CSR must not suppress issuance.
        persist_retry_deadline(&persistent, &"00".repeat(32), deadline).unwrap();
        let success_body = json!({"certificate_chain_pem": chain_pem}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(!acme_retry_marker_path(&persistent).exists());
    }

    #[test]
    fn cooldown_marker_carries_non_terminal_safe_contract() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(30);
        let cooldown = dir.path().join("init-acme-cooldown");
        // Observed marker content while the wait is in progress.
        let observed = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let (base, _server) = spawn_scripted_broker(
            vec![(
                "503 Service Unavailable".to_string(),
                rate_limited_body(Some(deadline)),
            )],
            events,
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");
        let clock = std::sync::Arc::new(FakeClock {
            now: std::sync::Mutex::new(start),
            sleeps: std::sync::Mutex::new(Vec::new()),
        });
        let observed_in_sleep = observed.clone();
        let cooldown_in_sleep = cooldown.clone();
        let now_clock = clock.clone();
        let sleep_clock = clock.clone();
        let wait = AcmeWait {
            cooldown_file: cooldown.clone(),
            now: Box::new(move || *now_clock.now.lock().unwrap()),
            sleep_until: Box::new(move |d| {
                *observed_in_sleep.lock().unwrap() =
                    std::fs::read_to_string(&cooldown_in_sleep).ok();
                sleep_clock.sleeps.lock().unwrap().push(d);
                *sleep_clock.now.lock().unwrap() = d;
            }),
            max_wait_rounds: ACME_RETRY_MAX_ROUNDS,
        };
        let root = mint_root("R");
        let anchors = [root.anchor()];

        // The wait happens; the second POST is an unroutable-address
        // failure only if the script breaks — the marker was observed
        // during the wait, which is what this test asserts.
        let _ = provision_with_policy(&cfg, &persistent, &anchors, &wait);

        let marker = observed
            .lock()
            .unwrap()
            .clone()
            .expect("cooldown marker must exist while waiting");
        let parsed: serde_json::Value = serde_json::from_str(&marker).unwrap();
        assert_eq!(
            parsed,
            json!({
                "error": "acme_rate_limited",
                "terminal": false,
                "retry_after": deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "retry_after_unix": deadline.timestamp(),
            })
        );
    }

    #[test]
    fn retained_certificate_reissues_when_hostname_set_grows() {
        // F-D: the retained chain covers only the first deploy's platform
        // hostname, but the configured set now includes the custom domain
        // verified on the already-deployed app. The otherwise-trustworthy
        // chain (key binding + anchored path) re-orders with the retained
        // key: the broker is called, tls.crt is replaced, the key never is.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(&["app.example.test"], |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let retained_key = KeyPair::from_pem(&chain.leaf_key_pem).unwrap();
        // The broker's replacement covers the FULL configured list.
        let full_set: [&str; 2] = ["app.example.test", "www.example.test"];
        let renewed_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, &full_set);
        let renewed_chain = full_chain_pem(&[&renewed_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": renewed_chain}).to_string();
        let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (base, _server, _) = spawn_scripted_broker_with_body_capture(
            vec![("200 OK".to_string(), success_body)],
            events.clone(),
            Some(bodies.clone()),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            &full_set,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            renewed_chain
        );
        assert_eq!(
            std::fs::read_to_string(key_path(&persistent)).unwrap(),
            chain.leaf_key_pem,
            "the retained private key is never replaced"
        );
        // QA S3 / review SHOULD-FIX: the re-order REQUEST must carry a CSR
        // covering the FULL configured hostname set (issue_via_broker
        // builds it from cfg.tls_certificate_hostnames). The scripted
        // broker ignores the request body, so pin the protocol ask, not
        // just the written end state.
        let request_bodies = bodies.lock().unwrap().clone();
        assert_eq!(request_bodies.len(), 1, "one re-order POST");
        let request: serde_json::Value =
            serde_json::from_str(&request_bodies[0]).expect("parsing re-order request JSON");
        // The request carries the hostname list twice: `hostnames` (what
        // the broker places the ACME order for — enclava-api
        // routes/workload_tls.rs) and the CSR's SANs. Both must cover the
        // full configured set.
        let mut posted_hostnames: Vec<String> = request["hostnames"]
            .as_array()
            .expect("re-order request carries hostnames")
            .iter()
            .map(|value| value.as_str().expect("hostname entry").to_string())
            .collect();
        posted_hostnames.sort();
        let mut configured: Vec<String> = full_set.iter().map(|h| h.to_string()).collect();
        configured.sort();
        assert_eq!(
            posted_hostnames, configured,
            "the re-order request's hostnames field must carry the FULL configured set"
        );
        let csr_der = base64::engine::general_purpose::STANDARD
            .decode(
                request["csr_der_base64"]
                    .as_str()
                    .expect("re-order request carries csr_der_base64"),
            )
            .expect("base64-decoding csr_der_base64");
        use x509_parser::certification_request::X509CertificationRequest;
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        use x509_parser::prelude::FromDer;
        let (_, csr) =
            X509CertificationRequest::from_der(&csr_der).expect("parsing the re-order CSR");
        let mut requested: Vec<String> = csr
            .requested_extensions()
            .into_iter()
            .flatten()
            .filter_map(|extension| match extension {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .flat_map(|san| san.general_names.iter())
            .filter_map(|name| match name {
                GeneralName::DNSName(dns) => Some(dns.to_string()),
                _ => None,
            })
            .collect();
        requested.sort();
        assert_eq!(
            requested, configured,
            "the re-order CSR must request the FULL configured hostname set"
        );
    }

    #[test]
    fn retained_key_mismatched_chain_stays_fail_closed_on_hostname_growth() {
        // A coverage miss alone re-orders; a chain whose leaf does not
        // match the retained key never reaches the broker, even when the
        // configured set also grew.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(&["app.example.test"], |_| {});
        let anchors = [root.anchor()];
        // Retain a DIFFERENT private key than the leaf was minted for.
        let foreign_key = KeyPair::generate().unwrap();
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &foreign_key.serialize_pem(),
        );
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), String::new())], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            &["app.example.test", "www.example.test"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait)
            .expect_err("a key-mismatched retained chain must abort provisioning");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("validating retained static TLS certificate"),
            "error context: {rendered}"
        );
        assert!(
            !rendered.contains("re-ordering"),
            "the coverage re-order path must not run for a key mismatch: {rendered}"
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "no broker call may happen"
        );
    }

    #[test]
    fn uncovered_then_malformed_hostname_stays_fail_closed() {
        // Devin 4686759885: validate_certificate_chain stops at the first
        // uncovered hostname, so [uncovered, un-parseable] must still abort
        // — the hostnames_parse gate runs BEFORE the coverage-only
        // re-check, and a malformed configured hostname can never ride the
        // coverage path. No broker POST; retained state byte-identical.
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (root, chain) = mint_test_chain(&["app.example.test"], |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let key_before = std::fs::read(key_path(&persistent)).unwrap();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), String::new())], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            &["www.example.test", "not a server name"],
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            Utc::now(),
            events.clone(),
        );

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait)
            .expect_err("a malformed configured hostname must abort provisioning");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("validating retained static TLS certificate"),
            "error context: {rendered}"
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "no broker POST may happen"
        );
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
    }

    // ---- cap#417 follow-up: the persisted coverage re-order backoff ----

    /// Read a persisted marker's deadline directly (no bounds filtering),
    /// for asserting what the failure arm wrote.
    fn marker_deadline(persistent: &Path) -> Option<DateTime<Utc>> {
        let body = std::fs::read_to_string(acme_retry_marker_path(persistent)).ok()?;
        let marker: AcmeRetryMarker = serde_json::from_str(&body).ok()?;
        DateTime::parse_from_rfc3339(&marker.retry_after)
            .ok()
            .map(DateTime::from)
    }

    /// Retained state whose certificate is valid, not due, and does NOT
    /// cover the configured hostname set: the coverage re-issue arm.
    fn seed_coverage_miss_state(dir: &Path, minted_hostnames: &[&str]) -> (TestRoot, PathBuf) {
        let (root, chain) = mint_test_chain(minted_hostnames, |_| {});
        let persistent = write_retained_state(
            dir,
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        (root, persistent)
    }

    /// T1: boot + persisted backoff marker (matching fingerprint, future
    /// deadline) + production boot policy + non-expired retained
    /// certificate: no sleep, no broker POST, init continues on the
    /// retained certificate. Sabotage (drop the coverage arm from the
    /// defer condition): the boot policy sleeps -> the sleep event fires.
    #[test]
    fn coverage_reissue_boot_never_sleeps_out_a_persisted_backoff() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS);
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let retained_key =
            KeyPair::from_pem(&std::fs::read_to_string(key_path(&persistent)).unwrap()).unwrap();
        let grown_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let success_body =
            json!({"certificate_chain_pem": full_chain_pem(&[&grown_pem, &root.cert.pem()])})
                .to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert!(
            events.lock().unwrap().is_empty(),
            "no broker POST and no sleep may happen: {:?}",
            events.lock().unwrap()
        );
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert_eq!(marker_deadline(&persistent), Some(deadline));
        // The retained certificate still covers the hostnames it covered.
        assert!(
            std::fs::read_to_string(cert_path(&persistent))
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
    }

    /// T2: a hostname added while a backoff marker is persisted changes
    /// the fingerprint: the marker is dropped and the order fires
    /// immediately. Sabotage (fingerprint ignores the hostname list): the
    /// marker matches and the call defers instead of ordering.
    #[test]
    fn coverage_reissue_backoff_is_bypassed_by_a_grown_hostname_set() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS);
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        // The marker is keyed on the OLD (minted) hostname set.
        let old_hosts: Vec<String> = vec!["app.example.test".to_string()];
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &old_hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let retained_key =
            KeyPair::from_pem(&std::fs::read_to_string(key_path(&persistent)).unwrap()).unwrap();
        let grown_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let grown_chain = full_chain_pem(&[&grown_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": grown_chain}).to_string();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(
            *events.lock().unwrap(),
            vec!["post"],
            "the grown set must order immediately despite the future marker"
        );
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            grown_chain
        );
        assert!(!acme_retry_marker_path(&persistent).exists());
    }

    /// T3: a non-waitable broker failure on a coverage re-issue of a
    /// non-expired retained certificate persists the 30-minute backoff.
    /// Sabotage (no-op the new persist): no marker file.
    #[test]
    fn coverage_reissue_failure_persists_the_thirty_minute_backoff() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let cert_before = std::fs::read(cert_path(&persistent)).unwrap();
        let key_before = std::fs::read(key_path(&persistent)).unwrap();
        let (base, _server) = spawn_scripted_broker(
            vec![("500 Internal Server Error".to_string(), String::new())],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_eq!(std::fs::read(cert_path(&persistent)).unwrap(), cert_before);
        assert_eq!(std::fs::read(key_path(&persistent)).unwrap(), key_before);
        assert_eq!(
            marker_deadline(&persistent),
            Some(start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS)),
            "the backoff marker must be persisted for now + 30 minutes"
        );
    }

    /// T4: the backoff marker is gone once a later order succeeds. The
    /// sabotage (no-op the success-path clear) reddens
    /// `persisted_deadline_resumes_wait_before_new_order`, which asserts
    /// the marker's absence after a successful order.
    #[test]
    fn coverage_reissue_backoff_clears_when_the_next_order_succeeds() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let retained_key =
            KeyPair::from_pem(&std::fs::read_to_string(key_path(&persistent)).unwrap()).unwrap();
        let grown_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let grown_chain = full_chain_pem(&[&grown_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": grown_chain}).to_string();
        let (base, _server) = spawn_scripted_broker(
            vec![
                ("500 Internal Server Error".to_string(), String::new()),
                ("200 OK".to_string(), success_body),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        // First call: the re-order fails, provisioning keeps the retained
        // certificate, the backoff marker is armed.
        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();
        assert!(acme_retry_marker_path(&persistent).exists());

        // The renewal tick after the deadline passes re-orders; the success
        // must leave no marker behind.
        *clock.now.lock().unwrap() =
            start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS + 60);
        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post", "post"]);
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            grown_chain
        );
        assert!(!acme_retry_marker_path(&persistent).exists());
    }

    /// T5: a failed plain renewal and a failed first issuance arm NO
    /// backoff marker, and a boot-time plain renewal still honors an
    /// existing persisted deadline's wait. Sabotage (widen the arm gate
    /// beyond the coverage re-issue): the plain renewal failure writes a
    /// marker.
    #[test]
    fn plain_renewal_and_first_issuance_failures_arm_no_backoff() {
        // (a) A due-but-valid retained certificate (plain renewal) whose
        // broker order fails: no marker.
        {
            let dir = tempdir().unwrap();
            let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let start = DateTime::from_timestamp(1789000000, 0).unwrap();
            let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
                params.not_before = rcgen::date_time_ymd(2000, 1, 1);
                params.not_after = rcgen::date_time_ymd(2030, 1, 1);
            });
            let anchors = [root.anchor()];
            let persistent = write_retained_state(
                dir.path(),
                &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
                &chain.leaf_key_pem,
            );
            let (base, _server) = spawn_scripted_broker(
                vec![("500 Internal Server Error".to_string(), String::new())],
                events.clone(),
            );
            let cfg = broker_config_with_endpoints(
                dir.path(),
                TEST_HOSTNAMES,
                &format!("{base}/broker"),
                &format!("{base}/kbs-token"),
            );
            let (wait, _clock) =
                fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

            provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

            assert_eq!(*events.lock().unwrap(), vec!["post"]);
            assert!(
                !acme_retry_marker_path(&persistent).exists(),
                "a failed plain renewal must not arm the backoff"
            );
        }
        // (b) First issuance (no retained certificate at all) failing: no
        // marker, and the failure is the provisioning error.
        {
            let dir = tempdir().unwrap();
            let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let start = DateTime::from_timestamp(1789000000, 0).unwrap();
            let (root, _chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
            let anchors = [root.anchor()];
            let persistent = dir.path().join("persistent");
            std::fs::create_dir_all(&persistent).unwrap();
            let (base, _server) = spawn_scripted_broker(
                vec![("500 Internal Server Error".to_string(), String::new())],
                events.clone(),
            );
            let cfg = broker_config_with_endpoints(
                dir.path(),
                TEST_HOSTNAMES,
                &format!("{base}/broker"),
                &format!("{base}/kbs-token"),
            );
            let (wait, _clock) =
                fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

            let error = provision_with_policy(&cfg, &persistent, &anchors, &wait)
                .expect_err("a failed first issuance is the provisioning error");
            let error = error
                .downcast_ref::<TlsBrokerFailure>()
                .expect("a broker failure must surface as the typed failure");
            assert_eq!(
                error.diagnostic.code.as_str(),
                "acme_certificate_issuance_failed"
            );
            assert_eq!(*events.lock().unwrap(), vec!["post"]);
            assert!(
                !acme_retry_marker_path(&persistent).exists(),
                "a failed first issuance must not arm the backoff"
            );
        }
        // (c) A boot-time plain renewal with a persisted deadline still
        // waits it out exactly as before this change.
        {
            let dir = tempdir().unwrap();
            let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let start = DateTime::from_timestamp(1789000000, 0).unwrap();
            let deadline = start + TimeDelta::minutes(45);
            let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
                params.not_before = rcgen::date_time_ymd(2000, 1, 1);
                params.not_after = rcgen::date_time_ymd(2030, 1, 1);
            });
            let anchors = [root.anchor()];
            let persistent = write_retained_state(
                dir.path(),
                &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
                &chain.leaf_key_pem,
            );
            let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
            let fingerprint = acme_request_fingerprint(
                &std::fs::read_to_string(key_path(&persistent)).unwrap(),
                &hosts,
            );
            persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
            let renewed_pem = mint_leaf_for_key(
                &root.params,
                &root.key,
                &KeyPair::from_pem(&chain.leaf_key_pem).unwrap(),
                TEST_HOSTNAMES,
            );
            let success_body =
                json!({"certificate_chain_pem": full_chain_pem(&[&renewed_pem, &root.cert.pem()])})
                    .to_string();
            let (base, _server) =
                spawn_scripted_broker(vec![("200 OK".to_string(), success_body)], events.clone());
            let cfg = broker_config_with_endpoints(
                dir.path(),
                TEST_HOSTNAMES,
                &format!("{base}/broker"),
                &format!("{base}/kbs-token"),
            );
            let (wait, clock) =
                fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

            provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

            assert_eq!(*clock.sleeps.lock().unwrap(), vec![deadline]);
            assert_eq!(*events.lock().unwrap(), vec!["sleep", "post"]);
        }
    }

    /// T6: the renewal tick (no-wait policy) with a persisted backoff
    /// marker defers — never sleeps. Sabotage (remove the no-wait term
    /// from the defer condition): the call sleeps out the deadline.
    #[test]
    fn no_wait_renewal_tick_defers_on_a_persisted_backoff_marker() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), String::new())], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (mut wait, clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        wait.max_wait_rounds = 0;

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert!(
            events.lock().unwrap().is_empty(),
            "no broker POST and no sleep may happen: {:?}",
            events.lock().unwrap()
        );
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert_eq!(marker_deadline(&persistent), Some(deadline));
    }

    /// T6b: the coverage re-issue arm under the no-wait renewal tick also
    /// defers on a persisted backoff marker (no sleep, no broker POST).
    #[test]
    fn coverage_reissue_no_wait_tick_defers_on_a_persisted_backoff_marker() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS);
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, deadline).unwrap();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), String::new())], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (mut wait, clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        wait.max_wait_rounds = 0;

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert!(
            events.lock().unwrap().is_empty(),
            "no broker POST and no sleep may happen: {:?}",
            events.lock().unwrap()
        );
        assert!(clock.sleeps.lock().unwrap().is_empty());
    }

    /// T7: an EXPIRED retained certificate with a coverage miss fails
    /// closed on a non-waitable failure — no backoff marker, the error is
    /// returned. Sabotage (arm the backoff on the expired path): a marker
    /// appears.
    #[test]
    fn expired_coverage_reissue_failure_stays_fail_closed_without_backoff() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, chain) = mint_test_chain(&["other.example.test"], |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let (base, _server) = spawn_scripted_broker(
            vec![("500 Internal Server Error".to_string(), String::new())],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        let error = provision_with_policy(&cfg, &persistent, &anchors, &wait)
            .expect_err("an expired certificate must fail closed");

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(
            format!("{error:#}").contains("re-ordering retained static TLS certificate"),
            "error context: {error:#}"
        );
        assert!(
            !acme_retry_marker_path(&persistent).exists(),
            "the expired path must not arm the backoff"
        );
    }

    /// T8: once the backoff deadline passes, the next renewal tick orders
    /// again — the expired marker no longer suppresses the order.
    #[test]
    fn coverage_reissue_orders_again_once_the_backoff_deadline_passes() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let retained_key =
            KeyPair::from_pem(&std::fs::read_to_string(key_path(&persistent)).unwrap()).unwrap();
        let grown_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let grown_chain = full_chain_pem(&[&grown_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": grown_chain}).to_string();
        let (base, _server) = spawn_scripted_broker(
            vec![
                ("500 Internal Server Error".to_string(), String::new()),
                ("200 OK".to_string(), success_body),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        // The re-order fails and arms the marker.
        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();
        // Inside the window the renewal tick defers (no new order).
        let (mut no_wait, _no_wait_clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            start + TimeDelta::seconds(60),
            events.clone(),
        );
        no_wait.max_wait_rounds = 0;
        provision_with_policy(&cfg, &persistent, &anchors, &no_wait).unwrap();
        assert_eq!(*events.lock().unwrap(), vec!["post"]);

        // Past the deadline the tick orders again and succeeds.
        *clock.now.lock().unwrap() =
            start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS + 60);
        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post", "post"]);
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            grown_chain
        );
    }

    /// Review 4728768041: a transport failure of a coverage re-order (the
    /// broker never answers — timeout, refused, reset) arms the backoff
    /// too: the order may already exist server-side, so the volume bound
    /// must hold for unanswered requests as well. Sabotage (no transport
    /// arm): no marker.
    #[test]
    fn coverage_reissue_transport_failure_arms_the_backoff() {
        let dir = tempdir().unwrap();
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        // A local server that answers the token GET but drops the broker
        // POST without any response: the client's send fails as a
        // transport error, before a status line exists.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => head.push(byte[0]),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let content_length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request_body = vec![0u8; content_length];
                if content_length > 0 {
                    stream.read_exact(&mut request_body).ok();
                }
                if head.starts_with("GET /kbs-token") {
                    let body = "{\"token\":\"test-token\"}";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).ok();
                }
                // The broker POST gets NO response: the stream is dropped.
            }
        });
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            start,
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        );

        // The re-order fails at transport level; provisioning keeps the
        // retained certificate (the not-expired arm).
        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();
        drop(handle);

        assert_eq!(
            marker_deadline(&persistent),
            Some(start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS)),
            "a transport failure must arm the same 30-minute backoff"
        );
    }

    /// T10a (D7): boot with a retained certificate expiring in 10 minutes
    /// — inside the backoff-plus-one-tick horizon — a coverage miss and a
    /// non-waitable broker failure write NO marker: this close to expiry
    /// the arm keeps today's per-tick cadence, so the expired path's
    /// cadence can never be gated by a marker this certificate armed.
    /// Sabotage: drop condition (iii) from the arm gate.
    #[test]
    fn short_lived_coverage_reissue_failure_arms_no_backoff_at_boot() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // The fake clock sits at 2099-01-01T23:50:00Z while the minted
        // leaf expires at 2099-01-02T00:00 UTC — 10 minutes of life at
        // the decision clock (the anchored re-validation uses the real
        // clock, well inside the leaf's window), inside 30m backoff +
        // 15m tick.
        let start = DateTime::from_timestamp(4070994600, 0).unwrap();
        let (root, chain) = mint_test_chain(&["app.example.test"], |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2099, 1, 2);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let (base, _server) = spawn_scripted_broker(
            vec![("500 Internal Server Error".to_string(), String::new())],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert!(
            !acme_retry_marker_path(&persistent).exists(),
            "a certificate inside its last backoff-plus-tick of life must not arm the backoff"
        );
    }

    /// T10b (D7): the renewal tick on the same short-lived certificate
    /// also writes no marker, and once the certificate has expired the
    /// next tick orders immediately — no persisted deadline was read, the
    /// expired path's cadence is unchanged. Sabotage: arm without
    /// condition (iii) — the marker then defers the expired tick.
    #[test]
    fn short_lived_coverage_reissue_keeps_expired_tick_cadence() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(4070994600, 0).unwrap();
        let (root, chain) = mint_test_chain(&["app.example.test"], |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2099, 1, 2);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let retained_key = KeyPair::from_pem(&chain.leaf_key_pem).unwrap();
        let grown_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let success_body =
            json!({"certificate_chain_pem": full_chain_pem(&[&grown_pem, &root.cert.pem()])})
                .to_string();
        let (base, _server) = spawn_scripted_broker(
            vec![
                ("500 Internal Server Error".to_string(), String::new()),
                ("200 OK".to_string(), success_body),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );

        // Renewal tick (no-wait) while the certificate still lives: the
        // re-order fails, no marker.
        let (mut no_wait, _clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());
        no_wait.max_wait_rounds = 0;
        provision_with_policy(&cfg, &persistent, &anchors, &no_wait).unwrap();
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert!(!acme_retry_marker_path(&persistent).exists());

        // Past notAfter the next tick orders immediately: no persisted
        // deadline defers it.
        let (mut expired_tick, _clock2) = fake_wait(
            dir.path().join("init-acme-cooldown"),
            DateTime::from_timestamp(4070995201, 0).unwrap(),
            events.clone(),
        );
        expired_tick.max_wait_rounds = 0;
        provision_with_policy(&cfg, &persistent, &anchors, &expired_tick).unwrap();

        assert_eq!(
            *events.lock().unwrap(),
            vec!["post", "post"],
            "the expired tick must order immediately"
        );
    }

    /// T10c (D7 invariant, arithmetic pin): a marker armed just outside
    /// the horizon expires a full renewal tick before the certificate
    /// does — a backoff marker can never still be pending at expiry.
    #[test]
    fn armed_backoff_expires_one_tick_before_the_certificate() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // The fake clock sits at 2099-01-01T23:14:58Z; notAfter
        // (2099-01-02T00:00:00Z) is the horizon (45m) plus 2 seconds
        // away — the arm fires.
        let start = DateTime::from_timestamp(4070992498, 0).unwrap();
        let not_after = DateTime::from_timestamp(4070995200, 0).unwrap();
        let (root, chain) = mint_test_chain(&["app.example.test"], |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2099, 1, 2);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let (base, _server) = spawn_scripted_broker(
            vec![("500 Internal Server Error".to_string(), String::new())],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, _clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        let deadline =
            marker_deadline(&persistent).expect("the arm fires just outside the horizon");
        assert_eq!(
            deadline,
            start + TimeDelta::seconds(ACME_COVERAGE_REISSUE_BACKOFF_SECS)
        );
        assert!(
            deadline + TimeDelta::from_std(TLS_RENEWAL_CHECK_INTERVAL).expect("tick fits")
                < not_after,
            "the marker must expire a full renewal tick before the certificate: {deadline} + tick vs {not_after}"
        );
    }

    /// T11 (D8): a deadline further out than now + backoff already
    /// persisted for the same request sha is never shortened by the
    /// backoff write. Constructed through the reachable in-call sequence:
    /// a waitable rate limit persists D, and the next broker answer is a
    /// non-waitable failure while D is still in the future (the test's
    /// sleep seam does not advance the clock). Sabotage: write
    /// now + backoff unconditionally in the helper.
    #[test]
    fn backoff_write_never_shortens_a_persisted_deadline() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let provider_deadline = start + TimeDelta::hours(2);
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let (base, _server) = spawn_scripted_broker(
            vec![
                (
                    "503 Service Unavailable".to_string(),
                    rate_limited_body(Some(provider_deadline)),
                ),
                ("500 Internal Server Error".to_string(), String::new()),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        // Boot policy, but the sleep seam does NOT advance the clock, so
        // the provider deadline is still pending when the terminal arm
        // runs and D8's max() is exercised.
        let events_for_sleep = events.clone();
        let wait = AcmeWait {
            cooldown_file: dir.path().join("init-acme-cooldown"),
            now: Box::new(move || start),
            sleep_until: Box::new(move |_deadline| {
                events_for_sleep.lock().unwrap().push("sleep".to_string());
            }),
            max_wait_rounds: ACME_RETRY_MAX_ROUNDS,
        };

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post", "sleep", "post"]);
        assert_eq!(
            marker_deadline(&persistent),
            Some(provider_deadline),
            "the persisted provider deadline must survive the backoff write"
        );
    }

    /// T12 (review 4728909932): a pod restarting in the certificate's last
    /// backoff-plus-tick window with a pending marker DEFERS — never
    /// sleeps — and boots on the still-valid retained certificate. The
    /// defer keys on the coverage arm itself, not on the arm-eligibility.
    /// Sabotage: key the defer term on the backoff parameter again.
    #[test]
    fn sub_horizon_restart_with_pending_marker_defers_instead_of_sleeping() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // 2099-01-01T23:20:00Z: 40 minutes of life left (inside the
        // 45-minute horizon); a marker armed at 23:00 expires at 23:30.
        let start = DateTime::from_timestamp(4070992800, 0).unwrap();
        let marker_deadline_time = DateTime::from_timestamp(4070993400, 0).unwrap();
        let (root, chain) = mint_test_chain(&["app.example.test"], |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2099, 1, 2);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let hosts: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
        let fingerprint = acme_request_fingerprint(
            &std::fs::read_to_string(key_path(&persistent)).unwrap(),
            &hosts,
        );
        persist_retry_deadline(&persistent, &fingerprint, marker_deadline_time).unwrap();
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), String::new())], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert!(
            events.lock().unwrap().is_empty(),
            "no broker POST and no sleep may happen: {:?}",
            events.lock().unwrap()
        );
        assert!(clock.sleeps.lock().unwrap().is_empty());
        assert_eq!(marker_deadline(&persistent), Some(marker_deadline_time));
    }

    /// T13 (review 4728909987): a live rate-limit wait inside the call
    /// advances the clock past the call-site D7 gate's margin — the
    /// write-time re-check then skips the backoff write, so the marker
    /// can never outlive the certificate. Sabotage: remove the write-time
    /// gate (the marker would be written past expiry).
    #[test]
    fn in_call_wait_past_the_horizon_skips_the_backoff_write() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // 2099-01-01T23:14:00Z: 46 minutes of life — the call-site gate
        // passes (46 > 45); the provider deadline waits 30 minutes, so
        // the failure arm runs at 23:44 with only 16 minutes left.
        let start = DateTime::from_timestamp(4070992440, 0).unwrap();
        let provider_deadline = DateTime::from_timestamp(4070994240, 0).unwrap();
        let (root, chain) = mint_test_chain(&["app.example.test"], |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2099, 1, 2);
        });
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let (base, _server) = spawn_scripted_broker(
            vec![
                (
                    "503 Service Unavailable".to_string(),
                    rate_limited_body(Some(provider_deadline)),
                ),
                ("500 Internal Server Error".to_string(), String::new()),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        // The standard fake wait ADVANCES the clock through the live
        // rate-limit wait, exactly as production would.
        let (wait, _clock) =
            fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*events.lock().unwrap(), vec!["post", "sleep", "post"]);
        assert_eq!(
            marker_deadline(&persistent),
            Some(provider_deadline),
            "no backoff may be written past the certificate's horizon: the marker stays the provider's own (expired) deadline, dropped at the next read"
        );
    }

    /// T9: a LIVE waitable rate limit answered during a coverage re-issue
    /// at boot still waits exactly as before this change.
    #[test]
    fn live_waitable_rate_limit_during_coverage_reissue_still_waits() {
        let dir = tempdir().unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = DateTime::from_timestamp(1789000000, 0).unwrap();
        let deadline = start + TimeDelta::minutes(40);
        let (root, persistent) = seed_coverage_miss_state(dir.path(), &["app.example.test"]);
        let anchors = [root.anchor()];
        let retained_key =
            KeyPair::from_pem(&std::fs::read_to_string(key_path(&persistent)).unwrap()).unwrap();
        let grown_pem = mint_leaf_for_key(&root.params, &root.key, &retained_key, TEST_HOSTNAMES);
        let grown_chain = full_chain_pem(&[&grown_pem, &root.cert.pem()]);
        let success_body = json!({"certificate_chain_pem": grown_chain}).to_string();
        let (base, _server) = spawn_scripted_broker(
            vec![
                (
                    "503 Service Unavailable".to_string(),
                    rate_limited_body(Some(deadline)),
                ),
                ("200 OK".to_string(), success_body),
            ],
            events.clone(),
        );
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let (wait, clock) = fake_wait(dir.path().join("init-acme-cooldown"), start, events.clone());

        provision_with_policy(&cfg, &persistent, &anchors, &wait).unwrap();

        assert_eq!(*clock.sleeps.lock().unwrap(), vec![deadline]);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["post", "sleep", "post"],
            "the rate-limited answer arrives after the first POST; the wait happens between the two orders"
        );
        assert_eq!(
            std::fs::read_to_string(cert_path(&persistent)).unwrap(),
            grown_chain
        );
    }

    // --- merged from main (cap#428 failed-step tests) ---
    // --- cap#428: the failing step rides the failed_step sibling field ---

    fn assert_step(error: &anyhow::Error, step: InitFailedStep) {
        let diagnostic = SafeBootstrapDiagnostic::diagnose(error);
        assert_eq!(diagnostic.code, SafeDiagnosticCode::EnclavaInitFailed);
        assert_eq!(diagnostic.step(), Some(step));
        let rendered = diagnostic.render_json();
        assert_eq!(
            rendered,
            format!(
                "{{\"broker_refusal_code\":null,\"error\":\"enclava_init_failed\",\"failed_stage\":null,\"failed_step\":\"{}\",\"retry_after\":null,\"terminal\":true,\"transport_attempts\":null,\"transport_elapsed_ms\":null}}",
                step.as_str()
            ),
            "the rendered contract must carry the step literal and nothing else"
        );
    }

    #[test]
    fn retained_missing_key_failure_reports_decode_step() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = dir.path().join("persistent");
        writes::atomic_write(
            &cert_path(&persistent),
            full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]).as_bytes(),
            0o644,
        )
        .unwrap();
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        assert_step(&error, InitFailedStep::TlsDecodeFailed);
    }

    #[test]
    fn retained_unparseable_key_reports_decode_step() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            "not a pem private key",
        );
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        assert_step(&error, InitFailedStep::TlsDecodeFailed);
    }

    #[test]
    fn retained_unreadable_certificate_reports_decode_step() {
        if nix::unistd::Uid::effective().is_root() {
            // Root bypasses file permissions, so the read would succeed.
            return;
        }
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let cert = cert_path(&persistent);
        let mut perms = std::fs::metadata(&cert).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o000);
        std::fs::set_permissions(&cert, perms).unwrap();
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        assert_step(&error, InitFailedStep::TlsDecodeFailed);
    }

    #[test]
    fn malformed_retained_chain_reports_validate_step() {
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, valid_chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            "not a pem certificate",
            &valid_chain.leaf_key_pem,
        );
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        assert_step(&error, InitFailedStep::TlsValidateFailed);
    }

    #[test]
    fn untrusted_retained_chain_reports_validate_step() {
        // The chain is well-formed and key-bound, but issued under an
        // anchor the config does not trust: not a pure coverage miss, so
        // the fail-closed branch keeps the original validation error.
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let (other_root, _other_chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let other_anchors = [other_root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let error = provision_with_trust_anchors(&cfg, &persistent, &other_anchors).unwrap_err();
        assert_step(&error, InitFailedStep::TlsValidateFailed);
    }

    #[test]
    fn key_persistence_write_failure_reports_write_step() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        // No retained state, so provisioning reaches the order path's key
        // generation and persistence; the read-only persistent directory
        // fails the write before any broker request is sent (the config's
        // broker URL is unreachable and is never contacted).
        let dir = tempdir().unwrap();
        let cfg = broker_config(dir.path(), TEST_HOSTNAMES);
        let persistent = dir.path().join("persistent");
        std::fs::create_dir_all(&persistent).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&persistent).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&persistent, perms).unwrap();
        let (root, _chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        assert_step(&error, InitFailedStep::TlsWriteFailed);
    }

    #[test]
    fn broker_response_validation_failure_reports_validate_step() {
        // The response chain is key-matched (issued for the RETAINED key an
        // expired certificate's renewal carries) but signed under an issuer
        // the config does not trust: validation fails at the ANCHOR check,
        // not a key mismatch. The expired retained certificate no longer
        // serves, so the failed renewal propagates as the provisioning
        // error instead of staying warn-only.
        let dir = tempdir().unwrap();
        let (root, chain) = mint_test_chain(TEST_HOSTNAMES, |params| {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let (other_root, _other_chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let anchors = [root.anchor()];
        let persistent = write_retained_state(
            dir.path(),
            &full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
            &chain.leaf_key_pem,
        );
        let retained_key = KeyPair::from_pem(&chain.leaf_key_pem).unwrap();
        let unanchored_pem = mint_leaf_for_key(
            &other_root.params,
            &other_root.key,
            &retained_key,
            TEST_HOSTNAMES,
        );
        let body = json!({
            "certificate_chain_pem":
                full_chain_pem(&[&unanchored_pem, &other_root.cert.pem()]),
        })
        .to_string();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (base, _server) =
            spawn_scripted_broker(vec![("200 OK".to_string(), body)], events.clone());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        // The broker POST was observed, so the failure came from the
        // RESPONSE's anchored validation — not from the retained chain,
        // whose own (expired) validation arm would produce the same step
        // without ever contacting the broker.
        assert_eq!(*events.lock().unwrap(), vec!["post"]);
        assert_step(&error, InitFailedStep::TlsValidateFailed);
    }

    #[test]
    fn broker_body_decode_failure_keeps_acme_code_and_carries_no_step() {
        let dir = tempdir().unwrap();
        let (root, _chain) = mint_test_chain(TEST_HOSTNAMES, |_| {});
        let (base, _server) = spawn_local_broker("200 OK", "200 OK", "not json".to_string());
        let cfg = broker_config_with_endpoints(
            dir.path(),
            TEST_HOSTNAMES,
            &format!("{base}/broker"),
            &format!("{base}/kbs-token"),
        );
        let persistent = dir.path().join("persistent");
        let anchors = [root.anchor()];
        let error = provision_with_trust_anchors(&cfg, &persistent, &anchors).unwrap_err();
        let diagnostic = SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.code,
            SafeDiagnosticCode::AcmeCertificateIssuanceFailed
        );
        assert_eq!(diagnostic.step(), None);
        assert!(
            !diagnostic.render_json().contains("failed_step\":\""),
            "broker failures carry no step: {}",
            diagnostic.render_json()
        );
    }

    #[test]
    fn uninstrumented_failure_keeps_step_null() {
        // A failing site that carries no typed step context — the
        // deliberately uninstrumented arms — renders failed_step null.
        let error = anyhow!("a site with no instrumented step");
        let diagnostic = SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(diagnostic.code, SafeDiagnosticCode::EnclavaInitFailed);
        assert_eq!(diagnostic.step(), None);
        assert!(
            !diagnostic.render_json().contains("failed_step\":\""),
            "no step literal may appear: {}",
            diagnostic.render_json()
        );
    }
}
