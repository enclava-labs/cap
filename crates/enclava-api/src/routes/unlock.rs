//! Unlock metadata routes.
//!
//! The actual unlock happens CLI -> TEE direct. These routes provide metadata.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use enclava_common::canonical::ce_v1_bytes;
use enclava_common::descriptor::LaunchIdentity;
use enclava_engine::types::LogEncryptionConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::middleware::AuthContext;
use crate::auth::scopes;
use crate::models::{App, UnlockMode};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct UnlockStatusResponse {
    pub unlock_mode: String,
    pub tee_url: String,
    pub ownership_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUnlockModeRequest {
    pub mode: String,
    pub transition_receipt: Option<SignedReceiptResponse>,
    pub transition_attestation: Option<TransitionReceiptAttestation>,
    #[serde(default)]
    pub customer_descriptor_blob: Option<String>,
    #[serde(default)]
    pub org_keyring_blob: Option<String>,
    #[serde(default)]
    pub signed_policy_artifact: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UpdateUnlockModeResponse {
    pub app_name: String,
    pub unlock_mode: String,
    pub deployment_id: Option<Uuid>,
    pub status: String,
}

/// cap#380 follow-up (D2): the read-only unlock-mode pre-flight request —
/// the real `UpdateUnlockModeRequest` minus `transition_receipt` and
/// `transition_attestation`. The pre-flight never carries (or needs) the
/// TEE's evidence: it evaluates the receipt- and attestation-independent
/// refusals so the CLI can refuse BEFORE it removes the KBS-gated seed
/// wrap inside the TEE. The three blobs are mandatory here (D2: an
/// evaluation without them is "less checked" and is not offered) — the
/// CLI always holds all three by the time it would touch the TEE.
#[derive(Debug, Deserialize)]
pub struct UnlockModePreflightRequest {
    pub mode: String,
    #[serde(default)]
    pub customer_descriptor_blob: Option<String>,
    #[serde(default)]
    pub org_keyring_blob: Option<String>,
    #[serde(default)]
    pub signed_policy_artifact: Option<String>,
}

/// cap#380 follow-up (D3): the pre-flight answer. HTTP 200 whenever an
/// evaluation ran; `allowed: false` carries the real route's message for
/// the same cause as the `reason`. Admission failures and internal errors
/// (app not found, database errors, the launch-identity store being
/// unavailable) propagate exactly as the real route's — no new codes, no
/// new statuses.
#[derive(Debug, Serialize)]
pub struct UnlockModePreflightResponse {
    pub allowed: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SignedReceiptResponse {
    pub operation: String,
    pub payload: ReceiptPayloadView,
    pub receipt: ReceiptEnvelope,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReceiptPayloadView {
    pub purpose: String,
    pub app_id: String,
    pub resource_path: Option<String>,
    pub from_mode: Option<String>,
    pub to_mode: Option<String>,
    pub attestation_quote_sha256: Option<String>,
    pub new_value_sha256: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReceiptEnvelope {
    pub pubkey: String,
    pub pubkey_sha256: String,
    pub payload_canonical_bytes: String,
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TransitionReceiptAttestation {
    pub tee_domain: String,
    pub nonce: String,
    pub leaf_spki_sha256: String,
    pub receipt_pubkey_sha256: String,
    pub attestation_evidence_sha256: String,
    /// Raw AMD SNP quote and the DER certificate chain the client verified,
    /// so the API can independently verify the TEE launch evidence instead of
    /// trusting caller-supplied hash consistency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<TransitionSnpQuote>,
}

/// Raw SNP launch evidence for an unlock-mode transition.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TransitionSnpQuote {
    /// Raw 1184-byte AMD SNP attestation report, standard base64.
    pub report_b64: String,
    /// ARK certificate DER, standard base64. Must anchor to a pinned AMD root.
    pub ark_der_b64: String,
    /// ASK certificate DER, standard base64.
    pub ask_der_b64: String,
    /// VCEK certificate DER, standard base64.
    pub vcek_der_b64: String,
    /// ARK-signed AMD product CRL DER, standard base64, fetched from AMD
    /// KDS by the CLI. The API enforces certificate validity intervals,
    /// CRL signature/freshness, and the revoked-serial walk against it, so
    /// a retired ASK or VCEK can no longer certify a transition.
    pub crl_der_b64: String,
}

/// SHA-256 pins of the AMD ARK roots compiled into the `sev` crate the
/// platform CLI uses to anchor SNP chains (Milan, Genoa, Turin): the shared
/// anchor set lives in [`enclava_snp`].
use enclava_snp::{BUILTIN_AMD_ARK_SHA256_PINS, snp_guest_policy_allows_debug};

/// Maximum accepted size of a single submitted AMD certificate DER. Real
/// ARK/ASK/VCEK certificates are under 2 KiB; anything larger is rejected
/// before X.509 parsing.
const MAX_QUOTE_CERTIFICATE_DER_BYTES: usize = 16_384;

/// Maximum accepted AMD product CRL DER, in bytes. Deliberately larger
/// than the certificate bound: a mass ASK/VCEK revocation event — exactly
/// when this gate matters most — is the scenario where AMD's product CRL
/// grows, and rejecting an oversized (but ARK-signed, valid) CRL would
/// fail every transition platform-wide. Matches the CLI's KDS body-read
/// bound, so anything the CLI can submit the API can evaluate.
const MAX_QUOTE_CRL_DER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestedUnlockMode {
    Auto,
    Password,
}

impl RequestedUnlockMode {
    fn parse(mode: &str) -> Result<Self, String> {
        match mode {
            "auto" | "auto-unlock" => Ok(Self::Auto),
            "password" => Ok(Self::Password),
            _ => Err("invalid unlock mode: expected 'password' or 'auto-unlock'".to_string()),
        }
    }

    fn db_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Password => "password",
        }
    }

    fn api_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Password => "password",
        }
    }

    fn model_value(self) -> UnlockMode {
        match self {
            Self::Auto => UnlockMode::Auto,
            Self::Password => UnlockMode::Password,
        }
    }
}

fn current_mode(app: &App) -> RequestedUnlockMode {
    match app.unlock_mode {
        UnlockMode::Auto => RequestedUnlockMode::Auto,
        UnlockMode::Password => RequestedUnlockMode::Password,
    }
}

fn validate_transition(current: RequestedUnlockMode, requested: RequestedUnlockMode) -> bool {
    current == requested
        || matches!(
            (current, requested),
            (RequestedUnlockMode::Password, RequestedUnlockMode::Auto)
                | (RequestedUnlockMode::Auto, RequestedUnlockMode::Password)
        )
}

fn verify_transition_receipt(
    receipt: &SignedReceiptResponse,
    app: &App,
    current: RequestedUnlockMode,
    requested: RequestedUnlockMode,
) -> Result<VerifiedTransitionReceipt, String> {
    if receipt.operation != "unlock_mode_transition" {
        return Err("transition_receipt.operation".to_string());
    }
    if receipt.payload.purpose != "enclava-unlock-receipt-v1" {
        return Err("transition_receipt.payload.purpose".to_string());
    }
    if receipt.payload.app_id != app.id.to_string() {
        return Err("transition_receipt.payload.app_id".to_string());
    }
    if receipt.payload.resource_path.is_some() {
        return Err("transition_receipt.payload.resource_path".to_string());
    }
    if receipt.payload.from_mode.as_deref() != Some(current.api_value()) {
        return Err("transition_receipt.payload.from_mode".to_string());
    }
    if receipt.payload.to_mode.as_deref() != Some(requested.api_value()) {
        return Err("transition_receipt.payload.to_mode".to_string());
    }
    let attestation_quote_sha256_text = receipt
        .payload
        .attestation_quote_sha256
        .as_deref()
        .ok_or_else(|| "transition_receipt.payload.attestation_quote_sha256".to_string())?;
    let attestation_quote_sha256 = parse_hex32(
        "transition_receipt.payload.attestation_quote_sha256",
        attestation_quote_sha256_text,
    )?;
    if receipt.payload.new_value_sha256.is_some() {
        return Err("transition_receipt.payload.new_value_sha256".to_string());
    }
    let receipt_timestamp = DateTime::parse_from_rfc3339(&receipt.payload.timestamp)
        .map_err(|_| "transition_receipt.payload.timestamp".to_string())?
        .with_timezone(&Utc);

    let expected_payload = ce_v1_bytes(&[
        ("purpose", receipt.payload.purpose.as_bytes()),
        ("app_id", app.id.as_bytes()),
        ("from_mode", current.api_value().as_bytes()),
        ("to_mode", requested.api_value().as_bytes()),
        (
            "attestation_quote_sha256",
            attestation_quote_sha256.as_slice(),
        ),
        ("timestamp", receipt.payload.timestamp.as_bytes()),
    ]);
    let payload_bytes = B64
        .decode(&receipt.receipt.payload_canonical_bytes)
        .map_err(|_| "transition_receipt.payload_canonical_bytes".to_string())?;
    if payload_bytes != expected_payload {
        return Err("transition_receipt.payload_canonical_bytes".to_string());
    }

    let pubkey_vec = B64
        .decode(&receipt.receipt.pubkey)
        .map_err(|_| "transition_receipt.pubkey".to_string())?;
    let pubkey_bytes: [u8; 32] = pubkey_vec
        .try_into()
        .map_err(|_| "transition_receipt.pubkey".to_string())?;
    let pubkey_sha256 = hex::encode(Sha256::digest(pubkey_bytes));
    if receipt.receipt.pubkey_sha256 != pubkey_sha256 {
        return Err("transition_receipt.pubkey_sha256".to_string());
    }
    let pubkey_sha256_bytes = Sha256::digest(pubkey_bytes).to_vec();

    let signature_vec = B64
        .decode(&receipt.receipt.signature)
        .map_err(|_| "transition_receipt.signature".to_string())?;
    let signature_bytes: [u8; 64] = signature_vec
        .try_into()
        .map_err(|_| "transition_receipt.signature".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|_| "transition_receipt.pubkey".to_string())?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify_strict(&payload_bytes, &signature)
        .map_err(|_| "transition_receipt.signature".to_string())?;

    Ok(VerifiedTransitionReceipt {
        receipt_timestamp,
        pubkey_sha256_bytes,
        attestation_quote_sha256,
    })
}

#[derive(Debug)]
struct VerifiedTransitionReceipt {
    receipt_timestamp: DateTime<Utc>,
    pubkey_sha256_bytes: Vec<u8>,
    attestation_quote_sha256: Vec<u8>,
}

fn parse_hex32(field: &'static str, value: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(field.to_string());
    }
    hex::decode(trimmed).map_err(|_| field.to_string())
}

fn verify_transition_attestation(
    attestation: &TransitionReceiptAttestation,
    app: &App,
    verified_receipt: &VerifiedTransitionReceipt,
) -> Result<(), String> {
    let expected_domain = app.tee_domain.as_deref().unwrap_or(&app.domain);
    if attestation.tee_domain != expected_domain {
        return Err("transition_attestation.tee_domain".to_string());
    }

    let nonce = URL_SAFE_NO_PAD
        .decode(&attestation.nonce)
        .or_else(|_| B64.decode(&attestation.nonce))
        .map_err(|_| "transition_attestation.nonce".to_string())?;
    if nonce.len() != 32 {
        return Err("transition_attestation.nonce".to_string());
    }

    parse_hex32(
        "transition_attestation.leaf_spki_sha256",
        &attestation.leaf_spki_sha256,
    )?;
    let attested_receipt_key = parse_hex32(
        "transition_attestation.receipt_pubkey_sha256",
        &attestation.receipt_pubkey_sha256,
    )?;
    if attested_receipt_key != verified_receipt.pubkey_sha256_bytes {
        return Err("transition_attestation.receipt_pubkey_sha256".to_string());
    }

    let evidence_hash = parse_hex32(
        "transition_attestation.attestation_evidence_sha256",
        &attestation.attestation_evidence_sha256,
    )?;
    if evidence_hash != verified_receipt.attestation_quote_sha256 {
        return Err("transition_attestation.attestation_evidence_sha256".to_string());
    }

    Ok(())
}

/// Error type for API-side SNP quote verification on unlock-mode
/// transitions. The variants deliberately carry no caller-controlled detail.
#[derive(Debug, PartialEq, Eq)]
enum TransitionQuoteError {
    /// The request did not include the raw SNP quote.
    Missing,
    /// A submitted field failed decoding or a structural bound.
    Malformed,
    /// The AMD chain did not anchor to a pinned AMD root.
    UntrustedAnchor,
    /// Report signature / VCEK binding / report_data binding failed.
    InvalidEvidence,
    /// The quote does not match the evidence hash the receipt signed.
    EvidenceMismatch,
    /// The report's guest policy allows debug: not a confidential workload.
    DebugPolicy,
    /// Revocation/validity collateral was missing, malformed, stale, or it
    /// revoked the ASK/VCEK.
    RevocationRejected,
    /// The app has no recorded TEE instance identity to bind the quote to.
    NoRecordedIdentity,
    /// The report is not from one of the app's recorded TEE instances:
    /// its HOST_DATA / launch measurement match no admitted launch identity.
    IdentityMismatch,
    /// The quote reports an all-zero chip_id: never a real chip, never
    /// pinned, never matched (defense in depth on top of the VCEK binding,
    /// which proves the reporting chip belongs to the signing VCEK).
    ZeroChipId,
    /// The quote is from a different TEE chip than the app's pin: the
    /// transition is refused until an owner clears the pin (cap#379 hybrid).
    ChipChanged,
}

impl TransitionQuoteError {
    fn reason(&self) -> &'static str {
        match self {
            Self::Missing => "transition_attestation.quote required for unlock mode change",
            Self::Malformed => "transition_attestation.quote is malformed",
            Self::UntrustedAnchor => {
                "transition_attestation.quote chain is not anchored to a trusted AMD root"
            }
            Self::InvalidEvidence => "transition_attestation.quote failed SNP verification",
            Self::EvidenceMismatch => {
                "transition_attestation.quote does not match the receipt-signed evidence hash"
            }
            Self::DebugPolicy => {
                "transition_attestation.quote guest policy allows debug; not a confidential workload"
            }
            Self::RevocationRejected => {
                "transition_attestation.quote failed AMD revocation/validity checking"
            }
            Self::NoRecordedIdentity => {
                "the app has no recorded TEE instance identity to bind the transition quote"
            }
            Self::IdentityMismatch => {
                "transition_attestation.quote is not from the app's recorded TEE instance identity"
            }
            Self::ZeroChipId => {
                "transition_attestation.quote reports an all-zero chip_id; refusing to pin"
            }
            Self::ChipChanged => {
                "the app's pinned TEE chip changed; clear the pin to re-pin on the next attested transition"
            }
        }
    }
}

/// A transition receipt older than this is rejected. Without a window,
/// quote/receipt replay is bounded only by per-app receipt-timestamp
/// monotonicity and the unique receipt index, both of which permit a
/// first reuse of captured evidence.
const TRANSITION_RECEIPT_MAX_AGE_SECONDS: i64 = 15 * 60;

/// Maximum accepted age of the submitted AMD product CRL, in seconds.
/// Matches the appraiser policy bound (`revocation_max_age_seconds`) and
/// AMD's ~45-day CRL publication cadence; an older (or nextUpdate-lapsed)
/// CRL fails the transition closed.
const TRANSITION_REVOCATION_MAX_AGE_SECONDS: u64 = 3_888_000;

/// Trusted time for quote revocation math. Wall-clock now, clamped to a
/// floor: the CRL freshness window already bounds how old accepted
/// collateral can be, and a zero/negative reading (clock not yet set on a
/// freshly booted host) must reject rather than panic in u64 conversions.
fn quote_verification_now() -> u64 {
    let now = Utc::now();
    if now.timestamp() <= 0 {
        return 1;
    }
    now.timestamp() as u64
}

/// Tolerance for clock skew between the signing TEE and the API on
/// future-dated receipt timestamps.
const TRANSITION_RECEIPT_MAX_FUTURE_SKEW_SECONDS: i64 = 5 * 60;

/// Server-side freshness window for a transition receipt: the receipt must
/// have been signed within [`TRANSITION_RECEIPT_MAX_AGE_SECONDS`] of now
/// (and not be dated further ahead than the allowed skew).
fn transition_receipt_is_fresh(receipt_timestamp: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    // age = now - ts: a recent receipt has a small positive age; a slightly
    // future-dated one (clock skew) has a small negative age.
    let age_seconds = now.signed_duration_since(receipt_timestamp).num_seconds();
    (-TRANSITION_RECEIPT_MAX_FUTURE_SKEW_SECONDS..=TRANSITION_RECEIPT_MAX_AGE_SECONDS)
        .contains(&age_seconds)
}

/// Standard base64 of at most `max_der_bytes` bytes is exactly
/// `4 * ceil(max/3)` characters (padding included), so a longer string can
/// never decode to an in-bounds value. Checking the string length first
/// bounds the decode allocation: `base64::decode` allocates output
/// proportional to its input, and oversized caller-submitted quote fields
/// must be rejected by a length comparison, not by allocating for them
/// first.
fn decode_bounded_quote_b64(field: &str, max_der_bytes: usize) -> Option<Vec<u8>> {
    let max_b64_len = max_der_bytes.div_ceil(3) * 4;
    if field.len() > max_b64_len {
        return None;
    }
    B64.decode(field).ok()
}

/// Independently verify the raw AMD SNP quote bound to an unlock-mode
/// transition:
///
/// - the SHA-256 of the submitted report bytes equals the
///   `attestation_quote_sha256` the receipt signature covers, so the API
///   verifies exactly the evidence the receipt identified,
/// - the ARK/ASK/VCEK chain is internally consistent and anchored to one of
///   the pinned builtin AMD roots (the same anchor set the platform CLI
///   uses),
/// - the certificate validity intervals hold at `now_unix_seconds` and the
///   submitted ARK-signed product CRL is signature-valid, fresh, and does
///   not revoke the ASK or VCEK (`verify_amd_revocation`, the same
///   revocation gate the appraiser applies),
/// - the report's guest policy disables debug (a debug-enabled guest is
///   not confidential, mirroring the CLI's
///   `ensure_snp_report_production_policy`),
/// - the report is signed by the VCEK and the VCEK binds to the report's
///   chipID and reported TCB,
/// - the report's HOST_DATA and launch measurement match one of the app's
///   recorded TEE launch identities ([`LaunchIdentity`] as loaded from the
///   app's admitted workload artifacts, the same authority every
///   SNP-attested channel binds to). `report_data`'s binding inputs below
///   are all caller-observable, so without this check an app owner
///   controlling any other production-policy EPYC/SNP machine could
///   fabricate a matching `report_data`; HOST_DATA (the cc_init_data hash,
///   which commits the app's `tenant_instance_identity_hash`) and the
///   launch measurement are frozen at VM launch, so a match proves the
///   report came from a VM launched with THIS app's recorded launch
///   inputs (#192) — a guest/tenant attacker cannot set either field.
///   Residual risk (the explicit decision #192 asks for): a foreign HOST
///   operator launching a VM with these exact launch inputs (the platform
///   firmware image plus this app's cc_init_data as HOST_DATA) would also
///   match — closing that needs per-instance `chip_id` pinning, for which
///   no server-side record exists yet (follow-up #379). This gate lifts
///   the bar from "unforgeable by software" to "unforgeable without a
///   launch-capable SNP host presenting the recorded launch inputs".
///   Legacy descriptors pin only the first 32 of the 48 measurement bytes
///   ([`enclava_common::descriptor::FirmwareMeasurement::Legacy`]), which
///   is commensurately weaker for those apps, and
/// - the guest-committed `report_data` binds the TEE domain, the caller
///   nonce, the observed TLS leaf SPKI, and the TEE receipt key -- the same
///   values `verify_transition_receipt`/`verify_transition_attestation`
///   validated, so a self-consistent package fabricated without a genuine
///   TEE cannot satisfy this check.
fn verify_transition_snp_quote(
    attestation: &TransitionReceiptAttestation,
    receipt: &SignedReceiptResponse,
    recorded_identities: &[LaunchIdentity],
    pinned_chip: Option<&[u8; 64]>,
    now_unix_seconds: u64,
) -> Result<[u8; 64], TransitionQuoteError> {
    use enclava_verifier::{
        expected_report_data, parse_snp_report, verify_amd_certificate_chain,
        verify_amd_revocation, verify_snp_signature, verify_vcek_report_binding,
    };

    let quote = attestation
        .quote
        .as_ref()
        .ok_or(TransitionQuoteError::Missing)?;
    // Pre-decode length gate: base64 decoding allocates proportionally to
    // the submitted string, so bound the string length BEFORE decoding.
    // This keeps a repeated oversized submission from consuming memory and
    // CPU ahead of its inevitable rejection. The exact DER/report length
    // bounds are still enforced after decoding, below.
    let report_bytes =
        decode_bounded_quote_b64(&quote.report_b64, enclava_verifier::SNP_REPORT_BYTES)
            .ok_or(TransitionQuoteError::Malformed)?;
    if report_bytes.len() != enclava_verifier::SNP_REPORT_BYTES {
        return Err(TransitionQuoteError::Malformed);
    }
    // Bind the submitted quote bytes to the evidence hash the receipt
    // signed. The receipt's signature covers attestation_quote_sha256, so
    // this closes the gap where the caller submits evidence hash X in the
    // receipt while the API verifies an unrelated (genuine but different)
    // quote.
    let signed_evidence_hash = parse_hex32(
        "transition_receipt.payload.attestation_quote_sha256",
        receipt
            .payload
            .attestation_quote_sha256
            .as_deref()
            .unwrap_or(""),
    )
    .map_err(|_| TransitionQuoteError::Malformed)?;
    if Sha256::digest(&report_bytes).as_slice() != signed_evidence_hash.as_slice() {
        return Err(TransitionQuoteError::EvidenceMismatch);
    }

    let decode_cert = |field: &String| -> Result<Vec<u8>, TransitionQuoteError> {
        // Same pre-decode bound as the report: cap the b64 string length
        // before allocating decode output for it.
        let der = decode_bounded_quote_b64(field, MAX_QUOTE_CERTIFICATE_DER_BYTES)
            .ok_or(TransitionQuoteError::Malformed)?;
        if der.is_empty() || der.len() > MAX_QUOTE_CERTIFICATE_DER_BYTES {
            return Err(TransitionQuoteError::Malformed);
        }
        Ok(der)
    };
    let ark_der = decode_cert(&quote.ark_der_b64)?;
    let ask_der = decode_cert(&quote.ask_der_b64)?;
    let vcek_der = decode_cert(&quote.vcek_der_b64)?;

    // Anchor: only builtin AMD roots may authenticate the chain.
    let ark_sha256: [u8; 32] = Sha256::digest(&ark_der).into();
    if !BUILTIN_AMD_ARK_SHA256_PINS.contains(&ark_sha256) {
        return Err(TransitionQuoteError::UntrustedAnchor);
    }
    verify_amd_certificate_chain(&ark_der, &ask_der, &vcek_der, &ark_sha256)
        .map_err(|_| TransitionQuoteError::InvalidEvidence)?;

    // Revocation/validity gate (#115 follow-up): the chain being
    // well-signed is not sufficient when AMD has retired an ASK/VCEK or a
    // certificate has expired. The caller-submitted CRL must itself be
    // ARK-signed and fresh; `verify_amd_revocation` re-checks the ARK pin
    // before any RSA math, enforces the ARK/ASK/VCEK validity intervals at
    // `now_unix_seconds`, verifies the CRL signature and this/nextUpdate
    // window, and walks the revoked serials for the exact ASK and VCEK
    // under verification. Missing or stale collateral fails closed.
    let crl_der = decode_bounded_quote_b64(&quote.crl_der_b64, MAX_QUOTE_CRL_DER_BYTES)
        .ok_or(TransitionQuoteError::Malformed)?;
    if crl_der.is_empty() || crl_der.len() > MAX_QUOTE_CRL_DER_BYTES {
        return Err(TransitionQuoteError::Malformed);
    }
    verify_amd_revocation(
        &ark_der,
        &ask_der,
        &vcek_der,
        &crl_der,
        now_unix_seconds,
        TRANSITION_REVOCATION_MAX_AGE_SECONDS,
        &BUILTIN_AMD_ARK_SHA256_PINS,
    )
    .map_err(|_| TransitionQuoteError::RevocationRejected)?;

    let report = parse_snp_report(&report_bytes).map_err(|_| TransitionQuoteError::Malformed)?;
    // A debug-enabled guest is not confidential (the PSP hands its keys to a
    // debugger), so its receipt key is untrusted even with a valid chain.
    if snp_guest_policy_allows_debug(report.guest_policy) {
        return Err(TransitionQuoteError::DebugPolicy);
    }
    verify_snp_signature(&report, &vcek_der).map_err(|_| TransitionQuoteError::InvalidEvidence)?;
    verify_vcek_report_binding(&report, &vcek_der)
        .map_err(|_| TransitionQuoteError::InvalidEvidence)?;

    // Instance binding (#192): the report must come from one of the app's
    // recorded TEE launch identities, not merely from some genuine
    // production-policy AMD machine. HOST_DATA (the cc_init_data hash) and
    // the launch measurement are frozen at VM launch, so only a VM launched
    // with this app's recorded launch inputs can report them; both must
    // match the same identity (`LaunchIdentity::matches_report`), so a
    // partial match still fails closed. An app with no recorded identity
    // has nothing to bind to and fails closed as well, matching the
    // SNP-attested channel posture (`tee_attestation`). Residual risk: a
    // foreign host operator replaying these exact launch inputs is
    // indistinguishable here (chip_id pinning, follow-up #379); see the
    // fn doc for the full decision.
    if recorded_identities.is_empty() {
        return Err(TransitionQuoteError::NoRecordedIdentity);
    }
    if !recorded_identities
        .iter()
        .any(|identity| identity.matches_report(&report.host_data, &report.measurement))
    {
        return Err(TransitionQuoteError::IdentityMismatch);
    }

    // TEE chip pin (cap#379 hybrid, TOFU): the zero-chip guard and the pin
    // check. Ordering is contract — the identity mismatch above refuses
    // FIRST, so a wrong-identity quote never pins or re-pins anything.
    check_pinned_chip(&report.chip_id, pinned_chip)?;

    // The report_data binding reproduces the client-side
    // `tee_tls_report_data` contract: transcript hash over domain, nonce,
    // leaf SPKI, then a binding hash including the receipt key hash. The
    // verifier helper hashes the raw receipt public key itself, so decode it
    // from the signature-verified receipt envelope.
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&attestation.nonce)
        .or_else(|_| B64.decode(&attestation.nonce))
        .map_err(|_| TransitionQuoteError::Malformed)?
        .try_into()
        .map_err(|_| TransitionQuoteError::Malformed)?;
    let leaf_spki_sha256 = parse_hex32("leaf_spki_sha256", &attestation.leaf_spki_sha256)
        .map_err(|_| TransitionQuoteError::Malformed)?
        .try_into()
        .map_err(|_| TransitionQuoteError::Malformed)?;
    let receipt_pubkey: [u8; 32] = B64
        .decode(&receipt.receipt.pubkey)
        .map_err(|_| TransitionQuoteError::Malformed)?
        .try_into()
        .map_err(|_| TransitionQuoteError::Malformed)?;
    let origin = format!("https://{}", attestation.tee_domain);
    let expected = expected_report_data(&origin, &nonce, &leaf_spki_sha256, &receipt_pubkey)
        .map_err(|_| TransitionQuoteError::Malformed)?;
    if report.report_data != expected {
        return Err(TransitionQuoteError::InvalidEvidence);
    }

    Ok(report.chip_id)
}

/// The cap#379 pin arms, extracted for direct testing: a zero chip_id
/// never pins and never matches; a pinned chip pins the quote to it. The
/// identity arms in the gate refuse first (contract ordering).
fn check_pinned_chip(
    report_chip_id: &[u8; 64],
    pinned_chip: Option<&[u8; 64]>,
) -> Result<(), TransitionQuoteError> {
    if report_chip_id == &[0u8; 64] {
        return Err(TransitionQuoteError::ZeroChipId);
    }
    if let Some(pinned) = pinned_chip
        && report_chip_id != pinned
    {
        return Err(TransitionQuoteError::ChipChanged);
    }
    Ok(())
}

type UnlockModeError = (StatusCode, Json<serde_json::Value>);

fn unlock_database_error() -> UnlockModeError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error": "database error"})),
    )
}

fn unlock_transition_conflict(message: &'static str) -> UnlockModeError {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({ "error": message })),
    )
}

/// Fixed-shape rejection for the SNP quote gate: content-free reasons only
/// (`TransitionQuoteError::reason`).
fn quote_gate_error_response(error: TransitionQuoteError) -> UnlockModeError {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid transition_attestation",
            "field": "transition_attestation.quote",
            "reason": error.reason(),
        })),
    )
}

fn auto_unlock_disabled_error() -> UnlockModeError {
    crate::routes::apps::auto_unlock_disabled_response()
}

/// The cap#379 chip-change refusal: a deliberate 409 through its own
/// response, not the generic quote-gate 400 (a chip change is a refusal,
/// not a malformed request).
fn app_chip_pin_mismatch_response() -> UnlockModeError {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "app_chip_pin_mismatch",
            "reason": "the app's pinned TEE chip changed; clear the pin to re-pin on the next attested transition",
        })),
    )
}

/// Load the app's pinned TEE chip (cap#379), if any. A missing row is no
/// pin (the first attested contact pins — TOFU); a read error fails the
/// transition closed rather than pinning blind.
async fn load_app_tee_chip_pin(
    db: &sqlx::PgPool,
    app_id: Uuid,
) -> Result<Option<[u8; 64]>, UnlockModeError> {
    let pinned: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT chip_id FROM app_tee_chip_pins WHERE app_id = $1")
            .bind(app_id)
            .fetch_optional(db)
            .await
            .map_err(|_| unlock_database_error())?;
    pinned
        .map(|bytes| {
            <[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
                tracing::error!(
                    app = %app_id,
                    len = bytes.len(),
                    "stored TEE chip pin has an invalid length; refusing the transition"
                );
                app_chip_pin_mismatch_response()
            })
        })
        .transpose()
}

async fn reject_replayed_transition_receipt(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
    receipt_timestamp: DateTime<Utc>,
) -> Result<(), UnlockModeError> {
    let latest: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT max(receipt_timestamp) FROM unlock_transition_receipts WHERE app_id = $1",
    )
    .bind(app_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| unlock_database_error())?;

    if latest.is_some_and(|latest| receipt_timestamp <= latest) {
        return Err(unlock_transition_conflict("replayed transition_receipt"));
    }
    Ok(())
}

struct UnlockModeCommitRequest<'a> {
    org_id: Uuid,
    user_id: Uuid,
    app_name: &'a str,
    observed_authority: &'a crate::deploy::ExistingAppAuthoritySnapshot,
    source_deployment_id: Uuid,
    /// The TEE chip_id from the gate-verified quote (cap#379): the value the
    /// transition pins or refreshes inside this commit's transaction. The
    /// gate has already refused zero chip ids and pinned-chip mismatches;
    /// the commit re-checks the zero guard at the write point (fail closed).
    verified_chip_id: [u8; 64],
    requested: RequestedUnlockMode,
    receipt: &'a SignedReceiptResponse,
    transition_attestation: &'a TransitionReceiptAttestation,
    verified_receipt: &'a VerifiedTransitionReceipt,
    receipt_json: &'a serde_json::Value,
    deploy_id: Uuid,
    image_digest: Option<&'a str>,
    signed_workload_command: Option<&'a str>,
    signed_container_port: Option<i32>,
    signed_storage_paths: Option<&'a Vec<String>>,
    signing_artifacts: Option<&'a crate::signing_service::DeploymentSigningArtifacts>,
    signed_policy_artifact: Option<&'a crate::signing_service::SignedPolicyArtifact>,
    descriptor_platform_binding: &'a crate::signing_service::DescriptorPlatformBinding,
    log_encryption: Option<&'a LogEncryptionConfig>,
    api_signing_pubkey: &'a str,
    api_url: &'a str,
    attestation_config: Option<&'a enclava_engine::types::AttestationConfig>,
    signing_service_pubkey_hex: Option<&'a str>,
    signed_required: bool,
    fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims,
    /// Production passes the API client so supersession can stamp a
    /// generation whose StatefulSet write already landed. Tests pass None;
    /// they have no live cluster and do not exercise that crash window.
    kube_client: Option<&'a kube::Client>,
}

#[derive(Debug)]
struct CommittedUnlockModeTransition {
    app: App,
}

/// Lock and revalidate the accepted transition, then persist every
/// authoritative row as one unit.  The external signing work deliberately
/// happens before this helper so no network request holds the application row
/// lock; everything that can make the transition visible happens here.
async fn commit_unlock_mode_transition(
    pool: &sqlx::PgPool,
    request: UnlockModeCommitRequest<'_>,
) -> Result<CommittedUnlockModeTransition, UnlockModeError> {
    // Backstop under the deployment lane: even if admission above raced with
    // another writer, an auto target can never reach the committed rows.
    if request.requested == RequestedUnlockMode::Auto {
        return Err(auto_unlock_disabled_error());
    }
    let mut tx = pool.begin().await.map_err(|_| unlock_database_error())?;

    // Match every hosted authority writer's global lock order. The caller's
    // owner role, customer signing authority and app/runtime generation are
    // all re-read only after their respective lanes are held.
    crate::entitlements::lock_org_entitlement_lane(&mut tx, request.org_id)
        .await
        .map_err(|_| unlock_database_error())?;
    crate::signing_service::lock_org_signing_authority_lane(&mut tx, request.org_id)
        .await
        .map_err(|_| unlock_database_error())?;
    let current_role = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut tx,
        request.org_id,
        request.user_id,
    )
    .await?;
    crate::auth::scopes::require_owner_role(current_role)?;
    crate::deploy::lock_app_deployment_lane(&mut tx, request.observed_authority.app_id())
        .await
        .map_err(|_| unlock_database_error())?;

    // Check replay while holding the app lane but before comparing the
    // observed runtime snapshot. A concurrent successful transition changes
    // that snapshot, but a duplicate receipt should still have one stable,
    // bounded outcome: replay conflict.
    reject_replayed_transition_receipt(
        &mut tx,
        request.observed_authority.app_id(),
        request.verified_receipt.receipt_timestamp,
    )
    .await?;
    if !crate::deploy::lock_and_verify_existing_app_authority(
        &mut tx,
        request.observed_authority.app_id(),
        request.observed_authority,
    )
    .await
    .map_err(|_| unlock_database_error())?
    {
        return Err(unlock_transition_conflict(
            "app changed while unlock mode transition was validating; retry",
        ));
    }

    let locked_app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(request.observed_authority.app_id())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| unlock_database_error())?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;
    if locked_app.org_id != request.org_id || locked_app.name != request.app_name {
        return Err(unlock_transition_conflict(
            "app changed while unlock mode transition was validating; retry",
        ));
    }
    if let Some(error) = crate::routes::deployments::runtime_reapply_status_error(locked_app.status)
    {
        return Err(unlock_transition_conflict(error));
    }
    if crate::mutation_leases::desired_state_mutation_in_progress(
        &mut tx,
        request.observed_authority.app_id(),
    )
    .await
    .map_err(|_| unlock_database_error())?
    {
        return Err(unlock_transition_conflict(
            "app mutation already in progress",
        ));
    }

    let locked_current = current_mode(&locked_app);
    if !validate_transition(locked_current, request.requested) {
        return Err(unlock_transition_conflict("invalid unlock mode transition"));
    }
    let reverified = verify_transition_receipt(
        request.receipt,
        &locked_app,
        locked_current,
        request.requested,
    )
    .map_err(|_| {
        unlock_transition_conflict("app changed while unlock mode transition was validating; retry")
    })?;
    verify_transition_attestation(request.transition_attestation, &locked_app, &reverified)
        .map_err(|_| {
            unlock_transition_conflict(
                "app changed while unlock mode transition was validating; retry",
            )
        })?;

    let locked_containers: Vec<crate::models::AppContainer> = sqlx::query_as(
        "SELECT * FROM app_containers WHERE app_id = $1 ORDER BY is_primary DESC, id",
    )
    .bind(locked_app.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| unlock_database_error())?;
    let locked_primary = locked_containers
        .iter()
        .find(|container| container.is_primary)
        .ok_or_else(|| unlock_transition_conflict("app has no primary container"))?;
    if locked_primary.image_digest.as_deref() != request.image_digest {
        return Err(unlock_transition_conflict(
            "app runtime changed while unlock mode transition was validating; retry",
        ));
    }

    // Lock resources too so the apply snapshot is exactly the state accepted
    // by this transaction rather than a later concurrent edit.
    let resources: crate::models::AppResources =
        sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
            .bind(locked_app.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| unlock_database_error())?;
    crate::routes::deployments::enforce_authoritative_entitlement(
        &mut tx,
        request.org_id,
        &resources,
        false,
        // Revalidation of PERSISTED resources against live claim evidence:
        // a surviving sub-floor claim keeps operating (its LUKS header
        // exists), a missing/terminating one is a fresh format and must
        // meet the floor.
        request.fresh_volume_claims,
    )
    .await?;

    let source: (Uuid, String, Option<String>, serde_json::Value) = sqlx::query_as(
        "SELECT deployment.id, deployment.status::text,
                deployment.image_digest, deployment.spec_snapshot
           FROM deployments AS deployment
           JOIN deployment_apply_jobs AS apply_job
             ON apply_job.deployment_id = deployment.id
          WHERE deployment.app_id = $1
          ORDER BY apply_job.generation DESC
          LIMIT 1",
    )
    .bind(locked_app.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| unlock_database_error())?
    .ok_or_else(|| unlock_transition_conflict("app has no deployment generation"))?;
    if source.0 != request.source_deployment_id
        || matches!(source.1.as_str(), "pending" | "applying" | "watching")
        || source.2.as_deref() != request.image_digest
        || source
            .3
            .get("log_encryption")
            .cloned()
            .unwrap_or(serde_json::Value::Null)
            != serde_json::to_value(request.log_encryption).map_err(|_| unlock_database_error())?
    {
        return Err(unlock_transition_conflict(
            "deployment generation changed while unlock mode transition was validating; retry",
        ));
    }

    if request.signed_required && request.signing_artifacts.is_none() {
        return Err(unlock_transition_conflict(
            "current deployment authority requires signed artifacts",
        ));
    }
    if request.signing_artifacts.is_some() != request.signed_policy_artifact.is_some() {
        return Err(unlock_transition_conflict(
            "signed deployment authority is incomplete",
        ));
    }

    if let (Some(artifacts), Some(signed_policy_artifact)) =
        (request.signing_artifacts, request.signed_policy_artifact)
    {
        let image_digest = request.image_digest.ok_or((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "signed unlock-mode redeployment requires an existing digest-pinned primary image"
            })),
        ))?;
        let mut signed_locked_app = locked_app.clone();
        signed_locked_app.unlock_mode = request.requested.model_value();
        artifacts
            .validate_deployment_inputs(
                &signed_locked_app,
                image_digest,
                request.api_signing_pubkey,
                request.descriptor_platform_binding,
            )
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
        // #424 admission: a group-bearing signed descriptor is refused before
        // the first write of this transaction (the `UPDATE apps` further
        // below), so a rejection leaves the database byte-identical. The
        // transaction is already open: return the refusal and drop it.
        crate::routes::platform::admit_pod_supplemental_groups(
            artifacts.descriptor.pod_supplemental_groups.as_deref(),
            crate::routes::platform::pod_supplemental_groups_supported(),
        )
        .map_err(|admission| admission.refusal())?;
        artifacts
            .validate_customer_authority_in_tx(&mut tx)
            .await
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
        // Policy artifacts are produced by the off-cluster signing service,
        // so its key is the acceptance authority (cap#118 note: the trustee
        // policy key is a separate in-TEE authority, not a /sign producer).
        let policy_authority_pubkey_hex = request.signing_service_pubkey_hex.ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "platform signing-service pubkey required for signed deployment verification"
            })),
        ))?;
        artifacts
            .validate_signed_artifact(signed_policy_artifact, policy_authority_pubkey_hex)
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;

        let locked_profile = locked_primary
            .workload_security_profile
            .as_deref()
            .unwrap_or("restricted")
            .parse::<enclava_engine::types::WorkloadSecurityProfile>()
            .map_err(|_| {
                unlock_transition_conflict("stored workload security profile is invalid")
            })?;
        let signed_profile =
            crate::routes::deployments::signed_descriptor_profile(&artifacts.descriptor)
                .ok_or_else(|| {
                    crate::routes::deployments::signing_error_response(
                        crate::signing_service::SigningServiceError::Mismatch(
                            "workload_security_profile".to_string(),
                        ),
                        None,
                    )
                })?;
        if signed_profile != locked_profile {
            return Err(crate::routes::deployments::signing_error_response(
                crate::signing_service::SigningServiceError::Mismatch(
                    "workload_security_profile".to_string(),
                ),
                None,
            ));
        }
    }

    let result = sqlx::query(
        "UPDATE apps SET unlock_mode = $1::unlock_enum, updated_at = now() WHERE id = $2",
    )
    .bind(request.requested.db_value())
    .bind(locked_app.id)
    .execute(&mut *tx)
    .await
    .map_err(|_| unlock_database_error())?;
    if result.rows_affected() != 1 {
        return Err(unlock_database_error());
    }

    if request.signed_workload_command.is_some()
        || request.signed_container_port.is_some()
        || request.signed_storage_paths.is_some()
    {
        let result = sqlx::query(
            "UPDATE app_containers
             SET command = COALESCE($1, command),
                 port = COALESCE($2, port),
                 storage_paths = COALESCE($3, storage_paths)
             WHERE app_id = $4 AND is_primary = true",
        )
        .bind(request.signed_workload_command)
        .bind(request.signed_container_port)
        .bind(request.signed_storage_paths)
        .bind(locked_app.id)
        .execute(&mut *tx)
        .await
        .map_err(|_| unlock_database_error())?;
        if result.rows_affected() != 1 {
            return Err(unlock_database_error());
        }
    }

    let updated_app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
        .bind(locked_app.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| unlock_database_error())?;
    let containers: Vec<crate::models::AppContainer> = sqlx::query_as(
        "SELECT * FROM app_containers WHERE app_id = $1 ORDER BY is_primary DESC, id",
    )
    .bind(locked_app.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| unlock_database_error())?;

    // Repeat the signed cc-init render from the exact locked rows that will be
    // stored in the durable job. This is the final validation before any
    // unlock transition row becomes commit-visible.
    if let (Some(artifacts), Some(signed_policy_artifact)) =
        (request.signing_artifacts, request.signed_policy_artifact)
    {
        let attestation = request.attestation_config.ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "attestation runtime configuration required for signed deployment"
            })),
        ))?;
        let mut app_spec = crate::deploy::build_confidential_app_from_rows(
            &updated_app,
            request.deploy_id,
            attestation,
            request.api_signing_pubkey,
            request.api_url,
            &containers,
            &resources,
        )
        .map_err(|_| unlock_transition_conflict("stored workload runtime is invalid"))?;
        crate::deploy::set_primary_descriptor_runtime(&mut app_spec, &artifacts.descriptor);
        app_spec.workload_artifact_binding = Some(artifacts.binding());
        app_spec.log_encryption = request.log_encryption.cloned();
        crate::routes::deployments::select_local_signed_artifact_delivery(
            &mut app_spec.attestation,
        );
        app_spec.generated_agent_policy = Some(
            artifacts
                .generated_agent_policy(signed_policy_artifact)
                .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?,
        );
        // Accept either the modern render (with the log_encryption_json claim)
        // or, for artifacts signed before the claim existed, the legacy render
        // without it; a legacy match pins the app to the legacy byte layout.
        artifacts
            .validate_and_pin_cc_init_data_render(&mut app_spec)
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
    }

    let primary = containers
        .iter()
        .find(|container| container.is_primary)
        .ok_or_else(|| unlock_transition_conflict("app has no primary container"))?;
    let workload_security_profile = primary
        .workload_security_profile
        .as_deref()
        .unwrap_or("restricted");

    let spec_snapshot = serde_json::json!({
        "app_name": &updated_app.name,
        "namespace": &updated_app.namespace,
        "instance_id": &updated_app.instance_id,
        "unlock_mode": request.requested.api_value(),
        "source_generation": request.source_deployment_id,
        "image": &primary.image_ref,
        "image_digest": request.image_digest,
        "resolved_resources": {
            "cpu": &resources.cpu_limit,
            "memory": &resources.memory_limit,
            "storage": &resources.app_data_size,
            "tls_storage": &resources.tls_data_size,
        },
        "workload_security_profile": workload_security_profile,
        "transition": {
            "from": locked_current.api_value(),
            "to": request.requested.api_value(),
        },
        "signed_descriptor_core_hash": request
            .signing_artifacts
            .map(|artifacts| hex::encode(artifacts.descriptor_core_hash)),
        "log_encryption": request.log_encryption,
        "setup_state": crate::deployment_jobs::DEPLOYMENT_SETUP_ACCEPTED,
    });

    if let Some(client) = request.kube_client {
        crate::deploy::recover_unpublished_workload_spec(
            pool,
            client,
            locked_app.id,
            &locked_app.namespace,
            &locked_app.name,
            crate::deploy::PublicationRecoveryMode::BeforeSupersession,
        )
        .await
        .map_err(|error| {
            tracing::warn!(
                app_id = %locked_app.id,
                error = %error,
                "refusing unlock supersession until workload publication can be classified"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "live workload publication could not be verified; retry"
                })),
            )
        })?;
    } else if !cfg!(test) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "live workload publication could not be verified; retry"
            })),
        ));
    }
    crate::deploy::supersede_incomplete_deployments(&mut tx, locked_app.id)
        .await
        .map_err(|error| match error {
            crate::deploy::SupersedeDeploymentError::Busy => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "deployment mutation is still in progress"})),
            ),
            crate::deploy::SupersedeDeploymentError::Database(_) => unlock_database_error(),
        })?;
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, trigger, spec_snapshot, image_digest)
         VALUES ($1, $2, $3, 'api', $4, $5)",
    )
    .bind(request.deploy_id)
    .bind(request.org_id)
    .bind(locked_app.id)
    .bind(&spec_snapshot)
    .bind(request.image_digest)
    .execute(&mut *tx)
    .await
    .map_err(|_| unlock_database_error())?;

    let insert_receipt = sqlx::query(
        "INSERT INTO unlock_transition_receipts
            (app_id, deployment_id, from_mode, to_mode, receipt,
             receipt_pubkey_sha256, receipt_timestamp)
         VALUES ($1, $2, $3::unlock_enum, $4::unlock_enum, $5, $6, $7)",
    )
    .bind(locked_app.id)
    .bind(request.deploy_id)
    .bind(locked_current.db_value())
    .bind(request.requested.db_value())
    .bind(request.receipt_json)
    .bind(&reverified.pubkey_sha256_bytes)
    .bind(reverified.receipt_timestamp)
    .execute(&mut *tx)
    .await;
    if let Err(error) = insert_receipt {
        if error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref()
            == Some("23505")
        {
            return Err(unlock_transition_conflict("replayed transition_receipt"));
        }
        return Err(unlock_database_error());
    }

    if let (Some(artifacts), Some(signed)) =
        (request.signing_artifacts, request.signed_policy_artifact)
    {
        crate::signing_service::accept_signed_workload_artifacts(
            &mut tx,
            locked_app.id,
            request.deploy_id,
            artifacts,
            signed,
        )
        .await
        .map_err(|_| unlock_database_error())?;
    } else {
        crate::kbs::enqueue_signed_policy_revocation_if_active(&mut tx)
            .await
            .map_err(|_| unlock_database_error())?;
    }

    let apply_payload = crate::deployment_jobs::DeploymentApplyJobPayload::new(
        updated_app.clone(),
        crate::deploy::DeploymentApplySnapshot::new(containers.clone(), resources.clone()),
        request.attestation_config.cloned(),
        request.api_signing_pubkey.to_string(),
        request.api_url.to_string(),
        request.signing_artifacts.map(|_| request.deploy_id),
        request
            .signing_artifacts
            .map(|artifacts| artifacts.descriptor_core_hash),
        request.log_encryption.cloned(),
        false,
    );
    crate::deployment_jobs::insert_ready_job(
        &mut tx,
        request.deploy_id,
        request.deploy_id,
        &apply_payload,
        request.signed_required,
    )
    .await
    .map_err(|_| unlock_database_error())?;

    // Audit is part of acceptance, not best effort. Any audit failure aborts
    // the mode, receipt, runtime, deployment and artifact writes above.
    sqlx::query(
        "INSERT INTO audit_log (org_id, app_id, user_id, action, detail)
         VALUES ($1, $2, $3, 'app.unlock_mode.update', $4)",
    )
    .bind(request.org_id)
    .bind(locked_app.id)
    .bind(request.user_id)
    .bind(serde_json::json!({
        "from": locked_current.api_value(),
        "to": request.requested.api_value(),
        "deployment_id": request.deploy_id,
    }))
    .execute(&mut *tx)
    .await
    .map_err(|_| unlock_database_error())?;

    // TEE chip pin (cap#379): pin or refresh inside the same transaction as
    // the transition. The gate already refused zero chip ids and (against
    // the pre-transaction pin) changed chips; the write re-checks the zero
    // guard at the write point and re-reads the pin under the app lane, so
    // a pin written by a concurrent transition refuses here instead of
    // being silently overwritten.
    if request.verified_chip_id == [0u8; 64] {
        return Err(quote_gate_error_response(TransitionQuoteError::ZeroChipId));
    }
    let existing_pin: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT chip_id FROM app_tee_chip_pins WHERE app_id = $1")
            .bind(locked_app.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| unlock_database_error())?;
    if let Some(existing) = existing_pin.as_deref() {
        if existing != request.verified_chip_id {
            return Err(app_chip_pin_mismatch_response());
        }
        sqlx::query("UPDATE app_tee_chip_pins SET last_seen_at = now() WHERE app_id = $1")
            .bind(locked_app.id)
            .execute(&mut *tx)
            .await
            .map_err(|_| unlock_database_error())?;
    } else {
        sqlx::query("INSERT INTO app_tee_chip_pins (app_id, chip_id) VALUES ($1, $2)")
            .bind(locked_app.id)
            .bind(request.verified_chip_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|_| unlock_database_error())?;
    }

    tx.commit().await.map_err(|_| unlock_database_error())?;

    Ok(CommittedUnlockModeTransition { app: updated_app })
}

/// DELETE /apps/{name}/tee-chip-pin — the owner re-pin path (cap#379): clears
/// the app's pinned TEE chip so the NEXT attested unlock-mode transition
/// re-pins (the owner authorizes the re-pin; they never source a chip_id).
/// Owner-scoped, same authz family as `update_unlock_mode`.
pub async fn clear_tee_chip_pin(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_owner(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| unlock_database_error())?;
    // Match every hosted authority writer's global lock order (the
    // commit_unlock_mode_transition family): org entitlement lane, org
    // signing authority lane, THEN the membership row, THEN the app lane.
    // Taking the membership row before the org lanes would invert against
    // the signer rotation family, which holds the app lane while waiting
    // for the membership row — PostgreSQL would abort one of the two
    // transactions as a deadlock.
    crate::entitlements::lock_org_entitlement_lane(&mut tx, app.org_id)
        .await
        .map_err(|_| unlock_database_error())?;
    crate::signing_service::lock_org_signing_authority_lane(&mut tx, app.org_id)
        .await
        .map_err(|_| unlock_database_error())?;
    // Re-check the owner role inside the delete transaction (the commit
    // family's pattern): a membership removal that lands after the request
    // authenticated must not be able to clear the pin with a cached role.
    let current_role = crate::auth::scopes::lock_and_read_active_membership_role_in_tx(
        &mut tx,
        app.org_id,
        auth.user_id,
    )
    .await?;
    crate::auth::scopes::require_owner_role(current_role)?;
    crate::deploy::lock_app_deployment_lane(&mut tx, app.id)
        .await
        .map_err(|_| unlock_database_error())?;
    let cleared = clear_tee_chip_pin_core(&mut tx, app.id, app.org_id, auth.user_id).await?;
    if cleared.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "app has no pinned TEE chip",
                "reason": "the app pins on its next attested unlock-mode transition",
            })),
        ));
    };
    tx.commit().await.map_err(|_| unlock_database_error())?;

    Ok(Json(serde_json::json!({
        "app_name": app.name,
        "cleared": true,
    })))
}

/// The pin-clear core (cap#379): delete the pin row and record the audit
/// row inside the caller's transaction. Returns the cleared chip_id (hex
/// in the audit detail) or `None` when the app had no pin.
async fn clear_tee_chip_pin_core(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<Vec<u8>>, UnlockModeError> {
    let cleared: Option<Vec<u8>> =
        sqlx::query_scalar("DELETE FROM app_tee_chip_pins WHERE app_id = $1 RETURNING chip_id")
            .bind(app_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| unlock_database_error())?;
    let Some(cleared) = cleared else {
        return Ok(None);
    };
    // Audit is part of acceptance, not best effort.
    sqlx::query(
        "INSERT INTO audit_log (org_id, app_id, user_id, action, detail)
         VALUES ($1, $2, $3, 'app.tee_chip_pin.clear', $4)",
    )
    .bind(org_id)
    .bind(app_id)
    .bind(user_id)
    .bind(serde_json::json!({
        "cleared_chip_id": hex::encode(&cleared),
    }))
    .execute(&mut **tx)
    .await
    .map_err(|_| unlock_database_error())?;
    Ok(Some(cleared))
}

/// GET /apps/{name}/unlock/status -- ownership state (queried from TEE).
pub async fn unlock_status(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
) -> Result<Json<UnlockStatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_read(&auth)?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let domain = app.tee_domain.as_deref().unwrap_or(&app.domain);
    let tee_url = format!("https://{domain}/.well-known/confidential");

    // Tenant TEE endpoints serve self-signed RA-TLS leaves; only the
    // SNP-attested, SPKI-pinned channel authenticates them. Any failure is
    // reported as `ownership_state: null` — never an unauthenticated read.
    let tee_client = match crate::tee_attestation::attested_tee_channel(
        &app,
        &state.db,
        &state.kube_client,
        state
            .attestation
            .as_ref()
            .and_then(|config| config.amd_kds_base_url.as_deref()),
        // A read, not a decommission: the published-policy admission rules
        // (a withdrawn signer stays inadmissible here).
        crate::tee_attestation::TeeAdmission::Current,
    )
    .await
    {
        Ok(client) => Some(client),
        Err(error) => {
            tracing::warn!(
                app_id = %app.id,
                category = error.category(),
                reason = error.reason(),
                code = "unlock_status_attestation",
                "unlock status TEE channel failed attestation"
            );
            None
        }
    };
    let ownership_state = match tee_client {
        Some(client) => tee_ownership_state(&client, domain).await,
        None => None,
    };

    Ok(Json(UnlockStatusResponse {
        unlock_mode: format!("{:?}", app.unlock_mode).to_lowercase(),
        tee_url,
        ownership_state,
    }))
}

/// Fetch and parse the guest `ownership_state` over an attested channel.
/// Returns `None` on transport, non-2xx, or malformed responses.
async fn tee_ownership_state(client: &reqwest::Client, domain: &str) -> Option<String> {
    let status_url = format!("https://{domain}/.well-known/confidential/status");
    match client.get(&status_url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(v) => tee_ownership_state_from_value(&v),
            Err(_) => {
                tracing::warn!(
                    code = "unlock_status_malformed",
                    "unlock status TEE response was not JSON"
                );
                None
            }
        },
        Ok(resp) => {
            tracing::warn!(
                status = %resp.status(),
                code = "unlock_status_http",
                "unlock status TEE returned non-success status"
            );
            None
        }
        Err(_) => {
            tracing::warn!(
                code = "unlock_status_transport",
                "unlock status TEE request failed"
            );
            None
        }
    }
}

fn tee_ownership_state_from_value(value: &serde_json::Value) -> Option<String> {
    value
        .get("ownership_state")
        .or_else(|| value.get("state"))
        .and_then(|s| s.as_str())
        .map(String::from)
}

#[derive(Debug, Serialize)]
pub struct UnlockEndpointResponse {
    pub tee_url: String,
    pub unlock_endpoint: String,
    pub claim_endpoint: String,
    /// The org's current owner-signed keyring. `None` before the org has
    /// uploaded one.
    pub org_keyring: Option<crate::tee_attestation::SignedOrgKeyring>,
    /// The signed deployments this app's TEE may currently be running. The
    /// client verifies the keyring against its pinned org owner key and each
    /// descriptor against a deploy-authorized member of that keyring, then
    /// sends an ownership secret only to a TEE whose attested launch identity
    /// matches one. CAP is not trusted for this: both are evidence, not a
    /// verdict.
    pub signed_deployments: Vec<crate::tee_attestation::SignedDeployment>,
    /// True when the two fields above could not be loaded. They are then
    /// empty for a platform fault, not because the organization signed
    /// nothing, and the client says so instead of advising a redeploy.
    pub signed_evidence_unavailable: bool,
}

/// GET /apps/{name}/unlock/endpoint -- returns TEE URLs for direct unlock/claim.
pub async fn unlock_endpoint(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
) -> Result<Json<UnlockEndpointResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_app_read(&auth)?;

    let app: App = sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(auth.org_id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))?;

    let domain = app.tee_domain.as_deref().unwrap_or(&app.domain);
    let base = format!("https://{domain}/.well-known/confidential");

    // A storage failure keeps the URLs: readiness polling reads them and
    // never consumes the evidence. It is flagged, so a client that does need
    // the evidence reports a platform fault instead of "your organization
    // signed nothing" and a redeploy that would not help.
    let evidence = async {
        let signed_deployments =
            crate::tee_attestation::load_admissible_signed_deployments(&state.db, &app).await?;
        let org_keyring =
            crate::tee_attestation::load_current_signed_org_keyring(&state.db, app.org_id).await?;
        Ok::<_, crate::tee_attestation::TeeAttestError>((org_keyring, signed_deployments))
    };
    let evidence = evidence.await.map_err(|error| {
        tracing::warn!(
            app_id = %app.id,
            category = error.category(),
            reason = error.reason(),
            code = "unlock_endpoint_signed_evidence",
            "unlock endpoint could not load signed evidence"
        );
    });
    Ok(Json(unlock_endpoint_response(&base, evidence.ok())))
}

/// The endpoint answer for a TEE base URL. `evidence` is `None` when it
/// could not be loaded: the URLs are still returned and the fault is flagged.
fn unlock_endpoint_response(
    base: &str,
    evidence: Option<(
        Option<crate::tee_attestation::SignedOrgKeyring>,
        Vec<crate::tee_attestation::SignedDeployment>,
    )>,
) -> UnlockEndpointResponse {
    let signed_evidence_unavailable = evidence.is_none();
    let (org_keyring, signed_deployments) = evidence.unwrap_or_default();
    UnlockEndpointResponse {
        tee_url: base.to_string(),
        unlock_endpoint: format!("{base}/unlock"),
        claim_endpoint: format!("{base}/bootstrap/claim"),
        org_keyring,
        signed_deployments,
        signed_evidence_unavailable,
    }
}

/// PUT /apps/{name}/unlock/mode -- update CAP-owned unlock mode and re-apply manifests.
///
/// The owner password must never pass through this route. The CLI calls the
/// tenant TEE endpoint first to create/remove the sealed seed, then calls this
/// route with only the desired CAP deployment mode.
/// cap#380 follow-up (RA3/D4): the app row both unlock-mode routes load
/// through one function, so the real handler's and the pre-flight's
/// `app not found` / database-error semantics can never drift. The real
/// handler keeps calling it at its current position; its order, messages
/// and statuses are unchanged.
pub(crate) async fn load_unlock_app(
    db: &sqlx::PgPool,
    org_id: Uuid,
    app_name: &str,
) -> Result<App, UnlockModeError> {
    sqlx::query_as("SELECT * FROM apps WHERE org_id = $1 AND name = $2")
        .bind(org_id)
        .bind(app_name)
        .fetch_optional(db)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "database error"})),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "app not found"})),
        ))
}

/// The receipt- and attestation-independent reapply observation the real
/// handler and the pre-flight share (RA3/D4): the observed containers, the
/// observed resources and the source deployment generation checks that
/// gate a mode transition, extracted verbatim so the pre-flight runs the
/// same SQL and raises the same conflicts in the same order.
#[derive(Debug)]
pub(crate) struct UnlockReapplyObservation {
    pub image_digest: Option<String>,
    pub observed_resources: crate::models::AppResources,
    pub observed_authority: crate::deploy::ExistingAppAuthoritySnapshot,
    pub source_deployment_id: Uuid,
    pub log_encryption: Option<LogEncryptionConfig>,
}

pub(crate) async fn load_unlock_reapply_observation(
    db: &sqlx::PgPool,
    app: &App,
) -> Result<UnlockReapplyObservation, UnlockModeError> {
    let observed_containers: Vec<crate::models::AppContainer> = sqlx::query_as(
        "SELECT * FROM app_containers WHERE app_id = $1 ORDER BY is_primary DESC, id",
    )
    .bind(app.id)
    .fetch_all(db)
    .await
    .map_err(|_| unlock_database_error())?;
    let primary = observed_containers
        .iter()
        .find(|container| container.is_primary)
        .ok_or_else(|| unlock_transition_conflict("app has no primary container"))?;
    let image_digest = primary.image_digest.clone();
    let current_profile = primary
        .workload_security_profile
        .clone()
        .unwrap_or_else(|| "restricted".to_string());
    let observed_resources: crate::models::AppResources =
        sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
            .bind(app.id)
            .fetch_one(db)
            .await
            .map_err(|_| unlock_database_error())?;
    let observed_authority = crate::deploy::ExistingAppAuthoritySnapshot::new(
        app.updated_at,
        observed_containers,
        observed_resources.clone(),
    );
    let source: (Uuid, String, Option<String>, serde_json::Value) = sqlx::query_as(
        "SELECT deployment.id, deployment.status::text,
                deployment.image_digest, deployment.spec_snapshot
           FROM deployments AS deployment
           JOIN deployment_apply_jobs AS apply_job
             ON apply_job.deployment_id = deployment.id
          WHERE deployment.app_id = $1
          ORDER BY apply_job.generation DESC
          LIMIT 1",
    )
    .bind(app.id)
    .fetch_optional(db)
    .await
    .map_err(|_| unlock_database_error())?
    .ok_or_else(|| unlock_transition_conflict("app has no deployment generation"))?;
    if matches!(source.1.as_str(), "pending" | "applying" | "watching") {
        return Err(unlock_transition_conflict(
            "current deployment generation is still in progress",
        ));
    }
    if source.2.as_deref() != image_digest.as_deref() {
        return Err(unlock_transition_conflict(
            "current runtime does not match its deployment generation",
        ));
    }
    let resolved = source.3.get("resolved_resources").ok_or_else(|| {
        unlock_transition_conflict(
            "current deployment predates exact resource snapshots; deploy a current generation first",
        )
    })?;
    let exact_resource = |field: &str, expected: &str| {
        resolved.get(field).and_then(serde_json::Value::as_str) == Some(expected)
    };
    if !exact_resource("cpu", &observed_resources.cpu_limit)
        || !exact_resource("memory", &observed_resources.memory_limit)
        || !exact_resource("storage", &observed_resources.app_data_size)
        || !exact_resource("tls_storage", &observed_resources.tls_data_size)
    {
        return Err(unlock_transition_conflict(
            "current resource authority does not match its deployment generation",
        ));
    }
    if source
        .3
        .get("workload_security_profile")
        .and_then(serde_json::Value::as_str)
        != Some(current_profile.as_str())
    {
        return Err(unlock_transition_conflict(
            "current workload security profile does not match its deployment generation",
        ));
    }
    let log_encryption: Option<LogEncryptionConfig> = serde_json::from_value(
        source
            .3
            .get("log_encryption")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|_| unlock_transition_conflict("stored log encryption metadata is invalid"))?;
    let source_deployment_id = source.0;
    Ok(UnlockReapplyObservation {
        image_digest,
        observed_resources,
        observed_authority,
        source_deployment_id,
        log_encryption,
    })
}

/// cap#380 follow-up (D3): a client-state refusal answers HTTP 200 with
/// `allowed: false` and the real route's message as the `reason` — the
/// quote-gate and signing bodies carry their human-readable text under
/// `reason`/`detail`, the plain refusals under `error`.
fn preflight_refusal(
    error: UnlockModeError,
) -> Result<Json<UnlockModePreflightResponse>, UnlockModeError> {
    let (_status, body) = error;
    let reason = ["reason", "detail", "error"]
        .iter()
        .find_map(|key| body.0.get(key).and_then(serde_json::Value::as_str))
        .unwrap_or("unlock mode pre-flight refused")
        .to_string();
    Ok(Json(UnlockModePreflightResponse {
        allowed: false,
        reason: Some(reason),
    }))
}

/// cap#380 follow-up (D3, review round 1): the reapply observation and
/// the verify-only input validation can fail with EITHER a client-state
/// refusal (4xx: a generation still in progress, a digest or resource
/// mismatch, a signed-input mismatch) or a genuine internal failure (5xx:
/// database, server configuration). Only the first kind is an evaluation
/// result — the CLI reaches its refusal branch solely through a 200 —
/// while the second keeps the real route's error so admission and server
/// failures stay loud.
fn preflight_client_state_refusal(
    error: UnlockModeError,
) -> Result<Json<UnlockModePreflightResponse>, UnlockModeError> {
    if error.0.is_client_error() {
        preflight_refusal(error)
    } else {
        Err(error)
    }
}

/// cap#380 follow-up (D1-D7): the read-only unlock-mode pre-flight. The
/// CLI calls this before any TEE interaction, so a refusal lands while
/// the KBS-gated seed wrap is still in place ("no TEE session was opened
/// and no TEE changes were made" is then literally true).
///
/// Evaluates every receipt- and attestation-independent refusal the real
/// [`update_unlock_mode`] handler raises, through the same functions, in
/// the same order: mode parse, the auto-refusal, app load, app-status
/// conflict, transition validity, the unchanged case, the launch-identity
/// load and the no-recorded-identity refusal (the cause cap#380 itself
/// added), blob decode and the artifact-without-blobs refusal, storage
/// destinations (cap#448), the signed-deploy prerequisites, the
/// observed-container/generation/digest/resource/profile/log-encryption
/// conflicts, and the signed-artifact validation in verify-only mode.
/// NOT covered, stated as such: the receipt (presence, signature,
/// freshness, replay), the attestation, the SNP quote and its chip pin,
/// volume claims, lane waits, the commit and the kube apply.
///
/// Read-only by construction (D5): no lane take, no DB write, no kube
/// call, no signing-service request.
pub async fn update_unlock_mode_preflight(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<UnlockModePreflightRequest>,
) -> Result<Json<UnlockModePreflightResponse>, UnlockModeError> {
    scopes::require_owner(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;

    let requested = match RequestedUnlockMode::parse(&body.mode) {
        Ok(mode) => mode,
        Err(e) => {
            return preflight_refusal((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": e})),
            ));
        }
    };
    // Auto-unlock is hard-disabled: refuse any auto target before app reads
    // or attestation work, exactly as the real route does.
    if requested == RequestedUnlockMode::Auto {
        return preflight_refusal(auto_unlock_disabled_error());
    }
    // D2: an evaluation without the blobs is "less checked" and is not
    // offered. This is a request-shape refusal, not an evaluation result.
    if body.customer_descriptor_blob.is_none()
        || body.org_keyring_blob.is_none()
        || body.signed_policy_artifact.is_none()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "unlock mode preflight requires customer_descriptor_blob, org_keyring_blob and signed_policy_artifact"
            })),
        ));
    }

    let app = load_unlock_app(&state.db, auth.org_id, &app_name).await?;
    if let Some(error) = crate::routes::deployments::runtime_reapply_status_error(app.status) {
        return preflight_refusal(unlock_transition_conflict(error));
    }

    let current = current_mode(&app);
    if !validate_transition(current, requested) {
        return preflight_refusal((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "invalid unlock mode transition"})),
        ));
    }

    if current == requested {
        return Ok(Json(UnlockModePreflightResponse {
            allowed: true,
            reason: None,
        }));
    }

    // The launch-identity load and the no-recorded-identity refusal run
    // here (covered per D4); the chip-pin load and the quote verification
    // stay out — they are quote-dependent (RA3). A load error is an
    // internal failure and propagates exactly as the real route's 503.
    let recorded_identities =
        crate::tee_attestation::load_admissible_launch_identities(&state.db, &app)
            .await
            .map_err(|error| {
                tracing::warn!(
                    app = %app.id,
                    category = error.category(),
                    reason = error.reason(),
                    "recorded TEE launch identities unavailable for unlock-mode preflight"
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "launch identity unavailable" })),
                )
            })?;
    if recorded_identities.is_empty() {
        return preflight_refusal(quote_gate_error_response(
            TransitionQuoteError::NoRecordedIdentity,
        ));
    }

    let signing_artifacts = match crate::signing_service::decode_optional_blobs(
        body.customer_descriptor_blob.clone(),
        body.org_keyring_blob.clone(),
    ) {
        Ok(artifacts) => artifacts,
        Err(e) => {
            return preflight_refusal(crate::routes::deployments::signing_error_response(e, None));
        }
    };
    if body.signed_policy_artifact.is_some() && signing_artifacts.is_none() {
        return preflight_refusal(crate::routes::deployments::signing_error_response(
            crate::signing_service::SigningServiceError::ArtifactWithoutBlobs,
            None,
        ));
    }
    if let Some(artifacts) = signing_artifacts.as_ref()
        && let Err(error) =
            crate::deploy::validate_descriptor_storage_destinations(&artifacts.descriptor)
    {
        return preflight_refusal(
            crate::routes::deployments::descriptor_validation_error_response(error),
        );
    }
    let signed_required = crate::routes::deployments::customer_signed_deploy_required(
        state.attestation.as_ref(),
        state.signing_service.is_some() || state.require_customer_signed_policy_artifact,
    );
    if signed_required && signing_artifacts.is_none() {
        return preflight_refusal((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "signed unlock-mode redeployments require customer_descriptor_blob and org_keyring_blob; use a current enclava CLI to sign the updated deployment descriptor"
            })),
        ));
    }

    let observed = match load_unlock_reapply_observation(&state.db, &app).await {
        Ok(observed) => observed,
        // Review round 1: the observation's generation/digest/resource
        // conflicts are client-state refusals, not errors — wrap them so
        // the CLI's refusal branch (a 200) receives them; database
        // failures keep the real route's 5xx.
        Err(error) => return preflight_client_state_refusal(error),
    };
    let image_digest = observed.image_digest;

    if let Some(artifacts) = signing_artifacts.as_ref() {
        // Verify-only (D4): the same validation the real handler makes, and
        // nothing after it — no re-render, no signed-policy resolution, no
        // commit, no kube apply. Input mismatches are client-state
        // refusals (review round 1); configuration failures stay errors.
        let image_digest_ref = match image_digest.as_deref() {
            Some(digest) => digest,
            None => {
                return preflight_refusal((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "signed unlock-mode redeployment requires an existing digest-pinned primary image"
                    })),
                ));
            }
        };
        let mut signed_app = app.clone();
        signed_app.unlock_mode = requested.model_value();
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        let platform_binding = match crate::signing_service::descriptor_platform_binding_for(
            &state,
            &observed.observed_resources.memory_limit,
        )
        .map_err(|e| crate::routes::deployments::signing_error_response(e, None))
        {
            Ok(binding) => binding,
            Err(error) => return preflight_client_state_refusal(error),
        };
        if let Err(error) = artifacts
            .validate_deployment_inputs(
                &signed_app,
                image_digest_ref,
                &api_signing_pubkey,
                &platform_binding,
            )
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))
        {
            return preflight_client_state_refusal(error);
        }
    }

    Ok(Json(UnlockModePreflightResponse {
        allowed: true,
        reason: None,
    }))
}

pub async fn update_unlock_mode(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(app_name): Path<String>,
    Json(body): Json<UpdateUnlockModeRequest>,
) -> Result<Json<UpdateUnlockModeResponse>, (StatusCode, Json<serde_json::Value>)> {
    scopes::require_owner(&auth)?;
    scopes::require_scope(&auth, "apps:write")?;
    crate::routes::apps::ensure_management_write_allowed(&state, &auth).await?;

    let requested = RequestedUnlockMode::parse(&body.mode).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
    })?;
    // Auto-unlock is hard-disabled: refuse any auto target before app reads,
    // receipt verification, or attestation work. Auto->password transitions
    // (legacy migration) remain fully functional.
    if requested == RequestedUnlockMode::Auto {
        return Err(auto_unlock_disabled_error());
    }

    let app = load_unlock_app(&state.db, auth.org_id, &app_name).await?;
    if let Some(error) = crate::routes::deployments::runtime_reapply_status_error(app.status) {
        return Err(unlock_transition_conflict(error));
    }

    let current = current_mode(&app);
    if !validate_transition(current, requested) {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "invalid unlock mode transition"})),
        ));
    }

    if current == requested {
        return Ok(Json(UpdateUnlockModeResponse {
            app_name: app.name,
            unlock_mode: requested.api_value().to_string(),
            deployment_id: None,
            status: "unchanged".to_string(),
        }));
    }

    let receipt = body.transition_receipt.as_ref().ok_or((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "transition_receipt required for unlock mode change"
        })),
    ))?;
    let verified_receipt =
        verify_transition_receipt(receipt, &app, current, requested).map_err(|field| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid transition_receipt",
                    "field": field,
                })),
            )
        })?;
    // Server-side freshness window: without it, captured quote/receipt
    // pairs can be replayed once (monotonicity and the unique receipt
    // index only block reuse after the first consumption). Checked before
    // the SNP quote gate so a stale replay fails on a timestamp comparison
    // instead of burning the RSA chain + CRL walk first (#192).
    if !transition_receipt_is_fresh(verified_receipt.receipt_timestamp, Utc::now()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid transition_receipt",
                "field": "transition_receipt.payload.timestamp",
                "reason": "transition receipt outside freshness window",
            })),
        ));
    }
    let transition_attestation = body.transition_attestation.as_ref().ok_or((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "transition_attestation required for unlock mode change"
        })),
    ))?;
    verify_transition_attestation(transition_attestation, &app, &verified_receipt).map_err(
        |field| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid transition_attestation",
                    "field": field,
                })),
            )
        },
    )?;
    // Bind the transition quote to the app's recorded TEE instance identity
    // (#192): the report must match one of the launch identities the app's
    // admitted workload artifacts record — the same authority every
    // SNP-attested channel binds to (`tee_attestation`). This is what makes
    // the quote evidence about THIS app's instance instead of any genuine
    // production-policy AMD machine.
    let recorded_identities =
        crate::tee_attestation::load_admissible_launch_identities(&state.db, &app)
            .await
            .map_err(|error| {
                tracing::warn!(
                    app = %app.id,
                    category = error.category(),
                    reason = error.reason(),
                    "recorded TEE launch identities unavailable for unlock-mode transition"
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "launch identity unavailable" })),
                )
            })?;
    // Fail fast before the RSA chain + CRL walk when nothing could match:
    // the empty set is known here without any of the quote's expensive work
    // (the same posture `attest_teardown_channel` takes before connecting).
    if recorded_identities.is_empty() {
        return Err(quote_gate_error_response(
            TransitionQuoteError::NoRecordedIdentity,
        ));
    }
    // The app's pinned TEE chip (cap#379): loaded alongside the identities —
    // a read error fails the transition closed instead of pinning blind.
    let pinned_chip = load_app_tee_chip_pin(&state.db, app.id).await?;
    let verified_chip_id = verify_transition_snp_quote(
        transition_attestation,
        receipt,
        &recorded_identities,
        pinned_chip.as_ref(),
        quote_verification_now(),
    )
    .map_err(|error| match error {
        TransitionQuoteError::ChipChanged => app_chip_pin_mismatch_response(),
        other => quote_gate_error_response(other),
    })?;

    let signing_artifacts = crate::signing_service::decode_optional_blobs(
        body.customer_descriptor_blob.clone(),
        body.org_keyring_blob.clone(),
    )
    .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
    if body.signed_policy_artifact.is_some() && signing_artifacts.is_none() {
        return Err(crate::routes::deployments::signing_error_response(
            crate::signing_service::SigningServiceError::ArtifactWithoutBlobs,
            None,
        ));
    }
    if let Some(artifacts) = signing_artifacts.as_ref() {
        // cap#447 review thread 4729741686: refuse storage destinations at
        // or under the reserved /state/.enclava subtree here too — the
        // unlock reapply path rebuilds the workload from this descriptor,
        // so the same fail-closed rule must hold before any state is
        // rebuilt. Same carrier: deployment_validation_error + detail.
        crate::deploy::validate_descriptor_storage_destinations(&artifacts.descriptor)
            .map_err(crate::routes::deployments::descriptor_validation_error_response)?;
    }
    let signed_required = crate::routes::deployments::customer_signed_deploy_required(
        state.attestation.as_ref(),
        state.signing_service.is_some() || state.require_customer_signed_policy_artifact,
    );
    if signed_required && signing_artifacts.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "signed unlock-mode redeployments require customer_descriptor_blob and org_keyring_blob; use a current enclava CLI to sign the updated deployment descriptor"
            })),
        ));
    }

    let observed = load_unlock_reapply_observation(&state.db, &app).await?;
    let UnlockReapplyObservation {
        image_digest,
        observed_resources,
        observed_authority,
        source_deployment_id,
        log_encryption,
    } = observed;

    let mut signed_app = app.clone();
    signed_app.unlock_mode = requested.model_value();
    let deploy_id = signing_artifacts
        .as_ref()
        .map(|artifacts| artifacts.descriptor.deploy_id)
        .unwrap_or_else(Uuid::new_v4);
    let mut signed_policy_artifact = None;
    let mut signed_workload_command = None;
    let mut signed_container_port = None;
    let mut signed_storage_paths = None;
    let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
    if let Some(artifacts) = signing_artifacts.as_ref() {
        let image_digest_ref = image_digest.as_deref().ok_or((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "signed unlock-mode redeployment requires an existing digest-pinned primary image"
            })),
        ))?;
        artifacts
            .validate_deployment_inputs(
                &signed_app,
                image_digest_ref,
                &api_signing_pubkey,
                &crate::signing_service::descriptor_platform_binding_for(
                    &state,
                    &observed_resources.memory_limit,
                )
                .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?,
            )
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
        let workload_command = artifacts.descriptor.oci_runtime_spec.args.clone();
        signed_workload_command = crate::deploy::serialize_workload_command(&workload_command)
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "command serialization error"})),
                )
            })?;
        signed_container_port = crate::deploy::descriptor_primary_port(&artifacts.descriptor);
        signed_storage_paths = Some(crate::deploy::descriptor_storage_paths(
            &artifacts.descriptor,
        ));
        let attestation = state.attestation.as_ref().ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "signed deployment artifacts require attestation runtime configuration"
            })),
        ))?;
        let signing_service_pubkey_hex = attestation.signing_service_pubkey_hex.as_deref();
        let mut app_spec = crate::deploy::build_confidential_app(
            &state.db,
            &signed_app,
            deploy_id,
            attestation,
            &api_signing_pubkey,
            &state.api_url,
        )
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "stored workload runtime is invalid"})),
            )
        })?;
        crate::deploy::set_primary_descriptor_runtime(&mut app_spec, &artifacts.descriptor);
        let binding = artifacts.binding();
        app_spec.workload_artifact_binding = Some(binding.clone());
        app_spec.log_encryption = log_encryption.clone();

        let signed = crate::routes::deployments::resolve_signed_policy_artifact(
            &state,
            artifacts,
            body.signed_policy_artifact.clone(),
            signing_service_pubkey_hex,
            log_encryption.clone(),
            None,
        )
        .await?;
        app_spec.generated_agent_policy = Some(
            artifacts
                .generated_agent_policy(&signed)
                .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?,
        );
        crate::routes::deployments::select_local_signed_artifact_delivery(
            &mut app_spec.attestation,
        );
        // Accept either the modern render (with the log_encryption_json claim)
        // or, for artifacts signed before the claim existed, the legacy render
        // without it; a legacy match pins the app to the legacy byte layout.
        artifacts
            .validate_and_pin_cc_init_data_render(&mut app_spec)
            .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
        signed_policy_artifact = Some(signed);
    }

    let descriptor_platform_binding = crate::signing_service::descriptor_platform_binding_for(
        &state,
        &observed_resources.memory_limit,
    )
    .map_err(|e| crate::routes::deployments::signing_error_response(e, None))?;
    let receipt_json = serde_json::to_value(receipt).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "receipt serialization error"})),
        )
    })?;
    // Live claim evidence for the persisted resource sizes, computed
    // outside the commit transaction (no kube I/O under the lanes; none at
    // all for at/above-floor sizes). If app state changed since the read
    // that produced `observed_resources`, the commit's authority check
    // forces a retry that recomputes this.
    let fresh_volume_claims = crate::routes::deployments::fresh_volume_claims(
        &state.kube_client,
        &app,
        &observed_resources,
    )
    .await
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "volume provisioning state could not be verified; retry"})),
        )
    })?;

    let committed = commit_unlock_mode_transition(
        &state.db,
        UnlockModeCommitRequest {
            org_id: auth.org_id,
            user_id: auth.user_id,
            app_name: &app_name,
            observed_authority: &observed_authority,
            source_deployment_id,
            verified_chip_id,
            requested,
            receipt,
            transition_attestation,
            verified_receipt: &verified_receipt,
            receipt_json: &receipt_json,
            deploy_id,
            image_digest: image_digest.as_deref(),
            signed_workload_command: signed_workload_command.as_deref(),
            signed_container_port,
            signed_storage_paths: signed_storage_paths.as_ref(),
            signing_artifacts: signing_artifacts.as_ref(),
            signed_policy_artifact: signed_policy_artifact.as_ref(),
            descriptor_platform_binding: &descriptor_platform_binding,
            log_encryption: log_encryption.as_ref(),
            api_signing_pubkey: &api_signing_pubkey,
            api_url: &state.api_url,
            attestation_config: state.attestation.as_ref(),
            signing_service_pubkey_hex: state
                .attestation
                .as_ref()
                .and_then(|config| config.signing_service_pubkey_hex.as_deref()),
            signed_required,
            fresh_volume_claims,
            kube_client: Some(&state.kube_client),
        },
    )
    .await?;

    Ok(Json(UpdateUnlockModeResponse {
        app_name: committed.app.name,
        unlock_mode: requested.api_value().to_string(),
        deployment_id: Some(deploy_id),
        status: "deploying".to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
    };
    use chrono::Utc;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    /// Tests run without a platform release or attestation sidecar config, so
    /// the descriptor platform binding enforces only the canonical KBS path.
    static EMPTY_PLATFORM_BINDING: crate::signing_service::DescriptorPlatformBinding =
        crate::signing_service::DescriptorPlatformBinding::EMPTY;

    use super::{
        BUILTIN_AMD_ARK_SHA256_PINS, LaunchIdentity, ReceiptEnvelope, ReceiptPayloadView,
        RequestedUnlockMode, SignedReceiptResponse, TransitionQuoteError,
        TransitionReceiptAttestation, TransitionSnpQuote, UnlockModeCommitRequest,
        UnlockModePreflightRequest, auto_unlock_disabled_error, commit_unlock_mode_transition,
        preflight_client_state_refusal, snp_guest_policy_allows_debug,
        tee_ownership_state_from_value, transition_receipt_is_fresh, unlock_database_error,
        unlock_status, unlock_transition_conflict, update_unlock_mode_preflight,
        validate_transition, verify_transition_attestation, verify_transition_receipt,
        verify_transition_snp_quote,
    };
    use crate::models::{App, AppContainer, AppStatus, UnlockMode};

    fn test_app() -> App {
        App {
            id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            org_id: Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
            name: "demo".to_string(),
            namespace: "cap-demo".to_string(),
            instance_id: "instance-test-01".to_string(),
            tenant_id: "tenant-test".to_string(),
            service_account: "cap-demo-sa".to_string(),
            bootstrap_owner_pubkey_hash: "00".repeat(32),
            tenant_instance_identity_hash: "11".repeat(32),
            unlock_mode: UnlockMode::Password,
            domain: "demo.enclava.dev".to_string(),
            tee_domain: Some("demo.tee.enclava.dev".to_string()),
            custom_domain: None,
            status: AppStatus::Running,
            signer_identity_subject: None,
            signer_identity_issuer: None,
            signer_identity_set_at: None,
            signer_rotation_generation: 0,
            source_provider: None,
            source_repository: None,
            egress_allowlist: sqlx::types::Json(Vec::new()),
            egress_mode: "restricted".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn signed_transition_receipt(
        from_mode: &str,
        to_mode: &str,
        attestation_quote_sha256: &str,
        signing_key: &SigningKey,
    ) -> SignedReceiptResponse {
        signed_transition_receipt_for_app(
            test_app().id,
            "2026-04-28T12:00:00Z",
            from_mode,
            to_mode,
            attestation_quote_sha256,
            signing_key,
        )
    }

    fn signed_transition_receipt_for_app(
        app_id: Uuid,
        timestamp: &str,
        from_mode: &str,
        to_mode: &str,
        attestation_quote_sha256: &str,
        signing_key: &SigningKey,
    ) -> SignedReceiptResponse {
        let payload = ReceiptPayloadView {
            purpose: "enclava-unlock-receipt-v1".to_string(),
            app_id: app_id.to_string(),
            resource_path: None,
            from_mode: Some(from_mode.to_string()),
            to_mode: Some(to_mode.to_string()),
            attestation_quote_sha256: Some(attestation_quote_sha256.to_string()),
            new_value_sha256: None,
            timestamp: timestamp.to_string(),
        };
        let quote_hash_bytes = hex::decode(attestation_quote_sha256).unwrap();
        let payload_canonical_bytes = enclava_common::canonical::ce_v1_bytes(&[
            ("purpose", payload.purpose.as_bytes()),
            (
                "app_id",
                uuid::Uuid::parse_str(&payload.app_id).unwrap().as_bytes(),
            ),
            ("from_mode", from_mode.as_bytes()),
            ("to_mode", to_mode.as_bytes()),
            ("attestation_quote_sha256", quote_hash_bytes.as_slice()),
            ("timestamp", payload.timestamp.as_bytes()),
        ]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let signature = signing_key.sign(&payload_canonical_bytes);
        SignedReceiptResponse {
            operation: "unlock_mode_transition".to_string(),
            payload,
            receipt: ReceiptEnvelope {
                pubkey: B64.encode(pubkey),
                pubkey_sha256: hex::encode(Sha256::digest(pubkey)),
                payload_canonical_bytes: B64.encode(payload_canonical_bytes),
                signature: B64.encode(signature.to_bytes()),
            },
        }
    }

    fn transition_attestation(
        signing_key: &SigningKey,
        quote_hash: &str,
    ) -> TransitionReceiptAttestation {
        transition_attestation_for_domain("demo.tee.enclava.dev", signing_key, quote_hash)
    }

    fn transition_attestation_for_domain(
        tee_domain: &str,
        signing_key: &SigningKey,
        quote_hash: &str,
    ) -> TransitionReceiptAttestation {
        TransitionReceiptAttestation {
            tee_domain: tee_domain.to_string(),
            nonce: B64.encode([0x99; 32]),
            leaf_spki_sha256: "aa".repeat(32),
            receipt_pubkey_sha256: hex::encode(Sha256::digest(
                signing_key.verifying_key().to_bytes(),
            )),
            attestation_evidence_sha256: quote_hash.to_string(),
            quote: None,
        }
    }

    async fn database_test_pool() -> sqlx::PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let pool = sqlx::PgPool::connect(&database_url)
            .await
            .expect("connect unlock regression database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate unlock regression database");
        pool
    }

    struct UnlockTestFixture {
        app: App,
        user_id: Uuid,
        source_deployment_id: Uuid,
        authority: crate::deploy::ExistingAppAuthoritySnapshot,
    }

    async fn insert_unlock_test_app(pool: &sqlx::PgPool) -> UnlockTestFixture {
        let org_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let suffix = org_id.simple().to_string();
        let app_name = format!("unlock-{}", &suffix[..12]);
        sqlx::query(
            "INSERT INTO organizations (id, name, cust_slug)
             VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(format!("unlock-test-{suffix}"))
        .bind(&suffix[..8])
        .execute(pool)
        .await
        .expect("insert unlock test organization");
        sqlx::query(
            "INSERT INTO apps (
                id, org_id, name, namespace, instance_id, tenant_id,
                service_account, bootstrap_owner_pubkey_hash,
                tenant_instance_identity_hash, unlock_mode, domain, tee_domain,
                status
             )
             VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9,
                'auto'::unlock_enum, $10, $11, 'running'::app_status_enum
             )",
        )
        .bind(app_id)
        .bind(org_id)
        .bind(&app_name)
        .bind(format!("cap-{app_name}"))
        .bind(format!("instance-{suffix}"))
        .bind(&suffix[..8])
        .bind(format!("cap-{app_name}-sa"))
        .bind("11".repeat(32))
        .bind("22".repeat(32))
        .bind(format!("{app_name}.{}.enclava.dev", &suffix[..8]))
        .bind(format!("{app_name}.{}.tee.enclava.dev", &suffix[..8]))
        .execute(pool)
        .await
        .expect("insert unlock test app");
        sqlx::query(
            "INSERT INTO app_containers (
                id, app_id, name, image_ref, image_digest, command, port,
                storage_paths, is_primary
             )
             VALUES ($1, $2, 'web', $3, $4, $5, 8080, $6, true)",
        )
        .bind(Uuid::new_v4())
        .bind(app_id)
        .bind("ghcr.io/enclava-labs/test@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .bind("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .bind("[\"/bin/old\"]")
        .bind(vec!["/data".to_string()])
        .execute(pool)
        .await
        .expect("insert unlock test container");
        sqlx::query("INSERT INTO app_resources (app_id) VALUES ($1)")
            .bind(app_id)
            .execute(pool)
            .await
            .expect("insert unlock test resources");
        let app: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_one(pool)
            .await
            .expect("load unlock test app");
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, display_name) VALUES ($1, 'unlock actor')")
            .bind(user_id)
            .execute(pool)
            .await
            .expect("insert unlock test actor");
        sqlx::query(
            "INSERT INTO memberships (user_id, org_id, role)
             VALUES ($1, $2, 'owner'::role_enum)",
        )
        .bind(user_id)
        .bind(org_id)
        .execute(pool)
        .await
        .expect("insert unlock test owner membership");
        let containers: Vec<crate::models::AppContainer> = sqlx::query_as(
            "SELECT * FROM app_containers WHERE app_id = $1 ORDER BY is_primary DESC, id",
        )
        .bind(app_id)
        .fetch_all(pool)
        .await
        .expect("load unlock test containers");
        let resources: crate::models::AppResources =
            sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
                .bind(app_id)
                .fetch_one(pool)
                .await
                .expect("load unlock test resources");
        let source_deployment_id = Uuid::new_v4();
        let image_digest = containers[0]
            .image_digest
            .clone()
            .expect("unlock test digest");
        let mut tx = pool.begin().await.expect("begin unlock source generation");
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, spec_snapshot, image_digest
             ) VALUES ($1, $2, $3, 'api', $4, $5)",
        )
        .bind(source_deployment_id)
        .bind(org_id)
        .bind(app_id)
        .bind(serde_json::json!({
            "image": &containers[0].image_ref,
            "image_digest": &image_digest,
            "resolved_resources": {
                "cpu": &resources.cpu_limit,
                "memory": &resources.memory_limit,
                "storage": &resources.app_data_size,
                "tls_storage": &resources.tls_data_size,
            },
            "workload_security_profile": "restricted",
            "signed_descriptor_core_hash": null,
            "log_encryption": null,
            "setup_state": crate::deployment_jobs::DEPLOYMENT_SETUP_ACCEPTED,
        }))
        .bind(&image_digest)
        .execute(&mut *tx)
        .await
        .expect("insert unlock source deployment");
        let payload = crate::deployment_jobs::DeploymentApplyJobPayload::new(
            app.clone(),
            crate::deploy::DeploymentApplySnapshot::new(containers.clone(), resources.clone()),
            None,
            "test-api-key".to_string(),
            "https://api.example.test".to_string(),
            None,
            None,
            None,
            false,
        );
        crate::deployment_jobs::insert_ready_job(
            &mut tx,
            source_deployment_id,
            source_deployment_id,
            &payload,
            false,
        )
        .await
        .expect("insert unlock source job");
        sqlx::query(
            "UPDATE deployments
                SET status = 'healthy'::deploy_status_enum,
                    completed_at = clock_timestamp()
              WHERE id = $1",
        )
        .bind(source_deployment_id)
        .execute(&mut *tx)
        .await
        .expect("complete unlock source deployment");
        sqlx::query(
            "UPDATE deployment_apply_jobs
                SET state = 'completed', updated_at = clock_timestamp()
              WHERE deployment_id = $1",
        )
        .bind(source_deployment_id)
        .execute(&mut *tx)
        .await
        .expect("complete unlock source job");
        tx.commit().await.expect("commit unlock source generation");
        let authority =
            crate::deploy::ExistingAppAuthoritySnapshot::new(app.updated_at, containers, resources);
        UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        }
    }

    /// #424 T5/T3: a stable per-app snapshot of every table an unlock-mode
    /// transition writes, so a refused admission is provably
    /// byte-identical (rows are aggregated deterministically by id).
    async fn unlock_transition_row_snapshot(
        pool: &sqlx::PgPool,
        app_id: Uuid,
    ) -> serde_json::Value {
        let snapshot: sqlx::types::Json<serde_json::Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
                'unlock_mode', (SELECT unlock_mode::text FROM apps WHERE id = $1),
                'app_containers', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.id), '[]'::jsonb)
                                     FROM app_containers c WHERE c.app_id = $1),
                'app_resources', (SELECT to_jsonb(r) FROM app_resources r WHERE r.app_id = $1),
                'deployments', (SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]'::jsonb)
                                  FROM deployments d WHERE d.app_id = $1),
                'receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY t.id), '[]'::jsonb)
                               FROM unlock_transition_receipts t WHERE t.app_id = $1),
                'audit', (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.id), '[]'::jsonb)
                            FROM audit_log a WHERE a.app_id = $1),
                'jobs', (SELECT coalesce(jsonb_agg(to_jsonb(j) ORDER BY j.deployment_id, j.generation), '[]'::jsonb)
                           FROM deployment_apply_jobs j WHERE j.app_id = $1)
            )",
        )
        .bind(app_id)
        .fetch_one(pool)
        .await
        .expect("snapshot unlock transition rows");
        snapshot.0
    }

    async fn delete_unlock_test_org(pool: &sqlx::PgPool, org_id: Uuid) {
        sqlx::query("DELETE FROM audit_log WHERE org_id = $1")
            .bind(org_id)
            .execute(pool)
            .await
            .expect("delete unlock test audit rows");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(org_id)
            .execute(pool)
            .await
            .expect("delete unlock test organization");
    }

    /// The raw request blobs the unlock-mode pre-flight takes (cap#380
    /// follow-up D2): exactly the envelope strings `decode_optional_blobs`
    /// consumed above, plus the signed policy artifact as the string the
    /// route's request shape carries.
    #[derive(Clone)]
    struct UnlockPreflightTestBlobs {
        customer_descriptor_blob: String,
        org_keyring_blob: String,
        signed_policy_artifact: String,
    }

    fn test_signing_artifacts(
        app: &App,
        deploy_id: Uuid,
        image_digest: &str,
        api_signing_pubkey: &str,
    ) -> (
        crate::signing_service::DeploymentSigningArtifacts,
        crate::signing_service::SignedPolicyArtifact,
        UnlockPreflightTestBlobs,
    ) {
        test_signing_artifacts_with_pod_groups(
            app,
            deploy_id,
            image_digest,
            api_signing_pubkey,
            None,
            "auto",
            Vec::new(),
        )
    }

    /// #424 fixture variant: the signed descriptor carries
    /// `pod_supplemental_groups` (the contract-v1 shape), so the admission
    /// decision has something to refuse when the capability is off. The
    /// unlock mode is the REQUESTED one (validate_deployment_inputs compares
    /// the descriptor against the post-transition app shape). The mounts are
    /// the descriptor's oci_runtime_spec mounts (cap#448: a storage bind
    /// under the reserved /state/.enclava subtree is refused).
    #[allow(clippy::type_complexity)]
    fn test_signing_artifacts_with_pod_groups(
        app: &App,
        deploy_id: Uuid,
        image_digest: &str,
        api_signing_pubkey: &str,
        pod_supplemental_groups: Option<Vec<i64>>,
        unlock_mode: &str,
        mounts: Vec<serde_json::Value>,
    ) -> (
        crate::signing_service::DeploymentSigningArtifacts,
        crate::signing_service::SignedPolicyArtifact,
        UnlockPreflightTestBlobs,
    ) {
        let descriptor = serde_json::json!({
            "pod_supplemental_groups": pod_supplemental_groups,
            "independent_verification": true,
            "schema_version": "v1",
            "org_id": app.org_id,
            "org_slug": app.tenant_id,
            "app_id": app.id,
            "app_name": app.name,
            "deploy_id": deploy_id,
            "created_at": Utc::now(),
            "nonce": "01".repeat(32),
            "app_domain": app.domain,
            "tee_domain": app.tee_domain.as_deref().unwrap_or(&app.domain),
            "custom_domains": [],
            "namespace": app.namespace,
            "service_account": app.service_account,
            "identity_hash": app.tenant_instance_identity_hash,
            "image_ref": format!("ghcr.io/enclava-labs/test@{image_digest}"),
            "image_digest": image_digest,
            "signer_identity": {
                "subject": app.signer_identity_subject.as_deref().unwrap_or_default(),
                "issuer": app.signer_identity_issuer.as_deref().unwrap_or_default(),
            },
            "oci_runtime_spec": {
                "command": [enclava_engine::manifest::containers::ENCLAVA_WAIT_EXEC_PATH],
                "args": ["/usr/local/bin/test"],
                "env": [],
                "ports": [{"container_port": 8080, "protocol": "TCP"}],
                "mounts": mounts,
                "capabilities": {"add": [], "drop": []},
                "security_context": {
                    "run_as_user": 1000,
                    "run_as_group": 1000,
                    "read_only_root_fs": true,
                    "allow_privilege_escalation": false,
                    "privileged": false,
                },
                "resources": {"requests": [], "limits": []},
            },
            "sidecars": {
                "attestation_proxy_digest": format!("sha256:{}", "11".repeat(32)),
                "caddy_digest": format!("sha256:{}", "22".repeat(32)),
            },
            "api_signing_pubkey": api_signing_pubkey,
            "expected_firmware_measurement": "03".repeat(32),
            "expected_runtime_class": "kata-qemu-snp",
            "kbs_resource_path": format!(
                "default/{}-{}-owner/seed-encrypted",
                app.namespace, app.name
            ),
            "unlock_mode": unlock_mode,
            "policy_template_id": "enclava-kbs-policy-v1",
            "policy_template_sha256": "04".repeat(32),
            "platform_release_version": "cap-test",
            "expected_agent_policy_hash": "05".repeat(32),
            "expected_cc_init_data_hash": "06".repeat(32),
            "expected_kbs_policy_hash": "07".repeat(32),
        });
        // #128: decode_optional_blobs verifies customer signatures, so the
        // fixture signs both envelopes with a real test key.
        let deployer_key = ed25519_dalek::SigningKey::from_bytes(&[0x09; 32]);
        let owner_key = ed25519_dalek::SigningKey::from_bytes(&[0x0b; 32]);
        let descriptor_typed: enclava_common::descriptor::DeploymentDescriptor =
            serde_json::from_value(descriptor.clone()).expect("descriptor fixture");
        let keyring = crate::signing_service::TestOrgKeyring {
            org_id: app.org_id,
            version: 1,
            members: vec![
                crate::signing_service::TestKeyringMember {
                    user_id: Uuid::new_v4(),
                    pubkey: deployer_key.verifying_key().to_bytes(),
                    role: crate::signing_service::TestKeyringRole::Deployer,
                    added_at: Utc::now(),
                },
                // The keyring envelope must be signed by an Owner member
                // (#128: decode_optional_blobs verifies signatures at decode
                // time, including the owner-role check on the signing pubkey).
                crate::signing_service::TestKeyringMember {
                    user_id: Uuid::new_v4(),
                    pubkey: owner_key.verifying_key().to_bytes(),
                    role: crate::signing_service::TestKeyringRole::Owner,
                    added_at: Utc::now(),
                },
            ],
            updated_at: Utc::now(),
        };
        let descriptor_blob = serde_json::json!({
            "descriptor": descriptor,
            "signature": hex::encode(
                deployer_key
                    .sign(&enclava_common::descriptor::descriptor_canonical_bytes(
                        &descriptor_typed
                    ))
                    .to_bytes()
            ),
            "signing_key_id": "test-deployer-key",
            "signing_pubkey": hex::encode(deployer_key.verifying_key().to_bytes()),
        })
        .to_string();
        let keyring_blob = serde_json::json!({
            "keyring": serde_json::to_value(&keyring).expect("keyring fixture"),
            "signature": hex::encode(
                owner_key
                    .sign(&crate::signing_service::canonical_keyring_bytes_test(&keyring))
                    .to_bytes()
            ),
            "signing_pubkey": hex::encode(owner_key.verifying_key().to_bytes()),
        })
        .to_string();
        let artifacts = crate::signing_service::decode_optional_blobs(
            Some(descriptor_blob.clone()),
            Some(keyring_blob.clone()),
        )
        .expect("decode test signing artifacts")
        .expect("test signing artifacts present");
        let signed = serde_json::from_value(serde_json::json!({
            "metadata": {
                "app_id": app.id.to_string(),
                "deploy_id": deploy_id.to_string(),
                "descriptor_core_hash": hex::encode(artifacts.descriptor_core_hash),
                "descriptor_signing_pubkey": hex::encode(artifacts.descriptor_signing_pubkey),
                "platform_release_version": "cap-test",
                "policy_template_id": "enclava-kbs-policy-v1",
                "policy_template_sha256": "04".repeat(32),
                "agent_policy_sha256": "05".repeat(32),
                "genpolicy_version_pin": "test",
                "signed_at": Utc::now().to_rfc3339(),
                "key_id": "test",
            },
            "rego_text": "package test",
            "rego_sha256": "0c".repeat(32),
            "agent_policy_text": "{}",
            "agent_policy_sha256": "05".repeat(32),
            "signature": B64.encode([0x0d; 64]),
            "verify_pubkey_b64": B64.encode([0x0e; 32]),
        }))
        .expect("decode test signed policy artifact");
        let blobs = UnlockPreflightTestBlobs {
            customer_descriptor_blob: descriptor_blob,
            org_keyring_blob: keyring_blob,
            signed_policy_artifact: serde_json::to_string(&signed)
                .expect("serialize test signed policy artifact"),
        };
        (artifacts, signed, blobs)
    }

    /// The transition route's identity loader must include the ROLLBACK's
    /// source generation: while a replacement publication is unconfirmed,
    /// the app's live TEE is still the OLDER workload, so
    /// `load_admissible_launch_identities` must return that generation's
    /// identity and not only the newest publication's (cap#380 review
    /// round 1: the transition coverage gap).
    #[test]
    fn unlock_endpoint_keeps_its_urls_and_flags_unavailable_evidence() {
        let base = "https://tee.example.test/.well-known/confidential";
        let keyring = crate::tee_attestation::SignedOrgKeyring {
            keyring_payload: serde_json::json!({"version": 3}),
            signature: "aa".to_string(),
        };
        let deployment = crate::tee_attestation::SignedDeployment {
            descriptor_payload: serde_json::json!({"app_name": "demo"}),
            descriptor_signature: "bb".to_string(),
            descriptor_signing_key_id: "cli:test".to_string(),
        };

        // Loaded evidence is relayed as stored.
        let loaded = serde_json::to_value(super::unlock_endpoint_response(
            base,
            Some((Some(keyring), vec![deployment])),
        ))
        .unwrap();
        assert_eq!(
            loaded,
            serde_json::json!({
                "tee_url": base,
                "unlock_endpoint": format!("{base}/unlock"),
                "claim_endpoint": format!("{base}/bootstrap/claim"),
                "org_keyring": {"keyring_payload": {"version": 3}, "signature": "aa"},
                "signed_deployments": [{
                    "descriptor_payload": {"app_name": "demo"},
                    "descriptor_signature": "bb",
                    "descriptor_signing_key_id": "cli:test",
                }],
                "signed_evidence_unavailable": false,
            })
        );

        // An org that signed nothing is not a fault.
        let empty =
            serde_json::to_value(super::unlock_endpoint_response(base, Some((None, vec![]))))
                .unwrap();
        assert_eq!(empty["signed_evidence_unavailable"], false);
        assert_eq!(empty["org_keyring"], serde_json::Value::Null);

        // A storage fault still answers with the URLs readiness polling
        // needs, and says the evidence is missing for the platform's reasons.
        let faulted = serde_json::to_value(super::unlock_endpoint_response(base, None)).unwrap();
        assert_eq!(
            faulted,
            serde_json::json!({
                "tee_url": base,
                "unlock_endpoint": format!("{base}/unlock"),
                "claim_endpoint": format!("{base}/bootstrap/claim"),
                "org_keyring": null,
                "signed_deployments": [],
                "signed_evidence_unavailable": true,
            })
        );
    }

    /// cap#474: after a signer rotation without a redeploy, a deleting app
    /// still has exactly ONE admissible identity for its own teardown
    /// channel (the serving deployment's launch identity), while every
    /// current-mode consumer — the unlock transition / config-token loader,
    /// tenant-side signed-deployment verification, and the `unlock_status`
    /// read's channel — keeps seeing an empty set and failing closed with
    /// the exact live-502 reason.
    #[tokio::test]
    async fn teardown_admission_keeps_a_rotated_deleting_app_attestable() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap474_attest_admission").await;
        let fixture = insert_unlock_test_app(&pool).await;
        let app = &fixture.app;

        // The deleting stamp (the workload teardown the rotation stranded).
        sqlx::query(
            "UPDATE apps
                SET status = 'deleting'::app_status_enum,
                    workload_teardown_required = true
              WHERE id = $1",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("stamp the deleting teardown");

        // The serving generation: healthy deployment, real descriptor.
        let deploy_id = Uuid::new_v4();
        crate::kbs::tests::insert_test_deployment(
            &pool,
            app.org_id,
            app.id,
            deploy_id,
            "healthy",
            Utc::now(),
        )
        .await;
        crate::kbs::tests::set_test_setup_state(&pool, deploy_id, "accepted").await;
        let (artifacts, signed, _blobs) =
            test_signing_artifacts(app, deploy_id, "sha256:test-image", "");
        let descriptor_payload =
            serde_json::to_value(&artifacts.descriptor).expect("descriptor payload serializes");
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, $4, $5, 'test-key',
                       '{}'::jsonb, $6, $7)",
        )
        .bind(artifacts.descriptor_core_hash.to_vec())
        .bind(app.id)
        .bind(deploy_id)
        .bind(&descriptor_payload)
        .bind(vec![1_u8; 64])
        .bind(vec![2_u8; 64])
        .bind(serde_json::to_value(&signed).expect("signed policy serializes"))
        .execute(&pool)
        .await
        .expect("insert the serving workload artifact");
        crate::kbs::tests::insert_test_keyring_version(
            &pool,
            app.org_id,
            1,
            &[&hex::encode(artifacts.descriptor_signing_pubkey)],
        )
        .await;
        crate::kbs::tests::insert_test_job(
            &pool,
            app.org_id,
            app.id,
            deploy_id,
            deploy_id,
            Some((deploy_id, &signed)),
        )
        .await;

        // The rotation's withdrawal (0067's one-way trigger).
        sqlx::query(
            "INSERT INTO withdrawn_signer_artifacts (descriptor_core_hash, app_id)
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(artifacts.descriptor_core_hash.to_vec())
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("withdraw the serving artifact");

        // RED: every current-mode consumer sees nothing (D3.6).
        assert!(
            crate::tee_attestation::load_admissible_launch_identities(&pool, app)
                .await
                .expect("current-mode identities")
                .is_empty(),
            "unlock transitions and config tokens keep the current rules"
        );
        assert!(
            crate::tee_attestation::load_admissible_signed_deployments(&pool, app)
                .await
                .expect("current-mode signed deployments")
                .is_empty(),
            "tenant-side verification keeps the current rules"
        );
        // The live 502, in-process: `unlock_status`'s current-mode channel
        // refuses with the exact reason, before any kube I/O.
        {
            use axum::http::Request;
            use kube::client::Body;
            use tower::service_fn;
            let never_touched = kube::Client::new(
                service_fn(|_request: Request<Body>| async move {
                    Err::<axum::http::Response<Body>, std::io::Error>(std::io::Error::other(
                        "the empty admission set must fail before any kube I/O",
                    ))
                }),
                "default",
            );
            let error = crate::tee_attestation::attested_tee_channel(
                app,
                &pool,
                &never_touched,
                None,
                crate::tee_attestation::TeeAdmission::Current,
            )
            .await
            .expect_err("current mode must fail closed on a rotated deleting app");
            assert_eq!(
                error.reason(),
                "no signed deployment identity to bind TEE evidence"
            );
        }

        // GREEN: teardown mode returns exactly the serving identity.
        let identities = crate::tee_attestation::load_admissible_launch_identities_for_admission(
            &pool,
            app,
            crate::tee_attestation::TeeAdmission::Teardown,
        )
        .await
        .expect("teardown-mode identities");
        assert_eq!(
            identities,
            vec![artifacts.descriptor.launch_identity()],
            "the teardown channel binds exactly the serving deployment's identity"
        );
    }

    #[tokio::test]
    async fn transition_identity_loader_includes_the_older_live_generation() {
        let (_db_cleanup, pool) =
            crate::test_support::isolated_database_test_pool("cap192_transition_loader").await;
        let fixture = insert_unlock_test_app(&pool).await;
        let app = &fixture.app;

        // The older generation: the app's live, healthy workload. Its TEE is
        // the one a rollback transitions FROM.
        let older_deploy = Uuid::new_v4();
        crate::kbs::tests::insert_test_deployment(
            &pool,
            app.org_id,
            app.id,
            older_deploy,
            "healthy",
            Utc::now(),
        )
        .await;
        crate::kbs::tests::set_test_setup_state(&pool, older_deploy, "accepted").await;

        // The newer generation: an unconfirmed publication (failed
        // deployment, workload published) — required teardown authority
        // until it is superseded, exactly like the pinned-intermediate
        // kbs fixtures.
        let newer_deploy = Uuid::new_v4();
        crate::kbs::tests::insert_test_deployment(
            &pool,
            app.org_id,
            app.id,
            newer_deploy,
            "failed",
            Utc::now() + chrono::Duration::seconds(1),
        )
        .await;
        crate::kbs::tests::set_test_setup_state(&pool, newer_deploy, "accepted").await;
        crate::kbs::tests::mark_test_workload_published(&pool, newer_deploy).await;

        let mut expected_identities = Vec::new();
        for (deploy_id, cc_init_data) in
            [(older_deploy, [0x06_u8; 32]), (newer_deploy, [0x16_u8; 32])]
        {
            let (mut artifacts, signed, _blobs) =
                test_signing_artifacts(app, deploy_id, "sha256:test-image", "");
            artifacts.descriptor.expected_cc_init_data_hash = cc_init_data;
            let descriptor_payload =
                serde_json::to_value(&artifacts.descriptor).expect("descriptor payload serializes");
            sqlx::query(
                "INSERT INTO workload_artifacts (
                     descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                     descriptor_signature, descriptor_signing_key_id,
                     org_keyring_payload, org_keyring_signature,
                     signed_policy_artifact
                 ) VALUES ($1, $2, $3, $4, $5, 'test-key',
                           '{}'::jsonb, $6, $7)",
            )
            .bind(artifacts.descriptor_core_hash.to_vec())
            .bind(app.id)
            .bind(deploy_id)
            .bind(&descriptor_payload)
            .bind(vec![1_u8; 64])
            .bind(vec![2_u8; 64])
            .bind(serde_json::to_value(&signed).expect("signed artifact serializes"))
            .execute(&pool)
            .await
            .expect("insert transition loader workload artifact");

            // The candidate eligibility mirrors the verifier's deploy
            // authority: the artifact's signing key must be a member of the
            // org's latest keyring. Both generations sign with the same
            // deterministic test deployer key, so one version covers both.
            if expected_identities.is_empty() {
                crate::kbs::tests::insert_test_keyring_version(
                    &pool,
                    app.org_id,
                    1,
                    &[&hex::encode(artifacts.descriptor_signing_pubkey)],
                )
                .await;
            }
            crate::kbs::tests::insert_test_job(
                &pool,
                app.org_id,
                app.id,
                deploy_id,
                deploy_id,
                Some((deploy_id, &signed)),
            )
            .await;
            expected_identities.push(artifacts.descriptor.launch_identity());
        }

        let identities = crate::tee_attestation::load_admissible_launch_identities(&pool, app)
            .await
            .expect("load the app's admissible launch identities");
        assert_eq!(
            identities,
            vec![expected_identities[0].clone()],
            "the running app's newest operation is the healthy live workload: the loader              must return exactly the identity the live TEE (and any mode-transition              rollback source) attests"
        );

        // A newer generation, first as an ACTIVE handoff ('applying': the
        // replacement is published but unconfirmed — both generations can
        // still be serving), then as a failed publication. Pin the loader's
        // answer in BOTH states so the semantics cannot drift silently: the
        // transition route's quote binding follows the workload(s) the
        // Service can actually still hit.
        let newer_deploy = Uuid::new_v4();
        crate::kbs::tests::insert_test_deployment(
            &pool,
            app.org_id,
            app.id,
            newer_deploy,
            "failed",
            Utc::now() + chrono::Duration::seconds(1),
        )
        .await;
        crate::kbs::tests::set_test_setup_state(&pool, newer_deploy, "accepted").await;
        crate::kbs::tests::mark_test_workload_published(&pool, newer_deploy).await;
        let (mut newer_artifacts, newer_signed, _newer_blobs) =
            test_signing_artifacts(app, newer_deploy, "sha256:test-image-2", "");
        newer_artifacts.descriptor.expected_cc_init_data_hash = [0x16_u8; 32];
        let newer_payload = serde_json::to_value(&newer_artifacts.descriptor)
            .expect("newer descriptor payload serializes");
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, $4, $5, 'test-key',
                       '{}'::jsonb, $6, $7)",
        )
        .bind(newer_artifacts.descriptor_core_hash.to_vec())
        .bind(app.id)
        .bind(newer_deploy)
        .bind(&newer_payload)
        .bind(vec![1_u8; 64])
        .bind(vec![2_u8; 64])
        .bind(serde_json::to_value(&newer_signed).expect("signed artifact serializes"))
        .execute(&pool)
        .await
        .expect("insert the failed publication's workload artifact");
        crate::kbs::tests::insert_failed_apply_job(
            &pool,
            app.org_id,
            app.id,
            newer_deploy,
            &newer_signed,
            6,
        )
        .await;
        // Active handoff: the newer generation is nonterminal with a LIVE
        // apply job (the nonterminal-status guard requires a job in
        // setup_pending/setting_up/pending/running). The rank-1 operation
        // is the replacement itself. Pin what the loader returns while
        // BOTH generations can still be serving.
        sqlx::query(
            "UPDATE deployment_apply_jobs \
                 SET state = 'running', lock_token = gen_random_uuid(), \
                     locked_until = clock_timestamp() + interval '1 minute', \
                     last_error_code = NULL \
               WHERE deployment_id = $1",
        )
        .bind(newer_deploy)
        .execute(&pool)
        .await
        .expect("make the newer job live");
        sqlx::query("UPDATE deployments SET status = 'applying'::deploy_status_enum WHERE id = $1")
            .bind(newer_deploy)
            .execute(&pool)
            .await
            .expect("activate the newer deployment");
        let newer_identity = newer_artifacts.descriptor.launch_identity();
        let identities_during_handoff =
            crate::tee_attestation::load_admissible_launch_identities(&pool, app)
                .await
                .expect("load identities during the active handoff");
        assert_eq!(
            identities_during_handoff.len(),
            2,
            "during an active handoff both generations can still be serving, so BOTH \
             identities must be admissible: {identities_during_handoff:?}"
        );
        assert!(
            identities_during_handoff.contains(&expected_identities[0]),
            "the older live workload's identity stays admissible during the handoff"
        );
        assert!(
            identities_during_handoff.contains(&newer_identity),
            "the applying replacement's identity is admissible during the handoff"
        );

        // The handoff resolves as a failed publication: flip the newer
        // deployment to failed (and its job out of the live states) and
        // re-load.
        sqlx::query("UPDATE deployments SET status = 'failed'::deploy_status_enum WHERE id = $1")
            .bind(newer_deploy)
            .execute(&pool)
            .await
            .expect("fail the newer deployment");
        sqlx::query(
            "UPDATE deployment_apply_jobs \
                 SET state = 'failed', lock_token = NULL, locked_until = NULL, \
                     last_error_code = 'deployment_apply_failed' \
               WHERE deployment_id = $1",
        )
        .bind(newer_deploy)
        .execute(&pool)
        .await
        .expect("settle the newer job");

        let identities_after_failure =
            crate::tee_attestation::load_admissible_launch_identities(&pool, app)
                .await
                .expect("reload the app's admissible launch identities");
        assert_eq!(
            identities_after_failure,
            vec![expected_identities[0].clone()],
            "the newest operation failed, but the app still runs the older workload: the \
             loader keeps returning that live TEE's identity — the transition route (and a \
             mode rollback) still binds its quote to the source generation"
        );

        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[test]
    fn parses_public_unlock_mode_names() {
        assert_eq!(
            RequestedUnlockMode::parse("auto-unlock").unwrap(),
            RequestedUnlockMode::Auto
        );
        assert_eq!(
            RequestedUnlockMode::parse("auto").unwrap(),
            RequestedUnlockMode::Auto
        );
        assert_eq!(
            RequestedUnlockMode::parse("password").unwrap(),
            RequestedUnlockMode::Password
        );
        assert!(RequestedUnlockMode::parse("manual").is_err());
    }

    #[test]
    fn permits_only_supported_unlock_mode_transitions() {
        assert!(validate_transition(
            RequestedUnlockMode::Password,
            RequestedUnlockMode::Auto
        ));
        assert!(validate_transition(
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password
        ));
        assert!(validate_transition(
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Auto
        ));
        assert!(validate_transition(
            RequestedUnlockMode::Password,
            RequestedUnlockMode::Password
        ));
    }

    #[test]
    fn verifies_unlock_mode_transition_receipt_signature_and_payload() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let quote_hash = "ab".repeat(32);
        let receipt = signed_transition_receipt("password", "auto", &quote_hash, &signing_key);
        let verified = verify_transition_receipt(
            &receipt,
            &test_app(),
            RequestedUnlockMode::Password,
            RequestedUnlockMode::Auto,
        )
        .expect("receipt verifies");
        assert_eq!(
            verified.pubkey_sha256_bytes,
            Sha256::digest(signing_key.verifying_key().to_bytes()).to_vec()
        );
        let attestation = transition_attestation(&signing_key, &quote_hash);
        verify_transition_attestation(&attestation, &test_app(), &verified).unwrap();
    }

    #[test]
    fn rejects_unlock_mode_transition_receipt_for_wrong_mode() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let receipt = signed_transition_receipt("auto", "password", &"ab".repeat(32), &signing_key);
        assert_eq!(
            verify_transition_receipt(
                &receipt,
                &test_app(),
                RequestedUnlockMode::Password,
                RequestedUnlockMode::Auto,
            )
            .unwrap_err(),
            "transition_receipt.payload.from_mode"
        );
    }

    #[test]
    fn rejects_unlock_mode_transition_receipt_bad_signature() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let mut receipt =
            signed_transition_receipt("password", "auto", &"ab".repeat(32), &signing_key);
        receipt.receipt.signature = B64.encode([0x55; 64]);
        assert_eq!(
            verify_transition_receipt(
                &receipt,
                &test_app(),
                RequestedUnlockMode::Password,
                RequestedUnlockMode::Auto,
            )
            .unwrap_err(),
            "transition_receipt.signature"
        );
    }

    #[test]
    fn rejects_transition_attestation_for_wrong_receipt_key() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let other_key = SigningKey::from_bytes(&[8; 32]);
        let quote_hash = "ab".repeat(32);
        let receipt = signed_transition_receipt("password", "auto", &quote_hash, &signing_key);
        let verified = verify_transition_receipt(
            &receipt,
            &test_app(),
            RequestedUnlockMode::Password,
            RequestedUnlockMode::Auto,
        )
        .unwrap();
        let attestation = transition_attestation(&other_key, &quote_hash);
        assert_eq!(
            verify_transition_attestation(&attestation, &test_app(), &verified).unwrap_err(),
            "transition_attestation.receipt_pubkey_sha256"
        );
    }

    /// Decoded fields of the prove-it-live fixture bundle: a real VCEK-signed
    /// Genoa SNP report, its AMD chain (ARK byte-matches the builtin Genoa
    /// root the CLI pins), the recorded nonce, TLS leaf SPKI hash, and the
    /// attested receipt key.
    struct LiveQuoteFixture {
        report: Vec<u8>,
        ark_der: Vec<u8>,
        ask_der: Vec<u8>,
        vcek_der: Vec<u8>,
        crl_der: Vec<u8>,
        nonce: [u8; 32],
        leaf_spki_sha256: [u8; 32],
        receipt_pubkey: [u8; 32],
        tee_domain: String,
    }

    fn live_quote_fixture() -> LiveQuoteFixture {
        let encoded =
            include_str!("../../../enclava-verifier/tests/fixtures/prove-it-live.bundle.b64")
                .bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect::<Vec<_>>();
        let bundle = B64.decode(encoded).expect("decode prove-it-live bundle");
        let records = enclava_common::canonical::ce_v1_decode(&bundle)
            .expect("parse prove-it-live bundle")
            .into_iter()
            .map(|record| (record.label.to_string(), record.value.to_vec()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let snp_report = records
            .get("snp_report")
            .expect("bundle snp report")
            .clone();
        let endorsements = records
            .get("amd_endorsements")
            .expect("bundle endorsements")
            .clone();
        let endorsement_records = enclava_common::canonical::ce_v1_decode(&endorsements)
            .expect("parse bundle endorsements")
            .into_iter()
            .map(|record| (record.label.to_string(), record.value.to_vec()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let field = |name: &str| {
            endorsement_records
                .get(name)
                .expect("endorsement field")
                .clone()
        };
        let leaf_spki_sha256 = enclava_verifier::tls_leaf_spki_sha256(
            records.get("tls_leaf_der").expect("bundle TLS leaf"),
        )
        .expect("bundle TLS leaf SPKI hash");

        LiveQuoteFixture {
            report: snp_report,
            ark_der: field("ark_der"),
            ask_der: field("ask_der"),
            vcek_der: field("vcek_der"),
            crl_der: field("crl_der"),
            nonce: records
                .get("challenge_nonce")
                .expect("bundle nonce")
                .as_slice()
                .try_into()
                .expect("32-byte nonce"),
            leaf_spki_sha256,
            receipt_pubkey: records
                .get("proxy_receipt_public_key")
                .expect("bundle receipt key")
                .as_slice()
                .try_into()
                .expect("32-byte receipt key"),
            tee_domain: "prove-it-independent-dev.e72a13df.dev.enclava.work".to_string(),
        }
    }

    fn live_quote_attestation(fixture: &LiveQuoteFixture) -> TransitionReceiptAttestation {
        TransitionReceiptAttestation {
            tee_domain: fixture.tee_domain.clone(),
            nonce: URL_SAFE_NO_PAD.encode(fixture.nonce),
            leaf_spki_sha256: hex::encode(fixture.leaf_spki_sha256),
            receipt_pubkey_sha256: hex::encode(Sha256::digest(fixture.receipt_pubkey)),
            attestation_evidence_sha256: hex::encode(Sha256::digest(&fixture.report)),
            quote: Some(TransitionSnpQuote {
                report_b64: B64.encode(&fixture.report),
                ark_der_b64: B64.encode(&fixture.ark_der),
                ask_der_b64: B64.encode(&fixture.ask_der),
                vcek_der_b64: B64.encode(&fixture.vcek_der),
                crl_der_b64: B64.encode(&fixture.crl_der),
            }),
        }
    }

    fn live_quote_receipt(fixture: &LiveQuoteFixture) -> SignedReceiptResponse {
        // A receipt whose envelope carries exactly the attested TEE receipt
        // key. `verify_transition_snp_quote` binds report_data to this key,
        // so the envelope must hold the fixture's public key bytes (deriving
        // a SigningKey from them would produce an unrelated key).
        SignedReceiptResponse {
            operation: "unlock_mode_transition".to_string(),
            payload: ReceiptPayloadView {
                purpose: "enclava-unlock-receipt-v1".to_string(),
                app_id: test_app().id.to_string(),
                resource_path: None,
                from_mode: Some("password".to_string()),
                to_mode: Some("auto".to_string()),
                attestation_quote_sha256: Some(hex::encode(Sha256::digest(&fixture.report))),
                new_value_sha256: None,
                timestamp: "2026-04-28T12:00:00Z".to_string(),
            },
            receipt: ReceiptEnvelope {
                pubkey: B64.encode(fixture.receipt_pubkey),
                pubkey_sha256: hex::encode(Sha256::digest(fixture.receipt_pubkey)),
                payload_canonical_bytes: B64.encode([0u8; 64]),
                signature: B64.encode([0u8; 64]),
            },
        }
    }

    /// A recorded launch identity exactly matching the live fixture's
    /// report: the app's TEE instance as its signed descriptor records it
    /// (HOST_DATA = the cc_init_data hash, plus the full launch measurement).
    fn live_quote_identity(fixture: &LiveQuoteFixture) -> LaunchIdentity {
        let report =
            enclava_verifier::parse_snp_report(&fixture.report).expect("fixture SNP report parses");
        LaunchIdentity {
            expected_cc_init_data_hash: report.host_data,
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                report.measurement,
            ),
        }
    }

    /// Trusted time for the prove-it-live fixture: the capture time
    /// recorded by `enclava-verifier`'s `live_bundle.rs` (2026-08-04
    /// 12:00:00 UTC), inside the bundle CRL's this/nextUpdate window.
    const LIVE_QUOTE_TRUSTED_TIME_UNIX: u64 = 1_785_844_800;

    #[test]
    fn verifies_transition_snp_quote_from_live_vcek_signed_report() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        verify_transition_snp_quote(
            &attestation,
            &receipt,
            &[live_quote_identity(&fixture)],
            None,
            LIVE_QUOTE_TRUSTED_TIME_UNIX,
        )
        .expect("live VCEK-signed SNP quote with matching binding verifies");
    }

    /// Regression (#192): a genuine VCEK-signed quote whose HOST_DATA /
    /// launch measurement belong to a DIFFERENT launch must be rejected.
    /// Without the recorded-identity gate the report_data binding is
    /// satisfied by any production-policy EPYC machine whose guest repeats
    /// the caller-observable binding inputs.
    #[test]
    fn rejects_transition_snp_quote_that_matches_no_recorded_identity() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        // A recorded identity from a different launch: same platform
        // firmware measurement, but a different cc_init_data (HOST_DATA).
        let foreign = LaunchIdentity {
            expected_cc_init_data_hash: [0x77; 32],
            expected_firmware_measurement: live_quote_identity(&fixture)
                .expected_firmware_measurement,
        };
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[foreign],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::IdentityMismatch
        );
    }

    /// Multi-generation apps carry several admissible identities (the
    /// latest admitted operation plus the prior healthy workload while a
    /// replacement is unconfirmed): the quote must match ANY one of them,
    /// not just the first.
    #[test]
    fn verifies_transition_snp_quote_matching_a_non_first_recorded_identity() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        let foreign = LaunchIdentity {
            expected_cc_init_data_hash: [0x77; 32],
            expected_firmware_measurement: live_quote_identity(&fixture)
                .expected_firmware_measurement,
        };
        verify_transition_snp_quote(
            &attestation,
            &receipt,
            &[foreign, live_quote_identity(&fixture)],
            None,
            LIVE_QUOTE_TRUSTED_TIME_UNIX,
        )
        .expect("quote matching any recorded identity verifies");
    }

    /// Regression (#192): HOST_DATA alone is not enough — the launch
    /// measurement must match the same recorded identity, so a genuine
    /// report from a VM launched with this app's cc_init_data under
    /// non-platform firmware is rejected.
    #[test]
    fn rejects_transition_snp_quote_when_launch_measurement_differs_from_record() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        let identity = LaunchIdentity {
            expected_cc_init_data_hash: live_quote_identity(&fixture).expected_cc_init_data_hash,
            expected_firmware_measurement: enclava_common::descriptor::FirmwareMeasurement::Full(
                [0x22; 48],
            ),
        };
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[identity],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::IdentityMismatch
        );
    }

    /// Regression (#192): an app with no recorded TEE instance identity
    /// has nothing to bind the quote to and must fail closed — accepting
    /// it would recreate the unforgeable-by-software gap.
    #[test]
    fn rejects_transition_snp_quote_when_app_has_no_recorded_identity() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX
            )
            .unwrap_err(),
            TransitionQuoteError::NoRecordedIdentity
        );
    }

    /// Combined check against a fully valid signed receipt: the route's
    /// ordering (receipt signature first, then the SNP quote gate) applied
    /// to a receipt that passes `verify_transition_receipt` and a quote
    /// that fails only the quote gate. A positive end-to-end pass of both
    /// the signed-receipt and quote checks is impossible with the
    /// prove-it-live fixture: the fixture deliberately contains only the
    /// TEE receipt key's public half, so no signature valid under
    /// `verify_transition_receipt` can also bind the fixture quote's
    /// report_data (which commits that same public key). This test pins
    /// the next-best thing: a receipt that clears every signed check and a
    /// live VCEK-signed quote, rejected solely by the quote binding.
    #[test]
    fn signed_receipt_with_foreign_quote_is_rejected_by_quote_gate() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        // A genuine, correctly signed transition receipt under an
        // unrelated Ed25519 key: passes verify_transition_receipt when
        // paired with a matching attestation, but its key is not the key
        // the live quote commits, so the quote gate must reject.
        let signing_key = SigningKey::from_bytes(&[0x2a; 32]);
        let quote_hash = hex::encode(Sha256::digest(&fixture.report));
        let receipt = signed_transition_receipt("password", "auto", &quote_hash, &signing_key);
        verify_transition_receipt(
            &receipt,
            &test_app(),
            RequestedUnlockMode::Password,
            RequestedUnlockMode::Auto,
        )
        .expect("receipt passes every signature/payload check on its own");
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::InvalidEvidence
        );
    }

    #[test]
    fn rejects_transition_snp_quote_that_differs_from_receipt_signed_evidence_hash() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let mut receipt = live_quote_receipt(&fixture);
        // Receipt signs evidence hash X (here: SHA256 of the TLS leaf),
        // while a genuinely valid quote of the report bytes verifies --
        // previously accepted, now must fail closed.
        let foreign_hash = hex::encode(fixture.leaf_spki_sha256);
        receipt.payload.attestation_quote_sha256 = Some(foreign_hash.clone());
        attestation.attestation_evidence_sha256 = foreign_hash;
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::EvidenceMismatch
        );
    }

    #[test]
    fn rejects_transition_snp_quote_from_debug_enabled_guest() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let mut receipt = live_quote_receipt(&fixture);
        // Set the guest policy DEBUG bit (bit 19) in the raw report bytes.
        // The debug gate runs before VCEK signature verification, so the
        // rejection is deterministically DebugPolicy even though the
        // tampered bytes would also break the signature.
        let mut report = fixture.report.clone();
        let policy = u64::from_le_bytes(report[0x08..0x10].try_into().unwrap());
        assert!(
            !snp_guest_policy_allows_debug(policy),
            "fixture policy must not have debug set"
        );
        report[0x0a] |= 0x08; // set bit 19 of the LE u64 policy
        let tampered_policy = u64::from_le_bytes(report[0x08..0x10].try_into().unwrap());
        assert!(snp_guest_policy_allows_debug(tampered_policy));
        attestation.quote = Some(TransitionSnpQuote {
            report_b64: B64.encode(&report),
            ..attestation.quote.clone().expect("quote present")
        });
        // Keep the receipt-signed evidence hash consistent with the
        // tampered bytes so the earlier hash gate passes and the debug
        // gate is the rejection reason under test.
        let tampered_hash = hex::encode(Sha256::digest(&report));
        receipt.payload.attestation_quote_sha256 = Some(tampered_hash.clone());
        attestation.attestation_evidence_sha256 = tampered_hash;
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::DebugPolicy
        );
    }

    #[test]
    fn transition_receipt_freshness_window_bounds_replay() {
        let now = Utc::now();
        assert!(transition_receipt_is_fresh(now, now));
        assert!(transition_receipt_is_fresh(
            now - chrono::Duration::seconds(14 * 60),
            now
        ));
        // Just inside the future-skew bound.
        assert!(transition_receipt_is_fresh(
            now + chrono::Duration::seconds(4 * 60),
            now
        ));
        // Too old and too far in the future are both rejected.
        assert!(!transition_receipt_is_fresh(
            now - chrono::Duration::seconds(16 * 60),
            now
        ));
        assert!(!transition_receipt_is_fresh(
            now + chrono::Duration::seconds(6 * 60),
            now
        ));
    }

    #[test]
    fn rejects_transition_snp_quote_when_report_data_is_tampered() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let mut receipt = live_quote_receipt(&fixture);
        let mut report = fixture.report.clone();
        report[0x50] ^= 1; // flip one report_data byte
        attestation.quote = Some(TransitionSnpQuote {
            report_b64: B64.encode(&report),
            ..attestation.quote.clone().expect("quote present")
        });
        // Re-sync the receipt-signed evidence hash to the tampered bytes so
        // the earlier hash gate passes and the rejection demonstrably comes
        // from SNP verification itself. The signature no longer covers the
        // mutated bytes, so the quote must fail closed -- exactly the
        // fabricated-self-consistent-package case from the issue.
        let tampered_hash = hex::encode(Sha256::digest(&report));
        receipt.payload.attestation_quote_sha256 = Some(tampered_hash.clone());
        attestation.attestation_evidence_sha256 = tampered_hash;
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::InvalidEvidence
        );
    }

    #[test]
    fn rejects_transition_snp_quote_for_wrong_tee_domain() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        attestation.tee_domain = "attacker.example".to_string();
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::InvalidEvidence
        );
    }

    #[test]
    fn rejects_transition_snp_quote_with_unanchored_chain() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        // Replace the ARK with the (pinned) Milan root: a real AMD root, but
        // not the one that signed this chain, so anchoring must reject it.
        let milan_ark_der = milan_builtin_ark_der();
        attestation.quote = Some(TransitionSnpQuote {
            ark_der_b64: B64.encode(&milan_ark_der),
            ..attestation.quote.clone().expect("quote present")
        });
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::InvalidEvidence
        );
    }

    #[test]
    fn rejects_transition_snp_quote_when_missing() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        attestation.quote = None;
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::Missing
        );
    }

    #[test]
    fn rejects_transition_snp_quote_without_revocation_collateral() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        // Drop the CRL entirely: a chain that internally verifies but has no
        // revocation collateral must fail closed, not pass on signature
        // alone.
        attestation.quote = Some(TransitionSnpQuote {
            crl_der_b64: String::new(),
            ..attestation.quote.clone().expect("quote present")
        });
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::Malformed
        );
    }

    #[test]
    fn rejects_transition_snp_quote_with_stale_crl() {
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        // Same bundle verified at a time past the CRL's nextUpdate
        // (2026-09-09): the revocation gate must treat the collateral as
        // expired. 2027-01-01T00:00:00Z.
        const PAST_NEXT_UPDATE: u64 = 1_792_761_600;
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                PAST_NEXT_UPDATE,
            )
            .unwrap_err(),
            TransitionQuoteError::RevocationRejected
        );
    }

    #[test]
    fn rejects_transition_snp_quote_with_oversized_fields_before_decoding() {
        // Base64 decoding allocates proportionally to the submitted string:
        // an oversized field must be rejected by a length comparison before
        // any decode allocation, not by allocating for it first.
        let fixture = live_quote_fixture();
        let receipt = live_quote_receipt(&fixture);
        // A multi-megabyte base64 blob: without the pre-decode length gate
        // this allocates the full decoded buffer before rejection.
        let oversized_b64 = "A".repeat(8 * 1024 * 1024);
        for oversized in [
            TransitionSnpQuote {
                report_b64: oversized_b64.clone(),
                ..live_quote_attestation(&fixture)
                    .quote
                    .clone()
                    .expect("quote present")
            },
            TransitionSnpQuote {
                ark_der_b64: oversized_b64.clone(),
                ..live_quote_attestation(&fixture)
                    .quote
                    .clone()
                    .expect("quote present")
            },
            TransitionSnpQuote {
                crl_der_b64: oversized_b64,
                ..live_quote_attestation(&fixture)
                    .quote
                    .clone()
                    .expect("quote present")
            },
        ] {
            let mut attestation = live_quote_attestation(&fixture);
            attestation.quote = Some(oversized);
            assert_eq!(
                verify_transition_snp_quote(
                    &attestation,
                    &receipt,
                    &[live_quote_identity(&fixture)],
                    None,
                    LIVE_QUOTE_TRUSTED_TIME_UNIX,
                )
                .unwrap_err(),
                TransitionQuoteError::Malformed
            );
        }
    }

    #[test]
    fn rejects_transition_snp_quote_with_tampered_crl() {
        let fixture = live_quote_fixture();
        let mut attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        // Flip one byte of the ARK-signed CRL: the RSA-PSS signature check
        // must reject the forged revocation list.
        let mut crl = fixture.crl_der.clone();
        let last = crl.len() - 1;
        crl[last] ^= 0xff;
        attestation.quote = Some(TransitionSnpQuote {
            crl_der_b64: B64.encode(&crl),
            ..attestation.quote.clone().expect("quote present")
        });
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                None,
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::RevocationRejected
        );
    }

    /// The builtin Milan ARK DER, as `sev::certs::snp::builtin::milan::ark()`
    /// delivers it. Hash-pinned here so a `sev` bump that changes the root
    /// is caught: it is one of the API's accepted anchors.
    fn milan_builtin_ark_der() -> Vec<u8> {
        let der = B64
            .decode(
                include_str!("../../../enclava-verifier/tests/fixtures/milan-builtin-ark.der.b64")
                    .trim(),
            )
            .expect("decode Milan builtin ARK fixture");
        assert_eq!(
            hex::encode(Sha256::digest(&der)),
            "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
            "Milan builtin ARK pin must match BUILTIN_AMD_ARK_SHA256_PINS[0]"
        );
        der
    }

    /// Sync guard against sev root rotation: every ARK the sev crate ships
    /// as a builtin must be pinned in BUILTIN_AMD_ARK_SHA256_PINS, and the
    /// pin set must not contain roots sev no longer ships. Without this a
    /// sev upgrade that rotates a root would leave the API rejecting every
    /// unlock transition (UntrustedAnchor) while the CLI happily verifies
    /// the new chain client-side.
    #[test]
    fn ark_pin_set_matches_sev_builtin_roots() {
        let mut sev_roots: Vec<String> = Vec::new();
        for ark in [
            sev::certs::snp::builtin::milan::ark(),
            sev::certs::snp::builtin::genoa::ark(),
            sev::certs::snp::builtin::turin::ark(),
        ] {
            let ark = ark.expect("load sev builtin ARK");
            let der = ark.to_der().expect("serialize sev builtin ARK to DER");
            sev_roots.push(hex::encode(Sha256::digest(&der)));
        }
        let pinned: Vec<String> = BUILTIN_AMD_ARK_SHA256_PINS
            .iter()
            .map(hex::encode)
            .collect();
        for root in &sev_roots {
            assert!(
                pinned.contains(root),
                "sev builtin ARK {root} is not pinned; a sev bump rotated the root set"
            );
        }
        assert_eq!(
            sev_roots.len(),
            pinned.len(),
            "pin set and sev builtin root set have drifted"
        );
    }

    #[tokio::test]
    async fn audit_failure_rolls_back_unlock_mode_runtime_receipt_and_deployment() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[17; 32]);
        let quote_hash = "ab".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T10:00:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify test transition receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let new_command = "[\"/bin/new\"]";
        let new_storage_paths = vec!["/new-data".to_string()];

        let suffix = app.id.simple().to_string();
        let function_name = format!("cap_test_block_unlock_audit_{suffix}");
        let trigger_name = format!("cap_test_block_unlock_audit_trigger_{suffix}");
        sqlx::query(&format!(
            "CREATE FUNCTION {function_name}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.app_id = '{}'::uuid THEN
                 RAISE EXCEPTION 'forced unlock audit failure';
               END IF;
               RETURN NEW;
             END
             $$",
            app.id
        ))
        .execute(&pool)
        .await
        .expect("create unlock audit failure function");
        sqlx::query(&format!(
            "CREATE TRIGGER {trigger_name}
             BEFORE INSERT ON audit_log
             FOR EACH ROW EXECUTE FUNCTION {function_name}()"
        ))
        .execute(&pool)
        .await
        .expect("create unlock audit failure trigger");

        let result = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: Some(new_command),
                signed_container_port: Some(9090),
                signed_storage_paths: Some(&new_storage_paths),
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await;
        let (status, _) = result.expect_err("mandatory audit failure rejects transition");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        let persisted_mode: String =
            sqlx::query_scalar("SELECT unlock_mode::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load rolled-back unlock mode");
        assert_eq!(persisted_mode, "auto");
        let persisted_container: AppContainer =
            sqlx::query_as("SELECT * FROM app_containers WHERE app_id = $1 AND is_primary = true")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load rolled-back primary container");
        assert_eq!(
            persisted_container.command.as_deref(),
            Some("[\"/bin/old\"]")
        );
        assert_eq!(persisted_container.port, Some(8080));
        assert_eq!(
            persisted_container.storage_paths,
            Some(vec!["/data".to_string()])
        );
        let receipt_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count rolled-back receipts");
        assert_eq!(receipt_count, 0);
        let deployment_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE id = $1")
                .bind(deploy_id)
                .fetch_one(&pool)
                .await
                .expect("count rolled-back deployment");
        assert_eq!(deployment_count, 0);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.unlock_mode.update'",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("count rolled-back audit rows");
        assert_eq!(audit_count, 0);

        sqlx::query(&format!("DROP TRIGGER {trigger_name} ON audit_log"))
            .execute(&pool)
            .await
            .expect("drop unlock audit failure trigger");
        sqlx::query(&format!("DROP FUNCTION {function_name}()"))
            .execute(&pool)
            .await
            .expect("drop unlock audit failure function");
        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn deployment_insert_failure_rolls_back_unlock_mode_and_receipt() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[19; 32]);
        let quote_hash = "bc".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T10:30:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify deployment failure receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, trigger, status, spec_snapshot, image_digest
             ) VALUES ($1, $2, $3, 'api', 'failed'::deploy_status_enum, '{}'::jsonb, $4)",
        )
        .bind(deploy_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(image_digest)
        .execute(&pool)
        .await
        .expect("reserve duplicate deployment id");

        let result = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await;
        let (status, _) = result.expect_err("deployment insert failure rejects transition");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        let persisted_mode: String =
            sqlx::query_scalar("SELECT unlock_mode::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load mode after deployment failure");
        assert_eq!(persisted_mode, "auto");
        let receipt_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count receipts after deployment failure");
        assert_eq!(receipt_count, 0);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.unlock_mode.update'",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("count audits after deployment failure");
        assert_eq!(audit_count, 0);

        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn durable_job_insert_failure_rolls_back_entire_unlock_transition() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[20; 32]);
        let quote_hash = "be".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T10:40:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify durable-job failure receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let suffix = app.id.simple().to_string();
        let function_name = format!("cap_test_block_unlock_job_{suffix}");
        let trigger_name = format!("cap_test_block_unlock_job_trigger_{suffix}");
        sqlx::query(&format!(
            "CREATE FUNCTION {function_name}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.deployment_id = '{deploy_id}'::uuid THEN
                 RAISE EXCEPTION 'forced unlock durable job failure';
               END IF;
               RETURN NEW;
             END
             $$"
        ))
        .execute(&pool)
        .await
        .expect("create durable-job failure function");
        sqlx::query(&format!(
            "CREATE TRIGGER {trigger_name}
             BEFORE INSERT ON deployment_apply_jobs
             FOR EACH ROW EXECUTE FUNCTION {function_name}()"
        ))
        .execute(&pool)
        .await
        .expect("create durable-job failure trigger");

        let result = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await;
        let (status, _) = result.expect_err("durable job failure rejects transition");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        let persisted_mode: String =
            sqlx::query_scalar("SELECT unlock_mode::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load mode after durable-job failure");
        assert_eq!(persisted_mode, "auto");
        let receipt_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count receipts after durable-job failure");
        assert_eq!(receipt_count, 0);
        let deployment_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE id = $1")
                .bind(deploy_id)
                .fetch_one(&pool)
                .await
                .expect("count deployment after durable-job failure");
        assert_eq!(deployment_count, 0);
        let job_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM deployment_apply_jobs WHERE deployment_id = $1",
        )
        .bind(deploy_id)
        .fetch_one(&pool)
        .await
        .expect("count job after durable-job failure");
        assert_eq!(job_count, 0);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.unlock_mode.update'",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("count audit after durable-job failure");
        assert_eq!(audit_count, 0);

        sqlx::query(&format!(
            "DROP TRIGGER {trigger_name} ON deployment_apply_jobs"
        ))
        .execute(&pool)
        .await
        .expect("drop durable-job failure trigger");
        sqlx::query(&format!("DROP FUNCTION {function_name}()"))
            .execute(&pool)
            .await
            .expect("drop durable-job failure function");
        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn group_bearing_signed_descriptor_rejects_transition_before_persistence() {
        // T5 (#424): with the capability off (the default — the variable is
        // unset in this process), a group-bearing signed descriptor on the
        // unlock-mode transition is refused with the admission code BEFORE
        // this transaction's first write, leaving the database
        // byte-identical.
        let _gate_lock = crate::test_support::POD_SUPPLEMENTAL_GROUPS_GATE_LOCK
            .lock()
            .await;
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[21; 32]);
        let quote_hash = "bf".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T10:45:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify group-bearing transition receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let api_signing_pubkey = "test-api-signing-key";
        let (artifacts, signed, _blobs) = test_signing_artifacts_with_pod_groups(
            &app,
            deploy_id,
            image_digest,
            api_signing_pubkey,
            Some(vec![0, 6]),
            "password",
            Vec::new(),
        );

        let before = unlock_transition_row_snapshot(&pool, app.id).await;
        let result = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: Some(&artifacts),
                signed_policy_artifact: Some(&signed),
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey,
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await;
        let (status, Json(body)) =
            result.expect_err("group-bearing descriptor must refuse the transition");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["code"], "pod_supplemental_groups_not_supported",
            "the refusal body carries the admission code"
        );
        let after = unlock_transition_row_snapshot(&pool, app.id).await;
        assert_eq!(
            before, after,
            "a refused transition must leave every row byte-identical"
        );
        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn group_bearing_signed_descriptor_is_admitted_when_the_gate_is_on() {
        // T3, unlock control (#424): with the capability on, the same
        // transition passes the admission and fails for its own later
        // reason (this fixture's artifact authority, as before the
        // admission existed) — never with the admission code.
        let _gate_lock = crate::test_support::POD_SUPPLEMENTAL_GROUPS_GATE_LOCK
            .lock()
            .await;
        let _gate = crate::test_support::PodSupplementalGroupsGateGuard::enable();
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[21; 32]);
        let quote_hash = "c0".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T10:45:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify cap424-on transition receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let api_signing_pubkey = "test-api-signing-key";
        let (artifacts, signed, _blobs) = test_signing_artifacts_with_pod_groups(
            &app,
            deploy_id,
            image_digest,
            api_signing_pubkey,
            Some(vec![0, 6]),
            "password",
            Vec::new(),
        );
        let result = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: Some(&artifacts),
                signed_policy_artifact: Some(&signed),
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey,
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await;
        // The control must PROVE admission passed: with the gate on, this
        // fixture fails at the KNOWN post-admission stage — the signed
        // artifact authority (the same signing-error class the
        // invalid_artifact_authority test pins: this fixture's keyring
        // members have no DB rows) or the missing platform signing-service
        // pubkey (503) — both strictly after the admission point. Pin the
        // accepted post-admission failure classes exactly; anything else
        // (including a 4xx admission refusal) fails the control.
        match result {
            Ok(_) => panic!("the fixture's post-admission stages must refuse this transition"),
            Err((status, Json(body))) => {
                assert!(
                    matches!(
                        status,
                        StatusCode::BAD_REQUEST | StatusCode::SERVICE_UNAVAILABLE
                    ),
                    "gate on: the known post-admission failure class, got {status}"
                );
                assert_ne!(
                    body["code"], "pod_supplemental_groups_not_supported",
                    "gate on: the admission must pass"
                );
                assert!(
                    body["error"].as_str().is_none_or(|error| error != "the signed descriptor declares pod supplemental groups, which this API deployment has not enabled (ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED); enable the capability or use a descriptor without them"),
                    "gate on: the admission refusal text must not appear"
                );
            }
        }
        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn invalid_artifact_authority_rejects_unlock_atomically() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[21; 32]);
        let quote_hash = "bd".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T10:45:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify artifact failure receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let api_signing_pubkey = "test-api-signing-key";
        let (artifacts, signed, _blobs) =
            test_signing_artifacts(&app, deploy_id, image_digest, api_signing_pubkey);

        let result = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: Some(&artifacts),
                signed_policy_artifact: Some(&signed),
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey,
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await;
        let (status, _) = result.expect_err("invalid artifact authority rejects transition");
        assert!(
            matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::SERVICE_UNAVAILABLE
            ),
            "invalid signed authority must fail before persistence, got {status}"
        );

        let persisted_mode: String =
            sqlx::query_scalar("SELECT unlock_mode::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load mode after artifact failure");
        assert_eq!(persisted_mode, "auto");
        let receipt_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count receipts after artifact failure");
        assert_eq!(receipt_count, 0);
        let deployment_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE id = $1")
                .bind(deploy_id)
                .fetch_one(&pool)
                .await
                .expect("count deployment after artifact failure");
        assert_eq!(deployment_count, 0);
        let artifact_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM workload_artifacts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count artifacts after artifact failure");
        assert_eq!(artifact_count, 0);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.unlock_mode.update'",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("count audits after artifact failure");
        assert_eq!(audit_count, 0);

        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn concurrent_duplicate_transition_receipt_commits_exactly_once() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[23; 32]);
        let quote_hash = "cd".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T11:00:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify duplicate test receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let first_deploy_id = Uuid::new_v4();
        let second_deploy_id = Uuid::new_v4();
        let first = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id: first_deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        );
        let second = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id: second_deploy_id,
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        );

        let (first, second) = tokio::join!(first, second);
        let mut success_count = 0;
        let mut replay_conflict_count = 0;
        for result in [first, second] {
            match result {
                Ok(_) => success_count += 1,
                Err((status, body)) => {
                    assert_eq!(status, StatusCode::CONFLICT);
                    assert_eq!(body.0["error"], "replayed transition_receipt");
                    replay_conflict_count += 1;
                }
            }
        }
        assert_eq!(success_count, 1);
        assert_eq!(replay_conflict_count, 1);

        let persisted_mode: String =
            sqlx::query_scalar("SELECT unlock_mode::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load committed unlock mode");
        assert_eq!(persisted_mode, "password");
        let receipt_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count committed transition receipts");
        assert_eq!(receipt_count, 1);
        let deployment_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE id IN ($1, $2)")
                .bind(first_deploy_id)
                .bind(second_deploy_id)
                .fetch_one(&pool)
                .await
                .expect("count committed unlock deployments");
        assert_eq!(deployment_count, 1);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.unlock_mode.update'",
        )
        .bind(app.id)
        .fetch_one(&pool)
        .await
        .expect("count committed unlock audits");
        assert_eq!(audit_count, 1);
        let receipt_index_is_unique: bool = sqlx::query_scalar(
            "SELECT indisunique
               FROM pg_index
              WHERE indexrelid = 'idx_unlock_transition_receipts_app_timestamp'::regclass",
        )
        .fetch_one(&pool)
        .await
        .expect("load receipt replay index metadata");
        assert!(receipt_index_is_unique);

        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn unlock_mode_transition_rejects_while_app_mutation_lease_is_live() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[24; 32]);
        let quote_hash = "ef".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T11:20:00Z",
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify busy-fence test receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let org_id = app.org_id;
        let app_name = app.name.clone();

        // Simulate a desired-state stop converging with the deployment lane
        // released: the mutation lease row is live and heartbeated (#95).
        // Accepting authority-snapshotted work now would let the stop's
        // terminal publish invalidate it, so acceptance must fail busy.
        sqlx::query(
            "INSERT INTO app_mutation_leases (app_id) VALUES ($1)
             ON CONFLICT (app_id) DO NOTHING",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("seed app mutation lease row");
        sqlx::query(
            "UPDATE app_mutation_leases
                SET owner_token = $2,
                    operation_kind = 'app_desired_state',
                    operation_id = $3,
                    locked_until = clock_timestamp() + interval '30 seconds',
                    reclaim_after = clock_timestamp() + interval '60 seconds'
              WHERE app_id = $1",
        )
        .bind(app.id)
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .expect("hold app mutation lease");

        let (status, body) = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id,
                user_id,
                app_name: &app_name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id: Uuid::new_v4(),
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await
        .expect_err("live mutation lease fences acceptance");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.0["error"], "app mutation already in progress");

        sqlx::query(
            "UPDATE app_mutation_leases
                SET owner_token = NULL,
                    operation_kind = NULL,
                    operation_id = NULL,
                    locked_until = NULL,
                    reclaim_after = NULL
              WHERE app_id = $1",
        )
        .bind(app.id)
        .execute(&pool)
        .await
        .expect("release app mutation lease");
        commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id,
                user_id,
                app_name: &app_name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id: Uuid::new_v4(),
                image_digest: Some(image_digest),
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await
        .expect("released mutation lease admits the transition");

        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[tokio::test]
    async fn commit_authority_rejects_auto_target_before_any_persistence() {
        let pool = database_test_pool().await;
        let UnlockTestFixture {
            app,
            user_id,
            source_deployment_id,
            authority,
        } = insert_unlock_test_app(&pool).await;
        let signing_key = SigningKey::from_bytes(&[25; 32]);
        let quote_hash = "fa".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            app.id,
            "2026-07-17T11:30:00Z",
            "password",
            "auto",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &app,
            RequestedUnlockMode::Password,
            RequestedUnlockMode::Auto,
        )
        .expect("verify backstop test receipt");
        let attestation = transition_attestation_for_domain(
            app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        let deploy_id = Uuid::new_v4();

        let (status, body) = commit_unlock_mode_transition(
            &pool,
            UnlockModeCommitRequest {
                org_id: app.org_id,
                user_id,
                app_name: &app.name,
                observed_authority: &authority,
                source_deployment_id,
                verified_chip_id: [0x11; 64],
                requested: RequestedUnlockMode::Auto,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id,
                image_digest: None,
                signed_workload_command: None,
                signed_container_port: None,
                signed_storage_paths: None,
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await
        .expect_err("auto target must never commit");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body.0["error"], "auto_unlock_disabled");

        let deployment_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deployments WHERE id = $1")
                .bind(deploy_id)
                .fetch_one(&pool)
                .await
                .expect("count deployments after auto rejection");
        assert_eq!(deployment_count, 0);
        let receipt_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM unlock_transition_receipts WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("count receipts after auto rejection");
        assert_eq!(receipt_count, 0);
        let persisted_mode: String =
            sqlx::query_scalar("SELECT unlock_mode::text FROM apps WHERE id = $1")
                .bind(app.id)
                .fetch_one(&pool)
                .await
                .expect("load mode after auto rejection");
        assert_eq!(persisted_mode, "auto");

        delete_unlock_test_org(&pool, app.org_id).await;
    }

    #[test]
    fn auto_unlock_disabled_rejection_is_forbidden_with_stable_code() {
        let (status, body) = auto_unlock_disabled_error();
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body.0["error"], "auto_unlock_disabled");
    }

    #[test]
    fn tee_ownership_state_parses_guest_status_fields() {
        assert_eq!(
            tee_ownership_state_from_value(&serde_json::json!({"ownership_state": "locked"})),
            Some("locked".to_string())
        );
        assert_eq!(
            tee_ownership_state_from_value(&serde_json::json!({"state": "unlocked"})),
            Some("unlocked".to_string())
        );
        assert_eq!(
            tee_ownership_state_from_value(&serde_json::json!({"ownership_state": 7})),
            None
        );
        assert_eq!(tee_ownership_state_from_value(&serde_json::json!({})), None);
    }

    /// With no admissible launch identity the attested channel fails closed:
    /// `ownership_state` must be null even though the unverified
    /// `state.tee_http_client` is wired to a live TLS endpoint that would
    /// happily answer `{"ownership_state":"unlocked"}` — any fallback to it
    /// is observable as `Some("unlocked")` and fails this test.
    #[tokio::test]
    async fn unlock_status_reports_null_when_attestation_fails() {
        use std::net::SocketAddr;
        use std::sync::Once;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        static INSTALL_PROVIDER: Once = Once::new();
        INSTALL_PROVIDER.call_once(|| {
            let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        });

        // Self-signed HTTPS double answering the guest status endpoint the
        // way a real (unlocked) guest would — over a certificate no CA chain
        // trusts, exactly like the production RA-TLS leaf.
        let cert =
            rcgen::generate_simple_self_signed(vec!["status-double.example.test".to_string()])
                .expect("self-signed certificate");
        let tls_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![tokio_rustls::rustls::pki_types::CertificateDer::from(
                    cert.cert.der().to_vec(),
                )],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                    cert.signing_key.serialize_der().into(),
                ),
            )
            .expect("TLS server config");
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(tls_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let double_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while let Ok(read) = stream.read(&mut buf).await {
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..read]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let body = r#"{"ownership_state":"unlocked"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body,
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let app_name = fixture.app.name.clone();
        let tee_domain = fixture.app.tee_domain.clone().expect("fixture tee_domain");

        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        // The unverified channel, pointed at the live double: if any code
        // path falls back to it, the test observes "unlocked".
        state.tee_http_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve(
                &tee_domain,
                SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    double_addr.port(),
                ),
            )
            .https_only(true)
            .no_proxy()
            .build()
            .expect("build unverified trap client");

        let auth = crate::auth::middleware::AuthContext {
            user_id: fixture.user_id,
            org_id: fixture.app.org_id,
            org_name: "unlock-status-test".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        };

        let Json(body) = unlock_status(auth, State(state), Path(app_name.clone()))
            .await
            .expect("unlock status must succeed");
        assert_eq!(body.ownership_state, None);
        assert_eq!(body.unlock_mode, "auto");
        assert!(body.tee_url.ends_with("/.well-known/confidential"));

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }
    // ---- TEE chip pin (cap#379 hybrid) ----

    use super::{
        CommittedUnlockModeTransition, UnlockModeError, app_chip_pin_mismatch_response,
        check_pinned_chip, clear_tee_chip_pin_core,
    };
    use chrono::DateTime;

    /// Build a minimal commit request for the pin tests: the same shape the
    /// existing commit tests use, with the chip id as the only variable.
    async fn pin_test_commit(
        pool: &sqlx::PgPool,
        fixture: &UnlockTestFixture,
        chip: [u8; 64],
        receipt_timestamp: &str,
    ) -> Result<CommittedUnlockModeTransition, UnlockModeError> {
        // A prior committed transition advances the app's authority
        // snapshot; re-read it so the commit's own authority check does not
        // refuse with a stale-snapshot retry before the pin logic runs.
        let authority = refresh_pin_test_authority(pool, &fixture.app).await;
        let signing_key = SigningKey::from_bytes(&[17; 32]);
        let quote_hash = "ab".repeat(32);
        let receipt = signed_transition_receipt_for_app(
            fixture.app.id,
            receipt_timestamp,
            "auto",
            "password",
            &quote_hash,
            &signing_key,
        );
        let verified_receipt = verify_transition_receipt(
            &receipt,
            &fixture.app,
            RequestedUnlockMode::Auto,
            RequestedUnlockMode::Password,
        )
        .expect("verify pin test transition receipt");
        let attestation = transition_attestation_for_domain(
            fixture.app.tee_domain.as_deref().expect("test TEE domain"),
            &signing_key,
            &quote_hash,
        );
        let receipt_json = serde_json::to_value(&receipt).expect("serialize receipt");
        commit_unlock_mode_transition(
            pool,
            UnlockModeCommitRequest {
                org_id: fixture.app.org_id,
                user_id: fixture.user_id,
                app_name: &fixture.app.name,
                observed_authority: &authority,
                source_deployment_id: fixture.source_deployment_id,
                verified_chip_id: chip,
                requested: RequestedUnlockMode::Password,
                receipt: &receipt,
                transition_attestation: &attestation,
                verified_receipt: &verified_receipt,
                receipt_json: &receipt_json,
                deploy_id: Uuid::new_v4(),
                image_digest: Some(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
                signed_workload_command: Some("[\"/bin/new\"]"),
                signed_container_port: Some(9090),
                signed_storage_paths: Some(&vec!["/new-data".to_string()]),
                signing_artifacts: None,
                signed_policy_artifact: None,
                descriptor_platform_binding: &EMPTY_PLATFORM_BINDING,
                log_encryption: None,
                api_signing_pubkey: "unused-without-signing-artifacts",
                api_url: "https://api.example.test",
                attestation_config: None,
                signing_service_pubkey_hex: None,
                signed_required: false,
                fresh_volume_claims: enclava_engine::apply::orchestrator::FreshVolumeClaims::ALL,
                kube_client: None,
            },
        )
        .await
    }

    /// Re-read the app's authority snapshot after a committed transition
    /// (the commit advances `apps.updated_at`, so a stale snapshot would be
    /// refused by the commit's own authority check before any pin logic).
    async fn refresh_pin_test_authority(
        pool: &sqlx::PgPool,
        app: &App,
    ) -> crate::deploy::ExistingAppAuthoritySnapshot {
        let containers: Vec<crate::models::AppContainer> =
            sqlx::query_as("SELECT * FROM app_containers WHERE app_id = $1")
                .bind(app.id)
                .fetch_all(pool)
                .await
                .expect("refresh containers");
        let resources: crate::models::AppResources =
            sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(pool)
                .await
                .expect("refresh resources");
        let refreshed: App = sqlx::query_as("SELECT * FROM apps WHERE id = $1")
            .bind(app.id)
            .fetch_one(pool)
            .await
            .expect("refresh app");
        crate::deploy::ExistingAppAuthoritySnapshot::new(
            refreshed.updated_at,
            containers,
            resources,
        )
    }

    /// Seed the pin state directly (test-owned SQL): production pins via
    /// the first attested transition; a test that models a LATER state
    /// (existing pin, cleared pin) seeds the row the same way the commit
    /// wrote it. Unlock-mode transitions are one-way in production
    /// (auto->password, the auto target is hard-disabled), so every commit
    /// in these tests is the app's single attested transition — the exact
    /// production shape.
    async fn seed_pin_row(pool: &sqlx::PgPool, app_id: Uuid, chip: [u8; 64]) {
        sqlx::query("INSERT INTO app_tee_chip_pins (app_id, chip_id) VALUES ($1, $2)")
            .bind(app_id)
            .bind(chip.as_slice())
            .execute(pool)
            .await
            .expect("seed pin row");
    }

    async fn pinned_chip_row(pool: &sqlx::PgPool, app_id: Uuid) -> Option<Vec<u8>> {
        sqlx::query_scalar("SELECT chip_id FROM app_tee_chip_pins WHERE app_id = $1")
            .bind(app_id)
            .fetch_optional(pool)
            .await
            .expect("read pin row")
    }

    #[tokio::test]
    async fn pin_is_written_on_first_attested_contact() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;

        // TOFU: no pin row exists, the first attested transition creates it.
        assert_eq!(pinned_chip_row(&pool, fixture.app.id).await, None);
        pin_test_commit(&pool, &fixture, [0x11; 64], "2026-07-17T10:00:00Z")
            .await
            .expect("first attested transition commits and pins");
        let (chip, pinned_at, last_seen): (Vec<u8>, DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
            "SELECT chip_id, pinned_at, last_seen_at FROM app_tee_chip_pins WHERE app_id = $1",
        )
        .bind(fixture.app.id)
        .fetch_one(&pool)
        .await
        .expect("pin row after first attested contact");
        assert_eq!(chip, vec![0x11; 64]);
        assert!(pinned_at <= last_seen, "both timestamps are set");

        // The same-chip refresh (the commit's equal branch): a pinned app
        // whose attested quote reports the SAME chip passes the write point
        // and refreshes last_seen_at instead of re-inserting. Modeled with a
        // seeded pin and the app's single attested transition — the
        // production shape, since transitions are one-way.
        let fixture = insert_unlock_test_app(&pool).await;
        seed_pin_row(&pool, fixture.app.id, [0x11; 64]).await;
        let before: DateTime<Utc> =
            sqlx::query_scalar("SELECT last_seen_at FROM app_tee_chip_pins WHERE app_id = $1")
                .bind(fixture.app.id)
                .fetch_one(&pool)
                .await
                .expect("last_seen_at before");
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        pin_test_commit(&pool, &fixture, [0x11; 64], "2026-07-17T10:00:00Z")
            .await
            .expect("same-chip quote passes the write point");
        let (chip, after): (Vec<u8>, DateTime<Utc>) =
            sqlx::query_as("SELECT chip_id, last_seen_at FROM app_tee_chip_pins WHERE app_id = $1")
                .bind(fixture.app.id)
                .fetch_one(&pool)
                .await
                .expect("pin row after same-chip contact");
        assert_eq!(chip, vec![0x11; 64], "one row per app (the PK)");
        assert!(after > before, "last_seen_at refreshes on the same chip");
    }

    #[tokio::test]
    async fn chip_change_is_refused_until_owner_repin() {
        // Gate level: a genuine quote from a different chip than the pin is
        // refused as ChipChanged (the fixture's real chip vs an arbitrary
        // pinned value).
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        let real_chip = verify_transition_snp_quote(
            &attestation,
            &receipt,
            &[live_quote_identity(&fixture)],
            None,
            LIVE_QUOTE_TRUSTED_TIME_UNIX,
        )
        .expect("fixture quote verifies and yields its chip id");
        assert_ne!(real_chip, [0xAA; 64]);
        // Availability invariant: the SAME chip's quote passes against its
        // own pin (never a false refusal).
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                Some(&real_chip),
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .expect("same-chip quote passes against its pin"),
            real_chip
        );
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[live_quote_identity(&fixture)],
                Some(&[0xAA; 64]),
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::ChipChanged
        );

        // Response surface: the deliberate 409 with its own body, not the
        // generic quote-gate 400.
        let (status, body) = app_chip_pin_mismatch_response();
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "app_chip_pin_mismatch");
        assert_eq!(
            body["reason"],
            "the app's pinned TEE chip changed; clear the pin to re-pin on the next attested transition"
        );

        // Commit level: an existing pin refuses a different chip and never
        // re-pins (the row is unchanged). The pin is seeded the way the
        // first attested contact wrote it; the app's single attested
        // transition then reports a different chip.
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        seed_pin_row(&pool, fixture.app.id, [0x11; 64]).await;
        let (status, body) = pin_test_commit(&pool, &fixture, [0x22; 64], "2026-07-17T10:00:00Z")
            .await
            .expect_err("changed chip is refused at the write point");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"], "app_chip_pin_mismatch",
            "the refusal must be the pin, not an unrelated conflict: {body:#?}"
        );
        assert_eq!(
            pinned_chip_row(&pool, fixture.app.id).await,
            Some(vec![0x11; 64]),
            "a refused quote never re-pins"
        );
    }

    #[tokio::test]
    async fn owner_clear_then_next_transition_repins() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        seed_pin_row(&pool, fixture.app.id, [0x11; 64]).await;

        // The changed chip is refused while the pin holds (the app's single
        // attested transition, reporting a different chip than the seeded
        // pin).
        let (status, body) = pin_test_commit(&pool, &fixture, [0x22; 64], "2026-07-17T10:00:00Z")
            .await
            .expect_err("changed chip refused before the clear");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"], "app_chip_pin_mismatch",
            "the refusal must be the pin, not an unrelated conflict: {body:#?}"
        );

        // The owner clears the pin (the clear core: row deleted + audit).
        let mut tx = pool.begin().await.expect("begin clear tx");
        let cleared =
            clear_tee_chip_pin_core(&mut tx, fixture.app.id, fixture.app.org_id, fixture.user_id)
                .await
                .expect("clear pin core");
        assert_eq!(cleared, Some(vec![0x11; 64]));
        tx.commit().await.expect("commit clear");
        assert_eq!(pinned_chip_row(&pool, fixture.app.id).await, None);
        let audit: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE app_id = $1 AND action = 'app.tee_chip_pin.clear'",
        )
        .bind(fixture.app.id)
        .fetch_one(&pool)
        .await
        .expect("audit count");
        assert_eq!(audit, 1, "the clear records an app-level audit row");

        // The next (previously refused) transition now passes and re-pins
        // the new chip — modeled as the app's single attested transition
        // with the pin now cleared (transitions are one-way in production,
        // so each app gets one).
        pin_test_commit(&pool, &fixture, [0x22; 64], "2026-07-17T10:05:00Z")
            .await
            .expect("next attested transition after the clear re-pins");
        assert_eq!(
            pinned_chip_row(&pool, fixture.app.id).await,
            Some(vec![0x22; 64])
        );

        // Clearing again: this time there IS a pin (the re-pin) to clear.
        let mut tx = pool.begin().await.expect("begin second clear tx");
        let cleared =
            clear_tee_chip_pin_core(&mut tx, fixture.app.id, fixture.app.org_id, fixture.user_id)
                .await
                .expect("second clear");
        tx.commit().await.expect("commit second clear");
        assert_eq!(cleared, Some(vec![0x22; 64]));
    }

    #[test]
    fn zero_chip_id_never_pins() {
        // The extracted pin arms: an all-zero chip id is refused before the
        // pin comparison — it never pins and never matches, even against a
        // zero pin (defense in depth on top of the VCEK binding).
        assert_eq!(
            check_pinned_chip(&[0u8; 64], None).unwrap_err(),
            TransitionQuoteError::ZeroChipId
        );
        assert_eq!(
            check_pinned_chip(&[0u8; 64], Some(&[0u8; 64])).unwrap_err(),
            TransitionQuoteError::ZeroChipId
        );
        // Sanity of the arms: a real chip with no pin passes; a matching pin
        // passes; a different pin is ChipChanged.
        assert_eq!(check_pinned_chip(&[1u8; 64], None).unwrap(), ());
        assert_eq!(check_pinned_chip(&[1u8; 64], Some(&[1u8; 64])).unwrap(), ());
        assert_eq!(
            check_pinned_chip(&[1u8; 64], Some(&[2u8; 64])).unwrap_err(),
            TransitionQuoteError::ChipChanged
        );
    }

    #[tokio::test]
    async fn zero_chip_id_never_writes_a_pin_row() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let (status, body) = pin_test_commit(&pool, &fixture, [0u8; 64], "2026-07-17T10:00:00Z")
            .await
            .expect_err("zero chip id fails closed at the write point");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["reason"],
            "transition_attestation.quote reports an all-zero chip_id; refusing to pin"
        );
        assert_eq!(
            pinned_chip_row(&pool, fixture.app.id).await,
            None,
            "a zero chip id never writes a pin row, even when the pin is NULL"
        );
    }

    #[test]
    fn identity_mismatch_still_refuses_before_the_pin() {
        // Ordering contract: a wrong-identity quote with a DIFFERENT chip is
        // IdentityMismatch, never ChipChanged — a wrong-identity quote must
        // not pin or re-pin anything.
        let fixture = live_quote_fixture();
        let attestation = live_quote_attestation(&fixture);
        let receipt = live_quote_receipt(&fixture);
        let foreign = LaunchIdentity {
            expected_cc_init_data_hash: [0x77; 32],
            expected_firmware_measurement: live_quote_identity(&fixture)
                .expected_firmware_measurement,
        };
        assert_eq!(
            verify_transition_snp_quote(
                &attestation,
                &receipt,
                &[foreign],
                Some(&[0xAA; 64]),
                LIVE_QUOTE_TRUSTED_TIME_UNIX,
            )
            .unwrap_err(),
            TransitionQuoteError::IdentityMismatch
        );
    }

    #[tokio::test]
    async fn migration_0094_app_tee_chip_pins_shape() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        // The CHECK enforces exactly 64 bytes.
        sqlx::query("INSERT INTO app_tee_chip_pins (app_id, chip_id) VALUES ($1, $2)")
            .bind(fixture.app.id)
            .bind(vec![7u8; 63])
            .execute(&pool)
            .await
            .expect_err("63-byte chip id violates the length CHECK");
        sqlx::query("INSERT INTO app_tee_chip_pins (app_id, chip_id) VALUES ($1, $2)")
            .bind(fixture.app.id)
            .bind(vec![7u8; 64])
            .execute(&pool)
            .await
            .expect("64-byte chip id inserts");
        // Deleting the app cascades the pin away with it.
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(fixture.app.id)
            .execute(&pool)
            .await
            .expect("delete app");
        assert_eq!(
            pinned_chip_row(&pool, fixture.app.id).await,
            None,
            "the pin row follows its app (ON DELETE CASCADE)"
        );
    }

    // ---- unlock-mode pre-flight (cap#380 follow-up: the read-only hop
    // the CLI takes before removing the TEE seed wrap) ----

    /// The route's auth shape: the fixture's owner membership, public
    /// management origin, the standalone default state.
    fn preflight_auth(fixture: &UnlockTestFixture) -> crate::auth::middleware::AuthContext {
        crate::auth::middleware::AuthContext {
            user_id: fixture.user_id,
            org_id: fixture.app.org_id,
            org_name: "unlock-preflight-test".to_string(),
            role: crate::models::Role::Owner,
            api_key: None,
            management_origin: crate::auth::middleware::ManagementOrigin::Public,
        }
    }

    fn preflight_request(
        mode: &str,
        blobs: Option<&UnlockPreflightTestBlobs>,
    ) -> UnlockModePreflightRequest {
        UnlockModePreflightRequest {
            mode: mode.to_string(),
            customer_descriptor_blob: blobs.map(|b| b.customer_descriptor_blob.clone()),
            org_keyring_blob: blobs.map(|b| b.org_keyring_blob.clone()),
            signed_policy_artifact: blobs.map(|b| b.signed_policy_artifact.clone()),
        }
    }

    /// Seed exactly one admissible launch identity for the app (the
    /// cap#474 pattern: a signed workload artifact, its keyring version,
    /// and the job's artifact columns), on a NEW serving generation whose
    /// snapshot MATCHES the fixture's runtime (digest, resources, profile)
    /// so the reapply observation the pre-flight shares with the real
    /// route still sees a consistent generation.
    async fn insert_preflight_launch_identity(pool: &sqlx::PgPool, fixture: &UnlockTestFixture) {
        insert_preflight_launch_identity_drifted(pool, fixture, "healthy", None).await;
    }

    /// The same seed, with the two drift shapes the observation guards:
    /// `deployment_status` can be a nonterminal generation ("applying" —
    /// the job must exist before the status flip, the trigger enforces
    /// it), and `serving_digest` can disagree with the app's primary
    /// container digest.
    async fn insert_preflight_launch_identity_drifted(
        pool: &sqlx::PgPool,
        fixture: &UnlockTestFixture,
        deployment_status: &str,
        serving_digest: Option<&str>,
    ) {
        let app = &fixture.app;
        let resources: crate::models::AppResources =
            sqlx::query_as("SELECT * FROM app_resources WHERE app_id = $1")
                .bind(app.id)
                .fetch_one(pool)
                .await
                .expect("load preflight fixture resources");
        let primary_container: crate::models::AppContainer =
            sqlx::query_as("SELECT * FROM app_containers WHERE app_id = $1 AND is_primary")
                .bind(app.id)
                .fetch_one(pool)
                .await
                .expect("load preflight fixture primary container");
        let image_digest = primary_container
            .image_digest
            .clone()
            .expect("preflight fixture primary digest");
        let deploy_id = Uuid::new_v4();
        let (artifacts, signed, _blobs) = test_signing_artifacts(app, deploy_id, &image_digest, "");
        let descriptor_payload =
            serde_json::to_value(&artifacts.descriptor).expect("descriptor payload serializes");
        let spec_snapshot = serde_json::json!({
            "image": "ghcr.io/enclava-labs/test",
            "image_digest": &image_digest,
            "resolved_resources": {
                "cpu": &resources.cpu_limit,
                "memory": &resources.memory_limit,
                "storage": &resources.app_data_size,
                "tls_storage": &resources.tls_data_size,
            },
            "workload_security_profile": "restricted",
            "signed_descriptor_core_hash": null,
            "log_encryption": null,
            "setup_state": crate::deployment_jobs::DEPLOYMENT_SETUP_ACCEPTED,
        });
        let serving_digest = serving_digest.unwrap_or(&image_digest).to_string();
        let mut tx = pool.begin().await.expect("begin preflight seed");
        sqlx::query(
            "INSERT INTO deployments (
                 id, org_id, app_id, status, spec_snapshot, image_digest, created_at
             ) VALUES ($1, $2, $3, $6::deploy_status_enum, $4, $5, now())",
        )
        .bind(deploy_id)
        .bind(app.org_id)
        .bind(app.id)
        .bind(&spec_snapshot)
        .bind(&serving_digest)
        .bind(deployment_status)
        .execute(&mut *tx)
        .await
        .expect("insert preflight serving deployment");
        sqlx::query(
            "INSERT INTO workload_artifacts (
                 descriptor_core_hash, app_id, deploy_id, descriptor_payload,
                 descriptor_signature, descriptor_signing_key_id,
                 org_keyring_payload, org_keyring_signature,
                 signed_policy_artifact
             ) VALUES ($1, $2, $3, $4, $5, 'test-key',
                       '{}'::jsonb, $6, $7)",
        )
        .bind(artifacts.descriptor_core_hash.to_vec())
        .bind(app.id)
        .bind(deploy_id)
        .bind(&descriptor_payload)
        .bind(vec![1_u8; 64])
        .bind(vec![2_u8; 64])
        .bind(serde_json::to_value(&signed).expect("signed policy serializes"))
        .execute(&mut *tx)
        .await
        .expect("insert preflight workload artifact");
        // The nonterminal-status constraint is deferred: the deployment and
        // its durable in-flight job must commit together, so a non-healthy
        // status takes the job inline in this transaction ('running' — the
        // state an applying generation's job actually holds).
        let job_state = if deployment_status == "healthy" {
            "completed"
        } else {
            "running"
        };
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required,
                 artifact_deployment_id, artifact_descriptor_core_hash,
                 log_encryption, state, lock_token, locked_until
             ) VALUES (
                 $1, $2, $3, $1, 1,
                 '{\"version\":1,\"log_encryption\":null}'::jsonb,
                 $4, false, $5, $1, $6, NULL, $7::text, $8, $9
             )",
        )
        .bind(deploy_id)
        .bind(app.id)
        .bind(app.org_id)
        .bind(vec![3_u8; 32])
        .bind(true)
        .bind(artifacts.descriptor_core_hash.to_vec())
        .bind(job_state)
        // A running job holds its lease: lock_token and locked_until pair.
        .bind((job_state == "running").then(Uuid::new_v4))
        .bind((job_state == "running").then_some(Utc::now() + chrono::Duration::minutes(5)))
        .execute(&mut *tx)
        .await
        .expect("insert preflight apply job");
        tx.commit().await.expect("commit preflight seed");
        crate::kbs::tests::insert_test_keyring_version(
            pool,
            app.org_id,
            1,
            &[&hex::encode(artifacts.descriptor_signing_pubkey)],
        )
        .await;
    }

    /// Placeholder blobs for the arms evaluated AFTER the mandatory-blob
    /// check but before decode (identity/status refusals): the contents
    /// never reach a decode on those paths.
    fn dummy_preflight_blobs() -> UnlockPreflightTestBlobs {
        UnlockPreflightTestBlobs {
            customer_descriptor_blob: "unused-on-this-path".to_string(),
            org_keyring_blob: "unused-on-this-path".to_string(),
            signed_policy_artifact: "unused-on-this-path".to_string(),
        }
    }

    async fn set_app_status(pool: &sqlx::PgPool, app_id: Uuid, status: &str) {
        sqlx::query("UPDATE apps SET status = $1::app_status_enum WHERE id = $2")
            .bind(status)
            .bind(app_id)
            .execute(pool)
            .await
            .expect("set preflight app status");
    }

    /// D1/D3: the client-state refusals answer HTTP 200 `allowed: false`
    /// with the REAL route's text as the reason — the mode parse, the hard
    /// auto refusal, and the cap#380 cause itself (no recorded TEE
    /// instance identity). A wrong or drifting text fails this test.
    #[tokio::test]
    async fn unlock_mode_preflight_refusals_answer_200_with_the_real_routes_texts() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);

        // The mode-parse refusal: the real route's 400 text, as a reason.
        let Json(body) = update_unlock_mode_preflight(
            auth.clone(),
            State(state.clone()),
            Path(fixture.app.name.clone()),
            Json(preflight_request("banana", None)),
        )
        .await
        .expect("the mode-parse refusal is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(
            body.reason.as_deref(),
            Some("invalid unlock mode: expected 'password' or 'auto-unlock'")
        );

        // The hard auto refusal: the real route's stable code, as a reason.
        let Json(body) = update_unlock_mode_preflight(
            auth.clone(),
            State(state.clone()),
            Path(fixture.app.name.clone()),
            Json(preflight_request("auto", None)),
        )
        .await
        .expect("the auto refusal is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(body.reason.as_deref(), Some("auto_unlock_disabled"));

        // The cap#380 cause: an auto app with no recorded launch identity
        // would strand the seed wrap — the pre-flight must name it BEFORE
        // the TEE step, with the quote gate's own text.
        let dummy = dummy_preflight_blobs();
        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&dummy))),
        )
        .await
        .expect("the no-identity refusal is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(
            body.reason.as_deref(),
            Some("the app has no recorded TEE instance identity to bind the transition quote")
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// D2: an evaluation without the blobs is "less checked" and is not
    /// offered — a missing blob is a request-shape 400 (an admission
    /// failure, propagated like the real route's), never an evaluation
    /// result. One of three missing is still missing.
    #[tokio::test]
    async fn unlock_mode_preflight_blob_absence_is_a_400_request_shape_error() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);

        let error = update_unlock_mode_preflight(
            auth.clone(),
            State(state.clone()),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", None)),
        )
        .await
        .expect_err("blob absence must refuse the request shape");
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            error.1.0["error"],
            "unlock mode preflight requires customer_descriptor_blob, org_keyring_blob and signed_policy_artifact"
        );

        // Two of three present: still a request-shape refusal, before any
        // app read (the app is unknown, and the 400 must not 404).
        let error = update_unlock_mode_preflight(
            auth,
            State(state),
            Path("never-inserted-app".to_string()),
            Json(UnlockModePreflightRequest {
                mode: "password".to_string(),
                customer_descriptor_blob: Some("{}".to_string()),
                org_keyring_blob: Some("{}".to_string()),
                signed_policy_artifact: None,
            }),
        )
        .await
        .expect_err("partial blobs must refuse the request shape");
        assert_eq!(error.0, StatusCode::BAD_REQUEST);

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// D3: admission failures propagate exactly as the real route's — an
    /// unknown app is its typed 404, NOT a 200 refusal envelope.
    #[tokio::test]
    async fn unlock_mode_preflight_unknown_app_propagates_the_real_route_404() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);

        let dummy = dummy_preflight_blobs();
        let error = update_unlock_mode_preflight(
            auth,
            State(state),
            Path("never-inserted-app".to_string()),
            Json(preflight_request("password", Some(&dummy))),
        )
        .await
        .expect_err("the unknown app must propagate the real 404");
        assert_eq!(error.0, StatusCode::NOT_FOUND);
        assert_eq!(error.1.0["error"], "app not found");

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// D4: the app-status conflicts the real route raises (Deleting /
    /// Stopped) answer 200 with the reapply texts.
    #[tokio::test]
    async fn unlock_mode_preflight_status_conflicts_use_the_reapply_texts() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);

        let dummy = dummy_preflight_blobs();
        set_app_status(&pool, fixture.app.id, "deleting").await;
        let Json(body) = update_unlock_mode_preflight(
            auth.clone(),
            State(state.clone()),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&dummy))),
        )
        .await
        .expect("the deleting conflict is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(body.reason.as_deref(), Some("app deletion is in progress"));

        set_app_status(&pool, fixture.app.id, "stopped").await;
        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&dummy))),
        )
        .await
        .expect("the stopped conflict is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(
            body.reason.as_deref(),
            Some("start the stopped app before deploying")
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// D5 (read-only, refusal side): the cap#380 refusal reads the app and
    /// its launch identities and writes NOTHING — the #424 row snapshot
    /// (apps, containers, resources, deployments, receipts, audit, jobs)
    /// is byte-identical before and after.
    #[tokio::test]
    async fn unlock_mode_preflight_no_identity_refusal_changes_no_rows() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);

        let before = unlock_transition_row_snapshot(&pool, fixture.app.id).await;
        let dummy = dummy_preflight_blobs();
        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&dummy))),
        )
        .await
        .expect("the refusal is an answer");
        assert!(!body.allowed);
        let after = unlock_transition_row_snapshot(&pool, fixture.app.id).await;
        assert_eq!(before, after, "a refused pre-flight must write nothing");

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// D4/D5 (the allowed side, the strongest form): with an admissible
    /// launch identity and matching signed blobs the pre-flight answers
    /// `allowed: true`, and STILL writes nothing — no lane, no receipt, no
    /// audit, no job. And with the signing service configured at a dead
    /// endpoint, an allowed answer also proves the pre-flight makes ZERO
    /// signing-service requests (any request would fail closed and turn
    /// this into a 5xx refusal, not an allow).
    #[tokio::test]
    async fn unlock_mode_preflight_allows_and_changes_nothing_with_no_signing_service_call() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        insert_preflight_launch_identity(&pool, &fixture).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        // A dead signing service: any signing-service request fails closed
        // (loopback connection refused), so an `allowed` answer is a proof
        // that none was made.
        state.signing_service = Some(
            crate::signing_service::SigningServiceClient::new(
                "http://127.0.0.1:9".to_string(),
                None,
            )
            .expect("dead signing service client"),
        );
        let auth = preflight_auth(&fixture);
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (_artifacts, _signed, blobs) = test_signing_artifacts_with_pod_groups(
            &fixture.app,
            Uuid::new_v4(),
            image_digest,
            &api_signing_pubkey,
            None,
            "password",
            Vec::new(),
        );

        let before = unlock_transition_row_snapshot(&pool, fixture.app.id).await;
        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&blobs))),
        )
        .await
        .expect("the pre-flight must answer, not error");
        assert!(
            body.allowed,
            "an admissible identity and matching blobs must be allowed: {:?}",
            body.reason
        );
        let after = unlock_transition_row_snapshot(&pool, fixture.app.id).await;
        assert_eq!(
            before, after,
            "an ALLOWED pre-flight must still write nothing"
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// cap#448 parity: a storage destination under the platform-reserved
    /// /state/.enclava subtree refuses with the real validation text, as a
    /// 200 reason — the same refusal the real deploy route raises, seen
    /// BEFORE any TEE work.
    #[tokio::test]
    async fn unlock_mode_preflight_storage_destination_refusal_uses_the_real_text() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        insert_preflight_launch_identity(&pool, &fixture).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (_artifacts, _signed, blobs) = test_signing_artifacts_with_pod_groups(
            &fixture.app,
            Uuid::new_v4(),
            image_digest,
            &api_signing_pubkey,
            None,
            "password",
            vec![serde_json::json!({
                "source": "state-mount:/data",
                "destination": "/state/.enclava/config-store",
                "type": "kubernetes-volume-subpath",
                "options": [],
            })],
        );

        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&blobs))),
        )
        .await
        .expect("the storage refusal is an answer, not an error");
        assert!(!body.allowed);
        let reason = body.reason.as_deref().expect("reason present");
        assert!(
            reason.contains("storage destination /state/.enclava/config-store"),
            "the reason must name the destination: {reason}"
        );
        assert!(
            reason.contains("platform-reserved /state/.enclava subtree"),
            "the reason must name the reserved subtree: {reason}"
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// Review round 1 (thread 1): the reapply observation's generation
    /// conflicts are CLIENT-STATE refusals — an in-progress generation must
    /// answer 200 `allowed: false` with the real text, not escape as the
    /// real route's 409 (only a successful HTTP response reaches the CLI's
    /// refusal branch).
    #[tokio::test]
    async fn unlock_mode_preflight_in_progress_generation_is_a_200_refusal() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        insert_preflight_launch_identity_drifted(&pool, &fixture, "applying", None).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (_artifacts, _signed, blobs) = test_signing_artifacts_with_pod_groups(
            &fixture.app,
            Uuid::new_v4(),
            image_digest,
            &api_signing_pubkey,
            None,
            "password",
            Vec::new(),
        );

        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&blobs))),
        )
        .await
        .expect("the in-progress conflict is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(
            body.reason.as_deref(),
            Some("current deployment generation is still in progress")
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// Review round 1 (thread 1): a digest that disagrees with the current
    /// generation is likewise a 200 refusal with the real text.
    #[tokio::test]
    async fn unlock_mode_preflight_generation_digest_mismatch_is_a_200_refusal() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        // The serving generation pins a DIFFERENT digest than the app's
        // primary container — the exact drift the observation guards
        // (seeded at insert time; the row is immutable afterwards).
        insert_preflight_launch_identity_drifted(
            &pool,
            &fixture,
            "healthy",
            Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        )
        .await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (_artifacts, _signed, blobs) = test_signing_artifacts_with_pod_groups(
            &fixture.app,
            Uuid::new_v4(),
            image_digest,
            &api_signing_pubkey,
            None,
            "password",
            Vec::new(),
        );

        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&blobs))),
        )
        .await
        .expect("the digest mismatch is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(
            body.reason.as_deref(),
            Some("current runtime does not match its deployment generation")
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// Review round 1 (thread 1): the 4xx/5xx split itself — a client-state
    /// conflict becomes the 200 refusal envelope, a database failure keeps
    /// the real route's error (admission and server failures stay loud).
    #[test]
    fn preflight_client_state_split_wraps_4xx_and_propagates_5xx() {
        let Json(body) =
            preflight_client_state_refusal(unlock_transition_conflict("busy right now"))
                .expect("a 409 conflict is a client-state refusal");
        assert!(!body.allowed);
        assert_eq!(body.reason.as_deref(), Some("busy right now"));

        let error = preflight_client_state_refusal(unlock_database_error())
            .expect_err("a database failure must stay an error");
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.1.0["error"], "database error");
    }

    /// A corrupted customer signature refuses with the real signing error
    /// code, as a 200 reason (signed_artifact_invalid): the CLI's operator
    /// sees the same code the real route would have produced, before the
    /// TEE step.
    #[tokio::test]
    async fn unlock_mode_preflight_bad_signature_refuses_with_the_signing_code() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        insert_preflight_launch_identity(&pool, &fixture).await;
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);
        let api_signing_pubkey = crate::auth::jwt::public_key_base64(&state.signing_key);
        let image_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (_artifacts, _signed, mut blobs) = test_signing_artifacts_with_pod_groups(
            &fixture.app,
            Uuid::new_v4(),
            image_digest,
            &api_signing_pubkey,
            None,
            "password",
            Vec::new(),
        );
        // Corrupt the descriptor's ed25519 signature: one hex digit in the
        // middle of the signature field is flipped, so the envelope still
        // parses but the signature no longer verifies.
        let mut envelope: serde_json::Value = serde_json::from_str(&blobs.customer_descriptor_blob)
            .expect("the fixture envelope parses");
        let mut signature = envelope["signature"]
            .as_str()
            .expect("the fixture envelope carries a signature")
            .to_string();
        let mid = signature.len() / 2;
        let flipped = if signature.as_bytes()[mid] == b'0' {
            b'1'
        } else {
            b'0'
        };
        unsafe { signature.as_bytes_mut()[mid] = flipped }
        envelope["signature"] = serde_json::Value::String(signature);
        blobs.customer_descriptor_blob =
            serde_json::to_string(&envelope).expect("the corrupted envelope serializes");

        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&blobs))),
        )
        .await
        .expect("the signature refusal is an answer, not an error");
        assert!(!body.allowed);
        assert_eq!(
            body.reason.as_deref(),
            Some("signed_artifact_signature_invalid"),
            "the real route's stable code for a failed ed25519 verification, as the reason"
        );

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }

    /// The unchanged case: a password app asking for password is allowed
    /// WITHOUT touching the launch-identity store or the blobs' content
    /// (the same early-allow the real route answers with "unchanged").
    #[tokio::test]
    async fn unlock_mode_preflight_allows_the_unchanged_mode_without_identity_reads() {
        let pool = database_test_pool().await;
        let fixture = insert_unlock_test_app(&pool).await;
        sqlx::query("UPDATE apps SET unlock_mode = 'password'::unlock_enum WHERE id = $1")
            .bind(fixture.app.id)
            .execute(&pool)
            .await
            .expect("set the fixture app to password mode");
        let mut state = crate::test_support::lazy_state();
        state.db = pool.clone();
        let auth = preflight_auth(&fixture);
        // No launch identity seeded and blobs that would fail every check:
        // the unchanged allow must fire before any of that.
        let blobs = UnlockPreflightTestBlobs {
            customer_descriptor_blob: "not-a-blob".to_string(),
            org_keyring_blob: "not-a-blob".to_string(),
            signed_policy_artifact: "not-a-blob".to_string(),
        };

        let Json(body) = update_unlock_mode_preflight(
            auth,
            State(state),
            Path(fixture.app.name.clone()),
            Json(preflight_request("password", Some(&blobs))),
        )
        .await
        .expect("the unchanged case is an answer");
        assert!(
            body.allowed,
            "password -> password is unchanged and allowed: {:?}",
            body.reason
        );
        assert_eq!(body.reason, None);

        delete_unlock_test_org(&pool, fixture.app.org_id).await;
    }
}
