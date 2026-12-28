use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use clap::Args;
use enclava_verifier::{
    AppraisalResult, MAX_PROOF_BUNDLE_BYTES, MAX_STATIC_VERIFICATION_MATERIAL_BYTES,
    PROOF_BUNDLE_MEDIA_TYPE, PROOF_BUNDLE_V2_MEDIA_TYPE, ParsedBundle, ProofMaterial, Verdict,
    VerificationContext, parse_bundle, tls_leaf_spki_sha256, verify, verify_v2,
};
use futures::StreamExt;
use rand::TryRng;
use rand::rngs::SysRng;

#[derive(Args)]
pub struct VerifyArgs {
    /// HTTPS origin to verify directly
    #[arg(value_name = "HTTPS_ORIGIN", conflicts_with = "bundle")]
    origin: Option<String>,
    /// Appraisal policy obtained independently of the target
    #[arg(long, value_name = "PATH")]
    policy: PathBuf,
    /// Verify a previously saved proof bundle (historical evidence)
    #[arg(long, value_name = "PATH", conflicts_with = "origin")]
    bundle: Option<PathBuf>,
    /// Save the exact live proof-bundle bytes. The run then asks for a v1
    /// bundle, which is a standalone record
    #[arg(long, value_name = "PATH", requires = "origin")]
    save_bundle: Option<PathBuf>,
    /// Emit the canonical result schema as compact JSON
    #[arg(long)]
    json: bool,
}

pub async fn run(args: VerifyArgs) -> Result<(), Box<dyn std::error::Error>> {
    run_with(args, || proof_client().build()).await
}

/// `run` with the HTTP client built on demand: appraising a saved v1 bundle
/// is offline and needs none.
async fn run_with(
    args: VerifyArgs,
    http_client: impl FnOnce() -> reqwest::Result<reqwest::Client>,
) -> Result<(), Box<dyn std::error::Error>> {
    let policy = tokio::fs::read(&args.policy).await?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (bundle, context, historical) = match (args.origin.as_deref(), args.bundle.as_ref()) {
        (Some(origin), None) => {
            let result = appraise_live(
                &http_client()?,
                &normalize_origin(origin)?,
                &policy,
                args.save_bundle.as_deref(),
            )
            .await?;
            report_result(&result, args.json, false)?;
            if result.verdict != Verdict::Pass {
                return Err(format!("verification result: {:?}", result.verdict).into());
            }
            return Ok(());
        }
        (None, Some(path)) => {
            let bundle = tokio::fs::read(path).await?;
            // A saved v2 response re-verifies by re-fetching its
            // content-addressed material from the bundle's own origin
            // (the blobs are immutable, so the keep window keeps an old
            // response completable for a while after a renewal). A v1
            // bundle keeps the historical path unchanged.
            match parse_bundle(&bundle)? {
                ParsedBundle::V2(parsed) => {
                    let context = VerificationContext {
                        challenge_nonce: parsed.challenge_nonce,
                        expected_target_origin: parsed.target_origin.to_owned(),
                        now_unix_seconds: now,
                        observed_channel_spki_sha256: None,
                    };
                    let result =
                        verify_v2_bundle(&http_client()?, "", &bundle, context, &policy).await?;
                    report_result(&result, args.json, true)?;
                    if result.verdict != Verdict::Pass {
                        return Err(format!("verification result: {:?}", result.verdict).into());
                    }
                    return Ok(());
                }
                ParsedBundle::V1(parsed) => {
                    let challenge_nonce = parsed.challenge_nonce;
                    let expected_target_origin = parsed.target_origin.to_owned();
                    (
                        bundle,
                        VerificationContext {
                            challenge_nonce,
                            expected_target_origin,
                            now_unix_seconds: now,
                            observed_channel_spki_sha256: None,
                        },
                        true,
                    )
                }
            }
        }
        _ => return Err("provide either HTTPS_ORIGIN or --bundle PATH".into()),
    };
    let result = verify(&bundle, &policy, context);
    report_result(&result, args.json, historical)?;
    if result.verdict != Verdict::Pass {
        return Err(format!("verification result: {:?}", result.verdict).into());
    }
    Ok(())
}

/// Appraise a live origin. If the proxy no longer holds a blob the v2 bundle
/// named (it restarted, or the blob left its keep window), request new
/// evidence once, as `docs/verification/contracts-v2.md` describes: a fresh
/// nonce, a fresh bundle and the full verification.
async fn appraise_live(
    client: &reqwest::Client,
    origin: &str,
    policy: &[u8],
    save_bundle: Option<&Path>,
) -> Result<AppraisalResult, Box<dyn std::error::Error>> {
    match appraise_once(client, origin, policy, save_bundle).await {
        Err(error) if error.is::<MaterialGone>() => {
            appraise_once(client, origin, policy, save_bundle)
                .await
                .map_err(|retry| {
                    format!(
                        "{error}; retried once with a fresh nonce and proof bundle, \
                         and the retry also failed: {retry}"
                    )
                    .into()
                })
        }
        outcome => outcome,
    }
}

/// One live appraisal under its own nonce.
async fn appraise_once(
    client: &reqwest::Client,
    origin: &str,
    policy: &[u8],
    save_bundle: Option<&Path>,
) -> Result<AppraisalResult, Box<dyn std::error::Error>> {
    let mut nonce = [0; 32];
    SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|err| format!("os entropy unavailable: {err}"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (bundle, media, channel_spki) = fetch_bundle_with(
        client,
        origin,
        &nonce,
        media_to_advertise(save_bundle.is_some()),
    )
    .await?;
    if let Some(path) = save_bundle {
        if media != BundleMedia::V1 {
            return Err(
                "the endpoint answered a v1-only request with a v2 proof bundle; nothing was saved"
                    .into(),
            );
        }
        tokio::fs::write(path, &bundle).await?;
    }
    let context = VerificationContext {
        challenge_nonce: nonce,
        expected_target_origin: origin.to_owned(),
        now_unix_seconds: now,
        observed_channel_spki_sha256: Some(channel_spki),
    };
    match media {
        BundleMedia::V2 => verify_v2_bundle(client, origin, &bundle, context, policy).await,
        BundleMedia::V1 => Ok(verify(&bundle, policy, context)),
    }
}

fn report_result(
    result: &enclava_verifier::AppraisalResult,
    json: bool,
    historical: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        println!("{}", serde_json::to_string(result)?);
    } else {
        println!("{}", serde_json::to_string_pretty(result)?);
        if historical {
            eprintln!("Historical appraisal: this saved bundle does not prove current liveness.");
        }
    }
    Ok(())
}

pub(crate) fn normalize_origin(input: &str) -> Result<String, Box<dyn std::error::Error>> {
    let url = reqwest::Url::parse(input)?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "target must be an HTTPS origin without credentials, path, query, or fragment".into(),
        );
    }
    Ok(url.origin().ascii_serialization())
}

/// Which proof-bundle shape the endpoint answered with (cap#459). The
/// request advertises v2 first and v1 as fallback: a v1 proxy ignores
/// Accept entirely and answers v1, so the fallback costs no extra round
/// trip; the dispatch is on the response media type, never on sniffing
/// the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BundleMedia {
    V1,
    V2,
}

/// A saved bundle is kept as a historical record and must stand on its
/// own. Only a v1 bundle carries its material; a v2 response needs the
/// material route again, which stops serving a digest after a restart.
/// So a run that saves asks for v1.
pub(crate) fn media_to_advertise(saving: bool) -> BundleMedia {
    if saving {
        BundleMedia::V1
    } else {
        BundleMedia::V2
    }
}

/// The Accept header each consumer sends (cap#459): a v2-capable
/// caller (verify) advertises v2 first with v1 as the fallback; a
/// v1-only caller (describe) advertises v1 alone, and a v2 proxy
/// answers v1 byte-identically to a v1-only Accept — so a v1-only
/// consumer keeps working across a proxy upgrade. Extracted so the
/// negotiation is regression-tested (devin review, PR #479).
pub(crate) fn accept_header_for(advertise: BundleMedia) -> String {
    match advertise {
        BundleMedia::V2 => format!("{PROOF_BUNDLE_V2_MEDIA_TYPE}, {PROOF_BUNDLE_MEDIA_TYPE}"),
        BundleMedia::V1 => PROOF_BUNDLE_MEDIA_TYPE.to_string(),
    }
}

/// The fallback contract (cap#459): the client advertises v2 first,
/// v1 as fallback; a v1 proxy ignores Accept and answers v1
/// (Content-Type v1), a v2 proxy answers v2. The dispatch is on the
/// response media type alone — parameters such as `; charset=utf-8`
/// are ignored, and any other type is an error, never a guess.
pub(crate) fn bundle_media_from_content_type(value: Option<&str>) -> Option<BundleMedia> {
    let value = value?.split(';').next()?.trim();
    match value {
        PROOF_BUNDLE_MEDIA_TYPE => Some(BundleMedia::V1),
        PROOF_BUNDLE_V2_MEDIA_TYPE => Some(BundleMedia::V2),
        _ => None,
    }
}

pub(crate) async fn fetch_bundle(
    origin: &str,
    nonce: &[u8; 32],
    advertise: BundleMedia,
) -> Result<(Vec<u8>, BundleMedia, [u8; 32]), Box<dyn std::error::Error>> {
    fetch_bundle_with(&proof_client().build()?, origin, nonce, advertise).await
}

/// The proof fetch's client: no redirects, a bounded wait, and the peer
/// certificate kept for the TLS-channel binding.
fn proof_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .tls_info(true)
}

async fn fetch_bundle_with(
    client: &reqwest::Client,
    origin: &str,
    nonce: &[u8; 32],
    advertise: BundleMedia,
) -> Result<(Vec<u8>, BundleMedia, [u8; 32]), Box<dyn std::error::Error>> {
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let url = format!("{origin}/.well-known/confidential/proof-bundle?nonce={nonce}");
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, accept_header_for(advertise))
        .send()
        .await
        .map_err(|error| proof_request_error(&error))?;
    if !response.status().is_success() {
        let status = response.status();
        return Err(match refusal_code(response).await {
            Some(code) => format!("proof endpoint returned {status} (error code: {code})"),
            None => format!("proof endpoint returned {status} or an invalid response"),
        }
        .into());
    }
    let media = bundle_media_from_content_type(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
    )
    .ok_or_else(|| {
        format!(
            "proof endpoint returned {} or an invalid response",
            response.status()
        )
    })?;
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PROOF_BUNDLE_BYTES as u64)
    {
        return Err(format!(
            "proof endpoint returned {} or an invalid response",
            response.status()
        )
        .into());
    }
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .ok_or("TLS peer certificate unavailable")?
        .to_vec();
    let channel_spki = tls_leaf_spki_sha256(&leaf)?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > MAX_PROOF_BUNDLE_BYTES {
            return Err("proof bundle exceeds the size limit".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, media, channel_spki))
}

const MAX_REFUSAL_BODY_BYTES: usize = 1_024;
const MAX_REFUSAL_CODE_BYTES: usize = 64;

/// The `error` code of a refusal body. The body comes from the unverified
/// target, so the read is bounded and only a short code from a fixed character
/// set is ever shown.
async fn refusal_code(response: reqwest::Response) -> Option<String> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if body.len().saturating_add(chunk.len()) > MAX_REFUSAL_BODY_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let body: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let code = body.get("error")?.as_str().filter(|code| {
        (1..=MAX_REFUSAL_CODE_BYTES).contains(&code.len())
            && code
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    });
    Some(code.unwrap_or("unrecognised").to_owned())
}

/// The material route answered 404: the proxy does not hold a blob the
/// response named. Only new evidence helps; the digest is not asked again.
#[derive(Debug, thiserror::Error)]
#[error(
    "material {0} is no longer served (HTTP 404 Not Found); the proxy keep window \
     may have moved past this digest"
)]
struct MaterialGone(String);

/// Fetch one content-addressed material blob from the proxy's material
/// route (cap#459): `GET {origin}/.well-known/confidential/proof-material/
/// <sha256-hex>`. The blob is immutable and digest-checked, so the TLS
/// channel is only a transport; a 404 means the keep window no longer
/// serves this digest.
async fn fetch_material(
    client: &reqwest::Client,
    origin: &str,
    digest: &[u8; 32],
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let url = format!(
        "{origin}/.well-known/confidential/proof-material/{}",
        hex::encode(digest)
    );
    let response = client.get(url).send().await?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(MaterialGone(name.to_owned()).into());
    }
    if !status.is_success() {
        return Err(format!(
            "material {name} is no longer served (HTTP {status}); the proxy keep window \
             may have moved past this digest"
        )
        .into());
    }
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(format!("material {name} exceeds its byte limit").into());
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("material {name} exceeds its byte limit").into());
        }
        body.extend_from_slice(&chunk);
    }
    let actual: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(&body).into()
    };
    if actual != *digest {
        return Err(format!(
            "material {name} does not match its digest ({})",
            hex::encode(actual)
        )
        .into());
    }
    Ok(body)
}

/// The v1 field limits double as the material route's per-blob caps:
/// the reassembled bundle enforces them anyway; capping the fetch keeps
/// a hostile proxy from streaming unbounded bytes.
pub(crate) const MAX_TLS_LEAF_DER_BLOB_BYTES: usize = 16_384;
pub(crate) const MAX_AMD_ENDORSEMENTS_BLOB_BYTES: usize = 131_072;

/// Verify a v2 bundle: parse it, fetch the three content-addressed
/// blobs, and run the v2 verification. Returns the parsed bundle's
/// target origin and challenge nonce for the caller's context.
async fn verify_v2_bundle(
    client: &reqwest::Client,
    origin: &str,
    bundle_v2_bytes: &[u8],
    context: VerificationContext,
    policy: &[u8],
) -> Result<enclava_verifier::AppraisalResult, Box<dyn std::error::Error>> {
    let bundle = parse_bundle(bundle_v2_bytes)?;
    let v2 = match bundle {
        ParsedBundle::V2(v2) => v2,
        ParsedBundle::V1(_) => {
            return Err("the endpoint answered with a v1 bundle on the v2 path".into());
        }
    };
    let material_origin = if origin.is_empty() {
        v2.target_origin
    } else {
        origin
    };
    let tls_leaf_der = fetch_material(
        client,
        material_origin,
        &v2.tls_leaf_sha256,
        "tls_leaf_der",
        MAX_TLS_LEAF_DER_BLOB_BYTES,
    )
    .await?;
    let amd_endorsements = fetch_material(
        client,
        material_origin,
        &v2.amd_endorsements_sha256,
        "amd_endorsements",
        MAX_AMD_ENDORSEMENTS_BLOB_BYTES,
    )
    .await?;
    let static_material = fetch_material(
        client,
        material_origin,
        &v2.static_material_sha256,
        "static_material",
        MAX_STATIC_VERIFICATION_MATERIAL_BYTES,
    )
    .await?;
    Ok(verify_v2(
        bundle_v2_bytes,
        ProofMaterial {
            tls_leaf_der: &tls_leaf_der,
            amd_endorsements: &amd_endorsements,
            static_material: &static_material,
        },
        policy,
        context,
    ))
}

// Peer-neutral: with a proxy configured, the rejected certificate can be the
// proxy's rather than the target's, and the error does not say which.
const UNTRUSTED_ISSUER_HINT: &str = "\nhint: the TLS certificate presented for this request \
does not chain to a root this machine trusts, so the proof bundle was never requested. CA \
validation stays on: if the target (or an HTTPS proxy in the path) uses a non-public CA (a test \
environment on Let's Encrypt staging, a private PKI), trust that root on this machine first; on \
Linux, SSL_CERT_FILE=<PEM bundle> replaces the trusted roots for one invocation.";

// macOS reports a chain that ends in a root it does not trust as
// errSecNotTrusted, but uses the same status for other policy refusals, so
// this hint names the usual cause without asserting it.
const APPLE_NOT_TRUSTED_HINT: &str = "\nhint: macOS did not trust the TLS certificate presented \
for this request (errSecNotTrusted), so the proof bundle was never requested. The usual cause is \
a chain to a root this Mac does not trust: if the target (or an HTTPS proxy in the path) uses a \
non-public CA (a test environment on Let's Encrypt staging, a private PKI), trust that root in \
the keychain first. CA validation stays on.";

/// A failed proof-bundle request names its whole cause chain. reqwest's own
/// message stops at "error sending request for url (…)", which hides whether
/// DNS, TCP, or the TLS chain check refused — cap#458 was misread as an
/// origin rejecting the nonce when the CLI had refused an untrusted issuer.
fn proof_request_error(error: &reqwest::Error) -> String {
    let mut message = error.to_string();
    let mut hint = None;
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let text = cause.to_string();
        if !message.ends_with(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        hint = hint.or_else(|| trust_hint(cause));
        source = cause.source();
    }
    if let Some(hint) = hint {
        message.push_str(hint);
    }
    message
}

/// The trust-store hint for a certificate rejection, if it is one.
///
/// - `UnknownIssuer`: the chain reaches no trusted root. webpki (Linux) says
///   so directly, Windows through `CERT_E_UNTRUSTEDROOT`, macOS through
///   `errSecCreateChainFailed` when the chain cannot be completed.
/// - macOS `errSecNotTrusted` (-67843): the chain ends in a root the keychain
///   does not trust, e.g. a server that sends its private root.
///   rustls-platform-verifier leaves that status unmapped, as an `Other`
///   whose text ends with the code, so it is matched by that suffix.
///
/// Everything else keeps its cause without a hint: expired, wrong-name,
/// revoked or wrong-usage certificates, and every other `Other` (macOS expiry
/// among them), are not trust-store problems.
///
/// rustls reaches the reqwest chain inside nested `io::Error`s (the
/// connector's `Other` around tokio-rustls's `InvalidData`), and
/// `io::Error::source()` skips the error it wraps, so unwrap them explicitly.
fn trust_hint(mut error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    use rustls::CertificateError;
    loop {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return match tls {
                rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
                    Some(UNTRUSTED_ISSUER_HINT)
                }
                rustls::Error::InvalidCertificate(CertificateError::Other(other))
                    if other.0.to_string().ends_with(": -67843") =>
                {
                    Some(APPLE_NOT_TRUSTED_HINT)
                }
                _ => None,
            };
        }
        error = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_type_dispatch_selects_the_response_shape() {
        use super::BundleMedia;
        assert_eq!(
            bundle_media_from_content_type(Some("application/vnd.enclava.proof-bundle.v1")),
            Some(BundleMedia::V1)
        );
        assert_eq!(
            bundle_media_from_content_type(Some("application/vnd.enclava.proof-bundle.v2")),
            Some(BundleMedia::V2)
        );
        // Parameters are ignored: a proxy that appends a charset still
        // negotiates its version.
        assert_eq!(
            bundle_media_from_content_type(Some(
                "application/vnd.enclava.proof-bundle.v2; charset=utf-8"
            )),
            Some(BundleMedia::V2)
        );
        // Anything else — including a missing header — is an error,
        // never a guess.
        assert_eq!(bundle_media_from_content_type(Some("text/plain")), None);
        assert_eq!(bundle_media_from_content_type(None), None);
    }

    #[test]
    fn accept_headers_pin_the_negotiation_per_consumer() {
        use super::BundleMedia;
        // verify: v2 first, v1 fallback — one request, no extra round
        // trip when the proxy is v1-only.
        assert_eq!(
            accept_header_for(BundleMedia::V2),
            "application/vnd.enclava.proof-bundle.v2, application/vnd.enclava.proof-bundle.v1"
        );
        // describe: v1 ONLY — it cannot read a v2 answer, so it must
        // never ask for one.
        assert_eq!(
            accept_header_for(BundleMedia::V1),
            "application/vnd.enclava.proof-bundle.v1"
        );
    }

    #[test]
    fn a_saving_run_asks_for_the_standalone_v1_bundle() {
        assert_eq!(
            accept_header_for(media_to_advertise(true)),
            "application/vnd.enclava.proof-bundle.v1"
        );
        assert_eq!(
            accept_header_for(media_to_advertise(false)),
            "application/vnd.enclava.proof-bundle.v2, application/vnd.enclava.proof-bundle.v1"
        );
    }

    #[test]
    fn accepts_only_bare_https_origins() {
        assert_eq!(
            normalize_origin("https://Example.com/").unwrap(),
            "https://example.com"
        );
        for invalid in [
            "http://example.com",
            "https://example.com/path",
            "https://user@example.com",
        ] {
            assert!(normalize_origin(invalid).is_err());
        }
    }

    /// A TLS acceptor whose leaf (valid for 127.0.0.1) chains to a freshly
    /// minted CA no trust store holds — the shape of a Let's Encrypt staging
    /// tenant certificate seen from a machine that does not trust staging.
    fn untrusted_issuer_acceptor() -> tokio_rustls::TlsAcceptor {
        use openssl::{
            asn1::Asn1Time,
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::{PKey, Private},
            x509::{
                X509, X509NameBuilder,
                extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName},
            },
        };
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ca_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let leaf_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let name = |cn: &str| {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            name.build()
        };
        let root = name("untrusted test root");
        // A leaf named like its issuer reads as self-signed: Windows then
        // reports a bad signature instead of an untrusted root.
        let leaf_name = name("untrusted test leaf");
        // `leaf_san = None` mints the self-signed root; `Some` a leaf it signs.
        let certificate = |serial: u32, key: &PKey<Private>, leaf_san: Option<&str>| {
            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            builder
                .set_subject_name(if leaf_san.is_some() {
                    &leaf_name
                } else {
                    &root
                })
                .unwrap();
            builder.set_issuer_name(&root).unwrap();
            builder.set_pubkey(key).unwrap();
            builder
                .set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            match leaf_san {
                None => builder
                    .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap(),
                Some(ip) => {
                    builder
                        .append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
                        .unwrap();
                    let san = SubjectAlternativeName::new()
                        .ip(ip)
                        .build(&builder.x509v3_context(None, None))
                        .unwrap();
                    builder.append_extension(san).unwrap();
                }
            }
            builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
            builder.build()
        };
        let ca = certificate(1, &ca_key, None);
        let leaf = certificate(2, &leaf_key, Some("127.0.0.1"));
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::CertificateDer::from(leaf.to_der().unwrap()),
                rustls::pki_types::CertificateDer::from(ca.to_der().unwrap()),
            ],
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.private_key_to_pkcs8().unwrap())
                .into(),
        )
        .unwrap();
        tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
    }

    /// The production fetch minus proxy discovery, so an `HTTPS_PROXY` in the
    /// developer's shell cannot turn the loopback requests into proxy failures.
    async fn fetch_loopback(origin: &str) -> String {
        let client = proof_client().no_proxy().build().unwrap();
        fetch_bundle_with(&client, origin, &[7; 32], BundleMedia::V2)
            .await
            .unwrap_err()
            .to_string()
    }

    // cap#458: an untrusted issuer must surface as a certificate rejection
    // with the trust remedy, not as a bare "error sending request" that reads
    // like an origin-side failure.
    #[tokio::test]
    async fn untrusted_issuer_names_the_certificate_rejection_and_the_remedy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = untrusted_issuer_acceptor();
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                // The client aborts the handshake; the server side outcome is moot.
                let _ = acceptor.accept(stream).await;
            }
        });

        let error = fetch_loopback(&format!("https://{addr}")).await;
        server.abort();

        assert!(
            error.starts_with("error sending request for url (https://127.0.0.1:"),
            "{error}"
        );
        assert!(error.contains("invalid peer certificate"), "{error}");
        #[cfg(target_os = "linux")]
        assert!(error.contains("UnknownIssuer"), "{error}");
        // The server sends its root: macOS reports that as errSecNotTrusted.
        assert!(
            error.ends_with(UNTRUSTED_ISSUER_HINT)
                || (cfg!(target_vendor = "apple") && error.ends_with(APPLE_NOT_TRUSTED_HINT)),
            "{error}"
        );
    }

    #[tokio::test]
    async fn transport_failures_keep_their_cause_without_the_trust_hint() {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();

        let error = fetch_loopback(&format!("https://{addr}")).await;

        // The cause follows the URL instead of being dropped.
        let (_, cause) = error.split_once("): ").expect("cause chain rendered");
        assert!(!cause.is_empty(), "{error}");
        assert!(!error.contains("hint:"), "{error}");
    }

    // Only a chain to no trusted root earns a trust-store hint. Expired or
    // wrong-name certificates, and the other platform failures
    // rustls-platform-verifier leaves as `Other` (macOS expiry, wrong EKU),
    // keep their cause alone: re-trusting a root would not fix them.
    #[test]
    fn only_untrusted_roots_earn_a_trust_hint() {
        use rustls::{CertificateError, Error as TlsError, OtherError};
        // The connector's io::Error(Other) around tokio-rustls's InvalidData.
        let nested = |cause: CertificateError| {
            std::io::Error::other(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                TlsError::InvalidCertificate(cause),
            ))
        };
        // rustls-platform-verifier's unmapped form: "<description>: <code>".
        let platform_other = |text: &str| {
            CertificateError::Other(OtherError(std::sync::Arc::from(Box::<
                dyn std::error::Error + Send + Sync,
            >::from(text))))
        };

        assert_eq!(
            trust_hint(&nested(CertificateError::UnknownIssuer)),
            Some(UNTRUSTED_ISSUER_HINT)
        );
        // macOS CI, a server that sends its untrusted root.
        assert_eq!(
            trust_hint(&nested(platform_other(
                "\u{201c}untrusted test root\u{201d} certificate is not trusted: -67843"
            ))),
            Some(APPLE_NOT_TRUSTED_HINT)
        );
        for cause in [
            CertificateError::Expired,
            CertificateError::NotValidForName,
            CertificateError::Revoked,
            CertificateError::InvalidPurpose,
            platform_other("\u{201c}example.com\u{201d} certificate is expired: -67818"),
            // Windows CI, a leaf named like its issuer.
            platform_other(
                "The signature of the certificate cannot be verified. (os error -2146869244)",
            ),
        ] {
            let error = nested(cause);
            assert_eq!(trust_hint(&error), None, "{error}");
        }
        assert_eq!(
            trust_hint(&std::io::Error::other("connection refused")),
            None
        );
    }

    /// One scripted loopback answer, given the request target.
    type Answer = Box<dyn FnOnce(&str) -> (u16, &'static str, Vec<u8>) + Send>;

    fn answer(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Answer {
        let body = body.into();
        Box::new(move |_| (status, content_type, body))
    }

    /// Serves the answers in order, one TLS connection each, and records
    /// every request target.
    async fn scripted_server(
        answers: Vec<Answer>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        let acceptor = untrusted_issuer_acceptor();
        tokio::spawn(async move {
            for answer in answers {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                let target = request.split(' ').nth(1).unwrap().to_owned();
                let (status, content_type, body) = answer(&target);
                record.lock().unwrap().push(target);
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        (origin, seen)
    }

    /// The scripted server's certificate is untrusted on purpose elsewhere in
    /// these tests; these ones are about what happens after the handshake.
    fn scripted_client() -> reqwest::Client {
        proof_client()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap()
    }

    async fn refused(body: &str) -> String {
        let (origin, _) =
            scripted_server(vec![answer(400, "application/json", body.as_bytes())]).await;
        fetch_bundle_with(&scripted_client(), &origin, &[7; 32], BundleMedia::V1)
            .await
            .unwrap_err()
            .to_string()
    }

    #[tokio::test]
    async fn a_refusal_names_the_proxy_error_code() {
        for code in [
            "nonce_invalid",
            "target_origin_missing",
            "quote_busy",
            "attestation-agent-unreachable",
        ] {
            assert_eq!(
                refused(&format!(r#"{{"error":"{code}"}}"#)).await,
                format!("proof endpoint returned 400 Bad Request (error code: {code})")
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_body_is_never_echoed() {
        for body in [
            r#"{"error":"Visit https://example.test"}"#.to_owned(),
            r#"{"error":"\u001b[31mred"}"#.to_owned(),
            format!(r#"{{"error":"{}"}}"#, "a".repeat(65)),
            r#"{"error":{"nested":"value"}}"#.to_owned(),
        ] {
            assert_eq!(
                refused(&body).await,
                "proof endpoint returned 400 Bad Request (error code: unrecognised)"
            );
        }
        for body in [
            "<html>secret page</html>".to_owned(),
            format!(r#"{{"error":"x","pad":"{}"}}"#, "a".repeat(2_000)),
        ] {
            assert_eq!(
                refused(&body).await,
                "proof endpoint returned 400 Bad Request or an invalid response"
            );
        }
    }

    const BLOBS: [&[u8]; 3] = [b"leaf", b"endorsements", b"static"];

    /// A well-formed v2 response for the nonce in the request, naming BLOBS.
    /// It does not pass appraisal; it only has to be appraised.
    fn requested_nonce(target: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(target.split_once("nonce=").unwrap().1)
            .unwrap()
    }

    fn v2_bundle(
        origin: &str,
        nonce: &[u8],
        snp_report: &[u8],
        receipt_key: &[u8],
        blobs: [&[u8]; 3],
    ) -> Vec<u8> {
        use sha2::Digest as _;
        let [leaf, amd, fixed] = blobs.map(|blob| sha2::Sha256::digest(blob).to_vec());
        enclava_common::canonical::ce_v1_bytes(&[
            ("purpose", b"enclava-proof-bundle"),
            ("schema_version", b"2"),
            ("target_origin", origin.as_bytes()),
            ("challenge_nonce", nonce),
            ("created_at_unix_seconds", b"1"),
            ("snp_report", snp_report),
            ("nonce_tree_size", b"1"),
            ("nonce_leaf_index", b"0"),
            ("nonce_inclusion_path", b""),
            ("proxy_receipt_public_key", receipt_key),
            ("tls_leaf_sha256", &leaf),
            ("amd_endorsements_sha256", &amd),
            ("static_material_sha256", &fixed),
        ])
    }

    fn v2_answer() -> Answer {
        Box::new(|target| {
            let nonce = requested_nonce(target);
            let bundle = v2_bundle("https://app.example", &nonce, b"report", b"key", BLOBS);
            (200, PROOF_BUNDLE_V2_MEDIA_TYPE, bundle)
        })
    }

    fn live_fixture_v1() -> Vec<u8> {
        let encoded: String =
            include_str!("../../../enclava-verifier/tests/fixtures/prove-it-live.bundle.b64")
                .split_whitespace()
                .collect();
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap()
    }

    /// The public live fixture reshaped as v2: its policy, an answer that
    /// echoes the requested nonce unless told otherwise, and its three blobs.
    fn fixture_v2(echo: Option<[u8; 32]>) -> (Vec<u8>, Answer, [Answer; 3]) {
        let v1 = live_fixture_v1();
        let records = enclava_common::canonical::ce_v1_decode(&v1).unwrap();
        let field = |label: &str| {
            records
                .iter()
                .find(|record| record.label == label)
                .unwrap()
                .value
                .to_vec()
        };
        let fixed = [
            "cc_init_data_toml",
            "workload_artifacts_json",
            "trustee_policy_json",
            "sigstore_material",
            "provenance_oci_material",
        ]
        .map(|label| (label, field(label)));
        let blobs = [
            field("tls_leaf_der"),
            field("amd_endorsements"),
            enclava_common::canonical::ce_v1_bytes(
                &fixed
                    .each_ref()
                    .map(|(label, value)| (*label, value.as_slice())),
            ),
        ];
        let (report, key) = (field("snp_report"), field("proxy_receipt_public_key"));
        let origin = String::from_utf8(field("target_origin")).unwrap();
        let served = blobs.clone();
        let bundle: Answer = Box::new(move |target| {
            let nonce = echo.map_or_else(|| requested_nonce(target), |nonce| nonce.to_vec());
            let blobs = served.each_ref().map(Vec::as_slice);
            let bundle = v2_bundle(&origin, &nonce, &report, &key, blobs);
            (200, PROOF_BUNDLE_V2_MEDIA_TYPE, bundle)
        });
        let policy =
            include_bytes!("../../../enclava-verifier/tests/fixtures/prove-it-live.policy.json")
                .to_vec();
        let materials = blobs.map(|blob| answer(200, "application/octet-stream", blob));
        (policy, bundle, materials)
    }

    fn check<'a>(result: &'a AppraisalResult, id: &str) -> &'a enclava_verifier::CheckResult {
        result
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("no {id} in {:#?}", result.checks))
    }

    fn blob(index: usize) -> Answer {
        answer(200, "application/octet-stream", BLOBS[index])
    }

    fn gone() -> Answer {
        answer(404, "application/json", r#"{"error":"not_found"}"#)
    }

    #[tokio::test]
    async fn lost_material_is_retried_once_with_new_evidence() {
        let (policy, bundle, [leaf, amd, fixed]) = fixture_v2(None);
        let (origin, seen) =
            scripted_server(vec![v2_answer(), gone(), bundle, leaf, amd, fixed]).await;

        let result = appraise_live(&scripted_client(), &origin, &policy, None)
            .await
            .unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 6, "{seen:?}");
        assert_ne!(seen[0], seen[2], "the retry carries a fresh nonce");
        assert_eq!(
            result.challenge_nonce,
            hex::encode(requested_nonce(&seen[2]))
        );
        for id in [
            "binding.challenge_nonce",
            "material.tls_leaf_sha256",
            "material.amd_endorsements_sha256",
            "material.static_material_sha256",
            "material.static_material_structure",
        ] {
            assert_eq!(
                check(&result, id).outcome,
                enclava_verifier::CheckOutcome::Pass,
                "{id}"
            );
        }
        assert!(
            result
                .checks
                .iter()
                .all(|check| check.reason_code != "MALFORMED_POLICY")
        );
    }

    #[tokio::test]
    async fn the_retried_bundle_must_carry_the_second_nonce() {
        let (policy, bundle, [leaf, amd, fixed]) = fixture_v2(Some([9; 32]));
        let (origin, seen) =
            scripted_server(vec![v2_answer(), gone(), bundle, leaf, amd, fixed]).await;

        let result = appraise_live(&scripted_client(), &origin, &policy, None)
            .await
            .unwrap();

        assert_eq!(result.verdict, Verdict::Fail);
        assert_eq!(
            check(&result, "binding.challenge_nonce").reason_code,
            "NONCE_MISMATCH"
        );
        assert_eq!(seen.lock().unwrap().len(), 6);
    }

    /// Runs one live appraisal that must not be retried. The spare answers
    /// would serve a retry, so that it shows up in the request count.
    async fn single_attempt(
        mut answers: Vec<Answer>,
    ) -> (Result<AppraisalResult, Box<dyn std::error::Error>>, usize) {
        answers.extend([v2_answer(), blob(0), blob(1), blob(2)]);
        let (origin, seen) = scripted_server(answers).await;
        let outcome = appraise_live(&scripted_client(), &origin, b"{}", None).await;
        let requests = seen.lock().unwrap().len();
        (outcome, requests)
    }

    #[tokio::test]
    async fn only_lost_material_is_retried() {
        let failing = answer(500, "application/json", r#"{"error":"clock_invalid"}"#);
        let (outcome, requests) = single_attempt(vec![v2_answer(), failing]).await;
        let error = outcome.unwrap_err().to_string();
        assert!(error.contains("HTTP 500"), "{error}");
        assert_eq!(requests, 2);

        let wrong = answer(200, "application/octet-stream", "other bytes");
        let (outcome, requests) = single_attempt(vec![v2_answer(), wrong]).await;
        let error = outcome.unwrap_err().to_string();
        assert!(error.contains("does not match its digest"), "{error}");
        assert_eq!(requests, 2);

        let (outcome, requests) = single_attempt(vec![gone()]).await;
        let error = outcome.unwrap_err().to_string();
        assert!(error.contains("error code: not_found"), "{error}");
        assert_eq!(requests, 1);

        let (outcome, requests) =
            single_attempt(vec![v2_answer(), blob(0), blob(1), blob(2)]).await;
        assert_eq!(outcome.unwrap().verdict, Verdict::Fail);
        assert_eq!(requests, 4);
    }

    fn saved_run(dir: &Path, bundle: &[u8]) -> VerifyArgs {
        std::fs::write(dir.join("bundle"), bundle).unwrap();
        std::fs::write(dir.join("policy"), b"{}").unwrap();
        VerifyArgs {
            origin: None,
            policy: dir.join("policy"),
            bundle: Some(dir.join("bundle")),
            save_bundle: None,
            json: true,
        }
    }

    #[tokio::test]
    async fn a_saved_v2_bundle_with_lost_material_is_not_replaced() {
        let (origin, seen) = scripted_server(vec![gone(), v2_answer()]).await;
        let dir = tempfile::tempdir().unwrap();
        let bundle = v2_bundle(&origin, &[7; 32], b"report", b"key", BLOBS);

        let error = run_with(saved_run(dir.path(), &bundle), || Ok(scripted_client()))
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.starts_with("material tls_leaf_der is no longer served"),
            "{error}"
        );
        assert!(!error.contains("retried"), "{error}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(seen[0].contains("proof-material/"), "{seen:?}");
    }

    #[tokio::test]
    async fn a_saved_v1_appraisal_builds_no_http_client() {
        let dir = tempfile::tempdir().unwrap();

        let error = run_with(saved_run(dir.path(), &live_fixture_v1()), || {
            panic!("an offline appraisal needs no HTTP client")
        })
        .await
        .unwrap_err()
        .to_string();

        assert_eq!(error, "verification result: Fail");
    }

    #[tokio::test]
    async fn material_lost_twice_fails_after_one_retry() {
        let (origin, seen) =
            scripted_server(vec![v2_answer(), gone(), v2_answer(), blob(0), gone()]).await;

        let error = appraise_live(&scripted_client(), &origin, b"{}", None)
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.starts_with("material tls_leaf_der is no longer served"),
            "{error}"
        );
        assert!(
            error.contains("the retry also failed: material amd_endorsements"),
            "{error}"
        );
        assert_eq!(seen.lock().unwrap().len(), 5);
    }
}
