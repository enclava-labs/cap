use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use clap::Args;
use enclava_verifier::{
    MAX_PROOF_BUNDLE_BYTES, MAX_STATIC_VERIFICATION_MATERIAL_BYTES, PROOF_BUNDLE_MEDIA_TYPE,
    PROOF_BUNDLE_V2_MEDIA_TYPE, ParsedBundle, ProofMaterial, Verdict, VerificationContext,
    parse_bundle, tls_leaf_spki_sha256, verify, verify_v2,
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
    let policy = tokio::fs::read(&args.policy).await?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (bundle, context, historical) = match (args.origin.as_deref(), args.bundle.as_ref()) {
        (Some(origin), None) => {
            let origin = normalize_origin(origin)?;
            let mut nonce = [0; 32];
            SysRng
                .try_fill_bytes(&mut nonce)
                .map_err(|err| format!("os entropy unavailable: {err}"))?;
            let (bundle, media, channel_spki) = fetch_bundle(
                &origin,
                &nonce,
                media_to_advertise(args.save_bundle.is_some()),
            )
            .await?;
            if let Some(path) = &args.save_bundle {
                if media != BundleMedia::V1 {
                    return Err(
                        "the endpoint answered a v1-only request with a v2 proof bundle; nothing was saved".into(),
                    );
                }
                tokio::fs::write(path, &bundle).await?;
            }
            if media == BundleMedia::V2 {
                let context = VerificationContext {
                    challenge_nonce: nonce,
                    expected_target_origin: origin.clone(),
                    now_unix_seconds: now,
                    observed_channel_spki_sha256: Some(channel_spki),
                };
                let result = verify_v2_bundle(&origin, &bundle, context, &policy).await?;
                report_result(&result, args.json, false)?;
                if result.verdict != Verdict::Pass {
                    return Err(format!("verification result: {:?}", result.verdict).into());
                }
                return Ok(());
            }
            (
                bundle,
                VerificationContext {
                    challenge_nonce: nonce,
                    expected_target_origin: origin,
                    now_unix_seconds: now,
                    observed_channel_spki_sha256: Some(channel_spki),
                },
                false,
            )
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
                    let result = verify_v2_bundle("", &bundle, context, &policy).await?;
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
    if !response.status().is_success()
        || response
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

/// Fetch one content-addressed material blob from the proxy's material
/// route (cap#459): `GET {origin}/.well-known/confidential/proof-material/
/// <sha256-hex>`. The blob is immutable and digest-checked, so the TLS
/// channel is only a transport; a 404 means the keep window no longer
/// serves this digest.
pub(crate) async fn fetch_material(
    origin: &str,
    digest: &[u8; 32],
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let url = format!(
        "{origin}/.well-known/confidential/proof-material/{}",
        hex::encode(digest)
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?;
    let response = client.get(url).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "material {name} is no longer served (HTTP {status}); the proxy keep window              may have moved past this digest"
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
pub(crate) async fn verify_v2_bundle(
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
        material_origin,
        &v2.tls_leaf_sha256,
        "tls_leaf_der",
        MAX_TLS_LEAF_DER_BLOB_BYTES,
    )
    .await?;
    let amd_endorsements = fetch_material(
        material_origin,
        &v2.amd_endorsements_sha256,
        "amd_endorsements",
        MAX_AMD_ENDORSEMENTS_BLOB_BYTES,
    )
    .await?;
    let static_material = fetch_material(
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
}
