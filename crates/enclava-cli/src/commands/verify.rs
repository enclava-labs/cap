use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use clap::Args;
use enclava_verifier::{
    MAX_PROOF_BUNDLE_BYTES, PROOF_BUNDLE_MEDIA_TYPE, Verdict, VerificationContext,
    parse_proof_bundle, tls_leaf_spki_sha256, verify,
};
use futures::StreamExt;
use rand::{RngCore, rngs::OsRng};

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
    /// Save the exact live proof-bundle bytes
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
            OsRng.fill_bytes(&mut nonce);
            let (bundle, channel_spki) = fetch_bundle(&origin, &nonce).await?;
            if let Some(path) = &args.save_bundle {
                tokio::fs::write(path, &bundle).await?;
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
            let parsed = parse_proof_bundle(&bundle)?;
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
        _ => return Err("provide either HTTPS_ORIGIN or --bundle PATH".into()),
    };
    let result = verify(&bundle, &policy, context);
    if args.json {
        println!("{}", serde_json::to_string(&result)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&result)?);
        if historical {
            eprintln!("Historical appraisal: this saved bundle does not prove current liveness.");
        }
    }
    if result.verdict != Verdict::Pass {
        return Err(format!("verification result: {:?}", result.verdict).into());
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

pub(crate) async fn fetch_bundle(
    origin: &str,
    nonce: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), Box<dyn std::error::Error>> {
    fetch_bundle_with(&proof_client().build()?, origin, nonce).await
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
) -> Result<(Vec<u8>, [u8; 32]), Box<dyn std::error::Error>> {
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let url = format!("{origin}/.well-known/confidential/proof-bundle?nonce={nonce}");
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, PROOF_BUNDLE_MEDIA_TYPE)
        .send()
        .await
        .map_err(|error| proof_request_error(&error))?;
    if !response.status().is_success()
        || response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            != Some(PROOF_BUNDLE_MEDIA_TYPE)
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
            return Err("proof bundle exceeds the v1 size limit".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, channel_spki))
}

// Peer-neutral: with a proxy configured, the rejected certificate can be the
// proxy's rather than the target's, and the error does not say which.
const UNTRUSTED_ISSUER_HINT: &str = "\nhint: the TLS certificate presented for this request \
does not chain to a root this machine trusts, so the proof bundle was never requested. CA \
validation stays on: if the target (or an HTTPS proxy in the path) uses a non-public CA (a test \
environment on Let's Encrypt staging, a private PKI), trust that root on this machine first; on \
Linux, SSL_CERT_FILE=<PEM bundle> replaces the trusted roots for one invocation.";

/// A failed proof-bundle request names its whole cause chain. reqwest's own
/// message stops at "error sending request for url (…)", which hides whether
/// DNS, TCP, or the TLS chain check refused — cap#458 was misread as an
/// origin rejecting the nonce when the CLI had refused an untrusted issuer.
fn proof_request_error(error: &reqwest::Error) -> String {
    let mut message = error.to_string();
    let mut untrusted_issuer = false;
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let text = cause.to_string();
        if !message.ends_with(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        untrusted_issuer |= is_untrusted_issuer(cause);
        source = cause.source();
    }
    if untrusted_issuer {
        message.push_str(UNTRUSTED_ISSUER_HINT);
    }
    message
}

/// An untrusted issuer is `UnknownIssuer` and nothing else: every platform
/// verifier reports a chain that reaches no trusted root that way (webpki on
/// Linux, `CERT_E_UNTRUSTEDROOT` on Windows, `errSecCreateChainFailed` on
/// macOS; rustls-platform-verifier's own unknown-root test pins all three).
/// Expired, wrong-name, revoked or wrong-usage certificates, and the macOS
/// codes the verifier leaves unmapped as `Other` (expiry among them), are not
/// trust-store problems: they keep their cause without the hint.
///
/// rustls reaches the reqwest chain inside nested `io::Error`s (the
/// connector's `Other` around tokio-rustls's `InvalidData`), and
/// `io::Error::source()` skips the error it wraps, so unwrap them explicitly.
fn is_untrusted_issuer(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return matches!(
                tls,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            );
        }
        match error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => error = inner,
            None => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut root = X509NameBuilder::new().unwrap();
        root.append_entry_by_text("CN", "untrusted test root")
            .unwrap();
        let root = root.build();
        // `leaf_san = None` mints the self-signed root; `Some` a leaf it signs.
        let certificate = |serial: u32, key: &PKey<Private>, leaf_san: Option<&str>| {
            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            builder.set_subject_name(&root).unwrap();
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
        fetch_bundle_with(&client, origin, &[7; 32])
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
        assert!(error.ends_with(UNTRUSTED_ISSUER_HINT), "{error}");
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

    // Only a chain to no trusted root earns the trust-store hint. Expired or
    // wrong-name certificates, and the platform failures rustls-platform-
    // verifier leaves as `Other` (macOS expiry, wrong EKU), keep their cause
    // alone: re-trusting a root would not fix them.
    #[test]
    fn only_an_unknown_issuer_is_an_untrusted_issuer() {
        use rustls::{CertificateError, Error as TlsError, OtherError};
        // The connector's io::Error(Other) around tokio-rustls's InvalidData.
        let nested = |tls: TlsError| {
            std::io::Error::other(std::io::Error::new(std::io::ErrorKind::InvalidData, tls))
        };
        let platform_other = || {
            CertificateError::Other(OtherError(std::sync::Arc::new(std::io::Error::other(
                "certificate expired: -67818",
            ))))
        };

        assert!(is_untrusted_issuer(&nested(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer
        ))));
        for cause in [
            CertificateError::Expired,
            CertificateError::NotValidForName,
            CertificateError::Revoked,
            CertificateError::InvalidPurpose,
            platform_other(),
        ] {
            let error = nested(TlsError::InvalidCertificate(cause));
            assert!(!is_untrusted_issuer(&error), "{error}");
        }
        assert!(!is_untrusted_issuer(&std::io::Error::other(
            "connection refused"
        )));
    }
}
