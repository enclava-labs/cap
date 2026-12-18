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
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let url = format!("{origin}/.well-known/confidential/proof-bundle?nonce={nonce}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .tls_info(true)
        .build()?;
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, accept_header_for(advertise))
        .send()
        .await?;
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
}
