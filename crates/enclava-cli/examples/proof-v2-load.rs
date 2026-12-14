//! Proof bundle v2 load driver for DEV acceptance (cap#459).
//!
//! Hammers one deployment with concurrent clients: every task requests a
//! fresh proof bundle for its own random nonce, downloads the
//! content-addressed material blobs once per digest, and appraises every
//! response with `enclava_verifier::verify_v2_cached`: the chain and
//! static checks run once per material and policy, the report signature
//! once per quote, and the digest, binding, inclusion and clock checks on
//! every response.
//!
//! ```text
//! cargo run --release --locked -p enclava-cli --example proof-v2-load -- \
//!     <HTTPS_ORIGIN> --policy <PATH> [--concurrency 64] [--duration-seconds 60]
//! ```
//!
//! Reading the numbers: distinct quotes are observed client side, so they
//! equal the deployment's batch quotes only when this driver is its only
//! v2 client. A worker sends its next request only after the previous one
//! is verified, and a request waits for its batch's quote, so several
//! thousand verifications per second need `--concurrency` in the
//! hundreds. Exit status is 1 when any
//! response failed verification, any 5xx/429/error occurred, or the
//! quote rate exceeded the proxy's pacing of one quote start per 100 ms:
//! more than 10 per elapsed second plus one over the whole run, or more
//! than 11 in a 1-second sample (quotes are timed on arrival, so a
//! sample can hold one more than were started in it).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use clap::Parser;
use enclava_verifier::{
    MAX_AMD_ENDORSEMENTS_BLOB_BYTES, MAX_PROOF_BUNDLE_BYTES,
    MAX_STATIC_VERIFICATION_MATERIAL_BYTES, MAX_TLS_LEAF_DER_BLOB_BYTES, PROOF_BUNDLE_MEDIA_TYPE,
    PROOF_BUNDLE_V2_MEDIA_TYPE, ParsedBundle, ProofMaterial, Verdict, VerificationCache,
    VerificationContext, parse_bundle, tls_leaf_spki_sha256, verify_v2_cached,
};
use futures::StreamExt;
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::Digest as _;
use tokio::sync::Mutex;

const ACCEPT: &str =
    "application/vnd.enclava.proof-bundle.v2, application/vnd.enclava.proof-bundle.v1";
const MAX_ERROR_BODY_BYTES: usize = 4_096;
const MAX_QUOTES_PER_SECOND: f64 = 10.0;
const MAX_NEW_QUOTES_PER_SAMPLE: u64 = 11;
const MAX_REPORTED_FAILURES: usize = 5;

#[derive(Parser)]
#[command(about = "Concurrent proof bundle v2 verification load driver")]
struct Args {
    /// HTTPS origin of the deployment under test
    #[arg(value_name = "HTTPS_ORIGIN")]
    https_origin: String,
    /// Appraisal policy obtained independently of the target
    #[arg(long, value_name = "PATH")]
    policy: PathBuf,
    /// Concurrent verification workers
    #[arg(long, default_value_t = 64)]
    concurrency: usize,
    /// Run length in seconds
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    duration_seconds: u64,
}

#[derive(Default)]
struct Shared {
    responses: AtomicU64,
    pass: AtomicU64,
    non_pass: AtomicU64,
    batch_full: AtomicU64,
    quote_busy: AtomicU64,
    rate_limited: AtomicU64,
    other_429: AtomicU64,
    server_5xx: AtomicU64,
    errors: AtomicU64,
    reported_failures: AtomicUsize,
    max_tree_size: AtomicU64,
    /// New quotes seen since the last per-second drain.
    quote_window: AtomicU64,
    seen_quotes: Mutex<HashSet<[u8; 32]>>,
    /// Content-addressed blobs by digest; only digest-verified bytes are
    /// inserted, so a poisoned proxy cannot seed the cache.
    material: Mutex<HashMap<[u8; 32], Arc<[u8]>>>,
    /// Check outcomes kept per material, policy and quote.
    cache: Arc<VerificationCache>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let origin = match normalize_origin(&args.https_origin) {
        Ok(origin) => origin,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let policy = match tokio::fs::read(&args.policy).await {
        Ok(policy) => Arc::new(policy),
        Err(err) => {
            eprintln!("error: read {}: {err}", args.policy.display());
            return ExitCode::FAILURE;
        }
    };
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .tls_info(true)
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            eprintln!("error: build HTTP client: {err}");
            return ExitCode::FAILURE;
        }
    };

    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.duration_seconds);
    let workers = args.concurrency.max(1);
    let shared = Arc::new(Shared::default());
    let mut tasks = Vec::with_capacity(workers);
    for _ in 0..workers {
        tasks.push(tokio::spawn(worker(
            client.clone(),
            origin.clone(),
            policy.clone(),
            Arc::clone(&shared),
            deadline,
        )));
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut max_quotes_per_sample = 0u64;
    loop {
        let tick = ticker.tick().await.into_std();
        let new_quotes = shared.quote_window.swap(0, Ordering::Relaxed);
        max_quotes_per_sample = max_quotes_per_sample.max(new_quotes);
        println!(
            "t={:>3}s {} new_quotes={new_quotes}",
            started.elapsed().as_secs(),
            tally(&shared),
        );
        if tick >= deadline {
            break;
        }
    }

    let mut worker_error = None;
    for task in tasks {
        let err = match task.await {
            Ok(Ok(())) => continue,
            Ok(Err(err)) => err,
            Err(err) => format!("worker task failed: {err}"),
        };
        worker_error.get_or_insert(err);
    }
    // Quotes that arrive after the deadline fall outside the 1-second
    // samples; the whole-run bound below still counts them.
    let elapsed = started.elapsed().as_secs_f64();
    let distinct_quotes = shared.seen_quotes.lock().await.len();
    let quote_rate_exceeded = distinct_quotes as f64 > MAX_QUOTES_PER_SECOND * elapsed + 1.0
        || max_quotes_per_sample > MAX_NEW_QUOTES_PER_SAMPLE;

    let verified = shared.pass.load(Ordering::Relaxed);
    println!(
        "totals: {} elapsed={elapsed:.1}s mean_verified_per_second={:.1}",
        tally(&shared),
        verified as f64 / elapsed,
    );
    println!(
        "quotes: distinct={distinct_quotes} max_new_per_sample={max_quotes_per_sample} max_nonce_tree_size={}",
        shared.max_tree_size.load(Ordering::Relaxed),
    );
    if let Some(err) = &worker_error {
        eprintln!("error: {err}");
    }
    // A response still waiting for material at the deadline is left
    // unverified without counting as an error, so a run can end with neither.
    if verified == 0 {
        eprintln!("error: no response was verified");
    }

    if verified == 0
        || shared.non_pass.load(Ordering::Relaxed) > 0
        || shared.server_5xx.load(Ordering::Relaxed) > 0
        || shared.batch_full.load(Ordering::Relaxed) > 0
        || shared.quote_busy.load(Ordering::Relaxed) > 0
        || shared.rate_limited.load(Ordering::Relaxed) > 0
        || shared.other_429.load(Ordering::Relaxed) > 0
        || shared.errors.load(Ordering::Relaxed) > 0
        || quote_rate_exceeded
        || worker_error.is_some()
    {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The response counters as `name=value` pairs for the status lines.
fn tally(shared: &Shared) -> String {
    let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    format!(
        "responses={} pass={} non_pass={} batch_full={} quote_busy={} rate_limited={} other_429={} 5xx={} errors={}",
        load(&shared.responses),
        load(&shared.pass),
        load(&shared.non_pass),
        load(&shared.batch_full),
        load(&shared.quote_busy),
        load(&shared.rate_limited),
        load(&shared.other_429),
        load(&shared.server_5xx),
        load(&shared.errors),
    )
}

fn normalize_origin(input: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(input).map_err(|err| format!("invalid origin: {err}"))?;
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

async fn worker(
    client: reqwest::Client,
    origin: String,
    policy: Arc<Vec<u8>>,
    shared: Arc<Shared>,
    deadline: Instant,
) -> Result<(), String> {
    while Instant::now() < deadline {
        match one_request(&client, &origin, Arc::clone(&policy), &shared, deadline).await {
            Ok(()) => {}
            Err(Failure::NotV2) => {
                return Err("target answered the v2 request with a v1 bundle".into());
            }
            Err(Failure::RunEnded) => break,
            Err(Failure::Request(err)) => {
                shared.errors.fetch_add(1, Ordering::Relaxed);
                if shared.reported_failures.fetch_add(1, Ordering::Relaxed) < MAX_REPORTED_FAILURES
                {
                    eprintln!("request failed: {err}");
                }
                // A dead target would otherwise be retried in a tight loop.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    Ok(())
}

/// Why one request did not reach a verdict. `NotV2` ends the run: the
/// target does not serve proof bundle v2. `RunEnded` ends the worker
/// without counting an error: the deadline passed while its last response
/// still needed a material blob.
enum Failure {
    NotV2,
    RunEnded,
    Request(String),
}

impl From<String> for Failure {
    fn from(err: String) -> Self {
        Self::Request(err)
    }
}

impl From<&str> for Failure {
    fn from(err: &str) -> Self {
        Self::Request(err.into())
    }
}

/// One nonce, one bundle request, one full verification.
async fn one_request(
    client: &reqwest::Client,
    origin: &str,
    policy: Arc<Vec<u8>>,
    shared: &Shared,
    deadline: Instant,
) -> Result<(), Failure> {
    let mut nonce = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|err| format!("os entropy unavailable: {err}"))?;
    let nonce_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let url = format!("{origin}/.well-known/confidential/proof-bundle?nonce={nonce_b64}");
    let response = client
        .get(url.as_str())
        .header(reqwest::header::ACCEPT, ACCEPT)
        .send()
        .await
        .map_err(|err| err.to_string())?;
    shared.responses.fetch_add(1, Ordering::Relaxed);
    let status = response.status();
    let media = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);

    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let body = read_capped(response, MAX_ERROR_BODY_BYTES).await?;
        let error = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| value["error"].as_str().map(str::to_owned))
            .unwrap_or_default();
        let counter = match error.as_str() {
            "batch_full" => &shared.batch_full,
            "quote_busy" => &shared.quote_busy,
            "rate_limited" => &shared.rate_limited,
            _ => &shared.other_429,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    if status.is_server_error() {
        shared.server_5xx.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    if !status.is_success() || media != Some(PROOF_BUNDLE_V2_MEDIA_TYPE) {
        if media == Some(PROOF_BUNDLE_MEDIA_TYPE) {
            return Err(Failure::NotV2);
        }
        shared.errors.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }

    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .ok_or("TLS peer certificate unavailable")?
        .to_vec();
    let channel_spki = tls_leaf_spki_sha256(&leaf).map_err(|err| err.to_string())?;
    let bundle_bytes = Arc::new(read_capped(response, MAX_PROOF_BUNDLE_BYTES).await?);
    let parsed = parse_bundle(bundle_bytes.as_slice()).map_err(|err| err.to_string())?;
    let ParsedBundle::V2(v2) = parsed else {
        return Err("v2 media type carried a v1 bundle".into());
    };
    let quote_hash: [u8; 32] = sha2::Sha256::digest(v2.snp_report).into();
    if shared.seen_quotes.lock().await.insert(quote_hash) {
        shared.quote_window.fetch_add(1, Ordering::Relaxed);
    }
    shared
        .max_tree_size
        .fetch_max(v2.nonce_tree_size, Ordering::Relaxed);
    let tls_digest = v2.tls_leaf_sha256;
    let amd_digest = v2.amd_endorsements_sha256;
    let static_digest = v2.static_material_sha256;

    let fetch = |digest, cap| fetch_blob(client, origin, shared, digest, cap, deadline);
    let (tls_leaf, endorsements, static_material) = futures::future::try_join3(
        fetch(tls_digest, MAX_TLS_LEAF_DER_BLOB_BYTES),
        fetch(amd_digest, MAX_AMD_ENDORSEMENTS_BLOB_BYTES),
        fetch(static_digest, MAX_STATIC_VERIFICATION_MATERIAL_BYTES),
    )
    .await?;

    let context = VerificationContext {
        challenge_nonce: nonce,
        expected_target_origin: origin.to_string(),
        now_unix_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| err.to_string())?
            .as_secs(),
        observed_channel_spki_sha256: Some(channel_spki),
    };
    let cache = Arc::clone(&shared.cache);
    let result = tokio::task::spawn_blocking(move || {
        let material = ProofMaterial {
            tls_leaf_der: &tls_leaf[..],
            amd_endorsements: &endorsements[..],
            static_material: &static_material[..],
        };
        verify_v2_cached(
            bundle_bytes.as_slice(),
            material,
            policy.as_slice(),
            context,
            &cache,
        )
    })
    .await
    .map_err(|err| err.to_string())?;

    if result.verdict == Verdict::Pass {
        shared.pass.fetch_add(1, Ordering::Relaxed);
    } else {
        shared.non_pass.fetch_add(1, Ordering::Relaxed);
        if shared.reported_failures.fetch_add(1, Ordering::Relaxed) < MAX_REPORTED_FAILURES {
            print_non_pass(&result);
        }
    }
    Ok(())
}

/// Read a response body up to `limit` bytes; the content-length header is
/// only a hint, so the stream itself is capped.
async fn read_capped(response: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| err.to_string())?;
        if body.len() + chunk.len() > limit {
            return Err("response body exceeds the size limit".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch one content-addressed material blob, serving repeat digests from
/// the shared cache. The SHA-256 check runs before anything is cached. The
/// cache stays locked across the download, so a digest is fetched once
/// however many workers ask for it at the same moment. Past `deadline` a
/// waiter stops instead of taking its own turn at a download, so a stalled
/// material route cannot hold the run open; its response stays unverified
/// and is not counted as an error.
async fn fetch_blob(
    client: &reqwest::Client,
    origin: &str,
    shared: &Shared,
    digest: [u8; 32],
    cap: usize,
    deadline: Instant,
) -> Result<Arc<[u8]>, Failure> {
    let mut material = shared.material.lock().await;
    if let Some(cached) = material.get(&digest) {
        return Ok(Arc::clone(cached));
    }
    if Instant::now() >= deadline {
        return Err(Failure::RunEnded);
    }
    let url = format!(
        "{origin}/.well-known/confidential/proof-material/{}",
        hex::encode(digest)
    );
    let response = client
        .get(url.as_str())
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("material blob fetch failed: HTTP {status}").into());
    }
    let body = read_capped(response, cap).await?;
    let actual: [u8; 32] = sha2::Sha256::digest(&body).into();
    if actual != digest {
        return Err("material blob does not match its digest".into());
    }
    let blob: Arc<[u8]> = Arc::from(body);
    material.insert(digest, Arc::clone(&blob));
    Ok(blob)
}

fn print_non_pass(result: &enclava_verifier::AppraisalResult) {
    let failed: Vec<String> = result
        .checks
        .iter()
        .filter(|check| check.outcome != enclava_verifier::CheckOutcome::Pass)
        .map(|check| format!("{}={}", check.id, check.reason_code))
        .collect();
    eprintln!(
        "non-PASS verdict={:?} checks: {}",
        result.verdict,
        failed.join(", ")
    );
}
