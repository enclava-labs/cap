//! Offline verification example using a real recorded AMD SEV-SNP proof bundle.
//!
//! Run with zero external infrastructure (no Kubernetes, Postgres, or SEV-SNP hardware):
//!
//! ```sh
//! cargo run -p enclava-verifier --example verify_fixture
//! ```
//!
//! Or verify your own captured bundle and trust policy:
//!
//! ```sh
//! cargo run -p enclava-verifier --example verify_fixture -- \
//!   --bundle path/to/bundle.bin \
//!   --policy path/to/policy.json \
//!   --origin https://app.example.com \
//!   --nonce-hex <64-hex-chars> \
//!   --now <unix-seconds>
//! ```

use std::{env, fs, process};

use base64::Engine as _;
use enclava_verifier::{
    CheckOutcome, Verdict, VerificationContext, canonical_result_sha256, verify,
};

const DEFAULT_ORIGIN: &str = "https://prove-it-independent-dev.e72a13df.dev.enclava.work";
const DEFAULT_NOW_UNIX: u64 = 1_785_844_800;

fn usage() {
    eprintln!(
        "Usage: verify_fixture [--bundle PATH] [--policy PATH] [--origin URL] [--nonce-hex HEX64] [--now UNIX_SECS]\n\
         \n\
         With no flags, verifies the bundled Prove-It AMD SEV-SNP fixture offline."
    );
}

fn decode_fixture_bundle() -> Vec<u8> {
    let encoded: Vec<u8> = include_str!("../tests/fixtures/prove-it-live.bundle.b64")
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("bundled fixture is valid base64")
}

fn load_bundle_file(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read bundle {path}: {e}"))?;
    if path.ends_with(".b64") {
        let stripped: Vec<u8> = raw
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(stripped)
            .map_err(|e| format!("failed to base64-decode {path}: {e}"))
    } else {
        Ok(raw)
    }
}

fn parse_nonce_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid --nonce-hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "invalid --nonce-hex: expected exactly 32 bytes (64 hex chars)".to_string())
}

fn main() {
    let mut bundle_path: Option<String> = None;
    let mut policy_path: Option<String> = None;
    let mut origin = DEFAULT_ORIGIN.to_string();
    let mut nonce = [1u8; 32];
    let mut now = DEFAULT_NOW_UNIX;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return;
            }
            "--bundle" => {
                bundle_path = Some(args.next().unwrap_or_else(|| {
                    eprintln!("error: --bundle requires a path");
                    process::exit(2);
                }));
            }
            "--policy" => {
                policy_path = Some(args.next().unwrap_or_else(|| {
                    eprintln!("error: --policy requires a path");
                    process::exit(2);
                }));
            }
            "--origin" => {
                origin = args.next().unwrap_or_else(|| {
                    eprintln!("error: --origin requires a URL");
                    process::exit(2);
                });
            }
            "--nonce-hex" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("error: --nonce-hex requires 64 hex characters");
                    process::exit(2);
                });
                nonce = parse_nonce_hex(&raw).unwrap_or_else(|e| {
                    eprintln!("error: {e}");
                    process::exit(2);
                });
            }
            "--now" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("error: --now requires a unix timestamp");
                    process::exit(2);
                });
                now = raw.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --now: {e}");
                    process::exit(2);
                });
            }
            other => {
                eprintln!("error: unknown argument {other}");
                usage();
                process::exit(2);
            }
        }
    }

    let bundle = match bundle_path {
        Some(ref p) => load_bundle_file(p).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            process::exit(2);
        }),
        None => decode_fixture_bundle(),
    };
    let policy = match policy_path {
        Some(ref p) => fs::read(p).unwrap_or_else(|e| {
            eprintln!("error: failed to read policy {p}: {e}");
            process::exit(2);
        }),
        None => include_bytes!("../tests/fixtures/prove-it-live.policy.json").to_vec(),
    };

    let result = verify(
        &bundle,
        &policy,
        VerificationContext {
            challenge_nonce: nonce,
            expected_target_origin: origin,
            now_unix_seconds: now,
            observed_channel_spki_sha256: None,
        },
    );

    println!("Verdict:          {:?}", result.verdict);
    println!(
        "Canonical SHA256: {}",
        hex::encode(canonical_result_sha256(&result))
    );
    println!("Checks ({}):", result.checks.len());
    for check in &result.checks {
        let tag = match check.outcome {
            CheckOutcome::Pass => "PASS",
            CheckOutcome::Fail => "FAIL",
            CheckOutcome::Skipped => "SKIP",
        };
        println!("  [{tag}] {:<36} ({})", check.id, check.reason_code);
    }
    if !result.warnings.is_empty() {
        println!("Warnings:");
        for w in &result.warnings {
            println!("  - {w}");
        }
    }

    if result.verdict != Verdict::Pass {
        process::exit(1);
    }
}
