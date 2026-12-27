//! Offline ceremony helper for signed platform-release envelopes.
//!
//! The production root keypair must be generated and held outside this
//! repository. This helper exists so the rotation ceremony uses the exact
//! canonical encoding the CLI and API verify, instead of a hand-rolled
//! signer:
//!
//! ```text
//! # generate the production root (seed stays offline):
//! openssl genpkey -algorithm ed25519 -out root.pem
//! openssl pkey -in root.pem -noout -text         # read seed + pubkey hex
//!
//! # produce a signed envelope from a payload document. The root seed is
//! # read from stdin — redirect it from a protected file so it never
//! # appears in argv or shell history:
//! cargo run --locked -p enclava-cli --example platform-release -- sign \
//!     payload.json < root-seed.hex > platform-release.json
//!
//! # the same, for a platform that also approves the large VM (cap#586): pass
//! # the full 96-hex measurement that sev-snp-measure prints for its vCPU
//! # count. The approval is bound to this payload, so repeat the option every
//! # time a release is signed again.
//! cargo run --locked -p enclava-cli --example platform-release -- sign \
//!     payload.json --large-vm-measurement <hex> < root-seed.hex \
//!     > platform-release.json
//!
//! # verify the envelope a build would bundle, before setting secrets:
//! cargo run --locked -p enclava-cli --example platform-release -- verify \
//!     platform-release.json <root-pubkey-hex>
//! ```
//!
//! Put each independently approved root and signed baseline in the common
//! profile bundle, verify it with `verify-profiles`, then supply that public
//! bundle as `ENCLAVA_PLATFORM_RELEASE_PROFILES_JSON` to release CI.

use std::io::Read;
use std::process::ExitCode;

use ed25519_dalek::{Signer, SigningKey};
use enclava_cli::platform_release::{
    PlatformRelease, PlatformReleaseEnvelope, canonical_platform_release_bytes, verify_envelope,
    verify_envelope_with_root, verify_profile_bundle, verify_signed_baseline_with_root,
};
use enclava_common::large_vm::LargeVmApproval;

const USAGE: &str = "usage: platform-release sign <payload.json> [--large-vm-measurement <96-hex>] <root-seed-hex-on-stdin>\n       platform-release verify <envelope.json> <root-pubkey-hex>\n       platform-release verify-baseline <envelope.json> <root-pubkey-hex>\n       platform-release verify-profiles <profiles.json>\n       platform-release verify-target <api-url> <envelope.json>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("sign") if args.len() == 5 && args[3] == "--large-vm-measurement" => {
            sign(args.get(2), Some(&args[4]))
        }
        Some("sign") if args.len() > 3 => {
            Err("the root seed must be piped on stdin, not passed as an argument".to_string())
        }
        Some("sign") => sign(args.get(2), None),
        Some("verify") => verify(args.get(2), args.get(3)),
        Some("verify-baseline") => verify_baseline(args.get(2), args.get(3)),
        Some("verify-profiles") if args.len() == 3 => verify_profiles(&args[2]),
        Some("verify-target") if args.len() == 4 => verify_target(&args[2], &args[3]),
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn sign(
    payload_path: Option<&String>,
    large_vm_measurement: Option<&String>,
) -> Result<(), String> {
    let payload_path = payload_path.ok_or(USAGE)?;
    // The full measurement is what sev-snp-measure prints and what Trustee's
    // reference values hold; the release pins its first 32 bytes.
    let large_vm_measurement = large_vm_measurement
        .map(|value| {
            let mut full = [0u8; 48];
            hex::decode_to_slice(value.trim(), &mut full)
                .map_err(|err| format!("--large-vm-measurement must be 48 bytes of hex: {err}"))?;
            let mut prefix = [0u8; 32];
            prefix.copy_from_slice(&full[..32]);
            Ok::<_, String>(prefix)
        })
        .transpose()?;
    // The root seed is the platform trust anchor: it must never appear in
    // argv (shell history, process listings). Read it from stdin and decode
    // straight into a zeroized buffer so no intermediate copy survives.
    let mut seed_hex = zeroize::Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut seed_hex)
        .map_err(|err| format!("read root seed from stdin: {err}"))?;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(seed_hex.trim(), &mut *seed)
        .map_err(|err| format!("root seed must be 32 bytes of hex: {err}"))?;
    let key = SigningKey::from_bytes(&seed);

    let raw = std::fs::read_to_string(payload_path)
        .map_err(|err| format!("read {payload_path}: {err}"))?;
    let payload: PlatformRelease = serde_json::from_str(&raw)
        .map_err(|err| format!("parse {payload_path} as platform-release payload: {err}"))?;
    // Fail before signing or writing anything when the payload itself is
    // invalid (e.g. a platform_trustee_policy_pubkey_hex that collapses onto
    // the signing-service key): signing a bad envelope just moves the
    // failure to whoever verifies it first.
    enclava_cli::platform_release::validate_release_payload(&payload)
        .map_err(|err| format!("payload: {err}"))?;
    // Same root-aware fixture-key gate verify_envelope enforces (cap#218):
    // refuse to sign an envelope every verifier would reject under a
    // production root.
    let verifying_key = key.verifying_key();
    enclava_cli::platform_release::refuse_fixture_keys_outside_fixture_root(
        &payload,
        verifying_key.as_bytes(),
    )
    .map_err(|err| format!("payload: {err}"))?;
    let canonical =
        canonical_platform_release_bytes(&payload).map_err(|err| format!("payload: {err}"))?;
    let signature = key.sign(&canonical);
    let large_vm = large_vm_measurement.map(|measurement| {
        let vcpus = enclava_engine::manifest::shape::LARGE_SNP_VM_VCPUS;
        let message = LargeVmApproval::signed_bytes(&canonical, vcpus, &measurement);
        LargeVmApproval {
            vcpus,
            expected_firmware_measurement: hex::encode(measurement),
            signature: hex::encode(key.sign(&message).to_bytes()),
        }
    });
    let envelope = PlatformReleaseEnvelope {
        payload,
        signature: hex::encode(signature.to_bytes()),
        signing_pubkey: hex::encode(key.verifying_key().as_bytes()),
        large_vm,
    };
    verify_envelope_with_root(envelope.clone(), &envelope.signing_pubkey)
        .map_err(|err| format!("signed envelope does not verify: {err}"))?;
    serde_json::to_writer_pretty(std::io::stdout().lock(), &envelope)
        .map_err(|err| format!("write envelope: {err}"))?;
    Ok(())
}

fn verify(envelope_path: Option<&String>, root_hex: Option<&String>) -> Result<(), String> {
    let envelope_path = envelope_path.ok_or(USAGE)?;
    let root_hex = root_hex.ok_or(USAGE)?;
    let raw = std::fs::read_to_string(envelope_path)
        .map_err(|err| format!("read {envelope_path}: {err}"))?;
    let envelope: PlatformReleaseEnvelope =
        serde_json::from_str(&raw).map_err(|err| format!("parse {envelope_path}: {err}"))?;
    let release = verify_envelope_with_root(envelope, root_hex)
        .map_err(|err| format!("{envelope_path}: {err}"))?;
    println!(
        "{envelope_path}: {} verifies against the pinned root, {} approved",
        release.platform_release_version,
        match release.large_vm_measurement {
            Some(_) => "standard and large VM",
            None => "standard VM only",
        }
    );
    Ok(())
}

fn verify_baseline(
    envelope_path: Option<&String>,
    root_hex: Option<&String>,
) -> Result<(), String> {
    let envelope_path = envelope_path.ok_or(USAGE)?;
    let root_hex = root_hex.ok_or(USAGE)?;
    let raw = std::fs::read_to_string(envelope_path)
        .map_err(|err| format!("read {envelope_path}: {err}"))?;
    let baseline = verify_signed_baseline_with_root(&raw, root_hex)
        .map_err(|err| format!("{envelope_path}: {err}"))?;
    println!(
        "{envelope_path}: signed baseline {} verifies against the pinned root",
        baseline.platform_release_version
    );
    Ok(())
}

fn verify_profiles(path: &str) -> Result<(), String> {
    let raw = std::fs::read_to_string(path).map_err(|error| format!("read {path}: {error}"))?;
    let profiles = verify_profile_bundle(&raw, true).map_err(|error| error.to_string())?;
    for (name, _) in profiles.iter() {
        println!("{name}: approved root and signed baseline verified");
    }
    Ok(())
}

fn verify_target(api_url: &str, path: &str) -> Result<(), String> {
    let profiles =
        enclava_common::release_profiles::bundled().map_err(|error| error.to_string())?;
    let profile = profiles
        .for_api(api_url)
        .map_err(|error| error.to_string())?;
    let raw = std::fs::read_to_string(path).map_err(|error| format!("read {path}: {error}"))?;
    let envelope = serde_json::from_str(&raw).map_err(|error| format!("parse {path}: {error}"))?;
    let release = verify_envelope(envelope, profile).map_err(|error| error.to_string())?;
    println!(
        "{api_url}: {} verifies against the selected installation profile",
        release.platform_release_version
    );
    Ok(())
}
