use serde::Deserialize;
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
struct ContextInput {
    challenge_nonce: String,
    expected_target_origin: String,
    now_unix_seconds: u64,
    observed_channel_spki_sha256: Option<String>,
}

#[derive(Deserialize)]
struct ExpectedReceiptInput {
    policy_sha256: String,
    challenge_nonce: String,
    target_origin: String,
}

#[wasm_bindgen]
pub fn verify_bundle(bundle: &[u8], policy: &[u8], context_json: &str) -> Result<String, JsError> {
    Ok(serde_json::to_string(&verify_input(
        bundle,
        policy,
        context_json,
    )?)?)
}

#[wasm_bindgen]
pub fn verify_bundle_sha256(
    bundle: &[u8],
    policy: &[u8],
    context_json: &str,
) -> Result<String, JsError> {
    Ok(hex::encode(enclava_verifier::canonical_result_sha256(
        &verify_input(bundle, policy, context_json)?,
    )))
}

/// Proof bundle v2 (cap#459): `bundle_v2` is the 13-field response
/// bytes; `tls_leaf_der`, `amd_endorsements` and `static_material` are
/// the three blobs the JS host fetched from the proxy's
/// `/.well-known/confidential/proof-material/<sha256-hex>` route. The
/// result's `bundle_sha256` is SHA-256 of the v2 response bytes.
#[wasm_bindgen]
pub fn verify_bundle_v2(
    bundle_v2: &[u8],
    tls_leaf_der: &[u8],
    amd_endorsements: &[u8],
    static_material: &[u8],
    policy: &[u8],
    context_json: &str,
) -> Result<String, JsError> {
    Ok(serde_json::to_string(&verify_input_v2(
        bundle_v2,
        tls_leaf_der,
        amd_endorsements,
        static_material,
        policy,
        context_json,
    )?)?)
}

#[wasm_bindgen]
pub fn verify_appraisal_response_pinned(
    response: &[u8],
    appraiser_policy_json: &str,
    now_unix_seconds: u64,
    expected_json: &str,
) -> Result<String, JsError> {
    verify_appraisal_input(
        response,
        appraiser_policy_json,
        now_unix_seconds,
        expected_json,
    )
    .map_err(|error| JsError::new(&error))
}

fn verify_appraisal_input(
    response: &[u8],
    appraiser_policy_json: &str,
    now_unix_seconds: u64,
    expected_json: &str,
) -> Result<String, String> {
    let policy = serde_json::from_str(appraiser_policy_json).map_err(|error| error.to_string())?;
    let expected: ExpectedReceiptInput =
        serde_json::from_str(expected_json).map_err(|error| error.to_string())?;
    let verified = enclava_verifier::verify_appraisal_response_pinned(
        response,
        &policy,
        now_unix_seconds,
        &enclava_verifier::ExpectedReceipt {
            policy_sha256: &expected.policy_sha256,
            challenge_nonce: &expected.challenge_nonce,
            target_origin: &expected.target_origin,
        },
    )
    .map_err(|error| error.to_string())?;
    serde_json::to_string(&verified).map_err(|error| error.to_string())
}

fn parse_context(context_json: &str) -> Result<enclava_verifier::VerificationContext, JsError> {
    let context: ContextInput = serde_json::from_str(context_json)?;
    let challenge_nonce = decode_32(&context.challenge_nonce, "challenge_nonce")
        .map_err(|error| JsError::new(&error))?;
    let observed_channel_spki_sha256 = context
        .observed_channel_spki_sha256
        .as_deref()
        .map(|value| decode_32(value, "observed_channel_spki_sha256"))
        .transpose()
        .map_err(|error| JsError::new(&error))?;
    Ok(enclava_verifier::VerificationContext {
        challenge_nonce,
        expected_target_origin: context.expected_target_origin.clone(),
        now_unix_seconds: context.now_unix_seconds,
        observed_channel_spki_sha256,
    })
}

// Panic isolation (cap#141): the wasm module runs inside the relying
// party's page. Panic behavior depends on the target: on unwind-capable
// targets (the native test build) catch_unwind converts the panic into
// the JsError below. On the browser target (wasm32-unknown-unknown,
// panic=abort — `-C panic=unwind` does not build against the distributed
// std for that target) the panic traps after the panic hook runs: JS
// observes a *catchable* WebAssembly.RuntimeError and the instance
// remains usable for later calls (verified by web/verifier/panic-test.html
// in CI, built with the debug-panic-probe feature). The panic hook
// installed before verification logs the payload to the JS console
// either way, so a hostile bundle that trips a latent panic stays
// diagnosable.
fn catch_verification_panics<F>(verify: F) -> Result<enclava_verifier::AppraisalResult, JsError>
where
    F: FnOnce() -> enclava_verifier::AppraisalResult,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(verify)).map_err(|panic| {
        // Downcast the panic payload when possible so a hostile bundle
        // that trips a latent panic is diagnosable from the JS console
        // instead of surfacing as an opaque generic error (cap#141 review).
        let reason = panic
            .downcast_ref::<&str>()
            .map(|message| format!("verification panicked: {message}"))
            .or_else(|| {
                panic
                    .downcast_ref::<String>()
                    .map(|message| format!("verification panicked: {message}"))
            })
            .unwrap_or_else(|| "verification panicked on the supplied bundle".to_string());
        JsError::new(&reason)
    })
}

fn verify_input(
    bundle: &[u8],
    policy: &[u8],
    context_json: &str,
) -> Result<enclava_verifier::AppraisalResult, JsError> {
    install_panic_hook();
    let context = parse_context(context_json)?;
    catch_verification_panics(|| enclava_verifier::verify(bundle, policy, context))
}

fn verify_input_v2(
    bundle_v2: &[u8],
    tls_leaf_der: &[u8],
    amd_endorsements: &[u8],
    static_material: &[u8],
    policy: &[u8],
    context_json: &str,
) -> Result<enclava_verifier::AppraisalResult, JsError> {
    install_panic_hook();
    let context = parse_context(context_json)?;
    let material = enclava_verifier::ProofMaterial {
        tls_leaf_der,
        amd_endorsements,
        static_material,
    };
    // The module stays loaded for the page, so a later appraisal of the
    // same deployment skips the chain, report signature and static checks.
    catch_verification_panics(|| {
        enclava_verifier::verify_v2_cached(bundle_v2, material, policy, context, &V2_CACHE)
    })
}

static V2_CACHE: std::sync::LazyLock<enclava_verifier::VerificationCache> =
    std::sync::LazyLock::new(enclava_verifier::VerificationCache::default);

fn decode_32(value: &str, name: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .filter(|_| value.bytes().all(|byte| !byte.is_ascii_uppercase()))
        .ok_or_else(|| format!("{name} must be 32-byte lowercase hex"))
}

#[wasm_bindgen]
extern "C" {
    /// `console.error(message)`, bound directly so the shipped module
    /// needs no extra JS-facing dependency.
    #[wasm_bindgen(js_namespace = console)]
    fn error(message: String);
}

/// Route Rust panics to the JS console (cap#141 review). On the browser
/// target (panic=abort) the hook is the only code that runs before the
/// trap, so it is what makes a panic diagnosable from the relying party's
/// page; on unwind-capable targets it complements the catch_unwind path.
/// Installed lazily and idempotently — entry points may be called many
/// times per page.
fn install_panic_hook() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let reason = info
            .payload()
            .downcast_ref::<&str>()
            .map(|message| message.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic payload".to_string());
        // The JS console import only exists on the wasm target; native
        // test builds fall through to the previous (default) hook so a
        // failing test reports normally instead of aborting the
        // process from inside the hook (cap#459 piece 3).
        #[cfg(target_arch = "wasm32")]
        error(format!(
            "enclava-verifier-wasm panicked: {reason} (at {})",
            info.location().map(|l| l.to_string()).unwrap_or_default()
        ));
        #[cfg(not(target_arch = "wasm32"))]
        let _ = &reason;
        previous(info);
    }));
}

/// Test-only probe (cap#141 review): deliberately panic inside the panic
/// hook / catch_unwind boundary so the browser-side test
/// (web/verifier/panic-test.html) can assert on the real wasm target that
/// a panic is catchable from JS and does not poison later calls.
#[cfg(feature = "debug-panic-probe")]
#[wasm_bindgen]
pub fn debug_panic_probe() {
    install_panic_hook();
    panic!("debug-panic-probe: intentional panic for the browser panic-isolation test");
}

/// Test-only non-panicking counterpart to `debug_panic_probe`: a normal
/// export that must return successfully *after* the probe has trapped. A
/// poisoned instance traps on every call, so a successful round-trip here
/// is what actually substantiates post-panic usability (cap#168 review).
#[cfg(feature = "debug-panic-probe")]
#[wasm_bindgen]
pub fn debug_ping_probe(value: u32) -> u32 {
    value.wrapping_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A minimal CE-v1 encoder for building the v2 fixture twin in
    // tests (u16 label length, label, u32 value length, value,
    // big-endian — the enclava_common::canonical format).
    fn ce_v1_for_test(records: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (label, value) in records {
            out.extend_from_slice(&(label.len() as u16).to_be_bytes());
            out.extend_from_slice(label.as_bytes());
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    /// The v2 twin of the live fixture: the fixture's own material, a
    /// one-leaf nonce tree (root = the leaf hash of the fixture's
    /// transcript hash; empty audit path), and the fixture's REAL
    /// report whose report_data is the v1 binding (a quote cannot be
    /// re-signed in a test, so binding.report_data is the one expected
    /// failure; every other check keeps its v1 outcome).
    fn v2_fixture_twin_for_test() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        use sha2::Digest as _;

        let encoded: Vec<u8> = include_str!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64"
        )
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
        let fixture_bytes = base64_decode_for_test(&encoded);
        let fixture = enclava_verifier::parse_proof_bundle(&fixture_bytes).unwrap();
        let leaf_spki = enclava_verifier::tls_leaf_spki_sha256(fixture.tls_leaf_der).unwrap();
        let transcript = enclava_verifier::tee_tls_transcript_hash(
            fixture.target_origin,
            &fixture.challenge_nonce,
            &leaf_spki,
        )
        .unwrap();
        let leaf = enclava_verifier::nonce_merkle_leaf_hash(&transcript);
        let static_material = ce_v1_for_test(&[
            ("cc_init_data_toml", fixture.cc_init_data_toml),
            ("workload_artifacts_json", fixture.workload_artifacts_json),
            ("trustee_policy_json", fixture.trustee_policy_json),
            ("sigstore_material", fixture.sigstore_material),
            ("provenance_oci_material", fixture.provenance_oci_material),
        ]);
        let tls_leaf_der = fixture.tls_leaf_der.to_vec();
        let amd_endorsements = fixture.amd_endorsements.to_vec();
        let digest = |bytes: &[u8]| -> Vec<u8> {
            let hash: [u8; 32] = sha2::Sha256::digest(bytes).into();
            hash.to_vec()
        };
        let v2_bytes = ce_v1_for_test(&[
            ("purpose", b"enclava-proof-bundle"),
            ("schema_version", b"2"),
            ("target_origin", fixture.target_origin.as_bytes()),
            ("challenge_nonce", &fixture.challenge_nonce),
            (
                "created_at_unix_seconds",
                fixture.created_at_unix_seconds.to_string().as_bytes(),
            ),
            ("snp_report", fixture.snp_report),
            ("nonce_tree_size", b"1"),
            ("nonce_leaf_index", b"0"),
            ("nonce_inclusion_path", &[]),
            ("proxy_receipt_public_key", fixture.proxy_receipt_public_key),
            ("tls_leaf_sha256", &digest(&tls_leaf_der)),
            ("amd_endorsements_sha256", &digest(&amd_endorsements)),
            ("static_material_sha256", &digest(&static_material)),
        ]);
        let _ = leaf;
        (v2_bytes, tls_leaf_der, amd_endorsements, static_material)
    }

    #[test]
    fn verify_bundle_v2_appraises_the_fixture_twin() {
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material) =
            v2_fixture_twin_for_test();
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        let fixture_nonce = {
            // The fixture's challenge nonce, as hex for the context.
            let encoded: Vec<u8> = include_str!(
                "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64"
            )
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
            let decoded = base64_decode_for_test(&encoded);
            let fixture = enclava_verifier::parse_proof_bundle(&decoded).unwrap();
            hex::encode(fixture.challenge_nonce)
        };
        let context = serde_json::json!({
            "challenge_nonce": fixture_nonce,
            "expected_target_origin":
                "https://prove-it-independent-dev.e72a13df.dev.enclava.work",
            "now_unix_seconds": 1_785_844_800_u64,
        })
        .to_string();
        let output = verify_bundle_v2(
            &v2_bytes,
            &tls_leaf_der,
            &amd_endorsements,
            &static_material,
            policy,
            &context,
        )
        .expect("the v2 twin appraises");
        let again = verify_bundle_v2(
            &v2_bytes,
            &tls_leaf_der,
            &amd_endorsements,
            &static_material,
            policy,
            &context,
        )
        .expect("a second appraisal hits the module cache");
        assert_eq!(output, again);
        let result: serde_json::Value = serde_json::from_str(&output).unwrap();
        let checks = result["checks"].as_array().unwrap();
        let outcome = |id: &str| {
            checks.iter().find(|check| check["id"] == id).map(|check| {
                (
                    check["outcome"].as_str().unwrap(),
                    check["reason_code"].as_str().unwrap(),
                )
            })
        };
        assert_eq!(outcome("bundle.structure"), Some(("PASS", "OK")));
        assert_eq!(outcome("material.tls_leaf_sha256"), Some(("PASS", "OK")));
        assert_eq!(
            outcome("material.static_material_sha256"),
            Some(("PASS", "OK"))
        );
        assert_eq!(outcome("binding.nonce_inclusion"), Some(("PASS", "OK")));
        // The captured quote carries the v1 report_data, so the v2
        // binding is the one expected failure.
        assert_eq!(
            outcome("binding.report_data"),
            Some(("FAIL", "REPORT_DATA_MISMATCH"))
        );
        // The reassembled fields keep their v1 outcomes: the AMD chain
        // and the report signature still verify through the wasm entry.
        assert_eq!(outcome("amd.certificate_chain"), Some(("PASS", "OK")));
        assert_eq!(outcome("amd.report_signature"), Some(("PASS", "OK")));
        assert_eq!(result["verdict"].as_str().unwrap(), "FAIL");
    }

    #[test]
    fn mutated_v2_inputs_never_panic_the_wasm_entry_point() {
        // Panic isolation (cap#141) for the v2 entry: truncations and
        // byte flips of the v2 response AND of the material blobs must
        // produce a result or a JsError, never a poisoned context.
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material) =
            v2_fixture_twin_for_test();
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        let context = serde_json::json!({
            "challenge_nonce": "01".repeat(32),
            "expected_target_origin":
                "https://prove-it-independent-dev.e72a13df.dev.enclava.work",
            "now_unix_seconds": 1_785_844_800_u64,
        })
        .to_string();
        let stride = v2_bytes.len() / 32 + 1;
        let mut bundles: Vec<Vec<u8>> = Vec::new();
        for len in (0..v2_bytes.len()).step_by(stride) {
            bundles.push(v2_bytes[..len].to_vec());
        }
        for offset in (0..v2_bytes.len()).step_by(stride) {
            let mut flipped = v2_bytes.clone();
            flipped[offset] ^= 0xff;
            bundles.push(flipped);
        }
        for bundle in bundles {
            let _ = verify_bundle_v2(
                &bundle,
                &tls_leaf_der,
                &amd_endorsements,
                &static_material,
                policy,
                &context,
            );
            // Mutated material against the intact response: the digest
            // checks must reject, never panic.
            let mut tampered_static = static_material.clone();
            if !tampered_static.is_empty() {
                tampered_static[0] ^= 0xff;
            }
            let _ = verify_bundle_v2(
                &v2_bytes,
                &tls_leaf_der,
                &amd_endorsements,
                &tampered_static,
                policy,
                &context,
            );
        }
    }

    #[test]
    fn rejects_malformed_context_before_verification() {
        assert!(decode_32("00", "challenge_nonce").is_err());
        assert!(decode_32(&"AA".repeat(32), "challenge_nonce").is_err());
    }

    #[test]
    fn mutated_bundles_never_panic_the_wasm_entry_point() {
        // Panic isolation (cap#141): push truncations and byte flips of
        // the live fixture through the same entry point the browser
        // calls. verify() must return a result (or a JsError) for every
        // input — an abort here would poison the whole JS context.
        let encoded: Vec<u8> = include_str!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64"
        )
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
        let bundle = base64_decode_for_test(&encoded);
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        let context = serde_json::json!({
            "challenge_nonce": "01".repeat(32),
            "expected_target_origin":
                "https://prove-it-independent-dev.e72a13df.dev.enclava.work",
            "now_unix_seconds": 1_785_844_800_u64,
        })
        .to_string();
        let mut mutations: Vec<Vec<u8>> = Vec::new();
        for len in (0..bundle.len()).step_by(bundle.len() / 64 + 1) {
            mutations.push(bundle[..len].to_vec());
        }
        for offset in (0..bundle.len()).step_by(bundle.len() / 64 + 1) {
            let mut flipped = bundle.clone();
            flipped[offset] ^= 0xff;
            mutations.push(flipped);
        }
        for mutation in mutations {
            // Every mutation must produce a Result — the call itself must
            // not panic. unwrap both arms to that effect.
            let outcome = verify_input(&mutation, policy, &context);
            let _ = outcome.map(|_| ()).map_err(|_| ());
        }
    }

    fn base64_decode_for_test(encoded: &[u8]) -> Vec<u8> {
        // wasm crate has no base64 dependency; decode inline (standard
        // alphabet, padded) just for the fixture.
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bits = 0u32;
        let mut count = 0u32;
        let mut out = Vec::new();
        for &byte in encoded {
            let value = TABLE
                .iter()
                .position(|&c| c == byte)
                .expect("fixture base64 is standard alphabet") as u32;
            bits = (bits << 6) | value;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    #[test]
    fn appraisal_export_requires_every_relying_party_binding() {
        let error = verify_appraisal_input(
            b"{}",
            "{}",
            0,
            r#"{"policy_sha256":"00","challenge_nonce":"11"}"#,
        )
        .unwrap_err();
        assert!(error.contains("target_origin"));
    }
}
