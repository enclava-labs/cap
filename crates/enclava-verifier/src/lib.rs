//! Deterministic, I/O-free verification primitives shared by native and WASM adapters.
//!
//! `enclava-verifier` evaluates a captured Enclava proof bundle against an independently supplied
//! [`TrustPolicy`] and [`VerificationContext`] without making network or filesystem calls.
//!
//! # Quick example
//!
//! ```
//! use enclava_verifier::{Verdict, VerificationContext, verify};
//!
//! let context = VerificationContext {
//!     challenge_nonce: [0u8; 32],
//!     expected_target_origin: "https://example.com".into(),
//!     now_unix_seconds: 1_785_844_800,
//!     observed_channel_spki_sha256: None,
//! };
//!
//! // Malformed input never panics and produces a structured FAIL appraisal.
//! let result = verify(b"not-a-bundle", b"{}", context);
//! assert_eq!(result.verdict, Verdict::Fail);
//! assert!(result.checks.iter().any(|c| c.id == "bundle.structure"));
//! ```

mod amd;
mod artifacts;
mod bundle;
mod bundle_v2;
mod cache;
mod evidence;
mod policy;
mod receipt;
mod result;
mod sigstore;
mod snp;
mod supply_chain;

#[cfg(feature = "fuzzing")]
pub use amd::verify_rsa_pss_sha384_for_fuzzing;
pub use amd::{
    AmdVerificationError, RevocationEvidence, verify_amd_certificate_chain, verify_amd_revocation,
    verify_snp_signature, verify_vcek_report_binding,
};
pub use artifacts::{
    ArtifactError, VerifiedArtifacts, observed_artifact_anchors, verify_workload_artifacts,
};
pub use bundle::{
    BundleError, MAX_PROOF_BUNDLE_BYTES, MAX_STATIC_VERIFICATION_MATERIAL_BYTES,
    PROOF_BUNDLE_MEDIA_TYPE, ProofBundle, parse_proof_bundle,
};
pub use bundle_v2::{
    MAX_NONCE_INCLUSION_PATH_LEN, MAX_NONCE_TREE_SIZE, PROOF_BUNDLE_V2_MEDIA_TYPE, ProofBundleV2,
    StaticMaterial, parse_proof_bundle_v2, parse_static_material,
};
pub use cache::VerificationCache;
use cache::{ChainOutcome, ReportOutcome, StaticOutcome, memo};
pub use evidence::{
    AmdEndorsements, EvidenceError, expected_report_data, expected_report_data_v2,
    expected_report_data_with_pubkey_sha256, nonce_merkle_leaf_hash, parse_amd_endorsements,
    report_data_matches, report_data_matches_v2, tee_tls_transcript_hash, tls_leaf_spki_sha256,
};
pub use policy::{AppraiserKeyPolicy, AppraiserPolicy, SigstorePolicy, TrustPolicy};
pub use receipt::{
    AppraisalResponse, ExpectedReceipt, ReceiptError, SignedReceipt, appraisal_receipt_bytes,
    verify_appraisal_response, verify_appraisal_response_pinned,
};
pub use result::{
    AppraisalResult, CheckOutcome, CheckResult, Verdict, canonical_result_bytes,
    canonical_result_sha256,
};
use sha2::{Digest, Sha256};
#[cfg(feature = "fuzzing")]
pub use sigstore::verify_inclusion_proof_for_fuzzing;
pub use sigstore::{
    ProvenanceIdentities, SigstoreError, provenance_identities, provenance_identity_mismatch,
    rfc6962_inclusion_root, verify_sigstore_and_provenance,
};
pub use snp::{SNP_REPORT_BYTES, SnpReport, SnpReportError, parse_snp_report};
pub use supply_chain::{
    COMPACT_PROVENANCE_PURPOSE, SupplyChainError, compact_provenance_layers,
    verify_portable_material,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationContext {
    pub challenge_nonce: [u8; 32],
    pub expected_target_origin: String,
    pub now_unix_seconds: u64,
    pub observed_channel_spki_sha256: Option<[u8; 32]>,
}

pub fn verify(
    bundle_bytes: &[u8],
    policy_bytes: &[u8],
    context: VerificationContext,
) -> AppraisalResult {
    let bundle_sha256 = hex::encode(Sha256::digest(bundle_bytes));
    let policy_sha256 = hex::encode(Sha256::digest(policy_bytes));
    let challenge_nonce = hex::encode(context.challenge_nonce);
    let mut checks = Vec::new();
    let mut warnings = Vec::new();

    let bundle = match parse_proof_bundle(bundle_bytes) {
        Ok(bundle) => {
            checks.push(CheckResult {
                id: "bundle.structure".into(),
                outcome: CheckOutcome::Pass,
                observed: Some("enclava-proof-bundle-v1".into()),
                expected: Some("enclava-proof-bundle-v1".into()),
                reason_code: "OK".into(),
            });
            Some(bundle)
        }
        Err(error) => {
            checks.push(CheckResult {
                id: "bundle.structure".into(),
                outcome: CheckOutcome::Fail,
                observed: None,
                expected: Some("enclava-proof-bundle-v1".into()),
                reason_code: "MALFORMED_BUNDLE".into(),
            });
            warnings.push(error.to_string());
            None
        }
    };

    if let Some(bundle) = bundle.as_ref() {
        checks.push(equality_check(
            "binding.challenge_nonce",
            bundle.challenge_nonce == context.challenge_nonce,
            hex::encode(bundle.challenge_nonce),
            challenge_nonce.clone(),
            "NONCE_MISMATCH",
        ));
        checks.push(equality_check(
            "binding.target_origin",
            origins_equivalent(bundle.target_origin, &context.expected_target_origin),
            bundle.target_origin.into(),
            context.expected_target_origin.clone(),
            "TARGET_ORIGIN_MISMATCH",
        ));
    }

    let policy = if policy_bytes.is_empty() {
        warnings.push("NO_POLICY_SUPPLIED".into());
        None
    } else if let Some(policy) = policy::TrustPolicy::parse(policy_bytes) {
        checks.push(CheckResult {
            id: "policy.structure".into(),
            outcome: CheckOutcome::Pass,
            observed: Some("enclava-trust-policy-v1".into()),
            expected: Some("enclava-trust-policy-v1".into()),
            reason_code: "OK".into(),
        });
        Some(policy)
    } else {
        checks.push(CheckResult {
            id: "policy.structure".into(),
            outcome: CheckOutcome::Fail,
            observed: None,
            expected: Some("enclava-trust-policy-v1".into()),
            reason_code: "MALFORMED_POLICY".into(),
        });
        None
    };

    if let (Some(bundle), Some(policy)) = (bundle.as_ref(), policy.as_ref()) {
        verify_evidence(
            bundle,
            policy,
            &context,
            &mut checks,
            &mut warnings,
            None,
            None,
        );
        push_unsupported_required_checks(policy, &mut checks);
    }

    let verdict = finalize_verdict(policy.as_ref(), &checks);
    AppraisalResult {
        verdict,
        bundle_sha256,
        policy_sha256,
        target_origin: context.expected_target_origin,
        challenge_nonce,
        verified_at: context.now_unix_seconds,
        verifier_version: env!("CARGO_PKG_VERSION").into(),
        checks,
        warnings,
    }
}

/// A required check only counts as satisfied by an explicit Pass. A
/// Skipped required check (e.g. `transport.tls_channel_spki` when the
/// appraiser cannot observe the live channel) must degrade the verdict to
/// Fail, not Inconclusive: the policy demanded evidence the verifier did
/// not produce. Inconclusive remains reserved for the diagnostic case
/// where no policy was supplied at all and nothing can be appraised.
fn finalize_verdict(policy: Option<&policy::TrustPolicy>, checks: &[CheckResult]) -> Verdict {
    let required_check_satisfied = |id: &str| {
        checks
            .iter()
            .any(|check| check.id == id && check.outcome == CheckOutcome::Pass)
    };
    if checks
        .iter()
        .any(|check| check.outcome == CheckOutcome::Fail)
    {
        Verdict::Fail
    } else if let Some(policy) = policy
        && policy
            .required_checks
            .iter()
            .all(|required| required_check_satisfied(required))
        && (!policy.transport.require_tls_channel_spki
            || required_check_satisfied("transport.tls_channel_spki"))
    {
        Verdict::Pass
    } else if policy.is_some() {
        // A well-formed policy was supplied but a required check is neither
        // Pass nor Fail (e.g. Skipped): the demanded evidence was not
        // produced, so fail closed rather than degrade to Inconclusive.
        Verdict::Fail
    } else {
        Verdict::Inconclusive
    }
}

fn push_unsupported_required_checks(policy: &policy::TrustPolicy, checks: &mut Vec<CheckResult>) {
    for required in &policy.required_checks {
        if !checks.iter().any(|check| &check.id == required) {
            checks.push(CheckResult {
                id: required.clone(),
                outcome: CheckOutcome::Fail,
                observed: None,
                expected: Some("supported verifier check".into()),
                reason_code: "UNSUPPORTED_REQUIRED_CHECK".into(),
            });
        }
    }
}

/// The v2 nonce-tree proof handed to the evidence checks: the leaf
/// position and audit path from the 13-field response. `None` is the v1
/// arm — the v1 report-data binding, unchanged.
struct NonceProofView<'a> {
    tree_size: u64,
    leaf_index: u64,
    inclusion_path: &'a [[u8; 32]],
}

/// The material route's per-blob caps (cap#459): the v1 field limits —
/// the reassembled bundle enforces them, so capping at the entry point
/// is the same contract applied before any parsing.
pub const MAX_TLS_LEAF_DER_BLOB_BYTES: usize = 16_384;
pub const MAX_AMD_ENDORSEMENTS_BLOB_BYTES: usize = 131_072;

/// The three content-addressed blobs a v2 verification fetches from the
/// proxy's material route (`/.well-known/confidential/proof-material/`).
/// The caller owns the fetching (I/O-free core); each blob is checked
/// against its digest from the 13-field response before any v1 check
/// runs on the reassembled fields.
#[derive(Clone, Copy, Debug)]
pub struct ProofMaterial<'a> {
    pub tls_leaf_der: &'a [u8],
    pub amd_endorsements: &'a [u8],
    pub static_material: &'a [u8],
}

/// The dispatch helper for verifiers that receive raw bundle bytes with
/// no media type (the appraiser): 14 records parse as v1, 13 as v2.
/// Neither parser accepts the other's shape, so the dispatch is total.
#[derive(Debug)]
pub enum ParsedBundle<'a> {
    V1(ProofBundle<'a>),
    V2(ProofBundleV2<'a>),
}

pub fn parse_bundle(bytes: &[u8]) -> Result<ParsedBundle<'_>, BundleError> {
    match parse_proof_bundle(bytes) {
        Ok(bundle) => Ok(ParsedBundle::V1(bundle)),
        Err(BundleError::FieldCount {
            expected: 14,
            actual: 13,
        }) => parse_proof_bundle_v2(bytes).map(ParsedBundle::V2),
        Err(error) => Err(error),
    }
}

/// Proof bundle v2 verification (cap#459). The response bytes carry the
/// quote-specific fields and the three material digests; `material` is
/// the fetched blobs. After the digest checks, the fields are
/// reassembled into the v1 shape and EVERY other v1 check runs
/// unchanged — the SNP report signature, the AMD chain, revocation,
/// measurement, TCB, guest policy, artifacts, supply chain — with the
/// report-data binding replaced by the v2 construction: the transcript
/// hash (v1 bytes, unchanged) is leaf-hashed and walked through the
/// audit path, and the derived root is bound through the
/// `enclava-tee-report-data-v2` CE-v1 purpose inside the quote.
///
/// `bundle_sha256` in the result is SHA-256 of the v2 RESPONSE bytes,
/// which commit to the three blobs by hash.
pub fn verify_v2(
    bundle_v2_bytes: &[u8],
    material: ProofMaterial<'_>,
    policy_bytes: &[u8],
    context: VerificationContext,
) -> AppraisalResult {
    verify_v2_with(bundle_v2_bytes, material, policy_bytes, context, None)
}

/// [`verify_v2`] for a caller that verifies repeatedly: the same result,
/// with the checks whose every input is content-addressed taken from
/// `cache` when it holds them (see [`VerificationCache`]). The digest,
/// binding, inclusion, policy-target and clock checks run on every call.
pub fn verify_v2_cached(
    bundle_v2_bytes: &[u8],
    material: ProofMaterial<'_>,
    policy_bytes: &[u8],
    context: VerificationContext,
    cache: &VerificationCache,
) -> AppraisalResult {
    verify_v2_with(
        bundle_v2_bytes,
        material,
        policy_bytes,
        context,
        Some(cache),
    )
}

fn verify_v2_with(
    bundle_v2_bytes: &[u8],
    material: ProofMaterial<'_>,
    policy_bytes: &[u8],
    context: VerificationContext,
    cache: Option<&VerificationCache>,
) -> AppraisalResult {
    let bundle_sha256 = hex::encode(Sha256::digest(bundle_v2_bytes));
    let policy_digest: [u8; 32] = Sha256::digest(policy_bytes).into();
    let policy_sha256 = hex::encode(policy_digest);
    let challenge_nonce = hex::encode(context.challenge_nonce);
    let mut checks = Vec::new();
    let mut warnings = Vec::new();

    let v2 = match parse_proof_bundle_v2(bundle_v2_bytes) {
        Ok(bundle) => {
            checks.push(CheckResult {
                id: "bundle.structure".into(),
                outcome: CheckOutcome::Pass,
                observed: Some("enclava-proof-bundle-v2".into()),
                expected: Some("enclava-proof-bundle-v2".into()),
                reason_code: "OK".into(),
            });
            Some(bundle)
        }
        Err(error) => {
            checks.push(CheckResult {
                id: "bundle.structure".into(),
                outcome: CheckOutcome::Fail,
                observed: None,
                expected: Some("enclava-proof-bundle-v2".into()),
                reason_code: "MALFORMED_BUNDLE".into(),
            });
            warnings.push(error.to_string());
            None
        }
    };

    // The three blobs are verified against their digests and bounded by
    // the v1 field limits (the reassembled bundle enforces them anyway;
    // bounding at the entry point keeps every consumer — wasm, the
    // appraiser, the CLI — on one limit set, devin review PR #479), then
    // decoded; on any material failure the evidence checks are skipped
    // exactly as a v1 parse failure skips them.
    let material_ok = v2.as_ref().is_some_and(|bundle| {
        let blobs = [
            (
                "material.tls_leaf_sha256",
                &bundle.tls_leaf_sha256,
                material.tls_leaf_der,
                MAX_TLS_LEAF_DER_BLOB_BYTES,
            ),
            (
                "material.amd_endorsements_sha256",
                &bundle.amd_endorsements_sha256,
                material.amd_endorsements,
                MAX_AMD_ENDORSEMENTS_BLOB_BYTES,
            ),
            (
                "material.static_material_sha256",
                &bundle.static_material_sha256,
                material.static_material,
                MAX_STATIC_VERIFICATION_MATERIAL_BYTES,
            ),
        ];
        for (id, expected, blob, max_bytes) in blobs {
            if blob.len() > max_bytes {
                checks.push(CheckResult {
                    id: id.into(),
                    outcome: CheckOutcome::Fail,
                    observed: Some(blob.len().to_string()),
                    expected: Some(max_bytes.to_string()),
                    reason_code: "MATERIAL_TOO_LARGE".into(),
                });
                continue;
            }
            let actual: [u8; 32] = Sha256::digest(blob).into();
            checks.push(equality_check(
                id,
                &actual == expected,
                hex::encode(actual),
                hex::encode(expected),
                "MATERIAL_DIGEST_MISMATCH",
            ));
        }
        checks
            .iter()
            .all(|check| !check.id.starts_with("material.") || check.outcome == CheckOutcome::Pass)
    });
    let static_material = match (material_ok, v2.as_ref()) {
        (true, Some(_)) => match parse_static_material(material.static_material) {
            Ok(decoded) => {
                checks.push(simple_check(
                    "material.static_material_structure",
                    true,
                    "MATERIAL_MALFORMED",
                ));
                Some(decoded)
            }
            Err(error) => {
                checks.push(simple_check(
                    "material.static_material_structure",
                    false,
                    "MATERIAL_MALFORMED",
                ));
                warnings.push(error.to_string());
                None
            }
        },
        _ => None,
    };

    if let Some(bundle) = v2.as_ref() {
        checks.push(equality_check(
            "binding.challenge_nonce",
            bundle.challenge_nonce == context.challenge_nonce,
            hex::encode(bundle.challenge_nonce),
            challenge_nonce.clone(),
            "NONCE_MISMATCH",
        ));
        checks.push(equality_check(
            "binding.target_origin",
            origins_equivalent(bundle.target_origin, &context.expected_target_origin),
            bundle.target_origin.into(),
            context.expected_target_origin.clone(),
            "TARGET_ORIGIN_MISMATCH",
        ));
    }

    let policy = if policy_bytes.is_empty() {
        warnings.push("NO_POLICY_SUPPLIED".into());
        None
    } else if let Some(policy) = policy::TrustPolicy::parse(policy_bytes) {
        checks.push(CheckResult {
            id: "policy.structure".into(),
            outcome: CheckOutcome::Pass,
            observed: Some("enclava-trust-policy-v1".into()),
            expected: Some("enclava-trust-policy-v1".into()),
            reason_code: "OK".into(),
        });
        Some(policy)
    } else {
        checks.push(CheckResult {
            id: "policy.structure".into(),
            outcome: CheckOutcome::Fail,
            observed: None,
            expected: Some("enclava-trust-policy-v1".into()),
            reason_code: "MALFORMED_POLICY".into(),
        });
        None
    };

    if let (Some(v2), Some(static_material), Some(policy)) =
        (v2.as_ref(), static_material.as_ref(), policy.as_ref())
    {
        // The reassembled v1 field set: every v1 check below runs on
        // exactly the values a v1 bundle would have carried.
        let reassembled = ProofBundle {
            target_origin: v2.target_origin,
            challenge_nonce: v2.challenge_nonce,
            created_at_unix_seconds: v2.created_at_unix_seconds,
            snp_report: v2.snp_report,
            tls_leaf_der: material.tls_leaf_der,
            proxy_receipt_public_key: v2.proxy_receipt_public_key,
            amd_endorsements: material.amd_endorsements,
            cc_init_data_toml: static_material.cc_init_data_toml,
            workload_artifacts_json: static_material.workload_artifacts_json,
            trustee_policy_json: static_material.trustee_policy_json,
            sigstore_material: static_material.sigstore_material,
            provenance_oci_material: static_material.provenance_oci_material,
        };
        verify_evidence(
            &reassembled,
            policy,
            &context,
            &mut checks,
            &mut warnings,
            Some(NonceProofView {
                tree_size: v2.nonce_tree_size,
                leaf_index: v2.nonce_leaf_index,
                inclusion_path: &v2.nonce_inclusion_path,
            }),
            // Every `material.*` check passed to get here, so the digests
            // the response names are the blobs' own.
            cache.map(|cache| Memoized {
                cache,
                amd_endorsements_sha256: v2.amd_endorsements_sha256,
                static_material_sha256: v2.static_material_sha256,
                policy_sha256: policy_digest,
            }),
        );
        push_unsupported_required_checks(policy, &mut checks);
    }

    let verdict = finalize_verdict(policy.as_ref(), &checks);
    AppraisalResult {
        verdict,
        bundle_sha256,
        policy_sha256,
        target_origin: context.expected_target_origin,
        challenge_nonce,
        verified_at: context.now_unix_seconds,
        verifier_version: env!("CARGO_PKG_VERSION").into(),
        checks,
        warnings,
    }
}

/// A caller's cache and the digests its keys are built from: the v2 arm of
/// [`verify_evidence`] for a caller that verifies repeatedly.
struct Memoized<'a> {
    cache: &'a VerificationCache,
    amd_endorsements_sha256: [u8; 32],
    static_material_sha256: [u8; 32],
    policy_sha256: [u8; 32],
}

fn verify_evidence(
    bundle: &ProofBundle<'_>,
    policy: &policy::TrustPolicy,
    context: &VerificationContext,
    checks: &mut Vec<CheckResult>,
    warnings: &mut Vec<String>,
    nonce_proof: Option<NonceProofView<'_>>,
    memoized: Option<Memoized<'_>>,
) {
    let report = parse_snp_report(bundle.snp_report);
    checks.push(simple_check(
        "amd.report_structure",
        report.is_ok(),
        "INVALID_SNP_REPORT",
    ));
    let endorsements = parse_amd_endorsements(bundle.amd_endorsements);
    checks.push(simple_check(
        "amd.endorsements_structure",
        endorsements.is_ok(),
        "INVALID_AMD_ENDORSEMENTS",
    ));
    let leaf_spki = tls_leaf_spki_sha256(bundle.tls_leaf_der);
    checks.push(simple_check(
        "binding.tls_leaf_certificate",
        leaf_spki.is_ok(),
        "INVALID_TLS_LEAF_CERTIFICATE",
    ));

    if let (Ok(report), Ok(endorsements)) = (&report, &endorsements) {
        let chain = memo(
            memoized.as_ref().map(|memoized| {
                (
                    &memoized.cache.chains,
                    (memoized.amd_endorsements_sha256, memoized.policy_sha256),
                )
            }),
            || {
                let chain_valid = policy.amd.trusted_ark_sha256.iter().any(|trusted| {
                    policy::decode_32(trusted).is_some_and(|trusted| {
                        verify_amd_certificate_chain(
                            endorsements.ark_der,
                            endorsements.ask_der,
                            endorsements.vcek_der,
                            &trusted,
                        )
                        .is_ok()
                    })
                });
                // Only policy-pinned ARKs may perform revocation math: decode the
                // trusted hashes once and hand them to the CRL verification so an
                // unpinned (attacker-supplied) ARK is rejected before any `modpow`.
                let trusted_ark_hashes: Vec<[u8; 32]> = policy
                    .amd
                    .trusted_ark_sha256
                    .iter()
                    .filter_map(|trusted| policy::decode_32(trusted))
                    .collect();
                ChainOutcome {
                    chain_valid,
                    revocation: amd::revocation_facts(
                        endorsements.ark_der,
                        endorsements.ask_der,
                        endorsements.vcek_der,
                        endorsements.crl_der,
                        &trusted_ark_hashes,
                    ),
                }
            },
        );
        checks.push(simple_check(
            "amd.certificate_chain",
            chain.chain_valid,
            "AMD_CHAIN_INVALID_OR_UNTRUSTED",
        ));
        let report_outcome = memo(
            memoized.as_ref().map(|memoized| {
                (
                    &memoized.cache.reports,
                    (
                        Sha256::digest(bundle.snp_report).into(),
                        memoized.amd_endorsements_sha256,
                    ),
                )
            }),
            || ReportOutcome {
                signature_valid: verify_snp_signature(report, endorsements.vcek_der).is_ok(),
                vcek_binding_valid: verify_vcek_report_binding(report, endorsements.vcek_der)
                    .is_ok(),
            },
        );
        checks.push(simple_check(
            "amd.report_signature",
            report_outcome.signature_valid,
            "SNP_REPORT_SIGNATURE_INVALID",
        ));
        checks.push(simple_check(
            "amd.vcek_binding",
            report_outcome.vcek_binding_valid,
            "VCEK_REPORT_BINDING_INVALID",
        ));
        // The clock gates run on the kept facts on every call.
        checks.push(revocation_freshness_check(
            chain.revocation.and_then(|facts| {
                facts.evaluate(
                    context.now_unix_seconds,
                    policy.amd.revocation_max_age_seconds,
                )
            }),
            context.now_unix_seconds,
            policy.amd.revocation_max_age_seconds,
        ));
        checks.push(simple_check(
            "amd.measurement",
            policy.amd.allowed_measurements.iter().any(|measurement| {
                policy::decode_48(measurement).as_ref() == Some(&report.measurement)
            }),
            "SNP_MEASUREMENT_REJECTED",
        ));
        checks.push(simple_check(
            "amd.tcb",
            policy::tcb_meets(report.reported_tcb, &policy.amd.minimum_tcb),
            "SNP_TCB_BELOW_MINIMUM",
        ));
        checks.push(simple_check(
            "amd.guest_policy",
            report.guest_policy & policy.amd.guest_policy_mask == policy.amd.guest_policy_value,
            "SNP_POLICY_REJECTED",
        ));
        if let Ok(leaf_spki) = leaf_spki {
            // v1: the single-quote binding, byte-identical to the
            // pre-v2 verifier. v2: walk the nonce tree from THIS
            // client's transcript hash, then bind the derived root
            // through the v2 CE-v1 purpose inside the quote's
            // report_data (cap#459).
            match nonce_proof {
                None => {
                    checks.push(simple_check(
                        "binding.report_data",
                        report_data_matches(
                            report,
                            bundle.target_origin,
                            &bundle.challenge_nonce,
                            &leaf_spki,
                            bundle.proxy_receipt_public_key,
                        ),
                        "REPORT_DATA_MISMATCH",
                    ));
                }
                Some(proof) => {
                    let inclusion_root = tee_tls_transcript_hash(
                        bundle.target_origin,
                        &bundle.challenge_nonce,
                        &leaf_spki,
                    )
                    .ok()
                    .and_then(|transcript| {
                        let leaf = nonce_merkle_leaf_hash(&transcript);
                        rfc6962_inclusion_root(
                            &leaf,
                            proof.leaf_index,
                            proof.tree_size,
                            proof.inclusion_path,
                        )
                    });
                    checks.push(simple_check(
                        "binding.nonce_inclusion",
                        inclusion_root.is_some(),
                        "NONCE_INCLUSION_INVALID",
                    ));
                    let receipt_pubkey_sha256: [u8; 32] =
                        Sha256::digest(bundle.proxy_receipt_public_key).into();
                    let matches = inclusion_root.is_some_and(|root| {
                        report_data_matches_v2(
                            report,
                            &receipt_pubkey_sha256,
                            proof.tree_size,
                            &root,
                        )
                    });
                    checks.push(simple_check(
                        "binding.report_data",
                        matches,
                        "REPORT_DATA_MISMATCH",
                    ));
                }
            }
            match context.observed_channel_spki_sha256 {
                Some(observed) => checks.push(equality_check(
                    "transport.tls_channel_spki",
                    observed == leaf_spki,
                    hex::encode(observed),
                    hex::encode(leaf_spki),
                    "CHANNEL_SPKI_MISMATCH",
                )),
                None => {
                    checks.push(CheckResult {
                        id: "transport.tls_channel_spki".into(),
                        outcome: CheckOutcome::Skipped,
                        observed: None,
                        expected: Some(hex::encode(leaf_spki)),
                        reason_code: "CHANNEL_SPKI_UNAVAILABLE".into(),
                    });
                    warnings.push("LIVE_TLS_CHANNEL_BINDING_NOT_CHECKED".into());
                }
            }
        }
    }

    checks.push(simple_check(
        "policy.target_origin",
        policy
            .target
            .origins
            .iter()
            .any(|origin| origins_equivalent(origin, bundle.target_origin)),
        "TARGET_ORIGIN_REJECTED",
    ));
    let report_fields = report
        .as_ref()
        .ok()
        .map(|report| (report.host_data, report.measurement));
    let static_outcome = memo(
        memoized.as_ref().map(|memoized| {
            (
                &memoized.cache.statics,
                (
                    memoized.static_material_sha256,
                    memoized.policy_sha256,
                    report_fields,
                ),
            )
        }),
        || {
            static_material_checks(
                &StaticMaterial {
                    cc_init_data_toml: bundle.cc_init_data_toml,
                    workload_artifacts_json: bundle.workload_artifacts_json,
                    trustee_policy_json: bundle.trustee_policy_json,
                    sigstore_material: bundle.sigstore_material,
                    provenance_oci_material: bundle.provenance_oci_material,
                },
                policy,
                report_fields.as_ref(),
            )
        },
    );
    warnings.extend(static_outcome.warning);
    checks.extend(static_outcome.checks);
}

/// The checks that read only the static material, the policy, and the
/// report's `host_data` and `measurement`: exactly the inputs of
/// [`cache::StaticKey`], which is why the outcome can be kept under it. A
/// new input here has to join that key.
fn static_material_checks(
    material: &StaticMaterial<'_>,
    policy: &policy::TrustPolicy,
    report_fields: Option<&([u8; 32], [u8; 48])>,
) -> StaticOutcome {
    let mut checks = Vec::new();
    let mut warning = None;
    let artifacts = report_fields
        .ok_or(ArtifactError::RelationshipMismatch)
        .and_then(|(host_data, _)| {
            verify_workload_artifacts(
                material.workload_artifacts_json,
                material.trustee_policy_json,
                material.cc_init_data_toml,
                host_data,
                &policy.trusted_org_keyring_sha256,
                &policy.trusted_policy_signing_pubkeys,
            )
        });
    match artifacts {
        Ok(artifacts) => {
            checks.push(simple_check(
                "artifacts.signatures",
                true,
                "ARTIFACT_SIGNATURE_INVALID",
            ));
            checks.push(simple_check(
                "artifacts.relationships",
                true,
                "ARTIFACT_RELATIONSHIP_INVALID",
            ));
            checks.push(simple_check(
                "artifacts.descriptor_measurement",
                report_fields.is_some_and(|(_, measurement)| {
                    artifacts
                        .descriptor
                        .expected_firmware_measurement
                        .matches_report(measurement)
                }),
                "DESCRIPTOR_MEASUREMENT_MISMATCH",
            ));
            checks.push(simple_check(
                "supply_chain.image_policy",
                policy
                    .target
                    .image_digests
                    .iter()
                    .any(|digest| digest == &artifacts.descriptor.image_digest),
                "IMAGE_DIGEST_REJECTED",
            ));
            let descriptor = &artifacts.descriptor;
            checks.push(simple_check(
                "platform.runtime_class",
                policy
                    .target
                    .runtime_classes
                    .iter()
                    .any(|value| value == &descriptor.expected_runtime_class),
                "RUNTIME_CLASS_REJECTED",
            ));
            checks.push(simple_check(
                "platform.sidecars",
                policy
                    .target
                    .attestation_proxy_digests
                    .iter()
                    .any(|value| value == &descriptor.sidecars.attestation_proxy_digest)
                    && policy
                        .target
                        .caddy_digests
                        .iter()
                        .any(|value| value == &descriptor.sidecars.caddy_digest),
                "SIDECAR_DIGEST_REJECTED",
            ));
            checks.push(simple_check(
                "platform.release",
                policy
                    .target
                    .platform_release_versions
                    .iter()
                    .any(|value| value == &descriptor.platform_release_version),
                "PLATFORM_RELEASE_REJECTED",
            ));
            checks.push(simple_check(
                "deployment.identity",
                policy
                    .target
                    .organization_ids
                    .iter()
                    .any(|value| value == &descriptor.org_id.to_string())
                    && policy
                        .target
                        .application_ids
                        .iter()
                        .any(|value| value == &descriptor.app_id.to_string())
                    // Optional exact-deployment admission: when the policy
                    // supplies a `deployment_ids` allowlist, the signed
                    // descriptor `deploy_id` must match one entry. An empty
                    // allowlist admits nothing; it is never a wildcard, and
                    // malformed entries can never equal the canonical UUID
                    // string, so they fail closed. An absent allowlist keeps
                    // the broader org/application identity contract.
                    && policy
                        .target
                        .deployment_ids
                        .as_ref()
                        .is_none_or(|deployment_ids| {
                            deployment_ids
                                .iter()
                                .any(|value| value == &descriptor.deploy_id.to_string())
                        }),
                "DEPLOYMENT_IDENTITY_REJECTED",
            ));
            checks.push(simple_check(
                "supply_chain.portable_integrity",
                verify_portable_material(
                    material.sigstore_material,
                    material.provenance_oci_material,
                    &artifacts.descriptor.image_digest,
                )
                .is_ok(),
                "PORTABLE_SUPPLY_CHAIN_MATERIAL_INVALID",
            ));
            let sigstore = verify_sigstore_and_provenance(
                material.sigstore_material,
                material.provenance_oci_material,
                &artifacts.descriptor.image_digest,
                &policy.sigstore,
            );
            // cap#549: on the mismatch class - a SLSA v1 statement bound to
            // the expected digest whose repository, workflow ref or builder
            // id is not the policy's - the check says which identity failed:
            // the statement's three values and the policy's, one readable
            // format. Every other failure keeps both empty; a PASS result is
            // byte-identical to before.
            let mismatch = match &sigstore {
                Err(SigstoreError::InvalidProvenance) => provenance_identity_mismatch(
                    material.provenance_oci_material,
                    &artifacts.descriptor.image_digest,
                    &policy.sigstore,
                )
                .ok()
                .flatten(),
                _ => None,
            };
            checks.push(CheckResult {
                observed: mismatch.as_ref().map(|(observed, _)| observed.readable()),
                expected: mismatch.as_ref().map(|(_, expected)| expected.readable()),
                ..simple_check(
                    "supply_chain.signatures",
                    sigstore.is_ok(),
                    "SUPPLY_CHAIN_SIGNATURE_INVALID",
                )
            });
        }
        Err(error) => {
            warning = Some(error.to_string());
            checks.extend(artifact_failure_checks(&error));
        }
    }
    StaticOutcome { checks, warning }
}

fn artifact_failure_checks(error: &ArtifactError) -> [CheckResult; 2] {
    let (signature_outcome, signature_reason, relationship_outcome, relationship_reason) =
        match error {
            ArtifactError::RelationshipMismatch => (
                CheckOutcome::Skipped,
                "ARTIFACT_SIGNATURE_NOT_CHECKED",
                CheckOutcome::Fail,
                "ARTIFACT_RELATIONSHIP_INVALID",
            ),
            ArtifactError::Malformed => (
                CheckOutcome::Fail,
                "MALFORMED_WORKLOAD_ARTIFACTS",
                CheckOutcome::Skipped,
                "ARTIFACT_RELATIONSHIP_NOT_CHECKED",
            ),
            ArtifactError::InvalidCustomerSignature => (
                CheckOutcome::Fail,
                "CUSTOMER_SIGNATURE_INVALID",
                CheckOutcome::Skipped,
                "ARTIFACT_RELATIONSHIP_NOT_CHECKED",
            ),
            ArtifactError::UntrustedCustomerAuthority => (
                CheckOutcome::Fail,
                "CUSTOMER_AUTHORITY_UNTRUSTED",
                CheckOutcome::Skipped,
                "ARTIFACT_RELATIONSHIP_NOT_CHECKED",
            ),
            ArtifactError::InvalidPolicySignature => (
                CheckOutcome::Fail,
                "POLICY_ARTIFACT_SIGNATURE_INVALID",
                CheckOutcome::Skipped,
                "ARTIFACT_RELATIONSHIP_NOT_CHECKED",
            ),
            ArtifactError::UntrustedPolicySigner => (
                CheckOutcome::Fail,
                "POLICY_SIGNER_UNTRUSTED",
                CheckOutcome::Skipped,
                "ARTIFACT_RELATIONSHIP_NOT_CHECKED",
            ),
        };
    [
        CheckResult {
            id: "artifacts.signatures".into(),
            outcome: signature_outcome,
            observed: None,
            expected: None,
            reason_code: signature_reason.into(),
        },
        CheckResult {
            id: "artifacts.relationships".into(),
            outcome: relationship_outcome,
            observed: None,
            expected: None,
            reason_code: relationship_reason.into(),
        },
    ]
}

/// Maps an `amd.revocation.freshness` failure to its stable, operator-facing
/// reason code. Extracted so tests can pin every emitted string.
fn revocation_reason_code(error: Option<&AmdVerificationError>) -> &'static str {
    match error {
        Some(AmdVerificationError::RevocationDataExpired) => "REVOCATION_DATA_EXPIRED",
        Some(AmdVerificationError::RevocationDataStale) => "REVOCATION_DATA_STALE",
        Some(AmdVerificationError::RevocationTimeMissing) => "REVOCATION_TIME_MISSING",
        Some(AmdVerificationError::AskRevoked) => "ASK_REVOKED",
        Some(AmdVerificationError::VcekRevoked) => "VCEK_REVOKED",
        _ => "AMD_REVOCATION_INVALID",
    }
}

fn simple_check(id: &str, passes: bool, reason: &str) -> CheckResult {
    CheckResult {
        id: id.into(),
        outcome: if passes {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Fail
        },
        observed: None,
        expected: None,
        reason_code: if passes { "OK" } else { reason }.into(),
    }
}

/// The populated variant of [`simple_check`] for `amd.revocation.freshness`:
/// on PASS the check carries the verified evidence deadline. `observed` is
/// the earliest expiry among the verified revocation inputs (CRL
/// `nextUpdate`, an ARK/ASK/VCEK `notAfter`, or `thisUpdate + maximum age`);
/// `expected` is the same `now` plus the same policy bound the verification
/// used, so `observed <= expected` holds by construction (every verified term
/// is at least `now`, and the fold's minimum is at most
/// `this_update + max age <= now + max age`). On FAIL both fields are null
/// and the reason code is the failure's — a FAIL has no verified deadline.
/// Both values saturate rather than overflow on an absurd policy bound.
fn revocation_freshness_check(
    revocation: Result<RevocationEvidence, AmdVerificationError>,
    now_unix_seconds: u64,
    revocation_max_age_seconds: u64,
) -> CheckResult {
    match revocation {
        Ok(evidence) => CheckResult {
            id: "amd.revocation.freshness".into(),
            outcome: CheckOutcome::Pass,
            observed: Some(evidence.earliest_expiry_unix_seconds.to_string()),
            expected: Some(
                now_unix_seconds
                    .saturating_add(revocation_max_age_seconds)
                    .to_string(),
            ),
            reason_code: "OK".into(),
        },
        Err(error) => CheckResult {
            id: "amd.revocation.freshness".into(),
            outcome: CheckOutcome::Fail,
            observed: None,
            expected: None,
            reason_code: revocation_reason_code(Some(&error)).into(),
        },
    }
}

/// Compare origin strings case-insensitively on the host component.
/// Bundles carry canonical lowercase origins (bundle.rs enforces
/// `ascii_serialization() == origin`), but the caller-supplied expected
/// origin and policy origins are raw strings; a mixed-case but otherwise
/// identical origin must not be rejected (cap#141).
///
/// Both inputs must be bare HTTPS origins — the same invariant bundle.rs
/// enforces on the bundle origin (no path, query, fragment, or credentials,
/// and the serialized origin must round-trip to the input). A URL like
/// `https://trusted.example/path` therefore fails closed instead of
/// comparing equal to `https://trusted.example` after `Url::origin()`
/// discards the path (cap#141 review). Unparseable input likewise compares
/// unequal to everything: a malformed expected origin surfaces as a plain
/// mismatch rather than a distinct "invalid" error, which is deliberate —
/// unparseable input must never pass an equivalence check.
fn origins_equivalent(left: &str, right: &str) -> bool {
    if left == right {
        // Identical strings skip re-validation only when they are a valid
        // bare HTTPS origin; two identical malformed values must not pass.
        return is_bare_https_origin(left);
    }
    let parse = |origin: &str| {
        is_bare_https_origin(origin)
            .then(|| {
                url::Url::parse(origin)
                    .ok()
                    .map(|url| url.origin().ascii_serialization())
            })
            .flatten()
    };
    match (parse(left), parse(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// The bare-origin invariant enforced on bundle origins (bundle.rs): HTTPS
/// scheme, host present, no credentials / path / query / fragment, and the
/// serialized origin must round-trip to the input. Unlike bundle.rs (which
/// stores canonical lowercase origins), the input here may mix case in the
/// host — the only component `Url::parse` normalizes — so the round-trip
/// comparison is against the lowercased input. Any other deviation (IDNA,
/// percent-encoding, an explicit default port, a trailing dot) fails to
/// round-trip and is rejected.
fn is_bare_https_origin(origin: &str) -> bool {
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.origin().ascii_serialization() == origin.to_ascii_lowercase()
}

fn equality_check(
    id: &str,
    matches: bool,
    observed: String,
    expected: String,
    mismatch_reason: &str,
) -> CheckResult {
    CheckResult {
        id: id.into(),
        outcome: if matches {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Fail
        },
        observed: Some(observed),
        expected: Some(expected),
        reason_code: if matches { "OK" } else { mismatch_reason }.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclava_common::canonical::ce_v1_bytes;

    fn bundle(nonce: &[u8; 32]) -> Vec<u8> {
        ce_v1_bytes(&[
            ("purpose", b"enclava-proof-bundle"),
            ("schema_version", b"1"),
            ("target_origin", b"https://app.example"),
            ("challenge_nonce", nonce),
            ("created_at_unix_seconds", b"1770000000"),
            ("snp_report", b"report"),
            ("tls_leaf_der", b"certificate"),
            ("proxy_receipt_public_key", b"public-key"),
            ("amd_endorsements", b"endorsements"),
            ("cc_init_data_toml", b"cc-init"),
            ("workload_artifacts_json", b"artifacts"),
            ("trustee_policy_json", b"trustee-policy"),
            ("sigstore_material", b"sigstore"),
            ("provenance_oci_material", b"provenance"),
        ])
    }

    fn context(nonce: [u8; 32]) -> VerificationContext {
        VerificationContext {
            challenge_nonce: nonce,
            expected_target_origin: "https://app.example".into(),
            now_unix_seconds: 1_770_000_001,
            observed_channel_spki_sha256: None,
        }
    }

    #[test]
    fn incomplete_policy_fails_closed() {
        assert_eq!(
            verify(
                &bundle(&[7; 32]),
                br#"{"schema_version":"enclava-trust-policy-v1"}"#,
                context([7; 32]),
            )
            .verdict,
            Verdict::Fail
        );
    }

    #[test]
    fn nonce_mismatch_fails_closed() {
        let result = verify(&bundle(&[7; 32]), b"", context([8; 32]));
        assert_eq!(result.verdict, Verdict::Fail);
        assert!(result.checks.iter().any(|check| {
            check.id == "binding.challenge_nonce" && check.reason_code == "NONCE_MISMATCH"
        }));
    }

    #[test]
    fn mixed_case_expected_origin_is_not_rejected() {
        // cap#141: the bundle origin is canonical lowercase; a caller
        // supplying the same origin with mixed host case must not fail
        // binding.target_origin.
        let mut mixed_case = context([7; 32]);
        mixed_case.expected_target_origin = "https://APP.example".into();
        let result = verify(&bundle(&[7; 32]), b"", mixed_case);
        assert!(
            result
                .checks
                .iter()
                .any(|check| { check.id == "binding.target_origin" && check.reason_code == "OK" })
        );
        // A genuinely different origin still fails.
        let mut other = context([7; 32]);
        other.expected_target_origin = "https://other.example".into();
        let result = verify(&bundle(&[7; 32]), b"", other);
        assert!(result.checks.iter().any(|check| {
            check.id == "binding.target_origin" && check.reason_code == "TARGET_ORIGIN_MISMATCH"
        }));
    }

    #[test]
    fn non_bare_origin_urls_fail_closed() {
        // cap#141 review: `Url::origin()` discards path/query/fragment and
        // credentials, so a URL like `https://trusted.example/path` must
        // not compare equal to the bundle origin after normalization —
        // the same bare-HTTPS-origin invariant bundle.rs enforces.
        for hostile in [
            "https://app.example/path",
            "https://app.example?query=1",
            "https://app.example/#fragment",
            "https://user:pass@app.example",
            "https://app.example:443",
            "not a url",
            "",
        ] {
            assert!(
                !origins_equivalent(hostile, "https://app.example"),
                "{hostile:?} must not be equivalent to a bare origin"
            );
            assert!(
                !origins_equivalent("https://app.example", hostile),
                "bare origin must not be equivalent to {hostile:?}"
            );
            // Two identical malformed values must not pass via the string
            // equality fast path either.
            assert!(
                !origins_equivalent(hostile, hostile),
                "{hostile:?} must not be equivalent to itself"
            );
        }
        // The normalization this PR exists for still works: mixed-case
        // host and nothing else.
        assert!(origins_equivalent(
            "https://APP.example",
            "https://app.example"
        ));
        assert!(origins_equivalent(
            "https://app.example",
            "https://APP.example"
        ));
    }

    #[test]
    fn expected_origin_with_path_fails_target_origin_binding() {
        // End-to-end: an expected origin carrying a path must fail the
        // binding check, not silently match the bare bundle origin.
        let mut with_path = context([7; 32]);
        with_path.expected_target_origin = "https://app.example/attacker".into();
        let result = verify(&bundle(&[7; 32]), b"", with_path);
        assert!(result.checks.iter().any(|check| {
            check.id == "binding.target_origin" && check.reason_code == "TARGET_ORIGIN_MISMATCH"
        }));
    }

    // ---- cap#459 piece 3: the v2 path ----

    fn live_fixture() -> Vec<u8> {
        let encoded: Vec<u8> = include_str!("../tests/fixtures/prove-it-live.bundle.b64")
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &encoded)
            .expect("fixture decodes")
    }

    fn fixture_policy() -> Vec<u8> {
        include_str!("../tests/fixtures/prove-it-live.policy.json")
            .as_bytes()
            .to_vec()
    }

    /// The v2 twin of the live fixture: the same material, a nonce tree
    /// of `leaves` transcript hashes with the fixture's leaf at
    /// `fixture_index`, and a report whose report_data is the fixture's
    /// REAL v1 bytes (the quote cannot be re-signed in a test).
    #[allow(clippy::type_complexity)]
    fn v2_fixture_twin(
        leaves: usize,
        fixture_index: usize,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]) {
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let leaf_spki = tls_leaf_spki_sha256(fixture.tls_leaf_der).unwrap();
        let transcript =
            tee_tls_transcript_hash(fixture.target_origin, &fixture.challenge_nonce, &leaf_spki)
                .unwrap();
        let fixture_leaf = nonce_merkle_leaf_hash(&transcript);
        // Extra leaves: arbitrary distinct transcript-shaped hashes.
        let other_leaves: Vec<[u8; 32]> = (1..leaves)
            .map(|i| {
                let t = Sha256::new().chain_update(i.to_le_bytes()).finalize();
                nonce_merkle_leaf_hash(t.as_ref())
            })
            .collect();

        // Reference RFC 6962 tree over the leaves, the FIXTURE'S leaf at
        // fixture_index (devin review, PR #479: an earlier version left
        // the fixture at slot 0, so a multi-leaf test walked a
        // self-pairing instead of the real tree), and the audit path
        // for that index.
        let mut tree = vec![[0u8; 32]; leaves];
        let mut others = other_leaves.iter().copied();
        for (slot, leaf_slot) in tree.iter_mut().enumerate() {
            *leaf_slot = if slot == fixture_index {
                fixture_leaf
            } else {
                others.next().expect("leaf count matches the tree size")
            };
        }
        fn mth(tree: &[[u8; 32]], start: usize, end: usize) -> [u8; 32] {
            if end - start == 1 {
                return tree[start];
            }
            let mut k = 1;
            while k * 2 < end - start {
                k *= 2;
            }
            let left = mth(tree, start, start + k);
            let right = mth(tree, start + k, end);
            Sha256::new()
                .chain_update([1])
                .chain_update(left)
                .chain_update(right)
                .finalize()
                .into()
        }
        fn path_for(
            tree: &[[u8; 32]],
            start: usize,
            end: usize,
            index: usize,
            path: &mut Vec<[u8; 32]>,
        ) {
            if end - start == 1 {
                return;
            }
            let mut k = 1;
            while k * 2 < end - start {
                k *= 2;
            }
            if index < start + k {
                path_for(tree, start, start + k, index, path);
                path.push(mth(tree, start + k, end));
            } else {
                path_for(tree, start + k, end, index, path);
                path.push(mth(tree, start, start + k));
            }
        }
        let root = mth(&tree, 0, leaves);
        let mut path = Vec::new();
        path_for(&tree, 0, leaves, fixture_index, &mut path);

        let static_material = ce_v1_bytes(&[
            ("cc_init_data_toml", fixture.cc_init_data_toml),
            ("workload_artifacts_json", fixture.workload_artifacts_json),
            ("trustee_policy_json", fixture.trustee_policy_json),
            ("sigstore_material", fixture.sigstore_material),
            ("provenance_oci_material", fixture.provenance_oci_material),
        ]);
        let tls_leaf_der = fixture.tls_leaf_der.to_vec();
        let amd_endorsements = fixture.amd_endorsements.to_vec();
        let v2_bytes = ce_v1_bytes(&[
            ("purpose", b"enclava-proof-bundle"),
            ("schema_version", b"2"),
            ("target_origin", fixture.target_origin.as_bytes()),
            ("challenge_nonce", &fixture.challenge_nonce),
            (
                "created_at_unix_seconds",
                fixture.created_at_unix_seconds.to_string().as_bytes(),
            ),
            ("snp_report", fixture.snp_report),
            ("nonce_tree_size", leaves.to_string().as_bytes()),
            ("nonce_leaf_index", fixture_index.to_string().as_bytes()),
            ("nonce_inclusion_path", path.concat().as_slice()),
            ("proxy_receipt_public_key", fixture.proxy_receipt_public_key),
            ("tls_leaf_sha256", Sha256::digest(&tls_leaf_der).as_slice()),
            (
                "amd_endorsements_sha256",
                Sha256::digest(&amd_endorsements).as_slice(),
            ),
            (
                "static_material_sha256",
                Sha256::digest(&static_material).as_slice(),
            ),
        ]);
        (
            v2_bytes,
            tls_leaf_der,
            amd_endorsements,
            static_material,
            root,
        )
    }

    #[test]
    fn verify_v2_runs_every_v1_check_on_the_reassembled_fields() {
        // Control: the live fixture passes v1 end to end.
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let control = verify(
            &fixture_bytes,
            &fixture_policy(),
            VerificationContext {
                challenge_nonce: fixture.challenge_nonce,
                expected_target_origin: fixture.target_origin.to_owned(),
                now_unix_seconds: fixture.created_at_unix_seconds,
                observed_channel_spki_sha256: None,
            },
        );
        assert_eq!(control.verdict, Verdict::Pass);

        // The v2 twin, one-leaf tree: same material, the fixture's
        // report (whose report_data is the REAL v1 binding — a quote
        // cannot be re-signed in a test, so the v2 report-data check
        // fails and everything else must pass unchanged).
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, _root) =
            v2_fixture_twin(1, 0);
        let result = verify_v2(
            &v2_bytes,
            ProofMaterial {
                tls_leaf_der: &tls_leaf_der,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            VerificationContext {
                challenge_nonce: fixture.challenge_nonce,
                expected_target_origin: fixture.target_origin.to_owned(),
                now_unix_seconds: fixture.created_at_unix_seconds,
                observed_channel_spki_sha256: None,
            },
        );

        // bundle_sha256 commits to the v2 RESPONSE bytes.
        assert_eq!(result.bundle_sha256, hex::encode(Sha256::digest(&v2_bytes)));

        let outcome = |id: &str| {
            result
                .checks
                .iter()
                .find(|check| check.id == id)
                .map(|check| (check.outcome, check.reason_code.as_str()))
        };
        // The v2-specific checks.
        assert_eq!(
            outcome("bundle.structure"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("material.tls_leaf_sha256"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("material.amd_endorsements_sha256"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("material.static_material_sha256"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("material.static_material_structure"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("binding.nonce_inclusion"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("binding.report_data"),
            Some((CheckOutcome::Fail, "REPORT_DATA_MISMATCH"))
        );
        // Every other v1 check keeps its v1 control outcome, byte for
        // byte, on the reassembled fields.
        for control_check in &control.checks {
            if control_check.id == "binding.report_data" {
                continue;
            }
            let twin = outcome(&control_check.id)
                .unwrap_or_else(|| panic!("v2 run lost check {}", control_check.id));
            assert_eq!(
                (twin.0, twin.1),
                (control_check.outcome, control_check.reason_code.as_str()),
                "check {} changed outcome between v1 and the v2 twin",
                control_check.id
            );
        }
        assert_eq!(result.verdict, Verdict::Fail);
    }

    #[test]
    fn verify_v2_walks_a_two_leaf_tree_at_index_one() {
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, _root) =
            v2_fixture_twin(2, 1);
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let result = verify_v2(
            &v2_bytes,
            ProofMaterial {
                tls_leaf_der: &tls_leaf_der,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            VerificationContext {
                challenge_nonce: fixture.challenge_nonce,
                expected_target_origin: fixture.target_origin.to_owned(),
                now_unix_seconds: fixture.created_at_unix_seconds,
                observed_channel_spki_sha256: None,
            },
        );
        let inclusion = result
            .checks
            .iter()
            .find(|check| check.id == "binding.nonce_inclusion")
            .expect("inclusion check present");
        // The fixture's leaf at index 1 of 2 walks to the reference
        // root; only the (unsignable) report_data fails.
        assert_eq!(inclusion.outcome, CheckOutcome::Pass);
        let fails: Vec<&str> = result
            .checks
            .iter()
            .filter(|check| check.outcome == CheckOutcome::Fail)
            .map(|check| check.id.as_str())
            .collect();
        assert_eq!(fails, ["binding.report_data"]);
    }

    #[test]
    fn verify_v2_binds_the_reference_root_into_report_data() {
        // devin review (PR #479): the two-leaf test asserted only the
        // walk's shape. This test proves the DERIVED root equals the
        // reference root: the report's report_data region is set to the
        // v2 construction over the reference root, so binding.report_data
        // passes ONLY if the walk landed on exactly that root. The
        // negative arm (a wrong declared leaf index) must fail it.
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let receipt_pubkey_sha256: [u8; 32] = {
            use sha2::Digest as _;
            sha2::Sha256::digest(fixture.proxy_receipt_public_key).into()
        };
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, root) =
            v2_fixture_twin(2, 1);
        let expected = expected_report_data_v2(2, &root, &receipt_pubkey_sha256);
        let report = crate::snp::report_with_report_data_for_tests(&expected);

        // Patch the response's snp_report with the synthetic report
        // carrying the v2 report_data (its VCEK signature is invalid —
        // the signature check fails; this test pins binding.report_data).
        let decoded = enclava_common::canonical::ce_v1_decode(&v2_bytes).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records[5].1 = &report;
        let patched = ce_v1_bytes(&records);

        let context = VerificationContext {
            challenge_nonce: fixture.challenge_nonce,
            expected_target_origin: fixture.target_origin.to_owned(),
            now_unix_seconds: fixture.created_at_unix_seconds,
            observed_channel_spki_sha256: None,
        };
        let result = verify_v2(
            &patched,
            ProofMaterial {
                tls_leaf_der: &tls_leaf_der,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            context.clone(),
        );
        let outcome = |id: &str| {
            result
                .checks
                .iter()
                .find(|check| check.id == id)
                .map(|check| (check.outcome, check.reason_code.as_str()))
        };
        assert_eq!(
            outcome("binding.nonce_inclusion"),
            Some((CheckOutcome::Pass, "OK"))
        );
        assert_eq!(
            outcome("binding.report_data"),
            Some((CheckOutcome::Pass, "OK"))
        );

        // Negative arm: declare the WRONG leaf index (0) against the
        // same report — the walk derives a different root (the leaf
        // hashed with the wrong side), so the v2 report_data must fail.
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records[5].1 = &report;
        records[7].1 = b"0";
        let wrong_index = ce_v1_bytes(&records);
        let result = verify_v2(
            &wrong_index,
            ProofMaterial {
                tls_leaf_der: &tls_leaf_der,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            context,
        );
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "binding.report_data")
                .map(|check| (check.outcome, check.reason_code.as_str())),
            Some((CheckOutcome::Fail, "REPORT_DATA_MISMATCH"))
        );
    }

    #[test]
    fn verify_v2_rejects_tampered_material_before_any_v1_check() {
        let (v2_bytes, mut tls_leaf_der, amd_endorsements, static_material, _root) =
            v2_fixture_twin(1, 0);
        tls_leaf_der[0] ^= 0xff;
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let result = verify_v2(
            &v2_bytes,
            ProofMaterial {
                tls_leaf_der: &tls_leaf_der,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            VerificationContext {
                challenge_nonce: fixture.challenge_nonce,
                expected_target_origin: fixture.target_origin.to_owned(),
                now_unix_seconds: fixture.created_at_unix_seconds,
                observed_channel_spki_sha256: None,
            },
        );
        let digest = result
            .checks
            .iter()
            .find(|check| check.id == "material.tls_leaf_sha256")
            .expect("digest check present");
        assert_eq!(
            (digest.outcome, digest.reason_code.as_str()),
            (CheckOutcome::Fail, "MATERIAL_DIGEST_MISMATCH")
        );
        // A material failure skips the evidence checks exactly as a v1
        // parse failure does: no AMD, artifact, or supply-chain check
        // runs on unverified bytes.
        for id in [
            "amd.report_structure",
            "amd.certificate_chain",
            "binding.nonce_inclusion",
            "artifacts.signatures",
        ] {
            assert!(
                result.checks.iter().all(|check| check.id != id),
                "evidence check {id} ran on tampered material"
            );
        }
        assert_eq!(result.verdict, Verdict::Fail);
    }

    #[test]
    fn verify_v2_rejects_oversized_material_with_the_v1_limits() {
        // devin review (PR #479): a hostile proxy can publish a huge
        // blob WITH its matching digest. The core bounds every blob at
        // the v1 field limit before any parsing, for every consumer.
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, _root) =
            v2_fixture_twin(1, 0);
        let mut oversized = tls_leaf_der.clone();
        oversized.resize(MAX_TLS_LEAF_DER_BLOB_BYTES + 1, 0);
        let digest: [u8; 32] = {
            use sha2::Digest as _;
            sha2::Sha256::digest(&oversized).into()
        };
        // Re-point the response's digest at the oversized blob so ONLY
        // the size rule rejects it.
        let decoded = enclava_common::canonical::ce_v1_decode(&v2_bytes).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records[10].1 = &digest;
        let v2_bytes = ce_v1_bytes(&records);
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let result = verify_v2(
            &v2_bytes,
            ProofMaterial {
                tls_leaf_der: &oversized,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            VerificationContext {
                challenge_nonce: fixture.challenge_nonce,
                expected_target_origin: fixture.target_origin.to_owned(),
                now_unix_seconds: fixture.created_at_unix_seconds,
                observed_channel_spki_sha256: None,
            },
        );
        let size_check = result
            .checks
            .iter()
            .find(|check| check.id == "material.tls_leaf_sha256")
            .expect("material check present");
        assert_eq!(
            (
                size_check.outcome,
                size_check.reason_code.as_str(),
                size_check.observed.as_deref(),
                size_check.expected.as_deref()
            ),
            (
                CheckOutcome::Fail,
                "MATERIAL_TOO_LARGE",
                Some("16385"),
                Some("16384")
            )
        );
        // The evidence checks do not run on unbounded bytes.
        assert!(
            result
                .checks
                .iter()
                .all(|check| check.id != "amd.report_structure")
        );
    }

    #[test]
    fn verify_v2_rejects_a_shape_invalid_inclusion_path() {
        // Index 1 of a 3-leaf tree needs a 2-hash path; a 1-hash path
        // is shape-invalid and must fail the inclusion check.
        let (mut v2_bytes, tls_leaf_der, amd_endorsements, static_material, _root) =
            v2_fixture_twin(3, 1);
        // Rebuild with a 1-hash path: decode, replace, re-encode.
        let decoded = enclava_common::canonical::ce_v1_decode(&v2_bytes).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records[8].1 = &[0x11; 32][..];
        v2_bytes = ce_v1_bytes(&records);
        let fixture_bytes = live_fixture();
        let fixture = parse_proof_bundle(&fixture_bytes).unwrap();
        let result = verify_v2(
            &v2_bytes,
            ProofMaterial {
                tls_leaf_der: &tls_leaf_der,
                amd_endorsements: &amd_endorsements,
                static_material: &static_material,
            },
            &fixture_policy(),
            VerificationContext {
                challenge_nonce: fixture.challenge_nonce,
                expected_target_origin: fixture.target_origin.to_owned(),
                now_unix_seconds: fixture.created_at_unix_seconds,
                observed_channel_spki_sha256: None,
            },
        );
        let inclusion = result
            .checks
            .iter()
            .find(|check| check.id == "binding.nonce_inclusion")
            .expect("inclusion check present");
        assert_eq!(
            (inclusion.outcome, inclusion.reason_code.as_str()),
            (CheckOutcome::Fail, "NONCE_INCLUSION_INVALID")
        );
        let report_data = result
            .checks
            .iter()
            .find(|check| check.id == "binding.report_data")
            .expect("report data check present");
        assert_eq!(
            (report_data.outcome, report_data.reason_code.as_str()),
            (CheckOutcome::Fail, "REPORT_DATA_MISMATCH")
        );
    }

    #[test]
    fn parse_bundle_dispatches_on_the_record_count() {
        assert!(matches!(
            parse_bundle(&live_fixture()),
            Ok(ParsedBundle::V1(_))
        ));
        let (v2_bytes, _, _, _, _) = v2_fixture_twin(1, 0);
        assert!(matches!(parse_bundle(&v2_bytes), Ok(ParsedBundle::V2(_))));
        // A v1-shaped 13-record bundle parses as neither.
        let short = ce_v1_bytes(&[
            ("purpose", b"enclava-proof-bundle"),
            ("schema_version", b"1"),
            ("target_origin", b"https://app.example"),
            ("challenge_nonce", &[7; 32]),
            ("created_at_unix_seconds", b"1770000000"),
            ("snp_report", b"report"),
            ("tls_leaf_der", b"certificate"),
            ("proxy_receipt_public_key", b"public-key"),
            ("amd_endorsements", b"endorsements"),
            ("cc_init_data_toml", b"cc-init"),
            ("workload_artifacts_json", b"artifacts"),
            ("trustee_policy_json", b"trustee-policy"),
            ("sigstore_material", b"sigstore"),
        ]);
        assert!(parse_bundle(&short).is_err());
    }

    #[test]
    fn malformed_fixture_has_stable_cross_runtime_hash() {
        let result = verify(
            &[],
            &[],
            VerificationContext {
                challenge_nonce: [0; 32],
                expected_target_origin: "https://fixture.example".into(),
                now_unix_seconds: 1_700_000_000,
                observed_channel_spki_sha256: None,
            },
        );
        assert_eq!(
            hex::encode(canonical_result_sha256(&result)),
            "540e8973f6c70712f986c9bba3ece9e05b92f4765551020618ae08584b1d88f3"
        );
    }

    #[test]
    fn artifact_failures_identify_the_failed_check() {
        let relationship = artifact_failure_checks(&ArtifactError::RelationshipMismatch);
        assert_eq!(relationship[0].outcome, CheckOutcome::Skipped);
        assert_eq!(relationship[1].outcome, CheckOutcome::Fail);
        assert_eq!(relationship[1].reason_code, "ARTIFACT_RELATIONSHIP_INVALID");

        let signature = artifact_failure_checks(&ArtifactError::InvalidPolicySignature);
        assert_eq!(signature[0].outcome, CheckOutcome::Fail);
        assert_eq!(
            signature[0].reason_code,
            "POLICY_ARTIFACT_SIGNATURE_INVALID"
        );
        assert_eq!(signature[1].outcome, CheckOutcome::Skipped);
    }

    #[test]
    fn revocation_failures_emit_distinct_stable_reason_codes() {
        // The appraisal boundary must report each revocation failure with
        // its own reason string (#126 pins VCEK_REVOKED alongside
        // ASK_REVOKED); a dropped match arm would fall through to
        // AMD_REVOCATION_INVALID and change operator-visible output.
        assert_eq!(
            revocation_reason_code(Some(&AmdVerificationError::RevocationDataExpired)),
            "REVOCATION_DATA_EXPIRED"
        );
        assert_eq!(
            revocation_reason_code(Some(&AmdVerificationError::RevocationDataStale)),
            "REVOCATION_DATA_STALE"
        );
        assert_eq!(
            revocation_reason_code(Some(&AmdVerificationError::RevocationTimeMissing)),
            "REVOCATION_TIME_MISSING"
        );
        assert_eq!(
            revocation_reason_code(Some(&AmdVerificationError::AskRevoked)),
            "ASK_REVOKED"
        );
        assert_eq!(
            revocation_reason_code(Some(&AmdVerificationError::VcekRevoked)),
            "VCEK_REVOKED"
        );
        assert_eq!(
            revocation_reason_code(Some(&AmdVerificationError::UntrustedArk)),
            "AMD_REVOCATION_INVALID"
        );
        assert_eq!(revocation_reason_code(None), "AMD_REVOCATION_INVALID");
    }

    // ---- cap#459: outcomes kept between verifications ----

    fn encode_v2(bundle: &ProofBundleV2<'_>) -> Vec<u8> {
        ce_v1_bytes(&[
            ("purpose", b"enclava-proof-bundle"),
            ("schema_version", b"2"),
            ("target_origin", bundle.target_origin.as_bytes()),
            ("challenge_nonce", &bundle.challenge_nonce),
            (
                "created_at_unix_seconds",
                bundle.created_at_unix_seconds.to_string().as_bytes(),
            ),
            ("snp_report", bundle.snp_report),
            (
                "nonce_tree_size",
                bundle.nonce_tree_size.to_string().as_bytes(),
            ),
            (
                "nonce_leaf_index",
                bundle.nonce_leaf_index.to_string().as_bytes(),
            ),
            (
                "nonce_inclusion_path",
                bundle.nonce_inclusion_path.concat().as_slice(),
            ),
            ("proxy_receipt_public_key", bundle.proxy_receipt_public_key),
            ("tls_leaf_sha256", &bundle.tls_leaf_sha256),
            ("amd_endorsements_sha256", &bundle.amd_endorsements_sha256),
            ("static_material_sha256", &bundle.static_material_sha256),
        ])
    }

    #[test]
    fn cached_verification_returns_the_uncached_result() {
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, _root) =
            v2_fixture_twin(2, 1);
        let material = ProofMaterial {
            tls_leaf_der: &tls_leaf_der,
            amd_endorsements: &amd_endorsements,
            static_material: &static_material,
        };
        let policy = fixture_policy();
        let v2 = parse_proof_bundle_v2(&v2_bytes).unwrap();
        let context = VerificationContext {
            challenge_nonce: v2.challenge_nonce,
            expected_target_origin: v2.target_origin.to_owned(),
            now_unix_seconds: v2.created_at_unix_seconds,
            observed_channel_spki_sha256: None,
        };
        let outcome = |result: &AppraisalResult, id: &str| {
            result
                .checks
                .iter()
                .find(|check| check.id == id)
                .map(|check| check.outcome)
        };

        // A miss, then a hit: both are the stateless result.
        let cache = VerificationCache::default();
        let uncached = verify_v2(&v2_bytes, material, &policy, context.clone());
        for _ in 0..2 {
            assert_eq!(
                verify_v2_cached(&v2_bytes, material, &policy, context.clone(), &cache),
                uncached
            );
        }
        for kept in [
            "amd.certificate_chain",
            "amd.report_signature",
            "amd.revocation.freshness",
            "artifacts.signatures",
            "supply_chain.signatures",
        ] {
            assert_eq!(outcome(&uncached, kept), Some(CheckOutcome::Pass), "{kept}");
        }

        // The kept outcomes must not reach a verification they do not
        // belong to: the request and clock checks run on every call, and
        // different content is a different key.
        let wrong_request = VerificationContext {
            challenge_nonce: [9; 32],
            expected_target_origin: "https://other.example".into(),
            observed_channel_spki_sha256: Some([1; 32]),
            ..context.clone()
        };
        let ten_years_later = VerificationContext {
            now_unix_seconds: context.now_unix_seconds + 10 * 365 * 86_400,
            ..context.clone()
        };
        let mut tampered_report = v2.snp_report.to_vec();
        tampered_report[0x2a0] ^= 1;
        let tampered_report_bytes = encode_v2(&ProofBundleV2 {
            snp_report: &tampered_report,
            ..v2.clone()
        });
        let statics = parse_static_material(&static_material).unwrap();
        let mut init_data = statics.cc_init_data_toml.to_vec();
        init_data.push(b'\n');
        let tampered_static = ce_v1_bytes(&[
            ("cc_init_data_toml", &init_data),
            ("workload_artifacts_json", statics.workload_artifacts_json),
            ("trustee_policy_json", statics.trustee_policy_json),
            ("sigstore_material", statics.sigstore_material),
            ("provenance_oci_material", statics.provenance_oci_material),
        ]);
        let tampered_static_bytes = encode_v2(&ProofBundleV2 {
            static_material_sha256: Sha256::digest(&tampered_static).into(),
            ..v2.clone()
        });
        let tampered_material = ProofMaterial {
            static_material: &tampered_static,
            ..material
        };
        let mut other_policy: serde_json::Value = serde_json::from_slice(&policy).unwrap();
        other_policy["amd"]["trusted_ark_sha256"] = serde_json::json!(["00".repeat(32)]);
        let other_policy = serde_json::to_vec(&other_policy).unwrap();

        for (name, bytes, material, policy, context, failing) in [
            (
                "request",
                v2_bytes.as_slice(),
                material,
                policy.as_slice(),
                &wrong_request,
                "binding.challenge_nonce",
            ),
            (
                "clock",
                v2_bytes.as_slice(),
                material,
                policy.as_slice(),
                &ten_years_later,
                "amd.revocation.freshness",
            ),
            (
                "report",
                tampered_report_bytes.as_slice(),
                material,
                policy.as_slice(),
                &context,
                "amd.report_signature",
            ),
            (
                "static material",
                tampered_static_bytes.as_slice(),
                tampered_material,
                policy.as_slice(),
                &context,
                "artifacts.relationships",
            ),
            (
                "policy",
                v2_bytes.as_slice(),
                material,
                other_policy.as_slice(),
                &context,
                "amd.certificate_chain",
            ),
        ] {
            let uncached = verify_v2(bytes, material, policy, context.clone());
            assert_eq!(
                outcome(&uncached, failing),
                Some(CheckOutcome::Fail),
                "{name}"
            );
            assert_eq!(
                verify_v2_cached(bytes, material, policy, context.clone(), &cache),
                uncached,
                "{name}"
            );
        }

        // A hit returns what is stored instead of recomputing it.
        cache::lock(&cache.chains)[0].1.chain_valid = false;
        cache::lock(&cache.reports)[0].1.signature_valid = false;
        cache::lock(&cache.statics)[0].1.checks[0].reason_code = "KEPT".into();
        let kept = verify_v2_cached(&v2_bytes, material, &policy, context, &cache);
        assert_eq!(
            outcome(&kept, "amd.certificate_chain"),
            Some(CheckOutcome::Fail)
        );
        assert_eq!(
            outcome(&kept, "amd.report_signature"),
            Some(CheckOutcome::Fail)
        );
        assert!(kept.checks.iter().any(|check| check.reason_code == "KEPT"));
    }
}
