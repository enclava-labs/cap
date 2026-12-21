use std::path::PathBuf;

use clap::Args;
use enclava_common::descriptor::DeploymentDescriptor;
use enclava_verifier::{
    ProvenanceIdentities, observed_artifact_anchors, parse_amd_endorsements, parse_proof_bundle,
    parse_snp_report, provenance_identities, report_data_matches, tls_leaf_spki_sha256,
    verify_amd_certificate_chain, verify_snp_signature, verify_vcek_report_binding,
    verify_workload_artifacts,
};
use rand::TryRng;
use rand::rngs::SysRng;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::verify::{fetch_bundle, normalize_origin};

/// The checks `enclava verify` can appraise; a skeleton policy requests all of
/// them so the operator edits anchors rather than discovering missing checks.
const ALL_CHECKS: [&str; 25] = [
    "binding.challenge_nonce",
    "binding.target_origin",
    "policy.structure",
    "amd.report_structure",
    "amd.endorsements_structure",
    "binding.tls_leaf_certificate",
    "amd.certificate_chain",
    "amd.report_signature",
    "amd.vcek_binding",
    "amd.revocation.freshness",
    "amd.measurement",
    "amd.tcb",
    "amd.guest_policy",
    "binding.report_data",
    "policy.target_origin",
    "artifacts.signatures",
    "artifacts.relationships",
    "artifacts.descriptor_measurement",
    "supply_chain.image_policy",
    "platform.runtime_class",
    "platform.sidecars",
    "platform.release",
    "deployment.identity",
    "supply_chain.portable_integrity",
    "supply_chain.signatures",
];

#[derive(Args)]
pub struct DescribeArgs {
    /// HTTPS origin to observe live, or a path to a saved proof bundle
    #[arg(value_name = "HTTPS_ORIGIN_OR_BUNDLE_PATH")]
    target: String,
    /// Save the exact live proof-bundle bytes
    #[arg(long, value_name = "PATH")]
    save_bundle: Option<PathBuf>,
    /// Emit a trust-policy skeleton from the observed values (TOFU: edit
    /// before use, especially the sigstore block; record via a channel the
    /// target cannot influence)
    #[arg(long, value_name = "PATH")]
    policy_skeleton: Option<PathBuf>,
    /// Emit the observation as compact JSON
    #[arg(long)]
    json: bool,
}

pub async fn run(args: DescribeArgs) -> Result<(), Box<dyn std::error::Error>> {
    // URI schemes are case-insensitive; a valid origin like `HTTPS://…` must
    // reach the live path (normalize_origin then validates it fully).
    let live = args
        .target
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    let (bytes, live_ctx) = if live {
        let origin = normalize_origin(&args.target)?;
        let mut nonce = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| format!("os entropy unavailable: {err}"))?;
        // --describe observes the v1 bundle shape, so it advertises v1
        // ONLY (devin review, PR #479): a v2 proxy answers v1
        // byte-identically to a v1-only Accept, keeping describe working
        // across a proxy upgrade. The v2 guard below stays as defense
        // against a proxy that answers v2 anyway.
        let (bytes, media, channel_spki) =
            fetch_bundle(&origin, &nonce, crate::commands::verify::BundleMedia::V1).await?;
        if media == crate::commands::verify::BundleMedia::V2 {
            return Err(
                "the endpoint answered with a v2 proof bundle against a v1-only request; --describe is v1-only — use `enclava verify` for the v2 path"
                    .into(),
            );
        }
        if let Some(path) = &args.save_bundle {
            tokio::fs::write(path, &bytes).await?;
        }
        (bytes, Some((origin, nonce, channel_spki)))
    } else {
        if args.save_bundle.is_some() {
            return Err(
                "--save-bundle requires a live HTTPS origin; the historical input is already on disk"
                    .into(),
            );
        }
        (tokio::fs::read(&args.target).await?, None)
    };

    let observation = observe(&bytes, live_ctx.as_ref())?;
    if args.json {
        println!("{}", serde_json::to_string(&observation)?);
    } else {
        print_human(&observation);
        if live_ctx.is_none() {
            eprintln!("Historical evidence: this saved bundle does not prove current liveness.");
        }
        // After the observed-anchors block, with every existing line where it
        // was (cap#549 piece 3).
        print_observed_provenance(&observation);
    }
    if let Some(path) = &args.policy_skeleton {
        let skeleton = policy_skeleton(&observation)?;
        tokio::fs::write(path, serde_json::to_vec_pretty(&skeleton)?).await?;
        if !args.json {
            eprintln!(
                "Wrote {}: TOFU skeleton — review every anchor and fill the sigstore \
                 block (supply-chain trust is yours, not the target's) before appraising.",
                path.display()
            );
        }
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct Observation {
    schema_version: &'static str,
    observation_not_appraisal: bool,
    historical: bool,
    target_origin: String,
    bundle_sha256: String,
    created_at_unix_seconds: u64,
    workload: WorkloadView,
    platform: PlatformView,
    amd: AmdView,
    evidence_authenticity: AuthenticityView,
    observed_anchors: AnchorsView,
    /// The Sigstore provenance identities the shared selector reads in the
    /// bundle's provenance material (cap#549 piece 3). Recorded, never
    /// endorsed; `None` when no statement is selected or the selector refuses
    /// the material - describe is an observation and does not fail on it.
    observed_provenance: Option<ObservedProvenanceView>,
}

/// From the FIRST selected statement in bundle order (never a later one);
/// `statements` is the number of selected statements, and a value is `None`
/// when that first statement lacks the field.
#[derive(serde::Serialize)]
struct ObservedProvenanceView {
    statements: usize,
    source_repository: Option<String>,
    workflow_ref: Option<String>,
    builder_id: Option<String>,
}

#[derive(serde::Serialize)]
struct WorkloadView {
    image_digest: String,
    /// Signer as *declared by the deployment descriptor* — not the identity
    /// presented in the sigstore material. On signer drift these two differ;
    /// `enclava verify` compares the presented certificate against the policy.
    declared_signer_subject: String,
    declared_signer_issuer: String,
}

#[derive(serde::Serialize)]
struct PlatformView {
    runtime_class: String,
    platform_release_version: String,
    attestation_proxy_digest: String,
    caddy_digest: String,
    organization_id: String,
    application_id: String,
}

#[derive(serde::Serialize)]
struct AmdView {
    product: String,
    measurement: String,
    tcb: TcbView,
    guest_policy: String,
    ark_sha256: String,
}

#[derive(serde::Serialize)]
struct TcbView {
    bootloader: u8,
    tee: u8,
    fmc: u8,
    snp: u8,
    microcode: u8,
}

#[derive(serde::Serialize)]
struct AuthenticityView {
    certificate_chain_internally_consistent: bool,
    report_signature_verifies: bool,
    vcek_report_binding_verifies: bool,
    report_data_self_consistent: bool,
    workload_artifacts_internally_consistent: bool,
    /// Live fetch context vs the bundle's outer fields — absent for a saved
    /// bundle (no channel, no sent nonce, no requested origin to compare).
    live_context_matches_bundle: Option<LiveContextView>,
}

#[derive(serde::Serialize)]
struct LiveContextView {
    target_origin: bool,
    challenge_nonce: bool,
    tls_channel_leaf: bool,
}

/// Trust anchors the target presented about itself. Observable facts, not
/// endorsements: a skeleton records them so a later appraisal can detect
/// change, which is strictly weaker than approving them up front.
#[derive(serde::Serialize)]
struct AnchorsView {
    org_keyring_sha256: String,
    policy_signing_pubkey: String,
}

fn tcb_view(reported_tcb: u64) -> TcbView {
    let bytes = reported_tcb.to_le_bytes();
    TcbView {
        bootloader: bytes[0],
        tee: bytes[1],
        fmc: bytes[2],
        snp: bytes[6],
        microcode: bytes[7],
    }
}

#[derive(Deserialize)]
struct WorkloadArtifactsView {
    descriptor_payload: DeploymentDescriptor,
}

fn observe(
    bytes: &[u8],
    live: Option<&(String, [u8; 32], [u8; 32])>,
) -> Result<Observation, Box<dyn std::error::Error>> {
    let bundle = parse_proof_bundle(bytes)?;
    let report = parse_snp_report(bundle.snp_report)?;
    let endorsements = parse_amd_endorsements(bundle.amd_endorsements)?;
    let artifacts: WorkloadArtifactsView = serde_json::from_slice(bundle.workload_artifacts_json)?;
    let descriptor = &artifacts.descriptor_payload;
    let leaf_spki = tls_leaf_spki_sha256(bundle.tls_leaf_der)?;
    let ark_sha256: [u8; 32] = Sha256::digest(endorsements.ark_der).into();
    let (keyring_sha256, policy_signing_pubkey) =
        observed_artifact_anchors(bundle.workload_artifacts_json)?;

    // Evidence authenticity only: internal consistency of the material the
    // target presented. None of these decide whether the values are *good*.
    let receipt_key: [u8; 32] = bundle
        .proxy_receipt_public_key
        .try_into()
        .map_err(|_| "proxy receipt public key must be 32 bytes")?;
    let chain_ok = verify_amd_certificate_chain(
        endorsements.ark_der,
        endorsements.ask_der,
        endorsements.vcek_der,
        &ark_sha256,
    )
    .is_ok();
    let signature_ok = verify_snp_signature(&report, endorsements.vcek_der).is_ok();
    let vcek_binding_ok = verify_vcek_report_binding(&report, endorsements.vcek_der).is_ok();
    // report_data consistency is judged against the bundle's OWN outer
    // fields, so a tampered origin/nonce cannot be masked by the live
    // context; the live-context comparison is reported separately below.
    let report_data_ok = report_data_matches(
        &report,
        bundle.target_origin,
        &bundle.challenge_nonce,
        &leaf_spki,
        &receipt_key,
    );
    // Artifact half of the same idea: signatures and relationships must hold
    // under the anchors the bundle itself presents (keyring ↔ descriptor ↔
    // policy ↔ cc_init_data ↔ SNP host_data) before the workload facts are
    // worth reading as observations.
    let artifacts_ok = verify_workload_artifacts(
        bundle.workload_artifacts_json,
        bundle.trustee_policy_json,
        bundle.cc_init_data_toml,
        &report.host_data,
        std::slice::from_ref(&keyring_sha256),
        std::slice::from_ref(&policy_signing_pubkey),
    )
    .is_ok();
    let live_context = live.map(|(origin, nonce, channel_spki)| LiveContextView {
        target_origin: origin == bundle.target_origin,
        challenge_nonce: *nonce == bundle.challenge_nonce,
        tls_channel_leaf: *channel_spki == leaf_spki,
    });

    // Observed, not appraised (cap#549 piece 3): the same selector verify
    // reads, with the same expected image digest (the bundle's descriptor).
    // The selector's Malformed / InvalidProvenance make the block absent and
    // change nothing else: an observation never fails on material it reports.
    let observed_provenance =
        observe_provenance(bundle.provenance_oci_material, &descriptor.image_digest);

    Ok(Observation {
        schema_version: "enclava-proof-bundle-v1",
        observation_not_appraisal: true,
        historical: live.is_none(),
        target_origin: bundle.target_origin.to_owned(),
        bundle_sha256: hex::encode(Sha256::digest(bytes)),
        created_at_unix_seconds: bundle.created_at_unix_seconds,
        workload: WorkloadView {
            image_digest: descriptor.image_digest.clone(),
            declared_signer_subject: descriptor.signer_identity.subject.clone(),
            declared_signer_issuer: descriptor.signer_identity.issuer.clone(),
        },
        platform: PlatformView {
            runtime_class: descriptor.expected_runtime_class.clone(),
            platform_release_version: descriptor.platform_release_version.clone(),
            attestation_proxy_digest: descriptor.sidecars.attestation_proxy_digest.clone(),
            caddy_digest: descriptor.sidecars.caddy_digest.clone(),
            organization_id: descriptor.org_id.to_string(),
            application_id: descriptor.app_id.to_string(),
        },
        amd: AmdView {
            product: endorsements.product.to_owned(),
            measurement: hex::encode(report.measurement),
            tcb: tcb_view(report.reported_tcb),
            guest_policy: format!("{:#x}", report.guest_policy),
            ark_sha256: hex::encode(ark_sha256),
        },
        evidence_authenticity: AuthenticityView {
            certificate_chain_internally_consistent: chain_ok,
            report_signature_verifies: signature_ok,
            vcek_report_binding_verifies: vcek_binding_ok,
            report_data_self_consistent: report_data_ok,
            workload_artifacts_internally_consistent: artifacts_ok,
            live_context_matches_bundle: live_context,
        },
        observed_anchors: AnchorsView {
            org_keyring_sha256: keyring_sha256,
            policy_signing_pubkey,
        },
        observed_provenance,
    })
}

fn observe_provenance(
    material: &[u8],
    expected_image_digest: &str,
) -> Option<ObservedProvenanceView> {
    let identities = provenance_identities(material, expected_image_digest).ok()?;
    let statements = identities.len();
    // The FIRST selected statement in bundle order, never a later one. Under
    // the wrapper's contract (cap#549 D1) a statement that lacks any of the
    // three fields reads as None: the block stays, with the count and null
    // values, so a partial statement is reported, never erased.
    let first = identities.into_iter().next()?;
    let (source_repository, workflow_ref, builder_id) = match first {
        Some(ProvenanceIdentities {
            source_repository,
            workflow_ref,
            builder_id,
        }) => (
            Some(source_repository),
            Some(workflow_ref),
            Some(builder_id),
        ),
        None => (None, None, None),
    };
    Some(ObservedProvenanceView {
        statements,
        source_repository,
        workflow_ref,
        builder_id,
    })
}

fn fact(ok: bool) -> &'static str {
    if ok { "consistent" } else { "INCONSISTENT" }
}

fn print_human(observation: &Observation) {
    println!("Enclava proof bundle v1 — observation, not appraisal");
    println!(
        "  origin {} · created {} (unix) · bundle sha256 {}{}",
        observation.target_origin,
        observation.created_at_unix_seconds,
        observation.bundle_sha256,
        if observation.historical {
            " · historical"
        } else {
            " · fetched live"
        }
    );
    println!();
    println!("Workload");
    println!("  image   {}", observation.workload.image_digest);
    println!(
        "  signer  {} (declared by the descriptor)",
        observation.workload.declared_signer_subject
    );
    println!(
        "  issuer  {} (declared by the descriptor)",
        observation.workload.declared_signer_issuer
    );
    println!();
    println!("Platform");
    println!("  runtime {}", observation.platform.runtime_class);
    println!(
        "  release {}",
        observation.platform.platform_release_version
    );
    println!(
        "  proxy   {}",
        observation.platform.attestation_proxy_digest
    );
    println!("  caddy   {}", observation.platform.caddy_digest);
    println!(
        "  ids     org {} · app {}",
        observation.platform.organization_id, observation.platform.application_id
    );
    println!();
    println!("AMD SEV-SNP ({})", observation.amd.product);
    println!("  measurement {}", observation.amd.measurement);
    let tcb = &observation.amd.tcb;
    println!(
        "  tcb         boot {} · tee {} · fmc {} · snp {} · microcode {}",
        tcb.bootloader, tcb.tee, tcb.fmc, tcb.snp, tcb.microcode
    );
    println!("  guest policy {}", observation.amd.guest_policy);
    println!("  ark sha256  {}", observation.amd.ark_sha256);
    println!();
    println!("Evidence authenticity (internal consistency only)");
    let auth = &observation.evidence_authenticity;
    println!(
        "  certificate chain {} (ARK self-signed, ASK←ARK, VCEK←ASK)",
        fact(auth.certificate_chain_internally_consistent)
    );
    println!(
        "  report signature {} against presented VCEK",
        fact(auth.report_signature_verifies)
    );
    println!(
        "  VCEK↔report binding {}",
        fact(auth.vcek_report_binding_verifies)
    );
    println!(
        "  report_data {} with the bundle's own nonce/origin/leaf",
        fact(auth.report_data_self_consistent)
    );
    println!(
        "  workload artifacts {} (keyring↔descriptor↔policy↔cc_init_data↔host_data under presented anchors)",
        fact(auth.workload_artifacts_internally_consistent)
    );
    if let Some(context) = &auth.live_context_matches_bundle {
        println!("  live fetch context vs bundle fields:");
        println!("    origin      {}", fact(context.target_origin));
        println!("    nonce       {}", fact(context.challenge_nonce));
        println!(
            "    TLS channel {} the leaf in the bundle",
            if context.tls_channel_leaf {
                "matches"
            } else {
                "DOES NOT match"
            }
        );
    }
    println!();
    println!("Observed anchors (recorded, not endorsed)");
    println!(
        "  org keyring sha256     {}",
        observation.observed_anchors.org_keyring_sha256
    );
    println!(
        "  policy signing pubkey  {}",
        observation.observed_anchors.policy_signing_pubkey
    );
}

/// Three lines under their own heading after the observed-anchors block.
/// A missing value prints `None` - the one form, JSON and human alike.
fn print_observed_provenance(observation: &Observation) {
    println!();
    println!("Observed provenance (recorded, not endorsed)");
    let absent = "None";
    let shown = |value: &Option<String>| {
        value
            .as_deref()
            .map(terminal_safe)
            .unwrap_or_else(|| absent.to_owned())
    };
    let (source_repository, workflow_ref, builder_id) = match &observation.observed_provenance {
        Some(provenance) => (
            shown(&provenance.source_repository),
            shown(&provenance.workflow_ref),
            shown(&provenance.builder_id),
        ),
        None => (absent.to_owned(), absent.to_owned(), absent.to_owned()),
    };
    println!("  source repository      {}", source_repository);
    println!("  workflow ref           {}", workflow_ref);
    println!("  builder id             {}", builder_id);
}

/// A bundle-derived string for the terminal: control characters (terminal
/// escape sequences among them) print as their escapes, so material that is
/// only reported cannot rewrite what the terminal shows.
fn terminal_safe(value: &str) -> String {
    let mut shown = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            shown.push_str(&format!("\\u{{{:x}}}", character as u32));
        } else {
            shown.push(character);
        }
    }
    shown
}

fn policy_skeleton(
    observation: &Observation,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let observed_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let tcb = &observation.amd.tcb;
    Ok(serde_json::json!({
        "schema_version": "enclava-trust-policy-v1",
        "label": format!(
            "TOFU skeleton observed {} {}",
            observed_at, observation.target_origin
        ),
        "required_checks": ALL_CHECKS,
        "amd": {
            "trusted_ark_sha256": [observation.amd.ark_sha256],
            "allowed_measurements": [observation.amd.measurement],
            "minimum_tcb": {
                "bootloader": tcb.bootloader,
                "tee": tcb.tee,
                "fmc": tcb.fmc,
                "snp": tcb.snp,
                "microcode": tcb.microcode,
            },
            "guest_policy_mask": u64::from_str_radix("ffffffffffffffff", 16).unwrap(),
            "guest_policy_value": u64::from_str_radix(
                observation.amd.guest_policy.trim_start_matches("0x"),
                16
            )?,
            "revocation_max_age_seconds": 3_888_000,
        },
        "target": {
            "origins": [observation.target_origin],
            "image_digests": [observation.workload.image_digest],
            "runtime_classes": [observation.platform.runtime_class],
            "attestation_proxy_digests": [observation.platform.attestation_proxy_digest],
            "caddy_digests": [observation.platform.caddy_digest],
            "platform_release_versions": [observation.platform.platform_release_version],
            "organization_ids": [observation.platform.organization_id],
            "application_ids": [observation.platform.application_id],
        },
        "trusted_org_keyring_sha256": [observation.observed_anchors.org_keyring_sha256],
        "trusted_policy_signing_pubkeys": [observation.observed_anchors.policy_signing_pubkey],
        "sigstore": {
            "fulcio_roots_der_base64": ["REPLACE_WITH_TRUSTED_FULCIO_ROOTS"],
            "fulcio_intermediates_der_base64": ["REPLACE_WITH_TRUSTED_FULCIO_INTERMEDIATES"],
            "trusted_fulcio_root_sha256": ["REPLACE_WITH_TRUSTED_FULCIO_ROOT_SHA256"],
            "rekor_spki_der_base64": ["REPLACE_WITH_TRUSTED_REKOR_SPKI"],
            "certificate_identity": "REPLACE_WITH_EXPECTED_SIGNER_IDENTITY",
            "oidc_issuer": "REPLACE_WITH_EXPECTED_OIDC_ISSUER",
            "source_repository": "REPLACE_WITH_SOURCE_REPOSITORY",
            "workflow_ref": "REPLACE_WITH_WORKFLOW_REF",
            "provenance_builder_id": "REPLACE_WITH_PROVENANCE_BUILDER_ID",
        },
        "transport": {
            "require_tls_channel_spki": false,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_bytes() -> Vec<u8> {
        use base64::Engine as _;
        let encoded: String =
            include_str!("../../../enclava-verifier/tests/fixtures/prove-it-live.bundle.b64")
                .bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .map(|byte| byte as char)
                .collect();
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap()
    }

    #[test]
    fn observes_fixture_bundle_without_appraisal() {
        let observation = observe(&fixture_bytes(), None).unwrap();
        assert!(observation.historical);
        assert!(observation.observation_not_appraisal);
        assert!(observation.target_origin.starts_with("https://"));
        assert!(observation.workload.image_digest.contains("sha256:"));
        assert_eq!(observation.amd.measurement.len(), 96);
        assert!(
            observation
                .evidence_authenticity
                .report_data_self_consistent
        );
        assert!(
            observation
                .evidence_authenticity
                .workload_artifacts_internally_consistent
        );
        assert!(observation.observed_anchors.org_keyring_sha256.len() == 64);
    }

    #[test]
    fn tampered_outer_nonce_breaks_report_data_consistency() {
        // A bundle whose outer challenge_nonce is altered in transit must not
        // pass report_data self-consistency merely because the SNP report
        // still matches the originally-sent nonce (the live-masking trap).
        use enclava_common::canonical::{ce_v1_bytes, ce_v1_decode};
        let original = fixture_bytes();
        let decoded = ce_v1_decode(&original).unwrap();
        let tampered = [9u8; 32];
        let mut records: Vec<(&str, &[u8])> = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect();
        records[3] = ("challenge_nonce", &tampered);
        let observation = observe(&ce_v1_bytes(&records), None).unwrap();
        assert!(
            !observation
                .evidence_authenticity
                .report_data_self_consistent
        );
    }

    #[test]
    fn tampered_descriptor_breaks_artifact_consistency() {
        // A parseable but tampered descriptor must not present its workload
        // facts as consistent: the artifact signature/binding chain fails
        // under the anchors the bundle itself presents.
        use enclava_common::canonical::{ce_v1_bytes, ce_v1_decode};
        let original = fixture_bytes();
        let decoded = ce_v1_decode(&original).unwrap();
        let mut workload: serde_json::Value = serde_json::from_slice(decoded[10].value).unwrap();
        workload["descriptor_payload"]["image_digest"] = "sha256:deadbeef".into();
        let mutated = serde_json::to_vec(&workload).unwrap();
        let mut records: Vec<(&str, &[u8])> = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect();
        records[10] = ("workload_artifacts_json", &mutated);
        let observation = observe(&ce_v1_bytes(&records), None).unwrap();
        assert_eq!(
            observation.workload.image_digest, "sha256:deadbeef",
            "the tampered value is still displayed (it is an observation), but flagged"
        );
        assert!(
            !observation
                .evidence_authenticity
                .workload_artifacts_internally_consistent
        );
    }

    #[test]
    fn skeleton_round_trips_through_policy_parser() {
        let observation = observe(&fixture_bytes(), None).unwrap();
        let skeleton = policy_skeleton(&observation).unwrap();
        let bytes = serde_json::to_vec(&skeleton).unwrap();
        let parsed = enclava_verifier::TrustPolicy::parse(&bytes)
            .expect("skeleton must satisfy the trust-policy structure");
        assert_eq!(parsed.required_checks.len(), 25);
        assert_eq!(parsed.amd.allowed_measurements.len(), 1);
    }

    /// Main's `describe --json` on the fixture bundle, byte for byte: computed
    /// at cap main 3ac78e3f6bce622095cd0bfdd730d0c6ec0cd73b (before this key
    /// existed) with the binary built from that commit.
    const MAIN_OBSERVATION_JSON: &str =
        include_str!("../../tests/fixtures/describe-observation-main-3ac78e3f.json");

    #[test]
    fn observed_provenance_carries_the_fixture_values() {
        let observation = observe(&fixture_bytes(), None).unwrap();
        let provenance = observation
            .observed_provenance
            .as_ref()
            .expect("the fixture's provenance material holds one selected statement");
        assert_eq!(provenance.statements, 1);
        assert_eq!(
            provenance.source_repository.as_deref(),
            Some("aljazceru/prove-it")
        );
        assert_eq!(
            provenance.workflow_ref.as_deref(),
            Some(
                "aljazceru/prove-it/.github/workflows/image.yml@refs/heads/feat/independent-verification"
            )
        );
        assert_eq!(
            provenance.builder_id.as_deref(),
            Some("https://github.com/aljazceru/prove-it/actions/runs/30857701854/attempts/1")
        );
    }

    /// Main's `Observation`, key for key in main's order, read off the head's
    /// observation: serializing it must give main's bytes exactly.
    #[derive(serde::Serialize)]
    struct MainObservation<'a> {
        schema_version: &'a str,
        observation_not_appraisal: bool,
        historical: bool,
        target_origin: &'a str,
        bundle_sha256: &'a str,
        created_at_unix_seconds: u64,
        workload: &'a WorkloadView,
        platform: &'a PlatformView,
        amd: &'a AmdView,
        evidence_authenticity: &'a AuthenticityView,
        observed_anchors: &'a AnchorsView,
    }

    #[test]
    fn observation_without_observed_provenance_is_main_byte_for_byte() {
        let observation = observe(&fixture_bytes(), None).unwrap();
        let head = serde_json::to_string(&observation).unwrap();
        let main_view = MainObservation {
            schema_version: observation.schema_version,
            observation_not_appraisal: observation.observation_not_appraisal,
            historical: observation.historical,
            target_origin: &observation.target_origin,
            bundle_sha256: &observation.bundle_sha256,
            created_at_unix_seconds: observation.created_at_unix_seconds,
            workload: &observation.workload,
            platform: &observation.platform,
            amd: &observation.amd,
            evidence_authenticity: &observation.evidence_authenticity,
            observed_anchors: &observation.observed_anchors,
        };
        let without = serde_json::to_string(&main_view).unwrap();
        assert_eq!(
            without,
            MAIN_OBSERVATION_JSON.trim(),
            "every pre-existing key, its order and its value is main's"
        );
        let block = serde_json::to_string(&observation.observed_provenance).unwrap();
        let spliced = format!(
            "{},\"observed_provenance\":{}}}",
            &without[..without.len() - 1],
            block
        );
        assert_eq!(
            head, spliced,
            "at the head the new key is the LAST one and nothing else moved"
        );
    }

    /// Two selected statements, the FIRST lacking its workflow ref: the block
    /// stays with the count and null values (the wrapper's contract reads a
    /// partial statement as None), and never the later statement's values.
    #[test]
    fn a_partial_first_statement_is_reported_not_replaced_by_a_later_one() {
        use enclava_common::canonical::{ce_v1_bytes, ce_v1_decode};
        use sha2::{Digest, Sha256};
        let digest = |bytes: &[u8]| format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let original = fixture_bytes();
        let decoded = ce_v1_decode(&original).unwrap();
        let material = ce_v1_decode(decoded[13].value).unwrap();
        let mut index: serde_json::Value = serde_json::from_slice(material[2].value).unwrap();
        let complete_manifest = material[3].value;
        let mut partial: serde_json::Value = serde_json::from_slice(material[4].value).unwrap();
        partial
            .pointer_mut("/predicate/buildDefinition/internalParameters")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("github_workflow_ref");
        let partial_blob = serde_json::to_vec(&partial).unwrap();
        let mut partial_manifest: serde_json::Value =
            serde_json::from_slice(complete_manifest).unwrap();
        partial_manifest["layers"][0]["digest"] = digest(&partial_blob).into();
        partial_manifest["layers"][0]["size"] = partial_blob.len().into();
        let partial_manifest = serde_json::to_vec(&partial_manifest).unwrap();
        // the index binds the second attestation manifest too
        let descriptor = index["manifests"][1].clone();
        index["manifests"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "mediaType": descriptor["mediaType"],
                "digest": digest(&partial_manifest),
                "size": partial_manifest.len(),
                "annotations": descriptor["annotations"],
            }));
        let index = serde_json::to_vec(&index).unwrap();
        // the partial statement first in bundle order
        let new_material = ce_v1_bytes(&[
            (material[0].label, material[0].value),
            (material[1].label, material[1].value),
            ("image_manifest", &index),
            ("provenance_manifest", &partial_manifest),
            ("provenance_blob", &partial_blob),
            ("provenance_manifest", complete_manifest),
            ("provenance_blob", material[4].value),
        ]);
        // the descriptor names the new index digest (the artifacts consistency
        // flag is not what this test reads)
        let mut workload: serde_json::Value = serde_json::from_slice(decoded[10].value).unwrap();
        workload["descriptor_payload"]["image_digest"] = digest(&index).into();
        let workload = serde_json::to_vec(&workload).unwrap();
        let mut records: Vec<(&str, &[u8])> = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect();
        records[10] = ("workload_artifacts_json", &workload);
        records[13] = ("provenance_oci_material", &new_material);
        let observation = observe(&ce_v1_bytes(&records), None).unwrap();
        let provenance = observation
            .observed_provenance
            .as_ref()
            .expect("the block stays for a partial first statement");
        assert_eq!(provenance.statements, 2);
        assert_eq!(provenance.source_repository, None);
        assert_eq!(provenance.workflow_ref, None);
        assert_eq!(provenance.builder_id, None);
    }

    #[test]
    fn terminal_safe_escapes_control_characters_only() {
        assert_eq!(
            terminal_safe("a\u{1b}]0;rewritten\u{7f}b\n"),
            "a\\u{1b}]0;rewritten\\u{7f}b\\u{a}"
        );
        assert_eq!(terminal_safe("aljazceru/prove-it"), "aljazceru/prove-it");
    }
}
