//! Proof bundle v2 (cap#459): the 13-field CE-v1 response the
//! attestation proxy returns for `Accept:
//! application/vnd.enclava.proof-bundle.v2`, and the static-material
//! blob it serves content-addressed. The v1 parser (`bundle`) is
//! untouched: a v1 parser rejects a v2 shape by construction (13
//! records against the v1 parser's expected 14), and this parser
//! rejects a v1 shape symmetrically (14 against 13).

use enclava_common::canonical::ce_v1_decode;

use crate::bundle::{
    BundleError, MAX_PROOF_BUNDLE_BYTES, MAX_STATIC_VERIFICATION_MATERIAL_BYTES,
    STATIC_FIELD_SPECS, parse_challenge_nonce, validate_target_origin,
};

pub const PROOF_BUNDLE_V2_MEDIA_TYPE: &str = "application/vnd.enclava.proof-bundle.v2";
/// The batch cap (issue #459): at most 16,384 transcript-hash leaves.
pub const MAX_NONCE_TREE_SIZE: u64 = 16_384;
/// A 16,384-leaf RFC 6962 tree needs at most a 14-hash inclusion path.
pub const MAX_NONCE_INCLUSION_PATH_LEN: usize = 14;

const PURPOSE: &[u8] = b"enclava-proof-bundle";
const SCHEMA_VERSION: &[u8] = b"2";

/// The v2 response fields, exactly once, in this order (issue #459's
/// table). The three digest fields carry "exactly 32" limits enforced
/// beyond the generic per-field cap.
const V2_FIELDS: [(&str, usize); 13] = [
    ("purpose", 64),
    ("schema_version", 16),
    ("target_origin", 2_048),
    ("challenge_nonce", 32),
    ("created_at_unix_seconds", 20),
    ("snp_report", 4_096),
    ("nonce_tree_size", 5),
    ("nonce_leaf_index", 5),
    ("nonce_inclusion_path", 448),
    ("proxy_receipt_public_key", 4_096),
    ("tls_leaf_sha256", 32),
    ("amd_endorsements_sha256", 32),
    ("static_material_sha256", 32),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofBundleV2<'a> {
    pub target_origin: &'a str,
    pub challenge_nonce: [u8; 32],
    pub created_at_unix_seconds: u64,
    pub snp_report: &'a [u8],
    /// 1 to [`MAX_NONCE_TREE_SIZE`], decimal in the response.
    pub nonce_tree_size: u64,
    /// Strictly below `nonce_tree_size`.
    pub nonce_leaf_index: u64,
    /// At most [`MAX_NONCE_INCLUSION_PATH_LEN`] 32-byte sibling hashes.
    pub nonce_inclusion_path: Vec<[u8; 32]>,
    pub proxy_receipt_public_key: &'a [u8],
    pub tls_leaf_sha256: [u8; 32],
    pub amd_endorsements_sha256: [u8; 32],
    pub static_material_sha256: [u8; 32],
}

/// Canonical unsigned decimal: ASCII digits only (no sign — Rust's
/// `u64::from_str` would otherwise accept a `+` prefix), `0` or no
/// leading zero. Stricter than the v1 creation-time rule (a pre-existing
/// v1 acceptance left untouched: the v1 bundle bytes must not change),
/// so every decimal field in a v2 response has exactly one encoding.
fn parse_decimal(value: &[u8]) -> Result<u64, BundleError> {
    std::str::from_utf8(value)
        .ok()
        .filter(|text| {
            !text.is_empty()
                && text.bytes().all(|byte| byte.is_ascii_digit())
                && (*text == "0" || !text.starts_with('0'))
        })
        .and_then(|text| text.parse().ok())
        .ok_or(BundleError::InvalidEncoding(
            "field is not canonical unsigned decimal".into(),
        ))
}

fn parse_digest(value: &[u8]) -> Result<[u8; 32], BundleError> {
    value
        .try_into()
        .map_err(|_| BundleError::InvalidDigestLength)
}

pub fn parse_proof_bundle_v2(bytes: &[u8]) -> Result<ProofBundleV2<'_>, BundleError> {
    if bytes.len() > MAX_PROOF_BUNDLE_BYTES {
        return Err(BundleError::BundleTooLarge);
    }
    let records =
        ce_v1_decode(bytes).map_err(|error| BundleError::InvalidEncoding(error.to_string()))?;
    if records.len() != V2_FIELDS.len() {
        return Err(BundleError::FieldCount {
            expected: V2_FIELDS.len(),
            actual: records.len(),
        });
    }
    for (index, (record, (expected, limit))) in records.iter().zip(V2_FIELDS).enumerate() {
        if record.label != expected {
            return Err(BundleError::UnexpectedField {
                index,
                expected,
                actual: record.label.to_owned(),
            });
        }
        if record.value.len() > limit {
            return Err(BundleError::FieldTooLarge {
                field: expected,
                limit,
            });
        }
    }
    if records[0].value != PURPOSE || records[1].value != SCHEMA_VERSION {
        return Err(BundleError::UnsupportedVersion);
    }
    let target_origin = validate_target_origin(records[2].value)?;
    let challenge_nonce = parse_challenge_nonce(records[3].value)?;
    // created_at is a v2 decimal field: the strict canonical rule, not
    // the shared v1 creation-time helper (which tolerates a `+` prefix —
    // pre-existing v1 behavior this parser does not inherit). The
    // dedicated InvalidCreationTime variant keeps the v1 error taxonomy
    // for the same field (devin review, PR #479).
    let created_at_unix_seconds =
        parse_decimal(records[4].value).map_err(|_| BundleError::InvalidCreationTime)?;
    let nonce_tree_size = parse_decimal(records[6].value)?;
    if nonce_tree_size == 0 || nonce_tree_size > MAX_NONCE_TREE_SIZE {
        return Err(BundleError::InvalidNonceTreeSize);
    }
    let nonce_leaf_index = parse_decimal(records[7].value)?;
    if nonce_leaf_index >= nonce_tree_size {
        return Err(BundleError::InvalidNonceLeafIndex);
    }
    let path_value = records[8].value;
    if path_value.len() % 32 != 0 || path_value.len() / 32 > MAX_NONCE_INCLUSION_PATH_LEN {
        return Err(BundleError::InvalidNonceInclusionPath);
    }
    let nonce_inclusion_path: Vec<[u8; 32]> = path_value.as_chunks::<32>().0.to_vec();
    let tls_leaf_sha256 = parse_digest(records[10].value)?;
    let amd_endorsements_sha256 = parse_digest(records[11].value)?;
    let static_material_sha256 = parse_digest(records[12].value)?;

    Ok(ProofBundleV2 {
        target_origin,
        challenge_nonce,
        created_at_unix_seconds,
        snp_report: records[5].value,
        nonce_tree_size,
        nonce_leaf_index,
        nonce_inclusion_path,
        proxy_receipt_public_key: records[9].value,
        tls_leaf_sha256,
        amd_endorsements_sha256,
        static_material_sha256,
    })
}

/// The decoded static-material blob: the five static verification fields
/// as ONE content-addressed blob — the v1 values, in v1 bundle order,
/// CE-v1 encoded. Serving them as one blob keeps the material route at
/// three GETs and lets the verifier reassemble a v1-shaped field set for
/// the unchanged v1 checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticMaterial<'a> {
    pub cc_init_data_toml: &'a [u8],
    pub workload_artifacts_json: &'a [u8],
    pub trustee_policy_json: &'a [u8],
    pub sigstore_material: &'a [u8],
    pub provenance_oci_material: &'a [u8],
}

pub fn parse_static_material(blob: &[u8]) -> Result<StaticMaterial<'_>, BundleError> {
    if blob.len() > MAX_STATIC_VERIFICATION_MATERIAL_BYTES {
        return Err(BundleError::StaticMaterialTooLarge);
    }
    let records =
        ce_v1_decode(blob).map_err(|error| BundleError::InvalidEncoding(error.to_string()))?;
    if records.len() != STATIC_FIELD_SPECS.len() {
        return Err(BundleError::FieldCount {
            expected: STATIC_FIELD_SPECS.len(),
            actual: records.len(),
        });
    }
    for (index, (record, (expected, limit))) in records.iter().zip(STATIC_FIELD_SPECS).enumerate() {
        if record.label != expected {
            return Err(BundleError::UnexpectedField {
                index,
                expected,
                actual: record.label.to_owned(),
            });
        }
        if record.value.len() > limit {
            return Err(BundleError::FieldTooLarge {
                field: expected,
                limit,
            });
        }
    }
    Ok(StaticMaterial {
        cc_init_data_toml: records[0].value,
        workload_artifacts_json: records[1].value,
        trustee_policy_json: records[2].value,
        sigstore_material: records[3].value,
        provenance_oci_material: records[4].value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclava_common::canonical::ce_v1_bytes;

    fn valid_v2_bundle() -> Vec<u8> {
        ce_v1_bytes(&[
            ("purpose", PURPOSE),
            ("schema_version", SCHEMA_VERSION),
            ("target_origin", b"https://app.example"),
            ("challenge_nonce", &[7; 32]),
            ("created_at_unix_seconds", b"1770000000"),
            ("snp_report", b"report"),
            ("nonce_tree_size", b"16384"),
            ("nonce_leaf_index", b"16383"),
            ("nonce_inclusion_path", &[0x11; 448]),
            ("proxy_receipt_public_key", b"public-key"),
            ("tls_leaf_sha256", &[0x22; 32]),
            ("amd_endorsements_sha256", &[0x33; 32]),
            ("static_material_sha256", &[0x44; 32]),
        ])
    }

    fn valid_static_blob() -> Vec<u8> {
        ce_v1_bytes(&[
            ("cc_init_data_toml", b"cc-init"),
            ("workload_artifacts_json", b"artifacts"),
            ("trustee_policy_json", b"trustee-policy"),
            ("sigstore_material", b"sigstore"),
            ("provenance_oci_material", b"provenance"),
        ])
    }

    #[test]
    fn parses_fixed_order_v2_bundle() {
        let bytes = valid_v2_bundle();
        let bundle = parse_proof_bundle_v2(&bytes).unwrap();
        assert_eq!(bundle.target_origin, "https://app.example");
        assert_eq!(bundle.challenge_nonce, [7; 32]);
        assert_eq!(bundle.created_at_unix_seconds, 1_770_000_000);
        assert_eq!(bundle.nonce_tree_size, 16_384);
        assert_eq!(bundle.nonce_leaf_index, 16_383);
        assert_eq!(bundle.nonce_inclusion_path.len(), 14);
        assert_eq!(bundle.nonce_inclusion_path[0], [0x11; 32]);
        assert_eq!(bundle.tls_leaf_sha256, [0x22; 32]);
        assert_eq!(bundle.amd_endorsements_sha256, [0x33; 32]);
        assert_eq!(bundle.static_material_sha256, [0x44; 32]);
    }

    #[test]
    fn a_v1_bundle_is_rejected_by_field_count() {
        // The v1 shape is 14 records; the v2 parser expects 13. The two
        // parsers reject each other by construction, so no byte sequence
        // is ever interpreted as both versions.
        let v1 = crate::bundle::tests::valid_bundle_for_cross_checks();
        assert!(matches!(
            parse_proof_bundle_v2(&v1),
            Err(BundleError::FieldCount {
                expected: 13,
                actual: 14
            })
        ));
    }

    #[test]
    fn rejects_reordered_fields() {
        let bytes = valid_v2_bundle();
        let decoded = ce_v1_decode(&bytes).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records.swap(6, 7);
        assert!(matches!(
            parse_proof_bundle_v2(&ce_v1_bytes(&records)),
            Err(BundleError::UnexpectedField { index: 6, .. })
        ));
    }

    #[test]
    fn rejects_the_v1_purpose_version_pair() {
        let bytes = valid_v2_bundle();
        let decoded = ce_v1_decode(&bytes).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records[1].1 = b"1";
        assert!(matches!(
            parse_proof_bundle_v2(&ce_v1_bytes(&records)),
            Err(BundleError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_non_canonical_and_out_of_range_tree_fields() {
        let rebuild = |tree_size: &[u8], leaf_index: &[u8]| {
            let bytes = valid_v2_bundle();
            let decoded = ce_v1_decode(&bytes).unwrap();
            let mut records = decoded
                .iter()
                .map(|record| (record.label, record.value))
                .collect::<Vec<_>>();
            records[6].1 = tree_size;
            records[7].1 = leaf_index;
            parse_proof_bundle_v2(&ce_v1_bytes(&records)).unwrap_err()
        };
        assert!(matches!(
            rebuild(b"0", b"0"),
            BundleError::InvalidNonceTreeSize
        ));
        assert!(matches!(
            rebuild(b"16385", b"0"),
            BundleError::InvalidNonceTreeSize
        ));
        assert!(matches!(
            rebuild(b"004", b"0"),
            BundleError::InvalidEncoding(_)
        ));
        assert!(matches!(
            rebuild(b"4", b"4"),
            BundleError::InvalidNonceLeafIndex
        ));
        assert!(matches!(
            rebuild(b"4", b"5"),
            BundleError::InvalidNonceLeafIndex
        ));
        // A `+` prefix is accepted by Rust's u64 parser but is NOT a
        // canonical decimal (devin review, PR #479): rejected in every
        // v2 decimal field.
        assert!(matches!(
            rebuild(b"+4", b"0"),
            BundleError::InvalidEncoding(_)
        ));
        assert!(matches!(
            rebuild(b"4", b"+0"),
            BundleError::InvalidEncoding(_)
        ));
    }

    #[test]
    fn rejects_a_plus_prefixed_creation_time() {
        let bytes = valid_v2_bundle();
        let decoded = ce_v1_decode(&bytes).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        records[4].1 = b"+1770000000";
        assert!(matches!(
            parse_proof_bundle_v2(&ce_v1_bytes(&records)),
            Err(BundleError::InvalidCreationTime)
        ));
    }

    #[test]
    fn rejects_a_malformed_inclusion_path() {
        let rebuild = |path: &[u8]| {
            let bytes = valid_v2_bundle();
            let decoded = ce_v1_decode(&bytes).unwrap();
            let mut records = decoded
                .iter()
                .map(|record| (record.label, record.value))
                .collect::<Vec<_>>();
            records[8].1 = path;
            parse_proof_bundle_v2(&ce_v1_bytes(&records)).unwrap_err()
        };
        // A partial hash tail is not a sibling set.
        assert!(matches!(
            rebuild(&[0x11; 447]),
            BundleError::InvalidNonceInclusionPath
        ));
        // 15 sibling hashes (480 bytes) exceed the 448-byte field cap
        // first — one above the RFC 6962 bound for the largest legal
        // tree (16,384 leaves need 14), so the shape can never reach
        // the walk.
        assert!(matches!(
            rebuild(&[0x11; 15 * 32]),
            BundleError::FieldTooLarge {
                field: "nonce_inclusion_path",
                limit: 448
            }
        ));
    }

    #[test]
    fn rejects_short_digests() {
        for index in [10usize, 11, 12] {
            let bytes = valid_v2_bundle();
            let decoded = ce_v1_decode(&bytes).unwrap();
            let mut records = decoded
                .iter()
                .map(|record| (record.label, record.value))
                .collect::<Vec<_>>();
            records[index].1 = &[0x22; 31];
            assert!(matches!(
                parse_proof_bundle_v2(&ce_v1_bytes(&records)),
                Err(BundleError::InvalidDigestLength)
            ));
        }
    }

    #[test]
    fn parses_the_static_material_blob() {
        let blob = valid_static_blob();
        let material = parse_static_material(&blob).unwrap();
        assert_eq!(material.cc_init_data_toml, b"cc-init");
        assert_eq!(material.provenance_oci_material, b"provenance");
    }

    #[test]
    fn static_material_rejects_wrong_shape() {
        // A 4-record blob and a reordered blob are both rejected: the
        // blob is the v1 static tail, byte-for-byte, or nothing.
        let blob = valid_static_blob();
        let decoded = ce_v1_decode(&blob).unwrap();
        let records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        assert!(matches!(
            parse_static_material(&ce_v1_bytes(&records[..4])),
            Err(BundleError::FieldCount {
                expected: 5,
                actual: 4
            })
        ));
        let mut reordered = records.clone();
        reordered.swap(0, 1);
        assert!(matches!(
            parse_static_material(&ce_v1_bytes(&reordered)),
            Err(BundleError::UnexpectedField { index: 0, .. })
        ));
    }

    #[test]
    fn static_material_rejects_oversized_values() {
        let blob = valid_static_blob();
        let decoded = ce_v1_decode(&blob).unwrap();
        let mut records = decoded
            .iter()
            .map(|record| (record.label, record.value))
            .collect::<Vec<_>>();
        let oversized = vec![b'x'; 311_297];
        records[4].1 = &oversized;
        assert!(matches!(
            parse_static_material(&ce_v1_bytes(&records)),
            Err(BundleError::FieldTooLarge {
                field: "provenance_oci_material",
                limit: 311_296
            })
        ));
    }
}
