use enclava_common::canonical::{ce_v1_decode, ce_v1_hash};
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};

use crate::SnpReport;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("evidence has invalid CE-v1 encoding")]
    InvalidEncoding,
    #[error("evidence field is missing or out of order")]
    UnexpectedField,
    #[error("evidence purpose or version is unsupported")]
    UnsupportedVersion,
    #[error("TLS leaf certificate is invalid")]
    InvalidTlsCertificate,
}

#[derive(Debug)]
pub struct AmdEndorsements<'a> {
    pub product: &'a str,
    pub ark_der: &'a [u8],
    pub ask_der: &'a [u8],
    pub vcek_der: &'a [u8],
    pub crl_der: &'a [u8],
}

pub fn parse_amd_endorsements(bytes: &[u8]) -> Result<AmdEndorsements<'_>, EvidenceError> {
    const FIELDS: [&str; 7] = [
        "purpose",
        "schema_version",
        "product",
        "ark_der",
        "ask_der",
        "vcek_der",
        "crl_der",
    ];
    let records = ce_v1_decode(bytes).map_err(|_| EvidenceError::InvalidEncoding)?;
    if records.len() != FIELDS.len()
        || records
            .iter()
            .zip(FIELDS)
            .any(|(record, expected)| record.label != expected)
    {
        return Err(EvidenceError::UnexpectedField);
    }
    if records[0].value != b"enclava-amd-endorsements" || records[1].value != b"1" {
        return Err(EvidenceError::UnsupportedVersion);
    }
    let product = std::str::from_utf8(records[2].value)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or(EvidenceError::InvalidEncoding)?;
    Ok(AmdEndorsements {
        product,
        ark_der: records[3].value,
        ask_der: records[4].value,
        vcek_der: records[5].value,
        crl_der: records[6].value,
    })
}

pub fn tls_leaf_spki_sha256(certificate_der: &[u8]) -> Result<[u8; 32], EvidenceError> {
    let certificate =
        Certificate::from_der(certificate_der).map_err(|_| EvidenceError::InvalidTlsCertificate)?;
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| EvidenceError::InvalidTlsCertificate)?;
    Ok(Sha256::digest(spki).into())
}

/// The v1 TLS transcript hash, verbatim (cap#459 piece 2): the CE-v1
/// record set `[purpose = "enclava-tee-tls-v1", domain, nonce,
/// leaf_spki_sha256]`. The proxy computes the identical bytes over the
/// live channel (`tee_tls_transcript_hash`, attestation-proxy
/// handlers.rs), so the v2 nonce tree's leaves — these `t` values — are
/// byte-identical on both sides, and the v1 binding keeps its bytes.
pub fn tee_tls_transcript_hash(
    target_origin: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
) -> Result<[u8; 32], EvidenceError> {
    let url = url::Url::parse(target_origin).map_err(|_| EvidenceError::InvalidEncoding)?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(EvidenceError::InvalidEncoding);
    }
    canonical_domain(&url)
        .map(|domain| tee_tls_transcript_hash_after_domain_check(&domain, nonce, leaf_spki_sha256))
}

/// The RFC 6962 MTH leaf rule for a v2 nonce-tree leaf: the leaf data is
/// the v1 transcript hash `t`, so the leaf hash is
/// `SHA-256(0x00 || t)` (issue #459). The proxy builds the batch tree
/// with the same rule.
pub fn nonce_merkle_leaf_hash(transcript_hash: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0])
        .chain_update(transcript_hash)
        .finalize()
        .into()
}

/// The v2 report-data expectation (cap#459 piece 2): a NEW CE-v1 purpose
/// coexisting with v1. `report_data` in the SNP report is
/// `hex(SHA-256(CE-v1[purpose = "enclava-tee-report-data-v2",
/// nonce_tree_size = decimal n, nonce_root = root,
/// receipt_pubkey_sha256]))`. The tree size is bound so a proof cannot be
/// reinterpreted against a different tree shape; the root commits to the
/// client's transcript hash through the inclusion proof (the caller
/// derives it with `crate::rfc6962_inclusion_root` over
/// `nonce_merkle_leaf_hash(&transcript_hash)`).
pub fn expected_report_data_v2(
    target_origin: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
    receipt_pubkey_sha256: &[u8; 32],
    nonce_tree_size: u64,
    nonce_root: &[u8; 32],
) -> Result<[u8; 64], EvidenceError> {
    let url = url::Url::parse(target_origin).map_err(|_| EvidenceError::InvalidEncoding)?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(EvidenceError::InvalidEncoding);
    }
    canonical_domain(&url)?;
    let tree_size = nonce_tree_size.to_string();
    let binding_hash = ce_v1_hash(&[
        ("purpose", b"enclava-tee-report-data-v2"),
        ("nonce_tree_size", tree_size.as_bytes()),
        ("nonce_root", nonce_root),
        ("receipt_pubkey_sha256", receipt_pubkey_sha256),
    ]);
    let encoded = hex::encode(binding_hash);
    Ok(encoded
        .as_bytes()
        .try_into()
        .expect("SHA-256 hex is 64 bytes"))
}

pub fn report_data_matches_v2(
    report: &SnpReport<'_>,
    target_origin: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
    receipt_pubkey_sha256: &[u8; 32],
    nonce_tree_size: u64,
    nonce_root: &[u8; 32],
) -> bool {
    expected_report_data_v2(
        target_origin,
        nonce,
        leaf_spki_sha256,
        receipt_pubkey_sha256,
        nonce_tree_size,
        nonce_root,
    )
    .is_ok_and(|expected| report.report_data == expected)
}

fn canonical_domain(url: &url::Url) -> Result<String, EvidenceError> {
    // Hostnames are case-insensitive (RFC 3986 §6.2.2.1). The prover
    // canonicalizes the TEE host to lowercase before hashing the domain
    // into report_data (enclava-cli tee_client/tls.rs), so the verifier
    // must apply the same normalization or a mixed-case origin makes the
    // report_data binding fail — and would let a future prover drift from
    // the verifier on canonicalization (cap#141).
    let host = url
        .host_str()
        .ok_or(EvidenceError::InvalidEncoding)?
        .to_ascii_lowercase();
    Ok(match url.port() {
        Some(port) if port != 443 => format!("{host}:{port}"),
        _ => host,
    })
}

fn tee_tls_transcript_hash_after_domain_check(
    domain: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
) -> [u8; 32] {
    ce_v1_hash(&[
        ("purpose", b"enclava-tee-tls-v1"),
        ("domain", domain.as_bytes()),
        ("nonce", nonce),
        ("leaf_spki_sha256", leaf_spki_sha256),
    ])
}

pub fn expected_report_data(
    target_origin: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
    receipt_public_key: &[u8],
) -> Result<[u8; 64], EvidenceError> {
    let receipt_pubkey_sha256: [u8; 32] = Sha256::digest(receipt_public_key).into();
    expected_report_data_with_pubkey_sha256(
        target_origin,
        nonce,
        leaf_spki_sha256,
        &receipt_pubkey_sha256,
    )
}

/// Same report-data contract as [`expected_report_data`], for verifiers that
/// authenticate the TEE receipt key as its SHA-256 digest (the attestation
/// response carries `receipt_pubkey_sha256`, not the raw key).
pub fn expected_report_data_with_pubkey_sha256(
    target_origin: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
    receipt_pubkey_sha256: &[u8; 32],
) -> Result<[u8; 64], EvidenceError> {
    let url = url::Url::parse(target_origin).map_err(|_| EvidenceError::InvalidEncoding)?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(EvidenceError::InvalidEncoding);
    }
    let domain = canonical_domain(&url)?;
    let transcript_hash =
        tee_tls_transcript_hash_after_domain_check(&domain, nonce, leaf_spki_sha256);
    let binding_hash = ce_v1_hash(&[
        ("purpose", b"enclava-tee-report-data-v1"),
        ("transcript_hash", &transcript_hash),
        ("receipt_pubkey_sha256", receipt_pubkey_sha256),
    ]);
    let encoded = hex::encode(binding_hash);
    Ok(encoded
        .as_bytes()
        .try_into()
        .expect("SHA-256 hex is 64 bytes"))
}

pub fn report_data_matches(
    report: &SnpReport<'_>,
    target_origin: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
    receipt_public_key: &[u8],
) -> bool {
    expected_report_data(target_origin, nonce, leaf_spki_sha256, receipt_public_key)
        .is_ok_and(|expected| report.report_data == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_transcript_hash_is_byte_identical_after_the_factor_out() {
        // cap#459 piece 2 guard: the factored tee_tls_transcript_hash
        // must produce the exact bytes the v1 binding hashed inline
        // before the refactor. The v1 fixtures prove the binding end to
        // end; this pins the shared helper against drift.
        let nonce = [9u8; 32];
        let spki = [0xAB; 32];
        // The domain rule, recomputed here independently of the helper
        // under test: lowercase host, port only when it is not 443.
        let domain = |origin: &str| {
            let url = url::Url::parse(origin).unwrap();
            let host = url.host_str().unwrap().to_ascii_lowercase();
            match url.port() {
                Some(port) if port != 443 => format!("{host}:{port}"),
                _ => host,
            }
        };
        for origin in ["https://app.example", "https://APP.example:8443"] {
            let expected = ce_v1_hash(&[
                ("purpose", b"enclava-tee-tls-v1"),
                ("domain", domain(origin).as_bytes()),
                ("nonce", &nonce),
                ("leaf_spki_sha256", &spki),
            ]);
            assert_eq!(
                tee_tls_transcript_hash(origin, &nonce, &spki).unwrap(),
                expected,
                "origin {origin}"
            );
        }
    }

    #[test]
    fn nonce_merkle_leaf_hash_is_the_rfc6962_mth_leaf_rule() {
        let t = [0x5Au8; 32];
        let expected: [u8; 32] = Sha256::new()
            .chain_update([0])
            .chain_update(t)
            .finalize()
            .into();
        assert_eq!(nonce_merkle_leaf_hash(&t), expected);
    }

    #[test]
    fn expected_report_data_v2_is_the_documented_construction() {
        // Independent recomputation of the issue #459 formula:
        // hex(SHA-256(CE-v1[purpose = "enclava-tee-report-data-v2",
        //                    nonce_tree_size = decimal n, nonce_root,
        //                    receipt_pubkey_sha256]))
        let nonce = [7u8; 32];
        let spki = [0x11; 32];
        let root = [0x22; 32];
        let key = [0x33; 32];
        let expected_binding = ce_v1_hash(&[
            ("purpose", b"enclava-tee-report-data-v2"),
            ("nonce_tree_size", b"16384"),
            ("nonce_root", &root),
            ("receipt_pubkey_sha256", &key),
        ]);
        let expected: [u8; 64] = hex::encode(expected_binding).as_bytes().try_into().unwrap();
        assert_eq!(
            expected_report_data_v2("https://app.example", &nonce, &spki, &key, 16_384, &root)
                .unwrap(),
            expected
        );
        // The tree size is bound as decimal: 4 and 16,384 differ, and a
        // proof cannot be reinterpreted against a different tree shape.
        assert_ne!(
            expected_report_data_v2("https://app.example", &nonce, &spki, &key, 4, &root).unwrap(),
            expected
        );
    }

    #[test]
    fn v1_and_v2_report_data_expectations_never_collide() {
        let nonce = [7u8; 32];
        let spki = [0x11; 32];
        let key = [0x33; 32];
        let root = nonce_merkle_leaf_hash(
            &tee_tls_transcript_hash("https://app.example", &nonce, &spki).unwrap(),
        );
        let v1 =
            expected_report_data_with_pubkey_sha256("https://app.example", &nonce, &spki, &key)
                .unwrap();
        let v2 =
            expected_report_data_v2("https://app.example", &nonce, &spki, &key, 1, &root).unwrap();
        assert_ne!(v1, v2);
        // The purposes differ, so no input pair can make them equal:
        // fixed distinct CE-v1 purpose labels pin the constructions
        // apart even for identical remaining records.
    }

    #[test]
    fn v2_report_data_matches_a_report_carrying_the_v2_bytes() {
        // A structurally valid SNP report whose report_data region is
        // the v2 construction (byte comparison is the reader contract).
        let nonce = [7u8; 32];
        let spki = [0x11; 32];
        let key = [0x33; 32];
        let expected =
            expected_report_data_v2("https://app.example", &nonce, &spki, &key, 1, &[0x44; 32])
                .unwrap();
        let mismatching = crate::snp::report_with_report_data_for_tests(&[0u8; 64]);
        let report = crate::snp::parse_snp_report(&mismatching).unwrap();
        assert_ne!(report.report_data, expected);
        assert!(!report_data_matches_v2(
            &report,
            "https://app.example",
            &nonce,
            &spki,
            &key,
            1,
            &[0x44; 32]
        ));
        let matching = crate::snp::report_with_report_data_for_tests(&expected);
        let report = crate::snp::parse_snp_report(&matching).unwrap();
        assert_eq!(report.report_data, expected);
        assert!(report_data_matches_v2(
            &report,
            "https://app.example",
            &nonce,
            &spki,
            &key,
            1,
            &[0x44; 32]
        ));
    }

    use base64::Engine as _;
    use enclava_common::canonical::ce_v1_bytes;

    #[test]
    fn endorsements_are_fixed_order() {
        let bytes = ce_v1_bytes(&[
            ("purpose", b"enclava-amd-endorsements"),
            ("schema_version", b"1"),
            ("product", b"Genoa"),
            ("ark_der", b"ark"),
            ("ask_der", b"ask"),
            ("vcek_der", b"vcek"),
            ("crl_der", b"crl"),
        ]);
        assert_eq!(parse_amd_endorsements(&bytes).unwrap().product, "Genoa");
        let mut records = ce_v1_decode(&bytes)
            .unwrap()
            .iter()
            .map(|r| (r.label, r.value))
            .collect::<Vec<_>>();
        records.swap(3, 4);
        assert_eq!(
            parse_amd_endorsements(&ce_v1_bytes(&records)).unwrap_err(),
            EvidenceError::UnexpectedField
        );
    }

    #[test]
    fn report_binding_changes_with_every_external_input() {
        let origin = "https://app.example";
        let nonce = [1; 32];
        let spki = [2; 32];
        let key = [3; 32];
        let expected = expected_report_data(origin, &nonce, &spki, &key).unwrap();
        assert_ne!(
            expected,
            expected_report_data("https://other.example", &nonce, &spki, &key).unwrap()
        );
        assert_ne!(
            expected,
            expected_report_data("https://app.example:8443", &nonce, &spki, &key).unwrap()
        );
        assert_ne!(
            expected,
            expected_report_data(origin, &[4; 32], &spki, &key).unwrap()
        );
        assert_ne!(
            expected,
            expected_report_data(origin, &nonce, &[5; 32], &key).unwrap()
        );
        assert_ne!(
            expected,
            expected_report_data(origin, &nonce, &spki, &[6; 32]).unwrap()
        );
    }

    #[test]
    fn host_case_is_normalized_in_the_report_data_domain() {
        // Hostnames are case-insensitive; the prover hashes a lowercased
        // host into report_data, so the verifier must agree (cap#141).
        let nonce = [1; 32];
        let spki = [2; 32];
        let key = [3; 32];
        let lowercase = expected_report_data("https://app.example", &nonce, &spki, &key).unwrap();
        assert_eq!(
            lowercase,
            expected_report_data("https://APP.example", &nonce, &spki, &key).unwrap()
        );
        assert_eq!(
            lowercase,
            expected_report_data("https://App.Example", &nonce, &spki, &key).unwrap()
        );
        // Port case is not affected; distinct ports stay distinct bindings.
        assert_ne!(
            lowercase,
            expected_report_data("https://app.example:8443", &nonce, &spki, &key).unwrap()
        );
        // A report bound against the lowercased origin matches a mixed-case
        // expectation and vice versa.
        let mut report_bytes = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../tests/fixtures/genoa-snp-report.b64").trim())
            .unwrap();
        report_bytes[0x50..0x90].copy_from_slice(&lowercase);
        let report = crate::parse_snp_report(&report_bytes).unwrap();
        assert!(report_data_matches(
            &report,
            "https://APP.example",
            &nonce,
            &spki,
            &key
        ));
    }

    #[test]
    fn receipt_key_rotation_requires_replacement_report_data() {
        let origin = "https://app.example";
        let nonce = [1; 32];
        let spki = [2; 32];
        let old_key = [3; 32];
        let new_key = [4; 32];
        let mut report_bytes = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../tests/fixtures/genoa-snp-report.b64").trim())
            .unwrap();
        report_bytes[0x50..0x90]
            .copy_from_slice(&expected_report_data(origin, &nonce, &spki, &old_key).unwrap());
        let old_report = crate::parse_snp_report(&report_bytes).unwrap();
        assert!(report_data_matches(
            &old_report,
            origin,
            &nonce,
            &spki,
            &old_key
        ));
        assert!(!report_data_matches(
            &old_report,
            origin,
            &nonce,
            &spki,
            &new_key
        ));

        report_bytes[0x50..0x90]
            .copy_from_slice(&expected_report_data(origin, &nonce, &spki, &new_key).unwrap());
        let replacement_report = crate::parse_snp_report(&report_bytes).unwrap();
        assert!(report_data_matches(
            &replacement_report,
            origin,
            &nonce,
            &spki,
            &new_key
        ));
    }
}
