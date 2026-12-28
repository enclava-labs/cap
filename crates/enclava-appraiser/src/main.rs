use std::{collections::HashMap, env, sync::Arc, time::SystemTime};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose};
use ed25519_dalek::{Signer as _, SigningKey};
use enclava_verifier::{
    AppraisalResponse, AppraisalResult, ProofMaterial, SignedReceipt, VerificationContext,
    appraisal_receipt_bytes, canonical_result_sha256, parse_bundle, verify, verify_v2,
};
use serde::Deserialize;

const REQUEST_MEDIA_TYPE: &str = "application/vnd.enclava.appraisal-request.v1+json";
const RESPONSE_MEDIA_TYPE: &str = "application/vnd.enclava.appraisal-response.v1+json";
const MAX_REQUEST_BYTES: usize = 1_600_000;

#[derive(Clone, Default)]
struct AppState {
    policies: Arc<HashMap<String, Vec<u8>>>,
    signer: Option<Arc<ReceiptSigner>>,
}

struct ReceiptSigner {
    key_id: String,
    key: SigningKey,
    lifetime_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppraisalRequest {
    bundle_base64: String,
    policy_base64: Option<String>,
    policy_id: Option<String>,
    challenge_nonce_base64url: String,
    expected_target_origin: String,
    /// Proof bundle v2 material (cap#459): required when (and only
    /// when) the bundle parses as the 13-field v2 shape. The caller
    /// fetches the three content-addressed blobs from the proxy's
    /// `/.well-known/confidential/proof-material/<sha256-hex>` route
    /// and carries them here; the appraiser stays I/O-free.
    material_base64: Option<MaterialBase64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterialBase64 {
    tls_leaf_der_base64: String,
    amd_endorsements_base64: String,
    static_material_base64: String,
}

impl MaterialBase64 {
    fn decode(&self) -> Result<DecodedMaterial, ApiError> {
        let tls_leaf_der = general_purpose::STANDARD
            .decode(&self.tls_leaf_der_base64)
            .map_err(|_| ApiError::InvalidRequest)?;
        let amd_endorsements = general_purpose::STANDARD
            .decode(&self.amd_endorsements_base64)
            .map_err(|_| ApiError::InvalidRequest)?;
        let static_material = general_purpose::STANDARD
            .decode(&self.static_material_base64)
            .map_err(|_| ApiError::InvalidRequest)?;
        Ok(DecodedMaterial {
            tls_leaf_der,
            amd_endorsements,
            static_material,
        })
    }
}

/// The decoded v2 material blobs (cap#459).
#[derive(Debug)]
struct DecodedMaterial {
    tls_leaf_der: Vec<u8>,
    amd_endorsements: Vec<u8>,
    static_material: Vec<u8>,
}

#[tokio::main]
async fn main() {
    let state = AppState::from_env().expect("invalid appraiser configuration");
    let bind = env::var("ENCLAVA_APPRAISER_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .expect("failed to bind appraiser");
    axum::serve(listener, router(state))
        .await
        .expect("appraiser server failed");
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/v1/appraise", post(appraise))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(state)
}

async fn appraise(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<AppraisalRequest>,
) -> Result<Response, ApiError> {
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|ct| ct.eq_ignore_ascii_case(REQUEST_MEDIA_TYPE))
    {
        return Err(ApiError::UnsupportedMediaType);
    }
    let bundle = general_purpose::STANDARD
        .decode(request.bundle_base64)
        .map_err(|_| ApiError::InvalidRequest)?;
    let nonce: [u8; 32] = general_purpose::URL_SAFE_NO_PAD
        .decode(request.challenge_nonce_base64url)
        .map_err(|_| ApiError::InvalidRequest)?
        .try_into()
        .map_err(|_| ApiError::InvalidRequest)?;
    let policy = match (request.policy_base64, request.policy_id) {
        (Some(bytes), None) => general_purpose::STANDARD
            .decode(bytes)
            .map_err(|_| ApiError::InvalidRequest)?,
        (None, Some(id)) => state
            .policies
            .get(&id)
            .cloned()
            .ok_or(ApiError::UnknownPolicy)?,
        _ => return Err(ApiError::InvalidRequest),
    };
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| ApiError::Clock)?
        .as_secs();
    // v2 dispatch (cap#459): 13 records parse as the v2 shape and REQUIRE
    // the material blobs; 14 records are v1 and REJECT them (a caller
    // sending v2 material with a v1 bundle is malformed, not failed
    // evidence). Every other shape falls through to verify(), which
    // reports it as a failed bundle.structure check exactly as before.
    let material = match parse_bundle(&bundle) {
        Ok(enclava_verifier::ParsedBundle::V2(_)) => Some(
            request
                .material_base64
                .as_ref()
                .ok_or(ApiError::InvalidRequest)?
                .decode()?,
        ),
        Ok(enclava_verifier::ParsedBundle::V1(_)) => {
            if request.material_base64.is_some() {
                return Err(ApiError::InvalidRequest);
            }
            None
        }
        Err(_) => None,
    };
    // Panic isolation (cap#141): a hostile or malformed bundle must fail
    // the request, never abort the appraiser process. verify() is total
    // over its inputs, but a latent panic in a parsing layer would
    // otherwise take the whole service down.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let context = VerificationContext {
            challenge_nonce: nonce,
            expected_target_origin: request.expected_target_origin,
            now_unix_seconds: now,
            observed_channel_spki_sha256: None,
        };
        match material {
            Some(DecodedMaterial {
                tls_leaf_der,
                amd_endorsements,
                static_material,
            }) => verify_v2(
                &bundle,
                ProofMaterial {
                    tls_leaf_der: &tls_leaf_der,
                    amd_endorsements: &amd_endorsements,
                    static_material: &static_material,
                },
                &policy,
                context,
            ),
            None => verify(&bundle, &policy, context),
        }
    }))
    .map_err(|_| ApiError::InvalidRequest)?;
    let result_hash = canonical_result_sha256(&result);
    let receipt = state
        .signer
        .as_ref()
        .map(|signer| signer.sign(&result, result_hash, now));
    let body = serde_json::to_vec(&AppraisalResponse {
        result,
        result_sha256: hex::encode(result_hash),
        receipt,
    })
    .map_err(|_| ApiError::Serialization)?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, RESPONSE_MEDIA_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(body),
    )
        .into_response())
}

impl ReceiptSigner {
    fn sign(&self, result: &AppraisalResult, result_hash: [u8; 32], now: u64) -> SignedReceipt {
        let expires = now.saturating_add(self.lifetime_seconds);
        let receipt = appraisal_receipt_bytes(result, result_hash, now, expires, &self.key_id);
        SignedReceipt {
            key_id: self.key_id.clone(),
            appraised_at: now,
            expires_at: expires,
            public_key_base64: general_purpose::STANDARD
                .encode(self.key.verifying_key().as_bytes()),
            signature_base64: general_purpose::STANDARD.encode(self.key.sign(&receipt).to_bytes()),
        }
    }
}

impl AppState {
    fn from_env() -> Result<Self, String> {
        Self::from_parts(
            env::var("ENCLAVA_APPRAISER_POLICIES_JSON").ok().as_deref(),
            env::var("ENCLAVA_APPRAISER_SIGNING_KEY_BASE64")
                .ok()
                .as_deref(),
            env::var("ENCLAVA_APPRAISER_KEY_ID").ok().as_deref(),
            env::var("ENCLAVA_APPRAISER_RECEIPT_LIFETIME_SECONDS")
                .ok()
                .as_deref(),
        )
    }

    fn from_parts(
        policies_json: Option<&str>,
        signing_key_base64: Option<&str>,
        key_id: Option<&str>,
        lifetime_seconds_raw: Option<&str>,
    ) -> Result<Self, String> {
        let policies = policies_json
            .map(serde_json::from_str::<HashMap<String, String>>)
            .transpose()
            .map_err(|error| error.to_string())?
            .unwrap_or_default()
            .into_iter()
            .map(|(id, encoded)| {
                general_purpose::STANDARD
                    .decode(encoded)
                    .map(|bytes| (id, bytes))
                    .map_err(|error| error.to_string())
            })
            .collect::<Result<_, _>>()?;
        let signer = match signing_key_base64 {
            Some(encoded) => {
                let seed: [u8; 32] = general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|error| error.to_string())?
                    .try_into()
                    .map_err(|_| "signing key must be a 32-byte Ed25519 seed".to_string())?;
                let key_id = key_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "ENCLAVA_APPRAISER_KEY_ID must be non-empty when a signing key is set"
                            .to_string()
                    })?
                    .to_string();
                let lifetime_seconds = lifetime_seconds_raw
                    .map(str::parse::<u64>)
                    .transpose()
                    .map_err(|error| error.to_string())?
                    .unwrap_or(300);
                if lifetime_seconds == 0 {
                    return Err(
                        "ENCLAVA_APPRAISER_RECEIPT_LIFETIME_SECONDS must be >= 1".to_string()
                    );
                }
                Some(Arc::new(ReceiptSigner {
                    key_id,
                    key: SigningKey::from_bytes(&seed),
                    lifetime_seconds,
                }))
            }
            None => None,
        };
        Ok(Self {
            policies: Arc::new(policies),
            signer,
        })
    }
}

enum ApiError {
    UnsupportedMediaType,
    InvalidRequest,
    UnknownPolicy,
    Clock,
    Serialization,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::UnsupportedMediaType => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE")
            }
            Self::InvalidRequest => (StatusCode::BAD_REQUEST, "INVALID_REQUEST"),
            Self::UnknownPolicy => (StatusCode::BAD_REQUEST, "UNKNOWN_POLICY"),
            Self::Clock | Self::Serialization => {
                (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")
            }
        };
        (status, Json(serde_json::json!({ "error": code }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use ed25519_dalek::{Signature, Verifier as _};
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn rejects_implicit_or_ambiguous_policy_selection() {
        let app = router(AppState::default());
        for body in [
            r#"{"bundle_base64":"","challenge_nonce_base64url":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expected_target_origin":"https://example.com"}"#,
            r#"{"bundle_base64":"","policy_base64":"","policy_id":"default","challenge_nonce_base64url":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expected_target_origin":"https://example.com"}"#,
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/appraise")
                        .header(header::CONTENT_TYPE, REQUEST_MEDIA_TYPE)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    // ---- cap#459 piece 3: the v2 request path ----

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

    /// The v2 twin of the live fixture (one-leaf nonce tree), plus the
    /// fixture's own bytes for the v1 pairing test.
    #[allow(clippy::type_complexity)]
    fn v2_fixture_twin_for_test() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        use sha2::Digest as _;
        let encoded: Vec<u8> = include_str!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64"
        )
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
        let fixture_bytes = general_purpose::STANDARD
            .decode(&encoded)
            .expect("fixture decodes");
        let fixture = enclava_verifier::parse_proof_bundle(&fixture_bytes).unwrap();
        let leaf_spki = enclava_verifier::tls_leaf_spki_sha256(fixture.tls_leaf_der).unwrap();
        let transcript = enclava_verifier::tee_tls_transcript_hash(
            fixture.target_origin,
            &fixture.challenge_nonce,
            &leaf_spki,
        )
        .unwrap();
        // A one-leaf tree: the root is the leaf hash; the audit path is
        // empty. The transcript computation itself proves the leaf rule.
        let _leaf = enclava_verifier::nonce_merkle_leaf_hash(&transcript);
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
        (
            v2_bytes,
            tls_leaf_der,
            amd_endorsements,
            static_material,
            fixture_bytes,
        )
    }

    async fn post_appraisal(app: axum::Router, body: String) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt as _;
        let response = app
            .oneshot(
                Request::post("/v1/appraise")
                    .header(header::CONTENT_TYPE, REQUEST_MEDIA_TYPE)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 2_000_000)
            .await
            .unwrap();
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    #[tokio::test]
    async fn v2_bundle_with_material_appraises_the_fixture_twin() {
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, _) =
            v2_fixture_twin_for_test();
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        let app = router(AppState::default());
        let body = format!(
            r#"{{"bundle_base64":"{}","policy_base64":"{}","challenge_nonce_base64url":"{}","expected_target_origin":"https://prove-it-independent-dev.e72a13df.dev.enclava.work","material_base64":{{"tls_leaf_der_base64":"{}","amd_endorsements_base64":"{}","static_material_base64":"{}"}}}}"#,
            general_purpose::STANDARD.encode(&v2_bytes),
            general_purpose::STANDARD.encode(policy),
            "A".repeat(43),
            general_purpose::STANDARD.encode(&tls_leaf_der),
            general_purpose::STANDARD.encode(&amd_endorsements),
            general_purpose::STANDARD.encode(&static_material),
        );
        let (status, value) = post_appraisal(app, body).await;
        assert_eq!(status, StatusCode::OK);
        let checks = value["result"]["checks"].as_array().unwrap();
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
        // The captured quote carries the v1 report_data; the v2 binding
        // is the one expected failure (a v2 quote is DEV acceptance).
        assert_eq!(
            outcome("binding.report_data"),
            Some(("FAIL", "REPORT_DATA_MISMATCH"))
        );
        // The reassembled fields keep their v1 outcomes end to end.
        assert_eq!(outcome("amd.certificate_chain"), Some(("PASS", "OK")));
        assert_eq!(outcome("amd.report_signature"), Some(("PASS", "OK")));
        assert_eq!(value["result"]["verdict"].as_str().unwrap(), "FAIL");
    }

    #[tokio::test]
    async fn material_pairing_is_enforced() {
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, fixture_bytes) =
            v2_fixture_twin_for_test();
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        // A v2 bundle without material: the caller must fetch the blobs.
        let app = router(AppState::default());
        let body = format!(
            r#"{{"bundle_base64":"{}","policy_base64":"{}","challenge_nonce_base64url":"{}","expected_target_origin":"https://prove-it-independent-dev.e72a13df.dev.enclava.work"}}"#,
            general_purpose::STANDARD.encode(&v2_bytes),
            general_purpose::STANDARD.encode(policy),
            "A".repeat(43),
        );
        let (status, value) = post_appraisal(app, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"].as_str().unwrap(), "INVALID_REQUEST");

        // A v1 bundle WITH material: malformed pairing, not failed evidence.
        let app = router(AppState::default());
        let body = format!(
            r#"{{"bundle_base64":"{}","policy_base64":"{}","challenge_nonce_base64url":"{}","expected_target_origin":"https://prove-it-independent-dev.e72a13df.dev.enclava.work","material_base64":{{"tls_leaf_der_base64":"{}","amd_endorsements_base64":"{}","static_material_base64":"{}"}}}}"#,
            general_purpose::STANDARD.encode(&fixture_bytes),
            general_purpose::STANDARD.encode(policy),
            "A".repeat(43),
            general_purpose::STANDARD.encode(&tls_leaf_der),
            general_purpose::STANDARD.encode(&amd_endorsements),
            general_purpose::STANDARD.encode(&static_material),
        );
        let (status, value) = post_appraisal(app, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"].as_str().unwrap(), "INVALID_REQUEST");
    }

    #[tokio::test]
    async fn mutated_v2_requests_never_abort_the_appraiser() {
        // Panic isolation for the v2 path: truncations and flips of the
        // v2 response, and tampered material, must produce an HTTP
        // response — the appraiser process must survive every input.
        let (v2_bytes, tls_leaf_der, amd_endorsements, static_material, _) =
            v2_fixture_twin_for_test();
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        let app = router(AppState::default());
        let request_for = |bundle: &[u8], tls: &[u8], amd: &[u8], statik: &[u8]| {
            format!(
                r#"{{"bundle_base64":"{}","policy_base64":"{}","challenge_nonce_base64url":"{}","expected_target_origin":"https://prove-it-independent-dev.e72a13df.dev.enclava.work","material_base64":{{"tls_leaf_der_base64":"{}","amd_endorsements_base64":"{}","static_material_base64":"{}"}}}}"#,
                general_purpose::STANDARD.encode(bundle),
                general_purpose::STANDARD.encode(policy),
                "A".repeat(43),
                general_purpose::STANDARD.encode(tls),
                general_purpose::STANDARD.encode(amd),
                general_purpose::STANDARD.encode(statik),
            )
        };
        let mut mutations: Vec<Vec<u8>> = Vec::new();
        for len in (0..v2_bytes.len()).step_by(v2_bytes.len() / 32 + 1) {
            mutations.push(v2_bytes[..len].to_vec());
        }
        for offset in (0..v2_bytes.len()).step_by(v2_bytes.len() / 32 + 1) {
            let mut flipped = v2_bytes.clone();
            flipped[offset] ^= 0xff;
            mutations.push(flipped);
        }
        for mutation in mutations {
            let (status, _) = post_appraisal(
                app.clone(),
                request_for(
                    &mutation,
                    &tls_leaf_der,
                    &amd_endorsements,
                    &static_material,
                ),
            )
            .await;
            // A response at all — 4xx or 2xx — is the requirement; a
            // panic would have aborted this task before the await.
            assert!(status.is_client_error() || status.is_success());
        }
        // Tampered material against the intact response: the digest
        // checks reject it, and the service keeps answering.
        let mut tampered_static = static_material.clone();
        tampered_static[0] ^= 0xff;
        let (status, value) = post_appraisal(
            app,
            request_for(
                &v2_bytes,
                &tls_leaf_der,
                &amd_endorsements,
                &tampered_static,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let checks = value["result"]["checks"].as_array().unwrap();
        let digest = checks
            .iter()
            .find(|check| check["id"] == "material.static_material_sha256")
            .unwrap();
        assert_eq!(
            digest["reason_code"].as_str().unwrap(),
            "MATERIAL_DIGEST_MISMATCH"
        );
    }

    #[tokio::test]
    async fn mutated_bundles_never_abort_the_appraiser() {
        // Panic isolation (cap#141): truncate and flip bytes across the
        // live fixture bundle and push every mutation through the real
        // handler. Every request must produce an HTTP response — a panic
        // inside verification would abort this task and fail the test
        // before the catch_unwind was added.
        let encoded: Vec<u8> = include_str!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64"
        )
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
        let bundle = general_purpose::STANDARD
            .decode(&encoded)
            .expect("fixture decodes");
        let policy = include_bytes!(
            "../../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json"
        );
        let nonce = "A".repeat(43);
        let app = router(AppState::default());
        let request_for = |bundle: Vec<u8>| {
            format!(
                r#"{{"bundle_base64":"{}","policy_base64":"{}","challenge_nonce_base64url":"{nonce}","expected_target_origin":"https://prove-it-independent-dev.e72a13df.dev.enclava.work"}}"#,
                general_purpose::STANDARD.encode(&bundle),
                general_purpose::STANDARD.encode(policy),
            )
        };
        let mut mutations: Vec<Vec<u8>> = Vec::new();
        // Truncations at a stride, including the empty bundle.
        for len in (0..bundle.len()).step_by(bundle.len() / 64 + 1) {
            mutations.push(bundle[..len].to_vec());
        }
        // Single-byte flips at a stride.
        for offset in (0..bundle.len()).step_by(bundle.len() / 64 + 1) {
            let mut flipped = bundle.clone();
            flipped[offset] ^= 0xff;
            mutations.push(flipped);
        }
        for mutation in mutations {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/appraise")
                        .header(header::CONTENT_TYPE, REQUEST_MEDIA_TYPE)
                        .body(Body::from(request_for(mutation)))
                        .unwrap(),
                )
                .await
                .expect("handler must answer every mutated bundle");
            assert!(
                response.status() == StatusCode::OK || response.status() == StatusCode::BAD_REQUEST,
                "unexpected status {}",
                response.status()
            );
        }
    }

    #[test]
    fn receipt_signature_covers_result_context_and_expiry() {
        let signer = ReceiptSigner {
            key_id: "test-2026".into(),
            key: SigningKey::from_bytes(&[7; 32]),
            lifetime_seconds: 300,
        };
        let result = AppraisalResult {
            verdict: enclava_verifier::Verdict::Fail,
            bundle_sha256: "11".repeat(32),
            policy_sha256: "22".repeat(32),
            target_origin: "https://example.com".into(),
            challenge_nonce: "33".repeat(32),
            verified_at: 100,
            verifier_version: "0.1.0".into(),
            checks: vec![],
            warnings: vec![],
        };
        let hash = canonical_result_sha256(&result);
        let receipt = signer.sign(&result, hash, 100);
        let signature = Signature::from_slice(
            &general_purpose::STANDARD
                .decode(receipt.signature_base64)
                .unwrap(),
        )
        .unwrap();
        signer
            .key
            .verifying_key()
            .verify(
                &appraisal_receipt_bytes(&result, hash, 100, 400, "test-2026"),
                &signature,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn healthz_returns_no_content() {
        let app = router(AppState::default());
        let response = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn content_type_matching_trims_whitespace_and_ignores_case() {
        let app = router(AppState::default());
        let body = format!(
            r#"{{"bundle_base64":"","policy_base64":"e30=","challenge_nonce_base64url":"{}","expected_target_origin":"https://example.com"}}"#,
            "A".repeat(43),
        );
        for ct in [
            "Application/Vnd.Enclava.Appraisal-Request.V1+Json",
            "application/vnd.enclava.appraisal-request.v1+json; charset=utf-8",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/appraise")
                        .header(header::CONTENT_TYPE, ct)
                        .body(Body::from(body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "rejected header: {ct}");
        }
    }

    #[test]
    fn from_parts_rejects_empty_key_id_and_zero_lifetime() {
        let seed_b64 = general_purpose::STANDARD.encode([7u8; 32]);
        assert!(AppState::from_parts(None, Some(&seed_b64), Some("  "), None).is_err());
        assert!(AppState::from_parts(None, Some(&seed_b64), Some("k1"), Some("0")).is_err());
        assert!(AppState::from_parts(None, Some(&seed_b64), Some("k1"), Some("60")).is_ok());
    }
}
