//! Loads the launch identities a tenant TEE may attest to, and binds SNP-attested channels (`enclava-snp`) to them.
//! CRL freshness follows the CLI policy: required for unlock transitions, not ordinary attested operations.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use crate::models::App;
use enclava_common::descriptor::{DeploymentDescriptor, LaunchIdentity};
use enclava_snp::AttestError;

/// Coarse, content-free failure class (see [`AttestError`]).
#[derive(Debug)]
pub(crate) enum TeeAttestError {
    Attest(AttestError),
    /// Authoritative deployment identity unavailable or malformed in
    /// storage; indistinguishable from a broken dependency to the caller.
    Storage,
}

impl TeeAttestError {
    pub(crate) fn category(&self) -> &'static str {
        match self {
            Self::Attest(error) => error.category(),
            Self::Storage => "storage",
        }
    }

    /// The static, content-free rejection reason; safe for warn diagnostics.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Attest(error) => error.reason(),
            Self::Storage => "deployment identity storage unavailable",
        }
    }
}

impl From<AttestError> for TeeAttestError {
    fn from(error: AttestError) -> Self {
        Self::Attest(error)
    }
}

fn rejected(reason: &'static str) -> TeeAttestError {
    TeeAttestError::Attest(AttestError::Attestation(reason))
}

#[derive(Debug, sqlx::FromRow)]
struct AdmittedArtifactRow {
    deploy_id: uuid::Uuid,
    descriptor_payload: serde_json::Value,
    descriptor_signature: Vec<u8>,
    descriptor_signing_key_id: String,
}

/// One admitted deployment exactly as its deployer signed it. Handed to
/// tenant clients, with the org's current keyring ([`SignedOrgKeyring`]), so
/// they can check both signatures against their own pinned org owner key and
/// bind a TEE's attested launch identity to a deployment their organization
/// authorizes today, without trusting CAP for either step.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SignedDeployment {
    pub descriptor_payload: serde_json::Value,
    /// Ed25519 signature over the canonical descriptor bytes, lowercase hex.
    pub descriptor_signature: String,
    pub descriptor_signing_key_id: String,
}

/// The org's latest keyring exactly as its owner signed it: the membership
/// KBS admission checks descriptor signers against, so a tenant client that
/// verifies deployments under it reaches the same answer as the platform and
/// never re-admits a deployer the owner has since removed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SignedOrgKeyring {
    pub keyring_payload: serde_json::Value,
    /// Org owner's Ed25519 signature over the canonical keyring bytes,
    /// lowercase hex.
    pub signature: String,
}

/// Load the org's latest keyring for relay to tenant clients. `None` when
/// the org has never uploaded one.
pub(crate) async fn load_current_signed_org_keyring(
    pool: &sqlx::PgPool,
    org_id: uuid::Uuid,
) -> Result<Option<SignedOrgKeyring>, TeeAttestError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT keyring_payload, signature
           FROM org_keyrings
          WHERE org_id = $1
          ORDER BY version DESC
          LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| TeeAttestError::Storage)?;
    row.map(|(payload, signature)| {
        Ok(SignedOrgKeyring {
            keyring_payload: serde_json::from_slice(&payload)
                .map_err(|_| TeeAttestError::Storage)?,
            signature: hex::encode(signature),
        })
    })
    .transpose()
}

/// Which admission rules an attest path binds (cap#474).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TeeAdmission {
    /// The published-policy rules: a withdrawn signer's artifact is
    /// inadmissible. Every read path except the teardown channel —
    /// unlock transitions, config tokens, `unlock_status`, tenant-side
    /// verification.
    Current,
    /// Teardown-only: a deleting app's possibly-serving generation stays
    /// admissible to its own decommission channel even after a signer
    /// rotation withdrew the artifact, so a rotated app stays
    /// destroyable. Nothing but the workload-teardown call site may pass
    /// this mode.
    Teardown,
}

/// Load the stored artifact rows of the app's required KBS policy authority
/// (kbs.rs): the artifact of the latest admitted operation (a rollback's
/// older source artifact included), the prior healthy workload while a
/// replacement is unconfirmed, and every possibly-serving generation of a
/// deleting app. Held, withdrawn, removed-signer and artifact-less
/// operations contribute nothing. Empty when no workload is admitted.
/// cap#474: in [`TeeAdmission::Teardown`] mode a deleting app's withdrawn
/// artifact stays admitted (its TEE is still running and must stay
/// decommissionable); every other consumer keeps the rules above.
async fn load_admitted_artifact_rows(
    pool: &sqlx::PgPool,
    app: &crate::models::App,
    admission: TeeAdmission,
) -> Result<Vec<(DeploymentDescriptor, AdmittedArtifactRow)>, TeeAttestError> {
    let artifacts = match admission {
        TeeAdmission::Current => crate::kbs::load_required_app_artifacts(pool, app.id).await,
        TeeAdmission::Teardown => {
            crate::kbs::load_required_app_artifacts_for_teardown(pool, app.id).await
        }
    }
    .map_err(|_| TeeAttestError::Storage)?;
    if artifacts.is_empty() {
        return Ok(Vec::new());
    }
    let core_hashes = artifacts
        .iter()
        .map(|artifact| hex::decode(&artifact.metadata.descriptor_core_hash))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TeeAttestError::Storage)?;
    let rows = sqlx::query_as::<_, AdmittedArtifactRow>(
        "SELECT deploy_id, descriptor_payload, descriptor_signature,
                descriptor_signing_key_id
           FROM workload_artifacts
          WHERE app_id = $1 AND descriptor_core_hash = ANY($2)",
    )
    .bind(app.id)
    .bind(&core_hashes)
    .fetch_all(pool)
    .await
    .map_err(|_| TeeAttestError::Storage)?;
    if rows.len() != core_hashes.len() {
        return Err(TeeAttestError::Storage);
    }

    let mut admitted = Vec::with_capacity(rows.len());
    for row in rows {
        let descriptor: DeploymentDescriptor =
            serde_json::from_value(row.descriptor_payload.clone())
                .map_err(|_| TeeAttestError::Storage)?;
        // The stored artifact is already signature- and hash-validated at
        // deploy; these comparisons bind it to THIS app row so a cataloguing
        // anomaly cannot attest another app's TEE into scope.
        if descriptor.app_id != app.id
            || descriptor.org_id != app.org_id
            || descriptor.deploy_id != row.deploy_id
        {
            return Err(rejected(
                "stored deployment identity does not match the app",
            ));
        }
        admitted.push((descriptor, row));
    }
    Ok(admitted)
}

/// Load the launch identities the app's live TEE may legitimately attest to.
/// Empty when no workload is admitted. Authority is
/// [`load_admitted_artifact_rows`], so nothing is sent to a TEE KBS would not
/// admit. cap#474: the admission mode selects which withdrawal rules the
/// authority applies; the plain name keeps the current rules for every
/// existing consumer.
pub(crate) async fn load_admissible_launch_identities(
    pool: &sqlx::PgPool,
    app: &crate::models::App,
) -> Result<Vec<LaunchIdentity>, TeeAttestError> {
    load_admissible_launch_identities_for_admission(pool, app, TeeAdmission::Current).await
}

/// The mode-aware form of [`load_admissible_launch_identities`] used by the
/// attest paths: the workload-teardown channel passes
/// [`TeeAdmission::Teardown`] (cap#474), every other caller the current
/// mode.
pub(crate) async fn load_admissible_launch_identities_for_admission(
    pool: &sqlx::PgPool,
    app: &crate::models::App,
    admission: TeeAdmission,
) -> Result<Vec<LaunchIdentity>, TeeAttestError> {
    Ok(load_admitted_artifact_rows(pool, app, admission)
        .await?
        .iter()
        .map(|(descriptor, _)| descriptor.launch_identity())
        .collect())
}

/// The same admitted set as [`load_admissible_launch_identities`], as the
/// signed descriptors themselves, for tenant-side verification.
pub(crate) async fn load_admissible_signed_deployments(
    pool: &sqlx::PgPool,
    app: &crate::models::App,
) -> Result<Vec<SignedDeployment>, TeeAttestError> {
    Ok(
        load_admitted_artifact_rows(pool, app, TeeAdmission::Current)
            .await?
            .into_iter()
            .map(|(_, row)| SignedDeployment {
                descriptor_payload: row.descriptor_payload,
                descriptor_signature: hex::encode(row.descriptor_signature),
                descriptor_signing_key_id: row.descriptor_signing_key_id,
            })
            .collect(),
    )
}

/// Build the attested, SPKI-pinned channel to the app's TEE endpoint for
/// reads that carry no bearer token (e.g. `unlock_status`). Same identity
/// authority and Gateway hairpin fallback as [`attest_teardown_channel`].
pub(crate) async fn attested_tee_channel(
    app: &App,
    pool: &sqlx::PgPool,
    kube_client: &kube::Client,
    kds_base_url: Option<&str>,
    admission: TeeAdmission,
) -> Result<reqwest::Client, TeeAttestError> {
    let identities = load_admissible_launch_identities_for_admission(pool, app, admission).await?;
    // attest_tee rejects an empty set before connecting; skip the bounded
    // Gateway lookup so a workload with no admissible identity fails fast.
    if identities.is_empty() {
        return Err(rejected(
            "no signed deployment identity to bind TEE evidence",
        ));
    }
    let gateway_ip = crate::routes::logs::resolve_tenant_gateway_ip(
        app.id,
        kube_client,
        &app.name,
        &app.namespace,
    )
    .await;
    let domain = app.tee_domain.as_deref().unwrap_or(&app.domain);
    attest_teardown_channel(domain, gateway_ip, &identities, kds_base_url).await
}

/// Attest the TEE endpoint and return an SPKI-pinned HTTP client for it.
///
/// Tries the resolved tenant-Gateway address first (hairpin-blocked
/// deployments cannot reach their own external edge); a TCP-connect failure
/// there retries against the public origin exactly like the CLI's
/// `attest_receipt_key`. Every other failure class fails closed — there is
/// no unauthenticated fallback because the only caller sends a protected
/// bearer token over the returned channel.
pub(crate) async fn attest_teardown_channel(
    domain: &str,
    resolve_ip: Option<IpAddr>,
    identities: &[LaunchIdentity],
    kds_base_url: Option<&str>,
) -> Result<reqwest::Client, TeeAttestError> {
    let url = format!("https://{domain}");
    let timeout = Duration::from_secs(30);
    // One KDS attempt: retry backoff must not outlast the teardown deadline.
    let kds = enclava_snp::Kds {
        base_url: kds_base_url.unwrap_or(enclava_snp::DEFAULT_AMD_KDS_BASE_URL),
        ca_bundle_path: None,
        max_attempts: 1,
    };
    let (attested, resolve_ip) =
        match enclava_snp::attest_tee(&url, resolve_ip, timeout, &kds, identities).await {
            Err(AttestError::TcpConnect) if resolve_ip.is_some() => (
                enclava_snp::attest_tee(&url, None, timeout, &kds, identities).await?,
                None,
            ),
            result => (result?, resolve_ip),
        };
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .use_preconfigured_tls(attested.tls_config);
    if let Some(ip) = resolve_ip {
        builder = builder.resolve(&attested.host, SocketAddr::new(ip, attested.port));
    }
    builder
        .build()
        .map_err(|_| TeeAttestError::Attest(AttestError::Transport))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No admissible launch identity must fail closed before any network
    /// I/O — the same guarantee `attest_tee` gives every caller.
    #[tokio::test]
    async fn attest_teardown_channel_without_identity_fails_before_connecting() {
        let error = attest_teardown_channel(
            "app.tee.example.test",
            None,
            &[],
            Some("http://127.0.0.1:1"),
        )
        .await
        .expect_err("attestation without an expected launch must fail closed");
        assert_eq!(error.category(), "attestation");
        assert_eq!(
            error.reason(),
            "no signed deployment identity to bind TEE evidence"
        );
    }
}
