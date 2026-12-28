//! enclava-init configuration loaded from `/etc/enclava-init/config.toml`.
//!
//! The ConfigMap that backs this file is generated alongside the StatefulSet
//! by `enclava-engine::manifest::enclava_init_config`. Two LUKS volumes are
//! always opened: the durable app/state device and the disposable tls-state
//! device used by Caddy.

use serde::Deserialize;
use std::path::Path;

use crate::errors::{InitError, Result};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Autounlock,
    Password,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct VolumeConfig {
    pub device: String,
    pub mapping_name: String,
    pub mount_path: String,
    pub hkdf_info: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct AppBindMountConfig {
    pub subdir: String,
    pub mount_path: String,
}

/// Encrypted-log recipient key material from the signed `log_encryption_json`
/// cc_init_data claim. This is the authoritative form: enclava-init
/// extracts it from the hash-verified cc_init_data buffer and re-publishes it
/// as the trusted in-guest handoff for enclava-wait-exec, so a tampered host
/// cannot swap the recipient key (and thereby capture workload log plaintext)
/// through pod env or ConfigMap. The claim carries the key material plus the
/// two rollback-stable frame labels (org_id, app_name) — constants of the app
/// across rollback/unlock/replay re-renders that reuse one signed artifact.
/// deployment_id deliberately stays OUT of the measured claim (those
/// operations render under a fresh deployment UUID); wait-exec takes it from
/// the validated pod env as a routing label only.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct LogEncryptionHandoff {
    pub algorithm: String,
    pub key_id: String,
    pub public_key_base64url: String,
    pub public_key_sha256: String,
    pub org_id: String,
    pub app_name: String,
}

/// What enclava-init publishes as the `/state/app/log-encryption.json`
/// handoff file. Written after unlock and strictly before the ready file
/// flips, so prod-strict enclava-wait-exec never sees readiness without a
/// decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEncryptionHandoffFile {
    /// No log encryption configured anywhere (no signed claim, no ConfigMap
    /// section): nothing is written. The manifest sets no activation hint,
    /// so wait-exec never looks for the file.
    Unconfigured,
    /// ConfigMap `[log-encryption]` present but the signed cc_init_data
    /// carries no claim: the legacy-manifest transition window during the
    /// init-first rollout, or a pre-claim signed artifact rendered in the
    /// legacy byte layout. An explicit `{"disabled": true}` marker is
    /// written so prod-strict wait-exec treats encrypted logging as off
    /// instead of failing to parse a handoff that can never exist.
    DisabledMarker,
    /// Signed claim present: publish the claim verbatim.
    Enabled(LogEncryptionHandoff),
}

/// Value of `spool-storage` in the `[log-encryption]` section and the
/// signed `log_spool_storage` cc_init_data claim when the v2 layout binds
/// /run/enclava-logs onto the encrypted state PVC (cap#289).
pub const LOG_SPOOL_STORAGE_STATE_BIND: &str = "state-bind-v1";

/// The `[log-encryption]` ConfigMap section. Host-controlled transport copy
/// of a subset of the handoff fields; never trusted on its own — when the
/// signed claim exists, any field present here must match it. All fields are
/// optional so legacy ConfigMap sections (rendered without the newer fields)
/// still parse.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct LogEncryptionSection {
    pub algorithm: Option<String>,
    pub key_id: Option<String>,
    pub public_key_base64url: Option<String>,
    pub public_key_sha256: Option<String>,
    /// Where the workload log spool physically lives. Absent: the pod's
    /// disk-backed "logs" emptyDir. `state-bind-v1`: /run/enclava-logs is a
    /// mountpoint that enclava-init re-binds onto `<state-root>/.enclava/log-spool`
    /// on the encrypted state PVC. Cross-checked against the signed
    /// `log_spool_storage` claim, never trusted alone.
    pub spool_storage: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    pub mode: Mode,
    pub state: VolumeConfig,
    pub tls_state: VolumeConfig,

    #[serde(default = "default_unlock_socket")]
    pub unlock_socket: String,

    #[serde(default = "default_state_root")]
    pub state_root: String,

    #[serde(default = "default_attempts_path")]
    pub attempts_path: String,

    #[serde(default = "default_app_uid")]
    pub app_uid: u32,

    #[serde(default = "default_app_gid")]
    pub app_gid: u32,

    #[serde(default)]
    pub managed_config_gid: Option<u32>,

    #[serde(default)]
    pub managed_config_dir_mode: Option<u32>,

    #[serde(default = "default_caddy_uid")]
    pub caddy_uid: u32,

    #[serde(default = "default_caddy_gid")]
    pub caddy_gid: u32,

    /// Label echoed in app health samples; see `app_health`.
    #[serde(default)]
    pub app_health_deployment_id: Option<String>,

    #[serde(default)]
    pub app_bind_mounts: Vec<AppBindMountConfig>,

    #[serde(default)]
    pub kbs_url: Option<String>,

    #[serde(default)]
    pub kbs_resource_path: Option<String>,

    #[serde(default)]
    pub argon2_salt_hex: Option<String>,

    #[serde(default)]
    pub trustee_policy_read_available: bool,

    #[serde(default)]
    pub workload_artifacts_url: Option<String>,

    #[serde(default)]
    pub tls_certificate_broker_url: Option<String>,

    #[serde(default)]
    pub tls_certificate_hostnames: Vec<String>,

    /// The swap window's OUTGOING hostnames (cap#517 round 3, R3-D1):
    /// rendered under `tls-certificate-retiring-hostnames` by the same
    /// signed cc_init_data that carries the required list, so the digest
    /// still covers them (D5) — but they are OPPORTUNISTIC at issuance:
    /// when the broker refuses the whole order for one of them
    /// (`acme_delegation_missing` or `hostname_not_attested`), the init
    /// retries once with the required set only (R3-D2). Absent in every
    /// pre-window render — the lenient parse (no deny_unknown_fields)
    /// keeps old TOMLs loading with an empty list, and an old init
    /// against a new TOML simply ignores the key.
    #[serde(default)]
    pub tls_certificate_retiring_hostnames: Vec<String>,

    /// PEM trust anchors for workload TLS certificate validation. When
    /// set, the bundle REPLACES the public webpki-roots store for every
    /// chain check (TLS_CERTIFICATE_VALIDATION.md: pinned, reviewed roots
    /// delivered through the signed cc_init_data).
    #[serde(default)]
    pub tls_certificate_trust_anchors_pem: Option<String>,

    #[serde(default)]
    pub trustee_policy_url: Option<String>,

    #[serde(default = "default_kbs_attestation_token_url")]
    pub kbs_attestation_token_url: String,

    #[serde(default)]
    pub cc_init_data_path: Option<String>,

    #[serde(default)]
    pub platform_trustee_policy_pubkey_hex: Option<String>,

    #[serde(default)]
    pub signing_service_pubkey_hex: Option<String>,

    /// `[log-encryption]` ConfigMap section (host-controlled transport copy;
    /// cross-checked against the signed claim, never trusted alone).
    #[serde(default)]
    pub log_encryption: Option<LogEncryptionSection>,
}

fn default_unlock_socket() -> String {
    "/run/enclava/unlock.sock".to_string()
}

fn default_state_root() -> String {
    "/state".to_string()
}

fn default_attempts_path() -> String {
    "/run/enclava/unlock-attempts".to_string()
}

fn default_app_uid() -> u32 {
    10001
}

fn default_app_gid() -> u32 {
    10001
}

fn default_caddy_uid() -> u32 {
    10002
}

fn default_caddy_gid() -> u32 {
    10002
}

fn default_kbs_attestation_token_url() -> String {
    "http://127.0.0.1:8006/aa/token?token_type=kbs".to_string()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)?;
        toml::from_str(&s).map_err(|e| InitError::Config(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_minimal_autounlock_config() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
mode = "autounlock"
kbs-url = "http://kbs"
kbs-resource-path = "default/x/wrap-owner"

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state/app-data"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.mode, Mode::Autounlock);
        assert_eq!(c.state.device, "/dev/csi0");
        assert_eq!(c.tls_state.device, "/dev/csi1");
        assert_eq!(c.app_uid, 10001);
        assert_eq!(c.caddy_uid, 10002);
        assert_eq!(
            c.kbs_attestation_token_url,
            "http://127.0.0.1:8006/aa/token?token_type=kbs"
        );
        assert!(c.tls_certificate_broker_url.is_none());
        assert!(c.tls_certificate_hostnames.is_empty());
        assert!(c.app_bind_mounts.is_empty());
    }

    #[test]
    fn parses_tls_certificate_broker_config() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
mode = "autounlock"
kbs-url = "http://kbs"
kbs-resource-path = "default/x/wrap-owner"
tls-certificate-broker-url = "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
tls-certificate-hostnames = ["app.example.test"]

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state/app-data"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(
            c.tls_certificate_broker_url.as_deref(),
            Some("http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate")
        );
        assert_eq!(c.tls_certificate_hostnames, vec!["app.example.test"]);
        // cap#517 round 3 (R3-D2, test 2): an OLD TOML (rendered before the
        // split) carries no retiring key and parses with an empty list.
        assert!(c.tls_certificate_retiring_hostnames.is_empty());
    }

    #[test]
    fn parses_tls_certificate_retiring_hostnames() {
        // R3-D2: the new key parses (kebab-case, mirroring the required
        // list's naming) and carries the window's outgoing hosts.
        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
mode = "autounlock"
kbs-url = "http://kbs"
kbs-resource-path = "default/x/wrap-owner"
tls-certificate-broker-url = "http://cap-api.cap.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
tls-certificate-hostnames = ["app.example.test", "new.example.test"]
tls-certificate-retiring-hostnames = ["old.example.test"]

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state/app-data"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(
            c.tls_certificate_hostnames,
            vec!["app.example.test", "new.example.test"]
        );
        assert_eq!(
            c.tls_certificate_retiring_hostnames,
            vec!["old.example.test"]
        );
    }

    #[test]
    fn parses_ownership_and_bind_mounts() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
mode = "autounlock"
app-uid = 20001
app-gid = 20002
caddy-uid = 20003
caddy-gid = 20004
kbs-url = "http://kbs"
kbs-resource-path = "default/x/wrap-owner"

[[app-bind-mounts]]
subdir = "app-data"
mount-path = "/app/data"

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.app_uid, 20001);
        assert_eq!(c.app_gid, 20002);
        assert_eq!(c.caddy_uid, 20003);
        assert_eq!(c.caddy_gid, 20004);
        assert_eq!(
            c.app_bind_mounts,
            vec![AppBindMountConfig {
                subdir: "app-data".to_string(),
                mount_path: "/app/data".to_string(),
            }]
        );
    }
    #[test]
    fn parses_log_encryption_spool_storage() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
mode = "autounlock"
kbs-url = "http://kbs"
kbs-resource-path = "default/x/wrap-owner"

[log-encryption]
required = true
algorithm = "x25519-hpke-v1"
key-id = "logs-prod"
spool-storage = "state-bind-v1"

[state]
device = "/dev/csi0"
mapping-name = "cap-state"
mount-path = "/state"
hkdf-info = "state-luks-key"

[tls-state]
device = "/dev/csi1"
mapping-name = "cap-tls-state"
mount-path = "/state/tls-state"
hkdf-info = "tls-state-luks-key"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        let section = c.log_encryption.unwrap();
        assert_eq!(
            section.spool_storage.as_deref(),
            Some(LOG_SPOOL_STORAGE_STATE_BIND)
        );
    }
}
