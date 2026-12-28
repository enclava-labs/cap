//! ConfigMap that backs `/etc/enclava-init/config.toml` for the enclava-init
//! initContainer (Phase 5). Generated alongside the StatefulSet so the init
//! container has all the per-app knobs it needs (LUKS device paths, mapping
//! names, mount points, KBS resource path, in-TEE verification toggles).

use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use std::collections::BTreeMap;

use crate::manifest::cc_init_data;
use crate::manifest::containers::UNLOCK_SOCKET_PATH;
use crate::manifest::volumes::{VolumeLayout, volume_layout};
use crate::types::{ConfidentialApp, WorkloadSecurityProfile};
use enclava_common::canonical::ce_v1_hash;
use enclava_common::types::UnlockMode;
use serde::Serialize;

pub(crate) const LOCAL_OWNER_SEED_RESOURCE_URL: &str = "http://127.0.0.1:8081/internal/owner-seed";
pub(crate) const LOCAL_KBS_ATTESTATION_TOKEN_URL: &str =
    "http://127.0.0.1:8006/aa/token?token_type=kbs";
const LOCAL_WORKLOAD_ARTIFACTS_PATH: &str = "/etc/enclava-init/workload-artifacts.json";
const LOCAL_TRUSTEE_POLICY_PATH: &str = "/etc/enclava-init/trustee-policy.json";
pub(crate) const STATE_ROOT: &str = "/state";
pub(crate) const UNLOCK_SOCKET: &str = UNLOCK_SOCKET_PATH;
pub(crate) const ATTEMPTS_PATH: &str = "/run/enclava-unlock/unlock-attempts";
pub(crate) const STATE_MAPPING_NAME: &str = "cap-state";
pub(crate) const STATE_MOUNT_PATH: &str = "/state";
pub(crate) const STATE_HKDF_INFO: &str = "state-luks-key";
pub(crate) const TLS_STATE_MAPPING_NAME: &str = "cap-tls-state";
pub(crate) const TLS_STATE_MOUNT_PATH: &str = "/state/tls-state";
pub(crate) const TLS_STATE_HKDF_INFO: &str = "tls-state-luks-key";
pub(crate) const APP_UID: u32 = 10001;
pub(crate) const APP_GID: u32 = 10001;
pub(crate) const ROOT_UID: u32 = 0;
pub(crate) const ROOT_GID: u32 = 0;
pub(crate) const CADDY_UID: u32 = 10002;
pub(crate) const CADDY_GID: u32 = 10002;
pub(crate) const ROOT_ONLY_MANAGED_CONFIG_DIR_MODE: u32 = 0o700;

/// Value of the signed `log_spool_storage` cc_init_data claim and the
/// `[log-encryption] spool-storage` ConfigMap key when the v2 layout binds
/// /run/enclava-logs onto the encrypted state PVC (cap#289).
pub(crate) const LOG_SPOOL_STORAGE_STATE_BIND: &str = "state-bind-v1";

/// True when the rendered pod mounts the log spool as a Memory mountpoint
/// that enclava-init must re-bind onto the encrypted state PVC: v2 signed
/// layout with encrypted logging whose signed claims are the modern render
/// (pins absent or cleared) AND the API deployment declares the deployed
/// enclava-init understands the claim (deployment-context gate, cap#290
/// review) — the ConfigMap must never enable the bind ahead of the init
/// rollout.
pub(crate) fn log_spool_state_bind(app: &ConfidentialApp) -> bool {
    if app.log_encryption.is_none() || volume_layout(app) != VolumeLayout::GuestMemoryV2 {
        return false;
    }
    let binding = app.workload_artifact_binding.as_ref();
    !binding.is_some_and(|b| b.omit_log_encryption_claim)
        && !binding.is_some_and(|b| b.omit_log_spool_bind_claim)
        && cc_init_data::log_spool_bind_supported()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AppBindMountClaim {
    pub subdir: String,
    pub mount_path: String,
}

pub fn configmap_name(app_name: &str) -> String {
    format!("{app_name}-enclava-init")
}

pub fn generate_enclava_init_configmap(app: &ConfidentialApp) -> ConfigMap {
    let mut labels = BTreeMap::new();
    labels.insert(
        "app.kubernetes.io/managed-by".to_string(),
        "enclava-platform".to_string(),
    );
    labels.insert("app".to_string(), app.name.clone());

    let mut data = BTreeMap::new();
    data.insert("config.toml".to_string(), render_config_toml(app));
    if app.attestation.trustee_policy_read_available {
        data.insert(
            "cc-init-data.toml".to_string(),
            cc_init_data::build_toml(app),
        );
        if let Some(json) = app.attestation.local_workload_artifacts_json.as_ref() {
            data.insert("workload-artifacts.json".to_string(), json.clone());
        }
        if let Some(json) = app.attestation.local_trustee_policy_json.as_ref() {
            data.insert("trustee-policy.json".to_string(), json.clone());
        }
    }

    ConfigMap {
        metadata: ObjectMeta {
            name: Some(configmap_name(&app.name)),
            namespace: Some(app.namespace.clone()),
            labels: Some(labels),
            ..Default::default()
        },
        data: Some(data),
        ..Default::default()
    }
}

fn render_config_toml(app: &ConfidentialApp) -> String {
    let mode = unlock_mode_claim(app.unlock_mode);
    let mut out = String::new();
    out.push_str(&format!("mode = \"{mode}\"\n"));
    out.push_str(&format!("state-root = \"{STATE_ROOT}\"\n"));
    out.push_str(&format!("unlock-socket = \"{UNLOCK_SOCKET}\"\n"));
    out.push_str(&format!("attempts-path = \"{ATTEMPTS_PATH}\"\n"));
    out.push_str(&format!("app-uid = {}\n", primary_app_uid(app)));
    out.push_str(&format!("app-gid = {}\n", primary_app_gid(app)));
    if primary_uses_root_workload_identity(app) {
        out.push_str(&format!("managed-config-gid = {ROOT_GID}\n"));
        out.push_str(&format!(
            "managed-config-dir-mode = {ROOT_ONLY_MANAGED_CONFIG_DIR_MODE}\n"
        ));
    }
    out.push_str(&format!("caddy-uid = {CADDY_UID}\n"));
    out.push_str(&format!("caddy-gid = {CADDY_GID}\n"));
    out.push_str(&format!("argon2-salt-hex = \"{}\"\n", argon2_salt_hex(app)));

    if app.attestation.trustee_policy_read_available {
        out.push_str("trustee-policy-read-available = true\n");
        out.push_str("cc-init-data-path = \"/etc/enclava-init/cc-init-data.toml\"\n");
        push_required_option(
            &mut out,
            "workload-artifacts-url",
            app.attestation
                .local_workload_artifacts_json
                .as_ref()
                .map(|_| format!("file://{LOCAL_WORKLOAD_ARTIFACTS_PATH}"))
                .as_deref()
                .or(app.attestation.workload_artifacts_url.as_deref()),
        );
        if let Some(url) = app.attestation.tls_certificate_broker_url.as_deref() {
            push_optional_option(&mut out, "tls-certificate-broker-url", Some(url));
            let (required_hosts, retiring_hosts) = required_and_retiring_hosts(app);
            push_string_array(&mut out, "tls-certificate-hostnames", &required_hosts);
            // R3-A3: the key is OMITTED when the retiring list is empty so
            // every non-window deployment's TOML stays byte-identical to
            // the pre-split render (and a rollback render reproduces the
            // old bytes for the same reason).
            if !retiring_hosts.is_empty() {
                push_string_array(
                    &mut out,
                    "tls-certificate-retiring-hostnames",
                    &retiring_hosts,
                );
            }
            if let Some(anchors) = cc_init_data::tls_certificate_trust_anchors_pem() {
                push_optional_option(
                    &mut out,
                    "tls-certificate-trust-anchors-pem",
                    Some(&anchors),
                );
            }
        }
        push_required_option(
            &mut out,
            "trustee-policy-url",
            app.attestation
                .local_trustee_policy_json
                .as_ref()
                .map(|_| format!("file://{LOCAL_TRUSTEE_POLICY_PATH}"))
                .as_deref()
                .or(app.attestation.trustee_policy_url.as_deref()),
        );
        out.push_str(&format!(
            "kbs-attestation-token-url = \"{LOCAL_KBS_ATTESTATION_TOKEN_URL}\"\n",
        ));
        push_optional_option(
            &mut out,
            "platform-trustee-policy-pubkey-hex",
            // Render-compat pin: must match the cc_init_data trustee slot
            // byte-for-byte (enclava-init cross-checks this ConfigMap
            // section against the signed claims).
            app.rendered_platform_trustee_policy_pubkey_hex(),
        );
        push_optional_option(
            &mut out,
            "signing-service-pubkey-hex",
            app.attestation.signing_service_pubkey_hex.as_deref(),
        );
    } else {
        out.push_str("\n# Phase 3 Trustee patches not yet deployed; in-TEE verification\n");
        out.push_str("# stays SKIPPED with a loud error log until this flips true.\n");
        out.push_str("trustee-policy-read-available = false\n");
    }

    out.push_str("\n[state]\n");
    out.push_str(&format!(
        "device = \"{}\"\n",
        app.storage.app_data.device_path
    ));
    out.push_str(&format!("mapping-name = \"{STATE_MAPPING_NAME}\"\n"));
    out.push_str(&format!("mount-path = \"{STATE_MOUNT_PATH}\"\n"));
    out.push_str(&format!("hkdf-info = \"{STATE_HKDF_INFO}\"\n"));
    out.push_str("\n[tls-state]\n");
    out.push_str(&format!(
        "device = \"{}\"\n",
        app.storage.tls_data.device_path
    ));
    out.push_str(&format!("mapping-name = \"{TLS_STATE_MAPPING_NAME}\"\n"));
    out.push_str(&format!("mount-path = \"{TLS_STATE_MOUNT_PATH}\"\n"));
    out.push_str(&format!("hkdf-info = \"{TLS_STATE_HKDF_INFO}\"\n"));

    for mount in app_bind_mounts(app) {
        out.push_str("\n[[app-bind-mounts]]\n");
        out.push_str(&format!("subdir = {}\n", toml_string(&mount.subdir)));
        out.push_str(&format!(
            "mount-path = {}\n",
            toml_string(&mount.mount_path)
        ));
    }

    if let Some(log_encryption) = app.log_encryption.as_ref() {
        out.push_str("\n[log-encryption]\n");
        out.push_str("required = true\n");
        out.push_str(&format!(
            "algorithm = {}\n",
            toml_string(&log_encryption.algorithm)
        ));
        out.push_str(&format!(
            "key-id = {}\n",
            toml_string(&log_encryption.key_id)
        ));
        out.push_str(&format!(
            "public-key-base64url = {}\n",
            toml_string(&log_encryption.public_key_base64url)
        ));
        out.push_str(&format!(
            "public-key-sha256 = {}\n",
            toml_string(&log_encryption.public_key_sha256)
        ));
        if log_spool_state_bind(app) {
            out.push_str(&format!(
                "spool-storage = {}\n",
                toml_string(LOG_SPOOL_STORAGE_STATE_BIND)
            ));
        }
    }

    push_health_table(&mut out, app);
    out
}

fn push_health_table(out: &mut String, app: &ConfidentialApp) {
    let Some(check) = app.health_check.as_ref() else {
        return;
    };
    let table = enclava_common::app_health::GuestHealthConfig {
        port: app.primary_container().and_then(|c| c.port).unwrap_or(8080),
        host: app
            .domain
            .custom_domain
            .clone()
            .unwrap_or_else(|| app.domain.platform_domain.clone()),
        path: check.path.clone(),
        interval_seconds: check.interval_seconds,
        timeout_seconds: check.timeout_seconds,
        deployment_id: app.deployment_id.to_string(),
    };
    out.push_str("\n[health]\n");
    out.push_str(&toml::to_string(&table).expect("health table serializes"));
}

pub(crate) fn primary_uses_root_workload_identity(app: &ConfidentialApp) -> bool {
    app.primary_container().is_some_and(|primary| {
        matches!(
            primary.workload_security_profile,
            WorkloadSecurityProfile::PlatformManagedSshRelay | WorkloadSecurityProfile::RootfulSudo
        )
    })
}

pub(crate) fn primary_app_uid(app: &ConfidentialApp) -> u32 {
    if primary_uses_root_workload_identity(app) {
        ROOT_UID
    } else {
        APP_UID
    }
}

pub(crate) fn primary_app_gid(app: &ConfidentialApp) -> u32 {
    if primary_uses_root_workload_identity(app) {
        ROOT_GID
    } else {
        APP_GID
    }
}

pub(crate) fn app_bind_mounts(app: &ConfidentialApp) -> Vec<AppBindMountClaim> {
    app.primary_container()
        .map(|primary| {
            primary
                .storage_paths
                .iter()
                .map(|path| AppBindMountClaim {
                    subdir: storage_subdir(path),
                    mount_path: path.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn app_bind_mounts_json(app: &ConfidentialApp) -> String {
    serde_json::to_string(&app_bind_mounts(app)).expect("bind mount serialization is infallible")
}

pub(crate) fn trustee_policy_read_available_claim(available: bool) -> &'static str {
    if available { "true" } else { "false" }
}

pub(crate) fn unlock_mode_claim(mode: UnlockMode) -> &'static str {
    match mode {
        UnlockMode::Auto => "autounlock",
        UnlockMode::Password => "password",
    }
}

pub(crate) fn argon2_salt_hex(app: &ConfidentialApp) -> String {
    hex::encode(ce_v1_hash(&[
        ("purpose", b"enclava-init-argon2-salt-v1"),
        ("app_id", app.app_id.as_bytes().as_slice()),
        ("namespace", app.namespace.as_bytes()),
        (
            "identity_hash",
            app.tenant_instance_identity_hash.as_bytes(),
        ),
    ]))
}

/// The `<state-root>/<subdir>` name a container `storage_path` maps to.
/// `pub(crate)` so `validate` can reject paths that collide with platform-
/// reserved state directories (`.enclava`, cap#290 review) instead of
/// duplicating the transform.
pub(crate) fn storage_subdir(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "-")
}

fn toml_string(s: &str) -> String {
    serde_json::to_string(s).expect("string serialization is infallible")
}

/// The required and the retiring certificate hostname lists for one app
/// (cap#517 round 3, R3-D1). The REQUIRED list is the deployment's
/// platform domain plus its custom domain — exactly what the descriptor
/// covers, coverage-guaranteed and terminal on failure. The RETIRING list
/// is the swap window's outgoing hosts — digest-covered (they ride the
/// same signed TOML under `tls_certificate_retiring_hostnames`) but
/// OPPORTUNISTIC at the init: dropped without ceremony when the world
/// refuses them. ONE helper for both render sites (the signed
/// cc_init_data TOML and this ConfigMap section) so the digest input and
/// the init's TOML stay byte-consistent. The fill sites validate every
/// host with validate_fqdn before it reaches this model.
pub(crate) fn required_and_retiring_hosts(app: &ConfidentialApp) -> (Vec<String>, Vec<String>) {
    let mut required = vec![app.domain.platform_domain.clone()];
    if let Some(custom) = app.domain.custom_domain.as_ref()
        && !custom.is_empty()
        && !required.iter().any(|host| host == custom)
    {
        required.push(custom.clone());
    }
    let mut retiring = Vec::new();
    for host in &app.domain.retiring_hosts {
        if !host.is_empty()
            && !retiring.iter().any(|existing| existing == host)
            && !required.iter().any(|existing| existing == host)
        {
            retiring.push(host.clone());
        }
    }
    (required, retiring)
}

fn push_required_option(out: &mut String, key: &str, value: Option<&str>) {
    let value = value.unwrap_or_else(|| panic!("missing required enclava-init config key {key}"));
    out.push_str(&format!("{key} = {}\n", toml_string(value)));
}

fn push_optional_option(out: &mut String, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        out.push_str(&format!("{key} = {}\n", toml_string(value)));
    }
}

fn push_string_array(out: &mut String, key: &str, values: &[String]) {
    let encoded = values
        .iter()
        .map(|value| toml_string(value))
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("{key} = [{encoded}]\n"));
}
