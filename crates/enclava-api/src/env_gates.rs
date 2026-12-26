//! Production environment-variable safety gates.
//!
//! Refuses to start if dangerous developer-only flags are set in a release
//! build, or if mandatory secrets are empty (any build).

#[derive(Debug, thiserror::Error)]
pub enum EnvGateError {
    #[error("env var `{0}` is set but only allowed in debug builds")]
    DebugOnlyFlagInRelease(&'static str),
    #[error("env var `{0}` must be set and non-empty")]
    MissingRequired(&'static str),
    #[error(
        "ACME directory `{0}` points at production Let's Encrypt; set CAP_ALLOW_PRODUCTION_ACME=true only for production CAP"
    )]
    ProductionAcmeWithoutExplicitAllow(&'static str),
    #[error(
        "env var `{0}` is set; widening tenant egress to internal endpoints in a release build requires the explicit production opt-in CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS=true"
    )]
    InternalEgressWithoutExplicitAllow(&'static str),
    #[error(
        "env var `{0}` contains a bare '*' host pattern; forwarding the platform registry credentials to every tenant-chosen registry host in a release build requires the explicit production opt-in COSIGN_REGISTRY_ALLOW_ALL_HOSTS=true"
    )]
    AllHostsCosignRegistryWithoutExplicitAllow(&'static str),
    #[error(
        "env var `{0}` must use https; cleartext ACME would leak account credentials and challenge traffic"
    )]
    CleartextAcmeUrl(&'static str),
    #[error(
        "env var `{0}` must start with literal lowercase 'https://' — the value is interpolated verbatim into the tenant Caddyfile, whose renderer only accepts the lowercase prefix"
    )]
    NonCanonicalAcmeUrl(&'static str),
}

const CAP_ALLOW_PRODUCTION_ACME: &str = "CAP_ALLOW_PRODUCTION_ACME";
const CAP_EGRESS_ALLOW_INTERNAL_HOSTS: &str = "CAP_EGRESS_ALLOW_INTERNAL_HOSTS";
const CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS: &str = "CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS";
const LETS_ENCRYPT_PRODUCTION_DIRECTORY_URL: &str =
    "https://acme-v02.api.letsencrypt.org/directory";

const DEBUG_ONLY_FLAGS: &[&str] = &[
    "SKIP_COSIGN_VERIFY",
    "COSIGN_ALLOW_HTTP_REGISTRY",
    "ALLOW_EPHEMERAL_KEYS",
    "CAP_DISABLE_EDGE_RECONCILIATION",
    "TENANT_TEE_ACCEPT_INVALID_CERTS",
    "ENCLAVA_TEE_ACCEPT_INVALID_CERTS",
    "LEGACY_BOOTSTRAP_SCRIPT",
];

pub(crate) fn flag_is_truthy(value: &str) -> bool {
    matches!(value.trim(), "1" | "true" | "TRUE" | "yes" | "YES")
}

fn debug_assertions_on() -> bool {
    cfg!(debug_assertions)
}

fn is_letsencrypt_production_acme_url(value: &str) -> bool {
    value
        .trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(LETS_ENCRYPT_PRODUCTION_DIRECTORY_URL)
}

fn validate_acme_directory_url(
    source_name: &'static str,
    value: &str,
    production_acme_allowed: bool,
    debug_assertions: bool,
) -> Result<(), EnvGateError> {
    // Cleartext ACME directory URLs would leak ACME account credentials and
    // challenge traffic; same rule as the signed-release field and
    // TRUSTEE_KBS_URL. The parsed scheme must be exactly https — same
    // strictness as the signed-release validator (`ws://`, `file://`, or
    // schemeless values are not acceptable ACME directories) — and parsing
    // makes the check case-insensitive (`HTTP://` must not slip a prefix
    // check). Debug builds are exempt so developers can run against a local
    // cleartext ACME directory (e.g. pebble), matching how the other
    // dangerous settings below are debug-permitted.
    if !debug_assertions && !https_scheme(value) {
        return Err(EnvGateError::CleartextAcmeUrl(source_name));
    }
    if is_letsencrypt_production_acme_url(value) && !production_acme_allowed {
        return Err(EnvGateError::ProductionAcmeWithoutExplicitAllow(
            source_name,
        ));
    }
    Ok(())
}

pub fn ensure_acme_directory_allowed(
    source_name: &'static str,
    value: &str,
) -> Result<(), EnvGateError> {
    let production_acme_allowed = std::env::var(CAP_ALLOW_PRODUCTION_ACME)
        .ok()
        .is_some_and(|value| flag_is_truthy(&value));
    // Debug builds may point the ACME client at a local cleartext directory
    // (e.g. pebble); the https-only rule is enforced in release builds by
    // `enforce_production_env_gates`, like every other debug-permitted
    // dangerous setting.
    validate_acme_directory_url(
        source_name,
        value,
        production_acme_allowed,
        debug_assertions_on(),
    )
}

/// Apply Phase-0 production gates. Should be called early in `main`, before
/// any subsystem reads environment variables.
pub fn enforce_production_env_gates() -> Result<(), EnvGateError> {
    enforce_with(debug_assertions_on(), |name| std::env::var(name).ok())
}

fn enforce_with(
    debug_assertions: bool,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<(), EnvGateError> {
    if !debug_assertions {
        for flag in DEBUG_ONLY_FLAGS {
            if let Some(value) = lookup(flag)
                && flag_is_truthy(&value)
            {
                return Err(EnvGateError::DebugOnlyFlagInRelease(flag));
            }
        }

        if let Some(mode) = lookup("TENANT_TEE_TLS_MODE")
            && matches!(mode.trim(), "staging" | "insecure")
        {
            return Err(EnvGateError::DebugOnlyFlagInRelease("TENANT_TEE_TLS_MODE"));
        }

        if let Some(mode) = lookup("TENANT_CADDY_TLS_MODE")
            && mode.trim().eq_ignore_ascii_case("internal")
        {
            return Err(EnvGateError::DebugOnlyFlagInRelease(
                "TENANT_CADDY_TLS_MODE",
            ));
        }

        // Widening tenant egress to internal endpoints is a deliberate,
        // audited operator opt-out (M-4), but it must never ride into a
        // release build implicitly: it requires a second explicit production
        // acknowledgment, mirroring CAP_ALLOW_PRODUCTION_ACME.
        let production_internal_egress_allowed = lookup(CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS)
            .is_some_and(|value| flag_is_truthy(&value));
        if lookup(CAP_EGRESS_ALLOW_INTERNAL_HOSTS).is_some_and(|value| flag_is_truthy(&value))
            && !production_internal_egress_allowed
        {
            return Err(EnvGateError::InternalEgressWithoutExplicitAllow(
                CAP_EGRESS_ALLOW_INTERNAL_HOSTS,
            ));
        }

        // A bare `*` in COSIGN_REGISTRY_ALLOWED_HOSTS forwards the platform
        // registry credentials to every tenant-chosen registry host — the
        // exact #225 leak as an explicit opt-in. Same bar as
        // CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS: it must never ride into a
        // release build implicitly, so it requires a second explicit
        // production acknowledgment. The gate only matters when a credential
        // exists to forward (Codex review on #243, P2): with no
        // COSIGN_REGISTRY_* credential configured the wildcard is inert —
        // nothing is ever attached — so deployments that stage the allowlist
        // before enabling credentials must not be startup-fatal.
        let production_all_hosts_allowed =
            lookup("COSIGN_REGISTRY_ALLOW_ALL_HOSTS").is_some_and(|value| flag_is_truthy(&value));
        let cosign_credential = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        let registry_credentials_configured = cosign_credential("COSIGN_REGISTRY_BEARER_TOKEN")
            .is_some()
            || (cosign_credential("COSIGN_REGISTRY_USERNAME").is_some()
                && cosign_credential("COSIGN_REGISTRY_PASSWORD").is_some());
        if lookup("COSIGN_REGISTRY_ALLOWED_HOSTS")
            .is_some_and(|raw| raw.split(',').any(|pattern| pattern.trim() == "*"))
            && registry_credentials_configured
            && !production_all_hosts_allowed
        {
            return Err(EnvGateError::AllHostsCosignRegistryWithoutExplicitAllow(
                "COSIGN_REGISTRY_ALLOWED_HOSTS",
            ));
        }

        let production_acme_allowed =
            lookup(CAP_ALLOW_PRODUCTION_ACME).is_some_and(|value| flag_is_truthy(&value));
        for acme_source_name in ["ACME_DIRECTORY_URL", "TENANT_CADDY_ACME_CA"] {
            // Empty/whitespace-only values are treated as unset, matching
            // the runtime config path (env_nonempty): a manifest that
            // defines the var empty selects the signed-release value or
            // default CA and must not trip the https gate.
            if let Some(value) = lookup(acme_source_name).filter(|v| !v.trim().is_empty()) {
                validate_acme_directory_url(
                    acme_source_name,
                    &value,
                    production_acme_allowed,
                    false,
                )?;
                // Codex P1 (cap#165): TENANT_CADDY_ACME_CA is interpolated
                // verbatim into tenant Caddyfiles. Url::parse scheme checks
                // (and prefix-only checks) are NOT the renderer's
                // predicate — `HTTPS://`, `;`, braces, quotes, tabs, and
                // non-ASCII all parse as https but fail rendering. Apply
                // the engine's exact validator so the value can never be
                // accepted here while every ACME-mode render fails.
                // ACME_DIRECTORY_URL keeps parsed-scheme semantics — the
                // API's own ACME client consumes it via Url::parse only.
                // Release builds only, matching the https gate's debug
                // exemption for local cleartext directories.
                if acme_source_name == "TENANT_CADDY_ACME_CA"
                    && !debug_assertions
                    && enclava_engine::manifest::ingress::validate_https_url(value.trim()).is_err()
                {
                    return Err(EnvGateError::NonCanonicalAcmeUrl(acme_source_name));
                }
            }
        }

        let api_key_pepper_present = lookup("API_KEY_HMAC_PEPPER")
            .is_some_and(|v| !v.trim().is_empty())
            || lookup("API_KEY_HMAC_PEPPER_BASE64").is_some_and(|v| !v.trim().is_empty());
        if !api_key_pepper_present {
            return Err(EnvGateError::MissingRequired("API_KEY_HMAC_PEPPER"));
        }

        match lookup("TRUSTEE_POLICY_READ_AVAILABLE") {
            Some(value) if flag_is_truthy(&value) => {}
            _ => {
                return Err(EnvGateError::MissingRequired(
                    "TRUSTEE_POLICY_READ_AVAILABLE",
                ));
            }
        }

        if let Some(value) = lookup("TRUSTEE_KBS_URL")
            && http_scheme(&value)
        {
            return Err(EnvGateError::DebugOnlyFlagInRelease("TRUSTEE_KBS_URL"));
        }

        // The trustee attestation-verify bearer token must never transit
        // cleartext. Unlike PLATFORM_SIGNING_SERVICE_URL there is no
        // cluster-internal http:// carve-out: the deployed cap-api manifest
        // fronts the Trustee verify endpoint with https
        // (enclava-ops-manifests platform/workloads/cap-api.yaml).
        if let Some(value) = lookup("TRUSTEE_ATTESTATION_VERIFY_URL")
            && http_scheme(&value)
        {
            return Err(EnvGateError::DebugOnlyFlagInRelease(
                "TRUSTEE_ATTESTATION_VERIFY_URL",
            ));
        }

        // The signing-service bearer token must never transit cleartext
        // off-cluster. Scheme comes from the parsed URL (case-insensitive:
        // `HTTP://` must not slip a prefix check). The same loopback /
        // cluster-internal `.svc` carve-out as SigningServiceClient applies:
        // the ops manifests front the service with an in-cluster
        // http://*.svc.cluster.local URL (platform/workloads/cap-api.yaml).
        if let Some(value) = lookup("PLATFORM_SIGNING_SERVICE_URL")
            && http_scheme(&value)
            && !signing_url_http_host_allowed(&value)
        {
            return Err(EnvGateError::DebugOnlyFlagInRelease(
                "PLATFORM_SIGNING_SERVICE_URL",
            ));
        }
    }

    // Surface the armed opt-out at startup, before the first internal host
    // is accepted: the per-host audit log only fires on tenant submissions.
    if lookup(CAP_EGRESS_ALLOW_INTERNAL_HOSTS).is_some_and(|value| flag_is_truthy(&value)) {
        let production_ack_armed = lookup(CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS)
            .is_some_and(|value| flag_is_truthy(&value));
        tracing::warn!(
            flag = CAP_EGRESS_ALLOW_INTERNAL_HOSTS,
            production_ack = production_ack_armed,
            "tenant egress to internal endpoints is ENABLED for this process"
        );
    }

    Ok(())
}

/// True when `value` parses as an https:// URL. Parsing makes the scheme
/// check case-insensitive (`HTTPS://` normalizes to `https`).
fn https_scheme(value: &str) -> bool {
    reqwest::Url::parse(value.trim()).is_ok_and(|url| url.scheme() == "https")
}

/// True when `value` parses as an http:// URL (any host). Parsing makes the
/// scheme check case-insensitive (`HTTP://` normalizes to `http`).
fn http_scheme(value: &str) -> bool {
    reqwest::Url::parse(value.trim()).is_ok_and(|url| url.scheme() == "http")
}

/// True when an http:// signing-service URL targets a loopback or
/// cluster-internal `.svc` host (same carve-out as SigningServiceClient);
/// non-http URLs are `true` here — the `http_scheme()` check rejects the
/// cleartext cases that matter.
fn signing_url_http_host_allowed(value: &str) -> bool {
    match reqwest::Url::parse(value.trim()) {
        Ok(url) if url.scheme() == "http" => {
            crate::signing_service::plain_http_host_allowed(url.host_str())
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn ok_required() -> HashMap<&'static str, &'static str> {
        let mut m = HashMap::new();
        m.insert("API_KEY_HMAC_PEPPER", "01234567890123456789012345678901");
        m.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        m
    }

    fn run(env: HashMap<&'static str, &'static str>, debug: bool) -> Result<(), EnvGateError> {
        enforce_with(debug, |k| env.get(k).map(|v| v.to_string()))
    }

    #[test]
    fn release_rejects_skip_cosign_verify() {
        let mut env = ok_required();
        env.insert("SKIP_COSIGN_VERIFY", "1");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("SKIP_COSIGN_VERIFY")
        ));
    }

    #[test]
    fn release_rejects_disabled_edge_reconciliation() {
        let mut env = ok_required();
        env.insert("CAP_DISABLE_EDGE_RECONCILIATION", "true");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("CAP_DISABLE_EDGE_RECONCILIATION")
        ));
    }

    #[test]
    fn release_rejects_tee_accept_invalid_certs() {
        for flag in [
            "TENANT_TEE_ACCEPT_INVALID_CERTS",
            "ENCLAVA_TEE_ACCEPT_INVALID_CERTS",
        ] {
            let mut env = ok_required();
            env.insert(flag, "true");
            assert!(run(env, false).is_err(), "{flag} should be rejected");
        }
    }

    #[test]
    fn release_rejects_insecure_tee_tls_mode() {
        let mut env = ok_required();
        env.insert("TENANT_TEE_TLS_MODE", "insecure");
        assert!(run(env, false).is_err());
    }

    #[test]
    fn release_treats_empty_optional_acme_overrides_as_unset() {
        // Codex P2: an empty/whitespace-only optional ACME var must not
        // trip the https gate — the runtime path (env_nonempty) treats it
        // as unset and would select the signed-release value / default.
        for value in ["", "  \t"] {
            for name in ["ACME_DIRECTORY_URL", "TENANT_CADDY_ACME_CA"] {
                let mut env = ok_required();
                env.insert(name, value);
                run(env, false).expect("empty optional ACME value must pass the release gate");
            }
        }
        // But a real cleartext value is still rejected.
        let mut env = ok_required();
        env.insert("ACME_DIRECTORY_URL", "http://pebble.example:14000/dir");
        assert!(run(env, false).is_err());
    }

    #[test]
    fn release_rejects_internal_caddy_tls_mode() {
        let mut env = ok_required();
        env.insert("TENANT_CADDY_TLS_MODE", "internal");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("TENANT_CADDY_TLS_MODE")
        ));
    }

    #[test]
    fn debug_allows_debug_only_flags() {
        let mut env = ok_required();
        env.insert("SKIP_COSIGN_VERIFY", "1");
        env.insert("ALLOW_EPHEMERAL_KEYS", "1");
        env.insert("CAP_DISABLE_EDGE_RECONCILIATION", "true");
        run(env, true).expect("debug build should permit dev flags");
    }

    #[test]
    fn debug_core_allows_no_hosted_secret() {
        let env = HashMap::new();
        run(env, true).expect("core debug mode should not require hosted-service secrets");
    }

    #[test]
    fn release_requires_api_key_hmac_pepper() {
        let mut env = ok_required();
        env.remove("API_KEY_HMAC_PEPPER");
        assert!(matches!(
            run(env, false).unwrap_err(),
            EnvGateError::MissingRequired("API_KEY_HMAC_PEPPER")
        ));
    }

    #[test]
    fn release_accepts_api_key_hmac_pepper_base64() {
        let mut env = ok_required();
        env.remove("API_KEY_HMAC_PEPPER");
        env.insert(
            "API_KEY_HMAC_PEPPER_BASE64",
            "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=",
        );
        run(env, false).expect("base64 pepper should satisfy release gate");
    }

    #[test]
    fn falsy_debug_only_flag_is_allowed() {
        let mut env = ok_required();
        env.insert("SKIP_COSIGN_VERIFY", "0");
        run(env, false).expect("falsy flag should not trip the gate");
    }

    #[test]
    fn release_requires_trustee_policy_read_available() {
        let mut env = ok_required();
        env.remove("TRUSTEE_POLICY_READ_AVAILABLE");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::MissingRequired("TRUSTEE_POLICY_READ_AVAILABLE")
        ));
    }

    #[test]
    fn release_rejects_legacy_bootstrap_script() {
        let mut env = ok_required();
        env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        env.insert("LEGACY_BOOTSTRAP_SCRIPT", "true");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("LEGACY_BOOTSTRAP_SCRIPT")
        ));
    }

    #[test]
    fn release_rejects_http_kbs_url() {
        let mut env = ok_required();
        env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        env.insert("TRUSTEE_KBS_URL", "http://kbs.example.test:8080");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("TRUSTEE_KBS_URL")
        ));
    }

    #[test]
    fn release_rejects_http_trustee_attestation_verify_url() {
        let mut env = ok_required();
        env.insert(
            "TRUSTEE_ATTESTATION_VERIFY_URL",
            "http://kbs.example.test:8080/kbs/v0/attestation/verify",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("TRUSTEE_ATTESTATION_VERIFY_URL")
        ));
    }

    #[test]
    fn release_rejects_case_insensitive_http_trustee_attestation_verify_url() {
        // `HTTP://` must not slip a prefix check; the gate parses the URL so
        // the scheme normalizes to lowercase.
        let mut env = ok_required();
        env.insert(
            "TRUSTEE_ATTESTATION_VERIFY_URL",
            "HTTP://kbs.example.test:8080/kbs/v0/attestation/verify",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("TRUSTEE_ATTESTATION_VERIFY_URL")
        ));
    }

    #[test]
    fn release_allows_https_trustee_attestation_verify_url() {
        let mut env = ok_required();
        env.insert(
            "TRUSTEE_ATTESTATION_VERIFY_URL",
            "https://kbs-service.trustee-operator-system.svc.cluster.local:8080/kbs/v0/attestation/verify",
        );
        run(env, false).unwrap();
    }

    #[test]
    fn debug_allows_http_trustee_attestation_verify_url() {
        let mut env = ok_required();
        env.insert(
            "TRUSTEE_ATTESTATION_VERIFY_URL",
            "http://localhost:8080/kbs/v0/attestation/verify",
        );
        run(env, true).unwrap();
    }

    #[test]
    fn release_allows_cluster_internal_http_signing_service_url() {
        // The ops manifests front the signing service with an in-cluster
        // http://*.svc.cluster.local URL; it must pass the gate (the bearer
        // token never leaves the cluster network).
        for ok in [
            "http://signing-service.enclava-policy.svc.cluster.local:8080",
            "http://signing-service.enclava-policy.svc",
            "http://localhost:8080",
        ] {
            let mut env = ok_required();
            env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
            env.insert("PLATFORM_SIGNING_SERVICE_URL", ok);
            run(env, false).unwrap_or_else(|e| panic!("{ok} must be allowed: {e:?}"));
        }
        // A plain public http host still fails.
        let mut env = ok_required();
        env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        env.insert(
            "PLATFORM_SIGNING_SERVICE_URL",
            "http://signing.example.test",
        );
        assert!(run(env, false).is_err());
    }

    #[test]
    fn release_rejects_http_signing_service_url() {
        let mut env = ok_required();
        env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        env.insert(
            "PLATFORM_SIGNING_SERVICE_URL",
            "http://signing.example.test",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("PLATFORM_SIGNING_SERVICE_URL")
        ));

        // Case-insensitive scheme: `HTTP://` must not slip a prefix check.
        let mut env = ok_required();
        env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        env.insert(
            "PLATFORM_SIGNING_SERVICE_URL",
            "HTTP://signing.example.test",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::DebugOnlyFlagInRelease("PLATFORM_SIGNING_SERVICE_URL")
        ));

        let mut env = ok_required();
        env.insert("TRUSTEE_POLICY_READ_AVAILABLE", "true");
        env.insert(
            "PLATFORM_SIGNING_SERVICE_URL",
            "https://signing.example.test",
        );
        assert!(run(env, false).is_ok());
    }

    #[test]
    fn release_rejects_internal_egress_flag_without_explicit_allow() {
        let mut env = ok_required();
        env.insert("CAP_EGRESS_ALLOW_INTERNAL_HOSTS", "true");
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::InternalEgressWithoutExplicitAllow("CAP_EGRESS_ALLOW_INTERNAL_HOSTS")
        ));
    }

    #[test]
    fn release_allows_internal_egress_flag_with_explicit_allow() {
        let mut env = ok_required();
        env.insert("CAP_EGRESS_ALLOW_INTERNAL_HOSTS", "true");
        env.insert("CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS", "true");
        run(env, false).expect("explicit production opt-in should pass the gate");
    }

    #[test]
    fn falsy_internal_egress_flag_needs_no_allow() {
        let mut env = ok_required();
        env.insert("CAP_EGRESS_ALLOW_INTERNAL_HOSTS", "0");
        env.insert("CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS", "false");
        run(env, false).expect("falsy flags should not trip the gate");
    }

    #[test]
    fn release_non_truthy_internal_egress_acks_are_rejected() {
        for ack in ["false", "0", "no", "", "True", "off"] {
            let mut env = ok_required();
            env.insert("CAP_EGRESS_ALLOW_INTERNAL_HOSTS", "true");
            env.insert("CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS", ack);
            let err = run(env.clone(), false).unwrap_err();
            assert!(
                matches!(err, EnvGateError::InternalEgressWithoutExplicitAllow(_)),
                "ack {ack:?} must not satisfy the production gate"
            );
        }
    }

    #[test]
    fn release_truthy_internal_egress_acks_are_accepted() {
        // The same truthy spellings `internal_egress_allowlist_enabled` accepts
        // via the shared `flag_is_truthy` helper; drift between the two would
        // arm internal egress without tripping the startup gate.
        for ack in ["1", "true", "TRUE", "yes", "YES", " true "] {
            let mut env = ok_required();
            env.insert("CAP_EGRESS_ALLOW_INTERNAL_HOSTS", "true");
            env.insert("CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS", ack);
            run(env, false).unwrap_or_else(|e| panic!("ack {ack:?} must pass: {e:?}"));
        }
    }

    #[test]
    fn debug_allows_internal_egress_flag_without_allow() {
        let mut env = ok_required();
        env.insert("CAP_EGRESS_ALLOW_INTERNAL_HOSTS", "true");
        run(env, true).expect("debug build should permit the internal-egress opt-out");
    }

    #[test]
    fn release_rejects_bare_wildcard_cosign_hosts_without_explicit_allow() {
        // A bare `*` sends the platform registry credentials to every
        // tenant-chosen registry host (the #225 leak as an opt-in); same
        // second-acknowledgment bar as CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS.
        // Credentials present (Codex review on #243, P2): only then can the
        // wildcard forward anything.
        for value in ["*", "ghcr.io, *", " * "] {
            let mut env = ok_required();
            env.insert("COSIGN_REGISTRY_ALLOWED_HOSTS", value);
            env.insert("COSIGN_REGISTRY_USERNAME", "cap-bot");
            env.insert("COSIGN_REGISTRY_PASSWORD", "ghp_example");
            let err = run(env, false).unwrap_err();
            assert!(
                matches!(
                    err,
                    EnvGateError::AllHostsCosignRegistryWithoutExplicitAllow(
                        "COSIGN_REGISTRY_ALLOWED_HOSTS"
                    )
                ),
                "{value:?} must require the production opt-in"
            );
        }
    }

    #[test]
    fn release_allows_bare_wildcard_cosign_hosts_without_credentials() {
        // Codex review on #243, P2: with no COSIGN_REGISTRY_* credential
        // configured the wildcard is inert — nothing is ever forwarded — so
        // staging the allowlist before enabling credentials must not demand
        // the production acknowledgment.
        let mut env = ok_required();
        env.insert("COSIGN_REGISTRY_ALLOWED_HOSTS", "*");
        run(env, false).expect("inert wildcard must not trip the production gate");
    }

    #[test]
    fn release_allows_bare_wildcard_with_incomplete_basic_credentials() {
        // An incomplete basic pair attaches no credential (see
        // `incomplete_basic_pair_error` in cosign.rs), so the wildcard stays
        // inert for this gate; the pair itself is a separate startup error.
        let mut env = ok_required();
        env.insert("COSIGN_REGISTRY_ALLOWED_HOSTS", "*");
        env.insert("COSIGN_REGISTRY_USERNAME", "cap-bot");
        run(env, false).expect("incomplete pair forwards nothing; wildcard is inert");
    }

    #[test]
    fn release_allows_bare_wildcard_cosign_hosts_with_explicit_allow() {
        let mut env = ok_required();
        env.insert("COSIGN_REGISTRY_ALLOWED_HOSTS", "*");
        env.insert("COSIGN_REGISTRY_ALLOW_ALL_HOSTS", "true");
        run(env, false).expect("explicit production opt-in should pass the gate");
    }

    #[test]
    fn release_allows_scoped_cosign_hosts_without_allow() {
        let mut env = ok_required();
        env.insert("COSIGN_REGISTRY_ALLOWED_HOSTS", "ghcr.io,*.corp.example");
        run(env, false).expect("scoped patterns must not trip the production gate");
    }

    #[test]
    fn debug_allows_bare_wildcard_cosign_hosts_without_allow() {
        let mut env = ok_required();
        env.insert("COSIGN_REGISTRY_ALLOWED_HOSTS", "*");
        run(env, true).expect("debug build should permit the all-hosts opt-out");
    }

    #[test]
    fn release_rejects_production_acme_without_explicit_allow() {
        let mut env = ok_required();
        env.insert(
            "ACME_DIRECTORY_URL",
            "https://acme-v02.api.letsencrypt.org/directory",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::ProductionAcmeWithoutExplicitAllow("ACME_DIRECTORY_URL")
        ));
    }

    #[test]
    fn release_rejects_production_tenant_caddy_acme_without_explicit_allow() {
        let mut env = ok_required();
        env.insert(
            "TENANT_CADDY_ACME_CA",
            "https://acme-v02.api.letsencrypt.org/directory",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::ProductionAcmeWithoutExplicitAllow("TENANT_CADDY_ACME_CA")
        ));
    }

    #[test]
    fn release_allows_staging_acme() {
        let mut env = ok_required();
        env.insert(
            "ACME_DIRECTORY_URL",
            "https://acme-staging-v02.api.letsencrypt.org/directory",
        );
        env.insert(
            "TENANT_CADDY_ACME_CA",
            "https://acme-staging-v02.api.letsencrypt.org/directory",
        );
        run(env, false).expect("staging ACME should be allowed by default");
    }

    #[test]
    fn release_allows_production_acme_with_explicit_allow() {
        let mut env = ok_required();
        env.insert("CAP_ALLOW_PRODUCTION_ACME", "true");
        env.insert(
            "ACME_DIRECTORY_URL",
            "https://acme-v02.api.letsencrypt.org/directory",
        );
        env.insert(
            "TENANT_CADDY_ACME_CA",
            "https://acme-v02.api.letsencrypt.org/directory",
        );
        run(env, false).expect("explicit production ACME override should be allowed");
    }

    #[test]
    fn release_rejects_uppercase_scheme_tenant_caddy_acme_ca() {
        // Codex P1 (cap#165): HTTPS:// parses with scheme https (the
        // cleartext gate passes), but the value is interpolated verbatim
        // into tenant Caddyfiles whose renderer requires the literal
        // lowercase prefix — release builds must refuse it up front.
        let mut env = ok_required();
        env.insert(
            "TENANT_CADDY_ACME_CA",
            "HTTPS://acme-staging-v02.api.letsencrypt.org/directory",
        );
        let err = run(env, false).unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::NonCanonicalAcmeUrl("TENANT_CADDY_ACME_CA")
        ));
        // The gate applies the renderer's full predicate, not just a
        // prefix check: URL-parseable but unrenderable values too.
        for bad in [
            "https://acme-staging-v02.api.letsencrypt.org/directory;extra",
            "https://acme-staging-v02.api.letsencrypt.org/dir{x}",
        ] {
            let mut env = ok_required();
            env.insert("TENANT_CADDY_ACME_CA", bad);
            assert!(
                matches!(
                    run(env, false).unwrap_err(),
                    EnvGateError::NonCanonicalAcmeUrl(_)
                ),
                "unrenderable {bad:?} must be rejected"
            );
        }
        // ACME_DIRECTORY_URL keeps parsed-scheme semantics (consumed via
        // Url::parse by the API's own ACME client): HTTPS:// stays valid.
        let mut env = ok_required();
        env.insert(
            "ACME_DIRECTORY_URL",
            "HTTPS://acme-staging-v02.api.letsencrypt.org/directory",
        );
        assert!(run(env, false).is_ok());
        // Debug builds are exempt, matching the cleartext exemption.
        let mut env = ok_required();
        env.insert(
            "TENANT_CADDY_ACME_CA",
            "HTTPS://acme-staging-v02.api.letsencrypt.org/directory",
        );
        assert!(run(env, true).is_ok());
    }

    #[test]
    fn release_rejects_cleartext_acme_directory_urls() {
        for name in ["ACME_DIRECTORY_URL", "TENANT_CADDY_ACME_CA"] {
            let mut env = ok_required();
            env.insert(
                name,
                "http://acme-staging-v02.api.letsencrypt.org/directory",
            );
            let err = run(env, false).unwrap_err();
            assert!(
                matches!(err, EnvGateError::CleartextAcmeUrl(rejected) if rejected == name),
                "{name} http URL must be rejected in release builds"
            );

            // Scheme parsing is case-insensitive: HTTP:// must not slip a
            // prefix-shaped check.
            let mut env = ok_required();
            env.insert(
                name,
                "HTTP://acme-staging-v02.api.letsencrypt.org/directory",
            );
            assert!(matches!(
                run(env, false).unwrap_err(),
                EnvGateError::CleartextAcmeUrl(_)
            ));
        }
    }

    #[test]
    fn debug_builds_allow_cleartext_acme_directory() {
        // `load_acme_config` calls `ensure_acme_directory_allowed` in every
        // build; under `cargo test` (debug profile) a local cleartext ACME
        // directory (e.g. pebble) must pass so dev setups keep working. The
        // release behavior is pinned by
        // `release_rejects_cleartext_acme_directory_urls` above.
        ensure_acme_directory_allowed("ACME_DIRECTORY_URL", "http://127.0.0.1:14000/dir")
            .expect("debug builds must allow cleartext ACME directories");
        // The Let's Encrypt production gate still applies in debug builds.
        let err = ensure_acme_directory_allowed(
            "ACME_DIRECTORY_URL",
            "https://acme-v02.api.letsencrypt.org/directory",
        )
        .unwrap_err();
        assert!(matches!(
            err,
            EnvGateError::ProductionAcmeWithoutExplicitAllow(_)
        ));
    }
}
