//! Ingress ConfigMap: Caddyfile rendering with CAP routes.
//!
//! Generates the tenant-ingress ConfigMap containing a Caddyfile that:
//! - Terminates TLS inside the TEE via ACME TLS-ALPN-01
//! - Routes attestation + ownership endpoints to the proxy (8081)
//! - Routes /.well-known/confidential/* to the proxy (CAP-specific)
//! - Routes everything else to the app container, with the client address
//!   headers set by the ingress
//!
//! Per Phase 4 mitigations: every value interpolated into the rendered
//! Caddyfile is either a constant or runs through a strict validator first
//! (FQDN / URL / numeric port). The renderer never performs raw
//! `format!("{user_input}")` of caller-supplied strings; that closes the
//! Caddyfile-injection vector flagged in the security review.

use enclava_common::app_health::{APP_HEALTH_REPORT_PATH, APP_HEALTH_REPORT_SOCKET};
use enclava_common::validate::{ValidateError, validate_fqdn};
use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use std::collections::BTreeMap;

use super::containers::{
    CADDY_ACME_TLS_PORT, CADDY_INTERNAL_RUNTIME_PATH, CADDY_INTERNAL_TLS_PORT,
    ENCLAVA_LOG_RELAY_PORT,
};
use crate::types::{CaddyTlsMode, ConfidentialApp};

/// Name of the ConfigMap a pod mounts its Caddyfile from. The listener that
/// accepts the PROXY protocol has a name of its own, so the pod template says
/// which listener its pods run, whatever else was or was not written.
pub fn configmap_name(app_name: &str, accepts_proxy_protocol: bool) -> String {
    let suffix = if accepts_proxy_protocol { "-proxy" } else { "" };
    format!("{app_name}-tenant-ingress{suffix}")
}

const BROKER_CERT_PATH: &str = "/run/enclava/caddy-runtime/certificates/tls.crt";
const BROKER_KEY_PATH: &str = "/run/enclava/caddy-runtime/certificates/tls.key";

#[derive(Debug, thiserror::Error)]
pub enum IngressRenderError {
    #[error("invalid hostname for Caddyfile: {0}")]
    InvalidHostname(#[from] ValidateError),
    #[error("invalid ACME CA URL: {0}")]
    InvalidAcmeUrl(String),
    #[error("invalid ACME contact email: {0}")]
    InvalidEmail(String),
    #[error("invalid PROXY protocol source range: {0}")]
    InvalidProxySource(String),
}

/// Validated inputs ready to be rendered into a Caddyfile.
struct CaddyfileSpec {
    hosts: Vec<String>,
    app_port: u16,
    acme_ca: String,
    tls_mode: CaddyTlsMode,
    contact_email: String,
    app_health_route: bool,
    proxy_protocol: Option<Vec<String>>,
    /// Whether the routes to the app set the headers that name the client.
    client_headers: bool,
}

impl CaddyfileSpec {
    fn from_app(app: &ConfidentialApp) -> Result<Self, IngressRenderError> {
        Self::from_app_with_retiring_hosts(app, &[])
    }

    /// Dual-host render entry (cap#436 follow-up): `extra_retiring_hosts`
    /// are caller-supplied retiring domains joined onto the app model's own
    /// marker-sourced list. The custom-domain verify path passes the
    /// in-flight swap's outgoing domain here — its marker is inserted only
    /// after the re-apply, in the same request's transaction, so the model
    /// cannot carry it yet. Every host, model-sourced or extra, runs the
    /// same validate_fqdn as platform/custom and is deduped against the
    /// already-collected hosts; the list is never empty (platform always
    /// qualifies).
    fn from_app_with_retiring_hosts(
        app: &ConfidentialApp,
        extra_retiring_hosts: &[String],
    ) -> Result<Self, IngressRenderError> {
        let mut hosts: Vec<String> = Vec::new();
        let primary = app.domain.platform_domain.as_str();
        if !primary.is_empty() {
            validate_fqdn(primary)?;
            hosts.push(primary.to_string());
        }
        if let Some(custom) = app.domain.custom_domain.as_deref()
            && !custom.is_empty()
            && !hosts.iter().any(|h| h.as_str() == custom)
        {
            validate_fqdn(custom)?;
            hosts.push(custom.to_string());
        }
        if hosts.is_empty() {
            // Fall back to whatever primary_domain resolves to so we still emit
            // a well-formed Caddyfile -- validate_fqdn will catch bad input.
            let domain = app.primary_domain().to_string();
            validate_fqdn(&domain)?;
            hosts.push(domain);
        }
        for retiring in app.domain.retiring_hosts.iter().chain(extra_retiring_hosts) {
            if retiring.is_empty() || hosts.iter().any(|h| h.as_str() == retiring.as_str()) {
                continue;
            }
            validate_fqdn(retiring)?;
            hosts.push(retiring.clone());
        }
        let app_port = app.primary_container().and_then(|c| c.port).unwrap_or(8080);
        let acme_ca = app.attestation.acme_ca_url.trim().to_string();
        if app.attestation.caddy_tls_mode == CaddyTlsMode::Acme {
            validate_https_url(&acme_ca)?;
        }
        let contact_email = "infra@enclava.dev".to_string();
        validate_email(&contact_email)?;
        let proxy_protocol = app
            .attestation
            .ingress_proxy_protocol
            .accept()
            .map(<[String]>::to_vec);
        for range in proxy_protocol.iter().flatten() {
            validate_proxy_source_cidr(range)?;
        }
        Ok(Self {
            hosts,
            app_port,
            acme_ca,
            tls_mode: app.attestation.caddy_tls_mode,
            contact_email,
            app_health_route: app.health_check.is_some()
                && !app
                    .workload_artifact_binding
                    .as_ref()
                    .is_some_and(|binding| binding.omit_app_health_claim),
            proxy_protocol,
            client_headers: true,
        })
    }
}

/// Caddyfile ACME CA URL predicate — the SINGLE source of truth shared by
/// every acceptance point (API/CLI release validators, env gate) so a
/// release can never be accepted and persisted whose ACME URL the
/// renderer would later reject (Codex P1, cap#165: a value that passes
/// Url::parse but fails here strands the deployment above its last
/// working override once the high-water mark advances).
pub fn validate_https_url(url: &str) -> Result<(), IngressRenderError> {
    if !url.starts_with("https://") {
        return Err(IngressRenderError::InvalidAcmeUrl(
            "must start with https://".to_string(),
        ));
    }
    if url.bytes().any(|b| {
        b == b'\n'
            || b == b'\r'
            || b == b' '
            || b == b'\t'
            || b == 0
            || b == b'`'
            || b == b'"'
            || b == b'\''
            || b == b'{'
            || b == b'}'
            || b == b';'
    }) {
        return Err(IngressRenderError::InvalidAcmeUrl(
            "contains forbidden character".to_string(),
        ));
    }
    if !url.is_ascii() {
        return Err(IngressRenderError::InvalidAcmeUrl("must be ASCII".into()));
    }
    Ok(())
}

/// One `address/prefix` range trusted to name the client address. `/0` is
/// refused: it would let every peer choose the address the app sees.
pub fn validate_proxy_source_cidr(range: &str) -> Result<(), IngressRenderError> {
    let valid = range.split_once('/').is_some_and(|(address, prefix)| {
        let max = match address.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => 32,
            Ok(std::net::IpAddr::V6(_)) => 128,
            Err(_) => return false,
        };
        prefix.bytes().all(|b| b.is_ascii_digit())
            && prefix.parse::<u8>().is_ok_and(|p| (1..=max).contains(&p))
    });
    if !valid {
        return Err(IngressRenderError::InvalidProxySource(range.to_string()));
    }
    Ok(())
}

fn validate_email(s: &str) -> Result<(), IngressRenderError> {
    if !s.is_ascii() {
        return Err(IngressRenderError::InvalidEmail("must be ASCII".into()));
    }
    if s.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b == 0
            || b == b'`'
            || b == b'\''
            || b == b'"'
            || b == b'{'
            || b == b'}'
            || b == b';'
    }) {
        return Err(IngressRenderError::InvalidEmail(
            "contains forbidden character".into(),
        ));
    }
    let mut parts = s.splitn(2, '@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if local.is_empty() || domain.is_empty() {
        return Err(IngressRenderError::InvalidEmail(
            "must contain a local and domain part".into(),
        ));
    }
    validate_fqdn(domain).map_err(IngressRenderError::InvalidHostname)?;
    Ok(())
}

/// Generate the tenant-ingress ConfigMap with the rendered Caddyfile.
pub fn generate_ingress_configmap(app: &ConfidentialApp) -> ConfigMap {
    generate_ingress_configmap_with_retiring_hosts(app, &[])
}

/// Dual-host ConfigMap entry (cap#436 follow-up): the tenant-ingress
/// ConfigMap with the Caddyfile rendered from the app model's retiring
/// domains plus caller-supplied extras (the custom-domain verify path's
/// in-flight outgoing domain — its marker is inserted only after this
/// re-apply). See [`CaddyfileSpec::from_app_with_retiring_hosts`].
pub fn generate_ingress_configmap_with_retiring_hosts(
    app: &ConfidentialApp,
    extra_retiring_hosts: &[String],
) -> ConfigMap {
    // We expose the infallible name in keeping with the rest of the manifest
    // builders. Validation failures here mean the app object never should
    // have been built — they indicate a bug, not a user error — so we panic
    // with a clear message that's always caught in tests.
    let caddyfile = render_caddyfile_with_retiring_hosts(app, extra_retiring_hosts)
        .expect("Caddyfile inputs must validate before manifest generation");
    ingress_configmap(app, caddyfile)
}

fn ingress_configmap(app: &ConfidentialApp, caddyfile: String) -> ConfigMap {
    let mut labels = BTreeMap::new();
    labels.insert(
        "app.kubernetes.io/managed-by".to_string(),
        "enclava-platform".to_string(),
    );
    labels.insert("app".to_string(), app.name.clone());

    let mut data = BTreeMap::new();
    data.insert("Caddyfile".to_string(), caddyfile);

    ConfigMap {
        metadata: ObjectMeta {
            name: Some(configmap_name(
                &app.name,
                app.attestation.ingress_proxy_protocol.accept().is_some(),
            )),
            namespace: Some(app.namespace.clone()),
            labels: Some(labels),
            ..Default::default()
        },
        data: Some(data),
        ..Default::default()
    }
}

/// The tenant-ingress ConfigMap without the client address headers on the
/// app's routes, byte for byte as rendered before they were added. A
/// deployment job accepted before then renders this, so that every attempt of
/// one job produces the same manifest hash.
pub fn generate_ingress_configmap_without_client_headers(app: &ConfidentialApp) -> ConfigMap {
    let mut spec = CaddyfileSpec::from_app(app)
        .expect("Caddyfile inputs must validate before manifest generation");
    spec.client_headers = false;
    ingress_configmap(app, render_caddyfile_from_spec(&spec))
}

/// Render the Caddyfile for a confidential app via a structured builder.
///
/// Only validated inputs reach the writer; constants are inlined.
pub fn render_caddyfile(app: &ConfidentialApp) -> Result<String, IngressRenderError> {
    let spec = CaddyfileSpec::from_app(app)?;
    Ok(render_caddyfile_from_spec(&spec))
}

/// Dual-host render entry (cap#436 follow-up): render the Caddyfile with
/// the app model's retiring domains plus caller-supplied extras. See
/// [`CaddyfileSpec::from_app_with_retiring_hosts`].
pub fn render_caddyfile_with_retiring_hosts(
    app: &ConfidentialApp,
    extra_retiring_hosts: &[String],
) -> Result<String, IngressRenderError> {
    let spec = CaddyfileSpec::from_app_with_retiring_hosts(app, extra_retiring_hosts)?;
    Ok(render_caddyfile_from_spec(&spec))
}

fn render_caddyfile_from_spec(spec: &CaddyfileSpec) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  admin off\n");
    // Broker mode restarts caddy to pick up renewed certificates; Caddy's
    // default shutdown drain is eternal, so one long-lived request must not
    // hold that restart open.
    if spec.tls_mode == CaddyTlsMode::Dns01Broker {
        out.push_str("  grace_period 10s\n");
    }
    out.push_str("  persist_config off\n");
    out.push_str("  auto_https disable_redirects\n");
    out.push_str("  email ");
    out.push_str(&spec.contact_email);
    out.push('\n');
    out.push_str("  storage file_system ");
    match spec.tls_mode {
        CaddyTlsMode::Acme => {
            out.push_str(CADDY_INTERNAL_RUNTIME_PATH);
            out.push('\n');
        }
        CaddyTlsMode::Dns01Broker => {
            out.push_str(CADDY_INTERNAL_RUNTIME_PATH);
            out.push('\n');
        }
        CaddyTlsMode::Internal => {
            out.push_str(CADDY_INTERNAL_RUNTIME_PATH);
            out.push('\n');
        }
    }
    if let Some(ranges) = &spec.proxy_protocol {
        // The header is optional for the listed peers, so connections without
        // one (internal callers, an edge not yet sending it) keep working.
        // From any other peer Caddy discards the address (fallback policy
        // IGNORE); with no ranges that is every peer.
        out.push_str("  servers {\n");
        out.push_str("    listener_wrappers {\n");
        out.push_str("      proxy_protocol");
        // With no ranges there is no `allow` line and the listener trusts
        // nobody. That this fails closed was verified on Caddy 2.10.2, the
        // pinned image: a re-pin of the Caddy image must verify it again.
        if !ranges.is_empty() {
            out.push_str(" {\n        allow ");
            out.push_str(&ranges.join(" "));
            out.push_str("\n      }");
        }
        out.push_str("\n      tls\n");
        out.push_str("    }\n");
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    if spec.tls_mode == CaddyTlsMode::Internal {
        let hosts = spec
            .hosts
            .iter()
            .map(|host| format!("{host}:{CADDY_INTERNAL_TLS_PORT}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&hosts);
    } else {
        let hosts = spec
            .hosts
            .iter()
            .map(|host| format!("{host}:{CADDY_ACME_TLS_PORT}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&hosts);
    }
    out.push_str(" {\n");
    match spec.tls_mode {
        CaddyTlsMode::Acme => {
            // Phase 0/5: TLS-ALPN-01 only — DNS-01 / Cloudflare path is gone.
            // Caddy default ACME issuers cover ALPN; no per-app credentials needed.
            out.push_str("  tls {\n");
            out.push_str("    issuer acme {\n");
            out.push_str("      dir ");
            out.push_str(&spec.acme_ca);
            out.push('\n');
            out.push_str("      disable_http_challenge\n");
            out.push_str("    }\n");
            out.push_str("  }\n");
        }
        CaddyTlsMode::Dns01Broker => {
            out.push_str("  tls ");
            out.push_str(BROKER_CERT_PATH);
            out.push(' ');
            out.push_str(BROKER_KEY_PATH);
            out.push('\n');
        }
        CaddyTlsMode::Internal => {
            out.push_str("  tls internal\n");
        }
    }
    out.push_str("  @attestation-proxy path /v1/attestation /v1/attestation/* /unlock\n");
    out.push_str("  handle @attestation-proxy {\n");
    out.push_str("    reverse_proxy 127.0.0.1:8081\n");
    out.push_str("  }\n");
    out.push_str("  @encrypted-logs path /.well-known/confidential/logs\n");
    // The log relay runs only with log encryption. Without it the app may
    // listen on the relay's port, so this route is treated as an app route.
    push_port_route(
        &mut out,
        "handle @encrypted-logs",
        ENCLAVA_LOG_RELAY_PORT,
        spec.client_headers,
    );
    if spec.app_health_route {
        out.push_str("  @app-health path ");
        out.push_str(APP_HEALTH_REPORT_PATH);
        out.push('\n');
        out.push_str("  handle @app-health {\n");
        out.push_str("    reverse_proxy unix/");
        out.push_str(APP_HEALTH_REPORT_SOCKET);
        out.push('\n');
        out.push_str("  }\n");
    }
    out.push_str("  @confidential path /.well-known/confidential/*\n");
    out.push_str("  handle @confidential {\n");
    out.push_str("    reverse_proxy 127.0.0.1:8081\n");
    out.push_str("  }\n");
    for handle in ["handle /health", "handle"] {
        push_port_route(
            &mut out,
            handle,
            i32::from(spec.app_port),
            spec.client_headers,
        );
    }
    out.push_str("}\n");
    out
}

/// A route to a loopback port. On a route that can reach the app, the headers
/// that name the client are set by the ingress: `reverse_proxy` writes `X-Forwarded-For`
/// itself, and with `client_headers` these lines set `X-Real-IP` to the same
/// address and remove `Forwarded`. A request that names `X-Real-IP` in
/// `Connection` reaches the app without it.
///
/// They are `request_header` lines because the certificate reload wrapper,
/// whose bytes a signed agent policy pins, adds its own block to every
/// `reverse_proxy` line, so those lines must stay bare.
fn push_port_route(out: &mut String, handle: &str, port: i32, client_headers: bool) {
    out.push_str("  ");
    out.push_str(handle);
    out.push_str(" {\n");
    if client_headers {
        out.push_str("    request_header -Forwarded\n");
        out.push_str("    request_header X-Real-IP {remote_host}\n");
    }
    out.push_str("    reverse_proxy 127.0.0.1:");
    out.push_str(&port.to_string());
    out.push('\n');
    out.push_str("  }\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_email_rejects_injection() {
        for bad in [
            "user@host\n",
            "user@host;",
            "user`@host",
            "user@host}",
            "user@host{",
            "u s@h.com",
            "@host.com",
            "user@",
        ] {
            assert!(validate_email(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn validate_email_accepts_simple() {
        assert!(validate_email("infra@enclava.dev").is_ok());
    }

    #[test]
    fn only_broker_mode_bounds_the_shutdown_drain() {
        for (mode, bounded) in [
            (CaddyTlsMode::Dns01Broker, true),
            (CaddyTlsMode::Acme, false),
            (CaddyTlsMode::Internal, false),
        ] {
            let spec = CaddyfileSpec {
                app_health_route: false,
                hosts: vec!["app.example.com".to_string()],
                app_port: 8080,
                acme_ca: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
                tls_mode: mode,
                contact_email: "infra@enclava.dev".to_string(),
                proxy_protocol: None,
                client_headers: true,
            };
            assert_eq!(
                render_caddyfile_from_spec(&spec).contains("\n  grace_period 10s\n"),
                bounded,
                "{mode:?}"
            );
        }
    }

    #[test]
    fn validate_https_url_rejects_injection() {
        for bad in [
            "http://example.com",
            "https://example.com\n",
            "https://example.com;rm -rf",
            "https://example.com{",
            "https://example.com}",
            "https://example.com`",
            "https://example.com'",
            "https://example.com\"",
            "https://exámple.com",
        ] {
            assert!(
                validate_https_url(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }
}
