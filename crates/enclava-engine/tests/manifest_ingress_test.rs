use enclava_engine::manifest::ingress::{
    IngressRenderError, generate_ingress_configmap, generate_ingress_configmap_with_retiring_hosts,
    generate_ingress_configmap_without_client_headers, render_caddyfile,
    render_caddyfile_with_retiring_hosts,
};
use enclava_engine::testutil::sample_app;
use enclava_engine::types::{CaddyTlsMode, ProxyProtocol};

#[test]
fn ingress_configmap_name() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    assert_eq!(cm.metadata.name.as_deref(), Some("test-app-tenant-ingress"));
}

#[test]
fn ingress_configmap_namespace() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    assert_eq!(
        cm.metadata.namespace.as_deref(),
        Some("cap-test-org-test-app")
    );
}

#[test]
fn caddyfile_contains_domain() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev"));
}

#[test]
fn caddyfile_contains_app_port() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("127.0.0.1:3000"));
}

#[test]
fn caddyfile_uses_rootfs_tls_storage_path() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("storage file_system /run/enclava/caddy-runtime"));
}

#[test]
fn caddyfile_has_attestation_proxy_route() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("/v1/attestation"));
    assert!(caddyfile.contains("127.0.0.1:8081"));
}

#[test]
fn caddyfile_has_well_known_confidential_routes() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("/.well-known/confidential/*"));
    assert!(caddyfile.contains("/.well-known/confidential/logs"));
    assert!(caddyfile.contains("127.0.0.1:8082"));
}

#[test]
fn caddyfile_has_unlock_route() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("/unlock"));
}

#[test]
fn caddyfile_drops_dns01_cloudflare_path() {
    // Phase 0/5: DNS-01 / Cloudflare path is gone in favour of TLS-ALPN-01.
    // The Caddyfile must not reference Cloudflare or the env-supplied token.
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(!caddyfile.contains("dns cloudflare"));
    assert!(!caddyfile.contains("CF_API_TOKEN"));
}

#[test]
fn caddyfile_defaults_to_letsencrypt_production() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("dir https://acme-v02.api.letsencrypt.org/directory"));
    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev:10443"));
}

#[test]
fn caddyfile_acme_mode_disables_extra_caddy_runtime_surfaces() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("admin off"));
    assert!(caddyfile.contains("persist_config off"));
    assert!(caddyfile.contains("auto_https disable_redirects"));
}

#[test]
fn caddyfile_uses_configured_acme_ca() {
    let mut app = sample_app();
    app.attestation.acme_ca_url =
        "https://acme-staging-v02.api.letsencrypt.org/directory".to_string();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("dir https://acme-staging-v02.api.letsencrypt.org/directory"));
    assert!(caddyfile.contains(
        "issuer acme {\n      dir https://acme-staging-v02.api.letsencrypt.org/directory"
    ));
}

#[test]
fn caddyfile_dns01_broker_mode_uses_static_enclave_owned_certificate() {
    let mut app = sample_app();
    app.attestation.caddy_tls_mode = CaddyTlsMode::Dns01Broker;

    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();

    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev:10443"));
    assert!(caddyfile.contains(
        "tls /run/enclava/caddy-runtime/certificates/tls.crt /run/enclava/caddy-runtime/certificates/tls.key"
    ));
    assert!(!caddyfile.contains("issuer acme"));
    assert!(!caddyfile.contains("dns cloudflare"));
    assert!(!caddyfile.contains("CF_API_TOKEN"));
}

#[test]
fn caddyfile_internal_tls_mode_skips_acme() {
    let mut app = sample_app();
    app.attestation.caddy_tls_mode = CaddyTlsMode::Internal;
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("admin off"));
    assert!(caddyfile.contains("persist_config off"));
    assert!(caddyfile.contains("auto_https disable_redirects"));
    assert!(caddyfile.contains("storage file_system /run/enclava/caddy-runtime"));
    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev:10443"));
    assert!(caddyfile.contains("tls internal"));
    assert!(!caddyfile.contains(" ca https://"));
    assert!(!caddyfile.contains("issuer acme"));
}

#[test]
fn caddyfile_has_health_route() {
    let app = sample_app();
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("/health"));
}

#[test]
fn custom_domain_app_uses_custom_domain() {
    let mut app = sample_app();
    app.domain.custom_domain = Some("app.example.com".to_string());
    let cm = generate_ingress_configmap(&app);
    let data = cm.data.as_ref().unwrap();
    let caddyfile = data.get("Caddyfile").unwrap();
    assert!(caddyfile.contains("app.example.com"));
}

#[test]
fn custom_domain_keeps_platform_domain_in_site_block() {
    // Regression for security review finding 3: when a custom domain is
    // verified post-deploy, the regenerated Caddyfile must still serve the
    // platform hostname so existing CLI/API clients keep working AND the new
    // custom hostname so HAProxy SNI routing has somewhere to terminate.
    let mut app = sample_app();
    app.domain.custom_domain = Some("app.example.com".to_string());
    let cm = generate_ingress_configmap(&app);
    let caddyfile = cm.data.as_ref().unwrap().get("Caddyfile").unwrap();
    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev"));
    assert!(caddyfile.contains("app.example.com"));
    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev:10443, app.example.com:10443"));
}

// --- cap#436 follow-up: the dual-host swap window (retiring hosts) ---

#[test]
fn retiring_host_joins_the_site_block() {
    // While a swap marker is live, the model-sourced retiring domain rides
    // the Caddyfile site block so the outgoing domain keeps being served
    // through the window.
    let mut app = sample_app();
    app.domain.custom_domain = Some("new.example.com".to_string());
    app.domain.retiring_hosts = vec!["old.example.com".to_string()];
    let cm = generate_ingress_configmap(&app);
    let caddyfile = cm.data.as_ref().unwrap().get("Caddyfile").unwrap();
    assert!(caddyfile.contains("test-app.abcd1234.enclava.dev"));
    assert!(caddyfile.contains("new.example.com"));
    assert!(caddyfile.contains("old.example.com"));
    assert!(caddyfile.contains(
        "test-app.abcd1234.enclava.dev:10443, new.example.com:10443, old.example.com:10443"
    ));
}

#[test]
fn with_retiring_hosts_entry_adds_the_in_flight_outgoing() {
    // The verify path passes the swap's outgoing domain explicitly (its
    // marker is inserted only after the re-apply) via the explicit-param
    // render entry.
    let mut app = sample_app();
    app.domain.custom_domain = Some("new.example.com".to_string());
    let cm = generate_ingress_configmap_with_retiring_hosts(&app, &["old.example.com".to_string()]);
    let caddyfile = cm.data.as_ref().unwrap().get("Caddyfile").unwrap();
    assert!(caddyfile.contains("new.example.com"));
    assert!(caddyfile.contains("old.example.com"));
    assert!(caddyfile.contains(
        "test-app.abcd1234.enclava.dev:10443, new.example.com:10443, old.example.com:10443"
    ));
}

#[test]
fn retiring_hosts_dedupe_against_platform_and_custom() {
    // A marker equal to the platform host or the incoming custom domain
    // (a flip-back, or a stray marker) renders no duplicate site.
    let mut app = sample_app();
    app.domain.custom_domain = Some("new.example.com".to_string());
    app.domain.retiring_hosts = vec![
        "test-app.abcd1234.enclava.dev".to_string(),
        "new.example.com".to_string(),
        "old.example.com".to_string(),
        "old.example.com".to_string(),
    ];
    let extra = vec![
        "old.example.com".to_string(),
        "new.example.com".to_string(),
        String::new(),
    ];
    let caddyfile = render_caddyfile_with_retiring_hosts(&app, &extra).expect("valid hosts render");
    assert!(caddyfile.matches("old.example.com").count() == 1);
    assert!(caddyfile.contains(
        "test-app.abcd1234.enclava.dev:10443, new.example.com:10443, old.example.com:10443"
    ));
}

#[test]
fn invalid_retiring_host_is_rejected() {
    // A corrupt marker (never an empty string, a URL, or shell metachar
    // payload) fails the render closed instead of reaching the Caddyfile.
    let mut app = sample_app();
    app.domain.retiring_hosts = vec!["old example.com".to_string()];
    let err = render_caddyfile(&app).expect_err("invalid host must be rejected");
    assert!(matches!(err, IngressRenderError::InvalidHostname(_)));

    let app = sample_app();
    let err =
        render_caddyfile_with_retiring_hosts(&app, &["https://evil.example.com/;rm".to_string()])
            .expect_err("invalid extra host must be rejected");
    assert!(matches!(err, IngressRenderError::InvalidHostname(_)));
}

#[test]
fn empty_retiring_hosts_render_is_byte_identical() {
    // The marker-retired (or never-marked) render is byte-identical to the
    // pre-change layout: the retiring list adds bytes only while a marker
    // is live.
    let mut app = sample_app();
    app.domain.custom_domain = Some("new.example.com".to_string());
    let baseline = render_caddyfile(&app).expect("baseline renders");
    let via_entry = render_caddyfile_with_retiring_hosts(&app, &[]).expect("entry renders");
    assert_eq!(baseline, via_entry);
    assert!(!baseline.contains("old.example.com"));

    app.domain.retiring_hosts = vec!["old.example.com".to_string()];
    let window = render_caddyfile(&app).expect("window renders");
    assert_ne!(baseline, window);
}

/// The whole file, so that a change of the listener work cannot alter what an
/// installation without the setting renders.
#[test]
fn caddyfile_without_the_proxy_protocol_setting_is_unchanged() {
    let expected = "{\n  admin off\n  persist_config off\n  auto_https disable_redirects\n  \
email infra@enclava.dev\n  storage file_system /run/enclava/caddy-runtime\n}\n\
test-app.abcd1234.enclava.dev:10443 {\n  tls {\n    issuer acme {\n      \
dir https://acme-v02.api.letsencrypt.org/directory\n      disable_http_challenge\n    }\n  }\n  \
@attestation-proxy path /v1/attestation /v1/attestation/* /unlock\n  \
handle @attestation-proxy {\n    reverse_proxy 127.0.0.1:8081\n  }\n  \
@encrypted-logs path /.well-known/confidential/logs\n  \
handle @encrypted-logs {\n    request_header -Forwarded\n    \
request_header X-Real-IP {remote_host}\n    reverse_proxy 127.0.0.1:8082\n  }\n  \
@confidential path /.well-known/confidential/*\n  \
handle @confidential {\n    reverse_proxy 127.0.0.1:8081\n  }\n  \
handle /health {\n    request_header -Forwarded\n    \
request_header X-Real-IP {remote_host}\n    reverse_proxy 127.0.0.1:3000\n  }\n  \
handle {\n    request_header -Forwarded\n    \
request_header X-Real-IP {remote_host}\n    reverse_proxy 127.0.0.1:3000\n  }\n}\n";
    let mut app = sample_app();
    for setting in [ProxyProtocol::Unset, ProxyProtocol::Withdraw] {
        app.attestation.ingress_proxy_protocol = setting;
        assert_eq!(render_caddyfile(&app).unwrap(), expected);
    }
}

#[test]
fn caddyfile_accepts_proxy_protocol_only_from_configured_ranges() {
    let mut app = sample_app();
    let off = render_caddyfile(&app).unwrap();
    assert!(!off.contains("proxy_protocol"));
    assert!(!off.contains("servers"));

    app.attestation.ingress_proxy_protocol =
        ProxyProtocol::Accept(vec!["10.0.0.7/32".to_string(), "fd00::7/128".to_string()]);
    let on = render_caddyfile(&app).unwrap();
    let block = "  servers {\n    listener_wrappers {\n      proxy_protocol {\n        \
                 allow 10.0.0.7/32 fd00::7/128\n      }\n      tls\n    }\n  }\n";
    assert!(on.contains(block), "{on}");
    // Nothing else changes.
    assert_eq!(on.replace(block, ""), off);

    // No ranges: the header is still taken, nobody's address is used.
    app.attestation.ingress_proxy_protocol = ProxyProtocol::Accept(Vec::new());
    let on = render_caddyfile(&app).unwrap();
    assert!(on.contains("      proxy_protocol\n      tls\n"), "{on}");
    assert!(!on.contains("allow"));
}

/// The app's routes get the client address headers from the ingress, with and
/// without the PROXY protocol listener and the health report route. The
/// attestation proxy and health report routes are forwarded as they were.
#[test]
fn only_app_routes_set_the_client_address_headers() {
    let app_route = "    request_header -Forwarded\n    \
                                          request_header X-Real-IP {remote_host}\n    \
                     reverse_proxy 127.0.0.1:3000\n  }\n";
    for listener in [
        ProxyProtocol::Unset,
        ProxyProtocol::Accept(vec!["10.0.0.7/32".to_string()]),
    ] {
        for health_report in [false, true] {
            let mut app = sample_app();
            app.attestation.ingress_proxy_protocol = listener.clone();
            if health_report {
                app.health_check = Some(enclava_common::app_health::HealthCheck {
                    path: "/healthz".to_string(),
                    interval_seconds: 30,
                    timeout_seconds: 5,
                });
            }
            let out = render_caddyfile(&app).unwrap();
            assert_eq!(out.contains("@app-health"), health_report);
            for handle in ["handle /health", "handle"] {
                assert!(
                    out.contains(&format!("  {handle} {{\n{app_route}")),
                    "{out}"
                );
            }
            // The two app routes and the log route, see below.
            assert_eq!(out.matches("request_header").count(), 6, "{out}");
        }
    }
}

/// Without log encryption no relay runs and the app may listen on its port.
#[test]
fn the_log_route_sets_the_client_address_headers() {
    for port in [3000, 8082] {
        let mut app = sample_app();
        app.containers[0].port = Some(port);
        let out = render_caddyfile(&app).unwrap();
        assert!(
            out.contains(
                "  handle @encrypted-logs {\n    request_header -Forwarded\n    \
                 request_header X-Real-IP {remote_host}\n    \
                 reverse_proxy 127.0.0.1:8082\n  }\n"
            ),
            "{out}"
        );
        assert_eq!(out.matches("request_header X-Real-IP").count(), 3, "{out}");
    }
}

/// A deployment job accepted before the headers were added renders the text it
/// rendered then.
#[test]
fn the_configmap_without_client_headers_is_the_earlier_text() {
    for port in [3000, 8082] {
        let mut app = sample_app();
        app.containers[0].port = Some(port);
        let new = generate_ingress_configmap(&app);
        let old = generate_ingress_configmap_without_client_headers(&app);
        assert_eq!(old.metadata, new.metadata);
        let text = &old.data.as_ref().unwrap()["Caddyfile"];
        assert!(!text.contains("request_header"), "{text}");
        let stripped: String = new.data.as_ref().unwrap()["Caddyfile"]
            .split_inclusive('\n')
            .filter(|line| !line.trim_start().starts_with("request_header"))
            .collect();
        assert_eq!(text, &stripped);
    }
}

#[test]
fn caddyfile_rejects_unusable_proxy_source_ranges() {
    for range in [
        "10.0.0.1",
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/33",
        "10.0.0.0/+8",
        "10.0.0.0/8 }",
        "edge/32",
    ] {
        let mut app = sample_app();
        app.attestation.ingress_proxy_protocol = ProxyProtocol::Accept(vec![range.to_string()]);
        assert!(
            matches!(
                render_caddyfile(&app),
                Err(IngressRenderError::InvalidProxySource(_))
            ),
            "expected rejection of {range:?}"
        );
    }
}

#[test]
fn the_accepting_listener_is_mounted_from_its_own_configmap() {
    use enclava_engine::manifest::volumes::build_volumes;

    let mounted = |app: &_| {
        build_volumes(app)
            .into_iter()
            .find(|volume| volume.name == "tenant-ingress-caddyfile")
            .and_then(|volume| volume.config_map)
            .unwrap()
            .name
    };
    let mut app = sample_app();
    for (listener, name) in [
        (ProxyProtocol::Unset, "test-app-tenant-ingress"),
        (ProxyProtocol::Withdraw, "test-app-tenant-ingress"),
        (
            ProxyProtocol::Accept(Vec::new()),
            "test-app-tenant-ingress-proxy",
        ),
    ] {
        app.attestation.ingress_proxy_protocol = listener;
        assert_eq!(mounted(&app), name);
        assert_eq!(
            generate_ingress_configmap(&app).metadata.name.as_deref(),
            Some(name)
        );
    }
}
