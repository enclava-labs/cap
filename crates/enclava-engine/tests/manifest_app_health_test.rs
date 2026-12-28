use enclava_common::app_health::{HealthCheck, SignedHealthCheck};
use enclava_engine::manifest::cc_init_data::build_toml;
use enclava_engine::manifest::enclava_init_config::generate_enclava_init_configmap;
use enclava_engine::manifest::ingress::render_caddyfile;
use enclava_engine::testutil::sample_app;
use enclava_engine::types::{ConfidentialApp, WorkloadArtifactBinding};

fn signed_app() -> ConfidentialApp {
    let mut app = sample_app();
    app.workload_artifact_binding = Some(WorkloadArtifactBinding {
        descriptor_core_hash: [1; 32],
        descriptor_signing_pubkey: [2; 32],
        org_keyring_fingerprint: [3; 32],
        omit_log_encryption_claim: false,
        legacy_collapsed_trustee_key: false,
        omit_luks2_header_seal_claim: false,
        omit_log_spool_bind_claim: false,
        omit_app_health_claim: false,
    });
    app
}

fn with_check(mut app: ConfidentialApp) -> ConfidentialApp {
    app.health_check = Some(HealthCheck {
        path: "/ready\"z".to_string(),
        interval_seconds: 30,
        timeout_seconds: 5,
    });
    app
}

fn init_config(app: &ConfidentialApp) -> String {
    generate_enclava_init_configmap(app).data.unwrap()["config.toml"].clone()
}

#[test]
fn an_app_without_a_health_check_renders_nothing_for_it() {
    let app = signed_app();
    assert!(!build_toml(&app).contains("app_health"));
    assert!(!init_config(&app).contains("health"));
    assert!(!render_caddyfile(&app).unwrap().contains("app-health"));
}

#[test]
fn the_check_is_added_to_init_data_as_one_signed_claim() {
    let app = with_check(signed_app());
    let without = build_toml(&signed_app());
    let with = build_toml(&app);
    let added: Vec<&str> = with
        .lines()
        .filter(|line| !without.lines().any(|other| other == *line))
        .collect();
    let [line] = added.as_slice() else {
        panic!("one added line, got {added:?}");
    };
    let data: toml::Value = toml::from_str(&with).unwrap();
    let claim = data["data"]["app_health_json"].as_str().unwrap();
    assert!(line.starts_with("app_health_json = "));
    assert_eq!(
        claim,
        format!(
            "{{\"host\":\"{}\",\"interval_seconds\":30,\"path\":\"/ready\\\"z\",\"port\":{},\"timeout_seconds\":5}}",
            app.domain.platform_domain,
            app.primary_container().unwrap().port.unwrap()
        )
    );
    serde_json::from_str::<SignedHealthCheck>(claim).unwrap();

    // The unsigned config carries the label only, never what to request.
    let config = init_config(&app);
    assert!(config.contains(&format!(
        "app-health-deployment-id = \"{}\"",
        app.deployment_id
    )));
    assert!(!config.contains("ready"));
    assert!(!config.contains("[health]"));

    // Before the proxy catch-all for `/.well-known/confidential/*`.
    let caddyfile = render_caddyfile(&app).unwrap();
    let route = caddyfile
        .find("handle @app-health {\n    reverse_proxy unix//run/enclava/app-health.sock\n")
        .expect("app health route");
    assert!(route < caddyfile.find("handle @confidential {").unwrap());
}

#[test]
fn without_the_signers_claim_the_stored_check_renders_nothing() {
    // No signed artifacts at all.
    assert!(!build_toml(&with_check(sample_app())).contains("app_health"));
    // Signed without it.
    let mut app = with_check(signed_app());
    app.workload_artifact_binding
        .as_mut()
        .unwrap()
        .omit_app_health_claim = true;
    assert_eq!(build_toml(&app), build_toml(&signed_app()));
    assert!(!init_config(&app).contains("health"));
    assert!(!render_caddyfile(&app).unwrap().contains("app-health"));
}
