use enclava_common::app_health::{GuestHealthConfig, HealthCheck};
use enclava_engine::manifest::enclava_init_config::generate_enclava_init_configmap;
use enclava_engine::manifest::ingress::render_caddyfile;
use enclava_engine::testutil::sample_app;

fn init_config(app: &enclava_engine::types::ConfidentialApp) -> toml::Table {
    generate_enclava_init_configmap(app).data.unwrap()["config.toml"]
        .parse()
        .expect("config.toml parses")
}

#[test]
fn an_app_without_a_health_check_renders_nothing_for_it() {
    let app = sample_app();
    assert!(!init_config(&app).contains_key("health"));
    assert!(!render_caddyfile(&app).unwrap().contains("app-health"));
}

#[test]
fn a_health_check_reaches_the_guest_config_and_the_ingress_route() {
    let mut app = sample_app();
    app.health_check = Some(HealthCheck {
        path: "/ready\"z".to_string(),
        interval_seconds: 30,
        timeout_seconds: 5,
    });
    let health: GuestHealthConfig = init_config(&app)["health"]
        .clone()
        .try_into()
        .expect("health table");
    assert_eq!(health.path, "/ready\"z");
    assert_eq!(health.host, app.domain.platform_domain);
    assert_eq!(health.deployment_id, app.deployment_id.to_string());
    assert_eq!(
        Some(health.port),
        app.primary_container().and_then(|c| c.port)
    );

    // Before the proxy catch-all for `/.well-known/confidential/*`.
    let caddyfile = render_caddyfile(&app).unwrap();
    let route = caddyfile
        .find("handle @app-health {\n    reverse_proxy 127.0.0.1:8083\n")
        .expect("app health route");
    assert!(route < caddyfile.find("handle @confidential {").unwrap());
}
