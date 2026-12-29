#[test]
fn parse_minimal_toml() {
    let toml_str = r#"
[app]
name = "my-api"
port = 8080
"#;
    let config = enclava_cli::app_config::AppConfig::parse(toml_str).unwrap();
    assert_eq!(config.app.name, "my-api");
    assert_eq!(config.app.port, 8080);
    assert!(config.app.command.is_empty());
    // Defaults
    assert_eq!(config.storage.paths, vec!["/data"]);
    assert_eq!(config.storage.size, "5Gi");
    assert_eq!(config.storage.tls_size, "2Gi");
    assert_eq!(config.unlock.mode, "password");
    assert!(config.services.is_empty());
    assert_eq!(config.resources.cpu, "1");
    assert_eq!(config.resources.memory, "1Gi");
    assert!(config.health.is_none());
}

#[test]
fn parse_full_toml() {
    let toml_str = r#"
[app]
name = "my-saas"
port = 3000
command = ["/usr/local/bin/app", "--serve"]

[storage]
paths = ["/app/data", "/app/uploads"]
size = "10Gi"
tls_size = "4Gi"

[unlock]
mode = "password"

[services.redis]
image = "redis:7-alpine"
port = 6379

[services.postgres]
image = "postgres:16-alpine"
port = 5432
storage_paths = ["/var/lib/postgresql/data"]

[resources]
cpu = "2"
memory = "4Gi"

[health]
path = "/health"
interval = 30
timeout = 5
"#;
    let config = enclava_cli::app_config::AppConfig::parse(toml_str).unwrap();
    assert_eq!(config.app.name, "my-saas");
    assert_eq!(config.app.port, 3000);
    assert_eq!(
        config.app.command,
        vec!["/usr/local/bin/app".to_string(), "--serve".to_string()]
    );
    assert_eq!(config.storage.paths, vec!["/app/data", "/app/uploads"]);
    assert_eq!(config.storage.size, "10Gi");
    assert_eq!(config.storage.tls_size, "4Gi");
    assert_eq!(config.unlock.mode, "password");
    assert_eq!(config.services.len(), 2);
    assert_eq!(config.services["redis"].image, "redis:7-alpine");
    assert_eq!(config.services["redis"].port, Some(6379));
    assert_eq!(
        config.services["postgres"].storage_paths,
        Some(vec!["/var/lib/postgresql/data".to_string()])
    );
    assert_eq!(config.resources.cpu, "2");
    assert_eq!(config.resources.memory, "4Gi");
    let health = config.health.as_ref().unwrap();
    assert_eq!(health.path, "/health");
    assert_eq!(health.interval, 30);
    assert_eq!(health.timeout, 5);
}

#[test]
fn parse_rejects_empty_name() {
    let toml_str = r#"
[app]
name = ""
port = 3000
"#;
    let err = enclava_cli::app_config::AppConfig::parse(toml_str).unwrap_err();
    assert!(err.to_string().contains("name"));
}

#[test]
fn parse_rejects_invalid_unlock_mode() {
    let toml_str = r#"
[app]
name = "test"
port = 3000

[unlock]
mode = "magic"
"#;
    let err = enclava_cli::app_config::AppConfig::parse(toml_str).unwrap_err();
    assert!(err.to_string().contains("unlock"));
}

#[test]
fn parse_rejects_empty_command_arg() {
    let toml_str = r#"
[app]
name = "test"
port = 3000
command = [""]
"#;
    let err = enclava_cli::app_config::AppConfig::parse(toml_str).unwrap_err();
    assert!(err.to_string().contains("command"));
}

#[test]
fn load_from_file() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("enclava.toml");
    std::fs::write(
        &path,
        r#"
[app]
name = "file-test"
port = 9090
"#,
    )
    .unwrap();
    let config = enclava_cli::app_config::AppConfig::load(&path).unwrap();
    assert_eq!(config.app.name, "file-test");
    assert_eq!(config.app.port, 9090);
}

#[test]
fn load_missing_file_returns_error() {
    let path = std::path::PathBuf::from("/nonexistent/enclava.toml");
    let err = enclava_cli::app_config::AppConfig::load(&path).unwrap_err();
    assert!(err.to_string().contains("enclava.toml"));
}

#[test]
fn egress_defaults_to_server_default() {
    let config = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "my-api"
port = 8080
"#,
    )
    .unwrap();
    assert_eq!(config.egress.mode_for_request(), None);
    assert!(config.egress.allowlist_for_request().is_empty());
}

#[test]
fn egress_public_internet_and_allowlist_map_to_request() {
    let config = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "my-api"
port = 8080

[egress]
mode = "public-internet"
allowlist = [
  { host = "api.openai.com" },
  { host = "relay.example.com", ports = [443, 8443] },
]
"#,
    )
    .unwrap();
    assert_eq!(
        config.egress.mode_for_request().as_deref(),
        Some("public_internet")
    );
    let rules = config.egress.allowlist_for_request();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].host, "api.openai.com");
    assert_eq!(rules[0].ports, vec![443]);
    assert_eq!(rules[1].ports, vec![443, 8443]);
}

#[test]
fn egress_rejects_unknown_mode() {
    let err = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "my-api"
port = 8080

[egress]
mode = "open"
"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("egress_mode"), "{err}");
}

#[test]
fn egress_rejects_empty_mode() {
    let err = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "my-api"
port = 8080

[egress]
mode = ""
"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("egress_mode"), "{err}");
}

#[test]
fn egress_rejects_empty_or_zero_ports() {
    for ports in ["[]", "[0]"] {
        let toml_str = format!(
            r#"
[app]
name = "my-api"
port = 8080

[egress]
allowlist = [{{ host = "api.example.com", ports = {ports} }}]
"#
        );
        let err = enclava_cli::app_config::AppConfig::parse(&toml_str).unwrap_err();
        assert!(err.to_string().contains("ports"), "{ports}: {err}");
    }
}

#[test]
fn egress_rejects_misspelled_keys() {
    // A typo must not silently fall back to restricted egress.
    assert!(
        enclava_cli::app_config::AppConfig::parse(
            r#"
[app]
name = "my-api"
port = 8080

[egress]
mdoe = "public_internet"
"#,
        )
        .is_err()
    );
}

#[test]
fn rejects_misspelled_top_level_table() {
    // `[egres]` must fail before create instead of yielding a restricted app.
    let err = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "my-api"
port = 8080

[egres]
mode = "public_internet"
"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("'egres'"), "{err}");
}

#[test]
fn egress_accepts_allow_alias_used_by_existing_files() {
    let config = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "my-api"
port = 8080

[egress]
allow = [{ host = "ghcr.io", ports = [443] }]
"#,
    )
    .unwrap();
    assert_eq!(config.egress.allowlist_for_request()[0].host, "ghcr.io");
}

#[test]
fn unknown_key_in_unlock_is_an_error_that_names_it() {
    let err = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "demo"
port = 3000

[unlock]
mode = "password"
endpoint = "https://unlock.example"
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown field `endpoint`"), "{err}");
    assert!(err.contains("expected `mode`"), "{err}");
}

#[test]
fn unlock_mode_is_kept_and_defaults_when_the_section_is_absent() {
    let base = "[app]\nname = \"demo\"\nport = 3000\n";
    let parse = |toml: &str| {
        enclava_cli::app_config::AppConfig::parse(toml)
            .unwrap()
            .unlock
            .mode
    };
    assert_eq!(parse(&format!("{base}[unlock]\nmode = \"auto\"\n")), "auto");
    assert_eq!(parse(base), "password");
}

#[test]
fn unknown_keys_in_storage_and_resources_warn_and_name_the_section() {
    let config = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "demo"
port = 3000

[storage]
size = "7Gi"
tls-size = "1Gi"

[resources]
memroy = "2Gi"
cpus = "2"
"#,
    )
    .unwrap();
    assert_eq!(config.storage.size, "7Gi");
    assert_eq!(config.storage.tls_size, "2Gi");
    assert_eq!(
        config.warnings(),
        [
            "unknown key \"tls-size\" in enclava.toml section [storage] is ignored",
            "unknown key \"cpus\" in enclava.toml section [resources] is ignored",
            "unknown key \"memroy\" in enclava.toml section [resources] is ignored",
        ]
    );
}

#[test]
fn known_keys_in_storage_and_resources_do_not_warn() {
    let config = enclava_cli::app_config::AppConfig::parse(
        r#"
[app]
name = "demo"
port = 3000

[storage]
paths = ["/data"]
size = "5Gi"
tls_size = "2Gi"

[resources]
cpu = "1"
memory = "1Gi"
"#,
    )
    .unwrap();
    assert!(config.warnings().is_empty());
}

/// The test runs itself again as a child process, so that the real standard
/// streams of a load can be read.
#[test]
fn load_writes_unknown_key_warnings_to_stderr_only() {
    const CHILD_PATH: &str = "ENCLAVA_TEST_LOAD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        enclava_cli::app_config::AppConfig::load(std::path::Path::new(&path)).unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("enclava.toml");
    std::fs::write(
        &path,
        "[app]\nname = \"demo\"\nport = 3000\n\n[storage]\ntls-size = \"1Gi\"\n",
    )
    .unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "load_writes_unknown_key_warnings_to_stderr_only",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("1 passed"), "the child loaded: {stdout}");
    assert!(
        stderr.contains(
            "warning: unknown key \"tls-size\" in enclava.toml section [storage] is ignored"
        ),
        "{stderr}"
    );
    // Only the test harness writes to stdout, so `--json` output stays clean.
    assert!(
        !stdout.contains("warning:") && !stdout.contains("tls-size"),
        "{stdout}"
    );
}
