//! Container shape tests. Phase 5 default (no `LEGACY_BOOTSTRAP_SCRIPT`):
//! app and caddy start under an argv-preserving static wait/exec helper, then
//! enclava-init opens LUKS as a long-running mounter sidecar. App/caddy are
//! unprivileged and consume decrypted mountpoint volumes, not raw block PVCs.

use enclava_engine::manifest::containers::{
    ENCLAVA_WAIT_EXEC_PATH, build_app_container, build_attestation_proxy_container,
    build_caddy_container, build_enclava_init_container, build_enclava_tools_init_container,
};
use enclava_engine::manifest::ingress::render_caddyfile;
use enclava_engine::manifest::volumes::build_volumes;
use enclava_engine::testutil::sample_app;
use enclava_engine::types::{
    CaddyTlsMode, GeneratedAgentPolicy, LogEncryptionConfig, WorkloadSecurityProfile,
};
use sha2::{Digest, Sha256};

const V2_LAYOUT_MARKER: &str = "# enclava-cap-volume-layout: guest-memory-v2\n";

fn v2_app() -> enclava_engine::types::ConfidentialApp {
    let mut app = sample_app();
    let policy_text = format!("{V2_LAYOUT_MARKER}package agent_policy\n");
    app.generated_agent_policy = Some(GeneratedAgentPolicy {
        policy_sha256: Sha256::digest(policy_text.as_bytes()).into(),
        policy_text,
        genpolicy_version_pin: "kata-containers/genpolicy@3.28.0+test".to_string(),
    });
    app
}

fn v2_app_with_logs() -> enclava_engine::types::ConfidentialApp {
    let mut app = v2_app();
    app.log_encryption = Some(LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });
    app
}

// === App container (Phase 5 default) ===

#[test]
fn app_container_name() {
    let c = build_app_container(&sample_app());
    assert_eq!(c.name, "web");
}

#[test]
fn app_container_is_not_privileged() {
    let c = build_app_container(&sample_app());
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.privileged, Some(false));
    assert_eq!(sc.allow_privilege_escalation, Some(false));
    assert_eq!(sc.run_as_non_root, Some(true));
    let caps = sc.capabilities.as_ref().unwrap();
    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_string()][..]));
    assert!(caps.add.as_deref().map(|v| v.is_empty()).unwrap_or(true));
}

#[test]
fn app_container_platform_managed_ssh_relay_profile_runs_root_supervisor() {
    let mut app = sample_app();
    app.containers[0].workload_security_profile = WorkloadSecurityProfile::PlatformManagedSshRelay;

    let c = build_app_container(&app);
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.privileged, Some(false));
    assert_eq!(sc.allow_privilege_escalation, Some(false));
    assert_eq!(sc.run_as_user, Some(0));
    assert_eq!(sc.run_as_group, Some(0));
    assert_eq!(sc.run_as_non_root, Some(false));
    assert_eq!(sc.read_only_root_filesystem, Some(true));
    let caps = sc.capabilities.as_ref().unwrap();
    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_string()][..]));
    assert_eq!(
        caps.add.as_deref(),
        Some(
            &[
                "CHOWN".to_string(),
                "DAC_OVERRIDE".to_string(),
                "FOWNER".to_string(),
                "SETGID".to_string(),
                "SETUID".to_string(),
            ][..]
        )
    );
}

#[test]
fn app_container_rootful_sudo_profile_allows_sudo_elevation() {
    let mut app = sample_app();
    app.containers[0].workload_security_profile = WorkloadSecurityProfile::RootfulSudo;

    let c = build_app_container(&app);
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.privileged, Some(false));
    assert_eq!(sc.allow_privilege_escalation, Some(true));
    assert_eq!(sc.run_as_user, Some(0));
    assert_eq!(sc.run_as_group, Some(0));
    assert_eq!(sc.run_as_non_root, Some(false));
    assert_eq!(sc.read_only_root_filesystem, Some(false));
    let caps = sc.capabilities.as_ref().unwrap();
    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_string()][..]));
    assert_eq!(
        caps.add.as_deref(),
        Some(
            &[
                "CHOWN".to_string(),
                "DAC_OVERRIDE".to_string(),
                "FOWNER".to_string(),
                "SETGID".to_string(),
                "SETUID".to_string(),
                "AUDIT_WRITE".to_string(),
            ][..]
        )
    );
}

#[test]
fn app_container_does_not_use_sh_c() {
    let c = build_app_container(&sample_app());
    if let Some(cmd) = c.command.as_ref() {
        assert!(!cmd.iter().any(|s| s == "-c"));
        assert!(!cmd.iter().any(|s| s.contains("bootstrap.sh")));
    }
}

#[test]
fn app_container_starts_under_wait_wrapper() {
    let c = build_app_container(&sample_app());
    assert_eq!(
        c.command.as_ref().unwrap(),
        &vec![ENCLAVA_WAIT_EXEC_PATH.to_string()]
    );
    assert_eq!(ENCLAVA_WAIT_EXEC_PATH, "/enclava-tools/enclava-wait-exec");
    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_CONTAINER_NAME")
            .unwrap()
            .value
            .as_deref(),
        Some("web")
    );
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().any(|m| m.name == "startup"));
    assert!(vm.iter().any(|m| m.name == "enclava-tools"));
    assert!(vm.iter().any(|m| m.name == "unlock-socket"));
}

#[test]
fn app_container_omits_startup_mount_for_explicit_command() {
    let mut app = sample_app();
    app.containers[0].command = Some(vec![
        "/bin/sh".to_string(),
        "-lc".to_string(),
        "exec /usr/local/bin/template-entrypoint".to_string(),
    ]);

    let c = build_app_container(&app);
    assert_eq!(
        c.command.as_ref().unwrap(),
        &vec![ENCLAVA_WAIT_EXEC_PATH.to_string()]
    );
    assert_eq!(
        c.args.as_ref().unwrap(),
        &vec![
            "/bin/sh".to_string(),
            "-lc".to_string(),
            "exec /usr/local/bin/template-entrypoint".to_string(),
        ]
    );
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().all(|m| m.name != "startup"));
    assert!(vm.iter().any(|m| m.name == "enclava-tools"));
    assert!(vm.iter().any(|m| m.name == "unlock-socket"));
    assert!(vm.iter().any(|m| m.name == "state-mount"));
}

#[test]
fn app_container_reads_seed_from_state_app() {
    let c = build_app_container(&sample_app());
    let env = c.env.as_ref().unwrap();
    let found = env.iter().find(|e| e.name == "APP_SEED_PATH").unwrap();
    assert_eq!(found.value.as_deref(), Some("/state/app/seed"));
}

#[test]
fn app_container_mounts_state_filesystem() {
    let c = build_app_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    let m = vm.iter().find(|m| m.name == "state-mount").unwrap();
    assert_eq!(m.mount_path, "/state");
    assert_eq!(m.mount_propagation.as_deref(), Some("HostToContainer"));
    assert!(c.volume_devices.is_none());
}

#[test]
fn app_container_leaves_declared_storage_paths_for_enclava_init_bind_mounts() {
    let c = build_app_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(
        vm.iter()
            .any(|m| m.name == "state-mount" && m.mount_path == "/state")
    );
    assert!(
        vm.iter()
            .all(|m| !(m.name == "state-mount" && m.mount_path == "/app/data"))
    );
    assert!(vm.iter().all(|m| m.sub_path.is_none()));
    assert_eq!(
        vm.iter()
            .find(|m| m.name == "state-mount" && m.mount_path == "/state")
            .unwrap()
            .mount_propagation
            .as_deref(),
        Some("HostToContainer")
    );
    assert_eq!(
        c.env
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.name == "VOLUME_MOUNT_POINT")
            .unwrap()
            .value
            .as_deref(),
        Some("/state")
    );
}

#[test]
fn app_container_has_no_kubernetes_subpath_mounts() {
    let c = build_app_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().all(|m| m.sub_path.is_none()));
    assert_eq!(
        c.env
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.name == "VOLUME_MOUNT_POINT")
            .unwrap()
            .value
            .as_deref(),
        Some("/state")
    );
}

#[test]
fn password_app_container_omits_startup_probe_while_waiting_for_unlock() {
    let c = build_app_container(&sample_app());
    assert!(c.startup_probe.is_none());
    assert!(c.liveness_probe.is_none());

    let readiness = c.readiness_probe.as_ref().unwrap();
    assert_eq!(
        readiness.tcp_socket.as_ref().unwrap().port,
        k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(3000)
    );
    assert!(readiness.http_get.is_none());
    assert_eq!(readiness.initial_delay_seconds, Some(0));
    assert_eq!(readiness.period_seconds, Some(10));
}

// === Attestation proxy ===

#[test]
fn proxy_container_name_and_port() {
    let mut app = sample_app();
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
            .to_string(),
    );
    let c = build_attestation_proxy_container(&app);
    assert_eq!(c.name, "attestation-proxy");
    let ports = c.ports.as_ref().unwrap();
    assert!(ports.iter().any(|p| p.container_port == 8081));
    assert!(ports.iter().any(|p| p.container_port == 8443));
    assert!(
        ports
            .iter()
            .any(|p| { p.container_port == 8081 && p.name.as_deref() == Some("attest-http") })
    );
    assert!(
        ports
            .iter()
            .any(|p| { p.container_port == 8443 && p.name.as_deref() == Some("attestation") })
    );
    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ATTESTATION_BIND")
            .unwrap()
            .value
            .as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ATTESTATION_TLS_BIND")
            .unwrap()
            .value
            .as_deref(),
        Some("0.0.0.0")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ATTESTATION_TLS_PORT")
            .unwrap()
            .value
            .as_deref(),
        Some("8443")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "TEE_DOMAIN")
            .unwrap()
            .value
            .as_deref(),
        Some("test-app.abcd1234.tee.enclava.dev")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "CAP_API_SIGNING_PUBKEY")
            .unwrap()
            .value
            .as_deref(),
        Some("test-pubkey-placeholder")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "KBS_RESOURCE_URL")
            .unwrap()
            .value
            .as_deref(),
        Some("http://kbs-service.trustee-operator-system.svc.cluster.local:8080/kbs/v0/resource")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "AMD_KDS_BASE_URL")
            .unwrap()
            .value
            .as_deref(),
        Some("http://amd-kds-relay.cap-test01.svc.cluster.local:8080/vcek/v1")
    );
    let readiness = c.readiness_probe.as_ref().unwrap();
    let http_get = readiness.http_get.as_ref().unwrap();
    assert_eq!(
        http_get.port,
        k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(8443)
    );
    assert_eq!(http_get.scheme.as_deref(), Some("HTTPS"));
}

#[test]
fn proxy_container_creates_sev_guest_device_for_password_workloads() {
    let c = build_attestation_proxy_container(&sample_app());
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.run_as_non_root, Some(false));
    assert_eq!(sc.run_as_user, Some(0));
    assert_eq!(sc.run_as_group, Some(0));
    assert_eq!(sc.read_only_root_filesystem, Some(true));
    let caps = sc.capabilities.as_ref().unwrap();
    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_string()][..]));
    assert_eq!(
        caps.add.as_deref(),
        Some(
            &[
                "CHOWN".to_string(),
                "MKNOD".to_string(),
                "SYS_PTRACE".to_string()
            ][..]
        )
    );
}

#[test]
fn proxy_container_mounts_unlock_socket() {
    let c = build_attestation_proxy_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    let m = vm.iter().find(|m| m.name == "unlock-channel").unwrap();
    assert_eq!(m.mount_path, "/run/enclava-unlock");
    let ready_m = vm
        .iter()
        .find(|m| m.name == "unlock-socket" && m.mount_path == "/run/enclava")
        .unwrap();
    assert_eq!(ready_m.read_only, None);
    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_INIT_UNLOCK_SOCKET")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava-unlock/unlock.sock")
    );
}

#[test]
fn proxy_container_mounts_state_filesystem_for_config_storage() {
    let c = build_attestation_proxy_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    let legacy_m = vm
        .iter()
        .find(|m| m.name == "state-mount" && m.mount_path == "/data")
        .unwrap();
    assert_eq!(
        legacy_m.mount_propagation.as_deref(),
        Some("HostToContainer")
    );
    assert!(legacy_m.sub_path.is_none());

    let app_visible_m = vm
        .iter()
        .find(|m| m.name == "state-mount" && m.mount_path == "/state")
        .unwrap();
    assert_eq!(
        app_visible_m.mount_propagation.as_deref(),
        Some("HostToContainer")
    );
    assert!(app_visible_m.sub_path.is_none());

    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "CAP_CONFIG_DIR")
            .unwrap()
            .value
            .as_deref(),
        Some("/state/.enclava/config")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "CAP_CONFIG_READY_MARKER")
            .unwrap()
            .value
            .as_deref(),
        Some("/state/.enclava/luks-ready")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "CAP_CONFIG_FILE_GID")
            .unwrap()
            .value
            .as_deref(),
        Some("10001")
    );
    let mut root_only_app = sample_app();
    root_only_app.containers[0].workload_security_profile =
        WorkloadSecurityProfile::PlatformManagedSshRelay;
    let root_only = build_attestation_proxy_container(&root_only_app);
    let root_only_env = root_only.env.as_ref().unwrap();
    assert!(
        root_only_env
            .iter()
            .all(|e| e.name != "CAP_CONFIG_FILE_GID")
    );
    let mut rootful_sudo_app = sample_app();
    rootful_sudo_app.containers[0].workload_security_profile = WorkloadSecurityProfile::RootfulSudo;
    let rootful_sudo = build_attestation_proxy_container(&rootful_sudo_app);
    let rootful_sudo_env = rootful_sudo.env.as_ref().unwrap();
    assert!(
        rootful_sudo_env
            .iter()
            .all(|e| e.name != "CAP_CONFIG_FILE_GID")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_CONTAINER_NAME")
            .unwrap()
            .value
            .as_deref(),
        Some("attestation-proxy")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_STARTED_DIR")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/containers")
    );
    let caps = c
        .security_context
        .as_ref()
        .unwrap()
        .capabilities
        .as_ref()
        .unwrap();
    let add = caps.add.as_ref().unwrap();
    assert!(add.contains(&"CHOWN".to_string()));
    assert!(add.contains(&"MKNOD".to_string()));
    assert!(add.contains(&"SYS_PTRACE".to_string()));
}

#[test]
fn proxy_container_receives_workload_required_config_keys() {
    let mut app = sample_app();
    app.containers[0].command = Some(vec![
        "/bin/sh".to_string(),
        "-lc".to_string(),
        "ENCLAVA_REQUIRED_CONFIG_KEYS=FRP_SERVER_ADDR,FRP_AUTH_TOKEN exec /usr/local/bin/app"
            .to_string(),
    ]);

    let c = build_attestation_proxy_container(&app);
    let env = c.env.as_ref().unwrap();

    assert_eq!(
        env.iter()
            .find(|e| e.name == "CAP_CONFIG_REQUIRED_KEYS")
            .unwrap()
            .value
            .as_deref(),
        Some("FRP_SERVER_ADDR,FRP_AUTH_TOKEN")
    );
}

// === Caddy ===

#[test]
fn caddy_container_name_and_port() {
    let c = build_caddy_container(&sample_app());
    assert_eq!(c.name, "tenant-ingress");
    let ports = c.ports.as_ref().unwrap();
    assert!(ports.iter().any(|p| p.container_port == 10443));
}

#[test]
fn caddy_container_internal_tls_uses_high_port() {
    let mut app = sample_app();
    app.attestation.caddy_tls_mode = CaddyTlsMode::Internal;
    let c = build_caddy_container(&app);
    let ports = c.ports.as_ref().unwrap();
    assert!(ports.iter().any(|p| p.container_port == 10443));
    let probe = c.readiness_probe.as_ref().unwrap();
    let tcp = probe.tcp_socket.as_ref().unwrap();
    assert_eq!(
        tcp.port,
        k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(10443)
    );
    assert!(probe.http_get.is_none());
    assert_eq!(probe.initial_delay_seconds, Some(0));
    assert_eq!(probe.period_seconds, Some(15));
}

#[test]
fn caddy_container_is_unprivileged_without_bind_capabilities() {
    let c = build_caddy_container(&sample_app());
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.privileged, Some(false));
    assert_eq!(sc.allow_privilege_escalation, Some(false));
    assert_eq!(sc.run_as_user, Some(10002));
    assert_eq!(sc.run_as_group, Some(10002));
    assert_eq!(sc.run_as_non_root, Some(true));
    assert_eq!(sc.read_only_root_filesystem, Some(false));
    let caps = sc.capabilities.as_ref().unwrap();
    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_string()][..]));
    assert!(caps.add.as_deref().unwrap_or_default().is_empty());
}

#[test]
fn caddy_container_waits_for_init_ready_before_starting_caddy() {
    let c = build_caddy_container(&sample_app());
    assert_eq!(
        c.command.as_ref().unwrap(),
        &vec!["/enclava-tools/enclava-wait-exec".to_string()]
    );
    assert_eq!(
        c.args.as_ref().unwrap(),
        &vec![
            "/usr/bin/caddy".to_string(),
            "run".to_string(),
            "--config".to_string(),
            "/etc/caddy/Caddyfile".to_string(),
        ]
    );
}

#[test]
fn caddy_container_dns01_broker_waits_for_tls_handoff_before_starting_caddy() {
    let mut app = sample_app();
    app.attestation.caddy_tls_mode = CaddyTlsMode::Dns01Broker;

    let c = build_caddy_container(&app);

    assert_eq!(
        c.command.as_ref().unwrap(),
        &vec!["/enclava-tools/enclava-wait-exec".to_string()]
    );
    let args = c.args.as_ref().unwrap();
    assert_eq!(args[0], "/bin/sh");
    assert_eq!(args[1], "-ec");
    assert!(args[2].contains("tenant-ingress waiting for TLS certificate handoff"));
    assert!(args[2].contains("\n  if [ -r '/run/enclava/caddy-runtime/certificates/tls.crt' ]"));
    assert!(args[2].contains("/usr/bin/caddy validate --config /etc/caddy/Caddyfile"));
    assert!(args[2].contains("/usr/bin/caddy run --config /etc/caddy/Caddyfile &"));
    // `admin off` means no reload API: the wrapper must watch tls.crt and
    // restart caddy on change.
    assert!(args[2].contains("cksum '/run/enclava/caddy-runtime/certificates/tls.crt'"));
    assert!(args[2].contains("kill \"$caddy_pid\""));
}

const RELOAD_MARKER: &str = "# enclava-cap-tenant-ingress: reload-v1\n";

fn broker_app(policy_text: String) -> enclava_engine::types::ConfidentialApp {
    let mut app = v2_app();
    app.attestation.caddy_tls_mode = CaddyTlsMode::Dns01Broker;
    let policy = app.generated_agent_policy.as_mut().unwrap();
    policy.policy_sha256 = Sha256::digest(policy_text.as_bytes()).into();
    policy.policy_text = policy_text;
    app
}

fn broker_script(policy_text: String) -> String {
    let mut args = build_caddy_container(&broker_app(policy_text))
        .args
        .unwrap();
    args.remove(2)
}

#[test]
fn caddy_container_without_reload_marker_keeps_the_signed_restart_script() {
    let v2 = V2_LAYOUT_MARKER;
    let marker = RELOAD_MARKER;
    let line = marker.trim_end();
    // Policies signed without the marker pin these exact bytes. The marker
    // counts only as the LF-terminated line directly after a layout marker.
    for policy in [
        format!("{v2}package agent_policy\n"),
        format!("{marker}{v2}package agent_policy\n"),
        format!("{marker}package agent_policy\n"),
        format!("{v2}# other\n{marker}package agent_policy\n"),
        format!("{v2}\n{marker}package agent_policy\n"),
        format!("{v2}package agent_policy\n{marker}"),
        format!("{v2}{line} \npackage agent_policy\n"),
        format!("{v2}{line}\r\npackage agent_policy\n"),
        format!("{v2} {marker}package agent_policy\n"),
        format!("{v2}{line}"),
    ] {
        assert_eq!(
            hex::encode(Sha256::digest(broker_script(policy.clone()).as_bytes())),
            "8404b33588c79674827a39dfe2444325c77b63a5f7c03fabae27388b0541d29d",
            "{policy:?}"
        );
    }
}

#[test]
fn caddy_container_reload_marker_after_either_layout_marker_selects_reload() {
    for layout in [
        V2_LAYOUT_MARKER,
        "# enclava-cap-volume-layout: guest-memory-v1\n",
    ] {
        let script = broker_script(format!("{layout}{RELOAD_MARKER}package agent_policy\n"));
        assert!(script.contains("/usr/bin/caddy reload --force"));
        assert!(script.contains("timeout -s KILL 60 /usr/bin/caddy reload"));
        // The signing service carries these exact bytes.
        assert_eq!(
            hex::encode(Sha256::digest(script.as_bytes())),
            "9b22e2edf5be955011219153506c7cc6239219593215497159f549953f4678bc"
        );
    }
}

#[test]
fn caddy_container_selects_reload_only_for_the_restricted_profile() {
    let marked = format!("{V2_LAYOUT_MARKER}{RELOAD_MARKER}package agent_policy\n");
    let unmarked = format!("{V2_LAYOUT_MARKER}package agent_policy\n");
    let restart = "8404b33588c79674827a39dfe2444325c77b63a5f7c03fabae27388b0541d29d";
    let reload = "9b22e2edf5be955011219153506c7cc6239219593215497159f549953f4678bc";
    for (profile, marked_script) in [
        (WorkloadSecurityProfile::Restricted, reload),
        (WorkloadSecurityProfile::PlatformManagedSshRelay, restart),
        (WorkloadSecurityProfile::RootfulSudo, restart),
    ] {
        for (policy, expected) in [(&marked, marked_script), (&unmarked, restart)] {
            let mut app = broker_app(policy.clone());
            app.containers[0].workload_security_profile = profile;
            let args = build_caddy_container(&app).args.unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(args[2].as_bytes())),
                expected,
                "{profile:?} {policy:?}"
            );
        }
    }
}

/// The signed reload script running under `sh -e`, with stubs for caddy, curl
/// and sleep (which shortens every tick) and the rendered Caddyfile.
struct Wrapper {
    dir: tempfile::TempDir,
    child: std::process::Child,
}

impl Wrapper {
    fn start(caddyfile: impl Fn(String) -> String) -> Self {
        Self::start_with(&[], caddyfile)
    }

    /// `flags` exist before the script starts.
    fn start_with(flags: &[&str], caddyfile: impl Fn(String) -> String) -> Self {
        use std::os::unix::{fs::PermissionsExt, process::CommandExt};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        let app = broker_app(format!(
            "{V2_LAYOUT_MARKER}{RELOAD_MARKER}package agent_policy\n"
        ));
        let stub = |name: &str, body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\nd={root}\n{body}\n")).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stub("sleep", "exec /bin/sleep 0.01");
        // `served` is what the listener presents.
        stub(
            "caddy",
            r#"echo "$*" >> $d/calls
case $1 in
adapt) a=$(sed -n 's/^ *admin \([^ ]*\) *$/\1/p' "$3")
  case $a in
  off) echo '{"admin":{"disabled":true,"config":{"persist":false}}}' ;;
  *) printf '{"admin":{"listen":"%s","config":{"persist":false}}}\n' "$a" ;;
  esac ;;
validate) [ ! -e $d/reject ] ;;
run)
  [ "$3" = /dev/stdin ] || [ ! -e $d/nosock ] || exit 1
  cat "$3" > $d/ran; cp $d/tls.crt $d/served; trap 'exit 0' TERM; while :; do /bin/sleep 0.01; done ;;
reload)
  [ ! -e $d/hang ] || exec /bin/sleep 30
  [ ! -e $d/ignore ] || exit 0
  [ ! -e $d/dead ] || { : > $d/served; exit 1; }
  cp $d/tls.crt $d/served ;;
esac"#,
        );
        stub(
            "curl",
            r#"echo "$*" >> $d/curls
[ ! -e $d/flaky ] || { rm $d/flaky; exit 28; }
[ -s $d/served ] || exit 7
printf 'Subject:CN = x\nExpire date:x\nCert:'; cat $d/served"#,
        );
        // Only the `-D` form reads the served leaf's expiry.
        stub(
            "date",
            r#"case "$*" in
*-D*) if [ -e $d/expiring ]; then echo 1000100; else echo 2000000000; fi ;;
*) echo 1000000 ;;
esac"#,
        );
        std::fs::write(
            dir.path().join("Caddyfile"),
            caddyfile(render_caddyfile(&app).unwrap()),
        )
        .unwrap();
        let script = build_caddy_container(&app)
            .args
            .unwrap()
            .remove(2)
            .replace("/run/enclava/caddy-runtime/certificates", &root)
            .replace("/etc/caddy/Caddyfile", &format!("{root}/Caddyfile"))
            .replace("/usr/bin/caddy", &format!("{root}/caddy"))
            .replace("/tmp/enclava-caddy", &format!("{root}/run"))
            // The deadline itself is asserted on the unmodified script.
            .replace("timeout -s KILL 60 ", "timeout -s KILL 1 ");
        for flag in flags {
            std::fs::write(dir.path().join(flag), "").unwrap();
        }
        Self::write_cert(dir.path(), "one");
        std::fs::write(dir.path().join("tls.key"), "key").unwrap();
        let child = std::process::Command::new("/bin/sh")
            .args(["-ec", &script])
            .env("PATH", format!("{root}:/usr/bin:/bin"))
            .stderr(std::fs::File::create(dir.path().join("log")).unwrap())
            .process_group(0)
            .spawn()
            .unwrap();
        Self { dir, child }
    }

    fn write_cert(dir: &std::path::Path, body: &str) {
        std::fs::write(
            dir.join("tls.crt"),
            format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
    }

    /// Caddy has been started `runs` times and serves tls.crt. Renewing before
    /// that would race the start.
    fn started(&self, runs: usize) {
        self.wait("start", |w| w.calls("run").len() == runs && w.serves_file());
    }

    fn renew(&self, body: &str) {
        Self::write_cert(self.dir.path(), body);
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    fn flag(&self, name: &str, set: bool) {
        if set {
            std::fs::write(self.path(name), "").unwrap();
        } else {
            std::fs::remove_file(self.path(name)).unwrap();
        }
    }

    fn calls(&self, verb: &str) -> Vec<String> {
        self.read("calls")
            .lines()
            .filter(|line| line.split(' ').next() == Some(verb))
            .map(str::to_string)
            .collect()
    }

    fn wait(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !done(self) {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}; log:\n{}",
                self.read("log")
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn wait_log(&self, text: &str, count: usize) {
        self.wait(text, |w| w.read("log").matches(text).count() >= count);
    }

    /// The listener presents what is in tls.crt.
    fn serves_file(&self) -> bool {
        self.read("served") == self.read("tls.crt")
    }
}

impl Drop for Wrapper {
    fn drop(&mut self) {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-9", "--", &format!("-{}", self.child.id())])
            .status();
        let _ = self.child.wait();
    }
}

#[test]
fn caddy_wrapper_with_reload_marker_keeps_serving_until_the_new_leaf_is_served() {
    use std::os::unix::fs::PermissionsExt;

    let w = Wrapper::start(|caddyfile| caddyfile);
    w.started(1);

    // Rejected replacement: no reload, no restart.
    w.flag("reject", true);
    w.renew("two");
    w.wait_log("rejected; keeping the running caddy", 2);
    assert!(w.calls("reload").is_empty());
    assert!(!w.serves_file());
    w.flag("reject", false);
    w.wait_log("serving the new TLS certificate", 1);
    assert!(w.serves_file());

    // One failed probe is asked again.
    w.flag("flaky", true);
    w.renew("flaky");
    w.wait_log("serving the new TLS certificate", 2);
    assert_eq!(w.calls("run").len(), 1);

    // A reload that succeeds without serving the new leaf is retried.
    w.flag("ignore", true);
    w.renew("three");
    w.wait_log("not served after reload; keeping", 2);
    w.flag("ignore", false);
    w.wait_log("serving the new TLS certificate", 3);
    assert!(w.serves_file());

    // A reload client that does not return is killed.
    w.flag("hang", true);
    w.renew("four");
    w.wait_log("not served after reload; keeping", 3);
    w.flag("hang", false);
    w.wait_log("serving the new TLS certificate", 4);

    // Once recorded, a renewal is not picked up again.
    let reloads = w.calls("reload").len();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(w.calls("reload").len(), reloads);
    assert_eq!(w.calls("run").len(), 1);
    assert_eq!(
        w.calls("reload")[0],
        format!(
            "reload --force --config {} --adapter caddyfile --address unix/{}",
            w.path("run/Caddyfile"),
            w.path("run/admin.sock")
        )
    );
    // The copy is written once, not for each certificate.
    assert_eq!(w.calls("adapt").len(), 1);

    let mode = std::fs::metadata(w.path("run"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    let derived = w.read("run/Caddyfile");
    assert!(derived.contains(&format!("\n  admin unix/{}\n", w.path("run/admin.sock"))));
    assert!(!derived.contains("admin off"));
    let upstreams = derived.matches("reverse_proxy ").count();
    assert!(upstreams > 0);
    assert_eq!(
        derived.matches("stream_close_delay 24h\n").count(),
        upstreams
    );
    let host = sample_app().primary_domain().to_string();
    assert!(
        w.read("curls")
            .contains(&format!("--connect-to {host}:10443:127.0.0.1:10443"))
    );

    // Restart only when nothing is served any more.
    w.flag("dead", true);
    w.renew("five");
    w.wait("restart", |w| w.calls("run").len() == 2);
    assert!(
        w.read("log")
            .contains("not serving after reload; restarting")
    );
}

#[test]
fn caddy_wrapper_restarts_when_reloads_never_serve_the_new_leaf() {
    let w = Wrapper::start(|caddyfile| caddyfile);
    w.started(1);
    w.flag("ignore", true);
    w.renew("two");
    w.wait("restart", |w| w.calls("run").len() == 2);
    assert_eq!(w.calls("reload").len(), 3);
    w.wait("new leaf", Wrapper::serves_file);
}

#[test]
fn caddy_wrapper_restarts_at_once_when_the_stale_leaf_is_about_to_expire() {
    let w = Wrapper::start(|caddyfile| caddyfile);
    w.started(1);
    w.flag("ignore", true);
    w.flag("expiring", true);
    w.renew("two");
    w.wait("restart", |w| w.calls("run").len() == 2);
    assert_eq!(w.calls("reload").len(), 1);
    w.wait("new leaf", Wrapper::serves_file);
}

#[test]
fn caddy_wrapper_restarts_only_if_the_unrewritable_caddyfile_disables_admin() {
    let w = Wrapper::start(|caddyfile| caddyfile.replace("  admin off\n", "  admin off \n"));
    w.started(1);
    assert!(w.read("log").contains("expected one 'admin off' line"));
    assert!(w.read("log").contains("by restart only"));
    // The checked snapshot is what runs, not the mounted file.
    assert_eq!(
        w.calls("run")[0],
        "run --config /dev/stdin --adapter caddyfile"
    );
    assert_eq!(w.read("ran"), w.read("Caddyfile"));

    w.flag("reject", true);
    w.renew("two");
    w.wait_log("rejected; keeping the running caddy", 1);
    assert_eq!(w.calls("run").len(), 1);
    w.flag("reject", false);
    w.wait("restart", |w| w.calls("run").len() == 2);
    assert!(w.calls("reload").is_empty());
}

#[test]
fn caddy_wrapper_does_not_start_caddy_with_an_admin_endpoint_it_did_not_check() {
    // Without an `admin` line caddy would listen on its TCP default.
    let w = Wrapper::start(|caddyfile| caddyfile.replace("  admin off\n", ""));
    w.wait_log("not starting caddy", 2);
    assert!(w.calls("run").is_empty());
}

#[test]
fn caddy_wrapper_keeps_the_checked_copy_when_the_caddyfile_stops_disabling_admin() {
    let w = Wrapper::start(|caddyfile| caddyfile);
    w.started(1);
    let checked = w.read("run/Caddyfile");
    let original = w.read("Caddyfile");
    // Neither an enabled nor a merely unrewritable admin line replaces it.
    for (count, admin) in [(1, ""), (2, "  admin off \n")] {
        let changed = original.replace("  admin off\n", admin);
        std::fs::write(w.path("Caddyfile"), changed).unwrap();
        w.renew(&format!("renewal {count}"));
        w.wait_log("serving the new TLS certificate", count);
        assert_eq!(w.read("run/Caddyfile"), checked);
    }
    assert!(
        w.read("log")
            .contains("keeping the last checked Caddyfile copy")
    );
    assert_eq!(w.calls("run").len(), 1);
}

#[test]
fn caddy_wrapper_falls_back_to_restart_pickup_without_a_runtime_directory() {
    // A file where the directory belongs.
    let w = Wrapper::start_with(&["run"], |caddyfile| caddyfile);
    w.started(1);
    assert!(
        w.read("log")
            .contains("cannot create its runtime directory")
    );
    assert_eq!(
        w.calls("run")[0],
        "run --config /dev/stdin --adapter caddyfile"
    );
    w.renew("two");
    w.started(2);
}

#[test]
fn caddy_wrapper_falls_back_to_restart_pickup_when_the_admin_socket_never_starts() {
    let w = Wrapper::start_with(&["nosock"], |caddyfile| caddyfile);
    w.started(4);
    assert!(w.read("log").contains("by restart only"));
    assert_eq!(
        w.calls("run")[3],
        "run --config /dev/stdin --adapter caddyfile"
    );
    w.renew("two");
    w.started(5);
    assert!(w.calls("reload").is_empty());
}

#[test]
fn caddy_container_does_not_mount_extra_tools() {
    let c = build_caddy_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().any(|m| m.name == "enclava-tools"));
}

#[test]
fn caddy_container_has_no_cf_api_token_env() {
    // DNS-01 / Cloudflare path is gone; CF_API_TOKEN must not be set anywhere.
    let c = build_caddy_container(&sample_app());
    let env = c.env.as_ref().unwrap();
    assert!(env.iter().all(|e| e.name != "CF_API_TOKEN"));
    if let Some(cmd) = c.command.as_ref() {
        for s in cmd {
            assert!(!s.contains("CF_API_TOKEN"));
        }
    }
}

#[test]
fn caddy_container_does_not_mount_cloudflare_token() {
    let c = build_caddy_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().all(|m| m.name != "tls-cloudflare-token"));
}

#[test]
fn caddy_container_mounts_runtime_handoff_for_persistence() {
    let c = build_caddy_container(&sample_app());
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().all(|m| m.name != "state-mount"));
    assert!(vm.iter().all(|m| m.name != "tls-state-mount"));
    assert!(vm.iter().all(|m| m.name != "caddy-runtime"));
    let shared_mount = vm.iter().find(|m| m.name == "unlock-socket").unwrap();
    assert_eq!(shared_mount.mount_path, "/run/enclava");
    assert!(shared_mount.mount_propagation.is_none());
    assert!(shared_mount.sub_path.is_none());
    assert!(c.volume_devices.is_none());
}

#[test]
fn caddy_container_reads_seed_from_state_caddy() {
    let c = build_caddy_container(&sample_app());
    let env = c.env.as_ref().unwrap();
    let found = env.iter().find(|e| e.name == "CADDY_SEED_PATH").unwrap();
    assert_eq!(found.value.as_deref(), Some("/state/caddy/seed"));
}

#[test]
fn caddy_container_uses_writable_caddy_runtime_dirs() {
    let c = build_caddy_container(&sample_app());
    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "XDG_DATA_HOME")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/caddy-runtime")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "XDG_CONFIG_HOME")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/caddy-runtime/config")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "HOME")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/caddy-runtime")
    );
}

#[test]
fn caddy_container_internal_tls_uses_tmp_runtime_dirs() {
    let mut app = sample_app();
    app.attestation.caddy_tls_mode = CaddyTlsMode::Internal;
    let c = build_caddy_container(&app);
    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "XDG_DATA_HOME")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/caddy-runtime")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "XDG_CONFIG_HOME")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/caddy-runtime/config")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "HOME")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/caddy-runtime")
    );
}

// === enclava-init mounter sidecar ===

#[test]
fn enclava_init_container_is_mounter_sidecar_and_keeps_only_sys_admin() {
    let c = build_enclava_init_container(&sample_app());
    assert_eq!(c.name, "enclava-init");
    assert!(c.restart_policy.is_none());
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.privileged, Some(true));
    assert_eq!(sc.allow_privilege_escalation, Some(true));
    let caps = sc.capabilities.as_ref().unwrap();
    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_string()][..]));
    assert_eq!(caps.add.as_deref(), Some(&["SYS_ADMIN".to_string()][..]));
}

#[test]
fn enclava_init_container_waits_for_workloads_and_marks_ready_file() {
    let c = build_enclava_init_container(&sample_app());
    let env = c.env.as_ref().unwrap();
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_INIT_STAY_ALIVE")
            .unwrap()
            .value
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_INIT_READY_FILE")
            .unwrap()
            .value
            .as_deref(),
        Some("/run/enclava/init-ready")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_INIT_WAIT_FOR_CONTAINERS")
            .unwrap()
            .value
            .as_deref(),
        Some("web,tenant-ingress,attestation-proxy")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_INIT_UNLOCK_SOCKET_GID")
            .unwrap()
            .value
            .as_deref(),
        Some("10001")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "KBS_FETCH_RETRIES")
            .unwrap()
            .value
            .as_deref(),
        Some("120")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "KBS_FETCH_RETRY_SLEEP_SECONDS")
            .unwrap()
            .value
            .as_deref(),
        Some("2")
    );
    assert_eq!(
        env.iter()
            .find(|e| e.name == "KBS_FETCH_REQUEST_TIMEOUT_SECONDS")
            .unwrap()
            .value
            .as_deref(),
        Some("10")
    );
    assert!(c.startup_probe.is_none());
    let probe = c.readiness_probe.as_ref().unwrap();
    let command = probe.exec.as_ref().unwrap().command.as_ref().unwrap();
    assert_eq!(
        command,
        &vec![
            "/usr/local/bin/enclava-init".to_string(),
            "--probe-ready".to_string()
        ]
    );
}

#[test]
fn enclava_init_container_waits_for_tenant_ingress_sentinel() {
    let mut app = sample_app();
    app.containers[0].storage_paths.clear();

    let c = build_enclava_init_container(&app);
    let env = c.env.as_ref().unwrap();

    assert_eq!(
        env.iter()
            .find(|e| e.name == "ENCLAVA_INIT_WAIT_FOR_CONTAINERS")
            .unwrap()
            .value
            .as_deref(),
        Some("web,tenant-ingress,attestation-proxy")
    );
}

#[test]
fn enclava_init_container_has_memory_for_unlock_verification_and_certificate_provisioning() {
    let c = build_enclava_init_container(&sample_app());
    let resources = c.resources.as_ref().unwrap();
    let requests = resources.requests.as_ref().unwrap();
    let limits = resources.limits.as_ref().unwrap();

    assert_eq!(requests.get("memory").unwrap().0, "64Mi");
    // 768Mi: the two volume pipelines open concurrently; each cryptsetup
    // argon2id keyslot derivation peaks at the fixed 256-MiB PBKDF budget.
    assert_eq!(
        limits.get("memory").unwrap().0,
        enclava_engine::manifest::shape::STANDARD_INIT_MEMORY_LIMIT
    );
}

#[test]
fn enclava_tools_init_container_has_resources_for_tenant_quota() {
    let c = build_enclava_tools_init_container(true);
    let resources = c.resources.as_ref().unwrap();
    let requests = resources.requests.as_ref().unwrap();
    let limits = resources.limits.as_ref().unwrap();

    assert_eq!(requests.get("cpu").unwrap().0, "10m");
    assert_eq!(requests.get("memory").unwrap().0, "16Mi");
    assert_eq!(limits.get("cpu").unwrap().0, "50m");
    assert_eq!(limits.get("memory").unwrap().0, "64Mi");
}

#[test]
fn enclava_tools_init_container_prepares_group_restricted_wait_handoff() {
    let c = build_enclava_tools_init_container(true);
    let command = c.command.as_ref().unwrap().join(" ");
    assert!(command.contains("install -d -m 02770 -o 0 -g 10001 /run/enclava/containers"));
    assert!(command.contains("printf 'not-ready\\n' > /run/enclava/init-ready"));
    let mounts = c.volume_mounts.as_ref().unwrap();
    assert!(
        mounts
            .iter()
            .any(|m| m.name == "unlock-socket" && m.mount_path == "/run/enclava")
    );
}

// === cap#289: guest-memory-v2 log spool layout ===

#[test]
fn enclava_tools_init_container_omits_log_spool_when_include_logs_false() {
    let c = build_enclava_tools_init_container(false);
    let command = c.command.as_ref().unwrap().join(" ");
    assert!(!command.contains("/run/enclava-logs"));
    assert!(command.contains("install -d -m 02770 -o 0 -g 10001 /run/enclava/containers"));
    assert!(command.contains("printf 'not-ready\\n' > /run/enclava/init-ready"));
    let mounts = c.volume_mounts.as_ref().unwrap();
    assert!(mounts.iter().all(|m| m.name != "logs"));
}

#[test]
fn v2_layout_with_log_encryption_binds_spool_through_both_containers() {
    let app = v2_app_with_logs();

    // The "logs" volume survives only as a small Memory mountpoint that
    // enclava-init re-binds onto the encrypted state PVC.
    let vols = build_volumes(&app);
    let logs = vols.iter().find(|v| v.name == "logs").unwrap();
    let ed = logs.empty_dir.as_ref().unwrap();
    assert_eq!(ed.medium.as_deref(), Some("Memory"));
    assert_eq!(ed.size_limit.as_ref().map(|q| q.0.as_str()), Some("1Mi"));

    let app_c = build_app_container(&app);
    let app_logs = app_c
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .find(|m| m.name == "logs")
        .unwrap();
    assert_eq!(
        app_logs.mount_propagation.as_deref(),
        Some("HostToContainer")
    );

    let init_c = build_enclava_init_container(&app);
    let init_logs = init_c
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .find(|m| m.name == "logs")
        .unwrap();
    assert_eq!(
        init_logs.mount_propagation.as_deref(),
        Some("Bidirectional")
    );
}

#[test]
fn legacy_log_mounts_have_no_propagation() {
    let mut app = sample_app();
    app.log_encryption = Some(LogEncryptionConfig {
        algorithm: "x25519-hpke-v1".to_string(),
        key_id: "logs-prod".to_string(),
        public_key_base64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        public_key_sha256: "sha256:Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU".to_string(),
    });
    for c in [
        build_app_container(&app),
        build_enclava_init_container(&app),
    ] {
        let m = c
            .volume_mounts
            .as_ref()
            .unwrap()
            .iter()
            .find(|m| m.name == "logs")
            .unwrap();
        assert!(
            m.mount_propagation.is_none(),
            "non-v2 layouts keep the plain disk-backed logs mount"
        );
    }
}

#[test]
fn enclava_init_container_mounts_both_luks_devices_and_unlock_socket() {
    let c = build_enclava_init_container(&sample_app());
    let vd = c.volume_devices.as_ref().unwrap();
    assert!(vd.iter().any(|d| d.name == "state"));
    assert!(vd.iter().any(|d| d.name == "tls-state"));
    let vm = c.volume_mounts.as_ref().unwrap();
    assert!(vm.iter().any(|m| m.name == "unlock-socket"));
    assert!(vm.iter().any(|m| m.name == "unlock-channel"));
    assert!(vm.iter().any(|m| m.name == "enclava-init-config"));
    assert!(vm.iter().all(|m| m.name != "caddy-runtime"));
    let state_mount = vm.iter().find(|m| m.name == "state-mount").unwrap();
    let tls_mount = vm.iter().find(|m| m.name == "tls-state-mount").unwrap();
    assert_eq!(
        state_mount.mount_propagation.as_deref(),
        Some("Bidirectional")
    );
    assert_eq!(
        tls_mount.mount_propagation.as_deref(),
        Some("Bidirectional")
    );
}

/// cap#244 review: LUKS private material (detached headers, transient key
/// files) is mount-isolated from the workload — a dedicated volume mounted
/// at /run/enclava-luks in enclava-init ONLY, never referenced by the app
/// container (rootful profiles share UID 0, so /run/enclava uid/mode gates
/// give no isolation there).
#[test]
fn luks_private_material_volume_is_mounted_only_into_enclava_init() {
    let app = sample_app();
    let init = build_enclava_init_container(&app);
    let init_mounts = init.volume_mounts.as_ref().unwrap();
    let luks_mount = init_mounts
        .iter()
        .find(|m| m.name == "luks-material")
        .expect("enclava-init mounts the luks-material volume");
    assert_eq!(luks_mount.mount_path, "/run/enclava-luks");
    assert_ne!(
        luks_mount.read_only,
        Some(true),
        "enclava-init must write private LUKS material"
    );

    let primary = build_app_container(&app);
    let primary_mounts = primary.volume_mounts.as_ref().unwrap();
    assert!(
        primary_mounts.iter().all(|m| m.name != "luks-material"),
        "the workload container must never see the luks-material volume"
    );
    assert!(
        primary_mounts
            .iter()
            .all(|m| m.mount_path != "/run/enclava-luks"),
        "the workload container must never mount /run/enclava-luks"
    );

    let volumes = build_volumes(&app);
    let volume = volumes
        .iter()
        .find(|v| v.name == "luks-material")
        .expect("luks-material volume exists");
    let empty_dir = volume.empty_dir.as_ref().unwrap();
    assert_eq!(
        empty_dir.medium.as_deref(),
        Some("Memory"),
        "LUKS private material must be RAM-backed"
    );
    assert!(empty_dir.size_limit.is_some());
}

// === Prod-strict env pinning cross-check (#169) ===
//
// enclava-init and enclava-wait-exec compile out the env overrides for
// these surfaces under the prod-strict feature (the pod environment is
// host-controlled and unbound to the signed cc_init_data), pinning them
// to the binaries' compiled DEFAULT_* constants. If the manifests ever
// emit values that diverge from those constants, the producer/consumer
// handshake silently desyncs in production while all tests stay green.
// Pin the manifest values to the compiled defaults here so a divergence
// fails CI instead.

/// Compiled defaults mirrored from crates/enclava-wait-exec/src/main.rs
/// (DEFAULT_STARTED_DIR, DEFAULT_READY_FILE) and
/// crates/enclava-init/src/main.rs (started_dir_path default).
const WAIT_EXEC_DEFAULT_STARTED_DIR: &str = "/run/enclava/containers";
const WAIT_EXEC_DEFAULT_READY_FILE: &str = "/run/enclava/init-ready";
const INIT_DEFAULT_STARTED_DIR: &str = "/run/enclava/containers";

fn env_value<'a>(c: &'a k8s_openapi::api::core::v1::Container, name: &str) -> &'a str {
    c.env
        .as_ref()
        .unwrap()
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} missing from container env"))
        .value
        .as_deref()
        .unwrap_or_else(|| panic!("{name} has no value"))
}

#[test]
fn prod_strict_pinned_env_values_match_compiled_defaults() {
    let caddy = build_caddy_container(&sample_app());
    assert_eq!(
        env_value(&caddy, "ENCLAVA_STARTED_DIR"),
        WAIT_EXEC_DEFAULT_STARTED_DIR
    );
    assert_eq!(
        env_value(&caddy, "ENCLAVA_INIT_READY_FILE"),
        WAIT_EXEC_DEFAULT_READY_FILE
    );

    let init = build_enclava_init_container(&sample_app());
    assert_eq!(
        env_value(&init, "ENCLAVA_INIT_STARTED_DIR"),
        INIT_DEFAULT_STARTED_DIR
    );

    let proxy = build_attestation_proxy_container(&sample_app());
    assert_eq!(
        env_value(&proxy, "ENCLAVA_STARTED_DIR"),
        WAIT_EXEC_DEFAULT_STARTED_DIR
    );
}
