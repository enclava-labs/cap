use super::*;
use chrono::TimeDelta;
use enclava_init::config::{AppBindMountConfig, LogEncryptionSection};
use enclava_init::safe_diagnostics::SafeDiagnosticCode;
use enclava_init::tls_certificate::TlsBrokerFailure;
use serde_json::json;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use tempfile::tempdir;

/// Serializes tests that mutate the failure-reporting environment
/// variables, so parallel test threads cannot observe each other's paths.
static FAILURE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct FailureEnvGuard {
    _dir: tempfile::TempDir,
    _surface_overrides: test_surface_paths::Guard,
    error: PathBuf,
    termination: PathBuf,
    stage: PathBuf,
}

impl FailureEnvGuard {
    fn install() -> Self {
        let dir = tempdir().unwrap();
        let error = dir.path().join("init-error");
        let termination = dir.path().join("termination-log");
        let stage = dir.path().join("init-stage");
        // Test-only in-process path overrides: unlike env vars, these work
        // under --features prod-strict (where env_override is compiled out),
        // so the failure-path binary suite stays exercisable there.
        let _surface_overrides = test_surface_paths::install(&[
            ("ENCLAVA_INIT_ERROR_FILE", error.clone()),
            ("ENCLAVA_INIT_TERMINATION_LOG", termination.clone()),
            ("ENCLAVA_INIT_STAGE_FILE", stage.clone()),
        ]);
        // The in-run stage tracker is process-global; reset it so each
        // failure-path test starts from a clean run (no stage recorded).
        set_last_stage(None);
        Self {
            _dir: dir,
            _surface_overrides,
            error,
            termination,
            stage,
        }
    }
}

#[test]
fn public_tls_certificate_handoff_is_optional_and_public_only() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("tls-state/certificates/tls.crt");
    let destination = dir.path().join("runtime/certificates/tls.crt");

    publish_public_tls_certificate(&source, &destination).unwrap();
    assert!(!destination.exists());

    std::fs::create_dir_all(source.parent().unwrap()).unwrap();
    std::fs::write(&source, b"public certificate").unwrap();
    publish_public_tls_certificate(&source, &destination).unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), b"public certificate");
}

#[test]
fn caddy_runtime_certificate_is_published_and_refreshed() {
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("caddy-runtime");
    let certificate = runtime.join("certificates/acme/app.example.test/app.example.test.crt");
    let destination = dir.path().join("public-tls/certificates/tls.crt");
    std::fs::create_dir_all(certificate.parent().unwrap()).unwrap();

    std::fs::write(&certificate, b"initial certificate").unwrap();
    publish_caddy_runtime_certificate(&runtime, &destination).unwrap();
    assert_eq!(std::fs::read(&destination).unwrap(), b"initial certificate");

    std::fs::write(&certificate, b"renewed certificate").unwrap();
    publish_caddy_runtime_certificate(&runtime, &destination).unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), b"renewed certificate");
}

#[test]
fn ready_probe_reflects_ready_file_state() {
    let dir = tempdir().unwrap();
    let ready = dir.path().join("run/enclava/init-ready");
    let contents = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();

    assert!(!probe_ready(&contents(&ready), false));
    mark_ready_file(&ready).unwrap();
    assert!(probe_ready(&contents(&ready), false));
    clear_ready_file(&ready).unwrap();
    assert!(!probe_ready(&contents(&ready), false));
    assert_eq!(std::fs::read_to_string(&ready).unwrap(), "not-ready\n");
}

#[test]
fn failure_surfaces_render_safe_json_and_stage_markers_stay_in_stage_file() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    record_stage("provisioning static tls certificate").unwrap();

    // Model the kubelet's bind-mounted termination log: an existing file
    // whose inode must survive the failure-path write (a rename over a
    // mounted file fails with EBUSY, so the safe JSON must be written in
    // place).
    std::fs::write(
        &env.termination,
        "much longer previous termination content that must be fully replaced\n",
    )
    .unwrap();
    let termination_inode_before = std::fs::metadata(&env.termination).unwrap().ino();

    // A bootstrap failure whose anyhow chain carries broker provider text
    // and supplied values, wrapped in the same contextual layers run()
    // adds around TLS provisioning.
    let deadline = chrono::Utc::now() + TimeDelta::hours(1);
    let error = anyhow::Error::new(TlsBrokerFailure {
        diagnostic: SafeBootstrapDiagnostic::new(
            SafeDiagnosticCode::AcmeRateLimited,
            Some(deadline),
        ),
    })
    .context("provisioning static TLS certificate")
    .context("chain detail SYNTHETIC-PROVIDER-SENTINEL at /supplied/raw-path");
    report_failure(&error);

    let expected = json!({
        "error": "acme_rate_limited",
        "terminal": true,
        "retry_after": deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "failed_step": serde_json::Value::Null,
        "transport_attempts": serde_json::Value::Null,
        "transport_elapsed_ms": serde_json::Value::Null,
        "broker_refusal_code": serde_json::Value::Null,
        "failed_stage": "provisioning static tls certificate",
    });
    let error_body = std::fs::read_to_string(&env.error).unwrap();
    let termination_body = std::fs::read_to_string(&env.termination).unwrap();
    assert_eq!(error_body, termination_body);
    for body in [&error_body, &termination_body] {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body.trim()).unwrap(),
            expected,
            "failure surfaces must carry exactly the safe contract: {body}"
        );
        assert!(body.ends_with('\n'));
        assert!(!body.contains("SYNTHETIC-PROVIDER-SENTINEL"));
        assert!(!body.contains("/supplied/raw-path"));
        assert!(!body.contains("provisioning static TLS certificate"));
    }

    // Stage markers remain available in their own file for operators.
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "provisioning static tls certificate\n"
    );
    // The existing (mounted-style) termination file was rewritten in
    // place: same inode, fully replaced content.
    assert_eq!(
        std::fs::metadata(&env.termination).unwrap().ino(),
        termination_inode_before,
        "termination log must be written in place, never renamed over"
    );
}

#[test]
fn generic_bootstrap_failures_render_generic_safe_code() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    record_stage("opening luks volumes").unwrap();
    let error =
        anyhow!("opening supplied device /supplied/raw-device failed: SYNTHETIC-IO-SENTINEL")
            .context("opening luks volumes");
    report_failure(&error);

    let error_body = std::fs::read_to_string(&env.error).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(error_body.trim()).unwrap(),
        json!({
            "error": "enclava_init_failed",
            "terminal": true,
            "retry_after": null,
            "failed_step": serde_json::Value::Null,
            "transport_attempts": serde_json::Value::Null,
            "transport_elapsed_ms": serde_json::Value::Null,
            "broker_refusal_code": serde_json::Value::Null,
            "failed_stage": "opening luks volumes",
        }),
        "unknown failures must degrade to the generic safe code: {error_body}"
    );
    assert!(!error_body.contains("SYNTHETIC-IO-SENTINEL"));
    assert!(!error_body.contains("/supplied/raw-device"));
    assert_eq!(
        std::fs::read_to_string(&env.termination).unwrap(),
        error_body
    );
}

#[test]
fn restart_boot_never_clobbers_the_latched_failure_stage() {
    // cap#397: after a terminal failure, the next container instance's
    // boot markers used to overwrite the stage file within seconds while
    // the error file persisted — the surfaced pair then named a stage the
    // failure never reached. While the failure is latched, the stage file
    // must keep naming the latched failure's stage.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    // v1 runs through boot and dies at the bind-mount stage.
    record_stage("binding workload mount namespaces").unwrap();
    report_failure(&anyhow!("bind mounts failed"));
    let latched_error = std::fs::read_to_string(&env.error).unwrap();
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "binding workload mount namespaces\n"
    );

    // v2 restarts and re-records its early boot stages: the latched pair
    // must stay put, not regress to v2's early progress.
    for stage in [
        "loading config",
        "validating signed config",
        "verifying trustee policy",
        "waiting for owner seed",
    ] {
        record_stage(stage).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "binding workload mount namespaces\n",
        "a restarted instance must not clobber the latched failure's stage"
    );
    assert_eq!(
        std::fs::read_to_string(&env.error).unwrap(),
        latched_error,
        "the latched error file must survive the restart's boot markers"
    );

    // Recovery past the owner-seed handoff clears the latch and live
    // stage markers resume.
    clear_error_file(&error_file_path());
    record_stage("opening luks volumes").unwrap();
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "opening luks volumes\n"
    );
}

#[test]
fn re_latched_failure_re_pairs_stage_and_error_files() {
    // cap#397 class fix: a restarted instance that fails BEFORE the seed
    // handoff (while the previous failure is still latched) must re-pair
    // both surfaces to its own failure — the stage file names the stage
    // this run actually failed at, not the frozen earlier one.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    record_stage("binding workload mount namespaces").unwrap();
    report_failure(&anyhow!("bind mounts failed"));

    // v2 restarts (frozen), then fails earlier than the frozen stage.
    record_stage("loading config").unwrap();
    record_stage("verifying trustee policy").unwrap();
    report_failure(&anyhow!("trustee policy rejected"));

    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "verifying trustee policy\n",
        "the latch must re-write the stage marker to the failing stage"
    );
    let error_body = std::fs::read_to_string(&env.error).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(error_body.trim()).unwrap(),
        json!({
            "error": "enclava_init_failed",
            "terminal": true,
            "retry_after": null,
            "failed_step": serde_json::Value::Null,
            "transport_attempts": serde_json::Value::Null,
            "transport_elapsed_ms": serde_json::Value::Null,
            "broker_refusal_code": serde_json::Value::Null,
            "failed_stage": "verifying trustee policy",
        }),
        "the error payload must name the stage this failure occurred at: {error_body}"
    );
    assert_eq!(
        std::fs::read_to_string(&env.termination).unwrap(),
        error_body
    );
}

#[test]
fn stage_less_latch_drops_the_marker_instead_of_naming_a_stage_it_never_reached() {
    // cap#397 class invariant: the stage file never names a stage other
    // than the latched failure's. A failure latched without any recorded
    // stage (defensive: pre-first-marker failure) must drop the marker —
    // a stale one would name a stage this failure never reached.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    record_stage("binding workload mount namespaces").unwrap();
    report_failure(&anyhow!("bind mounts failed"));
    assert!(env.stage.exists());

    set_last_stage(None);
    report_failure(&anyhow!("failed before the first stage marker"));

    assert!(
        !env.stage.exists(),
        "a stage-less failure must not leave a stale stage marker"
    );
    let error_body = std::fs::read_to_string(&env.error).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(error_body.trim()).unwrap(),
        json!({
            "error": "enclava_init_failed",
            "terminal": true,
            "retry_after": null,
            "failed_step": serde_json::Value::Null,
            "transport_attempts": serde_json::Value::Null,
            "transport_elapsed_ms": serde_json::Value::Null,
            "broker_refusal_code": serde_json::Value::Null,
            "failed_stage": null,
        }),
        "an unrecorded stage renders as null: {error_body}"
    );
    assert_eq!(
        std::fs::read_to_string(&env.termination).unwrap(),
        error_body
    );
}

#[test]
fn crash_between_the_pair_writes_is_healed_at_the_next_boot() {
    // cap#400 review (crash window): record_failure_file writes the stage
    // file and the error file as two separate atomic writes. If the
    // container dies between them, the stage file names the half-latched
    // failure while the error file still carries the previous one — and
    // the freeze alone would preserve that mismatched pair forever. The
    // next boot must reconcile the pair back to the last durably-latched
    // failure.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    // v1 dies at the bind-mount stage: the pair latches coherently.
    record_stage("binding workload mount namespaces").unwrap();
    report_failure(&anyhow!("bind mounts failed"));
    let latched_error = std::fs::read_to_string(&env.error).unwrap();

    // v2 restarts and fails at trustee policy, but the container dies
    // after the stage write landed and before the error write did: the
    // stage file moved on, the error file never got v2's payload.
    std::fs::write(&env.stage, "verifying trustee policy\n").unwrap();

    // v3 boots: engaging the freeze must repair the stage file back to
    // the latched error's failed_stage and then keep it frozen.
    record_stage("loading config").unwrap();
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "binding workload mount namespaces\n",
        "the next boot must heal the crash-window mismatch back to the latched failure's stage"
    );
    assert_eq!(
        std::fs::read_to_string(&env.error).unwrap(),
        latched_error,
        "the latched error file is the authority and must stay untouched"
    );
    record_stage("waiting for owner seed").unwrap();
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "binding workload mount namespaces\n",
        "the healed pair must stay frozen against later boot markers"
    );

    // The other half of the window — the stage write lost entirely —
    // heals the same way: the latch re-pairs its own marker.
    std::fs::remove_file(&env.stage).unwrap();
    record_stage("validating signed config").unwrap();
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "binding workload mount namespaces\n",
        "a lost marker must be re-paired from the latched error's failed_stage"
    );
}

#[test]
fn freeze_reconciles_a_stray_marker_against_a_stage_less_latched_error() {
    // cap#400 review (crash window): a stage-less re-latch clears the
    // marker before writing the error file; a crash in between leaves a
    // stray marker beside a `failed_stage: null` latch. The freeze must
    // drop it — the latched failure never reached that stage.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    std::fs::write(
        &env.error,
        "{\"error\":\"enclava_init_failed\",\"terminal\":true,\"retry_after\":null,\"failed_stage\":null,\"transport_attempts\":null,\"transport_elapsed_ms\":null}\n",
    )
    .unwrap();
    std::fs::write(&env.stage, "binding workload mount namespaces\n").unwrap();

    record_stage("loading config").unwrap();
    assert!(
        !env.stage.exists(),
        "a stray marker beside a stage-less latch must be dropped at the freeze"
    );
}

#[test]
fn freeze_leaves_the_marker_alone_for_a_legacy_latched_error() {
    // Pre-#397 latches carry no failed_stage field; the freeze cannot
    // know a better marker, so it must hold the existing one unchanged
    // rather than guess or clear it.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    std::fs::write(
        &env.error,
        "{\"error\":\"enclava_init_failed\",\"terminal\":true,\"retry_after\":null,\"transport_attempts\":null,\"transport_elapsed_ms\":null}\n",
    )
    .unwrap();
    std::fs::write(&env.stage, "opening luks volumes\n").unwrap();

    record_stage("loading config").unwrap();
    record_stage("waiting for owner seed").unwrap();
    assert_eq!(
        std::fs::read_to_string(&env.stage).unwrap(),
        "opening luks volumes\n",
        "a legacy latch without failed_stage must keep its marker frozen as-is"
    );
}

#[test]
fn recovery_clears_stale_failure_file() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();

    report_failure(&anyhow!("bootstrap failed"));
    assert!(env.error.exists());

    // The existing clear/reset lifecycle (run after the owner seed is
    // acquired and on unlock attempts) removes the stale failure file.
    clear_error_file(&error_file_path());
    assert!(!env.error.exists());

    // Clearing again (no stale error) stays a no-op.
    clear_error_file(&error_file_path());
    assert!(!env.error.exists());
}

#[test]
fn termination_log_write_is_in_place_like_a_mounted_file() {
    let dir = tempdir().unwrap();
    let termination = dir.path().join("termination-log");
    // Model the kubelet's bind-mounted /dev/termination-log: an existing
    // file whose inode must survive the write. Renaming over a mounted
    // file fails with EBUSY, so only an in-place write reaches it; the
    // inode staying identical proves no tmp+rename was attempted.
    std::fs::write(
        &termination,
        "much longer previous termination content that must be fully replaced\n",
    )
    .unwrap();
    let inode_before = std::fs::metadata(&termination).unwrap().ino();

    write_termination_log_in_place(
        &termination,
        b"{\"error\":\"enclava_init_failed\",\"retry_after\":null,\"terminal\":true,\"transport_attempts\":null,\"transport_elapsed_ms\":null}\n",
    )
    .unwrap();

    assert_eq!(
        std::fs::read_to_string(&termination).unwrap(),
        "{\"error\":\"enclava_init_failed\",\"retry_after\":null,\"terminal\":true,\"transport_attempts\":null,\"transport_elapsed_ms\":null}\n",
        "existing content must be fully replaced (truncated), not appended"
    );
    assert_eq!(
        std::fs::metadata(&termination).unwrap().ino(),
        inode_before,
        "in-place write must keep the mounted file's inode (no rename)"
    );
    let siblings = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name() != "termination-log")
        .count();
    assert_eq!(siblings, 0, "no rename-style temp siblings may be created");
}

#[test]
fn container_sentinel_names_are_single_path_components() {
    assert_eq!(validate_sentinel_name("web").unwrap(), "web");
    assert!(validate_sentinel_name("../web").is_err());
    assert!(validate_sentinel_name("web/sidecar").is_err());
}

#[test]
fn container_sentinel_names_reject_record_injection_characters() {
    // Newlines inject extra key=value lines into the sentinel record and
    // '=' corrupts the key; both must be rejected (#137).
    for name in [
        "web\npid=1",
        "web\n",
        "con=tainer",
        "web\r",
        "web\ttab",
        "web\0nul",
    ] {
        assert!(validate_sentinel_name(name).is_err(), "{name:?}");
    }
    assert_eq!(
        validate_sentinel_name("tenant-ingress").unwrap(),
        "tenant-ingress"
    );
}

#[test]
fn sentinel_with_wrong_owner_gid_is_rejected() {
    let dir = tempdir().unwrap();
    write_fake_proc(dir.path(), 789, "web", 10001, 10001, 555);
    let sentinel = dir.path().join("web");
    std::fs::write(&sentinel, "").unwrap();
    // The record mirrors the real inode gid so the only mismatch is the
    // expected gid; this exercises the inode-owner-gid rejection on every
    // host (the tempdir file inherits the runner's gid, whatever it is).
    let inode_gid = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&sentinel).unwrap());
    std::fs::write(
        &sentinel,
        format!(
            "version=1\ncontainer=web\npid=789\nuid=10001\ngid={inode_gid}\nstart_time_ticks=555\n"
        ),
    )
    .unwrap();
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&sentinel).unwrap());
    // expected gid differs from the inode gid by construction.
    let expected_gid = inode_gid.wrapping_add(1);
    let err = read_sentinel_pid(
        &sentinel,
        dir.path(),
        "web",
        ExpectedIdentity {
            uid,
            gid: expected_gid,
        },
    )
    .unwrap_err();
    // "owner gid" pins the inode-gid rejection specifically; the record-gid
    // mismatch message says "sentinel gid ..." instead.
    assert!(
        err.to_string().contains("owner gid"),
        "unexpected error: {err}"
    );
}

#[test]
fn sentinel_group_writable_mode_is_rejected() {
    let dir = tempdir().unwrap();
    write_fake_proc(dir.path(), 789, "web", 10001, 10001, 555);
    let sentinel = dir.path().join("web");
    std::fs::write(
        &sentinel,
        "version=1\ncontainer=web\npid=789\nuid=10001\ngid=10001\nstart_time_ticks=555\n",
    )
    .unwrap();
    let meta = std::fs::metadata(&sentinel).unwrap();
    let uid = std::os::unix::fs::MetadataExt::uid(&meta);
    let gid = std::os::unix::fs::MetadataExt::gid(&meta);
    // Make the sentinel group-writable while keeping the current owner
    // uid/gid, so only the new mode check can reject it.
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o660)).unwrap();

    let err =
        read_sentinel_pid(&sentinel, dir.path(), "web", ExpectedIdentity { uid, gid }).unwrap_err();
    assert!(
        err.to_string().contains("group- or world-writable"),
        "unexpected error: {err}"
    );
}

#[test]
fn sentinel_matching_owner_gid_and_read_only_mode_is_accepted() {
    let dir = tempdir().unwrap();
    // Fake /proc, record, file ownership, and expectation all carry the
    // test process's real ids (unprivileged tests cannot chown to
    // arbitrary identities) with an owner-only mode: the acceptance path.
    let probe = dir.path().join("probe");
    std::fs::write(&probe, b"").unwrap();
    let meta = std::fs::metadata(&probe).unwrap();
    let uid = std::os::unix::fs::MetadataExt::uid(&meta);
    let gid = std::os::unix::fs::MetadataExt::gid(&meta);
    write_fake_proc(dir.path(), 789, "web", uid, gid, 555);
    let sentinel = dir.path().join("web");
    std::fs::write(
        &sentinel,
        format!("version=1\ncontainer=web\npid=789\nuid={uid}\ngid={gid}\nstart_time_ticks=555\n"),
    )
    .unwrap();
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o600)).unwrap();

    let pid =
        read_sentinel_pid(&sentinel, dir.path(), "web", ExpectedIdentity { uid, gid }).unwrap();
    assert_eq!(pid, 789);
}

/// The mount id the kernel's mount table gives for the mount at `at`.
fn mount_id_in_the_mount_table(at: &str) -> Option<u64> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let id = fields.next()?.parse::<u64>().ok()?;
            (fields.nth(3)? == at).then_some(id)
        })
        .next_back()
}

#[test]
fn a_look_at_a_path_tells_the_object_and_the_mount_it_is_on() {
    use namespace_bind::look_at;
    let dir = tempdir().unwrap();
    let one = dir.path().join("one");
    let two = dir.path().join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    let identity = |path: &Path| {
        let meta = std::fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    };

    // The same object as an ordinary stat names, and a different one for
    // another directory.
    let seen = look_at(&one).unwrap().expect("the directory is there");
    assert_eq!(seen.identity, identity(&one));
    assert_ne!(seen.identity, identity(&two));
    assert!(!seen.mount_root, "a plain directory is no mount");
    // Through a symlink it is the object the link leads to.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&one, &link).unwrap();
    assert_eq!(look_at(&link).unwrap().unwrap().identity, identity(&one));

    // A path that leads nowhere shows nothing.
    assert_eq!(look_at(&dir.path().join("absent")).unwrap(), None);
    assert_eq!(look_at(&one.join("absent/below")).unwrap(), None);
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert_eq!(look_at(&file.join("below")).unwrap(), None);
    // A path that cannot be looked at is an error, not "another object".
    let unreadable = dir.path().join("loop");
    std::os::unix::fs::symlink("loop", &unreadable).unwrap();
    assert!(look_at(&unreadable.join("data")).is_err());

    // The mount is the one the kernel's own table names, and its root is
    // told from what lies inside it.
    let proc = look_at(Path::new("/proc")).unwrap().unwrap();
    assert!(proc.mount_root);
    assert_eq!(proc.mount, mount_id_in_the_mount_table("/proc"));
    let inside = look_at(Path::new("/proc/self/status")).unwrap().unwrap();
    assert_eq!(inside.mount, proc.mount);
    assert!(!inside.mount_root);
    assert_ne!(seen.mount, proc.mount);
}

#[test]
fn where_a_path_ends_up_is_followed_as_far_as_it_exists() {
    use namespace_bind::{look_at, reached_mount};
    let dir = tempdir().unwrap();
    let here = look_at(dir.path()).unwrap().unwrap().mount;
    let proc = look_at(Path::new("/proc")).unwrap().unwrap().mount;
    assert!(here.is_some() && proc.is_some() && here != proc);

    // What is there, and what is not there below something that is.
    std::fs::create_dir(dir.path().join("data")).unwrap();
    assert_eq!(reached_mount(&dir.path().join("data")).unwrap(), here);
    assert_eq!(reached_mount(&dir.path().join("data/a/b/c")).unwrap(), here);
    // A link on the way that leads nowhere is followed to where its way
    // ends: here, onto another mount.
    std::os::unix::fs::symlink("/proc/no-such-entry/below", dir.path().join("away")).unwrap();
    assert_eq!(reached_mount(&dir.path().join("away")).unwrap(), proc);
    assert_eq!(
        reached_mount(&dir.path().join("away/further")).unwrap(),
        proc
    );
    // A relative one is taken from the directory it stands in.
    std::os::unix::fs::symlink("data/not-there", dir.path().join("near")).unwrap();
    assert_eq!(reached_mount(&dir.path().join("near")).unwrap(), here);
    // Links that lead in a circle cannot be looked at: an error, as for
    // any path that cannot be.
    std::os::unix::fs::symlink("loop", dir.path().join("loop")).unwrap();
    assert!(reached_mount(&dir.path().join("loop/data")).is_err());
}

#[test]
fn a_path_is_covered_only_by_the_mount_of_a_later_bind() {
    use namespace_bind::{led_onto_a_later_bind, look_at};
    let dir = tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let proc = look_at(Path::new("/proc")).unwrap().unwrap().mount;
    // Another mount that neither path has anything to do with.
    let elsewhere = look_at(Path::new("/sys")).unwrap().unwrap().mount;
    assert!(proc.is_some() && elsewhere.is_some() && proc != elsewhere);

    // No later bind is in place: nothing covers the path, wherever it
    // leads. That another bind follows in the list is not enough.
    assert!(!led_onto_a_later_bind(&data, &[]).unwrap());
    assert!(!led_onto_a_later_bind(&data, &[None, None]).unwrap());
    assert!(!led_onto_a_later_bind(&dir.path().join("absent"), &[None]).unwrap());
    // A later bind has a mount, and the path has nothing to do with it.
    assert!(!led_onto_a_later_bind(&data, &[proc]).unwrap());

    // With `/proc` standing in for a later bind's mount: a path below
    // where it is mounted, there or not, leads onto it.
    for below in ["/proc", "/proc/self", "/proc/no-such-entry/below"] {
        assert!(
            led_onto_a_later_bind(Path::new(below), &[None, proc]).unwrap(),
            "{below}"
        );
        assert!(
            !led_onto_a_later_bind(Path::new(below), &[elsewhere]).unwrap(),
            "{below}"
        );
    }
    // So does a path that a link sends there.
    std::os::unix::fs::symlink("/proc/no-such-entry", dir.path().join("away")).unwrap();
    assert!(led_onto_a_later_bind(&dir.path().join("away"), &[proc]).unwrap());
}

#[test]
fn storage_directories_are_opened_beneath_the_state_root_without_following_links() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(state.join("app-data/nested")).unwrap();
    std::fs::create_dir(dir.path().join("outside")).unwrap();
    std::fs::write(state.join("a-file"), b"").unwrap();
    std::os::unix::fs::symlink("app-data", state.join("linked")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("outside"), state.join("abroad")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("outside"), state.join("app-data/out")).unwrap();
    let root = namespace_bind::open_state_root(&state).unwrap();
    let opened = |subdir: &str| namespace_bind::open_dir_beneath(&root, subdir);
    let identity = |path: &Path| {
        let meta = std::fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    };

    // A real directory, at any depth: the descriptor is that directory.
    for subdir in ["app-data", "app-data/nested"] {
        assert_eq!(
            namespace_bind::identity_of(&opened(subdir).unwrap()).unwrap(),
            identity(&state.join(subdir)),
            "{subdir}"
        );
    }
    // A name that is a symlink is refused, wherever it leads and wherever
    // in the path it stands.
    for subdir in ["linked", "abroad", "app-data/out", "linked/nested"] {
        assert!(opened(subdir).is_err(), "{subdir} was followed");
    }
    // So is anything that would leave the state root, or is no directory.
    for subdir in ["../outside", "app-data/../../outside", "a-file", "absent"] {
        assert!(opened(subdir).is_err(), "{subdir} was opened");
    }
    // The state root itself must be a directory, not a link to one.
    let alias = dir.path().join("state-alias");
    std::os::unix::fs::symlink(&state, &alias).unwrap();
    assert!(namespace_bind::open_state_root(&alias).is_err());
}

#[test]
fn a_storage_directory_is_created_and_owned_through_what_was_opened() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("kept"), b"").unwrap();
    let root = namespace_bind::open_state_root(&state).unwrap();
    let (uid, gid) = own_ids();
    let app = numeric_identity(uid, gid);

    // A missing directory is created, with what is above it.
    prepare_app_bind_source(&root, "app-data/nested", app).unwrap();
    assert!(state.join("app-data/nested").is_dir());
    // One that exists is kept, with what it holds.
    std::fs::write(state.join("app-data/nested/file"), b"data").unwrap();
    prepare_app_bind_source(&root, "app-data/nested", app).unwrap();
    assert_eq!(
        std::fs::read(state.join("app-data/nested/file")).unwrap(),
        b"data"
    );

    // A name that is a symlink is refused: nothing is created behind it
    // and nothing there changes hands.
    std::os::unix::fs::symlink(&outside, state.join("linked")).unwrap();
    assert!(prepare_app_bind_source(&root, "linked", app).is_err());
    assert!(prepare_app_bind_source(&root, "linked/below", app).is_err());
    // Also when the link stays below the state root.
    std::os::unix::fs::symlink("app-data", state.join("alias")).unwrap();
    assert!(prepare_app_bind_source(&root, "alias", app).is_err());
    assert!(prepare_app_bind_source(&root, "alias/new", app).is_err());
    assert!(!state.join("app-data/new").exists());

    // A first boot reports it as the step a bind pass reports.
    let mut cfg = config_owned_by_this_process();
    cfg.state.mount_path = state.to_string_lossy().to_string();
    cfg.state_root = cfg.state.mount_path.clone();
    cfg.tls_state.mount_path = state.join("tls-state").to_string_lossy().to_string();
    cfg.app_bind_mounts = vec![AppBindMountConfig {
        subdir: "alias".to_string(),
        mount_path: "/app/data".to_string(),
    }];
    let refused = prepare_app_bind_sources(&cfg, Path::new(&cfg.state.mount_path)).unwrap_err();
    assert_eq!(
        enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&refused).step(),
        Some(InitFailedStep::BindSourceFailed)
    );
    assert!(!outside.join("below").exists());
    assert_eq!(
        std::fs::read_dir(&outside).unwrap().count(),
        1,
        "something was created behind the link"
    );
}

#[test]
fn namespace_bind_chroots_to_workload_proc_root() {
    let root = workload_proc_root_path(42);

    assert_eq!(root, PathBuf::from("/proc/42/root"));
}

#[test]
fn namespace_bind_targets_are_absolute_paths_in_the_workload_root() {
    assert_eq!(
        workload_target_path(42, Path::new("/app/logs")).unwrap(),
        PathBuf::from("/app/logs")
    );
    assert!(workload_target_path(42, Path::new("relative/path")).is_err());
}

#[test]
fn caddy_tls_bind_source_is_below_tls_state_root() {
    assert_eq!(
        caddy_tls_bind_dir(Path::new("/state/tls-state")),
        PathBuf::from("/state/tls-state/tenant-ingress")
    );
}

#[test]
fn log_spool_state_dir_lives_below_the_reserved_managed_config_root() {
    // cap#290 review: the spool sits under .enclava so tenant
    // storage_paths subdirs cannot collide with it.
    assert_eq!(
        log_spool_state_dir(Path::new("/state")),
        PathBuf::from("/state/.enclava/log-spool")
    );
}

#[test]
fn static_broker_tls_does_not_back_sync_ephemeral_caddy_runtime() {
    let dir = tempdir().unwrap();
    let mut cfg = config_with_signed_cc(dir.path(), "");

    assert!(caddy_runtime_back_sync_required(&cfg));
    cfg.tls_certificate_broker_url = Some("https://broker.example.test".to_string());
    assert!(!caddy_runtime_back_sync_required(&cfg));
}

#[test]
fn managed_config_dir_is_prepared_for_proxy_writes_and_workload_reads() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let mut chowned = Vec::new();

    prepare_managed_config_dir_at(&state_root, 10001, 0o750, |path, identity| {
        chowned.push((path.to_path_buf(), identity));
        Ok(())
    })
    .unwrap();

    let managed_root = state_root.join(".enclava");
    let config_dir = state_root.join(".enclava/config");
    assert!(managed_root.is_dir());
    assert!(config_dir.is_dir());
    assert_eq!(
        chowned,
        vec![
            (
                managed_root.clone(),
                ExecIdentity {
                    uid: 0,
                    gid: 10001,
                    kind: IdentityKind::Numeric,
                },
            ),
            (
                config_dir.clone(),
                ExecIdentity {
                    uid: 0,
                    gid: 10001,
                    kind: IdentityKind::Numeric,
                },
            ),
        ]
    );

    let managed_mode = std::fs::metadata(&managed_root)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let config_mode = std::fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(managed_mode, 0o750);
    assert_eq!(config_mode, 0o750);
}

#[test]
fn managed_config_dir_can_be_prepared_root_only_for_platform_supervisor() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let mut chowned = Vec::new();

    prepare_managed_config_dir_at(&state_root, 0, 0o700, |path, identity| {
        chowned.push((path.to_path_buf(), identity));
        Ok(())
    })
    .unwrap();

    let managed_root = state_root.join(".enclava");
    let config_dir = state_root.join(".enclava/config");
    assert_eq!(
        chowned,
        vec![
            (
                managed_root.clone(),
                ExecIdentity {
                    uid: 0,
                    gid: 0,
                    kind: IdentityKind::Numeric,
                },
            ),
            (
                config_dir.clone(),
                ExecIdentity {
                    uid: 0,
                    gid: 0,
                    kind: IdentityKind::Numeric,
                },
            ),
        ]
    );
    let managed_mode = std::fs::metadata(&managed_root)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let config_mode = std::fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(managed_mode, 0o700);
    assert_eq!(config_mode, 0o700);
}

#[test]
fn caddy_runtime_sync_copies_nested_files_and_skips_symlinks() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    std::fs::create_dir_all(src.join("caddy/certificates")).unwrap();
    std::fs::create_dir_all(src.join("locks")).unwrap();
    std::fs::write(src.join("caddy/certificates/site.crt"), b"cert").unwrap();
    std::fs::write(src.join("locks/issue_cert.lock"), b"lock").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/passwd", src.join("skip-link")).unwrap();

    sync_dir_contents(&src, &dst).unwrap();

    assert_eq!(
        std::fs::read(dst.join("caddy/certificates/site.crt")).unwrap(),
        b"cert"
    );
    assert!(!dst.join("skip-link").exists());
    assert!(!dst.join("locks").exists());
}

#[test]
fn caddy_runtime_handoff_reowns_copied_tree_for_caddy() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    std::fs::create_dir_all(src.join("certificates")).unwrap();
    std::fs::write(src.join("certificates/tls.key"), b"key").unwrap();
    let caddy_identity = numeric_identity(10002, 10002);

    let mut chowned = Vec::new();
    seed_caddy_runtime_handoff_at(&src, &dst, caddy_identity, |path, identity| {
        chowned.push((path.to_path_buf(), identity));
        Ok(())
    })
    .unwrap();

    assert_eq!(
        std::fs::read(dst.join("certificates/tls.key")).unwrap(),
        b"key"
    );
    assert_eq!(chowned, vec![(dst, caddy_identity)]);
}

#[test]
fn tenant_ingress_bind_plan_uses_shared_tls_mount_not_namespace_bind() {
    let dir = tempdir().unwrap();
    let cfg = config_with_signed_cc(dir.path(), "");
    let workload = WorkloadNamespace {
        name: "tenant-ingress".to_string(),
        pid: 1234,
    };

    let mounts = bind_mount_plan_for_workload(&cfg, &workload).unwrap();

    assert!(mounts.is_empty());
}

#[test]
fn attestation_proxy_bind_plan_is_empty_even_with_app_data_binds() {
    let dir = tempdir().unwrap();
    let mut cfg = config_with_signed_cc(dir.path(), "");
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: "app-data".to_string(),
        mount_path: "/app/data".to_string(),
    });

    let proxy = WorkloadNamespace {
        name: "attestation-proxy".to_string(),
        pid: 1234,
    };
    assert!(
        bind_mount_plan_for_workload(&cfg, &proxy)
            .unwrap()
            .is_empty()
    );

    let primary = WorkloadNamespace {
        name: "web".to_string(),
        pid: 1234,
    };
    assert_eq!(
        bind_mount_plan_for_workload(&cfg, &primary).unwrap().len(),
        1
    );
}

fn unsigned_config() -> Config {
    Config {
        mode: Mode::Autounlock,
        state: VolumeConfig {
            device: "/dev/csi0".to_string(),
            mapping_name: "cap-state".to_string(),
            mount_path: "/state".to_string(),
            hkdf_info: "state-luks-key".to_string(),
        },
        tls_state: VolumeConfig {
            device: "/dev/csi1".to_string(),
            mapping_name: "cap-tls-state".to_string(),
            mount_path: "/state/tls-state".to_string(),
            hkdf_info: "tls-state-luks-key".to_string(),
        },
        unlock_socket: "/run/enclava/unlock.sock".to_string(),
        state_root: "/state".to_string(),
        attempts_path: "/run/enclava/unlock-attempts".to_string(),
        app_uid: 10001,
        app_gid: 10001,
        managed_config_gid: None,
        managed_config_dir_mode: None,
        caddy_uid: 10002,
        caddy_gid: 10002,
        app_bind_mounts: Vec::new(),
        kbs_url: Some("http://127.0.0.1:8006/cdh/resource".to_string()),
        kbs_resource_path: Some("default/app-owner/seed-encrypted".to_string()),
        argon2_salt_hex: Some("aa".repeat(32)),
        trustee_policy_read_available: true,
        workload_artifacts_url: Some("file:///artifacts.json".to_string()),
        tls_certificate_broker_url: None,
        tls_certificate_hostnames: Vec::new(),
        tls_certificate_retiring_hostnames: Vec::new(),
        tls_certificate_trust_anchors_pem: None,
        trustee_policy_url: Some("file:///policy.json".to_string()),
        kbs_attestation_token_url: "http://127.0.0.1:8006/aa/token?token_type=kbs".to_string(),
        cc_init_data_path: None,
        platform_trustee_policy_pubkey_hex: None,
        signing_service_pubkey_hex: None,
        log_encryption: None,
    }
}

fn signed_cc_claims_toml(cfg: &Config) -> String {
    let mounts = serde_json::to_string(
        &cfg.app_bind_mounts
            .iter()
            .map(|mount| {
                serde_json::json!({
                    "subdir": mount.subdir,
                    "mount_path": mount.mount_path,
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut out = format!(
        r#"
version = "0.1.0"
algorithm = "sha256"

[data]
argon2_salt_hex = "{argon2}"
kbs_url = "{kbs_url}"
kbs_resource_path = "{kbs_path}"
kbs_attestation_token_url = "{token}"
mode = "{mode}"
state_device = "{state_device}"
state_mapping_name = "{state_mapping}"
state_mount_path = "{state_mount}"
state_hkdf_info = "{state_hkdf}"
tls_state_device = "{tls_device}"
tls_state_mapping_name = "{tls_mapping}"
tls_state_mount_path = "{tls_mount}"
tls_state_hkdf_info = "{tls_hkdf}"
unlock_socket = "{unlock}"
attempts_path = "{attempts}"
state_root = "{state_root}"
app_uid = {app_uid}
app_gid = {app_gid}
caddy_uid = {caddy_uid}
caddy_gid = {caddy_gid}
app_bind_mounts = {mounts}
trustee_policy_read_available = "{trustee}"
"#,
        argon2 = cfg.argon2_salt_hex.as_deref().unwrap_or(""),
        kbs_url = cfg.kbs_url.as_deref().unwrap_or(""),
        kbs_path = cfg.kbs_resource_path.as_deref().unwrap_or(""),
        token = cfg.kbs_attestation_token_url,
        mode = match cfg.mode {
            Mode::Autounlock => "autounlock",
            Mode::Password => "password",
        },
        state_device = cfg.state.device,
        state_mapping = cfg.state.mapping_name,
        state_mount = cfg.state.mount_path,
        state_hkdf = cfg.state.hkdf_info,
        tls_device = cfg.tls_state.device,
        tls_mapping = cfg.tls_state.mapping_name,
        tls_mount = cfg.tls_state.mount_path,
        tls_hkdf = cfg.tls_state.hkdf_info,
        unlock = cfg.unlock_socket,
        attempts = cfg.attempts_path,
        state_root = cfg.state_root,
        app_uid = cfg.app_uid,
        app_gid = cfg.app_gid,
        caddy_uid = cfg.caddy_uid,
        caddy_gid = cfg.caddy_gid,
        mounts = serde_json::to_string(&mounts).unwrap(),
        trustee = if cfg.trustee_policy_read_available {
            "true"
        } else {
            "false"
        },
    );
    if let Some(gid) = cfg.managed_config_gid {
        out.push_str(&format!("managed_config_gid = {gid}\n"));
    }
    if let Some(anchors) = cfg.tls_certificate_trust_anchors_pem.as_deref() {
        out.push_str(&format!(
            "tls_certificate_trust_anchors_pem = {}\n",
            serde_json::to_string(anchors).unwrap()
        ));
    }
    if let Some(mode) = cfg.managed_config_dir_mode {
        out.push_str(&format!("managed_config_dir_mode = {mode}\n"));
    }
    if cfg.trustee_policy_read_available {
        if let Some(url) = cfg.workload_artifacts_url.as_deref() {
            out.push_str(&format!(
                "workload_artifacts_url = {}\n",
                serde_json::to_string(url).unwrap()
            ));
        }
        if let Some(url) = cfg.trustee_policy_url.as_deref() {
            out.push_str(&format!(
                "trustee_policy_url = {}\n",
                serde_json::to_string(url).unwrap()
            ));
        }
    }
    out
}

fn config_with_signed_cc(dir: &Path, cc_body: &str) -> Config {
    let cc_path = dir.join("cc-init-data.toml");
    std::fs::write(&cc_path, cc_body).unwrap();
    let mut cfg = unsigned_config();
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    cfg
}

fn config_with_matching_signed_cc(dir: &Path) -> Config {
    let mut cfg = unsigned_config();
    let cc_path = dir.join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();
    cfg
}

/// Mirrors the production sequence: read the projected cc_init_data once,
/// then run the transport cross-check against that exact byte snapshot.
fn validate_transport(cfg: &Config) -> Result<LogEncryptionHandoffFile> {
    let bytes = read_cc_init_data(cfg)?;
    validate_configmap_transport_against_signed_cc_init_data(cfg, bytes.as_deref())
}

#[test]
fn signed_cc_init_data_claims_bind_configmap_critical_values() {
    let dir = tempdir().unwrap();
    let cfg = config_with_matching_signed_cc(dir.path());

    validate_transport(&cfg).unwrap();
}

#[test]
fn signed_cc_init_data_mismatch_rejects_configmap_transport() {
    let dir = tempdir().unwrap();
    let mut cfg = config_with_matching_signed_cc(dir.path());
    cfg.kbs_resource_path = Some("default/other-owner/seed-encrypted".to_string());

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("kbs-resource-path"));
}

#[test]
fn signed_cc_init_data_mismatch_rejects_device_path() {
    let dir = tempdir().unwrap();
    let mut cfg = config_with_matching_signed_cc(dir.path());
    cfg.state.device = "/dev/evil".to_string();

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("state.device"));
}

#[test]
fn signed_cc_init_data_mismatch_rejects_changed_bind_mount() {
    let dir = tempdir().unwrap();
    let mut cfg = config_with_matching_signed_cc(dir.path());
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: "app-data".to_string(),
        mount_path: "/app/data".to_string(),
    });

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("app-bind-mounts"));
}

#[test]
fn signed_cc_init_data_rejects_dotdot_bind_mount_path() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: "app-data".to_string(),
        mount_path: "/app/../etc".to_string(),
    });
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains(".."));
}

#[test]
fn signed_cc_init_data_rejects_root_bind_mount_path() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: String::new(),
        mount_path: "/".to_string(),
    });
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("below root"));
}

#[test]
fn signed_cc_init_data_rejects_slash_only_bind_mount_path() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: String::new(),
        mount_path: "//".to_string(),
    });
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("below root"));
}

#[test]
fn signed_cc_init_data_mismatch_rejects_changed_mode() {
    let dir = tempdir().unwrap();
    let mut cfg = config_with_matching_signed_cc(dir.path());
    cfg.mode = Mode::Password;

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("mode"));
}

#[test]
fn signed_cc_init_data_mismatch_rejects_unsigned_spool_storage() {
    // cap#289: a ConfigMap `spool-storage` value the signed cc_init_data
    // does not claim must fail the transport cross-check — the host cannot
    // silently rebind the spool onto its own disk.
    let dir = tempdir().unwrap();
    let mut cfg = config_with_matching_signed_cc(dir.path());
    cfg.log_encryption = Some(LogEncryptionSection {
        spool_storage: Some("state-bind-v1".to_string()),
        ..Default::default()
    });

    let err = validate_transport(&cfg).unwrap_err();
    assert!(err.to_string().contains("log_spool_storage"));
}

#[test]
fn signed_cc_init_data_accepts_matching_spool_storage_claim() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.log_encryption = Some(LogEncryptionSection {
        spool_storage: Some("state-bind-v1".to_string()),
        ..Default::default()
    });
    let mut cc_body = signed_cc_claims_toml(&cfg);
    cc_body.push_str("log_spool_storage = \"state-bind-v1\"\n");
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, cc_body).unwrap();

    // Matching claim/section passes the transport check; the fixture has no
    // signed log_encryption_json, so the handoff itself stays disabled.
    assert!(matches!(
        validate_transport(&cfg).unwrap(),
        LogEncryptionHandoffFile::DisabledMarker
    ));
}

#[test]
fn signed_cc_init_data_rejects_reserved_enclava_bind_mount_with_spool() {
    // cap#290 review: the v2 spool lives below <state-root>/.enclava, so a
    // signed artifact that also claims the reserved subdir for a tenant
    // bind mount would collide the spool with tenant storage. The guest
    // refuses the combination even though claims and ConfigMap match.
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.log_encryption = Some(LogEncryptionSection {
        spool_storage: Some("state-bind-v1".to_string()),
        ..Default::default()
    });
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: ".enclava".to_string(),
        mount_path: "/data".to_string(),
    });
    let mut cc_body = signed_cc_claims_toml(&cfg);
    cc_body.push_str("log_spool_storage = \"state-bind-v1\"\n");
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, cc_body).unwrap();

    let err = validate_transport(&cfg).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("reserved"), "got: {message}");
    assert!(message.contains(".enclava"), "got: {message}");
}

#[test]
fn signed_cc_init_data_rejects_bind_mount_covering_spool_target() {
    // cap#290 round-2 review: under the v2 spool bind, a signed artifact
    // whose bind mount mount_path covers /run/enclava-logs (the bind
    // target — equal, ancestor, or descendant) collides the app mount with
    // the platform bind. The guest refuses the combination even though
    // claims and ConfigMap match.
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.log_encryption = Some(LogEncryptionSection {
        spool_storage: Some("state-bind-v1".to_string()),
        ..Default::default()
    });
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: "data".to_string(),
        mount_path: "/run/enclava-logs".to_string(),
    });
    let mut cc_body = signed_cc_claims_toml(&cfg);
    cc_body.push_str("log_spool_storage = \"state-bind-v1\"\n");
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, cc_body).unwrap();

    let err = validate_transport(&cfg).unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("/run/enclava-logs"),
        "error must name the spool bind target, got: {message}"
    );

    // The same check covers ancestor paths that would shadow the bind.
    let mut cfg = unsigned_config();
    cfg.log_encryption = Some(LogEncryptionSection {
        spool_storage: Some("state-bind-v1".to_string()),
        ..Default::default()
    });
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: "data".to_string(),
        mount_path: "/run".to_string(),
    });
    let mut cc_body = signed_cc_claims_toml(&cfg);
    cc_body.push_str("log_spool_storage = \"state-bind-v1\"\n");
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, cc_body).unwrap();
    let err = validate_transport(&cfg).unwrap_err();
    assert!(
        err.to_string().contains("/run/enclava-logs"),
        "ancestor mount must fail too, got: {err}"
    );

    // A non-covering mount is fine.
    let mut cfg = unsigned_config();
    cfg.log_encryption = Some(LogEncryptionSection {
        spool_storage: Some("state-bind-v1".to_string()),
        ..Default::default()
    });
    cfg.app_bind_mounts.push(AppBindMountConfig {
        subdir: "data".to_string(),
        mount_path: "/run/enclava-logs-other".to_string(),
    });
    let mut cc_body = signed_cc_claims_toml(&cfg);
    cc_body.push_str("log_spool_storage = \"state-bind-v1\"\n");
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, cc_body).unwrap();
    validate_transport(&cfg).expect("non-covering mount must pass");
}

// --- fd-relative log spool preparation (cap#290 round-2 review) ---

/// Run `prepare_log_spool_dir_at` under the current uid/gid (tests are not
/// root, so the production owner uid 0 is replaced by the euid — chowning
/// to the current ids is always permitted).
fn prepare_spool(state_root: &Path, keep_file_name: &str) -> Result<std::os::fd::OwnedFd> {
    let uid = nix::unistd::Uid::effective().as_raw();
    let gid = nix::unistd::Gid::effective().as_raw();
    prepare_log_spool_dir_at(
        state_root,
        ExecIdentity {
            uid,
            gid,
            kind: IdentityKind::Numeric,
        },
        uid,
        gid,
        keep_file_name,
        Resume::AfterReady,
    )
}

#[test]
fn log_spool_dir_is_prepared_fd_relative_with_mount_contract() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();

    // A surviving current-generation spool file is preserved and re-owned.
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();
    let keep = "web-Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU.jsonl";
    std::fs::write(spool_path.join(keep), b"frame").unwrap();

    let fd = prepare_spool(&state_root, keep).unwrap();
    assert!(fd.as_raw_fd() > 0, "expected an open spool directory fd");

    let mode = std::fs::metadata(&spool_path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        mode, 0o2770,
        "spool dir must carry the group-setgid contract"
    );
    let uid = nix::unistd::Uid::effective().as_raw();
    let gid = nix::unistd::Gid::effective().as_raw();
    let meta = std::fs::metadata(&spool_path).unwrap();
    assert_eq!(meta.uid(), uid);
    assert_eq!(meta.gid(), gid);
    assert!(
        spool_path.join(keep).exists(),
        "the current-generation spool file must be preserved"
    );
}

#[test]
fn log_spool_dir_rejects_symlinked_enclava_component() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, state_root.join(".enclava")).unwrap();

    let err = prepare_spool(&state_root, "web-abc.jsonl").unwrap_err();
    assert!(
        err.to_string().contains(".enclava"),
        "error should name the component, got: {err}"
    );
}

#[test]
fn log_spool_dir_rejects_symlinked_log_spool_component() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(state_root.join(".enclava")).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, state_root.join(".enclava/log-spool")).unwrap();

    assert!(prepare_spool(&state_root, "web-abc.jsonl").is_err());
}

/// Before any worker reached ready no wrapper can be rotating: the current
/// generation's rotation temps go. After ready one may be, so they stay.
#[test]
fn log_spool_prepare_removes_leftover_rotation_temps_only_before_ready() {
    let keep = "web-abc.jsonl";
    let temps = [
        format!("{keep}.rotate.0000abcd"),
        format!("{keep}.rotate.12-3456"),
    ];
    for resume in [Resume::No, Resume::BeforeReady, Resume::AfterReady] {
        let dir = tempdir().unwrap();
        let state_root = dir.path().join("state");
        let spool_path = state_root.join(".enclava").join("log-spool");
        std::fs::create_dir_all(&spool_path).unwrap();
        let near_misses = [
            keep.to_string(),
            format!("{keep}.seq"),
            format!("{keep}.rotate."),
            format!("{keep}.rotate.backup"),
            format!("{keep}.rotate.0000ABCD"),
        ];
        for name in temps.iter().chain(&near_misses) {
            std::fs::write(spool_path.join(name), b"x").unwrap();
        }
        let link = format!("{keep}.rotate.11111111");
        std::os::unix::fs::symlink(keep, spool_path.join(&link)).unwrap();
        let subdir = format!("{keep}.rotate.22222222");
        std::fs::create_dir(spool_path.join(&subdir)).unwrap();

        let uid = nix::unistd::Uid::effective().as_raw();
        let gid = nix::unistd::Gid::effective().as_raw();
        let identity = ExecIdentity {
            uid,
            gid,
            kind: IdentityKind::Numeric,
        };
        prepare_log_spool_dir_at(&state_root, identity, uid, gid, keep, resume).unwrap();

        for name in &temps {
            assert_eq!(
                spool_path.join(name).exists(),
                resume == Resume::AfterReady,
                "{resume:?} {name}"
            );
        }
        for name in near_misses.iter().chain([&link, &subdir]) {
            assert!(
                spool_path.join(name).symlink_metadata().is_ok(),
                "{resume:?} {name}"
            );
        }
    }
}

#[test]
fn log_spool_prepare_retires_previous_key_generation() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();

    let keep = "web-Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU.jsonl";
    let keep_rotate = format!("{keep}.rotate.1");
    let stale = "web-OLDGENERATIONaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.jsonl";
    let stale_rotate = format!("{stale}.rotate.2");
    let stray_spool = "other-generation.jsonl";
    let unrelated = "not-a-spool.txt";
    for name in [
        keep,
        &keep_rotate,
        stale,
        &stale_rotate,
        stray_spool,
        unrelated,
    ] {
        std::fs::write(spool_path.join(name), b"x").unwrap();
    }
    std::fs::create_dir(spool_path.join("nested-dir.jsonl")).unwrap();

    prepare_spool(&state_root, keep).unwrap();

    for name in [keep, &keep_rotate] {
        assert!(
            spool_path.join(name).exists(),
            "{name}: current generation must survive"
        );
    }
    for name in [stale, &stale_rotate, stray_spool] {
        assert!(
            !spool_path.join(name).exists(),
            "{name}: previous generation must be retired"
        );
    }
    assert!(
        spool_path.join(unrelated).exists(),
        "non-spool files are left alone"
    );
    assert!(
        spool_path.join("nested-dir.jsonl").is_dir(),
        "directories are never unlinked"
    );
}

#[test]
fn log_spool_prepare_removes_symlinked_keep_without_touching_referent() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();

    let keep = "web-abc.jsonl";
    let outside = dir.path().join("outside-target.jsonl");
    std::fs::write(&outside, b"tenant data").unwrap();
    let ctime_before = std::fs::metadata(&outside).unwrap().ctime_nsec();
    std::os::unix::fs::symlink(&outside, spool_path.join(keep)).unwrap();

    prepare_spool(&state_root, keep).unwrap();

    assert!(
        std::fs::symlink_metadata(spool_path.join(keep)).is_err(),
        "a symlinked keep entry must be unlinked, never followed"
    );
    assert_eq!(
        std::fs::metadata(&outside).unwrap().ctime_nsec(),
        ctime_before,
        "the outside referent must be untouched (no chown/chmod followed the link)"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"tenant data");
}

#[test]
fn log_spool_prepare_removes_fifo_keep() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();

    let keep = "web-abc.jsonl";
    nix::unistd::mkfifo(
        &spool_path.join(keep),
        nix::sys::stat::Mode::from_bits_truncate(0o644),
    )
    .unwrap();

    prepare_spool(&state_root, keep).unwrap();

    assert!(
        std::fs::symlink_metadata(spool_path.join(keep)).is_err(),
        "a FIFO keep entry must be unlinked"
    );
}

#[test]
fn log_spool_prepare_keeps_regular_file_and_normalizes_mode() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();

    let keep = "web-abc.jsonl";
    let keep_path = spool_path.join(keep);
    std::fs::write(&keep_path, b"existing frames\n").unwrap();
    // A planted unwritable inode must not wedge wait-exec. (The test runs
    // unprivileged, so use 0o400: production init is uid 0 and opens even
    // a 0o000 inode through the same code path.)
    std::fs::set_permissions(&keep_path, std::fs::Permissions::from_mode(0o400)).unwrap();

    prepare_spool(&state_root, keep).unwrap();

    assert_eq!(
        std::fs::read(&keep_path).unwrap(),
        b"existing frames\n",
        "the regular keep file's content must survive"
    );
    assert_eq!(
        std::fs::metadata(&keep_path).unwrap().permissions().mode() & 0o777,
        0o640,
        "the keep file's mode must be normalized to 0o640"
    );
}

#[test]
fn log_spool_prepare_removes_empty_dir_keep() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();

    let keep = "web-abc.jsonl";
    std::fs::create_dir(spool_path.join(keep)).unwrap();

    prepare_spool(&state_root, keep).unwrap();

    assert!(
        std::fs::symlink_metadata(spool_path.join(keep)).is_err(),
        "an empty directory keep entry must be removed"
    );
}

#[test]
fn log_spool_capacity_floor() {
    assert!(!log_spool_capacity_sufficient(
        LOG_SPOOL_MIN_STATE_BYTES - 1
    ));
    assert!(log_spool_capacity_sufficient(LOG_SPOOL_MIN_STATE_BYTES));
    assert!(log_spool_capacity_sufficient(LOG_SPOOL_MIN_STATE_BYTES * 2));
}

#[test]
fn password_mode_signed_cc_init_data_binds_mode_claim() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.mode = Mode::Password;
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();

    validate_transport(&cfg).unwrap();
}

#[test]
fn trustee_policy_unavailable_skip_requires_missing_cc_init_data_path() {
    let mut cfg = unsigned_config();
    cfg.trustee_policy_read_available = false;
    cfg.cc_init_data_path = None;

    if cfg!(feature = "prod-strict") {
        let err = validate_transport(&cfg).unwrap_err();
        assert!(err.to_string().contains("prod-strict"));
    } else {
        validate_transport(&cfg).unwrap();
    }
}

#[test]
fn trustee_policy_unavailable_still_binds_host_fields_when_cc_init_data_present() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.trustee_policy_read_available = false;
    cfg.workload_artifacts_url = None;
    cfg.trustee_policy_url = None;
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();

    if cfg!(feature = "prod-strict") {
        let err = validate_transport(&cfg).unwrap_err();
        assert!(err.to_string().contains("prod-strict"));
    } else {
        validate_transport(&cfg).unwrap();
        cfg.state.device = "/dev/evil".to_string();
        let err = validate_transport(&cfg).unwrap_err();
        assert!(err.to_string().contains("state.device"));
    }
}

/// Regression test for the cc_init_data read TOCTOU (PR #169 review): the
/// transport cross-check and the later hash/signature verification must
/// operate on ONE byte snapshot read at boot. Here the host rewrites the
/// projected ConfigMap after the read: the attacker bytes carry a different
/// (attacker-controlled) log_encryption_json claim, while the file on disk
/// holds bytes whose hash would still match the signed descriptor. The
/// published handoff must come from the snapshot that will be hashed —
/// because both consumers share `read_cc_init_data`'s buffer, the swap is
/// irrelevant: the handoff is derived from the same bytes that will be
/// pinned by expected_cc_init_data_hash, and rewriting the file mid-boot has
/// no effect on already-parsed decisions.
#[test]
fn log_encryption_handoff_uses_single_cc_init_data_snapshot() {
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.log_encryption = Some(LogEncryptionSection {
        algorithm: Some("x25519-xsalsa20poly1305".to_string()),
        key_id: Some("k1".to_string()),
        public_key_base64url: Some("key-material-b64url".to_string()),
        public_key_sha256: Some("aa".repeat(32)),
        spool_storage: None,
    });
    let mut cc_body = signed_cc_claims_toml(&cfg);
    let claim_json = serde_json::to_string(&serde_json::json!({
        "algorithm": "x25519-xsalsa20poly1305",
        "key_id": "k1",
        "public_key_base64url": "key-material-b64url",
        "public_key_sha256": "aa".repeat(32),
        "org_id": "org-1",
        "app_name": "app-1",
    }))
    .unwrap();
    cc_body.push_str(&format!(
        "log_encryption_json = {}\n",
        toml::Value::String(claim_json.clone())
    ));
    let cc_path = dir.path().join("cc-init-data.toml");
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    std::fs::write(&cc_path, &cc_body).unwrap();

    // Production sequence: read once, cross-check, verify — all on one buffer.
    let snapshot = read_cc_init_data(&cfg).unwrap();
    let outcome =
        validate_configmap_transport_against_signed_cc_init_data(&cfg, snapshot.as_deref())
            .unwrap();
    let LogEncryptionHandoffFile::Enabled(handoff) = outcome else {
        panic!("expected enabled handoff");
    };
    assert_eq!(handoff.public_key_base64url, "key-material-b64url");

    // The malicious host rewrites the projected ConfigMap mid-boot: the
    // on-disk file now carries attacker key material. The already-derived
    // handoff (and the claims that will feed run_in_tee_verification) came
    // from the snapshot, so the attacker bytes never enter the trusted
    // path.
    let mut attacker_body = cc_body.replace("key-material-b64url", "attacker-key-b64url");
    attacker_body = attacker_body.replace(&"a".repeat(64), &"b".repeat(64));
    std::fs::write(&cc_path, attacker_body).unwrap();
    assert_eq!(handoff.public_key_base64url, "key-material-b64url");

    // And a fresh boot against the attacker bytes alone fails the
    // ConfigMap cross-check (the section no longer matches the claim).
    let fresh = read_cc_init_data(&cfg).unwrap();
    let err = validate_configmap_transport_against_signed_cc_init_data(&cfg, fresh.as_deref())
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("does not match signed cc_init_data claim")
    );
}

#[test]
fn signed_cc_init_data_claims_bind_configmap_anchor_bundles() {
    // The anchors are host-transportable (ConfigMap) only when they match
    // the signed claim — a host that swaps the pinned CA must be refused.
    let dir = tempdir().unwrap();
    let anchors = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----";
    let mut cfg = unsigned_config();
    cfg.tls_certificate_trust_anchors_pem = Some(anchors.to_string());
    let cc_path = dir.path().join("cc-init-data.toml");
    std::fs::write(&cc_path, signed_cc_claims_toml(&cfg)).unwrap();
    cfg.cc_init_data_path = Some(cc_path.display().to_string());
    validate_transport(&cfg).expect("matching anchors must pass the cross-check");

    let mut other = unsigned_config();
    other.tls_certificate_trust_anchors_pem =
        Some("-----BEGIN CERTIFICATE-----\nb3RoZXI=\n-----END CERTIFICATE-----".to_string());
    std::fs::write(&cc_path, signed_cc_claims_toml(&other)).unwrap();
    let err = validate_transport(&cfg).unwrap_err();
    assert!(
        err.to_string()
            .contains("tls-certificate-trust-anchors-pem"),
        "the anchors must be bound to the signed claim: {err}"
    );
}

#[test]
fn init_surface_accessors_enforce_build_mode() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let dir = tempdir().unwrap();
    for (var, resolve, default) in [
        (
            "ENCLAVA_INIT_READY_FILE",
            ready_file_path as fn() -> PathBuf,
            DEFAULT_READY_FILE,
        ),
        (
            "ENCLAVA_INIT_ERROR_FILE",
            error_file_path,
            DEFAULT_ERROR_FILE,
        ),
        (
            "ENCLAVA_INIT_STAGE_FILE",
            stage_file_path,
            DEFAULT_STAGE_FILE,
        ),
        (
            "ENCLAVA_INIT_STARTED_DIR",
            started_dir_path,
            "/run/enclava/containers",
        ),
        (
            "ENCLAVA_INIT_ACME_COOLDOWN_FILE",
            acme_cooldown_file_path,
            DEFAULT_ACME_COOLDOWN_FILE,
        ),
        (
            "ENCLAVA_INIT_TERMINATION_LOG",
            termination_log_path,
            "/dev/termination-log",
        ),
    ] {
        let previous = std::env::var_os(var);
        let custom = dir.path().join(var);
        unsafe { std::env::set_var(var, &custom) };
        let resolved = resolve();
        match previous {
            Some(value) => unsafe { std::env::set_var(var, value) },
            None => unsafe { std::env::remove_var(var) },
        }
        let expected = if cfg!(feature = "prod-strict") {
            // Prod-strict binds surfaces to compiled defaults only: the
            // host-controlled pod environment must not redirect them.
            PathBuf::from(default)
        } else {
            custom
        };
        assert_eq!(
            resolved,
            expected,
            "{var} resolution under {} builds",
            if cfg!(feature = "prod-strict") {
                "prod-strict"
            } else {
                "dev"
            }
        );
    }
}

#[test]
#[cfg(feature = "prod-strict")]
fn prod_strict_failure_exit_never_stays_alive() {
    // A host-set keep-alive must be ignored under prod-strict: set a truthy
    // value so the assertion exercises the gate instead of passing vacuously.
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let previous = std::env::var_os("ENCLAVA_INIT_STAY_ALIVE");
    unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", "1") };
    let enabled = stay_alive_after_failure_enabled();
    match previous {
        Some(value) => unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", value) },
        None => unsafe { std::env::remove_var("ENCLAVA_INIT_STAY_ALIVE") },
    }
    assert!(
        !enabled,
        "prod-strict must fail fast so orchestration observes failed boots"
    );
}

#[test]
#[cfg(not(feature = "prod-strict"))]
fn dev_failure_exit_stays_alive_only_when_enabled() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let previous = std::env::var_os("ENCLAVA_INIT_STAY_ALIVE");
    unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", "1") };
    let enabled = stay_alive_after_failure_enabled();
    unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", "0") };
    let disabled = stay_alive_after_failure_enabled();
    match previous {
        Some(value) => unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", value) },
        None => unsafe { std::env::remove_var("ENCLAVA_INIT_STAY_ALIVE") },
    }
    assert!(enabled, "dev builds honor ENCLAVA_INIT_STAY_ALIVE");
    assert!(!disabled);
}

#[test]
fn workload_pid_fallback_finds_wait_exec_process_by_container_name() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("123");
    std::fs::create_dir_all(proc_dir.join("ns")).unwrap();
    std::fs::write(
        proc_dir.join("environ"),
        b"PATH=/usr/bin\0ENCLAVA_CONTAINER_NAME=tenant-ingress\0",
    )
    .unwrap();
    std::fs::write(proc_dir.join("ns/mnt"), b"").unwrap();

    let pid = find_workload_pid_by_env(dir.path(), "tenant-ingress").unwrap();

    assert_eq!(pid, 123);
}

#[test]
fn workload_identity_matches_sidecar_runtime_users() {
    let dir = tempdir().unwrap();
    let cfg = config_with_signed_cc(dir.path(), "policy_data := {}\n");

    assert_eq!(
        expected_identity(&cfg, "web"),
        ExpectedIdentity {
            uid: 10001,
            gid: 10001,
        }
    );
    assert_eq!(
        expected_identity(&cfg, "tenant-ingress"),
        ExpectedIdentity {
            uid: 10002,
            gid: 10002,
        }
    );
    assert_eq!(
        expected_identity(&cfg, "attestation-proxy"),
        ExpectedIdentity { uid: 0, gid: 0 }
    );
}

#[test]
fn workload_pid_fallback_rejects_missing_mount_namespace() {
    let dir = tempdir().unwrap();
    let proc_dir = dir.path().join("456");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(proc_dir.join("environ"), b"ENCLAVA_CONTAINER_NAME=web\0").unwrap();

    let err = find_workload_pid_by_env(dir.path(), "web").unwrap_err();

    assert!(err.to_string().contains("mount namespace"));
}

#[test]
fn sentinel_record_validates_name_identity_env_and_start_time() {
    let dir = tempdir().unwrap();
    write_fake_proc(dir.path(), 789, "web", 10001, 10001, 555);
    let record = SentinelRecord {
        container: Some("web".to_string()),
        pid: 789,
        uid: Some(10001),
        gid: Some(10001),
        start_time_ticks: Some(555),
    };

    validate_sentinel_record(
        dir.path(),
        "web",
        ExpectedIdentity {
            uid: 10001,
            gid: 10001,
        },
        &record,
    )
    .unwrap();
}

#[test]
fn sentinel_record_rejects_pid_reuse_start_time_mismatch() {
    let dir = tempdir().unwrap();
    write_fake_proc(dir.path(), 789, "web", 10001, 10001, 556);
    let record = SentinelRecord {
        container: Some("web".to_string()),
        pid: 789,
        uid: Some(10001),
        gid: Some(10001),
        start_time_ticks: Some(555),
    };

    let err = validate_sentinel_record(
        dir.path(),
        "web",
        ExpectedIdentity {
            uid: 10001,
            gid: 10001,
        },
        &record,
    )
    .unwrap_err();

    assert!(err.to_string().contains("start_time_ticks"));
}

#[test]
fn parses_structured_and_legacy_sentinel_records() {
    let structured = parse_sentinel_record(
        "version=1\ncontainer=tenant-ingress\npid=123\nuid=10002\ngid=10002\nstart_time_ticks=77\n",
    )
    .unwrap();
    assert_eq!(structured.pid, 123);
    assert_eq!(structured.container.as_deref(), Some("tenant-ingress"));
    assert_eq!(structured.uid, Some(10002));
    assert_eq!(structured.start_time_ticks, Some(77));

    let legacy = parse_sentinel_record("456\n").unwrap();
    assert_eq!(legacy.pid, 456);
    assert!(legacy.container.is_none());
}

fn write_fake_proc(root: &Path, pid: u32, name: &str, uid: u32, gid: u32, start_time: u64) {
    let proc_dir = root.join(pid.to_string());
    std::fs::create_dir_all(proc_dir.join("ns")).unwrap();
    std::fs::write(proc_dir.join("ns/mnt"), b"").unwrap();
    std::fs::write(
        proc_dir.join("environ"),
        format!("PATH=/usr/bin\0ENCLAVA_CONTAINER_NAME={name}\0").as_bytes(),
    )
    .unwrap();
    std::fs::write(
        proc_dir.join("status"),
        format!(
            "Name:\twait-exec\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
        ),
    )
    .unwrap();
    std::fs::write(proc_dir.join("stat"), fake_stat(pid, start_time)).unwrap();
}

fn fake_stat(pid: u32, start_time: u64) -> String {
    let mut fields = vec!["S".to_string()];
    fields.extend((4..=21).map(|_| "0".to_string()));
    fields.push(start_time.to_string());
    let fields = fields.join(" ");
    format!("{pid} (enclava-wait-exec) {fields}")
}

#[test]
fn parse_pubkey_rejects_small_order_keys() {
    // cap#218 follow-up: policy verification uses verify(), and a zero
    // signature verifies against a small-order key for a large share of
    // messages — such a pin provides no unforgeability. Mirror of the
    // API's require_ed25519_point.
    let err = super::parse_pubkey(&"00".repeat(32)).unwrap_err();
    assert!(
        err.to_string().contains("small order"),
        "unexpected error: {err}"
    );
    // Sanity: a normal key still parses.
    assert!(super::parse_pubkey(&"11".repeat(32)).is_ok());
}

// --- luks2_header_seal rollout gate (cap#242 review) ---

fn seal_cc_init_data(claim: Option<&str>) -> Vec<u8> {
    let claim_line = claim
        .map(|c| format!("luks2_header_seal = \"{c}\"\n"))
        .unwrap_or_default();
    format!("version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\nimage_digest = \"sha256:aa\"\n{claim_line}").into_bytes()
}

#[test]
fn luks_rollout_policy_defaults_to_adoption_window() {
    let default = luks_rollout_policy(None).expect("no cc data");
    assert!(default.allow_legacy_adoption);

    let absent = luks_rollout_policy(Some(&seal_cc_init_data(None))).expect("claim absent");
    assert!(absent.allow_legacy_adoption);

    let adopt = luks_rollout_policy(Some(&seal_cc_init_data(Some("adopt")))).expect("adopt");
    assert!(adopt.allow_legacy_adoption);
}

#[test]
fn luks_rollout_policy_required_disables_legacy_adoption() {
    let required =
        luks_rollout_policy(Some(&seal_cc_init_data(Some("required")))).expect("required");
    assert!(!required.allow_legacy_adoption);
}

#[test]
fn luks_rollout_policy_unknown_value_fails_boot() {
    let err = luks_rollout_policy(Some(&seal_cc_init_data(Some("maybe")))).expect_err("unknown");
    assert!(err.to_string().contains("luks2_header_seal"));
}

/// In-process rustls server presenting `chain`/`key` on 127.0.0.1 for the
/// served-certificate readiness probe tests.
fn spawn_tls_server(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key_der: rustls::pki_types::PrivatePkcs8KeyDer<'static>,
) -> (u16, std::thread::JoinHandle<()>) {
    let config = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key_der.into())
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let Ok(mut conn) = rustls::ServerConnection::new(std::sync::Arc::new(config.clone()))
            else {
                continue;
            };
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    break;
                }
            }
        }
    });
    (port, handle)
}

/// Mint a test CA and a leaf it issues for `san_hosts`, returning the
/// server chain (leaf + root), the leaf key, and the root store a client
/// validating against this CA uses.
fn mint_ca_and_leaf(
    san_hosts: &[&str],
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivatePkcs8KeyDer<'static>,
    rustls::RootCertStore,
) {
    let root_key = rcgen::KeyPair::generate().unwrap();
    let mut root_params = rcgen::CertificateParams::default();
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_cert = root_params.self_signed(&root_key).unwrap();

    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params =
        rcgen::CertificateParams::new(san_hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>())
            .unwrap();
    leaf_params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    leaf_params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let leaf_cert = leaf_params
        .signed_by(
            &leaf_key,
            &rcgen::Issuer::from_params(&root_params, &root_key),
        )
        .unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            root_cert.der().to_vec(),
        ))
        .unwrap();
    (
        vec![
            rustls::pki_types::CertificateDer::from(leaf_cert.der().to_vec()),
            rustls::pki_types::CertificateDer::from(root_cert.der().to_vec()),
        ],
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        roots,
    )
}

#[test]
fn served_https_probe_accepts_valid_chain_for_sni_hostname() {
    let (chain, key, roots) = mint_ca_and_leaf(&["app.example.test"], (2000, 1, 1), (2100, 1, 1));
    let (port, _server) = spawn_tls_server(chain, key);

    served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(roots),
        Duration::from_secs(5),
    )
    .unwrap();
}

#[test]
fn served_https_probe_rejects_expired_leaf() {
    let (chain, key, roots) = mint_ca_and_leaf(&["app.example.test"], (2000, 1, 1), (2001, 1, 1));
    let (port, _server) = spawn_tls_server(chain, key);

    let error = served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(roots),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("handshake"));
}

#[test]
fn served_https_probe_rejects_wrong_hostname() {
    // The leaf is valid and trusted but issued for a different name than
    // the probed SNI — a client could not be served under this hostname.
    let (chain, key, roots) = mint_ca_and_leaf(&["other.example.test"], (2000, 1, 1), (2100, 1, 1));
    let (port, _server) = spawn_tls_server(chain, key);

    let error = served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(roots),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("handshake"));
}

#[test]
fn served_https_probe_rejects_untrusted_chain() {
    let (chain, key, _roots) = mint_ca_and_leaf(&["app.example.test"], (2000, 1, 1), (2100, 1, 1));
    let (port, _server) = spawn_tls_server(chain, key);

    // A store that does not contain the issuing CA fails validation.
    let error = served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(rustls::RootCertStore::empty()),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("handshake"));
}

#[test]
fn served_https_probe_errors_when_nothing_listens() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let error = served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(rustls::RootCertStore::empty()),
        Duration::from_secs(2),
    )
    .unwrap_err();

    assert!(format!("{error:#}").contains("connecting to 127.0.0.1"));
}

#[test]
fn served_https_probe_errors_when_listener_closes_without_tls() {
    // A listener that accepts TCP and immediately closes fails the
    // handshake — TCP-up is not "serving".
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            drop(stream);
        }
    });

    let error = served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(rustls::RootCertStore::empty()),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("handshake"));
}

#[test]
fn caddy_runtime_refresh_copies_only_changed_cert_never_key() {
    let dir = tempdir().unwrap();
    let persistent = dir.path().join("persistent");
    let runtime = dir.path().join("runtime");
    std::fs::create_dir_all(persistent.join("certificates")).unwrap();
    std::fs::create_dir_all(runtime.join("certificates")).unwrap();
    std::fs::write(persistent.join("certificates/tls.crt"), b"new-cert").unwrap();
    std::fs::write(persistent.join("certificates/tls.key"), b"new-key").unwrap();
    std::fs::write(runtime.join("certificates/tls.crt"), b"old-cert").unwrap();
    std::fs::write(runtime.join("certificates/tls.key"), b"runtime-key").unwrap();
    let identity = numeric_identity(10002, 10002);

    let mut chowned = Vec::new();
    refresh_caddy_runtime_certificate_at(&persistent, &runtime, identity, |path, id| {
        chowned.push((path.to_path_buf(), id));
        Ok(())
    })
    .unwrap();

    assert_eq!(
        std::fs::read(runtime.join("certificates/tls.crt")).unwrap(),
        b"new-cert"
    );
    // tls.key is never rewritten or copied into the runtime handoff.
    assert_eq!(
        std::fs::read(runtime.join("certificates/tls.key")).unwrap(),
        b"runtime-key"
    );
    assert_eq!(chowned, vec![(runtime.clone(), identity)]);

    // Identical bytes are not rewritten: the file keeps its inode.
    let before = std::fs::metadata(runtime.join("certificates/tls.crt"))
        .unwrap()
        .ino();
    refresh_caddy_runtime_certificate_at(&persistent, &runtime, identity, |_, _| Ok(())).unwrap();
    let after = std::fs::metadata(runtime.join("certificates/tls.crt"))
        .unwrap()
        .ino();
    assert_eq!(before, after);
}

#[test]
fn caddy_runtime_refresh_chown_failure_is_best_effort() {
    let dir = tempdir().unwrap();
    let persistent = dir.path().join("persistent");
    let runtime = dir.path().join("runtime");
    std::fs::create_dir_all(persistent.join("certificates")).unwrap();
    std::fs::write(persistent.join("certificates/tls.crt"), b"cert").unwrap();

    refresh_caddy_runtime_certificate_at(
        &persistent,
        &runtime,
        numeric_identity(10002, 10002),
        |_, _| Err(anyhow::anyhow!("simulated chown failure")),
    )
    .unwrap();

    assert_eq!(
        std::fs::read(runtime.join("certificates/tls.crt")).unwrap(),
        b"cert"
    );
    assert!(!runtime.join("certificates/tls.key").exists());
}

#[test]
fn probe_ready_requires_init_ready_and_no_tls_marker() {
    // init-ready is the boot gate; the TLS marker only subtracts.
    for contents in ["ready", "ready\n", "  ready\n"] {
        assert!(probe_ready(contents, false), "contents: {contents:?}");
        assert!(!probe_ready(contents, true), "contents: {contents:?}");
    }
    for contents in ["", "not-ready\n", "tls-certificate-unusable\n", "readyx"] {
        assert!(!probe_ready(contents, false), "contents: {contents:?}");
        assert!(!probe_ready(contents, true), "contents: {contents:?}");
    }
}

#[test]
fn served_https_probe_honors_absolute_deadline_against_trickling_peer() {
    // A peer that accepts and trickles bytes without ever completing TLS
    // must not reset the handshake deadline: the probe returns an error
    // in roughly the configured timeout, not whenever the peer stops. The
    // peer announces a valid incomplete handshake record (type 0x16,
    // TLS 1.2 version, a legal 64-byte body) then trickles one body byte
    // every ~100 ms without finishing it, so the deadline — not an
    // instant parse error — has to fire.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                if std::io::Write::write_all(&mut stream, b"\x16\x03\x03\x00\x40").is_err() {
                    return;
                }
                loop {
                    if std::io::Write::write_all(&mut stream, &[0u8]).is_err() {
                        return;
                    }
                    if std::io::Write::flush(&mut stream).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        }
    });

    let started = std::time::Instant::now();
    let error = served_certificate::served_https_usable(
        "app.example.test",
        port,
        std::sync::Arc::new(rustls::RootCertStore::empty()),
        Duration::from_millis(500),
    )
    .unwrap_err();
    let elapsed = started.elapsed();

    // The error must come from the deadline expiring, not an immediate
    // parse failure, and the absolute deadline must hold: ≥~400 ms (the
    // record could not have completed) and well under the unlimited-wait
    // case.
    assert!(
        elapsed >= Duration::from_millis(400) && elapsed < Duration::from_secs(2),
        "probe did not time out near the deadline: {elapsed:?}"
    );
    assert!(format!("{error:#}").contains("handshake"));
}

#[test]
fn boot_marker_policy_holds_readiness_closed_in_broker_mode() {
    // Broker mode boots with the marker present: `--probe-ready` must
    // report unready even when init-ready already says ready, until the
    // first successful served-TLS probe clears it. Non-broker mode drops
    // any stale marker because nothing would ever remove it.
    assert!(tls_marker_present_at_boot(true));
    assert!(!tls_marker_present_at_boot(false));
    assert!(!probe_ready("ready\n", tls_marker_present_at_boot(true)));
    assert!(probe_ready("ready\n", tls_marker_present_at_boot(false)));
}

#[test]
fn tls_unusable_marker_write_and_clear_roundtrip() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("run/enclava/tls-unusable");

    assert!(!marker.exists());
    mark_tls_unusable(&marker);
    assert!(marker.exists());
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "tls-certificate-unusable\n"
    );
    clear_tls_unusable(&marker);
    assert!(!marker.exists());
    // Clearing a missing marker is fine (boot-time stale-state cleanup).
    clear_tls_unusable(&marker);
}

// --- cap#428: the failing step rides the failed_step sibling field ---

#[test]
fn publish_public_tls_certificate_write_failure_reports_handoff_step() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    enclava_init::safe_diagnostics::set_last_stage(None);
    let dir = tempdir().unwrap();
    let source = dir.path().join("tls.crt");
    std::fs::write(&source, b"certificate bytes").unwrap();
    let destination_dir = dir.path().join("handoff");
    std::fs::create_dir_all(&destination_dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(&destination_dir).unwrap().permissions();
    perms.set_mode(0o555);
    std::fs::set_permissions(&destination_dir, perms).unwrap();
    let error = publish_public_tls_certificate(&source, &destination_dir.join("tls.crt"))
        .expect_err("a read-only handoff directory must fail the publish");
    let diagnostic = SafeBootstrapDiagnostic::diagnose(&error);
    assert_eq!(diagnostic.code, SafeDiagnosticCode::EnclavaInitFailed);
    assert_eq!(diagnostic.step(), Some(InitFailedStep::TlsHandoffFailed));
    assert_eq!(
        diagnostic.render_json(),
        "{\"broker_refusal_code\":null,\"error\":\"enclava_init_failed\",\"failed_stage\":null,\"failed_step\":\"tls_handoff_failed\",\"retry_after\":null,\"terminal\":true,\"transport_attempts\":null,\"transport_elapsed_ms\":null}"
    );
}

#[test]
fn publish_public_tls_certificate_read_back_failure_reports_handoff_step() {
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    let dir = tempdir().unwrap();
    // The source is a file with no read permission: the read-back inside
    // the publish fails before any write.
    let source = dir.path().join("tls.crt");
    std::fs::write(&source, b"certificate bytes").unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(&source).unwrap().permissions();
    perms.set_mode(0o000);
    std::fs::set_permissions(&source, perms).unwrap();
    let error = publish_public_tls_certificate(&source, &dir.path().join("out.crt"))
        .expect_err("an unreadable source must fail the read-back");
    let diagnostic = SafeBootstrapDiagnostic::diagnose(&error);
    assert_eq!(diagnostic.step(), Some(InitFailedStep::TlsHandoffFailed));
}

#[test]
fn chown_failure_reports_write_step() {
    if nix::unistd::Uid::effective().is_root() {
        // Root may chown to any identity, so the failure cannot be forced.
        return;
    }
    let dir = tempdir().unwrap();
    let mut cfg = unsigned_config();
    cfg.tls_state.mount_path = dir.path().to_string_lossy().to_string();
    let persistent = caddy_tls_bind_dir(Path::new(&cfg.tls_state.mount_path));
    std::fs::create_dir_all(&persistent).unwrap();
    writes::atomic_write(
        &tls_certificate::cert_path(&persistent),
        b"certificate bytes",
        0o644,
    )
    .unwrap();
    // Chowning to the caddy identity needs privileges a test process does
    // not hold: the ownership handoff loop fails, carrying the write step.
    let error = provision_static_tls_certificate_with(&cfg, |_| Ok(())).unwrap_err();
    let diagnostic = SafeBootstrapDiagnostic::diagnose(&error);
    assert_eq!(diagnostic.code, SafeDiagnosticCode::EnclavaInitFailed);
    assert_eq!(diagnostic.step(), Some(InitFailedStep::TlsWriteFailed));
}

#[test]
fn report_failure_carries_the_step_on_every_surface() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let env = FailureEnvGuard::install();
    record_stage("binding workload mount namespaces").unwrap();
    // The incident's own shape: a target-create failure whose chain
    // carries paths and errno text, wrapped in the contextual layers the
    // bind path adds. Only the typed step may surface.
    let error = anyhow!("mkdir /data: Read-only file system (os error 30)")
        .context(InitStepError(InitFailedStep::BindTargetCreateFailed))
        .context("creating target /data");
    report_failure(&error);
    let expected = json!({
        "error": "enclava_init_failed",
        "terminal": true,
        "retry_after": null,
        "failed_stage": "binding workload mount namespaces",
        "failed_step": "bind_target_create_failed",
        "transport_attempts": serde_json::Value::Null,
        "transport_elapsed_ms": serde_json::Value::Null,
        "broker_refusal_code": serde_json::Value::Null,
    });
    let error_body = std::fs::read_to_string(&env.error).unwrap();
    let termination_body = std::fs::read_to_string(&env.termination).unwrap();
    assert_eq!(error_body, termination_body);
    for body in [&error_body, &termination_body] {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body.trim()).unwrap(),
            expected,
            "failure surfaces must carry the step: {body}"
        );
        assert!(!body.contains("/data"));
        assert!(!body.contains("Read-only"));
        assert!(!body.contains("os error"));
    }
}

/// The parallel volume pipelines report the innermost error with the same
/// context the serial path produced: a worker `Err` is passed through and a
/// worker panic becomes an `Err` (never a boot-hang or a silent success).
#[test]
fn join_volume_open_passes_through_worker_error() {
    let joined: std::thread::Result<Result<VolumeOpenOutcome>> = std::thread::Builder::new()
        .spawn(|| Err(anyhow!("luks header probe failed")))
        .unwrap()
        .join();
    let error = format!("{}", join_volume_open(joined).unwrap_err());
    assert!(error.contains("luks header probe failed"), "{error}");
}

#[test]
fn join_volume_open_maps_worker_panic_to_error() {
    let joined: std::thread::Result<Result<VolumeOpenOutcome>> = std::thread::Builder::new()
        .spawn(|| -> Result<VolumeOpenOutcome> { panic!("volume open worker crashed") })
        .unwrap()
        .join();
    let error = format!("{}", join_volume_open(joined).unwrap_err());
    assert!(
        error.contains("volume open worker crashed"),
        "panic payload must reach the boot error: {error}"
    );
}

#[test]
fn join_volume_open_passes_through_success() {
    let outcome = VolumeOpenOutcome {
        profile: enclava_init::volume_profile::VolumeProfile::default(),
        elapsed_ms: 42,
        mapper_path: PathBuf::from("/dev/mapper/cap-state"),
    };
    let joined: std::thread::Result<Result<VolumeOpenOutcome>> = std::thread::Builder::new()
        .spawn(|| Ok(outcome))
        .unwrap()
        .join();
    let opened = join_volume_open(joined).expect("success must pass through");
    assert_eq!(opened.elapsed_ms, 42);
    assert!(!opened.profile.format_completed());
}

fn opened_volume(mapper: &str) -> VolumeOpenOutcome {
    VolumeOpenOutcome {
        profile: enclava_init::volume_profile::VolumeProfile::default(),
        elapsed_ms: 0,
        mapper_path: PathBuf::from(mapper),
    }
}

/// The step of a recorded mount sequence that fails.
#[derive(Clone, Copy)]
enum Failing {
    Nothing,
    /// The mount at this mount point.
    Mount(&'static str),
    CarryOver,
}

/// Run `mount_opened_volumes` with recording stand-ins for the mount and
/// the two carry-over steps, and return the steps in the order they ran.
/// The volumes are passed in the order their pipelines finished: tls-state
/// first when `tls_state_arrives_first`.
fn recorded_mount_sequence(
    cfg: &Config,
    tls_state_arrives_first: bool,
    failing: Failing,
) -> (Vec<String>, Result<()>) {
    let steps = std::cell::RefCell::new(Vec::new());
    let mut state = opened_volume("/dev/mapper/cap-state");
    let mut tls = opened_volume("/dev/mapper/cap-tls-state");
    let pending = if tls_state_arrives_first {
        [(&cfg.tls_state, &mut tls), (&cfg.state, &mut state)]
    } else {
        [(&cfg.state, &mut state), (&cfg.tls_state, &mut tls)]
    };
    let result = mount_opened_volumes(
        cfg,
        pending,
        |volume, opened| {
            steps.borrow_mut().push(format!(
                "mount {} at {}",
                opened.mapper_path.display(),
                volume.mount_path
            ));
            if matches!(failing, Failing::Mount(mount) if mount == volume.mount_path) {
                return Err(anyhow!("mount refused"));
            }
            Ok(())
        },
        |mount_point, store| {
            steps.borrow_mut().push(format!(
                "open leftover directory {} for {}",
                mount_point.display(),
                store.display()
            ));
            "the leftover"
        },
        |leftover, store| {
            steps
                .borrow_mut()
                .push(format!("decide on {leftover} for {}", store.display()));
            if matches!(failing, Failing::CarryOver) {
                return Err(anyhow!("carry-over not written"));
            }
            Ok(())
        },
    );
    (steps.into_inner(), result)
}

const MOUNT_STATE: &str = "mount /dev/mapper/cap-state at /state";
const OPEN_LEFTOVER: &str =
    "open leftover directory /state/tls-state for /state/tls-state/tenant-ingress";
const MOUNT_TLS_STATE: &str = "mount /dev/mapper/cap-tls-state at /state/tls-state";
const DECIDE: &str = "decide on the leftover for /state/tls-state/tenant-ingress";

#[test]
fn volumes_mount_parents_first_with_the_tls_carry_over_around_the_tls_state_mount() {
    // The tls-state mount point lies below the state mount point.
    // Whichever pipeline finished first, the state volume is mounted
    // first, the directory it holds at the tls-state mount point is opened
    // before the tls-state volume covers it, and the carry-over decides
    // once the tls-state volume is mounted.
    let cfg = unsigned_config();
    for tls_state_arrives_first in [false, true] {
        let (steps, result) =
            recorded_mount_sequence(&cfg, tls_state_arrives_first, Failing::Nothing);
        result.unwrap();
        assert_eq!(
            steps,
            [MOUNT_STATE, OPEN_LEFTOVER, MOUNT_TLS_STATE, DECIDE],
            "tls-state arrives first: {tls_state_arrives_first}"
        );
    }
}

#[test]
fn failed_mount_ends_the_mount_sequence() {
    let cfg = unsigned_config();
    for tls_state_arrives_first in [false, true] {
        // The state mount fails: nothing below it is opened or mounted.
        let (steps, result) =
            recorded_mount_sequence(&cfg, tls_state_arrives_first, Failing::Mount("/state"));
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("mounting cap-state volume /dev/csi0"),
            "{error}"
        );
        assert_eq!(steps, [MOUNT_STATE]);

        // The tls-state mount fails: nothing is decided.
        let (steps, result) = recorded_mount_sequence(
            &cfg,
            tls_state_arrives_first,
            Failing::Mount("/state/tls-state"),
        );
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("mounting cap-tls-state volume /dev/csi1"),
            "{error}"
        );
        assert_eq!(steps, [MOUNT_STATE, OPEN_LEFTOVER, MOUNT_TLS_STATE]);
    }
}

#[test]
fn failed_carry_over_ends_the_mount_sequence() {
    let cfg = unsigned_config();
    for tls_state_arrives_first in [false, true] {
        let (steps, result) =
            recorded_mount_sequence(&cfg, tls_state_arrives_first, Failing::CarryOver);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("carry-over not written"), "{error}");
        assert_eq!(steps, [MOUNT_STATE, OPEN_LEFTOVER, MOUNT_TLS_STATE, DECIDE]);
    }
}

#[test]
fn leftover_is_read_after_the_tls_state_mount_and_only_for_a_decision() {
    // The production carry-over with a recording mount. The leftover is
    // read under a store name longer than a file name may be, so the read
    // fails with an error that says neither "missing" nor "not a
    // directory", for every user. The mount of tls-state stands in for the
    // volume by putting the store's content at its path.
    for (store_has_certificate, decided) in [(false, false), (true, false), (true, true)] {
        for tls_state_arrives_first in [false, true] {
            let dir = tempdir().unwrap();
            let state_mount = dir.path().join("state");
            let tls_mount = state_mount.join("tls-state");
            std::fs::create_dir_all(&tls_mount).unwrap();
            let mut cfg = unsigned_config();
            cfg.state.mount_path = state_mount.to_string_lossy().to_string();
            cfg.tls_state.mount_path = tls_mount.to_string_lossy().to_string();
            cfg.tls_certificate_broker_url = Some("http://127.0.0.1:9/".to_string());
            cfg.tls_certificate_hostnames = vec!["app.example.test".to_string()];
            let certificate = tls_certificate::cert_path(&caddy_tls_bind_dir(&tls_mount));

            let mut mounted = Vec::new();
            let mut state = opened_volume("/dev/mapper/cap-state");
            let mut tls = opened_volume("/dev/mapper/cap-tls-state");
            let pending = if tls_state_arrives_first {
                [(&cfg.tls_state, &mut tls), (&cfg.state, &mut state)]
            } else {
                [(&cfg.state, &mut state), (&cfg.tls_state, &mut tls)]
            };
            let result = mount_opened_volumes(
                &cfg,
                pending,
                |volume, _| {
                    mounted.push(volume.mapping_name.clone());
                    if volume.mapping_name == "cap-tls-state" {
                        if store_has_certificate {
                            writes::atomic_write(&certificate, b"stored certificate", 0o644)?;
                        }
                        if decided {
                            writes::atomic_write(&tls_mount.join("carry-over/done"), b"", 0o600)?;
                        }
                    }
                    Ok(())
                },
                |mount_point, _| {
                    LeftoverTlsStore::open(mount_point, &mount_point.join("n".repeat(300)))
                },
                |leftover, store| leftover.carry_over_into(&cfg, store).map(drop),
            );

            // Opening the directory does not fail: the tls-state volume is
            // mounted, and the leftover is read after that, when the
            // carry-over has to decide.
            assert_eq!(mounted, ["cap-state", "cap-tls-state"]);
            if decided {
                // An earlier boot decided: the leftover is not read, and
                // the boot goes on with the store as it is.
                result.unwrap();
                assert_eq!(std::fs::read(&certificate).unwrap(), b"stored certificate");
            } else {
                // A leftover that cannot be read ends a boot that has to
                // decide, whatever the store has.
                let error = result.unwrap_err();
                assert_eq!(
                    error.downcast_ref::<InitStepError>().map(|step| step.0),
                    Some(InitFailedStep::TlsDecodeFailed)
                );
                assert_eq!(certificate.exists(), store_has_certificate);
                assert!(!tls_mount.join("carry-over").exists());
            }
        }
    }
}

#[test]
fn app_storage_at_the_tls_state_mount_point_skips_the_tls_carry_over() {
    // The storage path /tls/state maps to the subdir tls-state: what the
    // state volume holds at the tls-state mount point is the app's data.
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![
        AppBindMountConfig {
            subdir: "app-data".to_string(),
            mount_path: "/app/data".to_string(),
        },
        AppBindMountConfig {
            subdir: "tls-state".to_string(),
            mount_path: "/tls/state".to_string(),
        },
    ];
    for tls_state_arrives_first in [false, true] {
        let (steps, result) =
            recorded_mount_sequence(&cfg, tls_state_arrives_first, Failing::Nothing);
        result.unwrap();
        assert_eq!(steps, [MOUNT_STATE, MOUNT_TLS_STATE]);
    }

    // Storage directories elsewhere on the state volume do not skip it.
    cfg.app_bind_mounts.pop();
    let (steps, result) = recorded_mount_sequence(&cfg, false, Failing::Nothing);
    result.unwrap();
    assert_eq!(steps, [MOUNT_STATE, OPEN_LEFTOVER, MOUNT_TLS_STATE, DECIDE]);
}

#[test]
fn tls_carry_over_applies_only_below_the_state_mount_and_clear_of_app_storage() {
    let with = |state_mount: &str, tls_mount: &str, subdirs: &[&str]| {
        let mut cfg = unsigned_config();
        cfg.state.mount_path = state_mount.to_string();
        cfg.tls_state.mount_path = tls_mount.to_string();
        cfg.app_bind_mounts = subdirs
            .iter()
            .map(|subdir| AppBindMountConfig {
                subdir: subdir.to_string(),
                mount_path: "/app/data".to_string(),
            })
            .collect();
        tls_carry_over_applies(&cfg)
    };

    // Derived from the configured paths, whatever they are named.
    assert!(with("/state", "/state/tls-state", &[]));
    assert!(with("/data", "/data/certs/tls", &[]));
    assert!(with("/state/", "/state/tls-state/", &["app-data"]));
    // Not below the state mount: no directory of the state volume is
    // covered by the tls-state volume.
    assert!(!with("/state/app-data", "/state/tls-state", &[]));
    assert!(!with("/state", "/state-tls", &[]));
    assert!(!with("/state", "/state", &[]));
    assert!(!with("/state/tls-state", "/state", &[]));

    // An app storage directory at the mount point, containing it, or
    // below it.
    assert!(!with("/state", "/state/tls-state", &["tls-state"]));
    assert!(!with(
        "/state",
        "/state/tls-state",
        &["app-data", "tls-state"]
    ));
    assert!(!with("/data", "/data/certs/tls", &["certs"]));
    assert!(!with(
        "/state",
        "/state/tls-state",
        &["tls-state/tenant-ingress"]
    ));
    // A subdir that cannot be resolved cannot be told apart from it.
    assert!(!with("/state", "/state/tls-state", &[""]));
    assert!(!with("/state", "/state/tls-state", &["../state/tls-state"]));
    // Names that only share a prefix are other directories.
    assert!(with(
        "/state",
        "/state/tls-state",
        &["tls-state-data", "tls"]
    ));
}

#[test]
fn volumes_mount_parents_first_when_the_state_mount_is_the_lower_one() {
    // The order follows the configured paths, not the volume names, and
    // nothing is carried over when the tls-state mount is not the lower one.
    let mut cfg = unsigned_config();
    cfg.state.mount_path = "/tls-state/state".to_string();
    cfg.tls_state.mount_path = "/tls-state".to_string();
    for tls_state_arrives_first in [false, true] {
        let (steps, result) =
            recorded_mount_sequence(&cfg, tls_state_arrives_first, Failing::Nothing);
        result.unwrap();
        assert_eq!(
            steps,
            [
                "mount /dev/mapper/cap-tls-state at /tls-state",
                "mount /dev/mapper/cap-state at /tls-state/state",
            ]
        );
    }
}

#[test]
fn caddy_runtime_handoff_gets_nothing_of_the_tls_carry_over() {
    // The production carry-over, with a mount of tls-state that stands in
    // for the volume by putting another directory with its content at the
    // mount point. The directory that was there, which the state volume
    // holds, is reachable only through what was opened before. It has a
    // pair the certificate phase serves; the tls-state volume has a key
    // alone, which the carry-over supersedes.
    let root_key = rcgen::KeyPair::generate().unwrap();
    let mut root_params = rcgen::CertificateParams::default();
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = rcgen::CertificateParams::new(vec!["app.example.test".to_string()])
        .unwrap()
        .signed_by(
            &leaf_key,
            &rcgen::Issuer::from_params(&root_params, &root_key),
        )
        .unwrap();
    let chain_pem = format!("{}{}", leaf_cert.pem(), root_cert.pem());

    let dir = tempdir().unwrap();
    let state_mount = dir.path().join("state");
    let tls_mount = state_mount.join("tls-state");
    let store = caddy_tls_bind_dir(&tls_mount);
    let mut cfg = unsigned_config();
    cfg.state.mount_path = state_mount.to_string_lossy().to_string();
    cfg.tls_state.mount_path = tls_mount.to_string_lossy().to_string();
    cfg.tls_certificate_broker_url = Some("http://127.0.0.1:9/".to_string());
    cfg.tls_certificate_hostnames = vec!["app.example.test".to_string()];
    cfg.tls_certificate_trust_anchors_pem = Some(root_cert.pem());
    let cert_path = tls_certificate::cert_path(&store);
    let key_path = tls_certificate::key_path(&store);
    writes::atomic_write(&cert_path, chain_pem.as_bytes(), 0o644).unwrap();
    writes::atomic_write(&key_path, leaf_key.serialize_pem().as_bytes(), 0o600).unwrap();

    let mut state = opened_volume("/dev/mapper/cap-state");
    let mut tls = opened_volume("/dev/mapper/cap-tls-state");
    mount_opened_volumes(
        &cfg,
        [(&cfg.state, &mut state), (&cfg.tls_state, &mut tls)],
        |volume, _| {
            if volume.mapping_name == "cap-tls-state" {
                std::fs::rename(&tls_mount, dir.path().join("covered"))?;
                writes::atomic_write(&key_path, b"stored key", 0o600)?;
            }
            Ok(())
        },
        LeftoverTlsStore::open,
        |leftover, store| leftover.carry_over_into(&cfg, store).map(drop),
    )
    .unwrap();

    fn relative_files(root: &Path, directory: &Path, into: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                relative_files(root, &path, into);
            } else {
                into.push(path.strip_prefix(root).unwrap().display().to_string());
            }
        }
        into.sort();
    }

    // The carry-over's record and the generation it superseded are on the
    // tls-state volume, next to the store and not in it. The store has
    // the pair the state volume held.
    let mut on_volume = Vec::new();
    relative_files(&tls_mount, &tls_mount, &mut on_volume);
    assert_eq!(
        on_volume,
        [
            "carry-over/done",
            "carry-over/superseded/tls.key",
            "tenant-ingress/certificates/tls.crt",
            "tenant-ingress/certificates/tls.key",
        ]
    );
    assert_eq!(
        std::fs::read(tls_mount.join("carry-over/superseded/tls.key")).unwrap(),
        b"stored key"
    );

    // The runtime handoff is a copy of the store and of nothing else.
    let runtime = dir.path().join("caddy-runtime");
    seed_caddy_runtime_handoff_at(&store, &runtime, numeric_identity(0, 0), |_, _| Ok(())).unwrap();
    let mut in_handoff = Vec::new();
    relative_files(&runtime, &runtime, &mut in_handoff);
    assert_eq!(in_handoff, ["certificates/tls.crt", "certificates/tls.key"]);
    assert_eq!(
        std::fs::read(runtime.join("certificates/tls.key")).unwrap(),
        leaf_key.serialize_pem().as_bytes()
    );
}

// --- cap#576: storage paths follow workload container restarts ---

fn own_ids() -> (u32, u32) {
    (
        nix::unistd::Uid::effective().as_raw(),
        nix::unistd::Gid::effective().as_raw(),
    )
}

/// A start sentinel as enclava-wait-exec writes it, owned by this process.
fn write_sentinel(dir: &Path, name: &str, pid: u32, start_time: u64) {
    use std::os::unix::fs::PermissionsExt;
    let (uid, gid) = own_ids();
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!(
            "version=1\ncontainer={name}\npid={pid}\nstart_time_ticks={start_time}\nuid={uid}\ngid={gid}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A config whose app and ingress identities are this process's, so
/// sentinels written by the test validate like a real workload's.
fn config_owned_by_this_process() -> Config {
    let (uid, gid) = own_ids();
    let mut cfg = unsigned_config();
    cfg.app_uid = uid;
    cfg.app_gid = gid;
    cfg.caddy_uid = uid;
    cfg.caddy_gid = gid;
    cfg
}

fn waited() -> Vec<String> {
    ["web", "tenant-ingress", "attestation-proxy"]
        .map(String::from)
        .to_vec()
}

#[test]
fn storage_plan_path_matches_the_launchers_derivation() {
    // enclava-wait-exec derives the same sibling of the ready file.
    assert_eq!(
        storage_plan_path(Path::new("/run/enclava/init-ready")),
        PathBuf::from("/run/enclava/storage-plan")
    );
}

fn plan_bind(mount_path: &str, ino: u64) -> namespace_bind::PlanBind {
    namespace_bind::PlanBind {
        mount_path: mount_path.to_string(),
        dev: 64769,
        ino,
    }
}

/// A plan entry for a container that takes no storage paths.
fn named_without_storage(container: &str) -> serde_json::Value {
    json!({"container": container, "takes_storage_paths": false,
           "pid": 0, "start_time_ticks": 0, "binds": []})
}

#[test]
fn the_storage_plan_names_every_container_and_holds_each_until_a_start_is_bound() {
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![bind("/app/data")];
    let rendered = |plan: &namespace_bind::StoragePlan| {
        serde_json::from_str::<serde_json::Value>(&plan.render()).unwrap()
    };

    // Before any bind pass the app is held: no launcher has pid 0. The
    // ingress and the attestation proxy take no storage paths, and are
    // named as that.
    let plan = namespace_bind::StoragePlan::unbound(&cfg, &waited());
    assert_eq!(plan.bound_start("web"), None);
    assert_eq!(
        rendered(&plan),
        json!({"version": 1, "containers": [
            {"container": "web", "takes_storage_paths": true,
             "pid": 0, "start_time_ticks": 0, "binds": []},
            named_without_storage("tenant-ingress"),
            named_without_storage("attestation-proxy"),
        ]})
    );

    // A bind pass completed for one start of it.
    let bound = plan.with_bound("web", (4242, 77), vec![plan_bind("/app/data", 12)]);
    assert_eq!(bound.bound_start("web"), Some((4242, 77)));
    assert_eq!(
        rendered(&bound)["containers"][0],
        json!({
            "container": "web", "takes_storage_paths": true,
            "pid": 4242, "start_time_ticks": 77,
            "binds": [{"mount_path": "/app/data", "dev": 64769, "ino": 12}],
        })
    );
    // The next start takes its place; the plan never names two.
    let next = bound.with_bound("web", (4300, 150), vec![plan_bind("/app/data", 13)]);
    assert_eq!(next.bound_start("web"), Some((4300, 150)));
    assert_eq!(rendered(&next)["containers"].as_array().unwrap().len(), 3);
    // A container named without storage paths is never one with a bound
    // start, whatever start it has.
    assert_eq!(next.bound_start("tenant-ingress"), None);

    // Without storage paths the app is named like the others: as a
    // container that takes none. It is not left out.
    cfg.app_bind_mounts.clear();
    assert_eq!(
        rendered(&namespace_bind::StoragePlan::unbound(&cfg, &waited())),
        json!({"version": 1, "containers": [
            named_without_storage("web"),
            named_without_storage("tenant-ingress"),
            named_without_storage("attestation-proxy"),
        ]})
    );
    // As in a dev run without encrypted volumes, which binds nothing.
    cfg.app_bind_mounts = vec![bind("/app/data")];
    assert_eq!(
        namespace_bind::StoragePlan::without_storage(&waited()),
        namespace_bind::StoragePlan::unbound(&unsigned_config(), &waited())
    );
}

#[test]
fn storage_paths_need_a_workload_container_to_wait_for() {
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>()
    };
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![bind("/app/data")];

    // The list as the pod is rendered.
    namespace_bind::workload_named_for_storage_paths(&cfg, &waited()).unwrap();
    // No list, or one that names only containers which take no storage
    // paths: nothing would be bound, and nobody held.
    for waited in [names(&[]), names(&["tenant-ingress", "attestation-proxy"])] {
        let refused = namespace_bind::workload_named_for_storage_paths(&cfg, &waited).unwrap_err();
        assert_eq!(
            SafeBootstrapDiagnostic::diagnose(&refused).step(),
            Some(InitFailedStep::BindSentinelFailed),
            "{waited:?}"
        );
        // Whoever starts under a launcher all the same finds a plan that
        // does not name it.
        let plan = namespace_bind::StoragePlan::unbound(&cfg, &waited).render();
        assert!(!plan.contains("\"web\""), "{plan}");
    }
    // Without storage paths there is nothing to bind into anybody.
    cfg.app_bind_mounts.clear();
    namespace_bind::workload_named_for_storage_paths(&cfg, &names(&[])).unwrap();
}

#[test]
fn a_restarted_workload_container_is_a_new_generation() {
    let dir = tempdir().unwrap();
    let (uid, gid) = own_ids();
    let cfg = config_owned_by_this_process();
    let started = dir.path().join("containers");
    let proc_root = dir.path().join("proc");

    write_fake_proc(&proc_root, 4242, "web", uid, gid, 77);
    write_sentinel(&started, "web", 4242, 77);
    write_fake_proc(&proc_root, 5000, "tenant-ingress", uid, gid, 80);
    write_sentinel(&started, "tenant-ingress", 5000, 80);
    // The ingress takes no storage paths, so it is never a rebind target.
    assert_eq!(
        namespace_bind::current_generations(&cfg, &started, &proc_root, &waited()),
        vec![("web".to_string(), (4242, 77))]
    );

    // The kubelet restarted the app container: the old process is gone and
    // the new launcher rewrote the sentinel.
    std::fs::remove_dir_all(proc_root.join("4242")).unwrap();
    assert!(
        namespace_bind::current_generations(&cfg, &started, &proc_root, &waited()).is_empty(),
        "a sentinel naming a dead process is no workload"
    );
    write_fake_proc(&proc_root, 4343, "web", uid, gid, 99);
    write_sentinel(&started, "web", 4343, 99);
    assert_eq!(
        namespace_bind::current_generations(&cfg, &started, &proc_root, &waited()),
        vec![("web".to_string(), (4343, 99))]
    );
}

#[test]
fn an_oversized_sentinel_is_refused_without_being_read_whole() {
    let dir = tempdir().unwrap();
    let (uid, gid) = own_ids();
    let started = dir.path().join("containers");
    let proc_root = dir.path().join("proc");
    write_fake_proc(&proc_root, 4242, "web", uid, gid, 77);
    write_sentinel(&started, "web", 4242, 77);
    let expected = ExpectedIdentity { uid, gid };
    assert_eq!(
        read_sentinel_pid(&started.join("web"), &proc_root, "web", expected).unwrap(),
        4242
    );
    // The same valid record followed by padding the workload could grow
    // without bound.
    let record = std::fs::read(started.join("web")).unwrap();
    let mut body = record.clone();
    body.resize(guest_flush::SENTINEL_READ_LIMIT + 1, b'\n');
    std::fs::write(started.join("web"), body).unwrap();
    let refused = read_sentinel_pid(&started.join("web"), &proc_root, "web", expected);
    assert!(
        refused.is_err_and(|err| err.to_string().contains("larger than a start record")),
        "an oversized sentinel must not name a workload"
    );

    // However much there is behind the record, no more is taken from the
    // file than a record can be, plus the one byte that shows it is more.
    struct Endless(usize);
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b'\n');
            self.0 += buf.len();
            Ok(buf.len())
        }
    }
    let mut endless = Endless(0);
    assert!(namespace_bind::read_start_record_text(&mut endless).is_err());
    assert_eq!(
        endless.0,
        guest_flush::SENTINEL_READ_LIMIT + 1,
        "more of the sentinel was read than decides that it is too large"
    );
}

#[test]
fn storage_is_only_bound_into_the_identity_the_configuration_names() {
    let dir = tempdir().unwrap();
    let (uid, gid) = own_ids();
    let cfg = config_owned_by_this_process();
    let started = dir.path().join("containers");
    let proc_root = dir.path().join("proc");
    let named = || -> Vec<String> {
        namespace_bind::sentinel_workloads_at(&cfg, &started, &proc_root, &waited())
            .into_iter()
            .map(|workload| workload.name)
            .collect()
    };
    write_sentinel(&started, "web", 4242, 77);
    write_fake_proc(&proc_root, 4242, "web", uid, gid, 77);
    assert_eq!(named(), vec!["web".to_string()]);

    // The launcher wrote the sentinel as the container user; the app then
    // replaced it in place and switched to another uid and gid.
    write_fake_proc(&proc_root, 4242, "web", uid + 1, gid + 1, 77);
    assert!(named().is_empty());
    // Another container's process is not this workload, whatever its uid.
    write_fake_proc(&proc_root, 4242, "other", uid, gid, 77);
    assert!(named().is_empty());
    // Nor is a later process that reused the pid.
    write_fake_proc(&proc_root, 4242, "web", uid, gid, 78);
    assert!(named().is_empty());
}

#[test]
fn a_fifo_swapped_in_for_a_sentinel_does_not_block_the_reader() {
    let dir = tempdir().unwrap();
    let fifo = dir.path().join("web");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    // A plain open of a FIFO with no writer never returns.
    let refused = namespace_bind::open_sentinel(&fifo);
    assert!(refused.is_err_and(|err| err.to_string().contains("regular file")));
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&fifo, &link).unwrap();
    assert!(namespace_bind::open_sentinel(&link).is_err());
}

fn bind(mount_path: &str) -> AppBindMountConfig {
    AppBindMountConfig {
        subdir: mount_path.trim_start_matches('/').replace('/', "-"),
        mount_path: mount_path.to_string(),
    }
}

fn seen(shown: bool, ino: u64) -> namespace_bind::SeenBind {
    namespace_bind::SeenBind {
        shown,
        dev: 64769,
        ino,
    }
}

fn mounts_for(paths: &[&str]) -> Vec<namespace_bind::NamespaceBindMount> {
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = paths.iter().map(|path| bind(path)).collect();
    let workload = WorkloadNamespace {
        name: "web".to_string(),
        pid: 1234,
    };
    bind_mount_plan_for_workload(&cfg, &workload).unwrap()
}

#[test]
fn the_launcher_is_promised_what_its_container_shows_after_the_binds() {
    // A child listed before its parent. Every bind is made, in the
    // configured order: nothing is left out because of how the paths read.
    let mounts = mounts_for(&["/app/data/cache", "/app/data"]);
    assert_eq!(
        mounts
            .iter()
            .map(|mount| (mount.subdir.as_str(), mount.target.to_str().unwrap()))
            .collect::<Vec<_>>(),
        vec![
            ("app-data-cache", "/app/data/cache"),
            ("app-data", "/app/data")
        ]
    );

    // The usual outcome of a whole pass: the parent bind covers the child,
    // and the pass says so. Promising the child would hold the app forever.
    let promised =
        namespace_bind::promised_binds(&mounts, &[seen(false, 10), seen(true, 11)]).unwrap();
    assert_eq!(promised, vec![plan_bind("/app/data", 11)]);
    // A symlink in the app sent the child outside its parent: it is still
    // there, and the app must not start without it.
    let promised =
        namespace_bind::promised_binds(&mounts, &[seen(true, 10), seen(true, 11)]).unwrap();
    assert_eq!(
        promised,
        vec![plan_bind("/app/data/cache", 10), plan_bind("/app/data", 11)]
    );
}

#[test]
fn a_report_of_a_covered_path_with_nothing_shown_after_it_fails_the_pass() {
    let refused = |mounts: &[namespace_bind::NamespaceBindMount],
                   seen: &[namespace_bind::SeenBind]| {
        let error = namespace_bind::promised_binds(mounts, seen).unwrap_err();
        enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error).step()
    };
    let step = Some(InitFailedStep::BindMountFailed);

    // Nothing is bound after the last bind, so nothing can cover it.
    let both = mounts_for(&["/app/uploads", "/app/data"]);
    assert_eq!(refused(&both, &[seen(true, 10), seen(false, 11)]), step);
    let one = mounts_for(&["/app/data"]);
    assert_eq!(refused(&one, &[seen(false, 10)]), step);
    // An empty promise would let the launcher start the app on ready alone.
    assert_eq!(refused(&both, &[seen(false, 10), seen(false, 11)]), step);
}

#[test]
fn the_binders_report_must_cover_every_bind() {
    assert_eq!(
        namespace_bind::parse_pass_report("shown 64769 12\ncovered 64769 13\n", 2).unwrap(),
        vec![seen(true, 12), seen(false, 13)]
    );
    for (report, expected) in [
        ("shown 1 2\n", 2),
        ("shown 1 2\nshown 1 3\nshown 1 4\n", 2),
        ("1 1 2\n", 1),
        ("visible 1 2\n", 1),
        // A path is shown or covered. The pass has no word for one that is
        // neither: it fails instead.
        ("hidden 1 2\n", 1),
        ("shown 1\n", 1),
        ("shown 1 2 3\n", 1),
        ("shown x 2\n", 1),
        ("", 1),
    ] {
        let refused = namespace_bind::parse_pass_report(report, expected).unwrap_err();
        let diagnostic =
            enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&refused);
        assert_eq!(
            diagnostic.step(),
            Some(InitFailedStep::BindMountFailed),
            "{report:?}"
        );
    }
}

fn caddy_identity_for_tests() -> chown::ExecIdentity {
    let (uid, gid) = own_ids();
    numeric_identity(uid, gid)
}

#[test]
fn a_first_boot_seeds_the_ingress_runtime_from_the_stored_tree() {
    let dir = tempdir().unwrap();
    let persistent = dir.path().join("persistent");
    let runtime = dir.path().join("runtime");
    std::fs::create_dir_all(persistent.join("certificates")).unwrap();
    std::fs::write(persistent.join("certificates/site.crt"), "stored").unwrap();

    let mut chowned = false;
    hand_tls_state_to_ingress_at(
        &persistent,
        &runtime,
        caddy_identity_for_tests(),
        false,
        |_, _| {
            chowned = true;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(runtime.join("certificates/site.crt")).unwrap(),
        "stored"
    );
    assert!(chowned);
}

#[test]
fn a_restarted_worker_does_not_seed_over_a_running_ingress() {
    let dir = tempdir().unwrap();
    let persistent = dir.path().join("persistent");
    let runtime = dir.path().join("runtime");
    std::fs::create_dir_all(persistent.join("certificates")).unwrap();
    std::fs::create_dir_all(runtime.join("certificates")).unwrap();
    // caddy renewed its certificate after the last back-sync, and is in
    // the middle of writing another file.
    std::fs::write(persistent.join("certificates/site.crt"), "stored").unwrap();
    std::fs::write(runtime.join("certificates/site.crt"), "renewed by caddy").unwrap();
    std::fs::write(persistent.join("certificates/site.key"), "stored key").unwrap();

    hand_tls_state_to_ingress_at(
        &persistent,
        &runtime,
        caddy_identity_for_tests(),
        true,
        |_, _| panic!("the running ingress's files must not be re-owned"),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(runtime.join("certificates/site.crt")).unwrap(),
        "renewed by caddy",
        "the stored copy went back over what caddy holds"
    );
    assert!(
        !runtime.join("certificates/site.key").exists(),
        "nothing is copied into a running ingress's directory"
    );
    assert_eq!(
        std::fs::read_to_string(persistent.join("certificates/site.crt")).unwrap(),
        "stored",
        "saving caddy's side is the stay-alive loop's job, not the boot's"
    );
}

#[test]
fn a_restarted_worker_hands_no_certificate_to_a_running_ingress_at_boot() {
    let dir = tempdir().unwrap();
    let persistent = dir.path().join("persistent");
    let runtime = dir.path().join("runtime");
    let stored = persistent.join(tls_certificate::CERT_RELATIVE_PATH);
    let served = runtime.join(tls_certificate::CERT_RELATIVE_PATH);
    std::fs::create_dir_all(stored.parent().unwrap()).unwrap();
    std::fs::create_dir_all(served.parent().unwrap()).unwrap();
    // The stored certificate differs from the one the ingress serves, and
    // this boot has not checked it.
    std::fs::write(&stored, "not checked by this boot").unwrap();
    std::fs::write(&served, "what the ingress serves").unwrap();

    hand_tls_state_to_ingress_at(
        &persistent,
        &runtime,
        caddy_identity_for_tests(),
        true,
        |_, _| panic!("the running ingress's files must not be re-owned"),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&served).unwrap(),
        "what the ingress serves",
        "a certificate no check had passed went to the running ingress"
    );
}

#[test]
fn a_plan_the_launcher_could_not_read_is_refused_at_boot() {
    let entry = |index: usize| namespace_bind::PlanBind {
        mount_path: format!("/app/{index}/{}", "p".repeat(4000)),
        dev: 1,
        ino: index as u64,
    };
    let plan = |binds: usize| {
        namespace_bind::StoragePlan::default().with_bound(
            "web",
            (4242, 77),
            (0..binds).map(entry).collect(),
        )
    };
    let rendered = publishable_storage_plan(&plan(8)).unwrap();
    assert!(rendered.len() <= namespace_bind::STORAGE_PLAN_MAX_BYTES);

    let refused = publishable_storage_plan(&plan(80)).unwrap_err();
    assert!(refused.to_string().contains("more than the launcher reads"));
    // The limit enclava-wait-exec enforces on its side.
    assert_eq!(namespace_bind::STORAGE_PLAN_MAX_BYTES, 262_144);
}

mod carry_over_resume;
mod rebind_watch;
mod retried_failures;
mod seed_custody;
mod tls_resume;

/// Leftover rotation temps go before anything that needs space on the state
/// volume. The ownership step, which creates the storage directories, is made
/// to fail here, as it would on a full volume: the temp is already gone.
#[test]
fn leftover_rotation_temps_go_before_storage_directories_are_created() {
    let dir = tempdir().unwrap();
    let state_root = dir.path().join("state");
    let spool_path = state_root.join(".enclava").join("log-spool");
    std::fs::create_dir_all(&spool_path).unwrap();
    let keep = "web-abc.jsonl";
    let leftover = spool_path.join(format!("{keep}.rotate.0000abcd"));
    std::fs::write(&leftover, b"x").unwrap();
    // A file where the TLS state directory belongs fails the ownership step.
    let not_a_dir = dir.path().join("tls-state");
    std::fs::write(&not_a_dir, b"x").unwrap();
    let mut cfg = config_owned_by_this_process();
    cfg.state.mount_path = state_root.display().to_string();
    cfg.state_root = state_root.display().to_string();
    cfg.tls_state.mount_path = not_a_dir.display().to_string();
    cfg.app_bind_mounts = vec![enclava_init::config::AppBindMountConfig {
        subdir: "new-data".to_string(),
        mount_path: "/new-data".to_string(),
    }];

    let (uid, gid) = own_ids();
    let identity = ExecIdentity {
        uid,
        gid,
        kind: IdentityKind::Numeric,
    };
    prepare_state_dirs(&cfg, Resume::No, || {
        prepare_log_spool_dir_at(&state_root, identity, uid, gid, keep, Resume::No)
    })
    .unwrap_err();

    assert!(!leftover.exists());
    assert!(!state_root.join("new-data").exists());
}
