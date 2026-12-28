use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The plan enclava-init publishes for a `web` container that takes no
/// storage paths. The launcher starts nothing its plan does not name.
const PLAN_WITHOUT_STORAGE_PATHS: &str = r#"{"version":1,"containers":[{"container":"web","takes_storage_paths":false,"pid":0,"start_time_ticks":0,"binds":[]}]}"#;

// Signal forwarding tests require env overrides to redirect paths to temp dirs.
// In prod-strict builds, env overrides are compiled out, so these tests
// cannot run (the binary would look for hardcoded paths that don't exist).
#[test]
#[cfg(not(feature = "prod-strict"))]
fn disabled_logging_does_not_block_on_unread_host_pipes() {
    let dir = env::temp_dir().join(format!(
        "enclava-wait-exec-unread-pipe-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ready"), "ready\n").unwrap();
    // enclava-init publishes the storage plan beside the ready file; a
    // container with no storage paths starts on an empty plan.
    fs::write(dir.join("storage-plan"), PLAN_WITHOUT_STORAGE_PATHS).unwrap();
    // Exceed pipe capacity on both streams. Kata denies ReadStreamRequest;
    // leave the read ends open but unread until the payload finishes.
    let script = "i=0; while [ $i -lt 100000 ]; do printf 'test-output-line\\n'; printf 'test-error-line\\n' >&2; i=$((i + 1)); done";
    let mut wrapper = Command::new(env!("CARGO_BIN_EXE_enclava-wait-exec"))
        .args(["/bin/sh", "-c", script])
        .env("ENCLAVA_CONTAINER_NAME", "web")
        .env("ENCLAVA_STARTED_DIR", dir.join("started"))
        .env("ENCLAVA_INIT_READY_FILE", dir.join("ready"))
        .env_remove("ENCLAVA_LOG_ENCRYPTION_KEY_ID")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = wrapper.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            wrapper.kill().unwrap();
            wrapper.wait().unwrap();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    wrapper
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    wrapper
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(
        status.is_some(),
        "payload blocked on unread host output pipes"
    );
    assert!(status.unwrap().success());
    assert!(
        stdout.is_empty() && stderr.is_empty(),
        "plaintext reached host pipes"
    );
}

#[test]
#[cfg(not(feature = "prod-strict"))]
fn encrypted_log_wrapper_forwards_sigterm_to_child() {
    let dir = env::temp_dir().join(format!(
        "enclava-wait-exec-signal-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let started = dir.join("started");
    let ready = dir.join("ready");
    let child_ready = dir.join("child-ready");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&ready, "ready\n").unwrap();
    // enclava-init publishes the storage plan beside the ready file; a
    // container with no storage paths starts on an empty plan.
    fs::write(dir.join("storage-plan"), PLAN_WITHOUT_STORAGE_PATHS).unwrap();

    let keypair =
        enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
    let script = format!(
        "trap 'exit 42' TERM; touch '{}'; while :; do sleep 1; done",
        child_ready.display()
    );
    let mut wrapper = Command::new(env!("CARGO_BIN_EXE_enclava-wait-exec"))
        .args(["/bin/sh", "-c", &script])
        .env("ENCLAVA_CONTAINER_NAME", "web")
        .env("ENCLAVA_STARTED_DIR", &started)
        .env("ENCLAVA_INIT_READY_FILE", &ready)
        .env("ENCLAVA_LOG_ENCRYPTION_KEY_ID", "test-key")
        .env(
            "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL",
            keypair.public_key_base64url,
        )
        .env(
            "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256",
            keypair.public_key_sha256,
        )
        .env("ENCLAVA_LOG_ORG_ID", "test-org")
        .env("ENCLAVA_LOG_APP_NAME", "test-app")
        .env("ENCLAVA_LOG_DEPLOYMENT_ID", "test-deployment")
        .env("ENCLAVA_LOG_SPOOL_PATH", dir.join("logs.jsonl"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !child_ready.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(child_ready.exists(), "wrapped child did not start");

    // SAFETY: wrapper.id() identifies the live child process created above.
    assert_eq!(
        unsafe { nix::libc::kill(wrapper.id() as i32, nix::libc::SIGTERM) },
        0
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = wrapper.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "wrapper did not exit after SIGTERM"
        );
        thread::sleep(Duration::from_millis(20));
    };

    assert_eq!(status.code(), Some(42), "status: {status:?}");
    assert_eq!(status.signal(), None);
    fs::remove_dir_all(dir).unwrap();
}

/// cap#193: the wrapper must flush the guest page cache after the workload
/// exits and before the wrapper itself exits — VM teardown otherwise
/// discards the pages and the workload's files come back zero-length.
/// `ENCLAVA_FLUSH_PROOF_FILE` (non-prod-strict dev override) makes the
/// production flush observable: the marker line is appended only after
/// sync(2) returns inside `flush_guest_page_cache`, which the encrypted
/// exit path calls after the child exits and the forwarding threads join.
#[test]
#[cfg(not(feature = "prod-strict"))]
fn encrypted_log_wrapper_flushes_the_guest_cache_after_child_exit() {
    let dir = env::temp_dir().join(format!(
        "enclava-wait-exec-flush-proof-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ready"), "ready\n").unwrap();
    // enclava-init publishes the storage plan beside the ready file; a
    // container with no storage paths starts on an empty plan.
    fs::write(dir.join("storage-plan"), PLAN_WITHOUT_STORAGE_PATHS).unwrap();
    let flush_proof = dir.join("flush-proof");

    let keypair =
        enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
    let mut wrapper = Command::new(env!("CARGO_BIN_EXE_enclava-wait-exec"))
        .args(["/bin/sh", "-c", "echo hello; exit 0"])
        .env("ENCLAVA_CONTAINER_NAME", "web")
        .env("ENCLAVA_STARTED_DIR", dir.join("started"))
        .env("ENCLAVA_INIT_READY_FILE", dir.join("ready"))
        .env("ENCLAVA_LOG_ENCRYPTION_KEY_ID", "test-key")
        .env(
            "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL",
            &keypair.public_key_base64url,
        )
        .env(
            "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256",
            &keypair.public_key_sha256,
        )
        .env("ENCLAVA_LOG_ORG_ID", "test-org")
        .env("ENCLAVA_LOG_APP_NAME", "test-app")
        .env("ENCLAVA_LOG_DEPLOYMENT_ID", "test-deployment")
        .env("ENCLAVA_LOG_SPOOL_PATH", dir.join("logs.jsonl"))
        .env("ENCLAVA_FLUSH_PROOF_FILE", &flush_proof)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = wrapper.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "wrapper did not exit after the child exited"
        );
        thread::sleep(Duration::from_millis(20));
    };

    assert!(status.success(), "status: {status:?}");
    let proof = fs::read_to_string(&flush_proof)
        .expect("wrapper exited without proving the guest page cache flush");
    assert!(
        proof.lines().any(|line| line == "synced"),
        "flush proof marker must record the post-child sync(2); got: {proof:?}"
    );
    fs::remove_dir_all(dir).unwrap();
}
