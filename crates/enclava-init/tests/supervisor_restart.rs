//! cap#566: the enclava-init container must outlive a failure of its own
//! work once the owner seed has been accepted, because Kata detaches the
//! encrypted disks when the container's process exits.
//!
//! Drives the real binary as the pod runs it (no arguments, stay-alive
//! set). The worker's bootstrap needs a TEE, so dev builds can replace it
//! with a scripted stand-in; the supervisor, the worker link and the
//! process handling are the production code. prod-strict compiles the
//! stand-in out, so these tests do not build there.
#![cfg(not(feature = "prod-strict"))]

use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

const HELD_SEED: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

/// The enclava-init container of one pod: every file it shares with the
/// rest of the pod lives beside `log`.
fn container(mode: &str, log: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_enclava-init"));
    command
        .env("ENCLAVA_INIT_STAY_ALIVE", "true")
        .env("ENCLAVA_INIT_TEST_WORKER", mode)
        .env("ENCLAVA_INIT_TEST_WORKER_LOG", log)
        .env("ENCLAVA_INIT_READY_FILE", log.with_file_name("init-ready"))
        .env("ENCLAVA_INIT_ERROR_FILE", log.with_file_name("init-error"))
        .env("ENCLAVA_INIT_STAGE_FILE", log.with_file_name("init-stage"))
        .env(
            "ENCLAVA_INIT_TERMINATION_LOG",
            log.with_file_name("termination-log"),
        )
        // No workload sentinels of whatever else runs on this machine, and
        // no workload containers to look for.
        .env(
            "ENCLAVA_INIT_STARTED_DIR",
            log.with_file_name("no-containers"),
        )
        .env_remove("ENCLAVA_INIT_WAIT_FOR_CONTAINERS")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn supervisor(mode: &str, log: &Path) -> Child {
    container(mode, log).spawn().expect("start enclava-init")
}

/// What one worker start found: its pid, the seed its supervisor returned,
/// whether an earlier worker had reached ready, and whether the supervisor
/// started it as a replacement (holding a seed already).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Start {
    pid: i32,
    seed: String,
    reached_ready: bool,
    replacement: bool,
}

/// One entry per worker start, in order.
fn worker_starts(log: &Path) -> Vec<Start> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let field = |name: &str| {
                line.split(' ')
                    .find_map(|field| field.strip_prefix(name)?.strip_prefix('='))
            };
            Some(Start {
                pid: field("pid")?.parse().ok()?,
                seed: field("seed")?.to_string(),
                reached_ready: field("reached_ready")?.parse().ok()?,
                replacement: field("replacement")?.parse().ok()?,
            })
        })
        .collect()
}

fn wait_for_starts(log: &Path, count: usize) -> Vec<Start> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let starts = worker_starts(log);
        if starts.len() >= count || Instant::now() >= deadline {
            return starts;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_exit(child: &mut Child) -> Option<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Run the binary as a worker with `link` as the arguments after
/// `--worker`, and without stay-alive, so that it ends when it has failed.
fn worker_without_a_supervisor(dir: &Path, link: &[&str], stand_in: Option<&str>) -> ExitStatus {
    let mut command = container(stand_in.unwrap_or("unused"), &dir.join("worker-starts"));
    command
        .arg("--worker")
        .args(link)
        .env_remove("ENCLAVA_INIT_STAY_ALIVE")
        .env("ENCLAVA_INIT_CONFIG", dir.join("no-config.toml"));
    if stand_in.is_none() {
        command.env_remove("ENCLAVA_INIT_TEST_WORKER");
    }
    let mut worker = command.spawn().expect("start enclava-init as a worker");
    wait_for_exit(&mut worker).expect("a worker without a link kept running")
}

#[test]
fn a_worker_without_its_supervisor_link_does_none_of_the_work() {
    // No link named, a link that is not a number, a number nothing is open
    // under, and one of the standard streams.
    for link in [
        &[][..],
        &["x", "0", "0"],
        &["1000000000", "0", "0"],
        &["0", "0", "0"],
    ] {
        let dir = tempfile::tempdir().unwrap();
        // The bootstrap's first step is to write down that it loads its
        // configuration. Nothing of the bootstrap may have run.
        let status = worker_without_a_supervisor(dir.path(), link, None);
        assert_eq!(status.code(), Some(1), "{link:?}");
        assert!(
            !dir.path().join("init-stage").exists(),
            "a worker without a link ran the bootstrap on its own ({link:?})"
        );
        let reported: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(dir.path().join("init-error"))
                .expect("the failure is reported")
                .trim(),
        )
        .unwrap();
        assert_eq!(reported["error"], "enclava_init_failed", "{link:?}");
        assert_eq!(
            reported["failed_stage"],
            serde_json::Value::Null,
            "{link:?}"
        );

        // Nor does it reach the worker stand-in, which answers 90 when it
        // is started without a link.
        let dir = tempfile::tempdir().unwrap();
        let status = worker_without_a_supervisor(dir.path(), link, Some("hold"));
        assert_eq!(status.code(), Some(1), "{link:?}");
        assert!(worker_starts(&dir.path().join("worker-starts")).is_empty());
    }
}

#[test]
fn a_worker_that_dies_after_the_seed_is_replaced_in_the_same_container() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let ready = dir.path().join("init-ready");
    // The first worker's bootstrap had passed: the sidecar was ready.
    std::fs::write(&ready, "ready\n").unwrap();
    let mut container = supervisor("hold", &log);

    let starts = wait_for_starts(&log, 1);
    assert_eq!(starts.len(), 1, "the first worker never started");
    let first = starts[0].pid;
    assert_eq!(
        starts[0].seed, "none",
        "the first worker has no seed to resume with"
    );
    assert!(
        !starts[0].replacement,
        "a first worker's failure ends the container; it is not retried in place"
    );

    // The worker is killed outright, as by the out-of-memory killer.
    kill(Pid::from_raw(first), Signal::SIGKILL).unwrap();
    let starts = wait_for_starts(&log, 2);
    let still_running = container.try_wait().unwrap().is_none();
    if starts.len() < 2 || !still_running {
        let _ = container.kill();
        let _ = container.wait();
    }
    assert!(
        still_running,
        "the container's process exited with its worker: Kata would detach the disks"
    );
    assert_eq!(starts.len(), 2, "no second worker was started");
    assert_eq!(
        std::fs::read_to_string(&ready).unwrap(),
        "not-ready\n",
        "readiness must be withdrawn while no worker has finished its bootstrap"
    );
    assert_ne!(starts[1].pid, first);
    assert_eq!(
        starts[1].seed, HELD_SEED,
        "the new worker must get the seed back, the proxy will not send it again"
    );
    assert!(
        starts[1].reached_ready,
        "the first worker had reached ready: the new one must be told workloads may be running"
    );
    assert!(
        starts[1].replacement,
        "a worker started with the seed held is replaced again if it fails, and reports so"
    );

    // SIGHUP replaces the worker the same way (the outside handle for it).
    kill(Pid::from_raw(container.id() as i32), Signal::SIGHUP).unwrap();
    let starts = wait_for_starts(&log, 3);
    if starts.len() < 3 {
        let _ = container.kill();
        let _ = container.wait();
    }
    assert_eq!(starts.len(), 3, "SIGHUP did not replace the worker");
    assert_eq!(starts[2].seed, HELD_SEED);
    assert!(starts[2].reached_ready);

    // Pod teardown: the signal reaches the worker and the container ends
    // cleanly.
    kill(Pid::from_raw(container.id() as i32), Signal::SIGTERM).unwrap();
    let status = wait_for_exit(&mut container).expect("the container must stop on SIGTERM");
    assert_eq!(status.code(), Some(0));
    assert!(
        kill(Pid::from_raw(starts[2].pid), None).is_err(),
        "the last worker outlived its container"
    );
}

/// A configuration for the storage stand-in: one storage path, on a
/// directory that stands in for the decrypted volume.
fn config_with_a_storage_path(dir: &Path) -> std::path::PathBuf {
    let volume = dir.join("volume");
    std::fs::create_dir_all(volume.join("app-data")).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            r#"mode = "password"
app-uid = 0
app-gid = 0
caddy-uid = 0
caddy-gid = 0

[state]
device = "/dev/null"
mapping-name = "scenario-state"
mount-path = "{volume}"
hkdf-info = "state"

[tls-state]
device = "/dev/null"
mapping-name = "scenario-tls"
mount-path = "{volume}/tls-state"
hkdf-info = "tls-state"

[[app-bind-mounts]]
subdir = "app-data"
mount-path = "{target}"
"#,
            volume = volume.display(),
            target = dir.join("app-data").display(),
        ),
    )
    .unwrap();
    config
}

#[test]
fn storage_paths_with_no_workload_container_to_wait_for_never_reach_ready() {
    // No list of containers to wait for, and one that names only the
    // containers which take no storage paths.
    for waited in [None, Some("tenant-ingress,attestation-proxy")] {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("worker-starts");
        let mut command = container("storage", &log);
        command.env(
            "ENCLAVA_INIT_CONFIG",
            config_with_a_storage_path(dir.path()),
        );
        if let Some(waited) = waited {
            command.env("ENCLAVA_INIT_WAIT_FOR_CONTAINERS", waited);
        }
        let mut container = command.spawn().expect("start enclava-init");

        let error = dir.path().join("init-error");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !error.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        let reported = std::fs::read_to_string(&error).unwrap_or_default();
        let ready = std::fs::read_to_string(dir.path().join("init-ready")).unwrap_or_default();
        let plan_published = dir.path().join("storage-plan").exists();
        let ready_starts = std::fs::read_to_string(&log).unwrap_or_default();
        kill(Pid::from_raw(container.id() as i32), Signal::SIGTERM).unwrap();
        let status = wait_for_exit(&mut container);

        let reported: serde_json::Value = serde_json::from_str(reported.trim())
            .unwrap_or_else(|_| panic!("no failure was reported ({waited:?}): {reported:?}"));
        assert_eq!(
            reported["failed_step"], "bind_sentinel_failed",
            "{waited:?}"
        );
        assert_eq!(
            reported["failed_stage"], "waiting for workload containers",
            "{waited:?}"
        );
        assert_ne!(ready.trim(), "ready", "{waited:?}");
        assert!(
            !plan_published,
            "a plan was published that holds no workload container ({waited:?})"
        );
        assert!(
            !ready_starts.contains("ready"),
            "{waited:?}: {ready_starts}"
        );
        assert!(status.is_some(), "the container must stop on SIGTERM");
    }
}

#[test]
fn a_replaced_worker_waits_for_the_workload_container_as_the_first_one_did() {
    // The app container does not show up. The first worker gives up
    // waiting for it; the seed is held by then, so it is replaced. Its
    // replacement must not report ready over a container it never saw.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let mut command = container("storage", &log);
    command
        .env(
            "ENCLAVA_INIT_CONFIG",
            config_with_a_storage_path(dir.path()),
        )
        .env("ENCLAVA_INIT_WAIT_FOR_CONTAINERS", "web")
        .env("ENCLAVA_INIT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS", "1");
    let mut container = command.spawn().expect("start enclava-init");

    // Time for the first worker and at least one replacement.
    let ready = dir.path().join("init-ready");
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut became_ready = false;
    while Instant::now() < deadline && !became_ready {
        became_ready = std::fs::read_to_string(&ready).unwrap_or_default().trim() == "ready";
        thread::sleep(Duration::from_millis(50));
    }
    let reported = std::fs::read_to_string(dir.path().join("init-error")).unwrap_or_default();
    let ready_starts = std::fs::read_to_string(&log).unwrap_or_default();
    kill(Pid::from_raw(container.id() as i32), Signal::SIGTERM).unwrap();
    let status = wait_for_exit(&mut container);

    assert!(
        !became_ready,
        "ready was set with no start of the app container identified"
    );
    assert!(!ready_starts.contains("ready"), "{ready_starts}");
    let reported: serde_json::Value = serde_json::from_str(reported.trim())
        .unwrap_or_else(|_| panic!("no failure was reported: {reported:?}"));
    assert_eq!(reported["failed_step"], "bind_sentinel_failed");
    assert!(status.is_some(), "the container must stop on SIGTERM");
}

#[test]
fn a_worker_that_fails_before_any_seed_stops_the_container_with_its_code() {
    // Unchanged from the single-process sidecar: the kubelet restarts the
    // container and the rollout watcher sees the exit.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let mut container = supervisor("fail-before-seed", &log);
    let status = wait_for_exit(&mut container).expect("the container must stop");
    assert_eq!(status.code(), Some(7));
    assert_eq!(
        worker_starts(&log).len(),
        1,
        "it must not be retried in place"
    );
}

#[test]
fn a_worker_killed_before_any_seed_stops_the_container() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let mut container = supervisor("wait", &log);
    let starts = wait_for_starts(&log, 1);
    assert_eq!(starts.len(), 1, "the worker never started");
    kill(Pid::from_raw(starts[0].pid), Signal::SIGKILL).unwrap();
    let status = wait_for_exit(&mut container).expect("the container must stop");
    assert_eq!(
        status.code(),
        Some(137),
        "128 + SIGKILL, as a killed container reports"
    );
    assert_eq!(
        worker_starts(&log).len(),
        1,
        "it must not be retried in place"
    );
}

#[test]
fn teardown_without_a_worker_still_waits_for_the_workload_before_the_disks_go() {
    // The container's exit detaches the disks. With no worker to run the
    // teardown flush (it just died), the supervisor must do the waiting
    // itself: a workload process is still shutting down.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let started = dir.path().join("containers");
    std::fs::create_dir(&started).unwrap();
    let mut workload = Command::new("sleep").arg("60").spawn().unwrap();
    std::fs::write(
        started.join("web"),
        format!("version=1\ncontainer=web\npid={}\n", workload.id()),
    )
    .unwrap();

    let mut container = container("hold", &log)
        .env("ENCLAVA_INIT_STARTED_DIR", &started)
        .spawn()
        .expect("start enclava-init");
    let starts = wait_for_starts(&log, 1);
    assert_eq!(starts.len(), 1, "the worker never started");

    kill(Pid::from_raw(starts[0].pid), Signal::SIGKILL).unwrap();
    kill(Pid::from_raw(container.id() as i32), Signal::SIGTERM).unwrap();
    thread::sleep(Duration::from_secs(2));
    let left_early = container.try_wait().unwrap();
    // The workload finishes its shutdown.
    workload.kill().unwrap();
    workload.wait().unwrap();
    let status = wait_for_exit(&mut container);
    assert!(
        left_early.is_none(),
        "the container exited while a workload process was still shutting down"
    );
    assert_eq!(status.and_then(|status| status.code()), Some(0));
}

#[test]
fn a_worker_replacing_one_that_never_reached_ready_is_told_so() {
    // The seed was accepted, then the worker died during its bootstrap: no
    // workload has started, and the next worker may treat everything as
    // new (prepare ownership, write seeds, seed the ingress).
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let mut container = supervisor("hold-before-ready", &log);
    let starts = wait_for_starts(&log, 1);
    assert_eq!(starts.len(), 1, "the worker never started");
    kill(Pid::from_raw(starts[0].pid), Signal::SIGKILL).unwrap();
    let starts = wait_for_starts(&log, 2);
    // Pod teardown ends the supervisor and, through it, the worker.
    kill(Pid::from_raw(container.id() as i32), Signal::SIGTERM).unwrap();
    let status = wait_for_exit(&mut container);
    assert_eq!(starts.len(), 2, "no second worker was started");
    assert_eq!(starts[1].seed, HELD_SEED);
    assert!(!starts[1].reached_ready);
    assert_eq!(status.and_then(|status| status.code()), Some(0));
}

#[test]
fn a_new_worker_starts_only_when_the_helpers_of_the_last_one_have_finished() {
    // The worker is killed while a helper process of its own (in the pod: a
    // cryptsetup or mkfs.ext4 run, or the namespace binder) is still
    // working on the volumes. The next worker must not begin its storage
    // work beside it.
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("worker-starts");
    let mut container = supervisor("hold-with-helper", &log);
    let starts = wait_for_starts(&log, 1);
    assert_eq!(starts.len(), 1, "the first worker never started");

    kill(Pid::from_raw(starts[0].pid), Signal::SIGKILL).unwrap();
    let starts = wait_for_starts(&log, 2);
    let order: Vec<String> = std::fs::read_to_string(&log)
        .unwrap_or_default()
        .lines()
        .map(|line| match line.split_once(' ') {
            Some((worker, _)) => worker.to_string(),
            None => line.to_string(),
        })
        .collect();
    kill(Pid::from_raw(container.id() as i32), Signal::SIGTERM).unwrap();
    let status = wait_for_exit(&mut container);

    assert_eq!(starts.len(), 2, "no second worker was started");
    assert_eq!(
        order,
        vec![
            format!("pid={}", starts[0].pid),
            "helper-done".to_string(),
            format!("pid={}", starts[1].pid),
        ],
        "the second worker started while the first one's helper was still working"
    );
    assert_eq!(starts[1].seed, HELD_SEED);
    assert_eq!(status.and_then(|status| status.code()), Some(0));
}
