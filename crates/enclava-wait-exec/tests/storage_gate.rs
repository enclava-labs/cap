//! cap#576: a restarted app container must not start its workload until
//! enclava-init has bound the storage paths into THIS container's mount
//! namespace. The shared ready flag stays `ready` from the first unlock, so
//! the launcher waits for a storage plan that names its own start and
//! compares each path listed there with what is mounted here.
//!
//! Drives the real binary: with the gate removed from `run`, the workload
//! starts while the plan still names another object and the first
//! assertion fails.
//!
//! Redirecting the ready file needs the dev-build env override, which
//! prod-strict compiles out (same rule as the other integration tests).
#![cfg(not(feature = "prod-strict"))]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// A launcher as one container start: its pid and kernel start time, as
/// enclava-init reads them from `/proc` and as the launcher knows itself.
#[derive(Debug, Clone, Copy)]
struct Start {
    pid: u32,
    start_time_ticks: u64,
}

fn start_of(launcher: &Child) -> Start {
    let stat = fs::read_to_string(format!("/proc/{}/stat", launcher.id())).unwrap();
    let (_, rest) = stat.rsplit_once(") ").unwrap();
    Start {
        pid: launcher.id(),
        start_time_ticks: rest.split_whitespace().nth(19).unwrap().parse().unwrap(),
    }
}

fn plan(start: Start, target: &Path, dev: u64, ino: u64) -> String {
    serde_json::json!({
        "version": 1,
        "containers": [{
            "container": "web",
            "takes_storage_paths": true,
            "pid": start.pid,
            "start_time_ticks": start.start_time_ticks,
            "binds": [{"mount_path": target, "dev": dev, "ino": ino}],
        }],
    })
    .to_string()
}

/// Replace the plan the way enclava-init does: write beside it, rename.
fn publish(dir: &Path, body: &str) {
    let staged = dir.join("storage-plan.next");
    fs::write(&staged, body).unwrap();
    fs::rename(staged, dir.join("storage-plan")).unwrap();
}

fn launcher(dir: &Path, marker: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_enclava-wait-exec"))
        .args([
            "/bin/sh",
            "-c",
            &format!("printf started > '{}'", marker.display()),
        ])
        .env("ENCLAVA_CONTAINER_NAME", "web")
        .env("ENCLAVA_STARTED_DIR", dir.join("started"))
        .env("ENCLAVA_INIT_READY_FILE", dir.join("ready"))
        .env_remove("ENCLAVA_LOG_ENCRYPTION_KEY_ID")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Give the launcher time to start the workload, and say whether it did
/// or gave up. It must do neither while its storage is not bound.
fn held_for(wrapper: &mut Child, marker: &Path, wait: Duration) -> (bool, Option<ExitStatus>) {
    thread::sleep(wait);
    let early_exit = wrapper.try_wait().unwrap();
    let started = marker.exists();
    if early_exit.is_some() || started {
        let _ = wrapper.kill();
        let _ = wrapper.wait();
    }
    (started, early_exit)
}

fn wait_for_workload(wrapper: &mut Child) -> Option<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = wrapper.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            wrapper.kill().unwrap();
            wrapper.wait().unwrap();
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn ready_alone_does_not_start_a_workload_whose_storage_is_not_bound() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("data");
    let marker = dir.path().join("workload-started");
    fs::create_dir(&target).unwrap();
    let meta = fs::metadata(&target).unwrap();
    fs::write(dir.path().join("ready"), "ready\n").unwrap();

    let mut wrapper = launcher(dir.path(), &marker);
    let start = start_of(&wrapper);
    // What a restarted container sees: init is ready, the path exists, but
    // it is this container's own directory and not the planned object.
    publish(
        dir.path(),
        &plan(start, &target, meta.dev(), meta.ino() + 1),
    );
    let (started_unbound, early_exit) = held_for(&mut wrapper, &marker, Duration::from_secs(2));
    assert!(
        !started_unbound,
        "the workload started although its storage path is not bound"
    );
    assert!(early_exit.is_none(), "the launcher must keep waiting");

    // enclava-init binds the path: the plan now names what is mounted here.
    publish(dir.path(), &plan(start, &target, meta.dev(), meta.ino()));
    let status = wait_for_workload(&mut wrapper);
    assert!(
        status.is_some_and(|status| status.success()),
        "the workload must start once its storage path is bound"
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), "started");
}

#[test]
fn a_plan_made_for_an_earlier_start_does_not_start_this_one() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("data");
    let marker = dir.path().join("workload-started");
    fs::create_dir(&target).unwrap();
    let meta = fs::metadata(&target).unwrap();
    fs::write(dir.path().join("ready"), "ready\n").unwrap();

    // The container's first start: bound, plan published, and gone again
    // before its workload ran.
    let mut first = launcher(dir.path(), &dir.path().join("first-started"));
    let earlier = start_of(&first);
    first.kill().unwrap();
    first.wait().unwrap();
    publish(dir.path(), &plan(earlier, &target, meta.dev(), meta.ino()));

    // The restarted container finds init ready and that plan, and every
    // path the plan lists happens to be the listed object here. The plan
    // is still not about this start: enclava-init has not finished (or not
    // begun) its binds for it.
    let mut wrapper = launcher(dir.path(), &marker);
    let (started_early, early_exit) = held_for(&mut wrapper, &marker, Duration::from_secs(2));
    assert!(
        !started_early,
        "the workload started on a plan made for an earlier start"
    );
    assert!(early_exit.is_none(), "the launcher must keep waiting");

    // enclava-init completes its pass for this start and says so.
    publish(
        dir.path(),
        &plan(start_of(&wrapper), &target, meta.dev(), meta.ino()),
    );
    let status = wait_for_workload(&mut wrapper);
    assert!(
        status.is_some_and(|status| status.success()),
        "the workload must start once the plan names its own start"
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), "started");
}

/// A plan entry that names `container` as taking no storage paths.
fn without_storage(container: &str) -> serde_json::Value {
    serde_json::json!({
        "container": container,
        "takes_storage_paths": false,
        "pid": 0,
        "start_time_ticks": 0,
        "binds": [],
    })
}

#[test]
fn a_container_the_plan_does_not_name_is_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("workload-started");
    fs::write(dir.path().join("ready"), "ready\n").unwrap();
    // The sidecar is ready and its plan is complete for the containers it
    // knows of. This one, `web`, is not among them.
    let plan_naming = |containers: &[&str]| {
        serde_json::json!({
            "version": 1,
            "containers": containers.iter().map(|name| without_storage(name)).collect::<Vec<_>>(),
        })
        .to_string()
    };
    publish(
        dir.path(),
        &plan_naming(&["tenant-ingress", "attestation-proxy"]),
    );

    let mut wrapper = launcher(dir.path(), &marker);
    let (started, early_exit) = held_for(&mut wrapper, &marker, Duration::from_secs(2));
    assert!(
        !started,
        "a container the plan does not name was started as one without storage paths"
    );
    assert!(early_exit.is_none(), "the launcher must keep waiting");

    // Named, as a container that takes no storage paths: now it starts.
    publish(
        dir.path(),
        &plan_naming(&["tenant-ingress", "attestation-proxy", "web"]),
    );
    let status = wait_for_workload(&mut wrapper);
    assert!(status.is_some_and(|status| status.success()));
    assert_eq!(fs::read_to_string(&marker).unwrap(), "started");
}

#[test]
fn ready_without_a_storage_plan_does_not_start_the_workload() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("workload-started");
    fs::write(dir.path().join("ready"), "ready\n").unwrap();

    let mut wrapper = launcher(dir.path(), &marker);
    let (started, early_exit) = held_for(&mut wrapper, &marker, Duration::from_secs(2));
    let _ = wrapper.kill();
    let _ = wrapper.wait();
    assert!(!started, "the workload started without a storage plan");
    assert!(early_exit.is_none(), "the launcher must keep waiting");
}
