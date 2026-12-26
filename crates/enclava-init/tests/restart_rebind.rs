//! cap#576 and cap#566 end to end below the volume: the real rebind
//! watcher, the real binder and the real launcher, joined.
//!
//! `enclava-init` runs as the pod runs it, supervisor and worker. The
//! worker is the dev-build storage stand-in: it has no TEE and no
//! encrypted volume, and from the point where the volumes would be mounted
//! it is the real worker's code. A directory on a tmpfs stands in for the
//! decrypted volume. The app container is a process in a mount namespace
//! of its own under the real `enclava-wait-exec`, and its workload writes
//! down what it finds at its storage path when it starts.
//!
//! An app "restart" is a new process in a new mount namespace. The test
//! passes only if each start is released, and released with its storage
//! path bound to the right directory. Nothing in the scenario binds
//! anything or writes a plan: if the watcher does not rebind, the second
//! start waits in its launcher and the scenario times out.
//!
//! Needs a user namespace that may mount, like `rebind_namespace.rs`, and
//! follows its rule: where none is available the test reports that and
//! passes, unless `ENCLAVA_REQUIRE_NAMESPACE_TESTS` is set (as in CI).
//!
//! prod-strict compiles the stand-in and the path overrides out.
#![cfg(not(feature = "prod-strict"))]

use std::path::{Path, PathBuf};
use std::process::Command;

const SCENARIO: &str = r#"
set -eu
work=$1
init=$2
launcher=$3
volume="$work/volume"
run="$work/run"
target="$work/app-data"
mkdir -p "$volume" "$run/containers" "$target"
# The decrypted volume: a filesystem of its own, as in the guest.
mount -t tmpfs tmpfs "$volume"
mkdir "$volume/app-data"
echo persisted > "$volume/app-data/marker"
first_dir=$(stat -c '%d %i' "$volume/app-data")

cat > "$work/config.toml" <<CONFIG
mode = "password"
app-uid = 0
app-gid = 0
caddy-uid = 0
caddy-gid = 0

[state]
device = "/dev/null"
mapping-name = "scenario-state"
mount-path = "$volume"
hkdf-info = "state"

[tls-state]
device = "/dev/null"
mapping-name = "scenario-tls"
mount-path = "$volume/tls-state"
hkdf-info = "tls-state"

[[app-bind-mounts]]
subdir = "app-data"
mount-path = "$target"
CONFIG

fail() { echo "$1"; echo "--- enclava-init"; cat "$work/init.log" 2> /dev/null || true; exit 1; }
# Whatever the outcome, nothing of the scenario is left running: the
# sidecar's worker first, which would outlive a supervisor that is killed.
trap '
    if [ -n "${sidecar:-}" ]; then pkill -9 -P "$sidecar" 2> /dev/null || true; fi
    kill -9 ${sidecar:-} ${first:-} ${second:-} ${third:-} 2> /dev/null || true
' EXIT
# Wait for a file, up to 30 seconds.
wait_for() {
    waited=0
    while [ ! -e "$1" ]; do
        waited=$((waited + 1))
        [ "$waited" -le 300 ] || return 1
        sleep 0.1
    done
}
worker_starts() { grep -c '^pid=' "$work/worker-starts" 2> /dev/null || true; }
mounts_at_target() { grep -c " $target " "/proc/$1/mountinfo" || true; }

# One start of the app container: a new process in a new mount namespace,
# under the real launcher. The workload it starts writes down what it finds
# at its storage path, then runs on.
start_app() {
    ENCLAVA_CONTAINER_NAME=web \
    ENCLAVA_STARTED_DIR="$run/containers" \
    ENCLAVA_INIT_READY_FILE="$run/init-ready" \
    unshare -m --propagation private "$launcher" /bin/sh -c '
        seen="$(stat -c "%d %i" "$1") $(cat "$1/marker" 2> /dev/null || echo no-marker)"
        echo "$seen" > "$2.part"
        mv "$2.part" "$2"
        exec sleep 120
    ' workload "$target" "$1" > /dev/null 2>&1 &
    app=$!
}

# The pod starts: the app's launcher waits, then enclava-init comes up,
# binds the storage path into it, publishes its plan and sets ready.
start_app "$work/start-1"
first=$app
ENCLAVA_INIT_STAY_ALIVE=true \
ENCLAVA_INIT_TEST_WORKER=storage \
ENCLAVA_INIT_TEST_WORKER_LOG="$work/worker-starts" \
ENCLAVA_INIT_CONFIG="$work/config.toml" \
ENCLAVA_INIT_WAIT_FOR_CONTAINERS=web \
ENCLAVA_INIT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS=30 \
ENCLAVA_INIT_STARTED_DIR="$run/containers" \
ENCLAVA_INIT_READY_FILE="$run/init-ready" \
ENCLAVA_INIT_ERROR_FILE="$run/init-error" \
ENCLAVA_INIT_STAGE_FILE="$run/init-stage" \
ENCLAVA_INIT_TERMINATION_LOG="$run/termination-log" \
"$init" > "$work/init.log" 2>&1 &
sidecar=$!
wait_for "$work/start-1" || fail "FIRST_START_NOT_RELEASED"
test "$(cat "$work/start-1")" = "$first_dir persisted" || fail "FIRST_START_WITHOUT_ITS_STORAGE: $(cat "$work/start-1")"

# The app container restarts: a new process, a new mount namespace. Ready
# is still set, and the plan is the one made for the first start.
kill -9 "$first"
start_app "$work/start-2"
second=$app
wait_for "$work/start-2" || fail "RESTARTED_APP_NOT_RELEASED"
test "$(cat "$work/start-2")" = "$first_dir persisted" || fail "RESTARTED_APP_WITHOUT_ITS_STORAGE: $(cat "$work/start-2")"
test "$(mounts_at_target "$second")" = 1 || fail "RESTARTED_APP_BOUND_$(mounts_at_target "$second")_TIMES"

# The enclava-init worker is replaced while the app runs. The directory
# behind the app's storage path has been renamed meanwhile, and another one
# stands under its name. The running app keeps what it has: a new worker
# makes no bind in its namespace.
mv "$volume/app-data" "$volume/app-data.before"
mkdir "$volume/app-data"
echo replaced > "$volume/app-data/marker"
second_dir=$(stat -c '%d %i' "$volume/app-data")
kill -HUP "$sidecar"
waited=0
while [ "$(worker_starts)" -lt 2 ]; do
    waited=$((waited + 1))
    [ "$waited" -le 300 ] || fail "REPLACED_WORKER_NEVER_BECAME_READY"
    sleep 0.1
done
kill -0 "$sidecar" || fail "THE_CONTAINER_ENDED_WITH_ITS_WORKER"
test "$(cat "$run/init-ready")" = ready || fail "NOT_READY_AFTER_THE_WORKER_WAS_REPLACED"
test "$(nsenter -t "$second" -m cat "$target/marker")" = persisted || fail "WORKER_RESTART_CHANGED_WHAT_THE_APP_SEES"
test "$(mounts_at_target "$second")" = 1 || fail "WORKER_RESTART_BOUND_AGAIN"

# The worker is replaced once more, and while the new one boots it cannot
# read the app's start record: the record is out of its place for a moment.
# The app is the start it was and runs on. When the record reads again, the
# watcher finds a start that is bound, and the app's mounts are as they
# were.
mounts_before=$(grep " $target " "/proc/$second/mountinfo")
mv "$run/containers/web" "$run/containers/web.aside"
kill -HUP "$sidecar"
waited=0
while [ "$(worker_starts)" -lt 3 ]; do
    waited=$((waited + 1))
    [ "$waited" -le 300 ] || fail "WORKER_REPLACED_WITHOUT_THE_START_RECORD_NEVER_BECAME_READY"
    sleep 0.1
done
test "$(cat "$run/init-ready")" = ready || fail "NOT_READY_WITHOUT_THE_START_RECORD"
mv "$run/containers/web.aside" "$run/containers/web"
# Several looks of the watcher at the record that is back.
sleep 3
test "$(nsenter -t "$second" -m cat "$target/marker")" = persisted || fail "A_START_RECORD_UNREADABLE_FOR_A_MOMENT_CHANGED_WHAT_THE_APP_SEES"
test "$(grep " $target " "/proc/$second/mountinfo")" = "$mounts_before" || fail "THE_RUNNING_APPS_MOUNTS_CHANGED: $(grep " $target " "/proc/$second/mountinfo")"
test "$(cat "$run/init-ready")" = ready || fail "NOT_READY_AFTER_THE_START_RECORD_CAME_BACK"

# The app restarts under the new worker. Its watcher binds the new start,
# to the directory that stands under the name now.
kill -9 "$second"
start_app "$work/start-3"
third=$app
wait_for "$work/start-3" || fail "APP_NOT_RELEASED_UNDER_THE_NEW_WORKER"
test "$(cat "$work/start-3")" = "$second_dir replaced" || fail "APP_WITHOUT_ITS_STORAGE_UNDER_THE_NEW_WORKER: $(cat "$work/start-3")"

kill -9 "$third"
kill -TERM "$sidecar"
wait "$sidecar" || true
echo SCENARIO_OK
"#;

/// The primitives the scenario stands on, none of them the code under
/// test: a user namespace that may mount, a nested mount namespace, and
/// entering one.
const PROBE: &str = r#"
set -eu
probe=$(mktemp -d)
mount -t tmpfs tmpfs "$probe"
unshare -m --propagation private true
nsenter -t $$ -m true
"#;

/// Why the scenario cannot run here, when it cannot.
fn user_namespace_unavailable() -> Option<String> {
    match Command::new("unshare")
        .args(["-Urm", "--propagation", "private", "sh", "-c", PROBE])
        .output()
    {
        Ok(output) if output.status.success() => None,
        Ok(output) => Some(format!(
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => Some(error.to_string()),
    }
}

/// The launcher that ships in the same image: `enclava-wait-exec`, built
/// into the same directory as this crate's own binary.
///
/// Cargo builds another package's binary only when that package is part of
/// the run (`cargo test --workspace` does). A missing or outdated one is a
/// failure, never a pass: the scenario would not be testing the launcher
/// this tree has.
fn launcher() -> PathBuf {
    let launcher =
        Path::new(env!("CARGO_BIN_EXE_enclava-init")).with_file_name("enclava-wait-exec");
    let build = "cargo build -p enclava-wait-exec --bin enclava-wait-exec";
    let built = std::fs::metadata(&launcher)
        .and_then(|meta| meta.modified())
        .unwrap_or_else(|_| panic!("{} is not built; run `{build}`", launcher.display()));
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../enclava-wait-exec/src/main.rs");
    let changed = std::fs::metadata(&source)
        .and_then(|meta| meta.modified())
        .unwrap_or_else(|err| panic!("{}: {err}", source.display()));
    assert!(
        built >= changed,
        "{} is older than its source; run `{build}`",
        launcher.display()
    );
    launcher
}

#[test]
fn a_restarted_app_is_released_only_with_its_storage_bound_again() {
    if let Some(reason) = user_namespace_unavailable() {
        // A scenario that returns here reads as a pass. CI sets the variable
        // (and allows user namespaces on its runner), so there it fails
        // instead; a developer machine without them still gets the note.
        assert!(
            std::env::var_os("ENCLAVA_REQUIRE_NAMESPACE_TESTS").is_none(),
            "the restart scenario cannot run here ({reason}) and \
             ENCLAVA_REQUIRE_NAMESPACE_TESTS is set"
        );
        eprintln!(
            "NOTE: no unprivileged user namespace here ({reason}); the restart scenario was not run"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new("unshare")
        .args([
            "-Urm",
            "--propagation",
            "private",
            "sh",
            "-c",
            SCENARIO,
            "scenario",
        ])
        .arg(dir.path())
        .arg(env!("CARGO_BIN_EXE_enclava-init"))
        .arg(launcher())
        .output()
        .expect("run the scenario");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("SCENARIO_OK"),
        "scenario failed: stdout={stdout} stderr={stderr}"
    );
}
