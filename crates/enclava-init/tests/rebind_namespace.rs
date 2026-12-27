//! cap#576 at the level of mount namespaces, with the real binder.
//!
//! A workload container is a process in its own mount namespace. The
//! binder makes one ordered pass over its storage paths: it attaches a
//! directory of the decrypted volume at each one that is not in place
//! there yet, and reports what the namespace shows afterwards. The
//! scenario gives it the list only, as enclava-init does; where a pass
//! stands in a namespace is the binder's own to find out. A restarted container is a new namespace in
//! which nothing is attached, until a pass runs for that namespace too.
//! This is what the stay-alive watcher repeats for every new workload
//! start; `restart_rebind.rs` runs the watcher itself, with the launcher.
//!
//! Needs mount rights, which an unprivileged user namespace provides.
//! Where the kernel or the host policy refuses one, the test reports that
//! and passes without checking anything, unless
//! `ENCLAVA_REQUIRE_NAMESPACE_TESTS` is set (as in CI): then it fails.

use std::process::Command;

const SCENARIO: &str = r#"
set -eu
work=$1
init=$2
volume="$work/volume"
target="$work/target"
mkdir -p "$volume" "$target"
# The decrypted volume: a filesystem of its own, as in the guest.
mount -t tmpfs tmpfs "$volume"
mkdir "$volume/app-data" "$volume/cache-data"
echo persisted > "$volume/app-data/marker"
echo cached > "$volume/cache-data/marker"
# What the binder reports for a directory, and the launcher compares.
app=$(stat -c '%d %i' "$volume/app-data")
cache=$(stat -c '%d %i' "$volume/cache-data")

# One bind pass for the workload $1, as enclava-init runs it: the pairs of a
# directory below the volume and the workload's path, in the configured
# order. Which of them are still to make is the pass's own business.
pass() {
    pass_pid=$1
    shift
    "$init" --bind-storage-into-ns "$pass_pid" "$volume" "$@"
}
mounts_at() { grep -c " $2 " "/proc/$1/mountinfo" || true; }
# A workload container: a process in a mount namespace of its own.
container() {
    unshare -m --propagation private sleep 60 > /dev/null 2>&1 &
    container_pid=$!
    sleep 0.5
}

container; first=$container_pid
test "$(pass "$first" app-data "$target")" = "shown $app" || { echo "FIRST_START_NOT_REPORTED_BOUND"; exit 1; }
test "$(nsenter -t "$first" -m cat "$target/marker")" = persisted || { echo "FIRST_START_NOT_BOUND"; exit 1; }
# A second pass over the same start is a no-op, not a second mount.
test "$(pass "$first" app-data "$target")" = "shown $app" || { echo "SECOND_PASS_CHANGED_THE_REPORT"; exit 1; }
test "$(mounts_at "$first" "$target")" = 1 || { echo "BOUND_TWICE"; exit 1; }

# The container restarts: a new namespace, and the path is its own again.
kill "$first"
container; second=$container_pid
if nsenter -t "$second" -m test -e "$target/marker"; then echo "RESTART_KEPT_THE_BIND"; exit 1; fi
test "$(mounts_at "$second" "$target")" = 0 || { echo "FRESH_NAMESPACE_HOLDS_A_BIND"; exit 1; }
test "$(pass "$second" app-data "$target")" = "shown $app" || { echo "RESTART_NOT_REPORTED_BOUND"; exit 1; }
test "$(nsenter -t "$second" -m cat "$target/marker")" = persisted || { echo "RESTART_NOT_REBOUND"; exit 1; }
# What the launcher compares: same device and inode as the source.
test "$(nsenter -t "$second" -m stat -c '%d %i' "$target")" = "$app" || { echo "NOT_THE_PLANNED_OBJECT"; exit 1; }
kill "$second"

# A storage path inside another one, parent first: both are visible, and a
# later pass over the bound namespace changes nothing.
nested="shown $app
shown $cache"
container; third=$container_pid
test "$(pass "$third" app-data "$target" cache-data "$target/cache")" = "$nested" || { echo "NESTED_NOT_REPORTED_BOUND"; exit 1; }
test "$(nsenter -t "$third" -m cat "$target/cache/marker")" = cached || { echo "NESTED_CHILD_NOT_BOUND"; exit 1; }
test "$(nsenter -t "$third" -m cat "$target/marker")" = persisted || { echo "NESTED_PARENT_LOST"; exit 1; }
test "$(pass "$third" app-data "$target" cache-data "$target/cache")" = "$nested" || { echo "REBIND_HID_THE_NESTED_PATH"; exit 1; }
test "$(mounts_at "$third" "$target/cache")" = 1 || { echo "NESTED_BOUND_TWICE"; exit 1; }
test "$(mounts_at "$third" "$target")" = 1 || { echo "PARENT_BOUND_TWICE"; exit 1; }
kill "$third"

# The image has a symlink loop at the child path, and the stored parent an
# ordinary directory there: the parent bind hides the loop, so both are
# bound. The loop alone, with no parent bind to hide it, stays a failure.
looped="$work/looped"
mkdir "$looped"
ln -s cache "$looped/cache"
container; loop=$container_pid
test "$(pass "$loop" app-data "$looped" cache-data "$looped/cache")" = "$nested" || { echo "LOOP_UNDER_A_PARENT_BIND_NOT_BOUND"; exit 1; }
test "$(nsenter -t "$loop" -m cat "$looped/cache/marker")" = cached || { echo "LOOP_UNDER_A_PARENT_BIND_NOT_HIDDEN"; exit 1; }
kill "$loop"
container; loop=$container_pid
if pass "$loop" cache-data "$looped/cache" > /dev/null 2>&1; then echo "SYMLINK_LOOP_BOUND"; exit 1; fi
kill "$loop"

# A pass that stopped after its first bind: the next pass is given the whole
# list, finds the first bind in place and makes the second.
container; half=$container_pid
pass "$half" app-data "$target" > /dev/null
test "$(pass "$half" app-data "$target" cache-data "$target/cache")" = "$nested" || { echo "HALF_DONE_PASS_NOT_COMPLETED"; exit 1; }
test "$(mounts_at "$half" "$target")" = 1 || { echo "CONTINUED_PASS_BOUND_TWICE"; exit 1; }
test "$(mounts_at "$half" "$target/cache")" = 1 || { echo "CONTINUED_PASS_DID_NOT_BIND_THE_REST"; exit 1; }
kill "$half"

# A child listed before its parent: the parent bind covers it, and the
# pass says so. This is what the launcher is not told to wait for.
t3="$work/t3"
mkdir -p "$t3"
hidden_child="covered $cache
shown $app"
container; covered=$container_pid
test "$(pass "$covered" cache-data "$t3/cache" app-data "$t3")" = "$hidden_child" || { echo "COVERED_CHILD_NOT_REPORTED"; exit 1; }
test "$(mounts_at "$covered" "$t3/cache")" = 1 || { echo "COVERED_BIND_NOT_MADE"; exit 1; }
test "$(mounts_at "$covered" "$t3")" = 1 || { echo "COVERING_BIND_NOT_MADE"; exit 1; }
# Another pass over that namespace leaves the covered bind where it is: made
# again, it would lie on top of the bind that is meant to hide it.
test "$(pass "$covered" cache-data "$t3/cache" app-data "$t3")" = "$hidden_child" || { echo "COVERED_CHILD_SHOWN_AFTER_ANOTHER_PASS"; exit 1; }
test "$(mounts_at "$covered" "$t3/cache")" = 1 || { echo "COVERED_BIND_MADE_AGAIN"; exit 1; }
test "$(mounts_at "$covered" "$t3")" = 1 || { echo "COVERING_BIND_MADE_AGAIN"; exit 1; }
kill "$covered"

# The same list where a symlink sends the child outside its parent, in the
# image and in the stored parent directory alike: the child stays visible
# after the parent bind, so it must have been bound.
t4="$work/t4"
mkdir -p "$t4" "$work/outside"
ln -s "$work/outside" "$t4/current"
ln -s "$work/outside" "$volume/app-data/current"
container; linked=$container_pid
test "$(pass "$linked" cache-data "$t4/current/db" app-data "$t4")" = "shown $cache
shown $app" || { echo "SYMLINKED_CHILD_LOST"; exit 1; }
test "$(nsenter -t "$linked" -m cat "$t4/current/db/marker")" = cached || { echo "SYMLINKED_CHILD_NOT_PERSISTENT"; exit 1; }
kill "$linked"

# A bind counts as in place only at its own path. Here the first path's
# directory is mounted somewhere else in the namespace, and the second
# path, which has nothing to do with the first, is bound. The pass binds the
# first path: neither the mount elsewhere nor the bind that follows it in
# the list stands for it.
t7="$work/t7"
mkdir -p "$t7/uploads" "$t7/database" "$work/elsewhere"
container; stray=$container_pid
nsenter -t "$stray" -m mount --bind "$volume/app-data" "$work/elsewhere"
pass "$stray" cache-data "$t7/database" > /dev/null
test "$(pass "$stray" app-data "$t7/uploads" cache-data "$t7/database")" = "shown $app
shown $cache" || { echo "A_PATH_WAS_LEFT_UNBOUND_FOR_A_MOUNT_OF_ITS_DIRECTORY_ELSEWHERE"; exit 1; }
test "$(nsenter -t "$stray" -m cat "$t7/uploads/marker")" = persisted || { echo "FIRST_PATH_WITHOUT_ITS_STORAGE"; exit 1; }
test "$(mounts_at "$stray" "$t7/uploads")" = 1 || { echo "FIRST_PATH_NOT_BOUND_ONCE"; exit 1; }
test "$(mounts_at "$stray" "$t7/database")" = 1 || { echo "SECOND_PATH_BOUND_TWICE"; exit 1; }
kill "$stray"

container; fresh=$container_pid
if grep -q -e " /cache-data " -e " /app-data " "/proc/$fresh/mountinfo"; then echo "FRESH_NAMESPACE_HOLDS_BINDS"; exit 1; fi
# A storage path that is a symlink to its own source directory shows it
# without any bind: shown, but not in the mount table.
ln -s "$volume/cache-data" "$work/t5"
test "$(pass "$fresh" cache-data "$work/t5")" = "shown $cache" || { echo "SYMLINK_TO_SOURCE_NOT_SHOWN"; exit 1; }
if grep -q " /cache-data " "/proc/$fresh/mountinfo"; then echo "SYMLINK_COUNTED_AS_A_BIND"; exit 1; fi

# A directory below the volume that is a symlink is not followed: the pass
# fails on its source and binds nothing, whatever the link leads to
# (cap#582).
ln -s cache-data "$volume/linked"
ln -s "$work/outside" "$volume/abroad"
mkdir "$work/t6"
for name in linked abroad linked/sub; do
    code=0
    report=$(pass "$fresh" "$name" "$work/t6" 2> /dev/null) || code=$?
    test "$code" = 3 || { echo "SYMLINKED_SOURCE_NOT_REFUSED name=$name code=$code report=$report"; exit 1; }
done
test "$(mounts_at "$fresh" "$work/t6")" = 0 || { echo "SYMLINKED_SOURCE_WAS_BOUND"; exit 1; }
# A refused source fails the pass before any bind of it is made.
code=0
pass "$fresh" app-data "$work/t6" linked "$work/t6/sub" > /dev/null 2>&1 || code=$?
test "$code" = 3 || { echo "PASS_WITH_A_SYMLINKED_SOURCE_NOT_REFUSED code=$code"; exit 1; }
test "$(mounts_at "$fresh" "$work/t6")" = 0 || { echo "BOUND_BEFORE_THE_SOURCES_WERE_CHECKED"; exit 1; }

# A storage path that cannot be looked at fails the pass as a bind
# failure. It is not reported as covered.
ln -s loop "$work/loop"
code=0
report=$(pass "$fresh" cache-data "$work/loop/data" 2> /dev/null) || code=$?
test "$code" = 5 || { echo "UNREADABLE_PATH_NOT_A_BIND_FAILURE code=$code report=$report"; exit 1; }
kill "$fresh"
echo SCENARIO_OK
"#;

/// The primitives the scenario stands on, none of them the code under
/// test: a user namespace that may mount, a nested mount namespace, and
/// entering one. Any of them missing means the scenario cannot run here.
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

#[test]
fn a_restarted_container_is_unbound_until_the_binder_runs_for_it() {
    if let Some(reason) = user_namespace_unavailable() {
        // A scenario that returns here reads as a pass. CI sets the variable
        // (and allows user namespaces on its runner), so there it fails
        // instead; a developer machine without them still gets the note.
        assert!(
            std::env::var_os("ENCLAVA_REQUIRE_NAMESPACE_TESTS").is_none(),
            "the rebind scenario cannot run here ({reason}) and \
             ENCLAVA_REQUIRE_NAMESPACE_TESTS is set"
        );
        eprintln!(
            "NOTE: no unprivileged user namespace here ({reason}); the rebind scenario was not run"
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
        .output()
        .expect("run the scenario");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("SCENARIO_OK"),
        "scenario failed: stdout={stdout} stderr={stderr}"
    );
}
