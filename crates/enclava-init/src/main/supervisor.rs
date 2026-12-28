//! Keep the enclava-init container alive across failures of its own work
//! (cap#566).
//!
//! The encrypted volumes are attached to the VM as devices of the
//! enclava-init container. Kata detaches a container's block devices when
//! the container's process exits, so one crash or out-of-memory kill of
//! enclava-init used to pull the disks from under the open LUKS mappers:
//! the running app lost its storage, and the restarted container waited for
//! an owner seed the attestation proxy no longer holds.
//!
//! The container's process is therefore a small supervisor that does none
//! of the risky work. The bootstrap and the stay-alive loop run in a child
//! worker (this same binary). When the first worker receives the owner seed
//! it hands it to the supervisor, and acknowledges the unlock only once the
//! supervisor holds it; if a worker dies after that, the
//! supervisor starts another one in the same container — same mount
//! namespace, same mapper nodes, disks never detached — and gives the seed
//! back once that worker asks for it, which it does only after its own
//! verification has passed. The new worker then runs the ordinary path,
//! including the header check on the live mappers.
//!
//! A worker does part of its storage work through helper processes
//! (`cryptsetup`, `mkfs.ext4`, the namespace binder), and those can outlive
//! it. Each worker therefore runs in a process group of its own, and the
//! supervisor starts the next worker only when nothing of the last one's
//! group is left: two generations of storage work never overlap.
//!
//! Before a seed has been accepted nothing has changed: a failed worker
//! makes the supervisor exit with the worker's status, so the kubelet
//! restarts the container exactly as before.
//!
//! The supervisor also keeps the storage plan a worker last published. A
//! worker that replaces it starts from that plan: the workload starts it
//! names are bound, and are left as they are.
//!
//! The seed lives in this container's memory for the life of the pod, as
//! it already did in the single-process sidecar. It crosses a socket pair
//! the worker inherits; it is never written to a file, an argument or the
//! environment.
//!
//! A stop of the container itself still detaches the disks. Nothing in
//! the guest can prevent that, and nothing here handles it: the next
//! container starts as a first boot and waits for a seed.

use super::*;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// First argument of the worker process. Not part of the rendered pod: the
/// supervisor is the only caller.
pub(super) const WORKER_FLAG: &str = "--worker";

/// Dev-build switch that replaces the worker's work with a scripted stand-in
/// so the supervisor can be driven end to end by an integration test.
/// Compiled out of prod-strict builds.
#[cfg(not(feature = "prod-strict"))]
pub(super) const TEST_WORKER_ENV: &str = "ENCLAVA_INIT_TEST_WORKER";

const LINK_QUERY: u8 = b'Q';
const LINK_SEED: u8 = b'S';
const LINK_NONE: u8 = b'N';
const LINK_ENTRUST: u8 = b'E';
const LINK_REACHED_READY: u8 = b'R';
const LINK_KEEP_PLAN: u8 = b'P';
const LINK_KEPT_PLAN: u8 = b'G';
const LINK_ACK: u8 = b'K';

const SEED_LEN: usize = 32;
/// The supervisor answers at once; a stuck link must not park a worker
/// (or leave it holding the unlock socket closed) forever.
const LINK_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_POLL: Duration = Duration::from_millis(100);
const RESTART_BACKOFF_START: Duration = Duration::from_secs(1);
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A worker that ran this long was healthy: its next failure starts the
/// back-off over.
const RESTART_BACKOFF_RESET_AFTER: Duration = Duration::from_secs(300);
/// Exempt from the out-of-memory killer (`OOM_SCORE_ADJ_MIN`).
const OOM_SCORE_ADJ_EXEMPT: &str = "-1000";

/// Pid of the running worker, for the signal handler. Zero when none.
static WORKER_PID: AtomicI32 = AtomicI32::new(0);
/// SIGTERM/SIGINT arrived: the pod is going away.
static SUPERVISOR_TEARDOWN: AtomicBool = AtomicBool::new(false);
/// SIGHUP arrived: replace the worker.
static WORKER_RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);

/// The worker's end of the link to its supervisor.
pub(super) struct WorkerLink {
    stream: UnixStream,
    /// The supervisor held the owner seed when it started this worker: a
    /// replacement, which is replaced in turn if it fails.
    seed_held_at_start: bool,
}

impl WorkerLink {
    /// Adopt the link from the worker's arguments
    /// (`<fd> <oom_score_adj> <seed held: 0|1>`)
    /// and undo the supervisor's out-of-memory exemption, which a child
    /// inherits: the worker and its helpers must stay killable, or a memory
    /// limit would have nothing to kill.
    ///
    /// A worker works under its supervisor or not at all. Without the link
    /// it could neither leave the owner seed with the supervisor nor ask
    /// for it, and a worker that went on alone would acknowledge an unlock
    /// that nothing in this container outlives it for. A link that cannot
    /// be adopted is therefore an error, and never the same as the missing
    /// link of a one-shot run, which has no supervisor at all.
    pub(super) fn from_worker_args(args: &[String]) -> std::io::Result<Self> {
        if let Some(adj) = args.get(1)
            && adj.parse::<i32>().is_ok()
            && let Err(err) = std::fs::write("/proc/self/oom_score_adj", adj)
        {
            eprintln!("enclava-init worker: restoring oom_score_adj failed: {err}");
        }
        let fd = args
            .first()
            .and_then(|fd| fd.parse::<RawFd>().ok())
            .filter(|fd| *fd > 2)
            .ok_or_else(|| std::io::Error::other("the worker was not given a supervisor link"))?;
        // The supervisor's end is a socket pair; anything else under that
        // number is not the link, and is left as it is.
        let inherited = nix::sys::stat::fstat(fd)?;
        if inherited.st_mode & nix::libc::S_IFMT != nix::libc::S_IFSOCK {
            return Err(std::io::Error::other("the supervisor link is not a socket"));
        }
        // Our own children (cryptsetup, the namespace binder) must not
        // inherit the channel the seed travels on.
        nix::fcntl::fcntl(
            fd,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
        )?;
        // SAFETY: the supervisor passes exactly one inherited descriptor
        // number, and nothing else in this process owns it.
        let mut link = Self::new(unsafe { UnixStream::from_raw_fd(fd) });
        link.seed_held_at_start = worker_replaces_one(args);
        Ok(link)
    }

    fn new(stream: UnixStream) -> Self {
        let _ = stream.set_read_timeout(Some(LINK_TIMEOUT));
        let _ = stream.set_write_timeout(Some(LINK_TIMEOUT));
        Self {
            stream,
            seed_held_at_start: false,
        }
    }

    /// Whether the supervisor already held the owner seed when it started
    /// this worker.
    pub(super) fn seed_held_at_start(&self) -> bool {
        self.seed_held_at_start
    }

    /// The seed the supervisor holds from an earlier worker, if any, and
    /// whether one of those workers reached ready.
    pub(super) fn held_seed(&mut self) -> std::io::Result<Option<HeldSeed>> {
        self.stream.write_all(&[LINK_QUERY])?;
        let mut kind = [0u8; 1];
        self.stream.read_exact(&mut kind)?;
        match kind[0] {
            LINK_NONE => Ok(None),
            LINK_SEED => {
                let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                self.stream.read_exact(seed.as_mut())?;
                let mut reached_ready = [0u8; 1];
                self.stream.read_exact(&mut reached_ready)?;
                Ok(Some(HeldSeed {
                    seed: OwnerSeed(*seed),
                    reached_ready: reached_ready[0] != 0,
                }))
            }
            _ => Err(std::io::Error::other("unexpected supervisor reply")),
        }
    }

    /// Tell the supervisor this worker is about to set ready, and wait
    /// until it has taken note. From then on a later worker must assume
    /// the workloads are running.
    pub(super) fn reached_ready(&mut self) -> std::io::Result<()> {
        self.stream.write_all(&[LINK_REACHED_READY])?;
        self.acknowledged()
    }

    fn acknowledged(&mut self) -> std::io::Result<()> {
        let mut ack = [0u8; 1];
        self.stream.read_exact(&mut ack)?;
        if ack[0] == LINK_ACK {
            Ok(())
        } else {
            Err(std::io::Error::other("unexpected supervisor reply"))
        }
    }

    /// Leave the storage plan this worker is about to publish with the
    /// supervisor, and wait until it has it.
    pub(super) fn keep_plan(&mut self, plan: &[u8]) -> std::io::Result<()> {
        let len = u32::try_from(plan.len())
            .ok()
            .filter(|len| *len as usize <= namespace_bind::STORAGE_PLAN_MAX_BYTES)
            .ok_or_else(|| std::io::Error::other("the storage plan is too large to keep"))?;
        self.stream.write_all(&[LINK_KEEP_PLAN])?;
        self.stream.write_all(&len.to_le_bytes())?;
        self.stream.write_all(plan)?;
        self.acknowledged()
    }

    /// The storage plan an earlier worker of this container left with the
    /// supervisor, if any.
    pub(super) fn kept_plan(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.stream.write_all(&[LINK_KEPT_PLAN])?;
        let mut kind = [0u8; 1];
        self.stream.read_exact(&mut kind)?;
        match kind[0] {
            LINK_NONE => Ok(None),
            LINK_KEEP_PLAN => read_plan(&mut self.stream).map(Some),
            _ => Err(std::io::Error::other("unexpected supervisor reply")),
        }
    }

    /// Hand the seed to the supervisor and wait until it holds it.
    pub(super) fn entrust(&mut self, seed: &OwnerSeed) -> std::io::Result<()> {
        let mut message = Zeroizing::new([0u8; 1 + SEED_LEN]);
        message[0] = LINK_ENTRUST;
        message[1..].copy_from_slice(seed.as_bytes());
        self.stream.write_all(message.as_ref())?;
        self.acknowledged()
    }
}

/// Whether the supervisor held the owner seed when it started the worker
/// with these arguments: the worker replaces one, and is replaced in turn
/// if it fails.
pub(super) fn worker_replaces_one(args: &[String]) -> bool {
    args.get(2).map(String::as_str) == Some("1")
}

/// A storage plan on the link: its length, then that many bytes. Never more
/// than a plan can be.
fn read_plan(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > namespace_bind::STORAGE_PLAN_MAX_BYTES {
        return Err(std::io::Error::other("storage plan beyond its size limit"));
    }
    let mut plan = vec![0u8; len];
    stream.read_exact(&mut plan)?;
    Ok(plan)
}

/// What a restarted worker gets back from its supervisor.
pub(super) struct HeldSeed {
    pub(super) seed: OwnerSeed,
    /// An earlier worker of this container got as far as setting ready, so
    /// the workloads may be running.
    pub(super) reached_ready: bool,
}

/// What the supervisor keeps for its workers, in memory only.
#[derive(Default)]
struct Held {
    seed: Option<OwnerSeed>,
    reached_ready: bool,
    /// The storage plan the last worker published, as it rendered it. The
    /// supervisor only keeps it; a worker reads it.
    storage_plan: Option<Vec<u8>>,
}

type Custody = Arc<Mutex<Held>>;

fn held(custody: &Custody) -> std::sync::MutexGuard<'_, Held> {
    custody
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn custody_holds_seed(custody: &Custody) -> bool {
    held(custody).seed.is_some()
}

/// Serve one worker's link until the worker closes it.
fn serve_link(mut stream: UnixStream, custody: Custody) {
    let mut kind = [0u8; 1];
    while stream.read_exact(&mut kind).is_ok() {
        let served = match kind[0] {
            LINK_QUERY => {
                let (seed, reached_ready) = {
                    let held = held(&custody);
                    (held.seed.clone(), held.reached_ready)
                };
                match seed {
                    Some(seed) => {
                        let mut reply = Zeroizing::new([0u8; 2 + SEED_LEN]);
                        reply[0] = LINK_SEED;
                        reply[1..=SEED_LEN].copy_from_slice(seed.as_bytes());
                        reply[1 + SEED_LEN] = u8::from(reached_ready);
                        stream.write_all(reply.as_ref())
                    }
                    None => stream.write_all(&[LINK_NONE]),
                }
            }
            LINK_ENTRUST => {
                let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                if stream.read_exact(seed.as_mut()).is_err() {
                    return;
                }
                held(&custody).seed = Some(OwnerSeed(*seed));
                stream.write_all(&[LINK_ACK])
            }
            LINK_REACHED_READY => {
                held(&custody).reached_ready = true;
                stream.write_all(&[LINK_ACK])
            }
            LINK_KEEP_PLAN => {
                let Ok(plan) = read_plan(&mut stream) else {
                    return;
                };
                held(&custody).storage_plan = Some(plan);
                stream.write_all(&[LINK_ACK])
            }
            LINK_KEPT_PLAN => {
                let plan = held(&custody).storage_plan.clone();
                match plan {
                    Some(plan) => stream
                        .write_all(&[LINK_KEEP_PLAN])
                        .and_then(|()| stream.write_all(&(plan.len() as u32).to_le_bytes()))
                        .and_then(|()| stream.write_all(&plan)),
                    None => stream.write_all(&[LINK_NONE]),
                }
            }
            _ => return,
        };
        if served.is_err() {
            return;
        }
    }
}

/// Exit status the container reports when the supervisor gives up: the
/// worker's own code, or the shell convention for a signal death.
fn container_exit_code(status: ExitStatus) -> u8 {
    match (status.code(), status.signal()) {
        (Some(code), _) => u8::try_from(code).unwrap_or(1),
        (None, Some(signal)) => u8::try_from(128 + signal).unwrap_or(1),
        (None, None) => 1,
    }
}

/// Delay before the next worker: doubles per failure up to the cap, and
/// starts over after a worker that stayed up.
struct RestartBackoff {
    next: Duration,
}

impl RestartBackoff {
    fn new() -> Self {
        Self {
            next: RESTART_BACKOFF_START,
        }
    }

    fn delay_after(&mut self, worker_uptime: Duration) -> Duration {
        if worker_uptime >= RESTART_BACKOFF_RESET_AFTER {
            self.next = RESTART_BACKOFF_START;
        }
        let delay = self.next;
        self.next = (self.next * 2).min(RESTART_BACKOFF_MAX);
        delay
    }
}

extern "C" fn handle_supervisor_signal(signal: i32) {
    if signal == nix::libc::SIGHUP {
        WORKER_RESTART_REQUESTED.store(true, Ordering::Release);
        return;
    }
    // Same clock the worker's handler starts: the grace period runs from
    // the signal, whoever ends up doing the flush.
    TEARDOWN_EPOCH_NANOS.store(
        guest_flush::signal_safe_monotonic_nanos(),
        Ordering::Release,
    );
    SUPERVISOR_TEARDOWN.store(true, Ordering::Release);
    let worker = WORKER_PID.load(Ordering::Acquire);
    if worker > 0 {
        // The worker owns the teardown flush; pass the signal on at once.
        // SAFETY: kill(2) is async-signal-safe.
        unsafe { nix::libc::kill(worker, signal) };
    } else {
        // No worker to flush: do the immediate writeback ourselves.
        guest_flush::signal_safe_sync();
    }
}

fn install_supervisor_signals() {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
    let action = SigAction::new(
        SigHandler::Handler(handle_supervisor_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for signal in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        // SAFETY: the handler stores atomics and calls kill(2) or sync(2),
        // all async-signal-safe.
        if let Err(err) = unsafe { sigaction(signal, &action) } {
            tracing::warn!(error = %err, signal = ?signal, "installing supervisor signal handler failed");
        }
    }
}

/// Take this process out of the out-of-memory killer's reach and return
/// the previous setting for the worker to restore on itself. Under the
/// container's memory limit the kernel then kills the worker or one of its
/// helpers, never the process whose exit would detach the disks. Needs
/// CAP_SYS_RESOURCE, which the (already privileged) container has.
fn exempt_from_oom_killer() -> String {
    let previous = std::fs::read_to_string("/proc/self/oom_score_adj")
        .map(|value| value.trim().to_string())
        .ok()
        .filter(|value| value.parse::<i32>().is_ok())
        .unwrap_or_else(|| "0".to_string());
    if let Err(err) = std::fs::write("/proc/self/oom_score_adj", OOM_SCORE_ADJ_EXEMPT) {
        tracing::warn!(
            error = %err,
            "could not exempt the supervisor from the out-of-memory killer"
        );
    }
    previous
}

fn spawn_worker(custody: &Custody, worker_oom_score_adj: &str) -> std::io::Result<Child> {
    let (ours, theirs) = UnixStream::pair()?;
    // The worker inherits its end by number. Only that descriptor loses
    // close-on-exec, and this process starts nothing else.
    nix::fcntl::fcntl(
        theirs.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
    )
    .map_err(std::io::Error::from)?;
    let worker_fd = theirs.as_raw_fd().to_string();
    // Whether this worker replaces one: then its own failure is retried too.
    let seed_held = if custody_holds_seed(custody) {
        "1"
    } else {
        "0"
    };
    // The link is served before the worker exists: a failure here must not
    // leave a worker running that this supervisor does not know about. If
    // the worker then fails to start, dropping `theirs` ends the thread.
    let custody = Arc::clone(custody);
    std::thread::Builder::new()
        .name("worker-link".to_string())
        .spawn(move || serve_link(ours, custody))?;
    Command::new(std::env::current_exe()?)
        .arg(WORKER_FLAG)
        .arg(worker_fd)
        .arg(worker_oom_score_adj)
        .arg(seed_held)
        // A group of its own, which its helpers inherit: that is how the
        // supervisor finds them once the worker itself is gone.
        .process_group(0)
        .spawn()
}

/// Become the parent of every process a dead worker leaves behind, so that
/// they can be waited for and collected here like the worker itself.
fn adopt_orphaned_helpers() {
    // SAFETY: prctl(2) with integer arguments only.
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "could not adopt the helper processes of a stopped worker"
        );
    }
}

/// Wait until nothing is left of a stopped worker's process group.
///
/// The worker's helpers work on the same devices and mounts the next
/// worker will: a `cryptsetup` or `mkfs.ext4` still running, or a binder
/// still making mounts in a workload's namespace. They are left to finish.
/// A format cut short would leave a volume no later boot can use, and none
/// of them runs for long once its work is done. Only pod teardown ends the
/// wait early, and then no worker is started any more.
fn wait_for_worker_helpers(group: i32) {
    if group <= 1 {
        return;
    }
    let started = Instant::now();
    let mut waiting = false;
    loop {
        // Collect the ones that have ended.
        loop {
            let mut status = 0;
            // SAFETY: waitpid(2) on our own children in that group, with a
            // valid status pointer.
            if unsafe { nix::libc::waitpid(-group, &mut status, nix::libc::WNOHANG) } <= 0 {
                break;
            }
        }
        // SAFETY: kill(2) with signal 0 sends nothing; it says whether the
        // group still has a member.
        let empty = unsafe { nix::libc::kill(-group, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(nix::libc::ESRCH);
        if empty {
            if waiting {
                tracing::info!(
                    waited_ms = started.elapsed().as_millis() as u64,
                    "the stopped worker's helper processes have finished"
                );
            }
            return;
        }
        if SUPERVISOR_TEARDOWN.load(Ordering::Acquire) {
            return;
        }
        if !waiting {
            waiting = true;
            tracing::warn!(
                "the stopped worker left helper processes; the next worker starts when they have finished"
            );
        }
        std::thread::sleep(WORKER_POLL);
    }
}

/// Wait for the worker to exit. A restart request kills it first.
fn wait_for_worker(child: &mut Child) -> ExitStatus {
    loop {
        if WORKER_RESTART_REQUESTED.swap(false, Ordering::AcqRel) {
            tracing::warn!("restart requested: stopping the enclava-init worker");
            let _ = child.kill();
        }
        match child.try_wait() {
            Ok(Some(status)) => return status,
            Ok(None) => {}
            Err(err) => {
                tracing::error!(error = %err, "waiting for the enclava-init worker failed");
                return ExitStatus::from_raw(1 << 8);
            }
        }
        std::thread::sleep(WORKER_POLL);
    }
}

/// Sleep, but leave at once when the pod is being torn down.
fn sleep_unless_teardown(delay: Duration) {
    let until = Instant::now() + delay;
    while Instant::now() < until && !SUPERVISOR_TEARDOWN.load(Ordering::Acquire) {
        std::thread::sleep(WORKER_POLL);
    }
}

/// End the container for pod teardown. The disks are detached the moment
/// this process exits, so the workload's shutdown writes must be on disk
/// first. A worker that exited 0 on the signal has done that (it waits for
/// the workload processes and flushes again). If there was no worker, or it
/// died instead, the supervisor does the same wait-and-flush itself, on the
/// mount points the manifest pins.
fn finish_teardown(worker: Option<ExitStatus>) -> ExitCode {
    if worker.is_some_and(|status| status.code() == Some(0)) {
        guest_flush::signal_safe_sync();
        return ExitCode::SUCCESS;
    }
    complete_teardown_flush(&[PathBuf::from("/state"), PathBuf::from("/state/tls-state")])
}

/// Run workers until the pod is torn down, or until one fails before any
/// seed was accepted.
pub(super) fn supervise() -> ExitCode {
    let worker_oom_score_adj = exempt_from_oom_killer();
    install_supervisor_signals();
    adopt_orphaned_helpers();
    let custody: Custody = Arc::new(Mutex::new(Held::default()));
    let mut backoff = RestartBackoff::new();
    loop {
        let started = Instant::now();
        // A restart asked for while no worker ran is already satisfied.
        WORKER_RESTART_REQUESTED.store(false, Ordering::Release);
        // The stopped worker's process group, which is its pid.
        let mut worker_group = 0;
        let status = match spawn_worker(&custody, &worker_oom_score_adj) {
            Ok(mut child) => {
                worker_group = child.id() as i32;
                WORKER_PID.store(worker_group, Ordering::Release);
                if SUPERVISOR_TEARDOWN.load(Ordering::Acquire) {
                    // The signal raced the spawn and found no worker to tell.
                    // SAFETY: plain kill(2) on our own child.
                    unsafe { nix::libc::kill(worker_group, nix::libc::SIGTERM) };
                }
                let status = wait_for_worker(&mut child);
                WORKER_PID.store(0, Ordering::Release);
                Some(status)
            }
            Err(err) => {
                tracing::error!(error = %err, "starting the enclava-init worker failed");
                None
            }
        };
        if SUPERVISOR_TEARDOWN.load(Ordering::Acquire) {
            return finish_teardown(status);
        }
        if !custody_holds_seed(&custody) {
            // Nothing is open yet: fail the container as before, so the
            // kubelet restarts it and the rollout watcher sees the exit.
            return ExitCode::from(status.map(container_exit_code).unwrap_or(1));
        }
        // No worker is doing the sidecar's work: say so at once. The next
        // worker sets ready again only after its whole bootstrap passed.
        if let Err(err) = clear_ready_file(&ready_file_path()) {
            tracing::warn!(error = %err, "withdrawing readiness after the worker stopped failed");
        }
        let delay = backoff.delay_after(started.elapsed());
        tracing::error!(
            worker_exit_code = status.and_then(|status| status.code()),
            worker_signal = status.and_then(|status| status.signal()),
            restart_in_ms = delay.as_millis() as u64,
            "enclava-init worker stopped after unlock; keeping the container and restarting it"
        );
        wait_for_worker_helpers(worker_group);
        sleep_unless_teardown(delay);
        if SUPERVISOR_TEARDOWN.load(Ordering::Acquire) {
            return finish_teardown(None);
        }
    }
}

/// Scripted stand-in for the worker (dev builds only).
///
/// - `hold`: accepts a seed on its first start, hands it to the supervisor,
///   reports that it reached ready and then works until killed.
/// - `hold-before-ready`: the same, but never reaches ready.
/// - `hold-with-helper`: as `hold`, and its first start leaves a helper
///   process working for a few seconds, which writes `helper-done` to the
///   log when it has finished.
/// - `wait`: works without ever getting a seed.
/// - `fail-before-seed`: exits 7 without one.
/// - `storage`: see [`run_storage_test_worker`].
///
/// Each start appends its pid, what the supervisor returned and whether it
/// was started as a replacement to `ENCLAVA_INIT_TEST_WORKER_LOG`, after
/// its own messages were acknowledged.
#[cfg(not(feature = "prod-strict"))]
pub(super) fn run_test_worker(mode: &str, link: Option<WorkerLink>) -> ExitCode {
    let Some(mut link) = link else {
        return ExitCode::from(90);
    };
    if mode == "storage" {
        return run_storage_test_worker(link);
    }
    let replacement = link.seed_held_at_start();
    let held = link.held_seed().ok().flatten();
    let holds = matches!(mode, "hold" | "hold-before-ready" | "hold-with-helper");
    if holds && held.is_none() && link.entrust(&OwnerSeed([0x5a; SEED_LEN])).is_err() {
        return ExitCode::from(92);
    }
    if matches!(mode, "hold" | "hold-with-helper") && link.reached_ready().is_err() {
        return ExitCode::from(94);
    }
    let (seed, reached_ready) = match &held {
        Some(held) => (hex::encode(held.seed.as_bytes()), held.reached_ready),
        None => ("none".to_string(), false),
    };
    if let Some(log) = env_override("ENCLAVA_INIT_TEST_WORKER_LOG") {
        let line = format!(
            "pid={} seed={seed} reached_ready={reached_ready} replacement={replacement}\n",
            std::process::id()
        );
        let appended = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .and_then(|mut file| file.write_all(line.as_bytes()));
        if appended.is_err() {
            return ExitCode::from(91);
        }
    }
    if mode == "hold-with-helper" && held.is_none() {
        // What a cryptsetup or mkfs.ext4 run is to the real worker: a child
        // in the worker's process group that is still working when the
        // worker is killed.
        let Some(log) = env_override("ENCLAVA_INIT_TEST_WORKER_LOG") else {
            return ExitCode::from(96);
        };
        let helper = Command::new("/bin/sh")
            .args(["-c", "sleep 3; echo helper-done >> \"$1\"", "helper", &log])
            .spawn();
        if helper.is_err() {
            return ExitCode::from(96);
        }
    }
    match mode {
        "fail-before-seed" => ExitCode::from(7),
        "hold" | "hold-before-ready" | "hold-with-helper" | "wait" => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
        _ => ExitCode::from(93),
    }
}

/// The storage-path half of a real boot, for an integration test that has
/// no TEE and no encrypted volume (dev builds only; mode `storage`).
///
/// The configuration is the real one, and its state mount path names a
/// directory that stands in for the decrypted volume. From there on this
/// is the code the real worker runs once its volumes are mounted: the wait
/// for the workload containers, the bind passes, the storage plan, the
/// rebind watcher and ready. Everything before it (verification, the
/// unlock, LUKS) is left out; the seed is a stand-in, handed to the
/// supervisor so that it replaces this worker in place as it would the
/// real one.
#[cfg(not(feature = "prod-strict"))]
fn run_storage_test_worker(link: WorkerLink) -> ExitCode {
    let mut link = Some(link);
    let served = (|| -> Result<bool> {
        let cfg_path = env_override("ENCLAVA_INIT_CONFIG")
            .ok_or_else(|| anyhow!("the storage stand-in needs ENCLAVA_INIT_CONFIG"))?;
        let cfg = Config::load(Path::new(&cfg_path))?;
        let worker = link.as_mut().expect("the link");
        let resume = match worker.held_seed()? {
            Some(held) if held.reached_ready => Resume::AfterReady,
            Some(_) => Resume::BeforeReady,
            None => {
                worker.entrust(&OwnerSeed([0x5a; SEED_LEN]))?;
                Resume::No
            }
        };
        let (plan, _) = bind_storage_at_boot(&cfg, resume, link.as_mut())?;
        serve_storage_and_mark_ready(&cfg, &ready_file_path(), plan, &mut link)?;
        Ok(resume != Resume::No)
    })();
    let replacement = match served {
        Ok(replacement) => replacement,
        Err(err) => {
            report_failure(&err);
            eprintln!("enclava-init storage stand-in: {err:#}");
            return ExitCode::from(97);
        }
    };
    if let Some(log) = env_override("ENCLAVA_INIT_TEST_WORKER_LOG") {
        let line = format!(
            "pid={} ready replacement={replacement}\n",
            std::process::id()
        );
        let appended = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .and_then(|mut file| file.write_all(line.as_bytes()));
        if appended.is_err() {
            return ExitCode::from(91);
        }
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linked() -> (WorkerLink, Custody, std::thread::JoinHandle<()>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let custody: Custody = Arc::new(Mutex::new(Held::default()));
        let served = Arc::clone(&custody);
        let handle = std::thread::spawn(move || serve_link(ours, served));
        (WorkerLink::new(theirs), custody, handle)
    }

    /// Another worker of the same supervisor.
    fn next_worker(custody: &Custody) -> (WorkerLink, std::thread::JoinHandle<()>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let served = Arc::clone(custody);
        let handle = std::thread::spawn(move || serve_link(ours, served));
        (WorkerLink::new(theirs), handle)
    }

    #[test]
    fn a_first_worker_finds_no_seed_and_a_later_one_gets_it_back() {
        let (mut first, custody, serving) = linked();
        assert!(first.held_seed().unwrap().is_none());
        assert!(!custody_holds_seed(&custody));

        first.entrust(&OwnerSeed([0x42; SEED_LEN])).unwrap();
        // Acknowledged means held: the worker may now start work that can
        // kill it.
        assert!(custody_holds_seed(&custody));
        drop(first);
        serving.join().unwrap();

        // The next worker: the first died before it reached ready, so
        // nothing can be running yet.
        let (mut second, serving) = next_worker(&custody);
        let held = second.held_seed().unwrap().expect("the supervisor's seed");
        assert_eq!(held.seed.as_bytes(), &[0x42; SEED_LEN]);
        assert!(!held.reached_ready);
        // This one gets there. Acknowledged means recorded: it may now set
        // ready and let the workloads start.
        second.reached_ready().unwrap();
        drop(second);
        serving.join().unwrap();

        // Every later worker must assume the workloads are running.
        let (mut third, serving) = next_worker(&custody);
        let held = third.held_seed().unwrap().expect("the supervisor's seed");
        assert_eq!(held.seed.as_bytes(), &[0x42; SEED_LEN]);
        assert!(held.reached_ready);
        drop(third);
        serving.join().unwrap();
    }

    #[test]
    fn a_later_worker_gets_the_storage_plan_the_last_one_published() {
        let (mut first, custody, serving) = linked();
        assert_eq!(first.kept_plan().unwrap(), None);
        first
            .keep_plan(br#"{"version":1,"containers":[]}"#)
            .unwrap();
        // Each publication replaces the one before.
        let published = br#"{"version":1,"containers":[{"container":"web"}]}"#;
        first.keep_plan(published).unwrap();
        drop(first);
        serving.join().unwrap();

        let (mut second, serving) = next_worker(&custody);
        assert_eq!(second.kept_plan().unwrap().as_deref(), Some(&published[..]));
        // A plan no launcher would read is not sent at all.
        let too_large = vec![b' '; namespace_bind::STORAGE_PLAN_MAX_BYTES + 1];
        assert!(second.keep_plan(&too_large).is_err());
        assert_eq!(second.kept_plan().unwrap().as_deref(), Some(&published[..]));
        drop(second);
        serving.join().unwrap();
    }

    #[test]
    fn a_worker_adopts_only_the_socket_it_was_given_as_its_link() {
        use std::os::fd::IntoRawFd;
        // No out-of-memory setting to restore: the second argument is not a
        // number, so this process's own is left alone.
        let args = |fd: &str, seed_held: &str| {
            vec![fd.to_string(), "-".to_string(), seed_held.to_string()]
        };

        // No link named, or one of the standard streams.
        assert!(WorkerLink::from_worker_args(&[]).is_err());
        for fd in ["", "x", "-1", "0", "2"] {
            assert!(
                WorkerLink::from_worker_args(&args(fd, "0")).is_err(),
                "{fd:?} was taken for a supervisor link"
            );
        }
        // A number nothing is open under.
        assert!(WorkerLink::from_worker_args(&args("1000000000", "1")).is_err());
        // An open file that is not the supervisor's socket: refused, and
        // not taken over.
        let file = tempfile::tempfile().unwrap();
        assert!(WorkerLink::from_worker_args(&args(&file.as_raw_fd().to_string(), "1")).is_err());
        assert!(
            file.metadata().is_ok(),
            "a descriptor that is not the link was closed"
        );

        // The link itself, as the supervisor passes it.
        let (ours, theirs) = UnixStream::pair().unwrap();
        let fd = theirs.into_raw_fd();
        let link = WorkerLink::from_worker_args(&args(&fd.to_string(), "1")).expect("the link");
        assert!(link.seed_held_at_start());
        let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        assert!(
            nix::fcntl::FdFlag::from_bits_truncate(flags).contains(nix::fcntl::FdFlag::FD_CLOEXEC),
            "the worker's helpers would inherit the link"
        );
        drop((link, ours));
        // A first worker: the supervisor holds no seed yet.
        let (_ours, theirs) = UnixStream::pair().unwrap();
        let first = WorkerLink::from_worker_args(&args(&theirs.into_raw_fd().to_string(), "0"))
            .expect("the link");
        assert!(!first.seed_held_at_start());
    }

    #[test]
    fn a_closed_link_is_an_error_for_the_worker_not_a_seed() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(ours);
        let mut link = WorkerLink::new(theirs);
        assert!(link.held_seed().is_err());
        assert!(link.entrust(&OwnerSeed([1; SEED_LEN])).is_err());
        // A worker that cannot report must not go on to set ready.
        assert!(link.reached_ready().is_err());
        // Nor publish a plan the supervisor does not hold, or take "no
        // answer" for "no plan kept".
        assert!(link.keep_plan(b"{}").is_err());
        assert!(link.kept_plan().is_err());
    }

    #[test]
    fn an_unknown_request_ends_the_link_without_touching_the_seed() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let custody: Custody = Arc::new(Mutex::new(Held::default()));
        let served = Arc::clone(&custody);
        let serving = std::thread::spawn(move || serve_link(ours, served));
        theirs.write_all(b"?").unwrap();
        serving.join().unwrap();
        assert!(!custody_holds_seed(&custody));
        assert!(!held(&custody).reached_ready);
    }

    #[test]
    fn the_container_reports_the_workers_own_exit() {
        // Exit 1 is what the rollout watcher's restart tolerance keys on.
        assert_eq!(container_exit_code(ExitStatus::from_raw(1 << 8)), 1);
        assert_eq!(container_exit_code(ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(container_exit_code(ExitStatus::from_raw(0)), 0);
        // Killed by SIGKILL (an out-of-memory kill): 128 + 9.
        assert_eq!(container_exit_code(ExitStatus::from_raw(9)), 137);
    }

    #[test]
    fn restart_backoff_doubles_to_the_cap_and_resets_after_a_healthy_run() {
        let mut backoff = RestartBackoff::new();
        let quick = Duration::from_secs(1);
        let delays: Vec<u64> = (0..8)
            .map(|_| backoff.delay_after(quick).as_secs())
            .collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(
            backoff.delay_after(RESTART_BACKOFF_RESET_AFTER),
            RESTART_BACKOFF_START
        );
    }
}
