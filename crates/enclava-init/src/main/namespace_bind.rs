use super::*;
use std::ffi::CString;
use std::io::Read as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Component;
use std::thread;
use std::time::Instant;

const DEFAULT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS: u64 = 120;
/// How often the stay-alive watcher looks for a restarted workload container.
const REBIND_POLL: Duration = Duration::from_millis(500);
/// Consecutive failed rebind passes before the failure is reported.
const REBIND_FAILURES_TO_LATCH: u32 = 2;
/// Retry cadence while a rebind keeps failing.
const REBIND_RETRY: Duration = Duration::from_secs(5);
/// Version of the storage plan layout enclava-wait-exec understands.
const STORAGE_PLAN_VERSION: u32 = 1;
/// The most enclava-wait-exec reads of a plan: its `MAX_STORAGE_PLAN_BYTES`.
/// Keep the two equal.
pub(super) const STORAGE_PLAN_MAX_BYTES: usize = 256 * 1024;

/// A workload process as one container start: its pid and kernel start
/// time. A restarted container has a new one, and a new mount namespace.
pub(super) type Generation = (u32, u64);

/// First argument of the child that makes the storage binds in a workload's
/// mount namespace. Not part of the rendered pod: this binary is the only
/// caller.
pub(super) const BIND_STORAGE_FLAG: &str = "--bind-storage-into-ns";

/// One storage path as the launcher will find it once bound: the device
/// and inode of the directory bound there.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct PlanBind {
    pub(super) mount_path: String,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

/// What the launcher of one workload container is told.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct ContainerPlan {
    pub(super) container: String,
    /// Whether this container takes storage paths. One that takes none is
    /// named all the same, with this set to false: a launcher starts
    /// nothing the plan does not name, so a container that is missing from
    /// the plan is held, never taken for one without storage.
    pub(super) takes_storage_paths: bool,
    /// The container start the binds were made for: its launcher's pid and
    /// kernel start time. Zero until a bind pass has completed for a start;
    /// no launcher has that pid, so the container is held.
    pub(super) pid: u32,
    pub(super) start_time_ticks: u64,
    /// The storage paths that start shows, in configured order.
    pub(super) binds: Vec<PlanBind>,
}

/// The storage plan: every container this init waits for, by name. For one
/// that takes storage paths, the start they are bound for and what that
/// start shows at each of them; for one that takes none, that it takes
/// none.
///
/// A launcher starts its workload only when the plan names its container,
/// and, where that takes storage paths, names its own start with every
/// path listed there being the listed object (cap#576). A new start of the
/// same container therefore waits, whatever the plan said for the one
/// before it, until a bind pass has completed for it; and a container the
/// plan does not name at all waits for as long as that stays so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct StoragePlan {
    containers: Vec<ContainerPlan>,
}

impl StoragePlan {
    /// The plan before any bind pass, naming every one of `containers`. One
    /// that takes storage paths is held: none of its starts is bound yet.
    /// The ingress and the attestation proxy take none, and no container
    /// does when no storage path is configured; each is named as that.
    pub(super) fn unbound(cfg: &Config, containers: &[String]) -> Self {
        let storage_paths = !cfg.app_bind_mounts.is_empty();
        Self {
            containers: containers
                .iter()
                .map(|name| ContainerPlan {
                    container: name.clone(),
                    takes_storage_paths: storage_paths && takes_app_binds(name),
                    pid: 0,
                    start_time_ticks: 0,
                    binds: Vec::new(),
                })
                .collect(),
        }
    }

    /// A plan that names every one of `containers` as taking no storage
    /// paths: a dev run without encrypted volumes binds nothing.
    pub(super) fn without_storage(containers: &[String]) -> Self {
        Self {
            containers: containers
                .iter()
                .map(|name| ContainerPlan {
                    container: name.clone(),
                    takes_storage_paths: false,
                    pid: 0,
                    start_time_ticks: 0,
                    binds: Vec::new(),
                })
                .collect(),
        }
    }

    /// The containers that take storage paths.
    pub(super) fn storage_containers(&self) -> impl Iterator<Item = &str> {
        self.containers
            .iter()
            .filter(|entry| entry.takes_storage_paths)
            .map(|entry| entry.container.as_str())
    }

    /// The start `container`'s storage paths are bound for, if any.
    pub(super) fn bound_start(&self, container: &str) -> Option<Generation> {
        self.containers
            .iter()
            .find(|entry| {
                entry.container == container && entry.takes_storage_paths && entry.pid != 0
            })
            .map(|entry| (entry.pid, entry.start_time_ticks))
    }

    /// This plan with `container` bound for `start`, showing `binds`.
    pub(super) fn with_bound(
        &self,
        container: &str,
        start: Generation,
        binds: Vec<PlanBind>,
    ) -> Self {
        let bound = ContainerPlan {
            container: container.to_string(),
            takes_storage_paths: true,
            pid: start.0,
            start_time_ticks: start.1,
            binds,
        };
        let mut next = self.clone();
        match next
            .containers
            .iter_mut()
            .find(|entry| entry.container == container)
        {
            Some(entry) => *entry = bound,
            None => next.containers.push(bound),
        }
        next
    }

    /// The plan as enclava-wait-exec reads it.
    pub(super) fn render(&self) -> String {
        serde_json::json!({ "version": STORAGE_PLAN_VERSION, "containers": self.containers })
            .to_string()
    }

    /// A rendered plan read back: the one the supervisor kept for a worker
    /// that replaces the one which published it.
    pub(super) fn parse(rendered: &[u8]) -> Option<Self> {
        #[derive(serde::Deserialize)]
        struct Rendered {
            version: u32,
            containers: Vec<ContainerPlan>,
        }
        let rendered: Rendered = serde_json::from_slice(rendered).ok()?;
        (rendered.version == STORAGE_PLAN_VERSION).then_some(Self {
            containers: rendered.containers,
        })
    }

    /// The plan a worker starts from: `self` (nothing bound yet), with every
    /// start an earlier worker of this container had bound, according to
    /// the plan it left with the supervisor.
    ///
    /// Such a start had its ordered bind pass, and its workload may be
    /// running on it. It is left exactly as it is: no bind is made in its
    /// namespace again, and its source directories are not looked at again
    /// under whatever names they have by now (cap#582).
    ///
    /// Its entry is taken over whether or not the start can be seen right
    /// now. A start record that cannot be read, or does not validate at
    /// this moment, says nothing about the workload behind it; were the
    /// entry dropped for that, the same running start would look new the
    /// next time its record reads. An entry gives way only to another
    /// start of its container that has been identified
    /// ([`plan_for_boot`], [`rebind_changed`]).
    pub(super) fn carrying_over(mut self, kept: Option<&Self>) -> Self {
        let Some(kept) = kept else {
            return self;
        };
        for entry in &mut self.containers {
            if !entry.takes_storage_paths {
                continue;
            }
            if let Some(bound) = kept.containers.iter().find(|bound| {
                bound.container == entry.container && bound.takes_storage_paths && bound.pid != 0
            }) {
                *entry = bound.clone();
            }
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WorkloadNamespace {
    pub(super) name: String,
    pub(super) pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExpectedIdentity {
    pub(super) uid: u32,
    pub(super) gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SentinelRecord {
    pub(super) container: Option<String>,
    pub(super) pid: u32,
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    pub(super) start_time_ticks: Option<u64>,
}

/// One storage bind for a workload: a directory of the state volume, by
/// its name below the state root, and where the workload expects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NamespaceBindMount {
    pub(super) subdir: String,
    pub(super) target: PathBuf,
}

/// What a workload start shows at one storage path when a bind pass is
/// over, with the identity of the directory bound for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SeenBind {
    /// The path is that directory. Otherwise the pass found the path
    /// covered by a later bind.
    pub(super) shown: bool,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

pub(super) fn wait_for_container_start_sentinels(cfg: &Config) -> Result<Vec<WorkloadNamespace>> {
    wait_for_container_start_sentinels_inner(cfg)
        .map_err(|err| err.context(InitStepError(InitFailedStep::BindSentinelFailed)))
}

fn wait_for_container_start_sentinels_inner(cfg: &Config) -> Result<Vec<WorkloadNamespace>> {
    let names = std::env::var("ENCLAVA_INIT_WAIT_FOR_CONTAINERS").unwrap_or_default();
    let containers = names
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_sentinel_name)
        .collect::<Result<Vec<_>>>()?;
    if containers.is_empty() {
        return Ok(Vec::new());
    }

    let dir = started_dir_path();
    let timeout = workload_wait_timeout();
    tracing::info!(
        dir = %dir.display(),
        containers = containers.join(","),
        timeout_seconds = timeout.as_secs(),
        "waiting for workload containers before bind-mounting decrypted volumes"
    );
    let started = Instant::now();
    loop {
        let err = match collect_workload_namespaces_once(cfg, &dir, Path::new("/proc"), &containers)
        {
            Ok(namespaces) => return Ok(namespaces),
            Err(err) => err,
        };
        if started.elapsed() >= timeout {
            return Err(err).context(format!(
                "timed out after {}s waiting for workload containers",
                timeout.as_secs()
            ));
        }
        thread::sleep(Duration::from_secs(1));
    }
}

fn workload_wait_timeout() -> Duration {
    std::env::var("ENCLAVA_INIT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS))
}

fn collect_workload_namespaces_once(
    cfg: &Config,
    dir: &Path,
    proc_root: &Path,
    containers: &[String],
) -> Result<Vec<WorkloadNamespace>> {
    let mut pending = Vec::new();
    let mut namespaces = Vec::new();
    for name in containers {
        let sentinel = dir.join(name);
        let expected = expected_identity(cfg, name);
        match read_sentinel_pid(&sentinel, proc_root, name, expected).or_else(|sentinel_err| {
            find_workload_pid_by_env_checked(proc_root, name, Some(expected)).with_context(|| {
                format!(
                    "sentinel {} unavailable ({sentinel_err}) and /proc fallback failed",
                    sentinel.display()
                )
            })
        }) {
            Ok(pid) => namespaces.push(WorkloadNamespace {
                name: name.clone(),
                pid,
            }),
            Err(err) => pending.push(format!("{name}: {err}")),
        }
    }
    if !pending.is_empty() {
        return Err(anyhow!(
            "workload startup sentinels unavailable: {}",
            pending.join(", ")
        ));
    }
    Ok(namespaces)
}

pub(super) fn expected_identity(cfg: &Config, name: &str) -> ExpectedIdentity {
    if name == "tenant-ingress" {
        ExpectedIdentity {
            uid: cfg.caddy_uid,
            gid: cfg.caddy_gid,
        }
    } else if name == "attestation-proxy" {
        ExpectedIdentity { uid: 0, gid: 0 }
    } else {
        ExpectedIdentity {
            uid: cfg.app_uid,
            gid: cfg.app_gid,
        }
    }
}

/// Open a sentinel for reading without following a link and without
/// blocking, and confirm on the open descriptor that it is a regular file.
/// The workload owns the path and could swap in a FIFO between a check by
/// name and the open, which would park this process in `open(2)`.
pub(super) fn open_sentinel(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(anyhow!("sentinel must be a regular file"));
    }
    Ok(file)
}

pub(super) fn read_sentinel_pid(
    path: &Path,
    proc_root: &Path,
    expected_name: &str,
    expected: ExpectedIdentity,
) -> Result<u32> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(anyhow!("sentinel must not be a symlink"));
    }
    if !metadata.file_type().is_file() {
        return Err(anyhow!("sentinel must be a regular file"));
    }
    if metadata.uid() != expected.uid {
        return Err(anyhow!(
            "sentinel owner uid {} does not match expected uid {}",
            metadata.uid(),
            expected.uid
        ));
    }
    if metadata.gid() != expected.gid {
        return Err(anyhow!(
            "sentinel owner gid {} does not match expected gid {}",
            metadata.gid(),
            expected.gid
        ));
    }
    let mode = metadata.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(anyhow!(
            "sentinel must not be group- or world-writable (mode {:o})",
            mode & 0o777
        ));
    }
    // The checks above name the path; the read must be of that same file.
    let file = open_sentinel(path)?;
    let opened = file.metadata()?;
    if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
        return Err(anyhow!("sentinel changed while it was being read"));
    }
    let record = parse_sentinel_record(&read_start_record_text(file)?)?;
    validate_sentinel_record(proc_root, expected_name, expected, &record)?;
    Ok(record.pid)
}

/// The text of a start record. The workload owns its sentinel, and the
/// rebind watcher reads it for the life of the pod: never more is read
/// than a record can be, whatever the file holds.
pub(super) fn read_start_record_text(sentinel: impl std::io::Read) -> Result<String> {
    let mut text = String::new();
    sentinel
        .take(guest_flush::SENTINEL_READ_LIMIT as u64 + 1)
        .read_to_string(&mut text)?;
    if text.len() > guest_flush::SENTINEL_READ_LIMIT {
        return Err(anyhow!("sentinel is larger than a start record"));
    }
    Ok(text)
}

pub(super) fn parse_sentinel_record(text: &str) -> Result<SentinelRecord> {
    if let Ok(pid) = text.trim().parse::<u32>() {
        return Ok(SentinelRecord {
            container: None,
            pid,
            uid: None,
            gid: None,
            start_time_ticks: None,
        });
    }
    let mut container = None;
    let mut pid = None;
    let mut uid = None;
    let mut gid = None;
    let mut start_time_ticks = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "version" if value != "1" => return Err(anyhow!("unsupported sentinel version")),
            "container" if !value.is_empty() => container = Some(validate_sentinel_name(value)?),
            "pid" => pid = Some(value.parse::<u32>().context("invalid sentinel pid")?),
            "uid" => uid = Some(value.parse::<u32>().context("invalid sentinel uid")?),
            "gid" => gid = Some(value.parse::<u32>().context("invalid sentinel gid")?),
            "start_time_ticks" => {
                start_time_ticks = Some(
                    value
                        .parse::<u64>()
                        .context("invalid sentinel start_time_ticks")?,
                )
            }
            _ => {}
        }
    }
    Ok(SentinelRecord {
        container,
        pid: pid.ok_or_else(|| anyhow!("sentinel missing pid"))?,
        uid,
        gid,
        start_time_ticks,
    })
}

pub(super) fn validate_sentinel_record(
    proc_root: &Path,
    expected_name: &str,
    expected: ExpectedIdentity,
    record: &SentinelRecord,
) -> Result<()> {
    if let Some(container) = record.container.as_deref()
        && container != expected_name
    {
        return Err(anyhow!(
            "sentinel container {container} does not match expected {expected_name}"
        ));
    }
    if let Some(uid) = record.uid
        && uid != expected.uid
    {
        return Err(anyhow!(
            "sentinel uid {uid} does not match expected uid {}",
            expected.uid
        ));
    }
    if let Some(gid) = record.gid
        && gid != expected.gid
    {
        return Err(anyhow!(
            "sentinel gid {gid} does not match expected gid {}",
            expected.gid
        ));
    }
    validate_pid_mount_namespace(proc_root, record.pid)?;
    validate_pid_env(proc_root, record.pid, expected_name)?;
    validate_proc_pid_identity(proc_root, record.pid, expected)?;
    if let Some(start_time_ticks) = record.start_time_ticks {
        let actual = pid_start_time_ticks(proc_root, record.pid)?;
        if actual != start_time_ticks {
            return Err(anyhow!(
                "sentinel start_time_ticks {start_time_ticks} does not match live pid start_time {actual}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn find_workload_pid_by_env(proc_root: &Path, name: &str) -> Result<u32> {
    find_workload_pid_by_env_checked(proc_root, name, None)
}

fn find_workload_pid_by_env_checked(
    proc_root: &Path,
    name: &str,
    expected: Option<ExpectedIdentity>,
) -> Result<u32> {
    let expected_env = format!("ENCLAVA_CONTAINER_NAME={name}");
    for entry in std::fs::read_dir(proc_root)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let environ = match std::fs::read(entry.path().join("environ")) {
            Ok(environ) => environ,
            Err(_) => continue,
        };
        if environ
            .split(|byte| *byte == 0)
            .any(|var| var == expected_env.as_bytes())
        {
            validate_pid_mount_namespace(proc_root, pid)?;
            if let Some(expected) = expected {
                validate_proc_pid_identity(proc_root, pid, expected)?;
            }
            return Ok(pid);
        }
    }
    Err(anyhow!("no running workload helper found for {name}"))
}

fn validate_pid_env(proc_root: &Path, pid: u32, name: &str) -> Result<()> {
    let expected = format!("ENCLAVA_CONTAINER_NAME={name}");
    let environ = std::fs::read(proc_root.join(pid.to_string()).join("environ"))
        .with_context(|| format!("reading environ for pid {pid}"))?;
    if environ
        .split(|byte| *byte == 0)
        .any(|var| var == expected.as_bytes())
    {
        Ok(())
    } else {
        Err(anyhow!("sentinel pid {pid} does not belong to {name}"))
    }
}

fn validate_proc_pid_identity(
    proc_root: &Path,
    pid: u32,
    expected: ExpectedIdentity,
) -> Result<()> {
    let status = std::fs::read_to_string(proc_root.join(pid.to_string()).join("status"))
        .with_context(|| format!("reading status for pid {pid}"))?;
    let uid = first_status_id(&status, "Uid:")?;
    let gid = first_status_id(&status, "Gid:")?;
    if uid != expected.uid || gid != expected.gid {
        return Err(anyhow!(
            "sentinel pid {pid} identity {uid}:{gid} does not match expected {}:{}",
            expected.uid,
            expected.gid
        ));
    }
    Ok(())
}

fn first_status_id(status: &str, key: &str) -> Result<u32> {
    let line = status
        .lines()
        .find(|line| line.starts_with(key))
        .ok_or_else(|| anyhow!("missing {key} in process status"))?;
    line[key.len()..]
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("missing value for {key} in process status"))?
        .parse::<u32>()
        .with_context(|| format!("invalid {key} in process status"))
}

fn pid_start_time_ticks(proc_root: &Path, pid: u32) -> Result<u64> {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat"))
        .with_context(|| format!("reading stat for pid {pid}"))?;
    start_time_ticks_from_stat(&stat)
}

fn start_time_ticks_from_stat(stat: &str) -> Result<u64> {
    let (_, rest) = stat
        .rsplit_once(") ")
        .ok_or_else(|| anyhow!("process stat is missing command delimiter"))?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    fields
        .get(19)
        .ok_or_else(|| anyhow!("process stat is missing start_time"))?
        .parse::<u64>()
        .context("invalid process stat start_time")
}

fn validate_pid_mount_namespace(proc_root: &Path, pid: u32) -> Result<()> {
    if !proc_root.join(pid.to_string()).join("ns/mnt").exists() {
        return Err(anyhow!("sentinel pid {pid} has no mount namespace"));
    }
    Ok(())
}

pub(super) fn validate_sentinel_name(name: &str) -> Result<String> {
    let path = Path::new(name);
    if path.components().count() == 1
        && matches!(path.components().next(), Some(Component::Normal(_)))
        && !name.bytes().any(|b| b.is_ascii_control() || b == b'=')
    {
        Ok(name.to_string())
    } else {
        Err(anyhow!("invalid container sentinel name: {name:?}"))
    }
}

/// Bind the storage paths into every workload start that is at its
/// launcher now, and return the plan that says so. A start that `kept`
/// (the plan an earlier worker of this container left with the supervisor)
/// already names is bound, and is not touched.
pub(super) fn bind_mounts_into_workload_namespaces(
    cfg: &Config,
    workloads: &[WorkloadNamespace],
    kept: Option<&StoragePlan>,
) -> Result<StoragePlan> {
    if dev_no_luks_override() {
        tracing::warn!("ENCLAVA_INIT_DEV_NO_LUKS=true — skipping workload namespace bind mounts");
        return Ok(StoragePlan::without_storage(&waited_container_names()));
    }

    let mut live = Vec::new();
    for workload in workloads {
        if !takes_app_binds(&workload.name) || cfg.app_bind_mounts.is_empty() {
            continue;
        }
        let start_time_ticks = pid_start_time_ticks(Path::new("/proc"), workload.pid)
            .context(InitStepError(InitFailedStep::BindSentinelFailed))?;
        live.push((workload.name.clone(), (workload.pid, start_time_ticks)));
    }
    plan_for_boot(cfg, &waited_container_names(), &live, kept, |workload| {
        bind_for_workload(cfg, workload)
    })
}

/// The plan a boot ends with: every container in `waited` named, the
/// starts in `kept` taken over, and each start in `live` that is not the
/// one its container is bound for given its bind pass by `bind`.
///
/// `live` holds the starts that were identified just now, each by its
/// validated start record. Only such a start takes the place of one the
/// kept plan names. A container that is not in `live` keeps the entry it
/// has: it may be between two starts, or its record may not have been
/// readable at this moment.
pub(super) fn plan_for_boot(
    cfg: &Config,
    waited: &[String],
    live: &[(String, Generation)],
    kept: Option<&StoragePlan>,
    mut bind: impl FnMut(&WorkloadNamespace) -> Result<Vec<PlanBind>>,
) -> Result<StoragePlan> {
    let mut plan = StoragePlan::unbound(cfg, waited).carrying_over(kept);
    for (name, start) in live {
        if plan.bound_start(name) == Some(*start) {
            tracing::info!(
                container = %name,
                "storage paths were bound for this start by an earlier worker; left as they are"
            );
            continue;
        }
        let binds = bind(&WorkloadNamespace {
            name: name.clone(),
            pid: start.0,
        })?;
        plan = plan.with_bound(name, *start, binds);
    }
    // Ready follows this plan. A container that takes storage paths and has
    // no start bound, neither now nor by an earlier worker, was not
    // identified: that is no ground to report ready on.
    if let Some(unbound) = plan
        .storage_containers()
        .find(|name| plan.bound_start(name).is_none())
    {
        return Err(anyhow!(
            "no start of {unbound} could be identified to bind its storage paths for"
        ))
        .context(InitStepError(InitFailedStep::BindSentinelFailed));
    }
    Ok(plan)
}

/// Make the storage binds for one workload start, in one ordered pass, and
/// return the storage paths its namespace shows afterwards.
///
/// The pass runs in a child that enters the workload's namespace
/// ([`run_bind_pass_in_ns`]). It makes each configured bind that is not in
/// place there yet, in the configured order, and looks at the result. What
/// the workload then sees is whatever that order produces: a bind onto a
/// path hides earlier binds below it, and a symlink in the workload can
/// send a path somewhere else entirely. None of that is guessed from the
/// paths, and nothing is taken from a mount table: the child reads it off
/// the namespace, path by path, and that is what the launcher is told to
/// wait for.
fn bind_for_workload(cfg: &Config, workload: &WorkloadNamespace) -> Result<Vec<PlanBind>> {
    let mounts = bind_mount_plan_for_workload(cfg, workload)
        .context(InitStepError(InitFailedStep::BindSourceFailed))?;
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let seen = bind_pass_in_namespace(cfg, workload.pid, &mounts).with_context(|| {
        format!(
            "binding storage paths into {} pid {}",
            workload.name, workload.pid
        )
    })?;
    promised_binds(&mounts, &seen)
        .with_context(|| format!("checking the binds in {}", workload.name))
}

/// The storage paths a workload start is promised after a bind pass.
///
/// A path that shows its directory is promised. One that does not is left
/// out only when the pass found a later bind covering it: the child
/// reports that for a path, and fails where it finds no such thing. Here
/// the report is held against the list once more. Only a later bind can
/// cover a path, and one that covers it is itself shown or covered in
/// turn, so a path reported as covered with no shown path after it is a
/// report that cannot be right, and fails the pass.
pub(super) fn promised_binds(
    mounts: &[NamespaceBindMount],
    seen: &[SeenBind],
) -> Result<Vec<PlanBind>> {
    let mut promised = Vec::new();
    for (index, (mount, seen_here)) in mounts.iter().zip(seen).enumerate() {
        if seen_here.shown {
            promised.push(PlanBind {
                mount_path: mount.target.to_string_lossy().into_owned(),
                dev: seen_here.dev,
                ino: seen_here.ino,
            });
            continue;
        }
        if !seen.iter().skip(index + 1).any(|later| later.shown) {
            return Err(anyhow!(
                "{} does not show its storage after the bind pass, and no later bind is there to cover it",
                mount.target.display()
            ))
            .context(InitStepError(InitFailedStep::BindMountFailed));
        }
    }
    Ok(promised)
}

pub(super) fn bind_mount_plan_for_workload(
    cfg: &Config,
    workload: &WorkloadNamespace,
) -> Result<Vec<NamespaceBindMount>> {
    let mut mounts = Vec::new();
    if takes_app_binds(&workload.name) {
        for bind in &cfg.app_bind_mounts {
            // A name that is no plain path below the state root is refused
            // before any bind is made.
            app_bind_mount_dir(Path::new(&cfg.state.mount_path), &bind.subdir)?;
            mounts.push(NamespaceBindMount {
                subdir: bind.subdir.clone(),
                target: PathBuf::from(&bind.mount_path),
            });
        }
    }
    Ok(mounts)
}

/// The ingress and the attestation proxy take no storage paths; every
/// other waited-for container is a workload that does.
fn takes_app_binds(name: &str) -> bool {
    name != "tenant-ingress" && name != "attestation-proxy"
}

/// Refuse a boot whose storage paths have no workload container to go to.
///
/// The containers this init binds storage into, publishes a plan for and
/// watches are the ones it is told to wait for. With storage paths
/// configured and no workload container among them, there would be a plan
/// that holds nobody and no watcher, under a sidecar that reports ready.
/// The launcher of a container that is missing from the plan holds it in
/// any case; this is where the same condition is reported.
pub(super) fn require_a_workload_for_storage_paths(cfg: &Config) -> Result<()> {
    if dev_no_luks_override() {
        return Ok(());
    }
    workload_named_for_storage_paths(cfg, &waited_container_names())
}

pub(super) fn workload_named_for_storage_paths(cfg: &Config, waited: &[String]) -> Result<()> {
    if cfg.app_bind_mounts.is_empty() || waited.iter().any(|name| takes_app_binds(name)) {
        return Ok(());
    }
    Err(anyhow!(
        "storage paths are configured, but ENCLAVA_INIT_WAIT_FOR_CONTAINERS names no workload container to bind them into"
    ))
    .context(InitStepError(InitFailedStep::BindSentinelFailed))
}

/// Container names from `ENCLAVA_INIT_WAIT_FOR_CONTAINERS`, validated.
fn waited_container_names() -> Vec<String> {
    std::env::var("ENCLAVA_INIT_WAIT_FOR_CONTAINERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .filter_map(|name| validate_sentinel_name(name).ok())
        .collect()
}

/// The app and ingress processes this init can name by their own start
/// sentinels, validated exactly as before a bind. The attestation proxy is
/// never listed.
pub(super) fn sentinel_workloads(cfg: &Config) -> Vec<WorkloadNamespace> {
    sentinel_workloads_at(
        cfg,
        &started_dir_path(),
        Path::new("/proc"),
        &waited_container_names(),
    )
}

pub(super) fn sentinel_workloads_at(
    cfg: &Config,
    dir: &Path,
    proc_root: &Path,
    containers: &[String],
) -> Vec<WorkloadNamespace> {
    containers
        .iter()
        .filter(|name| name.as_str() != "attestation-proxy")
        .filter_map(|name| {
            let pid = read_sentinel_pid(
                &dir.join(name),
                proc_root,
                name,
                expected_identity(cfg, name),
            )
            .ok()?;
            Some(WorkloadNamespace {
                name: name.clone(),
                pid,
            })
        })
        .collect()
}

/// Current start of every workload container that takes storage paths,
/// from its validated sentinel. A container between two starts is absent.
pub(super) fn current_generations(
    cfg: &Config,
    dir: &Path,
    proc_root: &Path,
    containers: &[String],
) -> Vec<(String, Generation)> {
    sentinel_workloads_at(cfg, dir, proc_root, containers)
        .into_iter()
        .filter(|workload| takes_app_binds(&workload.name))
        .filter_map(|workload| {
            let ticks = pid_start_time_ticks(proc_root, workload.pid).ok()?;
            Some((workload.name, (workload.pid, ticks)))
        })
        .collect()
}

/// What the rebind watcher does outside its own state. The worker's own
/// are the real binder and the real files ([`WorkerRebind`]).
pub(super) trait RebindActions {
    /// One bind pass for a workload start; the storage paths it then shows.
    fn bind(&mut self, workload: &WorkloadNamespace) -> Result<Vec<PlanBind>>;
    /// Publish the plan the launchers wait for.
    fn publish(&mut self, plan: &StoragePlan) -> Result<()>;
    /// Say on the failure surfaces that a rebind keeps failing.
    fn report(&mut self, error: &anyhow::Error);
    fn withdraw_readiness(&mut self) -> Result<()>;
    /// Set ready again and take the reported failure back, in that order.
    fn restore_readiness(&mut self) -> Result<()>;
}

/// Bind the storage paths into every workload start the plan is not bound
/// for, and publish the plan for it. A restarted container shows a new
/// start, because its mount namespace is new and nothing in it is bound.
///
/// A start counts as bound only once the plan that names it is published:
/// its launcher waits for exactly that, so a bind without the publication
/// would leave it waiting with nothing left to retry. Returns how many
/// starts were bound; stops at the first failure, leaving that start out
/// of the plan so it is tried again.
pub(super) fn rebind_changed(
    plan: &mut StoragePlan,
    current: Vec<(String, Generation)>,
    actions: &mut impl RebindActions,
) -> Result<usize> {
    let mut rebound = 0;
    for (name, start) in current {
        if plan.bound_start(&name) == Some(start) {
            continue;
        }
        let binds = actions.bind(&WorkloadNamespace {
            name: name.clone(),
            pid: start.0,
        })?;
        let next = plan.with_bound(&name, start, binds);
        actions.publish(&next)?;
        *plan = next;
        rebound += 1;
    }
    Ok(rebound)
}

/// The rebind watcher between two looks at the workload containers.
pub(super) struct RebindWatch {
    plan: StoragePlan,
    /// Consecutive failed passes. One alone is not reported: a workload
    /// that exits between its validation and the bind fails once and is
    /// simply gone on the next pass.
    failures: u32,
    /// A failure was reported and readiness withdrawn. Both stay to be
    /// taken back until that has succeeded, however many passes it takes.
    withdrawn: bool,
}

impl RebindWatch {
    pub(super) fn new(plan: StoragePlan) -> Self {
        Self {
            plan,
            failures: 0,
            withdrawn: false,
        }
    }

    /// One look at the workload starts that are live now. Returns how long
    /// to wait before the next.
    ///
    /// A bind that fails on two passes in a row is reported and readiness
    /// is withdrawn; the bind is retried. Once every live start is bound,
    /// readiness is set again. That is tried on every later pass until the
    /// ready file is written, also when no start has changed since: the
    /// starts are bound by then, and nothing else would come back to it.
    ///
    /// Readiness comes back only on a look that identified every container
    /// that takes storage paths. A look that misses one says nothing about
    /// the start whose bind failed, and the failure stays reported.
    pub(super) fn pass(
        &mut self,
        current: Vec<(String, Generation)>,
        actions: &mut impl RebindActions,
    ) -> Duration {
        let every_container_identified = self
            .plan
            .storage_containers()
            .all(|name| current.iter().any(|(seen, _)| seen == name));
        match rebind_changed(&mut self.plan, current, actions) {
            Ok(rebound) => {
                if rebound > 0 {
                    tracing::info!(rebound, "bound storage paths into restarted workload");
                }
                self.failures = 0;
                if self.withdrawn && every_container_identified {
                    match actions.restore_readiness() {
                        Ok(()) => self.withdrawn = false,
                        Err(err) => tracing::warn!(
                            error = %format!("{err:#}"),
                            "restoring readiness after a rebind failed; it is tried again"
                        ),
                    }
                }
            }
            Err(err) => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= REBIND_FAILURES_TO_LATCH {
                    if !self.withdrawn {
                        actions.report(&err);
                        self.withdrawn = true;
                    }
                    // Again on every failed pass: an earlier attempt may
                    // not have got the file written.
                    if let Err(err) = actions.withdraw_readiness() {
                        tracing::warn!(
                            error = %format!("{err:#}"),
                            "withdrawing readiness after a failed rebind failed"
                        );
                    }
                }
            }
        }
        if self.withdrawn || self.failures >= REBIND_FAILURES_TO_LATCH {
            REBIND_RETRY
        } else {
            REBIND_POLL
        }
    }
}

/// The worker's own rebind actions: the real plan and failure files, the
/// supervisor that keeps each published plan, and `bind` for the bind pass.
pub(super) struct WorkerRebind<B> {
    pub(super) bind: B,
    pub(super) link: Option<supervisor::WorkerLink>,
}

impl<B> RebindActions for WorkerRebind<B>
where
    B: FnMut(&WorkloadNamespace) -> Result<Vec<PlanBind>>,
{
    fn bind(&mut self, workload: &WorkloadNamespace) -> Result<Vec<PlanBind>> {
        (self.bind)(workload)
    }

    fn publish(&mut self, plan: &StoragePlan) -> Result<()> {
        publish_storage_plan(self.link.as_mut(), &ready_file_path(), plan)
            .context("publishing the storage plan")
            .context(InitStepError(InitFailedStep::BindMountFailed))
    }

    fn report(&mut self, error: &anyhow::Error) {
        report_rebind_failure(error);
    }

    fn withdraw_readiness(&mut self) -> Result<()> {
        clear_ready_file(&ready_file_path())
    }

    fn restore_readiness(&mut self) -> Result<()> {
        restore_readiness_after_rebind()
    }
}

/// Ends the worker if the rebind watcher's thread ever ends, which only a
/// panic can do. Without the watcher a restarted workload would wait
/// unbound while this init still reported ready; ending the worker lets
/// the supervisor withdraw readiness and start one with a new watcher.
struct EndWorkerWithWatcher;

impl Drop for EndWorkerWithWatcher {
    fn drop(&mut self) {
        eprintln!("enclava-init: the storage rebind watcher stopped; ending the worker");
        std::process::exit(1);
    }
}

/// Keep storage paths bound across workload container restarts (cap#576).
///
/// The boot path binds once, into the mount namespaces that exist then. A
/// container the kubelet restarts later starts in a new namespace with its
/// storage paths unbound, and the launcher holds it there until this
/// watcher has bound them. Runs on its own thread: the stay-alive loop can
/// sit in a certificate request for minutes.
///
/// A failed bind is latched on the ordinary failure surfaces (not ready,
/// the typed bind step) and retried; readiness returns once every live
/// workload start is bound again.
pub(super) fn spawn_rebind_watcher(
    cfg: Config,
    plan: StoragePlan,
    link: Option<supervisor::WorkerLink>,
) -> std::io::Result<Option<thread::JoinHandle<()>>> {
    let containers: Vec<String> = waited_container_names()
        .into_iter()
        .filter(|name| takes_app_binds(name))
        .collect();
    if dev_no_luks_override() || cfg.app_bind_mounts.is_empty() || containers.is_empty() {
        return Ok(None);
    }
    let proc_root = Path::new("/proc");
    thread::Builder::new()
        .name("storage-rebind".to_string())
        .spawn(move || {
            let _ends_worker = EndWorkerWithWatcher;
            let dir = started_dir_path();
            let mut watch = RebindWatch::new(plan);
            let mut actions = WorkerRebind {
                bind: |workload: &WorkloadNamespace| bind_for_workload(&cfg, workload),
                link,
            };
            let mut wait = REBIND_POLL;
            loop {
                thread::sleep(wait);
                let current = current_generations(&cfg, &dir, proc_root, &containers);
                wait = watch.pass(current, &mut actions);
            }
        })
        .map(Some)
}

/// Run one bind pass for the workload `pid` in a child of its own, which
/// can then leave this process's mount namespace for the workload's.
fn bind_pass_in_namespace(
    cfg: &Config,
    pid: u32,
    mounts: &[NamespaceBindMount],
) -> Result<Vec<SeenBind>> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command
        .arg(BIND_STORAGE_FLAG)
        .arg(pid.to_string())
        .arg(&cfg.state.mount_path);
    for mount in mounts {
        command.arg(&mount.subdir).arg(&mount.target);
    }
    let output = command
        .output()
        .with_context(|| format!("spawning namespace binder for pid {pid}"))
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let failure = if stderr.trim().is_empty() {
            anyhow!("namespace binder exited with {}", output.status)
        } else {
            anyhow!(
                "namespace binder exited with {}: {}",
                output.status,
                stderr.trim()
            )
        };
        // The receiving half of the child exit-code table: a mapped code
        // attaches the typed step, None / 1 / any unmapped code stays the
        // untyped failure exactly as before.
        return match InitFailedStep::from_child_exit_code(output.status.code().unwrap_or(1)) {
            Some(step) => Err(failure.context(InitStepError(step))),
            None => Err(failure),
        };
    }
    parse_pass_report(&String::from_utf8_lossy(&output.stdout), mounts.len())
}

/// The child's report: one line per bind, `shown` or `covered`, then the
/// device and inode of the directory bound for it. A report that does not
/// cover every bind is a failed pass, never a shorter promise.
pub(super) fn parse_pass_report(report: &str, expected: usize) -> Result<Vec<SeenBind>> {
    let unusable = || {
        anyhow!("the namespace binder gave an unusable report")
            .context(InitStepError(InitFailedStep::BindMountFailed))
    };
    let seen = report
        .lines()
        .map(|line| {
            let mut fields = line.split(' ');
            let shown = match fields.next()? {
                "shown" => true,
                "covered" => false,
                _ => return None,
            };
            let dev = fields.next()?.parse().ok()?;
            let ino = fields.next()?.parse().ok()?;
            fields
                .next()
                .is_none()
                .then_some(SeenBind { shown, dev, ino })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(unusable)?;
    if seen.len() != expected {
        return Err(unusable());
    }
    Ok(seen)
}

/// Create the bind target inside the workload namespace (cap#428's
/// incident site: a read-only rootfs or an image without the target
/// directory fails here). Split out of the child entry so the typed step
/// is directly testable without the namespace privileges the full child
/// path needs.
fn create_bind_target(pid: u32, target: &Path) -> Result<PathBuf> {
    let target_mount_path = workload_target_path(pid, target)
        .context(InitStepError(InitFailedStep::BindTargetCreateFailed))?;
    std::fs::create_dir_all(&target_mount_path)
        .with_context(|| format!("creating target {}", target_mount_path.display()))
        .context(InitStepError(InitFailedStep::BindTargetCreateFailed))?;
    Ok(target_mount_path)
}

/// Open the workload's mount namespace. Done before anything is taken
/// from this process's own namespace, so a workload that is gone fails the
/// pass as the mount step it is.
fn open_workload_namespace(pid: u32) -> Result<std::fs::File> {
    std::fs::File::open(format!("/proc/{pid}/ns/mnt"))
        .with_context(|| format!("opening mount namespace for pid {pid}"))
        .context(InitStepError(InitFailedStep::BindMountFailed))
}

/// Move this (single-purpose child) process into the workload's mount
/// namespace and root, so paths resolve as the workload resolves them.
fn enter_workload_namespace(pid: u32, namespace: &std::fs::File) -> Result<()> {
    nix::sched::setns(namespace, nix::sched::CloneFlags::CLONE_NEWNS)
        .with_context(|| format!("setns to pid {pid} mount namespace"))
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    let workload_root = workload_proc_root_path(pid);
    std::env::set_current_dir(&workload_root)
        .with_context(|| format!("entering workload root {}", workload_root.display()))
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    nix::unistd::chroot(&workload_root)
        .with_context(|| format!("chroot to workload root {}", workload_root.display()))
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    std::env::set_current_dir("/")
        .context("entering chroot /")
        .context(InitStepError(InitFailedStep::BindMountFailed))
}

/// `openat2(2)`: resolve beneath the directory given, and follow no
/// symlink at any component.
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Open the state root itself: a real directory, not a link to one.
pub(super) fn open_state_root(state_root: &Path) -> std::io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(state_root)
        .map(OwnedFd::from)
}

/// Open the directory `subdir` beneath the open directory `root`, without
/// following a symlink at any component (cap#582).
///
/// The directory that is opened is the one that is used: the bind is made
/// from this descriptor, and the identity the launcher is told is read from
/// it. Nothing is resolved by name a second time.
///
/// This needs `openat2(2)`. Where the kernel does not provide it, the
/// directory is not opened at all: there is no fallback to a resolution
/// that follows links.
pub(super) fn open_dir_beneath(root: &OwnedFd, subdir: &str) -> std::io::Result<OwnedFd> {
    let path = CString::new(subdir)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let how = OpenHow {
        flags: (nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: openat2(2) with a valid directory descriptor, a NUL-terminated
    // path and an `open_how` of the size passed.
    let fd = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(nix::libc::ENOSYS) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "this kernel has no openat2(2); storage directories are not opened any other way",
            ));
        }
        return Err(err);
    }
    // SAFETY: openat2 returned a fresh owned file descriptor on success.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// The device and inode of an open directory.
pub(super) fn identity_of(dir: &OwnedFd) -> std::io::Result<(u64, u64)> {
    let meta = std::fs::File::from(dir.try_clone()?).metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// A bind's source, taken in this init's own mount namespace: the open
/// directory, its identity, and a detached copy of its mount for the pass
/// to attach if this bind turns out to be still to make. All are held
/// before the switch to the workload's namespace, where the directory's
/// own path means nothing.
struct BindSource {
    /// For messages only.
    name: PathBuf,
    dir: OwnedFd,
    identity: (u64, u64),
    tree: Option<OwnedFd>,
}

impl BindSource {
    fn open(state_root: &Path, root: &OwnedFd, subdir: &str) -> Result<Self> {
        let name = app_bind_mount_dir(state_root, subdir)
            .context(InitStepError(InitFailedStep::BindSourceFailed))?;
        let dir = open_dir_beneath(root, subdir)
            .with_context(|| format!("open source {}", name.display()))
            .context(InitStepError(InitFailedStep::BindSourceFailed))?;
        let identity = identity_of(&dir)
            .with_context(|| format!("stat source {}", name.display()))
            .context(InitStepError(InitFailedStep::BindSourceFailed))?;
        Ok(Self {
            name,
            dir,
            identity,
            tree: None,
        })
    }
}

/// `statx(2)`, as far as a bind pass reads it.
#[repr(C)]
struct Statx {
    mask: u32,
    blksize: u32,
    attributes: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u16,
    _spare: u16,
    ino: u64,
    size: u64,
    blocks: u64,
    attributes_mask: u64,
    _times: [u64; 8],
    rdev_major: u32,
    rdev_minor: u32,
    dev_major: u32,
    dev_minor: u32,
    mount_id: u64,
    _rest: [u64; 13],
}
const _: () = assert!(std::mem::size_of::<Statx>() == 256);
const STATX_INO: u32 = 0x100;
const STATX_MNT_ID: u32 = 0x1000;
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;

/// What a path leads to, as the calling process resolves it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Looked {
    /// Device and inode of the object.
    pub(super) identity: (u64, u64),
    /// The mount the object is on, where the kernel reports mount ids
    /// (`STATX_MNT_ID`, Linux 5.8).
    pub(super) mount: Option<u64>,
    /// The object is the root of that mount: something is mounted exactly
    /// where the path leads.
    pub(super) mount_root: bool,
}

/// Look at what `path` leads to, following symlinks. A path that leads
/// nowhere is `None`; any other failure to look is an error, never an
/// answer.
pub(super) fn look_at(path: &Path) -> std::io::Result<Option<Looked>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: an all-zero `Statx` is a valid value of plain integers.
    let mut seen: Statx = unsafe { std::mem::zeroed() };
    // SAFETY: statx(2) with a NUL-terminated path and a buffer of the size
    // the kernel fills.
    let rc = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_statx,
            nix::libc::AT_FDCWD,
            c_path.as_ptr(),
            0,
            STATX_INO | STATX_MNT_ID,
            &mut seen as *mut Statx,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return match err.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => Ok(None),
            _ => Err(err),
        };
    }
    let mount = (seen.mask & STATX_MNT_ID != 0).then_some(seen.mount_id);
    Ok(Some(Looked {
        identity: (
            nix::sys::stat::makedev(u64::from(seen.dev_major), u64::from(seen.dev_minor)),
            seen.ino,
        ),
        mount,
        mount_root: mount.is_some()
            && seen.attributes_mask & seen.attributes & STATX_ATTR_MOUNT_ROOT != 0,
    }))
}

/// The mount a bind has at its own path, where it has one: `target` is the
/// directory `identity`, and that directory is mounted exactly there.
///
/// This is how a pass knows a bind is in place. It is read off the bind's
/// own path, so a mount of the same directory anywhere else says nothing
/// about this path. A path that merely leads to its directory, through a
/// symlink say, shows it but has no mount of its own.
fn own_mount_at(target: &Path, identity: (u64, u64)) -> std::io::Result<Option<u64>> {
    Ok(look_at(target)?
        .filter(|seen| seen.identity == identity && seen.mount_root)
        .and_then(|seen| seen.mount))
}

/// How many steps [`reached_mount`] takes at most: a path's components and
/// the links on its way.
const REACH_STEPS: usize = 256;

/// The mount on which resolving `path` ends, as far as the path exists: the
/// mount of what it leads to or, where it leads nowhere, of the last
/// directory on its way that is there. A link on the way that leads
/// nowhere is followed by hand.
pub(super) fn reached_mount(path: &Path) -> std::io::Result<Option<u64>> {
    let mut path = path.to_path_buf();
    for _ in 0..REACH_STEPS {
        if let Some(seen) = look_at(&path)? {
            return Ok(seen.mount);
        }
        let Some(above) = path.parent().map(Path::to_path_buf) else {
            return Ok(None);
        };
        path = match std::fs::read_link(&path) {
            Ok(link) => above.join(link),
            Err(_) => above,
        };
    }
    Ok(None)
}

/// Whether `target` leads onto one of `later`, the mounts that binds after
/// this one in the list have at their own paths.
///
/// A path that does not show its directory is left out of what the
/// launcher is promised on this evidence only: a later bind is mounted at
/// the path or at a directory above it, or the path, as far as it exists,
/// ends up inside a later bind's mount. Either way the workload finds a
/// later storage path's directory there, which is what binding in the
/// configured order produces. That another bind follows in the list is no
/// evidence, and neither is a mount of this path's directory elsewhere.
pub(super) fn led_onto_a_later_bind(target: &Path, later: &[Option<u64>]) -> std::io::Result<bool> {
    let later: Vec<u64> = later.iter().flatten().copied().collect();
    if later.is_empty() {
        return Ok(false);
    }
    for above in target.ancestors() {
        if look_at(above)?.is_some_and(|seen| {
            seen.mount_root && seen.mount.is_some_and(|mount| later.contains(&mount))
        }) {
            return Ok(true);
        }
    }
    Ok(reached_mount(target)?.is_some_and(|mount| later.contains(&mount)))
}

/// Child entry for
/// `--bind-storage-into-ns <pid> <state-root> (<subdir> <target>)...`:
/// one ordered bind pass for the workload start `pid`.
///
/// The pass goes through the binds in the configured order, in the
/// workload's own namespace and root, and makes each one that is not in
/// place. A bind is left as it is when its path already is its directory,
/// or when a later bind that is in place covers the path: making it then
/// would put it on top of the bind that is meant to hide it. Where the
/// pass stands in a namespace is read from the namespace itself, bind by
/// bind, each at its own path; a fresh namespace gets all of them, one an
/// earlier pass left half done gets the rest, and nothing is made twice.
///
/// Then every bind is looked at once more and reported on a line of its
/// own, with the device and inode of its directory: `shown` when the path
/// is that directory, `covered` when a later bind covers it
/// ([`led_onto_a_later_bind`]). A path that is neither, or cannot be looked
/// at, fails the pass.
pub(super) fn run_bind_pass_in_ns(args: &[String]) -> Result<String> {
    if args.len() < 4 || !(args.len() - 2).is_multiple_of(2) {
        return Err(anyhow!(
            "{BIND_STORAGE_FLAG} requires <pid> <state-root> and <subdir> <target> pairs"
        ));
    }
    let pid = args[0]
        .parse::<u32>()
        .map_err(|_| anyhow!("invalid pid {}", args[0]))?;
    let state_root = Path::new(&args[1]);
    let binds: Vec<(&str, &Path)> = args[2..]
        .chunks(2)
        .map(|pair| (pair[0].as_str(), Path::new(&pair[1])))
        .collect();

    let root = open_state_root(state_root)
        .with_context(|| format!("open state root {}", state_root.display()))
        .context(InitStepError(InitFailedStep::BindSourceFailed))?;
    let mut sources = Vec::with_capacity(binds.len());
    for (subdir, _) in &binds {
        sources.push(BindSource::open(state_root, &root, subdir)?);
    }
    let namespace = open_workload_namespace(pid)?;
    // Which binds are still to make is only known inside the workload's
    // namespace, and a copy of a source's mount can only be taken in this
    // one: every source gets one now.
    for source in &mut sources {
        source.tree = Some(
            open_detached_mount_tree(&source.dir)
                .with_context(|| format!("open detached mount tree {}", source.name.display()))
                .context(InitStepError(InitFailedStep::BindSourceFailed))?,
        );
    }
    enter_workload_namespace(pid, &namespace)?;

    let mut targets = Vec::with_capacity(binds.len());
    for (_, target) in &binds {
        targets.push(
            workload_target_path(pid, target)
                .context(InitStepError(InitFailedStep::BindMountFailed))?,
        );
    }
    let looking = |target: &Path, when: &str| {
        let context = format!("looking at {} {when}", target.display());
        move |err: std::io::Error| {
            anyhow::Error::new(err)
                .context(context)
                .context(InitStepError(InitFailedStep::BindMountFailed))
        }
    };

    // The binds that are in place already, each by the mount at its own
    // path. A path that is a symlink loop has no mount at it. That is not
    // a failure yet: an earlier bind may hide the loop, and the path is
    // looked at again at its own turn.
    let mut own_mounts = Vec::with_capacity(binds.len());
    for (target, source) in targets.iter().zip(&sources) {
        own_mounts.push(match own_mount_at(target, source.identity) {
            Err(err) if err.raw_os_error() == Some(nix::libc::ELOOP) => None,
            looked => looked.map_err(looking(target, "before the bind pass"))?,
        });
    }

    for (index, (target, source)) in targets.iter().zip(&sources).enumerate() {
        let dir = &source.name;
        let shown = |when: &str| {
            look_at(target)
                .map(|seen| seen.is_some_and(|seen| seen.identity == source.identity))
                .map_err(looking(target, when))
        };
        // A path that already is the directory needs no mount.
        if shown("before the bind")? {
            continue;
        }
        // Nor does one a later bind covers: that later bind is in place,
        // so this one's turn has been, and a mount made now would lie on
        // top of what is meant to hide it.
        if led_onto_a_later_bind(target, &own_mounts[index + 1..])
            .map_err(looking(target, "before the bind"))?
        {
            continue;
        }
        let target = create_bind_target(pid, target)?;
        let tree = source
            .tree
            .as_ref()
            .ok_or_else(|| anyhow!("no detached mount tree for {}", dir.display()))
            .context(InitStepError(InitFailedStep::BindSourceFailed))?;
        move_detached_mount_tree(tree, &target)
            .with_context(|| {
                format!(
                    "move mounting detached {} to {}",
                    dir.display(),
                    target.display()
                )
            })
            .context(InitStepError(InitFailedStep::BindMountFailed))?;
        // The launcher starts the workload only once this path is the
        // source object. If the mount did not make it so, say it here,
        // where the failure is typed, rather than leave the workload
        // waiting unreported.
        if !shown("after the bind")? {
            return Err(anyhow!(
                "{} does not show {} after the bind",
                target.display(),
                dir.display()
            ))
            .context(InitStepError(InitFailedStep::BindMountFailed));
        }
        own_mounts[index] =
            own_mount_at(&target, source.identity).map_err(looking(&target, "after the bind"))?;
    }

    let mut report = String::new();
    for (index, (target, source)) in targets.iter().zip(&sources).enumerate() {
        let after = looking(target, "after the bind pass");
        let shown = look_at(target)
            .map_err(after)?
            .is_some_and(|seen| seen.identity == source.identity);
        let state = if shown {
            "shown"
        } else if led_onto_a_later_bind(target, &own_mounts[index + 1..])
            .map_err(looking(target, "after the bind pass"))?
        {
            "covered"
        } else {
            return Err(anyhow!(
                "{} does not show {} after the bind pass, and no later bind covers it",
                target.display(),
                source.name.display()
            ))
            .context(InitStepError(InitFailedStep::BindMountFailed));
        };
        report.push_str(&format!(
            "{state} {} {}\n",
            source.identity.0, source.identity.1
        ));
    }
    Ok(report)
}

/// A detached copy of the mount of the open directory `source`, to be
/// attached in another mount namespace. Taken from the descriptor itself.
fn open_detached_mount_tree(source: &OwnedFd) -> Result<OwnedFd> {
    const AT_EMPTY_PATH: u32 = 0x1000;
    let empty = CString::new("").expect("empty CString");
    let flags = nix::libc::OPEN_TREE_CLONE | (nix::libc::O_CLOEXEC as u32) | AT_EMPTY_PATH;
    let fd = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_open_tree,
            source.as_raw_fd(),
            empty.as_ptr(),
            flags,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open_tree");
    }
    // SAFETY: open_tree returned a fresh owned file descriptor on success.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn move_detached_mount_tree(source: &OwnedFd, target: &Path) -> Result<()> {
    const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x00000004;

    let empty = CString::new("").expect("empty CString");
    let c_target = path_to_cstring(target)?;
    let rc = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_move_mount,
            source.as_raw_fd(),
            empty.as_ptr(),
            nix::libc::AT_FDCWD,
            c_target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("move_mount");
    }
    Ok(())
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains NUL byte: {}", path.display()))
}

pub(super) fn workload_target_path(_pid: u32, target: &Path) -> Result<PathBuf> {
    if !target.is_absolute() {
        return Err(anyhow!(
            "workload bind target must be absolute: {}",
            target.display()
        ));
    }
    Ok(target.to_path_buf())
}

pub(super) fn workload_proc_root_path(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/root"))
}

pub(super) fn app_bind_mount_dir(state_root: &Path, subdir: &str) -> Result<PathBuf> {
    if subdir.is_empty() {
        return Err(anyhow!("app bind mount subdir cannot be empty"));
    }
    let rel = Path::new(subdir);
    if rel.is_absolute() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(anyhow!("invalid app bind mount subdir: {subdir}"));
    }
    Ok(state_root.join(rel))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes tests that mutate the wait-for-containers environment
    /// variables and the process-global stage tracker.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Captures an environment variable and restores it on drop, so a
    /// panicking (or early-returning) test can never leak its override into
    /// the rest of the test-binary process.
    struct EnvRestoreGuard {
        var: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvRestoreGuard {
        fn set(var: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(var);
            unsafe { std::env::set_var(var, value) };
            Self { var, previous }
        }
    }

    impl Drop for EnvRestoreGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => unsafe { std::env::set_var(self.var, value) },
                None => unsafe { std::env::remove_var(self.var) },
            }
        }
    }

    fn test_config() -> Config {
        Config {
            app_health_deployment_id: None,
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

    #[test]
    fn sentinel_wait_timeout_reports_sentinel_step() {
        let _env_lock = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // A container that never appears: the wait exhausts its (short)
        // timeout and the failure carries the sentinel step. The guards
        // restore every override on drop, so nothing leaks.
        let _containers = EnvRestoreGuard::set("ENCLAVA_INIT_WAIT_FOR_CONTAINERS", "never-starts");
        let _started_dir = EnvRestoreGuard::set(
            "ENCLAVA_INIT_STARTED_DIR",
            &dir.path().join("started").to_string_lossy(),
        );
        let _timeout =
            EnvRestoreGuard::set("ENCLAVA_INIT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS", "1");
        let cfg = test_config();
        let error = wait_for_container_start_sentinels(&cfg).unwrap_err();
        let diagnostic = enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.step(),
            Some(enclava_init::safe_diagnostics::InitFailedStep::BindSentinelFailed)
        );
        assert!(format!("{error:#}").contains("timed out"));
    }

    #[test]
    fn bind_plan_subdir_failure_reports_source_step() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config();
        cfg.tls_state.mount_path = "/state/tls-state".to_string();
        cfg.state.mount_path = dir.path().to_string_lossy().to_string();
        cfg.state_root = dir.path().to_string_lossy().to_string();
        cfg.app_bind_mounts = vec![enclava_init::config::AppBindMountConfig {
            subdir: String::new(),
            mount_path: "/app/data".to_string(),
        }];
        let workload = WorkloadNamespace {
            name: "app".to_string(),
            pid: 42,
        };
        let error = bind_for_workload(&cfg, &workload).unwrap_err();
        let diagnostic = enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.step(),
            Some(enclava_init::safe_diagnostics::InitFailedStep::BindSourceFailed)
        );
    }

    #[test]
    fn child_missing_source_reports_source_step() {
        let dir = tempfile::tempdir().unwrap();
        let error = run_bind_pass_in_ns(&[
            "1".to_string(),
            dir.path().to_string_lossy().to_string(),
            "nonexistent-source-for-cap428".to_string(),
            "/data".to_string(),
        ])
        .unwrap_err();
        let diagnostic = enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.step(),
            Some(enclava_init::safe_diagnostics::InitFailedStep::BindSourceFailed)
        );
    }

    #[test]
    fn child_missing_namespace_reports_mount_step() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        // A pid whose /proc/<pid> entry does not exist: the namespace open
        // fails before any privileged step.
        let error = run_bind_pass_in_ns(&[
            "999999999".to_string(),
            dir.path().to_string_lossy().to_string(),
            "src".to_string(),
            "/data".to_string(),
        ])
        .unwrap_err();
        let diagnostic = enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.step(),
            Some(enclava_init::safe_diagnostics::InitFailedStep::BindMountFailed)
        );
    }

    #[test]
    fn create_bind_target_read_only_parent_reports_target_create_step() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("rootfs");
        std::fs::create_dir_all(&parent).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&parent).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&parent, perms).unwrap();
        // The incident's exact shape: the workload rootfs is read-only and
        // the image has no /data, so creating the target fails.
        let target = parent.join("data");
        let error = create_bind_target(42, &target).map(|_| ()).unwrap_err();
        let diagnostic = enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.step(),
            Some(enclava_init::safe_diagnostics::InitFailedStep::BindTargetCreateFailed)
        );
        assert_eq!(
            diagnostic.render_json(),
            "{\"broker_refusal_code\":null,\"error\":\"enclava_init_failed\",\"failed_stage\":null,\"failed_step\":\"bind_target_create_failed\",\"retry_after\":null,\"terminal\":true,\"transport_attempts\":null,\"transport_elapsed_ms\":null}"
        );
    }

    // The REAL child subprocess (current_exe --bind-storage-into-ns) cannot
    // be driven from this unit-test binary: the harness owns its own argv.
    // The child's exit-code half of the contract is driven end-to-end by
    // tests/binder_exit_code.rs against the real binary; this suite pins
    // the parent's mapping table and the typed-error construction.

    #[test]
    fn parent_maps_child_exit_codes_and_unmapped_stay_untyped() {
        // The parent's receiving half: a mapped child exit code attaches the
        // typed step; exit 1 and unmapped codes stay the untyped failure.
        for (code, step) in [
            (
                3,
                enclava_init::safe_diagnostics::InitFailedStep::BindSourceFailed,
            ),
            (
                4,
                enclava_init::safe_diagnostics::InitFailedStep::BindTargetCreateFailed,
            ),
            (
                5,
                enclava_init::safe_diagnostics::InitFailedStep::BindMountFailed,
            ),
        ] {
            let failure = anyhow::anyhow!("namespace binder exited with code {code}").context(
                enclava_init::safe_diagnostics::InitStepError(
                    enclava_init::safe_diagnostics::InitFailedStep::from_child_exit_code(code)
                        .expect("mapped code"),
                ),
            );
            let diagnostic =
                enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&failure);
            assert_eq!(diagnostic.step(), Some(step));
        }
        for code in [0, 1, 2, 6, 130] {
            assert!(
                enclava_init::safe_diagnostics::InitFailedStep::from_child_exit_code(code)
                    .is_none(),
                "code {code} must stay untyped"
            );
        }
    }
}
