use super::*;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Component;
use std::thread;
use std::time::Instant;

const DEFAULT_WAIT_FOR_CONTAINERS_TIMEOUT_SECONDS: u64 = 120;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NamespaceBindMount {
    pub(super) source: PathBuf,
    pub(super) target: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MountSourceStrategy {
    Path,
    DetachedTreeFd,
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
    let text = std::fs::read_to_string(path)?;
    let record = parse_sentinel_record(&text)?;
    validate_sentinel_record(proc_root, expected_name, expected, &record)?;
    Ok(record.pid)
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

pub(super) fn bind_mounts_into_workload_namespaces(
    cfg: &Config,
    workloads: &[WorkloadNamespace],
) -> Result<()> {
    if dev_no_luks_override() {
        tracing::warn!("ENCLAVA_INIT_DEV_NO_LUKS=true — skipping workload namespace bind mounts");
        return Ok(());
    }

    let self_pid = std::process::id();
    for workload in workloads {
        bind_for_workload(cfg, self_pid, workload)?;
    }
    Ok(())
}

fn bind_for_workload(cfg: &Config, self_pid: u32, workload: &WorkloadNamespace) -> Result<()> {
    let mounts = bind_mount_plan_for_workload(cfg, self_pid, workload)
        .context(InitStepError(InitFailedStep::BindSourceFailed))?;

    for mount in mounts {
        bind_mount_into_namespace(workload.pid, &mount.source, &mount.target).with_context(
            || {
                format!(
                    "binding {} to {} in {} pid {}",
                    mount.source.display(),
                    mount.target.display(),
                    workload.name,
                    workload.pid
                )
            },
        )?;
    }
    Ok(())
}

pub(super) fn bind_mount_plan_for_workload(
    cfg: &Config,
    self_pid: u32,
    workload: &WorkloadNamespace,
) -> Result<Vec<NamespaceBindMount>> {
    let mut mounts = Vec::new();
    if workload.name != "tenant-ingress" && workload.name != "attestation-proxy" {
        for bind in &cfg.app_bind_mounts {
            mounts.push(NamespaceBindMount {
                source: namespace_source(
                    self_pid,
                    &app_bind_mount_dir(Path::new(&cfg.state.mount_path), &bind.subdir)?
                        .to_string_lossy(),
                ),
                target: PathBuf::from(&bind.mount_path),
            });
        }
    }
    Ok(mounts)
}

pub(super) fn namespace_source(pid: u32, mount_path: &str) -> PathBuf {
    let rel = mount_path.trim_start_matches('/');
    PathBuf::from(format!("/proc/{pid}/root/{rel}"))
}

fn bind_mount_into_namespace(pid: u32, source: &Path, target: &Path) -> Result<()> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .arg("--bind-mount-into-ns")
        .arg(pid.to_string())
        .arg(source)
        .arg(target)
        .output()
        .with_context(|| format!("spawning namespace binder for pid {pid}"))
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = [stderr.trim(), stdout.trim()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        let failure = if detail.is_empty() {
            anyhow!("namespace binder exited with {}", output.status)
        } else {
            anyhow!("namespace binder exited with {}: {}", output.status, detail)
        };
        // The receiving half of the child exit-code table: a mapped code
        // attaches the typed step, None / 1 / any unmapped code stays the
        // untyped failure exactly as before.
        return match InitFailedStep::from_child_exit_code(output.status.code().unwrap_or(1)) {
            Some(step) => Err(failure.context(InitStepError(step))),
            None => Err(failure),
        };
    }
    Ok(())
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

pub(super) fn run_bind_mount_into_ns(args: &[String]) -> Result<()> {
    if args.len() != 3 {
        return Err(anyhow!(
            "--bind-mount-into-ns requires <pid> <source> <target>"
        ));
    }
    let pid = args[0]
        .parse::<u32>()
        .map_err(|_| anyhow!("invalid pid {}", args[0]))?;
    let source = PathBuf::from(&args[1]);
    let target = PathBuf::from(&args[2]);
    let _source_dir = std::fs::File::open(&source)
        .with_context(|| format!("open source {}", source.display()))
        .context(InitStepError(InitFailedStep::BindSourceFailed))?;
    std::fs::metadata(&source)
        .with_context(|| format!("stat source {}", source.display()))
        .context(InitStepError(InitFailedStep::BindSourceFailed))?;
    let detached_source = match mount_source_strategy(&source) {
        MountSourceStrategy::Path => None,
        MountSourceStrategy::DetachedTreeFd => Some(
            open_detached_mount_tree(&source)
                .with_context(|| format!("open detached mount tree {}", source.display()))
                .context(InitStepError(InitFailedStep::BindSourceFailed))?,
        ),
    };
    let ns = std::fs::File::open(format!("/proc/{pid}/ns/mnt"))
        .with_context(|| format!("opening mount namespace for pid {pid}"))
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    nix::sched::setns(&ns, nix::sched::CloneFlags::CLONE_NEWNS)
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
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    let source_mount_path = source.clone();
    let target_mount_path = create_bind_target(pid, &target)?;
    if paths_resolve_to_same_object(&source_mount_path, &target_mount_path)
        .with_context(|| {
            format!(
                "checking whether {} is already mounted at {}",
                source.display(),
                target_mount_path.display()
            )
        })
        .context(InitStepError(InitFailedStep::BindMountFailed))?
    {
        return Ok(());
    }
    if let Some(detached_source) = detached_source {
        move_detached_mount_tree(&detached_source, &target_mount_path)
            .with_context(|| {
                format!(
                    "move mounting detached {} to {}",
                    source.display(),
                    target_mount_path.display()
                )
            })
            .context(InitStepError(InitFailedStep::BindMountFailed))?;
    } else {
        nix::mount::mount(
            Some(source_mount_path.as_path()),
            target_mount_path.as_path(),
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .with_context(|| {
            format!(
                "bind mounting {} to {}",
                source.display(),
                target_mount_path.display()
            )
        })
        .context(InitStepError(InitFailedStep::BindMountFailed))?;
    }
    Ok(())
}

pub(super) fn mount_source_strategy(source: &Path) -> MountSourceStrategy {
    if is_proc_root_source(source) {
        MountSourceStrategy::DetachedTreeFd
    } else {
        MountSourceStrategy::Path
    }
}

fn is_proc_root_source(source: &Path) -> bool {
    let mut components = source.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return false;
    }
    if !matches!(components.next(), Some(Component::Normal(part)) if part == "proc") {
        return false;
    }
    let Some(Component::Normal(pid)) = components.next() else {
        return false;
    };
    if !pid.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(components.next(), Some(Component::Normal(part)) if part == "root")
}

fn open_detached_mount_tree(source: &Path) -> Result<OwnedFd> {
    let c_source = path_to_cstring(source)?;
    let flags = nix::libc::OPEN_TREE_CLONE | (nix::libc::O_CLOEXEC as u32);
    let fd = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_open_tree,
            nix::libc::AT_FDCWD,
            c_source.as_ptr(),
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

pub(super) fn paths_resolve_to_same_object(a: &Path, b: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let a_meta = std::fs::metadata(a).with_context(|| format!("stat {}", a.display()))?;
    let b_meta = std::fs::metadata(b).with_context(|| format!("stat {}", b.display()))?;
    Ok(a_meta.dev() == b_meta.dev() && a_meta.ino() == b_meta.ino())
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
        let error = bind_for_workload(&cfg, 7, &workload).unwrap_err();
        let diagnostic = enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&error);
        assert_eq!(
            diagnostic.step(),
            Some(enclava_init::safe_diagnostics::InitFailedStep::BindSourceFailed)
        );
    }

    #[test]
    fn child_missing_source_reports_source_step() {
        let error = run_bind_mount_into_ns(&[
            "1".to_string(),
            "/nonexistent-source-for-cap428".to_string(),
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
        let source = dir.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        // A pid whose /proc/<pid> entry does not exist: the namespace open
        // fails before any privileged step.
        let error = run_bind_mount_into_ns(&[
            "999999999".to_string(),
            source.to_string_lossy().to_string(),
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

    // The REAL child subprocess (current_exe --bind-mount-into-ns) cannot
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
