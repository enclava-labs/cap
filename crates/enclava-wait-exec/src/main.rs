use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI32, AtomicU64, Ordering},
};
use std::thread;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use enclava_common::log_encryption::{
    LogEncryptionPublicKey, LogFrameContext, encrypt_log_frame, is_log_rotation_temp_name,
    log_rotation_fallback_temp_name, log_rotation_temp_name, validate_public_key,
};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

const DEFAULT_STARTED_DIR: &str = "/run/enclava/containers";
const DEFAULT_READY_FILE: &str = "/run/enclava/init-ready";
/// File name of the storage plan enclava-init publishes next to its ready
/// file (`/run/enclava/storage-plan` in a deployed pod).
const STORAGE_PLAN_FILE_NAME: &str = "storage-plan";
/// The plan is a few paths with two numbers each; anything larger is not
/// one of ours and is treated as absent.
const MAX_STORAGE_PLAN_BYTES: u64 = 256 * 1024;
/// Only this plan layout is understood; any other value holds the workload.
const STORAGE_PLAN_VERSION: u32 = 1;
const DEFAULT_STARTUP: &str = "/startup/startup.sh";
const DEFAULT_CONFIG_DIR: &str = "/state/.enclava/config";
const DEFAULT_LOG_SPOOL_DIR: &str = "/run/enclava-logs";
const STARTED_DIR_MODE: u32 = 0o2770;
const O_NOFOLLOW: i32 = 0o400000;
/// Soft cap on the encrypted log spool before rotation. The `logs` emptyDir
/// is capped at 4 GiB by the engine manifest (see
/// `LOGS_EMPTY_DIR_SIZE_LIMIT`); rotating well below that (aligned to the
/// relay's 2 MiB MAX_TAIL_BYTES tail window, with ample margin) keeps the
/// volume from ever hitting ENOSPC, which would otherwise kill the forwarding
/// thread and expose the child to SIGPIPE on its next stdout/stderr write.
const LOG_SPOOL_ROTATE_BYTES: u64 = 32 * 1024 * 1024;
/// After rotation, keep this prefix of the pre-rotation spool so the relay's
/// tail reads still span the rotation boundary.
const LOG_SPOOL_KEEP_BYTES: u64 = 8 * 1024 * 1024;
/// Cap on a single input record buffered from the child. Longer lines are
/// split at this boundary into consecutive frames (same stream, consecutive
/// sequence numbers, order preserved) so a pathological writer cannot grow
/// the wrapper's memory without bound or produce a frame larger than the
/// rotation headroom below the 4 GiB volume cap. 256 KiB of plaintext
/// encodes to well under 512 KiB of framed output.
const MAX_LOG_RECORD_BYTES: usize = 256 * 1024;
/// Cap on one spool line during the startup sequence scan. This MUST
/// equal the relay's `MAX_TAIL_BYTES` line cap (`enclava-init`
/// `log_relay.rs`): the scan has to SEE every line the relay can forward
/// and remember in a follower's delivered set. A smaller scan cap would
/// let one workload-forged line just above it (but below the relay cap)
/// be remembered by a connected follower while staying invisible to the
/// resume scan — after a restart the writer would resume below the
/// forged sequence and the next rotation resync would drop the
/// legitimate frame that reuses it (round-15 self-check P2). Lines above
/// this bound are discarded by the relay too and can stay skipped on
/// both sides. The bound is what keeps the scan's allocation fixed: a
/// writer-produced frame is `MAX_LOG_RECORD_BYTES` of plaintext "encoded
/// to well under 512 KiB of framed output" (see `MAX_LOG_RECORD_BYTES`),
/// and the round-15 review P2 hazard was `BufRead::lines()` turning one
/// newline-free record — up to the whole 4 GiB volume — into a single
/// String allocation before the child spawned, OOM-looping a constrained
/// container while the same spool remained.
const MAX_SPOOL_LINE_BYTES: u64 = 2 * 1024 * 1024;
const TERMINATION_SIGNALS: [Signal; 4] = [
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGTERM,
];
static CHILD_PID: AtomicI32 = AtomicI32::new(0);
static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Read a host-mutable env override for a wait-exec operational parameter
/// (ready-file and started-dir paths).
///
/// Prod-strict builds bind operational behavior to the compiled defaults
/// only: the pod environment is host-controlled and unbound to the signed
/// cc_init_data, so honoring it there would let a tampered host point this
/// process at a planted "ready" file (starting the workload before init
/// verifies policy and releases seeds) or desync the started-dir sentinel
/// handshake with enclava-init. Overrides are honored exclusively in
/// non-prod-strict (dev/CI debug) builds; mirrors enclava_init::env_override.
fn env_override(name: &str) -> Option<OsString> {
    env_override_for(env::var_os(name))
}

fn env_override_for(raw: Option<OsString>) -> Option<OsString> {
    if cfg!(feature = "prod-strict") {
        return None;
    }
    raw
}

/// Path of the init-started sentinel directory. Prod-strict binds this to
/// the compiled default only ([`env_override`] returns `None`), so a
/// tampered host environment cannot redirect the readiness handshake.
fn started_dir_path() -> PathBuf {
    env_override("ENCLAVA_STARTED_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STARTED_DIR))
}

/// Path of the init-ready file this wrapper waits on. Same prod-strict
/// binding rule as [`started_dir_path`].
fn ready_file_path() -> PathBuf {
    env_override("ENCLAVA_INIT_READY_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_READY_FILE))
}

/// Directory of the per-key config file store the attestation proxy
/// writes for the workload (cap#410). Prod-strict binds this to the
/// compiled default only, same rule as [`started_dir_path`] and
/// [`ready_file_path`]: the pod environment is host-controlled and
/// unbound to the signed cc_init_data, so honoring `CAP_CONFIG_DIR`
/// there would let a tampered host point this process at a planted
/// directory and inject arbitrary environment (e.g. `LD_PRELOAD`) into
/// the workload.
fn config_dir_path() -> PathBuf {
    env_override("CAP_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_DIR))
}

/// Per-key and total size limits for injected config values (cap#410 C3).
const MAX_CONFIG_VALUE_BYTES: usize = 64 * 1024;
const MAX_CONFIG_TOTAL_BYTES: usize = 256 * 1024;

/// Reserved workload-environment name prefixes and exact names (C3):
/// container/infrastructure surface a config key must never touch.
const RESERVED_CONFIG_PREFIXES: [&str; 8] = [
    "CAP_",
    "ENCLAVA_",
    "ATTESTATION_",
    "KBS_",
    "OWNER_",
    "STORAGE_",
    "TEE_",
    "VOLUME_",
];
const RESERVED_CONFIG_NAMES: [&str; 3] = ["PATH", "HOME", "IFS"];

fn reserved_config_key(key: &str) -> bool {
    key.starts_with("LD_")
        || RESERVED_CONFIG_PREFIXES.iter().any(|p| key.starts_with(p))
        || RESERVED_CONFIG_NAMES.contains(&key)
}

/// The proxy's own config-name rule, re-implemented locally: the file
/// name on disk is not trusted to have passed it.
fn valid_config_key_name(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && key
            .bytes()
            .skip(1)
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validated `(key, value)` entries from the config store, ready for
/// injection, plus per-reason skip counts. Pure function of the store
/// directory and the set of environment keys the child already carries,
/// so the unit tests also run under the prod-strict CI invocation.
#[derive(Default)]
struct CollectedConfigEnv {
    entries: Vec<(String, OsString)>,
    value_bytes: usize,
    reserved: usize,
    invalid_name: usize,
    nul_value: usize,
    oversize: usize,
    existing: usize,
    total_cap: usize,
    not_regular: usize,
    unreadable: usize,
}

impl CollectedConfigEnv {
    /// Skip warnings (C5): reason and count only — no key names, never
    /// values. wait-exec's own stderr is host-visible on both paths.
    fn warning_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (count, reason) in [
            (self.reserved, "reserved prefix or name"),
            (self.invalid_name, "invalid name"),
            (self.nul_value, "value contains NUL"),
            (self.oversize, "value over 64 KiB"),
            (self.existing, "already set in the container spec"),
            (self.total_cap, "store total over 256 KiB"),
            (self.not_regular, "not a regular file"),
            (self.unreadable, "unreadable"),
        ] {
            if count > 0 {
                lines.push(format!(
                    "enclava-wait-exec: skipped {count} config key(s) ({reason})"
                ));
            }
        }
        lines
    }

    fn warn_if_skipped(&self) {
        for line in self.warning_lines() {
            eprintln!("{line}");
        }
    }
}

/// Values are arbitrary bytes: the store is written by the proxy, not
/// parsed here. Only the NUL exclusion (setenv cannot carry it) applies.
#[cfg(unix)]
fn os_string_from_vec(value: Vec<u8>) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(value)
}

#[cfg(not(unix))]
fn os_string_from_vec(value: Vec<u8>) -> OsString {
    // Non-UTF-8 values have no lossless representation off Unix; the NUL
    // check above still guards the common hazard. (wait-exec is Unix-only
    // in practice; this keeps the pure collector compilable elsewhere.)
    String::from_utf8(value)
        .map(OsString::from)
        .unwrap_or_default()
}

/// Collect the validated config-store entries from `dir`. Container-spec
/// variables always win: a key the child already carries (`existing`)
/// is skipped, never overridden. A bad key never bricks the boot: every
/// refusal is a skip with a counted reason (C3). Non-regular files and
/// subdirectories in the store dir are skipped, not read.
fn collect_config_env(
    dir: &Path,
    existing: &std::collections::HashSet<String>,
) -> CollectedConfigEnv {
    let mut out = CollectedConfigEnv::default();
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        // An absent (or unreadable) store directory is the empty case:
        // plain exec, nothing injected, nothing warned.
        Err(_) => return out,
    };
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in read.flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_file() => {}
            _ => {
                out.not_regular += 1;
                continue;
            }
        }
        match entry.file_name().into_string() {
            Ok(name) => files.push((name, entry.path())),
            Err(_) => out.invalid_name += 1,
        }
    }
    // Deterministic order: the total-size cap must not depend on
    // directory-listing order.
    files.sort();
    for (key, path) in files {
        if reserved_config_key(&key) {
            out.reserved += 1;
            continue;
        }
        if !valid_config_key_name(&key) {
            out.invalid_name += 1;
            continue;
        }
        if existing.contains(&key) {
            out.existing += 1;
            continue;
        }
        // Size pre-check on metadata before reading (review 4729741825):
        // the cap bounds injected values, and an oversized file in the
        // store should not be read into memory just to be rejected. The
        // post-read check stays (the file can grow between stat and read).
        if let Ok(meta) = fs::metadata(&path)
            && meta.len() > MAX_CONFIG_VALUE_BYTES as u64
        {
            out.oversize += 1;
            continue;
        }
        let value = match fs::read(&path) {
            Ok(value) => value,
            Err(_) => {
                out.unreadable += 1;
                continue;
            }
        };
        if value.len() > MAX_CONFIG_VALUE_BYTES {
            out.oversize += 1;
            continue;
        }
        if value.contains(&0u8) {
            out.nul_value += 1;
            continue;
        }
        if out.value_bytes + value.len() > MAX_CONFIG_TOTAL_BYTES {
            out.total_cap += 1;
            continue;
        }
        out.value_bytes += value.len();
        out.entries.push((key, os_string_from_vec(value)));
    }
    out
}

/// Inject the validated config-store keys into a workload command (C2:
/// called at BOTH spawn sites). Container-spec variables always win. A
/// skipped key only warns (C5); the exec itself never fails on the store.
fn apply_config_env(command: &mut Command) {
    use std::collections::HashSet;
    let mut existing: HashSet<String> = env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .collect();
    for (key, _) in command.get_envs() {
        if let Some(key) = key.to_str() {
            existing.insert(key.to_owned());
        }
    }
    let collected = collect_config_env(&config_dir_path(), &existing);
    for (key, value) in &collected.entries {
        command.env(key, value);
    }
    collected.warn_if_skipped();
}

/// The plain (non-encrypted-logs) workload command: without encrypted
/// logging there is no permitted output reader, so both pipes are nulled
/// (inheriting them eventually blocks a chatty payload on write), and
/// the config-store keys are injected into the child environment.
fn plain_workload_command(program: &OsStr, args: &[OsString]) -> Command {
    let mut command = Command::new(program);
    command.args(args);
    command.stdout(Stdio::null());
    command.stderr(Stdio::null());
    apply_config_env(&mut command);
    command
}

/// The encrypted-logs workload child command: stdio wired to the wrapper
/// (stdin inherited, stdout/stderr piped for the spool), with the same
/// config-store injection.
fn encrypted_logs_child_command(program: &OsStr, args: &[OsString]) -> Command {
    let mut command = Command::new(program);
    command.args(args);
    command.stdin(Stdio::inherit());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    apply_config_env(&mut command);
    command
}

fn main() {
    if let Err(err) = run(env::args_os().skip(1).collect()) {
        eprintln!("enclava-wait-exec: {err}");
        std::process::exit(127);
    }
}

fn run(argv: Vec<OsString>) -> Result<(), String> {
    let name = env::var("ENCLAVA_CONTAINER_NAME").unwrap_or_else(|_| "unknown".to_string());
    validate_sentinel_name(&name)?;

    let started_dir = started_dir_path();
    let ready_file = ready_file_path();

    signal_started(&started_dir, &name)?;
    let start = ContainerStart {
        pid: process::id(),
        start_time_ticks: current_start_time_ticks()?,
    };
    wait_until_ready_and_bound(&ready_file, &storage_plan_path(&ready_file), &name, start);

    let (program, args) = command_from_args(argv);
    if let Some(logs) = encrypted_log_config_from_env(&name)? {
        let code = run_with_encrypted_logs(program, args, logs)?;
        process::exit(code);
    }
    // Without encrypted logging there is no permitted output reader:
    // ReadStreamRequest is denied by the agent policy. Inheriting those pipes
    // eventually blocks a chatty payload (and its recovery path) on write.
    // This exec replaces us, so we cannot flush after the workload exits.
    // enclava-init owns that flush: it syncs on SIGTERM and again after this
    // pid (unchanged by exec) leaves the guest.
    let err = plain_workload_command(&program, &args).exec();
    Err(format!(
        "failed to exec {}: {err}",
        PathBuf::from(program).display()
    ))
}

fn validate_sentinel_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("ENCLAVA_CONTAINER_NAME must not be empty".to_string());
    }
    if name == "." || name == ".." {
        return Err("ENCLAVA_CONTAINER_NAME must be a single path component".to_string());
    }
    if name.as_bytes().contains(&b'/') || name.as_bytes().contains(&0) {
        return Err("ENCLAVA_CONTAINER_NAME must be a single path component".to_string());
    }
    // The name lands in the sentinel's key=value record (`container=<name>`)
    // and in file paths: newlines would inject extra record lines and `=`
    // would corrupt the key; reject both along with all other control
    // characters (#137).
    if name.bytes().any(|b| b.is_ascii_control() || b == b'=') {
        return Err(
            "ENCLAVA_CONTAINER_NAME must not contain control characters or '='".to_string(),
        );
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct EncryptedLogConfig {
    recipient: LogEncryptionPublicKey,
    context: LogFrameContext,
    spool_path: PathBuf,
    container: String,
}

fn encrypted_log_config_from_env(
    default_container: &str,
) -> Result<Option<EncryptedLogConfig>, String> {
    // Prod-strict resolves the recipient key and frame context exclusively
    // from the trusted handoff enclava-init writes onto the decrypted state
    // volume from the signed cc_init_data claim — never from the
    // host-controlled pod environment, which a tampered host could populate
    // with its own self-consistent key pair and thereby capture all workload
    // log plaintext. ENCLAVA_LOG_ENCRYPTION_KEY_ID (platform-set in prod
    // manifests) is read only as an activation hint: its presence selects
    // encrypted logging, its value is not trusted.
    #[cfg(feature = "prod-strict")]
    {
        let _ = default_container;
        if env::var_os("ENCLAVA_LOG_ENCRYPTION_KEY_ID").is_none() {
            return Ok(None);
        }
        encrypted_log_config_from_handoff()
    }
    #[cfg(not(feature = "prod-strict"))]
    {
        encrypted_log_config_from_raw_env(default_container)
    }
}

#[cfg(not(feature = "prod-strict"))]
fn encrypted_log_config_from_raw_env(
    default_container: &str,
) -> Result<Option<EncryptedLogConfig>, String> {
    let Some(key_id) = env::var_os("ENCLAVA_LOG_ENCRYPTION_KEY_ID") else {
        return Ok(None);
    };
    let key_id = key_id
        .into_string()
        .map_err(|_| "ENCLAVA_LOG_ENCRYPTION_KEY_ID must be UTF-8".to_string())?;
    let public_key = env::var("ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL")
        .map_err(|_| "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL is required".to_string())?;
    let public_key_sha256 = env::var("ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256")
        .map_err(|_| "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256 is required".to_string())?;
    let recipient = validate_public_key(key_id, public_key, public_key_sha256)
        .map_err(|err| format!("invalid log encryption public key metadata: {err}"))?;
    let context = LogFrameContext {
        org_id: required_env("ENCLAVA_LOG_ORG_ID")?,
        app_name: required_env("ENCLAVA_LOG_APP_NAME")?,
        deployment_id: required_env("ENCLAVA_LOG_DEPLOYMENT_ID")?,
    };
    let container = env::var("ENCLAVA_LOG_CONTAINER_NAME")
        .unwrap_or_else(|_| default_container.to_string())
        .trim()
        .to_string();
    validate_sentinel_name(&container)?;
    // A set env path is used verbatim (non-prod-strict only): the operator
    // pairs this writer's spool with the relay's explicitly. Only the
    // default location gets the key-namespaced file name so a recipient
    // change can never interleave with the previous generation's spool.
    let spool_path = env::var_os("ENCLAVA_LOG_SPOOL_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(DEFAULT_LOG_SPOOL_DIR).join(spool_file_name(&container, &recipient))
        });
    Ok(Some(EncryptedLogConfig {
        recipient,
        context,
        spool_path,
        container,
    }))
}

/// Spool file name `<container>-<recipient_digest>.jsonl` (cap#290 round-2
/// review): the recipient's canonical `sha256:`-prefixed base64url digest
/// (as verified by `validate_public_key`) namespaces the file so a key
/// rotation spools to a distinct file and the guest-side generation
/// cleanup can retire the previous generation's file.
fn spool_file_name(container: &str, recipient: &LogEncryptionPublicKey) -> String {
    let digest = recipient
        .public_key_sha256
        .strip_prefix("sha256:")
        .unwrap_or(&recipient.public_key_sha256);
    format!("{container}-{digest}.jsonl")
}

#[cfg(not(feature = "prod-strict"))]
fn required_env(name: &str) -> Result<String, String> {
    let value = env::var(name).map_err(|_| format!("{name} is required"))?;
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
    {
        return Err(format!("{name} must not be empty or contain line breaks"));
    }
    Ok(value)
}

/// Trusted encrypted-log recipient handoff written by enclava-init onto the
/// decrypted state volume (contents from the signed cc_init_data
/// `log_encryption_json` claim). Prod-strict builds read this instead of the
/// host-controlled log-encryption env vars. The file carries the claim's key
/// material plus the rollback-stable frame labels (org_id, app_name);
/// deployment_id is not part of the measured claim (rollback re-renders under
/// a fresh deployment UUID) and is taken from the validated pod env instead.
#[cfg(feature = "prod-strict")]
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
struct LogEncryptionHandoff {
    key_id: String,
    public_key_base64url: String,
    public_key_sha256: String,
    algorithm: String,
    org_id: String,
    app_name: String,
}

/// Location of the trusted handoff on the decrypted state volume; mirrors
/// enclava-init's `write_log_encryption_handoff` compiled default
/// (`<state-root>/app/log-encryption.json`). The state volume is only ever
/// writable from inside the guest after LUKS unlock — the host sees
/// ciphertext — so this is the trust root for the recipient key.
#[cfg(feature = "prod-strict")]
const LOG_ENCRYPTION_HANDOFF_FILE: &str = "/state/app/log-encryption.json";

/// Container-name source for the spool file name in prod-strict.
/// ENCLAVA_CONTAINER_NAME is validated by the sentinel handshake
/// (`validate_sentinel_name`) and only selects the spool sibling name, never
/// key material or paths outside the spool dir.
#[cfg(feature = "prod-strict")]
fn handoff_container_name() -> Result<String, String> {
    let name = env::var("ENCLAVA_CONTAINER_NAME")
        .unwrap_or_else(|_| "app".to_string())
        .trim()
        .to_string();
    validate_sentinel_name(&name)?;
    Ok(name)
}

#[cfg(feature = "prod-strict")]
fn encrypted_log_config_from_handoff() -> Result<Option<EncryptedLogConfig>, String> {
    encrypted_log_config_from_handoff_at(Path::new(LOG_ENCRYPTION_HANDOFF_FILE))
}

/// Read and validate the trusted handoff at `path`.
///
/// Three outcomes are possible after readiness:
/// - the handoff file parses: encrypted logging engages with the claim's key
///   material and frame labels;
/// - the file carries the explicit `{"disabled": true}` marker enclava-init
///   writes during the init-first rollout transition window (ConfigMap
///   `[log-encryption]` present, no signed claim): encrypted logging is off —
///   there is no trustable recipient key, so proceeding unencrypted is the
///   only safe option;
/// - the file is absent (with a warning): init published no decision at all.
///   The state volume is guest-only after LUKS unlock and init writes its
///   decision strictly before the ready file flips, so after readiness an
///   absent file means no signed claim existed. Fail-closed on
///   confidentiality: launch unencrypted rather than exit 127 and brick the
///   workload. Key material is never taken from host-controlled sources.
#[cfg(feature = "prod-strict")]
fn encrypted_log_config_from_handoff_at(path: &Path) -> Result<Option<EncryptedLogConfig>, String> {
    let handoff_content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "enclava-wait-exec: log-encryption handoff {} absent after readiness; encrypted logging disabled",
                path.display()
            );
            return Ok(None);
        }
        Err(err) => {
            return Err(format!("reading {}: {}", path.display(), err));
        }
    };
    // Explicit disabled marker (init-first rollout transition window).
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&handoff_content)
        && value.get("disabled").and_then(|flag| flag.as_bool()) == Some(true)
    {
        eprintln!(
            "enclava-wait-exec: log-encryption handoff {} is explicitly disabled (no signed cc_init_data claim); encrypted logging disabled",
            path.display()
        );
        return Ok(None);
    }
    let handoff: LogEncryptionHandoff = serde_json::from_str(&handoff_content)
        .map_err(|err| format!("parsing {}: {}", path.display(), err))?;
    // The claim's algorithm must be the one supported scheme; a future
    // algorithm must not silently encrypt under the hardcoded scheme.
    if handoff.algorithm != enclava_common::log_encryption::LOG_ENCRYPTION_ALGORITHM {
        return Err(format!(
            "log-encryption handoff {} carries unsupported algorithm {} (expected {})",
            path.display(),
            handoff.algorithm,
            enclava_common::log_encryption::LOG_ENCRYPTION_ALGORITHM
        ));
    }
    let recipient = validate_public_key(
        handoff.key_id,
        handoff.public_key_base64url,
        handoff.public_key_sha256,
    )
    .map_err(|err| format!("invalid log encryption public key metadata: {err}"))?;
    // deployment_id is a routing label only (it is not part of the measured
    // claim because rollback re-renders under a fresh deployment UUID); the
    // manifest always sets it when log encryption is configured.
    let deployment_id = env::var("ENCLAVA_LOG_DEPLOYMENT_ID")
        .map_err(|_| "ENCLAVA_LOG_DEPLOYMENT_ID is required".to_string())?;
    for (name, value) in [
        ("org_id", &handoff.org_id),
        ("app_name", &handoff.app_name),
        ("deployment_id", &deployment_id),
    ] {
        if value.is_empty()
            || value
                .bytes()
                .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
        {
            return Err(format!(
                "log-encryption frame label {name} must not be empty or contain line breaks"
            ));
        }
    }
    let context = LogFrameContext {
        org_id: handoff.org_id,
        app_name: handoff.app_name,
        deployment_id,
    };
    let container = handoff_container_name()?;
    // Spool pinned to the dedicated log spool dir: the host-controlled
    // ENCLAVA_LOG_SPOOL_PATH env is not honored in prod-strict. The file
    // name is key-namespaced on the signed recipient (cap#290 round-2
    // review).
    let spool_path =
        PathBuf::from(DEFAULT_LOG_SPOOL_DIR).join(spool_file_name(&container, &recipient));
    Ok(Some(EncryptedLogConfig {
        recipient,
        context,
        spool_path,
        container,
    }))
}

fn run_with_encrypted_logs(
    program: OsString,
    args: Vec<OsString>,
    logs: EncryptedLogConfig,
) -> Result<i32, String> {
    install_signal_forwarding()?;
    // Before the spool is opened, so the space is free again on a full volume.
    remove_leftover_rotation_temps(&logs.spool_path);
    let mut spool = open_log_spool(&logs.spool_path)?;
    // The spool survives container restarts (and, under the state bind,
    // pod replacement) — and so do the frames the previous wrapper wrote.
    // Sequence numbers must stay monotonic across the restart, not restart
    // at 1: the relay's rotation dedup is the SET of sequences it actually
    // sent (round-14 — never a max frontier), and a reset sequence that
    // collides with a set member is silently suppressed as an apparent
    // rotation replay. Resume above the highest sequence in BOTH the
    // bounded spool-tail scan and the sequence sidecar: direct workload
    // appends can push every genuine frame out of the scan window, but
    // the sidecar records the last sequence this wrapper issued.
    let tail_start = initial_spool_sequence(&mut spool)?;
    let sidecar_path = sequence_sidecar_path(&logs.spool_path);
    let mut sequence_sidecar = open_sequence_sidecar(&sidecar_path);
    let sidecar_last = sequence_sidecar.as_mut().and_then(read_sequence_sidecar);
    let sequence_start = resume_sequence(tail_start, sidecar_last);
    let spool = Arc::new(Mutex::new(spool));
    let sequence_sidecar = Arc::new(Mutex::new(sequence_sidecar));
    let sequence = Arc::new(AtomicU64::new(sequence_start));
    let mut child = encrypted_logs_child_command(&program, &args)
        .spawn()
        .map_err(|err| {
            format!(
                "failed to spawn {} under encrypted log wrapper: {err}",
                PathBuf::from(&program).display()
            )
        })?;
    let child_pid = i32::try_from(child.id()).map_err(|_| "child PID exceeds i32".to_string())?;
    CHILD_PID.store(child_pid, Ordering::Release);
    let pending = PENDING_SIGNAL.swap(0, Ordering::AcqRel);
    if pending != 0 {
        forward_signal_to_child(child_pid, pending);
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "child stdout was not captured".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "child stderr was not captured".to_string())?;
    let stdout_thread = spawn_log_forwarder(
        stdout,
        "stdout",
        logs.clone(),
        Arc::clone(&spool),
        Arc::clone(&sequence),
        Arc::clone(&sequence_sidecar),
    );
    let stderr_thread = spawn_log_forwarder(
        stderr,
        "stderr",
        logs,
        Arc::clone(&spool),
        Arc::clone(&sequence),
        sequence_sidecar,
    );

    let status = match child.wait() {
        Ok(status) => status,
        Err(err) => {
            // The child may already have written. Flush before surfacing the
            // wait error so those pages are not left for VM teardown.
            flush_guest_page_cache();
            return Err(format!("failed to wait for encrypted log child: {err}"));
        }
    };
    CHILD_PID.store(0, Ordering::Release);
    for result in [stdout_thread.join(), stderr_thread.join()] {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => eprintln!("enclava-wait-exec encrypted log forwarding failed: {err}"),
            Err(_) => eprintln!("enclava-wait-exec encrypted log forwarding panicked"),
        }
    }
    // The child has stopped writing. Flush before we exit: enclava-init
    // may already have synced, and this child's shutdown writes would
    // otherwise sit in the guest page cache until the VM is destroyed.
    Ok(exit_code_after_guest_flush(status, flush_guest_page_cache))
}

/// Flush the shared Kata guest page cache. Process exit does not write it
/// back, and VM teardown discards it — the same failure as a pod delete
/// with no guest `sync`.
fn flush_guest_page_cache() {
    // SAFETY: sync(2) takes no arguments. It writes every dirty page on
    // this kernel, including the workload's persistent-home cache.
    unsafe { nix::libc::sync() };
    // Dev/test-only observable (same trust class as the other env
    // overrides: honored exclusively in non-prod-strict builds): append a
    // line AFTER sync(2) returns so integration tests can prove the
    // production exit path actually flushed. Best-effort; never affects
    // the flush itself.
    if let Some(marker) = flush_proof_path()
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&marker)
    {
        let _ = writeln!(file, "synced");
    }
}

/// Path of the dev-build flush proof marker (`ENCLAVA_FLUSH_PROOF_FILE`).
/// Prod-strict binds operational behavior to compiled behavior only, so
/// the override resolves to `None` there (`env_override`).
fn flush_proof_path() -> Option<PathBuf> {
    env_override("ENCLAVA_FLUSH_PROOF_FILE").map(PathBuf::from)
}

/// The flush runs before the exit code is returned so a caller cannot
/// observe child completion without having synced.
fn exit_code_after_guest_flush(status: std::process::ExitStatus, flush: impl FnOnce()) -> i32 {
    flush();
    status.code().unwrap_or(1)
}

fn install_signal_forwarding() -> Result<(), String> {
    let action = SigAction::new(
        SigHandler::Handler(handle_termination_signal),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    for signal in TERMINATION_SIGNALS {
        // SAFETY: the handler only performs lock-free atomic operations and kill(2).
        unsafe { sigaction(signal, &action) }
            .map_err(|err| format!("failed to register {signal:?} handler: {err}"))?;
    }
    Ok(())
}

extern "C" fn handle_termination_signal(signal: i32) {
    let child_pid = CHILD_PID.load(Ordering::Acquire);
    if child_pid == 0 {
        PENDING_SIGNAL.store(signal, Ordering::Release);
    } else {
        forward_signal_to_child(child_pid, signal);
    }
}

fn forward_signal_to_child(child_pid: i32, signal: i32) {
    // SAFETY: kill(2) is async-signal-safe and child_pid is a spawned child process.
    unsafe {
        nix::libc::kill(child_pid, signal);
    }
}

fn open_log_spool(path: &Path) -> Result<File, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create log spool dir {}: {err}", parent.display()))?;
    }
    // read+append: appends position writes at end-of-file, while the read
    // side lets the rotation path retain the newest frames in place.
    // S_ISREG check (round-19 self-check Critical): the logs dir is
    // group-writable by the workload, so a compromised workload could
    // replace the spool path with a FIFO (rename race or direct swap). An
    // O_RDWR|O_CREAT open of a FIFO does not block — the hang lands on
    // the next write once the pipe buffer fills, under the spool mutex.
    // Refusing non-regular files here keeps the forwarder on its old
    // (unlinked) inode: rotation retries, logs stay lossless-visible.
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o640)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            format!(
                "failed to open encrypted log spool {}: {err}",
                path.display()
            )
        })?;
    let meta = file
        .metadata()
        .map_err(|err| format!("stat encrypted log spool {}: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "encrypted log spool {} is not a regular file",
            path.display()
        ));
    }
    Ok(file)
}

/// Remove the rotation temps an earlier wrapper left beside this spool.
///
/// What is removed: regular files in the spool's directory (a symlink or
/// anything else stays) whose name is this spool's file name,
/// `<container>-<recipient digest>.jsonl`, followed by one of the two suffixes
/// the rotation generates, `.rotate.<8 hex digits>` or
/// `.rotate.<pid>-<nanos>` (see `is_log_rotation_temp_name`). The spool, its
/// `.seq` sidecar, and the temps of other containers or of another recipient
/// key are not touched here.
///
/// When: once per wrapper start, only with encrypted logs, before the spool is
/// opened and before the workload is spawned, so before this process rotates.
///
/// Why it is safe: a temp is left when a wrapper stops between creating it and
/// renaming it over the spool (up to `LOG_SPOOL_KEEP_BYTES` each). It only
/// copies the tail of the spool, which the rename would have replaced and
/// which is therefore still in the spool, and nothing reads a temp. If one
/// were still in use, only that rotation would fail (the inode check before
/// the rename) and be retried later. Best-effort and silent: a failure never
/// stops the workload from starting. enclava-init also removes such temps at
/// boot, for the state-bound spool only and of every recipient key.
fn remove_leftover_rotation_temps(spool_path: &Path) {
    let (Some(dir), Some(name)) = (spool_path.parent(), spool_path.file_name()) else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        // Regular files only: `file_type` does not follow a symlink.
        if is_log_rotation_temp_name(
            entry.file_name().as_encoded_bytes(),
            name.as_encoded_bytes(),
        ) && entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Sidecar holding the last sequence this wrapper issued, next to the
/// spool (`<spool>.seq`). The bounded startup tail scan cannot see genuine
/// frames a workload buried under direct appends, so resume also consults
/// this record (cap#290 round-3 review). It lives in the same
/// workload-writable directory, so it is a resume hint, never trust
/// material: opens are O_NOFOLLOW, non-regular entries are ignored, and
/// every failure is best-effort (the tail scan alone still resumes).
fn sequence_sidecar_path(spool_path: &Path) -> PathBuf {
    let mut path = spool_path.as_os_str().to_owned();
    path.push(".seq");
    PathBuf::from(path)
}

fn open_sequence_sidecar(path: &Path) -> Option<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o640)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    match file.metadata() {
        Ok(meta) if meta.is_file() => Some(file),
        _ => None,
    }
}

fn read_sequence_sidecar(file: &mut File) -> Option<u64> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = Vec::new();
    Read::by_ref(file).take(32).read_to_end(&mut buf).ok()?;
    String::from_utf8_lossy(&buf).trim().parse::<u64>().ok()
}

fn persist_sequence_sidecar(file: &mut File, sequence: u64) -> io::Result<()> {
    let record = format!("{sequence}\n");
    file.write_all_at(record.as_bytes(), 0)?;
    file.set_len(record.len() as u64)
}

/// Resume point across a restart: above both the tail scan and the last
/// sidecar-recorded issued sequence, with the same wrap reserve the scan
/// applies (a forged sidecar near u64::MAX merely loses headroom).
fn resume_sequence(tail_scan_start: u64, sidecar_last: Option<u64>) -> u64 {
    const WRAP_RESERVE: u64 = 65_536;
    let sidecar_start = sidecar_last
        .map(|last| last.saturating_add(1).min(u64::MAX - WRAP_RESERVE))
        .unwrap_or(1);
    tail_scan_start.max(sidecar_start)
}

/// Highest frame sequence present in the surviving spool tail, plus one.
/// Called once at wrapper startup so a restarted process resumes sequence
/// numbers ABOVE everything the previous process wrote (the spool survives
/// container restarts and, under the state bind, pod replacement; the
/// relay's rotation dedup would drop post-restart frames whose reset
/// sequences land at or below its retained frontier). A writer-produced
/// spool is bounded by the rotation threshold, but the directory is
/// workload-writable and a retained file can be grown far past it by
/// direct writes, so the scan itself is TOTAL-bounded to the last
/// `LOG_SPOOL_ROTATE_BYTES + MAX_SPOOL_LINE_BYTES` (cap#290 round-3
/// review): writer sequences are monotonic, so the maximum lives in that
/// tail; a forged sequence in the discarded head can at worst be ignored.
/// The spool directory is workload-writable, so the scan is over
/// attacker-influenced content: a forged `{"sequence":u64::MAX}` line must
/// not wrap the resumed counter to 0 (round-14 self-check Critical), so
/// the resume point is wrap-guarded with a small reserve below u64::MAX
/// that a legitimate monotonic writer can never reach (round-17 review
/// P2: the earlier u32::MAX ceiling wrongly LOWERED the resume point of
/// a long-lived workload past u32::MAX real frames, re-using sequence
/// numbers still resident in the relay's dedup set).
///
/// The scan is per-record BOUNDED (round-15 review P2):
/// `BufRead::lines()` buffers a complete record with no size limit, so a
/// newline-free or malformed record left in the workload-writable spool
/// before the container restarted became one String allocation as large as
/// the whole volume (4 GiB) — before the child even spawned — and on a
/// constrained app container that is a persistent wrapper OOM/restart loop
/// while the same spool remains. Records are now read through a capped
/// reader (MAX_SPOOL_LINE_BYTES), without buffering oversized records whole.
/// An incomplete EOF is removed before new appends; the relay withholds such
/// fragments, so they cannot have been delivered or advance its sequence frontier.
fn initial_spool_sequence(spool: &mut File) -> Result<u64, String> {
    const MAX_STARTUP_SCAN_BYTES: u64 = LOG_SPOOL_ROTATE_BYTES + MAX_SPOOL_LINE_BYTES;
    let len = spool
        .metadata()
        .map_err(|err| format!("failed to stat log spool for sequence scan: {err}"))?
        .len();
    let scan_start = len.saturating_sub(MAX_STARTUP_SCAN_BYTES);
    // When the window opens mid-record, the first record read is a
    // fragment: discard it rather than let a crafted suffix parse as a
    // frame. The byte before the window tells us whether we are aligned.
    let mut discard_first_record = false;
    if scan_start > 0 {
        spool
            .seek(SeekFrom::Start(scan_start - 1))
            .map_err(|err| format!("failed to seek log spool for sequence scan: {err}"))?;
        let mut prev = [0u8; 1];
        spool
            .read_exact(&mut prev)
            .map_err(|err| format!("failed to read log spool for sequence scan: {err}"))?;
        discard_first_record = prev[0] != b'\n';
    }
    spool
        .seek(SeekFrom::Start(scan_start))
        .map_err(|err| format!("failed to seek log spool for sequence scan: {err}"))?;
    let read_err = |err: io::Error| format!("failed to read log spool for sequence scan: {err}");
    let mut max_sequence = 0u64;
    let mut reader = BufReader::new(&mut *spool);
    let mut line: Vec<u8> = Vec::new();
    let mut read_offset = scan_start;
    let mut complete_offset = 0;
    loop {
        line.clear();
        // Bounded per-record read: the take cap is one past
        // MAX_SPOOL_LINE_BYTES so a record of exactly that many content
        // bytes plus its newline stays in-bounds.
        let n = reader
            .by_ref()
            .take(MAX_SPOOL_LINE_BYTES + 1)
            .read_until(b'\n', &mut line)
            .map_err(read_err)?;
        if n == 0 {
            break;
        }
        read_offset += n as u64;
        if !line.ends_with(b"\n") {
            if (n as u64) < MAX_SPOOL_LINE_BYTES + 1 {
                // Incomplete trailing record (writer mid-append when the
                // previous wrapper exited): skipped like a non-frame line.
                // It cannot have been delivered by the relay — in-flight
                // fragments are withheld — so its sequence cannot poison
                // any frontier and need not steer the resume point.
                break;
            }
            // Oversized record: consume-and-discard the REST of it without
            // buffering — it cannot be a writer-produced frame. The scan
            // resumes at the next record.
            let mut terminated = false;
            while !terminated {
                let available = reader.fill_buf().map_err(read_err)?;
                if available.is_empty() {
                    break;
                }
                match available.iter().position(|&b| b == b'\n') {
                    Some(i) => {
                        reader.consume(i + 1);
                        read_offset += (i + 1) as u64;
                        terminated = true;
                    }
                    None => {
                        let m = available.len();
                        reader.consume(m);
                        read_offset += m as u64;
                    }
                }
            }
            if !terminated {
                // EOF mid-oversized-record: incomplete tail, skip.
                break;
            }
            complete_offset = read_offset;
            discard_first_record = false;
            continue;
        }
        complete_offset = read_offset;
        if discard_first_record {
            discard_first_record = false;
            continue;
        }
        // Complete record INCLUDING its terminating newline. Strip the
        // terminators exactly like `BufRead::lines()` did (LF, or CRLF).
        let mut content = &line[..line.len() - 1];
        if content.ends_with(b"\r") {
            content = &content[..content.len() - 1];
        }
        if let Ok(frame) =
            serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(content))
            && let Some(sequence) = frame.get("sequence").and_then(|s| s.as_u64())
            && sequence > max_sequence
        {
            max_sequence = sequence;
        }
    }
    drop(reader);
    if complete_offset < read_offset && (complete_offset > 0 || scan_start == 0) {
        // A torn EOF must not become a prefix of the first frame after restart.
        spool
            .set_len(complete_offset)
            .map_err(|err| format!("failed to discard incomplete log spool tail: {err}"))?;
    }
    // Wrap guard before +1: a forged sequence adjacent to u64::MAX must
    // not wrap the counter to 0, which would make every post-restart
    // frame replay-suppressed (the old frontier dedup) or duplicate
    // earlier sequence numbers. Round-17 review P2 (Codex): the OLD clamp
    // (`min(u32::MAX)`) also LOWERED the resume point of a legitimately
    // long-lived workload past u32::MAX real frames back down to
    // u32::MAX + 1 — those re-used sequence numbers were still resident
    // in the relay's DeliveredSequences dedup set (capacity 65,536,
    // FIFO-evicted), so up to 65,536 live frames were silently suppressed
    // as apparent rotation replays after a restart. Only wrap-adjacent
    // values are clamped now: the reserve matches the relay's dedup
    // window (DELIVERED_SET_CAP), a legitimate monotonic writer can never
    // reach it (u64::MAX frames is unreachable), and a forged near-MAX
    // sequence merely loses headroom it never owned.
    const SEQUENCE_RESUME_WRAP_RESERVE: u64 = 65_536;
    Ok(max_sequence
        .saturating_add(1)
        .min(u64::MAX - SEQUENCE_RESUME_WRAP_RESERVE))
}

fn spawn_log_forwarder<R>(
    reader: R,
    stream: &'static str,
    logs: EncryptedLogConfig,
    spool: Arc<Mutex<File>>,
    sequence: Arc<AtomicU64>,
    sequence_sidecar: Arc<Mutex<Option<File>>>,
) -> thread::JoinHandle<Result<(), String>>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        forward_encrypted_logs(reader, stream, &logs, &spool, &sequence, &sequence_sidecar)
    })
}

/// Allocate the next log-frame sequence without ever WRAPPING (round-18
/// self-check Warning). `AtomicU64::fetch_add` wraps to 0 at the top of the
/// sequence space: with a forged `{"sequence":u64::MAX}` line in the
/// workload-writable spool the wrap-reserved resume point sits 65,537
/// frames below the top, and the old allocator would then wrap and
/// re-issue numbers the relay's dedup set can still hold (silently
/// suppressing real frames) or that collide with pre-restart frames
/// (duplicates). Saturation makes exhaustion an EXPLICIT logged drop — the
/// same policy as a spool write failure — and the caller keeps draining
/// the child pipe. The top value `u64::MAX` is deliberately never issued:
/// it is the forgery sentinel and has no room for a monotonic successor. A
/// legitimate writer cannot approach the top (~584 billion years at 1,000
/// frames/s), so the only path to exhaustion is self-inflicted forgery.
fn next_sequence(counter: &AtomicU64) -> Option<u64> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current == u64::MAX {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(previous) => return Some(previous),
            Err(observed) => current = observed,
        }
    }
}

fn forward_encrypted_logs<R>(
    reader: R,
    stream: &'static str,
    logs: &EncryptedLogConfig,
    spool: &Arc<Mutex<File>>,
    sequence: &AtomicU64,
    sequence_sidecar: &Arc<Mutex<Option<File>>>,
) -> Result<(), String>
where
    R: Read,
{
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut dropped_frames: u64 = 0;
    let mut exhausted_frames: u64 = 0;
    // Round-12: carries a lone `\r` peeked at the cap boundary whose `\n`
    // had not yet arrived (pipes may split the CRLF terminator across
    // writes) — see `read_capped_record`.
    let mut pending_cr = false;
    loop {
        buf.clear();
        let record = read_capped_record(&mut reader, &mut buf, &mut pending_cr)
            .map_err(|err| format!("failed to read child {stream}: {err}"))?;
        if record.terminator_only {
            // The previous capped chunk's boundary CRLF was resolved here,
            // or its parked boundary CR turned out to be the historical
            // trailing-CR cleanup byte at EOF: its record was already
            // framed and appended — just read on.
            continue;
        }
        if record.len == 0 {
            return Ok(());
        }
        // Strip CR/LF line terminators only from records that actually ended
        // at a newline (or at EOF, preserving the historical cleanup): an
        // artificially capped chunk that happens to end in `\r` carries
        // record content, not a terminator — stripping it would corrupt the
        // encrypted plaintext of the reassembled record.
        if !record.capped {
            while buf.ends_with(b"\n") || buf.ends_with(b"\r") {
                buf.pop();
            }
        }
        // Genuine blank records (a lone `\n`, or `\r\n`) survive the strip as
        // an empty buffer and MUST still be encrypted and appended — they are
        // real log entries the previous implementation preserved. The only
        // other historical source of an empty buffer, the synthetic
        // newline-only read after an exact capped-boundary chunk, can no
        // longer occur: read_capped_record consumes that newline itself.
        // Allocate the sequence number while HOLDING the spool mutex and
        // only after acquiring it: encrypt_log_frame runs here, inside the
        // lock, so a faster forwarder cannot reserve a higher sequence,
        // lose the CPU to its peer, and let the lower sequence reach the
        // spool second. File order therefore always equals sequence order,
        // which the relay's rotation-resync dedup relies on: sent
        // sequences are a SET (round-14 self-check — never a max
        // frontier), and set membership only matches replayed lines to
        // their originals when spool position orders sequences.
        let mut spool = spool
            .lock()
            .map_err(|_| "encrypted log spool lock poisoned".to_string())?;
        // Sequence exhaustion (round-18 self-check Warning): drop the frame
        // EXPLICITLY rather than let the allocator wrap to 0 and re-issue
        // sequences — counted and logged like a spool write failure below.
        let Some(sequence_number) = next_sequence(sequence) else {
            exhausted_frames += 1;
            if exhausted_frames == 1 || exhausted_frames.is_multiple_of(1000) {
                eprintln!(
                    "enclava-wait-exec: encrypted log sequence space exhausted, dropping \
                     {stream} frame ({exhausted_frames} frames dropped so far)"
                );
            }
            continue;
        };
        let frame = encrypt_log_frame(
            &logs.recipient,
            &logs.context,
            sequence_number,
            stream,
            &logs.container,
            Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            &buf,
        )
        .map_err(|err| format!("failed to encrypt child {stream} log frame: {err}"))?;
        let line = serde_json::to_vec(&frame)
            .map_err(|err| format!("failed to encode encrypted log frame: {err}"))?;
        // Rotate BEFORE writing, projected against the encoded frame length:
        // records are capped (see MAX_LOG_RECORD_BYTES), so the spool never
        // grows past the rotate threshold between checks and a single frame
        // can never outrun the headroom below the emptyDir cap. Best-effort
        // by design — a rotation failure is logged and skipped so the
        // forwarding thread keeps draining the child's pipe.
        if let Err(err) =
            rotate_spool_if_needed(&mut spool, line.len() as u64 + 1, &logs.spool_path)
        {
            eprintln!("enclava-wait-exec: log spool rotation failed: {err}");
        }
        // A spool write failure (e.g. a transient ENOSPC against the volume
        // cap) must not terminate the forwarding thread either: exiting here
        // closes the child's pipe and exposes a healthy workload to SIGPIPE.
        // Drop the frame instead and keep draining; report the first failure
        // and then every 1000th dropped frame so persistent loss is visible.
        // Use a single atomic write (line + newline) to avoid partial-frame
        // corruption: if the write succeeds, both frame and newline are on disk;
        // if it fails, neither is, so the log stream stays valid NDJSON.
        let mut frame_with_newline = line;
        frame_with_newline.push(b'\n');
        // A single write_all is not transactional: a short write followed by
        // an error (e.g. ENOSPC) can leave a frame prefix on disk. Snapshot
        // the pre-write file length from the inode (NOT stream_position():
        // the spool is O_APPEND and rotation reopens the handle, so the fd's
        // cached offset can be stale relative to end-of-file) and truncate
        // back to it on any write/flush failure, so the spool never carries
        // a partial NDJSON line that the next successful append would extend
        // into a permanently malformed record.
        let pre_write_len = spool.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        match spool
            .write_all(&frame_with_newline)
            .and_then(|_| spool.flush())
        {
            Ok(()) => {
                // Best-effort: record the issued sequence so a restart
                // resumes above it even if direct appends later bury this
                // frame outside the bounded startup scan window.
                if let Ok(mut sidecar) = sequence_sidecar.lock()
                    && let Some(file) = sidecar.as_mut()
                    && persist_sequence_sidecar(file, sequence_number).is_err()
                {
                    *sidecar = None;
                }
            }
            Err(err) => {
                if spool.set_len(pre_write_len).is_ok() {
                    let _ = spool.seek(SeekFrom::Start(pre_write_len));
                }
                dropped_frames += 1;
                if dropped_frames == 1 || dropped_frames.is_multiple_of(1000) {
                    eprintln!(
                        "enclava-wait-exec: encrypted log spool write failed \
                         ({dropped_frames} frames dropped so far): {err}"
                    );
                }
            }
        }
    }
}

/// One input record (or capped chunk of one) returned by `read_capped_record`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CappedRecord {
    /// Bytes buffered into `buf` for this record/chunk.
    len: usize,
    /// True when the chunk was cut at `MAX_LOG_RECORD_BYTES` before any
    /// newline was seen — the record continues in the next chunk, so its
    /// final byte is record content, not a line terminator. A chunk whose
    /// boundary terminator was consumed by the reader is also reported
    /// `capped` (the terminator is already gone; the caller must not
    /// strip payload bytes).
    capped: bool,
    /// True when this call produced no record bytes because it only
    /// resolved a parked boundary CR into a consumed terminator (see
    /// `pending_cr`): the terminated record was already returned by the
    /// previous call, so the caller must just call again. Distinct from
    /// EOF, which also returns `len == 0`.
    terminator_only: bool,
}

/// Read one input record from the child, capped at
/// `MAX_LOG_RECORD_BYTES`: a longer line is returned as consecutive
/// chunks (each without a trailing newline except the final chunk), which
/// the caller frames separately — same stream, consecutive sequence
/// numbers, order preserved, no data dropped. The cap bounds both the
/// wrapper's memory and the largest frame the spool can ever see.
/// Implemented via fill_buf/consume rather than `Take::read_until` so the
/// cap boundary is exact (no byte duplication or loss at the limit).
///
/// `pending_cr` carries split-terminator state ACROSS calls (round-12):
/// pipes may deliver the `\r` of a record's CRLF terminator in a
/// different write/fill_buf window than its `\n`. When a chunk fills to
/// exactly the cap and the boundary peek exposes ONLY a lone `\r`, that
/// byte is consumed from the reader and parked in `pending_cr`; the next
/// call resolves it — `\n` next means the pair was the record's
/// terminator (consumed, nothing returned), anything else means the `\r`
/// was record content (round-5) and is prepended to the next chunk, and
/// EOF means the historical trailing-CR cleanup byte — already excluded
/// from the framed capped chunk — and is discarded with no record
/// (round-16 self-check P2).
fn read_capped_record<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    pending_cr: &mut bool,
) -> std::io::Result<CappedRecord> {
    buf.clear();
    // Round-12: resolve a CR parked at the previous call's cap boundary.
    // It was already consumed from the reader, so decide from the next
    // visible byte only: `\n` next means the pair was the record's
    // terminator (consumed, nothing returned), a non-LF byte means the
    // `\r` was record content (round-5) and is prepended to the next chunk,
    // and EOF means the historical trailing-CR cleanup byte (discarded —
    // round-16 self-check P2).
    if *pending_cr {
        *pending_cr = false;
        let peek = reader.fill_buf()?;
        if peek.is_empty() {
            // EOF right after the parked CR (round-16 self-check P2): the
            // capped chunk that parked it has already been framed WITHOUT
            // this byte, and a trailing CR at EOF is exactly the historical
            // cleanup case (one record, trailing CR stripped). Returning
            // the parked byte as a record here produced a CR-only final
            // record that the caller's strip emptied and then encrypted —
            // a fabricated blank frame after every cap-boundary record
            // whose stream ended on a lone CR. Discard it: no record, just
            // read on to the EOF return.
            return Ok(CappedRecord {
                len: 0,
                capped: false,
                terminator_only: true,
            });
        }
        if let Some(b'\n') = peek.first() {
            reader.consume(1);
            // The parked `\r` plus this `\n` were the capped record's
            // terminator. That record was returned by the previous call
            // (as a capped chunk that has already been framed and
            // appended); the terminator is consumed here with no record
            // bytes — signal the caller to just read on.
            return Ok(CappedRecord {
                len: 0,
                capped: false,
                terminator_only: true,
            });
        }
        // EOF or a non-LF byte: the parked `\r` was record CONTENT.
        // Prepend it so the chunk below starts with it.
        buf.push(b'\r');
    }
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(CappedRecord {
                len: buf.len(),
                capped: false,
                terminator_only: false,
            });
        }
        let remaining = MAX_LOG_RECORD_BYTES - buf.len();
        let search = &available[..available.len().min(remaining)];
        match search.iter().position(|&b| b == b'\n') {
            Some(i) => {
                buf.extend_from_slice(&search[..=i]);
                reader.consume(i + 1);
                return Ok(CappedRecord {
                    len: buf.len(),
                    capped: false,
                    terminator_only: false,
                });
            }
            None => {
                buf.extend_from_slice(search);
                let n = search.len();
                reader.consume(n);
                if buf.len() == MAX_LOG_RECORD_BYTES {
                    // If the record's terminator lands EXACTLY at the cap
                    // boundary, consume it here instead of letting the
                    // next call return it as a lone-terminator record: the
                    // caller's terminator strip would leave an empty
                    // plaintext that still gets encrypted and appended,
                    // fabricating an empty log frame after every record
                    // whose length is an exact multiple of the cap. Both
                    // terminator forms are recognized — `\n` and `\r\n`
                    // (round-11). Consuming the boundary terminator keeps
                    // the chunk marked `capped` (its last byte is record
                    // content, not a terminator — the round-5 strip
                    // protection), because the caller's strip-all-CR/LF
                    // would otherwise eat a legitimate content `\r` that
                    // happens to sit at payload position cap-1 (latent
                    // hazard in the round-11 shape). At EOF there is no
                    // terminator to consume and the chunk also stays
                    // `capped`. A lone `\r` with NO following byte yet is
                    // undecidable (round-12): consume it and park it in
                    // `pending_cr` for the next call to resolve.
                    let peek = reader.fill_buf()?;
                    match peek.first() {
                        Some(b'\n') => {
                            reader.consume(1);
                            // Round-13 review P2: a CRLF-terminated record
                            // with exactly cap-1 payload bytes fills the
                            // buffer with the terminator's `\r` (the `\n`
                            // sits just past the cap window). The buffered
                            // `\r` plus this consumed `\n` IS the two-byte
                            // terminator — pop exactly that one byte,
                            // matching what the short-record path's strip
                            // does at every other record length. A content
                            // `\r` ADJACENT to the terminator's CR (a
                            // buffered `\r\r` before this LF) keeps its
                            // content byte: only the terminator's CR goes,
                            // the same content-preservation policy the
                            // consume-`\r\n` arm below applies to a
                            // payload-ending CR (round-5/round-12).
                            // (`\rX` content is untouched — that case
                            // never reaches this arm: the `\r` would be
                            // followed by `X`, not `\n`.)
                            if buf.last() == Some(&b'\r') {
                                buf.pop();
                            }
                        }
                        Some(b'\r') if peek.get(1) == Some(&b'\n') => {
                            reader.consume(2);
                        }
                        Some(b'\r') if peek.len() == 1 => {
                            reader.consume(1);
                            *pending_cr = true;
                        }
                        _ => {}
                    }
                    return Ok(CappedRecord {
                        len: buf.len(),
                        capped: true,
                        terminator_only: false,
                    });
                }
            }
        }
    }
}

/// Bound the encrypted log spool: rotate when the current length plus the
/// incoming encoded frame would exceed `LOG_SPOOL_ROTATE_BYTES`, retaining
/// only the last `LOG_SPOOL_KEEP_BYTES` of frames. Rotation writes the
/// retained tail to a sibling temp file and atomically renames it over the
/// spool path, so the spool always becomes a NEW inode and readers never
/// observe a half-truncated file: the relay's `follow_spool` tracks the
/// file identity (dev/ino) and restarts from offset 0 when it changes
/// (with `len < offset` kept as a belt-and-braces fallback), and `tail_lines`
/// reads the last MAX_TAIL_BYTES by path regardless. The caller holds the
/// spool mutex, and the handle is reopened onto the new inode in-place, so
/// the check-rotate-rename sequence is race-free for both forwarders.
/// Rotation is best-effort: failures are logged by the caller and never
/// terminate the forwarding threads, which keep draining the child pipes.
/// If the reopen fails after a successful rename, the old handle keeps
/// absorbing appends on the unlinked inode and the next call retries —
/// writes stay lossless-visible once a reopen succeeds.
/// A fresh name for a rotation temp of `spool_path`: 32 random bits from
/// /dev/urandom per attempt, falling back to pid + nanos if the read fails
/// (create_new still enforces exclusivity, with retry on collision). Only
/// uniqueness and unpredictability matter. The formats are shared with the
/// cleanup of leftovers, here and in enclava-init.
fn rotation_temp_path(spool_path: &Path) -> PathBuf {
    let spool = spool_path.display().to_string();
    let mut buf = [0u8; 4];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf))
        .is_ok();
    PathBuf::from(if ok {
        log_rotation_temp_name(&spool, buf)
    } else {
        log_rotation_fallback_temp_name(&spool, process::id(), monotonic_nanos())
    })
}

/// Monotonic-ish nanosecond timestamp for the urandom-failure fallback.
fn monotonic_nanos() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_BEFORE_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn rotate_spool_if_needed(spool: &mut File, incoming: u64, path: &Path) -> std::io::Result<()> {
    let len = spool.metadata()?.len();
    if len + incoming <= LOG_SPOOL_ROTATE_BYTES {
        return Ok(());
    }
    // Copy the retained tail to a scratch buffer from the old inode, then
    // atomically swap the spool to a fresh inode carrying only that tail.
    let keep_from = len.saturating_sub(LOG_SPOOL_KEEP_BYTES);
    let mut retain_buf = Vec::new();
    spool.seek(SeekFrom::Start(keep_from))?;
    // Bounded retention read (round-19 review P2): never read past the
    // sampled `len`. The workload shares the group-writable logs volume and
    // can append directly to the spool inode while rotation runs; an
    // unbounded read_to_end would keep consuming those bytes (allocating
    // up to the 4 GiB volume cap) while the spool mutex is held, starving
    // both forwarders and eventually blocking the child's stdout/stderr.
    // Only the snapshot that existed when `len` was sampled is retained.
    Read::by_ref(spool)
        .take(len - keep_from)
        .read_to_end(&mut retain_buf)?;
    // Align the retained window to the next frame boundary: rotation can
    // start mid-line, and the relay's tail_lines only discards a partial
    // first line when its read offset is nonzero.
    if keep_from > 0 {
        if let Some(nl) = retain_buf.iter().position(|b| *b == b'\n') {
            retain_buf.drain(..=nl);
        } else {
            // No newline in the retained window (one gigantic frame);
            // dropping it entirely is the only safe truncation point.
            retain_buf.clear();
        }
    }
    // Fresh randomized exclusive temp name (round-19 review P2): the logs
    // directory is group-writable by the workload, so a compromised
    // workload could race the old predictable `<spool>.rotate.<pid>` path —
    // re-creating a FIFO between the remove_file and the open. Unlike the
    // symlink case (guarded by O_NOFOLLOW), opening a FIFO with no reader
    // BLOCKS indefinitely while the spool mutex is held, hanging both
    // forwarders and the workload's stdout/stderr. A randomized
    // create_new (O_EXCL) name cannot be pre-planted: the workload cannot
    // guess it, and any collision (astronomically unlikely) retries with a
    // fresh name.
    let mut rotate_tmp: Option<(PathBuf, File)> = None;
    for _ in 0..8 {
        let candidate = rotation_temp_path(path);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o640)
            .custom_flags(O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(mut tmp) => {
                if let Err(err) = tmp.write_all(&retain_buf).and_then(|()| tmp.sync_all()) {
                    // Don't leak the half-written temp on failure.
                    drop(tmp);
                    let _ = fs::remove_file(&candidate);
                    return Err(err);
                }
                rotate_tmp = Some((candidate, tmp));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let (rotate_tmp, tmp) =
        rotate_tmp.ok_or_else(|| io::Error::other("rotation temp name collisions exhausted"))?;
    // Inode-identity guard (round-19 self-check Critical): the temp's NAME
    // is visible in the group-writable dir while it is written, and the
    // workload shares our uid — it can unlink the temp and park a FIFO (or
    // its own file) at the name between our write and the rename. Renaming
    // by path would then install the impostor as the spool. fstat the fd
    // we hold (it still points at OUR inode even if the name was swapped)
    // and stat the path: they must agree on dev+ino, else the name no
    // longer refers to our temp — abort (the leaked temp is inert; later
    // rotations use fresh names) and let the next rotation call retry.
    // The fd staying open also keeps our inode alive across the rename.
    // Stands in for a kill here: the temp is written and never renamed.
    #[cfg(test)]
    if INTERRUPT_BEFORE_RENAME.take() {
        return Err(io::Error::other("rotation interrupted by test"));
    }
    use std::os::unix::fs::MetadataExt as _;
    let fd_meta = tmp.metadata()?;
    let path_meta = fs::metadata(&rotate_tmp).map_err(|err| {
        io::Error::other(format!(
            "rotation temp {} disappeared before rename: {err}",
            rotate_tmp.display()
        ))
    })?;
    if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
        return Err(io::Error::other(format!(
            "rotation temp {} was replaced before rename (dev/ino mismatch) — aborting rotation",
            rotate_tmp.display()
        )));
    }
    drop(tmp);
    fs::rename(&rotate_tmp, path)?;
    // Reopen the spool path so subsequent appends land on the new inode.
    // An error here leaves the old handle appending to the unlinked inode —
    // visible to no reader, but safe (no pipe close); the next rotation
    // call retries the swap.
    *spool = open_log_spool(path)
        .map_err(|message| io::Error::other(format!("spool reopen after rotation: {message}")))?;
    Ok(())
}

fn signal_started(started_dir: &Path, name: &str) -> Result<(), String> {
    prepare_started_dir(started_dir)?;
    let sentinel = started_dir.join(name);
    if let Ok(metadata) = fs::symlink_metadata(&sentinel)
        && metadata.file_type().is_symlink()
    {
        return Err(format!(
            "sentinel {} must not be a symlink",
            sentinel.display()
        ));
    }
    let body = sentinel_record(name)?;
    // 0o600 (#137): the started dir is group-writable (0o2770) so sibling
    // containers can create their own sentinels; the sentinel itself must
    // stay owner-writable only, or a same-group process could overwrite
    // another container's record.
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&sentinel)
        .map_err(|err| format!("failed to write sentinel {}: {err}", sentinel.display()))?;
    // Normalize ownership to the writer's own uid:gid (#137). The started
    // dir is setgid, so a fresh file inherits the directory's group; the
    // reader (enclava-init) validates the sentinel's owner gid against the
    // container's expected identity, and this fchown is what makes that
    // hold for every writer. fd-based, so it cannot be redirected by a
    // path race. Note: chowning to the process's own ids is permitted for
    // a fresh or self-owned inode; a pre-created inode owned by another
    // uid fails with EPERM here, which is the safe outcome (#175 review).
    let (uid, gid) = current_uid_gid()?;
    // SAFETY: plain libc wrappers around the process's own ids and an
    // owned fd; no path traversal is involved.
    unsafe {
        if nix::libc::fchown(
            file.as_raw_fd(),
            uid as nix::libc::uid_t,
            gid as nix::libc::gid_t,
        ) != 0
        {
            return Err(format!(
                "failed to own sentinel {}: {}",
                sentinel.display(),
                std::io::Error::last_os_error()
            ));
        }
        // `.mode(0o600)` above only applies when the file is created; a
        // reused inode (container restart with the dir still present)
        // keeps its previous mode. fchmod the fd so the owner-only
        // invariant holds on reopen too (#175 review).
        if nix::libc::fchmod(file.as_raw_fd(), 0o600) != 0 {
            return Err(format!(
                "failed to set sentinel {} mode: {}",
                sentinel.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    use std::io::Write;
    file.write_all(body.as_bytes())
        .map_err(|err| format!("failed to write sentinel {}: {err}", sentinel.display()))?;
    Ok(())
}

fn prepare_started_dir(started_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(started_dir).map_err(|err| {
        format!(
            "failed to create started dir {}: {err}",
            started_dir.display()
        )
    })?;
    let metadata = fs::symlink_metadata(started_dir).map_err(|err| {
        format!(
            "failed to stat started dir {}: {err}",
            started_dir.display()
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(format!(
            "started dir {} is not a directory",
            started_dir.display()
        ));
    }
    let (uid, _) = current_uid_gid()?;
    if metadata.uid() == uid {
        fs::set_permissions(started_dir, fs::Permissions::from_mode(STARTED_DIR_MODE)).map_err(
            |err| {
                format!(
                    "failed to chmod started dir {}: {err}",
                    started_dir.display()
                )
            },
        )?;
        return Ok(());
    }

    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o007 != 0 {
        return Err(format!(
            "started dir {} must not be world-accessible",
            started_dir.display()
        ));
    }
    if mode & 0o020 == 0 {
        return Err(format!(
            "started dir {} must be group-writable",
            started_dir.display()
        ));
    }
    Ok(())
}

fn sentinel_record(name: &str) -> Result<String, String> {
    let (uid, gid) = current_uid_gid()?;
    let start_time_ticks = current_start_time_ticks()?;
    Ok(format!(
        "version=1\ncontainer={name}\npid={}\nstart_time_ticks={start_time_ticks}\nuid={uid}\ngid={gid}\n",
        process::id()
    ))
}

fn current_uid_gid() -> Result<(u32, u32), String> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|err| format!("failed to read /proc/self/status: {err}"))?;
    uid_gid_from_status(&status)
}

fn uid_gid_from_status(status: &str) -> Result<(u32, u32), String> {
    let uid = first_status_id(status, "Uid:")?;
    let gid = first_status_id(status, "Gid:")?;
    Ok((uid, gid))
}

fn first_status_id(status: &str, key: &str) -> Result<u32, String> {
    let line = status
        .lines()
        .find(|line| line.starts_with(key))
        .ok_or_else(|| format!("missing {key} in process status"))?;
    line[key.len()..]
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("missing value for {key} in process status"))?
        .parse::<u32>()
        .map_err(|err| format!("invalid {key} in process status: {err}"))
}

fn current_start_time_ticks() -> Result<u64, String> {
    let stat = fs::read_to_string("/proc/self/stat")
        .map_err(|err| format!("failed to read /proc/self/stat: {err}"))?;
    start_time_ticks_from_stat(&stat)
}

fn start_time_ticks_from_stat(stat: &str) -> Result<u64, String> {
    let (_, rest) = stat
        .rsplit_once(") ")
        .ok_or_else(|| "process stat is missing command delimiter".to_string())?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    fields
        .get(19)
        .ok_or_else(|| "process stat is missing start_time".to_string())?
        .parse::<u64>()
        .map_err(|err| format!("invalid process stat start_time: {err}"))
}

/// The storage plan sits beside the ready file, so the one (dev-build)
/// ready-file override moves both and prod-strict pins both.
fn storage_plan_path(ready_file: &Path) -> PathBuf {
    ready_file
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .join(STORAGE_PLAN_FILE_NAME)
}

/// The storage plan enclava-init publishes: every container it waits for,
/// by name. For one that takes storage paths, the container start they are
/// bound for and what that start shows at each of them; for one that takes
/// none, that it takes none.
#[derive(Debug, serde::Deserialize)]
struct StoragePlan {
    version: u32,
    containers: Vec<ContainerPlan>,
}

#[derive(Debug, serde::Deserialize)]
struct ContainerPlan {
    container: String,
    /// Whether the container takes storage paths. When it takes none, the
    /// rest of the entry says nothing.
    takes_storage_paths: bool,
    /// The start the binds were made for: its launcher's pid and kernel
    /// start time. Zero until a bind pass has completed for a start.
    pid: u32,
    start_time_ticks: u64,
    binds: Vec<StoragePlanBind>,
}

/// One storage path as enclava-init bound it: the device and inode of the
/// directory on the decrypted volume.
#[derive(Debug, serde::Deserialize)]
struct StoragePlanBind {
    mount_path: String,
    dev: u64,
    ino: u64,
}

/// This launcher as one container start: its pid and kernel start time,
/// as it also wrote them into its start record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContainerStart {
    pid: u32,
    start_time_ticks: u64,
}

/// Whether this container may start its workload. `Pending` carries a
/// fixed reason only: this process's stderr is host-visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageGate {
    Bound,
    Pending(&'static str),
}

fn read_storage_plan(plan_path: &Path) -> Result<StoragePlan, &'static str> {
    let file = File::open(plan_path).map_err(|_| "the storage plan is missing")?;
    let mut body = Vec::new();
    file.take(MAX_STORAGE_PLAN_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|_| "the storage plan is unreadable")?;
    if body.len() as u64 > MAX_STORAGE_PLAN_BYTES {
        return Err("the storage plan is too large");
    }
    let plan: StoragePlan =
        serde_json::from_slice(&body).map_err(|_| "the storage plan is malformed")?;
    if plan.version != STORAGE_PLAN_VERSION {
        return Err("the storage plan version is not supported");
    }
    Ok(plan)
}

/// A container restart gets a new mount namespace, and a storage path is
/// only backed by the encrypted volume once enclava-init has bound it into
/// THAT namespace (cap#576). The shared ready flag cannot say so: it stays
/// `ready` from the first unlock. Nor can a plan made for an earlier start
/// of this container: enclava-init may be in the middle of its binds for
/// this one. So the plan has to name this start, which enclava-init writes
/// only when its bind pass here is complete, and every storage path it
/// lists has to be the listed object, by device and inode.
/// No plan, a plan of another version or for another start, or any path
/// that is not the planned object keeps the workload stopped.
///
/// So does a plan that does not name this container. A container without
/// storage paths is named in the plan as one; being left out says nothing
/// about what the container needs, only that enclava-init does not know of
/// it, and is never read as "no storage paths".
fn storage_gate(plan_path: &Path, container: &str, start: ContainerStart) -> StorageGate {
    let plan = match read_storage_plan(plan_path) {
        Ok(plan) => plan,
        Err(reason) => return StorageGate::Pending(reason),
    };
    let mut named = false;
    for entry in plan
        .containers
        .iter()
        .filter(|entry| entry.container == container)
    {
        named = true;
        if !entry.takes_storage_paths {
            continue;
        }
        if entry.pid != start.pid || entry.start_time_ticks != start.start_time_ticks {
            return StorageGate::Pending("the storage paths are not bound for this start");
        }
        for bind in &entry.binds {
            match fs::metadata(&bind.mount_path) {
                Ok(meta) if meta.dev() == bind.dev && meta.ino() == bind.ino => {}
                Ok(_) => {
                    return StorageGate::Pending("a storage path is not on the encrypted volume");
                }
                Err(_) => return StorageGate::Pending("a storage path is missing"),
            }
        }
    }
    if !named {
        return StorageGate::Pending("the storage plan does not name this container");
    }
    StorageGate::Bound
}

fn wait_until_ready_and_bound(
    ready_file: &Path,
    plan_path: &Path,
    container: &str,
    start: ContainerStart,
) {
    let mut announced = None;
    loop {
        if !ready_file_is_ready(ready_file) {
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        match storage_gate(plan_path, container, start) {
            StorageGate::Bound => return,
            StorageGate::Pending(reason) => {
                if announced != Some(reason) {
                    eprintln!("enclava-wait-exec: holding the workload: {reason}");
                    announced = Some(reason);
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
}

fn ready_file_is_ready(ready_file: &Path) -> bool {
    fs::read_to_string(ready_file)
        .map(|value| value.trim() == "ready")
        .unwrap_or(false)
}

fn command_from_args(argv: Vec<OsString>) -> (OsString, Vec<OsString>) {
    let mut argv = argv.into_iter();
    match argv.next() {
        Some(program) => (program, argv.collect()),
        None => (OsString::from(DEFAULT_STARTUP), Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        env::temp_dir().join(format!("enclava-wait-exec-test-{}-{nanos}", process::id()))
    }

    #[test]
    fn wrapped_child_exit_flushes_the_guest_page_cache_before_returning() {
        let status = std::process::Command::new("true").status().unwrap();
        let mut flushed = false;
        let code = exit_code_after_guest_flush(status, || flushed = true);
        assert_eq!(code, 0);
        assert!(
            flushed,
            "child exit must flush the guest page cache before the wrapper returns"
        );
    }

    #[test]
    fn rejects_path_like_sentinel_names() {
        for name in ["", ".", "..", "../web", "web/sidecar"] {
            assert!(validate_sentinel_name(name).is_err(), "{name:?}");
        }
        assert!(validate_sentinel_name("tenant-ingress").is_ok());
    }

    #[test]
    fn rejects_record_injection_sentinel_names() {
        // Names land in the sentinel key=value record: newlines inject
        // lines, '=' corrupts keys, and other control characters have no
        // legitimate use (#137).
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
        assert!(validate_sentinel_name("tenant-ingress").is_ok());
    }

    #[test]
    fn signal_started_writes_owner_only_sentinel() {
        let dir = unique_dir();
        signal_started(&dir, "web").unwrap();
        let mode = fs::metadata(dir.join("web")).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "sentinel must be owner-writable only (group writes would let a same-group process overwrite it)"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn signal_started_renormalizes_reused_sentinel_mode() {
        // A reused inode (container restart, started dir still populated)
        // can carry a group-writable mode; `.mode(0o600)` only applies at
        // creation, so signal_started must fchmod the fd back to 0o600
        // (#175 review).
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();
        let sentinel = dir.join("web");
        fs::write(&sentinel, "stale").unwrap();
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o664)).unwrap();
        signal_started(&dir, "web").unwrap();
        let mode = fs::metadata(&sentinel).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "reused sentinel must be re-chmodded to owner-only"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signal_started_normalizes_sentinel_gid_under_setgid_dir() {
        // Model the deployed started dir: setgid (0o2770) with a group the
        // writer is a member of. A freshly created file inherits the dir's
        // gid; the sentinel must still end up owned by the writer's own
        // uid:gid because enclava-init validates the owner gid (#137).
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let uid = unsafe { nix::libc::getuid() } as u32;
            let primary_gid = unsafe { nix::libc::getgid() } as u32;
            // Prefer a supplemental group distinct from the primary gid —
            // that models the deployed started dir most faithfully. When
            // none exists (minimal containers), fall back so the test
            // always exercises signal_started instead of skipping: root
            // can adopt any arbitrary gid, and otherwise the primary gid
            // still drives the file through the setgid-inherit + re-own
            // path, just with a weaker pre-state.
            let dir_gid = supplemental_gid()
                .filter(|g| *g != primary_gid)
                .or({
                    if uid == 0 {
                        Some(65534) // nobody: any gid works for root
                    } else {
                        None
                    }
                })
                .unwrap_or(primary_gid);
            let strong_case = dir_gid != primary_gid;
            if !strong_case {
                eprintln!(
                    "NOTE: no supplemental group available; setgid-inherit gid \
                     normalization tested only in the weak form (dir gid == \
                     primary gid, so inheritance alone cannot detect a \
                     missing fchown). Run the suite with a supplemental \
                     group or as root for full coverage."
                );
            }
            let c_path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
            let rc = unsafe { nix::libc::chown(c_path.as_ptr(), uid, dir_gid) };
            assert_eq!(rc, 0, "failed to set up test dir group");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o2770)).unwrap();

            signal_started(&dir, "web").unwrap();

            let meta = fs::metadata(dir.join("web")).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600);
            assert_eq!(
                (meta.uid(), meta.gid()),
                (uid, primary_gid),
                "sentinel must be re-owned to the writer's uid:gid despite the setgid dir"
            );
            if strong_case {
                assert_ne!(
                    meta.gid(),
                    dir_gid,
                    "setgid dir must not leave its group on the sentinel"
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    fn supplemental_gid() -> Option<u32> {
        // Supplemental groups of the test process; one distinct from the
        // primary gid models the deployed started dir's group.
        let path = std::path::Path::new("/proc/self/status");
        let status = fs::read_to_string(path).ok()?;
        let line = status.lines().find(|l| l.starts_with("Groups:"))?;
        line.split_whitespace()
            .skip(1)
            .filter_map(|g| g.parse::<u32>().ok())
            .find(|g| *g != unsafe { nix::libc::getgid() } as u32)
    }

    #[test]
    fn signal_started_creates_named_sentinel() {
        let dir = unique_dir();
        signal_started(&dir, "web").unwrap();
        assert!(dir.join("web").exists());
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
            STARTED_DIR_MODE
        );
        let sentinel = fs::read_to_string(dir.join("web")).unwrap();
        assert!(sentinel.contains("version=1\n"));
        assert!(sentinel.contains("container=web\n"));
        assert!(sentinel.contains(&format!("pid={}\n", process::id())));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ready_file_requires_ready_content() {
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();
        let ready = dir.join("init-ready");

        fs::write(&ready, "not-ready\n").unwrap();
        assert!(!ready_file_is_ready(&ready));

        fs::write(&ready, "ready\n").unwrap();
        assert!(ready_file_is_ready(&ready));

        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "prod-strict")]
    #[test]
    fn prod_strict_ignores_env_overrides() {
        assert!(env_override_for(Some(OsString::from("/tmp/planted"))).is_none());
        assert!(env_override_for(None).is_none());
    }

    #[cfg(not(feature = "prod-strict"))]
    #[test]
    fn dev_builds_honor_env_overrides() {
        assert_eq!(
            env_override_for(Some(OsString::from("/tmp/override"))),
            Some(OsString::from("/tmp/override"))
        );
        assert!(env_override_for(None).is_none());
    }

    #[test]
    fn readiness_paths_bind_to_env_only_in_dev_builds() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "enclava-wait-exec-paths-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let planted_started = dir.join("planted-started");
        let planted_ready = dir.join("planted-ready");
        for (var, planted) in [
            ("ENCLAVA_STARTED_DIR", &planted_started),
            ("ENCLAVA_INIT_READY_FILE", &planted_ready),
        ] {
            unsafe { env::set_var(var, planted) };
        }
        let (started, ready) = (started_dir_path(), ready_file_path());
        unsafe {
            env::remove_var("ENCLAVA_STARTED_DIR");
            env::remove_var("ENCLAVA_INIT_READY_FILE");
        }
        if cfg!(feature = "prod-strict") {
            assert_eq!(started, PathBuf::from(DEFAULT_STARTED_DIR));
            assert_eq!(ready, PathBuf::from(DEFAULT_READY_FILE));
        } else {
            assert_eq!(started, planted_started);
            assert_eq!(ready, planted_ready);
        }
    }

    #[test]
    #[cfg(feature = "prod-strict")]
    fn prod_strict_ignores_host_log_encryption_env_without_handoff() {
        // Prod-strict takes the encrypted-log recipient exclusively from the
        // trusted handoff init writes onto the decrypted state volume. Host
        // env carrying attacker key material must never engage encrypted
        // logging: with no handoff on the state volume the resolver returns
        // disabled, proving the raw-env path is not consulted.
        let _guard = ENV_LOCK.lock().unwrap();
        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        unsafe {
            env::set_var("ENCLAVA_LOG_ENCRYPTION_KEY_ID", "attacker-key");
            env::set_var(
                "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL",
                &keypair.public_key_base64url,
            );
            env::set_var(
                "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256",
                &keypair.public_key_sha256,
            );
        }
        let config = encrypted_log_config_from_env("web");
        unsafe {
            env::remove_var("ENCLAVA_LOG_ENCRYPTION_KEY_ID");
            env::remove_var("ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL");
            env::remove_var("ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256");
        }
        // /state/app/log-encryption.json must not exist on the test host.
        assert!(config.unwrap().is_none());
    }

    /// Serializes tests that mutate process env (Rust runs tests on parallel
    /// threads; set_var/remove_var on shared env would otherwise race).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(feature = "prod-strict")]
    fn unique_handoff_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "enclava-wait-exec-handoff-{}-{}-{}.json",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    #[cfg(feature = "prod-strict")]
    fn handoff_marker_disables_encrypted_logging() {
        let path = unique_handoff_path("marker");
        fs::write(&path, "{\"disabled\": true}").unwrap();
        assert!(
            encrypted_log_config_from_handoff_at(&path)
                .unwrap()
                .is_none()
        );
        fs::remove_file(&path).unwrap();
    }

    #[test]
    #[cfg(feature = "prod-strict")]
    fn handoff_absent_disables_encrypted_logging() {
        let path = unique_handoff_path("absent");
        assert!(
            encrypted_log_config_from_handoff_at(&path)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[cfg(feature = "prod-strict")]
    fn handoff_parses_claim_and_env_deployment_label() {
        let _guard = ENV_LOCK.lock().unwrap();
        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        let path = unique_handoff_path("claim");
        let claim = serde_json::json!({
            "algorithm": enclava_common::log_encryption::LOG_ENCRYPTION_ALGORITHM.to_string(),
            "key_id": "logs-prod".to_string(),
            "public_key_base64url": keypair.public_key_base64url.clone(),
            "public_key_sha256": keypair.public_key_sha256.clone(),
            "org_id": "acme".to_string(),
            "app_name": "secure-app".to_string(),
        });
        fs::write(&path, claim.to_string()).unwrap();
        unsafe {
            env::set_var(
                "ENCLAVA_LOG_DEPLOYMENT_ID",
                "11111111-1111-1111-1111-111111111111",
            );
            env::set_var("ENCLAVA_CONTAINER_NAME", "web");
        }
        let config = encrypted_log_config_from_handoff_at(&path)
            .unwrap()
            .expect("handoff engages encrypted logging");
        assert_eq!(config.context.org_id, "acme");
        assert_eq!(config.context.app_name, "secure-app");
        assert_eq!(
            config.context.deployment_id,
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(config.container, "web");
        // The spool path is key-namespaced on the signed recipient digest
        // (cap#290 round-2 review).
        let expected = format!(
            "web-{}.jsonl",
            keypair.public_key_sha256.strip_prefix("sha256:").unwrap()
        );
        assert_eq!(
            config.spool_path,
            PathBuf::from(DEFAULT_LOG_SPOOL_DIR).join(expected)
        );
        unsafe {
            env::remove_var("ENCLAVA_LOG_DEPLOYMENT_ID");
            env::remove_var("ENCLAVA_CONTAINER_NAME");
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    #[cfg(feature = "prod-strict")]
    fn handoff_with_unsupported_algorithm_fails() {
        let _guard = ENV_LOCK.lock().unwrap();
        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        let path = unique_handoff_path("badalg");
        let claim = serde_json::json!({
            "algorithm": "x25519-xsalsa20-poly1305".to_string(),
            "key_id": "logs-prod".to_string(),
            "public_key_base64url": keypair.public_key_base64url.clone(),
            "public_key_sha256": keypair.public_key_sha256.clone(),
            "org_id": "acme".to_string(),
            "app_name": "secure-app".to_string(),
        });
        fs::write(&path, claim.to_string()).unwrap();
        unsafe {
            env::set_var("ENCLAVA_LOG_DEPLOYMENT_ID", "deploy-123");
            env::set_var("ENCLAVA_CONTAINER_NAME", "web");
        }
        let err = encrypted_log_config_from_handoff_at(&path).unwrap_err();
        assert!(err.contains("unsupported algorithm"), "got: {err}");
        unsafe {
            env::remove_var("ENCLAVA_LOG_DEPLOYMENT_ID");
            env::remove_var("ENCLAVA_CONTAINER_NAME");
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    #[cfg(feature = "prod-strict")]
    fn handoff_without_deployment_env_label_fails() {
        let _guard = ENV_LOCK.lock().unwrap();
        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        let path = unique_handoff_path("nolabel");
        let claim = serde_json::json!({
            "algorithm": enclava_common::log_encryption::LOG_ENCRYPTION_ALGORITHM.to_string(),
            "key_id": "logs-prod".to_string(),
            "public_key_base64url": keypair.public_key_base64url.clone(),
            "public_key_sha256": keypair.public_key_sha256.clone(),
            "org_id": "acme".to_string(),
            "app_name": "secure-app".to_string(),
        });
        fs::write(&path, claim.to_string()).unwrap();
        unsafe {
            env::remove_var("ENCLAVA_LOG_DEPLOYMENT_ID");
            env::set_var("ENCLAVA_CONTAINER_NAME", "web");
        }
        let err = encrypted_log_config_from_handoff_at(&path).unwrap_err();
        assert!(err.contains("ENCLAVA_LOG_DEPLOYMENT_ID"), "got: {err}");
        unsafe {
            env::remove_var("ENCLAVA_CONTAINER_NAME");
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn status_parser_reads_effective_uid_and_gid() {
        let status =
            "Name:\ttest\nUid:\t10001\t10001\t10001\t10001\nGid:\t10002\t10002\t10002\t10002\n";

        assert_eq!(uid_gid_from_status(status).unwrap(), (10001, 10002));
    }

    #[test]
    fn stat_parser_reads_start_time_ticks() {
        let fields = std::iter::once("S")
            .chain((4..=21).map(|_| "0"))
            .chain(std::iter::once("123456"))
            .collect::<Vec<_>>()
            .join(" ");
        let stat = format!("99 (enclava wait exec) {fields}");

        assert_eq!(start_time_ticks_from_stat(&stat).unwrap(), 123456);
    }

    #[test]
    fn command_defaults_to_startup_script() {
        let (program, args) = command_from_args(Vec::new());
        assert_eq!(program, OsString::from(DEFAULT_STARTUP));
        assert!(args.is_empty());
    }

    #[test]
    fn command_preserves_argv() {
        let (program, args) = command_from_args(vec![
            OsString::from("caddy"),
            OsString::from("run"),
            OsString::from("--config"),
        ]);
        assert_eq!(program, OsString::from("caddy"));
        assert_eq!(
            args,
            vec![OsString::from("run"), OsString::from("--config")]
        );
    }

    #[test]
    fn encrypted_log_config_absent_by_default() {
        unsafe {
            env::remove_var("ENCLAVA_LOG_ENCRYPTION_KEY_ID");
        }
        assert!(encrypted_log_config_from_env("web").unwrap().is_none());
    }

    #[test]
    #[cfg(not(feature = "prod-strict"))]
    fn encrypted_log_config_requires_and_reads_routing_context() {
        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        unsafe {
            env::set_var("ENCLAVA_LOG_ENCRYPTION_KEY_ID", "logs-prod");
            env::set_var(
                "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL",
                &keypair.public_key_base64url,
            );
            env::set_var(
                "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256",
                &keypair.public_key_sha256,
            );
            env::remove_var("ENCLAVA_LOG_ORG_ID");
            env::remove_var("ENCLAVA_LOG_APP_NAME");
            env::remove_var("ENCLAVA_LOG_DEPLOYMENT_ID");
        }
        assert!(
            encrypted_log_config_from_env("web")
                .unwrap_err()
                .contains("ENCLAVA_LOG_ORG_ID is required")
        );

        unsafe {
            env::set_var("ENCLAVA_LOG_ORG_ID", "org-123");
            env::set_var("ENCLAVA_LOG_APP_NAME", "secure-app");
            env::set_var("ENCLAVA_LOG_DEPLOYMENT_ID", "deploy-123");
        }
        let config = encrypted_log_config_from_env("web").unwrap().unwrap();
        assert_eq!(config.context.org_id, "org-123");
        assert_eq!(config.context.app_name, "secure-app");
        assert_eq!(config.context.deployment_id, "deploy-123");
        assert_eq!(config.container, "web");

        // Default spool path is key-namespaced on the recipient digest.
        let expected = format!(
            "web-{}.jsonl",
            keypair.public_key_sha256.strip_prefix("sha256:").unwrap()
        );
        assert_eq!(
            config.spool_path,
            PathBuf::from(DEFAULT_LOG_SPOOL_DIR).join(&expected)
        );

        // An env-provided spool path is used verbatim: the operator pairs
        // this writer's spool with the relay's explicitly in dev.
        unsafe {
            env::set_var("ENCLAVA_LOG_SPOOL_PATH", "/tmp/spools/legacy.jsonl");
        }
        let config = encrypted_log_config_from_env("web").unwrap().unwrap();
        assert_eq!(config.spool_path, PathBuf::from("/tmp/spools/legacy.jsonl"));
        unsafe {
            env::remove_var("ENCLAVA_LOG_SPOOL_PATH");
        }
    }

    #[test]
    fn spool_file_name_is_namespaced_by_recipient_digest() {
        // cap#290 round-2 review: distinct recipients must produce distinct
        // spool files so a key rotation never interleaves generations.
        let recipient_of =
            |pair: &enclava_common::log_encryption::LogEncryptionKeyPair| LogEncryptionPublicKey {
                key_id: "test-key".to_string(),
                public_key_base64url: pair.public_key_base64url.clone(),
                public_key_sha256: pair.public_key_sha256.clone(),
            };
        let a = recipient_of(
            &enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy"),
        );
        let b = recipient_of(
            &enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy"),
        );
        let name_a = spool_file_name("web", &a);
        let name_b = spool_file_name("web", &b);
        assert_ne!(name_a, name_b);
        assert_eq!(
            name_a,
            format!(
                "web-{}.jsonl",
                a.public_key_sha256.strip_prefix("sha256:").unwrap()
            )
        );
    }

    // ---- spool rotation (round-3 review) ----

    /// Rotation must bound the spool: once past the rotate threshold the
    /// file shrinks to roughly the retained window, the retained content is
    /// the newest frames (line-aligned), rotation swaps in a NEW inode, and
    /// subsequent appends still land at end-of-file. Regression test for the
    /// round-3 review SIGPIPE/ENOSPC finding: without rotation a full
    /// `logs` emptyDir killed the forwarder thread and exposed the child
    /// to SIGPIPE.
    #[test]
    fn spool_rotation_bounds_file_and_keeps_newest_frames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let mut spool = open_log_spool(&path).unwrap();
        let inode_before = fs::metadata(&path).unwrap().ino();

        // Write just past the rotate threshold using complete frames.
        let line: String = "x".repeat(63);
        let frame = format!("{line}\n");
        let frame_len = frame.len() as u64;
        let total = (LOG_SPOOL_ROTATE_BYTES + 1024 * 1024) / frame_len;
        for i in 0..total {
            write!(spool, "{i:06}{frame}").unwrap();
        }
        spool.flush().unwrap();

        rotate_spool_if_needed(&mut spool, 0, &path).unwrap();

        let len = fs::metadata(&path).unwrap().len();
        assert!(
            len <= LOG_SPOOL_KEEP_BYTES + frame_len,
            "spool must shrink to ~KEEP_BYTES, got {len}"
        );
        // Rotation swaps in a new inode so identity-tracking followers
        // (the relay's follow_spool) resynchronize deterministically.
        assert_ne!(
            fs::metadata(&path).unwrap().ino(),
            inode_before,
            "rotation must replace the spool inode"
        );
        // Appends still land at end-of-file after rotation.
        let before = fs::metadata(&path).unwrap().len();
        writeln!(spool, "tail-marker").unwrap();
        spool.flush().unwrap();
        let after = fs::metadata(&path).unwrap().len();
        assert_eq!(after, before + b"tail-marker\n".len() as u64);
        // The retained window starts at a frame boundary: the first line is
        // a complete 6-digit-prefixed frame.
        let content = fs::read_to_string(&path).unwrap();
        let first_line = content.lines().next().unwrap();
        assert!(
            first_line.len() == 69 && first_line.starts_with(|c: char| c.is_ascii_digit()),
            "first retained line must be a complete frame, got {first_line:?}"
        );
    }

    /// No rotation below the threshold: the benign-layout invariant.
    #[test]
    fn spool_rotation_is_noop_below_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let mut spool = open_log_spool(&path).unwrap();
        writeln!(spool, "small").unwrap();
        spool.flush().unwrap();
        let len_before = fs::metadata(&path).unwrap().len();
        let inode_before = fs::metadata(&path).unwrap().ino();
        rotate_spool_if_needed(&mut spool, 0, &path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), len_before);
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode_before);
    }

    /// Round-18 self-check Warning: the sequence allocator must saturate,
    /// not wrap. `AtomicU64::fetch_add` wraps to 0 at the top of the space,
    /// so a forged `{"sequence":u64::MAX}` line (workload-writable spool)
    /// plus 65,537 real frames would re-issue sequences the relay's dedup
    /// set can still hold — silently suppressing real frames — and
    /// duplicate pre-restart numbers. Exhaustion now drops frames
    /// explicitly instead. The top value `u64::MAX` is deliberately never
    /// issued: it is the forgery sentinel and has no room for a successor.
    #[test]
    fn sequence_allocation_saturates_instead_of_wrapping() {
        let counter = AtomicU64::new(u64::MAX - 1);
        assert_eq!(next_sequence(&counter), Some(u64::MAX - 1));
        assert_eq!(next_sequence(&counter), None);
        assert_eq!(
            counter.load(Ordering::Relaxed),
            u64::MAX,
            "the counter parks at the top instead of wrapping to 0"
        );
        assert_eq!(next_sequence(&counter), None, "exhaustion is sticky");
    }

    /// Round-6 review finding: the relay's rotation dedup is set membership
    /// over sequences actually sent (round-14 — never a max frontier), and
    /// set membership only matches replayed lines to their originals when
    /// spool file order is monotonic in sequence order. The sequence must
    /// therefore be allocated (and the frame encrypted) while HOLDING the
    /// spool mutex — previously `fetch_add` ran before the lock, so a
    /// forwarder could reserve a higher sequence, lose the CPU, and let its
    /// peer's lower sequence reach the file first; a later rotation resync
    /// would then drop that unseen lower frame as "already delivered".
    /// This test drives both forwarder threads concurrently and pins that
    /// the spool's sequence numbers are strictly increasing in file order.
    #[test]
    fn concurrent_forwarders_keep_spool_order_monotonic_in_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let spool = Arc::new(Mutex::new(open_log_spool(&path).unwrap()));

        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        let recipient = validate_public_key(
            "logs-prod",
            &keypair.public_key_base64url,
            &keypair.public_key_sha256,
        )
        .unwrap();
        let logs = EncryptedLogConfig {
            recipient,
            context: enclava_common::log_encryption::LogFrameContext {
                org_id: "org-123".to_string(),
                app_name: "secure-app".to_string(),
                deployment_id: "deploy-123".to_string(),
            },
            spool_path: path.clone(),
            container: "web".to_string(),
        };

        let sequence = Arc::new(AtomicU64::new(1));
        let sequence_sidecar = Arc::new(Mutex::new(open_sequence_sidecar(&sequence_sidecar_path(
            &path,
        ))));
        let handles: Vec<_> = ["stdout", "stderr"]
            .iter()
            .map(|stream| {
                let input = (0..400)
                    .map(|i| format!("{stream} record {i} {}\n", "x".repeat(i % 97)))
                    .collect::<String>();
                let reader = std::io::Cursor::new(input);
                let spool = Arc::clone(&spool);
                let sequence = Arc::clone(&sequence);
                let sequence_sidecar = Arc::clone(&sequence_sidecar);
                let logs = logs.clone();
                let stream: &'static str = match *stream {
                    "stdout" => "stdout",
                    _ => "stderr",
                };
                thread::spawn(move || {
                    forward_encrypted_logs(
                        reader,
                        stream,
                        &logs,
                        &spool,
                        &sequence,
                        &sequence_sidecar,
                    )
                    .unwrap()
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("forwarder panicked");
        }

        let content = fs::read_to_string(&path).unwrap();
        let mut prev = 0u64;
        let mut count = 0u64;
        for line in content.lines() {
            let frame: serde_json::Value =
                serde_json::from_str(line).expect("spool must contain valid NDJSON frames");
            let seq = frame["sequence"].as_u64().expect("sequence is plaintext");
            assert!(
                seq > prev,
                "spool order must be monotonic in sequence: {seq} followed {prev}"
            );
            prev = seq;
            count += 1;
        }
        assert_eq!(count, 800, "both streams' 400 frames must be on disk");
        assert_eq!(
            fs::read_to_string(sequence_sidecar_path(&path)).unwrap(),
            "800\n",
            "sidecar records the last issued sequence for restart resume"
        );
    }

    /// Rotation is projected against the incoming frame: the spool never
    /// grows past the rotate threshold even when the check races a large
    /// frame (round-4 review finding — oversized lines previously filled
    /// the volume before the post-write check could fire).
    #[test]
    fn spool_rotation_projects_incoming_frame() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let mut spool = open_log_spool(&path).unwrap();

        let line: String = "x".repeat(63);
        let frame = format!("{line}\n");
        let frame_len = frame.len() as u64;
        // Each record is the 6-digit index + the 64-byte frame; stop below
        // the rotate threshold with room for a 1 MiB incoming frame.
        let record_len = 6 + frame.len() as u64;
        let total = (LOG_SPOOL_ROTATE_BYTES - 1024) / record_len;
        for i in 0..total {
            write!(spool, "{i:06}{frame}").unwrap();
        }
        spool.flush().unwrap();
        let len_before = fs::metadata(&path).unwrap().len();
        assert!(len_before <= LOG_SPOOL_ROTATE_BYTES - 1024);

        // A 1 MiB incoming frame would push past the threshold: rotation
        // must fire now, not after the write.
        rotate_spool_if_needed(&mut spool, 1024 * 1024, &path).unwrap();
        let len_after = fs::metadata(&path).unwrap().len();
        assert!(
            len_after <= LOG_SPOOL_KEEP_BYTES + frame_len,
            "projected rotation must bound the spool, got {len_after}"
        );
    }

    /// Input records are capped at MAX_LOG_RECORD_BYTES: a longer line is
    /// returned as consecutive chunks preserving order and content, so the
    /// wrapper's memory and the maximum frame size stay bounded (round-4
    /// review finding — one unbounded line previously bypassed rotation).
    #[test]
    fn read_capped_record_splits_oversized_lines() {
        // The newline must land beyond the cap so the first read is a
        // newline-free chunk of exactly MAX_LOG_RECORD_BYTES.
        let chunk = "a".repeat(MAX_LOG_RECORD_BYTES + 8);
        let input = format!("{chunk}BCDEFGHIJKLMNOPQRSTUVWXYZ\nsecond line\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;

        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert_eq!(first.len(), MAX_LOG_RECORD_BYTES);
        assert!(!first.ends_with(b"\n"), "capped chunk has no newline yet");
        assert!(r1.capped, "chunk hit the cap before any newline");

        // The remainder of the same line (up to its newline) is the next
        // record — content is preserved across the split, nothing dropped.
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        let expected_remainder = format!("{}BCDEFGHIJKLMNOPQRSTUVWXYZ\n", "a".repeat(8));
        assert_eq!(second, expected_remainder.as_bytes());
        assert!(r2.len > 0);
        assert!(!r2.capped);

        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(third, b"second line\n");
        assert!(r3.len > 0);
        assert!(!r3.capped);

        let mut fourth = Vec::new();
        let r4 = read_capped_record(&mut reader, &mut fourth, &mut pending_cr).unwrap();
        assert_eq!(r4.len, 0);
        assert!(fourth.is_empty());

        // Reassembled content equals the input minus the record split.
        let mut reassembled = first.clone();
        reassembled.extend_from_slice(&second);
        reassembled.extend_from_slice(&third);
        assert_eq!(reassembled, input.as_bytes());
    }

    /// Genuine blank records must be preserved as empty-plaintext frames;
    /// a capped-boundary newline must not fabricate one. Round-7 finding.
    #[test]
    fn blank_records_are_preserved_and_boundary_newlines_fabricate_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let spool = Arc::new(Mutex::new(open_log_spool(&path).unwrap()));

        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        let recipient = validate_public_key(
            "logs-prod",
            &keypair.public_key_base64url,
            &keypair.public_key_sha256,
        )
        .unwrap();
        let logs = EncryptedLogConfig {
            recipient,
            context: enclava_common::log_encryption::LogFrameContext {
                org_id: "org-123".to_string(),
                app_name: "secure-app".to_string(),
                deployment_id: "deploy-123".to_string(),
            },
            spool_path: path.clone(),
            container: "web".to_string(),
        };

        let sequence = Arc::new(AtomicU64::new(1));
        let sequence_sidecar = Arc::new(Mutex::new(None));
        // `before`, one blank line, `after`, then a record whose length is an
        // EXACT multiple of the cap followed by `next`: the boundary newline
        // must be consumed by the reader, not become an empty frame.
        let mut input = "before\n\nafter\n".to_string();
        input.push_str(&"a".repeat(MAX_LOG_RECORD_BYTES));
        input.push_str("\nnext\n");
        let reader = std::io::Cursor::new(input);
        forward_encrypted_logs(
            reader,
            "stdout",
            &logs,
            &spool,
            &sequence,
            &sequence_sidecar,
        )
        .unwrap();

        // Exactly 5 frames: before, blank, after, capped record, next — the
        // genuine blank record preserved, no fabricated empty frame at the cap.
        let content = fs::read_to_string(&path).unwrap();
        let frames: Vec<&str> = content.lines().collect();
        assert_eq!(
            frames.len(),
            5,
            "before, blank, after, capped record, next — and no fabricated empty frame"
        );
    }

    /// Round-11 review finding (P2): a record of EXACTLY
    /// MAX_LOG_RECORD_BYTES followed by `\r\n` must have the two-byte
    /// terminator consumed at the boundary. Previously the peek saw `\r`
    /// (not `\n`), returned the chunk as capped, and the next read
    /// returned only `\r\n` — stripped to an empty buffer and encrypted as
    /// a fabricated blank frame between the capped record and `next`.
    /// Round-12: the chunk stays `capped: true` even though its terminator
    /// was consumed — the flag means "do not strip" and the payload's last
    /// byte may be a content `\r` that the strip would corrupt.
    #[test]
    fn read_capped_record_consumes_crlf_at_chunk_boundary() {
        let payload = "a".repeat(MAX_LOG_RECORD_BYTES);
        let input = format!("{payload}\r\nnext\r\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;

        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert_eq!(first, payload.as_bytes());
        assert!(
            r1.capped,
            "boundary-terminated chunk stays capped so the caller never strips payload bytes"
        );

        // The next record is `next`, not a leftover `\r\n` terminator.
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert_eq!(second, b"next\r\n");
        assert!(!r2.capped);

        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(r3.len, 0);
        assert!(third.is_empty());
    }

    /// Round-5 review finding: a `\r` that happens to sit exactly at an
    /// artificial chunk boundary is record content, not a line terminator.
    /// `read_capped_record` must report the chunk as capped so the caller
    /// does not strip that byte (previously the trailing-CR cleanup
    /// corrupted the encrypted plaintext of the reassembled record).
    #[test]
    fn read_capped_record_marks_cr_at_chunk_boundary_as_content() {
        // 262,143 ordinary bytes followed by `\rX\n`: byte at index
        // MAX_LOG_RECORD_BYTES - 1 (the chunk's last byte) is the `\r`.
        let prefix = "a".repeat(MAX_LOG_RECORD_BYTES - 1);
        let input = format!("{prefix}\rX\nsecond line\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;

        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert!(r1.capped, "chunk must be marked capped so CR survives");
        assert_eq!(first.last(), Some(&b'\r'), "boundary CR is record content");

        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert_eq!(second, b"X\n");
        assert!(!r2.capped);

        let mut third = Vec::new();
        read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(third, b"second line\n");

        // Full record reassembly preserves the CR byte.
        let mut reassembled = first.clone();
        reassembled.extend_from_slice(&second);
        reassembled.extend_from_slice(&third);
        assert_eq!(reassembled, input.as_bytes());
    }

    #[test]
    fn restart_discards_torn_suffix_before_appending() {
        for suffix_bytes in [1532, MAX_SPOOL_LINE_BYTES as usize + 4096] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("spool.jsonl");
            let retained = b"{\"sequence\":416}\n{\"sequence\":417}\n";
            let mut spool = open_log_spool(&path).unwrap();
            spool.write_all(retained).unwrap();
            spool.write_all(&vec![0; suffix_bytes]).unwrap();
            drop(spool);

            let mut spool = open_log_spool(&path).unwrap();
            let sequence = initial_spool_sequence(&mut spool).unwrap();
            writeln!(spool, "{{\"sequence\":{sequence}}}").unwrap();

            let content = fs::read_to_string(&path).unwrap();
            let sequences: Vec<u64> = content
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line)
                        .expect("retained and newly appended frames must remain valid JSON")
                        ["sequence"]
                        .as_u64()
                        .unwrap()
                })
                .collect();
            assert_eq!(sequences, [416, 417, 418]);
            assert!(content.as_bytes().starts_with(retained));
        }
    }

    #[test]
    fn restart_discards_an_incomplete_first_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        fs::write(&path, [0; 1532]).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        let sequence = initial_spool_sequence(&mut spool).unwrap();
        writeln!(spool, "{{\"sequence\":{sequence}}}").unwrap();
        let frame: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(frame["sequence"], 1);
    }

    #[test]
    fn restart_recovery_preserves_an_unscanned_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let mut spool = open_log_spool(&path).unwrap();
        writeln!(spool, "{{\"sequence\":417}}").unwrap();
        let oversized_len = LOG_SPOOL_ROTATE_BYTES + MAX_SPOOL_LINE_BYTES + 4096;
        spool.set_len(oversized_len).unwrap();
        assert_eq!(initial_spool_sequence(&mut spool).unwrap(), 1);
        assert_eq!(spool.metadata().unwrap().len(), oversized_len);
    }

    /// Cross-restart sequence monotonicity (round-8 review finding): the
    /// spool on the shared `logs` emptyDir survives a container restart,
    /// so a restarted wrapper must resume ABOVE the highest sequence the
    /// previous process wrote — the relay's rotation dedup keeps the max
    /// delivered sequence as its frontier and would silently drop every
    /// post-restart frame whose reset counter lands at or below it.
    #[test]
    fn initial_spool_sequence_resumes_above_surviving_frames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let frame = |seq: u64| format!(r#"{{"version":"enclava-log-frame-v1","sequence":{seq}}}"#);
        // A surviving spool whose highest frame is 417 (rotation retains
        // only a tail, so the lowest present sequence is not 1).
        let body: String = (400..=417).map(|s| format!("{}\n", frame(s))).collect();
        std::fs::write(&path, body).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        assert_eq!(initial_spool_sequence(&mut spool).unwrap(), 418);

        // An empty spool resumes at 1.
        std::fs::write(&path, "").unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        assert_eq!(initial_spool_sequence(&mut spool).unwrap(), 1);

        // A spool with no parseable frames resumes at 1.
        std::fs::write(&path, "not-json\nalso not json\n").unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        assert_eq!(initial_spool_sequence(&mut spool).unwrap(), 1);
    }

    /// cap#290 round-3 review: the persistent spool is workload-writable
    /// and can be grown far past the writer's rotation cap by direct
    /// appends. The startup scan must stay total-bounded to the tail
    /// window instead of reading the whole retained file before spawn.
    #[test]
    fn initial_spool_sequence_scans_only_the_tail_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let frame = |seq: u64| format!(r#"{{"version":"enclava-log-frame-v1","sequence":{seq}}}"#);
        let mut body = format!("{}\n", frame(999));
        // Push the high-sequence head frame outside the scan window.
        let filler = "x".repeat(1023) + "\n";
        for _ in 0..((LOG_SPOOL_ROTATE_BYTES + MAX_SPOOL_LINE_BYTES) / 1024 + 1) {
            body.push_str(&filler);
        }
        body.push_str(&format!("{}\n", frame(10)));
        std::fs::write(&path, body).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        assert_eq!(initial_spool_sequence(&mut spool).unwrap(), 11);
    }

    #[test]
    fn resume_sequence_prefers_sidecar_above_tail_scan() {
        // Genuine frames buried outside the bounded tail window: the
        // sidecar's last-issued sequence must win so restarted numbering
        // never re-issues a sequence a connected relay already delivered.
        assert_eq!(resume_sequence(11, Some(100)), 101);
        assert_eq!(resume_sequence(418, Some(10)), 418);
        assert_eq!(resume_sequence(418, None), 418);
        assert_eq!(
            resume_sequence(1, Some(u64::MAX)),
            u64::MAX - 65_536,
            "forged sidecar near MAX is clamped inside the wrap reserve"
        );
    }

    #[test]
    fn sequence_sidecar_round_trips_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let spool_path = dir.path().join("web-abc.jsonl");
        let sidecar_path = sequence_sidecar_path(&spool_path);
        let mut sidecar = open_sequence_sidecar(&sidecar_path).unwrap();
        assert_eq!(read_sequence_sidecar(&mut sidecar), None);
        persist_sequence_sidecar(&mut sidecar, 42).unwrap();
        assert_eq!(read_sequence_sidecar(&mut sidecar), Some(42));
        drop(sidecar);

        // A symlinked sidecar is ignored, never followed.
        let target = dir.path().join("target");
        std::fs::write(&target, b"999\n").unwrap();
        let link = dir.path().join("web-def.jsonl.seq");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_sequence_sidecar(&link).is_none());
        assert_eq!(std::fs::read(&target).unwrap(), b"999\n");
    }

    /// Round-14 self-check Critical: the spool directory is
    /// workload-writable, so a forged `{"sequence":u64::MAX}` line must
    /// not wrap the resumed counter to 0 — that would make every
    /// post-restart frame land at/below the relay's dedup state and be
    /// silently dropped. The resume point is wrap-guarded: only values
    /// within SEQUENCE_RESUME_WRAP_RESERVE of u64::MAX are lowered.
    #[test]
    fn initial_spool_sequence_does_not_wrap_on_forged_max() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let frame = |seq: u64| format!(r#"{{"version":"enclava-log-frame-v1","sequence":{seq}}}"#);
        // A poisoned spool: one real frame plus the forged u64::MAX line.
        let body = format!("{}\n{}\n", frame(417), frame(u64::MAX));
        std::fs::write(&path, body).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        let resumed = initial_spool_sequence(&mut spool).unwrap();
        assert_eq!(
            resumed,
            u64::MAX - 65_536,
            "wrap-adjacent forged sequence resumes just below the wrap reserve, never 0"
        );

        // A forged sequence just outside the reserve passes through
        // unclamped (only wrap-adjacent values are guarded).
        let body = format!("{}\n{}\n", frame(417), frame(u64::MAX - 100_000));
        std::fs::write(&path, body).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        assert_eq!(
            initial_spool_sequence(&mut spool).unwrap(),
            u64::MAX - 100_000 + 1
        );
    }

    /// Round-17 review P2 (Codex): the OLD `min(u32::MAX)` ceiling lowered
    /// the resume point of a legitimately long-lived workload (more than
    /// u32::MAX real frames emitted) back down to u32::MAX + 1 after a
    /// restart — every re-used sequence number still resident in the
    /// relay's DeliveredSequences dedup set (capacity 65,536) was
    /// suppressed as an apparent rotation replay. Sequence allocation must
    /// stay monotonic past the old ceiling.
    #[test]
    fn initial_spool_sequence_stays_monotonic_past_u32_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let frame = |seq: u64| format!(r#"{{"version":"enclava-log-frame-v1","sequence":{seq}}}"#);
        // A surviving spool from a workload well past the old u32::MAX
        // ceiling (rotation retains only a tail; only the head room of
        // the counter matters here).
        let high = u32::MAX as u64 + 12_345;
        let body: String = (high - 3..=high)
            .map(|s| format!("{}\n", frame(s)))
            .collect();
        std::fs::write(&path, body).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        assert_eq!(
            initial_spool_sequence(&mut spool).unwrap(),
            high + 1,
            "resume continues after the real highest u64 sequence, not u32::MAX + 1"
        );
    }

    /// Round-15 review P2: the startup sequence scan must not buffer a
    /// whole workload-controlled record. The old `BufRead::lines()` scan
    /// accumulated a complete record with no size limit, so one
    /// newline-free (or gigantic) record left in the shared spool before
    /// the container restarted became a single String allocation up to the
    /// whole 4 GiB volume — before the child spawned — and OOM-looped a
    /// constrained container while the same spool remained. The scan now
    /// reads through a capped reader (MAX_SPOOL_LINE_BYTES) and
    /// consumes-and-SKIPS oversized and incomplete records without
    /// buffering them; skipping is safe because only newline-terminated
    /// records can ever have been delivered by the relay (it withholds
    /// in-flight fragments), so their sequences cannot poison any
    /// frontier.
    #[test]
    fn initial_spool_sequence_skips_oversized_and_incomplete_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let frame = |seq: u64| format!(r#"{{"version":"enclava-log-frame-v1","sequence":{seq}}}"#);
        let mut body = Vec::new();
        // A workload-forged oversized record (well past the scan cap):
        // newline-terminated garbage, never a writer-produced frame.
        body.extend(std::iter::repeat_n(
            b'z',
            MAX_SPOOL_LINE_BYTES as usize + 4096,
        ));
        body.push(b'\n');
        // A real frame after it — the scan must resume past the skipped
        // record and still see this one.
        body.extend_from_slice(frame(42).as_bytes());
        body.push(b'\n');
        // A second forged oversized record, then another real frame, then
        // an in-flight trailing fragment (no newline at EOF).
        body.extend(std::iter::repeat_n(
            b'y',
            MAX_SPOOL_LINE_BYTES as usize + 4096,
        ));
        body.push(b'\n');
        body.extend_from_slice(frame(43).as_bytes());
        body.push(b'\n');
        body.extend_from_slice(b"{\"version\":\"enclava-log-frag"); // partial record at EOF
        std::fs::write(&path, &body).unwrap();
        let mut spool = open_log_spool(&path).unwrap();
        // Oversized and incomplete records are skipped; both real frames
        // are seen; the resume point is the highest real sequence + 1.
        // (Under the old unbounded scan this fixture buffered the forged
        // records whole.)
        assert_eq!(initial_spool_sequence(&mut spool).unwrap(), 44);
    }

    /// Round-11 review finding (P2): a record whose payload is EXACTLY
    /// MAX_LOG_RECORD_BYTES followed by `\r\n` — the boundary peek sees
    /// `\r` (not `\n`), and previously fell through as a capped chunk whose
    /// next read returned only the `\r\n` remainder. Terminator stripping
    /// reduced that remainder to an empty buffer which the caller still
    /// encrypted, fabricating a blank log frame. The two-byte CRLF
    /// terminator must be recognized and consumed at the boundary.
    #[test]
    fn read_capped_record_consumes_crlf_at_exact_chunk_boundary() {
        let payload = "a".repeat(MAX_LOG_RECORD_BYTES);
        let input = format!("{payload}\r\nnext\r\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;

        // First read: the full cap of payload with the boundary CRLF
        // consumed as the record terminator. Round-12: the chunk is still
        // `capped` — that flag tells the caller "do not strip", and the
        // payload's last byte may be legitimate content (a `\r` at
        // position cap-1 would previously have been eaten by the strip).
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert!(
            r1.capped,
            "boundary-terminated chunk stays capped (no strip)"
        );
        assert_eq!(first.as_slice(), payload.as_bytes());

        // Second read is `next\r\n` — NOT the orphaned `\r\n` remainder.
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert_eq!(
            second, b"next\r\n",
            "no fabricated blank frame before `next`"
        );
        assert!(!r2.capped);

        // EOF.
        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(r3.len, 0);
        assert!(third.is_empty());
    }

    /// A lone `\r` at the cap boundary (not followed by `\n`) is record
    /// content, not a terminator — the chunk stays capped (round-5 rule
    /// still holds under the round-11 CRLF handling).
    #[test]
    fn read_capped_record_lone_cr_at_boundary_stays_capped() {
        let prefix = "a".repeat(MAX_LOG_RECORD_BYTES - 1);
        let input = format!("{prefix}\rX\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert!(r1.capped, "lone CR at the boundary is content, not CRLF");
        assert_eq!(first.last(), Some(&b'\r'));
    }

    /// Round-16 self-check P2: a CR parked at the cap boundary when the
    /// stream ENDS must not come back as a record. The capped chunk was
    /// already framed without the parked byte, and a trailing CR at EOF is
    /// the historical cleanup case — one record, trailing CR stripped.
    /// Returning the parked byte as a CR-only record made the caller's
    /// strip produce an empty buffer that was still encrypted and appended:
    /// a fabricated blank frame after every cap-boundary record whose stream
    /// ended on a lone CR (where the pre-chunker emitted exactly one frame).
    #[test]
    fn read_capped_record_pending_cr_at_eof_is_discarded_not_a_record() {
        let payload = "a".repeat(MAX_LOG_RECORD_BYTES);
        // Windows: exactly the cap of payload, then the lone `\r` — and the
        // stream ends (the `X` of the `\rX` content case never comes).
        let mut reader = ChunkedReader {
            parts: [payload.clone().into_bytes(), b"\r".to_vec()]
                .into_iter()
                .collect(),
        };

        // First read: the capped chunk; the lone `\r` is parked (it could
        // still be content per round-5 if a byte follows).
        let mut pending_cr = false;
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert!(r1.capped);
        assert!(pending_cr);
        assert_eq!(first.as_slice(), payload.as_bytes());

        // EOF resolution: the parked CR is the historical trailing-CR
        // cleanup byte — no record (previously len=1, capped=false, which
        // the caller stripped to empty and encrypted as a blank frame).
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert!(r2.terminator_only, "EOF-parked CR must not become a record");
        assert_eq!(r2.len, 0);
        assert!(second.is_empty());
        assert!(!pending_cr);

        // The stream is at EOF.
        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(r3.len, 0);
        assert!(!r3.terminator_only);
    }

    /// A `BufRead` whose fill_buf windows are exactly the given parts —
    /// models a pipe that splits writes at arbitrary boundaries (far
    /// coarser control than BufReader's fixed 8 KiB coalescing).
    struct ChunkedReader {
        parts: std::collections::VecDeque<Vec<u8>>,
    }
    impl std::io::Read for ChunkedReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.fill_buf()?.len().min(out.len());
            out[..n].copy_from_slice(&self.fill_buf()?[..n]);
            self.consume(n);
            Ok(n)
        }
    }
    impl std::io::BufRead for ChunkedReader {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            while self.parts.front().is_some_and(Vec::is_empty) {
                self.parts.pop_front();
            }
            Ok(self.parts.front().map(|v| v.as_slice()).unwrap_or(&[]))
        }
        fn consume(&mut self, n: usize) {
            if let Some(front) = self.parts.front_mut() {
                front.drain(..n);
            }
        }
    }

    /// Round-12 review finding (P2, split CRLF at the record cap): when a
    /// child writes exactly MAX_LOG_RECORD_BYTES of payload and the pipe
    /// exposes the trailing `\r` before the `\n`, the boundary peek sees
    /// only a lone `\r` and cannot classify it. The pending-CR state must
    /// defer the decision to the next call, which resolves the pair into
    /// a consumed terminator — no fabricated blank frame and no orphaned
    /// `\r\n` record between the capped chunk and `next`.
    #[test]
    fn read_capped_record_handles_split_crlf_at_cap() {
        let payload = "a".repeat(MAX_LOG_RECORD_BYTES);
        // Windows: exactly the cap of payload, then the lone `\r`, then
        // the `\n` and the next record — a pipe that split the CRLF
        // terminator across writes.
        let mut reader = ChunkedReader {
            parts: [
                payload.clone().into_bytes(),
                b"\r".to_vec(),
                b"\nnext\n".to_vec(),
            ]
            .into_iter()
            .collect(),
        };

        // First read: the capped chunk. The lone `\r` is parked as
        // pending state (undecidable — it could be content per round-5),
        // NOT consumed into the record.
        let mut pending_cr = false;
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert!(r1.capped, "undecided boundary CR keeps the chunk capped");
        assert!(pending_cr, "boundary CR is preserved as pending state");
        assert_eq!(first.as_slice(), payload.as_bytes());
        assert!(
            !first.ends_with(b"\r"),
            "the CR byte is not record content here"
        );

        // Second read resolves the pending CR into the CRLF terminator: no
        // record bytes — the caller just reads on. Previously this call
        // returned the orphaned `\r\n`, which the caller's strip emptied
        // and encrypted as a bogus blank frame between the capped record
        // and `next`.
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert!(r2.terminator_only, "pending CR resolves into consumed CRLF");
        assert!(second.is_empty());
        assert!(!pending_cr);

        // The stream continues with `next` — no `\r\n` remainder.
        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(third.as_slice(), b"next\n");
        assert!(!r3.capped);
        assert!(!r3.terminator_only);

        // EOF.
        let mut fourth = Vec::new();
        let r4 = read_capped_record(&mut reader, &mut fourth, &mut pending_cr).unwrap();
        assert_eq!(r4.len, 0);
        assert!(!r4.terminator_only);
    }

    /// Round-5 rule under the round-12 pending-CR machinery: a lone `\r`
    /// parked at the boundary that turns out to be CONTENT (the next byte
    /// is not `\n`) must survive verbatim at the head of the next chunk —
    /// the pending state must neither swallow it nor duplicate it.
    #[test]
    fn read_capped_record_pending_cr_resolved_as_content() {
        let payload = "a".repeat(MAX_LOG_RECORD_BYTES);
        let input = format!("{payload}\rX\nsecond\n");
        let mut reader = ChunkedReader {
            parts: [
                payload.clone().into_bytes(),
                b"\r".to_vec(),
                b"X\nsecond\n".to_vec(),
            ]
            .into_iter()
            .collect(),
        };

        let mut pending_cr = false;
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES);
        assert!(r1.capped, "undecided CR keeps the chunk capped");
        assert_eq!(first.as_slice(), payload.as_bytes());
        assert!(pending_cr);

        // Next window exposes `X...`: the parked CR was content and is
        // prepended to this chunk — nothing swallowed, nothing replayed.
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert!(!r2.terminator_only);
        assert_eq!(second.as_slice(), b"\rX\n");

        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(third.as_slice(), b"second\n");
        assert!(!r3.terminator_only);

        // Full reassembly preserves the CR byte exactly once.
        let mut reassembled = first.clone();
        reassembled.extend_from_slice(&second);
        reassembled.extend_from_slice(&third);
        assert_eq!(reassembled, input.as_bytes());
    }

    /// Round-13 review P2: a CRLF-terminated record with exactly
    /// cap-1 payload bytes fills the capped buffer with the terminator's
    /// `\r` and leaves the `\n` just past the cap window. The buffered
    /// `\r` plus the consumed `\n` are the two-byte terminator: the `\r`
    /// must be popped, matching what the short-record strip does at every
    /// other record length (previously the `\r` was encrypted as record
    /// content, so CLI output differed for the same record at cap-1).
    #[test]
    fn read_capped_record_strips_crlf_when_cr_fills_last_cap_byte() {
        let payload = "a".repeat(MAX_LOG_RECORD_BYTES - 1);
        let input = format!("{payload}\r\nnext\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        // The buffer held cap bytes (payload + the terminator's CR) and
        // the pop removed the CR: the record is the cap-1 payload bytes.
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES - 1);
        // The chunk stays `capped` (do-not-strip by the caller) — the
        // terminator was already removed by read_capped_record itself.
        assert!(r1.capped);
        assert_eq!(first.as_slice(), payload.as_bytes());
        assert_eq!(first.last(), Some(&b'a'), "the terminator CR is stripped");

        // The next record is `next` — no orphaned terminator bytes.
        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert_eq!(second.as_slice(), b"next\n");
        assert!(!r2.capped);

        // EOF.
        let mut third = Vec::new();
        let r3 = read_capped_record(&mut reader, &mut third, &mut pending_cr).unwrap();
        assert_eq!(r3.len, 0);
    }

    /// The boundary-LF pop removes exactly ONE buffered byte — the
    /// terminator's CR. A record whose CONTENT ends in a CR right before a
    /// CRLF terminator landing at the boundary keeps that content CR, the
    /// same content-preservation policy the consume-`\r\n`-at-boundary arm
    /// pins (round-12): the terminator's own CR is consumed, everything
    /// before it is record content.
    #[test]
    fn read_capped_record_keeps_content_cr_before_boundary_lf() {
        // Content is cap-1 bytes ending in `\r`; the terminator CRLF
        // straddles the cap window: its `\r` is the buffer's last byte,
        // its `\n` is the boundary peek.
        let payload = format!("{}\r", "a".repeat(MAX_LOG_RECORD_BYTES - 2));
        let input = format!("{payload}\r\nnext\n");
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;
        let mut first = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut first, &mut pending_cr).unwrap();
        assert_eq!(r1.len, MAX_LOG_RECORD_BYTES - 1);
        assert!(r1.capped);
        assert_eq!(
            first.as_slice(),
            payload.as_bytes(),
            "the terminator's CR is popped, the content CR survives"
        );

        let mut second = Vec::new();
        let r2 = read_capped_record(&mut reader, &mut second, &mut pending_cr).unwrap();
        assert_eq!(second.as_slice(), b"next\n");
        assert!(!r2.capped);
    }

    /// CR/LF terminators are still stripped from records that ended at a
    /// real newline (or EOF) — the historical cleanup behavior.
    #[test]
    fn read_capped_record_strips_terminators_on_complete_records() {
        let input = "line-one\nline-two\r\nline-three\r\n";
        let mut reader = std::io::BufReader::new(input.as_bytes());
        let mut pending_cr = false;
        let mut buf = Vec::new();
        let r1 = read_capped_record(&mut reader, &mut buf, &mut pending_cr).unwrap();
        assert_eq!(buf, b"line-one\n");
        assert!(!r1.capped);
        let r2 = read_capped_record(&mut reader, &mut buf, &mut pending_cr).unwrap();
        assert_eq!(buf, b"line-two\r\n");
        assert!(!r2.capped);
        let r3 = read_capped_record(&mut reader, &mut buf, &mut pending_cr).unwrap();
        assert_eq!(buf, b"line-three\r\n");
        assert!(!r3.capped);
    }

    // ---- cap#410: config-store delivery to the workload environment ----

    use std::collections::HashSet;

    fn config_fixture() -> PathBuf {
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn existing_set(keys: &[&str]) -> HashSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn config_env_delivers_present_keys() {
        let dir = config_fixture();
        fs::write(dir.join("FEATURE_FLAG"), b"enabled").unwrap();
        let collected = collect_config_env(&dir, &existing_set(&[]));
        assert_eq!(
            collected.entries,
            vec![("FEATURE_FLAG".to_string(), OsString::from("enabled"))]
        );
        assert!(collected.warning_lines().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_env_skips_reserved_keys_with_counted_reasons() {
        let dir = config_fixture();
        for key in [
            "CAP_SECRET",
            "ENCLAVA_X",
            "LD_PRELOAD",
            "PATH",
            "HOME",
            "IFS",
            "KBS_URL",
        ] {
            fs::write(dir.join(key), b"v").unwrap();
        }
        fs::write(dir.join("OK_KEY"), b"v").unwrap();
        let collected = collect_config_env(&dir, &existing_set(&[]));
        assert_eq!(collected.entries.len(), 1, "only the ordinary key survives");
        assert_eq!(collected.reserved, 7);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_env_skips_values_with_nul() {
        let dir = config_fixture();
        fs::write(dir.join("WITH_NUL"), b"a\0b").unwrap();
        let collected = collect_config_env(&dir, &existing_set(&[]));
        assert!(collected.entries.is_empty());
        assert_eq!(collected.nul_value, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_env_skips_oversize_values_and_caps_the_total() {
        let dir = config_fixture();
        // One key over the per-key cap.
        fs::write(dir.join("TOO_BIG"), vec![b'x'; MAX_CONFIG_VALUE_BYTES + 1]).unwrap();
        // Five keys whose values individually fit the per-key cap but
        // together exceed the 256 KiB total: at 64 KiB each, the first
        // four fill the budget exactly and the fifth is the one that
        // would push the running total past it.
        let near = MAX_CONFIG_VALUE_BYTES;
        for key in ["A_KEY", "B_KEY", "C_KEY", "D_KEY", "E_KEY"] {
            fs::write(dir.join(key), vec![b'y'; near]).unwrap();
        }
        let collected = collect_config_env(&dir, &existing_set(&[]));
        assert_eq!(collected.oversize, 1);
        // Deterministic order: A..D inject (exactly 256 KiB), E_KEY is
        // skipped by the total cap.
        assert_eq!(collected.entries.len(), 4, "only the budget fits");
        assert_eq!(
            collected.value_bytes, MAX_CONFIG_TOTAL_BYTES,
            "the budget fills exactly"
        );
        assert_eq!(collected.total_cap, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_env_never_overrides_container_spec_keys() {
        let dir = config_fixture();
        fs::write(dir.join("FEATURE_FLAG"), b"from-store").unwrap();
        let collected = collect_config_env(&dir, &existing_set(&["FEATURE_FLAG"]));
        assert!(collected.entries.is_empty());
        assert_eq!(collected.existing, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn empty_config_dir_is_the_plain_exec_case() {
        let dir = config_fixture();
        let collected = collect_config_env(&dir, &existing_set(&[]));
        assert!(collected.entries.is_empty());
        assert!(collected.warning_lines().is_empty());
        // An absent directory behaves the same: nothing injected, no
        // warning, plain exec.
        let absent = collect_config_env(&dir.join("nope"), &existing_set(&[]));
        assert!(absent.entries.is_empty());
        assert!(absent.warning_lines().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_env_skips_invalid_names_and_non_regular_files() {
        let dir = config_fixture();
        fs::write(dir.join("1_STARTS_DIGIT"), b"v").unwrap();
        fs::write(dir.join("has-dash"), b"v").unwrap();
        fs::write(dir.join("ok_key"), b"v").unwrap();
        fs::create_dir(dir.join("subdir")).unwrap();
        #[cfg(unix)]
        std::os::unix::net::UnixListener::bind(dir.join("fifo-like-socket")).unwrap();
        let collected = collect_config_env(&dir, &existing_set(&[]));
        assert_eq!(collected.entries.len(), 1);
        assert_eq!(collected.invalid_name, 2);
        assert!(
            collected.not_regular >= 2,
            "subdir and socket skipped, not read"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn skip_warnings_carry_no_key_names_and_never_values() {
        let dir = config_fixture();
        fs::write(dir.join("CAP_SECRET_VALUE"), b"secret-value-never-logged").unwrap();
        fs::write(dir.join("PATH"), b"/bin:/usr/bin").unwrap();
        fs::write(dir.join("1_BAD"), b"v").unwrap();
        let collected = collect_config_env(&dir, &existing_set(&[]));
        let lines = collected.warning_lines();
        assert_eq!(
            lines.len(),
            2,
            "reserved and invalid-name reasons: {lines:?}"
        );
        for line in &lines {
            assert!(
                !line.contains("CAP_SECRET_VALUE"),
                "key name leaked: {line}"
            );
            assert!(!line.contains("PATH"), "key name leaked: {line}");
            assert!(!line.contains("secret-value"), "value leaked: {line}");
            assert!(line.starts_with("enclava-wait-exec: skipped "));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_dir_resolver_binds_prod_strict_to_the_compiled_default() {
        // SAFETY: process-global env mutation; the CI suite runs with
        // --test-threads=1, matching every other env-mutating test here.
        unsafe { env::set_var("CAP_CONFIG_DIR", "/nonexistent-config-override") };
        let resolved = config_dir_path();
        if cfg!(feature = "prod-strict") {
            assert_eq!(resolved, PathBuf::from(DEFAULT_CONFIG_DIR));
        } else {
            assert_eq!(resolved, PathBuf::from("/nonexistent-config-override"));
        }
        unsafe { env::remove_var("CAP_CONFIG_DIR") };
    }

    // The two spawn-site tests steer the store with CAP_CONFIG_DIR, which
    // prod-strict deliberately ignores (the resolver test pins that
    // binding); the pure collector tests above run in BOTH modes.
    #[cfg(all(unix, not(feature = "prod-strict")))]
    #[test]
    fn plain_exec_site_child_carries_config_keys() {
        let dir = config_fixture();
        fs::write(dir.join("FEATURE_FLAG"), b"enabled").unwrap();
        let out = dir.join("child-env");
        // SAFETY: as above.
        unsafe { env::set_var("CAP_CONFIG_DIR", &dir) };
        let mut command = plain_workload_command(
            OsString::from("/bin/sh").as_os_str(),
            &[
                OsString::from("-c"),
                OsString::from(format!("printenv > {}", out.display())),
            ],
        );
        let child = command.spawn().expect("spawn the plain workload command");
        child.wait_with_output().unwrap();
        let observed = fs::read_to_string(&out).unwrap();
        assert!(
            observed.contains("FEATURE_FLAG=enabled"),
            "child env missing the config key: {observed}"
        );
        unsafe { env::remove_var("CAP_CONFIG_DIR") };
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(unix, not(feature = "prod-strict")))]
    #[test]
    fn encrypted_logs_spawn_site_child_carries_config_keys() {
        let dir = config_fixture();
        fs::write(dir.join("FEATURE_FLAG"), b"enabled").unwrap();
        let out = dir.join("child-env");
        // SAFETY: as above.
        unsafe { env::set_var("CAP_CONFIG_DIR", &dir) };
        let mut command = encrypted_logs_child_command(
            OsString::from("/bin/sh").as_os_str(),
            &[
                OsString::from("-c"),
                OsString::from(format!("printenv > {}", out.display())),
            ],
        );
        let child = command
            .spawn()
            .expect("spawn the encrypted-logs workload command");
        child.wait_with_output().unwrap();
        let observed = fs::read_to_string(&out).unwrap();
        assert!(
            observed.contains("FEATURE_FLAG=enabled"),
            "child env missing the config key: {observed}"
        );
        unsafe { env::remove_var("CAP_CONFIG_DIR") };
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod round19_tests {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn restart_after_an_interrupted_rotation_keeps_frames_and_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("web.jsonl");
        let pad = "x".repeat(1024 * 1024);
        let records: Vec<String> = (1..=33)
            .map(|n| format!("{{\"sequence\":{n},\"pad\":\"{pad}\"}}\n"))
            .collect();
        let old = records.concat();
        fs::write(&path, &old).unwrap();

        let mut spool = open_log_spool(&path).unwrap();
        INTERRUPT_BEFORE_RENAME.set(true);
        rotate_spool_if_needed(&mut spool, 0, &path).unwrap_err();
        drop(spool);
        let temps = || {
            fs::read_dir(dir.path())
                .unwrap()
                .filter(|entry| {
                    let name = entry.as_ref().unwrap().file_name();
                    is_log_rotation_temp_name(name.as_encoded_bytes(), b"web.jsonl")
                })
                .count()
        };
        assert_eq!(temps(), 1);
        assert!(fs::read_to_string(&path).unwrap() == old);

        // The restart: the next wrapper's whole run over the same spool.
        let keypair =
            enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");
        let recipient = enclava_common::log_encryption::validate_public_key(
            "test-key".to_string(),
            keypair.public_key_base64url,
            keypair.public_key_sha256,
        )
        .unwrap();
        let logs = EncryptedLogConfig {
            recipient,
            context: LogFrameContext {
                org_id: "org".to_string(),
                app_name: "app".to_string(),
                deployment_id: "deployment".to_string(),
            },
            spool_path: path.clone(),
            container: "web".to_string(),
        };
        let code = run_with_encrypted_logs(
            OsString::from("/bin/sh"),
            vec![OsString::from("-c"), OsString::from("echo line")],
            logs,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(temps(), 0);

        // Its one frame rotated the spool: the whole records within the last
        // LOG_SPOOL_KEEP_BYTES (27 to 33), unchanged, then that frame under
        // the next sequence.
        let after = fs::read_to_string(&path).unwrap();
        let retained = records[26..].concat();
        assert!(after.starts_with(&retained));
        let new_frame = &after[retained.len()..];
        assert_eq!(new_frame.lines().count(), 1);
        let frame: serde_json::Value = serde_json::from_str(new_frame).unwrap();
        assert_eq!(frame["sequence"].as_u64(), Some(34));
    }

    /// Round-19 review P2: rotation temps must be unpredictable AND
    /// exclusive — the old predictable `<spool>.rotate.<pid>` path let a
    /// racing workload plant a FIFO that `create(true)` then opened (and
    /// blocked on) while the spool mutex was held. Now every temp gets a
    /// fresh random suffix under create_new (O_EXCL), so a pre-planted
    /// FIFO at any guessed name is simply never opened.
    #[test]
    fn rotation_temps_are_random_and_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        let mut spool = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        // Force one rotation and capture the temp name in use.
        let big = vec![b'x'; LOG_SPOOL_ROTATE_BYTES as usize + 1];
        spool.write_all(&big).unwrap();
        let names_before: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        rotate_spool_if_needed(&mut spool, 0, &path).unwrap();
        let names_after: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        // No leftover temp files remain after a successful rotation.
        assert!(
            !names_after.iter().any(|n| n.contains(".rotate.")),
            "successful rotation must not leave temp files: {names_after:?}"
        );
        // And the temp name is not the predictable pid-based one.
        assert!(
            !names_before
                .iter()
                .chain(names_after.iter())
                .any(|n| n == &format!("spool.jsonl.rotate.{}", process::id())),
            "the predictable pid-based temp name must never be used"
        );
    }
}

#[cfg(test)]
mod storage_gate_tests {
    use super::*;

    const THIS_START: ContainerStart = ContainerStart {
        pid: 4242,
        start_time_ticks: 77,
    };

    fn plan_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn write_plan(dir: &Path, containers: serde_json::Value) -> PathBuf {
        let path = dir.join(STORAGE_PLAN_FILE_NAME);
        let body = serde_json::json!({"version": 1, "containers": containers});
        fs::write(&path, body.to_string()).unwrap();
        path
    }

    /// A plan entry for `container`, bound for `start`.
    fn entry(
        container: &str,
        start: ContainerStart,
        binds: &[(&Path, u64, u64)],
    ) -> serde_json::Value {
        serde_json::json!({
            "container": container,
            "takes_storage_paths": true,
            "pid": start.pid,
            "start_time_ticks": start.start_time_ticks,
            "binds": binds
                .iter()
                .map(|(target, dev, ino)| {
                    serde_json::json!({"mount_path": target, "dev": dev, "ino": ino})
                })
                .collect::<Vec<_>>(),
        })
    }

    #[test]
    fn plan_path_sits_beside_the_ready_file() {
        assert_eq!(
            storage_plan_path(Path::new(DEFAULT_READY_FILE)),
            PathBuf::from("/run/enclava/storage-plan")
        );
    }

    #[test]
    fn the_plan_read_limit_is_the_one_enclava_init_publishes_within() {
        // enclava-init refuses to publish a plan beyond its
        // STORAGE_PLAN_MAX_BYTES; the two limits are one number.
        // (crates/enclava-init/src/main/namespace_bind.rs).
        assert_eq!(MAX_STORAGE_PLAN_BYTES, 256 * 1024);
    }

    #[test]
    fn a_missing_plan_holds_the_workload() {
        let dir = plan_dir();
        assert_eq!(
            storage_gate(&dir.path().join(STORAGE_PLAN_FILE_NAME), "web", THIS_START),
            StorageGate::Pending("the storage plan is missing")
        );
    }

    #[test]
    fn a_malformed_oversized_or_unknown_version_plan_holds_the_workload() {
        let dir = plan_dir();
        let path = dir.path().join(STORAGE_PLAN_FILE_NAME);
        let gate = |body: &str| {
            fs::write(&path, body).unwrap();
            storage_gate(&path, "web", THIS_START)
        };
        assert_eq!(
            gate("ready"),
            StorageGate::Pending("the storage plan is malformed")
        );
        // A plan that does not say which containers it covers covers none
        // of them; it must not read as "no storage paths".
        assert_eq!(
            gate(r#"{"version":1}"#),
            StorageGate::Pending("the storage plan is malformed")
        );
        assert_eq!(
            gate(r#"{"version":1,"binds":[]}"#),
            StorageGate::Pending("the storage plan is malformed")
        );
        assert_eq!(
            gate(
                r#"{"version":1,"containers":[{"container":"web","takes_storage_paths":true,"pid":4242,"start_time_ticks":77}]}"#
            ),
            StorageGate::Pending("the storage plan is malformed")
        );
        // An entry that does not say whether the container takes storage
        // paths is not one that says it takes none.
        assert_eq!(
            gate(
                r#"{"version":1,"containers":[{"container":"web","pid":4242,"start_time_ticks":77,"binds":[]}]}"#
            ),
            StorageGate::Pending("the storage plan is malformed")
        );
        assert_eq!(
            gate(r#"{"version":2,"containers":[]}"#),
            StorageGate::Pending("the storage plan version is not supported")
        );
        let padding = " ".repeat(MAX_STORAGE_PLAN_BYTES as usize);
        assert_eq!(
            gate(&format!(r#"{{"version":1,"containers":[]}}{padding}"#)),
            StorageGate::Pending("the storage plan is too large")
        );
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
    fn a_container_the_plan_does_not_name_is_held() {
        let dir = plan_dir();
        let missing = StorageGate::Pending("the storage plan does not name this container");
        // A plan that names nobody, and one that names only other
        // containers, bound or not.
        let plan = write_plan(dir.path(), serde_json::json!([]));
        assert_eq!(storage_gate(&plan, "web", THIS_START), missing);
        assert_eq!(storage_gate(&plan, "tenant-ingress", THIS_START), missing);
        let plan = write_plan(
            dir.path(),
            serde_json::json!([
                without_storage("tenant-ingress"),
                entry("worker", THIS_START, &[])
            ]),
        );
        assert_eq!(storage_gate(&plan, "web", THIS_START), missing);
    }

    #[test]
    fn a_container_named_without_storage_paths_starts() {
        let dir = plan_dir();
        // Another container's unbound paths do not hold this one, and its
        // own entry holds no other.
        let plan = write_plan(
            dir.path(),
            serde_json::json!([
                entry(
                    "web",
                    ContainerStart {
                        pid: 0,
                        start_time_ticks: 0
                    },
                    &[]
                ),
                without_storage("tenant-ingress")
            ]),
        );
        assert_eq!(
            storage_gate(&plan, "tenant-ingress", THIS_START),
            StorageGate::Bound
        );
        assert_eq!(
            storage_gate(&plan, "web", THIS_START),
            StorageGate::Pending("the storage paths are not bound for this start")
        );
        // Named twice, once with storage paths: those are still required.
        let plan = write_plan(
            dir.path(),
            serde_json::json!([
                without_storage("web"),
                entry(
                    "web",
                    ContainerStart {
                        pid: 0,
                        start_time_ticks: 0
                    },
                    &[]
                )
            ]),
        );
        assert_eq!(
            storage_gate(&plan, "web", THIS_START),
            StorageGate::Pending("the storage paths are not bound for this start")
        );
    }

    #[test]
    fn a_plan_for_another_start_of_this_container_holds_the_workload() {
        let dir = plan_dir();
        let target = dir.path().join("data");
        fs::create_dir(&target).unwrap();
        let meta = fs::metadata(&target).unwrap();
        let bound_here = [(target.as_path(), meta.dev(), meta.ino())];
        // Every path the plan lists is the listed object in this container,
        // but the plan was made for the start before this one (or for a
        // later process that reused the pid).
        for other in [
            ContainerStart {
                pid: THIS_START.pid + 1,
                start_time_ticks: THIS_START.start_time_ticks,
            },
            ContainerStart {
                pid: THIS_START.pid,
                start_time_ticks: THIS_START.start_time_ticks - 1,
            },
        ] {
            let plan = write_plan(
                dir.path(),
                serde_json::json!([entry("web", other, &bound_here)]),
            );
            assert_eq!(
                storage_gate(&plan, "web", THIS_START),
                StorageGate::Pending("the storage paths are not bound for this start")
            );
        }
        let plan = write_plan(
            dir.path(),
            serde_json::json!([entry("web", THIS_START, &bound_here)]),
        );
        assert_eq!(storage_gate(&plan, "web", THIS_START), StorageGate::Bound);
    }

    #[test]
    fn a_storage_path_must_be_the_planned_object() {
        let dir = plan_dir();
        let target = dir.path().join("data");
        fs::create_dir(&target).unwrap();
        let meta = fs::metadata(&target).unwrap();
        let plan_for = |dev: u64, ino: u64| {
            write_plan(
                dir.path(),
                serde_json::json!([entry("web", THIS_START, &[(target.as_path(), dev, ino)])]),
            )
        };

        // The restarted container's own directory: same path, other object.
        let plan = plan_for(meta.dev(), meta.ino() + 1);
        assert_eq!(
            storage_gate(&plan, "web", THIS_START),
            StorageGate::Pending("a storage path is not on the encrypted volume")
        );
        let plan = plan_for(meta.dev() + 1, meta.ino());
        assert_eq!(
            storage_gate(&plan, "web", THIS_START),
            StorageGate::Pending("a storage path is not on the encrypted volume")
        );
        let plan = plan_for(meta.dev(), meta.ino());
        assert_eq!(storage_gate(&plan, "web", THIS_START), StorageGate::Bound);

        fs::remove_dir(&target).unwrap();
        assert_eq!(
            storage_gate(&plan, "web", THIS_START),
            StorageGate::Pending("a storage path is missing")
        );
    }
}
