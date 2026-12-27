//! Carry-over of a TLS store left on the state volume.
//!
//! The tls-state volume is mounted below the state volume's mount point,
//! so the state volume has a directory at the path of the TLS store. A
//! boot that mounted the two volumes in the other order kept its
//! certificate and private key in that directory. Mounted parents first,
//! the tls-state volume covers the directory and the provisioning step
//! works on the tls-state volume only.
//!
//! [`LeftoverTlsStore::open`] opens that directory once the state volume
//! is mounted, before the tls-state volume is mounted over it, and reads
//! nothing. [`LeftoverTlsStore::carry_over_into`] then decides, once, what
//! the store on the tls-state volume holds from then on (the rows are on
//! `decide`), and records that it decided. Only when a decision is needed
//! does it read the leftover's files, through the directory it kept open.
//! With the record in place and a certificate or key in the store, later
//! boots do not read the leftover.
//!
//! Nothing on the state volume is changed. On the tls-state volume the
//! store's `certificates` directory changes as one generation: the new one
//! is built next to it, the two are exchanged in one step, and the old one
//! is moved to `carry-over/superseded`, whatever it holds. The store
//! therefore has either the complete old generation or the complete new
//! one, also when a boot stops in between; the next boot finishes the
//! change or removes what was built and decides again. `carry-over` is
//! next to the store at the root of the tls-state volume, not inside it,
//! so nothing of the carry-over is copied with the store into the runtime
//! handoff.
//!
//! The provisioning step creates a new key only when the state volume has
//! no certificate and no key at all, or only something that is not a plain
//! store. Where it has an identity that cannot be carried over now, and
//! the store on the tls-state volume has no certificate or key to go on
//! with, the boot ends with an error and that store is not written to. A
//! leftover that cannot be read ends the boot as long as no decision is
//! recorded, whatever that store has. So does a store that cannot be
//! inspected or written, and an exchange of the two directories that is
//! refused. The next boot starts again.
//!
//! Limits. Between two stores whose certificates can both serve, the
//! leftover replaces the other only when it was used later, and that is
//! read from the status-change times of the files. The reading can name
//! the wrong store after a last boot that chose the other store and then
//! failed, and when the guest clock moved back between boots. The workload
//! then goes on with its other existing certificate and key, and the
//! generation that was replaced stays in `carry-over/superseded`. A
//! second generation is not archived over it: a change that would need to
//! is not made.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use anyhow::anyhow;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag};
use nix::sys::stat::Mode;
use zeroize::Zeroizing;

use super::{
    ACME_RETRY_RELATIVE_PATH, CERT_RELATIVE_PATH, KEY_RELATIVE_PATH, MAX_ACME_RETRY_MARKER_BYTES,
    acme_retry_marker_path, cert_path, key_path, retained_chain_is_valid_now,
    retained_key_would_be_reused, retained_pair_would_be_kept,
};
use crate::config::Config;
use crate::safe_diagnostics::{InitFailedStep, InitStepError};
use crate::writes;

/// Most bytes read from a certificate or key file, of the leftover and of
/// the store on the tls-state volume alike. A certificate chain and a
/// private key are a few KiB each; a larger file is refused.
const MAX_LEFTOVER_FILE_BYTES: usize = 64 * 1024;

/// The carry-over's own directory. It is next to the store, at the root of
/// the tls-state volume, and not inside it: what is in the store is copied
/// into the runtime handoff, and nothing of the carry-over is. It holds
/// the record that the carry-over decided and the generation it replaced.
const RECORDS_DIR: &str = "carry-over";
const RECORDS_DIR_MODE: u32 = 0o700;

/// Written once the carry-over has decided.
const DONE_FILE: &str = "done";
const DONE_CONTENT: &[u8] = b"tls carry-over decided\n";

/// The store's `certificates` directory as it was before a new generation
/// took its place. It is never overwritten.
const SUPERSEDED_DIR: &str = "superseded";

/// Appended to the name of the store's `certificates` directory: where a
/// new generation is built, and where the old one is after the exchange.
const INCOMING_SUFFIX: &str = ".incoming";

/// Written into a new generation before anything else, and removed from it
/// once the old generation is out of the way. A directory with this file
/// is a new generation. In the store's `certificates` directory it says
/// that the exchange happened, so what is at the incoming name is the old
/// generation. Without it there, the exchange did not happen, and what is
/// at the incoming name is a new generation that was never in use.
const NEW_GENERATION_FILE: &str = "carry-over.new";
const NEW_GENERATION_CONTENT: &[u8] = b"tls carry-over generation\n";

// Why a leftover is not a plain store. Fixed phrases: they are logged, and
// nothing read from the state volume is.
const REFUSED_PATH: &str = "its path is not a plain path below the mount point";
const REFUSED_DIRECTORY: &str = "a directory on its path is not a plain directory";
const REFUSED_FILE: &str = "one of its files is not a regular file";
const REFUSED_SIZE: &str = "one of its files is larger than its size limit";

// Why the store on the tls-state volume is left or kept as it is, or why
// the boot ends.
const NOT_PROVISIONED: &str = "this workload has no broker-issued TLS certificate";
const STORE_NOT_REGULAR: &str =
    "the certificate or key path on the tls-state volume is not a regular file";
const LEFTOVER_UNREADABLE: &str = "it could not be read";
const LEFTOVER_WITHOUT_KEY: &str = "it has a certificate without a private key";
const LONE_KEY_STORE_NOT_EMPTY: &str =
    "it has a private key without a certificate, and the tls-state volume has a key or certificate";
const LONE_KEY_NOT_USABLE: &str = "provisioning would not use its private key";
const NOT_RETAINABLE: &str = "provisioning would not keep its certificate and key";
const LEFTOVER_NOT_SERVING: &str = "its certificate cannot serve as it is: expired, not valid yet, or missing a configured hostname";
const LEFTOVER_DUE: &str =
    "its certificate is due for renewal, and the certificate on the tls-state volume can serve";
const LEFTOVER_NOT_USED_LATER: &str =
    "it was not used later than the certificate and key on the tls-state volume, which can serve";
const SUPERSEDED_EXISTS: &str = "the tls-state volume already has a superseded generation";

/// When a file last changed status (`st_ctime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct StatusChange {
    seconds: i64,
    nanoseconds: i64,
}

impl StatusChange {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            seconds: metadata.ctime(),
            nanoseconds: metadata.ctime_nsec(),
        }
    }
}

/// A file read from the leftover, with the status-change time of the file
/// it was read from.
struct LeftoverFile {
    bytes: Zeroizing<Vec<u8>>,
    changed: StatusChange,
}

/// The leftover's files, each of which may be missing.
#[derive(Default)]
struct LeftoverFiles {
    certificate: Option<LeftoverFile>,
    key: Option<LeftoverFile>,
    retry_marker: Option<Zeroizing<Vec<u8>>>,
}

/// The directory the state volume holds at the tls-state mount point,
/// opened before the tls-state volume is mounted over it. Nothing is read
/// from it until a decision needs it.
pub struct LeftoverTlsStore {
    /// The opened directory; none when there is none.
    root: Option<OwnedFd>,
    /// The store's path below it.
    relative: PathBuf,
    /// Why the directory is not a plain one on a plain path.
    refused: Option<&'static str>,
    /// Why opening it failed.
    open_failure: Option<std::io::Error>,
}

/// What [`LeftoverTlsStore::carry_over_into`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarryOver {
    /// An earlier boot decided. The leftover was not read.
    AlreadyDecided,
    /// The state volume holds no certificate and no key.
    NoLeftover,
    /// The leftover's lone private key became the store's.
    KeyCopied,
    /// The leftover's key and certificate became the store's, which had
    /// no certificate.
    Adopted,
    /// The leftover's key and certificate replaced the store's.
    Replaced,
    /// The store already has what the leftover has, byte for byte.
    Identical,
    /// The store was kept as it is, for this reason.
    Kept(&'static str),
    /// The leftover is not a plain store, for this reason, and was ignored.
    Ignored(&'static str),
    /// The store was left alone and nothing was decided, for this reason.
    /// The leftover was not read.
    NotDecided(&'static str),
}

/// How a certificate stands with its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// The provisioning step would fail closed on the pair, or there is no
    /// complete pair.
    Unusable,
    /// The provisioning step would keep the pair, and it cannot serve as
    /// it is: the certificate is expired or misses a hostname, which takes
    /// an order with the same key, or it is not valid yet.
    Renewable,
    /// The pair can serve as it is: valid at this moment, without the
    /// tolerance the provisioning step has for a clock that is behind, and
    /// covering the configured hostnames. `due` when the provisioning step
    /// would renew it now.
    Serves { due: bool },
}

/// What the leftover has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leftover {
    /// No certificate and no key.
    Nothing,
    /// It exists and reading it failed.
    Unreadable,
    /// It is not a plain store, for this reason.
    Refused(&'static str),
    CertificateOnly,
    /// A key alone; `usable` when the provisioning step would build its
    /// first order from it.
    KeyOnly {
        usable: bool,
    },
    Pair(Standing),
}

/// What was observed of the two stores before anything is changed, as
/// plain values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observed {
    /// A certificate broker is configured, so the provisioning step works
    /// on this store. Without one, nothing else is looked at.
    provisioned: bool,
    /// The record of an earlier decision exists.
    decided: bool,
    /// The destination store has a certificate file.
    destination_certificate: bool,
    /// The destination store has a private key file.
    destination_key: bool,
    /// A certificate or key path in the destination is neither missing
    /// nor a regular file.
    destination_irregular: bool,
    /// The later status-change time of the destination's certificate and
    /// key.
    destination_used: Option<StatusChange>,
    /// How the destination's certificate stands with its key. Unusable
    /// also when the key is missing or one of the two could not be read
    /// within its size limit.
    destination_standing: Standing,
    /// The destination's `certificates` directory has something in it,
    /// which a new generation sends to the superseded directory.
    destination_generation: bool,
    /// A superseded generation exists.
    superseded: bool,
    leftover: Leftover,
    /// The later status-change time of the leftover's files.
    leftover_used: Option<StatusChange>,
    /// The destination has every file the leftover has, with the same
    /// bytes.
    identical: bool,
}

impl Observed {
    /// Nothing looked at.
    fn nothing(provisioned: bool) -> Self {
        Self {
            provisioned,
            decided: false,
            destination_certificate: false,
            destination_key: false,
            destination_irregular: false,
            destination_used: None,
            destination_standing: Standing::Unusable,
            destination_generation: false,
            superseded: false,
            leftover: Leftover::Nothing,
            leftover_used: None,
            identical: false,
        }
    }

    /// An earlier decision stands. Its record does not stand for a store
    /// with neither a certificate nor a key: there the provisioning step
    /// would create a key, which only a new decision allows.
    fn settled(&self) -> bool {
        self.decided && (self.destination_certificate || self.destination_key)
    }

    /// A decision is to be taken, for which the leftover is read.
    fn undecided(&self) -> bool {
        self.provisioned && !self.settled() && !self.destination_irregular
    }

    /// The leftover's files changed status later than the destination's.
    /// Equal times are not later.
    fn leftover_used_later(&self) -> bool {
        match (self.leftover_used, self.destination_used) {
            (Some(leftover_used), Some(destination_used)) => leftover_used > destination_used,
            (Some(_), None) => true,
            (None, _) => false,
        }
    }
}

/// What to do with the leftover.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    /// Nothing: an earlier boot decided.
    AlreadyDecided,
    /// Nothing is left to carry over. Record the decision.
    NothingToDo,
    /// Make the leftover's lone key the store's generation. Record.
    CopyKey,
    /// Make the leftover's key and certificate the store's generation,
    /// which has no certificate. Record.
    Adopt,
    /// Make them the store's generation in place of another certificate.
    /// Record.
    Replace,
    /// The destination already has what the leftover has. Record.
    Identical,
    /// Keep the destination as it is, for this reason. Record.
    Keep(&'static str),
    /// Ignore a leftover that is not a plain store, for this reason.
    /// Record.
    Ignore(&'static str),
    /// Leave the destination alone, for this reason, without a decision.
    Leave(&'static str),
    /// End the boot with this step, for this reason, without a decision.
    Fail(InitFailedStep, &'static str),
}

/// Decide what to do with the leftover. The first row that applies wins:
///
/// | leftover has | destination has | action |
/// |---|---|---|
/// | (not read) | anything, with no certificate broker configured | leave, no decision |
/// | (not read) | the record of a decision, and a certificate or a key | nothing |
/// | (not read) | a certificate or key path that is not a regular file | leave, no decision |
/// | no certificate and no key | anything | nothing to do |
/// | files that cannot be read | anything | end the boot |
/// | a store that is refused | anything | ignore, with a warning |
/// | certificate only | a certificate | keep |
/// | certificate only | no certificate | end the boot |
/// | key only | the same key | nothing (identical) |
/// | key only | a key or a certificate | keep |
/// | key only, not usable | neither | end the boot |
/// | key only, usable | neither | copy the key |
/// | pair, unusable | no certificate | end the boot |
/// | pair, renewable or serving | no certificate | adopt |
/// | pair | the same certificate and key | nothing (identical) |
/// | pair, unusable | another certificate | keep |
/// | pair, renewable or serving | a certificate that is unusable | replace |
/// | pair, renewable | a certificate that is renewable or serves | keep |
/// | pair, serves | a certificate that is renewable | replace |
/// | pair, serves, due for renewal | a certificate that serves | keep |
/// | pair, serves, not due | a certificate that serves, leftover not used later | keep |
/// | pair, serves, not due | a certificate that serves, leftover used later | replace |
///
/// Every action except "leave" and "end the boot" records that the
/// carry-over decided. The record does not stand for a store with neither
/// a certificate nor a key: there the provisioning step would create a
/// key, so the leftover is decided on again.
///
/// "Copy the key", "adopt" and "replace" put a new generation in the
/// store's place and send what the store has to the superseded directory.
/// When the store has something and a superseded generation exists, the
/// change is not made: the destination is kept if it has a certificate or
/// a key, and the boot ends if it has neither.
///
/// The provisioning step creates a new key only in the "nothing to do" and
/// "ignore" rows. A leftover identity that cannot be carried over now (a
/// pair the provisioning step would fail closed on, a certificate without
/// its key, a key it would not use) ends the boot when the destination has
/// no certificate, and files that cannot be read end it in any case,
/// because going on could let a new key take the identity's place. A store
/// that is refused is nothing enclava-init wrote, so it is not an
/// identity.
///
/// A certificate with its key is in one of three classes, for the
/// destination as for the leftover. It is "unusable" when the provisioning
/// step would fail closed on the pair, or a file of the pair is missing or
/// over its size limit. It is "renewable" when the provisioning step would
/// keep the pair and it cannot serve as it is: expired or missing a
/// configured hostname, which takes an order with the same key, or not
/// valid yet. It "serves" when its path to a trust anchor is valid at this
/// moment, without the provisioning step's tolerance for a clock that is
/// behind, and it covers the configured hostnames. A pair that serves is
/// "due for renewal" when the provisioning step would renew it now, by its
/// own rule.
///
/// A leftover never replaces a certificate of a better class, and an
/// unusable leftover replaces nothing. A leftover that the provisioning
/// step keeps replaces a certificate it would fail closed on, whatever the
/// times say, so that the boot goes on where it otherwise could not.
///
/// Between two certificates that serve, the leftover replaces the
/// destination's only when it is not due for renewal, so that it does not
/// expire before a boot that stopped is repeated, and was used later; at
/// equal times the destination is kept. Which store was used later is read
/// from the status-change time of the certificate and key files:
/// enclava-init re-owns the TLS store it uses at every boot, and re-owns
/// the certificate and key again after every run of the provisioning step,
/// the periodic renewal check included. Re-owning a file updates its
/// status-change time even when the owner stays the same, and a boot does
/// not reach the store it does not use: the leftover is covered by the
/// tls-state volume when the volumes are mounted parents first, and the
/// tls-state volume is covered by the state volume in the other order. The
/// filesystem sets that time itself, from the guest's clock at that boot;
/// it cannot be set to a chosen value through the file API. The module
/// documentation names the cases in which this reading is wrong.
///
/// This comparison rests on every boot re-owning the store it uses. Those
/// calls are in `prepare_mount_ownership` and
/// `provision_static_tls_certificate_with`.
fn decide(observed: &Observed) -> Action {
    if !observed.provisioned {
        return Action::Leave(NOT_PROVISIONED);
    }
    if observed.settled() {
        return Action::AlreadyDecided;
    }
    if observed.destination_irregular {
        return Action::Leave(STORE_NOT_REGULAR);
    }
    let has_certificate = observed.destination_certificate;
    let has_identity = has_certificate || observed.destination_key;
    // A new generation would send the present one to the superseded
    // directory, which has one already.
    let blocked = observed.destination_generation && observed.superseded;
    // The change is not made: the destination goes on with what it has, or
    // the boot ends where that would be a new key.
    let not_made = if has_identity {
        Action::Keep(SUPERSEDED_EXISTS)
    } else {
        Action::Fail(InitFailedStep::TlsWriteFailed, SUPERSEDED_EXISTS)
    };
    match observed.leftover {
        Leftover::Nothing => Action::NothingToDo,
        Leftover::Unreadable => Action::Fail(InitFailedStep::TlsDecodeFailed, LEFTOVER_UNREADABLE),
        Leftover::Refused(reason) => Action::Ignore(reason),
        Leftover::CertificateOnly if has_certificate => Action::Keep(LEFTOVER_WITHOUT_KEY),
        Leftover::CertificateOnly => {
            Action::Fail(InitFailedStep::TlsDecodeFailed, LEFTOVER_WITHOUT_KEY)
        }
        Leftover::KeyOnly { .. } if observed.identical => Action::Identical,
        Leftover::KeyOnly { .. } if has_identity => Action::Keep(LONE_KEY_STORE_NOT_EMPTY),
        Leftover::KeyOnly { usable: false } => {
            Action::Fail(InitFailedStep::TlsDecodeFailed, LONE_KEY_NOT_USABLE)
        }
        Leftover::KeyOnly { usable: true } if blocked => not_made,
        Leftover::KeyOnly { usable: true } => Action::CopyKey,
        Leftover::Pair(Standing::Unusable) if !has_certificate => {
            Action::Fail(InitFailedStep::TlsValidateFailed, NOT_RETAINABLE)
        }
        Leftover::Pair(_) if !has_certificate && blocked => not_made,
        Leftover::Pair(_) if !has_certificate => Action::Adopt,
        Leftover::Pair(_) if observed.identical => Action::Identical,
        Leftover::Pair(leftover) => {
            let kept_because = match (leftover, observed.destination_standing) {
                (Standing::Unusable, _) => Some(NOT_RETAINABLE),
                (_, Standing::Unusable) => None,
                (Standing::Renewable, _) => Some(LEFTOVER_NOT_SERVING),
                (Standing::Serves { .. }, Standing::Renewable) => None,
                (Standing::Serves { due: true }, Standing::Serves { .. }) => Some(LEFTOVER_DUE),
                (Standing::Serves { due: false }, Standing::Serves { .. }) => {
                    (!observed.leftover_used_later()).then_some(LEFTOVER_NOT_USED_LATER)
                }
            };
            match kept_because {
                Some(reason) => Action::Keep(reason),
                None if blocked => not_made,
                None => Action::Replace,
            }
        }
    }
}

/// The operations that change the tls-state volume. A seam, so that tests
/// can stop a carry-over after any one of them.
trait StoreWrites {
    /// Write `bytes` to `path` with `mode`, creating the directory when it
    /// is missing, and sync the directory.
    fn write(&mut self, path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()>;
    /// Create the directory `path`, and those above it that are missing,
    /// with `mode`, and sync the directory it is in.
    fn create_directory(&mut self, path: &Path, mode: u32) -> anyhow::Result<()>;
    /// Exchange what the names `a` and `b` stand for, in one step.
    fn exchange(&mut self, a: &Path, b: &Path) -> anyhow::Result<()>;
    /// Rename `from` to `to` on the same volume.
    fn rename(&mut self, from: &Path, to: &Path) -> anyhow::Result<()>;
    /// Remove the file `path` and sync its directory.
    fn remove_file(&mut self, path: &Path) -> anyhow::Result<()>;
    /// Remove the directory `path` with what is in it, and sync the
    /// directory it is in.
    fn remove_directory(&mut self, path: &Path) -> anyhow::Result<()>;
    /// Sync the directory `path` is in.
    fn sync_directory(&mut self, path: &Path) -> anyhow::Result<()>;
}

/// The provisioning step's writer and plain filesystem calls, with a sync
/// of the directory the way the ACME retry marker is persisted.
struct DurableWrites;

impl StoreWrites for DurableWrites {
    fn write(&mut self, path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
        writes::atomic_write(path, bytes, mode)?;
        self.sync_directory(path)
    }

    fn create_directory(&mut self, path: &Path, mode: u32) -> anyhow::Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(path)?;
        self.sync_directory(path)
    }

    fn exchange(&mut self, a: &Path, b: &Path) -> anyhow::Result<()> {
        let a = CString::new(a.as_os_str().as_bytes())?;
        let b = CString::new(b.as_os_str().as_bytes())?;
        // The system call itself: nix has `renameat2` for glibc only.
        // SAFETY: two NUL-terminated paths that outlive the call, and the
        // arguments of renameat2(2).
        let result = unsafe {
            nix::libc::syscall(
                nix::libc::SYS_renameat2,
                nix::libc::AT_FDCWD,
                a.as_ptr(),
                nix::libc::AT_FDCWD,
                b.as_ptr(),
                nix::libc::RENAME_EXCHANGE,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn rename(&mut self, from: &Path, to: &Path) -> anyhow::Result<()> {
        std::fs::rename(from, to)?;
        Ok(())
    }

    fn remove_file(&mut self, path: &Path) -> anyhow::Result<()> {
        std::fs::remove_file(path)?;
        self.sync_directory(path)
    }

    fn remove_directory(&mut self, path: &Path) -> anyhow::Result<()> {
        std::fs::remove_dir_all(path)?;
        self.sync_directory(path)
    }

    fn sync_directory(&mut self, path: &Path) -> anyhow::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?;
        File::open(parent).and_then(|directory| directory.sync_all())?;
        Ok(())
    }
}

/// What a change of generation that did not complete left in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unsettled {
    /// The store's `certificates` directory has the file of a new
    /// generation: the exchange happened.
    exchanged: bool,
    /// What is at the incoming name: nothing (`None`), or something,
    /// which has anything in it or not.
    incoming: Option<bool>,
}

/// The paths the carry-over works with on the tls-state volume.
struct Paths {
    certificate: PathBuf,
    key: PathBuf,
    retry_marker: PathBuf,
    /// The store's `certificates` directory: its present generation.
    live: PathBuf,
    /// Where a new generation is built, and where the old one is after
    /// the exchange.
    incoming: PathBuf,
    records: PathBuf,
    done: PathBuf,
    superseded: PathBuf,
}

impl Paths {
    fn of(store: &Path) -> std::io::Result<Self> {
        let no_parent = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the TLS store has no directory above it",
            )
        };
        let certificate = cert_path(store);
        let live = certificate.parent().ok_or_else(no_parent)?.to_path_buf();
        let mut incoming = live.clone().into_os_string();
        incoming.push(INCOMING_SUFFIX);
        let records = store.parent().ok_or_else(no_parent)?.join(RECORDS_DIR);
        Ok(Self {
            key: key_path(store),
            retry_marker: acme_retry_marker_path(store),
            incoming: incoming.into(),
            done: records.join(DONE_FILE),
            superseded: records.join(SUPERSEDED_DIR),
            certificate,
            live,
            records,
        })
    }

    /// The same file in the directory a new generation is built in.
    fn incoming(&self, path: &Path) -> PathBuf {
        self.incoming.join(path.file_name().unwrap_or_default())
    }

    fn new_generation_file(&self) -> PathBuf {
        self.live.join(NEW_GENERATION_FILE)
    }

    /// Look for what a change of generation left behind.
    fn unsettled(&self) -> std::io::Result<Unsettled> {
        let incoming = match std::fs::symlink_metadata(&self.incoming) {
            Ok(metadata) if metadata.is_dir() => {
                Some(std::fs::read_dir(&self.incoming)?.next().is_some())
            }
            // Not a directory: it is moved or removed as it is.
            Ok(_) => Some(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Unsettled {
            exchanged: DestinationPath::stat(&self.new_generation_file())?.exists(),
            incoming,
        })
    }

    /// Finish or undo a change of generation.
    ///
    /// After the exchange, what is at the incoming name is the old
    /// generation: it goes to the superseded directory as it is, unless it
    /// is a directory with nothing in it. Without the exchange, what is
    /// there is a new generation that was never in use: it is removed, and
    /// the carry-over decides again. The file that marks the new
    /// generation leaves the store last, so a run that stops anywhere in
    /// here is finished by the next one.
    fn settle(&self, unsettled: Unsettled, writes: &mut dyn StoreWrites) -> anyhow::Result<()> {
        match (unsettled.exchanged, unsettled.incoming) {
            (_, None) => {}
            (false, Some(_)) | (true, Some(false)) => writes.remove_directory(&self.incoming)?,
            (true, Some(true)) => {
                if DestinationPath::stat(&self.superseded)?.exists() {
                    return Err(anyhow!(
                        "a superseded generation exists; not archiving a second one over it"
                    ));
                }
                writes.create_directory(&self.records, RECORDS_DIR_MODE)?;
                writes.rename(&self.incoming, &self.superseded)?;
                writes.sync_directory(&self.incoming)?;
                writes.sync_directory(&self.superseded)?;
            }
        }
        if unsettled.exchanged {
            writes.remove_file(&self.new_generation_file())?;
        }
        Ok(())
    }
}

/// What the destination store has, and what was observed of it.
struct Destination {
    observed: Observed,
    certificate: Option<Zeroizing<Vec<u8>>>,
    key: Option<Zeroizing<Vec<u8>>>,
    retry_marker: Option<Zeroizing<Vec<u8>>>,
}

impl LeftoverTlsStore {
    /// Open the directory at `mount_point`, as the volume mounted above it
    /// holds it, for the store at `store` below it. The directory is
    /// opened without following a symbolic link, and nothing is read.
    ///
    /// This does not fail and logs nothing. What it finds, also a
    /// directory that cannot be opened, is decided on by
    /// [`LeftoverTlsStore::carry_over_into`] once the tls-state volume is
    /// mounted.
    pub fn open(mount_point: &Path, store: &Path) -> Self {
        // Rebuilt from its components, so that a trailing separator does
        // not make the open resolve a symbolic link at the mount point.
        let mount_point: PathBuf = mount_point.components().collect();
        let mut leftover = Self {
            root: None,
            relative: PathBuf::new(),
            refused: None,
            open_failure: None,
        };
        match store.strip_prefix(&mount_point) {
            Ok(relative) => leftover.relative = relative.to_path_buf(),
            Err(_) => {
                leftover.refused = Some(REFUSED_PATH);
                return leftover;
            }
        }
        match open_directory(None, mount_point.as_os_str()) {
            Ok(root) => leftover.root = root,
            Err(ReadFailure::Refused(reason)) => leftover.refused = Some(reason),
            Err(ReadFailure::Failed(error)) => leftover.open_failure = Some(error),
        }
        leftover
    }

    /// Read the leftover's files through the directory opened before the
    /// mount, and close it. The state volume also holds the app's storage
    /// directories, so nothing below the mount point is taken for what
    /// enclava-init wrote: every path component is opened without
    /// following symbolic links, only regular files are opened, and each
    /// read is bounded (64 KiB for the certificate and for the key).
    fn read(self) -> ReadResult<LeftoverFiles> {
        if let Some(error) = self.open_failure {
            return Err(ReadFailure::Failed(error));
        }
        if let Some(reason) = self.refused {
            return Err(ReadFailure::Refused(reason));
        }
        let Some(root) = &self.root else {
            return Ok(LeftoverFiles::default());
        };
        let certificate = read_file_below(
            root,
            &self.relative.join(CERT_RELATIVE_PATH),
            MAX_LEFTOVER_FILE_BYTES,
        )?;
        let key = read_file_below(
            root,
            &self.relative.join(KEY_RELATIVE_PATH),
            MAX_LEFTOVER_FILE_BYTES,
        )?;
        // The marker belongs to a key. One that is not a plain file, or
        // cannot be read, is left behind, as the provisioning step drops a
        // marker it cannot use; the certificate and key still count.
        let retry_marker = match key {
            None => None,
            Some(_) => read_file_below(
                root,
                &self.relative.join(ACME_RETRY_RELATIVE_PATH),
                MAX_ACME_RETRY_MARKER_BYTES as usize,
            )
            .ok()
            .flatten()
            .map(|file| file.bytes),
        };
        Ok(LeftoverFiles {
            certificate,
            key,
            retry_marker,
        })
    }

    /// Decide what `store`, the same path on the now mounted tls-state
    /// volume, holds from now on, apply it, and record the decision. See
    /// `decide` for the rows.
    ///
    /// A change of generation that an earlier run stopped in is finished
    /// or undone first. The leftover's files are read only when a decision
    /// is to be taken. A new generation is written with the provisioning
    /// step's writer and file modes into a directory next to the store's
    /// `certificates` directory: the key, the ACME retry marker, then the
    /// certificate, byte-identical copies. The two directories are
    /// exchanged in one step and the old one is moved to the superseded
    /// directory. The new generation keeps the store's own retry marker
    /// when it has one, and gets the leftover's otherwise.
    ///
    /// An error ends the boot: a failure to inspect or write the tls-state
    /// volume, a leftover that cannot be read, or one that cannot be
    /// carried over while `store` has nothing to go on with. The decision
    /// is not recorded then.
    pub fn carry_over_into(self, cfg: &Config, store: &Path) -> anyhow::Result<CarryOver> {
        carry_over(cfg, store, || self.read(), &mut DurableWrites)
    }
}

/// Whether [`LeftoverTlsStore::carry_over_into`] would go to the leftover
/// for `store` as the tls-state volume is now: a decision is to be taken,
/// or a change of generation that did not complete comes first, after
/// which that is looked at again. Nothing is changed.
///
/// For a worker that finds the tls-state volume mounted already. The
/// leftover is under that mount then, and can only be opened once the
/// volume is unmounted again.
pub fn leftover_would_be_read(cfg: &Config, store: &Path) -> std::io::Result<bool> {
    if cfg.tls_certificate_broker_url.is_none() {
        return Ok(false);
    }
    let paths = Paths::of(store)?;
    let unsettled = paths.unsettled()?;
    if unsettled.exchanged || unsettled.incoming.is_some() {
        return Ok(true);
    }
    Ok(observe_destination(cfg, &paths)?.observed.undecided())
}

/// [`LeftoverTlsStore::carry_over_into`], with the reading of the leftover
/// and the operations on the tls-state volume as parameters. The leftover
/// is reached through `read_leftover` only, which is called when a decision
/// is to be taken and not otherwise.
fn carry_over(
    cfg: &Config,
    store: &Path,
    read_leftover: impl FnOnce() -> ReadResult<LeftoverFiles>,
    writes: &mut dyn StoreWrites,
) -> anyhow::Result<CarryOver> {
    let write_failed = |error: anyhow::Error| {
        tracing::error!(
            store = %store.display(),
            error = %format!("{error:#}"),
            "carrying TLS state over to the tls-state volume failed"
        );
        error
            .context(format!("carrying TLS state over into {}", store.display()))
            .context(InitStepError(InitFailedStep::TlsWriteFailed))
    };
    let inspect_failed = |error: std::io::Error| {
        tracing::error!(
            store = %store.display(),
            error = %error,
            "inspecting the TLS store on the tls-state volume failed"
        );
        anyhow::Error::new(error)
            .context(format!("inspecting the TLS store {}", store.display()))
            .context(InitStepError(InitFailedStep::TlsDecodeFailed))
    };
    let paths = Paths::of(store).map_err(inspect_failed)?;
    let mut destination = Destination {
        observed: Observed::nothing(cfg.tls_certificate_broker_url.is_some()),
        certificate: None,
        key: None,
        retry_marker: None,
    };
    let mut leftover = LeftoverFiles::default();
    let mut read_failure = None;
    if destination.observed.provisioned {
        let unsettled = paths.unsettled().map_err(inspect_failed)?;
        paths.settle(unsettled, writes).map_err(write_failed)?;
        destination = observe_destination(cfg, &paths).map_err(inspect_failed)?;
    }
    if destination.observed.undecided() {
        match read_leftover() {
            Ok(files) => leftover = files,
            Err(ReadFailure::Refused(reason)) => {
                destination.observed.leftover = Leftover::Refused(reason)
            }
            Err(ReadFailure::Failed(error)) => {
                destination.observed.leftover = Leftover::Unreadable;
                read_failure = Some(error);
            }
        }
        compare(cfg, &leftover, &mut destination);
    }
    let action = decide(&destination.observed);
    if let Action::Fail(step, reason) = action {
        let cause = read_failure.map_or_else(
            || anyhow!("TLS state left on the state volume cannot be carried over: {reason}"),
            anyhow::Error::new,
        );
        tracing::error!(
            store = %store.display(),
            reason,
            error = %format!("{cause:#}"),
            "TLS state left on the state volume cannot be carried over; ending the boot"
        );
        return Err(cause
            .context(format!(
                "carrying over TLS state left on the state volume for {}",
                store.display()
            ))
            .context(InitStepError(step)));
    }
    apply(action, &leftover, &destination, &paths, writes).map_err(write_failed)?;
    let outcome = match action {
        Action::AlreadyDecided => CarryOver::AlreadyDecided,
        Action::NothingToDo => CarryOver::NoLeftover,
        Action::CopyKey => CarryOver::KeyCopied,
        Action::Adopt => CarryOver::Adopted,
        Action::Replace => CarryOver::Replaced,
        Action::Identical => CarryOver::Identical,
        Action::Keep(reason) => CarryOver::Kept(reason),
        Action::Ignore(reason) => CarryOver::Ignored(reason),
        // `Fail` has returned above.
        Action::Leave(reason) | Action::Fail(_, reason) => CarryOver::NotDecided(reason),
    };
    match outcome {
        CarryOver::KeyCopied => tracing::info!(
            store = %store.display(),
            "TLS private key left on the state volume carried over to the tls-state volume"
        ),
        CarryOver::Adopted => tracing::info!(
            store = %store.display(),
            "TLS certificate and key left on the state volume carried over to the tls-state volume"
        ),
        CarryOver::Replaced => tracing::info!(
            store = %store.display(),
            "TLS certificate and key on the tls-state volume superseded by the ones left on the state volume"
        ),
        CarryOver::Kept(reason) => tracing::info!(
            store = %store.display(),
            reason,
            "TLS state left on the state volume not carried over to the tls-state volume"
        ),
        CarryOver::Ignored(reason) => tracing::warn!(
            store = %store.display(),
            reason,
            "TLS state left on the state volume is not a plain store and is ignored"
        ),
        CarryOver::NotDecided(reason) => tracing::debug!(
            store = %store.display(),
            reason,
            "TLS carry-over not decided; the state volume was not looked at"
        ),
        CarryOver::AlreadyDecided | CarryOver::NoLeftover | CarryOver::Identical => {
            tracing::debug!(
                store = %store.display(),
                outcome = ?outcome,
                "TLS carry-over has nothing to do"
            )
        }
    }
    Ok(outcome)
}

/// How `chain` stands with `key`.
fn standing(cfg: &Config, chain: &[u8], key: &[u8]) -> Standing {
    let (Ok(chain_pem), Ok(key_pem)) = (std::str::from_utf8(chain), std::str::from_utf8(key))
    else {
        return Standing::Unusable;
    };
    match retained_pair_would_be_kept(cfg, chain_pem, key_pem) {
        Err(_) => Standing::Unusable,
        Ok(pair) if pair.expired || pair.coverage_reissue => Standing::Renewable,
        // The provisioning step also keeps a chain that becomes valid
        // within its tolerance for a clock that is behind. That one does
        // not serve yet.
        Ok(_) if !retained_chain_is_valid_now(cfg, chain_pem) => Standing::Renewable,
        Ok(pair) => Standing::Serves { due: pair.due },
    }
}

/// Observe the destination store: the record of a decision and the
/// certificate and key paths first, and the rest only when a decision is
/// to be taken. The status-change times are taken before any file is read.
fn observe_destination(cfg: &Config, paths: &Paths) -> std::io::Result<Destination> {
    let certificate = DestinationPath::stat(&paths.certificate)?;
    let key = DestinationPath::stat(&paths.key)?;
    let regular = |path: DestinationPath| matches!(path, DestinationPath::Regular(_));
    let mut destination = Destination {
        observed: Observed {
            decided: DestinationPath::stat(&paths.done)?.exists(),
            destination_certificate: regular(certificate),
            destination_key: regular(key),
            destination_irregular: matches!(certificate, DestinationPath::Irregular)
                || matches!(key, DestinationPath::Irregular),
            destination_used: [certificate, key]
                .into_iter()
                .filter_map(|path| match path {
                    DestinationPath::Regular(changed) => Some(changed),
                    DestinationPath::Missing | DestinationPath::Irregular => None,
                })
                .max(),
            ..Observed::nothing(true)
        },
        certificate: None,
        key: None,
        retry_marker: None,
    };
    if !destination.observed.undecided() {
        return Ok(destination);
    }
    // Read with the bounds of the leftover's files. A certificate or key
    // that is refused there is not read and counts as unusable.
    let live = match open_directory(None, paths.live.as_os_str()) {
        Ok(live) => live,
        Err(ReadFailure::Refused(_)) => None,
        Err(ReadFailure::Failed(error)) => return Err(error),
    };
    if let Some(live) = &live {
        let read = |path: &Path, max: usize| match read_regular_file(
            live,
            path.file_name().unwrap_or_default(),
            max,
        ) {
            Ok(file) => Ok(file.map(|file| file.bytes)),
            Err(ReadFailure::Refused(_)) => Ok(None),
            Err(ReadFailure::Failed(error)) => Err(error),
        };
        destination.certificate = read(&paths.certificate, MAX_LEFTOVER_FILE_BYTES)?;
        destination.key = read(&paths.key, MAX_LEFTOVER_FILE_BYTES)?;
        // A retry marker that is not a plain file of at most its size
        // limit, or cannot be read, is ignored, as the provisioning step
        // drops one it cannot use.
        destination.retry_marker = read(&paths.retry_marker, MAX_ACME_RETRY_MARKER_BYTES as usize)
            .ok()
            .flatten();
    }
    destination.observed.destination_standing = match (&destination.certificate, &destination.key) {
        (Some(certificate), Some(key)) => standing(cfg, certificate, key),
        _ => Standing::Unusable,
    };
    destination.observed.destination_generation = match std::fs::read_dir(&paths.live) {
        Ok(mut entries) => entries.next().is_some(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    destination.observed.superseded = DestinationPath::stat(&paths.superseded)?.exists();
    Ok(destination)
}

/// Add what the leftover's files are, and how they compare with the
/// destination's, to what was observed.
fn compare(cfg: &Config, leftover: &LeftoverFiles, destination: &mut Destination) {
    let same = |file: &LeftoverFile, stored: &Option<Zeroizing<Vec<u8>>>| {
        stored
            .as_ref()
            .is_some_and(|stored| stored.as_slice() == file.bytes.as_slice())
    };
    let observed = &mut destination.observed;
    observed.leftover_used = [&leftover.certificate, &leftover.key]
        .into_iter()
        .flatten()
        .map(|file| file.changed)
        .max();
    match (&leftover.certificate, &leftover.key) {
        // Nothing, or the reason why it was not read, which is set.
        (None, None) => {}
        (Some(_), None) => observed.leftover = Leftover::CertificateOnly,
        (None, Some(key)) => {
            observed.leftover = Leftover::KeyOnly {
                usable: std::str::from_utf8(&key.bytes)
                    .is_ok_and(|key_pem| retained_key_would_be_reused(cfg, key_pem).is_ok()),
            };
            observed.identical = same(key, &destination.key);
        }
        (Some(certificate), Some(key)) => {
            observed.leftover = Leftover::Pair(standing(cfg, &certificate.bytes, &key.bytes));
            observed.identical =
                same(certificate, &destination.certificate) && same(key, &destination.key);
        }
    }
}

fn apply(
    action: Action,
    leftover: &LeftoverFiles,
    destination: &Destination,
    paths: &Paths,
    writes: &mut dyn StoreWrites,
) -> anyhow::Result<()> {
    let key = leftover.key.as_ref().map(|file| file.bytes.as_slice());
    let certificate = leftover
        .certificate
        .as_ref()
        .map(|file| file.bytes.as_slice());
    // The store's own retry marker stays when it is one of at most its
    // size limit; without one the leftover's goes along.
    let retry_marker = destination
        .retry_marker
        .as_ref()
        .or(leftover.retry_marker.as_ref())
        .map(|bytes| bytes.as_slice());
    match (action, key, certificate) {
        (Action::AlreadyDecided | Action::Leave(_) | Action::Fail(..), _, _) => return Ok(()),
        (Action::NothingToDo | Action::Identical | Action::Keep(_) | Action::Ignore(_), _, _) => {}
        (Action::CopyKey, Some(key), _) => new_generation(key, retry_marker, None, paths, writes)?,
        (Action::Adopt | Action::Replace, Some(key), Some(certificate)) => {
            new_generation(key, retry_marker, Some(certificate), paths, writes)?
        }
        // `decide` asks for a write only of files the leftover has.
        (Action::CopyKey | Action::Adopt | Action::Replace, _, _) => {
            return Err(anyhow!(
                "the leftover does not have the files this carry-over writes"
            ));
        }
    }
    writes.create_directory(&paths.records, RECORDS_DIR_MODE)?;
    writes.write(&paths.done, DONE_CONTENT, 0o600)
}

/// Put a generation with these files in the store's place.
///
/// It is built in the directory next to the store's `certificates`
/// directory, which the writer creates as it creates that one: first the
/// file that marks a new generation, then the key, the retry marker and
/// the certificate, each synced. The store sees none of it until the two
/// directories are exchanged in one step. What the store had is then moved
/// to the superseded directory.
fn new_generation(
    key: &[u8],
    retry_marker: Option<&[u8]>,
    certificate: Option<&[u8]>,
    paths: &Paths,
    writes: &mut dyn StoreWrites,
) -> anyhow::Result<()> {
    writes.write(
        &paths.incoming.join(NEW_GENERATION_FILE),
        NEW_GENERATION_CONTENT,
        0o600,
    )?;
    writes.write(&paths.incoming(&paths.key), key, 0o600)?;
    if let Some(retry_marker) = retry_marker {
        writes.write(&paths.incoming(&paths.retry_marker), retry_marker, 0o600)?;
    }
    if let Some(certificate) = certificate {
        writes.write(&paths.incoming(&paths.certificate), certificate, 0o644)?;
    }
    if DestinationPath::stat(&paths.live)?.exists() {
        writes.exchange(&paths.incoming, &paths.live)?;
    } else {
        writes.rename(&paths.incoming, &paths.live)?;
    }
    writes.sync_directory(&paths.live)?;
    paths.settle(paths.unsettled()?, writes)
}

/// What a stat that follows no symbolic link says about a path in the
/// destination store.
#[derive(Clone, Copy)]
enum DestinationPath {
    Missing,
    /// A regular file, with its status-change time.
    Regular(StatusChange),
    /// Anything else: a symbolic link, a directory, another kind of file.
    Irregular,
}

impl DestinationPath {
    fn stat(path: &Path) -> std::io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                Ok(Self::Regular(StatusChange::of(&metadata)))
            }
            Ok(_) => Ok(Self::Irregular),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::Missing),
            Err(error) => Err(error),
        }
    }

    fn exists(self) -> bool {
        !matches!(self, Self::Missing)
    }
}

/// Read from `file` until its end or until `buffer` is full.
fn read_until_full(file: &mut File, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut len = 0;
    while len < buffer.len() {
        match file.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(len)
}

/// Why the leftover was not read.
enum ReadFailure {
    /// It is not a plain store, for this reason.
    Refused(&'static str),
    /// It exists and reading it failed.
    Failed(std::io::Error),
}

type ReadResult<T> = Result<T, ReadFailure>;

/// Open the directory `name` in `parent` (or at the path `name` when there
/// is no parent) without following a symbolic link at `name`. `Ok(None)`
/// when it does not exist.
fn open_directory(parent: Option<&OwnedFd>, name: &OsStr) -> ReadResult<Option<OwnedFd>> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    match nix::fcntl::openat(
        parent.map(|directory| directory.as_raw_fd()),
        name,
        flags,
        Mode::empty(),
    ) {
        // SAFETY: openat returned a fresh owned descriptor.
        Ok(fd) => Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) })),
        Err(Errno::ENOENT) => Ok(None),
        // A symbolic link, or something that is not a directory.
        Err(Errno::ELOOP | Errno::ENOTDIR) => Err(ReadFailure::Refused(REFUSED_DIRECTORY)),
        Err(errno) => Err(ReadFailure::Failed(errno.into())),
    }
}

/// Read the file at `relative` below the directory `root`, at most `max`
/// bytes of it. `Ok(None)` when the file, or a directory on the way to it,
/// does not exist.
fn read_file_below(
    root: &OwnedFd,
    relative: &Path,
    max: usize,
) -> ReadResult<Option<LeftoverFile>> {
    let mut names = Vec::new();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(ReadFailure::Refused(REFUSED_PATH));
        };
        names.push(name);
    }
    let Some((file_name, directories)) = names.split_last() else {
        return Err(ReadFailure::Refused(REFUSED_PATH));
    };
    let mut directory: Option<OwnedFd> = None;
    for name in directories {
        match open_directory(Some(directory.as_ref().unwrap_or(root)), name)? {
            Some(next) => directory = Some(next),
            None => return Ok(None),
        }
    }
    read_regular_file(directory.as_ref().unwrap_or(root), file_name, max)
}

/// Read the regular file `name` in `directory`, at most `max` bytes of it,
/// and take its status-change time. `Ok(None)` when it does not exist.
///
/// The file type is checked before the open, so nothing but a regular file
/// is opened, and again on the opened file, which is the one that is read.
/// The open follows no symbolic link and does not block.
fn read_regular_file(
    directory: &OwnedFd,
    name: &OsStr,
    max: usize,
) -> ReadResult<Option<LeftoverFile>> {
    match nix::sys::stat::fstatat(
        Some(directory.as_raw_fd()),
        name,
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(stat) if (stat.st_mode & nix::libc::S_IFMT) == nix::libc::S_IFREG => {}
        Ok(_) => return Err(ReadFailure::Refused(REFUSED_FILE)),
        Err(Errno::ENOENT) => return Ok(None),
        Err(errno) => return Err(ReadFailure::Failed(errno.into())),
    }
    let flags = OFlag::O_RDONLY
        | OFlag::O_NOFOLLOW
        | OFlag::O_NONBLOCK
        | OFlag::O_NOCTTY
        | OFlag::O_CLOEXEC;
    let mut file = match nix::fcntl::openat(Some(directory.as_raw_fd()), name, flags, Mode::empty())
    {
        // SAFETY: openat returned a fresh owned descriptor.
        Ok(fd) => File::from(unsafe { OwnedFd::from_raw_fd(fd) }),
        Err(Errno::ENOENT) => return Ok(None),
        Err(Errno::ELOOP) => return Err(ReadFailure::Refused(REFUSED_FILE)),
        Err(errno) => return Err(ReadFailure::Failed(errno.into())),
    };
    let metadata = file.metadata().map_err(ReadFailure::Failed)?;
    if !metadata.is_file() {
        return Err(ReadFailure::Refused(REFUSED_FILE));
    }
    if metadata.len() > max as u64 {
        return Err(ReadFailure::Refused(REFUSED_SIZE));
    }
    // One buffer of the full bound, wiped on drop: the bytes are never
    // moved by a growing allocation, and a file that grew after the size
    // check is still refused.
    let mut bytes = Zeroizing::new(vec![0u8; max + 1]);
    let len = read_until_full(&mut file, &mut bytes).map_err(ReadFailure::Failed)?;
    if len > max {
        return Err(ReadFailure::Refused(REFUSED_SIZE));
    }
    bytes.truncate(len);
    Ok(Some(LeftoverFile {
        bytes,
        changed: StatusChange::of(&metadata),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::provision_static_tls_certificate;
    use super::super::tests::{
        TEST_HOSTNAMES, TestRoot, broker_config, full_chain_pem, mint_leaf, mint_test_chain,
        spawn_scripted_broker, write_retained_state,
    };
    use super::*;
    use crate::chown::{self, ExecIdentity, IdentityKind};
    use crate::safe_diagnostics::SafeBootstrapDiagnostic;
    use rcgen::{CertificateParams, KeyPair};
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tempfile::{TempDir, tempdir};

    // --- the decision, row by row ---

    const EARLIER: StatusChange = StatusChange {
        seconds: 1_000,
        nanoseconds: 500,
    };
    const LATER_BY_NANOSECONDS: StatusChange = StatusChange {
        seconds: 1_000,
        nanoseconds: 501,
    };
    const LATER_BY_SECONDS: StatusChange = StatusChange {
        seconds: 1_001,
        nanoseconds: 0,
    };
    const DECODE: InitFailedStep = InitFailedStep::TlsDecodeFailed;
    const VALIDATE: InitFailedStep = InitFailedStep::TlsValidateFailed;
    const WRITE: InitFailedStep = InitFailedStep::TlsWriteFailed;
    const UNUSABLE: Standing = Standing::Unusable;
    const RENEWABLE: Standing = Standing::Renewable;
    const SERVES: Standing = Standing::Serves { due: false };
    const SERVES_AND_DUE: Standing = Standing::Serves { due: true };
    const EVERY_STANDING: [Standing; 4] = [UNUSABLE, RENEWABLE, SERVES, SERVES_AND_DUE];
    const EVERY_LEFTOVER: [Leftover; 10] = [
        Leftover::Nothing,
        Leftover::Unreadable,
        Leftover::Refused(REFUSED_FILE),
        Leftover::CertificateOnly,
        Leftover::KeyOnly { usable: true },
        Leftover::KeyOnly { usable: false },
        Leftover::Pair(UNUSABLE),
        Leftover::Pair(RENEWABLE),
        Leftover::Pair(SERVES),
        Leftover::Pair(SERVES_AND_DUE),
    ];

    /// The leftover, last used at `EARLIER`, and a destination with
    /// nothing in it, a certificate broker configured and no earlier
    /// decision.
    fn empty(leftover: Leftover) -> Observed {
        Observed {
            leftover,
            leftover_used: Some(EARLIER),
            ..Observed::nothing(true)
        }
    }

    /// The same with a key alone in the destination.
    fn lone_key(leftover: Leftover) -> Observed {
        Observed {
            destination_key: true,
            destination_used: Some(EARLIER),
            destination_generation: true,
            ..empty(leftover)
        }
    }

    /// The same with another certificate and key in the destination, which
    /// can serve and were last used at `EARLIER` like the leftover.
    fn certificate(leftover: Leftover) -> Observed {
        Observed {
            destination_certificate: true,
            destination_standing: SERVES,
            ..lone_key(leftover)
        }
    }

    #[test]
    fn decision_is_taken_once_and_only_where_provisioning_works_on_a_plain_store() {
        for leftover in EVERY_LEFTOVER {
            for destination in [empty(leftover), lone_key(leftover), certificate(leftover)] {
                // Without a certificate broker nothing is decided, whatever
                // else is there.
                let no_broker = Observed {
                    provisioned: false,
                    decided: true,
                    destination_irregular: true,
                    ..destination
                };
                assert_eq!(decide(&no_broker), Action::Leave(NOT_PROVISIONED));
                // Nor where a certificate or key path is not a regular
                // file, also for a leftover that would otherwise end the
                // boot.
                let irregular = Observed {
                    destination_irregular: true,
                    ..destination
                };
                assert_eq!(decide(&irregular), Action::Leave(STORE_NOT_REGULAR));

                let decided = Observed {
                    decided: true,
                    ..destination
                };
                if destination.destination_certificate || destination.destination_key {
                    // A recorded decision stands for a store with a
                    // certificate or a key, whatever else is there.
                    assert_eq!(decide(&decided), Action::AlreadyDecided, "{decided:?}");
                    let decided_irregular = Observed {
                        destination_irregular: true,
                        ..decided
                    };
                    assert_eq!(decide(&decided_irregular), Action::AlreadyDecided);
                } else {
                    // For a store with neither, the rows apply as they do
                    // without the record.
                    assert_eq!(decide(&decided), decide(&destination), "{decided:?}");
                    assert_ne!(decide(&decided), Action::AlreadyDecided);
                }
            }
        }
    }

    #[test]
    fn decision_when_nothing_is_left_is_nothing_to_do() {
        for destination in [empty, lone_key, certificate] {
            assert_eq!(decide(&destination(Leftover::Nothing)), Action::NothingToDo);
        }
    }

    #[test]
    fn decision_for_material_that_cannot_be_carried_over() {
        // With a certificate in the destination; without one.
        let rows = [
            (
                Leftover::Unreadable,
                Action::Fail(DECODE, LEFTOVER_UNREADABLE),
                Action::Fail(DECODE, LEFTOVER_UNREADABLE),
            ),
            (
                Leftover::CertificateOnly,
                Action::Keep(LEFTOVER_WITHOUT_KEY),
                Action::Fail(DECODE, LEFTOVER_WITHOUT_KEY),
            ),
            (
                Leftover::Pair(UNUSABLE),
                Action::Keep(NOT_RETAINABLE),
                Action::Fail(VALIDATE, NOT_RETAINABLE),
            ),
        ];
        for (leftover, with_certificate, without_certificate) in rows {
            // Whichever store was used later, however the destination's
            // certificate stands, and with or without a superseded
            // generation.
            for leftover_used in [EARLIER, LATER_BY_SECONDS] {
                for superseded in [false, true] {
                    let row = |observed: Observed| Observed {
                        leftover_used: Some(leftover_used),
                        superseded,
                        ..observed
                    };
                    for destination_standing in EVERY_STANDING {
                        let with = Observed {
                            destination_standing,
                            ..row(certificate(leftover))
                        };
                        assert_eq!(decide(&with), with_certificate, "{with:?}");
                    }
                    assert_eq!(decide(&row(empty(leftover))), without_certificate);
                    assert_eq!(decide(&row(lone_key(leftover))), without_certificate);
                }
            }
        }
    }

    #[test]
    fn decision_ignores_a_leftover_that_is_not_a_plain_store() {
        for reason in [REFUSED_PATH, REFUSED_DIRECTORY, REFUSED_FILE, REFUSED_SIZE] {
            let refused = Leftover::Refused(reason);
            for destination in [empty(refused), lone_key(refused), certificate(refused)] {
                assert_eq!(decide(&destination), Action::Ignore(reason));
            }
        }
    }

    #[test]
    fn decision_for_a_lone_key() {
        let usable = Leftover::KeyOnly { usable: true };
        let unusable = Leftover::KeyOnly { usable: false };
        assert_eq!(decide(&empty(usable)), Action::CopyKey);
        assert_eq!(
            decide(&empty(unusable)),
            Action::Fail(DECODE, LONE_KEY_NOT_USABLE)
        );
        // Something else in the destination's directory is archived with
        // it. With a superseded generation there already, the change is
        // not made, and going on would create a key.
        let other_files = Observed {
            destination_generation: true,
            ..empty(usable)
        };
        assert_eq!(decide(&other_files), Action::CopyKey);
        let blocked = Observed {
            superseded: true,
            ..other_files
        };
        assert_eq!(decide(&blocked), Action::Fail(WRITE, SUPERSEDED_EXISTS));
        // A superseded generation is in the way only of another one.
        let nothing_to_archive = Observed {
            superseded: true,
            ..empty(usable)
        };
        assert_eq!(decide(&nothing_to_archive), Action::CopyKey);
        for leftover in [usable, unusable] {
            // A destination with a key or certificate of its own keeps it,
            // also when the lone key was used later.
            for destination in [lone_key(leftover), certificate(leftover)] {
                let row = Observed {
                    leftover_used: Some(LATER_BY_SECONDS),
                    ..destination
                };
                assert_eq!(decide(&row), Action::Keep(LONE_KEY_STORE_NOT_EMPTY));
                // The destination has that key already.
                let same = Observed {
                    identical: true,
                    ..row
                };
                assert_eq!(decide(&same), Action::Identical);
            }
        }
    }

    #[test]
    fn decision_adopts_a_kept_pair_into_a_destination_without_a_certificate() {
        for standing in [RENEWABLE, SERVES, SERVES_AND_DUE] {
            let pair = Leftover::Pair(standing);
            assert_eq!(decide(&empty(pair)), Action::Adopt);
            // A lone key there is archived, whichever was used later.
            for destination_used in [EARLIER, LATER_BY_SECONDS] {
                let row = Observed {
                    destination_used: Some(destination_used),
                    ..lone_key(pair)
                };
                assert_eq!(decide(&row), Action::Adopt);
                // Not next to a superseded generation that is already
                // there: the destination goes on with its key.
                let blocked = Observed {
                    superseded: true,
                    ..row
                };
                assert_eq!(decide(&blocked), Action::Keep(SUPERSEDED_EXISTS));
            }
            // A destination with neither a certificate nor a key has
            // nothing to go on with: a change that is not made ends the
            // boot.
            let other_files = Observed {
                destination_generation: true,
                ..empty(pair)
            };
            assert_eq!(decide(&other_files), Action::Adopt);
            let blocked = Observed {
                superseded: true,
                ..other_files
            };
            assert_eq!(decide(&blocked), Action::Fail(WRITE, SUPERSEDED_EXISTS));
            let nothing_to_archive = Observed {
                superseded: true,
                ..empty(pair)
            };
            assert_eq!(decide(&nothing_to_archive), Action::Adopt);
        }
    }

    #[test]
    fn decision_between_two_certificates() {
        enum Cell {
            Replace,
            Keep(&'static str),
            /// Replace when the leftover was used later, keep otherwise.
            ByTime,
        }
        // The leftover's pair; the destination's; what happens.
        let cells = [
            (UNUSABLE, UNUSABLE, Cell::Keep(NOT_RETAINABLE)),
            (UNUSABLE, RENEWABLE, Cell::Keep(NOT_RETAINABLE)),
            (UNUSABLE, SERVES, Cell::Keep(NOT_RETAINABLE)),
            (UNUSABLE, SERVES_AND_DUE, Cell::Keep(NOT_RETAINABLE)),
            (RENEWABLE, UNUSABLE, Cell::Replace),
            (RENEWABLE, RENEWABLE, Cell::Keep(LEFTOVER_NOT_SERVING)),
            (RENEWABLE, SERVES, Cell::Keep(LEFTOVER_NOT_SERVING)),
            (RENEWABLE, SERVES_AND_DUE, Cell::Keep(LEFTOVER_NOT_SERVING)),
            (SERVES_AND_DUE, UNUSABLE, Cell::Replace),
            (SERVES_AND_DUE, RENEWABLE, Cell::Replace),
            (SERVES_AND_DUE, SERVES, Cell::Keep(LEFTOVER_DUE)),
            (SERVES_AND_DUE, SERVES_AND_DUE, Cell::Keep(LEFTOVER_DUE)),
            (SERVES, UNUSABLE, Cell::Replace),
            (SERVES, RENEWABLE, Cell::Replace),
            (SERVES, SERVES, Cell::ByTime),
            (SERVES, SERVES_AND_DUE, Cell::ByTime),
        ];
        // The leftover's time and the destination's; whether the leftover
        // was used later, by seconds or by nanoseconds. Equal is not later.
        let times = [
            (LATER_BY_SECONDS, EARLIER, true),
            (LATER_BY_NANOSECONDS, EARLIER, true),
            (LATER_BY_SECONDS, LATER_BY_NANOSECONDS, true),
            (EARLIER, EARLIER, false),
            (EARLIER, LATER_BY_NANOSECONDS, false),
            (EARLIER, LATER_BY_SECONDS, false),
        ];
        for (leftover, destination_standing, cell) in cells {
            for (leftover_used, destination_used, later) in times {
                let observed = Observed {
                    destination_standing,
                    leftover_used: Some(leftover_used),
                    destination_used: Some(destination_used),
                    ..certificate(Leftover::Pair(leftover))
                };
                let expected = match cell {
                    Cell::Keep(reason) => Action::Keep(reason),
                    Cell::ByTime if !later => Action::Keep(LEFTOVER_NOT_USED_LATER),
                    Cell::Replace | Cell::ByTime => Action::Replace,
                };
                assert_eq!(decide(&observed), expected, "{observed:?}");
                // A replacement is not made next to a superseded
                // generation that is already there.
                let blocked = Observed {
                    superseded: true,
                    ..observed
                };
                let expected_blocked = match expected {
                    Action::Replace => Action::Keep(SUPERSEDED_EXISTS),
                    kept => kept,
                };
                assert_eq!(decide(&blocked), expected_blocked, "{blocked:?}");
                // The same certificate and key: nothing to do, whatever
                // they are.
                let identical = Observed {
                    identical: true,
                    ..blocked
                };
                assert_eq!(decide(&identical), Action::Identical);
            }
        }
        // A certificate without its key in the destination is unusable.
        let alone = Observed {
            destination_key: false,
            destination_standing: UNUSABLE,
            ..certificate(Leftover::Pair(RENEWABLE))
        };
        assert_eq!(decide(&alone), Action::Replace);
    }

    // --- what the comparison of the two stores rests on ---

    #[test]
    fn re_owning_a_file_to_its_current_owner_advances_its_status_change_time() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tls.key");
        fs::write(&path, b"key").unwrap();
        let created = fs::symlink_metadata(&path).unwrap();
        let owner = ExecIdentity {
            uid: created.uid(),
            gid: created.gid(),
            kind: IdentityKind::Numeric,
        };

        // Reading the file, as the carry-over does with the store that is
        // not in use, leaves the time alone.
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(fs::read(&path).unwrap(), b"key");
        assert_eq!(
            StatusChange::of(&fs::symlink_metadata(&path).unwrap()),
            StatusChange::of(&created)
        );

        // Re-owning it, as every boot does with the store it uses, moves
        // the time forward although nothing about the file changes.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            std::thread::sleep(Duration::from_millis(5));
            chown::chown(&path, owner).unwrap();
            let re_owned = fs::symlink_metadata(&path).unwrap();
            assert_eq!((re_owned.uid(), re_owned.gid()), (owner.uid, owner.gid));
            assert_eq!(re_owned.mtime_nsec(), created.mtime_nsec());
            assert_eq!(re_owned.ino(), created.ino());
            if StatusChange::of(&re_owned) > StatusChange::of(&created) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "re-owning the file did not advance its status-change time"
            );
        }
    }

    // --- with files ---

    /// Two directories standing in for the two volumes: the tls-state mount
    /// point as the state volume holds it, and the tls-state volume. The
    /// store (`tenant-ingress` in a workload, `persistent` in the existing
    /// test helpers) has the same name in both, as it is one path before
    /// and after the tls-state volume is mounted.
    struct Volumes {
        dir: TempDir,
        cfg: Config,
        /// The configured trust anchor, which issues every pair here.
        root: TestRoot,
        /// The pair that `leave_pair` leaves on the state volume.
        chain_pem: String,
        key_pem: String,
        /// The store name the leftover is read under.
        leftover_name: String,
    }

    impl Volumes {
        /// With a pair that can serve as it is.
        fn new() -> Self {
            Self::with_leaf(TEST_HOSTNAMES, |_| {})
        }

        fn with_leaf(
            leaf_hostnames: &[&str],
            tweak_leaf: impl FnOnce(&mut CertificateParams),
        ) -> Self {
            let dir = tempdir().unwrap();
            let (root, chain) = mint_test_chain(leaf_hostnames, tweak_leaf);
            let mut cfg = broker_config(dir.path(), TEST_HOSTNAMES);
            // Configured anchors replace the public roots, so the
            // provisioning step's own anchor selection accepts this issuer.
            cfg.tls_certificate_trust_anchors_pem = Some(root.cert.pem());
            Self {
                chain_pem: full_chain_pem(&[&chain.chain_pem, &root.cert.pem()]),
                key_pem: chain.leaf_key_pem,
                leftover_name: "persistent".to_string(),
                root,
                cfg,
                dir,
            }
        }

        fn mount_point(&self) -> PathBuf {
            self.dir.path().join("state-volume/tls-state")
        }

        fn leftover(&self) -> PathBuf {
            self.mount_point().join(&self.leftover_name)
        }

        fn tls_state_volume(&self) -> PathBuf {
            self.dir.path().join("tls-state-volume")
        }

        fn store(&self) -> PathBuf {
            self.tls_state_volume().join("persistent")
        }

        fn paths(&self) -> Paths {
            Paths::of(&self.store()).unwrap()
        }

        /// Leave this fixture's pair on the state volume.
        fn leave_pair(&self) -> PathBuf {
            write_retained_state(&self.mount_point(), &self.chain_pem, &self.key_pem)
        }

        /// Leave this fixture's key, without a certificate.
        fn leave_key(&self) -> PathBuf {
            let leftover = self.mount_point().join("persistent");
            writes::atomic_write(&key_path(&leftover), self.key_pem.as_bytes(), 0o600).unwrap();
            leftover
        }

        /// Mint another certificate chain and key from the configured
        /// issuer.
        fn mint(&self, tweak_leaf: impl FnOnce(&mut CertificateParams)) -> (String, String) {
            let chain = mint_leaf(
                &self.root.params,
                &self.root.key,
                TEST_HOSTNAMES,
                tweak_leaf,
            );
            (
                full_chain_pem(&[&chain.chain_pem, &self.root.cert.pem()]),
                chain.leaf_key_pem,
            )
        }

        /// Mint another certificate chain from the configured issuer for
        /// this fixture's key.
        fn mint_for_the_same_key(&self) -> String {
            let key = KeyPair::from_pem(&self.key_pem).unwrap();
            let hostnames: Vec<String> = TEST_HOSTNAMES.iter().map(|h| h.to_string()).collect();
            let mut params = CertificateParams::new(hostnames).unwrap();
            params.not_after = rcgen::date_time_ymd(2090, 1, 1);
            let issuer = rcgen::Issuer::from_params(&self.root.params, &self.root.key);
            let certificate = params.signed_by(&key, &issuer).unwrap();
            full_chain_pem(&[&certificate.pem(), &self.root.cert.pem()])
        }

        /// Put a certificate chain and key into the store on the tls-state
        /// volume.
        fn store_pair(&self, chain_pem: &str, key_pem: &str) -> PathBuf {
            write_retained_state(&self.tls_state_volume(), chain_pem, key_pem)
        }

        /// Put another pair from the configured issuer, which can serve as
        /// it is, into the store on the tls-state volume.
        fn store_another_pair(&self) -> (PathBuf, String, String) {
            let (chain_pem, key_pem) = self.mint(|_| {});
            (self.store_pair(&chain_pem, &key_pem), chain_pem, key_pem)
        }

        fn open(&self) -> LeftoverTlsStore {
            LeftoverTlsStore::open(&self.mount_point(), &self.leftover())
        }

        /// Why the leftover is refused when it is read, if it is.
        fn refusal(&self) -> Option<&'static str> {
            refusal_of(self.open())
        }

        fn try_carry_over(&self) -> anyhow::Result<CarryOver> {
            self.open().carry_over_into(&self.cfg, &self.store())
        }

        fn carry_over(&self) -> CarryOver {
            self.try_carry_over().unwrap()
        }

        /// The step the boot ends with.
        fn ends_the_boot_with(&self) -> Option<InitFailedStep> {
            SafeBootstrapDiagnostic::diagnose(&self.try_carry_over().unwrap_err()).step()
        }

        /// Carry over, and count how often the leftover is read.
        fn carry_over_counting_reads(&self) -> (CarryOver, usize) {
            let leftover = self.open();
            let mut reads = 0;
            let read_leftover = || {
                reads += 1;
                leftover.read()
            };
            let outcome =
                carry_over(&self.cfg, &self.store(), read_leftover, &mut DurableWrites).unwrap();
            (outcome, reads)
        }

        /// Carry over with the store's operations failing once `completed`
        /// of them are done. Returns the operations that were done.
        fn carry_over_stopping_after(
            &self,
            completed: usize,
        ) -> (anyhow::Result<CarryOver>, Vec<&'static str>) {
            let leftover = self.open();
            let mut writes = StoppingWrites {
                remaining: completed,
                done: Vec::new(),
            };
            let result = carry_over(&self.cfg, &self.store(), || leftover.read(), &mut writes);
            (result, writes.done)
        }
    }

    fn refusal_of(leftover: LeftoverTlsStore) -> Option<&'static str> {
        match leftover.read() {
            Err(ReadFailure::Refused(reason)) => Some(reason),
            Ok(_) | Err(ReadFailure::Failed(_)) => None,
        }
    }

    const EXCHANGE: &str = "exchange";
    const RENAME: &str = "rename";

    /// The store's real operations, failing once `remaining` of them are
    /// done, with the names of those that were done. A rename and the sync
    /// after it are two operations.
    struct StoppingWrites {
        remaining: usize,
        done: Vec<&'static str>,
    }

    impl StoppingWrites {
        fn next(&mut self, operation: &'static str) -> anyhow::Result<()> {
            if self.remaining == 0 {
                return Err(anyhow!("stopped by the test"));
            }
            self.remaining -= 1;
            self.done.push(operation);
            Ok(())
        }
    }

    impl StoreWrites for StoppingWrites {
        fn write(&mut self, path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
            self.next("write")?;
            DurableWrites.write(path, bytes, mode)
        }

        fn create_directory(&mut self, path: &Path, mode: u32) -> anyhow::Result<()> {
            self.next("create directory")?;
            DurableWrites.create_directory(path, mode)
        }

        fn exchange(&mut self, a: &Path, b: &Path) -> anyhow::Result<()> {
            self.next(EXCHANGE)?;
            DurableWrites.exchange(a, b)
        }

        fn rename(&mut self, from: &Path, to: &Path) -> anyhow::Result<()> {
            self.next(RENAME)?;
            DurableWrites.rename(from, to)
        }

        fn remove_file(&mut self, path: &Path) -> anyhow::Result<()> {
            self.next("remove file")?;
            DurableWrites.remove_file(path)
        }

        fn remove_directory(&mut self, path: &Path) -> anyhow::Result<()> {
            self.next("remove directory")?;
            DurableWrites.remove_directory(path)
        }

        fn sync_directory(&mut self, path: &Path) -> anyhow::Result<()> {
            self.next("sync directory")?;
            DurableWrites.sync_directory(path)
        }
    }

    /// Point `cfg` at a local broker that answers every order with a
    /// failure, and return the list it records each order in.
    fn counting_broker(cfg: &mut Config) -> Arc<Mutex<Vec<String>>> {
        let orders = Arc::new(Mutex::new(Vec::new()));
        let (base, _broker) = spawn_scripted_broker(
            vec![("500 Internal Server Error".to_string(), String::new())],
            orders.clone(),
        );
        cfg.tls_certificate_broker_url = Some(format!("{base}/broker"));
        cfg.kbs_attestation_token_url = format!("{base}/kbs-token");
        orders
    }

    fn provision(volumes: &Volumes) -> anyhow::Result<()> {
        provision_static_tls_certificate(
            &volumes.cfg,
            &volumes.store(),
            &volumes.dir.path().join("init-acme-cooldown"),
        )
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    /// Files by name, with their contents.
    type Files = BTreeMap<String, Vec<u8>>;

    /// The files of a store: those in its certificates directory by name,
    /// those of a generation next to it as `incoming/...`, and the
    /// carry-over's own files next to the store as `carry-over/...`.
    fn files(store: &Path) -> Files {
        fn list(directory: &Path, prefix: &str, into: &mut Files) {
            let Ok(entries) = fs::read_dir(directory) else {
                return;
            };
            for entry in entries {
                let entry = entry.unwrap();
                let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
                if entry.file_type().unwrap().is_dir() {
                    list(&entry.path(), &format!("{name}/"), into);
                } else {
                    into.insert(name, fs::read(entry.path()).unwrap_or_default());
                }
            }
        }
        let paths = Paths::of(store).unwrap();
        let mut files = BTreeMap::new();
        list(&paths.live, "", &mut files);
        list(&paths.incoming, "incoming/", &mut files);
        list(&paths.records, "carry-over/", &mut files);
        files
    }

    fn expected(files: &[(&str, &[u8])]) -> Files {
        files
            .iter()
            .map(|(name, bytes)| (name.to_string(), bytes.to_vec()))
            .collect()
    }

    /// The files of `files` below `prefix`, by their names below it.
    fn below(files: &Files, prefix: &str) -> Files {
        files
            .iter()
            .filter_map(|(name, bytes)| {
                Some((name.strip_prefix(prefix)?.to_string(), bytes.clone()))
            })
            .collect()
    }

    /// `files` with each name below `prefix`.
    fn moved_below(files: &Files, prefix: &str) -> Files {
        files
            .iter()
            .map(|(name, bytes)| (format!("{prefix}{name}"), bytes.clone()))
            .collect()
    }

    /// The generation in the store's certificates directory, without the
    /// file that marks a new one.
    fn generation(files: &Files) -> Files {
        files
            .iter()
            .filter(|(name, _)| !name.contains('/') && *name != NEW_GENERATION_FILE)
            .map(|(name, bytes)| (name.clone(), bytes.clone()))
            .collect()
    }

    /// The later status-change time of a store's certificate and key.
    fn used(store: &Path) -> Option<StatusChange> {
        [cert_path(store), key_path(store)]
            .iter()
            .filter_map(|path| fs::symlink_metadata(path).ok())
            .map(|metadata| StatusChange::of(&metadata))
            .max()
    }

    /// Use `store` later than `other`: re-own its certificate and key to
    /// their current owner, as a boot does with the store it uses.
    fn use_later(store: &Path, other: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            std::thread::sleep(Duration::from_millis(2));
            for path in [cert_path(store), key_path(store)] {
                if let Ok(metadata) = fs::symlink_metadata(&path) {
                    let owner = ExecIdentity {
                        uid: metadata.uid(),
                        gid: metadata.gid(),
                        kind: IdentityKind::Numeric,
                    };
                    chown::chown(&path, owner).unwrap();
                }
            }
            if used(store) > used(other) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the store's files did not change status"
            );
        }
    }

    /// A leaf that starts being valid in two minutes: the provisioning
    /// step keeps it, within its tolerance for a clock that is behind.
    fn starting_in_two_minutes(params: &mut CertificateParams) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + now + Duration::from_secs(120);
    }

    /// A leaf in the last third of its validity: it serves, and the
    /// provisioning step renews it.
    fn due_for_renewal(params: &mut CertificateParams) {
        params.not_before = rcgen::date_time_ymd(1990, 1, 1);
        params.not_after = rcgen::date_time_ymd(2043, 1, 1);
    }

    fn expired(params: &mut CertificateParams) {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }

    #[test]
    fn usable_pair_is_adopted_into_an_empty_store_and_the_decision_is_taken_once() {
        let mut volumes = Volumes::new();
        let orders = counting_broker(&mut volumes.cfg);
        let leftover = volumes.leave_pair();
        // The modes of the copies come from the writer, not from the
        // leftover files.
        fs::set_permissions(key_path(&leftover), fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(cert_path(&leftover), fs::Permissions::from_mode(0o600)).unwrap();
        let leftover_before = files(&leftover);

        // The leftover is read once, for the decision.
        assert_eq!(volumes.carry_over_counting_reads(), (CarryOver::Adopted, 1));

        let store = volumes.store();
        let adopted = expected(&[
            ("tls.crt", volumes.chain_pem.as_bytes()),
            ("tls.key", volumes.key_pem.as_bytes()),
            ("carry-over/done", DONE_CONTENT),
        ]);
        assert_eq!(files(&store), adopted);
        assert_eq!(mode(&key_path(&store)), 0o600);
        // The certificate and its directory are as the provisioning step's
        // writer makes them under this process's umask.
        let probe = volumes.dir.path().join("probe/certificates/tls.crt");
        writes::atomic_write(&probe, b"", 0o644).unwrap();
        assert_eq!(mode(&cert_path(&store)), mode(&probe));
        assert_eq!(
            mode(cert_path(&store).parent().unwrap()),
            mode(probe.parent().unwrap())
        );
        assert_eq!(
            files(&leftover),
            leftover_before,
            "the state volume is left as it was"
        );

        // The provisioning step serves a valid pair that is not due: the
        // broker, which would have answered, gets no order.
        provision(&volumes).unwrap();
        assert_eq!(*orders.lock().unwrap(), Vec::<String>::new());

        // Re-owning the whole volume, as every boot does, changes nothing
        // about the decision or its record.
        let volume = fs::symlink_metadata(volumes.tls_state_volume()).unwrap();
        let owner = ExecIdentity {
            uid: volume.uid(),
            gid: volume.gid(),
            kind: IdentityKind::Numeric,
        };
        chown::chown_recursive(&volumes.tls_state_volume(), owner).unwrap();
        assert_eq!(files(&store), adopted);

        // Later boots do not read the leftover: not when it is the same,
        // not when it has another pair that was used later, and not when
        // it is no longer a plain store.
        let decided = (CarryOver::AlreadyDecided, 0);
        assert_eq!(volumes.carry_over_counting_reads(), decided);
        let (chain_pem, key_pem) = volumes.mint(|_| {});
        write_retained_state(&volumes.mount_point(), &chain_pem, &key_pem);
        use_later(&leftover, &store);
        assert_eq!(volumes.carry_over_counting_reads(), decided);
        fs::remove_file(cert_path(&leftover)).unwrap();
        symlink(cert_path(&store), cert_path(&leftover)).unwrap();
        assert_eq!(volumes.refusal(), Some(REFUSED_FILE));
        assert_eq!(volumes.carry_over_counting_reads(), decided);
        // Nor when reading it fails, which ends a boot that has to decide:
        // without the record, the same leftover ends this one.
        volumes.leftover_name = "n".repeat(300);
        assert_eq!(volumes.carry_over_counting_reads(), decided);
        assert_eq!(files(&store), adopted);
        fs::remove_file(volumes.paths().done).unwrap();
        assert_eq!(volumes.ends_the_boot_with(), Some(DECODE));
    }

    #[test]
    fn kept_pairs_are_adopted_and_ordered_for_with_the_same_key_when_they_need_it() {
        let due_for_renewal = Volumes::with_leaf(TEST_HOSTNAMES, due_for_renewal);
        let expired = Volumes::with_leaf(TEST_HOSTNAMES, expired);
        let other_hostnames = Volumes::with_leaf(&["other.example.test"], |_| {});

        for (case, mut volumes, serves_without_the_order) in [
            ("due for renewal", due_for_renewal, true),
            ("expired but otherwise valid", expired, false),
            (
                "not covering the configured hostnames",
                other_hostnames,
                true,
            ),
        ] {
            let orders = counting_broker(&mut volumes.cfg);
            volumes.leave_pair();
            assert_eq!(volumes.carry_over(), CarryOver::Adopted, "{case}");

            // The provisioning step then orders once with the key that was
            // carried over. The broker fails the order: the pair stays, and
            // only an expired certificate makes that an error.
            assert_eq!(
                provision(&volumes).is_ok(),
                serves_without_the_order,
                "{case}"
            );
            assert_eq!(*orders.lock().unwrap(), ["post"], "{case}");
            let store = files(&volumes.store());
            assert_eq!(store["tls.crt"], volumes.chain_pem.as_bytes(), "{case}");
            assert_eq!(store["tls.key"], volumes.key_pem.as_bytes(), "{case}");
        }
    }

    #[test]
    fn leftover_used_later_replaces_a_usable_pair_which_stays_as_superseded() {
        let mut volumes = Volumes::new();
        let orders = counting_broker(&mut volumes.cfg);
        let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
        let leftover = volumes.leave_pair();
        use_later(&leftover, &store);
        let leftover_before = files(&leftover);
        let paths = volumes.paths();
        let stored_generation = fs::symlink_metadata(&paths.live).unwrap().ino();

        // The pair in the store is one the provisioning step serves, too.
        provision(&volumes).unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::Replaced);

        assert_eq!(
            files(&store),
            expected(&[
                ("tls.crt", volumes.chain_pem.as_bytes()),
                ("tls.key", volumes.key_pem.as_bytes()),
                ("carry-over/superseded/tls.crt", stored_chain_pem.as_bytes()),
                ("carry-over/superseded/tls.key", stored_key_pem.as_bytes()),
                ("carry-over/done", DONE_CONTENT),
            ])
        );
        assert_eq!(mode(&key_path(&store)), 0o600);
        // The generation that was replaced is the directory it was in,
        // moved into the carry-over's own directory.
        assert_eq!(
            fs::symlink_metadata(&paths.superseded).unwrap().ino(),
            stored_generation
        );
        assert_eq!(mode(&paths.superseded.join("tls.key")), 0o600);
        assert_eq!(mode(&paths.records), 0o700);
        assert_eq!(files(&leftover), leftover_before);

        // The workload goes on with the leftover's pair without an order.
        provision(&volumes).unwrap();
        assert_eq!(*orders.lock().unwrap(), Vec::<String>::new());
        assert_eq!(volumes.carry_over(), CarryOver::AlreadyDecided);
    }

    #[test]
    fn store_pair_that_cannot_serve_is_replaced_by_a_serving_leftover_whatever_the_times() {
        // What the store has: a certificate chain and, unless the
        // certificate is alone, a key.
        type Stored = fn(&Volumes) -> (String, Option<String>);
        let cases: [(&str, Stored); 5] = [
            ("expired", |volumes| {
                let (chain_pem, key_pem) = volumes.mint(expired);
                (chain_pem, Some(key_pem))
            }),
            ("not valid yet", |volumes| {
                let (chain_pem, key_pem) = volumes.mint(starting_in_two_minutes);
                (chain_pem, Some(key_pem))
            }),
            ("key of another certificate", |volumes| {
                let (chain_pem, _) = volumes.mint(|_| {});
                (
                    chain_pem,
                    Some(KeyPair::generate().unwrap().serialize_pem()),
                )
            }),
            ("not a certificate", |volumes| {
                let (_, key_pem) = volumes.mint(|_| {});
                ("not a certificate".to_string(), Some(key_pem))
            }),
            ("certificate without its key", |volumes| {
                (volumes.mint(|_| {}).0, None)
            }),
        ];
        for (case, stored) in cases {
            let mut volumes = Volumes::new();
            let orders = counting_broker(&mut volumes.cfg);
            let leftover = volumes.leave_pair();
            let (stored_chain_pem, stored_key_pem) = stored(&volumes);
            let store = volumes.store();
            writes::atomic_write(&cert_path(&store), stored_chain_pem.as_bytes(), 0o644).unwrap();
            if let Some(key_pem) = &stored_key_pem {
                writes::atomic_write(&key_path(&store), key_pem.as_bytes(), 0o600).unwrap();
            }
            // The store was used later, which keeps a certificate that can
            // serve.
            use_later(&store, &leftover);

            assert_eq!(volumes.carry_over(), CarryOver::Replaced, "{case}");

            let mut replaced = expected(&[
                ("tls.crt", volumes.chain_pem.as_bytes()),
                ("tls.key", volumes.key_pem.as_bytes()),
                ("carry-over/superseded/tls.crt", stored_chain_pem.as_bytes()),
                ("carry-over/done", DONE_CONTENT),
            ]);
            if let Some(key_pem) = stored_key_pem {
                replaced.insert(
                    "carry-over/superseded/tls.key".to_string(),
                    key_pem.into_bytes(),
                );
            }
            assert_eq!(files(&store), replaced, "{case}");
            // The workload goes on with the leftover's pair without an
            // order.
            provision(&volumes).unwrap();
            assert_eq!(*orders.lock().unwrap(), Vec::<String>::new(), "{case}");
        }
    }

    #[test]
    fn store_the_provisioning_step_fails_closed_on_is_replaced_by_a_renewable_leftover() {
        // A certificate without its key in the store, which was used
        // later; an expired, otherwise valid pair on the state volume.
        let mut volumes = Volumes::with_leaf(TEST_HOSTNAMES, expired);
        let orders = counting_broker(&mut volumes.cfg);
        let leftover = volumes.leave_pair();
        let (stored_chain_pem, _) = volumes.mint(|_| {});
        let store = volumes.store();
        writes::atomic_write(&cert_path(&store), stored_chain_pem.as_bytes(), 0o644).unwrap();
        use_later(&store, &leftover);

        assert_eq!(volumes.carry_over(), CarryOver::Replaced);

        assert_eq!(
            files(&store),
            expected(&[
                ("tls.crt", volumes.chain_pem.as_bytes()),
                ("tls.key", volumes.key_pem.as_bytes()),
                ("carry-over/superseded/tls.crt", stored_chain_pem.as_bytes()),
                ("carry-over/done", DONE_CONTENT),
            ])
        );
        // The provisioning step renews with the key that was carried over,
        // where it would have failed closed before reaching the broker.
        provision(&volumes).unwrap_err();
        assert_eq!(*orders.lock().unwrap(), ["post"]);

        // A renewable pair in the store is kept: only a pair that serves
        // replaces it.
        let volumes = Volumes::with_leaf(TEST_HOSTNAMES, expired);
        let (stored_chain_pem, stored_key_pem) = volumes.mint(expired);
        let store = volumes.store_pair(&stored_chain_pem, &stored_key_pem);
        let leftover = volumes.leave_pair();
        use_later(&leftover, &store);
        assert_eq!(volumes.carry_over(), CarryOver::Kept(LEFTOVER_NOT_SERVING));
        assert_eq!(files(&store)["tls.crt"], stored_chain_pem.as_bytes());
    }

    #[test]
    fn serving_store_is_kept_when_the_leftover_is_due_for_renewal() {
        // Both serve, and the leftover was used later.
        let volumes = Volumes::with_leaf(TEST_HOSTNAMES, due_for_renewal);
        let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
        let leftover = volumes.leave_pair();
        use_later(&leftover, &store);

        assert_eq!(volumes.carry_over(), CarryOver::Kept(LEFTOVER_DUE));

        assert_eq!(
            files(&store),
            expected(&[
                ("tls.crt", stored_chain_pem.as_bytes()),
                ("tls.key", stored_key_pem.as_bytes()),
                ("carry-over/done", DONE_CONTENT),
            ])
        );

        // The same leftover replaces a pair that cannot serve, also one
        // that was used later.
        let volumes = Volumes::with_leaf(TEST_HOSTNAMES, due_for_renewal);
        let leftover = volumes.leave_pair();
        let (stored_chain_pem, stored_key_pem) = volumes.mint(expired);
        let store = volumes.store_pair(&stored_chain_pem, &stored_key_pem);
        use_later(&store, &leftover);
        assert_eq!(volumes.carry_over(), CarryOver::Replaced);
        assert_eq!(files(&store)["tls.crt"], volumes.chain_pem.as_bytes());
    }

    #[test]
    fn store_files_over_their_size_limit_are_not_read() {
        // A retry marker over its limit is ignored: the leftover's goes
        // along, and the store's stays with the generation it was in.
        let volumes = Volumes::new();
        let (store, _, _) = volumes.store_another_pair();
        let oversized = vec![b' '; MAX_ACME_RETRY_MARKER_BYTES as usize + 1];
        fs::write(acme_retry_marker_path(&store), &oversized).unwrap();
        let leftover = volumes.leave_pair();
        fs::write(acme_retry_marker_path(&leftover), b"leftover marker").unwrap();
        use_later(&leftover, &store);
        assert_eq!(volumes.carry_over(), CarryOver::Replaced);
        assert_eq!(
            fs::read(acme_retry_marker_path(&store)).unwrap(),
            b"leftover marker"
        );
        assert_eq!(
            fs::read(volumes.paths().superseded.join("acme-retry.json")).unwrap(),
            oversized
        );

        // A certificate over its limit is not read and counts as unusable:
        // a leftover that serves replaces it, also when the store was used
        // later, and it stays as it was in the superseded generation.
        let volumes = Volumes::new();
        let leftover = volumes.leave_pair();
        let (stored_chain_pem, stored_key_pem) = volumes.mint(|_| {});
        let mut padded = stored_chain_pem.into_bytes();
        padded.resize(MAX_LEFTOVER_FILE_BYTES + 1, b'\n');
        let store = volumes.store();
        writes::atomic_write(&cert_path(&store), &padded, 0o644).unwrap();
        writes::atomic_write(&key_path(&store), stored_key_pem.as_bytes(), 0o600).unwrap();
        use_later(&store, &leftover);
        assert_eq!(volumes.carry_over(), CarryOver::Replaced);
        assert_eq!(
            fs::read(volumes.paths().superseded.join("tls.crt")).unwrap(),
            padded
        );

        // With nothing left on the state volume it stays where it is.
        let volumes = Volumes::new();
        let store = volumes.store();
        writes::atomic_write(&cert_path(&store), &padded, 0o644).unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::NoLeftover);
        assert_eq!(fs::read(cert_path(&store)).unwrap(), padded);
    }

    #[test]
    fn leftover_that_does_not_serve_as_it_is_does_not_replace_a_certificate() {
        let expired = Volumes::with_leaf(TEST_HOSTNAMES, expired);
        let other_hostnames = Volumes::with_leaf(&["other.example.test"], |_| {});
        // Valid only within the provisioning step's tolerance for a clock
        // that is behind.
        let starting_soon = Volumes::with_leaf(TEST_HOSTNAMES, starting_in_two_minutes);
        let mut mismatched = Volumes::new();
        mismatched.key_pem = KeyPair::generate().unwrap().serialize_pem();

        for (case, volumes, reason) in [
            ("expired", expired, LEFTOVER_NOT_SERVING),
            ("other hostnames", other_hostnames, LEFTOVER_NOT_SERVING),
            ("not valid yet", starting_soon, LEFTOVER_NOT_SERVING),
            ("key of another certificate", mismatched, NOT_RETAINABLE),
        ] {
            let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
            let leftover = volumes.leave_pair();
            use_later(&leftover, &store);

            assert_eq!(volumes.carry_over(), CarryOver::Kept(reason), "{case}");

            assert_eq!(
                files(&store),
                expected(&[
                    ("tls.crt", stored_chain_pem.as_bytes()),
                    ("tls.key", stored_key_pem.as_bytes()),
                    ("carry-over/done", DONE_CONTENT),
                ]),
                "{case}"
            );
        }

        // The provisioning step keeps a pair that is not valid yet by so
        // little: into a store without a certificate it is adopted, and
        // served without an order.
        let mut volumes = Volumes::with_leaf(TEST_HOSTNAMES, starting_in_two_minutes);
        let orders = counting_broker(&mut volumes.cfg);
        volumes.leave_pair();
        assert_eq!(volumes.carry_over(), CarryOver::Adopted);
        provision(&volumes).unwrap();
        assert_eq!(*orders.lock().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn store_used_later_and_identical_store_are_kept() {
        // Another pair, used later than the leftover.
        let volumes = Volumes::new();
        let leftover = volumes.leave_pair();
        let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
        use_later(&store, &leftover);
        assert_eq!(
            volumes.carry_over(),
            CarryOver::Kept(LEFTOVER_NOT_USED_LATER)
        );
        let kept = expected(&[
            ("tls.crt", stored_chain_pem.as_bytes()),
            ("tls.key", stored_key_pem.as_bytes()),
            ("carry-over/done", DONE_CONTENT),
        ]);
        assert_eq!(files(&store), kept);

        // The same pair, whichever was used later.
        for leftover_used_later in [false, true] {
            let volumes = Volumes::new();
            let leftover = volumes.leave_pair();
            let store = volumes.store_pair(&volumes.chain_pem, &volumes.key_pem);
            if leftover_used_later {
                use_later(&leftover, &store);
            } else {
                use_later(&store, &leftover);
            }
            let inodes = [cert_path(&store), key_path(&store)]
                .map(|path| fs::symlink_metadata(path).unwrap().ino());
            assert_eq!(volumes.carry_over(), CarryOver::Identical);
            assert_eq!(
                [cert_path(&store), key_path(&store)]
                    .map(|path| fs::symlink_metadata(path).unwrap().ino()),
                inodes
            );
            assert!(volumes.paths().done.exists());
            assert!(!volumes.paths().superseded.exists());
        }
    }

    #[test]
    fn superseded_generation_that_exists_is_not_archived_over() {
        // A certificate and key in the store: they are kept.
        let volumes = Volumes::new();
        let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
        let superseded_key = volumes.paths().superseded.join("tls.key");
        fs::create_dir_all(superseded_key.parent().unwrap()).unwrap();
        fs::write(&superseded_key, b"older key").unwrap();
        let leftover = volumes.leave_pair();
        use_later(&leftover, &store);

        assert_eq!(volumes.carry_over(), CarryOver::Kept(SUPERSEDED_EXISTS));

        assert_eq!(
            files(&store),
            expected(&[
                ("tls.crt", stored_chain_pem.as_bytes()),
                ("tls.key", stored_key_pem.as_bytes()),
                ("carry-over/superseded/tls.key", b"older key"),
                ("carry-over/done", DONE_CONTENT),
            ])
        );

        // Neither in the store, and something else in its directory: the
        // boot ends, as the provisioning step would create a key.
        let volumes = Volumes::new();
        volumes.leave_pair();
        let store = volumes.store();
        writes::atomic_write(&acme_retry_marker_path(&store), b"stored marker", 0o600).unwrap();
        fs::create_dir_all(volumes.paths().superseded).unwrap();
        assert_eq!(volumes.ends_the_boot_with(), Some(WRITE));
        assert_eq!(
            files(&store),
            expected(&[("acme-retry.json", b"stored marker")])
        );

        // Nothing in the store: nothing is archived, the pair is adopted.
        let volumes = Volumes::new();
        volumes.leave_pair();
        fs::create_dir_all(volumes.paths().superseded).unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::Adopted);
    }

    /// What a store has before its generation changes.
    type Setup = fn(&Volumes);

    /// The carry-overs that change the store's generation: whether only a
    /// key is left, and what the store has before.
    const CHANGES: [(&str, bool, Setup); 6] = [
        ("replacement", false, |volumes| {
            let (store, _, _) = volumes.store_another_pair();
            use_later(&volumes.leftover(), &store);
        }),
        (
            "replacement of another certificate for the same key",
            false,
            |volumes| {
                let store = volumes.store_pair(&volumes.mint_for_the_same_key(), &volumes.key_pem);
                use_later(&volumes.leftover(), &store);
            },
        ),
        ("adoption into an empty volume", false, |_| {}),
        ("adoption over a lone key", false, |volumes| {
            let key_pem = KeyPair::generate().unwrap().serialize_pem();
            writes::atomic_write(&key_path(&volumes.store()), key_pem.as_bytes(), 0o600).unwrap();
        }),
        ("copy of a lone key into an empty volume", true, |_| {}),
        (
            "copy of a lone key next to a retry marker",
            true,
            |volumes| {
                let marker = acme_retry_marker_path(&volumes.store());
                writes::atomic_write(&marker, b"stored marker", 0o600).unwrap();
            },
        ),
    ];

    /// A fixture for one of `CHANGES`, with the generation its store has
    /// before and the one it is to have after.
    fn change(only_key: bool, setup: Setup) -> (Volumes, Files, Files) {
        let volumes = Volumes::new();
        let leftover = if only_key {
            volumes.leave_key()
        } else {
            volumes.leave_pair()
        };
        fs::write(acme_retry_marker_path(&leftover), b"leftover marker").unwrap();
        setup(&volumes);
        let old = files(&volumes.store());
        let mut new = expected(&[("tls.key", volumes.key_pem.as_bytes())]);
        if !only_key {
            new.insert(
                "tls.crt".to_string(),
                volumes.chain_pem.clone().into_bytes(),
            );
        }
        // The store's own retry marker stays; without one the leftover's
        // goes along.
        let retry_marker = old
            .get("acme-retry.json")
            .map_or(&b"leftover marker"[..], |marker| marker.as_slice());
        new.insert("acme-retry.json".to_string(), retry_marker.to_vec());
        (volumes, old, new)
    }

    /// The store once the change is complete: the new generation, the old
    /// one as the superseded one, and the record.
    fn changed(old: &Files, new: &Files) -> Files {
        let mut changed = new.clone();
        changed.extend(moved_below(old, "carry-over/superseded/"));
        changed.insert("carry-over/done".to_string(), DONE_CONTENT.to_vec());
        changed
    }

    #[test]
    fn change_of_generation_that_stops_after_any_operation_completes_on_the_next_run() {
        for (name, only_key, setup) in CHANGES {
            // The operations of the complete change.
            let (volumes, old, new) = change(only_key, setup);
            let (complete, operations) = volumes.carry_over_stopping_after(usize::MAX);
            complete.unwrap();
            assert_eq!(files(&volumes.store()), changed(&old, &new), "{name}");
            // A store that has something is exchanged for the new
            // generation, and what it had is then moved to the superseded
            // directory. The stops below are therefore, among others,
            // before the exchange, after it, and after that move.
            let exchange = operations
                .iter()
                .position(|operation| *operation == EXCHANGE);
            assert_eq!(exchange.is_some(), !old.is_empty(), "{name}");
            if let Some(exchange) = exchange {
                assert!(operations[exchange..].contains(&RENAME), "{name}");
            }

            for completed in 0..operations.len() {
                let (volumes, old, new) = change(only_key, setup);
                let store = volumes.store();
                let (stopped, done) = volumes.carry_over_stopping_after(completed);
                assert_eq!(
                    SafeBootstrapDiagnostic::diagnose(&stopped.unwrap_err()).step(),
                    Some(WRITE),
                    "{name} {completed}"
                );
                assert_eq!(done, operations[..completed], "{name} {completed}");

                // The decision is not recorded. The store has the complete
                // old generation or the complete new one, and the old one
                // is whole wherever it is.
                let stopped_at = files(&store);
                assert!(
                    !stopped_at.contains_key("carry-over/done"),
                    "{name} {completed}"
                );
                let in_store = generation(&stopped_at);
                assert!(in_store == old || in_store == new, "{name} {completed}");
                if stopped_at.contains_key(NEW_GENERATION_FILE) {
                    assert_eq!(in_store, new, "{name} {completed}");
                }
                assert!(
                    in_store == old
                        || below(&stopped_at, "incoming/") == old
                        || below(&stopped_at, "carry-over/superseded/") == old,
                    "{name} {completed}"
                );

                // The next run completes it.
                volumes.carry_over();
                assert_eq!(files(&store), changed(&old, &new), "{name} {completed}");
                assert_eq!(volumes.carry_over(), CarryOver::AlreadyDecided);
            }
        }
    }

    #[test]
    fn stopped_change_is_undone_before_the_exchange_and_finished_after_it() {
        let (_, only_key, setup) = CHANGES[0];
        let (volumes, _, _) = change(only_key, setup);
        let (complete, operations) = volumes.carry_over_stopping_after(usize::MAX);
        complete.unwrap();
        let exchange = operations
            .iter()
            .position(|operation| *operation == EXCHANGE)
            .unwrap();
        let record: (&str, &[u8]) = ("carry-over/done", DONE_CONTENT);

        // Stopped before the exchange: the store has the old generation,
        // and what is next to it is a new one that was never in use.
        let (volumes, old, new) = change(only_key, setup);
        let store = volumes.store();
        let (stopped, _) = volumes.carry_over_stopping_after(exchange);
        assert_eq!(
            SafeBootstrapDiagnostic::diagnose(&stopped.unwrap_err()).step(),
            Some(WRITE)
        );
        let stopped_at = files(&store);
        assert_eq!(generation(&stopped_at), old);
        assert!(!stopped_at.contains_key(NEW_GENERATION_FILE));
        let mut built = new.clone();
        built.insert(
            NEW_GENERATION_FILE.to_string(),
            NEW_GENERATION_CONTENT.to_vec(),
        );
        assert_eq!(below(&stopped_at, "incoming/"), built);
        // The next run removes it and decides again: here for a state
        // volume that has nothing left by then.
        fs::remove_dir_all(volumes.leftover()).unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::NoLeftover);
        let mut undone = old.clone();
        undone.extend(expected(&[record]));
        assert_eq!(files(&store), undone);

        // Stopped after the exchange: the store has the new generation,
        // marked as such, and what is next to it is the old one.
        let (volumes, old, new) = change(only_key, setup);
        let store = volumes.store();
        volumes
            .carry_over_stopping_after(exchange + 1)
            .0
            .unwrap_err();
        let stopped_at = files(&store);
        assert_eq!(stopped_at[NEW_GENERATION_FILE], NEW_GENERATION_CONTENT);
        assert_eq!(generation(&stopped_at), new);
        assert_eq!(below(&stopped_at, "incoming/"), old);
        // The next run finishes the move to the superseded directory,
        // whatever the state volume has by then.
        fs::remove_dir_all(volumes.leftover()).unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::NoLeftover);
        assert_eq!(files(&store), changed(&old, &new));
    }

    #[test]
    fn lone_key_is_copied_only_when_usable_and_only_into_an_empty_store() {
        // Usable, into an empty store: the first order goes on with it.
        let mut volumes = Volumes::new();
        let orders = counting_broker(&mut volumes.cfg);
        volumes.leave_key();
        assert_eq!(volumes.carry_over(), CarryOver::KeyCopied);
        let store = volumes.store();
        assert_eq!(
            files(&store),
            expected(&[
                ("tls.key", volumes.key_pem.as_bytes()),
                ("carry-over/done", DONE_CONTENT),
            ])
        );
        assert_eq!(mode(&key_path(&store)), 0o600);
        provision(&volumes).unwrap_err();
        assert_eq!(*orders.lock().unwrap(), ["post"]);
        assert_eq!(files(&store)["tls.key"], volumes.key_pem.as_bytes());

        // Not usable, and the store empty: the boot ends, nothing written.
        let volumes = Volumes::new();
        let leftover = volumes.leftover();
        writes::atomic_write(&key_path(&leftover), b"not a private key", 0o600).unwrap();
        assert_eq!(volumes.ends_the_boot_with(), Some(DECODE));
        assert!(!volumes.tls_state_volume().exists());

        // A store with a key of its own keeps it, usable or not.
        for leftover_key in [volumes.key_pem.as_bytes(), b"not a private key"] {
            let volumes = Volumes::new();
            let leftover = volumes.leftover();
            writes::atomic_write(&key_path(&leftover), leftover_key, 0o600).unwrap();
            let store = volumes.store();
            writes::atomic_write(&key_path(&store), b"stored key", 0o600).unwrap();
            use_later(&leftover, &store);
            assert_eq!(
                volumes.carry_over(),
                CarryOver::Kept(LONE_KEY_STORE_NOT_EMPTY)
            );
            assert_eq!(
                files(&store),
                expected(&[
                    ("tls.key", b"stored key"),
                    ("carry-over/done", DONE_CONTENT)
                ])
            );
        }
    }

    type Plant = fn(&mut Volumes);

    #[test]
    fn leftover_that_cannot_be_carried_over_or_read_ends_the_boot() {
        // How the leftover is made; the step the boot ends with; why the
        // store is kept when it has a certificate (`None`: the boot ends
        // then, too).
        let cases: [(&str, Plant, InitFailedStep, Option<&'static str>); 3] = [
            (
                "certificate without a key",
                |volumes| fs::remove_file(key_path(&volumes.leave_pair())).unwrap(),
                DECODE,
                Some(LEFTOVER_WITHOUT_KEY),
            ),
            (
                "pair that provisioning would not keep",
                |volumes| {
                    volumes.key_pem = KeyPair::generate().unwrap().serialize_pem();
                    volumes.leave_pair();
                },
                VALIDATE,
                Some(NOT_RETAINABLE),
            ),
            (
                // Read under a store name longer than a file name may be:
                // the lookup fails with an error that says neither
                // "missing" nor "not a directory", for every user.
                "leftover that cannot be read",
                |volumes| {
                    volumes.leave_pair();
                    volumes.leftover_name = "n".repeat(300);
                },
                DECODE,
                None,
            ),
        ];
        for (case, plant, step, kept_because) in cases {
            // An empty store: nothing is written onto its volume.
            let mut volumes = Volumes::new();
            plant(&mut volumes);
            assert_eq!(volumes.ends_the_boot_with(), Some(step), "{case}");
            assert!(!volumes.tls_state_volume().exists(), "{case}");

            // A key alone: it stays as it is, and so does the open decision.
            let mut volumes = Volumes::new();
            plant(&mut volumes);
            let store = volumes.store();
            writes::atomic_write(&key_path(&store), b"stored key", 0o600).unwrap();
            assert_eq!(volumes.ends_the_boot_with(), Some(step), "{case}");
            assert_eq!(
                files(&store),
                expected(&[("tls.key", b"stored key")]),
                "{case}"
            );

            // A certificate with its key.
            let mut volumes = Volumes::new();
            plant(&mut volumes);
            let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
            let stored = expected(&[
                ("tls.crt", stored_chain_pem.as_bytes()),
                ("tls.key", stored_key_pem.as_bytes()),
            ]);
            let mut recorded = stored.clone();
            recorded.insert("carry-over/done".to_string(), DONE_CONTENT.to_vec());
            match kept_because {
                // The boot goes on with the store as it is.
                Some(reason) => {
                    assert_eq!(volumes.carry_over(), CarryOver::Kept(reason), "{case}");
                    assert_eq!(files(&store), recorded, "{case}");
                }
                // A leftover that cannot be read ends the boot whatever
                // the store has, as long as no decision is recorded.
                None => {
                    assert_eq!(volumes.ends_the_boot_with(), Some(step), "{case}");
                    assert_eq!(files(&store), stored, "{case}");
                    // A boot that can read it decides.
                    volumes.leftover_name = "persistent".to_string();
                    assert_eq!(
                        volumes.carry_over(),
                        CarryOver::Kept(LEFTOVER_NOT_USED_LATER),
                        "{case}"
                    );
                    assert_eq!(files(&store), recorded, "{case}");
                }
            }
        }
    }

    #[test]
    fn leftover_that_is_not_a_plain_store_is_ignored_and_the_decision_recorded() {
        let cases: [(&str, Plant, &'static str); 4] = [
            (
                "symbolic link to a certificate",
                |volumes| {
                    let leftover = volumes.leave_pair();
                    let elsewhere = volumes.dir.path().join("elsewhere.crt");
                    fs::rename(cert_path(&leftover), &elsewhere).unwrap();
                    symlink(&elsewhere, cert_path(&leftover)).unwrap();
                },
                REFUSED_FILE,
            ),
            (
                // No writer: opening it for reading would wait for one.
                "fifo at the key path",
                |volumes| {
                    let leftover = volumes.leave_pair();
                    fs::remove_file(key_path(&leftover)).unwrap();
                    nix::unistd::mkfifo(&key_path(&leftover), Mode::from_bits_truncate(0o600))
                        .unwrap();
                },
                REFUSED_FILE,
            ),
            (
                "certificate one byte over the size limit",
                |volumes| {
                    let leftover = volumes.leave_pair();
                    let mut chain = fs::read(cert_path(&leftover)).unwrap();
                    chain.resize(MAX_LEFTOVER_FILE_BYTES + 1, b'\n');
                    fs::write(cert_path(&leftover), chain).unwrap();
                },
                REFUSED_SIZE,
            ),
            (
                "symbolic link to the certificates directory",
                |volumes| {
                    let leftover = volumes.leave_pair();
                    let certificates = cert_path(&leftover).parent().unwrap().to_path_buf();
                    let elsewhere = volumes.dir.path().join("elsewhere");
                    fs::rename(&certificates, &elsewhere).unwrap();
                    symlink(&elsewhere, &certificates).unwrap();
                },
                REFUSED_DIRECTORY,
            ),
        ];
        let recorded: (&str, &[u8]) = ("carry-over/done", DONE_CONTENT);
        for (case, plant, reason) in cases {
            // An empty store stays empty: the provisioning step goes on as
            // it does without a leftover. The record does not stand for
            // such a store, so the next boot looks again.
            let mut volumes = Volumes::new();
            plant(&mut volumes);
            assert_eq!(volumes.carry_over(), CarryOver::Ignored(reason), "{case}");
            assert_eq!(files(&volumes.store()), expected(&[recorded]), "{case}");
            assert_eq!(volumes.carry_over(), CarryOver::Ignored(reason), "{case}");

            // A key alone, and a certificate with its key, stay as they
            // are, and the decision stands.
            let mut volumes = Volumes::new();
            plant(&mut volumes);
            let store = volumes.store();
            writes::atomic_write(&key_path(&store), b"stored key", 0o600).unwrap();
            assert_eq!(volumes.carry_over(), CarryOver::Ignored(reason), "{case}");
            assert_eq!(
                files(&store),
                expected(&[("tls.key", b"stored key"), recorded]),
                "{case}"
            );
            assert_eq!(volumes.carry_over(), CarryOver::AlreadyDecided, "{case}");
            let mut volumes = Volumes::new();
            plant(&mut volumes);
            let (store, stored_chain_pem, stored_key_pem) = volumes.store_another_pair();
            assert_eq!(volumes.carry_over(), CarryOver::Ignored(reason), "{case}");
            assert_eq!(
                files(&store),
                expected(&[
                    ("tls.crt", stored_chain_pem.as_bytes()),
                    ("tls.key", stored_key_pem.as_bytes()),
                    recorded,
                ]),
                "{case}"
            );
            assert_eq!(volumes.carry_over(), CarryOver::AlreadyDecided, "{case}");
        }
    }

    #[test]
    fn record_of_a_decision_does_not_stand_for_a_store_without_a_certificate_or_key() {
        for make_empty in [
            // No directory at the mount point yet; an empty one, as every
            // boot after the first has; a store with neither file.
            (|_| {}) as fn(&Volumes),
            |volumes| fs::create_dir_all(volumes.mount_point()).unwrap(),
            |volumes| {
                let leftover = volumes.leftover();
                fs::create_dir_all(cert_path(&leftover).parent().unwrap()).unwrap();
                fs::write(acme_retry_marker_path(&leftover), b"marker").unwrap();
            },
        ] {
            let volumes = Volumes::new();
            make_empty(&volumes);
            assert_eq!(volumes.carry_over(), CarryOver::NoLeftover);
            let recorded = expected(&[("carry-over/done", DONE_CONTENT)]);
            assert_eq!(files(&volumes.store()), recorded);
            // The next boot looks again, with the same result.
            assert_eq!(volumes.carry_over(), CarryOver::NoLeftover);
            assert_eq!(files(&volumes.store()), recorded);

            // A pair that is on the state volume by then is carried over:
            // the provisioning step would otherwise create a key.
            volumes.leave_pair();
            assert_eq!(volumes.carry_over(), CarryOver::Adopted);
            let adopted = files(&volumes.store());
            assert_eq!(adopted["tls.crt"], volumes.chain_pem.as_bytes());
            assert_eq!(adopted["tls.key"], volumes.key_pem.as_bytes());
            assert_eq!(volumes.carry_over(), CarryOver::AlreadyDecided);
        }

        // With a key in the store, as a first issuance leaves one, the
        // record stands.
        let volumes = Volumes::new();
        assert_eq!(volumes.carry_over(), CarryOver::NoLeftover);
        let store = volumes.store();
        writes::atomic_write(&key_path(&store), b"issued key", 0o600).unwrap();
        volumes.leave_pair();
        assert_eq!(volumes.carry_over(), CarryOver::AlreadyDecided);
        assert_eq!(
            files(&store),
            expected(&[
                ("tls.key", b"issued key"),
                ("carry-over/done", DONE_CONTENT)
            ])
        );
    }

    #[test]
    fn no_certificate_broker_and_irregular_store_are_left_without_a_decision() {
        let mut volumes = Volumes::new();
        volumes.leave_pair();
        volumes.cfg.tls_certificate_broker_url = None;
        assert_eq!(
            volumes.carry_over_counting_reads(),
            (CarryOver::NotDecided(NOT_PROVISIONED), 0)
        );
        assert!(!volumes.tls_state_volume().exists());
        // Also when the leftover cannot be read, and when the store cannot
        // be inspected: neither is looked at.
        volumes.leftover_name = "n".repeat(300);
        assert_eq!(volumes.carry_over(), CarryOver::NotDecided(NOT_PROVISIONED));
        fs::create_dir_all(volumes.tls_state_volume()).unwrap();
        fs::write(volumes.store(), b"not a directory").unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::NotDecided(NOT_PROVISIONED));

        // A directory where the certificate would be, a symbolic link
        // where the key would be: left for the provisioning step to refuse.
        let volumes = Volumes::new();
        volumes.leave_pair();
        fs::create_dir_all(cert_path(&volumes.store())).unwrap();
        assert_eq!(
            volumes.carry_over_counting_reads(),
            (CarryOver::NotDecided(STORE_NOT_REGULAR), 0)
        );
        let volumes = Volumes::new();
        volumes.leave_pair();
        let store = volumes.store();
        let target = volumes.dir.path().join("link-target.key");
        fs::write(&target, b"unrelated").unwrap();
        fs::create_dir_all(key_path(&store).parent().unwrap()).unwrap();
        symlink(&target, key_path(&store)).unwrap();
        assert_eq!(
            volumes.carry_over(),
            CarryOver::NotDecided(STORE_NOT_REGULAR)
        );
        assert_eq!(fs::read_link(key_path(&store)).unwrap(), target);
        assert_eq!(fs::read(&target).unwrap(), b"unrelated");
        assert!(!volumes.paths().done.exists());
    }

    #[test]
    fn store_that_cannot_be_inspected_is_an_error() {
        let volumes = Volumes::new();
        volumes.leave_pair();
        // A file where the store's directory would be: the stat of the
        // paths in it fails with an error that does not say "missing".
        fs::create_dir_all(volumes.tls_state_volume()).unwrap();
        fs::write(volumes.store(), b"not a directory").unwrap();

        assert_eq!(volumes.ends_the_boot_with(), Some(DECODE));
        assert_eq!(fs::read(volumes.store()).unwrap(), b"not a directory");
    }

    #[test]
    fn retry_marker_is_carried_over_only_into_a_store_without_one() {
        // Adopted with the pair, with the marker's own mode.
        let volumes = Volumes::new();
        let leftover = volumes.leave_pair();
        fs::write(acme_retry_marker_path(&leftover), b"leftover marker").unwrap();
        assert_eq!(volumes.carry_over(), CarryOver::Adopted);
        let marker = acme_retry_marker_path(&volumes.store());
        assert_eq!(fs::read(&marker).unwrap(), b"leftover marker");
        assert_eq!(mode(&marker), 0o600);

        // A marker the store has stays, in an adoption and a replacement,
        // and the generation that is superseded has it as it was.
        for store_has_certificate in [false, true] {
            let volumes = Volumes::new();
            let store = if store_has_certificate {
                volumes.store_another_pair().0
            } else {
                volumes.store()
            };
            let stored_marker = acme_retry_marker_path(&store);
            writes::atomic_write(&stored_marker, b"stored marker", 0o600).unwrap();
            let leftover = volumes.leave_pair();
            fs::write(acme_retry_marker_path(&leftover), b"leftover marker").unwrap();
            use_later(&leftover, &store);
            let outcome = volumes.carry_over();
            assert_eq!(
                outcome,
                if store_has_certificate {
                    CarryOver::Replaced
                } else {
                    CarryOver::Adopted
                }
            );
            assert_eq!(fs::read(&stored_marker).unwrap(), b"stored marker");
            assert_eq!(
                fs::read(volumes.paths().superseded.join("acme-retry.json")).unwrap(),
                b"stored marker"
            );
        }

        // A marker that is not a plain file of at most its size limit is
        // left behind; the pair is carried over all the same.
        let limit = MAX_ACME_RETRY_MARKER_BYTES as usize;
        for (carried, plant) in [
            (
                false,
                (|marker, _| symlink("elsewhere.json", marker).unwrap()) as fn(&Path, usize),
            ),
            (false, |marker, limit| {
                fs::write(marker, vec![b' '; limit + 1]).unwrap()
            }),
            (true, |marker, limit| {
                fs::write(marker, vec![b' '; limit]).unwrap()
            }),
        ] {
            let volumes = Volumes::new();
            plant(&acme_retry_marker_path(&volumes.leave_pair()), limit);
            assert_eq!(volumes.carry_over(), CarryOver::Adopted);
            assert_eq!(acme_retry_marker_path(&volumes.store()).exists(), carried);
        }
    }

    #[test]
    fn leftover_is_read_through_the_directory_that_was_opened() {
        let volumes = Volumes::new();
        volumes.leave_pair();
        let leftover = volumes.open();
        // As the mount of the tls-state volume does, put another directory
        // with another store at the path.
        fs::rename(volumes.mount_point(), volumes.dir.path().join("covered")).unwrap();
        write_retained_state(&volumes.mount_point(), "another certificate", "another key");

        let Ok(read) = leftover.read() else {
            panic!("the leftover was not read");
        };
        assert_eq!(
            read.certificate.unwrap().bytes.as_slice(),
            volumes.chain_pem.as_bytes()
        );
        assert_eq!(
            read.key.unwrap().bytes.as_slice(),
            volumes.key_pem.as_bytes()
        );
    }

    #[test]
    fn leftover_is_read_from_the_mount_point_down_without_following_links() {
        // A complete pair elsewhere, which would be carried over if a link
        // to it were followed.
        let elsewhere_of = |volumes: &Volumes| {
            write_retained_state(
                &volumes.dir.path().join("elsewhere"),
                &volumes.chain_pem,
                &volumes.key_pem,
            )
        };

        // The store directory itself.
        let volumes = Volumes::new();
        fs::create_dir_all(volumes.mount_point()).unwrap();
        symlink(elsewhere_of(&volumes), volumes.leftover()).unwrap();
        assert_eq!(volumes.refusal(), Some(REFUSED_DIRECTORY));

        // The mount point, also when it is given with a trailing separator.
        let volumes = Volumes::new();
        let elsewhere = elsewhere_of(&volumes);
        fs::create_dir_all(volumes.mount_point().parent().unwrap()).unwrap();
        symlink(elsewhere.parent().unwrap(), volumes.mount_point()).unwrap();
        assert_eq!(volumes.refusal(), Some(REFUSED_DIRECTORY));
        let with_separator = PathBuf::from(format!("{}/", volumes.mount_point().display()));
        assert_eq!(
            refusal_of(LeftoverTlsStore::open(&with_separator, &volumes.leftover())),
            Some(REFUSED_DIRECTORY)
        );

        // A file where a directory would be; a directory where a file
        // would be; a store path that is not below the mount point.
        let volumes = Volumes::new();
        fs::create_dir_all(volumes.mount_point()).unwrap();
        fs::write(volumes.leftover(), b"not a directory").unwrap();
        assert_eq!(volumes.refusal(), Some(REFUSED_DIRECTORY));
        let volumes = Volumes::new();
        let leftover = volumes.leave_pair();
        fs::remove_file(key_path(&leftover)).unwrap();
        fs::create_dir(key_path(&leftover)).unwrap();
        assert_eq!(volumes.refusal(), Some(REFUSED_FILE));
        for store in [
            volumes.dir.path().join("elsewhere/persistent"),
            volumes.mount_point().join("../tls-state/persistent"),
        ] {
            assert_eq!(
                refusal_of(LeftoverTlsStore::open(&volumes.mount_point(), &store)),
                Some(REFUSED_PATH)
            );
        }

        // A file exactly at the size limit is read in full.
        let volumes = Volumes::new();
        let leftover = volumes.leave_pair();
        let mut key = fs::read(key_path(&leftover)).unwrap();
        key.resize(MAX_LEFTOVER_FILE_BYTES, b'\n');
        fs::write(key_path(&leftover), &key).unwrap();
        let Ok(read) = volumes.open().read() else {
            panic!("the leftover was not read");
        };
        assert_eq!(read.key.unwrap().bytes.len(), MAX_LEFTOVER_FILE_BYTES);
    }
}
