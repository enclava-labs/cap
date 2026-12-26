//! Replicates the `resolve_exec_identity` + chown logic from the legacy
//! `bootstrap_script.sh` (lines 567-606). The workload may pass either:
//!   - a numeric `<uid>` or `<uid>:<gid>` pair (parsed directly, no NSS
//!     lookup — matches runc semantics and keeps numeric identities
//!     working on minimal hosts without a configured NSS backend)
//!   - a named user existing in /etc/passwd (resolved via `getpwnam_r`)
//!
//! On resolution we recursively chown the seed file (and optionally the
//! decrypted mount root) to the target identity so the unprivileged app
//! container can read it.

use std::path::Path;

use crate::errors::{InitError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    Named,
    Numeric,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecIdentity {
    pub uid: u32,
    pub gid: u32,
    pub kind: IdentityKind,
}

pub fn resolve_exec_identity(target: &str) -> Result<ExecIdentity> {
    // Numeric identities (`<uid>` or `<uid>:<gid>`) are parsed directly and
    // must not depend on NSS availability: `getpwnam_r` can fail with
    // ENOENT on minimal hosts (distroless containers, missing passwd
    // databases), and the legacy `bootstrap_script.sh` resolve_exec_identity
    // also falls through to numeric parsing whenever `id` fails for any
    // reason. Match runc semantics: an all-numeric spec is a UID, not a
    // username lookup.
    let (uid_part, gid_part) = match target.split_once(':') {
        Some((u, g)) => (u, g),
        None => (target, target),
    };

    if let (Ok(uid), Ok(gid)) = (uid_part.parse::<u32>(), gid_part.parse::<u32>()) {
        return Ok(ExecIdentity {
            uid,
            gid,
            kind: IdentityKind::Numeric,
        });
    }

    if let Some((uid, gid)) = lookup_user(target)? {
        return Ok(ExecIdentity {
            uid,
            gid,
            kind: IdentityKind::Named,
        });
    }

    Err(InitError::Config(format!(
        "invalid exec identity: {target}"
    )))
}

fn lookup_user(name: &str) -> Result<Option<(u32, u32)>> {
    use nix::unistd::User;
    match User::from_name(name) {
        Ok(Some(u)) => Ok(Some((u.uid.as_raw(), u.gid.as_raw()))),
        Ok(None) => Ok(None),
        Err(e) => Err(InitError::Config(format!("getpwnam_r: {e}"))),
    }
}

/// Change ownership of `path` without following symlinks (lchown
/// semantics, #137). A symlink planted at a state path is owned as a
/// symlink instead of redirecting the chown at its target.
pub fn chown(path: &Path, ident: ExecIdentity) -> Result<()> {
    use nix::unistd::{Gid, Uid, fchownat};
    fchownat(
        None,
        path,
        Some(Uid::from_raw(ident.uid)),
        Some(Gid::from_raw(ident.gid)),
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    )
    .map_err(|e| InitError::Config(format!("chown: {e}")))?;
    Ok(())
}

pub fn chown_recursive(path: &Path, ident: ExecIdentity) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            chown_recursive(&entry.path(), ident)?;
        }
    }
    chown(path, ident)
}

/// [`chown_recursive`] relative to an open directory fd (cap#290 round-2
/// review): the tree below a host-influenced path can be raced with
/// symlinks between operations, so traversal stays fd-anchored — every
/// entry is re-owned with `AT_SYMLINK_NOFOLLOW` (symlink inodes are owned,
/// never followed) and only entries that open as real directories under
/// `O_NOFOLLOW` are recursed into. `dir_fd` itself is not re-owned; the
/// caller owns the mount contract for the directory it opened.
///
/// A directory is read in batches of [`DIRENT_BATCH_BYTES`] and each entry
/// is handled as it comes, so the walk holds no more of a directory than
/// one batch, however many entries it has. Below the directory being read,
/// every directory the walk has come down through stays open, with what
/// was left unhandled of its last batch: one descriptor per level and at
/// most one batch each. Memory follows the depth of the tree, not its size.
pub fn chown_recursive_at(dir_fd: std::os::fd::RawFd, ident: ExecIdentity) -> Result<()> {
    use nix::fcntl::AtFlags;
    use nix::unistd::{Gid, Uid, fchownat};
    use std::os::fd::AsRawFd;

    // The directories the walk is inside of, the one being read last.
    let mut open_dirs = vec![
        DirBatches::open(dir_fd, c".")
            .map_err(|e| InitError::Config(format!("opendir at fd {dir_fd}: {e}")))?,
    ];
    let mut name = Vec::new();
    while let Some(dir) = open_dirs.last_mut() {
        let file_type = match dir
            .next_entry(&mut name)
            .map_err(|e| InitError::Config(format!("readdir: {e}")))?
        {
            Some(file_type) => file_type,
            None => {
                open_dirs.pop();
                continue;
            }
        };
        let parent = dir.fd.as_raw_fd();
        let name = std::ffi::CStr::from_bytes_with_nul(&name)
            .map_err(|_| InitError::Config("directory entry contains NUL".to_string()))?;
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        fchownat(
            Some(parent),
            name,
            Some(Uid::from_raw(ident.uid)),
            Some(Gid::from_raw(ident.gid)),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|e| InitError::Config(format!("fchownat: {e}")))?;
        let is_dir = match file_type {
            nix::libc::DT_DIR => true,
            // Filesystem did not report the type; stat without following.
            nix::libc::DT_UNKNOWN => {
                nix::sys::stat::fstatat(Some(parent), name, AtFlags::AT_SYMLINK_NOFOLLOW)
                    .map(|stat| (stat.st_mode & nix::libc::S_IFMT) == nix::libc::S_IFDIR)
                    .unwrap_or(false)
            }
            _ => false,
        };
        if is_dir {
            // Re-open under O_NOFOLLOW: a directory raced to a symlink
            // between the type check and the open fails closed with ELOOP
            // instead of being followed.
            match DirBatches::open(parent, name) {
                Ok(child) => {
                    // What is left of this directory's batch waits here,
                    // and no more of the batch than that.
                    if let Some(dir) = open_dirs.last_mut() {
                        dir.keep_only_unread();
                    }
                    open_dirs.push(child);
                }
                Err(nix::errno::Errno::ELOOP) | Err(nix::errno::Errno::ENOENT) => {}
                Err(e) => return Err(InitError::Config(format!("openat: {e}"))),
            }
        }
    }
    Ok(())
}

/// How much of a directory is read from the kernel at a time.
const DIRENT_BATCH_BYTES: usize = 32 * 1024;
/// A `linux_dirent64` record up to its name: inode, offset, record length
/// and type.
const DIRENT_NAME_OFFSET: usize = 19;

/// An open directory read with `getdents64(2)`, one batch at a time.
///
/// The directory stream of the C library is not used here: it keeps a
/// buffer of its own for as long as the directory is open, on every level
/// of a walk.
struct DirBatches {
    fd: std::os::fd::OwnedFd,
    /// Records the kernel returned that have not been handed out yet,
    /// from `at` on.
    batch: Vec<u8>,
    at: usize,
}

impl DirBatches {
    /// Open the directory `name` below `parent`, itself and not a link to
    /// it.
    fn open(parent: std::os::fd::RawFd, name: &std::ffi::CStr) -> nix::Result<Self> {
        use nix::fcntl::{OFlag, openat};
        use std::os::fd::FromRawFd;
        const OPEN_DIR_FLAGS: OFlag = OFlag::from_bits_retain(
            OFlag::O_DIRECTORY.bits() | OFlag::O_NOFOLLOW.bits() | OFlag::O_CLOEXEC.bits(),
        );
        let fd = openat(
            Some(parent),
            name,
            OPEN_DIR_FLAGS,
            nix::sys::stat::Mode::empty(),
        )?;
        Ok(Self {
            // SAFETY: openat returned a fresh owned descriptor.
            fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            batch: Vec::new(),
            at: 0,
        })
    }

    /// The next entry: its name, with the terminating NUL, into `name`, and
    /// its type as the kernel reports it (`DT_*`). `None` at the end.
    fn next_entry(&mut self, name: &mut Vec<u8>) -> std::io::Result<Option<u8>> {
        use std::os::fd::AsRawFd;
        if self.at >= self.batch.len() {
            self.batch.clear();
            self.batch.resize(DIRENT_BATCH_BYTES, 0);
            self.at = 0;
            let read = loop {
                // SAFETY: getdents64(2) on an open directory, into a buffer
                // of the length passed.
                let read = unsafe {
                    nix::libc::syscall(
                        nix::libc::SYS_getdents64,
                        self.fd.as_raw_fd(),
                        self.batch.as_mut_ptr(),
                        self.batch.len(),
                    )
                };
                if read >= 0 {
                    break read as usize;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    self.batch.clear();
                    return Err(err);
                }
            };
            self.batch.truncate(read);
            if read == 0 {
                // The end of the directory: nothing is kept for it.
                self.batch = Vec::new();
                return Ok(None);
            }
        }
        let malformed = || std::io::Error::other("malformed directory entry");
        let record = &self.batch[self.at..];
        if record.len() <= DIRENT_NAME_OFFSET {
            return Err(malformed());
        }
        let len = usize::from(u16::from_ne_bytes([record[16], record[17]]));
        if len <= DIRENT_NAME_OFFSET || len > record.len() {
            return Err(malformed());
        }
        let file_type = record[18];
        let entry_name = &record[DIRENT_NAME_OFFSET..len];
        let end = entry_name
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(malformed)?;
        name.clear();
        name.extend_from_slice(&entry_name[..=end]);
        self.at += len;
        Ok(Some(file_type))
    }

    /// Give back the part of the batch that has been handed out. Called
    /// when the walk goes down into a subdirectory, which then reads a
    /// batch of its own.
    fn keep_only_unread(&mut self) {
        self.batch.drain(..self.at);
        self.batch.shrink_to_fit();
        self.at = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolve_numeric_uid_only() {
        let id = resolve_exec_identity("10001").unwrap();
        assert_eq!(id.uid, 10001);
        assert_eq!(id.gid, 10001);
        assert_eq!(id.kind, IdentityKind::Numeric);
    }

    #[test]
    fn resolve_numeric_uid_gid() {
        let id = resolve_exec_identity("10001:20002").unwrap();
        assert_eq!(id.uid, 10001);
        assert_eq!(id.gid, 20002);
        assert_eq!(id.kind, IdentityKind::Numeric);
    }

    #[test]
    fn resolve_invalid() {
        assert!(resolve_exec_identity("not-a-real-user-xyzzy:abc").is_err());
    }

    #[test]
    fn resolve_numeric_takes_precedence_over_lookup() {
        // All-numeric specs are UIDs (runc semantics), never passed through
        // NSS — this holds even if a user literally named "0" existed.
        let id = resolve_exec_identity("0").unwrap();
        assert_eq!(id.kind, IdentityKind::Numeric);
        assert_eq!((id.uid, id.gid), (0, 0));
    }

    #[test]
    fn resolve_named_user_when_lookup_succeeds() {
        // Root exists on any POSIX test host with a passwd database.
        let id = resolve_exec_identity("root").unwrap();
        assert_eq!(id.uid, 0);
        assert_eq!(id.kind, IdentityKind::Named);
    }

    #[test]
    fn chown_recursive_skips_symlinks() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::write(&target, b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let id = ExecIdentity {
            uid: nix::unistd::Uid::current().as_raw(),
            gid: nix::unistd::Gid::current().as_raw(),
            kind: IdentityKind::Numeric,
        };
        chown_recursive(dir.path(), id).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn chown_on_symlink_does_not_follow_the_link() {
        use std::os::unix::fs::MetadataExt;

        let current = ExecIdentity {
            uid: nix::unistd::Uid::current().as_raw(),
            gid: nix::unistd::Gid::current().as_raw(),
            kind: IdentityKind::Numeric,
        };

        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::write(&target, b"secret").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // ctime granularity: give the filesystem a moment so a chown of the
        // wrong inode is always observable as a changed ctime.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let target_ctime_before = std::fs::metadata(&target).unwrap().ctime();
        let link_ctime_before = std::fs::symlink_metadata(&link).unwrap().ctime();

        chown(&link, current).unwrap();

        // The referent must be untouched: a following chown would have
        // updated its ctime (chown to the current ids still bumps ctime).
        assert_eq!(
            std::fs::metadata(&target).unwrap().ctime(),
            target_ctime_before,
            "chown followed the symlink: target inode was modified"
        );
        // The link inode itself must have been re-owned.
        assert_ne!(
            std::fs::symlink_metadata(&link).unwrap().ctime(),
            link_ctime_before,
            "symlink inode was not re-owned (lchown did not take effect)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn chown_recursive_at_owns_entries_without_following_symlinks() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        let dir = tempdir().unwrap();
        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        let inner = nested.join("inner");
        std::fs::write(&inner, b"x").unwrap();
        // Referent lives OUTSIDE the scanned tree: only the symlink inside
        // the tree points at it, so any ctime change proves following.
        let outside_dir = tempdir().unwrap();
        let outside = outside_dir.path().join("outside");
        std::fs::write(&outside, b"secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        // Same ctime trick as the lchown regression test: a following
        // chown would bump the referent's ctime.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let outside_ctime = std::fs::metadata(&outside).unwrap().ctime();

        let id = ExecIdentity {
            uid: nix::unistd::Uid::current().as_raw(),
            gid: nix::unistd::Gid::current().as_raw(),
            kind: IdentityKind::Numeric,
        };
        let fd = std::fs::File::open(dir.path()).unwrap();
        chown_recursive_at(fd.as_raw_fd(), id).unwrap();

        assert_eq!(
            std::fs::metadata(&outside).unwrap().ctime(),
            outside_ctime,
            "chown_recursive_at followed a symlink to its referent"
        );
        assert_eq!(std::fs::metadata(&inner).unwrap().uid(), id.uid);
        assert_eq!(std::fs::metadata(&nested).unwrap().uid(), id.uid);
        // The symlink inode itself was re-owned (lchown semantics).
        assert_eq!(std::fs::symlink_metadata(&link).unwrap().uid(), id.uid);
    }

    /// Every entry below `dir`, with its change time, links not followed.
    #[cfg(unix)]
    fn change_times(dir: &Path, into: &mut Vec<(std::path::PathBuf, (i64, i64))>) {
        use std::os::unix::fs::MetadataExt;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            into.push((path.clone(), (meta.ctime(), meta.ctime_nsec())));
            if meta.is_dir() {
                change_times(&path, into);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn chown_recursive_at_reaches_every_entry_of_wide_and_nested_directories() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        // Three levels, each with more entries than one read of a directory
        // returns, and the directories to go down into somewhere among them.
        let dir = tempdir().unwrap();
        let outside_dir = tempdir().unwrap();
        let outside = outside_dir.path().join("outside");
        std::fs::write(&outside, b"secret").unwrap();
        let fill = |at: &Path, files: usize| {
            for n in 0..files {
                std::fs::write(at.join(format!("an-entry-with-a-longer-name-{n:05}")), b"")
                    .unwrap();
            }
        };
        fill(dir.path(), 2500);
        let mut created = 2500;
        for branch in ["branch-a", "branch-b", "branch-c"] {
            let branch = dir.path().join(branch);
            let deep = branch.join("deep");
            std::fs::create_dir_all(&deep).unwrap();
            fill(&branch, 1200);
            fill(&deep, 300);
            std::os::unix::fs::symlink(&outside, deep.join("link")).unwrap();
            // The branch, `deep`, their files and the link.
            created += 2 + 1200 + 300 + 1;
        }
        let mut before = Vec::new();
        change_times(dir.path(), &mut before);
        assert_eq!(before.len(), created);
        let top = std::fs::metadata(dir.path()).unwrap();
        let outside_before = std::fs::metadata(&outside).unwrap().ctime();
        // Same ctime trick as the lchown regression test.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let id = ExecIdentity {
            uid: nix::unistd::Uid::current().as_raw(),
            gid: nix::unistd::Gid::current().as_raw(),
            kind: IdentityKind::Numeric,
        };
        let fd = std::fs::File::open(dir.path()).unwrap();
        chown_recursive_at(fd.as_raw_fd(), id).unwrap();

        let mut after = Vec::new();
        change_times(dir.path(), &mut after);
        before.sort();
        after.sort();
        assert_eq!(after.len(), before.len());
        let untouched: Vec<_> = before
            .iter()
            .zip(&after)
            .filter(|(was, is)| was.0 != is.0 || was.1 == is.1)
            .map(|(was, _)| was.0.clone())
            .collect();
        assert!(
            untouched.is_empty(),
            "{} of {created} entries were not re-owned, among them {:?}",
            untouched.len(),
            untouched.first()
        );
        // The directory the walk was given is its caller's to own, and a
        // link is owned, never followed.
        let top_after = std::fs::metadata(dir.path()).unwrap();
        assert_eq!(
            (top_after.ctime(), top_after.ctime_nsec()),
            (top.ctime(), top.ctime_nsec())
        );
        assert_eq!(std::fs::metadata(&outside).unwrap().ctime(), outside_before);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_is_read_in_batches_and_a_suspended_one_keeps_only_what_is_unread() {
        use std::os::unix::io::AsRawFd;

        let dir = tempdir().unwrap();
        for n in 0..3000 {
            std::fs::write(
                dir.path()
                    .join(format!("an-entry-with-a-longer-name-{n:05}")),
                b"",
            )
            .unwrap();
        }
        let fd = std::fs::File::open(dir.path()).unwrap();
        let mut batches = DirBatches::open(fd.as_raw_fd(), c".").unwrap();
        let mut name = Vec::new();
        let mut names = std::collections::BTreeSet::new();
        let mut largest_batch = 0;
        let mut batches_read = 0;
        let mut suspended = false;
        loop {
            let at = batches.at;
            if batches.next_entry(&mut name).unwrap().is_none() {
                break;
            }
            // A new batch starts over at its first record.
            if batches.at <= at {
                batches_read += 1;
            }
            largest_batch = largest_batch.max(batches.batch.len());
            assert_eq!(name.last(), Some(&0), "the name comes with its NUL");
            names.insert(name[..name.len() - 1].to_vec());
            if names.len() == 10 {
                // As when the walk goes down into a subdirectory here.
                let unread = batches.batch.len() - batches.at;
                batches.keep_only_unread();
                assert_eq!((batches.batch.len(), batches.at), (unread, 0));
                assert!(batches.batch.capacity() < DIRENT_BATCH_BYTES);
                suspended = true;
            }
        }
        assert!(suspended);
        // Every entry once, `.` and `..` included, in batches of the fixed
        // size at most.
        assert_eq!(names.len(), 3002);
        assert!(largest_batch <= DIRENT_BATCH_BYTES);
        assert!(
            batches_read > 2,
            "the directory was read in {batches_read} batches; this shows nothing about batching"
        );
        assert_eq!(batches.batch.capacity(), 0, "nothing is kept at the end");
    }
}
