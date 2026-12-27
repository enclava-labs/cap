//! How much memory the ownership walk over a storage directory takes.
//!
//! enclava-init gives a storage path's directory, and everything in it, to
//! the app before the app first starts. The directory is the app's own and
//! can hold any number of entries, and the walk runs in a container with a
//! small memory limit: it must not take memory in proportion to what a
//! directory holds.
//!
//! This binary counts every allocation, so the walk's peak is a number and
//! not an impression. The walk reads a directory through `getdents64(2)`
//! into its own buffers, which are counted like everything else.
//!
//! `ENCLAVA_TEST_OWNERSHIP_WALK_ENTRIES` sets the size of the directory
//! (default 20000), to measure a larger one by hand.

use std::alloc::{GlobalAlloc, Layout, System};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};

use enclava_init::chown::{ExecIdentity, IdentityKind, chown_recursive_at};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every request goes to the system allocator unchanged; this only
// counts the bytes that are live.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(block, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most the walk may have allocated at any one time, whatever the size
/// of the tree: a few batches of 32 KiB (one per level of the tree below)
/// and its bookkeeping.
const PEAK_LIMIT_BYTES: usize = 192 * 1024;

#[test]
fn the_ownership_walk_takes_the_same_memory_whatever_a_directory_holds() {
    let entries: usize = std::env::var("ENCLAVA_TEST_OWNERSHIP_WALK_ENTRIES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20_000);
    // A flat directory of `entries` files, and below it two levels with a
    // tenth of that each. The names are 100 bytes long: at the default
    // size the top directory's names alone are 2 MB.
    let dir = tempfile::tempdir().unwrap();
    let below = dir.path().join("below");
    let lowest = below.join("lowest");
    std::fs::create_dir_all(&lowest).unwrap();
    for (at, files) in [
        (dir.path(), entries),
        (below.as_path(), entries / 10),
        (lowest.as_path(), entries / 10),
    ] {
        for n in 0..files {
            std::fs::File::create(at.join(format!("{n:0100}"))).unwrap();
        }
    }
    assert!(
        entries * 100 > PEAK_LIMIT_BYTES * 4,
        "the directory is too small to tell a batch from all of it"
    );

    let identity = ExecIdentity {
        uid: nix::unistd::Uid::current().as_raw(),
        gid: nix::unistd::Gid::current().as_raw(),
        kind: IdentityKind::Numeric,
    };
    let root = std::fs::File::open(dir.path()).unwrap();
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    chown_recursive_at(root.as_raw_fd(), identity).unwrap();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(before);

    eprintln!("ownership walk over {entries} entries in one directory: peak {peak} bytes");
    assert!(
        peak < PEAK_LIMIT_BYTES,
        "the walk over a directory of {entries} entries held {peak} bytes at its peak"
    );
}
