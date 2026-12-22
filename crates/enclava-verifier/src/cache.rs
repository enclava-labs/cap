//! Outcomes of the checks whose every input is content-addressed, kept
//! between verifications by a caller that verifies repeatedly
//! (contracts-v2.md, "Verification").
//!
//! Nothing stored here depends on the challenge nonce, the target origin,
//! the observed TLS channel or the clock: those checks run on every call.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::CheckResult;
use crate::amd::{AmdVerificationError, RevocationFacts};

/// Entries kept per kind. Beyond it the oldest by insertion is dropped; a
/// hit does not refresh an entry. A deployment has one static blob and at
/// most two endorsement blobs live at a time, and a quote stops arriving
/// once its batch is answered, so this covers a client that verifies dozens
/// of deployments.
const MAX_ENTRIES_PER_KIND: usize = 64;

/// `(amd_endorsements_sha256, policy_sha256)`.
pub(crate) type ChainKey = ([u8; 32], [u8; 32]);
/// `(SHA-256 of the SNP report, amd_endorsements_sha256)`.
pub(crate) type ReportKey = ([u8; 32], [u8; 32]);
/// `(static_material_sha256, policy_sha256, report host_data and
/// measurement)`; the last is `None` when the report did not parse.
pub(crate) type StaticKey = ([u8; 32], [u8; 32], Option<([u8; 32], [u8; 48])>);

#[derive(Clone, Copy)]
pub(crate) struct ChainOutcome {
    pub(crate) chain_valid: bool,
    /// The clock-independent half of revocation; the validity and freshness
    /// gates are applied to it on every call.
    pub(crate) revocation: Result<RevocationFacts, AmdVerificationError>,
}

#[derive(Clone, Copy)]
pub(crate) struct ReportOutcome {
    pub(crate) signature_valid: bool,
    pub(crate) vcek_binding_valid: bool,
}

#[derive(Clone)]
pub(crate) struct StaticOutcome {
    pub(crate) checks: Vec<CheckResult>,
    pub(crate) warning: Option<String>,
}

pub(crate) type Entries<K, V> = Mutex<VecDeque<(K, V)>>;

/// Outcomes a caller that verifies the same deployments repeatedly keeps
/// between [`crate::verify_v2_cached`] calls. Each outcome is stored under
/// the SHA-256 digests of every input it was computed from, so a hit is the
/// outcome a fresh computation would produce:
///
/// - the AMD certificate chain and the clock-independent revocation facts,
///   by endorsements blob and policy;
/// - the SNP report signature and VCEK binding, by report and endorsements
///   blob;
/// - the artifact, platform and supply-chain checks, by static-material
///   blob, policy, and the report's `host_data` and `measurement`.
///
/// Bounded: each kind keeps its 64 most recent entries. Share one across
/// threads by reference.
#[derive(Default)]
pub struct VerificationCache {
    pub(crate) chains: Entries<ChainKey, ChainOutcome>,
    pub(crate) reports: Entries<ReportKey, ReportOutcome>,
    pub(crate) statics: Entries<StaticKey, StaticOutcome>,
}

/// The outcome stored under `key`, or `compute()` stored under it. Without
/// a cache (`None`) this is exactly `compute()`.
pub(crate) fn memo<K: PartialEq, V: Clone>(
    slot: Option<(&Entries<K, V>, K)>,
    compute: impl FnOnce() -> V,
) -> V {
    let Some((entries, key)) = slot else {
        return compute();
    };
    let hit = lock(entries)
        .iter()
        .find(|(stored, _)| *stored == key)
        .map(|(_, value)| value.clone());
    if let Some(hit) = hit {
        return hit;
    }
    // Computed outside the lock: concurrent misses for one key each do the
    // work, and the first to finish is the entry that stays.
    let value = compute();
    let mut entries = lock(entries);
    if !entries.iter().any(|(stored, _)| *stored == key) {
        if entries.len() == MAX_ENTRIES_PER_KIND {
            entries.pop_front();
        }
        entries.push_back((key, value.clone()));
    }
    value
}

/// A poisoned lock only means another verification panicked; entries are
/// complete values, never partial state.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memo_computes_once_per_key_and_drops_the_oldest_entry() {
        let entries = Entries::default();
        let mut computed = 0;
        for key in 0..=MAX_ENTRIES_PER_KIND {
            for _ in 0..2 {
                let value = memo(Some((&entries, key)), || {
                    computed += 1;
                    key * 2
                });
                assert_eq!(value, key * 2);
            }
        }
        assert_eq!(computed, MAX_ENTRIES_PER_KIND + 1);
        assert_eq!(lock(&entries).len(), MAX_ENTRIES_PER_KIND);

        // Key 0 was the oldest and is computed again; the newest is still held.
        for key in [0, MAX_ENTRIES_PER_KIND] {
            memo(Some((&entries, key)), || {
                computed += 1;
                key * 2
            });
            assert_eq!(computed, MAX_ENTRIES_PER_KIND + 2);
        }
    }

    #[test]
    fn memo_without_a_cache_always_computes() {
        let mut computed = 0;
        for _ in 0..2 {
            memo::<u8, _>(None, || computed += 1);
        }
        assert_eq!(computed, 2);
    }
}
