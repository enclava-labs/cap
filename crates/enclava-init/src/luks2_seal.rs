//! HMAC sealing and strict validation of LUKS2 headers (cap#242).
//!
//! Threat model: the host controls the persistent disk. A raw LUKS2 header is
//! unauthenticated, so a hostile host can swap it for one whose segment (or
//! keyslot area) cipher is `cipher_null` and recompute the unkeyed header
//! checksums — the guest then unlocks with the real passphrase and mounts a
//! plaintext volume while believing it is encrypted (Trail of Bits
//! CVE-2025-59054 / CVE-2025-58356 class).
//!
//! Defense, in layers:
//!
//! 1. **HMAC-SHA256 over the whole header region** (`[0, data_offset)`:
//!    both binary+JSON metadata copies and the keyslots area), keyed by a
//!    dedicated HKDF branch of the owner seed (distinct from every volume
//!    passphrase). The 64-byte MAC is stored in a reserved slot of the
//!    binary-header padding of *both* metadata copies at format time and
//!    verified at every open; any mismatch fails closed. Storing a nonzero
//!    slot also makes the on-disk header checksum-invalid for stock
//!    cryptsetup, so nothing but this code can parse the sealed header.
//! 2. **Open through a detached header copy on tmpfs**: the on-disk header is
//!    never handed to cryptsetup. After MAC verification the region is copied
//!    to `/run/enclava/...` with the MAC slots zeroed and every cryptsetup
//!    operation (test-passphrase, activate) uses `--header <copy>`, so there
//!    is no verify-then-use window on host-controlled bytes.
//! 3. **Strict metadata validation** at format, open, and adoption: exactly
//!    one keyslot (0, luks2, pbkdf2 or the older argon2id profile, raw area
//!    `aes-xts-plain64`), no
//!    tokens, exactly one crypt segment (`aes-xts-plain64`, sector 4096),
//!    one digest bound to keyslot 0 and segment 0, and a layout where
//!    `data_offset == 2*hdr_size + keyslots_size`. A `cipher_null`-swapped
//!    header fails these checks before cryptsetup is ever invoked.
//! 4. **cryptsetup version floor** (>= 2.8.1, where null keyslot ciphers are
//!    rejected for nonempty passwords), enforced at boot and baked into the
//!    guest image from a sha256-pinned source build.
//!
//! Pre-existing volumes formatted before this change carry no MAC. They are
//! *adopted* on first open: the (strictly validated) header must pass a
//! passphrase test through the detached copy, after which the MAC is written
//! and the volume is sealed. Adoption never falls back to an in-place open.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::errors::{InitError, Result};
use crate::secrets::DerivedSeed;

/// Private LUKS material (detached header copies, transient passphrase
/// files) lives under this directory.
///
/// The shared `/run/enclava` unlock-socket emptyDir is mounted writable
/// into the workload container, and rootful workload profiles
/// (`RootfulSudo`, `PlatformManagedSshRelay`) additionally share UID 0
/// with enclava-init, so uid/mode checks there provide no isolation
/// (cap#244 review): a predictable file name directly in it can be read,
/// unlinked and replaced between our write and cryptsetup's pathname
/// re-resolution — substituting unauthenticated header metadata, or (via
/// a symlink) turning a cleanup wipe into a root-owned zero-write to an
/// arbitrary target. Material therefore lives in a dedicated RAM-backed
/// volume (`/run/enclava-luks`) that the deployment manifest mounts into
/// enclava-init ONLY — mount-level isolation from the primary container —
/// kept as a 0700 root-owned directory with a permanent `.keep` entry
/// (non-empty directories cannot be `rmdir`-ed and swapped), and every
/// open of a material path refuses to follow symlinks.
/// Material lives in a SUBDIRECTORY enclava-init creates itself: the
/// `/run/enclava-luks` mount root is chgrp-ed group-accessible by
/// Kubernetes `fsGroup` (pod security context), which the 0700 validation
/// below must reject — so the root is only a mount point; the runtime
/// owns `luks-private/` inside it (cap#244 review).
pub const PRIVATE_MATERIAL_DIR: &str = "/run/enclava-luks/luks-private";

/// Name of the permanent entry that keeps [`PRIVATE_MATERIAL_DIR`]
/// non-empty forever, so a workload with write access to the parent
/// directory can never `rmdir` the empty directory and replace the entry.
const PRIVATE_MATERIAL_KEEP_FILE: &str = ".keep";

/// Absolute paths of the privileged helper binaries. `PATH` is
/// host-controlled (lib.rs threat model): a substituted `cryptsetup` that
/// exits 0 would skip the detached-header plumbing entirely (it can ignore
/// `--header` and open the on-disk header), silently undoing the seal
/// design — and `/run/enclava` surviving a container restart lets a planted
/// binary in a PATH-listed directory be the one that runs. The image
/// installs the vetted cryptsetup build at `/usr/local/sbin` (Dockerfile)
/// and e2fsprogs ships mkfs.ext4 in `/usr/sbin`; privileged helpers are
/// never resolved through PATH (cap#244 self-review).
pub const CRYPTSETUP_BIN: &str = "/usr/local/sbin/cryptsetup";
pub const MKFS_EXT4_BIN: &str = "/usr/sbin/mkfs.ext4";

/// Private-material files (detached-header copies and passphrase key files)
/// this process has written and not yet wiped.
///
/// Names embed the PID plus a counter, so concurrent operations in one
/// process share the naming scheme and the orphan sweep would otherwise
/// mistake an in-flight file of ours for a crashed leftover and wipe it
/// while another call is still using it (cap#244 review). The sweep skips
/// registered paths; registration covers the whole write-to-wipe lifetime.
static ACTIVE_MATERIAL_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub(crate) fn register_active_material_path(path: &Path) {
    let mut active = ACTIVE_MATERIAL_PATHS
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if !active.iter().any(|p| p == path) {
        active.push(path.to_path_buf());
    }
}

pub(crate) fn unregister_active_material_path(path: &Path) {
    let mut active = ACTIVE_MATERIAL_PATHS
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    active.retain(|p| p != path);
}

/// Test hook for the sweep's registry behavior (see the unit tests in
/// `luks.rs`): marks a path as an in-flight detached copy.
#[cfg(test)]
pub(crate) fn register_active_material_path_for_test(path: &Path) {
    register_active_material_path(path);
}

/// Test hook: clears an in-flight registration again.
#[cfg(test)]
pub(crate) fn unregister_active_material_path_for_test(path: &Path) {
    unregister_active_material_path(path);
}

/// True while a private-material file at `path` is written but not yet
/// wiped by this process. The orphan sweep must leave such a file alone
/// even though its PID component is our own (a concurrent operation in
/// this process).
pub fn is_active_material_path(path: &Path) -> bool {
    let active = ACTIVE_MATERIAL_PATHS
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    active.iter().any(|p| p == path)
}

/// Size of one LUKS2 metadata copy (binary header + JSON area). `hdr_size` in
/// the on-disk binary header; cryptsetup has always used 16 KiB and our
/// formatter pins it. A device with any other value is not one of ours.
pub const LUKS2_METADATA_COPY_SIZE: usize = 0x4000;

/// Offset of the JSON area inside each metadata copy.
pub const LUKS2_JSON_SUB_OFFSET: usize = 0x1000;

/// Offset of the 64-byte HMAC slot inside each binary-header copy. Chosen in
/// the zero padding after the header checksum field (csum occupies
/// `[0x1c0,0x200)`, LUKS2_CHECKSUM_L=64 in cryptsetup 2.8.8): verified
/// empirically that nonzero bytes here invalidate
/// the header for stock cryptsetup while a copy with the slot re-zeroed
/// remains valid.
pub const HEADER_MAC_SLOT_OFFSET: usize = 0x240;
pub const HEADER_MAC_LEN: usize = 64;

/// Upper bound on the keyslots area we are willing to read and MAC. Stock
/// default is 16 MiB; anything beyond this is not a volume we formatted.
pub const MAX_KEYSLOTS_AREA: u64 = 128 * 1024 * 1024;

/// Minimum cryptsetup version (null keyslot ciphers rejected for nonempty
/// passwords). Enforced at boot; the guest image ships 2.8.8 from a
/// sha256-pinned source build.
pub const MIN_CRYPTSETUP_VERSION: (u64, u64, u64) = (2, 8, 1);

type HmacSha256 = Hmac<Sha256>;

/// Parsed, cross-checked LUKS2 on-disk layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Layout {
    pub hdr_size: u64,
    pub keyslots_size: u64,
    pub data_offset: u64,
}

/// Result of checking the on-disk MAC slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSeal {
    /// MAC present and valid (or freshly written).
    Sealed,
    /// Both slots zero: a legacy pre-seal volume, eligible for adoption.
    Unsealed,
    /// Exactly one slot zero and the other matching the MAC computed over
    /// the payload: an interrupted `seal_on_disk` from a previous boot of
    /// this code, eligible for self-healing (the seal is rewritten) but not
    /// for legacy adoption. Any other single-slot-zero layout is an error
    /// (see [`verify_header_seal`]).
    InterruptedSeal,
}

/// The full authenticated header region `[0, data_offset)` read from disk.
pub struct Luks2Region {
    pub bytes: Vec<u8>,
    pub layout: Luks2Layout,
}

impl Luks2Region {
    fn slot(&self, copy: usize) -> &[u8] {
        let start = copy + HEADER_MAC_SLOT_OFFSET;
        &self.bytes[start..start + HEADER_MAC_LEN]
    }

    /// Copy of the region with both MAC slots zeroed — the form handed to
    /// cryptsetup as a detached header and the form the MAC is computed over.
    pub fn detached_bytes(&self) -> Vec<u8> {
        let mut out = self.bytes.clone();
        zero_mac_slots(&mut out);
        out
    }
}

fn zero_mac_slots(bytes: &mut [u8]) {
    for copy in [0, LUKS2_METADATA_COPY_SIZE] {
        let start = copy + HEADER_MAC_SLOT_OFFSET;
        bytes[start..start + HEADER_MAC_LEN].fill(0);
    }
}

fn luks_error(message: String) -> InitError {
    InitError::Luks(message)
}

/// LUKS2 magic check for a metadata copy. The secondary copy is written by
/// cryptsetup with the brand bytes reversed (`SKUL\xba\xbe`), so `mirrored`
/// accepts either form there.
fn has_luks2_magic(copy: &[u8], mirrored: bool) -> bool {
    if copy.len() < 8 {
        return false;
    }
    let primary = &copy[..6] == b"LUKS\xba\xbe" || (mirrored && &copy[..6] == b"SKUL\xba\xbe");
    primary && u16::from_be_bytes([copy[6], copy[7]]) == 2
}

/// Read the header region of a LUKS2 device and parse its layout.
///
/// Only structural facts are extracted here; cryptographic validation lives
/// in [`validate_metadata_strict`] and [`verify_header_seal`].
pub fn read_header_region(device: &Path) -> Result<Luks2Region> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(device)
        .map_err(|e| luks_error(format!("open {} for header read: {e}", device.display())))?;

    let mut first = vec![0u8; 2 * LUKS2_METADATA_COPY_SIZE];
    file.read_exact(&mut first)
        .map_err(|e| luks_error(format!("read header head {}: {e}", device.display())))?;

    if !has_luks2_magic(&first, false) {
        return Err(luks_error(format!(
            "{} does not carry a LUKS2 header magic",
            device.display()
        )));
    }
    let hdr_size = u64::from_be_bytes(first[8..16].try_into().expect("8 byte slice"));
    if hdr_size != LUKS2_METADATA_COPY_SIZE as u64 {
        return Err(luks_error(format!(
            "unexpected LUKS2 hdr_size {hdr_size} (expected {LUKS2_METADATA_COPY_SIZE}); \
             refusing header not produced by enclava-init"
        )));
    }

    let json = parse_json_copy(&first[..LUKS2_METADATA_COPY_SIZE])?;
    let layout = parse_layout(&json)?;
    if layout.data_offset > 2 * LUKS2_METADATA_COPY_SIZE as u64 + MAX_KEYSLOTS_AREA {
        return Err(luks_error(format!(
            "LUKS2 data_offset {} exceeds the {} byte ceiling; refusing",
            layout.data_offset,
            2 * LUKS2_METADATA_COPY_SIZE as u64 + MAX_KEYSLOTS_AREA
        )));
    }

    let mut bytes = vec![0u8; layout.data_offset as usize];
    file.seek(SeekFrom::Start(0))
        .map_err(|e| luks_error(format!("seek {}: {e}", device.display())))?;
    file.read_exact(&mut bytes)
        .map_err(|e| luks_error(format!("read header region {}: {e}", device.display())))?;

    Ok(Luks2Region { bytes, layout })
}

/// Parse the JSON metadata of the first metadata copy, trimming NUL padding.
pub fn parse_json_copy(copy: &[u8]) -> Result<Value> {
    let json_area = &copy[LUKS2_JSON_SUB_OFFSET..];
    let end = json_area
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_area.len());
    serde_json::from_slice(&json_area[..end])
        .map_err(|e| luks_error(format!("parse LUKS2 JSON metadata: {e}")))
}

/// Extract and cross-check the on-disk layout from parsed JSON metadata.
pub fn parse_layout(json: &Value) -> Result<Luks2Layout> {
    let config = json
        .get("config")
        .ok_or_else(|| luks_error("LUKS2 metadata missing config".into()))?;
    let keyslots_size = parse_json_u64_field(config, "keyslots_size")?;
    let hdr_size = LUKS2_METADATA_COPY_SIZE as u64;

    let segments = json
        .get("segments")
        .and_then(|v| v.as_object())
        .ok_or_else(|| luks_error("LUKS2 metadata missing segments".into()))?;
    if segments.len() != 1 || !segments.contains_key("0") {
        return Err(luks_error(
            "LUKS2 metadata must contain exactly segment 0".into(),
        ));
    }
    let data_offset = parse_json_u64_field(&segments["0"], "offset")?;

    if keyslots_size == 0 || keyslots_size > MAX_KEYSLOTS_AREA {
        return Err(luks_error(format!(
            "LUKS2 keyslots_size {keyslots_size} outside (0, {MAX_KEYSLOTS_AREA}]"
        )));
    }
    if data_offset != 2 * hdr_size + keyslots_size {
        return Err(luks_error(format!(
            "LUKS2 data_offset {data_offset} != 2*hdr_size + keyslots_size ({})",
            2 * hdr_size + keyslots_size
        )));
    }

    Ok(Luks2Layout {
        hdr_size,
        keyslots_size,
        data_offset,
    })
}

/// Strict validation of LUKS2 metadata against the exact shape enclava-init
/// formats: single keyslot 0 (pbkdf2, or the older argon2id profile; raw
/// `aes-xts-plain64` area), no
/// tokens, single `aes-xts-plain64` crypt segment at 4096-byte sectors, one
/// sha256 digest binding keyslot 0 to segment 0.
///
/// Sector size is exactly 4096: headers at the old 512-byte sector layout
/// (or any other value) fail closed — greenfield format, no read
/// compatibility or migration path. The sector size lives inside the
/// MAC-authenticated header region, so a host cannot flip it without
/// failing the seal.
///
/// A 96-byte volume key includes the 64-byte AES-XTS key and the 32-byte
/// HMAC key. Missing or weakened integrity is refused before activation.
pub fn validate_metadata_strict(json: &Value, layout: &Luks2Layout) -> Result<()> {
    let keyslots = json
        .get("keyslots")
        .and_then(|v| v.as_object())
        .ok_or_else(|| luks_error("LUKS2 metadata missing keyslots".into()))?;
    if keyslots.len() != 1 || !keyslots.contains_key("0") {
        return Err(luks_error(
            "strict header validation: exactly keyslot 0 is allowed".into(),
        ));
    }
    let ks = &keyslots["0"];
    expect_str(ks, "type", "luks2", "keyslot 0 type")?;
    let seg = &json
        .get("segments")
        .and_then(|v| v.as_object())
        .ok_or_else(|| luks_error("LUKS2 metadata missing segments".into()))?["0"];
    let integrity = object_field(seg, "integrity", "segment 0 integrity")?;
    expect_str(
        integrity,
        "type",
        "hmac(sha256)",
        "segment 0 integrity type",
    )
    .map_err(|_| {
        luks_error(
            "strict header validation: segment 0 integrity must be hmac(sha256) \
                 (unknown or weakened integrity algorithm refused)"
                .into(),
        )
    })?;
    expect_u64(ks, "key_size", 96, "keyslot 0 key_size")?;

    let af = object_field(ks, "af", "keyslot 0 af")?;
    expect_str(af, "type", "luks1", "keyslot 0 af type")?;
    expect_str(af, "hash", "sha256", "keyslot 0 af hash")?;
    expect_u64(af, "stripes", 4000, "keyslot 0 af stripes")?;

    let area = object_field(ks, "area", "keyslot 0 area")?;
    expect_str(area, "type", "raw", "keyslot 0 area type")?;
    expect_str(
        area,
        "encryption",
        "aes-xts-plain64",
        "keyslot 0 area encryption",
    )
    .map_err(|_| {
        luks_error(
            "strict header validation: keyslot area cipher must be aes-xts-plain64 \
             (cipher_null header swap refused)"
                .into(),
        )
    })?;
    // The keyslot AREA always holds the 64-byte cipher key (AF-stretched);
    // the extra 32 HMAC bytes live only in the full volume key. cryptsetup
    // writes key_size 64 here for both layouts (verified against headers
    // produced by cap#248's formatter).
    expect_u64(area, "key_size", 64, "keyslot 0 area key_size")?;
    let area_offset = parse_json_u64_field(area, "offset")?;
    if area_offset != 2 * layout.hdr_size {
        return Err(luks_error(format!(
            "strict header validation: keyslot 0 area offset {area_offset} != keyslots area start {}",
            2 * layout.hdr_size
        )));
    }
    let area_size = parse_json_u64_field(area, "size")?;
    if area_size == 0 || area_size > layout.keyslots_size {
        return Err(luks_error(
            "strict header validation: keyslot 0 area size outside keyslots area".into(),
        ));
    }

    let kdf = object_field(ks, "kdf", "keyslot 0 kdf")?;
    keyslot_kdf(kdf)?;

    let tokens = json
        .get("tokens")
        .and_then(|v| v.as_object())
        .ok_or_else(|| luks_error("LUKS2 metadata missing tokens".into()))?;
    if !tokens.is_empty() {
        return Err(luks_error(
            "strict header validation: tokens must be absent".into(),
        ));
    }

    let segments = json
        .get("segments")
        .and_then(|v| v.as_object())
        .ok_or_else(|| luks_error("LUKS2 metadata missing segments".into()))?;
    if segments.len() != 1 || !segments.contains_key("0") {
        return Err(luks_error(
            "strict header validation: exactly segment 0 is allowed".into(),
        ));
    }
    let seg = &segments["0"];
    expect_str(seg, "type", "crypt", "segment 0 type")?;
    expect_str(seg, "encryption", "aes-xts-plain64", "segment 0 encryption").map_err(|_| {
        luks_error(
            "strict header validation: segment cipher must be aes-xts-plain64 \
             (cipher_null header swap refused)"
                .into(),
        )
    })?;
    expect_u64(seg, "sector_size", 4096, "segment 0 sector_size")?;
    expect_str(seg, "iv_tweak", "0", "segment 0 iv_tweak")?;
    expect_str(seg, "size", "dynamic", "segment 0 size")?;
    let seg_offset = parse_json_u64_field(seg, "offset")?;
    if seg_offset != layout.data_offset {
        return Err(luks_error(format!(
            "strict header validation: segment 0 offset {seg_offset} != data_offset {}",
            layout.data_offset
        )));
    }

    let digests = json
        .get("digests")
        .and_then(|v| v.as_object())
        .ok_or_else(|| luks_error("LUKS2 metadata missing digests".into()))?;
    if digests.len() != 1 || !digests.contains_key("0") {
        return Err(luks_error(
            "strict header validation: exactly digest 0 is allowed".into(),
        ));
    }
    let digest = &digests["0"];
    expect_str(digest, "type", "pbkdf2", "digest 0 type")?;
    expect_str(digest, "hash", "sha256", "digest 0 hash")?;
    expect_str_list(digest, "keyslots", &["0"], "digest 0 keyslots")?;
    expect_str_list(digest, "segments", &["0"], "digest 0 segments")?;

    Ok(())
}

/// The two keyslot KDF profiles enclava-init has ever formatted.
///
/// The keyslot passphrase is an HKDF branch of the 32-byte random owner seed
/// (`seeds.rs`), never a human password: password hardening happens once, in
/// the attestation proxy's seed envelope. A memory-hard keyslot KDF therefore
/// buys nothing against the host that holds the disk, and costs 256 MiB of
/// guest RAM per volume at every unlock. New volumes use the PBKDF2 floor;
/// volumes formatted before that keep their Argon2id keyslot and still open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyslotKdf {
    /// PBKDF2-SHA256 at exactly [`KEYSLOT_PBKDF2_ITERATIONS`].
    Pbkdf2,
    /// The older Argon2id keyslot (256 MiB at the fixed profile).
    Argon2id,
}

/// cryptsetup's minimum PBKDF2 iteration count; pinned exactly so the header
/// cannot name any other cost.
pub const KEYSLOT_PBKDF2_ITERATIONS: u64 = 1000;
fn keyslot_kdf(kdf: &Value) -> Result<KeyslotKdf> {
    match kdf.get("type").and_then(|v| v.as_str()) {
        Some("pbkdf2") => {
            expect_str(kdf, "hash", "sha256", "keyslot 0 kdf")?;
            expect_u64(
                kdf,
                "iterations",
                KEYSLOT_PBKDF2_ITERATIONS,
                "keyslot 0 kdf",
            )?;
            Ok(KeyslotKdf::Pbkdf2)
        }
        // Parameters are not pinned here, as before: volumes formatted
        // before the fixed profile (cap#248) carry benchmarked values.
        Some("argon2id") => Ok(KeyslotKdf::Argon2id),
        _ => Err(luks_error(
            "strict header validation: keyslot KDF must be pbkdf2 at the fixed \
             profile or argon2id (unknown KDF refused)"
                .into(),
        )),
    }
}

/// KDF profile of keyslot 0 in an already [`validate_region`]-checked region.
pub fn region_keyslot_kdf(region: &Luks2Region) -> Result<KeyslotKdf> {
    let json = parse_json_copy(&region.bytes[..LUKS2_METADATA_COPY_SIZE])?;
    let kdf = json
        .get("keyslots")
        .and_then(|k| k.get("0"))
        .and_then(|k| k.get("kdf"))
        .ok_or_else(|| luks_error("LUKS2 metadata missing keyslot 0 kdf".into()))?;
    keyslot_kdf(kdf)
}

/// Region-level validation: both metadata copies must parse, carry the LUKS2
/// magic (reversed in the secondary copy, as cryptsetup writes it), and be
/// byte-identical in JSON; then strict shape validation runs.
///
/// Requiring copy equality removes cryptsetup's higher-seqid copy selection
/// as an attacker-controlled degree of freedom during adoption; for sealed
/// headers any divergence already breaks the MAC.
pub fn validate_region(region: &Luks2Region) -> Result<()> {
    let copy2 = &region.bytes[LUKS2_METADATA_COPY_SIZE..2 * LUKS2_METADATA_COPY_SIZE];
    if !has_luks2_magic(copy2, true) {
        return Err(luks_error(
            "second LUKS2 metadata copy lost its header magic; refusing".into(),
        ));
    }
    let json1 = parse_json_copy(&region.bytes[..LUKS2_METADATA_COPY_SIZE])?;
    let json2 = parse_json_copy(copy2)?;
    if json1 != json2 {
        return Err(luks_error(
            "LUKS2 JSON metadata copies differ; refusing (possible host tampering)".into(),
        ));
    }
    validate_metadata_strict(&json1, &region.layout)
}

/// Compute the header MAC over the region with both slots zeroed.
pub fn compute_header_mac(region: &[u8], mac_key: &DerivedSeed) -> Result<[u8; HEADER_MAC_LEN]> {
    let mut mac = HmacSha256::new_from_slice(mac_key.as_bytes())
        .map_err(|e| luks_error(format!("header MAC init: {e}")))?;
    let mut zeroed = region.to_vec();
    zero_mac_slots(&mut zeroed);
    mac.update(&zeroed);
    let tag = mac.finalize().into_bytes();
    let mut slot = [0u8; HEADER_MAC_LEN];
    slot[..tag.len()].copy_from_slice(&tag);
    Ok(slot)
}

/// Check the on-disk MAC slots. Fails closed on any inconsistency.
///
/// Crash consistency (cap#242 review): `seal_on_disk` writes two independent
/// slots, so a crash or write error can leave one slot written and the other
/// zero. That state is recoverable **without** the adoption passphrase gate:
/// the surviving slot must authenticate the payload under `mac_key` — the
/// host cannot forge it — so treating it as an interrupted seal and rewriting
/// the seal cannot strand the volume. If the surviving slot does *not* match,
/// the state is indistinguishable from tampering and we fail closed.
pub fn verify_header_seal(region: &Luks2Region, mac_key: &DerivedSeed) -> Result<HeaderSeal> {
    let slot1 = region.slot(0);
    let slot2 = region.slot(LUKS2_METADATA_COPY_SIZE);
    let slot1_zero = slot1.iter().all(|&b| b == 0);
    let slot2_zero = slot2.iter().all(|&b| b == 0);
    if slot1_zero && slot2_zero {
        return Ok(HeaderSeal::Unsealed);
    }
    let expected = compute_header_mac(&region.bytes, mac_key)?;
    if slot1_zero != slot2_zero {
        let survivor = if slot1_zero { slot2 } else { slot1 };
        if survivor.ct_eq(&expected).unwrap_u8() == 1 {
            tracing::warn!(
                "LUKS2 header seal interrupted between slot writes; recovering (surviving MAC slot authenticates the header)"
            );
            return Ok(HeaderSeal::InterruptedSeal);
        }
        return Err(luks_error(
            "LUKS2 header has exactly one zero MAC slot and the other does not authenticate \
             the header; refusing to open (possible host tampering or corrupted seal)"
                .into(),
        ));
    }
    if slot1.ct_eq(slot2).unwrap_u8() != 1 {
        return Err(luks_error(
            "LUKS2 header MAC copies differ; refusing to open (possible host tampering)".into(),
        ));
    }
    if slot1.ct_eq(&expected).unwrap_u8() == 1 {
        Ok(HeaderSeal::Sealed)
    } else {
        Err(luks_error(
            "LUKS2 header MAC mismatch; refusing to open (possible host tampering)".into(),
        ))
    }
}

/// Write the MAC into both on-disk slots, sealing the header.
pub fn seal_on_disk(device: &Path, region: &Luks2Region, mac_key: &DerivedSeed) -> Result<()> {
    let slot = compute_header_mac(&region.bytes, mac_key)?;
    let mut file = OpenOptions::new()
        .write(true)
        .open(device)
        .map_err(|e| luks_error(format!("open {} for header seal: {e}", device.display())))?;
    for copy in [0, LUKS2_METADATA_COPY_SIZE] {
        file.seek(SeekFrom::Start((copy + HEADER_MAC_SLOT_OFFSET) as u64))
            .map_err(|e| luks_error(format!("seek {} seal slot: {e}", device.display())))?;
        file.write_all(&slot)
            .map_err(|e| luks_error(format!("write {} seal slot: {e}", device.display())))?;
    }
    file.sync_all()
        .map_err(|e| luks_error(format!("sync {} seal: {e}", device.display())))?;
    Ok(())
}

/// Write a tmpfs copy of the region (MAC slots zeroed) for detached-header
/// cryptsetup operations. Never on the host-controlled disk.
///
/// The copy must land on tmpfs (RAM-backed) so the plaintext header never
/// reaches host-controlled persistent storage, and the filesystem must have
/// room for the full `[0, data_offset)` region — both enforced here rather
/// than assumed from the deployment layout (cap#242 review).
///
/// The copy is registered as active for its whole write-to-wipe lifetime so
/// the orphan sweep never wipes a copy a concurrent open is still using
/// (cap#244 review).
pub fn write_detached_copy(region: &Luks2Region, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_material_dir(parent)?;
        ensure_private_material_filesystem(parent, region.bytes.len())?;
    }
    // Registered BEFORE the file exists: the sweep checks the registry per
    // directory entry, so a copy another call is about to create can never
    // be observed unregistered-but-present.
    register_active_material_path(path);
    let write = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| luks_error(format!("create detached header {}: {e}", path.display())))?;
        file.write_all(&region.detached_bytes())
            .map_err(|e| luks_error(format!("write detached header {}: {e}", path.display())))?;
        file.sync_all()
            .map_err(|e| luks_error(format!("sync detached header {}: {e}", path.display())))?;
        Ok(())
    })();
    if write.is_err() {
        unregister_active_material_path(path);
    }
    write
}

/// Create (or validate) a private material directory at `dir`.
///
/// Fail closed on anything that is not a root-owned (effective uid),
/// 0700 real directory — a symlink or a workload-created directory must
/// never be trusted, since every later pathname resolution (including
/// cryptsetup's) goes through it. The directory is created 0700 and given
/// a permanent `.keep` entry so it can never become empty again: a
/// workload with write access to the parent directory can `rmdir` an
/// empty directory and replace the entry, but never a non-empty one
/// (unlinking `.keep` would require write access to the 0700 directory).
/// The validation is repeated after the entry is created, closing the
/// create-to-validate window (cap#244 review).
pub fn ensure_private_material_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    fn validate_private_dir(dir: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| luks_error(format!("stat {}: {e}", dir.display())))?;
        if !meta.file_type().is_dir() {
            return Err(luks_error(format!(
                "private material path {} is not a real directory (symlink or other file); \
                 refusing to use a replaceable pathname",
                dir.display()
            )));
        }
        let euid = nix::unistd::Uid::effective().as_raw();
        if meta.uid() != euid {
            return Err(luks_error(format!(
                "private material directory {} is owned by uid {}, not euid {euid}; refusing",
                dir.display(),
                meta.uid()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(luks_error(format!(
                "private material directory {} has mode {:o}, accessible to group/other; \
                 refusing (must be 0700)",
                dir.display(),
                meta.permissions().mode() & 0o7777
            )));
        }
        Ok(())
    }

    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                // A concurrent operation in this process won the race; the
                // validation below confirms it created a real 0700 dir
                // instead of a replaceable entry (cap#244 self-review).
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    validate_private_dir(dir)?;
                }
                Err(e) => return Err(luks_error(format!("create {}: {e}", dir.display()))),
            }
        }
        Err(e) => return Err(luks_error(format!("stat {}: {e}", dir.display()))),
        Ok(_) => validate_private_dir(dir)?,
    }
    // Permanent non-empty marker (see the doc comment). create_new refuses
    // to touch anything already at the name (including a symlink).
    let keep = dir.join(PRIVATE_MATERIAL_KEEP_FILE);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&keep)
    {
        Ok(file) => drop(file),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(luks_error(format!("create {}: {e}", keep.display()))),
    }
    // Re-validate after the window between create and validate: if a
    // workload replaced the directory entry in that window, the entry is
    // no longer root-owned and this fails closed.
    validate_private_dir(dir)?;
    Ok(())
}

/// Fail closed unless the private-material directory is tmpfs (which
/// includes tmpfs rootfs in minimal guest images) with enough free space
/// for the file about to be written. Shared by the detached-header copies
/// and the passphrase key files: private material must never reach
/// host-visible storage (cap#244 self-review).
pub fn ensure_private_material_filesystem(dir: &Path, needed_bytes: usize) -> Result<()> {
    let fs_stat = nix::sys::statfs::statfs(dir)
        .map_err(|e| luks_error(format!("statfs {}: {e}", dir.display())))?;
    if fs_stat.filesystem_type() != nix::sys::statfs::TMPFS_MAGIC {
        return Err(luks_error(format!(
            "private material directory {} is on filesystem type {:?}, not tmpfs; \
             refusing to write sensitive LUKS material outside RAM-backed storage",
            dir.display(),
            fs_stat.filesystem_type()
        )));
    }
    let free = fs_stat.blocks_available() as u64 * fs_stat.block_size() as u64;
    if free < needed_bytes as u64 {
        return Err(luks_error(format!(
            "private material directory {} has only {free} bytes free; \
             need {needed_bytes} for the file",
            dir.display()
        )));
    }
    Ok(())
}

/// Best-effort wipe of a detached header copy (zeroize then remove).
///
/// Never follows a replaceable pathname (cap#244 review): the file is
/// opened with `O_NOFOLLOW` and zeroed only when that open resolved to a
/// regular file, so a symlink swapped in at the name cannot redirect a
/// root-owned header-sized zero buffer to an arbitrary target. The final
/// unlink removes the entry itself (symlink included) without following
/// anything. Unregisters the copy from the active set last, so a
/// concurrent sweep still sees it as in use while it is being wiped.
pub fn wipe_detached_copy(path: &Path, len: usize) {
    if let Ok(file) = OpenOptions::new()
        .write(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
    {
        // metadata() on an open fd is fstat: no path re-resolution, and it
        // reflects what we actually opened.
        if file
            .metadata()
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            let zeros = vec![0u8; len];
            let mut file = file;
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
    unregister_active_material_path(path);
}

/// Parse `cryptsetup --version` output (e.g. `cryptsetup 2.8.8 flags: ...`
/// or `cryptsetup 2.6.1-4~deb12u2`).
pub fn parse_cryptsetup_version(output: &str) -> Option<(u64, u64, u64)> {
    let line = output.lines().next()?;
    let rest = line.strip_prefix("cryptsetup")?.trim_start();
    let mut parts = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let patch = parts.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor, patch))
}

/// Read the installed cryptsetup CLI version.
pub fn cryptsetup_version() -> Result<(u64, u64, u64)> {
    let output = std::process::Command::new(CRYPTSETUP_BIN)
        .arg("--version")
        .output()
        .map_err(|e| luks_error(format!("cryptsetup --version: {e}")))?;
    let text = String::from_utf8_lossy(&output.stdout);
    parse_cryptsetup_version(&text)
        .ok_or_else(|| luks_error(format!("unparseable cryptsetup version: {text:?}")))
}

/// Enforce the cryptsetup floor at boot. Fail closed below
/// [`MIN_CRYPTSETUP_VERSION`].
pub fn ensure_cryptsetup_floor() -> Result<(u64, u64, u64)> {
    let version = cryptsetup_version()?;
    if version < MIN_CRYPTSETUP_VERSION {
        return Err(luks_error(format!(
            "cryptsetup {0}.{1}.{2} is below the required floor {3}.{4}.{5} \
             (null-cipher keyslot hardening); refusing LUKS operations",
            version.0,
            version.1,
            version.2,
            MIN_CRYPTSETUP_VERSION.0,
            MIN_CRYPTSETUP_VERSION.1,
            MIN_CRYPTSETUP_VERSION.2
        )));
    }
    tracing::info!(
        version = format!("{}.{}.{}", version.0, version.1, version.2),
        "cryptsetup version floor satisfied"
    );
    Ok(version)
}

fn object_field<'v>(value: &'v Value, key: &str, ctx: &str) -> Result<&'v Value> {
    let field = value.get(key).ok_or_else(|| {
        luks_error(format!(
            "strict header validation: {ctx} missing {key} object"
        ))
    })?;
    if !field.is_object() {
        return Err(luks_error(format!(
            "strict header validation: {ctx} {key} is not an object"
        )));
    }
    Ok(field)
}

fn expect_str(value: &Value, key: &str, expected: &str, ctx: &str) -> Result<()> {
    let got = value
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| luks_error(format!("strict header validation: {ctx} missing {key}")))?;
    if got != expected {
        return Err(luks_error(format!(
            "strict header validation: {ctx} {key} must be {expected:?}, got {got:?}"
        )));
    }
    Ok(())
}

fn expect_u64(value: &Value, key: &str, expected: u64, ctx: &str) -> Result<()> {
    let got = value
        .get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| luks_error(format!("strict header validation: {ctx} missing {key}")))?;
    if got != expected {
        return Err(luks_error(format!(
            "strict header validation: {ctx} {key} must be {expected}, got {got}"
        )));
    }
    Ok(())
}

fn expect_str_list(value: &Value, key: &str, expected: &[&str], ctx: &str) -> Result<()> {
    let got = value
        .get(key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| luks_error(format!("strict header validation: {ctx} missing {key}")))?;
    let got: Vec<&str> = got.iter().map(|v| v.as_str().unwrap_or("")).collect();
    if got.as_slice() != expected {
        return Err(luks_error(format!(
            "strict header validation: {ctx} {key} must be {expected:?}, got {got:?}"
        )));
    }
    Ok(())
}

fn parse_json_u64_field(value: &Value, key: &str) -> Result<u64> {
    match value.get(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| luks_error(format!("LUKS2 field {key} not a u64"))),
        Some(Value::String(s)) => s
            .parse::<u64>()
            .map_err(|_| luks_error(format!("LUKS2 field {key} not a u64 string: {s:?}"))),
        _ => Err(luks_error(format!("LUKS2 field {key} missing"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_JSON: &str = r#"{
      "keyslots":{
        "0":{
          "type":"luks2",
          "key_size":96,
          "af":{"type":"luks1","stripes":4000,"hash":"sha256"},
          "area":{"type":"raw","offset":"32768","size":"385024","encryption":"aes-xts-plain64","key_size":64},
          "kdf":{"type":"argon2id","time":4,"memory":262144,"cpus":1,"salt":"AA=="}
        }
      },
      "tokens":{},
      "segments":{
        "0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}}
      },
      "digests":{
        "0":{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":114774,"salt":"AA==","digest":"AA=="}
      },
      "config":{"json_size":"12288","keyslots_size":"16744448"}
    }"#;

    fn synth_region(json: &str) -> Luks2Region {
        let mut bytes = vec![0u8; 16777216];
        // cryptsetup writes the secondary metadata copy with reversed brand
        // bytes ("SKUL"); mirror that here so fixtures match real headers.
        let copies = [
            (0usize, &[b'L', b'U', b'K', b'S', 0xba, 0xbe][..]),
            (
                LUKS2_METADATA_COPY_SIZE,
                &[b'S', b'K', b'U', b'L', 0xba, 0xbe][..],
            ),
        ];
        for (copy, magic) in copies {
            bytes[copy..copy + 6].copy_from_slice(magic);
            bytes[copy + 6..copy + 8].copy_from_slice(&2u16.to_be_bytes());
            bytes[copy + 8..copy + 16]
                .copy_from_slice(&(LUKS2_METADATA_COPY_SIZE as u64).to_be_bytes());
            let json_bytes = json.as_bytes();
            let start = copy + LUKS2_JSON_SUB_OFFSET;
            bytes[start..start + json_bytes.len()].copy_from_slice(json_bytes);
        }
        let parsed = parse_json_copy(&bytes[..LUKS2_METADATA_COPY_SIZE]).expect("fixture json");
        let layout = parse_layout(&parsed).expect("fixture layout");
        Luks2Region { bytes, layout }
    }

    fn edited_json(mutate: impl Fn(&mut Value)) -> String {
        let mut v: Value = serde_json::from_str(VALID_JSON).unwrap();
        mutate(&mut v);
        v.to_string()
    }

    /// Rewrite the JSON area of the given metadata copies with `mutate`
    /// applied (compact re-serialization, NUL padding restored), simulating
    /// a hostile host editing the unauthenticated header bytes in place.
    fn rewrite_json(region: &mut Luks2Region, copies: &[usize], mutate: impl Fn(&mut Value)) {
        let mut json = parse_json_copy(&region.bytes[..LUKS2_METADATA_COPY_SIZE]).unwrap();
        mutate(&mut json);
        let text = serde_json::to_string(&json).unwrap();
        let area_len = LUKS2_METADATA_COPY_SIZE - LUKS2_JSON_SUB_OFFSET;
        assert!(text.len() < area_len, "rewritten json must fit its area");
        for &copy in copies {
            let start = copy + LUKS2_JSON_SUB_OFFSET;
            region.bytes[start..start + area_len].fill(0);
            region.bytes[start..start + text.len()].copy_from_slice(text.as_bytes());
        }
    }

    fn assert_rejects(json: &str, needle: &str) {
        let region = synth_region(json);
        let result = validate_metadata_strict(
            &parse_json_copy(&region.bytes[..LUKS2_METADATA_COPY_SIZE]).unwrap(),
            &region.layout,
        );
        let err = result.expect_err("validation must fail");
        assert!(
            err.to_string().contains(needle),
            "expected {needle:?} in {err}"
        );
    }

    #[test]
    fn missing_integrity_or_wrong_key_size_is_refused() {
        assert_rejects(
            &edited_json(|v| v["keyslots"]["0"]["key_size"] = 64.into()),
            "key_size",
        );
        for replacement in [Value::Null, Value::String("hmac(sha256)".into())] {
            assert_rejects(
                &edited_json(|v| v["segments"]["0"]["integrity"] = replacement.clone()),
                "integrity",
            );
        }
        assert_rejects(
            &edited_json(|v| {
                v["segments"]["0"]
                    .as_object_mut()
                    .unwrap()
                    .remove("integrity");
            }),
            "integrity",
        );
    }

    #[test]
    fn weakened_integrity_algorithm_is_refused() {
        assert_rejects(
            &edited_json(|v| {
                v["keyslots"]["0"]["key_size"] = 96.into();
                v["segments"]["0"]["integrity"] = serde_json::json!({"type": "crc32c"});
            }),
            "integrity must be hmac(sha256)",
        );
    }

    #[test]
    fn cipher_null_segment_is_refused() {
        assert_rejects(
            &edited_json(|v| v["segments"]["0"]["encryption"] = "cipher_null-plain64".into()),
            "cipher_null",
        );
    }

    #[test]
    fn cipher_null_keyslot_area_is_refused() {
        assert_rejects(
            &edited_json(|v| {
                v["keyslots"]["0"]["area"]["encryption"] = "cipher_null-plain64".into()
            }),
            "cipher_null",
        );
    }

    #[test]
    fn unknown_keyslot_kdf_is_refused() {
        assert_rejects(
            &edited_json(|v| v["keyslots"]["0"]["kdf"]["type"] = "argon2i".into()),
            "unknown KDF refused",
        );
    }

    #[test]
    fn pbkdf2_keyslot_is_accepted_only_at_the_fixed_profile() {
        let pbkdf2 = |iterations: u64, hash: &str| {
            let hash = hash.to_string();
            edited_json(move |v| {
                v["keyslots"]["0"]["kdf"] = serde_json::json!({
                    "type": "pbkdf2", "hash": hash, "iterations": iterations, "salt": "AA=="
                })
            })
        };
        let region = synth_region(&pbkdf2(1000, "sha256"));
        validate_metadata_strict(
            &parse_json_copy(&region.bytes[..LUKS2_METADATA_COPY_SIZE]).unwrap(),
            &region.layout,
        )
        .expect("fixed pbkdf2 profile validates");
        assert_eq!(region_keyslot_kdf(&region).unwrap(), KeyslotKdf::Pbkdf2);
        assert_eq!(
            region_keyslot_kdf(&synth_region(VALID_JSON)).unwrap(),
            KeyslotKdf::Argon2id
        );
        assert_rejects(&pbkdf2(999, "sha256"), "iterations");
        assert_rejects(&pbkdf2(1001, "sha256"), "iterations");
        assert_rejects(&pbkdf2(1000, "sha1"), "hash");
    }

    #[test]
    fn second_keyslot_is_refused() {
        assert_rejects(
            &edited_json(|v| {
                v["keyslots"]["1"] = v["keyslots"]["0"].clone();
            }),
            "exactly keyslot 0",
        );
    }

    #[test]
    fn tokens_are_refused() {
        assert_rejects(
            &edited_json(|v| {
                v["tokens"]["0"] = serde_json::json!({"type":"secboot"});
            }),
            "tokens must be absent",
        );
    }

    #[test]
    fn legacy_512_sector_size_is_refused() {
        // Greenfield: only the 4096-byte-sector format exists. A header at
        // the old 512-byte sector size fails closed; there is no read
        // compatibility or migration path.
        assert_rejects(
            &edited_json(|v| v["segments"]["0"]["sector_size"] = 512.into()),
            "sector_size",
        );
    }

    #[test]
    fn other_power_of_two_sector_sizes_are_refused() {
        for bad in [0u64, 1024, 2048, 8192, 1u64 << 20] {
            assert_rejects(
                &edited_json(|v| v["segments"]["0"]["sector_size"] = bad.into()),
                "sector_size",
            );
        }
    }

    #[test]
    fn non_numeric_sector_size_is_refused() {
        // JSON typing stays strict: sector_size is a number, so a string
        // or null must not be coerced into acceptance.
        assert_rejects(
            &edited_json(|v| v["segments"]["0"]["sector_size"] = "4096".into()),
            "sector_size",
        );
        assert_rejects(
            &edited_json(|v| v["segments"]["0"]["sector_size"] = Value::Null),
            "sector_size",
        );
    }

    #[test]
    fn sealed_sector_size_change_without_remac_fails_authentication() {
        let mac_key = DerivedSeed([0x24u8; 32]);

        // A sealed 4096 header authenticates...
        let sealed = |json: &str| {
            let mut region = synth_region(json);
            let slot = compute_header_mac(&region.bytes, &mac_key).unwrap();
            for copy in [0, LUKS2_METADATA_COPY_SIZE] {
                let start = copy + HEADER_MAC_SLOT_OFFSET;
                region.bytes[start..start + HEADER_MAC_LEN].copy_from_slice(&slot);
            }
            region
        };
        let region = sealed(VALID_JSON);
        assert_eq!(
            verify_header_seal(&region, &mac_key).expect("sealed check"),
            HeaderSeal::Sealed
        );

        // ...but flipping the authenticated sector_size 4096 -> 512 without
        // the MAC key fails the seal when the forged JSON replaces BOTH
        // copies (copies stay identical; the shape check refuses 512 too).
        let mut both = sealed(VALID_JSON);
        rewrite_json(&mut both, &[0, LUKS2_METADATA_COPY_SIZE], |v| {
            v["segments"]["0"]["sector_size"] = 512.into();
        });
        let err = verify_header_seal(&both, &mac_key).expect_err("forged 512 in both copies");
        assert!(err.to_string().contains("MAC mismatch"));
        let json = parse_json_copy(&both.bytes[..LUKS2_METADATA_COPY_SIZE]).unwrap();
        assert!(
            validate_metadata_strict(&json, &both.layout).is_err(),
            "forged 512 shape must also fail strict validation"
        );

        // Tampering only ONE copy additionally trips the both-copies
        // equality check.
        let mut one = sealed(VALID_JSON);
        rewrite_json(&mut one, &[0], |v| {
            v["segments"]["0"]["sector_size"] = 512.into();
        });
        let err = verify_header_seal(&one, &mac_key).expect_err("forged 512 in one copy");
        assert!(err.to_string().contains("MAC mismatch"));
        let err = validate_region(&one).expect_err("divergent metadata copies");
        assert!(err.to_string().contains("copies differ"));
    }

    #[test]
    fn inconsistent_data_offset_is_refused() {
        // Build a region whose *layout* is consistent, then tamper only the
        // segment-0 offset in the parsed JSON: strict validation must catch
        // the divergence (parse_layout alone already rejects a mismatched
        // on-disk layout, so this covers the second line of defense).
        let region = synth_region(VALID_JSON);
        let mut json = parse_json_copy(&region.bytes[..LUKS2_METADATA_COPY_SIZE]).unwrap();
        json["segments"]["0"]["offset"] = "16777217".into();
        let err = validate_metadata_strict(&json, &region.layout).expect_err("must fail");
        assert!(
            err.to_string().contains("data_offset"),
            "expected data_offset in {err}"
        );
    }

    #[test]
    fn seal_round_trip_and_tamper_detection() {
        let mut region = synth_region(VALID_JSON);
        let mac_key = DerivedSeed([0x24u8; 32]);
        let other_key = DerivedSeed([0x42u8; 32]);

        assert_eq!(
            verify_header_seal(&region, &mac_key).expect("unsealed check"),
            HeaderSeal::Unsealed
        );

        let slot = compute_header_mac(&region.bytes, &mac_key).unwrap();
        for copy in [0, LUKS2_METADATA_COPY_SIZE] {
            let start = copy + HEADER_MAC_SLOT_OFFSET;
            region.bytes[start..start + HEADER_MAC_LEN].copy_from_slice(&slot);
        }
        assert_eq!(
            verify_header_seal(&region, &mac_key).expect("sealed check"),
            HeaderSeal::Sealed
        );

        // wrong key -> mismatch
        let err = verify_header_seal(&region, &other_key).expect_err("wrong key");
        assert!(err.to_string().contains("MAC mismatch"));

        // restore, tamper payload -> mismatch
        region.bytes[HEADER_MAC_SLOT_OFFSET..HEADER_MAC_SLOT_OFFSET + HEADER_MAC_LEN]
            .copy_from_slice(&slot);
        let mid = region.bytes.len() / 2;
        region.bytes[mid] ^= 0xFF;
        let err = verify_header_seal(&region, &mac_key).expect_err("tampered payload");
        assert!(err.to_string().contains("MAC mismatch"));
    }

    #[test]
    fn interrupted_seal_with_valid_survivor_is_recoverable() {
        // seal_on_disk crashed after the first slot write: exactly one slot
        // zero, the survivor authenticating the payload.
        let mut region = synth_region(VALID_JSON);
        let mac_key = DerivedSeed([0x24u8; 32]);
        let slot = compute_header_mac(&region.bytes, &mac_key).unwrap();

        region.bytes[HEADER_MAC_SLOT_OFFSET..HEADER_MAC_SLOT_OFFSET + HEADER_MAC_LEN]
            .copy_from_slice(&slot);
        assert_eq!(
            verify_header_seal(&region, &mac_key).expect("interrupted (first write)"),
            HeaderSeal::InterruptedSeal
        );

        // Symmetric case: second slot written, first still zero.
        let mut region = synth_region(VALID_JSON);
        let start = LUKS2_METADATA_COPY_SIZE + HEADER_MAC_SLOT_OFFSET;
        region.bytes[start..start + HEADER_MAC_LEN].copy_from_slice(&slot);
        assert_eq!(
            verify_header_seal(&region, &mac_key).expect("interrupted (second write)"),
            HeaderSeal::InterruptedSeal
        );
    }

    #[test]
    fn interrupted_seal_with_wrong_survivor_fails_closed() {
        // One slot zero and the survivor NOT matching the MAC: tampering or
        // corruption — never recoverable.
        let mut region = synth_region(VALID_JSON);
        let mac_key = DerivedSeed([0x24u8; 32]);
        let other_key = DerivedSeed([0x42u8; 32]);
        let wrong = compute_header_mac(&region.bytes, &other_key).unwrap();
        region.bytes[HEADER_MAC_SLOT_OFFSET..HEADER_MAC_SLOT_OFFSET + HEADER_MAC_LEN]
            .copy_from_slice(&wrong);
        let err = verify_header_seal(&region, &mac_key).expect_err("forged survivor");
        assert!(err.to_string().contains("one zero MAC slot"));

        // Two different nonzero slots still fail as before.
        let right = compute_header_mac(&region.bytes, &mac_key).unwrap();
        let start = LUKS2_METADATA_COPY_SIZE + HEADER_MAC_SLOT_OFFSET;
        region.bytes[start..start + HEADER_MAC_LEN].copy_from_slice(&right);
        let err = verify_header_seal(&region, &mac_key).expect_err("differing copies");
        assert!(err.to_string().contains("copies differ"));
    }

    #[test]
    fn mac_keys_are_distinct_from_each_other_for_same_region() {
        let region = synth_region(VALID_JSON);
        let a = compute_header_mac(&region.bytes, &DerivedSeed([1u8; 32])).unwrap();
        let b = compute_header_mac(&region.bytes, &DerivedSeed([2u8; 32])).unwrap();
        assert_ne!(a.to_vec(), b.to_vec());
    }

    #[test]
    fn detached_bytes_zero_both_slots() {
        let mut region = synth_region(VALID_JSON);
        for copy in [0, LUKS2_METADATA_COPY_SIZE] {
            let start = copy + HEADER_MAC_SLOT_OFFSET;
            region.bytes[start..start + HEADER_MAC_LEN].fill(0xAB);
        }
        let det = region.detached_bytes();
        for copy in [0, LUKS2_METADATA_COPY_SIZE] {
            let start = copy + HEADER_MAC_SLOT_OFFSET;
            assert!(det[start..start + HEADER_MAC_LEN].iter().all(|&b| b == 0));
        }
        // rest of the region is preserved
        assert_eq!(det.len(), region.bytes.len());
        assert_eq!(&det[..6], b"LUKS\xba\xbe");
    }

    #[test]
    fn version_parser_handles_release_and_distro_strings() {
        assert_eq!(
            parse_cryptsetup_version("cryptsetup 2.8.8 flags: UDEV BLKID\n"),
            Some((2, 8, 8))
        );
        assert_eq!(
            parse_cryptsetup_version("cryptsetup 2.6.1-4~deb12u2\n"),
            Some((2, 6, 1))
        );
        assert_eq!(
            parse_cryptsetup_version("cryptsetup 2.9\n"),
            Some((2, 9, 0))
        );
        assert_eq!(parse_cryptsetup_version("garbage"), None);
        assert_eq!(parse_cryptsetup_version(""), None);
    }

    // The binary-header checksum occupies [0x1c0,0x200) (LUKS2_CHECKSUM_L=64
    // in cryptsetup 2.8.8); the MAC slot must live strictly beyond it,
    // inside the zero padding.
    const _: () = assert!(HEADER_MAC_SLOT_OFFSET >= 0x200);
    const _: () = assert!(HEADER_MAC_SLOT_OFFSET + HEADER_MAC_LEN <= LUKS2_JSON_SUB_OFFSET);

    #[test]
    fn active_detached_copy_registry_tracks_write_to_wipe_lifetime() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("luks-header-test-registry");
        assert!(!is_active_material_path(&path));
        register_active_material_path(&path);
        assert!(is_active_material_path(&path));
        unregister_active_material_path(&path);
        assert!(!is_active_material_path(&path));
    }

    #[test]
    fn wipe_detached_copy_refuses_to_follow_a_symlink() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"untouched").expect("write victim");
        let link = dir.path().join("luks-header-link");
        std::os::unix::fs::symlink(&victim, &link).expect("plant symlink");

        wipe_detached_copy(&link, 4096);

        // The symlink entry is removed but the target is never zeroed: a
        // workload-planted symlink must not become an arbitrary-file
        // zero-write when root cleans up (cap#244 review).
        assert!(!link.exists(), "symlink entry itself must be unlinked");
        assert_eq!(
            std::fs::read(&victim).expect("read victim"),
            b"untouched",
            "symlink target must not be followed by the wipe"
        );
    }

    #[test]
    fn wipe_detached_copy_zeroes_and_removes_regular_files() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("luks-header-wipe");
        std::fs::write(&path, vec![0xABu8; 64]).expect("write copy");
        wipe_detached_copy(&path, 64);
        assert!(!path.exists());
    }

    #[test]
    fn private_material_dir_is_created_0700_with_permanent_entry() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temporary directory");
        let private = dir.path().join("luks-private");
        ensure_private_material_dir(&private).expect("create private dir");
        let meta = std::fs::symlink_metadata(&private).expect("stat private dir");
        assert!(meta.file_type().is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        // The permanent entry keeps the directory non-empty forever, which
        // is what prevents a workload with write access to the parent from
        // rmdir-ing and replacing the directory entry.
        assert!(private.join(PRIVATE_MATERIAL_KEEP_FILE).exists());
        // Idempotent on repeat.
        ensure_private_material_dir(&private).expect("validate existing private dir");
    }

    #[test]
    fn private_material_dir_refuses_symlink_and_group_writable_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temporary directory");

        // A symlink at the name must never be followed.
        let target = dir.path().join("elsewhere");
        std::fs::create_dir(&target).expect("create target");
        let link = dir.path().join("luks-private-link");
        std::os::unix::fs::symlink(&target, &link).expect("plant symlink");
        let err = ensure_private_material_dir(&link).expect_err("symlink must be refused");
        assert!(
            err.to_string().contains("not a real directory"),
            "unexpected error: {err}"
        );

        // A group/other-accessible directory must be refused even when it
        // is a real directory.
        let loose = dir.path().join("luks-private-loose");
        std::fs::create_dir(&loose).expect("create loose dir");
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o750))
            .expect("chmod loose dir");
        let err = ensure_private_material_dir(&loose).expect_err("loose dir must be refused");
        assert!(
            err.to_string().contains("accessible to group/other"),
            "unexpected error: {err}"
        );

        // A plain file at the name must be refused too.
        let file = dir.path().join("luks-private-file");
        std::fs::write(&file, b"x").expect("write file");
        assert!(ensure_private_material_dir(&file).is_err());
    }
}
