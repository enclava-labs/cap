//! Compressed size of an app image, read from its registry manifest.
//!
//! The tuned recipe keeps every unpacked image layer in guest RAM under a
//! fixed VM baseline, so it only takes images that are small. "Small" is
//! judged by a declaration: the summed `layers[].size` of the image's
//! linux/amd64 manifest. It is a heuristic. An image that declares small
//! layers and unpacks large only starves its own VM.
//!
//! What is read: manifests of the image the tenant asked to deploy, by
//! digest, over the guarded registry transport `cosign` builds (egress
//! allowlist and proxy, the org's connection budget, the token-realm
//! policy). Every body is bounded while it is read: at most
//! [`MAX_MANIFEST_BYTES`] per manifest and 64 KiB for a registry's token
//! response, within one deadline for the whole size check. No layer and no
//! config blob is fetched, and nothing read here is stored beyond the byte
//! total.
//!
//! What can leave: a fixed sentence and an HTTP status. Registry text never
//! reaches a response or a log line.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::clients::EgressGuard;

/// Largest manifest body that is read. The registry read stops there
/// (`cosign::BoundedManifestReader`): a response that declares more is
/// refused unread, and one that declares nothing is read no further.
/// The OCI distribution spec lets a registry refuse larger manifests; an
/// image whose manifest exceeds it is not one the tuned recipe is for.
pub(crate) const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// One deadline for the whole read: transport setup, the manifest, and the
/// linux/amd64 child of an index. The read happens before any write and
/// outside every lane, so this only bounds the request.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Sizes kept in process. A digest names immutable content, so an entry never
/// goes stale; the bound only limits memory.
const CACHE_ENTRIES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageSizeError {
    /// The registry could not be read, or what it returned is not the
    /// content the digest names. A retry may succeed. `status` is the
    /// registry's HTTP status when it answered one.
    Unreadable { status: Option<u16> },
    /// The manifest was read and cannot be sized: an index without a
    /// linux/amd64 entry, a document that is neither an image manifest nor
    /// an index, or one larger than [`MAX_MANIFEST_BYTES`].
    Unsupported,
}

#[derive(Deserialize)]
struct ManifestDocument {
    #[serde(default)]
    manifests: Option<Vec<IndexEntry>>,
    #[serde(default)]
    layers: Option<Vec<Layer>>,
}

#[derive(Deserialize)]
struct IndexEntry {
    digest: String,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
}

#[derive(Deserialize)]
struct Layer {
    size: u64,
}

enum Manifest {
    /// An image manifest and the sum of its declared layer sizes.
    Image(u64),
    /// An index and the digest of its first linux/amd64 entry, if it has one.
    Index(Option<String>),
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, ImageSizeError> {
    let document: ManifestDocument =
        serde_json::from_slice(bytes).map_err(|_| ImageSizeError::Unsupported)?;
    match (document.manifests, document.layers) {
        (Some(entries), None) => Ok(Manifest::Index(
            entries
                .into_iter()
                .find(|entry| {
                    entry.platform.as_ref().is_some_and(|platform| {
                        platform.os == "linux" && platform.architecture == "amd64"
                    })
                })
                .map(|entry| entry.digest),
        )),
        (None, Some(layers)) => {
            Ok(Manifest::Image(layers.iter().fold(0u64, |total, layer| {
                total.saturating_add(layer.size)
            })))
        }
        _ => Err(ImageSizeError::Unsupported),
    }
}

/// Fetch the manifest named by `digest` and accept it only if its bytes hash
/// to that digest: the registry is not trusted to return what was asked for.
async fn verified_manifest<F, Fut>(digest: &str, fetch: &F) -> Result<Vec<u8>, ImageSizeError>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, ImageSizeError>>,
{
    let expected = digest
        .strip_prefix("sha256:")
        .filter(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(ImageSizeError::Unsupported)?;
    let bytes = fetch(digest.to_string()).await?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ImageSizeError::Unsupported);
    }
    if hex::encode(Sha256::digest(&bytes)) != expected {
        return Err(ImageSizeError::Unreadable { status: None });
    }
    Ok(bytes)
}

/// Summed compressed layer bytes of the image `image_digest` names, reading
/// manifests through `fetch`. For an index: its first linux/amd64 entry,
/// fetched by digest; an index nested under an index is not followed.
pub(crate) async fn compressed_layer_bytes_from<F, Fut>(
    image_digest: &str,
    fetch: F,
) -> Result<u64, ImageSizeError>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, ImageSizeError>>,
{
    let top = verified_manifest(image_digest, &fetch).await?;
    match parse_manifest(&top)? {
        Manifest::Image(total) => Ok(total),
        Manifest::Index(None) => Err(ImageSizeError::Unsupported),
        Manifest::Index(Some(child_digest)) => {
            let child = verified_manifest(&child_digest, &fetch).await?;
            match parse_manifest(&child)? {
                Manifest::Image(total) => Ok(total),
                Manifest::Index(_) => Err(ImageSizeError::Unsupported),
            }
        }
    }
}

/// Byte totals by image digest, bounded by dropping everything when full:
/// an entry is one registry read to recompute.
struct SizeCache {
    sizes: Mutex<Option<HashMap<String, u64>>>,
}

impl SizeCache {
    const fn new() -> Self {
        Self {
            sizes: Mutex::new(None),
        }
    }

    fn get(&self, image_digest: &str) -> Option<u64> {
        self.sizes
            .lock()
            .ok()?
            .as_ref()
            .and_then(|sizes| sizes.get(image_digest).copied())
    }

    fn put(&self, image_digest: &str, total: u64) {
        let Ok(mut sizes) = self.sizes.lock() else {
            return;
        };
        let sizes = sizes.get_or_insert_with(HashMap::new);
        if sizes.len() >= CACHE_ENTRIES {
            sizes.clear();
        }
        sizes.insert(image_digest.to_string(), total);
    }
}

static CACHE: SizeCache = SizeCache::new();

/// Give `image_digest` a size without a registry, for route tests. Each test
/// uses a digest of its own.
#[cfg(test)]
pub(crate) fn remember_for_test(image_digest: &str, total: u64) {
    CACHE.put(image_digest, total);
}

fn read_error(error: crate::cosign::ManifestReadError) -> ImageSizeError {
    match error {
        crate::cosign::ManifestReadError::TooLarge => ImageSizeError::Unsupported,
        crate::cosign::ManifestReadError::Registry { status } => {
            ImageSizeError::Unreadable { status }
        }
    }
}

/// Summed compressed layer bytes of `image_ref@image_digest` for
/// linux/amd64, read from the registry under `principal`'s egress budget.
pub(crate) async fn compressed_layer_bytes(
    egress: &EgressGuard,
    principal: &str,
    image_ref: &str,
    image_digest: &str,
) -> Result<u64, ImageSizeError> {
    if let Some(total) = CACHE.get(image_digest) {
        return Ok(total);
    }
    let read = async {
        let reader = crate::cosign::guarded_oci_transport(egress, principal, image_ref)
            .await
            .map_err(|_| ImageSizeError::Unreadable { status: None })?
            .bounded_manifest_reader()
            .map_err(read_error)?;
        let reader = &reader;
        compressed_layer_bytes_from(image_digest, |digest: String| async move {
            reader
                .manifest(&digest, MAX_MANIFEST_BYTES)
                .await
                .map_err(read_error)
        })
        .await
    };
    let total = tokio::time::timeout(READ_TIMEOUT, read)
        .await
        .map_err(|_| ImageSizeError::Unreadable { status: None })??;
    CACHE.put(image_digest, total);
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn digest_of(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }

    /// A registry holding exactly these manifests, counting what is asked.
    struct Registry {
        manifests: HashMap<String, Vec<u8>>,
        requests: AtomicUsize,
    }

    impl Registry {
        fn holding(manifests: &[&[u8]]) -> Self {
            Self {
                manifests: manifests
                    .iter()
                    .map(|bytes| (digest_of(bytes), bytes.to_vec()))
                    .collect(),
                requests: AtomicUsize::new(0),
            }
        }

        async fn size_of(&self, image_digest: &str) -> Result<u64, ImageSizeError> {
            compressed_layer_bytes_from(image_digest, |digest: String| async move {
                self.requests.fetch_add(1, Ordering::SeqCst);
                self.manifests
                    .get(&digest)
                    .cloned()
                    .ok_or(ImageSizeError::Unreadable { status: Some(404) })
            })
            .await
        }
    }

    fn image_manifest(layer_sizes: &[u64]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", "c".repeat(64)),
                "size": 1469
            },
            "layers": layer_sizes.iter().map(|size| serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{}", "d".repeat(64)),
                "size": size
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    fn index(entries: &[(&str, &str, &str)]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": entries.iter().map(|(digest, os, architecture)| serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest,
                "size": 1234,
                "platform": {"os": os, "architecture": architecture}
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn single_manifest_sums_its_declared_layer_sizes() {
        let manifest = image_manifest(&[30_000_000, 13_264_811]);
        let registry = Registry::holding(&[&manifest]);
        assert_eq!(
            registry.size_of(&digest_of(&manifest)).await,
            Ok(43_264_811)
        );
        assert_eq!(registry.requests.load(Ordering::SeqCst), 1);

        // No layers is a valid, empty image.
        let empty = image_manifest(&[]);
        let registry = Registry::holding(&[&empty]);
        assert_eq!(registry.size_of(&digest_of(&empty)).await, Ok(0));
    }

    #[tokio::test]
    async fn index_follows_its_first_linux_amd64_entry_by_digest() {
        let arm = image_manifest(&[900_000_000]);
        let amd = image_manifest(&[20_000_000, 5_000_000]);
        let second_amd = image_manifest(&[1]);
        let attestation = image_manifest(&[4_096]);
        let index = index(&[
            (&digest_of(&attestation), "unknown", "unknown"),
            (&digest_of(&arm), "linux", "arm64"),
            (&digest_of(&amd), "linux", "amd64"),
            (&digest_of(&second_amd), "linux", "amd64"),
        ]);
        let registry = Registry::holding(&[&index, &arm, &amd, &second_amd, &attestation]);
        assert_eq!(registry.size_of(&digest_of(&index)).await, Ok(25_000_000));
        // The index and one child: no other platform is fetched.
        assert_eq!(registry.requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn bytes_that_do_not_hash_to_the_digest_are_refused() {
        let asked_for = image_manifest(&[1_000]);
        let served = image_manifest(&[1]);
        // The registry answers the asked digest with other content.
        let registry = Registry {
            manifests: HashMap::from([(digest_of(&asked_for), served)]),
            requests: AtomicUsize::new(0),
        };
        assert_eq!(
            registry.size_of(&digest_of(&asked_for)).await,
            Err(ImageSizeError::Unreadable { status: None })
        );

        // The same holds for the child of an index.
        let child = image_manifest(&[2_000]);
        let index = index(&[(&digest_of(&child), "linux", "amd64")]);
        let registry = Registry {
            manifests: HashMap::from([
                (digest_of(&index), index.clone()),
                (digest_of(&child), image_manifest(&[2])),
            ]),
            requests: AtomicUsize::new(0),
        };
        assert_eq!(
            registry.size_of(&digest_of(&index)).await,
            Err(ImageSizeError::Unreadable { status: None })
        );
    }

    #[tokio::test]
    async fn index_without_linux_amd64_is_unsupported() {
        let arm = image_manifest(&[1_000]);
        let windows = image_manifest(&[1_000]);
        let index = index(&[
            (&digest_of(&arm), "linux", "arm64"),
            (&digest_of(&windows), "windows", "amd64"),
        ]);
        let registry = Registry::holding(&[&index, &arm, &windows]);
        assert_eq!(
            registry.size_of(&digest_of(&index)).await,
            Err(ImageSizeError::Unsupported)
        );
        assert_eq!(registry.requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn oversized_and_malformed_documents_are_unsupported() {
        // A layer list whose sum overflows saturates: it is over any bound.
        let huge = image_manifest(&[u64::MAX, 5]);
        let registry = Registry::holding(&[&huge]);
        assert_eq!(registry.size_of(&digest_of(&huge)).await, Ok(u64::MAX));

        // A manifest body over the parse cap is not sized at all.
        let mut padded = image_manifest(&[1]);
        padded.extend(std::iter::repeat_n(b' ', MAX_MANIFEST_BYTES));
        let registry = Registry::holding(&[&padded]);
        assert_eq!(
            registry.size_of(&digest_of(&padded)).await,
            Err(ImageSizeError::Unsupported)
        );

        for document in [
            &b"not json"[..],
            br#"{"schemaVersion":2}"#,
            br#"{"layers":[{"size":-1}]}"#,
            br#"{"layers":[{"size":"12"}]}"#,
            br#"{"layers":[],"manifests":[]}"#,
        ] {
            let registry = Registry::holding(&[document]);
            assert_eq!(
                registry.size_of(&digest_of(document)).await,
                Err(ImageSizeError::Unsupported),
                "{}",
                String::from_utf8_lossy(document)
            );
        }

        // An index under an index is not followed.
        let leaf = image_manifest(&[1]);
        let inner = index(&[(&digest_of(&leaf), "linux", "amd64")]);
        let outer = index(&[(&digest_of(&inner), "linux", "amd64")]);
        let registry = Registry::holding(&[&outer, &inner, &leaf]);
        assert_eq!(
            registry.size_of(&digest_of(&outer)).await,
            Err(ImageSizeError::Unsupported)
        );

        // Only sha256 digests are content this code can check.
        let registry = Registry::holding(&[&leaf]);
        assert_eq!(
            registry.size_of("sha512:abcd").await,
            Err(ImageSizeError::Unsupported)
        );
        assert_eq!(registry.requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_registry_failure_keeps_only_its_status() {
        let registry = Registry::holding(&[]);
        assert_eq!(
            registry
                .size_of(&format!("sha256:{}", "a".repeat(64)))
                .await,
            Err(ImageSizeError::Unreadable { status: Some(404) })
        );
    }

    #[test]
    fn the_cache_remembers_by_digest_and_stays_bounded() {
        // A cache of its own: the process-wide one is shared with tests
        // that give a digest a size.
        let cache = SizeCache::new();
        let digest = format!("sha256:{}", "e".repeat(64));
        assert_eq!(cache.get(&digest), None);
        cache.put(&digest, 42);
        assert_eq!(cache.get(&digest), Some(42));
        for index in 0..=CACHE_ENTRIES {
            cache.put(&format!("sha256:{index:064x}"), index as u64);
        }
        let entries = cache.sizes.lock().unwrap().as_ref().map_or(0, HashMap::len);
        assert!(entries <= CACHE_ENTRIES, "{entries}");
    }
}
