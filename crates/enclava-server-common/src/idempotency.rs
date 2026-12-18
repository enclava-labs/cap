use sha2::{Digest, Sha256};

/// Stable request fingerprint for idempotency keys. The digest is stored in
/// `idempotency_records.request_hash` and must stay comparable across
/// deployments, so the input framing (method, path, body joined by `\n`) is a
/// durable contract.
pub fn request_hash(method: &str, path: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"\n");
    hasher.update(path.as_bytes());
    hasher.update(b"\n");
    hasher.update(body);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_hash_format_is_stable() {
        assert_eq!(
            request_hash("POST", "/api/keys", b"{}"),
            "e9463e95197eaedd94c3c5356b1afdf944201c74f86d461ef9a073da3b383430"
        );
    }
}
