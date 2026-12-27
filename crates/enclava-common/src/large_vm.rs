//! The approval of a second, larger confidential VM in a platform release.
//!
//! Every vCPU is part of the SNP launch measurement, so a second VM size is a
//! second measurement. It is not a field of the signed release payload: a
//! shipped CLI rebuilds the signed bytes from the fields it knows, so a new
//! payload field would fail its signature check on every deploy. The approval
//! sits beside the payload in the envelope, signed by the same root, and its
//! signature covers the hash of the payload's signed bytes. It is therefore
//! valid with exactly one release, and a client that does not know it goes on
//! deploying apps that fit the standard VM.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonical::ce_v1_bytes;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LargeVmApprovalError {
    #[error("large_vm.{0}")]
    Field(&'static str),
    #[error("large_vm signature does not verify against the release root for this release")]
    BadSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeVmApproval {
    pub vcpus: u64,
    /// First 32 bytes of the launch measurement, hex: the width of the
    /// payload's own `expected_firmware_measurement`.
    pub expected_firmware_measurement: String,
    /// Ed25519 signature by the release root over [`Self::signed_bytes`], hex.
    pub signature: String,
}

impl LargeVmApproval {
    /// The bytes the release root signs. `release` is the signed form of the
    /// payload this approval belongs to.
    pub fn signed_bytes(release: &[u8], vcpus: u64, measurement: &[u8; 32]) -> Vec<u8> {
        ce_v1_bytes(&[
            ("purpose", b"enclava-platform-release-large-vm-v1"),
            ("platform_release_sha256", &Sha256::digest(release)),
            ("vcpus", vcpus.to_string().as_bytes()),
            ("expected_firmware_measurement", measurement),
        ])
    }

    /// The approved measurement, once its signature by `root` is checked for
    /// this release. `None` when the approval is for a vCPU count other than
    /// `rendered_vcpus`: this build cannot size a pod for it.
    pub fn verify(
        &self,
        release: &[u8],
        standard_measurement: &[u8; 32],
        root: &[u8; 32],
        rendered_vcpus: u64,
    ) -> Result<Option<[u8; 32]>, LargeVmApprovalError> {
        let mut measurement = [0u8; 32];
        hex::decode_to_slice(&self.expected_firmware_measurement, &mut measurement).map_err(
            |_| LargeVmApprovalError::Field("expected_firmware_measurement is not 32 bytes of hex"),
        )?;
        let mut signature = [0u8; 64];
        hex::decode_to_slice(&self.signature, &mut signature)
            .map_err(|_| LargeVmApprovalError::Field("signature is not 64 bytes of hex"))?;
        VerifyingKey::from_bytes(root)
            .and_then(|root| {
                root.verify(
                    &Self::signed_bytes(release, self.vcpus, &measurement),
                    &Signature::from_bytes(&signature),
                )
            })
            .map_err(|_| LargeVmApprovalError::BadSignature)?;
        if measurement == *standard_measurement {
            return Err(LargeVmApprovalError::Field(
                "expected_firmware_measurement repeats the standard VM's measurement",
            ));
        }
        Ok((self.vcpus == rendered_vcpus).then_some(measurement))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const STANDARD: [u8; 32] = [4; 32];
    const LARGE: [u8; 32] = [8; 32];

    fn root() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn approval(release: &[u8], vcpus: u64, measurement: [u8; 32]) -> LargeVmApproval {
        let message = LargeVmApproval::signed_bytes(release, vcpus, &measurement);
        LargeVmApproval {
            vcpus,
            expected_firmware_measurement: hex::encode(measurement),
            signature: hex::encode(root().sign(&message).to_bytes()),
        }
    }

    fn verify(
        approval: &LargeVmApproval,
        release: &[u8],
    ) -> Result<Option<[u8; 32]>, LargeVmApprovalError> {
        approval.verify(release, &STANDARD, root().verifying_key().as_bytes(), 8)
    }

    #[test]
    fn approval_is_valid_for_its_own_release_only() {
        let signed = approval(b"release", 8, LARGE);
        assert_eq!(verify(&signed, b"release"), Ok(Some(LARGE)));
        assert_eq!(
            verify(&signed, b"another release"),
            Err(LargeVmApprovalError::BadSignature)
        );
        assert_eq!(
            signed.verify(
                b"release",
                &STANDARD,
                SigningKey::from_bytes(&[6; 32]).verifying_key().as_bytes(),
                8
            ),
            Err(LargeVmApprovalError::BadSignature)
        );
    }

    #[test]
    fn changed_values_are_refused() {
        let signed = approval(b"release", 8, LARGE);
        let mut other_count = signed.clone();
        other_count.vcpus = 16;
        let mut other_measurement = signed.clone();
        other_measurement.expected_firmware_measurement = hex::encode([9; 32]);
        for changed in [other_count, other_measurement] {
            assert_eq!(
                verify(&changed, b"release"),
                Err(LargeVmApprovalError::BadSignature)
            );
        }
        let mut full_width = signed.clone();
        full_width.expected_firmware_measurement = hex::encode([8; 48]);
        let mut no_signature = signed;
        no_signature.signature = String::new();
        for malformed in [full_width, no_signature] {
            assert!(matches!(
                verify(&malformed, b"release"),
                Err(LargeVmApprovalError::Field(_))
            ));
        }
    }

    #[test]
    fn a_count_this_build_cannot_render_approves_nothing() {
        assert_eq!(
            verify(&approval(b"release", 16, LARGE), b"release"),
            Ok(None)
        );
    }

    #[test]
    fn the_standard_measurement_is_not_a_second_one() {
        assert!(matches!(
            verify(&approval(b"release", 8, STANDARD), b"release"),
            Err(LargeVmApprovalError::Field(_))
        ));
    }
}
