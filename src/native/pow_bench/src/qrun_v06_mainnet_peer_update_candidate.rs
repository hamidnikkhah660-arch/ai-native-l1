//! CP-01B5 candidate Mainnet peer-set transition receipt (Q6PU1).
//!
//! This verifies owner authorization for one exact peer-set digest transition. It does NOT
//! apply identity records, persist sequence state, hot-swap listeners, or authorize deployment.
use crate::{
    qrun_v06_genesis_approval_candidate::{
        QRunV06GenesisApproval, Q6GA_MAINNET_VERSION, Q6GA_SCOPE_MAINNET_NATIVE_VALUE,
    },
    qrun_v06_hybrid_auth_candidate::{
        QRunV06HybridTransactionSigner, QRUN_V06_ED25519_PUBLIC_KEY_BYTES,
    },
    v4_fat1_trust_candidate::{ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES},
};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_65::{portable, MLDSA65Signature, MLDSA65VerificationKey};
use sha2::{Digest, Sha256};
use std::fmt;

pub const Q6PU1_MAGIC: [u8; 4] = *b"Q6PU";
pub const Q6PU1_VERSION: u16 = 1;
pub const Q6PU1_DOMAIN: &[u8] = b"AIN1-QFP6-MAINNET-PEERSET-UPDATE-V1\0";
pub const Q6PU1_CORE_BYTES: usize = 8 + 32 + 32 + 8 + 32 + 32 + 32;
pub const Q6PU1_SIGNATURE_BYTES: usize = 0
    + QRUN_V06_ED25519_PUBLIC_KEY_BYTES
    + ML_DSA_65_PUBLIC_KEY_BYTES
    + 64
    + ML_DSA_65_SIGNATURE_BYTES;
pub const Q6PU1_ENCODED_BYTES: usize = Q6PU1_CORE_BYTES + Q6PU1_SIGNATURE_BYTES;
pub const Q6PU1_MAX_ENCODED_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Q6pu1Error {
    Malformed,
    UnsupportedVersion,
    NonzeroReserved,
    ZeroField(&'static str),
    ZeroSequence,
    SamePeerSetDigest,
    WrongQ6gaScope,
    WrongNetwork,
    WrongProfile,
    WrongQ6gaDigest,
    Q6gaBytesMismatch,
    WrongOwnerKeys,
    InvalidEd25519Key,
    InvalidEd25519Signature,
    InvalidMlDsa65Signature,
    SigningFailed,
}
impl fmt::Display for Q6pu1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Q6pu1Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Q6pu1Receipt {
    pub network_id: [u8; 32],
    pub profile_id: [u8; 32],
    pub sequence: u64,
    pub previous_peer_set_sha256: [u8; 32],
    pub next_peer_set_sha256: [u8; 32],
    pub q6ga_v3_sha256: [u8; 32],
    ed25519_public_key: [u8; 32],
    mldsa65_public_key: [u8; ML_DSA_65_PUBLIC_KEY_BYTES],
    ed25519_signature: [u8; 64],
    mldsa65_signature: [u8; ML_DSA_65_SIGNATURE_BYTES],
}

impl Q6pu1Receipt {
    fn encode_core(&self) -> [u8; Q6PU1_CORE_BYTES] {
        let mut out = [0u8; Q6PU1_CORE_BYTES];
        let mut c = 0;
        out[c..c + 4].copy_from_slice(&Q6PU1_MAGIC);
        c += 4;
        out[c..c + 2].copy_from_slice(&Q6PU1_VERSION.to_be_bytes());
        c += 2;
        // Two reserved bytes are canonically zero.
        c += 2;
        for field in [&self.network_id, &self.profile_id] {
            out[c..c + 32].copy_from_slice(field);
            c += 32;
        }
        out[c..c + 8].copy_from_slice(&self.sequence.to_be_bytes());
        c += 8;
        for field in [
            &self.previous_peer_set_sha256,
            &self.next_peer_set_sha256,
            &self.q6ga_v3_sha256,
        ] {
            out[c..c + 32].copy_from_slice(field);
            c += 32;
        }
        debug_assert_eq!(c, Q6PU1_CORE_BYTES);
        out
    }

    fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Q6PU1_DOMAIN);
        h.update(self.encode_core());
        h.finalize().into()
    }

    fn validate_fields(&self) -> Result<(), Q6pu1Error> {
        for (name, value) in [
            ("network_id", self.network_id.as_slice()),
            ("profile_id", self.profile_id.as_slice()),
            (
                "previous_peer_set_sha256",
                self.previous_peer_set_sha256.as_slice(),
            ),
            ("next_peer_set_sha256", self.next_peer_set_sha256.as_slice()),
            ("q6ga_v3_sha256", self.q6ga_v3_sha256.as_slice()),
            ("Ed25519 public key", self.ed25519_public_key.as_slice()),
            ("ML-DSA-65 public key", self.mldsa65_public_key.as_slice()),
        ] {
            if value.iter().all(|b| *b == 0) {
                return Err(Q6pu1Error::ZeroField(name));
            }
        }
        if self.sequence == 0 {
            return Err(Q6pu1Error::ZeroSequence);
        }
        if self.previous_peer_set_sha256 == self.next_peer_set_sha256 {
            return Err(Q6pu1Error::SamePeerSetDigest);
        }
        Ok(())
    }

    pub fn sign(
        network_id: [u8; 32],
        profile_id: [u8; 32],
        sequence: u64,
        previous_peer_set_sha256: [u8; 32],
        next_peer_set_sha256: [u8; 32],
        q6ga_v3_bytes: &[u8],
        signer: &QRunV06HybridTransactionSigner,
        q6ga: &QRunV06GenesisApproval,
    ) -> Result<Self, Q6pu1Error> {
        q6ga.verify().map_err(|_| Q6pu1Error::WrongQ6gaScope)?;
        let decoded_q6ga = QRunV06GenesisApproval::decode(q6ga_v3_bytes)
            .map_err(|_| Q6pu1Error::Q6gaBytesMismatch)?;
        if &decoded_q6ga != q6ga {
            return Err(Q6pu1Error::Q6gaBytesMismatch);
        }
        if q6ga.version_scope() != (Q6GA_MAINNET_VERSION, Q6GA_SCOPE_MAINNET_NATIVE_VALUE) {
            return Err(Q6pu1Error::WrongQ6gaScope);
        }
        if q6ga.network_id() != network_id {
            return Err(Q6pu1Error::WrongNetwork);
        }
        if q6ga.profile_id() != profile_id {
            return Err(Q6pu1Error::WrongProfile);
        }
        let q6ga_v3_sha256: [u8; 32] = Sha256::digest(q6ga_v3_bytes).into();
        let (ed, ml) = q6ga.owner_public_keys();
        if signer.ed25519_public_key() != ed || signer.mldsa65_public_key() != ml {
            return Err(Q6pu1Error::WrongOwnerKeys);
        }
        let mut receipt = Self {
            network_id,
            profile_id,
            sequence,
            previous_peer_set_sha256,
            next_peer_set_sha256,
            q6ga_v3_sha256,
            ed25519_public_key: ed,
            mldsa65_public_key: ml,
            ed25519_signature: [0; 64],
            mldsa65_signature: [0; ML_DSA_65_SIGNATURE_BYTES],
        };
        receipt.validate_fields()?;
        let envelope = signer
            .sign_digest(&receipt.signing_digest())
            .map_err(|_| Q6pu1Error::SigningFailed)?;
        if envelope.len() != 8 + Q6PU1_SIGNATURE_BYTES || &envelope[..4] != b"Q6HA" {
            return Err(Q6pu1Error::SigningFailed);
        }
        let mut cursor = 8 + 32 + ML_DSA_65_PUBLIC_KEY_BYTES;
        receipt
            .ed25519_signature
            .copy_from_slice(&envelope[cursor..cursor + 64]);
        cursor += 64;
        receipt
            .mldsa65_signature
            .copy_from_slice(&envelope[cursor..cursor + ML_DSA_65_SIGNATURE_BYTES]);
        receipt.verify_against_q6ga(q6ga, q6ga_v3_bytes)?;
        Ok(receipt)
    }

    pub fn verify_against_q6ga(
        &self,
        q6ga: &QRunV06GenesisApproval,
        q6ga_v3_bytes: &[u8],
    ) -> Result<(), Q6pu1Error> {
        self.validate_fields()?;
        q6ga.verify().map_err(|_| Q6pu1Error::WrongQ6gaScope)?;
        let decoded_q6ga = QRunV06GenesisApproval::decode(q6ga_v3_bytes)
            .map_err(|_| Q6pu1Error::Q6gaBytesMismatch)?;
        if &decoded_q6ga != q6ga {
            return Err(Q6pu1Error::Q6gaBytesMismatch);
        }
        if q6ga.version_scope() != (Q6GA_MAINNET_VERSION, Q6GA_SCOPE_MAINNET_NATIVE_VALUE) {
            return Err(Q6pu1Error::WrongQ6gaScope);
        }
        if self.network_id != q6ga.network_id() {
            return Err(Q6pu1Error::WrongNetwork);
        }
        if self.profile_id != q6ga.profile_id() {
            return Err(Q6pu1Error::WrongProfile);
        }
        let expected_q6ga: [u8; 32] = Sha256::digest(q6ga_v3_bytes).into();
        if self.q6ga_v3_sha256 != expected_q6ga {
            return Err(Q6pu1Error::Q6gaBytesMismatch);
        }
        let (ed, ml) = q6ga.owner_public_keys();
        if self.ed25519_public_key != ed || self.mldsa65_public_key != ml {
            return Err(Q6pu1Error::WrongOwnerKeys);
        }
        let key = VerifyingKey::from_bytes(&self.ed25519_public_key)
            .map_err(|_| Q6pu1Error::InvalidEd25519Key)?;
        key.verify_strict(
            &self.signing_digest(),
            &Ed25519Signature::from_bytes(&self.ed25519_signature),
        )
        .map_err(|_| Q6pu1Error::InvalidEd25519Signature)?;
        let ml_key = MLDSA65VerificationKey::new(self.mldsa65_public_key);
        let ml_sig = MLDSA65Signature::new(self.mldsa65_signature);
        portable::verify(&ml_key, &self.signing_digest(), &[], &ml_sig)
            .map_err(|_| Q6pu1Error::InvalidMlDsa65Signature)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Q6pu1Error> {
        self.validate_fields()?;
        let mut out = Vec::with_capacity(Q6PU1_ENCODED_BYTES);
        out.extend_from_slice(&self.encode_core());
        out.extend_from_slice(&self.ed25519_public_key);
        out.extend_from_slice(&self.mldsa65_public_key);
        out.extend_from_slice(&self.ed25519_signature);
        out.extend_from_slice(&self.mldsa65_signature);
        if out.len() > Q6PU1_MAX_ENCODED_BYTES {
            return Err(Q6pu1Error::Malformed);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Q6pu1Error> {
        if bytes.len() != Q6PU1_ENCODED_BYTES
            || bytes.len() > Q6PU1_MAX_ENCODED_BYTES
            || bytes.get(0..4) != Some(&Q6PU1_MAGIC)
            || u16::from_be_bytes([bytes[4], bytes[5]]) != Q6PU1_VERSION
        {
            return Err(Q6pu1Error::Malformed);
        }
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(Q6pu1Error::NonzeroReserved);
        }
        let mut c = 8usize;
        let take32 = |c: &mut usize| -> Result<[u8; 32], Q6pu1Error> {
            let end = c.checked_add(32).ok_or(Q6pu1Error::Malformed)?;
            let v = bytes
                .get(*c..end)
                .ok_or(Q6pu1Error::Malformed)?
                .try_into()
                .map_err(|_| Q6pu1Error::Malformed)?;
            *c = end;
            Ok(v)
        };
        let network_id = take32(&mut c)?;
        let profile_id = take32(&mut c)?;
        let sequence = u64::from_be_bytes(
            bytes
                .get(c..c + 8)
                .ok_or(Q6pu1Error::Malformed)?
                .try_into()
                .map_err(|_| Q6pu1Error::Malformed)?,
        );
        c += 8;
        let previous_peer_set_sha256 = take32(&mut c)?;
        let next_peer_set_sha256 = take32(&mut c)?;
        let q6ga_v3_sha256 = take32(&mut c)?;
        let ed25519_public_key = bytes
            .get(c..c + 32)
            .ok_or(Q6pu1Error::Malformed)?
            .try_into()
            .map_err(|_| Q6pu1Error::Malformed)?;
        c += 32;
        let mldsa65_public_key = bytes
            .get(c..c + ML_DSA_65_PUBLIC_KEY_BYTES)
            .ok_or(Q6pu1Error::Malformed)?
            .try_into()
            .map_err(|_| Q6pu1Error::Malformed)?;
        c += ML_DSA_65_PUBLIC_KEY_BYTES;
        let ed25519_signature = bytes
            .get(c..c + 64)
            .ok_or(Q6pu1Error::Malformed)?
            .try_into()
            .map_err(|_| Q6pu1Error::Malformed)?;
        c += 64;
        let mldsa65_signature = bytes
            .get(c..c + ML_DSA_65_SIGNATURE_BYTES)
            .ok_or(Q6pu1Error::Malformed)?
            .try_into()
            .map_err(|_| Q6pu1Error::Malformed)?;
        let receipt = Self {
            network_id,
            profile_id,
            sequence,
            previous_peer_set_sha256,
            next_peer_set_sha256,
            q6ga_v3_sha256,
            ed25519_public_key,
            mldsa65_public_key,
            ed25519_signature,
            mldsa65_signature,
        };
        receipt.validate_fields()?;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qrun_v06_genesis_descriptor_candidate::QRunV06GenesisDescriptor;

    fn fixture() -> (
        QRunV06HybridTransactionSigner,
        QRunV06GenesisApproval,
        Vec<u8>,
    ) {
        let signer = QRunV06HybridTransactionSigner::from_seeds([0x51; 32], [0x62; 32]).unwrap();
        let descriptor = QRunV06GenesisDescriptor::new(
            [0x11; 32],
            [0x22; 32],
            signer.account_id(),
            1_800_000_000,
            [0x33; 32],
            [0x44; 32],
        )
        .unwrap();
        let approval = QRunV06GenesisApproval::sign_mainnet_native(
            &descriptor,
            [0x71; 32],
            [0x72; 32],
            [0x73; 32],
            [0x74; 32],
            [0x75; 32],
            &signer,
        )
        .unwrap();
        let bytes = approval.encode().unwrap();
        (signer, approval, bytes)
    }

    #[test]
    fn q6pu1_roundtrip_and_hybrid_owner_binding_pass() {
        let (signer, q6ga, bytes) = fixture();
        let r = Q6pu1Receipt::sign(
            [0x11; 32], [0x22; 32], 1, [0x81; 32], [0x82; 32], &bytes, &signer, &q6ga,
        )
        .unwrap();
        let encoded = r.encode().unwrap();
        assert_eq!(encoded.len(), Q6PU1_ENCODED_BYTES);
        let decoded = Q6pu1Receipt::decode(&encoded).unwrap();
        decoded.verify_against_q6ga(&q6ga, &bytes).unwrap();
    }

    #[test]
    fn q6pu1_rejects_mismatched_q6ga_bytes_and_tampered_signature() {
        let (signer, q6ga, bytes) = fixture();
        let r = Q6pu1Receipt::sign(
            [0x11; 32], [0x22; 32], 1, [0x81; 32], [0x82; 32], &bytes, &signer, &q6ga,
        )
        .unwrap();
        assert_eq!(
            r.verify_against_q6ga(&q6ga, &vec![0x99; bytes.len()]),
            Err(Q6pu1Error::Q6gaBytesMismatch)
        );
        let mut encoded = r.encode().unwrap();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let tampered = Q6pu1Receipt::decode(&encoded).unwrap();
        assert_eq!(
            tampered.verify_against_q6ga(&q6ga, &bytes),
            Err(Q6pu1Error::InvalidMlDsa65Signature)
        );
    }

    #[test]
    fn q6pu1_rejects_reserved_bytes_replay_shape_and_truncation() {
        let (signer, q6ga, bytes) = fixture();
        let r = Q6pu1Receipt::sign(
            [0x11; 32], [0x22; 32], 1, [0x81; 32], [0x82; 32], &bytes, &signer, &q6ga,
        )
        .unwrap();
        let mut encoded = r.encode().unwrap();
        encoded[7] = 1;
        assert_eq!(
            Q6pu1Receipt::decode(&encoded),
            Err(Q6pu1Error::NonzeroReserved)
        );
        assert_eq!(
            Q6pu1Receipt::decode(&encoded[..encoded.len() - 1]),
            Err(Q6pu1Error::Malformed)
        );
        assert_eq!(
            Q6pu1Receipt::sign(
                [0x11; 32], [0x22; 32], 0, [0x81; 32], [0x82; 32], &bytes, &signer, &q6ga
            ),
            Err(Q6pu1Error::ZeroSequence)
        );
    }
}
