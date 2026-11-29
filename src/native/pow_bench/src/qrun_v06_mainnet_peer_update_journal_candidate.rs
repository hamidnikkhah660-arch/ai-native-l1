//! CP-01B6 candidate durable journal for Q6PU1 Mainnet peer-set transitions.
//!
//! This module persists a bounded PREPARED -> IDENTITIES_APPLIED -> PEER_SET_PUBLISHED
//! -> COMMITTED state machine. It now verifies Q6GA v3 against exact Q6GD/Q6CP/Q6PN,
//! Genesis snapshot and Peer Set bytes, and applies the NIG1 lifecycle bundle through
//! the authorized identity-store adapter. It is still not wired to live Supervisor,
//! outbound DNS selection, inbound Noise admission or active-session rotation.
use crate::{
    identity_generation_store::IdentityGenerationStateStore,
    qrun_v06_genesis_approval_candidate::QRunV06GenesisApproval,
    qrun_v06_genesis_descriptor_candidate::QRunV06GenesisDescriptor,
    qrun_v06_mainnet_peer_update_candidate::{Q6pu1Receipt, Q6PU1_MAX_ENCODED_BYTES},
    qrun_v06_peer_endpoint_candidate::{
        parse_mainnet_peer_set, persist_mainnet_peer_identity_lifecycle_authorized,
        validate_mainnet_dns_peer_set,
    },
    qrun_v06_peer_session_revocation_candidate::QRunV06PeerSessionRevocationRegistry,
    qrun_v06_peer_set_snapshot_candidate::{QRunV06PeerSetSnapshot, QRunV06PeerSetSnapshotStore},
    snapshot_store::{atomic_write_bytes_with_hook, SnapshotStoreError, SnapshotWriterLock},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 4] = b"Q6PJ";
const VERSION: u16 = 1;
const FIXED_HEADER_BYTES: usize = 4 + 2 + 2 + 32 + 32 + 8 + 32 + 1;
const CHECKSUM_BYTES: usize = 32;
pub const MAX_Q6PU1_JOURNAL_BYTES: usize = 1024 * 1024;
pub const MAX_Q6PU1_JOURNAL_PEER_SET_BYTES: usize = 256 * 1024;
pub const MAX_Q6PU1_JOURNAL_Q6GA_BYTES: usize = 32 * 1024;
pub const MAX_Q6PU1_JOURNAL_IDENTITY_BUNDLE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Q6pu1JournalError {
    Io,
    Storage,
    InvalidPath,
    StateMissing,
    AlreadyInitialized,
    Locked,
    Malformed,
    Checksum,
    WrongNetwork,
    WrongProfile,
    ZeroInitialDigest,
    PendingExists,
    NoPending,
    WrongSequence,
    SequenceOverflow,
    WrongPredecessor,
    WrongPeerSetDigest,
    WrongObservedPublishedDigest,
    InvalidQ6pu1,
    InvalidQ6ga,
    InvalidPeerSet,
    IdentityBundleMismatch,
    Oversize,
    InvalidPhase,
    PeerSetPublication,
    SessionRetirement,
}

impl std::fmt::Display for Q6pu1JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Q6pu1JournalError {}

impl From<io::Error> for Q6pu1JournalError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}
impl From<SnapshotStoreError> for Q6pu1JournalError {
    fn from(error: SnapshotStoreError) -> Self {
        match error {
            SnapshotStoreError::WriterLockBusy(_) => Self::Locked,
            SnapshotStoreError::InvalidPath => Self::InvalidPath,
            _ => Self::Storage,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Q6pu1JournalPhase {
    Idle = 0,
    Prepared = 1,
    IdentitiesApplied = 2,
    PeerSetPublished = 3,
}

impl TryFrom<u8> for Q6pu1JournalPhase {
    type Error = Q6pu1JournalError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Idle),
            1 => Ok(Self::Prepared),
            2 => Ok(Self::IdentitiesApplied),
            3 => Ok(Self::PeerSetPublished),
            _ => Err(Q6pu1JournalError::InvalidPhase),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Q6pu1RecoveryAction {
    NoPendingUpdate,
    ApplyIdentityBundle,
    PublishOrConfirmPeerSet,
    CommitPublishedPeerSet,
}

/// Build the exact canonical identity bundle embedded in a validated Mainnet Peer Set v2.
/// Each entry is operator_id (u8 length) followed by the exact issuer-signed NPI1 envelope
/// (u16 length). NRT1 rotation bytes are inside that envelope.
pub fn canonical_identity_bundle_from_peer_set(
    peer_set_bytes: &[u8],
) -> Result<Vec<u8>, Q6pu1JournalError> {
    let peers =
        parse_mainnet_peer_set(peer_set_bytes).map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
    validate_mainnet_dns_peer_set(&peers).map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
    encode_identity_bundle_from_peers(&peers)
}

fn encode_identity_bundle_from_peers(
    peers: &[crate::qrun_v06_peer_endpoint_candidate::QRunV06DnsPinnedBootstrapPeer],
) -> Result<Vec<u8>, Q6pu1JournalError> {
    if peers.len() < 2 || peers.len() > 64 {
        return Err(Q6pu1JournalError::InvalidPeerSet);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"Q6IB");
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(peers.len() as u16).to_be_bytes());
    for peer in peers {
        let operator = peer.operator_id.as_bytes();
        let envelope = &peer.identity_envelope;
        if operator.is_empty()
            || operator.len() > 64
            || envelope.is_empty()
            || envelope.len() > u16::MAX as usize
        {
            return Err(Q6pu1JournalError::InvalidPeerSet);
        }
        out.push(operator.len() as u8);
        out.extend_from_slice(operator);
        out.extend_from_slice(&(envelope.len() as u16).to_be_bytes());
        out.extend_from_slice(envelope);
    }
    if out.len() > MAX_Q6PU1_JOURNAL_IDENTITY_BUNDLE_BYTES {
        return Err(Q6pu1JournalError::Oversize);
    }
    Ok(out)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Q6pu1PendingUpdate {
    pub sequence: u64,
    pub previous_peer_set_sha256: [u8; 32],
    pub next_peer_set_sha256: [u8; 32],
    pub receipt_bytes: Vec<u8>,
    pub q6ga_v3_bytes: Vec<u8>,
    pub peer_set_bytes: Vec<u8>,
    pub identity_bundle_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalState {
    network_id: [u8; 32],
    profile_id: [u8; 32],
    active_sequence: u64,
    active_peer_set_sha256: [u8; 32],
    phase: Q6pu1JournalPhase,
    pending: Option<Q6pu1PendingUpdate>,
}

impl JournalState {
    fn initial(
        network_id: [u8; 32],
        profile_id: [u8; 32],
        active_sequence: u64,
        active_peer_set_sha256: [u8; 32],
    ) -> Self {
        Self {
            network_id,
            profile_id,
            active_sequence,
            active_peer_set_sha256,
            phase: Q6pu1JournalPhase::Idle,
            pending: None,
        }
    }

    fn validate(&self) -> Result<(), Q6pu1JournalError> {
        if self.network_id == [0; 32]
            || self.profile_id == [0; 32]
            || self.active_peer_set_sha256 == [0; 32]
        {
            return Err(Q6pu1JournalError::Malformed);
        }
        match (&self.phase, &self.pending) {
            (Q6pu1JournalPhase::Idle, None) => Ok(()),
            (Q6pu1JournalPhase::Idle, Some(_)) | (_, None) => Err(Q6pu1JournalError::Malformed),
            (_, Some(pending)) => {
                if self.active_sequence.checked_add(1) != Some(pending.sequence)
                    || pending.previous_peer_set_sha256 != self.active_peer_set_sha256
                    || pending.previous_peer_set_sha256 == pending.next_peer_set_sha256
                    || pending.receipt_bytes.is_empty()
                    || pending.q6ga_v3_bytes.is_empty()
                    || pending.peer_set_bytes.is_empty()
                    || pending.identity_bundle_bytes.is_empty()
                    || pending.receipt_bytes.len() > Q6PU1_MAX_ENCODED_BYTES
                    || pending.q6ga_v3_bytes.len() > MAX_Q6PU1_JOURNAL_Q6GA_BYTES
                    || pending.peer_set_bytes.len() > MAX_Q6PU1_JOURNAL_PEER_SET_BYTES
                    || pending.identity_bundle_bytes.len() > MAX_Q6PU1_JOURNAL_IDENTITY_BUNDLE_BYTES
                {
                    return Err(Q6pu1JournalError::Malformed);
                }
                let receipt = Q6pu1Receipt::decode(&pending.receipt_bytes)
                    .map_err(|_| Q6pu1JournalError::InvalidQ6pu1)?;
                let q6ga = QRunV06GenesisApproval::decode(&pending.q6ga_v3_bytes)
                    .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
                receipt
                    .verify_against_q6ga(&q6ga, &pending.q6ga_v3_bytes)
                    .map_err(|_| Q6pu1JournalError::InvalidQ6pu1)?;
                if receipt.network_id != self.network_id {
                    return Err(Q6pu1JournalError::WrongNetwork);
                }
                if receipt.profile_id != self.profile_id {
                    return Err(Q6pu1JournalError::WrongProfile);
                }
                if receipt.sequence != pending.sequence
                    || receipt.previous_peer_set_sha256 != pending.previous_peer_set_sha256
                    || receipt.next_peer_set_sha256 != pending.next_peer_set_sha256
                {
                    return Err(Q6pu1JournalError::Malformed);
                }
                let peer_digest: [u8; 32] = Sha256::digest(&pending.peer_set_bytes).into();
                if peer_digest != pending.next_peer_set_sha256 {
                    return Err(Q6pu1JournalError::WrongPeerSetDigest);
                }

                let peers = parse_mainnet_peer_set(&pending.peer_set_bytes)
                    .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
                validate_mainnet_dns_peer_set(&peers)
                    .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
                if peers.iter().any(|peer| peer.network_id != self.network_id) {
                    return Err(Q6pu1JournalError::WrongNetwork);
                }
                if encode_identity_bundle_from_peers(&peers)? != pending.identity_bundle_bytes {
                    return Err(Q6pu1JournalError::IdentityBundleMismatch);
                }
                Ok(())
            }
        }
    }

    fn encode(&self) -> Result<Vec<u8>, Q6pu1JournalError> {
        self.validate()?;
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.profile_id);
        out.extend_from_slice(&self.active_sequence.to_be_bytes());
        out.extend_from_slice(&self.active_peer_set_sha256);
        out.push(self.phase as u8);
        if let Some(pending) = &self.pending {
            out.extend_from_slice(&pending.sequence.to_be_bytes());
            out.extend_from_slice(&pending.previous_peer_set_sha256);
            out.extend_from_slice(&pending.next_peer_set_sha256);
            for length in [
                pending.receipt_bytes.len(),
                pending.q6ga_v3_bytes.len(),
                pending.peer_set_bytes.len(),
                pending.identity_bundle_bytes.len(),
            ] {
                let length = u32::try_from(length).map_err(|_| Q6pu1JournalError::Oversize)?;
                out.extend_from_slice(&length.to_be_bytes());
            }
            out.extend_from_slice(&pending.receipt_bytes);
            out.extend_from_slice(&pending.q6ga_v3_bytes);
            out.extend_from_slice(&pending.peer_set_bytes);
            out.extend_from_slice(&pending.identity_bundle_bytes);
        }
        if out
            .len()
            .checked_add(CHECKSUM_BYTES)
            .is_none_or(|n| n > MAX_Q6PU1_JOURNAL_BYTES)
        {
            return Err(Q6pu1JournalError::Oversize);
        }
        let checksum: [u8; 32] = Sha256::digest(&out).into();
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Q6pu1JournalError> {
        if bytes.len() < FIXED_HEADER_BYTES + CHECKSUM_BYTES
            || bytes.len() > MAX_Q6PU1_JOURNAL_BYTES
            || &bytes[..4] != MAGIC
            || u16::from_be_bytes(bytes[4..6].try_into().unwrap()) != VERSION
            || bytes[6] != 0
            || bytes[7] != 0
        {
            return Err(Q6pu1JournalError::Malformed);
        }
        let payload_end = bytes.len() - CHECKSUM_BYTES;
        let expected_checksum: [u8; 32] = Sha256::digest(&bytes[..payload_end]).into();
        if bytes[payload_end..] != expected_checksum {
            return Err(Q6pu1JournalError::Checksum);
        }
        let mut cursor = 8usize;
        let network_id = take32(bytes, &mut cursor, payload_end)?;
        let profile_id = take32(bytes, &mut cursor, payload_end)?;
        let active_sequence = take_u64(bytes, &mut cursor, payload_end)?;
        let active_peer_set_sha256 = take32(bytes, &mut cursor, payload_end)?;
        let phase = Q6pu1JournalPhase::try_from(take_u8(bytes, &mut cursor, payload_end)?)?;
        let pending = if phase == Q6pu1JournalPhase::Idle {
            None
        } else {
            let sequence = take_u64(bytes, &mut cursor, payload_end)?;
            let previous_peer_set_sha256 = take32(bytes, &mut cursor, payload_end)?;
            let next_peer_set_sha256 = take32(bytes, &mut cursor, payload_end)?;
            let receipt_len = take_u32(bytes, &mut cursor, payload_end)? as usize;
            let q6ga_len = take_u32(bytes, &mut cursor, payload_end)? as usize;
            let peer_set_len = take_u32(bytes, &mut cursor, payload_end)? as usize;
            let identity_bundle_len = take_u32(bytes, &mut cursor, payload_end)? as usize;
            if receipt_len == 0
                || receipt_len > Q6PU1_MAX_ENCODED_BYTES
                || q6ga_len == 0
                || q6ga_len > MAX_Q6PU1_JOURNAL_Q6GA_BYTES
                || peer_set_len == 0
                || peer_set_len > MAX_Q6PU1_JOURNAL_PEER_SET_BYTES
                || identity_bundle_len == 0
                || identity_bundle_len > MAX_Q6PU1_JOURNAL_IDENTITY_BUNDLE_BYTES
            {
                return Err(Q6pu1JournalError::Oversize);
            }
            Some(Q6pu1PendingUpdate {
                sequence,
                previous_peer_set_sha256,
                next_peer_set_sha256,
                receipt_bytes: take_vec(bytes, &mut cursor, payload_end, receipt_len)?,
                q6ga_v3_bytes: take_vec(bytes, &mut cursor, payload_end, q6ga_len)?,
                peer_set_bytes: take_vec(bytes, &mut cursor, payload_end, peer_set_len)?,
                identity_bundle_bytes: take_vec(
                    bytes,
                    &mut cursor,
                    payload_end,
                    identity_bundle_len,
                )?,
            })
        };
        if cursor != payload_end {
            return Err(Q6pu1JournalError::Malformed);
        }
        let state = Self {
            network_id,
            profile_id,
            active_sequence,
            active_peer_set_sha256,
            phase,
            pending,
        };
        state.validate()?;
        Ok(state)
    }
}

fn take_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    end: usize,
    length: usize,
) -> Result<&'a [u8], Q6pu1JournalError> {
    let next = cursor
        .checked_add(length)
        .ok_or(Q6pu1JournalError::Malformed)?;
    if next > end {
        return Err(Q6pu1JournalError::Malformed);
    }
    let value = &bytes[*cursor..next];
    *cursor = next;
    Ok(value)
}
fn take_u8(bytes: &[u8], cursor: &mut usize, end: usize) -> Result<u8, Q6pu1JournalError> {
    Ok(take_slice(bytes, cursor, end, 1)?[0])
}
fn take_u32(bytes: &[u8], cursor: &mut usize, end: usize) -> Result<u32, Q6pu1JournalError> {
    Ok(u32::from_be_bytes(
        take_slice(bytes, cursor, end, 4)?.try_into().unwrap(),
    ))
}
fn take_u64(bytes: &[u8], cursor: &mut usize, end: usize) -> Result<u64, Q6pu1JournalError> {
    Ok(u64::from_be_bytes(
        take_slice(bytes, cursor, end, 8)?.try_into().unwrap(),
    ))
}
fn take32(bytes: &[u8], cursor: &mut usize, end: usize) -> Result<[u8; 32], Q6pu1JournalError> {
    Ok(take_slice(bytes, cursor, end, 32)?.try_into().unwrap())
}
fn take_vec(
    bytes: &[u8],
    cursor: &mut usize,
    end: usize,
    length: usize,
) -> Result<Vec<u8>, Q6pu1JournalError> {
    Ok(take_slice(bytes, cursor, end, length)?.to_vec())
}

pub struct Q6pu1Journal {
    path: PathBuf,
    _writer_lock: SnapshotWriterLock,
    state: JournalState,
}

impl Q6pu1Journal {
    /// Open an existing journal. Missing state is an error, never an implicit reset.
    /// The caller must protect the parent directory and retain an independent anti-rollback
    /// anchor/backup; a local checksum is not protection against deletion or directory rollback.
    pub fn open(
        path: impl AsRef<Path>,
        network_id: [u8; 32],
        profile_id: [u8; 32],
    ) -> Result<Self, Q6pu1JournalError> {
        let path = path.as_ref().to_path_buf();
        if network_id == [0; 32] || profile_id == [0; 32] {
            return Err(Q6pu1JournalError::Malformed);
        }
        let writer_lock = SnapshotWriterLock::acquire(&path)?;
        let bytes = read_bounded_state(&path)?.ok_or(Q6pu1JournalError::StateMissing)?;
        let state = JournalState::decode(&bytes)?;
        if state.network_id != network_id {
            return Err(Q6pu1JournalError::WrongNetwork);
        }
        if state.profile_id != profile_id {
            return Err(Q6pu1JournalError::WrongProfile);
        }
        Ok(Self {
            path,
            _writer_lock: writer_lock,
            state,
        })
    }

    /// Explicit one-time bootstrap only. Normal startup must use open(), which fails closed
    /// if the journal has disappeared. This does not create an external anti-rollback anchor.
    pub fn initialize(
        path: impl AsRef<Path>,
        network_id: [u8; 32],
        profile_id: [u8; 32],
        initial_sequence: u64,
        initial_peer_set_sha256: [u8; 32],
    ) -> Result<Self, Q6pu1JournalError> {
        let path = path.as_ref().to_path_buf();
        if network_id == [0; 32] || profile_id == [0; 32] {
            return Err(Q6pu1JournalError::Malformed);
        }
        if initial_peer_set_sha256 == [0; 32] {
            return Err(Q6pu1JournalError::ZeroInitialDigest);
        }
        let writer_lock = SnapshotWriterLock::acquire(&path)?;
        if read_bounded_state(&path)?.is_some() {
            return Err(Q6pu1JournalError::AlreadyInitialized);
        }
        let state = JournalState::initial(
            network_id,
            profile_id,
            initial_sequence,
            initial_peer_set_sha256,
        );
        persist_state(&path, &state)?;
        Ok(Self {
            path,
            _writer_lock: writer_lock,
            state,
        })
    }

    pub fn active_binding(&self) -> (u64, [u8; 32]) {
        (
            self.state.active_sequence,
            self.state.active_peer_set_sha256,
        )
    }

    pub fn phase(&self) -> Q6pu1JournalPhase {
        self.state.phase
    }

    pub fn pending_update(&self) -> Option<&Q6pu1PendingUpdate> {
        self.state.pending.as_ref()
    }

    pub fn recovery_action(&self) -> Q6pu1RecoveryAction {
        match self.state.phase {
            Q6pu1JournalPhase::Idle => Q6pu1RecoveryAction::NoPendingUpdate,
            Q6pu1JournalPhase::Prepared => Q6pu1RecoveryAction::ApplyIdentityBundle,
            Q6pu1JournalPhase::IdentitiesApplied => Q6pu1RecoveryAction::PublishOrConfirmPeerSet,
            Q6pu1JournalPhase::PeerSetPublished => Q6pu1RecoveryAction::CommitPublishedPeerSet,
        }
    }

    /// Verify the complete owner-authorized Mainnet binding before writing PREPARED.
    /// The exact Q6GD/Q6CP/Q6PN/Genesis/Peer Set byte streams are hashed here; callers
    /// cannot substitute precomputed hashes or a Public Testnet approval.
    pub fn prepare_authorized_mainnet(
        &mut self,
        receipt_bytes: &[u8],
        q6ga_v3_bytes: &[u8],
        q6gd_bytes: &[u8],
        q6cp_bytes: &[u8],
        q6pn_bytes: &[u8],
        genesis_snapshot_bytes: &[u8],
        peer_set_bytes: &[u8],
    ) -> Result<(), Q6pu1JournalError> {
        if peer_set_bytes.len() > MAX_Q6PU1_JOURNAL_PEER_SET_BYTES {
            return Err(Q6pu1JournalError::Oversize);
        }
        let descriptor = QRunV06GenesisDescriptor::decode(q6gd_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let q6ga = QRunV06GenesisApproval::decode(q6ga_v3_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let q6gd_sha256: [u8; 32] = Sha256::digest(q6gd_bytes).into();
        let q6cp_sha256: [u8; 32] = Sha256::digest(q6cp_bytes).into();
        let q6pn_sha256: [u8; 32] = Sha256::digest(q6pn_bytes).into();
        let genesis_snapshot_sha256: [u8; 32] = Sha256::digest(genesis_snapshot_bytes).into();
        let peer_set_sha256: [u8; 32] = Sha256::digest(peer_set_bytes).into();
        q6ga.verify_mainnet_native_bindings(
            &descriptor,
            &q6gd_sha256,
            &q6cp_sha256,
            &q6pn_sha256,
            &genesis_snapshot_sha256,
            &peer_set_sha256,
        )
        .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;

        let peers = parse_mainnet_peer_set(peer_set_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        validate_mainnet_dns_peer_set(&peers).map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        let identity_bundle_bytes = encode_identity_bundle_from_peers(&peers)?;

        self.prepare(
            receipt_bytes,
            q6ga_v3_bytes,
            peer_set_bytes,
            &identity_bundle_bytes,
        )
    }

    /// Re-verify Q6GA v3 against the exact release artifacts on every apply/recovery,
    /// then preflight and persist all NIG1 transitions. The journal advances only after
    /// the lifecycle adapter has read back every exact generation/digest/state binding.
    /// Re-running from PREPARED or IDENTITIES_APPLIED is idempotent after partial I/O failure.
    pub fn apply_pending_mainnet_identity_lifecycle(
        &mut self,
        q6gd_bytes: &[u8],
        q6cp_bytes: &[u8],
        q6pn_bytes: &[u8],
        genesis_snapshot_bytes: &[u8],
        state_directory: &Path,
        epoch: u64,
    ) -> Result<Vec<IdentityGenerationStateStore>, Q6pu1JournalError> {
        if !matches!(
            self.state.phase,
            Q6pu1JournalPhase::Prepared | Q6pu1JournalPhase::IdentitiesApplied
        ) {
            return Err(Q6pu1JournalError::InvalidPhase);
        }
        let pending = self
            .state
            .pending
            .clone()
            .ok_or(Q6pu1JournalError::NoPending)?;
        let descriptor = QRunV06GenesisDescriptor::decode(q6gd_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let q6ga = QRunV06GenesisApproval::decode(&pending.q6ga_v3_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let q6gd_sha256: [u8; 32] = Sha256::digest(q6gd_bytes).into();
        let q6cp_sha256: [u8; 32] = Sha256::digest(q6cp_bytes).into();
        let q6pn_sha256: [u8; 32] = Sha256::digest(q6pn_bytes).into();
        let genesis_snapshot_sha256: [u8; 32] = Sha256::digest(genesis_snapshot_bytes).into();
        q6ga.verify_mainnet_native_bindings(
            &descriptor,
            &q6gd_sha256,
            &q6cp_sha256,
            &q6pn_sha256,
            &genesis_snapshot_sha256,
            &pending.next_peer_set_sha256,
        )
        .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;

        let mut peers = parse_mainnet_peer_set(&pending.peer_set_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        validate_mainnet_dns_peer_set(&peers).map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        if encode_identity_bundle_from_peers(&peers)? != pending.identity_bundle_bytes {
            return Err(Q6pu1JournalError::IdentityBundleMismatch);
        }
        let stores = persist_mainnet_peer_identity_lifecycle_authorized(
            &mut peers,
            &pending.peer_set_bytes,
            &q6ga,
            &descriptor,
            &q6gd_sha256,
            &q6cp_sha256,
            &q6pn_sha256,
            &genesis_snapshot_sha256,
            state_directory,
            epoch,
        )
        .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;

        // This is the first point at which the state machine may acknowledge NIG1.
        self.mark_identities_applied(pending.sequence)?;
        Ok(stores)
    }

    /// Atomically swap the shared immutable peer-set snapshot after NIG1 identity application.
    /// Both inbound admission and outbound DNS selection must consume this same store. This
    /// method deliberately does NOT advance the journal to PEER_SET_PUBLISHED: the supervisor
    /// adapter must first read back the exact sequence/digest from both runtime consumers.
    pub fn publish_pending_mainnet_peer_set_snapshot(
        &self,
        snapshot_store: &QRunV06PeerSetSnapshotStore,
        q6gd_bytes: &[u8],
        q6cp_bytes: &[u8],
        q6pn_bytes: &[u8],
        genesis_snapshot_bytes: &[u8],
    ) -> Result<std::sync::Arc<QRunV06PeerSetSnapshot>, Q6pu1JournalError> {
        if !matches!(
            self.state.phase,
            Q6pu1JournalPhase::IdentitiesApplied | Q6pu1JournalPhase::PeerSetPublished
        ) {
            return Err(Q6pu1JournalError::InvalidPhase);
        }
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or(Q6pu1JournalError::NoPending)?;
        let descriptor = QRunV06GenesisDescriptor::decode(q6gd_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let q6ga = QRunV06GenesisApproval::decode(&pending.q6ga_v3_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let q6gd_sha256: [u8; 32] = Sha256::digest(q6gd_bytes).into();
        let q6cp_sha256: [u8; 32] = Sha256::digest(q6cp_bytes).into();
        let q6pn_sha256: [u8; 32] = Sha256::digest(q6pn_bytes).into();
        let genesis_snapshot_sha256: [u8; 32] = Sha256::digest(genesis_snapshot_bytes).into();
        q6ga.verify_mainnet_native_bindings(
            &descriptor,
            &q6gd_sha256,
            &q6cp_sha256,
            &q6pn_sha256,
            &genesis_snapshot_sha256,
            &pending.next_peer_set_sha256,
        )
        .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        let receipt = Q6pu1Receipt::decode(&pending.receipt_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6pu1)?;
        receipt
            .verify_against_q6ga(&q6ga, &pending.q6ga_v3_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6pu1)?;
        if receipt.network_id != self.state.network_id
            || receipt.profile_id != self.state.profile_id
            || receipt.sequence != pending.sequence
            || receipt.previous_peer_set_sha256 != pending.previous_peer_set_sha256
            || receipt.next_peer_set_sha256 != pending.next_peer_set_sha256
        {
            return Err(Q6pu1JournalError::InvalidQ6pu1);
        }
        let peers = parse_mainnet_peer_set(&pending.peer_set_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        validate_mainnet_dns_peer_set(&peers).map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        if encode_identity_bundle_from_peers(&peers)? != pending.identity_bundle_bytes {
            return Err(Q6pu1JournalError::IdentityBundleMismatch);
        }
        let current_snapshot = snapshot_store
            .load()
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?;
        if current_snapshot.network_id() != self.state.network_id {
            return Err(Q6pu1JournalError::WrongNetwork);
        }
        if current_snapshot.profile_id() != self.state.profile_id {
            return Err(Q6pu1JournalError::WrongProfile);
        }
        let published = snapshot_store
            .publish_next(
                pending.sequence.saturating_sub(1),
                pending.previous_peer_set_sha256,
                pending.sequence,
                pending.next_peer_set_sha256,
                &pending.peer_set_bytes,
            )
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?;
        if published.sequence() != pending.sequence
            || published.digest() != pending.next_peer_set_sha256
        {
            return Err(Q6pu1JournalError::PeerSetPublication);
        }
        Ok(published)
    }

    /// Publish the new authenticated admission set, then cancel every session whose Noise key
    /// was removed. This is deliberately non-terminal: only a separately verified issuer-signed
    /// REVOKED NIG1 record may call `revoke_peer`. If cancellation fails after publication, the
    /// caller must fail-stop the node; a process restart drops all remaining transport sessions.
    pub fn publish_pending_mainnet_peer_set_snapshot_and_cancel_removed_sessions(
        &self,
        snapshot_store: &QRunV06PeerSetSnapshotStore,
        session_registry: &QRunV06PeerSessionRevocationRegistry,
        q6gd_bytes: &[u8],
        q6cp_bytes: &[u8],
        q6pn_bytes: &[u8],
        genesis_snapshot_bytes: &[u8],
    ) -> Result<(std::sync::Arc<QRunV06PeerSetSnapshot>, usize), Q6pu1JournalError> {
        let previous = snapshot_store
            .load()
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?;
        let previous_keys: std::collections::HashSet<[u8; 32]> =
            previous.inbound_noise_keys().into_iter().collect();
        let published = self.publish_pending_mainnet_peer_set_snapshot(
            snapshot_store,
            q6gd_bytes,
            q6cp_bytes,
            q6pn_bytes,
            genesis_snapshot_bytes,
        )?;
        let next_keys: std::collections::HashSet<[u8; 32]> =
            published.inbound_noise_keys().into_iter().collect();
        let mut cancelled_sessions = 0usize;
        for removed_key in previous_keys.difference(&next_keys) {
            cancelled_sessions = cancelled_sessions
                .checked_add(
                    session_registry
                        .cancel_active_sessions(*removed_key)
                        .map_err(|_| Q6pu1JournalError::SessionRetirement)?,
                )
                .ok_or(Q6pu1JournalError::SessionRetirement)?;
        }
        Ok((published, cancelled_sessions))
    }

    /// Internal lower-level persistence step. Public callers must use
    /// prepare_authorized_mainnet so the complete signed Mainnet bindings are enforced.
    fn prepare(
        &mut self,
        receipt_bytes: &[u8],
        q6ga_v3_bytes: &[u8],
        peer_set_bytes: &[u8],
        identity_bundle_bytes: &[u8],
    ) -> Result<(), Q6pu1JournalError> {
        if self.state.phase != Q6pu1JournalPhase::Idle {
            return Err(Q6pu1JournalError::PendingExists);
        }
        if receipt_bytes.is_empty()
            || receipt_bytes.len() > Q6PU1_MAX_ENCODED_BYTES
            || q6ga_v3_bytes.is_empty()
            || q6ga_v3_bytes.len() > MAX_Q6PU1_JOURNAL_Q6GA_BYTES
            || peer_set_bytes.is_empty()
            || peer_set_bytes.len() > MAX_Q6PU1_JOURNAL_PEER_SET_BYTES
            || identity_bundle_bytes.is_empty()
            || identity_bundle_bytes.len() > MAX_Q6PU1_JOURNAL_IDENTITY_BUNDLE_BYTES
        {
            return Err(Q6pu1JournalError::Oversize);
        }
        let receipt =
            Q6pu1Receipt::decode(receipt_bytes).map_err(|_| Q6pu1JournalError::InvalidQ6pu1)?;
        let q6ga = QRunV06GenesisApproval::decode(q6ga_v3_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6ga)?;
        receipt
            .verify_against_q6ga(&q6ga, q6ga_v3_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidQ6pu1)?;
        if receipt.network_id != self.state.network_id {
            return Err(Q6pu1JournalError::WrongNetwork);
        }
        if receipt.profile_id != self.state.profile_id {
            return Err(Q6pu1JournalError::WrongProfile);
        }
        let expected_sequence = self
            .state
            .active_sequence
            .checked_add(1)
            .ok_or(Q6pu1JournalError::SequenceOverflow)?;
        if receipt.sequence != expected_sequence {
            return Err(Q6pu1JournalError::WrongSequence);
        }
        if receipt.previous_peer_set_sha256 != self.state.active_peer_set_sha256 {
            return Err(Q6pu1JournalError::WrongPredecessor);
        }
        let peer_set_sha256: [u8; 32] = Sha256::digest(peer_set_bytes).into();
        if receipt.next_peer_set_sha256 != peer_set_sha256 {
            return Err(Q6pu1JournalError::WrongPeerSetDigest);
        }
        let peers = parse_mainnet_peer_set(peer_set_bytes)
            .map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        validate_mainnet_dns_peer_set(&peers).map_err(|_| Q6pu1JournalError::InvalidPeerSet)?;
        if peers
            .iter()
            .any(|peer| peer.network_id != self.state.network_id)
        {
            return Err(Q6pu1JournalError::WrongNetwork);
        }
        if encode_identity_bundle_from_peers(&peers)? != identity_bundle_bytes {
            return Err(Q6pu1JournalError::IdentityBundleMismatch);
        }
        let pending = Q6pu1PendingUpdate {
            sequence: receipt.sequence,
            previous_peer_set_sha256: receipt.previous_peer_set_sha256,
            next_peer_set_sha256: receipt.next_peer_set_sha256,
            receipt_bytes: receipt_bytes.to_vec(),
            q6ga_v3_bytes: q6ga_v3_bytes.to_vec(),
            peer_set_bytes: peer_set_bytes.to_vec(),
            identity_bundle_bytes: identity_bundle_bytes.to_vec(),
        };
        let next = JournalState {
            phase: Q6pu1JournalPhase::Prepared,
            pending: Some(pending),
            ..self.state.clone()
        };
        persist_state(&self.path, &next)?;
        self.state = next;
        Ok(())
    }

    /// Idempotent after a crash: the external identity-store adapter must itself be idempotent.
    fn mark_identities_applied(&mut self, sequence: u64) -> Result<(), Q6pu1JournalError> {
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or(Q6pu1JournalError::NoPending)?;
        if pending.sequence != sequence {
            return Err(Q6pu1JournalError::WrongSequence);
        }
        if matches!(
            self.state.phase,
            Q6pu1JournalPhase::IdentitiesApplied | Q6pu1JournalPhase::PeerSetPublished
        ) {
            return Ok(());
        }
        if self.state.phase != Q6pu1JournalPhase::Prepared {
            return Err(Q6pu1JournalError::InvalidPhase);
        }
        let mut next = self.state.clone();
        next.phase = Q6pu1JournalPhase::IdentitiesApplied;
        persist_state(&self.path, &next)?;
        self.state = next;
        Ok(())
    }

    /// Advance to PEER_SET_PUBLISHED only after the actual inbound Listener and outbound
    /// DNS/Supervisor consumers have independently read back the exact current sequence/digest.
    pub fn mark_peer_set_published_after_consumer_readback(
        &mut self,
        snapshot_store: &QRunV06PeerSetSnapshotStore,
    ) -> Result<(), Q6pu1JournalError> {
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or(Q6pu1JournalError::NoPending)?;
        let sequence = pending.sequence;
        let digest = pending.next_peer_set_sha256;
        let current = snapshot_store
            .load()
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?;
        if current.sequence() != sequence || current.digest() != digest {
            return Err(Q6pu1JournalError::WrongObservedPublishedDigest);
        }
        if !snapshot_store
            .consumers_confirm_generation(sequence, digest)
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?
        {
            return Err(Q6pu1JournalError::PeerSetPublication);
        }
        self.mark_peer_set_published(sequence, digest)
    }

    /// Commit only while both live consumers still attest to the exact pending generation.
    pub fn commit_after_consumer_readback(
        &mut self,
        snapshot_store: &QRunV06PeerSetSnapshotStore,
    ) -> Result<(), Q6pu1JournalError> {
        if self.state.phase != Q6pu1JournalPhase::PeerSetPublished {
            return Err(Q6pu1JournalError::InvalidPhase);
        }
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or(Q6pu1JournalError::NoPending)?;
        let sequence = pending.sequence;
        let digest = pending.next_peer_set_sha256;
        let current = snapshot_store
            .load()
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?;
        if current.sequence() != sequence || current.digest() != digest {
            return Err(Q6pu1JournalError::WrongObservedPublishedDigest);
        }
        if !snapshot_store
            .consumers_confirm_generation(sequence, digest)
            .map_err(|_| Q6pu1JournalError::PeerSetPublication)?
        {
            return Err(Q6pu1JournalError::PeerSetPublication);
        }
        self.commit(sequence)
    }

    /// Record publication only after both outbound peer selection and inbound Noise admission
    /// have been switched to the exact next peer set by the guarded consumer-readback API.
    fn mark_peer_set_published(
        &mut self,
        sequence: u64,
        observed_peer_set_sha256: [u8; 32],
    ) -> Result<(), Q6pu1JournalError> {
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or(Q6pu1JournalError::NoPending)?;
        if pending.sequence != sequence {
            return Err(Q6pu1JournalError::WrongSequence);
        }
        if pending.next_peer_set_sha256 != observed_peer_set_sha256 {
            return Err(Q6pu1JournalError::WrongObservedPublishedDigest);
        }
        if self.state.phase == Q6pu1JournalPhase::PeerSetPublished {
            return Ok(());
        }
        if self.state.phase != Q6pu1JournalPhase::IdentitiesApplied {
            return Err(Q6pu1JournalError::InvalidPhase);
        }
        let mut next = self.state.clone();
        next.phase = Q6pu1JournalPhase::PeerSetPublished;
        persist_state(&self.path, &next)?;
        self.state = next;
        Ok(())
    }

    /// Finalize only after the exact next peer set is durably published on all runtime paths.
    fn commit(&mut self, sequence: u64) -> Result<(), Q6pu1JournalError> {
        if self.state.phase == Q6pu1JournalPhase::Idle && self.state.active_sequence == sequence {
            return Ok(());
        }
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or(Q6pu1JournalError::NoPending)?;
        if pending.sequence != sequence {
            return Err(Q6pu1JournalError::WrongSequence);
        }
        if self.state.phase != Q6pu1JournalPhase::PeerSetPublished {
            return Err(Q6pu1JournalError::InvalidPhase);
        }
        let mut next = self.state.clone();
        next.active_sequence = sequence;
        next.active_peer_set_sha256 = pending.next_peer_set_sha256;
        next.phase = Q6pu1JournalPhase::Idle;
        next.pending = None;
        persist_state(&self.path, &next)?;
        self.state = next;
        Ok(())
    }
}

fn read_bounded_state(path: &Path) -> Result<Option<Vec<u8>>, Q6pu1JournalError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(Q6pu1JournalError::InvalidPath);
        }
        Ok(metadata) if metadata.len() > MAX_Q6PU1_JOURNAL_BYTES as u64 => {
            return Err(Q6pu1JournalError::Oversize);
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_Q6PU1_JOURNAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_Q6PU1_JOURNAL_BYTES {
        return Err(Q6pu1JournalError::Oversize);
    }
    Ok(Some(bytes))
}

fn persist_state(path: &Path, state: &JournalState) -> Result<(), Q6pu1JournalError> {
    let bytes = state.encode()?;
    atomic_write_bytes_with_hook(path, &bytes, |_| Ok(())).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        qrun_v06_genesis_descriptor_candidate::QRunV06GenesisDescriptor,
        qrun_v06_hybrid_auth_candidate::QRunV06HybridTransactionSigner,
    };
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    #[derive(serde::Serialize)]
    struct PeerSetWire {
        schema: String,
        network_scope: String,
        peers: Vec<PeerWire>,
    }
    #[derive(serde::Serialize)]
    struct PeerWire {
        operator_id: String,
        trust_domain_id: String,
        role: String,
        endpoint_host: String,
        port: u16,
        issuer_id: u32,
        issuer_public_key_hex: String,
        signed_identity_envelope_hex: String,
        network_scope: String,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn peer_set_fixture(network: [u8; 32], seed: u8) -> Vec<u8> {
        use crate::{
            devnet_signed_peer_identity_candidate::sign_signed_peer_identity,
            identity_policy::{KeyAlgorithm, KeyPurpose, KeyRecord, KeyState},
        };
        use ed25519_dalek::SigningKey;

        let mut peers = Vec::new();
        for index in 0..2u8 {
            let value = seed.wrapping_add(index);
            let issuer = SigningKey::from_bytes(&[value.wrapping_add(20); 32]);
            let issuer_id = 100 + u32::from(value);
            let record = KeyRecord {
                key_id: 700 + u32::from(value),
                generation: 1,
                algorithm: KeyAlgorithm::NoiseX25519,
                purpose: KeyPurpose::PeerAuth,
                state: KeyState::Active,
                not_before: 1,
                not_after: 4_102_444_800,
                public_key: vec![value.wrapping_add(40); 32],
            };
            let envelope = sign_signed_peer_identity(
                network,
                10_000 + u128::from(value),
                issuer_id,
                &record,
                None,
                &issuer,
            )
            .unwrap();
            peers.push(PeerWire {
                operator_id: format!("operator-{}", if index == 0 { "a" } else { "b" }),
                trust_domain_id: hex(&[value; 32]),
                role: "seed".into(),
                endpoint_host: format!("seed-{}.example.net", if index == 0 { "a" } else { "b" }),
                port: 443,
                issuer_id,
                issuer_public_key_hex: hex(&issuer.verifying_key().to_bytes()),
                signed_identity_envelope_hex: hex(&envelope),
                network_scope: "MAINNET".into(),
            });
        }
        serde_json::to_vec(&PeerSetWire {
            schema: crate::qrun_v06_peer_endpoint_candidate::MAINNET_PEER_SET_SCHEMA.into(),
            network_scope: "MAINNET".into(),
            peers,
        })
        .unwrap()
    }
    struct Fixture {
        root: PathBuf,
        path: PathBuf,
        network: [u8; 32],
        profile: [u8; 32],
        initial_peer_set: Vec<u8>,
        next_peer_set: Vec<u8>,
        q6gd_bytes: Vec<u8>,
        q6cp_bytes: Vec<u8>,
        q6pn_bytes: Vec<u8>,
        genesis_snapshot_bytes: Vec<u8>,
        signer: QRunV06HybridTransactionSigner,
        q6ga: QRunV06GenesisApproval,
        q6ga_bytes: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "q6pu1_journal_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            let signer =
                QRunV06HybridTransactionSigner::from_seeds([0x51; 32], [0x62; 32]).unwrap();
            let network = [0x11; 32];
            let profile = [0x22; 32];
            let descriptor = QRunV06GenesisDescriptor::new(
                network,
                profile,
                signer.account_id(),
                1_800_000_000,
                [0x33; 32],
                [0x44; 32],
            )
            .unwrap();
            let q6gd_bytes = descriptor.encode().to_vec();
            let q6cp_bytes = b"Q6CP-mainnet-fixture-artifact-v1".to_vec();
            let q6pn_bytes = b"Q6PN-mainnet-fixture-artifact-v1".to_vec();
            let genesis_snapshot_bytes = b"QFP6-genesis-snapshot-fixture-v1".to_vec();
            let initial_peer_set = peer_set_fixture(network, 31);
            let next_peer_set = peer_set_fixture(network, 41);
            let q6gd_sha256: [u8; 32] = Sha256::digest(&q6gd_bytes).into();
            let q6cp_sha256: [u8; 32] = Sha256::digest(&q6cp_bytes).into();
            let q6pn_sha256: [u8; 32] = Sha256::digest(&q6pn_bytes).into();
            let genesis_snapshot_sha256: [u8; 32] = Sha256::digest(&genesis_snapshot_bytes).into();
            let next_peer_set_sha256: [u8; 32] = Sha256::digest(&next_peer_set).into();
            let q6ga = QRunV06GenesisApproval::sign_mainnet_native(
                &descriptor,
                q6gd_sha256,
                q6cp_sha256,
                q6pn_sha256,
                genesis_snapshot_sha256,
                next_peer_set_sha256,
                &signer,
            )
            .unwrap();
            let q6ga_bytes = q6ga.encode().unwrap();
            Self {
                path: root.join("peer-update.q6pj"),
                root,
                network,
                profile,
                initial_peer_set,
                next_peer_set,
                q6gd_bytes,
                q6cp_bytes,
                q6pn_bytes,
                genesis_snapshot_bytes,
                signer,
                q6ga,
                q6ga_bytes,
            }
        }

        fn identity_bundle(&self) -> Vec<u8> {
            canonical_identity_bundle_from_peer_set(&self.next_peer_set).unwrap()
        }

        fn initial_digest(&self) -> [u8; 32] {
            Sha256::digest(&self.initial_peer_set).into()
        }

        fn next_digest(&self) -> [u8; 32] {
            Sha256::digest(&self.next_peer_set).into()
        }

        fn receipt(&self, sequence: u64, previous: [u8; 32]) -> Vec<u8> {
            Q6pu1Receipt::sign(
                self.network,
                self.profile,
                sequence,
                previous,
                self.next_digest(),
                &self.q6ga_bytes,
                &self.signer,
                &self.q6ga,
            )
            .unwrap()
            .encode()
            .unwrap()
        }

        fn open(&self) -> Q6pu1Journal {
            if self.path.exists() {
                Q6pu1Journal::open(&self.path, self.network, self.profile).unwrap()
            } else {
                Q6pu1Journal::initialize(
                    &self.path,
                    self.network,
                    self.profile,
                    0,
                    self.initial_digest(),
                )
                .unwrap()
            }
        }

        fn prepare(&self, journal: &mut Q6pu1Journal) {
            let receipt = self.receipt(1, self.initial_digest());
            journal
                .prepare_authorized_mainnet(
                    &receipt,
                    &self.q6ga_bytes,
                    &self.q6gd_bytes,
                    &self.q6cp_bytes,
                    &self.q6pn_bytes,
                    &self.genesis_snapshot_bytes,
                    &self.next_peer_set,
                )
                .unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn authorized_prepare_rejects_artifact_mismatch_before_persisting_prepared_state() {
        let f = Fixture::new();
        let mut journal = f.open();
        let receipt = f.receipt(1, f.initial_digest());
        let wrong_q6pn = b"wrong Q6PN artifact".to_vec();

        assert_eq!(
            journal.prepare_authorized_mainnet(
                &receipt,
                &f.q6ga_bytes,
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &wrong_q6pn,
                &f.genesis_snapshot_bytes,
                &f.next_peer_set,
            ),
            Err(Q6pu1JournalError::InvalidQ6ga)
        );
        assert_eq!(journal.phase(), Q6pu1JournalPhase::Idle);
        assert!(journal.pending_update().is_none());

        journal
            .prepare_authorized_mainnet(
                &receipt,
                &f.q6ga_bytes,
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &f.genesis_snapshot_bytes,
                &f.next_peer_set,
            )
            .unwrap();
        assert_eq!(journal.phase(), Q6pu1JournalPhase::Prepared);
    }

    #[test]
    fn apply_pending_lifecycle_reverifies_all_artifacts_and_is_idempotent() {
        let f = Fixture::new();
        let state_directory = f.root.join("operator-highwater");
        let mut journal = f.open();
        f.prepare(&mut journal);

        let wrong_genesis = b"wrong genesis snapshot".to_vec();
        assert!(matches!(
            journal.apply_pending_mainnet_identity_lifecycle(
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &wrong_genesis,
                &state_directory,
                2_000_000_000,
            ),
            Err(Q6pu1JournalError::InvalidQ6ga)
        ));
        assert_eq!(journal.phase(), Q6pu1JournalPhase::Prepared);
        assert!(
            !state_directory.exists(),
            "artifact mismatch must be rejected before NIG1 state is created"
        );

        let stores = journal
            .apply_pending_mainnet_identity_lifecycle(
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &f.genesis_snapshot_bytes,
                &state_directory,
                2_000_000_000,
            )
            .unwrap();
        assert_eq!(stores.len(), 2);
        for store in &stores {
            assert_eq!(store.high_generation().unwrap(), Some(1));
            assert_eq!(store.high_water_binding().unwrap().unwrap().2, 1);
        }
        assert_eq!(journal.phase(), Q6pu1JournalPhase::IdentitiesApplied);
        drop(stores);

        // A restart/recovery retry reopens existing high-water files, validates the same
        // NPI1/NRT1 transition, performs no duplicate mutation and confirms the same phase.
        let stores = journal
            .apply_pending_mainnet_identity_lifecycle(
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &f.genesis_snapshot_bytes,
                &state_directory,
                2_000_000_000,
            )
            .unwrap();
        assert_eq!(stores.len(), 2);
        assert_eq!(journal.phase(), Q6pu1JournalPhase::IdentitiesApplied);
        drop(stores);
    }

    #[test]
    fn authorized_q6pu1_publication_swaps_one_immutable_snapshot_and_is_idempotent() {
        let f = Fixture::new();
        let snapshot_store =
            QRunV06PeerSetSnapshotStore::new(f.network, f.profile, 0, &f.initial_peer_set).unwrap();
        let mut journal = f.open();
        f.prepare(&mut journal);
        let state_directory = f.root.join("operator-highwater-publication");
        let stores = journal
            .apply_pending_mainnet_identity_lifecycle(
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &f.genesis_snapshot_bytes,
                &state_directory,
                2_000_000_000,
            )
            .unwrap();
        drop(stores);
        assert_eq!(journal.phase(), Q6pu1JournalPhase::IdentitiesApplied);

        let session_registry = QRunV06PeerSessionRevocationRegistry::default();
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(tcp_listener.local_addr().unwrap()).unwrap();
        let (server, _) = tcp_listener.accept().unwrap();
        let removed_key = snapshot_store.load().unwrap().inbound_noise_keys()[0];
        let _registration = session_registry.register(removed_key, &server).unwrap();
        let (published, cancelled_sessions) = journal
            .publish_pending_mainnet_peer_set_snapshot_and_cancel_removed_sessions(
                &snapshot_store,
                &session_registry,
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &f.genesis_snapshot_bytes,
            )
            .unwrap();
        assert_eq!(cancelled_sessions, 1);
        assert_eq!(session_registry.active_session_count().unwrap(), 0);
        assert!(!session_registry.is_revoked(&removed_key).unwrap());
        drop(client);
        drop(server);
        assert_eq!(published.sequence(), 1);
        assert_eq!(published.digest(), f.next_digest());
        assert_eq!(journal.phase(), Q6pu1JournalPhase::IdentitiesApplied);
        let inbound_keys = published.inbound_noise_keys();
        assert_eq!(inbound_keys.len(), 2);
        assert!(inbound_keys
            .iter()
            .all(|key| published.admits_inbound_key(key)));
        assert_eq!(snapshot_store.load().unwrap().digest(), f.next_digest());

        // Retry after a crash between the atomic Arc swap and journal acknowledgement.
        let recovered = journal
            .publish_pending_mainnet_peer_set_snapshot(
                &snapshot_store,
                &f.q6gd_bytes,
                &f.q6cp_bytes,
                &f.q6pn_bytes,
                &f.genesis_snapshot_bytes,
            )
            .unwrap();
        assert_eq!(recovered.sequence(), 1);
        assert_eq!(recovered.digest(), f.next_digest());
        assert_eq!(journal.phase(), Q6pu1JournalPhase::IdentitiesApplied);

        // The Journal cannot advance while either real consumer has not read back the new pair.
        assert!(journal
            .mark_peer_set_published_after_consumer_readback(&snapshot_store)
            .is_err());
        snapshot_store
            .record_inbound_listener_readback(1, f.next_digest())
            .unwrap();
        assert!(journal
            .mark_peer_set_published_after_consumer_readback(&snapshot_store)
            .is_err());
        snapshot_store
            .record_outbound_dns_readback(1, f.next_digest())
            .unwrap();
        journal
            .mark_peer_set_published_after_consumer_readback(&snapshot_store)
            .unwrap();
        assert_eq!(journal.phase(), Q6pu1JournalPhase::PeerSetPublished);
        journal
            .commit_after_consumer_readback(&snapshot_store)
            .unwrap();
        assert_eq!(journal.phase(), Q6pu1JournalPhase::Idle);
    }

    #[test]
    fn journal_recovers_each_durable_phase_and_commits_monotonically() {
        let f = Fixture::new();
        {
            let mut journal = f.open();
            f.prepare(&mut journal);
            assert_eq!(journal.phase(), Q6pu1JournalPhase::Prepared);
            assert_eq!(
                journal.recovery_action(),
                Q6pu1RecoveryAction::ApplyIdentityBundle
            );
        }
        {
            let mut journal = f.open();
            assert_eq!(journal.phase(), Q6pu1JournalPhase::Prepared);
            assert_eq!(
                journal.pending_update().unwrap().peer_set_bytes,
                f.next_peer_set
            );
            journal.mark_identities_applied(1).unwrap();
        }
        {
            let mut journal = f.open();
            assert_eq!(journal.phase(), Q6pu1JournalPhase::IdentitiesApplied);
            assert_eq!(
                journal.recovery_action(),
                Q6pu1RecoveryAction::PublishOrConfirmPeerSet
            );
            journal.mark_peer_set_published(1, f.next_digest()).unwrap();
        }
        {
            let mut journal = f.open();
            assert_eq!(journal.phase(), Q6pu1JournalPhase::PeerSetPublished);
            assert_eq!(
                journal.recovery_action(),
                Q6pu1RecoveryAction::CommitPublishedPeerSet
            );
            journal.commit(1).unwrap();
            assert_eq!(journal.active_binding(), (1, f.next_digest()));
            assert_eq!(journal.phase(), Q6pu1JournalPhase::Idle);
        }
        let journal = f.open();
        assert_eq!(journal.active_binding(), (1, f.next_digest()));
        assert_eq!(
            journal.recovery_action(),
            Q6pu1RecoveryAction::NoPendingUpdate
        );
    }

    #[test]
    fn journal_rejects_replay_skipped_sequence_wrong_predecessor_and_wrong_peer_digest() {
        let f = Fixture::new();
        let mut journal = f.open();
        let skipped = f.receipt(2, f.initial_digest());
        assert_eq!(
            journal.prepare(
                &skipped,
                &f.q6ga_bytes,
                &f.next_peer_set,
                &f.identity_bundle()
            ),
            Err(Q6pu1JournalError::WrongSequence)
        );
        let wrong_predecessor = f.receipt(1, [0x99; 32]);
        assert_eq!(
            journal.prepare(
                &wrong_predecessor,
                &f.q6ga_bytes,
                &f.next_peer_set,
                &f.identity_bundle()
            ),
            Err(Q6pu1JournalError::WrongPredecessor)
        );
        let wrong_next = b"other-peer-set";
        let valid = f.receipt(1, f.initial_digest());
        assert_eq!(
            journal.prepare(&valid, &f.q6ga_bytes, &f.next_peer_set, &[0x55; 32]),
            Err(Q6pu1JournalError::IdentityBundleMismatch)
        );
        assert_eq!(
            journal.prepare(&valid, &f.q6ga_bytes, wrong_next, &f.identity_bundle()),
            Err(Q6pu1JournalError::WrongPeerSetDigest)
        );
        journal
            .prepare(
                &valid,
                &f.q6ga_bytes,
                &f.next_peer_set,
                &f.identity_bundle(),
            )
            .unwrap();
        assert_eq!(
            journal.prepare(
                &valid,
                &f.q6ga_bytes,
                &f.next_peer_set,
                &f.identity_bundle()
            ),
            Err(Q6pu1JournalError::PendingExists)
        );
    }

    #[test]
    fn journal_phase_transitions_are_ordered_and_idempotent() {
        let f = Fixture::new();
        let mut journal = f.open();
        f.prepare(&mut journal);
        assert_eq!(
            journal.mark_peer_set_published(1, f.next_digest()),
            Err(Q6pu1JournalError::InvalidPhase)
        );
        journal.mark_identities_applied(1).unwrap();
        journal.mark_identities_applied(1).unwrap();
        assert_eq!(
            journal.mark_peer_set_published(1, [0x99; 32]),
            Err(Q6pu1JournalError::WrongObservedPublishedDigest)
        );
        journal.mark_peer_set_published(1, f.next_digest()).unwrap();
        journal.mark_peer_set_published(1, f.next_digest()).unwrap();
        journal.commit(1).unwrap();
        journal.commit(1).unwrap();
    }

    #[test]
    fn journal_rejects_corruption_truncation_and_competing_writer() {
        let f = Fixture::new();
        let journal = f.open();
        assert!(matches!(
            Q6pu1Journal::open(&f.path, f.network, f.profile),
            Err(Q6pu1JournalError::Locked)
        ));
        drop(journal);
        let mut bytes = fs::read(&f.path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&f.path, &bytes).unwrap();
        assert!(matches!(
            Q6pu1Journal::open(&f.path, f.network, f.profile),
            Err(Q6pu1JournalError::Checksum)
        ));
        fs::write(&f.path, &bytes[..20]).unwrap();
        assert!(matches!(
            Q6pu1Journal::open(&f.path, f.network, f.profile),
            Err(Q6pu1JournalError::Malformed)
        ));
    }

    #[test]
    fn missing_initialized_journal_fails_closed_instead_of_resetting_sequence() {
        let f = Fixture::new();
        let journal = f.open();
        assert_eq!(journal.active_binding(), (0, f.initial_digest()));
        drop(journal);
        fs::remove_file(&f.path).unwrap();
        assert!(matches!(
            Q6pu1Journal::open(&f.path, f.network, f.profile),
            Err(Q6pu1JournalError::StateMissing)
        ));
    }

    #[test]
    fn atomic_journal_write_faults_leave_only_old_or_new_complete_state() {
        use crate::snapshot_store::{
            atomic_write_bytes_with_hook, CommitStage, SnapshotStoreError,
        };

        let f = Fixture::new();
        let journal = f.open();
        let old_bytes = fs::read(&f.path).unwrap();
        drop(journal);

        let next_state = JournalState::initial(f.network, f.profile, 1, f.next_digest());
        let next_bytes = next_state.encode().unwrap();

        for injected_stage in [
            CommitStage::TempCreated,
            CommitStage::PartialWritten,
            CommitStage::FileSynced,
            CommitStage::BeforeReplace,
        ] {
            let result = atomic_write_bytes_with_hook(&f.path, &next_bytes, |stage| {
                if stage == injected_stage {
                    Err(SnapshotStoreError::InjectedFault("Q6PU1 journal test"))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert_eq!(fs::read(&f.path).unwrap(), old_bytes);
            let reopened = Q6pu1Journal::open(&f.path, f.network, f.profile).unwrap();
            assert_eq!(reopened.active_binding(), (0, f.initial_digest()));
            drop(reopened);
        }

        let result = atomic_write_bytes_with_hook(&f.path, &next_bytes, |stage| {
            if stage == CommitStage::AfterReplace {
                Err(SnapshotStoreError::InjectedFault("after atomic replace"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&f.path).unwrap(), next_bytes);
        let reopened = Q6pu1Journal::open(&f.path, f.network, f.profile).unwrap();
        assert_eq!(reopened.active_binding(), (1, f.next_digest()));
    }
}
