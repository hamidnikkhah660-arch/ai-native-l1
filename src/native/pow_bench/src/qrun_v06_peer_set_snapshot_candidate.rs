//! Immutable, generation-bound Mainnet peer-set snapshot shared by inbound admission and
//! outbound peer selection. Publication is compare-and-swap under one short write lock.
use crate::qrun_v06_peer_endpoint_candidate::{
    parse_mainnet_peer_set, validate_mainnet_dns_peer_set, QRunV06DnsPinnedBootstrapPeer,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QRunV06PeerSetSnapshotError {
    InvalidPeerSet,
    ZeroDigest,
    Poisoned,
    WrongPredecessor,
    WrongSequence,
    WrongDigest,
    SequenceOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QRunV06PeerSetSnapshot {
    network_id: [u8; 32],
    profile_id: [u8; 32],
    sequence: u64,
    digest: [u8; 32],
    peers: Arc<[QRunV06DnsPinnedBootstrapPeer]>,
}

impl QRunV06PeerSetSnapshot {
    fn from_canonical_bytes(
        network_id: [u8; 32],
        profile_id: [u8; 32],
        sequence: u64,
        bytes: &[u8],
        expected_digest: Option<[u8; 32]>,
    ) -> Result<Self, QRunV06PeerSetSnapshotError> {
        if network_id == [0; 32]
            || profile_id == [0; 32]
            || bytes.is_empty()
            || bytes.len() > 256 * 1024
        {
            return Err(QRunV06PeerSetSnapshotError::InvalidPeerSet);
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if digest == [0; 32] {
            return Err(QRunV06PeerSetSnapshotError::ZeroDigest);
        }
        if expected_digest.is_some_and(|expected| expected != digest) {
            return Err(QRunV06PeerSetSnapshotError::WrongDigest);
        }
        let peers = parse_mainnet_peer_set(bytes)
            .map_err(|_| QRunV06PeerSetSnapshotError::InvalidPeerSet)?;
        validate_mainnet_dns_peer_set(&peers)
            .map_err(|_| QRunV06PeerSetSnapshotError::InvalidPeerSet)?;
        let mut keys = std::collections::HashSet::with_capacity(peers.len());
        if peers.iter().any(|peer| {
            peer.network_id != network_id
                || peer.noise_static_public_key == [0; 32]
                || !keys.insert(peer.noise_static_public_key)
        }) {
            return Err(QRunV06PeerSetSnapshotError::InvalidPeerSet);
        }
        Ok(Self {
            network_id,
            profile_id,
            sequence,
            digest,
            peers: Arc::from(peers),
        })
    }

    pub fn network_id(&self) -> [u8; 32] {
        self.network_id
    }

    pub fn profile_id(&self) -> [u8; 32] {
        self.profile_id
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn outbound_peers(&self) -> &[QRunV06DnsPinnedBootstrapPeer] {
        &self.peers
    }

    pub fn inbound_noise_keys(&self) -> Vec<[u8; 32]> {
        self.peers
            .iter()
            .map(|peer| peer.noise_static_public_key)
            .collect()
    }

    pub fn admits_inbound_key(&self, key: &[u8; 32]) -> bool {
        self.peers
            .iter()
            .any(|peer| &peer.noise_static_public_key == key)
    }
}

#[derive(Debug, Default)]
struct PeerSetConsumerReadbacks {
    inbound_listener: Option<(u64, [u8; 32])>,
    outbound_dns: Option<(u64, [u8; 32])>,
}

/// Clones share one publication point. Readers hold an immutable Arc snapshot; they never
/// observe a partially updated key list or a mixture of generations. Consumer readbacks are
/// written only by the actual Listener and DNS/Supervisor paths and are used to gate Journal commit.
#[derive(Debug, Clone)]
pub struct QRunV06PeerSetSnapshotStore {
    network_id: [u8; 32],
    profile_id: [u8; 32],
    current: Arc<RwLock<Arc<QRunV06PeerSetSnapshot>>>,
    consumer_readbacks: Arc<RwLock<PeerSetConsumerReadbacks>>,
}

impl QRunV06PeerSetSnapshotStore {
    pub fn new(
        network_id: [u8; 32],
        profile_id: [u8; 32],
        initial_sequence: u64,
        canonical_peer_set_bytes: &[u8],
    ) -> Result<Self, QRunV06PeerSetSnapshotError> {
        let initial = Arc::new(QRunV06PeerSetSnapshot::from_canonical_bytes(
            network_id,
            profile_id,
            initial_sequence,
            canonical_peer_set_bytes,
            None,
        )?);
        Ok(Self {
            network_id,
            profile_id,
            current: Arc::new(RwLock::new(initial)),
            consumer_readbacks: Arc::new(RwLock::new(PeerSetConsumerReadbacks::default())),
        })
    }

    pub fn load(&self) -> Result<Arc<QRunV06PeerSetSnapshot>, QRunV06PeerSetSnapshotError> {
        self.current
            .read()
            .map(|snapshot| Arc::clone(&snapshot))
            .map_err(|_| QRunV06PeerSetSnapshotError::Poisoned)
    }

    fn record_consumer_readback(
        &self,
        sequence: u64,
        digest: [u8; 32],
        inbound: bool,
    ) -> Result<(), QRunV06PeerSetSnapshotError> {
        let current = self
            .current
            .read()
            .map_err(|_| QRunV06PeerSetSnapshotError::Poisoned)?;
        if current.sequence() != sequence || current.digest() != digest {
            return Err(QRunV06PeerSetSnapshotError::WrongDigest);
        }
        let mut readbacks = self
            .consumer_readbacks
            .write()
            .map_err(|_| QRunV06PeerSetSnapshotError::Poisoned)?;
        let slot = if inbound {
            &mut readbacks.inbound_listener
        } else {
            &mut readbacks.outbound_dns
        };
        if let Some((observed_sequence, observed_digest)) = slot {
            if *observed_sequence > sequence {
                return Err(QRunV06PeerSetSnapshotError::WrongSequence);
            }
            if *observed_sequence == sequence && *observed_digest != digest {
                return Err(QRunV06PeerSetSnapshotError::WrongDigest);
            }
        }
        *slot = Some((sequence, digest));
        Ok(())
    }

    /// Called only by the live inbound Listener after it loads and validates the current snapshot.
    pub(crate) fn record_inbound_listener_readback(
        &self,
        sequence: u64,
        digest: [u8; 32],
    ) -> Result<(), QRunV06PeerSetSnapshotError> {
        self.record_consumer_readback(sequence, digest, true)
    }

    /// Called only by the live DNS/Supervisor path after it selects peers from the current snapshot.
    pub(crate) fn record_outbound_dns_readback(
        &self,
        sequence: u64,
        digest: [u8; 32],
    ) -> Result<(), QRunV06PeerSetSnapshotError> {
        self.record_consumer_readback(sequence, digest, false)
    }

    pub(crate) fn consumers_confirm_generation(
        &self,
        sequence: u64,
        digest: [u8; 32],
    ) -> Result<bool, QRunV06PeerSetSnapshotError> {
        let current = self
            .current
            .read()
            .map_err(|_| QRunV06PeerSetSnapshotError::Poisoned)?;
        if current.sequence() != sequence || current.digest() != digest {
            return Ok(false);
        }
        let readbacks = self
            .consumer_readbacks
            .read()
            .map_err(|_| QRunV06PeerSetSnapshotError::Poisoned)?;
        Ok(readbacks.inbound_listener == Some((sequence, digest))
            && readbacks.outbound_dns == Some((sequence, digest)))
    }

    /// Only the authorized Q6PU1 journal adapter should call this. The exact predecessor,
    /// next sequence and digest are compared under the same lock as the single Arc swap.
    pub(crate) fn publish_next(
        &self,
        expected_sequence: u64,
        expected_digest: [u8; 32],
        next_sequence: u64,
        next_digest: [u8; 32],
        canonical_peer_set_bytes: &[u8],
    ) -> Result<Arc<QRunV06PeerSetSnapshot>, QRunV06PeerSetSnapshotError> {
        let mut current = self
            .current
            .write()
            .map_err(|_| QRunV06PeerSetSnapshotError::Poisoned)?;
        if current.sequence == next_sequence && current.digest == next_digest {
            return Ok(Arc::clone(&current));
        }
        if current.sequence != expected_sequence || current.digest != expected_digest {
            return Err(QRunV06PeerSetSnapshotError::WrongPredecessor);
        }
        let required_next = current
            .sequence
            .checked_add(1)
            .ok_or(QRunV06PeerSetSnapshotError::SequenceOverflow)?;
        if next_sequence != required_next {
            return Err(QRunV06PeerSetSnapshotError::WrongSequence);
        }
        let next = Arc::new(QRunV06PeerSetSnapshot::from_canonical_bytes(
            self.network_id,
            self.profile_id,
            next_sequence,
            canonical_peer_set_bytes,
            Some(next_digest),
        )?);
        *current = Arc::clone(&next);
        Ok(next)
    }
}
