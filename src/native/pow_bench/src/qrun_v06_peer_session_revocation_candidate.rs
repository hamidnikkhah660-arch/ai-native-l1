//! Bounded in-process emergency revocation for established QFP6 Noise sessions.
//!
//! The registry is deliberately a transport kill-switch, not an authorization source. Callers
//! MUST invoke revoke_peer only after verifying the issuer-signed identity lifecycle update and
//! its enclosing owner-authorized Mainnet peer-set commitment. Revocation is terminal for this
//! registry instance; restart safety remains the responsibility of IdentityGenerationStateStore.

use std::{
    collections::{HashMap, HashSet},
    net::{Shutdown, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
};

const MAX_REVOKED_PEER_KEYS: usize = 64;
const MAX_ACTIVE_SESSIONS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerSessionRevocationError {
    InvalidPeerKey,
    PeerAlreadyRevoked,
    RevocationSetFull,
    ActiveSessionLimit,
    SocketClone(String),
    LockPoisoned,
}

impl std::fmt::Display for PeerSessionRevocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PeerSessionRevocationError {}

struct ActiveSession {
    socket: TcpStream,
    revoked: Arc<AtomicBool>,
}

#[derive(Default)]
struct RegistryState {
    revoked: HashSet<[u8; 32]>,
    active: HashMap<[u8; 32], HashMap<u64, ActiveSession>>,
    active_count: usize,
}

/// Cloneable, bounded handle shared by the Mainnet listener and its authorized revocation
/// controller. Revoking a key shuts down every registered socket immediately, including a
/// session currently blocked waiting for its next encrypted record.
#[derive(Clone, Default)]
pub struct QRunV06PeerSessionRevocationRegistry {
    state: Arc<Mutex<RegistryState>>,
    next_session_id: Arc<AtomicU64>,
}

impl std::fmt::Debug for QRunV06PeerSessionRevocationRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().map_err(|_| std::fmt::Error)?;
        f.debug_struct("QRunV06PeerSessionRevocationRegistry")
            .field("revoked_peer_count", &state.revoked.len())
            .field("active_session_count", &state.active_count)
            .finish()
    }
}

impl QRunV06PeerSessionRevocationRegistry {
    /// Register the accepted socket after the pinned Noise handshake. If the key was revoked
    /// concurrently, registration fails closed and the listener must drop the connection.
    pub fn register(
        &self,
        peer_static_key: [u8; 32],
        stream: &TcpStream,
    ) -> Result<QRunV06PeerSessionRegistration, PeerSessionRevocationError> {
        if peer_static_key == [0; 32] {
            return Err(PeerSessionRevocationError::InvalidPeerKey);
        }
        let socket = stream
            .try_clone()
            .map_err(|error| PeerSessionRevocationError::SocketClone(error.to_string()))?;
        let id = self
            .next_session_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| PeerSessionRevocationError::ActiveSessionLimit)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PeerSessionRevocationError::LockPoisoned)?;
        if state.revoked.contains(&peer_static_key) {
            return Err(PeerSessionRevocationError::PeerAlreadyRevoked);
        }
        if state.active_count >= MAX_ACTIVE_SESSIONS {
            return Err(PeerSessionRevocationError::ActiveSessionLimit);
        }
        let revoked = Arc::new(AtomicBool::new(false));
        state.active.entry(peer_static_key).or_default().insert(
            id,
            ActiveSession {
                socket,
                revoked: Arc::clone(&revoked),
            },
        );
        state.active_count += 1;
        Ok(QRunV06PeerSessionRegistration {
            state: Arc::downgrade(&self.state),
            peer_static_key,
            id,
            revoked,
        })
    }

    /// Permanently revoke a peer key for this process and shut down all its active TCP sessions.
    /// The caller is responsible for authenticating the signed revocation before invoking this.
    pub fn revoke_peer(
        &self,
        peer_static_key: [u8; 32],
    ) -> Result<usize, PeerSessionRevocationError> {
        if peer_static_key == [0; 32] {
            return Err(PeerSessionRevocationError::InvalidPeerKey);
        }
        let sockets = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| PeerSessionRevocationError::LockPoisoned)?;
            if !state.revoked.contains(&peer_static_key)
                && state.revoked.len() >= MAX_REVOKED_PEER_KEYS
            {
                return Err(PeerSessionRevocationError::RevocationSetFull);
            }
            state.revoked.insert(peer_static_key);
            let sessions = state.active.remove(&peer_static_key).unwrap_or_default();
            state.active_count = state.active_count.saturating_sub(sessions.len());
            sessions.into_values().collect::<Vec<_>>()
        };
        let count = sockets.len();
        for session in sockets {
            session.revoked.store(true, Ordering::Release);
            let _ = session.socket.shutdown(Shutdown::Both);
        }
        Ok(count)
    }

    /// Stop every active session for a key that has been rotated or retired from the
    /// currently authorized peer set, without recording terminal revocation. The caller MUST
    /// first publish an authenticated admission set that excludes this key; this method alone
    /// does not prevent a later registration. Use `revoke_peer` for terminal issuer-signed
    /// revocation.
    pub fn cancel_active_sessions(
        &self,
        peer_static_key: [u8; 32],
    ) -> Result<usize, PeerSessionRevocationError> {
        if peer_static_key == [0; 32] {
            return Err(PeerSessionRevocationError::InvalidPeerKey);
        }
        let sessions = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| PeerSessionRevocationError::LockPoisoned)?;
            let sessions = state.active.remove(&peer_static_key).unwrap_or_default();
            state.active_count = state.active_count.saturating_sub(sessions.len());
            sessions.into_values().collect::<Vec<_>>()
        };
        let count = sessions.len();
        for session in sessions {
            session.revoked.store(true, Ordering::Release);
            let _ = session.socket.shutdown(Shutdown::Both);
        }
        Ok(count)
    }

    pub fn is_revoked(
        &self,
        peer_static_key: &[u8; 32],
    ) -> Result<bool, PeerSessionRevocationError> {
        self.state
            .lock()
            .map(|state| state.revoked.contains(peer_static_key))
            .map_err(|_| PeerSessionRevocationError::LockPoisoned)
    }

    pub fn active_session_count(&self) -> Result<usize, PeerSessionRevocationError> {
        self.state
            .lock()
            .map(|state| state.active_count)
            .map_err(|_| PeerSessionRevocationError::LockPoisoned)
    }
}

/// RAII registration. Dropping the accepted session unregisters its cloned socket handle.
pub struct QRunV06PeerSessionRegistration {
    state: Weak<Mutex<RegistryState>>,
    peer_static_key: [u8; 32],
    id: u64,
    revoked: Arc<AtomicBool>,
}

impl QRunV06PeerSessionRegistration {
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Cancellation flag consumed by the Noise record reader's bounded 100 ms poll loop.
    pub fn cancellation_flag(&self) -> &AtomicBool {
        &self.revoked
    }
}

impl Drop for QRunV06PeerSessionRegistration {
    fn drop(&mut self) {
        let Some(state) = self.state.upgrade() else {
            return;
        };
        let Ok(mut state) = state.lock() else {
            return;
        };
        let (removed_session, remove_peer) =
            if let Some(sessions) = state.active.get_mut(&self.peer_static_key) {
                let removed = sessions.remove(&self.id).is_some();
                (removed, sessions.is_empty())
            } else {
                (false, false)
            };
        if removed_session {
            state.active_count = state.active_count.saturating_sub(1);
        }
        if remove_peer {
            state.active.remove(&self.peer_static_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn revocation_marks_active_session_and_prevents_reuse() {
        let registry = QRunV06PeerSessionRevocationRegistry::default();
        let peer_key = [0x41; 32];
        let (_client, server) = connected_pair();
        let registration = registry.register(peer_key, &server).unwrap();
        assert_eq!(registry.active_session_count().unwrap(), 1);

        assert_eq!(registry.revoke_peer(peer_key).unwrap(), 1);
        assert!(registration.is_revoked());
        assert!(registry.is_revoked(&peer_key).unwrap());
        assert_eq!(registry.active_session_count().unwrap(), 0);
        let (_client2, server2) = connected_pair();
        assert_eq!(
            registry.register(peer_key, &server2).err(),
            Some(PeerSessionRevocationError::PeerAlreadyRevoked)
        );
    }

    #[test]
    fn revoked_key_cannot_register_a_new_session() {
        let registry = QRunV06PeerSessionRevocationRegistry::default();
        let peer_key = [0x42; 32];
        assert_eq!(registry.revoke_peer(peer_key).unwrap(), 0);
        assert_eq!(registry.revoke_peer(peer_key).unwrap(), 0);
        let (_client, server) = connected_pair();
        assert_eq!(
            registry.register(peer_key, &server).err(),
            Some(PeerSessionRevocationError::PeerAlreadyRevoked)
        );
    }

    #[test]
    fn retired_key_sessions_are_cancelled_without_terminal_revocation() {
        let registry = QRunV06PeerSessionRevocationRegistry::default();
        let peer_key = [0x44; 32];
        let (_client, server) = connected_pair();
        let registration = registry.register(peer_key, &server).unwrap();

        assert_eq!(registry.cancel_active_sessions(peer_key).unwrap(), 1);
        assert!(registration.is_revoked());
        assert!(!registry.is_revoked(&peer_key).unwrap());
        assert_eq!(registry.active_session_count().unwrap(), 0);

        // The admission controller, not this transport registry, must exclude the retired key.
        let (_client2, server2) = connected_pair();
        let _registration = registry.register(peer_key, &server2).unwrap();
    }

    #[test]
    fn dropping_session_registration_releases_capacity_without_revoking_peer() {
        let registry = QRunV06PeerSessionRevocationRegistry::default();
        let peer_key = [0x43; 32];
        let (_client, server) = connected_pair();
        let registration = registry.register(peer_key, &server).unwrap();
        assert_eq!(registry.active_session_count().unwrap(), 1);
        drop(registration);
        assert_eq!(registry.active_session_count().unwrap(), 0);
        assert!(!registry.is_revoked(&peer_key).unwrap());
        let (_client2, server2) = connected_pair();
        let _again = registry.register(peer_key, &server2).unwrap();
    }
}
