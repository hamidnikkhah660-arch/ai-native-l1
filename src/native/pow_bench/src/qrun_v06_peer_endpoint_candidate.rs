//! Mainnet DNS endpoints with issuer-signed, monotonic Noise identity lifecycle.
//!
//! DNS is resolved again for each Q6HS reconnect round. Every answer is validated before dialing;
//! the exact validated SocketAddr is passed to TcpStream::connect_timeout (no second lookup).
//! A single bounded resolver worker prevents a stalled platform resolver from spawning
//! unbounded threads. The operating-system resolver remains responsible for DNS cache/TTL policy.

use crate::{
    devnet_signed_peer_identity_candidate::{
        verify_signed_peer_identity, MAX_SIGNED_PEER_IDENTITY_LEN,
    },
    identity_generation_store::IdentityGenerationStateStore,
    identity_policy::{KeyPurpose, KeyRecord, KeyState},
    qrun_v06_genesis_approval_candidate::QRunV06GenesisApproval,
    qrun_v06_genesis_descriptor_candidate::QRunV06GenesisDescriptor,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    str::FromStr,
    sync::{
        mpsc::{sync_channel, Receiver, SyncSender},
        OnceLock,
    },
    thread,
    time::Duration,
};

pub const MAINNET_PEER_SET_SCHEMA: &str = "qfp6-mainnet-peer-set/v2";
pub const MAX_MAINNET_DNS_PEERS: usize = 64;
pub const MAX_DNS_ANSWERS_PER_PEER: usize = 16;
pub const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QRunV06DnsPinnedBootstrapPeer {
    pub operator_id: String,
    pub trust_domain_id: [u8; 32],
    pub role: String,
    /// Canonical lowercase DNS A-label or canonical IP literal; never a resolved IP alias.
    pub endpoint_host: String,
    pub port: u16,
    pub network_id: [u8; 32],
    pub issuer_id: u32,
    pub issuer_public_key: [u8; 32],
    pub credential_id: u128,
    pub key_id: u32,
    pub key_generation: u32,
    pub key_state: KeyState,
    pub identity_envelope: Vec<u8>,
    pub identity_record_bytes: Vec<u8>,
    pub identity_record: KeyRecord,
    pub rotation_wire: Option<Vec<u8>>,
    pub noise_static_public_key: [u8; 32],
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawMainnetPeerSet {
    schema: String,
    network_scope: String,
    peers: Vec<RawMainnetPeer>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawMainnetPeer {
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

#[derive(Debug)]
struct ResolveRequest {
    host: String,
    port: u16,
    reply: SyncSender<Result<Vec<SocketAddr>, String>>,
}

static SYSTEM_DNS_WORKER: OnceLock<Result<SyncSender<ResolveRequest>, String>> = OnceLock::new();

fn system_dns_worker() -> Result<&'static SyncSender<ResolveRequest>, String> {
    SYSTEM_DNS_WORKER
        .get_or_init(|| {
            let (request_tx, request_rx) = sync_channel::<ResolveRequest>(1);
            thread::Builder::new()
                .name("qfp6-bounded-system-dns".into())
                .spawn(move || system_dns_worker_loop(request_rx))
                .map_err(|error| format!("cannot start bounded DNS worker: {error}"))?;
            Ok(request_tx)
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn system_dns_worker_loop(requests: Receiver<ResolveRequest>) {
    while let Ok(request) = requests.recv() {
        let result = (request.host.as_str(), request.port)
            .to_socket_addrs()
            .map(|addresses| addresses.collect::<Vec<_>>())
            .map_err(|error| format!("system DNS lookup failed: {error}"));
        let _ = request.reply.send(result);
    }
}

fn is_hex_lower(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_hex32(value: &str, label: &str) -> Result<[u8; 32], String> {
    if !is_hex_lower(value, 64) {
        return Err(format!(
            "{label} must be exactly 64 lowercase hexadecimal characters"
        ));
    }
    let mut output = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label} contains invalid hex"))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label} contains invalid hex"))?;
        output[index] = ((high << 4) | low) as u8;
    }
    if output == [0; 32] {
        return Err(format!("{label} must not be all-zero"));
    }
    Ok(output)
}

fn is_canonical_operator_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && value
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

pub fn validate_canonical_peer_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() || host != host.to_ascii_lowercase()
    {
        return Err(
            "endpoint_host must be a canonical lowercase ASCII hostname or IP literal".into(),
        );
    }
    if let Ok(address) = IpAddr::from_str(host) {
        if address.to_string() != host {
            return Err("endpoint_host IP literal is not canonically formatted".into());
        }
        return Ok(());
    }
    if host.ends_with('.') || host.contains('%') || host.contains('/') || host.contains(':') {
        return Err("endpoint_host contains a forbidden delimiter or trailing dot".into());
    }
    if !host.contains('.') {
        return Err(
            "DNS endpoint_host must be a fully qualified multi-label A-label hostname".into(),
        );
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err("endpoint_host contains a non-canonical DNS label".into());
        }
    }
    Ok(())
}

fn decode_hex_bytes(value: &str, label: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if value.is_empty()
        || value.len() % 2 != 0
        || value.len() / 2 > max_bytes
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "{label} must be bounded, even-length lowercase hexadecimal"
        ));
    }
    let mut output = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label} has invalid hex"))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label} has invalid hex"))?;
        output.push(((high << 4) | low) as u8);
    }
    Ok(output)
}

pub fn parse_mainnet_peer_set(bytes: &[u8]) -> Result<Vec<QRunV06DnsPinnedBootstrapPeer>, String> {
    let mut raw: RawMainnetPeerSet = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid Mainnet peer-set JSON: {error}"))?;
    if raw.schema != MAINNET_PEER_SET_SCHEMA || raw.network_scope != "MAINNET" {
        return Err("Mainnet peer set has an unsupported schema or network_scope".into());
    }
    if raw.peers.len() < 2 || raw.peers.len() > MAX_MAINNET_DNS_PEERS {
        return Err("Mainnet peer set must contain 2..=64 peer identity records".into());
    }
    raw.peers
        .sort_by(|left, right| left.operator_id.cmp(&right.operator_id));
    let canonical = serde_json::to_vec(&raw)
        .map_err(|error| format!("cannot encode canonical Mainnet peer set: {error}"))?;
    if canonical != bytes {
        return Err(
            "Mainnet peer set bytes are not canonical compact UTF-8 JSON sorted by operator_id"
                .into(),
        );
    }

    let mut operators = HashSet::new();
    let mut trust_domains = HashSet::new();
    let mut endpoints = HashSet::new();
    let mut noise_keys = HashSet::new();
    let mut issuer_credentials = HashSet::new();
    let mut network_binding: Option<[u8; 32]> = None;
    let mut peers = Vec::with_capacity(raw.peers.len());

    for (index, peer) in raw.peers.into_iter().enumerate() {
        if peer.network_scope != "MAINNET" {
            return Err(format!("Mainnet peer {index} has the wrong network_scope"));
        }
        if !is_canonical_operator_id(&peer.operator_id)
            || !operators.insert(peer.operator_id.clone())
        {
            return Err(format!(
                "Mainnet peer {index} has a non-canonical or duplicate operator_id"
            ));
        }
        if !matches!(peer.role.as_str(), "seed" | "relay" | "bootstrap") {
            return Err(format!("Mainnet peer {index} has an unsupported role"));
        }
        if peer.port == 0 {
            return Err(format!("Mainnet peer {index} port must be 1..=65535"));
        }
        validate_canonical_peer_host(&peer.endpoint_host)
            .map_err(|error| format!("Mainnet peer {index}: {error}"))?;
        if !endpoints.insert(format!("{}:{}", peer.endpoint_host, peer.port)) {
            return Err("Mainnet peer set contains duplicate canonical endpoints".into());
        }
        let trust_domain_id = parse_hex32(&peer.trust_domain_id, "trust_domain_id")?;
        if !trust_domains.insert(trust_domain_id) {
            return Err("Mainnet peer set contains duplicate trust_domain_id values".into());
        }
        if peer.issuer_id == 0 {
            return Err(format!("Mainnet peer {index} issuer_id must be nonzero"));
        }
        let issuer_public_key = parse_hex32(&peer.issuer_public_key_hex, "issuer_public_key_hex")?;
        let identity_envelope = decode_hex_bytes(
            &peer.signed_identity_envelope_hex,
            "signed_identity_envelope_hex",
            MAX_SIGNED_PEER_IDENTITY_LEN,
        )?;
        if identity_envelope.len() < 38 {
            return Err(format!(
                "Mainnet peer {index} signed identity envelope is truncated"
            ));
        }
        let network_id: [u8; 32] = identity_envelope[6..38]
            .try_into()
            .map_err(|_| format!("Mainnet peer {index} identity network ID is malformed"))?;
        if let Some(expected) = network_binding {
            if expected != network_id {
                return Err("Mainnet peer identities are bound to different network IDs".into());
            }
        } else {
            network_binding = Some(network_id);
        }
        // Epoch zero verifies the issuer signature and identity shape without deciding current
        // validity. The runtime re-verifies at wall-clock time before persisting high-water.
        let verified = verify_signed_peer_identity(
            &identity_envelope,
            &network_id,
            peer.issuer_id,
            &issuer_public_key,
            0,
        )
        .map_err(|error| format!("Mainnet peer {index} NPI1 verification failed: {error}"))?;
        if !issuer_credentials.insert((peer.issuer_id, verified.credential_id)) {
            return Err("Mainnet peer set contains duplicate issuer/credential identities".into());
        }
        if !noise_keys.insert(verified.noise_public_key) {
            return Err("Mainnet peer set contains duplicate Noise static public keys".into());
        }
        peers.push(QRunV06DnsPinnedBootstrapPeer {
            operator_id: peer.operator_id,
            trust_domain_id,
            role: peer.role,
            endpoint_host: peer.endpoint_host,
            port: peer.port,
            network_id,
            issuer_id: verified.issuer_id,
            issuer_public_key,
            credential_id: verified.credential_id,
            key_id: verified.record.key_id,
            key_generation: verified.record.generation,
            key_state: verified.record.state,
            identity_envelope,
            identity_record_bytes: verified.record_bytes,
            identity_record: verified.record,
            rotation_wire: verified.rotation_wire,
            noise_static_public_key: verified.noise_public_key,
        });
    }
    Ok(peers)
}

/// Verify Q6GA v3 against the exact frozen Mainnet peer-set digest before any identity
/// high-water or terminal revocation state is persisted. This is the only public persistence
/// entry point; callers cannot assert prior authorization with a boolean or caller-supplied flag.
pub fn persist_mainnet_peer_identity_lifecycle_authorized(
    peers: &mut Vec<QRunV06DnsPinnedBootstrapPeer>,
    peer_set_bytes: &[u8],
    owner_approval: &QRunV06GenesisApproval,
    descriptor: &QRunV06GenesisDescriptor,
    q6gd_sha256: &[u8; 32],
    q6cp_sha256: &[u8; 32],
    q6pn_sha256: &[u8; 32],
    genesis_snapshot_sha256: &[u8; 32],
    state_directory: &Path,
    epoch: u64,
) -> Result<Vec<IdentityGenerationStateStore>, String> {
    let peer_set_sha256: [u8; 32] = Sha256::digest(peer_set_bytes).into();
    owner_approval
        .verify_mainnet_native_bindings(
            descriptor,
            q6gd_sha256,
            q6cp_sha256,
            q6pn_sha256,
            genesis_snapshot_sha256,
            &peer_set_sha256,
        )
        .map_err(|error| {
            format!("Q6GA v3 peer-set authorization failed before lifecycle persistence: {error:?}")
        })?;
    let authorized_peers = parse_mainnet_peer_set(peer_set_bytes)?;
    validate_mainnet_dns_peer_set(&authorized_peers)?;
    if authorized_peers.as_slice() != peers.as_slice() {
        return Err(
            "parsed Mainnet DNS peer records differ from the exact Q6GA-authorized peer-set bytes"
                .into(),
        );
    }
    persist_mainnet_peer_identity_lifecycle(peers, &descriptor.network_id(), state_directory, epoch)
}

/// Internal implementation. Its caller is the Q6GA-verifying public wrapper above.
/// Revoked identities are persisted as terminal tombstones and removed from the active dial set.
pub(crate) fn persist_mainnet_peer_identity_lifecycle(
    peers: &mut Vec<QRunV06DnsPinnedBootstrapPeer>,
    expected_network_id: &[u8; 32],
    state_directory: &Path,
    epoch: u64,
) -> Result<Vec<IdentityGenerationStateStore>, String> {
    std::fs::create_dir_all(state_directory)
        .map_err(|error| format!("cannot create Mainnet peer identity state directory: {error}"))?;
    let listed: HashSet<String> = peers.iter().map(|peer| peer.operator_id.clone()).collect();
    for entry in std::fs::read_dir(state_directory)
        .map_err(|error| format!("cannot read Mainnet peer identity state directory: {error}"))?
    {
        let entry =
            entry.map_err(|error| format!("cannot inspect peer identity state entry: {error}"))?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) == Some("highwater") {
            let operator = path
                .file_stem()
                .and_then(|value| value.to_str())
                .unwrap_or("");
            if !listed.contains(operator) {
                return Err(format!("Mainnet peer set omitted previously enrolled operator {operator}; retain a signed REVOKED tombstone instead of deleting its identity history"));
            }
        }
    }

    // Phase 1: verify every signed identity at the current epoch before opening or
    // mutating any per-operator NIG1 state.
    let mut verified_records = Vec::with_capacity(peers.len());
    for peer in peers.iter() {
        if peer.network_id != *expected_network_id {
            return Err(format!(
                "Mainnet peer {} identity belongs to another network",
                peer.operator_id
            ));
        }
        let verified = verify_signed_peer_identity(
            &peer.identity_envelope,
            expected_network_id,
            peer.issuer_id,
            &peer.issuer_public_key,
            epoch,
        )
        .map_err(|error| {
            format!(
                "Mainnet peer {} NPI1 verification failed: {error}",
                peer.operator_id
            )
        })?;
        if verified.record.key_id != peer.key_id
            || verified.record.generation != peer.key_generation
            || verified.record.state != peer.key_state
            || verified.credential_id != peer.credential_id
            || verified.noise_public_key != peer.noise_static_public_key
            || verified.record_bytes != peer.identity_record_bytes
        {
            return Err(format!(
                "Mainnet peer {} identity projection changed after parsing",
                peer.operator_id
            ));
        }
        if peer.key_state != KeyState::Revoked && !verified.time_valid_at_epoch {
            return Err(format!(
                "Mainnet peer {} Noise identity is outside its validity window",
                peer.operator_id
            ));
        }
        verified_records.push(verified);
    }

    // Phase 2: acquire and retain every per-operator writer lock before checking
    // high-water transitions. No identity transition is persisted in this phase.
    let mut stores = Vec::with_capacity(peers.len());
    for peer in peers.iter() {
        let state_path = state_directory.join(format!("{}.highwater", peer.operator_id));
        let store = IdentityGenerationStateStore::open(
            state_path,
            expected_network_id,
            peer.key_id,
            KeyPurpose::PeerAuth,
            peer.credential_id,
            peer.issuer_id,
            peer.issuer_public_key,
        )
        .map_err(|error| {
            format!(
                "Mainnet peer {} high-water open failed: {error:?}",
                peer.operator_id
            )
        })?;
        stores.push(store);
    }

    // Phase 3: preflight every NIG1/NRT1 transition while all writer locks are held.
    // A bad later operator therefore cannot leave an earlier operator partially advanced.
    for ((peer, verified), store) in peers.iter().zip(&verified_records).zip(&stores) {
        store
            .validate_q6ga_authorized_signed_record_transition(
                &verified.record_bytes,
                &verified.record,
                verified.rotation_wire.as_deref(),
            )
            .map_err(|error| {
                format!(
                    "Mainnet peer {} key lifecycle preflight rejected: {error:?}",
                    peer.operator_id
                )
            })?;
    }

    // Phase 4: persist the already-preflighted transitions. If storage fails mid-loop,
    // the Q6PU1 journal must remain PREPARED and recovery safely retries idempotently.
    for ((peer, verified), store) in peers.iter().zip(&verified_records).zip(&stores) {
        store
            .observe_q6ga_authorized_signed_record(
                &verified.record_bytes,
                &verified.record,
                verified.rotation_wire.as_deref(),
            )
            .map_err(|error| {
                format!(
                    "Mainnet peer {} key lifecycle persistence failed: {error:?}",
                    peer.operator_id
                )
            })?;

        let expected_state = match peer.key_state {
            KeyState::Active => 1,
            KeyState::Retired => 2,
            KeyState::Revoked => 3,
        };
        let expected_digest: [u8; 32] = Sha256::digest(&verified.record_bytes).into();
        let observed = store.high_water_binding().map_err(|error| {
            format!(
                "Mainnet peer {} high-water read-back failed: {error:?}",
                peer.operator_id
            )
        })?;
        if observed != Some((peer.key_generation, expected_digest, expected_state)) {
            return Err(format!(
                "Mainnet peer {} persisted NIG1 binding does not match the authorized NPI1 record",
                peer.operator_id
            ));
        }
    }

    peers.retain(|peer| peer.key_state == KeyState::Active);
    validate_mainnet_dns_peer_set(peers)?;
    Ok(stores)
}

fn ipv4_in_prefix(address: Ipv4Addr, network: Ipv4Addr, prefix: u32) -> bool {
    let mask = u32::MAX << (32 - prefix);
    (u32::from(address) & mask) == (u32::from(network) & mask)
}

fn ipv6_in_prefix(address: Ipv6Addr, network: Ipv6Addr, prefix: u32) -> bool {
    let mask = u128::MAX << (128 - prefix);
    (u128::from(address) & mask) == (u128::from(network) & mask)
}

/// Strict bootstrap admission: reject special-use, private, local, transition and documentation IPs.
pub fn is_publicly_routable_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_private()
                && !address.is_link_local()
                && !address.is_multicast()
                && !address.is_broadcast()
                && !ipv4_in_prefix(address, Ipv4Addr::new(0, 0, 0, 0), 8)
                && !ipv4_in_prefix(address, Ipv4Addr::new(100, 64, 0, 0), 10)
                && !ipv4_in_prefix(address, Ipv4Addr::new(192, 0, 0, 0), 24)
                && !ipv4_in_prefix(address, Ipv4Addr::new(192, 0, 2, 0), 24)
                && !ipv4_in_prefix(address, Ipv4Addr::new(192, 88, 99, 0), 24)
                && !ipv4_in_prefix(address, Ipv4Addr::new(198, 18, 0, 0), 15)
                && !ipv4_in_prefix(address, Ipv4Addr::new(198, 51, 100, 0), 24)
                && !ipv4_in_prefix(address, Ipv4Addr::new(203, 0, 113, 0), 24)
                && !ipv4_in_prefix(address, Ipv4Addr::new(240, 0, 0, 0), 4)
        }
        IpAddr::V6(address) => {
            let octets = address.octets();
            let ipv4_mapped = octets[..10].iter().all(|byte| *byte == 0)
                && octets[10] == 0xff
                && octets[11] == 0xff;
            if ipv4_mapped {
                return is_publicly_routable_peer_ip(IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                )));
            }
            let unique_local = octets[0] & 0xfe == 0xfc;
            let link_local = octets[0] == 0xfe && octets[1] & 0xc0 == 0x80;
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !unique_local
                && !link_local
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([
                        0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ]),
                    48,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    64,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    23,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    32,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x20, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    48,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    28,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x20, 0x01, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    28,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    16,
                )
                && !ipv6_in_prefix(
                    address,
                    Ipv6Addr::from([0x3f, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    20,
                )
        }
    }
}

pub fn validate_resolved_peer_addresses(
    addresses: Vec<SocketAddr>,
    port: u16,
) -> Result<Vec<SocketAddr>, String> {
    if port == 0 || addresses.is_empty() {
        return Err("DNS resolution returned no usable peer addresses".into());
    }
    if addresses.len() > MAX_DNS_ANSWERS_PER_PEER {
        return Err("DNS peer has too many A/AAAA answers".into());
    }
    let mut unique = HashSet::new();
    for address in &addresses {
        if address.port() != port || !is_publicly_routable_peer_ip(address.ip()) {
            return Err(format!(
                "DNS answer {} is not a globally routable unicast address for the pinned port",
                address
            ));
        }
        if !unique.insert(*address) {
            return Err("DNS peer returned duplicate socket addresses".into());
        }
    }
    let mut addresses = addresses;
    addresses.sort_unstable();
    Ok(addresses)
}

pub fn resolve_public_peer_addresses_with<F>(
    host: &str,
    port: u16,
    resolver: F,
) -> Result<Vec<SocketAddr>, String>
where
    F: FnOnce(&str, u16) -> Result<Vec<SocketAddr>, String>,
{
    validate_canonical_peer_host(host)?;
    if port == 0 {
        return Err("peer endpoint port must be 1..=65535".into());
    }
    let answers = if let Ok(ip) = IpAddr::from_str(host) {
        vec![SocketAddr::new(ip, port)]
    } else {
        resolver(host, port)?
    };
    validate_resolved_peer_addresses(answers, port)
}

pub fn resolve_public_peer_addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let answers = if let Ok(ip) = IpAddr::from_str(host) {
        vec![SocketAddr::new(ip, port)]
    } else {
        let worker = system_dns_worker()?;
        let (reply_tx, reply_rx) = sync_channel(1);
        let request = ResolveRequest {
            host: host.to_string(),
            port,
            reply: reply_tx,
        };
        worker
            .try_send(request)
            .map_err(|error| format!("bounded DNS worker is unavailable or busy: {error}"))?;
        reply_rx
            .recv_timeout(DNS_LOOKUP_TIMEOUT)
            .map_err(|error| format!("DNS lookup exceeded bounded timeout: {error}"))??
    };
    validate_resolved_peer_addresses(answers, port)
}

pub fn validate_mainnet_dns_peer_set(
    peers: &[QRunV06DnsPinnedBootstrapPeer],
) -> Result<(), String> {
    if peers.len() < 2 || peers.len() > MAX_MAINNET_DNS_PEERS {
        return Err("Mainnet requires 2..=64 signed peer identity records".into());
    }
    if peers
        .iter()
        .filter(|peer| peer.key_state == KeyState::Active)
        .count()
        < 2
    {
        return Err(
            "Mainnet requires at least two ACTIVE peer identities after revocations".into(),
        );
    }
    let mut operators = HashSet::new();
    let mut domains = HashSet::new();
    let mut endpoints = HashSet::new();
    let mut keys = HashSet::new();
    for peer in peers {
        validate_canonical_peer_host(&peer.endpoint_host)?;
        if let Ok(ip) = IpAddr::from_str(&peer.endpoint_host) {
            if !is_publicly_routable_peer_ip(ip) {
                return Err("Mainnet peer literal IP must be globally routable unicast".into());
            }
        }
        if !is_canonical_operator_id(&peer.operator_id)
            || peer.trust_domain_id == [0; 32]
            || peer.port == 0
            || !matches!(peer.role.as_str(), "seed" | "relay" | "bootstrap")
            || !operators.insert(peer.operator_id.as_str())
            || !domains.insert(peer.trust_domain_id)
            || !endpoints.insert((peer.endpoint_host.as_str(), peer.port))
            || peer.noise_static_public_key == [0; 32]
            || !keys.insert(peer.noise_static_public_key)
        {
            return Err(
                "Mainnet DNS peer set has invalid or duplicate operator/domain/endpoint/key data"
                    .into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        devnet_signed_peer_identity_candidate::sign_signed_peer_identity,
        identity_policy::{KeyAlgorithm, KeyPurpose},
    };
    use ed25519_dalek::SigningKey;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn peer_json(operator: &str, domain: u8, host: &str, key: u8) -> String {
        let domain_hex = format!("{domain:02x}").repeat(32);
        let issuer = SigningKey::from_bytes(&[domain; 32]);
        let record = KeyRecord {
            key_id: 700 + u32::from(domain),
            generation: 1,
            algorithm: KeyAlgorithm::NoiseX25519,
            purpose: KeyPurpose::PeerAuth,
            state: KeyState::Active,
            not_before: 1,
            not_after: 4_102_444_800,
            public_key: vec![key; 32],
        };
        let issuer_id = 100 + u32::from(domain);
        let envelope = sign_signed_peer_identity(
            [0xA0; 32],
            10_000 + u128::from(domain),
            issuer_id,
            &record,
            None,
            &issuer,
        )
        .unwrap();
        format!(
            r#"{{"operator_id":"{operator}","trust_domain_id":"{domain_hex}","role":"seed","endpoint_host":"{host}","port":443,"issuer_id":{issuer_id},"issuer_public_key_hex":"{}","signed_identity_envelope_hex":"{}","network_scope":"MAINNET"}}"#,
            hex(&issuer.verifying_key().to_bytes()),
            hex(&envelope)
        )
    }

    #[test]
    fn mainnet_peer_set_requires_two_unique_independent_domains_and_noise_pins() {
        let first = peer_json("operator-a", 1, "seed-a.example.net", 2);
        let second = peer_json("operator-b", 3, "seed-b.example.net", 4);
        let bytes = format!(
            r#"{{"schema":"{MAINNET_PEER_SET_SCHEMA}","network_scope":"MAINNET","peers":[{first},{second}]}}"#
        );
        let peers = parse_mainnet_peer_set(bytes.as_bytes()).unwrap();
        assert_eq!(peers.len(), 2);
        assert_ne!(peers[0].trust_domain_id, peers[1].trust_domain_id);
        let pretty = serde_json::to_string_pretty(
            &serde_json::from_slice::<serde_json::Value>(bytes.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(parse_mainnet_peer_set(pretty.as_bytes()).is_err());
        assert_eq!(peers[0].noise_static_public_key, [2; 32]);
    }

    #[test]
    fn mainnet_peer_set_rejects_duplicate_json_fields_and_duplicate_domains() {
        let duplicate_field = format!(
            r#"{{"schema":"{MAINNET_PEER_SET_SCHEMA}","network_scope":"MAINNET","peers":[{{"operator_id":"a","operator_id":"b"}}]}}"#
        );
        assert!(parse_mainnet_peer_set(duplicate_field.as_bytes()).is_err());

        let first = peer_json("operator-a", 1, "seed-a.example.net", 2);
        let second = peer_json("operator-b", 1, "seed-b.example.net", 4);
        let bytes = format!(
            r#"{{"schema":"{MAINNET_PEER_SET_SCHEMA}","network_scope":"MAINNET","peers":[{first},{second}]}}"#
        );
        assert!(parse_mainnet_peer_set(bytes.as_bytes()).is_err());
    }

    fn peer_json_lifecycle(
        operator: &str,
        domain: u8,
        host: &str,
        record: &KeyRecord,
        rotation: Option<&[u8]>,
    ) -> String {
        let domain_hex = format!("{domain:02x}").repeat(32);
        let issuer = SigningKey::from_bytes(&[domain; 32]);
        let issuer_id = 100 + u32::from(domain);
        let envelope = sign_signed_peer_identity(
            [0xA0; 32],
            10_000 + u128::from(domain),
            issuer_id,
            record,
            rotation,
            &issuer,
        )
        .unwrap();
        format!(
            r#"{{"operator_id":"{operator}","trust_domain_id":"{domain_hex}","role":"seed","endpoint_host":"{host}","port":443,"issuer_id":{issuer_id},"issuer_public_key_hex":"{}","signed_identity_envelope_hex":"{}","network_scope":"MAINNET"}}"#,
            hex(&issuer.verifying_key().to_bytes()),
            hex(&envelope)
        )
    }

    fn lifecycle_record(domain: u8, generation: u32, state: KeyState, key: u8) -> KeyRecord {
        KeyRecord {
            key_id: 700 + u32::from(domain),
            generation,
            algorithm: KeyAlgorithm::NoiseX25519,
            purpose: KeyPurpose::PeerAuth,
            state,
            not_before: 1,
            not_after: 4_102_444_800,
            public_key: vec![key; 32],
        }
    }

    fn peer_set(first: &str, second: &str, third: &str) -> Vec<u8> {
        format!(
            r#"{{"schema":"{MAINNET_PEER_SET_SCHEMA}","network_scope":"MAINNET","peers":[{first},{second},{third}]}}"#
        ).into_bytes()
    }

    #[test]
    fn mainnet_identity_highwater_enforces_rotation_rollback_terminal_revocation_and_tombstones() {
        use crate::identity_generation_store::encode_signed_rotation_statement;
        use crate::identity_policy::encode as encode_key_record;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let root = std::env::temp_dir().join(format!(
            "qfp6-mainnet-identity-lifecycle-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state_dir = root.join("highwater");
        fs::create_dir_all(&state_dir).unwrap();
        let network = [0xA0; 32];
        let issuer_a = SigningKey::from_bytes(&[1; 32]);
        let old_a = lifecycle_record(1, 1, KeyState::Active, 2);
        let b = peer_json("operator-b", 3, "seed-b.example.net", 4);
        let c = peer_json("operator-c", 5, "seed-c.example.net", 6);
        let initial_a = peer_json_lifecycle("operator-a", 1, "seed-a.example.net", &old_a, None);
        let initial_bytes = peer_set(&initial_a, &b, &c);
        let mut initial = parse_mainnet_peer_set(&initial_bytes).unwrap();
        let stores = persist_mainnet_peer_identity_lifecycle(
            &mut initial,
            &network,
            &state_dir,
            2_000_000_000,
        )
        .unwrap();
        assert_eq!(initial.len(), 3);
        assert_eq!(stores[0].high_generation().unwrap(), Some(1));
        drop(stores);

        let new_a = lifecycle_record(1, 2, KeyState::Active, 12);
        let old_bytes = encode_key_record(&old_a).unwrap();
        let new_bytes = encode_key_record(&new_a).unwrap();
        let rotation = encode_signed_rotation_statement(
            network, 10_001, 101, &old_bytes, &new_bytes, &issuer_a,
        )
        .unwrap();
        let rotated_a = peer_json_lifecycle(
            "operator-a",
            1,
            "seed-a.example.net",
            &new_a,
            Some(&rotation),
        );
        let rotated_bytes = peer_set(&rotated_a, &b, &c);
        let mut rotated = parse_mainnet_peer_set(&rotated_bytes).unwrap();
        let stores = persist_mainnet_peer_identity_lifecycle(
            &mut rotated,
            &network,
            &state_dir,
            2_000_000_001,
        )
        .unwrap();
        assert_eq!(stores[0].high_generation().unwrap(), Some(2));
        drop(stores);

        // A previously valid identity cannot roll its durable generation backwards.
        let mut rollback = parse_mainnet_peer_set(&initial_bytes).unwrap();
        let rollback_error = persist_mainnet_peer_identity_lifecycle(
            &mut rollback,
            &network,
            &state_dir,
            2_000_000_002,
        )
        .err()
        .expect("stale generation must fail");
        assert!(
            rollback_error.contains("GenerationRollback"),
            "{rollback_error}"
        );

        // A same-generation issuer-signed REVOKED lifecycle transition is terminal.
        let revoked_a = lifecycle_record(1, 2, KeyState::Revoked, 12);
        let revoked_json =
            peer_json_lifecycle("operator-a", 1, "seed-a.example.net", &revoked_a, None);
        let revoked_bytes = peer_set(&revoked_json, &b, &c);
        let mut revoked = parse_mainnet_peer_set(&revoked_bytes).unwrap();
        let stores = persist_mainnet_peer_identity_lifecycle(
            &mut revoked,
            &network,
            &state_dir,
            2_000_000_003,
        )
        .unwrap();
        assert_eq!(
            revoked.len(),
            2,
            "revoked operator must leave active peer set"
        );
        assert_eq!(stores[0].high_water_binding().unwrap().unwrap().2, 3);
        drop(stores);

        let mut reactivated = parse_mainnet_peer_set(&rotated_bytes).unwrap();
        let reactivation_error = persist_mainnet_peer_identity_lifecycle(
            &mut reactivated,
            &network,
            &state_dir,
            2_000_000_004,
        )
        .err()
        .expect("revoked identity must not reactivate");
        assert!(
            reactivation_error.contains("RevokedTerminal"),
            "{reactivation_error}"
        );

        let omitted_bytes = format!(
            r#"{{"schema":"{MAINNET_PEER_SET_SCHEMA}","network_scope":"MAINNET","peers":[{b},{c}]}}"#
        ).into_bytes();
        let mut omitted = parse_mainnet_peer_set(&omitted_bytes).unwrap();
        let omitted_error = persist_mainnet_peer_identity_lifecycle(
            &mut omitted,
            &network,
            &state_dir,
            2_000_000_005,
        )
        .err()
        .expect("a previously enrolled operator requires a tombstone");
        assert!(
            omitted_error.contains("omitted previously enrolled operator operator-a"),
            "{omitted_error}"
        );
        drop(fs::remove_dir_all(root));
    }

    #[test]
    fn mainnet_lifecycle_preflights_all_operators_before_any_identity_transition_is_persisted() {
        use crate::identity_generation_store::encode_signed_rotation_statement;
        use crate::identity_policy::encode as encode_key_record;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let root = std::env::temp_dir().join(format!(
            "qfp6-mainnet-lifecycle-preflight-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state_dir = root.join("highwater");
        fs::create_dir_all(&state_dir).unwrap();
        let network = [0xA0; 32];

        // Establish the exact active baseline for three independent operators.
        let old_a = lifecycle_record(1, 1, KeyState::Active, 2);
        let b = peer_json("operator-b", 3, "seed-b.example.net", 4);
        let c = peer_json("operator-c", 5, "seed-c.example.net", 6);
        let initial_a = peer_json_lifecycle("operator-a", 1, "seed-a.example.net", &old_a, None);
        let initial_bytes = peer_set(&initial_a, &b, &c);
        let mut initial = parse_mainnet_peer_set(&initial_bytes).unwrap();
        let stores = persist_mainnet_peer_identity_lifecycle(
            &mut initial,
            &network,
            &state_dir,
            2_000_000_000,
        )
        .unwrap();
        drop(stores);

        let operator_a_before = fs::read(state_dir.join("operator-a.highwater")).unwrap();

        // Operator A presents a valid generation-2 transition, but operator B presents
        // a same-generation key mutation without a valid NRT1 predecessor/successor proof.
        let issuer_a = SigningKey::from_bytes(&[1; 32]);
        let new_a = lifecycle_record(1, 2, KeyState::Active, 12);
        let old_a_bytes = encode_key_record(&old_a).unwrap();
        let new_a_bytes = encode_key_record(&new_a).unwrap();
        let rotation = encode_signed_rotation_statement(
            network,
            10_001,
            101,
            &old_a_bytes,
            &new_a_bytes,
            &issuer_a,
        )
        .unwrap();
        let next_a = peer_json_lifecycle(
            "operator-a",
            1,
            "seed-a.example.net",
            &new_a,
            Some(&rotation),
        );
        let invalid_b_record = lifecycle_record(3, 1, KeyState::Active, 44);
        let invalid_b = peer_json_lifecycle(
            "operator-b",
            3,
            "seed-b.example.net",
            &invalid_b_record,
            None,
        );
        let next_bytes = peer_set(&next_a, &invalid_b, &c);
        let mut next = parse_mainnet_peer_set(&next_bytes).unwrap();

        let error =
            persist_mainnet_peer_identity_lifecycle(&mut next, &network, &state_dir, 2_000_000_001)
                .err()
                .expect("the invalid later operator must reject the complete preflight");

        assert!(
            error.contains("operator-b key lifecycle preflight rejected"),
            "{error}"
        );
        let operator_a_after = fs::read(state_dir.join("operator-a.highwater")).unwrap();
        assert_eq!(
            operator_a_after, operator_a_before,
            "operator A must not be advanced before operator B passes preflight"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mainnet_q6ga_authorized_first_seen_revocation_is_seeded_as_terminal_tombstone() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let root = std::env::temp_dir().join(format!(
            "qfp6-mainnet-revoked-bootstrap-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state_dir = root.join("highwater");
        fs::create_dir_all(&state_dir).unwrap();
        let revoked = peer_json_lifecycle(
            "operator-a",
            1,
            "seed-a.example.net",
            &lifecycle_record(1, 3, KeyState::Revoked, 12),
            None,
        );
        let b = peer_json("operator-b", 3, "seed-b.example.net", 4);
        let c = peer_json("operator-c", 5, "seed-c.example.net", 6);
        let bytes = peer_set(&revoked, &b, &c);
        let mut peers = parse_mainnet_peer_set(&bytes).unwrap();
        let stores = persist_mainnet_peer_identity_lifecycle(
            &mut peers,
            &[0xA0; 32],
            &state_dir,
            2_000_000_000,
        )
        .unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(stores[0].high_water_binding().unwrap().unwrap().2, 3);
        drop(stores);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn endpoint_host_requires_canonical_dns_or_ip_literal() {
        assert!(validate_canonical_peer_host("seed.example.net").is_ok());
        assert!(validate_canonical_peer_host("xn--bcher-kva.example").is_ok());
        assert!(validate_canonical_peer_host("seed").is_err());
        assert!(validate_canonical_peer_host("SEED.example.net").is_err());
        assert!(validate_canonical_peer_host("seed.example.net.").is_err());
        assert!(validate_canonical_peer_host("bad_label.example").is_err());
        assert!(validate_canonical_peer_host("127.0.0.1").is_ok());
        assert!(validate_canonical_peer_host("2001:4860:4860::8888").is_ok());
        assert!(validate_canonical_peer_host("[2001:4860::1]").is_err());
    }

    #[test]
    fn resolver_refreshes_each_call_and_preserves_host_identity() {
        let host = "seed.example.net";
        let first = resolve_public_peer_addresses_with(host, 443, |_, port| {
            Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                port,
            )])
        })
        .unwrap();
        let second = resolve_public_peer_addresses_with(host, 443, |_, port| {
            Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                port,
            )])
        })
        .unwrap();
        assert_ne!(first, second);
        assert_eq!(host, "seed.example.net");
    }

    #[test]
    fn resolver_rejects_private_and_documentation_answers_and_mixed_sets() {
        let private = resolve_public_peer_addresses_with("seed.example.net", 443, |_, port| {
            Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                port,
            )])
        });
        assert!(private.is_err());

        let documentation =
            resolve_public_peer_addresses_with("seed.example.net", 443, |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    port,
                )])
            });
        assert!(documentation.is_err());

        let mixed = resolve_public_peer_addresses_with("seed.example.net", 443, |_, port| {
            Ok(vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port),
            ])
        });
        assert!(mixed.is_err());
    }

    #[test]
    fn resolver_rejects_unbounded_or_duplicate_answer_sets() {
        let duplicates = resolve_public_peer_addresses_with("seed.example.net", 443, |_, port| {
            let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), port);
            Ok(vec![address, address])
        });
        assert!(duplicates.is_err());

        let too_many = resolve_public_peer_addresses_with("seed.example.net", 443, |_, port| {
            Ok((1..=17)
                .map(|index| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, index)), port))
                .collect())
        });
        assert!(too_many.is_err());
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_ipv4_special_use_filter() {
        let private = IpAddr::V6("::ffff:10.0.0.1".parse().unwrap());
        let public = IpAddr::V6("::ffff:8.8.8.8".parse().unwrap());
        assert!(!is_publicly_routable_peer_ip(private));
        assert!(is_publicly_routable_peer_ip(public));
    }
}
